//! The KMS relay's trust sources (S4.17; the XO's ruling and the SEAM-19 owner's conditions of 13 November 2026).
//!
//! * **Anchors** come from `node.toml`'s `[identity.store]`, storage's names and verified path. The bundle is a regular
//!   file (opened with `O_NOFOLLOW`) of at most `TRUST_BUNDLE_CAP` bytes, verified with
//!   `nv_stx_identity::trust::verify_trust_bundle` under `root_spki_sha256`. Its generation must be at least the
//!   `0x8013` `trust_bundle_generation` floor, which is read and never advanced (rule 2: the trust PUT route stays its
//!   single writer). The anchors are its `svc` plane, minus retired CAs; trust domain and cluster are the bundle's.
//!   There is no unsigned CA file.
//! * **The feed** comes from `[identity.feed]` (storage's names), read with SEAM-13's
//!   `revocation::client::FeedClient`, the KMS's pattern. Each voter's feed key is the bundle's `feed-sign` member key
//!   for its `member_id`; the session presents the node's `MK` certificate (key `mk` in the role key store) and checks
//!   the verifier's leaf against the bundle's `svc` plane, naming the voter's node.
//! * **Never fatal** (rule 1): [`open`] always returns a relay. A missing, refused or unverifiable input leaves it
//!   closed, with one WARN naming the key, and [`super::KmsRelay::closed_reason`] gives readiness its reason.
//! * **Time**: the system clock ([`wall_ms`]) until the agent has SEAM-06 trusted time; a clock before 1970 reads 0,
//!   so every feed message is future-dated and refused (fail closed).

use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::Arc;

use nv_stx_config::bootstrap::{
    BootstrapError, Identity, IdentityFeed, IdentityInput, IdentityStore,
};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::revocation::client::{
    FeedClient, FeedClientConfig, FeedVoter, svc_leaf_client_config,
};
use nv_stx_identity::signing::LeafRevocation;
use nv_stx_identity::trust::{
    Capability, Plane, TRUST_BUNDLE_CAP, VerifiedTrustBundle, verify_trust_bundle,
};

use super::{FloorRead, KmsRelay, KmsScc, RelayFeed, ServiceClientTrust};
use crate::identity_floors::Keys;

/// The relay's clock in Unix milliseconds: the system clock, the agent's stand-in until SEAM-06 trusted time.
pub(crate) fn wall_ms() -> u64 {
    #[allow(
        clippy::disallowed_methods,
        reason = "S4.17: the relay's leaf validity and feed age; no SEAM-06 trusted time in the agent yet"
    )]
    let now = std::time::SystemTime::now();
    now.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Why an input leaves the relay closed: the `node.toml` key and the reason (never key bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Closed {
    pub(crate) key: &'static str,
    pub(crate) reason: String,
}

fn closed(key: &'static str, reason: impl Into<String>) -> Closed {
    Closed {
        key,
        reason: reason.into(),
    }
}

/// `path` as a regular file, never through a symlink, of at most `cap` bytes.
fn read_regular(path: &Path, cap: usize) -> Result<Vec<u8>, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(path)
        .map_err(|e| format!("cannot be opened as a regular file ({})", e.kind()))?;
    let md = file.metadata().map_err(|e| e.kind().to_string())?;
    if !md.is_file() {
        return Err("is not a regular file".to_owned());
    }
    let mut out = Vec::new();
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut out)
        .map_err(|e| e.kind().to_string())?;
    if out.len() > cap {
        return Err("is larger than the trust-bundle cap".to_owned());
    }
    Ok(out)
}

/// `[identity.store]` verified, at or above `floor`: the relay's trust and the bundle the feed takes its keys from.
///
/// # Errors
/// [`Closed`], naming the key.
pub(crate) fn load_trust(
    store: &IdentityStore,
    floor: u64,
) -> Result<(ServiceClientTrust, VerifiedTrustBundle), Closed> {
    const BUNDLE: &str = "identity.store.trust_bundle";
    let bytes =
        read_regular(&store.trust_bundle, TRUST_BUNDLE_CAP).map_err(|r| closed(BUNDLE, r))?;
    // SEAM-13 INV-ID-56: the trust root is the signed bundle under the pinned root, never an unsigned file
    let bundle = verify_trust_bundle(&bytes, &store.root_spki_sha256).map_err(|e| {
        closed(
            BUNDLE,
            format!(
                "does not verify under identity.store.root_spki_sha256 ({})",
                e.id_code()
            ),
        )
    })?;
    // SEAM-13 INV-ID-12: a bundle below the held generation is a rollback; the floor is read here, never advanced
    if bundle.generation() < floor {
        return Err(closed(
            BUNDLE,
            format!(
                "generation {} is below the held trust_bundle_generation {floor} (ID_FLOOR_ROLLBACK)",
                bundle.generation()
            ),
        ));
    }
    let trust = ServiceClientTrust::from_bundle(&bundle).map_err(|r| closed(BUNDLE, r))?;
    Ok((trust, bundle))
}

/// The running feed client as the route reads it.
pub(crate) struct HeldFeed(FeedClient);

impl LeafRevocation for HeldFeed {
    fn is_fresh(&self, now_ms: u64, max_staleness_ms: u64) -> bool {
        self.0.with_view(|v| v.is_fresh(now_ms, max_staleness_ms))
    }
    fn revokes_leaf(&self, serial: &[u8], node: &[u8; 16], lineage: &[[u8; 16]]) -> bool {
        self.0.with_view(|v| v.revokes_leaf(serial, node, lineage))
    }
}

/// The verifier members of `feed` under `bundle`, each with its own session presenting `mk_cert` with the store's `MK`
/// (the dial the feed client and the device attestation loop share, `crate::attest`).
///
/// # Errors
/// [`Closed`], naming the key.
pub(crate) fn voters(
    feed: &IdentityFeed,
    bundle: &VerifiedTrustBundle,
    keys: &Keys,
    mk_cert: &[u8],
) -> Result<Vec<FeedVoter>, Closed> {
    if feed.cluster_id != bundle.cluster_id() {
        return Err(closed(
            "identity.feed.cluster_id",
            "is not the trust bundle's cluster",
        ));
    }
    let anchors = bundle
        .plane_anchors(Plane::Svc)
        .map_err(|c| closed("identity.store.trust_bundle", format!("svc plane ({c})")))?;
    let keys_of = bundle.member_keys(Capability::FeedSign);
    let mut voters = Vec::with_capacity(feed.voters.len());
    for v in &feed.voters {
        // SEAM-13 INV-ID-10: a voter's feed key comes from the verified bundle, never from configuration
        let key = keys_of
            .iter()
            .find(|k| k.member_id == v.member_id)
            .ok_or_else(|| {
                closed(
                    "identity.feed.voters.member_id",
                    "names no feed-sign member of the trust bundle",
                )
            })?;
        let tls = svc_leaf_client_config(
            Arc::clone(keys),
            MK_KEY_NAME,
            &[mk_cert.to_vec()],
            anchors.clone(),
            bundle.trust_domain(),
            v.node,
        )
        .map_err(|r| closed("identity.feed.voters", r))?;
        voters.push(FeedVoter {
            member_id: v.member_id,
            node: v.node,
            addr: v.addr,
            public_key: key.public_key.to_vec(),
            tls,
        });
    }
    Ok(voters)
}

/// Starts SEAM-13's feed client for `feed` under `bundle`, presenting `mk_cert` with the store's `MK`.
///
/// # Errors
/// [`Closed`], naming the key.
pub(crate) fn start_feed(
    feed: &IdentityFeed,
    bundle: &VerifiedTrustBundle,
    keys: &Keys,
    mk_cert: &[u8],
) -> Result<HeldFeed, Closed> {
    // WP-D3-17 L2b: the agent is one of the services that alert on a stale feed (q122)
    FeedClient::spawn_alerting(FeedClientConfig {
        voters: voters(feed, bundle, keys, mk_cert)?,
        trust_domain: bundle.trust_domain().to_owned(),
        cluster_id: bundle.cluster_id(),
        bundle_generation: bundle.generation(),
        max_staleness_ms: feed.max_staleness_s.saturating_mul(1000),
        max_skew_ms: feed.max_clock_skew_s.saturating_mul(1000),
        now_ms: wall_ms,
    })
    .map(HeldFeed)
    .map_err(|e| closed("identity.feed", format!("the feed client: {e}")))
}

/// What [`open`] builds the relay from.
pub(crate) struct Inputs<'a> {
    /// `node.toml`'s `[identity]`.
    pub(crate) identity: &'a Identity,
    /// The `0x8013` floor, read only.
    pub(crate) floor: FloorRead,
    /// The role key store holding `MK`.
    pub(crate) keys: Keys,
    /// The node's `MK` certificate, DER (`None`: no feed session can be opened).
    pub(crate) mk_cert: Option<Vec<u8>>,
}

/// The `node.toml` key a refused `[identity]` input names.
pub(crate) fn refused_key(e: &BootstrapError) -> String {
    match e {
        BootstrapError::UnknownKey { path }
        | BootstrapError::Missing { path }
        | BootstrapError::Invalid { path, .. } => path.clone(),
        BootstrapError::Syntax { .. } | BootstrapError::UnsupportedSchema { .. } => {
            "identity".to_owned()
        }
    }
}

fn warn_closed(key: &str, reason: &str) {
    tracing::warn!(
        key,
        reason,
        route = super::ADMIN_REQUESTS_PATH,
        "kms relay: closed, every caller is refused (S4.17; node.toml [identity])"
    );
}

/// The relay over `scc` from `i`, always (module docs, "Never fatal").
pub(crate) fn open(i: Inputs<'_>, scc: Arc<dyn KmsScc>) -> KmsRelay {
    let loaded = match &i.identity.store {
        IdentityInput::Absent => {
            warn_closed("identity.store", "absent");
            None
        }
        IdentityInput::Refused(e) => {
            warn_closed(&refused_key(e), &e.to_string());
            None
        }
        IdentityInput::Set(s) => match (i.floor)() {
            None => {
                warn_closed(
                    "identity.store.trust_bundle",
                    "the trust_bundle_generation floor cannot be read",
                );
                None
            }
            Some(floor) => match load_trust(s, floor) {
                Ok(l) => Some(l),
                Err(c) => {
                    warn_closed(c.key, &c.reason);
                    None
                }
            },
        },
    };
    let mut staleness_ms = 0;
    let feed: Option<RelayFeed> = match (&i.identity.feed, &loaded, &i.mk_cert) {
        (IdentityInput::Absent, ..) => {
            warn_closed("identity.feed", "absent");
            None
        }
        (IdentityInput::Refused(e), ..) => {
            warn_closed(&refused_key(e), &e.to_string());
            None
        }
        (IdentityInput::Set(_), None, _) => {
            warn_closed(
                "identity.feed",
                "not started: identity.store did not verify",
            );
            None
        }
        (IdentityInput::Set(_), Some(_), None) => {
            warn_closed("identity.feed", "not started: no MK certificate");
            None
        }
        (IdentityInput::Set(f), Some((_, bundle)), Some(mk)) => {
            match start_feed(f, bundle, &i.keys, mk) {
                Ok(h) => {
                    staleness_ms = f.max_staleness_s.saturating_mul(1000);
                    tracing::info!(
                        voters = f.voters.len(),
                        bundle_generation = bundle.generation(),
                        clock = "system-clock stand-in",
                        "kms relay: revocation feed client started"
                    );
                    Some(Arc::new(h) as RelayFeed)
                }
                Err(c) => {
                    warn_closed(c.key, &c.reason);
                    None
                }
            }
        }
    };
    KmsRelay::new(loaded.map(|(t, _)| t), scc)
        .with_feed(feed, staleness_ms)
        .with_floor(i.floor)
}
