//! The lb's nvrpc/1 client session to nv-stx-storage over `<runtime_dir>/storage/rpc.sock` (WP-D0-16 P5-3c-2; plan
//! `PLANS/implementation/notes/WP-D0-16-P5-3c-lb-ready.md` §0 and P5-3c-2). Every build (S1.23): a bed dials on its
//! `identity.files`, a product build on its `identity.store` identity (`admission::load_product`).
//!
//! In order (SEAM-08 §3.6 rules 8-15 through `machine::Session`, never re-implemented; SEAM-13 §3.14, §3.15, §3.15a):
//! 1. connect, retrying until the start budget ([`START_BUDGET`]) runs out;
//! 2. `SO_PEERCRED` ([`PeerRule`]): in the bed storage runs as the lb's own, mapped uid (XO D-R3, bed only); in a
//!    product build as the `nvstx-storage` account, a uid distinct from the lb's (SEAM-09 OD-TR-05, SEAM-19 accounts);
//!    else close with no byte sent;
//! 3. HELLO: role `Lb`, the agreed feature offer, the lb's admission decision and `admission_ref`, a fresh nonce, a fresh
//!    `cap_key_share`, its certificate chain, no proof;
//! 4. HELLO_ACK within the budget: `decode_hello_ack`, `validate_hello_ack`, then storage's identity: its chain to the
//!    lb's trust bundle (serverAuth), its decision (§3.10 rule 2, bound to that leaf, role `Storage`, named by its
//!    `admission_ref`), its proof (`transcript_v1`, `signer_side` 2, storage's `SO_PEERCRED`), then `negotiate_hello`;
//! 5. the session capability key (`SessionCapKey::derive_uds`), then HELLO_FINISH with the lb's proof (`signer_side` 1,
//!    its own credentials), then `hello_verified`: Ready;
//! 6. [`serve`] (P5-3d-1, [`streams`]): the session task multiplexes the lb's streams (open, REQUEST, each stream's
//!    frames routed to its own bounded queue, credits back as they are consumed) and runs PING, PONG and liveness
//!    through the machine, until the session is lost (every open stream fails; exit 75) or the lb stops (GOAWAY, exit
//!    0). [`hold`] is that task with no caller.
//!
//! A refusal of storage's identity or of its frames sends one SESSION_ERROR and ends the session. A connection reset is
//! classified only after every frame still buffered has been fed to the machine, so a SESSION_ERROR storage sent before
//! it closed wins over the bare reset (storage lane, #576). The receive buffer is wiped after every frame; the
//! capability and permit keys are zeroized on drop. Logs carry rule names, codes and identifiers, never bytes.

use std::future::Future;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::{CapKeyShare, SessionCapKey};
use nv_stx_errors::{ErrorCode, NvStxError, auz, err, id as id_codes, registry};
use nv_stx_identity::cert::{self, KeyUsage, TrustAnchor};
use nv_stx_identity::decision::{DecisionKind, VerifiedDecision, VerifyContext, verify_decision};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_net::proc_ids;
#[cfg(feature = "bed-file-identity")]
use nv_stx_net::proc_ids::OwnerRefusal;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{
    self, DecodeLimits, Disposition, END_STREAM, FrameHeader, FrameType, HARD_MAX_FRAME_BODY,
    HEADER_LEN,
};
use nv_stx_rpc::hello::{self, LocalHello, Negotiated, Transport, ValidHelloAck};
use nv_stx_rpc::machine::{Action, Session, SessionConfig, session_error_for};
use nv_stx_rpc::permit::PermitKey;
use nv_stx_rpc::proto;
use nv_stx_rpc::session::{Limits, Offer, Side, Versions};
use nv_stx_rpc::status::RpcStatus;
use nv_stx_transport::local_ipc::peer::PeerCred;
use nv_stx_transport::local_ipc::seqpacket::{self, SeqpacketError, SeqpacketSocket};
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::id::{AdmissionId, NodeId};
use nv_stx_types::topology::{InstanceRef, ServiceRole};
use prost::Message as _;
#[cfg(feature = "bed-file-identity")]
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, UnixTime};
use zeroize::{Zeroize as _, Zeroizing};

#[cfg(feature = "bed-file-identity")]
use crate::admission;
use crate::admission::{Identity, PEER_AUDIENCE, SERVICE_KEY_NAME};
use crate::config::{LbConfig, LbConfigError, Topology, UidView, field, process_uids};

/// The start budget (plan §0, M6): connecting and the whole handshake together. A constant, not a SEAM-19 tunable (no
/// key is defined for it): the role unit sets no `TimeoutStartSec`, so systemd's default bounds the start from outside,
/// and the HELLO_ACK wait is also bounded by SEAM-08 `rpc.hello_timeout_ms` through `Session::poll`.
pub(crate) const START_BUDGET: Duration = Duration::from_secs(20);
/// How long the lb waits between connection attempts while storage is not yet listening.
const CONNECT_RETRY: Duration = Duration::from_millis(200);
/// The session timer's tick: the hello timeout, liveness PINGs and the drain budget run on it.
const TICK: Duration = Duration::from_millis(250);
/// SEAM-08 §3.25 `rpc.max_streams_per_session` default.
const MAX_STREAMS: u32 = 1_024;
/// Control-event credits granted per stream (as storage grants; no stream carries events before P5-3d).
const INITIAL_EVENT_CREDITS: u32 = 16;
/// SEAM-11 OD-TOP-02: the lb's per-process instance generation in the bed.
const BED_INSTANCE_GENERATION: u64 = 1;
/// The largest trust-bundle file read.
#[cfg(feature = "bed-file-identity")]
const TRUST_BUNDLE_CAP: usize = 64 * 1024;
/// At most this many buffered frames are read after a connection reset.
const DRAIN_MAX_FRAMES: usize = 64;
/// How long one read after a reset may wait (the peer is gone, so the queue answers at once).
const DRAIN_WAIT: Duration = Duration::from_millis(200);
/// The clock the HELLO_ACK check reads, named in its log lines (SEAM-13 §3.15a "Bed-only exception").
#[cfg(feature = "bed-file-identity")]
const CLOCK_SOURCE: &str = admission::CLOCK_SOURCE;
/// The clock the HELLO_ACK check reads in a product build: the synchronised kernel clock (S1.23, P8).
#[cfg(not(feature = "bed-file-identity"))]
const CLOCK_SOURCE: &str = crate::kernel_time::SYNC_CLOCK_SOURCE;

/// What the start of a session may vary: the product uses [`StartParams::default`]; tests shorten the budget or give
/// another view of this process's uid (the same seam the configuration's key-file check uses).
#[derive(Clone, Copy)]
pub(crate) struct StartParams {
    /// The start budget.
    pub(crate) budget: Duration,
    /// SEAM-08 §3.25 session tunables (defaults).
    pub(crate) session: SessionConfig,
    /// This process's [`ProcessIds`](nv_stx_net::proc_ids::ProcessIds) view (effective uid, overflow uid), for the
    /// admission files and the peer's uid. Crate-private, so no caller outside the lb chooses the view.
    pub(crate) uids: UidView,
}

impl Default for StartParams {
    fn default() -> StartParams {
        StartParams {
            budget: START_BUDGET,
            session: SessionConfig::default(),
            uids: process_uids,
        }
    }
}

/// Who storage must be, by its `SO_PEERCRED` uid ([`check_peer`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerRule {
    /// The bed (XO D-R3): this process's own, mapped uid.
    #[cfg(feature = "bed-file-identity")]
    SameUid,
    /// A product build (SEAM-09 OD-TR-05, SEAM-19 accounts): the `nvstx-storage` account's uid, read from
    /// `/etc/passwd` at load and never this process's own.
    #[cfg(not(feature = "bed-file-identity"))]
    Account {
        /// The account's uid.
        uid: u32,
    },
}

/// The session's inputs from the configuration, read before anything connects (a refusal is exit 78).
pub(crate) struct Inputs {
    /// `<runtime_dir>/storage/rpc.sock`, exactly as configured: its bytes enter both transport bindings (§3.14).
    path: PathBuf,
    /// The trust anchors storage's chain is verified to: the bed's `identity.files.trust_bundle` (SEAM-13
    /// `cert::trust_anchors`), or the product bundle's svc plane (`admission::load_product`).
    anchors: Vec<TrustAnchor<'static>>,
    /// The HELLO topology labels.
    topology: Topology,
    /// Who storage must be.
    peer: PeerRule,
    /// WP-D3-17 L2b: the revocation feed storage's decision is checked against at HELLO_ACK and on every Dispatch
    /// ([`PeerGate`]); `None` without `[identity.feed]`.
    feed: Option<Arc<LbFeed>>,
    /// S5.6-3a: a `tcp://` target's dial (`path` is then its label); `None` for an `rpc.sock` target.
    tcp: Option<tls::TcpTarget>,
    /// S5.6-3a: the svc-plane CA certificates, DER, the `storage.rpc` TLS check verifies storage's chain to (the same
    /// certificates as `anchors`).
    svc_anchors: Vec<CertificateDer<'static>>,
    /// (S4.20) The HELLO offers bit 14 `meta.meter-checkpoint`: only when this lb has a producer that appends
    /// ([`Inputs::with_meter_checkpoint`]): a bed's with `metering.append` on, or (S4.21 5b-2b) a product lb with the S3
    /// front end, whose producer storage answers to `OwnMeterProducer`.
    meter: bool,
}

/// WP-D3-17 L2b (S4.17; operator ruling q122, XO-approved): the lb's revocation feed, SEAM-13's
/// [`FeedClient`](nv_stx_identity::revocation::client::FeedClient) over `[identity.feed]` (nv-stx-config's one parser).
/// A stale feed is an alert (the client's watch: a WARN per crossing, a reminder every minute, the age gauge; and
/// [`LbFeed::advisories`] in `STATUS=`), never a refusal; every entry it applied refuses storage's decision at HELLO_ACK
/// and on every request of an established session. A bed and a product build alike (the XO's HIGH 2).
pub(crate) struct LbFeed {
    pub(crate) client: nv_stx_identity::revocation::client::FeedClient,
    max_staleness_ms: u64,
    /// The SEAM-19 key owner's condition 3: the last own decision loaded or refreshed lives no longer than the threshold.
    lifetime_short: AtomicBool,
}

impl core::fmt::Debug for LbFeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LbFeed")
            .field("max_staleness_ms", &self.max_staleness_ms)
            .finish_non_exhaustive()
    }
}

impl LbFeed {
    /// The readiness advisories the feed adds now: the stale alert, and the lifetime check's. Advisories, never reasons
    /// (the SEAM-19 key owner's condition (a)).
    pub(crate) fn advisories(&self) -> Vec<nv_stx_config::readiness::AdvisoryCode> {
        use nv_stx_identity::revocation::watch;
        let mut r = Vec::new();
        if self.client.is_stale() {
            r.push(watch::FEED_STALE_ADVISORY);
        }
        if self.lifetime_short.load(Ordering::Relaxed) {
            r.push(watch::STALENESS_NOT_BELOW_LIFETIME_ADVISORY);
        }
        r
    }

    /// The lifetime check (the SEAM-19 key owner's condition 3) on the lb's own decision just loaded or refreshed.
    pub(crate) fn check_lifetime(&self, issued_at_ms: u64, not_after_ms: u64) {
        let short = nv_stx_identity::revocation::watch::check_lifetime(
            self.max_staleness_ms,
            issued_at_ms,
            not_after_ms,
        )
        .is_some();
        self.lifetime_short.store(short, Ordering::Relaxed);
    }
}

/// The feed client's clock on a bed: [`admission::bed_clock`]'s milliseconds, the named stand-in for SEAM-06 trusted
/// time (SEAM-13 §3.15a); 0 when the system clock cannot be read (every message is then future-dated and refused, so
/// the feed stays stale: an alert, never a refusal).
#[cfg(feature = "bed-file-identity")]
pub(crate) fn bed_feed_clock() -> u64 {
    admission::bed_clock().map_or(0, |(ms, _)| ms)
}

/// The feed-signing keys `[identity.feed]` voters must name (WP-D3-17 L2b, the XO's HIGH 2): the bed's signers file
/// (one key set for decisions and the feed, SEAM-13 §3.15a), or the product bundle's `feed-sign` members (§3.3 item 8,
/// r11: each answer under its member's own feed-signing key), never configuration.
pub(crate) struct FeedKeys {
    /// `(member_id, uncompressed P-256 point)`, one per member.
    pub(crate) members: Vec<([u8; 16], Vec<u8>)>,
    /// The product rule (the agent's, `kms_relay::source::voters`): `identity.feed.cluster_id` must be the verified
    /// bundle's cluster. The bed's feed cluster is the verifier's development cluster, as before.
    pub(crate) cluster: Option<[u8; 16]>,
}

impl FeedKeys {
    /// The bed's: the signers file's members, the lb's peer trust.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) fn bed(me: &Identity) -> FeedKeys {
        FeedKeys {
            members: me
                .peers
                .member_keys()
                .iter()
                .map(|m| (m.member_id, m.public_key.to_vec()))
                .collect(),
            cluster: None,
        }
    }

    /// A product identity's: the verified bundle's feed-sign members and its cluster.
    #[cfg(not(feature = "bed-file-identity"))]
    pub(crate) fn product(bundle: &nv_stx_identity::trust::VerifiedTrustBundle) -> FeedKeys {
        FeedKeys {
            members: bundle
                .member_keys(nv_stx_identity::trust::Capability::FeedSign)
                .iter()
                .map(|k| (k.member_id, k.public_key.to_vec()))
                .collect(),
            cluster: Some(bundle.cluster_id()),
        }
    }
}

/// What the lb's start made of `[identity.feed]` (the SEAM-19 key owner's condition (b): absence is explicit).
pub(crate) enum FeedSetup {
    /// The feed runs; every target's inputs hold it.
    Running(Arc<LbFeed>),
    /// No `[identity.feed]` in a `dev-*` trust domain: the advisory `revocation_feed_unconfigured`, no feed.
    Unconfigured,
}

/// WP-D3-17 L2b, the SEAM-19 key owner's condition (b): with `[identity.feed]` the feed starts ([`start_feed`]); without
/// it, a `dev-*` trust domain starts with the advisory `revocation_feed_unconfigured`, any other is refused (exit 78).
/// The domain is the lb's admitted identity's (the verified bundle's, or the bed's signers file's, always `dev-*`),
/// never a configuration value.
///
/// # Errors
/// No feed in a production trust domain, or [`start_feed`]'s refusal.
pub(crate) fn configure_feed(
    me: &Identity,
    targets: &mut [Inputs],
    cfg: Option<&nv_stx_config::bootstrap::IdentityFeed>,
    keys: &FeedKeys,
    now_ms: fn() -> u64,
) -> Result<FeedSetup, LbConfigError> {
    match cfg {
        Some(c) => start_feed(me, targets, c, keys, now_ms).map(FeedSetup::Running),
        // SEAM-13 INV-ID-10: the dev/prod decision is the admitted identity's trust domain (SEAM-13 binding)
        None if nv_stx_identity::names::is_dev_trust_domain(&me.peers.trust_domain) => {
            tracing::warn!(
                advisory = nv_stx_config::readiness::AdvisoryCode::RevocationFeedUnconfigured.as_str(),
                trust_domain = %me.peers.trust_domain,
                "no [identity.feed] in a dev-* trust domain: the lb starts and consults no revocation feed"
            );
            Ok(FeedSetup::Unconfigured)
        }
        None => Err(field(
            "identity.feed",
            "required in a production trust domain (a node without the revocation feed would never see a \
             revocation)",
        )),
    }
}

/// WP-D3-17 L2b: starts the lb's revocation feed client with its own `svc` leaf and key and the trust bundle's anchors
/// for each verifier's leaf (the lb's twin of nv-stx-storage's `Identity::start_feed`), in a bed or a product build:
/// the voters must name exactly `keys`' members, each read at its own address under a server check naming its node and
/// under its own key. Every target's inputs get the feed. Checks the lb's own decision against the threshold
/// (condition 3). Time is `now_ms`: the bed's system clock stand-in, or the product's synchronised kernel clock.
///
/// # Errors
/// A field refusal naming the key.
pub(crate) fn start_feed(
    me: &Identity,
    targets: &mut [Inputs],
    cfg: &nv_stx_config::bootstrap::IdentityFeed,
    keys: &FeedKeys,
    now_ms: fn() -> u64,
) -> Result<Arc<LbFeed>, LbConfigError> {
    use nv_stx_identity::revocation::client::{
        FeedClient, FeedClientConfig, FeedVoter, svc_leaf_client_config,
    };
    // the agent's rule: a product feed is the verified bundle's cluster's
    if keys.cluster.is_some_and(|c| c != cfg.cluster_id) {
        return Err(field(
            "identity.feed.cluster_id",
            "is not the trust bundle's cluster",
        ));
    }
    let members = &keys.members;
    // SEAM-13 INV-ID-10: (r11) the voters are every member of the bundle (the signers file on a bed), each once
    if cfg.voters.len() != members.len()
        || members
            .iter()
            .any(|(id, _)| !cfg.voters.iter().any(|v| v.member_id == *id))
    {
        return Err(field(
            "identity.feed.voters",
            if keys.cluster.is_some() {
                "must name each trust bundle feed-sign member exactly once"
            } else {
                "must name each admission_signers member exactly once"
            },
        ));
    }
    let anchors = targets
        .first()
        .map(|t| t.anchors.clone())
        .ok_or(field("identity.feed", "no storage target"))?;
    let chain: Vec<Vec<u8>> = me
        .service_cert_chain
        .iter()
        .map(|c| c.as_ref().to_vec())
        .collect();
    let mut voters = Vec::with_capacity(cfg.voters.len());
    for v in &cfg.voters {
        let (_, point) = members
            .iter()
            .find(|(id, _)| *id == v.member_id)
            .ok_or(field("identity.feed.voters", "a member the feed keys lack"))?;
        let tls = svc_leaf_client_config(
            Arc::clone(&me.service_key),
            SERVICE_KEY_NAME,
            &chain,
            anchors.clone(),
            &me.peers.trust_domain,
            v.node,
        )
        .map_err(|r| field("identity.feed", r))?;
        voters.push(FeedVoter {
            member_id: v.member_id,
            node: v.node,
            addr: v.addr,
            public_key: point.clone(),
            tls,
        });
    }
    let max_staleness_ms = cfg.max_staleness_s.saturating_mul(1000);
    // with the stale alert (q122)
    let client = FeedClient::spawn_alerting(FeedClientConfig {
        voters,
        trust_domain: me.peers.trust_domain.clone(),
        cluster_id: cfg.cluster_id,
        bundle_generation: me.bundle_generation,
        max_staleness_ms,
        max_skew_ms: cfg.max_clock_skew_s.saturating_mul(1000),
        now_ms,
    })
    .map_err(|_| field("identity.feed", "the feed client could not start"))?;
    tracing::info!(
        voters = cfg.voters.len(),
        max_staleness_ms,
        clock = CLOCK_SOURCE,
        "lb revocation feed client started"
    );
    let feed = Arc::new(LbFeed {
        client,
        max_staleness_ms,
        lifetime_short: AtomicBool::new(false),
    });
    feed.check_lifetime(me.issued_at_ms, me.not_after_ms);
    for t in targets {
        t.feed = Some(Arc::clone(&feed));
    }
    Ok(feed)
}

impl core::fmt::Debug for Inputs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Inputs")
            .field("path", &self.path)
            .field("anchors", &self.anchors.len())
            .field("topology", &self.topology)
            .field("peer", &self.peer)
            .finish()
    }
}

impl Inputs {
    /// Reads the trust bundle (a regular file, no symlink, at most 64 KiB, PEM certificates, each a trust anchor), once
    /// for each storage target (E4b: [`LbConfig::storage_rpc_targets`], in configured order).
    ///
    /// # Errors
    /// A field refusal of `identity.files.trust_bundle`.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) fn load_targets(cfg: &LbConfig) -> Result<Vec<Inputs>, LbConfigError> {
        cfg.storage_rpc_targets()
            .iter()
            .map(|t| {
                Inputs::read(t.label(), &cfg.identity.trust_bundle, cfg.topology.clone())
                    .and_then(|i| i.with_target(t, cfg))
            })
            .collect()
    }

    /// S5.6-3a: the dial of a `tcp://` target under [`tls::storage_egress_policy`] (production's in a product build; the
    /// bed's loopback allowance only in a `bed-file-identity` build), none for an `rpc.sock` one.
    fn with_target(
        mut self,
        t: &crate::config::StorageTarget,
        cfg: &LbConfig,
    ) -> Result<Inputs, LbConfigError> {
        if let crate::config::StorageTarget::Tcp { host, port } = t {
            let enabled_by = nv_stx_types::generation::ConfigGeneration::new(cfg.generation)
                .ok_or(field("generation", "must be non-zero"))?;
            self.tcp = Some(tls::TcpTarget {
                host: host.clone(),
                port: *port,
                enabled_by,
                policy: tls::storage_egress_policy(),
            });
        }
        Ok(self)
    }

    /// (S4.20) These inputs' sessions offer bit 14 `meta.meter-checkpoint` (a producer that appends: the bed's
    /// `metering.append`, or S4.21 5b-2b a product lb's `OwnMeterProducer` one).
    #[cfg_attr(
        not(feature = "provider-cp-021"),
        allow(
            dead_code,
            reason = "only a build with the S3 front end has a producer"
        )
    )]
    pub(crate) fn with_meter_checkpoint(mut self) -> Inputs {
        self.meter = true;
        self
    }

    /// S5.6-3a: the svc-plane CA certificates (DER) of a product start's verified bundle, for a `tcp://` target's TLS
    /// check.
    #[cfg(not(feature = "bed-file-identity"))]
    pub(crate) fn with_svc_anchors(mut self, certs: &[Vec<u8>]) -> Inputs {
        self.svc_anchors = certs
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        self
    }

    /// A product build's inputs (S1.23), one per storage target (S5.6: [`LbConfig::storage_rpc_targets`], in configured
    /// order): the svc-plane anchors of the verified bundle and the `nvstx-storage` uid the start resolved, both checked
    /// at load, the same for every target.
    #[cfg(not(feature = "bed-file-identity"))]
    pub(crate) fn product_targets(
        cfg: &LbConfig,
        anchors: &[TrustAnchor<'static>],
        storage_uid: u32,
    ) -> Vec<Inputs> {
        cfg.storage_rpc_targets()
            .iter()
            .filter_map(|t| {
                Inputs {
                    path: t.label(),
                    anchors: anchors.to_vec(),
                    topology: cfg.topology.clone(),
                    peer: PeerRule::Account { uid: storage_uid },
                    // WP-D3-17 L2b: set by `start_feed` before any HELLO (the XO's HIGH 2)
                    feed: None,
                    tcp: None,
                    svc_anchors: Vec::new(),
                    meter: false,
                }
                .with_target(t, cfg)
                // the config's generation is non-zero (the effective config refuses 0), so this never drops one
                .ok()
            })
            .collect()
    }

    /// One target's inputs ([`Inputs::load_targets`]) from its parts.
    #[cfg(feature = "bed-file-identity")]
    fn read(
        path: PathBuf,
        trust_bundle: &std::path::Path,
        topology: Topology,
    ) -> Result<Inputs, LbConfigError> {
        const K: &str = "identity.files.trust_bundle";
        let (f, _) = admission::open_regular(trust_bundle, K)?;
        let pem = admission::read_bounded(f, TRUST_BUNDLE_CAP, K, "larger than 65536 bytes")?;
        // the file's shape first, so a refusal names what is wrong with it
        let mut svc_anchors = Vec::new();
        for c in CertificateDer::pem_slice_iter(&pem) {
            svc_anchors.push(c.map_err(|_| field(K, "not a PEM certificate bundle"))?);
        }
        if svc_anchors.is_empty() {
            return Err(field(K, "holds no certificate"));
        }
        // SEAM-13 INV-ID-57: the anchors storage's chain is verified to are SEAM-13's own reading of the bundle, the one
        // storage uses for the lb's chain (§3.15a "Symmetric bed checks" item 1)
        let anchors = cert::trust_anchors(&pem)
            .map_err(|_| field(K, "holds a certificate that is not a valid trust anchor"))?;
        Ok(Inputs {
            path,
            anchors,
            topology,
            peer: PeerRule::SameUid,
            feed: None,
            tcp: None,
            svc_anchors,
            meter: false,
        })
    }
}

/// Why the session could not be established, or ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SessionError {
    /// No connection to storage's socket within the start budget.
    Connect,
    /// The peer's credentials could not be read, or this process's own uid view is unreadable or unmapped.
    PeerCred(&'static str),
    /// The peer is not storage's uid ([`PeerRule`]): the bed's own uid (XO D-R3), or the product's `nvstx-storage`.
    PeerUid {
        /// The peer's uid, as `SO_PEERCRED` reports it.
        peer: u32,
    },
    /// The HELLO_ACK did not arrive within the start budget or `rpc.hello_timeout_ms`, or liveness failed.
    Timeout,
    /// A packet larger than the receive buffer: the kernel consumed it, one frame is gone, the session is over.
    Truncated {
        /// The packet's full length.
        len: usize,
    },
    /// The socket failed (a send or receive error, or a reset with no SESSION_ERROR buffered).
    Transport(&'static str),
    /// Storage closed the connection without a SESSION_ERROR.
    Closed,
    /// A GOAWAY drained the session to empty.
    Drained,
    /// Storage broke the protocol; the lb sent a SESSION_ERROR with `status`.
    Protocol {
        /// The status sent.
        status: RpcStatus,
        /// The rule broken.
        rule: &'static str,
    },
    /// Storage's identity was refused; the lb sent SESSION_ERROR `FAILED` with `code`.
    Identity {
        /// The rule broken.
        rule: &'static str,
        /// The SEAM-13 (or SEAM-14) code sent.
        code: ErrorCode,
    },
    /// Storage ended the session with a SESSION_ERROR.
    Peer {
        /// Its `RpcStatus` (`None` for an unknown number).
        status: Option<RpcStatus>,
        /// The code the lb acts on (SEAM-20's decoder).
        code: ErrorCode,
        /// The raw wire code.
        wire_code: u32,
    },
    /// A local failure (the CSPRNG, the key share, the lb's own proof): exit 70.
    Local(&'static str),
}

/// SEAM-19 L553: temporary failure, restart allowed (plan §0: no or lost session).
pub(crate) const EXIT_TEMPFAIL: u8 = 75;
/// SEAM-19 L553: internal error.
pub(crate) const EXIT_SOFTWARE: u8 = 70;

impl SessionError {
    /// The exit status (plan §0): 70 for a local failure, 75 for every session that could not form or was lost, never
    /// 69 (SEAM-19 reserves it for an unsupported platform, which `RestartPreventExitStatus` never restarts).
    pub(crate) fn exit_code(&self) -> u8 {
        match self {
            SessionError::Local(_) => EXIT_SOFTWARE,
            _ => EXIT_TEMPFAIL,
        }
    }

    /// A stable class name for the log line.
    pub(crate) fn class(&self) -> &'static str {
        match self {
            SessionError::Connect => "connect",
            SessionError::PeerCred(_) => "peer_cred",
            SessionError::PeerUid { .. } => "peer_uid",
            SessionError::Timeout => "timeout",
            SessionError::Truncated { .. } => "truncated",
            SessionError::Transport(_) => "transport",
            SessionError::Closed => "closed",
            SessionError::Drained => "drained",
            SessionError::Protocol { .. } => "protocol",
            SessionError::Identity { .. } => "identity",
            SessionError::Peer { .. } => "peer_error",
            SessionError::Local(_) => "local",
        }
    }

    /// Logs the end of the session (SEAM-18 fields; no bytes).
    pub(crate) fn log(&self, when: &'static str) {
        match self {
            SessionError::Identity { rule, code } => tracing::error!(
                phase = when,
                class = self.class(),
                rule,
                code = %code,
                clock = CLOCK_SOURCE,
                "storage session refused: storage's identity"
            ),
            SessionError::Peer {
                status,
                code,
                wire_code,
            } => tracing::error!(
                phase = when,
                class = self.class(),
                status = status.map(RpcStatus::name),
                code = %code,
                wire_code,
                "storage session ended by storage's SESSION_ERROR"
            ),
            SessionError::Protocol { status, rule } => tracing::error!(
                phase = when,
                class = self.class(),
                status = status.name(),
                rule,
                "storage session ended: protocol"
            ),
            SessionError::PeerUid { peer } => tracing::error!(
                phase = when,
                class = self.class(),
                peer_uid = peer,
                "storage session refused: the peer is not storage's uid (the bed's own, XO D-R3; else nvstx-storage)"
            ),
            SessionError::Truncated { len } => tracing::error!(
                phase = when,
                class = self.class(),
                len,
                "storage session ended: a packet over the frame bound"
            ),
            SessionError::PeerCred(why)
            | SessionError::Transport(why)
            | SessionError::Local(why) => {
                tracing::error!(
                    phase = when,
                    class = self.class(),
                    why,
                    "storage session ended"
                )
            }
            SessionError::Connect
            | SessionError::Timeout
            | SessionError::Closed
            | SessionError::Drained => {
                tracing::error!(phase = when, class = self.class(), "storage session ended")
            }
        }
    }
}

/// The start's log line when storage ends a session before it is Ready with no SESSION_ERROR ([`StartError`]).
pub(crate) const SESSION_LIMIT_HINT: &str = if crate::config::GENERIC_HOST {
    "storage closed a new session before it was ready: storage's session limit (56) may be exhausted by other lbs on the same storage; set lbs_per_storage to the number of lbs that dial each storage process"
} else {
    "storage closed a new session before it was ready: storage's session limit (40) may be exhausted by other lbs on the same storage; set lbs_per_storage to the number of lbs that dial each storage process"
};

/// A storage session at start (the first, an exec-pool one or a META-only one) that did not form, with where it was
/// going: the start ends with its [`SessionError`]'s exit code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StartError {
    /// The start's step (`"start"`, `"start (exec pool)"`, `"start (META sessions)"`).
    pub(crate) phase: &'static str,
    /// The storage target's index in `storage_targets` (0: the one registry socket).
    pub(crate) target: usize,
    /// Its socket.
    pub(crate) socket: PathBuf,
    /// The sessions this lb already held on that target.
    pub(crate) opened: u32,
    /// The configured `lbs_per_storage`.
    pub(crate) lbs_per_storage: u32,
    /// Why the session did not form.
    pub(crate) error: SessionError,
}

impl StartError {
    /// Whether storage ended the connection before the session was Ready without a SESSION_ERROR (an EOF, or a send
    /// or receive failure on its close): what storage does to a connection over its session limit, so that limit may
    /// be the cause (other lbs may hold the sessions), but it is not proven.
    pub(crate) fn session_limit_suspected(&self) -> bool {
        matches!(
            self.error,
            SessionError::Closed | SessionError::Transport(_)
        )
    }

    /// The exit code: the session error's own (75, or 70 for a local failure).
    pub(crate) fn exit_code(&self) -> u8 {
        self.error.exit_code()
    }

    /// Logs the refusal: a suspected session limit by name ([`SESSION_LIMIT_HINT`]), anything else as the session
    /// error logs itself.
    pub(crate) fn log(&self) {
        if !self.session_limit_suspected() {
            self.error.log(self.phase);
            return;
        }
        let why = match self.error {
            SessionError::Transport(w) => w,
            _ => "eof",
        };
        tracing::error!(
            phase = self.phase,
            class = self.error.class(),
            why,
            target = self.target,
            socket = %self.socket.display(),
            opened = self.opened,
            lbs_per_storage = self.lbs_per_storage,
            storage_max_sessions = crate::config::STORAGE_MAX_SESSIONS,
            "{SESSION_LIMIT_HINT}"
        );
    }
}

/// The sessions a start forms beside the first (`targets[0]`'s, already Ready): `exec` exec sessions on every target in
/// turn (target 0's first is that one), then `meta` META-only sessions spread over the targets. All before READY.
///
/// # Errors
/// The first session that did not form, as a [`StartError`].
#[cfg(feature = "provider-cp-021")]
pub(crate) async fn establish_pool(
    me: &Identity,
    targets: &[Inputs],
    p: &StartParams,
    exec: u32,
    meta: u32,
    lbs_per_storage: u32,
) -> Result<(Vec<(usize, Ready)>, Vec<(usize, Ready)>), StartError> {
    let mut opened = vec![0u32; targets.len()];
    if let Some(o) = opened.first_mut() {
        *o = 1;
    }
    let refused = |phase, t: usize, ins: &Inputs, opened: &[u32], error| StartError {
        phase,
        target: t,
        socket: ins.path.clone(),
        opened: opened.get(t).copied().unwrap_or(0),
        lbs_per_storage,
        error,
    };
    let mut more = Vec::new();
    // E4b: `exec` sessions on every target (target 0's first is the Ready one)
    for (t, ins) in targets.iter().enumerate() {
        let n = if t == 0 { 1 } else { 0 };
        for _ in n..exec {
            match establish(me, ins, p).await {
                Ok(r) => {
                    more.push((t, r));
                    if let Some(o) = opened.get_mut(t) {
                        *o = o.saturating_add(1);
                    }
                }
                Err(e) => return Err(refused("start (exec pool)", t, ins, &opened, e)),
            }
        }
    }
    let mut meta_only = Vec::new();
    // E4b: the META-only sessions spread over every target in turn (any node serves META once E4c lets a pool-less
    // node do so), so one node down leaves META on the others
    for m in 0..meta as usize {
        let t = m % targets.len().max(1);
        let Some(ins) = targets.get(t) else {
            break;
        };
        match establish_as(me, ins, p, SessionKind::Meta).await {
            Ok(r) => {
                meta_only.push((t, r));
                if let Some(o) = opened.get_mut(t) {
                    *o = o.saturating_add(1);
                }
            }
            Err(e) => return Err(refused("start (META sessions)", t, ins, &opened, e)),
        }
    }
    Ok((more, meta_only))
}

impl Inputs {
    /// A [`StartError`] for the first session on this target (`targets[0]`), which [`establish_pool`] does not open.
    pub(crate) fn first_refused(&self, lbs_per_storage: u32, error: SessionError) -> StartError {
        StartError {
            phase: "start",
            target: 0,
            socket: self.path.clone(),
            opened: 0,
            lbs_per_storage,
            error,
        }
    }
}

/// One packet the lb sends. Every frame's packet is wiped once sent (SEAM-08 INV-RPC-19), except the EVENT of a PUT
/// window ([`streams::EventBody::payload`], lane nv-stx's ruling): object bytes in a plain allocation, freed once sent,
/// never pooled or reused.
enum Outgoing {
    Wiped(Zeroizing<Vec<u8>>),
    Plain(Vec<u8>),
    /// s627ms l1ub (LAB-ONLY, never pushed): a PUT window's EVENT kept as its header and its shared payload body, sent
    /// as one packet by one `sendmsg` of two iovecs (the kernel joins them), with no userspace join into a packet
    /// buffer. The receiver gets the same bytes as [`Outgoing::frame`] would send (`l1ub_tests`).
    Parts([u8; HEADER_LEN], streams::EventBody),
}

impl Outgoing {
    /// s627ms l1ub: an EVENT of the lb's: a payload body as [`Outgoing::Parts`] (no join), every other body joined and
    /// wiped as [`Outgoing::frame`] does.
    fn event(header: &FrameHeader, body: &streams::EventBody) -> Outgoing {
        if body.is_payload() {
            Outgoing::Parts(header.encode(), body.clone())
        } else {
            Outgoing::frame(header, body.as_slice(), false)
        }
    }

    /// s627ms l1ub: one non-blocking send of the packet (`try_send`, or `try_send_vectored` for [`Outgoing::Parts`]).
    fn try_send_on(&self, s: &SeqpacketSocket) -> Result<bool, SeqpacketError> {
        match self {
            Outgoing::Parts(h, b) => s.try_send_vectored(&[
                std::io::IoSlice::new(h.as_slice()),
                std::io::IoSlice::new(b.as_slice()),
            ]),
            _ => s.try_send(self.as_slice()),
        }
    }

    /// s627ms l1ub: one blocking send of the packet (`send`, or `send_vectored` for [`Outgoing::Parts`]).
    fn send_on(&self, s: &SeqpacketSocket) -> Result<(), SeqpacketError> {
        match self {
            Outgoing::Parts(h, b) => s.send_vectored(&[
                std::io::IoSlice::new(h.as_slice()),
                std::io::IoSlice::new(b.as_slice()),
            ]),
            _ => s.send(self.as_slice()),
        }
    }

    /// s627ms l1ub: the whole packet as one slice, for the TLS link (it encrypts one record stream, so a
    /// [`Outgoing::Parts`] is joined there, a copy only on that link).
    fn joined(&self) -> std::borrow::Cow<'_, [u8]> {
        match self {
            Outgoing::Parts(h, b) => {
                let mut p = Vec::with_capacity(HEADER_LEN.saturating_add(b.as_slice().len()));
                p.extend_from_slice(h.as_slice());
                p.extend_from_slice(b.as_slice());
                std::borrow::Cow::Owned(p)
            }
            _ => std::borrow::Cow::Borrowed(self.as_slice()),
        }
    }

    /// `header` then `body` in one packet, of the class `payload` names.
    fn frame(header: &FrameHeader, body: &[u8], payload: bool) -> Outgoing {
        let mut packet = Zeroizing::new(Vec::with_capacity(HEADER_LEN.saturating_add(body.len())));
        // the exact capacity: the extends never reallocate, so no unwiped copy of a secret frame is left behind
        packet.extend_from_slice(&header.encode());
        packet.extend_from_slice(body);
        if payload {
            // a plain allocation from here on: the payload class is not wiped
            Outgoing::Plain(core::mem::take(&mut *packet))
        } else {
            Outgoing::Wiped(packet)
        }
    }

    /// The packet of a joined frame; empty for [`Outgoing::Parts`], which only [`Outgoing::try_send_on`],
    /// [`Outgoing::send_on`] and [`Outgoing::joined`] send.
    fn as_slice(&self) -> &[u8] {
        match self {
            Outgoing::Wiped(p) => p.as_slice(),
            Outgoing::Plain(p) => p.as_slice(),
            Outgoing::Parts(..) => &[],
        }
    }
}

impl From<Zeroizing<Vec<u8>>> for Outgoing {
    fn from(packet: Zeroizing<Vec<u8>>) -> Outgoing {
        Outgoing::Wiped(packet)
    }
}

/// What one receive from storage yields.
enum Rx {
    /// One packet, exactly as received (wiped when dropped).
    Packet(Zeroizing<Vec<u8>>),
    /// `ECONNRESET`: the next receives still return the frames storage sent before it closed.
    Reset,
    /// A packet larger than the current buffer (its full length); the kernel consumed it.
    Truncated(usize),
    /// EOF.
    Closed,
    /// Any other receive error; every later receive is `Failed` too.
    Failed,
}

/// The helper's socket as registered with the runtime's reactor. It holds its own clone of the socket, so the
/// descriptor it was registered with stays open, and the same, for as long as the registration lives (the condition
/// tokio's `AsyncFd::register` states).
struct SockFd(Arc<SeqpacketSocket>);

impl std::os::fd::AsRawFd for SockFd {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsFd as _;
        self.0.as_fd().as_raw_fd()
    }
}

/// The connected socket, read on the session's own task (lever 2 of the x86 64 KiB GET c1 attribution, XO 8 November
/// 2026). The socket stays blocking; a receive is a non-blocking peek and receive (`MSG_DONTWAIT`) once the reactor
/// reports it readable, so no runtime thread blocks in `recv` and no thread hands packets over (the earlier reader
/// thread cost one cross-thread wake-up per packet, about 97 µs on average with C6 on). A send is tried first without
/// blocking; only when the socket is full does it move to tokio's blocking pool, one `SO_SNDTIMEO` slice at a time,
/// and while it waits it goes on receiving storage's packets into [`held`](Self::held), so storage's progress counts.
struct Sock {
    sock: Arc<SeqpacketSocket>,
    /// The socket's readiness (read interest only).
    fd: tokio::io::unix::AsyncFd<SockFd>,
    /// Packets a waiting send received for the session, delivered first (at most [`RX_QUEUE`]).
    held: std::sync::Mutex<std::collections::VecDeque<Rx>>,
    /// Set once a receive gave `Closed` or `Failed`: no receive is tried after it.
    done: AtomicBool,
    /// The receive buffer: one byte over a full frame at the session's current limits.
    want: AtomicUsize,
    /// Storage's progress as the lb sees it: the packets received from it.
    progress: AtomicU64,
    /// How long a send to a full socket waits with no [`progress`](Self::progress) before it fails ([`SEND_IDLE`]).
    send_idle: Duration,
    /// The received frames' buffers, reused ([`RecvPool`]).
    pool: Arc<RecvPool>,
    /// The clock [`poll_until`](Self::poll_until) counts from.
    epoch: Instant,
    /// Until when (ns after [`epoch`](Self::epoch)) a receive may spin instead of parking: [`poll_window`] after a
    /// Dispatch's REQUEST, until storage's first packet back closes it (0: closed).
    ///
    /// [`poll_window`]: Self::poll_window
    poll_until: AtomicU64,
    /// How long the window stays open with no answer ([`POLL_WINDOW`]; a test sets its own).
    poll_window: Duration,
    /// Whether the open window is a body-phase tail ([`arm_tail`](Self::arm_tail)): a receive in it yields between
    /// tries, and a tail that passes with nothing leaves [`waiting`](Self::waiting).
    tail: AtomicBool,
    /// How long a tail stays open with no packet ([`POLL_TAIL`]; 0 when [`POLL_TAIL_ENV`] switches it off; a test
    /// sets its own).
    tail_window: Duration,
    /// Whether this session counts in [`waiting`](Self::waiting): a Dispatch sent, no packet received since.
    awaiting: AtomicBool,
    /// The sessions of this process waiting on storage's answer ([`WAITING`]; a test gives its own).
    waiting: Arc<AtomicUsize>,
}

/// How long after a Dispatch's REQUEST a receive may spin on the socket instead of parking its worker (x86 64 KiB GET
/// c1 attribution, XO 8 November 2026): storage's first answer to a `Dispatch` comes about 300 µs after it (p50), and
/// a worker parked that long sleeps its core into C6, whose wake-up cost about 88 µs of every GET. Bounded: storage's
/// first packet back closes the window (the session task then yields to the request it woke), and with no answer
/// the receive parks as before once the window has passed.
const POLL_WINDOW: Duration = Duration::from_micros(500);

/// A receive spins only while at most this many sessions of the process wait on storage. Spinning pays only when the
/// lb is mostly idle (its cores would sleep into C6); under concurrency the cores stay awake anyway, and a spinning
/// worker would take CPU from the other requests (option (b)'s A/B: 64 KiB c32 lost 11 % to a poll at any load).
const POLL_MAX_WAITING: usize = 2;

/// How long after a packet from storage that leaves one of the lb's streams open (a GET's next window, a PUT's next
/// release) a receive may poll instead of parking: [`POLL_WINDOW`] extended into the body phase (ab31, XO 9 November
/// 2026: a 1 ms yield-poll on every receive gave x86 512 KiB GET c1 +12-23 % but, unbounded, cost 512 KiB c32
/// 10.5 %; so it counts in [`WAITING`] and stops above [`POLL_MAX_WAITING`] like the Dispatch window).
const POLL_TAIL: Duration = Duration::from_millis(1);

/// The tail's switch: `NVSTX_POLL_TAIL` = `0` off, `1` on; unset, on for x86_64 and off elsewhere, from the A/Bs
/// (9 November 2026, MinIO beside, C6 on): x86 ab33 512 KiB GET c1 +19 % (0.81x -> 0.97x MinIO) with every c32 cell
/// flat; arm64 ab34 c1 +1-3 % for about 45 % more lb CPU, already 1.2-1.5x MinIO, c32 flat. Any other value keeps the
/// default, logged once. Read once per process.
const POLL_TAIL_ENV: &str = "NVSTX_POLL_TAIL";

/// The tail window this process uses: [`POLL_TAIL`], or 0 (no tail) when [`POLL_TAIL_ENV`] switches it off.
fn tail_window() -> Duration {
    static WINDOW: std::sync::LazyLock<Duration> = std::sync::LazyLock::new(|| {
        let on = tail_wanted(std::env::var_os(POLL_TAIL_ENV).as_deref());
        tracing::info!(
            on,
            "lb: storage session body-phase poll tail ({POLL_TAIL_ENV})"
        );
        if on { POLL_TAIL } else { Duration::ZERO }
    });
    *WINDOW
}

/// Whether the tail is on for this value of [`POLL_TAIL_ENV`].
fn tail_wanted(v: Option<&std::ffi::OsStr>) -> bool {
    let default = cfg!(target_arch = "x86_64");
    match v.map(|v| v.to_str()) {
        None => default,
        Some(Some("0")) => false,
        Some(Some("1")) => true,
        Some(other) => {
            tracing::warn!(value = ?other, "lb: {POLL_TAIL_ENV} is not 0 or 1; the default holds");
            default
        }
    }
}

/// The process's sessions waiting on storage's answer ([`Sock::waiting`]).
static WAITING: std::sync::LazyLock<Arc<AtomicUsize>> =
    std::sync::LazyLock::new(|| Arc::new(AtomicUsize::new(0)));

/// One non-blocking receive attempt.
enum Take {
    /// An event for the session.
    Got(Rx),
    /// Nothing queued: wait for the reactor.
    Empty,
    /// Interrupted: try again.
    Retry,
}

/// The buffers the reader receives frames into, reused across frames (D36 GET CPU, XO 7 November 2026): a 64 MiB GET
/// arrives as about 1,100 `WindowPosted` frames of about 61.5 KiB, and a fresh zero-filled buffer for each one, freed on
/// another thread, cost about 2.7 % of the lb's CPU in libc's memset and about 5 % in the kernel's page clearing and
/// freeing (profile `nv2-lbprof-20261107T0612Z`). A buffer comes back when its frame is dropped ([`streams::Body`]) or
/// replaced (`Conn::take`), after the SEAM-08 INV-RPC-19 wipe its frame's kind calls for; the reader receives into a
/// buffer's spare capacity, so only the bytes this packet wrote are ever read, and nothing is zero-filled first.
pub(crate) struct RecvPool {
    free: std::sync::Mutex<Vec<Vec<u8>>>,
}

/// Buffers a pool keeps (the rest are freed). A pool only grows to the frames in flight at once (what a waiting send
/// holds, at most [`RX_QUEUE`], the frames streams hold, one being received), so a session keeps at most this many of its largest
/// frames: about 2 MiB at 61.5 KiB windows, about 13 MiB at 416 KiB ones.
const POOL_MAX: usize = 32;
/// The least capacity a new pooled buffer gets: a full default frame (a 64 KiB body and its header).
const POOL_BUF: usize = HEADER_LEN + 64 * 1024 + 1;
/// The smallest frame received into a pooled buffer. A smaller one (a control frame, a credit, a short answer) gets a
/// buffer of exactly its length, as before: allocating it is cheap, and a queued one never holds a 64 KiB buffer.
const POOL_MIN: usize = 4 * 1024;

#[cfg(test)]
thread_local! {
    /// What the last [`RecvPool::give`] on this thread kept, exactly as it was before `clear` (a copy), so a test reads
    /// what the real hand-over left (removing the wipe from `give` fails it).
    pub(crate) static GIVEN: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

impl RecvPool {
    fn new() -> RecvPool {
        RecvPool {
            free: std::sync::Mutex::new(Vec::with_capacity(POOL_MAX)),
        }
    }

    /// An empty buffer that can take `len` bytes (at most the session's frame bound, which the reader clamps it to). From
    /// [`POOL_MIN`] up it is a pooled one when the pool's last buffer is large enough; else a new one of at least
    /// [`POOL_BUF`]. The slots follow the frames the session actually gets, so a window larger than 64 KiB (a larger
    /// negotiated `TransportPlan.window_size`) is reused too once the pool has grown to it. Under [`POOL_MIN`], a new one
    /// of exactly `len`.
    fn take(&self, len: usize) -> Vec<u8> {
        if len < POOL_MIN {
            return Vec::with_capacity(len);
        }
        match self.free.lock().ok().and_then(|mut f| f.pop()) {
            // a kept buffer holds its last frame's length of zeroes ([`give`](Self::give)); emptied only now, for the
            // reader to receive into its spare capacity
            Some(mut v) if v.capacity() >= len => {
                v.clear();
                v
            }
            // none, or one too small for this frame (it is freed; the larger one replaces it when it comes back)
            _ => Vec::with_capacity(len.max(POOL_BUF)),
        }
    }

    /// Takes back a buffer; one under [`POOL_MIN`], or one over [`POOL_MAX`], is freed. A session's exec streams carry
    /// requests of every principal and namespace (the `ExecPool`), so a buffer is zeroed over its whole length before
    /// it is kept, whatever its frame was: a payload frame (`WindowPosted`, which its `Body` does not wipe) included.
    /// The next frame's reader sees only what its own packet wrote anyway (the reader receives into the spare capacity
    /// of an empty buffer, and this crate reads no byte past a `Vec`'s length); this wipe is the cross-owner clear.
    pub(crate) fn give(&self, mut v: Vec<u8>) {
        if v.capacity() < POOL_MIN {
            return;
        }
        // SEAM-09 INV-TR-05: a buffer that held one stream's bytes is cleared before any other stream can be handed it.
        // The zeroes stay inside the kept buffer's length (it is emptied only by `take`), so they are live data in a
        // pooled buffer, never stores to memory the program has given up, and `kept` can read them back
        clear_for_reuse(v.as_mut_slice());
        #[cfg(test)]
        GIVEN.with(|g| *g.borrow_mut() = Some(v.clone()));
        if let Ok(mut f) = self.free.lock()
            && f.len() < POOL_MAX
        {
            f.push(v);
        }
    }

    /// The bytes of the buffer the pool would hand out next, read in place (a test's view of the pool's own memory,
    /// not a copy `give` made): all zero over its last frame's length when the clear ran.
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn kept(&self) -> Option<Vec<u8>> {
        self.free.lock().ok()?.last().cloned()
    }
}

/// The cross-owner clear of a buffer the pool keeps: every byte of `b` set to zero, the same bytes `zeroize` cleared,
/// with one vectorised fill (`memset`) instead of `zeroize`'s one volatile store per byte. In #1231's GET 1 MiB c32 A/B
/// that byte loop was 20.3 % of the lb's CPU (perf, self time of `give`) and cost 6 % of the throughput. The zeroes
/// cannot be elided as dead stores: the buffer goes on into the pool, where the next frame's reader takes it, and
/// `black_box` keeps the optimiser from assuming otherwise.
fn clear_for_reuse(b: &mut [u8]) {
    b.fill(0);
    std::hint::black_box(&*b);
}

/// The drain's receive timeout after the session is dropped: one second with nothing from storage ends it.
const READ_SLICE: Duration = Duration::from_secs(1);
/// One blocking send attempt on a full socket: no pool thread blocks longer than this at a time.
const SEND_TIMEOUT: Duration = Duration::from_secs(1);
/// A send to a full socket fails only after this long with no progress from storage (XO, 6 November 2026: the 1 s
/// send bound tore sessions down during storage's record syncs, 104 `why="send"` losses in one b1 run). SEAM-08 §3.18
/// gives an exec stream 60 s idle.
const SEND_IDLE: Duration = Duration::from_secs(60);
/// Packets a send waiting on a full socket receives and holds for the session.
const RX_QUEUE: usize = 16;

impl Sock {
    /// Registers the socket with the current runtime's reactor; outside a runtime it is an error, never a panic.
    fn new(s: SeqpacketSocket, buf_len: usize) -> std::io::Result<Sock> {
        use rustix::net::sockopt::{Timeout, set_socket_timeout};
        // the drain after drop reads blocking, one slice at a time; the session's own receives never block
        set_socket_timeout(&s, Timeout::Recv, Some(READ_SLICE))?;
        set_socket_timeout(&s, Timeout::Send, Some(SEND_TIMEOUT))?;
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(std::io::Error::other(
                "the storage session needs a tokio runtime",
            ));
        }
        let sock = Arc::new(s);
        // tokio 1.53 deprecates the safe constructor for lacking I/O safety; its condition (the descriptor stays open
        // and the same while registered) holds by construction: `SockFd` owns a clone of the socket
        #[allow(deprecated)]
        let fd = tokio::io::unix::AsyncFd::with_interest(
            SockFd(Arc::clone(&sock)),
            tokio::io::Interest::READABLE,
        )?;
        Ok(Sock {
            sock,
            fd,
            held: std::sync::Mutex::new(std::collections::VecDeque::with_capacity(RX_QUEUE)),
            done: AtomicBool::new(false),
            want: AtomicUsize::new(buf_len),
            progress: AtomicU64::new(0),
            send_idle: SEND_IDLE,
            pool: Arc::new(RecvPool::new()),
            epoch: Instant::now(),
            poll_until: AtomicU64::new(0),
            poll_window: POLL_WINDOW,
            tail: AtomicBool::new(false),
            tail_window: tail_window(),
            awaiting: AtomicBool::new(false),
            waiting: Arc::clone(&WAITING),
        })
    }

    fn inner(&self) -> &SeqpacketSocket {
        &self.sock
    }

    /// The next receive takes the new size. An exec session agrees up to 1 MiB (SEAM-08 §3.3), and `establish_as`
    /// sizes the buffer for it once Ready; storage sends the lb nothing over 64 KiB anyway (the machine refuses it), so
    /// the first frame never needs the larger buffer.
    fn set_buf_len(&self, n: usize) {
        self.want.store(n, Ordering::Relaxed);
    }

    /// The next event: what a waiting send held first, then the socket; after `Closed` or `Failed`, `Failed`.
    /// While the poll window of a Dispatch is open (until storage's first packet back, at most
    /// [`poll_window`](Self::poll_window)) and at most [`POLL_MAX_WAITING`] sessions of the process wait on storage, it
    /// first spins on the socket ([`spin`](Self::spin)) instead of parking its worker; else, and once the window has
    /// passed with nothing, it waits for readiness. A body-phase tail ([`arm_tail`](Self::arm_tail)) polls the same
    /// way, yielding between tries ([`tail_poll`](Self::tail_poll)); a receive that parks while a tail is still open
    /// (over the bound) leaves [`waiting`](Self::waiting) when the tail's window ends, so a stalled stream never keeps
    /// the count up. Cancel-safe: the awaits are the yield, the readiness wait and the tail's deadline, and a packet
    /// received is returned with no await after it, so a dropped `recv` has consumed nothing.
    async fn recv(&mut self) -> Rx {
        if let Some(ev) = self.held.lock().ok().and_then(|mut h| h.pop_front()) {
            return ev;
        }
        loop {
            if self.done.load(Ordering::Relaxed) {
                return Rx::Failed;
            }
            if self.may_spin() {
                let got = if self.tail.load(Ordering::Relaxed) {
                    self.tail_poll().await
                } else {
                    self.spin()
                };
                if let Some(ev) = got {
                    return ev;
                }
                // the window passed with nothing, or more sessions now wait: wait for readiness, as before
                continue;
            }
            let ready = match self.tail_left() {
                // a tail still open but over the bound: park, and leave the count when its window ends
                Some(left) => tokio::select! {
                    r = self.fd.readable() => r,
                    () = tokio::time::sleep(left) => {
                        self.settle();
                        continue;
                    }
                },
                None => self.fd.readable().await,
            };
            let Ok(mut ready) = ready else {
                self.done.store(true, Ordering::Relaxed);
                return Rx::Failed;
            };
            match self.try_take() {
                Take::Got(ev) => return ev,
                // readiness is cleared only on a receive that found nothing, so no wake-up is lost
                Take::Empty => ready.clear_ready(),
                Take::Retry => {}
            }
        }
    }

    /// One receive without blocking: the packet's own length first (`MSG_PEEK | MSG_TRUNC` consumes nothing), so it is
    /// received into a buffer that takes it, and that buffer is handed over whole: no copy of the frame, and none kept
    /// here (a HELLO_ACK carries the permit key; the consumer wipes its frame, SEAM-08 INV-RPC-19). Over the bound it
    /// is refused as truncated; 0 (EOF) is Closed. A reset does not end receiving, so the frames storage sent before it
    /// closed still arrive after the `Reset` (storage lane, #576).
    fn try_take(&self) -> Take {
        let bound = self.want.load(Ordering::Relaxed).max(1);
        let got = peek_len(&self.sock)
            .and_then(|full| recv_frame(&self.sock, &self.pool, full.clamp(1, bound), bound));
        let ev = match got {
            Ok(p) => {
                // storage is alive and sending: a blocked send keeps waiting (Sock::send)
                self.progress.fetch_add(1, Ordering::Release);
                Rx::Packet(p)
            }
            Err(SeqpacketError::Io(e)) => match e.kind() {
                std::io::ErrorKind::Interrupted => return Take::Retry,
                std::io::ErrorKind::WouldBlock => return Take::Empty,
                std::io::ErrorKind::ConnectionReset => Rx::Reset,
                _ => Rx::Failed,
            },
            // SEAM-08 INV-RPC-28: a frame over the bound is refused, never cut short
            Err(SeqpacketError::Truncated { len }) => Rx::Truncated(len),
            Err(SeqpacketError::Closed) => Rx::Closed,
        };
        if matches!(ev, Rx::Closed | Rx::Failed) {
            self.done.store(true, Ordering::Relaxed);
        }
        // storage answered (or the session ended): this session no longer waits
        self.settle();
        Take::Got(ev)
    }

    /// Spins on the socket (`try_take`, then `spin_loop`) while [`may_spin`](Self::may_spin) holds, until a packet
    /// comes; `None` when it stops holding with nothing (the window passed, or more sessions now wait). It never
    /// yields, so no other worker is woken: the worker's core only stays out of C6.
    fn spin(&self) -> Option<Rx> {
        loop {
            match self.try_take() {
                Take::Got(ev) => return Some(ev),
                Take::Retry => {}
                Take::Empty if self.may_spin() => std::hint::spin_loop(),
                Take::Empty => return None,
            }
        }
    }

    /// How long the open tail has left; `None` with no tail. A tail that passed with nothing leaves the count here:
    /// storage owes nothing yet.
    fn tail_left(&self) -> Option<Duration> {
        if !self.tail.load(Ordering::Relaxed) {
            return None;
        }
        let left = self
            .poll_until
            .load(Ordering::Relaxed)
            .saturating_sub(self.since_epoch());
        if left == 0 {
            self.settle();
            return None;
        }
        Some(Duration::from_nanos(left))
    }

    /// A tail's poll: like [`spin`](Self::spin), but it yields to the runtime between tries, because the packet that
    /// armed the tail woke a request onto this worker (tokio's LIFO slot, which no other worker steals), and that
    /// request must run while the session waits for storage's next packet. Cancel-safe: the only await is the yield.
    async fn tail_poll(&self) -> Option<Rx> {
        loop {
            match self.try_take() {
                Take::Got(ev) => return Some(ev),
                Take::Retry => {}
                Take::Empty if self.may_spin() => tokio::task::yield_now().await,
                Take::Empty => return None,
            }
        }
    }

    /// Whether a receive may spin now: the poll window is open and at most [`POLL_MAX_WAITING`] sessions of the
    /// process wait on storage (checked on every try, so a spin stops as soon as the lb gets busy).
    fn may_spin(&self) -> bool {
        self.polling() && self.waiting.load(Ordering::Relaxed) <= POLL_MAX_WAITING
    }

    /// Storage's packet came (or the session ends): the poll window closes, so the session task goes back to the
    /// runtime and the request it woke runs, and the session leaves [`waiting`](Self::waiting).
    fn settle(&self) {
        self.poll_until.store(0, Ordering::Relaxed);
        self.tail.store(false, Ordering::Relaxed);
        if self.awaiting.swap(false, Ordering::Relaxed) {
            self.waiting.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// While a send waits on a full socket: receives what storage has sent into [`held`](Self::held), up to
    /// [`RX_QUEUE`], so storage (which may itself be waiting to send to the lb) goes on and its progress counts.
    fn hold_ready(&self, ready: &mut tokio::io::unix::AsyncFdReadyGuard<'_, SockFd>) {
        while self.can_hold() {
            match self.try_take() {
                Take::Got(ev) => {
                    if let Ok(mut h) = self.held.lock() {
                        h.push_back(ev);
                    }
                }
                Take::Empty => {
                    ready.clear_ready();
                    return;
                }
                Take::Retry => {}
            }
        }
    }

    /// Whether the poll window is open: storage has sent nothing since a Dispatch at most
    /// [`poll_window`](Self::poll_window) ago.
    fn polling(&self) -> bool {
        self.since_epoch() < self.poll_until.load(Ordering::Relaxed)
    }

    /// After a Dispatch's REQUEST: opens the poll window, and the session waits on storage's answer until a packet
    /// comes.
    fn arm_poll(&self) {
        self.open_window(self.poll_window, false);
    }

    /// After a packet from storage (a stream's window, or its end, after which the client's next request is likely
    /// soon): the window opens again for [`tail_window`](Self::tail_window), as a tail ([`tail_poll`](Self::tail_poll)),
    /// and the session counts in [`waiting`](Self::waiting) until the next packet or until the tail passes, polling or
    /// parked. Nothing when the tail is off, and never over an open Dispatch window (its spin and count stay as they
    /// are).
    fn arm_tail(&self) {
        if self.tail_window.is_zero() || (self.polling() && !self.tail.load(Ordering::Relaxed)) {
            return;
        }
        // a tail over the bound would not poll: arm none, so a busy lb pays one load per packet and no count or timer
        // (ab36: arming every packet at 64 KiB c32 cost 1.5 %)
        if !self.awaiting.load(Ordering::Relaxed)
            && self.waiting.load(Ordering::Relaxed) >= POLL_MAX_WAITING
        {
            return;
        }
        self.open_window(self.tail_window, true);
    }

    fn open_window(&self, window: Duration, tail: bool) {
        let until = self.since_epoch().saturating_add(nanos(window));
        self.tail.store(tail, Ordering::Relaxed);
        self.poll_until.store(until, Ordering::Relaxed);
        if !self.awaiting.swap(true, Ordering::Relaxed) {
            self.waiting.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn since_epoch(&self) -> u64 {
        nanos(self.epoch.elapsed())
    }

    /// Whether a waiting send may receive another packet for the session.
    fn can_hold(&self) -> bool {
        !self.done.load(Ordering::Relaxed)
            && self
                .held
                .lock()
                .map(|h| h.len() < RX_QUEUE)
                .unwrap_or(false)
    }

    /// How many packets have been received from storage so far (fed or still held).
    fn progress(&self) -> u64 {
        self.progress.load(Ordering::Acquire)
    }

    /// Sends one packet. Storage normally has room, so the send is a non-blocking syscall on the session's task. A
    /// round trip through the blocking pool for every frame (two cross-thread wake-ups each) paced a single-stream
    /// PUT at about 45 MiB/s. Only a full socket waits on a pool thread, so no runtime thread ever blocks in `send`.
    ///
    /// A full socket is retried one [`SEND_TIMEOUT`] slice at a time, and the send fails only after
    /// [`send_idle`](Self::send_idle) with no packet from storage: a storage that stalls (a record sync) and then
    /// drains keeps its session, and one that stops altogether is still found out.
    async fn send(&self, packet: impl Into<Outgoing>) -> Result<(), SeqpacketError> {
        let packet = packet.into();
        if packet.try_send_on(&self.sock)? {
            return Ok(());
        }
        let packet = Arc::new(packet);
        let mut seen = self.progress.load(Ordering::Acquire);
        let mut idle_since = Instant::now();
        loop {
            let (s, p) = (Arc::clone(&self.sock), Arc::clone(&packet));
            let mut job = tokio::task::spawn_blocking(move || p.send_on(&s));
            // while the slice runs, receive what storage sends (into `held`), so a storage that waits to send to the
            // lb before it reads goes on, and its packets count as progress
            let sent = loop {
                tokio::select! {
                    r = &mut job => break r,
                    ready = self.fd.readable(), if self.can_hold() => match ready {
                        Ok(mut ready) => self.hold_ready(&mut ready),
                        Err(_) => break (&mut job).await,
                    },
                }
            };
            let sent = sent.unwrap_or_else(|_| {
                Err(SeqpacketError::Io(std::io::Error::other(
                    "the send task did not finish",
                )))
            });
            match sent {
                // the slice ran out with the socket still full
                Err(SeqpacketError::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    let now = self.progress.load(Ordering::Acquire);
                    if now != seen {
                        seen = now;
                        idle_since = Instant::now();
                    } else if idle_since.elapsed() >= self.send_idle {
                        return Err(SeqpacketError::Io(e));
                    }
                }
                other => return other,
            }
        }
    }
}

/// `d` in nanoseconds, saturating.
fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

impl Drop for Sock {
    /// A frame of storage's still queued here when the lb closes would make the kernel report `ECONNRESET` to storage
    /// before the lb's last frame (a SESSION_ERROR or GOAWAY; `Conn::drop` has shut the write side). So one short
    /// thread, holding its own clone of the socket, discards what storage still sends (bounded, [`drain`]) until
    /// storage closes or goes quiet, then drops the socket. The reactor registration ends with this `Sock`.
    fn drop(&mut self) {
        // a session that ends while it waits on storage leaves the process-wide count
        self.settle();
        let sock = Arc::clone(&self.sock);
        // a thread that cannot start leaves the socket to close now (the reset storage may then see is only a cause)
        let _ = std::thread::Builder::new()
            .name("lb-storage-drain".into())
            .spawn(move || drain(&sock));
    }
}

/// Discards at most [`DRAIN_MAX_FRAMES`] packets, each received into no buffer (`MSG_TRUNC`; no byte is copied, so no
/// secret frame is either), blocking one [`READ_SLICE`] at most; stops at EOF, at the first slice with nothing
/// received, or on any error.
fn drain(sock: &SeqpacketSocket) {
    for _ in 0..DRAIN_MAX_FRAMES {
        match rustix::net::recv(sock, &mut [0u8; 0][..], rustix::net::RecvFlags::TRUNC) {
            Ok((_, 0)) => return,
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(_) => return,
        }
    }
}

/// The full length of the next packet, without receiving it or blocking (`MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT` into
/// no buffer; 0 at EOF, `WouldBlock` when nothing is queued).
fn peek_len(sock: &SeqpacketSocket) -> Result<usize, SeqpacketError> {
    let (_, full) = rustix::net::recv(
        sock,
        &mut [0u8; 0][..],
        rustix::net::RecvFlags::PEEK
            | rustix::net::RecvFlags::TRUNC
            | rustix::net::RecvFlags::DONTWAIT,
    )?;
    Ok(full)
}

/// Receives the next packet (`len` bytes by its peeked length, at most `bound`) into a [`RecvPool`] buffer's spare
/// capacity: nothing is zero-filled first, and the buffer's length is what the kernel wrote. The same outcomes as
/// `SeqpacketSocket::recv`: a packet over `bound` is `Truncated` (the kernel consumed it; the bytes received are wiped
/// before the buffer goes back), EOF is `Closed`. It never blocks (`MSG_DONTWAIT`): nothing queued is `WouldBlock`.
fn recv_frame(
    sock: &SeqpacketSocket,
    pool: &RecvPool,
    len: usize,
    bound: usize,
) -> Result<Zeroizing<Vec<u8>>, SeqpacketError> {
    let mut v = pool.take(len);
    // MSG_TRUNC makes the kernel report the packet's full length, so an oversized packet is detected
    let got = rustix::net::recv(
        sock,
        rustix::buffer::spare_capacity(&mut v),
        rustix::net::RecvFlags::TRUNC | rustix::net::RecvFlags::DONTWAIT,
    );
    match got {
        Ok((_, full)) if full > bound => {
            v.as_mut_slice().zeroize();
            pool.give(v);
            Err(SeqpacketError::Truncated { len: full })
        }
        Ok((_, 0)) => {
            pool.give(v);
            Err(SeqpacketError::Closed)
        }
        Ok(_) => Ok(Zeroizing::new(v)),
        Err(e) => {
            pool.give(v);
            Err(e.into())
        }
    }
}

/// What a storage session carries, which sets the `max_frame_body` the lb offers for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionKind {
    /// An exec session (it may also carry META when it is the only session).
    Exec,
    /// A META-only session.
    #[cfg_attr(
        not(feature = "provider-cp-021"),
        allow(
            dead_code,
            reason = "META-only sessions serve the S3 front end; CP-021 builds only"
        )
    )]
    Meta,
}

impl SessionKind {
    /// The lb's `max_frame_body` offer: the hard cap on an exec session, so a 10,000-part CompleteMultipartUpload fits
    /// in one REQUEST (SEAM-08 §3.3, clarified in place at 1.0, 7 November 2026); on a META-only session, which never
    /// carries one, (S4.7) `nv_stx_rpc::exec::POLICY_STATE_BODY_MAX` (128 KiB), so a `PolicyStateAnswer` carrying a
    /// 60 KiB folder descriptor fits one frame; every other frame on it stays within 64 KiB (the machine holds each
    /// RESPONSE to its stream's `exec::response_body_max` from the header, and every other frame to
    /// `body_within_bound`).
    fn max_frame_body(self) -> u32 {
        match self {
            SessionKind::Exec => HARD_MAX_FRAME_BODY,
            SessionKind::Meta => nv_stx_rpc::exec::POLICY_STATE_BODY_MAX,
        }
    }
}

/// The AF_UNIX offer of [`local_hello_for`]: bit 19 as the relay knob says; no bit 14 (no producer appends).
#[cfg(test)]
pub(crate) fn local_hello(kind: SessionKind) -> Option<LocalHello> {
    local_hello_for(kind, relay::offered(), false)
}

/// The lb's own HELLO offer for a `kind` session, fixed in code (agreed with storage, #576): `CORE_V1` required, and
/// only it, so a storage build without one of the other bits still forms a session; supported `CORE_V1`,
/// `TRANSPORT_LOCAL_OWNED`, `PERMIT_SHA256` and `META_POLICY_STATE`. Bit 19 is offered on an exec session only when
/// `relay` (S5.6-3a: never on a `storage.rpc` TCP session). (S4.20) Bit 14 `meta.meter-checkpoint` is offered only when
/// `meter` (a producer that appends: [`Inputs::with_meter_checkpoint`]), on every session kind, since any session may
/// carry META.
fn local_hello_for(kind: SessionKind, relay: bool, meter: bool) -> Option<LocalHello> {
    let mut supported = FeatureSet::EMPTY
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256)
        .with(Feature::META_POLICY_STATE)
        // S4.6 slice 3b: a versions-mode ListObjects is sent only on a session that negotiated bit 21
        .with(Feature::META_LIST_VERSIONS)
        // S4.7 task 3: a pinned ResolveRead is sent only on a session that negotiated bit 24; without it a
        // ReadPolicyState owner answer is treated as unknown (meta::MetaClient::read_policy_state)
        .with(Feature::META_RESOLVE_PIN)
        // S4.6 slice 3c: a DELETE naming a version is sent only on a session that negotiated bit 22
        .with(Feature::EXEC_DELETE_VERSION)
        // S4.6 Object Lock slice 2: a lock-enabled CreateBucket and bucket ops 8/9 are sent only on a session that
        // negotiated bit 23; on any other the lb answers 501 itself (pipeline::create_bucket)
        .with(Feature::EXEC_OBJECT_LOCK_CONFIG)
        // S4.7 folder ACL slice B: a pinned PutTarget is sent only on a session that negotiated bit 25; a folder
        // decision that needs a pin is refused on any other (pipeline::exec `ExecClient::begin_put`)
        .with(Feature::EXEC_PUT_PIN)
        // S3 If-None-Match: a PutTarget or CompleteTarget with if_none_match_any is sent only on a session that
        // negotiated bit 26; on any other the request is refused 501 S3_HEADER_UNSUPPORTED, as before (pipeline::exec)
        .with(Feature::EXEC_PUT_IF_NONE_MATCH)
        // §3.3: a Complete part list over the session's request cap continues in CompleteParts EVENTs
        .with(Feature::EXEC_COMPLETE_CONTINUATION)
        // §3.14 rule 14: an unsigned PutObject's permit digest may be CRC-32C (alg 2) once storage offers it too
        .with(Feature::PERMIT_CRC32C)
        // OD-RPC-15 (b): with storage offering bit 12 too, a Dispatch reserves its own credit (no ReserveCredits trip)
        .with(Feature::EXEC_RESERVE_INLINE);
    // operator q44 R-E: an exec session offers bit 19 unless NVSTX_IPC_RELAY=0, and binds its GET relay pool after Ready
    if kind == SessionKind::Exec && relay {
        supported = supported.with(Feature::TRANSPORT_LOCAL_RELAY);
    }
    // D36 (c): an exec session posts a PutObject's first windows with its Dispatch when storage offers bit 20 and a cap
    if kind == SessionKind::Exec {
        supported = supported.with(Feature::EXEC_EARLY_WINDOWS);
    }
    // SEAM-08 INV-RPC-05: (S4.20) the one C2 write is sent only on a session that negotiated bit 14, offered only by an
    // lb whose producer appends
    if meter {
        supported = supported.with(Feature::META_METER_CHECKPOINT);
    }
    let required = FeatureSet::EMPTY.with(Feature::CORE_V1);
    Some(LocalHello {
        role: ServiceRole::Lb,
        versions: Versions {
            major_min: 1,
            major_max: 1,
            minor: 0,
        },
        offer: Offer::new(supported, required).ok()?,
        limits: Limits {
            max_frame_body: kind.max_frame_body(),
            max_streams: MAX_STREAMS,
            initial_event_credits: INITIAL_EVENT_CREDITS,
        },
    })
}

/// The identity's clock as Unix milliseconds and webpki time: in a bed build the system clock (SEAM-13 §3.15a "Bed-only
/// exception, time at HELLO_ACK"), for a product identity SEAM-06 trusted time (P8).
fn identity_clock(me: &Identity) -> Result<(u64, UnixTime), SessionError> {
    // SEAM-13 INV-ID-56: the system clock stands in for SEAM-06 TrustedTime only in a bed build, named in the log
    (me.clock)().ok_or(SessionError::Local("clock"))
}

/// Storage, as verified at HELLO_ACK.
struct VerifiedStorage {
    /// The DER SPKI of its leaf, for its proof.
    spki: Vec<u8>,
    /// Its transcript endpoint: node and role from the verified decision, instance generation from its HELLO.
    endpoint: Endpoint,
    /// Its decision's id and generation, for the log.
    admission_id: [u8; 16],
    admission_generation: u64,
    not_after_ms: u64,
    /// Key 39 of its verified decision (S5.6-3a slice 1c): the instance it admits, if any.
    decision_instance: Option<[u8; 16]>,
    /// What the lb's capability issuer needs of its holder (P5-3d-3), all verified here.
    facts: StorageFacts,
    /// (WP-D3-17 L2b) The verified decision, for the per-Dispatch revocation check ([`PeerGate`]).
    decision: nv_stx_identity::decision::AdmissionDecision,
}

/// Storage as the session verified it at HELLO_ACK, kept on [`Ready`] for P5-3d-3's capability holder (SEAM-14 §3.15:
/// the holder's `InstanceRef`, `AdmissionRef` and the inputs of `device_context_digest`). The decision's values come
/// from the verified decision (§3.10 keys 7, 30 and 33), never from the HELLO_ACK message; the `AdmissionRef` is the
/// HELLO_ACK's only after it was checked to name that decision. On a Unix session the `InstanceRef` is the HELLO_ACK's:
/// storage's proof binds only its instance generation (in the transcript's acceptor endpoint), not `InstanceRef.id`
/// (#652 review, nv-stx7). On a TCP session (S5.6-3a slice 1c) its id is the verified decision's key 39, which the
/// HELLO_ACK's must equal ([`bind_decision_instance`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StorageFacts {
    /// Storage's instance: over TCP the decision's key 39; over a Unix socket its validated HELLO_ACK's.
    pub(crate) instance: InstanceRef,
    /// Storage's `admission_ref`, equal to its verified decision (id, generation, node) and role `Storage`.
    pub(crate) admission_ref: AdmissionRef,
    /// Key 7 of storage's verified decision.
    pub(crate) node_id: NodeId,
    /// Key 30 of storage's verified decision: the device decision's `AdmissionId`.
    pub(crate) device_admission: AdmissionId,
    /// Key 33 of storage's verified decision.
    pub(crate) service_key_spki_sha256: [u8; 32],
    /// (D36 (c)) Storage's HELLO `max_early_windows` (validated: at most `MAX_EARLY_WINDOWS`); used only with bit 20
    /// negotiated.
    pub(crate) early_cap: u32,
}

/// A refusal of storage's identity: the rule and the SEAM-13 code.
type IdRefusal = (&'static str, ErrorCode);

fn registered(code: IdCode) -> ErrorCode {
    // SEAM-20 INV-ERR-02: the SEAM-13 code as registered (schemas/errors/id.v1.toml), never a literal
    registry::lookup_name(code.as_str())
        .map(registry::CodeEntry::code)
        .unwrap_or(err::ERR_INTERNAL)
}

/// SEAM-13 §3.15 checks 1 and 5's decision half on storage's credentials, on `me`'s peer trust (the bed's signers file
/// or the product bundle's admission members): the chain to `anchors` (serverAuth), and the decision under the peer
/// trust at `now_ms`, bound to that leaf. Gives the leaf's DER SPKI and the verified decision; first failure wins.
fn verify_storage_credentials(
    me: &Identity,
    anchors: &[TrustAnchor<'_>],
    feed: Option<&LbFeed>,
    service_cert_chain: &[Vec<u8>],
    admission_result: &[u8],
    now: (u64, UnixTime),
) -> Result<(Vec<u8>, VerifiedDecision), IdRefusal> {
    // SEAM-08 INV-RPC-18: a local session authenticates the peer's service identity
    let chain: Vec<CertificateDer<'_>> = service_cert_chain
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    // SEAM-13 INV-ID-57: storage's chain verifies to the lb's own trust bundle through SEAM-13's one check (§3.15a
    // "Symmetric bed checks" item 1: checks 1-2, serverAuth for the acceptor's leaf), the check storage runs on the lb's;
    // every failure, an expired certificate included, is ID_CERT_CHAIN_INVALID
    let leaf = cert::verify_chain_to_bundle(&chain, anchors, now.1, KeyUsage::server_auth())
        .map_err(|c| {
            (
                "storage's certificate chain does not verify to the trust bundle (serverAuth, validity)",
                registered(c),
            )
        })?;
    let spki = peer_binding::leaf_spki(leaf.as_ref()).ok_or((
        "storage's leaf certificate does not parse",
        registered(IdCode::CertChainInvalid),
    ))?;
    let members = me.peers.member_keys();
    // SEAM-13 INV-ID-56: no per-decision callback; with `[identity.feed]` (WP-D3-17 L2b) the feed's applied entries
    // apply below; a product feed is not enabled yet (P3a)
    let never = |_: &[u8; 16], _: u64| false;
    let ctx = VerifyContext {
        trust_domain: &me.peers.trust_domain,
        cluster_id: me.peers.cluster_id,
        audience: PEER_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms: now.0,
        member_keys: &members,
        // SEAM-13 INV-ID-17: outside a dev-* domain a development decision is refused (the bed's is always dev-*)
        require_production: me.peers.require_production,
        is_revoked: &never,
        // SEAM-13 INV-ID-08: storage's decision must bind the key of the leaf it presented
        presented_spki_sha256: peer_binding::leaf_spki_sha256(leaf.as_ref()),
    };
    // SEAM-13 INV-ID-10: (WP-D3-17 L2b) every entry the feed applied refuses (ID_ADMISSION_REVOKED), whatever the feed's
    // age; a stale feed is the watch's alert, never a refusal
    let v = match feed {
        None => verify_decision(admission_result, &ctx),
        Some(f) => f
            .client
            .with_view(|view| view.verify_decision(admission_result, &ctx)),
    }
    .map_err(|e| (crate::admission::decision_rule(e), registered(e.code())))?;
    drop(members);
    // SEAM-08 INV-RPC-18: the peer's admitted role (decision key 31) is Storage
    if !v
        .decision
        .service
        .as_ref()
        .is_some_and(|s| s.role == u64::from(ServiceRole::Storage.code()))
    {
        return Err((
            "storage's decision does not admit the storage role",
            id_codes::ID_ROLE_MISMATCH,
        ));
    }
    Ok((spki, v))
}

/// SEAM-13 §3.15 checks 1 and 5 (with §3.15a's bed context) on storage's HELLO_ACK, first failure wins.
fn verify_storage(
    ack: &ValidHelloAck,
    me: &Identity,
    anchors: &[TrustAnchor<'_>],
    feed: Option<&LbFeed>,
    now: (u64, UnixTime),
) -> Result<VerifiedStorage, IdRefusal> {
    verify_storage_with(ack, &ack.hello.service_cert_chain, me, anchors, feed, now)
}

/// S5.6-3a: over mTLS storage's TLS leaf must name, in its identity URI, the node of its verified decision and, in its
/// admission URI, that decision's admission (the admitted record names the node; no configuration does).
fn mtls_names_decision(chain: &[Vec<u8>], s: &VerifiedStorage) -> Result<(), IdRefusal> {
    let refused = (
        "storage's TLS leaf does not name the node and admission of its decision",
        registered(IdCode::AdmissionMissing),
    );
    let leaf = chain.first().ok_or(refused)?;
    let uri = nv_stx_identity::names::svc_uri_of(leaf).map_err(|_| refused)?;
    let admission = nv_stx_identity::names::admission_uri_of(leaf).map_err(|_| refused)?;
    if uri.node().as_bytes() != &s.endpoint.node_id
        || uri.role() != ServiceRole::Storage
        || admission.as_bytes() != &s.admission_id
    {
        return Err(refused);
    }
    Ok(())
}

/// S5.6-3a slice 1c (SEAM-13 decision key 39; nv-stx7's terms, XO ruling of 13 November 2026), on a TCP session only,
/// after the kind-2 verify: storage's verified decision must admit an instance, the HELLO_ACK's `instance.id` must be
/// that instance, and the session routes by the decision's value, never by the one the peer asserts. Key absent:
/// `ID_ADMISSION_MISSING`; another instance (a node asserting another node's instance): `ID_ROLE_MISMATCH`.
fn bind_decision_instance(mut s: VerifiedStorage) -> Result<VerifiedStorage, IdRefusal> {
    let Some(admitted) = s.decision_instance else {
        return Err((
            "storage's decision admits no instance (key 39), required over TCP",
            registered(IdCode::AdmissionMissing),
        ));
    };
    if s.facts.instance.id.as_bytes() != &admitted {
        return Err((
            "storage's HELLO_ACK instance is not the instance its decision admits",
            id_codes::ID_ROLE_MISMATCH,
        ));
    }
    // SEAM-13 INV-ID-55: the routed instance comes from the verified decision, never from the message
    s.facts.instance.id = nv_stx_types::id::InstanceId::from_bytes(admitted).map_err(|_| {
        (
            "storage's decision names no instance",
            registered(IdCode::AdmissionMissing),
        )
    })?;
    Ok(s)
}

/// [`verify_storage`] over `chain`: the HELLO_ACK's (a Unix session) or the TLS session's (mTLS).
fn verify_storage_with(
    ack: &ValidHelloAck,
    chain: &[Vec<u8>],
    me: &Identity,
    anchors: &[TrustAnchor<'_>],
    feed: Option<&LbFeed>,
    now: (u64, UnixTime),
) -> Result<VerifiedStorage, IdRefusal> {
    let h = &ack.hello;
    // SEAM-13 INV-ID-56: both sides of a session run on one bundle generation (the bed's 1, or the product bundle's);
    // the chain below is judged against that bundle only, so another generation is refused, never taken from the
    // message
    if h.trust_bundle_generation.get() != me.bundle_generation {
        return Err((
            "storage's trust_bundle_generation is not the lb's",
            registered(IdCode::CertChainInvalid),
        ));
    }
    let (spki, v) = verify_storage_credentials(me, anchors, feed, chain, &h.admission_result, now)?;
    let svc = v.decision.service.as_ref().ok_or((
        "storage's decision is not a service decision",
        registered(IdCode::AdmissionMissing),
    ))?;
    // SEAM-08 INV-RPC-18: the peer's admitted role (decision key 31) is Storage, as its HELLO says
    if h.role != ServiceRole::Storage || svc.role != u64::from(ServiceRole::Storage.code()) {
        // nv-stx-identity's IdCode has no ID_ROLE_MISMATCH variant; the registered SEAM-13 code is used directly
        return Err((
            "storage's decision does not admit the storage role",
            id_codes::ID_ROLE_MISMATCH,
        ));
    }
    let c = &v.decision.common;
    let r = &h.admission_ref;
    // SEAM-13 INV-ID-08: the HELLO admission_ref names that decision (§3.15 check 5)
    if r.admission.as_bytes() != &c.admission_id
        || r.generation.get() != c.generation
        || r.service.node.as_bytes() != &c.node_id
    {
        return Err((
            "storage's admission_ref does not name its decision",
            registered(IdCode::AdmissionMissing),
        ));
    }
    // SEAM-13 INV-ID-55: the capability holder's facts come from the verified decision (keys 7, 30, 33), never from
    // the message; a decision whose node or device admission is not a SEAM-02 id names no holder
    let node_id = NodeId::from_bytes(c.node_id).map_err(|_| {
        (
            "storage's decision names no node",
            registered(IdCode::AdmissionMissing),
        )
    })?;
    let device_admission = AdmissionId::from_bytes(svc.device_decision.0).map_err(|_| {
        (
            "storage's decision names no device admission",
            registered(IdCode::AdmissionMissing),
        )
    })?;
    let facts = StorageFacts {
        instance: h.instance,
        admission_ref: *r,
        node_id,
        device_admission,
        service_key_spki_sha256: svc.service_key_spki_sha256,
        early_cap: h.max_early_windows,
    };
    Ok(VerifiedStorage {
        facts,
        spki,
        // SEAM-13 INV-ID-55: the acceptor endpoint comes from the verified decision, never from the unverified HELLO
        endpoint: Endpoint {
            node_id: c.node_id,
            role: ServiceRole::Storage.code(),
            instance_generation: h.instance.generation.get(),
        },
        admission_id: c.admission_id,
        admission_generation: c.generation,
        not_after_ms: c.not_after_ms,
        decision_instance: svc.instance_id,
        decision: v.decision.clone(),
    })
}

/// The `SO_PEERCRED` rule ([`PeerRule`]); returns the peer's pid as `u32`.
///
/// - The bed's (XO D-R3): storage runs as this process's own, mapped uid, decided by SEAM-13's one owner rule
///   ([`proc_ids::owner_rule`], INV-ID-58) with the peer's uid as the owner.
/// - A product build's: storage runs as the `nvstx-storage` account, decided by nv-stx-net's allow-list rule
///   ([`proc_ids::peer_uid_allowed`]) with that one uid, and never as this process's own uid.
fn check_peer(cred: PeerCred, uids: UidView, rule: PeerRule) -> Result<u32, SessionError> {
    let ids =
        uids("storage peer").map_err(|_| SessionError::PeerCred("this process's uid view"))?;
    match rule {
        #[cfg(feature = "bed-file-identity")]
        PeerRule::SameUid => {
            // SEAM-09 OD-TR-05: bed-only deviation (XO D-R3): lb and storage run as one uid, not distinct service
            // uids; an unmapped uid cannot be told apart from any other, so it admits no peer (fail closed)
            // SEAM-13 INV-ID-58: the one owner rule, with the peer's SO_PEERCRED uid as the owner, the unmapped
            // refusal first
            match proc_ids::owner_rule(cred.uid, ids) {
                Ok(()) => {}
                Err(OwnerRefusal::NotOwner) => {
                    return Err(SessionError::PeerUid { peer: cred.uid });
                }
                Err(_) => {
                    return Err(SessionError::PeerCred(
                        "this process's uid is unmapped; the peer cannot be told apart",
                    ));
                }
            }
        }
        #[cfg(not(feature = "bed-file-identity"))]
        PeerRule::Account { uid } => {
            // SEAM-09 OD-TR-05: SO_PEERCRED and distinct service uids: the lb's own uid is never storage's, even when
            // the account lookup names it
            if cred.uid == ids.euid {
                return Err(SessionError::PeerUid { peer: cred.uid });
            }
            // the unmapped refusals first: this process's uid, then the peer's (an unmapped peer names no account)
            match proc_ids::peer_uid_allowed(cred.uid, &[uid], ids) {
                Ok(()) => {}
                Err(proc_ids::PeerRefusal::Unmapped) => {
                    return Err(SessionError::PeerCred(
                        "this process's uid is unmapped; the peer cannot be told apart",
                    ));
                }
                Err(_) => return Err(SessionError::PeerUid { peer: cred.uid }),
            }
        }
    }
    u32::try_from(cred.pid).map_err(|_| SessionError::PeerCred("the peer's pid"))
}

/// The transport one session runs over (S5.6-3a): the `rpc.sock` packets ([`Sock`], unchanged) or a `storage.rpc`
/// TLS stream cut into frames ([`tls::TlsSock`]). Each method is the one the session called on [`Sock`].
enum Link {
    Seq(Sock),
    Tls(tls::TlsSock),
}

impl From<Sock> for Link {
    fn from(s: Sock) -> Link {
        Link::Seq(s)
    }
}

impl Link {
    async fn recv(&mut self) -> Rx {
        match self {
            Link::Seq(s) => s.recv().await,
            Link::Tls(t) => t.recv().await,
        }
    }

    async fn send(&self, packet: impl Into<Outgoing>) -> Result<(), SeqpacketError> {
        match self {
            Link::Seq(s) => s.send(packet).await,
            Link::Tls(t) => t.send(packet).await,
        }
    }

    fn set_buf_len(&self, n: usize) {
        match self {
            Link::Seq(s) => s.set_buf_len(n),
            Link::Tls(t) => t.set_buf_len(n),
        }
    }

    /// [`Sock::arm_poll`]; a TLS session's reader task already waits on the socket, so it has no window to open.
    fn arm_poll(&self) {
        if let Link::Seq(s) = self {
            s.arm_poll();
        }
    }

    /// [`Sock::arm_tail`]; nothing on a TLS session, as [`Link::arm_poll`].
    fn arm_tail(&self) {
        if let Link::Seq(s) = self {
            s.arm_tail();
        }
    }

    fn progress(&self) -> u64 {
        match self {
            Link::Seq(s) => s.progress(),
            Link::Tls(t) => t.progress(),
        }
    }

    fn pool(&self) -> &Arc<RecvPool> {
        match self {
            Link::Seq(s) => &s.pool,
            Link::Tls(t) => t.pool(),
        }
    }

    /// The `storage.rpc` session, if this is one.
    fn tls(&self) -> Option<&tls::TlsSock> {
        match self {
            Link::Seq(_) => None,
            Link::Tls(t) => Some(t),
        }
    }

    /// The `rpc.sock` session's socket, if this is one (the relay pool's fd travels only over AF_UNIX).
    fn seq(&self) -> Option<&Sock> {
        match self {
            Link::Seq(s) => Some(s),
            Link::Tls(_) => None,
        }
    }
}

/// One connection's session state.
struct Conn {
    sock: Link,
    session: Session,
    started: Instant,
    /// The frame being processed (wiped after use, and when replaced or dropped).
    buf: Zeroizing<Vec<u8>>,
    /// Streams the machine handed back since the stream task last looked (SEAM-08 §3.22: after a received GOAWAY, or
    /// when the drain budget or a SESSION_ERROR ended them); the stream task fails each one's caller.
    ended: Vec<(u64, streams::Ending)>,
    /// The largest frame body the kernel takes in one packet on this socket ([`send_cap`]).
    send_cap: u32,
}

/// Raises the socket's send buffer so one packet can carry a `max_frame_body` frame (an exec session: a 10,000-part
/// CompleteMultipartUpload, SEAM-08 §3.3), and returns the largest frame body the kernel then takes in one packet.
/// An AF_UNIX SOCK_SEQPACKET packet is refused (EMSGSIZE) above `SO_SNDBUF` − 32 bytes, and `SO_SNDBUF` is capped by
/// the host's `net.core.wmem_max` (doubled), which the lb never changes: on a stock host (212,992) a packet is at most
/// 425,952 bytes, measured 7 November 2026. A META session keeps the default buffer (212,960 bytes a packet).
fn send_cap(s: &SeqpacketSocket, kind: SessionKind) -> u32 {
    use rustix::net::sockopt::{set_socket_send_buffer_size, socket_send_buffer_size};
    #[cfg(test)]
    if let Some(v) = harness::SNDBUF_SET.with(std::cell::Cell::get) {
        // a test stands in for a host whose wmem_max stops the raise: the buffer is set to `v` (the kernel doubles it)
        let _ = set_socket_send_buffer_size(s, v);
        let granted = socket_send_buffer_size(s).unwrap_or(0);
        let body = granted
            .saturating_sub(UNIX_PACKET_OVERHEAD)
            .saturating_sub(HEADER_LEN);
        return u32::try_from(body).unwrap_or(u32::MAX);
    }
    if kind == SessionKind::Exec {
        let want = HEADER_LEN.saturating_add(usize::try_from(HARD_MAX_FRAME_BODY).unwrap_or(0));
        // the kernel caps it at wmem_max; what it granted is read back below
        let _ = set_socket_send_buffer_size(s, want.saturating_add(UNIX_PACKET_OVERHEAD));
    }
    let granted = socket_send_buffer_size(s).unwrap_or(0);
    let body = granted
        .saturating_sub(UNIX_PACKET_OVERHEAD)
        .saturating_sub(HEADER_LEN);
    u32::try_from(body).unwrap_or(u32::MAX)
}

/// The bytes of `SO_SNDBUF` an AF_UNIX datagram cannot use (Linux `unix_dgram_sendmsg`: a packet over `sk_sndbuf` − 32
/// is EMSGSIZE; 212,961 refused and 212,960 taken at the default 212,992, measured on the fleet box).
const UNIX_PACKET_OVERHEAD: usize = 32;

/// One byte over a full frame at `limits` (the helper refuses a larger packet as truncated).
fn buffer_len(limits: DecodeLimits) -> usize {
    HEADER_LEN
        .saturating_add(usize::try_from(limits.body_bound()).unwrap_or(0))
        .saturating_add(1)
}

impl Conn {
    fn new(sock: impl Into<Link>, session: Session) -> Conn {
        Conn {
            sock: sock.into(),
            session,
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            ended: Vec::new(),
            // set from the socket by `establish_as`; until then no bound beyond the session's own
            send_cap: u32::MAX,
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The largest frame body this session sends: the agreed `max_frame_body` (PRE_HELLO's before Ready) and the
    /// kernel's one-packet bound ([`send_cap`]), whichever is lower.
    fn request_cap(&self) -> u32 {
        self.session.decode_limits().body_bound().min(self.send_cap)
    }

    /// Sizes the reader's receive buffer for the machine's current limits (PRE_HELLO before Ready), plus one byte.
    fn size_buffer(&mut self) {
        self.sock
            .set_buf_len(buffer_len(self.session.decode_limits()));
    }

    /// Makes `p` the current frame. The previous frame's bytes are wiped (SEAM-08 INV-RPC-19) and its buffer goes back
    /// to the reader's [`RecvPool`]; a frame routed to its stream left an empty buffer here, and its `Body` returns it.
    fn replace_buf(&mut self, p: Zeroizing<Vec<u8>>) {
        let mut old = std::mem::replace(&mut self.buf, p);
        let mut v = std::mem::take(&mut *old);
        v.as_mut_slice().zeroize();
        self.sock.pool().give(v);
    }

    /// Wipes the first `n` bytes of the receive buffer (SEAM-08 INV-RPC-19; the owed META-4 A2).
    fn wipe(&mut self, n: usize) {
        if let Some(b) = self.buf.get_mut(..n) {
            b.zeroize();
        }
    }

    fn body(&self, n: usize) -> &[u8] {
        self.buf.get(HEADER_LEN..n).unwrap_or_default()
    }

    async fn send_frame(&self, header: &FrameHeader, body: &[u8]) -> Result<(), SessionError> {
        self.send_packet(Outgoing::frame(header, body, false)).await
    }

    /// An EVENT of the lb's: the packet takes its body's class (a PUT window's is plain, every other wiped).
    async fn send_event_frame(
        &self,
        header: &FrameHeader,
        body: &streams::EventBody,
    ) -> Result<(), SessionError> {
        self.send_packet(Outgoing::event(header, body)).await
    }

    async fn send_packet(&self, packet: Outgoing) -> Result<(), SessionError> {
        self.sock
            .send(packet)
            .await
            .map_err(|_| SessionError::Transport("send"))
    }

    /// A SESSION_ERROR after the machine has closed (it then builds none): without the operator fields (SEAM-20
    /// INV-ERR-05), best effort.
    async fn send_session_error(&self, status: RpcStatus, error: &NvStxError) {
        let mut wire = error.to_status();
        // SEAM-20 INV-ERR-05: operator detail never reaches a lower-trust audience
        wire.guard.clear();
        wire.origin.clear();
        wire.vendor.clear();
        let body = proto::SessionError {
            status: status.to_wire(),
            error: Some(wire.into()),
        }
        .encode_to_vec();
        let Ok(len) = u32::try_from(body.len()) else {
            return;
        };
        if let Ok(h) = FrameHeader::new(FrameType::SessionError, 0, 0, len, DecodeLimits::PRE_HELLO)
        {
            let _ = self.send_frame(&h, &body).await;
        }
    }

    /// Ends the session with the machine's SESSION_ERROR (`[Send, Close]`) and returns `e`.
    async fn refuse(
        &mut self,
        status: RpcStatus,
        code: ErrorCode,
        e: SessionError,
    ) -> SessionError {
        let actions = self
            .session
            .session_error(status, &NvStxError::builder(code).build());
        for a in actions {
            if let Action::Send { header, body } = a {
                let _ = self.send_frame(&header, &body).await;
            }
        }
        e
    }

    async fn refuse_identity(&mut self, (rule, code): IdRefusal) -> SessionError {
        self.refuse(
            RpcStatus::Failed,
            code,
            SessionError::Identity { rule, code },
        )
        .await
    }

    async fn refuse_hello(&mut self, e: hello::HelloError) -> SessionError {
        let status = e.status();
        let code = session_error_for(status).code();
        self.refuse(
            status,
            code,
            SessionError::Protocol {
                status,
                rule: e.name(),
            },
        )
        .await
    }

    /// Executes the machine's actions; the first that ends the session is returned as its error.
    async fn run_actions(&mut self, actions: Vec<Action>) -> Result<(), SessionError> {
        for a in actions {
            match a {
                Action::Send { header, body } => self.send_frame(&header, &body).await?,
                Action::Close { status } => {
                    return Err(match status {
                        RpcStatus::Ok => SessionError::Drained,
                        RpcStatus::DeadlineExceeded => {
                            self.send_session_error(status, &session_error_for(status))
                                .await;
                            SessionError::Timeout
                        }
                        _ => {
                            self.send_session_error(status, &session_error_for(status))
                                .await;
                            SessionError::Protocol {
                                status,
                                rule: "the session machine closed the session",
                            }
                        }
                    });
                }
                Action::PeerError { status, error } => {
                    return Err(SessionError::Peer {
                        status,
                        code: error.code,
                        wire_code: error.wire_code,
                    });
                }
                // The machine hands these streams back (SEAM-08 §3.22); the stream task fails each one's caller (a META
                // call fails; P5-3d-3/-4 reselect or reconcile)
                Action::Unprocessed(ids) => self
                    .ended
                    .extend(ids.into_iter().map(|id| (id, streams::Ending::Unprocessed))),
                Action::Abandoned(ids) => self
                    .ended
                    .extend(ids.into_iter().map(|id| (id, streams::Ending::Abandoned))),
            }
        }
        Ok(())
    }

    /// Waits for one frame, running the session timer on every tick. A receive error ends the session; a reset is
    /// classified only after the frames still buffered have been fed to the machine ([`Conn::drain_after_reset`]).
    async fn recv_frame(&mut self) -> Result<(FrameHeader, usize), SessionError> {
        loop {
            let got = tokio::select! {
                r = self.sock.recv() => Some(r),
                () = tokio::time::sleep(TICK) => None,
            };
            let Some(got) = got else {
                let actions = self.session.poll(self.now());
                self.run_actions(actions).await?;
                continue;
            };
            return self.take(got).await;
        }
    }

    /// One received event, after the wait: a packet becomes the current frame (its header decoded at the session's
    /// limits); a truncated packet, EOF, a reset or a failed reader ends the session. Split from the wait so the stream
    /// task can select on [`Sock::recv`] (cancel-safe) and run this step to completion.
    async fn take(&mut self, got: Rx) -> Result<(FrameHeader, usize), SessionError> {
        let n = match got {
            Rx::Packet(p) => {
                // the previous frame's copy is wiped as it is replaced
                self.replace_buf(p);
                self.buf.len()
            }
            Rx::Truncated(len) => {
                // SEAM-08 INV-RPC-28: a frame over the bound; the kernel consumed it, so the session is over
                self.send_session_error(
                    RpcStatus::ProtocolViolation,
                    &session_error_for(RpcStatus::ProtocolViolation),
                )
                .await;
                return Err(SessionError::Truncated { len });
            }
            Rx::Closed => return Err(SessionError::Closed),
            Rx::Reset => return Err(self.drain_after_reset().await),
            Rx::Failed => return Err(SessionError::Transport("recv")),
        };
        let limits = self.session.decode_limits();
        let decoded =
            frame::decode_datagram(self.buf.get(..n).unwrap_or_default(), limits).map(|(h, _)| h);
        match decoded {
            Ok(h) => Ok((h, n)),
            Err(e) => {
                self.wipe(n);
                let status = match e.disposition() {
                    Disposition::SessionError(st) => {
                        self.send_session_error(st, &session_error_for(st)).await;
                        st
                    }
                    Disposition::CloseSilently => RpcStatus::ProtocolViolation,
                };
                Err(SessionError::Protocol {
                    status,
                    rule: "a frame that does not decode",
                })
            }
        }
    }

    /// After `ECONNRESET`: Linux reports the reset to the side that still had frames unread by its peer, and it does
    /// so before the frames the peer sent first. Read on until EOF and feed each buffered frame to the machine, so a
    /// SESSION_ERROR storage sent before it closed is the reported cause (storage lane, #576).
    async fn drain_after_reset(&mut self) -> SessionError {
        for _ in 0..DRAIN_MAX_FRAMES {
            let got = tokio::time::timeout(DRAIN_WAIT, self.sock.recv()).await;
            let n = match got {
                Ok(Rx::Packet(p)) => {
                    self.replace_buf(p);
                    self.buf.len()
                }
                Ok(Rx::Reset) => continue,
                _ => break,
            };
            let limits = self.session.decode_limits();
            let decoded = frame::decode_datagram(self.buf.get(..n).unwrap_or_default(), limits)
                .map(|(h, _)| h);
            if let Ok(h) = decoded {
                let now = self.now();
                let body = self.buf.get(HEADER_LEN..n).unwrap_or_default();
                let actions = self.session.on_frame(h, body, now);
                for a in actions {
                    if let Action::PeerError { status, error } = a {
                        self.wipe(n);
                        return SessionError::Peer {
                            status,
                            code: error.code,
                            wire_code: error.wire_code,
                        };
                    }
                }
            }
            self.wipe(n);
        }
        SessionError::Transport("connection reset by storage, no SESSION_ERROR buffered")
    }

    /// Feeds a received frame to the machine and executes its actions.
    async fn feed(&mut self, h: FrameHeader, n: usize) -> Result<(), SessionError> {
        let now = self.now();
        let body = self.buf.get(HEADER_LEN..n).unwrap_or_default();
        let actions = self.session.on_frame(h, body, now);
        let r = self.run_actions(actions).await;
        if r.is_err() {
            self.wipe(n);
        }
        r
    }
}

impl Drop for Conn {
    /// Closes cleanly: a frame of storage's still queued here when the lb closes would make the kernel report
    /// `ECONNRESET` to storage before the lb's last frame (a SESSION_ERROR or GOAWAY). So shut the write side (storage
    /// reads the last frame, then EOF); the socket's drop then discards what storage still sends (bounded) until
    /// storage closes, and closes it ([`Sock`]'s `Drop`). The frame buffer is wiped.
    fn drop(&mut self) {
        // a TLS session's write side is shut when its write half drops
        if let Link::Seq(s) = &self.sock {
            let _ = rustix::net::shutdown(s.inner(), rustix::net::Shutdown::Write);
        }
        self.buf.zeroize();
    }
}

/// A Ready session, kept by [`hold`].
pub(crate) struct Ready {
    conn: Conn,
    negotiated: Negotiated,
    /// SEAM-14 §3.15.1: this session's capability key (zeroized on drop), for P5-3d's capabilities.
    cap_key: SessionCapKey,
    /// SEAM-08 §3.6 rule 14: this session's permit key from storage (zeroized on drop), for P5-3d's permits.
    permit_key: Option<PermitKey>,
    /// Storage as verified at HELLO_ACK, for P5-3d-3's capability holder.
    storage: StorageFacts,
    /// The lb's own instance as its HELLO named it (a capability's issuer, a permit's issuer).
    own: InstanceRef,
    /// The lb's own admission (its HELLO `admission_ref`).
    own_admission: AdmissionRef,
    /// (operator q44 R-E) The session's bound GET relay pool, when storage accepted `BindRelayPool`.
    relay: Option<Arc<relay::Relay>>,
    /// (WP-D3-17 L2b) The per-request revocation check of storage's decision, with a feed.
    gate: Option<Arc<PeerGate>>,
}

/// What a completed handshake yields.
struct Handshake {
    negotiated: Negotiated,
    cap_key: SessionCapKey,
    permit_key: Option<PermitKey>,
    storage: StorageFacts,
    own: InstanceRef,
    gate: Option<Arc<PeerGate>>,
}

/// WP-D3-17 L2b (operator ruling q122): what every request the lb opens on a Ready session is held to before it is sent:
/// no entry the revocation feed applied revokes storage's decision verified at HELLO_ACK (its node at its key epoch,
/// its device lineage, its admission or service generation, its certificate serial). One atomic load while the applied
/// set has not grown; one pass over it when it grew (SEAM-13 INV-ID-31: no signature check per request). A revoked
/// storage is refused within the feed's delivery time, stale feed or not; its session serves nothing more. (CT-ID-12)
/// The lb's own decision this session's HELLO presented is held to the same feed (`own`): a revoked lb fences itself
/// (SEAM-13 INV-ID-11), whatever storage's feed has applied.
pub(crate) struct PeerGate {
    feed: Arc<LbFeed>,
    check: nv_stx_identity::revocation::watch::RevocationCheck,
    /// The lb's own decision of this session (`None` only in unit tests that build a gate by hand).
    own: Option<nv_stx_identity::revocation::watch::RevocationCheck>,
    /// The refusal is logged once per session, never per request.
    logged: AtomicBool,
}

impl PeerGate {
    /// `Err` with the rule when storage's decision, or the lb's own, is revoked.
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        // SEAM-13 INV-ID-11: a revoked storage is cut off on its established session
        let rule = if self.check.revoked(&self.feed.client) {
            "storage's admission decision is revoked"
        } else if self.own_revoked() {
            // SEAM-13 INV-ID-11: and a revoked lb fences itself
            "the lb's own admission decision is revoked"
        } else {
            return Ok(());
        };
        if !self.logged.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                code = id_codes::ID_ADMISSION_REVOKED.get(),
                rule,
                "an admission decision of this session is revoked by the feed: its requests are refused"
            );
        }
        Err(rule)
    }

    /// Whether the feed revoked the lb's own decision of this session.
    pub(crate) fn own_revoked(&self) -> bool {
        self.own
            .as_ref()
            .is_some_and(|c| c.revoked(&self.feed.client))
    }
}

/// The part of a Ready session the session task runs ([`streams`]): the socket, the machine and the parameters.
pub(crate) struct Live {
    conn: Conn,
    negotiated: Negotiated,
    /// (WP-D3-17 L2b) Checked by the stream client before every request it opens ([`streams::Client`]).
    gate: Option<Arc<PeerGate>>,
}

impl Live {
    /// The largest REQUEST body this session sends: the agreed `max_frame_body` and the kernel's one-packet bound.
    pub(crate) fn request_cap(&self) -> u32 {
        self.conn.request_cap()
    }
}

/// What the exec path takes from a Ready session before the task owns its socket (pilot, goal 1): the capability key
/// its tokens are minted under, storage's permit key and storage's verified facts (the capability holder).
/// Only the CP-021 exec path reads `permit_key`, `own` and `own_admission`; a zero-plugin build leaves them unread.
#[cfg_attr(not(feature = "provider-cp-021"), allow(dead_code))]
pub(crate) struct ExecPeer {
    /// SEAM-14 §3.15.1: the session's capability key.
    pub(crate) cap_key: SessionCapKey,
    /// SEAM-08 §3.6 rule 14: the session's permit key, when storage sent one.
    pub(crate) permit_key: Option<PermitKey>,
    /// Storage as verified at HELLO_ACK.
    pub(crate) storage: StorageFacts,
    /// The lb's own instance as its HELLO named it: a capability's and a permit's issuer.
    pub(crate) own: InstanceRef,
    /// The lb's own admission (its HELLO `admission_ref`): the request context's issuer.
    pub(crate) own_admission: AdmissionRef,
    /// Which hop this session crosses: it decides which GET window checks the lb runs (operator q44 R-D).
    pub(crate) hop: Hop,
    /// (operator q44 R-E) The session's bound GET relay pool; `None`: every GET of the session is inline.
    pub(crate) relay: Option<Arc<relay::Relay>>,
    /// (D36 (c)) The most windows a PutObject of this session may post before `Accepted`: storage's HELLO cap with bit
    /// 20 negotiated, else 0.
    pub(crate) early_windows: u32,
}

/// The hop between the lb and the storage worker of a session (operator q44 R-D, 7 November 2026 20:07). On the
/// same-machine hop the lb trusts the CRC-32C that storage verified against the stored record before posting a window,
/// and does not compute it again: the kernel is the only party between the two processes, as it already is for the
/// socket. A cross-machine hop keeps every check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hop {
    /// An AF_UNIX `SOCK_SEQPACKET` session, whose peer is a process on this kernel (its credentials checked at
    /// connect).
    SameMachine,
    /// A session to another machine: a `storage.rpc` TCP + mTLS session (S5.6-3a), and later the RDMA relay. It keeps
    /// every window check.
    CrossMachine,
}

impl Hop {
    /// Whether the lb recomputes a GET window's CRC-32C on this hop.
    #[cfg_attr(
        not(feature = "provider-cp-021"),
        allow(
            dead_code,
            reason = "the S3 front end's GET relay asks; CP-021 builds only"
        )
    )]
    pub(crate) fn verifies_window_crc(self) -> bool {
        self == Hop::CrossMachine
    }
}

impl core::fmt::Debug for ExecPeer {
    // SEAM-08 INV-RPC-19: neither key reaches a diagnostic
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExecPeer")
            .field("cap_key_id", &self.cap_key.key_id())
            .field("storage", &self.storage)
            .field("hop", &self.hop)
            .field("relay", &self.relay.is_some())
            .finish_non_exhaustive()
    }
}

// D503 (the bed's pipeline tests): a second node's session peer in a two-node pool
#[cfg(all(test, feature = "bed-file-identity", feature = "provider-cp-021"))]
impl ExecPeer {
    /// This peer's facts as storage instance `instance` would present them, with a fresh capability key of its own and
    /// no relay pool: the peer of another node's session.
    #[allow(clippy::expect_used, reason = "test harness")]
    pub(crate) fn twin(&self, instance: InstanceRef) -> ExecPeer {
        let ours = CapKeyShare::generate().expect("harness: a share");
        let theirs = CapKeyShare::generate().expect("harness: a share");
        let cap_key = SessionCapKey::derive_uds(
            ours,
            &theirs.public_share(),
            &[0x31; 32],
            &[0x32; 32],
            self.cap_key.key_id().wrapping_add(1),
        )
        .expect("harness: a capability key");
        ExecPeer {
            cap_key,
            permit_key: self.permit_key.clone(),
            storage: StorageFacts {
                instance,
                ..self.storage
            },
            own: self.own,
            own_admission: self.own_admission,
            hop: self.hop,
            relay: None,
            early_windows: self.early_windows,
        }
    }
}

impl Ready {
    /// Splits the session into the task's part and the exec path's part.
    fn split(self) -> (Live, ExecPeer) {
        let Ready {
            conn,
            negotiated,
            cap_key,
            permit_key,
            storage,
            own,
            own_admission,
            relay,
            gate,
        } = self;
        let hop = if conn.sock.tls().is_some() {
            Hop::CrossMachine
        } else {
            Hop::SameMachine
        };
        let early_windows = if negotiated.features.contains(Feature::EXEC_EARLY_WINDOWS) {
            storage.early_cap
        } else {
            0
        };
        (
            Live {
                conn,
                negotiated,
                gate,
            },
            ExecPeer {
                cap_key,
                permit_key,
                storage,
                own,
                own_admission,
                // an AF_UNIX session's peer is on this machine; a storage.rpc mTLS session's may not be (S5.6-3a)
                hop,
                relay,
                early_windows,
            },
        )
    }
}

// P5-3d-3 builds the capability holder (nv-stx7's K-CAP `HolderFacts`, `from_verified`) from these; until then only the
// session tests read them.
#[allow(
    dead_code,
    reason = "read by WP-D0-16 P5-3d-3's capability holder; asserted by the session tests"
)]
impl Ready {
    /// Storage's `InstanceRef`. Over TCP (S5.6-3a slice 1c) its id is the verified decision's key 39, which the
    /// HELLO_ACK's had to equal; over a Unix socket it is what the authenticated peer asserts in its HELLO_ACK (the
    /// proof's transcript covers only the instance generation).
    pub(crate) fn storage_instance(&self) -> InstanceRef {
        self.storage.instance
    }

    /// Storage's `AdmissionRef`, checked at HELLO_ACK to name its verified decision.
    pub(crate) fn storage_admission_ref(&self) -> AdmissionRef {
        self.storage.admission_ref
    }

    /// Key 7 of storage's verified decision.
    pub(crate) fn storage_node_id(&self) -> NodeId {
        self.storage.node_id
    }

    /// Key 30 of storage's verified decision: the device decision's `AdmissionId`.
    pub(crate) fn storage_device_admission(&self) -> AdmissionId {
        self.storage.device_admission
    }

    /// Key 33 of storage's verified decision.
    pub(crate) fn storage_service_key_spki_sha256(&self) -> [u8; 32] {
        self.storage.service_key_spki_sha256
    }
}

impl Ready {
    /// The negotiated parameters.
    pub(crate) fn negotiated(&self) -> Negotiated {
        self.negotiated
    }

    /// The session's `cap_key_id`.
    pub(crate) fn cap_key_id(&self) -> u32 {
        self.cap_key.key_id()
    }

    /// The permit key's generation, when storage sent one.
    pub(crate) fn permit_key_generation(&self) -> Option<u64> {
        self.permit_key.as_ref().map(|k| k.generation().get())
    }
}

/// Connects to storage's socket, retrying until `deadline`. The connect itself runs on a blocking thread: a listener
/// with a full backlog would otherwise block a runtime thread.
async fn connect_until(
    path: &std::path::Path,
    deadline: tokio::time::Instant,
) -> Result<Sock, SessionError> {
    loop {
        let p = path.to_path_buf();
        let attempt = tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || seqpacket::connect(&p)),
        )
        .await;
        match attempt {
            Err(_) => return Err(SessionError::Connect),
            Ok(Ok(Ok(s))) => {
                // SEAM-08 INV-RPC-28: PRE_HELLO limits until Ready (§3.6 rule 8); a larger packet is refused
                return Sock::new(s, buffer_len(DecodeLimits::PRE_HELLO))
                    .map_err(|_| SessionError::Transport("the session's reader"));
            }
            Ok(Ok(Err(_))) | Ok(Err(_)) => {}
        }
        // storage not yet listening (or refusing): try again until the budget is spent
        if tokio::time::timeout_at(deadline, tokio::time::sleep(CONNECT_RETRY))
            .await
            .is_err()
        {
            return Err(SessionError::Connect);
        }
    }
}

/// How the session reached storage (S5.6-3a): `rpc.sock`, with storage's kernel-reported credentials, or `storage.rpc`
/// over mTLS, whose TLS session ([`Link::tls`]) gives storage's chain and both exporters.
#[derive(Clone, Copy)]
enum Channel {
    Uds { cred: PeerCred, peer_pid: u32 },
    Mtls,
}

/// The `storage.rpc` client configuration (SEAM-12 `tls.service`): the lb's admitted svc leaf and key-store key, and
/// storage judged by nv-stx-identity's `ServicePeerServerVerifier` under the lb's svc anchors, trust domain, cluster
/// and admission members, role `storage` only.
fn storage_rpc_client(
    me: &Identity,
    inputs: &Inputs,
) -> Result<Arc<rustls::ClientConfig>, SessionError> {
    use nv_stx_identity::service_peer::{
        DEFAULT_MAX_STALENESS_MS, NVRPC_ALPN, ServicePeerPolicy, ServicePeerServerVerifier,
        service_peer_client_config,
    };
    let local = |w| SessionError::Local(w);
    let key = nv_stx_identity::tls::mgmt::KeyStoreTlsKey::new(
        Arc::clone(&me.service_key),
        SERVICE_KEY_NAME,
    )
    .map_err(|_| local("the lb's TLS key"))?;
    let leaf = Arc::new(rustls::sign::CertifiedKey::new(
        me.service_cert_chain.clone(),
        Arc::new(key),
    ));
    let cluster = nv_stx_types::id::ClusterId::from_bytes(me.peers.cluster_id)
        .map_err(|_| local("the lb's cluster id"))?;
    let members = me.peers.member_keys();
    let policy = ServicePeerPolicy::new(
        &me.peers.trust_domain,
        cluster,
        cluster,
        inputs.svc_anchors.clone(),
        &members,
        vec![(ServiceRole::Storage, None)],
        DEFAULT_MAX_STALENESS_MS,
    )
    .map_err(|_| local("the storage.rpc peer policy"))?;
    service_peer_client_config(
        leaf,
        Arc::new(ServicePeerServerVerifier::new(Arc::new(policy))),
        NVRPC_ALPN,
    )
    .map(Arc::new)
    .map_err(|_| local("the storage.rpc TLS configuration"))
}

/// The lb's own credentials as `SO_PEERCRED` reports them to storage (effective ids, the process id): its transport
/// binding is computed from them (SEAM-13 §3.14).
fn own_cred() -> Result<(u32, u32, u32), SessionError> {
    let pid = u32::try_from(rustix::process::getpid().as_raw_nonzero().get())
        .map_err(|_| SessionError::Local("own pid"))?;
    Ok((
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
        pid,
    ))
}

/// Establishes an exec session within the start budget (module documentation, steps 1-5).
///
/// # Errors
/// The first [`SessionError`].
pub(crate) async fn establish(
    me: &Identity,
    inputs: &Inputs,
    p: &StartParams,
) -> Result<Ready, SessionError> {
    establish_as(me, inputs, p, SessionKind::Exec).await
}

/// [`establish`] for a `kind` session.
///
/// # Errors
/// The first [`SessionError`].
pub(crate) async fn establish_as(
    me: &Identity,
    inputs: &Inputs,
    p: &StartParams,
    kind: SessionKind,
) -> Result<Ready, SessionError> {
    let deadline = tokio::time::Instant::now()
        .checked_add(p.budget)
        .ok_or(SessionError::Local("start budget"))?;
    let (mut conn, channel) = match &inputs.tcp {
        None => {
            let sock = connect_until(&inputs.path, deadline).await?;
            let cred = sock
                .inner()
                .peer_cred()
                .map_err(|_| SessionError::PeerCred("SO_PEERCRED unreadable"))?;
            // the uid is judged before a single byte is sent
            let peer_pid = check_peer(cred, p.uids, inputs.peer)?;
            let mut conn = Conn::new(sock, Session::new(Side::Initiator, p.session, 0));
            if let Link::Seq(s) = &conn.sock {
                conn.send_cap = send_cap(s.inner(), kind);
            }
            (conn, Channel::Uds { cred, peer_pid })
        }
        // S5.6-3a: storage.rpc over TCP; storage is judged by its svc leaf at the TLS handshake and by its admission
        // decision at HELLO_ACK, never by its address
        Some(t) => {
            let cfg = storage_rpc_client(me, inputs)?;
            let sock = tls::connect(t, cfg, deadline, buffer_len(DecodeLimits::PRE_HELLO)).await?;
            let mut conn = Conn::new(Link::Tls(sock), Session::new(Side::Initiator, p.session, 0));
            // a stream carries any frame up to the hard cap in one send
            conn.send_cap = HARD_MAX_FRAME_BODY;
            (conn, Channel::Mtls)
        }
    };
    conn.size_buffer();
    match tokio::time::timeout_at(deadline, handshake(&mut conn, me, inputs, channel, kind)).await {
        Err(_) => Err(SessionError::Timeout),
        Ok(Err(e)) => Err(e),
        Ok(Ok(hs)) => {
            conn.size_buffer();
            // operator q44 R-E: the pool is bound once, here, before the session task owns the socket
            let relay = if kind == SessionKind::Exec
                && hs
                    .negotiated
                    .features
                    .contains(Feature::TRANSPORT_LOCAL_RELAY)
            {
                bind_relay(&mut conn).await?
            } else {
                None
            };
            Ok(Ready {
                conn,
                negotiated: hs.negotiated,
                cap_key: hs.cap_key,
                permit_key: hs.permit_key,
                storage: hs.storage,
                own: hs.own,
                own_admission: me.admission_ref,
                relay,
                gate: hs.gate,
            })
        }
    }
}

/// How long the lb waits for storage's answer to `BindRelayPool`.
const BIND_WAIT: Duration = Duration::from_secs(5);

/// (operator q44 R-E) Binds a fresh GET relay pool to a Ready exec session: one `BindRelayPool` REQUEST (EXEC 5,
/// session-level: no scope) with the pool's memfd as the packet's one `SCM_RIGHTS`, then storage's answer. `Ok(None)`
/// (every GET of the session inline) when the pool cannot be made, the stream cannot open or storage refuses; `Err` only
/// when the session itself failed (it is then not used).
async fn bind_relay(conn: &mut Conn) -> Result<Option<Arc<relay::Relay>>, SessionError> {
    use nv_stx_rpc::exec::{method, service};
    use nv_stx_transport::local_ipc::relay::RelayPool;
    // the slot-size knob: the pool's bytes stay relay::pool_bytes() (NVSTX_RELAY_POOL_MIB, 4 MiB by default) at either
    // size
    let slot_size = relay::slot_size();
    let pool = match RelayPool::create(relay::pool_slots(slot_size), slot_size) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(err = %e, "lb: no relay pool; this session's GETs are inline");
            return Ok(None);
        }
    };
    let mut request_id = [0u8; 16];
    SystemRandom::new()
        .fill(&mut request_id)
        .map_err(|_| SessionError::Local("entropy"))?;
    // never the all-zero ID (SEAM-08 §3.5)
    if let Some(b) = request_id.first_mut() {
        *b |= 1;
    }
    let env = proto::Envelope {
        service: service::EXEC,
        method: method::BIND_RELAY_POOL,
        required: Some(
            FeatureSet::EMPTY
                .with(Feature::TRANSPORT_LOCAL_RELAY)
                .into(),
        ),
        ids: Some(proto::RequestIds {
            request_id: request_id.to_vec(),
            route_attempt: 1,
            delegation_depth: 1,
            commit_id: Vec::new(),
        }),
        scope: None,
        budget_ms: u32::try_from(BIND_WAIT.as_millis()).unwrap_or(u32::MAX),
        trace: vec![0; 32],
        config_generation: 1,
        body: Some(proto::envelope::Body::BindRelayPool(
            proto::exec::BindRelayPool {
                slots: u32::try_from(pool.slots()).unwrap_or(0),
                slot_size: u32::try_from(pool.slot_size()).unwrap_or(0),
            },
        )),
        ..proto::Envelope::default()
    };
    let body = Zeroizing::new(env.encode_to_vec());
    let Ok(len) = u32::try_from(body.len()) else {
        return Ok(None);
    };
    let Ok(id) = conn.session.open_stream() else {
        return Ok(None);
    };
    let header = FrameHeader::new(
        FrameType::Request,
        END_STREAM,
        id,
        len,
        conn.session.decode_limits(),
    )
    .map_err(|_| SessionError::Local("a BindRelayPool header the session's limits refuse"))?;
    let mut packet = Zeroizing::new(Vec::with_capacity(HEADER_LEN.saturating_add(body.len())));
    packet.extend_from_slice(&header.encode());
    packet.extend_from_slice(&body);
    // the session's first exec packet, on an empty socket: a full one is a refusal, never a wait
    // bit 19 is never offered on a storage.rpc session (S5.6-3a), so a relay bind there is a local bug
    let seq = conn.sock.seq().ok_or(SessionError::Local(
        "BindRelayPool on a session without AF_UNIX",
    ))?;
    match seq
        .inner()
        .try_send_vectored_with_fd(&[std::io::IoSlice::new(&packet)], pool.fd())
    {
        Ok(true) => {}
        Ok(false) => return Err(SessionError::Transport("BindRelayPool: the socket is full")),
        Err(_) => return Err(SessionError::Transport("BindRelayPool send")),
    }
    conn.session
        .local_end(id)
        .map_err(|_| SessionError::Local("local_end on the BindRelayPool stream"))?;
    let until = tokio::time::Instant::now()
        .checked_add(BIND_WAIT)
        .ok_or(SessionError::Local("bind deadline"))?;
    loop {
        let got = tokio::time::timeout_at(until, conn.sock.recv())
            .await
            .map_err(|_| SessionError::Timeout)?;
        let (h, n) = conn.take(got).await?;
        conn.feed(h, n).await?;
        if h.frame_type() == FrameType::Response && h.stream_id() == id {
            let answer = proto::ResponseEnvelope::decode(conn.body(n));
            conn.wipe(n);
            return Ok(match answer {
                Ok(r) if r.status == RpcStatus::Ok.to_wire() => {
                    tracing::info!(slots = pool.slots(), "lb: relay pool bound");
                    Some(Arc::new(relay::Relay::new(pool)))
                }
                other => {
                    tracing::warn!(
                        status = other.map(|r| r.status).unwrap_or(u32::MAX),
                        "lb: BindRelayPool refused; this session's GETs are inline"
                    );
                    None
                }
            });
        }
        conn.wipe(n);
    }
}

/// The lb's HELLO body.
fn build_hello(
    me: &Identity,
    inputs: &Inputs,
    ours: &LocalHello,
    nonce: [u8; hello::NONCE_LEN],
    instance_id: [u8; 16],
    share: &[u8],
) -> proto::Hello {
    let r = &me.admission_ref;
    let t = &inputs.topology;
    proto::Hello {
        protocol_major_min: u32::from(ours.versions.major_min),
        protocol_major_max: u32::from(ours.versions.major_max),
        protocol_minor: u32::from(ours.versions.minor),
        // interim, agreed with storage (#576; plan P5-3c-2 step 1): 32 zero bytes until SEAM-08's shared schema-bundle
        // digest exists. validate_hello checks only the length, and SEAM-08 §3.6 makes a mismatch an alarm, never a
        // refusal
        schema_bundle_digest: vec![0u8; hello::DIGEST_LEN],
        features_supported: Some(ours.offer.supported().into()),
        features_required: Some(ours.offer.required().into()),
        role: u32::from(ServiceRole::Lb.code()),
        // SEAM-11 OD-TOP-02: no instance registry yet; a random InstanceId at generation 1 per process start (bed)
        instance: Some(proto::InstanceRef {
            instance_id: instance_id.to_vec(),
            generation: BED_INSTANCE_GENERATION,
        }),
        // SEAM-11 OD-TOP-04: no cluster topology counter yet; generation 1 in the bed, as storage sends
        topology: Some(proto::Topology {
            site: t.site.clone(),
            rack: t.rack.clone(),
            server: t.server.clone(),
            topology_generation: 1,
        }),
        admission_result: me.admission_result.clone(),
        admission_ref: Some(proto::AdmissionRef {
            admission_id: r.admission.as_bytes().to_vec(),
            generation: r.generation.get(),
            service: Some(proto::ServiceInstanceRef {
                node_id: r.service.node.as_bytes().to_vec(),
                role: u32::from(ServiceRole::Lb.code()),
            }),
        }),
        authorized_namespaces_generation: 1,
        max_frame_body: ours.limits.max_frame_body,
        max_streams: ours.limits.max_streams,
        initial_event_credits: ours.limits.initial_event_credits,
        payload_transports: vec![1], // TransportKind::LocalIpc, SEAM-09 code 0x01
        nonce: nonce.to_vec(),
        // SEAM-08 INV-RPC-18: the initiator's proof travels in HELLO_FINISH, never in HELLO (0.9, §3.6 rule 15)
        channel_binding_proof: Vec::new(),
        trust_bundle_generation: me.bundle_generation,
        service_cert_chain: me
            .service_cert_chain
            .iter()
            .map(|c| c.as_ref().to_vec())
            .collect(),
        cap_key_share: share.to_vec(),
        // D36 (c): only a storage worker holds early windows
        max_early_windows: 0,
    }
}

/// HELLO → HELLO_ACK → HELLO_FINISH (module documentation, steps 3-5).
async fn handshake(
    conn: &mut Conn,
    me: &Identity,
    inputs: &Inputs,
    channel: Channel,
    kind: SessionKind,
) -> Result<Handshake, SessionError> {
    let mtls = matches!(channel, Channel::Mtls);
    if mtls != conn.sock.tls().is_some() {
        return Err(SessionError::Local("the session's channel"));
    }
    // S5.6-3a: a TCP session never offers bit 19 (the relay pool is a local descriptor)
    let ours = local_hello_for(kind, !mtls && relay::offered(), inputs.meter)
        .ok_or(SessionError::Local("the lb's feature offer"))?;
    let rng = SystemRandom::new();
    let mut nonce = [0u8; hello::NONCE_LEN];
    let mut instance_id = [0u8; 16];
    rng.fill(&mut nonce)
        .and_then(|()| rng.fill(&mut instance_id))
        .map_err(|_| SessionError::Local("system CSPRNG"))?;
    // InstanceId::from_bytes (SEAM-02) refuses all-zero; one fixed bit keeps the random id non-zero
    if let Some(b) = instance_id.first_mut() {
        *b |= 1;
    }
    let own = InstanceRef {
        id: nv_stx_types::id::InstanceId::from_bytes(instance_id)
            .map_err(|_| SessionError::Local("the lb's instance id"))?,
        generation: nv_stx_types::generation::InstanceGeneration::new(BED_INSTANCE_GENERATION)
            .ok_or(SessionError::Local("the lb's instance generation"))?,
    };
    // an mTLS session carries no key share (the TLS exporter gives the key) and no chain (SEAM-08 §3.6)
    let share = if mtls {
        None
    } else {
        Some(CapKeyShare::generate().map_err(|_| SessionError::Local("cap_key_share"))?)
    };
    let our_share: Vec<u8> = share
        .as_ref()
        .map(|s| s.public_share().to_vec())
        .unwrap_or_default();

    // step 3: HELLO
    let mut hello = build_hello(me, inputs, &ours, nonce, instance_id, &our_share);
    if mtls {
        hello.service_cert_chain = Vec::new();
        // S5.6-3a (XO ruling Q1): the payload rides inline in nvrpc frames under the declared compat profile, which
        // names no SEAM-09 transport kind
        hello.payload_transports = Vec::new();
    }
    let body = hello.encode_to_vec();
    let len = u32::try_from(body.len()).map_err(|_| SessionError::Local("HELLO size"))?;
    let header = FrameHeader::new(FrameType::Hello, 0, 0, len, DecodeLimits::PRE_HELLO)
        .map_err(|_| SessionError::Local("HELLO size"))?;
    conn.send_frame(&header, &body).await?;

    // step 4: HELLO_ACK (or storage's SESSION_ERROR)
    let (h, n) = conn.recv_frame().await?;
    conn.feed(h, n).await?;
    // SEAM-08 INV-RPC-18: before Ready the machine takes only the HELLO_ACK (anything else closed above)
    if h.frame_type() != FrameType::HelloAck {
        conn.wipe(n);
        return Err(conn.refuse_hello(hello::HelloError::Undecodable).await);
    }
    let raw = hello::decode_hello_ack(conn.body(n));
    // SEAM-08 INV-RPC-19: the ack carries the permit key; the received copy is wiped at once
    conn.wipe(n);
    let raw = match raw {
        Ok(r) => r,
        Err(e) => return Err(conn.refuse_hello(e).await),
    };
    let transport = if mtls {
        Transport::Mtls
    } else {
        Transport::Uds
    };
    let ack = match hello::validate_hello_ack(raw, transport, ServiceRole::Lb) {
        Ok(a) => a,
        Err(e) => return Err(conn.refuse_hello(e).await),
    };
    let now = identity_clock(me)?;
    // S5.6-3a: over mTLS storage's chain is the one its TLS handshake proved, and its leaf's identity and admission
    // URIs must name the node and admission of its verified decision: the expected node is the admitted record's,
    // never a configured pin; then (slice 1c) its asserted instance must be its decision's key 39. A Unix session is
    // unchanged.
    // WP-D3-17 L2b (SEAM-13 INV-ID-10): over either transport, every entry the feed applied refuses storage's decision
    let feed = inputs.feed.as_deref();
    let verified = match conn.sock.tls() {
        None => verify_storage(&ack, me, &inputs.anchors, feed, now),
        Some(t) => verify_storage_with(&ack, t.peer_chain(), me, &inputs.anchors, feed, now)
            .and_then(|s| mtls_names_decision(t.peer_chain(), &s).map(|()| s))
            .and_then(bind_decision_instance),
    };
    let storage = match verified {
        Ok(s) => s,
        Err(r) => return Err(conn.refuse_identity(r).await),
    };
    let shares_digest = if mtls {
        peer_binding::MTLS_CAP_KEY_SHARES_DIGEST
    } else {
        match peer_binding::cap_key_shares_digest(&our_share, &ack.hello.cap_key_share) {
            Some(d) => d,
            None => {
                return Err(conn
                    .refuse_identity((
                        "storage's cap_key_share is over 65535 bytes",
                        registered(IdCode::KeyPossessionFailed),
                    ))
                    .await);
            }
        }
    };
    let path = inputs.path.as_os_str().as_bytes();
    let (binding_transport, storage_binding) = match (channel, conn.sock.tls()) {
        // SEAM-13 INV-ID-55: storage signed over its own credentials; the lb reads them from SO_PEERCRED of this socket
        // and the configured path, never from the message
        (Channel::Uds { cred, peer_pid }, None) => (
            BindingTransport::UnixSeqpacket,
            peer_binding::unix_transport_binding(path, cred.uid, cred.gid, peer_pid),
        ),
        // this TLS session's EXPORTER-nv-stx-peer-binding-v1, the same at both ends (SEAM-13 §3.14)
        (Channel::Mtls, Some(t)) => (BindingTransport::Mtls, t.binding()),
        _ => return Err(SessionError::Local("the session's channel")),
    };
    let storage_fields = TranscriptFields {
        transport: binding_transport,
        initiator: Endpoint {
            node_id: *me.admission_ref.service.node.as_bytes(),
            role: ServiceRole::Lb.code(),
            instance_generation: BED_INSTANCE_GENERATION,
        },
        acceptor: storage.endpoint,
        initiator_nonce: nonce,
        acceptor_nonce: ack.hello.nonce,
        transport_binding: storage_binding,
        cap_key_shares_digest: shares_digest,
    };
    // SEAM-13 INV-ID-55: the transcript is rebuilt with storage's side (Acceptor) and this session's trust-bundle
    // generation, never the message's, so a reflected proof never verifies
    if peer_binding::verify_proof(
        &storage.spki,
        &storage_fields,
        SignerSide::Acceptor,
        me.bundle_generation,
        &ack.hello.channel_binding_proof,
    )
    .is_err()
    {
        return Err(conn
            .refuse_identity((
                "storage's channel-binding proof does not verify",
                registered(IdCode::KeyPossessionFailed),
            ))
            .await);
    }
    tracing::info!(
        storage_admission_id = %hex(&storage.admission_id),
        storage_admission_generation = storage.admission_generation,
        storage_node_id = %hex(&storage.endpoint.node_id),
        not_after_ms = storage.not_after_ms,
        now_ms = now.0,
        clock = me.clock_label,
        "storage's identity verified at HELLO_ACK (chain, decision, proof)"
    );
    let negotiated = match hello::negotiate_hello(&ours, &ack.hello) {
        Ok(n) => n,
        Err(e) => return Err(conn.refuse_hello(e).await),
    };
    // SEAM-14 OD-AUZ-04: the §3.15.1 Unix-domain key (default (a)), derived before HELLO_FINISH; a refused share is
    // never a Ready session
    // S5.6-3a, SEAM-14 §3.15: over mTLS the key is the TLS exporter EXPORTER-nv-stx-capability-v1 over both nonces
    let derived = match (share, conn.sock.tls()) {
        (Some(share), None) => SessionCapKey::derive_uds(
            share,
            &ack.hello.cap_key_share,
            &nonce,
            &ack.hello.nonce,
            ack.cap_key_id.get(),
        )
        .ok(),
        (None, Some(t)) => t
            .capability_exporter(&nonce, &ack.hello.nonce)
            .map(|x| SessionCapKey::from_tls_exporter(x, ack.cap_key_id.get())),
        _ => None,
    };
    let cap_key = match derived {
        Some(k) => k,
        None => {
            return Err(conn
                .refuse_identity((
                    "storage's cap_key_share is refused",
                    auz::AUZ_CAPABILITY_INVALID,
                ))
                .await);
        }
    };

    // step 5: HELLO_FINISH with the lb's own proof over its own credentials
    let own_binding = if mtls {
        storage_binding
    } else {
        let (uid, gid, pid) = own_cred()?;
        peer_binding::unix_transport_binding(path, uid, gid, pid)
    };
    let own_fields = TranscriptFields {
        transport_binding: own_binding,
        ..storage_fields
    };
    let proof = peer_binding::sign_proof(
        &*me.service_key,
        SERVICE_KEY_NAME,
        &own_fields,
        SignerSide::Initiator,
        me.bundle_generation,
    )
    .map_err(|_| SessionError::Local("the lb's own proof"))?;
    let finish = conn
        .session
        .send_finish(proof)
        .map_err(|_| SessionError::Local("HELLO_FINISH order"))?;
    conn.run_actions(vec![finish]).await?;
    // SEAM-08 INV-RPC-18: Ready only after HELLO_FINISH went out (0.9, §3.6 rule 15)
    let now = conn.now();
    conn.session
        .hello_verified(negotiated, now)
        .map_err(|_| SessionError::Local("hello order"))?;
    Ok(Handshake {
        negotiated,
        cap_key,
        permit_key: ack.permit_key,
        storage: storage.facts,
        own,
        // WP-D3-17 L2b: with a feed, every later request on this session re-reads the applied set (O(1))
        gate: inputs.feed.as_ref().map(|f| {
            Arc::new(PeerGate {
                feed: Arc::clone(f),
                check: nv_stx_identity::revocation::watch::RevocationCheck::new(storage.decision),
                // CT-ID-12: the decision this session's HELLO presented (a refreshed identity re-forms its sessions)
                own: Some(nv_stx_identity::revocation::watch::RevocationCheck::new(
                    (*me.decision).clone(),
                )),
                logged: AtomicBool::new(false),
            })
        }),
    })
}

/// Lower-case hex of an identifier, for a log field.
fn hex(b: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// How [`hold`] ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Held {
    /// `stop` resolved: a GOAWAY was sent and the session closed (exit 0).
    Stopped,
    /// The session was lost (exit 75; plan §0: never READY without a session).
    Lost(SessionError),
}

/// Keeps a Ready session (module documentation, step 6) until it is lost or `stop` resolves: the stream task of
/// [`serve`] with no caller. A build without CP-021 holds it this way; with CP-021, `main` hands the
/// [`streams::Client`] to the S3 front end (P5-3d-2).
#[cfg_attr(
    feature = "provider-cp-021",
    allow(
        dead_code,
        reason = "the zero-plugin build's start path; unit-tested in every build"
    )
)]
pub(crate) async fn hold(r: Ready, stop: impl Future<Output = ()>) -> Held {
    let (client, task) = serve(r, stop);
    drop(client);
    task.await
}

/// The Ready session as a stream multiplexer (WP-D0-16 P5-3d-1): the [`streams::Client`] opens streams on it, and the
/// returned task owns the machine and the socket until the session is lost or `stop` resolves ([`streams`]).
pub(crate) fn serve(
    r: Ready,
    stop: impl Future<Output = ()>,
) -> (streams::Client, impl Future<Output = Held>) {
    let (live, _exec) = r.split();
    streams::serve(live, stop)
}

/// [`serve`], also handing the exec path its part of the session (pilot, goal 1: the S3 front end's dispatch).
#[cfg_attr(
    not(feature = "provider-cp-021"),
    allow(
        dead_code,
        reason = "the S3 front end's start path; CP-021 builds only"
    )
)]
pub(crate) fn serve_exec(
    r: Ready,
    stop: impl Future<Output = ()>,
    drain: impl Future<Output = tokio::time::Instant>,
) -> (streams::Client, ExecPeer, impl Future<Output = Held>) {
    let (live, exec) = r.split();
    // WP-D3-17 L2a review M1: `drain` (a session replaced on a refreshed decision) drains it to empty, bounded
    let (client, task) = streams::serve_draining(live, stop, drain);
    (client, exec, task)
}

/// The lb's GET relay pool and its slot ledger (operator q44 R-E).
#[cfg_attr(
    not(feature = "provider-cp-021"),
    allow(
        dead_code,
        reason = "the GET relay pool serves the S3 front end's exec path; CP-021 builds only"
    )
)]
pub(crate) mod relay;
pub(crate) mod streams;
/// S5.6-3a slice 1a: `storage.rpc` over TCP and `tls.service` mTLS.
pub(crate) mod tls;

/// Test support for every build's tests (S1.23): a current-thread runtime and the send-buffer stand-in.
#[cfg(test)]
pub(crate) mod harness {
    thread_local! {
        /// When set, [`super::send_cap`] sets the session socket's `SO_SNDBUF` to this (the kernel doubles it) instead
        /// of raising it: a test's stand-in for a host whose `wmem_max` is lower than this one's. Per thread, so only
        /// the test that sets it (its session is established on the test's own thread) sees it.
        pub(crate) static SNDBUF_SET: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    }

    /// A current-thread runtime with every driver. Every test build has a user: `product_tests::storage_rpc` (S5.6-3a
    /// slice 1a, every build without `bed-file-identity`, the zero-provider one included) or the bed's `tests`.
    #[allow(clippy::expect_used, reason = "test harness")]
    pub(crate) fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("harness: a tokio runtime")
    }
}

// The META client's tests (`meta/tests.rs`) run on this module's harness and acceptor (the bed's identity files).
#[cfg(feature = "bed-file-identity")]
#[cfg(test)]
pub(crate) mod tests;

// P3a: storage's credentials checked on a product identity (the signed bundle), at an injected clock; S1.23: the
// product peer rule, and the product start's storage acceptor (`config/tests.rs`)
#[cfg(test)]
pub(crate) mod product_tests;

/// s627ms l1ub (LAB-ONLY, never pushed): an EVENT sent as [`Outgoing::Parts`] reaches storage as the very packet
/// [`Outgoing::frame`] joins, on every send path (non-blocking, a full socket, the TLS join).
#[cfg(test)]
#[allow(clippy::expect_used, reason = "test harness")]
mod l1ub_tests {
    use super::harness::rt;
    use super::*;
    use nv_stx_transport::local_ipc::seqpacket::SeqpacketListener;

    fn pair(tag: &str) -> (SeqpacketSocket, SeqpacketSocket) {
        let dir = std::env::temp_dir().join(format!("nvlb-l1ub-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch");
        let path = dir.join("rpc.sock");
        let _ = std::fs::remove_file(&path);
        let l = SeqpacketListener::bind(&path, 0o600).expect("bind");
        let lb = seqpacket::connect(&path).expect("connect");
        let st = l.accept().expect("accept");
        (lb, st)
    }

    fn header(len: usize) -> FrameHeader {
        let limits = DecodeLimits {
            max_body: HARD_MAX_FRAME_BODY,
            inline_payload: false,
        };
        FrameHeader::new(
            FrameType::Event,
            0,
            7,
            u32::try_from(len).expect("harness: a small body"),
            limits,
        )
        .expect("harness: an EVENT header")
    }

    fn window(n: usize) -> Vec<u8> {
        (0..n).map(|i| u8::try_from(i % 253).unwrap_or(0)).collect()
    }

    fn recv(st: &SeqpacketSocket) -> Vec<u8> {
        let mut buf = vec![0u8; HEADER_LEN + 70_000];
        let n = st.recv(&mut buf).expect("harness: storage's receive");
        buf.truncate(n);
        buf
    }

    #[test]
    fn a_payload_event_is_parts_and_storage_gets_the_joined_packet() {
        let (lb, st) = pair("parts");
        for n in [1usize, 100, 4_096, 61_440, 61_440 + 40] {
            let body = streams::EventBody::payload(window(n));
            let h = header(n);
            let want = Outgoing::frame(&h, body.as_slice(), true);
            let out = Outgoing::event(&h, &body);
            assert!(
                matches!(out, Outgoing::Parts(..)),
                "a payload body is sent in two parts"
            );
            assert_eq!(
                out.joined().as_ref(),
                want.as_slice(),
                "the TLS join is the frame"
            );
            assert!(
                out.try_send_on(&lb).expect("try_send_vectored"),
                "room for one packet"
            );
            assert_eq!(
                recv(&st),
                want.as_slice(),
                "non-blocking: one packet, the frame's bytes ({n})"
            );
            out.send_on(&lb).expect("send_vectored");
            assert_eq!(
                recv(&st),
                want.as_slice(),
                "blocking: one packet, the frame's bytes ({n})"
            );
        }
    }

    #[test]
    fn a_secret_event_is_still_joined_and_wiped() {
        let body = streams::EventBody::from(Zeroizing::new(window(64)));
        let out = Outgoing::event(&header(64), &body);
        assert!(
            matches!(out, Outgoing::Wiped(_)),
            "every non-payload EVENT stays one wiped packet"
        );
        assert_eq!(
            out.as_slice(),
            Outgoing::frame(&header(64), &window(64), false).as_slice()
        );
    }

    #[test]
    fn the_sessions_send_of_parts_is_byte_identical_also_through_a_full_socket() {
        let (lb, st) = pair("partsfull");
        let n = 61_440;
        let body = streams::EventBody::payload(window(n));
        let h = header(n);
        let want = Outgoing::frame(&h, body.as_slice(), true)
            .as_slice()
            .to_vec();
        let (direct, queued, last) = rt().block_on(async {
            let sock = Sock::new(lb, buffer_len(DecodeLimits::PRE_HELLO)).expect("the reader");
            // the socket has room: the session task's non-blocking sendmsg
            sock.send(Outgoing::event(&h, &body)).await.expect("send");
            let direct = recv(&st);
            // a full socket: the blocking pool's sendmsg once storage drains
            let mut queued = 0usize;
            while sock
                .inner()
                .try_send(&[7u8; 60_000])
                .expect("harness: try_send")
            {
                queued += 1;
                assert!(queued < 1_000, "harness: the socket never filled");
            }
            let peer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                let mut seen = Vec::new();
                for _ in 0..=queued {
                    seen.push(recv(&st));
                }
                seen
            });
            sock.send(Outgoing::event(&h, &body))
                .await
                .expect("send after the drain");
            let seen = peer.join().expect("harness: the peer");
            (
                direct,
                queued,
                seen.last().cloned().expect("harness: a packet"),
            )
        });
        assert_eq!(direct, want, "the direct send is the frame");
        assert!(queued > 0, "the socket was full first");
        assert_eq!(last, want, "the send after the full socket is the frame");
    }
}
