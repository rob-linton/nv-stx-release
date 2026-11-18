//! `KmsAdmin` over the supervisor channel (SEAM-22 §3.19 "Transport", SEAM-17 §3.21.1; WP-D3-14 task 6 slice 3b): what
//! `serve` does with the bytes of one SCC `KmsAdmin` packet ([`crate::supervisor`] owns the socket and the session).
//!
//! 1. A sealed member answers `KMS_SEALED`; a member without its signer-check inputs answers
//!    `ID_REVOCATION_FEED_STALE` (below). Either way nothing is decoded. (A verified feed view that is only old is not
//!    refused: it alerts, operator ruling q122, and a signer it revokes is refused; "The feed source" below.)
//! 2. Under one lock (one admin request at a time): the replay cache is seeded from the store the first time
//!    (`nv_stx_kms_core::admin::open_admin_replay`: the persisted nonces and their high-water time, so a restart opens
//!    no replay window); the revocation feed file is re-read and verified; the next entry is taken (one above the
//!    last applied, under the same `applied` lock the `kms.local` sessions take).
//! 3. `verify_admin_request` (the strict `KmsAdminRequest` decode, the SEAM-13 signer check against the configured
//!    `svc` CAs, trust domain, cluster and node and the fresh feed view, the SEAM-14 payload checks with this member's
//!    authority and `KmsMemberId`, the replay cache), then `handle_admin` under the store's write lock: op 0x0225
//!    (destruction) or op 0x0222 (`RevokeKey`: the version is `Revoked` and its `RevocationRecord` commits in that
//!    entry, so every later `kms.local` grant is refused), op 0x0220 (`RotateKey`) or op 0x0228 (read-only: `GetKey`,
//!    the lineage's version numbers and states, or `ListKeys`, the namespace's lineages), or op 0x0201
//!    (`RegisterSecurityDomain`: the security domain and its default suite, and optionally one BEP; WP-M0-20 task 4c
//!    slice 2c). Every request that passed verification has its nonce persisted before the answer (kms-core, state
//!    family 0x41).
//! 4. One `KmsAdminResult`: on success status 0, the entry's audit index, an empty body (op 0x0228: its
//!    `GetKeyAnswer` or `ListKeysAnswer`; op 0x0201: its `RegisterSecurityDomainResult`); on a refusal status 1 and the
//!    SEAM-20 code name only (empty body, no approval, audit index 0), so two refusals with the same code are the same
//!    bytes: an unknown key and another namespace's key answer alike (`AUZ_NOT_FOUND`).
//!
//! Logging: `tracing` warn/error lines carry codes and entry indices only, never the request, the assertion or the
//! instance token (SEAM-18 INV-TEL-07).
//!
//! **Signer-check inputs** (config `values.admin`, flags `--svc-ca`, `--trust-domain`, `--cluster-id`, `--node-id`,
//! `--verifier-members` and one feed source): the `svc` issuing CA PEM, the trust domain, this KMS's cluster and node
//! IDs (32 lowercase hex digits each), the verifier members' feed-signing keys (a text file, one
//! `<member id: 32 hex> <SEC 1 P-256 point: 130 hex>` per line) and where the revocation feed comes from. Any of them
//! absent does not stop the start: unseal still works, one warn line at start names the absent keys, and every
//! `KmsAdmin` is refused `ID_REVOCATION_FEED_STALE` (fail closed: no feed configured is never "stale", which only
//! alerts, q122). A present but malformed one refuses the start (exit 78).
//!
//! **The feed source** is exactly one of (both is a start refusal, exit 78):
//! - **`verifier.api`** (`--verifier-api ADDR --verifier-node HEX`, `values.admin.verifier_api` and `verifier_node`;
//!   SEAM-13 §3.16/§3.17, SEAM-12 E-19; WP-D3-14 task 6 slice 3c): SEAM-13's `FeedClient` reads the one verifier member
//!   at that address whose leaf names that node (the restart read's single voter, r11; `verifier_members` names exactly
//!   that member), a snapshot and then the watch, and
//!   applies every verified message to the view `KmsAdmin` reads. The client authenticates with this member's own `svc`
//!   leaf of role `kms` (`--svc-cert-chain`, PEM, leaf first) whose key stays in the role key store
//!   (`--svc-key-dir`, `keystore::FileKeyStore`, key `kms-service`; every handshake signature is a store `sign`, SEAM-13
//!   INV-ID-14), and checks the verifier's leaf against the `svc` CAs and the trust domain. Both are required with
//!   `--verifier-api`; neither is used for anything else (never on `kms.client` or `kms.peer`). The client's clock is
//!   the same development stand-in as every other time here ([`crate::session::feed_clock_ms`]).
//! - **The feed file** (`--feed-file`; interim, [PROPOSED], slice 3b, XO decision of 9 Nov 2026, option (a)): a signed
//!   SEAM-13 §3.16 revocation-feed snapshot, re-read on every `KmsAdmin` and applied with `RevocationView::apply_at`.
//!   A read or verification that fails keeps the last verified view.
//!
//! Either way the view is verified under the verifier members' keys. No verified view (none configured, none read
//! yet, the restart read still open, every message so far malformed, unverifiable or dated beyond
//! `FEED_MAX_SKEW_MS`) refuses `ID_REVOCATION_FEED_STALE` (fail closed). A verified view older than
//! [`FEED_MAX_STALENESS_MS`] is stale: it alerts and never refuses (SEAM-13 INV-ID-10, operator ruling q122), one warn
//! line naming the advisory [`STALE_ADVISORY`] and the age in seconds each time the view crosses the bound
//! (`stale_alert`), and the signer check still runs against that last-known view, so a signer it revokes is refused
//! (`ID_ADMISSION_REVOKED`) exactly as with a current one. Nothing in this binary bypasses the check (no development
//! or test switch).
//!
//! **Guard 2 has no source here** (owed, SEAM-06/SEAM-22): the kernel's `KeyRetentionClearance` reaches no `KmsAdmin`
//! yet, so the stand-in facts carry none and every destruction request or approval is refused `KMS_RETENTION_BLOCKED`
//! after verification. No admin destroy over the wire succeeds until that source lands. The other facts the store
//! cannot supply take their refusing value where one exists (`retention_strict` true); none is an authorization.
//!
//! **Rotation material** ([`successor`]): serve releases no key material (its leases are decisions only,
//! `crate::session`). A rotation of a decision-only version (provider reference [`DECISION_ONLY_HANDLE`]) makes a
//! decision-only successor, as empty of key bytes as the old one. A rotation of a `local-software` version wrapped
//! under its namespace's NRK (`Software` material) gets a fresh KEK from CP-022 (`GenerateKekUnderRoot`, S4.14 CP-022
//! slice 3), stored wrapped under that NRK, which unseal opened. Any other material, a namespace without roots, or a
//! custody failure is refused `ERR_UNSUPPORTED` and nothing is written.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use nv_stx_identity::cert::{self, CertificateDer};
use nv_stx_identity::decision::MemberKey;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::revocation::client::{
    FeedClient, FeedClientConfig, FeedVoter, svc_leaf_client_config,
};
use nv_stx_identity::revocation::{FEED_CAP, MAX_MEMBER_KEYS, RevocationView};
use nv_stx_identity::signing::LeafRevocation;
use nv_stx_kms_core::admin::{
    AdminOutcome, AdminRefusal, DestroyOutcome, DestroyStandIns, ReplayCache, VerifyEnv,
    handle_admin_with, open_admin_replay, verify_admin_request,
};
use nv_stx_kms_core::destroy::ClearanceRefusal;
use nv_stx_kms_core::state::VersionCreate;
use nv_stx_kms_core::state::records::{KeyMaterialRef, KeyVersionRecord, NamespaceKeyDomainRecord};
use nv_stx_kms_core::state::store::NamespaceRoots;
use nv_stx_kms_proto::admin::{Body, KmsAdminResult, STATUS_OK, STATUS_REFUSED};
use nv_stx_kms_proto::keyref::KeyRef;
use nv_stx_types::id::{ClusterId, NodeId};

use crate::serve::{Service, read_input};
use crate::session::{feed_clock_ms, qualified_now};

/// The `svc` key's name in the role key store (`--svc-key-dir`): the file `kms-service.p8`.
pub(crate) const SVC_KEY_NAME: &str = "kms-service";
/// Largest `--svc-cert-chain` read.
const CHAIN_MAX: u64 = 64 * 1024;

/// The provider handle of a decision-only version: a statement that no key material exists for it (module docs
/// "Rotation material"), never key bytes or a custody handle.
pub(crate) const DECISION_ONLY_HANDLE: &[u8] = b"nv-stx-dev:decision-only";

/// Serve's rotation rule (module docs "Rotation material"): a decision-only version's successor is decision-only
/// under the same provider and construction; a `local-software` version wrapped under its namespace's NRK gets a
/// fresh KEK from CP-022, wrapped under that NRK; any other material has none here.
pub(crate) fn successor(
    roots: &NamespaceRoots,
    cur: &KeyVersionRecord,
    next: &KeyRef,
) -> Option<VersionCreate> {
    match &cur.material {
        KeyMaterialRef::Provider { provider, handle }
            if handle.as_slice() == DECISION_ONLY_HANDLE =>
        {
            Some(VersionCreate {
                material: KeyMaterialRef::Provider {
                    provider: *provider,
                    handle: DECISION_ONLY_HANDLE.to_vec(),
                },
                wrap_alg: cur.wrap_alg,
                wrapped_under: cur.wrapped_under,
                export_permitted: cur.export_permitted,
            })
        }
        KeyMaterialRef::Software { .. } => software_successor(roots, cur, next),
        _ => None,
    }
}

/// The provider ID of the transient `local-software` session a rotation opens (it labels the session only and is
/// never persisted; the lineage keeps its own `provider`).
#[cfg(feature = "provider-cp-022")]
const ROTATION_SESSION_PROVIDER: [u8; 16] = *b"nvstx-kms-rotate";

/// A fresh KEK for `next` under the NRK the current version is wrapped under (SEAM-22 §3.4, INV-KMS-04: generated,
/// never derived). `None` (refused `ERR_UNSUPPORTED`, nothing written) when the namespace has no roots here, the
/// current version names another NRK or construction, or custody fails.
#[cfg(feature = "provider-cp-022")]
fn software_successor(
    roots: &NamespaceRoots,
    cur: &KeyVersionRecord,
    next: &KeyRef,
) -> Option<VersionCreate> {
    use nv_stx_kms_core::custody::KMS_KWP_CTX_V1;
    software_kek(roots, next, cur.export_permitted, "rotation", |nrk| {
        cur.wrapped_under == Some(*nrk) && cur.wrap_alg == KMS_KWP_CTX_V1
    })
}

/// Serve's first-key rule for a security domain op 0x0201 adds (XO rulings of 13 Nov 2026, 2c extension): version 1
/// of its new lineage is a fresh KEK from CP-022 wrapped under the namespace's NRK (the NRK the key domain record
/// names), never exported (pool mode only). `None` (refused `ERR_UNSUPPORTED`, nothing written) when the namespace has
/// no roots here (a decision-only or restored domain), its roots are not the record's NRK, or custody fails.
pub(crate) fn first_key(
    roots: &NamespaceRoots,
    domain: &NamespaceKeyDomainRecord,
    first: &KeyRef,
) -> Option<VersionCreate> {
    software_first_key(roots, domain, first)
}

#[cfg(feature = "provider-cp-022")]
fn software_first_key(
    roots: &NamespaceRoots,
    domain: &NamespaceKeyDomainRecord,
    first: &KeyRef,
) -> Option<VersionCreate> {
    software_kek(roots, first, false, "security domain", |nrk| {
        *nrk == domain.nrk
    })
}

/// Without CP-022 linked, no first key version is made (fail closed).
#[cfg(not(feature = "provider-cp-022"))]
fn software_first_key(
    _roots: &NamespaceRoots,
    _domain: &NamespaceKeyDomainRecord,
    _first: &KeyRef,
) -> Option<VersionCreate> {
    None
}

/// A fresh KEK for `next` under its namespace's NRK, if `nrk_ok` accepts that NRK (SEAM-22 §3.4, INV-KMS-04: generated,
/// never derived).
#[cfg(feature = "provider-cp-022")]
fn software_kek(
    roots: &NamespaceRoots,
    next: &KeyRef,
    export_permitted: bool,
    op: &'static str,
    nrk_ok: impl FnOnce(&KeyRef) -> bool,
) -> Option<VersionCreate> {
    use nv_stx_cp_022_kms_adapters::software::LocalSoftwareProvider;
    use nv_stx_kms_core::custody::{
        CustodyProviderId, KMS_KWP_CTX_V1, NamespaceSession, ProviderCredentialRef,
        ProviderOperation, ProviderResult, kek_wrap_context,
    };
    let scope = next.domain().scope();
    let Some((nrk, slot)) = roots.nrk_slot(scope) else {
        tracing::warn!(
            code = "ERR_UNSUPPORTED",
            op,
            "no roots are held here for this namespace"
        );
        return None;
    };
    if !nrk_ok(nrk) {
        tracing::warn!(
            code = "ERR_UNSUPPORTED",
            op,
            "the key is not wrapped under this namespace's NRK"
        );
        return None;
    }
    let provider =
        LocalSoftwareProvider::new(CustodyProviderId::from_bytes(ROTATION_SESSION_PROVIDER).ok()?);
    let generated = NamespaceSession::open(&provider, scope, &ProviderCredentialRef::None)
        .and_then(|mut session| {
            session.execute(ProviderOperation::GenerateKekUnderRoot {
                key: *next,
                root: *nrk,
                nrk: slot,
                ctx: kek_wrap_context(next, nrk),
            })
        });
    match generated {
        Ok(ProviderResult::KekWrapped { blob, .. }) => Some(VersionCreate {
            material: KeyMaterialRef::Software { blob },
            wrap_alg: KMS_KWP_CTX_V1,
            wrapped_under: Some(*nrk),
            export_permitted,
        }),
        Ok(_) => None,
        Err(e) => {
            // SEAM-22 INV-KMS-30: the custody error names no key byte
            tracing::warn!(code = "ERR_UNSUPPORTED", op, error = %e, "CP-022 KEK generation failed");
            None
        }
    }
}

/// Without CP-022 linked, no software successor is made (fail closed).
#[cfg(not(feature = "provider-cp-022"))]
fn software_successor(
    _roots: &NamespaceRoots,
    _cur: &KeyVersionRecord,
    _next: &KeyRef,
) -> Option<VersionCreate> {
    None
}

/// SEAM-13 §3.16 rule 3: a verified feed view older than this is stale. Stale alerts (q122): `KmsAdmin` is served on
/// the last-known view with the [`STALE_ADVISORY`] warn, and a signer that view revokes is refused. It is also the
/// restart read's answer bound (an older answer does not count, so the read stays open and `KmsAdmin` stays refused,
/// fail closed).
pub(crate) const FEED_MAX_STALENESS_MS: u64 = 120_000;
/// The advisory a verified but stale feed view raises (SEAM-13 INV-ID-10, q122), the name L2b's services use.
pub(crate) const STALE_ADVISORY: &str = "revocation_feed_stale";
/// How far past this member's trusted time a feed snapshot's `issued_at_ms` may lie (the stand-in clock's width and
/// more); a later one is refused and never refreshes the view.
const FEED_MAX_SKEW_MS: u64 = 5_000;
/// The trust-bundle generation the `verifier_members` file is read as (the development bundle's, as storage's bed
/// reader): an answer announcing a higher one keeps the restart read open, so `KmsAdmin` stays refused (fail closed).
const VERIFIER_MEMBERS_BUNDLE_GENERATION: u64 = 1;
/// Largest `--svc-ca` and `--verifier-members` file read.
const INPUT_MAX: u64 = 64 * 1024;
/// A `--trust-domain` is 1..=255 bytes of printable ASCII.
const TRUST_DOMAIN_MAX: usize = 255;
/// An uncompressed SEC 1 P-256 point.
const P256_POINT_LEN: usize = 65;

/// The signer-check inputs as configured (module docs), unparsed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AdminArgs {
    pub(crate) svc_ca: Option<PathBuf>,
    pub(crate) trust_domain: Option<String>,
    pub(crate) cluster_id: Option<String>,
    pub(crate) node_id: Option<String>,
    pub(crate) feed_file: Option<PathBuf>,
    pub(crate) verifier_members: Option<PathBuf>,
    /// `verifier.api`'s address (`host:port` as a socket address).
    pub(crate) verifier_api: Option<String>,
    /// The node the verifier member's `verifier` leaf names (32 hex), checked at each handshake (SEAM-13 r11).
    pub(crate) verifier_node: Option<String>,
    pub(crate) svc_cert_chain: Option<PathBuf>,
    pub(crate) svc_key_dir: Option<PathBuf>,
}

/// Where the revocation feed comes from (module docs).
enum FeedSource {
    /// The interim signed snapshot file.
    File(PathBuf),
    /// SEAM-13's feed client on `verifier.api`.
    Verifier(FeedClient),
}

/// The signer-check inputs, parsed.
pub(crate) struct SignerInputs {
    cas: Vec<CertificateDer<'static>>,
    trust_domain: String,
    cluster: ClusterId,
    node: NodeId,
    feed: FeedSource,
    /// `(member id, SEC 1 point)` of each verifier member that may sign the feed.
    members: Vec<Member>,
}

/// Whether `KmsAdmin` can be verified at all on this member.
pub(crate) enum Signer {
    /// Every input is present and well formed.
    Ready(SignerInputs),
    /// These configuration keys are absent: every `KmsAdmin` is refused `ID_REVOCATION_FEED_STALE` (no feed configured
    /// fails closed; only a verified but stale view alerts instead, q122).
    Missing(Vec<&'static str>),
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Signer::Ready(i) => f
                .debug_struct("Ready")
                .field("cas", &i.cas.len())
                .field("trust_domain", &i.trust_domain)
                .field(
                    "feed",
                    &match i.feed {
                        FeedSource::File(_) => "file",
                        FeedSource::Verifier(_) => "verifier.api",
                    },
                )
                .field("members", &i.members.len())
                .finish_non_exhaustive(),
            Signer::Missing(m) => f.debug_tuple("Missing").field(m).finish(),
        }
    }
}

/// Exactly 32 lowercase hex digits (also [`crate::client_admission`]'s cluster ID).
pub(crate) fn hex16(key: &str, s: &str) -> Result<[u8; 16], String> {
    let mut out = [0u8; 16];
    hex_into(s, &mut out).ok_or_else(|| format!("`{key}` must be 32 lowercase hex digits"))?;
    Ok(out)
}

fn hex_into(s: &str, out: &mut [u8]) -> Option<()> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    if b.len() != out.len().checked_mul(2)? {
        return None;
    }
    let (pairs, _) = b.as_chunks::<2>();
    for (o, [hi, lo]) in out.iter_mut().zip(pairs) {
        *o = (digit(*hi)? << 4) | digit(*lo)?;
    }
    Some(())
}

/// One verifier member: its ID and its SEC 1 P-256 point.
type Member = ([u8; 16], Vec<u8>);

/// The verifier members file (module docs): at least one line, at most `MAX_MEMBER_KEYS`, no member twice.
fn parse_members(text: &[u8]) -> Result<Vec<Member>, String> {
    let text = std::str::from_utf8(text).map_err(|_| "`verifier_members`: not UTF-8".to_owned())?;
    let mut out: Vec<Member> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || {
            format!(
                "`verifier_members` line {}: expected `<member id> <public key>`",
                n + 1
            )
        };
        let mut f = line.split_ascii_whitespace();
        let (Some(id), Some(key), None) = (f.next(), f.next(), f.next()) else {
            return Err(bad());
        };
        let mut member = [0u8; 16];
        hex_into(id, &mut member).ok_or_else(bad)?;
        let mut point = vec![0u8; P256_POINT_LEN];
        hex_into(key, &mut point).ok_or_else(bad)?;
        if point.first() != Some(&0x04) {
            return Err(bad());
        }
        if out.iter().any(|(m, _)| *m == member) {
            return Err(format!(
                "`verifier_members` line {}: a member given twice",
                n + 1
            ));
        }
        out.push((member, point));
    }
    if out.is_empty() || out.len() > MAX_MEMBER_KEYS {
        return Err(format!(
            "`verifier_members` must name 1 to {MAX_MEMBER_KEYS} members"
        ));
    }
    Ok(out)
}

/// Loads the signer-check inputs (module docs). Absent keys give [`Signer::Missing`] and one warn line naming them;
/// a present but malformed input is `Err` (exit 78).
pub(crate) fn load_signer(a: &AdminArgs) -> Result<Signer, String> {
    // one feed source, and the client identity only with the verifier source (module docs)
    if a.feed_file.is_some() && a.verifier_api.is_some() {
        return Err("`feed_file` and `verifier_api` are two feed sources: give one".to_owned());
    }
    let client_identity = a.svc_cert_chain.is_some() || a.svc_key_dir.is_some();
    if a.verifier_api.is_some() != client_identity
        || a.verifier_api.is_some() != a.verifier_node.is_some()
        || a.svc_cert_chain.is_some() != a.svc_key_dir.is_some()
    {
        return Err(
            "`verifier_api`, `verifier_node`, `svc_cert_chain` and `svc_key_dir` are given together or not at all"
                .to_owned(),
        );
    }
    let feed_absent = a.feed_file.is_none() && a.verifier_api.is_none();
    let missing: Vec<&'static str> = [
        ("svc_ca", a.svc_ca.is_none()),
        ("trust_domain", a.trust_domain.is_none()),
        ("cluster_id", a.cluster_id.is_none()),
        ("node_id", a.node_id.is_none()),
        ("verifier_api or feed_file", feed_absent),
        ("verifier_members", a.verifier_members.is_none()),
    ]
    .into_iter()
    .filter_map(|(k, absent)| absent.then_some(k))
    .collect();
    let (Some(svc_ca), Some(trust_domain), Some(cluster_id), Some(node_id), Some(members), false) = (
        &a.svc_ca,
        &a.trust_domain,
        &a.cluster_id,
        &a.node_id,
        &a.verifier_members,
        feed_absent,
    ) else {
        tracing::warn!(
            code = "ID_REVOCATION_FEED_STALE",
            missing = ?missing,
            "KmsAdmin signer-check inputs absent: every KmsAdmin is refused (unseal is unaffected)"
        );
        return Ok(Signer::Missing(missing));
    };
    let ca_pem = read_input(svc_ca, INPUT_MAX, false)?;
    let cas = cert::pem_certificates(&ca_pem).map_err(|e| format!("`svc_ca`: {}", e.as_str()))?;
    if cas.is_empty() {
        return Err("`svc_ca` holds no certificate".to_owned());
    }
    if trust_domain.is_empty()
        || trust_domain.len() > TRUST_DOMAIN_MAX
        || !trust_domain.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("`trust_domain` must be 1-255 printable characters".to_owned());
    }
    let cluster = ClusterId::from_bytes(hex16("cluster_id", cluster_id)?)
        .map_err(|_| "`cluster_id` is not a cluster ID".to_owned())?;
    let node = NodeId::from_bytes(hex16("node_id", node_id)?)
        .map_err(|_| "`node_id` is not a node ID".to_owned())?;
    let members = parse_members(&read_input(members, INPUT_MAX, false)?)?;
    let feed = match (
        &a.feed_file,
        &a.verifier_api,
        &a.verifier_node,
        &a.svc_cert_chain,
        &a.svc_key_dir,
    ) {
        (Some(f), None, None, None, None) => FeedSource::File(f.clone()),
        (None, Some(addr), Some(vnode), Some(chain), Some(dir)) => {
            let verifier: SocketAddr = addr
                .parse()
                .map_err(|_| "`verifier_api` is not a socket address (host:port)".to_owned())?;
            let verifier_node = NodeId::from_bytes(hex16("verifier_node", vnode)?)
                .map_err(|_| "`verifier_node` is not a node ID".to_owned())?;
            FeedSource::Verifier(start_feed_client(
                (verifier, verifier_node),
                &ca_pem,
                trust_domain,
                cluster,
                &members,
                chain,
                dir,
            )?)
        }
        // the checks at the top leave no other combination
        _ => return Err("the feed source is not configured consistently".to_owned()),
    };
    Ok(Signer::Ready(SignerInputs {
        cas,
        trust_domain: trust_domain.clone(),
        cluster,
        node,
        feed,
        members,
    }))
}

/// Starts SEAM-13's feed client on `verifier.api` with this member's own `svc` leaf (module docs). The restart read
/// (SEAM-13 §3.3 item 8, r11) has one voter: the one verifier member at `verifier` = (address, node its leaf names),
/// so `members` must name exactly that member; a voter list for several members is owed (a refusal, never a guess).
fn start_feed_client(
    (verifier, verifier_node): (SocketAddr, NodeId),
    ca_pem: &[u8],
    trust_domain: &str,
    cluster: ClusterId,
    members: &[Member],
    chain: &std::path::Path,
    key_dir: &std::path::Path,
) -> Result<FeedClient, String> {
    let anchors =
        cert::trust_anchors(ca_pem).map_err(|e| format!("`svc_ca` as anchors: {}", e.as_str()))?;
    let chain: Vec<Vec<u8>> = cert::pem_certificates(&read_input(chain, CHAIN_MAX, false)?)
        .map_err(|e| format!("`svc_cert_chain`: {}", e.as_str()))?
        .iter()
        .map(|c| c.as_ref().to_vec())
        .collect();
    if chain.is_empty() {
        return Err("`svc_cert_chain` holds no certificate".to_owned());
    }
    // SEAM-13 INV-ID-14: the svc key stays in the role key store; the client signs each handshake through it
    let store = FileKeyStore::open(key_dir).map_err(|e| format!("`svc_key_dir`: {e}"))?;
    let store: Arc<dyn ServiceKeyStore + Send + Sync> = Arc::new(store);
    let [(member_id, public_key)] = members else {
        return Err(
            "`verifier_api` reads one verifier member: `verifier_members` must name exactly one"
                .to_owned(),
        );
    };
    let tls = svc_leaf_client_config(
        store,
        SVC_KEY_NAME,
        &chain,
        anchors,
        trust_domain,
        verifier_node,
    )
    .map_err(|e| format!("`svc_key_dir`/`svc_cert_chain`: {e}"))?;
    let client = FeedClient::spawn(FeedClientConfig {
        voters: vec![FeedVoter {
            member_id: *member_id,
            node: verifier_node,
            addr: verifier,
            public_key: public_key.clone(),
            tls,
        }],
        trust_domain: trust_domain.to_owned(),
        cluster_id: *cluster.as_bytes(),
        bundle_generation: VERIFIER_MEMBERS_BUNDLE_GENERATION,
        max_staleness_ms: FEED_MAX_STALENESS_MS,
        max_skew_ms: FEED_MAX_SKEW_MS,
        now_ms: feed_clock_ms,
    })
    .map_err(|e| format!("the revocation feed client: {e}"))?;
    tracing::info!(
        verifier = %verifier,
        max_staleness_ms = FEED_MAX_STALENESS_MS,
        clock = "wall-clock stand-in",
        "KmsAdmin revocation feed client started"
    );
    Ok(client)
}

/// The admin path's own state, behind one lock (module docs step 2).
#[derive(Default)]
pub(crate) struct AdminState {
    /// The feed file's last verified view; `None` until a feed file first verifies (the verifier source keeps its view
    /// in its client).
    view: Option<RevocationView>,
    /// The replay cache, seeded from the store at the first `KmsAdmin` after unseal.
    replay: Option<ReplayCache>,
    /// Whether the [`STALE_ADVISORY`] warn has fired for the current crossing of [`FEED_MAX_STALENESS_MS`].
    stale_alerted: bool,
}

/// The signer check's revocation knowledge: the last-known verified feed view (module docs "The feed source").
struct LastKnown<'a>(&'a RevocationView);

impl LeafRevocation for LastKnown<'_> {
    // SEAM-13 INV-ID-10: (q122) a stale view alerts, never refuses; a revoked signer is refused
    fn is_fresh(&self, now_ms: u64, _max_staleness_ms: u64) -> bool {
        verified(self.0, now_ms)
    }
    fn revokes_leaf(&self, serial: &[u8], node: &[u8; 16], lineage: &[[u8; 16]]) -> bool {
        self.0.revokes_leaf(serial, node, lineage)
    }
}

/// Whether `view` holds verified revocation knowledge: a snapshot installed (a verified file, or the completed restart
/// read) and the date of its last applied message. A view only ever holds verified, never future-dated messages
/// (`RevocationView::apply_at`); before its snapshot (restart read open, nothing verified yet) it holds none, so the
/// signer check refuses `ID_REVOCATION_FEED_STALE` (fail closed). Its age is not judged here ([`stale_alert`]).
fn verified(view: &RevocationView, now_ms: u64) -> bool {
    view.generation().is_some() && view.age_ms(now_ms).is_some()
}

/// SEAM-13 INV-ID-10 (q122): one warn line each time a verified view crosses [`FEED_MAX_STALENESS_MS`] (the advisory
/// [`STALE_ADVISORY`] and the age in seconds, never a key byte or request field), re-armed when the view is current
/// again. Returns the age in seconds when it warned.
fn stale_alert(alerted: &mut bool, view: &RevocationView, now_ms: u64) -> Option<u64> {
    if !verified(view, now_ms) {
        return None;
    }
    let age_ms = view.age_ms(now_ms)?;
    let age_s = age_ms / 1000;
    if age_ms <= FEED_MAX_STALENESS_MS {
        if std::mem::take(alerted) {
            tracing::info!(
                advisory = STALE_ADVISORY,
                age_s,
                "the revocation feed view is current again"
            );
        }
        return None;
    }
    if std::mem::replace(alerted, true) {
        return None;
    }
    tracing::warn!(
        advisory = STALE_ADVISORY,
        age_s,
        max_staleness_s = FEED_MAX_STALENESS_MS / 1000,
        "the revocation feed view is stale: KmsAdmin is served on the last-known view, a signer it revokes is refused"
    );
    Some(age_s)
}

/// Re-reads and applies the feed file; on any failure the held view is kept (and ages out).
fn refresh_feed(
    view: &mut Option<RevocationView>,
    feed_file: &std::path::Path,
    inputs: &SignerInputs,
    now_ms: u64,
) {
    let cap = u64::try_from(FEED_CAP).unwrap_or(u64::MAX);
    let Ok(bytes) = read_input(feed_file, cap, false) else {
        tracing::warn!(
            code = "ID_REVOCATION_FEED_STALE",
            "the revocation feed file is unreadable: the last verified view is kept"
        );
        return;
    };
    let keys: Vec<MemberKey<'_>> = inputs
        .members
        .iter()
        .map(|(member_id, public_key)| MemberKey {
            member_id: *member_id,
            public_key,
        })
        .collect();
    let v = view.get_or_insert_with(|| {
        RevocationView::new(&inputs.trust_domain, *inputs.cluster.as_bytes())
    });
    // a refused message changes nothing in the view (RevocationView::apply)
    if let Err(e) = v.apply_at(&bytes, &keys, now_ms, FEED_MAX_SKEW_MS) {
        tracing::warn!(
            code = e.code().as_str(),
            "the revocation feed file did not verify: the last verified view is kept"
        );
    }
    if v.generation().is_none() {
        *view = None;
    }
}

/// The SEAM-20 code name of a refusal (every `AdminRefusal` names one; the fallbacks are fail-closed names).
fn refusal_code(r: &AdminRefusal) -> &'static str {
    r.code().unwrap_or(match r {
        AdminRefusal::Signer(_) | AdminRefusal::Assertion(_) => "AUZ_TOKEN_INVALID",
        _ => "ERR_INTERNAL",
    })
}

fn outcome_label(o: &AdminOutcome) -> &'static str {
    match o {
        AdminOutcome::Destroy(DestroyOutcome::ApprovalPending { .. }) => "approval-pending",
        AdminOutcome::Destroy(DestroyOutcome::Approved { .. }) => "approved",
        AdminOutcome::Destroy(DestroyOutcome::DestroyPending { .. }) => "destroy-pending",
        AdminOutcome::Destroy(DestroyOutcome::Cancelled { .. }) => "cancelled",
        AdminOutcome::Destroy(DestroyOutcome::Destroyed { .. }) => "destroyed",
        AdminOutcome::Revoked { .. } => "revoked",
        AdminOutcome::Retired => "retired",
        AdminOutcome::Rotated { .. } => "rotated",
        AdminOutcome::Key(_) => "key-read",
        AdminOutcome::Keys(_) => "keys-listed",
        AdminOutcome::Registered(_) => "security-domain-registered",
    }
}

/// The success body: op 0x0228's `GetKeyAnswer` or `ListKeysAnswer`, op 0x0201's `RegisterSecurityDomainResult`, empty
/// for every other op.
fn outcome_body(o: &AdminOutcome) -> Result<Vec<u8>, &'static str> {
    let encoded = match o {
        AdminOutcome::Key(view) => view.answer().encode_body(),
        AdminOutcome::Keys(list) => list.answer().encode_body(),
        AdminOutcome::Registered(r) => r.answer().encode_body(),
        _ => return Ok(Vec::new()),
    };
    encoded.map(|b| b.to_vec()).map_err(|_| "ERR_INTERNAL")
}

/// The answer to one `KmsAdmin` (module docs step 4).
pub(crate) fn handle(svc: &Service, request: &[u8]) -> KmsAdminResult {
    match run(svc, request).and_then(|(o, index)| Ok((outcome_body(&o)?, o, index))) {
        Ok((body, outcome, index)) => {
            tracing::info!(
                entry = index,
                outcome = outcome_label(&outcome),
                "KmsAdmin handled"
            );
            KmsAdminResult {
                status: STATUS_OK,
                body,
                approval_id: Vec::new(),
                audit_index: index,
                detail: String::new(),
            }
        }
        Err(code) => {
            tracing::warn!(code, "KmsAdmin refused");
            refused(code)
        }
    }
}

/// The refusal answer: the code name only, so equal codes are equal bytes.
pub(crate) fn refused(code: &'static str) -> KmsAdminResult {
    KmsAdminResult {
        status: STATUS_REFUSED,
        body: Vec::new(),
        approval_id: Vec::new(),
        audit_index: 0,
        detail: code.to_owned(),
    }
}

fn run(svc: &Service, request: &[u8]) -> Result<(AdminOutcome, u64), &'static str> {
    // SEAM-22 INV-KMS-14: nothing of a request is read while sealed
    let auth = svc.authority.get().ok_or("KMS_SEALED")?;
    let Signer::Ready(inputs) = &svc.signer else {
        return Err("ID_REVOCATION_FEED_STALE");
    };
    let mut state = svc.admin.lock().map_err(|_| "ERR_INTERNAL")?;
    let AdminState {
        view,
        replay,
        stale_alerted,
    } = &mut *state;
    if replay.is_none() {
        // SEAM-14 OD-AUZ-27: (owner decision, 9 Nov 2026, amended) never an empty cache over a store that holds
        // live nonces
        let store = auth.store().map_err(|_| "AUZ_DEPENDENCY_UNAVAILABLE")?;
        *replay = Some(open_admin_replay(&store).map_err(|e| refusal_code(&e))?);
    }
    let replay = replay.as_mut().ok_or("AUZ_DEPENDENCY_UNAVAILABLE")?;
    let now = qualified_now(inputs.node).map_err(|_| "AUZ_TIME_UNTRUSTED")?;
    let now_ms = u64::try_from(now.upper().as_millis()).map_err(|_| "AUZ_TIME_UNTRUSTED")?;
    if let FeedSource::File(f) = &inputs.feed {
        refresh_feed(view, f, inputs, now_ms);
    }
    // one entry above the last applied, under the sessions' lock (lock order: applied, then the store)
    let mut applied = auth.applied.lock().map_err(|_| "ERR_INTERNAL")?;
    let index = applied.checked_add(1).ok_or("ERR_INTERNAL")?;
    let facts = DestroyStandIns {
        entry: auth.entry(index, now),
        // guard 2: never fabricated (module docs); no issuer is wired yet
        clearance: Err(ClearanceRefusal::NotIssued),
        backup_key_dependencies: 0,
        retained_kms_backups: 0,
        leader_change_lease_floor: None,
        retention_strict: true,
    };
    let verify = |feed: Option<&dyn LeafRevocation>, replay: &mut ReplayCache| {
        let env = VerifyEnv {
            authority_id: auth.authority_id(),
            member: auth.member,
            trusted_now: Some(now),
            svc_issuing_cas: &inputs.cas,
            trust_domain: &inputs.trust_domain,
            cluster: inputs.cluster,
            own_node: inputs.node,
            feed,
            // passed through, never the refusal: `LastKnown` judges only that a verified view is held
            max_feed_staleness_ms: FEED_MAX_STALENESS_MS,
            facts: &facts,
        };
        verify_admin_request(request, &env, replay)
    };
    // SEAM-13 INV-ID-10: (q122) a stale view alerts, never refuses; a revoked signer is refused
    let verified = match &inputs.feed {
        FeedSource::File(_) => {
            let known = view.as_ref().map(|v| {
                stale_alert(stale_alerted, v, now_ms);
                LastKnown(v)
            });
            verify(known.as_ref().map(|k| k as &dyn LeafRevocation), replay)
        }
        // SEAM-13 INV-ID-10: the client's view holds only verified feed messages; its age is judged on this request's
        // own trusted time
        FeedSource::Verifier(client) => client.with_view(|v| {
            stale_alert(stale_alerted, v, now_ms);
            verify(Some(&LastKnown(v) as &dyn LeafRevocation), replay)
        }),
    }
    .map_err(|e| refusal_code(&e))?;
    let mut store = auth.store_mut().map_err(|_| "ERR_INTERNAL")?;
    // op 0x0225 (destruction), 0x0222 (RevokeKey), 0x0220 (RotateKey), 0x0228 (GetKey/ListKeys) or 0x0201
    // (RegisterSecurityDomain: no run-time key domain is made here, a local-software domain's roots need ARR; a new
    // security domain's first key version is a fresh KEK under the namespace's NRK), by the op the verified assertion
    // bound
    let out = handle_admin_with(
        &mut store,
        verified,
        &|cur, next| successor(&auth.roots, cur, next),
        &|domain, first| first_key(&auth.roots, domain, first),
    );
    drop(store);
    // the handler wrote at `index` (the op's transaction or its nonce alone); a later entry starts above it
    *applied = index;
    drop(applied);
    out.map(|o| (o, index)).map_err(|e| refusal_code(&e))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use super::*;

    /// DENY: a `Software` version with no roots held for its namespace, or one not wrapped under an NRK, gets no
    /// successor (refused `ERR_UNSUPPORTED`, nothing written; never a version without material). PRESERVE: a
    /// decision-only version still gets its decision-only successor.
    #[test]
    fn rotation_rule_fails_closed_without_roots_and_keeps_decision_only() {
        use nv_stx_kms_core::policy::KeyVersionState;
        use nv_stx_kms_proto::keyref::{KeyDomain, KeyVersion};
        use nv_stx_kms_proto::lease_types::AuthorityStamp;
        use nv_stx_kms_proto::registry::KeyPurpose;
        use nv_stx_types::id::{
            CustodyProviderId, KeyAuthorityId, KeyId, KmsMemberId, NamespaceId, TenantId,
        };
        use nv_stx_types::scope::NamespaceScope;
        let id = |b: u8| {
            let mut a = [0u8; 16];
            a[0] = 1;
            a[15] = b;
            a
        };
        let scope = NamespaceScope {
            tenant: TenantId::from_bytes(id(1)).unwrap(),
            namespace: NamespaceId::from_bytes(id(2)).unwrap(),
        };
        let domain = KeyDomain::new(scope, None, KeyPurpose::MetadataValue).unwrap();
        let kref = |kid: u8, v: u64| {
            KeyRef::new(
                KeyAuthorityId::from_bytes(id(3)).unwrap(),
                domain,
                KeyId::from_bytes(id(kid)).unwrap(),
                KeyVersion::new(v).unwrap(),
            )
        };
        let stamp = AuthorityStamp::new(1, 1, KmsMemberId::from_bytes(id(4)).unwrap());
        let rec = |material, wrapped_under| KeyVersionRecord {
            key: kref(5, 1),
            state: KeyVersionState::Active,
            state_generation: 1,
            material,
            wrap_alg: 0x0101,
            wrapped_under,
            created_stamp: stamp,
            state_stamp: stamp,
            export_permitted: true,
            backup_coverage: None,
            destroy: None,
            decrypt_only_since_ms: None,
        };
        let none = NamespaceRoots::default();
        let next = kref(5, 2);
        let software = KeyMaterialRef::Software {
            blob: vec![0x11; 40],
        };
        assert!(successor(&none, &rec(software.clone(), Some(kref(9, 1))), &next).is_none());
        assert!(successor(&none, &rec(software, None), &next).is_none());
        let decision_only = KeyMaterialRef::Provider {
            provider: CustodyProviderId::from_bytes(id(6)).unwrap(),
            handle: DECISION_ONLY_HANDLE.to_vec(),
        };
        let s = successor(&none, &rec(decision_only.clone(), None), &next).unwrap();
        assert_eq!(s.material, decision_only);
    }

    /// SEAM-13 INV-ID-10 under operator ruling q122, on a real member-signed view (the dev-only `verifier` edge signs
    /// it), at the age bound and past it:
    /// - DENY: a signer the stale view revokes (its serial or its node) is still revoked for the signer check.
    /// - ALLOW: the same stale view counts as held (`is_fresh` true, so the check goes on to the revocation step), and
    ///   the [`STALE_ADVISORY`] warn fires once per crossing with the age in seconds, re-armed once current again.
    /// - PRESERVE (deny): a view with no snapshot (nothing verified yet, the restart read open), and one whose only
    ///   message was signed by no configured member or dated beyond the skew, holds nothing: refused, no advisory.
    #[test]
    fn q122_a_stale_view_alerts_and_still_revokes_a_view_without_a_snapshot_refuses() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
        use nv_stx_identity::decision::SelfApprovalGuard;
        use nv_stx_identity::decision::signer::AdmissionSigner;
        use nv_stx_identity::evidence::{DeploymentProfile, IdentityTypes};
        use nv_stx_identity::revocation::{RevocationEntry, RevocationFeed, Subject};

        #[derive(Debug, Clone, PartialEq, Eq)]
        struct Ty;
        impl IdentityTypes for Ty {
            type NodeId = [u8; 16];
            type ChallengeId = u64;
            type EvidenceId = u64;
            type VerifierMemberId = [u8; 16];
            type KeyEpoch = u32;
            type PolicyGeneration = u64;
            type HardwareClass = String;
            type Requester = ([u8; 16], &'static str);
            fn is_verifier_on(requester: &Self::Requester, node: &[u8; 16]) -> bool {
                requester.0 == *node && requester.1 == "verifier"
            }
            fn class_profile(_: &String) -> DeploymentProfile {
                DeploymentProfile::Bluefield
            }
        }
        const TD: &str = "dev-q122";
        const CLUSTER: [u8; 16] = [0x0c; 16];
        const MEMBER: [u8; 16] = [0xa7; 16];
        const HOST: [u8; 16] = [0x51; 16];
        const REVOKED_NODE: [u8; 16] = [0x0d; 16];
        const VALID_NODE: [u8; 16] = [0x0e; 16];
        const SERIAL: &[u8] = &[0x01, 0x23, 0x45];
        let signer_of = || {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &SystemRandom::new(),
            )
            .unwrap();
            let key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
            let public = key.public_key().as_ref().to_vec();
            let s: AdmissionSigner<Ty> = AdmissionSigner::new(
                SelfApprovalGuard::new(HOST, (HOST, "verifier"), (HOST, "worker")),
                MEMBER,
                key,
            );
            (s, public)
        };
        let (signer, public) = signer_of();
        let keys = [MemberKey {
            member_id: MEMBER,
            public_key: &public,
        }];
        let t0 = 1_793_577_600_000u64;
        let entry = |id: u8, subject: Subject| RevocationEntry {
            id: [id; 16],
            subject,
            reason: 1,
            effective_generation: 1,
            effective_from_ms: t0,
            issued_by: MEMBER,
        };
        let snapshot = RevocationFeed {
            cluster_id: CLUSTER,
            trust_domain: TD.to_owned(),
            generation: 1,
            base_generation: 0,
            issued_at_ms: t0,
            entries: vec![
                entry(
                    1,
                    Subject::Node {
                        node_id: REVOKED_NODE,
                        below_key_epoch: None,
                    },
                ),
                entry(
                    2,
                    Subject::Certificate {
                        serial: SERIAL.to_vec(),
                    },
                ),
            ],
            trust_bundle_generation: 1,
            heartbeat: false,
        };
        let bytes = signer.sign_feed(&snapshot).unwrap();

        // PRESERVE (deny): no snapshot held, or only refused messages: nothing to judge with, no advisory
        let mut alerted = false;
        let empty = RevocationView::new(TD, CLUSTER);
        assert!(!LastKnown(&empty).is_fresh(t0, FEED_MAX_STALENESS_MS));
        assert_eq!(stale_alert(&mut alerted, &empty, t0 + 600_000), None);
        let (stranger, _) = signer_of();
        let mut foreign = RevocationView::new(TD, CLUSTER);
        assert!(
            foreign
                .apply_at(
                    &stranger.sign_feed(&snapshot).unwrap(),
                    &keys,
                    t0,
                    FEED_MAX_SKEW_MS
                )
                .is_err()
        );
        let mut future = RevocationView::new(TD, CLUSTER);
        assert!(
            future
                .apply_at(&bytes, &keys, t0 - FEED_MAX_SKEW_MS - 1, FEED_MAX_SKEW_MS)
                .is_err()
        );
        for v in [&foreign, &future] {
            assert!(!LastKnown(v).is_fresh(t0, FEED_MAX_STALENESS_MS));
            assert_eq!(stale_alert(&mut alerted, v, t0 + 600_000), None);
        }
        assert!(!alerted);

        let mut view = RevocationView::new(TD, CLUSTER);
        assert_eq!(
            view.apply_at(&bytes, &keys, t0, FEED_MAX_SKEW_MS).unwrap(),
            1
        );
        // at the bound: current, no advisory (the old rule's last fresh instant, unchanged)
        let at_bound = t0 + FEED_MAX_STALENESS_MS;
        assert!(view.is_fresh(at_bound, FEED_MAX_STALENESS_MS));
        assert_eq!(stale_alert(&mut alerted, &view, at_bound), None);
        // past it: the old rule refused here; q122 judges with the last-known view
        let stale = at_bound + 5_000;
        assert!(
            !view.is_fresh(stale, FEED_MAX_STALENESS_MS),
            "harness: the view is stale"
        );
        let known = LastKnown(&view);
        assert!(
            known.is_fresh(stale, FEED_MAX_STALENESS_MS),
            "ALLOW: served"
        );
        // DENY: a revoked signer is refused on the stale view, by serial and by node
        assert!(known.revokes_leaf(SERIAL, &VALID_NODE, &[]));
        assert!(known.revokes_leaf(&[0x09], &REVOKED_NODE, &[]));
        // ALLOW: a valid signer is not revoked by it
        assert!(!known.revokes_leaf(&[0x09], &VALID_NODE, &[]));
        // the advisory: once per crossing, the age in seconds
        assert_eq!(stale_alert(&mut alerted, &view, stale), Some(125));
        assert!(alerted);
        assert_eq!(stale_alert(&mut alerted, &view, stale + 60_000), None);
        // a fresh snapshot re-arms it; the next crossing warns again
        let mut next = snapshot.clone();
        next.generation = 2;
        next.issued_at_ms = stale;
        view.apply_at(
            &signer.sign_feed(&next).unwrap(),
            &keys,
            stale,
            FEED_MAX_SKEW_MS,
        )
        .unwrap();
        assert_eq!(stale_alert(&mut alerted, &view, stale + 1_000), None);
        assert!(!alerted);
        let again = stale + FEED_MAX_STALENESS_MS + 30_000;
        assert_eq!(stale_alert(&mut alerted, &view, again), Some(150));
    }

    /// ALLOW: the members file and the IDs in their one form. DENY: every other form, refused rather than guessed.
    #[test]
    fn signer_inputs_parse_in_one_form_and_refuse_the_rest() {
        let id = "a7".repeat(16);
        let point = format!("04{}", "11".repeat(64));
        let ok = format!("# verifier members\n\n{id} {point}\n");
        assert_eq!(
            parse_members(ok.as_bytes()).unwrap(),
            vec![([0xa7; 16], {
                let mut p = vec![0x11; 65];
                p[0] = 0x04;
                p
            })]
        );
        for bad in [
            String::new(),
            format!("{id}\n"),
            format!("{id} {point} extra\n"),
            format!("{} {point}\n", "A7".repeat(16)),
            format!("{id} 02{}\n", "11".repeat(64)),
            format!("{id} {point}\n{id} {point}\n"),
            format!("{} {point}\n", "a7".repeat(15)),
        ] {
            assert!(parse_members(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert_eq!(hex16("k", &"0b".repeat(16)).unwrap(), [0x0b; 16]);
        for bad in [
            "0B".repeat(16),
            "0b".repeat(15),
            "0b".repeat(17),
            "zz".repeat(16),
        ] {
            assert!(hex16("k", &bad).is_err(), "{bad}");
        }
        // every input absent: missing, never an error (the start goes on)
        match load_signer(&AdminArgs::default()).unwrap() {
            Signer::Missing(m) => assert_eq!(m.len(), 6),
            Signer::Ready(_) => panic!("nothing was configured"),
        }
        // slice 3c: one feed source, and the client identity exactly with the verifier source; any other combination
        // refuses the start (before any file is read)
        let p = |s: &str| Some(PathBuf::from(s));
        let full = AdminArgs {
            verifier_api: Some("127.0.0.1:7443".to_owned()),
            verifier_node: Some("0c".repeat(16)),
            svc_cert_chain: p("/chain.pem"),
            svc_key_dir: p("/keys"),
            ..AdminArgs::default()
        };
        for bad in [
            // the restart read's voter names the verifier's node: an address without it refuses the start
            AdminArgs {
                verifier_node: None,
                ..full.clone()
            },
            AdminArgs {
                feed_file: p("/feed.v1"),
                ..full.clone()
            },
            AdminArgs {
                svc_cert_chain: None,
                ..full.clone()
            },
            AdminArgs {
                svc_key_dir: None,
                ..full.clone()
            },
            AdminArgs {
                verifier_api: None,
                ..full.clone()
            },
            AdminArgs {
                verifier_api: None,
                svc_key_dir: None,
                feed_file: p("/feed.v1"),
                ..full.clone()
            },
        ] {
            assert!(load_signer(&bad).is_err(), "{bad:?}");
        }
        // the verifier source alone is a source: only the other five keys are missing
        match load_signer(&full).unwrap() {
            Signer::Missing(m) => assert_eq!(
                m,
                vec![
                    "svc_ca",
                    "trust_domain",
                    "cluster_id",
                    "node_id",
                    "verifier_members"
                ]
            ),
            Signer::Ready(_) => panic!("the signer inputs are absent"),
        }
    }
}
