//! `nv-stx-verifier serve`: `verifier.api` (SEAM-12 0x0040, port 7470, `tls.service`, ALPN `nvid/1`) (S4.17,
//! WP-D3-17 slice 1; S5.4 slice 3, WP-D4-04 task 0).
//!
//! ```text
//! nv-stx-verifier serve --tls-chain FILE --tls-key FILE --member-key FILE (--journal-raft DIR | --journal FILE)
//!     --node NODE_ID --listen IP[:PORT] --associations FILE [--run-file FILE] [--heartbeat-ms N]
//! nv-stx-verifier serve --dir DEV_ROOT_DIR --node NODE_ID --listen IP[:PORT] --associations FILE [--run-file FILE]
//!     [--member-key FILE] [--journal FILE | --journal-raft DIR] [--time-source host|none] [--heartbeat-ms N]
//!     [--device-ttl-ms N] [--service-ttl-ms N]                                  (feature dev-host-verifier only)
//! ```
//!
//! **Two modes, one listener (S5.4 slice 3).** This module is the part both modes share and the *production* mode,
//! which every build has (the default `bluefield` and the `generic` profile). The *development* mode is the submodule
//! `dev` (`serve/dev.rs`), compiled only under the feature `dev-host-verifier` (operator ruling q74 (c), 9 November 2026: the
//! development root stays on its card): it alone loads a development root (`--dir`), issues leaves from it and
//! answers admission requests. `--dir` selects it; without `--dir` the mode is production. A build without the
//! feature refuses every development-only argument ([`DEV_ONLY_FLAGS`]) before any other check and before any file is
//! read ([`ArgsError::DevelopmentOnly`], exit 78 `ID_DEVELOPMENT_MODE_FORBIDDEN` in `main.rs`).
//!
//! **The production mode.**
//! * **Identity.** `--tls-chain` (PEM, leaf first) and `--tls-key` (a PKCS#8 `PRIVATE KEY` PEM) are the
//!   operator-provisioned `verifier` leaf and its key; no development root is read and no leaf is issued. The leaf's
//!   identity URI (§3.12) must name role `verifier`, no qualifier, the node `--node` and a production trust domain (a
//!   `dev-*` leaf is refused, INV-ID-17); the trust domain and cluster of the feed are the URI's. The key file is used
//!   only when it is this process's private regular file (INV-ID-58), and the chain and key must match.
//! * **Callers.** The associated cards' `MK` certificates (`--associations`, INV-ID-44), as before; no `svc` leaf is a
//!   caller (no service-identity issuer exists before the bootstrap ceremony, so no `agent`, `lb`, `storage` or `kms`
//!   leaf can chain to one).
//! * **Admission and the bootstrap ceremony** (S5.4 P3, WP-D4-04 task 2; INV-ID-40, INV-ID-41). Every admission
//!   request first passes [`ceremony_gate`]: before this member's journal holds the ceremony record (the security
//!   administrator's root-signed bootstrap artefact, `--bootstrap-artefact` with `--bootstrap-root-pin`), it is refused
//!   as before: `OpenChallenge` and `SubmitEvidence` with `ID_UNSUPPORTED_EVIDENCE_FORMAT`, `RequestServiceAdmission`
//!   with `ID_ADMISSION_MISSING`. After it, on the first member, on the artefact's bootstrap leaf and inside the
//!   artefact's window, the request proceeds to the next check ([`production_answer`]), which still refuses it (no
//!   production `AdmissionPolicy` admits a format yet); another member, another leaf or a past window is refused by the
//!   gate (`ID_ADMISSION_MISSING`, `ID_ADMISSION_EXPIRED`: the replacement artefacts the second member issues are
//!   owed). Each refusal is logged. No decision, challenge or leaf is ever issued.
//! * **The ceremony record** (S5.4 P3). `--bootstrap-artefact FILE --bootstrap-root-pin HEX` (both, `--journal-raft`
//!   only): the artefact (this process's private file) must verify under the pin (64 hex digits, SHA-256 of the cluster
//!   identity root's SPKI) for the leaf's trust domain and cluster, inside its window, naming `--node`, this serve's
//!   leaf, this member (its member key) and the journal's node; then it is recorded once in the journal
//!   (`journal::raft::MemberControl::record_ceremony`). The same artefact again changes nothing; any other refuses the
//!   start (exit 78), as does one that does not verify. The run file says `ceremony=recorded` with the root pin, the
//!   pinned approval key's SPKI digest, the founder and the window's end, or `ceremony=none`.
//! * **The feed.** `--member-key` (required) signs it, so a restarted member's feed verifies under the key its
//!   consumers hold; a journal (required: `--journal-raft DIR`, or `--journal FILE`) keeps every entry, so a published
//!   revocation survives a restart. An associated, unrevoked node's `MK` session reads it (`GetRevocationSnapshot`,
//!   `WatchRevocations`), as before. Its entries come from `--associations`: a SIGHUP reload that raises a node's `MK`
//!   key epoch (the administrator's approval of a rotation, SEAM-13 §3.5) appends a `Node` entry revoking every
//!   decision below the new epoch.
//! * **Card replacement and quarantine** (S5.4 P4, SEAM-13 §3.22, INV-ID-13, INV-ID-34; both modes). An associations
//!   line may end in `replaces=<old node_id>`: the administrator's approval that this card (a new `NodeId` with its own
//!   `MK`) replaces the old node, which must be associated (or already quarantined) and is then no longer listed. The
//!   reload (or the start) appends a `Node` entry with no key-epoch bound and reason 2 (node replaced) before it
//!   accepts the new association, so every decision of the old node is revoked and the node is quarantined. With a
//!   journal (`--journal-raft` or `--journal`, which the production mode requires) the entry, and so the quarantine,
//!   survives a restart; a development serve without a journal keeps it in memory and loses it at a restart, like
//!   every revocation. A quarantined node that returns (listed again) gets `ID_ADMISSION_REVOKED` on every admission
//!   request, before the mode's own checks, and its `MK` session loses the feed read; its unexpired `agent` and service
//!   leaves can still read the feed (revocations only, nothing it could be admitted with). No key epoch lifts the
//!   quarantine, only a new `NodeId`. The new card inherits nothing: its device lineage, decisions and association are
//!   its own.
//! * **Time.** The feed's `issued_at_ms` and generations come from the host clock; SEAM-06 trusted time is owed (no
//!   challenge or decision, which would need it, is issued in this mode).
//!
//! **Shared by both modes.**
//! * **Callers** (INV-ID-44). `--associations` holds the administrator-approved cards, one per line:
//!   `<node_id> <nvfp1 MK fingerprint> <MK key epoch>` (`#` starts a comment). A caller presents its `MK` certificate
//!   alone; any other certificate fails the handshake. The connection then acts only for the `NodeId` of its
//!   association.
//! * **The feed on an `MK` session** (S4.17, XO rulings of 13 November 2026). An `MK` session may call the two feed
//!   reads (`mk_feed_method`, an exact allowlist), and only while its node is associated and unrevoked
//!   (`mk_associated`): the node is in `--associations` (the pin the handshake already enforced) and no entry of this
//!   member's feed revokes it, by node (at the association's `MK` key epoch) or by its device lineage
//!   (`device_lineage`, derived from the trust domain, the node and the key epoch, so every member names the same
//!   lineage with no per-member record). A revoked node is `ID_ROLE_MISMATCH`. The feed itself is
//!   integrity-protected by the member's signature. An open watch is not re-judged.
//! * **Member key.** `--member-key FILE` keeps the decision- and feed-signing key across restarts (PKCS#8, created
//!   0600 when absent, refused unless owned by this process and private), so a bundle naming the member stays valid;
//!   without it (development mode only) the key is drawn at start. The member ID is derived from the public key.
//! * **Journal** (S5.4 slice 1, OD-ID-03 (a)). `--journal FILE` keeps this member's revocation-feed entries across
//!   restarts ([`crate::journal`]; created 0600 when absent, refused unless this process's private regular file). An
//!   entry is synced before it is published, and a journal refusal refuses the request that needed it
//!   (`ID_VERIFIER_OVERLOADED`, or a refused associations reload). A journal that does not open refuses the start.
//! * **Replicated journal** (S5.4 slice 2, OD-ID-03 (a); exclusive with `--journal`). `--journal-raft DIR` keeps the
//!   entries in the replicated journal ([`crate::journal::raft`]: openraft over redb, on its own runtime) as a
//!   one-member group, initialized on the first start and restored on every later one (`DIR` created 0700, its files
//!   0600, each refused unless this process's and private). An entry is published only once committed and applied; an
//!   append not committed within the append timeout refuses the request that needed it, as a file journal refusal
//!   does. A journal that does not start (or holds another trust domain's or cluster's records) refuses the start.
//!   (S5.4 P1) At start this member founds the journal's member registry (a new group) or must be its current member
//!   at this node: a journal of another member key, or of a removed member, refuses the start (SEAM-13 INV-ID-13).
//!   (S5.4 P4) When the journal's ceremony names this member as the first, `--node` must be the card it names: the
//!   journal and member key copied to another card refuse the start.
//! * **Member approvals** (S5.4 P1, SEAM-13 INV-ID-40; `serve/approvals.rs`). `--member-approvals DIR` with
//!   `--admin-approval-key FILE` (both, and only with `--journal-raft`): each security-administrator approval in `DIR`
//!   is applied once, at start and on every SIGHUP, through the journal's admission flow (sponsor a voter, admission
//!   record, learner, voter). In a one-member group the voter step stays pending (no peer transport). (S5.4 P3) After
//!   the ceremony every admission is a v2 record that every member re-verifies under the journal-pinned approval key,
//!   so `--admin-approval-key` is only this leader's pre-check; before it, a group with a peer transport or a second
//!   member refuses every admission (fail closed).
//!
//! * **Placement** (S5.4 P2, SEAM-19 INV-DEP-45, CT-DEP-44). An admission request for the card this verifier runs on
//!   (`--node`, the session's node: every admission request's subject, INV-ID-44) is refused with `ID_SELF_APPROVAL_FORBIDDEN`
//!   before anything else, in both modes ([`for_own_card`]). (S5.4 P3, XO ruling on D35.2) The production serve runs on
//!   the `bluefield` profile and on the `generic-host` production profile (the `generic` feature); a build with neither
//!   profile (the zero-provider verifier) starts only for a development trust domain, so its production serve exits 78
//!   ([`host_profile_allows`]). The unit, accounts and directories are `packaging/verifier/`.
//!
//! Out of slice: the worker's own uid (`nvstx-verifier-worker`) and seccomp (SEAM-19), the journal's transport between
//! members on several cards (OD-ID-03), production admission past the ceremony gate (a production `AdmissionPolicy`),
//! the member-issued replacements of the first member's bootstrap artefacts, `svc` feed readers in production, SEAM-06
//! trusted time.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::cert::pem_certificates;
use nv_stx_identity::decision::SelfApprovalGuard;
use nv_stx_identity::decision::signer::AdmissionSigner;
use nv_stx_identity::evidence::{ChallengePurpose, IdCode};
use nv_stx_identity::names::{is_dev_trust_domain, svc_uri_of};
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_identity::revocation::{
    REASON_NODE_REPLACED, REASON_SUPERSEDED, RevocationEntry, Subject,
};
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_identity::tls::verifier_api::{
    MkPinnedClientVerifier, VerifierCaller, verifier_api_server_config,
};
use nv_stx_identity::verifier_bootstrap::{
    BOOTSTRAP_CAP, VerifiedVerifierBootstrap, verify_verifier_bootstrap,
};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, HEADER_LEN, Message, RevocationFeedMessage, decode_body, encode_frame,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::feed::FeedLog;
use crate::journal::raft::MemberControl;
use crate::journal::raft::members::Ceremony;
use crate::types::{Role, VerifierTypes};

// q74 (c): the development root, the leaves it issues and every admission decision exist only in this submodule
#[cfg(feature = "dev-host-verifier")]
mod dev;
// S5.4 P1: --member-approvals, the operator's admission of a verifier member (SEAM-13 INV-ID-40)
mod approvals;

/// SEAM-12 0x0040 `verifier.api`'s port.
pub(crate) const VERIFIER_API_PORT: u16 = 7470;
/// Request connections served at once; beyond it a new connection waits for a slot.
const MAX_CONNECTIONS: usize = 32;
/// `WatchRevocations` streams held at once, in their own pool (S4.17 (a1), review MED-1): a session that becomes a
/// watch gives its request slot back, so long-lived watches never starve the 32 request slots. A watch beyond this is
/// refused with `ID_VERIFIER_OVERLOADED` and the consumer retries after its backoff.
const MAX_WATCHES: usize = 64;
/// The deadline for writing one frame (review MED-1): a consumer that stops reading loses its session, and its slot.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// The TLS handshake deadline.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The deadline for the next frame of an idle connection.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// SEAM-13 §3.17 `WatchRevocations`: the default heartbeat interval (15 s), and the bounds `--heartbeat-ms` takes.
const HEARTBEAT_MS: u64 = 15_000;
const HEARTBEAT_MS_MIN: u64 = 100;
const HEARTBEAT_MS_MAX: u64 = 60_000;
/// (S5.4 slice 3) Upper bound on the production leaf chain and key files (PEM).
const MAX_PEM: u64 = 64 * 1024;

/// (S5.4 slice 3, q74 (c)) The arguments of the development mode only (`serve/dev.rs`). A build without `dev-host-verifier`
/// refuses each of them, wherever it appears, before any other argument is checked and before any file is read.
pub(crate) const DEV_ONLY_FLAGS: [&str; 4] = [
    "--dir",
    "--time-source",
    "--device-ttl-ms",
    "--service-ttl-ms",
];
/// (S5.4 slice 3) The arguments of the production mode only: the operator-provisioned leaf and key files.
const PROD_ONLY_FLAGS: [&str; 2] = ["--tls-chain", "--tls-key"];
/// The arguments both modes take.
const COMMON_FLAGS: [&str; 12] = [
    "--node",
    "--listen",
    "--associations",
    "--run-file",
    "--member-key",
    "--journal",
    "--journal-raft",
    "--heartbeat-ms",
    "--member-approvals",
    "--admin-approval-key",
    "--bootstrap-artefact",
    "--bootstrap-root-pin",
];

/// Why `serve`'s arguments were refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ArgsError {
    /// (q74 (c)) A development-only argument in a build without `dev-host-verifier`: exit 78 with
    /// `ID_DEVELOPMENT_MODE_FORBIDDEN`, before any other check (`main.rs`).
    #[cfg_attr(feature = "dev-host-verifier", allow(dead_code))]
    DevelopmentOnly(&'static str),
    /// A usage error: exit 64.
    Usage(String),
}

impl From<String> for ArgsError {
    fn from(s: String) -> Self {
        ArgsError::Usage(s)
    }
}

impl From<&str> for ArgsError {
    fn from(s: &str) -> Self {
        ArgsError::Usage(s.to_owned())
    }
}

/// The parsed command line.
#[derive(Debug)]
pub(crate) struct ServeArgs {
    node: NodeId,
    listen: SocketAddr,
    associations: PathBuf,
    run_file: Option<PathBuf>,
    /// Required in the production mode.
    member_key: Option<PathBuf>,
    /// (S5.4) `--journal FILE`: the verifier journal (OD-ID-03 (a), one member).
    journal: Option<PathBuf>,
    /// (S5.4 slice 2) `--journal-raft DIR`: the replicated verifier journal, a one-member group (OD-ID-03 (a));
    /// exclusive with `--journal`. The production mode requires one of the two.
    journal_raft: Option<PathBuf>,
    /// (S5.4 P1) `--member-approvals DIR` and `--admin-approval-key FILE`, together, with `--journal-raft` only.
    member_approvals: Option<(PathBuf, PathBuf)>,
    /// (S5.4 P3) `--bootstrap-artefact FILE` and `--bootstrap-root-pin HEX`, together, with `--journal-raft` only.
    bootstrap: Option<(PathBuf, [u8; 32])>,
    heartbeat: Duration,
    mode: ModeArgs,
}

/// (S5.4 slice 3) Which mode `serve` runs in, with that mode's own arguments.
#[derive(Debug)]
pub(crate) enum ModeArgs {
    /// The operator-provisioned `verifier` leaf chain and its key (PEM files).
    Production {
        tls_chain: PathBuf,
        tls_key: PathBuf,
    },
    /// `--dir` and the arguments only the development mode takes.
    #[cfg(feature = "dev-host-verifier")]
    Development(dev::DevArgs),
}

/// Parse `serve`'s arguments (after the subcommand).
pub(crate) fn parse_args(args: &[String]) -> Result<ServeArgs, ArgsError> {
    // q74 (c): in a build without the development mode, a development-only argument is refused first, wherever it
    // stands (a value equal to one is refused too: fail closed), so nothing else is checked and no file is read
    #[cfg(not(feature = "dev-host-verifier"))]
    if let Some(flag) = args
        .iter()
        .find_map(|a| DEV_ONLY_FLAGS.iter().find(|f| **f == a.as_str()))
    {
        return Err(ArgsError::DevelopmentOnly(flag));
    }
    let known = |k: &str| {
        COMMON_FLAGS.contains(&k)
            || PROD_ONLY_FLAGS.contains(&k)
            || (cfg!(feature = "dev-host-verifier") && DEV_ONLY_FLAGS.contains(&k))
    };
    let mut kv: HashMap<&str, &str> = HashMap::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let v = it.next().ok_or_else(|| format!("{k} needs a value"))?;
        if !known(k.as_str()) {
            return Err(format!("unknown argument {k}").into());
        }
        if kv.insert(k.as_str(), v.as_str()).is_some() {
            return Err(format!("{k} given twice").into());
        }
    }
    let need = |k: &str| kv.get(k).copied().ok_or_else(|| format!("{k} is required"));
    // (S5.4 slice 2) one journal: the file or the replicated one, never both
    if kv.contains_key("--journal") && kv.contains_key("--journal-raft") {
        return Err("--journal and --journal-raft are mutually exclusive".into());
    }
    // (S5.4 P1) the approvals and the key that verifies them go together, on the replicated journal only
    let member_approvals = match (kv.get("--member-approvals"), kv.get("--admin-approval-key")) {
        (None, None) => None,
        (Some(d), Some(k)) if kv.contains_key("--journal-raft") => {
            Some((PathBuf::from(d), PathBuf::from(k)))
        }
        (Some(_), Some(_)) => {
            return Err(
                "--member-approvals needs --journal-raft (members join the replicated journal)"
                    .into(),
            );
        }
        _ => return Err("--member-approvals and --admin-approval-key go together".into()),
    };
    // (S5.4 P3) the bootstrap artefact and the root pin it verifies under go together, on the replicated journal only
    let bootstrap = match (
        kv.get("--bootstrap-artefact"),
        kv.get("--bootstrap-root-pin"),
    ) {
        (None, None) => None,
        (Some(f), Some(pin)) if kv.contains_key("--journal-raft") => {
            Some((PathBuf::from(f), parse_pin(pin)?))
        }
        (Some(_), Some(_)) => {
            return Err(
                "--bootstrap-artefact needs --journal-raft (the ceremony is a journal record)"
                    .into(),
            );
        }
        _ => return Err("--bootstrap-artefact and --bootstrap-root-pin go together".into()),
    };
    let listen = need("--listen")?;
    let listen = listen
        .parse::<SocketAddr>()
        .or_else(|_| {
            listen
                .parse::<std::net::IpAddr>()
                .map(|ip| SocketAddr::new(ip, VERIFIER_API_PORT))
        })
        .map_err(|_| format!("--listen {listen}: not IP[:PORT]"))?;
    // SEAM-12 INV-NET-01: never a wildcard or unspecified address.
    if listen.ip().is_unspecified() {
        return Err("--listen: an unspecified address is refused (SEAM-12 INV-NET-01)".into());
    }
    let heartbeat = match kv.get("--heartbeat-ms") {
        None => HEARTBEAT_MS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (HEARTBEAT_MS_MIN..=HEARTBEAT_MS_MAX).contains(n))
            .ok_or_else(|| {
                format!("--heartbeat-ms {v}: not {HEARTBEAT_MS_MIN}..={HEARTBEAT_MS_MAX}")
            })?,
    };
    let mode = mode_args(&kv)?;
    Ok(ServeArgs {
        node: NodeId::parse_text(need("--node")?).map_err(|_| "--node: not a NodeId".to_owned())?,
        listen,
        associations: PathBuf::from(need("--associations")?),
        run_file: kv.get("--run-file").map(PathBuf::from),
        member_key: kv.get("--member-key").map(PathBuf::from),
        journal: kv.get("--journal").map(PathBuf::from),
        journal_raft: kv.get("--journal-raft").map(PathBuf::from),
        member_approvals,
        bootstrap,
        heartbeat: Duration::from_millis(heartbeat),
        mode,
    })
}

/// (S5.4 P3) `--bootstrap-root-pin`: 64 hex digits, SHA-256 of the cluster identity root's DER SPKI (the form of
/// `identity.store.root_spki_sha256`).
fn parse_pin(s: &str) -> Result<[u8; 32], String> {
    let bad = || format!("--bootstrap-root-pin {s}: not 64 hex digits");
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut pin = [0u8; 32];
    for (i, b) in pin.iter_mut().enumerate() {
        *b = s
            .get(2 * i..2 * i + 2)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .ok_or_else(bad)?;
    }
    Ok(pin)
}

/// (S5.4 slice 3) The mode the arguments select: development with `--dir` (feature `dev-host-verifier` only),
/// otherwise production, which needs the leaf files, `--member-key` and a journal.
fn mode_args(kv: &HashMap<&str, &str>) -> Result<ModeArgs, ArgsError> {
    #[cfg(feature = "dev-host-verifier")]
    if kv.contains_key("--dir") {
        if let Some(f) = PROD_ONLY_FLAGS.iter().find(|f| kv.contains_key(**f)) {
            return Err(format!(
                "{f} is a production argument; --dir selects the development mode"
            )
            .into());
        }
        return Ok(ModeArgs::Development(dev::parse_args(kv)?));
    }
    if let Some(f) = DEV_ONLY_FLAGS.iter().find(|f| kv.contains_key(**f)) {
        return Err(format!("{f} is a development argument and needs --dir").into());
    }
    let need = |k: &str, why: &str| {
        kv.get(k)
            .map(PathBuf::from)
            .ok_or_else(|| format!("the production serve needs {k}: {why}"))
    };
    let tls_chain = need(
        "--tls-chain",
        "the operator-provisioned verifier leaf chain (PEM)",
    )?;
    let tls_key = need("--tls-key", "the verifier leaf's key (PKCS#8 PEM)")?;
    need(
        "--member-key",
        "the feed must verify under the same member key after a restart",
    )?;
    if !kv.contains_key("--journal") && !kv.contains_key("--journal-raft") {
        return Err(
            "the production serve needs a journal (--journal-raft DIR or --journal FILE): a published revocation \
             must survive a restart"
                .into(),
        );
    }
    Ok(ModeArgs::Production { tls_chain, tls_key })
}

/// One approved card.
#[derive(Debug, Clone, Copy)]
struct Association {
    pin: MgmtPin,
    key_epoch: u64,
    /// (S5.4 P4) `replaces=<node_id>`: the administrator's approval that this card replaces the old node (SEAM-13
    /// §3.22 step 3); the old node is quarantined by [`apply_associations`].
    replaces: Option<NodeId>,
}

/// (S5.4 P4) The optional fourth field of an associations line.
const REPLACES: &str = "replaces=";

fn parse_associations(text: &str) -> Result<Vec<Association>, String> {
    let mut out: Vec<Association> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let (node, fp, epoch, replaces) = match f.as_slice() {
            [node, fp, epoch] => (node, fp, epoch, None),
            [node, fp, epoch, r] => {
                let old = r
                    .strip_prefix(REPLACES)
                    .and_then(|t| NodeId::parse_text(t).ok())
                    .ok_or_else(|| format!("associations line {}: not replaces=<node>", i + 1))?;
                (node, fp, epoch, Some(old))
            }
            _ => return Err(format!("associations line {}: want 3 or 4 fields", i + 1)),
        };
        let node_id =
            NodeId::parse_text(node).map_err(|_| format!("associations line {}: node", i + 1))?;
        let fingerprint = NodeFingerprint::parse_display(fp)
            .map_err(|_| format!("associations line {}: fingerprint", i + 1))?;
        let key_epoch = epoch
            .parse::<u64>()
            .ok()
            .filter(|e| *e > 0)
            .ok_or_else(|| format!("associations line {}: key epoch", i + 1))?;
        if out.iter().any(|a| a.pin.node_id == node_id) {
            return Err(format!("associations line {}: node listed twice", i + 1));
        }
        // SEAM-13 INV-ID-13: a replacement card has a new NodeId, never the one it replaces
        if replaces == Some(node_id) {
            return Err(format!(
                "associations line {}: a replacement card needs a new NodeId",
                i + 1
            ));
        }
        out.push(Association {
            pin: MgmtPin {
                node_id,
                fingerprint,
            },
            key_epoch,
            replaces,
        });
    }
    // (S5.4 P4) a replaced node is never also approved, and one old node has one replacement
    for (i, a) in out.iter().enumerate() {
        let Some(old) = a.replaces else { continue };
        if out.iter().any(|b| b.pin.node_id == old) {
            return Err(format!(
                "associations: {old} is replaced and still listed (SEAM-13 §3.22: the replaced node is quarantined)"
            ));
        }
        if out.iter().skip(i + 1).any(|b| b.replaces == Some(old)) {
            return Err(format!("associations: {old} is replaced twice"));
        }
    }
    Ok(out)
}

fn now_ms() -> u64 {
    #[allow(
        clippy::disallowed_methods,
        reason = "S4.17 slice 1, S5.4 slice 3: the host clock. The development verifier's challenge and decision times (a dev trust domain only, as the bed's system clock, SEAM-13 §3.15a) and, in both modes, the feed's issued_at_ms and generations; the production mode issues nothing with a validity window. SEAM-06 trusted time is owed"
    )]
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn random16(rng: &SystemRandom) -> Result<[u8; 16], String> {
    loop {
        let mut b = [0u8; 16];
        rng.fill(&mut b)
            .map_err(|_| "random unavailable".to_owned())?;
        if b.iter().any(|x| *x != 0) {
            return Ok(b);
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// Everything a connection's calls share.
struct State {
    /// This member's node, `--node`: the self-approval guard's, and (S5.4 P2) the own-card refusal's in both modes
    /// ([`for_own_card`]).
    host: [u8; 16],
    member_id: [u8; 16],
    /// The member's public key (read by the development mode's device-decision check).
    #[cfg_attr(not(feature = "dev-host-verifier"), allow(dead_code))]
    member_public: Vec<u8>,
    trust_domain: String,
    callers: Arc<MkPinnedClientVerifier>,
    /// Each associated node's `MK` key epoch; replaced whole by [`reload_associations`] (taken after `feed`).
    epochs: RwLock<HashMap<[u8; 16], u64>>,
    signer: AdmissionSigner<VerifierTypes>,
    rng: SystemRandom,
    /// The revocation feed and the generation clock every decision draws from (one lock: a re-admission's entry and
    /// its decision are one step).
    feed: Mutex<FeedLog>,
    /// Woken after every feed append, for `WatchRevocations`.
    feed_changed: Notify,
    heartbeat: Duration,
    /// The feed's `cluster_id`: in the production mode the cluster the leaf's identity URI names; in the development
    /// mode the development cluster of this verifier's node (each development card is its own cluster, OD-ID-17 Q4,
    /// so the trust domain's one feed names the verifier's).
    feed_cluster: [u8; 16],
    /// The `WatchRevocations` slot pool ([`MAX_WATCHES`]).
    watches: Arc<Semaphore>,
    /// (S5.4 slice 3) The mode, and the development mode's own state.
    mode: Mode,
    /// (S5.4 P3) The replicated journal's member handle (`--journal-raft`): the production mode's ceremony gate reads
    /// the ceremony from it ([`ceremony_gate`]).
    members: Option<MemberControl>,
    /// (S5.4 P3) SHA-256 of the SPKI of the leaf this serve presents on `verifier.api`.
    leaf_spki_sha256: [u8; 32],
}

/// (S5.4 slice 3) The running mode.
enum Mode {
    /// Every admission request is refused ([`production_refusal`]).
    Production,
    /// The development root and the admission state (q74 (c): feature `dev-host-verifier` only).
    #[cfg(feature = "dev-host-verifier")]
    Development(Box<dev::Dev>),
}

impl Mode {
    fn name(&self) -> &'static str {
        match self {
            Mode::Production => "production",
            #[cfg(feature = "dev-host-verifier")]
            Mode::Development(_) => "development",
        }
    }

    /// The run file's readiness lines.
    fn ready_lines(&self) -> String {
        match self {
            // the production mode serves the feed; it issues nothing that needs an admitted time source
            Mode::Production => "ready=true\n".to_owned(),
            #[cfg(feature = "dev-host-verifier")]
            Mode::Development(d) => d.ready_lines(),
        }
    }
}

#[cfg(feature = "dev-host-verifier")]
impl State {
    /// The development mode's state; `None` in the production mode.
    fn dev(&self) -> Option<&dev::Dev> {
        match &self.mode {
            Mode::Development(d) => Some(d),
            Mode::Production => None,
        }
    }
}

/// (S5.4 slice 3) What the production mode answers an admission request: the method's name (for the log) and the
/// refusal. `None` for every other message.
///
/// * `OpenChallenge`, `SubmitEvidence` (device admission): `ID_UNSUPPORTED_EVIDENCE_FORMAT`, "the hardware class has no
///   admitted evidence format": before the bootstrap ceremony no `AdmissionPolicy` admits any format, so no challenge
///   is issued and no evidence evaluated (retry `no`: nothing changes until the ceremony).
/// * `RequestServiceAdmission`: `ID_ADMISSION_MISSING`: it needs a current device decision of this member, and the
///   production mode never signed one (retry `after_change`, the device admission it would need is itself refused).
fn production_refusal(m: &Message) -> Option<(&'static str, IdCode)> {
    match m {
        Message::OpenChallenge(_) => Some(("OpenChallenge", IdCode::UnsupportedEvidenceFormat)),
        Message::SubmitEvidence(_) => Some(("SubmitEvidence", IdCode::UnsupportedEvidenceFormat)),
        Message::ServiceAdmission(_) => Some(("RequestServiceAdmission", IdCode::AdmissionMissing)),
        _ => None,
    }
}

/// (S5.4 P3) Where the bootstrap ceremony leaves the production mode's admission (SEAM-13 INV-ID-40, INV-ID-41).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CeremonyGate {
    /// No ceremony record in this member's journal (or no replicated journal): no security-administrator bootstrap
    /// authorized this cluster, so nothing is admitted. Answered with [`production_refusal`]'s code, as before P3.
    BeforeCeremony,
    /// The journal's ceremony names another member as the first: this member's own artefacts are member-issued, which
    /// no member issues yet (owed). `ID_ADMISSION_MISSING`.
    NotTheFounder,
    /// This serve's `verifier.api` leaf is not the bootstrap leaf the artefact names. `ID_ADMISSION_MISSING`.
    NotTheBootstrapLeaf,
    /// The first member's root-signed bootstrap artefact is past its window, and no member issued its replacements
    /// (INV-ID-41: it serves only with them until then). `ID_ADMISSION_EXPIRED`.
    BootstrapExpired,
    /// The ceremony is recorded, this is its first member, on its bootstrap leaf, inside the artefact's window: the
    /// request proceeds to the next check.
    Open,
}

/// (S5.4 P3) The ceremony gate of a production admission request at `now_ms` (host clock; SEAM-06 trusted time owed).
fn ceremony_gate(
    ceremony: Option<&Ceremony>,
    member_id: &[u8; 16],
    leaf_spki_sha256: &[u8; 32],
    now_ms: u64,
) -> CeremonyGate {
    let Some(c) = ceremony else {
        return CeremonyGate::BeforeCeremony;
    };
    if c.founder != *member_id {
        CeremonyGate::NotTheFounder
    } else if c.listener_leaf_spki_sha256 != *leaf_spki_sha256 {
        CeremonyGate::NotTheBootstrapLeaf
    } else if now_ms >= c.not_after_ms {
        CeremonyGate::BootstrapExpired
    } else {
        CeremonyGate::Open
    }
}

/// (S5.4 P3) The production mode's answer to admission request `m` behind `gate`: the method, the refusal code, and
/// whether the request got past the ceremony gate to the next check. Past it, the next check is
/// [`production_refusal`]'s: no production `AdmissionPolicy` admits an evidence format yet and this member signed no
/// device decision, so the request is still refused, by that check and no longer by the ceremony.
fn production_answer(gate: CeremonyGate, m: &Message) -> (&'static str, IdCode, bool) {
    let (method, next) = production_refusal(m).unwrap_or(("unknown", IdCode::RoleMismatch));
    let code = match gate {
        CeremonyGate::BeforeCeremony | CeremonyGate::Open => next,
        CeremonyGate::NotTheFounder | CeremonyGate::NotTheBootstrapLeaf => IdCode::AdmissionMissing,
        CeremonyGate::BootstrapExpired => IdCode::AdmissionExpired,
    };
    (method, code, gate == CeremonyGate::Open)
}

/// S4.17 (XO rulings, 13 November 2026): the methods an `MK` session may call beyond `OpenChallenge` and
/// `SubmitEvidence`, an exact allowlist: the two revocation-feed reads, and only for an associated, unrevoked node
/// ([`mk_associated`]). Every other method stays `ID_ROLE_MISMATCH` on an `MK` session.
fn mk_feed_method(m: &Message) -> bool {
    matches!(
        m,
        Message::GetRevocationSnapshot(_) | Message::WatchRevocations(_)
    )
}

/// The device lineage (SEAM-13 §3.10 key 3) of `node` under `MK` key epoch `key_epoch` in `trust_domain`: one per
/// device, stable across renewals, new on an `MK` rotation (the epoch) or a domain change, and the same at every member
/// (derived, never drawn), so the `MK` feed gate reads a lineage revocation from the shared association alone.
fn device_lineage(trust_domain: &str, node: &[u8; 16], key_epoch: u64) -> [u8; 16] {
    let mut c = digest::Context::new(&digest::SHA256);
    c.update(b"nv-stx/dev-device-lineage/v1\0");
    c.update(trust_domain.as_bytes());
    c.update(&[0]);
    c.update(node);
    c.update(&key_epoch.to_be_bytes());
    let d = c.finish();
    let mut id = [0u8; 16];
    id.copy_from_slice(d.as_ref().get(..16).unwrap_or(&[1; 16]));
    // an AdmissionId is never all zero (random16's rule)
    if id == [0; 16] {
        id[15] = 1;
    }
    id
}

/// Whether an `MK` session for `node` may read the feed: `node` is associated (its key epoch is in `epochs`, the
/// `--associations` pin the handshake enforced) and no entry of `feed` revokes it, by node at that epoch or by its
/// device lineage. No per-member admission state is consulted, so every member of a multi-voter feed answers alike.
fn mk_associated(
    trust_domain: &str,
    epochs: &HashMap<[u8; 16], u64>,
    feed: &FeedLog,
    node: &[u8; 16],
) -> bool {
    // SEAM-13 INV-ID-44: an MK session reads the feed only for an administrator-associated node no feed entry revokes
    epochs.get(node).is_some_and(|&epoch| {
        !feed.revokes_node(node, epoch, &device_lineage(trust_domain, node, epoch))
    })
}

/// [`mk_associated`] for `node` over `state`'s feed lock.
fn mk_associated_now(state: &State, node: &[u8; 16]) -> bool {
    state.feed.lock().is_ok_and(|f| {
        state
            .epochs
            .read()
            .is_ok_and(|e| mk_associated(&state.trust_domain, &e, &f, node))
    })
}

/// Re-reads the administrator-approved associations (S5.5 slice 2: the out-of-band approval of an `MK` recovery
/// rotation, SEAM-13 §3.5; the XO's MINOR (b), 15 November 2026). A node whose key epoch rose gets a `Node` feed entry
/// revoking every decision below the new epoch, appended before the new fingerprint is accepted, so the old epoch's
/// device and service decisions are revoked and the next `SubmitEvidence` draws a fresh lineage at the new epoch. The
/// whole reload is refused, nothing changed, when an epoch would fall, a fingerprint changes without its epoch, or the
/// feed has no room. (S5.4 P4) A line `replaces=<old>` quarantines the old node ([`apply_associations`]). Returns the
/// nodes rotated, with their new epochs, and the nodes quarantined by this reload.
fn reload_associations(state: &State, text: &str, now_ms: u64) -> Result<Reloaded, String> {
    let assoc = parse_associations(text)?;
    let mut feed = state.feed.lock().map_err(|_| "feed lock".to_owned())?;
    let mut epochs = state.epochs.write().map_err(|_| "epochs lock".to_owned())?;
    let reloaded = apply_associations(
        &assoc,
        &mut feed,
        &mut epochs,
        &state.callers.associations(),
        || random16(&state.rng).map_err(|_| "entropy".to_owned()),
        state.member_id,
        now_ms,
    )?;
    state
        .callers
        .set_associations(assoc.iter().map(|a| a.pin).collect());
    drop(epochs);
    drop(feed);
    state.feed_changed.notify_waiters();
    Ok(reloaded)
}

/// What an associations reload changed.
#[derive(Debug, Default, PartialEq, Eq)]
struct Reloaded {
    /// The nodes whose `MK` rotation was approved, with their new key epochs.
    rotated: Vec<([u8; 16], u64)>,
    /// (S5.4 P4) The nodes this reload quarantined: each replaced by a new card.
    replaced: Vec<[u8; 16]>,
}

/// [`reload_associations`] over the locked feed and epochs: checks every rule first, then appends one `Node` entry per
/// rotated node and replaces `epochs`; on any refusal nothing changed.
///
/// (S5.4 P4, SEAM-13 §3.22) A line `replaces=<old>` is the administrator's approval of a card replacement. The old node
/// must be associated now (or already quarantined: a reload of the same file appends nothing), and gets a `Node`
/// entry with no key-epoch bound and reason [`REASON_NODE_REPLACED`]: every decision of the old `NodeId` is revoked and the node
/// is quarantined ([`FeedLog::quarantines`]), journalled before the new association is accepted. The new card is a
/// new `NodeId` with its own `MK`; it inherits nothing: no association (its own line), no device lineage
/// ([`device_lineage`] names the node) and no service decision (each is bound to its node), so it is admitted only on
/// its own fresh evidence.
#[allow(clippy::too_many_lines)]
fn apply_associations(
    assoc: &[Association],
    feed: &mut FeedLog,
    epochs: &mut HashMap<[u8; 16], u64>,
    current: &[MgmtPin],
    mut draw_id: impl FnMut() -> Result<[u8; 16], String>,
    issued_by: [u8; 16],
    now_ms: u64,
) -> Result<Reloaded, String> {
    let old_pins: HashMap<[u8; 16], NodeFingerprint> = current
        .iter()
        .map(|p| (*p.node_id.as_bytes(), p.fingerprint))
        .collect();
    let mut rotated = Vec::new();
    for a in assoc {
        let node = *a.pin.node_id.as_bytes();
        let Some(&old) = epochs.get(&node) else {
            continue;
        };
        // SEAM-13 INV-ID-12: an MK key epoch never falls, and a new fingerprint needs a new epoch (§3.5)
        if a.key_epoch < old {
            return Err(format!("associations: {} key epoch falls", a.pin.node_id));
        }
        let same_fp = old_pins.get(&node).is_some_and(|f| *f == a.pin.fingerprint);
        if a.key_epoch == old && !same_fp {
            return Err(format!(
                "associations: {} changes its fingerprint without a new key epoch",
                a.pin.node_id
            ));
        }
        if a.key_epoch > old {
            rotated.push((node, a.key_epoch));
        }
    }
    // (S5.4 P4) the replacements still to record: an old node already quarantined (the same file reloaded) appends
    // nothing; any other must be an associated node, so a mistyped NodeId quarantines nobody
    let mut replaced = Vec::new();
    for a in assoc {
        let Some(old) = a.replaces else { continue };
        let old_bytes = *old.as_bytes();
        if feed.quarantines(&old_bytes) {
            continue;
        }
        if !epochs.contains_key(&old_bytes) {
            return Err(format!(
                "associations: {} replaces {old}, which is not an associated node",
                a.pin.node_id
            ));
        }
        replaced.push(old_bytes);
    }
    let subjects: Vec<(Subject, u64)> = rotated
        .iter()
        .map(|(node, e)| {
            (
                Subject::Node {
                    node_id: *node,
                    below_key_epoch: Some(*e),
                },
                REASON_SUPERSEDED,
            )
        })
        .chain(replaced.iter().map(|old| {
            (
                Subject::Node {
                    node_id: *old,
                    below_key_epoch: None,
                },
                REASON_NODE_REPLACED,
            )
        }))
        .collect();
    if subjects.iter().any(|(s, _)| !feed.has_room(s)) {
        return Err("associations: the revocation feed is full".to_owned());
    }
    let mut ids = Vec::with_capacity(subjects.len());
    for _ in &subjects {
        ids.push(draw_id()?);
    }
    // (SEAM-13 §3.5) The old epoch's decisions are revoked before the new fingerprint is accepted; (§3.22 step 1) a
    // replaced node's before its replacement is
    for ((subject, reason), id) in subjects.into_iter().zip(ids) {
        let generation = feed.draw(now_ms);
        // (S5.4) a journal refusal refuses the reload with the epochs unchanged; an entry already appended stays (it
        // only revokes, so the node is refused until the reload is retried)
        feed.append(RevocationEntry {
            id,
            subject,
            reason,
            effective_generation: generation,
            effective_from_ms: now_ms,
            issued_by,
        })
        .map_err(|e| format!("associations: {e}"))?;
    }
    *epochs = assoc
        .iter()
        .map(|a| (*a.pin.node_id.as_bytes(), a.key_epoch))
        .collect();
    Ok(Reloaded { rotated, replaced })
}

/// (S5.4 P4, SEAM-13 INV-ID-47) The device-decision floor of each node: only a device decision at or above it admits a
/// new service. Two events raise it, each at a generation from the feed's clock (the clock every decision generation
/// is drawn from, so "older" is a generation comparison), under the feed lock:
/// * **every device decision this member issues** for the node, whatever the challenge's purpose: only the node's
///   latest device decision admits services, so a decision issued on evidence collected after an update supersedes
///   every earlier one even when the agent called the challenge a `Refresh`;
/// * **a challenge declaring a platform change** ([`DeviceFloors::is_change`]: the agent sends `Boot` on every start,
///   which a reboot or a core update is): from the challenge on, the earlier decisions admit nothing, before the new
///   decision exists.
///
/// After a planned update, a lifecycle operation, a recovery or a restore the earlier admission therefore does not
/// carry over once the node presents evidence or declares the change. An update after which the agent opens no
/// challenge at all is not detectable here (owed: production evidence measurements, and the agent's `PostUpdate`
/// trigger). Held in memory, one entry per associated node that was challenged or admitted (the development mode's
/// admission state, as its `admitted` map); a verifier restart forgets it.
#[cfg_attr(not(feature = "dev-host-verifier"), allow(dead_code))]
#[derive(Debug, Default)]
pub(crate) struct DeviceFloors {
    /// Per node, the generation below which a device decision admits no new service.
    at: HashMap<[u8; 16], u64>,
}

#[cfg_attr(not(feature = "dev-host-verifier"), allow(dead_code))]
impl DeviceFloors {
    /// Whether a challenge of `purpose` declares a platform change (SEAM-13 §3.11: evidence is required at boot,
    /// firmware changes and replacement; INV-ID-47: after a planned update). Enrollment (no earlier admission), a
    /// periodic refresh and the cluster bootstrap declare none.
    pub(crate) fn is_change(purpose: ChallengePurpose) -> bool {
        matches!(
            purpose,
            ChallengePurpose::Boot
                | ChallengePurpose::FirmwareChange
                | ChallengePurpose::Replacement
                | ChallengePurpose::PostUpdate
        )
    }

    /// Raises `node`'s floor to `generation` (a newer device decision's, or a declared change's); it never falls.
    pub(crate) fn raise(&mut self, node: [u8; 16], generation: u64) {
        let g = self.at.entry(node).or_insert(generation);
        *g = (*g).max(generation);
    }

    /// Whether a device decision of `node` at `device_generation` still admits a service: `ID_ADMISSION_EXPIRED` when
    /// it is below the node's floor (a newer device decision, or a declared platform change, superseded it).
    pub(crate) fn check(&self, node: &[u8; 16], device_generation: u64) -> Result<(), IdCode> {
        match self.at.get(node) {
            // SEAM-13 INV-ID-47: only the node's latest device admission admits services; an older one, or one from
            // before a declared platform change, does not carry over
            Some(&floor) if device_generation < floor => Err(IdCode::AdmissionExpired),
            _ => Ok(()),
        }
    }
}

/// (S5.4 P4) Whether an admission request of `node` is refused because the node is quarantined (SEAM-13 §3.11
/// `Quarantined`, §3.22 step 5): `Some(ID_ADMISSION_REVOKED)` while an entry of `feed` revokes the node whole (a
/// replaced card's). Nothing lifts it: the card is admitted again only as a new node (a new `NodeId` and `MK`, and an
/// administrator-approved association).
fn quarantine_refusal(feed: &FeedLog, node: &[u8; 16]) -> Option<IdCode> {
    // SEAM-13 INV-ID-34: a returning old node stays quarantined; its admission requests are refused, never re-admitted
    feed.quarantines(node).then_some(IdCode::AdmissionRevoked)
}

/// Reloads `path` on every SIGHUP (the administrator's approval step); a refused reload is logged and changes nothing.
fn spawn_reload_on_hangup(state: Arc<State>, path: PathBuf) -> Result<(), String> {
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("SIGHUP handler: {e}"))?;
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            let r = std::fs::read_to_string(&path)
                .map_err(|e| format!("associations: {e}"))
                .and_then(|t| reload_associations(&state, &t, now_ms()));
            match r {
                Ok(r) => {
                    for (node, epoch) in &r.rotated {
                        tracing::warn!(
                            node = %hex(node),
                            key_epoch = epoch,
                            "verifier.api: an MK rotation approved: the node's decisions below the new key epoch are revoked"
                        );
                    }
                    for node in &r.replaced {
                        tracing::warn!(
                            node = %hex(node),
                            code = IdCode::AdmissionRevoked.as_str(),
                            "verifier.api: a card replacement approved: every decision of the old node is revoked and \
                             the node is quarantined (it is admitted again only as a new node)"
                        );
                    }
                    tracing::info!(
                        rotated = r.rotated.len(),
                        replaced = r.replaced.len(),
                        "verifier.api: associations reloaded"
                    );
                }
                Err(e) => {
                    tracing::error!(error = %e, "verifier.api: associations reload refused; unchanged")
                }
            }
        }
    });
    Ok(())
}

/// The member ID a public key names: SHA-256 over a label and the key, its first 16 bytes (never all zero), so a member
/// restarted with its `--member-key` is the same member a bundle lists.
fn member_id_of(public: &[u8]) -> [u8; 16] {
    let mut c = digest::Context::new(&digest::SHA256);
    c.update(b"nv-stx/dev-verifier-member-id/v1\0");
    c.update(public);
    let d = c.finish();
    let mut id = [0u8; 16];
    id.copy_from_slice(d.as_ref().get(..16).unwrap_or(&[1; 16]));
    if id == [0; 16] {
        id[15] = 1;
    }
    id
}

/// Upper bound on a member key file (a P-256 PKCS#8 document is about 140 bytes).
const MEMBER_KEY_MAX: u64 = 4096;

/// The bytes of an existing regular file at `path` (never a symlink: the open is checked against the `lstat`), at
/// most `max`. With `private`, the file must also be owned by this process and not readable by group or others
/// (SEAM-13 INV-ID-58). `what` names the input in every refusal; no refusal carries the file's bytes.
fn read_checked(path: &Path, max: u64, private: bool, what: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let err = |why: &str| format!("{what} {}: {why}", path.display());
    let l = std::fs::symlink_metadata(path).map_err(|e| err(&e.to_string()))?;
    if !l.file_type().is_file() {
        return Err(err("not a regular file"));
    }
    let f = std::fs::File::open(path).map_err(|e| err(&e.to_string()))?;
    let m = f.metadata().map_err(|e| err(&e.to_string()))?;
    // the opened file is the one checked (no swap between the lstat and the open)
    if (m.dev(), m.ino()) != (l.dev(), l.ino()) || !m.is_file() {
        return Err(err("changed while opening"));
    }
    if private {
        // SEAM-13 INV-ID-58: a private key file is used only when this process owns it, through the store's rule
        nv_stx_identity::keystore::check_owned_by_process(&m).map_err(|e| err(&e.to_string()))?;
        if m.mode() & 0o077 != 0 {
            return Err(err("readable by group or others"));
        }
    }
    let mut bytes = Vec::new();
    f.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| err(&e.to_string()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(err("too large"));
    }
    Ok(bytes)
}

/// The member signing key at `path`: read when the file exists (a regular file, never a symlink, owned by this process
/// and not readable by group or others), otherwise drawn and written there 0600 with `create_new` (a racing creator
/// or a planted link fails the start).
fn load_member_key(path: &Path, rng: &SystemRandom) -> Result<EcdsaKeyPair, String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
    let err = |what: &str| format!("member key {}: {what}", path.display());
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let doc = EcdsaKeyPair::generate_pkcs8(alg, rng).map_err(|_| err("generate"))?;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| err(&e.to_string()))?;
            f.write_all(doc.as_ref())
                .and_then(|()| f.sync_all())
                .map_err(|e| err(&e.to_string()))?;
            EcdsaKeyPair::from_pkcs8(alg, doc.as_ref()).map_err(|_| err("generated key"))
        }
        Err(e) => Err(err(&e.to_string())),
        Ok(_) => {
            // SEAM-13 INV-ID-58: only this process's private regular file
            let bytes = read_checked(path, MEMBER_KEY_MAX, true, "member key")?;
            EcdsaKeyPair::from_pkcs8(alg, &bytes).map_err(|_| err("not a P-256 PKCS#8 key"))
        }
    }
}

/// (S5.4 P2; P3 XO ruling) The deployment profile this build serves (SEAM-19 §3.28, SEAM-13 §3.27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostProfile {
    /// The `bluefield` profile: a build with the BF3 attestation provider (the default features) and without
    /// `generic`.
    Bluefield,
    /// The `generic-host` production profile (D35.2, operator decision of 2 November 2026; MVP §24 item 2): the
    /// `generic` feature set.
    GenericHost,
    /// Neither: the zero-provider verifier (`--no-default-features`), which names no host profile.
    Unprofiled,
}

/// (S5.4 P2; P3) This build's profile. As the agent's `lifecycle::probe::deployment_profile` and the lb's
/// `config::GENERIC_HOST`, the signal is the build's features: the product has no runtime deployment-profile probe the
/// verifier can use (the agent's is build-time too, and the verifier runs no platform probe and reads no `node.toml`),
/// and the profile is the one `xtask dist` records and the install-time host-class match holds to the host (§3.28.2).
/// So a build that is neither the BlueField card's nor the generic host's (the zero-provider verifier) has no profile
/// and serves production on no host (review L2): with no cheap runtime BlueField signal, that combination is refused
/// rather than allowed.
const HOST_PROFILE: HostProfile = if cfg!(feature = "generic") {
    HostProfile::GenericHost
} else if cfg!(feature = "provider-attest-bf3") {
    HostProfile::Bluefield
} else {
    HostProfile::Unprofiled
};

/// SEAM-19 INV-DEP-45, §3.28.1 (SEAM-13 §3.27, the INV-ID-02/INV-ID-41 row), as the XO ruled for S5.4 P3 on D35.2: a
/// production trust domain is served on the `bluefield` profile and on the `generic-host` production profile; a build
/// with neither profile serves only a development (`dev-*`) trust domain (exit 78 otherwise, before the member key or
/// the journal is touched). A development domain is served in every build. Every admission guarantee is the same on
/// both profiles: the own-card refusal first, the signed approval, and the bootstrap ceremony gate.
fn host_profile_allows(profile: HostProfile, trust_domain: &str) -> Result<(), String> {
    if profile == HostProfile::Unprofiled && !is_dev_trust_domain(trust_domain) {
        // SEAM-19 INV-DEP-45: no production verifier on a host that is neither BlueField nor the generic production
        // profile
        tracing::error!(
            trust_domain,
            "nv-stx-verifier serve refused: this build has no deployment profile and serves development admission only"
        );
        return Err(format!(
            "SEAM-19 INV-DEP-45: this nv-stx-verifier build is neither the bluefield nor the generic-host profile \
             (the zero-provider build), so it runs only for development admission; trust domain {trust_domain} is \
             not a development (dev-*) domain"
        ));
    }
    Ok(())
}

/// The identity a mode serves `verifier.api` with, and the mode's own state.
struct Identity {
    leaf: Arc<CertifiedKey>,
    trust_domain: String,
    feed_cluster: [u8; 16],
    callers: Arc<MkPinnedClientVerifier>,
    mode: Mode,
}

/// (S5.4 slice 3) The production mode's identity: the operator-provisioned `verifier` leaf chain at `chain_path` and
/// its key at `key_path`; the associated `MK`s are the only callers. Refused unless the leaf's identity URI names role
/// `verifier` (no qualifier) on `node` in a production trust domain, and the key file is this process's private regular
/// file. That the key is the leaf's is checked when the TLS configuration is built.
fn production_identity(
    node: &NodeId,
    chain_path: &Path,
    key_path: &Path,
    pins: Vec<MgmtPin>,
) -> Result<Identity, String> {
    let pem = read_checked(chain_path, MAX_PEM, false, "--tls-chain")?;
    let chain = pem_certificates(&pem).map_err(|c| {
        format!(
            "--tls-chain {}: {}: not a PEM certificate chain",
            chain_path.display(),
            c.as_str()
        )
    })?;
    let leaf = chain.first().ok_or("--tls-chain: no certificate")?;
    let uri = svc_uri_of(leaf.as_ref())
        .map_err(|c| format!("--tls-chain: the leaf's identity URI: {}", c.as_str()))?;
    // SEAM-13 INV-ID-17: the production mode never serves a development (`dev-*`) credential
    if uri.is_dev() {
        return Err(format!(
            "--tls-chain: {}: the leaf is in the development trust domain {}; the production serve needs a production leaf",
            IdCode::DevelopmentModeForbidden.as_str(),
            uri.trust_domain()
        ));
    }
    if uri.role() != ServiceRole::Verifier || uri.qualifier().is_some() {
        return Err(format!(
            "--tls-chain: {}: the leaf is not an unqualified verifier leaf",
            IdCode::RoleMismatch.as_str()
        ));
    }
    if uri.node() != *node {
        return Err(format!(
            "--tls-chain: the leaf names node {}, not --node {node}",
            uri.node()
        ));
    }
    // SEAM-13 INV-ID-58: the leaf's key is used only from this process's private regular file
    let key_pem = read_checked(key_path, MAX_PEM, true, "--tls-key")?;
    let key = PrivatePkcs8KeyDer::from_pem_slice(&key_pem).map_err(|_| {
        format!(
            "--tls-key {}: not a PKCS#8 PRIVATE KEY PEM",
            key_path.display()
        )
    })?;
    let signing = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(key))
        .map_err(|_| format!("--tls-key {}: not an ECDSA key", key_path.display()))?;
    Ok(Identity {
        leaf: Arc::new(CertifiedKey::new(chain, signing)),
        trust_domain: uri.trust_domain().to_owned(),
        feed_cluster: *uri.cluster().as_bytes(),
        callers: Arc::new(MkPinnedClientVerifier::new(pins)),
        mode: Mode::Production,
    })
}

/// (S5.4 P3) The bootstrap artefact at `path` (this process's private regular file, at most the artefact cap), verified
/// under the root pin `pin` for `trust_domain` and `cluster` at the host clock's now, and naming this card (`host`)
/// and the `verifier` leaf this serve presents (`leaf`). That it names this member, its member key and its raft node
/// is the journal's check ([`MemberControl::record_ceremony`]).
fn load_bootstrap(
    path: &Path,
    pin: &[u8; 32],
    trust_domain: &str,
    cluster: [u8; 16],
    host: &[u8; 16],
    leaf: &[u8; 32],
) -> Result<VerifiedVerifierBootstrap, String> {
    let cap = u64::try_from(BOOTSTRAP_CAP).unwrap_or(u64::MAX);
    // SEAM-13 INV-ID-58: an operator input that founds the cluster's admission is used only when it is this process's
    let bytes = read_checked(path, cap, true, "--bootstrap-artefact")?;
    // SEAM-13 INV-ID-40: the first member is admitted on the security administrator's root signature alone
    let v = verify_verifier_bootstrap(&bytes, pin, trust_domain, cluster, now_ms())
        .map_err(|e| format!("--bootstrap-artefact {}: {e}", path.display()))?;
    let b = v.bootstrap();
    if b.node_id != *host {
        return Err(format!(
            "--bootstrap-artefact {}: {}: the artefact names another card than --node",
            path.display(),
            IdCode::DeviceAssociationMismatch.as_str()
        ));
    }
    // SEAM-13 INV-ID-41: the first member serves only with its root-signed bootstrap artefacts: its listener leaf is
    // the one the artefact names
    if b.listener_leaf_spki_sha256 != *leaf {
        return Err(format!(
            "--bootstrap-artefact {}: {}: the artefact names another verifier leaf than the one this serve presents",
            path.display(),
            IdCode::CertChainInvalid.as_str()
        ));
    }
    Ok(v)
}

fn write_run_file(
    path: &Path,
    addr: SocketAddr,
    s: &State,
    member_public: &[u8],
) -> Result<(), String> {
    // `ID_TIME_UNTRUSTED` means readiness false (SEAM-13 §6.1; CT-ID-37 "roles not ready").
    let ready = s.mode.ready_lines();
    // (S5.4 P3) the ceremony as this member's journal holds it, for the operator's check (runbook)
    let ceremony = match s.members.as_ref().and_then(MemberControl::ceremony) {
        Some(c) => format!(
            "ceremony=recorded\nbootstrap_root_pin={}\nadmin_approval_key_spki_sha256={}\nbootstrap_founder={}\n\
             bootstrap_not_after_ms={}\n",
            hex(&c.root_pin),
            hex(&c.admin_key_spki_sha256),
            hex(&c.founder),
            c.not_after_ms
        ),
        None => "ceremony=none\n".to_owned(),
    };
    let text = format!(
        "listen={addr}\nmember_id={}\nmember_public_key={}\ntrust_domain={}\n{ready}feed_cluster_id={}\nmode={}\n\
         {ceremony}",
        hex(&s.member_id),
        hex(member_public),
        s.trust_domain,
        hex(&s.feed_cluster),
        s.mode.name(),
    );
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("run file: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("run file: {e}"))
}

/// Start `serve`: everything that can fail before the first connection is checked here.
pub(crate) async fn run(
    args: ServeArgs,
    #[cfg_attr(not(feature = "dev-host-verifier"), allow(unused_variables))] worker_exe: PathBuf,
) -> Result<(), String> {
    let ServeArgs {
        node,
        listen,
        associations,
        run_file,
        member_key,
        journal,
        journal_raft,
        member_approvals,
        bootstrap,
        heartbeat,
        mode,
    } = args;
    let text = std::fs::read_to_string(&associations).map_err(|e| format!("associations: {e}"))?;
    let assoc = parse_associations(&text)?;
    let pins: Vec<MgmtPin> = assoc.iter().map(|a| a.pin).collect();
    let rng = SystemRandom::new();
    let ident = match mode {
        ModeArgs::Production { tls_chain, tls_key } => {
            production_identity(&node, &tls_chain, &tls_key, pins)?
        }
        #[cfg(feature = "dev-host-verifier")]
        ModeArgs::Development(d) => dev::identity(d, &node, pins, &rng, worker_exe)?,
    };
    // SEAM-19 INV-DEP-45: a build with no deployment profile serves a development trust domain only (CT-DEP-44);
    // refused before the member key, the journal or the listener is touched
    host_profile_allows(HOST_PROFILE, &ident.trust_domain)?;
    // (S5.4 P3) the leaf this serve presents: the ceremony gate admits only on the artefact's bootstrap leaf
    let leaf_spki_sha256 = ident
        .leaf
        .cert
        .first()
        .and_then(|c| leaf_spki(c.as_ref()))
        .map(|s| nv_stx_identity::trust::spki_sha256(&s))
        .ok_or("--tls-chain: the leaf's SubjectPublicKeyInfo does not parse")?;
    let tls = verifier_api_server_config(ident.leaf, Arc::clone(&ident.callers))
        .map_err(|e| format!("tls: {e}"))?;
    let member_key = match &member_key {
        Some(p) => load_member_key(p, &rng)?,
        None => EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
            .map_err(|_| "member key".to_owned())?,
    };
    let member_public = member_key.public_key().as_ref().to_vec();
    let member_id = member_id_of(&member_public);
    let host = *node.as_bytes();
    let (trust_domain, feed_cluster) = (ident.trust_domain, ident.feed_cluster);
    let member_key_digest = nv_stx_identity::member_approval::p256_spki_sha256(&member_public);
    // (S5.4 P3) the bootstrap artefact, verified (root pin, domain, cluster, window, this card, this listener leaf)
    // before the journal is opened
    let artefact = match &bootstrap {
        Some((path, pin)) => Some(load_bootstrap(
            path,
            pin,
            &trust_domain,
            feed_cluster,
            &host,
            &leaf_spki_sha256,
        )?),
        None => None,
    };
    // (S5.4 P1) the replicated journal's member handle, once this member is its registry's member
    let mut members = None;
    // (S5.4) with a journal, every entry this member published before is served again (feed.rs, "The journal")
    let feed = match (&journal, &journal_raft) {
        (Some(p), _) => {
            let (journal, entries) = crate::journal::Journal::open(p, &trust_domain, feed_cluster)
                .map_err(|e| e.to_string())?;
            FeedLog::restore(&trust_domain, feed_cluster, now_ms(), journal, entries)
        }
        // (S5.4 slice 2) the replicated journal, a one-member group: every committed entry, in commit order
        (None, Some(d)) => {
            let (journal, entries) =
                crate::journal::raft::ReplicatedJournal::open(d, &trust_domain, feed_cluster)
                    .map_err(|e| e.to_string())?;
            let control = journal.members().map_err(|e| e.to_string())?;
            // (S5.4 P3) the ceremony record: it founds an empty registry on the artefact, or certifies the one this
            // member founded alone; the same artefact again changes nothing, and any other refuses the start
            if let Some(a) = &artefact {
                let r = control
                    .record_ceremony(member_id, member_key_digest, a)
                    .map_err(|e| format!("--bootstrap-artefact: the ceremony record: {e}"))?;
                tracing::info!(outcome = ?r, "verifier bootstrap ceremony");
            }
            // SEAM-13 INV-ID-13: this member founds the registry, or is its current member at this node; a journal of
            // another member key or of a removed member is never served (CT-ID-29, "a copied journal inherits no trust")
            control
                .found(member_id, member_key_digest)
                .map_err(|e| format!("--journal-raft {}: member registry: {e}", d.display()))?;
            // (S5.4 P4) SEAM-13 INV-ID-13: the founder's journal and member key copied to another card are never served
            control
                .check_card(member_id, host)
                .map_err(|e| format!("--journal-raft {}: member registry: {e}", d.display()))?;
            members = Some(control);
            FeedLog::restore(&trust_domain, feed_cluster, now_ms(), journal, entries)
        }
        // the development mode only: parse_args refuses a production serve without a journal
        (None, None) => FeedLog::new(&trust_domain, feed_cluster, now_ms()),
    };
    // (S5.4 P4) a replacement approved while this member was down is recorded now: at start no node is associated yet,
    // so each replaced node counts as associated here; one the journal holds already appends nothing
    let mut feed = feed;
    let mut epochs: HashMap<[u8; 16], u64> = assoc
        .iter()
        .filter_map(|a| a.replaces.map(|o| (*o.as_bytes(), 0)))
        .collect();
    let started = apply_associations(
        &assoc,
        &mut feed,
        &mut epochs,
        &[],
        || random16(&rng).map_err(|_| "entropy".to_owned()),
        member_id,
        now_ms(),
    )?;
    for node in &started.replaced {
        tracing::warn!(
            node = %hex(node),
            code = IdCode::AdmissionRevoked.as_str(),
            "verifier.api: a card replacement recorded at start: the old node is quarantined"
        );
    }
    // (S5.4 P1) the member approvals: one pass now (a directory or file that is not private refuses the start), then
    // one per SIGHUP
    let approvals = match (member_approvals, members.clone()) {
        (Some((dir, key)), Some(control)) => {
            let a = approvals::Approvals::new(
                dir,
                approvals::load_admin_key(&key)?,
                trust_domain.clone(),
                feed_cluster,
                control,
            );
            let p = a.apply(now_ms())?;
            tracing::info!(
                voters = p.voters,
                pending = p.pending,
                refused = p.refused,
                not_committed = p.not_committed,
                "verifier member approvals applied at start"
            );
            Some(Arc::new(a))
        }
        // parse_args takes the approvals only with --journal-raft
        _ => None,
    };
    let state = Arc::new(State {
        host,
        member_id,
        member_public: member_public.clone(),
        trust_domain,
        callers: ident.callers,
        // apply_associations left exactly the file's nodes and epochs
        epochs: RwLock::new(epochs),
        // SEAM-13 INV-ID-41: the guard (also INV-ID-02) knows this member's node, its own identity and its worker.
        signer: AdmissionSigner::new(
            SelfApprovalGuard::new(host, (host, Role::Signer), (host, Role::Worker)),
            member_id,
            member_key,
        ),
        rng,
        feed: Mutex::new(feed),
        feed_changed: Notify::new(),
        heartbeat,
        feed_cluster,
        watches: Arc::new(Semaphore::new(MAX_WATCHES)),
        mode: ident.mode,
        members,
        leaf_spki_sha256,
    });
    // SEAM-12 INV-NET-05: interim, as the lb's lb.s3 until the Binder's IP half, a tokio listener on the one
    // configured address of the Management plane.
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("bind {listen}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| format!("bind: {e}"))?;
    if let Some(p) = &run_file {
        write_run_file(p, addr, &state, &member_public)?;
    }
    spawn_reload_on_hangup(Arc::clone(&state), associations)?;
    if let Some(a) = approvals {
        approvals::spawn_on_hangup(a)?;
    }
    tracing::info!(listen = %addr, trust_domain = %state.trust_domain, mode = state.mode.name(), "verifier.api serving");
    if matches!(state.mode, Mode::Production) {
        let ceremony = state.members.as_ref().and_then(MemberControl::ceremony);
        let gate = ceremony_gate(
            ceremony.as_ref(),
            &state.member_id,
            &state.leaf_spki_sha256,
            now_ms(),
        );
        tracing::warn!(
            gate = ?gate,
            "verifier.api production mode: admission requests pass the bootstrap ceremony gate only once the ceremony \
             record has committed (S5.4 P3); the revocation feed is served from the journal"
        );
    }
    #[cfg(feature = "dev-host-verifier")]
    if let Some(d) = state.dev() {
        d.log_start();
    }
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
            return Err("connection slots closed".into());
        };
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "verifier.api accept failed");
                continue;
            }
        };
        let (acceptor, state) = (acceptor.clone(), Arc::clone(&state));
        tokio::spawn(async move {
            // the permit goes with the session: released at its end, or when it becomes a watch
            if let Err(e) = connection(acceptor, state, tcp, permit).await {
                tracing::warn!(peer = %peer, reason = e, "verifier.api connection closed");
            }
        });
    }
}

/// The caller a handshake authenticated.
struct Caller {
    node: [u8; 16],
    kind: CallerKind,
}

/// What the session may call (SEAM-13 INV-ID-44).
// the production mode reads no `MK` session's point or pin (it serves no admission method)
#[cfg_attr(not(feature = "dev-host-verifier"), allow(dead_code))]
enum CallerKind {
    /// An `MK` session, with its public point and the pin its handshake matched: `OpenChallenge` and
    /// `SubmitEvidence` (development mode), each only while that pin is still associated, and the feed reads.
    Mk(Vec<u8>, MgmtPin),
    /// The card's `agent` leaf: `RequestServiceAdmission` (development mode) and the feed.
    Agent,
    /// An `lb` or `storage` leaf (S4.17 (a1)): the feed only.
    FeedReader,
}

fn unix_now() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_millis(now_ms()))
}

async fn connection(
    acceptor: TlsAcceptor,
    state: Arc<State>,
    tcp: TcpStream,
    permit: OwnedSemaphorePermit,
) -> Result<(), &'static str> {
    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| "handshake timeout")?
        .map_err(|_| "handshake failed")?;
    let caller = {
        let (_, conn) = tls.get_ref();
        let certs = conn.peer_certificates().ok_or("no client certificate")?;
        // SEAM-13 INV-ID-44: the connection acts only for its association's NodeId.
        match state.callers.caller(certs, unix_now()) {
            Some(VerifierCaller::Mk(pin)) => {
                let spki = certs
                    .first()
                    .and_then(|c| leaf_spki(c.as_ref()))
                    .ok_or("MK key")?;
                let point = spki.get(spki.len().saturating_sub(65)..).ok_or("MK key")?;
                Caller {
                    node: *pin.node_id.as_bytes(),
                    kind: CallerKind::Mk(point.to_vec(), pin),
                }
            }
            Some(VerifierCaller::Agent(node)) => Caller {
                node: *node.as_bytes(),
                kind: CallerKind::Agent,
            },
            // the handshake admits no other `svc` role (verifier_api::FEED_READER_ROLES)
            Some(VerifierCaller::FeedReader(node, _)) => Caller {
                node: *node.as_bytes(),
                kind: CallerKind::FeedReader,
            },
            None => return Err("not an associated caller"),
        }
    };
    loop {
        let mut head = [0u8; HEADER_LEN];
        match tokio::time::timeout(IDLE_TIMEOUT, tls.read_exact(&mut head)).await {
            Err(_) => return Ok(()),
            Ok(Err(_)) => return Ok(()),
            Ok(Ok(_)) => {}
        }
        let header = match FrameHeader::decode(&head) {
            Ok(h) if h.frame_type.is_request() => h,
            Ok(h) => return refuse_and_close(&mut tls, h.request_id, "frame type").await,
            Err(_) => return refuse_and_close(&mut tls, 0, "frame header").await,
        };
        let mut body = vec![0u8; usize::try_from(header.body_len).unwrap_or(0)];
        tokio::time::timeout(IDLE_TIMEOUT, tls.read_exact(&mut body))
            .await
            .map_err(|_| "body timeout")?
            .map_err(|_| "body read")?;
        // SEAM-13 INV-ID-44: an MK session makes OpenChallenge and SubmitEvidence, and (S4.17) the feed reads of
        // mk_feed_method only while its node is associated and unrevoked (mk_associated); an agent-leaf session
        // RequestServiceAdmission (XO ruling (i)) and the feed; an lb, storage or kms leaf only the feed
        // (FEED_READER_ROLES). Every other pairing is ID_ROLE_MISMATCH. (S5.4 slice 3) Every admission request goes to
        // the mode first: the production mode refuses it whatever the session.
        let decoded = decode_body(&header, &body);
        let feed_reader = match &caller.kind {
            CallerKind::Agent | CallerKind::FeedReader => true,
            CallerKind::Mk(..) => {
                decoded.as_ref().is_ok_and(mk_feed_method)
                    && mk_associated_now(&state, &caller.node)
            }
        };
        let reply = match decoded {
            Ok(
                m @ (Message::OpenChallenge(_)
                | Message::SubmitEvidence(_)
                | Message::ServiceAdmission(_)),
            ) => admission(&state, &caller, m).await,
            // §3.16/§3.17 task 2: the feed is served to `svc` identities, and (S4.17) to an associated node's MK
            Ok(Message::GetRevocationSnapshot(_)) if feed_reader => revocation_snapshot(&state),
            Ok(Message::WatchRevocations(w)) if feed_reader => {
                // review MED-1: the session becomes the watch stream in the watch pool and gives its request slot
                // back; with the watch pool full it is refused and stays a request session
                match Arc::clone(&state.watches).try_acquire_owned() {
                    Ok(watch) => {
                        drop(permit);
                        let r = watch_revocations(
                            &state,
                            &mut tls,
                            header.request_id,
                            w.from_generation,
                        )
                        .await;
                        drop(watch);
                        return r;
                    }
                    Err(_) => refusal(IdCode::VerifierOverloaded),
                }
            }
            Ok(Message::GetRevocationSnapshot(_) | Message::WatchRevocations(_)) => {
                refusal(IdCode::RoleMismatch)
            }
            Ok(_) | Err(_) => {
                return refuse_and_close(&mut tls, header.request_id, "frame body").await;
            }
        };
        write_frame(&mut tls, header.request_id, &reply).await?;
    }
}

/// The admission method `m` is, for the log; `None` for every other message.
fn admission_method(m: &Message) -> Option<&'static str> {
    match m {
        Message::OpenChallenge(_) => Some("OpenChallenge"),
        Message::SubmitEvidence(_) => Some("SubmitEvidence"),
        Message::ServiceAdmission(_) => Some("RequestServiceAdmission"),
        _ => None,
    }
}

/// (S5.4 P2) Whether an admission request on a session for `caller_node` is for the card this verifier runs on (`host`,
/// its `--node`). Every admission request's subject is the session's node: a session acts only for its association's
/// node, and a request naming another node is refused as `ID_DEVICE_ASSOCIATION_MISMATCH` (SEAM-13 INV-ID-44). Read
/// from the authenticated session alone, so it needs no evidence, bundle or CSR parse.
fn for_own_card(host: &[u8; 16], caller_node: &[u8; 16]) -> bool {
    caller_node == host
}

/// An admission request (`OpenChallenge`, `SubmitEvidence`, `RequestServiceAdmission`), answered by the mode.
async fn admission(state: &Arc<State>, caller: &Caller, m: Message) -> Message {
    // SEAM-19 INV-DEP-45: a verifier never decides admission for the card it runs on (SEAM-13 INV-ID-41, CT-DEP-44).
    // Checked first, in both modes and before any challenge, evidence or CSR parse, worker call or signature, so the
    // refusal stays when the bootstrap ceremony opens production admission (WP-D4-04 task 2).
    if for_own_card(&state.host, &caller.node) {
        let code = IdCode::SelfApprovalForbidden;
        tracing::warn!(
            method = admission_method(&m).unwrap_or("unknown"),
            node = %hex(&caller.node),
            code = code.as_str(),
            "verifier.api: admission refused: the request is for the card this verifier runs on"
        );
        return refusal(code);
    }
    // (S5.4 P4) a quarantined node (a replaced card that returns) is refused in both modes, before the mode's checks,
    // with the named reason; a poisoned feed lock refuses too (fail closed)
    let quarantined = match state.feed.lock() {
        Ok(f) => quarantine_refusal(&f, &caller.node),
        Err(_) => Some(IdCode::VerifierOverloaded),
    };
    if let Some(code) = quarantined {
        tracing::warn!(
            method = admission_method(&m).unwrap_or("unknown"),
            node = %hex(&caller.node),
            code = code.as_str(),
            "verifier.api: admission refused: the node is quarantined (replaced or revoked whole); it is admitted \
             again only as a new node"
        );
        return refusal(code);
    }
    match &state.mode {
        Mode::Production => {
            // SEAM-13 INV-ID-41: no admission before the root-signed bootstrap ceremony record commits, and the first
            // member admits only on its own root-signed artefacts (S5.4 P3)
            let ceremony = state.members.as_ref().and_then(MemberControl::ceremony);
            let gate = ceremony_gate(
                ceremony.as_ref(),
                &state.member_id,
                &state.leaf_spki_sha256,
                now_ms(),
            );
            let (method, code, past) = production_answer(gate, &m);
            if past {
                tracing::warn!(
                    method,
                    node = %hex(&caller.node),
                    code = code.as_str(),
                    "verifier.api: admission refused after the bootstrap ceremony: no production admission policy \
                     admits an evidence format yet, and this member signed no device decision"
                );
            } else {
                tracing::warn!(
                    method,
                    node = %hex(&caller.node),
                    code = code.as_str(),
                    gate = ?gate,
                    "verifier.api: admission refused by the bootstrap ceremony gate"
                );
            }
            refusal(code)
        }
        #[cfg(feature = "dev-host-verifier")]
        Mode::Development(_) => dev::admission(Arc::clone(state), caller, m).await,
    }
}

async fn write_frame(
    w: &mut (impl AsyncWrite + Unpin),
    request_id: u64,
    msg: &Message,
) -> Result<(), &'static str> {
    let f = encode_frame(request_id, msg).map_err(|_| "encode")?;
    // review MED-1: a peer that stops reading cannot hold a session (and its slot) past the write deadline
    tokio::time::timeout(WRITE_TIMEOUT, async {
        w.write_all(&f).await.map_err(|_| "write")?;
        w.flush().await.map_err(|_| "write")
    })
    .await
    .map_err(|_| "write timeout")?
}

async fn refuse_and_close<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    request_id: u64,
    why: &'static str,
) -> Result<(), &'static str> {
    let _ = write_frame(s, request_id, &refusal(IdCode::EvidenceMalformed)).await;
    let _ = s.shutdown().await;
    Err(why)
}

/// Sign `f` with this member's key into a 0x08 message.
fn feed_message(state: &State, f: &nv_stx_identity::revocation::RevocationFeed) -> Message {
    match state.signer.sign_feed(f) {
        Ok(feed) => Message::RevocationFeed(RevocationFeedMessage { feed }),
        Err(e) => {
            tracing::warn!(reason = %e, "revocation feed not signed");
            refusal(IdCode::VerifierOverloaded)
        }
    }
}

/// `GetRevocationSnapshot` (SEAM-13 §3.16, §3.17): the full feed, `base_generation` 0.
fn revocation_snapshot(state: &State) -> Message {
    let snapshot = match state.feed.lock() {
        Ok(f) => f.snapshot(now_ms()),
        Err(_) => return refusal(IdCode::VerifierOverloaded),
    };
    feed_message(state, &snapshot)
}

/// `WatchRevocations` (SEAM-13 §3.17): what the consumer holding `from` needs (a delta, or a snapshot when `from` is
/// 0, ahead or no longer retained), then a delta after each append and a heartbeat every interval, each a 0x08
/// frame under `request_id`, until a write fails.
async fn watch_revocations<S: AsyncWrite + Unpin>(
    state: &State,
    w: &mut S,
    request_id: u64,
    from: u64,
) -> Result<(), &'static str> {
    let mut held = from;
    loop {
        // registered before the feed is read, so an append between the read and the wait is not missed
        let changed = state.feed_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let next = match state.feed.lock() {
            Ok(f) => f.since(held, now_ms()),
            Err(_) => return Err("feed lock"),
        };
        held = next.generation;
        write_frame(w, request_id, &feed_message(state, &next)).await?;
        // an append wakes it at once; otherwise the interval elapses and the next message is the heartbeat
        let _ = tokio::time::timeout(state.heartbeat, &mut changed).await;
    }
}

fn refusal(code: IdCode) -> Message {
    Message::refusal(code.as_str())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use nv_stx_identity::verifier_rpc::{
        GetRevocationSnapshotRequest, OpenChallengeRequest, ServiceAdmissionRequest,
        SubmitEvidenceRequest, WatchRevocationsRequest,
    };

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    const TD: &str = "dev-0123456789abcdef";

    /// A production command line for node `[1; 16]` listening on `listen`, with `extra` appended.
    fn production(listen: &str, extra: &[&str]) -> Vec<String> {
        let node = NodeId::from_bytes([1; 16]).unwrap().to_text();
        let mut a = s(&[
            "--tls-chain",
            "/c",
            "--tls-key",
            "/k",
            "--member-key",
            "/m",
            "--node",
            &node,
            "--listen",
            listen,
            "--associations",
            "/a",
        ]);
        a.extend(s(extra));
        a
    }

    /// S4.17 (XO ruling, 13 November 2026), the gate an `MK` session's feed read passes (`mk_associated`): the shared
    /// association plus this member's feed, no per-member admission record. ALLOW: an associated node no entry
    /// revokes, with no device decision at all. DENY: a node not in the association; an associated node revoked by a
    /// `Node` entry (no epoch bound, and a bound above its key epoch); one revoked by a `DeviceDecision` entry naming
    /// its device lineage. PRESERVE: another node's entry, a `Node` entry bounded at or below its epoch, and a lineage
    /// entry for another key epoch revoke nothing here. No verifier route revokes a node or a device lineage yet, so
    /// the revoked cases are tested here, on the feed log the route reads (the session-level non-associated DENY and the
    /// ALLOW are in `tests/verifier_serve_e2e.rs`). The allowlist is exactly the two feed reads.
    #[test]
    fn s4_17_an_mk_reads_the_feed_only_for_an_associated_unrevoked_node() {
        let (node, stranger) = ([0x21; 16], [0x31; 16]);
        let epochs: HashMap<[u8; 16], u64> = [(node, 2)].into_iter().collect();
        let lineage = device_lineage(TD, &node, 2);
        // the lineage is one per (domain, node, epoch): stable, and new for another epoch, node or domain
        assert_eq!(lineage, device_lineage(TD, &node, 2));
        assert_ne!(lineage, device_lineage(TD, &node, 3));
        assert_ne!(lineage, device_lineage(TD, &stranger, 2));
        assert_ne!(lineage, device_lineage("dev-other", &node, 2));
        let entry = |subject: Subject, g: u64| RevocationEntry {
            id: [0x99; 16],
            subject,
            reason: REASON_SUPERSEDED,
            effective_generation: g,
            effective_from_ms: 2_000,
            issued_by: [0x44; 16],
        };
        let with = |subject: Subject| {
            let mut f = FeedLog::new(TD, [0xC1; 16], 1_000);
            let g = f.draw(2_000);
            f.append(entry(subject, g)).unwrap();
            f
        };
        let empty = FeedLog::new(TD, [0xC1; 16], 1_000);
        assert!(mk_associated(TD, &epochs, &empty, &node), "ALLOW");
        assert!(
            !mk_associated(TD, &epochs, &empty, &stranger),
            "not associated"
        );
        for (subject, why) in [
            (
                Subject::Node {
                    node_id: node,
                    below_key_epoch: None,
                },
                "revoked by node",
            ),
            (
                Subject::Node {
                    node_id: node,
                    below_key_epoch: Some(3),
                },
                "revoked by node below a higher epoch",
            ),
            (
                Subject::DeviceDecision {
                    admission_id: lineage,
                    below_generation: 1,
                },
                "revoked by lineage",
            ),
        ] {
            assert!(!mk_associated(TD, &epochs, &with(subject), &node), "{why}");
        }
        for (subject, why) in [
            (
                Subject::Node {
                    node_id: stranger,
                    below_key_epoch: None,
                },
                "another node's entry",
            ),
            (
                Subject::Node {
                    node_id: node,
                    below_key_epoch: Some(2),
                },
                "a node entry at the current epoch",
            ),
            (
                Subject::DeviceDecision {
                    admission_id: device_lineage(TD, &node, 1),
                    below_generation: u64::MAX,
                },
                "an earlier epoch's lineage",
            ),
        ] {
            assert!(mk_associated(TD, &epochs, &with(subject), &node), "{why}");
        }
        let snap = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
        let watch = Message::WatchRevocations(WatchRevocationsRequest { from_generation: 0 });
        assert!(mk_feed_method(&snap) && mk_feed_method(&watch));
        let other = Message::OpenChallenge(OpenChallengeRequest {
            node_id: node.to_vec(),
            purpose: 1,
            formats_supported: Vec::new(),
        });
        assert!(!mk_feed_method(&other));
    }

    /// S4.17 `--member-key`: ALLOW: an absent file is created 0600 and a restart reads the same key (so the same
    /// member ID). DENY: a key file readable by group or others, and a symlink, are refused.
    #[test]
    fn s4_17_member_key_survives_a_restart_and_refuses_an_exposed_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("nvstx-member-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (rng, p) = (SystemRandom::new(), dir.join("member.key"));
        let first = load_member_key(&p, &rng).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let again = load_member_key(&p, &rng).unwrap();
        assert_eq!(first.public_key().as_ref(), again.public_key().as_ref());
        assert_eq!(
            member_id_of(first.public_key().as_ref()),
            member_id_of(again.public_key().as_ref())
        );
        let link = dir.join("link.key");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(load_member_key(&link, &rng).is_err(), "a symlink");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_member_key(&p, &rng).is_err(), "group-readable");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn args_refuse_a_wildcard_and_default_the_port() {
        let p = |l: &str| parse_args(&production(l, &["--journal-raft", "/j"]));
        assert_eq!(p("127.0.0.1").unwrap().listen.port(), 7470);
        assert_eq!(p("127.0.0.1:0").unwrap().listen.port(), 0);
        assert!(p("0.0.0.0:7470").is_err());
        assert!(p("[::]:7470").is_err());
        assert!(parse_args(&s(&["--node", "x"])).is_err());
    }

    /// S5.4 slice 2: `--journal-raft DIR` is taken alone (ALLOW) and refused together with `--journal` (DENY: one
    /// journal per member).
    #[test]
    fn s54_args_take_one_journal() {
        let with = |extra: &[&str]| parse_args(&production("127.0.0.1", extra));
        let raft = with(&["--journal-raft", "/j"]).unwrap();
        assert_eq!(
            (raft.journal_raft.as_deref(), raft.journal.as_deref()),
            (Some(Path::new("/j")), None)
        );
        assert!(with(&["--journal", "/f"]).unwrap().journal_raft.is_none());
        assert_eq!(
            with(&["--journal", "/f", "--journal-raft", "/j"]).unwrap_err(),
            ArgsError::Usage("--journal and --journal-raft are mutually exclusive".into())
        );
    }

    /// S5.4 P1: `--member-approvals DIR` with `--admin-approval-key FILE` on the replicated journal (ALLOW). DENY
    /// (usage): either flag alone, and both with the file journal or none (members join the replicated journal).
    #[test]
    fn s54_p1_member_approvals_take_their_key_and_the_replicated_journal() {
        let with = |extra: &[&str]| parse_args(&production("127.0.0.1", extra));
        let ok = with(&[
            "--journal-raft",
            "/j",
            "--member-approvals",
            "/d",
            "--admin-approval-key",
            "/k",
        ])
        .unwrap();
        assert_eq!(
            ok.member_approvals,
            Some((PathBuf::from("/d"), PathBuf::from("/k")))
        );
        assert!(
            with(&["--journal-raft", "/j"])
                .unwrap()
                .member_approvals
                .is_none()
        );
        for extra in [
            &["--journal-raft", "/j", "--member-approvals", "/d"][..],
            &["--journal-raft", "/j", "--admin-approval-key", "/k"][..],
            &[
                "--journal",
                "/f",
                "--member-approvals",
                "/d",
                "--admin-approval-key",
                "/k",
            ][..],
            &["--member-approvals", "/d", "--admin-approval-key", "/k"][..],
        ] {
            assert!(
                matches!(with(extra), Err(ArgsError::Usage(ref e)) if e.contains("--member-approvals")),
                "{extra:?}"
            );
        }
    }

    /// S5.4 slice 3, the production mode's command line. ALLOW: the leaf files, `--member-key` and a journal select
    /// the production mode. DENY (usage): without a journal (a published revocation must survive a restart), without
    /// `--member-key`, without either leaf file; and a development-only argument without `--dir`.
    #[test]
    fn s54_3_the_production_mode_needs_its_files_a_member_key_and_a_journal() {
        let ok = parse_args(&production("127.0.0.1", &["--journal-raft", "/j"])).unwrap();
        assert!(matches!(
            ok.mode,
            ModeArgs::Production { ref tls_chain, ref tls_key }
                if tls_chain == Path::new("/c") && tls_key == Path::new("/k")
        ));
        let usage = |a: Vec<String>| match parse_args(&a) {
            Err(ArgsError::Usage(e)) => e,
            other => panic!("expected a usage error, got {other:?}"),
        };
        assert!(
            usage(production("127.0.0.1", &[])).contains("needs a journal"),
            "no journal"
        );
        let without = |flag: &str| {
            let mut a = production("127.0.0.1", &["--journal-raft", "/j"]);
            let i = a.iter().position(|x| x == flag).unwrap();
            a.drain(i..i + 2);
            usage(a)
        };
        for flag in ["--member-key", "--tls-chain", "--tls-key"] {
            assert!(without(flag).contains(flag), "{flag}");
        }
        // a development-only argument without --dir: in a product build the q74 refusal (s54_3_..._product_build), in
        // a development build a usage error
        if cfg!(feature = "dev-host-verifier") {
            for flag in DEV_ONLY_FLAGS.iter().filter(|f| **f != "--dir") {
                let e = usage(production(
                    "127.0.0.1",
                    &["--journal-raft", "/j", flag, "1"],
                ));
                assert!(e.contains("needs --dir"), "{flag}: {e}");
            }
        }
    }

    /// S5.4 slice 3 (q74 (c)): a build without `dev-host-verifier` refuses every development-only argument with
    /// `ArgsError::DevelopmentOnly` before any other check: alone, after a complete production command line, after an
    /// unknown argument, and as a value. ALLOW: the production command line itself.
    #[cfg(not(feature = "dev-host-verifier"))]
    #[test]
    fn s54_3_a_product_build_refuses_development_arguments_first() {
        for flag in DEV_ONLY_FLAGS {
            assert_eq!(
                parse_args(&s(&[flag, "/d"])).unwrap_err(),
                ArgsError::DevelopmentOnly(flag),
                "{flag} alone"
            );
            assert_eq!(
                parse_args(&production(
                    "127.0.0.1",
                    &["--journal-raft", "/j", flag, "1"]
                ))
                .unwrap_err(),
                ArgsError::DevelopmentOnly(flag),
                "{flag} after a production line"
            );
            assert_eq!(
                parse_args(&s(&["--bogus", "x", flag, "1"])).unwrap_err(),
                ArgsError::DevelopmentOnly(flag),
                "{flag} after an unknown argument"
            );
            assert_eq!(
                parse_args(&s(&["--associations", flag])).unwrap_err(),
                ArgsError::DevelopmentOnly(flag),
                "{flag} as a value"
            );
        }
        assert!(parse_args(&production("127.0.0.1", &["--journal-raft", "/j"])).is_ok());
    }

    /// S5.4 slice 3: what the production mode answers each message. DENY: the three admission requests, with
    /// `ID_UNSUPPORTED_EVIDENCE_FORMAT` for device admission and `ID_ADMISSION_MISSING` for service admission.
    /// PRESERVE: the feed reads are not admission requests.
    #[test]
    fn s54_3_the_production_mode_refuses_every_admission_request() {
        let open = Message::OpenChallenge(OpenChallengeRequest {
            node_id: vec![1; 16],
            purpose: 1,
            formats_supported: vec![3],
        });
        let submit = Message::SubmitEvidence(SubmitEvidenceRequest::default());
        let service = Message::ServiceAdmission(ServiceAdmissionRequest::default());
        assert_eq!(
            production_refusal(&open),
            Some(("OpenChallenge", IdCode::UnsupportedEvidenceFormat))
        );
        assert_eq!(
            production_refusal(&submit),
            Some(("SubmitEvidence", IdCode::UnsupportedEvidenceFormat))
        );
        assert_eq!(
            production_refusal(&service),
            Some(("RequestServiceAdmission", IdCode::AdmissionMissing))
        );
        let snap = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
        let watch = Message::WatchRevocations(WatchRevocationsRequest { from_generation: 0 });
        assert_eq!(production_refusal(&snap), None);
        assert_eq!(production_refusal(&watch), None);
    }

    /// S5.4 P3: `--bootstrap-artefact FILE` with `--bootstrap-root-pin HEX` on the replicated journal (ALLOW). DENY
    /// (usage): either alone, both without `--journal-raft`, and a pin that is not 64 hex digits.
    #[test]
    fn s54_p3_bootstrap_args_go_together_on_the_replicated_journal() {
        let with = |extra: &[&str]| parse_args(&production("127.0.0.1", extra));
        let pin = "ab".repeat(32);
        let ok = with(&[
            "--journal-raft",
            "/j",
            "--bootstrap-artefact",
            "/b",
            "--bootstrap-root-pin",
            &pin,
        ])
        .unwrap();
        assert_eq!(ok.bootstrap, Some((PathBuf::from("/b"), [0xAB; 32])));
        assert!(with(&["--journal-raft", "/j"]).unwrap().bootstrap.is_none());
        for extra in [
            &["--journal-raft", "/j", "--bootstrap-artefact", "/b"][..],
            &["--journal-raft", "/j", "--bootstrap-root-pin", &pin][..],
            &[
                "--journal",
                "/f",
                "--bootstrap-artefact",
                "/b",
                "--bootstrap-root-pin",
                &pin,
            ][..],
        ] {
            assert!(matches!(with(extra), Err(ArgsError::Usage(_))), "{extra:?}");
        }
        let short = "ab".repeat(31);
        let signed = format!("+{}", "a".repeat(63));
        for bad in [short.as_str(), signed.as_str(), &"zz".repeat(32)] {
            let e = with(&[
                "--journal-raft",
                "/j",
                "--bootstrap-artefact",
                "/b",
                "--bootstrap-root-pin",
                bad,
            ])
            .unwrap_err();
            assert!(
                matches!(&e, ArgsError::Usage(m) if m.contains("64 hex digits")),
                "{bad}: {e:?}"
            );
        }
    }

    /// A root-signed bootstrap artefact for member `member` (raft node 1) on card `node` with listener leaf `leaf`,
    /// valid from a second ago for an hour on the host clock, under a test-only root generated here.
    fn bootstrap_artefact(
        root: &nv_stx_identity::cert::bed_pki::BedRoot,
        node: [u8; 16],
        member: [u8; 16],
        key: [u8; 32],
        leaf: [u8; 32],
    ) -> Vec<u8> {
        use nv_stx_identity::verifier_bootstrap::{VerifierBootstrap, sign_verifier_bootstrap};
        let admin = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let now = now_ms();
        let b = VerifierBootstrap {
            trust_domain: "prod".to_owned(),
            cluster_id: [0xC7; 16],
            node_id: node,
            member_id: member,
            member_key_spki_sha256: key,
            raft_node: crate::journal::raft::SINGLE_MEMBER,
            admin_approval_key: admin.public_key().as_ref().try_into().unwrap(),
            issued_at_ms: now - 1_000,
            not_after_ms: now + 3_600_000,
            listener_leaf_spki_sha256: leaf,
        };
        sign_verifier_bootstrap(&b, root.cert_der(), |tbs| root.sign(tbs)).unwrap()
    }

    /// S5.4 P3, the production ceremony gate (SEAM-13 INV-ID-40, INV-ID-41) on a real one-member journal. DENY (c):
    /// before the ceremony record, every admission request stops at the gate (with the pre-P3 codes); and
    /// `--bootstrap-artefact` for another card, another leaf or under another root pin is refused before the journal
    /// sees it. ALLOW (b): once the ceremony record commits, the founder's request on its bootstrap leaf inside the
    /// window gets past the gate to the next check (still refused there: no production policy admits a format yet).
    /// DENY: past the gate only for the founder, on its bootstrap leaf, inside the window.
    #[test]
    fn s54_p3_production_admission_opens_only_after_the_ceremony_record() {
        use nv_stx_identity::cert::bed_pki::BedRoot;
        let base = std::env::temp_dir().join(format!("nvstx-p3-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let (td, cl, node) = ("prod", [0xC7; 16], [0x11; 16]);
        let (me, key, leaf) = ([0x01; 16], [0xA1; 32], [0xB1; 32]);
        let open = Message::OpenChallenge(OpenChallengeRequest {
            node_id: vec![0x21; 16],
            purpose: 1,
            formats_supported: vec![3],
        });
        let service = Message::ServiceAdmission(ServiceAdmissionRequest::default());
        let (j, _) =
            crate::journal::raft::ReplicatedJournal::open(&base.join("raft"), td, cl).unwrap();
        let control = j.members().unwrap();
        control.found(me, key).unwrap();
        // DENY (c): no ceremony record yet: stopped at the gate, with the pre-P3 codes
        let now = now_ms();
        let gate = ceremony_gate(control.ceremony().as_ref(), &me, &leaf, now);
        assert_eq!(gate, CeremonyGate::BeforeCeremony);
        assert_eq!(
            production_answer(gate, &open),
            ("OpenChallenge", IdCode::UnsupportedEvidenceFormat, false)
        );
        assert_eq!(
            production_answer(gate, &service),
            ("RequestServiceAdmission", IdCode::AdmissionMissing, false)
        );
        assert_eq!(
            ceremony_gate(None, &me, &leaf, now),
            CeremonyGate::BeforeCeremony,
            "no replicated journal"
        );
        // the artefact file, this process's and private
        let root = BedRoot::new().unwrap();
        let file = base.join("bootstrap.cose");
        let write = |b: &[u8]| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::write(&file, b).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        write(&bootstrap_artefact(&root, node, me, key, leaf));
        // DENY: another card, another leaf, another root pin
        let e = load_bootstrap(&file, &root.pin(), td, cl, &[0x12; 16], &leaf).unwrap_err();
        assert!(e.contains("ID_DEVICE_ASSOCIATION_MISMATCH"), "{e}");
        let e = load_bootstrap(&file, &root.pin(), td, cl, &node, &[0xB2; 32]).unwrap_err();
        assert!(e.contains("ID_CERT_CHAIN_INVALID"), "{e}");
        let other = BedRoot::new().unwrap();
        let e = load_bootstrap(&file, &other.pin(), td, cl, &node, &leaf).unwrap_err();
        assert!(e.contains("ID_CERT_CHAIN_INVALID"), "{e}");
        assert_eq!(control.ceremony(), None, "nothing recorded");
        // ALLOW (b): the ceremony record commits; the founder's request proceeds to the next check
        let v = load_bootstrap(&file, &root.pin(), td, cl, &node, &leaf).unwrap();
        assert_eq!(
            control.record_ceremony(me, key, &v),
            Ok(crate::journal::raft::CeremonyRecorded::New)
        );
        let c = control.ceremony().unwrap();
        assert_eq!((c.founder, c.root_pin), (me, root.pin()));
        let gate = ceremony_gate(Some(&c), &me, &leaf, now_ms());
        assert_eq!(gate, CeremonyGate::Open);
        assert_eq!(
            production_answer(gate, &open),
            ("OpenChallenge", IdCode::UnsupportedEvidenceFormat, true)
        );
        assert_eq!(
            production_answer(gate, &service),
            ("RequestServiceAdmission", IdCode::AdmissionMissing, true)
        );
        // the same artefact again changes nothing
        assert_eq!(
            control.record_ceremony(me, key, &v),
            Ok(crate::journal::raft::CeremonyRecorded::Already)
        );
        // DENY: another member, another leaf, a past window are stopped at the gate
        for (m, l, t, want, code) in [
            (
                [0x02; 16],
                leaf,
                now_ms(),
                CeremonyGate::NotTheFounder,
                IdCode::AdmissionMissing,
            ),
            (
                me,
                [0xB2; 32],
                now_ms(),
                CeremonyGate::NotTheBootstrapLeaf,
                IdCode::AdmissionMissing,
            ),
            (
                me,
                leaf,
                c.not_after_ms,
                CeremonyGate::BootstrapExpired,
                IdCode::AdmissionExpired,
            ),
        ] {
            let gate = ceremony_gate(Some(&c), &m, &l, t);
            assert_eq!(gate, want);
            assert_eq!(
                production_answer(gate, &open),
                ("OpenChallenge", code, false)
            );
        }
        drop(control);
        j.close().unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    /// S5.4 P2, SEAM-19 INV-DEP-45 / CT-DEP-44 (unit half): which admission requests are for the verifier's own card.
    /// DENY: a session of the verifier's own node. ALLOW: another node's session. The refusal's place (first, before
    /// any parse, in both modes) is the e2e tests'.
    #[test]
    fn s54_p2_an_admission_request_for_the_verifiers_own_card_is_recognised() {
        let (host, other) = ([0x11; 16], [0x21; 16]);
        assert!(for_own_card(&host, &host), "DENY");
        assert!(!for_own_card(&host, &other), "ALLOW");
        let open = Message::OpenChallenge(OpenChallengeRequest {
            node_id: host.to_vec(),
            purpose: 1,
            formats_supported: vec![3],
        });
        let submit = Message::SubmitEvidence(SubmitEvidenceRequest::default());
        let service = Message::ServiceAdmission(ServiceAdmissionRequest::default());
        assert_eq!(admission_method(&open), Some("OpenChallenge"));
        assert_eq!(admission_method(&submit), Some("SubmitEvidence"));
        assert_eq!(admission_method(&service), Some("RequestServiceAdmission"));
        let snap = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
        assert_eq!(admission_method(&snap), None);
    }

    /// S5.4 P2, SEAM-19 INV-DEP-45 / CT-DEP-44 (unit half), §3.28.1, as the XO ruled for S5.4 P3 on D35.2: the
    /// host-profile rule. ALLOW: the `generic-host` production profile and the `bluefield` profile serve a production
    /// trust domain and a development one. DENY: a build with neither profile (the zero-provider verifier) serves no
    /// production trust domain, and only the SEAM-13 §3.12 `dev-*` rule counts as development there, never a look-alike;
    /// ALLOW: it serves a development domain. The build's own profile is `HOST_PROFILE`, from its features.
    #[test]
    fn s54_p3_production_serves_on_the_bluefield_and_generic_host_profiles_only() {
        for p in [HostProfile::GenericHost, HostProfile::Bluefield] {
            assert!(host_profile_allows(p, "prod").is_ok(), "ALLOW {p:?}");
            assert!(host_profile_allows(p, "acme").is_ok(), "ALLOW {p:?}");
            assert!(host_profile_allows(p, TD).is_ok(), "ALLOW {p:?} dev-*");
        }
        let refused = host_profile_allows(HostProfile::Unprofiled, "prod").unwrap_err();
        assert!(refused.contains("SEAM-19 INV-DEP-45"), "{refused}");
        assert!(
            host_profile_allows(HostProfile::Unprofiled, "acme").is_err(),
            "DENY"
        );
        for near in ["dev-", "Dev-abc", "dev-ab-c", "xdev-abc"] {
            assert!(
                host_profile_allows(HostProfile::Unprofiled, near).is_err(),
                "DENY {near}"
            );
        }
        assert!(
            host_profile_allows(HostProfile::Unprofiled, TD).is_ok(),
            "ALLOW unprofiled dev-*"
        );
        let want = if cfg!(feature = "generic") {
            HostProfile::GenericHost
        } else if cfg!(feature = "provider-attest-bf3") {
            HostProfile::Bluefield
        } else {
            HostProfile::Unprofiled
        };
        assert_eq!(HOST_PROFILE, want);
    }

    /// S5.4 slice 3, the production leaf's key file (SEAM-13 INV-ID-58) through `read_checked`. ALLOW: this
    /// process's 0600 regular file; a public chain file needs no privacy. DENY: group- or other-readable, a symlink, a
    /// directory, an absent file, and one over the size bound.
    #[test]
    fn s54_3_a_private_file_is_read_only_when_private_and_regular() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("nvstx-read-checked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("key.pem");
        std::fs::write(&p, b"key").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_checked(&p, 16, true, "k").unwrap(), b"key");
        for mode in [0o640, 0o604] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(read_checked(&p, 16, true, "k").is_err(), "{mode:o}");
        }
        assert_eq!(read_checked(&p, 16, false, "chain").unwrap(), b"key");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link.pem");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read_checked(&link, 16, true, "k").is_err(), "a symlink");
        assert!(read_checked(&dir, 16, true, "k").is_err(), "a directory");
        assert!(
            read_checked(&dir.join("absent"), 16, true, "k").is_err(),
            "absent"
        );
        assert!(read_checked(&p, 2, true, "k").is_err(), "too large");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// S5.5 slice 2, the administrator's approval of a rotated `MK` (SEAM-13 §3.5). ALLOW: the node's new fingerprint
    /// at key epoch + 1 is accepted after a `Node` entry revokes every decision below the new epoch (the old epoch's
    /// lineage is revoked, the new one is not); an unchanged file appends nothing. DENY, nothing changed: a key epoch
    /// that falls, and a fingerprint that changes without a new epoch.
    #[test]
    fn an_approved_rotation_revokes_the_old_epoch_and_a_bad_reload_changes_nothing() {
        let node = NodeId::from_bytes([0x42; 16]).unwrap();
        let fp1 = NodeFingerprint::from_bytes([1; 32]);
        let fp2 = NodeFingerprint::from_bytes([2; 32]);
        let line = |fp: &NodeFingerprint, e: u64| format!("{node} {} {e}\n", fp.display());
        let pin = |fp| MgmtPin {
            node_id: node,
            fingerprint: fp,
        };
        let mut feed = FeedLog::new(TD, [0xC1; 16], 1_000);
        let mut epochs: HashMap<[u8; 16], u64> = [(*node.as_bytes(), 1)].into();
        let n = *node.as_bytes();
        let ids = || Ok([0x11; 16]);
        let lineage = |e| device_lineage(TD, &n, e);
        // DENY: a fingerprint change at the same epoch, and a falling epoch
        // (file, epoch held now): fp2 at the held epoch 1; fp1 at epoch 1 below the held 2
        for (text, held) in [(line(&fp2, 1), 1u64), (line(&fp1, 1), 2)] {
            let a = parse_associations(&text).unwrap();
            let mut e2: HashMap<[u8; 16], u64> = [(n, held)].into();
            let r = apply_associations(&a, &mut feed, &mut e2, &[pin(fp1)], ids, [9; 16], 2_000);
            assert!(r.is_err(), "{text}: {r:?}");
            assert_eq!(e2.get(&n), Some(&held), "{text}: epochs unchanged");
        }
        assert!(!feed.revokes_node(&n, 1, &lineage(1)), "nothing appended");
        // ALLOW: the rotation
        let a = parse_associations(&line(&fp2, 2)).unwrap();
        let r = apply_associations(&a, &mut feed, &mut epochs, &[pin(fp1)], ids, [9; 16], 2_000);
        assert_eq!(r.map(|r| r.rotated), Ok(vec![(n, 2)]));
        assert_eq!(epochs.get(&n), Some(&2));
        assert!(
            feed.revokes_node(&n, 1, &lineage(1)),
            "the old epoch is revoked"
        );
        assert!(
            !feed.revokes_node(&n, 2, &lineage(2)),
            "the new epoch is not"
        );
        // ALLOW: an unchanged reload appends nothing
        let g = feed.generation();
        let r = apply_associations(&a, &mut feed, &mut epochs, &[pin(fp2)], ids, [9; 16], 3_000);
        assert_eq!(r, Ok(Reloaded::default()));
        assert_eq!(feed.generation(), g);
    }

    /// A card for node `[n; 16]`: its `NodeId` and its pin (fingerprint `[n; 32]`).
    fn card(n: u8) -> (NodeId, MgmtPin) {
        let node = NodeId::from_bytes([n; 16]).unwrap();
        (
            node,
            MgmtPin {
                node_id: node,
                fingerprint: NodeFingerprint::from_bytes([n; 32]),
            },
        )
    }

    /// Card `n`'s associations line at `epoch`, with `extra` fields.
    fn line(n: u8, epoch: u64, extra: &str) -> String {
        let (node, pin) = card(n);
        format!("{node} {} {epoch}{extra}\n", pin.fingerprint.display())
    }

    /// S5.4 P4 (WP-D4-04 tasks 6 and 7; SEAM-13 §3.22, INV-ID-13, INV-ID-34; CT-ID-29's verifier unit half): the
    /// administrator's approval of a card replacement, `replaces=<old>` on the new card's associations line.
    /// ALLOW: the old node gets one `Node` entry with no key-epoch bound and reason 2 (node replaced), and leaves the
    /// associations; the new card is a new `NodeId` and inherits nothing (another device lineage, nothing revoked, its
    /// own association, its `MK` feed read open); another node is untouched; the same file again appends nothing; a card
    /// re-activated as a new node (a new `NodeId`) is admitted. DENY: the old node is quarantined: every admission request
    /// is refused with `ID_ADMISSION_REVOKED` at every key epoch, and its `MK` feed read is closed, also when it returns
    /// (listed again) and when an `MK` rotation of it is approved; a replacement under the old `NodeId`, a replaced node
    /// still listed, one node replaced twice and a malformed field are refused at parse; a replacement of a node that is
    /// not associated is refused with nothing appended and the associations unchanged.
    #[test]
    fn s54_p4_a_replaced_card_is_quarantined_and_its_replacement_inherits_nothing() {
        let (old, new, other, fresh) = (0x21u8, 0x22u8, 0x23u8, 0x24u8);
        let b = |n: u8| [n; 16];
        let replaces = |n: u8| format!(" replaces={}", card(n).0);
        // DENY at parse
        for (text, why) in [
            (line(new, 1, &replaces(new)), "the old NodeId"),
            (
                line(new, 1, &replaces(old)) + &line(old, 1, ""),
                "the replaced node still listed",
            ),
            (
                line(new, 1, &replaces(old)) + &line(other, 1, &replaces(old)),
                "replaced twice",
            ),
            (line(new, 1, " replaces=nd_zz"), "not a NodeId"),
            (line(new, 1, &format!(" {}", card(old).0)), "no replaces="),
            (line(new, 1, &(replaces(old) + " x")), "five fields"),
        ] {
            assert!(parse_associations(&text).is_err(), "{why}: {text}");
        }
        let mut feed = FeedLog::new(TD, [0xC1; 16], 1_000);
        let mut epochs: HashMap<[u8; 16], u64> = [(b(old), 1), (b(other), 1)].into();
        let current = [card(old).1, card(other).1];
        let ids = || Ok([0x11; 16]);
        let g0 = feed.generation();
        // DENY: the node it replaces is not associated: nothing appended, the associations unchanged
        let a =
            parse_associations(&(line(new, 1, &replaces(fresh)) + &line(other, 1, ""))).unwrap();
        let r = apply_associations(&a, &mut feed, &mut epochs, &current, ids, [9; 16], 2_000);
        assert!(r.is_err(), "{r:?}");
        assert_eq!(feed.generation(), g0);
        assert_eq!(epochs.len(), 2);
        assert!(epochs.contains_key(&b(old)));
        // ALLOW: the replacement
        let file = line(new, 1, &replaces(old)) + &line(other, 1, "");
        let a = parse_associations(&file).unwrap();
        let r = apply_associations(&a, &mut feed, &mut epochs, &current, ids, [9; 16], 2_000);
        assert_eq!(
            r,
            Ok(Reloaded {
                rotated: vec![],
                replaced: vec![b(old)]
            })
        );
        let snap = feed.snapshot(3_000);
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(
            snap.entries[0].subject,
            Subject::Node {
                node_id: b(old),
                below_key_epoch: None
            }
        );
        assert_eq!(snap.entries[0].reason, REASON_NODE_REPLACED);
        assert_eq!(
            epochs,
            HashMap::from([(b(new), 1), (b(other), 1)]),
            "the old node left the associations"
        );
        // DENY: the old node is quarantined at every key epoch; its MK feed read is closed
        assert_eq!(
            quarantine_refusal(&feed, &b(old)),
            Some(IdCode::AdmissionRevoked)
        );
        for e in [1, 2, u64::MAX] {
            assert!(feed.revokes_node(&b(old), e, &device_lineage(TD, &b(old), e)));
        }
        // ALLOW: the new card inherits nothing: another lineage, nothing revoked, its own feed read
        assert_ne!(
            device_lineage(TD, &b(new), 1),
            device_lineage(TD, &b(old), 1)
        );
        assert_eq!(quarantine_refusal(&feed, &b(new)), None);
        assert!(!feed.revokes_node(&b(new), 1, &device_lineage(TD, &b(new), 1)));
        assert!(mk_associated(TD, &epochs, &feed, &b(new)));
        // PRESERVE: another node
        assert_eq!(quarantine_refusal(&feed, &b(other)), None);
        assert!(mk_associated(TD, &epochs, &feed, &b(other)));
        // ALLOW: the same file again appends nothing
        let g = feed.generation();
        let pins = [card(new).1, card(other).1];
        let r = apply_associations(&a, &mut feed, &mut epochs, &pins, ids, [9; 16], 4_000);
        assert_eq!(r, Ok(Reloaded::default()));
        assert_eq!(feed.generation(), g);
        // DENY: the old card returns (listed again): associated, still quarantined, its feed read closed
        let back = parse_associations(&(line(new, 1, "") + &line(old, 1, ""))).unwrap();
        let r = apply_associations(&back, &mut feed, &mut epochs, &pins, ids, [9; 16], 5_000);
        assert_eq!(r, Ok(Reloaded::default()));
        assert!(epochs.contains_key(&b(old)));
        assert_eq!(
            quarantine_refusal(&feed, &b(old)),
            Some(IdCode::AdmissionRevoked)
        );
        assert!(!mk_associated(TD, &epochs, &feed, &b(old)));
        // DENY: an approved MK rotation does not lift the quarantine (no key epoch escapes it)
        let mut rotated = card(old).1;
        rotated.fingerprint = NodeFingerprint::from_bytes([0x99; 32]);
        let rot = parse_associations(&format!(
            "{}{} {} 2\n",
            line(new, 1, ""),
            card(old).0,
            rotated.fingerprint.display()
        ))
        .unwrap();
        let pins = [card(new).1, card(old).1];
        let r = apply_associations(&rot, &mut feed, &mut epochs, &pins, ids, [9; 16], 6_000);
        assert_eq!(r.map(|r| r.rotated), Ok(vec![(b(old), 2)]));
        assert_eq!(
            quarantine_refusal(&feed, &b(old)),
            Some(IdCode::AdmissionRevoked)
        );
        assert!(!mk_associated(TD, &epochs, &feed, &b(old)));
        // ALLOW: the card re-activated as a new node (a new NodeId and MK) is admitted
        let renewed = parse_associations(&(line(new, 1, "") + &line(fresh, 1, ""))).unwrap();
        let pins = [card(new).1, rotated];
        let r = apply_associations(&renewed, &mut feed, &mut epochs, &pins, ids, [9; 16], 7_000);
        assert_eq!(r, Ok(Reloaded::default()));
        assert_eq!(quarantine_refusal(&feed, &b(fresh)), None);
        assert!(mk_associated(TD, &epochs, &feed, &b(fresh)));
    }

    /// S5.4 P4 golden: the journal record of a replacement's entry (the old node `[0x21; 16]` revoked whole, reason 2,
    /// at generation 65536, from 8192 ms, entry ID `[0x11; 16]`, issued by `[0x44; 16]`, trust domain `prod`, cluster
    /// `[0xC1; 16]`), drawn through `apply_associations`, equals bytes computed by an independent minimal CBOR encoder
    /// (Python, from the §3.16 CDDL key table, never from this codec), and decodes back to the same entry.
    #[test]
    fn s54_p4_the_replacement_entry_matches_its_golden_journal_record() {
        const RECORD_HEX: &str = "a901010250c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1036470726f64041a000100000500061920000781a60150111111111111111111111111111111110283015021212121212121212121212121212121f60302041a0001000005192000065044444444444444444444444444444444080009f4";
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let (cl, old) = ([0xC1; 16], [0x21; 16]);
        // the clock at 65535: the entry's generation is the next one, whatever the (earlier) issue time
        let mut feed = FeedLog::new("prod", cl, 65_535);
        let mut epochs: HashMap<[u8; 16], u64> = [(old, 1)].into();
        let a = parse_associations(&line(0x22, 1, &format!(" replaces={}", card(0x21).0))).unwrap();
        let r = apply_associations(
            &a,
            &mut feed,
            &mut epochs,
            &[card(0x21).1],
            || Ok([0x11; 16]),
            [0x44; 16],
            8_192,
        );
        assert_eq!(r.map(|r| r.replaced), Ok(vec![old]));
        let entries = feed.snapshot(9_000).entries;
        let [e] = entries.as_slice() else {
            panic!("one entry, got {entries:?}")
        };
        let record = crate::journal::encode_record("prod", cl, e).unwrap();
        assert_eq!(record, unhex(RECORD_HEX));
        assert_eq!(
            crate::journal::decode_record(&record, "prod", cl).as_ref(),
            Ok(e)
        );
    }

    /// S5.4 P4 (WP-D4-04 task 7; SEAM-13 INV-ID-47, verifier unit half): a device admission does not carry over a newer
    /// one or a declared platform change. ALLOW: the node's first decision D1 admits a service; its newest decision
    /// admits one; another node's floor touches nothing; enrollment, refresh and bootstrap challenges declare no change.
    /// DENY: once a newer decision D2 is issued, whatever its challenge's purpose (a `Refresh` included), D1 is
    /// `ID_ADMISSION_EXPIRED`; after a declared change (boot, firmware change, replacement, post-update) the newest
    /// decision from before it is too, until the next decision; a lower raise never lowers the floor. The generations
    /// come from the feed's clock, so the order holds within one millisecond. The service path that reads it is the
    /// development mode's (e2e `inv_id_47_a_platform_change_needs_a_fresh_device_admission`).
    #[test]
    fn s54_p4_a_platform_change_needs_a_fresh_device_admission() {
        use ChallengePurpose as P;
        for p in [P::Boot, P::FirmwareChange, P::Replacement, P::PostUpdate] {
            assert!(DeviceFloors::is_change(p), "{p:?}");
        }
        for p in [P::Enrollment, P::Refresh, P::Bootstrap] {
            assert!(!DeviceFloors::is_change(p), "{p:?}");
        }
        let (node, other) = ([0x21; 16], [0x22; 16]);
        let mut feed = FeedLog::new(TD, [0xC1; 16], 1_000);
        let mut c = DeviceFloors::default();
        // the verifier raises the floor at every device decision it issues
        let d1 = feed.draw(2_000);
        c.raise(node, d1);
        assert_eq!(c.check(&node, d1), Ok(()), "ALLOW: the latest decision");
        // DENY: a newer decision (a Refresh challenge's, say) supersedes D1
        let d2 = feed.draw(2_000);
        c.raise(node, d2);
        assert_eq!(c.check(&node, d1), Err(IdCode::AdmissionExpired));
        assert_eq!(c.check(&node, d2), Ok(()), "ALLOW: D2");
        // DENY: a declared change supersedes D2 before the next decision exists
        let changed = feed.draw(2_000);
        c.raise(node, changed);
        assert_eq!(c.check(&node, d2), Err(IdCode::AdmissionExpired));
        let d3 = feed.draw(2_000);
        c.raise(node, d3);
        assert_eq!(c.check(&node, d3), Ok(()), "ALLOW: fresh admission");
        assert_eq!(c.check(&other, d1), Ok(()), "PRESERVE: another node");
        c.raise(node, d1);
        assert_eq!(
            c.check(&node, d2),
            Err(IdCode::AdmissionExpired),
            "never lowered"
        );
    }
}
