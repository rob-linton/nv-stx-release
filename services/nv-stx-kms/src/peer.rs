//! `kms.peer` (SEAM-12 §3.3 row 0x0031, 7461/tcp, plane `KmsPeer`, policy `tls.kms`) and U1 peer unseal over
//! `nvkms-peer/1` (SEAM-22 §3.13-§3.14; WP-D4-07 S5.7 slice 4b): an unsealed member gives its ARR and SEKs to an
//! admitted, committed member that is sealed, which opens its own store with them.
//!
//! ```text
//! nv-stx-kms serve ... --member-id HEX --peer-cert-chain F --peer-key-file F --peer-ca F
//!                      --peer-admission-result F --peer-members F
//!                      [--peer-listen ADDR:PORT --peer-interface IF] [--peer-unseal true|false]
//!                      [--peer-unseal-from ADDR:PORT --peer-unseal-from-uri URI]
//! ```
//!
//! (`--config`: `values.peer`, [`crate::config`].) The identity set (the first six) is given whole or not at all; the
//! listener pair and the giver pair are each given whole, and only with the identity set; `--peer-unseal true` needs
//! the listener; `--peer-unseal-from` needs a sealed start. A partial set is a usage error (64; 78 in `--config`).
//!
//! - **TLS** (SEAM-13 `kms-mtls-v1`, SEAM-12 `tls.kms`, INV-NET-21): the kms crate's own hybrid profile on both ends
//!   (`kms_server_config` / `kms_client_config_pinned_uri`: TLS 1.3 only, exactly `X25519MLKEM768` and
//!   `TLS_AES_256_GCM_SHA384`, no tickets, no session cache, no resumption, no early data), ALPN `nvkms-peer/1`
//!   required on both ends, and `verify_negotiated(.., KmsMtlsV1)` before the first frame (CT-NET-28). The listener
//!   requires a client certificate chaining to `--peer-ca`; the dialler pins the giver's §3.12 identity URI
//!   (`--peer-unseal-from-uri`) under the one root in `--peer-ca`. The key file is checked as `--key-file` is (regular,
//!   owned by this process, no group or other bits).
//! - **Bind** (SEAM-12 INV-NET-05 interim, as nv-stx-lb's `lb.s3`, XO D-R2): `plan_bind` on a node configuration built
//!   from `--peer-listen` and `--peer-interface` (no wildcard, no port 0, no `Platform` interface), then a tokio
//!   `TcpSocket` (`SO_REUSEADDR`, backlog 1,024), handed to a blocking accept thread. The 0x0031 row is built here by
//!   hand, as `kms.local`'s 0x0032 is: the generated registry has no KMS rows yet.
//! - **Admission on every session, both ends** (SEAM-22 §3.13 checks 1-8, INV-KMS-09; kms-core
//!   `PeerSession::admit`): chain valid (the handshake), the peer's signed SEAM-13 service decision from its hello
//!   (`admission_result`, verified by [`crate::client_admission::verify_peer`]: audience `peers`, role `kms`, key 33 =
//!   SHA-256 of this session's peer leaf SPKI), membership and removed IDs from the development members file, the same
//!   authority, epoch and trust domain, the negotiated profile verified; check 8 has no presented hardening digest on
//!   this path (no source produces one), which kms-core accepts only in a `dev-*` trust domain (INV-KMS-27/38). No
//!   admission inputs (`--admission-*`) refuse every peer. A refusal closes the session with no further frame and one
//!   `warn` naming the refusal, never a byte of a body. The giver answers `PEER_HELLO_ACK` before it admits (the
//!   responder's order of kms-core's `respond`); nothing but the hello exchange flows before admission.
//! - **Giver** (unsealed, `--peer-unseal true`): ARR is held ([`crate::serve::Service::held_arr`]) only under true; on
//!   an admitted session's `UNSEAL_REQUEST`, kms-core `answer_request(&session, ..)` builds the `UNSEAL_TRANSFER` in a
//!   locked slot, sent once with `SECRET_BODY`. Policy false, no ARR, another member or another recovery generation:
//!   no frame, the session closes.
//! - **Receiver** (sealed, `--peer-unseal-from`): after `READY=1` it dials the giver (bounded backoff on dial and
//!   handshake failures only), admits it before sending `UNSEAL_REQUEST` (a giver that is not an admitted member gets
//!   no request), reads the transfer body straight into a locked, non-dumpable slot (`read_transfer`; an
//!   `UNSEAL_TRANSFER` never lands in a `Vec`, and rustls's own plaintext buffer is outside this code's control),
//!   decodes it from there into locked slots (`receive_transfer`), opens its own store with it
//!   (`open_store_from_peer`), and makes the same switch to unsealed as the officer ceremony
//!   ([`crate::ceremony::unseal_from_peer`]). Any refusal leaves it sealed; the officer ceremony stays possible.
//! - **Membership** (the `MemberRecord` codec is S5.7 slice 5): a development members file, compiled only with the
//!   feature `dev-admission-signers` as the admission-signers loader is, and only for a `dev-*` trust domain; a product
//!   build refuses a start that names it (78) and so takes no part in peer unseal.
//!
//! **Development stand-ins** (owed: S5.7 slice 5 / feed wiring): no `AdmissionFloor` or revocation feed reaches this
//! path. Each placeholder passes only when this KMS's own trust domain is `dev-*` (the floor reads `Clear`, nothing is
//! revoked) and refuses every peer in any other (the floor reads `FeedStale`, refused `AdmissionFeedStale`; the feed
//! check refuses the decision `Revoked`); a start with the listener or the receiver in a `dev-*` domain logs one `warn`
//! for each. The clock is the wall clock + 1 s upper edge. Every run of this is unit or
//! engine-harness evidence, several processes on one host are never quorum or HA evidence (SEAM-22 INV-KMS-25).

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_identity::cert;
use nv_stx_identity::names::is_dev_trust_domain;
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::{
    TlsProfile, kms_client_config_pinned_uri, kms_server_config, verify_negotiated,
};
use nv_stx_kms_core::consensus::peer::{
    AdmissionFloorRead, PEER_ALPN, PEER_HEADER_LEN, PeerAdmissionDecision, PeerAdmissionFacts,
    PeerFrameHeader, PeerFrameType, PeerHelloView, PeerMemberView, PeerRole, PeerSession,
};
use nv_stx_kms_core::consensus::peer_net::{
    HELLO_ADMISSION_RESULT_MAX, decode_hello, encode_hello,
};
use nv_stx_kms_core::seal::peer_unseal::{
    NONCE_LEN, PeerUnsealPolicy, TransferBody, UNSEAL_REQUEST_LEN, UNSEAL_TRANSFER_MAX,
    UnsealRequest, answer_request, receive_transfer,
};
use nv_stx_kms_core::state::records::TrustDomain;
use nv_stx_kms_proto::lease_types::Separation;
use nv_stx_net::bind::{BindPlan, plan_bind};
use nv_stx_net::plane::{
    IfName, InterfaceClass, ListenerOverride, NetProfile, NetworkPlane, NodeNetworkConfig,
    PlaneBinding,
};
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use nv_stx_types::generation::ConfigGeneration;
use nv_stx_types::id::{KeyAuthorityId, KmsMemberId, NodeId};
use nv_stx_types::topology::DeploymentRole;
use rustls::StreamOwned;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use zeroize::Zeroizing;

use crate::ceremony;
use crate::client_admission::{self, Admission};
use crate::serve::{SealedFacts, Service, open_authority_from_peer, read_input};
use crate::session;

/// SEAM-12 §3.3 row 0x0031.
pub(crate) const KMS_PEER: ListenerId = ListenerId(0x0031);
/// The row's default port.
pub(crate) const KMS_PEER_PORT: u16 = 7461;
/// The ALPN token of the row (SEAM-22 §3.13).
const KMS_PEER_ALPN: &str = "nvkms-peer/1";
/// SEAM-12 §3.7 `service-mtls` class: the accept backlog (as `lb.s3`'s interim socket).
const ACCEPT_BACKLOG: u32 = 1_024;
/// `kms.peer` sessions served at once; one over the bound is closed at accept (SEAM-12 INV-NET-18).
const MAX_PEER_SESSIONS: usize = 8;
/// Read and write timeout of one peer session, and the dial's connect timeout.
const PEER_IO_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// The receiver's bounded backoff (dial and handshake failures only): 0.25 s doubling to 4 s, at most this many tries.
const DIAL_ATTEMPTS: u32 = 10;
const DIAL_BACKOFF_FIRST: Duration = Duration::from_millis(250);
const DIAL_BACKOFF_MAX: Duration = Duration::from_secs(4);
/// The largest hello body: the fixed fields, a 255-byte trust domain and the largest `admission_result`.
const HELLO_MAX: usize = 16 + 4 + 16 + 1 + 255 + 2 + HELLO_ADMISSION_RESULT_MAX;
/// Largest PEM input read (chain, CA, key) and decision file.
const PEM_MAX: u64 = 64 * 1024;
/// Largest members file.
#[cfg_attr(not(feature = "dev-admission-signers"), allow(dead_code))]
const MEMBERS_MAX: u64 = 256 * 1024;
/// The server name the dialler sends; never compared (the giver is authenticated by its pinned identity URI).
const DIAL_SERVER_NAME: &str = "kms.peer";

/// The `kms.peer` registry row (SEAM-12 §3.3 0x0031) as this service binds it; the generated `LISTENERS` table has no
/// KMS rows yet, so it is built here, as `kms.local`'s 0x0032 is ([`crate::serve`]).
pub(crate) fn kms_peer_spec() -> ListenerSpec {
    ListenerSpec {
        id: KMS_PEER,
        name: "kms.peer",
        service: ServiceKind::Kms,
        plane: NetworkPlane::KmsPeer,
        transport: ListenerTransport::TcpTls {
            alpn: &[KMS_PEER_ALPN],
        },
        default_port: Some(KMS_PEER_PORT),
        default_socket: None,
        socket_mode: None,
        tls_policy: Some("tls.kms"),
        preauth: PreAuthClass::Service,
        enabled_when: EnableCondition::RoleAssigned(DeploymentRole::Kms),
    }
}

// ---- arguments ----------------------------------------------------------------------------------------------------

/// The `kms.peer` inputs as configured (module docs), unparsed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PeerArgs {
    /// This member's `KmsMemberId` (32 lowercase hex digits).
    pub(crate) member_id: Option<String>,
    /// This member's `kms`-plane chain (PEM), presented on both ends.
    pub(crate) cert_chain: Option<PathBuf>,
    /// Its private key (PEM, private file).
    pub(crate) key_file: Option<PathBuf>,
    /// The `kms`-plane CA (PEM): every certificate is a client root of the listener; the dialler pins exactly one.
    pub(crate) ca: Option<PathBuf>,
    /// This member's signed SEAM-13 service decision (raw COSE bytes), sent in its hello.
    pub(crate) admission_result: Option<PathBuf>,
    /// The development members file (module docs "Membership").
    pub(crate) members: Option<PathBuf>,
    /// `kms.peer`'s address and port.
    pub(crate) listen: Option<String>,
    /// The interface that address is on.
    pub(crate) interface: Option<String>,
    /// Policy `peer_unseal` (SEAM-22 OD-KMS-05 (a)); false unless given.
    pub(crate) peer_unseal: bool,
    /// The giver's `kms.peer` address (a sealed member dials it).
    pub(crate) unseal_from: Option<String>,
    /// The giver's SEAM-13 §3.12 `kms` identity URI, pinned by the dialler.
    pub(crate) unseal_from_uri: Option<String>,
}

impl PeerArgs {
    fn identity(&self) -> [bool; 6] {
        [
            self.member_id.is_some(),
            self.cert_chain.is_some(),
            self.key_file.is_some(),
            self.ca.is_some(),
            self.admission_result.is_some(),
            self.members.is_some(),
        ]
    }

    /// Whether the member takes part in `kms.peer` at all.
    pub(crate) fn configured(&self) -> bool {
        self.identity().contains(&true)
    }

    /// The set rules (module docs). `sealed_start` is a start without officer shares.
    ///
    /// # Errors
    /// The rule a partial or contradictory set breaks (usage: 64 in the flag form, 78 in `--config`).
    pub(crate) fn check(&self, sealed_start: bool) -> Result<(), String> {
        let id = self.identity();
        let with_identity = id.contains(&true);
        // SEAM-22 INV-KMS-09: a partial set would leave peer admission half configured; refused, never defaulted
        if with_identity && id.contains(&false) {
            return Err(
                "the peer identity set (member id, peer cert chain, peer key file, peer CA, peer admission result, \
                 peer members) is given together or not at all"
                    .to_owned(),
            );
        }
        if self.listen.is_some() != self.interface.is_some() {
            return Err("the peer listen address and its interface are given together".to_owned());
        }
        if self.unseal_from.is_some() != self.unseal_from_uri.is_some() {
            return Err(
                "the peer unseal-from address and its identity URI are given together".to_owned(),
            );
        }
        let roles = self.listen.is_some() || self.unseal_from.is_some();
        if roles && !with_identity {
            return Err(
                "the peer listen and unseal-from settings need the peer identity set".to_owned(),
            );
        }
        if with_identity && !roles {
            return Err(
                "the peer identity set needs a peer listen address, a peer unseal-from giver, or both".to_owned(),
            );
        }
        // SEAM-22 OD-KMS-05: ARR is kept only to answer peers, so true needs the listener
        if self.peer_unseal && self.listen.is_none() {
            return Err(
                "peer unseal true needs the peer listen address (ARR is kept only to answer peers)"
                    .to_owned(),
            );
        }
        if self.unseal_from.is_some() && !sealed_start {
            return Err(
                "peer unseal-from needs a sealed start (no officer share at start)".to_owned(),
            );
        }
        Ok(())
    }
}

// ---- loaded state ---------------------------------------------------------------------------------------------------

/// What the receiver needs to open its own store with a transfer (the ceremony's inputs).
#[derive(Clone)]
pub(crate) struct OpenInputs {
    pub(crate) state_dir: PathBuf,
    pub(crate) ausk_public: Vec<u8>,
    pub(crate) separation: Separation,
}

/// The receiver's dial target and request facts.
struct Receiver {
    addr: SocketAddr,
    client: Arc<ClientConfig>,
    recovery_generation: u64,
    sek_generation_known: u32,
    open: OpenInputs,
}

/// The development membership stand-in (module docs "Membership").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Membership {
    pub(crate) committed: Vec<PeerMemberView>,
    pub(crate) removed: Vec<KmsMemberId>,
}

/// The loaded `kms.peer` inputs: public facts, the TLS configurations and the receiver's target. No ARR or SEK here.
pub(crate) struct PeerState {
    member_id: KmsMemberId,
    own_decision: Vec<u8>,
    membership: Membership,
    authority_id: KeyAuthorityId,
    epoch: u32,
    /// This member's trust domain (the admission inputs'); `None` without them, then every peer is refused.
    trust_domain: Option<TrustDomain>,
    policy: PeerUnsealPolicy,
    listen: Option<(SocketAddr, IfName)>,
    server: Option<Arc<ServerConfig>>,
    receiver: Option<Receiver>,
}

impl fmt::Debug for PeerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // public facts only: no TLS key
        f.debug_struct("PeerState")
            .field("member_id", &self.member_id)
            .field("members", &self.membership.committed.len())
            .field("removed", &self.membership.removed.len())
            .field("peer_unseal", &self.policy.peer_unseal)
            .field("listen", &self.listen.as_ref().map(|(a, _)| *a))
            .field("unseal_from", &self.unseal_from())
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds the kms-plane TLS private key inside its configurations (S5)
impl nv_stx_telemetry::scope::NeverEmit for PeerState {}

impl PeerState {
    pub(crate) fn member_id(&self) -> KmsMemberId {
        self.member_id
    }

    /// The listen address and interface, with `--peer-listen`.
    pub(crate) fn listen(&self) -> Option<(SocketAddr, &IfName)> {
        self.listen.as_ref().map(|(a, i)| (*a, i))
    }

    /// The giver's address, with `--peer-unseal-from`.
    pub(crate) fn unseal_from(&self) -> Option<SocketAddr> {
        self.receiver.as_ref().map(|r| r.addr)
    }

    /// This member's hello, `None` without admission inputs (no trust domain to name).
    fn own_hello(&self) -> Option<PeerHelloView> {
        Some(PeerHelloView {
            authority_id: self.authority_id,
            epoch: self.epoch,
            member_id: self.member_id,
            trust_domain: self.trust_domain.clone()?,
            admission_result: self.own_decision.clone(),
        })
    }
}

fn hex_bytes<const N: usize>(what: &str, s: &str) -> Result<[u8; N], String> {
    let b = s.as_bytes();
    if b.len() != 2 * N
        || !b
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    {
        return Err(format!("{what}: expected {} lowercase hex digits", 2 * N));
    }
    let mut out = [0u8; N];
    for (o, pair) in out.iter_mut().zip(b.chunks(2)) {
        let s = core::str::from_utf8(pair).map_err(|_| format!("{what}: not hex"))?;
        *o = u8::from_str_radix(s, 16).map_err(|_| format!("{what}: not hex"))?;
    }
    Ok(out)
}

fn member_id(what: &str, s: &str) -> Result<KmsMemberId, String> {
    KmsMemberId::from_bytes(hex_bytes::<16>(what, s)?)
        .map_err(|_| format!("{what}: not a member ID"))
}

/// The PEM chain and private key of this member's `kms`-plane identity, and the CA certificates.
fn load_identity(
    chain: &std::path::Path,
    key: &std::path::Path,
    ca: &std::path::Path,
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        Vec<CertificateDer<'static>>,
    ),
    String,
> {
    let chain = cert::pem_certificates(&read_input(chain, PEM_MAX, false)?)
        .map_err(|e| format!("peer cert chain: {e:?}"))?;
    if chain.is_empty() {
        return Err("the peer cert chain holds no certificate".to_owned());
    }
    let cas = cert::pem_certificates(&read_input(ca, PEM_MAX, false)?)
        .map_err(|e| format!("peer CA: {e:?}"))?;
    if cas.is_empty() {
        return Err("the peer CA holds no certificate".to_owned());
    }
    // SEAM-13 INV-ID-14: the key file is private to this process (regular, owned by it, no group or other bits)
    let pem = read_input(key, PEM_MAX, true)?;
    let key =
        PrivateKeyDer::from_pem_slice(&pem).map_err(|_| "peer key file: no PEM private key")?;
    drop(pem);
    Ok((chain, key, cas))
}

fn with_alpn<T>(mut cfg: T, set: impl FnOnce(&mut T)) -> T {
    set(&mut cfg);
    cfg
}

/// Loads the `kms.peer` inputs (module docs); `None` when none are configured. `Err` refuses the start (78): a file
/// that cannot be read, a malformed one, a members file in a product build or for another trust domain, an address
/// that does not parse.
pub(crate) fn load(
    a: &PeerArgs,
    admission: &Admission,
    facts: &SealedFacts,
    open: OpenInputs,
) -> Result<Option<PeerState>, String> {
    if !a.configured() {
        return Ok(None);
    }
    let (Some(mid), Some(chain), Some(key), Some(ca), Some(decision), Some(members)) = (
        &a.member_id,
        &a.cert_chain,
        &a.key_file,
        &a.ca,
        &a.admission_result,
        &a.members,
    ) else {
        return Err("the peer identity set is incomplete".to_owned());
    };
    let member = member_id("member id", mid)?;
    let trust_domain = match admission.trust_domain() {
        Some(td) => Some(
            TrustDomain::new(td)
                .map_err(|_| format!("admission trust domain {td}: not a KMS trust domain"))?,
        ),
        None => {
            // SEAM-22 INV-KMS-09: without admission inputs no peer decision can be verified, so none is admitted
            tracing::error!(
                code = "KMS_MEMBER_NOT_ADMITTED",
                "kms.peer: no admission signers configured (admission.*): every peer is refused"
            );
            None
        }
    };
    let membership = read_members(members, admission.trust_domain())?;
    let own_decision = read_input(decision, PEM_MAX, false)?.to_vec();
    if own_decision.is_empty() || own_decision.len() > HELLO_ADMISSION_RESULT_MAX {
        return Err(format!(
            "peer admission result: 1 to {HELLO_ADMISSION_RESULT_MAX} bytes expected"
        ));
    }
    let (chain, key, cas) = load_identity(chain, key, ca)?;
    let alpn = || vec![PEER_ALPN.to_vec()];
    let listen = match (&a.listen, &a.interface) {
        (Some(l), Some(i)) => Some((
            l.parse::<SocketAddr>()
                .map_err(|_| format!("peer listen {l}: not an address:port"))?,
            IfName::new(i).map_err(|e| format!("peer interface {i}: {e:?}"))?,
        )),
        _ => None,
    };
    let server = match listen {
        Some(_) => {
            let mut roots = RootCertStore::empty();
            for c in &cas {
                roots
                    .add(c.clone())
                    .map_err(|e| format!("peer CA: {e:?}"))?;
            }
            // SEAM-12 INV-NET-21: the kms hybrid profile, mutual TLS, no tickets or resumption; ALPN nvkms-peer/1
            let cfg = kms_server_config(chain.clone(), key.clone_key(), Arc::new(roots))
                .map_err(|e| format!("kms.peer TLS: {e:?}"))?;
            Some(Arc::new(with_alpn(cfg, |c| c.alpn_protocols = alpn())))
        }
        None => None,
    };
    let receiver = match (&a.unseal_from, &a.unseal_from_uri) {
        (Some(addr), Some(uri)) => {
            let [root] = cas.as_slice() else {
                return Err(
                    "peer unseal-from pins exactly one root: the peer CA must hold one certificate"
                        .to_owned(),
                );
            };
            // SEAM-13 INV-ID-30: the giver is authenticated by its pinned identity URI under the one root
            let cfg =
                kms_client_config_pinned_uri(root.clone(), uri, chain.clone(), key.clone_key())
                    .map_err(|e| format!("peer unseal-from TLS: {e:?}"))?;
            Some(Receiver {
                addr: addr
                    .parse()
                    .map_err(|_| format!("peer unseal-from {addr}: not an address:port"))?,
                client: Arc::new(with_alpn(cfg, |c| c.alpn_protocols = alpn())),
                recovery_generation: facts.recovery_generation,
                sek_generation_known: facts.sek_generation_known,
                open,
            })
        }
        _ => None,
    };
    drop(key);
    if (listen.is_some() || receiver.is_some())
        && admission.trust_domain().is_some_and(is_dev_trust_domain)
    {
        // the two placeholders a dev-* domain runs on (outside dev-* each refuses every peer: placeholder_floor,
        // client_admission::verify_peer)
        tracing::warn!(
            "kms.peer: the AdmissionFloor read is a development placeholder (Clear in a dev-* trust domain only); \
             replaced by S5.7 slice 5 / feed wiring"
        );
        tracing::warn!(
            "kms.peer: the revocation-feed check is a development placeholder (passes in a dev-* trust domain only); \
             replaced by S5.7 slice 5 / feed wiring"
        );
    }
    Ok(Some(PeerState {
        member_id: member,
        own_decision,
        membership,
        authority_id: facts.authority_id,
        epoch: facts.epoch,
        trust_domain,
        policy: PeerUnsealPolicy {
            peer_unseal: a.peer_unseal,
        },
        listen,
        server,
        receiver,
    }))
}

// ---- the development members file -----------------------------------------------------------------------------------

/// The package feature that compiles the members-file loader (as the admission-signers loader).
#[cfg_attr(feature = "dev-admission-signers", allow(dead_code))]
pub(crate) const MEMBERS_FEATURE: &str = "dev-admission-signers";

/// The development members file, `nv-stx.kms-peer-members.v1` (JSON; a stand-in for the committed `MemberRecord`s of
/// S5.7 slice 5):
///
/// ```text
/// { "format": "nv-stx.kms-peer-members.v1", "trust_domain": "dev-<id>",
///   "members": [ { "member_id": "<32 hex>", "kms_cert_spki_sha256": "<64 hex>", "admission_id": "<32 hex>",
///                  "hardening_digest": "<64 hex>"? } ],
///   "removed": [ "<32 hex>" ] }
/// ```
#[cfg(feature = "dev-admission-signers")]
mod members_file {
    use serde::Deserialize;

    pub(super) const FORMAT: &str = "nv-stx.kms-peer-members.v1";

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct File {
        pub(super) format: String,
        pub(super) trust_domain: String,
        pub(super) members: Vec<Member>,
        #[serde(default)]
        pub(super) removed: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Member {
        pub(super) member_id: String,
        pub(super) kms_cert_spki_sha256: String,
        pub(super) admission_id: String,
        #[serde(default)]
        pub(super) hardening_digest: Option<String>,
    }
}

/// Reads the development members file (module docs "Membership"): only for a `dev-*` trust domain, which must be the
/// admission inputs' where they are configured.
#[cfg(feature = "dev-admission-signers")]
fn read_members(path: &std::path::Path, trust_domain: Option<&str>) -> Result<Membership, String> {
    let bytes = read_input(path, MEMBERS_MAX, false)?;
    let f: members_file::File =
        serde_json::from_slice(&bytes).map_err(|e| format!("peer members: malformed: {e}"))?;
    if f.format != members_file::FORMAT {
        return Err(format!(
            "peer members: format must be {}",
            members_file::FORMAT
        ));
    }
    // SEAM-22 INV-KMS-27: the membership stand-in is a development boundary only
    if !nv_stx_identity::names::is_dev_trust_domain(&f.trust_domain) {
        return Err(
            "peer members: a development members file names a dev-* trust domain only".to_owned(),
        );
    }
    if trust_domain.is_some_and(|td| td != f.trust_domain) {
        return Err(
            "peer members: names another trust domain than the admission inputs".to_owned(),
        );
    }
    let mut committed: Vec<PeerMemberView> = Vec::new();
    for m in &f.members {
        let id = member_id("peer members: member_id", &m.member_id)?;
        if committed.iter().any(|c| c.member_id == id) {
            return Err("peer members: a member ID repeats".to_owned());
        }
        committed.push(PeerMemberView {
            member_id: id,
            kms_cert_spki_sha256: hex_bytes::<32>(
                "peer members: kms_cert_spki_sha256",
                &m.kms_cert_spki_sha256,
            )?,
            hardening_digest: m
                .hardening_digest
                .as_deref()
                .map(|h| hex_bytes::<32>("peer members: hardening_digest", h))
                .transpose()?,
            admission_id: hex_bytes::<16>("peer members: admission_id", &m.admission_id)?,
        });
    }
    let removed = f
        .removed
        .iter()
        .map(|r| member_id("peer members: removed", r))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Membership { committed, removed })
}

/// A product build contains no members-file loader (module docs "Membership"): a start that names one is refused
/// (78), never started with a membership it cannot read, so it takes no part in peer unseal.
#[cfg(not(feature = "dev-admission-signers"))]
fn read_members(
    _path: &std::path::Path,
    _trust_domain: Option<&str>,
) -> Result<Membership, String> {
    // SEAM-22 INV-KMS-27: the development membership stand-in is compiled only into a development KMS bed build
    Err(format!(
        "the peer members file needs an nv-stx-kms built with the feature `{MEMBERS_FEATURE}` (development KMS bed \
         builds only); this build has no peer membership source and refuses every peer"
    ))
}

// ---- bind -----------------------------------------------------------------------------------------------------------

/// The class of the `kms.peer` interface for SEAM-12 §3.4 step 4, judged by name as nv-stx-lb's `lb.s3` interim does
/// until the SEAM-26 inventory supplies it.
fn interface_class(i: &IfName) -> InterfaceClass {
    // SEAM-12 INV-NET-23: interim, by name: RShim/tmfifo is never bound
    if i.as_str().starts_with("tmfifo_net") {
        InterfaceClass::Platform
    } else if i.as_str().starts_with("oob_net") {
        InterfaceClass::Management
    } else {
        InterfaceClass::Ordinary
    }
}

/// Plans and binds `kms.peer` on `addr` (module docs "Bind"). Called inside the service runtime (the tokio socket
/// registers there before it is handed to the blocking accept thread).
///
/// # Errors
/// The plan's refusal (wildcard, port 0, a `Platform` interface) or the socket call's.
pub(crate) fn bind_peer(addr: SocketAddr, interface: &IfName) -> Result<TcpListener, String> {
    let node_cfg = NodeNetworkConfig {
        schema: 1,
        // no node network configuration reaches the KMS yet: the all-ones node labels the stand-in (as restore_now)
        node_id: NodeId::from_bytes([0xff; 16]).map_err(|e| format!("node: {e:?}"))?,
        config_generation: ConfigGeneration::new(1).ok_or("config generation")?,
        profile: NetProfile::DevelopmentCluster,
        planes: vec![PlaneBinding {
            plane: NetworkPlane::KmsPeer,
            interface: interface.clone(),
            addresses: vec![addr.ip()],
            link_layer: None,
            expected_mtu: None,
        }],
        collapses: Vec::new(),
        listener_overrides: vec![ListenerOverride {
            listener: KMS_PEER,
            instance: 0,
            port: Some(addr.port()),
            address: None,
            disabled: false,
        }],
    };
    // SEAM-12 INV-NET-01: the plan is nv-stx-net's; a wildcard address, port 0 or a Platform interface is refused
    let planned = match plan_bind(&kms_peer_spec(), &node_cfg, interface_class(interface), 0) {
        Ok(BindPlan::Inet { addr, .. }) => addr,
        Ok(_) => return Err("kms.peer has no TCP bind plan".to_owned()),
        Err(e) => return Err(format!("kms.peer bind plan refused: {e:?}")),
    };
    let e = |what: &'static str| move |err: io::Error| format!("kms.peer {what} {planned}: {err}");
    // SEAM-12 INV-NET-05: interim (XO D-R2, as nv-stx-lb's lb.s3): the plan is nv-stx-net's plan_bind; this socket is
    // created here until the P4b Binder, which adds §3.4 step 5 (the address on the named interface) and step 9
    let sock = match planned {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
    }
    .map_err(e("socket"))?;
    // §3.4 step 7: SO_REUSEADDR for TCP only; no SO_REUSEPORT, no IP_FREEBIND
    sock.set_reuseaddr(true).map_err(e("SO_REUSEADDR"))?;
    sock.bind(planned).map_err(e("bind"))?;
    let l = sock
        .listen(ACCEPT_BACKLOG)
        .map_err(e("listen"))?
        .into_std()
        .map_err(e("listener"))?;
    l.set_nonblocking(false).map_err(e("blocking mode"))?;
    Ok(l)
}

// ---- frames -----------------------------------------------------------------------------------------------------------

enum Inbound {
    Frame(PeerFrameType, Zeroizing<Vec<u8>>),
    /// The far end closed between frames.
    Closed,
}

/// What [`read_transfer`] got: the `UNSEAL_TRANSFER` body only ever as a locked [`TransferBody`], never a `Vec`.
enum InboundTransfer {
    Transfer(TransferBody),
    /// Another frame the gate accepted (its body is not read; the session is closed).
    Other(PeerFrameType),
    /// The far end closed between frames.
    Closed,
}

/// Reads one non-secret frame: the header (refused before any body byte is read), the session gate, then at most
/// `max` body bytes into a zeroizing buffer. An `UNSEAL_TRANSFER` is refused here before its body is read: it is read
/// only by [`read_transfer`], into locked memory. Every refusal closes the session.
fn read_frame(r: &mut impl Read, s: &mut PeerSession, max: usize) -> Result<Inbound, String> {
    let Some(h) = read_header(r, s, max)? else {
        return Ok(Inbound::Closed);
    };
    if h.frame_type == PeerFrameType::UnsealTransfer {
        s.close();
        return Err("an UNSEAL_TRANSFER is read only into locked memory".to_owned());
    }
    let len = usize::try_from(h.body_len).unwrap_or(usize::MAX);
    let mut body = Zeroizing::new(vec![0u8; len]);
    if let Err(e) = r.read_exact(&mut body) {
        s.close();
        return Err(format!("read body: {e}"));
    }
    Ok(Inbound::Frame(h.frame_type, body))
}

/// Reads the answer to this session's `UNSEAL_REQUEST`: the header and gate as [`read_frame`], then an
/// `UNSEAL_TRANSFER` body straight into locked memory ([`read_transfer_body`]). Every refusal closes the session.
fn read_transfer(r: &mut impl Read, s: &mut PeerSession) -> Result<InboundTransfer, String> {
    let Some(h) = read_header(r, s, UNSEAL_TRANSFER_MAX)? else {
        return Ok(InboundTransfer::Closed);
    };
    if h.frame_type != PeerFrameType::UnsealTransfer {
        s.close();
        return Ok(InboundTransfer::Other(h.frame_type));
    }
    let len = usize::try_from(h.body_len).unwrap_or(usize::MAX);
    read_transfer_body(r, len)
        .map(InboundTransfer::Transfer)
        .inspect_err(|_| s.close())
}

/// Reads `len` body bytes (the header's, already bounded by [`UNSEAL_TRANSFER_MAX`]) straight into a locked,
/// non-dumpable kms-core slot: no byte of ARR or a SEK is ever in a pageable buffer of this process's own. rustls's
/// own plaintext buffer inside the TLS stream (the decrypted record until this read copies it out) is outside this
/// code's control.
fn read_transfer_body(r: &mut impl Read, len: usize) -> Result<TransferBody, String> {
    // SEAM-22 INV-KMS-31: received ARR and SEKs go only into locked, non-dumpable memory
    let mut body = TransferBody::locked(len).map_err(|e| e.to_string())?;
    match body.fill(|b| r.read_exact(b)) {
        Some(Ok(())) => Ok(body),
        Some(Err(e)) => Err(format!("read UNSEAL_TRANSFER body: {e}")),
        None => Err("the transfer slot is unavailable".to_owned()),
    }
}

/// Reads one frame header: refused before any body byte is read when it does not decode, its body is over `max`, or
/// the session gate has no place for it now. `None`: the far end closed between frames. Every refusal closes the
/// session.
fn read_header(
    r: &mut impl Read,
    s: &mut PeerSession,
    max: usize,
) -> Result<Option<PeerFrameHeader>, String> {
    let mut head = [0u8; PEER_HEADER_LEN];
    let (first, rest) = head.split_at_mut(1);
    loop {
        match r.read(first) {
            Ok(0) => {
                s.close();
                return Ok(None);
            }
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                s.close();
                return Ok(None);
            }
            Err(e) => {
                s.close();
                return Err(format!("read: {e}"));
            }
        }
    }
    if let Err(e) = r.read_exact(rest) {
        s.close();
        return Err(format!("read header: {e}"));
    }
    let h = match PeerFrameHeader::decode(&head) {
        Ok(h) => h,
        Err(e) => {
            s.close();
            return Err(format!("frame refused: {e}"));
        }
    };
    let len = usize::try_from(h.body_len).unwrap_or(usize::MAX);
    if len > max {
        s.close();
        return Err(format!(
            "{:?} body of {len} bytes over {max} at this point",
            h.frame_type
        ));
    }
    // SEAM-22 INV-KMS-09: the gate first; a frame with no place now is refused before its body is read
    s.receive(h.frame_type).map_err(|e| e.to_string())?;
    Ok(Some(h))
}

fn header(t: PeerFrameType, len: usize) -> Result<[u8; PEER_HEADER_LEN], String> {
    let body_len = u32::try_from(len).map_err(|_| "body length".to_owned())?;
    PeerFrameHeader {
        frame_type: t,
        body_len,
    }
    .encode()
    .map_err(|e| e.to_string())
}

/// Sends one frame of type `t` if the session gate accepts it now.
fn write_frame(
    w: &mut impl Write,
    s: &mut PeerSession,
    t: PeerFrameType,
    body: &[u8],
) -> Result<(), String> {
    s.send(t).map_err(|e| e.to_string())?;
    let h = header(t, body.len())?;
    w.write_all(&h)
        .and_then(|()| w.write_all(body))
        .and_then(|()| w.flush())
        .map_err(|e| {
            s.close();
            format!("write: {e}")
        })
}

fn spki_of(certs: Option<&[CertificateDer<'_>]>) -> Option<[u8; 32]> {
    certs
        .and_then(|c| c.first())
        .and_then(|leaf| leaf_spki_sha256(leaf.as_ref()))
}

/// The `AdmissionFloor` read of a verified peer decision (SEAM-22 §3.13 check 2), a placeholder until the floor reaches
/// this path (S5.7 slice 5 / feed wiring): `Clear` only when this KMS's own trust domain is `dev-*`; in any other, or
/// with none, `FeedStale` ("the floor cannot be read as clear"), which kms-core refuses `AdmissionFeedStale`.
pub(crate) fn placeholder_floor(own_trust_domain: Option<&str>) -> AdmissionFloorRead {
    // SEAM-22 INV-KMS-09: a key-release path never fails open on a floor it cannot read
    if own_trust_domain.is_some_and(is_dev_trust_domain) {
        AdmissionFloorRead::Clear
    } else {
        AdmissionFloorRead::FeedStale
    }
}

/// The SEAM-22 §3.13 check-2 decision for `hello`'s `admission_result`, verified against this KMS's admission inputs
/// and bound to `peer_spki` (module docs). `None` when absent or refused (logged).
fn peer_decision(
    admission: &Admission,
    hello: &PeerHelloView,
    peer_spki: [u8; 32],
) -> Option<PeerAdmissionDecision> {
    if hello.admission_result.is_empty() {
        tracing::warn!(member = %hello.member_id, "kms.peer: the peer's hello carries no admission decision");
        return None;
    }
    // the session's time: the wall clock's upper edge (the stand-in of SEAM-06 trusted time, as kms.local's)
    match client_admission::verify_peer(
        admission,
        &hello.admission_result,
        peer_spki,
        session::feed_clock_ms(),
    ) {
        Ok(v) => Some(PeerAdmissionDecision {
            role_kms: v.role_kms,
            // verify_peer refused an expired decision
            current: true,
            admission_id: v.admission_id,
            subject_spki_sha256: v.subject_spki_sha256,
            floor: placeholder_floor(admission.trust_domain()),
        }),
        Err(r) => {
            tracing::warn!(member = %hello.member_id, refusal = ?r, "kms.peer: the peer's admission decision is refused");
            None
        }
    }
}

/// Runs §3.13 admission (kms-core `PeerSession::admit`) on the far end of this session. `Err` names the refusal.
fn admit(
    s: &mut PeerSession,
    p: &PeerState,
    admission: &Admission,
    hello: &PeerHelloView,
    peer_spki: [u8; 32],
) -> Result<(), String> {
    let Some(td) = &p.trust_domain else {
        s.close();
        return Err("no admission inputs: every peer is refused".to_owned());
    };
    let facts = PeerAdmissionFacts {
        // the handshake verified the chain to the kms-plane CA, or there is no session
        chain_valid: true,
        peer_spki_sha256: peer_spki,
        admission: peer_decision(admission, hello, peer_spki),
        // verify_negotiated passed before the first frame, or there is no session
        tls_profile_verified: true,
        // no source presents a hardening digest on this path yet (kms-core accepts its absence only in dev-*)
        presented_hardening_digest: None,
        hello,
        authority_id: p.authority_id,
        epoch: p.epoch,
        trust_domain: td,
        committed: &p.membership.committed,
        pending_joins: &[],
        removed: &p.membership.removed,
    };
    s.admit(&facts).map(|_| ()).map_err(|e| e.to_string())
}

// ---- giver (the listener) -------------------------------------------------------------------------------------------

/// How one `kms.peer` session ended (logged by the accept loop).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Gave {
    /// The `UNSEAL_TRANSFER` went to this member.
    Transferred(String),
    /// Refused or closed with no `UNSEAL_TRANSFER` (the reason is logged where it was decided).
    NoTransfer,
}

fn close_server(tls: &mut StreamOwned<ServerConnection, TcpStream>) {
    tls.conn.send_close_notify();
    let _ = tls.flush();
}

fn close_client(tls: &mut StreamOwned<ClientConnection, TcpStream>) {
    tls.conn.send_close_notify();
    let _ = tls.flush();
}

/// One accepted `kms.peer` connection (module docs "Giver"). `Err` is a session that failed outside the frame protocol.
pub(crate) fn serve_peer(svc: &Service, p: &PeerState, sock: TcpStream) -> Result<Gave, String> {
    let Some(cfg) = &p.server else {
        return Err("no kms.peer server configuration".to_owned());
    };
    sock.set_read_timeout(Some(PEER_IO_TIMEOUT))
        .and_then(|()| sock.set_write_timeout(Some(PEER_IO_TIMEOUT)))
        .map_err(|e| format!("socket timeouts: {e}"))?;
    let conn = ServerConnection::new(Arc::clone(cfg)).map_err(|e| format!("TLS server: {e:?}"))?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("TLS handshake: {e}"))?;
    }
    // SEAM-12 INV-NET-21: exactly the hybrid group and suite (SEAM-15 INV-KEY-15), checked before the first frame
    if let Err(e) = verify_negotiated(&tls.conn, TlsProfile::KmsMtlsV1) {
        close_server(&mut tls);
        return Err(format!("negotiated security refused: {e:?}"));
    }
    if tls.conn.alpn_protocol() != Some(PEER_ALPN) {
        close_server(&mut tls);
        return Err("ALPN nvkms-peer/1 was not negotiated".to_owned());
    }
    let peer_spki =
        spki_of(tls.conn.peer_certificates()).ok_or("the peer presented no readable leaf")?;
    let mut s = PeerSession::new(PeerRole::Responder);
    let hello = match read_frame(&mut tls, &mut s, HELLO_MAX)? {
        Inbound::Frame(PeerFrameType::PeerHello, body) => match decode_hello(&body) {
            Ok(h) => h,
            Err(e) => {
                close_server(&mut tls);
                return Err(e.to_string());
            }
        },
        // the gate let only PEER_HELLO through first
        Inbound::Frame(..) | Inbound::Closed => {
            close_server(&mut tls);
            return Ok(Gave::NoTransfer);
        }
    };
    let Some(mine) = p.own_hello() else {
        tracing::warn!(code = "KMS_MEMBER_NOT_ADMITTED", member = %hello.member_id, "kms.peer: peer refused: no admission inputs");
        close_server(&mut tls);
        return Ok(Gave::NoTransfer);
    };
    let ack = encode_hello(&mine).map_err(|e| e.to_string())?;
    write_frame(&mut tls, &mut s, PeerFrameType::PeerHelloAck, &ack)?;
    // SEAM-22 INV-KMS-09: nothing but the hello exchange before the far end passes admission
    if let Err(why) = admit(&mut s, p, &svc.admission, &hello, peer_spki) {
        tracing::warn!(
            code = "KMS_MEMBER_NOT_ADMITTED",
            member = %hello.member_id,
            refusal = %why,
            "kms.peer: peer not admitted; session closed with no unseal frame"
        );
        close_server(&mut tls);
        return Ok(Gave::NoTransfer);
    }
    let req = match read_frame(&mut tls, &mut s, UNSEAL_REQUEST_LEN)? {
        Inbound::Frame(PeerFrameType::UnsealRequest, body) => match UnsealRequest::decode(&body) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(member = %hello.member_id, refusal = %e, "kms.peer: UNSEAL_REQUEST refused");
                close_server(&mut tls);
                return Ok(Gave::NoTransfer);
            }
        },
        other => {
            if let Inbound::Frame(t, _) = other {
                tracing::warn!(member = %hello.member_id, frame = ?t, "kms.peer: unexpected frame; session closed");
            }
            close_server(&mut tls);
            return Ok(Gave::NoTransfer);
        }
    };
    // SEAM-22 INV-KMS-10: the answer is kms-core's, for the member this session admitted, under the policy, with the
    // ARR held only under peer_unseal = true
    let body = match answer_request(p.policy, &s, &req, svc.held_arr.get()) {
        Ok(b) => b,
        Err(r) => {
            tracing::warn!(
                member = %hello.member_id,
                refusal = %r,
                "kms.peer: UNSEAL_REQUEST not answered; session closed with no UNSEAL_TRANSFER"
            );
            close_server(&mut tls);
            return Ok(Gave::NoTransfer);
        }
    };
    s.send(PeerFrameType::UnsealTransfer)
        .map_err(|e| e.to_string())?;
    let h = header(PeerFrameType::UnsealTransfer, body.len())?;
    // SEAM-22 INV-KMS-31: the body leaves its locked slot only into the TLS record layer, written from the slot with no
    // intermediate buffer of this code's own (rustls's own plaintext and record buffers are outside its control)
    let sent = tls.write_all(&h).and_then(|()| {
        body.expose(|b| tls.write_all(b))
            .unwrap_or_else(|| Err(io::Error::other("the transfer slot is unavailable")))
    });
    drop(body);
    sent.and_then(|()| tls.flush())
        .map_err(|e| format!("UNSEAL_TRANSFER write: {e}"))?;
    close_server(&mut tls);
    let to = hello.member_id.to_string();
    tracing::info!(member = %to, "kms.peer: UNSEAL_TRANSFER sent to an admitted, committed member");
    Ok(Gave::Transferred(to))
}

/// Accepts `kms.peer` connections forever, each on its own thread, at most [`MAX_PEER_SESSIONS`] at once.
pub(crate) fn accept_loop(listener: &TcpListener, svc: &Arc<Service>) {
    let Some(p) = svc.peer.clone() else {
        return;
    };
    loop {
        let (sock, from) = match listener.accept() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "kms.peer accept failed");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if svc.peer_active.fetch_add(1, Ordering::AcqRel) >= MAX_PEER_SESSIONS {
            svc.peer_active.fetch_sub(1, Ordering::AcqRel);
            drop(sock);
            tracing::warn!(%from, "kms.peer busy: connection closed unread");
            continue;
        }
        let svc = Arc::clone(svc);
        let p = Arc::clone(&p);
        let spawned = std::thread::Builder::new()
            .name("kms-peer-session".to_owned())
            .spawn(move || {
                let r = serve_peer(&svc, &p, sock);
                svc.peer_active.fetch_sub(1, Ordering::AcqRel);
                match r {
                    Ok(g) => tracing::debug!(%from, outcome = ?g, "kms.peer session ended"),
                    Err(e) => tracing::warn!(%from, error = %e, "kms.peer session failed"),
                }
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "kms.peer session thread could not start");
        }
    }
}

// ---- receiver (the dialler) -----------------------------------------------------------------------------------------

/// Why one receive attempt ended without a transfer.
enum NotReceived {
    /// The giver could not be reached or the handshake failed: tried again, bounded.
    Dial(String),
    /// Refused or closed by either end: final, the member stays sealed.
    Refused(String),
}

/// One attempt (module docs "Receiver"): the ARR and SEKs in locked slots, or why not.
fn receive_once(
    p: &PeerState,
    r: &Receiver,
    admission: &Admission,
) -> Result<nv_stx_kms_core::seal::unseal::PeerArr, NotReceived> {
    let sock = TcpStream::connect_timeout(&r.addr, DIAL_TIMEOUT)
        .map_err(|e| NotReceived::Dial(format!("connect {}: {e}", r.addr)))?;
    sock.set_read_timeout(Some(PEER_IO_TIMEOUT))
        .and_then(|()| sock.set_write_timeout(Some(PEER_IO_TIMEOUT)))
        .map_err(|e| NotReceived::Dial(format!("socket timeouts: {e}")))?;
    let name = ServerName::try_from(DIAL_SERVER_NAME)
        .map_err(|e| NotReceived::Refused(format!("server name: {e}")))?;
    let conn = ClientConnection::new(Arc::clone(&r.client), name)
        .map_err(|e| NotReceived::Refused(format!("TLS client: {e:?}")))?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| NotReceived::Dial(format!("TLS handshake: {e}")))?;
    }
    let refused = |tls: &mut StreamOwned<ClientConnection, TcpStream>, why: String| {
        close_client(tls);
        NotReceived::Refused(why)
    };
    // SEAM-12 INV-NET-21: exactly the hybrid group and suite before the first frame
    if let Err(e) = verify_negotiated(&tls.conn, TlsProfile::KmsMtlsV1) {
        return Err(refused(
            &mut tls,
            format!("negotiated security refused: {e:?}"),
        ));
    }
    if tls.conn.alpn_protocol() != Some(PEER_ALPN) {
        return Err(refused(
            &mut tls,
            "ALPN nvkms-peer/1 was not negotiated".to_owned(),
        ));
    }
    let Some(peer_spki) = spki_of(tls.conn.peer_certificates()) else {
        return Err(refused(
            &mut tls,
            "the giver presented no readable leaf".to_owned(),
        ));
    };
    let Some(mine) = p.own_hello() else {
        return Err(refused(
            &mut tls,
            "no admission inputs: every peer is refused".to_owned(),
        ));
    };
    let mut s = PeerSession::new(PeerRole::Initiator);
    let hello = encode_hello(&mine).map_err(|e| NotReceived::Refused(e.to_string()))?;
    write_frame(&mut tls, &mut s, PeerFrameType::PeerHello, &hello)
        .map_err(NotReceived::Refused)?;
    let giver = match read_frame(&mut tls, &mut s, HELLO_MAX).map_err(NotReceived::Refused)? {
        Inbound::Frame(PeerFrameType::PeerHelloAck, body) => {
            decode_hello(&body).map_err(|e| NotReceived::Refused(e.to_string()))?
        }
        _ => {
            return Err(refused(
                &mut tls,
                "the giver closed before PEER_HELLO_ACK".to_owned(),
            ));
        }
    };
    // SEAM-22 INV-KMS-09: the giver is admitted before this member asks it for anything
    if let Err(why) = admit(&mut s, p, admission, &giver, peer_spki) {
        tracing::warn!(
            code = "KMS_MEMBER_NOT_ADMITTED",
            member = %giver.member_id,
            refusal = %why,
            "kms.peer: the giver is not admitted; no UNSEAL_REQUEST sent"
        );
        return Err(refused(&mut tls, format!("giver not admitted: {why}")));
    }
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| NotReceived::Refused("system random failed".to_owned()))?;
    let req = UnsealRequest {
        member_id: p.member_id,
        recovery_generation_known: r.recovery_generation,
        sek_generation_known: r.sek_generation_known,
        nonce,
    };
    write_frame(
        &mut tls,
        &mut s,
        PeerFrameType::UnsealRequest,
        &req.encode(),
    )
    .map_err(NotReceived::Refused)?;
    let body = match read_transfer(&mut tls, &mut s).map_err(NotReceived::Refused)? {
        InboundTransfer::Transfer(body) => body,
        InboundTransfer::Other(t) => {
            return Err(refused(&mut tls, format!("the giver sent {t:?}")));
        }
        InboundTransfer::Closed => {
            return Err(NotReceived::Refused(
                "the giver closed the session with no UNSEAL_TRANSFER".to_owned(),
            ));
        }
    };
    // SEAM-22 INV-KMS-31: read into a locked slot and decoded from it straight into locked slots; the body's slot is
    // wiped whatever the outcome
    let got = receive_transfer(body, &nonce).map_err(|e| NotReceived::Refused(e.to_string()));
    close_client(&mut tls);
    got
}

/// The receiver (module docs "Receiver"): dials the giver with a bounded backoff, then opens and publishes. Returns
/// when unsealed or when it gives up; either way it never exits the process.
pub(crate) fn unseal_from_giver(svc: &Arc<Service>) {
    let Some(p) = svc.peer.clone() else {
        return;
    };
    let Some(r) = p.receiver.as_ref() else {
        return;
    };
    let mut pause = DIAL_BACKOFF_FIRST;
    for attempt in 1..=DIAL_ATTEMPTS {
        if svc.authority.get().is_some() {
            tracing::info!("peer unseal: already unsealed; not dialling the giver");
            return;
        }
        match receive_once(&p, r, &svc.admission) {
            Ok(transfer) => {
                let o = &r.open;
                let keep = p.policy.peer_unseal;
                match ceremony::unseal_from_peer(svc, || {
                    open_authority_from_peer(
                        &o.state_dir,
                        &o.ausk_public,
                        transfer,
                        o.separation,
                        keep,
                    )
                }) {
                    Ok(()) => tracing::info!(
                        giver = %r.addr,
                        arr_held = svc.held_arr.get().is_some(),
                        "unsealed by U1 peer unseal: key operations are served (engine-harness evidence, never HA)"
                    ),
                    Err(e) => {
                        tracing::error!(giver = %r.addr, reason = %e, "peer unseal refused; still sealed")
                    }
                }
                return;
            }
            Err(NotReceived::Refused(why)) => {
                tracing::warn!(giver = %r.addr, reason = %why, "peer unseal refused; still sealed (the officer ceremony is still possible)");
                return;
            }
            Err(NotReceived::Dial(why)) => {
                tracing::warn!(giver = %r.addr, attempt, reason = %why, "peer unseal: the giver is not reachable yet");
                std::thread::sleep(pause);
                pause = (pause * 2).min(DIAL_BACKOFF_MAX);
            }
        }
    }
    tracing::warn!(giver = %r.addr, attempts = DIAL_ATTEMPTS, "peer unseal: gave up dialling; still sealed");
}

#[cfg(test)]
#[path = "peer_tests.rs"]
mod tests;
