//! The service admission relay (WP-D3-17 B2; SEAM-13 §3.12 sequence steps 2-3 and 7-8, INV-ID-03): a service the
//! agent supervises sends its fresh key's proof of possession over a local socket, and the agent relays
//! `RequestServiceAdmission` to the development verifier with its own `agent` identity and the card's current device
//! decision, then hands back the service decision and the development leaf. The agent never sees the service's private
//! key, signs nothing and decides nothing (INV-ID-03, INV-ID-14).
//!
//! * **Socket** (`agent.svcadmit.local`; owed SEAM-12 row 0x0008, SEAM-19 §3.9 line). `<runtime_dir>/agent/svcadmit.sock`,
//!   owner `nvstx-agent`, group [`GROUP`], mode 0660, bound through `nv_stx_net::bind::bind_unix`. It exists only when
//!   node.toml names a development verifier (the device admission runs) and the group exists with the agent as a member;
//!   otherwise no socket is bound and nothing is relayed (logged).
//! * **Peer → unit → role** (fail closed, XO). The uid is the sealed `PeerCred` of the accepted connection (SEAM-12
//!   INV-NET-39), never a request field. It must be exactly one `/etc/passwd` account, that account must be the account
//!   of exactly one unit of [`SUPERVISED_UNITS`] (SEAM-19 §3.2/§3.4: `nv-stx-kms.service` runs as `nvstx-kms`), and
//!   the unit's [`ServiceRole`] is the only role the agent ever asks for. uid 0, the kernel's overflow uid (an unmapped
//!   peer) and every other uid are refused on the accepting thread, before the request is read.
//! * **Request.** One `nvid/1` frame (the verifier RPC codec, frame type 0x05 `ServiceAdmissionRequest`, body at most
//!   [`MAX_REQUEST_BODY`]) within [`REQUEST_DEADLINE`]: the service's uncompressed P-256 point, its ECDSA P-256 SHA-256
//!   (ASN.1) proof over `cert::dev_root::svc_pop_message(trust domain, this node, the unit's role, the device decision's
//!   admission_id, config_generation)`, `role` (must equal the unit's role: a mismatch is refused, never overridden),
//!   `qualifier` (must be empty), `device_decision` (must be empty: only the agent presents it) and
//!   `config_generation`. The answer is one frame, 0x06 `ServiceAdmissionResponse` or 0x7F `Refusal`, then the
//!   connection closes.
//! * **Order** (each a refusal, nothing relayed): the role, qualifier and device-decision fields; the node in
//!   `Development` with its root and `agent` identity (INV-ID-17); a current device decision
//!   ([`DeviceAdmission::current`] at the agent's clock, INV-ID-01) with at least [`MIN_RELAY_WINDOW_MS`] of its usable
//!   window left; the key a P-256 point and the proof valid over the message built from the unit's role (INV-ID-08; the
//!   issuer checks it again). Then one `verifier.api` session as the card's `agent` leaf (`DevMode::agent_identity`,
//!   SEAM-12 E-02).
//! * **Relay window** (INV-ID-09, in the agent itself, never left to the verifier). The connect, the TLS handshake,
//!   the request, the answer's read and the session's close run under one deadline, the smaller of
//!   [`RELAY_DEADLINE`] and the decision's remaining usable time at the agent's clock when it was taken
//!   ([`RELAY_DEADLINE_MS`], 20 s, is strictly below B1's [`SKEW_MARGIN_MS`], 30 s). Past it the relay is abandoned
//!   and the service refused. When the answer is back, on the agent's clock: an answer at or after the relayed
//!   decision's `usable_until` is dropped, and so is one whose decision [`DeviceAdmission::current`] no longer
//!   returns, or returns under another `admission_id` (dropped or replaced during the relay). Each of these, and a
//!   remainder below the minimum, is `ID_ADMISSION_MISSING`, and nothing of the answer reaches the service.
//! * **The answer is returned only if** it verifies here: the service decision under SEAM-13 §3.10 rule 2 with the
//!   configured member key, the root's trust domain, this node's development cluster, audience `peers`, kind service,
//!   bound to exactly the requested key's SPKI; it names this node, this `MK` key epoch, `Development`, the unit's role,
//!   no qualifier, the presented device decision and the requested config generation; the chain's leaf certifies exactly
//!   the requested key, verifies to the card's development root for serverAuth and clientAuth at the agent's clock, and
//!   its URI names this trust domain and cluster, this node and the unit's role with no qualifier; and the root is still
//!   the node's root. Otherwise the service gets a refusal.
//!
//! Out of slice: the role supervisor itself (WP-D3-14 task 0; the unit table is the SEAM-19 account rule, so a unit
//! whose account is not installed maps no uid), the per-launch instance token (SEAM-19 §3.7, owed with the SCC), a
//! cgroup check of the peer's pid, ring-recipient keys (§3.19), qualified services and the production verifier.

use std::fmt;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_identity::cert::dev_root::{
    AgentIdentity, DevRoot, P256_POINT_LEN, dev_cluster, svc_pop_message,
};
use nv_stx_identity::decision::codec::spki_sha256;
use nv_stx_identity::decision::{
    DecisionKind, DecisionMode, MemberKey, VerifyContext, verify_decision,
};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_identity::verifier_rpc::{
    FrameHeader, FrameType, HEADER_LEN, Message, ServiceAdmissionRequest, ServiceAdmissionResponse,
    decode_body, encode_frame,
};
use nv_stx_net::bind::{BindPlan, PeerCred, UnixListenerHandle, bind_unix, read_group_gid};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use nv_stx_types::ServiceRole;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

use crate::accounts::PasswdEntry;
use crate::device_admission::{
    CurrentDecision, DeviceAdmission, Failure, SKEW_MARGIN_MS, call, hex,
};

#[cfg(test)]
mod tests;

/// The socket under the runtime directory (owed SEAM-12 row 0x0008, SEAM-19 §3.9).
pub(crate) const SOCKET: &str = "agent/svcadmit.sock";
/// The socket's group: the supervised services' accounts and `nvstx-agent` are its members (owed SEAM-19 §3.4 row).
pub(crate) const GROUP: &str = "nvstx-svcadmit";
/// Where the supervised units' accounts are looked up.
pub(crate) const PASSWD: &str = "/etc/passwd";
/// The largest `/etc/passwd` read.
const MAX_PASSWD_BYTES: u64 = 4 << 20;
/// The largest request body: a 65-byte point, a 72-byte proof, a role and a generation are under 200 bytes.
pub(crate) const MAX_REQUEST_BODY: u32 = 1024;
/// The whole request must arrive within this time of accept.
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// How long a refusal or an answer may take to write.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// The cap on one whole relay, in milliseconds: the TCP connect, the TLS handshake, the request, the verifier's answer
/// and the session's close together (module doc, "Relay window"). Strictly below [`SKEW_MARGIN_MS`] (30 s): the device
/// decision's usable end already lies [`SKEW_MARGIN_MS`] before its `not_after`, and a relay bounded by this cap and by
/// that usable end presents the decision to the verifier, and has its answer back, before it.
pub(crate) const RELAY_DEADLINE_MS: u64 = 20_000;
/// [`RELAY_DEADLINE_MS`] as a duration.
pub(crate) const RELAY_DEADLINE: Duration = Duration::from_millis(RELAY_DEADLINE_MS);
/// The least usable time the held device decision must have left, at the agent's clock, for a relay to start; below
/// it nothing is relayed (`ID_ADMISSION_MISSING`). 5 s: an honest relay on the development network takes well under a
/// second, so a shorter remainder would mostly end in an answer dropped at the window's end; the service retries after
/// the agent's refresh (at 2/3 of the window) has replaced the decision.
pub(crate) const MIN_RELAY_WINDOW_MS: u64 = 5_000;
// the cap is strictly below the margin, and the minimum fits under the cap
const _: () =
    assert!(RELAY_DEADLINE_MS < SKEW_MARGIN_MS && MIN_RELAY_WINDOW_MS < RELAY_DEADLINE_MS);
/// Connections relayed at once; beyond it a supervised peer is refused `ID_VERIFIER_OVERLOADED` at accept.
pub(crate) const MAX_IN_FLIGHT: usize = 4;
/// A service decision's audience (SEAM-13 §3.10 key 19; the verifier's `SERVICE_AUDIENCE`).
pub(crate) const SERVICE_AUDIENCE: &str = "peers";
/// The DER SubjectPublicKeyInfo header of an uncompressed P-256 point: `SEQUENCE { SEQUENCE { id-ecPublicKey,
/// prime256v1 }, BIT STRING (0 unused bits) }`, the 65-byte point following.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// A role unit the agent supervises: its systemd unit, the account it runs as (SEAM-19 §3.4) and its role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SupervisedUnit {
    /// The systemd unit.
    pub(crate) unit: &'static str,
    /// The account the unit runs as.
    pub(crate) account: &'static str,
    /// The role its leaf names.
    pub(crate) role: ServiceRole,
}

/// The units whose services may ask for a service admission (SEAM-19 §3.2 process catalogue, §3.4 accounts). First:
/// the development KMS. TiKV and PD share `nvstx-tikv` (§3.4), so neither can be told apart by uid and neither is
/// listed; [`unit_of_uid`] refuses any uid two units would share.
pub(crate) const SUPERVISED_UNITS: [SupervisedUnit; 1] = [SupervisedUnit {
    unit: "nv-stx-kms.service",
    account: "nvstx-kms",
    role: ServiceRole::Kms,
}];

/// The supervised unit `uid` runs, from `entries` (`/etc/passwd`) and `table`, or `None`. Fail closed: the uid must be
/// exactly one passwd entry, that entry's name must be listed once in the file, and exactly one unit of `table` may run
/// as it. A unit whose account is not installed maps no uid.
pub(crate) fn unit_of_uid(
    entries: &[PasswdEntry],
    table: &[SupervisedUnit],
    uid: u32,
) -> Option<SupervisedUnit> {
    let mut with_uid = entries.iter().filter(|e| e.uid == uid);
    let (Some(entry), None) = (with_uid.next(), with_uid.next()) else {
        return None;
    };
    if entries.iter().filter(|e| e.name == entry.name).count() != 1 {
        return None;
    }
    let mut units = table.iter().filter(|u| u.account == entry.name);
    match (units.next(), units.next()) {
        (Some(u), None) => Some(*u),
        _ => None,
    }
}

/// Where the uid → unit map comes from.
#[derive(Clone, Debug)]
pub(crate) enum UnitSource {
    /// [`SUPERVISED_UNITS`] over this passwd file (production: [`PASSWD`]), read at each accept.
    Passwd(PathBuf),
    /// A test's map (the test process's own uid stands for a service).
    #[cfg(test)]
    Fixed(Vec<(u32, SupervisedUnit)>),
}

impl UnitSource {
    fn unit_of(&self, uid: u32) -> Option<SupervisedUnit> {
        match self {
            UnitSource::Passwd(path) => {
                let mut text = String::new();
                let read = std::fs::File::open(path)
                    .and_then(|f| f.take(MAX_PASSWD_BYTES).read_to_string(&mut text));
                if let Err(e) = read {
                    tracing::warn!(
                        error = %e,
                        "agent.svcadmit.local: the passwd file is unreadable; no peer is a supervised unit"
                    );
                    return None;
                }
                let entries = crate::accounts::parse_passwd(&text).ok()?;
                unit_of_uid(&entries, &SUPERVISED_UNITS, uid)
            }
            #[cfg(test)]
            UnitSource::Fixed(map) => {
                let mut m = map.iter().filter(|(u, _)| *u == uid);
                match (m.next(), m.next()) {
                    (Some((_, unit)), None) => Some(*unit),
                    _ => None,
                }
            }
        }
    }
}

/// Why a request was refused; the service gets [`Refusal::code`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The peer uid is not exactly one supervised unit's (or is uid 0, or unmapped).
    Unsupervised,
    /// [`MAX_IN_FLIGHT`] requests are being relayed.
    Busy,
    /// Not one well-formed request frame.
    Malformed,
    /// The request names another role than the peer's unit.
    RoleMismatch,
    /// The request names a qualifier (the development root issues none).
    Qualified,
    /// The request carries a device decision (only the agent presents one).
    DeviceDecisionPresented,
    /// The node is not in `Development` with its root and `agent` identity (or left it during the relay).
    NotInDevelopment,
    /// The card holds no current device decision.
    NoDeviceDecision,
    /// The relayed device decision's usable window is too short to start a relay, or it ended, or the decision was
    /// dropped or replaced, before the answer was back (module doc, "Relay window"); the answer, if any, is dropped.
    DecisionEnded(&'static str),
    /// The key is not an uncompressed P-256 point, or the proof does not verify.
    KeyPossession,
    /// The verifier was not reached, or answered outside the protocol.
    Unreachable(&'static str),
    /// The verifier refused, with its code.
    Refused(String),
    /// The verifier's answer failed the agent's checks (module doc), with the code and what failed.
    Rejected(IdCode, &'static str),
}

impl Refusal {
    /// The SEAM-13 §6.1 code the service reads.
    pub(crate) fn code(&self) -> &str {
        match self {
            Refusal::Unsupervised
            | Refusal::RoleMismatch
            | Refusal::Qualified
            | Refusal::DeviceDecisionPresented => IdCode::RoleMismatch.as_str(),
            Refusal::Busy | Refusal::Unreachable(_) => IdCode::VerifierOverloaded.as_str(),
            Refusal::Malformed => IdCode::EvidenceMalformed.as_str(),
            Refusal::NotInDevelopment | Refusal::NoDeviceDecision | Refusal::DecisionEnded(_) => {
                IdCode::AdmissionMissing.as_str()
            }
            Refusal::KeyPossession => IdCode::KeyPossessionFailed.as_str(),
            Refusal::Refused(code) => code,
            Refusal::Rejected(code, _) => code.as_str(),
        }
    }

    fn message(&self) -> Message {
        Message::refusal(self.code())
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Unsupervised => f.write_str("the peer is not a supervised unit"),
            Refusal::Busy => f.write_str("too many requests in flight"),
            Refusal::Malformed => f.write_str("not one well-formed request"),
            Refusal::RoleMismatch => f.write_str("the request names another role than the unit's"),
            Refusal::Qualified => f.write_str("the request names a qualifier"),
            Refusal::DeviceDecisionPresented => {
                f.write_str("the request carries a device decision")
            }
            Refusal::NotInDevelopment => {
                f.write_str("the node is not in development with its root and agent identity")
            }
            Refusal::NoDeviceDecision => f.write_str("no current device decision is held"),
            Refusal::DecisionEnded(what) => write!(f, "device decision: {what}"),
            Refusal::KeyPossession => f.write_str("the key or its proof of possession is invalid"),
            Refusal::Unreachable(what) => write!(f, "verifier unreachable: {what}"),
            Refusal::Refused(code) => write!(f, "verifier refused: {code}"),
            Refusal::Rejected(code, what) => {
                write!(f, "answer rejected ({}): {what}", code.as_str())
            }
        }
    }
}

/// The DER SubjectPublicKeyInfo of an uncompressed P-256 point, or `None` when `point` is not one that aws-lc-rs
/// accepts on the curve.
pub(crate) fn p256_spki(point: &[u8]) -> Option<Vec<u8>> {
    if point.len() != P256_POINT_LEN || point.first() != Some(&0x04) {
        return None;
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .parse()
        .ok()?;
    let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len().saturating_add(point.len()));
    spki.extend_from_slice(&P256_SPKI_PREFIX);
    spki.extend_from_slice(point);
    Some(spki)
}

/// The card agent's `agent` identity as a TLS client key: the leaf alone, the key parsed from the identity's
/// zeroizing PKCS#8 document without a copy (SEAM-13 INV-ID-14).
fn agent_client(agent: &AgentIdentity) -> Option<Arc<CertifiedKey>> {
    let key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(agent.private_key_pkcs8()),
    ))
    .ok()?;
    Some(Arc::new(CertifiedKey::new(
        vec![agent.leaf().cert_der.clone()],
        key,
    )))
}

fn never_revoked(_: &[u8; 16], _: u64) -> bool {
    // no revocation feed exists in the development verifier (WP-D3-17 task 2)
    false
}

/// The relay (module doc).
pub(crate) struct ServiceAdmissionRelay {
    admission: Arc<DeviceAdmission>,
    units: UnitSource,
    /// The kernel's overflow uid: what `SO_PEERCRED` reports for a peer whose uid is not mapped here.
    overflow_uid: u32,
}

impl ServiceAdmissionRelay {
    /// The relay over the card's device admission, with peers mapped through `units`.
    ///
    /// # Errors
    /// The process's ids cannot be read (`nv_stx_net::proc_ids`): no relay, so no listener.
    pub(crate) fn new(admission: Arc<DeviceAdmission>, units: UnitSource) -> Result<Self, String> {
        let ids = nv_stx_net::proc_ids::current().map_err(|e| format!("process ids: {e:?}"))?;
        Ok(Self {
            admission,
            units,
            overflow_uid: ids.overflow,
        })
    }

    /// The supervised unit of the peer `uid` (module doc, "Peer → unit → role").
    ///
    /// # Errors
    /// [`Refusal::Unsupervised`].
    pub(crate) fn unit_for(&self, uid: u32) -> Result<SupervisedUnit, Refusal> {
        // an unmapped peer (the overflow uid) and root are never a service
        if uid == 0 || uid == self.overflow_uid {
            return Err(Refusal::Unsupervised);
        }
        self.units.unit_of(uid).ok_or(Refusal::Unsupervised)
    }

    /// Relays `r` for the service of `unit` (module doc, "Order" and "The answer is returned only if").
    ///
    /// # Errors
    /// [`Refusal`]; nothing is relayed for any refusal before the verifier session.
    pub(crate) async fn relay(
        &self,
        unit: SupervisedUnit,
        r: &ServiceAdmissionRequest,
    ) -> Result<ServiceAdmissionResponse, Refusal> {
        // SEAM-13 INV-ID-03: the role is the supervised unit's, never the request's; a request naming another is
        // refused, not overridden
        if r.role != u64::from(unit.role.code()) {
            return Err(Refusal::RoleMismatch);
        }
        if !r.qualifier.is_empty() {
            return Err(Refusal::Qualified);
        }
        // only the agent presents the card's device decision
        if !r.device_decision.is_empty() {
            return Err(Refusal::DeviceDecisionPresented);
        }
        let dev = self.admission.dev();
        // SEAM-13 INV-ID-17: a dev-* leaf is relayed only in Development, with the root and the agent identity
        let root = dev.dev_root().map_err(|_| Refusal::NotInDevelopment)?;
        let agent = dev
            .agent_identity()
            .map_err(|_| Refusal::NotInDevelopment)?;
        // SEAM-13 INV-ID-01: no service credential before a current device decision
        let asked_ms = self.admission.now_ms();
        let device = self
            .admission
            .current(asked_ms)
            .ok_or(Refusal::NoDeviceDecision)?;
        // SEAM-13 INV-ID-09: the whole relay ends by the relayed decision's usable end and within RELAY_DEADLINE, and
        // none starts with less than MIN_RELAY_WINDOW_MS of that window left; nothing extends the window
        let remaining_ms = device.usable_until_ms.saturating_sub(asked_ms);
        if remaining_ms < MIN_RELAY_WINDOW_MS {
            return Err(Refusal::DecisionEnded(
                "too little of its usable window is left to relay",
            ));
        }
        let deadline = RELAY_DEADLINE.min(Duration::from_millis(remaining_ms));
        let node = self.admission.card().node;
        // SEAM-13 INV-ID-08: the key's holder signed this request for this node, the unit's role and the device
        // decision presented; the issuer checks the proof again
        let spki = p256_spki(&r.service_key).ok_or(Refusal::KeyPossession)?;
        let msg = svc_pop_message(
            root.trust_domain(),
            &node,
            unit.role,
            &device.admission_id,
            r.config_generation,
        );
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &r.service_key)
            .verify(&msg, &r.pop)
            .map_err(|_| Refusal::KeyPossession)?;
        let client = agent_client(&agent).ok_or(Refusal::NotInDevelopment)?;
        let ask = Message::ServiceAdmission(ServiceAdmissionRequest {
            service_key: r.service_key.clone(),
            pop: r.pop.clone(),
            role: u64::from(unit.role.code()),
            qualifier: String::new(),
            device_decision: device.bytes.to_vec(),
            config_generation: r.config_generation,
        });
        // one deadline over the connect, the handshake, the request and the answer (the inner 10 s and 30 s bounds
        // stay, the earlier one wins)
        let end = tokio::time::Instant::now() + deadline;
        let exchange = async {
            let mut tls = self
                .admission
                .connect(&root, client)
                .await
                .map_err(unreachable)?;
            let answer = call(&mut tls, 1, &ask).await.map_err(unreachable)?;
            Ok::<_, Refusal>((tls, answer))
        };
        let (mut tls, answer) = match tokio::time::timeout_at(end, exchange).await {
            Ok(done) => done?,
            // cut at the decision's usable end: the window ended during the relay
            Err(_) if deadline < RELAY_DEADLINE => {
                return Err(Refusal::DecisionEnded(
                    "its usable window ended during the relay",
                ));
            }
            Err(_) => return Err(Refusal::Unreachable("the relay deadline")),
        };
        // the close is bounded by the same deadline; how it ends never changes what the answer's checks decide
        let _ = tokio::time::timeout_at(end, tls.shutdown()).await;
        // SEAM-13 INV-ID-09: on the agent's own clock, never the verifier's, an answer that arrives at or after the
        // relayed decision's usable end is dropped: nothing of it reaches the service
        let answered_ms = self.admission.now_ms();
        if answered_ms >= device.usable_until_ms {
            return Err(Refusal::DecisionEnded(
                "the answer arrived after the relayed decision's usable end",
            ));
        }
        // SEAM-13 INV-ID-01: the decision relayed must still be the card's current one when the answer is back; dropped
        // (expired, a disable, a root change) or replaced by another admission_id during the relay drops the answer
        match self.admission.current(answered_ms) {
            Some(now) if now.admission_id == device.admission_id => {}
            _ => {
                return Err(Refusal::DecisionEnded(
                    "it was dropped or replaced during the relay",
                ));
            }
        }
        let sd = match answer {
            Message::ServiceDecision(sd) => sd,
            Message::Refusal(x) => return Err(Refusal::Refused(x.code)),
            _ => return Err(Refusal::Unreachable("not a service decision")),
        };
        self.check_answer(&root, unit, &device, r.config_generation, &spki, &sd)?;
        // a disable or a re-entry during the relay discards the answer
        match dev.dev_root() {
            Ok(now_root) if now_root.fingerprint_sha256() == root.fingerprint_sha256() => {}
            _ => return Err(Refusal::NotInDevelopment),
        }
        Ok(sd)
    }

    /// The checks of the module doc's "The answer is returned only if".
    fn check_answer(
        &self,
        root: &DevRoot,
        unit: SupervisedUnit,
        device: &CurrentDecision,
        config_generation: u64,
        spki: &[u8],
        sd: &ServiceAdmissionResponse,
    ) -> Result<(), Refusal> {
        let card = self.admission.card();
        let node = card.node;
        let now_ms = self.admission.now_ms();
        let cluster = dev_cluster(&node)
            .map_err(|_| Refusal::Rejected(IdCode::TrustDomainMismatch, "the node's cluster"))?;
        let v = self.admission.verifier();
        let members = [MemberKey {
            member_id: v.member_id,
            public_key: &v.member_public_key,
        }];
        // SEAM-13 INV-ID-08: the service decision binds exactly the requested key; never a bearer token
        let ctx = VerifyContext {
            trust_domain: root.trust_domain(),
            cluster_id: *cluster.as_bytes(),
            audience: SERVICE_AUDIENCE,
            expected_kind: DecisionKind::Service,
            now_ms,
            member_keys: &members,
            require_production: false,
            is_revoked: &never_revoked,
            presented_spki_sha256: Some(spki_sha256(spki)),
        };
        let verified = verify_decision(&sd.decision, &ctx)
            .map_err(|e| Refusal::Rejected(e.code(), "the service decision"))?;
        let c = &verified.decision.common;
        let reject = |what| Refusal::Rejected(IdCode::RoleMismatch, what);
        if c.node_id != *node.as_bytes() {
            return Err(Refusal::Rejected(
                IdCode::DeviceAssociationMismatch,
                "a decision for another node",
            ));
        }
        if c.key_epoch != card.key_epoch {
            return Err(Refusal::Rejected(
                IdCode::DeviceAssociationMismatch,
                "a decision for another key epoch",
            ));
        }
        // SEAM-13 INV-ID-45: a development root's verifier answers a development decision only
        if c.mode != DecisionMode::Development {
            return Err(Refusal::Rejected(
                IdCode::TrustDomainMismatch,
                "not a development decision",
            ));
        }
        let terms = verified
            .decision
            .service
            .as_ref()
            .ok_or_else(|| reject("no service terms"))?;
        if terms.role != u64::from(unit.role.code()) || terms.qualifier.is_some() {
            return Err(reject("a decision for another role"));
        }
        if terms.device_decision.0 != device.admission_id {
            return Err(Refusal::Rejected(
                IdCode::AdmissionMissing,
                "a decision bound to another device decision",
            ));
        }
        if terms.config_generation != config_generation {
            return Err(reject("a decision for another configuration generation"));
        }
        // the leaf certifies exactly the requested key and names this node and the unit's role, under the card's root
        let chain: Vec<CertificateDer<'_>> = sd
            .chain
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        let chain_err = |what| Refusal::Rejected(IdCode::CertChainInvalid, what);
        let leaf = chain.first().ok_or_else(|| chain_err("no leaf"))?;
        if leaf_spki(leaf.as_ref()).as_deref() != Some(spki) {
            return Err(chain_err("a leaf for another key"));
        }
        let at = UnixTime::since_unix_epoch(Duration::from_millis(now_ms));
        let anchors = [root.certificate()];
        let mut uri = None;
        for usage in [LeafUsage::ServerAuth, LeafUsage::ClientAuth] {
            let vl = VerifiedLeaf::verify(&chain, &anchors, at, usage)
                .map_err(|e| Refusal::Rejected(e, "the leaf's chain"))?;
            uri = Some(vl.uri().clone());
        }
        let uri = uri.ok_or_else(|| chain_err("the leaf's chain"))?;
        if uri.trust_domain() != root.trust_domain()
            || uri.cluster() != cluster
            || uri.node() != node
            || uri.role() != unit.role
            || uri.qualifier().is_some()
        {
            return Err(chain_err("a leaf naming another identity"));
        }
        tracing::info!(
            f.unit = unit.unit,
            f.role = unit.role.code(),
            f.admission_id = hex(&c.admission_id).as_str(),
            f.device_admission_id = hex(&device.admission_id).as_str(),
            f.uri = %uri,
            "service admission: the development leaf was relayed to its supervised unit"
        );
        Ok(())
    }

    /// One accepted connection of a supervised peer (module doc, "Request").
    async fn connection(&self, s: UnixStream, unit: SupervisedUnit) {
        if s.set_nonblocking(true).is_err() {
            return;
        }
        let Ok(mut s) = tokio::net::UnixStream::from_std(s) else {
            return;
        };
        let (request_id, reply) =
            match tokio::time::timeout(REQUEST_DEADLINE, read_request(&mut s)).await {
                // over the deadline: closed, nothing rendered
                Err(_) => return,
                Ok(Err((id, refusal))) => (id, Err(refusal)),
                Ok(Ok((id, req))) => (id, self.relay(unit, &req).await),
            };
        let msg = match reply {
            Ok(sd) => Message::ServiceDecision(sd),
            Err(e) => {
                tracing::warn!(
                    f.unit = unit.unit,
                    f.role = unit.role.code(),
                    f.reason = %e,
                    code = e.code(),
                    "service admission: refused; nothing is returned to the service"
                );
                e.message()
            }
        };
        if let Ok(frame) = encode_frame(request_id, &msg) {
            let _ = tokio::time::timeout(WRITE_TIMEOUT, async {
                let _ = s.write_all(&frame).await;
                let _ = s.flush().await;
            })
            .await;
        }
        let _ = s.shutdown().await;
    }
}

fn unreachable(f: Failure) -> Refusal {
    match f {
        Failure::Unreachable(what) | Failure::Protocol(what) => Refusal::Unreachable(what),
        Failure::Refused(code) => Refusal::Refused(code),
        _ => Refusal::Unreachable("the verifier session"),
    }
}

/// One request frame: `Ok((request_id, request))`, or the request id (0 before a header) and the refusal.
async fn read_request(
    s: &mut tokio::net::UnixStream,
) -> Result<(u64, ServiceAdmissionRequest), (u64, Refusal)> {
    let malformed = |id| (id, Refusal::Malformed);
    let mut head = [0u8; HEADER_LEN];
    s.read_exact(&mut head).await.map_err(|_| malformed(0))?;
    let h = FrameHeader::decode(&head).map_err(|_| malformed(0))?;
    // the type and the bound before the body is read
    if h.frame_type != FrameType::ServiceAdmission || h.body_len > MAX_REQUEST_BODY {
        return Err(malformed(h.request_id));
    }
    let mut body = vec![0u8; usize::try_from(h.body_len).unwrap_or(0)];
    s.read_exact(&mut body)
        .await
        .map_err(|_| malformed(h.request_id))?;
    match decode_body(&h, &body) {
        Ok(Message::ServiceAdmission(r)) => Ok((h.request_id, r)),
        _ => Err(malformed(h.request_id)),
    }
}

/// The owed SEAM-12 row 0x0008 `agent.svcadmit.local`: `agent/svcadmit.sock`, mode 0660, group [`GROUP`].
pub(crate) fn spec() -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0008),
        name: "agent.svcadmit.local",
        service: ServiceKind::Agent,
        plane: NetworkPlane::Local,
        transport: ListenerTransport::UnixStream,
        default_port: None,
        default_socket: Some(SOCKET),
        socket_mode: Some(0o660),
        tls_policy: None,
        preauth: PreAuthClass::Local,
        enabled_when: EnableCondition::ProfileSelected("development-verifier"),
    }
}

/// Binds `<runtime_dir>/agent/svcadmit.sock` with group `gid` (the `agent/` directory must exist, be this process's
/// and be closed to group and other writes).
///
/// # Errors
/// `bind_unix`'s refusal.
pub(crate) fn bind(runtime_dir: &Path, gid: u32) -> Result<UnixListenerHandle, NetError> {
    // SEAM-12 INV-NET-05: the registry row's path and mode, through the binder
    bind_unix(
        &spec(),
        &BindPlan::Unix { path: SOCKET },
        runtime_dir,
        Some(gid),
    )
}

/// Writes `refusal` as one frame (request id 0: nothing was read) and closes, on the accepting thread.
fn refuse_now(mut s: UnixStream, refusal: &Refusal) {
    let _ = s.set_write_timeout(Some(WRITE_TIMEOUT));
    if let Ok(frame) = encode_frame(0, &refusal.message()) {
        let _ = s.write_all(&frame);
    }
    let _ = s.shutdown(std::net::Shutdown::Both);
}

/// Serves `l` on the calling thread until the process ends: each accepted peer is mapped to its unit here (an
/// unsupervised one is refused before anything is read), then relayed on `rt`, at most [`MAX_IN_FLIGHT`] at once.
pub(crate) fn serve(
    l: &UnixListenerHandle,
    relay: &Arc<ServiceAdmissionRelay>,
    rt: &tokio::runtime::Handle,
) {
    let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    loop {
        match l.accept() {
            Ok((stream, cred)) => dispatch(stream, &cred, relay, rt, &slots),
            Err(e) => {
                tracing::warn!(listener = "agent.svcadmit.local", error = ?e, "accept failed");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// One accepted connection on the accepting thread: the peer's unit from its sealed credential, or the refusal at
/// once; then the relay on `rt` under one of `slots`.
pub(crate) fn dispatch(
    stream: UnixStream,
    cred: &PeerCred,
    relay: &Arc<ServiceAdmissionRelay>,
    rt: &tokio::runtime::Handle,
    slots: &Arc<Semaphore>,
) {
    // SEAM-12 INV-NET-39: the peer is the kernel's SO_PEERCRED of this connection, sealed at accept, never a field
    let uid = cred.uid();
    let unit = match relay.unit_for(uid) {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(
                f.peer_uid = uid,
                f.peer_pid = cred.pid(),
                code = e.code(),
                "agent.svcadmit.local: the peer is not a supervised unit; refused before its request"
            );
            refuse_now(stream, &e);
            return;
        }
    };
    let Ok(permit) = Arc::clone(slots).try_acquire_owned() else {
        refuse_now(stream, &Refusal::Busy);
        return;
    };
    let relay = Arc::clone(relay);
    rt.spawn(async move {
        relay.connection(stream, unit).await;
        drop(permit);
    });
}

/// Starts the relay's listener on its own thread (module doc, "Socket"), relaying on the current runtime. `None`
/// (logged) when the group, the process ids or the bind are unavailable: no service admission is relayed.
pub(crate) fn start(runtime_dir: &Path, admission: Arc<DeviceAdmission>) -> Option<PathBuf> {
    let gid = match read_group_gid(GROUP) {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(
                error = ?e,
                group = GROUP,
                "agent.svcadmit.local: the socket's group is unavailable; no service admission is relayed"
            );
            return None;
        }
    };
    let relay = match ServiceAdmissionRelay::new(
        admission,
        UnitSource::Passwd(PathBuf::from(PASSWD)),
    ) {
        Ok(r) => Arc::new(r),
        Err(e) => {
            tracing::warn!(error = %e, "agent.svcadmit.local: no relay; no service admission is relayed");
            return None;
        }
    };
    let l = match bind(runtime_dir, gid) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = ?e, "agent.svcadmit.local cannot bind; no service admission is relayed");
            return None;
        }
    };
    let path = l.path().to_path_buf();
    let rt = tokio::runtime::Handle::current();
    let spawned = std::thread::Builder::new()
        .name("nvstx-svcadmit-local".to_owned())
        .spawn(move || serve(&l, &relay, &rt));
    match spawned {
        Ok(_) => {
            tracing::info!(
                f.socket = %path.display(),
                "agent.svcadmit.local: relaying service admissions for the supervised units"
            );
            Some(path)
        }
        Err(e) => {
            tracing::warn!(error = %e, "agent.svcadmit.local: the serving thread did not start");
            let _ = std::fs::remove_file(&path);
            None
        }
    }
}
