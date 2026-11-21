//! Local development-leaf issuance over `agent.svcadmit.local` (WP-D3-17 B3; operator ruling q74 (c), 9 November
//! 2026: the development identity root's private key stays on the card, so a supervised service's development leaf is
//! issued here, by the agent, from the root it already holds, never by a host verifier). **Code first; the SEAM-17
//! (local socket and messages), SEAM-13 (issuance path, codes) and SEAM-12 (row 0x0008) rows are owed.**
//!
//! * **Socket** (`agent.svcadmit.local`; owed SEAM-12 row 0x0008, SEAM-19 §3.9 line). `<runtime_dir>/agent/svcadmit.sock`,
//!   owner `nvstx-agent`, group [`GROUP`], mode 0660, bound through `nv_stx_net::bind::bind_unix` (the socket, path,
//!   mode and group of the closed #1511, so #1520's packaging fits unchanged). It is bound only when the development
//!   state machine is open, an account of a [`SUPERVISED_UNITS`] unit or (S4.18 F1 R10a) of an [`ADMISSION_UNITS`]
//!   unit (storage, lb) is installed (with neither, an empty core binds nothing more, SEAM-12 INV-NET-04) and the group
//!   exists with the agent as a member; otherwise it is absent (logged). It does not
//!   follow the mode (SEAM-12 INV-NET-20): outside `Development` every request is refused.
//! * **Peer → unit → role** (fail closed, ported from #1511). The uid is the sealed `PeerCred` of the accepted
//!   connection (SEAM-12 INV-NET-39), never a request field. It must be exactly one `/etc/passwd` account, that account
//!   the account of exactly one unit of [`SUPERVISED_UNITS`] (SEAM-19 §3.2/§3.4: `nv-stx-kms.service` runs as
//!   `nvstx-kms`), and the unit's role one of [`ISSUABLE_ROLES`]. uid 0, the kernel's overflow uid (an unmapped peer)
//!   and every other uid are refused on the accepting thread with one [`Kind::Refusal`] frame, before any byte of the
//!   peer is read. The leaf's role is always the unit's: a request may name a role only to confirm it. **Probe branch**
//!   (S4.18 F1 R10a; SEAM-13 OK nv-stx7, 21 November 2026, conditions 1-5): a peer that is no issuable unit, that the
//!   service-admission branch does not take (no admission source), and whose uid maps the same way to an
//!   [`ADMISSION_UNITS`] unit (storage, lb) is served on its own thread under the same slots cap and deadline: exactly
//!   one frame is read; a canonical [`Kind::NonceRequest`] is answered [`Kind::Nonce`] in `Development` with the root
//!   `Ready` (else the root's refusal, `ID_DEVELOPMENT_MODE_FORBIDDEN` outside `Development`), any other frame is
//!   refused as the accept refused it before (`RoleNotIssuable`), and the connection closes. Its nonce is fresh CSPRNG
//!   bytes, never the root's outstanding nonce and never stored, so nothing can redeem it; no leaf is ever issued.
//! * **Exchange** (one connection, two requests, then closed; the frame and message codec is
//!   `nv_stx_identity::svcadmit`, shared with the services). Every frame is an 8-byte header (`"NVSA"`, version 1,
//!   [`Kind`], body length u16 big-endian) and one canonical protobuf body (it must re-encode to the same bytes); a
//!   request body is at most [`MAX_REQUEST_BODY`] bytes and the header is checked before the body is read. Both
//!   requests must arrive within [`EXCHANGE_DEADLINE`] of accept; a reply's write is bounded by [`WRITE_TIMEOUT`].
//!   1. [`Kind::NonceRequest`] (empty body). The agent answers [`Kind::Nonce`] with `DevRoot::nonce()` (32 bytes),
//!      held for this connection only, the root's trust domain and this node's `NodeId` text (so the service builds
//!      its proof from the reply alone).
//!   2. [`Kind::IssueRequest`]: the service's uncompressed P-256 point (65 bytes), its ECDSA P-256 SHA-256 ASN.1 DER
//!      proof over `dev_root::pop_message(trust domain, this node, the unit's role token, the nonce)`, and optionally
//!      the SEAM-02 role code (0: none; any other value must equal the unit's role). The agent calls
//!      `DevRoot::issue` (which spends the nonce whatever follows and checks the proof again) and answers
//!      [`Kind::Issued`]: the leaf and the development root certificate, DER, nothing else.
//!
//!   Any refusal is one [`Kind::Refusal`] frame carrying a registered SEAM-20 code name ([`Refusal::code`], one of
//!   `svcadmit::RefusalCode`), then the
//!   connection closes; a deadline or a broken stream closes it with nothing rendered.
//! * **Only in `Development` with the root `Ready`** ([`DevMode::dev_root`], SEAM-13 INV-ID-17), at both requests. The
//!   root that answers the issue must be the one that drew the nonce, and still the node's root when the leaf is
//!   ready; otherwise the leaf is dropped. The root's private key never leaves its store (every signature is the store's,
//!   INV-ID-14); only certificates are returned.
//! * **Time** is the development state machine's clock (its start's wall origin and the monotonic clock), the same one
//!   that created the root; the agent has no SEAM-06 trusted time yet.
//!
//! Out of slice: the role supervisor itself (WP-D3-14 task 0), the per-launch instance token (SEAM-19 §3.7), a cgroup
//! check of the peer's pid, qualified roles (`plugin-worker/q/<package>`: the development root issues no qualifier yet),
//! service decisions (the development root makes none) and the production path.
// The exchange reads untrusted peer bytes: no panic, truncation or overflow (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::fmt;
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevRoot, DevRootError, NONCE_LEN};
use nv_stx_identity::svcadmit::{
    AdmissionParamsRequest, HEADER_LEN, IssueReply, IssueRequest, Kind, MAX_REQUEST_BODY,
    NonceReply, NonceRequest, ReadError, RefusalCode, ServiceDecisionReply, ServicePop,
    decode_canonical, encode_frame, parse_header,
};
#[cfg(test)]
use nv_stx_identity::svcadmit::{MAX_REPLY_BODY, RefusalBody, VERSION};
use nv_stx_net::bind::{BindPlan, PeerCred, UnixListenerHandle, bind_unix, read_group_gid};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use nv_stx_types::topology::DeploymentRole;

use crate::accounts::PasswdEntry;
use crate::attest::service::{HOSTED_ROLES, ServiceDecisions};
use crate::devmode::{DevMode, RootRefusal};

#[cfg(test)]
mod tests;

/// The socket under the runtime directory (owed SEAM-12 row 0x0008, SEAM-19 §3.9).
pub(crate) const SOCKET: &str = "agent/svcadmit.sock";
/// The socket's group: the supervised services' accounts and `nvstx-agent` are its members (#1520; owed SEAM-19 §3.4).
pub(crate) const GROUP: &str = "nvstx-svcadmit";
/// Where the supervised units' accounts are looked up.
pub(crate) const PASSWD: &str = "/etc/passwd";
/// The largest `/etc/passwd` read.
const MAX_PASSWD_BYTES: u64 = 4 << 20;
/// Both requests must arrive within this time of accept.
pub(crate) const EXCHANGE_DEADLINE: Duration = Duration::from_secs(10);
/// How long a reply may take to write.
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Connections served at once; beyond it a supervised peer is refused ([`Refusal::Busy`]) at accept.
pub(crate) const MAX_IN_FLIGHT: usize = 4;

/// The roles a supervised unit may be issued a leaf for here: a subset of `DEV_ROOT_ROLES` (the test
/// `the_issuable_roles_are_dev_root_roles_and_never_the_agents` holds it there). Never `Agent` (the agent's own leaf
/// is issued at mode entry, never to a peer) and never `Verifier`. A new role is a row here and in
/// [`SUPERVISED_UNITS`] together.
pub(crate) const ISSUABLE_ROLES: [ServiceRole; 1] = [ServiceRole::Kms];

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

/// The units whose services may ask for a development leaf (SEAM-19 §3.2 process catalogue, §3.4 accounts). First:
/// the development KMS (WP-D3-17 B3). TiKV and PD share `nvstx-tikv` (§3.4), so neither can be told apart by uid and
/// neither is listed; [`unit_of_uid`] refuses any uid two units would share.
pub(crate) const SUPERVISED_UNITS: [SupervisedUnit; 1] = [SupervisedUnit {
    unit: "nv-stx-kms.service",
    account: "nvstx-kms",
    role: ServiceRole::Kms,
}];

/// The units whose services fetch their service decision here (WP-D3-17 L2a, the `AdmissionParams`/`ServicePop`
/// exchange; SEAM-19 §3.2 process catalogue, §3.4 accounts): the roles of `crate::attest::service::HOSTED_ROLES`. A
/// separate table from [`SUPERVISED_UNITS`]: such a peer is never issued a development leaf here.
pub(crate) const ADMISSION_UNITS: [SupervisedUnit; 2] = [
    SupervisedUnit {
        unit: "nv-stx-storage.service",
        account: "nvstx-storage",
        role: ServiceRole::Storage,
    },
    SupervisedUnit {
        unit: "nv-stx-lb.service",
        account: "nvstx-lb",
        role: ServiceRole::Lb,
    },
];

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
    fn entries(path: &Path) -> Option<Vec<PasswdEntry>> {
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
        crate::accounts::parse_passwd(&text).ok()
    }

    fn unit_of(&self, uid: u32) -> Option<SupervisedUnit> {
        self.unit_in(uid, &SUPERVISED_UNITS)
    }

    /// The unit of `table` `uid` runs (a test's fixed map ignores `table`).
    fn unit_in(&self, uid: u32, table: &[SupervisedUnit]) -> Option<SupervisedUnit> {
        match self {
            UnitSource::Passwd(path) => unit_of_uid(&Self::entries(path)?, table, uid),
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

    /// Whether the account of the [`SUPERVISED_UNITS`] unit of `role` is installed in the passwd file.
    pub(crate) fn role_installed(&self, role: ServiceRole) -> bool {
        self.installed_in(&SUPERVISED_UNITS, role)
    }

    /// Whether the account of the `table` unit of `role` is installed in the passwd file (the storage launch reads
    /// [`ADMISSION_UNITS`]' storage row: the helper's `role_eligible` account); a test's fixed map ignores `table`.
    pub(crate) fn installed_in(&self, table: &[SupervisedUnit], role: ServiceRole) -> bool {
        match self {
            UnitSource::Passwd(path) => Self::entries(path).is_some_and(|entries| {
                table
                    .iter()
                    .filter(|u| u.role == role)
                    .any(|u| entries.iter().any(|e| e.name == u.account))
            }),
            #[cfg(test)]
            UnitSource::Fixed(map) => map.iter().any(|(_, u)| u.role == role),
        }
    }

    /// Whether any [`SUPERVISED_UNITS`] account is installed (the socket's enabling condition).
    fn any_installed(&self) -> bool {
        self.any_in(&SUPERVISED_UNITS)
    }

    /// Whether any account of `table` is installed (a test's fixed map ignores `table`).
    fn any_in(&self, table: &[SupervisedUnit]) -> bool {
        match self {
            UnitSource::Passwd(path) => Self::entries(path).is_some_and(|entries| {
                table
                    .iter()
                    .any(|u| entries.iter().any(|e| e.name == u.account))
            }),
            #[cfg(test)]
            UnitSource::Fixed(map) => !map.is_empty(),
        }
    }
}

/// Fills `buf` from `s` by `deadline` (each read's timeout is the time left, so a slow peer cannot stretch it).
fn read_full(s: &mut UnixStream, buf: &mut [u8], deadline: Instant) -> Result<(), ReadError> {
    let mut at = 0usize;
    while at < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            return Err(ReadError::Closed);
        }
        let Some(rest) = buf.get_mut(at..) else {
            return Err(ReadError::Closed);
        };
        match s.read(rest) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(n) => at = at.saturating_add(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(ReadError::Closed),
        }
    }
    Ok(())
}

/// Reads one frame of a kind in `accept` with a body of at most `max_body`, by `deadline`: the header is checked before
/// the body is read (`svcadmit::parse_header`); the caller decodes the body with `svcadmit::decode_canonical`.
pub(crate) fn read_frame(
    s: &mut UnixStream,
    deadline: Instant,
    accept: &[Kind],
    max_body: u16,
) -> Result<(Kind, Vec<u8>), ReadError> {
    let mut head = [0u8; HEADER_LEN];
    read_full(s, &mut head, deadline)?;
    let (kind, len) = parse_header(head, accept, max_body)?;
    let mut body = vec![0u8; usize::from(len)];
    read_full(s, &mut body, deadline)?;
    Ok((kind, body))
}

/// Why a request was refused; the service reads [`Refusal::code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The peer uid is not exactly one supervised unit's (or is uid 0, or unmapped).
    Unsupervised,
    /// The peer's unit runs a role this endpoint never issues (the agent's own, for one).
    RoleNotIssuable,
    /// [`MAX_IN_FLIGHT`] connections are being served.
    Busy,
    /// Not the expected frame, or a field out of its bounds.
    Malformed,
    /// The request names another role than the peer's unit.
    RoleMismatch,
    /// The node is not in `Development`.
    NotInDevelopment,
    /// In `Development`, but the root is missing or damaged.
    RootUnavailable,
    /// The nonce is not this root's outstanding one (spent, evicted, or the root changed since it was drawn).
    NonceUnknown,
    /// The key is not a P-256 point, or the proof does not verify over the nonce, node and role.
    KeyPossession,
    /// The root has expired.
    RootExpired,
    /// The issuer failed (certificate, key store, CSPRNG).
    Internal,
}

impl Refusal {
    /// The wire refusal code (`svcadmit::RefusalCode`; registered SEAM-20 codes, reused; their SEAM-13/SEAM-17 rows are
    /// owed).
    pub(crate) fn wire(self) -> RefusalCode {
        match self {
            Refusal::Unsupervised | Refusal::RoleNotIssuable | Refusal::RoleMismatch => {
                RefusalCode::RoleMismatch
            }
            Refusal::Busy => RefusalCode::Overloaded,
            Refusal::Malformed => RefusalCode::Malformed,
            Refusal::NotInDevelopment => RefusalCode::DevelopmentModeForbidden,
            Refusal::RootUnavailable => RefusalCode::DependencyUnavailable,
            Refusal::NonceUnknown => RefusalCode::NonceMismatch,
            Refusal::KeyPossession => RefusalCode::KeyPossessionFailed,
            Refusal::RootExpired => RefusalCode::CertExpired,
            Refusal::Internal => RefusalCode::Internal,
        }
    }

    /// The registered SEAM-20 code name the service reads.
    pub(crate) fn code(self) -> &'static str {
        self.wire().as_str()
    }

    fn of_root(r: RootRefusal) -> Refusal {
        match r {
            RootRefusal::NotInDevelopment => Refusal::NotInDevelopment,
            RootRefusal::Fault(_) => Refusal::RootUnavailable,
        }
    }

    fn of_issue(e: &DevRootError) -> Refusal {
        match e {
            DevRootError::RoleNotAllowed(_) => Refusal::RoleNotIssuable,
            DevRootError::KeyFormat | DevRootError::KeyNotOnCurve | DevRootError::PopInvalid => {
                Refusal::KeyPossession
            }
            DevRootError::NonceUnknown => Refusal::NonceUnknown,
            DevRootError::RootExpired => Refusal::RootExpired,
            _ => Refusal::Internal,
        }
    }

    /// The refusal frame.
    pub(crate) fn frame(self) -> Option<Vec<u8>> {
        self.wire().frame()
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refusal::Unsupervised => "the peer is not a supervised unit",
            Refusal::RoleNotIssuable => "the peer's unit runs a role this endpoint never issues",
            Refusal::Busy => "too many connections in flight",
            Refusal::Malformed => "not the expected well-formed request",
            Refusal::RoleMismatch => "the request names another role than the unit's",
            Refusal::NotInDevelopment => "the node is not in development mode",
            Refusal::RootUnavailable => "the development root is missing or damaged",
            Refusal::NonceUnknown => "the nonce is not the root's outstanding one",
            Refusal::KeyPossession => "the key or its proof of possession is invalid",
            Refusal::RootExpired => "the development root has expired",
            Refusal::Internal => "the issuer failed",
        })
    }
}

/// The local issuer (module doc).
pub(crate) struct LocalIssuer {
    dev: Arc<DevMode>,
    node: NodeId,
    units: UnitSource,
    /// The kernel's overflow uid: what `SO_PEERCRED` reports for a peer whose uid is not mapped here.
    overflow_uid: u32,
    /// WP-D3-17 L2a: the [`ADMISSION_UNITS`] peers and the decisions they fetch; `None` serves no service decision.
    admission: Option<(UnitSource, Arc<ServiceDecisions>)>,
}

impl fmt::Debug for LocalIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalIssuer")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl LocalIssuer {
    /// The issuer of `node`'s development leaves from `dev`'s root, with peers mapped through `units`.
    ///
    /// # Errors
    /// The process's ids cannot be read (`nv_stx_net::proc_ids`): no issuer, so no listener.
    pub(crate) fn new(dev: Arc<DevMode>, node: NodeId, units: UnitSource) -> Result<Self, String> {
        let ids = nv_stx_net::proc_ids::current().map_err(|e| format!("process ids: {e:?}"))?;
        Ok(Self {
            dev,
            node,
            units,
            overflow_uid: ids.overflow,
            admission: None,
        })
    }

    /// This issuer also serving the hosted roles' service decisions (WP-D3-17 L2a) to the peers `units` maps.
    pub(crate) fn with_admission(mut self, units: UnitSource, d: Arc<ServiceDecisions>) -> Self {
        self.admission = Some((units, d));
        self
    }

    /// The [`ADMISSION_UNITS`] unit of the peer `uid`, or `None` (root and the overflow uid never).
    pub(crate) fn admission_unit(&self, uid: u32) -> Option<SupervisedUnit> {
        if uid == 0 || uid == self.overflow_uid {
            return None;
        }
        let (units, _) = self.admission.as_ref()?;
        units
            .unit_in(uid, &ADMISSION_UNITS)
            .filter(|u| HOSTED_ROLES.contains(&u.role))
    }

    /// The service-admission exchange (module doc of `nv_stx_identity::svcadmit`), the reply of the step that ended it,
    /// or `None` to close silently.
    fn admission_exchange(
        &self,
        s: &mut UnixStream,
        unit: SupervisedUnit,
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        let refuse = |c: RefusalCode| {
            tracing::debug!(
                f.unit = unit.unit,
                f.role = unit.role.code(),
                code = c.as_str(),
                "agent.svcadmit.local: no service decision served"
            );
            c.frame()
        };
        let (_, decisions) = self.admission.as_ref()?;
        match read_frame(
            s,
            deadline,
            &[Kind::AdmissionParamsRequest],
            MAX_REQUEST_BODY,
        ) {
            Ok((_, body)) if decode_canonical::<AdmissionParamsRequest>(&body).is_some() => {}
            Ok(_) | Err(ReadError::Malformed) => return refuse(RefusalCode::Malformed),
            Err(ReadError::Closed) => return None,
        }
        // SEAM-13 INV-ID-17: a development service decision is served only in Development, with the root Ready
        if let Err(r) = self.dev.dev_root() {
            return refuse(Refusal::of_root(r).wire());
        }
        let params = match decisions.params() {
            Ok(p) => p,
            Err(c) => return refuse(c),
        };
        write_reply(s, &encode_frame(Kind::AdmissionParams, &params)?).ok()?;
        let pop = match read_frame(s, deadline, &[Kind::ServicePop], MAX_REQUEST_BODY) {
            Ok((_, body)) => match decode_canonical::<ServicePop>(&body) {
                Some(p) => p,
                None => return refuse(RefusalCode::Malformed),
            },
            Err(ReadError::Malformed) => return refuse(RefusalCode::Malformed),
            Err(ReadError::Closed) => return None,
        };
        // SEAM-13 INV-ID-17: checked at both requests, as the leaf exchange is (L2a review M4): a disable between the
        // parameters and the offer refuses the offer, which never reaches the loop
        if let Err(r) = self.dev.dev_root() {
            return refuse(Refusal::of_root(r).wire());
        }
        // SEAM-13 INV-ID-14: only the role's public key and proof reach the agent; its private key never does
        match decisions.offer(unit.role, &pop) {
            Ok(decision) => encode_frame(Kind::ServiceDecision, &ServiceDecisionReply { decision }),
            Err(c) => refuse(c),
        }
    }

    /// One accepted connection of a service-admission peer.
    pub(crate) fn admission_connection(&self, mut s: UnixStream, unit: SupervisedUnit) {
        let deadline = Instant::now()
            .checked_add(EXCHANGE_DEADLINE)
            .unwrap_or_else(Instant::now);
        if let Some(reply) = self.admission_exchange(&mut s, unit, deadline) {
            let _ = write_reply(&mut s, &reply);
        }
        let _ = s.shutdown(std::net::Shutdown::Both);
    }

    /// S4.18 F1 R10a (SEAM-13 OK nv-stx7, 21 November 2026, conditions 1-5): the unit of a probe-only peer `uid`, from
    /// its sealed credential: an [`ADMISSION_UNITS`] unit (storage, lb) the peer map gives, whose role is not in
    /// [`ISSUABLE_ROLES`]; `None` for root, the overflow uid and every other uid (module doc, "Peer → unit → role").
    pub(crate) fn probe_unit(&self, uid: u32) -> Option<SupervisedUnit> {
        if uid == 0 || uid == self.overflow_uid {
            return None;
        }
        // SEAM-13 INV-ID-03: the role is the unit's, never a message field; a probe-only unit is never issuable
        self.units
            .unit_in(uid, &ADMISSION_UNITS)
            .filter(|u| ADMISSION_UNITS.contains(u) && !ISSUABLE_ROLES.contains(&u.role))
    }

    /// S4.18 F1 R10a: the probe exchange of a probe-only peer, the reply that ends it, or `None` to close silently.
    /// Exactly one frame is read, and it must be a canonical [`Kind::NonceRequest`]: any other first frame
    /// ([`Kind::IssueRequest`] included) is refused [`Refusal::RoleNotIssuable`], as the accept refused it before, and
    /// nothing is ever issued. In `Development` with the root `Ready` the answer is a [`Kind::Nonce`] (a fresh probe
    /// nonce, the root's trust domain and this node); otherwise the root's refusal (`ID_DEVELOPMENT_MODE_FORBIDDEN`
    /// outside `Development`). Either way the connection then closes and no state changes.
    fn probe_exchange(
        &self,
        s: &mut UnixStream,
        unit: SupervisedUnit,
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        let refuse = |r: Refusal| {
            tracing::warn!(
                f.unit = unit.unit,
                f.role = unit.role.code(),
                f.reason = %r,
                code = r.code(),
                "agent.svcadmit.local: development probe refused; nothing is issued"
            );
            r.frame()
        };
        match read_frame(s, deadline, &[Kind::NonceRequest], MAX_REQUEST_BODY) {
            Ok((_, body)) if decode_canonical::<NonceRequest>(&body).is_some() => {}
            Ok(_) | Err(ReadError::Malformed) => return refuse(Refusal::RoleNotIssuable),
            Err(ReadError::Closed) => return None,
        }
        // SEAM-13 INV-ID-17: a development answer only in Development, with the root Ready
        let root = match self.dev.dev_root() {
            Ok(r) => r,
            Err(r) => return refuse(Refusal::of_root(r)),
        };
        // SEAM-13 INV-ID-06: the probe nonce is NOT drawn from DevRoot::nonce(): 32 fresh CSPRNG bytes, never stored, so
        // it is in no outstanding-nonce table and no IssueRequest (the prober's own or the KMS unit's) can redeem it, and
        // a storage or lb probe loop can neither evict nor starve the KMS unit's outstanding nonce
        let mut nonce = [0u8; NONCE_LEN];
        if aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut nonce)
            .is_err()
        {
            return refuse(Refusal::Internal);
        }
        tracing::debug!(
            f.unit = unit.unit,
            f.role = unit.role.code(),
            "agent.svcadmit.local: development probe answered (a nonce no request can redeem)"
        );
        encode_frame(
            Kind::Nonce,
            &NonceReply::new(&nonce, root.trust_domain(), &self.node),
        )
    }

    /// S4.18 F1 R10a: one accepted connection of a probe-only peer (under the same deadline as every exchange).
    pub(crate) fn probe_connection(&self, mut s: UnixStream, unit: SupervisedUnit) {
        let deadline = Instant::now()
            .checked_add(EXCHANGE_DEADLINE)
            .unwrap_or_else(Instant::now);
        if let Some(reply) = self.probe_exchange(&mut s, unit, deadline) {
            let _ = write_reply(&mut s, &reply);
        }
        let _ = s.shutdown(std::net::Shutdown::Both);
    }

    /// The supervised unit of the peer `uid` (module doc, "Peer → unit → role").
    ///
    /// # Errors
    /// [`Refusal::Unsupervised`]; [`Refusal::RoleNotIssuable`] for a unit whose role is not in [`ISSUABLE_ROLES`].
    pub(crate) fn unit_for(&self, uid: u32) -> Result<SupervisedUnit, Refusal> {
        // an unmapped peer (the overflow uid) and root are never a service
        if uid == 0 || uid == self.overflow_uid {
            return Err(Refusal::Unsupervised);
        }
        let unit = self.units.unit_of(uid).ok_or(Refusal::Unsupervised)?;
        // SEAM-13 INV-ID-03: the agent's own leaf (and any role outside the list) is never issued to a peer
        if !ISSUABLE_ROLES.contains(&unit.role) {
            return Err(Refusal::RoleNotIssuable);
        }
        Ok(unit)
    }

    /// Step 1: the held root and a fresh nonce of it.
    ///
    /// # Errors
    /// [`Refusal::NotInDevelopment`], [`Refusal::RootUnavailable`], [`Refusal::Internal`] (CSPRNG).
    pub(crate) fn nonce(&self) -> Result<(Arc<DevRoot>, [u8; NONCE_LEN]), Refusal> {
        // SEAM-13 INV-ID-17: a dev-* leaf is issued only in Development, with its root Ready
        let root = self.dev.dev_root().map_err(Refusal::of_root)?;
        let nonce = root.nonce().map_err(|_| Refusal::Internal)?;
        Ok((root, nonce))
    }

    /// Whether `root` is still the node's development root.
    fn still_held(&self, root: &DevRoot) -> Result<(), Refusal> {
        let now = self.dev.dev_root().map_err(Refusal::of_root)?;
        if now.fingerprint_sha256() != root.fingerprint_sha256() {
            // a disable and a re-entry since the nonce: the new root never drew it
            return Err(Refusal::NonceUnknown);
        }
        Ok(())
    }

    /// Step 2: the leaf chain for `unit`'s service, from `root` and the `nonce` it drew on this connection.
    ///
    /// # Errors
    /// [`Refusal`]; the nonce is spent by any request that reaches the issuer.
    pub(crate) fn issue(
        &self,
        unit: SupervisedUnit,
        root: &DevRoot,
        nonce: &[u8; NONCE_LEN],
        r: &IssueRequest,
    ) -> Result<Vec<Vec<u8>>, Refusal> {
        // SEAM-13 INV-ID-03: the role is the supervised unit's, never the request's; a request naming another is
        // refused, not overridden
        if r.role != 0 && r.role != u32::from(unit.role.code()) {
            return Err(Refusal::RoleMismatch);
        }
        if !ISSUABLE_ROLES.contains(&unit.role) {
            return Err(Refusal::RoleNotIssuable);
        }
        if !r.shape_ok() {
            return Err(Refusal::Malformed);
        }
        // SEAM-13 INV-ID-17: still Development, and still the root that drew the nonce
        self.still_held(root)?;
        // SEAM-13 INV-ID-08: the issuer spends the nonce and checks the proof over this node, the unit's role and the
        // nonce; the leaf's identity comes from (node, unit role) alone
        let leaf = root
            .issue(
                &r.public_key,
                &r.pop,
                &self.node,
                unit.role,
                nonce,
                IssueTime(self.dev.now_s()),
            )
            .map_err(|e| Refusal::of_issue(&e))?;
        // a disable or a re-entry while the leaf was built drops it
        self.still_held(root)?;
        tracing::info!(
            f.unit = unit.unit,
            f.role = unit.role.code(),
            f.uri = leaf.uri.as_str(),
            f.not_after = leaf.not_after,
            f.root_sha256 = root.fingerprint_hex().as_str(),
            "agent.svcadmit.local: a development leaf was issued to its supervised unit (SEAM-13 OD-ID-17)"
        );
        // SEAM-13 INV-ID-14: certificates only; the root key never leaves its store
        Ok(vec![
            leaf.cert_der.as_ref().to_vec(),
            root.certificate().as_ref().to_vec(),
        ])
    }

    /// The two-request exchange (module doc), the reply of the step that ended it, or `None` to close silently.
    fn exchange(
        &self,
        s: &mut UnixStream,
        unit: SupervisedUnit,
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        let refuse = |r: Refusal| {
            tracing::warn!(
                f.unit = unit.unit,
                f.role = unit.role.code(),
                f.reason = %r,
                code = r.code(),
                "agent.svcadmit.local: refused; nothing is issued"
            );
            r.frame()
        };
        match read_frame(s, deadline, &[Kind::NonceRequest], MAX_REQUEST_BODY) {
            Ok((_, body)) if decode_canonical::<NonceRequest>(&body).is_some() => {}
            Ok(_) | Err(ReadError::Malformed) => return refuse(Refusal::Malformed),
            Err(ReadError::Closed) => return None,
        }
        let (root, nonce) = match self.nonce() {
            Ok(x) => x,
            Err(r) => return refuse(r),
        };
        // the root's trust domain and this node: what the service's proof (and its check of the leaf) names
        let reply = encode_frame(
            Kind::Nonce,
            &NonceReply::new(&nonce, root.trust_domain(), &self.node),
        )?;
        write_reply(s, &reply).ok()?;
        let req = match read_frame(s, deadline, &[Kind::IssueRequest], MAX_REQUEST_BODY) {
            Ok((_, body)) => match decode_canonical::<IssueRequest>(&body) {
                Some(r) => r,
                None => return refuse(Refusal::Malformed),
            },
            Err(ReadError::Malformed) => return refuse(Refusal::Malformed),
            Err(ReadError::Closed) => return None,
        };
        match self.issue(unit, &root, &nonce, &req) {
            Ok(chain) => encode_frame(Kind::Issued, &IssueReply { chain }),
            Err(r) => refuse(r),
        }
    }

    /// One accepted connection of a supervised peer.
    pub(crate) fn connection(&self, mut s: UnixStream, unit: SupervisedUnit) {
        let deadline = Instant::now()
            .checked_add(EXCHANGE_DEADLINE)
            .unwrap_or_else(Instant::now);
        if let Some(reply) = self.exchange(&mut s, unit, deadline) {
            let _ = write_reply(&mut s, &reply);
        }
        let _ = s.shutdown(std::net::Shutdown::Both);
    }
}

/// Writes one frame within [`WRITE_TIMEOUT`].
fn write_reply(s: &mut UnixStream, frame: &[u8]) -> std::io::Result<()> {
    s.set_write_timeout(Some(WRITE_TIMEOUT))?;
    s.write_all(frame)?;
    s.flush()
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
        enabled_when: EnableCondition::RoleAssigned(DeploymentRole::Kms),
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

/// Writes `refusal` as one frame and closes, on the accepting thread, before anything of the peer is read.
fn refuse_now(mut s: UnixStream, refusal: Refusal) {
    if let Some(frame) = refusal.frame() {
        let _ = write_reply(&mut s, &frame);
    }
    let _ = s.shutdown(std::net::Shutdown::Both);
}

/// Releases one in-flight slot when dropped.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(slots: &Arc<AtomicUsize>) -> Option<Slot> {
        slots
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_IN_FLIGHT).then(|| n.saturating_add(1))
            })
            .ok()
            .map(|_| Slot(Arc::clone(slots)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let _ = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_sub(1))
            });
    }
}

/// One accepted connection on the accepting thread: the peer's unit from its sealed credential, or the refusal at
/// once; then the exchange on its own thread under one of `slots`. Returns the serving thread, if one started.
pub(crate) fn dispatch(
    stream: UnixStream,
    cred: &PeerCred,
    issuer: &Arc<LocalIssuer>,
    slots: &Arc<AtomicUsize>,
) -> Option<std::thread::JoinHandle<()>> {
    // SEAM-12 INV-NET-39: the peer is the kernel's SO_PEERCRED of this connection, sealed at accept, never a field
    let uid = cred.uid();
    // WP-D3-17 L2a: a hosted role's unit fetches its service decision (never a development leaf)
    if issuer.unit_for(uid).is_err()
        && let Some(unit) = issuer.admission_unit(uid)
    {
        let Some(slot) = Slot::take(slots) else {
            refuse_now(stream, Refusal::Busy);
            return None;
        };
        let issuer = Arc::clone(issuer);
        return std::thread::Builder::new()
            .name("nvstx-svcadmit-conn".to_owned())
            .spawn(move || {
                issuer.admission_connection(stream, unit);
                drop(slot);
            })
            .map_err(|e| {
                tracing::warn!(error = %e, "agent.svcadmit.local: the connection thread did not start");
            })
            .ok();
    }
    // S4.18 F1 R10a (SEAM-13 OK nv-stx7, 21 November 2026): a probe-only unit (storage, lb) with no admission source
    // reads one frame on its own thread under the slots cap; only a NonceRequest is answered, never a leaf
    if issuer.unit_for(uid).is_err()
        && let Some(unit) = issuer.probe_unit(uid)
    {
        let Some(slot) = Slot::take(slots) else {
            refuse_now(stream, Refusal::Busy);
            return None;
        };
        let issuer = Arc::clone(issuer);
        return std::thread::Builder::new()
            .name("nvstx-svcadmit-probe".to_owned())
            .spawn(move || {
                issuer.probe_connection(stream, unit);
                drop(slot);
            })
            .map_err(|e| {
                tracing::warn!(error = %e, "agent.svcadmit.local: the connection thread did not start");
            })
            .ok();
    }
    let unit = match issuer.unit_for(uid) {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(
                f.peer_uid = uid,
                f.peer_pid = cred.pid(),
                f.reason = %e,
                code = e.code(),
                "agent.svcadmit.local: the peer is not a supervised unit of an issuable role; refused before its \
                 request"
            );
            refuse_now(stream, e);
            return None;
        }
    };
    let Some(slot) = Slot::take(slots) else {
        refuse_now(stream, Refusal::Busy);
        return None;
    };
    let issuer = Arc::clone(issuer);
    let spawned = std::thread::Builder::new()
        .name("nvstx-svcadmit-conn".to_owned())
        .spawn(move || {
            issuer.connection(stream, unit);
            drop(slot);
        });
    match spawned {
        Ok(h) => Some(h),
        Err(e) => {
            tracing::warn!(error = %e, "agent.svcadmit.local: the connection thread did not start");
            None
        }
    }
}

/// Serves `l` on the calling thread until the process ends.
pub(crate) fn serve(l: &UnixListenerHandle, issuer: &Arc<LocalIssuer>) {
    let slots = Arc::new(AtomicUsize::new(0));
    loop {
        match l.accept() {
            Ok((stream, cred)) => {
                let _ = dispatch(stream, &cred, issuer, &slots);
            }
            Err(e) => {
                tracing::warn!(listener = "agent.svcadmit.local", error = ?e, "accept failed");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Whether the socket is bound over `units` (module doc, "Socket"): an account of a [`SUPERVISED_UNITS`] unit or (S4.18
/// F1 R10a) of an [`ADMISSION_UNITS`] unit (storage, lb) is installed. SEAM-12 INV-NET-04: with neither, an empty core
/// binds nothing more. An admission source needs an [`ADMISSION_UNITS`] account, so it never binds without one.
pub(crate) fn binds(units: &UnitSource) -> bool {
    units.any_installed() || units.any_in(&ADMISSION_UNITS)
}

/// Starts the listener on its own thread (module doc, "Socket"). `None` (logged) when no supervised or admission
/// unit's account is installed, or the group, the process ids or the bind are unavailable: nothing is issued.
pub(crate) fn start(
    runtime_dir: &Path,
    dev: Arc<DevMode>,
    node: NodeId,
    decisions: Option<Arc<ServiceDecisions>>,
) -> Option<PathBuf> {
    start_with(
        runtime_dir,
        dev,
        node,
        decisions,
        UnitSource::Passwd(PathBuf::from(PASSWD)),
        || read_group_gid(GROUP),
    )
}

/// [`start`] over the peer map `units` and the socket group's gid from `gid` (production: [`PASSWD`] and [`GROUP`]'s
/// gid; a test gives its own passwd file and its primary group).
pub(crate) fn start_with(
    runtime_dir: &Path,
    dev: Arc<DevMode>,
    node: NodeId,
    decisions: Option<Arc<ServiceDecisions>>,
    units: UnitSource,
    gid: impl FnOnce() -> Result<u32, NetError>,
) -> Option<PathBuf> {
    let admission = decisions.filter(|_| units.any_in(&ADMISSION_UNITS));
    if !binds(&units) {
        tracing::info!(
            "agent.svcadmit.local: no supervised or admission unit's account (nvstx-kms, nvstx-storage, nvstx-lb) is \
             installed; the socket is not bound"
        );
        return None;
    }
    let gid = match gid() {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(
                error = ?e,
                group = GROUP,
                "agent.svcadmit.local: the socket's group is unavailable; no development leaf is issued"
            );
            return None;
        }
    };
    let issuer = match LocalIssuer::new(dev, node, units.clone()) {
        Ok(i) => Arc::new(match admission {
            Some(d) => i.with_admission(units, d),
            None => i,
        }),
        Err(e) => {
            tracing::warn!(error = %e, "agent.svcadmit.local: no issuer; no development leaf is issued");
            return None;
        }
    };
    let l = match bind(runtime_dir, gid) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = ?e, "agent.svcadmit.local cannot bind; no development leaf is issued");
            return None;
        }
    };
    let path = l.path().to_path_buf();
    let spawned = std::thread::Builder::new()
        .name("nvstx-svcadmit-local".to_owned())
        .spawn(move || serve(&l, &issuer));
    match spawned {
        Ok(_) => {
            tracing::info!(
                f.socket = %path.display(),
                "agent.svcadmit.local: issuing development leaves to the supervised units in development mode"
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
