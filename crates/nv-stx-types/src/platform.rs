//! Platform resource-ownership types (SEAM-02 §3.7a; home per SEAM-01 OD-WS-20 (b) = SEAM-26 OD-NVP-19 (b)).
//!
//! SEAM-26 owns their meaning, the [`PlatformResourceKind`] codes and the selector grammar (SEAM-26 §3.2,
//! `schemas/formats/nvp/resource-id.v1.abnf`); this module owns only the Rust declaration and the DM-CBE encoding of
//! [`ResourceId`] (SEAM-02 §3.7a). `nv-stx-net`, `nv-stx-transport` and `nv-stx-locks` take these types from here and
//! never depend on `nv-stx-platform`.
//!
//! Not yet here (owed with the SEAM-02 §3.16a struct-code assignment at the M0 freeze): the DM-CBE of
//! [`ResourceOwnerRef`], and `SyncState`, `EvidenceProvenance` and `ClockQualityObservation` (SEAM-26 §3.22).

use core::fmt;
use core::str::FromStr;

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;
use crate::id::NodeId;

/// The longest selector, in bytes (SEAM-26 §3.2; SEAM-02 §3.7a).
pub const SELECTOR_MAX: usize = 200;

/// The resource-kind registry (SEAM-26 §3.2). The DM-CBE form is the 2-byte code, never a variant ordinal; 0 and an
/// unregistered code are refused (SEAM-02 §3.7a).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum PlatformResourceKind {
    /// Firmware and provisioning lifecycle of one card.
    DeviceLifecycle = 0x0001,
    /// One eSwitch, OVS or flow domain.
    SteeringDomain = 0x0010,
    /// Capture or mirror resources inside a steering domain.
    MirrorSession = 0x0011,
    /// One PF or VF.
    NetworkFunction = 0x0020,
    /// One SF.
    SubFunction = 0x0021,
    /// The NIC or RDMA queue budget on one function.
    QueueAllocation = 0x0022,
    /// One writable block device or namespace.
    WritableDisk = 0x0030,
    /// An NVMe controller, NVMe-oF subsystem or emulation controller.
    StorageController = 0x0031,
    /// The servo of one clock domain.
    ClockServo = 0x0040,
    /// An RShim backend, BMC Redfish or console, or UART.
    RecoveryChannel = 0x0050,
}

impl PlatformResourceKind {
    /// Every registered kind, in code order.
    pub const ALL: [Self; 10] = [
        Self::DeviceLifecycle,
        Self::SteeringDomain,
        Self::MirrorSession,
        Self::NetworkFunction,
        Self::SubFunction,
        Self::QueueAllocation,
        Self::WritableDisk,
        Self::StorageController,
        Self::ClockServo,
        Self::RecoveryChannel,
    ];

    /// The registry code.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// The kind with registry code `code`.
    ///
    /// # Errors
    /// `UnknownRepresentation` for 0, a reserved code or an unregistered one (SEAM-26 §5: an unknown kind is
    /// refused, never weakened).
    pub fn from_code(code: u16) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|k| k.code() == code)
            .ok_or(DomainError::UnknownRepresentation { code })
    }

    /// The selector production this kind names its resources with (SEAM-26 §3.2 grammar: `lifecycle` for
    /// `DeviceLifecycle`, `esw` for `SteeringDomain`, and so on).
    pub const fn selector_root(self) -> &'static str {
        match self {
            Self::DeviceLifecycle => "lifecycle",
            Self::SteeringDomain => "esw",
            Self::MirrorSession => "mirror",
            Self::NetworkFunction => "fn",
            Self::SubFunction => "sf",
            Self::QueueAllocation => "q",
            Self::WritableDisk => "blk",
            Self::StorageController => "ctrl",
            Self::ClockServo => "clock",
            Self::RecoveryChannel => "rec",
        }
    }

    /// Whether `selector` names a resource of this kind.
    pub fn admits(self, selector: &Selector) -> bool {
        selector.root() == self.selector_root()
    }
}

impl Cbe for PlatformResourceKind {
    /// The 2-byte registry code (SEAM-02 §3.7a).
    fn encode(&self, w: &mut Writer) {
        w.u16(self.code());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::from_code(r.u16()?)
    }
}

/// A resource's selector in its one canonical form (SEAM-26 §3.2, `resource-id.v1.abnf`): at most 200 bytes of
/// `[a-z0-9:./_%-]`, lower-case hex, `%hh` escapes only for bytes outside the selector set, no leading zeros in a
/// decimal field. Netdev and `mlx5_N` names are hints, never selectors.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Selector(String);

impl Selector {
    /// The selector `s`.
    ///
    /// # Errors
    /// `NonCanonicalText` for anything outside the grammar or not in its canonical spelling (a refusal, never a
    /// rewrite: the caller's vendor identifier is escaped before it gets here).
    pub fn parse(s: &str) -> Result<Self, DomainError> {
        if s.is_empty() || s.len() > SELECTOR_MAX || !s.bytes().all(sel_byte) || !selector(s) {
            return Err(DomainError::NonCanonicalText);
        }
        Ok(Self(s.to_owned()))
    }

    /// The selector text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The grammar production: the text before the first `/` (`esw`, `blk`, `lifecycle`, ...).
    pub fn root(&self) -> &str {
        self.0.split_once('/').map_or(self.0.as_str(), |(r, _)| r)
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Selector({})", self.0)
    }
}

impl FromStr for Selector {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        Self::parse(s)
    }
}

/// One platform resource: the card and the selector on it (SEAM-26 §3.2).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceId {
    /// The card.
    pub node: NodeId,
    /// The resource on it.
    pub selector: Selector,
}

impl ResourceId {
    /// The bytes the infrastructure-catalog key escapes: `node_id[16] || selector` (SEAM-26 §3.6, family `0x10`).
    pub fn key_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(16usize.saturating_add(self.selector.0.len()));
        b.extend_from_slice(self.node.as_bytes());
        b.extend_from_slice(self.selector.0.as_bytes());
        b
    }
}

impl Cbe for ResourceId {
    /// The 16 `NodeId` bytes, a 1-byte length, then the selector bytes (SEAM-02 §3.7a); no struct header.
    fn encode(&self, w: &mut Writer) {
        self.node.encode(w);
        // A Selector is at most 200 bytes (SEAM-26 §3.2), so the length always fits one byte.
        let len = u8::try_from(self.selector.0.len()).unwrap_or(u8::MAX);
        w.u8(len);
        w.raw(self.selector.0.as_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let node = NodeId::decode(r)?;
        let len = r.u8()?;
        let bytes = r.take(usize::from(len))?;
        let text = core::str::from_utf8(bytes).map_err(|_| DomainError::NonCanonicalText)?;
        Ok(Self {
            node,
            selector: Selector::parse(text)?,
        })
    }
}

impl fmt::Display for ResourceId {
    /// `<NodeId canonical text>:<selector>`, e.g. `nd_00000000000000000000000001:esw/0000:03:00.0` (SEAM-26 §3.2).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.node, self.selector)
    }
}

impl FromStr for ResourceId {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        // The NodeId text holds no ':', so the first one ends it.
        let (node, sel) = s.split_once(':').ok_or(DomainError::NonCanonicalText)?;
        Ok(Self {
            node: NodeId::parse_text(node)?,
            selector: Selector::parse(sel)?,
        })
    }
}

/// A deployment-scoped owner ordinal (SEAM-26 §3.2). 0 and `0xFFFF` are invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerId(u16);

impl OwnerId {
    /// nv-stx itself.
    pub const NV_STX: Self = Self(1);
    /// An operator acting by hand.
    pub const OPERATOR_MANUAL: Self = Self(2);
    /// An unmanaged baseline service of the platform OS.
    pub const PLATFORM_OS: Self = Self(3);

    /// The owner with ordinal `v`.
    ///
    /// # Errors
    /// `InvalidId` for 0 or `0xFFFF`.
    pub const fn new(v: u16) -> Result<Self, DomainError> {
        match v {
            0 | 0xFFFF => Err(DomainError::InvalidId),
            v => Ok(Self(v)),
        }
    }

    /// The ordinal.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Whether the ordinal is in the node-local range `0x8000-0xFFFE` (else the reserved `1-3` or cluster-allocated
    /// `0x0004-0x7FFF`).
    pub const fn is_node_local(self) -> bool {
        self.0 >= 0x8000
    }
}

impl Cbe for OwnerId {
    /// The u16 ordinal (SEAM-02 §3.7a).
    fn encode(&self, w: &mut Writer) {
        w.u16(self.0);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::new(r.u16()?)
    }
}

/// A delegation within one ownership record; never reused (SEAM-26 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DelegationId(pub u32);

impl Cbe for DelegationId {
    /// The u32 (SEAM-02 §3.7a).
    fn encode(&self, w: &mut Writer) {
        w.u32(self.0);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self(r.u32()?))
    }
}

/// The ownership reference other seams embed: SEAM-12 `PlaneBinding.owner_ref`, SEAM-09
/// `RdmaDeviceReport.ownership` (SEAM-26 §3.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ResourceOwnerRef {
    /// The resource's kind.
    pub kind: PlatformResourceKind,
    /// The resource.
    pub resource: ResourceId,
    /// Its owner at the time of the check.
    pub owner: OwnerId,
    /// The ownership-record generation at the time of the check.
    pub generation: u64,
    /// The delegation and its version, when the holder is not the owner.
    pub delegation: Option<(DelegationId, u32)>,
}

// --- the SEAM-26 §3.2 selector grammar (`schemas/formats/nvp/resource-id.v1.abnf`) ---

/// The selector character set `[a-z0-9:./_%-]`.
const fn sel_byte(b: u8) -> bool {
    b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(b, b':' | b'.' | b'/' | b'_' | b'%' | b'-')
}

/// `path-char`: the selector set without `/`.
const fn path_byte(b: u8) -> bool {
    b != b'/' && sel_byte(b)
}

const fn lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'a'..=b'f')
}

fn hex_n(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(lower_hex)
}

fn hex_upto(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && s.bytes().all(lower_hex)
}

/// `1*<max>DIGIT`, canonical: no leading zero unless the number is 0.
fn decimal(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'))
}

fn lcalnum(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Every `%` starts a lower-case `%hh` whose byte needs escaping: one that `literal` does not admit as itself, and
/// (for ACPI names, `no_upper`) not an upper-case letter, which is lower-cased instead (SEAM-26 §3.2).
fn escapes(s: &str, literal: fn(u8) -> bool, no_upper: bool) -> bool {
    let mut it = s.bytes();
    while let Some(b) = it.next() {
        if b != b'%' {
            continue;
        }
        let (Some(h), Some(l)) = (it.next(), it.next()) else {
            return false;
        };
        if !lower_hex(h) || !lower_hex(l) {
            return false;
        }
        let v = (hex_val(h) << 4) | hex_val(l);
        if (v != b'%' && literal(v)) || (no_upper && v.is_ascii_uppercase()) {
            return false;
        }
    }
    true
}

const fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b.wrapping_sub(b'0'),
        _ => b.wrapping_sub(b'a').wrapping_add(10),
    }
}

/// `1*<max>path-char` with canonical escapes.
fn path(s: &str, max: usize, no_upper: bool) -> bool {
    (1..=max).contains(&s.len()) && s.bytes().all(path_byte) && escapes(s, path_byte, no_upper)
}

/// `bdf = 4HEXDIG ":" 2HEXDIG ":" 2HEXDIG "." 1HEXDIG`, lower case.
fn bdf(s: &str) -> bool {
    let mut parts = s.split(':');
    let (Some(dom), Some(bus), Some(devfn), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Some((dev, func)) = devfn.split_once('.') else {
        return false;
    };
    hex_n(dom, 4) && hex_n(bus, 2) && hex_n(dev, 2) && hex_n(func, 1)
}

/// `nqn = 1*178path-char`.
fn nqn(s: &str) -> bool {
    path(s, 178, false)
}

/// `sf/<bdf>/<sfnum>` without the `sf/`.
fn sf_body(s: &str) -> bool {
    s.split_once('/')
        .is_some_and(|(b, n)| bdf(b) && decimal(n, 5))
}

fn qclass(s: &str) -> bool {
    match s.strip_prefix("doca-") {
        Some(rest) => lcalnum(rest, 16),
        None => matches!(s, "eth" | "rdma"),
    }
}

fn blk(s: &str) -> bool {
    if let Some(h) = s.strip_prefix("eui.") {
        hex_n(h, 16)
    } else if let Some(h) = s.strip_prefix("nguid.") {
        hex_n(h, 32)
    } else if let Some(h) = s.strip_prefix("wwn.") {
        hex_upto(h, 64)
    } else if let Some(r) = s.strip_prefix("nvmeof.") {
        r.rsplit_once('/')
            .is_some_and(|(q, ns)| nqn(q) && decimal(ns, 10))
    } else if let Some(r) = s.strip_prefix("serial.") {
        // `serial.` parses (adapters with nothing else) but is never committed to a record or fixture (SEAM-26 §3.2).
        r.rsplit_once('/').is_some_and(|(id, ns)| {
            (1..=64).contains(&id.len()) && escapes(id, sel_byte, false) && decimal(ns, 10)
        })
    } else if let Some(r) = s.strip_prefix("mmc.") {
        mmc_host(r)
    } else {
        false
    }
}

/// `mmc-host`: ACPI `hid:uid`, else the ACPI namespace path, else the device-tree path; never `mmcblkN` (SEAM-26
/// §3.2, 0.2).
fn mmc_host(s: &str) -> bool {
    if let Some(r) = s.strip_prefix("acpi.") {
        r.split_once(':')
            .is_some_and(|(hid, uid)| lcalnum(hid, 8) && lcalnum(uid, 16))
    } else if let Some(r) = s.strip_prefix("acpipath.") {
        path(r, 120, true)
    } else if let Some(r) = s.strip_prefix("dt.") {
        path(r, 150, false)
    } else {
        false
    }
}

fn selector(s: &str) -> bool {
    let Some((root, rest)) = s.split_once('/') else {
        return false;
    };
    match root {
        "lifecycle" => match rest.strip_prefix("card") {
            Some("") => true,
            Some(c) => matches!(c, "/nic-fw" | "/bmc-fw" | "/dpu-os" | "/uefi" | "/power"),
            None => false,
        },
        "esw" | "fn" => bdf(rest),
        "mirror" => rest
            .split_once('/')
            .is_some_and(|(b, n)| bdf(b) && decimal(n, 3)),
        "sf" => sf_body(rest),
        "q" => rest.rsplit_once('/').is_some_and(|(target, class)| {
            qclass(class)
                && (target.strip_prefix("fn/").is_some_and(bdf)
                    || target.strip_prefix("sf/").is_some_and(sf_body))
        }),
        "blk" => blk(rest),
        "ctrl" => bdf(rest) || rest.strip_prefix("nvmeof.").is_some_and(nqn),
        "clock" => rest == "system" || rest.strip_prefix("phc.").is_some_and(bdf),
        "rec" => matches!(rest, "rshim" | "bmc-redfish" | "bmc-console" | "uart"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip_their_codes_and_refuse_unknown_ones() {
        for k in PlatformResourceKind::ALL {
            assert_eq!(PlatformResourceKind::from_code(k.code()), Ok(k));
            let bytes = k.to_cbe_vec();
            assert_eq!(bytes, k.code().to_be_bytes());
        }
        for code in [0x0000, 0x0002, 0x0060, 0x7FFF, 0xFF01] {
            assert_eq!(
                PlatformResourceKind::from_code(code),
                Err(DomainError::UnknownRepresentation { code })
            );
        }
    }

    #[test]
    fn owner_ids_refuse_zero_and_ffff() {
        assert_eq!(OwnerId::new(0), Err(DomainError::InvalidId));
        assert_eq!(OwnerId::new(0xFFFF), Err(DomainError::InvalidId));
        assert_eq!(OwnerId::new(1), Ok(OwnerId::NV_STX));
        assert!(OwnerId::new(0x8000).is_ok_and(OwnerId::is_node_local));
        assert!(!OwnerId::PLATFORM_OS.is_node_local());
        assert!(OwnerId::decode(&mut Reader::new(&[0xFF, 0xFF])).is_err());
    }
}
