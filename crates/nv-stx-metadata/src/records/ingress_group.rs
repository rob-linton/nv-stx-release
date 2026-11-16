//! SEAM-03 §3.4.5 infrastructure IngressGroup `0x0B`: the value body v1 [`IngressGroup`] (`schema_id` 0x0340, the
//! SEAM-03 owner nv-stx5's allocation of 15 November 2026, item 1), mirroring `schemas/records/ingress-group.v1.proto`
//! (SEAM-12 §3.9 `IngressGroupNet` schema 1 plus SEAM-11's `IngressRevision`). SEAM-12 and SEAM-11 own the meaning of
//! every field; MD owns the bytes. The body is plain: ids are bytes, names and addresses canonical text, codes `u32`
//! with 0 invalid. This crate does not depend on nv-stx-net; the conversion to `nv_stx_net::ingress::IngressGroupNet`
//! lives in a consumer crate (S5.8 slice 1).
//!
//! Hand-written from the `.proto` and held to it by the golden fixtures in
//! `schemas/records/net/fixtures/ingress-group-bodies/v1/cases.hex` (laid without a protobuf library by
//! `tools/fixture-ref/ingress_group_ref.py`). Decoding goes through [`super::publication::decode_body`]: wire decode,
//! the canonical re-encode check (R4), then [`Body::check`]; every refusal is `MD_VALUE_MALFORMED`.
//!
//! Key: [`ingress_group_key`], `<infrastructure> 0B ‖ group_id` (the registry row's tuple `group_id:id128`). The stored
//! value carries the §3.5 header (infrastructure domain, no owner stamp, no protection, no flags) with the
//! `record_revision` as the compare-and-set revision ([`encode_ingress_group_record`], [`decode_ingress_group_record`]).
//! Access (ruling item 3): read only, by exact point get, under a `ScopePurpose::IngressGroups` scope
//! ([`crate::scope_gate`]).

use core::net::SocketAddr;
use std::collections::BTreeSet;

use super::publication::{Body, bad, decode_body, encode_body, id};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The infrastructure family tag (SEAM-03 §3.4.5).
pub const FAMILY_INGRESS_GROUP: u8 = 0x0B;
/// `schema_id` of [`IngressGroup`].
pub const INGRESS_GROUP_SCHEMA_ID: u16 = 0x0340;
/// `schema_version` of the stored value (§3.5 header).
pub const INGRESS_GROUP_SCHEMA_VERSION: u16 = 1;
/// The body's own `schema_version` field: SEAM-12 §3.9 `IngressGroupNet` schema 1.
pub const INGRESS_GROUP_NET_SCHEMA: u32 = 1;
/// The most members one group has.
pub const MAX_MEMBERS: usize = 64;
/// The most endpoints one group serves.
pub const MAX_ENDPOINTS: usize = 256;
/// The most aliases one endpoint has (at least one).
pub const MAX_ALIASES: usize = 16;
/// The most frontends one group has.
pub const MAX_FRONTENDS: usize = 16;
/// The most VIPs one frontend binds.
pub const MAX_VIPS: usize = 16;
/// The largest drain bound, seconds.
pub const MAX_DRAIN_BOUND_S: u32 = 900;
/// The longest alias (SEAM-12 §3.8).
pub const MAX_ALIAS_BYTES: usize = 253;
/// The longest alias label.
pub const MAX_LABEL_BYTES: usize = 63;
/// The longest token (a member name or a frontend label).
pub const MAX_TOKEN_BYTES: usize = 32;

/// §3.9 `weights` codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum WeightMode {
    Equal = 1,
    Capacity = 2,
}

/// §3.9 `proxy_protocol` codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ProxyProtocol {
    Off = 1,
    V2 = 2,
}

/// §3.9 `MemberDesired` codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum MemberDesired {
    Serve = 1,
    Drain = 2,
    Remove = 3,
}

/// §3.10.4 frontend mode codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum FrontendMode {
    Managed = 1,
    CustomerManaged = 2,
}

impl WeightMode {
    /// The mode of `code` (`None` for 0 or an unknown code).
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Equal),
            2 => Some(Self::Capacity),
            _ => None,
        }
    }
}

impl ProxyProtocol {
    /// The setting of `code` (`None` for 0 or an unknown code).
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Off),
            2 => Some(Self::V2),
            _ => None,
        }
    }
}

impl MemberDesired {
    /// The state of `code` (`None` for 0 or an unknown code).
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Serve),
            2 => Some(Self::Drain),
            3 => Some(Self::Remove),
            _ => None,
        }
    }
}

impl FrontendMode {
    /// The mode of `code` (`None` for 0 or an unknown code).
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Managed),
            2 => Some(Self::CustomerManaged),
            _ => None,
        }
    }
}

/// One SNI alias an endpoint answers on.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RouteAlias {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(bool, tag = "2")]
    pub virtual_hosted: bool,
}

/// One endpoint the group serves, with its aliases.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct EndpointRoutes {
    /// EndpointId, 16 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub endpoint_id: Vec<u8>,
    #[prost(message, repeated, tag = "2")]
    pub aliases: Vec<RouteAlias>,
}

/// One member (§3.9 `MemberNet`, with resolved addresses in schema 1).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct MemberNet {
    #[prost(string, tag = "1")]
    pub name: String,
    /// NodeId, 16 bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    /// Its `lb.s3` address, canonical text.
    #[prost(string, tag = "3")]
    pub s3: String,
    /// Its `lb.s3.proxied` address, canonical text; empty: none.
    #[prost(string, tag = "4")]
    pub s3_proxied: String,
    #[prost(uint32, tag = "5")]
    pub readiness_port: u32,
    #[prost(uint32, tag = "6")]
    pub weight: u32,
    /// A [`MemberDesired`] code.
    #[prost(uint32, tag = "7")]
    pub desired: u32,
}

/// One frontend (§3.9 `frontends[]`, with its VIPs in schema 1).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FrontendSpec {
    #[prost(string, tag = "1")]
    pub frontend_id: String,
    /// A [`FrontendMode`] code.
    #[prost(uint32, tag = "2")]
    pub mode: u32,
    /// VIP:port pairs, canonical text.
    #[prost(string, repeated, tag = "3")]
    pub vips: Vec<String>,
}

/// IngressGroup `0x0B` v1: one group's network desired state and its SEAM-11 revision.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IngressGroup {
    /// [`INGRESS_GROUP_NET_SCHEMA`].
    #[prost(uint32, tag = "1")]
    pub schema_version: u32,
    /// IngressGroupId, 16 bytes; equal to the key's.
    #[prost(bytes = "vec", tag = "2")]
    pub group_id: Vec<u8>,
    /// SEAM-11 `IngressRevision`, at least 1.
    #[prost(uint64, tag = "3")]
    pub revision: u64,
    #[prost(message, repeated, tag = "4")]
    pub endpoints: Vec<EndpointRoutes>,
    #[prost(message, repeated, tag = "5")]
    pub members: Vec<MemberNet>,
    /// A [`WeightMode`] code.
    #[prost(uint32, tag = "6")]
    pub weights: u32,
    #[prost(uint32, tag = "7")]
    pub slow_start_s: u32,
    /// A [`ProxyProtocol`] code.
    #[prost(uint32, tag = "8")]
    pub proxy_protocol: u32,
    #[prost(message, repeated, tag = "9")]
    pub frontends: Vec<FrontendSpec>,
    #[prost(uint32, tag = "10")]
    pub drain_bound_s: u32,
}

/// A SEAM-12 token: 1..=32 bytes, a lowercase letter then `[a-z0-9_-]`.
fn token(s: &str, what: &'static str) -> Result<(), MdCodecError> {
    let mut b = s.bytes();
    let ok = (1..=MAX_TOKEN_BYTES).contains(&s.len())
        && b.next().is_some_and(|c| c.is_ascii_lowercase())
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-');
    if ok { Ok(()) } else { Err(bad(what)) }
}

/// A SEAM-12 §3.8 alias: 1..=253 bytes of dot-separated labels, each 1..=63 bytes of `[a-z0-9-]` not starting or
/// ending in `-`; no trailing dot; not an IP literal.
fn alias(s: &str) -> Result<(), MdCodecError> {
    let label = |l: &str| {
        (1..=MAX_LABEL_BYTES).contains(&l.len())
            && l.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let ok = (1..=MAX_ALIAS_BYTES).contains(&s.len())
        && !s.ends_with('.')
        && s.parse::<core::net::IpAddr>().is_err()
        && s.split('.').all(label);
    if ok {
        Ok(())
    } else {
        Err(bad("an alias that is not a SEAM-12 alias name"))
    }
}

/// A canonical `SocketAddr` text: it parses and renders back to exactly itself, so one address has one encoding.
fn address(s: &str, what: &'static str) -> Result<SocketAddr, MdCodecError> {
    match s.parse::<SocketAddr>() {
        Ok(a) if a.to_string() == s => Ok(a),
        _ => Err(bad(what)),
    }
}

impl Body for IngressGroup {
    const SCHEMA_ID: u16 = INGRESS_GROUP_SCHEMA_ID;

    fn check(&self) -> Result<(), MdCodecError> {
        if self.schema_version != INGRESS_GROUP_NET_SCHEMA {
            return Err(bad("schema_version is not 1"));
        }
        id(&self.group_id, "group_id is not a 16-byte IngressGroupId")?;
        if self.revision == 0 {
            return Err(bad("revision is 0"));
        }
        if self.endpoints.len() > MAX_ENDPOINTS {
            return Err(bad("more than 256 endpoints"));
        }
        let mut endpoints = BTreeSet::new();
        for e in &self.endpoints {
            id(&e.endpoint_id, "endpoint_id is not a 16-byte EndpointId")?;
            if !endpoints.insert(e.endpoint_id.as_slice()) {
                return Err(bad("two endpoints share an endpoint_id"));
            }
            if !(1..=MAX_ALIASES).contains(&e.aliases.len()) {
                return Err(bad("an endpoint's aliases are not 1..=16"));
            }
            for a in &e.aliases {
                alias(&a.name)?;
            }
        }
        if self.members.len() > MAX_MEMBERS {
            return Err(bad("more than 64 members"));
        }
        let mut names = BTreeSet::new();
        for m in &self.members {
            token(&m.name, "a member name that is not a token")?;
            if !names.insert(m.name.as_str()) {
                return Err(bad("two members share a name"));
            }
            id(&m.node_id, "node_id is not a 16-byte NodeId")?;
            address(&m.s3, "s3 is not a canonical address")?;
            if !m.s3_proxied.is_empty() {
                address(&m.s3_proxied, "s3_proxied is not a canonical address")?;
            }
            if !(1..=u32::from(u16::MAX)).contains(&m.readiness_port) {
                return Err(bad("readiness_port is not 1..=65535"));
            }
            if m.weight > u32::from(u16::MAX) {
                return Err(bad("weight above 65535"));
            }
            MemberDesired::from_code(m.desired).ok_or(bad("desired is not a listed code"))?;
        }
        WeightMode::from_code(self.weights).ok_or(bad("weights is not a listed code"))?;
        if self.slow_start_s > u32::from(u16::MAX) {
            return Err(bad("slow_start_s above 65535"));
        }
        ProxyProtocol::from_code(self.proxy_protocol)
            .ok_or(bad("proxy_protocol is not a listed code"))?;
        if self.frontends.len() > MAX_FRONTENDS {
            return Err(bad("more than 16 frontends"));
        }
        let mut frontends = BTreeSet::new();
        for f in &self.frontends {
            token(&f.frontend_id, "a frontend_id that is not a token")?;
            if !frontends.insert(f.frontend_id.as_str()) {
                return Err(bad("two frontends share a frontend_id"));
            }
            FrontendMode::from_code(f.mode).ok_or(bad("mode is not a listed code"))?;
            if f.vips.len() > MAX_VIPS {
                return Err(bad("more than 16 vips"));
            }
            for v in &f.vips {
                address(v, "a vip is not a canonical address")?;
            }
        }
        if self.drain_bound_s > MAX_DRAIN_BOUND_S {
            return Err(bad("drain_bound_s above 900"));
        }
        Ok(())
    }
}

/// The IngressGroup key `<infrastructure> 0B ‖ group_id`.
///
/// # Errors
/// `MD_KEY_MALFORMED` for an all-zero `group`.
pub fn ingress_group_key(group: &[u8; 16]) -> Result<Vec<u8>, MdCodecError> {
    let mut k = KeyBuf::infrastructure(FAMILY_INGRESS_GROUP);
    k.id(group)?;
    k.finish()
}

impl IngressGroup {
    /// Whether the body names the group of `key` (the self-key check of a family `0x0B` read).
    #[must_use]
    pub fn is_stored_under(&self, key: &[u8]) -> bool {
        <[u8; 16]>::try_from(self.group_id.as_slice())
            .ok()
            .and_then(|g| ingress_group_key(&g).ok())
            .is_some_and(|k| k == key)
    }
}

/// The key's header, checked to be exactly an IngressGroup key (`<infrastructure> 0B ‖ group_id`, nothing after) and,
/// with a body, the key of the group the body names.
fn ingress_header(key: &[u8], body: Option<&IngressGroup>) -> Result<KeyHeader, MdCodecError> {
    let (kh, mut r) = read_header(key)?;
    if kh.domain != DomainClass::Infrastructure
        || kh.family != FAMILY_INGRESS_GROUP
        || kh.record_family != FAMILY_INGRESS_GROUP
    {
        return Err(bad("a key outside the infrastructure IngressGroup family"));
    }
    let group = r.id()?;
    r.finish()?;
    // SEAM-03 INV-MD-38: R9, a group is read only under its own group_id
    if body.is_some_and(|b| b.group_id.as_slice() != group.as_slice()) {
        return Err(bad("a group's body under another group's key"));
    }
    Ok(kh)
}

/// The stored value of `body` at `key` with `record_revision` `revision` (the compare-and-set revision): the §3.5
/// header (infrastructure domain, no owner stamp, no protection, no flags) and the checked body.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family or another group's, or a body that breaks its rules;
/// `MD_BOUND_EXCEEDED` for a value above the §3.23 bound.
pub fn encode_ingress_group_record(
    key: &[u8],
    body: &IngressGroup,
    revision: u64,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = ingress_header(key, Some(body))?;
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_INGRESS_GROUP,
        protection: ValueProtection::None,
        schema_id: INGRESS_GROUP_SCHEMA_ID,
        schema_version: INGRESS_GROUP_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body)?)
}

/// The body and `record_revision` of the stored `bytes` at `key` (header, schema, version, protection and flags
/// checked, then the body rules and the group's own key).
///
/// # Errors
/// `MD_VALUE_MALFORMED` (or the key or value codec's code).
pub fn decode_ingress_group_record(
    key: &[u8],
    bytes: &[u8],
) -> Result<(IngressGroup, u64), MdCodecError> {
    let kh = ingress_header(key, None)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != INGRESS_GROUP_SCHEMA_ID
        || v.header.schema_version != INGRESS_GROUP_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "an ingress group record with another schema, protection or flags",
        ));
    }
    let body: IngressGroup = decode_body(&v.body)?;
    ingress_header(key, Some(&body))?;
    Ok((body, v.header.record_revision))
}

#[cfg(test)]
#[path = "ingress_group_tests.rs"]
mod tests;
