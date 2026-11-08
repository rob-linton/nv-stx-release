//! Key codec, SEAM-03 §3.4. `nv-stx-metadata::key` is the only code that builds TiKV keys [ARCH] (MVP §6 L387).
//!
//! Byte form: `key_format 0x01`, `domain_class`, the domain's scope fields, `family`, then the family tuple. IDs are
//! the 16 canonical bytes of SEAM-02 `TypedId`s, passed as `[u8; 16]` (MD encodes, never mints, §3.18). Integers are
//! big-endian, `inv_u64` gives descending order, and variable bytes use `esc` (`0x00` → `0x00 0xFF`, terminator
//! `0x00 0x01`), so byte order of encoded keys equals the order of the raw components (§3.4.2).

use crate::error::MdCodecError;

/// `key_format` of this version (§3.4.1). A new layout gets a new `key_format` and a new key range (§5).
// SEAM-03 INV-MD-06 OD-MD-08: keys start at key_format; this codec adds no keyspace prefix (default (a), D20)
pub const KEY_FORMAT_V1: u8 = 0x01;
/// Codec bound on an encoded key (§3.4.8), subject to the pinned TiKV key-size limit qualified in M0.
pub const MAX_KEY_LEN: usize = 4096;
/// Bound on a typed index value's raw bytes before escaping (§3.4.2, tags `0x06`/`0x07`).
pub const MAX_TYPED_LEN: usize = 512;
/// `digest` algorithm code `0x01` = SHA-256 (32 bytes); the registry is shared with SEAM-04.
pub const DIGEST_SHA256: u8 = 0x01;

const ESC_ZERO: u8 = 0xFF;
const ESC_END: u8 = 0x01;

/// The five key domains (§3.4.1, §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainClass {
    Infrastructure,
    Administrative,
    Namespace,
    NamespaceStaging,
    Deployment,
}

impl DomainClass {
    pub fn byte(self) -> u8 {
        match self {
            Self::Infrastructure => 0x10,
            Self::Administrative => 0x20,
            Self::Namespace => 0x30,
            Self::NamespaceStaging => 0x31,
            Self::Deployment => 0x40,
        }
    }

    pub fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            0x10 => Self::Infrastructure,
            0x20 => Self::Administrative,
            0x30 => Self::Namespace,
            0x31 => Self::NamespaceStaging,
            0x40 => Self::Deployment,
            _ => return None,
        })
    }
}

/// Administrative-domain scope byte (§3.4.1): `0x00` system, `0x01` tenant followed by the tenant ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminScope {
    System,
    Tenant([u8; 16]),
}

/// Typed index values (§3.4.2 "Typed index values").
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TypedValue<'a> {
    Bool(bool),
    I64(i64),
    U64(u64),
    F64(f64),
    /// Nanoseconds since the Unix epoch, UTC; encoded as the `i64` payload.
    Timestamp(i64),
    Str(&'a str),
    Bytes(&'a [u8]),
}

/// An owned [`TypedValue`], for a typed key that outlives the value it was built from (IndexEntry `0x50`).
#[derive(Clone, Debug, PartialEq)]
pub enum IndexValue {
    Bool(bool),
    I64(i64),
    U64(u64),
    F64(f64),
    Timestamp(i64),
    Str(String),
    Bytes(Vec<u8>),
}

impl IndexValue {
    /// The borrowed form the key codec writes.
    #[must_use]
    pub fn as_typed(&self) -> TypedValue<'_> {
        match self {
            Self::Bool(b) => TypedValue::Bool(*b),
            Self::I64(i) => TypedValue::I64(*i),
            Self::U64(u) => TypedValue::U64(*u),
            Self::F64(f) => TypedValue::F64(*f),
            Self::Timestamp(t) => TypedValue::Timestamp(*t),
            Self::Str(s) => TypedValue::Str(s),
            Self::Bytes(b) => TypedValue::Bytes(b),
        }
    }
}

fn is_zero(id: &[u8; 16]) -> bool {
    id.iter().all(|b| *b == 0)
}

fn ordered_i64(v: i64) -> u64 {
    // (v as u64) ^ 0x8000_0000_0000_0000 without a sign-changing cast
    u64::from_be_bytes(v.to_be_bytes()) ^ 0x8000_0000_0000_0000
}

pub(crate) fn esc_into(out: &mut Vec<u8>, bytes: &[u8], terminate: bool) {
    // SEAM-03 INV-MD-09: object keys stored byte for byte, never normalised; escaping keeps exact S3 byte order
    for b in bytes {
        out.push(*b);
        if *b == 0 {
            out.push(ESC_ZERO);
        }
    }
    if terminate {
        out.extend_from_slice(&[0x00, ESC_END]);
    }
}

/// An encoded key under construction. Every scope ID is checked non-zero; tuple IDs are checked unless the caller
/// uses [`KeyBuf::id_or_zero`] for a field SEAM-03 §3.4.2 marks zero-when-absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyBuf(Vec<u8>);

impl KeyBuf {
    fn start(domain: DomainClass) -> Self {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&[KEY_FORMAT_V1, domain.byte()]);
        Self(v)
    }

    /// Namespace domain `0x30`: `tenant_id`, `namespace_id`, `family` (tenant and namespace lead every customer key,
    /// [ARCH] MVP §6 L470-L488).
    pub fn namespace(
        tenant: &[u8; 16],
        namespace: &[u8; 16],
        family: u8,
    ) -> Result<Self, MdCodecError> {
        let mut k = Self::start(DomainClass::Namespace);
        k.id(tenant)?.id(namespace)?.0.push(family);
        Ok(k)
    }

    /// NamespaceStaging domain `0x31` (restore staging, SEAM-24): `tenant_id`, `namespace_id`, `restore_id`, `family`.
    pub fn staging(
        tenant: &[u8; 16],
        namespace: &[u8; 16],
        restore: &[u8; 16],
        family: u8,
    ) -> Result<Self, MdCodecError> {
        let mut k = Self::start(DomainClass::NamespaceStaging);
        k.id(tenant)?.id(namespace)?.id(restore)?.0.push(family);
        Ok(k)
    }

    /// ObjectGroup `0xE7` (K-6): `tenant_id`, `namespace_id`, `0xE7`, `bucket_id`, `esc(key)`, then the logical
    /// `family`; the caller appends the family's tuple without its `bucket_id` and `key`.
    pub fn object_group(
        tenant: &[u8; 16],
        namespace: &[u8; 16],
        bucket: &[u8; 16],
        key: &[u8],
        family: u8,
    ) -> Result<Self, MdCodecError> {
        let mut k = Self::namespace(tenant, namespace, FAMILY_OBJECT_GROUP)?;
        k.id(bucket)?.esc(key).0.push(family);
        Ok(k)
    }

    pub fn infrastructure(family: u8) -> Self {
        let mut k = Self::start(DomainClass::Infrastructure);
        k.0.push(family);
        k
    }

    pub fn administrative(scope: AdminScope, family: u8) -> Result<Self, MdCodecError> {
        let mut k = Self::start(DomainClass::Administrative);
        match scope {
            AdminScope::System => k.0.push(0x00),
            AdminScope::Tenant(t) => {
                k.0.push(0x01);
                k.id(&t)?;
            }
        }
        k.0.push(family);
        Ok(k)
    }

    pub fn deployment(family: u8) -> Self {
        let mut k = Self::start(DomainClass::Deployment);
        k.0.push(family);
        k
    }

    /// An `id128` component; all-zero is rejected (`MD_KEY_MALFORMED`).
    pub fn id(&mut self, id: &[u8; 16]) -> Result<&mut Self, MdCodecError> {
        if is_zero(id) {
            return Err(MdCodecError::KeyMalformed(
                "all-zero id128 outside a zero-when-absent field",
            ));
        }
        self.0.extend_from_slice(id);
        Ok(self)
    }

    /// An `id128` component in a field §3.4.2 marks zero-when-absent (`None` writes 16 zero bytes).
    pub fn id_or_zero(&mut self, id: Option<&[u8; 16]>) -> Result<&mut Self, MdCodecError> {
        match id {
            Some(i) => self.id(i),
            None => {
                self.0.extend_from_slice(&[0u8; 16]);
                Ok(self)
            }
        }
    }

    /// A `u8` tuple component (kinds, states, scope bytes).
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Descending order (`!v`, big-endian), e.g. ObjectVersionOrder `inv_u64(version_seq)`.
    pub fn inv_u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&(!v).to_be_bytes());
        self
    }

    /// `esc` with terminator: object keys, bucket names, aliases and other variable bytes, never normalised
    /// ([ARCH] MVP §7 L528).
    pub fn esc(&mut self, bytes: &[u8]) -> &mut Self {
        esc_into(&mut self.0, bytes, true);
        self
    }

    /// `digest`: `alg 0x01` then the 32-byte SHA-256 value.
    pub fn digest_sha256(&mut self, d: &[u8; 32]) -> &mut Self {
        self.0.push(DIGEST_SHA256);
        self.0.extend_from_slice(d);
        self
    }

    /// `typed_value`: tag byte then the order-preserving payload. NaN and over-long strings/bytes are rejected.
    pub fn typed(&mut self, v: TypedValue<'_>) -> Result<&mut Self, MdCodecError> {
        match v {
            TypedValue::Bool(b) => self.0.extend_from_slice(&[0x01, u8::from(b)]),
            TypedValue::I64(i) => {
                self.0.push(0x02);
                self.0.extend_from_slice(&ordered_i64(i).to_be_bytes());
            }
            TypedValue::U64(u) => {
                self.0.push(0x03);
                self.0.extend_from_slice(&u.to_be_bytes());
            }
            TypedValue::F64(f) => {
                if f.is_nan() {
                    return Err(MdCodecError::KeyMalformed("NaN is not an index value"));
                }
                let f = if f == 0.0 { 0.0 } else { f }; // -0.0 and +0.0 get one key
                let bits = f.to_bits();
                let enc = if bits & 0x8000_0000_0000_0000 != 0 {
                    !bits
                } else {
                    bits ^ 0x8000_0000_0000_0000
                };
                self.0.push(0x04);
                self.0.extend_from_slice(&enc.to_be_bytes());
            }
            TypedValue::Timestamp(ns) => {
                self.0.push(0x05);
                self.0.extend_from_slice(&ordered_i64(ns).to_be_bytes());
            }
            TypedValue::Str(s) => self.bounded(0x06, s.as_bytes())?,
            TypedValue::Bytes(b) => self.bounded(0x07, b)?,
        }
        Ok(self)
    }

    fn bounded(&mut self, tag: u8, b: &[u8]) -> Result<(), MdCodecError> {
        if b.len() > MAX_TYPED_LEN {
            return Err(MdCodecError::BoundExceeded("typed value above 512 bytes"));
        }
        self.0.push(tag);
        esc_into(&mut self.0, b, true);
        Ok(())
    }

    /// The bytes so far (a family header `H` for range construction).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The finished key; rejects keys above [`MAX_KEY_LEN`] (`MD_BOUND_EXCEEDED`).
    pub fn finish(self) -> Result<Vec<u8>, MdCodecError> {
        if self.0.len() > MAX_KEY_LEN {
            return Err(MdCodecError::BoundExceeded("key above 4,096 bytes"));
        }
        Ok(self.0)
    }
}

/// The decoded common header of a key (§3.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyHeader {
    pub domain: DomainClass,
    /// Present for Namespace, NamespaceStaging and tenant-scope Administrative keys.
    pub tenant: Option<[u8; 16]>,
    /// Present for Namespace and NamespaceStaging keys.
    pub namespace: Option<[u8; 16]>,
    /// Present for NamespaceStaging keys.
    pub restore: Option<[u8; 16]>,
    /// Present for Administrative keys.
    pub admin_scope: Option<AdminScope>,
    pub family: u8,
    /// The family of the record the key names: `family`, except under an ObjectGroup `0xE7` key, where it is the
    /// logical family byte after `bucket_id ‖ esc(key)` (D37 key layout, K-6). Value headers carry this one.
    pub record_family: u8,
}

/// ObjectGroup (D37 key layout, operator ruling q50): one object's records under
/// `ns header ‖ 0xE7 ‖ bucket_id ‖ esc(key)`, then the logical family byte and its tuple without bucket and key.
pub const FAMILY_OBJECT_GROUP: u8 = 0xE7;

/// Reads tuple components after the header. Every read is bounds-checked; [`KeyReader::finish`] rejects trailing
/// bytes (CT-MD-02).
#[derive(Debug)]
pub struct KeyReader<'a> {
    rest: &'a [u8],
}

fn malformed(why: &'static str) -> MdCodecError {
    MdCodecError::KeyMalformed(why)
}

impl<'a> KeyReader<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], MdCodecError> {
        let (head, rest) = self
            .rest
            .split_at_checked(N)
            .ok_or_else(|| malformed("key truncated"))?;
        let arr = <[u8; N]>::try_from(head).map_err(|_| malformed("key truncated"))?;
        self.rest = rest;
        Ok(arr)
    }

    pub fn byte(&mut self) -> Result<u8, MdCodecError> {
        let [b] = self.take::<1>()?;
        Ok(b)
    }

    /// An `id128`; all-zero is rejected.
    pub fn id(&mut self) -> Result<[u8; 16], MdCodecError> {
        let id = self.take::<16>()?;
        if is_zero(&id) {
            return Err(malformed("all-zero id128 outside a zero-when-absent field"));
        }
        Ok(id)
    }

    /// An `id128` in a zero-when-absent field: all-zero reads as `None`.
    pub fn id_or_zero(&mut self) -> Result<Option<[u8; 16]>, MdCodecError> {
        let id = self.take::<16>()?;
        Ok(if is_zero(&id) { None } else { Some(id) })
    }

    pub fn u16(&mut self) -> Result<u16, MdCodecError> {
        Ok(u16::from_be_bytes(self.take::<2>()?))
    }

    pub fn u32(&mut self) -> Result<u32, MdCodecError> {
        Ok(u32::from_be_bytes(self.take::<4>()?))
    }

    pub fn u64(&mut self) -> Result<u64, MdCodecError> {
        Ok(u64::from_be_bytes(self.take::<8>()?))
    }

    pub fn inv_u64(&mut self) -> Result<u64, MdCodecError> {
        Ok(!u64::from_be_bytes(self.take::<8>()?))
    }

    /// An `esc` component up to and including its terminator. A `0x00` followed by anything but `0xFF` or `0x01`,
    /// or a missing terminator, is `MD_KEY_MALFORMED` (§3.4.2).
    pub fn esc(&mut self) -> Result<Vec<u8>, MdCodecError> {
        let mut out = Vec::new();
        let mut it = self.rest.iter().enumerate();
        while let Some((_, b)) = it.next() {
            if *b != 0 {
                out.push(*b);
                continue;
            }
            match it.next() {
                Some((_, &ESC_ZERO)) => out.push(0),
                Some((i, &ESC_END)) => {
                    let used = i.checked_add(1).ok_or_else(|| malformed("key too long"))?;
                    self.rest = self
                        .rest
                        .get(used..)
                        .ok_or_else(|| malformed("key truncated"))?;
                    return Ok(out);
                }
                _ => return Err(malformed("bad escape: 0x00 not followed by 0xFF or 0x01")),
            }
        }
        Err(malformed("unterminated escaped component"))
    }

    pub fn digest_sha256(&mut self) -> Result<[u8; 32], MdCodecError> {
        if self.byte()? != DIGEST_SHA256 {
            return Err(malformed("unknown digest algorithm"));
        }
        self.take::<32>()
    }

    /// Bytes not yet read.
    pub fn remaining(&self) -> &'a [u8] {
        self.rest
    }

    /// Succeeds only when every byte was consumed (trailing bytes are `MD_KEY_MALFORMED`).
    pub fn finish(self) -> Result<(), MdCodecError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(malformed("trailing bytes after the last component"))
        }
    }
}

/// A reader over tuple components `rest` that follow a prefix the caller already matched byte for byte (an index
/// scan's fixed `bucket ‖ field ‖ value` prefix, whose typed value has no reader).
pub(crate) fn tail_reader(rest: &[u8]) -> KeyReader<'_> {
    KeyReader { rest }
}

/// Decodes and checks the common header of `key`, returning a reader positioned at the family tuple.
pub fn read_header(key: &[u8]) -> Result<(KeyHeader, KeyReader<'_>), MdCodecError> {
    if key.len() > MAX_KEY_LEN {
        return Err(MdCodecError::BoundExceeded("key above 4,096 bytes"));
    }
    let mut r = KeyReader { rest: key };
    if r.byte()? != KEY_FORMAT_V1 {
        return Err(malformed("unknown key_format"));
    }
    let domain =
        DomainClass::from_byte(r.byte()?).ok_or_else(|| malformed("unknown domain_class"))?;
    let mut h = KeyHeader {
        domain,
        tenant: None,
        namespace: None,
        restore: None,
        admin_scope: None,
        family: 0,
        record_family: 0,
    };
    match domain {
        DomainClass::Namespace => {
            h.tenant = Some(r.id()?);
            h.namespace = Some(r.id()?);
        }
        DomainClass::NamespaceStaging => {
            h.tenant = Some(r.id()?);
            h.namespace = Some(r.id()?);
            h.restore = Some(r.id()?);
        }
        DomainClass::Administrative => match r.byte()? {
            0x00 => h.admin_scope = Some(AdminScope::System),
            0x01 => {
                let t = r.id()?;
                h.tenant = Some(t);
                h.admin_scope = Some(AdminScope::Tenant(t));
            }
            _ => return Err(malformed("unknown administrative scope")),
        },
        DomainClass::Infrastructure | DomainClass::Deployment => {}
    }
    h.family = r.byte()?;
    h.record_family = h.family;
    let ns = matches!(
        domain,
        DomainClass::Namespace | DomainClass::NamespaceStaging
    );
    if ns && h.family == FAMILY_OBJECT_GROUP {
        // the logical family follows bucket_id ‖ esc(key); the returned reader still starts at bucket_id
        let mut peek = KeyReader { rest: r.rest };
        peek.id()?;
        peek.esc()?;
        h.record_family = peek.byte()?;
    }
    Ok((h, r))
}

/// `strinc(b)`: drop trailing `0xFF` bytes and increment the last remaining byte. An empty or all-`0xFF` input is an
/// error, never an open-ended range (§3.4.3, INV-MD-07).
pub fn strinc(b: &[u8]) -> Result<Vec<u8>, MdCodecError> {
    let keep = b
        .iter()
        .rposition(|x| *x != 0xFF)
        .ok_or_else(|| malformed("strinc of an empty or all-0xFF key"))?;
    let mut out = b
        .get(..=keep)
        .ok_or_else(|| malformed("strinc bound"))?
        .to_vec();
    let last = out
        .last_mut()
        .ok_or_else(|| malformed("strinc of an empty key"))?;
    *last = last
        .checked_add(1)
        .ok_or_else(|| malformed("strinc overflow"))?; // cannot fail: last != 0xFF
    Ok(out)
}

/// A half-open scan range `[start, end)`; both bounds lie inside one family header (INV-MD-07).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRange {
    pub start: Vec<u8>,
    pub end: Vec<u8>,
}

fn with(h: &[u8], tail: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut v = h.to_vec();
    tail(&mut v);
    v
}

/// Prefix `P` within family header `H`: `[H + esc_unterminated(P), strinc(start))`. The empty prefix gives
/// `[H, strinc(H))`.
pub fn prefix_range(h: &[u8], prefix: &[u8]) -> Result<KeyRange, MdCodecError> {
    // SEAM-03 INV-MD-07: both bounds extend the family header H, never an open-ended or cross-family range
    let start = with(h, |v| esc_into(v, prefix, false));
    let end = strinc(&start)?;
    Ok(KeyRange { start, end })
}

/// Exclusive start after key `K` when `K` is the last tuple component (StartAfter, token resume on ObjectHead):
/// `H + esc(K) + 0x00`.
pub fn start_after_last(h: &[u8], k: &[u8]) -> Vec<u8> {
    with(h, |v| {
        esc_into(v, k, true);
        v.push(0x00);
    })
}

/// Skip every entry of key `K` when more tuple components follow: `strinc(H + esc(K))`.
pub fn skip_key(h: &[u8], k: &[u8]) -> Result<Vec<u8>, MdCodecError> {
    strinc(&with(h, |v| esc_into(v, k, true)))
}

/// Delimiter skip after common prefix `CP`: seek to `strinc(H + esc_unterminated(CP))` ([ARCH] MVP §13 L993).
pub fn delimiter_skip(h: &[u8], common_prefix: &[u8]) -> Result<Vec<u8>, MdCodecError> {
    strinc(&with(h, |v| esc_into(v, common_prefix, false)))
}

fn scope_violation(w: &'static str) -> MdCodecError {
    MdCodecError::ScopeViolation(w)
}

/// The key header one namespace scope may address: `key_format, 0x30, tenant_id, namespace_id` (§3.4.1). Built only
/// from the scope's own IDs, never from a request field (INV-MD-02). Every scan, transaction member and continuation the
/// broker accepts for the scope is checked against it here (INV-MD-04, INV-MD-07).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeHeader(Vec<u8>);

impl ScopeHeader {
    /// A namespace-domain scope (`0x30`); zero IDs are rejected.
    pub fn namespace(tenant: &[u8; 16], namespace: &[u8; 16]) -> Result<Self, MdCodecError> {
        let mut k = KeyBuf::start(DomainClass::Namespace);
        k.id(tenant)?.id(namespace)?;
        Ok(Self(k.0))
    }

    /// The scope bytes (header without a family).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The family header `H` of family `f` inside this scope.
    pub fn family(&self, f: u8) -> Vec<u8> {
        with(&self.0, |v| v.push(f))
    }

    /// A prefix scan of family `f`: `[H + esc_unterminated(P), strinc(..))`; the empty prefix is `[H, strinc(H))`.
    pub fn prefix_scan(&self, f: u8, prefix: &[u8]) -> Result<KeyRange, MdCodecError> {
        prefix_range(&self.family(f), prefix)
    }

    /// Confines a requested scan `[start, end)` to family `f` of this scope.
    pub fn confine_scan(&self, f: u8, start: &[u8], end: &[u8]) -> Result<KeyRange, MdCodecError> {
        let h = self.family(f);
        let limit = strinc(&h)?;
        // SEAM-03 INV-MD-07: both bounds inside the family header; no reverse, empty, boundary or foreign scan
        if !start.starts_with(&h) {
            return Err(scope_violation(
                "scan start outside the scope's family header",
            ));
        }
        if start >= end {
            return Err(scope_violation("reverse or empty scan"));
        }
        if end > limit.as_slice() {
            return Err(scope_violation("scan end beyond strinc(header)"));
        }
        Ok(KeyRange {
            start: start.to_vec(),
            end: end.to_vec(),
        })
    }

    /// A transaction member must carry exactly this scope's header and a family byte.
    pub fn check_member(&self, key: &[u8]) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-04: a transaction has one scope; a member of another namespace or domain is forged
        if key.len() <= self.0.len() || !key.starts_with(&self.0) {
            return Err(scope_violation("transaction member outside the scope"));
        }
        Ok(())
    }

    /// A continuation's resume key must lie inside family `f` of this scope (`[H, strinc(H))`).
    pub fn check_resume(&self, f: u8, resume: &[u8]) -> Result<(), MdCodecError> {
        let h = self.family(f);
        // SEAM-03 INV-MD-07: a foreign continuation never resumes a scan
        if !resume.starts_with(&h) {
            return Err(scope_violation(
                "continuation outside the scope's family header",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    const T: [u8; 16] = [0x11; 16];
    const N: [u8; 16] = [0x22; 16];

    fn enc(bytes: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        esc_into(&mut v, bytes, true);
        v
    }

    #[test]
    fn header_round_trip_every_domain() {
        let ns = KeyBuf::namespace(&T, &N, 0x10).unwrap();
        let (h, r) = read_header(ns.as_bytes()).unwrap();
        assert_eq!(
            (h.domain, h.tenant, h.namespace, h.family),
            (DomainClass::Namespace, Some(T), Some(N), 0x10)
        );
        r.finish().unwrap();
        let st = KeyBuf::staging(&T, &N, &[0x44; 16], 0x10).unwrap();
        assert_eq!(
            read_header(st.as_bytes()).unwrap().0.restore,
            Some([0x44; 16])
        );
        let ad = KeyBuf::administrative(AdminScope::Tenant(T), 0x05).unwrap();
        assert_eq!(
            read_header(ad.as_bytes()).unwrap().0.admin_scope,
            Some(AdminScope::Tenant(T))
        );
        let sys = KeyBuf::administrative(AdminScope::System, 0x05).unwrap();
        assert_eq!(sys.as_bytes(), &[0x01, 0x20, 0x00, 0x05]);
        assert_eq!(KeyBuf::infrastructure(0x19).as_bytes(), &[0x01, 0x10, 0x19]);
        assert_eq!(KeyBuf::deployment(0x05).as_bytes(), &[0x01, 0x40, 0x05]);
    }

    #[test]
    fn zero_ids_rejected_except_where_marked() {
        assert!(KeyBuf::namespace(&[0; 16], &N, 0x10).is_err());
        assert!(KeyBuf::namespace(&T, &[0; 16], 0x10).is_err());
        let mut k = KeyBuf::infrastructure(0x0A);
        k.id_or_zero(None).unwrap();
        let (_, mut r) = read_header(k.as_bytes()).unwrap();
        assert_eq!(r.id_or_zero().unwrap(), None);
        let (_, mut r) = read_header(k.as_bytes()).unwrap();
        assert!(r.id().is_err());
    }

    #[test]
    fn components_round_trip_and_order() {
        let mut k = KeyBuf::infrastructure(0x01);
        k.u16(7)
            .u32(8)
            .u64(9)
            .inv_u64(10)
            .esc(b"a\0b")
            .digest_sha256(&[0xAB; 32]);
        let (_, mut r) = read_header(k.as_bytes()).unwrap();
        assert_eq!(
            (r.u16().unwrap(), r.u32().unwrap(), r.u64().unwrap()),
            (7, 8, 9)
        );
        assert_eq!(r.inv_u64().unwrap(), 10);
        assert_eq!(r.esc().unwrap(), b"a\0b".to_vec());
        assert_eq!(r.digest_sha256().unwrap(), [0xAB; 32]);
        r.finish().unwrap();
        // inv_u64 sorts newest (largest) first
        let a = KeyBuf::infrastructure(1)
            .inv_u64(5)
            .clone()
            .finish()
            .unwrap();
        let b = KeyBuf::infrastructure(1)
            .inv_u64(6)
            .clone()
            .finish()
            .unwrap();
        assert!(b < a);
    }

    #[test]
    fn typed_values_preserve_order() {
        fn t(v: TypedValue<'_>) -> Vec<u8> {
            let mut k = KeyBuf::infrastructure(0x01);
            k.typed(v).unwrap();
            k.finish().unwrap()
        }
        let i: Vec<_> = [i64::MIN, -5, -1, 0, 1, i64::MAX]
            .iter()
            .map(|v| t(TypedValue::I64(*v)))
            .collect();
        assert!(i.windows(2).all(|w| w[0] < w[1]));
        let f: Vec<_> = [
            f64::NEG_INFINITY,
            -2.5,
            -0.5,
            0.0,
            1e-300,
            3.0,
            f64::INFINITY,
        ]
        .iter()
        .map(|v| t(TypedValue::F64(*v)))
        .collect();
        assert!(f.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(t(TypedValue::F64(-0.0)), t(TypedValue::F64(0.0)));
        let mut k = KeyBuf::infrastructure(0x01);
        assert!(k.typed(TypedValue::F64(f64::NAN)).is_err());
        assert!(k.typed(TypedValue::Bytes(&[0u8; 513])).is_err());
        assert!(k.typed(TypedValue::Bytes(&[0u8; 512])).is_ok());
        assert!(t(TypedValue::Bool(false)) < t(TypedValue::Bool(true)));
    }

    /// CT-MD-01: `a < b` iff `enc(a) < enc(b)`, including strings with `0x00`/`0xFF` and prefixes of each other.
    #[test]
    fn ct_md_01_escape_order_property() {
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let alphabet = [0x00u8, 0x01, 0x02, 0x61, 0xFE, 0xFF];
        let mut samples: Vec<Vec<u8>> =
            vec![vec![], vec![0], vec![0, 0], vec![0xFF], vec![0, 0xFF]];
        for _ in 0..400 {
            let len = (next() % 6) as usize;
            samples.push((0..len).map(|_| alphabet[(next() % 6) as usize]).collect());
        }
        for a in &samples {
            let key = KeyBuf::infrastructure(1).esc(a).clone().finish().unwrap();
            let (_, mut r) = read_header(&key).unwrap();
            assert_eq!(&r.esc().unwrap(), a);
            for b in &samples {
                assert_eq!(a.cmp(b), enc(a).cmp(&enc(b)), "{a:?} vs {b:?}");
            }
        }
        // falsification: a terminator without escaping breaks the property, so the check above can fail:
        // raw "" < "\0", but naive("") = 00 01 sorts after naive("\0") = 00 00 01
        let naive = |v: &[u8]| [v, &[0x00, 0x01][..]].concat();
        assert_ne!(
            b"".as_slice().cmp(b"\0".as_slice()),
            naive(b"").cmp(&naive(b"\0"))
        );
        assert_eq!(
            b"".as_slice().cmp(b"\0".as_slice()),
            enc(b"").cmp(&enc(b"\0"))
        );
    }

    /// CT-MD-02: malformed escapes and trailing bytes are rejected.
    #[test]
    fn ct_md_02_malformed_rejected() {
        for bad in [
            &[0x00u8, 0x02][..],
            &[0x61, 0x00][..],
            &[0x61][..],
            &[0x00, 0x00, 0x01][..],
        ] {
            let k = [&[0x01, 0x10, 0x01][..], bad].concat();
            let (_, mut r) = read_header(&k).unwrap();
            assert!(r.esc().is_err(), "{bad:?}");
        }
        let k = [&[0x01, 0x10, 0x01][..], &enc(b"ok")[..], &[0x99][..]].concat();
        let (_, mut r) = read_header(&k).unwrap();
        assert_eq!(r.esc().unwrap(), b"ok");
        assert!(r.finish().is_err());
        assert!(read_header(&[0x02, 0x10, 0x01]).is_err());
        assert!(read_header(&[0x01, 0x99, 0x01]).is_err());
        assert!(read_header(&[0x01, 0x20, 0x07, 0x01]).is_err());
        assert!(read_header(&vec![0x01; MAX_KEY_LEN + 1]).is_err());
    }

    /// CT-MD-03: strinc and prefix ranges cover exactly the prefix set.
    #[test]
    fn ct_md_03_strinc_and_ranges() {
        assert_eq!(strinc(&[0x01, 0x02]).unwrap(), vec![0x01, 0x03]);
        assert_eq!(strinc(&[0x01, 0xFF, 0xFF]).unwrap(), vec![0x02]);
        assert!(strinc(&[]).is_err());
        assert!(strinc(&[0xFF, 0xFF]).is_err());
        let h = KeyBuf::namespace(&T, &N, 0x10).unwrap();
        let mut hb = h.clone();
        hb.id(&[0x33; 16]).unwrap();
        let hb = hb.as_bytes().to_vec();
        for prefix in [&b""[..], b"a/", b"a\0", b"\xFF", b"a\xFF\xFF"] {
            let r = prefix_range(&hb, prefix).unwrap();
            for key in [
                &b""[..],
                b"a",
                b"a/",
                b"a/b",
                b"a\0",
                b"a\0z",
                b"\xFF",
                b"\xFF\0",
                b"a\xFF\xFF",
                b"a\xFF\xFFq",
                b"b",
            ] {
                let full = [&hb[..], &enc(key)[..]].concat();
                let inside = r.start <= full && full < r.end;
                assert_eq!(
                    inside,
                    key.starts_with(prefix),
                    "prefix {prefix:?} key {key:?}"
                );
            }
        }
        // StartAfter excludes K itself and includes its successors; skip_key passes every tuple under K
        let after = start_after_last(&hb, b"a");
        assert!([&hb[..], &enc(b"a")[..]].concat() < after);
        assert!(after <= [&hb[..], &enc(b"a\0")[..]].concat());
        let skip = skip_key(&hb, b"a").unwrap();
        assert!([&hb[..], &enc(b"a")[..], &[0xFF; 20][..]].concat() < skip);
        assert!(delimiter_skip(&hb, b"a/").unwrap() > [&hb[..], &enc(b"a/zzz")[..]].concat());
    }
}
