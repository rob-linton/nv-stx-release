//! SEAM-03 record family registry (§3.4.4-§3.4.7) and per-family key validation.
//!
//! The table in `families_table.rs` is generated from the seam document by `tools/fixture-ref/md_registry.py`, the
//! same tool that renders `schemas/records/md/key-layout.v1.toml`; `tests/ct_md_registry.rs` checks the two agree.
//! Irregular tuples have a named [`Shape`] whose rules (the §3.4.2 zero-when-absent fields and conditional suffixes)
//! live here.

use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyHeader, KeyReader, read_header};

/// The four family registries. NamespaceStaging (`0x31`) keys use the Namespace registry verbatim (§3.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    Namespace,
    Infrastructure,
    Administrative,
    Deployment,
}

impl Domain {
    pub fn of(d: DomainClass) -> Self {
        match d {
            DomainClass::Namespace | DomainClass::NamespaceStaging => Self::Namespace,
            DomainClass::Infrastructure => Self::Infrastructure,
            DomainClass::Administrative => Self::Administrative,
            DomainClass::Deployment => Self::Deployment,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::Infrastructure => "infrastructure",
            Self::Administrative => "administrative",
            Self::Deployment => "deployment",
        }
    }
}

/// Tuple component encodings (§3.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Comp {
    Id,
    U8,
    U16,
    U32,
    U64,
    InvU64,
    Esc,
    Digest,
    Typed,
}

impl Comp {
    pub fn name(self) -> &'static str {
        match self {
            Self::Id => "id128",
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::InvU64 => "inv_u64",
            Self::Esc => "esc",
            Self::Digest => "digest",
            Self::Typed => "typed_value",
        }
    }
}

/// Families whose tuple has a rule beyond "read every component, IDs non-zero".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Plain,
    /// `0x05`: `scope_id` zero exactly for Namespace (`0x01`) and System (`0x05`) kinds.
    PolicyStripe,
    /// `0x07`: subject row (`0x01` Principal / `0x02` Group, ID) or SID lookup row (`0xFF`, `sid:esc` ≤ 68 bytes).
    IdentityMapping,
    /// `0x60`, `0x61`, `0x63`, `0x64`: `scope_id` zero exactly for `scope_kind` `0x01` System.
    QuotaScope,
    /// `0x80`: `scope_id` zero means a namespace-level binding; `binding_id` zero, exactly with generation 0, is the
    /// scope's binding-set head row (§3.6.11 R23).
    PluginBinding,
    /// `0x81`: `binding_id` zero (with `binding_gen` 0) is the version-level release row.
    ProcessingState,
    /// `0xB0`: `sub:u64` suffix only for kinds `0x05` and `0x0B`.
    BackupRecord,
    /// Infrastructure `0x0A`: tenant/namespace/user IDs zero-when-absent per grant kind (SEAM-21 §3.8.1).
    BudgetGrant,
    /// Administrative `0x0C`: `issuer` and `subject` at most 512 bytes each.
    AccountMapping,
    /// Namespace `0xE7` (D37 K-6): `bucket_id`, `esc(key)`, a grouped logical family byte, then that family's tuple
    /// without its `bucket_id` and `key` ([`GROUPED`]).
    ObjectGroup,
    /// Namespace `0x1A` ReadLease (#1140): the leased record's family byte, one of [`READ_LEASED`], then that record's
    /// own key remainder, which must validate as that family's key under the same header.
    ReadLease,
    /// Administrative `0x2C` (S5.8 slice 3): the bare key (no tuple) is `system.super-admin`'s first-grant marker; a
    /// 16-byte `role_id` suffix is the marker of that other role, never `system.super-admin` (one marker per role).
    SystemFirstGrant,
}

/// The logical families an ObjectGroup `0xE7` key may carry (D37 key layout K1/K2); any other is `MD_KEY_MALFORMED`.
pub const GROUPED: [u8; 7] = [0x11, 0x12, 0x16, 0x19, 0x20, 0x22, 0x81];

/// The families a ReadLease row may lease (SEAM-03 §3.4.4 `0x1A`; `md_registry.py` checks the document's list).
/// ObjectTags `0x15` since #1662 (CP-019 leases it: every held GET reads its version's tag row). StripeDescriptor
/// `0x25` since S4.12 (code first; the document's list follows in the daily docs PR): a GET of an erasure-coded object
/// reads its stripe's descriptor, so without it no such GET's reads were leasable. DerivedArtifact `0x17` since S3.5
/// slice 3a (code first; the document's list follows in the daily docs PR): a GET of a derived version reads its
/// lineage row in the version's snapshot (SEAM-16 INV-EXT-27), so the allowed read stays leasable.
pub const READ_LEASED: [u8; 13] = [
    0x03, 0x05, 0x06, 0x08, 0x10, 0x11, 0x15, 0x17, 0x20, 0x22, 0x25, 0x45, 0x81,
];

/// One registry row.
#[derive(Debug)]
pub struct Family {
    pub domain: Domain,
    pub tag: u8,
    pub name: &'static str,
    pub shape: Shape,
    pub optional: bool,
    pub tuple: &'static [(&'static str, Comp)],
}

macro_rules! f {
    ($d:expr, $t:expr, $n:expr, $s:expr, $o:expr, [$($c:expr),*]) => {
        Family { domain: $d, tag: $t, name: $n, shape: $s, optional: $o, tuple: &[$($c),*] }
    };
}

// generated by tools/fixture-ref/md_registry.py: kept byte-identical to the generator's output (`--check`)
#[rustfmt::skip]
#[path = "families_table.rs"]
mod table;

/// Every registered family (132 at SEAM-03 v0.1; 133 since 0.16; 135 with D37 K-6's ObjectGroup `0xE7` and ReadLease
/// `0x1A`; 136 with D37 K2's RecordOwner `0x2B`; 137 with WP-D2-04's JobIdempotencyIndex `0x86`; 138 with q90's
/// NodeWindow `0x1B`; 139 with P9's administrative ClusterBootstrap `0x2B`; 140 with S6.23 C1's infrastructure
/// MemberLease `0x21`; 141 with S6.23 M2's infrastructure ClusterMembership `0x22`; 142 with S6.23's infrastructure
/// NodeMdCapabilities `0x23`; 144 with S6.23 (b2)'s namespace UnstampedDeleteMark `0x1C` and infrastructure
/// DeleteMarkFloor `0x24`; 145 with S4.2-C's administrative SystemFirstGrant `0x2C`; 146 with S4.19's UsageDelta
/// `0x64`; 147 with S4.2-D's administrative SystemRoot `0x2D`).
pub fn all() -> &'static [Family] {
    table::FAMILIES
}

/// The registry row for `(domain, tag)`.
pub fn lookup(domain: Domain, tag: u8) -> Option<&'static Family> {
    table::FAMILIES
        .iter()
        .find(|f| f.domain == domain && f.tag == tag)
}

/// Administrative tags `0x10`-`0x1F` are SEAM-25's billing families; none is registered here yet.
pub fn reserved(domain: Domain, tag: u8) -> Option<&'static str> {
    (domain == Domain::Administrative && (0x10..=0x1F).contains(&tag)).then_some("SEAM-25")
}

const MAX_SID: usize = 68;
const MAX_ACCOUNT_ESC: usize = 512;

fn bad(why: &'static str) -> MdCodecError {
    MdCodecError::KeyMalformed(why)
}

fn bounded_esc(r: &mut KeyReader<'_>, max: usize, why: &'static str) -> Result<(), MdCodecError> {
    if r.esc()?.len() > max {
        return Err(MdCodecError::BoundExceeded(why));
    }
    Ok(())
}

fn read_typed(r: &mut KeyReader<'_>) -> Result<(), MdCodecError> {
    match r.byte()? {
        0x01 => match r.byte()? {
            0x00 | 0x01 => Ok(()),
            _ => Err(bad("bool index value not 0x00/0x01")),
        },
        0x02..=0x05 => r.u64().map(|_| ()),
        0x06 | 0x07 => bounded_esc(r, crate::key::MAX_TYPED_LEN, "typed value above 512 bytes"),
        _ => Err(bad("unknown typed_value tag")),
    }
}

fn read_comp(r: &mut KeyReader<'_>, c: Comp) -> Result<(), MdCodecError> {
    match c {
        Comp::Id => r.id().map(|_| ()),
        Comp::U8 => r.byte().map(|_| ()),
        Comp::U16 => r.u16().map(|_| ()),
        Comp::U32 => r.u32().map(|_| ()),
        Comp::U64 => r.u64().map(|_| ()),
        Comp::InvU64 => r.inv_u64().map(|_| ()),
        Comp::Esc => r.esc().map(|_| ()),
        Comp::Digest => r.digest_sha256().map(|_| ()),
        Comp::Typed => read_typed(r),
    }
}

fn rest(r: &mut KeyReader<'_>, f: &Family, from: usize) -> Result<(), MdCodecError> {
    for (_, c) in f.tuple.iter().skip(from) {
        read_comp(r, *c)?;
    }
    Ok(())
}

fn present(id: &Option<[u8; 16]>, want: bool) -> Result<(), MdCodecError> {
    if id.is_some() == want {
        Ok(())
    } else {
        Err(bad("zero-when-absent field does not match its kind"))
    }
}

/// Decodes `key`, finds its family and checks the whole tuple: every component present, IDs non-zero except the
/// §3.4.2 zero-when-absent fields under their conditions, no trailing bytes. Unknown and reserved tags are
/// `MD_KEY_MALFORMED`.
pub fn validate_key(key: &[u8]) -> Result<(KeyHeader, &'static Family), MdCodecError> {
    // SEAM-03 INV-MD-06: keys are parsed only by this crate, against the registry, never ad hoc
    let (h, mut r) = read_header(key)?;
    let domain = Domain::of(h.domain);
    if reserved(domain, h.family).is_some() {
        return Err(bad("family tag reserved for another seam"));
    }
    let f = lookup(domain, h.family).ok_or_else(|| bad("unregistered family tag"))?;
    match f.shape {
        Shape::Plain => rest(&mut r, f, 0)?,
        Shape::AccountMapping => {
            for (_, c) in f.tuple {
                if *c == Comp::Esc {
                    bounded_esc(
                        &mut r,
                        MAX_ACCOUNT_ESC,
                        "AccountMapping issuer/subject above 512 bytes",
                    )?;
                } else {
                    read_comp(&mut r, *c)?;
                }
            }
        }
        Shape::PolicyStripe => {
            // SEAM-03 OD-MD-24: Principal/Tenant/System mirror kinds 0x03-0x05 on the default (a) (D20)
            let kind = r.byte()?;
            let id = r.id_or_zero()?;
            match kind {
                0x01 | 0x05 => present(&id, false)?,
                0x02..=0x04 => present(&id, true)?,
                _ => return Err(bad("unknown PolicyStripe scope_kind")),
            }
            rest(&mut r, f, 2)?;
        }
        Shape::QuotaScope => {
            let kind = r.byte()?;
            let id = r.id_or_zero()?;
            match kind {
                0x00 => return Err(bad("scope_kind 0 is invalid")),
                0x01 => present(&id, false)?,
                _ => present(&id, true)?,
            }
            rest(&mut r, f, 2)?;
        }
        Shape::PluginBinding => {
            r.id_or_zero()?;
            // §3.4.2 (R23): binding_id zero, exactly with generation 0, is the scope's binding-set head row
            let binding = r.id_or_zero()?;
            let gen_ = r.inv_u64()?;
            if binding.is_none() != (gen_ == 0) {
                return Err(bad(
                    "binding-set head row needs binding_id 0 with generation 0",
                ));
            }
        }
        Shape::ProcessingState => {
            let binding = r.id_or_zero()?;
            let gen_ = r.u64()?;
            if binding.is_none() && gen_ != 0 {
                return Err(bad("version-level release row needs binding_gen 0"));
            }
            rest(&mut r, f, 2)?;
        }
        Shape::ObjectGroup => {
            r.id()?;
            r.esc()?;
            let logical = r.byte()?;
            let lf = GROUPED
                .contains(&logical)
                .then(|| lookup(Domain::Namespace, logical))
                .flatten()
                .ok_or_else(|| bad("family not grouped under ObjectGroup"))?;
            if lf.shape == Shape::ProcessingState {
                let binding = r.id_or_zero()?;
                let gen_ = r.u64()?;
                if binding.is_none() && gen_ != 0 {
                    return Err(bad("version-level release row needs binding_gen 0"));
                }
            }
            // the logical tuple without what the group prefix carries (and, for 0x81, what was just read)
            let skip = if lf.shape == Shape::ProcessingState {
                2
            } else {
                0
            };
            for (name, c) in lf.tuple.iter().skip(skip) {
                if *name != "bucket_id" && *name != "key" {
                    read_comp(&mut r, *c)?;
                }
            }
        }
        Shape::SystemFirstGrant => {
            // SEAM-03 INV-MD-06: 4 bytes (empty tuple) is super-admin's marker, 20 bytes the suffixed role's; the
            // super-admin role is never suffixed, so no two keys stand for one role
            if !r.remaining().is_empty()
                && r.id()? == crate::records::system_first_grant::SUPER_ADMIN_ROLE_ID
            {
                return Err(bad("SystemFirstGrant suffixed with system.super-admin"));
            }
        }
        Shape::IdentityMapping => {
            if r.remaining().first() == Some(&0xFF) {
                r.byte()?;
                // a SID longer than 68 bytes cannot exist (SEAM-14 Sid: ≤ 15 sub-authorities): malformed, not a bound
                if r.esc()?.len() > MAX_SID {
                    return Err(bad("SID above 68 bytes"));
                }
            } else {
                match r.byte()? {
                    0x01 | 0x02 => r.id().map(|_| ())?,
                    _ => return Err(bad("unknown IdentityMapping subject_kind")),
                }
            }
        }
        Shape::BackupRecord => {
            let kind = r.byte()?;
            if kind == 0 {
                return Err(bad("BackupRecord kind 0 is invalid"));
            }
            r.id()?;
            if kind == 0x05 || kind == 0x0B {
                r.u64()?;
            }
        }
        Shape::BudgetGrant => {
            let tenant = r.id_or_zero()?;
            let kind = r.byte()?;
            let ns = r.id_or_zero()?;
            let user = r.id_or_zero()?;
            let (t, n, u) = match kind {
                0x00 => (false, false, false),
                0x01 => (true, true, false),
                0x02 => (true, true, true),
                0x03 => (true, false, false),
                0x04 => (true, false, true),
                _ => return Err(bad("unknown BudgetGrant grant_kind")),
            };
            present(&tenant, t)?;
            present(&ns, n)?;
            present(&user, u)?;
        }
        Shape::ReadLease => {
            // the leased record's key is this key without its 0x1A byte: same header, its family, its remainder
            let rest = r.remaining();
            let leased = rest
                .first()
                .ok_or_else(|| bad("ReadLease row without its leased family"))?;
            if !READ_LEASED.contains(leased) {
                return Err(bad("ReadLease row of a family that takes no lease"));
            }
            let header = key
                .len()
                .checked_sub(rest.len().saturating_add(1))
                .and_then(|n| key.get(..n))
                .ok_or_else(|| bad("ReadLease row header"))?;
            let mut inner = Vec::with_capacity(key.len());
            inner.extend_from_slice(header);
            inner.extend_from_slice(rest);
            validate_key(&inner)?;
            return Ok((h, f));
        }
    }
    r.finish()?;
    Ok((h, f))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::key::KeyBuf;

    const T: [u8; 16] = [0x11; 16];
    const N: [u8; 16] = [0x22; 16];
    const X: [u8; 16] = [0x5A; 16];

    fn ns(tag: u8) -> KeyBuf {
        KeyBuf::namespace(&T, &N, tag).unwrap()
    }

    #[test]
    fn registry_size_and_lookup() {
        assert_eq!(all().len(), 147);
        assert_eq!(lookup(Domain::Namespace, 0x64).unwrap().name, "UsageDelta");
        assert_eq!(
            lookup(Domain::Namespace, 0x1C).unwrap().name,
            "UnstampedDeleteMark"
        );
        assert_eq!(
            lookup(Domain::Infrastructure, 0x24).unwrap().name,
            "DeleteMarkFloor"
        );
        assert_eq!(
            lookup(Domain::Infrastructure, 0x23).unwrap().name,
            "NodeMdCapabilities"
        );
        assert_eq!(
            lookup(Domain::Infrastructure, 0x21).unwrap().name,
            "MemberLease"
        );
        assert_eq!(
            lookup(Domain::Administrative, 0x2C).unwrap().name,
            "SystemFirstGrant"
        );
        assert_eq!(
            lookup(Domain::Administrative, 0x2D).unwrap().name,
            "SystemRoot"
        );
        assert_eq!(
            lookup(Domain::Infrastructure, 0x22).unwrap().name,
            "ClusterMembership"
        );
        assert_eq!(lookup(Domain::Namespace, 0x10).unwrap().name, "ObjectHead");
        assert_eq!(
            lookup(Domain::Infrastructure, 0x19).unwrap().name,
            "EndpointRecord"
        );
        assert_eq!(lookup(Domain::Deployment, 0x02).unwrap().name, "SafePoint");
        assert!(lookup(Domain::Administrative, 0x15).is_none());
        assert_eq!(reserved(Domain::Administrative, 0x15), Some("SEAM-25"));
    }

    #[test]
    fn plain_family_both_ways() {
        let mut k = ns(0x10);
        k.id(&X).unwrap().esc(b"a/b");
        let key = k.finish().unwrap();
        assert_eq!(validate_key(&key).unwrap().1.name, "ObjectHead");
        let mut t = key.clone();
        t.push(0);
        assert!(validate_key(&t).is_err());
        assert!(validate_key(&key[..key.len() - 1]).is_err());
    }

    fn ok(k: KeyBuf) -> bool {
        validate_key(&k.finish().unwrap()).is_ok()
    }

    /// The lease row of `key` as CP-019's `read_lease::lease_key` builds it: `0x1A` inserted before the family byte.
    fn lease_of(key: &[u8]) -> Vec<u8> {
        let mut k = key[..34].to_vec();
        k.push(0x1A);
        k.extend_from_slice(&key[34..]);
        k
    }

    #[test]
    fn a_read_lease_row_carries_a_valid_key_of_a_leased_family() {
        let mut head = ns(0x10);
        head.id(&X).unwrap().esc(b"a/b");
        let head = head.finish().unwrap();
        // ALLOW: the lease row of an ObjectHead and of the version release row (zero binding)
        assert_eq!(validate_key(&lease_of(&head)).unwrap().1.name, "ReadLease");
        let mut rel = ns(0x81);
        rel.id_or_zero(None)
            .unwrap()
            .u64(0)
            .id(&X)
            .unwrap()
            .esc(b"k")
            .id(&T)
            .unwrap();
        assert!(validate_key(&lease_of(&rel.finish().unwrap())).is_ok());
        // ALLOW: the lease row of an ObjectTags row (CP-019 leases it since #1662: every held GET reads its version's
        // tag row)
        let mut tags = ns(0x15);
        tags.id(&X).unwrap().esc(b"a/b").id(&T).unwrap();
        assert_eq!(
            validate_key(&lease_of(&tags.finish().unwrap()))
                .unwrap()
                .1
                .name,
            "ReadLease"
        );
        // ALLOW (S3.5 slice 3a): the lease row of a DerivedArtifact 0x17 lineage row, which a derived version's GET reads
        let mut lineage = ns(0x17);
        lineage
            .id(&X)
            .unwrap()
            .esc(b"a/b")
            .id(&T)
            .unwrap()
            .id(&X)
            .unwrap();
        assert_eq!(
            validate_key(&lease_of(&lineage.finish().unwrap()))
                .unwrap()
                .1
                .name,
            "ReadLease"
        );
        // DENY: an unleased family (ObjectVersionOrder), a lease of a lease, a malformed remainder, no family byte,
        // a trailing byte
        let mut order = ns(0x19);
        order.id(&X).unwrap().esc(b"k").inv_u64(5);
        assert!(validate_key(&lease_of(&order.finish().unwrap())).is_err());
        assert!(validate_key(&lease_of(&lease_of(&head))).is_err());
        assert!(validate_key(&lease_of(&head[..head.len() - 1])).is_err());
        assert!(validate_key(&ns(0x1A).finish().unwrap()).is_err());
        let mut t = lease_of(&head);
        t.push(0);
        assert!(validate_key(&t).is_err());
    }

    #[test]
    fn policy_stripe_zero_rules() {
        let stripe = |kind: u8, id: Option<&[u8; 16]>| {
            let mut k = ns(0x05);
            k.u8(kind).id_or_zero(id).unwrap().u16(3);
            k
        };
        assert!(ok(stripe(0x01, None)));
        assert!(!ok(stripe(0x01, Some(&X))));
        assert!(ok(stripe(0x02, Some(&X))));
        assert!(!ok(stripe(0x02, None)));
        assert!(ok(stripe(0x05, None)));
        assert!(!ok(stripe(0x06, Some(&X))));
    }

    #[test]
    fn budget_grant_kinds() {
        let grant = |t: Option<&[u8; 16]>, kind: u8, n: Option<&[u8; 16]>, u: Option<&[u8; 16]>| {
            let mut k = KeyBuf::infrastructure(0x0A);
            k.id_or_zero(t)
                .unwrap()
                .u8(kind)
                .id_or_zero(n)
                .unwrap()
                .id_or_zero(u)
                .unwrap();
            k
        };
        assert!(ok(grant(None, 0x00, None, None)));
        assert!(!ok(grant(Some(&T), 0x00, None, None)));
        assert!(ok(grant(Some(&T), 0x01, Some(&N), None)));
        assert!(!ok(grant(Some(&T), 0x01, Some(&N), Some(&X))));
        assert!(ok(grant(Some(&T), 0x04, None, Some(&X))));
        assert!(!ok(grant(Some(&T), 0x09, None, None)));
    }

    #[test]
    fn backup_identity_processing_and_quota_shapes() {
        let mut b = ns(0xB0);
        b.u8(0x05).id(&X).unwrap().u64(9);
        assert!(ok(b));
        let mut b = ns(0xB0);
        b.u8(0x05).id(&X).unwrap();
        assert!(!ok(b));
        let mut b = ns(0xB0);
        b.u8(0x01).id(&X).unwrap().u64(9);
        assert!(!ok(b)); // a suffix on a kind without one is a trailing component
        let mut s = ns(0x07);
        s.u8(0xFF).esc(&[1u8; 68]);
        assert!(ok(s));
        let mut s = ns(0x07);
        s.u8(0xFF).esc(&[1u8; 69]);
        assert!(!ok(s));
        let mut s = ns(0x07);
        s.u8(0x02).id(&X).unwrap();
        assert!(ok(s));
        let mut p = ns(0x81);
        p.id_or_zero(None)
            .unwrap()
            .u64(0)
            .id(&X)
            .unwrap()
            .esc(b"k")
            .id(&X)
            .unwrap();
        assert!(ok(p));
        let mut p = ns(0x81);
        p.id_or_zero(None)
            .unwrap()
            .u64(1)
            .id(&X)
            .unwrap()
            .esc(b"k")
            .id(&X)
            .unwrap();
        assert!(!ok(p));
        let mut q = ns(0x63);
        q.u8(0x01).id_or_zero(None).unwrap();
        assert!(ok(q));
        let mut q = ns(0x63);
        q.u8(0x03).id_or_zero(None).unwrap();
        assert!(!ok(q));
        // staging keys use the namespace registry
        let mut st = KeyBuf::staging(&T, &N, &X, 0x10).unwrap();
        st.id(&X).unwrap().esc(b"k");
        assert!(ok(st));
    }

    fn group(family: u8) -> KeyBuf {
        KeyBuf::object_group(&T, &N, &X, b"a/\x00b", family).unwrap()
    }

    #[test]
    fn object_group_keys_carry_a_grouped_family_and_its_tuple_without_bucket_and_key() {
        // ALLOW: every grouped family with its remaining tuple
        let mut v = group(0x11);
        v.id(&X).unwrap();
        assert!(ok(v));
        assert!(ok(group(0x12)));
        let mut m = group(0x16);
        m.id(&X).unwrap();
        assert!(ok(m));
        let mut o = group(0x19);
        o.inv_u64(3);
        assert!(ok(o));
        let mut p = group(0x20);
        p.id(&X).unwrap().u32(0);
        assert!(ok(p));
        let mut d = group(0x22);
        d.id(&X).unwrap();
        assert!(ok(d));
        let mut r = group(0x81);
        r.id_or_zero(None).unwrap().u64(0).id(&X).unwrap();
        assert!(ok(r));
        // the header names the record's family; the key family stays 0xE7
        let mut v = group(0x11);
        v.id(&X).unwrap();
        let (h, f) = validate_key(&v.finish().unwrap()).unwrap();
        assert_eq!(
            (h.family, h.record_family, f.name),
            (0xE7, 0x11, "ObjectGroup")
        );
        // DENY: a family that is never grouped (the head stays 0x10, the LIST index), an unknown one
        assert!(!ok(group(0x10)));
        assert!(!ok(group(0x33)));
        // DENY: the logical tuple is checked (missing generation, trailing byte, a zero ID)
        assert!(!ok(group(0x11)));
        let mut t = group(0x12);
        t.u8(0x99);
        assert!(!ok(t));
        let mut z = group(0x16);
        z.id_or_zero(None).unwrap();
        assert!(!ok(z));
        // DENY: the release-row rule holds inside the group (zero binding needs binding_gen 0)
        let mut r = group(0x81);
        r.id_or_zero(None).unwrap().u64(1).id(&X).unwrap();
        assert!(!ok(r));
        // an ungrouped key's record family is its family
        let mut head = ns(0x10);
        head.id(&X).unwrap().esc(b"k");
        let (h, _) = validate_key(&head.finish().unwrap()).unwrap();
        assert_eq!((h.family, h.record_family), (0x10, 0x10));
    }
}
