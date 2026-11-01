//! Manifest page body (SEAM-04 §3.13): one canonical page, identical whether SEAM-03 stores it verbatim as a TiKV
//! value or it is written as a kind-2 record, and the digest-chain checks that link pages to each other and, through
//! the root page, to SEAM-03's `manifest_root_digest`.
//!
//! Pages form a tree. Level-0 pages hold leaf entries (record extents) or, in an assembly manifest only,
//! part-manifest entries; interior pages hold child references with the child's SHA-256. The digest of a page is
//! SHA-256 over its complete stored bytes (header, entries, optional auth tag and CRC), the bytes SEAM-03 stores
//! verbatim. The hash is caller-supplied (OD-PF-02), as for the seal index.

use crate::crc32c::crc32c;
use crate::error::FormatError;
use crate::record::{Cur, malformed, torn, zero};
use crate::segment::Sha256;

pub const PAGE_MAGIC: [u8; 8] = *b"NVSTXMPG";
pub const PAGE_FORMAT_V1: u16 = 1;
pub const PAGE_HEADER_LEN: usize = 128;
pub const PAGE_ENTRY_LEN: usize = 64;
/// `max_page_entries` (OD-PF-07, closed): 128 + 509 × 64 + 4 = 32,708 bytes.
pub const MAX_PAGE_ENTRIES: usize = 509;
/// `max_page_bytes` (OD-PF-07, closed), including header, entries, optional auth tag and CRC.
pub const MAX_PAGE_BYTES: usize = 32 * 1024;
pub const FLAG_ROOT: u8 = 1 << 0;
pub const FLAG_AUTH_TAG_PRESENT: u8 = 1 << 1;
pub const FLAG_ASSEMBLY: u8 = 1 << 2;
/// The only record kind a leaf entry may reference in v1 (data chunk); EC fragments (3) are M2.
pub const LEAF_RECORD_KIND_DATA: u16 = 1;

/// Whether the page's security domain requires authenticated manifests (key purpose owned by SEAM-15). The decoder
/// enforces it both ways, so a stripped or injected `auth_tag` is never accepted silently. The keyed verification
/// of the tag itself is not done here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthTagPolicy {
    Absent,
    Required,
}

/// Leaf entry: a logical extent of the object served by part of one data-chunk record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeafEntry {
    pub logical_offset: u64,
    pub logical_length: u64,
    pub record_id: [u8; 16],
    pub record_logical_offset: u64,
    pub record_logical_length: u64,
    pub record_kind: u16,
}

/// Part-manifest entry (assembly manifests only): object range `[logical_start, logical_end)` served by the part
/// manifest whose root page has SHA-256 `part_root_sha256`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PartEntry {
    pub part_manifest_id: [u8; 16],
    pub logical_start: u64,
    pub logical_end: u64,
    pub part_root_sha256: [u8; 32],
}

/// Interior entry: child page `child_page_number` covers `[logical_start, logical_end)` and has SHA-256
/// `child_sha256`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InteriorEntry {
    pub child_page_number: u32,
    pub logical_start: u64,
    pub logical_end: u64,
    pub child_sha256: [u8; 32],
}

/// One entry form per page, chosen by `page_level` and `ASSEMBLY`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Entries {
    Leaf(Vec<LeafEntry>),
    Part(Vec<PartEntry>),
    Interior(Vec<InteriorEntry>),
}

impl Entries {
    fn len(&self) -> usize {
        match self {
            Self::Leaf(v) => v.len(),
            Self::Part(v) => v.len(),
            Self::Interior(v) => v.len(),
        }
    }

    fn ranges(&self) -> Result<Vec<(u64, u64)>, FormatError> {
        match self {
            Self::Leaf(v) => v
                .iter()
                .map(|e| {
                    e.logical_offset
                        .checked_add(e.logical_length)
                        .map(|end| (e.logical_offset, end))
                        .ok_or(FormatError::LengthOverflow("leaf extent end"))
                })
                .collect(),
            Self::Part(v) => Ok(v.iter().map(|e| (e.logical_start, e.logical_end)).collect()),
            Self::Interior(v) => Ok(v.iter().map(|e| (e.logical_start, e.logical_end)).collect()),
        }
    }
}

/// A decoded manifest page (§3.13).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestPageV1 {
    pub page_level: u8,
    pub root: bool,
    pub assembly: bool,
    pub manifest_id: [u8; 16],
    /// SEAM-02 `ManifestPageNo`; the root page is page 0 (SEAM-03 §3.6.3).
    pub page_number: u32,
    pub logical_start: u64,
    pub logical_end: u64,
    pub object_logical_length: u64,
    pub tenant_id: [u8; 16],
    pub namespace_id: [u8; 16],
    pub entries: Entries,
    pub auth_tag: Option<Vec<u8>>,
}

fn encoded_len(p: &ManifestPageV1) -> Result<usize, FormatError> {
    let tag = match &p.auth_tag {
        Some(t) => t
            .len()
            .checked_add(4)
            .ok_or(FormatError::LengthOverflow("auth_tag"))?,
        None => 0,
    };
    p.entries
        .len()
        .checked_mul(PAGE_ENTRY_LEN)
        .and_then(|n| n.checked_add(PAGE_HEADER_LEN))
        .and_then(|n| n.checked_add(tag))
        .and_then(|n| n.checked_add(4))
        .ok_or(FormatError::LengthOverflow("manifest page"))
}

fn validate(p: &ManifestPageV1, policy: AuthTagPolicy) -> Result<(), FormatError> {
    // SEAM-04 INV-PF-06: a page names its one tenant and namespace; manifest identity is explicit
    // On decode every rule here runs after the page CRC (and, through verify_*, the digest): a broken rule was written
    // that way, so it is unsupported and never torn (SEAM-04 0.3 §3.13)
    if zero(&p.manifest_id) || zero(&p.tenant_id) || zero(&p.namespace_id) {
        return Err(malformed("manifest page identity field is zero"));
    }
    if p.root != (p.page_number == 0) {
        return Err(malformed("ROOT flag set exactly on page 0"));
    }
    let form_ok = matches!(
        (&p.entries, p.page_level, p.assembly),
        (Entries::Interior(_), 1.., _) | (Entries::Leaf(_), 0, false) | (Entries::Part(_), 0, true)
    );
    if !form_ok {
        return Err(malformed(
            "entry form does not match page_level and ASSEMBLY",
        ));
    }
    match (&p.auth_tag, policy) {
        (Some(t), AuthTagPolicy::Required) if !t.is_empty() => {}
        (None, AuthTagPolicy::Absent) => {}
        (Some(_), AuthTagPolicy::Required) => return Err(malformed("empty auth_tag")),
        (None, AuthTagPolicy::Required) => {
            return Err(FormatError::Unsupported(
                "auth_tag missing in a domain that requires authenticated manifests",
            ));
        }
        (Some(_), AuthTagPolicy::Absent) => {
            return Err(FormatError::Unsupported(
                "auth_tag present in a domain without authenticated manifests",
            ));
        }
    }
    // SEAM-04 INV-PF-33 OD-PF-07: pages are bounded (509 entries, 32 KiB including tag and CRC)
    if p.entries.len() > MAX_PAGE_ENTRIES {
        return Err(FormatError::LengthOverflow(
            "more than 509 manifest entries",
        ));
    }
    if encoded_len(p)? > MAX_PAGE_BYTES {
        return Err(FormatError::LengthOverflow("manifest page above 32 KiB"));
    }
    if p.logical_start > p.logical_end || p.logical_end > p.object_logical_length {
        return Err(malformed("page range outside the object"));
    }
    if p.root && (p.logical_start != 0 || p.logical_end != p.object_logical_length) {
        return Err(malformed("root page does not cover the whole object"));
    }
    if p.entries.len() == 0 {
        // the only empty page is the root leaf of an empty object
        if !(p.root && matches!(p.entries, Entries::Leaf(_)) && p.logical_end == 0) {
            return Err(malformed(
                "empty page that is not the root of an empty object",
            ));
        }
        return Ok(());
    }
    // entries tile [logical_start, logical_end) exactly, each non-empty, in order
    let mut next = p.logical_start;
    for (s, e) in p.entries.ranges()? {
        if s != next || e <= s {
            return Err(malformed("entries do not tile the page range"));
        }
        next = e;
    }
    if next != p.logical_end {
        return Err(malformed("entries do not reach logical_end"));
    }
    match &p.entries {
        Entries::Leaf(v) => {
            for e in v {
                match e.record_kind {
                    LEAF_RECORD_KIND_DATA => {}
                    3 | 4 => {
                        return Err(FormatError::Unsupported(
                            "EC record kinds are not supported by this reader",
                        ));
                    }
                    _ => return Err(FormatError::Unsupported("leaf record_kind")),
                }
                if zero(&e.record_id) {
                    return Err(malformed("leaf record_id is zero"));
                }
                let used = e
                    .record_logical_offset
                    .checked_add(e.logical_length)
                    .ok_or(FormatError::LengthOverflow("leaf record extent"))?;
                if used > e.record_logical_length {
                    return Err(malformed("leaf extent beyond the record's logical length"));
                }
            }
        }
        Entries::Part(v) => {
            if v.iter().any(|e| zero(&e.part_manifest_id)) {
                return Err(malformed("part_manifest_id is zero"));
            }
        }
        Entries::Interior(v) => {
            if v.iter().any(|e| e.child_page_number == 0) {
                return Err(malformed("interior entry points at the root page"));
            }
        }
    }
    Ok(())
}

/// Encodes a page. Validates with the same rules as the decoder.
pub fn encode_manifest_page(
    p: &ManifestPageV1,
    policy: AuthTagPolicy,
) -> Result<Vec<u8>, FormatError> {
    validate(p, policy)?;
    let n = u32::try_from(p.entries.len()).map_err(|_| FormatError::LengthOverflow("entries"))?;
    let mut flags = 0u8;
    if p.root {
        flags |= FLAG_ROOT;
    }
    if p.auth_tag.is_some() {
        flags |= FLAG_AUTH_TAG_PRESENT;
    }
    if p.assembly {
        flags |= FLAG_ASSEMBLY;
    }
    let mut v = Vec::with_capacity(encoded_len(p)?);
    v.extend_from_slice(&PAGE_MAGIC);
    v.extend_from_slice(&PAGE_FORMAT_V1.to_le_bytes());
    v.push(p.page_level);
    v.push(flags);
    v.extend_from_slice(&n.to_le_bytes());
    v.extend_from_slice(&p.manifest_id);
    v.extend_from_slice(&p.page_number.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    for x in [p.logical_start, p.logical_end, p.object_logical_length] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.extend_from_slice(&p.tenant_id);
    v.extend_from_slice(&p.namespace_id);
    v.extend_from_slice(&[0u8; 32]);
    match &p.entries {
        Entries::Leaf(es) => {
            for e in es {
                v.extend_from_slice(&e.logical_offset.to_le_bytes());
                v.extend_from_slice(&e.logical_length.to_le_bytes());
                v.extend_from_slice(&e.record_id);
                v.extend_from_slice(&e.record_logical_offset.to_le_bytes());
                v.extend_from_slice(&e.record_logical_length.to_le_bytes());
                v.extend_from_slice(&e.record_kind.to_le_bytes());
                v.extend_from_slice(&[0u8; 14]); // flags u16, reserved u32, reserved u64
            }
        }
        Entries::Part(es) => {
            for e in es {
                v.extend_from_slice(&e.part_manifest_id);
                v.extend_from_slice(&e.logical_start.to_le_bytes());
                v.extend_from_slice(&e.logical_end.to_le_bytes());
                v.extend_from_slice(&e.part_root_sha256);
            }
        }
        Entries::Interior(es) => {
            for e in es {
                v.extend_from_slice(&e.child_page_number.to_le_bytes());
                v.extend_from_slice(&0u32.to_le_bytes());
                v.extend_from_slice(&e.logical_start.to_le_bytes());
                v.extend_from_slice(&e.logical_end.to_le_bytes());
                v.extend_from_slice(&e.child_sha256);
                v.extend_from_slice(&0u64.to_le_bytes());
            }
        }
    }
    if let Some(t) = &p.auth_tag {
        let len = u32::try_from(t.len()).map_err(|_| FormatError::LengthOverflow("auth_tag"))?;
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(t);
    }
    let crc = crc32c(&v);
    v.extend_from_slice(&crc.to_le_bytes());
    Ok(v)
}

/// Decodes and fully checks one page (structure, bounds, tiling, CRC, auth-tag policy). Digest-chain checks against
/// a parent or the SEAM-03 root digest are [`verify_root`], [`verify_child`] and [`verify_part`].
pub fn decode_manifest_page(
    buf: &[u8],
    policy: AuthTagPolicy,
) -> Result<ManifestPageV1, FormatError> {
    if buf.len() > MAX_PAGE_BYTES {
        return Err(FormatError::LengthOverflow("manifest page above 32 KiB"));
    }
    let body_len = buf
        .len()
        .checked_sub(4)
        .ok_or(torn("manifest page truncated"))?;
    let (body, crc) = buf.split_at(body_len);
    let crc = u32::from_le_bytes(<[u8; 4]>::try_from(crc).map_err(|_| torn("crc"))?);
    // SEAM-04 INV-PF-33: a page is never interpreted before its CRC verifies
    if crc32c(body) != crc {
        return Err(FormatError::ChecksumMismatch("manifest page crc32c"));
    }
    let mut c = Cur { b: body, at: 0 };
    if c.arr::<8>()? != PAGE_MAGIC {
        // after the page CRC; the page is found through a verified reference (SEAM-03 key and digest), so a wrong
        // magic was written that way (ruling on #113)
        return Err(malformed("bad manifest page magic"));
    }
    // SEAM-04 INV-PF-04: an unknown page format version is rejected, never read as v1
    if c.u16()? != PAGE_FORMAT_V1 {
        return Err(FormatError::Unsupported("unknown page_format_version"));
    }
    let [page_level] = c.arr::<1>()?;
    let [flags] = c.arr::<1>()?;
    // SEAM-04 INV-PF-04: bits 3-7 are undefined, so a set bit is a required bit of a newer writer (CRC verified above)
    if flags & !(FLAG_ROOT | FLAG_AUTH_TAG_PRESENT | FLAG_ASSEMBLY) != 0 {
        return Err(FormatError::Unsupported("manifest page flag bits 3-7 set"));
    }
    let n = usize::try_from(c.u32()?).map_err(|_| FormatError::LengthOverflow("entry_count"))?;
    if n > MAX_PAGE_ENTRIES {
        return Err(FormatError::LengthOverflow(
            "more than 509 manifest entries",
        ));
    }
    let manifest_id = c.arr::<16>()?;
    let page_number = c.u32()?;
    if c.u32()? != 0 {
        return Err(malformed("manifest page reserved u32 set"));
    }
    let logical_start = c.u64()?;
    let logical_end = c.u64()?;
    let object_logical_length = c.u64()?;
    let tenant_id = c.arr::<16>()?;
    let namespace_id = c.arr::<16>()?;
    if c.take(32)?.iter().any(|b| *b != 0) {
        return Err(malformed("manifest page reserved bytes set"));
    }
    let assembly = flags & FLAG_ASSEMBLY != 0;
    let entries = if page_level >= 1 {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            let child_page_number = c.u32()?;
            if c.u32()? != 0 {
                return Err(malformed("interior entry reserved u32 set"));
            }
            let logical_start = c.u64()?;
            let logical_end = c.u64()?;
            let child_sha256 = c.arr::<32>()?;
            if c.u64()? != 0 {
                return Err(malformed("interior entry reserved u64 set"));
            }
            v.push(InteriorEntry {
                child_page_number,
                logical_start,
                logical_end,
                child_sha256,
            });
        }
        Entries::Interior(v)
    } else if assembly {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(PartEntry {
                part_manifest_id: c.arr::<16>()?,
                logical_start: c.u64()?,
                logical_end: c.u64()?,
                part_root_sha256: c.arr::<32>()?,
            });
        }
        Entries::Part(v)
    } else {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            let e = LeafEntry {
                logical_offset: c.u64()?,
                logical_length: c.u64()?,
                record_id: c.arr::<16>()?,
                record_logical_offset: c.u64()?,
                record_logical_length: c.u64()?,
                record_kind: c.u16()?,
            };
            // SEAM-04 INV-PF-04: leaf `flags` (none defined) carries required bits only, so a set bit is unsupported
            if c.u16()? != 0 {
                return Err(FormatError::Unsupported("leaf entry flags set"));
            }
            // reserved u32 and u64 stay zero; the digest and CRC verified first, so set bytes were written that way:
            // unsupported, never torn (SEAM-04 0.2 §3.13, review on #72)
            if c.take(12)?.iter().any(|b| *b != 0) {
                return Err(FormatError::Unsupported("leaf entry reserved bytes set"));
            }
            v.push(e);
        }
        Entries::Leaf(v)
    };
    let auth_tag = if flags & FLAG_AUTH_TAG_PRESENT != 0 {
        let len = usize::try_from(c.u32()?).map_err(|_| FormatError::LengthOverflow("auth_tag"))?;
        Some(c.take(len)?.to_vec())
    } else {
        None
    };
    if c.at != body.len() {
        // the CRC covers the whole buffer, so extra bytes after the entries were written that way (cf. the ruled
        // "bytes after a TLV-area terminator"); entries overrunning the body stay torn (length evidence)
        return Err(malformed("trailing bytes after the manifest page body"));
    }
    let p = ManifestPageV1 {
        page_level,
        root: flags & FLAG_ROOT != 0,
        assembly,
        manifest_id,
        page_number,
        logical_start,
        logical_end,
        object_logical_length,
        tenant_id,
        namespace_id,
        entries,
        auth_tag,
    };
    validate(&p, policy)?;
    Ok(p)
}

fn check_digest(bytes: &[u8], want: &[u8; 32], sha256: Sha256<'_>) -> Result<(), FormatError> {
    if &sha256(bytes) != want {
        return Err(FormatError::ChecksumMismatch("manifest page digest"));
    }
    Ok(())
}

fn same_owner(a: &ManifestPageV1, b: &ManifestPageV1) -> Result<(), FormatError> {
    // SEAM-04 INV-PF-06: every page reached through a manifest belongs to the same tenant and namespace
    if a.tenant_id != b.tenant_id || a.namespace_id != b.namespace_id {
        return Err(FormatError::OwnershipMismatch(
            "manifest page of another tenant or namespace",
        ));
    }
    Ok(())
}

/// Verifies the root page against SEAM-03's `manifest_root_digest` and decodes it.
pub fn verify_root(
    root_bytes: &[u8],
    manifest_root_digest: &[u8; 32],
    policy: AuthTagPolicy,
    sha256: Sha256<'_>,
) -> Result<ManifestPageV1, FormatError> {
    // SEAM-04 INV-PF-33: the digest chain is anchored in the SEAM-03 version record
    check_digest(root_bytes, manifest_root_digest, sha256)?;
    let p = decode_manifest_page(root_bytes, policy)?;
    if !p.root {
        return Err(malformed("manifest root digest names a non-root page"));
    }
    Ok(p)
}

/// Verifies `child_bytes` as the page named by interior entry `index` of `parent` and decodes it. Levels strictly
/// decrease along the chain, so no cycle can be followed.
pub fn verify_child(
    parent: &ManifestPageV1,
    index: usize,
    child_bytes: &[u8],
    policy: AuthTagPolicy,
    sha256: Sha256<'_>,
) -> Result<ManifestPageV1, FormatError> {
    let Entries::Interior(es) = &parent.entries else {
        return Err(torn("parent is not an interior page"));
    };
    let e = es
        .get(index)
        .ok_or(torn("interior entry index out of range"))?;
    check_digest(child_bytes, &e.child_sha256, sha256)?;
    let child = decode_manifest_page(child_bytes, policy)?;
    same_owner(parent, &child)?;
    let level_ok = parent.page_level.checked_sub(1) == Some(child.page_level);
    if child.root
        || child.page_number != e.child_page_number
        || !level_ok
        || child.manifest_id != parent.manifest_id
        || child.assembly != parent.assembly
        || child.object_logical_length != parent.object_logical_length
        || (child.logical_start, child.logical_end) != (e.logical_start, e.logical_end)
    {
        return Err(malformed("child page does not match its interior entry"));
    }
    Ok(child)
}

/// Verifies `part_root_bytes` as the root page of the part manifest named by part entry `index` of the level-0
/// assembly page `assembly` and decodes it. A reader then descends that manifest with offsets translated by the
/// entry's `logical_start`.
pub fn verify_part(
    assembly: &ManifestPageV1,
    index: usize,
    part_root_bytes: &[u8],
    policy: AuthTagPolicy,
    sha256: Sha256<'_>,
) -> Result<ManifestPageV1, FormatError> {
    let Entries::Part(es) = &assembly.entries else {
        return Err(torn("page holds no part-manifest entries"));
    };
    let e = es.get(index).ok_or(torn("part entry index out of range"))?;
    check_digest(part_root_bytes, &e.part_root_sha256, sha256)?;
    let part = decode_manifest_page(part_root_bytes, policy)?;
    same_owner(assembly, &part)?;
    if !part.root || part.manifest_id != e.part_manifest_id {
        return Err(malformed("part entry does not name a part manifest root"));
    }
    if part.assembly {
        return Err(malformed("nested assembly manifests are not allowed"));
    }
    let len = e
        .logical_end
        .checked_sub(e.logical_start)
        .ok_or(malformed("part range"))?;
    if part.object_logical_length != len {
        return Err(malformed(
            "part manifest length differs from the part entry range",
        ));
    }
    Ok(part)
}
