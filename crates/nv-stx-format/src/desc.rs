//! Pool and allocation descriptors (SEAM-04 §3.5 `POOL.desc`, §3.6 `ALLOC.desc`) and the helpers every 4096-byte
//! header image shares (descriptors, the segment header block and the seal block, §3.7).
//!
//! Each image is little-endian, encoded and decoded field by field, with a CRC32C at byte 4092 over bytes 0..4092.
//! A bad CRC is reported as `PF_CHECKSUM_MISMATCH`; the caller has no fallback copy (§3.5: the pool or allocation
//! goes `failed`/quarantined and the operator decides). File I/O and the update protocol (temp file, `fdatasync`,
//! `renameat`, directory `fsync`) belong to CP-014, not to this pure codec.

use crate::crc32c::crc32c;
use crate::error::FormatError;
use crate::record::{
    Cur, DecodeOptions, MAX_TLVS, TLV_CRITICAL, TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv,
    check_profile_context, malformed, pad8, torn, zero,
};

/// Every descriptor, segment header block and seal block is exactly one 4096-byte image.
pub const IMAGE_LEN: usize = 4096;
/// Offset of the image CRC32C, computed over bytes `0..IMAGE_CRC_AT`.
pub const IMAGE_CRC_AT: usize = 4092;

pub const POOL_MAGIC: [u8; 8] = *b"NVSTXPOL";
pub const POOL_FORMAT_V1: u16 = 1;
pub const POOL_FIXED_LEN: u16 = 256;
pub const ALLOC_MAGIC: [u8; 8] = *b"NVSTXALC";
pub const ALLOC_FORMAT_V1: u16 = 1;
pub const ALLOC_FIXED_LEN: u16 = 160;
/// `device_identity` field width (§3.5 offset 116).
pub const DEVICE_IDENTITY_MAX: usize = 60;

macro_rules! code_enum {
    ($(#[$m:meta])* $name:ident, $what:literal { $($var:ident = $code:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum $name { $($var),+ }
        impl $name {
            pub fn code(self) -> u16 {
                match self { $(Self::$var => $code),+ }
            }
            // SEAM-04 INV-PF-03: code 0 and every unregistered value are rejected, never defaulted
            pub fn from_code(c: u16) -> Result<Self, FormatError> {
                match c {
                    $($code => Ok(Self::$var),)+
                    _ => Err(FormatError::Unsupported(concat!("unknown ", $what))),
                }
            }
        }
    };
}

code_enum!(
    /// §3.10 `media_class`.
    MediaClass, "media_class" { Nvme = 1, Hdd = 2, Ssd = 3, Emmc = 4 }
);
code_enum!(
    /// §3.10 `qualification`.
    Qualification, "qualification" { Production = 1, DevelopmentOnly = 2, Unqualified = 3 }
);
code_enum!(
    /// §3.10 `attachment` (PF-local code; the discovery value with its transport is
    /// `nv_stx_encoded_store::pool::Attachment`, §3.2).
    AttachmentClass, "attachment" { DpuPcie = 1, DpuHba = 2, HostExported = 3, Unknown = 4 }
);
code_enum!(
    /// §3.15 flush profile codes.
    FlushProfile, "flush_profile_code" {
        XfsBufferedFdatasync = 1,
        XfsDirectFdatasync = 2,
        XfsPlpDevice = 3,
        DevelopmentUnqualified = 99,
    }
);
// SEAM-04 INV-PF-08 OD-PF-10: the pool records whether reflink is absent or present-but-banned; either way no clone
// crosses namespaces (recommended default, D20)
code_enum!(
    /// §3.5 `clone_policy`: 1 reflink disabled at mkfs, 2 reflink present but banned in code.
    ClonePolicy, "clone_policy" { ReflinkDisabled = 1, ReflinkBannedInCode = 2 }
);
code_enum!(
    /// §3.6 allocation `state`.
    AllocationState, "allocation state" { Active = 1, Draining = 2, Retiring = 3 }
);

// SEAM-04 INV-PF-27: every image is read and written field by field in little-endian, never by casting, so the bytes
// are identical on Arm64 and x86_64
/// Checks length and the trailing CRC32C; returns bytes `0..4092`.
pub(crate) fn open_image(buf: &[u8]) -> Result<&[u8], FormatError> {
    if buf.len() != IMAGE_LEN {
        return Err(torn("header image is not 4096 bytes"));
    }
    let body = buf.get(..IMAGE_CRC_AT).ok_or(torn("image"))?;
    let stored = <[u8; 4]>::try_from(buf.get(IMAGE_CRC_AT..IMAGE_LEN).ok_or(torn("image"))?)
        .map_err(|_| torn("image"))?;
    if crc32c(body) != u32::from_le_bytes(stored) {
        return Err(FormatError::ChecksumMismatch("header image crc32c"));
    }
    Ok(body)
}

/// Zero-fills `v` to 4092 bytes and appends the CRC32C. `v` must not already exceed 4092 bytes.
pub(crate) fn close_image(mut v: Vec<u8>) -> Result<Vec<u8>, FormatError> {
    if v.len() > IMAGE_CRC_AT {
        return Err(FormatError::LengthOverflow("TLV area runs past byte 4092"));
    }
    v.resize(IMAGE_CRC_AT, 0);
    let crc = crc32c(&v);
    v.extend_from_slice(&crc.to_le_bytes());
    Ok(v)
}

/// `record_alignment` power of two in 512..=65536 (OD-PF-03) and `check_block_size` power of two in 4 KiB..=1 MiB
/// (§3.22).
pub(crate) fn check_geometry(
    record_alignment: u32,
    check_block_size: u32,
) -> Result<(), FormatError> {
    if !(512..=65536).contains(&record_alignment) || !record_alignment.is_power_of_two() {
        return Err(FormatError::Unsupported(
            "record_alignment must be a power of two in 512..=65536",
        ));
    }
    if !(4096..=(1 << 20)).contains(&check_block_size) || !check_block_size.is_power_of_two() {
        return Err(FormatError::Unsupported(
            "check_block_size must be a power of two in 4096..=1048576",
        ));
    }
    Ok(())
}

/// Reads the TLV area of a header image from `from` to the end of `body` (byte 4092).
///
/// SEAM-04 gives descriptors and segment headers no TLV-length field, so the end of the area is the first 8-byte
/// TLV header that is all zero; every byte from there to 4092 must be zero; type 0 is never a TLV and padding is zero
/// (SEAM-04 0.2 §3.5). The caller verified the image CRC first, so breaking these rules is malformed
/// (`PF_FORMAT_UNSUPPORTED`); only a TLV that overruns byte 4092 (length evidence) is torn.
pub(crate) fn decode_tlv_area(body: &[u8], from: usize) -> Result<Vec<Tlv>, FormatError> {
    let mut c = Cur { b: body, at: from };
    let mut tlvs = Vec::new();
    loop {
        let rest = body.get(c.at..).ok_or(torn("TLV area"))?;
        if rest.iter().all(|b| *b == 0) {
            return Ok(tlvs);
        }
        // SEAM-04 INV-PF-04: the image CRC already verified, so a rule broken here was written on purpose: malformed
        // (PF_FORMAT_UNSUPPORTED), never torn, which would mean "treat as absent" (SEAM-04 0.2 §3.5, ruling on #57)
        if rest.get(..8).is_none_or(|h| h.iter().all(|b| *b == 0)) {
            return Err(FormatError::Unsupported(
                "non-zero bytes after the end of the TLV area",
            ));
        }
        if tlvs.len() >= MAX_TLVS {
            return Err(FormatError::LengthOverflow("more than 32 TLVs"));
        }
        let typ = c.u16()?;
        let flags = c.u16()?;
        let len = usize::try_from(c.u32()?).map_err(|_| FormatError::LengthOverflow("TLV"))?;
        if typ == 0 {
            return Err(FormatError::Unsupported("TLV type 0"));
        }
        let value = c.take(len)?.to_vec();
        let pad = pad8(len)?.checked_sub(len).ok_or(torn("pad"))?;
        if c.take(pad)?.iter().any(|b| *b != 0) {
            return Err(FormatError::Unsupported("non-zero TLV padding"));
        }
        tlvs.push(Tlv { typ, flags, value });
    }
}

pub(crate) fn encode_tlv_area(v: &mut Vec<u8>, tlvs: &[Tlv]) -> Result<(), FormatError> {
    for t in tlvs {
        let len = u32::try_from(t.value.len()).map_err(|_| FormatError::LengthOverflow("TLV"))?;
        v.extend_from_slice(&t.typ.to_le_bytes());
        v.extend_from_slice(&t.flags.to_le_bytes());
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&t.value);
        v.resize(pad8(v.len())?, 0);
    }
    Ok(())
}

/// §3.9 rules for the TLVs of a header image. `profile_required`: the segment header carries exactly one
/// PROFILE_CONTEXT; descriptors define no critical TLV. `production`: the image belongs to a production-qualified
/// pool, where test-only TLVs are rejected even in fixture mode.
pub(crate) fn check_image_tlvs(
    tlvs: &[Tlv],
    opts: DecodeOptions,
    profile_required: bool,
    production: bool,
) -> Result<(), FormatError> {
    if tlvs.len() > MAX_TLVS {
        return Err(FormatError::LengthOverflow("more than 32 TLVs"));
    }
    let mut profiles = 0usize;
    for t in tlvs {
        if t.typ == 0 {
            return Err(FormatError::Unsupported("TLV type 0"));
        }
        // SEAM-04 INV-PF-04: undefined TLV flag bits are required bits a newer writer may set; reject explicitly
        if t.flags & !(TLV_CRITICAL | TLV_IN_AAD) != 0 {
            return Err(FormatError::Unsupported("reserved TLV flag bits set"));
        }
        let critical = t.flags & TLV_CRITICAL != 0;
        match t.typ {
            TLV_PROFILE_CONTEXT if profile_required => {
                // the image CRC verified first, so these TLV rules were broken on purpose (SEAM-04 0.3 §3.5)
                if t.flags != TLV_CRITICAL | TLV_IN_AAD {
                    return Err(malformed("PROFILE_CONTEXT flags must be CRITICAL | IN_AAD"));
                }
                check_profile_context(&t.value)?;
                profiles = profiles.checked_add(1).ok_or(torn("TLV count"))?;
            }
            0x8000..=0x8FFF if critical => {
                // SEAM-04 INV-PF-26: confidential-layer context is never stripped or ignored by a baseline reader
                return Err(FormatError::ProfileUnsupported(
                    "critical confidential-layer TLV",
                ));
            }
            0xF000..=0xFFFF => {
                if !opts.allow_test_tlvs || production {
                    return Err(FormatError::Unsupported("test-only TLV"));
                }
            }
            // SEAM-04 INV-PF-04: an unknown critical TLV rejects; an unknown non-critical one is kept, not interpreted
            _ if critical => return Err(FormatError::Unsupported("unknown critical TLV")),
            _ => {}
        }
    }
    if profile_required && profiles != 1 {
        return Err(malformed(
            "segment header needs exactly one PROFILE_CONTEXT",
        ));
    }
    Ok(())
}

/// Reads magic, format version, fixed length, required features and the following u32; checks the first three and
/// rejects any required feature bit (none is defined for these structures in v1).
fn open_fixed<'a>(
    body: &'a [u8],
    magic: [u8; 8],
    version: u16,
    fixed_len: u16,
) -> Result<(Cur<'a>, u32), FormatError> {
    let mut c = Cur { b: body, at: 0 };
    // The image's location comes from a path, and its CRC span (bytes 0..4092) does not depend on the magic. A wrong
    // magic in a CRC-valid image was therefore written that way: unsupported, never torn, which would make POOL.desc
    // read as absent (SEAM-04 0.3 §3.5, §3.7; lane nv-stx's ruling on #113)
    if c.arr::<8>()? != magic {
        return Err(malformed("bad magic"));
    }
    if c.u16()? != version {
        return Err(FormatError::Unsupported("unknown format version"));
    }
    if c.u16()? != fixed_len {
        return Err(FormatError::Unsupported("unknown fixed_len"));
    }
    // SEAM-04 INV-PF-04: v1 defines no required feature bit here, so any set bit is unknown and rejects
    if c.u32()? != 0 {
        return Err(FormatError::Unsupported("unknown required feature bit"));
    }
    let optional_features = c.u32()?;
    Ok((c, optional_features))
}

fn put_fixed(v: &mut Vec<u8>, magic: [u8; 8], version: u16, fixed_len: u16, optional: u32) {
    v.extend_from_slice(&magic);
    v.extend_from_slice(&version.to_le_bytes());
    v.extend_from_slice(&fixed_len.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&optional.to_le_bytes());
}

/// Reserved bytes of a CRC-verified image: set bytes were written that way (SEAM-04 0.3 §3.5).
fn zeros(c: &mut Cur<'_>, n: usize, what: &'static str) -> Result<(), FormatError> {
    if c.take(n)?.iter().any(|b| *b != 0) {
        return Err(malformed(what));
    }
    Ok(())
}

/// `POOL.desc` (§3.5). IDs are SEAM-02 canonical 16-byte values (OD-PF-01 default, D20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolDescriptorV1 {
    /// Unknown optional bits are kept and ignored (§3.5).
    pub optional_features: u32,
    pub cluster_id: [u8; 16],
    pub node_id: [u8; 16],
    pub pool_id: [u8; 16],
    pub fs_uuid: [u8; 16],
    pub media_class: MediaClass,
    pub qualification: Qualification,
    pub record_alignment: u32,
    pub check_block_size: u32,
    pub flush_profile: FlushProfile,
    pub clone_policy: ClonePolicy,
    pub pool_generation: u64,
    /// 0 exactly when `device_identity` is empty. Kind values are not registered in SEAM-04 v0.1 §3.10, so any
    /// non-zero kind is carried as is.
    pub device_identity_kind: u16,
    pub device_identity: Vec<u8>,
    pub provisioning_policy_id: [u8; 16],
    pub descriptor_seq: u64,
    pub tlvs: Vec<Tlv>,
}

fn validate_pool(p: &PoolDescriptorV1, opts: DecodeOptions) -> Result<(), FormatError> {
    // SEAM-04 INV-PF-10: the registration identity (cluster, node, pool, fs UUID, policy) is present before any use
    if [
        &p.cluster_id,
        &p.node_id,
        &p.pool_id,
        &p.fs_uuid,
        &p.provisioning_policy_id,
    ]
    .iter()
    .any(|id| zero(id))
    {
        return Err(malformed("POOL.desc identity field is zero"));
    }
    check_geometry(p.record_alignment, p.check_block_size)?;
    // SEAM-04 INV-PF-32: flush profile 99 issues development-only receipts and never sits on a production pool
    if p.flush_profile == FlushProfile::DevelopmentUnqualified
        && p.qualification == Qualification::Production
    {
        return Err(malformed("flush profile 99 on a production-qualified pool"));
    }
    if p.device_identity.len() > DEVICE_IDENTITY_MAX {
        return Err(FormatError::LengthOverflow(
            "device_identity above 60 bytes",
        ));
    }
    if (p.device_identity_kind == 0) != p.device_identity.is_empty() {
        return Err(malformed(
            "device_identity_kind 0 exactly when the identity is empty",
        ));
    }
    check_image_tlvs(
        &p.tlvs,
        opts,
        false,
        p.qualification == Qualification::Production,
    )
}

/// Encodes a `POOL.desc` image (4096 bytes, CRC at 4092). Validates with the same rules as the decoder.
pub fn encode_pool_descriptor(p: &PoolDescriptorV1) -> Result<Vec<u8>, FormatError> {
    validate_pool(p, DecodeOptions::default())?;
    let mut v = Vec::with_capacity(IMAGE_LEN);
    put_fixed(
        &mut v,
        POOL_MAGIC,
        POOL_FORMAT_V1,
        POOL_FIXED_LEN,
        p.optional_features,
    );
    v.extend_from_slice(&0u32.to_le_bytes()); // reserved @20
    for id in [&p.cluster_id, &p.node_id, &p.pool_id, &p.fs_uuid] {
        v.extend_from_slice(id);
    }
    for x in [p.media_class.code(), p.qualification.code()] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.extend_from_slice(&p.record_alignment.to_le_bytes());
    v.extend_from_slice(&p.check_block_size.to_le_bytes());
    v.extend_from_slice(&p.flush_profile.code().to_le_bytes());
    v.extend_from_slice(&p.clone_policy.code().to_le_bytes());
    v.extend_from_slice(&p.pool_generation.to_le_bytes());
    let dlen = u16::try_from(p.device_identity.len())
        .map_err(|_| FormatError::LengthOverflow("device_identity"))?;
    v.extend_from_slice(&p.device_identity_kind.to_le_bytes());
    v.extend_from_slice(&dlen.to_le_bytes());
    let mut dev = [0u8; DEVICE_IDENTITY_MAX];
    dev.get_mut(..p.device_identity.len())
        .ok_or(FormatError::LengthOverflow("device_identity"))?
        .copy_from_slice(&p.device_identity);
    v.extend_from_slice(&dev);
    v.extend_from_slice(&p.provisioning_policy_id);
    v.extend_from_slice(&p.descriptor_seq.to_le_bytes());
    v.resize(usize::from(POOL_FIXED_LEN), 0); // reserved 56 B @200
    encode_tlv_area(&mut v, &p.tlvs)?;
    close_image(v)
}

/// Decodes and fully checks a `POOL.desc` image.
pub fn decode_pool_descriptor(
    buf: &[u8],
    opts: DecodeOptions,
) -> Result<PoolDescriptorV1, FormatError> {
    let body = open_image(buf)?;
    let (mut c, optional_features) = open_fixed(body, POOL_MAGIC, POOL_FORMAT_V1, POOL_FIXED_LEN)?;
    zeros(&mut c, 4, "POOL.desc reserved u32 at 20 set")?;
    let cluster_id = c.arr::<16>()?;
    let node_id = c.arr::<16>()?;
    let pool_id = c.arr::<16>()?;
    let fs_uuid = c.arr::<16>()?;
    let media_class = MediaClass::from_code(c.u16()?)?;
    let qualification = Qualification::from_code(c.u16()?)?;
    let record_alignment = c.u32()?;
    let check_block_size = c.u32()?;
    let flush_profile = FlushProfile::from_code(c.u16()?)?;
    let clone_policy = ClonePolicy::from_code(c.u16()?)?;
    let pool_generation = c.u64()?;
    let device_identity_kind = c.u16()?;
    let dlen = usize::from(c.u16()?);
    let dev = c.arr::<DEVICE_IDENTITY_MAX>()?;
    if dlen > DEVICE_IDENTITY_MAX {
        return Err(FormatError::LengthOverflow(
            "device_identity length above 60",
        ));
    }
    let (ident, fill) = dev.split_at(dlen);
    if fill.iter().any(|b| *b != 0) {
        return Err(malformed("non-zero bytes after device_identity"));
    }
    let provisioning_policy_id = c.arr::<16>()?;
    let descriptor_seq = c.u64()?;
    zeros(&mut c, 56, "POOL.desc reserved bytes 200..256 set")?;
    let p = PoolDescriptorV1 {
        optional_features,
        cluster_id,
        node_id,
        pool_id,
        fs_uuid,
        media_class,
        qualification,
        record_alignment,
        check_block_size,
        flush_profile,
        clone_policy,
        pool_generation,
        device_identity_kind,
        device_identity: ident.to_vec(),
        provisioning_policy_id,
        descriptor_seq,
        tlvs: decode_tlv_area(body, usize::from(POOL_FIXED_LEN))?,
    };
    validate_pool(&p, opts)?;
    Ok(p)
}

/// `ALLOC.desc` (§3.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocationDescriptorV1 {
    pub optional_features: u32,
    /// 0 = none.
    pub xfs_project_id: u32,
    pub allocation_id: [u8; 16],
    pub pool_id: [u8; 16],
    pub tenant_id: [u8; 16],
    pub namespace_id: [u8; 16],
    pub allocation_generation: u64,
    pub segment_generation_reserved_to: u64,
    pub state: AllocationState,
    pub granted_by_capability: [u8; 16],
    pub descriptor_seq: u64,
    pub tlvs: Vec<Tlv>,
}

impl AllocationDescriptorV1 {
    /// SEAM-04 INV-PF-09: an allocation belongs to exactly the pool whose `POOL.desc` names the same pool_id.
    pub fn check_pool(&self, pool: &PoolDescriptorV1) -> Result<(), FormatError> {
        if self.pool_id != pool.pool_id {
            return Err(FormatError::OwnershipMismatch(
                "ALLOC.desc pool_id differs from POOL.desc",
            ));
        }
        Ok(())
    }
}

fn validate_alloc(a: &AllocationDescriptorV1, opts: DecodeOptions) -> Result<(), FormatError> {
    // SEAM-04 INV-PF-09: tenant, namespace, allocation and pool ownership are explicit, never zero
    if [
        &a.allocation_id,
        &a.pool_id,
        &a.tenant_id,
        &a.namespace_id,
        &a.granted_by_capability,
    ]
    .iter()
    .any(|id| zero(id))
    {
        return Err(malformed("ALLOC.desc identity field is zero"));
    }
    check_image_tlvs(&a.tlvs, opts, false, false)
}

/// Encodes an `ALLOC.desc` image.
pub fn encode_allocation_descriptor(a: &AllocationDescriptorV1) -> Result<Vec<u8>, FormatError> {
    validate_alloc(a, DecodeOptions::default())?;
    let mut v = Vec::with_capacity(IMAGE_LEN);
    put_fixed(
        &mut v,
        ALLOC_MAGIC,
        ALLOC_FORMAT_V1,
        ALLOC_FIXED_LEN,
        a.optional_features,
    );
    v.extend_from_slice(&a.xfs_project_id.to_le_bytes());
    for id in [&a.allocation_id, &a.pool_id, &a.tenant_id, &a.namespace_id] {
        v.extend_from_slice(id);
    }
    v.extend_from_slice(&a.allocation_generation.to_le_bytes());
    v.extend_from_slice(&a.segment_generation_reserved_to.to_le_bytes());
    v.extend_from_slice(&a.state.code().to_le_bytes());
    v.extend_from_slice(&[0; 6]); // reserved u16 @106 and u32 @108
    v.extend_from_slice(&a.granted_by_capability);
    v.extend_from_slice(&a.descriptor_seq.to_le_bytes());
    v.resize(usize::from(ALLOC_FIXED_LEN), 0); // reserved 24 B @136
    encode_tlv_area(&mut v, &a.tlvs)?;
    close_image(v)
}

/// Decodes and fully checks an `ALLOC.desc` image. Call [`AllocationDescriptorV1::check_pool`] before use.
pub fn decode_allocation_descriptor(
    buf: &[u8],
    opts: DecodeOptions,
) -> Result<AllocationDescriptorV1, FormatError> {
    let body = open_image(buf)?;
    let (mut c, optional_features) =
        open_fixed(body, ALLOC_MAGIC, ALLOC_FORMAT_V1, ALLOC_FIXED_LEN)?;
    let xfs_project_id = c.u32()?;
    let allocation_id = c.arr::<16>()?;
    let pool_id = c.arr::<16>()?;
    let tenant_id = c.arr::<16>()?;
    let namespace_id = c.arr::<16>()?;
    let allocation_generation = c.u64()?;
    let segment_generation_reserved_to = c.u64()?;
    let state = AllocationState::from_code(c.u16()?)?;
    zeros(&mut c, 6, "ALLOC.desc reserved bytes 106..112 set")?;
    let granted_by_capability = c.arr::<16>()?;
    let descriptor_seq = c.u64()?;
    zeros(&mut c, 24, "ALLOC.desc reserved bytes 136..160 set")?;
    let a = AllocationDescriptorV1 {
        optional_features,
        xfs_project_id,
        allocation_id,
        pool_id,
        tenant_id,
        namespace_id,
        allocation_generation,
        segment_generation_reserved_to,
        state,
        granted_by_capability,
        descriptor_seq,
        tlvs: decode_tlv_area(body, usize::from(ALLOC_FIXED_LEN))?,
    };
    validate_alloc(&a, opts)?;
    Ok(a)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    fn body_with(tail: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; IMAGE_CRC_AT];
        b[256..256 + tail.len()].copy_from_slice(tail);
        b
    }

    /// §3.10 `attachment` row, copied here as the independent source: 1 dpu-pcie, 2 dpu-hba, 3 host-exported,
    /// 4 unknown; 0 and every other value are rejected (INV-PF-03).
    #[test]
    fn attachment_codes_match_the_section_3_10_table() {
        let table = [
            (1u16, AttachmentClass::DpuPcie),
            (2, AttachmentClass::DpuHba),
            (3, AttachmentClass::HostExported),
            (4, AttachmentClass::Unknown),
        ];
        for (c, a) in table {
            assert_eq!(a.code(), c);
            assert_eq!(AttachmentClass::from_code(c).unwrap(), a);
        }
        for c in [0u16, 5, 0xFFFF] {
            assert_eq!(
                AttachmentClass::from_code(c).unwrap_err().code(),
                "PF_FORMAT_UNSUPPORTED"
            );
        }
    }

    #[test]
    fn empty_tlv_area_is_empty() {
        assert!(decode_tlv_area(&body_with(&[]), 256).unwrap().is_empty());
    }

    #[test]
    fn one_non_critical_tlv_then_zero_terminator() {
        let tail = [0x00, 0x10, 0, 0, 3, 0, 0, 0, 1, 2, 3, 0, 0, 0, 0, 0];
        let t = decode_tlv_area(&body_with(&tail), 256).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!((t[0].typ, t[0].value.clone()), (0x1000, vec![1, 2, 3]));
    }

    #[test]
    fn stray_byte_after_terminator_is_malformed() {
        let mut b = body_with(&[]);
        b[4000] = 1;
        assert_eq!(
            decode_tlv_area(&b, 256).unwrap_err().code(),
            "PF_FORMAT_UNSUPPORTED"
        );
    }

    #[test]
    fn nonzero_tlv_padding_is_malformed() {
        let tail = [0x00, 0x10, 0, 0, 3, 0, 0, 0, 1, 2, 3, 0, 0, 0, 0, 7];
        assert_eq!(
            decode_tlv_area(&body_with(&tail), 256).unwrap_err().code(),
            "PF_FORMAT_UNSUPPORTED"
        );
    }

    #[test]
    fn tlv_running_past_4092_is_torn() {
        let mut b = vec![0u8; IMAGE_CRC_AT];
        b[4080..4088].copy_from_slice(&[0x00, 0x10, 0, 0, 64, 0, 0, 0]);
        assert_eq!(
            decode_tlv_area(&b, 4080).unwrap_err().code(),
            "PF_TORN_RECORD"
        );
    }

    #[test]
    fn type_zero_with_length_is_malformed() {
        let tail = [0, 0, 0, 0, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            decode_tlv_area(&body_with(&tail), 256).unwrap_err().code(),
            "PF_FORMAT_UNSUPPORTED"
        );
    }

    #[test]
    fn geometry_bounds() {
        check_geometry(4096, 65536).unwrap();
        check_geometry(512, 4096).unwrap();
        check_geometry(65536, 1 << 20).unwrap();
        for (a, b) in [
            (256, 65536),
            (131072, 65536),
            (3000, 65536),
            (4096, 2048),
            (4096, 1 << 21),
        ] {
            assert_eq!(
                check_geometry(a, b).unwrap_err().code(),
                "PF_FORMAT_UNSUPPORTED"
            );
        }
    }
}
