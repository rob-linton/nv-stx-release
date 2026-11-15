//! Section plaintexts, layouts 1 and 2 (`schemas/records/kms/backup-bundle.v1.md` §4.1-§4.3; SEAM-22 §3.21
//! [PROPOSED]; layout 2 is layout 1's body followed by the store records, [`RecordBytes`], written when any are given): the
//! one encoder and decoder of the infrastructure and namespace plaintexts. Both bundle writers fill these structs, the
//! product export from the state store ([`super::export`]) and the WP-M0-16 feasibility tool from its own state, so
//! there is one layout and one byte order.
//!
//! Where the product export takes each field from (`backup-bundle.v1.md` §4.1 and §4.2 "Sources"):
//!
//! - infrastructure: `authority_id`, `epoch`, `recovery_generation`, `threshold`, `share_count` and the officers from
//!   the unseal manifest (the store's `AuthorityRecord` must agree with it); `sek_generation` from the
//!   `AuthorityRecord`; the AuSK `key_id` and SEC1 public key from its SEK-sealed `AuskRecord`; members empty (the
//!   store has no member family `0x02` yet); `revocation_seq` the highest `RevocationRecord` sequence (family `0x30`).
//! - namespace: one section per `NamespaceKeyDomainRecord` (family `0x10`); `security_domain_id` the domain's one
//!   security domain (all zero when it has none); one lineage per `KeyLineageRecord` of the namespace (`key_id`
//!   ascending) with its purpose and the `(version, KeyVersionState code)` of every `KeyVersionRecord`.

use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_types::canon::{Reader, Writer};

use zeroize::Zeroizing;

use super::{BundleEncodeError, BundleRefusal, RefusalKind, SECTION_LAYOUT_V1, SECTION_LAYOUT_V2};
use crate::hierarchy::Id16;
use crate::seal::manifest::OfficerEntry;

fn count(n: usize, what: &str) -> Result<u32, BundleEncodeError> {
    u32::try_from(n).map_err(|_| BundleEncodeError::new(format!("{what}: count out of range")))
}

fn bad(what: &str) -> BundleRefusal {
    BundleRefusal::new(
        RefusalKind::SectionLayout,
        format!("section plaintext refused: {what}"),
    )
}

/// The layout version: 1, or 2 (layout 1's body followed by the store records).
fn layout_header(r: &mut Reader<'_>) -> Result<u16, BundleRefusal> {
    let v = r.u16().map_err(|_| bad("truncated"))?;
    if v != SECTION_LAYOUT_V1 && v != SECTION_LAYOUT_V2 {
        return Err(bad(&format!("layout_version {v}")));
    }
    Ok(v)
}

/// Layout 2's tail (`backup-bundle.v1.md` §4.3): one store record as the state store holds it, before the SEK seal.
/// The value of a version record carries its material as stored, the `kms-kwp-ctx-v1` output under its parent or a
/// provider handle, never an unwrapped key (§5; SEAM-22 INV-KMS-41: ARR opens the section, never the material).
#[derive(Clone, PartialEq, Eq)]
pub struct RecordBytes {
    /// The family code (SEAM-22 §3.11).
    pub family: u8,
    /// The storage key (its first byte is `family`).
    pub key: Vec<u8>,
    /// The record's DM-CBE bytes.
    pub value: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for RecordBytes {
    // SEAM-18 INV-TEL-07: never the value
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordBytes")
            .field("family", &self.family)
            .field("key_len", &self.key.len())
            .finish_non_exhaustive()
    }
}

/// The layout version a body with these records is written as: 1 without records (the feasibility tool), 2 with.
fn layout_of(records: &[RecordBytes]) -> u16 {
    if records.is_empty() {
        SECTION_LAYOUT_V1
    } else {
        SECTION_LAYOUT_V2
    }
}

fn encode_records(w: &mut Writer, records: &[RecordBytes]) -> Result<(), BundleEncodeError> {
    if records.is_empty() {
        return Ok(());
    }
    w.u32(count(records.len(), "records")?);
    for rec in records {
        w.u8(rec.family);
        w.bytes16(&rec.key)
            .map_err(|_| BundleEncodeError::new("record key too long"))?;
        w.u32(count(rec.value.len(), "record value")?);
        w.raw(&rec.value);
    }
    Ok(())
}

/// Layout 2's records: at least one, each key starting with its family code.
fn decode_records(r: &mut Reader<'_>, layout: u16) -> Result<Vec<RecordBytes>, BundleRefusal> {
    if layout == SECTION_LAYOUT_V1 {
        return Ok(Vec::new());
    }
    let t = |_| bad("truncated");
    let n = r.u32().map_err(t)?;
    if n == 0 {
        return Err(bad("layout 2 without records"));
    }
    let mut out = Vec::new();
    for _ in 0..n {
        let family = r.u8().map_err(t)?;
        let key = r.bytes16().map_err(t)?.to_vec();
        if key.first() != Some(&family) {
            return Err(bad("record key outside its family"));
        }
        let len = usize::try_from(r.u32().map_err(t)?).map_err(|_| bad("record length"))?;
        let value = Zeroizing::new(r.take(len).map_err(t)?.to_vec());
        out.push(RecordBytes { family, key, value });
    }
    Ok(out)
}

fn id(r: &mut Reader<'_>) -> Result<Id16, BundleRefusal> {
    r.array().map(Id16).map_err(|_| bad("truncated"))
}

/// The infrastructure plaintext, layout 1 (`backup-bundle.v1.md` §4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfraLayoutV1 {
    /// `KeyAuthorityId`.
    pub authority_id: Id16,
    /// `AuthorityEpoch`.
    pub epoch: u32,
    /// `RecoveryGeneration`.
    pub recovery_generation: u64,
    /// `SekGeneration` current at export.
    pub sek_generation: u32,
    /// The AuSK `key_id` (signature algorithm `0x0001 ecdsa-p384-sha384`, the only one in M1).
    pub ausk_key_id: Id16,
    /// The AuSK public key, the 97-byte SEC1 P-384 point.
    pub ausk_public: Vec<u8>,
    /// k.
    pub threshold: u8,
    /// n.
    pub share_count: u8,
    /// The officers (IDs and share `x`; never a share).
    pub officers: Vec<OfficerEntry>,
    /// Members, history only: `(member_id, node_id)`.
    pub members: Vec<(Id16, Id16)>,
    /// The revocation floor: the highest committed `RevocationSeq`.
    pub revocation_seq: u64,
    /// Layout 2: the store's `AuthorityRecord` (family `0x01`); empty in layout 1.
    pub records: Vec<RecordBytes>,
}

impl InfraLayoutV1 {
    /// The plaintext bytes.
    ///
    /// # Errors
    /// The public key is longer than 65,535 bytes or a list has more than `u32::MAX` entries.
    pub fn encode(&self) -> Result<Vec<u8>, BundleEncodeError> {
        let mut w = Writer::new();
        w.u16(layout_of(&self.records));
        w.raw(&self.authority_id.0);
        w.u32(self.epoch);
        w.u64(self.recovery_generation);
        w.u32(self.sek_generation);
        w.u16(SigAlg::EcdsaP384Sha384.code());
        w.raw(&self.ausk_key_id.0);
        w.bytes16(&self.ausk_public)
            .map_err(|_| BundleEncodeError::new("AuSK public key too long"))?;
        w.u8(self.threshold);
        w.u8(self.share_count);
        w.u32(count(self.officers.len(), "officers")?);
        for o in &self.officers {
            w.raw(&o.officer_id.0);
            w.raw(&o.principal_id.0);
            w.u8(o.share_x);
        }
        w.u32(count(self.members.len(), "members")?);
        for (member, node) in &self.members {
            w.raw(&member.0);
            w.raw(&node.0);
        }
        w.u64(self.revocation_seq);
        encode_records(&mut w, &self.records)?;
        Ok(w.into_bytes())
    }

    /// Strict decode: layout 1 or 2, signature algorithm `0x0001`, nothing after the revocation floor (layout 1) or the
    /// records (layout 2).
    ///
    /// # Errors
    /// [`RefusalKind::SectionLayout`].
    pub fn decode(bytes: &[u8]) -> Result<InfraLayoutV1, BundleRefusal> {
        let t = |_| bad("truncated");
        let mut r = Reader::new(bytes);
        let layout = layout_header(&mut r)?;
        let authority_id = id(&mut r)?;
        let epoch = r.u32().map_err(t)?;
        let recovery_generation = r.u64().map_err(t)?;
        let sek_generation = r.u32().map_err(t)?;
        if r.u16().map_err(t)? != SigAlg::EcdsaP384Sha384.code() {
            return Err(bad("AuSK signature algorithm"));
        }
        let ausk_key_id = id(&mut r)?;
        let ausk_public = r.bytes16().map_err(t)?.to_vec();
        let threshold = r.u8().map_err(t)?;
        let share_count = r.u8().map_err(t)?;
        let mut officers = Vec::new();
        for _ in 0..r.u32().map_err(t)? {
            officers.push(OfficerEntry {
                officer_id: id(&mut r)?,
                principal_id: id(&mut r)?,
                share_x: r.u8().map_err(t)?,
            });
        }
        let mut members = Vec::new();
        for _ in 0..r.u32().map_err(t)? {
            members.push((id(&mut r)?, id(&mut r)?));
        }
        let revocation_seq = r.u64().map_err(t)?;
        let records = decode_records(&mut r, layout)?;
        r.finish().map_err(|_| bad("trailing bytes"))?;
        Ok(InfraLayoutV1 {
            authority_id,
            epoch,
            recovery_generation,
            sek_generation,
            ausk_key_id,
            ausk_public,
            threshold,
            share_count,
            officers,
            members,
            revocation_seq,
            records,
        })
    }
}

/// One lineage of a namespace plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageV1 {
    /// `KeyId`.
    pub key_id: Id16,
    /// SEAM-15 §3.4 `KeyPurpose` code.
    pub purpose: u16,
    /// `(version, KeyVersionState code)` of every version, in order (SEAM-22 §3.7 codes).
    pub versions: Vec<(u64, u16)>,
}

/// The namespace plaintext, layout 1 (`backup-bundle.v1.md` §4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceLayoutV1 {
    /// `TenantId`.
    pub tenant_id: Id16,
    /// `NamespaceId`.
    pub namespace_id: Id16,
    /// The security domain of the namespace's security-domain-scoped lineages; all zero when it has none.
    pub security_domain_id: Id16,
    /// The lineages.
    pub lineages: Vec<LineageV1>,
    /// Layout 2: every record of the namespace in families `0x10`, `0x11`, `0x12`, `0x13`, `0x14`, `0x15`, `0x18` and
    /// `0x19`, family then key order; empty in layout 1.
    pub records: Vec<RecordBytes>,
}

impl NamespaceLayoutV1 {
    /// The plaintext bytes.
    ///
    /// # Errors
    /// A list has more than `u32::MAX` entries.
    pub fn encode(&self) -> Result<Vec<u8>, BundleEncodeError> {
        let mut w = Writer::new();
        w.u16(layout_of(&self.records));
        w.raw(&self.tenant_id.0);
        w.raw(&self.namespace_id.0);
        w.raw(&self.security_domain_id.0);
        w.u32(count(self.lineages.len(), "lineages")?);
        for l in &self.lineages {
            w.raw(&l.key_id.0);
            w.u16(l.purpose);
            w.u32(count(l.versions.len(), "versions")?);
            for (version, state) in &l.versions {
                w.u64(*version);
                w.u16(*state);
            }
        }
        encode_records(&mut w, &self.records)?;
        Ok(w.into_bytes())
    }

    /// Strict decode: layout 1 or 2, nothing after the last lineage (layout 1) or the records (layout 2).
    ///
    /// # Errors
    /// [`RefusalKind::SectionLayout`].
    pub fn decode(bytes: &[u8]) -> Result<NamespaceLayoutV1, BundleRefusal> {
        let t = |_| bad("truncated");
        let mut r = Reader::new(bytes);
        let layout = layout_header(&mut r)?;
        let tenant_id = id(&mut r)?;
        let namespace_id = id(&mut r)?;
        let security_domain_id = id(&mut r)?;
        let mut lineages = Vec::new();
        for _ in 0..r.u32().map_err(t)? {
            let key_id = id(&mut r)?;
            let purpose = r.u16().map_err(t)?;
            let mut versions = Vec::new();
            for _ in 0..r.u32().map_err(t)? {
                versions.push((r.u64().map_err(t)?, r.u16().map_err(t)?));
            }
            lineages.push(LineageV1 {
                key_id,
                purpose,
                versions,
            });
        }
        let records = decode_records(&mut r, layout)?;
        r.finish().map_err(|_| bad("trailing bytes"))?;
        Ok(NamespaceLayoutV1 {
            tenant_id,
            namespace_id,
            security_domain_id,
            lineages,
            records,
        })
    }
}
