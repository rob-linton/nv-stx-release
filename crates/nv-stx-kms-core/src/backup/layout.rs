//! Section plaintexts, layout 1 (`schemas/records/kms/backup-bundle.v1.md` §4.1, §4.2; SEAM-22 §3.21 [PROPOSED]): the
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

use super::{BundleEncodeError, BundleRefusal, RefusalKind, SECTION_LAYOUT_V1};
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

fn layout_header(r: &mut Reader<'_>) -> Result<(), BundleRefusal> {
    let v = r.u16().map_err(|_| bad("truncated"))?;
    if v != SECTION_LAYOUT_V1 {
        return Err(bad(&format!("layout_version {v}")));
    }
    Ok(())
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
}

impl InfraLayoutV1 {
    /// The plaintext bytes.
    ///
    /// # Errors
    /// The public key is longer than 65,535 bytes or a list has more than `u32::MAX` entries.
    pub fn encode(&self) -> Result<Vec<u8>, BundleEncodeError> {
        let mut w = Writer::new();
        w.u16(SECTION_LAYOUT_V1);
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
        Ok(w.into_bytes())
    }

    /// Strict decode: layout 1, signature algorithm `0x0001`, nothing after the revocation floor.
    ///
    /// # Errors
    /// [`RefusalKind::SectionLayout`].
    pub fn decode(bytes: &[u8]) -> Result<InfraLayoutV1, BundleRefusal> {
        let t = |_| bad("truncated");
        let mut r = Reader::new(bytes);
        layout_header(&mut r)?;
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
}

impl NamespaceLayoutV1 {
    /// The plaintext bytes.
    ///
    /// # Errors
    /// A list has more than `u32::MAX` entries.
    pub fn encode(&self) -> Result<Vec<u8>, BundleEncodeError> {
        let mut w = Writer::new();
        w.u16(SECTION_LAYOUT_V1);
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
        Ok(w.into_bytes())
    }

    /// Strict decode: layout 1, nothing after the last lineage.
    ///
    /// # Errors
    /// [`RefusalKind::SectionLayout`].
    pub fn decode(bytes: &[u8]) -> Result<NamespaceLayoutV1, BundleRefusal> {
        let t = |_| bad("truncated");
        let mut r = Reader::new(bytes);
        layout_header(&mut r)?;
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
        r.finish().map_err(|_| bad("trailing bytes"))?;
        Ok(NamespaceLayoutV1 {
            tenant_id,
            namespace_id,
            security_domain_id,
            lineages,
        })
    }
}
