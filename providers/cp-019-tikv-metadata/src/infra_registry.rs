//! q192 G5 PR3 (part A; the SEAM-03 owner nv-stx5's and the XO's ruling): the record-backed registration source. A
//! consumer names the infrastructure families it registers from ([`FamilyRead`], built from an [`InfraFamily`] type);
//! [`read_infra_records`] reads every record of those families in ONE read-only snapshot of the store and keeps them
//! as stored bytes ([`InfraRecords`]); the consumer then takes each family's checked, typed rows with
//! [`InfraRecords::rows`]. The Pool `0x08` family ([`crate::pool_record::PoolFamily`]) is the first; EndpointRecord
//! `0x19`, ServiceAssignment `0x0E` and the later registration families each add an [`InfraFamily`] type and their tag to
//! [`REGISTRATION_FAMILIES`], and every consumer of the reader stays unchanged.
//!
//! Fail closed, never a partial or stale answer:
//! - a family outside [`REGISTRATION_FAMILIES`], or one named twice, is `MD_SCOPE_VIOLATION` before any read;
//! - a family with more than its [`InfraFamily::MAX_RECORDS`] records (or a bound above [`MAX_FAMILY_RECORDS`]) is
//!   `MD_BOUND_EXCEEDED`, never a truncated list;
//! - a store failure is the store's class, never an empty answer (SEAM-03 INV-MD-19);
//! - [`InfraRecords::rows`] refuses the whole family when one record does not decode (`MD_VALUE_MALFORMED`), and a
//!   family the read did not name (`MD_SCOPE_VIOLATION`).
//!
//! The read is read-only (a `PolicyStateStore` snapshot reaches no write, lock or commit). Storage reads its
//! registration families once at start; it has no live reload.

use std::collections::BTreeMap;

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::key::{KeyBuf, strinc};
use nv_stx_metadata::records::pool::FAMILY_POOL;

use crate::lb_adapter::{PolicySnapshot, PolicyStateStore, ScanPairs};

/// One infrastructure family a registration source reads: its tag, its bound and how a stored record becomes a row.
pub trait InfraFamily {
    /// The family tag in the infrastructure domain.
    const FAMILY: u8;
    /// The most records one read takes; more is a refused read (`MD_BOUND_EXCEEDED`).
    const MAX_RECORDS: u32;
    /// The checked, typed row of one record.
    type Row: Send;
    /// The row of the stored `value` at `key`, every rule of the family's codec checked.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` (or the codec's other class) for a record that does not decode.
    fn decode(key: &[u8], value: &[u8]) -> Result<Self::Row, MdError>;
}

/// The infrastructure families a registration source may read; every other family is refused.
pub const REGISTRATION_FAMILIES: &[u8] = &[FAMILY_POOL];

/// The highest per-family bound any [`InfraFamily`] may declare.
pub const MAX_FAMILY_RECORDS: u32 = 65_536;

/// One family of a read: its tag and its bound, taken from its [`InfraFamily`] type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FamilyRead {
    family: u8,
    max_records: u32,
}

impl FamilyRead {
    /// The read of family `F`.
    #[must_use]
    pub const fn of<F: InfraFamily>() -> Self {
        Self {
            family: F::FAMILY,
            max_records: F::MAX_RECORDS,
        }
    }

    /// The family tag.
    #[must_use]
    pub const fn family(&self) -> u8 {
        self.family
    }
}

/// Every record of the families one read named, as stored, at one snapshot.
#[derive(Clone, Debug, Default)]
pub struct InfraRecords {
    read_ts: Option<u64>,
    families: BTreeMap<u8, ScanPairs>,
}

impl InfraRecords {
    /// The snapshot's own fresh timestamp, when the store took one (`None` for an in-memory store).
    #[must_use]
    pub fn read_ts(&self) -> Option<u64> {
        self.read_ts
    }

    /// The checked rows of family `F`, in key order.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` when the read did not name `F`'s family; the family's decode error for the first record
    /// that does not decode (the whole family is refused, never a partial list).
    pub fn rows<F: InfraFamily>(&self) -> Result<Vec<F::Row>, MdError> {
        let pairs = self
            .families
            .get(&F::FAMILY)
            .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
        pairs.iter().map(|(k, v)| F::decode(k, v)).collect()
    }
}

/// The family's key range `[<infrastructure> family, strinc(<infrastructure> family))`.
fn family_range(family: u8) -> Result<(Vec<u8>, Vec<u8>), MdError> {
    let start = KeyBuf::infrastructure(family).as_bytes().to_vec();
    let end = strinc(&start)?;
    Ok((start, end))
}

/// Reads every record of the families `reads` names in one read-only snapshot of `store` (module docs).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a family outside [`REGISTRATION_FAMILIES`] or named twice (nothing read);
/// `MD_BOUND_EXCEEDED` for a family over its bound, or a bound over [`MAX_FAMILY_RECORDS`]; the store's failure class.
pub async fn read_infra_records<S: PolicyStateStore>(
    store: &S,
    reads: &[FamilyRead],
) -> Result<InfraRecords, MdError> {
    let mut seen = Vec::with_capacity(reads.len());
    for r in reads {
        // SEAM-03 INV-MD-02: a registration source reads only the registration families, each once; nothing else of
        // the infrastructure domain is reachable through it
        if !REGISTRATION_FAMILIES.contains(&r.family) || seen.contains(&r.family) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        // SEAM-03 INV-MD-08: every family read is bounded, and the bound itself is bounded
        if r.max_records > MAX_FAMILY_RECORDS {
            return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
        }
        seen.push(r.family);
    }
    // SEAM-03 INV-MD-19: one snapshot for every family, so the rows are one consistent state; a failure is the
    // store's class, never an empty registration
    let mut snap = store.snapshot().await?;
    let mut out = InfraRecords {
        read_ts: snap.read_ts(),
        families: BTreeMap::new(),
    };
    for r in reads {
        let (start, end) = family_range(r.family)?;
        let limit = r.max_records.saturating_add(1);
        // SEAM-03 INV-MD-07: both bounds inside the one family header
        let pairs = snap.scan(start.clone(), end, limit).await?;
        if pairs.len() > usize::try_from(r.max_records).unwrap_or(usize::MAX) {
            tracing::warn!(
                family = r.family,
                bound = r.max_records,
                "q192: an infrastructure registration family holds more records than its bound; the read is refused"
            );
            return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
        }
        if pairs.iter().any(|(k, _)| !k.starts_with(&start)) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        out.families.insert(r.family, pairs);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "infra_registry_tests.rs"]
pub(crate) mod tests;
