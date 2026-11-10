//! SEAM-24 §3.12.1 BackupCoverage (`0xB0` kind `0x0C`; XO ruling (ii), 9 November 2026): the positive record a
//! `KeyRetentionClearance` reads before it trusts an empty BackupKeyDependency (`0x0B`) range, and the commit check that
//! keeps it truthful. CP-019 enforces the three conditions on every write set it commits (the [`crate::authority`]
//! publication commit and the bed seeds), never its callers:
//! 1. **Monotonic.** A coverage row only moves forward (absent → never accepted → accepted), is never lowered and is
//!    never deleted ([`BackupCoverage::moves_forward_from`] against the stored row read in the same transaction).
//! 2. **Coupled.** A `0x0B` put needs a coverage put that says accepted, in the same namespace and the same write set
//!    (`nv_stx_metadata::authority::upsert_key_dependency` is the one typed writer that does both).
//! 3. **Written at creation.** A write set that creates a namespace's NsPolicy stripe 0 (its key absent before the
//!    transaction) also puts that namespace's coverage row. A re-put of an existing stripe 0 is never refused, so a
//!    namespace created before this rule stays without a row: it reads `Unknown` (fail-closed) until an explicit,
//!    operator-decided backfill.
//!
//! [`backup_dependency_in`] is the read: absent coverage → `Unknown`, never accepted → `None`, accepted → the `0x0B`
//! row decides. Any decode or owner failure is `Unknown`.

use nv_stx_metadata::authority::{
    BACKUP_KIND_COVERAGE, BACKUP_KIND_KEY_DEPENDENCY, BackupCoverageKey, BackupKeyDependencyKey,
    FAMILY_BACKUP_RECORD, MdError, NamespaceKey as _, PolicyStripeKey, Record as _, StripeScope,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::key::{DomainClass, read_header};
use nv_stx_metadata::records::backup::{BackupCoverage, BackupKeyDependency};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, TenantId};

use crate::authority::CoupledWrite;
use crate::lb_adapter::PolicySnapshot;

/// The family tag of PolicyStripe (§3.4.1).
const FAMILY_POLICY_STRIPE: u8 = 0x05;

fn refused(why: &'static str) -> MdError {
    MdCodecError::ValueMalformed(why).into()
}

/// The namespace of a namespace-domain key, or `None` for any other domain.
fn namespace_of(key: &[u8]) -> Result<Option<(NamespaceScope, u8)>, MdError> {
    let (h, _) = read_header(key)?;
    if h.domain != DomainClass::Namespace {
        return Ok(None);
    }
    let (Some(t), Some(n)) = (h.tenant, h.namespace) else {
        return Err(refused("a namespace key without its header ids"));
    };
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(t).map_err(|_| refused("tenant id"))?,
        namespace: NamespaceId::from_bytes(n).map_err(|_| refused("namespace id"))?,
    };
    Ok(Some((scope, h.family)))
}

/// The NsPolicy stripe-0 key of `ns` (the key whose creation creates the namespace's guard records).
fn stripe0_of(ns: &NamespaceScope) -> Result<Vec<u8>, MdError> {
    PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode_in(ns)
}

/// Each key's last mutation, in write order (the commit applies them in order, so only the last one is stored).
fn last_mutations<'a>(writes: &[CoupledWrite<'a>]) -> Vec<CoupledWrite<'a>> {
    let mut last: Vec<CoupledWrite<'a>> = Vec::new();
    for w in writes {
        last.retain(|l| l.key != w.key);
        last.push(CoupledWrite {
            key: w.key,
            put: w.put,
        });
    }
    last
}

/// The stored keys [`check_backup_coverage`] needs, read in the same transaction before it runs: every coverage key the
/// write set mutates, and every NsPolicy stripe-0 key it puts.
///
/// # Errors
/// `MD_KEY_MALFORMED`/`MD_VALUE_MALFORMED` for a key that does not decode.
pub fn coverage_reads(writes: &[CoupledWrite<'_>]) -> Result<Vec<Vec<u8>>, MdError> {
    let mut keys = Vec::new();
    for w in last_mutations(writes) {
        let Some((ns, family)) = namespace_of(w.key)? else {
            continue;
        };
        let wanted = match family {
            FAMILY_BACKUP_RECORD => {
                let (_, mut r) = read_header(w.key)?;
                r.byte()? == BACKUP_KIND_COVERAGE
            }
            FAMILY_POLICY_STRIPE => w.put.is_some() && w.key == stripe0_of(&ns)?.as_slice(),
            _ => false,
        };
        if wanted {
            keys.push(w.key.to_vec());
        }
    }
    Ok(keys)
}

/// The three conditions of the module doc over `writes`, with `stored` the values [`coverage_reads`] named, read in
/// the same transaction (a key missing from `stored` is read as absent). A refused write set writes nothing.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a coverage delete, a backward or misplaced coverage put, a `0x0B` put without an accepted
/// coverage put in its namespace, a stripe-0 creation without a coverage put, or a stored coverage row that does not
/// decode (fail-closed).
pub fn check_backup_coverage(
    writes: &[CoupledWrite<'_>],
    stored: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<(), MdError> {
    let stored_of = |key: &[u8]| {
        stored
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .and_then(|(_, v)| v.as_deref())
    };
    // per namespace: the final coverage put's `first_accepted_seq` (Some(None) = never accepted)
    let mut coverage: Vec<(NamespaceScope, Option<u64>)> = Vec::new();
    let mut dependencies: Vec<NamespaceScope> = Vec::new();
    let mut created: Vec<NamespaceScope> = Vec::new();
    for w in last_mutations(writes) {
        let Some((ns, family)) = namespace_of(w.key)? else {
            continue;
        };
        match family {
            FAMILY_BACKUP_RECORD => {
                let (_, mut r) = read_header(w.key)?;
                match (r.byte()?, w.put) {
                    // SEAM-24 INV-BAK-28: (XO condition 1) coverage is never withdrawn while the namespace lives
                    (BACKUP_KIND_COVERAGE, None) => {
                        return Err(refused("a BackupCoverage row is never deleted"));
                    }
                    (BACKUP_KIND_COVERAGE, Some((version, body))) => {
                        if r.id()? != *ns.namespace.as_bytes() {
                            return Err(refused(
                                "a BackupCoverage row under another namespace's id",
                            ));
                        }
                        let new = BackupCoverage::decode_body(body, version)?;
                        let old = match stored_of(w.key) {
                            Some(v) => Some(
                                crate::authority::decode_record::<BackupCoverage>(w.key, v)?.record,
                            ),
                            None => None,
                        };
                        // XO condition 1: absent → never accepted → accepted, never backwards
                        if !new.moves_forward_from(old.as_ref()) {
                            return Err(refused("a BackupCoverage row moves backwards"));
                        }
                        coverage.retain(|(n, _)| *n != ns);
                        coverage.push((ns, new.first_accepted_seq));
                    }
                    (BACKUP_KIND_KEY_DEPENDENCY, Some(_)) => dependencies.push(ns),
                    _ => {}
                }
            }
            FAMILY_POLICY_STRIPE
                if w.put.is_some()
                    && w.key == stripe0_of(&ns)?.as_slice()
                    && stored_of(w.key).is_none() =>
            {
                // only a CREATION of stripe 0 (absent before the transaction), never a re-put of an existing one
                created.push(ns);
            }
            _ => {}
        }
    }
    // XO condition 2: a dependency is written only with coverage saying accepted, in the same write set
    for ns in &dependencies {
        if !coverage.iter().any(|(n, seq)| n == ns && seq.is_some()) {
            return Err(refused(
                "a BackupKeyDependency put without its namespace's coverage put as accepted",
            ));
        }
    }
    // XO condition 3: a namespace is created with its coverage row
    for ns in &created {
        if !coverage.iter().any(|(n, _)| n == ns) {
            return Err(refused(
                "a namespace created (NsPolicy stripe 0) without its BackupCoverage row",
            ));
        }
    }
    Ok(())
}

/// One encoded row decoded: its key, `schema_version` and body.
type DecodedRow<'a> = (&'a [u8], u16, Vec<u8>);

/// Encoded rows `(key, value)` to be inserted (the bed seeds' write sets), decoded to their bodies.
fn decode_rows(rows: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<DecodedRow<'_>>, MdError> {
    rows.iter()
        .map(|(k, v)| {
            let (kh, _) = nv_stx_metadata::families::validate_key(k)?;
            let value = nv_stx_metadata::value::decode_value(&kh, v, &[])?;
            Ok((k.as_slice(), value.header.schema_version, value.body))
        })
        .collect()
}

fn as_writes<'a>(decoded: &'a [(&'a [u8], u16, Vec<u8>)]) -> Vec<CoupledWrite<'a>> {
    decoded
        .iter()
        .map(|(k, version, body)| CoupledWrite {
            key: k,
            put: Some((*version, body.as_slice())),
        })
        .collect()
}

/// [`coverage_reads`] of encoded rows to be inserted.
///
/// # Errors
/// A key or value that does not decode.
pub fn row_reads(rows: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<Vec<u8>>, MdError> {
    let decoded = decode_rows(rows)?;
    coverage_reads(&as_writes(&decoded))
}

/// [`check_backup_coverage`] over encoded rows to be inserted, with `stored` the values [`row_reads`] named, read in
/// the seed's own transaction.
///
/// # Errors
/// As [`check_backup_coverage`], or a key or value that does not decode.
pub fn check_rows(
    rows: &[(Vec<u8>, Vec<u8>)],
    stored: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<(), MdError> {
    let decoded = decode_rows(rows)?;
    check_backup_coverage(&as_writes(&decoded), stored)
}

/// The coverage row a namespace is created with: never accepted. Written with the namespace's NsPolicy stripes
/// (`bed_source::seed_credential_in` today; any product namespace creator must write it too, or its commit is refused).
///
/// # Errors
/// The codec's errors.
pub fn creation_row(ns: &NamespaceScope) -> Result<(Vec<u8>, Vec<u8>), MdError> {
    let k = BackupCoverageKey {
        namespace: ns.namespace,
    }
    .encode_in(ns)?;
    let v = crate::record_value::encode_owned(
        ns,
        &k,
        &BackupCoverage {
            first_accepted_seq: None,
        },
    )?;
    Ok((k, v))
}

/// Whether a backup may depend on one key version, as a `KeyRetentionClearance` reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dependency {
    /// The namespace has no coverage row (created before the rule, or unreadable): refuse, retryable.
    Unknown,
    /// No retained backup depends on the version: a clearance is possible.
    None,
    /// A BackupKeyDependency row names the version: refuse.
    Found,
}

/// [`Dependency`] of `key` in `scope`, read in the caller's snapshot `snap` (one timestamp with the clearance's other
/// reads). Every value passes the §3.5 owner check; any failure answers [`Dependency::Unknown`] (fail-closed).
pub async fn backup_dependency_in<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    key: BackupKeyDependencyKey,
) -> Dependency {
    let coverage_key = BackupCoverageKey {
        namespace: scope.namespace,
    }
    .encode_in(scope);
    let coverage = match coverage_key {
        Ok(k) => snap.get_decoded::<BackupCoverage>(k).await,
        Err(e) => Err(e),
    };
    let accepted = match coverage {
        Ok(Some(c)) => c.record.first_accepted_seq.is_some(),
        Ok(None) => return Dependency::Unknown,
        Err(e) => {
            tracing::warn!(code = %e.code(), "cp-019: a BackupCoverage row does not read; dependency unknown");
            return Dependency::Unknown;
        }
    };
    if !accepted {
        return Dependency::None;
    }
    let row = match key.encode_in(scope) {
        Ok(k) => snap.get_decoded::<BackupKeyDependency>(k).await,
        Err(e) => Err(e),
    };
    match row {
        Ok(Some(_)) => Dependency::Found,
        Ok(None) => Dependency::None,
        Err(e) => {
            tracing::warn!(code = %e.code(), "cp-019: a BackupKeyDependency row does not read; dependency unknown");
            Dependency::Unknown
        }
    }
}

#[cfg(test)]
#[path = "backup_coverage_tests.rs"]
mod tests;
