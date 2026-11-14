//! S4.7 slice 3 (SEAM-14 §3.9; SEAM-03 §3.16 `ReadPolicyState` field 11, the SEAM-03 owner's ruling of 14 November
//! 2026: the namespace `0x43` read runs inside the existing snapshot, no new scope): the verified caller's own `Active`
//! NamespaceRoleBinding rows of the endpoint's namespace.
//!
//! - The gate: an answered bucket whose owner is not the caller. The owner needs no binding, and a request naming no
//!   bucket has no bucket decision to widen, so for both the read set is exactly the one before slice 3.
//! - The caller is the verified credential's principal (its `0x08` record, the reads `Credential(c)` primed); no
//!   request field names a principal. Group subjects are not read (they grant nothing until membership is read).
//! - One bounded scan of the namespace's `0x43` family ([`ROLE_BINDINGS_SCANNED_MAX`] rows). A family over the bound,
//!   or more of the caller's bindings than one answer carries, answers none and warns: refused, never truncated, so
//!   only ownership decides there.
//!
//! Every key derives from the endpoint's scope (INV-MD-02), and every row passes the §3.5 owner check, so another
//! namespace's bindings are never read (SEAM-14 INV-AUZ-16).
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::key::{self, KeyBuf};
use nv_stx_metadata::lb_adapter::ROLE_BINDINGS_ANSWERED_MAX;
use nv_stx_metadata::records::role_binding::{
    BindingBody as _, FAMILY_NAMESPACE_ROLE_BINDING, NamespaceRoleBinding, RoleBindingState,
    binding_subject::Subject,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{CredentialId, PrincipalId};

use super::folders::caller_principal;
use super::{PolicySnapshot, Prefetch};

/// The most `0x43` rows one read scans in a namespace (the SEAM-03 owner's 256-row bound for role-binding reads).
pub(super) const ROLE_BINDINGS_SCANNED_MAX: usize = 256;

/// The caller's active bindings in `scope`, when `owner` (the answered bucket's) is someone else; else none.
///
/// # Errors
/// A row failing its §3.5 checks or its body rules (`MD_VALUE_MALFORMED`, `MD_OWNERSHIP_MISMATCH`); the store's class.
pub(super) async fn read_caller_bindings<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    credential: CredentialId,
    owner: Option<PrincipalId>,
) -> Result<Vec<NamespaceRoleBinding>, MdError> {
    let Some(owner) = owner else {
        return Ok(Vec::new());
    };
    let Some(caller) = caller_principal(snap, scope, credential).await? else {
        return Ok(Vec::new());
    };
    if caller == *owner.as_bytes() {
        return Ok(Vec::new());
    }
    // SEAM-03 INV-MD-07: both ends lie inside the scope's own 0x43 header; no request field names a range
    let header = KeyBuf::namespace(
        scope.tenant.as_bytes(),
        scope.namespace.as_bytes(),
        FAMILY_NAMESPACE_ROLE_BINDING,
    )?;
    let range = key::prefix_range(header.as_bytes(), b"")?;
    let limit = u32::try_from(ROLE_BINDINGS_SCANNED_MAX.saturating_add(1)).unwrap_or(u32::MAX);
    let rows = snap.scan(range.start, range.end, limit).await?;
    if rows.len() > ROLE_BINDINGS_SCANNED_MAX {
        tracing::warn!(
            scanned_max = ROLE_BINDINGS_SCANNED_MAX,
            "md.broker: namespace role bindings over the read bound; none answered"
        );
        return Ok(Vec::new());
    }
    let mut mine = Vec::new();
    for (k, v) in &rows {
        // SEAM-03 INV-MD-05: every scanned value passes the §3.5 owner check, as a point read's does
        let b = crate::authority::decode_record::<NamespaceRoleBinding>(k, v)?.record;
        let own = matches!(b.subject(), Some(Subject::PrincipalId(p)) if p.as_slice() == caller.as_slice());
        if own && b.binding_state() == Some(RoleBindingState::Active) {
            mine.push(b);
        }
    }
    if mine.len() > ROLE_BINDINGS_ANSWERED_MAX {
        tracing::warn!(
            answered_max = ROLE_BINDINGS_ANSWERED_MAX,
            "md.broker: the caller holds more role bindings than one answer carries; none answered"
        );
        return Ok(Vec::new());
    }
    Ok(mine)
}
