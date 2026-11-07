//! SEAM-14 §3.15 steps 6 and 7 at this worker (`CurrencyCheck`; D36 D9-1 plan §2.1): the token's admission, policy
//! generation, guard digest and writer fence against current authority, and the session's revocation list. A failed
//! read refuses (`AuthError::DependencyUnavailable`, which `verify` returns as the refusal); only an explicit
//! "current" or "not revoked" passes.

use std::collections::BTreeSet;

use nv_stx_auth::capability::{CapBodyClaim, CapHeader, CurrencyCheck};
use nv_stx_auth::error::AuthError;
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::id::ScopedCapabilityId;

use super::ExecAuthority;

/// One `verify` call's view of current authority.
pub(crate) struct Currency<'a> {
    /// The worker's authority (never absent here: `admit` refuses first when it is).
    pub(crate) authority: &'a dyn ExecAuthority,
    /// This worker's current admission, which the token's holder admission must equal.
    pub(crate) local_admission: AdmissionRef,
    /// The session's revocation list (empty until the SEAM-13 feed exists; an empty list is a successful read).
    pub(crate) revoked: &'a BTreeSet<[u8; 16]>,
}

impl CurrencyCheck for Currency<'_> {
    // SEAM-14 INV-AUZ-32: step 6, every bound generation is current; a failed read refuses (fail closed)
    fn is_current(&self, _header: &CapHeader, body: &CapBodyClaim) -> Result<bool, AuthError> {
        if body.admission != self.local_admission {
            return Ok(false);
        }
        let object = &body.binding.object;
        let scope = &object.bucket.ns;
        // the scope is the envelope's (step 5 ran first); a scope live authority does not answer is not current
        let Some(ns) = self.authority.namespace(scope) else {
            return Ok(false);
        };
        if body.binding.policy != ns.policy_generation {
            return Ok(false);
        }
        let guard = self
            .authority
            .guard_digest(scope, object.bucket.bucket)
            .map_err(|_| AuthError::DependencyUnavailable)?;
        if guard != body.guard_digest {
            return Ok(false);
        }
        // SEAM-14 INV-AUZ-29: (B3) every bound guard pair is current where it was re-read; a failed read refuses
        if !self
            .authority
            .guards_live()
            .map_err(|_| AuthError::DependencyUnavailable)?
        {
            return Ok(false);
        }
        if let Some(fence) = body.binding.fence {
            let live = self
                .authority
                .writer_fence(scope, object.bucket.bucket, &object.key)
                .map_err(|_| AuthError::DependencyUnavailable)?;
            if live != Some(fence) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // SEAM-14 INV-AUZ-32: step 7, a revoked token is refused
    fn is_revoked(&self, id: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(self.revoked.contains(id.as_bytes()))
    }
}
