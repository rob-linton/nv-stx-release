//! `AuthError` (SEAM-14 §3.1 `src/error.rs`, §6). Each variant maps to one §6 `AUZ_*` code, checked against the §6
//! table here and against the SEAM-20 fragment `schemas/errors/auz.v1.toml` by `tests/auz_error_registry.rs`, except
//! the two variants with no AUZ code: [`AuthError::InvalidInput`] (a caller-contract violation) and
//! [`AuthError::OutcomeUnknown`] (a store write whose outcome is unknown; the host renders SEAM-20
//! `ERR_OUTCOME_UNKNOWN`, §6 prose, 0.15). (0.28) Two variants share one code: [`AuthError::SealIntegrity`] has
//! `AUZ_CREDENTIAL_UNKNOWN`, the code of [`AuthError::CredentialUnknown`], because a corrupt record must answer exactly
//! like an unknown key while the host can still tell the two apart and raise its integrity alarm (§3.8, §6).
//! Variants arrive with the module that raises them: `s3cred` (§3.8), `local` (§3.4) and its login-attempt throttle
//! `local::limiter` (§3.5.1, `RateLimited`), `token`/`session` (§3.7, the token and session codes) and
//! `node::bootstrap` (§3.19, `BootstrapClosed`, and `OutcomeUnknown` passed through from its store) and `windows`
//! (§3.14, `DescriptorUnsupported`, 0.23).

/// Why an authentication or authorization operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthError {
    /// `AUZ_CREDENTIAL_UNKNOWN`: no such access key **in this namespace**. The same answer whether the key exists in
    /// another namespace, exists nowhere or could never exist (credential binding check 1; no existence leak).
    CredentialUnknown,
    /// `AUZ_CREDENTIAL_REVOKED`: the key exists in this namespace but is not active (disabled, revoked, expired or a
    /// reserved temporary kind; binding check 3).
    CredentialRevoked,
    /// `AUZ_SERVICE_NOT_ASSIGNED`: the calling service may not receive this authority (binding check 5; only
    /// nv-stx-lb receives derived signing keys, INV-AUZ-19).
    ServiceNotAssigned,
    /// `AUZ_TIME_UNTRUSTED`: trusted time is unavailable for an expiry decision (OD-AUZ-05).
    TimeUntrusted,
    /// `AUZ_DEPENDENCY_UNAVAILABLE`: a dependency failed, such as the `s3-credential-seal` ring that opens a sealed
    /// secret (§6: new derivations fail 503).
    DependencyUnavailable,
    /// A caller-contract violation with no `AUZ_*` code: an argument outside its documented grammar or bound, or a call
    /// its contract forbids. The host renders it as a SEAM-20 invalid-argument fault, and each function's `# Errors`
    /// names its own cases. Examples: a SigV4 date or region outside its SEAM-07 §3.6.4 bound (which nv-stx-lb checks
    /// before it calls); a login name or a new password outside §3.3/§3.4's rules; and `node::bootstrap`'s refusals of
    /// a second claim, of a renew presented with the claim secret, and of a login the store reports taken.
    InvalidInput,
    /// `AUZ_LOGIN_FAILED`: a login did not verify (§3.4). The same answer, after the same work, for a wrong password,
    /// an unknown login and a disabled, revoked or other-realm credential (INV-AUZ-41).
    LoginFailed,
    /// `AUZ_CAPABILITY_INVALID`: a scoped capability failed §3.15 step 1, 2, 3a, 4, 5 or 7 (0.12).
    CapabilityInvalid,
    /// `AUZ_STALE_GENERATION`: a scoped capability's holder instance generation, admission, policy or fence is stale
    /// (§3.15 steps 3b and 6; 0.12).
    StaleGeneration,
    /// `AUZ_RATE_LIMITED`: a login-attempt backoff is active (§3.5.1); the same answer for existing and unknown
    /// accounts. Rendered as HTTP 429 with `Retry-After: retry_after_s`.
    RateLimited {
        /// Whole seconds until the later active backoff ends (at least 1).
        retry_after_s: u32,
    },
    /// `AUZ_TOKEN_INVALID`: a management token is malformed, unknown, of another kind, or bound to another audience
    /// (§3.7). The same answer for each, so a token presented at the wrong endpoint learns nothing.
    TokenInvalid,
    /// `AUZ_TOKEN_EXPIRED`: the access token, or the session's idle or absolute lifetime, has expired, or the session
    /// belongs to another host boot (§3.7 time rules).
    TokenExpired,
    /// `AUZ_SESSION_REVOKED`: the session was revoked, a rotated refresh token was reused, or the principal's
    /// credential or policy generation changed since issue (§3.7).
    SessionRevoked,
    /// `AUZ_PRINCIPAL_INACTIVE`: the session's principal is absent or not active.
    PrincipalInactive,
    /// `AUZ_BOOTSTRAP_CLOSED`, rendered `not_found`: the node activation claim is consumed, unknown, or its secret is
    /// wrong or malformed, or the node realm already has an administrator (§3.19; SEAM-17 §3.10.3). One answer for
    /// each, so a refused consume reveals nothing about the claim's state.
    BootstrapClosed,
    /// `AUZ_DESCRIPTOR_UNSUPPORTED`: a Windows security descriptor is malformed or uses a form outside the supported
    /// subset (§3.14 "Binary form (0.23)"). It is refused losslessly, never stripped: nothing is constructed and the
    /// caller's bytes are unchanged. `windows::DescriptorError` carries the reason for diagnostics.
    DescriptorUnsupported,
    /// No `AUZ_*` code: a store write or `fdatasync` failed after the batch may have reached the file
    /// (`local::StoreError::OutcomeUnknown`), so the operation may or may not have taken effect. Never answered as
    /// `AUZ_DEPENDENCY_UNAVAILABLE`, which promises nothing happened. The host renders it as SEAM-20
    /// `ERR_OUTCOME_UNKNOWN` (kind `outcome_unknown`, effect `unknown`, retry `reconcile`) with a
    /// `ReconcileRef::Operation`, and the restart refold decides the outcome (SEAM-20 INV-ERR-13; SEAM-14 §6, 0.15).
    OutcomeUnknown,
    /// `AUZ_CREDENTIAL_UNKNOWN` (0.28, §3.8 `derive` step 7): a held `s3-credential-seal` ring did not open the record's
    /// sealed secret: corruption, tampering, a record moved to another scope, or wrong key bytes under a held `key_id`.
    /// Never rendered as itself. Its code is the unknown key's, so every rendering is byte-identical to an unknown key's
    /// (a fault confined to one record is never an existence oracle, INV-AUZ-41); the distinct variant exists only so
    /// that the host can raise its integrity alarm, which this crate cannot (it does no I/O and has no `tracing`). A
    /// `key_id` the held ring lacks is not this: it stays [`AuthError::DependencyUnavailable`] (the generation-skew
    /// residual, §3.8).
    SealIntegrity,
    /// `AUZ_ESCALATION_REJECTED`: a grant outside the granter's delegable authority: a self-grant, a group holding the
    /// granter, a non-delegable or narrower source, a tenant-home subject given a system role, an unknown field (§3.9
    /// delegation rules; INV-AUZ-17). Always audited (`rbac::ESCALATION_AUDIT_KIND`); `rbac::Escalation` says which.
    EscalationRejected,
}

impl AuthError {
    /// The SEAM-14 §6 machine code, or `None` for the two variants with no AUZ code: [`AuthError::InvalidInput`]
    /// and [`AuthError::OutcomeUnknown`].
    pub const fn code(self) -> Option<&'static str> {
        match self {
            Self::CredentialUnknown => Some("AUZ_CREDENTIAL_UNKNOWN"),
            Self::CredentialRevoked => Some("AUZ_CREDENTIAL_REVOKED"),
            Self::ServiceNotAssigned => Some("AUZ_SERVICE_NOT_ASSIGNED"),
            Self::TimeUntrusted => Some("AUZ_TIME_UNTRUSTED"),
            Self::DependencyUnavailable => Some("AUZ_DEPENDENCY_UNAVAILABLE"),
            Self::InvalidInput => None,
            Self::LoginFailed => Some("AUZ_LOGIN_FAILED"),
            Self::CapabilityInvalid => Some("AUZ_CAPABILITY_INVALID"),
            Self::StaleGeneration => Some("AUZ_STALE_GENERATION"),
            Self::RateLimited { .. } => Some("AUZ_RATE_LIMITED"),
            Self::TokenInvalid => Some("AUZ_TOKEN_INVALID"),
            Self::TokenExpired => Some("AUZ_TOKEN_EXPIRED"),
            Self::SessionRevoked => Some("AUZ_SESSION_REVOKED"),
            Self::PrincipalInactive => Some("AUZ_PRINCIPAL_INACTIVE"),
            Self::BootstrapClosed => Some("AUZ_BOOTSTRAP_CLOSED"),
            Self::DescriptorUnsupported => Some("AUZ_DESCRIPTOR_UNSUPPORTED"),
            Self::OutcomeUnknown => None,
            // SEAM-14 INV-AUZ-41 OD-AUZ-29: a fault confined to one record answers exactly like an unknown key
            Self::SealIntegrity => Some("AUZ_CREDENTIAL_UNKNOWN"),
            Self::EscalationRejected => Some("AUZ_ESCALATION_REJECTED"),
        }
    }

    /// Every variant, for the §6 table test.
    pub const ALL: [AuthError; 19] = [
        Self::CredentialUnknown,
        Self::CredentialRevoked,
        Self::ServiceNotAssigned,
        Self::TimeUntrusted,
        Self::DependencyUnavailable,
        Self::InvalidInput,
        Self::LoginFailed,
        Self::CapabilityInvalid,
        Self::StaleGeneration,
        Self::RateLimited { retry_after_s: 1 },
        Self::TokenInvalid,
        Self::TokenExpired,
        Self::SessionRevoked,
        Self::PrincipalInactive,
        Self::BootstrapClosed,
        Self::DescriptorUnsupported,
        Self::OutcomeUnknown,
        Self::SealIntegrity,
        Self::EscalationRejected,
    ];
}

impl core::fmt::Display for AuthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match (self, self.code()) {
            (_, Some(code)) => code,
            (Self::OutcomeUnknown, None) => "outcome unknown: reconcile",
            (_, None) => "invalid input",
        })
    }
}

impl std::error::Error for AuthError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exactly two variants have no AUZ code, and each prints its own text, never another variant's code.
    #[test]
    fn the_two_codeless_variants_are_distinct() {
        let codeless: Vec<AuthError> = AuthError::ALL
            .into_iter()
            .filter(|e| e.code().is_none())
            .collect();
        assert_eq!(
            codeless,
            [AuthError::InvalidInput, AuthError::OutcomeUnknown]
        );
        assert_eq!(AuthError::InvalidInput.to_string(), "invalid input");
        assert_eq!(
            AuthError::OutcomeUnknown.to_string(),
            "outcome unknown: reconcile"
        );
        // SEAM-20 INV-ERR-13: an unknown outcome never reads as the dependency failure that promises nothing happened
        assert_ne!(
            AuthError::OutcomeUnknown.code(),
            AuthError::DependencyUnavailable.code()
        );
    }

    /// (0.28) `SealIntegrity` is a distinct variant with the unknown key's code and text, and it is the only variant
    /// that shares a code: so a host can tell a corrupt record from an unknown key, and nothing it renders can.
    #[test]
    fn seal_integrity_shares_only_the_unknown_key_code() {
        assert_ne!(AuthError::SealIntegrity, AuthError::CredentialUnknown);
        assert_eq!(
            AuthError::SealIntegrity.code(),
            Some("AUZ_CREDENTIAL_UNKNOWN")
        );
        assert_eq!(
            AuthError::SealIntegrity.to_string(),
            AuthError::CredentialUnknown.to_string()
        );
        // the outage answer is not the integrity answer: a missing ring member stays 503
        assert_ne!(
            AuthError::SealIntegrity.code(),
            AuthError::DependencyUnavailable.code()
        );
        let mut codes: Vec<&str> = AuthError::ALL.iter().filter_map(|e| e.code()).collect();
        let n = codes.len();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(n - codes.len(), 1, "exactly one shared code");
    }

    /// Every code is a row of SEAM-14 §6 (the document, an independent source, not this file).
    #[test]
    fn codes_are_section_6_rows() {
        const SEAM14: &str =
            include_str!("../../../PLANS/architecture/seams/SEAM-14-authn-authz.md");
        let codes: Vec<&str> = SEAM14
            .lines()
            .filter(|l| l.starts_with("| `AUZ_"))
            .flat_map(|l| {
                l.split('|')
                    .nth(1)
                    .unwrap_or("")
                    .split('`')
                    .skip(1)
                    .step_by(2)
            })
            .collect();
        for e in AuthError::ALL {
            if let Some(c) = e.code() {
                assert!(codes.contains(&c), "{c} is not a SEAM-14 §6 code");
            }
        }
    }
}
