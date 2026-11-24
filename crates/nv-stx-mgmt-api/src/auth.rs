//! Session and local-claim wire records (SEAM-17 §3.10.2, §3.10.5; WP-D0-05 S1.5 PR-2). Semantics live in
//! `nv-stx-auth` (SEAM-14); this module only spells the JSON.
//!
//! `PrincipalRef` is named by SEAM-17 §3.10.2 but not defined there. Its shape here (`principal_id`, `login`) is
//! interim, the same pair as the interim `/v1/me` body (XO ruling Q3, 6 November 2026).

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::meta::Rfc3339Millis;

/// The local claim route on `agent.mgmt.local` (SEAM-17 §3.10.5).
pub const LOCAL_CLAIM_PATH: &str = "/local/v1/node/claim";
/// The claim secret's renewal on `agent.mgmt.local` (SEAM-17 §3.10.5): no body, `200` [`ClaimInfoResponse`].
pub const LOCAL_CLAIM_INFO_PATH: &str = "/local/v1/node/claim-info";

/// Local-account login (SEAM-17 §3.10.1).
pub const SESSIONS_PATH: &str = "/v1/auth/sessions";
/// The caller's session: `GET` inspects (later), `DELETE` logs out (SEAM-17 §3.10.1).
pub const CURRENT_SESSION_PATH: &str = "/v1/auth/sessions/current";
/// The caller's identity (SEAM-17 §3.10.1).
pub const ME_PATH: &str = "/v1/me";
/// The caller's own credential change (SEAM-17 §3.10.1; ADMIN §3 L97): `POST` [`LoginCredentialChange`], `204`.
pub const LOGIN_CREDENTIALS_PATH: &str = "/v1/me/login-credentials";
/// (S4.10 P2 (c)) The pre-auth credential-reset redeem on `agent.mgmt.cluster` (SEAM-14 §3.4 `ChangeProof::Reset`):
/// `POST` [`CredentialResetRedeemRequest`], `204`, no session.
pub const CREDENTIAL_RESET_REDEEM_PATH: &str = "/v1/auth/credential-resets/redeem";
/// The local-password mechanism.
pub const MECHANISM_LOCAL: &str = "local";
/// A provider mechanism's login (SEAM-17 §3.10.1; SEAM-14 §3.5): `POST` [`ChallengeRequest`] begins a login
/// transaction, `201` [`ChallengeResponse`].
pub const CHALLENGES_PATH: &str = "/v1/auth/challenges";
/// The last segment of `POST /v1/auth/challenges/{challenge_id}/complete` ([`ChallengeCompleteRequest`], `201`
/// [`LoginResponse`]).
pub const CHALLENGE_COMPLETE_SUFFIX: &str = "/complete";

/// `POST /v1/auth/challenges` request (SEAM-14 §3.5): the mechanism and the lowercase hex SHA-256 of a verifier the
/// client keeps and presents at `complete` (PKCE-style). As for [`LoginRequest`], the realm comes from the listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    /// A provider mechanism, such as `ref-keypair`.
    pub mechanism: String,
    /// 64 lowercase hex characters.
    pub client_verifier_hash: String,
}

/// `201` body of `POST /v1/auth/challenges`: the transaction and its first step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeResponse {
    /// SEAM-02 `LoginTransactionId` text form (`lt_...`).
    pub challenge_id: String,
    /// The step `complete` must name (1-based).
    pub step: u32,
    /// The mechanism's challenge, lowercase hex. For `ref-keypair`, the exact bytes the client signs.
    pub challenge: String,
}

/// `POST /v1/auth/challenges/{challenge_id}/complete` request (SEAM-14 §3.5). `Debug` redacts both secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeCompleteRequest {
    /// The step answered.
    pub step: u32,
    /// The mechanism's response, lowercase hex.
    pub response: Secret,
    /// The verifier whose SHA-256 the challenge request named, lowercase hex.
    pub client_verifier: Secret,
}

/// `POST /v1/auth/sessions` request (SEAM-17 §3.10.2 `LoginRequest`). The realm is never in the body: the accepting
/// listener's authority picks it (SEAM-17 OD-MGT-01; agreed with S1.17 task 4). A server must also refuse the array form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    /// `local`.
    pub mechanism: String,
    /// The login name.
    pub username: String,
    /// The password; it travels only in the body.
    pub password: Secret,
}

/// (S4.10 P2 (c)) `POST /v1/auth/credential-resets/redeem` request: the one-time `nvx1p_` token and the new password
/// (15-256 bytes of UTF-8). Both are secrets, travelling only in the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialResetRedeemRequest {
    /// The reset token, as the issue answered it once.
    pub token: Secret,
    /// The new password.
    pub new_password: Secret,
}

/// `POST /v1/me/login-credentials` body (SEAM-14 §3.4 "Own change": the current password is required): the local
/// password changed to `new_password` (15-256 bytes of UTF-8, never the current one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginCredentialChange {
    /// The current password; it travels only in the body.
    pub current_password: Secret,
    /// The new password; it travels only in the body.
    pub new_password: Secret,
}

/// `GET /v1/me` body, **interim** (XO ruling Q3, 6 November 2026): the principal, its login, the session's audience,
/// its node roles and the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeView {
    /// SEAM-02 `PrincipalId` text form.
    pub principal_id: String,
    /// The login name.
    pub login: String,
    /// The session's audience text form.
    pub audience: String,
    /// The principal's node roles.
    pub roles: Vec<String>,
    /// The session presented.
    pub session: SessionView,
}

/// The warning of a durable consume whose session issue failed (SEAM-17 §3.10.5, nv-stx7's P5).
pub const WARNING_LOGIN_REQUIRED: &str = "login_required";

/// A secret in a wire record: a password or a token. Never printed (SEAM-17 INV-MGT-13).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// Wraps `text`.
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }
    /// The secret's text, for the one place that must use it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-17 INV-MGT-13: no secret in logs, traces or diagnostics
        f.write_str("Secret(<redacted>)")
    }
}

// SEAM-18 INV-TEL-07: a management secret has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for Secret {}

/// `POST /local/v1/node/claim` request: exactly `admin` and `password` (SEAM-17 §3.10.5). A server must also refuse
/// the JSON array form, which serde accepts for a struct: the contract takes one JSON object only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    /// The first node administrator's login name (SEAM-14 §3.3).
    pub admin: String,
    /// The administrator's new password (SEAM-14 §3.4). It travels only in the body.
    pub password: Secret,
}

/// The principal a session stands for (interim shape; see the module note).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRef {
    /// SEAM-02 `PrincipalId` text form (`pr_...`).
    pub principal_id: String,
    /// The login name.
    pub login: String,
}

/// A session as the API shows it (SEAM-17 §3.10.2). It holds no token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionView {
    /// SEAM-02 `CredentialId` text form (`cr_...`).
    pub session_id: String,
    /// The principal.
    pub principal: PrincipalRef,
    /// `nv-stx-node:<node_id>` for a node session.
    pub issuer: String,
    /// SEAM-17 §3.1 rule 2 text form of the SEAM-14 `Audience`.
    pub audience: String,
    /// `local` for a local-account session.
    pub mechanism: String,
    /// The factors.
    pub assurance: Vec<String>,
    /// When the session was created.
    pub created_at: Rfc3339Millis,
    /// When the access token expires.
    pub access_expires_at: Rfc3339Millis,
    /// When the refresh token (the session) expires at the latest.
    pub refresh_expires_at: Rfc3339Millis,
    /// The policy generation the session was issued at.
    pub policy_generation: u64,
    /// The wire form of SEAM-14 §3.7 `restriction = HostMaintenance` (the claim session, ADMIN §1.1 L46).
    pub restricted_host_maintenance: bool,
}

/// A login's tokens and session (SEAM-17 §3.10.2). The tokens are returned once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginResponse {
    /// `nvx1a_...`.
    pub access_token: Secret,
    /// `nvx1r_...`; absent for an access-only session (S1.18: a cluster session on `agent.mgmt.cluster` has no
    /// refresh token, nv-stx7's ruling Q6), never sent as `null`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<Secret>,
    /// The session.
    pub session: SessionView,
}

/// A warning in a response body (the `code` and `text` members of SEAM-17 §3.9 `Warning`; `refs`, `change` and
/// `subject` are absent for the claim's warnings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarningView {
    /// The warning code.
    pub code: String,
    /// Its text.
    pub text: String,
}

/// `201` body of `POST /local/v1/node/claim` (SEAM-17 §3.10.5). `session` is `null` only when the consume is durable
/// and the session issue failed, with the warning [`WARNING_LOGIN_REQUIRED`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimResponse {
    /// SEAM-02 `PrincipalId` text form of the administrator created.
    pub account_id: String,
    /// The restricted host-maintenance session, or `null`.
    pub session: Option<LoginResponse>,
    /// Warnings.
    pub warnings: Vec<WarningView>,
}

/// `200` body of `POST /local/v1/node/claim-info` (SEAM-17 §3.10.5): the renewed claim secret, shown once; every
/// earlier secret stops verifying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimInfoResponse {
    /// SEAM-02 `EnrollmentClaimId` text form.
    pub claim_id: String,
    /// The new claim secret (never printed by `Debug`).
    pub secret: Secret,
    /// The new secret's generation, as a decimal string.
    pub secret_generation: String,
    /// Lowercase hex SHA-256 of the node's `MK` certificate's SubjectPublicKeyInfo: the pin a remote consume names.
    pub spki_sha256: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn the_claim_info_response_never_prints_its_secret() {
        let r = ClaimInfoResponse {
            claim_id: "c".into(),
            secret: Secret::new("nvx1c_SECRET"),
            secret_generation: "2".into(),
            spki_sha256: "00".into(),
        };
        assert!(!format!("{r:?}").contains("nvx1c_SECRET"));
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(r#""secret":"nvx1c_SECRET""#), "{json}");
        assert!(
            serde_json::from_str::<ClaimInfoResponse>(&json.replace('}', r#","x":1}"#)).is_err()
        );
    }

    #[test]
    fn the_claim_request_takes_exactly_admin_and_password() {
        let ok: ClaimRequest =
            serde_json::from_str(r#"{"admin":"root-admin","password":"correct horse battery"}"#)
                .unwrap();
        assert_eq!(ok.admin, "root-admin");
        assert!(!format!("{ok:?}").contains("horse"), "never printed");
        for bad in [
            r#"{"admin":"a"}"#,
            r#"{"password":"p"}"#,
            r#"{"admin":"a","password":"p","role":"x"}"#,
        ] {
            assert!(serde_json::from_str::<ClaimRequest>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_failed_issue_renders_session_null() {
        let r = ClaimResponse {
            account_id: "pr_x".into(),
            session: None,
            warnings: vec![WarningView {
                code: WARNING_LOGIN_REQUIRED.into(),
                text: "log in".into(),
            }],
        };
        let j = serde_json::to_string(&r).unwrap();
        assert!(j.contains(r#""session":null"#), "{j}");
    }
}
