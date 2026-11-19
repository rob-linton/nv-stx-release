//! `POST /v1/system/kms/unseal-shares` (`system.kms.unseal_shares.create`; WP-D3-14 task 5, the node-authority
//! member-local path of SEAM-22 §3.14 U2): one officer unseal share for the card's own sealed nv-stx-kms.
//!
//! - **Request.** The body is the raw share bytes (`application/octet-stream`, `x ‖ y`), at most [`MAX_SHARE_BODY`]
//!   bytes: the `nv_stx_kms_proto::admin::MAX_SHARE` bound of the codec the agent re-encodes it with (this crate links
//!   no KMS crate, so the number is restated here and the agent's tests hold the two equal). A share is exactly
//!   [`OFFICER_SHARE_LEN`] bytes (`shamir-gf256-v1`: `x u8 ‖ y[32]`); `nv-stxctl` refuses any other length before it
//!   connects, and the KMS refuses one against its manifest (`malformed_share`).
//! - **Answer.** [`UnsealProgressView`], the KMS's `UnsealProgress` as JSON. It never carries a share byte.
//!
//! `GET /v1/system/kms/status` (`system.kms.status.get`; WP-D3-14 task 5, the SEAM-17 owner's ruling of 16 November
//! 2026): the same member's unseal progress, read with `GetMemberStatus` (kms-proto op `0x0120`). The interim stand-in
//! for the seam row `S/kms/members/{member_id}/status` (`GetMemberStatus`, the progress subset). No body; the answer is
//! [`KmsStatusView`]: the seal state, the threshold and the held count only (ruling C1: never a share byte, a holder or
//! officer identity, or which shares arrived).

use serde::{Deserialize, Serialize};

/// The route (SEAM-17 registry row `system.kms.unseal_shares.create`).
pub const UNSEAL_SHARES_PATH: &str = "/v1/system/kms/unseal-shares";
/// The operation name of the route.
pub const OPERATION: &str = "system.kms.unseal_shares.create";
/// The status route (SEAM-17 registry row `system.kms.status.get`).
pub const STATUS_PATH: &str = "/v1/system/kms/status";
/// The operation name of the status route.
pub const STATUS_OPERATION: &str = "system.kms.status.get";
/// The request's media type: the share's raw bytes.
pub const SHARE_CONTENT_TYPE: &str = "application/octet-stream";
/// The largest body the route reads (the registry row's `max_bytes`; `nv_stx_kms_proto::admin::MAX_SHARE`).
pub const MAX_SHARE_BODY: usize = 64;
/// The length of an officer share (SEAM-22 §3.14 `shamir-gf256-v1`: `x u8 ‖ y[32]`).
pub const OFFICER_SHARE_LEN: usize = 33;

/// The member's seal state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealStateView {
    /// No key operation is served.
    Sealed,
    /// The store is unsealed and open.
    Unsealed,
}

/// Why the KMS refused this share (SEAM-22 §3.14); [`UnsealRefusalView::None`] when it was held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsealRefusalView {
    /// Not refused: the share is held.
    None,
    /// Not `x ‖ y` of the manifest's length with `x` in range; nothing was held.
    MalformedShare,
    /// `x` belongs to no officer of the manifest; nothing was held.
    NotAnOfficer,
    /// A share with this `x` is already held in this ceremony.
    AlreadySubmitted,
    /// The k shares do not reconstruct the committed ARR: every held share was zeroized.
    CommitmentMismatch,
    /// The member is already unsealed; the share was not held.
    AlreadyUnsealed,
    /// Unseal failed after a verified reconstruction: every held share was zeroized and the member stays sealed.
    UnsealFailed,
}

/// The 200 body of the route: the KMS's `UnsealProgress` after this share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsealProgressView {
    /// The member's seal state.
    pub state: SealStateView,
    /// Distinct valid shares the KMS holds now (0 once unsealed, after an abort, an expiry or a refused set).
    pub held: u32,
    /// The manifest's threshold k.
    pub threshold: u32,
    /// Why this share was refused.
    pub refusal: UnsealRefusalView,
}

/// The 200 body of `GET /v1/system/kms/status`: the KMS's `UnsealProgress` for `GetMemberStatus`, its counts and seal
/// state only (the ruling's C1). The words are [`UnsealProgressView`]'s, without its per-share `refusal`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KmsStatusView {
    /// The member's seal state.
    pub state: SealStateView,
    /// Distinct valid shares the KMS holds now (0 when unsealed or when no ceremony is under way).
    pub held: u32,
    /// The manifest's threshold k.
    pub threshold: u32,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The wire words are pinned: `state`, `held`, `threshold` and `refusal`, snake_case values, nothing else accepted.
    #[test]
    fn the_progress_view_words_are_pinned() {
        let v = UnsealProgressView {
            state: SealStateView::Sealed,
            held: 1,
            threshold: 3,
            refusal: UnsealRefusalView::AlreadySubmitted,
        };
        let text = serde_json::to_string(&v).unwrap();
        assert_eq!(
            text,
            r#"{"state":"sealed","held":1,"threshold":3,"refusal":"already_submitted"}"#
        );
        assert_eq!(
            serde_json::from_str::<UnsealProgressView>(&text).unwrap(),
            v
        );
        assert!(
            serde_json::from_str::<UnsealProgressView>(
                r#"{"state":"sealed","held":1,"threshold":3,"refusal":"none","share":"x"}"#
            )
            .is_err()
        );
    }

    /// The status words are pinned: `state`, `held` and `threshold` only (the ruling's C1); a `refusal`, a share or an
    /// officer member is refused on decode.
    #[test]
    fn the_status_view_words_are_pinned() {
        let v = KmsStatusView {
            state: SealStateView::Unsealed,
            held: 0,
            threshold: 2,
        };
        let text = serde_json::to_string(&v).unwrap();
        assert_eq!(text, r#"{"state":"unsealed","held":0,"threshold":2}"#);
        assert_eq!(serde_json::from_str::<KmsStatusView>(&text).unwrap(), v);
        for extra in [
            r#","refusal":"none""#,
            r#","share":"x""#,
            r#","officers":[]"#,
        ] {
            let bad = format!(r#"{{"state":"sealed","held":1,"threshold":3{extra}}}"#);
            assert!(
                serde_json::from_str::<KmsStatusView>(&bad).is_err(),
                "{bad}"
            );
        }
    }
}
