//! S4.6 slice 3 (SEAM-06 §3.8, the SEAM-14 owner's condition (c), nv-stx7's ruling of 9 November 2026): fingerprint
//! first. A presented writer-lock token is opened only through a [`LockFpMatched`], and one exists only after the
//! verified capability's fingerprint was compared with `lock_token_fp` over the very bytes it holds. A writer-lock
//! `Dispatch` builds it after `verify_writer_lock`'s step 5; a PutObject builds it through [`match_put_lock`], a
//! constant-time compare with the PUT capability's SEAM-05 `io` (`IoCapabilityFields`, struct 0x0501).
//!
//! Nothing here logs: a refusal is one [`FpRefusal`] whose [`FpRefusal::case`] alone may reach a debug line, never a
//! token, a fingerprint or a hash (SEAM-06 INV-LK-40, SEAM-18 INV-TEL-10).

use zeroize::Zeroizing;

/// The proof that a presented writer-lock token is the one a verified capability names by `lock_token_fp`, compared
/// before anything opened it. It holds the token bytes the comparison covered, wiped on drop, and is the only input
/// the writer-lock `open_presented` takes: no code path can open bytes the capability does not name. `Debug` shows
/// nothing of the token (SEAM-06 INV-LK-40). Not `Clone`.
pub(crate) struct LockFpMatched {
    token: Zeroizing<Vec<u8>>,
}

impl LockFpMatched {
    /// A writer-lock `Dispatch`'s presented token, for `admit_writer_lock` only: step 5 of `verify_writer_lock`
    /// already compared the capability's fingerprint with `lock_token_fp` over these same bytes.
    // the writer-lock exec (`exec::writer_lock`) is a data-path build's (main moved it from bed-config-source)
    #[cfg(feature = "data-path")]
    pub(super) fn after_writer_lock_verify(token: &[u8]) -> Self {
        Self {
            token: Zeroizing::new(token.to_vec()),
        }
    }

    /// The matched bytes, for the open only.
    #[cfg(feature = "data-path")]
    pub(super) fn bytes(&self) -> &[u8] {
        &self.token
    }
}

impl core::fmt::Debug for LockFpMatched {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LockFpMatched(..)")
    }
}

/// Why a PutObject's presented token and its capability's io do not match. Every case is answered with the one
/// `LK_TOKEN_INVALID`, byte for byte, with nothing opened; only [`FpRefusal::case`] reaches a debug log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FpRefusal {
    /// A token was presented, but the capability's io names no fingerprint.
    MissingFp,
    /// The capability's io names a fingerprint, but no token was presented.
    UnexpectedFp,
    /// Both are present and differ.
    FpMismatch,
}

impl FpRefusal {
    /// The case, as the debug log names it (never a token, fingerprint or hash).
    pub(crate) fn case(self) -> &'static str {
        match self {
            FpRefusal::MissingFp => "missing_fp",
            FpRefusal::UnexpectedFp => "unexpected_fp",
            FpRefusal::FpMismatch => "fp_mismatch",
        }
    }
}

/// A PutObject's `PutTarget.lock_token` (`token`, empty for none) against the verified capability's decoded SEAM-05
/// `io` fingerprint (`io_fp`). Neither: `Ok(None)` (an unlocked PUT). Both, equal under a constant-time compare of
/// `lock_token_fp(token)` with `io_fp`: the [`LockFpMatched`] proof that alone may open it. Anything else is refused
/// with nothing opened.
///
/// # Errors
/// [`FpRefusal`] for a token without a fingerprint, a fingerprint without a token, or a mismatch.
pub(crate) fn match_put_lock(
    token: &[u8],
    io_fp: Option<&[u8; 32]>,
) -> Result<Option<LockFpMatched>, FpRefusal> {
    match (token.is_empty(), io_fp) {
        (true, None) => Ok(None),
        (false, None) => Err(FpRefusal::MissingFp),
        (true, Some(_)) => Err(FpRefusal::UnexpectedFp),
        (false, Some(fp)) => {
            // the one fingerprint function over the received bytes, compared in constant time before any open
            let got = nv_stx_locks::token::lock_token_fp(token);
            aws_lc_rs::constant_time::verify_slices_are_equal(&got, fp)
                .map_err(|_| FpRefusal::FpMismatch)?;
            Ok(Some(LockFpMatched {
                token: Zeroizing::new(token.to_vec()),
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_A: [u8; 4] = *b"tokA";
    const TOKEN_B: [u8; 4] = *b"tokB";

    /// S4.6 slice 3, nv-stx7's DENY rows: each side missing and a mismatch are refused, each as its own case; nothing is
    /// matched (no proof exists to open). ALLOW: the same bytes match, and neither side is an unlocked PUT.
    #[test]
    fn the_put_fingerprint_is_compared_before_any_proof_exists() {
        let fp_a = nv_stx_locks::token::lock_token_fp(&TOKEN_A);
        // DENY: io fingerprint A, token B
        assert_eq!(
            match_put_lock(&TOKEN_B, Some(&fp_a)).map(|p| p.is_some()),
            Err(FpRefusal::FpMismatch)
        );
        // DENY: a token, no io fingerprint
        assert_eq!(
            match_put_lock(&TOKEN_A, None).map(|p| p.is_some()),
            Err(FpRefusal::MissingFp)
        );
        // DENY: an io fingerprint, no token
        assert_eq!(
            match_put_lock(&[], Some(&fp_a)).map(|p| p.is_some()),
            Err(FpRefusal::UnexpectedFp)
        );
        // DENY: one flipped fingerprint bit
        let mut near = fp_a;
        near[31] ^= 1;
        assert_eq!(
            match_put_lock(&TOKEN_A, Some(&near)).map(|p| p.is_some()),
            Err(FpRefusal::FpMismatch)
        );
        // ALLOW: the holder's token under its own fingerprint is the proof, holding exactly those bytes
        let proof = match_put_lock(&TOKEN_A, Some(&fp_a));
        assert!(matches!(&proof, Ok(Some(_))), "{proof:?}");
        // ALLOW: an unlocked PUT is no proof and no refusal
        assert!(matches!(match_put_lock(&[], None), Ok(None)));
        // the log names only the case
        assert_eq!(
            [
                FpRefusal::MissingFp.case(),
                FpRefusal::UnexpectedFp.case(),
                FpRefusal::FpMismatch.case()
            ],
            ["missing_fp", "unexpected_fp", "fp_mismatch"]
        );
        // INV-LK-40: Debug shows nothing of the token
        if let Ok(Some(p)) = proof {
            assert_eq!(format!("{p:?}"), "LockFpMatched(..)");
        }
    }
}
