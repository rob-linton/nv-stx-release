//! Which registered nv-stx codes may be shown to an S3 client (SEAM-07 §3.22 "nv-stx detail", OD-S3-02; plan-c2 D8b).
//!
//! `x-nv-stx-error-code` and `<NvStxDetail>` carry a registered `ErrorCode` name, only when the compatibility manifest
//! lists that code. No manifest exists yet; CP-021 emits the header (never the element) for the codes in its own
//! exposed list (today `IO_PUBLISH_CONFLICT`), each passing this check. This is the guard every emitter and manifest
//! builder calls first:
//! - the two credential codes are refused: naming `AUZ_CREDENTIAL_REVOKED` (or its distinction from
//!   `AUZ_CREDENTIAL_UNKNOWN`) would tell a key-ID holder that a revoked key exists (SEAM-14 §6);
//! - the two binding codes are refused: naming `AUZ_NAMESPACE_MISMATCH` or `AUZ_SERVICE_NOT_ASSIGNED` would tell a
//!   client about another namespace's credential or the service assignment (SEAM-07 INV-S3-03, SEAM-14 §6 "no
//!   foreign detail");
//! - every `ERR_CONCEALED_`-prefixed name is refused: a concealed refusal renders like its own-scope form and never
//!   appears as a detail code (SEAM-20 INV-ERR-06, the same prefix rule as the `errors-registry` generator).

/// The credential and binding codes never exposed (SEAM-14 §6, SEAM-07 INV-S3-03).
const REFUSED: [&str; 4] = [
    "AUZ_CREDENTIAL_UNKNOWN",
    "AUZ_CREDENTIAL_REVOKED",
    "AUZ_NAMESPACE_MISMATCH",
    "AUZ_SERVICE_NOT_ASSIGNED",
];

/// The prefix of SEAM-20's concealed codes.
const CONCEALED_PREFIX: &str = "ERR_CONCEALED_";

/// A code name that must never reach `x-nv-stx-error-code` or `<NvStxDetail>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotExposable;

impl core::fmt::Display for NotExposable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the code is never exposed to an S3 client")
    }
}

impl std::error::Error for NotExposable {}

/// Whether `code_name` may be carried by `x-nv-stx-error-code` or `<NvStxDetail>`.
///
/// # Errors
/// [`NotExposable`] for the two credential codes, the two binding codes and every `ERR_CONCEALED_` name.
pub fn check_exposable(code_name: &str) -> Result<(), NotExposable> {
    // SEAM-07 INV-S3-14: nothing about a hidden credential or a concealed entry reaches a response
    if REFUSED.contains(&code_name) || code_name.starts_with(CONCEALED_PREFIX) {
        return Err(NotExposable);
    }
    Ok(())
}

/// Whether every name of a manifest's exposed-code list may be exposed.
///
/// # Errors
/// [`NotExposable`] when any name is refused by [`check_exposable`].
pub fn check_manifest_codes<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<(), NotExposable> {
    names.into_iter().try_for_each(check_exposable)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DENY: each credential code, each binding code and a concealed name, alone and inside a list. PRESERVE: the
    /// §3.20 and §3.17 examples `TR_REQUIRES_HTTPS` and `LK_FENCED`, alone and as a list.
    #[test]
    fn ct_s3_49_credential_binding_and_concealed_codes_are_never_exposed() {
        let ok = ["TR_REQUIRES_HTTPS", "LK_FENCED"];
        for name in ok {
            assert_eq!(check_exposable(name), Ok(()), "{name}");
        }
        assert_eq!(check_manifest_codes(ok), Ok(()));
        for bad in [
            "AUZ_CREDENTIAL_UNKNOWN",
            "AUZ_CREDENTIAL_REVOKED",
            "AUZ_NAMESPACE_MISMATCH",
            "AUZ_SERVICE_NOT_ASSIGNED",
            "ERR_CONCEALED_NOT_FOUND",
            "ERR_CONCEALED_DENIED",
        ] {
            assert_eq!(check_exposable(bad), Err(NotExposable), "{bad}");
            assert_eq!(
                check_manifest_codes(["TR_REQUIRES_HTTPS", bad, "LK_FENCED"]),
                Err(NotExposable),
                "{bad} in a list"
            );
        }
        // the prefix rule is a prefix, not a substring
        assert_eq!(check_exposable("S3_ERR_CONCEALED_X"), Ok(()));
        assert_eq!(check_manifest_codes([]), Ok(()));
    }
}
