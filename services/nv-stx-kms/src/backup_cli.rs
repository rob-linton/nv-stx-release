//! `nv-stx-kms backup verify --in BUNDLE --ausk-public PUBKEY` (S4.14 slice 1; SEAM-22 §3.21, method F35).
//!
//! Verifies a `KmsBackupBundle v1` with `nv-stx-kms-core::backup::verify_bundle`: the bundle file and the pinned AuSK
//! public key file (the 97-byte SEC1 P-384 point genesis publishes) only. It takes no share and no ARR, and needs no
//! live KMS, state store, S3, TiKV or console; there is no flag that could carry a share (SEAM-22 INV-KMS-13).
//!
//! One result line on stdout:
//!
//! - `backup verify authority=<hex> backup_id=<hex> recovery_generation=<n> sections=<n>
//!   signatures=ecdsa-p384-sha384 verdict=VERIFIED`, exit [`EXIT_VERIFIED`];
//! - `backup verify verdict=REFUSED reason=<kind>`, exit [`EXIT_REFUSED`], with the refusal's detail on stderr.
//!
//! A usage error exits [`EXIT_USAGE`] (sysexits `EX_USAGE`); an input file that cannot be read exits
//! [`EXIT_UNREADABLE`] (`EX_CONFIG`), so a refused bundle is never confused with a missing one.

use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use nv_stx_kms_core::backup::{BUNDLE_MAX, verify_bundle};
use nv_stx_kms_core::hierarchy::Id16;

/// The bundle verified.
pub(crate) const EXIT_VERIFIED: u8 = 0;
/// The bundle was read and refused.
pub(crate) const EXIT_REFUSED: u8 = 1;
/// Bad arguments; nothing was read.
pub(crate) const EXIT_USAGE: u8 = 64;
/// The bundle or the key file could not be read.
pub(crate) const EXIT_UNREADABLE: u8 = 78;

/// Largest AuSK public-key file read (the key is 97 bytes; anything longer is refused by the verification).
const PUBLIC_KEY_MAX: u64 = 4096;

const USAGE: &str = "usage: nv-stx-kms backup verify --in BUNDLE --ausk-public PUBKEY";

/// Runs `backup ...` and returns its exit status; `None` when the first argument is not `backup`, which leaves the
/// invocation to the skeleton.
pub(crate) fn dispatch(args: &[OsString]) -> Option<u8> {
    let (first, rest) = args.split_first()?;
    if first.to_str() != Some("backup") {
        return None;
    }
    Some(match rest.split_first() {
        Some((verb, flags)) if verb.to_str() == Some("verify") => match parse_verify(flags) {
            Ok((bundle, public)) => verify(Path::new(&bundle), Path::new(&public)),
            Err(e) => usage(&e),
        },
        _ => usage("backup takes the verb verify"),
    })
}

/// `--in BUNDLE --ausk-public PUBKEY`, each exactly once, nothing else.
fn parse_verify(flags: &[OsString]) -> Result<(OsString, OsString), String> {
    let (mut bundle, mut public) = (None, None);
    let mut it = flags.iter();
    while let Some(flag) = it.next() {
        let slot = match flag.to_str() {
            Some("--in") => &mut bundle,
            Some("--ausk-public") => &mut public,
            _ => return Err(format!("unknown argument {}", flag.to_string_lossy())),
        };
        let value = it
            .next()
            .ok_or_else(|| format!("{} needs a value", flag.to_string_lossy()))?;
        if slot.replace(value.clone()).is_some() {
            return Err(format!("{} given twice", flag.to_string_lossy()));
        }
    }
    match (bundle, public) {
        (Some(b), Some(p)) => Ok((b, p)),
        (None, _) => Err("--in is required".to_owned()),
        (_, None) => Err("--ausk-public is required".to_owned()),
    }
}

/// Reads at most `max + 1` bytes, so an oversized file reaches the verification and is refused there.
fn read_capped(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    File::open(path)?
        .take(max.saturating_add(1))
        .read_to_end(&mut raw)?;
    Ok(raw)
}

fn verify(bundle: &Path, public: &Path) -> u8 {
    let public = match read_capped(public, PUBLIC_KEY_MAX) {
        Ok(p) => p,
        Err(e) => return unreadable("--ausk-public", public, &e),
    };
    let bytes = match read_capped(bundle, BUNDLE_MAX) {
        Ok(b) => b,
        Err(e) => return unreadable("--in", bundle, &e),
    };
    match verify_bundle(&bytes, &public) {
        Ok(v) => {
            report(&format!(
                "backup verify authority={} backup_id={} recovery_generation={} sections={} \
                 signatures=ecdsa-p384-sha384 verdict=VERIFIED",
                hex16(&v.header.authority_id),
                hex16(&v.header.backup_id),
                v.header.recovery_generation,
                v.header.sections.len()
            ));
            EXIT_VERIFIED
        }
        Err(e) => {
            report(&format!(
                "backup verify verdict=REFUSED reason={}",
                e.kind().as_str()
            ));
            diagnostic(&format!("nv-stx-kms backup verify: {e}"));
            EXIT_REFUSED
        }
    }
}

fn hex16(id: &Id16) -> String {
    id.0.iter().map(|b| format!("{b:02x}")).collect()
}

fn usage(why: &str) -> u8 {
    diagnostic(&format!("nv-stx-kms backup: {why}\n{USAGE}"));
    EXIT_USAGE
}

fn unreadable(flag: &str, path: &Path, e: &std::io::Error) -> u8 {
    diagnostic(&format!(
        "nv-stx-kms backup verify: {flag} {}: {e}",
        path.display()
    ));
    EXIT_UNREADABLE
}

#[allow(
    clippy::print_stdout,
    reason = "the backup verify contract is one stdout result line"
)]
fn report(line: &str) {
    println!("{line}");
}

#[allow(
    clippy::print_stderr,
    reason = "a CLI's usage line and refusal detail for the operator; the bundle holds no secret in the clear"
)]
fn diagnostic(line: &str) {
    eprintln!("{line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    /// The skeleton keeps every invocation that is not `backup`.
    #[test]
    fn other_invocations_are_left_to_the_skeleton() {
        assert_eq!(dispatch(&os(&[])), None);
        assert_eq!(dispatch(&os(&["serve"])), None);
        assert_eq!(dispatch(&os(&["--version"])), None);
    }

    /// DENY: an unknown flag (a share flag included), a missing or repeated flag, a missing value. ALLOW: both flags.
    #[test]
    fn verify_flags_are_exactly_in_and_ausk_public() {
        for bad in [
            &["--in", "b"][..],
            &["--ausk-public", "k"],
            &["--in", "b", "--ausk-public"],
            &["--in", "b", "--in", "c", "--ausk-public", "k"],
            &["--in", "b", "--ausk-public", "k", "--share-fd", "3"],
            &["--in", "b", "--ausk-public", "k", "extra"],
        ] {
            assert!(parse_verify(&os(bad)).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse_verify(&os(&["--ausk-public", "k", "--in", "b"])).unwrap(),
            (OsString::from("b"), OsString::from("k"))
        );
    }
}
