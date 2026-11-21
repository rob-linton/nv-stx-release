//! `nv-stxctl backup verify-object <file> --trust-anchor <spki.pem> [--output json]` (S4.18 task 3, the first slice of
//! CP-005's verify path; SEAM-24 §3.10.2, §3.18.2): verifies one repository object an operator copied from a backup
//! destination, offline, with no management API and no profile.
//!
//! - The object is decoded by `nv_stx_backup::container::decode`: its `object_sha256`, its header CRC32C and every
//!   §3.10.2 field rule. A manifest (kind 2) or seal (kind 8) must carry the signed trailer.
//! - A signed object verifies only against the operator-supplied trust anchor: the trailer's signer digest must be the
//!   SHA-256 of the anchor's DER SubjectPublicKeyInfo, and the ES256 signature must verify under that key over
//!   `container::signing_input`. A key carried inside the object is never trusted (SEAM-24 §3.14.1: the trust anchor is
//!   operator-supplied, never trust-on-first-use).
//! - Any failure is `BAK_REPOSITORY_INTEGRITY` (SEAM-24 §6.1), exit 14 (SEAM-20 §3.26, `integrity_failure`). An anchor
//!   that is not one ECDSA P-256 SubjectPublicKeyInfo PEM is a usage error, never a pass.
//!
//! The checks are `nv_stx_backup::verify::verify_object`, which CP-005's repository verify job calls too.

use std::io::Write;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_backup::container::ObjectKind;
#[cfg(test)]
use nv_stx_backup::container::{self, Container, ContainerError};
#[cfg(test)]
use nv_stx_backup::verify::P256_SPKI_PREFIX;
use nv_stx_backup::verify::{Refused, TrailerCrypto, TrustAnchor, Verified};
use nv_stx_errors::{Effect, NvStxError, bak};
use rustls::pki_types::SubjectPublicKeyInfoDer;
use rustls::pki_types::pem::PemObject;

use crate::remote::{EXIT_INTERNAL, EXIT_USAGE};

pub(crate) const USAGE: &str =
    "usage: nv-stxctl backup verify-object <file> --trust-anchor <spki.pem> [--output json]";

/// Whether `argv` is `backup verify-object …`.
pub(crate) fn is_backup_verify(argv: &[&str]) -> bool {
    matches!(argv, ["backup", "verify-object", ..])
}

#[derive(Debug, PartialEq, Eq)]
struct Args<'a> {
    file: &'a str,
    anchor: &'a str,
    json: bool,
}

fn parse<'a>(argv: &[&'a str]) -> Result<Args<'a>, String> {
    let mut file = None;
    let mut anchor = None;
    let mut json = false;
    let mut it = argv.iter().skip(2);
    while let Some(a) = it.next() {
        match *a {
            "--trust-anchor" => {
                anchor = Some(*it.next().ok_or("--trust-anchor needs a file")?);
            }
            "--output" => match it.next() {
                Some(&"json") => json = true,
                _ => return Err("--output takes json".to_owned()),
            },
            f if !f.starts_with("--") && file.is_none() => file = Some(f),
            other => return Err(format!("unexpected argument {other}")),
        }
    }
    Ok(Args {
        file: file.ok_or("no object file given")?,
        anchor: anchor.ok_or("--trust-anchor is required (an operator-supplied SPKI PEM)")?,
        json,
    })
}

/// The workspace crypto provider (aws-lc-rs) behind [`nv_stx_backup::verify`].
struct AwsLc;

impl TrailerCrypto for AwsLc {
    fn sha256(&self, b: &[u8]) -> [u8; 32] {
        sha256(b)
    }
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(msg, sig)
            .is_ok()
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// The operator's trust anchor, read from a `PUBLIC KEY` PEM.
#[derive(Debug)]
pub(crate) struct Anchor(TrustAnchor);

impl Anchor {
    /// The anchor from a `PUBLIC KEY` PEM.
    ///
    /// # Errors
    /// Not a PEM `PUBLIC KEY`, or not an ECDSA P-256 key in uncompressed form.
    pub(crate) fn from_pem(pem: &[u8]) -> Result<Self, String> {
        let spki = SubjectPublicKeyInfoDer::from_pem_slice(pem)
            .map_err(|_| "the trust anchor is not a PEM PUBLIC KEY".to_owned())?;
        TrustAnchor::from_spki_der(spki.as_ref())
            .map(Self)
            .map_err(|_| "the trust anchor is not an ECDSA P-256 public key".to_owned())
    }
}

/// Verifies one stored repository object against `anchor`: [`nv_stx_backup::verify::verify_object`], the function
/// CP-005's verify job calls too.
///
/// # Errors
/// [`Refused`], the first check that failed.
pub(crate) fn verify_object(bytes: &[u8], anchor: &Anchor) -> Result<Verified, Refused> {
    nv_stx_backup::verify::verify_object(bytes, &anchor.0, &AwsLc)
}

fn kind_name(k: ObjectKind) -> &'static str {
    match k {
        ObjectKind::Repository => "repository",
        ObjectKind::Manifest => "manifest",
        ObjectKind::Segment => "segment",
        ObjectKind::SnapshotPart => "snapshot-part",
        ObjectKind::InventoryPart => "inventory-part",
        ObjectKind::DataRecord => "data-record",
        ObjectKind::LedgerEntry => "ledger-entry",
        ObjectKind::Seal => "seal",
        ObjectKind::SyncSegment => "sync-segment",
        ObjectKind::ExportHeader => "export-header",
        ObjectKind::ExportObject => "export-object",
        ObjectKind::ExportManifest => "export-manifest",
        ObjectKind::EnvelopePart => "envelope-part",
    }
}

/// The verb: parse, read the anchor and the object, verify, report. Returns the exit code.
pub(crate) fn cli(argv: &[&str], out: &mut impl Write, err: &mut impl Write) -> u8 {
    let args = match parse(argv) {
        Ok(a) => a,
        Err(m) => {
            let _ = writeln!(err, "nv-stxctl: {m}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    let anchor = match std::fs::read(args.anchor)
        .map_err(|e| format!("cannot read the trust anchor: {e}"))
        .and_then(|pem| Anchor::from_pem(&pem))
    {
        Ok(a) => a,
        Err(m) => {
            let _ = writeln!(err, "nv-stxctl: {m}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    let bytes = match std::fs::read(args.file) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: cannot read the object file: {e}");
            return EXIT_INTERNAL;
        }
    };
    match verify_object(&bytes, &anchor) {
        Ok(v) => {
            let kind = kind_name(v.kind);
            if args.json {
                let doc = serde_json::json!({
                    "verified": true,
                    "kind": kind,
                    "checkpoint_seq": v.checkpoint_seq.to_string(),
                    "encryption_code": format!("0x{:04x}", v.encryption_code),
                    "signed": v.signed,
                    "body_bytes": v.body_len.to_string(),
                });
                let _ = writeln!(out, "{doc}");
            } else {
                let signed = if v.signed {
                    "signed by the trust anchor"
                } else {
                    "unsigned (this kind carries no signed trailer)"
                };
                let _ = writeln!(
                    out,
                    "verified: {kind}, checkpoint_seq {}, encryption 0x{:04x}, {signed}",
                    v.checkpoint_seq, v.encryption_code
                );
            }
            0
        }
        Err(r) => {
            // Every verification failure is BAK_REPOSITORY_INTEGRITY (SEAM-24 6.1 row 17: integrity_failure, retry no)
            let e = NvStxError::builder(bak::BAK_REPOSITORY_INTEGRITY).build();
            let code = e.entry().map_or("BAK_REPOSITORY_INTEGRITY", |c| c.name());
            if args.json {
                let doc =
                    serde_json::json!({ "verified": false, "code": code, "reason": r.to_string() });
                let _ = writeln!(out, "{doc}");
            }
            let _ = writeln!(err, "nv-stxctl: {code}: {r}");
            nv_stx_errors::map::cli::exit_code(e.kind(), Effect::None).unwrap_or(EXIT_INTERNAL)
        }
    }
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod tests;
