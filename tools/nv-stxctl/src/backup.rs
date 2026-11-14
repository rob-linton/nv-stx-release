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
//! CP-005's repository verify job (`POST N/backups/{id}/verify`) calls the same [`verify_object`] when it lands.

use std::io::Write;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_backup::container::{self, Container, ContainerError, ObjectKind};
use nv_stx_errors::{Effect, NvStxError, bak};
use rustls::pki_types::SubjectPublicKeyInfoDer;
use rustls::pki_types::pem::PemObject;

use crate::remote::{EXIT_INTERNAL, EXIT_USAGE};

pub(crate) const USAGE: &str =
    "usage: nv-stxctl backup verify-object <file> --trust-anchor <spki.pem> [--output json]";

/// The DER prefix of an ECDSA P-256 SubjectPublicKeyInfo (id-ecPublicKey, prime256v1, a 66-byte BIT STRING): the
/// uncompressed point follows it.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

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

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// The operator's trust anchor: one ECDSA P-256 SubjectPublicKeyInfo, as DER and its uncompressed point.
#[derive(Debug)]
pub(crate) struct Anchor {
    der: Vec<u8>,
}

impl Anchor {
    /// The anchor from a `PUBLIC KEY` PEM.
    ///
    /// # Errors
    /// Not a PEM `PUBLIC KEY`, or not an ECDSA P-256 key in uncompressed form.
    pub(crate) fn from_pem(pem: &[u8]) -> Result<Self, String> {
        let spki = SubjectPublicKeyInfoDer::from_pem_slice(pem)
            .map_err(|_| "the trust anchor is not a PEM PUBLIC KEY".to_owned())?;
        let der = spki.as_ref().to_vec();
        if der.len() != P256_SPKI_PREFIX.len() + 65
            || der[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX
            || der[P256_SPKI_PREFIX.len()] != 0x04
        {
            return Err("the trust anchor is not an ECDSA P-256 public key".to_owned());
        }
        Ok(Self { der })
    }

    fn point(&self) -> &[u8] {
        &self.der[P256_SPKI_PREFIX.len()..]
    }
}

/// What a verified object is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Verified {
    kind: ObjectKind,
    checkpoint_seq: u64,
    encryption_code: u16,
    signed: bool,
    body_len: usize,
}

/// Why an object did not verify (each is `BAK_REPOSITORY_INTEGRITY`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The container's digest, CRC or a field rule.
    Container(ContainerError),
    /// The trailer names a signer other than the trust anchor.
    NotTheAnchor,
    /// The signature does not verify under the trust anchor.
    BadSignature,
}

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Container(e) => write!(f, "the object does not decode: {e:?}"),
            Self::NotTheAnchor => {
                f.write_str("the object is signed by a key other than the trust anchor")
            }
            Self::BadSignature => {
                f.write_str("the object's signature does not verify under the trust anchor")
            }
        }
    }
}

/// Verifies one stored repository object against `anchor` (module doc).
///
/// # Errors
/// [`Refused`], the first check that failed.
pub(crate) fn verify_object(bytes: &[u8], anchor: &Anchor) -> Result<Verified, Refused> {
    // SEAM-24 INV-BAK-22: digest, CRC and every field rule; a manifest or seal must be signed
    let c: Container = container::decode(bytes, &sha256).map_err(Refused::Container)?;
    let signed = match &c.trailer {
        None => false,
        Some(t) => {
            // SEAM-24 INV-BAK-24: only the operator-supplied anchor is trusted, never a key the object names (§3.14.1)
            if sha256(&anchor.der) != t.signer_spki_sha256 {
                return Err(Refused::NotTheAnchor);
            }
            let input = container::signing_input(&c.header, &c.body).map_err(Refused::Container)?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, anchor.point())
                .verify(&input, &t.signature)
                .map_err(|_| Refused::BadSignature)?;
            true
        }
    };
    Ok(Verified {
        kind: c.header.kind,
        checkpoint_seq: c.header.checkpoint_seq,
        encryption_code: c.header.encryption_code,
        signed,
        body_len: c.body.len(),
    })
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
