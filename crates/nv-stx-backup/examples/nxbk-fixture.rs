//! S4.18 B3b bed-kit fixture: a small `NXBK` repository signed by a TEST key generated at run time (SEAM-24 §3.10.1,
//! §3.10.2). Lab tooling for `tools/bed/backup-verify-e2e.py`; never a product path and never a real signing identity.
//!
//! ```text
//! cargo build -p nv-stx-backup --example nxbk-fixture
//! nxbk-fixture --out DIR [--tenant tn_…] [--namespace ns_…] [--repository br_…] [--seqs N,…] [--descriptor-only]
//! ```
//!
//! `--descriptor-only` writes only `repository` (and `anchor.pem`), no manifest or seal: the S4.18 T1 bed kit's
//! stand-in descriptor for a real checkpoint's repository (no product path writes one). Kind 1 has no canonical-body
//! rule (`container::signing_input` gives kinds 2 and 8 one since S4.18 T2-1d), so its placeholder body still encodes;
//! the manifest and seal placeholders below no longer sign and are stale since #2803.
//!
//! It writes, under `DIR`, the objects CP-005's verify reads (plan B3a item 5), at their §3.10.1 keys under the
//! repository root, every signed one under one key:
//! - `repository`: kind 1 RepositoryDescriptor, unsigned (bit 1 is optional on kind 1);
//! - for each checkpoint sequence (default `1`): `ckpt/<seq:016x>.mf`, kind 2 Manifest, and `ckpt/<seq:016x>.seal`,
//!   kind 8 Seal, each with a signed trailer;
//!
//! plus `anchor.pem`, the test key's `PUBLIC KEY` (the trust anchor for `nv-stxctl backup verify-object`), and prints
//! one JSON line naming each object's key, file, kind, size and SHA-256.
//!
//! - The bodies are opaque placeholder bytes: no repository-descriptor, manifest or seal body codec exists yet, and the
//!   container leaves the body to the kind's own codec.
//! - Every object names exactly one tenant and namespace and the repository (INV-BAK-27). The IDs default to fixed
//!   test values; a bed run passes the namespace's real IDs and the `repository_id` the policy route returned.
//! - The private key lives only in this process: it is never written, printed or put on argv. A rerun makes a new key
//!   and a new anchor.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // lab tooling reports on stdout and stderr (SEAM-01 §3.11)

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_backup::container::{
    self, Container, ContainerHeader, ENCRYPTION_NONE, FLAG_SIGNED_TRAILER, ObjectKind,
    SIG_ALG_ECDSA_P256_SHA256, SignedTrailer,
};
use nv_stx_backup::verify::P256_SPKI_PREFIX;
use nv_stx_types::id::{Id128, NamespaceId, RepositoryId, TenantId};

const USAGE: &str = "usage: nxbk-fixture --out DIR [--tenant tn_…] [--namespace ns_…] [--repository br_…] [--seqs N,…] \
                     [--descriptor-only]";

/// Fixed test IDs (never all-zero), used when the caller names none.
const TEST_TENANT: [u8; 16] = [0x7b; 16];
const TEST_NAMESPACE: [u8; 16] = [0x3b; 16];
const TEST_REPOSITORY: [u8; 16] = [0xb3; 16];

struct Args {
    out: PathBuf,
    tenant: TenantId,
    namespace: NamespaceId,
    repository: RepositoryId,
    seqs: Vec<u64>,
}

fn parse(argv: &[String]) -> Result<Args, String> {
    let mut out = None;
    let mut tenant = TenantId::from_bytes(TEST_TENANT).map_err(|e| format!("{e:?}"))?;
    let mut namespace = NamespaceId::from_bytes(TEST_NAMESPACE).map_err(|e| format!("{e:?}"))?;
    let mut repository = RepositoryId::from_bytes(TEST_REPOSITORY).map_err(|e| format!("{e:?}"))?;
    let mut seqs = vec![1u64];
    let mut descriptor_only = false;
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--out" => out = Some(PathBuf::from(val()?)),
            "--descriptor-only" => descriptor_only = true,
            "--tenant" => {
                tenant = TenantId::parse_text(val()?).map_err(|e| format!("--tenant: {e:?}"))?;
            }
            "--namespace" => {
                namespace =
                    NamespaceId::parse_text(val()?).map_err(|e| format!("--namespace: {e:?}"))?;
            }
            "--repository" => {
                repository =
                    RepositoryId::parse_text(val()?).map_err(|e| format!("--repository: {e:?}"))?;
            }
            "--seqs" => {
                seqs = val()?
                    .split(',')
                    .map(|s| match s.parse::<u64>() {
                        Ok(n) if n >= 1 => Ok(n),
                        _ => Err("--seqs takes a comma list of u64 >= 1".to_owned()),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
            }
            other => return Err(format!("unexpected argument {other}")),
        }
    }
    seqs.sort_unstable();
    seqs.dedup();
    if descriptor_only {
        // no checkpoint objects: the descriptor alone
        seqs.clear();
    }
    Ok(Args {
        out: out.ok_or("--out is required")?,
        tenant,
        namespace,
        repository,
        seqs,
    })
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                s.push(char::from(A[((n >> shift) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// The `PUBLIC KEY` PEM of a DER SubjectPublicKeyInfo.
fn spki_pem(der: &[u8]) -> String {
    let b = base64(der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for line in b.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

struct Signer {
    key: EcdsaKeyPair,
    spki: Vec<u8>,
    rng: SystemRandom,
}

impl Signer {
    fn generate() -> Result<Self, String> {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
            .map_err(|_| "cannot generate the test key".to_owned())?;
        let mut spki = P256_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(key.public_key().as_ref());
        Ok(Self {
            key,
            spki,
            rng: SystemRandom::new(),
        })
    }

    /// The trailer over `container::signing_input` of `h` (with bit 1 set) and `body`.
    fn trailer(&self, h: &ContainerHeader, body: &[u8]) -> Result<SignedTrailer, String> {
        let input = container::signing_input(h, body, &sha256).map_err(|e| e.to_string())?;
        let sig = self
            .key
            .sign(&self.rng, &input)
            .map_err(|_| "signing failed".to_owned())?;
        Ok(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: sha256(&self.spki),
            signature: sig.as_ref().to_vec(),
        })
    }
}

fn object(
    a: &Args,
    signer: &Signer,
    kind: ObjectKind,
    signed: bool,
    seq: u64,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let header = ContainerHeader {
        kind,
        flags: if signed { FLAG_SIGNED_TRAILER } else { 0 },
        tenant: a.tenant,
        namespace: a.namespace,
        subject: Id128::from_bytes(*a.repository.as_bytes()).map_err(|e| format!("{e:?}"))?,
        checkpoint_seq: seq,
        // SEAM-24 INV-BAK-09: explicit none, never an absent code
        encryption_code: ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let trailer = if signed {
        Some(signer.trailer(&header, body)?)
    } else {
        None
    };
    container::encode(
        &Container {
            header,
            body: body.to_vec(),
            trailer,
        },
        &sha256,
    )
    .map_err(|e| e.to_string())
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn run(a: &Args) -> Result<String, String> {
    let signer = Signer::generate()?;
    let mut objects = vec![(
        "repository".to_owned(),
        ObjectKind::Repository,
        false,
        "repository",
        0,
    )];
    for &seq in &a.seqs {
        let ckpt = format!("ckpt/{seq:016x}");
        objects.push((
            format!("{ckpt}.mf"),
            ObjectKind::Manifest,
            true,
            "manifest",
            seq,
        ));
        objects.push((format!("{ckpt}.seal"), ObjectKind::Seal, true, "seal", seq));
    }
    let mut rows = Vec::new();
    for (key, kind, signed, name, seq) in objects {
        let body = format!(
            "nv-stx S4.18 B3b test fixture: {name} body placeholder (no body codec yet), seq {seq}"
        );
        let bytes = object(a, &signer, kind, signed, seq, body.as_bytes())?;
        let file = a.out.join(&key);
        write(&file, &bytes)?;
        rows.push(format!(
            "{{\"key\":\"{key}\",\"file\":\"{}\",\"kind\":\"{name}\",\"seq\":\"{seq}\",\"signed\":{signed},\"bytes\":{},\"sha256\":\"{}\"}}",
            file.display(),
            bytes.len(),
            hex(&sha256(&bytes))
        ));
    }
    let anchor = a.out.join("anchor.pem");
    write(&anchor, spki_pem(&signer.spki).as_bytes())?;
    Ok(format!(
        "{{\"schema\":\"nv-stx.b3b.nxbk-fixture.v1\",\"tenant\":\"{}\",\"namespace\":\"{}\",\"repository\":\"{}\",\"seqs\":[{}],\"anchor\":\"{}\",\"anchor_spki_sha256\":\"{}\",\"objects\":[{}]}}",
        a.tenant.to_text(),
        a.namespace.to_text(),
        a.repository.to_text(),
        a.seqs
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(","),
        anchor.display(),
        hex(&sha256(&signer.spki)),
        rows.join(",")
    ))
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse(&argv) {
        Ok(a) => a,
        Err(m) => {
            eprintln!("nxbk-fixture: {m}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(m) => {
            eprintln!("nxbk-fixture: {m}");
            ExitCode::FAILURE
        }
    }
}
