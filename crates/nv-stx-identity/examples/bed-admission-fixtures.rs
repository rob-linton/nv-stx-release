//! `bed-admission-fixtures`: writes a bed's SEAM-13 §3.15a admission files (test tooling; an `example`, never packaged).
//!
//! The D36 loopback bed (`nvstx-local-start`) has a scratch PKI but no verifier. This tool plays one fixture verifier
//! member: it keeps (or creates) the member's P-256 key, writes the `admission_signers` file naming that member, and for
//! each service certificate writes a kind-2 development `ServiceAdmissionDecision` bound to that certificate's SPKI,
//! signed by the member. Every decision is verified with `verify_decision` against the written signers file before it
//! is written, so the tool never emits a file the lb would refuse at load.
//!
//! ```text
//! cargo run -p nv-stx-identity --features bed-files --example bed-admission-fixtures -- \
//!   --trust-domain dev-bed --cluster-id <32 hex> --member-key <path, PKCS#8 DER, created 0600 if absent> \
//!   --signers-out <path> --decision lb:<lb cert, PEM or DER>:<out> --decision storage:<cert>:<out> \
//!   --now-ms "$(date +%s%3N)" [--audience peers]... [--ttl-s 86400]
//! ```
//!
//! The issue time is an argument: the tool reads no clock (SEAM-06), and the bed passes its own.
//!
//! Output files are created 0600 and never overwrite an existing path. Exit 0 on success, 2 on a usage error, 1 on any
//! other failure (the message names the file, never key bytes).
#![allow(
    clippy::print_stderr,
    reason = "a command-line test tool reports to stderr"
)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::decision::codec::{NamespaceScope, Separation, ServiceScope, ServiceTerms};
use nv_stx_identity::decision::signers::{AdmissionSigners, encode_admission_signers};
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionCommon, DecisionKind, DecisionMode, VerifyContext, sign_decision,
    verify_decision,
};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use zeroize::Zeroizing;

struct Args {
    trust_domain: String,
    cluster_id: [u8; 16],
    member_key: String,
    signers_out: String,
    decisions: Vec<(u64, String, String)>,
    audience: Vec<String>,
    ttl_s: u64,
    now_ms: u64,
}

fn usage(msg: &str) -> ExitCode {
    eprintln!("bed-admission-fixtures: {msg}");
    eprintln!(
        "usage: --trust-domain dev-<id> --cluster-id <32 hex> --member-key <path> --signers-out <path> \
         --decision <lb|storage>:<cert>:<out> [--decision ...] --now-ms <unix ms> [--audience <a>]... [--ttl-s <n>]"
    );
    ExitCode::from(2)
}

fn hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn parse() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let (mut td, mut cluster, mut key, mut signers) = (None, None, None, None);
    let mut decisions = Vec::new();
    let mut audience = Vec::new();
    let mut ttl_s = 86_400;
    let mut now_ms = None;
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--trust-domain" => td = Some(val()?),
            "--cluster-id" => cluster = Some(hex16(&val()?).ok_or("--cluster-id: 32 hex digits")?),
            "--member-key" => key = Some(val()?),
            "--signers-out" => signers = Some(val()?),
            "--audience" => audience.push(val()?),
            "--ttl-s" => ttl_s = val()?.parse().map_err(|_| "--ttl-s: an integer")?,
            "--now-ms" => now_ms = Some(val()?.parse().map_err(|_| "--now-ms: an integer")?),
            "--decision" => {
                let v = val()?;
                let mut p = v.splitn(3, ':');
                let role = match p.next() {
                    Some("lb") => 2,
                    Some("storage") => 3,
                    _ => return Err("--decision: role must be lb or storage".into()),
                };
                let (Some(cert), Some(out)) = (p.next(), p.next()) else {
                    return Err("--decision: <role>:<cert>:<out>".into());
                };
                decisions.push((role, cert.to_owned(), out.to_owned()));
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if audience.is_empty() {
        audience.push("peers".to_owned());
    }
    if decisions.is_empty() {
        return Err("at least one --decision".into());
    }
    Ok(Args {
        trust_domain: td.ok_or("--trust-domain is required")?,
        cluster_id: cluster.ok_or("--cluster-id is required")?,
        member_key: key.ok_or("--member-key is required")?,
        signers_out: signers.ok_or("--signers-out is required")?,
        decisions,
        audience,
        ttl_s,
        now_ms: now_ms.ok_or("--now-ms is required (the tool reads no clock)")?,
    })
}

/// Creates `path` 0600 with `bytes`; an existing path is an error (never overwritten).
fn write_new(path: &str, bytes: &[u8]) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{path}: {e}"))
}

fn random16(rng: &SystemRandom) -> Result<[u8; 16], String> {
    let mut b = [0u8; 16];
    rng.fill(&mut b).map_err(|_| "random".to_owned())?;
    b[0] |= 1; // never all zero (SEAM-02 INV-DM-24)
    Ok(b)
}

fn member_key(path: &str, rng: &SystemRandom) -> Result<EcdsaKeyPair, String> {
    let pkcs8 = match fs::read(path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, rng)
                .map_err(|_| "member key generation failed".to_owned())?;
            let b = Zeroizing::new(doc.as_ref().to_vec());
            write_new(path, &b)?;
            b
        }
        Err(e) => return Err(format!("{path}: {e}")),
    };
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
        .map_err(|_| format!("{path}: not a P-256 PKCS#8 key"))
}

fn leaf_der(path: &str) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    if raw.starts_with(b"-----") {
        let c = CertificateDer::from_pem_slice(&raw)
            .map_err(|_| format!("{path}: no PEM certificate"))?;
        Ok(c.as_ref().to_vec())
    } else {
        Ok(raw)
    }
}

fn run(a: &Args) -> Result<(), String> {
    let rng = SystemRandom::new();
    let key = member_key(&a.member_key, &rng)?;
    let mut point = [0u8; 65];
    point.copy_from_slice(key.public_key().as_ref());
    let mut member_id = [0u8; 16];
    member_id.copy_from_slice(&digest(&SHA256, &point).as_ref()[..16]);
    member_id[0] |= 1;
    let signers = AdmissionSigners::new(&a.trust_domain, a.cluster_id, vec![(member_id, point)])
        .map_err(|e| format!("signers file: {e}"))?;
    let signers_bytes =
        encode_admission_signers(&signers).map_err(|e| format!("signers file: {e}"))?;
    let now = a.now_ms;
    let keys = signers.member_keys();
    let mut outputs = Vec::new();
    for (role, cert, out) in &a.decisions {
        let spki =
            leaf_spki_sha256(&leaf_der(cert)?).ok_or(format!("{cert}: not a certificate"))?;
        let d = AdmissionDecision {
            common: DecisionCommon {
                admission_id: random16(&rng)?,
                generation: 1,
                trust_domain: a.trust_domain.clone(),
                cluster_id: a.cluster_id,
                node_id: random16(&rng)?,
                key_epoch: 1,
                hardware_class: "dev-bed".to_owned(),
                evidence_digest: [0; 32],
                challenge_id: random16(&rng)?,
                claims: Vec::new(),
                policy: (random16(&rng)?, 1),
                reference_set: (random16(&rng)?, 1),
                collateral_generation: 1,
                verifier: (member_id, "bed-fixture".to_owned()),
                issued_at_ms: now,
                not_after_ms: now.saturating_add(a.ttl_s.saturating_mul(1000)),
                audience: a.audience.clone(),
                mode: DecisionMode::Development,
                extensions: Vec::new(),
                separation: Separation::Host,
                trust_root: None,
            },
            service: Some(ServiceTerms {
                device_decision: (random16(&rng)?, 1),
                role: *role,
                qualifier: None,
                service_key_spki_sha256: spki,
                cert_serial: Vec::new(),
                software: Vec::new(),
                scope: ServiceScope {
                    pools: Vec::new(),
                    namespaces: NamespaceScope::Pool,
                    scope_generation: 1,
                },
                config_generation: 1,
                development_epoch: 1,
            }),
        };
        let cose = sign_decision(&d, |tbs| {
            key.sign(&rng, tbs).ok().map(|s| s.as_ref().to_vec())
        })
        .map_err(|e| format!("{out}: {e}"))?;
        // the same check the lb runs at load (§3.15a), for every listed audience
        let never = |_: &[u8; 16], _: u64| false;
        for aud in &a.audience {
            let ctx = VerifyContext {
                trust_domain: signers.trust_domain(),
                cluster_id: *signers.cluster_id(),
                audience: aud,
                expected_kind: DecisionKind::Service,
                now_ms: now,
                member_keys: &keys,
                require_production: false,
                is_revoked: &never,
                presented_spki_sha256: Some(spki),
            };
            verify_decision(&cose, &ctx).map_err(|e| format!("{out}: self-check refused: {e}"))?;
        }
        outputs.push((out.clone(), cose));
    }
    write_new(&a.signers_out, &signers_bytes)?;
    for (out, cose) in outputs {
        write_new(&out, &cose)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse() {
        Ok(a) => a,
        Err(m) => return usage(&m),
    };
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(m) => {
            eprintln!("bed-admission-fixtures: {m}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use nv_stx_identity::decision::signers::decode_admission_signers;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bed-admission-fixtures-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn cert(dir: &std::path::Path, name: &str) -> (String, [u8; 32]) {
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let c = rcgen::CertificateParams::new(vec![format!("{name}.invalid")])
            .unwrap()
            .self_signed(&k)
            .unwrap();
        let p = dir.join(format!("{name}.der"));
        fs::write(&p, c.der().as_ref()).unwrap();
        (
            p.display().to_string(),
            leaf_spki_sha256(c.der().as_ref()).unwrap(),
        )
    }

    fn args(dir: &std::path::Path, td: &str, decisions: Vec<(u64, String, String)>) -> Args {
        Args {
            trust_domain: td.to_owned(),
            cluster_id: [0xC7; 16],
            member_key: dir.join("member.p8").display().to_string(),
            signers_out: dir.join("signers.cbor").display().to_string(),
            decisions,
            audience: vec!["peers".to_owned()],
            ttl_s: 3600,
            now_ms: NOW,
        }
    }

    const NOW: u64 = 1_800_000_000_000;

    /// PRESERVE: the written files are what the lb's load check accepts: the signers file decodes, and each decision
    /// verifies with its file's member keys, bound to its own certificate's SPKI and to no other.
    #[test]
    fn writes_files_the_load_check_accepts() {
        let dir = scratch("ok");
        let (lb, lb_spki) = cert(&dir, "lb");
        let (st, st_spki) = cert(&dir, "storage");
        let lb_out = dir.join("lb.cose").display().to_string();
        let st_out = dir.join("storage.cose").display().to_string();
        let a = args(
            &dir,
            "dev-bed",
            vec![(2, lb, lb_out.clone()), (3, st, st_out.clone())],
        );
        run(&a).unwrap();
        let signers = decode_admission_signers(&fs::read(&a.signers_out).unwrap()).unwrap();
        let keys = signers.member_keys();
        let never = |_: &[u8; 16], _: u64| false;
        let now = NOW + 1;
        for (out, spki, other) in [(&lb_out, lb_spki, st_spki), (&st_out, st_spki, lb_spki)] {
            let cose = fs::read(out).unwrap();
            let ctx = |presented| VerifyContext {
                trust_domain: signers.trust_domain(),
                cluster_id: *signers.cluster_id(),
                audience: "peers",
                expected_kind: DecisionKind::Service,
                now_ms: now,
                member_keys: &keys,
                require_production: false,
                is_revoked: &never,
                presented_spki_sha256: Some(presented),
            };
            verify_decision(&cose, &ctx(spki)).unwrap();
            // DENY: the other service's key is not the one this decision binds
            assert!(verify_decision(&cose, &ctx(other)).is_err());
        }
        // a second run reuses the member key and refuses to overwrite the outputs
        assert!(run(&a).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// DENY: a production trust domain writes nothing; a non-certificate is refused.
    #[test]
    fn refuses_prod_and_bad_input() {
        let dir = scratch("deny");
        let (lb, _) = cert(&dir, "lb");
        let out = dir.join("lb.cose").display().to_string();
        let a = args(&dir, "prod", vec![(2, lb, out.clone())]);
        assert!(run(&a).is_err());
        assert!(!std::path::Path::new(&out).exists());
        assert!(!std::path::Path::new(&a.signers_out).exists());
        let junk = dir.join("junk.der");
        fs::write(&junk, b"not a certificate").unwrap();
        let b = args(
            &dir,
            "dev-bed",
            vec![(2, junk.display().to_string(), out.clone())],
        );
        assert!(run(&b).is_err());
        assert!(!std::path::Path::new(&out).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
