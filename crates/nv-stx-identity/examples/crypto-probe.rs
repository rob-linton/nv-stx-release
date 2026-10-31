//! `crypto-probe`: WP-M0-10 test tooling (MASTER_PLAN §9.2.15 task 1, §9.2.5). Not a product binary.
//!
//! Subcommands:
//! - `kat` (default): prints the CPU crypto features the running machine reports, then runs known-answer and
//!   negative self-checks on the aws-lc-rs build (SHA-256, HMAC-SHA-256, AES-256-GCM, ML-KEM-768, ML-DSA-65,
//!   ECDSA P-256). Every positive check has a negative twin (tamper, bit flip, modified ciphertext). Exits 1 if
//!   any check fails.
//! - `client-hello`: writes the first TLS record a `kms-mtls-v1` client sends (the ClientHello), as hex, for the
//!   CT-KEY-35 reference check by `tools/fixture-ref/tls_hello.py`.
//! - `client-hello-classical`: the same with an X25519-only test provider. It exists only so the reference parser
//!   can be shown to fail on a classical ClientHello (falsification); it is never a product configuration.
//!
//! The only key material is ephemeral and created in memory by this process (per check and per ClientHello); it is
//! never written, printed or kept.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a command-line tool reports on stdout/stderr (SEAM-01 §3.11)

use std::process::ExitCode;
use std::sync::Arc;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_65,
    ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use aws_lc_rs::{digest, hmac, rand};
use nv_stx_identity::tls::{kms_client_config, kms_crypto_provider};
use rustls::crypto::{CryptoProvider, aws_lc_rs as rustls_aws_lc};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};

type CheckResult = Result<(), String>;
type Check = (&'static str, fn() -> CheckResult);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let txt = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
            u8::from_str_radix(txt, 16).map_err(|e| e.to_string())
        })
        .collect()
}

fn ensure(cond: bool, what: &str) -> CheckResult {
    if cond { Ok(()) } else { Err(what.to_string()) }
}

fn flip_first(bytes: &mut [u8]) {
    if let Some(b) = bytes.first_mut() {
        *b ^= 1;
    }
}

/// FIPS 180-2 B.1: SHA-256("abc"); negative twin: "abd" must differ.
fn kat_sha256() -> CheckResult {
    let want = unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")?;
    ensure(
        digest::digest(&digest::SHA256, b"abc").as_ref() == want.as_slice(),
        "SHA-256(abc) vector",
    )?;
    ensure(
        digest::digest(&digest::SHA256, b"abd").as_ref() != want.as_slice(),
        "SHA-256 negative twin",
    )
}

/// RFC 4231 test case 1; negative twin: verify rejects a flipped tag.
fn kat_hmac_sha256() -> CheckResult {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[0x0b; 20]);
    let want = unhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")?;
    ensure(
        hmac::sign(&key, b"Hi There").as_ref() == want.as_slice(),
        "HMAC-SHA-256 RFC 4231 #1",
    )?;
    hmac::verify(&key, b"Hi There", &want)
        .map_err(|_| "HMAC verify accepts the vector".to_string())?;
    let mut bad = want.clone();
    flip_first(&mut bad);
    ensure(
        hmac::verify(&key, b"Hi There", &bad).is_err(),
        "HMAC verify rejects a flipped tag",
    )
}

/// GCM specification test case 14 (AES-256, zero key and IV, one zero block); negative twin: a flipped ciphertext
/// bit fails to open.
fn kat_aes_256_gcm() -> CheckResult {
    let key =
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[0u8; 32]).map_err(|e| e.to_string())?);
    let mut buf = vec![0u8; 16];
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key([0u8; 12]),
        Aad::empty(),
        &mut buf,
    )
    .map_err(|e| e.to_string())?;
    let want = unhex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")?;
    ensure(buf == want, "AES-256-GCM test case 14")?;
    let mut good = buf.clone();
    let opened = key
        .open_in_place(
            Nonce::assume_unique_for_key([0u8; 12]),
            Aad::empty(),
            &mut good,
        )
        .map_err(|e| e.to_string())?;
    ensure(opened == [0u8; 16], "AES-256-GCM round trip")?;
    flip_first(&mut buf);
    ensure(
        key.open_in_place(
            Nonce::assume_unique_for_key([0u8; 12]),
            Aad::empty(),
            &mut buf,
        )
        .is_err(),
        "AES-256-GCM rejects a tampered ciphertext",
    )
}

/// ML-KEM-768 (FIPS 203): encapsulate/decapsulate agree; a modified ciphertext yields a different secret
/// (implicit rejection).
fn kat_ml_kem_768() -> CheckResult {
    let dk = DecapsulationKey::generate(&ML_KEM_768).map_err(|e| e.to_string())?;
    let ek = dk.encapsulation_key().map_err(|e| e.to_string())?;
    let (ct, ss_enc) = ek.encapsulate().map_err(|e| e.to_string())?;
    ensure(ct.as_ref().len() == 1088, "ML-KEM-768 ciphertext length")?;
    let ss_dec = dk
        .decapsulate(Ciphertext::from(ct.as_ref()))
        .map_err(|e| e.to_string())?;
    ensure(
        ss_enc.as_ref() == ss_dec.as_ref(),
        "ML-KEM-768 shared secrets agree",
    )?;
    let mut modified = ct.as_ref().to_vec();
    flip_first(&mut modified);
    let ss_bad = dk
        .decapsulate(Ciphertext::from(modified.as_slice()))
        .map_err(|e| e.to_string())?;
    ensure(
        ss_bad.as_ref() != ss_enc.as_ref(),
        "ML-KEM-768 modified ciphertext gives another secret",
    )
}

/// ML-DSA-65 (FIPS 204): sign/verify; a modified message is rejected.
fn kat_ml_dsa_65() -> CheckResult {
    let kp = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|e| e.to_string())?;
    let mut sig = vec![0u8; 3309];
    let n = kp
        .sign(b"nv-stx crypto-probe", &mut sig)
        .map_err(|e| e.to_string())?;
    ensure(n == 3309, "ML-DSA-65 signature length")?;
    let pk = UnparsedPublicKey::new(&ML_DSA_65, kp.public_key().as_ref());
    pk.verify(b"nv-stx crypto-probe", &sig)
        .map_err(|_| "ML-DSA-65 verify accepts a valid signature".to_string())?;
    ensure(
        pk.verify(b"nv-stx crypto-probf", &sig).is_err(),
        "ML-DSA-65 rejects a modified message",
    )
}

/// ECDSA P-256/SHA-256 (the M1 certificate algorithm, SEAM-13 §3.13): sign/verify; a modified message is rejected.
fn kat_ecdsa_p256() -> CheckResult {
    let rng = rand::SystemRandom::new();
    let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).map_err(|e| e.to_string())?;
    let sig = kp
        .sign(&rng, b"nv-stx crypto-probe")
        .map_err(|e| e.to_string())?;
    let pk = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, kp.public_key().as_ref());
    pk.verify(b"nv-stx crypto-probe", sig.as_ref())
        .map_err(|_| "ECDSA P-256 verify accepts a valid signature".to_string())?;
    ensure(
        pk.verify(b"nv-stx crypto-probf", sig.as_ref()).is_err(),
        "ECDSA P-256 rejects a modified message",
    )
}

fn cpu_features() -> Vec<(&'static str, bool)> {
    #[cfg(target_arch = "aarch64")]
    {
        vec![
            ("aes", std::arch::is_aarch64_feature_detected!("aes")),
            ("pmull", std::arch::is_aarch64_feature_detected!("pmull")),
            ("sha2", std::arch::is_aarch64_feature_detected!("sha2")),
            ("sha3", std::arch::is_aarch64_feature_detected!("sha3")),
            ("crc", std::arch::is_aarch64_feature_detected!("crc")),
        ]
    }
    #[cfg(target_arch = "x86_64")]
    {
        vec![
            ("aes", std::arch::is_x86_feature_detected!("aes")),
            (
                "pclmulqdq",
                std::arch::is_x86_feature_detected!("pclmulqdq"),
            ),
            ("sha", std::arch::is_x86_feature_detected!("sha")),
            ("avx2", std::arch::is_x86_feature_detected!("avx2")),
            ("avx512f", std::arch::is_x86_feature_detected!("avx512f")),
        ]
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        Vec::new()
    }
}

fn run_kats() -> ExitCode {
    println!("arch {}", std::env::consts::ARCH);
    for (name, present) in cpu_features() {
        println!("cpu {name} {}", if present { "yes" } else { "no" });
    }
    let checks: [Check; 6] = [
        ("sha256", kat_sha256),
        ("hmac-sha256", kat_hmac_sha256),
        ("aes-256-gcm", kat_aes_256_gcm),
        ("ml-kem-768", kat_ml_kem_768),
        ("ml-dsa-65", kat_ml_dsa_65),
        ("ecdsa-p256", kat_ecdsa_p256),
    ];
    let mut failed = 0usize;
    for (name, check) in checks {
        match check() {
            Ok(()) => println!("kat {name} PASS"),
            Err(why) => {
                failed = failed.saturating_add(1);
                println!("kat {name} FAIL {why}");
            }
        }
    }
    println!("kat-summary failed={failed}");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// First TLS record a client built from `cfg` sends.
fn first_record(cfg: ClientConfig) -> Result<Vec<u8>, String> {
    let name = ServerName::try_from("kms.test").map_err(|e| e.to_string())?;
    let mut conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    conn.write_tls(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

type Identity = (
    RootCertStore,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
);

/// An ephemeral self-signed P-256 leaf used only to satisfy the client-auth builder; it never leaves memory.
fn ephemeral_identity() -> Result<Identity, String> {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let cert = rcgen::CertificateParams::new(vec!["probe.test".to_string()])
        .and_then(|p| p.self_signed(&key))
        .map_err(|e| e.to_string())?;
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).map_err(|e| e.to_string())?;
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    Ok((roots, vec![cert.der().clone()], der))
}

fn client_hello(classical: bool) -> Result<String, String> {
    let (roots, chain, key) = ephemeral_identity()?;
    let cfg = if classical {
        let provider = CryptoProvider {
            kx_groups: vec![rustls_aws_lc::kx_group::X25519],
            ..kms_crypto_provider()
        };
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .map_err(|e| e.to_string())?;
        cfg.resumption = rustls::client::Resumption::disabled();
        cfg
    } else {
        kms_client_config(Arc::new(roots), chain, key).map_err(|e| e.to_string())?
    };
    Ok(hex(&first_record(cfg)?))
}

fn main() -> ExitCode {
    let arg = std::env::args().nth(1);
    match arg.as_deref() {
        None | Some("kat") => run_kats(),
        Some(sub @ ("client-hello" | "client-hello-classical")) => {
            match client_hello(sub == "client-hello-classical") {
                Ok(h) => {
                    println!("{h}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("crypto-probe: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some(other) => {
            eprintln!(
                "crypto-probe: unknown subcommand {other:?} (kat | client-hello | client-hello-classical)"
            );
            ExitCode::from(2)
        }
    }
}
