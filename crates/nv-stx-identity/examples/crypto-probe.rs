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
//! - `negotiated-report --port P`: SEAM-13 CT-ID-27's classical half (module `ct_id_27`): sessions on the
//!   `mgmt-tls-v1` group set on 127.0.0.1:P, each reported through `NegotiatedSecurity` by both sides.
//!
//! - `hpke-seal-fixture`: SEAM-13 CT-ID-53 part (1) (OD-ID-24). It generates a fresh **test-only** HPKE recipient
//!   key with the pinned rustls module (`aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256`) and seals fixed public
//!   messages to it: three single-shot envelopes and one sealer context with two messages. It prints them in the
//!   fixture line format, so the independent reference `tools/fixture-ref/hpke_ref.py --open -` can open rustls's
//!   seal. rustls's sealer cannot be seeded from outside the crate, so this is how its output gets an oracle. The
//!   committed copy is `tests/vectors/hpke/rustls-sealed.txt`.
//!
//! - `mgmt-credential-fixture`: WP-D0-09 slice 3, PR 3a (SEAM-13 §3.6 management credential profile). It creates a
//!   card `MK` and a device-management CA key in a temporary file key store, issues the CA certificate and the
//!   credential with `nv_stx_identity::cert::{issue_device_mgmt_ca, issue_mgmt_credential}` at a fixed issue time,
//!   deletes the key store, and prints the public certificates and keys in the fixture line format, so the
//!   independent `tools/fixture-ref/con_redeem_ref.py --check` parses the Rust issuer's DER with pyca/cryptography.
//!   ECDSA signatures and serials are random, so this is how the issuer gets that oracle. The committed copy is
//!   `tests/vectors/con-mgmt-credential-v1.txt`. No private key is printed.
//!
//! Apart from `hpke-seal-fixture`, whose recipient key is deliberately printed as public test material (labelled
//! `TEST ONLY`, never a product key), the only key material is ephemeral and created in memory by this process (per
//! check and per ClientHello); it is never written, printed or kept.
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
        Some("tls-server") => task3::server_main(std::env::args().skip(2).collect()),
        Some("tls-client") => task3::client_main(std::env::args().skip(2).collect()),
        Some("negotiated-report") => ct_id_27::main(std::env::args().skip(2).collect()),
        Some("hpke-seal-fixture") => match hpke_fixture::render() {
            Ok(t) => {
                print!("{t}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("crypto-probe: {e}");
                ExitCode::FAILURE
            }
        },
        Some("mgmt-credential-fixture") => match credential_fixture::render() {
            Ok(t) => {
                print!("{t}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("crypto-probe: {e}");
                ExitCode::FAILURE
            }
        },
        Some(other) => {
            eprintln!(
                "crypto-probe: unknown subcommand {other:?} (kat | client-hello | client-hello-classical | tls-server | tls-client | negotiated-report | hpke-seal-fixture | mgmt-credential-fixture)"
            );
            ExitCode::from(2)
        }
    }
}

/// WP-M0-10 task 3: `kms-mtls-v1` between an aarch64 card build and an x86_64 workstation build (CT-KEY-05,
/// CT-KEY-06, CT-KEY-35 wire capture, CT-ID-27, CT-ID-28).
///
/// - `tls-server --port P [--accept N] [--classical-server | --ticket-server] [--audit-out FILE]`: listens on
///   **127.0.0.1:P only** (port 1-65535; no wildcard or other address), serves N connections with `kms_server_config`
///   (or one of the two test servers, never a product configuration: X25519 only, or a ticket-issuing non-KMS server),
///   one JSON line each. `--audit-out FILE` appends one `kms.downgrade.rejected` line per refused handshake
///   ([`super::kms_audit`]). That is **feasibility-level evidence only** (WP-M0-10 / CT-KMS-15 / EX-M0-11): a JSONL file,
///   not an A1 audit record committed with a K1 quorum entry (SEAM-22 §3.16, §3.23); the product emitter stays owed with
///   `services/nv-stx-kms` (DEV-3).
/// - `tls-client --port P [--classical | --aes128 | --tls12 | --early-data | --expect-refused |
///   --early-data-foreign --ticket-port Q | --resumption --ticket-port Q]`: connects to 127.0.0.1:P (the SSH forward's
///   local end). Default: hybrid client, must pass. `--classical` (T3.2) and `--aes128` (T3.3): test clients, must be
///   refused. `--tls12` (T3.6): a hand-built TLS 1.2 ClientHello, must get a `protocol_version` alert.
///   `--expect-refused` (T3.4): the hybrid client against `--classical-server`, must be refused. `--early-data`: tries
///   0-RTT on a second connection, which must not be accepted (no tickets, `max_early_data_size = 0`).
///   `--early-data-foreign` (T3.5): 0-RTT really offered with a ticket from the ticket server, still not accepted.
///   `--resumption` (T3.7): the product client never resumes or offers early data, even holding the ticket server's
///   tickets.
///
/// Both ends derive the same **public test PKI** in memory from a fixed label: a P-384 CA and P-256 leaves whose
/// private scalars are HMAC outputs of that label. Anyone with the label can derive them, so they authenticate nothing
/// real. They exist only so a cross-host mutual-TLS test needs no key transfer. Nothing is written or printed, and no
/// TLS key log is set (F40).
mod task3 {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::Duration;

    use aws_lc_rs::hmac;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
        EcdsaSigningAlgorithm,
    };
    use nv_stx_identity::tls::{
        NegotiatedSecurity, TlsProfile, kms_client_config, kms_crypto_provider, kms_server_config,
        verify_negotiated,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer,
        KeyPair as RcKeyPair, KeyUsagePurpose,
    };
    use rustls::crypto::{CryptoProvider, aws_lc_rs as rustls_aws_lc};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::server::{ServerSessionMemoryCache, WebPkiClientVerifier};
    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    };

    use super::kms_audit;

    pub(crate) const PKI_LABEL: &[u8] = b"nv-stx/wp-m0-10/task3/test-pki/v1";
    pub(crate) const SERVER_NAME: &str = "kms.test";
    pub(crate) const HELLO: &[u8; 13] = b"HELLO nvkms/1";
    const IO_TIMEOUT: Duration = Duration::from_secs(20);

    type R<T = ()> = Result<T, String>;

    fn e2s<E: std::fmt::Debug>(e: E) -> String {
        format!("{e:?}")
    }

    /// Wraps a raw scalar as an RFC 5915 ECPrivateKey with the named curve.
    fn sec1(scalar: &[u8], curve_oid: &[u8]) -> Vec<u8> {
        let mut inner = vec![0x02, 0x01, 0x01, 0x04, scalar.len() as u8];
        inner.extend_from_slice(scalar);
        inner.push(0xa0);
        inner.push(curve_oid.len() as u8);
        inner.extend_from_slice(curve_oid);
        let mut out = vec![0x30, inner.len() as u8];
        out.extend(inner);
        out
    }

    /// Deterministic **public test** key for `role`: the first HMAC(label, role ‖ counter) value that aws-lc-rs
    /// accepts as a scalar (it refuses 0 and values >= the curve order).
    pub(crate) fn derive_key(label: &[u8], role: &str, p384: bool) -> R<RcKeyPair> {
        let (alg, halg, oid): (&'static EcdsaSigningAlgorithm, hmac::Algorithm, &[u8]) = if p384 {
            (
                &ECDSA_P384_SHA384_ASN1_SIGNING,
                hmac::HMAC_SHA384,
                &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22],
            )
        } else {
            (
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                hmac::HMAC_SHA256,
                &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
            )
        };
        let key = hmac::Key::new(halg, label);
        for counter in 0u32..64 {
            let mut msg = role.as_bytes().to_vec();
            msg.extend_from_slice(&counter.to_be_bytes());
            let tag = hmac::sign(&key, &msg);
            if let Ok(kp) = EcdsaKeyPair::from_private_key_der(alg, &sec1(tag.as_ref(), oid)) {
                let pkcs8 = kp.to_pkcs8v1().map_err(e2s)?;
                return RcKeyPair::try_from(pkcs8.as_ref()).map_err(e2s);
            }
        }
        Err(format!("no valid scalar for {role}"))
    }

    pub(crate) struct Pki {
        pub(crate) roots: Arc<RootCertStore>,
        pub(crate) server: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
        pub(crate) client: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
    }

    /// The shared test PKI: both hosts derive the same CA key and subject, so each side's own CA certificate is a
    /// valid trust anchor for the other side's leaf (webpki matches the anchor by subject and key).
    pub(crate) fn test_pki(label: &[u8]) -> R<Pki> {
        let ca_key = derive_key(label, "ca", true)?;
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).map_err(e2s)?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "nv-stx task3 public test CA");
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).map_err(e2s)?;
        let ca_der = ca_cert.der().clone();
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf =
            |role: &str, name: &str| -> R<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
                let key = derive_key(label, role, false)?;
                let cert = CertificateParams::new(vec![name.to_string()])
                    .map_err(e2s)?
                    .signed_by(&key, &issuer)
                    .map_err(e2s)?;
                Ok((
                    vec![cert.der().clone(), ca_der.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                ))
            };
        let server = leaf("server", SERVER_NAME)?;
        let client = leaf("client", "storage.test")?;
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).map_err(e2s)?;
        Ok(Pki {
            roots: Arc::new(roots),
            server,
            client,
        })
    }

    pub(crate) fn server_config(p: &Pki) -> R<ServerConfig> {
        kms_server_config(
            p.server.0.clone(),
            p.server.1.clone_key(),
            Arc::clone(&p.roots),
        )
        .map_err(e2s)
    }

    /// The server a `tls-server` run plays. Only `Kms` is the product configuration; the other two exist so a client
    /// can be shown to refuse a weaker peer (T3.4) and to hold a ticket from some other server (T3.5, T3.7).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum ServerKind {
        Kms,
        /// T3.4: offers only X25519. Never a product configuration.
        Classical,
        /// T3.5/T3.7: a non-KMS server under the same name and PKI that issues TLS 1.3 tickets and allows 0-RTT, so a
        /// client that keeps tickets holds one when it next reaches the KMS server. Never a product configuration.
        Ticket,
    }

    pub(crate) fn server_config_for(p: &Pki, kind: ServerKind) -> R<ServerConfig> {
        match kind {
            ServerKind::Kms => server_config(p),
            ServerKind::Classical => {
                let provider = Arc::new(CryptoProvider {
                    kx_groups: vec![rustls_aws_lc::kx_group::X25519],
                    ..kms_crypto_provider()
                });
                let verifier = WebPkiClientVerifier::builder_with_provider(
                    Arc::clone(&p.roots),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(e2s)?;
                ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(e2s)?
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(p.server.0.clone(), p.server.1.clone_key())
                    .map_err(e2s)
            }
            ServerKind::Ticket => {
                // Stateful tickets (a session store, no ticketer): rustls offers 0-RTT only on stateful resumption.
                let mut cfg = server_config(p)?;
                cfg.send_tls13_tickets = 2;
                cfg.session_storage = ServerSessionMemoryCache::new(32);
                cfg.max_early_data_size = 16 * 1024;
                Ok(cfg)
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum Mode {
        Hybrid,
        Classical,
        EarlyData,
        /// T3.3: the profile provider restricted to `TLS_AES_128_GCM_SHA256`. Test-only; must be refused.
        Aes128,
    }

    /// A TLS 1.3 test client on `provider` with the test PKI (never a product configuration).
    fn test_client(p: &Pki, provider: CryptoProvider) -> R<ClientConfig> {
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(e2s)?
            .with_root_certificates(Arc::clone(&p.roots))
            .with_client_auth_cert(p.client.0.clone(), p.client.1.clone_key())
            .map_err(e2s)
    }

    pub(crate) fn client_config(p: &Pki, mode: Mode) -> R<ClientConfig> {
        let (chain, key) = (p.client.0.clone(), p.client.1.clone_key());
        match mode {
            Mode::Hybrid => kms_client_config(Arc::clone(&p.roots), chain, key).map_err(e2s),
            // Test-only classical client (never a product configuration): must be refused.
            Mode::Classical => test_client(
                p,
                CryptoProvider {
                    kx_groups: vec![rustls_aws_lc::kx_group::X25519],
                    ..kms_crypto_provider()
                },
            ),
            Mode::Aes128 => test_client(
                p,
                CryptoProvider {
                    cipher_suites: vec![rustls_aws_lc::cipher_suite::TLS13_AES_128_GCM_SHA256],
                    ..kms_crypto_provider()
                },
            ),
            Mode::EarlyData => {
                // The profile client with early data and resumption switched on, to show the server never
                // accepts 0-RTT.
                let mut cfg = kms_client_config(Arc::clone(&p.roots), chain, key).map_err(e2s)?;
                cfg.enable_early_data = true;
                cfg.resumption = rustls::client::Resumption::in_memory_sessions(4);
                Ok(cfg)
            }
        }
    }

    fn json_ok(role: &str, n: &NegotiatedSecurity, extra: &str) -> String {
        format!(
            "{{\"role\":\"{role}\",\"outcome\":\"pass\",\"tls_version\":\"0x{:04x}\",\"cipher_suite\":\"0x{:04x}\",\"kx_group\":\"0x{:04x}\",\"pq_key_establishment\":{},\"peer_auth_alg\":\"{:?}\",\"pq_peer_authentication\":{},\"resumed\":{}{extra}}}",
            n.tls_version,
            n.cipher_suite,
            n.kx_group,
            n.pq_key_establishment,
            n.peer_auth_alg,
            n.pq_peer_authentication,
            n.resumed
        )
    }

    fn json_refused(role: &str, err: &str) -> String {
        format!(
            "{{\"role\":\"{role}\",\"outcome\":\"refused\",\"error\":\"{}\"}}",
            err.replace(['"', '\\', '\n'], "'")
        )
    }

    /// Serves one connection: handshake, profile check, HELLO echo. `Ok(line)` for a pass or a refusal.
    #[cfg(test)]
    pub(crate) fn serve_one(listener: &TcpListener, cfg: &Arc<ServerConfig>) -> R<String> {
        serve_one_audited(listener, cfg, None)
    }

    /// `serve_one`, appending one `kms.downgrade.rejected` line to `audit` for a refused handshake (a rustls
    /// `PeerIncompatible` of [`kms_audit::handshake_cause`], or `ID_PROFILE_DOWNGRADE` from the post-handshake check).
    /// Any other failure writes nothing. A line that cannot be written is an error, never a silent pass.
    pub(crate) fn serve_one_audited(
        listener: &TcpListener,
        cfg: &Arc<ServerConfig>,
        audit: Option<&kms_audit::AuditOut>,
    ) -> R<String> {
        let (tcp, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        tcp.set_write_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        let conn = ServerConnection::new(Arc::clone(cfg)).map_err(e2s)?;
        let mut s = StreamOwned::new(conn, tcp);
        while s.conn.is_handshaking() {
            if let Err(e) = s.conn.complete_io(&mut s.sock) {
                if let (Some(out), Some(cause)) = (audit, kms_audit::handshake_cause(&e)) {
                    out.refused(cause)?;
                }
                return Ok(json_refused("server", &e.to_string()));
            }
        }
        // SEAM-13 INV-ID-30: the server checks the negotiated profile before any application data.
        let n = match verify_negotiated(&s.conn, TlsProfile::KmsMtlsV1) {
            Ok(n) => n,
            Err(e) => {
                if let (Some(out), Some(cause)) = (audit, kms_audit::profile_cause(&e)) {
                    out.refused(cause)?;
                }
                return Ok(json_refused("server", &e.to_string()));
            }
        };
        let mut buf = [0u8; 13];
        s.read_exact(&mut buf)
            .map_err(|e| format!("read HELLO: {e}"))?;
        s.write_all(&buf).map_err(|e| format!("echo: {e}"))?;
        s.flush().map_err(e2s)?;
        s.conn.send_close_notify();
        let _ = s.conn.complete_io(&mut s.sock);
        Ok(json_ok(
            "server",
            &n,
            &format!(",\"hello\":{}", &buf == HELLO),
        ))
    }

    /// One client connection. Returns the JSON line and whether early data was accepted.
    pub(crate) fn connect_once(
        port: u16,
        cfg: &Arc<ClientConfig>,
        try_early: bool,
    ) -> R<(String, bool)> {
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let tcp = TcpStream::connect_timeout(&addr.into(), IO_TIMEOUT)
            .map_err(|e| format!("connect: {e}"))?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        tcp.set_write_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        let name = ServerName::try_from(SERVER_NAME).map_err(e2s)?;
        let mut conn = ClientConnection::new(Arc::clone(cfg), name).map_err(e2s)?;
        // Offer 0-RTT when asked; whether rustls even has a ticket to offer it with is part of what is tested, so the
        // line says whether early data was actually written (#994's run never offered it: no ticket).
        let mut offered = false;
        if try_early && let Some(mut ed) = conn.early_data() {
            offered = ed.write(HELLO).is_ok_and(|n| n > 0);
        }
        let mut s = StreamOwned::new(conn, tcp);
        while s.conn.is_handshaking() {
            if let Err(e) = s.conn.complete_io(&mut s.sock) {
                return Ok((json_refused("client", &e.to_string()), false));
            }
        }
        let early = s.conn.is_early_data_accepted();
        let n = match verify_negotiated(&s.conn, TlsProfile::KmsMtlsV1) {
            Ok(n) => n,
            Err(e) => return Ok((json_refused("client", &e.to_string()), early)),
        };
        s.write_all(HELLO).map_err(|e| format!("send HELLO: {e}"))?;
        let mut buf = [0u8; 13];
        s.read_exact(&mut buf)
            .map_err(|e| format!("read echo: {e}"))?;
        let extra = format!(
            ",\"hello\":{},\"early_data_offered\":{offered},\"early_data_accepted\":{early}",
            &buf == HELLO
        );
        Ok((json_ok("client", &n, &extra), early))
    }

    /// T3.6: a TLS 1.2 ClientHello built by hand (RFC 5246 §7.4.1.2: legacy version 0x0303, ECDHE suites, no
    /// `supported_versions` extension). The pinned rustls is built without TLS 1.2, so it cannot be the client here,
    /// and building the bytes by hand keeps this check independent of it. Public, fixed bytes.
    pub(crate) fn tls12_client_hello() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend([0x5a; 32]); // random
        body.push(0); // empty session id
        let suites: [u16; 4] = [0xc02b, 0xc02f, 0xc02c, 0xc030];
        body.extend(((suites.len() * 2) as u16).to_be_bytes());
        for s in suites {
            body.extend(s.to_be_bytes());
        }
        body.extend([1, 0]); // compression: null only
        let ext = [
            // supported_groups: x25519, secp256r1
            &[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17][..],
            // ec_point_formats: uncompressed
            &[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00][..],
            // signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256
            &[0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04][..],
        ]
        .concat();
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut hs = vec![0x01];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    /// Sends [`tls12_client_hello`] and reads the server's first record. Returns the JSON line and the alert
    /// description when that record is an alert (`Some(70)`: `protocol_version`).
    pub(crate) fn tls12_probe(port: u16) -> R<(String, Option<u8>)> {
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let mut tcp = TcpStream::connect_timeout(&addr.into(), IO_TIMEOUT)
            .map_err(|e| format!("connect: {e}"))?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        tcp.write_all(&tls12_client_hello())
            .map_err(|e| format!("send ClientHello: {e}"))?;
        let mut head = [0u8; 5];
        if let Err(e) = tcp.read_exact(&mut head) {
            return Ok((
                format!(
                    "{{\"role\":\"client\",\"mode\":\"Tls12\",\"outcome\":\"no_record\",\"error\":\"{}\"}}",
                    e.to_string().replace(['"', '\\', '\n'], "'")
                ),
                None,
            ));
        }
        let len = usize::from(u16::from_be_bytes([head[3], head[4]])).min(16 * 1024);
        let mut rest = vec![0u8; len];
        tcp.read_exact(&mut rest)
            .map_err(|e| format!("read record body: {e}"))?;
        let alert = (head[0] == 0x15 && rest.len() == 2).then(|| (rest[0], rest[1]));
        let line = match alert {
            Some((level, desc)) => format!(
                "{{\"role\":\"client\",\"mode\":\"Tls12\",\"outcome\":\"refused\",\"record_type\":{},\"record_version\":\"0x{:02x}{:02x}\",\"alert_level\":{level},\"alert_description\":{desc}}}",
                head[0], head[1], head[2]
            ),
            None => format!(
                "{{\"role\":\"client\",\"mode\":\"Tls12\",\"outcome\":\"not_an_alert\",\"record_type\":{}}}",
                head[0]
            ),
        };
        Ok((line, alert.map(|(_, d)| d)))
    }

    pub(crate) fn parse_port(args: &[String]) -> R<u16> {
        let i = args
            .iter()
            .position(|a| a == "--port")
            .ok_or("--port P is required")?;
        let p: u16 = args
            .get(i + 1)
            .and_then(|v| v.parse().ok())
            .ok_or("--port P (1-65535)")?;
        if p == 0 {
            return Err(
                "--port 0 is refused: the listener is always 127.0.0.1 on an explicit port".into(),
            );
        }
        if args
            .iter()
            .any(|a| a == "--bind" || a == "--listen" || a == "--host")
        {
            return Err("only 127.0.0.1 is supported (no other address)".into());
        }
        Ok(p)
    }

    pub(crate) fn server_main(args: Vec<String>) -> ExitCode {
        let run = || -> R<bool> {
            let port = parse_port(&args)?;
            let accept: usize = match args.iter().position(|a| a == "--accept") {
                Some(i) => args
                    .get(i + 1)
                    .and_then(|v| v.parse().ok())
                    .filter(|n| *n > 0)
                    .ok_or("--accept N (N >= 1)")?,
                None => 1,
            };
            let kind = if args.iter().any(|a| a == "--classical-server") {
                ServerKind::Classical
            } else if args.iter().any(|a| a == "--ticket-server") {
                ServerKind::Ticket
            } else {
                ServerKind::Kms
            };
            let audit = match args.iter().position(|a| a == "--audit-out") {
                Some(i) => Some(kms_audit::AuditOut::open(std::path::Path::new(
                    args.get(i + 1).ok_or("--audit-out FILE")?,
                ))?),
                None => None,
            };
            let cfg = Arc::new(server_config_for(&test_pki(PKI_LABEL)?, kind)?);
            let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
                .map_err(|e| format!("NO DATA: bind 127.0.0.1:{port}: {e}"))?;
            println!(
                "{{\"role\":\"server\",\"kind\":\"{kind:?}\",\"listening\":\"127.0.0.1:{port}\",\"accept\":{accept},\"audit_out\":{}}}",
                audit.is_some()
            );
            for _ in 0..accept {
                println!("{}", serve_one_audited(&listener, &cfg, audit.as_ref())?);
            }
            Ok(true)
        };
        match run() {
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("crypto-probe tls-server: {e}");
                ExitCode::FAILURE
            }
        }
    }

    /// `--ticket-port Q`: the ticket server's port for `--early-data-foreign` and `--resumption`.
    fn ticket_port(args: &[String]) -> R<u16> {
        let i = args
            .iter()
            .position(|a| a == "--ticket-port")
            .ok_or("--ticket-port Q is required")?;
        args.get(i + 1)
            .and_then(|v| v.parse().ok())
            .filter(|p| *p != 0)
            .ok_or_else(|| "--ticket-port Q (1-65535)".to_string())
    }

    fn pass(line: &str) -> bool {
        line.contains("\"outcome\":\"pass\"") && line.contains("\"hello\":true")
    }

    /// T3.5: a test client with early data and resumption on gets a ticket from the non-KMS ticket server, then
    /// reaches the KMS server under the same name, offering 0-RTT with that ticket. The KMS server must accept no
    /// early data and must not resume; the full handshake still passes. A run that never offered 0-RTT proves nothing
    /// about refusing it, so it fails (XO, 8 Nov 2026: #994's early-data half was missed that way).
    pub(crate) fn early_data_foreign(port: u16, ticket: u16) -> R<(Vec<String>, bool)> {
        let cfg = Arc::new(client_config(&test_pki(PKI_LABEL)?, Mode::EarlyData)?);
        let (a, _) = connect_once(ticket, &cfg, false)?;
        let (b, early) = connect_once(port, &cfg, true)?;
        let ok = pass(&a)
            && pass(&b)
            && b.contains("\"early_data_offered\":true")
            && !early
            && b.contains("\"resumed\":false");
        Ok((vec![a, b], ok))
    }

    /// T3.7: the product client config twice on the ticket server (scope A, one config instance) and once more from a
    /// fresh instance (scope B). The product config disables resumption (SEAM-15 §3.12.2), so no connection resumes
    /// or offers early data even though the server issued tickets. The wire half (no `pre_shared_key` in any
    /// ClientHello) is the relay capture checked by `tools/fixture-ref/tls_hello.py`.
    pub(crate) fn resumption(ticket: u16) -> R<(Vec<String>, bool)> {
        let pki = test_pki(PKI_LABEL)?;
        let a = Arc::new(client_config(&pki, Mode::Hybrid)?);
        let b = Arc::new(client_config(&pki, Mode::Hybrid)?);
        let mut lines = Vec::new();
        for cfg in [&a, &a, &b] {
            lines.push(connect_once(ticket, cfg, true)?.0);
        }
        let ok = lines.iter().all(|l| {
            pass(l) && l.contains("\"resumed\":false") && l.contains("\"early_data_offered\":false")
        });
        Ok((lines, ok))
    }

    /// Exit 0 only when the mode's expectation holds: hybrid passes (or, with `--expect-refused`, is refused by a
    /// weaker server: T3.4), classical (T3.2) and AES-128 (T3.3) clients are refused, a TLS 1.2 ClientHello gets a
    /// `protocol_version` alert (T3.6), early data is never accepted (T3.5) and the product client never resumes
    /// (T3.7).
    pub(crate) fn client_main(args: Vec<String>) -> ExitCode {
        let run = || -> R<bool> {
            let port = parse_port(&args)?;
            let has = |f: &str| args.iter().any(|a| a == f);
            let (label, ok) = if has("--tls12") {
                let (line, alert) = tls12_probe(port)?;
                println!("{line}");
                ("Tls12", alert == Some(70))
            } else if has("--early-data-foreign") {
                let (lines, ok) = early_data_foreign(port, ticket_port(&args)?)?;
                lines.iter().for_each(|l| println!("{l}"));
                ("EarlyDataForeign", ok)
            } else if has("--resumption") {
                let (lines, ok) = resumption(ticket_port(&args)?)?;
                lines.iter().for_each(|l| println!("{l}"));
                ("Resumption", ok)
            } else {
                let mode = if has("--classical") {
                    Mode::Classical
                } else if has("--aes128") {
                    Mode::Aes128
                } else if has("--early-data") {
                    Mode::EarlyData
                } else {
                    Mode::Hybrid
                };
                let cfg = Arc::new(client_config(&test_pki(PKI_LABEL)?, mode)?);
                let ok = match mode {
                    Mode::Hybrid => {
                        let (line, _) = connect_once(port, &cfg, false)?;
                        println!("{line}");
                        if has("--expect-refused") {
                            line.contains("\"outcome\":\"refused\"")
                        } else {
                            pass(&line)
                        }
                    }
                    Mode::Classical | Mode::Aes128 => {
                        let (line, _) = connect_once(port, &cfg, false)?;
                        println!("{line}");
                        line.contains("\"outcome\":\"refused\"")
                    }
                    Mode::EarlyData => {
                        let (first, _) = connect_once(port, &cfg, false)?;
                        println!("{first}");
                        let (second, early) = connect_once(port, &cfg, true)?;
                        println!("{second}");
                        !early && second.contains("\"outcome\":\"pass\"")
                    }
                };
                (
                    match mode {
                        Mode::Hybrid if has("--expect-refused") => "HybridExpectRefused",
                        Mode::Hybrid => "Hybrid",
                        Mode::Classical => "Classical",
                        Mode::Aes128 => "Aes128",
                        Mode::EarlyData => "EarlyData",
                    },
                    ok,
                )
            };
            println!("{{\"role\":\"client\",\"mode\":\"{label}\",\"expectation_met\":{ok}}}");
            Ok(ok)
        };
        match run() {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(e) => {
                eprintln!("crypto-probe tls-client: {e}");
                ExitCode::FAILURE
            }
        }
    }
}

/// CT-ID-27, the classical half (S0.19; XO ruling of 10 November 2026): `negotiated-report --port P`.
///
/// One process plays a server and three clients on **127.0.0.1:P only** (no wildcard or other address), all on the
/// `mgmt-tls-v1` key-exchange group set (`nv_stx_identity::tls::mgmt::MGMT_KX_GROUPS`: hybrid preferred, classical
/// permitted, SEAM-13 §3.13) over task 3's public test PKI. The clients offer, in order, the whole set, X25519 only and
/// P-256 only: the last two are classical clients the profile permits. Each side reports its own session through
/// `verify_negotiated(.., TlsProfile::MgmtTlsV1)`, the product `NegotiatedSecurity`. Each client also runs the
/// `kms-mtls-v1` check on the same session (`kms_mtls_v1_check`), which must refuse the classical ones. The client
/// records the server's first TLS record (the plaintext ServerHello) as hex, so the negotiated group can be read off
/// card by a parser that shares nothing with rustls.
///
/// Exit 0 only if every connection passes on both sides, both sides report the same group, the whole-set connection
/// reports `0x11ec` with `pq_key_establishment` true, each classical connection reports its own group with
/// `pq_key_establishment` false and is refused by the `kms-mtls-v1` check, and no side reports post-quantum peer
/// authentication (SEAM-13 INV-ID-29). The test PKI's CA is P-384, so the signature set is the KMS profile's; the
/// `mgmt` chain rules (P-256 only, the `MK` pin) are CT-ID-63's and are not what this checks.
mod ct_id_27 {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::Duration;

    use nv_stx_identity::tls::mgmt::{MGMT_KX_GROUPS, mgmt_crypto_provider};
    use nv_stx_identity::tls::{
        NegotiatedSecurity, TlsProfile, kms_crypto_provider, verify_negotiated,
    };
    use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs as rustls_aws_lc};
    use rustls::pki_types::ServerName;
    use rustls::server::WebPkiClientVerifier;
    use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};

    use super::task3::{HELLO, PKI_LABEL, Pki, SERVER_NAME, parse_port, test_pki};

    type R<T = ()> = Result<T, String>;

    const IO_TIMEOUT: Duration = Duration::from_secs(20);
    /// Bytes of the server's flight the client keeps (the ServerHello record is the first, well under this).
    const TEE_CAP: usize = 16 * 1024;

    /// The client offers: the whole `mgmt-tls-v1` set, then two classical groups the profile permits.
    pub(crate) const OFFERS: [&str; 3] = ["all", "x25519", "secp256r1"];

    fn e2s<E: std::fmt::Debug>(e: E) -> String {
        format!("{e:?}")
    }

    fn groups(offer: &str) -> R<Vec<&'static dyn SupportedKxGroup>> {
        match offer {
            "all" => Ok(MGMT_KX_GROUPS.to_vec()),
            "x25519" => Ok(vec![rustls_aws_lc::kx_group::X25519]),
            "secp256r1" => Ok(vec![rustls_aws_lc::kx_group::SECP256R1]),
            other => Err(format!("unknown offer {other}")),
        }
    }

    /// `mgmt_crypto_provider()` with `groups` and the KMS signature set (the test CA is P-384).
    fn provider(groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
        CryptoProvider {
            kx_groups: groups,
            signature_verification_algorithms: kms_crypto_provider()
                .signature_verification_algorithms,
            ..mgmt_crypto_provider()
        }
    }

    fn server_config(p: &Pki) -> R<ServerConfig> {
        let provider = Arc::new(provider(MGMT_KX_GROUPS.to_vec()));
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::clone(&p.roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(e2s)?;
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(e2s)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(p.server.0.clone(), p.server.1.clone_key())
            .map_err(e2s)?;
        cfg.max_early_data_size = 0;
        cfg.send_tls13_tickets = 0;
        Ok(cfg)
    }

    fn client_config(p: &Pki, offer: &str) -> R<ClientConfig> {
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider(groups(offer)?)))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(e2s)?
            .with_root_certificates(Arc::clone(&p.roots))
            .with_client_auth_cert(p.client.0.clone(), p.client.1.clone_key())
            .map_err(e2s)?;
        cfg.resumption = rustls::client::Resumption::disabled();
        Ok(cfg)
    }

    /// A socket that keeps a copy of the first bytes it reads (the server's flight, as sent).
    struct Tee {
        sock: TcpStream,
        seen: Vec<u8>,
    }

    impl Read for Tee {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.sock.read(buf)?;
            let room = TEE_CAP.saturating_sub(self.seen.len());
            self.seen
                .extend_from_slice(buf.get(..n.min(room)).unwrap_or_default());
            Ok(n)
        }
    }

    impl Write for Tee {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sock.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.sock.flush()
        }
    }

    /// The first TLS record of `bytes` (5-byte header plus its length), if complete.
    pub(crate) fn first_record(bytes: &[u8]) -> Option<&[u8]> {
        let len = usize::from(u16::from_be_bytes([*bytes.get(3)?, *bytes.get(4)?]));
        bytes.get(..5 + len)
    }

    /// What one side reported, from `NegotiatedSecurity` (or the refusal).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct Side {
        pub(crate) passed: bool,
        pub(crate) kx_group: u16,
        pub(crate) pq_key_establishment: bool,
        pub(crate) pq_peer_authentication: bool,
        /// Client only: whether the `kms-mtls-v1` check refused the same session.
        pub(crate) kms_refused: bool,
        pub(crate) hello: bool,
    }

    fn line(role: &str, conn: usize, offer: &str, n: &NegotiatedSecurity, extra: &str) -> String {
        format!(
            "{{\"role\":\"{role}\",\"conn\":{conn},\"offered\":\"{offer}\",\"outcome\":\"pass\",\"profile\":\"{}\",\"tls_version\":\"0x{:04x}\",\"cipher_suite\":\"0x{:04x}\",\"kx_group\":\"0x{:04x}\",\"pq_key_establishment\":{},\"peer_auth_alg\":\"{:?}\",\"pq_peer_authentication\":{},\"resumed\":{}{extra}}}",
            n.profile.name(),
            n.tls_version,
            n.cipher_suite,
            n.kx_group,
            n.pq_key_establishment,
            n.peer_auth_alg,
            n.pq_peer_authentication,
            n.resumed
        )
    }

    fn refused(role: &str, conn: usize, offer: &str, err: &str) -> (String, Side) {
        (
            format!(
                "{{\"role\":\"{role}\",\"conn\":{conn},\"offered\":\"{offer}\",\"outcome\":\"refused\",\"error\":\"{}\"}}",
                err.replace(['"', '\\', '\n'], "'")
            ),
            Side {
                passed: false,
                kx_group: 0,
                pq_key_establishment: false,
                pq_peer_authentication: false,
                kms_refused: false,
                hello: false,
            },
        )
    }

    fn serve(listener: &TcpListener, cfg: &Arc<ServerConfig>, conn: usize) -> R<(String, Side)> {
        let offer = OFFERS.get(conn).copied().unwrap_or("?");
        let (tcp, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        tcp.set_write_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        let mut s = StreamOwned::new(ServerConnection::new(Arc::clone(cfg)).map_err(e2s)?, tcp);
        while s.conn.is_handshaking() {
            if let Err(e) = s.conn.complete_io(&mut s.sock) {
                return Ok(refused("server", conn, offer, &e.to_string()));
            }
        }
        // SEAM-13 INV-ID-29: the server reports what it negotiated, key establishment apart from peer authentication.
        let n = match verify_negotiated(&s.conn, TlsProfile::MgmtTlsV1) {
            Ok(n) => n,
            Err(e) => return Ok(refused("server", conn, offer, &e.to_string())),
        };
        let mut buf = [0u8; 13];
        s.read_exact(&mut buf)
            .map_err(|e| format!("read HELLO: {e}"))?;
        s.write_all(&buf).map_err(|e| format!("echo: {e}"))?;
        s.flush().map_err(e2s)?;
        s.conn.send_close_notify();
        let _ = s.conn.complete_io(&mut s.sock);
        let hello = &buf == HELLO;
        Ok((
            line("server", conn, offer, &n, &format!(",\"hello\":{hello}")),
            Side {
                passed: true,
                kx_group: n.kx_group,
                pq_key_establishment: n.pq_key_establishment,
                pq_peer_authentication: n.pq_peer_authentication,
                kms_refused: false,
                hello,
            },
        ))
    }

    fn connect(port: u16, cfg: &Arc<ClientConfig>, conn: usize, offer: &str) -> R<(String, Side)> {
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let sock = TcpStream::connect_timeout(&addr.into(), IO_TIMEOUT)
            .map_err(|e| format!("connect: {e}"))?;
        sock.set_read_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        sock.set_write_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        let name = ServerName::try_from(SERVER_NAME).map_err(e2s)?;
        let c = ClientConnection::new(Arc::clone(cfg), name).map_err(e2s)?;
        let mut s = StreamOwned::new(
            c,
            Tee {
                sock,
                seen: Vec::new(),
            },
        );
        while s.conn.is_handshaking() {
            if let Err(e) = s.conn.complete_io(&mut s.sock) {
                return Ok(refused("client", conn, offer, &e.to_string()));
            }
        }
        let n = match verify_negotiated(&s.conn, TlsProfile::MgmtTlsV1) {
            Ok(n) => n,
            Err(e) => return Ok(refused("client", conn, offer, &e.to_string())),
        };
        // The same session against the profile that requires hybrid: a classical session must fail it.
        let kms = verify_negotiated(&s.conn, TlsProfile::KmsMtlsV1);
        let kms_refused = kms.is_err();
        let server_hello = first_record(&s.sock.seen)
            .map(super::hex)
            .unwrap_or_default();
        s.write_all(HELLO).map_err(|e| format!("send HELLO: {e}"))?;
        let mut buf = [0u8; 13];
        s.read_exact(&mut buf)
            .map_err(|e| format!("read echo: {e}"))?;
        let hello = &buf == HELLO;
        let check = match kms {
            Ok(_) => "pass".to_owned(),
            Err(e) => format!("refused: {}", e.to_string().replace(['"', '\\', '\n'], "'")),
        };
        Ok((
            line(
                "client",
                conn,
                offer,
                &n,
                &format!(
                    ",\"kms_mtls_v1_check\":\"{check}\",\"hello\":{hello},\"server_first_record\":\"{server_hello}\""
                ),
            ),
            Side {
                passed: true,
                kx_group: n.kx_group,
                pq_key_establishment: n.pq_key_establishment,
                pq_peer_authentication: n.pq_peer_authentication,
                kms_refused,
                hello,
            },
        ))
    }

    /// The expectation over the three connections, in [`OFFERS`] order (module doc).
    pub(crate) fn judge(clients: &[Side], servers: &[Side]) -> bool {
        let want: [(u16, bool); 3] = [(0x11ec, true), (0x001d, false), (0x0017, false)];
        clients.len() == want.len()
            && servers.len() == want.len()
            && want
                .iter()
                .zip(clients.iter().zip(servers))
                .enumerate()
                .all(|(i, (&(group, pq), (c, s)))| {
                    c.passed
                        && s.passed
                        && c.hello
                        && s.hello
                        && c.kx_group == group
                        && s.kx_group == group
                        && c.pq_key_establishment == pq
                        && s.pq_key_establishment == pq
                        && !c.pq_peer_authentication
                        && !s.pq_peer_authentication
                        && (i == 0 || c.kms_refused)
                })
    }

    /// Serves and runs the three connections on `listener` (bound to 127.0.0.1). Returns the lines in connection order
    /// (client, then server) and the verdict.
    pub(crate) fn run(listener: TcpListener) -> R<(Vec<String>, bool)> {
        let port = listener.local_addr().map_err(e2s)?.port();
        let pki = test_pki(PKI_LABEL)?;
        let scfg = Arc::new(server_config(&pki)?);
        let server = std::thread::spawn(move || -> R<Vec<(String, Side)>> {
            (0..OFFERS.len())
                .map(|i| serve(&listener, &scfg, i))
                .collect()
        });
        let mut clients = Vec::new();
        for (i, offer) in OFFERS.iter().enumerate() {
            let cfg = Arc::new(client_config(&pki, offer)?);
            clients.push(connect(port, &cfg, i, offer)?);
        }
        let servers = server
            .join()
            .map_err(|_| "server thread panicked".to_owned())??;
        let ok = judge(
            &clients.iter().map(|(_, s)| s.clone()).collect::<Vec<_>>(),
            &servers.iter().map(|(_, s)| s.clone()).collect::<Vec<_>>(),
        );
        let mut lines = Vec::new();
        for ((cl, _), (sl, _)) in clients.into_iter().zip(servers) {
            lines.push(cl);
            lines.push(sl);
        }
        Ok((lines, ok))
    }

    pub(crate) fn main(args: Vec<String>) -> ExitCode {
        let go = || -> R<bool> {
            let port = parse_port(&args)?;
            let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
                .map_err(|e| format!("NO DATA: bind 127.0.0.1:{port}: {e}"))?;
            println!(
                "{{\"role\":\"server\",\"kind\":\"MgmtGroupSet\",\"listening\":\"127.0.0.1:{port}\",\"accept\":{}}}",
                OFFERS.len()
            );
            let (lines, ok) = run(listener)?;
            lines.iter().for_each(|l| println!("{l}"));
            println!(
                "{{\"role\":\"summary\",\"ct\":\"CT-ID-27\",\"connections\":{},\"expectation_met\":{ok}}}",
                OFFERS.len()
            );
            Ok(ok)
        };
        match go() {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(e) => {
                eprintln!("crypto-probe negotiated-report: {e}");
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// An independent ServerHello reader (RFC 8446 §4.1.3, §4.2.8): the `key_share` group of the first record.
        fn server_hello_group(rec: &[u8]) -> Option<u16> {
            if *rec.first()? != 0x16 || *rec.get(5)? != 0x02 {
                return None;
            }
            let mut i = 5 + 4 + 2 + 32; // record header, handshake header, legacy_version, random
            let sid = usize::from(*rec.get(i)?);
            i += 1 + sid + 2 + 1; // session id, cipher_suite, legacy_compression_method
            let ext_end = i + 2 + usize::from(u16::from_be_bytes([*rec.get(i)?, *rec.get(i + 1)?]));
            i += 2;
            while i + 4 <= ext_end {
                let ty = u16::from_be_bytes([*rec.get(i)?, *rec.get(i + 1)?]);
                let len = usize::from(u16::from_be_bytes([*rec.get(i + 2)?, *rec.get(i + 3)?]));
                if ty == 0x0033 {
                    return Some(u16::from_be_bytes([*rec.get(i + 4)?, *rec.get(i + 5)?]));
                }
                i += 4 + len;
            }
            None
        }

        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
                .collect()
        }

        fn field<'a>(line: &'a str, key: &str) -> &'a str {
            let at = line.find(&format!("\"{key}\":")).expect(key) + key.len() + 3;
            let rest = &line[at..];
            let rest = rest.strip_prefix('"').unwrap_or(rest);
            &rest[..rest.find(['"', ',', '}']).expect("end")]
        }

        /// CT-ID-27 classical half over real loopback TCP: the expectation holds, and the group each client reports
        /// equals the `key_share` group in the ServerHello it received, read by the parser above (not rustls).
        #[test]
        fn ct_id_27_negotiated_report_loopback() {
            let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind");
            let (lines, ok) = run(l).expect("run");
            assert!(ok, "{lines:#?}");
            assert_eq!(lines.len(), 6);
            for (i, want) in ["0x11ec", "0x001d", "0x0017"].iter().enumerate() {
                let (c, s) = (&lines[2 * i], &lines[2 * i + 1]);
                assert_eq!(field(c, "kx_group"), *want, "{c}");
                assert_eq!(field(s, "kx_group"), *want, "{s}");
                assert_eq!(field(c, "profile"), "mgmt-tls-v1");
                let rec = unhex(field(c, "server_first_record"));
                let wire = server_hello_group(&rec).expect("ServerHello key_share");
                assert_eq!(format!("0x{wire:04x}"), *want, "wire vs report, conn {i}");
                assert_eq!(
                    field(c, "pq_key_establishment"),
                    if i == 0 { "true" } else { "false" }
                );
                if i > 0 {
                    assert!(field(c, "kms_mtls_v1_check").starts_with("refused"), "{c}");
                }
            }
        }

        /// The verdict is falsifiable: a classical connection reported as PQ, a refused KMS check that did not
        /// happen, or sides that disagree each fail it.
        #[test]
        fn ct_id_27_judge_refuses_wrong_reports() {
            let side = |g: u16, pq: bool, kms: bool| Side {
                passed: true,
                kx_group: g,
                pq_key_establishment: pq,
                pq_peer_authentication: false,
                kms_refused: kms,
                hello: true,
            };
            let good_c = vec![
                side(0x11ec, true, false),
                side(0x1d, false, true),
                side(0x17, false, true),
            ];
            let good_s = vec![
                side(0x11ec, true, false),
                side(0x1d, false, false),
                side(0x17, false, false),
            ];
            assert!(judge(&good_c, &good_s));
            let mut c = good_c.clone();
            c[1].pq_key_establishment = true;
            assert!(!judge(&c, &good_s), "classical reported as PQ");
            let mut c = good_c.clone();
            c[2].kms_refused = false;
            assert!(
                !judge(&c, &good_s),
                "kms-mtls-v1 accepted a classical session"
            );
            let mut s = good_s.clone();
            s[1].kx_group = 0x17;
            assert!(!judge(&good_c, &s), "sides disagree");
            let mut c = good_c.clone();
            c[0].pq_peer_authentication = true;
            assert!(!judge(&c, &good_s), "ECDSA reported as PQ authentication");
            assert!(!judge(&good_c[..2], &good_s[..2]), "a missing connection");
        }
    }
}

/// The `--audit-out` emitter of `tls-server` (WP-M0-10 / CT-KMS-15 / EX-M0-11; XO ruling of 8 November 2026): one
/// SEAM-18 `kms.downgrade.rejected` event per handshake the KMS server refused, as SEAM-22 §3.16's post-handshake check
/// row and SEAM-15 §3.12.2 require of the server side.
///
/// **Feasibility-level evidence only.** Each event is one JSON line in an append-only file, not an A1 audit record
/// committed in the same K1 quorum entry (`AuditOnly`) that SEAM-22 §3.16 and §3.23 require, and nothing here is a
/// kernel `AuditAdmission`, a sealed `AuditBatch` or an `AuditRef`. The product emitter stays owed with
/// `services/nv-stx-kms` (DEV-3, WP-D3-14).
///
/// - Refused handshake: a rustls `Error::PeerIncompatible` of `NoKxGroupsInCommon`, `NoCipherSuitesInCommon`,
///   `SupportedVersionsExtensionRequired` or `Tls12NotOfferedOrEnabled` from the handshake, or
///   `TlsProfileError::Downgrade` (`ID_PROFILE_DOWNGRADE`) from `verify_negotiated`. Any other failure (a bad
///   certificate, a reset, a timeout) writes no line.
/// - Line: `{"kind":"kms.downgrade.rejected","kind_code":262145,"cause":"<cause>","envelope_b64":"<base64>"}`, the
///   envelope one `nvstx.audit.v1` event built with `nv_stx_telemetry::audit::encode`. The kind's code and name come
///   only from the registry (`schemas/telemetry/audit-kinds.v1.toml` through the generated
///   `nv_stx_telemetry::audit::kinds::KMS_DOWNGRADE_REJECTED`), never a literal here.
/// - Envelope (the golden `kind-kms-downgrade-rejected` of `tools/fixture-ref/telemetry/audit_ref.py` has the same
///   shape): stream K1 at system scope (no namespace is known before HELLO); source live, service `SERVICE`
///   (`kms-feasibility`), on a **public placeholder** `NodeId` derived from a fixed label (this probe has no admitted
///   node identity); actor System `SERVICE`; target system scope; action `ACTION_HANDSHAKE` (1); outcome denied
///   `ID_PROFILE_DOWNGRADE`; clock unqualified;
///   RuntimeObserved; production; no request ID (no frame was read) and no `details` member (SEAM-22's
///   `KmsDowngradeRejected` is owed). The event ID is 16 random bytes from the OS CSPRNG (an example holds no
///   `AuditEventId` mint grant).
/// - File: opened append-only (`O_APPEND`), created mode 0600; each line is written whole, then `fsync`ed before
///   the server goes on.
pub(crate) mod kms_audit {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    use aws_lc_rs::digest;
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use nv_stx_identity::tls::TlsProfileError;
    use nv_stx_telemetry::audit::kinds::{KMS_DOWNGRADE_REJECTED, KindName};
    use nv_stx_telemetry::audit::proto::{
        self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    use nv_stx_telemetry::audit::{SCHEMA_VERSION, encode};
    use rustls::PeerIncompatible;

    /// The kind, from the registry (SEAM-18 §3.6).
    pub(crate) const KIND: u32 = KMS_DOWNGRADE_REJECTED;
    /// The denial reason: SEAM-13's profile-check code (`TlsProfileError::code`), for both classes of refusal.
    pub(crate) const REASON: &str = "ID_PROFILE_DOWNGRADE";
    /// `action`: the transport handshake. Provisional: SEAM-22 has no KMS action-code table yet, and no nvkms/1 frame
    /// was read, so there is no operation to name. Never 0 (SEAM-18 §3.5).
    pub(crate) const ACTION_HANDSHAKE: u32 = 1;
    /// The source's and the System actor's `service`.
    pub(crate) const SERVICE: &str = "kms-feasibility";
    /// The label of the public placeholder `NodeId` (the first 16 bytes of its SHA-256); it names no admitted node.
    const NODE_LABEL: &[u8] = b"nv-stx/wp-m0-10/kms-feasibility/node/v1";

    /// The audited cause of a handshake error, or `None` for every other failure.
    pub(crate) fn handshake_cause(e: &io::Error) -> Option<&'static str> {
        match e.get_ref()?.downcast_ref::<rustls::Error>()? {
            rustls::Error::PeerIncompatible(p) => match p {
                PeerIncompatible::NoKxGroupsInCommon => Some("NoKxGroupsInCommon"),
                PeerIncompatible::NoCipherSuitesInCommon => Some("NoCipherSuitesInCommon"),
                PeerIncompatible::SupportedVersionsExtensionRequired => {
                    Some("SupportedVersionsExtensionRequired")
                }
                PeerIncompatible::Tls12NotOfferedOrEnabled => Some("Tls12NotOfferedOrEnabled"),
                _ => None,
            },
            _ => None,
        }
    }

    /// The audited cause of a post-handshake profile failure: `ID_PROFILE_DOWNGRADE`.
    pub(crate) fn profile_cause(e: &TlsProfileError) -> Option<&'static str> {
        matches!(e, TlsProfileError::Downgrade(_)).then_some(e.code())
    }

    /// RFC 4648 §4 base64 with padding.
    pub(crate) fn b64(bytes: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for c in bytes.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
                | u32::from(c.get(2).copied().unwrap_or(0));
            for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
                if i <= c.len() {
                    out.push(char::from(A[((n >> shift) & 0x3f) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// The `kms.downgrade.rejected` event, unencoded.
    pub(crate) fn event(event_id: [u8; 16], node: [u8; 16], occurred_unix_ns: i64) -> AuditEvent {
        let system = TelemetryScope {
            kind: proto::ScopeKind::System as i32,
            ..Default::default()
        };
        AuditEvent {
            schema_version: SCHEMA_VERSION,
            event_id: event_id.to_vec(),
            kind_code: KIND,
            stream: Some(proto::AuditStreamRef {
                scope: Some(system.clone()),
                stream_kind: proto::StreamKind::K1 as i32,
                partition: vec![],
            }),
            occurred_unix_ns,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: node.to_vec(),
                    service: SERVICE.into(),
                    boot_epoch: 0,
                    // a node-stream event: the producer is the node, never a console (per SEAM-18 §3.5)
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::System(proto::SystemActor {
                    service: SERVICE.into(),
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(system),
                ..Default::default()
            }),
            action: ACTION_HANDSHAKE,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Denied(proto::Denied {
                    reason: REASON.into(),
                })),
            }),
            claim_class: proto::ClaimClass::RuntimeObserved as i32,
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            ..Default::default()
        }
    }

    /// The append-only JSONL audit file of one `tls-server` run.
    pub(crate) struct AuditOut {
        file: File,
        node: [u8; 16],
        rng: SystemRandom,
    }

    impl AuditOut {
        /// Opens `path` append-only, creating it with mode 0600.
        pub(crate) fn open(path: &Path) -> Result<Self, String> {
            let file = OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("--audit-out {}: {e}", path.display()))?;
            let mut node = [0u8; 16];
            node.copy_from_slice(&digest::digest(&digest::SHA256, NODE_LABEL).as_ref()[..16]);
            Ok(Self {
                file,
                node,
                rng: SystemRandom::new(),
            })
        }

        /// Appends one line for a refused handshake of `cause` and `fsync`s it.
        pub(crate) fn refused(&self, cause: &'static str) -> Result<(), String> {
            let mut id = [0u8; 16];
            self.rng
                .fill(&mut id)
                .map_err(|_| "audit: the CSPRNG gave no event ID".to_string())?;
            if id.iter().all(|b| *b == 0) {
                return Err("audit: the CSPRNG gave an all-zero event ID".into());
            }
            // The probe has no SEAM-06 trusted time source, so `occurred_unix_ns` is the host wall clock and the
            // event's clock is stamped Unqualified; SEAM-18 orders events by stream sequence, never by this value,
            // and nothing decides on it (the nv-stx-testkit SystemClock precedent).
            #[allow(clippy::disallowed_methods)]
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| format!("audit: clock before the epoch: {e}"))?;
            let ns = i64::try_from(now.as_nanos()).map_err(|_| "audit: clock out of range")?;
            let bytes = encode(&event(id, self.node, ns))
                .map_err(|e| format!("audit: envelope refused: {}", e.reason()))?;
            let line = format!(
                "{{\"kind\":\"{}\",\"kind_code\":{KIND},\"cause\":\"{cause}\",\"envelope_b64\":\"{}\"}}\n",
                KindName(KIND),
                b64(&bytes)
            );
            let mut f = &self.file;
            f.write_all(line.as_bytes())
                .map_err(|e| format!("audit: write: {e}"))?;
            f.sync_all().map_err(|e| format!("audit: fsync: {e}"))
        }
    }
}

/// `hpke-seal-fixture`: rustls-sealed HPKE envelopes for the independent reference (SEAM-13 CT-ID-53 part (1)).
/// WP-D0-09 PR 3a: the management credential the Rust issuer produces, for `con_redeem_ref.py --check`.
mod credential_fixture {
    use nv_stx_identity::cert::{
        CredentialRequest, IssueTime, issue_device_mgmt_ca, issue_mgmt_credential,
    };
    use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
    use nv_stx_types::id::{ConsoleId, NodeId};

    use super::hex;

    /// Fixed public inputs (not secrets).
    const ISSUED_AT: u64 = 1_793_000_000;
    const CONSOLE_IDENTITY: &str = "console.example";
    const CONSOLE: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC0];
    const NODE: [u8; 16] = [
        0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40,
        0x07,
    ];
    const BINDING_GENERATION: u64 = 3;

    fn e2s<E: std::fmt::Display>(e: E) -> String {
        e.to_string()
    }

    fn issue(dir: &std::path::Path) -> Result<String, String> {
        let keys = FileKeyStore::create(dir).map_err(e2s)?;
        let mk = keys.generate("mk").map_err(e2s)?;
        let ca_spki = keys.generate("device-mgmt-ca").map_err(e2s)?;
        let console = ConsoleId::from_bytes(CONSOLE).map_err(|e| format!("{e:?}"))?;
        let node = NodeId::from_bytes(NODE).map_err(|e| format!("{e:?}"))?;
        let ca = issue_device_mgmt_ca(&keys, "device-mgmt-ca", &console, IssueTime(ISSUED_AT))
            .map_err(e2s)?;
        let cred = issue_mgmt_credential(
            &keys,
            "device-mgmt-ca",
            &ca,
            &console,
            &CredentialRequest {
                mk_spki: &mk,
                console_identity: CONSOLE_IDENTITY,
                node_id: &node,
                binding_generation: BINDING_GENERATION,
            },
            IssueTime(ISSUED_AT),
        )
        .map_err(e2s)?;
        let [leaf, ca_cert] = cred.chain.as_slice() else {
            return Err("the chain is not [leaf, CA]".into());
        };
        Ok(format!(
            "# SEAM-13 §3.6 management credential issued by nv_stx_identity::cert::issue_mgmt_credential; generated by\n\
             # `crypto-probe mgmt-credential-fixture`. Public certificates and keys only: the keys were created in a\n\
             # temporary key store, which was deleted. Parsed by tools/fixture-ref/con_redeem_ref.py --check.\n\
             console_id {}\nconsole_identity {CONSOLE_IDENTITY}\nnode_id {}\nbinding_generation {BINDING_GENERATION}\n\
             issued_at {ISSUED_AT}\nmk_spki {}\nca_spki {}\nleaf {}\nca {}\n",
            hex(&CONSOLE),
            hex(&NODE),
            hex(&mk),
            hex(&ca_spki),
            hex(leaf.as_ref()),
            hex(ca_cert.as_ref()),
        ))
    }

    pub(crate) fn render() -> Result<String, String> {
        let dir = std::env::temp_dir().join(format!(
            "nvstx-crypto-probe-credential-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let out = issue(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        out
    }
}

mod hpke_fixture {
    use rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256 as SUITE;
    use rustls::crypto::hpke::Hpke;

    use super::hex;

    /// Fixed public inputs (not secrets). The info shape follows SEAM-13 §3.19 rule 3 only by example.
    const INFO: &[u8] = b"nv-stx/ct-id-53/fixture/v1";

    fn e2s<E: std::fmt::Debug>(e: E) -> String {
        format!("{e:?}")
    }

    /// The fixture text: one `[recipient TEST ONLY]` section, three `[single N]` envelopes and one `[context 0]` with
    /// two sequential messages.
    pub(crate) fn render() -> Result<String, String> {
        let (pk, sk) = SUITE.generate_key_pair().map_err(e2s)?;
        let mut out = String::new();
        out.push_str(
            "# rustls 0.23.46 aws_lc_rs::hpke DH_KEM_P256_HKDF_SHA256_AES_256 (KEM 0x0010, KDF 0x0001, AEAD 0x0002),\n\
             # base mode; generated by `crypto-probe hpke-seal-fixture`. The recipient key is TEST ONLY public test\n\
             # material for SEAM-13 CT-ID-53 part (1): never a product key, never used for anything else.\n",
        );
        out.push_str(&format!(
            "[recipient TEST ONLY]\nskR={}\npkR={}\n",
            hex(sk.secret_bytes()),
            hex(&pk.0)
        ));
        for (i, (aad, pt)) in [
            (&b""[..], &b"nv-stx ct-id-53 single 0"[..]),
            (b"ring/cp019-token-root/gen-7", b"nv-stx ct-id-53 single 1"),
            (b"ring/s3-credential-seal/gen-1", &[0x5au8; 64][..]),
        ]
        .into_iter()
        .enumerate()
        {
            let (enc, ct) = SUITE.seal(INFO, aad, pt, &pk).map_err(e2s)?;
            out.push_str(&format!(
                "[single {i}]\ninfo={}\nenc={}\naad={}\npt={}\nct={}\n",
                hex(INFO),
                hex(&enc.0),
                hex(aad),
                hex(pt),
                hex(&ct)
            ));
        }
        let (enc, mut sealer) = SUITE.setup_sealer(INFO, &pk).map_err(e2s)?;
        out.push_str(&format!(
            "[context 0]\ninfo={}\nenc={}\n",
            hex(INFO),
            hex(&enc.0)
        ));
        for seq in 0..2u8 {
            let aad = [b'm', seq];
            let pt = format!("nv-stx ct-id-53 context message {seq}");
            let ct = sealer.seal(&aad, pt.as_bytes()).map_err(e2s)?;
            out.push_str(&format!(
                "aad{seq}={}\npt{seq}={}\nct{seq}={}\n",
                hex(&aad),
                hex(pt.as_bytes()),
                hex(&ct)
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod task3_tests {
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
    use std::sync::Arc;
    use std::thread;

    use super::task3::*;

    fn server(accept: usize) -> (u16, thread::JoinHandle<Vec<String>>) {
        let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = l.local_addr().expect("addr").port();
        let cfg = Arc::new(server_config(&test_pki(PKI_LABEL).expect("pki")).expect("cfg"));
        let h = thread::spawn(move || {
            (0..accept)
                .map(|_| serve_one(&l, &cfg).expect("serve"))
                .collect()
        });
        (port, h)
    }

    fn client(mode: Mode) -> Arc<rustls::ClientConfig> {
        Arc::new(client_config(&test_pki(PKI_LABEL).expect("pki"), mode).expect("cfg"))
    }

    /// CT-KEY-05 PRESERVE: the hybrid profile passes over real TCP; group X25519MLKEM768 (0x11ec), suite 0x1302.
    #[test]
    fn task3_loopback_hybrid_pass() {
        let (port, h) = server(1);
        let (line, early) = connect_once(port, &client(Mode::Hybrid), false).expect("client");
        let s = h.join().expect("join");
        assert!(line.contains("\"outcome\":\"pass\""), "{line}");
        assert!(
            line.contains("\"kx_group\":\"0x11ec\"")
                && line.contains("\"cipher_suite\":\"0x1302\""),
            "{line}"
        );
        assert!(line.contains("\"hello\":true") && !early, "{line}");
        assert!(
            s[0].contains("\"outcome\":\"pass\"") && s[0].contains("\"hello\":true"),
            "{s:?}"
        );
    }

    /// CT-KEY-05 DENY paired with PRESERVE: a classical-only client is refused, then a hybrid client on the same
    /// server passes (F57 bracketing).
    #[test]
    fn task3_classical_client_refused() {
        let (port, h) = server(2);
        let (bad, _) = connect_once(port, &client(Mode::Classical), false).expect("classical");
        let (good, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let s = h.join().expect("join");
        assert!(bad.contains("\"outcome\":\"refused\""), "{bad}");
        assert!(s[0].contains("\"outcome\":\"refused\""), "{s:?}");
        assert!(
            good.contains("\"outcome\":\"pass\"") && s[1].contains("\"outcome\":\"pass\""),
            "{good} {s:?}"
        );
    }

    /// CT-KEY-06: early data is never accepted; the full handshake still completes and echoes.
    #[test]
    fn task3_early_data_not_accepted() {
        let (port, h) = server(2);
        let cfg = client(Mode::EarlyData);
        let (first, _) = connect_once(port, &cfg, false).expect("first");
        let (second, early) = connect_once(port, &cfg, true).expect("second");
        h.join().expect("join");
        assert!(first.contains("\"outcome\":\"pass\""), "{first}");
        assert!(!early, "0-RTT must not be accepted: {second}");
        assert!(
            second.contains("\"outcome\":\"pass\"") && second.contains("\"resumed\":false"),
            "{second}"
        );
    }

    /// Both hosts must derive identical keys from the label; another label or role gives another key.
    #[test]
    fn task3_test_pki_deterministic() {
        let pk = |label: &[u8], role: &str, p384: bool| {
            derive_key(label, role, p384)
                .expect("derive")
                .public_key_raw()
                .to_vec()
        };
        let a = pk(PKI_LABEL, "server", false);
        let b = pk(PKI_LABEL, "server", false);
        let c = pk(PKI_LABEL, "client", false);
        let d = pk(b"another label", "server", false);
        let ca1 = pk(PKI_LABEL, "ca", true);
        let ca2 = pk(PKI_LABEL, "ca", true);
        assert_eq!(a, b);
        assert_eq!(ca1, ca2);
        assert_ne!(a, c);
        assert_ne!(a, d);
        // A leaf from one derivation verifies against a CA certificate from an independent derivation (the two
        // hosts' situation): pass already shown above with separate test_pki() calls for server and client.
    }

    fn server_of(kind: ServerKind, accept: usize) -> (u16, thread::JoinHandle<Vec<String>>) {
        let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = l.local_addr().expect("addr").port();
        let cfg =
            Arc::new(server_config_for(&test_pki(PKI_LABEL).expect("pki"), kind).expect("cfg"));
        let h = thread::spawn(move || {
            (0..accept)
                .map(|_| serve_one(&l, &cfg).expect("serve"))
                .collect()
        });
        (port, h)
    }

    /// The extension types of the ClientHello in `rec` (one TLS record; RFC 8446 §4.1.2), parsed here rather than by
    /// rustls.
    fn hello_extensions(rec: &[u8]) -> Vec<u16> {
        let be = |i: usize| usize::from(u16::from_be_bytes([rec[i], rec[i + 1]]));
        let mut i = 5 + 4 + 2 + 32; // record header, handshake header, legacy_version, random
        i += 1 + usize::from(rec[i]); // session id
        i += 2 + be(i); // cipher suites
        i += 1 + usize::from(rec[i]); // compression methods
        let end = i + 2 + be(i);
        i += 2;
        let mut out = Vec::new();
        while i + 4 <= end {
            out.push(u16::from_be_bytes([rec[i], rec[i + 1]]));
            i += 4 + be(i + 2);
        }
        out
    }

    /// T3.3 (CT-KEY-05) DENY bracketed by PRESERVE: a client offering only TLS_AES_128_GCM_SHA256 is refused, then a
    /// hybrid client on the same server passes.
    #[test]
    fn task3_aes128_client_refused() {
        let (port, h) = server(2);
        let (bad, _) = connect_once(port, &client(Mode::Aes128), false).expect("aes128");
        let (good, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let s = h.join().expect("join");
        assert!(bad.contains("\"outcome\":\"refused\""), "{bad}");
        assert!(s[0].contains("\"outcome\":\"refused\""), "{s:?}");
        assert!(
            good.contains("\"outcome\":\"pass\"") && s[1].contains("\"outcome\":\"pass\""),
            "{good} {s:?}"
        );
    }

    /// T3.4 (CT-KEY-05, client side) DENY: the profile client refuses a server offering only classical groups, with no
    /// application frame (no echo). PRESERVE: the same client passes on the KMS server.
    #[test]
    fn task3_hybrid_client_refuses_classical_server() {
        let (weak, hw) = server_of(ServerKind::Classical, 1);
        let (line, _) = connect_once(weak, &client(Mode::Hybrid), false).expect("client");
        let s = hw.join().expect("join");
        assert!(line.contains("\"outcome\":\"refused\""), "{line}");
        assert!(!line.contains("\"hello\":"), "no application frame: {line}");
        assert!(s[0].contains("\"outcome\":\"refused\""), "{s:?}");
        let (port, h) = server(1);
        let (good, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        h.join().expect("join");
        assert!(good.contains("\"outcome\":\"pass\""), "{good}");
    }

    /// T3.6 (INV-KEY-15) DENY: a TLS 1.2 ClientHello gets a fatal `protocol_version` alert (level 2, description 70).
    /// PRESERVE: a hybrid client on the same server passes afterwards.
    #[test]
    fn task3_tls12_client_hello_gets_protocol_version_alert() {
        let (port, h) = server(2);
        let (line, alert) = tls12_probe(port).expect("tls12");
        let (good, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let s = h.join().expect("join");
        assert_eq!(alert, Some(70), "{line}");
        assert!(line.contains("\"alert_level\":2"), "{line}");
        assert!(s[0].contains("\"outcome\":\"refused\""), "{s:?}");
        assert!(good.contains("\"outcome\":\"pass\""), "{good}");
    }

    /// T3.5 (CT-KEY-06): 0-RTT really offered (a ticket from the non-KMS ticket server) is not accepted by the KMS
    /// server, which does not resume either; the full handshake passes. Control: the ticket server itself accepts the
    /// same offer, so the probe can see an acceptance when one happens.
    #[test]
    fn task3_early_data_with_a_foreign_ticket_is_not_accepted() {
        let (tp, th) = server_of(ServerKind::Ticket, 1);
        let (port, h) = server(1);
        let (lines, ok) = early_data_foreign(port, tp).expect("run");
        th.join().expect("join");
        h.join().expect("join");
        assert!(ok, "{lines:?}");
        assert!(
            lines[1].contains("\"early_data_offered\":true")
                && lines[1].contains("\"early_data_accepted\":false"),
            "0-RTT must be offered and refused: {lines:?}"
        );

        let (tp, th) = server_of(ServerKind::Ticket, 2);
        let cfg = client(Mode::EarlyData);
        connect_once(tp, &cfg, false).expect("first");
        let (control, accepted) = connect_once(tp, &cfg, true).expect("second");
        th.join().expect("join");
        assert!(
            accepted && control.contains("\"resumed\":true"),
            "{control}"
        );
    }

    /// T3.5's verdict fails when 0-RTT was never offered: with the KMS server in the ticket server's place the client
    /// holds no ticket, offers nothing, and every handshake passes, yet the expectation is not met.
    #[test]
    fn task3_early_data_never_offered_is_not_a_pass() {
        let (tp, th) = server(1);
        let (port, h) = server(1);
        let (lines, ok) = early_data_foreign(port, tp).expect("run");
        th.join().expect("join");
        h.join().expect("join");
        assert!(
            lines.iter().all(|l| l.contains("\"outcome\":\"pass\"")),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("\"early_data_offered\":false"),
            "{lines:?}"
        );
        assert!(
            !ok,
            "a run that never offered 0-RTT must not pass: {lines:?}"
        );
    }

    /// T3.7 (CT-KEY-06; INV-KEY-16): holding the ticket server's tickets, the product client config never resumes or
    /// offers early data, from the same instance (scope A) or a fresh one (scope B). Wire DENY: its next ClientHello
    /// carries no pre_shared_key (41) or early_data (42) extension. Control: a test config with resumption on carries
    /// both after the same exchange.
    #[test]
    fn task3_product_client_never_resumes() {
        let (tp, th) = server_of(ServerKind::Ticket, 3);
        let (lines, ok) = resumption(tp).expect("run");
        th.join().expect("join");
        assert!(ok, "{lines:?}");

        let (tp, th) = server_of(ServerKind::Ticket, 2);
        let product = client(Mode::Hybrid);
        let test = client(Mode::EarlyData);
        connect_once(tp, &product, false).expect("product");
        connect_once(tp, &test, false).expect("test");
        th.join().expect("join");
        let p = hello_extensions(&super::first_record((*product).clone()).expect("record"));
        let t = hello_extensions(&super::first_record((*test).clone()).expect("record"));
        assert!(!p.contains(&41) && !p.contains(&42), "product: {p:?}");
        assert!(p.contains(&51), "key_share present: {p:?}");
        assert!(t.contains(&41) && t.contains(&42), "control: {t:?}");
    }

    /// The hand-built TLS 1.2 ClientHello is a well-formed record: lengths agree, no supported_versions extension.
    #[test]
    fn task3_tls12_client_hello_is_well_formed() {
        let r = tls12_client_hello();
        assert_eq!(r[0], 0x16);
        assert_eq!(usize::from(u16::from_be_bytes([r[3], r[4]])), r.len() - 5);
        assert_eq!(r[5], 0x01);
        let ext = hello_extensions(&r);
        assert_eq!(ext, vec![10, 11, 13]);
        assert!(!ext.contains(&43));
    }

    /// Only an explicit port on 127.0.0.1 is accepted.
    #[test]
    fn task3_bind_loopback_only() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_port(&s(&["--port", "7499"])), Ok(7499));
        assert!(parse_port(&s(&["--port", "0"])).is_err());
        assert!(parse_port(&s(&["--port", "7499", "--bind", "0.0.0.0"])).is_err());
        assert!(parse_port(&s(&[])).is_err());
    }

    // ---- `--audit-out`: feasibility-level `kms.downgrade.rejected` (WP-M0-10 / CT-KMS-15 / EX-M0-11) ----

    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use nv_stx_identity::tls::{DowngradeDetail, TlsProfileError};
    use nv_stx_telemetry::audit::kinds::KMS_DOWNGRADE_REJECTED;
    use nv_stx_telemetry::audit::proto::{StreamKind, audit_outcome::Outcome};
    use nv_stx_telemetry::audit::{DecodedAuditEvent, decode};

    use super::kms_audit::{self, AuditOut};

    /// The kind code nv-stx3 confirmed for the row (8 November 2026), written here as a literal so a registry edit
    /// that renumbers the kind turns these tests red.
    const CONFIRMED_CODE: u32 = 0x0004_0001;

    /// A fresh audit-file path for one test (the test removes it); a leftover from an earlier run is removed first,
    /// so a line counted is always this run's.
    fn audit_path(test: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "crypto-probe-kms-audit-{test}-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    /// A KMS server (the product `kms_server_config`) serving `accept` connections with `--audit-out path`.
    fn audited_server(accept: usize, path: &Path) -> (u16, thread::JoinHandle<Vec<String>>) {
        let out = AuditOut::open(path).expect("audit-out");
        let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = l.local_addr().expect("addr").port();
        let cfg = Arc::new(server_config(&test_pki(PKI_LABEL).expect("pki")).expect("cfg"));
        let h = thread::spawn(move || {
            (0..accept)
                .map(|_| serve_one_audited(&l, &cfg, Some(&out)).expect("serve"))
                .collect()
        });
        (port, h)
    }

    /// RFC 4648 §4 base64 decoding, written apart from the emitter's encoder.
    fn unb64(s: &str) -> Vec<u8> {
        let val = |c: u8| -> u32 {
            match c {
                b'A'..=b'Z' => u32::from(c - b'A'),
                b'a'..=b'z' => u32::from(c - b'a') + 26,
                b'0'..=b'9' => u32::from(c - b'0') + 52,
                b'+' => 62,
                b'/' => 63,
                _ => panic!("not base64: {c:#x}"),
            }
        };
        assert_eq!(s.len() % 4, 0, "padded base64: {s}");
        let mut out = Vec::new();
        for q in s.as_bytes().chunks(4) {
            let pad = q.iter().filter(|c| **c == b'=').count();
            let n = q.iter().take(4 - pad).fold(0u32, |n, c| (n << 6) | val(*c)) << (6 * pad);
            out.extend(&n.to_be_bytes()[1..4 - pad]);
        }
        out
    }

    /// The audit file's lines: each one JSON object (serde_json) with exactly the four fields, whose envelope the
    /// SEAM-18 codec accepts.
    fn audit_lines(path: &Path) -> Vec<(serde_json::Value, DecodedAuditEvent)> {
        let text = std::fs::read_to_string(path).expect("read audit file");
        assert!(text.is_empty() || text.ends_with('\n'), "{text}");
        text.lines()
            .map(|l| {
                let v: serde_json::Value =
                    serde_json::from_str(l).expect("one JSON object per line");
                let o = v.as_object().expect("object");
                let mut keys: Vec<&str> = o.keys().map(String::as_str).collect();
                keys.sort_unstable();
                assert_eq!(keys, ["cause", "envelope_b64", "kind", "kind_code"], "{l}");
                let bytes = unb64(v["envelope_b64"].as_str().expect("envelope_b64"));
                let d =
                    decode(&bytes).unwrap_or_else(|e| panic!("envelope refused: {}", e.reason()));
                assert_eq!(d.bytes(), bytes.as_slice());
                (v, d)
            })
            .collect()
    }

    /// One audit line of `cause`: the registry kind (its confirmed code), the K1 stream, action 1, denied
    /// `ID_PROFILE_DOWNGRADE`, and no details member (owed).
    fn assert_line(v: &serde_json::Value, d: &DecodedAuditEvent, cause: &str) {
        assert_eq!(v["kind"], "kms.downgrade.rejected", "{v}");
        assert_eq!(v["kind_code"], u64::from(CONFIRMED_CODE), "{v}");
        assert_eq!(v["cause"], cause, "{v}");
        let ev = d.event();
        assert_eq!(ev.kind_code, KMS_DOWNGRADE_REJECTED);
        assert_eq!(ev.kind_code, CONFIRMED_CODE);
        assert_eq!(d.kind().to_string(), "kms.downgrade.rejected");
        assert_eq!(
            ev.stream.as_ref().map(|s| s.stream_kind),
            Some(StreamKind::K1 as i32)
        );
        assert_eq!(ev.action, kms_audit::ACTION_HANDSHAKE);
        assert_ne!(ev.action, 0);
        match ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()) {
            Some(Outcome::Denied(x)) => assert_eq!(x.reason, "ID_PROFILE_DOWNGRADE"),
            other => panic!("not denied: {other:?}"),
        }
        assert!(ev.details.is_none(), "details are owed");
    }

    /// The base64 encoder against the RFC 4648 §10 test vectors, and the test decoder against the encoder.
    #[test]
    fn kms_audit_base64_rfc4648_vectors() {
        for (raw, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(kms_audit::b64(raw.as_bytes()), enc);
            assert_eq!(unb64(enc), raw.as_bytes());
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(unb64(&kms_audit::b64(&all)), all);
    }

    /// The audited causes: the four rustls `PeerIncompatible` refusals and `ID_PROFILE_DOWNGRADE` (the
    /// post-handshake check, which the product server config cannot reach on loopback, so it is shown here); any
    /// other rustls error, and an I/O error with no rustls error inside, is not audited.
    #[test]
    fn kms_audit_causes_are_the_refusals_only() {
        use rustls::{CertificateError, PeerIncompatible as P};
        let io = |e: rustls::Error| std::io::Error::new(std::io::ErrorKind::InvalidData, e);
        for (p, want) in [
            (P::NoKxGroupsInCommon, "NoKxGroupsInCommon"),
            (P::NoCipherSuitesInCommon, "NoCipherSuitesInCommon"),
            (
                P::SupportedVersionsExtensionRequired,
                "SupportedVersionsExtensionRequired",
            ),
            (P::Tls12NotOfferedOrEnabled, "Tls12NotOfferedOrEnabled"),
        ] {
            assert_eq!(
                kms_audit::handshake_cause(&io(rustls::Error::PeerIncompatible(p))),
                Some(want)
            );
        }
        assert_eq!(
            kms_audit::handshake_cause(&io(rustls::Error::PeerIncompatible(
                P::NullCompressionRequired
            ))),
            None
        );
        assert_eq!(
            kms_audit::handshake_cause(&io(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))),
            None
        );
        assert_eq!(
            kms_audit::handshake_cause(&std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
            None
        );
        let downgrade = TlsProfileError::Downgrade(DowngradeDetail::Incomplete);
        assert_eq!(kms_audit::REASON, downgrade.code());
        assert_eq!(
            kms_audit::profile_cause(&downgrade),
            Some("ID_PROFILE_DOWNGRADE")
        );
    }

    /// CT-KMS-15 DENY bracketed by PRESERVE: on one audited KMS server, a hybrid client passes, an X25519-only client
    /// is refused, and a hybrid client passes again. Exactly one line is written, for the refusal
    /// (`NoKxGroupsInCommon`), and its envelope decodes to the new kind.
    #[test]
    fn kms_audit_classical_client_refused_writes_one_line() {
        let path = audit_path("classical");
        let (port, h) = audited_server(3, &path);
        let (before, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let (bad, _) = connect_once(port, &client(Mode::Classical), false).expect("classical");
        let (after, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let s = h.join().expect("join");
        let lines = audit_lines(&path);
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        std::fs::remove_file(&path).expect("remove");
        assert!(before.contains("\"outcome\":\"pass\"") && s[0].contains("\"outcome\":\"pass\""));
        assert!(
            bad.contains("\"outcome\":\"refused\"") && s[1].contains("\"outcome\":\"refused\"")
        );
        assert!(after.contains("\"outcome\":\"pass\"") && s[2].contains("\"outcome\":\"pass\""));
        assert_eq!(mode, 0o600);
        assert_eq!(lines.len(), 1, "exactly one line: {lines:?}");
        assert_line(&lines[0].0, &lines[0].1, "NoKxGroupsInCommon");
    }

    /// CT-KMS-15 DENY bracketed by PRESERVE: a raw TLS 1.2 ClientHello (no `supported_versions`) is refused with a
    /// `protocol_version` alert between two passing hybrid handshakes, and writes exactly one line
    /// (`SupportedVersionsExtensionRequired`).
    #[test]
    fn kms_audit_tls12_client_hello_refused_writes_one_line() {
        let path = audit_path("tls12");
        let (port, h) = audited_server(3, &path);
        let (before, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let (line, alert) = tls12_probe(port).expect("tls12");
        let (after, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let s = h.join().expect("join");
        let lines = audit_lines(&path);
        std::fs::remove_file(&path).expect("remove");
        assert!(before.contains("\"outcome\":\"pass\"") && s[0].contains("\"outcome\":\"pass\""));
        assert_eq!(alert, Some(70), "{line}");
        assert!(s[1].contains("\"outcome\":\"refused\""), "{s:?}");
        assert!(after.contains("\"outcome\":\"pass\"") && s[2].contains("\"outcome\":\"pass\""));
        assert_eq!(lines.len(), 1, "exactly one line: {lines:?}");
        assert_line(
            &lines[0].0,
            &lines[0].1,
            "SupportedVersionsExtensionRequired",
        );
    }

    /// ALLOW: hybrid `kms_client_config` clients pass on the audited server and write no line; the file exists,
    /// empty, with mode 0600.
    #[test]
    fn kms_audit_hybrid_client_passes_and_writes_nothing() {
        let path = audit_path("hybrid");
        let (port, h) = audited_server(2, &path);
        let (a, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let (b, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let s = h.join().expect("join");
        let lines = audit_lines(&path);
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        std::fs::remove_file(&path).expect("remove");
        assert!(
            a.contains("\"outcome\":\"pass\"") && a.contains("\"hello\":true"),
            "{a}"
        );
        assert!(b.contains("\"outcome\":\"pass\""), "{b}");
        assert!(
            s.iter().all(|l| l.contains("\"outcome\":\"pass\"")),
            "{s:?}"
        );
        assert_eq!(mode, 0o600);
        assert!(lines.is_empty(), "{lines:?}");
    }

    /// Failures that are not a downgrade write no line: a client that does not trust the server's certificate (a
    /// foreign test PKI) and a connection closed before its ClientHello, each between passing hybrid handshakes.
    #[test]
    fn kms_audit_other_failures_write_nothing() {
        let path = audit_path("other");
        let (port, h) = audited_server(4, &path);
        let (before, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let foreign = Arc::new(
            client_config(&test_pki(b"another label").expect("pki"), Mode::Hybrid).expect("cfg"),
        );
        let (bad_cert, _) = connect_once(port, &foreign, false).expect("foreign");
        drop(
            std::net::TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
                .expect("connect"),
        );
        let (after, _) = connect_once(port, &client(Mode::Hybrid), false).expect("hybrid");
        let s = h.join().expect("join");
        let lines = audit_lines(&path);
        std::fs::remove_file(&path).expect("remove");
        assert!(before.contains("\"outcome\":\"pass\"") && s[0].contains("\"outcome\":\"pass\""));
        assert!(bad_cert.contains("\"outcome\":\"refused\""), "{bad_cert}");
        assert!(
            s[1].contains("\"outcome\":\"refused\"") && s[2].contains("\"outcome\":\"refused\"")
        );
        assert!(after.contains("\"outcome\":\"pass\"") && s[3].contains("\"outcome\":\"pass\""));
        assert!(lines.is_empty(), "{lines:?}");
    }
}
