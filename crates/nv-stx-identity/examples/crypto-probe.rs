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
                "crypto-probe: unknown subcommand {other:?} (kat | client-hello | client-hello-classical | tls-server | tls-client | hpke-seal-fixture | mgmt-credential-fixture)"
            );
            ExitCode::from(2)
        }
    }
}

/// WP-M0-10 task 3: `kms-mtls-v1` between an aarch64 card build and an x86_64 workstation build (CT-KEY-05,
/// CT-KEY-06, CT-KEY-35 wire capture, CT-ID-27, CT-ID-28).
///
/// - `tls-server --port P [--accept N]`: listens on **127.0.0.1:P only** (port 1-65535; no wildcard or other address),
///   serves N connections with `kms_server_config`, prints one JSON line per connection.
/// - `tls-client --port P [--classical | --early-data]`: connects to 127.0.0.1:P (the SSH forward's local end).
///   Default: hybrid client, must pass. `--classical`: X25519-only test client, must be refused. `--early-data`: tries
///   0-RTT on a second connection, which must not be accepted (no tickets, `max_early_data_size = 0`).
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
    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    };

    pub(crate) const PKI_LABEL: &[u8] = b"nv-stx/wp-m0-10/task3/test-pki/v1";
    const SERVER_NAME: &str = "kms.test";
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

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum Mode {
        Hybrid,
        Classical,
        EarlyData,
    }

    pub(crate) fn client_config(p: &Pki, mode: Mode) -> R<ClientConfig> {
        let (chain, key) = (p.client.0.clone(), p.client.1.clone_key());
        match mode {
            Mode::Hybrid => kms_client_config(Arc::clone(&p.roots), chain, key).map_err(e2s),
            Mode::Classical => {
                // Test-only classical client (never a product configuration): must be refused.
                let provider = CryptoProvider {
                    kx_groups: vec![rustls_aws_lc::kx_group::X25519],
                    ..kms_crypto_provider()
                };
                ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(e2s)?
                    .with_root_certificates(Arc::clone(&p.roots))
                    .with_client_auth_cert(chain, key)
                    .map_err(e2s)
            }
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
    pub(crate) fn serve_one(listener: &TcpListener, cfg: &Arc<ServerConfig>) -> R<String> {
        let (tcp, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        tcp.set_write_timeout(Some(IO_TIMEOUT)).map_err(e2s)?;
        let conn = ServerConnection::new(Arc::clone(cfg)).map_err(e2s)?;
        let mut s = StreamOwned::new(conn, tcp);
        while s.conn.is_handshaking() {
            if let Err(e) = s.conn.complete_io(&mut s.sock) {
                return Ok(json_refused("server", &e.to_string()));
            }
        }
        // SEAM-13 INV-ID-30: the server checks the negotiated profile before any application data.
        let n = match verify_negotiated(&s.conn, TlsProfile::KmsMtlsV1) {
            Ok(n) => n,
            Err(e) => return Ok(json_refused("server", &e.to_string())),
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
        // Offer 0-RTT when asked; whether rustls even has a ticket to offer it with is part of what is tested.
        if try_early && let Some(mut ed) = conn.early_data() {
            let _ = ed.write(HELLO);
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
            ",\"hello\":{},\"early_data_accepted\":{early}",
            &buf == HELLO
        );
        Ok((json_ok("client", &n, &extra), early))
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
            let cfg = Arc::new(server_config(&test_pki(PKI_LABEL)?)?);
            let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
                .map_err(|e| format!("NO DATA: bind 127.0.0.1:{port}: {e}"))?;
            println!(
                "{{\"role\":\"server\",\"listening\":\"127.0.0.1:{port}\",\"accept\":{accept}}}"
            );
            for _ in 0..accept {
                println!("{}", serve_one(&listener, &cfg)?);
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

    /// Exit 0 only when the mode's expectation holds: hybrid passes, classical is refused, early data is never
    /// accepted (and the full handshake still passes).
    pub(crate) fn client_main(args: Vec<String>) -> ExitCode {
        let run = || -> R<bool> {
            let port = parse_port(&args)?;
            let mode = if args.iter().any(|a| a == "--classical") {
                Mode::Classical
            } else if args.iter().any(|a| a == "--early-data") {
                Mode::EarlyData
            } else {
                Mode::Hybrid
            };
            let cfg = Arc::new(client_config(&test_pki(PKI_LABEL)?, mode)?);
            let ok = match mode {
                Mode::Hybrid => {
                    let (line, _) = connect_once(port, &cfg, false)?;
                    println!("{line}");
                    line.contains("\"outcome\":\"pass\"") && line.contains("\"hello\":true")
                }
                Mode::Classical => {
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
            println!("{{\"role\":\"client\",\"mode\":\"{mode:?}\",\"expectation_met\":{ok}}}");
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

    /// Only an explicit port on 127.0.0.1 is accepted.
    #[test]
    fn task3_bind_loopback_only() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_port(&s(&["--port", "7499"])), Ok(7499));
        assert!(parse_port(&s(&["--port", "0"])).is_err());
        assert!(parse_port(&s(&["--port", "7499", "--bind", "0.0.0.0"])).is_err());
        assert!(parse_port(&s(&[])).is_err());
    }
}
