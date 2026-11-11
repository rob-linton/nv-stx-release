//! `crypto-bench`: WP-M0-10 task 4 driver (MASTER_PLAN §9.2.15; implementation plan
//! `PLANS/implementation/notes/WP-M0-10-impl-plan-tasks-1-4-offcard.md` §2). Test tooling, not a product binary.
//!
//! It measures the aws-lc-rs primitives the architecture prices: SHA-256, HMAC-SHA-256, AES-256-GCM, the SigV4-shaped
//! HMAC chain, ECDSA P-256 sign/verify, P-384 verify, Ed25519 verify, X25519 and P-256 ECDH, ML-KEM-768 and ML-DSA-65,
//! and full `kms-mtls-v1` TLS 1.3 handshakes in memory. Each case prints one JSON line. Known-answer and
//! negative checks run **first**; if any fails, the process prints the `kat` line and exits 1 without measuring, so
//! numbers from a broken build never exist.
//!
//! MD5, CRC32C and Argon2id are not in aws-lc-rs 1.18.2. They come from bench-only dev-dependencies:
//! - `md-5` (OD-S3-20);
//! - two CRC32C candidates, `crc32c` and `crc-fast` (OD-PF-02 / OD-TR-03);
//! - `argon2` (OD-AUZ-03, at the recommended (m 64 MiB, t 3, p 1) and the floor (m 19 MiB, t 2)), including two
//!   concurrent hashes for the two hash permits.
//!
//! The Argon2id lines carry the process peak RSS (`vmhwm_kib`, Linux). Argon2id runs last so that its 64 MiB peak
//! cannot hide an earlier case.
//!
//! The `aes256_kwp_*` and `hkdf_sha384_kwp_ctx_v1_derive` cases price SEAM-15 OD-KEY-11's read-side DEK unwrap
//! (`aes256-kwp-ctx-v1`, §3.7.3 wrap alg `0x0001`), composed from aws-lc-rs HKDF and AES-KWP as §3.7.3 specifies.
//!
//! HPKE has no aws-lc-rs 1.18.2 API. SEAM-13 OD-ID-24 recommends the pinned rustls module
//! (`aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256`, base mode), which the `hpke_*` cases measure: single-shot
//! seal and open of 1 KiB, roughly a secret-ring envelope. The known-answer check opens the first message of the
//! CFRG vector for that suite (`tests/vectors/hpke/`, CT-ID-53 part (1)).
//!
//! Results are labelled `off-card-reference` by default. Host timings never qualify a hardware claim (SEAM-01 §3.20);
//! the card run passes `--label single-card-development` through the WP-M0-03 runner, which also samples throttle
//! signals.
//!
//! Usage: `crypto-bench [--reps N] [--quick] [--label LABEL] [--sustain-secs S]`. `--quick` runs one repetition with a
//! tenth of the iterations (smoke runs). `--sustain-secs S` repeats the whole case list until S seconds have passed.
//!
//! The only key material is ephemeral, created in memory per run, and never written, printed or kept.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a command-line tool reports on stdout/stderr (SEAM-01 §3.11)

use std::hint::black_box;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, AssociatedData, Params, ParamsBuilder, Version};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, ECDH_P256, PrivateKey, X25519};
use aws_lc_rs::hkdf;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
use aws_lc_rs::key_wrap::{AES_256, AesKek, KeyWrapPadded};
use aws_lc_rs::rand::SecureRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1,
    ECDSA_P384_SHA384_ASN1_SIGNING, ED25519, EcdsaKeyPair, Ed25519KeyPair, KeyPair, ML_DSA_65,
    ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use aws_lc_rs::{digest, hmac, rand};
use crc_fast::CrcAlgorithm;
use md5::{Digest, Md5};
use nv_stx_identity::tls::{TlsProfile, kms_client_config, kms_server_config, verify_negotiated};
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair as RcKeyPair, KeyUsagePurpose,
};
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256 as HPKE;
use rustls::crypto::hpke::{EncapsulatedSecret, Hpke, HpkePrivateKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

type R<T = ()> = Result<T, String>;

/// Build profile, printed on every line: only `release` numbers are recorded; a `debug` run is a smoke test.
const BUILD: &str = if cfg!(debug_assertions) {
    "debug"
} else {
    "release"
};

/// Known answer for the SigV4-shaped chain over the fixed inputs below, computed independently by
/// `tools/fixture-ref/crypto_bench_kat.py` (Python `hmac`/`hashlib`); `--check` there reads this constant.
const SIGV4_CHAIN_KAT: &str = "fb6abcffea91647ac6246ef27148dbd15a4dabfdbfaffff5f473318ed8377369";
/// Fixed public test inputs (not a credential; not AWS's documented example key).
const CHAIN_KEY_INPUT: &[u8] = b"nv-stx-bench-chain-input-v1";
const CANONICAL_REQUEST: &str = "GET\n/bench-bucket/object-0001\n\nhost:s3.nv-dev-1.test\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:20261101T000000Z\n\nhost;x-amz-content-sha256;x-amz-date\nUNSIGNED-PAYLOAD";

// Known answers for the bench-only primitives. Each is also computed independently by
// `tools/fixture-ref/crypto_bench_kat.py`, whose `--check` reads every constant below:
// - Argon2id with Python `cryptography` (OpenSSL backend);
// - MD5 with `hashlib`;
// - CRC-32C with a bit-serial reference over polynomial 0x82F63B78.
/// RFC 9106 §5.3 Argon2id vector: password 32 x 0x01, salt 16 x 0x02, secret 8 x 0x03, associated data 12 x 0x04,
/// m 32 KiB, t 3, p 4, tag 32 bytes.
const ARGON2ID_RFC9106_KAT: &str =
    "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659";
/// RFC 1321 §A.5 test suite.
const MD5_EMPTY_KAT: &str = "d41d8cd98f00b204e9800998ecf8427e";
const MD5_ABC_KAT: &str = "900150983cd24fb0d6963f7d28e17f72";
const MD5_MESSAGE_DIGEST_KAT: &str = "f96b697d7cb7938d525a2f31aaf161d0";
/// CRC-32C (iSCSI) check value of "123456789", and RFC 3720 §B.4: 32 x 0x00, 32 x 0xFF, bytes 0x00..=0x1F.
const CRC32C_CHECK_KAT: u32 = 0xe306_9283;
const CRC32C_RFC3720_ZEROS_KAT: u32 = 0x8a91_36aa;
const CRC32C_RFC3720_ONES_KAT: u32 = 0x62a8_ab43;
const CRC32C_RFC3720_INC_KAT: u32 = 0x46dd_794e;
/// Fixed public bench password (not a credential).
const BENCH_PASSWORD: &[u8] = b"nv-stx-bench-password-v1";
/// SEAM-15 §3.7.3 wrap alg `0x0001` `aes256-kwp-ctx-v1`: `kek' = HKDF-SHA-384(salt = "NVSTX-KEY-WRAP-v1", ikm = wrapping
/// key, info = WrapContext v1, L = 32)`, `wrapped = AES-256-KWP(kek', DEK)` (40 B for a 32 B DEK). The bench inputs are
/// fixed public test values: wrapping key 32 x 0x42, a 104-byte context 0x00..=0x67 standing in for a `WrapContext v1`
/// (same length, so the same cost), DEK 32 x 0x5a. Not a key of any deployment.
const KWP_CTX_V1_SALT: &[u8] = b"NVSTX-KEY-WRAP-v1";
const KWP_BENCH_IWK: [u8; 32] = [0x42; 32];
const KWP_BENCH_DEK: [u8; 32] = [0x5a; 32];
const WRAP_CONTEXT_V1_LEN: usize = 104;
/// The 40-byte `aes256-kwp-ctx-v1` wrap of the bench DEK under the bench inputs, computed independently by
/// `tools/fixture-ref/crypto_bench_kat.py` (Python `cryptography`: OpenSSL HKDF and AES key wrap with padding).
const KWP_CTX_V1_WRAPPED_KAT: &str =
    "0308b7571b59a2f487b2a49833c707000c06fcdebacde9dabd69cb8a058eb91dadfa103d844dee99";

/// The bench's stand-in `WrapContext v1` bytes (0x00..=0x67).
fn kwp_bench_context() -> [u8; WRAP_CONTEXT_V1_LEN] {
    let mut c = [0u8; WRAP_CONTEXT_V1_LEN];
    for (i, b) in c.iter_mut().enumerate() {
        *b = i as u8;
    }
    c
}

/// HKDF output length 32 for `aws_lc_rs::hkdf`.
struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// `kek'` of `aes256-kwp-ctx-v1` for one wrapping key and context.
fn kwp_ctx_v1_kek(iwk: &[u8; 32], context: &[u8]) -> R<[u8; 32]> {
    let mut kek = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA384, KWP_CTX_V1_SALT)
        .extract(iwk)
        .expand(&[context], Len32)
        .map_err(e2s)?
        .fill(&mut kek)
        .map_err(e2s)?;
    Ok(kek)
}

/// AES-256-KWP unwrap (SP 800-38F KWP) of `wrapped` under `kek` into `out`; returns the unwrapped length.
fn kwp_unwrap_into(kek: &[u8; 32], wrapped: &[u8], out: &mut [u8]) -> R<usize> {
    AesKek::new(&AES_256, kek)
        .map_err(e2s)?
        .unwrap_with_padding(wrapped, out)
        .map(|p| p.len())
        .map_err(e2s)
}

/// The full read-side `aes256-kwp-ctx-v1` unwrap: derive `kek'` from the wrapping key and context, then unwrap.
fn kwp_ctx_v1_unwrap(iwk: &[u8; 32], context: &[u8], wrapped: &[u8]) -> R<[u8; 32]> {
    let kek = kwp_ctx_v1_kek(iwk, context)?;
    let mut out = [0u8; 40];
    let n = kwp_unwrap_into(&kek, wrapped, &mut out)?;
    let dek: [u8; 32] = out
        .get(..n)
        .and_then(|d| d.try_into().ok())
        .ok_or_else(|| format!("unwrapped {n} bytes, want 32"))?;
    Ok(dek)
}

/// `aes256-kwp-ctx-v1` wrap (the KAT's other direction; the bench measures only the read side).
fn kwp_ctx_v1_wrap(iwk: &[u8; 32], context: &[u8], dek: &[u8]) -> R<Vec<u8>> {
    let kek = kwp_ctx_v1_kek(iwk, context)?;
    let mut out = vec![0u8; dek.len() + 16];
    let n = AesKek::new(&AES_256, &kek)
        .map_err(e2s)?
        .wrap_with_padding(dek, &mut out)
        .map_err(e2s)?
        .len();
    out.truncate(n);
    Ok(out)
}

fn unhex(s: &str) -> R<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| {
            s.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
                .ok_or_else(|| "bad hex".to_string())
        })
        .collect()
}

/// The `aes256-kwp-ctx-v1` known answer and its negative twins (KAT list entry `aes256_kwp_ctx_v1`).
fn kat_kwp_ctx_v1() -> R {
    let ctx = kwp_bench_context();
    let want = unhex(KWP_CTX_V1_WRAPPED_KAT)?;
    ensure(want.len() == 40, "wrapped DEK is 40 B")?;
    ensure(
        kwp_ctx_v1_wrap(&KWP_BENCH_IWK, &ctx, &KWP_BENCH_DEK)? == want,
        "aes256-kwp-ctx-v1 wrap equals the reference",
    )?;
    ensure(
        kwp_ctx_v1_unwrap(&KWP_BENCH_IWK, &ctx, &want)? == KWP_BENCH_DEK,
        "aes256-kwp-ctx-v1 unwrap returns the DEK",
    )?;
    let mut other = ctx;
    other[0] ^= 1;
    ensure(
        kwp_ctx_v1_unwrap(&KWP_BENCH_IWK, &other, &want).is_err(),
        "negative twin: another context does not unwrap",
    )?;
    let mut bad = want.clone();
    if let Some(b) = bad.last_mut() {
        *b ^= 1;
    }
    ensure(
        kwp_ctx_v1_unwrap(&KWP_BENCH_IWK, &ctx, &bad).is_err(),
        "negative twin: a flipped wrapped byte does not unwrap",
    )
}
/// The CFRG HPKE vector for KEM 0x0010 / KDF 0x0001 / AEAD 0x0002, trimmed by `tools/fixture-ref/hpke_ref.py`.
const HPKE_CFRG_VECTOR: &str =
    include_str!("../tests/vectors/hpke/cfrg-base-p256-sha256-aes256gcm.txt");

/// Value of `key=hex` in section `[section]` of the HPKE fixture line format.
fn fixture_field(text: &str, section: &str, key: &str) -> R<Vec<u8>> {
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            inside = name == section;
        } else if inside && let Some(v) = line.strip_prefix(key).and_then(|r| r.strip_prefix('=')) {
            return (0..v.len())
                .step_by(2)
                .map(|i| {
                    v.get(i..i + 2)
                        .and_then(|b| u8::from_str_radix(b, 16).ok())
                        .ok_or_else(|| format!("bad hex in [{section}] {key}"))
                })
                .collect();
        }
    }
    Err(format!("[{section}] {key} not found"))
}

/// Opens message 0 of the CFRG vector with `ct` (the negative twin passes a modified ciphertext).
fn hpke_cfrg_open0(ct: &[u8]) -> R<Vec<u8>> {
    let sk = HpkePrivateKey::from(fixture_field(HPKE_CFRG_VECTOR, "vector", "skRm")?);
    let enc = EncapsulatedSecret(fixture_field(HPKE_CFRG_VECTOR, "vector", "enc")?);
    let info = fixture_field(HPKE_CFRG_VECTOR, "vector", "info")?;
    let aad = fixture_field(HPKE_CFRG_VECTOR, "enc 0", "aad")?;
    HPKE.open(&enc, &info, &aad, ct, &sk).map_err(e2s)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ensure(cond: bool, what: &str) -> R {
    if cond { Ok(()) } else { Err(what.to_string()) }
}

fn e2s<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}

// ---------------------------------------------------------------------------------------------------------------
// Primitives (shared by the known-answer checks and the measurements, so both exercise the same code)

fn sigv4_chain(canonical_request: &str) -> String {
    let mut k0 = b"AWS4".to_vec();
    k0.extend_from_slice(CHAIN_KEY_INPUT);
    let step = |k: &[u8], m: &[u8]| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k), m);
    let k_date = step(&k0, b"20261101");
    let k_region = step(k_date.as_ref(), b"nv-dev-1");
    let k_service = step(k_region.as_ref(), b"s3");
    let k_signing = step(k_service.as_ref(), b"aws4_request");
    let creq = digest::digest(&digest::SHA256, canonical_request.as_bytes());
    let sts = format!(
        "AWS4-HMAC-SHA256\n20261101T000000Z\n20261101/nv-dev-1/s3/aws4_request\n{}",
        hex(creq.as_ref())
    );
    hex(step(k_signing.as_ref(), sts.as_bytes()).as_ref())
}

/// Argon2id tag for the RFC 9106 §5.3 inputs, with the associated data given as `ad` (the negative twin changes it).
fn argon2id_rfc9106(ad: &[u8]) -> R<String> {
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(AssociatedData::new(ad).map_err(e2s)?)
        .build()
        .map_err(e2s)?;
    let secret = [0x03u8; 8];
    let a2 = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(e2s)?;
    let mut tag = [0u8; 32];
    a2.hash_password_into(&[0x01; 32], &[0x02; 16], &mut tag)
        .map_err(e2s)?;
    Ok(hex(&tag))
}

/// Argon2id context at `m_kib`, `t`, `p = 1`, 32-byte tag (the OD-AUZ-03 shapes; no secret, no associated data).
fn argon2id(m_kib: u32, t: u32) -> R<Argon2<'static>> {
    let params = Params::new(m_kib, t, 1, Some(32)).map_err(e2s)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn md5_hex(data: &[u8]) -> String {
    hex(&Md5::digest(data))
}

/// CRC-32C from the `crc-fast` candidate (its `checksum` returns the 32-bit value widened to u64).
fn crc_fast_32c(data: &[u8]) -> u64 {
    crc_fast::checksum(CrcAlgorithm::Crc32Iscsi, data)
}

/// Process peak resident set (`VmHWM`, KiB) from `/proc/self/status`; `None` where that file does not exist.
fn vmhwm_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
}

fn gcm_key() -> R<LessSafeKey> {
    let mut k = [0u8; 32];
    rand::fill(&mut k).map_err(e2s)?;
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &k).map_err(e2s)?,
    ))
}

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

/// A private CA (P-384) with P-256 server and client leaves, as `kms-mtls-v1` uses (SEAM-13 §3.13).
struct Pki {
    server: ServerConfig,
    client: ClientConfig,
}

fn pki() -> R<Pki> {
    let ca_key = RcKeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).map_err(e2s)?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).map_err(e2s)?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).map_err(e2s)?;
    let ca_der = ca_cert.der().clone();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = |name: &str| -> R<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let key = RcKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(e2s)?;
        let cert = CertificateParams::new(vec![name.to_string()])
            .map_err(e2s)?
            .signed_by(&key, &issuer)
            .map_err(e2s)?;
        Ok((
            vec![cert.der().clone(), ca_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        ))
    };
    let (s_chain, s_key) = leaf("kms.bench.test")?;
    let (c_chain, c_key) = leaf("storage.bench.test")?;
    let mut roots = RootCertStore::empty();
    roots.add(ca_der).map_err(e2s)?;
    let roots = Arc::new(roots);
    Ok(Pki {
        server: kms_server_config(s_chain, s_key, Arc::clone(&roots)).map_err(e2s)?,
        client: kms_client_config(roots, c_chain, c_key).map_err(e2s)?,
    })
}

fn transfer(from: &mut rustls::Connection, to: &mut rustls::Connection) -> R {
    let mut buf = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buf).map_err(e2s)?;
    }
    let mut rd = buf.as_slice();
    while !rd.is_empty() {
        to.read_tls(&mut rd).map_err(e2s)?;
    }
    Ok(())
}

/// One full in-memory `kms-mtls-v1` handshake; both sides run the post-handshake profile check.
fn tls_handshake(p: &Pki) -> R {
    let name = ServerName::try_from("kms.bench.test").map_err(e2s)?;
    let mut c = rustls::Connection::Client(
        ClientConnection::new(Arc::new(p.client.clone()), name).map_err(e2s)?,
    );
    let mut s =
        rustls::Connection::Server(ServerConnection::new(Arc::new(p.server.clone())).map_err(e2s)?);
    for _ in 0..16 {
        transfer(&mut c, &mut s)?;
        s.process_new_packets().map_err(e2s)?;
        transfer(&mut s, &mut c)?;
        c.process_new_packets().map_err(e2s)?;
        if !c.is_handshaking() && !s.is_handshaking() {
            // SEAM-13 INV-ID-30: X25519MLKEM768 + TLS_AES_256_GCM_SHA384 + TLS 1.3, or the run is void.
            verify_negotiated(&c, TlsProfile::KmsMtlsV1).map_err(e2s)?;
            verify_negotiated(&s, TlsProfile::KmsMtlsV1).map_err(e2s)?;
            return Ok(());
        }
    }
    Err("TLS handshake made no progress".into())
}

// ---------------------------------------------------------------------------------------------------------------
// Known-answer and negative checks (each positive has a negative twin)

fn kats() -> Vec<(&'static str, R)> {
    let rng = rand::SystemRandom::new();
    let mut out: Vec<(&'static str, R)> = Vec::new();

    out.push((
        "sha256_fips180_abc",
        (|| {
            let want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
            ensure(
                hex(digest::digest(&digest::SHA256, b"abc").as_ref()) == want,
                "SHA-256(abc)",
            )?;
            ensure(
                hex(digest::digest(&digest::SHA256, b"abd").as_ref()) != want,
                "SHA-256 negative twin",
            )
        })(),
    ));

    out.push((
        "hmac_sha256_rfc4231_1",
        (|| {
            let key = hmac::Key::new(hmac::HMAC_SHA256, &[0x0b; 20]);
            let want = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
            ensure(
                hex(hmac::sign(&key, b"Hi There").as_ref()) == want,
                "RFC 4231 #1",
            )?;
            ensure(
                hex(hmac::sign(&key, b"Hi Therf").as_ref()) != want,
                "HMAC negative twin",
            )
        })(),
    ));

    out.push((
        "sigv4_chain_reference",
        (|| {
            ensure(
                sigv4_chain(CANONICAL_REQUEST) == SIGV4_CHAIN_KAT,
                "SigV4 chain vs crypto_bench_kat.py",
            )?;
            ensure(
                sigv4_chain(&CANONICAL_REQUEST.replace("0001", "0002")) != SIGV4_CHAIN_KAT,
                "SigV4 chain negative twin",
            )
        })(),
    ));

    out.push((
        "aes256gcm_roundtrip_tamper",
        (|| {
            let key = gcm_key()?;
            let mut buf = b"nv-stx crypto-bench aes-256-gcm".to_vec();
            key.seal_in_place_append_tag(nonce(1), Aad::empty(), &mut buf)
                .map_err(e2s)?;
            let mut ok = buf.clone();
            let plain = key
                .open_in_place(nonce(1), Aad::empty(), &mut ok)
                .map_err(e2s)?;
            ensure(
                plain == b"nv-stx crypto-bench aes-256-gcm",
                "AES-GCM round trip",
            )?;
            if let Some(b) = buf.first_mut() {
                *b ^= 1;
            }
            ensure(
                key.open_in_place(nonce(1), Aad::empty(), &mut buf).is_err(),
                "AES-GCM rejects tamper",
            )
        })(),
    ));

    out.push((
        "ecdsa_p256_p384_sign_verify",
        (|| {
            for (sa, va) in [
                (&ECDSA_P256_SHA256_ASN1_SIGNING, &ECDSA_P256_SHA256_ASN1),
                (&ECDSA_P384_SHA384_ASN1_SIGNING, &ECDSA_P384_SHA384_ASN1),
            ] {
                let kp = EcdsaKeyPair::generate(sa).map_err(e2s)?;
                let sig = kp.sign(&rng, b"msg").map_err(e2s)?;
                let pk = UnparsedPublicKey::new(va, kp.public_key().as_ref());
                pk.verify(b"msg", sig.as_ref())
                    .map_err(|_| "ECDSA verify".to_string())?;
                ensure(
                    pk.verify(b"msh", sig.as_ref()).is_err(),
                    "ECDSA rejects a modified message",
                )?;
            }
            Ok(())
        })(),
    ));

    out.push((
        "ed25519_sign_verify",
        (|| {
            let kp = Ed25519KeyPair::generate().map_err(e2s)?;
            let sig = kp.sign(b"msg");
            let pk = UnparsedPublicKey::new(&ED25519, kp.public_key().as_ref());
            pk.verify(b"msg", sig.as_ref())
                .map_err(|_| "Ed25519 verify".to_string())?;
            ensure(
                pk.verify(b"msh", sig.as_ref()).is_err(),
                "Ed25519 rejects a modified message",
            )
        })(),
    ));

    out.push((
        "x25519_p256_agreement",
        (|| {
            for alg in [&X25519, &ECDH_P256] {
                let a = PrivateKey::generate(alg).map_err(e2s)?;
                let b = PrivateKey::generate(alg).map_err(e2s)?;
                let a_pub = a.compute_public_key().map_err(e2s)?;
                let b_pub = b.compute_public_key().map_err(e2s)?;
                let ab = agreement::agree(
                    &a,
                    agreement::UnparsedPublicKey::new(alg, b_pub.as_ref()),
                    "agree",
                    |k| Ok(k.to_vec()),
                )
                .map_err(e2s)?;
                let ba = agreement::agree(
                    &b,
                    agreement::UnparsedPublicKey::new(alg, a_pub.as_ref()),
                    "agree",
                    |k| Ok(k.to_vec()),
                )
                .map_err(e2s)?;
                ensure(ab == ba, "both sides derive the same secret")?;
                let c = PrivateKey::generate(alg).map_err(e2s)?;
                let ac = agreement::agree(
                    &a,
                    agreement::UnparsedPublicKey::new(
                        alg,
                        c.compute_public_key().map_err(e2s)?.as_ref(),
                    ),
                    "agree",
                    |k| Ok(k.to_vec()),
                )
                .map_err(e2s)?;
                ensure(ac != ab, "another peer gives another secret")?;
            }
            Ok(())
        })(),
    ));

    out.push((
        "ml_kem_768_encap_decap",
        (|| {
            let dk = DecapsulationKey::generate(&ML_KEM_768).map_err(e2s)?;
            let ek = dk.encapsulation_key().map_err(e2s)?;
            let (ct, ss) = ek.encapsulate().map_err(e2s)?;
            let back = dk.decapsulate(Ciphertext::from(ct.as_ref())).map_err(e2s)?;
            ensure(back.as_ref() == ss.as_ref(), "ML-KEM secrets agree")?;
            let mut bad = ct.as_ref().to_vec();
            if let Some(b) = bad.first_mut() {
                *b ^= 1;
            }
            let other = dk
                .decapsulate(Ciphertext::from(bad.as_slice()))
                .map_err(e2s)?;
            ensure(other.as_ref() != ss.as_ref(), "ML-KEM implicit rejection")
        })(),
    ));

    out.push((
        "ml_dsa_65_sign_verify",
        (|| {
            let kp = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(e2s)?;
            let mut sig = vec![0u8; 3309];
            kp.sign(b"msg", &mut sig).map_err(e2s)?;
            let pk = UnparsedPublicKey::new(&ML_DSA_65, kp.public_key().as_ref());
            pk.verify(b"msg", &sig)
                .map_err(|_| "ML-DSA verify".to_string())?;
            ensure(
                pk.verify(b"msh", &sig).is_err(),
                "ML-DSA rejects a modified message",
            )
        })(),
    ));

    out.push(("tls13_kms_mtls_v1_handshake", (|| tls_handshake(&pki()?))()));

    out.push((
        "argon2id_rfc9106_5_3",
        (|| {
            ensure(
                argon2id_rfc9106(&[0x04; 12])? == ARGON2ID_RFC9106_KAT,
                "Argon2id RFC 9106 §5.3",
            )?;
            ensure(
                argon2id_rfc9106(&[0x05; 12])? != ARGON2ID_RFC9106_KAT,
                "Argon2id negative twin (other associated data)",
            )
        })(),
    ));

    out.push((
        "md5_rfc1321",
        (|| {
            ensure(md5_hex(b"") == MD5_EMPTY_KAT, "MD5(\"\")")?;
            ensure(md5_hex(b"abc") == MD5_ABC_KAT, "MD5(abc)")?;
            ensure(
                md5_hex(b"message digest") == MD5_MESSAGE_DIGEST_KAT,
                "MD5(message digest)",
            )?;
            ensure(md5_hex(b"abd") != MD5_ABC_KAT, "MD5 negative twin")
        })(),
    ));

    out.push((
        "crc32c_iscsi_both_candidates",
        (|| {
            let inc: Vec<u8> = (0u8..32).collect();
            for (input, want) in [
                (&b"123456789"[..], CRC32C_CHECK_KAT),
                (&[0u8; 32][..], CRC32C_RFC3720_ZEROS_KAT),
                (&[0xffu8; 32][..], CRC32C_RFC3720_ONES_KAT),
                (inc.as_slice(), CRC32C_RFC3720_INC_KAT),
            ] {
                ensure(crc32c::crc32c(input) == want, "crc32c crate vector")?;
                ensure(
                    crc_fast_32c(input) == u64::from(want),
                    "crc-fast CRC-32/ISCSI vector",
                )?;
            }
            ensure(
                crc32c::crc32c(b"123456780") != CRC32C_CHECK_KAT,
                "crc32c negative twin",
            )?;
            ensure(
                crc_fast_32c(b"123456780") != u64::from(CRC32C_CHECK_KAT),
                "crc-fast negative twin",
            )
        })(),
    ));

    out.push((
        "hpke_cfrg_p256_sha256_aes256gcm",
        (|| {
            let ct = fixture_field(HPKE_CFRG_VECTOR, "enc 0", "ct")?;
            let pt = fixture_field(HPKE_CFRG_VECTOR, "enc 0", "pt")?;
            ensure(hpke_cfrg_open0(&ct)? == pt, "HPKE CFRG vector message 0")?;
            let mut bad = ct.clone();
            if let Some(b) = bad.first_mut() {
                *b ^= 1;
            }
            ensure(
                hpke_cfrg_open0(&bad).is_err(),
                "HPKE negative twin (flipped ciphertext)",
            )
        })(),
    ));

    out.push(("aes256_kwp_ctx_v1", kat_kwp_ctx_v1()));
    out
}

/// SEAM-15 OD-KEY-11 (read-side DEK caching in mode 1: cache unwrapped DEKs, or re-unwrap on each read): the cost of
/// one read-side unwrap of a 40-byte `aes256-kwp-ctx-v1` wrapped DEK, split so the parts can be compared:
/// - `hkdf_sha384_kwp_ctx_v1_derive`: deriving `kek'` from the wrapping key and the 104-byte context;
/// - `aes256_kwp_unwrap_dek32`: AES-256-KWP key setup and unwrap under an already derived `kek'`;
/// - `aes256_kwp_ctx_v1_unwrap_dek32`: both, the whole per-read cost of option (b) (no cache).
///
/// Each unwrapped DEK is checked against the known DEK, so a failing unwrap can never be timed as a fast one.
fn run_kwp_cases(o: &Opts) -> R {
    let ctx = kwp_bench_context();
    let wrapped = unhex(KWP_CTX_V1_WRAPPED_KAT)?;
    measure(o, "hkdf_sha384_kwp_ctx_v1_derive", 0, 20_000, |_| {
        black_box(kwp_ctx_v1_kek(black_box(&KWP_BENCH_IWK), black_box(&ctx))?);
        Ok(())
    })?;
    let kek = kwp_ctx_v1_kek(&KWP_BENCH_IWK, &ctx)?;
    let mut out = [0u8; 40];
    measure(o, "aes256_kwp_unwrap_dek32", 32, 20_000, |_| {
        let n = kwp_unwrap_into(black_box(&kek), black_box(&wrapped), &mut out)?;
        ensure(
            out.get(..n) == Some(&KWP_BENCH_DEK[..]),
            "unwrapped DEK differs",
        )
    })?;
    measure(o, "aes256_kwp_ctx_v1_unwrap_dek32", 32, 20_000, |_| {
        let dek = kwp_ctx_v1_unwrap(
            black_box(&KWP_BENCH_IWK),
            black_box(&ctx),
            black_box(&wrapped),
        )?;
        ensure(dek == KWP_BENCH_DEK, "unwrapped DEK differs")
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Measurement

struct Opts {
    reps: usize,
    quick: bool,
    label: String,
    sustain: Duration,
}

fn parse_opts() -> R<Opts> {
    let mut o = Opts {
        reps: 3,
        quick: false,
        label: "off-card-reference".into(),
        sustain: Duration::ZERO,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--reps" => {
                o.reps = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|n| *n > 0)
                    .ok_or("--reps N (N >= 1)")?
            }
            "--quick" => o.quick = true,
            "--label" => {
                let v = args.next().ok_or("--label LABEL")?;
                // The label goes into JSON unescaped, so it is restricted to a safe alphabet.
                ensure(
                    !v.is_empty()
                        && v.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                    "--label: [a-z0-9-]+",
                )?;
                o.label = v;
            }
            "--sustain-secs" => {
                o.sustain = Duration::from_secs(
                    args.next()
                        .and_then(|v| v.parse().ok())
                        .ok_or("--sustain-secs S")?,
                )
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if o.quick {
        o.reps = 1;
    }
    Ok(o)
}

fn cpu_features_json() -> String {
    #[cfg(target_arch = "aarch64")]
    let f = [
        ("aes", std::arch::is_aarch64_feature_detected!("aes")),
        ("pmull", std::arch::is_aarch64_feature_detected!("pmull")),
        ("sha2", std::arch::is_aarch64_feature_detected!("sha2")),
        ("sha3", std::arch::is_aarch64_feature_detected!("sha3")),
        ("crc", std::arch::is_aarch64_feature_detected!("crc")),
    ];
    #[cfg(target_arch = "x86_64")]
    let f = [
        ("aes", std::arch::is_x86_feature_detected!("aes")),
        (
            "pclmulqdq",
            std::arch::is_x86_feature_detected!("pclmulqdq"),
        ),
        ("sha", std::arch::is_x86_feature_detected!("sha")),
        ("avx2", std::arch::is_x86_feature_detected!("avx2")),
        ("avx512f", std::arch::is_x86_feature_detected!("avx512f")),
    ];
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let f: [(&str, bool); 0] = [];
    let parts: Vec<String> = f.iter().map(|(n, v)| format!("\"{n}\":{v}")).collect();
    format!("{{{}}}", parts.join(","))
}

/// Runs `op` `iters` times per repetition and prints one JSON line with ns/op min, median and max.
fn measure(o: &Opts, case: &str, bytes: usize, iters: u64, op: impl FnMut(u64) -> R) -> R {
    measure_with(o, case, bytes, iters, String::new, op)
}

/// As [`measure`], with `extra()` (evaluated after the last repetition) appended to the JSON object; it must be empty
/// or start with a comma.
fn measure_with(
    o: &Opts,
    case: &str,
    bytes: usize,
    iters: u64,
    extra: impl Fn() -> String,
    mut op: impl FnMut(u64) -> R,
) -> R {
    let iters = if o.quick { (iters / 10).max(1) } else { iters };
    for i in 0..iters.min(16) {
        op(i)?; // warm-up
    }
    let mut ns: Vec<f64> = Vec::with_capacity(o.reps);
    for _ in 0..o.reps {
        let t = Instant::now();
        for i in 0..iters {
            op(i)?;
        }
        let el = t.elapsed().as_nanos() as f64;
        ns.push(el / iters as f64);
    }
    ns.sort_by(f64::total_cmp);
    let med = ns[ns.len() / 2];
    let mbps = if bytes > 0 {
        format!(",\"mb_per_s\":{:.1}", bytes as f64 / med * 1e3)
    } else {
        String::new()
    };
    println!(
        "{{\"kind\":\"case\",\"case\":\"{case}\",\"bytes\":{bytes},\"iters\":{iters},\"reps\":{},\"ns_per_op\":{{\"min\":{:.1},\"median\":{med:.1},\"max\":{:.1}}}{mbps},\"label\":\"{}\",\"arch\":\"{}\",\"build\":\"{}\"{}}}",
        o.reps,
        ns[0],
        ns[ns.len() - 1],
        o.label,
        std::env::consts::ARCH,
        BUILD,
        extra()
    );
    Ok(())
}

fn run_cases(o: &Opts) -> R {
    let rng = rand::SystemRandom::new();

    for (case, size, iters) in [
        ("sha256_4k", 4096usize, 20_000u64),
        ("sha256_1m", 1 << 20, 200),
    ] {
        let data = vec![0x5au8; size];
        measure(o, case, size, iters, |_| {
            black_box(digest::digest(&digest::SHA256, black_box(&data)));
            Ok(())
        })?;
    }

    let hkey = hmac::Key::new(hmac::HMAC_SHA256, &[0x11; 32]);
    let msg64 = [0x22u8; 64];
    measure(o, "hmac_sha256_64b", 64, 200_000, |_| {
        black_box(hmac::sign(&hkey, black_box(&msg64)));
        Ok(())
    })?;

    measure(o, "sigv4_hmac_chain", 0, 20_000, |_| {
        black_box(sigv4_chain(black_box(CANONICAL_REQUEST)));
        Ok(())
    })?;

    let key = gcm_key()?;
    for (case, size, iters) in [
        ("aes256gcm_seal_4k", 4096usize, 20_000u64),
        ("aes256gcm_seal_1m", 1 << 20, 100),
    ] {
        let mut buf = vec![0u8; size];
        measure(o, case, size, iters, |i| {
            buf.truncate(size);
            key.seal_in_place_append_tag(nonce(i), Aad::empty(), &mut buf)
                .map_err(e2s)?;
            black_box(&buf);
            Ok(())
        })?;
    }
    for (case, size, iters) in [
        ("aes256gcm_open_4k", 4096usize, 20_000u64),
        ("aes256gcm_open_1m", 1 << 20, 100),
    ] {
        let mut sealed = vec![0u8; size];
        key.seal_in_place_append_tag(nonce(u64::MAX), Aad::empty(), &mut sealed)
            .map_err(e2s)?;
        let mut work = sealed.clone();
        measure(o, case, size, iters, |_| {
            work.copy_from_slice(&sealed);
            black_box(
                key.open_in_place(nonce(u64::MAX), Aad::empty(), &mut work)
                    .map_err(e2s)?,
            );
            Ok(())
        })?;
    }

    let p256 = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).map_err(e2s)?;
    measure(o, "ecdsa_p256_sign", 0, 5_000, |_| {
        black_box(p256.sign(&rng, b"nv-stx decision digest").map_err(e2s)?);
        Ok(())
    })?;
    let sig256 = p256.sign(&rng, b"nv-stx decision digest").map_err(e2s)?;
    let pk256 =
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, p256.public_key().as_ref().to_vec());
    measure(o, "ecdsa_p256_verify", 0, 5_000, |_| {
        pk256
            .verify(b"nv-stx decision digest", sig256.as_ref())
            .map_err(e2s)
    })?;
    let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).map_err(e2s)?;
    let sig384 = p384.sign(&rng, b"nv-stx ca").map_err(e2s)?;
    let pk384 =
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, p384.public_key().as_ref().to_vec());
    measure(o, "ecdsa_p384_verify", 0, 2_000, |_| {
        pk384.verify(b"nv-stx ca", sig384.as_ref()).map_err(e2s)
    })?;

    let ed = Ed25519KeyPair::generate().map_err(e2s)?;
    let edsig = ed.sign(b"nv-stx capability");
    let edpk = UnparsedPublicKey::new(&ED25519, ed.public_key().as_ref().to_vec());
    measure(o, "ed25519_verify", 0, 5_000, |_| {
        edpk.verify(b"nv-stx capability", edsig.as_ref())
            .map_err(e2s)
    })?;

    for (case, alg) in [("x25519_agree", &X25519), ("ecdh_p256_agree", &ECDH_P256)] {
        let mine = PrivateKey::generate(alg).map_err(e2s)?;
        let peer = PrivateKey::generate(alg)
            .map_err(e2s)?
            .compute_public_key()
            .map_err(e2s)?;
        let peer = peer.as_ref().to_vec();
        measure(o, case, 0, 5_000, |_| {
            agreement::agree(
                &mine,
                agreement::UnparsedPublicKey::new(alg, peer.as_slice()),
                "agree".to_string(),
                |k| {
                    black_box(k);
                    Ok(())
                },
            )
        })?;
    }

    let dk = DecapsulationKey::generate(&ML_KEM_768).map_err(e2s)?;
    let ek = dk.encapsulation_key().map_err(e2s)?;
    measure(o, "ml_kem_768_encapsulate", 0, 5_000, |_| {
        black_box(ek.encapsulate().map_err(e2s)?);
        Ok(())
    })?;
    let (ct, _) = ek.encapsulate().map_err(e2s)?;
    let ct = ct.as_ref().to_vec();
    measure(o, "ml_kem_768_decapsulate", 0, 5_000, |_| {
        black_box(
            dk.decapsulate(Ciphertext::from(ct.as_slice()))
                .map_err(e2s)?,
        );
        Ok(())
    })?;

    let dsa = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(e2s)?;
    let mut dsig = vec![0u8; 3309];
    dsa.sign(b"nv-stx record", &mut dsig).map_err(e2s)?;
    let dpk = UnparsedPublicKey::new(&ML_DSA_65, dsa.public_key().as_ref().to_vec());
    measure(o, "ml_dsa_65_verify", 0, 2_000, |_| {
        dpk.verify(b"nv-stx record", &dsig).map_err(e2s)
    })?;

    let p = pki()?;
    measure(o, "tls13_kms_mtls_v1_full_handshake", 0, 200, |_| {
        tls_handshake(&p)
    })?;

    // Bench-only primitives (dev-dependencies; candidates for their OD owners, see the header).
    for (case, size, iters) in [("md5_4k", 4096usize, 20_000u64), ("md5_1m", 1 << 20, 100)] {
        let data = vec![0x5au8; size];
        measure(o, case, size, iters, |_| {
            black_box(Md5::digest(black_box(&data)));
            Ok(())
        })?;
    }
    for (case, size, iters) in [
        ("crc32c_4k", 4096usize, 200_000u64),
        ("crc32c_1m", 1 << 20, 1_000),
    ] {
        let data = vec![0x5au8; size];
        measure(o, case, size, iters, |_| {
            black_box(crc32c::crc32c(black_box(&data)));
            Ok(())
        })?;
    }
    for (case, size, iters) in [
        ("crcfast_crc32c_4k", 4096usize, 200_000u64),
        ("crcfast_crc32c_1m", 1 << 20, 1_000),
    ] {
        let data = vec![0x5au8; size];
        measure(o, case, size, iters, |_| {
            black_box(crc_fast_32c(black_box(&data)));
            Ok(())
        })?;
    }

    // HPKE (OD-ID-24): single-shot base-mode seal and open of 1 KiB to a P-256 recipient; each seal makes a fresh
    // ephemeral key (one DH and one key-pair generation), each open one DH.
    let (hpk, hsk) = HPKE.generate_key_pair().map_err(e2s)?;
    let hinfo = b"nv-stx/bench/hpke/v1";
    let haad = b"ring/cp019-token-root/gen-1";
    let hpt = [0x5au8; 1024];
    measure(o, "hpke_seal_1k", 1024, 2_000, |_| {
        black_box(HPKE.seal(hinfo, haad, black_box(&hpt), &hpk).map_err(e2s)?);
        Ok(())
    })?;
    let (henc, hct) = HPKE.seal(hinfo, haad, &hpt, &hpk).map_err(e2s)?;
    measure(o, "hpke_open_1k", 1024, 2_000, |_| {
        black_box(
            HPKE.open(&henc, hinfo, haad, black_box(&hct), &hsk)
                .map_err(e2s)?,
        );
        Ok(())
    })?;

    run_kwp_cases(o)?;

    // Argon2id last: its memory peak is reported as the process high-water mark after each case.
    let mut salt = [0u8; 16];
    rng.fill(&mut salt).map_err(e2s)?;
    let rss = || match vmhwm_kib() {
        Some(k) => format!(",\"vmhwm_kib\":{k}"),
        None => ",\"vmhwm_kib\":null".to_string(),
    };
    for (case, m_kib, t, iters) in [
        ("argon2id_m19m_t2_p1", 19 * 1024u32, 2u32, 10u64),
        ("argon2id_m64m_t3_p1", 64 * 1024, 3, 4),
    ] {
        let a2 = argon2id(m_kib, t)?;
        measure_with(o, case, 0, iters, rss, |_| {
            let mut tag = [0u8; 32];
            a2.hash_password_into(black_box(BENCH_PASSWORD), &salt, &mut tag)
                .map_err(e2s)?;
            black_box(tag);
            Ok(())
        })?;
    }
    // Two concurrent hashes (the two hash permits of OD-AUZ-03): wall time per pair.
    let a2 = argon2id(64 * 1024, 3)?;
    measure_with(o, "argon2id_m64m_t3_p1_x2", 0, 4, rss, |_| {
        std::thread::scope(|s| -> R {
            let h: Vec<_> = (0..2)
                .map(|_| {
                    s.spawn(|| -> R {
                        let mut tag = [0u8; 32];
                        a2.hash_password_into(black_box(BENCH_PASSWORD), &salt, &mut tag)
                            .map_err(e2s)?;
                        black_box(tag);
                        Ok(())
                    })
                })
                .collect();
            for j in h {
                j.join()
                    .map_err(|_| "argon2 worker panicked".to_string())??;
            }
            Ok(())
        })
    })?;
    Ok(())
}

fn main() -> ExitCode {
    let o = match parse_opts() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("crypto-bench: {e}");
            return ExitCode::from(2);
        }
    };
    let results = kats();
    let failed: Vec<String> = results
        .iter()
        .filter_map(|(n, r)| {
            r.as_ref()
                .err()
                .map(|e| format!("\"{n}: {}\"", e.replace('"', "'")))
        })
        .collect();
    println!(
        "{{\"kind\":\"kat\",\"checks\":{},\"failed\":[{}],\"label\":\"{}\",\"arch\":\"{}\",\"build\":\"{}\",\"cpu_features\":{}}}",
        results.len(),
        failed.join(","),
        o.label,
        std::env::consts::ARCH,
        BUILD,
        cpu_features_json()
    );
    if !failed.is_empty() {
        eprintln!("crypto-bench: known-answer checks failed; no measurement taken");
        return ExitCode::FAILURE;
    }
    let start = Instant::now();
    loop {
        if let Err(e) = run_cases(&o) {
            eprintln!("crypto-bench: case failed: {e}");
            return ExitCode::FAILURE;
        }
        if start.elapsed() >= o.sustain {
            break;
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// OD-KEY-11 known answer: the aws-lc-rs composition of `aes256-kwp-ctx-v1` equals the independent reference
    /// (`tools/fixture-ref/crypto_bench_kat.py`, OpenSSL) in both directions, and another context or a flipped wrapped
    /// byte does not unwrap.
    #[test]
    fn od_key_11_kwp_ctx_v1_known_answer() {
        kat_kwp_ctx_v1().unwrap();
    }

    /// The new known answer is in the gate list that runs before any measurement (a failing one stops them all).
    #[test]
    fn od_key_11_kat_gates_the_measurement() {
        let kats = kats();
        let entry = kats
            .iter()
            .find(|(n, _)| *n == "aes256_kwp_ctx_v1")
            .expect("KAT listed");
        assert!(entry.1.is_ok(), "{:?}", entry.1);
    }

    /// DENY: the wrap does not open under another wrapping key; PRESERVE: the right key returns the DEK.
    #[test]
    fn od_key_11_other_wrapping_key_refused() {
        let ctx = kwp_bench_context();
        let wrapped = unhex(KWP_CTX_V1_WRAPPED_KAT).unwrap();
        assert!(kwp_ctx_v1_unwrap(&[0x43; 32], &ctx, &wrapped).is_err());
        assert_eq!(
            kwp_ctx_v1_unwrap(&KWP_BENCH_IWK, &ctx, &wrapped).unwrap(),
            KWP_BENCH_DEK
        );
    }

    /// The three OD-KEY-11 cases run end to end (one quick repetition), each checking the DEK it unwrapped.
    #[test]
    fn od_key_11_cases_run() {
        let o = Opts {
            reps: 1,
            quick: true,
            label: "off-card-reference".into(),
            sustain: Duration::ZERO,
        };
        run_kwp_cases(&o).unwrap();
    }
}
