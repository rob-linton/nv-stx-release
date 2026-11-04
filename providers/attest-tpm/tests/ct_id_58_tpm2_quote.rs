//! SEAM-13 CT-ID-58 (0.13): the `Tpm20QuoteV1` parser (§3.27.1 item 1) and its mapping into the §3.8 pipeline,
//! both halves, at **unit / golden-vector level**. These are specification vectors, not captured TPM or NitroTPM
//! evidence: CT-ID-54 (qualified fixtures from a real TPM) stays open, and nothing here admits a hardware class.
//! Moved from `crates/nv-stx-identity/tests/` to this provider in SEAM-13 0.25 (SEAM-16 INV-EXT-82); the vectors are
//! byte-identical.
//!
//! Oracles:
//! - `tests/vectors/tpm2-quote-v1.txt`, written by the independent reference `tools/fixture-ref/tpm2_quote_ref.py`
//!   from the TPM 2.0 Part 2 layouts (`--check` reproduces the file and re-verifies every committed signature with
//!   the published test AK). The parser tests compare against it field by field and verify each signature with
//!   aws-lc-rs over the DER the parser produced.
//! - The pipeline tests build quotes at test time (the challenge store issues random nonces). Their builder is pinned
//!   to the reference by `ct_id_58_builder_matches_the_reference_attest`: for the reference nonce it must reproduce
//!   the reference `TPMS_ATTEST` and PCR list byte for byte.
//!
//! The pipeline runs through the provider as the verifier links it (0.25): `LinkedProviders` registers [`PROVIDER`]
//! against SEAM-13's static table, the challenge's selector is built by its `selector_for`, the challenge travels as
//! wire v2, and core `verify_evidence` decodes the selector back through `selector_task` and compares at row 6.
//!
//! CT-ID-60 (0.15, INV-ID-53) pipeline half lives here too, on the same world: the quote's `qualifiedSigner` must be
//! the verifying AK's name, derived from the AK public area the chain step hands over, and the chain must name its
//! trust root. The AK public area builder is pinned to `tests/vectors/tpm2-ak-public-v1.txt` (the reference's `v-ak`).
#![cfg(feature = "verify")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};

use nv_stx_attest_tpm::selection::PcrSelection;
use nv_stx_attest_tpm::tpm2::{TPM_ALG_SHA256, Tpm20QuoteV1Parser, requested_task};
use nv_stx_attest_tpm::{FORMAT, PROVIDER};
use nv_stx_identity::attest::{
    AdmissionRowError, ChainVerifier, DeviceAssociation, DeviceIdentity, DeviceKey, EvidenceParser,
    FormatAdmission, LinkedProviders, ParseError, SigAlg, TrustDomainKind, VerifiedEvidence,
    VerifyError, VerifyInputs, verify_evidence,
};
use nv_stx_identity::evidence::bundle::forwarder_message;
use nv_stx_identity::evidence::wire::{ChallengeWire, decode_challenge, encode_challenge};
use nv_stx_identity::evidence::{
    ChallengePurpose, ChallengeRequest, ChallengeStore, ChallengeTtl, DeploymentProfile,
    EvidenceBundle, EvidenceFormat, EvidenceRequest, IdCode, IdentityTypes, MemChallengeStore,
    TrustRoot,
};
use nv_stx_identity::policy::{Measurement, ReferenceSet};

const VECTORS: &str = include_str!("vectors/tpm2-quote-v1.txt");

/// Format 1 (a `bluefield` format of another provider), named by its code only.
fn format_1() -> EvidenceFormat {
    EvidenceFormat::from_code(1).unwrap()
}

/// Format 2 (the unowned `bluefield` code).
fn format_2() -> EvidenceFormat {
    EvidenceFormat::from_code(2).unwrap()
}

// ---------------------------------------------------------------------------------------------------------------
// The vectors file
// ---------------------------------------------------------------------------------------------------------------

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Case {
    name: String,
    container: Vec<u8>,
    expect: String,
}

/// `ak=<hex>` once, then `[case name]`, `container=<hex>`, `expect=<…>` per case; `#` comments.
fn vectors() -> (Vec<u8>, Vec<Case>) {
    let mut ak = None;
    let mut cases: Vec<Case> = Vec::new();
    for line in VECTORS.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(hex) = line.strip_prefix("ak=") {
            ak = Some(unhex(hex));
        } else if let Some(name) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            cases.push(Case {
                name: name.to_owned(),
                container: Vec::new(),
                expect: String::new(),
            });
        } else if let Some(hex) = line.strip_prefix("container=") {
            cases.last_mut().expect("a case first").container = unhex(hex);
        } else if let Some(e) = line.strip_prefix("expect=") {
            cases.last_mut().expect("a case first").expect = e.to_owned();
        } else {
            panic!("unexpected vectors line: {line}");
        }
    }
    (ak.expect("ak= line"), cases)
}

/// `key=value` fields of an `expect=ok …` line.
fn expect_field<'a>(c: &'a Case, key: &str) -> &'a str {
    c.expect
        .split(' ')
        .find_map(|kv| kv.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
        .unwrap_or_else(|| panic!("[{}] lacks {key}", c.name))
}

/// The `TPMS_ATTEST` bytes a v1 container carries (its first length-prefixed field).
fn attest_of(container: &[u8]) -> &[u8] {
    let n = usize::from(u16::from_be_bytes([container[0], container[1]]));
    &container[2..2 + n]
}

// ---------------------------------------------------------------------------------------------------------------
// Parser, golden vectors
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn ct_id_58_vectors_cover_both_halves() {
    let (ak, cases) = vectors();
    assert_eq!(ak.len(), 65, "SEC1 uncompressed P-256");
    let valid = cases.iter().filter(|c| c.name.starts_with("v-")).count();
    let invalid = cases.iter().filter(|c| c.name.starts_with("x-")).count();
    assert_eq!(valid, 8, "PRESERVE cases");
    assert_eq!(invalid, 26, "DENY cases");
    assert_eq!(valid + invalid, cases.len());
}

#[test]
fn ct_id_58_valid_quotes_parse_to_the_reference_fields() {
    let (ak, cases) = vectors();
    let ak = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, ak);
    for c in cases.iter().filter(|c| c.name.starts_with("v-")) {
        let p = Tpm20QuoteV1Parser
            .parse(&c.container)
            .unwrap_or_else(|e| panic!("[{}] refused: {e:?}", c.name));
        // CT-ID-60: the parser reports qualifiedSigner, read here from Part 2's offsets (magic 4, type 2, size 2).
        let attest = attest_of(&c.container);
        let signer_len = usize::from(u16::from_be_bytes([attest[6], attest[7]]));
        assert_eq!(
            p.signer_name.as_deref(),
            Some(&attest[8..8 + signer_len]),
            "[{}] signer name",
            c.name
        );
        // The signed bytes are exactly the container's TPMS_ATTEST.
        assert_eq!(
            p.signed_bytes,
            attest_of(&c.container),
            "[{}] signed bytes",
            c.name
        );
        // Check 3 reads the nonce from the signed bytes at the reported offset.
        let off: usize = expect_field(c, "nonce_offset").parse().unwrap();
        assert_eq!(p.nonce_offset, off, "[{}] nonce offset", c.name);
        assert_eq!(
            &p.signed_bytes[off..off + 32],
            unhex(expect_field(c, "nonce")).as_slice(),
            "[{}] nonce",
            c.name
        );
        assert_eq!(
            p.security_version,
            expect_field(c, "fw").parse::<u64>().unwrap(),
            "[{}] firmwareVersion",
            c.name
        );
        assert_eq!(p.task.task_id, "tpm2-quote", "[{}] task", c.name);
        assert_eq!(
            p.task.target,
            expect_field(c, "task"),
            "[{}] target",
            c.name
        );
        let want: Vec<Measurement> = expect_field(c, "pcrs")
            .split(',')
            .map(|iv| {
                let (i, v) = iv.split_once(':').unwrap();
                Measurement {
                    index: i.parse().unwrap(),
                    alg: TPM_ALG_SHA256,
                    digest: unhex(v),
                }
            })
            .collect();
        assert_eq!(p.measurements, want, "[{}] PCR measurements", c.name);
        assert_eq!(p.signature_alg, SigAlg::EcdsaP256Sha256, "[{}]", c.name);
        // The DER the parser built from TPMT_SIGNATURE verifies with the reference AK.
        ak.verify(&p.signed_bytes, &p.signature)
            .unwrap_or_else(|_| panic!("[{}] AK signature does not verify", c.name));
    }
}

/// The two DER `INTEGER` contents (`r`, `s`) of the parser's `ECDSA-Sig-Value`, read back independently.
fn der_ints(sig: &[u8]) -> (&[u8], &[u8]) {
    assert_eq!(sig[0], 0x30, "SEQUENCE");
    assert_eq!(
        usize::from(sig[1]),
        sig.len() - 2,
        "one-byte SEQUENCE length"
    );
    assert_eq!(sig[2], 0x02, "INTEGER r");
    let r_end = 4 + usize::from(sig[3]);
    assert_eq!(sig[r_end], 0x02, "INTEGER s");
    let s_end = r_end + 2 + usize::from(sig[r_end + 1]);
    assert_eq!(s_end, sig.len(), "nothing after s");
    (&sig[4..r_end], &sig[r_end + 2..s_end])
}

/// The raw `signatureR` / `signatureS` TPM2B bodies of a v1 container's `TPMT_SIGNATURE`.
fn tpm_rs(container: &[u8]) -> (&[u8], &[u8]) {
    let a = 2 + attest_of(container).len();
    let sig = &container[a + 2..];
    let rl = usize::from(u16::from_be_bytes([sig[4], sig[5]]));
    let r = &sig[6..6 + rl];
    let sl = usize::from(u16::from_be_bytes([sig[6 + rl], sig[7 + rl]]));
    (r, &sig[8 + rl..8 + rl + sl])
}

/// DER (X.690 §8.3.2) for a positive integer: minimal, so a leading 0x00 only before a high-bit byte, and the
/// value equals the TPM parameter with its leading zero bytes removed.
fn assert_der_of(name: &str, der: &[u8], tpm: &[u8]) {
    assert!(!der.is_empty(), "[{name}] empty INTEGER");
    assert!(der[0] & 0x80 == 0, "[{name}] negative INTEGER");
    let value = if der[0] == 0x00 && der.len() > 1 {
        assert!(der[1] & 0x80 != 0, "[{name}] non-minimal INTEGER");
        &der[1..]
    } else {
        der
    };
    let first = tpm.iter().position(|b| *b != 0).unwrap_or(tpm.len());
    assert_eq!(value, &tpm[first..], "[{name}] INTEGER value");
}

#[test]
fn ct_id_58_der_conversion_edges() {
    let (_, cases) = vectors();
    for c in cases.iter().filter(|c| c.name.starts_with("v-")) {
        let p = Tpm20QuoteV1Parser.parse(&c.container).unwrap();
        let (dr, ds) = der_ints(&p.signature);
        let (tr, ts) = tpm_rs(&c.container);
        assert_der_of(&c.name, dr, tr);
        assert_der_of(&c.name, ds, ts);
    }
    let get = |n: &str| cases.iter().find(|c| c.name == n).unwrap();
    // r with its high bit set: DER needs a 0x00 sign pad (33 bytes).
    let c = get("v-r-highbit");
    let p = Tpm20QuoteV1Parser.parse(&c.container).unwrap();
    let (r, _) = der_ints(&p.signature);
    assert_eq!((r.len(), r[0]), (33, 0x00));
    // r padded to 32 bytes by the TPM with a leading zero: the zero is stripped (a pad returns only before a
    // high-bit byte), so the DER value is shorter than 32 bytes.
    let c = get("v-r-leading-zero-pad32");
    let (tr, _) = tpm_rs(&c.container);
    assert_eq!((tr.len(), tr[0]), (32, 0x00));
    // r sent short (31 bytes or fewer) by the TPM: accepted as is.
    let c = get("v-r-short");
    assert!(tpm_rs(&c.container).0.len() < 32);
}

#[test]
fn ct_id_58_malformed_quotes_are_refused() {
    let (_, cases) = vectors();
    for c in cases.iter().filter(|c| c.name.starts_with("x-")) {
        assert_eq!(c.expect, "err Malformed", "[{}]", c.name);
        assert_eq!(
            Tpm20QuoteV1Parser.parse(&c.container).err(),
            Some(ParseError::Malformed),
            "[{}] must be refused as Malformed",
            c.name
        );
    }
}

#[test]
fn ct_id_58_every_truncation_of_a_valid_quote_is_refused() {
    let (_, cases) = vectors();
    let good = &cases
        .iter()
        .find(|c| c.name == "v-sparse")
        .unwrap()
        .container;
    for n in 0..good.len() {
        assert_eq!(
            Tpm20QuoteV1Parser.parse(&good[..n]).err(),
            Some(ParseError::Malformed),
            "truncated to {n} bytes"
        );
    }
    assert!(Tpm20QuoteV1Parser.parse(good).is_ok());
}

// ---------------------------------------------------------------------------------------------------------------
// The test-time quote builder, pinned to the reference
// ---------------------------------------------------------------------------------------------------------------

fn sha256(b: &[u8]) -> [u8; 32] {
    digest(&SHA256, b).as_ref().try_into().unwrap()
}

/// The reference's PCR value for `i` (`sha256(b"pcr-%d")`).
fn pcr_value(i: u8) -> [u8; 32] {
    sha256(format!("pcr-{i}").as_bytes())
}

fn b2(out: &mut Vec<u8>, body: &[u8]) {
    out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(body);
}

const FW: u64 = 0x0001_0002_0003_0004;

/// The reference quote file's fixed `qualifiedSigner` (a parser vector, not a real AK name).
fn reference_signer() -> Vec<u8> {
    let mut signer = vec![0x00, 0x0b];
    signer.extend_from_slice(&[0x5a; 32]);
    signer
}

/// `TPMS_ATTEST` for a quote over `pcrs` (ascending) naming `signer`, with the reference's fixed clock fields.
fn build_attest(pcrs: &[(u8, [u8; 32])], nonce: &[u8; 32], fw: u64, signer: &[u8]) -> Vec<u8> {
    let mut a = Vec::new();
    a.extend_from_slice(&0xFF54_4347u32.to_be_bytes());
    a.extend_from_slice(&0x8018u16.to_be_bytes());
    b2(&mut a, signer);
    b2(&mut a, nonce);
    a.extend_from_slice(&0x0000_0001_0000_0000u64.to_be_bytes());
    a.extend_from_slice(&7u32.to_be_bytes());
    a.extend_from_slice(&3u32.to_be_bytes());
    a.push(1);
    a.extend_from_slice(&fw.to_be_bytes());
    a.extend_from_slice(&1u32.to_be_bytes());
    a.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    a.push(3);
    let mut bitmap = [0u8; 3];
    for (i, _) in pcrs {
        bitmap[usize::from(*i / 8)] |= 1 << (*i % 8);
    }
    a.extend_from_slice(&bitmap);
    let concat: Vec<u8> = pcrs.iter().flat_map(|(_, v)| v.iter().copied()).collect();
    b2(&mut a, &sha256(&concat));
    a
}

fn pcr_list(pcrs: &[(u8, [u8; 32])]) -> Vec<u8> {
    let mut out = vec![u8::try_from(pcrs.len()).unwrap()];
    for (i, v) in pcrs {
        out.push(*i);
        out.extend_from_slice(v);
    }
    out
}

/// A v1 container: `attest` signed by `ak` (ECDSA P-256 SHA-256, `r`/`s` as 32-byte TPM2B parameters).
fn build_container(ak: &EcdsaKeyPair, attest: &[u8], pcrs: &[(u8, [u8; 32])]) -> Vec<u8> {
    let rs = ak.sign(&SystemRandom::new(), attest).unwrap();
    let rs = rs.as_ref();
    assert_eq!(rs.len(), 64);
    let mut sig = Vec::new();
    sig.extend_from_slice(&0x0018u16.to_be_bytes());
    sig.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    b2(&mut sig, &rs[..32]);
    b2(&mut sig, &rs[32..]);
    let mut c = Vec::new();
    b2(&mut c, attest);
    b2(&mut c, &sig);
    c.extend_from_slice(&pcr_list(pcrs));
    c
}

#[test]
fn ct_id_58_builder_matches_the_reference_attest() {
    let (_, cases) = vectors();
    let r = cases.iter().find(|c| c.name == "v-eight-pcrs").unwrap();
    let pcrs: Vec<(u8, [u8; 32])> = (0u8..8).map(|i| (i, pcr_value(i))).collect();
    let nonce = sha256(b"nonce-1");
    assert_eq!(
        build_attest(&pcrs, &nonce, FW, &reference_signer()),
        attest_of(&r.container)
    );
    assert!(r.container.ends_with(&pcr_list(&pcrs)));
}

/// The AK public area v1 (`TPMT_PUBLIC`) of a P-256 point, in the reference's default form: attributes
/// fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | restricted | sign, no policy.
fn build_ak_public(point: &[u8]) -> Vec<u8> {
    assert_eq!((point.len(), point[0]), (65, 0x04));
    let mut p = Vec::new();
    p.extend_from_slice(&0x0023u16.to_be_bytes()); // TPM_ALG_ECC
    p.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // nameAlg
    p.extend_from_slice(&0x0005_0072u32.to_be_bytes()); // objectAttributes
    b2(&mut p, &[]); // authPolicy
    for v in [0x0010u16, 0x0018, 0x000B, 0x0003, 0x0010] {
        p.extend_from_slice(&v.to_be_bytes()); // symmetric NULL, ECDSA, SHA-256, NIST P-256, kdf NULL
    }
    b2(&mut p, &point[1..33]);
    b2(&mut p, &point[33..65]);
    p
}

/// The AK vectors file (CT-ID-60) holds the reference's AK public area of the test AK; the Rust builder must
/// reproduce it byte for byte, so the pipeline's AK public areas are the reference's form.
#[test]
fn ct_id_60_ak_public_builder_matches_the_reference() {
    let (ak, _) = vectors();
    let text = include_str!("vectors/tpm2-ak-public-v1.txt");
    let public = text
        .lines()
        .skip_while(|l| *l != "[case v-ak]")
        .find_map(|l| l.strip_prefix("public="))
        .map(unhex)
        .expect("v-ak public");
    assert_eq!(build_ak_public(&ak), public);
}

// ---------------------------------------------------------------------------------------------------------------
// Pipeline (§3.8 checks 1-9 through verify_evidence, the provider linked as the verifier links it)
// ---------------------------------------------------------------------------------------------------------------

/// Test identity types: integers and strings stand in for the SEAM-02 types; a class named `generic-…` is a generic
/// host, every other one a BlueField card.
#[derive(Debug, Clone, PartialEq, Eq)]
struct G;

impl IdentityTypes for G {
    type NodeId = u32;
    type ChallengeId = u64;
    type EvidenceId = u64;
    type VerifierMemberId = u8;
    type KeyEpoch = u32;
    type PolicyGeneration = u64;
    type HardwareClass = String;
    type Requester = (u32, &'static str);

    fn is_verifier_on(requester: &Self::Requester, node: &u32) -> bool {
        requester.0 == *node && requester.1 == "verifier"
    }

    fn class_profile(class: &String) -> DeploymentProfile {
        if class.starts_with("generic-") {
            DeploymentProfile::GenericHost
        } else {
            DeploymentProfile::Bluefield
        }
    }
}

const GENERIC: &str = "generic-test-tpm-row";
const BF3: &str = "test-bf3-row";
const NODE: u32 = 7;
const EPOCH: u32 = 3;
const FLOOR: u64 = FW;
const SELECTION: [u8; 3] = [0, 4, 7];

/// A test-only stand-in for the EK chain and AK binding (qualify in M0, next slice): the pinned "root" marker last,
/// then it yields the AK's point, its public area and the root reached.
struct TestAkChain {
    ak_pub: Vec<u8>,
    ak_public: Option<Vec<u8>>,
    trust_root: Option<TrustRoot>,
}

impl ChainVerifier for TestAkChain {
    fn verify_chain(&self, chain: &[Vec<u8>], _now_ms: u64) -> Result<DeviceKey, IdCode> {
        if chain.last().map(Vec::as_slice) != Some(b"pinned-test-root".as_slice()) {
            return Err(IdCode::CertChainInvalid);
        }
        Ok(DeviceKey {
            identity: DeviceIdentity(b"host-ak-7".to_vec()),
            public_key: self.ak_pub.clone(),
            signer_public: self.ak_public.clone(),
            trust_root: self.trust_root,
        })
    }
}

struct World {
    ak: EcdsaKeyPair,
    other_ak: EcdsaKeyPair,
    mk: EcdsaKeyPair,
    admission: FormatAdmission<G>,
    /// The TPM provider linked as nv-stx-verifier links it (registration checked against SEAM-13's table).
    linked: LinkedProviders<'static>,
    store: MemChallengeStore<G>,
    refs: ReferenceSet,
    association: DeviceAssociation<G>,
    now: u64,
    next_id: u64,
}

fn reference_pcrs() -> Vec<(u8, [u8; 32])> {
    SELECTION.iter().map(|i| (*i, pcr_value(*i))).collect()
}

/// One field of the honest quote changed; each DENY differs from the PRESERVE in exactly one.
#[derive(Default, Clone, Copy)]
struct Fault {
    nonce: bool,
    flip_attest_bit_after_signing: bool,
    /// The challenge asks for PCRs {0, 4} while the quote covers the approved {0, 4, 7} (CT-ID-61, 0.16: the request
    /// travels in the challenge).
    request_other_selection: bool,
    /// The caller also passes a `requested` beside the challenge's own request (CT-ID-61: one source only).
    caller_requested: bool,
    pcr_outside_references: bool,
    below_floor: bool,
    bluefield_class: bool,
    truncate: bool,
    // CT-ID-60 (INV-ID-53) halves:
    /// The quote's `qualifiedSigner` names another AK (signed by the right one).
    signer_names_other_ak: bool,
    /// The chain step hands over another AK's public area beside the right key.
    chain_public_of_other_ak: bool,
    /// The chain step hands over no public area.
    chain_without_public: bool,
    /// The chain step names no trust root.
    chain_without_trust_root: bool,
    /// The chain reached a cloud provider's root (NitroTPM) rather than a hardware vendor's.
    aws_root: bool,
}

/// The TPM name of an AK public area, computed here from the Part 2 rule (`TPM_ALG_SHA256` ‖ SHA-256), not by the
/// code under test.
fn tpm_name(public: &[u8]) -> Vec<u8> {
    let mut n = TPM_ALG_SHA256.to_be_bytes().to_vec();
    n.extend_from_slice(&sha256(public));
    n
}

fn b16(n: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[8..].copy_from_slice(&n.to_be_bytes());
    out
}

impl World {
    fn new() -> Self {
        let ak = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let other_ak = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        // the forwarder signature is fixed `r || s` over the SEAM-13 §3.8 forwarder message (0.20)
        let mk = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let mut admission = FormatAdmission::new();
        admission.admit(GENERIC.into(), FORMAT).unwrap();
        admission.admit(BF3.into(), format_1()).unwrap();
        let mut linked = LinkedProviders::new();
        linked.link(&PROVIDER).unwrap();
        let refs = ReferenceSet::new(
            reference_pcrs()
                .into_iter()
                .map(|(i, v)| Measurement {
                    index: u32::from(i),
                    alg: TPM_ALG_SHA256,
                    digest: v.to_vec(),
                })
                .collect(),
            FLOOR,
        )
        .unwrap();
        let association = DeviceAssociation {
            node: NODE,
            device_identity: DeviceIdentity(b"host-ak-7".to_vec()),
            mk_public_key: mk.public_key().as_ref().to_vec(),
            key_epoch: EPOCH,
        };
        Self {
            ak,
            other_ak,
            mk,
            admission,
            linked,
            store: MemChallengeStore::new(64, ChallengeTtl::default()),
            refs,
            association,
            now: 9_000_000,
            next_id: 1,
        }
    }

    fn run(&mut self, f: Fault) -> Result<VerifiedEvidence, VerifyError> {
        let id = self.next_id;
        self.next_id += 1;
        // The verifier's choice (0.16): exactly the approved reference set's PCRs, built by the provider's
        // `selector_for` through the linked providers (0.25).
        let request = if f.request_other_selection {
            let other = PcrSelection::from_indices(&SELECTION[..2]).unwrap();
            EvidenceRequest::for_format(FORMAT, Some(other.marshal().to_vec())).unwrap()
        } else {
            self.linked.request_for(FORMAT, &self.refs).unwrap()
        };
        let challenge = self
            .store
            .issue(
                ChallengeRequest {
                    id,
                    node: NODE,
                    purpose: ChallengePurpose::Boot,
                    format: FORMAT,
                    request,
                    verifier: 1,
                    policy_generation: 1,
                },
                self.linked.registry(),
                self.now,
            )
            .unwrap();
        // The challenge reaches the collector as wire v2 (SEAM-13 §3.8, 0.25): encode, decode, and collect from the
        // decoded copy (the nonce and the selector the collector quotes).
        let wire = ChallengeWire {
            challenge_id: b16(challenge.id),
            nonce: challenge.nonce,
            node_id: b16(u64::from(challenge.node)),
            purpose: challenge.purpose,
            format: challenge.format,
            request: challenge.request.clone(),
            issued_at_ms: challenge.issued_at_ms,
            expires_at_ms: challenge.expires_at_ms,
            verifier: b16(u64::from(challenge.verifier)),
            policy_generation: challenge.policy_generation,
            extensions: Vec::new(),
        };
        let collected = decode_challenge(&encode_challenge(&wire).unwrap()).unwrap();
        assert_eq!(collected.request, challenge.request);
        let mut nonce = collected.nonce;
        if f.nonce {
            nonce[0] ^= 1;
        }
        let mut pcrs = reference_pcrs();
        if f.pcr_outside_references {
            // Signed and digest-consistent, but not the approved value.
            pcrs[2].1 = sha256(b"pcr-7-unapproved");
        }
        let fw = if f.below_floor { FLOOR - 1 } else { FW };
        let ak_public = build_ak_public(self.ak.public_key().as_ref());
        let other_public = build_ak_public(self.other_ak.public_key().as_ref());
        let signer = if f.signer_names_other_ak {
            tpm_name(&other_public)
        } else {
            tpm_name(&ak_public)
        };
        let attest = build_attest(&pcrs, &nonce, fw, &signer);
        let mut container = build_container(&self.ak, &attest, &pcrs);
        if f.flip_attest_bit_after_signing {
            // The low bit of clockInfo.clock, which the parser reads but does not judge: only the signature can catch it.
            let clock_last = 2 + attest.len() - (32 + 2 + 3 + 1 + 2 + 4 + 8 + 1 + 4 + 4) - 1;
            container[clock_last] ^= 1;
        }
        if f.truncate {
            container.pop();
        }
        let digest_bytes = sha256(&container);
        let forwarder_sig = self
            .mk
            .sign(&SystemRandom::new(), &forwarder_message(&digest_bytes))
            .unwrap()
            .as_ref()
            .to_vec();
        let bundle = EvidenceBundle::<G> {
            id: 1000 + id,
            challenge: id,
            format: FORMAT,
            format_version: 1,
            node: NODE,
            key_epoch: EPOCH,
            vendor_evidence: container,
            vendor_cert_chain: vec![b"ak-cert".to_vec(), b"pinned-test-root".to_vec()],
            forwarder_sig,
        };
        // Since 0.16 check 6 reads the challenge; a caller value beside it is a second source and is refused.
        let caller = requested_task(&SELECTION);
        let requested = f.caller_requested.then_some(&caller);
        let class: String = if f.bluefield_class { BF3 } else { GENERIC }.into();
        let chain = TestAkChain {
            ak_pub: self.ak.public_key().as_ref().to_vec(),
            ak_public: if f.chain_without_public {
                None
            } else if f.chain_public_of_other_ak {
                Some(other_public)
            } else {
                Some(ak_public)
            },
            trust_root: if f.chain_without_trust_root {
                None
            } else if f.aws_root {
                Some(TrustRoot::CloudProvider)
            } else {
                Some(TrustRoot::HardwareVendor)
            },
        };
        // The parser comes from the linked provider, as the verifier dispatches it by format code.
        let provider = self.linked.get(FORMAT).expect("the TPM provider is linked");
        let inputs = VerifyInputs {
            domain: TrustDomainKind::Production,
            admission: &self.admission,
            providers: self.linked.registry(),
            hardware_class: &class,
            now_ms: self.now + 1,
            bundle: &bundle,
            bundle_digest: &digest_bytes,
            parser: provider.parser(),
            chain: &chain,
            requested,
            references: &self.refs,
            association: &self.association,
        };
        verify_evidence(&mut self.store, &inputs)
    }
}

fn denied(r: Result<VerifiedEvidence, VerifyError>) -> (IdCode, u8) {
    let e = r.expect_err("must be refused");
    (e.code, e.check)
}

/// PRESERVE (CT-EXT-90 PRESERVE half; SEAM-13 CT-ID-69): with the TPM provider linked, the honest quote verifies end
/// to end through core `verify_evidence`, with its challenge carried as wire v2.
#[test]
fn ct_id_58_pipeline_preserve_admits_the_honest_quote() {
    let mut w = World::new();
    let v = w.run(Fault::default()).expect("the honest quote verifies");
    assert_eq!(v.format, FORMAT);
    assert_eq!(
        v.device_identity,
        Some(DeviceIdentity(b"host-ak-7".to_vec()))
    );
    assert!(v.hardware_measured);
    assert_eq!(v.signature_alg, Some(SigAlg::EcdsaP256Sha256));
    let indices: Vec<u32> = v.measurements.iter().map(|m| m.index).collect();
    assert_eq!(indices, vec![0, 4, 7]);
    assert!(w.refs.matches(&v.measurements));
    assert_eq!(v.trust_root, Some(TrustRoot::HardwareVendor));
}

/// CT-ID-60 (INV-ID-53), pipeline half: the quote's `qualifiedSigner` is the verifying AK's own name, derived from
/// the public area the chain step handed over, and the chain names its root. Each DENY beside the PRESERVE.
#[test]
fn ct_id_60_pipeline_signer_binding_and_trust_root() {
    let mut w = World::new();
    // PRESERVE: the AK signs a quote naming itself; both roots are reported as they were reached.
    assert_eq!(
        w.run(Fault::default()).unwrap().trust_root,
        Some(TrustRoot::HardwareVendor)
    );
    assert_eq!(
        w.run(Fault {
            aws_root: true,
            ..Fault::default()
        })
        .unwrap()
        .trust_root,
        Some(TrustRoot::CloudProvider)
    );
    // DENY: the quote names another AK, although the right AK signed it.
    assert_eq!(
        denied(w.run(Fault {
            signer_names_other_ak: true,
            ..Fault::default()
        })),
        (IdCode::EvidenceSignatureInvalid, 5)
    );
    // DENY: the chain step pairs another AK's public area (whose name it is) with the signing key.
    assert_eq!(
        denied(w.run(Fault {
            signer_names_other_ak: true,
            chain_public_of_other_ak: true,
            ..Fault::default()
        })),
        (IdCode::EvidenceSignatureInvalid, 5)
    );
    // DENY: a signer-named quote with no public area from the chain step.
    assert_eq!(
        denied(w.run(Fault {
            chain_without_public: true,
            ..Fault::default()
        })),
        (IdCode::EvidenceSignatureInvalid, 5)
    );
    // DENY: a chain that names no root.
    assert_eq!(
        denied(w.run(Fault {
            chain_without_trust_root: true,
            ..Fault::default()
        })),
        (IdCode::CertChainInvalid, 4)
    );
    assert!(w.run(Fault::default()).is_ok(), "the PRESERVE still holds");
}

/// CT-ID-61 (0.16), pipeline part: check 6 compares the quoted selection with the selection the single-use challenge
/// carries (0.25: decoded by the provider's `selector_task`, compared by core row 6). DENY: a challenge asking for
/// {0, 4} against a quote over {0, 4, 7}, with no caller value to fall back on; and a caller `requested` beside the
/// challenge's request (here equal to the quote's own selection, so a check that read the caller's value would pass).
/// PRESERVE: the challenge built from the approved reference set admits the honest quote, before and after.
#[test]
fn ct_id_61_pipeline_check_6_reads_the_challenge() {
    let mut w = World::new();
    assert!(w.run(Fault::default()).is_ok());
    assert_eq!(
        denied(w.run(Fault {
            request_other_selection: true,
            ..Fault::default()
        })),
        (IdCode::EvidenceTaskMismatch, 6)
    );
    assert_eq!(
        denied(w.run(Fault {
            caller_requested: true,
            ..Fault::default()
        })),
        (IdCode::EvidenceTaskMismatch, 6)
    );
    assert!(w.run(Fault::default()).is_ok(), "the PRESERVE still holds");
}

/// CT-ID-61 (0.16), marshal part, against the independent reference: the `TPMS_PCR_SELECTION` inside each committed
/// vector quote (built by `tools/fixture-ref/tpm2_quote_ref.py` from Part 2) equals `PcrSelection::marshal` of the
/// same selection. The offset is walked here from the Part 2 `TPMS_ATTEST` layout, not by the parser under test.
#[test]
fn ct_id_61_marshal_matches_the_reference_quotes() {
    let mut checked = 0;
    for (name, selection) in [
        ("v-eight-pcrs", (0u8..8).collect::<Vec<u8>>()),
        ("v-one-pcr", vec![0]),
    ] {
        let c = vectors().1.into_iter().find(|c| c.name == name).unwrap();
        let att = attest_of(&c.container);
        // magic 4 ‖ type 2 ‖ qualifiedSigner (u16 size ‖ bytes)
        let mut at = 6;
        let signer_len = usize::from(u16::from_be_bytes([att[at], att[at + 1]]));
        at += 2 + signer_len;
        // extraData (u16 size ‖ 32 bytes) ‖ clockInfo 17 ‖ firmwareVersion 8 ‖ TPML_PCR_SELECTION count u32 = 1
        let extra_len = usize::from(u16::from_be_bytes([att[at], att[at + 1]]));
        at += 2 + extra_len + 17 + 8;
        assert_eq!(&att[at..at + 4], &[0, 0, 0, 1], "{name}: one bank");
        at += 4;
        let want = PcrSelection::from_indices(&selection).unwrap().marshal();
        assert_eq!(&att[at..at + 6], &want[..], "{name}");
        checked += 1;
    }
    assert_eq!(checked, 2);
}

#[test]
fn ct_id_58_pipeline_deny_each_check() {
    let mut w = World::new();
    // Each DENY beside the PRESERVE it differs from in one field.
    assert!(w.run(Fault::default()).is_ok());
    assert_eq!(
        denied(w.run(Fault {
            nonce: true,
            ..Fault::default()
        })),
        (IdCode::EvidenceNonceMismatch, 3)
    );
    assert_eq!(
        denied(w.run(Fault {
            flip_attest_bit_after_signing: true,
            ..Fault::default()
        })),
        (IdCode::EvidenceSignatureInvalid, 5)
    );
    assert_eq!(
        denied(w.run(Fault {
            request_other_selection: true,
            ..Fault::default()
        })),
        (IdCode::EvidenceTaskMismatch, 6)
    );
    assert_eq!(
        denied(w.run(Fault {
            pcr_outside_references: true,
            ..Fault::default()
        })),
        (IdCode::ReferenceMismatch, 7)
    );
    assert_eq!(
        denied(w.run(Fault {
            below_floor: true,
            ..Fault::default()
        })),
        (IdCode::SecurityVersionBelowFloor, 7)
    );
    assert_eq!(
        denied(w.run(Fault {
            bluefield_class: true,
            ..Fault::default()
        })),
        (IdCode::UnsupportedEvidenceFormat, 1)
    );
    assert_eq!(
        denied(w.run(Fault {
            truncate: true,
            ..Fault::default()
        })),
        (IdCode::EvidenceMalformed, 3)
    );
    assert!(
        w.run(Fault::default()).is_ok(),
        "the PRESERVE still holds after the DENYs"
    );
}

#[test]
/// CT-ID-55 (INV-ID-52), the admission-table part, through the public API (formats by code; the profiles come from
/// SEAM-13's static table).
fn ct_id_55_tpm_and_nvidia_never_cross() {
    let mut a = FormatAdmission::<G>::new();
    // DENY: a BlueField class never admits format 4, a generic host never admits formats 1 or 2.
    assert_eq!(
        a.admit("bf3-other".into(), FORMAT),
        Err(AdmissionRowError::ProfileMismatch)
    );
    assert_eq!(
        a.admit("generic-other".into(), format_1()),
        Err(AdmissionRowError::ProfileMismatch)
    );
    assert_eq!(
        a.admit("generic-other".into(), format_2()),
        Err(AdmissionRowError::ProfileMismatch)
    );
    // PRESERVE: the matching rows, and DevelopmentNone in either profile.
    assert_eq!(a.admit("generic-other".into(), FORMAT), Ok(()));
    assert_eq!(a.admit("bf3-other".into(), format_1()), Ok(()));
    assert_eq!(
        a.admit("generic-dev".into(), EvidenceFormat::DevelopmentNone),
        Ok(())
    );
    assert_eq!(
        a.admit("bf3-dev".into(), EvidenceFormat::DevelopmentNone),
        Ok(())
    );
    assert_eq!(
        a.resolve(&"generic-other".to_owned(), TrustDomainKind::Production),
        Ok(FORMAT)
    );
}
