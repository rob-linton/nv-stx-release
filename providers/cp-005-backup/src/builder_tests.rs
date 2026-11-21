//! The checkpoint builder against a scripted `nv-stx.recovery.v1` host (the [`RecoveryCalls`] seam, as route.rs's tests
//! script `MetadataForward`; the real socket path is storage's `recovery_host` test over CP-005's `serve_one`).
//! - ALLOW: the exact request sequence and keys, every part within the bound and whole frames only (split, never
//!   truncated), a proposal the pure acceptance function (`proposal::validate`, A1..A13) accepts against the stored
//!   manifest, and the answer equal to the host's acceptance bytes; no `.seal` is ever put.
//! - ALLOW (T2-1e-1b): the records the pages name (a top-level and a grouped row) are fetched in record-ID order, from
//!   offset 0 in order, each chunk put as its derived `rec/` part; the inventory part holds their entries, and the
//!   proposal's inventory and data commitments are the ones over those entries and parts.
//! - DENY: a fetched image whose SHA-256 is not the one the last answer names abandons with no inventory or manifest.
//! - DENY: a `ReadSnapshot` refusal abandons and answers that code; a put refusal abandons and proposes nothing; a single
//!   frame over the bound is refused with nothing put; a proposal with no answer is `ERR_OUTCOME_UNKNOWN` and abandons
//!   nothing (S4.18 T6-1b: once its identical resends are spent); a non-`BuildCheckpoint` method or a malformed body
//!   calls no host method.
//! - (S4.18 T6-1b, ruling D-2) ALLOW: one transient put refusal is retried byte-identical and the build is accepted; a
//!   lost proposal answer is resolved by one identical resend. DENY: an exhausted put budget abandons with nothing
//!   signed or proposed; a non-transient refusal or a put with no answer is never retried.
//! - (S4.18 T2-1e-2b) ALLOW: sealed records' envelopes go in one kind-13 `env/` part and their key versions (two
//!   providers) are listed with digest v2, bound by the signed manifest; a plaintext checkpoint puts no `env/` part and
//!   lists no key. DENY: an envelope or key that changes between a record's chunks, or an envelope with no key, fails
//!   the attempt before any `env/`, inventory or manifest put.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_backup::destination::DurabilityClass;
use nv_stx_backup::proposal::{
    AcceptanceInputs, BackupState, ManifestRead, PolicyView, Recount, SyncScope, validate,
};
use nv_stx_backup::receipt::{ReceiptMac, ReceiptScope, mac_input};
use nv_stx_backup::snapshot::push_row;
use nv_stx_backup::verify::{P256_SPKI_PREFIX, TrustAnchor, verify_object};
use nv_stx_backup::wire::{Barrier, Encryption, Manifest, SnapshotRecord};
use nv_stx_types::id::CheckpointId;

use super::*;

const ATTEMPT: [u8; 16] = [0xBA; 16];
const CK: [u8; 16] = [0xC4; 16];
const POLICY: [u8; 16] = [0xB1; 16];
const REPO: [u8; 16] = [0xB2; 16];
const TENANT: [u8; 16] = [0x7E; 16];
const NS: [u8; 16] = [0x5E; 16];
const LEASE: [u8; 16] = [0x1E; 16];
const RELEASE: ArtifactDigest = ArtifactDigest([0x5A; 32]);
/// A small inline bound (the manifest of five parts still fits), so a few frames need several parts.
const INLINE: usize = 4096;
const ACCEPTANCE: &[u8] = b"the host's signed acceptance bytes";

fn ticket() -> Ticket {
    ticket_of(ATTEMPT)
}

/// [`ticket`] for another attempt (S4.18 T6-1: a failpoint test arms its own attempt, never a parallel test's).
fn ticket_of(attempt: [u8; 16]) -> Ticket {
    Ticket {
        attempt: attempt.to_vec(),
        checkpoint_id: CK.to_vec(),
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        policy: POLICY.to_vec(),
        policy_generation: 1,
        repository: REPO.to_vec(),
        seq: 1,
        kind: 1,
        base_seq: 1,
        barrier: Some(Barrier {
            barrier_ts: 100,
            partitions: 1,
            last_order: vec![5],
        }),
        prev: None,
        snapshot_lease: LEASE.to_vec(),
        builder_fence: 0,
        encryption: Some(Encryption {
            code: 0x0201,
            key_version: 0,
        }),
        expires_at_tso_ms: 0,
        profile_version: 0,
        provider_profile_generation: 0,
        // a host before T2-1e-1b: the builder's own inline bound
        object_max: 0,
    }
}

fn build_body() -> Vec<u8> {
    BuildCheckpointRequest {
        policy: POLICY.to_vec(),
        policy_generation: 1,
        force_full: false,
        operation_id: vec![0x0B; 16],
    }
    .encode_to_vec()
}

/// One §3.10.3 row frame of family `family` with a `value_len`-byte value tagged `tag`.
fn frame(family: u8, value_len: usize, tag: u8) -> Vec<u8> {
    let mut out = Vec::new();
    push_row(&mut out, family, &[tag], &vec![tag; value_len]).unwrap();
    out
}

fn page(frames: &[Vec<u8>], next: &[u8]) -> SnapshotPage {
    SnapshotPage {
        frames: frames.concat(),
        next_cursor: next.to_vec(),
        done: next.is_empty(),
        records: Vec::new(),
    }
}

/// The scripted host's receipt MAC (the kernel's is an in-memory per-attempt key).
struct ToyMac;

impl ReceiptMac for ToyMac {
    fn mac(&self, input: &[u8]) -> [u8; 32] {
        sha256(&[b"toy-attempt-key".as_slice(), input].concat())
    }
}

fn scope() -> ReceiptScope {
    let t = CheckpointTicket::try_from(&ticket()).unwrap();
    ReceiptScope {
        namespace: t.namespace,
        repository: t.repository,
        attempt: t.attempt,
        seq: t.seq,
    }
}

/// What the scripted host does on the `nth` (from 0) call of `method`.
#[derive(Clone)]
enum Fault {
    /// A `RESPONSE` with this status.
    Status(&'static str),
    /// No `RESPONSE`.
    NoAnswer(RequestError),
}

/// A scripted host: answers in the order storage's `recovery_methods` does, records every call, stores every put, and
/// signs a manifest with its own ES256 key (standing in for storage's service leaf) over the domain-tagged input.
struct Host {
    /// The attempt the scripted ticket names ([`ATTEMPT`] unless [`Host::of_attempt`]).
    attempt: [u8; 16],
    pages: Vec<SnapshotPage>,
    /// record_ref → (record ID, image) for `FetchRecords`.
    images: Vec<(Vec<u8>, [u8; 16], Vec<u8>)>,
    /// `FetchRecords` answers a wrong image digest.
    bad_digest: bool,
    /// (S4.18 T2-1e-2b) record ID → (envelope, key) a sealed record's answers carry; a record not listed is plaintext.
    sealed: Vec<([u8; 16], Vec<u8>, Option<KeyDep>)>,
    /// (T2-1e-2b) Every answer after a record's first changes its envelope (`Some(false)`) or its key (`Some(true)`).
    drift: Option<bool>,
    fault: Option<(u16, usize, Fault)>,
    /// (S4.18 T6-1b) How many calls from the `nth` the fault answers (1 unless [`Host::failing_times`]).
    fault_times: usize,
    calls: RefCell<Vec<(u16, Vec<u8>)>>,
    stored: RefCell<Vec<(String, Vec<u8>)>>,
    leaf: EcdsaKeyPair,
    /// Storage's 0x021A rule (#2803): one manifest per attempt, a retry of the same body gets the same trailer, and a
    /// different body is refused. `(manifest_body, answer)` of the attempt's first signature.
    signed: RefCell<Option<(Vec<u8>, Vec<u8>)>>,
}

impl Host {
    fn new(pages: Vec<SnapshotPage>) -> Self {
        Self {
            attempt: ATTEMPT,
            pages,
            images: Vec::new(),
            bad_digest: false,
            sealed: Vec::new(),
            drift: None,
            fault: None,
            fault_times: 1,
            calls: RefCell::default(),
            stored: RefCell::default(),
            leaf: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            signed: RefCell::default(),
        }
    }
    /// The leaf's DER SubjectPublicKeyInfo (the operator's trust anchor in the verify).
    fn leaf_spki(&self) -> Vec<u8> {
        [P256_SPKI_PREFIX.as_slice(), self.leaf.public_key().as_ref()].concat()
    }
    /// (S4.18 T6-1) The scripted ticket names `attempt`.
    #[cfg(feature = "failpoints")]
    fn of_attempt(mut self, attempt: [u8; 16]) -> Self {
        self.attempt = attempt;
        self
    }
    fn failing(mut self, method: u16, nth: usize, f: Fault) -> Self {
        self.fault = Some((method, nth, f));
        self
    }
    /// (S4.18 T6-1b) [`Host::failing`] for `times` calls of `method` from the `nth`.
    fn failing_times(mut self, method: u16, nth: usize, times: usize, f: Fault) -> Self {
        self.fault = Some((method, nth, f));
        self.fault_times = times;
        self
    }
    fn methods(&self) -> Vec<u16> {
        self.calls.borrow().iter().map(|(m, _)| *m).collect()
    }
    fn bodies(&self, method: u16) -> Vec<Vec<u8>> {
        self.calls
            .borrow()
            .iter()
            .filter(|(m, _)| *m == method)
            .map(|(_, b)| b.clone())
            .collect()
    }
}

impl RecoveryCalls for Host {
    fn call(&self, method: u16, body: &[u8]) -> Result<Reply, RequestError> {
        let nth = self.methods().iter().filter(|m| **m == method).count();
        self.calls.borrow_mut().push((method, body.to_vec()));
        if let Some((m, n, f)) = &self.fault
            && *m == method
            && (*n..*n + self.fault_times).contains(&nth)
        {
            return match f {
                Fault::Status(code) => Ok(Reply {
                    status: (*code).to_owned(),
                    body: Vec::new(),
                }),
                Fault::NoAnswer(e) => Err(e.clone()),
            };
        }
        let ok = |body: Vec<u8>| {
            Ok(Reply {
                status: String::new(),
                body,
            })
        };
        match method {
            OPEN_CHECKPOINT => ok(ticket_of(self.attempt).encode_to_vec()),
            READ_SNAPSHOT => ok(self.pages[nth].encode_to_vec()),
            PUT_REPOSITORY_OBJECT => {
                let r = PutRepositoryObjectRequest::decode(body).unwrap();
                let size = r.bytes.len() as u64;
                let sha: [u8; 32] = r.sha256.clone().try_into().unwrap();
                let mac = ToyMac.mac(&mac_input(&scope(), &r.key, size, &sha, None));
                self.stored.borrow_mut().push((r.key.clone(), r.bytes));
                ok(Receipt {
                    key: r.key,
                    size,
                    sha256: r.sha256,
                    etag: "\"e\"".into(),
                    durability: 1,
                    binding_mac: mac.to_vec(),
                    ..Receipt::default()
                }
                .encode_to_vec())
            }
            SIGN_MANIFEST => {
                let r = SignManifestRequest::decode(body).unwrap();
                assert_eq!(r.attempt, self.attempt.to_vec());
                if let Some((first, answer)) = self.signed.borrow().as_ref() {
                    assert_eq!(
                        &r.manifest_body, first,
                        "a second, different manifest in one attempt"
                    );
                    return ok(answer.clone());
                }
                let m = Manifest::decode(r.manifest_body.as_slice()).unwrap();
                let digest = manifest::commitment(&manifest::strip(&m), &sha256);
                let sig = self
                    .leaf
                    .sign(
                        &SystemRandom::new(),
                        &manifest::manifest_signing_input(&digest),
                    )
                    .unwrap();
                let answer = SignManifestAnswer {
                    alg: u32::from(SIG_ALG_ECDSA_P256_SHA256),
                    signer_spki_sha256: sha256(&self.leaf_spki()).to_vec(),
                    signature: sig.as_ref().to_vec(),
                    chain: vec![b"leaf DER".to_vec(), b"CA DER".to_vec()],
                }
                .encode_to_vec();
                *self.signed.borrow_mut() = Some((r.manifest_body, answer.clone()));
                ok(answer)
            }
            FETCH_RECORDS => {
                let r = FetchRecordsRequest::decode(body).unwrap();
                assert_eq!(r.attempt, self.attempt.to_vec());
                let (_, rid, image) = self
                    .images
                    .iter()
                    .find(|(k, _, _)| *k == r.record_ref)
                    .unwrap();
                let from = usize::try_from(r.offset).unwrap();
                let to = (from + r.max_len as usize).min(image.len());
                let last = to == image.len();
                let mut digest = sha256(image).to_vec();
                if self.bad_digest {
                    digest[0] ^= 1;
                }
                // a plaintext record: no envelope, no key (S4.18 T2-1e-2); a sealed one: the host's, every answer
                let (mut envelope, mut key) = self
                    .sealed
                    .iter()
                    .find(|(r, _, _)| r == rid)
                    .map(|(_, e, k)| (e.clone(), k.clone()))
                    .unwrap_or_default();
                if r.offset > 0 {
                    match self.drift {
                        Some(false) => envelope[0] ^= 1,
                        Some(true) => key.as_mut().unwrap().key_version += 1,
                        None => {}
                    }
                }
                ok(FetchRecordsAnswer {
                    record_id: rid.to_vec(),
                    offset: r.offset,
                    bytes: image[from..to].to_vec(),
                    image_len: image.len() as u64,
                    image_sha256: if last { digest } else { Vec::new() },
                    representation: if envelope.is_empty() { 0x0201 } else { 0x0203 },
                    security_domain: vec![0x53; 16],
                    envelope,
                    key,
                }
                .encode_to_vec())
            }
            PROPOSE_CHECKPOINT => ok(ACCEPTANCE.to_vec()),
            ABANDON_CHECKPOINT => ok(Vec::new()),
            m => panic!("unexpected host method {m:#06x}"),
        }
    }
}

/// Three frames, then two: with [`INLINE`], two frames fit a part and a third does not.
fn five_frames() -> (Vec<Vec<u8>>, Vec<SnapshotPage>) {
    let f: Vec<Vec<u8>> = (1..=5).map(|i| frame(0x01, 1_800, i)).collect();
    let pages = vec![page(&f[..3], b"cursor-1"), page(&f[3..], b"")];
    (f, pages)
}

const CK_HEX: &str = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4";

#[test]
fn allow_the_exact_sequence_whole_parts_within_the_bound_and_the_hosts_acceptance() {
    assert_eq!(part_bound(INLINE_MAX_DEFAULT), 128 * 1024);
    assert_eq!(part_bound(4 << 20), 960 * 1024);
    let (frames, pages) = five_frames();
    let host = Host::new(pages);
    let answer = dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE).unwrap();
    // the DISPATCH's answer is the host's acceptance, verbatim
    assert_eq!(answer, ACCEPTANCE);
    assert_eq!(
        host.methods(),
        [
            OPEN_CHECKPOINT,
            READ_SNAPSHOT,
            READ_SNAPSHOT,
            PUT_REPOSITORY_OBJECT,
            PUT_REPOSITORY_OBJECT,
            PUT_REPOSITORY_OBJECT,
            PUT_REPOSITORY_OBJECT,
            SIGN_MANIFEST,
            PUT_REPOSITORY_OBJECT,
            PROPOSE_CHECKPOINT,
        ]
    );
    // OpenCheckpoint names the dispatch's policy and generation; the cursors follow the pages
    let open = OpenCheckpointRequest::decode(&*host.bodies(OPEN_CHECKPOINT)[0]).unwrap();
    assert_eq!((open.policy, open.policy_generation), (POLICY.to_vec(), 1));
    let cursors: Vec<Vec<u8>> = host
        .bodies(READ_SNAPSHOT)
        .iter()
        .map(|b| ReadSnapshotRequest::decode(b.as_slice()).unwrap().cursor)
        .collect();
    assert_eq!(cursors, [Vec::new(), b"cursor-1".to_vec()]);
    // the owner's per-attempt keys, in order; never a .seal
    let stored = host.stored.borrow().clone();
    let keys: Vec<&str> = stored.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            format!("snap/0000000000000001-{CK_HEX}/00000000.sp"),
            format!("snap/0000000000000001-{CK_HEX}/00000001.sp"),
            format!("snap/0000000000000001-{CK_HEX}/00000002.sp"),
            format!("inv/0000000000000001-{CK_HEX}/00000000.iv"),
            format!("ckpt/0000000000000001-{CK_HEX}.mf"),
        ]
    );
    assert!(keys.iter().all(|k| !k.ends_with(".seal")));
    // every object within the bound; the parts' bodies are whole frames, in order, and together every frame once
    let mut bodies = Vec::new();
    for (key, bytes) in &stored {
        assert!(bytes.len() <= INLINE, "{key}: {} bytes", bytes.len());
        let c = container::decode(bytes, &sha256).unwrap();
        if key.starts_with("snap/") {
            assert_eq!(c.header.kind, ObjectKind::SnapshotPart);
            assert!(snapshot::rows(&c.body).is_some(), "{key}: whole frames");
            bodies.push(c.body);
        }
    }
    assert_eq!(
        bodies,
        [
            frames[..2].concat(),
            frames[2..4].concat(),
            frames[4].clone()
        ]
    );
    assert_eq!(bodies.concat(), frames.concat(), "split, never truncated");
    // the proposal: an independent check by the pure acceptance function over the stored manifest
    let wire = Proposal::decode(&*host.bodies(PROPOSE_CHECKPOINT)[0]).unwrap();
    let p = CheckpointProposal::try_from(&wire).unwrap();
    let t = CheckpointTicket::try_from(&ticket()).unwrap();
    let (mf_key, mf_bytes) = stored.last().unwrap().clone();
    assert_eq!(p.manifest.key, mf_key);
    let c = container::decode(&mf_bytes, &sha256).unwrap();
    assert_eq!(c.header.kind, ObjectKind::Manifest);
    // S4.18 T2-1d-3a: the manifest put carries the trailer storage's leaf answered for exactly the body SignManifest
    // carried, and it verifies against the leaf as the trust anchor (the placeholder trailer is gone)
    let signed = SignManifestRequest::decode(&*host.bodies(SIGN_MANIFEST)[0]).unwrap();
    assert_eq!(signed.manifest_body, c.body);
    let anchor = TrustAnchor::from_spki_der(&host.leaf_spki()).unwrap();
    let v = verify_object(&mf_bytes, &anchor, &crate::trust_anchor::AwsLc).unwrap();
    assert!(v.signed);
    // PRESERVE of the oracle: another key as the anchor refuses the same bytes
    let other = Host::new(Vec::new());
    let wrong = TrustAnchor::from_spki_der(&other.leaf_spki()).unwrap();
    assert!(verify_object(&mf_bytes, &wrong, &crate::trust_anchor::AwsLc).is_err());
    let read = ManifestRead {
        sha256: sha256(&mf_bytes),
        body: Manifest::decode(c.body.as_slice()).unwrap(),
    };
    let t_repo = t.repository;
    let state = BackupState {
        builder_fence: 0,
        accepted: None,
        open: Some(t.clone()),
    };
    let policy = PolicyView {
        policy: t.policy,
        generation: 1,
        repository: t_repo,
        repository_namespace: t.namespace,
        active: true,
        sync_scope: SyncScope::None,
        encryption: BackupEncryption::None,
        durability: DurabilityClass::DestinationCommitted,
    };
    let inputs = AcceptanceInputs {
        admitted_session: true,
        admitted_release: RELEASE,
        tenant: t.tenant,
        namespace: t.namespace,
        state: &state,
        policy: &policy,
        profile_version: 0,
        provider_profile_generation: 0,
        lease_active: true,
        protection_generation_at_barrier: None,
        manifest: Some(&read),
        recount: Recount {
            records: 0,
            stored_bytes: 0,
        },
        needed_keys: &[],
        served: None,
        mac: &ToyMac,
        sha256: &sha256,
    };
    assert_eq!(validate(&p, &inputs), Ok(()));
    assert_eq!(p.snapshot_parts.len(), 3);
    assert_eq!(p.manifest_readback.read_after_receipt_index, 3);
    // PRESERVE of the oracle: the same proposal under another attempt's MAC is refused (A8)
    struct OtherMac;
    impl ReceiptMac for OtherMac {
        fn mac(&self, input: &[u8]) -> [u8; 32] {
            sha256(input)
        }
    }
    let other = AcceptanceInputs {
        mac: &OtherMac,
        ..inputs
    };
    assert!(validate(&p, &other).is_err());
}

/// S4.18 T3 (WP-D3-18 task 3: "repeated writes byte-identical; verify detects corruption"), SEAM-24 INV-BAK-22 at the
/// builder: a resumed build of the same attempt over the same snapshot puts every repository object (snapshot parts,
/// inventory, manifest with its trailer) under the same key with the same bytes, and asks storage to sign the same
/// manifest body. DENY: one flipped byte in any stored object fails the verify reader.
#[test]
fn s418_t3_a_rebuild_of_the_same_attempt_writes_byte_identical_objects_and_a_flipped_byte_fails_verify()
 {
    let (_, pages) = five_frames();
    let host = Host::new([pages.clone(), pages].concat());
    let first = dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE).unwrap();
    let n = host.stored.borrow().len();
    assert_eq!(n, 5);
    // the retry (CP-005 restarted under the same open attempt): the same request, the same host state
    let second = dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE).unwrap();
    assert_eq!(first, second);
    let stored = host.stored.borrow().clone();
    assert_eq!(stored.len(), 2 * n);
    let (a, b) = stored.split_at(n);
    for ((ka, va), (kb, vb)) in a.iter().zip(b) {
        assert_eq!(ka, kb, "the same key");
        assert_eq!(va, vb, "{ka}: the same bytes");
    }
    // both runs asked storage to sign one manifest body (the host refuses a second, different one)
    let signs = host.bodies(SIGN_MANIFEST);
    assert_eq!(signs.len(), 2);
    assert_eq!(signs[0], signs[1]);
    // ALLOW: every stored object verifies (the manifest signed under the leaf as the anchor)
    let anchor = TrustAnchor::from_spki_der(&host.leaf_spki()).unwrap();
    for (key, bytes) in a {
        let v = verify_object(bytes, &anchor, &crate::trust_anchor::AwsLc)
            .unwrap_or_else(|e| panic!("{key}: {e:?}"));
        assert_eq!(v.signed, key.ends_with(".mf"), "{key}");
    }
    // DENY: one flipped byte anywhere in an object (header, body, trailer) is refused
    for (key, bytes) in a {
        for at in [0, bytes.len() / 2, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[at] ^= 0x01;
            assert!(
                verify_object(&bad, &anchor, &crate::trust_anchor::AwsLc).is_err(),
                "{key}: byte {at} flipped still verifies"
            );
        }
    }
}

#[test]
fn deny_a_read_snapshot_refusal_abandons_then_answers_its_code() {
    let (_, pages) = five_frames();
    let host = Host::new(pages).failing(READ_SNAPSHOT, 1, Fault::Status("ERR_SNAPSHOT_EXPIRED"));
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Err("ERR_SNAPSHOT_EXPIRED")
    );
    assert_eq!(
        host.methods(),
        [
            OPEN_CHECKPOINT,
            READ_SNAPSHOT,
            READ_SNAPSHOT,
            ABANDON_CHECKPOINT
        ]
    );
    let a = AbandonCheckpointRequest::decode(&*host.bodies(ABANDON_CHECKPOINT)[0]).unwrap();
    assert_eq!(a.attempt, ATTEMPT.to_vec());
    assert!(host.stored.borrow().is_empty(), "nothing put");
}

#[test]
fn deny_a_put_refusal_abandons_and_proposes_nothing() {
    let (_, pages) = five_frames();
    let host = Host::new(pages).failing(
        PUT_REPOSITORY_OBJECT,
        1,
        Fault::Status("BAK_REPOSITORY_INTEGRITY"),
    );
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Err("BAK_REPOSITORY_INTEGRITY")
    );
    let methods = host.methods();
    assert_eq!(methods.last(), Some(&ABANDON_CHECKPOINT));
    assert!(!methods.contains(&PROPOSE_CHECKPOINT));
    assert_eq!(
        methods
            .iter()
            .filter(|m| **m == PUT_REPOSITORY_OBJECT)
            .count(),
        2,
        "no put after the refused one"
    );
}

/// S4.18 T2-1d-3a DENY: a `SignManifest` refusal (storage without its leaf key) abandons the attempt; no manifest is
/// put (never an unsigned or placeholder-signed one) and nothing is proposed.
#[test]
fn deny_a_sign_manifest_refusal_abandons_with_no_manifest_put() {
    let (_, pages) = five_frames();
    let host =
        Host::new(pages).failing(SIGN_MANIFEST, 0, Fault::Status("ERR_FEATURE_NOT_INSTALLED"));
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Err("ERR_FEATURE_NOT_INSTALLED")
    );
    let methods = host.methods();
    assert_eq!(methods.last(), Some(&ABANDON_CHECKPOINT));
    assert!(!methods.contains(&PROPOSE_CHECKPOINT));
    assert!(
        host.stored
            .borrow()
            .iter()
            .all(|(k, _)| !k.ends_with(".mf")),
        "no manifest put"
    );
}

#[test]
fn deny_a_single_frame_over_the_bound_is_refused_with_nothing_put() {
    let host = Host::new(vec![page(&[frame(0x01, INLINE, 1)], b"")]);
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Err("ERR_LIMIT_EXCEEDED")
    );
    assert_eq!(
        host.methods(),
        [OPEN_CHECKPOINT, READ_SNAPSHOT, ABANDON_CHECKPOINT]
    );
    // PRESERVE: the same frame under the default bound is one part
    let host = Host::new(vec![page(&[frame(0x01, INLINE, 1)], b"")]);
    assert_eq!(
        dispatch(
            BUILD_CHECKPOINT,
            &build_body(),
            RELEASE,
            &host,
            INLINE_MAX_DEFAULT
        ),
        Ok(ACCEPTANCE.to_vec())
    );
}

const RID_A: [u8; 16] = [0x0A; 16];
const RID_B: [u8; 16] = [0x0B; 16];

/// A page with a top-level `0x22` frame and a grouped (`0xE7`) one, naming record B (10 bytes) before record A (5,000
/// bytes: two chunks at [`INLINE`]).
fn host_with_records() -> Host {
    let mut p = page(&[frame(0x22, 8, 1), frame(0xE7, 8, 2)], b"");
    p.records = vec![
        SnapshotRecord {
            record_id: RID_B.to_vec(),
            stored_length: 7,
            record_ref: b"ref-b".to_vec(),
        },
        SnapshotRecord {
            record_id: RID_A.to_vec(),
            stored_length: 4_900,
            record_ref: b"ref-a".to_vec(),
        },
    ];
    let mut host = Host::new(vec![p]);
    host.images = vec![
        (
            b"ref-a".to_vec(),
            RID_A,
            (0..5_000).map(|i| i as u8).collect(),
        ),
        (b"ref-b".to_vec(), RID_B, vec![0xEE; 10]),
    ];
    host
}

/// S4.18 T2-1e review H1: more records than one inventory part holds at the host's bound (here 4 KiB: about 52
/// entries) are split into as many whole inventory parts as needed, all committed, instead of one oversized part the
/// host refuses.
#[test]
fn allow_more_records_than_one_part_holds_split_into_inventory_parts_at_the_hosts_bound() {
    let n: u8 = 120;
    let mut p = page(&[frame(0x22, 8, 1)], b"");
    let mut host_images = Vec::new();
    for i in 0..n {
        let r = format!("ref-{i:03}").into_bytes();
        p.records.push(SnapshotRecord {
            record_id: [i.wrapping_add(1); 16].to_vec(),
            stored_length: 3,
            record_ref: r.clone(),
        });
        host_images.push((r, [i.wrapping_add(1); 16], vec![i; 3]));
    }
    let mut host = Host::new(vec![p]);
    host.images = host_images;
    let r = dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE);
    assert!(r.is_ok(), "{r:?}");
    let stored = host.stored.borrow().clone();
    let inv: Vec<&(String, Vec<u8>)> = stored
        .iter()
        .filter(|(k, _)| k.starts_with("inv/"))
        .collect();
    assert!(inv.len() >= 3, "{} inventory parts", inv.len());
    let mut total = 0;
    for (_, o) in &inv {
        assert!(o.len() <= INLINE, "an inventory part over the host's bound");
        let c = container::decode(o, &sha256).unwrap();
        total += nv_stx_backup::inventory::decode_part(&c.body)
            .unwrap()
            .len();
    }
    assert_eq!(total, usize::from(n));
    let p = Proposal::decode(host.bodies(PROPOSE_CHECKPOINT)[0].as_slice()).unwrap();
    let p = CheckpointProposal::try_from(&p).unwrap();
    assert_eq!(p.inventory.records, u64::from(n));
    assert_eq!(p.inventory.parts.len(), inv.len());
}

#[test]
fn allow_named_records_are_fetched_in_order_and_put_as_their_rec_parts_then_committed() {
    let host = host_with_records();
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Ok(ACCEPTANCE.to_vec())
    );
    let chunk = (INLINE - container::HEADER_LEN_MIN - 32) as u64;
    let fetched: Vec<(Vec<u8>, u64)> = host
        .bodies(FETCH_RECORDS)
        .iter()
        .map(|b| {
            let r = FetchRecordsRequest::decode(b.as_slice()).unwrap();
            assert_eq!(u64::from(r.max_len), chunk);
            (r.record_ref, r.offset)
        })
        .collect();
    assert_eq!(
        fetched,
        [
            (b"ref-a".to_vec(), 0),
            (b"ref-a".to_vec(), chunk),
            (b"ref-b".to_vec(), 0)
        ]
    );
    let stored = host.stored.borrow().clone();
    let rec: Vec<&(String, Vec<u8>)> = stored
        .iter()
        .filter(|(k, _)| k.starts_with("rec/"))
        .collect();
    let keys: Vec<&str> = rec.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            data_record_key(&RID_A, 0),
            data_record_key(&RID_A, 1),
            data_record_key(&RID_B, 0)
        ]
    );
    // each part is a kind-6 object of sequence 0 whose bodies concatenate to the image
    let image_a: Vec<u8> = rec[..2]
        .iter()
        .flat_map(|(_, o)| {
            let c = container::decode(o, &sha256).unwrap();
            assert_eq!(c.header.kind, ObjectKind::DataRecord);
            assert_eq!(c.header.checkpoint_seq, 0);
            c.body
        })
        .collect();
    assert_eq!(image_a, host.images[0].2);
    let entry = |rid, stored_len, image: &[u8]| Entry {
        record_id: rid,
        stored_len,
        sha256: sha256(image),
        representation: 0x0201,
        security_domain: [0x53; 16],
        op: OP_PRESENT,
    };
    let entries = [
        entry(RID_A, 4_900, &host.images[0].2),
        entry(RID_B, 7, &host.images[1].2),
    ];
    let (_, inv) = stored.iter().find(|(k, _)| k.starts_with("inv/")).unwrap();
    let inv = container::decode(inv, &sha256).unwrap();
    assert_eq!(inventory::decode_part(&inv.body).unwrap(), entries);
    let p = Proposal::decode(host.bodies(PROPOSE_CHECKPOINT)[0].as_slice()).unwrap();
    let p = CheckpointProposal::try_from(&p).unwrap();
    assert_eq!(
        p.inventory.merkle_root,
        inventory::merkle_root(&entries, &sha256).unwrap()
    );
    assert_eq!((p.inventory.records, p.inventory.stored_bytes), (2, 4_907));
    let objects: Vec<RecObject> = rec
        .iter()
        .map(|(k, o)| (k.clone(), sha256(o), o.len() as u64))
        .collect();
    assert_eq!(
        p.data,
        inventory::data_commitment(&objects, &sha256).unwrap()
    );
    assert!(p.segments.is_empty());
}

#[test]
fn deny_an_image_digest_other_than_the_fetched_bytes_abandons_with_no_inventory_or_manifest() {
    let mut host = host_with_records();
    host.bad_digest = true;
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Err("ERR_MALFORMED_MESSAGE")
    );
    assert_eq!(host.methods().last(), Some(&ABANDON_CHECKPOINT));
    assert!(
        host.stored
            .borrow()
            .iter()
            .all(|(k, _)| k.starts_with("rec/"))
    );
    assert!(host.bodies(PROPOSE_CHECKPOINT).is_empty());
}

#[test]
fn deny_a_proposal_with_no_answer_is_outcome_unknown_and_abandons_nothing() {
    // (S4.18 T6-1b) no answer to the proposal and to each of its identical resends
    let tries = 1 + PROPOSE_RESENDS as usize;
    let (_, pages) = five_frames();
    let host = Host::new(pages).failing_times(
        PROPOSE_CHECKPOINT,
        0,
        tries,
        Fault::NoAnswer(RequestError::Timeout),
    );
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Err("ERR_OUTCOME_UNKNOWN")
    );
    assert_eq!(host.methods().last(), Some(&PROPOSE_CHECKPOINT));
    assert!(!host.methods().contains(&ABANDON_CHECKPOINT));
    let sent = host.bodies(PROPOSE_CHECKPOINT);
    assert_eq!(sent.len(), tries, "bounded: the proposal and its resends");
    assert!(sent.iter().all(|b| *b == sent[0]), "every resend identical");
    // (T6-1b) a session gone with the answer is never resent: nothing more can reach the host
    let (_, pages) = five_frames();
    let host = Host::new(pages).failing(
        PROPOSE_CHECKPOINT,
        0,
        Fault::NoAnswer(RequestError::SessionEnded),
    );
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Err("ERR_OUTCOME_UNKNOWN")
    );
    assert_eq!(host.bodies(PROPOSE_CHECKPOINT).len(), 1);
    assert!(!host.methods().contains(&ABANDON_CHECKPOINT));
    // PRESERVE: a host refusal of the proposal abandons
    let (_, pages) = five_frames();
    let host = Host::new(pages).failing(
        PROPOSE_CHECKPOINT,
        0,
        Fault::Status("ERR_FAILED_PREREQUISITE"),
    );
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Err("ERR_FAILED_PREREQUISITE")
    );
    assert_eq!(host.methods().last(), Some(&ABANDON_CHECKPOINT));
}

/// S4.18 T6-1b (ruling D-2, SEAM-24 §6.2 INV-BAK-04) ALLOW: a lost proposal answer is resolved by one identical resend,
/// whose answer (the kernel's committed acceptance) is the build's; nothing is abandoned.
#[test]
fn d2_allow_a_lost_proposal_answer_is_resolved_by_one_identical_resend() {
    let (_, pages) = five_frames();
    let host = Host::new(pages).failing(
        PROPOSE_CHECKPOINT,
        0,
        Fault::NoAnswer(RequestError::Timeout),
    );
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Ok(ACCEPTANCE.to_vec())
    );
    let sent = host.bodies(PROPOSE_CHECKPOINT);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the resend is the identical proposal");
    assert!(!host.methods().contains(&ABANDON_CHECKPOINT));
    // DENY: a refused resend after a lost answer proves nothing about the first send: unknown, never abandoned
    let (_, pages) = five_frames();
    let host = Host::new(pages).failing(
        PROPOSE_CHECKPOINT,
        1,
        Fault::Status("ERR_CONCEALED_NOT_FOUND"),
    );
    // the first send reaches the host and its answer is lost; the fault answers the resend
    let first = std::cell::Cell::new(true);
    struct LoseFirst<'a> {
        host: &'a Host,
        first: &'a std::cell::Cell<bool>,
    }
    impl RecoveryCalls for LoseFirst<'_> {
        fn call(&self, method: u16, body: &[u8]) -> Result<Reply, RequestError> {
            let r = self.host.call(method, body);
            if method == PROPOSE_CHECKPOINT && self.first.replace(false) {
                return Err(RequestError::Timeout);
            }
            r
        }
    }
    let lose = LoseFirst {
        host: &host,
        first: &first,
    };
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &lose, INLINE),
        Err("ERR_OUTCOME_UNKNOWN")
    );
    assert_eq!(host.bodies(PROPOSE_CHECKPOINT).len(), 2);
    assert!(!host.methods().contains(&ABANDON_CHECKPOINT));
}

/// S4.18 T6-1b (ruling D-2, SEAM-24 §6.2 INV-BAK-01) ALLOW: one transient put refusal (`ERR_DEPENDENCY_UNAVAILABLE`,
/// class `backoff`) is retried with the same bytes and the build is accepted, nothing abandoned.
#[test]
fn d2_allow_one_transient_put_refusal_is_retried_and_the_build_is_accepted() {
    let (_, pages) = five_frames();
    let host = Host::new(pages).failing(
        PUT_REPOSITORY_OBJECT,
        0,
        Fault::Status("ERR_DEPENDENCY_UNAVAILABLE"),
    );
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Ok(ACCEPTANCE.to_vec())
    );
    let puts = host.bodies(PUT_REPOSITORY_OBJECT);
    assert_eq!(puts[0], puts[1], "the retry is the same put");
    assert!(!host.methods().contains(&ABANDON_CHECKPOINT));
    assert_eq!(host.bodies(PROPOSE_CHECKPOINT).len(), 1);
}

/// S4.18 T6-1b (ruling D-2) DENY: a destination refusing every put exhausts the bounded budget (the put and
/// [`PUT_RETRIES`] retries, waits within [`retry_wait`]'s sum): the attempt is abandoned with the code and no manifest is
/// signed or put and nothing is proposed. A non-transient refusal and a put with no answer are never retried.
#[test]
fn d2_deny_an_exhausted_put_budget_abandons_and_proposes_nothing() {
    let tries = 1 + PUT_RETRIES as usize;
    let (_, pages) = five_frames();
    let host = Host::new(pages).failing_times(
        PUT_REPOSITORY_OBJECT,
        0,
        tries + 1,
        Fault::Status("ERR_DEPENDENCY_UNAVAILABLE"),
    );
    let started = std::time::Instant::now();
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Err("ERR_DEPENDENCY_UNAVAILABLE")
    );
    let waited: Duration = (0..PUT_RETRIES).map(retry_wait).sum();
    assert!(started.elapsed() >= waited, "backoff between the retries");
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    let puts = host.bodies(PUT_REPOSITORY_OBJECT);
    assert_eq!(puts.len(), tries, "bounded");
    assert!(puts.iter().all(|b| *b == puts[0]));
    assert_eq!(host.methods().last(), Some(&ABANDON_CHECKPOINT));
    assert!(host.bodies(SIGN_MANIFEST).is_empty());
    assert!(host.bodies(PROPOSE_CHECKPOINT).is_empty());
    assert!(host.stored.borrow().is_empty());
    // a non-transient refusal (class after_change) and a put with no answer: one put, abandoned
    for (fault, code) in [
        (Fault::Status("ERR_NOT_AVAILABLE"), "ERR_NOT_AVAILABLE"),
        (
            Fault::NoAnswer(RequestError::Timeout),
            "ERR_DEADLINE_EXCEEDED",
        ),
    ] {
        let (_, pages) = five_frames();
        let host = Host::new(pages).failing(PUT_REPOSITORY_OBJECT, 0, fault);
        assert_eq!(
            dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
            Err(code)
        );
        assert_eq!(host.bodies(PUT_REPOSITORY_OBJECT).len(), 1, "{code}");
        assert_eq!(host.methods().last(), Some(&ABANDON_CHECKPOINT), "{code}");
        assert!(host.bodies(PROPOSE_CHECKPOINT).is_empty(), "{code}");
    }
}

#[test]
fn deny_an_open_refusal_answers_its_code_and_abandons_nothing() {
    let host =
        Host::new(Vec::new()).failing(OPEN_CHECKPOINT, 0, Fault::Status("ERR_CONCEALED_NOT_FOUND"));
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Err("ERR_CONCEALED_NOT_FOUND")
    );
    assert_eq!(host.methods(), [OPEN_CHECKPOINT]);
}

#[test]
fn another_method_or_a_malformed_body_calls_no_host_method() {
    let host = Host::new(Vec::new());
    for m in [0x0299, OPEN_CHECKPOINT, 0x0101] {
        assert_eq!(
            dispatch(m, &build_body(), RELEASE, &host, INLINE),
            Err(NO_METHOD_STATUS),
            "{m:#06x}"
        );
    }
    // no policy, or an all-zero one
    for body in [
        Vec::new(),
        BuildCheckpointRequest {
            policy: vec![0; 16],
            ..BuildCheckpointRequest::default()
        }
        .encode_to_vec(),
        vec![0xFF, 0xFF],
    ] {
        assert_eq!(
            dispatch(BUILD_CHECKPOINT, &body, RELEASE, &host, INLINE),
            Err("ERR_MALFORMED_MESSAGE")
        );
    }
    assert!(host.methods().is_empty());
}

/// (S4.18 T2-1e-2b) A key version of the record's sealed header as storage serves it.
fn key_of(id: u8, version: u64, provider: u8) -> KeyDep {
    KeyDep {
        security_domain: vec![0x53; 16],
        purpose: 1,
        key_id: vec![id; 16],
        key_version: version,
        bep: vec![0xBE; 16],
        provider: vec![provider; 16],
        wrap_alg: 1,
    }
}

/// [`host_with_records`] with both records sealed: A under key 0x0A v1 of provider 0xA0, B under key 0x0B v2 of
/// provider 0xB0, each with its own envelope.
fn sealed_host() -> Host {
    let mut host = host_with_records();
    host.sealed = vec![
        (RID_A, vec![0xEA; 72], Some(key_of(0x0A, 1, 0xA0))),
        (RID_B, vec![0xEB; 72], Some(key_of(0x0B, 2, 0xB0))),
    ];
    host
}

/// S4.18 T2-1e-2b ALLOW: two sealed records (A in two chunks) are backed up with their envelopes in one kind-13 `env/`
/// part (entries ascending by record ID, the stored envelopes verbatim, no key bytes), the proposal lists exactly their
/// two key versions (two providers, one dependency each) with digest v2, its envelope commitment is that part's root,
/// count and receipt, and the signed manifest binds the same root and keys (nv-stx7's I3); the receipt index counts
/// the env/ part.
#[test]
fn allow_sealed_records_put_their_envelopes_in_an_env_part_and_list_their_key_versions() {
    let host = sealed_host();
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Ok(ACCEPTANCE.to_vec())
    );
    let stored = host.stored.borrow().clone();
    let env: Vec<&(String, Vec<u8>)> = stored
        .iter()
        .filter(|(k, _)| k.starts_with("env/"))
        .collect();
    let ck = CheckpointId::from_bytes(CK).unwrap();
    assert_eq!(
        env.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        [envelope_part_key(1, &ck, 0)]
    );
    let c = container::decode(&env[0].1, &sha256).unwrap();
    assert_eq!(
        (
            c.header.kind,
            c.header.checkpoint_seq,
            c.header.encryption_code
        ),
        (ObjectKind::EnvelopePart, 1, ENCRYPTION_NONE)
    );
    let want = vec![
        EnvelopeEntry {
            record_id: RID_A,
            envelope: vec![0xEA; 72],
        },
        EnvelopeEntry {
            record_id: RID_B,
            envelope: vec![0xEB; 72],
        },
    ];
    // the oracle: the part body is exactly the two entries laid out by hand (record ID, u16 length, envelope)
    let mut body = Vec::new();
    for (rid, fill) in [(RID_A, 0xEA), (RID_B, 0xEB)] {
        body.extend_from_slice(&rid);
        body.extend_from_slice(&72u16.to_be_bytes());
        body.extend_from_slice(&[fill; 72]);
    }
    assert_eq!(c.body, body);
    assert_eq!(envelope::decode_part(&c.body).unwrap(), want);
    let p = Proposal::decode(host.bodies(PROPOSE_CHECKPOINT)[0].as_slice()).unwrap();
    let p = CheckpointProposal::try_from(&p).unwrap();
    let keys = vec![
        nv_stx_backup::wire::key_dep(&key_of(0x0A, 1, 0xA0)).unwrap(),
        nv_stx_backup::wire::key_dep(&key_of(0x0B, 2, 0xB0)).unwrap(),
    ];
    assert_eq!(p.key_dependencies, keys);
    assert_eq!(
        Some(p.key_dependencies_digest),
        key_dependencies_digest(&keys, &sha256)
    );
    assert_eq!(
        (p.envelopes.merkle_root, p.envelopes.records),
        (envelope::merkle_root(&want, &sha256).unwrap(), 2)
    );
    assert_eq!(p.envelopes.parts.len(), 1);
    assert_eq!(p.envelopes.parts[0].key, env[0].0);
    assert_eq!(p.envelopes.parts[0].sha256, sha256(&env[0].1));
    // one snapshot part, one inventory part and the env/ part come before the manifest
    assert_eq!(p.manifest_readback.read_after_receipt_index, 2);
    // the signed manifest binds the same root and key versions
    let (_, mf) = stored.iter().find(|(k, _)| k.ends_with(".mf")).unwrap();
    let m = Manifest::decode(container::decode(mf, &sha256).unwrap().body.as_slice()).unwrap();
    assert_eq!(
        m.envelopes.unwrap().merkle_root,
        p.envelopes.merkle_root.to_vec()
    );
    assert_eq!(m.key_dependencies.len(), 2);
}

/// S4.18 T2-1e-2b (SEAM-15 P4): a plaintext checkpoint puts no `env/` part, lists no key version and commits to the
/// empty envelope root, 0 records and no part.
#[test]
fn allow_a_plaintext_checkpoint_puts_no_env_part_and_lists_no_key() {
    let host = host_with_records();
    assert_eq!(
        dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
        Ok(ACCEPTANCE.to_vec())
    );
    assert!(
        host.stored
            .borrow()
            .iter()
            .all(|(k, _)| !k.starts_with("env/"))
    );
    let p = Proposal::decode(host.bodies(PROPOSE_CHECKPOINT)[0].as_slice()).unwrap();
    let p = CheckpointProposal::try_from(&p).unwrap();
    assert!(p.key_dependencies.is_empty());
    assert_eq!(p.envelopes, EnvelopeCommitment::empty(&sha256));
    assert_eq!(
        Some(p.key_dependencies_digest),
        key_dependencies_digest(&[], &sha256)
    );
}

/// S4.18 T2-1e-2b DENY: a `FetchRecords` answer whose envelope, or whose key version, differs from the record's first
/// answer fails the attempt (`ERR_MALFORMED_MESSAGE`, abandoned): no `env/` part, no inventory or manifest, no proposal.
/// So does an envelope without a key version.
#[test]
fn deny_an_envelope_or_key_that_changes_between_chunks_or_comes_alone_fails_the_attempt() {
    for drift in [Some(false), Some(true), None] {
        let mut host = sealed_host();
        host.drift = drift;
        if drift.is_none() {
            // an envelope with no key version
            host.sealed[1].2 = None;
        }
        assert_eq!(
            dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
            Err("ERR_MALFORMED_MESSAGE"),
            "{drift:?}"
        );
        assert_eq!(host.methods().last(), Some(&ABANDON_CHECKPOINT));
        assert!(
            host.stored
                .borrow()
                .iter()
                .all(|(k, _)| k.starts_with("rec/")),
            "{drift:?}"
        );
        assert!(host.bodies(PROPOSE_CHECKPOINT).is_empty());
    }
}

/// S4.18 T6-1 (WP-D3-18 task 6, CT-BAK-06): the builder's fault points. Each test arms its own attempt (the scripted
/// ticket names it), so a parallel builder test never sees a point fire.
#[cfg(feature = "failpoints")]
mod failpoints {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::failpoints::{self as fp, Action, Failpoint};

    /// Disarms the attempt when the test ends, pass or fail.
    struct Disarm([u8; 16]);
    impl Drop for Disarm {
        fn drop(&mut self) {
            fp::disarm(self.0);
        }
    }

    fn counter() -> (Arc<AtomicUsize>, fp::Hook) {
        let n = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&n);
        (
            n,
            Arc::new(move || {
                c.fetch_add(1, Ordering::SeqCst);
            }),
        )
    }

    /// CT-BAK-06 DENY at each point: `Stop` runs its hook once, then no later host method is called, no
    /// `AbandonCheckpoint` goes out (a killed builder abandons nothing) and the answer is the unknown outcome.
    #[test]
    fn ct_bak_06_a_stop_at_each_point_sends_nothing_more_and_abandons_nothing() {
        for (i, (point, last)) in [
            (Failpoint::AfterData, PUT_REPOSITORY_OBJECT),
            (Failpoint::AfterManifest, PUT_REPOSITORY_OBJECT),
            (Failpoint::AfterPropose, PROPOSE_CHECKPOINT),
        ]
        .into_iter()
        .enumerate()
        {
            let attempt = [0xD0 + u8::try_from(i).unwrap(); 16];
            let _g = Disarm(attempt);
            let (runs, hook) = counter();
            fp::arm(attempt, point, Action::Stop(hook), 1);
            let (_, pages) = five_frames();
            let host = Host::new(pages).of_attempt(attempt);
            assert_eq!(
                dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
                Err("ERR_DEPENDENCY_UNAVAILABLE"),
                "{}",
                point.name()
            );
            assert_eq!(runs.load(Ordering::SeqCst), 1, "{}", point.name());
            let methods = host.methods();
            assert_eq!(methods.last(), Some(&last), "{}", point.name());
            assert!(!methods.contains(&ABANDON_CHECKPOINT), "{}", point.name());
            assert_eq!(fp::remaining(attempt, point), 0, "the hit is spent");
            let puts = host.bodies(PUT_REPOSITORY_OBJECT).len();
            let signs = host.bodies(SIGN_MANIFEST).len();
            match point {
                // the parts are put; no manifest is signed or put, nothing is proposed
                Failpoint::AfterData => {
                    assert_eq!((signs, methods.contains(&PROPOSE_CHECKPOINT)), (0, false));
                    assert!(
                        host.stored
                            .borrow()
                            .iter()
                            .all(|(k, _)| !k.ends_with(".mf"))
                    );
                    assert!(puts >= 2);
                }
                // the manifest is put; nothing is proposed
                Failpoint::AfterManifest => {
                    assert_eq!((signs, methods.contains(&PROPOSE_CHECKPOINT)), (1, false));
                    assert!(host.stored.borrow().iter().any(|(k, _)| k.ends_with(".mf")));
                }
                // the proposal went out once
                Failpoint::AfterPropose => assert_eq!(host.bodies(PROPOSE_CHECKPOINT).len(), 1),
            }
        }
    }

    /// CT-BAK-06 ALLOW: with every point armed elsewhere (another attempt) the build is the plain one, and the host's
    /// acceptance is the answer.
    #[test]
    fn ct_bak_06_a_point_armed_for_another_attempt_never_fires() {
        let other = [0xD8; 16];
        let _g = Disarm(other);
        let (runs, hook) = counter();
        for p in Failpoint::ALL {
            fp::arm(other, p, Action::Stop(Arc::clone(&hook)), 1);
        }
        let (_, pages) = five_frames();
        let host = Host::new(pages).of_attempt([0xD9; 16]);
        assert_eq!(
            dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
            Ok(ACCEPTANCE.to_vec())
        );
        assert_eq!(runs.load(Ordering::SeqCst), 0);
        assert!(Failpoint::ALL.iter().all(|p| fp::remaining(other, *p) == 1));
    }

    /// CT-BAK-06 ALLOW: `Continue` runs its hook once and the build completes with the host's acceptance.
    #[test]
    fn ct_bak_06_a_continue_runs_its_hook_and_the_build_completes() {
        let attempt = [0xDA; 16];
        let _g = Disarm(attempt);
        let (runs, hook) = counter();
        fp::arm(attempt, Failpoint::AfterData, Action::Continue(hook), 1);
        let (_, pages) = five_frames();
        let host = Host::new(pages).of_attempt(attempt);
        assert_eq!(
            dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
            Ok(ACCEPTANCE.to_vec())
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert!(!host.methods().contains(&ABANDON_CHECKPOINT));
    }

    /// INV-BAK-04 (CT-BAK-06 after the proposal): `DropReply` drops the host's answer. (S4.18 T6-1b) With every answer
    /// dropped (the proposal and its [`PROPOSE_RESENDS`] identical resends) the outcome is unknown, nothing is
    /// abandoned, and the proposal kept is the one sent; with one answer dropped the resend's answer is the build's.
    #[test]
    fn ct_bak_06_a_dropped_proposal_answer_is_outcome_unknown_and_keeps_the_sent_proposal() {
        let attempt = [0xDB; 16];
        let _g = Disarm(attempt);
        fp::arm(
            attempt,
            Failpoint::AfterPropose,
            Action::DropReply,
            1 + PROPOSE_RESENDS,
        );
        let (_, pages) = five_frames();
        let host = Host::new(pages).of_attempt(attempt);
        assert_eq!(
            dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
            Err("ERR_OUTCOME_UNKNOWN")
        );
        let methods = host.methods();
        assert_eq!(methods.last(), Some(&PROPOSE_CHECKPOINT));
        assert!(!methods.contains(&ABANDON_CHECKPOINT));
        let sent = host.bodies(PROPOSE_CHECKPOINT);
        assert_eq!(sent.len(), 1 + PROPOSE_RESENDS as usize);
        assert!(sent.iter().all(|b| *b == sent[0]));
        assert_eq!(fp::take_dropped(attempt), sent.last().cloned());
        // one answer dropped: the identical resend's answer is the build's
        let attempt = [0xDD; 16];
        let _g3 = Disarm(attempt);
        fp::arm(attempt, Failpoint::AfterPropose, Action::DropReply, 1);
        let (_, pages) = five_frames();
        let host = Host::new(pages).of_attempt(attempt);
        assert_eq!(
            dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
            Ok(ACCEPTANCE.to_vec())
        );
        let sent = host.bodies(PROPOSE_CHECKPOINT);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0], sent[1]);
        assert_eq!(fp::take_dropped(attempt), Some(sent[0].clone()));
        // DropReply before the proposal is a miss: the build completes
        let attempt = [0xDC; 16];
        let _g2 = Disarm(attempt);
        fp::arm(attempt, Failpoint::AfterData, Action::DropReply, 1);
        let (_, pages) = five_frames();
        let host = Host::new(pages).of_attempt(attempt);
        assert_eq!(
            dispatch(BUILD_CHECKPOINT, &build_body(), RELEASE, &host, INLINE),
            Ok(ACCEPTANCE.to_vec())
        );
    }
}
