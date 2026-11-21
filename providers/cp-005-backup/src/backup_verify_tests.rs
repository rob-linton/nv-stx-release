//! S4.18 B3a: CP-005's `namespaces.backup_policies.verify` over a fake agent forward (the verify route ruling of 15
//! November 2026, condition 6; nv-stx's verify-ids ruling; nv-stx3's trust_anchor ruling). Every key is generated at
//! test time; no key text is committed.
//! ALLOW: a loopback repository's checkpoint verifies green against the caller's anchor; the keys and IDs come from
//! the policy read, never the client; the answer names only the anchor's fingerprint.
//! DENY: another key's anchor and a tampered `.seal` are reported verify failures (200, `verified: false`), never a
//! 5xx; a missing checkpoint is storage's typed `IO_NOT_FOUND`; a bad or overflowing `seq` and a malformed or
//! private-key-shaped anchor are 400 before anything is sent; another namespace's policy, a non-owner and another
//! tenant's principal are one concealed answer; a policy deleted after the get refuses the verify (the race); a
//! dispatch claiming node authority is refused before anything is sent.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;
use std::collections::BTreeMap;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_backup::container::{
    self, Container, ContainerHeader, ENCRYPTION_NONE, FLAG_SIGNED_TRAILER, ObjectKind,
    SIG_ALG_ECDSA_P256_SHA256, SignedTrailer,
};
use nv_stx_backup::verify::{P256_SPKI_PREFIX, TrailerCrypto};
use nv_stx_errors::io;

use super::*;
use crate::trust_anchor::encode;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const PSG: u64 = 7;
const POLICY: [u8; 16] = [0xb1; 16];
const REPO: [u8; 16] = [0xb2; 16];
const DEST: &str = "d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5";
const SEQ: u64 = 5;

fn authority(kind: dispatch::AuthorityKind) -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: kind as i32,
        id: CLUSTER.to_vec(),
    }
}

fn principal(home: [u8; 16], kind: dispatch::AuthorityKind) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: PRINCIPAL.to_vec(),
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 1,
        authority: Some(authority(kind)),
    }
}

fn policy_text() -> String {
    BackupPolicyId::from_bytes(POLICY).unwrap().to_text()
}

fn repo() -> RepositoryId {
    RepositoryId::from_bytes(REPO).unwrap()
}

/// The verify's dispatch as the agent sends it: fields 3, 4, 14 and 6, no field 9.
fn request(body: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OPERATION.into(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: TENANT.to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: NS.to_vec(),
            },
        ],
        path_params: vec![dispatch::PathParam {
            name: "policy_id".into(),
            value: policy_text(),
        }],
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        authority: Some(authority(dispatch::AuthorityKind::Cluster)),
        principal: Some(principal(TENANT, dispatch::AuthorityKind::Cluster)),
        principal_state_generation: PSG,
        ..DispatchRequest::default()
    }
}

fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

fn spki(kp: &EcdsaKeyPair) -> Vec<u8> {
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(kp.public_key().as_ref());
    der
}

fn body(seq: &str, anchor: &str) -> String {
    format!(r#"{{"seq":"{seq}","trust_anchor":"{anchor}"}}"#)
}

/// The manifest of checkpoint `ck` at `seq` of this namespace's repository (`base_seq` varies its content).
fn manifest_of(ck: CheckpointId, seq: u64, base_seq: u64) -> nv_stx_backup::wire::Manifest {
    nv_stx_backup::wire::Manifest {
        repository: REPO.to_vec(),
        checkpoint_id: ck.as_bytes().to_vec(),
        seq,
        kind: 1,
        base_seq,
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        ..nv_stx_backup::wire::Manifest::default()
    }
}

/// The acceptance's `manifest_digest` of `m`: its commitment, stripped.
fn digest_of(m: &nv_stx_backup::wire::Manifest) -> Vec<u8> {
    use nv_stx_backup::manifest::{commitment, strip};
    commitment(&strip(m), &|b| AwsLc.sha256(b)).to_vec()
}

/// One NXBK object of this namespace's repository, signed by `signer` when given.
fn object(kind: ObjectKind, seq: u64, signer: Option<&EcdsaKeyPair>) -> Vec<u8> {
    // (S4.18 T2-1d-3a) a manifest signs its domain-tagged input: its body is a manifest naming this scope and seq
    let body = if kind == ObjectKind::Manifest {
        use prost::Message as _;
        manifest_of(ck(), seq, 0).encode_to_vec()
    } else {
        b"checkpoint body".to_vec()
    };
    wrap(kind, seq, signer, body)
}

/// `body` in an NXBK container of this namespace's repository, signed by `signer` when given.
fn wrap(kind: ObjectKind, seq: u64, signer: Option<&EcdsaKeyPair>, body: Vec<u8>) -> Vec<u8> {
    let header = ContainerHeader {
        kind,
        flags: if signer.is_some() {
            FLAG_SIGNED_TRAILER
        } else {
            0
        },
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NS).unwrap(),
        subject: Id128::from_bytes(REPO).unwrap(),
        checkpoint_seq: seq,
        encryption_code: ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let trailer = signer.map(|kp| {
        let input = container::signing_input(&header, &body, &|b| AwsLc.sha256(b)).unwrap();
        let sig = kp.sign(&SystemRandom::new(), &input).unwrap();
        SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: AwsLc.sha256(&spki(kp)),
            signature: sig.as_ref().to_vec(),
        }
    });
    let c = Container {
        header,
        body,
        trailer,
    };
    container::encode(&c, &|b| AwsLc.sha256(b)).unwrap()
}

/// The checkpoint the seal of `SEQ` names.
fn ck() -> CheckpointId {
    CheckpointId::from_bytes([0xC5; 16]).unwrap()
}

/// The seal the storage kernel stores for `SEQ` (S4.18 T2-1d-3a): an `NXBK` kind-8 container whose body is the
/// acceptance of [`ck`] and whose trailer is `kp`'s signature over the seal signing input.
fn seal(kp: &EcdsaKeyPair) -> Vec<u8> {
    seal_of(kp, acceptance(kp))
}

/// The kind-8 seal of the acceptance `body` (signed by `kp`).
fn seal_of(kp: &EcdsaKeyPair, body: Vec<u8>) -> Vec<u8> {
    let a = <nv_stx_backup::wire::Acceptance as prost::Message>::decode(body.as_slice()).unwrap();
    let c = Container {
        header: ContainerHeader {
            kind: ObjectKind::Seal,
            flags: FLAG_SIGNED_TRAILER,
            tenant: TenantId::from_bytes(TENANT).unwrap(),
            namespace: NamespaceId::from_bytes(NS).unwrap(),
            subject: Id128::from_bytes(REPO).unwrap(),
            checkpoint_seq: SEQ,
            encryption_code: ENCRYPTION_NONE,
            required_caps: Vec::new(),
            ext: Vec::new(),
        },
        body,
        trailer: Some(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: AwsLc.sha256(&spki(kp)),
            signature: a.signature,
        }),
    };
    container::encode(&c, &|b| AwsLc.sha256(b)).unwrap()
}

/// The acceptance of [`ck`] at `SEQ`, signed by `kp` over the seal signing input.
fn acceptance(kp: &EcdsaKeyPair) -> Vec<u8> {
    acceptance_of(kp, ck(), digest_of(&manifest_of(ck(), SEQ, 0)))
}

/// The acceptance of checkpoint `ck` at `SEQ` with `manifest_digest`, signed by `kp` over the seal signing input.
fn acceptance_of(kp: &EcdsaKeyPair, ck: CheckpointId, manifest_digest: Vec<u8>) -> Vec<u8> {
    use prost::Message as _;
    let mut a = nv_stx_backup::wire::Acceptance {
        checkpoint_id: ck.as_bytes().to_vec(),
        seq: SEQ,
        barrier_ts: 7,
        manifest_digest,
        accepted_commit_ts: 9,
        signer_spki_sha256: AwsLc.sha256(&spki(kp)).to_vec(),
        ..nv_stx_backup::wire::Acceptance::default()
    };
    let input = nv_stx_backup::manifest::seal_signing_input(&a);
    a.signature = kp
        .sign(&SystemRandom::new(), &input)
        .unwrap()
        .as_ref()
        .to_vec();
    a.encode_to_vec()
}

/// A checkpoint `SEQ` of the repository signed by `kp`, with the descriptor.
fn repository(kp: &EcdsaKeyPair) -> BTreeMap<String, Vec<u8>> {
    let [seal_k, mf, desc] = keys_for(SEQ, &ck());
    BTreeMap::from([
        (seal_k, seal(kp)),
        (mf, object(ObjectKind::Manifest, SEQ, Some(kp))),
        (desc, object(ObjectKind::Repository, 0, None)),
    ])
}

fn policy_answer() -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: format!(
            r#"{{"dest_id":"{DEST}","repository_id":"{}","destination":{{"kind":"development_loopback","bucket":"bak","prefix":"site-a"}}}}"#,
            repo().to_text()
        )
        .into_bytes(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

fn problem(code: ErrorCode) -> DispatchResponse {
    dispatch::problem_response(code, &RID).unwrap()
}

/// The agent and storage as CP-005 sees them: the policy read answers `policy`; a repository read answers the stored
/// object, `IO_NOT_FOUND` for a missing one, or the concealed not-found once the policy is `deleted`.
struct Fake {
    policy: Forwarded,
    objects: BTreeMap<String, Vec<u8>>,
    deleted: bool,
    gets: RefCell<Vec<DispatchRequest>>,
    reads: RefCell<Vec<DispatchRequest>>,
}

impl Fake {
    fn new(objects: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            policy: Forwarded::Answered(policy_answer()),
            objects,
            deleted: false,
            gets: RefCell::new(Vec::new()),
            reads: RefCell::new(Vec::new()),
        }
    }
    fn sent(&self) -> usize {
        self.gets.borrow().len() + self.reads.borrow().len()
    }
}

impl MetadataForward for Fake {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.gets.borrow_mut().push(inner.clone());
        match &self.policy {
            Forwarded::Answered(r) => Forwarded::Answered(r.clone()),
            Forwarded::NotSent => Forwarded::NotSent,
            Forwarded::Unknown => Forwarded::Unknown,
        }
    }
    fn repository_get(&self, inner: &DispatchRequest) -> Forwarded {
        self.reads.borrow_mut().push(inner.clone());
        if self.deleted {
            return Forwarded::Answered(problem(err::ERR_CONCEALED_NOT_FOUND));
        }
        let b: serde_json::Value = serde_json::from_slice(&inner.body).unwrap();
        let key = b["key"].as_str().unwrap();
        Forwarded::Answered(self.objects.get(key).map_or_else(
            || problem(io::IO_NOT_FOUND),
            |bytes| DispatchResponse {
                status: 200,
                body: bytes.clone(),
                etag_revision: None,
                audit_ref: Vec::new(),
            },
        ))
    }
}

fn json(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn detail(r: &DispatchResponse) -> String {
    json(r)["detail_code"].as_str().unwrap_or("").to_owned()
}

/// ALLOW (condition 6): a loopback repository verifies green. One policy read naming only the path's policy, then
/// exactly three repository reads of the derived keys, each naming the policy read's Destination and repository and the
/// open dispatch's caller (no field 3, no field 9). The 200 carries the anchor's fingerprint, never the anchor, and
/// states the result holds against the caller-supplied anchor; nothing is written (no ETag, no audit reference).
#[test]
fn allow_a_loopback_repository_verifies_green() {
    let kp = key();
    let anchor = encode(&spki(&kp));
    let fake = Fake::new(repository(&kp));
    let r = verify(&request(&body("5", &anchor)), &fake);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.etag_revision, None);
    assert!(r.audit_ref.is_empty());
    let v = json(&r);
    assert_eq!(v["verified"], true, "{v}");
    assert_eq!(v["objects"], 3);
    assert_eq!(v["refused"], serde_json::json!([]));
    assert_eq!(v["policy_id"], policy_text().as_str());
    assert_eq!(v["seq"], "5");
    assert_eq!(v["verified_against"], VERIFIED_AGAINST);
    let fp: String = AwsLc
        .sha256(&spki(&kp))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(v["trust_anchor_sha256"], fp.as_str());
    assert!(!String::from_utf8_lossy(&r.body).contains(&anchor));
    let gets = fake.gets.borrow();
    let [get] = gets.as_slice() else {
        panic!("{}", gets.len())
    };
    assert_eq!(get.operation, dispatch::OPERATION_BACKUP_POLICY_GET);
    assert_eq!(
        json(&DispatchResponse {
            body: get.body.clone(),
            ..policy_answer()
        }),
        serde_json::json!({ "policy_id": policy_text() })
    );
    let reads = fake.reads.borrow();
    assert_eq!(reads.len(), MAX_READS);
    let keys: Vec<String> = reads
        .iter()
        .map(|q| {
            let b: serde_json::Value = serde_json::from_slice(&q.body).unwrap();
            assert_eq!(b["dest_id"], DEST);
            assert_eq!(b["repository_id"], repo().to_text().as_str());
            assert_eq!(q.operation, dispatch::OPERATION_REPOSITORY_GET);
            b["key"].as_str().unwrap().to_owned()
        })
        .collect();
    // S4.18 T2-1d: the seal first, then the manifest of the checkpoint it names
    assert_eq!(
        keys,
        [
            "ckpt/0000000000000005.seal",
            "ckpt/0000000000000005-c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5.mf",
            "repository"
        ]
    );
    for q in gets.iter().chain(reads.iter()) {
        assert_eq!(q.request_id, RID.to_vec());
        assert_eq!(q.target_chain, request("").target_chain);
        assert_eq!(q.principal, request("").principal);
        assert_eq!(q.principal_state_generation, PSG);
        assert!(q.authority.is_none() && q.idempotency.is_none());
    }
}

/// DENY, reported (condition 6; trust_anchor ruling (e)): a `.seal` changed after signing, and an anchor of another key,
/// are 200 with `verified: false`, each refused object named by key and reason; never a 5xx.
#[test]
fn deny_a_tampered_seal_or_another_keys_anchor_is_a_reported_failure() {
    let kp = key();
    let mut objects = repository(&kp);
    let seal = keys_for(SEQ, &ck())[0].clone();
    let bytes = objects.get_mut(&seal).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    let fake = Fake::new(objects);
    let r = verify(&request(&body("5", &encode(&spki(&kp)))), &fake);
    assert_eq!(r.status, 200);
    let v = json(&r);
    assert_eq!(v["verified"], false);
    // a seal that does not verify names no checkpoint: no manifest is read, the descriptor still is
    assert_eq!(v["objects"], 2);
    assert_eq!(fake.reads.borrow().len(), 2);
    assert_eq!(v["refused"].as_array().unwrap().len(), 1);
    assert_eq!(v["refused"][0]["key"], seal.as_str());
    let other = key();
    let r = verify(
        &request(&body("5", &encode(&spki(&other)))),
        &Fake::new(repository(&kp)),
    );
    assert_eq!(r.status, 200);
    let v = json(&r);
    assert_eq!(v["verified"], false);
    let reasons: Vec<&str> = v["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["signer_not_the_trust_anchor"]);
}

/// The verify's refusals over `objects` (each `(key, reason)`), asserting it reported a failure (200, never a 5xx).
fn refusals(kp: &EcdsaKeyPair, objects: BTreeMap<String, Vec<u8>>) -> Vec<(String, String)> {
    let r = verify(
        &request(&body("5", &encode(&spki(kp)))),
        &Fake::new(objects),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    assert_eq!(v["verified"], false);
    v["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["key"].as_str().unwrap().to_owned(),
                x["reason"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// DENY (S4.18 T2-1d review HIGH): the seal's signed acceptance names no scope, so the manifest must be the one it
/// accepted. Each swap below is anchor-signed and in scope, and each is a reported failure on the manifest's key:
/// (a) a rejected attempt's manifest copied over the accepted attempt's key (its body names another checkpoint than
/// its key) is `checkpoint_mismatch`; (b) a re-signed manifest of the accepted checkpoint whose content the acceptance
/// did not commit to, and (c) another namespace's seal (naming this checkpoint and its own manifest's digest) over this
/// namespace's manifest, are `manifest_not_sealed`. ALLOW: the accepted manifest under its own key verifies.
#[test]
fn deny_a_manifest_the_seal_did_not_accept_is_a_reported_failure() {
    use prost::Message as _;
    let kp = key();
    let mf = manifest_key(SEQ, &ck());
    let rejected = CheckpointId::from_bytes([0xC4; 16]).unwrap();
    let signed = |m: &nv_stx_backup::wire::Manifest| {
        wrap(ObjectKind::Manifest, SEQ, Some(&kp), m.encode_to_vec())
    };
    let mut objects = repository(&kp);
    objects.insert(mf.clone(), signed(&manifest_of(rejected, SEQ, 0)));
    assert_eq!(
        refusals(&kp, objects),
        [(mf.clone(), "checkpoint_mismatch".to_owned())]
    );
    let mut objects = repository(&kp);
    objects.insert(mf.clone(), signed(&manifest_of(ck(), SEQ, 3)));
    assert_eq!(
        refusals(&kp, objects),
        [(mf.clone(), "manifest_not_sealed".to_owned())]
    );
    let mut theirs = manifest_of(ck(), SEQ, 0);
    theirs.namespace = vec![0x82; 16];
    let mut objects = repository(&kp);
    objects.insert(
        keys_for(SEQ, &ck())[0].clone(),
        seal_of(&kp, acceptance_of(&kp, ck(), digest_of(&theirs))),
    );
    assert_eq!(
        refusals(&kp, objects),
        [(mf.clone(), "manifest_not_sealed".to_owned())]
    );
    let r = verify(
        &request(&body("5", &encode(&spki(&kp)))),
        &Fake::new(repository(&kp)),
    );
    assert_eq!(json(&r)["verified"], true);
}

/// S4.18 T2-1d (M1): after a rejected attempt at the same sequence, its manifest stays under its own checkpoint's key;
/// the verify reads the manifest of the checkpoint the seal names, never the rejected one's, and passes. DENY: a seal
/// naming a checkpoint whose manifest is absent is storage's typed `IO_NOT_FOUND` on that manifest's key.
#[test]
fn allow_the_verify_finds_the_accepted_checkpoints_manifest_through_the_seal() {
    let kp = key();
    let mut objects = repository(&kp);
    let rejected = manifest_key(SEQ, &CheckpointId::from_bytes([0xC4; 16]).unwrap());
    objects.insert(rejected.clone(), b"a rejected attempt's manifest".to_vec());
    let fake = Fake::new(objects);
    let r = verify(&request(&body("5", &encode(&spki(&kp)))), &fake);
    assert_eq!(
        json(&r)["verified"],
        true,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    let read: Vec<String> = fake
        .reads
        .borrow()
        .iter()
        .map(|q| {
            let b: serde_json::Value = serde_json::from_slice(&q.body).unwrap();
            b["key"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(read[1], manifest_key(SEQ, &ck()));
    assert!(!read.contains(&rejected));
    let mut objects = repository(&kp);
    objects.remove(&manifest_key(SEQ, &ck()));
    let fake = Fake::new(objects);
    let r = verify(&request(&body("5", &encode(&spki(&kp)))), &fake);
    assert_eq!((r.status, detail(&r).as_str()), (404, "IO_NOT_FOUND"));
    assert_eq!(fake.reads.borrow().len(), 2);
}

/// DENY (condition 6): a checkpoint whose manifest is missing is storage's typed `IO_NOT_FOUND` (404 naming its code),
/// never the concealed answer and never a 500; nothing after it is read.
#[test]
fn deny_a_missing_checkpoint_is_a_typed_error() {
    let kp = key();
    let fake = Fake::new(repository(&kp));
    let r = verify(&request(&body("6", &encode(&spki(&kp)))), &fake);
    assert_eq!((r.status, detail(&r).as_str()), (404, "IO_NOT_FOUND"));
    assert_eq!(fake.reads.borrow().len(), 1);
}

/// DENY 400 `DM_NON_CANONICAL_TEXT` before anything is sent: a `seq` that is empty, signed, fractional, exponent,
/// padded, zero-led, hex or overflows u64. ALLOW: `0` and `u64::MAX`. A JSON number or an unknown member is the
/// body's shape (`MGT_FIELD_INVALID`).
#[test]
fn deny_a_bad_or_overflowing_seq_before_anything_is_sent() {
    let anchor = encode(&spki(&key()));
    for seq in [
        "",
        "-1",
        "+1",
        "1.0",
        "1e3",
        " 1",
        "01",
        "0x10",
        "18446744073709551616",
        "99999999999999999999",
        "100000000000000000000",
    ] {
        let fake = Fake::new(BTreeMap::new());
        let r = verify(&request(&body(seq, &anchor)), &fake);
        assert_eq!(
            (r.status, detail(&r).as_str()),
            (400, "DM_NON_CANONICAL_TEXT"),
            "{seq:?}"
        );
        assert_eq!(fake.sent(), 0, "{seq:?}");
    }
    assert_eq!(parse_seq("0"), Some(0));
    assert_eq!(parse_seq("18446744073709551615"), Some(u64::MAX));
    for shape in [
        format!(r#"{{"seq":5,"trust_anchor":"{anchor}"}}"#),
        format!(r#"{{"seq":"5","trust_anchor":"{anchor}","key":"ckpt/x"}}"#),
        r#"{"seq":"5"}"#.to_owned(),
    ] {
        let fake = Fake::new(BTreeMap::new());
        let r = verify(&request(&shape), &fake);
        assert_eq!(detail(&r), "MGT_FIELD_INVALID", "{shape}");
        assert_eq!(fake.sent(), 0);
    }
}

/// DENY 400 `DM_MALFORMED_ENCODING` before anything is sent (trust_anchor ruling (a), (e)): a private key's PKCS#8
/// document, the bare point, a stand-in text and a non-canonical text.
#[test]
fn deny_a_malformed_or_private_key_shaped_anchor() {
    let kp = key();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    let mut non_canonical = encode(&spki(&kp)).into_bytes();
    let i = non_canonical.len() - 3;
    non_canonical[i] = if non_canonical[i] == b'B' { b'C' } else { b'B' };
    let non_canonical = String::from_utf8(non_canonical).unwrap();
    for anchor in [
        encode(pkcs8.as_ref()),
        encode(kp.public_key().as_ref()),
        "AA==".to_owned(),
        non_canonical,
    ] {
        let fake = Fake::new(repository(&kp));
        let r = verify(&request(&body("5", &anchor)), &fake);
        assert_eq!(
            (r.status, detail(&r).as_str()),
            (400, "DM_MALFORMED_ENCODING")
        );
        assert_eq!(fake.sent(), 0);
    }
}

/// DENY, concealed (condition 6; ruling condition 2): storage's concealed answer to another namespace's policy or a
/// non-owner passes through as it is and nothing is read; another tenant's principal and a `policy_id` that is no
/// `BackupPolicyId` get the same bytes before anything is sent.
#[test]
fn deny_another_namespaces_policy_and_a_non_owner_are_concealed() {
    let kp = key();
    let good = body("5", &encode(&spki(&kp)));
    let concealed = problem(err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(concealed.status, 404);
    let mut fake = Fake::new(repository(&kp));
    fake.policy = Forwarded::Answered(concealed.clone());
    assert_eq!(verify(&request(&good), &fake), concealed);
    assert!(fake.reads.borrow().is_empty());
    let mut foreign = request(&good);
    foreign.principal = Some(principal([0x62; 16], dispatch::AuthorityKind::Cluster));
    let fake = Fake::new(repository(&kp));
    assert_eq!(verify(&foreign, &fake), concealed);
    assert_eq!(fake.sent(), 0);
    let mut bad_id = request(&good);
    bad_id.path_params[0].value = "bp_NOPE".into();
    let fake = Fake::new(repository(&kp));
    assert_eq!(verify(&bad_id, &fake), concealed);
    assert_eq!(fake.sent(), 0);
}

/// DENY, the race (nv-stx's verify-ids ruling, condition 4): the policy read answers; the policy is then deleted, so
/// storage refuses the first repository read (the concealed answer) and the verify is refused, never a green result.
#[test]
fn deny_a_policy_deleted_after_the_get_refuses_the_verify() {
    let kp = key();
    let mut fake = Fake::new(repository(&kp));
    fake.deleted = true;
    let r = verify(&request(&body("5", &encode(&spki(&kp)))), &fake);
    assert_eq!(r, problem(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(fake.gets.borrow().len(), 1);
    assert_eq!(fake.reads.borrow().len(), 1);
}

/// DENY before anything is sent (host defects, `ERR_MALFORMED_MESSAGE`): a dispatch claiming node authority, no field
/// 14, no `policy_id`. A policy read that never completes is `ERR_DEPENDENCY_UNAVAILABLE`.
#[test]
fn deny_a_node_authority_dispatch_and_host_defects() {
    let kp = key();
    let good = body("5", &encode(&spki(&kp)));
    let mut node = request(&good);
    node.authority = Some(authority(dispatch::AuthorityKind::Node));
    node.principal = Some(principal(TENANT, dispatch::AuthorityKind::Node));
    let mut no_generation = request(&good);
    no_generation.principal_state_generation = 0;
    let mut no_policy = request(&good);
    no_policy.path_params.clear();
    for (why, r) in [
        ("node authority", node),
        ("field 14", no_generation),
        ("policy_id", no_policy),
    ] {
        let fake = Fake::new(repository(&kp));
        let a = verify(&r, &fake);
        assert_eq!(detail(&a), "ERR_MALFORMED_MESSAGE", "{why}");
        assert_eq!(fake.sent(), 0, "{why}");
    }
    let mut fake = Fake::new(repository(&kp));
    fake.policy = Forwarded::NotSent;
    let a = verify(&request(&good), &fake);
    assert_eq!(
        (a.status, detail(&a).as_str()),
        (503, "ERR_DEPENDENCY_UNAVAILABLE")
    );
}

/// The session routes the verify operation to this handler (`route`), and a forward without `0x0102` sends no read.
#[test]
fn the_route_serves_the_verify_operation() {
    let kp = key();
    let fake = Fake::new(repository(&kp));
    let req = request(&body("5", &encode(&spki(&kp))));
    let out = crate::route::route(
        0,
        dispatch::METHOD_ROUTE,
        &prost::Message::encode_to_vec(&req),
        &fake,
    )
    .unwrap();
    let r = dispatch::decode_response(&out).unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(json(&r)["verified"], true);
    struct NoRead;
    impl MetadataForward for NoRead {
        fn forward(&self, _: &DispatchRequest) -> Forwarded {
            Forwarded::Answered(policy_answer())
        }
    }
    let a = verify(&req, &NoRead);
    assert_eq!(detail(&a), "ERR_DEPENDENCY_UNAVAILABLE");
}
