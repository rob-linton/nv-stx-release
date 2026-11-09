// CT-LK-02 of SEAM-06 (lock-token envelope vectors) and CT-LK-01 (identity digest, unit half). The vectors come from
// the independent reference tools/fixture-ref/lock_token_ref.py (written from the §3.5/§3.8 tables, not from this
// code): every byte the Rust side produces is compared with them, and every negative case is refused with the one
// LK_TOKEN_INVALID value. CT-LK-31 (unit part): a foreign-namespace token is indistinguishable from a malformed one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_locks::token::{PAYLOAD_LEN, TOKEN_LEN, TOKEN_TEXT_LEN};
use nv_stx_locks::{
    LockIdentity, LockTokenHeader, LockTokenInvalid, LockTokenPayload, applies_to, check_plaintext,
    decode_text, lock_token_fp, open, seal,
};
use nv_stx_types::generation::{
    FencingCounter, LockTokenKeyGeneration, NamespaceEpoch, TimePolicyGeneration,
};
use nv_stx_types::id::{
    BucketId, ClusterId, LockSessionId, NamespaceId, NodeId, PrincipalId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::NamespaceScope;

const VECTORS: &str = include_str!("../../../schemas/formats/fixtures/lock-token.v1/vectors.txt");

struct Vectors {
    fields: BTreeMap<String, String>,
    negatives: Vec<(String, String, String)>,
}

fn vectors() -> Vectors {
    let mut fields = BTreeMap::new();
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let (k, v) = line.split_once(": ").expect("name: value");
        fields.insert(k.to_string(), v.to_string());
    }
    let mut negatives = Vec::new();
    for (k, stage) in &fields {
        if let Some(name) = k
            .strip_prefix("neg.")
            .and_then(|r| r.strip_suffix(".stage"))
        {
            let text = fields[&format!("neg.{name}.text")].clone();
            negatives.push((name.to_string(), stage.clone(), text));
        }
    }
    Vectors { fields, negatives }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap()
}

impl Vectors {
    fn get(&self, k: &str) -> &str {
        &self.fields[k]
    }
    fn num(&self, k: &str) -> u64 {
        self.get(k).parse().unwrap()
    }
    fn cluster(&self) -> ClusterId {
        ClusterId::from_bytes(arr(self.get("cluster_id"))).unwrap()
    }
    fn scope(&self) -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes(arr(self.get("tenant_id"))).unwrap(),
            namespace: NamespaceId::from_bytes(arr(self.get("namespace_id"))).unwrap(),
        }
    }
    fn identity(&self) -> LockIdentity {
        let s = self.scope();
        LockIdentity {
            tenant: s.tenant,
            namespace: s.namespace,
            bucket: BucketId::from_bytes(arr(self.get("bucket_id"))).unwrap(),
            key: ObjectKey::from_wire_bytes(&unhex(self.get("object_key"))).unwrap(),
        }
    }
    fn header(&self) -> LockTokenHeader {
        LockTokenHeader {
            cluster: self.cluster(),
            scope: self.scope(),
            bucket: self.identity().bucket,
            scope_generation: NamespaceEpoch::new(self.num("namespace_epoch")).unwrap(),
            expires_at_ms: NonZeroU64::new(self.num("expires_at_ms")).unwrap(),
            sealing_key_id: LockTokenKeyGeneration::new(
                u32::try_from(self.num("sealing_key_id")).unwrap(),
            )
            .unwrap(),
        }
    }
    fn payload(&self) -> LockTokenPayload {
        LockTokenPayload {
            workflow: true,
            identity_digest: self.identity().digest(),
            namespace_epoch: NamespaceEpoch::new(self.num("namespace_epoch")).unwrap(),
            fencing_counter: FencingCounter::new(self.num("fencing_counter")).unwrap(),
            lock_session_id: LockSessionId::from_bytes(arr(self.get("lock_session_id"))).unwrap(),
            owner_principal_id: PrincipalId::from_bytes(arr(self.get("owner_principal_id")))
                .unwrap(),
            issued_at_ms: self.num("issued_at_ms"),
        }
    }
    fn ring_key(&self) -> [u8; 32] {
        arr(self.get("ring_key"))
    }
    fn nonce(&self) -> [u8; 12] {
        arr(self.get("nonce"))
    }
}

#[test]
fn ct_lk_01_identity_digest_matches_reference_and_differs_per_namespace() {
    let v = vectors();
    let id = v.identity();
    assert_eq!(hex(&id.digest()), v.get("identity_digest"));
    let other = LockIdentity {
        namespace: NamespaceId::from_bytes(arr(v.get("other_namespace_id"))).unwrap(),
        ..id.clone()
    };
    assert_eq!(
        hex(&other.digest()),
        v.get("identity_digest_other_namespace")
    );
    assert_ne!(id.digest(), other.digest());
    // exact key bytes: a trailing slash removed is another identity (never normalized)
    let key = id.key.as_bytes();
    let trimmed = LockIdentity {
        key: ObjectKey::from_wire_bytes(&key[..key.len() - 1]).unwrap(),
        ..id.clone()
    };
    assert_ne!(id.digest(), trimmed.digest());
    // Debug shows the key length, never the key
    let dbg = format!("{id:?}");
    assert!(dbg.contains(&format!("key_len: {}", key.len())));
    assert!(!dbg.contains("reports"));
}

#[test]
fn ct_lk_02_golden_layout_header_payload_and_seal() {
    let v = vectors();
    let header = v.header();
    let payload = v.payload();
    assert_eq!(hex(&header.encode().unwrap()), v.get("header"));
    assert_eq!(hex(&payload.encode()), v.get("payload"));
    assert_eq!(payload.encode().len(), PAYLOAD_LEN);
    let token = seal(&header, &payload, &v.ring_key(), v.nonce()).unwrap();
    assert_eq!(token.as_bytes().len(), TOKEN_LEN);
    assert_eq!(hex(token.as_bytes()), v.get("token"));
    let text = token.to_text();
    assert_eq!(text.len(), TOKEN_TEXT_LEN);
    assert_eq!(text, v.get("token_text"));
    assert_eq!(decode_text(&text).unwrap(), *token.as_bytes());
}

#[test]
fn ct_lk_02_lock_token_fp_matches_reference() {
    let v = vectors();
    let bytes = unhex(v.get("token"));
    assert_eq!(hex(&lock_token_fp(&bytes)), v.get("lock_token_fp_sha256"));
    // the lb path: fingerprint exactly what the client sent, from the text
    let from_text = decode_text(v.get("token_text")).unwrap();
    assert_eq!(
        hex(&lock_token_fp(&from_text)),
        v.get("lock_token_fp_sha256")
    );
    let checked = check_plaintext(v.get("token_text"), v.cluster(), &v.scope()).unwrap();
    assert_eq!(checked.token().fingerprint(), v.get("lock_token_fp"));
}

#[test]
fn ct_lk_02_allow_own_namespace_token_passes_plaintext_and_opens() {
    let v = vectors();
    let checked = check_plaintext(v.get("token_text"), v.cluster(), &v.scope()).unwrap();
    assert_eq!(*checked.header(), v.header());
    let opened = open(&checked, &v.ring_key()).unwrap();
    assert_eq!(opened, v.payload());
    // step 6: the token applies to its identity and not to another key of the same bucket
    let id = v.identity();
    assert!(applies_to(&checked, &opened, &id));
    let other_key = LockIdentity {
        key: ObjectKey::from_wire_bytes(b"another-key").unwrap(),
        ..id
    };
    assert!(!applies_to(&checked, &opened, &other_key));
}

#[test]
fn ct_lk_02_deny_foreign_namespace_is_the_same_value_as_malformed() {
    let v = vectors();
    let foreign =
        check_plaintext(v.get("neg.foreign-namespace.text"), v.cluster(), &v.scope()).unwrap_err();
    let malformed = check_plaintext("not-a-token", v.cluster(), &v.scope()).unwrap_err();
    let wrong_kind =
        check_plaintext(v.get("neg.wrong-kind.text"), v.cluster(), &v.scope()).unwrap_err();
    assert_eq!(foreign, malformed);
    assert_eq!(foreign, wrong_kind);
    assert_eq!(foreign, LockTokenInvalid);
    // identical in every rendering a caller could observe
    assert_eq!(format!("{foreign:?}"), format!("{malformed:?}"));
    assert_eq!(foreign.to_string(), malformed.to_string());
    assert_eq!(LockTokenInvalid::CODE.name(), Some("LK_TOKEN_INVALID"));
    // the valid token presented at another namespace's endpoint is refused the same way
    let other_endpoint = NamespaceScope {
        namespace: NamespaceId::from_bytes(arr(v.get("other_namespace_id"))).unwrap(),
        ..v.scope()
    };
    assert_eq!(
        check_plaintext(v.get("token_text"), v.cluster(), &other_endpoint).unwrap_err(),
        malformed
    );
}

#[test]
fn ct_lk_02_every_negative_vector_is_refused_at_its_stage() {
    let v = vectors();
    assert!(v.negatives.len() >= 20, "negatives: {}", v.negatives.len());
    for (name, stage, text) in &v.negatives {
        let plain = check_plaintext(text, v.cluster(), &v.scope());
        match stage.as_str() {
            "plaintext" => assert_eq!(plain.unwrap_err(), LockTokenInvalid, "{name}"),
            "open" => {
                let checked = plain.unwrap_or_else(|_| panic!("{name}: must pass plaintext"));
                assert_eq!(
                    open(&checked, &v.ring_key()).unwrap_err(),
                    LockTokenInvalid,
                    "{name}"
                );
            }
            other => panic!("{name}: unknown stage {other}"),
        }
    }
}

#[test]
fn ct_lk_02_wrong_key_and_seal_epoch_mismatch_refuse() {
    let v = vectors();
    let checked = check_plaintext(v.get("token_text"), v.cluster(), &v.scope()).unwrap();
    let mut key = v.ring_key();
    key[0] ^= 1;
    assert_eq!(open(&checked, &key).unwrap_err(), LockTokenInvalid);
    // an issuer never builds what a verifier refuses
    let mut payload = v.payload();
    payload.namespace_epoch = NamespaceEpoch::new(8).unwrap();
    assert_eq!(
        seal(&v.header(), &payload, &v.ring_key(), v.nonce()).unwrap_err(),
        LockTokenInvalid
    );
    // a foreign cluster's verifier refuses the valid token
    let other_cluster = ClusterId::from_bytes([0xC2; 16]).unwrap();
    assert!(check_plaintext(v.get("token_text"), other_cluster, &v.scope()).is_err());
}

#[test]
fn ct_lk_02_payload_decode_refuses_bad_lengths() {
    let v = vectors();
    let p = v.payload().encode();
    assert_eq!(LockTokenPayload::decode(&p).unwrap(), v.payload());
    assert!(LockTokenPayload::decode(&p[..PAYLOAD_LEN - 1]).is_err());
    let mut long = p.to_vec();
    long.push(0);
    assert!(LockTokenPayload::decode(&long).is_err());
}

#[test]
fn ct_lk_02_expiry_uses_the_qualified_lower_bound() {
    let v = vectors();
    let checked = check_plaintext(v.get("token_text"), v.cluster(), &v.scope()).unwrap();
    let exp = i64::try_from(v.num("expires_at_ms")).unwrap();
    let now = |lower: i64, upper: i64| {
        QualifiedNow::new(
            UnixMillis::from_millis(lower),
            UnixMillis::from_millis(upper),
            TimePolicyGeneration::FIRST,
            TimeEvidenceId::new(1).unwrap(),
            NodeId::from_bytes([0x0D; 16]).unwrap(),
        )
        .unwrap()
    };
    // upper past expiry but lower before: not expired (only certainty expires a token)
    assert!(!checked.is_expired(&now(exp - 1, exp + 1000)));
    assert!(checked.is_expired(&now(exp, exp + 1000)));
}

#[test]
fn ct_lk_35_debug_never_prints_token_bytes() {
    // CT-LK-35 (unit part, INV-LK-40): Debug shows the fingerprint, never the token or its text
    let v = vectors();
    let checked = check_plaintext(v.get("token_text"), v.cluster(), &v.scope()).unwrap();
    let dbg = format!("{checked:?}");
    assert!(dbg.contains(v.get("lock_token_fp")));
    assert!(!dbg.contains(&v.get("token_text")[..40]));
    assert!(!dbg.contains(&v.get("token")[186..226]));
    let pdbg = format!("{:?}", v.payload());
    assert!(!pdbg.contains(&v.get("identity_digest")[..16]));
    assert!(!pdbg.contains("0102030405"));
}
