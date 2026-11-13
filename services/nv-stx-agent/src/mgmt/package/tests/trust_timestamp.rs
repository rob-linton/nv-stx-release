//! Finding F3 of #2150 on the card: `PUT /v1/system/trust` takes a changed `freshness` block only from a
//! trust-root-signed timestamp in `X-Nv-Stx-Trust-Timestamp` ([`check_trust_timestamp`]), and its Idempotency-Key binds
//! the decoded envelope with the body ([`trust_put_digest`]). The stored policies list one root, an Ed25519 key derived
//! from a fixed label ([`root_a`]), so nothing secret is involved. DENY: a forged block without a header, a timestamp
//! that differs from the body, a signer that is not a stored root, a one-step rotation signed only by the new root, a
//! replayed old policy (lower or equal sequence), a repeated, oversized or undecodable header, the same key and body
//! with another envelope. ALLOW: a root-signed newer timestamp (step 12 then reads it), a publisher-only edit without a
//! header, a two-step rotation, the same key, body and envelope replayed; the issued_at bound under trusted time.

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use nv_stx_package::trust::{TRUST_TIMESTAMP_SCHEMA, TRUST_TIMESTAMP_TYPE};
use nv_stx_telemetry::audit::proto::audit_details::Details;

use super::*;

const ROOT_A: &str = "test-trust-root-a";
const ROOT_B: &str = "test-trust-root-b";

/// An Ed25519 key derived from the fixed `label` (a test key; nothing secret).
fn key(label: &[u8]) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&sha256(label)).unwrap()
}

/// The stored policies' root.
fn root_a() -> Ed25519KeyPair {
    key(b"agent trust timestamp test root a")
}

/// A key that is not a stored root until a rotation lists it.
fn root_b() -> Ed25519KeyPair {
    key(b"agent trust timestamp test root b")
}

/// A `trust-policy.v1` Ed25519 key entry for `kp` under `key_id`.
fn entry(key_id: &str, kp: &Ed25519KeyPair) -> serde_json::Value {
    let pk = kp.public_key().as_ref();
    serde_json::json!({
        "key_id": key_id,
        "alg": "ed25519",
        "public_key": nv_stx_package::dsse::b64_encode(pk),
        "fingerprint": format!("sha256:{}", nv_stx_package::digest::hex(&sha256(pk))),
    })
}

/// The fixture freshness block (sequence 1, valid at the fixtures' clock) at `sequence`, revoking `revoked`.
fn freshness(sequence: u64, revoked: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "sequence": sequence,
        "issued_at_s": 1_793_487_600u64 + sequence,
        "expires_at_s": 1_794_096_000u64,
        "revoked_digests": revoked,
        "revoked_keys": [],
        "min_security_version": {},
    })
}

/// [`admissible_policy_json`] at `generation` with `roots` and the freshness block `f`.
fn policy(generation: u64, roots: &[(&str, &Ed25519KeyPair)], f: &serde_json::Value) -> Vec<u8> {
    let mut v = json(&String::from_utf8(admissible_policy_json(generation)).unwrap());
    v["roots"] = roots.iter().map(|(id, kp)| entry(id, kp)).collect();
    v["freshness"] = f.clone();
    serde_json::to_vec(&v).unwrap()
}

/// The `0x8011` record of `json`.
fn record_of(json: &[u8]) -> Vec<u8> {
    let p = TrustPolicy::from_json(json).unwrap();
    crate::mgmt::trust_record::encode_trust_record(json, &p).unwrap()
}

/// The envelope JSON of a trust timestamp whose body is the freshness block `f`, signed as `keyid` by `kp`.
fn envelope(f: &serde_json::Value, keyid: &str, kp: &Ed25519KeyPair) -> Vec<u8> {
    use nv_stx_package::dsse::{b64_encode, pae};
    let mut ts = f.clone();
    ts["schema"] = serde_json::json!(TRUST_TIMESTAMP_SCHEMA);
    let body = serde_json::to_vec(&ts).unwrap();
    let sig = kp.sign(&pae(TRUST_TIMESTAMP_TYPE, &body));
    serde_json::to_vec(&serde_json::json!({
        "payloadType": TRUST_TIMESTAMP_TYPE,
        "payload": b64_encode(&body),
        "signatures": [{"keyid": keyid, "sig": b64_encode(sig.as_ref())}],
    }))
    .unwrap()
}

/// The header value of [`envelope`].
fn stamp(f: &serde_json::Value, keyid: &str, kp: &Ed25519KeyPair) -> String {
    nv_stx_mgmt_api::recovery::b64url_encode(&envelope(f, keyid, kp))
}

/// `PUT /v1/system/trust` as `admin` with `If-Match: "<if_match>"`, `key`, every value of `ts` as its own
/// `X-Nv-Stx-Trust-Timestamp` line, and `body`.
fn put_ts(
    h: &Arc<ClaimHost>,
    admin: &str,
    if_match: u64,
    key: &str,
    ts: &[String],
    body: &[u8],
) -> (u16, String, String) {
    let mut extra = format!("idempotency-key: {key}\r\nif-match: \"{if_match}\"\r\n");
    for t in ts {
        extra.push_str(&format!("x-nv-stx-trust-timestamp: {t}\r\n"));
    }
    ask(
        h,
        request(
            "PUT",
            nv_stx_mgmt_api::trust::TRUST_PATH,
            Some(admin),
            &extra,
            body,
        ),
    )
}

/// A host whose journal holds the policy at generation 5 rooted at [`root_a`] with the freshness block `f`, and the
/// administrator's token.
fn stored(tag: &str, f: &serde_json::Value) -> (TmpDir, Arc<ClaimHost>, String) {
    let d = tmp(tag);
    let (h, _, _) = trust_host_seeded(&d.0, &[record_of(&policy(5, &[(ROOT_A, &root_a())], f))]);
    let (_, admin) = tokens(&h);
    (d, h, admin)
}

/// The freshness block `GET /v1/system/trust` serves (its times as RFC 3339), and the verifier's own policy's.
fn served_freshness(h: &Arc<ClaimHost>, admin: &str) -> (serde_json::Value, FreshnessOf) {
    let (status, _, body) = trust_get(h, Some(admin));
    assert_eq!(status, 200, "{body}");
    let (_, p) = h.packages.as_ref().unwrap().effective_trust();
    let f = p.unwrap().freshness;
    (
        json(&body)["freshness"].clone(),
        (
            f.sequence,
            f.revoked_digests.iter().map(ToString::to_string).collect(),
        ),
    )
}

/// The verifier policy's freshness `(sequence, revoked_digests)`: what SEAM-19 step 12 reads
/// (`nv_stx_package::verify`, the revocation check over `trust.freshness`).
type FreshnessOf = (u64, Vec<String>);

/// The field problem `freshness` (422 `MGT_FIELD_INVALID`).
fn freshness_problem(r: &(u16, String, String), what: &str) {
    let p = json(&r.2);
    assert_eq!(r.0, 422, "{what}: {}", r.2);
    assert_eq!(p["detail_code"], "MGT_FIELD_INVALID", "{what}: {}", r.2);
    assert_eq!(
        p["field_errors"][0]["field_id"], "freshness",
        "{what}: {}",
        r.2
    );
}

/// DENY: a forged freshness block (the sequence bumped by hand and a revoked digest added, no header) is the field
/// problem `freshness`; nothing is journalled, and GET and the verifier still show sequence 1 with no revocation.
#[test]
fn a_forged_freshness_block_without_a_timestamp_is_refused() {
    let (_d, h, admin) = stored("trust-ts-forged", &freshness(1, &[]));
    let before = journal_frames(&h).len();
    let (served, verifier) = served_freshness(&h, &admin);
    let forged = policy(6, &[(ROOT_A, &root_a())], &freshness(2, &[SIGNED_DIGEST]));
    let r = put_ts(&h, &admin, 5, TRUST_KEY, &[], &forged);
    freshness_problem(&r, "forged");
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(trust_in_force(&h, &admin), 5);
    assert_eq!(served_freshness(&h, &admin), (served, verifier.clone()));
    assert_eq!(verifier, (1, vec![]));
}

/// DENY: a valid envelope signed by the stored root whose block differs from the body's freshness (the body adds a
/// revoked digest the timestamp does not hold) is the field problem `freshness`, with nothing journalled.
#[test]
fn a_timestamp_that_differs_from_the_body_freshness_is_refused() {
    let (_d, h, admin) = stored("trust-ts-mismatch", &freshness(1, &[]));
    let before = journal_frames(&h).len();
    let ts = stamp(&freshness(2, &[]), ROOT_A, &root_a());
    let body = policy(6, &[(ROOT_A, &root_a())], &freshness(2, &[SIGNED_DIGEST]));
    let r = put_ts(&h, &admin, 5, TRUST_KEY, std::slice::from_ref(&ts), &body);
    freshness_problem(&r, "mismatch");
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(served_freshness(&h, &admin).1, (1, vec![]));
}

/// DENY: a timestamp equal to the body's block but signed by a key that is not a stored root (under a root's key ID
/// and under its own) is the field problem `freshness`, with nothing journalled.
#[test]
fn a_timestamp_signed_by_a_key_that_is_not_a_stored_root_is_refused() {
    let (_d, h, admin) = stored("trust-ts-not-root", &freshness(1, &[]));
    let before = journal_frames(&h).len();
    let f = freshness(2, &[SIGNED_DIGEST]);
    let body = policy(6, &[(ROOT_A, &root_a())], &f);
    for (i, keyid) in [ROOT_A, ROOT_B].into_iter().enumerate() {
        let ts = stamp(&f, keyid, &root_b());
        let r = put_ts(
            &h,
            &admin,
            5,
            &format!("trust-ts-not-root-{i:04}"),
            std::slice::from_ref(&ts),
            &body,
        );
        freshness_problem(&r, keyid);
    }
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(served_freshness(&h, &admin).1, (1, vec![]));
}

/// DENY (owner condition 2): one PUT that changes the roots to B and the freshness together, signed only by the new
/// root B, is verified against the STORED roots (A) and refused as the field problem `freshness`.
#[test]
fn a_one_step_rotation_signed_only_by_the_new_root_is_refused() {
    let (_d, h, admin) = stored("trust-ts-rotate-1", &freshness(1, &[]));
    let before = journal_frames(&h).len();
    let f = freshness(2, &[]);
    let body = policy(6, &[(ROOT_B, &root_b())], &f);
    let r = put_ts(
        &h,
        &admin,
        5,
        TRUST_KEY,
        &[stamp(&f, ROOT_B, &root_b())],
        &body,
    );
    freshness_problem(&r, "one-step rotation");
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(trust_in_force(&h, &admin), 5);
}

/// ALLOW (owner condition 2): a rotation is two PUTs. (a) The roots change to B with the freshness unchanged and no
/// header: 200. Then a timestamp signed by the old root A is refused, since A is no longer stored. (b) The new root's
/// timestamp at a higher sequence: 200, and the verifier holds it.
#[test]
fn a_two_step_rotation_is_accepted() {
    let f1 = freshness(1, &[]);
    let (_d, h, admin) = stored("trust-ts-rotate-2", &f1);
    let r = put_ts(
        &h,
        &admin,
        5,
        TRUST_KEY,
        &[],
        &policy(6, &[(ROOT_B, &root_b())], &f1),
    );
    assert_eq!(r.0, 200, "(a) roots only: {}", r.2);
    let f2 = freshness(2, &[]);
    let body = policy(7, &[(ROOT_B, &root_b())], &f2);
    let r = put_ts(
        &h,
        &admin,
        6,
        "trust-ts-rotate-2-old",
        &[stamp(&f2, ROOT_A, &root_a())],
        &body,
    );
    freshness_problem(&r, "the old root after (a)");
    let r = put_ts(
        &h,
        &admin,
        6,
        "trust-ts-rotate-2-new",
        &[stamp(&f2, ROOT_B, &root_b())],
        &body,
    );
    assert_eq!(r.0, 200, "(b) the new root's timestamp: {}", r.2);
    assert_eq!(trust_in_force(&h, &admin), 7);
    assert_eq!(served_freshness(&h, &admin).1, (2, vec![]));
}

/// DENY: an old policy replayed with a valid old timestamp, at a lower and at an equal sequence (both under a higher
/// generation and a correct If-Match), is `DEP_ROLLBACK_REFUSED`, with nothing journalled.
#[test]
fn an_old_policy_replayed_with_a_lower_or_equal_sequence_is_refused() {
    let (_d, h, admin) = stored("trust-ts-rollback", &freshness(2, &[SIGNED_DIGEST]));
    let before = journal_frames(&h).len();
    let mut equal = freshness(2, &[]);
    equal["issued_at_s"] = serde_json::json!(1_793_490_000u64);
    for (i, f) in [freshness(1, &[]), equal].into_iter().enumerate() {
        let body = policy(6, &[(ROOT_A, &root_a())], &f);
        let ts = stamp(&f, ROOT_A, &root_a());
        let r = put_ts(
            &h,
            &admin,
            5,
            &format!("trust-ts-rollback-{i:04}"),
            std::slice::from_ref(&ts),
            &body,
        );
        assert_eq!(detail(&r.2), "DEP_ROLLBACK_REFUSED", "{i}: {}", r.2);
    }
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(
        served_freshness(&h, &admin).1,
        (2, vec![SIGNED_DIGEST.to_owned()])
    );
}

/// ALLOW: a timestamp signed by the stored root at a higher sequence that equals the body's block is 200. GET and the
/// verifier's policy (the block step 12 judges revocation by) hold the new sequence and the revoked digest, and the
/// audit record carries the sequence and the envelope's SHA-256 (never the envelope) under an unqualified clock.
#[test]
fn a_root_signed_newer_timestamp_is_accepted_and_step_12_reads_it() {
    let (_d, h, admin) = stored("trust-ts-allow", &freshness(1, &[]));
    let f = freshness(2, &[SIGNED_DIGEST]);
    let env = envelope(&f, ROOT_A, &root_a());
    let ts = nv_stx_mgmt_api::recovery::b64url_encode(&env);
    let body = policy(6, &[(ROOT_A, &root_a())], &f);
    let before = journal_frames(&h).len();
    let r = put_ts(&h, &admin, 5, TRUST_KEY, std::slice::from_ref(&ts), &body);
    assert_eq!(r.0, 200, "{}", r.2);
    assert_eq!(trust_in_force(&h, &admin), 6);
    let (served, verifier) = served_freshness(&h, &admin);
    assert_eq!(verifier, (2, vec![SIGNED_DIGEST.to_owned()]));
    assert_eq!(served["sequence"], 2);
    assert_eq!(
        served["revoked_digests"],
        serde_json::json!([SIGNED_DIGEST])
    );
    let frames = journal_frames(&h);
    let audit = frames[before..]
        .iter()
        .find(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .unwrap();
    let ev = nv_stx_telemetry::audit::decode(&audit.payload).unwrap();
    let ev = ev.event();
    assert_eq!(
        ev.clock.as_ref().map(|c| c.state),
        Some(nv_stx_telemetry::audit::proto::ClockState::Unqualified as i32)
    );
    match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::MgtTrustUpdated(m)) => {
            assert_eq!(m.freshness_sequence, Some(2));
            assert_eq!(
                m.timestamp_sha256.as_deref(),
                Some(nv_stx_package::digest::hex(&sha256(&env)).as_str())
            );
        }
        other => panic!("details {other:?}"),
    }
    assert!(
        !audit
            .payload
            .windows(env.len())
            .any(|w| w == env.as_slice()),
        "the envelope is never in the audit record"
    );
}

/// ALLOW: a publisher-only edit (the publisher key renamed) with the freshness unchanged needs no header: 200, the
/// audit names no timestamp. PRESERVE: a header sent anyway must still verify and equal: the stored block signed by
/// the root is 200, and the same block signed by a non-root is the field problem `freshness`.
#[test]
fn a_publisher_only_edit_with_unchanged_freshness_needs_no_timestamp() {
    let f = freshness(1, &[]);
    let (_d, h, admin) = stored("trust-ts-publisher", &f);
    let edit = |generation: u64, id: &str| {
        let mut v =
            json(&String::from_utf8(policy(generation, &[(ROOT_A, &root_a())], &f)).unwrap());
        v["publishers"][0]["keys"][0]["key_id"] = serde_json::json!(id);
        serde_json::to_vec(&v).unwrap()
    };
    let before = journal_frames(&h).len();
    let r = put_ts(
        &h,
        &admin,
        5,
        TRUST_KEY,
        &[],
        &edit(6, "trust-view-publisher-2"),
    );
    assert_eq!(r.0, 200, "{}", r.2);
    let audit = journal_frames(&h)[before..]
        .iter()
        .find(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .cloned()
        .unwrap();
    match nv_stx_telemetry::audit::decode(&audit.payload)
        .unwrap()
        .event()
        .details
        .as_ref()
        .and_then(|d| d.details.as_ref())
    {
        Some(Details::MgtTrustUpdated(m)) => {
            assert_eq!(
                (m.freshness_sequence, m.timestamp_sha256.as_deref()),
                (Some(1), None)
            );
        }
        other => panic!("details {other:?}"),
    }
    let r = put_ts(
        &h,
        &admin,
        6,
        "trust-ts-publisher-signed",
        &[stamp(&f, ROOT_A, &root_a())],
        &edit(7, "trust-view-publisher-3"),
    );
    assert_eq!(r.0, 200, "the stored block, root-signed: {}", r.2);
    let r = put_ts(
        &h,
        &admin,
        7,
        "trust-ts-publisher-forged",
        &[stamp(&f, ROOT_B, &root_b())],
        &edit(8, "trust-view-publisher-4"),
    );
    freshness_problem(&r, "the stored block, signed by a non-root");
    assert_eq!(trust_in_force(&h, &admin), 7);
}

/// DENY (owner condition 1): the key binds the decoded envelope with the body. Under one key and one body, another
/// envelope (the same timestamp, its JSON spelled differently) and no envelope at all are each
/// `ERR_IDEMPOTENCY_KEY_REUSED` with nothing journalled, never the first answer. ALLOW: the same key, body and envelope
/// replay the first answer.
#[test]
fn the_same_key_and_body_with_another_timestamp_is_a_conflict() {
    let (_d, h, admin) = stored("trust-ts-idem", &freshness(1, &[]));
    let f = freshness(2, &[]);
    let env = envelope(&f, ROOT_A, &root_a());
    let ts = nv_stx_mgmt_api::recovery::b64url_encode(&env);
    let body = policy(6, &[(ROOT_A, &root_a())], &f);
    let first = put_ts(&h, &admin, 5, TRUST_KEY, std::slice::from_ref(&ts), &body);
    assert_eq!(first.0, 200, "{}", first.2);
    let after = journal_frames(&h).len();
    // the same envelope members with a space after its opening brace: other decoded bytes, the same verified block
    let mut spaced = b"{ ".to_vec();
    spaced.extend_from_slice(&env[1..]);
    let other = nv_stx_mgmt_api::recovery::b64url_encode(&spaced);
    assert_eq!(
        nv_stx_package::trust::verify_trust_timestamp(
            &spaced,
            &TrustPolicy::from_json(&body).unwrap().roots
        )
        .map(|v| v.sequence),
        Ok(2),
        "a valid envelope too"
    );
    for (what, values) in [
        ("another envelope", vec![other.clone()]),
        ("no envelope", vec![]),
    ] {
        let r = put_ts(&h, &admin, 5, TRUST_KEY, &values, &body);
        assert_eq!(
            (r.0, detail(&r.2)),
            (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned()),
            "{what}"
        );
        assert_eq!(
            journal_frames(&h).len(),
            after,
            "{what}: nothing journalled"
        );
    }
    let r = put_ts(&h, &admin, 5, TRUST_KEY, std::slice::from_ref(&ts), &body);
    assert_eq!((r.0, &r.2), (200, &first.2), "the same request replays");
    assert!(r.1.contains("idempotent-replayed: true\r\n"), "{}", r.1);
    assert_eq!(journal_frames(&h).len(), after);
}

/// DENY (owner condition 3): two headers, a value over 16 KiB (checked before any decoding) and a value that is not
/// unpadded base64url are each the field problem `freshness`, with nothing journalled, even for a body whose freshness
/// is unchanged. The header name is the registry's, as the head parser stores it.
#[test]
fn a_repeated_oversized_or_undecodable_timestamp_header_is_refused() {
    use nv_stx_mgmt_api::trust::{MAX_TRUST_TIMESTAMP_HEADER_BYTES, TRUST_TIMESTAMP_HEADER};
    assert!(TRUST_TIMESTAMP_HEADER.eq_ignore_ascii_case(TRUST_TIMESTAMP_HEADER_LC));
    assert_eq!(
        TRUST_TIMESTAMP_HEADER.to_ascii_lowercase(),
        TRUST_TIMESTAMP_HEADER_LC
    );
    let f = freshness(2, &[]);
    let (_d, h, admin) = stored("trust-ts-header", &freshness(1, &[]));
    let before = journal_frames(&h).len();
    let ts = stamp(&f, ROOT_A, &root_a());
    let body = policy(6, &[(ROOT_A, &root_a())], &f);
    let r = put_ts(
        &h,
        &admin,
        5,
        "trust-ts-header-twice",
        &[ts.clone(), ts.clone()],
        &body,
    );
    freshness_problem(&r, "two headers");
    for (i, bad) in [format!("{ts}="), format!("{ts}+"), "!!".to_owned()]
        .iter()
        .enumerate()
    {
        let r = put_ts(
            &h,
            &admin,
            5,
            &format!("trust-ts-header-bad-{i:04}"),
            std::slice::from_ref(bad),
            &body,
        );
        freshness_problem(&r, bad);
    }
    // over the cap: larger than the 16 KiB head the listener reads, so the bound is checked on the store itself
    let p = h.packages.as_ref().unwrap();
    let rq = nv_stx_types::id::RequestId::from_bytes([0x42; 16]).unwrap();
    let big = "A".repeat(MAX_TRUST_TIMESTAMP_HEADER_BYTES + 1);
    match p.update_trust(
        trust_actor(),
        "trust-ts-header-big-0",
        "\"5\"",
        &[big.as_str()],
        &body,
        &rq,
    ) {
        Answer::Refused(r) => assert!(r == Refusal::field("freshness"), "{r:?}"),
        _ => panic!("an oversized header was not refused"),
    }
    let unchanged = policy(6, &[(ROOT_A, &root_a())], &freshness(1, &[]));
    let r = put_ts(
        &h,
        &admin,
        5,
        "trust-ts-header-unchanged",
        &["!!".to_owned()],
        &unchanged,
    );
    freshness_problem(&r, "unchanged freshness, undecodable header");
    assert_eq!(journal_frames(&h).len(), before, "nothing journalled");
    assert_eq!(trust_in_force(&h, &admin), 5);
}

/// The issued_at bound (owner ruling on condition 3). With trusted time it is strict: `issued_at_s` at most 300 s
/// ahead is accepted, one second more is the field problem `freshness`. Without it (this agent: `now_unix_s` is the
/// start-up system clock plus the monotonic clock, never SEAM-06 trusted time) only the bound is skipped: the signature
/// and the sequence still apply.
#[test]
fn the_issued_at_bound_is_strict_under_trusted_time_and_skipped_without() {
    let a = root_a();
    let root = [(ROOT_A, &a)];
    let current = TrustPolicy::from_json(&policy(5, &root, &freshness(1, &[]))).unwrap();
    let f = freshness(2, &[]);
    let issued = f["issued_at_s"].as_u64().unwrap();
    let next = TrustPolicy::from_json(&policy(6, &root, &f)).unwrap();
    let env = envelope(&f, ROOT_A, &root_a());
    let check =
        |now: Option<u64>| check_trust_timestamp(Some(&env), &current, &next, now, trust_actor());
    assert_eq!(
        check(Some(issued - MAX_ISSUED_AHEAD_S)),
        Ok(Some(sha256(&env)))
    );
    assert_eq!(
        check(Some(issued - MAX_ISSUED_AHEAD_S - 1)),
        Err(Refusal::field("freshness"))
    );
    assert_eq!(
        check(None),
        Ok(Some(sha256(&env))),
        "no trusted time: the bound alone is skipped"
    );
    // without trusted time the signature and the sequence still refuse
    let forged = envelope(&f, ROOT_A, &root_b());
    assert_eq!(
        check_trust_timestamp(Some(&forged), &current, &next, None, trust_actor()),
        Err(Refusal::field("freshness"))
    );
    assert_eq!(
        check_trust_timestamp(Some(&env), &next, &next, None, trust_actor()),
        Ok(Some(sha256(&env))),
        "unchanged: verified and equal"
    );
    let older = TrustPolicy::from_json(&policy(7, &root, &freshness(1, &[]))).unwrap();
    let env1 = envelope(&freshness(1, &[]), ROOT_A, &root_a());
    assert_eq!(
        check_trust_timestamp(Some(&env1), &next, &older, None, trust_actor()),
        Err(Refusal::problem(dep::DEP_ROLLBACK_REFUSED))
    );
}
