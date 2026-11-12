//! The `0x0040` OperationRecord codec (SEAM-17 operations; S1.6 task 3 rulings S6-R13, S6-R14) against the golden
//! vectors of the independent reference `tools/fixture-ref/mgt_operation_ref.py` (written from the CDDL, never from
//! this codec): accept vectors decode to the values the reference states and re-encode byte for byte; refuse vectors
//! are refused with the class it names. Plus the encoder's refusals, the fold rules and the wire view.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use nv_stx_mgmt_api::operation::{
    FoldError, Operation, OperationCodecError, OperationFold, OperationKind, OperationRecord,
    OperationState, Origin, decode_operation_record, encode_operation_record,
};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{OperationId, PrincipalId};

const VECTORS: &str = include_str!("vectors/host-journal-mgt-operation-v1.txt");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// (kind, label, third field, bytes) of every vector line.
fn vectors() -> Vec<(String, String, String, Vec<u8>)> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let p: Vec<&str> = l.split(' ').collect();
            assert_eq!(p.len(), 4, "vector line: {l}");
            (p[0].to_owned(), p[1].to_owned(), p[2].to_owned(), hex(p[3]))
        })
        .collect()
}

fn opt(v: &str) -> Option<&str> {
    (v != "-").then_some(v)
}

fn expected(expect: &str) -> OperationRecord {
    let f: BTreeMap<&str, &str> = expect
        .split(';')
        .map(|kv| kv.split_once('=').unwrap())
        .collect();
    let id: [u8; 16] = hex(f["id"]).try_into().unwrap();
    OperationRecord {
        operation_id: OperationId::from_bytes(id).unwrap(),
        kind: OperationKind::from_code(f["kind"].parse().unwrap()).unwrap(),
        state: OperationState::from_code(f["state"].parse().unwrap()).unwrap(),
        target: f["target"].to_owned(),
        initiated_by: PrincipalId::parse_text(f["by"]).unwrap(),
        origin: Origin::from_code(f["origin"].parse().unwrap()).unwrap(),
        idempotency_key: opt(f["ikey"]).map(str::to_owned),
        development_epoch: DevelopmentEpoch::new(f["epoch"].parse().unwrap()).unwrap(),
        accepted_unix_ms: f["acc"].parse().unwrap(),
        finished_unix_ms: opt(f["fin"]).map(|v| v.parse().unwrap()),
        error_detail_code: opt(f["err"]).map(str::to_owned),
        rev: f["rev"].parse().unwrap(),
    }
}

fn accepts() -> Vec<(String, OperationRecord, Vec<u8>)> {
    vectors()
        .into_iter()
        .filter(|v| v.0 == "accept")
        .map(|(_, label, e, bytes)| (label, expected(&e), bytes))
        .collect()
}

fn by_label(label: &str) -> OperationRecord {
    accepts()
        .into_iter()
        .find(|(l, _, _)| l == label)
        .map(|(_, r, _)| r)
        .unwrap_or_else(|| panic!("no accept vector {label}"))
}

/// PRESERVE: every accept vector decodes to the stated record and the codec reproduces its bytes exactly.
#[test]
fn ct_mgt_operation_record_preserve_accept_vectors_decode_and_encode_byte_for_byte() {
    let all = accepts();
    for (label, want, bytes) in &all {
        let got = decode_operation_record(bytes, 1).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(&got, want, "{label}");
        assert_eq!(
            &encode_operation_record(want).unwrap(),
            bytes,
            "{label}: the codec does not reproduce the reference bytes"
        );
    }
    // 8: S1.7 PR-2 adds kind 2 (plugin_installation); 9: S2.2 task 7b adds kind 3 (service_upgrade)
    assert_eq!(all.len(), 9, "accept vectors read");
    for label in [
        "running-rev1",
        "running-rev1-idempotency-key",
        "succeeded-rev2",
        "failed-rev2-error",
        "awaiting-reconciliation-rev2",
        "plugin-installation-running",
        "service-upgrade-queued",
    ] {
        assert!(all.iter().any(|(l, _, _)| l == label), "{label} missing");
    }
}

/// DENY: every refuse vector is refused with the reference's class.
#[test]
fn ct_mgt_operation_record_deny_refuse_vectors_by_class() {
    let mut n = 0;
    for (_, label, class, bytes) in vectors().iter().filter(|v| v.0 == "refuse") {
        let err = decode_operation_record(bytes, 1)
            .expect_err(&format!("{label}: a refuse vector decoded"));
        assert_eq!(err.class(), class, "{label}: {err}");
        n += 1;
    }
    assert_eq!(n, 31, "refuse vectors read");
}

/// DENY: payload_version 0 and 2 are refused before the bytes are read, even over a valid v1 record.
#[test]
fn ct_mgt_operation_record_deny_unknown_payload_version() {
    let mut n = 0;
    for (_, label, version, bytes) in vectors().iter().filter(|v| v.0 == "refuse-version") {
        let version: u16 = version.parse().unwrap();
        assert!(
            decode_operation_record(bytes, 1).is_ok(),
            "{label}: the body is a valid v1 record"
        );
        assert_eq!(
            decode_operation_record(bytes, version),
            Err(OperationCodecError::UnknownPayloadVersion(version)),
            "{label}"
        );
        n += 1;
    }
    assert_eq!(n, 2, "refuse-version vectors read");
}

/// Round trip: encode then decode gives the record back, for every accept vector's record.
#[test]
fn ct_mgt_operation_record_round_trip() {
    for (label, rec, _) in accepts() {
        let bytes = encode_operation_record(&rec).unwrap();
        assert_eq!(decode_operation_record(&bytes, 1).unwrap(), rec, "{label}");
    }
}

/// DENY: the encoder refuses every record the decoder would refuse, so it never writes one.
#[test]
fn ct_mgt_operation_record_deny_encoder_refuses_what_decoder_refuses() {
    let running = by_label("running-rev1");
    let failed = by_label("failed-rev2-error");
    let mut cases: Vec<(&str, OperationRecord)> = Vec::new();
    let mut r = running.clone();
    r.finished_unix_ms = Some(5);
    cases.push(("finished on running", r));
    let mut r = by_label("succeeded-rev2");
    r.finished_unix_ms = None;
    cases.push(("succeeded without finished", r));
    let mut r = running.clone();
    r.error_detail_code = Some("DEP_ARTIFACT_DIGEST_MISMATCH".into());
    cases.push(("error on running", r));
    let mut r = failed.clone();
    r.error_detail_code = None;
    cases.push(("failed without error", r));
    let mut r = failed.clone();
    r.error_detail_code = Some("MGT_NOT_A_REGISTERED_CODE".into());
    cases.push(("unregistered code", r));
    let mut r = running.clone();
    r.rev = 0;
    cases.push(("rev 0", r));
    let mut r = running.clone();
    r.target = String::new();
    cases.push(("empty target", r));
    let mut r = running.clone();
    r.target = "t".repeat(513);
    cases.push(("target 513", r));
    let mut r = running.clone();
    r.idempotency_key = Some("k".repeat(15));
    cases.push(("key 15", r));
    let mut r = running.clone();
    r.idempotency_key = Some("k".repeat(129));
    cases.push(("key 129", r));
    for (what, rec) in cases {
        assert_eq!(
            encode_operation_record(&rec).map_err(|e| e.class()),
            Err("Rule"),
            "{what}"
        );
    }
    // PRESERVE: the unmodified records still encode
    assert!(encode_operation_record(&running).is_ok());
    assert!(encode_operation_record(&failed).is_ok());
}

/// ALLOW: running rev 1 then succeeded rev 2 folds to succeeded; a second operation folds beside it.
#[test]
fn ct_mgt_operation_record_fold_allow_running_then_succeeded() {
    let mut fold = OperationFold::new();
    let running = by_label("running-rev1-idempotency-key");
    let mut done = by_label("succeeded-rev2");
    done.idempotency_key = running.idempotency_key.clone();
    fold.apply(running.clone()).unwrap();
    assert_eq!(
        fold.get(&running.operation_id).unwrap().state,
        OperationState::Running
    );
    fold.apply(done.clone()).unwrap();
    assert_eq!(fold.get(&running.operation_id), Some(&done));
    assert!(done.state.is_terminal());
    let failed_path = [by_label("running-rev1"), by_label("failed-rev2-error")];
    let mut other = OperationFold::new();
    for r in failed_path {
        other.apply(r).unwrap();
    }
    assert_eq!(
        other.records().next().unwrap().error_detail_code.as_deref(),
        Some("DEP_ARTIFACT_DIGEST_MISMATCH")
    );
    assert_eq!(fold.len(), 1);
}

/// DENY: a skipped rev, a first rev other than 1, a changed immutable field and a record after a terminal state are
/// each refused, and the fold is unchanged.
#[test]
fn ct_mgt_operation_record_fold_deny_cases() {
    let running = by_label("running-rev1");
    let succeeded = by_label("succeeded-rev2");

    let mut fold = OperationFold::new();
    let mut first = running.clone();
    first.rev = 2;
    assert_eq!(fold.apply(first), Err(FoldError::FirstRevNotOne { rev: 2 }));
    assert!(fold.is_empty());

    fold.apply(running.clone()).unwrap();
    let mut skip = succeeded.clone();
    skip.rev = 3;
    assert_eq!(
        fold.apply(skip),
        Err(FoldError::RevNotNext {
            previous: 1,
            rev: 3
        })
    );
    let mut same = running.clone();
    same.state = OperationState::Cancelling;
    assert_eq!(
        fold.apply(same),
        Err(FoldError::RevNotNext {
            previous: 1,
            rev: 1
        })
    );

    let mut target = succeeded.clone();
    target.target = "/v1/system/plugin-packages/uploads/up_2".into();
    assert_eq!(
        fold.apply(target),
        Err(FoldError::ImmutableChanged("target"))
    );
    let mut origin = succeeded.clone();
    origin.origin = Origin::Recovery;
    assert_eq!(
        fold.apply(origin),
        Err(FoldError::ImmutableChanged("origin"))
    );
    let mut epoch = succeeded.clone();
    epoch.development_epoch = DevelopmentEpoch::new(2).unwrap();
    assert_eq!(
        fold.apply(epoch),
        Err(FoldError::ImmutableChanged("development_epoch"))
    );
    let mut key = succeeded.clone();
    key.idempotency_key = Some("k".repeat(16));
    assert_eq!(
        fold.apply(key),
        Err(FoldError::ImmutableChanged("idempotency_key"))
    );
    assert_eq!(
        fold.get(&running.operation_id),
        Some(&running),
        "fold unchanged"
    );

    fold.apply(succeeded.clone()).unwrap();
    let mut after = succeeded.clone();
    after.rev = 3;
    after.state = OperationState::Running;
    after.finished_unix_ms = None;
    assert_eq!(fold.apply(after), Err(FoldError::AfterTerminal));
    assert_eq!(fold.get(&running.operation_id), Some(&succeeded));
}

/// S6-R14: `from_record` hides `initiated_by` without the right and shows it with it; the wire JSON is the trimmed v1
/// shape and refuses unknown fields.
#[test]
fn ct_mgt_operation_record_wire_view_hides_initiator() {
    let failed = by_label("failed-rev2-error");
    let hidden = Operation::from_record(&failed, false).unwrap();
    assert_eq!(hidden.initiated_by, None);
    let json = serde_json::to_value(&hidden).unwrap();
    assert!(json.get("initiated_by").is_none(), "{json}");
    let shown = Operation::from_record(&failed, true).unwrap();
    assert_eq!(shown.initiated_by, Some(failed.initiated_by));
    let json = serde_json::to_value(&shown).unwrap();
    assert_eq!(json["initiated_by"], failed.initiated_by.to_text());
    assert_eq!(json["kind"], "upload_complete");
    assert_eq!(json["state"], "failed");
    assert_eq!(json["origin"], "http_node");
    assert_eq!(json["cancellable"], false);
    assert_eq!(json["development_epoch"], "1");
    assert_eq!(json["target"]["href"], failed.target);
    assert_eq!(json["error"]["detail_code"], "DEP_ARTIFACT_DIGEST_MISMATCH");
    assert!(json["id"].as_str().unwrap().starts_with("op_"));
    assert!(json["finished_at"].is_string());
    assert_eq!(json["result_links"], serde_json::json!([]));
    let back: Operation = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(back, shown);
    let mut extra = json;
    extra["x"] = serde_json::json!(1);
    assert!(serde_json::from_value::<Operation>(extra).is_err());
    // a running operation has neither finished_at nor error
    let running = Operation::from_record(&by_label("running-rev1"), true).unwrap();
    let json = serde_json::to_value(&running).unwrap();
    assert!(
        json.get("finished_at").is_none() && json.get("error").is_none(),
        "{json}"
    );
    assert_eq!(json["state"], "running");
}

/// S6-R18b (S6f review LOW-1): `operation_id_of` names an operation only from a well-formed key 1 bstr of 16 bytes;
/// truncated bytes, a non-map, a 15-byte bstr and a non-bstr key 1 are `None`, never a panic. PRESERVE: a one-key map
/// holding a 16-byte bstr names its ID.
#[test]
fn operation_id_of_names_no_operation_from_malformed_bytes() {
    use nv_stx_mgmt_api::operation::operation_id_of;
    let id = OperationId::from_bytes([0x11; 16]).unwrap();
    let mut good = vec![0xa1, 0x01, 0x50];
    good.extend_from_slice(&[0x11; 16]);
    assert_eq!(operation_id_of(&good), Some(id));
    // truncated: the 16-byte bstr ends after one byte, and an empty input
    assert_eq!(operation_id_of(&good[..4]), None);
    assert_eq!(operation_id_of(&good[..good.len() - 1]), None);
    assert_eq!(operation_id_of(&[]), None);
    // not a map: an array, and the bare bstr
    assert_eq!(operation_id_of(&[0x82, 0x01, 0x02]), None);
    assert_eq!(operation_id_of(&good[2..]), None);
    // key 1 a 15-byte bstr
    let mut short = vec![0xa1, 0x01, 0x4f];
    short.extend_from_slice(&[0x11; 15]);
    assert_eq!(operation_id_of(&short), None);
    // key 1 not a bstr: a 16-byte text string, and an unsigned integer
    let mut text = vec![0xa1, 0x01, 0x70];
    text.extend_from_slice(b"aaaaaaaaaaaaaaaa");
    assert_eq!(operation_id_of(&text), None);
    assert_eq!(operation_id_of(&[0xa1, 0x01, 0x18, 0x2a]), None);
    // not CBOR at all
    assert_eq!(operation_id_of(&[0xff, 0xff]), None);
}
