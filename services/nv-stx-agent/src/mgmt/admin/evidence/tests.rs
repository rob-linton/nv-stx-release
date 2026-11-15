//! `POST /local/v1/audit/external-evidence` (S2.12; SEAM-17 §3.18.7): the event's bytes against the independent
//! reference's goldens, node-root's import (ALLOW), and the refusals that write nothing (DENY): a non-root peer, a
//! peer outside the initial pid namespace, a card that is not this node, a time ahead of the agent's clock, a
//! malformed or oversized body. Times and the digest below were computed with Python's `datetime` and `hashlib`, not
//! with this code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::io::Cursor;

use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::external_evidence::{
    RECORD_TYPE as EVIDENCE_RECORD, decode_external_evidence,
};
use nv_stx_telemetry::audit::kinds::{DEV_MODE_REFUSED, DEV_OS_ACTION_RECONCILED};
use nv_stx_types::generation::DevelopmentEpoch;

use super::super::{TrustRoute, respond};
use super::*;
use crate::devmode::tests::{DevCard, NODE, ROOT, dev_card, tmp};

const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const PEER: Peer = Peer {
    uid: 1000,
    gid: 1000,
    pid: 31337,
};
const TRUSTED: TrustRoute<'static> = TrustRoute {
    packages: None,
    initial_pid_ns: true,
};
const DS: [u8; 16] = [0x64, 0x73, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15];
/// The first item's body and its SHA-256 (Python `hashlib`).
const BODY_1: &str = "Nov 01 sshd[812]: Accepted publickey for root\n";
const SHA_1: &str = "b425395f68c480b78e7ee0ce7b46d22a6aa1e586b84963b7c2ddbfacc4749a26";

/// The reference's bytes of `case` (tools/fixture-ref/telemetry/audit_ref.py, an independent encoder).
fn vector(case: &str) -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt"
    );
    let text = std::fs::read_to_string(path).expect("harness: the SEAM-18 vectors");
    let block = text
        .split(&format!("== {case}\n"))
        .nth(1)
        .and_then(|b| b.split("\n\n").next())
        .expect("harness: the case");
    let mut out = Vec::new();
    for l in block.lines().filter_map(|l| l.strip_prefix("hex: ")) {
        // `<hh>*<n>` stands for byte hh repeated n times (the vectors' header)
        for part in l.split(' ') {
            if let Some((hh, n)) = part.split_once('*') {
                let b = u8::from_str_radix(hh, 16).unwrap();
                out.extend(std::iter::repeat_n(b, n.parse().unwrap()));
            } else {
                out.extend(
                    (0..part.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&part[i..i + 2], 16).unwrap()),
                );
            }
        }
    }
    out
}

/// The event `event` builds is byte-identical to the reference golden built from the same inputs: an ssh restart with
/// exit 0 in production, and an os inspect without an exit status in development at epoch 2.
#[test]
fn the_event_matches_the_reference_goldens() {
    const T0: i64 = 1_793_000_000_123_456_789;
    let mut node = [0u8; 16];
    node[..2].copy_from_slice(b"nd");
    node[15] = 1;
    let root = Peer {
        uid: 0,
        gid: 0,
        pid: 4242,
    };
    let production = ModeState {
        mode: NodeMode::Production,
        epoch: DevelopmentEpoch::new(1).unwrap(),
    };
    let development = ModeState {
        mode: NodeMode::Development,
        epoch: DevelopmentEpoch::new(2).unwrap(),
    };
    for (n, case, source, action, command, exit, state) in [
        (
            90u8,
            "kind-dev-os-action-reconciled",
            proto::OriginalSource::Ssh,
            2,
            "systemctl restart nv-stx-agent",
            Some(0),
            production,
        ),
        (
            91,
            "dev-os-action-reconciled-os-inspect",
            proto::OriginalSource::Os,
            1,
            "journalctl -u nv-stx-agent -n 200",
            None,
            development,
        ),
    ] {
        let mut eid = [0u8; 16];
        eid[0] = 0xA0;
        eid[1] = n;
        eid[15] = n;
        let item = Item {
            original_source: source,
            original_unix_ns: T0 - 3_600_000_000_000,
            dev_session: DS,
            action,
            command: command.into(),
            exit,
            body: "x".repeat(1234),
        };
        let ev = event(eid, node, T0 + i64::from(n), root, state, &item, [0x33; 32]);
        assert_eq!(encode(&ev).unwrap(), vector(case), "{case}");
    }
}

fn post(peer: Peer, trust: &TrustRoute<'_>, dev: &DevMode, body: &str) -> Option<Vec<u8>> {
    let req = format!(
        "POST {EVIDENCE_PATH} HTTP/1.1\r\nhost: localhost\r\nidempotency-key: {KEY}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    respond(&mut Cursor::new(req.into_bytes()), peer, dev, trust)
}

fn split(out: &[u8]) -> (u16, serde_json::Value) {
    let text = String::from_utf8(out.to_vec()).unwrap();
    let status: u16 = text[9..12].parse().unwrap();
    let body = text.split_once("\r\n\r\n").unwrap().1;
    (status, serde_json::from_str(body).unwrap())
}

fn ask(c: &DevCard, peer: Peer, body: &str) -> (u16, serde_json::Value) {
    split(&post(peer, &TRUSTED, &c.dev, body).expect("an answer"))
}

fn card_text() -> String {
    NodeId::from_bytes(NODE).unwrap().to_text()
}

fn ds_text() -> String {
    DevSessionId::from_bytes(DS).unwrap().to_text()
}

fn item(
    source: &str,
    time: &str,
    action: &str,
    exit: Option<i32>,
    body: &str,
) -> serde_json::Value {
    serde_json::json!({
        "original_source": source,
        "original_time": time,
        "dev_session": ds_text(),
        "card": card_text(),
        "action": action,
        "command": "systemctl restart nv-stx-agent",
        "exit": exit,
        "body": body,
    })
}

fn two_items() -> serde_json::Value {
    serde_json::json!({ "items": [
        item("ssh", "2026-10-31T22:15:30.250Z", "restart", Some(0), BODY_1),
        item("os", "2026-10-31T23:40:01.007Z", "inspect", None, "unit nv-stx-agent.service: start-limit-hit"),
    ]})
}

/// The evidence frames and the reconciled events, in journal order.
fn evidence_frames(c: &DevCard) -> (Vec<Frame>, Vec<Frame>) {
    let f = c.frames();
    let ev = f
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter(|f| {
            nv_stx_telemetry::audit::decode(&f.payload)
                .unwrap()
                .event()
                .kind_code
                == DEV_OS_ACTION_RECONCILED
        })
        .cloned()
        .collect();
    (
        f.iter()
            .filter(|f| f.record_type == EVIDENCE_RECORD)
            .cloned()
            .collect(),
        ev,
    )
}

/// The `action` of every `dev.mode.refused` record.
fn refused_actions(c: &DevCard) -> Vec<u32> {
    c.frames()
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .map(|f| nv_stx_telemetry::audit::decode(&f.payload).unwrap())
        .filter(|e| e.event().kind_code == DEV_MODE_REFUSED)
        .map(|e| e.event().action)
        .collect()
}

/// ALLOW (S2.12; SEAM-17 §3.18.7): node-root imports two items and gets 201. The journal holds two `0x0043` records
/// and two `dev.os_action.reconciled` events, each event right after its body (one batch), seqs increasing in request
/// order; each event names its body's SHA-256 and length and its record's `audit_event`, keeps the original source and
/// time, is stamped at the import (never backdated), and the node's mode is unchanged.
#[test]
fn node_root_imports_two_items_in_order() {
    let d = tmp("evidence-allow");
    let c = dev_card(&d.0, true);
    let before = c.frames().len();
    let (status, body) = ask(&c, ROOT, &two_items().to_string());
    assert_eq!(status, 201, "{body}");
    let (bodies, events) = evidence_frames(&c);
    assert_eq!((bodies.len(), events.len()), (2, 2));
    assert_eq!(
        c.frames().len(),
        before + 4,
        "two batches of two records, nothing else"
    );
    let answered = body["items"].as_array().unwrap();
    assert_eq!(answered.len(), 2);
    let want = [
        (2, 1_793_484_930_250_i64, 2, BODY_1),
        (
            1,
            1_793_490_001_007,
            1,
            "unit nv-stx-agent.service: start-limit-hit",
        ),
    ];
    for (i, (src, ms, action, text)) in want.into_iter().enumerate() {
        let (b, e) = (&bodies[i], &events[i]);
        assert_eq!(e.seq, b.seq + 1, "the event follows its body in one batch");
        assert_eq!(answered[i]["audit_seq"], e.seq);
        assert_eq!(answered[i]["evidence_seq"], b.seq);
        let rec = decode_external_evidence(&b.payload, b.payload_version).unwrap();
        assert_eq!(rec.body, text);
        let ev = nv_stx_telemetry::audit::decode(&e.payload).unwrap();
        let ev = ev.event();
        assert_eq!(ev.event_id, rec.audit_event.as_bytes().to_vec());
        assert_eq!(answered[i]["audit_event_id"], rec.audit_event.to_text());
        let Some(Source::Reconciled(r)) = ev.source.as_ref().unwrap().source.as_ref() else {
            panic!("a reconciled source");
        };
        assert_eq!(r.original_source, src);
        assert_eq!(r.original_unix_ns, ms * 1_000_000);
        // never backdated: the event's time is the import's, after the action's
        assert!(ev.occurred_unix_ns >= 1_793_491_200_000 * 1_000_000);
        assert_eq!(ev.action, ACTION_EXTERNAL_EVIDENCE);
        let Some(Details::DevOsActionReconciled(det)) =
            ev.details.as_ref().unwrap().details.as_ref()
        else {
            panic!("the details member");
        };
        assert_eq!(det.action, action);
        assert_eq!(det.dev_session, DS.to_vec());
        assert_eq!(det.evidence_len as usize, text.len());
        let hex: String = det
            .evidence_sha256
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(answered[i]["sha256"], hex);
        if i == 0 {
            assert_eq!(hex, SHA_1, "SHA-256 over the body's bytes");
            assert_eq!(det.exit_code, Some(0));
        } else {
            assert_eq!(det.exit_code, None);
        }
    }
    assert!(events[0].seq < bodies[1].seq, "seq is the import order");
    assert_eq!(c.dev.state().mode, NodeMode::Production);
    assert!(refused_actions(&c).is_empty());
}

/// DENY (SEAM-17 OD-MGT-13, local-only `node-root`): uid 1000 is refused 403 `MGT_LOCAL_ONLY_OPERATION` before its
/// body is read, audited `dev.mode.refused` with audit_code 110, and nothing else is written; so is node-root when the
/// agent is not in the initial pid namespace. PRESERVE: node-root on the same card then imports.
#[test]
fn a_non_root_peer_is_refused_and_audited_and_nothing_is_written() {
    let d = tmp("evidence-deny-peer");
    let c = dev_card(&d.0, true);
    let before = c.frames().len();
    let (status, body) = ask(&c, PEER, &two_items().to_string());
    assert_eq!(status, 403);
    assert_eq!(body["detail_code"], "MGT_LOCAL_ONLY_OPERATION");
    assert_eq!(refused_actions(&c), vec![ACTION_EXTERNAL_EVIDENCE]);
    assert_eq!(evidence_frames(&c).0.len() + evidence_frames(&c).1.len(), 0);
    assert_eq!(c.frames().len(), before + 1, "the refusal record only");
    let untrusted = TrustRoute {
        packages: None,
        initial_pid_ns: false,
    };
    let (status, body) = split(&post(ROOT, &untrusted, &c.dev, &two_items().to_string()).unwrap());
    assert_eq!(status, 403);
    assert_eq!(body["detail_code"], "MGT_LOCAL_ONLY_OPERATION");
    assert_eq!(refused_actions(&c), vec![ACTION_EXTERNAL_EVIDENCE; 2]);
    assert_eq!(evidence_frames(&c).0.len(), 0);
    let (status, _) = ask(&c, ROOT, &two_items().to_string());
    assert_eq!(status, 201);
    assert_eq!(evidence_frames(&c).1.len(), 2);
}

/// DENY: node-root's request is checked whole before anything is written. A second item naming another card, a time
/// a minute ahead of the agent's clock, an unknown member, an empty list, 17 items, a control character in the body,
/// a 16,385-byte body and a body over the request cap each write nothing.
#[test]
fn a_bad_item_anywhere_writes_nothing() {
    let d = tmp("evidence-deny-body");
    let c = dev_card(&d.0, true);
    let before = c.frames().len();
    let good = || {
        item(
            "ssh",
            "2026-10-31T22:15:30.250Z",
            "restart",
            Some(0),
            BODY_1,
        )
    };
    let mut other_card = good();
    let mut other = NODE;
    other[0] ^= 1;
    other_card["card"] = NodeId::from_bytes(other).unwrap().to_text().into();
    let mut extra = good();
    extra["shell"] = "bash".into();
    let cases: Vec<(serde_json::Value, u16, &str, Option<&str>)> = vec![
        (
            serde_json::json!({"items": [good(), other_card]}),
            422,
            "MGT_FIELD_INVALID",
            Some("items.card"),
        ),
        (
            serde_json::json!({"items": [good(), item("ssh", "2026-11-01T00:01:00.000Z", "restart", None, "x")]}),
            422,
            "MGT_FIELD_INVALID",
            Some("items.original_time"),
        ),
        (
            serde_json::json!({"items": [good(), extra]}),
            400,
            "ERR_MALFORMED_MESSAGE",
            None,
        ),
        (
            serde_json::json!({"items": []}),
            422,
            "MGT_FIELD_INVALID",
            Some("items"),
        ),
        (
            serde_json::json!({"items": vec![good(); MAX_ITEMS + 1]}),
            422,
            "MGT_FIELD_INVALID",
            Some("items"),
        ),
        (
            serde_json::json!({"items": [item("os", "2026-10-31T22:15:30.250Z", "inspect", None, &format!("a{}b", char::from(0)))]}),
            422,
            "MGT_FIELD_INVALID",
            Some("items.body"),
        ),
        (
            serde_json::json!({"items": [item("os", "2026-10-31T22:15:30.250Z", "inspect", None, &"y".repeat(MAX_EVIDENCE_BYTES + 1))]}),
            422,
            "MGT_FIELD_INVALID",
            Some("items.body"),
        ),
        (
            serde_json::json!({"items": [item("console", "2026-10-31T22:15:30.250Z", "inspect", None, "x")]}),
            422,
            "MGT_FIELD_INVALID",
            Some("items.original_source"),
        ),
    ];
    for (i, (req, status, code, field)) in cases.into_iter().enumerate() {
        let (got, body) = ask(&c, ROOT, &req.to_string());
        assert_eq!(got, status, "case {i}: {body}");
        let detail = body["detail_code"]
            .as_str()
            .or_else(|| body["code"].as_str());
        assert_eq!(detail, Some(code), "case {i}: {body}");
        if let Some(f) = field {
            assert_eq!(body["field_errors"][0]["field_id"], f, "case {i}: {body}");
        }
        assert_eq!(c.frames().len(), before, "case {i} wrote nothing");
    }
    // the framing cap: a declared length over the request cap is refused before the body is read
    let head = format!(
        "POST {EVIDENCE_PATH} HTTP/1.1\r\nhost: localhost\r\nidempotency-key: {KEY}\r\ncontent-length: {}\r\n\r\n",
        MAX_REQUEST_BYTES + 1
    );
    let (got, _) =
        split(&respond(&mut Cursor::new(head.into_bytes()), ROOT, &c.dev, &TRUSTED).unwrap());
    assert_eq!(got, 413);
    assert_eq!(c.frames().len(), before);
    assert!(refused_actions(&c).is_empty());
}

/// A failed batch after a durable one: the first item stays (one body, one event), the answer names the persistence
/// code and `params.imported` = 1, and the second item left nothing.
#[test]
fn a_failed_batch_reports_the_items_before_it() {
    let d = tmp("evidence-partial");
    let c = dev_card(&d.0, true);
    let body: RequestBody = serde_json::from_value(two_items()).unwrap();
    let items = check(body, NODE, c.dev.now_ms()).unwrap();
    c.journal.lock().unwrap().local_only_ok = Some(1);
    let (code, field, params) = import(&c.dev, ROOT, &items).unwrap_err();
    assert_eq!(code, err::ERR_OUTCOME_UNKNOWN);
    assert_eq!(field, None);
    assert_eq!(params.unwrap()["imported"], ParamValue::Unsigned(1));
    let (bodies, events) = evidence_frames(&c);
    assert_eq!((bodies.len(), events.len()), (1, 1));
}
