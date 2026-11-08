//! S1.6 S6-R27: `POST /local/v1/trust/reprovision` on `agent.admin.local`, driven through `admin::respond` as the
//! socket's own tests drive it, over a development card's journal that the packages store, the claim host and the
//! development mode share. DENY: D1 the TLS and `agent.mgmt.local` routers conceal the path; D2 a non-root peer is
//! refused and audited before its body is read; D3 outside the initial pid namespace even uid 0 is; D4 rollback; D5
//! the unreadable count; D6 a class change; D7 an inadmissible or unparseable policy; D8 no Idempotency-Key; the query
//! takes `over_unreadable` only. ALLOW: A1 recovery from a corrupt latest record, in one batch, across a restart, then
//! a PUT; A2 over one unreadable record with its exact count; A3 a policy just under the record's 61,440-byte bound.

use std::io::{Cursor, Read};

use nv_stx_telemetry::audit::kinds::{DEV_MODE_REFUSED, MGT_TRUST_REPROVISIONED};
use nv_stx_telemetry::audit::proto::MgtTrustReprovisioned;
use nv_stx_telemetry::audit::proto::audit_details::Details;

use super::*;
use crate::devmode::Peer;
use crate::devmode::audit::ACTION_UNROUTED;
use crate::devmode::tests::{DevCard, NODE, ROOT, dev_card};
use crate::journal::store::AUDIT_RECORD;
use crate::mgmt::admin::{REPROVISION_PATH, TrustRoute, respond};
use crate::mgmt::trust_record::{PAYLOAD_VERSION, RECORD_TYPE, decode_trust_record};

const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const NON_ROOT: Peer = Peer {
    uid: 1000,
    gid: 1000,
    pid: 31337,
};

/// A claim host whose packages store (operator file and built-in anchors absent) folds `records`, each a `0x8011`
/// batch seeded first into a development card's journal under `d/card`.
fn card_host(d: &Path, records: &[Vec<u8>]) -> (Arc<ClaimHost>, DevCard) {
    let c = dev_card(&d.join("card"), true);
    for r in records {
        c.dyn_journal()
            .lock()
            .unwrap()
            .append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, r.clone())])
            .unwrap();
    }
    host_over(d, c)
}

/// The packages store and claim host over card `c`'s journal: over a reopened card, a restart of the agent.
fn host_over(d: &Path, c: DevCard) -> (Arc<ClaimHost>, DevCard) {
    fs::create_dir_all(d.join("trust")).unwrap();
    let packages = d.join("packages");
    fs::create_dir_all(&packages).unwrap();
    let p = PackageHost::open(
        &packages,
        d.join("trust/policy.json"),
        card_facts(),
        NOW_MS,
        c.dyn_journal(),
    )
    .unwrap()
    .with_builtin_trust(d.join("builtin.json"));
    let node = NodeId::from_bytes(NODE).unwrap();
    let h = ClaimHost::open(c.dyn_journal(), node, 1_762_400_000_000)
        .unwrap()
        .0;
    (Arc::new(h.with_packages(Some(Arc::new(p)))), c)
}

/// A reprovision request: `query` (with its `?`), the Idempotency-Key when `key`, and `body`.
fn post(query: &str, key: bool, body: &[u8]) -> Vec<u8> {
    let extra = if key {
        format!("idempotency-key: {KEY}\r\n")
    } else {
        String::new()
    };
    request(
        "POST",
        &format!("{REPROVISION_PATH}{query}"),
        None,
        &extra,
        body,
    )
}

/// Serves only a request's head and fails the test if the handler reads past it: proof the body is never read.
struct HeadOnly(Cursor<Vec<u8>>);

impl Read for HeadOnly {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = std::io::Read::read(&mut self.0, buf)?;
        assert!(n > 0, "the handler read past the head");
        Ok(n)
    }
}

fn head_only(req: &[u8]) -> HeadOnly {
    let text = String::from_utf8(req.to_vec()).unwrap();
    let head = text.split_once("\r\n\r\n").unwrap().0;
    HeadOnly(Cursor::new(format!("{head}\r\n\r\n").into_bytes()))
}

/// Status, head and body of `agent.admin.local`'s answer to `peer`.
fn admin_ask(
    h: &Arc<ClaimHost>,
    c: &DevCard,
    peer: Peer,
    initial_pid_ns: bool,
    input: &mut impl Read,
) -> (u16, String, String) {
    let trust = TrustRoute {
        packages: h.packages.as_deref(),
        initial_pid_ns,
    };
    let out = respond(input, peer, &c.dev, &trust).expect("an answer");
    let text = String::from_utf8(out).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (
        text[9..12].parse().unwrap(),
        head.to_owned(),
        body.to_owned(),
    )
}

/// [`admin_ask`] in the initial pid namespace with the whole request.
fn reprovision(h: &Arc<ClaimHost>, c: &DevCard, peer: Peer, req: &[u8]) -> (u16, String, String) {
    admin_ask(h, c, peer, true, &mut Cursor::new(req.to_vec()))
}

fn trust_records(c: &DevCard) -> usize {
    c.frames()
        .iter()
        .filter(|f| f.record_type == RECORD_TYPE)
        .count()
}

/// The `dev.mode.refused` records of audit_code 1 `unrouted`.
fn refusals(c: &DevCard) -> usize {
    c.frames()
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .map(|f| nv_stx_telemetry::audit::decode(&f.payload).unwrap())
        .filter(|e| e.event().kind_code == DEV_MODE_REFUSED && e.event().action == ACTION_UNROUTED)
        .count()
}

/// The `mgt.trust.reprovisioned` details in the card's journal.
fn reprovisioned(c: &DevCard) -> Vec<MgtTrustReprovisioned> {
    c.frames()
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .map(|f| nv_stx_telemetry::audit::decode(&f.payload).unwrap())
        .filter(|e| e.event().kind_code == MGT_TRUST_REPROVISIONED)
        .map(
            |e| match e.event().details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::MgtTrustReprovisioned(m)) => m.clone(),
                other => panic!("details {other:?}"),
            },
        )
        .collect()
}

/// No policy is in force: the GET shows `source` none without a generation, and the verifier has none.
fn no_policy(h: &Arc<ClaimHost>, admin: &str) {
    let (status, head, body) = trust_get(h, Some(admin));
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(v["source"], serde_json::json!("none"), "{body}");
    assert!(
        v["generation"].is_null() && !head.contains("etag"),
        "{head}{body}"
    );
    let (source, policy) = h.packages.as_ref().unwrap().effective_trust();
    assert_eq!(source, TrustSource::None);
    assert!(policy.is_none());
}

/// D2, D3 (S6-R27, R27-e). DENY: a non-root peer is 403 `MGT_LOCAL_ONLY_OPERATION` from a reader that fails the test
/// if its body is read, and with its whole body; uid 0 outside the initial pid namespace is refused the same way,
/// before its body. Each refusal is audited `dev.mode.refused` `unrouted` and journals nothing else; gen 5 stays in
/// force. PRESERVE: the same request from uid 0 in the initial namespace is 200 with ETag "7".
#[test]
fn a_non_root_peer_and_a_foreign_pid_namespace_are_refused_before_the_body() {
    let d = tmp("reprov-peer");
    let (h, c) = card_host(&d.0, &[trust_record_at(5)]);
    let (_, admin) = tokens(&h);
    assert_eq!(trust_in_force(&h, &admin), 5);
    let (records, frames) = (trust_records(&c), c.frames().len());
    let req = post("", true, &admissible_policy_json(7));
    let refused = |r: (u16, String, String)| (r.0, detail(&r.2));
    let local_only = (403, "MGT_LOCAL_ONLY_OPERATION".to_owned());
    // D2: the body is never read
    let r = admin_ask(&h, &c, NON_ROOT, true, &mut head_only(&req));
    assert_eq!(refused(r), local_only);
    assert_eq!(refusals(&c), 1);
    assert_eq!(
        c.frames().len(),
        frames + 1,
        "only the refusal's audit record"
    );
    // D2 with the whole body and a query
    let r = reprovision(
        &h,
        &c,
        NON_ROOT,
        &post("?over_unreadable=0", true, &admissible_policy_json(7)),
    );
    assert_eq!(refused(r), local_only);
    assert_eq!(refusals(&c), 2);
    // D3: uid 0 outside the initial pid namespace, before the body
    let r = admin_ask(&h, &c, ROOT, false, &mut head_only(&req));
    assert_eq!(refused(r), local_only);
    assert_eq!(refusals(&c), 3);
    // D3 with the whole body
    let r = admin_ask(&h, &c, ROOT, false, &mut Cursor::new(req.clone()));
    assert_eq!(refused(r), local_only);
    assert_eq!(refusals(&c), 4);
    assert_eq!(
        c.frames().len(),
        frames + 4,
        "only the refusals' audit records"
    );
    assert_eq!(trust_records(&c), records);
    assert!(reprovisioned(&c).is_empty());
    assert_eq!(trust_in_force(&h, &admin), 5);
    // PRESERVE: uid 0 in the initial pid namespace
    let (status, head, body) = reprovision(&h, &c, ROOT, &req);
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"7\"\r\n"), "{head}");
    assert_eq!(trust_in_force(&h, &admin), 7);
}

/// D4, D6, D7, D8 and the query (R27-a, R27-c), from a journalled gen 5. DENY: no Idempotency-Key; a generation equal
/// to and below the highest readable (`DEP_ROLLBACK_REFUSED`, 403); a class change; a fixture-class policy; unparseable
/// JSON; a query other than `over_unreadable=<decimal u64>`; another method (the concealed 404). After each, nothing
/// is journalled and GET and the verifier still show gen 5.
#[test]
fn reprovision_refusals_journal_nothing_and_keep_the_policy() {
    let d = tmp("reprov-deny");
    let (h, c) = card_host(&d.0, &[trust_record_at(5)]);
    let (_, admin) = tokens(&h);
    let before = c.frames().len();
    let unchanged = |what: &str| {
        assert_eq!(c.frames().len(), before, "{what}: journalled");
        assert_eq!(trust_in_force(&h, &admin), 5, "{what}: not gen 5");
    };
    let refused = |r: (u16, String, String)| (r.0, detail(&r.2), r.2);
    unchanged("start");
    // D8
    let (_, code, body) = refused(reprovision(
        &h,
        &c,
        ROOT,
        &post("", false, &admissible_policy_json(6)),
    ));
    assert_eq!(code, "ERR_IDEMPOTENCY_KEY_REQUIRED", "{body}");
    unchanged("no key");
    // D4: equal and lower
    for g in [5u64, 4] {
        let (status, code, body) = refused(reprovision(
            &h,
            &c,
            ROOT,
            &post("", true, &admissible_policy_json(g)),
        ));
        assert_eq!(
            (status, code.as_str()),
            (403, "DEP_ROLLBACK_REFUSED"),
            "gen {g}: {body}"
        );
        unchanged("rollback");
    }
    // D6: a class change (pre-release to production), an otherwise admissible policy
    let mut prod = json(&String::from_utf8(admissible_policy_json(6)).unwrap());
    prod["policy_class"] = serde_json::json!("production");
    let prod = serde_json::to_vec(&prod).unwrap();
    assert!(admissible_policy(&TrustPolicy::from_json(&prod).unwrap()));
    let (status, code, body) = refused(reprovision(&h, &c, ROOT, &post("", true, &prod)));
    assert_eq!(
        (status, code.as_str()),
        (422, "MGT_FIELD_INVALID"),
        "{body}"
    );
    unchanged("class change");
    // D7: a fixture-class policy (inadmissible in a default build; a class change in any build), unparseable JSON
    let mut fx = json(&String::from_utf8(fixture("policy-fixture.json")).unwrap());
    fx["generation"] = serde_json::json!(6);
    let fx = serde_json::to_vec(&fx).unwrap();
    assert_eq!(
        TrustPolicy::from_json(&fx).unwrap().policy_class,
        nv_stx_package::PolicyClass::Fixture
    );
    #[cfg(not(feature = "bed-probe-root"))]
    assert!(!admissible_policy(&TrustPolicy::from_json(&fx).unwrap()));
    for (what, b) in [
        ("fixture class", fx),
        ("unparseable", b"{not json".to_vec()),
    ] {
        let (status, code, body) = refused(reprovision(&h, &c, ROOT, &post("", true, &b)));
        assert_eq!(
            (status, code.as_str()),
            (422, "MGT_FIELD_INVALID"),
            "{what}: {body}"
        );
        unchanged(what);
    }
    // R27-a: only over_unreadable=<decimal u64>
    for q in [
        "?",
        "?over_unreadable=",
        "?over_unreadable=x",
        "?over_unreadable=-1",
        "?over_unreadable=0&x=1",
        "?x=0",
        "?over_unreadable=18446744073709551616",
    ] {
        let (status, code, body) = refused(reprovision(
            &h,
            &c,
            ROOT,
            &post(q, true, &admissible_policy_json(6)),
        ));
        assert_eq!((status, code.as_str()), (422, "MGT_FIELD_INVALID"), "{q}");
        assert!(body.contains("\"over_unreadable\""), "{q}: {body}");
        unchanged(q);
    }
    // another method is the concealed 404
    let r = reprovision(
        &h,
        &c,
        ROOT,
        &request(
            "PUT",
            REPROVISION_PATH,
            None,
            &format!("idempotency-key: {KEY}\r\n"),
            &admissible_policy_json(6),
        ),
    );
    assert_eq!(r.0, 404, "{}", r.2);
    unchanged("PUT");
    assert_eq!(refusals(&c), 0);
}

/// D5 then A2 (S6-R27 C1). The latest record's generation cannot be read (a payload that is not a CBOR map). DENY: no
/// `over_unreadable`, a count of 0 and a count of 2 are each `MGT_FIELD_INVALID` naming `over_unreadable`, with
/// `params.unreadable_seqs` the record's seq; nothing is journalled and no policy appears. ALLOW: `?over_unreadable=1`
/// at gen 7 is 200 with ETag "7"; the audit has `from_generation` 5 and `unreadable_skipped` 1; gen 7 is in force.
#[test]
fn reprovision_over_an_unreadable_record_needs_its_exact_count() {
    let d = tmp("reprov-unreadable");
    let (h, c) = card_host(&d.0, &[trust_record_at(5), vec![0xff; 8]]);
    let (_, admin) = tokens(&h);
    no_policy(&h, &admin);
    let seq = c
        .frames()
        .iter()
        .rfind(|f| f.record_type == RECORD_TYPE)
        .unwrap()
        .seq;
    let before = c.frames().len();
    for q in ["", "?over_unreadable=0", "?over_unreadable=2"] {
        let (status, _, body) =
            reprovision(&h, &c, ROOT, &post(q, true, &admissible_policy_json(7)));
        assert_eq!(
            (status, detail(&body).as_str()),
            (422, "MGT_FIELD_INVALID"),
            "{q}: {body}"
        );
        assert!(body.contains("\"over_unreadable\""), "{q}: {body}");
        assert_eq!(
            json(&body)["params"]["unreadable_seqs"],
            serde_json::json!([seq.to_string()]),
            "{q}: {body}"
        );
        assert_eq!(c.frames().len(), before, "{q}: journalled");
        no_policy(&h, &admin);
    }
    // ALLOW
    let (status, head, body) = reprovision(
        &h,
        &c,
        ROOT,
        &post("?over_unreadable=1", true, &admissible_policy_json(7)),
    );
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"7\"\r\n"), "{head}");
    let audits = reprovisioned(&c);
    assert_eq!(audits.len(), 1);
    assert_eq!(
        (
            audits[0].from_generation,
            audits[0].to_generation,
            audits[0].unreadable_skipped
        ),
        (Some(5), 7, 1)
    );
    assert_eq!(trust_in_force(&h, &admin), 7);
}

/// A1 (S6-R27 C1, C4). A valid gen 5 record, then a latest record whose digest is wrong (its key 2 still reads 5): no
/// policy is in force. ALLOW: uid 0 reprovisions gen 7, 200 with ETag "7"; the journal gained ONE batch, the `0x8011`
/// record of the exact bytes sent and `mgt.trust.reprovisioned` {from 5, to 7, unreadable_skipped 0}; GET and the
/// verifier use gen 7; after a restart gen 7 is still in force, and a PUT with `If-Match: "7"` at gen 8 works.
#[test]
fn root_reprovisions_over_a_corrupt_latest_record_in_one_batch_across_a_restart() {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    let d = tmp("reprov-allow");
    let mut bad = trust_record_at(5);
    *bad.last_mut().unwrap() ^= 0x01;
    assert_eq!(decode_trust_record(&bad, 1).unwrap_err().class(), "Digest");
    let (h, c) = card_host(&d.0, &[trust_record_at(5), bad]);
    let (_, admin) = tokens(&h);
    no_policy(&h, &admin);
    // S6i C5: before the reprovision the GET names the reason and the corrupt record's journal seq
    let bad_seq = c
        .frames()
        .iter()
        .rev()
        .find(|f| f.record_type == RECORD_TYPE)
        .map(|f| f.seq)
        .unwrap();
    let (_, _, body) = trust_get(&h, Some(&admin));
    let v = json(&body);
    assert_eq!(
        (&v["unavailable_reason"], &v["latest_record_seq"]),
        (
            &serde_json::json!("latest_record_unreadable"),
            &serde_json::json!(bad_seq)
        ),
        "{body}"
    );
    let before = c.frames().len();
    let gen7 = admissible_policy_json(7);
    let (status, head, body) = reprovision(&h, &c, ROOT, &post("", true, &gen7));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"7\"\r\n"), "{head}");
    let v = json(&body);
    assert_eq!(
        (&v["source"], &v["generation"]),
        (&serde_json::json!("journal"), &serde_json::json!("7"))
    );
    // after it, neither the reason nor the seq: in the answer and in the GET
    let (_, _, got) = trust_get(&h, Some(&admin));
    for view in [&v, &json(&got)] {
        assert!(
            view.get("unavailable_reason").is_none() && view.get("latest_record_seq").is_none(),
            "{view}"
        );
    }
    // exactly one batch: the 0x8011 record, then its audit record
    let frames = c.frames();
    let new = &frames[before..];
    assert_eq!(new.len(), 2);
    assert_eq!(
        (new[0].record_type, new[1].record_type),
        (RECORD_TYPE, AUDIT_RECORD)
    );
    assert!(new[0].flags & FLAG_BATCH_START != 0 && new[0].flags & FLAG_BATCH_END == 0);
    assert!(new[1].flags & FLAG_BATCH_START == 0 && new[1].flags & FLAG_BATCH_END != 0);
    let (json7, _) = decode_trust_record(&new[0].payload, new[0].payload_version).unwrap();
    assert_eq!(json7, gen7, "the exact bytes sent");
    let ev = nv_stx_telemetry::audit::decode(&new[1].payload).unwrap();
    assert_eq!(ev.event().kind_code, MGT_TRUST_REPROVISIONED);
    let audits = reprovisioned(&c);
    assert_eq!(audits.len(), 1);
    let m = &audits[0];
    assert_eq!(
        (m.from_generation, m.to_generation, m.unreadable_skipped),
        (Some(5), 7, 0)
    );
    assert_eq!(
        m.policy_sha256,
        nv_stx_package::digest::hex(&nv_stx_package::sha256(&gen7))
    );
    assert_eq!(m.policy_class, "pre-release");
    // GET and the verifier use gen 7
    assert_eq!(trust_in_force(&h, &admin), 7);
    // a restart over the same state: gen 7 from the journal
    drop(h);
    drop(c);
    let (h, _c) = host_over(&d.0, dev_card(&d.0.join("card"), true));
    let (source, policy) = h.packages.as_ref().unwrap().effective_trust();
    assert_eq!(
        (source, policy.map(|p| p.generation)),
        (TrustSource::Journal, Some(7))
    );
    let admin = login(&h);
    assert_eq!(trust_in_force(&h, &admin), 7);
    // the ordinary PUT works again from gen 7
    let (status, head, body) = trust_put(
        &h,
        Some(&admin),
        Some("\"7\""),
        Some(TRUST_KEY),
        &admissible_policy_json(8),
    );
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"8\"\r\n"), "{head}");
    assert_eq!(trust_in_force(&h, &admin), 8);
}

/// A3 (the XO's cap ruling): the body cap is the `0x8011` record's key 1 bound, 61,440 bytes. DENY: a request declaring
/// 61,441 bytes is 413 `ERR_LIMIT_EXCEEDED` from a reader that fails the test if the body is read; nothing is
/// journalled. ALLOW: an admissible gen 7 policy padded with insignificant whitespace to 61,400 bytes is 200 with ETag
/// "7", journalled byte for byte, and GET and the verifier show gen 7.
#[test]
fn a_policy_just_under_the_record_bound_is_reprovisioned_and_one_byte_over_is_refused_unread() {
    let d = tmp("reprov-cap");
    let (h, c) = card_host(&d.0, &[trust_record_at(5)]);
    let (_, admin) = tokens(&h);
    let before = c.frames().len();
    let mut padded = admissible_policy_json(7);
    padded.resize(61_400, b' ');
    assert!((61_000..61_440).contains(&padded.len()));
    assert!(padded.len() <= nv_stx_config::trust_record::MAX_POLICY_JSON);
    assert_eq!(TrustPolicy::from_json(&padded).unwrap().generation, 7);
    // DENY: one byte over the bound, never read
    let over = post("", true, &vec![b' '; 61_441]);
    let (status, _, body) = admin_ask(&h, &c, ROOT, true, &mut head_only(&over));
    assert_eq!(
        (status, detail(&body).as_str()),
        (413, "ERR_LIMIT_EXCEEDED"),
        "{body}"
    );
    assert_eq!(c.frames().len(), before);
    assert_eq!(trust_in_force(&h, &admin), 5);
    // ALLOW: just under it
    let (status, head, body) = reprovision(&h, &c, ROOT, &post("", true, &padded));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"7\"\r\n"), "{head}");
    let frames = c.frames();
    let rec = frames
        .iter()
        .rfind(|f| f.record_type == RECORD_TYPE)
        .unwrap();
    assert_eq!(
        decode_trust_record(&rec.payload, rec.payload_version)
            .unwrap()
            .0,
        padded
    );
    assert_eq!(trust_in_force(&h, &admin), 7);
}

/// D1 (S6-R27: `agent.admin.local` ONLY). DENY: the same POST, with node.admin's session on the TLS session router
/// and from uid 0 on `agent.mgmt.local`, is the concealed 404; nothing is journalled and gen 5 stays in force.
#[test]
fn the_mgmt_routers_conceal_the_reprovision_path() {
    let d = tmp("reprov-routers");
    let (h, c) = card_host(&d.0, &[trust_record_at(5)]);
    let (_, admin) = tokens(&h);
    let before = c.frames().len();
    let req = request(
        "POST",
        REPROVISION_PATH,
        Some(&admin),
        &format!("idempotency-key: {KEY}\r\n"),
        &admissible_policy_json(7),
    );
    let (status, _, body) = ask(&h, req.clone());
    assert_eq!(status, 404, "agent.mgmt: {body}");
    let (status, _, body) = ask_with(&h, req, Some(0));
    assert_eq!(status, 404, "agent.mgmt.local: {body}");
    assert_eq!(c.frames().len(), before);
    assert_eq!(trust_in_force(&h, &admin), 5);
}

/// S6i review HIGH-1 (C1 fails closed): a corrupt record whose key 2 decayed to a LOWER canonical value (gen 100's
/// `18 64` read as `18 24`, 36) while its key 1 policy still says 100 counts at 100, never at 36. DENY: 37 and 100
/// are rollbacks and journal nothing; ALLOW: 101 succeeds, and its audit's `from_generation` is 100.
#[test]
fn a_decayed_key_2_never_lowers_the_rollback_floor() {
    let d = tmp("reprov-decay");
    let mut bad = trust_record_at(100);
    let at: Vec<usize> = bad
        .windows(3)
        .enumerate()
        .filter(|(_, w)| *w == [0x02, 0x18, 0x64])
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 1, "key 2 = 100 must occur once");
    let i = at[0] + 2;
    if let Some(b) = bad.get_mut(i) {
        *b = 0x24;
    }
    assert!(decode_trust_record(&bad, 1).is_err());
    let (h, c) = card_host(&d.0, &[trust_record_at(5), bad]);
    let before = c.frames().len();
    for g in [37u64, 100] {
        let (status, _, body) =
            reprovision(&h, &c, ROOT, &post("", true, &admissible_policy_json(g)));
        assert_eq!(
            (status, detail(&body).as_str()),
            (403, "DEP_ROLLBACK_REFUSED"),
            "gen {g}: {body}"
        );
        assert_eq!(c.frames().len(), before, "gen {g}: journalled");
    }
    let (status, _, body) =
        reprovision(&h, &c, ROOT, &post("", true, &admissible_policy_json(101)));
    assert_eq!(status, 200, "{body}");
    let audits = reprovisioned(&c);
    assert_eq!(audits.len(), 1);
    let a = audits.first().unwrap();
    assert_eq!(
        (a.from_generation, a.to_generation, a.unreadable_skipped),
        (Some(100), 101, 0)
    );
}

/// #1249 review MED-1: the `mgt.trust.reprovisioned` record names the caller exactly: node-root with the peer's own
/// uid, gid and pid from SO_PEERCRED (distinct values, so a swapped or dropped field cannot pass).
#[test]
fn the_reprovision_audit_names_the_calling_root_process() {
    use nv_stx_telemetry::audit::proto::actor::Actor as ActorForm;
    let d = tmp("reprov-actor");
    let (h, c) = card_host(&d.0, &[trust_record_at(5)]);
    let caller = Peer {
        uid: 0,
        gid: 4242,
        pid: 31_999,
    };
    let (status, _, body) =
        reprovision(&h, &c, caller, &post("", true, &admissible_policy_json(6)));
    assert_eq!(status, 200, "{body}");
    let actors: Vec<_> = c
        .frames()
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .map(|f| nv_stx_telemetry::audit::decode(&f.payload).unwrap())
        .filter(|e| e.event().kind_code == MGT_TRUST_REPROVISIONED)
        .map(|e| match e.event().actor.clone().and_then(|a| a.actor) {
            Some(ActorForm::NodeRoot(r)) => (r.uid, r.gid, r.pid),
            other => panic!("actor {other:?}"),
        })
        .collect();
    assert_eq!(actors, vec![(caller.uid, caller.gid, caller.pid)]);
}

/// An admissible policy JSON of `class` ("production" or "pre-release") at `generation`.
#[cfg(not(feature = "bed-probe-root"))]
fn class_policy_json(class: &str, generation: u64) -> Vec<u8> {
    let mut v = json(&String::from_utf8(admissible_policy_json(generation)).unwrap());
    v["policy_class"] = serde_json::json!(class);
    serde_json::to_vec(&v).unwrap()
}

/// A fixture-class policy JSON at `generation` (inadmissible in a default build).
#[cfg(not(feature = "bed-probe-root"))]
fn fixture_policy_json(generation: u64) -> Vec<u8> {
    let mut v = json(&String::from_utf8(fixture("policy-fixture.json")).unwrap());
    v["generation"] = serde_json::json!(generation);
    serde_json::to_vec(&v).unwrap()
}

/// The `0x8011` record of policy `json`.
#[cfg(not(feature = "bed-probe-root"))]
fn record_of(json: &[u8]) -> Vec<u8> {
    let policy = TrustPolicy::from_json(json).unwrap();
    crate::mgmt::trust_record::encode_trust_record(json, &policy).unwrap()
}

/// nv-stx's ruling on #1249 MED-2 (C2 takes its class only from records of a class this build admits), condition 4,
/// in a default build. Journal [production g1, fixture g2]: DENY a pre-release g3 (a class change: production still
/// pins C2) and a fixture g3 (inadmissible), and a production g2 (C1 still counts the fixture record's g2); ALLOW a
/// production g3. Journal [fixture g1] alone: no admissible class pins C2, so a pre-release g2 and, on a fresh
/// card, a production g2 are both accepted.
#[cfg(not(feature = "bed-probe-root"))]
#[test]
fn a_fixture_class_record_never_pins_the_reprovision_class() {
    let prod1 = record_of(&class_policy_json("production", 1));
    let fx2 = record_of(&fixture_policy_json(2));
    let d = tmp("reprov-c2-mixed");
    let (h, c) = card_host(&d.0, &[prod1, fx2]);
    let before = c.frames().len();
    for (what, body, want) in [
        (
            "pre-release g3",
            class_policy_json("pre-release", 3),
            (422, "MGT_FIELD_INVALID"),
        ),
        (
            "fixture g3",
            fixture_policy_json(3),
            (422, "MGT_FIELD_INVALID"),
        ),
        (
            "production g2",
            class_policy_json("production", 2),
            (403, "DEP_ROLLBACK_REFUSED"),
        ),
    ] {
        let (status, _, got) = reprovision(&h, &c, ROOT, &post("", true, &body));
        assert_eq!((status, detail(&got).as_str()), want, "{what}: {got}");
        assert_eq!(c.frames().len(), before, "{what}: journalled");
    }
    let (status, _, got) = reprovision(
        &h,
        &c,
        ROOT,
        &post("", true, &class_policy_json("production", 3)),
    );
    assert_eq!(status, 200, "production g3: {got}");
    // a fixture record alone pins nothing: either admissible class is accepted
    for (i, class) in ["pre-release", "production"].into_iter().enumerate() {
        let d = tmp(&format!("reprov-c2-fixture-only-{i}"));
        let (h, c) = card_host(&d.0, &[record_of(&fixture_policy_json(1))]);
        let (status, _, got) =
            reprovision(&h, &c, ROOT, &post("", true, &class_policy_json(class, 2)));
        assert_eq!(status, 200, "{class} g2 over a fixture record: {got}");
    }
}
