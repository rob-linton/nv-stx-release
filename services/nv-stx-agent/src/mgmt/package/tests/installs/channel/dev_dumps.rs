//! S2.11 slice 2: `dev.dumps.capture`'s decision and `dev.dumps.list` (crate::mgmt::dev_dumps) on a console-created
//! installation. DENY: another binding's and an unknown installation answer alike (`ERR_CONCEALED_NOT_FOUND`), before the mode;
//! a production node or a stale epoch is `CON_MODE_EPOCH_STALE`, with no helper request queued. ALLOW: the owner in
//! development at the request's epoch is bound to cp-023's deciding record; the list shows only the owner's labels.
//! Audit (SEAM-18 A1): an executed capture writes exactly one `tel.capture.created` before it is answered; a refused
//! and an outcome-unknown capture write none. S2.11 slice 3: `dev.profiles.start` decides as a capture does, and an
//! executed profile writes exactly one `tel.profile.created`; a profile is listed with kind `profile` and fetched only
//! with a record of its own kind.

use nv_stx_config::dev_dump::{self as dd, CaptureLabel};
use nv_stx_config::devmode::NodeMode;
use nv_stx_console_proto::envelope::{DevBinding, DevDumpCapture};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{CaptureId, DevSessionId};

use super::*;
use crate::devmode::ModeState;
use crate::mgmt::dev_dumps;

fn principal(b: [u8; 16]) -> nv_stx_types::id::PrincipalId {
    delegate_principal(ConsoleBindingId::from_bytes(b).unwrap()).unwrap()
}

fn dev_binding(epoch: u64) -> DevBinding {
    DevBinding {
        node_id: node(),
        binding_generation: NonZeroU64::MIN,
        principal: principal(BINDING),
        dev_session_id: DevSessionId::from_bytes([0x42; 16]).unwrap(),
        development_epoch: NonZeroU64::new(epoch).unwrap(),
        grant_id: None,
        ttl_ms: 30_000,
    }
}

fn mode(m: NodeMode, epoch: u64) -> ModeState {
    ModeState {
        mode: m,
        epoch: DevelopmentEpoch::new(epoch).unwrap(),
    }
}

fn mine(d: &Path) -> (Arc<ClaimHost>, InstallationId) {
    stage(d);
    let h = install_host(d, Duration::from_secs(10));
    let helper = FakeHelper::start(d, executes);
    let (id, _) = bound_install(&h, d, BINDING);
    // the provider socket's start, queued after the operation settled
    let _ = helper.verbs_after(3);
    drop(helper);
    (h, InstallationId::parse_text(&id).unwrap())
}

/// ALLOW and DENY of the capture's decision (steps 2-3), over the real journal of a console-created installation.
#[test]
fn s211_a_dump_is_decided_only_for_the_owner_in_development() {
    let d = tmp("dd-decide");
    let (h, id) = mine(&d.0);
    let frames = journal_frames(&h);
    let dev = dev_binding(2);
    // ALLOW: the owner, development at the request's epoch: cp-023's deciding record
    let (instance, seq, release) = dev_dumps::decide(
        &frames,
        mode(NodeMode::Development, 2),
        principal(BINDING),
        &dev,
        &id,
    )
    .unwrap();
    assert_eq!(instance.as_str(), "cp-023");
    assert!(frames.iter().any(|f| f.seq == seq));
    assert_eq!(release, provider().0);
    // DENY: another binding's installation and an unknown one answer alike, whatever the mode
    let absent = InstallationId::from_bytes([0x5e; 16]).unwrap();
    for m in [
        mode(NodeMode::Development, 2),
        mode(NodeMode::Production, 2),
    ] {
        assert_eq!(
            dev_dumps::decide(&frames, m, principal(OTHER), &dev, &id),
            Err(err::ERR_CONCEALED_NOT_FOUND)
        );
        assert_eq!(
            dev_dumps::decide(&frames, m, principal(BINDING), &dev, &absent),
            Err(err::ERR_CONCEALED_NOT_FOUND)
        );
    }
    // DENY: the owner on a production node, or at a stale epoch
    for m in [
        mode(NodeMode::Production, 2),
        mode(NodeMode::Development, 3),
    ] {
        assert_eq!(
            dev_dumps::decide(&frames, m, principal(BINDING), &dev, &id),
            Err(con::CON_MODE_EPOCH_STALE)
        );
    }
}

/// DENY end to end on a production card: the owner's capture is `CON_MODE_EPOCH_STALE` and another binding's
/// `ERR_NOT_FOUND`; neither queues a helper request.
#[test]
fn s211_a_production_card_queues_no_dump() {
    let d = tmp("dd-prod");
    let (h, id) = mine(&d.0);
    let p = h.packages.clone().unwrap();
    let body = DevDumpCapture {
        installation_id: id,
        critical_keys: Vec::new(),
    }
    .encode()
    .unwrap();
    let wait = Duration::from_millis(50);
    let r = dev_dumps::capture(&p, principal(BINDING), &dev_binding(1), &body, wait);
    assert_eq!(r.err(), Some(con::CON_MODE_EPOCH_STALE));
    let r = dev_dumps::capture(&p, principal(OTHER), &dev_binding(1), &body, wait);
    assert_eq!(r.err(), Some(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(
        dev_dumps::capture(&p, principal(BINDING), &dev_binding(1), b"\xa0junk", wait).err(),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
    assert_eq!(fs::read_dir(d.0.join("hq")).unwrap().count(), 0);
}

fn label(capture: CaptureId, installation_id: InstallationId) -> CaptureLabel {
    CaptureLabel {
        capture_id: capture,
        session: DevSessionId::from_bytes([0x42; 16]).unwrap(),
        development_epoch: DevelopmentEpoch::new(2).unwrap(),
        instance: "cp-023".parse().unwrap(),
        installation_id,
        release: None,
        build_id: None,
        pid: 4242,
        segments: 3,
        truncated_bytes: 7,
        unreadable_segments: 1,
        threads: Vec::new(),
    }
}

/// ALLOW and DENY of the list: the owner's capture is listed with its core's size; another installation's, a label
/// naming another capture, an unreadable one and a FIFO are left out; another binding lists none.
#[test]
fn s211_the_dump_list_shows_only_the_owners_captures() {
    let d = tmp("dd-list");
    let (h, id) = mine(&d.0);
    let p = h.packages.clone().unwrap();
    let dumps = d.0.join("dumps");
    let other = InstallationId::from_bytes([0x5e; 16]).unwrap();
    let put = |cp: CaptureId, l: Option<CaptureLabel>, core: usize| {
        let dir = dumps.join(cp.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(dd::label_name(cp)),
            l.map_or_else(|| b"not json".to_vec(), |l| l.to_json()),
        )
        .unwrap();
        fs::write(dir.join(dd::core_name(cp)), vec![0u8; core]).unwrap();
    };
    let cp = |b: u8| CaptureId::from_bytes([b; 16]).unwrap();
    put(cp(0x21), Some(label(cp(0x21), id)), 4096);
    put(cp(0x22), Some(label(cp(0x22), other)), 10);
    put(cp(0x23), Some(label(cp(0x21), id)), 10);
    put(cp(0x24), None, 10);
    // review M3: a FIFO planted as a label is never opened for a blocking read: the list answers, without it
    let fifo = dumps.join(cp(0x25).to_string());
    fs::create_dir_all(&fifo).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        fifo.join(dd::label_name(cp(0x25))),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
    let l = dev_dumps::list(&p, principal(BINDING), &dumps).unwrap();
    assert_eq!(l.omitted, 0);
    assert_eq!(l.dumps.len(), 1, "{:?}", l.dumps);
    let e = &l.dumps[0];
    assert_eq!(
        (e.capture_id, e.installation_id, e.instance.as_str()),
        (cp(0x21), id, "cp-023")
    );
    assert_eq!(
        (
            e.size,
            e.truncated_bytes,
            e.unreadable_segments,
            e.development_epoch.get()
        ),
        (4096, 7, 1, 2)
    );
    assert!(
        dev_dumps::list(&p, principal(OTHER), &dumps)
            .unwrap()
            .dumps
            .is_empty()
    );
    // no dumps directory yet: an empty list
    assert!(
        dev_dumps::list(&p, principal(BINDING), &d.0.join("absent"))
            .unwrap()
            .dumps
            .is_empty()
    );
}

/// The `tel.capture.created` records in the journal: (action, capture ID, core sha256, may_contain_secrets, class).
fn capture_audits(h: &Arc<ClaimHost>) -> Vec<(u32, Vec<u8>, String, bool, String)> {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::TelCaptureCreated(c)) => {
                    assert_eq!(
                        e.kind_code,
                        nv_stx_telemetry::audit::kinds::TEL_CAPTURE_CREATED
                    );
                    Some((
                        e.action,
                        c.capture_id.clone(),
                        c.core_sha256.clone(),
                        c.may_contain_secrets,
                        c.class.clone(),
                    ))
                }
                _ => None,
            }
        })
        .collect()
}

/// ALLOW and DENY of step 5 (SEAM-18 A1, nv-stx3's conditions of 18 November 2026): an executed capture is answered
/// only after its one `tel.capture.created` record (action 121, secret-bearing, class `dev-capture`) is in the
/// journal; a refused capture keeps the helper's code and an outcome-unknown one is `ERR_OUTCOME_UNKNOWN`, and
/// neither writes a record.
#[test]
fn s211_only_an_executed_capture_is_audited_before_its_answer() {
    let d = tmp("dd-audit");
    let (h, id) = mine(&d.0);
    let p = h.packages.clone().unwrap();
    let cp = CaptureId::from_bytes([0x31; 16]).unwrap();
    let pending = dev_dumps::Pending {
        principal: principal(BINDING),
        node: node(),
        capture_id: cp,
        request_id: nv_stx_types::id::OperationId::from_bytes([0x32; 16]).unwrap(),
        installation_id: id,
        instance: "cp-023".parse().unwrap(),
        dev_session: DevSessionId::from_bytes([0x42; 16]).unwrap(),
        development_epoch: NonZeroU64::new(2).unwrap(),
        journal_seq: 7,
        release: provider().0,
    };
    let report = |c: CaptureId| {
        dd::DumpReport {
            capture_id: c,
            size: 4096,
            sha256: [0xab; 32],
            truncated_bytes: 0,
            unreadable_segments: 1,
        }
        .to_detail()
    };
    // DENY: refused, no result in time, a failed request, and a report naming another capture write no record
    let refused = Ok(Some((
        Outcome::Refused,
        Some("ERR_CONCEALED_DENIED".to_owned()),
        String::new(),
    )));
    assert_eq!(
        dev_dumps::settle(&p, &pending, refused).err(),
        Some(err::ERR_CONCEALED_DENIED)
    );
    assert_eq!(
        dev_dumps::settle(&p, &pending, Ok(None)).err(),
        Some(err::ERR_OUTCOME_UNKNOWN)
    );
    let failed = Err(std::io::Error::other("queue gone"));
    assert_eq!(
        dev_dumps::settle(&p, &pending, failed).err(),
        Some(err::ERR_OUTCOME_UNKNOWN)
    );
    let foreign = Ok(Some((
        Outcome::Executed,
        None,
        report(CaptureId::from_bytes([0x33; 16]).unwrap()),
    )));
    assert_eq!(
        dev_dumps::settle(&p, &pending, foreign).err(),
        Some(err::ERR_INTERNAL)
    );
    assert!(capture_audits(&h).is_empty());
    // ALLOW: executed: exactly one record, then the answer
    let done = dev_dumps::settle(
        &p,
        &pending,
        Ok(Some((Outcome::Executed, None, report(cp)))),
    )
    .unwrap();
    assert_eq!(
        (done.capture_id, done.size, done.sha256),
        (cp, 4096, [0xab; 32])
    );
    assert_eq!(
        capture_audits(&h),
        vec![(
            121,
            cp.as_bytes().to_vec(),
            "ab".repeat(32),
            true,
            "dev-capture".to_owned()
        )]
    );
}

/// ALLOW and DENY of `dev.dumps.fetch` (S2.11 slice 2b): the owner reads the recorded capture's core in chunks, the
/// first carrying the `tel.capture.created` record's SHA-256; another binding's and a FIFO core answer
/// `ERR_CONCEALED_NOT_FOUND`, an unrecorded capture is not fetched at any offset, and a zero length is malformed.
#[test]
fn s211_the_owner_fetches_a_recorded_capture_in_chunks() {
    use nv_stx_console_proto::envelope::{DevDumpChunk, DevDumpFetch};
    let d = tmp("dd-fetch");
    let (h, id) = mine(&d.0);
    let p = h.packages.clone().unwrap();
    let dumps = d.0.join("dumps");
    let cp = |b: u8| CaptureId::from_bytes([b; 16]).unwrap();
    let core: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let put = |c: CaptureId, fifo: bool| {
        let dir = dumps.join(c.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(dd::label_name(c)), label(c, id).to_json()).unwrap();
        if fifo {
            rustix::fs::mknodat(
                rustix::fs::CWD,
                dir.join(dd::core_name(c)),
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o644),
                0,
            )
            .unwrap();
        } else {
            fs::write(dir.join(dd::core_name(c)), &core).unwrap();
        }
    };
    put(cp(0x41), false);
    put(cp(0x42), false);
    put(cp(0x43), true);
    // the record of 0x41 (and of the FIFO's 0x43), as an executed capture writes it
    for c in [cp(0x41), cp(0x43)] {
        let pending = dev_dumps::Pending {
            principal: principal(BINDING),
            node: node(),
            capture_id: c,
            request_id: nv_stx_types::id::OperationId::from_bytes([0x32; 16]).unwrap(),
            installation_id: id,
            instance: "cp-023".parse().unwrap(),
            dev_session: DevSessionId::from_bytes([0x42; 16]).unwrap(),
            development_epoch: NonZeroU64::new(2).unwrap(),
            journal_seq: 7,
            release: provider().0,
        };
        let detail = dd::DumpReport {
            capture_id: c,
            size: 100_000,
            sha256: nv_stx_package::sha256(&core),
            truncated_bytes: 0,
            unreadable_segments: 0,
        }
        .to_detail();
        dev_dumps::settle(&p, &pending, Ok(Some((Outcome::Executed, None, detail)))).unwrap();
    }
    let req = |c: CaptureId, offset: u64, length: u64| {
        DevDumpFetch {
            capture_id: c,
            offset,
            length,
            critical_keys: Vec::new(),
        }
        .encode()
        .unwrap()
    };
    let fetch = |who: [u8; 16], body: &[u8]| dev_dumps::fetch(&p, principal(who), body, &dumps);
    // ALLOW: the whole core in 60 KiB chunks, the first with the recorded digest
    let mut got = Vec::new();
    let mut offset = 0;
    let mut digest = None;
    while offset < 100_000 {
        let c: DevDumpChunk = fetch(BINDING, &req(cp(0x41), offset, 61_440)).unwrap();
        assert_eq!((c.offset, c.total), (offset, 100_000));
        assert_eq!(c.sha256.is_some(), offset == 0);
        digest = digest.or(c.sha256);
        offset += u64::try_from(c.data.len()).unwrap();
        got.extend(c.data);
    }
    assert_eq!(got, core);
    assert_eq!(digest, Some(nv_stx_package::sha256(&core)));
    // past the end: no bytes
    assert!(
        fetch(BINDING, &req(cp(0x41), 200_000, 10))
            .unwrap()
            .data
            .is_empty()
    );
    // DENY: another binding, an unknown capture and a FIFO core answer alike
    for (who, c) in [(OTHER, cp(0x41)), (BINDING, cp(0x44)), (BINDING, cp(0x43))] {
        assert_eq!(
            fetch(who, &req(c, 0, 10)).err(),
            Some(err::ERR_CONCEALED_NOT_FOUND)
        );
    }
    // DENY: a capture with no tel.capture.created record is not fetched, at offset 0 nor at any later offset (XO,
    // 18 November 2026: every byte served has its audit record)
    for offset in [0, 61_440, 99_999] {
        assert_eq!(
            fetch(BINDING, &req(cp(0x42), offset, 10)).err(),
            Some(err::ERR_FAILED_PREREQUISITE),
            "{offset}"
        );
    }
    // DENY: a zero length is malformed
    let mut zero = req(cp(0x41), 0, 1);
    *zero.last_mut().unwrap() = 0;
    assert_eq!(
        fetch(BINDING, &zero).err(),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
}

/// S2.11 slice 3, DENY end to end on a production card: the owner's profile is `CON_MODE_EPOCH_STALE`, another
/// binding's `ERR_CONCEALED_NOT_FOUND`, a body out of range (seconds 6, hz 0) or not CBOR `ERR_MALFORMED_MESSAGE`; none
/// queues a helper request.
#[test]
fn s211_a_production_card_queues_no_profile() {
    let d = tmp("dp-prod");
    let (h, id) = mine(&d.0);
    let p = h.packages.clone().unwrap();
    let body = nv_stx_console_proto::envelope::DevProfileStart {
        installation_id: id,
        seconds: 2,
        hz: 99,
        critical_keys: Vec::new(),
    }
    .encode()
    .unwrap();
    let wait = Duration::from_millis(50);
    let r = dev_dumps::profile(&p, principal(BINDING), &dev_binding(1), &body, wait);
    assert_eq!(r.err(), Some(con::CON_MODE_EPOCH_STALE));
    let r = dev_dumps::profile(&p, principal(OTHER), &dev_binding(1), &body, wait);
    assert_eq!(r.err(), Some(err::ERR_CONCEALED_NOT_FOUND));
    // the encoder refuses these bounds, so patch the canonical bytes {1: id, 2: 2, 3: 99} = a3 01 50 <16> 02 02 03 18 63
    assert_eq!(
        (body.len(), body[20], &body[22..]),
        (24, 2, &[0x18, 0x63][..])
    );
    let mut six = body.clone();
    six[20] = 6;
    let mut hz0 = body[..22].to_vec();
    hz0.push(0);
    for bad in [six, hz0, b"\xa0junk".to_vec()] {
        assert_eq!(
            dev_dumps::profile(&p, principal(BINDING), &dev_binding(1), &bad, wait).err(),
            Some(err::ERR_MALFORMED_MESSAGE)
        );
    }
    assert_eq!(fs::read_dir(d.0.join("hq")).unwrap().count(), 0);
}

/// The `tel.profile.created` records in the journal: (action, capture ID, profile sha256, seconds, hz, samples_lost,
/// may_contain_secrets, class).
#[allow(clippy::type_complexity)]
fn profile_audits(
    h: &Arc<ClaimHost>,
) -> Vec<(u32, Vec<u8>, String, u64, u64, Option<u64>, bool, String)> {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::TelProfileCreated(c)) => {
                    assert_eq!(
                        e.kind_code,
                        nv_stx_telemetry::audit::kinds::TEL_PROFILE_CREATED
                    );
                    Some((
                        e.action,
                        c.capture_id.clone(),
                        c.profile_sha256.clone(),
                        c.seconds,
                        c.frequency_hz,
                        c.samples_lost,
                        c.may_contain_secrets,
                        c.class.clone(),
                    ))
                }
                _ => None,
            }
        })
        .collect()
}

fn pending(id: InstallationId, cp: CaptureId) -> dev_dumps::Pending {
    dev_dumps::Pending {
        principal: principal(BINDING),
        node: node(),
        capture_id: cp,
        request_id: nv_stx_types::id::OperationId::from_bytes([0x32; 16]).unwrap(),
        installation_id: id,
        instance: "cp-023".parse().unwrap(),
        dev_session: DevSessionId::from_bytes([0x42; 16]).unwrap(),
        development_epoch: NonZeroU64::new(2).unwrap(),
        journal_seq: 7,
        release: provider().0,
    }
}

fn profile_report(cp: CaptureId, size: u64, sha256: [u8; 32]) -> String {
    dd::ProfileReport {
        capture_id: cp,
        size,
        sha256,
        spec: dd::ProfileSpec::new(3, 199).unwrap(),
    }
    .to_detail()
}

/// S2.11 slice 3, ALLOW and DENY of the profile's step 5 (SEAM-18 A1; nv-stx3's conditions of 18 November 2026): an
/// executed profile is answered only after its one `tel.profile.created` record (action 123, secret-bearing, class
/// `dev-profile`, the seconds and frequency the writer used, `samples_lost` absent: not read) is in the journal; a
/// refused, an outcome-unknown, a failed and a foreign-report profile write none, and no `tel.capture.created`.
#[test]
fn s211_only_an_executed_profile_is_audited_before_its_answer() {
    let d = tmp("dp-audit");
    let (h, id) = mine(&d.0);
    let p = h.packages.clone().unwrap();
    let cp = CaptureId::from_bytes([0x51; 16]).unwrap();
    let w = pending(id, cp);
    let refused = Ok(Some((
        Outcome::Refused,
        Some("ERR_CONCEALED_DENIED".to_owned()),
        String::new(),
    )));
    assert_eq!(
        dev_dumps::settle_profile(&p, &w, refused).err(),
        Some(err::ERR_CONCEALED_DENIED)
    );
    assert_eq!(
        dev_dumps::settle_profile(&p, &w, Ok(None)).err(),
        Some(err::ERR_OUTCOME_UNKNOWN)
    );
    let failed = Err(std::io::Error::other("queue gone"));
    assert_eq!(
        dev_dumps::settle_profile(&p, &w, failed).err(),
        Some(err::ERR_OUTCOME_UNKNOWN)
    );
    let foreign = profile_report(CaptureId::from_bytes([0x53; 16]).unwrap(), 10, [0xcd; 32]);
    assert_eq!(
        dev_dumps::settle_profile(&p, &w, Ok(Some((Outcome::Executed, None, foreign)))).err(),
        Some(err::ERR_INTERNAL)
    );
    // a dump's report is not a profile's
    let dump = dd::DumpReport {
        capture_id: cp,
        size: 10,
        sha256: [0xcd; 32],
        truncated_bytes: 0,
        unreadable_segments: 0,
    }
    .to_detail();
    assert_eq!(
        dev_dumps::settle_profile(&p, &w, Ok(Some((Outcome::Executed, None, dump)))).err(),
        Some(err::ERR_INTERNAL)
    );
    assert!(profile_audits(&h).is_empty());
    let done = dev_dumps::settle_profile(
        &p,
        &w,
        Ok(Some((
            Outcome::Executed,
            None,
            profile_report(cp, 8192, [0xcd; 32]),
        ))),
    )
    .unwrap();
    assert_eq!(
        (
            done.capture_id,
            done.size,
            done.sha256,
            done.seconds,
            done.hz
        ),
        (cp, 8192, [0xcd; 32], 3, 199)
    );
    assert_eq!(
        profile_audits(&h),
        vec![(
            123,
            cp.as_bytes().to_vec(),
            "cd".repeat(32),
            3,
            199,
            None,
            true,
            "dev-profile".to_owned()
        )]
    );
    assert!(capture_audits(&h).is_empty());
}

/// S2.11 slice 3, ALLOW and DENY of a profile in the list and the fetch: the owner's profile is listed with kind
/// `profile` and its `perf.data` size, and fetched with its `tel.profile.created` digest; a profile whose only record
/// is a `tel.capture.created` (the other kind) is not fetched at any offset; another binding's answers
/// `ERR_CONCEALED_NOT_FOUND`.
#[test]
fn s211_a_profile_is_listed_and_fetched_only_with_its_own_record() {
    use nv_stx_console_proto::envelope::{CaptureKind, DevDumpFetch};
    let d = tmp("dp-fetch");
    let (h, id) = mine(&d.0);
    let p = h.packages.clone().unwrap();
    let dumps = d.0.join("dumps");
    let cp = |b: u8| CaptureId::from_bytes([b; 16]).unwrap();
    let data: Vec<u8> = (0..70_000u32).map(|i| (i % 241) as u8).collect();
    let sha = nv_stx_package::sha256(&data);
    for c in [cp(0x61), cp(0x62)] {
        let dir = dumps.join(c.to_string());
        fs::create_dir_all(&dir).unwrap();
        let l = dd::ProfileLabel {
            capture_id: c,
            session: DevSessionId::from_bytes([0x42; 16]).unwrap(),
            development_epoch: DevelopmentEpoch::new(2).unwrap(),
            instance: "cp-023".parse().unwrap(),
            installation_id: id,
            release: None,
            pid: 4242,
            spec: dd::ProfileSpec::new(3, 199).unwrap(),
        };
        fs::write(dir.join(dd::label_name(c)), l.to_json()).unwrap();
        fs::write(dir.join(dd::profile_name(c)), &data).unwrap();
    }
    let size = u64::try_from(data.len()).unwrap();
    // 0x61: its own record; 0x62: only a dump's record with the same digest
    dev_dumps::settle_profile(
        &p,
        &pending(id, cp(0x61)),
        Ok(Some((
            Outcome::Executed,
            None,
            profile_report(cp(0x61), size, sha),
        ))),
    )
    .unwrap();
    let dump = dd::DumpReport {
        capture_id: cp(0x62),
        size,
        sha256: sha,
        truncated_bytes: 0,
        unreadable_segments: 0,
    }
    .to_detail();
    dev_dumps::settle(
        &p,
        &pending(id, cp(0x62)),
        Ok(Some((Outcome::Executed, None, dump))),
    )
    .unwrap();
    let l = dev_dumps::list(&p, principal(BINDING), &dumps).unwrap();
    assert_eq!(
        l.dumps
            .iter()
            .map(|e| (e.capture_id, e.kind, e.size, e.truncated_bytes))
            .collect::<Vec<_>>(),
        vec![
            (cp(0x61), CaptureKind::Profile, size, 0),
            (cp(0x62), CaptureKind::Profile, size, 0)
        ]
    );
    let req = |c: CaptureId, offset: u64| {
        DevDumpFetch {
            capture_id: c,
            offset,
            length: 61_440,
            critical_keys: Vec::new(),
        }
        .encode()
        .unwrap()
    };
    let fetch = |who: [u8; 16], body: &[u8]| dev_dumps::fetch(&p, principal(who), body, &dumps);
    let first = fetch(BINDING, &req(cp(0x61), 0)).unwrap();
    assert_eq!((first.total, first.sha256), (size, Some(sha)));
    let second = fetch(BINDING, &req(cp(0x61), 61_440)).unwrap();
    assert_eq!(second.sha256, None);
    assert_eq!([first.data, second.data].concat(), data);
    for offset in [0, 61_440] {
        assert_eq!(
            fetch(BINDING, &req(cp(0x62), offset)).err(),
            Some(err::ERR_FAILED_PREREQUISITE),
            "{offset}"
        );
    }
    assert_eq!(
        fetch(OTHER, &req(cp(0x61), 0)).err(),
        Some(err::ERR_CONCEALED_NOT_FOUND)
    );
}
