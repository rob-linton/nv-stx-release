//! S2.11 slice 2: `dev.dumps.capture`'s decision and `dev.dumps.list` (crate::mgmt::dev_dumps) on a console-created
//! installation. DENY: another binding's and an unknown installation answer alike (`ERR_CONCEALED_NOT_FOUND`), before the mode;
//! a production node or a stale epoch is `CON_MODE_EPOCH_STALE`, with no helper request queued. ALLOW: the owner in
//! development at the request's epoch is bound to cp-023's deciding record; the list shows only the owner's labels.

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
    let (instance, seq) = dev_dumps::decide(
        &frames,
        mode(NodeMode::Development, 2),
        principal(BINDING),
        &dev,
        &id,
    )
    .unwrap();
    assert_eq!(instance.as_str(), "cp-023");
    assert!(frames.iter().any(|f| f.seq == seq));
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
/// naming another capture and an unreadable one are left out; another binding lists none.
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
