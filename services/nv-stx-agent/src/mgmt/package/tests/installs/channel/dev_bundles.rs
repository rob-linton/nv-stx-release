//! S2.13 PR-4: `dev.bundles.capture`'s contribution (crate::mgmt::dev_bundles) over the real journal of a
//! console-created installation. ALLOW: in development at the request's epoch, the contribution carries cp-023's
//! artifact digest and generation, the epoch, the loaded core, the fsp01 BOM facts and the session's faults. DENY: a
//! production node or a stale epoch is `CON_MODE_EPOCH_STALE` (the faults are never read), a store without card facts
//! `ERR_UNSUPPORTED`, and end to end a production card refuses the same way. CT-TEL-04: a canary planted in every
//! node fact and installation record text the contribution does not carry never reaches its encoding.

use std::cell::Cell;
use std::num::{NonZeroU32, NonZeroU64};

use nv_stx_config::bom::NodeFacts;
use nv_stx_config::devmode::NodeMode;
use nv_stx_config::installation_record::{
    self as irec, DesiredState, InstallationRecord, InstallationState, Instance,
};
use nv_stx_console_proto::envelope::{
    DevBinding, DevBundleContribution, DevBundleFault, DevBundleInstalled,
};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::DevSessionId;

use super::*;
use crate::devmode::ModeState;
use crate::mgmt::dev_bundles::{self, CardFacts};

/// The BOM `c2bd9cec…` (packaging/core/share/bom), fsp01's.
const FSP01_BOM: &str = "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a";

fn dev_binding(epoch: u64) -> DevBinding {
    DevBinding {
        node_id: node(),
        binding_generation: NonZeroU64::MIN,
        principal: delegate_principal(ConsoleBindingId::from_bytes(BINDING).unwrap()).unwrap(),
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

/// fsp01's admitted facts, the BOM's values written out here.
fn fsp01_facts() -> NodeFacts {
    NodeFacts {
        part_number: "900-9D3B6-00CV-AA0".to_owned(),
        psid: "MT_0000000884".to_owned(),
        generation: "bf3".to_owned(),
        execution_mode: "dpu".to_owned(),
        firmware: "32.50.1002".to_owned(),
        bsp: "4.16.0.14075".to_owned(),
        doca: Some("3.5.0098".to_owned()),
        kernel: "6.8.0-1030-bluefield".to_owned(),
        glibc: "2.39".to_owned(),
        systemd: "255".to_owned(),
        cgroup_mode: "cgroup2fs".to_owned(),
        host_class: None,
        instance_type: None,
        cpu_model: None,
    }
}

fn fsp01() -> CardFacts {
    CardFacts::new(fsp01_facts(), "bf3-b3220".to_owned(), FSP01_BOM).unwrap()
}

fn fault() -> DevBundleFault {
    DevBundleFault {
        seq: NonZeroU32::new(3).unwrap(),
        failpoint: "mgt.journal.after_append_before_fsync".to_owned(),
        hits: 1,
    }
}

/// A console-created cp-023 installation (BINDING's delegate), active.
fn mine(d: &Path) -> Arc<ClaimHost> {
    stage(d);
    let h = install_host(d, Duration::from_secs(10));
    let helper = FakeHelper::start(d, executes);
    let _ = bound_install(&h, d, BINDING);
    // the provider socket's start, queued after the operation settled
    let _ = helper.verbs_after(3);
    drop(helper);
    h
}

/// ALLOW: development at the request's epoch gives the contribution with every field from its source.
#[test]
fn s213_a_bundle_contribution_carries_the_installed_set_and_the_card_facts() {
    let d = tmp("db-allow");
    let h = mine(&d.0);
    let frames = journal_frames(&h);
    let c = dev_bundles::contribution(
        &frames,
        mode(NodeMode::Development, 2),
        &dev_binding(2),
        Some([0x1c; 32]),
        Some(&fsp01()),
        || vec![fault()],
    )
    .unwrap();
    assert_eq!(c.development_epoch.get(), 2);
    assert_eq!(c.loaded_core, Some(ArtifactDigest([0x1c; 32])));
    // no core upgrade completed on this journal
    assert_eq!(c.core_generation, 0);
    // the oracle: the staged provider manifest's SHA-256, and a first installation's generation 1
    assert_eq!(
        c.installed,
        vec![DevBundleInstalled {
            instance: "cp-023".to_owned(),
            artifact: provider(),
            generation: 1,
            state: "active".to_owned(),
        }]
    );
    let p = &c.platform;
    assert_eq!(
        (
            p.card_slug.as_deref(),
            p.part_number.as_deref(),
            p.psid.as_deref(),
            p.firmware.as_deref(),
            p.bsp.as_deref(),
            p.doca.as_deref(),
            p.kernel.as_str(),
            p.execution_mode.as_deref(),
        ),
        (
            Some("bf3-b3220"),
            Some("900-9D3B6-00CV-AA0"),
            Some("MT_0000000884"),
            Some("32.50.1002"),
            Some("4.16.0.14075"),
            Some("3.5.0098"),
            "6.8.0-1030-bluefield",
            Some("dpu"),
        )
    );
    let bom: ArtifactDigest = format!("sha256:{FSP01_BOM}").parse().unwrap();
    assert_eq!(p.bom_digest, bom.0);
    assert_eq!(c.faults, vec![fault()]);
    // the wire form round trips
    assert_eq!(
        DevBundleContribution::decode(&c.encode().unwrap()).unwrap(),
        c
    );

    // a generic host (XO ruling OQ4): the card fields and DOCA are absent, never empty; no loaded core is absent
    let host = CardFacts::new(
        NodeFacts {
            part_number: String::new(),
            psid: String::new(),
            generation: String::new(),
            execution_mode: String::new(),
            firmware: String::new(),
            bsp: String::new(),
            doca: None,
            host_class: Some("generic-x86_64-nvme".to_owned()),
            ..fsp01_facts()
        },
        String::new(),
        FSP01_BOM,
    )
    .unwrap();
    let c = dev_bundles::contribution(
        &frames,
        mode(NodeMode::Development, 2),
        &dev_binding(2),
        None,
        Some(&host),
        Vec::new,
    )
    .unwrap();
    let p = &c.platform;
    assert_eq!(c.loaded_core, None);
    assert!(
        [
            &p.card_slug,
            &p.part_number,
            &p.psid,
            &p.firmware,
            &p.bsp,
            &p.doca,
            &p.execution_mode
        ]
        .iter()
        .all(|v| v.is_none()),
        "{p:?}"
    );
    assert_eq!(p.kernel, "6.8.0-1030-bluefield");
    assert!(c.encode().is_ok());
}

/// DENY: a production node or a stale epoch is `CON_MODE_EPOCH_STALE` before anything else is read (the session's
/// faults included); development without card facts is `ERR_UNSUPPORTED`. End to end, the test's store is a production
/// card at epoch 1: the capture refuses with `CON_MODE_EPOCH_STALE`.
#[test]
fn s213_a_bundle_contribution_is_refused_outside_development_at_the_epoch() {
    let d = tmp("db-deny");
    let h = mine(&d.0);
    let frames = journal_frames(&h);
    let read = Cell::new(false);
    for (m, epoch) in [
        (NodeMode::Production, 2),
        (NodeMode::Development, 3),
        (NodeMode::Development, 1),
    ] {
        assert_eq!(
            dev_bundles::contribution(
                &frames,
                mode(m, epoch),
                &dev_binding(2),
                None,
                Some(&fsp01()),
                || {
                    read.set(true);
                    vec![fault()]
                },
            ),
            Err(con::CON_MODE_EPOCH_STALE),
            "{m:?} {epoch}"
        );
    }
    assert!(!read.get(), "the faults were read before the mode check");
    assert_eq!(
        dev_bundles::contribution(
            &frames,
            mode(NodeMode::Development, 2),
            &dev_binding(2),
            None,
            None,
            Vec::new,
        ),
        Err(err::ERR_UNSUPPORTED)
    );
    // end to end: the store's own mode (production, epoch 1), whatever epoch the request names
    let p = h.packages.clone().unwrap();
    p.set_card_facts(Arc::new(fsp01()));
    for epoch in [1, 2] {
        assert_eq!(
            dev_bundles::capture(&p, &dev_binding(epoch)),
            Err(con::CON_MODE_EPOCH_STALE)
        );
    }
}

/// CT-TEL-04 (the typed-only rule): a canary planted in every node fact the contribution does not carry and in a
/// revoked installation's reason never appears in the encoded contribution; the scan itself sees a carried fact.
#[test]
fn s213_ct_tel_04_no_free_form_text_reaches_the_bundle_contribution() {
    const CANARY: &str = "CANARY-7f3e-secret-tok";
    let d = tmp("db-canary");
    let h = mine(&d.0);
    let mut frames = journal_frames(&h);
    // a revoked cp-005 installation whose reason is the canary: its record is cp-005's deciding one
    let revoked = InstallationRecord {
        installation_id: InstallationId::from_bytes([0x5e; 16]).unwrap(),
        instance: Instance::Hosted("cp-005".parse().unwrap()),
        artifact: [0x77; 32],
        generation: 1,
        state: InstallationState::Revoked,
        dep_code: None,
        floor: Some(1),
        desired: DesiredState::Enabled,
        removal: None,
        reason: Some(format!("operator note {CANARY}")),
    };
    let seq = frames.last().map_or(1, |f| f.seq + 1);
    frames.push(nv_stx_journal::frame::Frame {
        flags: 0,
        seq,
        record_type: irec::RECORD_TYPE,
        payload_version: revoked.payload_version(),
        payload: irec::encode(&revoked).unwrap(),
    });
    let facts = NodeFacts {
        glibc: format!("2.39 {CANARY}"),
        systemd: format!("255 {CANARY}"),
        cgroup_mode: format!("cgroup2fs {CANARY}"),
        host_class: Some(format!("host {CANARY}")),
        instance_type: Some(format!("type {CANARY}")),
        cpu_model: Some(format!("cpu {CANARY}")),
        ..fsp01_facts()
    };
    let card = CardFacts::new(facts, "bf3-b3220".to_owned(), FSP01_BOM).unwrap();
    let c = dev_bundles::contribution(
        &frames,
        mode(NodeMode::Development, 2),
        &dev_binding(2),
        Some([0x1c; 32]),
        Some(&card),
        || vec![fault()],
    )
    .unwrap();
    // the revoked installation is in the set, as its state word only
    assert_eq!(
        c.installed
            .iter()
            .map(|i| (i.instance.as_str(), i.state.as_str()))
            .collect::<Vec<_>>(),
        [("cp-005", "revoked"), ("cp-023", "active")]
    );
    let bytes = c.encode().unwrap();
    let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    // the scan sees text: a carried fact is there
    assert!(has(b"6.8.0-1030-bluefield"));
    assert!(
        !has(CANARY.as_bytes()),
        "the canary reached the contribution"
    );
    assert!(!has(b"operator note"));
    assert!(!format!("{c:?}").contains(CANARY));
}
