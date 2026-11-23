//! S3.11, `con.channel.drop_mid_op` (SEAM-20 §3.28, CT-ERR-31's card half) over the card's real `nvcc/1` session,
//! `dev-failpoints` only. ALLOW: armed with `drop_connection`, the console's installation create is served (durable on
//! the card) and never answered: the card resets the stream (`Close::FaultDropped`), the point counts one hit, and the
//! console's replay under the same `operation_key` on the next session answers the same installation, so the drop
//! never duplicates an install. DENY: reads never reach the point (an armed `always` entry counts no hit on a `GET`),
//! and a card with no fault armed answers the same create in the same session.

use std::num::NonZeroU32;

use nv_stx_console_proto::envelope::{
    DevFaultArm, FaultAction, FaultCleanup, FaultDisarmState, FaultLifetime, FaultTarget,
    FaultTrigger,
};
use tokio::time::Instant;

use super::*;
use crate::mgmt::console::faults::{ArmKey, CON_CHANNEL_DROP_MID_OP, install_or_update};

/// `con.channel.drop_mid_op` with `drop_connection`, trigger `always`, one hit, 60 s, on this card's agent.
fn drop_fault() -> DevFaultArm {
    DevFaultArm {
        seq: NonZeroU32::new(1).unwrap(),
        failpoint: CON_CHANNEL_DROP_MID_OP.to_owned(),
        target: FaultTarget {
            node_id: node(),
            service: "nv-stx-agent".to_owned(),
            instance: None,
        },
        action: FaultAction::DropConnection,
        trigger: FaultTrigger::Always,
        lifetime: FaultLifetime {
            max_hits: 1,
            expires_ms: 60_000,
        },
        cleanup: FaultCleanup::Auto,
        selector: None,
        critical_keys: Vec::new(),
    }
}

/// The distinct installations in the card's journal.
fn installation_ids(h: &Arc<ClaimHost>) -> Vec<InstallationId> {
    let mut ids: Vec<InstallationId> = installs(h).iter().map(|r| r.installation_id).collect();
    ids.sort_by_key(|i| *i.as_bytes());
    ids.dedup();
    ids
}

/// Which requests reach the point: mutations of the install and update groups only.
#[test]
fn only_install_and_update_mutations_reach_the_point() {
    for g in [
        ActionGroup::Packages,
        ActionGroup::Installations,
        ActionGroup::CoreUpgrade,
    ] {
        for m in ["POST", "PUT", "PATCH", "DELETE"] {
            assert!(install_or_update(m, g), "{m} {g:?}");
        }
        assert!(!install_or_update("GET", g), "GET {g:?}");
    }
    for g in [
        ActionGroup::Observe,
        ActionGroup::NodeConfig,
        ActionGroup::ServiceOps,
        ActionGroup::Dev,
    ] {
        assert!(!install_or_update("POST", g), "POST {g:?}");
    }
}

/// ALLOW and DENY end to end (module doc).
#[test]
fn an_armed_drop_loses_the_create_answer_and_the_replay_answers_the_same_installation() {
    let d = tmp("chan-drop-mid-op");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let card = crate::devmode::tests::dev_card(&d.0.join("devmode"), true);
    let at = Instant::now();
    let key = ArmKey {
        dev_session: [0x62; 16],
        seq: 1,
    };
    card.dev
        .faults()
        .arm(key, drop_fault(), at, at + Duration::from_secs(60), at)
        .unwrap();
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    // the first session: a read (no hit), then the create, whose answer never comes
    let (seen, close) = session_dev(
        &h,
        &d.0,
        BINDING,
        &groups,
        Some(Arc::clone(&card.dev)),
        |mut c| async move {
            let r = c.request(
                HttpMethod::Get,
                INSTALLATIONS_PATH.to_owned(),
                ActionGroup::Observe,
                None,
                None,
                Vec::new(),
            );
            let read = c.ask(r).await.http_status;
            let r = c.request(
                HttpMethod::Post,
                INSTALLATIONS_PATH.to_owned(),
                ActionGroup::Installations,
                Some("ik_chan_drop_mid_op_create_1"),
                None,
                create_body(0),
            );
            c.send
                .send_data(
                    frame(FrameType::Request, c.stream, &r.encode().unwrap()),
                    false,
                )
                .unwrap();
            // the card's body until it ends: no RESPONSE to the create may arrive
            let mut frames = Vec::new();
            loop {
                if c.buf.len() >= HEADER_LEN {
                    let mut hd = [0u8; HEADER_LEN];
                    hd.copy_from_slice(&c.buf[..HEADER_LEN]);
                    let header = FrameHeader::decode(&hd, DEFAULT_MAX_FRAME_BODY).unwrap();
                    let end = HEADER_LEN + usize::try_from(header.body_len).unwrap();
                    if c.buf.len() >= end {
                        c.buf.drain(..end);
                        frames.push(header.frame_type);
                        continue;
                    }
                }
                match c.recv.data().await {
                    Some(Ok(chunk)) => {
                        let _ = c.recv.flow_control().release_capacity(chunk.len());
                        c.buf.extend_from_slice(&chunk);
                    }
                    None | Some(Err(_)) => break,
                }
            }
            (c, (read, frames))
        },
    );
    let (read, frames) = seen;
    // DENY: the read (the delegate's installation list, group observe) was answered and counted no hit
    assert_eq!(read, 200);
    // ALLOW: the stream was reset with no RESPONSE, and the point fired exactly once
    assert_eq!(close, Close::FaultDropped);
    assert!(
        !frames.contains(&FrameType::Response),
        "the create was answered: {frames:?}"
    );
    assert_eq!(
        card.dev.faults().disarm(&key, Instant::now()),
        (FaultDisarmState::Ended, 1)
    );
    // the route did its work before the drop: one installation, the delegate's, from the channel
    let created = installation_ids(&h);
    assert_eq!(created.len(), 1, "{created:?}");
    assert_eq!(delegate_ops(&h, BINDING), [Origin::ConsoleChannel]);
    // the reconnect: the console's replay under the same key answers the same installation, nothing new is created
    // (a replay answers the stored 202 body without the first answer's `Location`, `installations::serve`'s
    // `Answer::Replayed`; the console reads the operation from the body, `rollout::install::accepted`)
    let (a, op) = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let r = c.request(
            HttpMethod::Post,
            INSTALLATIONS_PATH.to_owned(),
            ActionGroup::Installations,
            Some("ik_chan_drop_mid_op_create_1"),
            None,
            create_body(0),
        );
        let r = c.ask(r).await;
        assert_eq!((r.http_status, code(&r)), (202, None), "{r:?}");
        let a: InstallationAccepted = serde_json::from_slice(r.body.bytes()).unwrap();
        assert_eq!(a.operation.kind, OperationKind::PluginInstallation);
        let op = c.settled(&a.operation.id.to_text()).await;
        (c, (a, op))
    });
    drop(helper);
    assert_eq!(a.installation_id, created[0]);
    assert_eq!(op.state, OperationState::Succeeded);
    assert_eq!(installation_ids(&h), created, "no duplicate install");
    assert_eq!(delegate_ops(&h, BINDING), [Origin::ConsoleChannel]);
}
