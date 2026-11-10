//! S2.2 task 5b, the card half of plugin-installation jobs: the console's requests (the exact shapes
//! `nv-stx-console`'s `rollout::install` sends: the v1 `InstallationCreate` under an `operation_key`, the `{desired_state}`
//! PATCH with request key 10, and `GET /v1/operations/{id}` in `observe`) driven through the card's real `nvcc/1`
//! session ([`exchange_over`]: HELLO / HELLO_ACK, the SEAM-23 §3.12 checks, step 10) by an in-memory h2 console, into
//! the installation routes and the fake helper.
//!
//! - POST: ALLOW with the binding's `installations` delegation (202, the operation settles `succeeded`, origin
//!   `console_channel`); DENY without it (`CON_ACTION_NOT_DELEGATED`, nothing journalled).
//! - PATCH: ALLOW with a matching key 10; DENY with a stale one (`ERR_REVISION_CONFLICT`), with none
//!   (`ERR_PRECONDITION_REQUIRED`) and without the delegation (`CON_ACTION_NOT_DELEGATED`).
//! - GET operations/{id}: ALLOW for the binding's own operation; DENY for another binding's and a node administrator's
//!   (the concealed 404) and without the `observe` delegation (`CON_ACTION_NOT_DELEGATED`).

use std::future::Future;
use std::num::NonZeroU64;
use std::sync::atomic::AtomicUsize;

use bytes::Bytes;
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::ConsoleRole;
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, ChannelResponse, HttpMethod, RequestHeader,
};
use nv_stx_console_proto::frame::{DEFAULT_MAX_FRAME_BODY, FrameHeader, FrameType, HEADER_LEN};
use nv_stx_console_proto::hello::{
    ChannelLimits, CredentialStatus, FeatureSet, HelloAck, ModeCode,
};
use nv_stx_console_proto::session::{CHANNEL_CONTENT_TYPE, CHANNEL_SUFFIX};
use nv_stx_errors::{ErrorCode, con, err};
use nv_stx_identity::tls::console::ConsolePin;
use nv_stx_mgmt_api::config::DesiredGeneration;
use nv_stx_mgmt_api::installation::{
    DESIRED_ACTIVE, InstallationAccepted, InstallationCreate, InstallationRelease,
};
use nv_stx_mgmt_api::operation::{Operation, OperationKind, Origin};
use nv_stx_types::id::{ChannelSessionId, ConsoleBindingId, ConsoleId, RequestId};

use super::updates::{desired, installed, patch};
use super::*;
use crate::mgmt::console::dispatch::delegate_principal;
use crate::mgmt::console::renew::RenewStore;
use crate::mgmt::console_channel::{ChannelTarget, Close, exchange_over};
use crate::mgmt::console_double::mk_store;

const BINDING: [u8; 16] = [0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x62];
const OTHER: [u8; 16] = [0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x63];
/// Numbers the sessions' directories.
static SESSIONS: AtomicUsize = AtomicUsize::new(0);

fn frame(t: FrameType, stream_id: u64, body: &[u8]) -> Bytes {
    let h = FrameHeader {
        frame_type: t,
        flags: 0,
        stream_id,
        body_len: u32::try_from(body.len()).unwrap(),
    };
    let mut v = h.to_bytes().to_vec();
    v.extend_from_slice(body);
    Bytes::from(v)
}

/// The console end of one session: it sends `REQUEST` frames and reads their `RESPONSE`s.
struct ConsoleEnd {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    buf: Vec<u8>,
    stream: u64,
    seq: u64,
    target: ChannelTarget,
}

impl ConsoleEnd {
    /// The next whole frame of the card's request body other than a PING.
    async fn next(&mut self) -> (FrameHeader, Vec<u8>) {
        loop {
            if self.buf.len() >= HEADER_LEN {
                let mut h = [0u8; HEADER_LEN];
                h.copy_from_slice(&self.buf[..HEADER_LEN]);
                let header = FrameHeader::decode(&h, DEFAULT_MAX_FRAME_BODY).unwrap();
                let end = HEADER_LEN + usize::try_from(header.body_len).unwrap();
                if self.buf.len() >= end {
                    let body = self.buf[HEADER_LEN..end].to_vec();
                    self.buf.drain(..end);
                    if header.frame_type == FrameType::Ping {
                        continue;
                    }
                    return (header, body);
                }
            }
            let chunk = self
                .recv
                .data()
                .await
                .expect("the card's body is open")
                .unwrap();
            let _ = self.recv.flow_control().release_capacity(chunk.len());
            self.buf.extend_from_slice(&chunk);
        }
    }

    /// A request for this session's binding: the route, its group, its `operation_key` (key 9) and key 10.
    fn request(
        &mut self,
        method: HttpMethod,
        path: String,
        group: ActionGroup,
        key: Option<&str>,
        expected_revision: Option<&str>,
        body: Vec<u8>,
    ) -> ChannelRequest {
        self.seq += 1;
        let n = u8::try_from(self.seq).unwrap();
        ChannelRequest {
            request_id: RequestId::from_bytes([n; 16]).unwrap(),
            seq: NonZeroU64::new(self.seq).unwrap(),
            target: self.target.node_id,
            binding_generation: self.target.g,
            credential_generation: self.target.credential_generation,
            delegation_revision: self.target.delegation_revision,
            action_group: group,
            op: ChannelOp::Http {
                method,
                path,
                query: None,
            },
            operation_key: key.map(str::to_owned),
            expected_revision: expected_revision.map(str::to_owned),
            headers: if body.is_empty() {
                Vec::new()
            } else {
                vec![(RequestHeader::ContentType, "application/json".to_owned())]
            },
            ttl_ms: 30_000,
            dev: None,
            body: if body.is_empty() {
                BodyDescriptor::Empty
            } else {
                BodyDescriptor::Inline(body)
            },
            critical_keys: Vec::new(),
        }
    }

    async fn ask(&mut self, r: ChannelRequest) -> ChannelResponse {
        self.send
            .send_data(
                frame(FrameType::Request, self.stream, &r.encode().unwrap()),
                false,
            )
            .unwrap();
        let (header, body) = self.next().await;
        assert_eq!(
            (header.frame_type, header.stream_id),
            (FrameType::Response, self.stream)
        );
        self.stream += 2;
        ChannelResponse::decode(&body).unwrap()
    }

    /// `GET /v1/operations/{id}` in `group`.
    async fn operation(&mut self, id: &str, group: ActionGroup) -> ChannelResponse {
        let r = self.request(
            HttpMethod::Get,
            format!("/v1/operations/{id}"),
            group,
            None,
            None,
            Vec::new(),
        );
        self.ask(r).await
    }

    /// Reads operation `id` (group `observe`) until it has left `running`.
    async fn settled(&mut self, id: &str) -> Operation {
        for _ in 0..500 {
            let r = self.operation(id, ActionGroup::Observe).await;
            assert_eq!((r.http_status, code(&r)), (200, None), "{r:?}");
            let op: Operation = serde_json::from_slice(r.body.bytes()).unwrap();
            if op.state != OperationState::Running {
                return op;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the operation did not settle");
    }

    /// The console's `PATCH …/{id}` (`set_state`): `{desired_state}` and key 10.
    async fn set_state(
        &mut self,
        id: &str,
        state: &str,
        key: &str,
        group: ActionGroup,
        revision: Option<&str>,
    ) -> ChannelResponse {
        let r = self.request(
            HttpMethod::Patch,
            format!("{INSTALLATIONS_PATH}/{id}"),
            group,
            Some(key),
            revision,
            desired(state),
        );
        self.ask(r).await
    }
}

fn code(r: &ChannelResponse) -> Option<u32> {
    r.error.as_ref().map(|e| e.code)
}

fn refused(r: &ChannelResponse, c: ErrorCode) {
    assert_eq!(code(r), Some(c.get()), "{r:?}");
}

/// The console's v1 `InstallationCreate` for the staged provider, from generation `n` (as `rollout::install` builds
/// it).
fn create_body(n: u64) -> Vec<u8> {
    serde_json::to_vec(&InstallationCreate {
        release: InstallationRelease {
            artifact_digest: provider(),
            package_id: None,
            release_id: None,
        },
        target_instance: "cp-023".to_owned(),
        expected_generation: DesiredGeneration::new(n),
        desired_state: DESIRED_ACTIVE.to_owned(),
        initial_config: None,
        resources: None,
    })
    .unwrap()
}

/// The console's check of an accepted answer (`rollout::install::accepted`): a strict `InstallationAccepted` whose
/// operation is this installation's `plugin_installation`.
fn accepted(r: &ChannelResponse) -> InstallationAccepted {
    assert_eq!((r.http_status, code(r)), (202, None), "{r:?}");
    let a: InstallationAccepted = serde_json::from_slice(r.body.bytes()).unwrap();
    assert_eq!(a.operation.kind, OperationKind::PluginInstallation);
    assert_eq!(
        a.operation.target.href,
        format!("{INSTALLATIONS_PATH}/{}", a.installation_id.to_text())
    );
    assert_eq!(r.operation_id, Some(a.operation.id), "Location names it");
    a
}

/// Runs one console session of binding `b`, delegating `groups`, over the card's real channel to `h`'s packages
/// store; `drive` asks its requests and returns what the test asserts on. The console ending its stream ends the
/// session.
fn session<T, F, Fut>(
    h: &Arc<ClaimHost>,
    d: &Path,
    b: [u8; 16],
    groups: &[ActionGroup],
    drive: F,
) -> T
where
    T: Send + 'static,
    F: FnOnce(ConsoleEnd) -> Fut + Send + 'static,
    Fut: Future<Output = (ConsoleEnd, T)> + Send,
{
    let t = ChannelTarget {
        binding_id: ConsoleBindingId::from_bytes(b).unwrap(),
        node_id: node(),
        console_id: ConsoleId::from_bytes([0x43; 16]).unwrap(),
        console_url: "https://console.test:8443".to_owned(),
        pin: ConsolePin {
            anchor_sha256: [7; 32],
            spki_sha256: None,
            identity: "console.test".to_owned(),
        },
        g: NonZeroU64::MIN,
        credential_generation: NonZeroU64::MIN,
        // the renewal point is days away: no renewal in this session
        credential_not_before: NOW_MS / 1000,
        credential_not_after: NOW_MS / 1000 + 7 * 86_400,
        delegation_revision: 1,
        delegated_actions: groups.to_vec(),
        revoked_credential_floor: None,
        desired_state_revision_seen: None,
        key_epoch: 1,
        chain: Vec::new(),
        journal_high_seq: 0,
        console_role: ConsoleRole::Production,
        mode: ModeCode::Production,
        development_epoch: NonZeroU64::MIN,
        loaded_core: [0; 32],
        core_generation: 0,
    };
    // each session its own key store and renewal journal
    let n = SESSIONS.fetch_add(1, Ordering::SeqCst);
    let keys = mk_store(&d.join(format!("mk-{n}")));
    let renew_journal: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled_with(&d.join(format!("renew-{n}")), *node().as_bytes(), BUDGETS)
            .unwrap(),
    ));
    let renew = Arc::new(RenewStore::new(
        renew_journal,
        Arc::clone(&keys),
        std::time::Instant::now(),
        NOW_MS,
    ));
    let packages = h.packages.clone();
    let ack = HelloAck {
        proto_minor: 0,
        features_required: FeatureSet::EMPTY,
        console_id: t.console_id,
        console_role: ConsoleRole::Production,
        session_id: ChannelSessionId::from_bytes([0x44; 16]).unwrap(),
        binding_generation: t.g,
        credential_status: CredentialStatus::Ok,
        limits: ChannelLimits::DEFAULT,
        heartbeat_ms: NonZeroU64::new(30_000).unwrap(),
        renew_nonce: [5; 32],
        console_time_ms: 0,
        features_enabled: None,
        critical_keys: Vec::new(),
    };
    let target = t.clone();
    let (out, close) = rt().block_on(async move {
        let (card_io, console_io) = tokio::io::duplex(1 << 20);
        let console = tokio::spawn(async move {
            let mut conn = h2::server::handshake(console_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            assert!(req.uri().path().ends_with(CHANNEL_SUFFIX), "{}", req.uri());
            let recv = req.into_body();
            let ok = http::Response::builder()
                .status(200)
                .header(http::header::CONTENT_TYPE, CHANNEL_CONTENT_TYPE)
                .body(())
                .unwrap();
            let send = respond.send_response(ok, false).unwrap();
            let mut c = ConsoleEnd {
                send,
                recv,
                buf: Vec::new(),
                stream: 1,
                seq: 0,
                target,
            };
            let (hello, _) = c.next().await;
            assert_eq!(hello.frame_type, FrameType::Hello);
            c.send
                .send_data(frame(FrameType::HelloAck, 0, &ack.encode().unwrap()), false)
                .unwrap();
            let (mut c, out) = drive(c).await;
            c.send.send_data(Bytes::new(), true).unwrap();
            out
        });
        let (client, conn) = h2::client::handshake(card_io).await.unwrap();
        tokio::spawn(conn);
        let close = exchange_over(client, &t, &keys, renew, packages).await;
        (console.await.unwrap(), close)
    });
    assert_eq!(close, Close::Ended);
    out
}

/// The operations the binding's delegate initiated, with their origins (journal order of their current revs).
fn delegate_ops(h: &Arc<ClaimHost>, b: [u8; 16]) -> Vec<Origin> {
    let delegate = delegate_principal(ConsoleBindingId::from_bytes(b).unwrap()).unwrap();
    h.packages
        .as_ref()
        .unwrap()
        .operations(delegate, false)
        .unwrap()
        .iter()
        .map(|r| r.origin)
        .collect()
}

/// ALLOW, the console's whole install and set_state flow on a binding delegating `observe` and `installations`: the
/// create is accepted and its operation, read through the channel, settles `succeeded` (`active`); a PATCH with a
/// stale key 10 is `ERR_REVISION_CONFLICT` and one without key 10 `ERR_PRECONDITION_REQUIRED`, each journalling
/// nothing; with the current revision it disables and then enables, each operation read back `succeeded`. Every
/// operation is the delegate's, with origin `console_channel`.
#[test]
fn a_console_installs_and_sets_state_with_the_installations_group() {
    let d = tmp("chan-install");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let out = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let mut seen = Vec::new();
        // the create, then its outcome
        let r = c.request(
            HttpMethod::Post,
            INSTALLATIONS_PATH.to_owned(),
            ActionGroup::Installations,
            Some("ik_chan_install_create_01"),
            None,
            create_body(0),
        );
        let a = accepted(&c.ask(r).await);
        let id = a.installation_id.to_text();
        let op = c.settled(&a.operation.id.to_text()).await;
        seen.push(op.state);
        // DENY: a stale revision, and none, journal nothing
        let r = c
            .set_state(
                &id,
                "disabled",
                "ik_chan_install_patch_01",
                ActionGroup::Installations,
                Some("\"1\""),
            )
            .await;
        refused(&r, err::ERR_REVISION_CONFLICT);
        assert_eq!(r.http_status, 412);
        let r = c
            .set_state(
                &id,
                "disabled",
                "ik_chan_install_patch_02",
                ActionGroup::Installations,
                None,
            )
            .await;
        refused(&r, err::ERR_PRECONDITION_REQUIRED);
        assert_eq!(r.http_status, 428);
        // ALLOW: the current revision disables, then enables
        let r = c
            .set_state(
                &id,
                "disabled",
                "ik_chan_install_patch_03",
                ActionGroup::Installations,
                Some("\"2\""),
            )
            .await;
        let a = accepted(&r);
        seen.push(c.settled(&a.operation.id.to_text()).await.state);
        let r = c
            .set_state(
                &id,
                "enabled",
                "ik_chan_install_patch_04",
                ActionGroup::Installations,
                Some("\"3\""),
            )
            .await;
        let a = accepted(&r);
        seen.push(c.settled(&a.operation.id.to_text()).await.state);
        (c, seen)
    });
    drop(helper);
    assert_eq!(out, [OperationState::Succeeded; 3]);
    let states: Vec<_> = installs(&h).iter().map(|r| r.state).collect();
    assert_eq!(
        states,
        [
            InstallationState::Activating,
            InstallationState::Active,
            InstallationState::Staged,
            InstallationState::Active
        ]
    );
    assert_eq!(delegate_ops(&h, BINDING), [Origin::ConsoleChannel; 3]);
}

/// DENY, the delegation: a binding that delegates `observe` and `packages` but not `installations` is refused the
/// create and the PATCH (`CON_ACTION_NOT_DELEGATED`, nothing journalled, no helper request), as is a create sent
/// under `observe`. PRESERVE: on the same fixture, a binding that delegates `installations` disables the
/// administrator's installation at its revision.
#[test]
fn installation_routes_need_the_binding_delegation() {
    let d = tmp("chan-install-deny");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = installed(&h, &admin);
    drop(helper);
    let before = journal_frames(&h).len();
    let target = id.clone();
    let groups = [ActionGroup::Observe, ActionGroup::Packages];
    let out = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let mut out = Vec::new();
        for group in [ActionGroup::Installations, ActionGroup::Observe] {
            let r = c.request(
                HttpMethod::Post,
                INSTALLATIONS_PATH.to_owned(),
                group,
                Some("ik_chan_install_create_02"),
                None,
                create_body(1),
            );
            out.push(c.ask(r).await);
        }
        let r = c
            .set_state(
                &target,
                "disabled",
                "ik_chan_install_patch_05",
                ActionGroup::Installations,
                Some("\"2\""),
            )
            .await;
        out.push(r);
        (c, out)
    });
    for r in &out {
        refused(r, con::CON_ACTION_NOT_DELEGATED);
    }
    assert_eq!(journal_frames(&h).len(), before);
    assert_eq!(queued(&d.0), 0);
    // PRESERVE
    let target = id.clone();
    let r = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Installations],
        |mut c| async move {
            let r = c
                .set_state(
                    &target,
                    "disabled",
                    "ik_chan_install_patch_06",
                    ActionGroup::Installations,
                    Some("\"2\""),
                )
                .await;
            (c, r)
        },
    );
    accepted(&r);
    assert_eq!(
        installs(&h).last().map(|r| r.state),
        Some(InstallationState::Staged)
    );
}

/// GET operations/{id} through the binding (SEAM-17 INV-MGT-09). ALLOW: a binding reads the operation its own
/// delegate's PATCH created. DENY: the node administrator's create operation, an unknown ID and a malformed one are
/// the concealed 404 to it; another binding gets the same 404 for the first binding's operation; a binding without
/// `observe` is refused the read (`CON_ACTION_NOT_DELEGATED`).
#[test]
fn a_binding_reads_only_its_own_operations() {
    let d = tmp("chan-install-ops");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "0"));
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let admin_op = v["operation"]["id"].as_str().unwrap().to_owned();
    let id = v["installation_id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &admin_op).state, OperationState::Succeeded);
    drop(helper);
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let unknown = OperationId::from_bytes([0x6b; 16]).unwrap().to_text();
    let (own, answers) = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let r = c
            .set_state(
                &id,
                "disabled",
                "ik_chan_install_patch_07",
                ActionGroup::Installations,
                Some("\"2\""),
            )
            .await;
        let own = accepted(&r).operation.id.to_text();
        let mut answers = vec![c.operation(&own, ActionGroup::Observe).await];
        for other in [admin_op.as_str(), unknown.as_str(), "op_malformed"] {
            answers.push(c.operation(other, ActionGroup::Observe).await);
        }
        (c, (own, answers))
    });
    // ALLOW: its own
    assert_eq!((answers[0].http_status, code(&answers[0])), (200, None));
    let op: Operation = serde_json::from_slice(answers[0].body.bytes()).unwrap();
    assert_eq!(op.id.to_text(), own);
    // DENY: the administrator's, an unknown and a malformed ID look alike
    for r in &answers[1..] {
        refused(r, err::ERR_CONCEALED_NOT_FOUND);
        assert_eq!(r.http_status, 404);
    }
    // DENY: another binding, delegating observe, cannot see it; a binding without observe is refused the read
    let theirs = own.clone();
    let r = session(
        &h,
        &d.0,
        OTHER,
        &[ActionGroup::Observe],
        |mut c| async move {
            let r = c.operation(&theirs, ActionGroup::Observe).await;
            (c, r)
        },
    );
    refused(&r, err::ERR_CONCEALED_NOT_FOUND);
    let theirs = own.clone();
    let r = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Installations],
        |mut c| async move {
            let r = c.operation(&theirs, ActionGroup::Observe).await;
            (c, r)
        },
    );
    refused(&r, con::CON_ACTION_NOT_DELEGATED);
    // the node administrator still sees the delegate's operation locally (node.admin sees every operation)
    let p = h.packages.as_ref().unwrap();
    let rec = p
        .operation(
            node_principal(),
            true,
            &OperationId::parse_text(&own).unwrap(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(rec.origin, Origin::ConsoleChannel);
}

/// The local PATCH and the channel's are one implementation: a key the delegate used over the channel is the
/// delegate's, so the node administrator's PATCH under the same key is not its replay (it applies as its own), and
/// the revisions they move are one sequence.
#[test]
fn the_channel_and_the_local_update_share_one_revision_sequence() {
    let d = tmp("chan-install-shared");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = installed(&h, &admin);
    drop(helper);
    let target = id.clone();
    let r = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Installations],
        |mut c| async move {
            let r = c
                .set_state(
                    &target,
                    "disabled",
                    "ik_chan_install_shared_1",
                    ActionGroup::Installations,
                    Some("\"2\""),
                )
                .await;
            (c, r)
        },
    );
    accepted(&r);
    // the administrator's PATCH at the channel's old revision is stale; at the next one it applies
    let (s, _, e) = patch(
        &h,
        &admin,
        Some("ik_chan_install_shared_1"),
        &id,
        Some("\"2\""),
        &desired("enabled"),
    );
    assert_eq!((s, detail(&e)), (412, "ERR_REVISION_CONFLICT".to_owned()));
    let (s, _, e) = patch(
        &h,
        &admin,
        Some("ik_chan_install_shared_1"),
        &id,
        Some("\"3\""),
        &desired("enabled"),
    );
    assert_eq!(s, 202, "{e}");
    assert_eq!(
        installs(&h).last().map(|r| r.state),
        Some(InstallationState::Active)
    );
}
