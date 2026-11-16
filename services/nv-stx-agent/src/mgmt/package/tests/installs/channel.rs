//! S2.2 task 5b, the card half of plugin-installation jobs: the console's requests (the exact shapes
//! `nv-stx-console`'s `rollout::install` sends: the v1 `InstallationCreate` under an `operation_key`, the `{desired_state}`
//! PATCH with request key 10, `GET /v1/operations/{id}` in `observe`, and the installation view in `observe`) driven
//! through the card's real `nvcc/1` session ([`exchange_over`]: HELLO / HELLO_ACK, the SEAM-23 §3.12 checks, step 10)
//! by an in-memory h2 console, into the installation routes and the fake helper.
//!
//! - POST: ALLOW with the binding's `installations` delegation (202, the operation settles `succeeded`, origin
//!   `console_channel`); DENY without it (`CON_ACTION_NOT_DELEGATED`, nothing journalled).
//! - GET the installation: ALLOW for the binding's own (200, ETag `"r<n>"`, the PATCH's key 10); DENY another
//!   binding's and the node administrator's (byte for byte an absent one's concealed 404) and without `observe`.
//! - PATCH: ALLOW with the view's revision as key 10, end to end; DENY with a stale one (`ERR_REVISION_CONFLICT`),
//!   with none (`ERR_PRECONDITION_REQUIRED`), on another binding's installation (the absent one's 404) and without
//!   the delegation (`CON_ACTION_NOT_DELEGATED`).
//! - GET operations/{id}: ALLOW for the binding's own operation; DENY for another binding's and a node administrator's
//!   (byte for byte an absent one's concealed 404) and without the `observe` delegation (`CON_ACTION_NOT_DELEGATED`).

use std::future::Future;
use std::num::NonZeroU64;
use std::sync::atomic::AtomicUsize;

use bytes::Bytes;
use nv_stx_config::installation_record::DesiredState;
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::ConsoleRole;
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, ChannelResponse, HttpMethod, RequestHeader,
    ResponseHeader,
};
use nv_stx_console_proto::frame::{DEFAULT_MAX_FRAME_BODY, FrameHeader, FrameType, HEADER_LEN};
use nv_stx_console_proto::hello::{
    ChannelLimits, CredentialStatus, FeatureSet, HelloAck, ModeCode,
};
use nv_stx_console_proto::session::{CHANNEL_CONTENT_TYPE, CHANNEL_SUFFIX};
use nv_stx_errors::map::problem::ProblemReconcile;
use nv_stx_errors::map::rpc::WireReconcile;
use nv_stx_errors::{Effect, ErrorCode, ReconcileRef, con, err};
use nv_stx_identity::tls::console::ConsolePin;
use nv_stx_mgmt_api::config::DesiredGeneration;
use nv_stx_mgmt_api::installation::{
    DESIRED_ACTIVE, InstallationAccepted, InstallationCreate, InstallationRelease, InstallationView,
};
use nv_stx_mgmt_api::meta::Revision;
use nv_stx_mgmt_api::operation::{Operation, OperationKind, Origin};
use nv_stx_types::id::{ChannelSessionId, ConsoleBindingId, ConsoleId, InstallationId, RequestId};

use super::updates::{desired, patch};
use super::*;
use crate::mgmt::console::delegation::route_refusal;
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
        data_ready: false,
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

/// The response's `ETag`.
fn etag_of(r: &ChannelResponse) -> Option<String> {
    r.headers
        .iter()
        .find(|(h, _)| *h == ResponseHeader::Etag)
        .map(|(_, v)| v.clone())
}

/// SEAM-17 INV-MGT-09: two answers are byte for byte the same RESPONSE but for their request IDs.
fn same_bytes(a: &ChannelResponse, b: &ChannelResponse) {
    let norm = |r: &ChannelResponse| {
        let mut r = r.clone();
        r.request_id = RequestId::from_bytes([1; 16]).unwrap();
        r.encode().unwrap()
    };
    assert_eq!(norm(a), norm(b), "{a:?} vs {b:?}");
    refused(a, err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(a.http_status, 404);
}

/// The records' (effective state, desired state), in order.
fn effective_and_desired(h: &Arc<ClaimHost>) -> Vec<(InstallationState, DesiredState)> {
    installs(h).iter().map(|r| (r.state, r.desired)).collect()
}

impl ConsoleEnd {
    /// `GET …/{id}` in `group`.
    async fn view(&mut self, id: &str, group: ActionGroup) -> ChannelResponse {
        let r = self.request(
            HttpMethod::Get,
            format!("{INSTALLATIONS_PATH}/{id}"),
            group,
            None,
            None,
            Vec::new(),
        );
        self.ask(r).await
    }

    /// The console's create (`install`) from generation `n` under `key`, then its settled outcome.
    async fn install(&mut self, key: &str, n: u64) -> (InstallationAccepted, Operation) {
        let r = self.request(
            HttpMethod::Post,
            INSTALLATIONS_PATH.to_owned(),
            ActionGroup::Installations,
            Some(key),
            None,
            create_body(n),
        );
        let a = accepted(&self.ask(r).await);
        let op = self.settled(&a.operation.id.to_text()).await;
        (a, op)
    }
}

/// Binding `b` creates and settles a `cp-023` installation from generation 0 over the channel (the helper must run);
/// returns its ID and the create's operation ID.
fn bound_install(h: &Arc<ClaimHost>, d: &Path, b: [u8; 16]) -> (String, String) {
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let (a, op) = session(h, d, b, &groups, |mut c| async move {
        let out = c.install("ik_chan_install_create_01", 0).await;
        (c, out)
    });
    assert_eq!(op.state, OperationState::Succeeded);
    (a.installation_id.to_text(), a.operation.id.to_text())
}

/// ALLOW, the console's whole flow on a binding delegating `observe` and `installations`, end to end: the create is
/// accepted and its operation settles `succeeded`; the view (group `observe`) answers the installation with its
/// revision as the ETag; a PATCH with that revision as key 10 disables it (desired only: the effective state stays
/// `active`, the view shows `pending_unit_edge`), and the next view's revision enables it. DENY on the way: a stale
/// key 10 is `ERR_REVISION_CONFLICT`, none `ERR_PRECONDITION_REQUIRED`, each journalling nothing. Every operation is
/// the delegate's, with origin `console_channel`.
#[test]
fn a_console_installs_reads_and_sets_state_with_its_delegation() {
    let d = tmp("chan-install");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let (seen, views) = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let mut seen = Vec::new();
        let mut views = Vec::new();
        let (a, op) = c.install("ik_chan_install_create_01", 0).await;
        let id = a.installation_id.to_text();
        seen.push(op.state);
        // the installation and its revision
        let r = c.view(&id, ActionGroup::Observe).await;
        let tag = etag_of(&r);
        views.push((
            r.http_status,
            code(&r),
            tag.clone(),
            r.body.bytes().to_vec(),
        ));
        let tag = tag.unwrap_or_default();
        // DENY: a stale revision, and none, journal nothing
        let r = c
            .set_state(
                &id,
                "disabled",
                "ik_chan_install_patch_01",
                ActionGroup::Installations,
                Some("\"r1\""),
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
        // ALLOW: the revision the view gave disables, then the next view's enables
        let a = accepted(
            &c.set_state(
                &id,
                "disabled",
                "ik_chan_install_patch_03",
                ActionGroup::Installations,
                Some(&tag),
            )
            .await,
        );
        assert_eq!(a.revision.map(Revision::get), Some(3));
        seen.push(c.settled(&a.operation.id.to_text()).await.state);
        let r = c.view(&id, ActionGroup::Observe).await;
        let tag = etag_of(&r);
        views.push((
            r.http_status,
            code(&r),
            tag.clone(),
            r.body.bytes().to_vec(),
        ));
        let a = accepted(
            &c.set_state(
                &id,
                "enabled",
                "ik_chan_install_patch_04",
                ActionGroup::Installations,
                tag.as_deref(),
            )
            .await,
        );
        assert_eq!(a.revision.map(Revision::get), Some(4));
        seen.push(c.settled(&a.operation.id.to_text()).await.state);
        (c, (seen, views))
    });
    drop(helper);
    assert_eq!(seen, [OperationState::Succeeded; 3]);
    let view = |i: usize| -> InstallationView {
        assert_eq!((views[i].0, views[i].1), (200, None));
        serde_json::from_slice(&views[i].3).unwrap()
    };
    let (v0, v1) = (view(0), view(1));
    assert_eq!(views[0].2.as_deref(), Some("\"r2\""));
    assert_eq!(
        (
            v0.state.as_str(),
            v0.desired_state.as_str(),
            v0.revision.get()
        ),
        ("active", "enabled", 2)
    );
    assert_eq!(views[1].2.as_deref(), Some("\"r3\""));
    assert_eq!(
        (
            v1.state.as_str(),
            v1.desired_state.as_str(),
            v1.state_reason.as_deref(),
            v1.revision.get()
        ),
        ("active", "disabled", Some("pending_unit_edge"), 3)
    );
    assert_eq!(
        effective_and_desired(&h),
        [
            (InstallationState::Activating, DesiredState::Enabled),
            (InstallationState::Active, DesiredState::Enabled),
            (InstallationState::Active, DesiredState::Disabled),
            (InstallationState::Active, DesiredState::Enabled),
        ]
    );
    assert_eq!(delegate_ops(&h, BINDING), [Origin::ConsoleChannel; 3]);
}

/// DENY, the delegation: on the binding's own installation, a session that delegates `observe` and `packages` but
/// not `installations` is refused the create and the PATCH, as is a create sent under `observe`, and a session that
/// delegates `installations` but not `observe` is refused the view (`CON_ACTION_NOT_DELEGATED`, nothing journalled,
/// no helper request). PRESERVE: a session that delegates `installations` disables it at its revision.
#[test]
fn installation_routes_need_the_binding_delegation() {
    let d = tmp("chan-install-deny");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = bound_install(&h, &d.0, BINDING);
    // the install's UnitControl Start (S2.2 task 5d-b-1) is queued after its operation settles: taken before the
    // helper goes, so the queue the DENY half counts starts empty
    assert_eq!(helper.verbs_after(3).len(), 3);
    drop(helper);
    let before = journal_frames(&h).len();
    let target = id.clone();
    let groups = [ActionGroup::Observe, ActionGroup::Packages];
    let mut out = session(&h, &d.0, BINDING, &groups, |mut c| async move {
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
                Some("\"r2\""),
            )
            .await;
        out.push(r);
        (c, out)
    });
    let target = id.clone();
    out.push(session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Installations],
        |mut c| async move {
            let r = c.view(&target, ActionGroup::Observe).await;
            (c, r)
        },
    ));
    assert_eq!(out.len(), 4);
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
                    Some("\"r2\""),
                )
                .await;
            (c, r)
        },
    );
    accepted(&r);
    assert_eq!(
        effective_and_desired(&h).last(),
        Some(&(InstallationState::Active, DesiredState::Disabled))
    );
}

/// The installation through the binding (SEAM-17 INV-MGT-09; nv-stx3's ruling: ownership before any lookup). ALLOW:
/// a binding reads its own installation. DENY: another binding's view and PATCH of it (at its true revision) are
/// byte for byte the answers to an absent installation, and so is the binding's view of the node administrator's
/// installation; another binding's PATCH journals nothing. The node administrator still reads every installation.
#[test]
fn a_binding_reads_and_updates_only_its_own_installations() {
    let d = tmp("chan-install-own");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (mine, _) = bound_install(&h, &d.0, BINDING);
    // the administrator's installation, at the next generation
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "1"));
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let admins = v["installation_id"].as_str().unwrap().to_owned();
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    drop(helper);
    let absent = InstallationId::from_bytes([0x5e; 16]).unwrap().to_text();
    let before = journal_frames(&h).len();
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let (m, a) = (mine.clone(), absent.clone());
    let other = session(&h, &d.0, OTHER, &groups, |mut c| async move {
        let mut out = Vec::new();
        for id in [&m, &a] {
            out.push(c.view(id, ActionGroup::Observe).await);
        }
        for (n, id) in [&m, &a].into_iter().enumerate() {
            out.push(
                c.set_state(
                    id,
                    "disabled",
                    &format!("ik_chan_install_foreign_{n}"),
                    ActionGroup::Installations,
                    Some("\"r2\""),
                )
                .await,
            );
        }
        (c, out)
    });
    // DENY: another binding's view and PATCH of an existing installation look exactly like an absent one's
    same_bytes(&other[0], &other[1]);
    same_bytes(&other[2], &other[3]);
    assert_eq!(journal_frames(&h).len(), before);
    let (m, a, ad) = (mine.clone(), absent.clone(), admins.clone());
    let own = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Observe],
        |mut c| async move {
            let mut out = Vec::new();
            for id in [&m, &ad, &a] {
                out.push(c.view(id, ActionGroup::Observe).await);
            }
            (c, out)
        },
    );
    // ALLOW: its own
    assert_eq!((own[0].http_status, code(&own[0])), (200, None));
    let v: InstallationView = serde_json::from_slice(own[0].body.bytes()).unwrap();
    assert_eq!(v.installation_id.to_text(), mine);
    // DENY: the node administrator's installation is the absent one's answer
    same_bytes(&own[1], &own[2]);
    // the administrator reads both locally
    for id in [&mine, &admins] {
        let (s, _, r) = super::updates::view(&h, &admin, id);
        assert_eq!(s, 200, "{id}: {r}");
    }
}

/// GET operations/{id} through the binding (SEAM-17 INV-MGT-09). ALLOW: a binding reads the create operation of its
/// own installation. DENY: the node administrator's create operation (which exists) is byte for byte the answer to
/// an absent ID, as is a malformed one; another binding gets that same answer for the first binding's operation; a
/// binding without `observe` is refused the read (`CON_ACTION_NOT_DELEGATED`).
#[test]
fn a_binding_reads_only_its_own_operations() {
    let d = tmp("chan-install-ops");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (_, own) = bound_install(&h, &d.0, BINDING);
    let (s, _, r) = create(&h, &admin, KEY, &body(&provider(), "cp-023", "1"));
    assert_eq!(s, 202, "{r}");
    let admin_op = json(&r)["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &admin_op).state, OperationState::Succeeded);
    drop(helper);
    let absent = OperationId::from_bytes([0x6b; 16]).unwrap().to_text();
    let (o, ad, a) = (own.clone(), admin_op.clone(), absent.clone());
    let answers = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Observe],
        |mut c| async move {
            let mut out = Vec::new();
            for id in [o.as_str(), ad.as_str(), a.as_str(), "op_malformed"] {
                out.push(c.operation(id, ActionGroup::Observe).await);
            }
            (c, out)
        },
    );
    // ALLOW: its own
    assert_eq!((answers[0].http_status, code(&answers[0])), (200, None));
    let op: Operation = serde_json::from_slice(answers[0].body.bytes()).unwrap();
    assert_eq!(op.id.to_text(), own);
    // DENY: the administrator's existing operation and a malformed ID are the absent one's answer
    same_bytes(&answers[1], &answers[2]);
    same_bytes(&answers[3], &answers[2]);
    // DENY: another binding, delegating observe, gets the absent answer for it; a binding without observe is refused
    let (o, a) = (own.clone(), absent.clone());
    let theirs = session(
        &h,
        &d.0,
        OTHER,
        &[ActionGroup::Observe],
        |mut c| async move {
            let out = (
                c.operation(&o, ActionGroup::Observe).await,
                c.operation(&a, ActionGroup::Observe).await,
            );
            (c, out)
        },
    );
    same_bytes(&theirs.0, &theirs.1);
    let o = own.clone();
    let r = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Installations],
        |mut c| async move {
            let r = c.operation(&o, ActionGroup::Observe).await;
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
/// the revisions they move are one sequence, which the binding's next view shows.
#[test]
fn the_channel_and_the_local_update_share_one_revision_sequence() {
    let d = tmp("chan-install-shared");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (id, _) = bound_install(&h, &d.0, BINDING);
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
                    Some("\"r2\""),
                )
                .await;
            (c, r)
        },
    );
    assert_eq!(accepted(&r).revision.map(Revision::get), Some(3));
    // the administrator's PATCH at the channel's old revision is stale; at the next one it applies
    let (s, _, e) = patch(
        &h,
        &admin,
        Some("ik_chan_install_shared_1"),
        &id,
        Some("\"r2\""),
        &desired("enabled"),
    );
    assert_eq!((s, detail(&e)), (412, "ERR_REVISION_CONFLICT".to_owned()));
    let (s, _, e) = patch(
        &h,
        &admin,
        Some("ik_chan_install_shared_1"),
        &id,
        Some("\"r3\""),
        &desired("enabled"),
    );
    assert_eq!(s, 202, "{e}");
    let target = id.clone();
    let r = session(
        &h,
        &d.0,
        BINDING,
        &[ActionGroup::Observe],
        |mut c| async move {
            let r = c.view(&target, ActionGroup::Observe).await;
            (c, r)
        },
    );
    assert_eq!(etag_of(&r).as_deref(), Some("\"r4\""));
    assert_eq!(
        effective_and_desired(&h).last(),
        Some(&(InstallationState::Active, DesiredState::Enabled))
    );
}

/// The channel's ChannelOperation fingerprint of `w` as lowercase hex, to compare with [`key_fp_hex`] (SEAM-20
/// §3.22's formula, derived in the test, never through the agent's helper).
fn wire_fp_hex(w: &WireReconcile) -> String {
    w.id.iter().map(|b| format!("{b:02x}")).collect()
}

/// nv-stx3's SEAM-23 ruling R33, ALLOW (SEAM-20 INV-ERR-13): the console's create whose batch's `fdatasync` fails is
/// answered `ERR_OUTCOME_UNKNOWN`, effect `unknown`, carrying `ReconcileRef::ChannelOperation` (wire kind 6) whose
/// fingerprint is the Idempotency fingerprint of the request's `operation_key` (computed here from the SEAM-20
/// formula) and whose artifact digest is the release the create names; the key itself is not in the RESPONSE (it used
/// to carry no reference at all). The reconcile: after an agent restart, the same `operation_key` under a new
/// `request_id` replays the stored 202 of the batch that did land and journals nothing.
#[test]
fn a_channel_create_whose_fdatasync_fails_carries_its_operation_key_reference() {
    const KEY: &str = "ik_chan_install_unknown_01";
    let d = tmp("chan-install-sync-unknown");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let r = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let rq = c.request(
            HttpMethod::Post,
            INSTALLATIONS_PATH.to_owned(),
            ActionGroup::Installations,
            Some(KEY),
            None,
            create_body(0),
        );
        // the fault covers this request alone (one current-thread runtime: the card's handling runs on this thread)
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                failpoint::inject(None);
            }
        }
        let clear = Clear;
        failpoint::inject(Some(failpoint::Fault::AppendSyncFails));
        let r = c.ask(rq).await;
        drop(clear);
        (c, r)
    });
    assert_eq!(r.http_status, 500, "{r:?}");
    refused(&r, err::ERR_OUTCOME_UNKNOWN);
    let e = r.error.as_ref().unwrap();
    assert_eq!(e.effect, u32::from(Effect::Unknown.to_wire()), "{r:?}");
    let w = e
        .reconcile
        .as_ref()
        .expect("an unknown outcome carries a reference");
    assert_eq!(w.kind, 6, "ChannelOperation: {w:?}");
    assert_eq!(
        wire_fp_hex(w),
        key_fp_hex(KEY),
        "the operation_key's fingerprint"
    );
    assert_eq!(
        w.digest.as_slice(),
        provider().as_bytes(),
        "the create's release"
    );
    let fp: [u8; 8] = w.id.as_slice().try_into().unwrap();
    assert_eq!(
        ReconcileRef::from_wire(w),
        Some(ReconcileRef::ChannelOperation {
            key_fingerprint: fp,
            artifact_digest: Some(*provider().as_bytes()),
        })
    );
    let bytes = r.encode().unwrap();
    assert!(
        !bytes.windows(KEY.len()).any(|x| x == KEY.as_bytes()),
        "the key itself never crosses the channel"
    );
    drop(h);

    // the restart: no helper answers, so the restart reconciliation decides nothing
    let h = install_host(&d.0, Duration::from_millis(200));
    let landed = installs(&h);
    assert_eq!(landed.len(), 1, "the unacknowledged batch is on disk");
    assert_eq!(landed[0].state, InstallationState::Activating);
    let journalled = journal_frames(&h).len();
    let r = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let mut rq = c.request(
            HttpMethod::Post,
            INSTALLATIONS_PATH.to_owned(),
            ActionGroup::Installations,
            Some(KEY),
            None,
            create_body(0),
        );
        // a retry is a new request: a fresh request_id, the same operation_key (SEAM-23 §3.9)
        rq.request_id = RequestId::from_bytes([0x77; 16]).unwrap();
        let r = c.ask(rq).await;
        (c, r)
    });
    assert_eq!((r.http_status, code(&r)), (202, None), "{r:?}");
    assert!(
        r.headers
            .iter()
            .any(|(h, v)| *h == ResponseHeader::IdempotentReplayed && v == "true"),
        "{r:?}"
    );
    let a: InstallationAccepted = serde_json::from_slice(r.body.bytes()).unwrap();
    assert_eq!(a.installation_id, landed[0].installation_id);
    assert_eq!(
        journal_frames(&h).len(),
        journalled,
        "the replay journals nothing"
    );
    assert_eq!(installs(&h).len(), 1);
}

/// nv-stx3's SEAM-23 ruling R33, DENY: a known-outcome refusal carries no reference. Over the channel, the console's
/// create naming an instance off the compiled list is `MGT_FIELD_INVALID`, effect `none`, with no `reconcile` and
/// nothing journalled, though it carries an `operation_key`. In the shared refusal path itself: a known-outcome code
/// never carries one even when a reference is handed to it, an unknown outcome with no reference gets none from the
/// key alone, and a `request` reference (the `request_id`, never the channel identity) has no channel form.
#[test]
fn a_known_outcome_channel_refusal_carries_no_reconcile() {
    let d = tmp("chan-install-known");
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let before = journal_frames(&h).len();
    let mut body: serde_json::Value = serde_json::from_slice(&create_body(0)).unwrap();
    body["target_instance"] = "cp-999".into();
    let body = serde_json::to_vec(&body).unwrap();
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let r = session(&h, &d.0, BINDING, &groups, |mut c| async move {
        let rq = c.request(
            HttpMethod::Post,
            INSTALLATIONS_PATH.to_owned(),
            ActionGroup::Installations,
            Some("ik_chan_install_known_01"),
            None,
            body,
        );
        let r = c.ask(rq).await;
        (c, r)
    });
    refused(&r, mgt::MGT_FIELD_INVALID);
    let e = r.error.as_ref().unwrap();
    assert_eq!(e.effect, u32::from(Effect::None.to_wire()), "{r:?}");
    assert_eq!(e.reconcile, None, "{r:?}");
    assert_eq!(journal_frames(&h).len(), before);

    let rq = RequestId::from_bytes([0x78; 16]).unwrap();
    let fp = [0xa5; 8];
    let idem = ProblemReconcile::idempotency(&fp);
    let digest = provider();
    for (code, reference) in [
        (mgt::MGT_FIELD_INVALID, Some(&idem)),
        (err::ERR_OUTCOME_UNKNOWN, None),
        (
            err::ERR_OUTCOME_UNKNOWN,
            Some(&crate::mgmt::local::request_reconcile(&rq)),
        ),
    ] {
        let r = route_refusal(rq, code, reference, Some(&digest));
        refused(&r, code);
        assert_eq!(r.error.unwrap().reconcile, None, "{code:?} {reference:?}");
    }
    // PRESERVE: the same shared path converts an unknown outcome's idempotency reference, fingerprint unchanged
    let r = route_refusal(rq, err::ERR_OUTCOME_UNKNOWN, Some(&idem), None);
    assert_eq!(
        r.error
            .unwrap()
            .reconcile
            .as_ref()
            .and_then(ReconcileRef::from_wire),
        Some(ReconcileRef::ChannelOperation {
            key_fingerprint: fp,
            artifact_digest: None,
        })
    );
}

mod removal;
mod revoke;
mod service_upgrades;
mod staged;
