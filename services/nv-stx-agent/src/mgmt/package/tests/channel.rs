//! WP-D1-02 E1: SEAM-23 §3.12 step 10, a console HTTP op served by the upload routes as the binding's console
//! delegate (`console::dispatch`), over a real packages store. The group of an upload is its artifact kind's (SEAM-17
//! §3.14 `ByArtifactKind`, nv-stx3's ruling of 8 November 2026): `core_upgrade` for `core`, `packages` otherwise.
//!
//! - DENY: a `packages` request reserving `core` (and a `core_upgrade` one reserving `plugin`) is
//!   `CON_ACTION_NOT_DELEGATED` and writes nothing; a session the channel reserved as `core` is refused when a
//!   `packages` request chunks it; a session a node administrator reserved locally is the concealed 404 to the
//!   channel, in either group.
//! - ALLOW: `packages` reserves, chunks and completes a `plugin` upload, and `core_upgrade` a `core` one, each reaching
//!   verification (a `bed-probe-root` build, which trusts the fixture key, verifies the `core` one).
//! - Isolation: a session the channel reserved is the concealed 404 to a node administrator and to another binding.

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::envelope::{BodyDescriptor, ChannelResponse};
use nv_stx_errors::{ErrorCode, con};
use nv_stx_types::id::{ConsoleBindingId, RequestId};

use super::*;
use crate::mgmt::console::delegation::HttpCall;
use crate::mgmt::console::dispatch;

const BINDING: [u8; 16] = [0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x52];
const OTHER: [u8; 16] = [0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53];

fn binding(b: [u8; 16]) -> ConsoleBindingId {
    ConsoleBindingId::from_bytes(b).unwrap()
}

/// A console HTTP op in `group` (checks 1-9 passed).
fn op(
    group: ActionGroup,
    method: &'static str,
    path: String,
    key: Option<&str>,
    headers: Vec<(String, String)>,
    body: &[u8],
) -> HttpCall {
    HttpCall {
        method,
        path,
        group,
        operation_key: key.map(str::to_owned),
        headers,
        body: body.to_vec(),
    }
}

/// `c` through the dispatcher, as binding `b`.
fn call(h: &Arc<ClaimHost>, b: [u8; 16], c: HttpCall) -> ChannelResponse {
    let p = Arc::clone(h.packages.as_ref().unwrap());
    rt().block_on(async move {
        dispatch::http(
            c,
            RequestId::from_bytes([7; 16]).unwrap(),
            binding(b),
            Some(&p),
        )
        .await
    })
}

fn code(r: &ChannelResponse) -> Option<u32> {
    r.error.as_ref().map(|e| e.code)
}

fn refused(r: &ChannelResponse, c: ErrorCode) {
    assert_eq!(code(r), Some(c.get()), "{r:?}");
}

fn body(r: &ChannelResponse) -> serde_json::Value {
    match &r.body {
        BodyDescriptor::Inline(b) => serde_json::from_slice(b).unwrap(),
        BodyDescriptor::Empty => serde_json::Value::Null,
    }
}

fn ch_reserve(
    h: &Arc<ClaimHost>,
    b: [u8; 16],
    g: ActionGroup,
    key: &str,
    res: &[u8],
) -> ChannelResponse {
    call(
        h,
        b,
        op(
            g,
            "POST",
            UPLOADS_PATH.to_owned(),
            Some(key),
            Vec::new(),
            res,
        ),
    )
}

fn ch_put(
    h: &Arc<ClaimHost>,
    b: [u8; 16],
    g: ActionGroup,
    id: &str,
    offset: usize,
    bytes: &[u8],
) -> ChannelResponse {
    let d = vec![(CHUNK_SHA256_HEADER.to_owned(), hex(&sha256(bytes)))];
    let key = format!("ik_chunk_{offset:020}");
    let path = format!("{UPLOADS_PATH}/{id}/chunks/{offset}");
    call(h, b, op(g, "PUT", path, Some(&key), d, bytes))
}

fn ch_complete(h: &Arc<ClaimHost>, b: [u8; 16], g: ActionGroup, id: &str) -> ChannelResponse {
    let path = format!("{UPLOADS_PATH}/{id}/complete");
    call(
        h,
        b,
        op(
            g,
            "POST",
            path,
            Some("ik_complete_0123456789"),
            Vec::new(),
            b"",
        ),
    )
}

fn ch_get(h: &Arc<ClaimHost>, b: [u8; 16], g: ActionGroup, id: &str) -> ChannelResponse {
    call(
        h,
        b,
        op(
            g,
            "GET",
            format!("{UPLOADS_PATH}/{id}"),
            None,
            Vec::new(),
            b"",
        ),
    )
}

/// Reserves, uploads in two chunks and completes `artifact` over the channel; returns the settled session.
fn ch_upload(
    h: &Arc<ClaimHost>,
    g: ActionGroup,
    key: &str,
    res: &[u8],
    artifact: &[u8],
) -> serde_json::Value {
    let r = ch_reserve(h, BINDING, g, key, res);
    assert_eq!((r.http_status, code(&r)), (201, None), "{r:?}");
    let id = body(&r)["upload_id"].as_str().unwrap().to_owned();
    let half = artifact.len() / 2;
    let r = ch_put(h, BINDING, g, &id, 0, &artifact[..half]);
    assert_eq!(r.http_status, 200, "{r:?}");
    let r = ch_put(h, BINDING, g, &id, half, &artifact[half..]);
    assert_eq!(r.http_status, 200, "{r:?}");
    assert_eq!(
        body(&r)["received"],
        serde_json::json!([{"start": 0, "end": artifact.len()}])
    );
    let r = ch_complete(h, BINDING, g, &id);
    assert_eq!(r.http_status, 202, "{r:?}");
    for _ in 0..500 {
        let r = ch_get(h, BINDING, g, &id);
        assert_eq!(r.http_status, 200, "{r:?}");
        let v = body(&r);
        if v["state"] != "completing" {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("verification did not settle");
}

/// DENY: the group is the artifact kind's, at the reserve and on a later chunk; nothing is written for a refusal.
#[test]
fn a_console_upload_in_the_wrong_group_for_its_kind_is_refused_and_writes_nothing() {
    let d = tmp("chan-kind");
    let h = host(&d.0, card_facts());
    let artifact = fixture("valid-signed-fixture.nvx");
    let core = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    let plugin = reservation("plugin", "0.3.0", SIGNED_DIGEST, artifact.len());

    let before = journal_frames(&h).len();
    let r = ch_reserve(
        &h,
        BINDING,
        ActionGroup::Packages,
        "ik_core_in_packages_0",
        &core,
    );
    refused(&r, con::CON_ACTION_NOT_DELEGATED);
    let r = ch_reserve(
        &h,
        BINDING,
        ActionGroup::CoreUpgrade,
        "ik_plugin_in_core_00",
        &plugin,
    );
    refused(&r, con::CON_ACTION_NOT_DELEGATED);
    // an unreadable reserve body never reaches the route unchecked
    let r = ch_reserve(
        &h,
        BINDING,
        ActionGroup::Packages,
        "ik_garbage_000000000",
        b"{",
    );
    refused(&r, nv_stx_errors::err::ERR_MALFORMED_MESSAGE);
    assert_eq!(
        journal_frames(&h).len(),
        before,
        "a refusal journals nothing"
    );

    // a session reserved as core is refused to a packages chunk, and its ranges are unchanged
    let r = ch_reserve(
        &h,
        BINDING,
        ActionGroup::CoreUpgrade,
        "ik_core_in_core_0000",
        &core,
    );
    assert_eq!(r.http_status, 201, "{r:?}");
    let id = body(&r)["upload_id"].as_str().unwrap().to_owned();
    let r = ch_put(&h, BINDING, ActionGroup::Packages, &id, 0, &artifact[..64]);
    refused(&r, con::CON_ACTION_NOT_DELEGATED);
    let r = ch_get(&h, BINDING, ActionGroup::Packages, &id);
    refused(&r, con::CON_ACTION_NOT_DELEGATED);
    let r = ch_get(&h, BINDING, ActionGroup::CoreUpgrade, &id);
    assert_eq!(body(&r)["received"], serde_json::json!([]), "{r:?}");
}

/// ALLOW: `packages` drives a `plugin` upload and `core_upgrade` a `core` one through reserve, chunks and completion.
#[test]
fn a_console_upload_in_its_kinds_group_is_reserved_chunked_and_completed() {
    let d = tmp("chan-allow");
    let h = host(&d.0, card_facts());
    let artifact = fixture("valid-signed-fixture.nvx");
    let plugin = reservation("plugin", "0.3.0", SIGNED_DIGEST, artifact.len());
    let v = ch_upload(
        &h,
        ActionGroup::Packages,
        "ik_plugin_0123456789",
        &plugin,
        &artifact,
    );
    // served end to end; the fixture is a core artifact, so verification (never the channel) refuses the kind
    assert_eq!(v["state"], "failed", "{v}");
    let core = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    let v = ch_upload(
        &h,
        ActionGroup::CoreUpgrade,
        "ik_core_01234567890",
        &core,
        &artifact,
    );
    if cfg!(feature = "bed-probe-root") {
        assert_eq!(v["state"], "verified", "{v}");
        assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
    } else {
        // a default build does not trust the fixture key: verification (step 10), not the channel, refuses it
        assert_eq!(v["state"], "failed", "{v}");
    }
}

/// Upload sessions are principal-bound (SEAM-17 INV-MGT-09): the console delegate's session is the concealed 404 to a
/// node administrator and to another binding, and a node administrator's is to the channel; each owner still sees its
/// own.
#[test]
fn a_console_upload_session_is_visible_to_its_binding_only() {
    let d = tmp("chan-iso");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    let plugin = reservation("plugin", "0.3.0", SIGNED_DIGEST, artifact.len());

    let r = ch_reserve(
        &h,
        BINDING,
        ActionGroup::Packages,
        "ik_iso_channel_00000",
        &plugin,
    );
    assert_eq!(r.http_status, 201, "{r:?}");
    let ours = body(&r)["upload_id"].as_str().unwrap().to_owned();
    assert_eq!(get(&h, &admin, &ours).0, 404);
    assert_eq!(
        ch_get(&h, OTHER, ActionGroup::Packages, &ours).http_status,
        404
    );
    assert_eq!(
        ch_put(&h, OTHER, ActionGroup::Packages, &ours, 0, &artifact[..64]).http_status,
        404
    );
    let r = ch_get(&h, BINDING, ActionGroup::Packages, &ours);
    assert_eq!(
        (r.http_status, body(&r)["received"].clone()),
        (200, serde_json::json!([])),
        "{r:?}"
    );

    let (s, b) = reserve(&h, &admin, "ik_iso_local_0000000", &plugin);
    assert_eq!(s, 201, "{b}");
    let theirs = json(&b)["upload_id"].as_str().unwrap().to_owned();
    for g in [ActionGroup::Packages, ActionGroup::CoreUpgrade] {
        assert_eq!(ch_get(&h, BINDING, g, &theirs).http_status, 404);
        assert_eq!(
            ch_put(&h, BINDING, g, &theirs, 0, &artifact[..64]).http_status,
            404
        );
    }
    assert_eq!(get(&h, &admin, &theirs).0, 200);
}

/// The agent-only e2e (WP-D1-02 E1, the XO's GO): a console double on an in-memory h2 connection drives the card's real
/// `nvcc/1` session ([`exchange_over`]: the POST, HELLO / HELLO_ACK, the §3.12 checks, step 10) into the upload
/// routes. DENY over the wire: a non-delegable node route and a `core` reserve in `packages` are each refused with
/// `CON_ACTION_NOT_DELEGATED`. ALLOW: a `plugin` reserve and a chunk in `packages` are served as the console delegate,
/// whose session a node administrator cannot see. The console ending its stream ends the session.
#[test]
fn a_console_double_drives_an_upload_over_the_card_channel() {
    use bytes::Bytes;
    use nv_stx_console_proto::binding::ConsoleRole;
    use nv_stx_console_proto::envelope::{ChannelOp, ChannelRequest, HttpMethod, RequestHeader};
    use nv_stx_console_proto::frame::{DEFAULT_MAX_FRAME_BODY, FrameHeader, FrameType, HEADER_LEN};
    use nv_stx_console_proto::hello::{
        ChannelLimits, CredentialStatus, FeatureSet, HelloAck, ModeCode,
    };
    use nv_stx_console_proto::session::{CHANNEL_CONTENT_TYPE, CHANNEL_SUFFIX};
    use nv_stx_identity::tls::console::ConsolePin;
    use nv_stx_types::id::{ChannelSessionId, ConsoleId};
    use std::num::NonZeroU64;

    use crate::mgmt::console::renew::RenewStore;
    use crate::mgmt::console_channel::{ChannelTarget, Close, exchange_over};
    use crate::mgmt::console_double::mk_store;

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

    /// The next whole frame of the card's request body other than a PING.
    async fn next(recv: &mut h2::RecvStream, buf: &mut Vec<u8>) -> (FrameHeader, Vec<u8>) {
        loop {
            if buf.len() >= HEADER_LEN {
                let mut h = [0u8; HEADER_LEN];
                h.copy_from_slice(&buf[..HEADER_LEN]);
                let header = FrameHeader::decode(&h, DEFAULT_MAX_FRAME_BODY).unwrap();
                let end = HEADER_LEN + usize::try_from(header.body_len).unwrap();
                if buf.len() >= end {
                    let body = buf[HEADER_LEN..end].to_vec();
                    buf.drain(..end);
                    if header.frame_type == FrameType::Ping {
                        continue;
                    }
                    return (header, body);
                }
            }
            let chunk = recv.data().await.expect("the card's body is open").unwrap();
            let _ = recv.flow_control().release_capacity(chunk.len());
            buf.extend_from_slice(&chunk);
        }
    }

    let d = tmp("chan-e2e");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    // the renewal store's wall clock (below) reads this at its origin
    let now_ms = NOW_MS;
    let t = ChannelTarget {
        binding_id: binding(BINDING),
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
        // the RN-7 renewal point is days away: no renewal in this session
        credential_not_before: now_ms / 1000,
        credential_not_after: now_ms / 1000 + 7 * 86_400,
        delegation_revision: 1,
        delegated_actions: vec![ActionGroup::Observe, ActionGroup::Packages],
        revoked_credential_floor: None,
        desired_state_revision_seen: None,
        key_epoch: 1,
        chain: Vec::new(),
        journal_high_seq: 0,
        // the binding's own role (T6c) and the node's mode and epoch for the HELLO (T6a): a production card
        console_role: ConsoleRole::Production,
        mode: ModeCode::Production,
        development_epoch: NonZeroU64::MIN,
        loaded_core: [0; 32],
        core_generation: 0,
        data_ready: false,
    };
    let keys = mk_store(&d.0.join("mk"));
    let renew_journal: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled_with(&d.0.join("renew"), *node().as_bytes(), BUDGETS).unwrap(),
    ));
    let renew = Arc::new(RenewStore::new(
        renew_journal,
        Arc::clone(&keys),
        std::time::Instant::now(),
        now_ms,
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
        // no `channel.dev`: this session serves the upload routes only
        features_enabled: None,
        critical_keys: Vec::new(),
    };
    let (node_id, g, cg) = (t.node_id, t.g, t.credential_generation);
    let request = move |n: u8, method: HttpMethod, path: String, group: ActionGroup, key: bool| {
        ChannelRequest {
            request_id: RequestId::from_bytes([n; 16]).unwrap(),
            seq: NonZeroU64::new(u64::from(n)).unwrap(),
            target: node_id,
            binding_generation: g,
            credential_generation: cg,
            delegation_revision: 1,
            action_group: group,
            op: ChannelOp::Http {
                method,
                path,
                query: None,
            },
            operation_key: key.then(|| format!("ik_console_e2e_{n:08}")),
            expected_revision: None,
            headers: Vec::new(),
            ttl_ms: 30_000,
            // key 14 is only for a dev.* op
            dev: None,
            body: BodyDescriptor::Empty,
            critical_keys: Vec::new(),
        }
    };
    let core = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    let plugin = reservation("plugin", "0.3.0", SIGNED_DIGEST, artifact.len());
    let chunk = artifact[..1024].to_vec();

    let (answers, close) = rt().block_on(async move {
        let (card_io, console_io) = tokio::io::duplex(1 << 20);
        let console = tokio::spawn(async move {
            let mut conn = h2::server::handshake(console_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            assert_eq!(req.method(), http::Method::POST);
            assert!(req.uri().path().ends_with(CHANNEL_SUFFIX), "{}", req.uri());
            let mut recv = req.into_body();
            let ok = http::Response::builder()
                .status(200)
                .header(http::header::CONTENT_TYPE, CHANNEL_CONTENT_TYPE)
                .body(())
                .unwrap();
            let mut send = respond.send_response(ok, false).unwrap();
            let mut buf = Vec::new();
            let (hello, _) = next(&mut recv, &mut buf).await;
            assert_eq!(hello.frame_type, FrameType::Hello);
            send.send_data(frame(FrameType::HelloAck, 0, &ack.encode().unwrap()), false)
                .unwrap();
            let mut answers = Vec::new();
            let mut stream = 1;
            let mut ask = async |r: ChannelRequest,
                                 send: &mut h2::SendStream<Bytes>,
                                 recv: &mut h2::RecvStream,
                                 buf: &mut Vec<u8>| {
                send.send_data(
                    frame(FrameType::Request, stream, &r.encode().unwrap()),
                    false,
                )
                .unwrap();
                let (header, body) = next(recv, buf).await;
                assert_eq!(
                    (header.frame_type, header.stream_id),
                    (FrameType::Response, stream)
                );
                stream += 2;
                ChannelResponse::decode(&body).unwrap()
            };
            // DENY: a node route that is not delegable, and a core reserve in packages
            let r = request(
                1,
                HttpMethod::Get,
                "/v1/capabilities".to_owned(),
                ActionGroup::Observe,
                false,
            );
            answers.push(ask(r, &mut send, &mut recv, &mut buf).await);
            let mut r = request(
                2,
                HttpMethod::Post,
                UPLOADS_PATH.to_owned(),
                ActionGroup::Packages,
                true,
            );
            r.body = BodyDescriptor::Inline(core);
            answers.push(ask(r, &mut send, &mut recv, &mut buf).await);
            // ALLOW: a plugin reserve and its first chunk, then the session view
            let mut r = request(
                3,
                HttpMethod::Post,
                UPLOADS_PATH.to_owned(),
                ActionGroup::Packages,
                true,
            );
            r.body = BodyDescriptor::Inline(plugin);
            let reserved = ask(r, &mut send, &mut recv, &mut buf).await;
            let id = body(&reserved)["upload_id"].as_str().unwrap().to_owned();
            answers.push(reserved);
            let mut r = request(
                4,
                HttpMethod::Put,
                format!("{UPLOADS_PATH}/{id}/chunks/0"),
                ActionGroup::Packages,
                true,
            );
            r.headers = vec![(RequestHeader::ChunkSha256, hex(&sha256(&chunk)))];
            r.body = BodyDescriptor::Inline(chunk);
            answers.push(ask(r, &mut send, &mut recv, &mut buf).await);
            let r = request(
                5,
                HttpMethod::Get,
                format!("{UPLOADS_PATH}/{id}"),
                ActionGroup::Packages,
                false,
            );
            answers.push(ask(r, &mut send, &mut recv, &mut buf).await);
            send.send_data(Bytes::new(), true).unwrap();
            answers
        });
        let (client, conn) = h2::client::handshake(card_io).await.unwrap();
        tokio::spawn(conn);
        let close = exchange_over(client, &t, &keys, renew, packages).await;
        (console.await.unwrap(), close)
    });

    refused(&answers[0], con::CON_ACTION_NOT_DELEGATED);
    refused(&answers[1], con::CON_ACTION_NOT_DELEGATED);
    assert_eq!(
        (answers[2].http_status, code(&answers[2])),
        (201, None),
        "{:?}",
        answers[2]
    );
    assert_eq!(answers[3].http_status, 200, "{:?}", answers[3]);
    let v = body(&answers[4]);
    assert_eq!(answers[4].http_status, 200, "{v}");
    assert_eq!(
        v["received"],
        serde_json::json!([{"start": 0, "end": 1024}]),
        "{v}"
    );
    assert_eq!(close, Close::Ended);
    // the console delegate's session is not the node administrator's
    let id = body(&answers[2])["upload_id"].as_str().unwrap().to_owned();
    assert_eq!(get(&h, &admin, &id).0, 404);
}

/// CT-MGT-69 (off-card half, allow; nv-stx3's SEAM-17/23 ruling C1-C4): over the console channel `system.trust.get`
/// (group `observe`) runs the local route's handler body: the same body byte for byte, `application/json` and the
/// same ETag, for the operator policy at generation 7.
#[test]
fn the_channel_trust_get_answers_what_the_local_route_answers() {
    use nv_stx_console_proto::envelope::ResponseHeader;
    use nv_stx_mgmt_api::trust::TRUST_PATH;
    let d = tmp("trust-channel");
    let (h, operator, _) = trust_host(&d.0);
    fs::write(&operator, admissible_policy_json(7)).unwrap();
    let (_, admin) = tokens(&h);
    let (status, head, local) = trust_get(&h, Some(&admin));
    assert_eq!(status, 200, "{local}");
    assert!(head.contains("etag: \"7\"\r\n"), "{head}");
    let resp = call(
        &h,
        BINDING,
        op(
            ActionGroup::Observe,
            "GET",
            TRUST_PATH.to_owned(),
            None,
            Vec::new(),
            b"",
        ),
    );
    assert_eq!((resp.http_status, code(&resp)), (200, None), "{resp:?}");
    assert_eq!(
        resp.headers,
        vec![
            (ResponseHeader::ContentType, "application/json".to_owned()),
            (ResponseHeader::Etag, "\"7\"".to_owned()),
        ]
    );
    let BodyDescriptor::Inline(b) = resp.body else {
        panic!("an inline trust view")
    };
    assert_eq!(String::from_utf8(b).unwrap(), local);
}
