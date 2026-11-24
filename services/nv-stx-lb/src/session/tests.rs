//! The lb's storage session (WP-D0-16 P5-3c-2), both halves, against an in-process storage acceptor built from the
//! acceptor side of nv-stx-rpc, SEAM-13's `peer_binding` and SEAM-14's capability key (`acceptor.rs`, independent of
//! the initiator code under test). SESSION_ERROR and PING bodies come from SEAM-08's golden `session.v1` cases
//! (`schemas/rpc/v1/fixtures/session.v1/cases.tsv`), an oracle the lb's code did not write.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use std::path::Path;

use nv_stx_errors::id as idc;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_transport::local_ipc::seqpacket::SeqpacketListener;

use super::*;
use crate::admission::fixtures::{self, Bed, TTL_MS, write};
use crate::config::IdentityFiles;
use nv_stx_net::proc_ids::ProcessIds;
use nv_stx_rpc::frame::DEFAULT_MAX_FRAME_BODY;

#[path = "acceptor.rs"]
pub(crate) mod acceptor;

use acceptor::{
    After, Answer, Fault, ROLE_LB, ROLE_STORAGE, Report, Script, StorageId, storage_decision,
};

// S1.23: the runtime and the send-buffer stand-in are every build's (`super::harness`); kept here by their old names
pub(crate) use super::harness::{SNDBUF_SET, rt};

/// The uid view of a mapped process (as `config/tests.rs`): this process's own uid and an overflow uid that can never
/// equal it, so every rule here is proven in every environment, the aarch64 ci leg's unmapped namespace included.
pub(crate) fn mapped(key: &'static str) -> Result<ProcessIds, LbConfigError> {
    let me = process_uids(key)?.euid;
    Ok(ProcessIds {
        euid: me,
        overflow: u32::MAX,
    })
}

/// A view in which this process runs as another uid than the one the kernel reports for it.
fn another_uid(key: &'static str) -> Result<ProcessIds, LbConfigError> {
    let me = process_uids(key)?.euid;
    Ok(ProcessIds {
        euid: me.wrapping_add(1),
        overflow: u32::MAX,
    })
}

pub(crate) fn params(budget_ms: u64) -> StartParams {
    StartParams {
        budget: Duration::from_millis(budget_ms),
        session: SessionConfig::default(),
        uids: mapped,
    }
}

/// One SEAM-08 golden `session.v1` case: its body bytes and its `fields` column.
fn golden(name: &str) -> (Vec<u8>, Vec<u64>) {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/v1/fixtures/session.v1/cases.tsv");
    let t = std::fs::read_to_string(&p).expect("harness: the golden session.v1 cases");
    for line in t.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols[0] == name {
            let body = (0..cols[2].len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&cols[2][i..i + 2], 16).expect("hex"))
                .collect();
            let fields = cols[3]
                .split(',')
                .map(|f| f.parse().expect("field"))
                .collect();
            return (body, fields);
        }
    }
    panic!("harness: no golden case {name}");
}

/// A bed for one test: the lb's identity files (the shared fixtures), storage's identity signed by the same member,
/// the lb's trust bundle holding storage's issuer, and the session inputs on a scratch socket path.
pub(crate) struct Case {
    pub(crate) bed: Bed,
    pub(crate) me: Identity,
    pub(crate) inputs: Inputs,
    pub(crate) now_ms: u64,
}

/// The directory [`case`] writes `tag`'s bed to: the lb's identity files under `bed/`, storage's RPC socket at
/// `run/storage/rpc.sock`. It stays after the case (the next case of the same tag replaces it).
pub(crate) fn case_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("nvlb-s-{}-{tag}", std::process::id()))
}

pub(crate) fn case(tag: &str) -> (Case, StorageId) {
    let dir = case_dir(tag);
    let _ = std::fs::remove_dir_all(&dir);
    // the system clock: the lb judges storage's decision and chain on it (SEAM-13 §3.15a bed exception)
    let now_ms = admission::system_now_ms().expect("harness: clock");
    let bed = Bed::new(&dir.join("bed"), now_ms);
    let storage = StorageId::new(&bed.member, now_ms);
    let bundle = write(&bed.dir, "storage-ca.pem", storage.ca_pem.as_bytes(), 0o644);
    let files = IdentityFiles {
        service_cert_chain: bed.service_cert_chain.clone(),
        service_key: bed.service_key.clone(),
        trust_bundle: bundle.clone(),
        s3_cert_chain: bed.s3_cert_chain.clone(),
        s3_key: bed.s3_key.clone(),
        admission_result: bed.admission_result.clone(),
        admission_signers: bed.admission_signers.clone(),
        endpoints: None,
        stage_spool: None,
    };
    let me = admission::load(&files, mapped, now_ms).expect("harness: the lb's own bed identity");
    let topology = Topology {
        site: "bed".into(),
        rack: "bed".into(),
        server: "lb".into(),
    };
    let inputs = Inputs::read(dir.join("run/storage/rpc.sock"), &bundle, topology)
        .expect("harness: the session inputs");
    (
        Case {
            bed,
            me,
            inputs,
            now_ms,
        },
        storage,
    )
}

/// What one run produced: the negotiated features, cap_key_id and permit-key generation of a Ready session and how
/// `hold` ended, or the establishment error; and the acceptor's report.
type Outcome = Result<(Negotiated, u32, Option<u64>, Held), SessionError>;

fn run(
    c: &Case,
    storage: StorageId,
    script: Script,
    p: StartParams,
    stop_after: Option<Duration>,
) -> (Outcome, Report) {
    let h = acceptor::spawn(&c.inputs.path, storage, script);
    let out = rt().block_on(async {
        let ready = establish(&c.me, &c.inputs, &p).await?;
        let info = (
            ready.negotiated(),
            ready.cap_key_id(),
            ready.permit_key_generation(),
        );
        let stop = async move {
            match stop_after {
                Some(d) => tokio::time::sleep(d).await,
                None => std::future::pending::<()>().await,
            }
        };
        Ok((info.0, info.1, info.2, hold(ready, stop).await))
    });
    (out, h.join().expect("harness: the acceptor thread"))
}

#[test]
fn preserve_a_conformant_storage_gives_a_ready_session_that_answers_ping() {
    let (c, storage) = case("ok");
    let (ping, ping_fields) = golden("ping-pattern");
    let mut script = Script::conformant(&storage);
    script.after = After::Ping;
    script.ping_body = ping.clone();
    let (out, r) = run(&c, storage, script, params(10_000), None);
    let (neg, cap_key_id, permit_gen, held) = out.expect("a Ready session");
    // the agreed offer: CORE_V1 required only, so a storage without META_POLICY_STATE still forms a session
    assert!(neg.features.contains(Feature::CORE_V1));
    assert!(neg.features.contains(Feature::TRANSPORT_LOCAL_OWNED));
    assert!(neg.features.contains(Feature::PERMIT_SHA256));
    assert!(!neg.features.contains(Feature::META_POLICY_STATE));
    // the acceptor's side: a structurally valid HELLO, HELLO_FINISH as the very next frame, and the lb's proof
    // verifies under the lb's leaf with the initiator's side and the lb's SO_PEERCRED (SEAM-13 §3.14)
    assert!(r.hello_seen && r.hello_invalid.is_none(), "{r:?}");
    assert_eq!(r.after_ack, Some(FrameType::HelloFinish));
    assert_eq!(r.finish_verified, Some(true));
    // the lb's leaf carries clientAuth, which the real storage requires of its initiator (SEAM-13 INV-ID-57)
    assert_eq!(r.lb_client_auth, Some(true), "{r:?}");
    assert_eq!(Some(cap_key_id), r.cap_key_id);
    assert_eq!(permit_gen, r.permit_key_generation);
    // liveness through the machine: the golden PING's PONG carries the same nonce, byte for byte
    assert_eq!(r.pong.as_deref(), Some(ping.as_slice()));
    assert_eq!(ping_fields, vec![72_623_859_790_382_856]);
    // the acceptor then closed: the session is lost, exit 75 (plan §0)
    assert_eq!(held, Held::Lost(SessionError::Closed));
    assert_eq!(SessionError::Closed.exit_code(), 75);
}

#[test]
fn deny_a_storage_peer_running_as_another_uid() {
    // XO D-R3 DENY: the view says this process is another uid than SO_PEERCRED reports for the peer; nothing is sent
    let (c, storage) = case("uid");
    let script = Script::conformant(&storage);
    let mut p = params(10_000);
    p.uids = another_uid;
    let (out, r) = run(&c, storage, script, p, None);
    let me = process_uids("oracle").expect("harness: uid").euid;
    assert_eq!(out.err(), Some(SessionError::PeerUid { peer: me }));
    assert!(
        r.accepted && !r.hello_seen,
        "no byte before the uid check: {r:?}"
    );
    // PRESERVE: preserve_a_conformant_storage_gives_a_ready_session_that_answers_ping (the mapped view, same peer)
}

#[test]
fn the_peer_uid_rule_fails_closed_on_an_unmapped_own_uid() {
    // XO D-R3 on SO_PEERCRED values (no socket): PRESERVE, the peer runs as this mapped uid; DENY, another uid; DENY,
    // this process's own uid is the overflow uid (unmapped), so no peer can be told apart; DENY, an unreadable view
    const ME: u32 = 4_242;
    let me = ME;
    let cred = PeerCred {
        pid: 77,
        uid: me,
        gid: 5,
    };
    let mapped_view: UidView = |_| {
        Ok(ProcessIds {
            euid: ME,
            overflow: 65_534,
        })
    };
    let unmapped_view: UidView = |_| {
        Ok(ProcessIds {
            euid: ME,
            overflow: ME,
        })
    };
    let unreadable: UidView = |k| Err(field(k, "unreadable"));
    let same = PeerRule::SameUid;
    assert_eq!(check_peer(cred, mapped_view, same), Ok(77));
    assert_eq!(
        check_peer(
            PeerCred {
                uid: me + 1,
                ..cred
            },
            mapped_view,
            same
        ),
        Err(SessionError::PeerUid { peer: me + 1 })
    );
    assert!(matches!(
        check_peer(cred, unmapped_view, same),
        Err(SessionError::PeerCred(_))
    ));
    assert!(matches!(
        check_peer(cred, unreadable, same),
        Err(SessionError::PeerCred(_))
    ));
}

/// Runs a script that storage's identity check must refuse with `code`, and checks both ends: the lb's error, and the
/// SESSION_ERROR `FAILED` (23) with that code the acceptor received in place of HELLO_FINISH.
fn deny_identity(
    tag: &str,
    edit: impl FnOnce(&mut Script, &Case, &StorageId),
    code: ErrorCode,
    rule_has: &str,
) {
    let (c, storage) = case(tag);
    let mut script = Script::conformant(&storage);
    edit(&mut script, &c, &storage);
    let (out, r) = run(&c, storage, script, params(10_000), None);
    match out {
        Err(SessionError::Identity { rule, code: got }) => {
            assert_eq!(got, code, "{tag}: {rule}");
            assert!(rule.contains(rule_has), "{tag}: {rule}");
        }
        other => panic!("{tag}: expected an identity refusal, got {other:?}"),
    }
    assert_eq!(r.after_ack, Some(FrameType::SessionError), "{tag}: {r:?}");
    assert_eq!(
        r.lb_session_error,
        Some((RpcStatus::Failed.to_wire(), code.get())),
        "{tag}"
    );
    assert_eq!(
        r.finish_verified, None,
        "{tag}: no HELLO_FINISH after a refusal"
    );
    assert_eq!(SessionError::Identity { rule: "", code }.exit_code(), 75);
}

#[test]
fn deny_a_reflected_storage_proof() {
    // B1: storage's proof over the initiator's transcript bytes never verifies as the acceptor's (INV-ID-55)
    deny_identity(
        "reflect",
        |s, _, _| s.fault = Fault::ReflectedProof,
        idc::ID_KEY_POSSESSION_FAILED,
        "proof",
    );
}

#[test]
fn deny_a_storage_proof_by_another_key() {
    deny_identity(
        "badproof",
        |s, _, _| s.fault = Fault::ForeignProofKey,
        idc::ID_KEY_POSSESSION_FAILED,
        "proof",
    );
}

#[test]
fn deny_an_expired_storage_decision() {
    deny_identity(
        "expired",
        |s, c, st| {
            let old = storage_decision(
                st.spki_sha256,
                &c.bed.member,
                c.now_ms - 2 * TTL_MS,
                ROLE_STORAGE,
            );
            s.decision = c.bed.member.sign(&old);
        },
        idc::ID_ADMISSION_EXPIRED,
        "expired",
    );
}

#[test]
fn deny_a_decision_for_another_role() {
    // the HELLO and admission_ref say Storage, the signed decision (key 31) admits the lb role
    deny_identity(
        "role",
        |s, c, st| {
            let d = storage_decision(st.spki_sha256, &c.bed.member, c.now_ms, ROLE_LB);
            s.decision = c.bed.member.sign(&d);
        },
        idc::ID_ROLE_MISMATCH,
        "role",
    );
}

#[test]
fn deny_a_decision_naming_no_device_admission() {
    // SEAM-13 INV-ID-55: the capability holder's device admission is the decision's key 30. The decision codec takes
    // any 16 bytes there, but all-zero bytes name no SEAM-02 AdmissionId, so the session is refused, never Ready with
    // a holder it cannot name (PRESERVE: the_ready_session_keeps_storages_verified_facts, key 30 [0xDD; 16])
    deny_identity(
        "no-device",
        |s, c, st| {
            let mut d = storage_decision(st.spki_sha256, &c.bed.member, c.now_ms, ROLE_STORAGE);
            d.service.as_mut().expect("service terms").device_decision.0 = [0; 16];
            s.decision = c.bed.member.sign(&d);
        },
        idc::ID_ADMISSION_MISSING,
        "device admission",
    );
}

#[test]
fn deny_a_chain_not_under_the_trust_bundle() {
    // a whole other storage identity (its own issuer, a decision bound to its own leaf): only the issuer is unknown
    deny_identity(
        "chain",
        |s, c, _| {
            let other = StorageId::new(&c.bed.member, c.now_ms);
            s.chain = other.chain.clone();
            s.decision = other.decision.clone();
        },
        idc::ID_CERT_CHAIN_INVALID,
        "trust bundle",
    );
}

#[test]
fn deny_a_decision_for_another_key() {
    deny_identity(
        "otherkey",
        |s, c, _| {
            let d = storage_decision([0x77; 32], &c.bed.member, c.now_ms, ROLE_STORAGE);
            s.decision = c.bed.member.sign(&d);
        },
        idc::ID_KEY_POSSESSION_FAILED,
        "binds another key",
    );
}

#[test]
fn deny_another_trust_bundle_generation() {
    // SEAM-13 INV-ID-55: a bed session runs on trust-bundle generation 1 (§3.15a); storage sending (and signing with) 2
    // is refused before its chain is judged, never verified at the generation the message names. PRESERVE: the
    // conformant run sends and signs 1
    deny_identity(
        "tbgen",
        |s, _, _| s.trust_bundle_generation = 2,
        idc::ID_CERT_CHAIN_INVALID,
        "trust_bundle_generation",
    );
}

#[test]
fn deny_an_expired_storage_chain() {
    // DENY, checks 1-2 of SEAM-13 §3.15: a chain under a trusted issuer whose leaf (30 days of validity) was issued 31
    // days ago; the issuer is in the lb's trust bundle, so only the time is wrong. SEAM-13 0.23 §3.15a "Symmetric bed
    // checks" item 1 makes every failure of checks 1-2 ID_CERT_CHAIN_INVALID, the code storage sends for the lb's chain
    let (mut c, _) = case("certexp");
    let old = StorageId::new(&c.bed.member, c.now_ms - 31 * 24 * 3_600 * 1_000);
    let bundle = write(&c.bed.dir, "old-ca.pem", old.ca_pem.as_bytes(), 0o644);
    c.inputs = Inputs::read(c.inputs.path.clone(), &bundle, c.inputs.topology.clone())
        .expect("harness: the session inputs");
    let script = Script::conformant(&old);
    let (out, r) = run(&c, old, script, params(10_000), None);
    match out {
        Err(SessionError::Identity { rule, code }) => {
            assert_eq!(code, idc::ID_CERT_CHAIN_INVALID, "{rule}");
        }
        other => panic!("expected ID_CERT_CHAIN_INVALID, got {other:?}"),
    }
    assert_eq!(
        r.lb_session_error,
        Some((
            RpcStatus::Failed.to_wire(),
            idc::ID_CERT_CHAIN_INVALID.get()
        ))
    );
}

/// A storage chain `[leaf, ca]` from SEAM-13's scratch CA, with the given leaf usage, valid now; `ca` is the lb's only
/// trust anchor. Storage's decision is bound to another key, so a chain that passes check 1 is refused next at the
/// decision, which tells the two outcomes apart.
fn scratch_storage_chain(
    c: &mut Case,
    tag: &str,
    usage: nv_stx_identity::cert::bed_pki::LeafUsage,
) -> Vec<Vec<u8>> {
    use nv_stx_identity::cert::bed_pki::BedCa;
    let now_s = c.now_ms / 1000;
    let ca = BedCa::new("storage scratch ca", now_s - 300, now_s + 86_400).expect("ca");
    let leaf = ca
        .issue_leaf("storage", usage, now_s - 300, now_s + 86_400)
        .expect("leaf");
    let bundle = write(
        &c.bed.dir,
        &format!("scratch-{tag}.pem"),
        ca.cert_pem().as_bytes(),
        0o644,
    );
    c.inputs = Inputs::read(c.inputs.path.clone(), &bundle, c.inputs.topology.clone())
        .expect("harness: the session inputs");
    vec![leaf.cert_der.clone(), ca.cert_der().to_vec()]
}

#[test]
fn deny_a_storage_leaf_without_server_auth() {
    use nv_stx_identity::cert::bed_pki::LeafUsage;
    // SEAM-13 INV-ID-57: storage is the acceptor, so its leaf must carry serverAuth (§3.15a item 1). DENY: a clientAuth-
    // only leaf under a trusted CA is refused at the chain, ID_CERT_CHAIN_INVALID
    let (mut c, storage) = case("eku-deny");
    let chain = scratch_storage_chain(&mut c, "deny", LeafUsage::Client);
    let mut script = Script::conformant(&storage);
    script.chain = chain;
    let (out, r) = run(&c, storage, script, params(10_000), None);
    match out {
        Err(SessionError::Identity { rule, code }) => {
            assert_eq!(code, idc::ID_CERT_CHAIN_INVALID, "{rule}");
            assert!(rule.contains("serverAuth"), "{rule}");
        }
        other => panic!("expected ID_CERT_CHAIN_INVALID at the chain, got {other:?}"),
    }
    assert_eq!(
        r.lb_session_error,
        Some((
            RpcStatus::Failed.to_wire(),
            idc::ID_CERT_CHAIN_INVALID.get()
        ))
    );
    // PRESERVE half: the same CA's serverAuth leaf passes check 1, and the refusal moves on to the decision, which is
    // bound to another key (ID_KEY_POSSESSION_FAILED), so the usage alone decided the DENY above
    let (mut c, storage) = case("eku-preserve");
    let chain = scratch_storage_chain(&mut c, "preserve", LeafUsage::Server);
    let mut script = Script::conformant(&storage);
    script.chain = chain;
    let (out, _) = run(&c, storage, script, params(10_000), None);
    match out {
        Err(SessionError::Identity { code, rule }) => {
            assert_eq!(code, idc::ID_KEY_POSSESSION_FAILED, "{rule}");
        }
        other => panic!("expected the decision's refusal after check 1 passed, got {other:?}"),
    }
}

#[test]
fn deny_an_admission_ref_that_does_not_name_the_decision() {
    // DENY, SEAM-13 §3.15 check 5: a valid decision, bound to the presented leaf, but HELLO_ACK's admission_ref names
    // another admission id; the PRESERVE half is the conformant run, whose admission_ref names the decision
    deny_identity(
        "aref",
        |s, _, _| s.admission_id = [0xAF; 16],
        idc::ID_ADMISSION_MISSING,
        "admission_ref",
    );
}

#[test]
fn deny_a_storage_cap_key_share_that_derive_uds_refuses() {
    // DENY (SEAM-14 §3.15.1, OD-AUZ-04): storage's share passes the HELLO bound and its proof covers it, but it is no
    // X25519 share, so no session key is derived and no session is Ready: one SESSION_ERROR FAILED with
    // AUZ_CAPABILITY_INVALID, no HELLO_FINISH. PRESERVE: the conformant run derives the key (the cap_key_id storage sent)
    deny_identity(
        "share",
        |s, _, _| s.fault = Fault::BadShare,
        auz::AUZ_CAPABILITY_INVALID,
        "cap_key_share",
    );
}

#[test]
fn a_storage_session_error_then_close_reports_storages_code() {
    // the golden SESSION_ERROR (status 21, code 335544348), and storage's identity refusal (FAILED + a SEAM-13 code)
    let (golden_body, f) = golden("session-error-protocol-violation");
    let failed = proto::SessionError {
        status: RpcStatus::Failed.to_wire(),
        error: Some(
            NvStxError::builder(idc::ID_CERT_CHAIN_INVALID)
                .build()
                .to_status()
                .into(),
        ),
    }
    .encode_to_vec();
    for (tag, body, status, wire) in [
        ("golden", golden_body, f[0], f[1]),
        (
            "failed",
            failed,
            u64::from(RpcStatus::Failed.to_wire()),
            u64::from(idc::ID_CERT_CHAIN_INVALID.get()),
        ),
    ] {
        let (c, storage) = case(&format!("serr-{tag}"));
        let mut script = Script::conformant(&storage);
        script.fault = Fault::SessionErrorThenClose;
        script.session_error_body = body;
        let (out, _) = run(&c, storage, script, params(10_000), None);
        match out {
            Err(SessionError::Peer {
                status: got_status,
                wire_code,
                ..
            }) => {
                assert_eq!(u64::from(wire_code), wire, "{tag}");
                assert_eq!(
                    got_status.map(|s| u64::from(s.to_wire())),
                    Some(status),
                    "{tag}"
                );
            }
            other => panic!("{tag}: expected storage's SESSION_ERROR, got {other:?}"),
        }
    }
}

/// A connected pair on a scratch path: the lb's end and storage's accepted end.
fn pair(tag: &str) -> (SeqpacketSocket, SeqpacketSocket) {
    let dir = std::env::temp_dir().join(format!("nvlb-p-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let path = dir.join("rpc.sock");
    let _ = std::fs::remove_file(&path);
    let l = SeqpacketListener::bind(&path, 0o600).expect("bind");
    let lb = seqpacket::connect(&path).expect("connect");
    let st = l.accept().expect("accept");
    (lb, st)
}

/// Storage sends `body` as a SESSION_ERROR and closes with the lb's packet unread in its queue.
fn reset_after_session_error(lb: &SeqpacketSocket, st: SeqpacketSocket, body: &[u8]) {
    lb.send(b"an lb frame storage never reads")
        .expect("lb send");
    let h = FrameHeader::new(
        FrameType::SessionError,
        0,
        0,
        u32::try_from(body.len()).expect("len"),
        DecodeLimits::PRE_HELLO,
    )
    .expect("header");
    let mut p = h.encode().to_vec();
    p.extend_from_slice(body);
    st.send(&p).expect("storage send");
    drop(st);
}

#[test]
fn a_reset_is_classified_after_the_buffered_frames() {
    let (body, f) = golden("session-error-protocol-violation");
    // Oracle (the kernel, not the product): with its own frame unread by storage, the lb's first read is ECONNRESET,
    // the SESSION_ERROR follows it, then EOF. If this does not hold the case below proves nothing: harness, NO DATA.
    let (lb, st) = pair("oracle");
    reset_after_session_error(&lb, st, &body);
    let mut buf = vec![0u8; HEADER_LEN + DEFAULT_MAX_FRAME_BODY as usize + 1];
    assert!(
        matches!(lb.recv(&mut buf), Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionReset),
        "harness: the first read after storage's close is not ECONNRESET"
    );
    assert_eq!(
        lb.recv(&mut buf).expect("the buffered frame"),
        HEADER_LEN + body.len()
    );
    assert!(matches!(lb.recv(&mut buf), Err(SeqpacketError::Closed)));
    // The product: the same sequence through the lb's connection yields storage's code, never a bare reset.
    let (lb, st) = pair("product");
    reset_after_session_error(&lb, st, &body);
    let got = rt().block_on(async {
        let sock = Sock::new(lb, buffer_len(DecodeLimits::PRE_HELLO)).expect("the reader");
        let mut conn = Conn::new(
            sock,
            Session::new(Side::Initiator, SessionConfig::default(), 0),
        );
        conn.size_buffer();
        conn.recv_frame().await
    });
    match got {
        Err(SessionError::Peer {
            wire_code, status, ..
        }) => {
            assert_eq!(u64::from(wire_code), f[1]);
            assert_eq!(status.map(|s| u64::from(s.to_wire())), Some(f[0]));
        }
        other => panic!("expected storage's SESSION_ERROR after the reset, got {other:?}"),
    }
}

#[test]
fn a_packet_over_the_frame_bound_ends_the_session() {
    let (c, storage) = case("trunc");
    let mut script = Script::conformant(&storage);
    script.fault = Fault::Oversized;
    let (out, r) = run(&c, storage, script, params(10_000), None);
    assert_eq!(
        out.err(),
        Some(SessionError::Truncated {
            len: HEADER_LEN + DEFAULT_MAX_FRAME_BODY as usize + 2
        })
    );
    // the lb told storage why (SEAM-08 INV-RPC-28)
    assert_eq!(
        r.lb_session_error.map(|(s, _)| s),
        Some(RpcStatus::ProtocolViolation.to_wire())
    );
}

#[test]
fn the_hello_ack_wait_is_bounded_by_the_budget_and_the_hello_timeout() {
    // (a) the start budget: 1.5 s, storage silent
    let (c, storage) = case("budget");
    let mut script = Script::conformant(&storage);
    script.fault = Fault::Silent;
    let t = Instant::now();
    let (out, _) = run(&c, storage, script, params(1_500), None);
    let took = t.elapsed();
    assert_eq!(out.err(), Some(SessionError::Timeout));
    assert!(
        took >= Duration::from_millis(1_400) && took < Duration::from_millis(4_000),
        "{took:?}"
    );
    assert_eq!(SessionError::Timeout.exit_code(), 75);
    // (b) SEAM-08 rpc.hello_timeout_ms (500 ms here) inside a 10 s budget, through Session::poll
    let (c, storage) = case("hello");
    let mut script = Script::conformant(&storage);
    script.fault = Fault::Silent;
    let mut p = params(10_000);
    p.session.hello_timeout_ms = 500;
    let t = Instant::now();
    let (out, r) = run(&c, storage, script, p, None);
    assert_eq!(out.err(), Some(SessionError::Timeout));
    assert!(
        t.elapsed() < Duration::from_millis(4_000),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(
        r.lb_session_error.map(|(s, _)| s),
        Some(RpcStatus::DeadlineExceeded.to_wire())
    );
}

#[test]
fn no_storage_within_the_budget_is_75() {
    let (c, _) = case("nostorage");
    let t = Instant::now();
    let got = rt().block_on(establish(&c.me, &c.inputs, &params(600)));
    assert_eq!(got.err(), Some(SessionError::Connect));
    assert!(t.elapsed() < Duration::from_millis(3_000));
    assert_eq!(SessionError::Connect.exit_code(), 75);
}

#[test]
fn a_stop_sends_goaway_and_ends_cleanly() {
    let (c, storage) = case("stop");
    let mut script = Script::conformant(&storage);
    script.after = After::HoldUntilEof;
    let (out, r) = run(
        &c,
        storage,
        script,
        params(10_000),
        Some(Duration::from_millis(300)),
    );
    assert_eq!(out.expect("Ready").3, Held::Stopped);
    assert!(r.goaway, "{r:?}");
}

#[test]
fn the_hello_ack_copy_is_wiped_and_its_keys_are_kept() {
    // Plan P5-3c-2 step 5 (the owed META-4 A2). DENY: once the session is Ready, no byte of storage's HELLO_ACK (it
    // carries the permit key) is left in the session's frame buffer. PRESERVE: the session still holds what that ack
    // delivered, the permit key (its generation) and the cap_key_id storage sent
    let (c, storage) = case("wipe");
    let script = Script::conformant(&storage);
    let h = acceptor::spawn(&c.inputs.path, storage, script);
    let (len, wiped, permit_gen, cap_key_id) = rt().block_on(async {
        let ready = establish(&c.me, &c.inputs, &params(10_000))
            .await
            .expect("a Ready session");
        let b = &ready.conn.buf;
        (
            b.len(),
            b.iter().all(|&x| x == 0),
            ready.permit_key_generation(),
            ready.cap_key_id(),
        )
    });
    let r = h.join().expect("harness: the acceptor thread");
    assert!(
        len > HEADER_LEN,
        "harness: NO DATA, no HELLO_ACK went through the frame buffer ({len} bytes)"
    );
    assert!(wiped, "storage's HELLO_ACK is still in the frame buffer");
    assert!(permit_gen.is_some(), "{r:?}");
    assert_eq!(permit_gen, r.permit_key_generation);
    assert_eq!(Some(cap_key_id), r.cap_key_id);
}

#[test]
fn exit_codes_follow_the_plan() {
    // plan §0: 75 for every session that did not form or was lost, 70 for a local failure; never 69 or 0
    let code = idc::ID_CERT_CHAIN_INVALID;
    for e in [
        SessionError::Connect,
        SessionError::PeerCred("x"),
        SessionError::PeerUid { peer: 1 },
        SessionError::Timeout,
        SessionError::Truncated { len: 1 },
        SessionError::Transport("x"),
        SessionError::Closed,
        SessionError::Drained,
        SessionError::Protocol {
            status: RpcStatus::ProtocolViolation,
            rule: "x",
        },
        SessionError::Identity { rule: "x", code },
        SessionError::Peer {
            status: None,
            code,
            wire_code: 0,
        },
    ] {
        assert_eq!(e.exit_code(), 75, "{e:?}");
    }
    assert_eq!(SessionError::Local("x").exit_code(), 70);
}

#[test]
fn the_trust_bundle_input_is_checked() {
    let (c, storage) = case("bundle");
    let dir = &c.bed.dir;
    let topo = || c.inputs.topology.clone();
    let path = || c.inputs.path.clone();
    // PRESERVE: storage's issuer as PEM
    let ok = write(dir, "b-ok.pem", storage.ca_pem.as_bytes(), 0o644);
    assert_eq!(
        Inputs::read(path(), &ok, topo())
            .expect("valid")
            .anchors
            .len(),
        1
    );
    // DENY: no certificate, not PEM, over 64 KiB, a symlink
    let empty = write(dir, "b-empty.pem", b"", 0o644);
    let junk = write(
        dir,
        "b-junk.pem",
        b"-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n",
        0o644,
    );
    let big = write(dir, "b-big.pem", &vec![b'A'; TRUST_BUNDLE_CAP + 1], 0o644);
    let link = dir.join("b-link.pem");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&ok, &link).expect("symlink");
    for (p, rule) in [
        (&empty, "holds no certificate"),
        (&junk, "not a PEM certificate bundle"),
        (&big, "larger than 65536 bytes"),
        (&link, "must be a regular file (no symlink)"),
    ] {
        assert_eq!(
            Inputs::read(path(), p, topo()).err(),
            Some(LbConfigError::Field {
                key: "identity.files.trust_bundle",
                rule
            }),
            "{}",
            p.display()
        );
    }
}

#[test]
fn the_lb_offers_the_agreed_features() {
    // agreed with storage (#576): CORE_V1 required, and only it
    let o = local_hello(SessionKind::Exec).expect("offer");
    // the §3.3 frame bound: an exec session offers the hard cap (a 10,000-part Complete), a META-only one (S4.7) the
    // policy-state exception's 128 KiB: above 64 KiB, below the hard cap
    assert_eq!(o.limits.max_frame_body, HARD_MAX_FRAME_BODY);
    let meta = local_hello(SessionKind::Meta)
        .expect("offer")
        .limits
        .max_frame_body;
    assert_eq!(meta, nv_stx_rpc::exec::POLICY_STATE_BODY_MAX);
    assert!(DEFAULT_MAX_FRAME_BODY < meta && meta < HARD_MAX_FRAME_BODY);
    assert_eq!(o.offer.required(), FeatureSet::EMPTY.with(Feature::CORE_V1));
    assert_eq!(
        o.offer.supported(),
        FeatureSet::EMPTY
            .with(Feature::CORE_V1)
            .with(Feature::TRANSPORT_LOCAL_OWNED)
            .with(Feature::PERMIT_SHA256)
            .with(Feature::META_POLICY_STATE)
            // S4.6 slice 3b: bit 21, so a versions-mode ListObjects can go out on a storage that offers it too
            .with(Feature::META_LIST_VERSIONS)
            // S4.7 task 3: bit 24, so a pinned ResolveRead goes out only to a storage that offers it too
            .with(Feature::META_RESOLVE_PIN)
            // S4.6 slice 3c: bit 22, so a DELETE naming a version goes out only to a storage that offers it too
            .with(Feature::EXEC_DELETE_VERSION)
            // S4.6 Object Lock slice 2: bit 23, so a lock-enabled create or ops 8/9 go out only to a storage
            // offering it too
            .with(Feature::EXEC_OBJECT_LOCK_CONFIG)
            // S4.7 folder ACL slice B: bit 25, so a pinned PutTarget goes out only to a storage offering it too
            .with(Feature::EXEC_PUT_PIN)
            // S3 If-None-Match: bit 26, so a conditional PutTarget or CompleteTarget goes out only to a storage
            // offering it too
            .with(Feature::EXEC_PUT_IF_NONE_MATCH)
            .with(Feature::EXEC_COMPLETE_CONTINUATION)
            .with(Feature::PERMIT_CRC32C)
            .with(Feature::EXEC_RESERVE_INLINE)
            // S1.16 (G4 PR-1): bit 11, so a PUT's uncertain ending is reconciled only with a storage offering it too
            .with(Feature::RECONCILE_FENCE)
            // S1.16 (G4 PR-2): bit 27, so a Complete is permit-gated only with a storage offering it too
            .with(Feature::EXEC_COMPLETE_PERMIT)
            // operator q44 R-E: an exec session offers the relay (NVSTX_IPC_RELAY unset in the test environment)
            .with(Feature::TRANSPORT_LOCAL_RELAY)
            // D36 (c): an exec session posts early windows when storage offers bit 20 and a cap
            .with(Feature::EXEC_EARLY_WINDOWS)
    );
    // a META session sends no PUT: it never offers early windows
    assert!(
        !local_hello(SessionKind::Meta)
            .expect("offer")
            .offer
            .supported()
            .contains(Feature::EXEC_EARLY_WINDOWS)
    );
    // a META session binds no pool: it never offers the relay
    assert!(
        !local_hello(SessionKind::Meta)
            .expect("offer")
            .offer
            .supported()
            .contains(Feature::TRANSPORT_LOCAL_RELAY)
    );
    assert_eq!(o.role, ServiceRole::Lb);
    let _ = fixtures::NOW_MS;
}

/// S4.20: bit 14 `meta.meter-checkpoint` is offered only by an lb whose producer appends (`metering.append` with a
/// producer: [`Inputs::with_meter_checkpoint`]), on both session kinds, and never required. DENY: the default offer (no
/// appender) never carries it.
#[test]
fn the_lb_offers_bit_14_only_when_its_producer_appends() {
    for kind in [SessionKind::Exec, SessionKind::Meta] {
        let off = local_hello_for(kind, false, false).expect("offer");
        assert!(
            !off.offer
                .supported()
                .contains(Feature::META_METER_CHECKPOINT)
        );
        let on = local_hello_for(kind, false, true).expect("offer");
        assert!(
            on.offer
                .supported()
                .contains(Feature::META_METER_CHECKPOINT)
        );
        assert_eq!(
            on.offer.required(),
            FeatureSet::EMPTY.with(Feature::CORE_V1)
        );
        assert_eq!(
            on.offer.supported(),
            off.offer.supported().with(Feature::META_METER_CHECKPOINT),
            "bit 14 is the only difference"
        );
    }
    assert!(
        !local_hello(SessionKind::Meta)
            .expect("offer")
            .offer
            .supported()
            .contains(Feature::META_METER_CHECKPOINT)
    );
}

// --- P5-3d-1: the session as a stream multiplexer ---------------------------------------------------------------------

/// Runs `body` with a [`streams::Client`] on a Ready session that `script`'s acceptor serves, then stops the session
/// (a no-op when it was lost first). Returns `body`'s value, how the session task ended, and the acceptor's report.
pub(crate) fn with_streams<T>(
    c: &Case,
    storage: StorageId,
    script: Script,
    body: impl AsyncFnOnce(streams::Client) -> T,
) -> (T, Held, Report) {
    let h = acceptor::spawn(&c.inputs.path, storage, script);
    let (out, held) = rt().block_on(async {
        let ready = establish(&c.me, &c.inputs, &params(10_000))
            .await
            .expect("harness: a Ready session");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (client, task) = serve(ready, async move {
            let _ = stop_rx.await;
        });
        let task = tokio::spawn(task);
        let out = body(client).await;
        let _ = stop_tx.send(());
        (out, task.await.expect("harness: the session task"))
    });
    (out, held, h.join().expect("harness: the acceptor thread"))
}

/// [`with_streams`] through [`serve_exec`] instead of [`serve`]: `body` also gets the session's [`ExecPeer`] (its
/// capability key and storage's verified facts), so it can build an `ExecClient` on the same session, as `main` does.
#[cfg(feature = "provider-cp-021")]
pub(crate) fn with_exec_streams<T>(
    c: &Case,
    storage: StorageId,
    script: Script,
    body: impl AsyncFnOnce(streams::Client, ExecPeer) -> T,
) -> (T, Held, Report) {
    let h = acceptor::spawn(&c.inputs.path, storage, script);
    let (out, held) = rt().block_on(async {
        let ready = establish(&c.me, &c.inputs, &params(10_000))
            .await
            .expect("harness: a Ready session");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (client, exec, task) = serve_exec(
            ready,
            async move {
                let _ = stop_rx.await;
            },
            std::future::pending(),
        );
        let task = tokio::spawn(task);
        let out = body(client, exec).await;
        let _ = stop_tx.send(());
        (out, task.await.expect("harness: the session task"))
    });
    (out, held, h.join().expect("harness: the acceptor thread"))
}

/// A structurally valid META `LookupCredential` envelope (SEAM-08 §3.28) around the SEAM-03 golden request body, built
/// here with nv-stx-rpc's prost mirror (not the lb's META client), for the stream-level tests.
pub(crate) fn lookup_envelope(request_last: u8) -> Zeroizing<Vec<u8>> {
    let body = crate::meta::tests::md_golden("lookup-credential");
    let mut request_id = [0x44; 16];
    request_id[15] = request_last;
    Zeroizing::new(
        proto::Envelope {
            service: nv_stx_rpc::exec::service::META,
            method: nv_stx_rpc::meta::method::LOOKUP_CREDENTIAL,
            required: Some(FeatureSet::EMPTY.with(Feature::CORE_V1).into()),
            ids: Some(proto::RequestIds {
                request_id: request_id.to_vec(),
                route_attempt: 1,
                delegation_depth: 1,
                commit_id: Vec::new(),
            }),
            scope: Some(crate::meta::tests::scope([0x22; 16])),
            budget_ms: 2_000,
            trace: vec![0xAA; 32],
            config_generation: 7,
            ext: Vec::new(),
            body: Some(proto::envelope::Body::LookupCredential(body)),
        }
        .encode_to_vec(),
    )
}

#[test]
fn the_ready_session_keeps_storages_verified_facts() {
    // nv-stx7's K-CAP holder inputs (lane lead, 4 November 2026): storage's InstanceRef and AdmissionRef as its verified
    // HELLO_ACK carried them, and keys 7, 30 and 33 of its verified decision. Oracle: the acceptor's own values (what
    // it sent, and the decision it signed, rebuilt here by the shared fixture writer), not the lb's reading of them.
    let (c, storage) = case("facts");
    let spki = storage.spki_sha256;
    let decision = storage_decision(spki, &c.bed.member, c.now_ms, ROLE_STORAGE);
    let svc = decision.service.as_ref().expect("service terms");
    let script = Script::conformant(&storage);
    let h = acceptor::spawn(&c.inputs.path, storage, script);
    let facts = rt().block_on(async {
        let r = establish(&c.me, &c.inputs, &params(10_000))
            .await
            .expect("a Ready session");
        (
            r.storage_instance(),
            r.storage_admission_ref(),
            r.storage_node_id(),
            r.storage_device_admission(),
            r.storage_service_key_spki_sha256(),
        )
    });
    let rep = h.join().expect("harness: the acceptor thread");
    let (instance, aref, node, device, key) = facts;
    let (sent_instance, sent_gen) = rep
        .instance
        .clone()
        .expect("harness: the acceptor sent HELLO_ACK");
    assert_eq!(instance.id.as_bytes().as_slice(), sent_instance.as_slice());
    assert_eq!(instance.generation.get(), sent_gen);
    let (sent_admission, sent_generation, sent_node) = rep.admission_ref.expect("admission_ref");
    assert_eq!(aref.admission.as_bytes(), &sent_admission);
    assert_eq!(aref.generation.get(), sent_generation);
    assert_eq!(aref.service.node.as_bytes(), &sent_node);
    assert_eq!(aref.service.role, ServiceRole::Storage);
    // the decision's keys 7, 30 and 33
    assert_eq!(node.as_bytes(), &decision.common.node_id);
    assert_eq!(device.as_bytes(), &svc.device_decision.0);
    assert_eq!(key, svc.service_key_spki_sha256);
    assert_eq!(key, spki, "key 33 binds storage's presented leaf");
}

#[test]
fn events_beyond_the_initial_credit_flow_as_the_lb_consumes_them() {
    // PRESERVE: 40 EVENTs on one stream, 16 credits to start; storage's machine sends each only with a credit, so the
    // last 24 arrive only because the lb returned credit as its caller consumed the first ones. All 40 in order, then
    // the terminal RESPONSE.
    let (c, storage) = case("credit");
    let script = Script::meta(&storage, vec![Answer::Events(40)]);
    let (got, held, r) = with_streams(&c, storage, script, async |client: streams::Client| {
        let mut s = client.open(lookup_envelope(1), true).await.expect("open");
        let mut events = Vec::new();
        loop {
            match s.recv().await.expect("a frame") {
                streams::Inbound::Event { body, .. } => events.push(body.to_vec()),
                streams::Inbound::Response { end, .. } => return (events, end),
                other => panic!("unexpected {other:?}"),
            }
        }
    });
    let (events, end) = got;
    assert_eq!(events.len(), 40);
    for (i, e) in events.iter().enumerate() {
        assert_eq!(e.as_slice(), &[0xE0, i as u8], "event {i} in order");
    }
    assert!(end, "the terminal RESPONSE carries END_STREAM");
    assert_eq!(r.events_sent, 40);
    assert!(
        (24..=40).contains(&r.credits),
        "the lb returned credit for what it consumed: {}",
        r.credits
    );
    // credit batching (XO order, 7 November 2026): the 24 or more credits come back in batches of 8
    // (`credit_batch` of 16), never one STREAM_CREDIT per event as before
    assert!(
        (3..=5).contains(&r.credit_frames),
        "credits in batches of 8: {} frames for {} credits",
        r.credit_frames,
        r.credits
    );
    assert_eq!(held, Held::Stopped);
}

/// XO order, 7 November 2026 (frame decode: 5 lb STREAM_CREDITs per 64 KiB PUT on main). PRESERVE: a stream of 5
/// storage events (a 64 KiB PUT's count: Accepted, 2 WindowGrant, 2 WindowReleased; carried here on a META stream) and
/// its terminal RESPONSE all arrive, and the lb returns no STREAM_CREDIT for them: 5 is below the batch of 8
/// (`credit_batch` of 16). The red guard of the batching is the frame count of the 40-event test above (old code: one
/// frame per event); the 17-against-16 test below is the bound.
#[test]
fn a_small_puts_events_cost_the_lb_no_stream_credit() {
    let (c, storage) = case("small");
    let script = Script::meta(&storage, vec![Answer::Events(5)]);
    let (got, held, r) = with_streams(&c, storage, script, async |client: streams::Client| {
        let mut s = client.open(lookup_envelope(1), true).await.expect("open");
        let mut events = 0;
        loop {
            match s.recv().await.expect("a frame") {
                streams::Inbound::Event { .. } => events += 1,
                streams::Inbound::Response { end, .. } => return (events, end),
                other => panic!("unexpected {other:?}"),
            }
        }
    });
    assert_eq!(got, (5, true), "every event, then the terminal RESPONSE");
    assert_eq!(r.events_sent, 5);
    assert_eq!(
        (r.credit_frames, r.credits),
        (0, 0),
        "no STREAM_CREDIT for a small PUT's events"
    );
    assert_eq!(held, Held::Stopped);
}

/// A PUT posts its next window while the session task sends the previous one (`queue_event`, then `EventSent::sent`):
/// three EVENTs queued without waiting are each confirmed, and storage receives them in the order queued, the last
/// with END_STREAM. Storage never answers, so both halves stay open.
#[test]
fn queued_events_are_sent_in_order_and_each_is_confirmed() {
    let (c, storage) = case("queued");
    let script = Script::meta(&storage, vec![Answer::Never]);
    let (got, held, r) = with_streams(&c, storage, script, async |client: streams::Client| {
        let s = client.open(lookup_envelope(1), false).await.expect("open");
        let mut queued = Vec::new();
        for i in 0..3_u8 {
            let body = Zeroizing::new(vec![0xD0, i]);
            queued.push(s.queue_event(body, i == 2).await.expect("queued"));
        }
        let mut sent = Vec::new();
        for q in queued {
            sent.push(q.sent().await);
        }
        sent
    });
    assert_eq!(got, vec![Ok(()), Ok(()), Ok(())], "each EVENT confirmed");
    assert_eq!(
        r.lb_events,
        vec![
            (vec![0xD0, 0], false),
            (vec![0xD0, 1], false),
            (vec![0xD0, 2], true)
        ],
        "storage received them in the order queued"
    );
    assert_eq!(held, Held::Stopped);
}

#[test]
fn an_event_beyond_the_credit_ends_the_session_and_fails_the_stream() {
    // DENY: 17 EVENTs against 16 credits, none returned yet: the lb's machine refuses the 17th (a PROTOCOL_VIOLATION
    // under SEAM-08 §3.6 rule 9), the session ends and the open stream fails. PRESERVE (same script, 16 events): no
    // violation, every event arrives and the session is still the lb's to stop.
    for (n, violation) in [(17u32, true), (16, false)] {
        let (c, storage) = case(&format!("unmetered{n}"));
        let script = Script::meta(&storage, vec![Answer::EventsUnmetered(n)]);
        let (got, held, r) = with_streams(&c, storage, script, async |client: streams::Client| {
            let mut s = client.open(lookup_envelope(1), true).await.expect("open");
            if violation {
                // `recv` returns each taken event's credit before it waits, and the lb's machine counts a credit from
                // when it grants it (machine.rs `grant_credit`), so consuming first would let a 17th event in
                // legitimately (a race, 47 of 300 in probe P1). Take nothing until the session has ended on the
                // 17th; its 16 queued events are still delivered after the route is dropped.
                tokio::time::timeout(Duration::from_secs(5), client.closed())
                    .await
                    .expect("the session ends on the 17th event");
            }
            let mut seen = 0u32;
            while seen < 16 {
                match s.recv().await {
                    Ok(streams::Inbound::Event { .. }) => seen += 1,
                    Ok(other) => panic!("unexpected {other:?}"),
                    Err(e) => return (seen, Some(e)),
                }
            }
            if violation {
                // the session is gone: the stream ends, never with a 17th frame
                (seen, s.recv().await.err())
            } else {
                (seen, None)
            }
        });
        assert_eq!(r.events_sent, n);
        if violation {
            assert_eq!(got.1, Some(streams::Ending::Lost), "the open stream fails");
            assert!(
                matches!(
                    held,
                    Held::Lost(SessionError::Protocol {
                        status: RpcStatus::ProtocolViolation,
                        ..
                    })
                ),
                "{held:?}"
            );
            assert_eq!(
                r.lb_session_error.map(|(s, _)| s),
                Some(RpcStatus::ProtocolViolation.to_wire())
            );
        } else {
            assert_eq!(got, (16, None));
            assert_eq!(held, Held::Stopped);
            assert_eq!(r.lb_session_error, None);
        }
    }
}

#[test]
fn a_request_over_max_frame_body_is_refused_before_a_stream_opens() {
    // DENY: an envelope one byte over the agreed max_frame_body is refused locally and nothing is sent. PRESERVE: the
    // same session then opens a stream and gets its answer.
    let (c, storage) = case("toolarge");
    let script = Script::meta(
        &storage,
        vec![Answer::Golden("meta-response-credential-answer")],
    );
    let (got, _, r) = with_streams(&c, storage, script, async |client: streams::Client| {
        let big = Zeroizing::new(vec![0u8; DEFAULT_MAX_FRAME_BODY as usize + 1]);
        let refused = client.open(big, true).await.err();
        let mut s = client.open(lookup_envelope(1), true).await.expect("open");
        let answered = matches!(
            s.recv().await,
            Ok(streams::Inbound::Response { end: true, .. })
        );
        (refused, answered)
    });
    assert_eq!(got, (Some(streams::OpenError::TooLarge), true));
    assert_eq!(r.meta.len(), 1, "only the second request reached storage");
}

/// (pilot goal 1, review H2) A stream the lb gives up on is cancelled and frees its slot. The double answers each
/// REQUEST with a terminal RESPONSE while the lb's half stays open, as storage does to a PUT it refuses before
/// `Accepted`.
/// - DENY: with `max_streams` 2, two such streams still held refuse a third open (`TooManyStreams`): an exit that sends
///   no CANCEL leaks the slot.
/// - PRESERVE: `abandon` sends one CANCEL with END_STREAM on each held stream (the double records both), and the next
///   open succeeds and is answered.
#[test]
fn an_abandoned_stream_is_cancelled_and_frees_its_slot() {
    let (c, storage) = case("abandon");
    let script = Script {
        max_streams: 2,
        ..Script::meta(
            &storage,
            vec![Answer::Golden("meta-response-credential-answer")],
        )
    };
    let (got, _, r) = with_streams(&c, storage, script, async |client: streams::Client| {
        let mut held = Vec::new();
        for i in 1..=2 {
            let mut s = client.open(lookup_envelope(i), false).await.expect("open");
            let answered = matches!(
                s.recv().await,
                Ok(streams::Inbound::Response { end: true, .. })
            );
            assert!(answered, "harness: stream {i} answered");
            held.push(s);
        }
        let leaked = client.open(lookup_envelope(3), true).await.err();
        let ids: Vec<u64> = held.iter().map(streams::Stream::id).collect();
        for s in &mut held {
            s.abandon(Zeroizing::new(vec![0x08, 0x01]));
        }
        // the abandonment runs on its own task: the slots free once the session has sent both CANCELs
        let mut reopened = None;
        for _ in 0..400 {
            match client.open(lookup_envelope(4), true).await {
                Ok(s) => {
                    reopened = Some(s);
                    break;
                }
                Err(streams::OpenError::TooManyStreams) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(e) => panic!("open after abandon: {e:?}"),
            }
        }
        let answered = match reopened {
            Some(mut s) => matches!(
                s.recv().await,
                Ok(streams::Inbound::Response { end: true, .. })
            ),
            None => false,
        };
        (leaked, answered, ids)
    });
    let (leaked, answered, ids) = got;
    assert_eq!(leaked, Some(streams::OpenError::TooManyStreams), "DENY");
    assert!(
        answered,
        "PRESERVE: a slot freed and the next stream answered"
    );
    let mut cancelled = r.cancels.clone();
    cancelled.sort_unstable();
    assert_eq!(
        cancelled,
        ids.iter().map(|id| (*id, true)).collect::<Vec<_>>(),
        "one CANCEL with END_STREAM per abandoned stream"
    );
}

/// R-E review M1 (XO, 8 November 2026), the drain an aborted relay GET hands its slots to (`Owned`'s drop calls
/// `abandon_then(cancel, move || slots.finish())`):
/// - ALLOW: a stream abandoned before storage answers runs `on_end` once the drain reaches storage's RESPONSE with
///   END_STREAM, the frame after which storage writes nothing (so the GET's slots go back to the pool and the session's
///   next GET relays).
/// - DENY: a stream storage never ends drops `on_end` uncalled when the session goes, so the slots are retired, never
///   returned while storage may still write them.
#[test]
fn an_abandoned_stream_runs_on_end_at_storages_terminal_frame_and_drops_it_if_none_comes() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    /// Records whether the closure that owns it was dropped (without being called, or after).
    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let flags = || Arc::new(AtomicBool::new(false));
    let (ran, never_ran, never_dropped) = (flags(), flags(), flags());
    let (c, storage) = case("abandon-then");
    let script = Script::meta(
        &storage,
        vec![
            Answer::Golden("meta-response-credential-answer"),
            Answer::Never,
        ],
    );
    let (ended, _, _) = with_streams(&c, storage, script, async |client: streams::Client| {
        let mut answered = client.open(lookup_envelope(1), false).await.expect("open");
        let r = Arc::clone(&ran);
        answered.abandon_then(Zeroizing::new(vec![0x08, 0x01]), move || {
            r.store(true, Ordering::SeqCst)
        });
        let mut silent = client.open(lookup_envelope(2), false).await.expect("open");
        let (n, guard) = (Arc::clone(&never_ran), Dropped(Arc::clone(&never_dropped)));
        silent.abandon_then(Zeroizing::new(vec![0x08, 0x01]), move || {
            let _guard = &guard;
            n.store(true, Ordering::SeqCst);
        });
        for _ in 0..400 {
            if ran.load(Ordering::SeqCst) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
    });
    assert!(ended, "ALLOW: on_end ran at storage's terminal RESPONSE");
    // the session is gone: the silent stream's drain ends without its terminal frame
    for _ in 0..400 {
        if never_dropped.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        never_dropped.load(Ordering::SeqCst),
        "DENY: the closure went with the drain"
    );
    assert!(
        !never_ran.load(Ordering::SeqCst),
        "DENY: never called without storage's terminal frame"
    );
}

/// #42 fix (c) (XO ruling, 8 November 2026): a declined relay GET ends the lb's half at `Accepted` (an EVENT with
/// END_STREAM, queued) while storage's half is still open, and keeps its slots to storage's terminal frame:
/// - ALLOW: storage receives that end of the lb's half, and a GET aborted after it still takes MED-1's path: the drain
///   runs `on_end` (the slots back to the pool) at storage's terminal RESPONSE.
/// - DENY: `on_end` has not run while storage's half is open, though the lb's half has ended (the script holds its
///   answer until the test has looked).
#[test]
fn an_early_end_of_the_lbs_half_still_returns_the_slots_only_at_storages_terminal_frame() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let ran = Arc::new(AtomicBool::new(false));
    let (c, storage) = case("early-end");
    let (release, held_answer) = std::sync::mpsc::channel();
    let mut script = Script::meta(
        &storage,
        vec![Answer::Golden("meta-response-credential-answer")],
    );
    script.release = Some(held_answer);
    let ((before, after), _, r) =
        with_streams(&c, storage, script, async |client: streams::Client| {
            let mut s = client.open(lookup_envelope(1), false).await.expect("open");
            // the declined GET's end of the lb's half, as `read_stream` queues it at `Accepted`
            let sent = s
                .queue_event(Zeroizing::new(vec![0xD0, 0x01]), true)
                .await
                .expect("queued");
            sent.sent().await.expect("sent");
            let r = Arc::clone(&ran);
            s.abandon_then(Zeroizing::new(vec![0x08, 0x01]), move || {
                r.store(true, Ordering::SeqCst)
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            let before = ran.load(Ordering::SeqCst);
            release.send(()).expect("release the answer");
            for _ in 0..400 {
                if ran.load(Ordering::SeqCst) {
                    return (before, true);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            (before, false)
        });
    assert!(
        !before,
        "DENY: the slots stay the stream's while storage's half is open"
    );
    assert!(after, "ALLOW: on_end ran at storage's terminal RESPONSE");
    assert_eq!(
        r.lb_events,
        vec![(vec![0xD0, 0x01], true)],
        "storage received the lb's early end of its half"
    );
}

/// (SEAM-08 0.14 revision 2, §3.28 "Frame budget") A structurally valid PUT `Dispatch` envelope: SEAM-08's golden
/// `dispatch-guards-32-max-bytes` case (`tools/fixture-ref/nvrpc_exec.py`, an oracle the lb's code did not write),
/// decoded and re-encoded with nv-stx-rpc's prost mirror, with `op` at its 16,384-byte SEAM-07 carriage bound (the
/// operation carries the target key), two more signed headers of 8,192 bytes each (16 KiB of headers), and the first
/// `folders` pairs of the golden 32-Folder guard set (1,052 bytes each, already sorted, so still canonical).
fn deep_dispatch(folders: usize, request_last: u8) -> (proto::Envelope, Zeroizing<Vec<u8>>) {
    let golden = acceptor::golden_exec("dispatch-guards-32-max-bytes");
    let mut e = proto::Envelope::decode(golden.as_slice()).expect("harness: the golden envelope");
    e.ids.as_mut().expect("harness: ids").request_id[15] = request_last;
    let Some(proto::envelope::Body::Dispatch(d)) = e.body.as_mut() else {
        panic!("harness: the golden case is not a Dispatch");
    };
    d.op.resize(16 * 1024, 0);
    let ev = d.evidence.as_mut().expect("harness: evidence");
    for (name, fill) in [(&b"x-amz-meta-f"[..], b'f'), (&b"x-amz-meta-g"[..], b'g')] {
        ev.signed_header_names.push(name.to_vec());
        ev.signed_header_values.push(vec![fill; 8 * 1024]);
    }
    let count = u32::try_from(folders).expect("harness: count");
    d.policy_guards = [
        &count.to_be_bytes()[..],
        &d.policy_guards[4..4 + folders * 1_052],
    ]
    .concat();
    let bytes = Zeroizing::new(e.encode_to_vec());
    (e, bytes)
}

/// The reference's fixed exec context (`tools/fixture-ref/nvrpc_exec.py` `FEATURES`: bits 0, 1 and 5).
fn exec_negotiated() -> FeatureSet {
    FeatureSet::EMPTY
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256)
}

#[test]
fn a_dispatch_with_a_worst_case_guard_set_over_max_frame_body_is_never_sent() {
    // DENY (revision 2 of SEAM-08's 0.14, §3.28 "Frame budget"; CT-RPC-02's sender half): a worst-case guard set
    // (32 Folder pairs, 33,668 B) beside a 16 KiB op and 16 KiB of signed headers encodes to 67,387 B (the reference
    // arithmetic), over the agreed default max_frame_body of 65,536 B. The envelope is structurally valid, so only its
    // size refuses it: streams::open answers TooLarge before the machine opens a stream, and storage receives nothing.
    // Observed as in a_request_over_max_frame_body_is_refused_before_a_stream_opens, plus the stream id: the same
    // session's next request is the lb's first stream, so the refused one spent none, and the session is still the
    // lb's to stop.
    let (e, big) = deep_dispatch(32, 1);
    let Some(proto::envelope::Body::Dispatch(d)) = &e.body else {
        panic!("harness: a Dispatch");
    };
    assert_eq!(d.policy_guards.len(), 33_668, "4 + 32 * 1,052");
    assert_eq!(big.len(), 67_387);
    assert!(big.len() > DEFAULT_MAX_FRAME_BODY as usize);
    assert!(
        nv_stx_rpc::exec::validate_envelope(&e, exec_negotiated()).is_ok(),
        "harness: the envelope is structurally valid; only its size may refuse it"
    );
    let (c, storage) = case("deepguards");
    let script = Script::meta(
        &storage,
        vec![Answer::Golden("meta-response-credential-answer")],
    );
    let (got, held, r) = with_streams(&c, storage, script, async |client: streams::Client| {
        let refused = client.open(big, true).await.err();
        let mut s = client.open(lookup_envelope(2), true).await.expect("open");
        let answered = matches!(
            s.recv().await,
            Ok(streams::Inbound::Response { end: true, .. })
        );
        (refused, answered)
    });
    assert_eq!(got, (Some(streams::OpenError::TooLarge), true));
    assert_eq!(r.meta.len(), 1, "storage received only the second request");
    assert_eq!(r.meta[0].request_id.last(), Some(&2));
    assert_eq!(
        Some(r.meta[0].stream),
        nv_stx_rpc::session::StreamIds::new(Side::Initiator).next_local(),
        "the refused envelope spent no stream id"
    );
    assert_eq!(r.lb_session_error, None);
    assert_eq!(held, Held::Stopped);
}

#[test]
fn a_dispatch_with_the_deepest_guard_set_that_fits_is_sent_whole() {
    // PRESERVE (revision 2 of SEAM-08's 0.14, §3.28 "Frame budget"): beside the same 16 KiB op and 16 KiB of headers,
    // 30 Folder pairs (31,564 B of guards) encode to 65,283 B, within 65,536 B, and the envelope is sent: storage
    // receives exactly those bytes on the lb's first stream and answers it. 31 pairs encode to 66,335 B, over the
    // bound, so 30 is the deepest set that fits (the reference arithmetic).
    let (e, fits) = deep_dispatch(30, 3);
    assert_eq!(fits.len(), 65_283);
    assert_eq!(deep_dispatch(31, 3).1.len(), 66_335);
    assert!(fits.len() <= DEFAULT_MAX_FRAME_BODY as usize);
    assert!(
        nv_stx_rpc::exec::validate_envelope(&e, exec_negotiated()).is_ok(),
        "harness: the envelope is structurally valid"
    );
    let sent = fits.to_vec();
    let (c, storage) = case("fitguards");
    let script = Script::meta(&storage, vec![Answer::Code(err::ERR_UNSUPPORTED)]);
    let (answered, held, r) = with_streams(&c, storage, script, async |client: streams::Client| {
        let mut s = client.open(fits, true).await.expect("open");
        matches!(
            s.recv().await,
            Ok(streams::Inbound::Response { end: true, .. })
        )
    });
    assert!(answered, "storage answered the Dispatch's stream");
    assert_eq!(r.meta.len(), 1);
    assert_eq!(r.meta[0].envelope, sent, "the Dispatch arrived whole");
    assert_eq!(
        Some(r.meta[0].stream),
        nv_stx_rpc::session::StreamIds::new(Side::Initiator).next_local()
    );
    assert_eq!(r.lb_session_error, None);
    assert_eq!(held, Held::Stopped);
}

/// Fills the lb's side of the pair until a 60,000-byte packet no longer fits; returns how many went in.
fn fill(sock: &Sock) -> usize {
    let mut n = 0;
    while sock
        .inner()
        .try_send(&[7u8; 60_000])
        .expect("harness: try_send")
    {
        n += 1;
        assert!(n < 1_000, "harness: the socket never filled");
    }
    n
}

/// Reads `n` packets from storage's side.
fn drain(st: &SeqpacketSocket, n: usize) {
    let mut buf = vec![0u8; 65_536];
    for _ in 0..n {
        st.recv(&mut buf).expect("harness: drain");
    }
}

#[test]
fn a_send_to_a_full_socket_waits_while_storage_progresses_then_goes_through() {
    // XO, 6 November 2026: a storage that stalls (a record sync) and then drains keeps its session. The peer reads
    // nothing for ~3.2 s, past one SEND_TIMEOUT slice and past this socket's 1.5 s idle budget, but sends the lb a
    // packet every 400 ms (progress), then drains
    let (lb, st) = pair("sendprog");
    let got = rt().block_on(async {
        let mut sock = Sock::new(lb, buffer_len(DecodeLimits::PRE_HELLO)).expect("the reader");
        sock.send_idle = Duration::from_millis(1_500);
        let queued = fill(&sock);
        let peer = std::thread::spawn(move || {
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(400));
                st.send(&[1u8; 8]).expect("harness: storage's packet");
            }
            drain(&st, queued + 1);
        });
        let t = Instant::now();
        let sent = sock.send(Zeroizing::new(vec![9u8; 60_000])).await;
        let took = t.elapsed();
        peer.join().expect("harness: the peer");
        (sent, took)
    });
    let (sent, took) = got;
    assert!(
        sent.is_ok(),
        "the send went through once storage drained: {sent:?}"
    );
    assert!(
        took > SEND_TIMEOUT && took > Duration::from_millis(1_500),
        "it outlived one slice and the idle budget, so progress kept it waiting: {took:?}"
    );
}

#[test]
fn a_send_to_a_peer_that_never_reads_or_sends_fails_after_the_idle_budget() {
    let (lb, st) = pair("sendidle");
    let got = rt().block_on(async {
        let mut sock = Sock::new(lb, buffer_len(DecodeLimits::PRE_HELLO)).expect("the reader");
        sock.send_idle = Duration::from_millis(1_500);
        fill(&sock);
        let t = Instant::now();
        let sent = sock.send(Zeroizing::new(vec![9u8; 60_000])).await;
        (sent, t.elapsed())
    });
    let (sent, took) = got;
    // DENY: no progress for the budget is a failed send (the session ends), never an endless wait
    assert!(
        matches!(&sent, Err(SeqpacketError::Io(e)) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
        "{sent:?}"
    );
    assert!(
        took >= Duration::from_millis(1_500) && took < Duration::from_secs(10),
        "{took:?}"
    );
    drop(st);
}

#[test]
fn the_reader_hands_each_packet_over_whole_and_exactly_sized() {
    // (a) of the lb GET profile (XO, 7 November 2026): each packet is handed to the session as it is (no copy, nothing
    // kept in the reader). A small packet gets a buffer of exactly its length; a window-sized one a pooled buffer
    // (the GET CPU step, XO 7 November 2026: no zero-fill, no allocation per frame). PRESERVE: the bytes are the
    // bytes sent, a packet over the bound is still refused as truncated (SEAM-08 INV-RPC-28), and EOF is still Closed
    let (lb, st) = pair("handover");
    let bound = 100_000;
    // the socket registers with the runtime's reactor: outside one it is an error, never a panic
    let (outside, _peer) = pair("noruntime");
    assert!(Sock::new(outside, bound).is_err());
    let small: Vec<u8> = (0..20u8).collect();
    let window: Vec<u8> = (0..HEADER_LEN + 65_536).map(|i| (i % 251) as u8).collect();
    st.send(&small).expect("send small");
    st.send(&window).expect("send window");
    st.send(&vec![7u8; bound + 1]).expect("send over the bound");
    rt().block_on(async move {
        let mut sock = Sock::new(lb, bound).expect("sock");
        for (want, cap) in [(&small, small.len()), (&window, POOL_BUF)] {
            match sock.recv().await {
                Rx::Packet(p) => {
                    assert_eq!(p.as_slice(), want.as_slice());
                    assert_eq!(
                        p.capacity(),
                        cap,
                        "a small packet's own buffer, or a pooled one"
                    );
                }
                _ => panic!("a packet"),
            }
        }
        assert!(matches!(sock.recv().await, Rx::Truncated(n) if n == bound + 1));
        drop(st);
        assert!(matches!(sock.recv().await, Rx::Closed));
    });
}

/// The bytes of a received packet, or a panic naming what came instead.
fn packet(got: Rx) -> Vec<u8> {
    match got {
        Rx::Packet(p) => p.to_vec(),
        Rx::Reset => panic!("Reset, not a packet"),
        Rx::Truncated(n) => panic!("Truncated({n}), not a packet"),
        Rx::Closed => panic!("Closed, not a packet"),
        Rx::Failed => panic!("Failed, not a packet"),
    }
}

#[test]
fn a_receive_dropped_while_it_waits_loses_no_packet() {
    // Lever 2 (the session reads the socket on its own task): `Sock::recv` sits in `select!`s (`Conn::recv_frame`, the
    // stream task), so a receive is dropped whenever another branch wins. DENY: a dropped receive has consumed nothing.
    // PRESERVE: every packet arrives once and in order
    const N: u32 = 2_000;
    let (lb, st) = pair("cancel");
    let (got, dropped) = rt().block_on(async move {
        let mut sock = Sock::new(lb, buffer_len(DecodeLimits::PRE_HELLO)).expect("sock");
        // (a) one receive waits on an empty socket and is dropped; the packet sent after it goes to the next one
        assert!(
            tokio::time::timeout(Duration::from_millis(20), sock.recv())
                .await
                .is_err(),
            "harness: nothing was sent yet"
        );
        st.send(b"after the dropped receive").expect("send");
        assert_eq!(packet(sock.recv().await), b"after the dropped receive");
        // (b) storage sends N numbered packets in bursts, while receives with a short deadline are dropped between them
        let peer = std::thread::spawn(move || {
            for i in 0..N {
                st.send(&i.to_be_bytes())
                    .expect("harness: storage's packet");
                if i % 50 == 0 {
                    std::thread::sleep(Duration::from_millis(3));
                }
            }
            st
        });
        let (mut got, mut dropped) = (Vec::new(), 0u32);
        let until = Instant::now() + Duration::from_secs(20);
        while got.len() < N as usize && Instant::now() < until {
            match tokio::time::timeout(Duration::from_micros(200), sock.recv()).await {
                Ok(ev) => {
                    let p = packet(ev);
                    got.push(u32::from_be_bytes(p.try_into().expect("4 bytes")));
                }
                Err(_) => dropped += 1,
            }
        }
        drop(peer.join().expect("harness: the peer"));
        (got, dropped)
    });
    assert!(
        dropped > 0,
        "harness: no receive was dropped while waiting, so this proves nothing"
    );
    assert_eq!(
        got,
        (0..N).collect::<Vec<_>>(),
        "after {dropped} dropped receives"
    );
}

#[test]
fn the_receive_maps_reset_truncated_and_eof() {
    // PRESERVE (the reader thread's mapping, now on the session's task): storage closes with the lb's packet unread,
    // so the first receive is `Reset` (Linux reports it first); the packets storage sent before it closed still
    // follow: one over the bound is `Truncated` with its full length (SEAM-08 INV-RPC-28), then a whole packet; then
    // EOF is `Closed`; DENY: nothing is received after it, every later receive is `Failed`
    let (lb, st) = pair("mapping");
    let bound = 1_000;
    rt().block_on(async move {
        let mut sock = Sock::new(lb, bound).expect("sock");
        st.send(&vec![1u8; bound + 1]).expect("over the bound");
        st.send(b"storage's last frame").expect("last");
        sock.inner()
            .send(b"a frame storage never reads")
            .expect("lb send");
        drop(st);
        assert!(matches!(sock.recv().await, Rx::Reset));
        assert!(matches!(sock.recv().await, Rx::Truncated(n) if n == bound + 1));
        assert_eq!(packet(sock.recv().await), b"storage's last frame");
        assert!(matches!(sock.recv().await, Rx::Closed));
        assert!(matches!(sock.recv().await, Rx::Failed));
        assert!(matches!(sock.recv().await, Rx::Failed));
    });
}

/// The calling thread's time on CPU so far (`/proc/thread-self/schedstat`, first field, ns).
fn thread_cpu_ns() -> u64 {
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .expect("harness: schedstat")
}

/// The test's poll window: long against a loaded builder's scheduling delays, so its CPU-time bounds hold.
const TEST_WINDOW: Duration = Duration::from_millis(200);

/// One receive under a timeout of four test windows that gets nothing, and the calling thread's CPU time it took.
async fn idle_receive(sock: &mut Sock) -> Duration {
    let cpu = thread_cpu_ns();
    assert!(
        tokio::time::timeout(TEST_WINDOW * 4, sock.recv())
            .await
            .is_err(),
        "nothing was sent"
    );
    Duration::from_nanos(thread_cpu_ns() - cpu)
}

#[test]
fn a_receive_spins_only_while_a_dispatch_waits_and_loses_nothing() {
    // The x86 64 KiB GET c1 attribution (XO, 8 November 2026; (b2)): after a Dispatch, a receive spins for storage's
    // answer instead of parking its worker, while at most POLL_MAX_WAITING sessions of the process wait. ALLOW: every
    // answer arrives, in order, and closes the window (the session task then yields to the request it woke) and
    // leaves the waiting count. DENY: no window before a Dispatch; with no answer the spin ends with the window (a
    // receive spends about one window on the CPU, then parks); an idle receive parks; with more sessions waiting
    // than POLL_MAX_WAITING it never spins, and a spin stops when the count rises; a dropped session leaves the count
    let (lb, st) = pair("pollwin");
    rt().block_on(async move {
        let mut sock = Sock::new(lb, buffer_len(DecodeLimits::PRE_HELLO)).expect("sock");
        let waiting = Arc::new(AtomicUsize::new(0));
        sock.waiting = Arc::clone(&waiting);
        sock.poll_window = TEST_WINDOW;
        assert!(!sock.polling(), "no window before a Dispatch");
        sock.send(Zeroizing::new(b"not a dispatch".to_vec()))
            .await
            .expect("send");
        assert!(!sock.polling(), "a send alone opens no window");
        let mut buf = [0u8; 64];
        assert_eq!(st.recv(&mut buf).expect("storage reads"), 14);
        for i in 0..100u32 {
            sock.arm_poll();
            assert!(sock.polling(), "the window opens with the Dispatch");
            assert_eq!(waiting.load(Ordering::Relaxed), 1, "this session waits");
            st.send(&i.to_be_bytes()).expect("storage answers");
            assert_eq!(packet(sock.recv().await), i.to_be_bytes());
            assert!(!sock.polling(), "the answer closed the window");
            assert_eq!(
                waiting.load(Ordering::Relaxed),
                0,
                "and the session left the count"
            );
        }
        // the window bounds the spin: nothing comes, the receive spins out the window and then parks
        sock.arm_poll();
        let spent = idle_receive(&mut sock).await;
        assert!(!sock.polling(), "the window passed");
        assert!(
            spent >= TEST_WINDOW / 4 && spent < TEST_WINDOW * 2,
            "a spin of about one window, then a park: {spent:?} on CPU in four windows"
        );
        // an idle session parks at once
        let spent = idle_receive(&mut sock).await;
        assert!(spent < TEST_WINDOW / 4, "an idle receive parks: {spent:?}");
        // and a later packet still arrives through the readiness wait, leaving the count
        st.send(b"later").expect("storage sends");
        assert_eq!(packet(sock.recv().await), b"later");
        assert_eq!(waiting.load(Ordering::Relaxed), 0);
        // more sessions waiting than POLL_MAX_WAITING: an armed receive does not spin
        waiting.store(POLL_MAX_WAITING, Ordering::Relaxed);
        sock.arm_poll();
        assert_eq!(waiting.load(Ordering::Relaxed), POLL_MAX_WAITING + 1);
        let spent = idle_receive(&mut sock).await;
        assert!(
            spent < TEST_WINDOW / 4,
            "over the bound a receive parks without spinning: {spent:?}"
        );
        st.send(b"over").expect("storage sends");
        assert_eq!(packet(sock.recv().await), b"over");
        assert_eq!(waiting.load(Ordering::Relaxed), POLL_MAX_WAITING);
        // a spin stops as soon as more sessions wait: two more join 10 ms into it
        waiting.store(0, Ordering::Relaxed);
        sock.arm_poll();
        let joins = Arc::clone(&waiting);
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            joins.fetch_add(POLL_MAX_WAITING, Ordering::Relaxed);
        });
        let spent = idle_receive(&mut sock).await;
        late.join().expect("harness: the joining thread");
        assert!(
            spent < TEST_WINDOW / 2,
            "the spin stopped when the count rose: {spent:?}"
        );
        // a session dropped while it waits leaves the count
        assert_eq!(waiting.load(Ordering::Relaxed), POLL_MAX_WAITING + 1);
        drop(sock);
        assert_eq!(waiting.load(Ordering::Relaxed), POLL_MAX_WAITING);
    });
}

#[test]
fn a_body_phase_tail_polls_within_its_window_under_the_waiting_bound_and_lets_the_woken_request_run()
 {
    // ab31 (XO, 9 November 2026): after a packet that leaves a stream open, the receive polls for storage's next one
    // for the tail window, counted with the Dispatch waiters and stopped above POLL_MAX_WAITING. ALLOW: packets arrive
    // in order, each closes the tail and leaves the count; while the tail polls, another task on this (single-thread)
    // runtime runs, so the request a packet woke is never held behind the poll. DENY: a tail switched off (window 0)
    // arms nothing; a tail never replaces an open Dispatch window; with nothing it polls about one window and then
    // parks, leaving the count; over the bound it never polls
    let (lb, st) = pair("polltail");
    let st = Arc::new(st);
    rt().block_on(async move {
        let mut sock = Sock::new(lb, buffer_len(DecodeLimits::PRE_HELLO)).expect("sock");
        let waiting = Arc::new(AtomicUsize::new(0));
        sock.waiting = Arc::clone(&waiting);
        sock.poll_window = TEST_WINDOW;
        // DENY: switched off, a body packet arms nothing
        sock.tail_window = Duration::ZERO;
        sock.arm_tail();
        assert!(!sock.polling(), "the tail is off");
        assert_eq!(waiting.load(Ordering::Relaxed), 0);
        sock.tail_window = TEST_WINDOW;
        // DENY: an open Dispatch window stays a Dispatch window (its spin, not the tail's poll)
        sock.arm_poll();
        sock.arm_tail();
        assert!(sock.polling() && !sock.tail.load(Ordering::Relaxed));
        assert_eq!(waiting.load(Ordering::Relaxed), 1);
        st.send(b"answer").expect("storage answers");
        assert_eq!(packet(sock.recv().await), b"answer");
        // ALLOW: body packets in order; each closes the tail and leaves the count
        for i in 0..100u32 {
            sock.arm_tail();
            assert!(sock.polling() && sock.tail.load(Ordering::Relaxed));
            assert_eq!(
                waiting.load(Ordering::Relaxed),
                1,
                "a tailing session waits"
            );
            st.send(&i.to_be_bytes()).expect("storage sends");
            assert_eq!(packet(sock.recv().await), i.to_be_bytes());
            assert!(!sock.polling(), "the packet closed the tail");
            assert_eq!(waiting.load(Ordering::Relaxed), 0);
        }
        // ALLOW: the tail yields. The packet comes from a task of this same thread, which runs only if the polling
        // receive yields; without the yield it would wait for the window to pass
        sock.arm_tail();
        let peer = Arc::clone(&st);
        let woken = tokio::spawn(async move {
            peer.send(b"from the woken task").expect("the task sends");
        });
        let t = Instant::now();
        assert_eq!(packet(sock.recv().await), b"from the woken task");
        assert!(
            t.elapsed() < TEST_WINDOW / 2,
            "the task ran while the tail polled: {:?}",
            t.elapsed()
        );
        woken.await.expect("harness: the task");
        // DENY: nothing comes; the tail polls about one window, then parks and leaves the count
        sock.arm_tail();
        let spent = idle_receive(&mut sock).await;
        assert!(!sock.polling(), "the tail passed");
        assert_eq!(
            waiting.load(Ordering::Relaxed),
            0,
            "a passed tail leaves the count"
        );
        assert!(
            spent >= TEST_WINDOW / 4 && spent < TEST_WINDOW * 2,
            "a poll of about one window, then a park: {spent:?} on CPU in four windows"
        );
        // DENY: with POLL_MAX_WAITING sessions already waiting, a tail is not even armed (no count, no window), and
        // the receive parks without polling
        waiting.store(POLL_MAX_WAITING, Ordering::Relaxed);
        sock.arm_tail();
        assert!(!sock.polling(), "over the bound no tail opens");
        assert_eq!(waiting.load(Ordering::Relaxed), POLL_MAX_WAITING);
        let spent = idle_receive(&mut sock).await;
        assert!(
            spent < TEST_WINDOW / 4,
            "over the bound a receive parks without polling: {spent:?}"
        );
        st.send(b"over").expect("storage sends");
        assert_eq!(packet(sock.recv().await), b"over");
        assert_eq!(waiting.load(Ordering::Relaxed), POLL_MAX_WAITING);
        // DENY (review MED): a tail whose poll stops because more sessions join parks, and leaves the count when its
        // window passes, so a stalled stream never keeps #1476's spin off for the process
        waiting.store(0, Ordering::Relaxed);
        sock.arm_tail();
        assert_eq!(waiting.load(Ordering::Relaxed), 1);
        let joins = Arc::clone(&waiting);
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            joins.fetch_add(POLL_MAX_WAITING, Ordering::Relaxed);
        });
        let spent = idle_receive(&mut sock).await;
        late.join().expect("harness: the joining thread");
        assert!(
            spent < TEST_WINDOW / 2,
            "the tail stopped polling when the count rose: {spent:?}"
        );
        assert_eq!(
            waiting.load(Ordering::Relaxed),
            POLL_MAX_WAITING,
            "the parked tail left the count when its window passed"
        );
    });
}

#[test]
fn the_tail_switch_reads_0_and_1_and_keeps_the_default_otherwise() {
    use std::ffi::OsStr;
    let default = cfg!(target_arch = "x86_64");
    assert_eq!(tail_wanted(None), default);
    assert!(!tail_wanted(Some(OsStr::new("0"))));
    assert!(tail_wanted(Some(OsStr::new("1"))));
    assert_eq!(tail_wanted(Some(OsStr::new("yes"))), default);
}

#[test]
fn the_drain_after_the_session_drops_is_bounded_and_ends() {
    // Conn::drop shuts the lb's write side (storage reads EOF), and a short drain thread keeps the socket open while it
    // discards what storage still sends, so storage reads the lb's last frame rather than a reset. The oracle is
    // storage's own send: it goes through while the drain holds the socket, and fails once the drain has ended and
    // the socket is closed. (a) Storage sends a few packets and goes quiet: the drain ends after one READ_SLICE.
    // (b) Storage never stops sending: the drain still ends, after at most DRAIN_MAX_FRAMES packets
    for flood in [false, true] {
        let (lb, st) = pair(if flood { "drainflood" } else { "drainquiet" });
        rt().block_on(async move {
            let sock = Sock::new(lb, buffer_len(DecodeLimits::PRE_HELLO)).expect("sock");
            drop(Conn::new(
                sock,
                Session::new(Side::Initiator, SessionConfig::default(), 0),
            ));
        });
        let mut buf = [0u8; 64];
        assert!(
            matches!(st.recv(&mut buf), Err(SeqpacketError::Closed)),
            "storage reads EOF: the lb shut its write side"
        );
        let t = Instant::now();
        // PRESERVE: the socket is still open after the drop (no drain would close it at once, and this send would fail)
        for _ in 0..3 {
            st.send(b"after the drop")
                .expect("the drain holds the socket");
        }
        if flood {
            // DENY: a storage that never stops sending does not keep the drain (and the socket) alive
            let ended = loop {
                if t.elapsed() > Duration::from_secs(10) {
                    break false;
                }
                match st.try_send(b"more") {
                    Err(_) => break true,
                    Ok(_) => std::thread::sleep(Duration::from_micros(200)),
                }
            };
            assert!(ended, "the drain did not end under a flood");
        } else {
            // DENY: once storage is quiet for one READ_SLICE, the drain ends and the socket closes (the probe is
            // sent only after the wait, so it cannot itself keep the drain going)
            std::thread::sleep(READ_SLICE * 5 / 2);
            assert!(
                st.send(b"probe").is_err(),
                "the drain outlived a quiet storage"
            );
        }
    }
}

#[test]
fn received_frames_reuse_pooled_buffers_and_show_only_their_own_packet() {
    // D36 GET CPU (XO, 7 November 2026). PRESERVE: a packet is received whole into a pooled buffer (no zero-fill), and
    // the buffer its dropped Body returns is the one the next receive uses, with no new allocation. DENY: the reused
    // buffer's frame is exactly the next, shorter packet (the earlier frame's bytes are not part of it), a packet over
    // the bound is refused as truncated, and a buffer under POOL_MIN is not kept. A packet under POOL_MIN gets its
    // own buffer of exactly its length, which the pool does not keep; a packet larger than the pooled buffer replaces
    // it with one of its own size, which is reused in turn.
    let (lb, st) = pair("pool");
    let pool = Arc::new(RecvPool::new());
    let first: Vec<u8> = (0..5_000u32)
        .map(|i| u8::try_from(i % 251 + 1).expect("byte"))
        .collect();
    st.send(&first).expect("send");
    let mut p = recv_frame(&lb, &pool, first.len(), POOL_BUF).expect("recv");
    assert_eq!(&p[..], &first[..]);
    assert_eq!(p.capacity(), POOL_BUF, "a pool-sized buffer");
    let at = p.as_ptr();
    let frame = std::mem::take(&mut *p);
    drop(streams::Body::pooled(frame, HEADER_LEN, Arc::clone(&pool)));
    assert_eq!(
        pool.free.lock().expect("pool").len(),
        1,
        "the dropped body's buffer came back"
    );
    let second = vec![0xA5u8; POOL_MIN];
    st.send(&second).expect("send");
    let q = recv_frame(&lb, &pool, second.len(), POOL_BUF).expect("recv");
    assert_eq!(q.as_ptr(), at, "the same buffer, reused");
    assert_eq!(&q[..], &second[..], "only the new packet's bytes");
    assert!(pool.free.lock().expect("pool").is_empty());
    // a small packet: its own buffer of exactly its length, freed when given back
    st.send(b"0123456789").expect("send");
    let mut s = recv_frame(&lb, &pool, 10, POOL_BUF).expect("recv");
    assert_eq!((&s[..], s.capacity()), (&b"0123456789"[..], 10));
    pool.give(std::mem::take(&mut *s));
    assert!(pool.free.lock().expect("pool").is_empty());
    // over the bound: refused as truncated, as `SeqpacketSocket::recv` does, and the buffer goes back
    st.send(&first).expect("send");
    assert!(matches!(
        recv_frame(&lb, &pool, POOL_MIN, POOL_MIN),
        Err(SeqpacketError::Truncated { len }) if len == first.len()
    ));
    assert_eq!(pool.free.lock().expect("pool").len(), 1);
    // a buffer under POOL_MIN is freed, never pooled
    pool.give(Vec::with_capacity(POOL_MIN - 1));
    assert_eq!(pool.free.lock().expect("pool").len(), 1);
    // frames larger than a pooled buffer (a larger negotiated window): the small buffer is replaced by one of the
    // frame's size, which the next large frame then reuses (nv-stx's stage-1 windows of up to about 416 KiB)
    let big: Vec<u8> = (0..POOL_BUF + 10_000)
        .map(|i| u8::try_from(i % 241).expect("byte"))
        .collect();
    st.send(&big).expect("send");
    let mut b = recv_frame(&lb, &pool, big.len(), big.len() + 1).expect("recv");
    assert_eq!((&b[..], b.capacity()), (&big[..], big.len()));
    assert!(
        pool.free.lock().expect("pool").is_empty(),
        "the small one was freed"
    );
    let at = b.as_ptr();
    pool.give(std::mem::take(&mut *b));
    st.send(&big[..POOL_BUF + 5_000]).expect("send");
    let c = recv_frame(&lb, &pool, POOL_BUF + 5_000, big.len() + 1).expect("recv");
    assert_eq!(c.as_ptr(), at, "the large buffer, reused");
    assert_eq!(
        &c[..],
        &big[..POOL_BUF + 5_000],
        "only the new packet's bytes"
    );
    drop(q);
}

#[test]
fn a_stream_frame_is_wiped_once_dropped_unless_its_consumer_took_it_as_payload() {
    // SEAM-08 INV-RPC-19: the split agreed with lane nv-stx6. DENY: a control or other non-payload frame (a RESPONSE
    // may carry a CredentialAnswer's signing key, an Accepted the payload-channel token) is wiped by its Body's real
    // `Drop` (streams::DROPPED holds what the drop left). PRESERVE: a frame its consumer decoded as a WindowPosted keeps
    // its bytes (object payload, never wiped per frame); the body is the frame after its header, moved, not copied
    let left = || {
        streams::DROPPED
            .with(|d| d.borrow_mut().take())
            .expect("the drop left its frame")
    };
    let frame: Vec<u8> = (1..=HEADER_LEN as u8 + 8).collect();
    let at = frame.as_ptr();
    let secret = frame.clone();
    let body = streams::Body::of_frame(frame, HEADER_LEN);
    assert_eq!(body.as_slice(), &secret[HEADER_LEN..]);
    assert_eq!(
        body.as_slice().as_ptr(),
        at.wrapping_add(HEADER_LEN),
        "moved, not copied"
    );
    drop(body);
    let wiped = left();
    assert_eq!(wiped.as_ptr(), at, "the frame's own buffer");
    assert_eq!(wiped.len(), secret.len());
    assert!(
        wiped.iter().all(|&b| b == 0),
        "a non-payload frame is wiped by its drop"
    );
    let mut body = streams::Body::of_frame(secret.clone(), HEADER_LEN);
    body.payload();
    drop(body);
    assert_eq!(left(), secret, "a payload frame keeps its bytes");
    // The same split on the product's path, a pooled Body (the reader's buffers): DENY: a non-payload frame is wiped
    // before its buffer goes back to the pool. PRESERVE: the buffer does go back, and a payload frame is not wiped
    let pool = std::sync::Arc::new(RecvPool::new());
    let pooled = |bytes: &[u8]| {
        let mut v = Vec::with_capacity(POOL_BUF);
        v.extend_from_slice(bytes);
        v
    };
    let frame = pooled(&secret);
    let at = frame.as_ptr();
    drop(streams::Body::pooled(
        frame,
        HEADER_LEN,
        std::sync::Arc::clone(&pool),
    ));
    let wiped = left();
    assert_eq!(wiped.len(), secret.len());
    assert!(
        wiped.iter().all(|&b| b == 0),
        "a pooled non-payload frame is wiped before its buffer is reused"
    );
    let back = pool
        .free
        .lock()
        .expect("pool")
        .pop()
        .expect("the buffer went back");
    assert_eq!(
        (back.as_ptr(), back.len()),
        (at, secret.len()),
        "its own buffer, holding its frame's length of zeroes until `take` empties it"
    );
    assert!(back.iter().all(|&b| b == 0));
    let mut body = streams::Body::pooled(pooled(&secret), HEADER_LEN, std::sync::Arc::clone(&pool));
    body.payload();
    drop(body);
    assert_eq!(left(), secret, "a pooled payload frame keeps its bytes");
    assert_eq!(pool.free.lock().expect("pool").len(), 1);
}

#[test]
fn an_event_body_is_wiped_unless_the_put_window_post_built_it_as_payload() {
    // SEAM-08 INV-RPC-19: lane nv-stx's ruling on the lb PUT relay cut; the class is picked by type, never from the
    // bytes. DENY: an envelope carrying an Authorization value, handed over as `Zeroizing` and converted by `From`/`Into`
    // (the GET call sites' path), is the secret class, and so is its packet. PRESERVE: a PUT window's `WindowPosted` built
    // by `EventBody::payload` is the payload class, and its packet is a plain allocation. A clone (the `NoCredit` resend
    // handle) shares the one allocation: nothing is copied, so a secret body is wiped once, when its last handle drops
    let header = |len: usize| {
        FrameHeader::new(
            FrameType::Event,
            0,
            1,
            u32::try_from(len).expect("len"),
            DecodeLimits::PRE_HELLO,
        )
        .expect("header")
    };
    let envelope = b"authorization: AWS4-HMAC-SHA256 Credential=NXEXAMPLE/20261107".to_vec();
    let secret: streams::EventBody = Zeroizing::new(envelope.clone()).into();
    assert!(!secret.is_payload(), "From<Zeroizing> is always secret");
    let resend = secret.clone();
    assert_eq!(
        resend.as_slice().as_ptr(),
        secret.as_slice().as_ptr(),
        "a clone shares the secret allocation, never copies it"
    );
    let packet = Outgoing::frame(
        &header(envelope.len()),
        secret.as_slice(),
        secret.is_payload(),
    );
    assert!(
        matches!(packet, Outgoing::Wiped(_)),
        "a secret body's packet is wiped"
    );
    assert_eq!(&packet.as_slice()[HEADER_LEN..], envelope.as_slice());

    use nv_stx_rpc::proto::exec as px;
    let window = px::StreamEvent {
        event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
            seq: 3,
            logical_offset: 0,
            len: 4,
            window: vec![1, 2, 3, 4],
            crc32c: 0,
        })),
    }
    .encode_to_vec();
    let payload = streams::EventBody::payload(window.clone());
    assert!(payload.is_payload());
    assert_eq!(
        payload.clone().as_slice().as_ptr(),
        payload.as_slice().as_ptr()
    );
    let packet = Outgoing::frame(
        &header(window.len()),
        payload.as_slice(),
        payload.is_payload(),
    );
    assert!(
        matches!(packet, Outgoing::Plain(_)),
        "a PUT window's packet is plain"
    );
    assert_eq!(&packet.as_slice()[HEADER_LEN..], window.as_slice());
}

#[test]
fn a_pooled_payload_frame_is_wiped_before_another_stream_can_reuse_its_buffer() {
    // Rule (SEAM-09 INV-TR-05; XO ruling, 7 November 2026): a session's exec streams carry every namespace's requests, so the
    // buffer of namespace A's payload frame may next receive namespace B's frame. ALLOW: A's payload body reads its own
    // bytes while it lives, and B's frame, received into the same buffer, reads exactly B's bytes. DENY: once A's body
    // is dropped, the buffer the pool keeps holds no byte of A's (all zero over A's length) before B is handed it
    // (`GIVEN` is what the real `give` kept; removing its wipe fails this).
    let (lb, st) = pair("poolwipe");
    let pool = Arc::new(RecvPool::new());
    let a: Vec<u8> = (0..20_000u32)
        .map(|i| u8::try_from(i % 250 + 1).expect("byte"))
        .collect();
    st.send(&a).expect("send");
    let mut p = recv_frame(&lb, &pool, a.len(), POOL_BUF).expect("recv");
    let at = p.as_ptr();
    let mut body = streams::Body::pooled(std::mem::take(&mut *p), HEADER_LEN, Arc::clone(&pool));
    body.payload();
    assert_eq!(body.as_slice(), &a[HEADER_LEN..], "A reads its own payload");
    drop(body);
    let kept = GIVEN
        .with(|g| g.borrow_mut().take())
        .expect("the buffer went back to the pool");
    assert_eq!(kept.len(), a.len());
    assert!(
        kept.iter().all(|&x| x == 0),
        "no byte of A's payload is kept for the next stream"
    );
    let b = vec![0x5Au8; POOL_MIN];
    st.send(&b).expect("send");
    let q = recv_frame(&lb, &pool, b.len(), POOL_BUF).expect("recv");
    assert_eq!(q.as_ptr(), at, "B is handed A's buffer");
    assert_eq!(&q[..], &b[..], "B reads exactly its own bytes");
}

#[test]
fn a_fill_refused_part_way_leaves_no_byte_of_any_earlier_stream_in_the_pooled_buffer() {
    // Rule (SEAM-09 INV-TR-05; the XO's order of 8 November 2026 for the 1 MiB win-back): a fill that does not complete
    // (here a packet over the session's bound, which the kernel still copies into the buffer as far as it fits) leaves
    // no byte of the stream that used the buffer before, and none of its own, for the next one. DENY: after A's payload
    // frame and C's refused fill, the buffer the pool keeps is all zero over every byte C wrote (`GIVEN`, the real
    // `give`'s copy), and A's bytes beyond C's are zero too. ALLOW: B, shorter than both, then reads exactly its bytes
    let (lb, st) = pair("poolabort");
    let pool = Arc::new(RecvPool::new());
    let a = vec![0xA1u8; 20_000];
    st.send(&a).expect("send");
    let mut p = recv_frame(&lb, &pool, a.len(), POOL_BUF).expect("recv");
    let at = p.as_ptr();
    let mut body = streams::Body::pooled(std::mem::take(&mut *p), HEADER_LEN, Arc::clone(&pool));
    body.payload();
    drop(body);
    let kept = GIVEN
        .with(|g| g.borrow_mut().take())
        .expect("A's buffer kept");
    assert!(kept.iter().all(|&x| x == 0), "A's payload kept for reuse");
    // C: a 30,000-byte packet over a 4 KiB bound, received into A's buffer and refused part-way
    let c = vec![0xC3u8; 30_000];
    st.send(&c).expect("send");
    assert!(matches!(
        recv_frame(&lb, &pool, POOL_MIN, POOL_MIN),
        Err(SeqpacketError::Truncated { len }) if len == c.len()
    ));
    let kept = GIVEN
        .with(|g| g.borrow_mut().take())
        .expect("C's buffer kept");
    assert_eq!(kept.len(), c.len(), "the bytes C's fill wrote");
    assert!(
        kept.iter().all(|&x| x == 0),
        "a refused fill's bytes are kept for the next stream"
    );
    let b = vec![0x5Bu8; POOL_MIN];
    st.send(&b).expect("send");
    let q = recv_frame(&lb, &pool, b.len(), POOL_BUF).expect("recv");
    assert_eq!(q.as_ptr(), at, "B is handed the same buffer");
    assert_eq!(&q[..], &b[..], "B reads exactly its own bytes");
}

#[test]
fn a_released_buffer_reads_all_zero_through_the_pool_before_reuse() {
    // Rule (SEAM-09 INV-TR-05; the XO's order of 8 November 2026): the clear must not be optimised away. `GIVEN` is a
    // copy `give` takes after the clear, so it would show zeroes even if the compiler dropped stores it could prove the
    // pool never reads back; this reads the pool's own kept buffer in place instead, and `cargo test --release` runs
    // it with the optimiser on. DENY: every byte the stream wrote reads zero in the memory the pool hands out next.
    // ALLOW: the pool keeps that very buffer, and `take` hands it out empty with its capacity
    let pool = RecvPool::new();
    let mut v = Vec::with_capacity(POOL_BUF);
    v.extend(std::iter::repeat_n(0xE7u8, POOL_BUF));
    let at = v.as_ptr();
    pool.give(v);
    let kept = pool.kept().expect("the pool keeps the buffer");
    assert_eq!(kept.len(), POOL_BUF, "every byte the stream wrote");
    assert!(
        kept.iter().all(|&x| x == 0),
        "the pool's own memory is zero before the buffer is reused"
    );
    let again = pool.take(POOL_MIN);
    assert_eq!(
        (again.as_ptr(), again.len()),
        (at, 0),
        "the same buffer, handed out empty"
    );
    assert!(again.capacity() >= POOL_BUF);
}

/// The second lb on one storage (bed, 13 November 2026: storage logged 40 sessions ready, then its session limit, and
/// the second lb died at "start (exec pool)" with "storage session ended", why "send"). Storage here is
/// [`acceptor::spawn_limited`], storage's limit of 40 with a further connection closed at once. Both lbs are this
/// test's one bed identity starting twice, which storage does not tell apart: the limit counts sessions, not lbs.
#[cfg(feature = "provider-cp-021")]
mod session_share {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::acceptor::{LimitReport, spawn_limited};
    use super::*;
    use crate::config::{META_SESSIONS, STORAGE_MAX_SESSIONS, exec_sessions_for};

    /// One lb's start sessions, held: the first, the exec pool and the META-only ones.
    type Started = (Ready, Vec<(usize, Ready)>, Vec<(usize, Ready)>);

    /// One lb's start at `share` on the case's one target, in `start_client`'s order: the first session, then
    /// [`establish_pool`] with the configured pool (`exec_sessions_for`) and main's META rule.
    async fn start(c: &Case, share: u32) -> Result<Started, StartError> {
        let p = params(20_000);
        let exec = exec_sessions_for(share).expect("harness: a share 1-7");
        let meta = if exec > 1 { META_SESSIONS } else { 0 };
        let first = establish(&c.me, &c.inputs, &p)
            .await
            .map_err(|e| c.inputs.first_refused(share, e))?;
        let (more, meta_only) = establish_pool(
            &c.me,
            std::slice::from_ref(&c.inputs),
            &p,
            exec,
            meta,
            share,
        )
        .await?;
        Ok((first, more, meta_only))
    }

    fn held((_, more, meta_only): &Started) -> usize {
        1 + more.len() + meta_only.len()
    }

    /// Runs `lbs` starts one after another against one storage of `limit` sessions, each holding its sessions.
    fn run(tag: &str, limit: u32, lbs: &[u32]) -> (Vec<Result<Started, StartError>>, LimitReport) {
        let (c, storage) = case(tag);
        let stop = Arc::new(AtomicBool::new(false));
        let h = spawn_limited(&c.inputs.path, storage, limit as usize, stop.clone());
        let out = rt().block_on(async {
            let mut out = Vec::new();
            for &share in lbs {
                out.push(start(&c, share).await);
            }
            out
        });
        stop.store(true, Ordering::Release);
        (out, h.join().expect("harness: the acceptor thread"))
    }

    #[test]
    fn deny_a_second_lb_at_the_default_share_is_refused_by_name_when_storage_is_full() {
        // DENY: the first lb at the default share holds 36 of storage's 40 (52 of 56 on a generic host); the second
        // forms 4 more, then storage
        // closes the next connection at once. The start ends with a named error: target 0, the 4 opened, the share,
        // a suspected session limit, and today's exit code (75)
        let (out, r) = run("share-deny", STORAGE_MAX_SESSIONS, &[1, 1]);
        let mut out = out.into_iter();
        let a = out
            .next()
            .expect("lb a")
            .expect("lb a forms its whole pool");
        let exec1 = exec_sessions_for(1).expect("share 1") as usize;
        assert_eq!(held(&a), exec1 + 4, "{exec1} exec + 4 META-only");
        assert_eq!(
            STORAGE_MAX_SESSIONS as usize - held(&a),
            4,
            "the second lb's room"
        );
        let e = match out.next().expect("lb b") {
            Ok(b) => panic!("lb b formed {} sessions past storage's limit", held(&b)),
            Err(e) => e,
        };
        assert_eq!(e.phase, "start (exec pool)", "{e:?}");
        assert_eq!((e.target, e.opened, e.lbs_per_storage), (0, 4, 1), "{e:?}");
        assert!(e.socket.ends_with("run/storage/rpc.sock"), "{e:?}");
        assert!(e.session_limit_suspected(), "{e:?}");
        assert!(
            matches!(e.error, SessionError::Closed | SessionError::Transport(_)),
            "storage's close, no SESSION_ERROR: {e:?}"
        );
        assert_eq!(e.exit_code(), EXIT_TEMPFAIL);
        assert!(
            SESSION_LIMIT_HINT.contains("lbs_per_storage")
                && SESSION_LIMIT_HINT.contains(&format!("({STORAGE_MAX_SESSIONS})"))
                && SESSION_LIMIT_HINT.contains("may be"),
            "{SESSION_LIMIT_HINT}"
        );
        // the oracle, storage's side: every session ready, at least the next connection closed unserved
        assert_eq!(r.ready, STORAGE_MAX_SESSIONS as usize, "{r:?}");
        assert!(r.refused >= 1, "{r:?}");
        // PRESERVE: a start that failed another way (no connection, no answer, a local failure) is not called a
        // session limit, and keeps its own exit code
        for (error, code) in [
            (SessionError::Connect, EXIT_TEMPFAIL),
            (SessionError::Timeout, EXIT_TEMPFAIL),
            (SessionError::Local("entropy"), EXIT_SOFTWARE),
        ] {
            let other = StartError {
                error: error.clone(),
                ..e.clone()
            };
            assert!(!other.session_limit_suspected(), "{error:?}");
            assert_eq!(other.exit_code(), code, "{error:?}");
        }
    }

    #[test]
    fn allow_two_lbs_at_share_two_both_form_every_session_on_one_storage() {
        // ALLOW: at lbs_per_storage 2 each lb holds 15 exec + 4 META-only = 19, so both form their whole pool and
        // storage holds 38 of its 40, one slot left for a re-established session (generic host: 23 + 4 = 27 each, 54
        // of 56)
        let (out, r) = run("share-allow", STORAGE_MAX_SESSIONS, &[2, 2]);
        let exec2 = exec_sessions_for(2).expect("share 2") as usize;
        assert_eq!(
            STORAGE_MAX_SESSIONS as usize - 2 * (exec2 + 4),
            2,
            "two slots left"
        );
        for (lb, s) in out.iter().enumerate() {
            let s = s.as_ref().unwrap_or_else(|e| panic!("lb {lb}: {e:?}"));
            assert_eq!(held(s), exec2 + 4, "lb {lb}");
            assert_eq!(
                (s.1.len(), s.2.len()),
                (exec2 - 1, 4),
                "lb {lb}: the pool beside the first, and META"
            );
        }
        assert_eq!(
            r,
            LimitReport {
                ready: 2 * (exec2 + 4),
                refused: 0
            }
        );
    }
}

// ---- WP-D3-17 L2a review M1: a session replaced on a refreshed decision drains to empty, bounded by its not_after ----

/// Envelope `n` of the drain tests (each its own request id; the stream layer does not read it).
fn drain_envelope(n: u8) -> Zeroizing<Vec<u8>> {
    lookup_envelope(n)
}

/// L2a review M1, ALLOW (scaled timings): a session told to drain (`serve_exec`'s `drain`, as `main::reform` does once
/// the pool and META hold its successor) with its bound (the old decision's `not_after`) 10 s away keeps every open
/// stream to its end, however long storage holds it: a long GET (opened before the rollover; storage holds its answer,
/// then sends 3 window EVENTs and the terminal RESPONSE), a long PUT (opened before; its upload windows are sent while
/// the session drains, then storage answers) and a multipart Complete in flight at the rollover (its Dispatch opened
/// after the drain began, by the request that already held the session, as a Complete's follows its ReserveCredits).
/// Storage holds all three 1.5 s past the drain signal (scaled for the old 30 s cut, which cut a stream at any length);
/// each ends with its own terminal RESPONSE, never `Lost` (no ambiguous outcome). Only then, with no stream open and
/// no handle left, the session sends GOAWAY and ends `Stopped`, well before its bound.
#[test]
fn l2a_m1_a_replaced_session_drains_its_open_streams_to_their_end_then_goaway() {
    let (c, storage) = case("m1-drain");
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let golden = Answer::Golden("meta-response-credential-answer");
    let script = Script {
        batch: 3,
        release: Some(release_rx),
        ..Script::meta(&storage, vec![Answer::Events(3), golden, golden])
    };
    let h = acceptor::spawn(&c.inputs.path, storage, script);
    let (out, held, took) = rt().block_on(async {
        let ready = establish(&c.me, &c.inputs, &params(10_000))
            .await
            .expect("harness: a Ready session");
        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<tokio::time::Instant>();
        let (client, _exec, task) = serve_exec(ready, std::future::pending(), async move {
            drain_rx.await.expect("harness: the drain signal")
        });
        let task = tokio::spawn(task);
        let mut get = client
            .open(drain_envelope(1), true)
            .await
            .expect("GET open");
        let put = client
            .open(drain_envelope(2), false)
            .await
            .expect("PUT open");
        // the rollover: the successor holds the places; this one drains, bounded 10 s on
        let bound = tokio::time::Instant::now() + Duration::from_secs(10);
        drain_tx.send(bound).expect("harness: drain");
        let started = std::time::Instant::now();
        let mut complete = client
            .open(drain_envelope(3), true)
            .await
            .expect("the in-flight Complete's Dispatch opens on the session its request holds");
        drop(client);
        // the PUT's upload windows while the session drains
        put.send_event(Zeroizing::new(vec![0xD0, 0]), false)
            .await
            .expect("PUT window 0");
        put.send_event(Zeroizing::new(vec![0xD0, 1]), true)
            .await
            .expect("PUT window 1");
        // storage holds every answer 1.5 s past the drain signal
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        release_tx.send(()).expect("harness: release");
        let mut put = put;
        let mut ends = Vec::new();
        let mut get_events = 0;
        for (what, s) in [
            ("GET", &mut get),
            ("PUT", &mut put),
            ("Complete", &mut complete),
        ] {
            let end = loop {
                match s.recv().await {
                    Ok(streams::Inbound::Event { .. }) => get_events += 1,
                    Ok(streams::Inbound::Response { end, .. }) => break Ok(end),
                    Ok(streams::Inbound::Cancel { .. }) => break Err(format!("{what}: CANCEL")),
                    Err(e) => break Err(format!("{what}: {e:?}")),
                }
            };
            ends.push(end);
        }
        drop((get, put, complete));
        let held = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("drained well before its bound")
            .expect("harness: the session task");
        ((ends, get_events), held, started.elapsed())
    });
    let r = h.join().expect("harness: the acceptor thread");
    let (ends, get_events) = out;
    assert_eq!(
        ends,
        vec![Ok(true), Ok(true), Ok(true)],
        "the long GET, the long PUT and the in-flight Complete each end with their own terminal RESPONSE"
    );
    assert_eq!(
        get_events, 3,
        "the GET's windows, all after the drain signal"
    );
    assert!(
        took >= Duration::from_millis(1_500),
        "the streams outlived the drain signal by 1.5 s: {took:?}"
    );
    assert!(
        took < Duration::from_secs(10),
        "closed when empty, not at the bound: {took:?}"
    );
    assert_eq!(held, Held::Stopped, "drained, then stopped");
    assert!(r.goaway, "GOAWAY once drained");
    assert_eq!(r.meta.len(), 3, "the three requests reached storage");
    assert_eq!(
        r.lb_events,
        vec![(vec![0xD0, 0], false), (vec![0xD0, 1], true)],
        "the PUT's windows sent while draining reached storage"
    );
}

/// L2a review M1, DENY (the bound): the drain never outlives the replaced session's decision. With its `not_after` 300
/// ms after the drain signal and storage holding the GET's answer 2 s, the session sends GOAWAY at the bound and ends
/// `Stopped`, and the stream still open ends `Lost` (storage refuses that decision's dispatches from then on anyway).
/// PRESERVE: a session that is never told to drain keeps the same held stream open past the bound (the previous test's
/// GOAWAY is the drain's, not a timer's).
#[test]
fn l2a_m1_the_drain_is_bounded_by_the_old_decision_s_not_after() {
    for drain in [true, false] {
        let (c, storage) = case(if drain { "m1-bound" } else { "m1-nodrain" });
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let script = Script {
            release: Some(release_rx),
            ..Script::meta(&storage, vec![Answer::Events(1)])
        };
        let h = acceptor::spawn(&c.inputs.path, storage, script);
        let (got, held) = rt().block_on(async {
            let ready = establish(&c.me, &c.inputs, &params(10_000))
                .await
                .expect("harness: a Ready session");
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<tokio::time::Instant>();
            let (client, _exec, task) = serve_exec(
                ready,
                async move {
                    let _ = stop_rx.await;
                },
                async move {
                    match drain_rx.await {
                        Ok(at) => at,
                        Err(_) => std::future::pending().await,
                    }
                },
            );
            let task = tokio::spawn(task);
            let mut get = client.open(drain_envelope(1), true).await.expect("open");
            if drain {
                drain_tx
                    .send(tokio::time::Instant::now() + Duration::from_millis(300))
                    .expect("harness: drain");
            } else {
                drop(drain_tx);
            }
            let got = tokio::time::timeout(Duration::from_secs(1), get.recv()).await;
            let got = match got {
                Ok(Ok(_)) => "a frame",
                Ok(Err(streams::Ending::Lost)) => "lost",
                Ok(Err(_)) => "another ending",
                Err(_) => "still open",
            };
            let _ = release_tx.send(());
            if !drain {
                // the stream still answers in full once storage releases it
                let mut frames = 0;
                while let Ok(f) = get.recv().await {
                    frames += 1;
                    if matches!(f, streams::Inbound::Response { .. }) {
                        break;
                    }
                }
                assert_eq!(frames, 2, "PRESERVE: its event and terminal RESPONSE");
            }
            drop((get, client));
            let _ = stop_tx.send(());
            let held = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("the session task ends")
                .expect("harness: the session task");
            (got, held)
        });
        let r = h.join().expect("harness: the acceptor thread");
        if drain {
            assert_eq!(got, "lost", "DENY: the stream open at the bound ends lost");
        } else {
            assert_eq!(got, "still open", "PRESERVE: no drain, no cut");
        }
        assert_eq!(held, Held::Stopped);
        assert!(r.goaway, "GOAWAY at the bound, or at the stop");
    }
}
