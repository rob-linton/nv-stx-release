//! q192 G5 PR2 through the real handler (`session::respond`): `POST /v1/system/nodes/{node_id}/storage-pools/adopt`
//! (`system.nodes.storage_pools.adopt`, audit action 171) over the agent's real storage SCC handle
//! (`SupervisorStorageScc`) to a stand-in storage role that plays one mount ([`Disk`]): the first adopt mints and
//! writes the pool, every later one answers it as already adopted. Every outcome is checked against the journal on
//! disk read by an independent reader (`disk_frames`): the `0x0046` intent, the `0x0042` record and the
//! `pf.pool.adopted` audit events.

use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::scc::{self, AdoptAnswer, HelloAck, Role, ScBody, SccTransport};
use nv_stx_mgmt_api::storage_pools::{INTENT_RECORD_TYPE, adopt_path, decode_intent};
use nv_stx_telemetry::audit::proto::{audit_details::Details, audit_outcome::Outcome};

use super::g1::{ctl, gated};
use super::*;
use crate::mgmt::cluster_session::SupervisorStorageScc;
use crate::mgmt::storage_pools::StoragePools;

/// The storage launch's instance token the stand-in answers with.
const LAUNCH: u8 = 0x5e;
/// The pool the stand-in mints.
const POOL: [u8; 16] = [0x13; 16];
const UUID: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const UUID_BYTES: [u8; 16] = [
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
];
const MOUNT: &str = "/mnt/kingston1tb";

/// The stand-in's one mount: the pool once adopted, the mints, the requests asked, and how it answers.
#[derive(Default)]
struct Disk {
    pool: Mutex<Option<[u8; 16]>>,
    mints: AtomicUsize,
    asked: AtomicUsize,
    /// Adopt (or answer the existing pool) but send no answer: the request left and storage acted.
    silent: std::sync::atomic::AtomicBool,
    /// Refuse every request with this code name.
    refuse: Mutex<Option<String>>,
}

impl Disk {
    fn answer(&self, q: &scc::StoragePoolAdopt) -> AdoptAnswer {
        self.asked.fetch_add(1, Ordering::SeqCst);
        assert_eq!(q.mount, MOUNT, "the mount is relayed as the body named it");
        assert_eq!(q.fs_uuid, UUID_BYTES, "the fs UUID is relayed as bytes");
        if let Some(code) = self.refuse.lock().unwrap().clone() {
            return AdoptAnswer::Refused { code };
        }
        // the gap an unserialised second adoption would fall into
        let recorded = *self.pool.lock().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        match recorded {
            Some(pool_id) => AdoptAnswer::AlreadyAdopted {
                pool_id,
                fs_uuid: UUID_BYTES,
            },
            None => {
                self.mints.fetch_add(1, Ordering::SeqCst);
                *self.pool.lock().unwrap() = Some(POOL);
                AdoptAnswer::Adopted {
                    pool_id: POOL,
                    fs_uuid: UUID_BYTES,
                }
            }
        }
    }
}

/// One SCC session to the stand-in storage role.
struct FakeStorage {
    disk: Arc<Disk>,
    out: VecDeque<Vec<u8>>,
}

impl SccTransport for FakeStorage {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        match scc::decode_packet(packet).unwrap() {
            ScBody::Hello(_) => {
                let ack = HelloAck {
                    protocol_major: 1,
                    protocol_minor: 0,
                    role: Role::Storage as i32,
                    pid: 4243,
                    instance_token: vec![LAUNCH; 32],
                    loaded_artifact_digest: vec![1; 32],
                    release_version: "1.0.0-test".to_owned(),
                    capabilities: Vec::new(),
                };
                self.out
                    .push_back(scc::encode_packet(ScBody::HelloAck(ack)).unwrap());
            }
            ScBody::StoragePoolAdopt(q) => {
                let a = self.disk.answer(&q);
                if !self.disk.silent.load(Ordering::SeqCst) {
                    let r = scc::adopt_result(q.request_id, &a);
                    self.out
                        .push_back(scc::encode_packet(ScBody::StoragePoolAdoptResult(r)).unwrap());
                }
            }
            other => panic!("the agent sent a message storage does not take: {other:?}"),
        }
        Ok(())
    }

    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.out.pop_front())
    }
}

/// A node `last` over a fresh journal under `d`, its storage the stand-in over `disk`.
struct Bed {
    d: PathBuf,
    j: Arc<Mutex<dyn Journal>>,
    disk: Arc<Disk>,
    pools: Arc<StoragePools>,
    last: u8,
}

impl Bed {
    fn new(d: &Path, last: u8) -> Self {
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            Store::open_settled(d, *node(last).as_bytes()).unwrap(),
        ));
        let disk = Arc::new(Disk::default());
        let d2 = Arc::clone(&disk);
        let scc = SupervisorStorageScc::launched(
            InstanceToken::from_wire(&[LAUNCH; 32]).unwrap(),
            move || {
                Ok(Box::new(FakeStorage {
                    disk: Arc::clone(&d2),
                    out: VecDeque::new(),
                }) as Box<dyn SccTransport + Send>)
            },
        );
        let pools = Arc::new(StoragePools::new(
            Arc::clone(&j),
            Arc::new(scc),
            crate::mgmt::idempotency::Retention::unwired(),
            1_762_400_000_000,
        ));
        Self {
            d: d.to_path_buf(),
            j,
            disk,
            pools,
            last,
        }
    }

    fn host(&self) -> Arc<ClaimHost> {
        Arc::new(
            ClaimHost::open(Arc::clone(&self.j), node(self.last), 1_762_400_000_000)
                .unwrap()
                .0
                .with_storage_pools(Some(Arc::clone(&self.pools))),
        )
    }

    fn path(&self) -> String {
        adopt_path(&node(self.last).to_text())
    }

    fn frames(&self, record_type: u16) -> Vec<nv_stx_journal::frame::Frame> {
        disk_frames(&self.d)
            .into_iter()
            .filter(|f| f.record_type == record_type)
            .collect()
    }

    /// The `pf.pool.adopted` events on disk: (outcome, pool ID, fs UUID, refusal code).
    fn adopt_audits(&self) -> Vec<(Outcome, Vec<u8>, Vec<u8>, u32)> {
        self.frames(crate::journal::store::AUDIT_RECORD)
            .iter()
            .filter_map(|f| {
                let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
                let e = ev.event();
                if e.kind_code != nv_stx_telemetry::audit::kinds::PF_POOL_ADOPTED {
                    return None;
                }
                assert_eq!(e.action, 171);
                let Some(Details::PfPoolAdopted(p)) = e.details.clone().and_then(|d| d.details)
                else {
                    panic!("pf.pool.adopted without its details")
                };
                let outcome = e.outcome.clone().and_then(|o| o.outcome).unwrap();
                Some((outcome, p.pool_id, p.fs_uuid, p.refusal_code))
            })
            .collect()
    }
}

/// `POST <path>` with `body`, the bearer `t` and the `Idempotency-Key` when given.
fn post(
    h: &Arc<ClaimHost>,
    t: Option<&str>,
    path: &str,
    key: Option<&str>,
    body: &[u8],
) -> (u16, String, String) {
    let mut rq = format!("POST {path} HTTP/1.1\r\nhost: node\r\n");
    if let Some(t) = t {
        rq.push_str(&format!("authorization: Bearer {t}\r\n"));
    }
    if let Some(k) = key {
        // padded past the 16-byte minimum
        rq.push_str(&format!("idempotency-key: ik-adopt-request-{k}\r\n"));
    }
    rq.push_str(&format!(
        "content-type: application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    ));
    let mut bytes = rq.into_bytes();
    bytes.extend_from_slice(body);
    ask(h, &bytes)
}

fn body(mount: &str, uuid: &str) -> Vec<u8> {
    format!(r#"{{"mount":"{mount}","fs_uuid":"{uuid}"}}"#).into_bytes()
}

fn ok_body() -> Vec<u8> {
    body(MOUNT, UUID)
}

/// The refused field of a problem document.
fn field(body: &str) -> String {
    json(body)["field_errors"][0]["field_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn pool_text() -> String {
    nv_stx_types::id::PoolId::from_bytes(POOL)
        .unwrap()
        .to_text()
}

/// DENY: no session is 401; the claim's restricted session and a full `node.read-only` session are 403 `AUZ_DENIED`
/// (before the Idempotency-Key or the body is read); another node's ID, `nd_` and `x` are the concealed 404,
/// body-equal to an unknown route's, for the administrator too. Nothing is journalled and storage is never asked.
/// ALLOW: the node administrator's adopt on the same host is 200.
#[test]
fn adopt_needs_node_admin_and_this_node() {
    let d = tmp("sp-deny");
    let bed = Bed::new(&d.0, 180);
    let g = gated(&bed.j, &|| bed.host());
    let path = bed.path();
    let before = disk_frames(&d.0).len();
    let (status, _, b) = post(&g.h, None, &path, Some("0001"), &ok_body());
    assert_eq!((status, detail(&b)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    for (h, t, who) in [
        (&g.first, &g.restricted, "the restricted session"),
        (&g.h, &g.reader, "node.read-only"),
    ] {
        for key in [Some("0001"), None] {
            let (status, _, b) = post(h, Some(t), &path, key, &ok_body());
            assert_eq!(
                (status, detail(&b)),
                (403, "AUZ_DENIED".to_owned()),
                "{who}: {b}"
            );
        }
    }
    let (_, _, unknown) = ask(&g.h, &ctl("/v1/system/no-such-route", Some(&g.admin)));
    for other in [node(181).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&g.admin, &g.reader] {
            let (status, _, b) = post(&g.h, Some(t), &adopt_path(&other), Some("0001"), &ok_body());
            assert_eq!(status, 404, "{other}: {b}");
            assert_eq!(without_request_id(&b), without_request_id(&unknown));
        }
    }
    assert_eq!(
        disk_frames(&d.0).len(),
        before,
        "the refusals journal nothing"
    );
    assert_eq!(
        bed.disk.asked.load(Ordering::SeqCst),
        0,
        "storage is never asked"
    );

    // ALLOW: the node administrator
    let (status, _, b) = post(&g.h, Some(&g.admin), &path, Some("0001"), &ok_body());
    assert_eq!(status, 200, "{b}");
}

/// DENY: no Idempotency-Key is 400 `ERR_IDEMPOTENCY_KEY_REQUIRED`; a query, a relative mount, a non-canonical or nil
/// UUID, an unknown member and a body that is not JSON are 422 (the field named where there is one); a body over 4 KiB
/// is 413. Nothing is journalled and storage is never asked. ALLOW: the same request with the key is 200.
#[test]
fn adopt_requires_a_key_and_a_valid_body() {
    let d = tmp("sp-body");
    let bed = Bed::new(&d.0, 182);
    let h = bed.host();
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let path = bed.path();
    let before = disk_frames(&d.0).len();
    let (status, _, b) = post(&h, Some(&admin), &path, None, &ok_body());
    assert_eq!(
        (status, detail(&b)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned()),
        "{b}"
    );
    let (status, _, b) = post(
        &h,
        Some(&admin),
        &format!("{path}?x=1"),
        Some("q"),
        &ok_body(),
    );
    assert_eq!(status, 422, "{b}");
    for (i, (bad, f)) in [
        (body("mnt/x", UUID), "mount"),
        (body(MOUNT, "0f1e2d3c4b5a69788796a5b4c3d2e1f0"), "fs_uuid"),
        (
            body(MOUNT, "00000000-0000-0000-0000-000000000000"),
            "fs_uuid",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, _, b) = post(&h, Some(&admin), &path, Some(&format!("f{i}")), &bad);
        assert_eq!(
            (status, detail(&b), field(&b)),
            (422, "MGT_FIELD_INVALID".to_owned(), f.to_owned()),
            "{b}"
        );
    }
    for (i, bad) in [
        br#"{"mount":"/m","fs_uuid":"x","y":1}"#.to_vec(),
        b"not json".to_vec(),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, _, b) = post(&h, Some(&admin), &path, Some(&format!("j{i}")), &bad);
        assert_eq!(
            (status, detail(&b)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{b}"
        );
    }
    let big = body(&format!("/{}", "a".repeat(4100)), UUID);
    let (status, _, b) = post(&h, Some(&admin), &path, Some("big"), &big);
    assert_eq!(status, 413, "{b}");
    assert_eq!(disk_frames(&d.0).len(), before, "nothing journalled");
    assert_eq!(
        bed.disk.asked.load(Ordering::SeqCst),
        0,
        "storage is never asked"
    );
    let (status, _, b) = post(&h, Some(&admin), &path, Some("0001"), &ok_body());
    assert_eq!(status, 200, "{b}");
}

/// ALLOW: a fresh mount is 200 `{pool_id, fs_uuid, mount}`; the journal holds the intent (before the relay), then one
/// batch of the ok audit and the `0x0042` record. The same key and body replay the same 200 with
/// `Idempotent-Replayed: true`, storage not asked again and no second mint. DENY: the same key with another body is 409
/// `ERR_IDEMPOTENCY_KEY_REUSED`, storage not asked; a new key on the adopted mount is 409 `PF_POOL_ALREADY_ADOPTED`
/// with `params.pool_id`, audited `denied` with the existing pool and its code, never recorded, no second mint.
#[test]
fn adopt_is_recorded_replayed_and_a_new_key_is_409_with_the_pool() {
    let d = tmp("sp-allow");
    let bed = Bed::new(&d.0, 183);
    let h = bed.host();
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let path = bed.path();
    let (status, head, b) = post(&h, Some(&admin), &path, Some("0001"), &ok_body());
    assert_eq!(status, 200, "{b}");
    assert!(
        !head.to_ascii_lowercase().contains("idempotent-replayed"),
        "{head}"
    );
    // the literal wire form, written here independently of the view type
    let want = serde_json::json!({"pool_id": pool_text(), "fs_uuid": UUID, "mount": MOUNT});
    assert_eq!(json(&b), want);
    assert_eq!(bed.disk.mints.load(Ordering::SeqCst), 1);
    let intents = bed.frames(INTENT_RECORD_TYPE);
    assert_eq!(intents.len(), 1);
    let intent = decode_intent(&intents[0].payload, intents[0].payload_version).unwrap();
    assert_eq!(intent.key, "ik-adopt-request-0001");
    let records = bed.frames(nv_stx_mgmt_api::idempotency::RECORD_TYPE);
    assert_eq!(records.len(), 1);
    assert!(
        intents[0].seq < records[0].seq,
        "the intent is journalled before the outcome"
    );
    let r = nv_stx_mgmt_api::idempotency::decode_idempotency_record(
        &records[0].payload,
        records[0].payload_version,
    )
    .unwrap();
    assert_eq!((r.http_status, r.resource_id), (200, Some(POOL)));
    assert_eq!(r.binding_digest, intent.binding_digest);
    assert_eq!(
        bed.adopt_audits(),
        [(
            Outcome::Succeeded(nv_stx_telemetry::audit::proto::Succeeded {}),
            POOL.to_vec(),
            UUID_BYTES.to_vec(),
            0
        )]
    );

    // the same key and body: the same 200, replayed, storage not asked again
    let (status, head, again) = post(&h, Some(&admin), &path, Some("0001"), &ok_body());
    assert_eq!((status, json(&again)), (200, want.clone()), "{again}");
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true"),
        "{head}"
    );
    assert_eq!(bed.disk.asked.load(Ordering::SeqCst), 1);
    // DENY: the same key with another body
    let (status, _, b) = post(
        &h,
        Some(&admin),
        &path,
        Some("0001"),
        &body("/mnt/other", UUID),
    );
    assert_eq!(
        (status, detail(&b)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned()),
        "{b}"
    );
    assert_eq!(bed.disk.asked.load(Ordering::SeqCst), 1);
    // DENY: a new key on the adopted mount
    let (status, _, b) = post(&h, Some(&admin), &path, Some("0002"), &ok_body());
    assert_eq!(
        (status, detail(&b)),
        (409, "PF_POOL_ALREADY_ADOPTED".to_owned()),
        "{b}"
    );
    assert_eq!(json(&b)["params"]["pool_id"], pool_text(), "{b}");
    assert_eq!(bed.disk.mints.load(Ordering::SeqCst), 1, "no second mint");
    assert_eq!(
        bed.frames(nv_stx_mgmt_api::idempotency::RECORD_TYPE).len(),
        1,
        "a 409 is never recorded"
    );
    let audits = bed.adopt_audits();
    assert_eq!(audits.len(), 2);
    assert_eq!(
        audits[1],
        (
            Outcome::Denied(nv_stx_telemetry::audit::proto::Denied {
                reason: "PF_POOL_ALREADY_ADOPTED".to_owned()
            }),
            POOL.to_vec(),
            UUID_BYTES.to_vec(),
            nv_stx_errors::pf::PF_POOL_ALREADY_ADOPTED.get()
        )
    );
}

/// The ruling's crash retry. The first attempt's request leaves and storage adopts, but no answer comes back (the
/// agent cannot know the outcome): `ERR_OUTCOME_UNKNOWN`, its intent journalled, nothing recorded, the refusal audited.
/// ALLOW: the same key and body again is 200 with the pool storage adopted for the first attempt (storage answers it
/// already adopted, no second mint), now recorded, and replays from then on. DENY: a new key is still 409 with the pool.
#[test]
fn a_crash_retry_of_the_same_key_answers_the_pool_the_first_attempt_adopted() {
    let d = tmp("sp-crash");
    let bed = Bed::new(&d.0, 184);
    let h = bed.host();
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let path = bed.path();
    bed.disk.silent.store(true, Ordering::SeqCst);
    let (status, _, b) = post(&h, Some(&admin), &path, Some("0001"), &ok_body());
    assert_eq!(detail(&b), "ERR_OUTCOME_UNKNOWN", "{status}: {b}");
    assert_eq!(bed.disk.mints.load(Ordering::SeqCst), 1, "storage adopted");
    assert_eq!(bed.frames(INTENT_RECORD_TYPE).len(), 1);
    assert!(
        bed.frames(nv_stx_mgmt_api::idempotency::RECORD_TYPE)
            .is_empty()
    );
    bed.disk.silent.store(false, Ordering::SeqCst);
    // a second host over the same journal: as after a restart, only the disk remembers the attempt
    let h2 = bed.host();
    let admin2 = login(&h2, "admin");
    let (status, _, b) = post(&h2, Some(&admin2), &path, Some("0001"), &ok_body());
    assert_eq!(status, 200, "{b}");
    assert_eq!(json(&b)["pool_id"], pool_text());
    assert_eq!(bed.disk.mints.load(Ordering::SeqCst), 1, "no second mint");
    assert_eq!(
        bed.frames(INTENT_RECORD_TYPE).len(),
        1,
        "the intent is not journalled twice"
    );
    assert_eq!(
        bed.frames(nv_stx_mgmt_api::idempotency::RECORD_TYPE).len(),
        1
    );
    let (status, head, _) = post(&h2, Some(&admin2), &path, Some("0001"), &ok_body());
    assert_eq!(status, 200);
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true"),
        "{head}"
    );
    let (status, _, b) = post(&h2, Some(&admin2), &path, Some("0002"), &ok_body());
    assert_eq!(
        (status, detail(&b)),
        (409, "PF_POOL_ALREADY_ADOPTED".to_owned()),
        "{b}"
    );
    let outcomes: Vec<_> = bed.adopt_audits().into_iter().map(|a| a.3).collect();
    assert_eq!(
        outcomes,
        [
            nv_stx_errors::err::ERR_OUTCOME_UNKNOWN.get(),
            0,
            nv_stx_errors::pf::PF_POOL_ALREADY_ADOPTED.get()
        ]
    );
}

/// DENY: each of storage's registered refusals is answered with its code (each `PF_ADOPT_*` a 422), audited `denied`
/// with that code and no pool, and never recorded; an unregistered code is 500 `ERR_INTERNAL`; no storage attached is
/// 503. ALLOW: once storage stops refusing, a new key on the same host is 200.
#[test]
fn storage_refusals_are_answered_with_their_codes_and_audited() {
    let d = tmp("sp-refused");
    let bed = Bed::new(&d.0, 185);
    let h = bed.host();
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let path = bed.path();
    let codes = [
        "PF_ADOPT_MOUNT_REFUSED",
        "PF_ADOPT_NOT_XFS",
        "PF_ADOPT_FS_UUID_MISMATCH",
        "PF_ADOPT_FS_UUID_UNOBSERVED",
        "PF_ADOPT_DEVICE_EXCLUDED",
        "PF_ADOPT_POOL_ROOT_REFUSED",
        "PF_ADOPT_MOUNT_ROOT_NOT_EMPTY",
        "PF_ADOPT_MOUNT_ROOT_NOT_WRITABLE",
        "PF_ADOPT_DESCRIPTOR_FOREIGN",
        "PF_ADOPT_ALLOCATION_INVALID",
    ];
    for (i, code) in codes.iter().enumerate() {
        *bed.disk.refuse.lock().unwrap() = Some((*code).to_owned());
        let (status, _, b) = post(
            &h,
            Some(&admin),
            &path,
            Some(&format!("r{i:03}")),
            &ok_body(),
        );
        assert_eq!((status, detail(&b)), (422, (*code).to_owned()), "{b}");
    }
    *bed.disk.refuse.lock().unwrap() = Some("NOT_A_REGISTERED_CODE".to_owned());
    let (status, _, b) = post(&h, Some(&admin), &path, Some("unreg"), &ok_body());
    assert_eq!(
        (status, detail(&b)),
        (500, "ERR_INTERNAL".to_owned()),
        "{b}"
    );
    let audits = bed.adopt_audits();
    assert_eq!(audits.len(), codes.len() + 1);
    for (a, code) in audits.iter().zip(codes) {
        let want = nv_stx_errors::registry::lookup_name(code).unwrap().code();
        assert!(
            matches!(&a.0, Outcome::Denied(d) if d.reason == code),
            "{a:?}"
        );
        assert_eq!((a.1.is_empty(), a.3), (true, want.get()), "{code}");
    }
    assert!(
        bed.frames(nv_stx_mgmt_api::idempotency::RECORD_TYPE)
            .is_empty(),
        "a refusal is never recorded"
    );
    assert_eq!(bed.disk.mints.load(Ordering::SeqCst), 0);
    // no storage attached
    let bare = Arc::new(
        ClaimHost::open(Arc::clone(&bed.j), node(185), 1_762_400_000_000)
            .unwrap()
            .0,
    );
    let (status, _, b) = post(
        &bare,
        Some(&login(&bare, "admin")),
        &path,
        Some("none"),
        &ok_body(),
    );
    assert_eq!(
        (status, detail(&b)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{b}"
    );
    // ALLOW
    *bed.disk.refuse.lock().unwrap() = None;
    let (status, _, b) = post(&h, Some(&admin), &path, Some("fine"), &ok_body());
    assert_eq!(status, 200, "{b}");
}

/// Exactly one wins: eight concurrent adopts of one mount under eight keys are one 200 and seven 409
/// `PF_POOL_ALREADY_ADOPTED`, all naming the one pool, with one mint and one record.
#[test]
fn concurrent_adopts_of_one_mount_are_one_adoption() {
    let d = tmp("sp-race");
    let bed = Bed::new(&d.0, 186);
    let h = bed.host();
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let path = bed.path();
    let answers: Vec<(u16, String)> = (0..8)
        .map(|i| {
            let (h, admin, path) = (Arc::clone(&h), admin.clone(), path.clone());
            std::thread::spawn(move || {
                let (status, _, b) = post(
                    &h,
                    Some(&admin),
                    &path,
                    Some(&format!("race{i}")),
                    &ok_body(),
                );
                (status, b)
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|t| t.join().unwrap())
        .collect();
    let won: Vec<_> = answers.iter().filter(|(s, _)| *s == 200).collect();
    assert_eq!(won.len(), 1, "{answers:?}");
    assert_eq!(json(&won[0].1)["pool_id"], pool_text());
    for (status, b) in answers.iter().filter(|(s, _)| *s != 200) {
        assert_eq!(
            (*status, detail(b)),
            (409, "PF_POOL_ALREADY_ADOPTED".to_owned()),
            "{b}"
        );
        assert_eq!(json(b)["params"]["pool_id"], pool_text(), "{b}");
    }
    assert_eq!(bed.disk.mints.load(Ordering::SeqCst), 1);
    assert_eq!(
        bed.frames(nv_stx_mgmt_api::idempotency::RECORD_TYPE).len(),
        1
    );
}
