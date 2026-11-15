//! S1.6 task 5 through the real handler (`session::respond`): `GET /v1/system/nodes/{node_id}/storage-discoveries`
//! over the agent's real storage SCC handle (`SupervisorStorageScc`) to a stand-in storage role that answers
//! `StorageDiscoveryQuery`. Every DENY is paired with an ALLOW on the same host: no session is 401; the claim's
//! restricted session and a full `node.read-only` session are 403; another node's ID is the concealed 404; no storage
//! role, storage's error report, no answer and a malformed report are 503, never an empty list.

use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::scc::{
    self, HelloAck, Role, ScBody, SccTransport, StorageDiscoveryEntry, StorageDiscoveryReport,
};
use nv_stx_mgmt_api::storage_discoveries::storage_discoveries_path;

use super::g1::{assert_denied, ctl, gated};
use super::*;
use crate::mgmt::cluster_session::SupervisorStorageScc;

/// The storage launch's instance token the stand-in answers with.
const LAUNCH: u8 = 0x5d;

/// What the stand-in storage answers a query with: a report for the query's request ID, or nothing at all.
type Reply = Arc<dyn Fn(u64) -> Option<StorageDiscoveryReport> + Send + Sync>;

/// One SCC session to the stand-in storage role; counts the queries it was sent.
struct FakeStorage {
    reply: Reply,
    queries: Arc<AtomicUsize>,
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
                    pid: 4242,
                    instance_token: vec![LAUNCH; 32],
                    loaded_artifact_digest: vec![1; 32],
                    release_version: "1.0.0-test".to_owned(),
                    capabilities: Vec::new(),
                };
                self.out
                    .push_back(scc::encode_packet(ScBody::HelloAck(ack)).unwrap());
            }
            ScBody::StorageDiscoveryQuery(q) => {
                self.queries.fetch_add(1, Ordering::SeqCst);
                if let Some(r) = (self.reply)(q.request_id) {
                    self.out
                        .push_back(scc::encode_packet(ScBody::StorageDiscoveryReport(r)).unwrap());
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

/// The agent's storage SCC handle, launched, dialling the stand-in that answers with `reply`.
fn storage(reply: Reply) -> (Arc<SupervisorStorageScc>, Arc<AtomicUsize>) {
    let queries = Arc::new(AtomicUsize::new(0));
    let q2 = Arc::clone(&queries);
    let scc = SupervisorStorageScc::launched(
        InstanceToken::from_wire(&[LAUNCH; 32]).unwrap(),
        move || {
            Ok(Box::new(FakeStorage {
                reply: Arc::clone(&reply),
                queries: Arc::clone(&q2),
                out: VecDeque::new(),
            }) as Box<dyn SccTransport + Send>)
        },
    );
    (Arc::new(scc), queries)
}

fn host(
    j: &Arc<Mutex<dyn Journal>>,
    n: u8,
    scc: Option<Arc<SupervisorStorageScc>>,
) -> Arc<ClaimHost> {
    Arc::new(
        ClaimHost::open(Arc::clone(j), node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_storage_scc(scc.map(|s| s as Arc<dyn crate::mgmt::cluster_session::StorageScc>)),
    )
}

fn journal(d: &Path, n: u8) -> Arc<Mutex<dyn Journal>> {
    Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), *node(n).as_bytes()).unwrap(),
    ))
}

/// Storage's two entries: a host-exported NVMe-oF pool of ours, and the OS disk it excludes.
fn two(request_id: u64) -> StorageDiscoveryReport {
    StorageDiscoveryReport {
        discoveries: vec![
            StorageDiscoveryEntry {
                mount_ref: "/mnt/kingston1tb".into(),
                fs_uuid: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into(),
                fs_uuid_source: "udev".into(),
                device_id_kind: "nguid".into(),
                device_id: "00112233445566778899aabbccddeeff".into(),
                device_serial: "S6XNNS0T123456".into(),
                attachment: "host-exported".into(),
                transport: "rdma".into(),
                size_bytes: 1_000_204_886_016,
                free_bytes: 999_000_000_000,
                media_class: "nvme".into(),
                descriptor: "ours".into(),
                occupied: false,
                qualification: "development-only".into(),
                excluded: String::new(),
            },
            StorageDiscoveryEntry {
                mount_ref: "/var".into(),
                device_id_kind: "none".into(),
                attachment: "dpu-pcie".into(),
                size_bytes: 64_000_000_000,
                free_bytes: 1,
                media_class: "emmc".into(),
                descriptor: "none".into(),
                occupied: true,
                qualification: "unqualified".into(),
                excluded: "root-or-os-state".into(),
                ..StorageDiscoveryEntry::default()
            },
        ],
        truncated: false,
        observed_unix_ms: 1_800_000_000_123,
        request_id,
        error: String::new(),
    }
}

/// `GET /v1/system/nodes/{node_id}/storage-discoveries` (S1.6 task 5). DENY: 401; 403 for the restricted and the
/// read-only session, before storage is asked; another node's ID, `nd_` and `x` are the concealed 404, body-equal to an
/// unknown route's, and ask nothing. ALLOW: node.admin gets both of storage's entries, field for field, with
/// `Cache-Control: no-store` and no ETag, after exactly one query.
#[test]
fn storage_discoveries_needs_node_admin_and_serves_the_report() {
    let d = tmp("sd-allow");
    let j = journal(&d.0, 80);
    let (scc, queries) = storage(Arc::new(|id| Some(two(id))));
    let g = gated(&j, &|| host(&j, 80, Some(Arc::clone(&scc))));
    let own = node(80).to_text();
    let path = storage_discoveries_path(&own);
    assert_denied(&g, &path, "kingston1tb");
    let (_, _, unknown) = ask(&g.h, &ctl("/v1/system/no-such-route", Some(&g.admin)));
    for other in [node(81).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&g.admin, &g.reader] {
            let (status, _, body) = ask(&g.h, &ctl(&storage_discoveries_path(&other), Some(t)));
            assert_eq!(status, 404, "{other}: {body}");
            assert_eq!(without_request_id(&body), without_request_id(&unknown));
        }
    }
    assert_eq!(
        queries.load(Ordering::SeqCst),
        0,
        "a refused request asks storage nothing"
    );
    let (status, head, body) = ask(&g.h, &ctl(&path, Some(&g.admin)));
    assert_eq!(status, 200, "{body}");
    assert_eq!(queries.load(Ordering::SeqCst), 1);
    assert!(head.contains("content-type: application/json"), "{head}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert!(!head.to_ascii_lowercase().contains("etag"), "{head}");
    // the literal wire form, written here independently of the view type
    let want = serde_json::json!({
        "node_id": own,
        "observed_unix_ms": "1800000000123",
        "truncated": false,
        "discoveries": [
            {
                "mount_ref": "/mnt/kingston1tb",
                "fs_uuid": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
                "fs_uuid_source": "udev",
                "device_id_kind": "nguid",
                "device_id": "00112233445566778899aabbccddeeff",
                "device_serial": "S6XNNS0T123456",
                "attachment": "host-exported",
                "transport": "rdma",
                "size_bytes": "1000204886016",
                "free_bytes": "999000000000",
                "media_class": "nvme",
                "descriptor": "ours",
                "occupied": false,
                "qualification": "development-only",
                "excluded": null
            },
            {
                "mount_ref": "/var",
                "fs_uuid": null,
                "fs_uuid_source": null,
                "device_id_kind": "none",
                "device_id": "",
                "device_serial": "",
                "attachment": "dpu-pcie",
                "transport": null,
                "size_bytes": "64000000000",
                "free_bytes": "1",
                "media_class": "emmc",
                "descriptor": "none",
                "occupied": true,
                "qualification": "unqualified",
                "excluded": "root-or-os-state"
            }
        ]
    });
    assert_eq!(json(&body), want);
}

/// SEAM-17 INV-MGT-04: no storage SCC attached, storage's error report, a storage that never answers and a report of 65
/// entries are each 503 `ERR_DEPENDENCY_UNAVAILABLE` for node.admin, never a 200 with an empty list; the ALLOW half is
/// the same host shape answering a good report.
#[test]
fn storage_discoveries_is_503_without_a_storage_answer() {
    let d = tmp("sd-503");
    let mut cases: Vec<(&str, Option<Arc<SupervisorStorageScc>>)> = vec![("no storage SCC", None)];
    let error: Reply = Arc::new(|id| {
        Some(StorageDiscoveryReport {
            request_id: id,
            error: "ERR_DEPENDENCY_UNAVAILABLE".into(),
            ..StorageDiscoveryReport::default()
        })
    });
    cases.push(("an error report", Some(storage(error).0)));
    cases.push(("no answer", Some(storage(Arc::new(|_| None)).0)));
    let too_many: Reply = Arc::new(|id| {
        let mut r = two(id);
        r.discoveries = (0..65).map(|_| r.discoveries[0].clone()).collect();
        Some(r)
    });
    cases.push(("65 entries", Some(storage(too_many).0)));
    for (i, (what, scc)) in cases.into_iter().enumerate() {
        let n = 90 + u8::try_from(i).unwrap();
        let j = journal(&d.0.join(format!("{i}")), n);
        let g = gated(&j, &|| host(&j, n, scc.clone()));
        let (status, _, body) = ask(
            &g.h,
            &ctl(
                &storage_discoveries_path(&node(n).to_text()),
                Some(&g.admin),
            ),
        );
        assert_eq!(
            (status, detail(&body)),
            (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
            "{what}: {body}"
        );
        assert!(json(&body).get("discoveries").is_none(), "{what}: {body}");
    }
    // ALLOW: the same shape with a good report
    let j = journal(&d.0.join("ok"), 99);
    let (scc, _) = storage(Arc::new(|id| Some(two(id))));
    let g = gated(&j, &|| host(&j, 99, Some(Arc::clone(&scc))));
    let (status, _, body) = ask(
        &g.h,
        &ctl(
            &storage_discoveries_path(&node(99).to_text()),
            Some(&g.admin),
        ),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json(&body)["discoveries"].as_array().unwrap().len(), 2);
}
