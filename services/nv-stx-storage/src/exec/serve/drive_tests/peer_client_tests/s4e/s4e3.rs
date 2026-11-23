//! S4.32 S4e-3 on S4e (SEAM-04 owner ruling OD-PF-14 (b); nv-stx5's MED-1 on #3996): the cluster layout's coder is
//! loaded whenever the node holds or reads cluster EC members, whatever the cluster layout.
//!
//! The stripe is S4e's cross-server 4+2 (`put_across`: three servers, two members each, published as S4e publishes
//! it). The node's coders are the ones a start computes, in `ExecHost`'s order (`ec::at_start`, then
//! `ec::read_coder_at_start`, combined by `ec::decoder`, then `ec::cluster_coder_at_start` over the cluster layout).
//!
//! Harness, not product: the GET reads every surviving member through [`Across`], one `EncodedStore` over the three
//! nodes' real pools, standing in for the remote member reads S4f adds (today a node rebuilds from its local members
//! only). What the test proves is the coder side: loaded after the switch to `replica3`, and decoding the cluster
//! stripe byte-exact.

use std::future::Future;

use nv_stx_encoded_store::store::{EncodedRecord, PfError, WriteBatch};
use nv_stx_object_io::pipeline::ec::ParityCoder;
use nv_stx_object_io::pipeline::engine::{GetRequest, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, GetError, ReadScopes};
use nv_stx_object_io::pipeline::read::ReadConfig;
use nv_stx_types::generation::ExecutionGeneration;

use super::*;

/// The nodes' drive sets as one read-only store: a read goes to the set holding its locator's pool.
struct Across(
    Vec<(
        Vec<DriveId>,
        Arc<DriveSet<nv_stx_cp_014_xfs_store::store::XfsStore>>,
    )>,
);

impl EncodedStore for Across {
    async fn write_records(
        &self,
        _: &StoreScope,
        _: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        Err(NvStxError::builder(nv_stx_errors::pf::PF_OWNERSHIP_MISMATCH).build())
    }

    fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> impl Future<Output = Result<EncodedRecord<&'b mut [u8]>, PfError>> + Send {
        let set = self
            .0
            .iter()
            .find(|(pools, _)| pools.contains(&req.locator.pool_id))
            .map(|(_, s)| Arc::clone(s));
        async move {
            let Some(set) = set else {
                return Err(NvStxError::builder(nv_stx_errors::pf::PF_OWNERSHIP_MISMATCH).build());
            };
            set.read_record(scope, req, buf).await
        }
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref());
    d
}

/// A coder a start may hold.
type Coder = Option<Arc<dyn ParityCoder>>;

/// The cluster coder of a node started with `[ec_provider]` `provider`, no `ec_layout`, under the cluster layout
/// `layout` with the gate `gate_open`, computed as `ExecHost::with_ec`, `with_ec_read` and `with_cluster_ec` compute
/// it; and the node's own decoder.
fn cluster_coder(
    layout: DefaultLayout,
    gate_open: bool,
    provider: Option<&crate::ec::EcProviderConfig>,
) -> (Coder, Coder) {
    let write = crate::ec::at_start(None, provider).unwrap();
    let read = crate::ec::read_coder_at_start(None, provider).unwrap();
    let loaded = crate::ec::decoder(write.as_ref(), read.as_ref());
    let cluster = crate::ec::cluster_coder_at_start(
        crate::ec::cluster_layout_is_ec(layout, gate_open),
        loaded.as_ref(),
        provider,
    )
    .unwrap();
    (cluster, loaded)
}

/// The whole object read by a GET engine holding `coder`, with the pools `lost` unreadable (no scope, not open).
fn get_whole(
    rt: &tokio::runtime::Runtime,
    c: &Cluster,
    md: Mem,
    coder: Arc<dyn ParityCoder>,
    lost: &[DriveId],
) -> (Vec<u8>, Option<GetError>) {
    let across = Arc::new(Across(
        c.nodes()
            .iter()
            .map(|n| {
                (
                    n.pools.iter().map(|(p, _)| *p).collect(),
                    Arc::clone(&n.set),
                )
            })
            .collect(),
    ));
    let slots = nv_stx_kernel::resources::buffers::HostPool::new(
        nv_stx_kernel::resources::buffers::PoolConfig {
            slots: 8,
            slot_bytes: crate::pools::GET_SLOT_BYTES,
            align: 64,
        },
    )
    .unwrap();
    let ctx = ctx();
    let req = put_req(LEN as u64, b"s4e/across");
    let kept: Vec<PoolData> = c
        .nodes()
        .iter()
        .flat_map(|n| pool_data(&n.pools))
        .filter(|p| !lost.contains(&p.id))
        .collect();
    let scopes: ReadScopes = crate::exec::serve::read_scopes(&kept, &ctx, CAP).unwrap();
    rt.block_on(async {
        let engine = GetEngine::start(
            crate::exec::serve::drive_tests::Snaps(md, None),
            across,
            slots,
            ReadConfig {
                read_workers: 2,
                verify_workers: 2,
                decode_workers: 1,
                depth: 4,
                max_streams: 2,
                readahead: 2,
                respawn: nv_stx_object_io::pipeline::stage::DEFAULT_RESPAWN,
            },
        );
        assert!(engine.set_parity_coder(coder));
        let get = GetRequest {
            bucket: req.bucket,
            key: req.key.clone(),
            version: VersionSelector::Current,
            range: None.into(),
        };
        let exec = ExecutionGeneration::new(1).unwrap();
        let mut g = match engine.get(Arc::clone(&ctx), &get, scopes, exec).await {
            Ok(g) => g,
            Err(e) => return (Vec::new(), Some(e)),
        };
        let mut got = Vec::new();
        while let Some(item) = g.next().await {
            match item {
                Ok(lease) => got.extend_from_slice(lease.view()),
                Err(e) => return (got, Some(e)),
            }
        }
        (got, None)
    })
}

/// - ALLOW: a cluster stripe on three servers exists; the cluster layout is switched to `replica3` (and, separately,
///   the EC gate is closed). A node with `[ec_provider]` (CP-012's real library) still gets the cluster coder (its own
///   decoder, reused: one load), and a GET holding it decodes the stripe with a data member lost (member 0), with
///   a peer data member lost (member 2) and with two members lost (0 and 2): sha256-equal to the PUT's body.
/// - DENY: a node with no `[ec_provider]` (no EC members) gets no cluster coder under `replica3` or with the gate
///   closed, and no decoder at all.
#[test]
fn s432_s4e3_a_switch_to_replica3_keeps_the_cluster_coder_and_a_degraded_get_decodes() {
    let c = cluster("s4e3", 2, 2);
    let body = body_of(LEN);
    let run = put_across(&c, ProtectionPolicyId::Ec4p2Server1, Fault::None, &body);
    let ready = run.ready.expect("the stripe is durable on 3 servers");
    let receipts = stripe_receipts(&ready);
    assert_eq!(per_server(&c, &receipts).len(), 3, "on 3 servers");
    let sha = *ready.sha256().expect("whole digest");
    let commit = CommitId::from_bytes([0x63; 16]).unwrap();
    let req = put_req(LEN as u64, b"s4e/across");
    let verdict = ready.verdict(commit, [0x5A; 16], LEN as u64, &sha).unwrap();
    let ctx = ctx();
    let md = Mem::default();
    let rt = rt();
    rt.block_on(publish(
        &md,
        &PublishRequest {
            commit_id: commit,
            manifest_id: ManifestId::from_bytes([0x73; 16]).unwrap(),
            receipts: ready.receipts(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: 1,
            ec: ready.ec(),
            audit_event_id: AuditEventId::from_bytes([0xA5; 16]).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes([0x24; 16]).unwrap(),
            ..publish_request_default(&ctx, &req, &verdict)
        },
    ))
    .unwrap();
    let copy = || {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };

    // ALLOW: the cluster layout switched to replica3 (gate open), and the gate closed under ec4p2
    let provider = crate::ec::cabi::tests::cp012_provider();
    for (layout, gate) in [
        (DefaultLayout::Replica3, true),
        (DefaultLayout::Ec4p2, false),
    ] {
        let (cluster, loaded) = cluster_coder(layout, gate, Some(&provider));
        let cluster =
            cluster.unwrap_or_else(|| panic!("{layout:?}/{gate}: the cluster coder is loaded"));
        assert!(
            Arc::ptr_eq(&cluster, loaded.as_ref().unwrap()),
            "{layout:?}/{gate}: the node's decoder, reused"
        );
        for lost in [&[0][..], &[2], &[0, 2]] {
            let pools: Vec<DriveId> = lost.iter().map(|i| receipts[*i].locator.pool_id).collect();
            let (got, e) = get_whole(&rt, &c, copy(), Arc::clone(&cluster), &pools);
            assert!(
                e.is_none(),
                "{layout:?}/{gate}, members {lost:?} lost: {e:?}"
            );
            assert_eq!(
                sha256(&got),
                sha256(&body),
                "{layout:?}/{gate}, members {lost:?} lost: not the PUT's bytes"
            );
        }
    }

    // DENY: no [ec_provider], no EC members: no cluster coder, no decoder
    for (layout, gate) in [
        (DefaultLayout::Replica3, true),
        (DefaultLayout::Ec4p2, false),
        (DefaultLayout::Replica3, false),
    ] {
        let (cluster, loaded) = cluster_coder(layout, gate, None);
        assert!(cluster.is_none() && loaded.is_none(), "{layout:?}/{gate}");
    }
}
