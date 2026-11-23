//! S4.32 S2f round 2 (item 5): this module's real-pool C4 target for the end-to-end PEER tests through the real
//! acceptor (`acceptor::product_tests::storage_peer_tests`): a [`PeerTarget`] over a real CP-014 pool (records written
//! by the local write path, their RecordOwner rows under the bed's object generation) behind the acceptor's
//! [`BlockingTarget`], and the envelopes of a windowed stage and of a fetch whose tokens the coordinator kernel's
//! issuers mint under the dialled session's C4 key.

use crate::acceptor::storage_peer::{BlockingTarget, PeerServe};

use super::fetch_tests::{FetchGrant, fetch_body, fetch_env, fetch_token_under, store};
use super::window_tests::{check_receipt, payload_of, windowed_body_under};
use super::*;

/// The most bytes one `WindowPosted` carries (a coordinator cuts a windowed record into these).
pub(crate) const WINDOW_POST: usize = nv_stx_rpc::peer::MAX_WINDOW_POST as usize;

/// A target over one real pool, and the locators of the records written into it.
pub(crate) struct PooledTarget {
    pub(crate) target: Arc<dyn PeerServe>,
    pub(crate) locators: Vec<Vec<u8>>,
    _root: Root,
}

/// A target over a fresh real pool `pool` holding `recs` (`(n, payload)`, record `n`), its async calls on `rt`.
pub(crate) fn pooled_target(
    tag: &str,
    pool: [u8; 16],
    rt: &tokio::runtime::Runtime,
    recs: &[(u8, &[u8])],
) -> PooledTarget {
    let b = bed(tag, pool);
    let locators = rt.block_on(store(&b, recs));
    let Bed { root, target, .. } = b;
    PooledTarget {
        target: Arc::new(BlockingTarget {
            target,
            rt: rt.handle().clone(),
        }),
        locators,
        _root: root,
    }
}

/// A `Read` fetch of records `(n, locator)` with a `PeerFetch` token minted under `key`.
pub(crate) fn fetch_envelope(key: &SessionCapKey, recs: &[(u8, &[u8])]) -> proto::Envelope {
    let ids: Vec<u8> = recs.iter().map(|(n, _)| *n).collect();
    let p = nv_stx_auth::capability::FetchPurpose::Read;
    fetch_env(fetch_body(
        fetch_token_under(&FetchGrant::ok(p, &ids), key),
        u32::from(p.code()),
        1,
        recs,
    ))
}

/// A windowed `StageProtected` `stage` of records `(n, payload)` (lengths and digests declared, no bytes) with a
/// `ReplicaWrite` token minted under `key`.
pub(crate) fn windowed_stage_envelope(
    key: &SessionCapKey,
    stage: u8,
    recs: &[(u8, &[u8])],
) -> proto::Envelope {
    stage_env(windowed_body_under(stage, recs, key))
}

/// The target's receipt for `stage` holds every record's synced digest, for this node and generation.
pub(crate) fn check_stage_receipt(r: &proto::ResponseEnvelope, stage: u8, recs: &[(u8, &[u8])]) {
    check_receipt(r, stage, recs);
}

/// A deterministic payload of `len` bytes.
pub(crate) fn payload(len: usize, seed: u8) -> Vec<u8> {
    payload_of(len, seed)
}

/// Record `n`'s 16-byte ID, as [`pooled_target`] wrote it.
pub(crate) fn record_id(n: u8) -> [u8; 16] {
    super::record_id(n)
}

/// (S4.32 S5) The coordinator's own view of [`windowed_stage_envelope`]'s stage, for `stage_once`: the envelope's scope
/// as a `PeerScope` and the records inline (their payloads, `payload_len` absent), the token minted under `key`.
pub(crate) fn stage_parts(
    key: &SessionCapKey,
    stage: u8,
    recs: &[(u8, &[u8])],
) -> (crate::exec::peer_client::PeerScope, pp::StageProtected) {
    let env = windowed_stage_envelope(key, stage, recs);
    let (Some(ids), Some(s), Some(Req::StageProtected(mut body))) = (env.ids, env.scope, env.body)
    else {
        panic!("a StageProtected envelope")
    };
    for (r, (_, p)) in body.records.iter_mut().zip(recs) {
        r.payload = p.to_vec();
        r.payload_len = 0;
    }
    let b16 = |v: &[u8]| <[u8; 16]>::try_from(v).unwrap();
    let scope = crate::exec::peer_client::PeerScope {
        tenant: b16(&s.tenant),
        namespace: b16(&s.namespace),
        profile_id: b16(&s.profile_id),
        profile_version: s.profile_version,
        policy_generation: s.policy_generation,
        namespace_epoch: s.namespace_epoch,
        storage_format_version: s.storage_format_version,
        request_id: b16(&ids.request_id),
        commit_id: b16(&ids.commit_id),
        trace: env.trace,
        config_generation: env.config_generation,
    };
    (scope, body)
}

/// The node [`pooled_target`]'s target answers as (its bed's, which its receipts name): not the acceptor's TLS identity
/// node, so a test that checks receipts against the dialled node maps it here.
pub(crate) fn target_node() -> NodeId {
    node(NODE)
}
