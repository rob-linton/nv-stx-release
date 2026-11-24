//! q193 (b): [`delete_group_ordered`], several key DELETEs of one bucket in one transaction, over the publication tests'
//! in-memory `MetadataAuthority` double (its `reads_of` counts every read of every key, locked or not).

use super::*;

use crate::pipeline::delete::{
    GroupDeleted, MAX_DELETE_GROUP, delete_group_ordered, may_group_delete, stripe_of,
};
use crate::pipeline::publication::tests::{context_as, context_with};
use nv_stx_metadata::authority::{UnstampedDeleteMarkKey, UsageCounterShardKey};
use nv_stx_metadata::records::quota::UsageCounterShard;
use nv_stx_types::context::BucketContext;
use nv_stx_types::profile::TrustClass;
use std::collections::BTreeMap;

const NOW: i64 = 1_762_000_000_000_000_000;

/// The key of member `i`.
fn key(i: u8) -> ObjectKey {
    ObjectKey::from_wire_bytes(format!("grp/{i}").as_bytes()).unwrap()
}

/// Publishes a 5-byte PUT of member `i`'s key at generation `0x41 + i` (commit `0x11 + i`), under `versioning`.
fn put_key(md: &Mem, ctx: &RequestContext, i: u8, versioning: Option<&dyn VersionPolicy>) {
    let mut case = Case::new(0x41 + i, 0x11 + i, &[5]);
    case.put.key = key(i);
    let req = PublishRequest {
        versioning,
        ..case.req(ctx)
    };
    block_on(publish(md, &req)).unwrap();
}

/// Member `i`'s DELETE of the generation its PUT published, with IDs of its own.
fn req<'a>(
    ctx: &'a RequestContext,
    key: &'a ObjectKey,
    i: u8,
    versioning: Option<&'a dyn VersionPolicy>,
) -> DeleteRequest<'a> {
    DeleteRequest {
        ctx,
        bucket: bucket_ctx().bucket,
        key,
        generation: generation(0x41 + i),
        commit_id: CommitId::from_bytes([0xD1 + i; 16]).unwrap(),
        handoff_event_id: OutboxEventId::from_bytes([0x61 + i; 16]).unwrap(),
        removed_event_id: Some(OutboxEventId::from_bytes([0x81 + i; 16]).unwrap()),
        now_ns: NOW,
        withdraw: &[],
        withdraw_ids: &[],
        withdraw_chunks: &[],
        versioning,
        marker_generation: versioning.map(|_| generation(0xA1 + i)),
        bypass_governance: false,
        metered: false,
    }
}

/// A store with `n` keys published in a bucket of `versioning` (its 16 stripes at the record's generation; a versioned
/// bucket's PUTs under the AWS provider) and a limited usage shard holding every key's bytes.
fn store(ctx: &RequestContext, n: u8, versioning: Versioning) -> Mem {
    let p = Aws { attachment: false };
    let md = Mem::default();
    seed_bucket(&md, ctx, versioning);
    seed_stripes(&md, ctx, 1);
    let bound: Option<&dyn VersionPolicy> = (versioning != Versioning::Unversioned).then_some(&p);
    for i in 0..n {
        put_key(&md, ctx, i, bound);
    }
    seed_shard(&md, ctx, 5 * u64::from(n));
    md
}

fn group(md: &Mem, reqs: &[DeleteRequest<'_>]) -> Vec<GroupDeleted> {
    block_on(delete_group_ordered(md, reqs, OrderStamp::None))
}

/// The members' outcomes, every one decided (`Ok`/`Err`), else a test failure.
fn decided(out: Vec<GroupDeleted>) -> Vec<Result<DeleteOutcome, NvStxError>> {
    out.into_iter()
        .map(|g| match g {
            GroupDeleted::Decided(r) => r,
            GroupDeleted::PerKey => panic!("a member was not decided by the group"),
        })
        .collect()
}

fn encoded<K: RecordKey>(ctx: &RequestContext, k: &K) -> Vec<u8> {
    k.encode(&MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap())
        .unwrap()
}

/// Every row's body but the bucket's UnstampedDeleteMark (its body is the writing transaction's TSO, one per
/// transaction).
fn bodies(md: &Mem, ctx: &RequestContext) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mark = encoded(
        ctx,
        &UnstampedDeleteMarkKey {
            bucket: bucket_ctx().bucket,
        },
    );
    md.0.lock()
        .unwrap()
        .rows
        .iter()
        .filter(|(k, _)| **k != mark)
        .map(|(k, (b, _))| (k.clone(), b.clone()))
        .collect()
}

fn has_mark(md: &Mem, ctx: &RequestContext) -> bool {
    let mark = encoded(
        ctx,
        &UnstampedDeleteMarkKey {
            bucket: bucket_ctx().bucket,
        },
    );
    md.0.lock().unwrap().rows.contains_key(&mark)
}

fn markers(md: &Mem) -> Vec<PublicationMarker> {
    let mut m = md.0.lock().unwrap().markers.clone();
    m.sort_by(|a, b| a.commit_id.cmp(&b.commit_id));
    m
}

fn reset_counts(md: &Mem) {
    let mut s = md.0.lock().unwrap();
    s.begins = 0;
    s.commits = 0;
    s.group_commits.clear();
    s.reads_of.clear();
}

/// (1) ALLOW: six same-bucket key DELETEs (a provider bound, so each takes its stripe) commit in ONE transaction and one
/// group commit of six markers, and the bucket's usage shard and each distinct PolicyStripe are read exactly once.
/// Oracle: the same six DELETEs per key read the shard six times and each stripe once per member in it, over the same
/// counting double.
#[test]
fn q193_a_group_commits_once_and_takes_the_shard_and_each_stripe_once() {
    let p = Aws { attachment: false };
    let ctx = context();
    let n = 6u8;
    let keys: Vec<ObjectKey> = (0..n).map(key).collect();
    let reqs: Vec<DeleteRequest<'_>> = (0..n)
        .map(|i| req(&ctx, &keys[usize::from(i)], i, Some(&p)))
        .collect();
    let shard = encoded(
        &ctx,
        &crate::pipeline::quota::shard_key(bucket_ctx().bucket),
    );
    let stripes: Vec<Vec<u8>> = keys
        .iter()
        .map(|k| encoded(&ctx, &stripe_of(bucket_ctx().bucket, k)))
        .collect();
    let mut distinct = stripes.clone();
    distinct.sort();
    distinct.dedup();

    let grouped = store(&ctx, n, Versioning::Unversioned);
    reset_counts(&grouped);
    for r in decided(group(&grouped, &reqs)) {
        let o = r.unwrap();
        assert!(o.marker.is_none() && o.manifest_root.is_some());
    }
    {
        let s = grouped.0.lock().unwrap();
        assert_eq!((s.begins, s.commits), (1, 1), "one transaction, one commit");
        assert_eq!(
            s.group_commits,
            vec![usize::from(n)],
            "one group commit of every marker"
        );
        assert_eq!(
            s.reads_of.get(&shard).copied(),
            Some(1),
            "the shard read once"
        );
        for k in &distinct {
            assert_eq!(s.reads_of.get(k).copied(), Some(1), "each stripe read once");
        }
    }

    let per_key = store(&ctx, n, Versioning::Unversioned);
    reset_counts(&per_key);
    for r in &reqs {
        block_on(delete_current_ordered(&per_key, r, OrderStamp::None)).unwrap();
    }
    let s = per_key.0.lock().unwrap();
    assert_eq!(s.begins, usize::from(n), "oracle: one transaction per key");
    assert_eq!(
        s.reads_of.get(&shard).copied(),
        Some(usize::from(n)),
        "oracle: the per-key path reads the shard once per key"
    );
    for k in &distinct {
        let members = stripes.iter().filter(|s| *s == k).count();
        assert_eq!(s.reads_of.get(k).copied(), Some(members));
    }
}

/// (2) ALLOW: each member's outcome, marker, outbox events (gc.handoff, object.version-deleted) and quota delta equal
/// the per-key path's, for removals in an unversioned bucket and for delete markers in an Enabled one: the stores end
/// with the same rows (bodies) and the same markers, and each member answers what its own DELETE answers.
#[test]
fn q193_every_member_ends_as_its_per_key_delete_does() {
    let p = Aws { attachment: false };
    let ctx = context();
    let n = 5u8;
    let keys: Vec<ObjectKey> = (0..n).map(key).collect();
    for versioning in [Versioning::Unversioned, Versioning::Enabled] {
        let reqs: Vec<DeleteRequest<'_>> = (0..n)
            .map(|i| req(&ctx, &keys[usize::from(i)], i, Some(&p)))
            .collect();
        let per_key = store(&ctx, n, versioning);
        let want: Vec<DeleteOutcome> = reqs
            .iter()
            .map(|r| block_on(delete_current_ordered(&per_key, r, OrderStamp::None)).unwrap())
            .collect();
        let grouped = store(&ctx, n, versioning);
        let got: Vec<DeleteOutcome> = decided(group(&grouped, &reqs))
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(got, want, "{versioning:?}");
        assert_eq!(
            bodies(&grouped, &ctx),
            bodies(&per_key, &ctx),
            "{versioning:?}"
        );
        assert_eq!(markers(&grouped), markers(&per_key), "{versioning:?}");
        assert_eq!(has_mark(&grouped, &ctx), has_mark(&per_key, &ctx));
        assert_eq!(
            crate::pipeline::quota::tests::shard(&grouped, &ctx, bucket_ctx().bucket),
            crate::pipeline::quota::tests::shard(&per_key, &ctx, bucket_ctx().bucket),
        );
        if versioning == Versioning::Unversioned {
            assert!(
                has_mark(&grouped, &ctx),
                "the unstamped clears mark their bucket"
            );
            assert_eq!(
                crate::pipeline::quota::tests::shard(&grouped, &ctx, bucket_ctx().bucket),
                Some((0, 0)),
                "every removed byte freed"
            );
        }
    }
}

/// (3) DENY: a member whose key has no current version is refused on its own (`IO_NOT_FOUND`, as its own DELETE is), with
/// nothing of it written. ALLOW: the others still delete, in a second group transaction of the rest.
#[test]
fn q193_a_refused_member_is_refused_alone_and_the_rest_delete() {
    let ctx = context();
    let n = 4u8;
    let keys: Vec<ObjectKey> = (0..=n).map(key).collect();
    // member n's key is never published
    let md = store(&ctx, n, Versioning::Unversioned);
    let reqs: Vec<DeleteRequest<'_>> = (0..=n)
        .map(|i| req(&ctx, &keys[usize::from(i)], i, None))
        .collect();
    reset_counts(&md);
    let out = decided(group(&md, &reqs));
    let refused = out[usize::from(n)].as_ref().unwrap_err();
    assert_eq!(refused.code(), io::IO_NOT_FOUND);
    for r in &out[..usize::from(n)] {
        assert!(r.is_ok());
    }
    let s = md.0.lock().unwrap();
    assert_eq!(s.begins, 2, "the group, then the group of the rest");
    assert_eq!(s.group_commits, vec![usize::from(n)]);
    let refused_commit = CommitId::from_bytes([0xD1 + n; 16]).unwrap();
    assert!(
        s.markers
            .iter()
            .all(|m| m.commit_id != refused_commit.as_bytes().to_vec()),
        "no marker for the refused member"
    );
    drop(s);
    let head = |i: u8| {
        read::<ObjectHead>(
            &md,
            &ctx,
            &ObjectHeadKey {
                bucket: bucket_ctx().bucket,
                key: key(i),
            },
        )
    };
    assert!(head(n).is_none(), "nothing written for the refused key");
    for i in 0..n {
        assert!(head(i).unwrap().record.current.is_empty());
    }
}

/// (4) An MD conflict in the group commits nothing and gives every member back to the per-key path, which then ends
/// each as a per-key DELETE alone ends it; an undetermined group commit answers each member `MD_AMBIGUOUS_COMMIT` under
/// its OWN CommitId (the caller's reconcile settles each by its marker, never a replay).
#[test]
fn q193_a_conflict_falls_back_per_key_and_an_undetermined_commit_is_settled_per_member() {
    let ctx = context();
    let n = 4u8;
    let keys: Vec<ObjectKey> = (0..n).map(key).collect();
    let reqs: Vec<DeleteRequest<'_>> = (0..n)
        .map(|i| req(&ctx, &keys[usize::from(i)], i, None))
        .collect();
    let per_key = store(&ctx, n, Versioning::Unversioned);
    for r in &reqs {
        block_on(delete_current_ordered(&per_key, r, OrderStamp::None)).unwrap();
    }

    let md = store(&ctx, n, Versioning::Unversioned);
    let next = |md: &Mem| md.0.lock().unwrap().commits + 1;
    let at = next(&md);
    md.0.lock().unwrap().conflict_on.insert(at);
    let published = md.0.lock().unwrap().markers.len();
    let out = group(&md, &reqs);
    assert!(out.iter().all(|g| matches!(g, GroupDeleted::PerKey)));
    assert_eq!(
        md.0.lock().unwrap().markers.len(),
        published,
        "nothing committed"
    );
    for r in &reqs {
        block_on(delete_current_ordered(&md, r, OrderStamp::None)).unwrap();
    }
    assert_eq!(bodies(&md, &ctx), bodies(&per_key, &ctx));
    assert_eq!(markers(&md), markers(&per_key));

    for applied in [false, true] {
        let md = store(&ctx, n, Versioning::Unversioned);
        let at = next(&md);
        {
            let mut s = md.0.lock().unwrap();
            if applied {
                s.applied_ambiguous_on.insert(at);
            } else {
                s.ambiguous_on.insert(at);
            }
        }
        for (r, got) in reqs.iter().zip(decided(group(&md, &reqs))) {
            let e = got.unwrap_err();
            assert_eq!(e.code(), md::MD_AMBIGUOUS_COMMIT);
            assert_eq!(e.effect(), nv_stx_errors::Effect::Unknown);
            assert_eq!(
                e.reconcile(),
                Some(&nv_stx_errors::ReconcileRef::Commit {
                    commit_id: u128::from_be_bytes(*r.commit_id.as_bytes()),
                }),
                "each member under its own CommitId"
            );
            // the marker the reconcile reads: present exactly when the group commit landed
            let at = encoded(&ctx, crate::pipeline::delete::marker_of(r).key());
            assert_eq!(md.0.lock().unwrap().rows.contains_key(&at), applied);
        }
    }
}

/// (5) Tenancy. DENY: DELETEs of two buckets, or of two principals in one bucket, never share a transaction: each goes
/// per key and no transaction begins. ALLOW: the same principal's DELETEs of one bucket group.
#[test]
fn q193_different_buckets_or_principals_never_share_a_group() {
    let ctx = context();
    let other_bucket = context_with(
        BucketContext {
            bucket: BucketId::from_bytes([9; 16]).unwrap(),
            ..bucket_ctx()
        },
        TrustClass::TrustedInfrastructure,
    );
    let other_principal = context_as(0x77);
    let (k0, k1) = (key(0), key(1));
    let a = req(&ctx, &k0, 0, None);
    let b_bucket = DeleteRequest {
        bucket: BucketId::from_bytes([9; 16]).unwrap(),
        ..req(&other_bucket, &k1, 1, None)
    };
    let b_principal = req(&other_principal, &k1, 1, None);
    assert!(!may_group_delete(&a, &b_bucket));
    assert!(!may_group_delete(&a, &b_principal));
    for pair in [[a, b_bucket], [a, b_principal]] {
        let md = store(&ctx, 2, Versioning::Unversioned);
        reset_counts(&md);
        let out = group(&md, &pair);
        assert!(out.iter().all(|g| matches!(g, GroupDeleted::PerKey)));
        assert_eq!(md.0.lock().unwrap().begins, 0, "no shared transaction");
    }
    // ALLOW
    let b = req(&ctx, &k1, 1, None);
    assert!(may_group_delete(&a, &b));
    let md = store(&ctx, 2, Versioning::Unversioned);
    assert!(decided(group(&md, &[a, b])).iter().all(Result::is_ok));
    // the same key twice never shares one either
    assert!(!may_group_delete(&a, &req(&ctx, &k0, 2, None)));
}

/// A single DELETE, or more than [`MAX_DELETE_GROUP`], is left to the per-key path untouched.
#[test]
fn q193_one_member_or_too_many_take_the_per_key_path() {
    let ctx = context();
    let keys: Vec<ObjectKey> = (0..=u8::try_from(MAX_DELETE_GROUP).unwrap())
        .map(key)
        .collect();
    let reqs: Vec<DeleteRequest<'_>> = keys
        .iter()
        .zip(0u8..)
        .map(|(k, i)| req(&ctx, k, i, None))
        .collect();
    let md = store(&ctx, 1, Versioning::Unversioned);
    reset_counts(&md);
    for set in [&reqs[..1], &reqs[..]] {
        let out = group(&md, set);
        assert!(out.iter().all(|g| matches!(g, GroupDeleted::PerKey)));
    }
    assert_eq!(md.0.lock().unwrap().begins, 0);
}

/// Member `i`'s object length in the metered tests (distinct per member, so a sum of the wrong members shows).
fn len_of(i: u8) -> u64 {
    10 + 7 * u64::from(i)
}

/// Publishes member `i`'s PUT of [`len_of`]`(i)` bytes with metering on: the bucket is unlimited, so it is counted as
/// its commit's own UsageDelta row.
fn put_metered(md: &Mem, ctx: &RequestContext, i: u8) {
    use nv_stx_kernel::resources::metering::Metering;
    let mut case = Case::new(0x41 + i, 0x11 + i, &[len_of(i)]);
    case.put.key = key(i);
    let mut r = case.req(ctx);
    r.metering_event_id = Some(OutboxEventId::from_bytes([0x21 + i; 16]).unwrap());
    block_on(crate::pipeline::publication::publish_metered(
        md,
        &r,
        Metering::Enabled,
    ))
    .unwrap();
}

/// An unlimited bucket (no limits document) with `n` keys published with metering on. `exact`: shard 0 present with
/// coverage SINCE_CREATE (a bucket created with metering on, the decrement's fast path); else no shard (the slow path's
/// locked clamp).
fn metered_store(ctx: &RequestContext, n: u8, exact: bool) -> Mem {
    use nv_stx_metadata::records::quota::{COVERAGE_SINCE_CREATE, SCOPE_KIND_BUCKET};
    let md = Mem::default();
    seed_bucket(&md, ctx, Versioning::Unversioned);
    seed_stripes(&md, ctx, 1);
    if exact {
        let k = crate::pipeline::quota::shard_key(bucket_ctx().bucket);
        let rec = UsageCounterShard {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: bucket_ctx().bucket.as_bytes().to_vec(),
            dimension: u32::from(k.dimension),
            shard: u32::from(k.shard),
            coverage: COVERAGE_SINCE_CREATE,
            ..UsageCounterShard::default()
        };
        let mut body = Vec::new();
        rec.encode_body(&mut body).unwrap();
        md.0.lock()
            .unwrap()
            .rows
            .insert(encoded(ctx, &k), (body, 1));
    }
    for i in 0..n {
        put_metered(&md, ctx, i);
    }
    md
}

/// The bucket's metered usage: Σ committed over its metered shards plus Σ of its unfolded UsageDelta rows.
fn metered_usage(md: &Mem, ctx: &RequestContext) -> i64 {
    use nv_stx_metadata::records::quota::METERED_SHARDS;
    let b = bucket_ctx().bucket;
    let zero = crate::pipeline::quota::shard_key(b);
    let shards: i64 = (0..METERED_SHARDS)
        .filter_map(|s| {
            read::<UsageCounterShard>(md, ctx, &UsageCounterShardKey::bucket(b, zero.dimension, s))
        })
        .map(|v| v.record.committed)
        .sum();
    let deltas: i64 = crate::pipeline::quota::tests::deltas_of(md, ctx, b)
        .iter()
        .map(|d| d.1)
        .sum();
    shards + deltas
}

/// q193 (b), #4070 review L3: the group's metered free (metering on, an unlimited bucket). ALLOW: `n` grouped DELETEs
/// commit in one transaction and the bucket's metered usage drops by exactly the deleted objects' summed bytes, each
/// freed once (usage after = the one kept key's bytes, never negative); with exact coverage (the fast path) each member
/// writes its own `-len` UsageDelta row, once. Oracle (the OFF twin): the same DELETEs on the per-key path, each its
/// own transaction, end at the SAME usage and the same rows, on a bucket of each coverage regime.
#[test]
fn q193_a_metered_group_frees_the_deleted_bytes_once_as_per_key_deletes_do() {
    let ctx = context();
    let n = 5u8;
    // key n is published and kept: its bytes stay counted
    let keys: Vec<ObjectKey> = (0..=n).map(key).collect();
    let reqs: Vec<DeleteRequest<'_>> = (0..n)
        .map(|i| DeleteRequest {
            metered: true,
            ..req(&ctx, &keys[usize::from(i)], i, None)
        })
        .collect();
    let before = i64::try_from((0..=n).map(len_of).sum::<u64>()).unwrap();
    let deleted = i64::try_from((0..n).map(len_of).sum::<u64>()).unwrap();
    let want = before - deleted;
    assert_eq!(want, i64::try_from(len_of(n)).unwrap());
    for exact in [true, false] {
        let grouped = metered_store(&ctx, n + 1, exact);
        assert_eq!(metered_usage(&grouped, &ctx), before, "exact={exact}");
        reset_counts(&grouped);
        for r in decided(group(&grouped, &reqs)) {
            r.unwrap();
        }
        {
            let s = grouped.0.lock().unwrap();
            assert_eq!(
                (s.begins, s.commits),
                (1, 1),
                "exact={exact}: one group transaction"
            );
        }
        let got = metered_usage(&grouped, &ctx);
        assert_eq!(
            got, want,
            "exact={exact}: the group frees the deleted bytes once"
        );
        assert!(got >= 0, "exact={exact}: usage never negative");

        let per_key = metered_store(&ctx, n + 1, exact);
        reset_counts(&per_key);
        for r in &reqs {
            block_on(delete_current_ordered(&per_key, r, OrderStamp::None)).unwrap();
        }
        assert_eq!(
            per_key.0.lock().unwrap().begins,
            usize::from(n),
            "exact={exact}: oracle: one transaction per key"
        );
        assert_eq!(
            metered_usage(&per_key, &ctx),
            got,
            "exact={exact}: the per-key DELETEs end at the group's usage"
        );
        assert_eq!(
            bodies(&grouped, &ctx),
            bodies(&per_key, &ctx),
            "exact={exact}: the same rows"
        );
        let mut frees: Vec<(CommitId, i64)> =
            crate::pipeline::quota::tests::deltas_of(&grouped, &ctx, bucket_ctx().bucket)
                .into_iter()
                .filter(|d| d.1 < 0)
                .collect();
        frees.sort();
        if exact {
            let mut expect: Vec<(CommitId, i64)> = reqs
                .iter()
                .zip(0u8..)
                .map(|(r, i)| (r.commit_id, -i64::try_from(len_of(i)).unwrap()))
                .collect();
            expect.sort();
            assert_eq!(frees, expect, "one -len row per member, each once");
        } else {
            assert_eq!(frees, vec![], "the slow path frees on the shards, no row");
        }
    }
}
