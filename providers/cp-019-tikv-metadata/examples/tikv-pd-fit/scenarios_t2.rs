//! S42-S45 (S1.18 (C) slice 1, the T2 administrative audit append; the real-TiKV half owed by #2382, whose unit tests in
//! `src/audit_t2_tests.rs` run over an in-memory double): `audit_t2::append_admin_audit` inside an `AdminAudit`
//! transaction of `TikvAuthority`, against the pinned TiKV/PD.
//!
//! Every tenant is drawn for the run (`run_bytes`), so rows left by an earlier run on the same data root never decide a
//! result. Heads are staged through the `AdminAudit` purpose (get for update, then compare-and-set) and batches through
//! the `AdminAuditSeal` purpose (insert-if-absent), as the unit tests stage them; nothing is written past the gate. The
//! raw client only reads: a snapshot scan of the tenant's whole Administrative header is the independent oracle of
//! what the store holds.
//! - S42: the reverse scan with limit 1 (`last_admin_audit_batch`) answers the newest `0x22` batch of the scope's own
//!   partition, whatever the insert order (ALLOW), and never a row of the next partition, of the tenant just below or
//!   just above in key order, or anything for an empty partition or tenant between two populated ones (DENY). The
//!   append over it reads that batch's `last_audit_seq` (lag 10, `Normal`).
//! - S43: eight concurrent appends on one scope serialise on the AuditHead `0x21` lock: the first holds it for 400 ms
//!   while the others wait. A loser may retry on `MD_CONFLICT` (in a new transaction); every other error fails the
//!   scenario. The committed seqs are exactly 1..=8, no gap and no duplicate, the head is 9, and each `0x20` row holds
//!   the draft of the appender that was answered that seq.
//! - S44: an append at lag 922 (`mutation-floor`) is refused with `TEL_AUDIT_RESERVE_FULL`; after the caller's rollback
//!   the tenant's Administrative rows are byte for byte unchanged (no `0x20` row, the `0x21` head at its revision). The
//!   PRESERVE pair: one more sealed event (lag 921, `Warn`) admits the next append at once (the rolled-back head lock
//!   is gone) and it commits at seq 1001.
//! - S45: the append's insert-if-absent onto an existing `0x20` row (an event at seq 1 with no head) fails at commit
//!   with `MD_CONFLICT` and overwrites nothing, the head included; so does a second sealer's insert of an existing
//!   `0x22` batch.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use nv_stx_cp_019_tikv_metadata::audit_t2::{
    AdminAuditDraft, AdminAuditPosition, append_admin_audit,
};
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_errors::{Deadline, md, tel};
use nv_stx_metadata::admin_audit::{
    AdminAuditBatchKey, AdminAuditEventKey, AdminAuditHeadKey, FAMILY_ADMIN_AUDIT_EVENT,
    FAMILY_ADMIN_AUDIT_HEAD, T2_PARTITION,
};
use nv_stx_metadata::authority::{
    GuardedTxn, MdError, MetadataAuthority, MetadataScope, TxnOptions,
};
use nv_stx_metadata::key::{AdminScope, KeyBuf, strinc};
use nv_stx_metadata::records::admin_audit::{AdminAuditBatch, AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::audit_batch::AuditBatchBody;
use nv_stx_telemetry::audit::batch::{
    HeadRange, SealHeader, SealedBy, SourceRange, encode_batch, seal, source_range,
};
use nv_stx_telemetry::audit::proto::{
    AuditStreamRef, ClockQualityStamp, ClockState, ReserveTier, ScopeKind, StreamKind,
    TelemetryScope,
};
use nv_stx_types::id::{CommitId, TenantId};
use tikv_client::{TransactionClient, TransactionOptions};

use super::{Outcome, ids, join_all, run_bytes};

/// S42-S45 in order, each result under its scenario name.
pub(super) async fn run(auth: &TikvAuthority, raw: &TransactionClient) -> Vec<Outcome> {
    vec![
        (
            "s42_t2_newest_batch_of_own_partition",
            s42_t2_newest_batch_of_own_partition(auth, raw).await,
        ),
        (
            "s43_t2_concurrent_appends_serialise",
            s43_t2_concurrent_appends_serialise(auth, raw).await,
        ),
        (
            "s44_t2_mutation_floor_writes_nothing",
            s44_t2_mutation_floor_writes_nothing(auth, raw).await,
        ),
        (
            "s45_t2_insert_if_absent_event_conflict",
            s45_t2_insert_if_absent_event_conflict(auth, raw).await,
        ),
    ]
}

/// Tenants for one run, in key order: one run-drawn ID whose last byte is each of `lasts` (ascending), so they sit next
/// to each other in the Administrative domain and nothing else lies between them.
fn tenants<const N: usize>(tag: u8, lasts: [u8; N]) -> Result<[TenantId; N], String> {
    let base = run_bytes(tag)?;
    let mut out = Vec::with_capacity(N);
    for last in lasts {
        let mut b = base;
        b[15] = last;
        out.push(ids(TenantId::from_bytes(b), "tenant")?);
    }
    out.try_into().map_err(|_| "tenant count".to_owned())
}

/// The `AdminAudit` (append) and `AdminAuditSeal` (sealer) test scopes of tenant `t`.
fn scopes(t: TenantId) -> Result<(MetadataScope, MetadataScope), String> {
    let commit = ids(CommitId::from_bytes(run_bytes(0xA7)?), "commit")?;
    let d = Deadline::after(Instant::now(), Duration::from_secs(120));
    Ok((
        MetadataScope::for_test_admin_audit(Some(t), commit, d),
        MetadataScope::for_test_admin_audit_seal(Some(t), commit, d),
    ))
}

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// A sealed T2 batch of tenant `t`'s stream on `partition`: batch `batch_seq`, one event at head seq `last`, so its
/// `last_audit_seq` (the append's `sealed_through`) is `last`. The unit tests' `t2_batch`, for any partition.
fn t2_batch(
    t: &TenantId,
    partition: u16,
    batch_seq: u64,
    last: u64,
) -> Result<AdminAuditBatch, String> {
    let h = SealHeader {
        stream: AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: ScopeKind::Tenant as i32,
                tenant_id: t.as_bytes().to_vec(),
                ..Default::default()
            }),
            stream_kind: StreamKind::T2 as i32,
            partition: partition.to_be_bytes().to_vec(),
        },
        batch_seq,
        first_audit_seq: last,
        source_range: SourceRange {
            range: Some(source_range::Range::Head(HeadRange {
                partition: u32::from(partition),
                first_seq: last,
                last_seq: last,
            })),
        },
        prev_batch_digest: if batch_seq == 1 { [0; 32] } else { [0x9D; 32] },
        sealed_by: SealedBy {
            node_id: vec![1; 16],
            role: 3,
            identity_key_id: Vec::new(),
            sealer_cert_sha256: vec![0; 32],
        },
        sealed_unix_ns: 1,
        clock: ClockQualityStamp {
            state: ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        },
    };
    let b = seal(h, vec![vec![0x5E; 40]], sha).map_err(|e| format!("seal: {e:?}"))?;
    let bytes = encode_batch(&b).map_err(|e| format!("encode batch: {e:?}"))?;
    Ok(AdminAuditBatch(
        AuditBatchBody::new(bytes).map_err(|e| format!("batch body: {e:?}"))?,
    ))
}

fn code(e: &MdError) -> String {
    format!("{:?}", e.code())
}

/// Writes the head of `s` (an `AdminAudit` scope) as `next_seq`: get for update, then compare-and-set, then commit.
async fn plant_head(auth: &TikvAuthority, s: &MetadataScope, next_seq: u64) -> Result<(), String> {
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("plant head begin: {}", code(&e)))?;
    let k = AdminAuditHeadKey {
        partition: T2_PARTITION,
    };
    let staged = match t.get_for_update::<AdminAuditHead>(&k).await {
        Ok(cur) => t.put_if_revision(&k, &AdminAuditHead { next_seq }, cur.map(|v| v.revision)),
        Err(e) => Err(e),
    };
    if let Err(e) = staged {
        let _ = t.rollback().await;
        return Err(format!("plant head: {}", code(&e)));
    }
    t.commit(None)
        .await
        .map(|_| ())
        .map_err(|e| format!("plant head commit: {}", code(&e)))
}

/// Inserts `batch` as `(partition, batch_seq)` through the sealer scope `sl` (insert-if-absent), then commits.
async fn plant_batch(
    auth: &TikvAuthority,
    sl: &MetadataScope,
    partition: u16,
    batch_seq: u64,
    batch: &AdminAuditBatch,
) -> Result<(), MdError> {
    let mut t = auth
        .begin(sl, TxnOptions::publication(sl.deadline()))
        .await?;
    let k = AdminAuditBatchKey {
        partition,
        batch_seq,
    };
    if let Err(e) = t.put_if_revision(&k, batch, None) {
        let _ = t.rollback().await;
        return Err(e);
    }
    t.commit(None).await.map(|_| ())
}

/// The newest batch of `partition` as the append reads it: `last_admin_audit_batch` in an `AdminAudit` transaction.
async fn newest(
    auth: &TikvAuthority,
    s: &MetadataScope,
    partition: u16,
) -> Result<Option<(AdminAuditBatchKey, Vec<u8>)>, String> {
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("begin: {}", code(&e)))?;
    let got = t.last_admin_audit_batch(partition).await;
    let _ = t.rollback().await;
    got.map(|o| o.map(|(k, b)| (k, b.as_bytes().to_vec())))
        .map_err(|e| format!("last_admin_audit_batch({partition}): {}", code(&e)))
}

/// The head of `s` (an `AdminAudit` scope) as `(next_seq, revision)`, read without a lock.
async fn head_of(auth: &TikvAuthority, s: &MetadataScope) -> Result<Option<(u64, u64)>, String> {
    let mut t = auth
        .begin(s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("begin: {}", code(&e)))?;
    let got = t
        .get::<AdminAuditHead>(&AdminAuditHeadKey {
            partition: T2_PARTITION,
        })
        .await;
    let _ = t.rollback().await;
    got.map(|o| o.map(|v| (v.record.next_seq, v.revision)))
        .map_err(|e| format!("head get: {}", code(&e)))
}

/// Every `0x20` event of partition 0 as the sealer reads it (`admin_audit_events_after(0, 0, 256)`): `(seq, bytes)`.
async fn events(auth: &TikvAuthority, sl: &MetadataScope) -> Result<Vec<(u64, Vec<u8>)>, String> {
    let mut t = auth
        .begin(sl, TxnOptions::publication(sl.deadline()))
        .await
        .map_err(|e| format!("begin: {}", code(&e)))?;
    let got = t.admin_audit_events_after(T2_PARTITION, 0, 256).await;
    let _ = t.rollback().await;
    got.map(|v| {
        v.into_iter()
            .map(|(k, e): (AdminAuditEventKey, AdminAuditEvent)| (k.seq, e.into_bytes()))
            .collect()
    })
    .map_err(|e| format!("events_after: {}", code(&e)))
}

/// Tenant `t`'s Administrative header `01 20 01 ‖ t` (the key bytes before the family byte).
fn admin_header(t: &TenantId) -> Result<Vec<u8>, String> {
    let mut h = KeyBuf::administrative(AdminScope::Tenant(*t.as_bytes()), FAMILY_ADMIN_AUDIT_EVENT)
        .and_then(KeyBuf::finish)
        .map_err(|e| e.to_string())?;
    h.pop();
    Ok(h)
}

/// The oracle: every key and value under tenant `t`'s Administrative header, read raw at one fresh timestamp.
async fn admin_rows(
    raw: &TransactionClient,
    t: &TenantId,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, String> {
    let lo = admin_header(t)?;
    let hi = strinc(&lo).map_err(|e| e.to_string())?;
    let ts = raw.current_timestamp().await.map_err(|e| e.to_string())?;
    let mut snap = raw.snapshot(ts, TransactionOptions::new_optimistic().read_only());
    Ok(snap
        .scan(lo..hi, 10_000)
        .await
        .map_err(|e| e.to_string())?
        .map(|p| {
            let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
            (Vec::<u8>::from(k), v)
        })
        .collect())
}

/// How many of `rows` (under tenant `t`'s header) are of `family`.
fn family_count(
    rows: &BTreeMap<Vec<u8>, Vec<u8>>,
    t: &TenantId,
    family: u8,
) -> Result<usize, String> {
    let h = admin_header(t)?;
    Ok(rows
        .keys()
        .filter(|k| k.starts_with(&h) && k.get(h.len()) == Some(&family))
        .count())
}

/// One append of `d` under `s` in its own transaction, committed when it is admitted and rolled back when refused.
async fn append_and_commit(
    auth: &TikvAuthority,
    s: &MetadataScope,
    d: AdminAuditDraft,
) -> Result<AdminAuditPosition, MdError> {
    let mut t = auth.begin(s, TxnOptions::publication(s.deadline())).await?;
    match append_admin_audit(&mut t, s, d).await {
        Ok(p) => t.commit(None).await.map(|_| p),
        Err(e) => {
            let _ = t.rollback().await;
            Err(e)
        }
    }
}

/// S42: the newest batch of the scope's own partition, never a neighbour's (module docs).
pub(super) async fn s42_t2_newest_batch_of_own_partition(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    // in key order: `below` < A < `empty` < `above`, all in one run-drawn neighbourhood
    let [below, a, empty, above] = tenants(0x42, [0x10, 0x20, 0x30, 0x40])?;
    let (a_audit, a_seal) = scopes(a)?;
    let stage = |t: TenantId, partition: u16, batch_seq: u64, last: u64| async move {
        let (_, sl) = scopes(t)?;
        let b = t2_batch(&t, partition, batch_seq, last)?;
        plant_batch(auth, &sl, partition, batch_seq, &b)
            .await
            .map_err(|e| format!("stage batch ({partition}, {batch_seq}): {}", code(&e)))?;
        Ok::<_, String>(b.as_bytes().to_vec())
    };
    // A's partition 0, newest key inserted first; A's partition 1 (the keys right after partition 0's range); the
    // tenants just below and just above A, each with a higher batch_seq than A's newest
    let a3 = stage(a, 0, 3, 30).await?;
    stage(a, 0, 1, 10).await?;
    stage(a, 0, 2, 20).await?;
    let a1_9 = stage(a, 1, 9, 90).await?;
    let below8 = stage(below, 0, 8, 80).await?;
    let above7 = stage(above, 0, 7, 70).await?;

    // ALLOW: A's partition 0 answers batch 3 with its exact bytes; partition 1 answers its own batch 9
    match newest(auth, &a_audit, 0).await? {
        Some((k, b)) if k.partition == 0 && k.batch_seq == 3 && b == a3 => {}
        other => return Err(format!("A partition 0: {:?}", other.map(|(k, _)| k))),
    }
    match newest(auth, &a_audit, 1).await? {
        Some((k, b)) if k.partition == 1 && k.batch_seq == 9 && b == a1_9 => {}
        other => return Err(format!("A partition 1: {:?}", other.map(|(k, _)| k))),
    }
    // DENY: an empty partition right after a populated one answers nothing (never partition 1's batch 9)
    if let Some((k, _)) = newest(auth, &a_audit, 2).await? {
        return Err(format!("A's empty partition 2 answered {k:?}"));
    }
    // DENY: an empty tenant between A (partition 1 below it) and `above` answers nothing
    let (e_audit, _) = scopes(empty)?;
    if let Some((k, _)) = newest(auth, &e_audit, 0).await? {
        return Err(format!("the empty tenant answered {k:?}"));
    }
    // each neighbour answers only its own batch
    for (t, want_seq, want) in [(below, 8, &below8), (above, 7, &above7)] {
        let (s, _) = scopes(t)?;
        match newest(auth, &s, 0).await? {
            Some((k, b)) if k.partition == 0 && k.batch_seq == want_seq && &b == want => {}
            other => {
                return Err(format!(
                    "neighbour batch {want_seq}: {:?}",
                    other.map(|(k, _)| k)
                ));
            }
        }
    }
    // the append reads batch 3 (sealed through 30): head 41 is lag 10, Normal. Partition 1's batch (sealed through
    // 90, past the head) or a neighbour's batch (another stream) would be MD_VALUE_MALFORMED instead
    plant_head(auth, &a_audit, 41).await?;
    let p = append_and_commit(auth, &a_audit, AdminAuditDraft::new(vec![0x42; 24]))
        .await
        .map_err(|e| format!("A append: {}", code(&e)))?;
    if (p.seq, p.lag, p.tier) != (41, 10, ReserveTier::Normal) {
        return Err(format!("A append at {p:?}, want seq 41, lag 10, Normal"));
    }
    match events(auth, &a_seal).await?.as_slice() {
        [(41, b)] if b == &vec![0x42; 24] => {}
        other => return Err(format!("A's events after the append: {other:?}")),
    }
    // the empty tenant's append reads no batch: head 950 is lag 949 (mutation-floor), refused, nothing written
    plant_head(auth, &e_audit, 950).await?;
    let before = admin_rows(raw, &empty).await?;
    match append_and_commit(auth, &e_audit, AdminAuditDraft::new(vec![0x43; 8])).await {
        Err(e) if e.code() == tel::TEL_AUDIT_RESERVE_FULL => {}
        other => {
            return Err(format!(
                "the empty tenant's append at lag 949: {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    if admin_rows(raw, &empty).await? != before {
        return Err("the empty tenant's refused append changed its rows".to_owned());
    }
    Ok(())
}

/// S43: concurrent appends serialise on the head lock; seqs 1..=n, no gap, no duplicate (module docs).
pub(super) async fn s43_t2_concurrent_appends_serialise(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    const N: u8 = 8;
    const RETRIES: u32 = 4;
    let [t] = tenants(0x43, [0x10])?;
    let (s, sl) = scopes(t)?;
    let body = |i: u8| vec![0xA0 | i; 16 + usize::from(i)];
    let one = |i: u8| {
        let s = s.clone();
        async move {
            // the first locks at once and holds; the others ask for the head while it is held
            let t0 = Instant::now();
            tokio::time::sleep(if i == 0 {
                Duration::ZERO
            } else {
                Duration::from_millis(100)
            })
            .await;
            let mut conflicts = 0u32;
            loop {
                let mut t = auth
                    .begin(&s, TxnOptions::publication(s.deadline()))
                    .await
                    .map_err(|e| format!("{i} begin: {}", code(&e)))?;
                let p = match append_admin_audit(&mut t, &s, AdminAuditDraft::new(body(i))).await {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = t.rollback().await;
                        if e.code() == md::MD_CONFLICT && conflicts < RETRIES {
                            conflicts += 1;
                            continue;
                        }
                        return Err(format!("{i} append: {}", code(&e)));
                    }
                };
                if i == 0 && conflicts == 0 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                match t.commit(None).await {
                    Ok(_) => return Ok((i, p.seq, conflicts, t0.elapsed())),
                    // a loser fails cleanly and retries in a new transaction (every read again)
                    Err(e) if e.code() == md::MD_CONFLICT && conflicts < RETRIES => conflicts += 1,
                    Err(e) => return Err(format!("{i} commit: {}", code(&e))),
                }
            }
        }
    };
    let got = join_all((0..N).map(one).collect()).await;
    let failed: Vec<&String> = got.iter().filter_map(|r| r.as_ref().err()).collect();
    if !failed.is_empty() {
        return Err(format!("{} of {N} lost: {failed:?}", failed.len()));
    }
    let won: Vec<(u8, u64, u32, Duration)> = got.into_iter().flatten().collect();
    eprintln!(
        "tikv-pd-fit: s43 {}",
        won.iter()
            .map(|(i, seq, c, d)| format!(
                "appender {i} seq {seq} conflicts {c} {} ms",
                d.as_millis()
            ))
            .collect::<Vec<_>>()
            .join("; ")
    );
    let mut seqs: Vec<u64> = won.iter().map(|w| w.1).collect();
    seqs.sort_unstable();
    if seqs != (1..=u64::from(N)).collect::<Vec<_>>() {
        return Err(format!("committed seqs {seqs:?}, want 1..={N}"));
    }
    match head_of(auth, &s).await? {
        Some((next, _)) if next == u64::from(N) + 1 => {}
        h => return Err(format!("head {h:?}, want next_seq {}", u64::from(N) + 1)),
    }
    // each row holds the draft of the appender answered its seq (no lost or overwritten event)
    let stored = events(auth, &sl).await?;
    let mut want: Vec<(u64, Vec<u8>)> = won.iter().map(|(i, seq, _, _)| (*seq, body(*i))).collect();
    want.sort();
    if stored != want {
        return Err(format!(
            "stored events {:?}, want {:?}",
            stored.iter().map(|e| (e.0, e.1.len())).collect::<Vec<_>>(),
            want.iter().map(|e| (e.0, e.1.len())).collect::<Vec<_>>()
        ));
    }
    // the raw oracle: exactly N event rows and one head under the tenant's header
    let rows = admin_rows(raw, &t).await?;
    let (ev, hd) = (
        family_count(&rows, &t, FAMILY_ADMIN_AUDIT_EVENT)?,
        family_count(&rows, &t, FAMILY_ADMIN_AUDIT_HEAD)?,
    );
    if (ev, hd, rows.len()) != (usize::from(N), 1, usize::from(N) + 1) {
        return Err(format!(
            "raw rows: {ev} events, {hd} heads, {} in all",
            rows.len()
        ));
    }
    Ok(())
}

/// S44: refused at the mutation floor, nothing changes after rollback; the next admitted append commits (module docs).
pub(super) async fn s44_t2_mutation_floor_writes_nothing(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    let [t] = tenants(0x44, [0x10])?;
    let (s, sl) = scopes(t)?;
    // head 1001, sealed through 78: lag 922
    plant_head(auth, &s, 1001).await?;
    plant_batch(auth, &sl, 0, 1, &t2_batch(&t, 0, 1, 78)?)
        .await
        .map_err(|e| format!("stage batch 1: {}", code(&e)))?;
    let before = admin_rows(raw, &t).await?;
    let head_before = head_of(auth, &s).await?;
    let mut txn = auth
        .begin(&s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("begin: {}", code(&e)))?;
    let r = append_admin_audit(&mut txn, &s, AdminAuditDraft::new(vec![0x44; 32])).await;
    // the caller propagates the refusal and rolls back
    let rb = txn.rollback().await;
    match r {
        Err(e) if e.code() == tel::TEL_AUDIT_RESERVE_FULL => {}
        other => return Err(format!("lag 922: {:?}", other.map_err(|e| e.code()))),
    }
    rb.map_err(|e| format!("rollback: {}", code(&e)))?;
    if admin_rows(raw, &t).await? != before {
        return Err("the refused append changed the tenant's Administrative rows".to_owned());
    }
    if head_of(auth, &s).await? != head_before || head_before.map(|h| h.0) != Some(1001) {
        return Err(format!("head {head_before:?} moved or is not 1001"));
    }
    if family_count(&before, &t, FAMILY_ADMIN_AUDIT_EVENT)? != 0
        || !events(auth, &sl).await?.is_empty()
    {
        return Err("an AuditEvent row exists after the refusal".to_owned());
    }
    // PRESERVE: sealed through 79 makes the lag 921 (Warn); the rolled-back head lock is gone, so the append runs at
    // once (a lock left behind would hold it for the lock's TTL)
    plant_batch(auth, &sl, 0, 2, &t2_batch(&t, 0, 2, 79)?)
        .await
        .map_err(|e| format!("stage batch 2: {}", code(&e)))?;
    let t0 = Instant::now();
    let p = append_and_commit(auth, &s, AdminAuditDraft::new(vec![0x45; 32]))
        .await
        .map_err(|e| format!("lag 921: {}", code(&e)))?;
    let took = t0.elapsed();
    if (p.seq, p.lag, p.tier) != (1001, 921, ReserveTier::Warn) {
        return Err(format!("lag 921 append at {p:?}"));
    }
    if took > Duration::from_secs(10) {
        return Err(format!(
            "the admitted append waited {} ms for the head",
            took.as_millis()
        ));
    }
    match head_of(auth, &s).await? {
        Some((1002, _)) => {}
        h => return Err(format!("head after the admitted append {h:?}")),
    }
    match events(auth, &sl).await?.as_slice() {
        [(1001, b)] if b == &vec![0x45; 32] => Ok(()),
        other => Err(format!("events after the admitted append: {other:?}")),
    }
}

/// S45: insert-if-absent onto an existing `0x20` (and `0x22`) row fails at commit, never overwrites (module docs).
pub(super) async fn s45_t2_insert_if_absent_event_conflict(
    auth: &TikvAuthority,
    raw: &TransactionClient,
) -> Result<(), String> {
    let [t] = tenants(0x45, [0x10])?;
    let (s, sl) = scopes(t)?;
    let first = vec![0x01; 8];
    // an event at seq 1 with no head (a corrupt stream whose head lags its events), through the AdminAudit purpose
    let mut txn = auth
        .begin(&s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("begin: {}", code(&e)))?;
    let ev = AdminAuditEvent::new(first.clone()).map_err(|e| format!("event: {e:?}"))?;
    let k1 = AdminAuditEventKey {
        partition: T2_PARTITION,
        seq: 1,
    };
    if let Err(e) = txn.put_if_revision(&k1, &ev, None) {
        let _ = txn.rollback().await;
        return Err(format!("stage event 1: {}", code(&e)));
    }
    txn.commit(None)
        .await
        .map_err(|e| format!("stage event 1 commit: {}", code(&e)))?;
    let before = admin_rows(raw, &t).await?;
    // the append reads no head (seq 1) and queues an insert of seq 1: its commit is MD_CONFLICT
    let mut txn = auth
        .begin(&s, TxnOptions::publication(s.deadline()))
        .await
        .map_err(|e| format!("begin: {}", code(&e)))?;
    match append_admin_audit(&mut txn, &s, AdminAuditDraft::new(vec![0x45; 16])).await {
        Ok(p) if p.seq == 1 => {}
        other => {
            let _ = txn.rollback().await;
            return Err(format!("append: {:?}", other.map_err(|e| e.code())));
        }
    }
    match txn.commit(None).await {
        Err(e) if e.code() == md::MD_CONFLICT => {}
        other => {
            return Err(format!(
                "commit onto event 1: {:?}",
                other.map_err(|e| e.code())
            ));
        }
    }
    if admin_rows(raw, &t).await? != before {
        return Err("the conflicting append changed the tenant's Administrative rows".to_owned());
    }
    match events(auth, &sl).await?.as_slice() {
        [(1, b)] if b == &first => {}
        other => return Err(format!("event 1 after the conflict: {other:?}")),
    }
    if let Some(h) = head_of(auth, &s).await? {
        return Err(format!(
            "a head {h:?} was written by the conflicting append"
        ));
    }
    // a second sealer's insert of an existing batch: MD_CONFLICT, the stored batch unchanged
    let b1 = t2_batch(&t, 0, 1, 1)?;
    plant_batch(auth, &sl, 0, 1, &b1)
        .await
        .map_err(|e| format!("stage batch 1: {}", code(&e)))?;
    let before = admin_rows(raw, &t).await?;
    match plant_batch(auth, &sl, 0, 1, &t2_batch(&t, 0, 1, 2)?).await {
        Err(e) if e.code() == md::MD_CONFLICT => {}
        other => return Err(format!("second batch 1: {:?}", other.map_err(|e| e.code()))),
    }
    if admin_rows(raw, &t).await? != before {
        return Err("the conflicting batch insert changed the tenant's rows".to_owned());
    }
    match newest(auth, &s, 0).await? {
        Some((k, b)) if k.batch_seq == 1 && b == b1.as_bytes() => Ok(()),
        other => Err(format!(
            "batch 1 after the conflict: {:?}",
            other.map(|(k, _)| k)
        )),
    }
}
