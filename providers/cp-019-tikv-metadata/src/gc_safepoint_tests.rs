use super::*;

fn lease() -> Arc<BrokerLease> {
    BrokerLease::new(GcConfig::default()).unwrap()
}

fn current(l: &BrokerLease) {
    let mut s = l.st();
    s.registered = true;
    s.valid_until = Some(Instant::now() + Duration::from_secs(60));
}

#[test]
fn ts_mapping_is_pd_physical_ms() {
    assert_eq!(physical_ms((1_000 << 18) | 5), 1_000);
    assert_eq!(ts_at_ms(1_000), 1_000 << 18);
    // ts(now - h) is below every timestamp PD issued after now - h
    assert!(ts_at_ms(999) < (1_000 << 18));
}

#[test]
fn protected_is_the_lowest_open_entry_or_its_floor() {
    let l = lease();
    current(&l);
    l.active.note_seen(100);
    // a pending entry counts at the newest timestamp received before it registered
    let a = l.enter().unwrap();
    assert_eq!(l.active.protected(500), 100);
    a.started(300);
    assert_eq!(l.active.protected(500), 300);
    let b = l.enter().unwrap();
    // b registered after 500 was seen: its floor is 500, so a (300) is still the lowest
    assert_eq!(l.active.protected(600), 300);
    drop(a);
    // b still pending: its floor (500), never the newer timestamps seen since it registered
    assert_eq!(l.active.protected(700), 500);
    b.started(650);
    assert_eq!(l.active.protected(700), 650);
    drop(b);
    assert_eq!(l.active.len(), 0);
    // none open: the renewal's own timestamp
    assert_eq!(l.active.protected(800), 800);
}

#[test]
fn admit_refuses_until_registered_and_after_the_lease_lapses_or_is_fenced() {
    let l = lease();
    // DENY: not yet registered
    assert_eq!(
        l.enter().err().unwrap().code(),
        md::MD_AUTHORITY_UNAVAILABLE
    );
    // ALLOW: a current lease
    current(&l);
    assert!(l.enter().is_ok());
    // DENY: the last renewal is too old
    l.st().valid_until = Some(Instant::now() - Duration::from_millis(1));
    assert_eq!(
        l.admit().err().unwrap().code(),
        md::MD_AUTHORITY_UNAVAILABLE
    );
    // DENY: fenced, until a fresh lease registers; the renewal that found it learns MD_LEASE_FENCED, while a new
    // transaction waits for the fresh lease's registration (retryable, never the fenced holder's refusal)
    let before = (l.lease_id(), l.instance().generation);
    let e = l.fence_and_rotate("test");
    assert_eq!(e.code(), md::MD_LEASE_FENCED);
    assert_eq!(
        l.admit().err().unwrap().code(),
        md::MD_AUTHORITY_UNAVAILABLE
    );
    assert_ne!(l.lease_id(), before.0);
    assert_eq!(l.instance().generation, before.1 + 1);
    // ALLOW: re-registered
    current(&l);
    assert!(l.admit().is_ok());
}

/// XO defect (nv-stx8's M1 c32-major r2/r3, 9 November 2026): after a quorum loss the coordinator fences this broker's
/// own MVCC lease, and until the fresh lease registers every new transaction was refused `MD_LEASE_FENCED`, which an
/// S3 client saw as a non-retryable 409 OperationAborted (about 85k refusals a rep). DENY half: while this process's
/// own lease is fenced and re-registering, a new transaction's refusal renders as a retryable 503 ServiceUnavailable,
/// never a 409. Control: a fence a client holds (a job or writer lease, `MD_LEASE_FENCED`) still renders 409.
#[test]
fn an_own_broker_lease_fence_answers_a_new_transaction_503_and_a_client_held_fence_stays_409() {
    use nv_stx_errors::map::s3::{S3Resource, to_s3};
    let l = lease();
    current(&l);
    let _ = l.fence_and_rotate("coordinator sweep after a quorum loss");
    let refused = l
        .enter()
        .err()
        .expect("no transaction under a fenced lease");
    let m = to_s3(&refused, S3Resource::Object);
    assert_eq!((m.code, m.http), ("ServiceUnavailable", 503));
    assert_ne!(m.http, 409);
    // the client-held fence keeps its rendering
    let client_fence = NvStxError::builder(md::MD_LEASE_FENCED).build();
    let m = to_s3(&client_fence, S3Resource::Object);
    assert_eq!((m.code, m.http), ("OperationAborted", 409));
}

#[test]
fn a_read_at_or_below_the_known_safe_point_is_too_old() {
    let l = lease();
    l.st().safe_point = 1_000;
    // DENY: at and below
    assert_eq!(
        l.check_read_ts(1_000).err().unwrap().code(),
        md::MD_SNAPSHOT_TOO_OLD
    );
    assert_eq!(
        l.check_read_ts(1).err().unwrap().code(),
        md::MD_SNAPSHOT_TOO_OLD
    );
    // ALLOW: newer
    assert!(l.check_read_ts(1_001).is_ok());
}

#[test]
fn the_holder_stops_ten_seconds_before_its_ttl() {
    assert_eq!(
        GcConfig::holder_stop(Duration::from_secs(30)),
        Duration::from_secs(20)
    );
    // a short test TTL keeps two thirds of it
    assert_eq!(
        GcConfig::holder_stop(Duration::from_secs(6)),
        Duration::from_secs(4)
    );
}

/// A non-zero lease id numbered `n`.
fn id_of(n: u16) -> [u8; 16] {
    let mut id = [0x5A; 16];
    let [a, b, ..] = &mut id;
    [*a, *b] = n.to_be_bytes();
    id
}

/// One stored broker-instance lease row: id `id_of(n)`, `state`, expiring at `expires` ms (never 0: R-rule).
fn row(n: u16, state: LeaseState, expires: u64) -> (Vec<u8>, Vec<u8>) {
    let id = id_of(n);
    let k = dg::lease_key(&id).unwrap();
    let l = ProtectedTimestampLease {
        lease_id: id.to_vec(),
        owner_scope: OwnerScopeKind::Deployment as i32,
        kind: LeaseKind::BrokerInstance as i32,
        protected_ts: 7 << 18,
        registered_ts: 5 << 18,
        expires_at_tso_ms: expires,
        holder_instance: Some(InstanceRef {
            instance_id: id.to_vec(),
            generation: 1,
        }),
        holder_epoch: 1,
        state: state as i32,
        ..ProtectedTimestampLease::default()
    };
    let v = dg::encode_record(&k, &l, 1).unwrap();
    (k, v)
}

#[test]
fn the_sweep_deletes_only_fenced_rows_past_their_retention() {
    let keep = 610_000;
    let t = 2_000_000;
    let rows = vec![
        row(1, LeaseState::Fenced, t - keep - 1), // ALLOW: fenced and past retention
        row(2, LeaseState::Fenced, t - keep),     // DENY: retention not yet strictly passed
        row(3, LeaseState::Active, 1), // DENY: expired but not fenced (the fence comes first)
        row(4, LeaseState::Expired, 1), // DENY: Expired still protects
        row(5, LeaseState::Released, 1), // DENY: Released rows are CP-017's (§3.14 metadata GC)
        row(6, LeaseState::Fenced, 1), // ALLOW
    ];
    let mut malformed = row(7, LeaseState::Fenced, 1);
    malformed.1[0] ^= 0xFF; // DENY: an unreadable row is never deleted
    let mut all = rows;
    all.push(malformed);
    let want = vec![
        dg::lease_key(&id_of(1)).unwrap(),
        dg::lease_key(&id_of(6)).unwrap(),
    ];
    assert_eq!(sweepable(&all, t, keep), want);
}

#[test]
fn one_sweep_stays_within_the_transaction_bound() {
    let rows: Vec<_> = (1..=300u16)
        .map(|n| row(n, LeaseState::Fenced, 1))
        .collect();
    let doomed = sweepable(&rows, 10_000_000, 610_000);
    assert_eq!(doomed.len(), SWEEP_BATCH);
    // with the coordinator-lease rewrite: 256 mutations, SEAM-03 INV-MD-08
    assert_eq!(doomed.len() + 1, 256);
    let first: Vec<_> = rows
        .iter()
        .take(SWEEP_BATCH)
        .map(|(k, _)| k.clone())
        .collect();
    assert_eq!(doomed, first);
}

/// The default config with `min_mvcc_history` lowered or raised to `secs` (a mutated public field).
fn history(secs: u64) -> GcConfig {
    GcConfig {
        min_mvcc_history: Duration::from_secs(secs),
        ..GcConfig::default()
    }
}

#[test]
fn a_history_inside_the_snapshot_hold_bound_is_refused() {
    assert_eq!(MAX_SNAPSHOT_HOLD, Duration::from_secs(300));
    // DENY (OD-MD-35): at or below the 300 s hold bound the broker lease refuses its config and no advance runs
    for secs in [299, 300] {
        assert!(history(secs).check().is_err(), "{secs} s accepted");
        assert_eq!(
            BrokerLease::new(history(secs)).err().map(|e| e.code()),
            Some(err::ERR_INTERNAL),
            "{secs} s"
        );
    }
    // ALLOW: just above the bound, the 600 s default, and a test config
    for secs in [301, 600] {
        assert!(history(secs).check().is_ok(), "{secs} s refused");
        assert!(BrokerLease::new(history(secs)).is_ok(), "{secs} s");
    }
    assert!(BrokerLease::new(GcConfig::default()).is_ok());
    let short = GcConfig::for_test(Duration::from_secs(2), Duration::from_secs(6));
    assert!(short.check().is_ok());
}

// ---- SEAM-05 G2, OD-IO-05 option 2: the writer-side drain ----

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .unwrap()
}

fn writer(l: &Arc<BrokerLease>, ts: Option<u64>) -> ActiveGuard {
    let g = l.enter().unwrap();
    g.writes();
    if let Some(ts) = ts {
        g.started(ts);
    }
    g
}

#[test]
fn g2_deny_a_policy_change_waits_for_a_publication_that_started_before_it() {
    let l = lease();
    current(&l);
    // a publication started at 300, then the policy change committed at 400
    let publication = writer(&l, Some(300));
    let rt = rt();
    let (tx, rx) = std::sync::mpsc::channel();
    let l2 = l.clone();
    rt.spawn(async move {
        let r = l2
            .drain_writers_before(400, Instant::now() + Duration::from_secs(10))
            .await;
        tx.send(r.is_ok()).unwrap();
    });
    // the drain does not answer while the old-generation publication is open
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
    drop(publication);
    // and answers once it ended
    assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap());
}

#[test]
fn g2_deny_a_writer_whose_timestamp_is_not_back_yet_is_waited_for() {
    let l = lease();
    current(&l);
    l.active.note_seen(100);
    // registered before the change (floor 100), its TSO answer still pending: it may read below 400
    let pending = writer(&l, None);
    let r = rt().block_on(l.drain_writers_before(400, Instant::now() + Duration::from_millis(30)));
    assert_eq!(r.unwrap_err().code(), md::MD_DEADLINE);
    drop(pending);
}

#[test]
fn g2_deny_a_publication_still_open_at_the_deadline_is_never_answered_as_drained() {
    let l = lease();
    current(&l);
    let publication = writer(&l, Some(300));
    let t = Instant::now();
    let r = rt().block_on(l.drain_writers_before(400, t + Duration::from_millis(50)));
    assert_eq!(r.unwrap_err().code(), md::MD_DEADLINE);
    assert!(t.elapsed() >= Duration::from_millis(50));
    drop(publication);
}

#[test]
fn g2_allow_no_publication_in_flight_answers_at_once() {
    let l = lease();
    current(&l);
    let t = Instant::now();
    rt().block_on(l.drain_writers_before(400, t + Duration::from_secs(10)))
        .unwrap();
    assert!(t.elapsed() < Duration::from_secs(1));
}

#[test]
fn g2_allow_snapshots_and_later_writers_are_not_waited_for() {
    let l = lease();
    current(&l);
    // a read-only snapshot at 300 never publishes
    let snapshot = l.enter().unwrap();
    snapshot.started(300);
    // a writer that started after the change (500) reads the new generation
    let later = writer(&l, Some(500));
    // a pending writer registered after 450 was seen: its timestamp will exceed the commit
    l.active.note_seen(450);
    let pending_after = writer(&l, None);
    let t = Instant::now();
    rt().block_on(l.drain_writers_before(400, t + Duration::from_secs(10)))
        .unwrap();
    assert!(t.elapsed() < Duration::from_secs(1));
    drop((snapshot, later, pending_after));
}

#[test]
fn g2_deny_an_undetermined_commit_holds_the_drain_until_its_reconcile_settles_it() {
    let l = lease();
    current(&l);
    // a publication that read at 300 had an undetermined commit: its guard dropped, but it may still commit
    let publication = writer(&l, Some(300));
    publication.undetermined([7; 16]);
    drop(publication);
    let rt = rt();
    let (tx, rx) = std::sync::mpsc::channel();
    let l2 = l.clone();
    rt.spawn(async move {
        let r = l2
            .drain_writers_before(400, Instant::now() + Duration::from_secs(10))
            .await;
        tx.send(r.is_ok()).unwrap();
    });
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
    // another commit settling releases nothing
    l.settled([8; 16]);
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    l.settled([7; 16]);
    assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap());
}

#[test]
fn g2_allow_an_undetermined_commit_that_read_after_the_change_is_not_waited_for() {
    let l = lease();
    current(&l);
    let later = writer(&l, Some(500));
    later.undetermined([9; 16]);
    drop(later);
    rt().block_on(l.drain_writers_before(400, Instant::now() + Duration::from_secs(10)))
        .unwrap();
}

#[test]
fn g2_deny_an_incomplete_drain_reports_the_change_committed_never_effect_none() {
    let l = lease();
    current(&l);
    let publication = writer(&l, Some(300));
    publication.undetermined([7; 16]);
    drop(publication);
    let e = rt()
        .block_on(l.drain_writers_before(400, Instant::now() + Duration::from_millis(30)))
        .unwrap_err();
    assert_eq!(e.code(), md::MD_DEADLINE);
    assert_eq!(e.effect(), nv_stx_errors::Effect::Committed);
}

#[test]
fn g2_deny_a_commit_with_no_timestamp_waits_for_every_writer() {
    let l = lease();
    current(&l);
    // read back as 0 (no timestamp): even a writer at 500 is waited for
    let w = writer(&l, Some(500));
    let r = rt().block_on(l.drain_writers_before(0, Instant::now() + Duration::from_millis(30)));
    assert_eq!(r.unwrap_err().code(), md::MD_DEADLINE);
    drop(w);
}

/// (S4.2 C1) A namespace registration's row: Active, owned by the namespace, held by the broker instance, protecting
/// the start timestamp until physical(t) + ttl with the same hard bound; it round-trips through the lease codec.
/// DENY: a start timestamp at or below the SafePoint is MD_SNAPSHOT_TOO_OLD; a zero ttl or a broker kind is refused.
#[test]
fn s42_c1_namespace_lease_row_protects_its_start_timestamp() {
    let holder = InstanceRef {
        instance_id: vec![7; 16],
        generation: 1,
    };
    let t = (5_000u64 << 18) | 3;
    let row = namespace_lease(
        [9; 16],
        &[1; 16],
        &[2; 16],
        LeaseKind::SnapshotInventory,
        t,
        t - 1,
        60_000,
        holder.clone(),
    )
    .unwrap();
    assert_eq!(row.owner_scope, OwnerScopeKind::Namespace as i32);
    assert_eq!(
        (row.owner_tenant.as_slice(), row.owner_namespace.as_slice()),
        (&[1u8; 16][..], &[2u8; 16][..])
    );
    assert_eq!((row.protected_ts, row.registered_ts), (t, t));
    assert_eq!(row.expires_at_tso_ms, 65_000);
    assert_eq!(row.max_until_tso_ms, 65_000);
    assert_eq!(row.lease_state().unwrap(), LeaseState::Active);
    let key = dg::lease_key(&[9; 16]).unwrap();
    let (back, rev) = dg::decode_lease(&key, &dg::encode_record(&key, &row, 1).unwrap()).unwrap();
    assert_eq!((back, rev), (row, 1));
    // DENY
    for sp in [t, t + 1] {
        let e = namespace_lease(
            [9; 16],
            &[1; 16],
            &[2; 16],
            LeaseKind::SnapshotInventory,
            t,
            sp,
            60_000,
            holder.clone(),
        )
        .unwrap_err();
        assert_eq!(e.code(), md::MD_SNAPSHOT_TOO_OLD);
    }
    for (kind, ttl) in [
        (LeaseKind::SnapshotInventory, 0),
        (LeaseKind::BrokerInstance, 60_000),
    ] {
        assert!(
            namespace_lease([9; 16], &[1; 16], &[2; 16], kind, t, 0, ttl, holder.clone()).is_err(),
            "{kind:?} ttl {ttl}"
        );
    }
}

/// (S4.2 C1) ALLOW: the holder releases its own namespace's lease. DENY: another namespace's, another tenant's,
/// another holder's, and the deployment-owned broker lease are not releasable.
#[test]
fn s42_c1_only_the_holder_releases_its_own_namespace_lease() {
    let holder = InstanceRef {
        instance_id: vec![7; 16],
        generation: 1,
    };
    let other = InstanceRef {
        instance_id: vec![8; 16],
        generation: 1,
    };
    let row = namespace_lease(
        [9; 16],
        &[1; 16],
        &[2; 16],
        LeaseKind::SnapshotInventory,
        10 << 18,
        0,
        60_000,
        holder.clone(),
    )
    .unwrap();
    assert!(releasable(&row, &[1; 16], &[2; 16], &holder));
    assert!(!releasable(&row, &[1; 16], &[3; 16], &holder));
    assert!(!releasable(&row, &[4; 16], &[2; 16], &holder));
    assert!(!releasable(&row, &[1; 16], &[2; 16], &other));
    let broker = ProtectedTimestampLease {
        owner_scope: OwnerScopeKind::Deployment as i32,
        owner_tenant: Vec::new(),
        owner_namespace: Vec::new(),
        ..row
    };
    assert!(!releasable(&broker, &[1; 16], &[2; 16], &holder));
}

/// A drain of a policy change committed at 400 under a 300 ms deadline, after one writer that read at 300 ended with
/// `held` undetermined.
fn drain_after_undetermined(held: &[[u8; 16]]) -> Result<(), MdError> {
    let l = lease();
    current(&l);
    let w = writer(&l, Some(300));
    for c in held {
        w.undetermined(*c);
    }
    drop(w);
    rt().block_on(l.drain_writers_before(400, Instant::now() + Duration::from_millis(300)))
}

/// KMS 2e (ii-a2), pilot review M1 of #2231: red before the fix (MD_DEADLINE, XO 13 November 2026), green under
/// nv-stx5's SEAM-03 ruling (a). A self-marked commit with no marker (the NamespaceProfileAdmin 0xC0 append; the
/// ClusterBootstrap latch) writes no publication marker, so no reconcile ever settles it: the one `commit_settled`
/// caller is object-io's publication reconcile, which reads markers. DENY: an undetermined self-marked commit does not
/// hold a later policy change's drain. PRESERVE: a publication's undetermined commit still holds it (G2, OD-IO-05).
#[test]
fn kms2e_an_undetermined_self_marked_commit_does_not_hold_a_later_drain() {
    use nv_stx_metadata::authority::MarkerPut;
    use nv_stx_metadata::records::publication::PublicationMarker;
    let commit = nv_stx_types::id::CommitId::from_bytes([0x5C; 16]).unwrap();
    let held = crate::authority::drain_held(&[], Some(&commit));
    let r = drain_after_undetermined(&held);
    assert!(
        r.is_ok(),
        "a later policy change's drain is held by an undetermined self-marked commit nothing settles: {:?}",
        r.map_err(|e| e.code())
    );
    // PRESERVE: a publication, marker and all
    let marker = MarkerPut::standalone(PublicationMarker {
        commit_id: vec![0x44; 16],
        outcome: 1,
        bucket_id: vec![3; 16],
        key: b"k".to_vec(),
        generation: vec![0x45; 16],
        expires_after_ns: 0,
    })
    .unwrap();
    let held = crate::authority::drain_held(&[marker], None);
    assert_eq!(held, vec![[0x44; 16]]);
    let e = drain_after_undetermined(&held).unwrap_err();
    assert_eq!(e.code(), md::MD_DEADLINE);
}

// ---- md.txn_conflict (SEAM-20 §3.10, §3.12): a namespace lease registration retries its own conflict ----

/// An in-memory lease store standing in for one registration's transactions ([`retry_registration`] hands each
/// attempt its lease ID). The first `failing` attempts fail with `code` and write nothing, as a prewrite conflict
/// commits nothing; a later attempt writes its Active lease row, as [`BrokerLease::register_namespace`]'s commit does.
struct MemLeases {
    failing: usize,
    code: nv_stx_errors::ErrorCode,
    tried: Mutex<Vec<[u8; 16]>>,
    rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
}

impl MemLeases {
    fn new(failing: usize, code: nv_stx_errors::ErrorCode) -> Self {
        Self {
            failing,
            code,
            tried: Mutex::new(Vec::new()),
            rows: Mutex::new(BTreeMap::new()),
        }
    }

    fn attempt(&self, lease_id: [u8; 16]) -> Result<NamespaceLease, MdError> {
        let mut tried = self.tried.lock().unwrap();
        tried.push(lease_id);
        if tried.len() <= self.failing {
            let mut e = NvStxError::builder(self.code);
            if self.code == md::MD_AMBIGUOUS_COMMIT {
                // its effect is unknown: it carries the commit to reconcile (INV-ERR-13)
                e = e.reconcile(nv_stx_errors::ReconcileRef::Commit { commit_id: 0x5C });
            }
            return Err(e.build());
        }
        let t = (5_000u64 << 18) | u64::try_from(tried.len()).unwrap();
        let holder = InstanceRef {
            instance_id: vec![7; 16],
            generation: 1,
        };
        let row = namespace_lease(
            lease_id,
            &[1; 16],
            &[2; 16],
            LeaseKind::SnapshotInventory,
            t,
            0,
            60_000,
            holder,
        )?;
        let key = dg::lease_key(&lease_id)?;
        let value = dg::encode_record(&key, &row, 1)?;
        self.rows.lock().unwrap().insert(key, value);
        Ok(NamespaceLease {
            lease_id,
            protected_ts: t,
        })
    }

    fn tried(&self) -> Vec<[u8; 16]> {
        self.tried.lock().unwrap().clone()
    }

    fn rows(&self) -> usize {
        self.rows.lock().unwrap().len()
    }
}

/// ALLOW: registrations whose first 1, 2 or 3 attempts conflict (MD_CONFLICT) all get a lease, each retry under a
/// fresh lease ID, and exactly one lease row is written per success: the successful attempt's, Active, protecting
/// the timestamp the caller is answered with. PRESERVE: no conflict is one attempt.
#[test]
fn md_txn_conflict_allow_registrations_conflicting_on_their_first_attempts_get_a_lease() {
    let rt = rt();
    for failing in 0..=3 {
        let mem = MemLeases::new(failing, md::MD_CONFLICT);
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
        let lease = rt
            .block_on(retry_registration(deadline, |id| {
                std::future::ready(mem.attempt(id))
            }))
            .unwrap_or_else(|e| panic!("{failing} conflicts: {:?}", e.code()));
        let tried = mem.tried();
        assert_eq!(tried.len(), failing + 1, "one retry per conflict");
        assert_eq!(tried.last(), Some(&lease.lease_id));
        let fresh: std::collections::BTreeSet<_> = tried.iter().collect();
        assert_eq!(fresh.len(), tried.len(), "every retry has a fresh lease ID");
        assert_eq!(mem.rows(), 1, "exactly one lease row for the success");
        let key = dg::lease_key(&lease.lease_id).unwrap();
        let (row, _) = dg::decode_lease(&key, &mem.rows.lock().unwrap()[&key]).unwrap();
        assert_eq!(row.lease_state().unwrap(), LeaseState::Active);
        assert_eq!(row.protected_ts, lease.protected_ts);
    }
}

/// DENY (bound): a store that always conflicts answers MD_CONFLICT after at most four attempts, never past the
/// caller's deadline, and leaves no lease row. With a far deadline the profile's four attempts end it; with a short
/// one the deadline does; with slow attempts a third would start after the deadline, so at most two run; with an
/// expired deadline the first conflict is the answer.
#[test]
fn md_txn_conflict_deny_an_always_conflicting_store_stops_by_four_attempts_and_the_deadline() {
    const MARGIN: Duration = Duration::from_millis(100);
    let rt = rt();
    let run = |budget: Duration, slow: Duration| {
        let mem = MemLeases::new(usize::MAX, md::MD_CONFLICT);
        let start = Instant::now();
        let r = rt.block_on(retry_registration(Deadline::after(start, budget), |id| {
            let r = mem.attempt(id);
            async move {
                tokio::time::sleep(slow).await;
                r
            }
        }));
        let took = start.elapsed();
        assert_eq!(r.unwrap_err().code(), md::MD_CONFLICT);
        assert_eq!(mem.rows(), 0, "a conflicting attempt writes no lease row");
        (mem.tried().len(), took)
    };
    let (n, _) = run(Duration::from_secs(5), Duration::ZERO);
    assert_eq!(n, 4, "md.txn_conflict: four attempts, three retries");
    let budget = Duration::from_millis(20);
    let (n, took) = run(budget, Duration::ZERO);
    assert!((1..=4).contains(&n), "{n} attempts");
    assert!(
        took < budget + MARGIN,
        "{took:?} past a {budget:?} deadline"
    );
    let (budget, slow) = (Duration::from_millis(40), Duration::from_millis(30));
    let (n, took) = run(budget, slow);
    assert!(
        (1..=2).contains(&n),
        "{n} attempts of {slow:?} under {budget:?}"
    );
    assert!(took < budget + slow + MARGIN, "{took:?}");
    let (n, _) = run(Duration::ZERO, Duration::ZERO);
    assert_eq!(n, 1, "an expired deadline: no retry");
}

/// DENY: an error other than MD_CONFLICT is not retried (one attempt, no row): above all an ambiguous commit, whose
/// transaction may have committed.
#[test]
fn md_txn_conflict_deny_a_non_conflict_error_is_not_retried() {
    let rt = rt();
    for code in [
        md::MD_SNAPSHOT_TOO_OLD,
        md::MD_AMBIGUOUS_COMMIT,
        md::MD_DEADLINE,
        err::ERR_INTERNAL,
    ] {
        let mem = MemLeases::new(usize::MAX, code);
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
        let e = rt
            .block_on(retry_registration(deadline, |id| {
                std::future::ready(mem.attempt(id))
            }))
            .unwrap_err();
        assert_eq!(e.code(), code);
        assert_eq!(mem.tried().len(), 1, "{code:?} retried");
        assert_eq!(mem.rows(), 0);
    }
}
