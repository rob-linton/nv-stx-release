//! S4.18 T2-1c-1 (SEAM-05 ruling of 16 November 2026, nv-stx, conditions 1-9; SEAM-14 YES, nv-stx7): a backup writer's
//! repository publication over the metadata double. ALLOW: the ticket, policy, Destination and binding-head rows are read
//! locked in the publication's own transaction and the object commits with its E11 audit row. DENY, each with nothing
//! published: a refusal on those rows, a ticket closed while the attempt runs (the retry refuses), a ticket row held
//! by a racing close (`IO_PUBLISH_CONFLICT`, never admitted), a kernel verdict without its backup ticket, a backup
//! ticket beside a job or a client permit, and a DELETE through a backup writer's context.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::pipeline::publication::{BackupRows, PublishBackup};
use nv_stx_kernel::authority::{
    BackupTicketAuthority, JobAuthorityRead, mint_backup_write_context,
};
use nv_stx_metadata::authority::{
    BackupPolicyKey, BackupStateKey, DestinationKey, PluginBindingKey,
};
use nv_stx_metadata::records::backup_policy::{BackupPolicy, ENCRYPTION_NONE, STATE_ACTIVE};
use nv_stx_metadata::records::backup_state::{
    BackupState, BarrierBody, ENCRYPTION_NONE as BACKUP_ENCRYPTION_NONE, KIND_FULL, TicketBody,
};
use nv_stx_metadata::records::destination::{
    CREDENTIAL_INJECTED, Destination, METHOD_GET, METHOD_HEAD, OWNER_PROVIDER, PURPOSE_E11_BACKUP,
};
use nv_stx_metadata::records::plugin_binding::BindingSetHead;
use nv_stx_types::id::{BackupPolicyId, PrincipalId};

pub(crate) const POLICY: [u8; 16] = [0xB1; 16];
pub(crate) const DEST: [u8; 16] = [0xDE; 16];
const ATTEMPT: [u8; 16] = [0xBA; 16];

pub(crate) fn state_key() -> BackupStateKey {
    BackupStateKey {
        policy: BackupPolicyId::from_bytes(POLICY).unwrap(),
    }
}

fn policy_key() -> BackupPolicyKey {
    BackupPolicyKey {
        policy: BackupPolicyId::from_bytes(POLICY).unwrap(),
    }
}

fn destination_key() -> DestinationKey {
    DestinationKey { dest_id: DEST }
}

fn policy() -> BackupPolicy {
    BackupPolicy {
        policy_id: POLICY.to_vec(),
        generation: 1,
        dest_id: DEST.to_vec(),
        egress_grant: vec![0x49; 16],
        repository_id: vec![0xB2; 16],
        interval_s: 3600,
        verify_every_s: 86_400,
        state: STATE_ACTIVE,
        required: false,
        backup_encryption: ENCRYPTION_NONE,
    }
}

fn destination() -> Destination {
    Destination {
        dest_id: DEST.to_vec(),
        egress_grant: vec![0x49; 16],
        owner_kind: OWNER_PROVIDER,
        owner_provider: "cp-005".into(),
        owner_binding: Vec::new(),
        purpose: PURPOSE_E11_BACKUP,
        methods: METHOD_GET | METHOD_HEAD,
        path_prefix: "/loopback/nvstx-bak/v1/".into(),
        account: None,
        credential: None,
        credential_mode: CREDENTIAL_INJECTED,
        max_request_bytes: 1 << 20,
        max_response_bytes: 4 << 20,
        timeout_ms: 30_000,
        generation: 1,
        backup_profile: vec![0x01],
    }
}

/// The policy's BackupState with the attempt's ticket open (`open`) or closed.
pub(crate) fn state(open: bool) -> BackupState {
    BackupState {
        policy_id: POLICY.to_vec(),
        accepted: None,
        open: open.then(|| TicketBody {
            attempt: ATTEMPT.to_vec(),
            checkpoint_id: vec![0xC4; 16],
            policy_generation: 1,
            repository_id: vec![0xB2; 16],
            seq: 1,
            kind: KIND_FULL,
            base_seq: 1,
            barrier: Some(BarrierBody {
                barrier_ts: 2_000,
                partitions: 1,
                last_order: vec![3],
            }),
            snapshot_lease: vec![0x5E; 16],
            builder_fence: 4,
            encryption: BACKUP_ENCRYPTION_NONE,
            expires_at_tso_ms: 90_000,
            ..TicketBody::default()
        }),
        builder_fence: 4,
    }
}

fn body<R: Record>(r: &R) -> Vec<u8> {
    let mut b = Vec::new();
    r.encode_body(&mut b).unwrap();
    b
}

/// Seeds the ticket (open), its policy and its Destination in `ctx`'s namespace.
pub(crate) fn seed_backup_rows(md: &Mem, ctx: &RequestContext) {
    let s = scope(ctx);
    let mut st = md.0.lock().unwrap();
    st.rows
        .insert(state_key().encode(&s).unwrap(), (body(&state(true)), 1));
    st.rows
        .insert(policy_key().encode(&s).unwrap(), (body(&policy()), 1));
    st.rows.insert(
        destination_key().encode(&s).unwrap(),
        (body(&destination()), 1),
    );
}

/// The storage kernel's ticket decision, scripted: admits an open ticket of the attempt with its policy and
/// Destination present and no binding set; records every run's rows.
#[derive(Debug, Default)]
pub(crate) struct ScriptBackup {
    pub(crate) runs: Mutex<Vec<(bool, bool, bool, bool)>>,
}

impl PublishBackup for ScriptBackup {
    fn state(&self) -> BackupStateKey {
        state_key()
    }
    fn policy(&self) -> BackupPolicyKey {
        policy_key()
    }
    fn destination(&self) -> DestinationKey {
        destination_key()
    }
    fn admit(&self, rows: &BackupRows<'_>) -> Result<(), NvStxError> {
        let open = rows
            .state
            .and_then(|s| s.open.as_ref())
            .is_some_and(|t| t.attempt == ATTEMPT);
        self.runs.lock().unwrap().push((
            open,
            rows.policy.is_some(),
            rows.destination.is_some(),
            rows.binding_head.is_some(),
        ));
        if !open || rows.policy.is_none() || rows.destination.is_none() {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
        if rows.binding_head.is_some() {
            return Err(refuse(nv_stx_errors::bak::BAK_DESTINATION_NOT_QUALIFIED));
        }
        Ok(())
    }
}

/// A repository object's case: a kernel verdict, put if absent.
pub(crate) fn backup_case(generation: u8, commit: u8) -> Case {
    derived_if_absent(generation, commit)
}

fn publish_backup(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    b: &ScriptBackup,
) -> Result<PublishOutcome, NvStxError> {
    let mut req = c.req(ctx);
    req.backup = Some(b);
    block_on(publish_paced(md, &req, &TestPacer::new()))
}

/// No marker and no `object.committed` event.
fn none_published(md: &Mem, ctx: &RequestContext) -> bool {
    counts(md).2 == 0 && committed_payloads(md, ctx).is_empty()
}

#[test]
fn allow_a_repository_object_publishes_under_its_live_ticket_rows() {
    let ctx = context();
    let md = Mem::default();
    seed_backup_rows(&md, &ctx);
    let c = backup_case(0x11, 0x61);
    let b = ScriptBackup::default();
    publish_backup(&md, &ctx, &c, &b).unwrap();
    assert_eq!(*b.runs.lock().unwrap(), vec![(true, true, true, false)]);
    let (_, commits, markers, _) = counts(&md);
    assert_eq!((commits, markers), (1, 1));
    // the four rows were read locked inside the publication's transaction
    let s = md.0.lock().unwrap();
    let sc = scope(&ctx);
    for k in [
        state_key().encode(&sc).unwrap(),
        policy_key().encode(&sc).unwrap(),
        destination_key().encode(&sc).unwrap(),
        PluginBindingKey::head(c.put.bucket).encode(&sc).unwrap(),
    ] {
        assert!(s.reads_of.get(&k).copied().unwrap_or(0) >= 1);
    }
}

#[test]
fn deny_a_closed_ticket_or_a_binding_set_publishes_nothing() {
    let ctx = context();
    // a closed ticket
    let md = Mem::default();
    seed_backup_rows(&md, &ctx);
    {
        let k = state_key().encode(&scope(&ctx)).unwrap();
        md.0.lock()
            .unwrap()
            .rows
            .insert(k, (body(&state(false)), 2));
    }
    let b = ScriptBackup::default();
    let e = publish_backup(&md, &ctx, &backup_case(0x11, 0x61), &b).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(counts(&md).1, 0, "no commit");
    assert!(none_published(&md, &ctx));
    // no policy row (deleted)
    let md = Mem::default();
    seed_backup_rows(&md, &ctx);
    {
        let k = policy_key().encode(&scope(&ctx)).unwrap();
        md.0.lock().unwrap().rows.remove(&k);
    }
    let e = publish_backup(
        &md,
        &ctx,
        &backup_case(0x11, 0x61),
        &ScriptBackup::default(),
    )
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert!(none_published(&md, &ctx));
    // a binding set on the bucket: the head row is read in the transaction and refuses
    let md = Mem::default();
    seed_backup_rows(&md, &ctx);
    let c = backup_case(0x11, 0x61);
    {
        let k = PluginBindingKey::head(c.put.bucket)
            .encode(&scope(&ctx))
            .unwrap();
        let h = BindingSetHead {
            binding_set_generation: 1,
        };
        md.0.lock().unwrap().rows.insert(k, (body(&h), 1));
    }
    let b = ScriptBackup::default();
    let e = publish_backup(&md, &ctx, &c, &b).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::bak::BAK_DESTINATION_NOT_QUALIFIED);
    assert_eq!(*b.runs.lock().unwrap(), vec![(true, true, true, true)]);
    assert!(none_published(&md, &ctx));
}

/// S4.18 T2-1c-2 (nv-stx's SEAM-05 ruling, condition 5): DENY: a repository key whose current version is a delete
/// marker is `BAK_REPOSITORY_INTEGRITY` and nothing is published, though G3's `IfNoneMatchAny` alone admits it.
/// PRESERVE: the same put-if-absent over the same marker without a backup ticket (an S3 `If-None-Match: *`) still writes.
#[test]
fn deny_a_delete_marker_at_a_repository_key_is_integrity_and_publishes_nothing() {
    let ctx = context();
    let marked = || {
        let md = Mem::default();
        seed_backup_rows(&md, &ctx);
        let k = head_key().encode(&scope(&ctx)).unwrap();
        let h = ObjectHead {
            current: vec![0x22; 16],
            current_kind: EntryKind::DeleteMarker as i32,
            last_version_seq: 1,
            summary: Some(HeadSummary {
                storage_class: 1,
                ..HeadSummary::default()
            }),
            head_revision: 1,
            last_commit_id: vec![0x23; 16],
            ..ObjectHead::default()
        };
        md.0.lock().unwrap().rows.insert(k, (body(&h), 1));
        md
    };
    let md = marked();
    let b = ScriptBackup::default();
    let e = publish_backup(&md, &ctx, &backup_case(0x11, 0x61), &b).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY);
    assert_eq!(counts(&md).1, 0, "no commit");
    assert!(none_published(&md, &ctx));
    // PRESERVE: the same backup put at the same key without the marker commits, so the marker alone refuses it
    let md = Mem::default();
    seed_backup_rows(&md, &ctx);
    let b = ScriptBackup::default();
    publish_backup(&md, &ctx, &backup_case(0x11, 0x61), &b).unwrap();
    assert_eq!(counts(&md).1, 1);
    assert!(!none_published(&md, &ctx));
}

/// RACE: the ticket is closed between the attempt's locked read and its commit; the double scripts the conflict CP-019's
/// lock gives and applies the close at that commit. The retry reads the ticket again, closed, and refuses.
#[test]
fn race_a_ticket_closed_during_the_attempt_refuses_the_retry_and_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_backup_rows(&md, &ctx);
    let key = state_key().encode(&scope(&ctx)).unwrap();
    let closed = body(&state(false));
    {
        let mut s = md.0.lock().unwrap();
        s.conflict_on.insert(1);
        s.before_commit = Some(Box::new(move |n, rows| {
            if n == 1 {
                rows.insert(key.clone(), (closed.clone(), 2));
            }
        }));
    }
    let b = ScriptBackup::default();
    let e = publish_backup(&md, &ctx, &backup_case(0x11, 0x61), &b).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(
        *b.runs.lock().unwrap(),
        vec![(true, true, true, false), (false, true, true, false)],
        "admitted, conflicted, re-read closed"
    );
    assert_eq!(counts(&md).1, 1, "only the conflicted commit");
    assert!(none_published(&md, &ctx));
}

/// RACE, the other order: the close's transaction holds the ticket row locked. Every attempt's locking read conflicts,
/// so the publication ends `IO_PUBLISH_CONFLICT`, never admitted on a plain read.
#[test]
fn race_a_close_holding_the_ticket_row_conflicts_the_publication() {
    let ctx = context();
    let md = Mem::default();
    seed_backup_rows(&md, &ctx);
    let key = state_key().encode(&scope(&ctx)).unwrap();
    md.0.lock().unwrap().held.insert(key);
    let b = ScriptBackup::default();
    let e = publish_backup(&md, &ctx, &backup_case(0x11, 0x61), &b).unwrap_err();
    assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT);
    assert!(b.runs.lock().unwrap().is_empty(), "never admitted");
    assert_eq!(counts(&md).1, 0, "no commit");
    assert!(none_published(&md, &ctx));
}

/// DENY (condition 1): a backup ticket only with a kernel verdict and never beside a job; a kernel verdict never without
/// one of them. Each is refused before any transaction.
#[test]
fn deny_a_backup_ticket_only_with_a_kernel_verdict_and_never_with_a_job() {
    let ctx = context();
    let md = Mem::default();
    seed_backup_rows(&md, &ctx);
    let b = ScriptBackup::default();
    // a client permit verdict with a backup ticket
    let plain = Case::new(0x11, 0x61, &[10]).with(PutCondition::IfNoneMatchAny);
    let e = publish_backup(&md, &ctx, &plain, &b).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    // a backup ticket beside a job
    let c = backup_case(0x12, 0x62);
    let job = ScriptJob {
        fence: 3,
        refuse_on: 0,
        runs: Mutex::new(0),
    };
    let mut req = c.req(&ctx);
    req.backup = Some(&b);
    req.job = Some(&job);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    // a kernel verdict with neither
    let e = run(&md, &ctx, &backup_case(0x13, 0x63)).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert!(b.runs.lock().unwrap().is_empty());
    assert_eq!(counts(&md).0, 0, "no transaction began");
}

/// A backup writer's context in the cases' namespace and bucket, as `mint_backup_write_context` mints it for the
/// storage kernel.
pub(crate) fn backup_writer_context() -> Arc<RequestContext> {
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([8; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    let local = LocalService {
        issuer,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes([10; 16]).unwrap(),
            generation: AdmissionGeneration::new(1).unwrap(),
            service: issuer,
        },
    };
    let b = bucket_ctx();
    mint_backup_write_context(
        &local,
        BackupTicketAuthority {
            scope: ns(2),
            namespace_epoch: NamespaceEpoch::new(1).unwrap(),
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
            principal: PrincipalId::from_bytes([0x5B; 16]).unwrap(),
        },
        JobAuthorityRead {
            profile: NamespaceProfileRef {
                profile_id: NamespaceProfileId::from_bytes([9; 16]).unwrap(),
                profile_version: ProfileVersion::new(3).unwrap(),
                trust_class: TrustClass::TrustedInfrastructure,
            },
            policy_generation: PolicyGeneration::new(4).unwrap(),
            storage_format: StorageFormatVersion(1),
            namespace_epoch: NamespaceEpoch::new(1).unwrap(),
            bucket: OwnedBucket {
                scope: BucketScope {
                    ns: ns(2),
                    bucket: b.bucket,
                },
                context: b,
            },
        },
        RequestId::from_bytes([12; 16]).unwrap(),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
    .unwrap()
}

/// ALLOW + DENY (nv-stx7's write-only condition): the backup writer's context publishes its object, and that same
/// context never deletes it: the concealed miss before anything is read or written, the object still current.
#[test]
fn a_backup_writers_context_publishes_and_never_deletes() {
    let writer = backup_writer_context();
    assert_eq!(
        writer.principal().kind,
        nv_stx_types::principal::PrincipalKind::BackupWriter
    );
    let md = Mem::default();
    seed_backup_rows(&md, &writer);
    let c = backup_case(0x11, 0x61);
    publish_backup(&md, &writer, &c, &ScriptBackup::default()).unwrap();
    let before = md.0.lock().unwrap().rows.clone();
    let begins = counts(&md).0;
    let e = block_on(crate::pipeline::delete::delete_current(
        &md,
        &crate::pipeline::delete::DeleteRequest {
            ctx: &writer,
            bucket: c.put.bucket,
            key: &c.put.key,
            generation: c.put.generation,
            commit_id: CommitId::from_bytes([0xD0; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            now_ns: 1_762_000_000_000_000_000,
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            removed_event_id: None,
            metered: false,
            metering_event_id: None,
        },
    ))
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(counts(&md).0, begins, "no transaction began");
    assert_eq!(md.0.lock().unwrap().rows, before, "nothing written");
    assert_eq!(
        resolve_current(&md, &writer).generation,
        *c.put.generation.as_bytes()
    );
}
