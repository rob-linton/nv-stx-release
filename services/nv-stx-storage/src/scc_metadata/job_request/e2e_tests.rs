//! S3.9 slice 5b (API-P04): the job request's read, 404, 403 and write over the pinned real TiKV/PD (CP-019's harness,
//! `providers/cp-019-tikv-metadata/tests/real_tikv`, the XO GO of 3 November 2026 for the x86 builder). `#[ignore]`;
//! run with `--ignored`.
//!
//! The store holds the backup-read world's rows (`test_doubles::backup_read::store`) with the job source
//! (`seed_job_source`: under namespace A's bucket, `src/a.txt` has the null version [`JOB_NULL`] (seq 1), the
//! versioned object [`JOB_GEN`] (seq 2) and the current delete marker [`JOB_MARKER`] (seq 3)), plus a `job.requested`
//! PluginBinding of [`RELEASE`] with its head row and a DestinationGrant `0xD8…` of the bucket and release, all written
//! raw. Each request runs the handler's own steps in its order (`ProductHandler::job_request`: `admit`, `source`, the
//! kernel's grant, `write_job_request` with `covers`, `answer`), over a `TikvAuthority` connected to the run's PD.
//!
//! - ALLOW: the owner's request for the versioned version reads [`JOB_GEN`]; the request for `null` reads [`JOB_NULL`],
//!   never the latest version (the marker) nor the newest object. A write with a port whose grant covers the bucket
//!   answers 201 with the job whose ID is the request's CommitId, and the raw scan holds its audit row, its
//!   `job.requested` event and its idempotency record.
//! - REPLAY: the same Idempotency-Key and digest under a new CommitId answers the same job ID and audit reference, and
//!   the raw scan is unchanged.
//! - DENY 404, one byte-identical answer: a missing version, an unauthorized version (a member the owner-only policy
//!   denies), the delete marker, a versioned ID of the null version, another namespace's bucket and a non-member.
//! - 404 BEFORE 403: a hidden source asked with a port that could not run the job answers the 404, not the 403.
//! - DENY 403: a visible source with no covering grant (the port names none) answers `EXT_CAPABILITY_DENIED`, and
//!   nothing is written.
//! - (S3.9 slice 5b B2, dev-gate) the mint of the written job's source context through the feed's own step
//!   (`committed_feed::requested_mint::mint`), with the requester's Session `0x28` seeded raw. ALLOW: the session
//!   Active at the generation the POST verified mints a read-only context of the requester's principal and credential,
//!   and the raw scan gains exactly one audit row and one `0x0B` marker; a retry mints again and writes nothing. DENY
//!   (credential changed): a second job whose session the credential rotation moved past the recorded generation is
//!   refused, with exactly one audit row and one marker; a retry writes nothing.
//!
//! The oracle for "written" and "nothing written" is the raw scan of the namespace's key range, never the answer.
//! Harness failures panic `NO DATA`, product findings `PRODUCT FAILURE`. Level generic-host (an x86_64 AWS builder),
//! not a card.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::indexing_slicing,
    clippy::duplicate_mod,
    reason = "a real-TiKV test: the CP-019 harness files are shared with exec::serve::lineage_e2e_tests"
)]

#[allow(dead_code)]
#[path = "../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/config.rs"]
mod config;
#[allow(dead_code)]
#[path = "../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/health.rs"]
mod health;
#[allow(dead_code)]
#[path = "../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/pki.rs"]
mod pki;
#[allow(dead_code)]
#[path = "../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/probe.rs"]
mod probe;
// (its own inner `allow(dead_code)`)
#[path = "../../../../../providers/cp-019-tikv-metadata/tests/real_tikv/mod.rs"]
mod real_tikv;
#[allow(dead_code)]
#[path = "../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/verify.rs"]
mod verify;

use std::path::PathBuf;
use std::time::Duration;

use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaLink, MetaTls};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::{
    BUCKET_B, JOB_GEN, JOB_MARKER, JOB_NULL, OTHER, OWNER, fixture, ns_a, seed_job_source, store,
};
use nv_stx_cp_019_tikv_metadata::test_doubles::{put_raw_rows, scan_raw_rows};
use nv_stx_metadata::authority::{
    DestinationGrantKey, MetadataScope, NamespaceKey as _, PluginBindingKey,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::destination_grant::GrantState;
use nv_stx_metadata::records::plugin_binding::BindingSetHead;
use nv_stx_types::id::{BindingId, DestinationGrantId};

use super::super::ProfileLive;
use super::super::tests::{admitted_live, clock, grant_local};
use super::tests::{
    RELEASE, RID, body, bucket, grant, key_text, on, request, requested_binding, versioned,
};
use super::*;

const GRANT: [u8; 16] = [0xD8; 16];
/// The kernel clock the grants are minted at; the requests' deadline is 9 s after it.
const NOW_MS: i128 = 1_800_000_000_000;

/// Why the run did not pass: the harness (NO DATA) or the product.
#[derive(Debug)]
enum Failure {
    NoData(String),
    Product(String),
}

fn check(ok: bool, what: impl FnOnce() -> String) -> Result<(), Failure> {
    if ok {
        Ok(())
    } else {
        Err(Failure::Product(what()))
    }
}

/// A port that runs the job: this release, and the grant the store holds.
fn runs() -> JobsPort {
    JobsPort {
        grant: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
        ..on()
    }
}

/// `request` with a deadline 9 s after [`NOW_MS`] and the idempotency fingerprint `fp`.
fn ask(who: u8, version: &str, fp: u8, b: BucketId) -> DispatchRequest {
    let mut r = request(who, body(b, key_text(), version));
    r.deadline_unix_ms = 1_800_000_009_000;
    if let Some(i) = r.idempotency.as_mut() {
        i.key_fingerprint = vec![fp; 8];
    }
    r
}

/// The binding, its head and the grant, encoded under namespace A.
fn capability_rows() -> Vec<(Vec<u8>, Vec<u8>)> {
    let s = ns_a();
    let head = PluginBindingKey::head(bucket()).encode_in(&s).unwrap();
    let binding = PluginBindingKey::binding(bucket(), BindingId::from_bytes([1; 16]).unwrap(), 1)
        .unwrap()
        .encode_in(&s)
        .unwrap();
    let g = DestinationGrantKey {
        grant: DestinationGrantId::from_bytes(GRANT).unwrap(),
    }
    .encode_in(&s)
    .unwrap();
    vec![
        (
            head.clone(),
            encode_owned(
                &s,
                &head,
                &BindingSetHead {
                    binding_set_generation: 1,
                },
            )
            .unwrap(),
        ),
        (
            binding.clone(),
            encode_owned(&s, &binding, &requested_binding(RELEASE)).unwrap(),
        ),
        (
            g.clone(),
            encode_owned(&s, &g, &grant(bucket(), RELEASE, GrantState::Active)).unwrap(),
        ),
    ]
}

/// Every `(key, value)` of namespace A's key range, read raw at one fresh timestamp.
async fn scan_ns(a: &TikvAuthority) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Failure> {
    let s = ns_a();
    let mut lo = vec![0x01, 0x30];
    lo.extend_from_slice(s.tenant.as_bytes());
    lo.extend_from_slice(s.namespace.as_bytes());
    let hi = nv_stx_metadata::key::strinc(&lo).map_err(|e| Failure::NoData(e.to_string()))?;
    let rows = scan_raw_rows(a, lo, hi, 10_000)
        .await
        .map_err(|e| Failure::NoData(format!("raw scan: {:?}", e.code())))?;
    if rows.len() >= 10_000 {
        return Err(Failure::NoData("raw scan: 10,000 rows or more".into()));
    }
    Ok(rows)
}

fn count(rows: &[(Vec<u8>, Vec<u8>)], family: u8) -> usize {
    rows.iter()
        .filter(|(k, _)| validate_key(k).is_ok_and(|(h, _)| h.record_family == family))
        .count()
}

/// One request through the handler's steps, in its order (`ProductHandler::job_request`), with the CommitId `[n; 16]`.
async fn create(a: &TikvAuthority, port: JobsPort, r: &DispatchRequest, n: u8) -> DispatchResponse {
    let input = match admit(&port, r) {
        Ok(i) => i,
        Err(code) => return refuse(code, &RID),
    };
    let fx = fixture(None, true);
    let view = match source(a, &&fx, None, &input).await {
        Ok(v) => v,
        Err(code) => return refuse(code, &RID),
    };
    // what `ProductHandler::live` builds from CP-019's namespace read: this view's namespace, admitted
    let v = view.namespace.clone();
    let live = move |s: NamespaceScope| -> Result<ProfileLive, ErrorCode> {
        Ok(ProfileLive {
            scope: s,
            namespace: Some(nv_stx_kernel::authority::LiveNamespace {
                profile: nv_stx_types::profile::NamespaceProfileRef {
                    profile_id: v.profile_id,
                    profile_version: v.profile_version,
                    trust_class: v.trust_class,
                },
                policy_generation: v.policy_generation,
                storage_format: nv_stx_types::context::StorageFormatVersion(
                    v.storage_format_version.get(),
                ),
                namespace_epoch: v.namespace_epoch,
            }),
            ..admitted_live(s)
        })
    };
    let grant = match grant_for_op(
        nv_stx_types::context::NamespaceAdminOp::JobRequest,
        input.scope,
        r.deadline_unix_ms,
        clock(NOW_MS, 0),
        live,
        &grant_local(),
    ) {
        Ok(g) => g,
        Err(code) => return refuse(code, &RID),
    };
    let commit = CommitId::from_bytes([n; 16]).unwrap();
    let md_scope =
        MetadataScope::for_job_request_admin(grant, commit, input.caller.principal).unwrap();
    let now = crate::exec::audit_s1::wall_ns();
    let now_ms = u64::try_from(now.div_euclid(1_000_000)).unwrap_or(0);
    let event = JobEvent {
        event_id: [n ^ 0xA0; 16],
        outbox_event_id: OutboxEventId::from_bytes([n ^ 0xE0; 16]).unwrap(),
        commit,
        policy_generation: view.namespace.policy_generation.get(),
        node: [0x1E; 16],
        boot_epoch: 2,
        scope: input.scope,
        actor: *input.caller.principal.as_bytes(),
        bucket: view.bucket.bucket,
        version: input.version,
        key_fingerprint: input.caller.fingerprint,
        request_id: RID,
        occurred_unix_ns: now,
        idempotency_digest: input.caller.actor_key_digest,
    };
    let idem = ProfileIdempotency {
        actor: input.caller.principal,
        key_fingerprint: input.caller.fingerprint,
        binding_digest: input.caller.digest,
        operation: OPERATION.into(),
        committed_unix_ms: now.div_euclid(1_000_000).max(1),
        principal_state_generation: input.caller.principal_state_generation,
    };
    let b = view.bucket.bucket;
    let capability = JobCapability {
        bucket: b,
        grant: port.grant,
        covers: move |rows: &CapabilityRows| covers(&port, b, rows, now_ms),
    };
    let drafts = || {
        let grant = port
            .grant
            .ok_or_else(|| nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build())?;
        Ok(JobRequestDrafts {
            audit: event.draft()?,
            audit_event_id: event.event_id,
            requested: requested_draft(
                &input,
                &view,
                &event,
                OutboxEventId::from_bytes([n ^ 0xF0; 16]).unwrap(),
                grant,
            )?,
        })
    };
    let result = write_job_request(a, &md_scope, &idem, capability, drafts).await;
    answer(result, input.scope, &RID, commit)
}

async fn halves(t: &real_tikv::RealTikv) -> Result<Vec<String>, Failure> {
    let tls = MetaTls {
        ca: MetaCaBundle::from_meta_plane_pem(t.ca.clone()),
        cert: t.client_cert.clone(),
        key: t.client_key.clone(),
    };
    let link = MetaLink::Mtls(tls);
    let connect = TikvAuthority::connect(
        vec![t.pd_addr.to_string()],
        &link,
        Duration::from_secs(10),
        1,
    );
    let a = tokio::time::timeout(Duration::from_secs(60), connect)
        .await
        .map_err(|_| Failure::NoData("connect: no PD connection in 60 s".into()))?
        .map_err(|e| Failure::NoData(format!("connect: {:?}", e.code())))?;
    let mut m = store(vec![1], vec![2]);
    m.set_placement(a.placement());
    seed_job_source(&mut m, true);
    for (k, v) in capability_rows() {
        m.insert(k, v);
    }
    put_raw_rows(&a, m.stored_rows())
        .await
        .map_err(|e| Failure::NoData(format!("seed: {:?}", e.code())))?;
    let seeded = scan_ns(&a).await?;
    check(count(&seeded, 0x70) == 0, || {
        "the seed holds an outbox row".into()
    })?;
    let mut lines = Vec::new();

    // ALLOW (read): the exact versioned version, and null is the null version, never the latest
    let fx = fixture(None, true);
    for (version, want, why) in [
        (versioned(JOB_GEN), JOB_GEN, "versioned"),
        ("null".to_owned(), JOB_NULL, "null"),
    ] {
        let input = admit(&on(), &ask(OWNER, &version, 0x01, bucket()))
            .map_err(|c| Failure::Product(format!("{why}: admit {c}")))?;
        let v = source(&a, &&fx, None, &input)
            .await
            .map_err(|c| Failure::Product(format!("{why}: source {c}")))?;
        check(v.generation.as_bytes() == &[want; 16], || {
            format!("{why}: read {:02x?}", v.generation.as_bytes())
        })?;
    }
    lines.push(
        "ALLOW read: versioned -> JOB_GEN, null -> JOB_NULL (not the marker, not JOB_GEN)".into(),
    );

    // DENY 404: every hidden source is the one byte-identical answer, and nothing is written
    let concealed = refuse(err::ERR_CONCEALED_NOT_FOUND, &RID);
    let other_bucket = BucketId::from_bytes([BUCKET_B; 16]).unwrap();
    for (who, version, b, why) in [
        (OWNER, versioned(0x70), bucket(), "a missing version"),
        (
            OTHER,
            versioned(JOB_GEN),
            bucket(),
            "an unauthorized version",
        ),
        (OWNER, versioned(JOB_MARKER), bucket(), "a delete marker"),
        (
            OWNER,
            versioned(JOB_NULL),
            bucket(),
            "a versioned ID of the null version",
        ),
        (
            OWNER,
            versioned(JOB_GEN),
            other_bucket,
            "another namespace's bucket",
        ),
        (0x77, versioned(JOB_GEN), bucket(), "a non-member"),
    ] {
        let got = create(&a, runs(), &ask(who, &version, 0x02, b), 0x30).await;
        check(got == concealed, || format!("{why}: {got:?}"))?;
        // 404 BEFORE 403: the same hidden source with a port that could not run the job is still the 404
        let got = create(&a, on(), &ask(who, &version, 0x03, b), 0x31).await;
        check(got == concealed, || format!("{why} (no grant): {got:?}"))?;
    }
    check(scan_ns(&a).await? == seeded, || {
        "a 404 wrote to the namespace".into()
    })?;
    lines.push(format!(
        "DENY 404: 6 hidden sources x 2 ports, each status {} and byte-identical; nothing written",
        concealed.status
    ));

    // DENY 403: a visible source with no covering grant, after the read; nothing written
    let denied = create(
        &a,
        on(),
        &ask(OWNER, &versioned(JOB_GEN), 0x04, bucket()),
        0x32,
    )
    .await;
    check(denied == refuse(ext::EXT_CAPABILITY_DENIED, &RID), || {
        format!("403: {denied:?}")
    })?;
    check(denied.status == 403, || {
        format!("403 status {}", denied.status)
    })?;
    check(scan_ns(&a).await? == seeded, || {
        "a 403 wrote to the namespace".into()
    })?;
    lines.push("DENY 403: no covering grant -> EXT_CAPABILITY_DENIED 403; nothing written".into());

    // ALLOW (write): 201, the job is the request's CommitId; one audit row, one event, one idempotency record
    let first = create(
        &a,
        runs(),
        &ask(OWNER, &versioned(JOB_GEN), 0x05, bucket()),
        0x40,
    )
    .await;
    check(first.status == 201 && first.body == vec![0x40; 16], || {
        format!("201: {first:?}")
    })?;
    let written = scan_ns(&a).await?;
    check(
        count(&written, 0x70) == 2
            && count(&written, 0x0B) == 1
            && written.len() == seeded.len() + 4,
        || {
            format!(
                "written: {} outbox, {} idempotency, {} rows after {}",
                count(&written, 0x70),
                count(&written, 0x0B),
                written.len(),
                seeded.len()
            )
        },
    )?;
    lines.push("ALLOW write: 201 job = CommitId 0x40..; +2 outbox, +1 head, +1 idempotency".into());

    // REPLAY: the same key and digest under another CommitId answers the same job and audit ref, writes nothing
    let again = create(
        &a,
        runs(),
        &ask(OWNER, &versioned(JOB_GEN), 0x05, bucket()),
        0x41,
    )
    .await;
    check(again == first, || format!("replay: {again:?} vs {first:?}"))?;
    check(scan_ns(&a).await? == written, || {
        "the replay wrote to the namespace".into()
    })?;
    lines.push(
        "REPLAY: same Idempotency-Key -> the same job_id and audit ref, nothing written".into(),
    );
    // (S3.9 slice 5b B2) the mint is the dev-gate feed's (`committed_feed::requested_mint`)
    #[cfg(feature = "dev-gate")]
    lines.extend(Box::pin(mints(&a, &written)).await?);
    Ok(lines)
}

/// (S3.9 slice 5b B2) The live view the mint reads: this instance admitted, namespace A at the view's values, its
/// bucket.
#[cfg(feature = "dev-gate")]
#[derive(Clone)]
struct MintLive {
    namespace: nv_stx_kernel::authority::LiveNamespace,
    bucket: nv_stx_types::context::BucketContext,
}

#[cfg(feature = "dev-gate")]
impl nv_stx_kernel::authority::LiveAuthority for MintLive {
    fn admission(
        &self,
        s: &nv_stx_types::topology::ServiceInstanceRef,
    ) -> Option<nv_stx_types::context::AdmissionRef> {
        let l = grant_local();
        (*s == l.issuer).then_some(l.admission)
    }
    fn namespace(&self, s: &NamespaceScope) -> Option<nv_stx_kernel::authority::LiveNamespace> {
        (*s == ns_a()).then_some(self.namespace)
    }
    fn endpoint(
        &self,
        _: &NamespaceScope,
        _: nv_stx_types::id::EndpointId,
    ) -> Option<nv_stx_types::generation::EndpointGeneration> {
        None
    }
    fn bucket(
        &self,
        s: &NamespaceScope,
        b: BucketId,
    ) -> Option<nv_stx_types::context::BucketContext> {
        (*s == ns_a() && b == self.bucket.bucket).then(|| self.bucket.clone())
    }
}

#[cfg(feature = "dev-gate")]
impl crate::exec::outbox_scan::GrantLive for MintLive {
    fn local(&self) -> nv_stx_kernel::authority::LocalService {
        grant_local()
    }
    fn live(&self, _: NamespaceScope) -> crate::exec::outbox_scan::LiveFuture<'_> {
        let l = self.clone();
        Box::pin(async move {
            Ok(Box::new(l) as Box<dyn nv_stx_kernel::authority::LiveAuthority + Send>)
        })
    }
}

/// (S3.9 slice 5b B2) The mint of the job the ALLOW write requested (CommitId `0x40..`, its `job.requested` event the
/// second of partition 0), through the feed's own mint step (`requested_mint::mint`) over the real store, with the
/// requester's session seeded as the cluster session issue stores it.
///
/// - ALLOW: the session Active at the generation the POST verified mints the job's source context (read only, the
///   requester's principal and credential), and commits exactly one audit row and one marker; a retried mint mints
///   again and writes nothing.
/// - DENY (credential changed): the next job, whose session the requester's credential rotation moved past the
///   recorded generation, is refused, and commits exactly one audit row and one marker; a retry writes nothing.
#[cfg(feature = "dev-gate")]
async fn mints(a: &TikvAuthority, written: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<String>, Failure> {
    use crate::exec::committed_feed::requested_mint::{MintIdentity, Minted, mint};
    use crate::exec::requested_event::RequestedEvent;
    use nv_stx_cp_019_tikv_metadata::test_doubles::MemPolicyStore;
    use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::{PSG, session_row};
    use nv_stx_metadata::authority::{OutboxEventKey, Record};
    use nv_stx_metadata::records::cluster_session::STATE_ACTIVE;
    use nv_stx_metadata::records::outbox::OutboxEvent;
    let mut lines = Vec::new();
    let fx = fixture(None, true);
    let input = admit(&on(), &ask(OWNER, &versioned(JOB_GEN), 0x05, bucket()))
        .map_err(|c| Failure::NoData(format!("mint: admit {c}")))?;
    let view = source(a, &&fx, None, &input)
        .await
        .map_err(|c| Failure::NoData(format!("mint: source {c}")))?;
    let v = view.namespace.clone();
    let port = MintLive {
        namespace: nv_stx_kernel::authority::LiveNamespace {
            profile: nv_stx_types::profile::NamespaceProfileRef {
                profile_id: v.profile_id,
                profile_version: v.profile_version,
                trust_class: v.trust_class,
            },
            policy_generation: v.policy_generation,
            storage_format: nv_stx_types::context::StorageFormatVersion(
                v.storage_format_version.get(),
            ),
            namespace_epoch: v.namespace_epoch,
        },
        bucket: view.bucket.clone(),
    };
    // the request's session (credential 0x6c..), Active at the generation the POST verified (field 14)
    let session = [0x6c; 16];
    let mut m = MemPolicyStore::default();
    session_row(&mut m, session, OWNER, STATE_ACTIVE, PSG);
    put_raw_rows(a, m.stored_rows())
        .await
        .map_err(|e| Failure::NoData(format!("seed session: {:?}", e.code())))?;
    // the event the write committed, read back raw: the mint's pins
    let event_of = |rows: &[(Vec<u8>, Vec<u8>)],
                    id: u8|
     -> Result<(OutboxEventKey, RequestedEvent), Failure> {
        for (k, bytes) in rows {
            let Ok((kh, _)) = validate_key(k) else {
                continue;
            };
            if kh.record_family != 0x70 {
                continue;
            }
            let val = nv_stx_metadata::value::decode_value(&kh, bytes, &[])
                .map_err(|e| Failure::NoData(format!("event value: {e:?}")))?;
            let ev = <OutboxEvent as Record>::decode_body(&val.body, val.header.schema_version)
                .map_err(|e| Failure::NoData(format!("event body: {:?}", e.code())))?;
            if ev.id == vec![id; 16] {
                let r = RequestedEvent::decode(&ev.data).ok_or_else(|| {
                    Failure::Product("the job.requested event has no binding".into())
                })?;
                let key = OutboxEventKey {
                    partition: 0,
                    commit_order: ev.commit_order,
                    event: nv_stx_types::id::OutboxEventId::from_bytes([id; 16]).unwrap(),
                };
                return Ok((key, r));
            }
        }
        Err(Failure::NoData(format!("no outbox event {id:#04x}")))
    };
    let (key, request) = event_of(written, 0x40 ^ 0xF0)?;
    let job = nv_stx_types::id::JobId::from_bytes([0x40; 16]).unwrap();
    // the job row the feed enqueued at the request (written raw: the feed's enqueue is not under test here)
    seed_job(a, job, key.commit_order).await?;
    let page_ctx = crate::exec::audit_sealer::run_tests::ctx_for(ns_a(), view.bucket.encryption);
    let page = MetadataScope::for_maintenance(
        &page_ctx,
        nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(20)),
    );
    let id = MintIdentity {
        cluster: nv_stx_types::id::ClusterId::from_bytes([0x0c; 16]).unwrap(),
        boot_epoch: 2,
    };
    let before = scan_ns(a).await?;
    match mint(a, &page, &port, id, key, job, &request, Some(RELEASE)).await {
        Minted::Context(ctx) => {
            check(
                ctx.principal().principal == input.caller.principal
                    && ctx.access() == nv_stx_types::context::AccessClass::Read
                    && ctx.principal().credential.id.as_bytes() == &session,
                || format!("ALLOW mint: the context {:?}", ctx.principal()),
            )?;
        }
        Minted::Refused(c) => return Err(Failure::Product(format!("ALLOW mint refused: {c}"))),
        Minted::Retry => return Err(Failure::Product("ALLOW mint not decided".into())),
    }
    let minted = scan_ns(a).await?;
    check(
        count(&minted, 0x70) == count(&before, 0x70) + 1
            && count(&minted, 0x0B) == count(&before, 0x0B) + 1
            && minted.len() == before.len() + 2,
        || {
            format!(
                "ALLOW mint wrote {} rows after {}",
                minted.len(),
                before.len()
            )
        },
    )?;
    let again = mint(a, &page, &port, id, key, job, &request, Some(RELEASE)).await;
    check(matches!(again, Minted::Context(_)), || {
        "a retried mint did not mint".into()
    })?;
    check(scan_ns(a).await? == minted, || {
        "a retried mint wrote".into()
    })?;
    lines.push("ALLOW mint: the requester's read-only context; +1 audit row, +1 marker; a retry writes nothing".into());

    // (S4.24 slice 1) the job's catalog snapshot (0x0010's host read), under the context minted for the job the POST
    // wrote: the exec server's own page read (`catalog_read::job_scope` + `read_page`), over the pinned TiKV
    let scope_for = |secs: u64| {
        let page = MetadataScope::for_maintenance(
            &page_ctx,
            nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(secs)),
        );
        let (port, request) = (&port, &request);
        async move {
            match mint(a, &page, port, id, key, job, request, Some(RELEASE)).await {
                Minted::Context(ctx) => Ok(ctx),
                _ => Err(Failure::Product(
                    "catalog: the job's mint did not mint".into(),
                )),
            }
        }
    };
    let ctx = scope_for(20).await?;
    lines.extend(Box::pin(catalog(a, &ctx)).await?);
    // Rider (b) of the SEAM-03 owner, condition 3 of the SEAM-20 owner: the metadata hold ends before the job's lease. Page 1
    // reads under a context minted with a 4 s deadline (its ReadTs holds no longer); past it, a later page at that
    // `at` under a fresh context is MD_SNAPSHOT_TOO_OLD at the store and the snapshot's end at the reader
    use crate::exec::committed_feed::CatalogReadError;
    use crate::exec::serve::catalog_read::{job_scope, read_page};
    let short = scope_for(4).await?;
    let scope = job_scope(&short, bucket())
        .map_err(|e| Failure::Product(format!("catalog: job scope {e:?}")))?;
    let (at, first) = read_page(a, &scope, bucket(), None, None, 1, 64 * 1024)
        .await
        .map_err(|e| Failure::Product(format!("catalog hold: page 1 {e:?}")))?;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let fresh = scope_for(20).await?;
    let scope = job_scope(&fresh, bucket())
        .map_err(|e| Failure::Product(format!("catalog: job scope {e:?}")))?;
    let held = nv_stx_metadata::authority::MetadataAuthority::read_snapshot(a, &scope, Some(at))
        .await
        .err()
        .map(|e| e.code());
    check(held == Some(nv_stx_errors::md::MD_SNAPSHOT_TOO_OLD), || {
        format!("catalog hold: the store answered {held:?} past the hold")
    })?;
    let after = first.rows.last().map(|r| r.key.clone());
    let late = read_page(
        a,
        &scope,
        bucket(),
        Some(at),
        after.as_deref(),
        256,
        64 * 1024,
    )
    .await;
    check(matches!(late, Err(CatalogReadError::Expired)), || {
        format!(
            "catalog hold: page 2 past the hold answered {:?}",
            late.map(|(_, p)| p)
        )
    })?;
    lines.push(
        "DENY catalog hold ended: page 2 at page 1's `at` past its hold -> MD_SNAPSHOT_TOO_OLD (store) = Expired (reader), no rows"
            .into(),
    );

    // DENY (credential changed): a second request (CommitId 0x42), then the requester's credential rotation moves its
    // session's generation past the one the POST recorded
    let second = create(
        a,
        runs(),
        &ask(OWNER, &versioned(JOB_GEN), 0x06, bucket()),
        0x42,
    )
    .await;
    check(second.status == 201, || {
        format!("second request: {second:?}")
    })?;
    let after_second = scan_ns(a).await?;
    let (key2, request2) = event_of(&after_second, 0x42 ^ 0xF0)?;
    let job2 = nv_stx_types::id::JobId::from_bytes([0x42; 16]).unwrap();
    seed_job(a, job2, key2.commit_order).await?;
    let mut m = MemPolicyStore::default();
    session_row(&mut m, session, OWNER, STATE_ACTIVE, PSG + 1);
    put_raw_rows(a, m.stored_rows())
        .await
        .map_err(|e| Failure::NoData(format!("rotate session: {:?}", e.code())))?;
    let before = scan_ns(a).await?;
    let got = mint(a, &page, &port, id, key2, job2, &request2, Some(RELEASE)).await;
    check(
        matches!(got, Minted::Refused("EXT_CAPABILITY_DENIED")),
        || "DENY credential changed: not refused".into(),
    )?;
    let refused = scan_ns(a).await?;
    check(
        count(&refused, 0x70) == count(&before, 0x70) + 1
            && count(&refused, 0x0B) == count(&before, 0x0B) + 1,
        || "DENY credential changed: not exactly one audit row and one marker".into(),
    )?;
    let again = mint(a, &page, &port, id, key2, job2, &request2, Some(RELEASE)).await;
    check(matches!(again, Minted::Refused(_)), || {
        "a retried refusal did not refuse".into()
    })?;
    check(scan_ns(a).await? == refused, || {
        "a retried refusal wrote".into()
    })?;
    lines.push(
        "DENY credential changed: session generation +1 -> refused (8), +1 audit row, +1 marker; a retry writes nothing"
            .into(),
    );
    Ok(lines)
}

/// (S4.24 slice 1) An ObjectHead `0x10` row of `key` in `bucket` under `s`: its current version an object (`n` its
/// length and ETag byte) or, when `marker`, a delete marker.
#[cfg(feature = "dev-gate")]
fn head_row(
    s: &nv_stx_types::NamespaceScope,
    bucket: BucketId,
    key: &str,
    n: u8,
    marker: bool,
) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    use nv_stx_metadata::authority::ObjectHeadKey;
    use nv_stx_metadata::records::publication::{EntryKind, HeadSummary, ObjectHead};
    let k = ObjectHeadKey {
        bucket,
        key: nv_stx_types::name::ObjectKey::from_wire_bytes(key.as_bytes())
            .map_err(|_| Failure::NoData(format!("head key {key}")))?,
    }
    .encode_in(s)
    .map_err(|e| Failure::NoData(format!("head key: {:?}", e.code())))?;
    let kind = if marker {
        EntryKind::DeleteMarker
    } else {
        EntryKind::Object
    };
    let head = ObjectHead {
        current: vec![n; 16],
        current_kind: kind as i32,
        last_version_seq: 1,
        summary: Some(HeadSummary {
            logical_length: u64::from(n),
            etag: vec![n],
            last_modified_ns: 1_800_000_000_000_000_000 + i64::from(n),
            storage_class: 0,
            tso_ordered: false,
        }),
        // SEAM-03 INV-MD-38: (B4) an object without a manifest is an inline one
        payload_inline: !marker,
        head_revision: 1,
        last_commit_id: vec![0x98; 16],
        ..Default::default()
    };
    let v = encode_owned(s, &k, &head)
        .map_err(|e| Failure::NoData(format!("head value: {:?}", e.code())))?;
    Ok((k, v))
}

/// (S4.24 slice 1, the XO's condition (a); SEAM-03 owner's conditions C2, C3, C4, C6 and the two-page allow) The job's
/// catalog under `ctx`, the context minted for the job POST N/jobs wrote. Seeded: objects `inv/a`, `inv/b`, `inv/c`
/// and a delete marker `inv/bm` in the job's bucket (namespace A also holds the fixture's marker head `src/a.txt`);
/// an object `inv/x` in A's other bucket `BUCKET_B`; an object `inv/y` in the job's bucket ID under namespace B.
/// - ALLOW: two pages at one `at` (limit 2, then the rest) are exactly `inv/a`, `inv/b`, `inv/c` with their fields;
///   `inv/bb`, written after page 1, is absent at that `at` and present in a fresh snapshot.
/// - DENY: no other bucket's or namespace's key in any page; the job's context for another bucket reads nothing (C3).
#[cfg(feature = "dev-gate")]
async fn catalog(
    a: &TikvAuthority,
    ctx: &nv_stx_types::context::RequestContext,
) -> Result<Vec<String>, Failure> {
    use crate::exec::committed_feed::CatalogReadError;
    use crate::exec::serve::catalog_read::{job_scope, read_page};
    use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::ns_b;
    let mut lines = Vec::new();
    let other =
        BucketId::from_bytes([BUCKET_B; 16]).map_err(|_| Failure::NoData("bucket B".into()))?;
    let mut rows = Vec::new();
    for (k, n, marker) in [
        ("inv/a", 1, false),
        ("inv/b", 2, false),
        ("inv/bm", 3, true),
        ("inv/c", 4, false),
    ] {
        rows.push(head_row(&ns_a(), bucket(), k, n, marker)?);
    }
    rows.push(head_row(&ns_a(), other, "inv/x", 5, false)?);
    rows.push(head_row(&ns_b(), bucket(), "inv/y", 6, false)?);
    put_raw_rows(a, rows)
        .await
        .map_err(|e| Failure::NoData(format!("seed heads: {:?}", e.code())))?;
    let scope = job_scope(ctx, bucket())
        .map_err(|e| Failure::Product(format!("catalog: the job's own bucket refused {e:?}")))?;
    let budget = 64 * 1024;
    let (at, p1) = read_page(a, &scope, bucket(), None, None, 2, budget)
        .await
        .map_err(|e| Failure::Product(format!("catalog page 1: {e:?}")))?;
    // written after page 1's `at`, inside page 2's range
    let late = head_row(&ns_a(), bucket(), "inv/bb", 7, false)?;
    put_raw_rows(a, vec![late])
        .await
        .map_err(|e| Failure::NoData(format!("seed late head: {:?}", e.code())))?;
    let cursor = p1.rows.last().map(|r| r.key.clone());
    let (at2, p2) = read_page(
        a,
        &scope,
        bucket(),
        Some(at),
        cursor.as_deref(),
        256,
        budget,
    )
    .await
    .map_err(|e| Failure::Product(format!("catalog page 2: {e:?}")))?;
    let keys = |rows: &[nv_stx_extension::broker::job::CatalogRow]| {
        rows.iter()
            .map(|r| String::from_utf8_lossy(&r.key).into_owned())
            .collect::<Vec<_>>()
    };
    let all: Vec<_> = p1.rows.iter().chain(&p2.rows).cloned().collect();
    check(
        keys(&p1.rows) == ["inv/a", "inv/b"] && !p1.done && keys(&p2.rows) == ["inv/c"] && p2.done,
        || {
            format!(
                "catalog two pages: {:?} done {} then {:?} done {}",
                keys(&p1.rows),
                p1.done,
                keys(&p2.rows),
                p2.done
            )
        },
    )?;
    check(at2.store_version() == at.store_version(), || {
        "catalog: page 2 did not read at page 1's `at`".into()
    })?;
    check(
        all.iter().zip([1u8, 2, 4]).all(|(r, n)| {
            r.logical_length == u64::from(n)
                && r.etag == [n]
                && r.last_modified_ns == 1_800_000_000_000_000_000 + i64::from(n)
                && r.storage_class == 0
        }),
        || format!("catalog rows: {all:?}"),
    )?;
    lines.push(
        "ALLOW catalog: 2 pages at one `at` (limit 2, then 256) = inv/a, inv/b | inv/c; the marker heads (inv/bm, src/a.txt) passed over"
            .into(),
    );
    let (_, now) = read_page(a, &scope, bucket(), None, None, 256, budget)
        .await
        .map_err(|e| Failure::Product(format!("catalog fresh: {e:?}")))?;
    check(
        keys(&now.rows) == ["inv/a", "inv/b", "inv/bb", "inv/c"],
        || format!("catalog fresh snapshot: {:?}", keys(&now.rows)),
    )?;
    lines.push("ALLOW catalog: inv/bb written after page 1 is absent at its `at`, present in a fresh snapshot".into());
    check(
        !all.iter()
            .chain(&now.rows)
            .any(|r| r.key == b"inv/x" || r.key == b"inv/y"),
        || "DENY catalog: another bucket's or namespace's key was read".into(),
    )?;
    let refused = job_scope(ctx, other).err();
    check(refused == Some(CatalogReadError::Refused), || {
        format!("DENY catalog: the job's context for bucket B answered {refused:?}")
    })?;
    lines.push(
        "DENY catalog: no key of bucket B (inv/x) or namespace B (inv/y) in any page; the job's context names no other bucket -> refused unread"
            .into(),
    );
    // (S4.24 slice 2) a marker-dense range: 300 delete markers `zz/m000`..`zz/m299` between the objects `zz/a` and
    // `zz/z`. A page scans at most MAX_SCAN_READ (256) heads: page 1 passes over 249 markers and ends on one, naming it
    // as its resume key; page 2, after that key, ends the snapshot with `zz/z`
    let mut dense = vec![
        head_row(&ns_a(), bucket(), "zz/a", 8, false)?,
        head_row(&ns_a(), bucket(), "zz/z", 9, false)?,
    ];
    for i in 0..300 {
        dense.push(head_row(
            &ns_a(),
            bucket(),
            &format!("zz/m{i:03}"),
            10,
            true,
        )?);
    }
    put_raw_rows(a, dense)
        .await
        .map_err(|e| Failure::NoData(format!("seed markers: {:?}", e.code())))?;
    // the feed's cursor rule: the page's resume key, else its last row
    let (mut at, mut cursor, mut got, mut pages) = (None, None::<Vec<u8>>, Vec::new(), Vec::new());
    loop {
        let (ts, p) = read_page(a, &scope, bucket(), at, cursor.as_deref(), 256, budget)
            .await
            .map_err(|e| Failure::Product(format!("catalog dense page: {e:?}")))?;
        at = Some(ts);
        pages.push((
            p.rows.len(),
            p.resume
                .as_deref()
                .map(|k| String::from_utf8_lossy(k).into_owned()),
            p.done,
        ));
        got.extend(keys(&p.rows));
        if p.done || pages.len() > 4 {
            break;
        }
        cursor = p
            .resume
            .clone()
            .or_else(|| p.rows.last().map(|r| r.key.clone()));
    }
    check(
        got == ["inv/a", "inv/b", "inv/bb", "inv/c", "zz/a", "zz/z"]
            && pages == [(5, Some("zz/m248".to_owned()), false), (1, None, true)],
        || format!("catalog dense: {got:?} over pages {pages:?}"),
    )?;
    lines.push(
        "ALLOW catalog dense: 300 markers -> page 1 (256 heads scanned) = 5 rows, resume zz/m248; page 2 = zz/z, done"
            .into(),
    );
    Ok(lines)
}

/// The queued Job `0x82` row of `job` at input `order` of partition 0, written raw under namespace A.
#[cfg(feature = "dev-gate")]
async fn seed_job(
    a: &TikvAuthority,
    job: nv_stx_types::id::JobId,
    order: u64,
) -> Result<(), Failure> {
    use nv_stx_metadata::authority::JobKey;
    use nv_stx_metadata::records::job::{JOB_KIND_HOOK_DELIVERY, Job, JobState};
    let s = ns_a();
    let k = JobKey { job }
        .encode_in(&s)
        .map_err(|e| Failure::NoData(format!("job key: {:?}", e.code())))?;
    let v = encode_owned(
        &s,
        &k,
        &Job {
            job_id: job.as_bytes().to_vec(),
            kind: JOB_KIND_HOOK_DELIVERY,
            hook: "job.requested".into(),
            state: u32::from(JobState::Queued.code()),
            input_partition: 0,
            input_order: order,
            input_commit_id: job.as_bytes().to_vec(),
            updated_ns: 1,
            ..Job::default()
        },
    )
    .map_err(|e| Failure::NoData(format!("job value: {:?}", e.code())))?;
    put_raw_rows(a, vec![(k, v)])
        .await
        .map_err(|e| Failure::NoData(format!("seed job: {:?}", e.code())))
}

fn target_tmp() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.ancestors().nth(3).map(|t| t.join("tmp")))
        .unwrap_or_else(|| real_tikv::no_data("no target directory for the run"))
}

#[test]
#[ignore = "real TiKV/PD: downloads the pinned x86_64 v8.5.8 and starts PD and TiKV (CP-019's harness); run with --ignored (XO GO 3 Nov 2026)"]
fn s39_5_job_request_e2e_on_pinned_tikv_pd() {
    let t = real_tikv::start(&target_tmp(), "s39-jobs");
    let rt = nv_stx_runtime::service::build_runtime(&nv_stx_runtime::service::RuntimeSpec::new(
        "storage-s39-jobs-test",
    ))
    .expect("harness: runtime");
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .finish(),
    );
    let outcome = rt.block_on(Box::pin(async {
        tokio::time::timeout(Duration::from_secs(300), Box::pin(halves(&t)))
            .await
            .unwrap_or_else(|_| Err(Failure::NoData("the run exceeded 300 s".into())))
    }));
    let end = t.finish(outcome.is_err());
    let evidence = serde_json::json!({
        "tool": "nv-stx-storage scc_metadata::job_request::e2e_tests",
        "host": "generic-host (x86_64 AWS builder; not a card, not the D35 bed)",
        "harness": if end.healthy { "healthy" } else { "unhealthy" },
        "pre_stop": end.pre_stop.err().unwrap_or_else(|| "healthy".into()),
        "outcome": match &outcome { Ok(l) => serde_json::json!(l), Err(f) => serde_json::json!(format!("{f:?}")) },
        "stopped": end.stopped, "data_removed": end.data_removed, "logs_on_failure": end.logs,
    });
    println!("S39-JOBS-E2E-EVIDENCE {evidence}");
    if !end.healthy {
        real_tikv::no_data("the PD health probe failed during the run");
    }
    match outcome {
        Ok(_) => {
            assert!(end.stopped, "PD/TiKV did not stop");
            assert!(end.data_removed, "the run directory was not removed");
        }
        Err(Failure::NoData(why)) => real_tikv::no_data(why),
        Err(Failure::Product(why)) => panic!("PRODUCT FAILURE: {why}"),
    }
}
