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
    Ok(lines)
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
        tokio::time::timeout(Duration::from_secs(300), halves(&t))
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
