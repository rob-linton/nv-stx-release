//! CT-TEL-60: `nvstx.audit.v1` golden vectors and the kind registry (SEAM-18 §3.5-§3.6, 0.10; INV-TEL-54).
//!
//! The vectors in `schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt` come from the independent reference
//! `tools/fixture-ref/telemetry/audit_ref.py`, which reads `schemas/telemetry/audit-event.v1.proto` itself and shares
//! no code with this crate (M0 rule F24). Each golden must decode here to exactly the reference's flattened fields,
//! keep its exact bytes, render its kind as the reference does, and re-encode byte for byte (or, for a vector carrying
//! a member this build does not define, never re-encode to the same bytes: §3.5 forbids re-encoding a decoded event).
//! Each refusal must be refused with the reference's reason, and its paired golden must be accepted.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use nv_stx_telemetry::audit::kinds::{self, KindName};
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, actor::Actor, audit_details::Details, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{decode, decode_audit_ref, encode, encode_audit_ref};

struct Case {
    bytes: Vec<u8>,
    expect: Vec<String>,
}

fn vectors() -> BTreeMap<String, Case> {
    let out = read_vectors("audit-event.v1.vectors.txt");
    assert!(
        out.len() >= 40,
        "the vectors file holds {} cases",
        out.len()
    );
    out
}

/// The `AuditRef` vectors (SEAM-18 §3.5, 0.15) from the same reference.
fn ref_vectors() -> BTreeMap<String, Case> {
    let out = read_vectors("audit-ref.v1.vectors.txt");
    assert!(
        out.len() >= 30,
        "the AuditRef vectors file holds {} cases",
        out.len()
    );
    out
}

fn read_vectors(file: &str) -> BTreeMap<String, Case> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/telemetry/fixtures/audit")
        .join(file);
    let text = fs::read_to_string(path).unwrap();
    let mut out = BTreeMap::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix("== ") {
            cur = Some(name.to_owned());
            out.insert(
                name.to_owned(),
                Case {
                    bytes: vec![],
                    expect: vec![],
                },
            );
            continue;
        }
        let case = out.get_mut(cur.as_ref().unwrap()).unwrap();
        if let Some(hex) = line.strip_prefix("hex: ") {
            for tok in hex.split_whitespace() {
                if let Some((h, n)) = tok.split_once('*') {
                    let byte = u8::from_str_radix(h, 16).unwrap();
                    case.bytes
                        .extend(std::iter::repeat_n(byte, n.parse::<usize>().unwrap()));
                } else {
                    for i in (0..tok.len()).step_by(2) {
                        case.bytes
                            .push(u8::from_str_radix(&tok[i..i + 2], 16).unwrap());
                    }
                }
            }
        } else {
            case.expect.push(line.to_owned());
        }
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The reference's flattened form (its docstring): implicit-presence scalars only when not default, `optional` ones
/// when present, a present message as `path={}` then its fields, oneof members named by the member.
#[derive(Default)]
struct Flat(Vec<String>);

impl Flat {
    fn u(&mut self, p: &str, v: u64) {
        if v != 0 {
            self.0.push(format!("{p}={v}"));
        }
    }
    fn i(&mut self, p: &str, v: i64) {
        if v != 0 {
            self.0.push(format!("{p}={v}"));
        }
    }
    fn e(&mut self, p: &str, v: i32) {
        if v != 0 {
            self.0.push(format!("{p}={v}"));
        }
    }
    fn s(&mut self, p: &str, v: &str) {
        if !v.is_empty() {
            self.0.push(format!("{p}={v}"));
        }
    }
    fn b(&mut self, p: &str, v: &[u8]) {
        if !v.is_empty() {
            self.0.push(format!("{p}={}", hex(v)));
        }
    }
    fn t(&mut self, p: &str, v: bool) {
        if v {
            self.0.push(format!("{p}=true"));
        }
    }
    fn m(&mut self, p: &str) -> String {
        self.0.push(format!("{p}={{}}"));
        format!("{p}.")
    }

    fn scope(&mut self, p: &str, s: &proto::TelemetryScope) {
        let p = self.m(p);
        self.e(&format!("{p}kind"), s.kind);
        self.b(&format!("{p}node_id"), &s.node_id);
        self.b(&format!("{p}tenant_id"), &s.tenant_id);
        self.b(&format!("{p}namespace_id"), &s.namespace_id);
    }

    fn live(&mut self, p: &str, l: &proto::LiveSource) {
        let p = self.m(p);
        self.b(&format!("{p}node_id"), &l.node_id);
        self.s(&format!("{p}service"), &l.service);
        self.u(&format!("{p}boot_epoch"), l.boot_epoch);
        self.b(&format!("{p}console_id"), &l.console_id);
    }

    fn common(&mut self, p: &str, c: &proto::MgtCommon) {
        let p = self.m(p);
        self.e(&format!("{p}origin"), c.origin);
        self.s(&format!("{p}operation_name"), &c.operation_name);
        self.u(
            &format!("{p}route_registry_version"),
            u64::from(c.route_registry_version),
        );
        self.t(&format!("{p}accepted_async"), c.accepted_async);
    }

    /// An `AuditRef` (0.15) in field-number order: stream, event_id, then the one position member.
    fn audit_ref(r: &proto::AuditRef) -> Vec<String> {
        use proto::audit_ref::Position;
        let mut f = Flat::default();
        if let Some(st) = &r.stream {
            let p = f.m("stream");
            if let Some(sc) = &st.scope {
                f.scope(&format!("{p}scope"), sc);
            }
            f.e(&format!("{p}stream_kind"), st.stream_kind);
            f.b(&format!("{p}partition"), &st.partition);
        }
        f.b("event_id", &r.event_id);
        match &r.position {
            Some(Position::Outbox(o)) => {
                let p = f.m("outbox");
                f.u(&format!("{p}partition"), u64::from(o.partition));
                f.u(&format!("{p}commit_order"), o.commit_order);
            }
            Some(Position::Head(h)) => {
                let p = f.m("head");
                f.u(&format!("{p}seq"), h.seq);
            }
            Some(Position::Spool(s)) => {
                let p = f.m("spool");
                f.b(&format!("{p}node_id"), &s.node_id);
                f.u(&format!("{p}boot"), u64::from(s.boot));
                f.u(&format!("{p}seq"), s.seq);
            }
            Some(Position::Journal(j)) => {
                let p = f.m("journal");
                f.b(&format!("{p}node_id"), &j.node_id);
                f.u(&format!("{p}seq"), j.seq);
            }
            Some(Position::External(e)) => {
                let p = f.m("external");
                f.e(&format!("{p}store"), e.store);
                f.u(&format!("{p}index"), e.index);
            }
            Some(Position::Carried(c)) => {
                let p = f.m("carried");
                f.b(&format!("{p}commit_id"), &c.commit_id);
            }
            None => {}
        }
        f.0
    }

    fn event(ev: &AuditEvent) -> Vec<String> {
        let mut f = Flat::default();
        f.u("schema_version", u64::from(ev.schema_version));
        f.b("event_id", &ev.event_id);
        f.u("kind_code", u64::from(ev.kind_code));
        if let Some(s) = &ev.stream {
            f.m("stream");
            if let Some(sc) = &s.scope {
                f.scope("stream.scope", sc);
            }
            f.e("stream.stream_kind", s.stream_kind);
            f.b("stream.partition", &s.partition);
        }
        f.i("occurred_unix_ns", ev.occurred_unix_ns);
        if let Some(c) = &ev.clock {
            f.m("clock");
            f.e("clock.state", c.state);
            if let Some(u) = c.uncertainty_ns {
                f.0.push(format!("clock.uncertainty_ns={u}"));
            }
            f.u("clock.policy_generation", c.policy_generation);
        }
        if let Some(s) = &ev.source {
            f.m("source");
            match &s.source {
                Some(Source::Live(l)) => f.live("source.live", l),
                Some(Source::Reconciled(r)) => {
                    f.m("source.reconciled");
                    f.e("source.reconciled.original_source", r.original_source);
                    f.i("source.reconciled.original_unix_ns", r.original_unix_ns);
                    if let Some(i) = &r.importer {
                        f.live("source.reconciled.importer", i);
                    }
                }
                None => {}
            }
        }
        if let Some(a) = &ev.actor {
            f.m("actor");
            match &a.actor {
                Some(Actor::Principal(x)) => {
                    let p = f.m("actor.principal");
                    f.b(&format!("{p}principal_id"), &x.principal_id);
                    f.s(&format!("{p}realm"), &x.realm);
                    f.b(&format!("{p}session_id"), &x.session_id);
                    f.s(&format!("{p}issuer"), &x.issuer);
                    f.s(&format!("{p}authn_method"), &x.authn_method);
                    f.s(&format!("{p}assurance"), &x.assurance);
                }
                Some(Actor::NodeRoot(x)) => {
                    let p = f.m("actor.node_root");
                    f.u(&format!("{p}uid"), u64::from(x.uid));
                    f.u(&format!("{p}gid"), u64::from(x.gid));
                    f.u(&format!("{p}pid"), u64::from(x.pid));
                    f.u(&format!("{p}loginuid"), u64::from(x.loginuid));
                    if let Some(s) = &x.sudo_user {
                        f.0.push(format!("{p}sudo_user={s}"));
                    }
                }
                Some(Actor::LocalPeer(x)) => {
                    let p = f.m("actor.local_peer");
                    f.u(&format!("{p}uid"), u64::from(x.uid));
                    f.u(&format!("{p}gid"), u64::from(x.gid));
                    f.u(&format!("{p}pid"), u64::from(x.pid));
                    f.u(&format!("{p}loginuid"), u64::from(x.loginuid));
                }
                Some(Actor::System(x)) => {
                    f.m("actor.system");
                    f.s("actor.system.service", &x.service);
                }
                Some(Actor::Anonymous(_)) => {
                    f.m("actor.anonymous");
                }
                None => {}
            }
        }
        if let Some(t) = &ev.target {
            f.m("target");
            if let Some(sc) = &t.scope {
                f.scope("target.scope", sc);
            }
            f.s("target.resource_kind", &t.resource_kind);
            f.b("target.resource_id", &t.resource_id);
        }
        f.u("action", u64::from(ev.action));
        if let Some(o) = &ev.outcome {
            f.m("outcome");
            match &o.outcome {
                Some(Outcome::Succeeded(_)) => {
                    f.m("outcome.succeeded");
                }
                Some(Outcome::Denied(d)) => {
                    f.m("outcome.denied");
                    f.s("outcome.denied.reason", &d.reason);
                }
                Some(Outcome::Failed(x)) => {
                    f.m("outcome.failed");
                    f.s("outcome.failed.error_code", &x.error_code);
                }
                Some(Outcome::Ambiguous(_)) => {
                    f.m("outcome.ambiguous");
                }
                Some(Outcome::Interrupted(_)) => {
                    f.m("outcome.interrupted");
                }
                None => {}
            }
        }
        f.b("request_id", &ev.request_id);
        f.b("trace_id", &ev.trace_id);
        f.b("operation_id", &ev.operation_id);
        f.b("idempotency_digest", &ev.idempotency_digest);
        if let Some(r) = &ev.revisions {
            f.m("revisions");
            f.u("revisions.old_revision", r.old_revision);
            f.u("revisions.new_revision", r.new_revision);
        }
        if let Some(d) = &ev.diff {
            f.m("diff");
            f.s("diff.redacted_json", &d.redacted_json);
        }
        if let Some(p) = &ev.effective_permissions {
            f.m("effective_permissions");
            f.s("effective_permissions.action", &p.action);
            f.u(
                "effective_permissions.policy_generation",
                p.policy_generation,
            );
            f.s("effective_permissions.decision", &p.decision);
        }
        f.e("claim_class", ev.claim_class);
        if let Some(x) = &ev.extension {
            f.m("extension");
            f.b("extension.package_digest", &x.package_digest);
            f.b("extension.provider_digest", &x.provider_digest);
            f.u("extension.binding_generation", x.binding_generation);
            f.u("extension.pipeline_generation", x.pipeline_generation);
            f.s("extension.hook", &x.hook);
            f.b("extension.lease_or_job_id", &x.lease_or_job_id);
        }
        if let Some(m) = &ev.mode {
            f.m("mode");
            match &m.mode {
                Some(Mode::Production(_)) => {
                    f.m("mode.production");
                }
                Some(Mode::Development(d)) => {
                    f.m("mode.development");
                    f.u("mode.development.epoch", d.epoch);
                    f.e("mode.development.signature_policy", d.signature_policy);
                }
                None => {}
            }
        }
        f.s("reason", &ev.reason);
        if let Some(d) = &ev.details {
            f.m("details");
            match &d.details {
                Some(Details::MgtClaimRenewed(x)) => {
                    let p = f.m("details.mgt_claim_renewed");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}claim_id"), &x.claim_id);
                    f.u(&format!("{p}secret_generation"), x.secret_generation);
                }
                Some(Details::MgtLocalOnlyRefused(x)) => {
                    let p = f.m("details.mgt_local_only_refused");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.s(&format!("{p}route"), &x.route);
                    f.e(&format!("{p}transport"), x.transport);
                    f.u(&format!("{p}suppressed"), u64::from(x.suppressed));
                }
                Some(Details::AuzSystemReadAllowed(x)) => {
                    let p = f.m("details.auz_system_read_allowed");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.b(&format!("{p}tenant_id"), &x.tenant_id);
                    // an `optional` scalar is written when present, 0 included
                    if let Some(n) = x.returned {
                        f.0.push(format!("{p}returned={n}"));
                    }
                    // (S4.19 T1 slice 6) the namespace get's namespace; empty bytes are not written
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                }
                Some(Details::AuzSystemReadDenied(x)) => {
                    let p = f.m("details.auz_system_read_denied");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.e(&format!("{p}reason"), x.reason);
                }
                Some(Details::MgtSessionLoginFailed(x) | Details::MgtSessionLoginThrottled(x)) => {
                    let member = if matches!(d.details, Some(Details::MgtSessionLoginFailed(_))) {
                        "details.mgt_session_login_failed"
                    } else {
                        "details.mgt_session_login_throttled"
                    };
                    let p = f.m(member);
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}source_key"), &x.source_key);
                    f.u(&format!("{p}suppressed"), u64::from(x.suppressed));
                }
                Some(Details::ConBindingRequested(x)) => {
                    let p = f.m("details.con_binding_requested");
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.b(&format!("{p}claim_id"), &x.claim_id);
                    f.u(&format!("{p}binding_generation"), x.binding_generation);
                    f.u(&format!("{p}binding_floor"), x.binding_floor);
                    f.s(&format!("{p}console_identity"), &x.console_identity);
                    f.b(&format!("{p}requested_groups"), &x.requested_groups);
                    f.t(&format!("{p}channel_enabled"), x.channel_enabled);
                }
                Some(Details::ConBindingActivated(x)) => {
                    let p = f.m("details.con_binding_activated");
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.b(&format!("{p}claim_id"), &x.claim_id);
                    f.u(&format!("{p}binding_generation"), x.binding_generation);
                    f.b(&format!("{p}console_id"), &x.console_id);
                    f.u(
                        &format!("{p}credential_generation"),
                        x.credential_generation,
                    );
                    f.u(&format!("{p}delegation_revision"), x.delegation_revision);
                    f.b(&format!("{p}delegated_groups"), &x.delegated_groups);
                    f.u(&format!("{p}console_role"), u64::from(x.console_role));
                    f.t(&format!("{p}role_changed"), x.role_changed);
                    f.u(&format!("{p}credential_not_after"), x.credential_not_after);
                    f.b(&format!("{p}leaf_sha256"), &x.leaf_sha256);
                    f.u(&format!("{p}key_epoch"), x.key_epoch);
                    f.s(&format!("{p}alg_credential"), &x.alg_credential);
                    f.s(&format!("{p}alg_desired_state"), &x.alg_desired_state);
                }
                Some(Details::ConDevSessionInvalidated(x)) => {
                    let p = f.m("details.con_dev_session_invalidated");
                    f.b(&format!("{p}node_id"), &x.node_id);
                    f.u(&format!("{p}pinned_epoch"), x.pinned_epoch);
                    f.u(&format!("{p}observed_epoch"), x.observed_epoch);
                    f.u(&format!("{p}observed_mode"), u64::from(x.observed_mode));
                }
                Some(Details::ConDesiredStateUpdated(x)) => {
                    let p = f.m("details.con_desired_state_updated");
                    f.u(&format!("{p}from_revision"), x.from_revision);
                    f.u(&format!("{p}to_revision"), x.to_revision);
                }
                Some(Details::ConDelegationUpdated(x)) => {
                    let p = f.m("details.con_delegation_updated");
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.u(&format!("{p}binding_generation"), x.binding_generation);
                    f.u(&format!("{p}from_revision"), x.from_revision);
                    f.u(&format!("{p}to_revision"), x.to_revision);
                    f.b(&format!("{p}approval_groups"), &x.approval_groups);
                    f.b(&format!("{p}effective_groups"), &x.effective_groups);
                }
                Some(Details::ConDeviceGroupChanged(x)) => {
                    let p = f.m("details.con_device_group_changed");
                    f.u(&format!("{p}change"), u64::from(x.change));
                }
                Some(Details::LkWriterLockBroken(x)) => {
                    let p = f.m("details.lk_writer_lock_broken");
                    f.s(&format!("{p}reason"), &x.reason);
                    f.u(
                        &format!("{p}expected_fencing_counter"),
                        x.expected_fencing_counter,
                    );
                }
                Some(Details::LkTimePolicyUpdated(x)) => {
                    let p = f.m("details.lk_time_policy_updated");
                    f.u(&format!("{p}old_generation"), x.old_generation);
                    f.u(&format!("{p}new_generation"), x.new_generation);
                    f.u(&format!("{p}source_count"), u64::from(x.source_count));
                    f.u(&format!("{p}operator_count"), u64::from(x.operator_count));
                }
                Some(Details::ConSourceChanged(x)) => {
                    let p = f.m("details.con_source_changed");
                    f.b(&format!("{p}source_id"), &x.source_id);
                    f.u(&format!("{p}change"), u64::from(x.change));
                }
                Some(Details::ConAdminRoleChanged(x)) => {
                    let p = f.m("details.con_admin_role_changed");
                    f.b(&format!("{p}actor"), &x.actor);
                    f.b(&format!("{p}target"), &x.target);
                    if let Some(r) = x.from_role {
                        f.u(&format!("{p}from_role"), u64::from(r));
                    }
                    if let Some(r) = x.to_role {
                        f.u(&format!("{p}to_role"), u64::from(r));
                    }
                }
                Some(Details::ConEnrollmentRequested(x)) => {
                    let p = f.m("details.con_enrollment_requested");
                    f.b(&format!("{p}authorization_id"), &x.authorization_id);
                    f.b(&format!("{p}node_id"), &x.node_id);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::ConEnrollmentApproved(x)) => {
                    let p = f.m("details.con_enrollment_approved");
                    f.b(&format!("{p}authorization_id"), &x.authorization_id);
                    f.b(&format!("{p}node_id"), &x.node_id);
                    f.b(&format!("{p}action_groups"), &x.action_groups);
                    f.u(
                        &format!("{p}unrecognized_count"),
                        u64::from(x.unrecognized_count),
                    );
                }
                Some(Details::ConEnrollmentDenied(x)) => {
                    let p = f.m("details.con_enrollment_denied");
                    f.b(&format!("{p}authorization_id"), &x.authorization_id);
                    f.b(&format!("{p}node_id"), &x.node_id);
                }
                Some(Details::ConEnrollmentRedeemed(x)) => {
                    let p = f.m("details.con_enrollment_redeemed");
                    f.b(&format!("{p}authorization_id"), &x.authorization_id);
                    f.b(&format!("{p}node_id"), &x.node_id);
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.u(&format!("{p}delivery"), u64::from(x.delivery));
                }
                Some(Details::ConDeviceUpdated(x)) => {
                    let p = f.m("details.con_device_updated");
                    f.b(&format!("{p}node_id"), &x.node_id);
                    f.b(&format!("{p}changed_fields"), &x.changed_fields);
                }
                Some(Details::ConJobCreated(x)) => {
                    let p = f.m("details.con_job_created");
                    f.b(&format!("{p}job_id"), &x.job_id);
                    f.u(&format!("{p}job_kind"), u64::from(x.job_kind));
                    f.u(&format!("{p}device_count"), u64::from(x.device_count));
                }
                Some(Details::ConDevSessionCreated(x)) => {
                    let p = f.m("details.con_dev_session_created");
                    f.b(&format!("{p}session_id"), &x.session_id);
                    f.b(&format!("{p}node_ids"), &x.node_ids);
                }
                Some(Details::ConDevSessionOperation(x)) => {
                    let p = f.m("details.con_dev_session_operation");
                    f.b(&format!("{p}session_id"), &x.session_id);
                    f.u(&format!("{p}op"), u64::from(x.op));
                    if let Some(s) = x.seq {
                        f.0.push(format!("{p}seq={s}"));
                    }
                    f.b(&format!("{p}digest"), &x.digest);
                }
                Some(Details::ConStoreRecovered(x)) => {
                    let p = f.m("details.con_store_recovered");
                    f.b(&format!("{p}poisoned_boot_id"), &x.poisoned_boot_id);
                    f.b(&format!("{p}current_boot_id"), &x.current_boot_id);
                    f.u(&format!("{p}chain_index"), x.chain_index);
                }
                Some(Details::ConEnrollmentMismatch(x)) => {
                    let p = f.m("details.con_enrollment_mismatch");
                    f.b(&format!("{p}authorization_id"), &x.authorization_id);
                    f.b(&format!("{p}node_id"), &x.node_id);
                    f.b(&format!("{p}expected_fingerprint"), &x.expected_fingerprint);
                    f.b(
                        &format!("{p}presented_fingerprint"),
                        &x.presented_fingerprint,
                    );
                }
                Some(Details::ConEnrollmentExpired(x)) => {
                    let p = f.m("details.con_enrollment_expired");
                    f.b(&format!("{p}authorization_id"), &x.authorization_id);
                    f.b(&format!("{p}node_id"), &x.node_id);
                    f.u(&format!("{p}observed_by"), u64::from(x.observed_by));
                }
                Some(Details::ConDevSessionFault(x)) => {
                    let p = f.m("details.con_dev_session_fault");
                    f.b(&format!("{p}session_id"), &x.session_id);
                    f.u(&format!("{p}op"), u64::from(x.op));
                    f.u(&format!("{p}seq"), x.seq);
                    f.s(&format!("{p}failpoint"), &x.failpoint);
                    f.b(&format!("{p}node_id"), &x.node_id);
                }
                Some(Details::ConEnrollmentKeyConflict(x)) => {
                    let p = f.m("details.con_enrollment_key_conflict");
                    f.b(&format!("{p}node_id"), &x.node_id);
                    f.b(&format!("{p}key_spki_sha256"), &x.key_spki_sha256);
                    f.b(&format!("{p}source_key"), &x.source_key);
                }
                Some(Details::ConBindingRemoved(x)) => {
                    let p = f.m("details.con_binding_removed");
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.b(&format!("{p}claim_id"), &x.claim_id);
                    f.u(&format!("{p}binding_generation"), x.binding_generation);
                    f.u(&format!("{p}cause"), u64::from(x.cause));
                    f.u(&format!("{p}from_state"), u64::from(x.from_state));
                    f.u(
                        &format!("{p}credential_generation"),
                        x.credential_generation,
                    );
                    f.t(&format!("{p}unchanged"), x.unchanged);
                    f.u(&format!("{p}initiator"), u64::from(x.initiator));
                }
                Some(Details::DepUpgradePlanned(x)) => {
                    let p = f.m("details.dep_upgrade_planned");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}upgrade_id"), &x.upgrade_id);
                    f.b(&format!("{p}from_digest"), &x.from_digest);
                    f.b(&format!("{p}to_digest"), &x.to_digest);
                }
                Some(Details::DepUpgradeStarted(x)) => {
                    let p = f.m("details.dep_upgrade_started");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}upgrade_id"), &x.upgrade_id);
                    f.b(&format!("{p}from_digest"), &x.from_digest);
                    f.b(&format!("{p}to_digest"), &x.to_digest);
                    f.t(&format!("{p}drain_required"), x.drain_required);
                }
                Some(Details::DepUpgradeSettled(x)) => {
                    let p = f.m("details.dep_upgrade_settled");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}upgrade_id"), &x.upgrade_id);
                    f.b(&format!("{p}from_digest"), &x.from_digest);
                    f.b(&format!("{p}to_digest"), &x.to_digest);
                    f.u(&format!("{p}state"), u64::from(x.state));
                    f.b(&format!("{p}loaded_digest"), &x.loaded_digest);
                }
                Some(Details::DepStorageWebhookFileInstalled(x)) => {
                    let p = f.m("details.dep_storage_webhook_file_installed");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.s(&format!("{p}name"), &x.name);
                    f.u(&format!("{p}kind"), u64::from(x.kind));
                    f.b(&format!("{p}sha256"), &x.sha256);
                    f.u(&format!("{p}content_len"), x.content_len);
                }
                Some(Details::DepStorageRelaunched(x)) => {
                    let p = f.m("details.dep_storage_relaunched");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.u(&format!("{p}reason"), u64::from(x.reason));
                    f.u(&format!("{p}from_generation"), x.from_generation);
                    f.u(&format!("{p}to_generation"), x.to_generation);
                    f.b(&format!("{p}values_sha256"), &x.values_sha256);
                }
                Some(Details::DevOsActionReconciled(x)) => {
                    let p = f.m("details.dev_os_action_reconciled");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}dev_session"), &x.dev_session);
                    f.u(&format!("{p}action"), u64::from(x.action));
                    f.s(&format!("{p}command"), &x.command);
                    // an `optional` scalar is written when present, 0 included
                    if let Some(e) = x.exit_code {
                        f.0.push(format!("{p}exit_code={e}"));
                    }
                    f.b(&format!("{p}evidence_sha256"), &x.evidence_sha256);
                    f.u(&format!("{p}evidence_len"), u64::from(x.evidence_len));
                }
                Some(Details::MgtTrustUpdated(x)) => {
                    let p = f.m("details.mgt_trust_updated");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.u(&format!("{p}from_generation"), x.from_generation);
                    f.u(&format!("{p}to_generation"), x.to_generation);
                    f.s(&format!("{p}policy_sha256"), &x.policy_sha256);
                    f.s(&format!("{p}policy_class"), &x.policy_class);
                    if let Some(s) = x.freshness_sequence {
                        f.u(&format!("{p}freshness_sequence"), s);
                    }
                    if let Some(h) = &x.timestamp_sha256 {
                        f.s(&format!("{p}timestamp_sha256"), h);
                    }
                }
                Some(Details::MgtTrustReprovisioned(x)) => {
                    let p = f.m("details.mgt_trust_reprovisioned");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    if let Some(g) = x.from_generation {
                        f.u(&format!("{p}from_generation"), g);
                    }
                    f.u(&format!("{p}to_generation"), x.to_generation);
                    f.s(&format!("{p}policy_sha256"), &x.policy_sha256);
                    f.s(&format!("{p}policy_class"), &x.policy_class);
                    f.u(
                        &format!("{p}unreadable_skipped"),
                        u64::from(x.unreadable_skipped),
                    );
                }
                Some(Details::TelObservabilityConfigChanged(x)) => {
                    let p = f.m("details.tel_observability_config_changed");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.u(&format!("{p}from_generation"), x.from_generation);
                    f.u(&format!("{p}to_generation"), x.to_generation);
                    f.s(&format!("{p}document_sha256"), &x.document_sha256);
                    f.u(&format!("{p}sink_count"), u64::from(x.sink_count));
                    f.u(
                        &format!("{p}audit_sink_count"),
                        u64::from(x.audit_sink_count),
                    );
                }
                Some(Details::TelCaptureCreated(x)) => {
                    let p = f.m("details.tel_capture_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}capture_id"), &x.capture_id);
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.s(&format!("{p}instance"), &x.instance);
                    f.b(&format!("{p}dev_session_id"), &x.dev_session_id);
                    f.u(&format!("{p}development_epoch"), x.development_epoch);
                    f.u(&format!("{p}journal_seq"), x.journal_seq);
                    f.s(&format!("{p}release_sha256"), &x.release_sha256);
                    f.u(&format!("{p}core_size"), x.core_size);
                    f.s(&format!("{p}core_sha256"), &x.core_sha256);
                    f.u(&format!("{p}truncated_bytes"), x.truncated_bytes);
                    f.u(&format!("{p}unreadable_segments"), x.unreadable_segments);
                    f.t(&format!("{p}may_contain_secrets"), x.may_contain_secrets);
                    f.s(&format!("{p}class"), &x.class);
                }
                Some(Details::TelProfileCreated(x)) => {
                    let p = f.m("details.tel_profile_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}capture_id"), &x.capture_id);
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.s(&format!("{p}instance"), &x.instance);
                    f.b(&format!("{p}dev_session_id"), &x.dev_session_id);
                    f.u(&format!("{p}development_epoch"), x.development_epoch);
                    f.u(&format!("{p}journal_seq"), x.journal_seq);
                    f.s(&format!("{p}release_sha256"), &x.release_sha256);
                    f.u(&format!("{p}profile_size"), x.profile_size);
                    f.s(&format!("{p}profile_sha256"), &x.profile_sha256);
                    f.u(&format!("{p}seconds"), x.seconds);
                    f.u(&format!("{p}frequency_hz"), x.frequency_hz);
                    if let Some(s) = x.samples_lost {
                        f.0.push(format!("{p}samples_lost={s}"));
                    }
                    f.t(&format!("{p}may_contain_secrets"), x.may_contain_secrets);
                    f.s(&format!("{p}class"), &x.class);
                }
                Some(Details::MgtAccountCreated(x) | Details::MgtAccountDisabled(x)) => {
                    let name = if matches!(d.details, Some(Details::MgtAccountCreated(_))) {
                        "details.mgt_account_created"
                    } else {
                        "details.mgt_account_disabled"
                    };
                    let p = f.m(name);
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}principal_id"), &x.principal_id);
                    f.u(&format!("{p}role_set"), u64::from(x.role_set));
                }
                Some(Details::TelAuditRefusalCeilingReached(x)) => {
                    let p = f.m("details.tel_audit_refusal_ceiling_reached");
                    f.u(&format!("{p}ceiling"), x.ceiling);
                }
                Some(Details::MgtRecoveryPolicySet(x)) => {
                    let p = f.m("details.mgt_recovery_policy_set");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.u(&format!("{p}from_generation"), x.from_generation);
                    f.u(&format!("{p}to_generation"), x.to_generation);
                    f.b(&format!("{p}key_ids"), &x.key_ids);
                }
                Some(Details::MgtRecoveryResumed(x)) => {
                    let p = f.m("details.mgt_recovery_resumed");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.t(&format!("{p}reconcile_requested"), x.reconcile_requested);
                    f.s(&format!("{p}key_id"), &x.key_id);
                }
                Some(Details::MgtRecoveryJournalRebuilt(x)) => {
                    let p = f.m("details.mgt_recovery_journal_rebuilt");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.u(&format!("{p}truncated_bytes"), x.truncated_bytes);
                    f.u(
                        &format!("{p}unacknowledged_frames"),
                        x.unacknowledged_frames,
                    );
                    f.s(&format!("{p}key_id"), &x.key_id);
                }
                Some(Details::MgtNamespaceSecurityProfileUpdated(x)) => {
                    let p = f.m("details.mgt_namespace_security_profile_updated");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.u(&format!("{p}from_version"), x.from_version);
                    f.u(&format!("{p}to_version"), x.to_version);
                    f.u(&format!("{p}encryption_kind"), u64::from(x.encryption_kind));
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakPolicyCreated(x)) => {
                    let p = f.m("details.bak_policy_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}generation"), x.generation);
                    f.t(&format!("{p}required"), x.required);
                    f.b(&format!("{p}repository_id"), &x.repository_id);
                    f.b(&format!("{p}dest_id"), &x.dest_id);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakDestinationGranted(x)) => {
                    let p = f.m("details.bak_destination_granted");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}dest_id"), &x.dest_id);
                    f.b(&format!("{p}egress_grant"), &x.egress_grant);
                    f.e(&format!("{p}destination_kind"), x.destination_kind);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                }
                Some(Details::BakCheckpointAccepted(x)) => {
                    let p = f.m("details.bak_checkpoint_accepted");
                    f.b(&format!("{p}checkpoint_id"), &x.checkpoint_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}seq"), x.seq);
                    f.u(&format!("{p}kind"), u64::from(x.kind));
                    f.u(&format!("{p}barrier_ts"), x.barrier_ts);
                    f.b(&format!("{p}vector_digest"), &x.vector_digest);
                    f.b(&format!("{p}manifest_digest"), &x.manifest_digest);
                    f.u(&format!("{p}bytes"), x.bytes);
                    f.u(&format!("{p}lag_ms"), x.lag_ms);
                }
                Some(Details::BakCheckpointRejected(x)) => {
                    let p = f.m("details.bak_checkpoint_rejected");
                    f.b(&format!("{p}checkpoint_id"), &x.checkpoint_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}seq"), x.seq);
                    f.u(&format!("{p}attempt"), u64::from(x.attempt));
                    f.s(&format!("{p}code"), &x.code);
                }
                Some(Details::BakCheckpointAbandoned(x)) => {
                    let p = f.m("details.bak_checkpoint_abandoned");
                    f.b(&format!("{p}checkpoint_id"), &x.checkpoint_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}seq"), x.seq);
                    f.u(&format!("{p}attempt"), u64::from(x.attempt));
                    f.s(&format!("{p}code"), &x.code);
                }
                Some(Details::BakCheckpointOpened(x)) => {
                    let p = f.m("details.bak_checkpoint_opened");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}checkpoint_id"), &x.checkpoint_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}seq"), x.seq);
                    f.u(&format!("{p}kind"), u64::from(x.kind));
                    f.u(&format!("{p}barrier_ts"), x.barrier_ts);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakRestoreCreated(x)) => {
                    let p = f.m("details.bak_restore_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}restore_id"), &x.restore_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}seq"), x.seq);
                    f.b(&format!("{p}checkpoint_id"), &x.checkpoint_id);
                    f.u(&format!("{p}target_mode"), u64::from(x.target_mode));
                    f.b(&format!("{p}plan_digest"), &x.plan_digest);
                    f.b(&format!("{p}anchor_fingerprint"), &x.anchor_fingerprint);
                    f.u(&format!("{p}objects_read"), u64::from(x.objects_read));
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakRestoreAborted(x)) => {
                    let p = f.m("details.bak_restore_aborted");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}restore_id"), &x.restore_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}from_state"), u64::from(x.from_state));
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakRestoreFailed(x)) => {
                    let p = f.m("details.bak_restore_failed");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}restore_id"), &x.restore_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}seq"), x.seq);
                    f.s(&format!("{p}code"), &x.code);
                    f.u(&format!("{p}objects_read"), u64::from(x.objects_read));
                    f.b(&format!("{p}anchor_fingerprint"), &x.anchor_fingerprint);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakExportStarted(x)) => {
                    let p = f.m("details.bak_export_started");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}export_id"), &x.export_id);
                    f.b(&format!("{p}checkpoint_id"), &x.checkpoint_id);
                    f.b(&format!("{p}scope_digest"), &x.scope_digest);
                    f.u(&format!("{p}buckets"), x.buckets);
                    f.u(&format!("{p}trust_class"), u64::from(x.trust_class));
                    f.u(&format!("{p}snapshot_ts"), x.snapshot_ts);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakImportAdmitted(x)) => {
                    let p = f.m("details.bak_import_admitted");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}import_id"), &x.import_id);
                    f.b(&format!("{p}export_id"), &x.export_id);
                    f.u(&format!("{p}objects_total"), x.objects_total);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakImportRefused(x)) => {
                    let p = f.m("details.bak_import_refused");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}import_id"), &x.import_id);
                    f.b(&format!("{p}export_id"), &x.export_id);
                    f.u(&format!("{p}check"), u64::from(x.check));
                    f.s(&format!("{p}code"), &x.code);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakRestoreValidated(x)) => {
                    let p = f.m("details.bak_restore_validated");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}restore_id"), &x.restore_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}seq"), x.seq);
                    f.b(&format!("{p}checkpoint_id"), &x.checkpoint_id);
                    f.b(&format!("{p}plan_digest"), &x.plan_digest);
                    f.u(&format!("{p}profile_version"), x.profile_version);
                    f.u(&format!("{p}objects_read"), u64::from(x.objects_read));
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakRestoreStarted(x)) => {
                    let p = f.m("details.bak_restore_started");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}restore_id"), &x.restore_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}from_state"), u64::from(x.from_state));
                    f.u(&format!("{p}stage_generation"), x.stage_generation);
                    f.b(&format!("{p}plan_digest"), &x.plan_digest);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BakRestoreStaged(x)) => {
                    let p = f.m("details.bak_restore_staged");
                    f.b(&format!("{p}restore_id"), &x.restore_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}stage_generation"), x.stage_generation);
                    f.u(&format!("{p}staged_batches"), u64::from(x.staged_batches));
                    f.u(&format!("{p}staged_rows"), x.staged_rows);
                    f.b(&format!("{p}stage_chain"), &x.stage_chain);
                    f.b(&format!("{p}plan_digest"), &x.plan_digest);
                }
                Some(Details::BakRestoreVerified(x)) => {
                    let p = f.m("details.bak_restore_verified");
                    f.b(&format!("{p}restore_id"), &x.restore_id);
                    f.b(&format!("{p}policy_id"), &x.policy_id);
                    f.u(&format!("{p}stage_generation"), x.stage_generation);
                    f.b(&format!("{p}plan_digest"), &x.plan_digest);
                    f.u(&format!("{p}rows"), x.rows);
                    f.u(&format!("{p}buckets"), u64::from(x.buckets));
                    f.u(&format!("{p}versions"), x.versions);
                    f.u(&format!("{p}logical_total_bytes"), x.logical_total_bytes);
                }
                Some(Details::BakRestoreStageFailed(x)) => {
                    let p = f.m("details.bak_restore_stage_failed");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}restore_id"), &x.restore_id);
                    f.u(&format!("{p}stage_generation"), x.stage_generation);
                    f.u(&format!("{p}batches_staged"), x.batches_staged);
                    f.s(&format!("{p}code"), &x.code);
                    f.u(&format!("{p}step"), u64::from(x.step));
                }
                Some(Details::MgtNamespaceLimitsUpdated(x)) => {
                    let p = f.m("details.mgt_namespace_limits_updated");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.u(&format!("{p}from_generation"), x.from_generation);
                    f.u(&format!("{p}to_generation"), x.to_generation);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::MgtDevmodeTestClockFrontierDiscarded(x)) => {
                    let p = f.m("details.mgt_devmode_test_clock_frontier_discarded");
                    f.u(&format!("{p}generation"), x.generation);
                    f.b(&format!("{p}node"), &x.node);
                }
                Some(Details::MgtDevmodeTestClockScriptSet(x)) => {
                    let p = f.m("details.mgt_devmode_test_clock_script_set");
                    f.b(&format!("{p}node"), &x.node);
                    f.u(&format!("{p}epoch"), x.epoch);
                    f.u(&format!("{p}step_count"), u64::from(x.step_count));
                    f.i(&format!("{p}offset_ms"), x.offset_ms);
                }
                Some(Details::AuzPrincipalCreated(x)) => {
                    let p = f.m("details.auz_principal_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}principal_id"), &x.principal_id);
                    f.b(&format!("{p}credential_id"), &x.credential_id);
                    f.s(&format!("{p}access_key_id"), &x.access_key_id);
                }
                Some(Details::AuzS3CredentialCreated(x)) => {
                    let p = f.m("details.auz_s3_credential_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}principal_id"), &x.principal_id);
                    f.b(&format!("{p}credential_id"), &x.credential_id);
                    f.s(&format!("{p}access_key_id"), &x.access_key_id);
                }
                Some(Details::AuzS3CredentialRevoked(x)) => {
                    let p = f.m("details.auz_s3_credential_revoked");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}principal_id"), &x.principal_id);
                    f.b(&format!("{p}credential_id"), &x.credential_id);
                    f.s(&format!("{p}access_key_id"), &x.access_key_id);
                    f.t(&format!("{p}already_revoked"), x.already_revoked);
                }
                Some(Details::AuzDestinationGrantClaimed(x)) => {
                    let p = f.m("details.auz_destination_grant_claimed");
                    f.b(&format!("{p}grant_id"), &x.grant_id);
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.b(&format!("{p}bucket_id"), &x.bucket_id);
                    f.u(&format!("{p}binding_generation"), x.binding_generation);
                    f.b(&format!("{p}actor_principal_id"), &x.actor_principal_id);
                }
                Some(Details::MgtSystemRoleBindingCreated(x)) => {
                    let p = f.m("details.mgt_system_role_binding_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}principal_id"), &x.principal_id);
                    f.b(&format!("{p}role_id"), &x.role_id);
                    f.t(&format!("{p}first_grant"), x.first_grant);
                    f.u(&format!("{p}not_after_ns"), x.not_after_ns);
                }
                Some(Details::MgtNamespaceKeyRewrapStep(x)) => {
                    let p = f.m("details.mgt_namespace_key_rewrap_step");
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}key_id"), &x.key_id);
                    f.u(&format!("{p}to_version"), x.to_version);
                }
                Some(Details::MgtNamespaceSecurityDomainRegistered(x)) => {
                    let p = f.m("details.mgt_namespace_security_domain_registered");
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}security_domain_id"), &x.security_domain_id);
                    f.u(&format!("{p}kms_audit_index"), x.kms_audit_index);
                    f.u(&format!("{p}revision"), x.revision);
                }
                Some(Details::MgtRecoveryReconciled(x)) => {
                    let p = f.m("details.mgt_recovery_reconciled");
                    f.u(&format!("{p}previous_exit"), u64::from(x.previous_exit));
                    f.t(&format!("{p}same_boot"), x.same_boot);
                    f.b(&format!("{p}previous_boot_id"), &x.previous_boot_id);
                    f.u(&format!("{p}previous_run_count"), x.previous_run_count);
                    f.u(
                        &format!("{p}previous_started_at_ms"),
                        x.previous_started_at_ms,
                    );
                    f.u(
                        &format!("{p}previous_stopped_at_ms"),
                        x.previous_stopped_at_ms,
                    );
                    f.s(&format!("{p}session_context"), &x.session_context);
                }
                Some(Details::BilInvoiceDrafted(x)) => {
                    let p = f.m("details.bil_invoice_drafted");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}invoice_id"), &x.invoice_id);
                    f.u(&format!("{p}revision"), x.revision);
                    f.i(&format!("{p}period_start_ms"), x.period_start_ms);
                    f.i(&format!("{p}period_end_ms"), x.period_end_ms);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                    f.t(&format!("{p}development"), x.development);
                }
                Some(Details::BilInvoiceFinalized(x)) => {
                    let p = f.m("details.bil_invoice_finalized");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}invoice_id"), &x.invoice_id);
                    f.u(&format!("{p}revision"), x.revision);
                    f.s(&format!("{p}number"), &x.number);
                    f.u(&format!("{p}seq"), x.seq);
                    f.b(&format!("{p}inputs_digest"), &x.inputs_digest);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                    f.t(&format!("{p}development"), x.development);
                }
                Some(Details::BilCreditNoteIssued(x)) => {
                    let p = f.m("details.bil_credit_note_issued");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}credit_note_id"), &x.credit_note_id);
                    f.b(&format!("{p}invoice_id"), &x.invoice_id);
                    f.s(&format!("{p}number"), &x.number);
                    f.u(&format!("{p}seq"), x.seq);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BilPaymentRecorded(x)) => {
                    let p = f.m("details.bil_payment_recorded");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}payment_record_id"), &x.payment_record_id);
                    f.b(&format!("{p}invoice_id"), &x.invoice_id);
                    f.u(&format!("{p}payment_kind"), u64::from(x.payment_kind));
                    f.b(&format!("{p}reverses"), &x.reverses);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BilInvoiceDiscarded(x)) => {
                    let p = f.m("details.bil_invoice_discarded");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}invoice_id"), &x.invoice_id);
                    f.u(&format!("{p}revision"), x.revision);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BilAdjustmentCreated(x)) => {
                    let p = f.m("details.bil_adjustment_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}adjustment_id"), &x.adjustment_id);
                    f.b(&format!("{p}invoice_id"), &x.invoice_id);
                    f.u(&format!("{p}adjustment_kind"), u64::from(x.adjustment_kind));
                    f.u(&format!("{p}gap_count"), u64::from(x.gap_count));
                    f.b(&format!("{p}reverses"), &x.reverses);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BilReconciliationCreated(x)) => {
                    let p = f.m("details.bil_reconciliation_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}reconciliation_id"), &x.reconciliation_id);
                    f.u(&format!("{p}interval_start_ms"), x.interval_start_ms);
                    f.u(&format!("{p}interval_end_ms"), x.interval_end_ms);
                    f.u(
                        &format!("{p}buckets_compared"),
                        u64::from(x.buckets_compared),
                    );
                    f.u(&format!("{p}proposals"), u64::from(x.proposals));
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::BilReconciliationAccepted(x)) => {
                    let p = f.m("details.bil_reconciliation_accepted");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}reconciliation_id"), &x.reconciliation_id);
                    f.b(&format!("{p}correction_ids"), &x.correction_ids);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::MgtDevFault(x)) => {
                    let p = f.m("details.mgt_dev_fault");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.u(&format!("{p}action"), u64::from(x.action));
                    f.b(&format!("{p}session_id"), &x.session_id);
                    f.u(&format!("{p}seq"), x.seq);
                    f.s(&format!("{p}failpoint"), &x.failpoint);
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}bucket_id"), &x.bucket_id);
                    f.u(&format!("{p}key_prefix_len"), u64::from(x.key_prefix_len));
                    f.u(&format!("{p}expires_ms"), x.expires_ms);
                    f.u(&format!("{p}max_hits"), x.max_hits);
                    f.b(&format!("{p}request_id"), &x.request_id);
                    f.u(&format!("{p}removed"), u64::from(x.removed));
                }
                Some(Details::MgtBucketIntegrityUpdated(x)) => {
                    let p = f.m("details.mgt_bucket_integrity_updated");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.u(&format!("{p}from_generation"), x.from_generation);
                    f.u(&format!("{p}to_generation"), x.to_generation);
                    f.t(&format!("{p}require_whole_sha256"), x.require_whole_sha256);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::MgtSystemIngressGroupUpdated(x)) => {
                    let p = f.m("details.mgt_system_ingress_group_updated");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}ingress_group_id"), &x.ingress_group_id);
                    f.u(&format!("{p}prior_revision"), x.prior_revision);
                    f.u(&format!("{p}new_revision"), x.new_revision);
                    f.t(&format!("{p}created"), x.created);
                }
                Some(Details::MgtTenantCreated(x)) => {
                    let p = f.m("details.mgt_tenant_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}tenant_id"), &x.tenant_id);
                    f.b(&format!("{p}root_principal_id"), &x.root_principal_id);
                }
                Some(Details::MgtTenantNamespaceCreated(x)) => {
                    let p = f.m("details.mgt_tenant_namespace_created");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}tenant_id"), &x.tenant_id);
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                }
                Some(Details::KmsUnsealShareSubmitted(x)) => {
                    let p = f.m("details.kms_unseal_share_submitted");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.u(&format!("{p}outcome"), u64::from(x.outcome));
                    f.u(&format!("{p}held"), u64::from(x.held));
                    f.u(&format!("{p}threshold"), u64::from(x.threshold));
                    f.u(&format!("{p}seal_state"), u64::from(x.seal_state));
                    f.b(&format!("{p}member_id"), &x.member_id);
                }
                Some(Details::MgtNamespaceJobRequested(x)) => {
                    let p = f.m("details.mgt_namespace_job_requested");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}job_id"), &x.job_id);
                    f.b(&format!("{p}bucket_id"), &x.bucket_id);
                    f.s(&format!("{p}source_version_id"), &x.source_version_id);
                    f.b(&format!("{p}key_fingerprint"), &x.key_fingerprint);
                }
                Some(Details::MgtBucketOwnershipTransferred(x)) => {
                    let p = f.m("details.mgt_bucket_ownership_transferred");
                    if let Some(c) = &x.common {
                        f.common(&format!("{p}common"), c);
                    }
                    f.b(&format!("{p}bucket_id"), &x.bucket_id);
                    f.b(&format!("{p}from_principal_id"), &x.from_principal_id);
                    f.b(&format!("{p}to_principal_id"), &x.to_principal_id);
                }
                Some(Details::TelAuditReserveTierChanged(x)) => {
                    let p = f.m("details.tel_audit_reserve_tier_changed");
                    f.e(&format!("{p}from_tier"), x.from_tier);
                    f.e(&format!("{p}to_tier"), x.to_tier);
                    f.e(&format!("{p}reserve"), x.reserve);
                }
                Some(Details::IoObjectPublished(x)) => {
                    let p = f.m("details.io_object_published");
                    f.b(&format!("{p}commit_id"), &x.commit_id);
                    f.b(&format!("{p}internal_generation"), &x.internal_generation);
                    f.s(&format!("{p}public_version_id"), &x.public_version_id);
                    f.u(&format!("{p}version_seq"), x.version_seq);
                }
                Some(Details::IoObjectWithdrawn(x)) => {
                    let p = f.m("details.io_object_withdrawn");
                    f.b(&format!("{p}commit_id"), &x.commit_id);
                    f.b(&format!("{p}internal_generation"), &x.internal_generation);
                    f.b(&format!("{p}withdrawn_by"), &x.withdrawn_by);
                }
                Some(Details::TopMembershipChanged(x)) => {
                    let p = f.m("details.top_membership_changed");
                    f.b(&format!("{p}member"), &x.member);
                    f.u(&format!("{p}cluster_epoch"), x.cluster_epoch);
                    f.e(&format!("{p}status"), x.status);
                    f.u(&format!("{p}pending_buckets"), u64::from(x.pending_buckets));
                    f.u(&format!("{p}release_tso"), x.release_tso);
                    f.u(&format!("{p}late_published"), u64::from(x.late_published));
                    f.u(&format!("{p}dropped"), u64::from(x.dropped));
                    f.b(&format!("{p}released_by"), &x.released_by);
                    f.u(&format!("{p}superseded"), u64::from(x.superseded));
                    f.u(&format!("{p}held_unresolved"), u64::from(x.held_unresolved));
                    // q163 = B: LIST_EXPIRED's buckets, every-bucket flag and key range
                    f.b(&format!("{p}expired_buckets"), &x.expired_buckets);
                    f.t(&format!("{p}expired_all"), x.expired_all);
                    f.e(&format!("{p}key_range"), x.key_range);
                }
                Some(Details::AdmBudgetGrantIssued(x)) => {
                    let p = f.m("details.adm_budget_grant_issued");
                    f.b(&format!("{p}tenant_id"), &x.tenant_id);
                    f.b(&format!("{p}namespace_id"), &x.namespace_id);
                    f.b(&format!("{p}grant_id"), &x.grant_id);
                    f.u(&format!("{p}grant_generation"), x.grant_generation);
                    f.b(&format!("{p}actor"), &x.actor);
                }
                Some(Details::IoReplayRecordQuarantined(x)) => {
                    let p = f.m("details.io_replay_record_quarantined");
                    f.b(&format!("{p}segment_id"), &x.segment_id);
                    f.u(&format!("{p}offset"), x.offset);
                    f.u(&format!("{p}len"), x.len);
                    f.u(&format!("{p}reason_code"), u64::from(x.reason_code));
                    f.b(&format!("{p}commit_id"), &x.commit_id);
                    f.b(&format!("{p}internal_generation"), &x.internal_generation);
                }
                Some(Details::IoPublicationSuperseded(x)) => {
                    let p = f.m("details.io_publication_superseded");
                    f.b(&format!("{p}commit_id"), &x.commit_id);
                    f.s(&format!("{p}refusal_code"), &x.refusal_code);
                    f.u(&format!("{p}unadmitted"), u64::from(x.unadmitted));
                }
                Some(Details::ExtInstallationActivating(x)) => {
                    let p = f.m("details.ext_installation_activating");
                    f.s(&format!("{p}instance"), &x.instance);
                    f.b(&format!("{p}artifact"), &x.artifact);
                    f.u(&format!("{p}generation"), x.generation);
                    f.s(&format!("{p}code"), &x.code);
                }
                Some(Details::ExtInstallationActivated(x)) => {
                    let p = f.m("details.ext_installation_activated");
                    f.s(&format!("{p}instance"), &x.instance);
                    f.b(&format!("{p}artifact"), &x.artifact);
                    f.u(&format!("{p}generation"), x.generation);
                    f.s(&format!("{p}code"), &x.code);
                }
                Some(Details::ExtInstallationDisabled(x)) => {
                    let p = f.m("details.ext_installation_disabled");
                    f.s(&format!("{p}instance"), &x.instance);
                    f.b(&format!("{p}artifact"), &x.artifact);
                    f.u(&format!("{p}generation"), x.generation);
                    f.u(&format!("{p}old_revision"), x.old_revision);
                    f.u(&format!("{p}new_revision"), x.new_revision);
                    f.e(&format!("{p}desired_state"), x.desired_state);
                }
                Some(Details::ExtInstallationEnabled(x)) => {
                    let p = f.m("details.ext_installation_enabled");
                    f.s(&format!("{p}instance"), &x.instance);
                    f.b(&format!("{p}artifact"), &x.artifact);
                    f.u(&format!("{p}generation"), x.generation);
                    f.u(&format!("{p}old_revision"), x.old_revision);
                    f.u(&format!("{p}new_revision"), x.new_revision);
                    f.e(&format!("{p}desired_state"), x.desired_state);
                }
                Some(Details::ExtPackageStagedRemoved(x)) => {
                    let p = f.m("details.ext_package_staged_removed");
                    f.b(&format!("{p}artifact_digest"), &x.artifact_digest);
                    f.u(&format!("{p}size_bytes"), x.size_bytes);
                    f.e(&format!("{p}origin"), x.origin);
                    f.b(&format!("{p}initiator_id"), &x.initiator_id);
                    f.s(&format!("{p}package_name"), &x.package_name);
                    f.s(&format!("{p}package_version"), &x.package_version);
                    f.s(&format!("{p}publisher_key_id"), &x.publisher_key_id);
                }
                Some(Details::ExtInstallationRemoved(x)) => {
                    let p = f.m("details.ext_installation_removed");
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.b(&format!("{p}artifact_digest"), &x.artifact_digest);
                    f.e(&format!("{p}prior_state"), x.prior_state);
                    f.e(&format!("{p}teardown"), x.teardown);
                }
                Some(Details::ExtInstallationRevoked(x)) => {
                    let p = f.m("details.ext_installation_revoked");
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.b(&format!("{p}artifact_digest"), &x.artifact_digest);
                    f.e(&format!("{p}prior_state"), x.prior_state);
                    f.u(&format!("{p}revocation_floor"), x.revocation_floor);
                    f.e(&format!("{p}mode"), x.mode);
                }
                Some(Details::ExtBindingCreated(x)) => {
                    let p = f.m("details.ext_binding_created");
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.b(&format!("{p}release_digest"), &x.release_digest);
                    f.u(&format!("{p}effective_state"), u64::from(x.effective_state));
                }
                Some(Details::ExtBindingEnabled(x)) => {
                    let p = f.m("details.ext_binding_enabled");
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.b(&format!("{p}release_digest"), &x.release_digest);
                    f.u(&format!("{p}from_state"), u64::from(x.from_state));
                    f.u(&format!("{p}to_state"), u64::from(x.to_state));
                    f.u(&format!("{p}binding_generation"), x.binding_generation);
                    f.u(
                        &format!("{p}binding_set_generation"),
                        x.binding_set_generation,
                    );
                }
                Some(Details::ExtBindingDisabled(x)) => {
                    let p = f.m("details.ext_binding_disabled");
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.b(&format!("{p}release_digest"), &x.release_digest);
                    f.u(&format!("{p}from_state"), u64::from(x.from_state));
                    f.u(&format!("{p}to_state"), u64::from(x.to_state));
                    f.u(&format!("{p}binding_generation"), x.binding_generation);
                    f.u(
                        &format!("{p}binding_set_generation"),
                        x.binding_set_generation,
                    );
                }
                Some(Details::ExtBindingConfigUpdated(x)) => {
                    let p = f.m("details.ext_binding_config_updated");
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.b(&format!("{p}release_digest"), &x.release_digest);
                    f.u(&format!("{p}binding_generation"), x.binding_generation);
                    f.u(
                        &format!("{p}binding_set_generation"),
                        x.binding_set_generation,
                    );
                    f.u(&format!("{p}changed_count"), u64::from(x.changed_count));
                }
                Some(Details::ExtInstallationConfigured(x)) => {
                    let p = f.m("details.ext_installation_configured");
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.b(&format!("{p}artifact"), &x.artifact);
                    f.u(&format!("{p}generation"), x.generation);
                    f.u(&format!("{p}old_revision"), x.old_revision);
                    f.u(&format!("{p}new_revision"), x.new_revision);
                    f.b(&format!("{p}old_settings_digest"), &x.old_settings_digest);
                    f.b(&format!("{p}new_settings_digest"), &x.new_settings_digest);
                    f.b(&format!("{p}schema_digest"), &x.schema_digest);
                    f.s(&format!("{p}changed_paths"), &x.changed_paths);
                    f.t(&format!("{p}paths_truncated"), x.paths_truncated);
                }
                Some(Details::ExtTenantInstallationCreated(x)) => {
                    let p = f.m("details.ext_tenant_installation_created");
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.b(&format!("{p}release_digest"), &x.release_digest);
                    f.b(&format!("{p}schema_digest"), &x.schema_digest);
                    f.b(&format!("{p}allowed_hooks"), &x.allowed_hooks);
                    f.u(&format!("{p}generation"), x.generation);
                }
                Some(Details::ExtTenantInstallationEnabled(x)) => {
                    let p = f.m("details.ext_tenant_installation_enabled");
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.b(&format!("{p}tenant_id"), &x.tenant_id);
                    f.u(
                        &format!("{p}old_desired_state"),
                        u64::from(x.old_desired_state),
                    );
                    f.u(
                        &format!("{p}new_desired_state"),
                        u64::from(x.new_desired_state),
                    );
                    f.u(&format!("{p}generation"), x.generation);
                    f.b(&format!("{p}release_digest"), &x.release_digest);
                }
                Some(Details::ExtTenantInstallationDisabled(x)) => {
                    let p = f.m("details.ext_tenant_installation_disabled");
                    f.b(&format!("{p}installation_id"), &x.installation_id);
                    f.b(&format!("{p}tenant_id"), &x.tenant_id);
                    f.u(
                        &format!("{p}old_desired_state"),
                        u64::from(x.old_desired_state),
                    );
                    f.u(
                        &format!("{p}new_desired_state"),
                        u64::from(x.new_desired_state),
                    );
                    f.u(&format!("{p}generation"), x.generation);
                    f.b(&format!("{p}release_digest"), &x.release_digest);
                }
                Some(Details::ExtInstallationInstalled(x)) => {
                    let p = f.m("details.ext_installation_installed");
                    f.s(&format!("{p}instance"), &x.instance);
                    f.b(&format!("{p}artifact"), &x.artifact);
                    f.u(&format!("{p}generation"), x.generation);
                    f.s(&format!("{p}code"), &x.code);
                }
                Some(Details::ExtJobRequestedMinted(x)) => {
                    let p = f.m("details.ext_job_requested_minted");
                    f.b(&format!("{p}job_id"), &x.job_id);
                    f.b(
                        &format!("{p}request_audit_event_id"),
                        &x.request_audit_event_id,
                    );
                    f.e(&format!("{p}outcome"), x.outcome);
                    f.e(&format!("{p}refusal"), x.refusal);
                }
                Some(Details::ExtJobFinished(x)) => {
                    let p = f.m("details.ext_job_finished");
                    f.b(&format!("{p}job_id"), &x.job_id);
                    f.s(&format!("{p}hook"), &x.hook);
                    f.e(&format!("{p}outcome"), x.outcome);
                    f.s(&format!("{p}outcome_code"), &x.outcome_code);
                    f.u(&format!("{p}lease_fence"), x.lease_fence);
                    f.u(&format!("{p}attempts"), u64::from(x.attempts));
                    f.u(&format!("{p}replays"), u64::from(x.replays));
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.u(&format!("{p}binding_generation"), x.binding_generation);
                    f.b(&format!("{p}input_commit_id"), &x.input_commit_id);
                    f.b(&format!("{p}output_generation"), &x.output_generation);
                }
                Some(Details::ExtHookDenied(x)) => {
                    let p = f.m("details.ext_hook_denied");
                    f.s(&format!("{p}hook"), &x.hook);
                    f.s(&format!("{p}refusal_code"), &x.refusal_code);
                    f.b(&format!("{p}bucket_id"), &x.bucket_id);
                    f.u(&format!("{p}suppressed"), u64::from(x.suppressed));
                    f.t(&format!("{p}overflow"), x.overflow);
                }
                Some(Details::ExtJobReplayed(x)) => {
                    let p = f.m("details.ext_job_replayed");
                    f.b(&format!("{p}job_id"), &x.job_id);
                    f.s(&format!("{p}hook"), &x.hook);
                    f.u(&format!("{p}replays"), u64::from(x.replays));
                    f.u(&format!("{p}lease_fence"), x.lease_fence);
                    f.s(&format!("{p}last_outcome_code"), &x.last_outcome_code);
                    f.b(&format!("{p}binding_id"), &x.binding_id);
                    f.u(&format!("{p}binding_generation"), x.binding_generation);
                }
                Some(Details::ExtInstallationFailed(x)) => {
                    let p = f.m("details.ext_installation_failed");
                    f.s(&format!("{p}instance"), &x.instance);
                    f.b(&format!("{p}artifact"), &x.artifact);
                    f.u(&format!("{p}generation"), x.generation);
                    f.s(&format!("{p}code"), &x.code);
                }
                Some(Details::RpcRequestRejected(x)) => {
                    let p = f.m("details.rpc_request_rejected");
                    f.e(&format!("{p}reason"), x.reason);
                    f.b(&format!("{p}peer_node_id"), &x.peer_node_id);
                    f.t(&format!("{p}peer_verified"), x.peer_verified);
                    f.b(&format!("{p}first_request_id"), &x.first_request_id);
                    f.b(&format!("{p}last_request_id"), &x.last_request_id);
                    f.u(&format!("{p}folded"), x.folded);
                }
                None => {}
            }
        }
        f.u("origin_flags", u64::from(ev.origin_flags));
        f.0
    }
}

fn is_refusal(c: &Case) -> bool {
    c.expect[0].starts_with("reject=")
}

/// CT-TEL-60 PRESERVE: every golden decodes to the reference's fields, keeps its bytes, renders its kind and
/// re-encodes byte for byte (a lossy one never re-encodes to the same bytes).
#[test]
fn ct_tel_60_goldens_decode_and_reencode() {
    let mut n = 0;
    for (name, c) in vectors().iter().filter(|(_, c)| !is_refusal(c)) {
        let d = decode(&c.bytes).unwrap_or_else(|e| panic!("{name}: refused: {}", e.reason()));
        assert_eq!(d.bytes(), c.bytes.as_slice(), "{name}: exact bytes kept");
        assert_eq!(c.expect[0], format!("kind={}", d.kind()), "{name}");
        assert_eq!(
            Flat::event(d.event()),
            c.expect[2..],
            "{name}: decoded fields"
        );
        let again = encode(d.event());
        match c.expect[1].as_str() {
            "reencode=identical" => assert_eq!(again.as_deref(), Ok(c.bytes.as_slice()), "{name}"),
            "reencode=lossy" => {
                assert_ne!(again.as_deref(), Ok(c.bytes.as_slice()), "{name}")
            }
            other => panic!("{name}: {other}"),
        }
        n += 1;
    }
    assert!(n >= 14, "{n} goldens");
}

/// CT-TEL-60 DENY: every refusal vector is refused with the reference's reason, and its paired golden is accepted.
#[test]
fn ct_tel_60_refusals_refused_with_paired_golden() {
    let v = vectors();
    let mut n = 0;
    for (name, c) in v.iter().filter(|(_, c)| is_refusal(c)) {
        let want = c.expect[0].strip_prefix("reject=").unwrap();
        let pair = c.expect[1].strip_prefix("pair=").unwrap();
        match decode(&c.bytes) {
            Ok(_) => panic!("{name}: accepted, expected {want}"),
            Err(e) => assert_eq!(e.reason(), want, "{name}"),
        }
        let p = &v[pair];
        assert!(!is_refusal(p), "{name}: pair {pair} is a refusal");
        assert!(decode(&p.bytes).is_ok(), "{name}: pair {pair} refused");
        n += 1;
    }
    // 77 refusals since X10a revision 3, among them INV-TEL-55's `refuse-rejected-*` set, pinned by name below so
    // deleting them from both the reference and the vectors file turns this test red
    assert!(n >= 77, "{n} refusals");
    for name in [
        "refuse-rejected-namespace-stream",
        "refuse-rejected-namespace-target",
        "refuse-rejected-target-bucket",
        "refuse-rejected-trace-id",
        "refuse-rejected-operation-id",
        "refuse-rejected-idempotency",
        "refuse-rejected-partition",
        "refuse-rejected-stream-kind-j1",
        "refuse-rejected-stream-kind-t1",
        "refuse-rejected-request-id-not-first",
        "refuse-rejected-system-service-agent",
        "refuse-rejected-system-service-kms",
        "refuse-rejected-system-actor-forged",
        "refuse-rejected-unverified-system",
        "refuse-rejected-local-peer-verified",
        "refuse-rejected-anonymous-actor",
    ] {
        assert!(
            v.get(name).is_some_and(is_refusal),
            "{name}: missing from the vectors"
        );
    }
}

/// CT-TEL-60 (S6.23 D2-3; the SEAM-18 owner's rule of 10 November 2026): `io.object.withdrawn`'s `withdrawn_by` is
/// absent iff a blind withdraw-only DELETE made the withdrawal; present, it is the DELETE's own 16-byte commit, never the
/// withdrawn `commit_id`. Pinned by name so dropping a vector from the reference and the file together turns this red,
/// and checked on both codec directions.
#[test]
fn ct_tel_60_withdrawn_by_absent_or_another_commit() {
    let v = vectors();
    let event = |name: &str| -> AuditEvent {
        let c = v.get(name).unwrap_or_else(|| panic!("no vector {name}"));
        assert!(!is_refusal(c), "{name}: a golden");
        decode(&c.bytes)
            .unwrap_or_else(|e| panic!("{name}: refused: {}", e.reason()))
            .event()
            .clone()
    };
    fn withdrawn(e: &mut AuditEvent) -> &mut proto::IoObjectWithdrawn {
        match e.details.as_mut().and_then(|d| d.details.as_mut()) {
            Some(Details::IoObjectWithdrawn(w)) => w,
            other => panic!("not io.object.withdrawn: {other:?}"),
        }
    }
    // ALLOW: present and another commit (delete_current's path)
    let mut by = event("kind-io-object-withdrawn");
    let present = withdrawn(&mut by).clone();
    assert_eq!(present.withdrawn_by.len(), 16);
    assert_ne!(present.withdrawn_by, present.commit_id);
    assert!(encode(&by).is_ok(), "present, another commit: encodes");
    // ALLOW: absent (the blind withdraw-only DELETE's form)
    let mut blind = event("kind-io-object-withdrawn-blind");
    assert!(withdrawn(&mut blind).withdrawn_by.is_empty());
    assert!(encode(&blind).is_ok(), "absent: encodes");
    // DENY: present and equal to commit_id, and present but not 16 bytes, refused by both directions
    for (name, value) in [
        ("refuse-withdrawn-by-itself", present.commit_id.clone()),
        ("refuse-withdrawn-by-short", vec![1; 15]),
    ] {
        let c = v
            .get(name)
            .unwrap_or_else(|| panic!("{name}: missing from the vectors"));
        assert!(is_refusal(c), "{name}: a refusal");
        assert_eq!(
            decode(&c.bytes).err().map(|e| e.reason()),
            Some("Invalid(details.withdrawn_by)".to_owned()),
            "{name}: decode"
        );
        let mut e = blind.clone();
        withdrawn(&mut e).withdrawn_by = value;
        assert_eq!(
            encode(&e).err().map(|e| e.reason()),
            Some("Invalid(details.withdrawn_by)".to_owned()),
            "{name}: encode"
        );
    }
}

/// CT-TEL-60 (S4.18 T2-1b; nv-stx3's R35 ruling): the three `bak.checkpoint.*` members. ALLOW: each golden encodes to
/// its own bytes. DENY: each refusal vector, pinned by name so dropping it from the reference and the file together
/// turns this red, is refused by decode, and the same mutation of its golden is refused by encode, with one reason.
#[test]
fn ct_tel_60_bak_checkpoint_details() {
    let v = vectors();
    let event = |name: &str| -> AuditEvent {
        let c = v.get(name).unwrap_or_else(|| panic!("no vector {name}"));
        assert!(!is_refusal(c), "{name}: a golden");
        let d = decode(&c.bytes).unwrap_or_else(|e| panic!("{name}: refused: {}", e.reason()));
        assert_eq!(
            encode(d.event()).as_deref(),
            Ok(c.bytes.as_slice()),
            "{name}: encodes"
        );
        d.event().clone()
    };
    fn details(e: &mut AuditEvent) -> &mut Details {
        e.details.as_mut().and_then(|d| d.details.as_mut()).unwrap()
    }
    type Mutate = fn(&mut Details);
    let cases: [(&str, &str, &str, Mutate); 8] = [
        (
            "refuse-bak-checkpoint-accepted-zero-id",
            "kind-bak-checkpoint-accepted",
            "Invalid(details.checkpoint_id)",
            |d| {
                if let Details::BakCheckpointAccepted(m) = d {
                    m.checkpoint_id = vec![0; 16];
                }
            },
        ),
        (
            "refuse-bak-checkpoint-accepted-kind-0",
            "kind-bak-checkpoint-accepted",
            "Invalid(details.kind)",
            |d| {
                if let Details::BakCheckpointAccepted(m) = d {
                    m.kind = 0;
                }
            },
        ),
        (
            "refuse-bak-checkpoint-accepted-barrier-0",
            "kind-bak-checkpoint-accepted",
            "Invalid(details.barrier_ts)",
            |d| {
                if let Details::BakCheckpointAccepted(m) = d {
                    m.barrier_ts = 0;
                }
            },
        ),
        (
            "refuse-bak-checkpoint-accepted-short-vector-digest",
            "kind-bak-checkpoint-accepted",
            "Invalid(details.vector_digest)",
            |d| {
                if let Details::BakCheckpointAccepted(m) = d {
                    m.vector_digest.truncate(31);
                }
            },
        ),
        (
            "refuse-bak-checkpoint-rejected-attempt-0",
            "kind-bak-checkpoint-rejected",
            "Invalid(details.attempt)",
            |d| {
                if let Details::BakCheckpointRejected(m) = d {
                    m.attempt = 0;
                }
            },
        ),
        (
            "refuse-bak-checkpoint-rejected-lowercase-code",
            "kind-bak-checkpoint-rejected",
            "Invalid(details.code)",
            |d| {
                if let Details::BakCheckpointRejected(m) = d {
                    m.code = m.code.to_ascii_lowercase();
                }
            },
        ),
        (
            "refuse-bak-checkpoint-abandoned-seq-0",
            "kind-bak-checkpoint-abandoned",
            "Invalid(details.seq)",
            |d| {
                if let Details::BakCheckpointAbandoned(m) = d {
                    m.seq = 0;
                }
            },
        ),
        (
            "refuse-bak-checkpoint-abandoned-zero-policy",
            "kind-bak-checkpoint-abandoned",
            "Invalid(details.policy_id)",
            |d| {
                if let Details::BakCheckpointAbandoned(m) = d {
                    m.policy_id = vec![0; 16];
                }
            },
        ),
    ];
    for (name, pair, reason, mutate) in cases {
        let c = v
            .get(name)
            .unwrap_or_else(|| panic!("{name}: missing from the vectors"));
        assert!(is_refusal(c), "{name}: a refusal");
        assert_eq!(c.expect[1], format!("pair={pair}"), "{name}: its pair");
        assert_eq!(
            decode(&c.bytes).err().map(|e| e.reason()),
            Some(reason.to_owned()),
            "{name}: decode"
        );
        let mut e = event(pair);
        let before = details(&mut e).clone();
        mutate(details(&mut e));
        assert_ne!(*details(&mut e), before, "{name}: the mutation applied");
        assert_eq!(
            encode(&e).err().map(|e| e.reason()),
            Some(reason.to_owned()),
            "{name}: encode"
        );
    }
}

/// CT-TEL-60 `AuditRef` PRESERVE (0.15): every reference golden decodes to the reference's fields and re-encodes
/// byte for byte (Q3: only canonical bytes decode, so no golden can be lossy), one golden per stream kind.
#[test]
fn ct_tel_60_audit_ref_goldens_decode_and_reencode() {
    let mut n = 0;
    let mut kinds = std::collections::BTreeSet::new();
    let mut carried = 0;
    for (name, c) in ref_vectors().iter().filter(|(_, c)| !is_refusal(c)) {
        let r = decode_audit_ref(&c.bytes)
            .unwrap_or_else(|e| panic!("{name}: refused: {}", e.reason()));
        assert_eq!(Flat::audit_ref(&r), c.expect[1..], "{name}: decoded fields");
        assert_eq!(c.expect[0], "reencode=identical", "{name}");
        let again = encode_audit_ref(&r);
        assert_eq!(again.as_deref(), Ok(c.bytes.as_slice()), "{name}");
        kinds.insert(r.stream.as_ref().map(|s| s.stream_kind));
        if matches!(r.position, Some(proto::audit_ref::Position::Carried(_))) {
            carried += 1;
        }
        n += 1;
    }
    assert!(n >= 9, "{n} AuditRef goldens");
    // S6.20 E3b-1: the T1 carried form (`ref-carried`) decodes as a carried position
    assert_eq!(carried, 1, "carried AuditRef goldens");
    // T1, T2, S1, J1, K1, V1 and C1 (proto codes 1-7), each with its own partition and position (§3.5)
    assert_eq!(
        kinds,
        (1..=7).map(Some).collect(),
        "stream kinds of the goldens"
    );
}

/// CT-TEL-60 `AuditRef` DENY (0.15): every reference refusal is refused with the reference's reason, and its paired
/// golden is accepted. Every wrongly accepted refusal is collected before the test fails, so one run names all of
/// them. Revision 3 (N2) pins the four refusals of a valid `external` position under T1, T2, S1 and J1: dropping
/// them from the vectors fails here, not only in the reference's `--check`.
#[test]
fn ct_tel_60_audit_ref_refusals_refused_with_paired_golden() {
    const EXTERNAL_UNDER_INTERNAL_KINDS: [&str; 4] = [
        "refuse-ref-t1-external-position",
        "refuse-ref-t2-external-position",
        "refuse-ref-s1-external-position",
        "refuse-ref-j1-external-position",
    ];
    // S6.20 E3b-1: the carried refusals, each paired with `ref-carried`; `refuse-ref-unknown-field` (field 8 as a
    // varint) is kept byte for byte and `refuse-ref-unknown-field-9` is the true unknown field
    const CARRIED: [&str; 13] = [
        "refuse-ref-carried-repeated-commit-id",
        "refuse-ref-carried-out-of-order",
        "refuse-ref-carried-commit-id-zero",
        "refuse-ref-carried-commit-id-15",
        "refuse-ref-t2-carried-position",
        "refuse-ref-s1-carried-position",
        "refuse-ref-j1-carried-position",
        "refuse-ref-k1-carried-position",
        "refuse-ref-carried-and-outbox",
        "refuse-ref-t1-carried-partition-empty",
        "refuse-ref-t1-carried-partition-3-bytes",
        "refuse-ref-unknown-field-9",
        "refuse-ref-unknown-field",
    ];
    let v = ref_vectors();
    let mut n = 0;
    let mut accepted = Vec::new();
    let mut wrong_reason = Vec::new();
    for (name, c) in v.iter().filter(|(_, c)| is_refusal(c)) {
        let want = c.expect[0].strip_prefix("reject=").unwrap();
        let pair = c.expect[1].strip_prefix("pair=").unwrap();
        match decode_audit_ref(&c.bytes) {
            Ok(_) => accepted.push(format!("{name} (expected {want})")),
            Err(e) if e.reason() != want => {
                wrong_reason.push(format!("{name}: {} (expected {want})", e.reason()))
            }
            Err(_) => {}
        }
        let p = &v[pair];
        assert!(!is_refusal(p), "{name}: pair {pair} is a refusal");
        assert!(
            decode_audit_ref(&p.bytes).is_ok(),
            "{name}: pair {pair} refused"
        );
        n += 1;
    }
    assert!(
        accepted.is_empty() && wrong_reason.is_empty(),
        "accepted: {accepted:?}; wrong reason: {wrong_reason:?}"
    );
    for name in EXTERNAL_UNDER_INTERNAL_KINDS.iter().chain(&CARRIED) {
        assert!(
            v.get(*name).is_some_and(is_refusal),
            "{name}: missing from the vectors"
        );
    }
    assert!(n >= 64, "{n} AuditRef refusals");
}

/// The bound both ways, from the contract's numbers (SEAM-18 §3.5; SEAM-08 §3.28 `AuditEvidence.persisted`): the
/// reference's largest real form is 99 bytes and fits; 128 bytes padded with an unknown field are within the bound but
/// not canonical (`Malformed`, Q3); 129 bytes are `RefTooLarge`, refused before parsing.
#[test]
fn ct_tel_60_audit_ref_vectors_hold_the_bound() {
    let v = ref_vectors();
    assert_eq!(v["ref-spool-largest"].bytes.len(), 99);
    assert!(decode_audit_ref(&v["ref-spool-largest"].bytes).is_ok());
    let at = &v["refuse-ref-at-bound-unknown-field"];
    assert_eq!(at.bytes.len(), 128);
    assert_eq!(at.expect[0], "reject=Malformed");
    assert_eq!(
        decode_audit_ref(&at.bytes).map_err(|e| e.reason()),
        Err("Malformed".to_owned())
    );
    let over = &v["refuse-ref-129-bytes"];
    assert_eq!(over.bytes.len(), 129);
    assert_eq!(over.expect[0], "reject=RefTooLarge");
    assert_eq!(
        decode_audit_ref(&over.bytes).map_err(|e| e.reason()),
        Err("RefTooLarge".to_owned())
    );
}

/// DENY/PRESERVE (redacting Debug): a decoded golden's `Debug` names its kind and length and carries none of the
/// event's bytes and no string value the reference decoded from it (routes, reasons, realms, operation names, ...).
#[test]
fn decoded_debug_carries_no_golden_value() {
    let mut checked = 0;
    for (name, c) in vectors().iter().filter(|(_, c)| !is_refusal(c)) {
        let d = decode(&c.bytes).unwrap();
        let text = format!("{d:?}");
        assert!(text.contains(&d.kind().to_string()), "{name}: {text}");
        assert!(
            text.contains(&format!("len: {}", c.bytes.len())),
            "{name}: {text}"
        );
        let prefix = format!("{:?}", &c.bytes[..4]);
        assert!(
            !text.contains(prefix.trim_end_matches(']')),
            "{name}: bytes in {text}"
        );
        // the kind's registered name is shown by design (asserted above); a value is searched in the rest, so an
        // operation name inside the kind's name (`recovery.resume` in `mgt.recovery.resumed`) is not read as a leak
        let kind_field = format!("kind: {}", d.kind());
        let rest = text.replacen(&kind_field, "kind: <kind>", 1);
        assert_ne!(rest, text, "{name}: no kind field in {text}");
        for line in &c.expect[2..] {
            let (path, value) = line.split_once('=').unwrap();
            let numeric = value.bytes().all(|b| b.is_ascii_digit() || b == b'-');
            if value.len() < 3 || numeric || value == "{}" || value == "true" {
                continue;
            }
            assert!(
                !rest.contains(value),
                "{name}: {path} value in Debug: {text}"
            );
            checked += 1;
        }
    }
    assert!(checked >= 100, "{checked} values checked");
}

/// CT-TEL-60: the goldens cover every registered kind, every outcome, both modes and every actor form.
#[test]
fn ct_tel_60_vectors_cover_the_contract() {
    let v = vectors();
    let goldens: Vec<AuditEvent> = v
        .values()
        .filter(|c| !is_refusal(c))
        .map(|c| decode(&c.bytes).unwrap().event().clone())
        .collect();
    for k in kinds::KINDS {
        let of_kind: Vec<&AuditEvent> = goldens.iter().filter(|e| e.kind_code == k.code).collect();
        assert!(!of_kind.is_empty(), "no golden for {}", k.name);
        if k.details_in_envelope() {
            assert!(
                of_kind
                    .iter()
                    .any(|e| e.details.as_ref().is_some_and(|d| d.details.is_some())),
                "no golden decodes {}'s details member",
                k.name
            );
        }
    }
    let outcome = |e: &AuditEvent| match e.outcome.as_ref().and_then(|o| o.outcome.as_ref()) {
        Some(Outcome::Succeeded(_)) => 1,
        Some(Outcome::Denied(_)) => 2,
        Some(Outcome::Failed(_)) => 3,
        Some(Outcome::Ambiguous(_)) => 4,
        Some(Outcome::Interrupted(_)) => 5,
        None => 0,
    };
    let actor = |e: &AuditEvent| match e.actor.as_ref().and_then(|a| a.actor.as_ref()) {
        Some(Actor::Principal(_)) => 1,
        Some(Actor::NodeRoot(_)) => 2,
        Some(Actor::LocalPeer(_)) => 3,
        Some(Actor::System(_)) => 4,
        Some(Actor::Anonymous(_)) => 5,
        None => 0,
    };
    let mode = |e: &AuditEvent| match e.mode.as_ref().and_then(|m| m.mode.as_ref()) {
        Some(Mode::Production(_)) => 1,
        Some(Mode::Development(_)) => 2,
        None => 0,
    };
    for want in 1..=5 {
        assert!(goldens.iter().any(|e| outcome(e) == want), "outcome {want}");
        assert!(goldens.iter().any(|e| actor(e) == want), "actor {want}");
    }
    for want in 1..=2 {
        assert!(goldens.iter().any(|e| mode(e) == want), "mode {want}");
    }
    // The two `s3.access.denied` shapes of §3.5 (Field 10, No principal, Owners) are named goldens, so dropping one
    // from the file fails here, not only in the lane's `audit_ref.py --check` (0.10 R5).
    let s3_denied = |name: &str| -> AuditEvent {
        let c = v.get(name).unwrap_or_else(|| panic!("no golden {name}"));
        let e = decode(&c.bytes).unwrap().event().clone();
        assert_eq!(e.kind_code, 0x0001_0002, "{name}: s3.access.denied");
        assert_eq!(actor(&e), 5, "{name}: anonymous actor");
        let target = e.target.clone().unwrap();
        assert!(
            target.resource_kind.is_empty() && target.resource_id.is_empty(),
            "{name}: no resource"
        );
        e
    };
    let reason = |e: &AuditEvent| match e.outcome.as_ref().and_then(|o| o.outcome.as_ref()) {
        Some(Outcome::Denied(d)) => d.reason.clone(),
        _ => String::new(),
    };
    let scope_kind = |e: &AuditEvent| {
        e.target
            .as_ref()
            .and_then(|t| t.scope.as_ref())
            .map(|s| s.kind)
    };
    let pre = s3_denied("s3-access-denied-pre-parse");
    assert_eq!(pre.action, 0, "pre-parse: action 0");
    assert_eq!(scope_kind(&pre), Some(1), "pre-parse: system scope");
    let unknown = s3_denied("s3-access-denied-unknown-key");
    assert_ne!(unknown.action, 0, "unknown key: the operation's code");
    assert_eq!(
        scope_kind(&unknown),
        Some(4),
        "unknown key: the endpoint's namespace"
    );
    assert_eq!(reason(&unknown), "AUZ_CREDENTIAL_UNKNOWN");
    // the stream is the endpoint's namespace stream, the same scope as the target (§3.5 No principal, R6)
    let stream = unknown.stream.clone().unwrap();
    assert_eq!(
        stream.scope,
        unknown.target.as_ref().and_then(|t| t.scope.clone()),
        "unknown key: stream scope = target scope"
    );
    assert_eq!(
        stream.stream_kind,
        proto::StreamKind::S1 as i32,
        "unknown key: the lb's S1 spool"
    );
    // a request-bound event: the RequestId's 16 bytes, which are also the root trace ID (INV-TEL-45)
    assert_eq!(unknown.request_id.len(), 16, "unknown key: request_id");
    assert_eq!(
        unknown.trace_id, unknown.request_id,
        "unknown key: trace_id"
    );
}

/// CT-TEL-60: the generated registry keeps §3.6's rules at run time, and an unknown code renders `unknown(<code>)`.
#[test]
fn ct_tel_60_registry_rows_and_unknown_rendering() {
    for k in kinds::KINDS {
        let dom = u16::try_from(k.code >> 16).unwrap();
        let prefixes = kinds::DOMAINS
            .iter()
            .find(|(d, _)| *d == dom)
            .map(|(_, p)| *p)
            .unwrap_or_else(|| panic!("{}: no domain", k.name));
        assert!(
            prefixes.contains(&k.name.split('.').next().unwrap()),
            "{}",
            k.name
        );
        assert_ne!(k.code & 0xFFFF, 0, "{}", k.name);
        assert_eq!(kinds::lookup(k.code), Some(k));
        assert_eq!(KindName(k.code).to_string(), k.name);
    }
    assert_eq!(
        KindName(0x0010_0001).to_string(),
        "unknown(0x00100001)",
        "never a guessed name"
    );
    assert!(
        kinds::RESERVED
            .iter()
            .all(|(c, _)| kinds::lookup(*c).is_none())
    );
}

/// INV-TEL-54: the generated `AuditDetails` oneof tag list (from the registry) and the hand-written `Details` variants
/// are the same set. The variant tags are read from `proto.rs` itself and must equal the registry's published envelope
/// members; each such code must then decode as a member and re-encode to the same bytes. A tag missing from the list
/// decodes as an unknown field (member dropped), and a listed tag without a variant panics in the derived merge.
#[test]
fn ct_tel_60_details_oneof_tags_equal_variants() {
    use prost::Message as _;
    let published: BTreeSet<u32> = kinds::KINDS
        .iter()
        .filter(|k| k.details_in_envelope())
        .map(|k| k.code)
        .collect();
    let src = include_str!("../src/audit/proto.rs");
    let module = src.split_once("pub mod audit_details {").unwrap().1;
    let module = module.split_once("\n}\n").unwrap().0;
    let variants: BTreeSet<u32> = module
        .lines()
        .filter_map(|l| l.trim().strip_prefix("#[prost(message, tag = \""))
        .map(|r| r.split_once('"').unwrap().0.parse().unwrap())
        .collect();
    assert!(!variants.is_empty());
    assert_eq!(
        variants, published,
        "Details variants vs registry envelope members"
    );
    for code in &published {
        let mut bytes = vec![];
        prost::encoding::encode_key(
            *code,
            prost::encoding::WireType::LengthDelimited,
            &mut bytes,
        );
        bytes.push(0);
        let d = proto::AuditDetails::decode(bytes.as_slice()).unwrap();
        assert!(
            d.details.is_some(),
            "{}: no member decoded",
            KindName(*code)
        );
        assert_eq!(d.encode_to_vec(), bytes, "{}: re-encode", KindName(*code));
    }
}
