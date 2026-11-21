//! S4.18 B4: the backup-policy create's checks before CP-019, its records and its two T1 audit drafts.

#[cfg(feature = "backup-loopback")]
use std::sync::Arc;

use super::*;
use crate::scc_metadata::ProfileLive;
use crate::scc_metadata::tests::{
    FP, PRINCIPAL, PSG, RID, admitted_live, clock, grant_local, grant_scope, profile_request,
};

/// A create as CP-005 sends it: the profile update's chain and fields 4, 9 and 14, a loopback destination.
fn create_request(body: &str) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = OP_BACKUP_POLICY_CREATE.into();
    r.if_match = None;
    r.body = body.as_bytes().to_vec();
    r
}

const LOOPBACK: &str = r#"{"destination":{"kind":"development_loopback","bucket":"nvstx-backups","prefix":"tenant-a/ns-1"},"interval_s":3600,"verify_every_s":86400}"#;

/// The XO's dev-mode ruling. DENY: with storage's own development switch off, a `DevelopmentLoopback` is
/// `BAK_DESTINATION_NOT_QUALIFIED` before the boot epoch, the clock or the live view is read (no CP-019 read). ALLOW: the
/// same request with the switch on is admitted with a grant for its namespace.
#[test]
fn s418_b4_a_loopback_needs_storages_own_development_switch() {
    let now = 1_800_000_000_000i128;
    let reads = std::cell::Cell::new(0u32);
    let clocks = std::cell::Cell::new(0u32);
    let live = |s: nv_stx_types::NamespaceScope| -> Result<ProfileLive, ErrorCode> {
        reads.set(reads.get() + 1);
        Ok(admitted_live(s))
    };
    let read_clock = || {
        clocks.set(clocks.get() + 1);
        clock(now, 0)
    };
    let mut req = create_request(LOOPBACK);
    req.deadline_unix_ms = 1_800_000_002_000;
    let local = grant_local();
    let refused = admit_create(&req, false, Some(2), read_clock, live, &local)
        .err()
        .unwrap();
    assert_eq!(refused, bak::BAK_DESTINATION_NOT_QUALIFIED);
    assert_eq!((reads.get(), clocks.get()), (0, 0));
    // the error renders as its registry row: unsupported_feature, never a 2xx
    let r = refusal(refused, &RID);
    assert!(r.status >= 400, "{}", r.status);
    // a mode field in the body is not part of the form (never trusted): refused as malformed, switch on or off
    let with_mode = LOOPBACK.replacen('{', r#"{"development":true,"#, 1);
    for dev in [false, true] {
        assert_eq!(
            create_input(&create_request(&with_mode), dev).err(),
            Some(err::ERR_MALFORMED_MESSAGE)
        );
    }
    // ALLOW
    let a = admit_create(&req, true, Some(2), read_clock, live, &local).unwrap();
    assert_eq!(a.grant.scope(), grant_scope());
    assert_eq!(a.input.scope, grant_scope());
    assert_eq!(*a.input.caller.principal.as_bytes(), PRINCIPAL);
    assert_eq!(a.input.caller.fingerprint, FP);
    assert_eq!(a.input.caller.principal_state_generation, PSG);
    assert_eq!((a.boot_epoch, reads.get(), clocks.get()), (2, 1, 1));
}

/// DENY: any other kind is not qualified even in development; a body that is not the form, a bucket or prefix the
/// profile refuses, an interval outside 300..=604800 s and a verify period of 0 are refused before any grant.
#[test]
fn s418_b4_the_create_body_is_checked_before_any_grant() {
    let body = |kind: &str, bucket: &str, prefix: &str, interval: u32, verify: u32| {
        format!(
            r#"{{"destination":{{"kind":"{kind}","bucket":"{bucket}","prefix":"{prefix}"}},"interval_s":{interval},"verify_every_s":{verify}}}"#
        )
    };
    let input = |b: &str| create_input(&create_request(b), true).err();
    assert_eq!(input(LOOPBACK), None);
    for kind in ["nvstx_cluster", "qualified_s3", ""] {
        assert_eq!(
            input(&body(kind, "nvstx-backups", "p", 3600, 1)),
            Some(bak::BAK_DESTINATION_NOT_QUALIFIED),
            "{kind}"
        );
    }
    for (b, why) in [
        (body(KIND_LOOPBACK, "Bad_Bucket", "p", 3600, 1), "bucket"),
        (
            body(KIND_LOOPBACK, "nvstx-backups", "a/nvstx-bak", 3600, 1),
            "reserved prefix segment",
        ),
        (
            body(KIND_LOOPBACK, "nvstx-backups", "a//b", 3600, 1),
            "empty prefix segment",
        ),
        (
            body(KIND_LOOPBACK, "nvstx-backups", "p", 299, 1),
            "interval too short",
        ),
        (
            body(KIND_LOOPBACK, "nvstx-backups", "p", 604_801, 1),
            "interval too long",
        ),
        (
            body(KIND_LOOPBACK, "nvstx-backups", "p", 3600, 0),
            "verify 0",
        ),
    ] {
        assert_eq!(input(&b), Some(mgt::MGT_FIELD_INVALID), "{why}");
    }
    for b in ["", "{}", "[1]", r#"{"destination":{}}"#] {
        assert_eq!(input(b), Some(err::ERR_MALFORMED_MESSAGE), "{b}");
    }
    // fields 4, 9 and 14 and the chain are the profile update's rules
    let mut r = create_request(LOOPBACK);
    r.principal_state_generation = 0;
    assert_eq!(
        create_input(&r, true).err(),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
    let mut r = create_request(LOOPBACK);
    r.target_chain.pop();
    assert_eq!(
        create_input(&r, true).err(),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
}

/// Fixed IDs for the record and event tests.
fn ids() -> CreateIds {
    let o = |b: u8| nv_stx_types::id::OutboxEventId::from_bytes([b; 16]).unwrap();
    CreateIds {
        commit: nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
        policy: BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
        repository: RepositoryId::from_bytes([0xB2; 16]).unwrap(),
        egress_grant: EgressGrantId::from_bytes([0xB3; 16]).unwrap(),
        dest_id: [0xD5; 16],
        events: [([0xA1; 16], o(0xE1)), ([0xA2; 16], o(0xE2))],
    }
}

/// The records are one create's pair (what CP-019's pair rule demands), the Destination is the cp-005 E-11 grant on the
/// repository root only, and its profile bytes decode to the loopback profile that passes in development.
#[test]
fn s418_b4_the_records_are_one_creates_pair_on_the_repository_root() {
    let input = create_input(&create_request(LOOPBACK), true).unwrap();
    let ids = ids();
    let (d, p) = records(&input, &ids);
    assert_eq!(p.dest_id, d.dest_id);
    assert_eq!(p.egress_grant, d.egress_grant);
    assert_eq!(
        (d.owner_kind, d.owner_provider.as_str()),
        (OWNER_PROVIDER, "cp-005")
    );
    assert_eq!(
        (d.purpose, d.generation, p.generation),
        (PURPOSE_E11_BACKUP, 1, 1)
    );
    assert_eq!(d.methods, METHOD_GET | METHOD_HEAD | METHOD_PUT);
    assert_eq!(
        d.path_prefix,
        format!(
            "/nvstx-backups/tenant-a/ns-1/nvstx-bak/v1/{}/",
            ids.repository
        )
    );
    assert!(d.credential.is_none() && d.account.is_none());
    assert_eq!(p.policy_id, [0xB1; 16]);
    assert_eq!(p.repository_id, [0xB2; 16]);
    assert_eq!((p.interval_s, p.verify_every_s), (3600, 86_400));
    assert_eq!(
        (p.state, p.required, p.backup_encryption),
        (STATE_ACTIVE, false, 0x0201)
    );
    let profile = nv_stx_backup::destination_codec::decode(&d.backup_profile).unwrap();
    assert_eq!(
        profile.kind,
        nv_stx_backup::destination::DestinationKind::DevelopmentLoopback
    );
    assert_eq!(profile.egress_grant, ids.egress_grant);
    assert_eq!(profile.check(true), Ok(()));
    assert_eq!(profile.check(false), Err(DestinationError::NotQualified));
    // both bodies pass their record codecs (MD's own checks), so CP-019 refuses nothing for shape
    assert!(nv_stx_metadata::records::publication::encode_body(&d).is_ok());
    assert!(nv_stx_metadata::records::publication::encode_body(&p).is_ok());
}

/// The two T1 drafts decode as `bak.policy.created` and `bak.destination.granted` in this namespace's stream, with the
/// kernel's event and outbox IDs, the dispatch's request and actor, and identifiers only.
#[test]
fn s418_b4_the_two_audit_drafts_are_this_namespaces_bak_events() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let ids = ids();
    let ev = PolicyEvents {
        scope: grant_scope(),
        node: [0x1E; 16],
        boot_epoch: 2,
        actor: PRINCIPAL,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        commit: ids.commit,
        policy_generation: 5,
        key_fingerprint: FP,
        idempotency_digest: Some([0xA7; 32]),
        repository: *ids.repository.as_bytes(),
        dest_id: ids.dest_id,
        egress_grant: *ids.egress_grant.as_bytes(),
        events: ids.events,
    };
    let drafts = ev.drafts(&ids.policy).unwrap();
    let (created, created_id) = drafts.policy;
    assert_eq!(created_id, [0xA1; 16]);
    for (draft, outbox, kind) in [
        (&created, 0xE1, "bak.policy.created"),
        (&drafts.destination, 0xE2, "bak.destination.granted"),
    ] {
        assert_eq!(
            draft.class,
            nv_stx_metadata::outbox::EventClass::AuditRequired
        );
        assert_eq!((draft.partition, draft.policy_generation), (0, 5));
        assert_eq!(draft.commit_id, Some(ids.commit));
        assert_eq!(*draft.event_id.as_bytes(), [outbox; 16]);
        let d = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
        assert_eq!(d.kind().to_string(), kind);
        let e = d.event();
        assert_eq!(
            (e.action, e.request_id.as_slice()),
            (POLICY_ACTION, &RID[..])
        );
        let scope = e.stream.as_ref().and_then(|s| s.scope.as_ref()).unwrap();
        assert_eq!(scope.namespace_id, [0x81; 16]);
    }
    let d = nv_stx_telemetry::audit::decode(&created.data).unwrap();
    let Some(Details::BakPolicyCreated(c)) =
        d.event().details.as_ref().and_then(|x| x.details.as_ref())
    else {
        panic!("details")
    };
    assert_eq!(
        (
            c.policy_id.as_slice(),
            c.repository_id.as_slice(),
            c.dest_id.as_slice()
        ),
        (&[0xB1; 16][..], &[0xB2; 16][..], &[0xD5; 16][..])
    );
    assert_eq!(c.key_fingerprint, FP);
    let d = nv_stx_telemetry::audit::decode(&drafts.destination.data).unwrap();
    let Some(Details::BakDestinationGranted(g)) =
        d.event().details.as_ref().and_then(|x| x.details.as_ref())
    else {
        panic!("details")
    };
    assert_eq!(
        (g.egress_grant.as_slice(), g.policy_id.as_slice()),
        (&[0xB3; 16][..], &[0xB1; 16][..])
    );
}

/// The kernel draws every ID (none from the request), each non-zero and the two events distinct.
#[test]
fn s418_b4_the_kernel_draws_every_id() {
    let a = draw_ids(&mut crate::exec::entropy::OsEntropy::new()).unwrap();
    let b = draw_ids(&mut crate::exec::entropy::OsEntropy::new()).unwrap();
    assert_ne!(a.policy, b.policy);
    assert_ne!(a.dest_id, [0; 16]);
    assert_ne!(a.events[0].0, a.events[1].0);
    assert_ne!(a.events[0].1, a.events[1].1);
}

// ---- S4.18 F1: the switch is storage's current own decision, read for each create ----------------------------------

/// The create's admission under `development` (read for this create, as `create_backup_policy` reads it), with how many
/// times the live view and the kernel clock were read.
fn admit_under(development: &BackupDevelopment) -> (Result<Admitted, ErrorCode>, (u32, u32)) {
    let reads = std::cell::Cell::new(0u32);
    let clocks = std::cell::Cell::new(0u32);
    let mut req = create_request(LOOPBACK);
    req.deadline_unix_ms = 1_800_000_002_000;
    let local = grant_local();
    let r = admit_create(
        &req,
        development.on(),
        Some(2),
        || {
            clocks.set(clocks.get() + 1);
            clock(1_800_000_000_000i128, 0)
        },
        |s| -> Result<ProfileLive, ErrorCode> {
            reads.set(reads.get() + 1);
            Ok(admitted_live(s))
        },
        &local,
    );
    (r, (reads.get(), clocks.get()))
}

/// S4.18 F1 (nv-stx3's SEAM-19 ruling and nv-stx's rule 1, 21 November 2026), over a product identity's real refresh
/// path (a production decision through its swap: `F1Identity::refresh_into_production`). DENY: storage's provisioned production decision, then a provisioned development one, a served production one
/// and a served development one at epoch 0: each create of a `development_loopback` is `BAK_DESTINATION_NOT_QUALIFIED`
/// before the clock or the live view is read (so nothing is granted or written). ALLOW: once the agent serves a
/// development decision at epoch 1, the same switch admits the create with its namespace's grant. FLIP: a refresh into
/// production refuses the next create on the same switch, and on a clone of it (the repository writer's copy).
#[cfg(feature = "backup-loopback")]
#[test]
fn s418_f1_a_loopback_create_follows_storages_current_served_decision() {
    use crate::acceptor::product_tests::F1Identity;
    let f1 = F1Identity::new("create");
    let switch = BackupDevelopment::of_parts(f1.decision(), None);
    let writer_copy = switch.clone();
    let refused = |d: &BackupDevelopment, why: &str| {
        let (r, reads) = admit_under(d);
        assert_eq!(
            r.err(),
            Some(bak::BAK_DESTINATION_NOT_QUALIFIED),
            "{why}: admitted"
        );
        assert_eq!(reads, (0, 0), "{why}: read past the destination check");
    };
    // DENY
    refused(&switch, "provisioned production decision");
    refused(
        &BackupDevelopment::of_parts(
            Some((F1Identity::provisioned_development(), f1.ident.clock())),
            None,
        ),
        "provisioned development decision",
    );
    refused(&BackupDevelopment::default(), "no decision");
    assert_eq!(f1.refresh_into_production(2), 2);
    refused(&switch, "served production decision");
    assert_eq!(f1.serve_development(0, 3), Ok(3));
    refused(&switch, "served development decision at epoch 0");
    // ALLOW
    assert_eq!(f1.serve_development(1, 4), Ok(4));
    let (a, reads) = admit_under(&switch);
    let a = a.unwrap();
    assert_eq!(a.grant.scope(), grant_scope());
    assert_eq!(a.input.scope, grant_scope());
    assert_eq!(reads, (1, 1));
    assert!(writer_copy.on());
    // DENY (R10a B): the same served development decision on a clock past its not_after, or reading 0
    let held = std::sync::Arc::clone(f1.ident.held());
    refused(
        &BackupDevelopment::of_parts(Some((Arc::clone(&held), F1Identity::expired_clock())), None),
        "an expired served development decision",
    );
    refused(
        &BackupDevelopment::of_parts(Some((held, F1Identity::zero_clock())), None),
        "a clock reading 0",
    );
    // FLIP: a refresh into production, never a cached true
    assert_eq!(f1.refresh_into_production(5), 5);
    refused(&switch, "refreshed into production");
    assert!(!writer_copy.on(), "the writer's copy still on");
}

/// S4.18 F1, the build half (nv-stx3's condition, nv-stx's rule 1): the rule [`BackupDevelopment::on`] applies. DENY:
/// a build without `backup-loopback` is never in development, whatever the decision, the probe or a `[dev_gate]` says,
/// and it never reads the decision or probes the agent; with it, a live check that answers off and no `[dev_gate]` is
/// off. ALLOW: with the feature, a live check that answers on (a served development decision or the agent probe), or a
/// `dev-gate` build's `[dev_gate]` (bed behaviour unchanged).
#[test]
fn s418_f1_the_switch_needs_the_feature_and_a_served_development_decision_or_dev_gate() {
    for dev_gate in [false, true] {
        for live in [false, true] {
            let ran = std::cell::Cell::new(false);
            assert!(
                !development_from(false, dev_gate, || {
                    ran.set(true);
                    live
                }),
                "{dev_gate} {live}"
            );
            assert!(!ran.get(), "a build without the feature read or probed");
        }
    }
    assert!(!development_from(true, false, || false));
    assert!(development_from(true, false, || true));
    assert!(development_from(true, true, || false));
}

/// The switch over `f1`'s current decision and a probe of `socket` for `f1`'s own node, judging the replier against
/// `uid` (the injected stand-in for the `nvstx-agent` account's uid).
#[cfg(feature = "backup-loopback")]
fn probing(
    f1: &crate::acceptor::product_tests::F1Identity,
    socket: &std::path::Path,
    uid: Option<u32>,
) -> BackupDevelopment {
    let node = nv_stx_types::id::NodeId::from_bytes(f1.ident.node_id()).unwrap();
    BackupDevelopment::of_parts(
        f1.decision(),
        Some(AgentProbe::new(
            socket.to_path_buf(),
            node,
            Arc::new(move || uid),
        )),
    )
}

/// S4.18 F1 R10a (the XO's approval, nv-stx7 for SEAM-13, nv-stx3's row), with storage's decision its provisioned
/// production one, so only the agent probe can turn the switch on. DENY, each a `BAK_DESTINATION_NOT_QUALIFIED` before
/// the clock or the live view is read: no socket; no agent account resolved; a valid-looking Nonce from a uid that is
/// not the agent account's (storage then writes nothing); a refusal frame (`ID_DEVELOPMENT_MODE_FORBIDDEN`); a Nonce
/// naming another node. ALLOW: the agent account's uid serves a canonical Nonce naming storage's own node in a `dev-*`
/// domain, and the create is admitted with its namespace's grant; storage wrote exactly one `NonceRequest`, never an
/// `IssueRequest`. No cache: the next create, with the agent gone, is refused.
#[cfg(feature = "backup-loopback")]
#[test]
fn s418_f1_r10a_a_live_agent_probe_admits_a_loopback_create() {
    use crate::acceptor::product_tests::F1Identity;
    use crate::svcadmit_client::probe_tests::{DEV_TD, NonceAgent, nonce_frame, own_uid};
    use nv_stx_identity::svcadmit::{Kind, NonceRequest, RefusalCode, encode_frame};
    let f1 = F1Identity::new("probe-create");
    let node = f1.ident.node_id();
    let dir = std::env::temp_dir().join(format!("nvstx-s418-r10a-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let only_request = encode_frame(Kind::NonceRequest, &NonceRequest {}).unwrap();
    let refused = |d: &BackupDevelopment, why: &str| {
        let (r, reads) = admit_under(d);
        assert_eq!(
            r.err(),
            Some(bak::BAK_DESTINATION_NOT_QUALIFIED),
            "{why}: admitted"
        );
        assert_eq!(reads, (0, 0), "{why}: read past the destination check");
    };
    // DENY
    refused(
        &probing(&f1, &dir.join("absent.sock"), Some(own_uid())),
        "no socket",
    );
    let a = NonceAgent::start(&dir, "noaccount.sock", nonce_frame(DEV_TD, node));
    refused(&probing(&f1, &a.socket, None), "no agent account");
    drop(std::os::unix::net::UnixStream::connect(&a.socket));
    assert!(a.finish().is_empty());
    let a = NonceAgent::start(&dir, "otheruid.sock", nonce_frame(DEV_TD, node));
    refused(
        &probing(&f1, &a.socket, Some(own_uid().wrapping_add(1))),
        "another uid",
    );
    assert!(
        a.finish().is_empty(),
        "storage wrote to a replier that is not the agent"
    );
    let a = NonceAgent::start(
        &dir,
        "refusal.sock",
        RefusalCode::DevelopmentModeForbidden.frame().unwrap(),
    );
    refused(&probing(&f1, &a.socket, Some(own_uid())), "a refusal frame");
    assert_eq!(a.finish(), only_request);
    let a = NonceAgent::start(&dir, "othernode.sock", nonce_frame(DEV_TD, [0x3B; 16]));
    refused(&probing(&f1, &a.socket, Some(own_uid())), "another node");
    assert_eq!(a.finish(), only_request);
    // ALLOW
    let a = NonceAgent::start(&dir, "agent.sock", nonce_frame(DEV_TD, node));
    let switch = probing(&f1, &a.socket, Some(own_uid()));
    let (r, reads) = admit_under(&switch);
    let admitted = r.unwrap();
    assert_eq!(admitted.grant.scope(), grant_scope());
    assert_eq!(reads, (1, 1));
    assert_eq!(
        a.finish(),
        only_request,
        "storage wrote more than one NonceRequest"
    );
    // no cache: the agent is gone, so the next create is refused
    refused(&switch, "the agent gone");
    let _ = std::fs::remove_dir_all(&dir);
}

/// S4.18 F1, a build without `backup-loopback` (and so without `dev-gate`): even a served development decision at a live
/// epoch leaves the create refused (the behaviour before F1).
#[cfg(not(feature = "backup-loopback"))]
#[test]
fn s418_f1_without_the_feature_a_served_development_decision_still_refuses() {
    use crate::acceptor::product_tests::F1Identity;
    let f1 = F1Identity::new("no-feature");
    assert_eq!(f1.serve_development(1, 2), Ok(2));
    let switch = BackupDevelopment::of_parts(f1.decision(), None);
    let (r, reads) = admit_under(&switch);
    assert_eq!(r.err(), Some(bak::BAK_DESTINATION_NOT_QUALIFIED));
    assert_eq!(reads, (0, 0));
}
