//! (S2.7 task 3 slice 1; SEAM-03 owner nv-stx5's ruling of 14 November 2026; nv-stx3's T2 ruling) The
//! `InstallationAdmin` gate: the table written out by hand (family codes as literals, never derived from the gate's own
//! table), ALLOW for the rows one tenant installation create touches, and DENY for each way out: another tenant's
//! installation, another actor's idempotency rows, another tenant's TenantRecord or another principal's row, an
//! overwrite where only insert-if-absent is ruled, a write to the owner check's rows, any namespace family, a marker and
//! a spent deadline.
use super::*;
use crate::admin_audit::{AdminAuditEventKey, AdminAuditHeadKey};
use crate::authority::{AdminIdempotencyKey, AdminIdempotencyRecord, TenantInstallationKey};
use crate::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::tenant_installation::TenantInstallation;
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::id::{CommitId, InstallationId, PrincipalId};

const TA: [u8; 16] = [0xA1; 16];
const TB: [u8; 16] = [0xB2; 16];
const ACTOR: [u8; 16] = [0x5A; 16];
const OTHER: [u8; 16] = [0x5B; 16];

/// InstallationAdmin, Administrative domain only: TenantInstallation 0x07 get and put, AdminIdempotency 0x0B get and
/// put, TenantRecord 0x01 and Principal 0x04 get, and the T2 append's AuditEvent 0x20 put, AuditHead 0x21 get and put,
/// AuditBatch 0x22 range read.
const INSTALLATION_ADMIN_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x01, Get),
    (0x04, Get),
    (0x07, Get),
    (0x07, Put),
    // (S3.6 task 1 list) the range read of the scope tenant's own installations (bounded by `scan_range`)
    (0x07, Scan),
    (0x0B, Get),
    (0x0B, Put),
    (0x20, Put),
    (0x21, Get),
    (0x21, Put),
    (0x22, Scan),
];

fn tid(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}
fn pid(p: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(p).unwrap()
}
fn iscope_at(t: [u8; 16], d: Deadline) -> MetadataScope {
    MetadataScope::for_test_installation_admin(
        tid(t),
        CommitId::from_bytes([0xC7; 16]).unwrap(),
        d,
        pid(ACTOR),
    )
}
fn iscope(t: [u8; 16]) -> MetadataScope {
    iscope_at(t, deadline())
}
fn install_key(s: &MetadataScope, n: u8) -> Vec<u8> {
    TenantInstallationKey {
        install: InstallationId::from_bytes([n; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn idem_key(s: &MetadataScope, actor: [u8; 16]) -> Vec<u8> {
    let mut k = crate::key::KeyBuf::administrative(
        AdminScope::Tenant(*s.tenant_id().unwrap().as_bytes()),
        0x0B,
    )
    .unwrap();
    k.id(&actor).unwrap().esc(b"0011223344556677");
    k.finish().unwrap()
}

/// The table: every family, domain and operation, checked against the literal list above.
#[test]
fn s27_installation_admin_family_table_is_exactly_the_ruled_rows() {
    let mut allowed = 0;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = domain == DomainClass::Administrative
                    && INSTALLATION_ADMIN_ALLOWS.contains(&(family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::InstallationAdmin, domain, family, op),
                    want,
                    "{domain:?} family {family:#04x} {op:?}"
                );
                allowed += usize::from(want);
            }
        }
    }
    assert_eq!(allowed, INSTALLATION_ADMIN_ALLOWS.len());
    assert!(restricts(ScopePurpose::InstallationAdmin));
}

/// ALLOW: the reads and writes one create makes under its own tenant and actor: the owner check's two locked gets, the
/// idempotency get and insert, the installation get and insert, and the T2 append (head get and put, event insert).
#[test]
fn s27_an_installation_admin_scope_reaches_its_own_tenant_and_actor() {
    let s = iscope(TA);
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<TenantRecord>(&TenantRecordKey { tenant: tid(TA) }.encode(&s).unwrap())
        .unwrap();
    let own = PrincipalKey {
        home: Some(tid(TA)),
        principal: pid(ACTOR),
    }
    .encode(&s)
    .unwrap();
    g.get::<PrincipalRecord>(&own).unwrap();
    let k = AdminIdempotencyKey {
        actor_id: ACTOR,
        idem_key: "0011223344556677".into(),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(k, idem_key(&s, ACTOR));
    g.get::<AdminIdempotencyRecord>(&k).unwrap();
    g.put(
        &k,
        &AdminIdempotencyRecord(IdempotencyRecord::default()),
        Some(None),
    )
    .unwrap();
    g.get::<TenantInstallation>(&install_key(&s, 0x42)).unwrap();
    g.put(
        &install_key(&s, 0x42),
        &TenantInstallation::default(),
        Some(None),
    )
    .unwrap();
    let head = AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<AdminAuditHead>(&head).unwrap();
    g.put(&head, &AdminAuditHead { next_seq: 2 }, Some(None))
        .unwrap();
    let ev = AdminAuditEventKey {
        partition: 0,
        seq: 1,
    }
    .encode(&s)
    .unwrap();
    g.put(&ev, &AdminAuditEvent::new(vec![1; 8]).unwrap(), Some(None))
        .unwrap();
}

/// DENY (tenancy): tenant B's installation, tenant B's TenantRecord, another actor's idempotency row and another
/// principal's Principal row are refused under tenant A's scope, as is the reverse (A's rows under B's scope).
#[test]
fn s27_an_installation_admin_scope_never_reaches_another_tenant_or_actor() {
    let a = iscope(TA);
    let b = iscope(TB);
    let ga = ScopeGate::new(&a).unwrap();
    let gb = ScopeGate::new(&b).unwrap();
    assert!(
        ga.get::<TenantInstallation>(&install_key(&b, 0x42))
            .is_err()
    );
    assert!(
        gb.get::<TenantInstallation>(&install_key(&a, 0x42))
            .is_err()
    );
    assert!(gb.get::<TenantInstallation>(&install_key(&b, 0x42)).is_ok());
    let b_tenant = TenantRecordKey { tenant: tid(TB) }.encode(&b).unwrap();
    assert!(ga.get::<TenantRecord>(&b_tenant).is_err());
    assert!(
        ga.get::<AdminIdempotencyRecord>(&idem_key(&a, OTHER))
            .is_err()
    );
    assert!(
        ga.get::<AdminIdempotencyRecord>(&idem_key(&b, ACTOR))
            .is_err()
    );
    let mut other = crate::key::KeyBuf::administrative(AdminScope::Tenant(TA), 0x04).unwrap();
    other.id(&OTHER).unwrap();
    assert!(ga.get::<PrincipalRecord>(&other.finish().unwrap()).is_err());
    // a key the scope cannot build for another purpose: the installation key under a binding-free namespace scope
    assert!(
        TenantInstallationKey {
            install: InstallationId::from_bytes([1; 16]).unwrap()
        }
        .encode(&scope(ScopePurpose::ObjectIo, 2))
        .is_err()
    );
}

/// (S2.7 task 3 slice 1 merged with S4.2-B; XO MAJOR of 18 November 2026) ONE AdminIdempotency `0x0B` key serves two
/// principals. ALLOW: the installation create's scope and a tenant target's `LimitsAdmin` scope each build and reach
/// their own tenant's row, byte for byte the same key. DENY (tenancy): tenant B's scope of either purpose never reaches
/// tenant A's row, and builds B's key, never A's. DENY (actor): `LimitsAdmin` builds no key for another actor and
/// reaches no other actor's row.
#[test]
fn s27_s42b_one_admin_idempotency_key_admits_each_principal_on_its_own_scope_only() {
    let key = |actor: [u8; 16]| AdminIdempotencyKey {
        actor_id: actor,
        idem_key: "0011223344556677".into(),
    };
    let limits = |t: [u8; 16]| {
        MetadataScope::for_test_limits_admin(
            tid(t),
            None,
            CommitId::from_bytes([0xC7; 16]).unwrap(),
            deadline(),
            Some(pid(ACTOR)),
        )
    };
    let (inst_a, inst_b, lim_a, lim_b) = (iscope(TA), iscope(TB), limits(TA), limits(TB));
    // ALLOW: each principal on its own tenant, the same bytes under tenant A's header
    let by_inst = key(ACTOR).encode(&inst_a).unwrap();
    let by_lim = key(ACTOR).encode(&lim_a).unwrap();
    assert_eq!(by_inst, idem_key(&inst_a, ACTOR));
    assert_eq!(by_lim, by_inst);
    ScopeGate::new(&inst_a)
        .unwrap()
        .get::<AdminIdempotencyRecord>(&by_inst)
        .unwrap();
    ScopeGate::new(&lim_a)
        .unwrap()
        .get::<AdminIdempotencyRecord>(&by_lim)
        .unwrap();
    // DENY (tenancy): tenant B's scopes refuse tenant A's row and build only B's key, for either principal
    for b in [&inst_b, &lim_b] {
        assert!(
            ScopeGate::new(b)
                .unwrap()
                .get::<AdminIdempotencyRecord>(&by_inst)
                .is_err()
        );
        let own_b = key(ACTOR).encode(b).unwrap();
        assert_ne!(own_b, by_inst);
        assert_eq!(own_b, idem_key(&inst_b, ACTOR));
    }
    // DENY (actor): the tenant target builds no key for another actor and reaches no other actor's row
    assert!(key(OTHER).encode(&lim_a).is_err());
    assert!(
        ScopeGate::new(&lim_a)
            .unwrap()
            .get::<AdminIdempotencyRecord>(&idem_key(&lim_a, OTHER))
            .is_err()
    );
}

/// DENY: an installation written by a plain put, an idempotency record overwritten (anything but insert-if-absent), a
/// write or delete of the owner check's rows, a delete of the installation, any namespace-domain family, a marker, and
/// every call once the deadline has passed. (S2.7 task 3 lend) ALLOW: the installation's compare-and-set at the
/// revision read, the enable and disable's write (`s27ti_an_installation_admin_scope_replaces_an_installation_only_by_
/// compare_and_set` in `authority_tests` holds both halves).
#[test]
fn s27_an_installation_admin_scope_only_inserts_and_expires() {
    let s = iscope(TA);
    let mut g = ScopeGate::new(&s).unwrap();
    let ik = install_key(&s, 0x42);
    assert!(
        g.put(&ik, &TenantInstallation::default(), Some(Some(1)))
            .is_ok()
    );
    assert!(g.put(&ik, &TenantInstallation::default(), None).is_err());
    let k = idem_key(&s, ACTOR);
    for expected in [None, Some(Some(1))] {
        assert!(
            g.put(
                &k,
                &AdminIdempotencyRecord(IdempotencyRecord::default()),
                expected
            )
            .is_err()
        );
    }
    let t = TenantRecordKey { tenant: tid(TA) }.encode(&s).unwrap();
    assert!(g.put(&t, &TenantRecord::default(), None).is_err());
    assert!(g.delete::<TenantInstallation>(&ik).is_err());
    assert!(g.scan(0x11).is_err());
    let ev = AdminAuditEventKey {
        partition: 0,
        seq: 1,
    }
    .encode(&s)
    .unwrap();
    assert!(
        g.put(&ev, &AdminAuditEvent::new(vec![1; 8]).unwrap(), None)
            .is_err()
    );
    let spent = iscope_at(TA, Deadline::after(Instant::now(), Duration::ZERO));
    std::thread::sleep(Duration::from_millis(2));
    let g = ScopeGate::new(&spent).unwrap();
    assert!(
        g.get::<TenantInstallation>(&install_key(&spent, 0x42))
            .is_err()
    );
}

/// (S3.6 task 1 list) The scope tenant's installation prefix written out by hand (`01 20 01 ‖ tenant ‖ 07`, the key
/// layout's bytes, never the gate's own builder), checked against the codec once.
fn own_prefix(t: [u8; 16]) -> Vec<u8> {
    let mut p = vec![0x01, 0x20, 0x01];
    p.extend_from_slice(&t);
    p.push(0x07);
    p
}

fn range(start: Vec<u8>, end: Vec<u8>) -> crate::key::KeyRange {
    crate::key::KeyRange { start, end }
}

/// ALLOW (S3.6 task 1 list; SEAM-03 condition C2): a range read over the whole of the scope tenant's own installation
/// prefix, the `ScopedRange` the list builds, and one sub-range inside it.
#[test]
fn s36_an_installation_admin_scope_scans_its_own_tenants_installations() {
    let s = iscope(TA);
    let g = ScopeGate::new(&s).unwrap();
    let p = own_prefix(TA);
    assert!(
        install_key(&s, 0x42).starts_with(&p),
        "the hand-written prefix is the codec's"
    );
    let mut end = p.clone();
    *end.last_mut().unwrap() = 0x08;
    g.scan_range::<TenantInstallation>(&range(p.clone(), end.clone()))
        .unwrap();
    let built = crate::authority::ScopedRange::<TenantInstallation>::family()
        .bounds(&s)
        .unwrap();
    assert_eq!((built.start.clone(), built.end.clone()), (p, end));
    g.scan_range::<TenantInstallation>(&built).unwrap();
    // one sub-range: from one installation to another
    g.scan_range::<TenantInstallation>(&range(install_key(&s, 0x10), install_key(&s, 0x20)))
        .unwrap();
}

/// DENY (S3.6 task 1 list; SEAM-03 condition C2): under tenant A's scope, a range over tenant B's installations, one
/// that starts in A's prefix but ends past it, one that starts before it, an empty range, another family's range (an
/// audit family over the installation range, the installations over an audit range), and the bounds-free named reads
/// are refused; a tenantless InstallationAdmin scope gets no gate and no range, and a scope of another purpose no range.
#[test]
fn s36_an_installation_admin_scan_never_leaves_its_tenants_installations() {
    let a = iscope(TA);
    let g = ScopeGate::new(&a).unwrap();
    let pa = own_prefix(TA);
    let pb = own_prefix(TB);
    let strinc = |p: &[u8]| crate::key::strinc(p).unwrap();
    let refused = |r: Result<(), MdError>, what: &str| {
        assert_eq!(r.expect_err(what).code(), md::MD_SCOPE_VIOLATION, "{what}");
    };
    refused(
        g.scan_range::<TenantInstallation>(&range(pb.clone(), strinc(&pb))),
        "another tenant's prefix",
    );
    let mut past = strinc(&pa);
    past.push(0x00);
    refused(
        g.scan_range::<TenantInstallation>(&range(pa.clone(), past)),
        "an end past strinc(own prefix)",
    );
    refused(
        g.scan_range::<TenantInstallation>(&range(pa[..pa.len() - 1].to_vec(), strinc(&pa))),
        "a start before the own prefix",
    );
    refused(
        g.scan_range::<TenantInstallation>(&range(install_key(&a, 0x20), install_key(&a, 0x20))),
        "an empty range",
    );
    refused(
        g.scan_range::<crate::records::admin_audit::AdminAuditBatch>(&range(
            pa.clone(),
            strinc(&pa),
        )),
        "an audit family over the installation range",
    );
    let mut audit = pa.clone();
    *audit.last_mut().unwrap() = 0x22;
    audit.extend_from_slice(&[0, 0]);
    refused(
        g.scan_range::<TenantInstallation>(&range(audit.clone(), strinc(&audit))),
        "the installations over an audit range",
    );
    refused(g.scan(0x07), "a namespace-domain range read");
    refused(
        g.scan_of::<TenantInstallation>(),
        "a range read without bounds",
    );
    // the codec builds no installation range for a scope of another purpose (a tenantless InstallationAdmin scope:
    // `authority_tests::s36_a_tenantless_installation_admin_scope_has_no_installation_range`)
    assert!(
        crate::authority::ScopedRange::<TenantInstallation>::family()
            .bounds(&scope(ScopePurpose::ObjectIo, 2))
            .is_err()
    );
}
