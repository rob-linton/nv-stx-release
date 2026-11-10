use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_auth::local::{
    CredentialState, LocalCredentialStore, LoginName, PasswordPolicy, PhcString, Recorded,
    SecretBytes,
};
use nv_stx_journal::frame::{FLAG_BATCH_END, Frame};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ConsoleId, CredentialId, PrincipalId, RealmId};

use super::{
    Accounts, Admin, ConsoleRole, ConsoleStore, ConsoleStoreError, Identity, JOURNAL_FILE,
    ROLE_PDK, decode_admin, encode_admin,
};

/// Two fake boot IDs, well formed as the kernel writes them: the boot a write failed in, and the next one.
pub(crate) const BOOT_A: &str = "0a0a0a0a-1111-4111-8111-0a0a0a0a0a0a";
pub(crate) const BOOT_B: &str = "0b0b0b0b-2222-4222-8222-0b0b0b0b0b0b";

/// A fresh private directory under the system temp dir.
pub(crate) fn scratch(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "nvstx-console-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn id<T>(b: u8, f: fn([u8; 16]) -> Result<T, nv_stx_types::DomainError>) -> T {
    f([b; 16]).unwrap()
}

fn identity() -> Identity {
    Identity {
        role: ROLE_PDK,
        console_id: id(1, ConsoleId::from_bytes),
        realm: id(2, RealmId::from_bytes),
    }
}

fn admin() -> Admin {
    let verifier = PasswordPolicy::FLOOR
        .hash(&SecretBytes::new_password(b"correct horse battery").unwrap())
        .unwrap();
    Admin {
        principal_id: id(3, PrincipalId::from_bytes),
        login: LoginName::new("root-admin").unwrap(),
        credential_id: id(4, CredentialId::from_bytes),
        verifier,
        generation: CredentialGeneration::FIRST,
        must_change: false,
        state: CredentialState::Active,
        role: ConsoleRole::Admin,
    }
}

#[test]
fn the_store_survives_a_reopen_and_answers_only_its_realm() {
    let d = scratch("store");
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(s.identity(), identity());
    let a = Accounts(s.clone());
    let login = LoginName::new("root-admin").unwrap();
    let rec = a
        .lookup(identity().realm, &login)
        .unwrap()
        .expect("the first admin");
    assert_eq!(rec.principal_id, admin().principal_id);
    assert_eq!(rec.credential_id, admin().credential_id);
    // another realm's lookup finds nothing (SEAM-14 INV-AUZ-04)
    assert!(
        a.lookup(id(9, RealmId::from_bytes), &login)
            .unwrap()
            .is_none()
    );
    assert!(
        s.active_admin(admin().principal_id)
            .unwrap()
            .is_some_and(|(l, g)| l == login && g == CredentialGeneration::FIRST)
    );
    // init never overwrites a console
    assert!(matches!(
        ConsoleStore::create(&d, identity(), admin()),
        Err(ConsoleStoreError::Exists)
    ));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_rehash_is_durable_and_a_stale_generation_writes_nothing() {
    let d = scratch("rehash");
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    let a = Accounts(s);
    let before = std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len();
    let stale = CredentialGeneration::FIRST.next().unwrap();
    assert_eq!(
        a.record_verified(
            admin().credential_id,
            stale,
            Some(PhcString::from_stored("x".into()))
        )
        .unwrap(),
        Recorded::Stale
    );
    assert_eq!(
        std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len(),
        before
    );
    let new = PasswordPolicy::FLOOR
        .hash(&SecretBytes::new_password(b"correct horse battery").unwrap())
        .unwrap();
    assert_eq!(
        a.record_verified(
            admin().credential_id,
            CredentialGeneration::FIRST,
            Some(new.clone())
        )
        .unwrap(),
        Recorded::Current
    );
    drop(a);
    let s = ConsoleStore::open(&d).unwrap();
    let rec = Accounts(s)
        .lookup(identity().realm, &LoginName::new("root-admin").unwrap())
        .unwrap()
        .unwrap();
    assert!(rec.verifier == new, "the rehash replayed");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_torn_or_damaged_journal_fails_the_open() {
    let d = scratch("damaged");
    drop(ConsoleStore::create(&d, identity(), admin()).unwrap());
    let path = d.join(JOURNAL_FILE);
    let good = std::fs::read(&path).unwrap();
    // a torn final frame
    std::fs::write(&path, &good[..good.len() - 3]).unwrap();
    assert!(matches!(
        ConsoleStore::open(&d),
        Err(ConsoleStoreError::Damaged(_))
    ));
    // a flipped payload byte
    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    std::fs::write(&path, &bad).unwrap();
    assert!(matches!(
        ConsoleStore::open(&d),
        Err(ConsoleStoreError::Damaged(_))
    ));
    // no journal at all
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        ConsoleStore::open(&d),
        Err(ConsoleStoreError::Io(_))
    ));
    // PRESERVE: the intact journal opens
    std::fs::write(&path, &good).unwrap();
    assert!(ConsoleStore::open(&d).is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

/// WP-D1-01 T3 (nv-stx7's condition 1): every admin record carries its role byte; only a legacy record without one is
/// `console.admin`; an unknown code is kept as unknown (no console action), never read as admin; more is damage.
#[test]
fn the_admin_role_round_trips_and_only_a_legacy_record_without_it_is_admin() {
    let a = admin();
    let bytes = encode_admin(&a).unwrap();
    assert_eq!(
        bytes.last(),
        Some(&1),
        "console.admin is written explicitly"
    );
    assert_eq!(decode_admin(&bytes), Some(a.clone()));
    // a record written before T3: the same bytes without the role byte
    let legacy = &bytes[..bytes.len() - 1];
    assert_eq!(decode_admin(legacy).unwrap().role, ConsoleRole::Admin);
    for role in [
        ConsoleRole::ReadOnly,
        ConsoleRole::Unknown(0),
        ConsoleRole::Unknown(9),
    ] {
        let r = Admin { role, ..a.clone() };
        let b = encode_admin(&r).unwrap();
        assert_eq!(decode_admin(&b).unwrap().role, role);
    }
    assert_eq!(ConsoleRole::from_code(9), ConsoleRole::Unknown(9));
    assert_eq!(ConsoleRole::Unknown(9).name(), "unknown");
    // a second trailing byte is no record this build wrote
    let mut extra = bytes.clone();
    extra.push(1);
    assert_eq!(decode_admin(&extra), None);
    // and the role survives a reopen
    let d = scratch("role");
    let s = ConsoleStore::create(&d, identity(), a.clone()).unwrap();
    s.set_role(a.principal_id, ConsoleRole::ReadOnly).unwrap();
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(
        s.admin_role(a.principal_id).unwrap(),
        Some(ConsoleRole::ReadOnly)
    );
    let _ = std::fs::remove_dir_all(&d);
}
/// A C1 audit event as the tests read it: the decoded envelope's fields by name, IDs as their canonical text.
#[derive(Clone, Debug)]
pub(crate) struct C1View {
    pub(crate) index: u64,
    pub(crate) kind: &'static str,
    pub(crate) action: u32,
    /// The administrator (`PrincipalId` text), `None` for an anonymous actor.
    pub(crate) principal: Option<String>,
    /// The actor's session (`CredentialId` text).
    pub(crate) session: Option<String>,
    /// The target scope's node (`NodeId` text), `None` for the system scope.
    pub(crate) node: Option<String>,
    pub(crate) resource_kind: String,
    pub(crate) resource_id: Vec<u8>,
    /// The denial's registered code, `None` when it succeeded.
    pub(crate) denied: Option<String>,
    pub(crate) event: nv_stx_telemetry::audit::proto::AuditEvent,
}

/// Every C1 record of `e`, decoded (each through the SEAM-18 envelope validator).
pub(crate) fn c1_view(e: &super::Enrollment) -> Vec<C1View> {
    use nv_stx_telemetry::audit::proto::{actor::Actor, audit_outcome::Outcome};
    use nv_stx_types::id::NodeId;
    e.c1.iter()
        .map(|r| {
            let d = nv_stx_telemetry::audit::decode(&r.event).expect("a C1 event decodes");
            let ev = d.event().clone();
            let text = |b: &[u8]| {
                PrincipalId::from_bytes(<[u8; 16]>::try_from(b).unwrap())
                    .unwrap()
                    .to_text()
            };
            let (principal, session) = match ev.actor.as_ref().and_then(|a| a.actor.as_ref()) {
                Some(Actor::Principal(p)) => (
                    Some(text(&p.principal_id)),
                    (!p.session_id.is_empty()).then(|| {
                        CredentialId::from_bytes(<[u8; 16]>::try_from(&p.session_id[..]).unwrap())
                            .unwrap()
                            .to_text()
                    }),
                ),
                _ => (None, None),
            };
            let t = ev.target.clone().unwrap_or_default();
            let node = t.scope.as_ref().filter(|s| !s.node_id.is_empty()).map(|s| {
                NodeId::from_bytes(<[u8; 16]>::try_from(&s.node_id[..]).unwrap())
                    .unwrap()
                    .to_text()
            });
            let denied = match ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()) {
                Some(Outcome::Denied(x)) => Some(x.reason.clone()),
                _ => None,
            };
            C1View {
                index: r.index,
                kind: nv_stx_telemetry::audit::kinds::lookup(ev.kind_code)
                    .expect("a registered kind")
                    .name,
                action: ev.action,
                principal,
                session,
                node,
                resource_kind: t.resource_kind,
                resource_id: t.resource_id,
                denied,
                event: ev,
            }
        })
        .collect()
}

/// One C1 record of a session created by the first administrator, next in `s`'s chain, written through `transact`.
fn write_c1(s: &ConsoleStore, session: u8) {
    let draft = crate::api::audit::session_created(*admin().principal_id.as_bytes(), [session; 16]);
    s.transact(|e| {
        crate::api::audit::record(e, s.console_id_bytes(), 1_700_000_000_000, &draft)
            .map(|r| (vec![r], ()))
    })
    .unwrap();
}

#[test]
fn a_legacy_v1_audit_record_is_read_explicitly_and_never_written_again() {
    let d = scratch("c1-legacy");
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    // a dev store's interim v1 JSON 0xC00C record (before C1a)
    let legacy = super::enrollment::AuditRecord {
        kind: "con.enrollment.grant_created".into(),
        at_unix_ms: 1,
        principal: Some(admin().principal_id.to_text()),
        grant: None,
        device_authorization: None,
        node_id: None,
        outcome: "created".into(),
        target_principal: None,
        action: None,
    };
    s.append_raw(
        super::REC_AUDIT,
        super::PAYLOAD_V1,
        serde_json::to_vec(&legacy).unwrap(),
    );
    write_c1(&s, 7);
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    // read: the legacy record as legacy, the C1 record as its SEAM-18 event
    assert_eq!(s.read(|e| e.audit.clone()).unwrap(), vec![legacy.clone()]);
    let v = s.read(c1_view).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!((v[0].index, v[0].kind), (1, "mgt.session.created"));
    // never written again: a batch carrying it is refused before any write
    let before = std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len();
    let r = s.transact(|_| Ok::<_, ()>((vec![super::Rec::Audit(legacy)], ())));
    assert!(matches!(r, Err(super::TxnError::Store(_))));
    assert_eq!(
        std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len(),
        before
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_c1_record_out_of_chain_is_refused_at_write_and_at_open() {
    let d = scratch("c1-chain");
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    write_c1(&s, 1);
    write_c1(&s, 2);
    let v = s.read(|e| e.c1.clone()).unwrap();
    assert_eq!((v[0].index, v[1].index, v[1].prev), (1, 2, v[0].digest()));
    // DENY at write: a record reusing index 2, or not linking its predecessor, writes nothing
    let before = std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len();
    for (index, prev) in [(2, v[0].digest()), (3, [0; 32]), (4, v[1].digest())] {
        let bad = super::C1Record {
            index,
            prev,
            event: v[1].event.clone(),
        };
        let r = s.transact(|_| Ok::<_, ()>((vec![super::Rec::C1(bad)], ())));
        assert!(matches!(r, Err(super::TxnError::Store(_))), "{index}");
    }
    assert_eq!(
        std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len(),
        before
    );
    // PRESERVE: the next in chain is written
    write_c1(&s, 3);
    // DENY at open: a planted record that reuses an index fails the open
    let replay = super::C1Record {
        index: 3,
        prev: s.read(|e| e.c1[2].digest()).unwrap(),
        event: v[1].event.clone(),
    };
    s.append_raw(super::REC_AUDIT, super::PAYLOAD_C1, replay.payload());
    drop(s);
    assert!(matches!(
        ConsoleStore::open(&d),
        Err(ConsoleStoreError::Damaged("C1 audit chain"))
    ));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_v2_frame_that_is_not_a_c1_event_fails_the_open() {
    for (tag, record_type, payload) in [
        // v2 is the C1 payload of 0xC00C only
        ("c1-family", super::REC_ENROLLMENT_GRANT, vec![0; 41]),
        // a C1 payload whose event is not a SEAM-18 envelope
        ("c1-event", super::REC_AUDIT, {
            let mut p = 1u64.to_be_bytes().to_vec();
            p.extend_from_slice(&[0; 32]);
            p.extend_from_slice(b"not an event");
            p
        }),
    ] {
        let d = scratch(tag);
        let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
        s.append_raw(record_type, super::PAYLOAD_C1, payload);
        drop(s);
        assert!(
            matches!(ConsoleStore::open(&d), Err(ConsoleStoreError::Damaged(_))),
            "{tag}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The 16 bytes of a `CredentialId` text form (a session ID in a response).
pub(crate) fn credential_bytes(text: &str) -> [u8; 16] {
    *CredentialId::parse_text(text).unwrap().as_bytes()
}

/// The first administrator's role change to `to` through `change_admin`, its C1 `con.admin.role_changed` record built
/// from the state the batch writes over (as the route builds it).
fn change_role(
    s: &ConsoleStore,
    to: ConsoleRole,
) -> Result<Option<Admin>, super::TxnError<nv_stx_errors::ErrorCode>> {
    s.change_admin(|admins, e| {
        let a = admins[0].clone();
        let draft = crate::api::admins::role_changed_draft(
            a.principal_id,
            a.principal_id,
            Some(a.role),
            to,
        );
        let r = crate::api::audit::record(e, s.console_id_bytes(), 1_700_000_000_000, &draft)?;
        Ok(Some((Admin { role: to, ..a }, vec![r])))
    })
}

/// How many `con.admin.role_changed` records `s` holds.
fn role_records(s: &ConsoleStore) -> usize {
    s.read(c1_view)
        .unwrap()
        .iter()
        .filter(|v| v.kind == "con.admin.role_changed")
        .count()
}

/// DENY (nv-stx3's condition 2): a role change and its C1 record are one batch. A journal cut between the
/// administrator frame and the C1 frame (a batch start with no batch end) is never applied half at open: the open
/// refuses it, or it ignores the whole batch. A batch whose write failed leaves neither in memory, and one refused
/// before its first write appends nothing.
#[test]
fn a_role_change_and_its_record_are_one_batch_never_half() {
    let path = |d: &std::path::Path| d.join(JOURNAL_FILE);
    let len = |d: &std::path::Path| std::fs::metadata(path(d)).unwrap().len();
    let d = scratch("role-batch");
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    let principal = admin().principal_id;
    let before = len(&d);
    change_role(&s, ConsoleRole::ReadOnly).unwrap().unwrap();
    let after = len(&d);
    // the C1 frame is the batch's last: its length, rebuilt from the record the batch wrote
    let last = s.read(|e| e.c1.last().cloned()).unwrap().unwrap();
    let (record_type, payload_version, payload) = super::Rec::C1(last).encode().unwrap();
    let c1_len = u64::try_from(
        Frame {
            flags: FLAG_BATCH_END,
            seq: 0,
            record_type,
            payload_version,
            payload,
        }
        .encode()
        .unwrap()
        .len(),
    )
    .unwrap();
    assert!(
        after - before > c1_len,
        "an administrator frame precedes the C1 frame"
    );
    drop(s);
    // cut the journal between the two frames
    std::fs::OpenOptions::new()
        .write(true)
        .open(path(&d))
        .unwrap()
        .set_len(after - c1_len)
        .unwrap();
    match ConsoleStore::open(&d) {
        Err(_) => {}
        Ok(s) => {
            assert_eq!(
                s.admin_role(principal).unwrap(),
                Some(ConsoleRole::Admin),
                "half a batch applied: the role change without its record"
            );
            assert_eq!(role_records(&s), 0);
        }
    }
    let _ = std::fs::remove_dir_all(&d);

    // a batch whose fdatasync failed: neither the change nor its record in memory
    let d = scratch("role-batch-fail");
    super::set_boot_id_for_test(&d, BOOT_A);
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    s.fail_syncs();
    let r = change_role(&s, ConsoleRole::ReadOnly);
    assert!(matches!(
        r,
        Err(super::TxnError::Store(
            nv_stx_auth::local::StoreError::OutcomeUnknown
        ))
    ));
    assert_eq!(s.admin_role(principal).unwrap(), Some(ConsoleRole::Admin));
    assert_eq!(role_records(&s), 0);
    // the next batch is refused before its first write: nothing is appended
    let written = len(&d);
    assert!(matches!(
        change_role(&s, ConsoleRole::ReadOnly),
        Err(super::TxnError::Store(
            nv_stx_auth::local::StoreError::Unavailable
        ))
    ));
    assert_eq!(len(&d), written);
    drop(s);
    // after a reopen the possibly-durable batch is all or nothing: the role set exactly when its record is there (a
    // reopen in another boot: a same-boot one is refused, see the poison tests below)
    super::set_boot_id_for_test(&d, BOOT_B);
    let s = ConsoleStore::open(&d).unwrap();
    let changed = s.admin_role(principal).unwrap() == Some(ConsoleRole::ReadOnly);
    assert_eq!(usize::from(changed), role_records(&s));
    let _ = std::fs::remove_dir_all(&d);
}

/// Old journals (nv-stx3's condition 3): a v1 JSON `0xC00C` `con.admin.role_changed` record, as T3's interim wrote it,
/// still opens and is read as legacy; a new role change writes a chained C1 record and never another v1 record.
#[test]
fn a_legacy_v1_role_change_record_still_opens_and_new_changes_write_c1_only() {
    let d = scratch("role-legacy");
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    let legacy = super::enrollment::AuditRecord {
        kind: "con.admin.role_changed".into(),
        at_unix_ms: 1,
        principal: Some(admin().principal_id.to_text()),
        grant: None,
        device_authorization: None,
        node_id: None,
        outcome: "none->console.read-only".into(),
        target_principal: Some(id(9, PrincipalId::from_bytes).to_text()),
        action: Some(25),
    };
    s.append_raw(
        super::REC_AUDIT,
        super::PAYLOAD_V1,
        serde_json::to_vec(&legacy).unwrap(),
    );
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(s.read(|e| e.audit.clone()).unwrap(), vec![legacy.clone()]);
    assert_eq!(role_records(&s), 0);
    change_role(&s, ConsoleRole::ReadOnly).unwrap().unwrap();
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    // still exactly the planted v1 record: the change wrote none
    assert_eq!(s.read(|e| e.audit.clone()).unwrap(), vec![legacy]);
    let v = s.read(c1_view).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!((v[0].index, v[0].kind), (1, "con.admin.role_changed"));
    assert_eq!(
        s.admin_role(admin().principal_id).unwrap(),
        Some(ConsoleRole::ReadOnly)
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Every reader and writer of a refused store answers `Unavailable`: the request ID lookup's read, the plain read,
/// the role gate's reads, the sign-in's credential lookup and a write.
fn assert_refused(s: &Arc<ConsoleStore>) {
    use nv_stx_auth::local::StoreError::Unavailable;
    let principal = admin().principal_id;
    assert!(s.refused());
    assert!(matches!(s.read_settled(|e| e.c1.len()), Err(Unavailable)));
    assert!(matches!(s.read(|e| e.c1.len()), Err(Unavailable)));
    assert!(matches!(s.admin_role(principal), Err(Unavailable)));
    assert!(matches!(s.admin_must_change(principal), Err(Unavailable)));
    assert!(matches!(s.active_admin(principal), Err(Unavailable)));
    assert!(matches!(
        Accounts(Arc::clone(s)).lookup(identity().realm, &LoginName::new("root-admin").unwrap()),
        Err(Unavailable)
    ));
    assert!(matches!(
        change_role(s, ConsoleRole::ReadOnly),
        Err(super::TxnError::Store(Unavailable))
    ));
}

/// The XO's boot-scoped poison marker (M2 raised to HIGH, 9 November 2026). A batch whose `fdatasync` failed may sit
/// in this boot's page cache and not on the disk, so a same-boot reopen would replay a record a power loss drops.
///
/// - (a) DENY: a failed sync writes `POISONED` (0600, the boot's ID), and a reopen in the same boot is refused:
///   nothing replayed, every read and write `Unavailable`, the journal untouched and the marker kept.
/// - (b) ALLOW: a reopen in another boot replays the batch (its record and its role) and removes the marker.
/// - (c) ALLOW: a store that never failed has no marker and opens as before.
/// - (d) DENY, fail closed: a garbled marker, a marker that is not a regular file, or a running boot ID that is not a
///   boot ID is refused like a same-boot one.
#[test]
fn a_failed_sync_poisons_the_store_for_this_boot_and_a_reboot_replays_it() {
    use std::os::unix::fs::PermissionsExt;
    let marker = |d: &std::path::Path| d.join(super::POISON_FILE);

    // (c) a clean store: no marker, an ordinary open
    let d = scratch("poison-clean");
    super::set_boot_id_for_test(&d, BOOT_A);
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    change_role(&s, ConsoleRole::ReadOnly).unwrap().unwrap();
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    assert!(!marker(&d).exists());
    assert!(!s.refused());
    assert_eq!(role_records(&s), 1);
    drop(s);
    let _ = std::fs::remove_dir_all(&d);

    // (a) the failed sync, then a same-boot reopen
    let d = scratch("poison-same-boot");
    super::set_boot_id_for_test(&d, BOOT_A);
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    s.fail_syncs();
    assert!(matches!(
        change_role(&s, ConsoleRole::ReadOnly),
        Err(super::TxnError::Store(
            nv_stx_auth::local::StoreError::OutcomeUnknown
        ))
    ));
    assert_eq!(
        std::fs::read_to_string(marker(&d)).unwrap(),
        format!("{BOOT_A}\n")
    );
    assert_eq!(
        std::fs::metadata(marker(&d)).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(s);
    let journal = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(s.identity(), identity(), "the identity is still served");
    assert_refused(&s);
    drop(s);
    assert_eq!(
        std::fs::read(d.join(JOURNAL_FILE)).unwrap(),
        journal,
        "a refused store writes nothing"
    );
    assert!(marker(&d).exists(), "the marker stays until a reboot");

    // (b) the next boot: replayed from the journal, the marker removed
    super::set_boot_id_for_test(&d, BOOT_B);
    let s = ConsoleStore::open(&d).unwrap();
    assert!(!s.refused());
    assert_eq!(role_records(&s), 1, "the batch's record is replayed");
    assert_eq!(
        s.admin_role(admin().principal_id).unwrap(),
        Some(ConsoleRole::ReadOnly)
    );
    assert!(
        !marker(&d).exists(),
        "the marker is removed after the replay"
    );
    // and the store writes again
    change_role(&s, ConsoleRole::Admin).unwrap().unwrap();
    drop(s);
    let _ = std::fs::remove_dir_all(&d);

    // (d) fail closed
    let well_formed = format!("{BOOT_A}\n");
    for (tag, plant, running) in [
        ("garbled", "not a boot id\n", BOOT_B),
        ("short", "0a0a0a0a-1111-4111-8111\n", BOOT_B),
        ("empty", "", BOOT_B),
        ("upper", "0A0A0A0A-1111-4111-8111-0A0A0A0A0A0A\n", BOOT_B),
        ("bad-running", well_formed.as_str(), "garbage"),
    ] {
        let d = scratch(&format!("poison-{tag}"));
        super::set_boot_id_for_test(&d, running);
        drop(ConsoleStore::create(&d, identity(), admin()).unwrap());
        std::fs::write(marker(&d), plant).unwrap();
        let s = ConsoleStore::open(&d).unwrap();
        assert_refused(&s);
        drop(s);
        assert!(marker(&d).exists(), "{tag}");
        let _ = std::fs::remove_dir_all(&d);
    }
    // a marker that is not a regular file (here a directory) is refused too
    let d = scratch("poison-not-a-file");
    super::set_boot_id_for_test(&d, BOOT_B);
    drop(ConsoleStore::create(&d, identity(), admin()).unwrap());
    std::fs::create_dir(marker(&d)).unwrap();
    assert_refused(&ConsoleStore::open(&d).unwrap());
    let _ = std::fs::remove_dir_all(&d);
}

/// The 16 bytes of a boot ID's text, decoded here (not through the store's own conversion).
fn boot_bytes(text: &str) -> Vec<u8> {
    let digits: String = text.chars().filter(|c| *c != '-').collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

/// The `con.store.recovered` records of `s`.
fn recoveries(s: &ConsoleStore) -> Vec<C1View> {
    s.read(c1_view)
        .unwrap()
        .into_iter()
        .filter(|v| v.kind == "con.store.recovered")
        .collect()
}

/// The ninth kind, `con.store.recovered` 0x000B001F (nv-stx3's approval, 9 November 2026), both halves:
///
/// - ALLOW: the first open in another boot after a poisoned batch replays it, writes exactly one recovery record as
///   the next C1 record (actor system, action 70, details the marker's boot, this boot and the last C1 index
///   replayed), and only then removes the marker; a later open writes none.
/// - DENY: with that record's batch failing (the sync failure injected before the open), the marker stays, rewritten
///   with this boot's ID, no recovery record is in memory, the store writes nothing more, and the next open in the same
///   boot is refused.
#[test]
fn a_reboot_after_a_poisoned_batch_records_one_recovery_before_the_marker_goes() {
    use nv_stx_telemetry::audit::proto::{actor::Actor, audit_details::Details};
    let marker = |d: &std::path::Path| d.join(super::POISON_FILE);
    // a store with one C1 record, then a role change whose fdatasync fails (its batch is on the disk after all)
    let poisoned = |tag: &str| {
        let d = scratch(tag);
        super::set_boot_id_for_test(&d, BOOT_A);
        let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
        write_c1(&s, 9);
        s.fail_syncs();
        assert!(matches!(
            change_role(&s, ConsoleRole::ReadOnly),
            Err(super::TxnError::Store(
                nv_stx_auth::local::StoreError::OutcomeUnknown
            ))
        ));
        drop(s);
        assert!(marker(&d).exists());
        d
    };

    // ALLOW
    let d = poisoned("recover");
    super::set_boot_id_for_test(&d, BOOT_B);
    let s = ConsoleStore::open(&d).unwrap();
    assert!(!s.refused());
    let r = recoveries(&s);
    assert_eq!(r.len(), 1, "{r:?}");
    let chain = s.read(|e| e.c1.clone()).unwrap();
    // the session record (1) and the faulted change's record (2) were replayed; the recovery is the next one
    assert_eq!(chain.len(), 3);
    assert_eq!(r[0].index, 3);
    assert_eq!(chain[2].prev, chain[1].digest());
    assert_eq!(r[0].action, 70);
    assert!(matches!(
        r[0].event.actor.as_ref().and_then(|a| a.actor.as_ref()),
        Some(Actor::System(_))
    ));
    match r[0].event.details.as_ref().and_then(|x| x.details.as_ref()) {
        Some(Details::ConStoreRecovered(x)) => {
            assert_eq!(x.poisoned_boot_id, boot_bytes(BOOT_A));
            assert_eq!(x.current_boot_id, boot_bytes(BOOT_B));
            assert_eq!(x.chain_index, 2);
        }
        other => panic!("{other:?}"),
    }
    assert!(
        !marker(&d).exists(),
        "the marker goes once the record is durable"
    );
    // the store writes again, and a later open (no marker) records no second recovery
    change_role(&s, ConsoleRole::Admin).unwrap().unwrap();
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(recoveries(&s).len(), 1);
    assert_eq!(
        s.admin_role(admin().principal_id).unwrap(),
        Some(ConsoleRole::Admin)
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&d);

    // DENY: the recovery's own batch fails
    let d = poisoned("recover-fail");
    super::set_boot_id_for_test(&d, BOOT_B);
    super::fail_syncs_at_open_for_test(&d);
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(
        std::fs::read_to_string(marker(&d)).unwrap(),
        format!("{BOOT_B}\n"),
        "the marker stays, now naming this boot"
    );
    assert!(recoveries(&s).is_empty(), "no recovery in memory");
    let written = std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len();
    assert!(matches!(
        change_role(&s, ConsoleRole::Admin),
        Err(super::TxnError::Store(
            nv_stx_auth::local::StoreError::Unavailable
        ))
    ));
    assert_eq!(
        std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len(),
        written,
        "the broken store appends nothing"
    );
    drop(s);
    // the next open in the same boot is refused
    assert_refused(&ConsoleStore::open(&d).unwrap());
    assert!(marker(&d).exists());
    let _ = std::fs::remove_dir_all(&d);
}
