use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_auth::local::{
    CredentialState, LocalCredentialStore, LoginName, PasswordPolicy, PhcString, Recorded,
    SecretBytes,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ConsoleId, CredentialId, PrincipalId, RealmId};

use super::{
    Accounts, Admin, ConsoleRole, ConsoleStore, ConsoleStoreError, Identity, JOURNAL_FILE,
    ROLE_PDK, decode_admin, encode_admin,
};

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
