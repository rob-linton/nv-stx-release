//! (S4.21 cluster logout; the SEAM-03 co-owner nv-stx5's conditions of 16 November 2026) The `ClusterSessionRevoke`
//! gate: its table written out by hand (family codes as literals, never derived from the gate's own table), one ALLOW
//! (the index and session reads, then the one compare-and-set Active -> Revoked (Logout) of the row read) and one DENY
//! per way out of the ruled set: an insert, a plain put, a stale revision, another state or reason, a changed field
//! (field 24 `commit_id` included), a write with no read, a `0x29` write, a `0x04` or `0x25` read, a range read, a
//! delete, a widened key, a marker, the unchecked operations, and a namespace scope building the keys.

use super::*;
use crate::authority::{
    ClusterSessionKey, CredentialHashIndexKey, LocalCredentialKey, PrincipalKey, Versioned,
};
use crate::key::{AdminScope, KeyBuf};
use crate::records::cluster_session::{
    ClusterSessionRecord, CredentialHashIndexRecord, PrincipalRecord, STATE_EXPIRED,
};
use crate::records::local_account::LocalCredentialBody;
use nv_stx_types::id::{CommitId, CredentialId, PrincipalId};

const HASH: [u8; 32] = [0x5A; 32];
const T0: u64 = 1_800_000_000_000;

fn revoke_scope() -> MetadataScope {
    MetadataScope::for_test_cluster_session_revoke(
        deadline(),
        CommitId::from_bytes([0xC2; 16]).unwrap(),
    )
}
fn session_key(s: &MetadataScope) -> Vec<u8> {
    ClusterSessionKey {
        session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn index_key(s: &MetadataScope) -> Vec<u8> {
    CredentialHashIndexKey {
        credential_kind: 1,
        token_hash: HASH,
    }
    .encode(s)
    .unwrap()
}
fn index_row() -> CredentialHashIndexRecord {
    CredentialHashIndexRecord {
        credential_kind: 1,
        token_hash: HASH.to_vec(),
        credential_id: vec![0x28; 16],
        principal_id: vec![0x04; 16],
    }
}
/// A whole, valid Active session row, as the issue writes it (its own commit identity in field 24).
fn active() -> ClusterSessionRecord {
    ClusterSessionRecord {
        session_id: vec![0x28; 16],
        principal_id: vec![0x04; 16],
        home_tenant_id: vec![0x0E; 16],
        cluster_id: vec![0x09; 16],
        realm_id: vec![0x71; 16],
        aal: 1,
        factors: 1,
        auth_time_ms: T0,
        principal_state_generation: 3,
        access_hash: HASH.to_vec(),
        access_expires_at_ms: T0 + 3_600_000,
        idle_expires_at_ms: T0 + 3_600_000,
        absolute_expires_at_ms: T0 + 3_600_000,
        state: 1,
        commit_id: vec![0xC1; 16],
        ..ClusterSessionRecord::default()
    }
}
fn with(state: u32, reason: u32) -> ClusterSessionRecord {
    ClusterSessionRecord {
        state,
        revoke_reason: reason,
        ..active()
    }
}
fn seen(r: ClusterSessionRecord, revision: u64) -> Versioned<ClusterSessionRecord> {
    Versioned {
        record: r,
        revision,
    }
}

/// The table: a point get of administrative 0x29, a point get and a write of administrative 0x28, nothing else, in no
/// other domain; no range read, no delete.
#[test]
fn s421_revoke_table_is_the_ruled_set() {
    const REVOKE: &[(u8, FamilyOp)] = &[(0x28, Get), (0x28, Put), (0x29, Get)];
    let purpose = ScopePurpose::ClusterSessionRevoke;
    assert!(restricts(purpose));
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = domain == DomainClass::Administrative && REVOKE.contains(&(family, op));
                assert_eq!(
                    family_admitted(purpose, domain, family, op),
                    want,
                    "{domain:?} family {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, REVOKE.len());
}

/// ALLOW: the index's and the session's exact reads, then the one compare-and-set of the row read Active at revision
/// 7, written Revoked (Logout) at 7, every other field unchanged (field 24 stays the issue's). The keys are the read
/// scope's bytes.
#[test]
fn s421_revoke_admits_the_two_reads_and_the_one_logout_cas() {
    let s = revoke_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let (ses, idx) = (session_key(&s), index_key(&s));
    g.get::<CredentialHashIndexRecord>(&idx).unwrap();
    g.get::<ClusterSessionRecord>(&ses).unwrap();
    g.read(&ses, Some(&seen(active(), 7)));
    g.put(&ses, &with(2, 1), Some(Some(7))).unwrap();
    let read = MetadataScope::for_test_cluster_session_read(deadline());
    assert_eq!(ses, session_key(&read));
    assert_eq!(idx, index_key(&read));
}

/// DENY: every write of 0x28 that is not exactly the logout CAS of the row read, and every write with no read first.
#[test]
fn s421_revoke_refuses_every_other_session_write() {
    let s = revoke_scope();
    let ses = session_key(&s);
    let mut g = ScopeGate::new(&s).unwrap();
    g.read(&ses, Some(&seen(active(), 7)));
    let mut new_commit = with(2, 1);
    new_commit.commit_id = vec![0xC2; 16];
    let mut later = with(2, 1);
    later.absolute_expires_at_ms = T0 + 7_200_000;
    let mut other_hash = with(2, 1);
    other_hash.access_hash = vec![0x5B; 32];
    for (v, expected, what) in [
        (with(2, 1), Some(None), "an insert"),
        (with(2, 1), None, "a plain put"),
        (with(2, 1), Some(Some(8)), "a stale revision"),
        (with(2, 2), Some(Some(7)), "reason Administrative"),
        (with(2, 3), Some(Some(7)), "reason RefreshReuse"),
        (with(STATE_EXPIRED, 0), Some(Some(7)), "Active -> Expired"),
        (active(), Some(Some(7)), "an Active overwrite"),
        (new_commit, Some(Some(7)), "field 24 rewritten"),
        (later, Some(Some(7)), "a deadline moved"),
        (other_hash, Some(Some(7)), "the access hash changed"),
    ] {
        scope_violation(g.put(&ses, &v, expected), what);
    }
    // a row already revoked (another reason or Logout) or expired is never written again, nor its reason replaced
    for base in [with(2, 2), with(2, 1), with(STATE_EXPIRED, 0)] {
        let mut g = ScopeGate::new(&s).unwrap();
        g.read(&ses, Some(&seen(base.clone(), 9)));
        scope_violation(g.put(&ses, &with(2, 1), Some(Some(9))), "a non-Active base");
    }
    // no read first, an absent row read, and a read of another key
    let mut unread = ScopeGate::new(&s).unwrap();
    scope_violation(unread.put(&ses, &with(2, 1), Some(Some(7))), "no read");
    let mut absent = ScopeGate::new(&s).unwrap();
    absent.read::<ClusterSessionRecord>(&ses, None);
    scope_violation(
        absent.put(&ses, &with(2, 1), Some(Some(7))),
        "an absent row",
    );
    let other = ClusterSessionKey {
        session_id: CredentialId::from_bytes([0x29; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    let mut elsewhere = ScopeGate::new(&s).unwrap();
    elsewhere.read(&other, Some(&seen(active(), 7)));
    scope_violation(
        elsewhere.put(&ses, &with(2, 1), Some(Some(7))),
        "another key's read",
    );
}

/// DENY: a 0x29 write (insert, plain put, CAS), a 0x04 or 0x25 read, every range read, both deletes, a 0x29 key of
/// another kind or under a tenant, a 0x28 key under a tenant, a marker even after an admitted write, the unchecked
/// operations.
#[test]
fn s421_revoke_refuses_everything_else() {
    let s = revoke_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let (ses, idx) = (session_key(&s), index_key(&s));
    for (e, what) in [
        (Some(None), "a 0x29 insert"),
        (None, "a plain 0x29 put"),
        (Some(Some(3)), "a 0x29 compare-and-set"),
    ] {
        scope_violation(g.put(&idx, &index_row(), e), what);
    }
    let issue = MetadataScope::for_test_cluster_session_issue(
        deadline(),
        CommitId::from_bytes([0xC1; 16]).unwrap(),
    );
    let principal = PrincipalKey {
        home: Some(tenant()),
        principal: PrincipalId::from_bytes([0x04; 16]).unwrap(),
    }
    .encode(&issue)
    .unwrap();
    let credential = LocalCredentialKey {
        home: Some(tenant()),
        principal: PrincipalId::from_bytes([0x04; 16]).unwrap(),
        credential: CredentialId::from_bytes([0x25; 16]).unwrap(),
    }
    .encode(&issue)
    .unwrap();
    scope_violation(g.get::<PrincipalRecord>(&principal), "a 0x04 read");
    scope_violation(g.get::<LocalCredentialBody>(&credential), "a 0x25 read");
    for (r, what) in [
        (g.scan_of::<ClusterSessionRecord>(), "a 0x28 range read"),
        (
            g.scan_of::<CredentialHashIndexRecord>(),
            "a 0x29 range read",
        ),
        (g.scan_of::<PrincipalRecord>(), "a 0x04 range read"),
    ] {
        scope_violation(r, what);
    }
    scope_violation(g.delete::<ClusterSessionRecord>(&ses), "a 0x28 delete");
    scope_violation(g.delete::<CredentialHashIndexRecord>(&idx), "a 0x29 delete");
    let mut kind2 = idx.clone();
    kind2[4] = 2;
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&kind2),
        "a 0x29 key of kind 2",
    );
    let mut tenant_idx = KeyBuf::administrative(AdminScope::Tenant([1; 16]), 0x29).unwrap();
    tenant_idx.u8(1).digest_sha256(&HASH);
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&tenant_idx.finish().unwrap()),
        "a tenant-scope 0x29 key",
    );
    let mut tenant_ses = KeyBuf::administrative(AdminScope::Tenant([1; 16]), 0x28).unwrap();
    tenant_ses.id(&[0x28; 16]).unwrap();
    scope_violation(
        g.get::<ClusterSessionRecord>(&tenant_ses.finish().unwrap()),
        "a tenant-scope 0x28 key",
    );
    let mut longer = ses.clone();
    longer.push(0);
    scope_violation(g.get::<ClusterSessionRecord>(&longer), "a widened 0x28 key");
    // the marker stays refused once the admitted CAS was queued: the commit is self-marked
    g.read(&ses, Some(&seen(active(), 7)));
    g.put(&ses, &with(2, 1), Some(Some(7))).unwrap();
    scope_violation(g.marker(&standalone()), "a marker after a write");
    scope_violation(g.unchecked(), "an unchecked op");
    scope_violation(refuse_grant_scope(&s), "a snapshot or resolve");
}

/// The key builders. ALLOW: the revoke scope builds the 0x28 and 0x29 keys (above). DENY: it builds no 0x04 or 0x25 key
/// (its only rows are the session and its index), and a namespace scope of the purpose (no kernel grant) builds none.
#[test]
fn s421_revoke_key_builders_follow_the_purpose() {
    let s = revoke_scope();
    scope_violation(
        PrincipalKey {
            home: None,
            principal: PrincipalId::from_bytes([0x04; 16]).unwrap(),
        }
        .encode(&s)
        .map(drop),
        "a 0x04 key under the revoke scope",
    );
    scope_violation(
        LocalCredentialKey {
            home: None,
            principal: PrincipalId::from_bytes([0x04; 16]).unwrap(),
            credential: CredentialId::from_bytes([0x25; 16]).unwrap(),
        }
        .encode(&s)
        .map(drop),
        "a 0x25 key under the revoke scope",
    );
    let ns = scope(ScopePurpose::ClusterSessionRevoke, 2);
    scope_violation(
        ClusterSessionKey {
            session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
        }
        .encode(&ns)
        .map(drop),
        "a 0x28 key under a namespace scope",
    );
    scope_violation(
        CredentialHashIndexKey {
            credential_kind: 1,
            token_hash: HASH,
        }
        .encode(&ns)
        .map(drop),
        "a 0x29 key under a namespace scope",
    );
    // the gate too: a namespace scope of the purpose is refused the system scope's exact keys, read or written
    let mut g = ScopeGate::new(&ns).unwrap();
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&index_key(&s)),
        "a 0x29 read under a namespace scope",
    );
    scope_violation(
        g.get::<ClusterSessionRecord>(&session_key(&s)),
        "a 0x28 read under a namespace scope",
    );
    g.read(&session_key(&s), Some(&seen(active(), 7)));
    scope_violation(
        g.put(&session_key(&s), &with(2, 1), Some(Some(7))),
        "a logout compare-and-set under a namespace scope",
    );
}
