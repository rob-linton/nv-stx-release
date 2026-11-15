#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::super::publication::{decode_body, encode_body};
use super::*;

const T0: u64 = 1_800_000_000_000;
const HASH: [u8; 32] = [0xA5; 32];
const SID: [u8; 16] = [0x51; 16];
const TENANT: [u8; 16] = [0x61; 16];
const COMMIT: [u8; 16] = [0x3C; 16];

fn session() -> ClusterSessionRecord {
    ClusterSessionRecord {
        session_id: SID.to_vec(),
        principal_id: vec![0xA1; 16],
        home_tenant_id: TENANT.to_vec(),
        cluster_id: vec![0x09; 16],
        realm_id: vec![0x71; 16],
        provider_instance_id: vec![],
        provider_generation: 0,
        aal: 1,
        factors: 1,
        auth_time_ms: T0,
        principal_state_generation: 3,
        access_hash: HASH.to_vec(),
        access_expires_at_ms: T0 + 15 * 60_000,
        refresh_hash: vec![0xB6; 32],
        refresh_seq: 0,
        prior_refresh: vec![],
        idle_expires_at_ms: T0 + 60 * 60_000,
        absolute_expires_at_ms: T0 + 12 * 3_600_000,
        state: STATE_ACTIVE,
        revoke_reason: 0,
        restriction: 0,
        mapped_groups: vec![MappedGroup {
            group_id: vec![0x47; 16],
            expires_at_ms: T0 + 3_600_000,
        }],
        commit_id: COMMIT.to_vec(),
    }
}

fn commit(b: [u8; 16]) -> CommitId {
    CommitId::from_bytes(b).unwrap()
}

fn index() -> CredentialHashIndexRecord {
    CredentialHashIndexRecord {
        credential_kind: u32::from(KIND_ACCESS_TOKEN),
        token_hash: HASH.to_vec(),
        credential_id: SID.to_vec(),
        principal_id: vec![0xA1; 16],
    }
}

fn principal() -> PrincipalRecord {
    PrincipalRecord {
        principal_id: vec![0xA1; 16],
        kind: 1,
        home_tenant_id: TENANT.to_vec(),
        state: PRINCIPAL_ACTIVE,
        state_generation: 3,
    }
}

/// ALLOW: the three bodies round-trip through the §3.5 codec, and a consistent chain passes the owner check.
#[test]
fn the_bodies_round_trip_and_a_consistent_chain_passes() {
    let b = encode_body(&session()).unwrap();
    assert_eq!(decode_body::<ClusterSessionRecord>(&b).unwrap(), session());
    let b = encode_body(&index()).unwrap();
    assert_eq!(
        decode_body::<CredentialHashIndexRecord>(&b).unwrap(),
        index()
    );
    let b = encode_body(&principal()).unwrap();
    assert_eq!(decode_body::<PrincipalRecord>(&b).unwrap(), principal());
    assert_eq!(
        check_session_chain(
            KIND_ACCESS_TOKEN,
            &HASH,
            &index(),
            &SID,
            &session(),
            Some(&TENANT),
            &principal()
        ),
        Ok(())
    );
    // a system-home principal: empty home on both rows, read under the system scope
    let (mut s, mut p) = (session(), principal());
    s.home_tenant_id.clear();
    p.home_tenant_id.clear();
    assert_eq!(
        check_session_chain(KIND_ACCESS_TOKEN, &HASH, &index(), &SID, &s, None, &p),
        Ok(())
    );
}

/// DENY (nv-stx5's ruling): a session naming no cluster, carrying a restriction, holding 9 prior refresh hashes, in an
/// unknown state, with a revoke reason on a live session, or with deadlines out of order or over 24 h is malformed.
#[test]
fn a_malformed_session_is_refused() {
    let edits: [fn(&mut ClusterSessionRecord); 14] = [
        |r| r.cluster_id = vec![0; 16],
        |r| r.restriction = 1,
        |r| r.prior_refresh = vec![vec![1; 32]; 9],
        |r| r.prior_refresh = vec![vec![1; 31]],
        |r| r.state = 4,
        |r| r.state = 0,
        |r| r.revoke_reason = 2,
        |r| {
            r.state = STATE_REVOKED;
            r.revoke_reason = 0;
        },
        |r| r.access_hash = vec![1; 31],
        |r| r.absolute_expires_at_ms = T0 + 24 * 3_600_000 + 1,
        |r| r.idle_expires_at_ms = r.absolute_expires_at_ms + 1,
        |r| r.access_expires_at_ms = T0,
        |r| r.provider_generation = 1,
        |r| r.principal_state_generation = 0,
    ];
    for (i, f) in edits.iter().enumerate() {
        let mut r = session();
        f(&mut r);
        assert!(encode_body(&r).is_err(), "edit {i}");
    }
    // PRESERVE: exactly 8 prior hashes, a revoked session with its reason, and the 24 h bound itself
    let mut r = session();
    r.prior_refresh = vec![vec![1; 32]; 8];
    r.state = STATE_REVOKED;
    r.revoke_reason = 2;
    r.absolute_expires_at_ms = T0 + 24 * 3_600_000;
    assert!(encode_body(&r).is_ok());
    // R4: an unknown field appended (25, after commit_id's 24) is refused, never stripped
    let mut extra = encode_body(&session()).unwrap();
    extra.extend_from_slice(&[0xC8, 0x01, 0x01]);
    assert!(decode_body::<ClusterSessionRecord>(&extra).is_err());
}

/// nv-stx5's ruling (b), field 24. ALLOW: a row naming its 16-byte CommitId round-trips and records exactly that commit.
/// DENY: a commit identity that is all zero, 15 or 17 bytes is malformed (refused on write and on read); another
/// CommitId is not recorded. PRESERVE: a row from before the field (no tag 24 on the wire) decodes and checks, as "no
/// commit identity", and never matches a reconcile.
#[test]
fn the_session_commit_identity_is_a_valid_commit_id_or_none() {
    let s = session();
    let b = encode_body(&s).unwrap();
    assert_eq!(decode_body::<ClusterSessionRecord>(&b).unwrap(), s);
    assert!(s.records_commit(&commit(COMMIT)));
    assert!(!s.records_commit(&commit([0x3D; 16])));

    for bad_id in [vec![0; 16], vec![0x3C; 15], vec![0x3C; 17]] {
        let mut r = session();
        r.commit_id = bad_id.clone();
        assert!(encode_body(&r).is_err(), "len {}", bad_id.len());
        // the same body arriving from the store (encoded behind the check's back) is refused on read too
        let raw = prost::Message::encode_to_vec(&r);
        assert!(decode_body::<ClusterSessionRecord>(&raw).is_err());
    }

    let mut old = session();
    old.commit_id.clear();
    let b = encode_body(&old).unwrap();
    // an empty field puts no tag 24 on the wire: the bytes are exactly a pre-field row's (key 0xC2 0x01, length, 16 B)
    assert_eq!(b.len() + 19, encode_body(&session()).unwrap().len());
    assert!(
        encode_body(&session())
            .unwrap()
            .ends_with(&[[0xC2, 0x01, 0x10].as_slice(), COMMIT.as_slice()].concat())
    );
    let got = decode_body::<ClusterSessionRecord>(&b).unwrap();
    assert!(got.commit_id.is_empty());
    assert!(!got.records_commit(&commit(COMMIT)));
}

/// DENY: an index of another kind or a short hash, and a principal of an unknown kind, an unknown state (0, 4) or state
/// generation 0, are malformed. PRESERVE: the three SEAM-14 §3.3 states (Active, Suspended, Deleted) are well formed.
#[test]
fn a_malformed_index_or_principal_is_refused() {
    let mut i = index();
    i.credential_kind = 2;
    assert!(encode_body(&i).is_err());
    let mut i = index();
    i.token_hash = vec![1; 16];
    assert!(encode_body(&i).is_err());
    for f in [
        (|p: &mut PrincipalRecord| p.kind = 7) as fn(&mut PrincipalRecord),
        |p| p.state = 0,
        |p| p.state = 4,
        |p| p.state_generation = 0,
        |p| p.home_tenant_id = vec![1; 15],
    ] {
        let mut p = principal();
        f(&mut p);
        assert!(encode_body(&p).is_err());
    }
    for state in [PRINCIPAL_ACTIVE, PRINCIPAL_SUSPENDED, PRINCIPAL_DELETED] {
        let mut p = principal();
        p.state = state;
        assert!(encode_body(&p).is_ok(), "state {state}");
    }
    // R4: the reserved principal.v1 fields (6..=10) are unknown to this v1 reader and refused, never stripped
    let mut extra = encode_body(&principal()).unwrap();
    extra.extend_from_slice(&[0x32, 0x01, 0x61]);
    assert!(decode_body::<PrincipalRecord>(&extra).is_err());
}

/// DENY (nv-stx5's conditions 1 and 4): each break in the chain is a mismatch: an index of another hash or kind, a
/// session row under another key, with another access hash or principal, a principal read under another home, of
/// another ID, or disabled. The home scope is never trusted from the session value alone.
#[test]
fn every_break_in_the_chain_is_a_mismatch() {
    let ck =
        |kind,
         hash: &[u8; 32],
         i: &CredentialHashIndexRecord,
         key: &[u8; 16],
         s: &ClusterSessionRecord,
         home: Option<&[u8; 16]>,
         p: &PrincipalRecord| { check_session_chain(kind, hash, i, key, s, home, p) };
    let (i, s, p) = (index(), session(), principal());
    assert_eq!(
        ck(2, &HASH, &i, &SID, &s, Some(&TENANT), &p),
        Err(ChainMismatch::Index)
    );
    assert_eq!(
        ck(1, &[0xA6; 32], &i, &SID, &s, Some(&TENANT), &p),
        Err(ChainMismatch::Index)
    );
    assert_eq!(
        ck(1, &HASH, &i, &[0x52; 16], &s, Some(&TENANT), &p),
        Err(ChainMismatch::Session)
    );
    let mut s2 = session();
    s2.access_hash = vec![0xA6; 32];
    assert_eq!(
        ck(1, &HASH, &i, &SID, &s2, Some(&TENANT), &p),
        Err(ChainMismatch::Session)
    );
    let mut s2 = session();
    s2.principal_id = vec![0xA2; 16];
    assert_eq!(
        ck(1, &HASH, &i, &SID, &s2, Some(&TENANT), &p),
        Err(ChainMismatch::Session)
    );
    // the principal read under another tenant than the session names
    assert_eq!(
        ck(1, &HASH, &i, &SID, &s, Some(&[0x62; 16]), &p),
        Err(ChainMismatch::Principal)
    );
    // a session claiming the system home while its principal lives under a tenant
    let mut s2 = session();
    s2.home_tenant_id.clear();
    assert_eq!(
        ck(1, &HASH, &i, &SID, &s2, None, &p),
        Err(ChainMismatch::Principal)
    );
    let mut p2 = principal();
    p2.principal_id = vec![0xA2; 16];
    assert_eq!(
        ck(1, &HASH, &i, &SID, &s, Some(&TENANT), &p2),
        Err(ChainMismatch::Principal)
    );
    // nv-stx7's SEAM-14 ruling: a Suspended or Deleted principal, and an Active one at another state generation than
    // the session was issued at (suspended and reactivated since), end the session
    for state in [PRINCIPAL_SUSPENDED, PRINCIPAL_DELETED] {
        let mut p2 = principal();
        p2.state = state;
        assert_eq!(
            ck(1, &HASH, &i, &SID, &s, Some(&TENANT), &p2),
            Err(ChainMismatch::Principal),
            "state {state}"
        );
    }
    let mut p2 = principal();
    p2.state_generation = 5;
    assert_eq!(
        ck(1, &HASH, &i, &SID, &s, Some(&TENANT), &p2),
        Err(ChainMismatch::Principal)
    );
    // PRESERVE: Active at the issue generation passes
    assert_eq!(ck(1, &HASH, &i, &SID, &s, Some(&TENANT), &p), Ok(()));
}
