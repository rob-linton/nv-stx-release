//! S85 (nv-stx5's SEAM-03 owner ruling of 19 November 2026, conditions 3 and 4): `get_state` and
//! `compare_exchange_state` over the in-memory double running the real `ScopeGate` (never integration evidence,
//! INV-MD-46). ALLOW: a get/compare-exchange round trip with versions 1, 2, 3, a stale version and a create on an
//! existing key answered as mismatches with the current version (0 for an absent key), the stored body naming the
//! binding and the call's CommitId; get is one read-only transaction and the exchange one pessimistic one. DENY, each
//! with nothing written: another binding's key and another namespace's key are not reachable, and a row stored at the
//! binding's own key that names another binding or is stamped for another namespace is concealed; a binding that is
//! absent, disabled, pending or in another bucket is concealed for both calls; a scope of another purpose, a value
//! over 61,440 bytes and a key over 256 bytes are refused before any transaction. Settling: an undetermined commit
//! that landed is answered as swapped (the row names this CommitId), one that did not as a mismatch, and a conflict as
//! a mismatch, never re-applied.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::binding_state::{StateCas, compare_exchange_state, get_state, settle};
use nv_stx_metadata::authority::{BindingStateKey, PluginBindingKey, TxnMode};
use nv_stx_metadata::records::binding_state::BindingStateValue;
use nv_stx_metadata::records::plugin_binding::{
    DesiredState, DisableMode, EffectiveState, HookMode, PluginBinding, Subscription,
};
use nv_stx_types::id::BindingId;

const BK: u8 = 0x30;
const B1: [u8; 16] = [0xB1; 16];
const B2: [u8; 16] = [0xB2; 16];

fn binding(b: [u8; 16]) -> BindingId {
    BindingId::from_bytes(b).unwrap()
}

/// The BindingState scope of binding `b` in bucket [`BK`] of namespace `ns` (tenant 1), self-marked by `commit(c)`.
fn sscope(ns: u8, b: [u8; 16], c: u8) -> MetadataScope {
    MetadataScope::for_binding_state(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        bucket(BK),
        binding(b),
        commit(c),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

/// Stores `body` at `key` as CP-019 stores a namespace row, its value header owned by tenant 1 and namespace `owner`.
fn plant<R: Record>(mem: &Mem, key: Vec<u8>, body: &R, owner: u8, revision: u64) {
    let under = key.clone();
    plant_as(mem, key, &under, body, owner, revision);
}

/// [`plant`], the value encoded as for the key `under` (whose namespace is `owner`'s) and stored at `key`: a value
/// stamped for another namespace than its key's, which no CP-019 writer stores.
fn plant_as<R: Record>(mem: &Mem, key: Vec<u8>, under: &[u8], body: &R, owner: u8, revision: u64) {
    let mut bytes = Vec::new();
    body.encode_body(&mut bytes).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [1; 16],
        owner_namespace: [owner; 16],
        record_revision: revision,
        required_caps: body.required_caps(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(under).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &bytes).unwrap());
}

/// Binding `b`'s generation-1 row in bucket `bk` of namespace `ns`, effective `effective`.
fn plant_binding(mem: &Mem, ns: u8, bk: u8, b: [u8; 16], effective: EffectiveState) {
    let (desired, mode) = if effective == EffectiveState::Disabled {
        (DesiredState::Disabled, DisableMode::Cancel as i32)
    } else {
        (DesiredState::Enabled, 0)
    };
    let row = PluginBinding {
        binding_id: b.to_vec(),
        generation: 1,
        bucket_id: vec![bk; 16],
        installation_id: vec![0x42; 16],
        installation_generation: 1,
        release_digest: vec![0xD1; 32],
        schema_digest: vec![0x5C; 32],
        desired_state: desired as i32,
        disable_mode: mode,
        effective_state: effective as i32,
        reason: 0,
        subscriptions: vec![Subscription {
            hook: 1,
            mode: HookMode::Sync as i32,
            required: true,
            deadline_ms: 50,
        }],
        order: 1,
        settings: None,
        created_by: None,
        output: None,
    };
    let key = PluginBindingKey::binding(bucket(bk), binding(b), 1)
        .unwrap()
        .encode(&sscope(ns, b, 1))
        .unwrap();
    plant(mem, key, &row, ns, 1);
}

fn state_key(ns: u8, b: [u8; 16], k: &[u8]) -> Vec<u8> {
    BindingStateKey {
        binding: binding(b),
        binding_key: k.to_vec(),
    }
    .encode(&sscope(ns, b, 1))
    .unwrap()
}

fn get(mem: &Mem, s: &MetadataScope, k: &[u8]) -> Result<Option<(u64, Vec<u8>)>, MdError> {
    block_on(get_state(mem, s, k))
}

fn cas(
    mem: &Mem,
    s: &MetadataScope,
    k: &[u8],
    expected: Option<u64>,
    v: &[u8],
) -> Result<StateCas, MdError> {
    block_on(compare_exchange_state(mem, s, k, expected, v))
}

/// The stored body at `key`, decoded as CP-019 reads it.
fn stored(mem: &Mem, key: &[u8]) -> Option<Versioned<BindingStateValue>> {
    mem.snapshot()
        .get(key)
        .map(|b| crate::authority::decode_record::<BindingStateValue>(key, b).unwrap())
}

/// A store with binding [`B1`] Active in bucket [`BK`] of namespace [`A`].
fn store() -> Mem {
    let mem = Mem::gated();
    plant_binding(&mem, A, BK, B1, EffectiveState::Active);
    mem
}

/// ALLOW: the round trip and the version growth; DENY twin: the stale version, a create on an existing key and a
/// version for an absent key are mismatches carrying the current version, and change nothing.
#[test]
fn s85_get_and_compare_exchange_round_trip_with_versions_1_2_3() {
    let mem = store();
    let s = sscope(A, B1, 0x71);
    assert_eq!(get(&mem, &s, b"counter").unwrap(), None);
    assert_eq!(
        cas(&mem, &s, b"counter", None, b"a").unwrap(),
        StateCas::Swapped(1)
    );
    assert_eq!(get(&mem, &s, b"counter").unwrap(), Some((1, b"a".to_vec())));
    assert_eq!(
        cas(&mem, &s, b"counter", Some(1), b"b").unwrap(),
        StateCas::Swapped(2)
    );
    assert_eq!(
        cas(&mem, &s, b"counter", Some(2), b"c").unwrap(),
        StateCas::Swapped(3)
    );
    assert_eq!(get(&mem, &s, b"counter").unwrap(), Some((3, b"c".to_vec())));
    // DENY: a stale version, a create on the existing key, a version for an absent key
    let before = mem.snapshot();
    assert_eq!(
        cas(&mem, &s, b"counter", Some(2), b"stale").unwrap(),
        StateCas::Mismatch(3)
    );
    assert_eq!(
        cas(&mem, &s, b"counter", None, b"again").unwrap(),
        StateCas::Mismatch(3)
    );
    assert_eq!(
        cas(&mem, &s, b"never-made", Some(1), b"x").unwrap(),
        StateCas::Mismatch(0)
    );
    assert_eq!(mem.snapshot(), before, "a mismatch writes nothing");
    // the stored row, read outside the store's API: the header revision is the version, the body names the binding
    // and the writing call's CommitId
    let row = stored(&mem, &state_key(A, B1, b"counter")).unwrap();
    assert_eq!(row.revision, 3);
    assert_eq!(row.record.binding_id, B1.to_vec());
    assert_eq!(row.record.value, b"c".to_vec());
    assert_eq!(row.record.commit_id, vec![0x71; 16]);
    // the value bound itself is stored
    let big = vec![7u8; 61_440];
    assert_eq!(
        cas(&mem, &s, b"big", None, &big).unwrap(),
        StateCas::Swapped(1)
    );
    assert_eq!(get(&mem, &s, b"big").unwrap(), Some((1, big)));
    // get: read-only (optimistic, no mutation budget); the exchange: pessimistic
    let opened = mem.opened();
    assert!(opened.iter().any(|o| o.mode == TxnMode::Pessimistic));
    assert!(
        opened
            .iter()
            .filter(|o| o.mode == TxnMode::Optimistic)
            .all(|o| o.max_mutations == 0)
    );
}

/// DENY: another binding's key is not reachable (the key is built under the scope's own binding), and a row at the
/// binding's own key whose body names another binding is concealed; another binding's value is never changed.
#[test]
fn s85_another_bindings_state_is_concealed() {
    let mem = store();
    plant_binding(&mem, A, BK, B2, EffectiveState::Active);
    let s1 = sscope(A, B1, 0x71);
    let s2 = sscope(A, B2, 0x72);
    assert_eq!(
        cas(&mem, &s2, b"k", None, b"two").unwrap(),
        StateCas::Swapped(1)
    );
    // B1 names the same key: its own (absent) row, never B2's
    assert_eq!(get(&mem, &s1, b"k").unwrap(), None);
    assert_eq!(
        cas(&mem, &s1, b"k", None, b"one").unwrap(),
        StateCas::Swapped(1)
    );
    assert_eq!(get(&mem, &s2, b"k").unwrap(), Some((1, b"two".to_vec())));
    // a row at B1's key naming B2 (no CP-019 writer stores one) is concealed for both calls
    let forged = BindingStateValue {
        binding_id: B2.to_vec(),
        value: b"forged".to_vec(),
        commit_id: vec![0x72; 16],
    };
    plant(&mem, state_key(A, B1, b"f"), &forged, A, 4);
    let before = mem.snapshot();
    assert_eq!(code(get(&mem, &s1, b"f")), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(
        code(cas(&mem, &s1, b"f", Some(4), b"x")),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before);
}

/// DENY: another namespace's key is not reachable (the key header is the scope's namespace), and a row at the
/// binding's own key stamped for another namespace is concealed.
#[test]
fn s85_another_namespaces_state_is_concealed() {
    let mem = store();
    plant_binding(&mem, B, BK, B1, EffectiveState::Active);
    let in_a = sscope(A, B1, 0x71);
    let in_b = sscope(B, B1, 0x73);
    assert_eq!(
        cas(&mem, &in_b, b"k", None, b"b-side").unwrap(),
        StateCas::Swapped(1)
    );
    assert_eq!(get(&mem, &in_a, b"k").unwrap(), None);
    // a value at namespace A's key whose header names namespace B
    let row = BindingStateValue {
        binding_id: B1.to_vec(),
        value: b"stamped-b".to_vec(),
        commit_id: vec![0x73; 16],
    };
    plant_as(
        &mem,
        state_key(A, B1, b"s"),
        &state_key(B, B1, b"s"),
        &row,
        B,
        1,
    );
    let before = mem.snapshot();
    assert_eq!(code(get(&mem, &in_a, b"s")), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(
        code(cas(&mem, &in_a, b"s", Some(1), b"x")),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        get(&mem, &in_b, b"k").unwrap(),
        Some((1, b"b-side".to_vec()))
    );
}

/// DENY: a binding that is disabled, pending, absent or only in another bucket reaches no state: both calls are
/// concealed (the absent binding's answer) and nothing is written. ALLOW twin: once Active the same key is writable.
#[test]
fn s85_a_binding_that_is_not_active_cannot_read_or_write_state() {
    for (what, plant_it) in [
        ("disabled", Some((BK, EffectiveState::Disabled))),
        ("pending", Some((BK, EffectiveState::Pending))),
        ("absent", None),
        ("another bucket", Some((0x31, EffectiveState::Active))),
    ] {
        let mem = Mem::gated();
        if let Some((bk, e)) = plant_it {
            plant_binding(&mem, A, bk, B1, e);
        }
        // a value stored while it was Active stays unreadable
        plant(
            &mem,
            state_key(A, B1, b"k"),
            &BindingStateValue {
                binding_id: B1.to_vec(),
                value: b"old".to_vec(),
                commit_id: vec![0x70; 16],
            },
            A,
            1,
        );
        let before = mem.snapshot();
        let s = sscope(A, B1, 0x71);
        assert_eq!(
            code(get(&mem, &s, b"k")),
            err::ERR_CONCEALED_NOT_FOUND,
            "{what} get"
        );
        assert_eq!(
            code(cas(&mem, &s, b"k", Some(1), b"new")),
            err::ERR_CONCEALED_NOT_FOUND,
            "{what} exchange"
        );
        assert_eq!(
            code(cas(&mem, &s, b"fresh", None, b"new")),
            err::ERR_CONCEALED_NOT_FOUND,
            "{what} create"
        );
        assert_eq!(mem.snapshot(), before, "{what}: nothing written");
    }
    let mem = store();
    assert_eq!(
        cas(&mem, &sscope(A, B1, 0x71), b"k", None, b"v").unwrap(),
        StateCas::Swapped(1)
    );
}

/// DENY before any transaction: a scope of another purpose (an ObjectIo scope, a BindingAdmin scope), a value over
/// 61,440 bytes, and a key of 0 or 257 bytes.
#[test]
fn s85_refusals_before_any_transaction() {
    let mem = store();
    let object_io = scope(A, OWNER, None);
    let admin = MetadataScope::for_test_binding_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        bucket(BK),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        PrincipalId::from_bytes([OWNER; 16]).unwrap(),
    );
    for s in [&object_io, &admin] {
        assert_eq!(code(get(&mem, s, b"k")), md::MD_SCOPE_VIOLATION);
        assert_eq!(code(cas(&mem, s, b"k", None, b"v")), md::MD_SCOPE_VIOLATION);
    }
    let s = sscope(A, B1, 0x71);
    assert_eq!(
        code(cas(&mem, &s, b"k", None, &vec![0; 61_441])),
        md::MD_BOUND_EXCEEDED
    );
    for k in [Vec::new(), vec![b'k'; 257]] {
        assert_eq!(code(get(&mem, &s, &k)), md::MD_KEY_MALFORMED);
        assert_eq!(code(cas(&mem, &s, &k, None, b"v")), md::MD_KEY_MALFORMED);
    }
    assert_eq!(mem.begins(), 0, "no transaction began");
}

/// Settling (nv-stx5's ruling): an undetermined commit that landed is swapped (the row names this call's CommitId at
/// the next version); one that did not, and a conflict, are mismatches with the current version; nothing is re-applied.
#[test]
fn s85_an_undetermined_commit_is_settled_by_the_rows_commit_id() {
    let mem = store();
    let s = sscope(A, B1, 0x71);
    assert_eq!(
        cas(&mem, &s, b"k", None, b"a").unwrap(),
        StateCas::Swapped(1)
    );
    // landed: the row is at 2 and names this call's CommitId
    let landed = sscope(A, B1, 0x81);
    mem.fail_next_write_commit(md::MD_AMBIGUOUS_COMMIT, true);
    assert_eq!(
        cas(&mem, &landed, b"k", Some(1), b"b").unwrap(),
        StateCas::Swapped(2)
    );
    // not landed: the row stays at 2, written by another CommitId
    let lost = sscope(A, B1, 0x82);
    mem.fail_next_write_commit(md::MD_AMBIGUOUS_COMMIT, false);
    assert_eq!(
        cas(&mem, &lost, b"k", Some(2), b"c").unwrap(),
        StateCas::Mismatch(2)
    );
    // a conflict: another writer won; the current version is answered
    mem.fail_next_write_commit(md::MD_CONFLICT, false);
    assert_eq!(
        cas(&mem, &sscope(A, B1, 0x83), b"k", Some(2), b"d").unwrap(),
        StateCas::Mismatch(2)
    );
    let row = stored(&mem, &state_key(A, B1, b"k")).unwrap();
    assert_eq!((row.revision, row.record.value), (2, b"b".to_vec()));
    assert_eq!(row.record.commit_id, vec![0x81; 16]);
    // the rule itself: the next version under another CommitId is not ours
    let other = Versioned {
        record: BindingStateValue {
            binding_id: B1.to_vec(),
            value: b"x".to_vec(),
            commit_id: vec![0x99; 16],
        },
        revision: 3,
    };
    assert_eq!(
        settle(Some(&other), &commit(0x81), 3),
        StateCas::Mismatch(3)
    );
    assert_eq!(settle(None, &commit(0x81), 1), StateCas::Mismatch(0));
}
