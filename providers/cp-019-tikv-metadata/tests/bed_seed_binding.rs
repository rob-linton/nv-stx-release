//! The bed binding seed (`bed_source::seed_binding_in`) and CP-019's own PluginBinding write-set rule
//! (`check_plugin_binding_coupling`, SEAM-03 §3.6.11 R22/R23; WP-D1-07 task 3), both halves, without a metadata store.
//! The namespace and bucket are written first by the credential and bucket seeds' own transactions (the bed's real
//! order) over the in-memory store; stored values are read back with nv-stx-metadata's decoders, never the seed's
//! encoder.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use nv_stx_cp_019_tikv_metadata::authority::{BindingWrite, check_plugin_binding_coupling};
use nv_stx_cp_019_tikv_metadata::bed_source::{
    BindingEvent, BindingSeed, BindingSeedOutcome, BucketSeed, BucketSeedOutcome, NamespaceStripes,
    PolicyStripes, binding_rows, seed_binding_in, seed_bucket_in, seed_credential_in,
};
use nv_stx_metadata::authority::{NamespaceKey, PluginBindingKey, Record};
use nv_stx_metadata::records::plugin_binding::{
    BindingSetHead, EffectiveState, HookMode, PluginBinding, Subscription,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{
    BindingId, BucketEncryptionProfileId, BucketId, InstallationId, NamespaceId, OutboxEventId,
    PrincipalId, SecurityDomainId, TenantId,
};
use support::{MemTxn, Stored, block_on, decode};

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x81; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x82; 16]).unwrap(),
    }
}

fn bucket() -> BucketId {
    BucketId::from_bytes([0x83; 16]).unwrap()
}

/// A store holding `scope()`'s namespace and the bucket `bucket()`, each written by its own seed.
fn seeded() -> Stored {
    let mut store = Stored::new();
    let principal = PrincipalId::from_bytes([0x84; 16]).unwrap();
    let rec = support::credential(scope(), principal, [0x85; 16], 'B');
    let mut t = MemTxn::new(&mut store);
    assert_eq!(
        block_on(seed_credential_in(&mut t, &rec, PolicyStripes::BED_DEFAULT)).unwrap(),
        NamespaceStripes::Written,
        "harness: the namespace seed"
    );
    t.commit();
    let b = BucketSeed {
        scope: scope(),
        bucket: bucket(),
        name: b"gated-bucket".to_vec(),
        owner: principal,
        encryption_profile: BucketEncryptionProfileId::from_bytes([0x86; 16]).unwrap(),
        security_domain: SecurityDomainId::from_bytes([0x87; 16]).unwrap(),
        created_at_ns: 1,
        policy_stripes: PolicyStripes::BED_DEFAULT,
        compression: nv_stx_types::Selection::None,
    };
    let mut t = MemTxn::new(&mut store);
    assert_eq!(
        block_on(seed_bucket_in(&mut t, &b)).unwrap(),
        BucketSeedOutcome::Written,
        "harness: the bucket seed"
    );
    t.commit();
    store
}

fn seed(bucket: BucketId) -> BindingSeed {
    BindingSeed {
        scope: scope(),
        bucket,
        binding: BindingId::from_bytes([0x88; 16]).unwrap(),
        installation: InstallationId::from_bytes([0x89; 16]).unwrap(),
        release_digest: [0xAA; 32],
        schema_digest: [0xBB; 32],
        subscriptions: vec![
            Subscription {
                hook: 1,
                mode: HookMode::Sync as i32,
                required: true,
                deadline_ms: 2_000,
            },
            Subscription {
                hook: 8,
                mode: HookMode::Async as i32,
                required: false,
                deadline_ms: 0,
            },
        ],
        settings: None,
    }
}

/// C2 (nv-stx's SEAM-03 and SEAM-02 rulings of 10 November 2026): a seed with settings writes PluginBinding field 32
/// with `md.binding-settings` (0x0004) in the value header. DENY: a reader whose known capabilities lack 0x0004 refuses
/// the record (INV-DM-10 / INV-MD-39), never reading it as configless; settings under the configless schema write
/// nothing. ALLOW: a reader that knows 0x0004 reads the settings back; a configless seed's header names no capability.
#[test]
fn c2_a_binding_with_settings_requires_md_binding_settings() {
    use nv_stx_metadata::families::validate_key;
    use nv_stx_metadata::value::decode_value;
    let mut store = seeded();
    let settings = br#"{"max_id_len":64,"mode":"enforce"}"#.to_vec();
    let s = BindingSeed {
        settings: Some(settings.clone()),
        ..seed(bucket())
    };
    assert_eq!(run(&mut store, &s).0, BindingSeedOutcome::Written);
    let kb = PluginBindingKey::binding(bucket(), BindingId::from_bytes([0x88; 16]).unwrap(), 1)
        .unwrap()
        .encode_in(&scope())
        .unwrap();
    let (kh, _) = validate_key(&kb).unwrap();
    // DENY: a reader that predates the field
    assert!(
        decode_value(&kh, &store[&kb], &[]).is_err(),
        "a reader without 0x0004 read the binding"
    );
    // ALLOW: a reader that knows it (the code written out, not CP-019's own list)
    let v = decode_value(&kh, &store[&kb], &[0x0004]).unwrap();
    assert_eq!(v.header.required_caps, vec![0x0004]);
    let b = PluginBinding::decode_body(&v.body, v.header.schema_version).unwrap();
    assert_eq!(b.settings.as_deref(), Some(settings.as_slice()));
    assert!(nv_stx_cp_019_tikv_metadata::authority::KNOWN_CAPS.contains(&0x0004));
    // DENY: settings under a configless schema digest are refused before anything is written: the bed's all-zero
    // digest, and the configless release descriptor's scopes digest (what a configless plugin's binding pins)
    for digest in [
        [0; 32],
        nv_stx_metadata::records::binding_settings::CONFIGLESS_SCOPES_SHA256,
    ] {
        let mut fresh = seeded();
        let before = fresh.len();
        let mut t = MemTxn::new(&mut fresh);
        let configless = BindingSeed {
            schema_digest: digest,
            ..s.clone()
        };
        assert!(block_on(seed_binding_in(&mut t, &configless, event())).is_err());
        assert_eq!(t.inserts.len(), 0);
        drop(t);
        assert_eq!(fresh.len(), before);
    }
    // ALLOW: a configless seed names no capability, so every reader reads it
    let mut plain = seeded();
    assert_eq!(
        run(&mut plain, &seed(bucket())).0,
        BindingSeedOutcome::Written
    );
    let v = decode_value(&kh, &plain[&kb], &[]).unwrap();
    assert!(v.header.required_caps.is_empty());
}

fn event() -> BindingEvent {
    BindingEvent {
        id: OutboxEventId::from_bytes([0x8A; 16]).unwrap(),
        time_ns: 7,
    }
}

fn run(store: &mut Stored, s: &BindingSeed) -> (BindingSeedOutcome, usize) {
    let mut t = MemTxn::new(store);
    let out = block_on(seed_binding_in(&mut t, s, event())).unwrap();
    let inserts = t.inserts.len();
    if out == BindingSeedOutcome::Written {
        t.commit();
    }
    (out, inserts)
}

#[test]
fn a_bucket_s_first_binding_is_written_with_its_head_row_and_a_second_seed_writes_nothing() {
    let mut store = seeded();
    let before = store.len();
    // ALLOW: the binding at generation 1, the head row at generation 1 and the binding.changed event inserted, the
    // outbox partition head written
    assert_eq!(
        run(&mut store, &seed(bucket())),
        (BindingSeedOutcome::Written, 3)
    );
    assert_eq!(store.len(), before + 4);
    let kb = PluginBindingKey::binding(bucket(), BindingId::from_bytes([0x88; 16]).unwrap(), 1)
        .unwrap()
        .encode_in(&scope())
        .unwrap();
    let kh = PluginBindingKey::head(bucket())
        .encode_in(&scope())
        .unwrap();
    let b: PluginBinding = decode(&kb, &store[&kb]);
    assert_eq!(b.bucket().unwrap(), bucket());
    assert_eq!(b.effective().unwrap(), EffectiveState::Active);
    assert_eq!(b.release().unwrap(), [0xAA; 32]);
    assert_eq!(b.subscription(1).unwrap().deadline_ms, 2_000);
    let h: BindingSetHead = decode(&kh, &store[&kh]);
    assert_eq!(h.binding_set_generation, 1);
    // DENY: the bucket is bound now; this insert-only seed never writes over its head row
    let snapshot = store.clone();
    assert_eq!(
        run(&mut store, &seed(bucket())),
        (BindingSeedOutcome::AlreadyBound, 0)
    );
    assert_eq!(store, snapshot);
}

#[test]
fn an_absent_bucket_or_a_refused_binding_writes_nothing() {
    let mut store = seeded();
    let snapshot = store.clone();
    // DENY: no such bucket in the namespace
    let other = BucketId::from_bytes([0x8F; 16]).unwrap();
    assert_eq!(
        run(&mut store, &seed(other)),
        (BindingSeedOutcome::BucketAbsent, 0)
    );
    // DENY: R22 refuses the binding before the store is read (a mode put.admit does not offer)
    let mut bad = seed(bucket());
    bad.subscriptions[0].mode = HookMode::Async as i32;
    bad.subscriptions[0].deadline_ms = 0;
    let mut t = MemTxn::new(&mut store);
    assert!(block_on(seed_binding_in(&mut t, &bad, event())).is_err());
    assert!(t.reads.is_empty() && t.inserts.is_empty());
    drop(t);
    assert_eq!(store, snapshot);
}

/// The rows of `seed(bucket())`, as `(key, schema_id, body)` for the write-set rule.
fn rows() -> Vec<(Vec<u8>, u16, Vec<u8>)> {
    binding_rows(&seed(bucket()))
        .unwrap()
        .into_iter()
        .map(|(k, v)| {
            let (kh, _) = nv_stx_metadata::families::validate_key(&k).unwrap();
            let d = nv_stx_metadata::value::decode_value(&kh, &v, &[]).unwrap();
            (k, d.header.schema_id, d.body.to_vec())
        })
        .collect()
}

/// One write of a write set: the key, and the put's `(schema_id, body)` or `None` for a delete.
type Write<'a> = (&'a [u8], Option<(u16, &'a [u8])>);

fn check(ws: &[Write<'_>]) -> Result<(), String> {
    check_plugin_binding_coupling(ws.iter().map(|(k, p)| BindingWrite {
        key: k,
        put: p.map(|(s, b)| (s, 1, b)),
    }))
    .map_err(|e| format!("{:?}", e.code()))
}

#[test]
fn the_write_set_rule_couples_every_binding_change_with_its_head_row() {
    let r = rows();
    let (kb, sb, bb) = (&r[0].0, r[0].1, &r[0].2);
    let (kh, sh, bh) = (&r[1].0, r[1].1, &r[1].2);
    assert_eq!(
        (sb, sh),
        (PluginBinding::SCHEMA_ID, BindingSetHead::SCHEMA_ID)
    );
    // ALLOW: the binding with its head row, and a binding delete with its head row
    assert!(check(&[(kb, Some((sb, bb))), (kh, Some((sh, bh)))]).is_ok());
    assert!(check(&[(kb, None), (kh, Some((sh, bh)))]).is_ok());
    // DENY: a binding put or delete without the head row
    assert!(check(&[(kb, Some((sb, bb)))]).is_err());
    assert!(check(&[(kb, None)]).is_err());
    // DENY: the head row deleted; a body of the other kind at either key
    assert!(check(&[(kb, Some((sb, bb))), (kh, None)]).is_err());
    assert!(check(&[(kb, Some((sh, bh))), (kh, Some((sh, bh)))]).is_err());
    assert!(check(&[(kb, Some((sb, bb))), (kh, Some((sb, bb)))]).is_err());
    // DENY: a body that names another binding than its key
    let other = PluginBindingKey::binding(bucket(), BindingId::from_bytes([0x99; 16]).unwrap(), 1)
        .unwrap()
        .encode_in(&scope())
        .unwrap();
    assert!(check(&[(&other, Some((sb, bb))), (kh, Some((sh, bh)))]).is_err());
}

#[test]
fn a_namespace_level_binding_key_is_refused_in_v1_and_a_bucket_key_is_not() {
    let r = rows();
    let (kb, sb, bb) = (&r[0].0, r[0].1, &r[0].2);
    let (kh, sh, bh) = (&r[1].0, r[1].1, &r[1].2);
    // ALLOW: the bucket-scoped pair
    assert!(check(&[(kb, Some((sb, bb))), (kh, Some((sh, bh)))]).is_ok());
    // DENY (R22, the XO's MED-4 (a)): the same keys with an all-zero scope_id, a namespace-level binding and head row
    let zero_scope = |k: &[u8]| {
        let mut z = k.to_vec();
        // the tuple starts after the 35-byte namespace header: scope_id is the next 16 bytes
        z[35..51].copy_from_slice(&[0; 16]);
        z
    };
    let (zb, zh) = (zero_scope(kb), zero_scope(kh));
    assert!(check(&[(&zb, Some((sb, bb))), (&zh, Some((sh, bh)))]).is_err());
    assert!(check(&[(&zh, Some((sh, bh)))]).is_err());
}

/// S4.15 MV-c: the namespace seed's metadata-value selection (SEAM-03 §3.22, user-callable through the bed seed tool's
/// `--metadata-value`), both halves: a new namespace stores the selection in its 0xC0 version 1; the confidential class
/// is refused sealing; an existing namespace's stored selection is never changed, and a differing one is refused.
mod metadata_value {
    use super::support::{self, MemTxn, Stored, block_on, decode};
    use nv_stx_cp_019_tikv_metadata::bed_source::{PolicyStripes, seed_credential_in_with};
    use nv_stx_cp_019_tikv_metadata::namespace_profile::ProtectionRequest;
    use nv_stx_metadata::authority::{NamespaceKey, NamespaceSecurityProfileKey};
    use nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile;
    use nv_stx_types::NamespaceScope;
    use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
    use nv_stx_types::profile::{MetadataValueProtection, TrustClass};

    fn ns(n: u8) -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes([0x91; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
        }
    }

    fn select(p: MetadataValueProtection, c: TrustClass) -> ProtectionRequest {
        ProtectionRequest::Select {
            protection: p,
            trust_class: c,
        }
    }

    /// A fresh credential per seed (its rows are insert-if-absent), so a namespace can be seeded again.
    fn seed(store: &mut Stored, scope: NamespaceScope, req: ProtectionRequest) -> bool {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tag = char::from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[n % 32]);
        let rec = support::credential(
            scope,
            PrincipalId::from_bytes([0x93; 16]).unwrap(),
            [u8::try_from(0x40 + n % 32).unwrap(); 16],
            tag,
        );
        let mut t = MemTxn::new(store);
        let ok = block_on(seed_credential_in_with(
            &mut t,
            &rec,
            PolicyStripes::BED_DEFAULT,
            req,
        ))
        .is_ok();
        if ok {
            t.commit();
        }
        ok
    }

    fn stored(store: &Stored, scope: &NamespaceScope) -> Option<MetadataValueProtection> {
        let k = NamespaceSecurityProfileKey { profile_version: 1 }
            .encode_in(scope)
            .unwrap();
        store.get(&k).map(|v| {
            decode::<NamespaceSecurityProfile>(&k, v)
                .value_protection_selection()
                .unwrap()
        })
    }

    #[test]
    fn allow_a_new_namespace_is_created_with_its_selection() {
        let mut store = Stored::new();
        let sealed = select(
            MetadataValueProtection::Sealed,
            TrustClass::TrustedInfrastructure,
        );
        assert!(seed(&mut store, ns(1), sealed));
        assert_eq!(
            stored(&store, &ns(1)),
            Some(MetadataValueProtection::Sealed)
        );
        // the default stays explicit none
        assert!(seed(&mut store, ns(2), ProtectionRequest::Keep));
        assert_eq!(stored(&store, &ns(2)), Some(MetadataValueProtection::None));
        // a second seed of the sealed namespace with the same selection keeps it
        assert!(seed(&mut store, ns(1), sealed));
        assert_eq!(
            stored(&store, &ns(1)),
            Some(MetadataValueProtection::Sealed)
        );
    }

    #[test]
    fn deny_sealing_under_the_confidential_class_and_a_changed_selection() {
        let mut store = Stored::new();
        // per SEAM-03 §3.22 row 6: value-only sealing is refused for the confidential class; nothing is written
        assert!(!seed(
            &mut store,
            ns(3),
            select(
                MetadataValueProtection::Sealed,
                TrustClass::ConfidentialNamespace
            )
        ));
        assert!(store.is_empty());
        // immutable: an existing none namespace is never turned sealed, and a sealed one never none
        assert!(seed(&mut store, ns(4), ProtectionRequest::Keep));
        let before = store.clone();
        assert!(!seed(
            &mut store,
            ns(4),
            select(
                MetadataValueProtection::Sealed,
                TrustClass::TrustedInfrastructure
            )
        ));
        assert!(seed(
            &mut store,
            ns(5),
            select(
                MetadataValueProtection::Sealed,
                TrustClass::TrustedInfrastructure
            )
        ));
        assert!(!seed(
            &mut store,
            ns(5),
            select(
                MetadataValueProtection::None,
                TrustClass::TrustedInfrastructure
            )
        ));
        assert_eq!(stored(&store, &ns(4)), Some(MetadataValueProtection::None));
        assert_eq!(
            stored(&store, &ns(5)),
            Some(MetadataValueProtection::Sealed)
        );
        assert!(before.iter().all(|(k, v)| store.get(k) == Some(v)));
    }
}
