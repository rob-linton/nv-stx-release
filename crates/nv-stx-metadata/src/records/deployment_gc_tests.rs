use super::*;

fn inst() -> InstanceRef {
    InstanceRef {
        instance_id: vec![7; 16],
        generation: 1,
    }
}

fn broker_lease(id: [u8; 16]) -> ProtectedTimestampLease {
    ProtectedTimestampLease {
        lease_id: id.to_vec(),
        owner_scope: OwnerScopeKind::Deployment as i32,
        kind: LeaseKind::BrokerInstance as i32,
        protected_ts: 100 << 18,
        registered_ts: 100 << 18,
        expires_at_tso_ms: 130,
        holder_instance: Some(inst()),
        holder_epoch: 1,
        state: LeaseState::Active as i32,
        ..ProtectedTimestampLease::default()
    }
}

#[test]
fn keys_are_the_deployment_family_bytes() {
    assert_eq!(safe_point_key().unwrap(), [0x01, 0x40, 0x02]);
    assert_eq!(registration_epoch_key().unwrap(), [0x01, 0x40, 0x03]);
    assert_eq!(coordinator_lease_key().unwrap(), [0x01, 0x40, 0x04]);
    let k = lease_key(&[9; 16]).unwrap();
    let mut want = vec![0x01, 0x40, 0x05];
    want.extend_from_slice(&[9; 16]);
    assert_eq!(k, want);
    let (lo, hi) = lease_range().unwrap();
    assert!(lo.as_slice() < k.as_slice() && k.as_slice() < hi.as_slice());
    // DENY: an all-zero lease id has no key
    assert!(lease_key(&[0; 16]).is_err());
}

#[test]
fn every_record_round_trips_with_its_revision() {
    let sp = SafePoint {
        safe_point_ts: 5 << 18,
        coordinator_epoch: 2,
        advanced_at_ns: 1,
        last_gc_call_outcome: GcCallOutcome::NoneYet as i32,
    };
    let k = safe_point_key().unwrap();
    let v = encode_record(&k, &sp, 3).unwrap();
    assert_eq!(decode_record::<SafePoint>(&k, &v).unwrap(), (sp, 3));

    let re = RegistrationEpoch { counter: 9 };
    let k = registration_epoch_key().unwrap();
    let v = encode_record(&k, &re, 1).unwrap();
    assert_eq!(decode_record::<RegistrationEpoch>(&k, &v).unwrap(), (re, 1));

    let cl = GcCoordinatorLease {
        holder_instance: Some(inst()),
        epoch: 4,
        expires_at_tso_ms: 1_000,
    };
    let k = coordinator_lease_key().unwrap();
    let v = encode_record(&k, &cl, 2).unwrap();
    assert_eq!(
        decode_record::<GcCoordinatorLease>(&k, &v).unwrap(),
        (cl, 2)
    );

    let l = broker_lease([3; 16]);
    let k = lease_key(&[3; 16]).unwrap();
    let v = encode_record(&k, &l, 1).unwrap();
    assert_eq!(decode_lease(&k, &v).unwrap(), (l, 1));
}

#[test]
fn bodies_breaking_a_rule_are_refused_on_write() {
    let k = safe_point_key().unwrap();
    // DENY: a zero safe point, a zero epoch, an unlisted outcome
    for sp in [
        SafePoint {
            safe_point_ts: 0,
            coordinator_epoch: 1,
            advanced_at_ns: 0,
            last_gc_call_outcome: 1,
        },
        SafePoint {
            safe_point_ts: 1,
            coordinator_epoch: 0,
            advanced_at_ns: 0,
            last_gc_call_outcome: 1,
        },
        SafePoint {
            safe_point_ts: 1,
            coordinator_epoch: 1,
            advanced_at_ns: 0,
            last_gc_call_outcome: 0,
        },
        SafePoint {
            safe_point_ts: 1,
            coordinator_epoch: 1,
            advanced_at_ns: 0,
            last_gc_call_outcome: 99,
        },
    ] {
        assert!(encode_record(&k, &sp, 1).is_err(), "{sp:?}");
    }
    let k = lease_key(&[3; 16]).unwrap();
    // DENY: a non-broker lease with no maximum, a broker lease with one, a namespace owner without ids, no holder
    let mut l = broker_lease([3; 16]);
    l.kind = LeaseKind::BackupReader as i32;
    assert!(encode_record(&k, &l, 1).is_err());
    let mut l = broker_lease([3; 16]);
    l.max_until_tso_ms = 500;
    assert!(encode_record(&k, &l, 1).is_err());
    let mut l = broker_lease([3; 16]);
    l.owner_scope = OwnerScopeKind::Namespace as i32;
    assert!(encode_record(&k, &l, 1).is_err());
    let mut l = broker_lease([3; 16]);
    l.holder_instance = None;
    assert!(encode_record(&k, &l, 1).is_err());
    // ALLOW: a backup reader lease with its maximum and a namespace owner
    let mut l = broker_lease([3; 16]);
    l.kind = LeaseKind::BackupReader as i32;
    l.max_until_tso_ms = 130;
    l.owner_scope = OwnerScopeKind::Namespace as i32;
    l.owner_tenant = vec![1; 16];
    l.owner_namespace = vec![2; 16];
    assert!(encode_record(&k, &l, 1).is_ok());
}

#[test]
fn a_record_under_another_key_is_refused() {
    let l = broker_lease([3; 16]);
    let v = encode_record(&lease_key(&[3; 16]).unwrap(), &l, 1).unwrap();
    // DENY: the same bytes read under another lease's key (R9) or another family's key
    let err = decode_lease(&lease_key(&[4; 16]).unwrap(), &v);
    assert!(err.is_err());
    assert!(decode_record::<SafePoint>(&safe_point_key().unwrap(), &v).is_err());
    // DENY: a body written under a key of another family
    let re = RegistrationEpoch { counter: 1 };
    assert!(encode_record(&safe_point_key().unwrap(), &re, 1).is_err());
    // DENY: a namespace-domain key
    let ns = KeyBuf::namespace(&[1; 16], &[2; 16], 0x02)
        .unwrap()
        .finish()
        .unwrap();
    assert!(encode_record(&ns, &SafePoint::default(), 1).is_err());
}

#[test]
fn the_deployment_descriptor_carries_the_metadata_layout() {
    let k = deployment_descriptor_key().unwrap();
    assert_eq!(k, vec![0x01, 0x40, 0x01]);
    // ALLOW: the served layout, 3 since D37 K2 (and 1 and K1's 2, read so the gate can refuse them by name), round-trip
    assert_eq!(METADATA_LAYOUT_GROUPED, 3);
    for layout in [METADATA_LAYOUT_GROUPED, 1, 2] {
        let d = DeploymentDescriptor {
            metadata_layout: layout,
        };
        let v = encode_record(&k, &d, 1).unwrap();
        assert_eq!(
            decode_record::<DeploymentDescriptor>(&k, &v).unwrap(),
            (d, 1)
        );
    }
    // DENY: layout 0 is never a default, on write or on read; the body under another family's key
    let zero = DeploymentDescriptor { metadata_layout: 0 };
    assert!(encode_record(&k, &zero, 1).is_err());
    let good = encode_record(
        &k,
        &DeploymentDescriptor {
            metadata_layout: METADATA_LAYOUT_GROUPED,
        },
        1,
    )
    .unwrap();
    assert!(decode_record::<SafePoint>(&safe_point_key().unwrap(), &good).is_err());
    assert!(
        encode_record(
            &safe_point_key().unwrap(),
            &DeploymentDescriptor { metadata_layout: 2 },
            1
        )
        .is_err()
    );
}
