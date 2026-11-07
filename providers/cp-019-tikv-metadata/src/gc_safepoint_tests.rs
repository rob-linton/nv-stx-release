use super::*;

fn lease() -> Arc<BrokerLease> {
    BrokerLease::new(GcConfig::default()).unwrap()
}

fn current(l: &BrokerLease) {
    let mut s = l.st();
    s.registered = true;
    s.valid_until = Some(Instant::now() + Duration::from_secs(60));
}

#[test]
fn ts_mapping_is_pd_physical_ms() {
    assert_eq!(physical_ms((1_000 << 18) | 5), 1_000);
    assert_eq!(ts_at_ms(1_000), 1_000 << 18);
    // ts(now - h) is below every timestamp PD issued after now - h
    assert!(ts_at_ms(999) < (1_000 << 18));
}

#[test]
fn protected_is_the_lowest_open_entry_or_its_floor() {
    let l = lease();
    current(&l);
    l.active.note_seen(100);
    // a pending entry counts at the newest timestamp received before it registered
    let a = l.enter().unwrap();
    assert_eq!(l.active.protected(500), 100);
    a.started(300);
    assert_eq!(l.active.protected(500), 300);
    let b = l.enter().unwrap();
    // b registered after 500 was seen: its floor is 500, so a (300) is still the lowest
    assert_eq!(l.active.protected(600), 300);
    drop(a);
    // b still pending: its floor (500), never the newer timestamps seen since it registered
    assert_eq!(l.active.protected(700), 500);
    b.started(650);
    assert_eq!(l.active.protected(700), 650);
    drop(b);
    assert_eq!(l.active.len(), 0);
    // none open: the renewal's own timestamp
    assert_eq!(l.active.protected(800), 800);
}

#[test]
fn admit_refuses_until_registered_and_after_the_lease_lapses_or_is_fenced() {
    let l = lease();
    // DENY: not yet registered
    assert_eq!(
        l.enter().err().unwrap().code(),
        md::MD_AUTHORITY_UNAVAILABLE
    );
    // ALLOW: a current lease
    current(&l);
    assert!(l.enter().is_ok());
    // DENY: the last renewal is too old
    l.st().valid_until = Some(Instant::now() - Duration::from_millis(1));
    assert_eq!(
        l.admit().err().unwrap().code(),
        md::MD_AUTHORITY_UNAVAILABLE
    );
    // DENY: fenced, until a fresh lease registers
    let before = (l.lease_id(), l.instance().generation);
    let e = l.fence_and_rotate("test");
    assert_eq!(e.code(), md::MD_LEASE_FENCED);
    assert_eq!(l.admit().err().unwrap().code(), md::MD_LEASE_FENCED);
    assert_ne!(l.lease_id(), before.0);
    assert_eq!(l.instance().generation, before.1 + 1);
    // ALLOW: re-registered
    current(&l);
    assert!(l.admit().is_ok());
}

#[test]
fn a_read_at_or_below_the_known_safe_point_is_too_old() {
    let l = lease();
    l.st().safe_point = 1_000;
    // DENY: at and below
    assert_eq!(
        l.check_read_ts(1_000).err().unwrap().code(),
        md::MD_SNAPSHOT_TOO_OLD
    );
    assert_eq!(
        l.check_read_ts(1).err().unwrap().code(),
        md::MD_SNAPSHOT_TOO_OLD
    );
    // ALLOW: newer
    assert!(l.check_read_ts(1_001).is_ok());
}

#[test]
fn the_holder_stops_ten_seconds_before_its_ttl() {
    assert_eq!(
        GcConfig::holder_stop(Duration::from_secs(30)),
        Duration::from_secs(20)
    );
    // a short test TTL keeps two thirds of it
    assert_eq!(
        GcConfig::holder_stop(Duration::from_secs(6)),
        Duration::from_secs(4)
    );
}
