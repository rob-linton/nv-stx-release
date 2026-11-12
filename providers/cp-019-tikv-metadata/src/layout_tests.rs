use std::collections::BTreeMap;

use super::*;

/// An in-memory store: reads see this transaction's own inserts, as TiKV's do.
#[derive(Default)]
struct Mem(BTreeMap<Vec<u8>, Vec<u8>>);

impl LayoutStore for Mem {
    async fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, MdError> {
        Ok(self.0.get(key).cloned())
    }
    async fn any_in(&mut self, start: &[u8], end: &[u8]) -> Result<bool, MdError> {
        Ok(self.0.range(start.to_vec()..end.to_vec()).next().is_some())
    }
    async fn insert(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), MdError> {
        assert!(self.0.insert(key, value).is_none(), "insert over a key");
        Ok(())
    }
}

fn run<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn descriptor(layout: u32) -> (Vec<u8>, Vec<u8>) {
    let k = dg::deployment_descriptor_key().unwrap();
    let v = dg::encode_record(
        &k,
        &DeploymentDescriptor {
            metadata_layout: layout,
        },
        1,
    )
    .unwrap();
    (k, v)
}

/// A namespace-domain key (an ObjectHead) or a restore-staging one.
fn ns_key(domain: u8) -> Vec<u8> {
    let mut k = vec![0x01, domain];
    k.extend_from_slice(&[0x11; 16]);
    k.extend_from_slice(&[0x22; 16]);
    k.push(0x10);
    k
}

#[test]
fn an_empty_store_records_the_served_layout_and_then_serves() {
    // ALLOW: empty (or holding only deployment-domain records, such as the GC coordination's)
    let mut s = Mem::default();
    s.0.insert(dg::safe_point_key().unwrap(), vec![1]);
    assert!(matches!(run(check_in(&mut s)), Ok(LayoutGate::RecordedNow)));
    let (k, v) = descriptor(METADATA_LAYOUT_GROUPED);
    assert_eq!(s.0.get(&k), Some(&v));
    // the next start finds it, and namespace records written since do not matter
    s.0.insert(ns_key(0x30), vec![1]);
    assert!(matches!(run(check_in(&mut s)), Ok(LayoutGate::Recorded)));
}

#[test]
fn a_pre_k1_or_other_layout_store_is_refused_and_left_unchanged() {
    // DENY: namespace records with no recorded layout (a store written before K1), staging records too
    for domain in [0x30, 0x31] {
        let mut s = Mem::default();
        s.0.insert(ns_key(domain), vec![1]);
        let before = s.0.clone();
        assert!(matches!(
            run(check_in(&mut s)),
            Err(LayoutRefusal::PreK1Store)
        ));
        assert_eq!(s.0, before, "a refused store is never written");
    }
    // DENY: another layout recorded, with or without namespace records
    let mut s = Mem::default();
    let (k, v) = descriptor(1);
    s.0.insert(k, v);
    assert!(matches!(
        run(check_in(&mut s)),
        Err(LayoutRefusal::Layout(1))
    ));
    // DENY: an unreadable descriptor is a store failure, never "absent"
    let mut s = Mem::default();
    s.0.insert(dg::deployment_descriptor_key().unwrap(), vec![0xFF; 8]);
    assert!(matches!(
        run(check_in(&mut s)),
        Err(LayoutRefusal::Store(_))
    ));
    // the refusal names the fix
    assert!(LayoutRefusal::PreK1Store.to_string().contains("re-seed"));
    assert!(LayoutRefusal::Layout(1).to_string().contains("re-seed"));
}

#[test]
fn a_k1_layout_2_store_is_refused_by_a_k2_broker_and_left_unchanged() {
    // DENY (D37 K2, XO ruling 8 November 2026): a store a K1 broker wrote records layout 2, with plain ManifestPage and
    // RecordDirectory rows and no RecordOwner intents. A K2 broker must not serve it: its segment sweep would read
    // every live record as an orphan (no intent) and unlink it. The gate refuses before anything is served, so
    // storage exits at start and no sweep runs
    assert_eq!(METADATA_LAYOUT_GROUPED, 3);
    let mut s = Mem::default();
    let (k, v) = descriptor(2);
    s.0.insert(k, v);
    s.0.insert(ns_key(0x30), vec![1]);
    let before = s.0.clone();
    let refused = run(check_in(&mut s));
    assert!(matches!(refused, Err(LayoutRefusal::Layout(2))));
    assert_eq!(s.0, before, "a refused store is never written");
    let why = refused.unwrap_err().to_string();
    assert!(
        why.contains("layout 2 is recorded")
            && why.contains("only layouts 3 and 4")
            && why.contains("re-seed"),
        "{why}"
    );
    // ALLOW: the same store, re-seeded (empty), records layout 3 and serves
    let mut fresh = Mem::default();
    assert!(matches!(
        run(check_in(&mut fresh)),
        Ok(LayoutGate::RecordedNow)
    ));
    assert_eq!(fresh.0.get(&descriptor(3).0), Some(&descriptor(3).1));
}

#[test]
fn the_head_in_group_key_records_layout_4_and_never_serves_a_store_of_the_other_layout() {
    let grouped = Placement::HEADS_GROUPED;
    // an empty store started with the key on records layout 4 and stores heads in their group
    let mut s = Mem::default();
    assert_eq!(
        run(check_in_as(&mut s, Want::Exactly(grouped))).unwrap(),
        (LayoutGate::RecordedNow, grouped)
    );
    assert_eq!(s.0.get(&descriptor(4).0), Some(&descriptor(4).1));
    s.0.insert(ns_key(0x30), vec![1]);
    assert_eq!(
        run(check_in_as(&mut s, Want::Exactly(grouped))).unwrap(),
        (LayoutGate::Recorded, grouped)
    );
    // the key off on that store: refused, nothing written
    let before = s.0.clone();
    assert!(matches!(
        run(check_in_as(&mut s, Want::Exactly(Placement::PLAIN))),
        Err(LayoutRefusal::Mismatch {
            recorded: 4,
            want: 3
        })
    ));
    assert_eq!(s.0, before);
    // the key on over a layout-3 store: refused
    let mut plain = Mem::default();
    plain.0.insert(descriptor(3).0, descriptor(3).1);
    assert!(matches!(
        run(check_in_as(&mut plain, Want::Exactly(grouped))),
        Err(LayoutRefusal::Mismatch {
            recorded: 3,
            want: 4
        })
    ));
    // the seed tools serve either layout and keep its placement
    assert_eq!(
        run(check_in_as(
            &mut s,
            Want::Any {
                fresh: Placement::PLAIN
            }
        ))
        .unwrap(),
        (LayoutGate::Recorded, grouped)
    );
    assert!(matches!(
        run(check_in(&mut plain)),
        Ok(LayoutGate::Recorded)
    ));
}
