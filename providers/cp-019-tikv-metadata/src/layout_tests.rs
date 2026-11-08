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
fn an_empty_store_records_layout_2_and_then_serves() {
    // ALLOW: empty (or holding only deployment-domain records, such as the GC coordination's)
    let mut s = Mem::default();
    s.0.insert(dg::safe_point_key().unwrap(), vec![1]);
    assert!(matches!(
        run(check_in(&mut s)),
        Ok(LayoutGate::Recorded2Now)
    ));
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
