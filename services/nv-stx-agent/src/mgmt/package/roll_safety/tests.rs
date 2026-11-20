//! OQ-D0-17 (B) slice 1: the roll gate's agent half. The target from `units[]`; the advertised-host parser; this node's
//! addresses from `/proc` text in the kernel's own shape; and the gate end to end over a broker double: every way of
//! having no view is `Unknown`, the 1+1 view is `Unsafe` for both members, a 3+3 view with exactly one local member
//! is `Safe`, and none or several local members is `Unknown`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Mutex;

use nv_stx_errors::md;
use nv_stx_metadata::broker::{PdMember, SearchPage, TikvStore, encode_answer};

use super::*;
use crate::mgmt::search::BrokerUnavailable;

fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// DENY (SEAM-13 INV-ID-25): the agent holds no meta-plane credential and never links the TiKV client. No agent source
/// file (this one aside) names a meta-plane configuration table, a meta-plane key or chain file, storage's metadata
/// credential, the TiKV client or CP-019, and the agent's manifest names neither crate. A regression that gives the agent
/// a PD or TiKV TLS key path, as the first attempt at this slice did, fails here (the node.toml half is
/// `ct_dep_33_node_toml_carries_no_meta_plane_credential` in nv-stx-config).
#[test]
fn no_agent_source_reads_a_meta_plane_credential() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    assert!(
        files.len() > 100,
        "the agent's sources were found ({})",
        files.len()
    );
    let this = std::path::Path::new(file!())
        .file_name()
        .unwrap()
        .to_owned();
    let banned = [
        "meta_plane",
        "client_key_file",
        "metadata_key",
        "metadata_cert_chain",
        "metadata_trust_bundle",
        "MetaTls",
        "tikv_client",
        "nv_stx_cp_019",
    ];
    for f in files
        .iter()
        .filter(|f| !(f.ends_with("roll_safety/tests.rs") && f.file_name() == Some(&this)))
    {
        let text = std::fs::read_to_string(f).unwrap();
        for b in banned {
            assert!(!text.contains(b), "{} names {b}", f.display());
        }
    }
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    for dep in ["tikv-client", "nv-stx-cp-019-tikv-metadata"] {
        assert!(!manifest.contains(dep), "the agent's manifest names {dep}");
    }
}

#[test]
fn the_target_is_exactly_one_member_unit() {
    let u = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(target_of_units(&u(&[PD_UNIT])), Ok(MetaRollTarget::Pd));
    assert_eq!(
        target_of_units(&u(&[TIKV_UNIT, "other.service"])),
        Ok(MetaRollTarget::Tikv)
    );
    assert!(target_of_units(&u(&[PD_UNIT, TIKV_UNIT])).is_err());
    assert!(target_of_units(&u(&[])).is_err());
    assert!(target_of_units(&u(&["nv-stx-storage.service"])).is_err());
}

#[test]
fn only_ip_literals_are_advertised_hosts() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    assert_eq!(host_ip("https://127.0.0.1:2379"), Some(ip("127.0.0.1")));
    assert_eq!(host_ip("http://10.0.0.5:2379/pd"), Some(ip("10.0.0.5")));
    assert_eq!(host_ip("https://[fd00::5]:2379"), Some(ip("fd00::5")));
    assert_eq!(host_ip("10.0.0.5:20160"), Some(ip("10.0.0.5")));
    assert_eq!(host_ip("[::1]:20160"), Some(ip("::1")));
    // a name is never resolved
    for name in [
        "https://pd-1.meta:2379",
        "tikv-1:20160",
        "localhost:2379",
        "",
    ] {
        assert_eq!(host_ip(name), None, "{name}");
    }
}

const FIB_TRIE_TEXT: &str = "Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.0.0.0/24 2 0 2
        |-- 10.0.0.0
           /24 link UNICAST
        |-- 10.0.0.5
           /32 host LOCAL
        |-- 10.0.0.255
           /32 link BROADCAST
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
Local:
  +-- 0.0.0.0/0 3 0 5
     |-- 10.0.0.5
        /32 host LOCAL
";

const IF_INET6_TEXT: &str = "00000000000000000000000000000001 01 80 10 80       lo
fd000000000000000000000000000005 02 40 00 80     eth0
bogus 03 40 00 80 eth1
";

#[test]
fn this_nodes_addresses_come_from_the_kernels_tables() {
    let v4 = parse_fib_trie(FIB_TRIE_TEXT);
    let want: BTreeSet<IpAddr> = ["10.0.0.5", "127.0.0.1"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(
        v4, want,
        "only /32 host LOCAL routes; no network or broadcast address"
    );
    let v6 = parse_if_inet6(IF_INET6_TEXT);
    let want: BTreeSet<IpAddr> = ["::1", "fd00::5"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(v6, want);
    // loopback is always local; another address only when listed
    let none = BTreeSet::new();
    assert!(is_local("127.0.0.2".parse().unwrap(), &none));
    assert!(is_local("::1".parse().unwrap(), &none));
    assert!(!is_local("10.0.0.5".parse().unwrap(), &none));
    assert!(is_local("10.0.0.5".parse().unwrap(), &v4));
    assert!(!is_local("10.0.0.6".parse().unwrap(), &v4));
    // the running host's own tables are readable and parse
    assert!(local_addrs().is_ok());
}

/// A broker double: answers every call with `answer`, or is unreachable; records the requests.
struct Broker {
    answer: Option<Vec<u8>>,
    seen: Mutex<Vec<Vec<u8>>>,
}

impl BrokerClient for Broker {
    fn call(&self, request: &[u8]) -> Result<Vec<u8>, BrokerUnavailable> {
        self.seen.lock().unwrap().push(request.to_vec());
        self.answer.clone().ok_or(BrokerUnavailable)
    }
}

fn broker(answer: Option<BrokerAnswer>) -> Arc<dyn BrokerClient> {
    Arc::new(Broker {
        answer: answer.map(|a| encode_answer(&a).unwrap()),
        seen: Mutex::new(Vec::new()),
    })
}

fn member(name: &str, host: &str, healthy: bool) -> PdMember {
    PdMember {
        name: name.into(),
        client_urls: vec![format!("https://{host}:2379")],
        healthy,
    }
}

fn store(id: u64, host: &str, up: bool) -> TikvStore {
    TikvStore {
        id,
        address: format!("{host}:20160"),
        up,
    }
}

/// `hosts.len()` PD members and stores, member `i` and store `i` on `hosts[i]`, all healthy and Up.
fn cluster(hosts: &[&str], max_replicas: u64) -> MetaHealth {
    MetaHealth {
        members: hosts
            .iter()
            .enumerate()
            .map(|(i, h)| member(&format!("pd-{i}"), h, true))
            .collect(),
        stores: hosts
            .iter()
            .enumerate()
            .map(|(i, h)| store(i as u64 + 1, h, true))
            .collect(),
        max_replicas,
        down_peer_regions: 0,
        miss_peer_regions: 0,
    }
}

fn no_addrs() -> Result<BTreeSet<IpAddr>, String> {
    Ok(BTreeSet::new())
}

const TARGETS: [MetaRollTarget; 2] = [MetaRollTarget::Pd, MetaRollTarget::Tikv];

/// DENY: no client, an unreachable broker, a refusal, an answer of another kind and unreadable addresses are each
/// `Unknown` (so refused), never a view.
#[test]
fn no_view_is_unknown() {
    let healthy = Some(BrokerAnswer::Health(cluster(&["127.0.0.1"], 1)));
    for t in TARGETS {
        assert!(matches!(assess(None, t, no_addrs), Verdict::Unknown(_)));
        for b in [
            broker(None),
            broker(Some(BrokerAnswer::Refused(md::MD_QUORUM_UNAVAILABLE))),
            broker(Some(BrokerAnswer::Page(SearchPage::default()))),
        ] {
            let v = assess(Some(&b), t, no_addrs);
            assert!(matches!(&v, Verdict::Unknown(_)), "{v:?}");
        }
        let v = assess(Some(&broker(healthy.clone())), t, || Err("no /proc".into()));
        assert!(
            matches!(&v, Verdict::Unknown(why) if why.contains("addresses")),
            "{v:?}"
        );
    }
}

/// DENY: the 1+1 card or bed (both members on loopback) is `Unsafe` for each member; the request sent is the
/// scope-free meta-health read and nothing else.
#[test]
fn one_and_one_is_unsafe_for_both_members() {
    for t in TARGETS {
        let b = Arc::new(Broker {
            answer: Some(encode_answer(&BrokerAnswer::Health(cluster(&["127.0.0.1"], 1))).unwrap()),
            seen: Mutex::new(Vec::new()),
        });
        let client: Arc<dyn BrokerClient> = b.clone();
        let v = assess(Some(&client), t, no_addrs);
        assert!(matches!(&v, Verdict::Unsafe(_)), "{t:?}: {v:?}");
        let seen = b.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(matches!(
            broker::decode_call(&seen[0]),
            Ok(broker::BrokerCall::MetaHealth(_))
        ));
    }
}

/// ALLOW: 3+3 with exactly one member and one store on this node (loopback; the others on TEST-NET-1, never a local
/// address) is `Safe` for each member. DENY: the same view with no local member, with every member local (one host),
/// or advertised by name, is `Unknown`.
#[test]
fn exactly_one_local_member_is_needed() {
    let three = cluster(&["127.0.0.1", "192.0.2.2", "192.0.2.3"], 3);
    for t in TARGETS {
        let v = assess(
            Some(&broker(Some(BrokerAnswer::Health(three.clone())))),
            t,
            no_addrs,
        );
        assert_eq!(v, Verdict::Safe, "{t:?}");
        // this node's own non-loopback address matches too
        let mine = || Ok(["192.0.2.2".parse().unwrap()].into_iter().collect());
        let both = assess(
            Some(&broker(Some(BrokerAnswer::Health(three.clone())))),
            t,
            mine,
        );
        assert!(
            matches!(&both, Verdict::Unknown(_)),
            "two local members: {both:?}"
        );
        for hosts in [
            ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
            ["127.0.0.1", "127.0.0.2", "127.0.0.3"],
        ] {
            let v = assess(
                Some(&broker(Some(BrokerAnswer::Health(cluster(&hosts, 3))))),
                t,
                no_addrs,
            );
            assert!(matches!(&v, Verdict::Unknown(_)), "{hosts:?}: {v:?}");
        }
        let mut named = three.clone();
        named.members[0].client_urls = vec!["https://pd-0.meta:2379".into()];
        named.stores[0].address = "tikv-0.meta:20160".into();
        let v = assess(
            Some(&broker(Some(BrokerAnswer::Health(named)))),
            t,
            no_addrs,
        );
        assert!(matches!(&v, Verdict::Unknown(_)), "{v:?}");
    }
    // DENY: 3+3 with another store down is Unsafe for TiKV
    let mut down = three.clone();
    down.stores[2].up = false;
    let v = assess(
        Some(&broker(Some(BrokerAnswer::Health(down)))),
        MetaRollTarget::Tikv,
        no_addrs,
    );
    assert!(matches!(&v, Verdict::Unsafe(_)), "{v:?}");
}
