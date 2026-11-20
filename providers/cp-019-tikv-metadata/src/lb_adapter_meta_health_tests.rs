//! `LbAdapter::serve_broker` for the meta-health read (OQ-D0-17 (B) slice 1): the role gate, the source's view or
//! error passed through unchanged, and no source wired refused. The PD reader itself is `meta_health_tests.rs`'s; here a
//! double stands in for it and counts its reads.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::meta_health::MetaHealthSource;
use nv_stx_metadata::broker::{
    MetaHealth, MetaHealthRequest, PdMember, TikvStore, decode_health_answer,
    encode_meta_health_request,
};

struct Double {
    reads: AtomicUsize,
    answer: Result<MetaHealth, nv_stx_errors::ErrorCode>,
}

impl MetaHealthSource for Double {
    fn read_by(&self, deadline: std::time::Instant) -> Result<MetaHealth, NvStxError> {
        assert!(deadline > std::time::Instant::now(), "a read is given time");
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.answer
            .clone()
            .map_err(|c| NvStxError::builder(c).build())
    }
}

fn view() -> MetaHealth {
    MetaHealth {
        members: vec![PdMember {
            name: "pd-1".into(),
            client_urls: vec!["https://127.0.0.1:2379".into()],
            healthy: true,
        }],
        stores: vec![TikvStore {
            id: 1,
            address: "127.0.0.1:20160".into(),
            up: true,
        }],
        max_replicas: 1,
        down_peer_regions: 0,
        miss_peer_regions: 0,
    }
}

fn serve(f: &Fx<'_>, role: ServiceRole) -> BrokerAnswer {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let body = encode_meta_health_request(&MetaHealthRequest::default());
    decode_health_answer(&rt.block_on(f.serve_broker(role, &body))).unwrap()
}

/// ALLOW: the agent gets the source's view as it is. DENY: any other peer is refused before the source is read.
#[test]
fn only_the_agent_reads_the_meta_health_view() {
    let fx = fixture();
    let d = std::sync::Arc::new(Double {
        reads: AtomicUsize::new(0),
        answer: Ok(view()),
    });
    let f = adapter(&fx).with_meta_health(d.clone());
    for role in [ServiceRole::Lb, ServiceRole::Storage] {
        assert_eq!(
            serve(&f, role),
            BrokerAnswer::Refused(auz::AUZ_SERVICE_NOT_ASSIGNED)
        );
    }
    assert_eq!(d.reads.load(Ordering::SeqCst), 0);
    assert_eq!(serve(&f, ServiceRole::Agent), BrokerAnswer::Health(view()));
    assert_eq!(d.reads.load(Ordering::SeqCst), 1);
}

/// DENY: a source's failure is its refusal, never a view, and with no source wired the read is refused (storage
/// with no META host has no socket at all; this is the adapter's own fail-closed default).
#[test]
fn a_failed_read_or_no_source_is_a_refusal() {
    let fx = fixture();
    let d = std::sync::Arc::new(Double {
        reads: AtomicUsize::new(0),
        answer: Err(md::MD_QUORUM_UNAVAILABLE),
    });
    let f = adapter(&fx).with_meta_health(d.clone());
    assert_eq!(
        serve(&f, ServiceRole::Agent),
        BrokerAnswer::Refused(md::MD_QUORUM_UNAVAILABLE)
    );
    assert_eq!(d.reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        serve(&adapter(&fx), ServiceRole::Agent),
        BrokerAnswer::Refused(err::ERR_FEATURE_DISABLED)
    );
}

/// A roll source double (OQ-D0-17 (B) slice 3): records each request it executes.
struct Roller(std::sync::Mutex<Vec<nv_stx_metadata::broker::MetaRollRequest>>);

impl MetaHealthSource for Roller {
    fn read_by(&self, _: std::time::Instant) -> Result<MetaHealth, NvStxError> {
        Ok(view())
    }

    fn roll_by(
        &self,
        req: &nv_stx_metadata::broker::MetaRollRequest,
        _: std::time::Instant,
    ) -> Result<nv_stx_metadata::broker::RollState, NvStxError> {
        self.0.lock().unwrap().push(req.clone());
        Ok(nv_stx_metadata::broker::RollState {
            evicting: true,
            leader_count: 0,
            pd_leader: "pd-1".into(),
            store_started: "t1".into(),
            lease_held: false,
            other_rolls: 0,
        })
    }
}

/// OQ-D0-17 (B) slice 3. ALLOW: the agent's roll call reaches the source and answers its state. DENY: any other peer
/// is refused before the source acts (nothing drained), and with no source, or a source that does not roll (the
/// trait's default), the call is refused, never a state.
#[test]
fn only_the_agent_rolls_a_member_and_no_source_refuses() {
    use nv_stx_metadata::broker::{
        MetaRollRequest, RollAction, RollMember, decode_roll_answer, encode_meta_roll_request,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let req = MetaRollRequest {
        trace: None,
        action: RollAction::Drain,
        member: RollMember::Store(4),
        holder: [0x0A; 16],
    };
    let body = encode_meta_roll_request(&req).unwrap();
    let call =
        |f: &Fx<'_>, role| decode_roll_answer(&rt.block_on(f.serve_broker(role, &body))).unwrap();
    let fx = fixture();
    let r = std::sync::Arc::new(Roller(std::sync::Mutex::new(Vec::new())));
    let f = adapter(&fx).with_meta_health(r.clone());
    for role in [ServiceRole::Lb, ServiceRole::Storage] {
        assert_eq!(
            call(&f, role),
            BrokerAnswer::Refused(auz::AUZ_SERVICE_NOT_ASSIGNED)
        );
    }
    assert!(r.0.lock().unwrap().is_empty(), "nothing drained");
    assert!(matches!(call(&f, ServiceRole::Agent), BrokerAnswer::Roll(s) if s.evicting));
    assert_eq!(*r.0.lock().unwrap(), vec![req.clone()]);
    assert_eq!(
        call(&adapter(&fx), ServiceRole::Agent),
        BrokerAnswer::Refused(err::ERR_FEATURE_DISABLED)
    );
    let reader_only = adapter(&fx).with_meta_health(std::sync::Arc::new(Double {
        reads: AtomicUsize::new(0),
        answer: Ok(view()),
    }));
    assert_eq!(
        call(&reader_only, ServiceRole::Agent),
        BrokerAnswer::Refused(err::ERR_FEATURE_DISABLED)
    );
}
