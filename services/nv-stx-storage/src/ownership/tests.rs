//! CT-NVP-04 (unit, off-card) for storage's held view and claims (S4.13 slice 5b; SEAM-26 §3.8, INV-NVP-02): the
//! agent's `OwnershipView` through [`Ownership::apply`] onto CP-015's `DeviceClaims`, with a counting opener in place
//! of the native context. DENY: a view that delegates nv-stx no `Use` on a device's function opens nothing and shows no
//! claim. ALLOW: a view delegating `Use` on `fn/<bdf>` opens exactly that device and shows its claim. An older or equal
//! view changes nothing; a malformed one is refused whole.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use nv_stx_cp_015_nvidia_transport::claim::{DeviceClaims, DeviceOpener, NativeError};
use nv_stx_mgmt_api::scc::{self, OwnerRefEntry, OwnershipView};

use super::{Applied, Cp015Claims, Ownership, Summary};

type Log = Arc<Mutex<BTreeMap<String, (u32, u32)>>>;

/// Opens any name; counts opens and closes per name.
struct Counting(Log);

struct Open(String, Log);

impl Drop for Open {
    fn drop(&mut self) {
        let mut log = self
            .1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.entry(self.0.clone()).or_default().1 += 1;
    }
}

impl DeviceOpener for Counting {
    type Device = Open;

    fn open_device(&self, name: &str) -> Result<Open, NativeError> {
        let mut log = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.entry(name.to_owned()).or_default().0 += 1;
        Ok(Open(name.to_owned(), Arc::clone(&self.0)))
    }
}

/// SEAM-26 §3.2 kind code of a network function.
const KIND_NETWORK_FUNCTION: u32 = 0x0020;
/// SEAM-26 §3.4 owner ordinal of the platform OS.
const PLATFORM_OS: u32 = 3;

/// Storage's ownership over two discovered functions, and the opener's log.
fn ownership() -> (Ownership, Log) {
    let log = Log::default();
    let claims = DeviceClaims::new(
        Counting(Arc::clone(&log)),
        vec![
            ("mlx5_0".to_owned(), Some("0000:03:00.0".to_owned())),
            ("mlx5_1".to_owned(), Some("0000:03:00.1".to_owned())),
        ],
    );
    (Ownership::new(Some(Box::new(Cp015Claims(claims)))), log)
}

fn entry(resource: &str, rights: u32) -> OwnerRefEntry {
    OwnerRefEntry {
        kind: KIND_NETWORK_FUNCTION,
        resource: resource.as_bytes().to_vec(),
        owner: PLATFORM_OS,
        generation: 2,
        delegation_id: 2,
        delegation_version: 1,
        rights,
        quota: 0,
        state: scc::STATE_ACTIVE,
    }
}

fn view(registry_generation: u64, entries: Vec<OwnerRefEntry>) -> OwnershipView {
    OwnershipView {
        registry_generation,
        entries,
    }
}

fn counts(log: &Log) -> BTreeMap<String, (u32, u32)> {
    log.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// DENY: no delegation, then only `Observe` on the function: the view is held, nothing is opened, no claim is shown.
#[test]
fn s413_storage_opens_no_device_without_a_use_delegation() {
    let (own, log) = ownership();
    assert_eq!(
        own.apply(view(2, vec![])),
        Applied::Newer(Summary::default())
    );
    assert_eq!(
        own.apply(view(3, vec![entry("fn/0000:03:00.0", scc::RIGHTS_OBSERVE)])),
        Applied::Newer(Summary::default())
    );
    assert_eq!(own.registry_generation(), 3);
    assert!(own.claims().is_empty(), "no claim without Use");
    assert!(counts(&log).is_empty(), "the opener was never called");
}

/// ALLOW: `Use` on fn/0000:03:00.0 opens mlx5_0 once and the claim names the owner, generations and delegation; an
/// older or equal view and a malformed one change nothing.
#[test]
fn s413_storage_claims_exactly_the_device_delegated_use() {
    let (own, log) = ownership();
    let opened = Summary {
        opened: 1,
        ..Summary::default()
    };
    assert_eq!(
        own.apply(view(5, vec![entry("fn/0000:03:00.0", scc::RIGHTS_USE)])),
        Applied::Newer(opened)
    );
    let claims = own.claims();
    assert_eq!(claims.len(), 1);
    let c = &claims[0];
    assert_eq!(
        (
            c.device.as_str(),
            c.function.as_str(),
            c.owner,
            c.registry_generation,
            c.generation,
            c.delegation_id,
            c.delegation_version
        ),
        ("mlx5_0", "fn/0000:03:00.0", PLATFORM_OS, 5, 2, 2, 1)
    );
    assert_eq!(
        counts(&log),
        BTreeMap::from([("mlx5_0".to_owned(), (1, 0))])
    );
    // a late push (older or equal generation) never rolls the claims back, even one that drops the delegation
    assert_eq!(own.apply(view(5, vec![])), Applied::NotNewer);
    assert_eq!(own.apply(view(4, vec![])), Applied::NotNewer);
    assert!(matches!(
        own.apply(view(0, vec![])),
        Applied::Malformed(scc::ViewRefusal::GenerationZero)
    ));
    assert_eq!(own.registry_generation(), 5);
    assert_eq!(own.claims().len(), 1);
    assert_eq!(
        counts(&log),
        BTreeMap::from([("mlx5_0".to_owned(), (1, 0))])
    );
    // a newer view without the delegation closes the claim
    assert!(matches!(own.apply(view(6, vec![])), Applied::Newer(s) if s.closed == 1));
    assert!(own.claims().is_empty());
    assert_eq!(
        counts(&log),
        BTreeMap::from([("mlx5_0".to_owned(), (1, 1))])
    );
}

/// The agent's transport straight into storage's session (as `scc_metadata::capability_tests`): what the session
/// answers is what the agent receives; a close ends the stream.
struct Bridge<'a> {
    session: crate::scc_metadata::Session<'a, NoHandler>,
    inbox: std::collections::VecDeque<Vec<u8>>,
    closed: bool,
}

/// A handler no ownership view or capability query may reach.
struct NoHandler;

impl crate::scc_metadata::MetadataHandler for NoHandler {
    fn handle(
        &self,
        _: &scc::Origin,
        _: &nv_stx_mgmt_api::dispatch::DispatchRequest,
    ) -> nv_stx_mgmt_api::dispatch::DispatchResponse {
        unreachable!("an ownership view reached the metadata handler")
    }
}

impl scc::SccTransport for Bridge<'_> {
    fn send(&mut self, p: &[u8]) -> std::io::Result<()> {
        match self.session.on_packet(p) {
            crate::scc_metadata::Next::Answer(out) => self
                .inbox
                .extend(out.into_iter().filter_map(|b| scc::encode_packet(b).ok())),
            crate::scc_metadata::Next::Close(_) => self.closed = true,
        }
        Ok(())
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.inbox.pop_front().filter(|_| !self.closed))
    }
}

fn token() -> nv_stx_config::instance_token::InstanceToken {
    nv_stx_config::instance_token::InstanceToken::from_wire(&(1u8..=32).collect::<Vec<_>>())
        .unwrap_or_else(|e| unreachable!("a 32-byte token: {e}"))
}

/// The agent's capability query carrying `v` first, over a fresh session of a launch holding an observed report and
/// `own`.
fn query_after(
    launch: &crate::scc_metadata::SccLaunch,
    v: &OwnershipView,
) -> Result<scc::CapabilityAnswer, scc::QueryError> {
    let mut b = Bridge {
        session: crate::scc_metadata::Session::new(launch, &NoHandler),
        inbox: std::collections::VecDeque::new(),
        closed: false,
    };
    scc::query_capability_report_after_view(&mut b, &token(), Some(v))
}

fn launch(own: Ownership) -> crate::scc_metadata::SccLaunch {
    let report = scc::CapabilityReport::observed(b"{\"x\":1}".to_vec(), 1, 77)
        .unwrap_or_else(|e| unreachable!("a valid report: {e}"));
    crate::scc_metadata::SccLaunch::new(token(), [0xd1; 32])
        .with_capability(Arc::new(crate::capability::Held::Observed(report)))
        .with_ownership(Arc::new(own))
}

/// DENY over the session: the agent's view without `Use` reaches storage (it offers `ownership-view.v1`), opens
/// nothing, and the report carries no claim.
#[test]
fn s413_the_session_view_without_use_shows_no_claim() {
    let (own, log) = ownership();
    let l = launch(own);
    let a = query_after(
        &l,
        &view(4, vec![entry("fn/0000:03:00.1", scc::RIGHTS_OBSERVE)]),
    );
    let Ok(scc::CapabilityAnswer::Observed { claims, .. }) = a else {
        unreachable!("{a:?}")
    };
    assert!(claims.is_empty());
    assert!(counts(&log).is_empty(), "the opener was never called");
}

/// ALLOW over the session: the agent's view delegating `Use` on fn/0000:03:00.1 opens mlx5_1 and the very query that
/// carried it shows the claim; an absent report never carries one.
#[test]
fn s413_the_session_view_with_use_shows_the_claim() {
    let (own, log) = ownership();
    let l = launch(own);
    let a = query_after(
        &l,
        &view(4, vec![entry("fn/0000:03:00.1", scc::RIGHTS_USE)]),
    );
    let Ok(scc::CapabilityAnswer::Observed { claims, .. }) = a else {
        unreachable!("{a:?}")
    };
    assert_eq!(
        claims
            .iter()
            .map(|c| (c.device.as_str(), c.function.as_str(), c.owner))
            .collect::<Vec<_>>(),
        vec![("mlx5_1", "fn/0000:03:00.1", PLATFORM_OS)]
    );
    assert_eq!(
        counts(&log),
        BTreeMap::from([("mlx5_1".to_owned(), (1, 0))])
    );
    // the same claims behind an absent report: never shown (an absent report carries no claim)
    let (own, _log) = ownership();
    assert!(matches!(
        own.apply(view(4, vec![entry("fn/0000:03:00.1", scc::RIGHTS_USE)])),
        Applied::Newer(_)
    ));
    let l = crate::scc_metadata::SccLaunch::new(token(), [0xd1; 32])
        .with_capability(Arc::new(crate::capability::Held::Absent {
            reported_at_ms: 1,
        }))
        .with_ownership(Arc::new(own));
    let mut b = Bridge {
        session: crate::scc_metadata::Session::new(&l, &NoHandler),
        inbox: std::collections::VecDeque::new(),
        closed: false,
    };
    assert!(matches!(
        scc::query_capability_report(&mut b, &token()),
        Ok(scc::CapabilityAnswer::Absent { .. })
    ));
}
