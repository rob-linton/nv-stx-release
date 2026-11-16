//! CT-NVP-04 (unit, off-card) for storage's claim set (S4.13 slice 5b; SEAM-26 §3.8, INV-NVP-02): `DeviceClaims` over
//! the agent's `OwnershipView` (a `ViewGuard`). DENY: a view without a `Use` delegation on a device's function opens
//! nothing, and a device without a canonical BDF is never opened. ALLOW: a view delegating `Use` on `fn/<bdf>` opens
//! exactly that device, once, and the claim names the owner, the generations and the delegation. A newer view that
//! moves the record closes the stale claim and reopens it under the new proof; one that drops the delegation closes it.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use nv_stx_cp_015_nvidia_transport::claim::{
    DeviceClaims, DeviceOpener, OwnerId, ViewEntry, ViewGuard, ViewKind, ViewResource, ViewRights,
    ViewState, function_of,
};
use nv_stx_nvidia::NativeError;
use nv_stx_platform::ownership::ActorRef;

const CP015: ActorRef = ActorRef {
    owner: OwnerId::NVSTX,
};

/// Opens any name; counts opens and closes per name.
#[derive(Default)]
struct Counting {
    log: Arc<Mutex<BTreeMap<String, (u32, u32)>>>,
}

struct Open(String, Arc<Mutex<BTreeMap<String, (u32, u32)>>>);

impl Drop for Open {
    fn drop(&mut self) {
        self.1.lock().unwrap().entry(self.0.clone()).or_default().1 += 1;
    }
}

impl DeviceOpener for Counting {
    type Device = Open;

    fn open_device(&self, name: &str) -> Result<Open, NativeError> {
        self.log
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_default()
            .0 += 1;
        Ok(Open(name.to_owned(), Arc::clone(&self.log)))
    }
}

fn devices() -> Vec<(String, Option<String>)> {
    vec![
        ("mlx5_0".to_owned(), Some("0000:03:00.0".to_owned())),
        ("mlx5_1".to_owned(), Some("0000:03:00.1".to_owned())),
        // no BDF from the vendor API, and a BDF without its domain: never claimable
        ("mlx5_2".to_owned(), None),
        ("mlx5_3".to_owned(), Some("03:00.3".to_owned())),
    ]
}

fn entry(resource: &str, generation: u64, rights: ViewRights, state: ViewState) -> ViewEntry {
    ViewEntry {
        kind: ViewKind::NetworkFunction,
        resource: ViewResource::new(resource).unwrap(),
        owner: OwnerId::PLATFORM_OS,
        generation,
        delegation_id: 2,
        delegation_version: 1,
        rights,
        state,
    }
}

fn view(generation: u64, entries: Vec<ViewEntry>) -> ViewGuard {
    ViewGuard::new(OwnerId::NVSTX, generation, entries)
}

fn counts(o: &Counting) -> BTreeMap<String, (u32, u32)> {
    o.log.lock().unwrap().clone()
}

#[test]
fn s413_function_of_takes_only_a_canonical_bdf() {
    assert_eq!(
        function_of(Some("0000:03:00.0")).as_deref(),
        Some("fn/0000:03:00.0")
    );
    assert_eq!(function_of(None), None);
    assert_eq!(function_of(Some("03:00.0")), None);
    assert_eq!(function_of(Some("0000:03:00.0/x")), None);
}

/// DENY: no delegation, only `Observe`, or a `Revoking` one: nothing is opened and no claim is shown.
#[test]
fn s413_a_view_without_use_opens_no_device() {
    let mut c = DeviceClaims::new(Counting::default(), devices());
    for v in [
        view(1, vec![]),
        view(
            2,
            vec![entry(
                "fn/0000:03:00.0",
                2,
                ViewRights::Observe,
                ViewState::Active,
            )],
        ),
        view(
            3,
            vec![entry(
                "fn/0000:03:00.0",
                3,
                ViewRights::Use,
                ViewState::Revoking,
            )],
        ),
    ] {
        let r = c.refresh(&v, &CP015);
        assert_eq!((r.opened, r.kept, r.closed, r.failed), (0, 0, 0, 0));
    }
    assert!(c.claims().is_empty());
    assert!(counts(c.opener()).is_empty(), "the opener was never called");
}

/// ALLOW: `Use` on fn/0000:03:00.0 opens mlx5_0 once (and nothing else); the claim carries the owner, the view's and
/// the record's generations and the delegation. A same view again keeps it without a second open.
#[test]
fn s413_a_view_delegating_use_opens_exactly_that_device() {
    let mut c = DeviceClaims::new(Counting::default(), devices());
    let v = view(
        7,
        vec![entry(
            "fn/0000:03:00.0",
            2,
            ViewRights::Use,
            ViewState::Active,
        )],
    );
    let r = c.refresh(&v, &CP015);
    assert_eq!((r.opened, r.kept, r.closed), (1, 0, 0));
    let claims = c.claims();
    assert_eq!(claims.len(), 1);
    let k = &claims[0];
    assert_eq!(
        (
            k.device.as_str(),
            k.function.as_str(),
            k.owner,
            k.registry_generation,
            k.generation,
            k.delegation_id,
            k.delegation_version
        ),
        ("mlx5_0", "fn/0000:03:00.0", 3, 7, 2, 2, 1)
    );
    assert_eq!(counts(c.opener()).get("mlx5_0"), Some(&(1, 0)));
    assert_eq!(counts(c.opener()).len(), 1, "only the delegated device");
    let r = c.refresh(&v, &CP015);
    assert_eq!((r.opened, r.kept, r.closed), (0, 1, 0));
    assert_eq!(counts(c.opener()).get("mlx5_0"), Some(&(1, 0)));
}

/// A newer view that moved the record (generation 3) closes the stale claim and reopens it under the new proof; one
/// without the delegation closes it and opens nothing.
#[test]
fn s413_a_moved_or_dropped_delegation_closes_the_stale_claim() {
    let mut c = DeviceClaims::new(Counting::default(), devices());
    c.refresh(
        &view(
            7,
            vec![entry(
                "fn/0000:03:00.0",
                2,
                ViewRights::Use,
                ViewState::Active,
            )],
        ),
        &CP015,
    );
    let r = c.refresh(
        &view(
            8,
            vec![entry(
                "fn/0000:03:00.0",
                3,
                ViewRights::Use,
                ViewState::Active,
            )],
        ),
        &CP015,
    );
    assert_eq!((r.opened, r.kept, r.closed), (1, 0, 1));
    assert_eq!(counts(c.opener()).get("mlx5_0"), Some(&(2, 1)));
    assert_eq!(c.claims()[0].generation, 3);
    let r = c.refresh(&view(9, vec![]), &CP015);
    assert_eq!((r.opened, r.kept, r.closed), (0, 0, 1));
    assert!(c.claims().is_empty());
    assert_eq!(counts(c.opener()).get("mlx5_0"), Some(&(2, 2)));
}
