//! CT-NVP-04 (unit, off-card) at CP-015's device open (SEAM-26 §3.8, INV-NVP-02; S4.13 slice 5): a device opens only
//! under a guard proof for `Use` on its function. DENY: no delegation is `NVP_NOT_DELEGATED` and the opener is never
//! called. ALLOW: `platform-os` delegates `Use` to nv-stx and the device opens with the proof at the record's and
//! the registry's generation. STALE: a record that moves during or after the open is `NVP_OWNERSHIP_STALE`.
//! The opener here counts its calls and the devices it closes; `tests/live_claim.rs` runs the same refusal against the
//! C++ null shim.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_cp_015_nvidia_transport::claim::{ClaimError, ClaimedDevice, DeviceOpener};
use nv_stx_nvidia::NativeError;
use nv_stx_platform::ownership::{
    ActorRef, DelegatedRights, NvpError, OwnerId, OwnershipGuard, PlatformResourceKind as K,
    Registry, RegistryGuard, ResourceId,
};

const FN0: &str = "fn/0000:03:00.0";
const SF0: &str = "sf/0000:03:00.0/1";
const CP015: ActorRef = ActorRef {
    owner: OwnerId::NVSTX,
};

/// Counts opens and closes; `during` runs inside the open (a registry change racing it).
#[derive(Default)]
struct Counting {
    opens: AtomicU32,
    closes: Arc<AtomicU32>,
    during: Option<Box<dyn Fn() + Send + Sync>>,
}

struct FakeDevice(Arc<AtomicU32>);

impl Drop for FakeDevice {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl DeviceOpener for Counting {
    type Device = FakeDevice;

    fn open_device(&self, name: &str) -> Result<FakeDevice, NativeError> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        if let Some(f) = &self.during {
            f();
        }
        if name == "mlx5_0" {
            Ok(FakeDevice(self.closes.clone()))
        } else {
            Err(NativeError::InvalidName)
        }
    }
}

fn rid(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
}

/// The fsp01 shape (SEAM-26 §3.28): `fn/` and `sf/` owned by `platform-os`; `rights` delegated to nv-stx when given.
fn guard(rights: Option<DelegatedRights>) -> Arc<RegistryGuard> {
    let g = Arc::new(RegistryGuard::new(Registry::default()));
    g.update(|r| {
        for (kind, sel) in [(K::NetworkFunction, FN0), (K::SubFunction, SF0)] {
            r.assign(kind, &rid(sel), OwnerId::PLATFORM_OS).unwrap();
            if let Some(rights) = rights {
                r.delegate(
                    kind,
                    &rid(sel),
                    OwnerId::PLATFORM_OS,
                    OwnerId::NVSTX,
                    rights,
                )
                .unwrap();
            }
        }
    });
    g
}

fn open(
    o: &Counting,
    g: &RegistryGuard,
    function: &str,
) -> Result<ClaimedDevice<FakeDevice>, ClaimError> {
    ClaimedDevice::open(o, g, &CP015, function, "mlx5_0")
}

/// DENY (CT-NVP-04, INV-NVP-02): no delegation, an `Observe`-only delegation, a revoked one and an unrecorded function
/// are each `NVP_NOT_DELEGATED`, and the opener (the shim's `dev_open` in production) is never called.
#[test]
fn ct_nvp_04_deny_without_use_delegation_never_reaches_the_opener() {
    let o = Counting::default();
    for function in [FN0, SF0] {
        assert_eq!(
            open(&o, &guard(None), function).err(),
            Some(ClaimError::Ownership(NvpError::NotDelegated)),
            "{function}"
        );
        assert_eq!(
            open(&o, &guard(Some(DelegatedRights::Observe)), function).err(),
            Some(ClaimError::Ownership(NvpError::NotDelegated)),
            "{function}"
        );
    }
    let g = guard(Some(DelegatedRights::Use));
    g.update(|r| {
        r.revoke(
            K::NetworkFunction,
            &rid(FN0),
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
        )
    })
    .unwrap();
    assert_eq!(
        open(&o, &g, FN0).err(),
        Some(ClaimError::Ownership(NvpError::NotDelegated))
    );
    assert_eq!(
        open(&o, &g, "fn/0000:03:00.1").err(),
        Some(ClaimError::Ownership(NvpError::NotDelegated))
    );
    assert_eq!(o.opens.load(Ordering::SeqCst), 0);
}

/// ALLOW (CT-NVP-04): `platform-os` delegates `Use` to nv-stx; the device opens once, and the proof names the
/// function at the record's generation and the registry's generation at the check.
#[test]
fn ct_nvp_04_allow_delegated_use_opens_with_the_proof() {
    let o = Counting::default();
    let g = guard(Some(DelegatedRights::Use));
    for (n, (kind, function)) in [(K::NetworkFunction, FN0), (K::SubFunction, SF0)]
        .into_iter()
        .enumerate()
    {
        let c = open(&o, &g, function).expect("delegated Use opens");
        let p = c.proof();
        assert_eq!(
            (p.actor, p.kind, p.resource.as_str()),
            (OwnerId::NVSTX, kind, function)
        );
        let rec_gen = g.read(|r| r.get(kind, &rid(function)).unwrap().generation);
        assert_eq!(p.generation, rec_gen);
        assert_eq!(p.registry_generation, g.registry_generation());
        assert_eq!(c.revalidate(g.as_ref()), Ok(()));
        assert_eq!(
            o.opens.load(Ordering::SeqCst),
            u32::try_from(n + 1).unwrap()
        );
    }
    // the guard allowed it and the native layer refused: the error is the native one
    assert_eq!(
        ClaimedDevice::open(&o, g.as_ref(), &CP015, FN0, "mlx5_9").err(),
        Some(ClaimError::Native(NativeError::InvalidName))
    );
}

/// STALE (CT-NVP-04): the owner revokes while the device opens, so the proof is stale at its revalidation and the
/// device is closed again; after a good open, a later revocation makes the held proof stale.
#[test]
fn ct_nvp_04_a_record_moved_during_or_after_the_open_is_stale() {
    let g = guard(Some(DelegatedRights::Use));
    let racing = g.clone();
    let o = Counting {
        during: Some(Box::new(move || {
            racing
                .update(|r| {
                    r.revoke(
                        K::NetworkFunction,
                        &rid(FN0),
                        OwnerId::PLATFORM_OS,
                        OwnerId::NVSTX,
                    )
                })
                .unwrap();
        })),
        ..Counting::default()
    };
    assert_eq!(
        open(&o, &g, FN0).err(),
        Some(ClaimError::Ownership(NvpError::Stale))
    );
    assert_eq!(
        (
            o.opens.load(Ordering::SeqCst),
            o.closes.load(Ordering::SeqCst)
        ),
        (1, 1),
        "opened once and closed again"
    );

    let o = Counting::default();
    let c = open(&o, &g, SF0).expect("SF open");
    g.update(|r| {
        r.revoke(
            K::SubFunction,
            &rid(SF0),
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
        )
    })
    .unwrap();
    assert_eq!(c.revalidate(g.as_ref()), Err(NvpError::Stale));
}

/// Only a canonical `fn/` or `sf/` selector is checked (SEAM-26 §3.2); anything else is refused before the guard and
/// the opener, paired with the accepted spelling above.
#[test]
fn a_function_must_be_a_canonical_fn_or_sf_selector() {
    let o = Counting::default();
    let g = guard(Some(DelegatedRights::Use));
    for bad in [
        "",
        "fn/0000:03:00.0x",
        "fn/0000:03:00.A",
        "fn/03:00.0",
        "q/fn/0000:03:00.0/rdma",
        "esw/0000:03:00.0",
        "mlx5_0",
    ] {
        assert_eq!(
            open(&o, &g, bad).err(),
            Some(ClaimError::InvalidSelector),
            "{bad:?}"
        );
    }
    assert_eq!(o.opens.load(Ordering::SeqCst), 0);
    assert!(open(&o, &g, FN0).is_ok());
}

/// The platform crate's kind codes equal the SEAM-02 §3.7a registry's (`nv-stx-types`, a second source), and each
/// kind's selector root is the one CP-015 maps it from.
#[test]
fn the_platform_kind_codes_are_the_types_registry_codes() {
    use nv_stx_types::platform::PlatformResourceKind as T;
    for (k, t) in [
        (K::NetworkFunction, T::NetworkFunction),
        (K::SubFunction, T::SubFunction),
        (K::QueueAllocation, T::QueueAllocation),
        (K::WritableDisk, T::WritableDisk),
        (K::StorageController, T::StorageController),
        (K::ClockServo, T::ClockServo),
    ] {
        assert_eq!(k.code(), t.code(), "{k:?}");
        assert_eq!(T::from_code(k.code()), Ok(t));
    }
    assert_eq!(T::NetworkFunction.selector_root(), "fn");
    assert_eq!(T::SubFunction.selector_root(), "sf");
}
