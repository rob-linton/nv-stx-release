//! S1.23 P9 integration: what a product storage start checks before anything is written, with a product identity
//! (`[identity.store]`):
//! 1. Time. SEAM-06 OD-LK-25 widened to storage's start-up identity checks (XO ruling of 10 November 2026 under the
//!    operator's standing order, which the operator may reverse): the kernel clock through `nv-stx-kernel-clock`, only
//!    while the kernel calls it synchronised and its maximum error is at most [`SYNC_MAX_ERROR_US`]; the checks read the
//!    interval's upper bound (an expiry is refused up to the error early, never late). Unsynchronised: the start is
//!    refused with exit 75 (restartable, XO ruling of 10 November 2026, so a boot that beats NTP recovers), never
//!    READY. It serves the certificate chain, the admission decision, the ring envelopes and the bootstrap statement's
//!    validity windows: start-up ADMITS a product identity when those check against it. Retention, leases, locks and
//!    publication never read it. (S4.18 T4-3d; OD-LK-25 widened by the XO on 23 November 2026) The same gate, read as
//!    one reading's interval, also issues SEAM-24 restore handles and judges their expiry ([`RestoreHandleClock`]),
//!    refuse-only, and nothing else.
//! 2. The product identity (`Identity::load_product_with_source`, P3a).
//! 3. Ring delivery: both cluster rings (`s3-credential-seal`, `cp019-token-root`) installed from `identity.store.
//!    secret_rings` with the ring-recipient key (`nv_stx_identity::service_identity::install_ring_file`: the envelope
//!    verifies under the bundle's admission-sign members, is addressed to this leaf and never rolls back). No ring
//!    configured, or any ring refused: the start is refused (78), fail closed.
//! 4. The first-tenant bootstrap statement (`identity.store.bootstrap_statement`), when configured: verified under the
//!    bundle's tenant-bootstrap members ([`check_statement`]) and held for the first-tenant start (P6,
//!    `crate::first_tenant`); an unsigned or foreign statement refuses the start (78). An expired one whose signature,
//!    signer and binding still verify is held by its digest only, which the first-tenant start accepts only when the
//!    latch already records it (a restart after the claim; XO ruling of 10 November 2026).
//! 5. (S1.23 P7b) The signed metadata catalog (`[metadata] catalog`), after every refuse-only step so a refused start
//!    never raises its floor file: [`crate::catalog_source::stand_ins`] under the bundle step 2 verified, loaded once and
//!    held for the pools' registration rows and P5b's product META host. SEAM-03 OD-MD-36 C1: none configured, or one
//!    refused (logged at error with its rule), is `ProductStandIns::None`, never a start refusal; the pools then refuse
//!    every mount (`no-registration-source`).
//! 6. (S1.23 P3b) The product META host's identity half ([`crate::product_meta::identity`]), when `identity.store`
//!    names a meta-plane credential: step 2's `ServiceIdentity` (the one the acceptor runs on, #1845 review MED-2) and
//!    the meta-plane CA, chain and key checked against its bundle's meta plane at the same time. A refusal is 78; as
//!    it comes after step 5, a start refused here may already have raised the catalog floor to the verified catalog's
//!    generation (the floor only ever names a catalog that verified). No credential configured: no META host (`None`).
use std::io::{self, Read};
use std::path::Path;

use nv_stx_identity::bootstrap::{
    BOOTSTRAP_CAP, BootstrapError, VerifiedBootstrap, verify_bootstrap, verify_bootstrap_digest,
};
use nv_stx_identity::cert::UnixTime;
use nv_stx_identity::secrets::{RingInstall, RingPurpose, RingScope};
use nv_stx_identity::service_identity::install_ring_file;
use nv_stx_identity::trust::VerifiedTrustBundle;
use nv_stx_kernel_clock::KernelClockReading;

use crate::acceptor::{Clock, Identity};
use crate::config::{CatalogConfig, IdentityStore};

/// The largest kernel maximum error a product start accepts (P8's gate), in microseconds.
pub(crate) const SYNC_MAX_ERROR_US: i64 = 5_000_000;

/// The product identity's clock: the upper bound of the kernel clock's interval, or Unix time 0 when the kernel calls
/// the clock unsynchronised, its error is out of range or the read fails, so that every validity check then refuses.
pub(crate) fn synced_clock() -> (u64, UnixTime) {
    gate(nv_stx_kernel_clock::read())
        .unwrap_or((0, UnixTime::since_unix_epoch(core::time::Duration::ZERO)))
}

/// WP-D3-17 L2b: [`synced_clock`]'s Unix milliseconds, the product revocation feed's clock (SEAM-13 §3.16: freshness
/// and every feed message's `issued_at_ms` on the trusted upper bound); 0 when unsynchronised, so every message is
/// future-dated and refused and the feed stays stale (an alert, never a refusal of a peer).
pub(crate) fn synced_ms() -> u64 {
    synced_clock().0
}

/// The one sync predicate: the kernel calls the clock synchronised and its maximum error is within
/// [`SYNC_MAX_ERROR_US`]. The start's gate ([`gate`]) and the exec path's informational stamps
/// ([`crate::stamp::StampClock`]) both read time only through it.
pub(crate) fn synced(r: &KernelClockReading) -> bool {
    r.synchronised() && (0..=SYNC_MAX_ERROR_US).contains(&r.max_error_us)
}

/// R-A (XO ruling, P3b-2 S3): the product META adapter's trusted-time reading, the same upper bound as the start's
/// clock from one reading, in Unix milliseconds; `None` unless synchronised within the bound. Its only reader is
/// `product_meta::SyncedUpper` (credential validity and plan, list and search token expiry).
#[cfg_attr(
    not(feature = "provider-cp-019"),
    allow(dead_code, reason = "only the product META host reads it")
)]
pub(crate) fn upper_bound_ms(r: io::Result<KernelClockReading>) -> Option<u64> {
    gate(r).map(|(ms, _)| ms)
}

/// The upper bound, `ms + ceil(maxerror) + 1`, from one reading; `None` unless synchronised within the bound.
fn gate(r: io::Result<KernelClockReading>) -> Option<(u64, UnixTime)> {
    let (_, upper) = interval_ms(r)?;
    Some((
        upper,
        UnixTime::since_unix_epoch(core::time::Duration::from_millis(upper)),
    ))
}

/// The interval `[ms - ceil(maxerror), ms + ceil(maxerror) + 1]` in Unix milliseconds, both bounds from ONE reading
/// (`ms` the reading's realtime, floored); `None` unless synchronised within the bound. [`gate`] reads its upper bound;
/// [`RestoreHandleClock`] (S4.18 T4-3d) reads both.
fn interval_ms(r: io::Result<KernelClockReading>) -> Option<(u64, u64)> {
    // SEAM-06 OD-LK-25: unauthenticated time, gated on the kernel's own sync state and bound (widened, storage start)
    let r = r.ok()?;
    if !synced(&r) {
        return None;
    }
    let ms = u64::try_from(r.realtime_ns.div_euclid(1_000_000)).ok()?;
    let err_ms = u64::try_from(r.max_error_us).ok()?.div_ceil(1000);
    let upper = ms.checked_add(err_ms)?.checked_add(1)?;
    let lower = ms.checked_sub(err_ms)?;
    Some((lower, upper))
}

/// (S4.18 T4-3d) The restore-handle clock: [`interval_ms`] of one kernel reading as a `QualifiedNow`, for exactly two
/// uses, the ISSUANCE of a SEAM-24 kind-4 restore handle (its expiry is the lower bound plus the handle TTL) and the
/// EXPIRY check of a presented one (refused once the upper bound reaches that expiry). It only refuses: no reading, an
/// unsynchronised clock or an error over [`SYNC_MAX_ERROR_US`] issues no handle and opens none
/// (`LK_TIME_UNQUALIFIED`), and a handle's expiry never drives a discard or GC of staged data. It decides no lease,
/// retention, Object Lock, writer lock or publication guard.
#[derive(Clone, Copy)]
#[cfg_attr(
    any(not(feature = "data-path"), feature = "bed-file-identity"),
    allow(
        dead_code,
        reason = "only a product data-path start serves the restore stage methods"
    )
)]
pub(crate) struct RestoreHandleClock {
    node: nv_stx_types::id::NodeId,
    read: fn() -> io::Result<KernelClockReading>,
}

impl core::fmt::Debug for RestoreHandleClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RestoreHandleClock")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

#[cfg_attr(
    any(not(feature = "data-path"), feature = "bed-file-identity"),
    allow(
        dead_code,
        reason = "only a product data-path start serves the restore stage methods"
    )
)]
impl RestoreHandleClock {
    /// The clock of storage node `node` on `read` (the product start's `nv_stx_kernel_clock::read`; tests feed
    /// readings).
    pub(crate) fn with_source(
        node: nv_stx_types::id::NodeId,
        read: fn() -> io::Result<KernelClockReading>,
    ) -> Self {
        Self { node, read }
    }

    /// `[lower, upper]` from one kernel reading, `None` unless synchronised within [`SYNC_MAX_ERROR_US`].
    pub(crate) fn now(&self) -> Option<nv_stx_locks::time::QualifiedNow> {
        use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, UnixMillis};
        // SEAM-06 OD-LK-25: widened to restore-handle issuance and expiry only (XO, 23 Nov 2026), refuse-only
        let (lower, upper) = interval_ms((self.read)())?;
        // generation 1 and evidence 1, as nv-stx-lb's synced producer (the policy and evidence records arrive later,
        // with the SEAM-26 time source)
        QualifiedNow::new(
            UnixMillis::from_millis(i64::try_from(lower).ok()?),
            UnixMillis::from_millis(i64::try_from(upper).ok()?),
            nv_stx_types::generation::TimePolicyGeneration::new(1)?,
            TimeEvidenceId::new(1)?,
            self.node,
        )
        .ok()
    }
}

/// What a product start verified, held for the process's life.
pub(crate) struct ProductStart {
    /// Storage's product identity, the one the acceptor runs on.
    #[cfg_attr(
        feature = "bed-file-identity",
        allow(dead_code, reason = "a bed build never starts a product acceptor")
    )]
    pub(crate) identity: Identity,
    /// The installed rings, `s3-credential-seal` then `cp019-token-root`; moved into the product META host's ports
    /// (`product_rings`) when it is built, so the key bytes are held once.
    pub(crate) rings: Vec<RingInstall>,
    /// The checked first-tenant statement, for the first-tenant start (P6).
    pub(crate) bootstrap: Option<Checked>,
    /// Step 5: the catalog's stand-ins, for the pools' rows and P5b's product META host.
    #[cfg(feature = "provider-cp-019")]
    #[cfg_attr(
        any(not(feature = "provider-cp-014"), feature = "bed-config-source"),
        allow(
            dead_code,
            reason = "only a product build's pools read it until P5b's product META host takes it"
        )
    )]
    pub(crate) catalog: nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns,
    /// Step 6: the product META host's identity half; `None` when `identity.store` names no meta-plane credential.
    #[cfg(feature = "provider-cp-019")]
    pub(crate) meta: Option<crate::product_meta::ProductIdentity>,
}

/// A configured statement after its check (step 4).
pub(crate) enum Checked {
    /// Verified in its window (boxed: the statement carries the root's login and verifier, P9 root login).
    Current(Box<VerifiedBootstrap>),
    /// Expired, every other check passed: its payload digest only.
    Expired([u8; 32]),
}

impl Checked {
    /// The statement's payload digest, the latch's key fact.
    pub(crate) fn digest(&self) -> [u8; 32] {
        match self {
            Checked::Current(v) => v.payload_digest(),
            Checked::Expired(d) => *d,
        }
    }
}

/// Step 4 at the caller's synchronised time `now_ms`.
///
/// # Errors
/// Every [`BootstrapError`] of [`verify_bootstrap`] but `Expired`, and for an expired statement every error of
/// [`verify_bootstrap_digest`].
pub(crate) fn check_statement(
    bytes: &[u8],
    bundle: &VerifiedTrustBundle,
    now_ms: u64,
) -> Result<Checked, BootstrapError> {
    match verify_bootstrap(bytes, bundle, now_ms) {
        Ok(v) => Ok(Checked::Current(Box::new(v))),
        // an expired statement is never acted on (XO ruling, 10 November 2026): its digest may only match a latch
        Err(BootstrapError::Expired) => {
            Ok(Checked::Expired(verify_bootstrap_digest(bytes, bundle)?))
        }
        Err(e) => Err(e),
    }
}

/// Why a product start was refused; it reads as its reason.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Step 1: no synchronised time yet. Exit 75: the unit is restarted until the clock syncs.
    Unsynced(String),
    /// Steps 2-6: exit 78, never restarted.
    Config(String),
    /// Step 2 (WP-D3-17 L2a review M3): the decision the agent served was refused (every other input loaded). Never 78:
    /// `serve::product_prestart` falls back to the provisioned file in a `dev-*` domain and otherwise exits 75 (the agent
    /// may serve a usable one after a restart).
    Served(String),
}

impl core::ops::Deref for Refused {
    type Target = str;
    fn deref(&self) -> &str {
        match self {
            Refused::Unsynced(s) | Refused::Config(s) | Refused::Served(s) => s,
        }
    }
}

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self)
    }
}

/// Runs steps 1-6 at `clock` (the product's [`synced_clock`]; tests inject one). Step 5 refuses nothing.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn check(
    store: &IdentityStore,
    catalog: Option<&CatalogConfig>,
    clock: Clock,
) -> Result<ProductStart, Refused> {
    check_with(store, catalog, clock, None)
}

/// [`check`] with storage's decision `served` by the agent in place of the provisioned `identity.store.admission_result`
/// (WP-D3-17 L2; `Identity::load_product_from`); `None` reads the file. Which one a start may use is
/// `serve::product_prestart`'s rule.
pub(crate) fn check_with(
    store: &IdentityStore,
    catalog: Option<&CatalogConfig>,
    clock: Clock,
    served: Option<&[u8]>,
) -> Result<ProductStart, Refused> {
    let (now_ms, _) = clock();
    if now_ms == 0 {
        return Err(Refused::Unsynced(
            "identity.store: the kernel clock is unsynchronised or its maximum error is over 5 s \
             (SEAM-06 OD-LK-25 widened); storage is not started"
                .into(),
        ));
    }
    // step 2: a refusal of the agent-served decision itself is told apart from a configuration error
    let (identity, si) = Identity::load_product_classified(store, clock, "kernel-synced", served)
        .map_err(|e| {
        let why = format!("product identity refused: {}", e.refused);
        if served.is_some() && e.decision {
            Refused::Served(why)
        } else {
            Refused::Config(why)
        }
    })?;
    check_at(store, catalog, identity, si, now_ms).map_err(Refused::Config)
}

/// Steps 3-6 at a synchronised `now_ms`, over step 2's identity.
fn check_at(
    store: &IdentityStore,
    catalog: Option<&CatalogConfig>,
    identity: Identity,
    si: nv_stx_identity::service_identity::ServiceIdentity,
    now_ms: u64,
) -> Result<ProductStart, String> {
    let Some(paths) = &store.secret_rings else {
        return Err(
            "identity.store.secret_rings: required with a product identity (P9 ring delivery)"
                .into(),
        );
    };
    let mut rings = Vec::with_capacity(2);
    for (purpose, path, key) in [
        (
            RingPurpose::S3CredentialSeal,
            &paths.s3_credential_seal,
            "identity.store.secret_rings.s3_credential_seal",
        ),
        (
            RingPurpose::Cp019TokenRoot,
            &paths.cp019_token_root,
            "identity.store.secret_rings.cp019_token_root",
        ),
    ] {
        // SEAM-13 INV-ID-50: the ring-recipient key opens ring envelopes only; install_ring_file refuses the svc key
        let r = install_ring_file(
            &si,
            path,
            &store.ring_key,
            purpose,
            RingScope::Cluster,
            now_ms,
        )
        .map_err(|e| format!("{key}: {e}"))?;
        rings.push(r);
    }
    let bootstrap = match &store.bootstrap_statement {
        None => None,
        Some(p) => Some(read_statement(p, si.bundle(), now_ms)?),
    };
    #[cfg(feature = "provider-cp-019")]
    let catalog = crate::catalog_source::stand_ins(catalog, si.bundle());
    #[cfg(not(feature = "provider-cp-019"))]
    if catalog.is_some() {
        // no metadata provider in this build: nothing reads the catalog, and the pools refuse every mount
        tracing::error!(
            key = crate::config::CATALOG_KEY,
            "metadata catalog configured in a build without CP-019; no stand-in is served"
        );
    }
    // step 6 (S1.23 P3b): the META host's identity half over step 2's own ServiceIdentity, never a second load
    #[cfg(feature = "provider-cp-019")]
    let meta = match &store.meta {
        None => None,
        Some(m) => Some(crate::product_meta::identity(si, m, now_ms).map_err(|e| e.to_string())?),
    };
    Ok(ProductStart {
        identity,
        rings,
        bootstrap,
        #[cfg(feature = "provider-cp-019")]
        catalog,
        #[cfg(feature = "provider-cp-019")]
        meta,
    })
}

/// Step 4 on the statement file at `path` (`identity.store.bootstrap_statement`), under `bundle` at `now_ms`; the
/// start and `check-front` read it alike.
///
/// # Errors
/// The file unread, or [`check_statement`]'s refusal, naming the key.
pub(crate) fn read_statement(
    path: &Path,
    bundle: &VerifiedTrustBundle,
    now_ms: u64,
) -> Result<Checked, String> {
    let bytes = read_capped(path, BOOTSTRAP_CAP)
        .map_err(|e| format!("identity.store.bootstrap_statement: {e}"))?;
    check_statement(&bytes, bundle, now_ms)
        .map_err(|e| format!("identity.store.bootstrap_statement: {e}"))
}

/// A regular file (never a symlink) of at most `cap` bytes.
fn read_capped(path: &Path, cap: usize) -> Result<Vec<u8>, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err("not a regular file".into());
    }
    let limit = u64::try_from(cap).unwrap_or(u64::MAX);
    let mut out = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(limit.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() > cap {
        return Err(format!("larger than {cap} bytes"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(state: i32, status: i32, max_error_us: i64) -> io::Result<KernelClockReading> {
        Ok(KernelClockReading {
            realtime_ns: 1_800_000_000_000_000_123,
            state,
            status,
            max_error_us,
            est_error_us: 0,
        })
    }

    /// The gate: unsynchronised (either sign), an error over 5 s, a negative error or a failed read give no time; a
    /// synchronised reading gives `ms + ceil(err) + 1`.
    #[test]
    fn the_start_clock_is_the_upper_bound_only_while_synchronised() {
        assert!(gate(reading(nv_stx_kernel_clock::TIME_ERROR, 0, 1000)).is_none());
        assert!(gate(reading(0, nv_stx_kernel_clock::STA_UNSYNC, 1000)).is_none());
        assert!(gate(reading(0, 0, SYNC_MAX_ERROR_US + 1)).is_none());
        assert!(gate(reading(0, 0, -1)).is_none());
        assert!(gate(Err(io::Error::other("no"))).is_none());
        let (ms, _) = gate(reading(0, 0, 1500)).unwrap();
        assert_eq!(ms, 1_800_000_000_000 + 2 + 1);
        let (ms, _) = gate(reading(0, 0, SYNC_MAX_ERROR_US)).unwrap();
        assert_eq!(ms, 1_800_000_000_000 + 5000 + 1);
    }

    fn synced_1500() -> io::Result<KernelClockReading> {
        reading(0, 0, 1500)
    }
    fn unsynced() -> io::Result<KernelClockReading> {
        reading(0, nv_stx_kernel_clock::STA_UNSYNC, 1000)
    }

    /// (S4.18 T4-3d, the XO's OD-LK-25 ruling (c)) The restore-handle clock: both bounds from one reading, the upper
    /// bound the start gate's own, the lower `ms - ceil(err)`; unsynchronised or over the bound gives nothing.
    #[test]
    fn t43d_restore_handle_clock_is_one_readings_interval_only_while_synchronised() {
        assert_eq!(
            interval_ms(reading(0, 0, 1500)),
            Some((1_800_000_000_000 - 2, 1_800_000_000_000 + 2 + 1))
        );
        assert_eq!(
            interval_ms(reading(0, 0, 1500)).map(|(_, u)| u),
            gate(reading(0, 0, 1500)).map(|(u, _)| u)
        );
        for r in [
            reading(nv_stx_kernel_clock::TIME_ERROR, 0, 1000),
            reading(0, nv_stx_kernel_clock::STA_UNSYNC, 1000),
            reading(0, 0, SYNC_MAX_ERROR_US + 1),
            reading(0, 0, -1),
            Err(io::Error::other("no")),
        ] {
            assert!(interval_ms(r).is_none());
        }
        let node = nv_stx_types::id::NodeId::from_bytes([0x4E; 16]).unwrap();
        let now = RestoreHandleClock::with_source(node, synced_1500)
            .now()
            .unwrap();
        assert_eq!(now.lower().as_millis(), 1_800_000_000_000 - 2);
        assert_eq!(now.upper().as_millis(), 1_800_000_000_000 + 3);
        assert!(
            RestoreHandleClock::with_source(node, unsynced)
                .now()
                .is_none()
        );
    }
}
