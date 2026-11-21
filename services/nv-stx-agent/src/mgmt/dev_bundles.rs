//! The card's `dev.bundles.capture` (S2.13 PR-4, WP-D1-13): this card's typed contribution to a development session's
//! repro bundle. A read (XO ruling OQ2): no `operation_key`, no idempotency record and no card audit (SEAM-17 §3.18.4:
//! dev reads are not audited); nothing is written.
//!
//! It runs after the §3.12 checks of `dev.*` (`channel.dev`, the `pdk` role, group `dev`, the request's development
//! binding at the node's current `Development` epoch). Then, under the packages store's installation hold (its
//! development-mode read lock, then the journal), in this order, each refusal before the next step:
//! 1. the node is `Development` at the request's epoch, else `CON_MODE_EPOCH_STALE`;
//! 2. the store holds the admitted card facts, else `ERR_UNSUPPORTED`;
//! 3. the journal's `core_generation` and its installed set (each hosted instance's deciding `0x8032` record,
//!    [`provider_run::Fold::deciding`]) are read; an undecodable record is `ERR_INTERNAL` (fail closed);
//! 4. the session's live armed faults are read from the development-mode state's registry (none without
//!    `dev-failpoints`).
//!
//! The answer is typed only (SEAM-18 CT-TEL-04): IDs, digests, counters, the BOM's bounded ASCII versions and state
//! words. No free-form card text (a revoke reason, a failure's detail, the BOM's model or mode detail) is ever read
//! into it, so none can reach the console's bundle document. A fact that does not fit the wire's text rule makes the
//! encode fail: `ERR_INTERNAL`, never a truncated or escaped value.

use nv_stx_config::bom::NodeFacts;
use nv_stx_config::bootstrap::HOSTABLE_PROVIDERS;
use nv_stx_config::devmode::NodeMode;
use nv_stx_config::provider_run;
use nv_stx_console_proto::envelope::{
    DevBinding, DevBundleContribution, DevBundleFault, DevBundleInstalled, DevBundlePlatform,
    MAX_DEV_BUNDLE_INSTALLED,
};
use nv_stx_errors::{ErrorCode, con, err};
use nv_stx_types::ArtifactDigest;

use super::package::PackageHost;
use crate::devmode::ModeState;

// every hosted instance fits one answer
const _: () = assert!(HOSTABLE_PROVIDERS.len() <= MAX_DEV_BUNDLE_INSTALLED);
// every live armed fault of one session fits one answer
#[cfg(feature = "dev-failpoints")]
const _: () = assert!(
    super::console::faults::MAX_ARMED <= nv_stx_console_proto::envelope::MAX_DEV_BUNDLE_FAULTS
);

/// The node facts the preflight admitted and the BOM that admitted them (`lifecycle::facts::admit`, at agent start).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CardFacts {
    /// The admitted facts (the card dimensions and BSP empty on a generic host).
    pub(crate) node: NodeFacts,
    /// The BOM's card slug; empty for a generic-host BOM.
    pub(crate) card_slug: String,
    /// The BOM's `bom_digest` (the preset's `bom`).
    pub(crate) bom_digest: [u8; 32],
}

impl CardFacts {
    /// The facts of `node` admitted by the BOM of slug `card_slug` and `bom_digest` (64 lowercase hex digits, as the
    /// preset holds it); `None` when the digest is not that.
    pub(crate) fn new(node: NodeFacts, card_slug: String, bom_digest: &str) -> Option<Self> {
        let d: ArtifactDigest = format!("sha256:{bom_digest}").parse().ok()?;
        Some(Self {
            node,
            card_slug,
            bom_digest: d.0,
        })
    }

    /// The platform map: a value a generic host lacks (empty in [`NodeFacts`]) is absent (XO ruling OQ4).
    fn platform(&self) -> DevBundlePlatform {
        let card = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        let n = &self.node;
        DevBundlePlatform {
            card_slug: card(&self.card_slug),
            part_number: card(&n.part_number),
            psid: card(&n.psid),
            firmware: card(&n.firmware),
            bsp: card(&n.bsp),
            doca: n.doca.as_deref().and_then(card),
            kernel: n.kernel.clone(),
            execution_mode: card(&n.execution_mode),
            bom_digest: self.bom_digest,
        }
    }
}

/// `dev.bundles.capture` for the request's development binding `dev` (module doc). Blocking (the store's locks): run
/// it off the channel's task.
///
/// # Errors
/// The module doc's codes; `ERR_DEPENDENCY_UNAVAILABLE` when the journal or the mode cannot be read.
pub(crate) fn capture(
    p: &PackageHost,
    dev: &DevBinding,
) -> Result<DevBundleContribution, ErrorCode> {
    use nv_stx_mgmt_api::upgrade::Loaded;
    // read before the hold: the loaded core is the process's, not the journal's
    let loaded = match p.upgrade_sources().loaded() {
        Loaded::Known(d) => Some(d),
        Loaded::Unknown => None,
    };
    let now = tokio::time::Instant::now();
    p.install_txn(|t| {
        // the faults are read under the development-mode read lock the hold took, after the mode check
        let faults = || {
            p.devmode().map_or_else(Vec::new, |d| {
                d.session_faults(*dev.dev_session_id.as_bytes(), now)
            })
        };
        contribution(
            t.journal.frames(),
            t.mode,
            dev,
            loaded,
            p.card_facts().map(std::sync::Arc::as_ref),
            faults,
        )
    })
}

/// Steps 1-4 of the capture (module doc) over the journal's `frames` and the node's `mode`, with the loaded core
/// `loaded`, the admitted `card` facts and the session's armed `faults`.
pub(crate) fn contribution(
    frames: &[nv_stx_journal::frame::Frame],
    mode: ModeState,
    dev: &DevBinding,
    loaded: Option<[u8; 32]>,
    card: Option<&CardFacts>,
    faults: impl FnOnce() -> Vec<DevBundleFault>,
) -> Result<DevBundleContribution, ErrorCode> {
    // 1. development at the request's epoch
    if mode.mode != NodeMode::Development || mode.epoch.get() != dev.development_epoch.get() {
        return Err(con::CON_MODE_EPOCH_STALE);
    }
    // 2. the admitted facts
    let card = card.ok_or(err::ERR_UNSUPPORTED)?;
    // 3. the journal: fail closed on any record that does not decode
    let core_generation = crate::upgrade::start::core_generation(frames).ok_or_else(|| {
        tracing::error!("dev.bundles.capture: a core-upgrade record does not decode");
        err::ERR_INTERNAL
    })?;
    let fold = provider_run::fold(frames.iter().map(|f| {
        (
            f.seq,
            f.record_type,
            f.payload_version,
            f.payload.as_slice(),
        )
    }))
    .map_err(|e| {
        tracing::error!(
            f.seq = e.seq,
            "dev.bundles.capture: an installation record does not decode"
        );
        err::ERR_INTERNAL
    })?;
    let mut installed: Vec<DevBundleInstalled> = HOSTABLE_PROVIDERS
        .iter()
        .filter_map(|&i| {
            fold.deciding(i).map(|(_, r)| DevBundleInstalled {
                instance: i.to_owned(),
                artifact: ArtifactDigest(r.artifact),
                generation: r.generation,
                state: r.state.name().to_owned(),
            })
        })
        .collect();
    installed.sort_by(|a, b| a.instance.cmp(&b.instance));
    // 4. the session's armed faults
    Ok(DevBundleContribution {
        development_epoch: dev.development_epoch,
        loaded_core: loaded.map(ArtifactDigest),
        core_generation,
        platform: card.platform(),
        installed,
        faults: faults(),
        critical_keys: Vec::new(),
    })
}
