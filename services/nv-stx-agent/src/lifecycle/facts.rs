//! The node's facts, from ONE probe snapshot through ONE constructor (nv-stx's SEAM-19 rulings on #527/#544,
//! 3 November 2026): [`admit`] runs the §3.27 BOM preflight on the snapshot and, only if it passes, builds both the
//! preflight's `NodeFacts` and artifact verification's `PlatformFacts` (§3.15 step 5). The fields they share take one
//! value by construction:
//! - kernel, glibc, BSP and DOCA come from one snapshot field each;
//! - the card: `PlatformFacts.card` is the manifest card slug (`target.cards`, e.g. `bf3-b3220`), taken from the
//!   `card.slug` of the BOM that admitted the node, never derived from a probe. The BOM binds that slug to the part
//!   number, PSID and generation the preflight just compared.
//!
//! The probes that fill a [`ProbeSnapshot`] arrive with the agent's service main.

use nv_stx_config::bom::{BomExpectation, NodeFacts, preflight};
use nv_stx_package::{DeploymentProfile, PlatformFacts};

use super::StartupError;

/// What the probes read, once, at startup. There is no card slug here: probes never yield one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ProbeSnapshot {
    pub(crate) deployment_profile: DeploymentProfile,
    pub(crate) host_class: Option<String>,
    pub(crate) triple: String,
    pub(crate) cpu_features: Vec<String>,
    pub(crate) os: String,
    pub(crate) kernel: String,
    pub(crate) glibc: String,
    pub(crate) bsp: String,
    pub(crate) doca: Option<String>,
    pub(crate) card_part_number: String,
    pub(crate) card_psid: String,
    pub(crate) card_generation: String,
    pub(crate) execution_mode: String,
    pub(crate) firmware: String,
    pub(crate) systemd: String,
    pub(crate) cgroup_mode: String,
    /// The EC2 instance type on a generic host that is an EC2 instance; `None` otherwise (and on a card).
    pub(crate) instance_type: Option<String>,
    /// The CPU model name on a generic host; `None` on a card (not probed) and where the CPU reports none.
    pub(crate) cpu_model: Option<String>,
}

/// The node's preflight facts from the snapshot (no card slug: it is not compared).
fn node_facts(s: &ProbeSnapshot) -> NodeFacts {
    NodeFacts {
        part_number: s.card_part_number.clone(),
        psid: s.card_psid.clone(),
        generation: s.card_generation.clone(),
        execution_mode: s.execution_mode.clone(),
        firmware: s.firmware.clone(),
        bsp: s.bsp.clone(),
        doca: s.doca.clone(),
        kernel: s.kernel.clone(),
        glibc: s.glibc.clone(),
        systemd: s.systemd.clone(),
        cgroup_mode: s.cgroup_mode.clone(),
        // SEAM-19 OD-DEP-32: default (a), the host dimensions beside the card's, from the same snapshot
        host_class: s.host_class.clone(),
        instance_type: s.instance_type.clone(),
        cpu_model: s.cpu_model.clone(),
    }
}

/// The ABIs this binary itself implements, by manifest `abi` key: the management API it serves (SEAM-17 §5
/// `MGMT_API_ABI`), which SEAM-19 §3.15 step 6 compares an artifact's `abi.mgmt_api` with.
pub(crate) fn binary_abis() -> std::collections::BTreeMap<String, Vec<String>> {
    [(
        "mgmt_api".to_owned(),
        vec![nv_stx_mgmt_api::MGMT_API_ABI.to_owned()],
    )]
    .into_iter()
    .collect()
}

/// THE one constructor: the preflight against `bom`, then both fact sets from the one snapshot, with
/// `PlatformFacts.card` from the admitting BOM's slug. Never build either fact set elsewhere.
///
/// # Errors
/// [`StartupError::Platform`] (exit 69) when the snapshot does not match the BOM; no fact set is returned then.
pub(crate) fn admit(
    bom: &BomExpectation,
    s: &ProbeSnapshot,
) -> Result<(NodeFacts, PlatformFacts), StartupError> {
    let node = node_facts(s);
    preflight(bom, &node).map_err(StartupError::Platform)?;
    let platform = PlatformFacts {
        deployment_profile: s.deployment_profile,
        host_class: s.host_class.clone(),
        triple: s.triple.clone(),
        cpu_features: s.cpu_features.clone(),
        glibc: s.glibc.clone(),
        kernel: s.kernel.clone(),
        os: s.os.clone(),
        bsp: s.bsp.clone(),
        doca: s.doca.clone(),
        // the slug the admitting BOM binds to the part, PSID and generation just compared (never a probe value); empty
        // when a generic-host BOM admitted the node (SEAM-19 §3.28.2: a generic host has no card)
        card: bom.card_slug.clone(),
        // the journal's installed set joins this binary's own ABIs in a later slice
        installed_abis: binary_abis(),
        installed_dependencies: Vec::new(),
    };
    Ok((node, platform))
}
