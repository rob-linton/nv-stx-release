//! The node's facts, from ONE probe snapshot through ONE constructor (nv-stx's SEAM-19 ruling on #527, 3 November
//! 2026): [`facts`] builds both the preflight's `NodeFacts` (§3.27) and artifact verification's `PlatformFacts`
//! (§3.15 step 5), so the fields they share take the same value by construction. The probes that fill a
//! [`ProbeSnapshot`] arrive with the agent's service main.
//!
//! Shared fields: kernel, glibc, BSP and DOCA come from one snapshot field each. The card is held twice in the
//! snapshot because the two structs name it differently: `PlatformFacts.card` is the model slug that artifact
//! manifests list in `target.cards` (`bf3-b3220`), the BOM identifies the card by part number, PSID and generation, and
//! no document yet maps one to the other (raised with the SEAM-19 owner).

use nv_stx_config::bom::NodeFacts;
use nv_stx_package::{DeploymentProfile, PlatformFacts};

/// What the probes read, once, at startup.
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
    /// The model slug artifact manifests list in `target.cards`.
    pub(crate) card_slug: String,
    pub(crate) card_part_number: String,
    pub(crate) card_psid: String,
    pub(crate) card_generation: String,
    pub(crate) execution_mode: String,
    pub(crate) firmware: String,
    pub(crate) systemd: String,
    pub(crate) cgroup_mode: String,
}

/// THE one constructor: both fact sets from one snapshot. Never build either elsewhere.
pub(crate) fn facts(s: &ProbeSnapshot) -> (NodeFacts, PlatformFacts) {
    let node = NodeFacts {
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
    };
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
        card: s.card_slug.clone(),
        // the installed set is the journal's, read with it (later slice); none at the preflight
        installed_abis: Default::default(),
        installed_dependencies: Vec::new(),
    };
    (node, platform)
}
