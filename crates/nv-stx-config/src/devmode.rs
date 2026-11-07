//! The node mode of the development-mode state machine (SEAM-19 §3.21): the values, their `u8` tags and their text
//! forms. SEAM-19 owns all three; this module is the one Rust home every consumer uses (L1 `nv-stx-mgmt-api`, L2
//! `nv-stx-identity` for `IdentityFloors.mode`, SEAM-13 §3.3), because an L1 or L2 crate cannot depend on the agent
//! service crate (SEAM-01 §3.3; OD-DEP-29).
//!
//! Only the states are here. The transitions and the preconditions stay with the agent's development-mode state
//! machine (`services/nv-stx-agent/src/devmode.rs`, SEAM-19 §3.21); the payload of host-journal record
//! `0x8050 DevelopmentModeTransition` is [`crate::devmode_record`]. A reader that needs the mode reads a journal with no
//! `0x8050` frame as [`NEVER_ENTERED`], and the last decodable `0x8050` frame otherwise; a frame of an unknown
//! `payload_version`, or one its codec refuses, is undecodable, so management-only, never `Production` (SEAM-19 §3.21,
//! the floor reading of `0x8050`).
//!
//! Two things this enum never is:
//! - `NodeMode::code()` is never written to SEAM-13 admission-decision key 20 `mode`, which has its own codes
//!   (1 production, 2 development; SEAM-13 §3.10);
//! - mode is never a configuration key (SEAM-19 INV-DEP-14), so no configuration struct carries a `NodeMode`.

use nv_stx_types::generation::DevelopmentEpoch;
use serde::{Deserialize, Serialize};

/// The node mode (SEAM-19 §3.21). The `u8` tag is the SEAM-23 channel status field 12 value; the serde text is the
/// SEAM-17 wire value. Both are append-only: a new state is a SEAM-19 change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum NodeMode {
    /// SEAM-19 §3.21: the production verification policy is in force (not a claim of production readiness).
    Production = 0,
    /// SEAM-19 §3.21: preconditions passed; production admission denied; not yet accepting unsigned code.
    EnteringDevelopment = 1,
    /// SEAM-19 §3.21: unsigned admission and development capabilities allowed under the epoch.
    Development = 2,
    /// SEAM-19 §3.21: stopping debug and test work, fencing, revoking.
    Disabling = 3,
    /// SEAM-19 §3.21: requalification pending; management and recovery only, data readiness false.
    ProductionIneligible = 4,
}

/// The mode and epoch of a node that never entered development mode: `Production` and `DevelopmentEpoch` 1 (SEAM-19
/// §3.21: "1 = never entered"). The floor reading of a journal that holds no `0x8050` frame.
pub const NEVER_ENTERED: (NodeMode, DevelopmentEpoch) =
    (NodeMode::Production, DevelopmentEpoch::FIRST);

impl NodeMode {
    /// Every mode, in tag order.
    pub const ALL: [NodeMode; 5] = [
        NodeMode::Production,
        NodeMode::EnteringDevelopment,
        NodeMode::Development,
        NodeMode::Disabling,
        NodeMode::ProductionIneligible,
    ];

    /// The SEAM-19 §3.21 `u8` tag.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The mode with tag `code`; an unknown tag is `None`, never a default. It takes the decoded CBOR integer as a
    /// `u64` (as `updater_journal` and `upgrade_record` do), so a caller never narrows first: `256 as u8` would read as
    /// 0, `Production`.
    #[must_use]
    pub fn from_code(code: u64) -> Option<Self> {
        NodeMode::ALL
            .into_iter()
            .find(|m| u64::from(m.code()) == code)
    }

    /// The SEAM-17 wire text (snake_case).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            NodeMode::Production => "production",
            NodeMode::EnteringDevelopment => "entering_development",
            NodeMode::Development => "development",
            NodeMode::Disabling => "disabling",
            NodeMode::ProductionIneligible => "production_ineligible",
        }
    }
}
