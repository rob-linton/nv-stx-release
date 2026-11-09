//! The built-in management host (SEAM-17; WP-D0-05 PR-1): the node identity it serves ([`identity`]) and the
//! `agent.mgmt` listener ([`listener`]). Routes, sessions and the local sockets arrive with local accounts and node
//! bootstrap (PR-2, PR-3).

pub(crate) mod admin;
pub(crate) mod audit_read;
pub(crate) mod claim_audit;
pub(crate) mod console;
pub(crate) mod console_audit;
pub(crate) mod console_channel;
pub(crate) mod console_contact;
#[cfg(test)]
pub(crate) mod console_double;
pub(crate) mod console_poll;
pub(crate) mod console_seal;
pub(crate) mod core_audit;
// GET /v1/events: the audit records as server-sent events (SEAM-17 owner rulings G1-R6..R9)
pub(crate) mod events;
pub(crate) mod identity;
pub(crate) mod listener;
pub(crate) mod local;
// GET /v1/system/nodes/{node_id}/inventory and the support bundle (SEAM-17 owner rulings G2-R1..R5)
pub(crate) mod inventory;
// GET /v1/system/logs: the agent's own nvstx.log.v1 file (SEAM-17 owner rulings G1-R3..R5)
pub(crate) mod log_read;
pub(crate) mod operations;
pub(crate) mod package;
pub(crate) mod package_audit;
// S1.18 slice 1: the CP-023 provider supervisor behind the services list
pub(crate) mod providers;
pub(crate) mod search;
pub(crate) mod session;
pub(crate) mod session_audit;
pub(crate) mod trust_record;
// WP-D1-03 T6a: the core-upgrade routes (plan, start, view) on agent.mgmt and over the console channel
pub(crate) mod upgrades;
