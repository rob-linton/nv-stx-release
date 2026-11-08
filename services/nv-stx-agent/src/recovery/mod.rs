//! The node's recovery surface (SEAM-17 §3.19; WP-D1-18). Slice 1a provisions the recovery policy ([`policy`]):
//! `POST|GET /local/v1/recovery/policy` on `agent.mgmt.local`, node-root only, and the `0x8012` record. Nothing consumes
//! the policy yet: the recovery socket, challenge and session arrive with slice 1b.

pub(crate) mod policy;

#[cfg(test)]
mod tests;
