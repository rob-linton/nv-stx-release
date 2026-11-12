//! Node scope (SEAM-14 §3.1 `src/node.rs`, §3.19): node roles, bootstrap, recovery and console-delegate rules.
//!
//! So far [`bootstrap`], the node activation claim consumed once (WP-D0-05 slice S3d), and [`journal`], the host-journal
//! payload codec of the claim (`0x8023`) and of node-local accounts (`0x8060`) (WP-D0-05 slice S4b), and [`accounts`],
//! the constructor of an account a node administrator creates (S0.7 WP-M0-07 task 7). The
//! `NodeAdminEvaluator`, the node roles, the recovery identity and the console-delegate rules arrive with their slices.

pub mod accounts;
pub mod bootstrap;
pub mod journal;
