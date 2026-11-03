//! Node scope (SEAM-14 §3.1 `src/node.rs`, §3.19): node roles, bootstrap, recovery and console-delegate rules.
//!
//! So far [`bootstrap`], the node activation claim consumed once (WP-D0-05 slice S3d). The `NodeAdminEvaluator`, the
//! node roles, the recovery identity and the console-delegate rules arrive with their slices.

pub mod bootstrap;
