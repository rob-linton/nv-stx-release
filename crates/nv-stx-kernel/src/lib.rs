//! `nv-stx-kernel`: authority, scoped capabilities, publication and protection guards, fencing, buffer and resource lifetimes; owns no seam (SEAM-01 §3.5).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate. So far: [`authority`], minting the trusted
//! `RequestContext` from authenticated namespace authority (WP-D0-13 task 1, SEAM-02 §3.13, INV-DM-09); and, behind
//! feature `buffers`, [`resources`]: the host-memory buffer broker (WP-D0-13 S1.2, SEAM-09 §3.4-§3.6); and, always
//! compiled, [`ids`]: minting the kernel-issued ID kinds from caller-supplied entropy, each kernel-linked service only
//! the kinds SEAM-02 §3.2 gives it (`ids::mint::<Issuer, Kind>`; the all-kinds issuer `Storage` only under feature
//! `object`; SEAM-01 0.53, SEAM-02 0.29); and, behind feature `object`, [`placement`]: the placement guard that
//! validates a CP-013 proposal (SEAM-11 §3.20, the `local-dev` subset; WP-D0-15 task 5); and, behind feature `object`,
//! [`publication`]: the required-receipt aggregation and release decision (SEAM-05 §3.13; WP-D2-03 task 2).
#![forbid(unsafe_code)]

pub mod authority;
// P9 9b-2: the first-tenant bootstrap funnel, the one draw site of the first TenantId and NamespaceId
#[cfg(feature = "bootstrap-mint")]
pub mod bootstrap;
// the buffer seal's compile-fail cases (CT-WS-66, SEAM-01 0.69); doctests only, compiled in every feature set
#[cfg(doctest)]
pub mod buffer_seal_cases;
pub mod ids;
#[cfg(feature = "object")]
pub mod placement;
// S4.18 T2-1b: the checkpoint ticket IDs and the acceptance decision (SEAM-24 §3.8)
#[cfg(feature = "object")]
pub mod protection;
// WP-D2-03 task 2: required-receipt aggregation and the release decision (SEAM-05 §3.13; SEAM-16 §3.16.3)
#[cfg(feature = "object")]
pub mod publication;
// S3.6 slice 1a (nv-stx's SEAM-02 rulings Q1 and Q2): the tenant-create funnel, the one product draw site of a later
// TenantId (and its root PrincipalId), beside the bootstrap funnel and never sharing its draw
#[cfg(feature = "tenant-create-mint")]
pub mod tenant_create;
// `audit-spool` enables `buffers`, so `resources::audit` is compiled exactly when this module is
#[cfg(feature = "buffers")]
pub mod resources;
