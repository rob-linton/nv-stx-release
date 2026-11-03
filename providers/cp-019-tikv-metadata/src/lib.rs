//! `nv-stx-cp-019-tikv-metadata`: CP-019 provider (static); implements SEAM-03.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! WP-M0-11 task 1 adds `client`: the pinned, vendored TiKV client's configuration (meta-plane mTLS only) and the
//! process crypto-provider precondition. The broker arrives with WP-M0-11 task 3.
//! D36 WP-D0-14 S2-min-a adds `authority`: `TikvAuthority`, the SEAM-03 0.11 §3.7a `MetadataAuthority`/`GuardedTxn`
//! subset over that client.
//! D36 D12 part 2a adds `lb_adapter`: the nv-stx-lb metadata adapter server (SEAM-03 §3.16), `LookupCredential` first.
#![forbid(unsafe_code)]

pub mod authority;
pub mod client;
pub mod lb_adapter;
/// The LB adapter's skeleton fixture: `cfg(test)` or the sealed `test-doubles` feature only (SEAM-01 INV-WS-40).
#[cfg(any(test, feature = "test-doubles"))]
pub mod test_doubles;
/// The scoped-token envelope's sealing and opening (SEAM-03 §3.10, 0.19; D36 D12 part 4a).
pub mod token_seal;
