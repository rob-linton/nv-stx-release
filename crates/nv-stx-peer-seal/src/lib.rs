//! `nv-stx-peer-seal`: the sealed peer credential of a local socket (SEAM-12 §3.19, 0.8; INV-NET-39).
//!
//! A [`PeerCred`] is the kernel's `SO_PEERCRED` answer for a connection that `nv_stx_net::bind`'s unix listener
//! accepted. SEAM-14 §3.19 S4-1 builds `ClaimProof::LocalRoot` from it, so it must not be forgeable from a number: its
//! fields are private, it has no `Default`, and its one constructor, [`PeerCred::from_socket_peer`], can be called only
//! by nv-stx-net. Three fences hold that:
//! - the constructor takes a [`NetSeal`], and nv-stx-net never re-exports that type, so no other package can name it:
//!   rustc refuses `nv_stx_peer_seal::NetSeal` in a crate that does not depend on this one, whatever the call site
//!   looks like (a macro that pastes `$a::$b` included);
//! - SEAM-01's `dependency-policy.toml` `[first-party.confined]` lets only nv-stx-net (and later consumers of the
//!   type it names) depend on this crate;
//! - check-layers refuses the name `NetSeal`, and `PeerCred::from_socket_peer` by every textual route (path,
//!   qualified path, `impl … for`, rename, macro metavariable), in every package except nv-stx-net and this one
//!   (SEAM-01 CT-WS-72), which holds a consumer that has an edge.
//!
//! The type is neither `Clone` nor `Copy` (nv-stx7's #670 review MED-2): a credential is never duplicated. SEAM-14
//! §3.19 S4-1's `node-root` proof is the `SO_PEERCRED` check of this request's peer. Tying each proof to the live
//! connection it was read from (a type owning the stream and its credential, the proof taken only through it) is a
//! condition on WP-D0-05 S4c-2b, which adds the proof; until then nothing builds one (SEAM-12 §3.19). It is unrelated to
//! `nv_stx_transport::local_ipc::peer::PeerCred`, whose public fields make it unfit as proof (SEAM-14 CT-AUZ-69).
//!
//! ```compile_fail
//! // one credential per connection: no Copy
//! fn copies<T: Copy>() {}
//! copies::<nv_stx_peer_seal::PeerCred>();
//! ```
//!
//! ```compile_fail
//! // and no Clone
//! fn clones<T: Clone>() {}
//! clones::<nv_stx_peer_seal::PeerCred>();
//! ```
//!
//! ```compile_fail
//! let forged = nv_stx_peer_seal::PeerCred { uid: 0, gid: 0, pid: 1 };
//! ```
//!
//! ```compile_fail
//! let forged: nv_stx_peer_seal::PeerCred = Default::default();
//! ```
//!
//! ```
//! // nv-stx-net's accept is the only production caller; this doctest is the crate's own
//! use nv_stx_peer_seal::{NetSeal, PeerCred};
//! let c = PeerCred::from_socket_peer(NetSeal::new(), 0, 0, 4242);
//! assert!(c.is_root());
//! assert_eq!((c.uid(), c.gid(), c.pid()), (0, 0, 4242));
//! ```
//!
//! ```compile_fail
//! // forgery: the seal has a private field, is #[non_exhaustive] and has no Default
//! let s = nv_stx_peer_seal::NetSeal(());
//! let c = nv_stx_peer_seal::PeerCred::from_socket_peer(s, 0, 0, 1);
//! ```
#![forbid(unsafe_code)]
#![no_std]

/// The proof that the caller may build a [`PeerCred`]: a value only code that can name this crate can make, which
/// SEAM-01's `[first-party.confined]` row limits to nv-stx-net. nv-stx-net never re-exports it, never returns it and
/// never stores it (SEAM-12 INV-NET-39).
///
/// Two locks keep a struct literal from building it outside this crate: the private field and `#[non_exhaustive]`
/// (either alone suffices, so a mutant must remove both, as SEAM-01 0.66's mint token). They do not stop
/// [`NetSeal::new`], which is public: the seal proper is that only a package with an edge to this crate can name it.
/// rustc enforces that while nv-stx-net is the only dependent; once the confinement row admits another package for
/// the [`PeerCred`] type, `check-layers` CT-WS-72 refuses the name `NetSeal` there. Limit: `unsafe` code could still
/// forge one (`transmute`, `zeroed`); `unsafe` is confined by SEAM-01's unsafe allowlist, and no allowlisted module
/// names it. The seal is zero-sized, so SEAM-01 0.69's "Buffer seal and `unsafe`" route applies too: a generic `pub`
/// item in an allowlisted module that returns a `T` out of nothing would let a package with an edge here produce one
/// by inference without naming it. That rule holds it: no allowlisted module exports such an item, and every new
/// allowlisted module gets SEAM-01 owner review.
#[derive(Debug)]
#[non_exhaustive]
pub struct NetSeal(());

impl NetSeal {
    /// A seal for one [`PeerCred::from_socket_peer`] call.
    // no Default on purpose: `Default::default()` would let type inference build a seal without naming it
    #[allow(clippy::new_without_default)]
    #[must_use]
    pub const fn new() -> NetSeal {
        NetSeal(())
    }
}

/// The kernel's `SO_PEERCRED` view of an accepted local connection: the peer's uid, gid and pid at `connect` time.
/// Not `Clone` or `Copy`: one credential per accepted connection (SEAM-12 INV-NET-39).
#[derive(Debug, PartialEq, Eq)]
pub struct PeerCred {
    uid: u32,
    gid: u32,
    pid: i32,
}

impl PeerCred {
    /// Wraps the kernel's answer. Only nv-stx-net calls this, right after `accept`, with the values
    /// `getsockopt(SO_PEERCRED)` returned for that connection (SEAM-12 INV-NET-39; check-layers CT-WS-72). The seal is
    /// consumed.
    #[must_use]
    pub const fn from_socket_peer(seal: NetSeal, uid: u32, gid: u32, pid: i32) -> PeerCred {
        let NetSeal(()) = seal;
        PeerCred { uid, gid, pid }
    }

    /// The peer's effective uid.
    #[must_use]
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// The peer's effective gid.
    #[must_use]
    pub const fn gid(&self) -> u32 {
        self.gid
    }

    /// The peer's pid at `connect` time (the kernel's `pid_t`).
    #[must_use]
    pub const fn pid(&self) -> i32 {
        self.pid
    }

    /// Whether the peer runs as uid 0.
    #[must_use]
    pub const fn is_root(&self) -> bool {
        self.uid == 0
    }
}
