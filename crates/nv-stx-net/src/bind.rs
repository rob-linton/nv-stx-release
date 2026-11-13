//! Bind planning: the pure half of the SEAM-12 §3.4 bind procedure (steps 2, 3, 4 and the port choice of step 6).
//!
//! [`plan_bind`] decides what a listener would bind, or why it may not, without creating a socket. The `Binder` that
//! performs the netlink address check (step 5) and creates the socket (steps 7-9) consumes the plan (WP-D0-16 P4b).
//! Since SEAM-12 0.8 its unix half exists: [`bind_unix`] opens a `Unix` plan's stream socket with the registry's mode
//! and the SEAM-19 §3.9 group, and [`UnixListenerHandle::accept`] returns each connection with the sealed
//! [`PeerCred`] (INV-NET-39, INV-NET-40). [`bind_unix_seqpacket`] is its seqpacket half (the same steps and checks,
//! one code path) for `UnixSeqpacket` rows, resolving a per-role path (`<role>`) from the process's own role, and
//! [`UnixSeqpacketListener::accept`] returns a [`UnixSeqpacketConn`] (one `send`/`recv` per packet) with its
//! [`PeerCred`]. The IP half is still P4b.

use core::net::{IpAddr, SocketAddr};

use crate::error::NetError;
use crate::plane::{IfName, InterfaceClass, NetworkPlane, NodeNetworkConfig};
use crate::registry::ListenerSpec;

/// What a listener would bind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindPlan {
    /// An IP listener on `addr`, which must be on `interface` at bind time (step 5, checked by the `Binder`).
    Inet {
        /// Address and port.
        addr: SocketAddr,
        /// The plane binding's interface.
        interface: IfName,
    },
    /// A Unix-domain socket at `path`, relative to the SEAM-19 runtime directory.
    Unix {
        /// The socket path.
        path: &'static str,
    },
    /// The listener stays absent: its override is disabled.
    Skip,
}

// SEAM-12 INV-NET-01: no wildcard, unspecified, multicast or broadcast address is ever bound
fn bindable(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => !(v.is_unspecified() || v.is_multicast() || v.is_broadcast()),
        IpAddr::V6(v) => !(v.is_unspecified() || v.is_multicast()),
    }
}

/// Plans the bind of `spec`'s `instance` on a node configured by `cfg`, whose plane interface the node inventory
/// classifies as `class`.
///
/// # Errors
/// The [`NetError`] of the first §3.4 rule that refuses: a missing plane binding, a wildcard or empty address or a
/// zero port, an override address outside the binding, or a plane the interface may not carry. Nothing else is ever
/// substituted (§3.2).
pub fn plan_bind(
    spec: &ListenerSpec,
    cfg: &NodeNetworkConfig,
    class: InterfaceClass,
    instance: u8,
) -> Result<BindPlan, NetError> {
    let ov = cfg.listener_override(spec.id, instance);
    if ov.is_some_and(|o| o.disabled) {
        return Ok(BindPlan::Skip);
    }
    if spec.transport.is_unix() {
        // A local socket has no address or port; its path is the registry's
        return match (spec.plane, spec.default_socket) {
            (NetworkPlane::Local, Some(path)) => Ok(BindPlan::Unix { path }),
            _ => Err(NetError::PlaneUnconfigured { plane: spec.plane }),
        };
    }
    // Step 2: no binding for the plane leaves the listener absent and the feature unavailable
    let binding = cfg
        .binding(spec.plane)
        .ok_or(NetError::PlaneUnconfigured { plane: spec.plane })?;
    // Step 3: the override address, else the binding's first address; never a wildcard, never a substitute
    let addr = match ov.and_then(|o| o.address) {
        Some(a) => {
            if !bindable(a) {
                return Err(NetError::WildcardForbidden);
            }
            if !binding.addresses.contains(&a) {
                return Err(NetError::AddressAbsent);
            }
            a
        }
        None => *binding
            .addresses
            .first()
            .ok_or(NetError::WildcardForbidden)?,
    };
    if !bindable(addr) {
        return Err(NetError::WildcardForbidden);
    }
    // Step 4: SEAM-12 INV-NET-23: nothing on a Platform interface; no Fabric or ClientRdma on Management
    let forbidden = match class {
        InterfaceClass::Platform => true,
        InterfaceClass::Management => {
            matches!(spec.plane, NetworkPlane::Fabric | NetworkPlane::ClientRdma)
        }
        InterfaceClass::Ordinary => false,
    };
    if forbidden {
        return Err(NetError::PlaneForbidden { plane: spec.plane });
    }
    // Step 6: the override port, else the registry's; port 0 would let the kernel pick, which §3.4 forbids
    let port = ov
        .and_then(|o| o.port)
        .or(spec.default_port)
        .ok_or(NetError::PlaneUnconfigured { plane: spec.plane })?;
    if port == 0 {
        return Err(NetError::WildcardForbidden);
    }
    Ok(BindPlan::Inet {
        addr: SocketAddr::new(addr, port),
        interface: binding.interface.clone(),
    })
}

// Linux only (SEAM-01 §3.15): SO_PEERCRED and SOCK_CLOEXEC/SOCK_NONBLOCK on socket(2) are Linux interfaces, and the
// crate also builds for the workstation targets, where the unix Binder does not exist
#[cfg(target_os = "linux")]
mod unix;
#[cfg(target_os = "linux")]
pub use nv_stx_peer_seal::PeerCred;
#[cfg(target_os = "linux")]
pub use unix::{
    UnixListenerHandle, UnixSeqpacketConn, UnixSeqpacketListener, bind_unix, bind_unix_seqpacket,
    connect_unix_seqpacket, group_gid, read_group_gid, resolve_socket_path,
};

#[cfg(test)]
mod tests;
// two attributes, not `cfg(all(test, ..))`: SEAM-01's test-only scan (`test_only_src_files`) honours a bare
// `#[cfg(test)]`, so the simulated unmapped `ProcessIds` there is test code to CT-WS-64
#[cfg(test)]
#[cfg(target_os = "linux")]
mod unix_tests;
