//! NET refusals with their registered SEAM-20 codes (domain 0x0C, `schemas/errors/net.v1.toml`; SEAM-12 §6).

use nv_stx_errors::{ErrorCode, NvStxError, net};

use crate::plane::NetworkPlane;

/// Why a bind was not planned (SEAM-12 §3.4). Each variant is one registered `NET_*` code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetError {
    /// §3.4 step 2: the node has no binding for the listener's plane; the listener stays absent and the service
    /// reports the feature unavailable, never a restart loop.
    PlaneUnconfigured {
        /// The plane with no binding.
        plane: NetworkPlane,
    },
    /// §3.4 step 3: a wildcard, unspecified, multicast, broadcast or empty address.
    WildcardForbidden,
    /// §3.2: an override address that is not one of the plane binding's addresses; no substitute is chosen.
    AddressAbsent,
    /// §3.4 step 4: the listener's plane may not use this interface (a `Platform` interface, or `Fabric`/`ClientRdma`
    /// on a `Management` interface).
    PlaneForbidden {
        /// The listener's plane.
        plane: NetworkPlane,
    },
    /// An interface name that is empty, a wildcard (`any`, `*`) or longer than 15 bytes (§3.2 `IfName`).
    InterfaceName,
    /// §3.4 unix half (0.8): the listener has no registry socket mode, a mode with an "other" bit, a group bit for a
    /// socket that keeps the process's own group, or the plan or transport is not a unix stream.
    SocketModeInvalid,
    /// §3.4 unix half: the socket path or its directory is unsafe (absolute or `..` path; directory missing, a
    /// symlink, not ours or writable by others; a non-socket at the path, left untouched).
    SocketPathUnsafe,
    /// §3.4 unix half: a socket at the path still accepts connections; it is never stolen.
    SocketInUse,
    /// §3.4 unix half: the kernel refused the socket's group (`EPERM`: this process is not a member).
    SocketGroupDenied,
    /// §3.4 unix half: after `chmod`, the socket's type, owner, group or mode is not the one asked for.
    SocketVerifyFailed,
    /// §3.4 unix half: a SEAM-19 §3.9 group name is not exactly one well-formed `/etc/group` entry, or is gid 0.
    GroupUnresolved,
    /// §3.4 unix half: the row's socket path is a per-role template (`<role>`, 0x0005 `svc.supervisor`) and the
    /// process's role is not one of the role services the row names (nv-stx-lb, nv-stx-storage, nv-stx-kms). The
    /// service exits 78 (configuration).
    SocketRoleUnknown,
    /// §3.4 unix half: an OS call failed (`op` names it; `errno` is the raw value, 0 when none). Operator detail only.
    SocketIo {
        /// The failing call.
        op: &'static str,
        /// The raw OS error.
        errno: i32,
    },
    /// §3.5 (WP-D3-29 task 2 slice 2): nothing under the grant may be dialled (`reason` says why; operator detail).
    EgressDenied {
        /// Why.
        reason: EgressDenial,
    },
    /// §3.5: a redirect under a grant whose `RedirectPolicy` is `Deny`.
    EgressRedirectDenied,
    /// §3.5: every authorized address refused or timed out the connection (a dependency failure, not a policy one).
    EgressUnreachable,
}

/// Why [`NetError::EgressDenied`] refused a dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EgressDenial {
    /// The grant expired.
    Expired,
    /// The target is not the grant's destination (another name, port or address; an IP literal as a name), or a
    /// policy's permit named another address.
    Mismatch,
    /// The name did not resolve, or resolved to no address at the grant's port.
    Unresolved,
    /// Loopback, link-local, multicast, unspecified, broadcast or another non-unicast block: never dialled.
    Forbidden,
    /// Private or ULA space reached through a DNS name; only a literal grant admits it.
    PrivateByName,
}

impl EgressDenial {
    /// The reason's name, for the one log line a refusal writes (S4.22 S2b-2: grant identity and reason only).
    pub const fn as_str(self) -> &'static str {
        match self {
            EgressDenial::Expired => "expired",
            EgressDenial::Mismatch => "mismatch",
            EgressDenial::Unresolved => "unresolved",
            EgressDenial::Forbidden => "forbidden",
            EgressDenial::PrivateByName => "private_by_name",
        }
    }
}

impl NetError {
    /// The registered SEAM-20 code.
    pub fn code(self) -> ErrorCode {
        match self {
            NetError::PlaneUnconfigured { .. } => net::NET_BIND_PLANE_UNCONFIGURED,
            NetError::WildcardForbidden | NetError::InterfaceName => {
                net::NET_BIND_WILDCARD_FORBIDDEN
            }
            NetError::AddressAbsent => net::NET_BIND_ADDRESS_ABSENT,
            NetError::PlaneForbidden { .. } => net::NET_BIND_PLANE_FORBIDDEN,
            NetError::SocketInUse => net::NET_BIND_PORT_IN_USE,
            NetError::SocketModeInvalid
            | NetError::SocketPathUnsafe
            | NetError::SocketGroupDenied
            | NetError::SocketVerifyFailed
            | NetError::GroupUnresolved
            | NetError::SocketRoleUnknown => net::NET_BIND_SOCKET_UNSAFE,
            NetError::SocketIo { .. } => net::NET_BIND_SOCKET_FAILED,
            NetError::EgressDenied { .. } => net::NET_EGRESS_DENIED,
            NetError::EgressRedirectDenied => net::NET_EGRESS_REDIRECT_DENIED,
            NetError::EgressUnreachable => nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE,
        }
    }
}

impl From<NetError> for NvStxError {
    fn from(e: NetError) -> NvStxError {
        NvStxError::builder(e.code()).build()
    }
}
