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
        }
    }
}

impl From<NetError> for NvStxError {
    fn from(e: NetError) -> NvStxError {
        NvStxError::builder(e.code()).build()
    }
}
