//! Network planes and node plane bindings (SEAM-12 §3.1-§3.2). Pure: no I/O.

use core::net::IpAddr;

use nv_stx_types::generation::ConfigGeneration;
use nv_stx_types::id::NodeId;

use crate::error::NetError;
use crate::registry::ListenerId;

/// The planes of §3.1 (codes append-only).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NetworkPlane {
    /// Same-node local IPC (`AF_UNIX`).
    Local = 0x00,
    /// The out-of-band management network.
    Management = 0x01,
    /// The S3 client-facing network.
    Frontend = 0x02,
    /// Control traffic between services and cards.
    Control = 0x03,
    /// The storage fabric (RDMA).
    Fabric = 0x04,
    /// Client-facing RDMA.
    ClientRdma = 0x05,
    /// KMS peer replication.
    KmsPeer = 0x06,
    /// Outbound Internet-facing connections.
    External = 0x07,
    /// BMC, RShim/tmfifo and host links: never bound by nv-stx.
    Platform = 0x0F,
}

impl NetworkPlane {
    /// The §3.1 code.
    pub fn code(self) -> u8 {
        self as u8
    }
}

/// The link layer of a fabric binding, recorded separately (§3.1).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkLayer {
    /// Ethernet / RoCE.
    Ethernet = 1,
    /// InfiniBand.
    InfiniBand = 2,
}

/// An interface name (§3.2): 1-15 bytes (the Linux `IFNAMSIZ` minus the terminator), never `any`, `*` or empty.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IfName(String);

/// The longest interface name Linux accepts.
pub const IFNAME_MAX: usize = 15;

impl IfName {
    /// Validates an interface name.
    ///
    /// # Errors
    /// [`NetError::InterfaceName`] for an empty, wildcard, over-long or non-printable name.
    pub fn new(s: &str) -> Result<IfName, NetError> {
        // SEAM-12 INV-NET-01: no wildcard fallback, so "any" and "*" are never interface names
        if s.is_empty()
            || s.len() > IFNAME_MAX
            || s.eq_ignore_ascii_case("any")
            || s.contains('*')
            || !s.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
        {
            return Err(NetError::InterfaceName);
        }
        Ok(IfName(s.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How the node's inventory classifies an interface (input to §3.4 step 4; supplied from SEAM-26 inventory).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceClass {
    /// A data or control interface.
    Ordinary,
    /// The out-of-band management port.
    Management,
    /// BMC-facing, RShim/tmfifo or a host link: nv-stx binds nothing here.
    Platform,
}

/// One plane's binding on this node (§3.2). `rdma_device` and `owner_ref` arrive with the fabric slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaneBinding {
    /// The plane.
    pub plane: NetworkPlane,
    /// The interface.
    pub interface: IfName,
    /// Addresses that must be assigned to `interface` at bind time; the first of a matching family is the default.
    pub addresses: Vec<IpAddr>,
    /// `Fabric` / `ClientRdma` only.
    pub link_layer: Option<LinkLayer>,
    /// Link MTU, checked and never set.
    pub expected_mtu: Option<u32>,
}

/// An explicit sharing of one interface by several planes (§3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaneCollapse {
    /// The planes sharing the interface.
    pub planes: Vec<NetworkPlane>,
    /// The interface.
    pub interface: IfName,
    /// Shown in profile status and the CLI.
    pub reason: String,
}

/// A per-listener override (§3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerOverride {
    /// The listener.
    pub listener: ListenerId,
    /// 0 is the default instance.
    pub instance: u8,
    /// Port override.
    pub port: Option<u16>,
    /// Address override; must belong to the listener's plane binding.
    pub address: Option<IpAddr>,
    /// The listener stays absent.
    pub disabled: bool,
}

/// The node's network profile (§3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetProfile {
    /// Production.
    Production,
    /// Single-node development.
    SingleNodeDevelopment,
    /// A development cluster.
    DevelopmentCluster,
}

/// The node's desired network configuration (§3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeNetworkConfig {
    /// 1.
    pub schema: u16,
    /// The node.
    pub node_id: NodeId,
    /// The desired-state generation.
    pub config_generation: ConfigGeneration,
    /// The profile.
    pub profile: NetProfile,
    /// One binding per plane used.
    pub planes: Vec<PlaneBinding>,
    /// Explicit sharing declarations.
    pub collapses: Vec<PlaneCollapse>,
    /// Per-listener overrides.
    pub listener_overrides: Vec<ListenerOverride>,
}

impl NodeNetworkConfig {
    /// The binding for `plane`, if the node configures one.
    pub fn binding(&self, plane: NetworkPlane) -> Option<&PlaneBinding> {
        self.planes.iter().find(|b| b.plane == plane)
    }

    /// The override for `(listener, instance)`, if any.
    pub fn listener_override(
        &self,
        listener: ListenerId,
        instance: u8,
    ) -> Option<&ListenerOverride> {
        self.listener_overrides
            .iter()
            .find(|o| o.listener == listener && o.instance == instance)
    }
}
