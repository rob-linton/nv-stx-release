//! CT-NET-01, CT-NET-02 (unit half) and CT-NET-06 (unit half): both halves of every §3.4 planning rule. The listener
//! specs are copied from SEAM-12 §3.3 (0x0010 `lb.s3`, 0x0021 `storage.rpc.local`, 0x0022 `storage.payload.local`),
//! and each verdict is the §3.4 rule stated per case.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use super::*;
use crate::plane::{ListenerOverride, NetProfile, PlaneBinding};
use crate::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use core::net::{Ipv4Addr, Ipv6Addr};
use nv_stx_types::topology::DeploymentRole;

const LB_S3: ListenerId = ListenerId(0x0010);

fn lb_s3() -> ListenerSpec {
    ListenerSpec {
        id: LB_S3,
        name: "lb.s3",
        service: ServiceKind::Lb,
        plane: NetworkPlane::Frontend,
        transport: ListenerTransport::TcpTls {
            alpn: &["http/1.1"],
        },
        default_port: Some(443),
        default_socket: None,
        socket_mode: None,
        tls_policy: Some("tls.s3"),
        preauth: PreAuthClass::S3,
        enabled_when: EnableCondition::ProviderInstalled("cp-021"),
    }
}

fn storage_rpc_local() -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0021),
        name: "storage.rpc.local",
        service: ServiceKind::Storage,
        plane: NetworkPlane::Local,
        transport: ListenerTransport::UnixSeqpacket,
        default_port: None,
        default_socket: Some("storage/rpc.sock"),
        // seqpacket: its binder is nv-stx-storage's own until it adopts bind_unix (§3.3.1 states no mode for it yet)
        socket_mode: None,
        tls_policy: None,
        preauth: PreAuthClass::Local,
        enabled_when: EnableCondition::RoleAssigned(DeploymentRole::Storage),
    }
}

fn storage_payload_local() -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0022),
        name: "storage.payload.local",
        transport: ListenerTransport::UnixStream,
        default_socket: Some("storage/payload.sock"),
        ..storage_rpc_local()
    }
}

fn fabric_listener() -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0024),
        name: "storage.fabric",
        plane: NetworkPlane::Fabric,
        transport: ListenerTransport::RdmaCm,
        default_port: Some(7452),
        ..lb_s3()
    }
}

const FRONT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const FRONT2: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);

fn cfg(addresses: Vec<IpAddr>) -> NodeNetworkConfig {
    NodeNetworkConfig {
        schema: 1,
        node_id: nv_stx_types::id::NodeId::from_bytes([7; 16]).expect("node id"),
        config_generation: nv_stx_types::generation::ConfigGeneration::new(1).expect("gen"),
        profile: NetProfile::SingleNodeDevelopment,
        planes: vec![
            PlaneBinding {
                plane: NetworkPlane::Frontend,
                interface: IfName::new("p0").expect("ifname"),
                addresses: addresses.clone(),
                link_layer: None,
                expected_mtu: None,
            },
            PlaneBinding {
                plane: NetworkPlane::Fabric,
                interface: IfName::new("p1").expect("ifname"),
                addresses,
                link_layer: None,
                expected_mtu: None,
            },
        ],
        collapses: vec![],
        listener_overrides: vec![],
    }
}

fn with_override(mut c: NodeNetworkConfig, o: ListenerOverride) -> NodeNetworkConfig {
    c.listener_overrides.push(o);
    c
}

fn ov(port: Option<u16>, address: Option<IpAddr>, disabled: bool) -> ListenerOverride {
    ListenerOverride {
        listener: LB_S3,
        instance: 0,
        port,
        address,
        disabled,
    }
}

fn plan(
    spec: &ListenerSpec,
    c: &NodeNetworkConfig,
    class: InterfaceClass,
) -> Result<BindPlan, NetError> {
    plan_bind(spec, c, class, 0)
}

#[test]
fn ct_net_01_wildcards_refused_and_a_specific_address_planned() {
    // PRESERVE: the binding's first address and the registry port.
    assert_eq!(
        plan(&lb_s3(), &cfg(vec![FRONT.into()]), InterfaceClass::Ordinary),
        Ok(BindPlan::Inet {
            addr: SocketAddr::new(FRONT.into(), 443),
            interface: IfName::new("p0").expect("ifname"),
        })
    );
    // DENY: SEAM-12 INV-NET-01, every wildcard form, including an empty address list.
    for bad in [
        IpAddr::from(Ipv4Addr::UNSPECIFIED),
        IpAddr::from(Ipv6Addr::UNSPECIFIED),
        IpAddr::from(Ipv4Addr::BROADCAST),
        IpAddr::from(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::from(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
    ] {
        assert_eq!(
            plan(&lb_s3(), &cfg(vec![bad]), InterfaceClass::Ordinary),
            Err(NetError::WildcardForbidden),
            "{bad}"
        );
        // An override cannot reintroduce one either.
        let c = with_override(cfg(vec![FRONT.into(), bad]), ov(None, Some(bad), false));
        assert_eq!(
            plan(&lb_s3(), &c, InterfaceClass::Ordinary),
            Err(NetError::WildcardForbidden),
            "override {bad}"
        );
    }
    assert_eq!(
        plan(&lb_s3(), &cfg(vec![]), InterfaceClass::Ordinary),
        Err(NetError::WildcardForbidden),
        "empty address list"
    );
    assert_eq!(
        NetError::WildcardForbidden.code(),
        nv_stx_errors::net::NET_BIND_WILDCARD_FORBIDDEN
    );
}

#[test]
fn ct_net_02_missing_plane_and_foreign_override_address() {
    // DENY: no binding for the plane leaves the listener absent with NET_BIND_PLANE_UNCONFIGURED.
    let mut c = cfg(vec![FRONT.into()]);
    c.planes.retain(|b| b.plane != NetworkPlane::Frontend);
    let e = plan(&lb_s3(), &c, InterfaceClass::Ordinary).expect_err("absent");
    assert_eq!(
        e,
        NetError::PlaneUnconfigured {
            plane: NetworkPlane::Frontend
        }
    );
    assert_eq!(e.code(), nv_stx_errors::net::NET_BIND_PLANE_UNCONFIGURED);
    // DENY: an override address outside the binding is refused, never substituted.
    let c = with_override(
        cfg(vec![FRONT.into()]),
        ov(None, Some(FRONT2.into()), false),
    );
    let e = plan(&lb_s3(), &c, InterfaceClass::Ordinary).expect_err("foreign");
    assert_eq!(e, NetError::AddressAbsent);
    assert_eq!(e.code(), nv_stx_errors::net::NET_BIND_ADDRESS_ABSENT);
    // PRESERVE: an override address inside the binding is used.
    let c = with_override(
        cfg(vec![FRONT.into(), FRONT2.into()]),
        ov(None, Some(FRONT2.into()), false),
    );
    assert_eq!(
        plan(&lb_s3(), &c, InterfaceClass::Ordinary),
        Ok(BindPlan::Inet {
            addr: SocketAddr::new(FRONT2.into(), 443),
            interface: IfName::new("p0").expect("ifname"),
        })
    );
}

#[test]
fn ct_net_06_plane_placement() {
    let c = cfg(vec![FRONT.into()]);
    // DENY: SEAM-12 INV-NET-23, nothing on a Platform interface.
    for spec in [lb_s3(), fabric_listener()] {
        let e = plan(&spec, &c, InterfaceClass::Platform).expect_err("platform");
        assert_eq!(e, NetError::PlaneForbidden { plane: spec.plane });
        assert_eq!(e.code(), nv_stx_errors::net::NET_BIND_PLANE_FORBIDDEN);
    }
    // DENY: Fabric on a Management interface.
    assert_eq!(
        plan(&fabric_listener(), &c, InterfaceClass::Management),
        Err(NetError::PlaneForbidden {
            plane: NetworkPlane::Fabric
        })
    );
    // PRESERVE: Fabric on an ordinary interface; a non-fabric plane on a Management interface.
    assert!(matches!(
        plan(&fabric_listener(), &c, InterfaceClass::Ordinary),
        Ok(BindPlan::Inet { .. })
    ));
    assert!(matches!(
        plan(&lb_s3(), &c, InterfaceClass::Management),
        Ok(BindPlan::Inet { .. })
    ));
}

#[test]
fn ports_are_the_override_or_the_registry_never_another() {
    let base = cfg(vec![FRONT.into()]);
    let port_of = |c: &NodeNetworkConfig| match plan(&lb_s3(), c, InterfaceClass::Ordinary) {
        Ok(BindPlan::Inet { addr, .. }) => addr.port(),
        other => panic!("{other:?}"),
    };
    assert_eq!(port_of(&base), 443);
    assert_eq!(
        port_of(&with_override(base.clone(), ov(Some(8443), None, false))),
        8443
    );
    // An override for another instance does not apply.
    let mut other = ov(Some(9443), None, false);
    other.instance = 1;
    assert_eq!(port_of(&with_override(base.clone(), other)), 443);
    // DENY: port 0 would let the kernel pick one (§3.4 step 6).
    assert_eq!(
        plan(
            &lb_s3(),
            &with_override(base.clone(), ov(Some(0), None, false)),
            InterfaceClass::Ordinary
        ),
        Err(NetError::WildcardForbidden)
    );
    // DENY: a TCP listener with no port configured anywhere stays absent.
    let mut no_port = lb_s3();
    no_port.default_port = None;
    assert!(matches!(
        plan(&no_port, &base, InterfaceClass::Ordinary),
        Err(NetError::PlaneUnconfigured { .. })
    ));
}

#[test]
fn unix_listeners_plan_their_path_and_disabled_overrides_skip() {
    let c = cfg(vec![FRONT.into()]);
    // PRESERVE: the §3.3 socket paths, with no address or port and no plane binding needed.
    assert_eq!(
        plan(&storage_rpc_local(), &c, InterfaceClass::Ordinary),
        Ok(BindPlan::Unix {
            path: "storage/rpc.sock"
        })
    );
    assert_eq!(
        plan(&storage_payload_local(), &c, InterfaceClass::Ordinary),
        Ok(BindPlan::Unix {
            path: "storage/payload.sock"
        })
    );
    // DENY: a Unix listener with no path, or off the Local plane, has nowhere to bind.
    let mut no_path = storage_rpc_local();
    no_path.default_socket = None;
    assert!(plan(&no_path, &c, InterfaceClass::Ordinary).is_err());
    let mut off_local = storage_rpc_local();
    off_local.plane = NetworkPlane::Control;
    assert!(plan(&off_local, &c, InterfaceClass::Ordinary).is_err());
    // A disabled override leaves the listener absent: Skip, not an error.
    let d = with_override(c.clone(), ov(None, None, true));
    assert_eq!(
        plan(&lb_s3(), &d, InterfaceClass::Ordinary),
        Ok(BindPlan::Skip)
    );
    // PRESERVE: the disabled override of another listener changes nothing for this one.
    assert!(matches!(
        plan(&storage_rpc_local(), &d, InterfaceClass::Ordinary),
        Ok(BindPlan::Unix { .. })
    ));
}

#[test]
fn interface_names() {
    for bad in [
        "",
        "any",
        "ANY",
        "*",
        "eth*",
        "a/b",
        "abcdefghijklmnop",
        "p 0",
    ] {
        assert_eq!(IfName::new(bad), Err(NetError::InterfaceName), "{bad:?}");
    }
    for good in ["oob_net0", "p0", "pf0hpf", "abcdefghijklmno"] {
        assert_eq!(
            IfName::new(good).map(|n| n.as_str().to_owned()),
            Ok(good.to_owned())
        );
    }
}
