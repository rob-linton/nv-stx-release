//! S5.8 slice 1: the group-to-model mapping, rendered and linted as delivery would.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::type_complexity
)]

use super::*;
use crate::haproxy::{lint, render};

fn token(s: &str) -> Token {
    Token::new(s).expect("token")
}

fn ep(n: u8) -> EndpointId {
    EndpointId::from_bytes([n; 16]).expect("endpoint id")
}

fn member(name: &str, s3: &str, proxied: Option<&str>, desired: MemberDesired) -> MemberNet {
    MemberNet {
        name: token(name),
        node_id: NodeId::from_bytes([9; 16]).expect("node id"),
        s3: s3.parse().unwrap(),
        s3_proxied: proxied.map(|p| p.parse().unwrap()),
        readiness_port: 7444,
        weight: 100,
        desired,
    }
}

/// Two endpoints (one virtual-hosted alias), three members (one draining, one being removed), one frontend on two VIPs.
fn group() -> IngressGroupNet {
    IngressGroupNet {
        schema_version: SCHEMA_VERSION,
        group_id: IngressGroupId::from_bytes([3; 16]).expect("group id"),
        endpoints: vec![
            EndpointRoutes {
                endpoint_id: ep(1),
                aliases: vec![RouteAlias {
                    name: AliasName::new("prod.acme.s3.example.com").unwrap(),
                    virtual_hosted: true,
                }],
            },
            EndpointRoutes {
                endpoint_id: ep(2),
                aliases: vec![RouteAlias {
                    name: AliasName::new("dev.acme.s3.example.com").unwrap(),
                    virtual_hosted: false,
                }],
            },
        ],
        members: vec![
            member(
                "m_a1",
                "10.20.1.11:8443",
                Some("10.20.1.11:8444"),
                MemberDesired::Serve,
            ),
            member(
                "m_a2",
                "10.20.1.12:8443",
                Some("10.20.1.12:8444"),
                MemberDesired::Drain,
            ),
            member("m_b1", "10.20.2.11:8443", None, MemberDesired::Remove),
        ],
        weights: WeightMode::Equal,
        slow_start_s: DEFAULT_SLOW_START_S,
        proxy_protocol: ProxyProtocol::Off,
        frontends: vec![FrontendSpec {
            frontend_id: token("fe-01"),
            mode: FrontendMode::CustomerManaged,
            vips: vec![
                "203.0.113.10:443".parse().unwrap(),
                "203.0.113.11:443".parse().unwrap(),
            ],
        }],
        drain_bound_s: DEFAULT_DRAIN_BOUND_S,
    }
}

fn check() -> CheckPolicy {
    CheckPolicy {
        pool: token("p-default"),
        inter_s: 2,
        fall: 3,
        rise: 2,
    }
}

/// An opaque name per endpoint, as the caller's HMAC would give (here the endpoint's first byte, spread).
fn be(e: &EndpointId) -> BackendName {
    BackendName::new(&format!(
        "be_{:016x}",
        u64::from(e.as_bytes()[0]) * 0x0101_0101_0101
    ))
    .expect("backend name")
}

fn model_of(g: &IngressGroupNet) -> Result<FrontendModel, ModelError> {
    frontend_model(
        g,
        IngressRevision::new(4).unwrap(),
        &token("fe-01"),
        be,
        &check(),
    )
}

/// ALLOW: every VIP is a listener routing both endpoints' aliases; the removed member is absent, the draining one
/// listed; equal weights; the text renders, lints clean and names the revision, the slow start and the readiness port.
#[test]
fn a_group_renders_every_vip_routing_every_alias_to_every_listed_member() {
    let m = model_of(&group()).expect("model");
    assert_eq!(m.listeners.len(), 2);
    assert!(m.listeners.iter().all(|l| l.routes.len() == 2));
    assert_eq!(m.backends.len(), 2);
    for b in &m.backends {
        let names: Vec<&str> = b.servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            ["m_a1", "m_a2"],
            "the removed member is not rendered, the draining one is"
        );
        assert!(
            b.servers
                .iter()
                .all(|s| s.weight == EQUAL_WEIGHT && !s.proxy_v2)
        );
    }
    let r = render(&m).expect("render");
    lint(&r.text).expect("lint clean");
    for needle in [
        "ingress revision 4",
        "bind 203.0.113.10:443",
        "bind 203.0.113.11:443",
        "prod.acme.s3.example.com",
        "dev.acme.s3.example.com",
        "port 7444",
        "slowstart 60s",
        "10.20.1.12:8443",
        // S5.8 slice 5: the check presents this group's readiness client certificate (sixteen 0x03 bytes)
        "crt /var/lib/nv-stx/keys/frontend/ig_030c1g60r30c1g60r30c1g60r3/readiness-client.pem ",
    ] {
        assert!(r.text.contains(needle), "missing {needle}:\n{}", r.text);
    }
    assert_eq!(m.check.group, group().group_id);
    assert!(
        !r.text.contains("10.20.2.11"),
        "a removed member never reaches the file"
    );
}

/// The order members and endpoints are listed in never changes the bytes (the renderer sorts).
#[test]
fn the_rendering_does_not_depend_on_list_order() {
    let a = render(&model_of(&group()).unwrap()).unwrap();
    let mut g = group();
    g.members.reverse();
    g.endpoints.reverse();
    g.frontends[0].vips.reverse();
    let b = render(&model_of(&g).unwrap()).unwrap();
    assert_eq!(a, b);
}

/// PROXY v2: each member's proxied address and the flag; a listed member without one refuses the whole model.
#[test]
fn proxy_v2_uses_the_proxied_listener_and_refuses_a_member_without_one() {
    let mut g = group();
    g.proxy_protocol = ProxyProtocol::V2;
    let m = model_of(&g).expect("model");
    let addrs: Vec<String> = m.backends[0]
        .servers
        .iter()
        .map(|s| s.addr.to_string())
        .collect();
    assert_eq!(addrs, ["10.20.1.11:8444", "10.20.1.12:8444"]);
    assert!(m.backends[0].servers.iter().all(|s| s.proxy_v2));
    // the removed member's missing proxied address does not matter; a listed one's does
    g.members[1].s3_proxied = None;
    assert_eq!(model_of(&g).unwrap_err(), ModelError::ProxiedAddressMissing);
}

/// Capacity weights render as given within bounds; out of range or a ratio over 4 is refused.
#[test]
fn capacity_weights_are_bounded_and_equal_weights_ignore_them() {
    let mut g = group();
    g.members[0].weight = 300; // ignored under Equal
    assert!(model_of(&g).is_ok());
    g.weights = WeightMode::Capacity;
    assert_eq!(
        model_of(&g).unwrap_err(),
        ModelError::Weight,
        "300 is outside 25..=256"
    );
    g.members[0].weight = 40;
    g.members[1].weight = 200; // 5x
    assert_eq!(
        model_of(&g).unwrap_err(),
        ModelError::Weight,
        "max/min over 4"
    );
    g.members[1].weight = 160; // 4x
    let m = model_of(&g).expect("model");
    let w: Vec<u16> = m.backends[0].servers.iter().map(|s| s.weight).collect();
    assert_eq!(w, [40, 160]);
}

/// DENY: each shape the model cannot honour is refused before anything renders, all `NET_FRONTEND_RENDER_INVALID`.
#[test]
fn a_group_that_cannot_render_is_refused_with_nothing_built() {
    let cases: Vec<(fn(&mut IngressGroupNet), ModelError)> = vec![
        (|g| g.schema_version = 2, ModelError::SchemaVersion),
        (
            |g| g.frontends[0].frontend_id = Token::new("fe-02").unwrap(),
            ModelError::UnknownFrontend,
        ),
        (|g| g.frontends[0].vips.clear(), ModelError::NoVips),
        (|g| g.endpoints.clear(), ModelError::NoEndpoints),
        (
            |g| {
                g.members
                    .iter_mut()
                    .for_each(|m| m.desired = MemberDesired::Remove)
            },
            ModelError::NoServingMember,
        ),
        (
            |g| g.members[1].readiness_port = 7445,
            ModelError::ReadinessPort,
        ),
        (|g| g.endpoints[0].aliases.clear(), ModelError::Bounds),
        (
            |g| g.drain_bound_s = MAX_DRAIN_BOUND_S + 1,
            ModelError::Bounds,
        ),
    ];
    for (i, (edit, want)) in cases.into_iter().enumerate() {
        let mut g = group();
        edit(&mut g);
        let e = model_of(&g).unwrap_err();
        assert_eq!(e, want, "case {i}");
        assert_eq!(e.code(), nv_stx_errors::net::NET_FRONTEND_RENDER_INVALID);
    }
}

/// DENY through the renderer: one alias served by two endpoints, and a member whose S3 port is the readiness port.
#[test]
fn the_renderer_still_judges_the_built_model() {
    let mut g = group();
    g.endpoints[1].aliases[0].name = AliasName::new("prod.acme.s3.example.com").unwrap();
    assert_eq!(
        render(&model_of(&g).unwrap()).unwrap_err(),
        RenderError::DuplicateRoute
    );
    let mut g = group();
    g.members[0].s3 = "10.20.1.11:7444".parse().unwrap();
    assert_eq!(
        render(&model_of(&g).unwrap()).unwrap_err(),
        RenderError::CheckPort
    );
    // the one call the route makes carries the renderer's refusal under the same code
    let e = render_frontend(
        &g,
        IngressRevision::new(4).unwrap(),
        &token("fe-01"),
        be,
        &check(),
    )
    .unwrap_err();
    assert_eq!(e, ModelError::Render(RenderError::CheckPort));
    assert_eq!(e.code(), nv_stx_errors::net::NET_FRONTEND_RENDER_INVALID);
    // and the same call renders the good group as render(frontend_model(..)) does
    let a = render_frontend(
        &group(),
        IngressRevision::new(4).unwrap(),
        &token("fe-01"),
        be,
        &check(),
    )
    .unwrap();
    assert_eq!(a, render(&model_of(&group()).unwrap()).unwrap());
}
