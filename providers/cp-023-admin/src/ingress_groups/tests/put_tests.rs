//! S5.8 slice 2 part E (parse half): `parse_put_body`, the inverse of `get`'s JSON. Security-relevant (what an
//! infrastructure administrator may store as the cluster's ingress desired state): each refusal sits beside its allowed
//! case, and every field refusal names its JSON path and never the value.
//!
//! - ALLOW: `parse(net_json(g)) == g` for slice 1's stored group and variants (PROXY v2, capacity weights, IPv6, a
//!   managed frontend, several aliases); `get`'s full answer less `revision` and `etag`; a minimal group with only the
//!   required fields (SEAM-12 §3.9 defaults); a body of exactly the cap.
//! - DENY (`MGT_FIELD_INVALID`, by path): unknown fields (`revision` and `etag` included), duplicate keys and duplicate
//!   list keys, wrong types, missing fields, a body over the cap, a `group_id` other than the path's, a bad alias, bad
//!   addresses (no port, wildcard, port 0, non-canonical), out-of-range weights and bounds, not one JSON object.
//! - DENY (`NET_FRONTEND_RENDER_INVALID`): no serving member, no endpoint, no frontend, a capacity ratio over 4, a
//!   server port equal to the readiness port.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use serde_json::{Value, json};

use super::super::{
    FieldProblem, MAX_PUT_BODY_BYTES, PutBodyError, net_json, parse_put_body, to_net,
};
use super::*;

fn gid() -> IngressGroupId {
    IngressGroupId::from_bytes(GROUP).unwrap()
}

/// Slice 1's stored test group as SEAM-12's `IngressGroupNet` (a serving and a draining member, one customer-managed
/// frontend).
fn slice1() -> IngressGroupNet {
    to_net(&stored(GROUP)).unwrap()
}

fn parse(v: &Value) -> Result<IngressGroupNet, PutBodyError> {
    parse_put_body(&gid(), v.to_string().as_bytes())
}

fn field(path: &str, problem: FieldProblem) -> PutBodyError {
    PutBodyError::Field {
        path: path.into(),
        problem,
    }
}

/// Asserts `e` is a field refusal of `path`, `MGT_FIELD_INVALID`, and that `value` never appears in it.
fn assert_field(e: &PutBodyError, path: &str, problem: FieldProblem, value: &str) {
    assert_eq!(e, &field(path, problem), "{path}");
    assert_eq!(e.field(), Some(path));
    assert_eq!(e.code(), mgt::MGT_FIELD_INVALID, "{path}");
    if !value.is_empty() {
        assert!(!format!("{e:?}").contains(value), "{path}: {e:?}");
    }
}

/// The variants of the slice-1 group the round trip covers.
fn variants() -> Vec<(&'static str, IngressGroupNet)> {
    let base = slice1();
    let mut proxied = base.clone();
    proxied.proxy_protocol = ProxyProtocol::V2;
    for (i, m) in proxied.members.iter_mut().enumerate() {
        m.s3_proxied = Some(format!("192.0.2.{}:8443", 10 + i).parse().unwrap());
    }
    let mut capacity = base.clone();
    capacity.weights = WeightMode::Capacity;
    capacity.members[0].weight = 100;
    capacity.members[1].weight = 256;
    let mut ipv6 = base.clone();
    ipv6.members[0].s3 = "[2001:db8::10]:443".parse().unwrap();
    ipv6.members[1].s3 = "[2001:db8::11]:443".parse().unwrap();
    ipv6.frontends[0].vips = vec![
        "[2001:db8::100]:443".parse().unwrap(),
        "203.0.113.10:443".parse().unwrap(),
    ];
    let mut two_frontends = base.clone();
    two_frontends.frontends.push(FrontendSpec {
        frontend_id: Token::new("fe2").unwrap(),
        mode: FrontendMode::Managed,
        vips: vec!["203.0.113.11:443".parse().unwrap()],
    });
    two_frontends.endpoints[0].aliases.push(RouteAlias {
        name: AliasName::new("s3.other.example").unwrap(),
        virtual_hosted: false,
    });
    two_frontends.endpoints.push(EndpointRoutes {
        endpoint_id: EndpointId::from_bytes([0x3f; 16]).unwrap(),
        aliases: vec![RouteAlias {
            name: AliasName::new("s3b.example.com").unwrap(),
            virtual_hosted: true,
        }],
    });
    let mut tuned = base.clone();
    tuned.slow_start_s = 0;
    tuned.drain_bound_s = 900;
    vec![
        ("slice 1", base),
        ("proxy v2", proxied),
        ("capacity", capacity),
        ("ipv6", ipv6),
        ("two frontends, two endpoints", two_frontends),
        ("tuned", tuned),
    ]
}

/// ALLOW: the round trip `parse(net_json(g)) == g` for every slice-1 variant; `get`'s own answer parses once the
/// server-owned `revision` and `etag` are removed, and is the stored group.
#[test]
fn s58_e_allow_the_get_json_round_trips() {
    for (why, g) in variants() {
        assert_eq!(parse(&net_json(&g)), Ok(g), "{why}");
    }
    let fwd = Fwd::answering(ok(&stored(GROUP)));
    let r = route(&request(OP_GET), &fwd);
    assert_eq!(r.status, 200);
    let mut v = json(&r);
    let m = v.as_object_mut().unwrap();
    assert!(m.remove("revision").is_some() && m.remove("etag").is_some());
    assert_eq!(parse(&v), Ok(slice1()));
}

/// DENY: `get`'s full answer as a PUT body (its keys are sorted, so `etag` is the first unknown one met), and each of
/// the server-owned `revision` and `etag` on its own: unknown to the body.
#[test]
fn s58_e_deny_the_server_owned_revision_and_etag() {
    let fwd = Fwd::answering(ok(&stored(GROUP)));
    let full = json(&route(&request(OP_GET), &fwd));
    assert_field(
        &parse(&full).unwrap_err(),
        "etag",
        FieldProblem::Unknown,
        "",
    );
    let mut revision = net_json(&slice1());
    revision["revision"] = json!("9");
    assert_field(
        &parse(&revision).unwrap_err(),
        "revision",
        FieldProblem::Unknown,
        "",
    );
    let mut etag = net_json(&slice1());
    etag["etag"] = json!("\"r4\"");
    assert_field(
        &parse(&etag).unwrap_err(),
        "etag",
        FieldProblem::Unknown,
        "",
    );
}

/// The minimal group: only the required fields, no `group_id`.
fn minimal() -> Value {
    json!({
        "schema_version": 1,
        "endpoints": [{
            "endpoint_id": EndpointId::from_bytes(ENDPOINT).unwrap().to_text(),
            "aliases": [{ "name": "s3.example.com", "virtual_hosted": false }],
        }],
        "members": [{
            "name": "m1",
            "node_id": NodeId::from_bytes([0x1e; 16]).unwrap().to_text(),
            "s3": "192.0.2.10:443",
            "readiness_port": 7444,
            "weight": 100,
            "desired": "serve",
        }],
        "frontends": [{ "frontend_id": "fe1", "mode": "customer_managed", "vips": ["203.0.113.10:443"] }],
    })
}

/// ALLOW: a minimal valid group takes the path's group ID and SEAM-12 §3.9's defaults; the same body with the path's
/// own `group_id` is the same group.
#[test]
fn s58_e_allow_a_minimal_group_with_defaults() {
    let g = parse(&minimal()).unwrap();
    assert_eq!(g.group_id, gid());
    assert_eq!(g.schema_version, 1);
    assert_eq!(g.weights, WeightMode::Equal);
    assert_eq!(g.slow_start_s, 60);
    assert_eq!(g.proxy_protocol, ProxyProtocol::Off);
    assert_eq!(g.drain_bound_s, 120);
    assert_eq!(g.members.len(), 1);
    assert_eq!(g.members[0].s3_proxied, None);
    assert_eq!(g.members[0].desired, MemberDesired::Serve);
    let mut named = minimal();
    named["group_id"] = json!(ig_text(GROUP));
    named["members"][0]["s3_proxied"] = Value::Null;
    assert_eq!(parse(&named), Ok(g));
}

/// DENY: unknown fields at the top and nested; a key that is not field-shaped is named `<key>`, never its text.
#[test]
fn s58_e_deny_unknown_fields_by_path() {
    let mut top = minimal();
    top["tenant_id"] = json!("tn_x");
    assert_field(
        &parse(&top).unwrap_err(),
        "tenant_id",
        FieldProblem::Unknown,
        "tn_x",
    );
    let mut nested = minimal();
    nested["members"][0]["colour"] = json!("blue");
    assert_field(
        &parse(&nested).unwrap_err(),
        "members[0].colour",
        FieldProblem::Unknown,
        "blue",
    );
    let mut alias = minimal();
    alias["endpoints"][0]["aliases"][0]["style"] = json!("virtual-style");
    assert_field(
        &parse(&alias).unwrap_err(),
        "endpoints[0].aliases[0].style",
        FieldProblem::Unknown,
        "virtual-style",
    );
    let mut odd = minimal();
    odd["frontends"][0]["Secret Value!"] = json!(1);
    let e = parse(&odd).unwrap_err();
    assert_field(&e, "frontends[0].<key>", FieldProblem::Unknown, "Secret");
}

/// DENY: a key given twice in one object (serde_json's `Value` would keep the last silently), at the top and nested,
/// escaped spellings included; a member name, frontend ID or endpoint ID given twice in its list.
#[test]
fn s58_e_deny_duplicate_keys() {
    let body = minimal().to_string();
    let twice = body.replacen('{', "{\"schema_version\":1,", 1);
    assert_field(
        &parse_put_body(&gid(), twice.as_bytes()).unwrap_err(),
        "schema_version",
        FieldProblem::Duplicate,
        "",
    );
    let escaped = body.replacen(
        "\"name\":\"m1\"",
        "\"name\":\"m1\",\"na\\u006de\":\"m2\"",
        1,
    );
    assert_ne!(escaped, body);
    assert_field(
        &parse_put_body(&gid(), escaped.as_bytes()).unwrap_err(),
        "members[0].name",
        FieldProblem::Duplicate,
        "m2",
    );
    let mut members = minimal();
    let m = members["members"][0].clone();
    members["members"].as_array_mut().unwrap().push(m);
    members["members"][1]["s3"] = json!("192.0.2.11:443");
    assert_field(
        &parse(&members).unwrap_err(),
        "members[1].name",
        FieldProblem::Duplicate,
        "",
    );
    let mut frontends = minimal();
    let f = frontends["frontends"][0].clone();
    frontends["frontends"].as_array_mut().unwrap().push(f);
    assert_field(
        &parse(&frontends).unwrap_err(),
        "frontends[1].frontend_id",
        FieldProblem::Duplicate,
        "",
    );
    let mut endpoints = minimal();
    let e = endpoints["endpoints"][0].clone();
    endpoints["endpoints"].as_array_mut().unwrap().push(e);
    assert_field(
        &parse(&endpoints).unwrap_err(),
        "endpoints[1].endpoint_id",
        FieldProblem::Duplicate,
        "",
    );
}

/// DENY: the wrong JSON type for a field (a string for a number, a float, a negative number, an object for a list, a
/// number for a bool, `null` for a required or a defaulted field); a missing required field.
#[test]
fn s58_e_deny_wrong_types_and_missing_fields() {
    type Mutation = fn(&mut Value);
    let cases: [(&str, Mutation, &str); 9] = [
        (
            "string port",
            |v| v["members"][0]["readiness_port"] = json!("7444"),
            "members[0].readiness_port",
        ),
        (
            "float weight",
            |v| v["members"][0]["weight"] = json!(100.5),
            "members[0].weight",
        ),
        (
            "negative slow start",
            |v| v["slow_start_s"] = json!(-1),
            "slow_start_s",
        ),
        ("object list", |v| v["endpoints"] = json!({}), "endpoints"),
        (
            "numeric bool",
            |v| v["endpoints"][0]["aliases"][0]["virtual_hosted"] = json!(1),
            "endpoints[0].aliases[0].virtual_hosted",
        ),
        (
            "null required",
            |v| v["members"][0]["s3"] = Value::Null,
            "members[0].s3",
        ),
        ("null defaulted", |v| v["weights"] = Value::Null, "weights"),
        (
            "number id",
            |v| v["members"][0]["node_id"] = json!(7),
            "members[0].node_id",
        ),
        (
            "element not an object",
            |v| v["frontends"][0] = json!("fe1"),
            "frontends[0]",
        ),
    ];
    for (why, f, path) in cases {
        let mut v = minimal();
        f(&mut v);
        let e = parse(&v).unwrap_err();
        assert_eq!(e.field(), Some(path), "{why}");
        assert_field(&e, path, FieldProblem::WrongType, "");
    }
    for (path, remove) in [
        ("schema_version", None),
        ("members", None),
        ("members[0].node_id", Some(("members", "node_id"))),
        ("frontends[0].vips", Some(("frontends", "vips"))),
    ] {
        let mut v = minimal();
        match remove {
            None => v.as_object_mut().unwrap().remove(path),
            Some((list, key)) => v[list][0].as_object_mut().unwrap().remove(key),
        };
        assert_field(&parse(&v).unwrap_err(), path, FieldProblem::Missing, "");
    }
}

/// DENY: a body one byte over the cap is refused before it is read; ALLOW beside it: the same valid body padded to
/// exactly the cap. The cap is nv-stx3's SEAM-17 ruling (16,384), below the store's 64 KiB value ceiling.
#[test]
fn s58_e_deny_a_body_over_the_cap() {
    // the store's ceiling, checked at compile time: the route never takes a body the store would refuse
    const { assert!(MAX_PUT_BODY_BYTES <= nv_stx_metadata::value::MAX_VALUE_LEN) };
    assert_eq!(MAX_PUT_BODY_BYTES, 16_384);
    let mut at_cap = minimal().to_string().into_bytes();
    at_cap.resize(MAX_PUT_BODY_BYTES, b' ');
    assert!(parse_put_body(&gid(), &at_cap).is_ok());
    let mut over = at_cap.clone();
    over.push(b' ');
    let e = parse_put_body(&gid(), &over).unwrap_err();
    assert_eq!(e, PutBodyError::TooLarge);
    assert_eq!(e.code(), mgt::MGT_FIELD_INVALID);
    // not one JSON object: syntax, trailing bytes, another top-level type
    for bad in [&b"{"[..], b"{} {}", b"[]", b"\"x\"", b""] {
        assert_eq!(
            parse_put_body(&gid(), bad),
            Err(PutBodyError::NotJson),
            "{bad:?}"
        );
    }
}

/// DENY: a `group_id` naming another group (or not a canonical `ig_` text) is refused; ALLOW: the path's own.
#[test]
fn s58_e_deny_a_group_id_other_than_the_path() {
    let mut other = minimal();
    other["group_id"] = json!(ig_text([0x17; 16]));
    assert_field(
        &parse(&other).unwrap_err(),
        "group_id",
        FieldProblem::Mismatch,
        &ig_text([0x17; 16]),
    );
    for bad in [
        ig_text(GROUP).to_uppercase(),
        "ig_zz".into(),
        format!("{} ", ig_text(GROUP)),
    ] {
        let mut v = minimal();
        v["group_id"] = json!(bad);
        assert_field(
            &parse(&v).unwrap_err(),
            "group_id",
            FieldProblem::Invalid,
            "",
        );
    }
    let mut own = minimal();
    own["group_id"] = json!(ig_text(GROUP));
    assert_eq!(parse(&own).unwrap().group_id, gid());
}

/// DENY: a bad alias (uppercase, an IP literal, a trailing dot, an empty label) at its path, without its text.
#[test]
fn s58_e_deny_a_bad_alias() {
    for bad in [
        "S3.Example.com",
        "192.0.2.1",
        "s3.example.com.",
        "s3..example.com",
        "",
    ] {
        let mut v = minimal();
        v["endpoints"][0]["aliases"][0]["name"] = json!(bad);
        assert_field(
            &parse(&v).unwrap_err(),
            "endpoints[0].aliases[0].name",
            FieldProblem::Invalid,
            bad,
        );
    }
    let mut none = minimal();
    none["endpoints"][0]["aliases"] = json!([]);
    assert_field(
        &parse(&none).unwrap_err(),
        "endpoints[0].aliases",
        FieldProblem::OutOfRange,
        "",
    );
}

/// DENY: a bad address: no port, a host name, a wildcard VIP or member (INV-NET-01), port 0, a non-canonical spelling;
/// each at its path. Bad IDs, tokens and enum names likewise.
#[test]
fn s58_e_deny_a_bad_address_or_typed_field() {
    let addresses: [(&str, &str, &str); 8] = [
        ("members", "s3", "192.0.2.10"),
        ("members", "s3", "lb1.example.com:443"),
        ("members", "s3", "0.0.0.0:443"),
        ("members", "s3", "192.0.2.10:0"),
        ("members", "s3", "[2001:DB8::10]:443"),
        ("members", "s3_proxied", "[::]:8443"),
        ("members", "s3_proxied", "192.0.2.010:8443"),
        ("frontends", "vips", "0.0.0.0:443"),
    ];
    for (list, key, bad) in addresses {
        let mut v = minimal();
        let path = if key == "vips" {
            v[list][0][key] = json!([bad]);
            format!("{list}[0].{key}[0]")
        } else {
            v[list][0][key] = json!(bad);
            format!("{list}[0].{key}")
        };
        assert_field(&parse(&v).unwrap_err(), &path, FieldProblem::Invalid, bad);
    }
    let typed: [(&str, &str, &str); 6] = [
        ("members", "name", "M1"),
        ("members", "desired", "Serve"),
        ("members", "node_id", "ep_00000000000000000000000000"),
        ("frontends", "frontend_id", "1fe"),
        ("frontends", "mode", "auto"),
        ("endpoints", "endpoint_id", "nd_zz"),
    ];
    for (list, key, bad) in typed {
        let mut v = minimal();
        v[list][0][key] = json!(bad);
        let path = format!("{list}[0].{key}");
        assert_field(&parse(&v).unwrap_err(), &path, FieldProblem::Invalid, bad);
    }
    for (key, bad) in [("weights", "fair"), ("proxy_protocol", "v1")] {
        let mut v = minimal();
        v[key] = json!(bad);
        assert_field(&parse(&v).unwrap_err(), key, FieldProblem::Invalid, bad);
    }
    let mut schema = minimal();
    schema["schema_version"] = json!(2);
    assert_field(
        &parse(&schema).unwrap_err(),
        "schema_version",
        FieldProblem::Invalid,
        "",
    );
}

/// DENY: weights outside [25, 256] (and over u16), a readiness port of 0, a drain bound over 900, lists over their
/// bounds, at their paths; a capacity ratio over 4 is the model's refusal (`NET_FRONTEND_RENDER_INVALID`). ALLOW: the
/// bounds themselves.
#[test]
fn s58_e_deny_out_of_range_numbers_and_weights() {
    for (path, value) in [
        ("members[0].weight", json!(24)),
        ("members[0].weight", json!(257)),
        ("members[0].weight", json!(70_000)),
        ("members[0].readiness_port", json!(0)),
        ("members[0].readiness_port", json!(65_536)),
        ("slow_start_s", json!(65_536)),
        ("drain_bound_s", json!(901)),
    ] {
        let mut v = minimal();
        match path.split_once('.') {
            Some((_, key)) => v["members"][0][key] = value,
            None => v[path] = value,
        }
        assert_field(&parse(&v).unwrap_err(), path, FieldProblem::OutOfRange, "");
    }
    for (key, value) in [("weight", 25), ("weight", 256)] {
        let mut v = minimal();
        v["members"][0][key] = json!(value);
        assert!(parse(&v).is_ok(), "{key} {value}");
    }
    let mut vips = minimal();
    vips["frontends"][0]["vips"] = json!(
        (0..=16)
            .map(|i| format!("203.0.113.{i}:443"))
            .collect::<Vec<_>>()
    );
    assert_field(
        &parse(&vips).unwrap_err(),
        "frontends[0].vips",
        FieldProblem::OutOfRange,
        "",
    );
    let mut ratio = net_json(&slice1());
    ratio["weights"] = json!("capacity");
    ratio["members"][0]["weight"] = json!(25);
    ratio["members"][1]["weight"] = json!(101);
    let e = parse(&ratio).unwrap_err();
    assert_eq!(
        e,
        PutBodyError::Unrenderable {
            frontend: Token::new("fe1").unwrap(),
            reason: ModelError::Weight,
        }
    );
    assert_eq!(e.code(), net::NET_FRONTEND_RENDER_INVALID);
    ratio["members"][1]["weight"] = json!(100);
    assert!(parse(&ratio).is_ok());
}

/// DENY: a group that cannot render is `NET_FRONTEND_RENDER_INVALID` naming the frontend: no serving member (all
/// removed), no endpoint, a server on the readiness port, and no frontend at all; a managed frontend is judged too.
#[test]
fn s58_e_deny_an_unrenderable_group() {
    let unrenderable = |v: &Value, frontend: &str, reason: ModelError| {
        let e = parse(v).unwrap_err();
        assert_eq!(
            e,
            PutBodyError::Unrenderable {
                frontend: Token::new(frontend).unwrap(),
                reason,
            }
        );
        assert_eq!(e.code(), net::NET_FRONTEND_RENDER_INVALID);
        assert_eq!(e.field(), None);
    };
    let mut removed = net_json(&slice1());
    removed["members"][0]["desired"] = json!("remove");
    removed["members"][1]["desired"] = json!("remove");
    unrenderable(&removed, "fe1", ModelError::NoServingMember);
    let mut no_members = minimal();
    no_members["members"] = json!([]);
    unrenderable(&no_members, "fe1", ModelError::NoServingMember);
    let mut no_endpoint = minimal();
    no_endpoint["endpoints"] = json!([]);
    unrenderable(&no_endpoint, "fe1", ModelError::NoEndpoints);
    let mut no_vips = minimal();
    no_vips["frontends"][0]["vips"] = json!([]);
    unrenderable(&no_vips, "fe1", ModelError::NoVips);
    let mut check_port = minimal();
    check_port["members"][0]["s3"] = json!("192.0.2.10:7444");
    let e = parse(&check_port).unwrap_err();
    assert!(
        matches!(
            &e,
            PutBodyError::Unrenderable {
                reason: ModelError::Render(_),
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(e.code(), net::NET_FRONTEND_RENDER_INVALID);
    let mut managed = minimal();
    managed["frontends"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "frontend_id": "fe2", "mode": "managed", "vips": [] }));
    unrenderable(&managed, "fe2", ModelError::NoVips);
    let mut no_frontend = minimal();
    no_frontend["frontends"] = json!([]);
    let e = parse(&no_frontend).unwrap_err();
    assert_eq!(e, PutBodyError::NoFrontend);
    assert_eq!(e.code(), net::NET_FRONTEND_RENDER_INVALID);
    // the same group with one serving member renders
    removed["members"][0]["desired"] = json!("drain");
    assert!(parse(&removed).is_ok());
}
