//! CT-DEP-33, the layering half (SEAM-19 §3.10): precedence L0 < L1 < L2 < L3 < L4 < L5 with a provenance map, who
//! may set what, unknown-key rejection (INV-DEP-41), floors applied after the merge and rejected (never clamped), the
//! audited layers, and the L3 adapter from `node.toml`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

use nv_stx_config::bootstrap::{DECLARED_KEYS, NodeBootstrap};
use nv_stx_config::layering::{
    Apply, ConfigValue, Floor, KeyDecl, KeyPath, Layer, LayerInput, LayeringError, Registry, Scope,
    ValueKind, merge,
};

fn k(p: &str) -> KeyPath {
    KeyPath::new(p).unwrap()
}

fn int(i: i64) -> ConfigValue {
    ConfigValue::Integer(i)
}

/// A declaration with every permission off; tests switch on what they need.
fn decl(path: &str, kind: ValueKind, default: Option<ConfigValue>, scope: Scope) -> KeyDecl {
    KeyDecl {
        path: k(path),
        kind,
        default,
        scope,
        release_may_set: false,
        resource: false,
        local_override: false,
        apply: Apply::HotReload,
        floor: None,
    }
}

/// `limits.x_count`: settable by every layer, default 1, floor at least 1.
fn ladder_key() -> KeyDecl {
    KeyDecl {
        release_may_set: true,
        resource: true,
        local_override: true,
        floor: Some(Floor::AtLeast(1)),
        ..decl(
            "limits.x_count",
            ValueKind::Integer,
            Some(int(1)),
            Scope::Desired,
        )
    }
}

fn layer(layer: Layer, values: &[(&str, ConfigValue)]) -> LayerInput {
    LayerInput {
        layer,
        values: values.iter().map(|(p, v)| (k(p), v.clone())).collect(),
    }
}

const L4: Layer = Layer::Desired { revision: 7 };
const L5: Layer = Layer::LocalOverride { revision: 3 };

#[test]
fn ct_dep_33_precedence_and_provenance() {
    let reg = Registry::new([
        ladder_key(),
        decl(
            "limits.untouched_count",
            ValueKind::Integer,
            Some(int(9)),
            Scope::Desired,
        ),
    ])
    .unwrap();
    let steps = [
        (Layer::Release, 2),
        (Layer::Preset, 3),
        (Layer::Bootstrap, 4),
        (L4, 5),
        (L5, 6),
    ];
    // only L0 defaults
    let m = merge(&reg, &[]).unwrap();
    assert_eq!(m.values[&k("limits.x_count")], int(1));
    assert_eq!(m.provenance[&k("limits.x_count")], Layer::Default);
    // each higher layer wins over everything below it; a key no layer sets keeps its L0 default
    for n in 1..=steps.len() {
        // L3 may set only node-bootstrap keys: use a separate bootstrap-scoped key for that rung
        let inputs: Vec<LayerInput> = steps[..n]
            .iter()
            .filter(|(l, _)| *l != Layer::Bootstrap)
            .map(|(l, v)| layer(*l, &[("limits.x_count", int(*v))]))
            .collect();
        let m = merge(&reg, &inputs).unwrap();
        let (top, v) = steps[..n]
            .iter()
            .rev()
            .find(|(l, _)| *l != Layer::Bootstrap)
            .unwrap();
        assert_eq!(m.values[&k("limits.x_count")], int(*v), "after {n} layers");
        assert_eq!(m.provenance[&k("limits.x_count")], *top, "after {n} layers");
        assert_eq!(m.values[&k("limits.untouched_count")], int(9));
        assert_eq!(m.provenance[&k("limits.untouched_count")], Layer::Default);
    }
    // L3 wins over L2 for a node-bootstrap key and loses to L5
    let b = KeyDecl {
        resource: true,
        local_override: true,
        ..decl(
            "resources.y_bytes",
            ValueKind::Integer,
            Some(int(1)),
            Scope::NodeBootstrap,
        )
    };
    let reg = Registry::new([b]).unwrap();
    let m = merge(
        &reg,
        &[
            layer(Layer::Preset, &[("resources.y_bytes", int(2))]),
            layer(Layer::Bootstrap, &[("resources.y_bytes", int(3))]),
        ],
    )
    .unwrap();
    assert_eq!(
        (
            m.values[&k("resources.y_bytes")].clone(),
            m.provenance[&k("resources.y_bytes")]
        ),
        (int(3), Layer::Bootstrap)
    );
    let m = merge(
        &reg,
        &[
            layer(Layer::Bootstrap, &[("resources.y_bytes", int(3))]),
            layer(L5, &[("resources.y_bytes", int(4))]),
        ],
    )
    .unwrap();
    assert_eq!(m.provenance[&k("resources.y_bytes")], L5);
}

#[test]
fn ct_dep_33_audited_layers_are_l4_and_l5() {
    let reg = Registry::new([
        ladder_key(),
        KeyDecl {
            local_override: true,
            ..decl(
                "a.b_count",
                ValueKind::Integer,
                Some(int(1)),
                Scope::Desired,
            )
        },
        decl(
            "a.c_count",
            ValueKind::Integer,
            Some(int(1)),
            Scope::Desired,
        ),
    ])
    .unwrap();
    let m = merge(
        &reg,
        &[
            layer(Layer::Release, &[("limits.x_count", int(2))]),
            layer(L4, &[("a.c_count", int(2))]),
            layer(L5, &[("a.b_count", int(2))]),
        ],
    )
    .unwrap();
    let audited: Vec<&str> = m.audited().into_iter().map(KeyPath::as_str).collect();
    assert_eq!(audited, ["a.b_count", "a.c_count"]);
    assert_eq!(
        m.provenance[&k("a.c_count")],
        Layer::Desired { revision: 7 }
    );
    assert_eq!(
        m.provenance[&k("a.b_count")],
        Layer::LocalOverride { revision: 3 }
    );
}

#[test]
fn ct_dep_33_unknown_keys_and_permissions_are_refused() {
    let reg = Registry::new([
        decl(
            "plain.d_count",
            ValueKind::Integer,
            Some(int(1)),
            Scope::Desired,
        ),
        decl(
            "plain.b_name",
            ValueKind::String,
            None,
            Scope::NodeBootstrap,
        ),
    ])
    .unwrap();
    let boot = layer(
        Layer::Bootstrap,
        &[("plain.b_name", ConfigValue::String("x".into()))],
    );
    // DENY: an unknown key in every layer names the key and the layer
    for l in [Layer::Release, Layer::Preset, Layer::Bootstrap, L4, L5] {
        let inputs: Vec<LayerInput> = if l == Layer::Bootstrap {
            vec![layer(
                l,
                &[
                    ("plain.b_name", ConfigValue::String("x".into())),
                    ("plain.nope", int(1)),
                ],
            )]
        } else if l.rank() < 3 {
            vec![layer(l, &[("plain.nope", int(1))]), boot.clone()]
        } else {
            vec![boot.clone(), layer(l, &[("plain.nope", int(1))])]
        };
        assert_eq!(
            merge(&reg, &inputs),
            Err(LayeringError::UnknownKey {
                path: k("plain.nope"),
                layer: l
            })
        );
    }
    // DENY: each layer sets only what its row allows
    for (l, path, v) in [
        (Layer::Release, "plain.d_count", int(2)), // not release_may_set
        (Layer::Preset, "plain.d_count", int(2)),  // not a resource key
        (Layer::Bootstrap, "plain.d_count", int(2)), // scope desired, not node-bootstrap
        (L4, "plain.b_name", ConfigValue::String("y".into())), // scope node-bootstrap, not desired
        (L5, "plain.d_count", int(2)),             // no local_override
    ] {
        let mut inputs = vec![boot.clone()];
        let bad = layer(l, &[(path, v)]);
        if l.rank() < 3 {
            inputs.insert(0, bad);
        } else if l == Layer::Bootstrap {
            inputs = vec![layer(
                l,
                &[
                    ("plain.b_name", ConfigValue::String("x".into())),
                    (path, int(2)),
                ],
            )];
        } else {
            inputs.push(bad);
        }
        assert_eq!(
            merge(&reg, &inputs),
            Err(LayeringError::NotPermitted {
                path: k(path),
                layer: l
            }),
            "{l}"
        );
    }
    // PRESERVE: the permitted sets go through
    assert!(
        merge(
            &reg,
            &[boot.clone(), layer(L4, &[("plain.d_count", int(5))])]
        )
        .is_ok()
    );
}

#[test]
fn ct_dep_33_order_kind_and_missing() {
    let reg = Registry::new([
        ladder_key(),
        decl("need.v_name", ValueKind::String, None, Scope::Desired),
    ])
    .unwrap();
    let need = layer(L4, &[("need.v_name", ConfigValue::String("v".into()))]);
    // DENY: out of order, repeated, or L0 as an input
    for bad in [
        vec![
            layer(Layer::Preset, &[]),
            layer(Layer::Release, &[]),
            need.clone(),
        ],
        vec![need.clone(), layer(Layer::Desired { revision: 8 }, &[])],
        vec![layer(Layer::Default, &[]), need.clone()],
    ] {
        assert!(
            matches!(merge(&reg, &bad), Err(LayeringError::LayerOrder { .. })),
            "{bad:?}"
        );
    }
    // DENY: a value of another kind (a string for an integer key)
    assert_eq!(
        merge(
            &reg,
            &[
                layer(
                    Layer::Release,
                    &[("limits.x_count", ConfigValue::String("2".into()))]
                ),
                need.clone()
            ]
        ),
        Err(LayeringError::WrongKind {
            path: k("limits.x_count"),
            layer: Layer::Release
        })
    );
    // DENY: a key with no default that no layer set; PRESERVE: set, it merges
    assert_eq!(
        merge(&reg, &[]),
        Err(LayeringError::Missing {
            path: k("need.v_name")
        })
    );
    assert!(merge(&reg, &[need]).is_ok());
}

#[test]
fn ct_dep_33_floors_reject_and_never_clamp() {
    let reg = Registry::new([ladder_key()]).unwrap();
    // DENY: below the floor from L4 is refused, naming the layer; the value is not raised to the floor
    assert_eq!(
        merge(&reg, &[layer(L4, &[("limits.x_count", int(0))])]),
        Err(LayeringError::FloorViolation {
            path: k("limits.x_count"),
            layer: L4
        })
    );
    // a lower layer below the floor does not matter when a higher layer restores it
    let m = merge(
        &reg,
        &[
            layer(Layer::Release, &[("limits.x_count", int(0))]),
            layer(L4, &[("limits.x_count", int(4))]),
        ],
    )
    .unwrap();
    assert_eq!(m.values[&k("limits.x_count")], int(4));
    // PRESERVE: exactly at the floor passes
    assert_eq!(
        merge(&reg, &[layer(L5, &[("limits.x_count", int(1))])])
            .unwrap()
            .values[&k("limits.x_count")],
        int(1)
    );
    // Exactly: a fixed policy no layer changes
    let fixed = KeyDecl {
        local_override: true,
        floor: Some(Floor::Exactly(ConfigValue::Bool(true))),
        ..decl(
            "audit.persist_required",
            ValueKind::Bool,
            Some(ConfigValue::Bool(true)),
            Scope::Desired,
        )
    };
    let reg = Registry::new([fixed]).unwrap();
    assert!(
        merge(
            &reg,
            &[layer(
                L5,
                &[("audit.persist_required", ConfigValue::Bool(true))]
            )]
        )
        .is_ok()
    );
    assert_eq!(
        merge(
            &reg,
            &[layer(
                L5,
                &[("audit.persist_required", ConfigValue::Bool(false))]
            )]
        ),
        Err(LayeringError::FloorViolation {
            path: k("audit.persist_required"),
            layer: L5
        })
    );
}

#[test]
fn ct_dep_33_registry_and_key_rules() {
    // DENY: the node mode, the epoch, unsigned policy and debugging are never keys (INV-DEP-14, §3.10)
    for bad in [
        "mode",
        "epoch",
        "development.mode",
        "development.epoch",
        "development_epoch",
        "x.development_epoch",
        "development.allow_unsigned",
        "packages.unsigned_ok",
        "worker.debug_enabled",
        "Upper.case",
        "a..b",
        "a.",
        ".a",
        "",
        "1x",
        "x.power-domain",
        "a-b",
    ] {
        assert!(
            matches!(KeyPath::new(bad), Err(LayeringError::BadKeyPath { .. })),
            "{bad:?}"
        );
    }
    // PRESERVE: ordinary keys, other things named mode or epoch, and the one MVP exception
    for ok in [
        "tls.mode",
        "lock.epoch_ms",
        "limits.x_count",
        "topology.power-domain",
        "a1.b_2",
    ] {
        assert!(KeyPath::new(ok).is_ok(), "{ok}");
    }
    // DENY: a repeated key, a default of another kind, a default below its own floor
    assert!(matches!(
        Registry::new([ladder_key(), ladder_key()]),
        Err(LayeringError::BadDeclaration { .. })
    ));
    let wrong = decl(
        "a.b_count",
        ValueKind::Integer,
        Some(ConfigValue::Bool(true)),
        Scope::Desired,
    );
    assert!(matches!(
        Registry::new([wrong]),
        Err(LayeringError::BadDeclaration { .. })
    ));
    let low = KeyDecl {
        floor: Some(Floor::AtLeast(5)),
        ..decl(
            "a.b_count",
            ValueKind::Integer,
            Some(int(1)),
            Scope::Desired,
        )
    };
    assert!(matches!(
        Registry::new([low]),
        Err(LayeringError::BadDeclaration { .. })
    ));
}

/// nv-stx's ruling on #521: a key segment containing `unsigned` or `debug` is refused at every layer, L1 to L5, so no
/// layer can carry unsigned policy or debugging (§3.10). A real key that needs such a word gets an explicit,
/// reviewed allow-row in its registry; the substring rule is never loosened. PRESERVE: the same layers carry an
/// ordinary key.
#[test]
fn ct_dep_33_unsigned_and_debug_words_are_refused_at_every_layer() {
    let reg = Registry::new([KeyDecl {
        release_may_set: true,
        resource: true,
        local_override: true,
        ..decl(
            "worker.log_level",
            ValueKind::String,
            Some(ConfigValue::String("info".into())),
            Scope::Desired,
        )
    }])
    .unwrap();
    let layers = [Layer::Release, Layer::Preset, Layer::Bootstrap, L4, L5];
    for l in layers {
        for path in [
            "worker.debug_log_level",
            "debug",
            "packages.allow_unsigned",
            "unsigned_ok",
            "x.debugger",
            "x.y.unsigned",
        ] {
            // a layer's values are keyed by KeyPath, so the refusal happens before any layer can carry the key
            let refused = KeyPath::new(path);
            assert!(
                matches!(refused, Err(LayeringError::BadKeyPath { .. })),
                "{l}: {path}"
            );
        }
        // PRESERVE: an ordinary key goes through each layer that may set it (L3 may not set a desired key)
        if l != Layer::Bootstrap {
            let m = merge(
                &reg,
                &[layer(
                    l,
                    &[("worker.log_level", ConfigValue::String("warn".into()))],
                )],
            )
            .unwrap();
            assert_eq!(m.provenance[&k("worker.log_level")], l);
        }
    }
    // nor can a registry declare one (a KeyDecl needs a KeyPath)
    assert!(KeyPath::new("worker.debug_log_level").is_err());
}

/// A registry declaring every bootstrap key with scope node-bootstrap and the kind its value has.
fn bootstrap_registry(values: &BTreeMap<KeyPath, ConfigValue>) -> Registry {
    Registry::new(
        DECLARED_KEYS
            .iter()
            .flat_map(|(t, ks)| ks.iter().map(move |key| (*t, *key)))
            .filter_map(|(t, key)| {
                let path = if t.is_empty() {
                    key.to_owned()
                } else {
                    format!("{t}.{key}")
                };
                if path == "schema"
                    || [
                        "topology",
                        "management",
                        "resources",
                        "development",
                        "time",
                        "providers",
                        "bmc",
                        "frontend",
                    ]
                    .contains(&path.as_str())
                {
                    return None; // the format tag and table names are not keys
                }
                let p = k(&path);
                let kind = values.get(&p).map_or(ValueKind::String, ConfigValue::kind);
                Some(KeyDecl {
                    path: p,
                    kind,
                    default: Some(match kind {
                        ValueKind::Bool => ConfigValue::Bool(false),
                        ValueKind::Integer => int(1),
                        ValueKind::String => ConfigValue::String("d".into()),
                        ValueKind::StringList => ConfigValue::StringList(vec![]),
                    }),
                    scope: Scope::NodeBootstrap,
                    release_may_set: false,
                    resource: false,
                    local_override: false,
                    apply: Apply::ServiceRestart,
                    floor: None,
                })
            }),
    )
    .unwrap()
}

#[test]
fn ct_dep_33_node_toml_is_the_l3_input() {
    let doc = std::fs::read_to_string(format!(
        "{}/../../PLANS/architecture/seams/SEAM-19-deployment-runtime.md",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let start = doc
        .find("```toml\n# /etc/nv-stx/node.toml\n")
        .unwrap_or_else(|| {
            panic!("harness: the §3.10 node.toml example block is not in SEAM-19 (NO DATA)")
        });
    let body = &doc[start + "```toml\n".len()..];
    let example = &body[..body.find("\n```").unwrap()];
    let b = NodeBootstrap::parse(example).unwrap();
    let values = b.layer_values();
    // every file key is present at its declared path (14 keys: instance_id, 4 topology, 3 management, 3 resources,
    // dedicated_card, servo_owner, providers.hosted)
    assert_eq!(values.len(), 14, "{:?}", values.keys().collect::<Vec<_>>());
    assert_eq!(
        values[&k("management.bind")],
        ConfigValue::StringList(vec!["10.9.1.2:7443".into()])
    );
    assert_eq!(
        values[&k("providers.hosted")],
        ConfigValue::StringList(vec!["cp-023".into()])
    );
    assert_eq!(
        values[&k("resources.preset")],
        ConfigValue::String("empty-core@2".into())
    );
    assert_eq!(values[&k("resources.state_budget_bytes")], int(16_777_216));
    assert_eq!(
        values[&k("topology.power-domain")],
        ConfigValue::String("feed-a-b".into())
    );
    let reg = bootstrap_registry(&values);
    let m = merge(
        &reg,
        &[LayerInput {
            layer: Layer::Bootstrap,
            values: values.clone(),
        }],
    )
    .unwrap();
    for (key, v) in &values {
        assert_eq!(&m.values[key], v);
        assert_eq!(m.provenance[key], Layer::Bootstrap, "{key}");
    }
    // DENY: the same values are refused from L4 (scope node-bootstrap), so desired state cannot rewrite node.toml keys
    assert!(matches!(
        merge(&reg, &[LayerInput { layer: L4, values }]),
        Err(LayeringError::NotPermitted {
            layer: Layer::Desired { .. },
            ..
        })
    ));
}
