//! The PCFG schema files `schemas/config/pcfg/descriptor-profile.v1.schema.json` and `exact-number.v1.schema.json`
//! (SEAM-17 §3.16.2-§3.16.8; header row L14) against oracles independent of the files: lists hand-copied from the
//! SEAM-17 text (each cited), the JSON Schema 2020-12 vocabulary, and the `pcfg` lint itself run on descriptors.
//!
//! The SUBSET property: everything the V9 lint (`nv_stx_mgmt_api::pcfg`, a fail-closed subset of §3.16) accepts, the
//! frozen profile allows. Checked twice: the lint's documented accepted set (hand-copied from pcfg.rs's module doc,
//! never from the file) is inside the file's allowed set, and the lint, run, refuses every 2020-12 keyword the file
//! does not allow.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;

use nv_stx_mgmt_api::pcfg::{self, Refusal};
use serde_json::{Map, Value, json};

fn repo(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn schema(name: &str) -> Value {
    serde_json::from_str(&repo(&format!("schemas/config/pcfg/{name}"))).unwrap()
}

fn profile() -> Value {
    schema("descriptor-profile.v1.schema.json")
}

fn exact() -> Value {
    schema("exact-number.v1.schema.json")
}

fn set(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn strings(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

// ---- oracles hand-copied from the SEAM-17 text (PLANS/architecture/seams/SEAM-17-management-api.md) ----

/// §3.16.4 L2039: "Canonical exact-number string: -?(0|[1-9][0-9]*)(\.[0-9]*[1-9])? and not "-0"."
const SEAM_CANONICAL: &str = r"-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?";
/// §3.16.4 L2036 `MAX_NUMERIC_TOKEN_CHARS`.
const SEAM_MAX_TOKEN_CHARS: u64 = 64;
/// §3.16.3 L1985 Core row.
const SEAM_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";
/// §3.16.2 L1925-L1937, the `ReleaseDescriptor` members.
const SEAM_REGISTERED_KEYS: [&str; 11] = [
    "descriptor_version",
    "schema_version",
    "schema_digest",
    "package_id",
    "release_id",
    "artifact_digest",
    "required_features",
    "scopes",
    "fields",
    "callbacks",
    "configless",
];
/// §3.16.2 L1961: the packed form omits these two.
const SEAM_REGISTERED_ONLY: [&str; 2] = ["release_id", "artifact_digest"];
/// §3.16.3 L1983-L1991, every keyword of the table, row by row.
const SEAM_KEYWORDS: [&str; 43] = [
    // Core
    "$schema",
    "$id",
    "$ref",
    "$defs",
    "$comment",
    // Structure
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "prefixItems",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minProperties",
    "maxProperties",
    // Choices
    "enum",
    "const",
    "oneOf",
    "anyOf",
    // Conditions
    "allOf",
    "if",
    "then",
    "else",
    "dependentRequired",
    // Strings
    "minLength",
    "maxLength",
    "pattern",
    "format",
    // Numbers
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "x-nv-stx-step",
    "x-nv-stx-exact-number",
    // Annotations
    "title",
    "description",
    "examples",
    "default",
    "readOnly",
    "writeOnly",
    "deprecated",
];
/// §3.16.3 L1993.
const SEAM_FORMATS: [&str; 8] = [
    "date-time",
    "duration",
    "uuid",
    "ipv4",
    "ipv6",
    "hostname",
    "nv-stx-id",
    "nv-stx-secret-ref",
];
/// §3.16.3 L2000 Types row (plus `null` only inside an explicit nullable union).
const SEAM_TYPES: [&str; 6] = ["string", "integer", "number", "boolean", "object", "array"];
/// §3.16.8 L2186-L2192, (member of `x-nv-stx-limits`, value).
const SEAM_LIMITS: [(&str, u64); 7] = [
    ("descriptor_bytes", 256 * 1024),
    ("fields_per_descriptor", 512),
    ("schema_depth", 16),
    ("ref_resolutions_per_validation", 1024),
    ("string_max_length_ceiling", 65_536),
    ("array_max_items_ceiling", 4_096),
    ("compiled_schema_cache_bytes", 32 * 1024 * 1024),
];

// ---- the lint's accepted set, hand-copied from pcfg.rs's module doc ("The accepted subset") ----

const PCFG_DESCRIPTOR_KEYS: [&str; 9] = [
    "descriptor_version",
    "schema_version",
    "schema_digest",
    "required_features",
    "scopes",
    "fields",
    "callbacks",
    "configless",
    "package_id",
];
const PCFG_SCOPES: [&str; 4] = [
    "system",
    "tenant_installation",
    "namespace_provider",
    "bucket_binding",
];
const PCFG_TYPES: [&str; 5] = ["object", "string", "integer", "boolean", "array"];
/// Per type: the keywords besides `type`, `title`, `description` (and `$schema` on a root).
const PCFG_KEYWORDS: [(&str, &[&str]); 5] = [
    (
        "object",
        &["properties", "required", "additionalProperties"],
    ),
    ("string", &["maxLength", "minLength", "enum"]),
    ("integer", &["minimum", "maximum", "enum", "x-nv-stx-step"]),
    ("boolean", &[]),
    ("array", &["items", "maxItems", "minItems"]),
];
const PCFG_COMMON: [&str; 4] = ["type", "title", "description", "$schema"];
/// The `string` with `x-nv-stx-exact-number` row: its keywords besides the common ones.
const PCFG_EXACT_STRING: [&str; 2] = ["maxLength", "x-nv-stx-exact-number"];
/// The members of `x-nv-stx-exact-number` the lint accepts.
const PCFG_EXACT_MEMBERS: [&str; 5] = ["kind", "minimum", "maximum", "step", "step_base"];
/// The members of `x-nv-stx-step`, both required.
const PCFG_STEP_MEMBERS: [&str; 2] = ["size", "base"];

/// The JSON Schema 2020-12 vocabularies (core, applicator, unevaluated, validation, format, content, meta-data), the
/// draft-07 names they replaced, and extension or unknown names: the candidates the lint must refuse unless the file
/// allows them.
const VOCABULARY: [&str; 56] = [
    "$id",
    "$schema",
    "$ref",
    "$anchor",
    "$dynamicRef",
    "$dynamicAnchor",
    "$vocabulary",
    "$comment",
    "$defs",
    "prefixItems",
    "items",
    "contains",
    "additionalProperties",
    "properties",
    "patternProperties",
    "dependentSchemas",
    "propertyNames",
    "if",
    "then",
    "else",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "unevaluatedItems",
    "unevaluatedProperties",
    "type",
    "enum",
    "const",
    "multipleOf",
    "maximum",
    "exclusiveMaximum",
    "minimum",
    "exclusiveMinimum",
    "maxLength",
    "minLength",
    "pattern",
    "maxItems",
    "minItems",
    "uniqueItems",
    "maxContains",
    "minContains",
    "maxProperties",
    "minProperties",
    "required",
    "dependentRequired",
    "format",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
    "title",
    "description",
    "default",
    "deprecated",
    "readOnly",
    "writeOnly",
];
const EXTRA_CANDIDATES: [&str; 9] = [
    "examples",
    "definitions",
    "dependencies",
    "$recursiveRef",
    "additionalItems",
    "x-nv-stx-step",
    "x-nv-stx-exact-number",
    "x-nv-stx-unknown",
    "frobnicate",
];

// ---- the files' allowed sets ----

fn node_def(p: &Value) -> &Map<String, Value> {
    p["$defs"]["node"].as_object().unwrap()
}

fn file_keywords(p: &Value) -> BTreeSet<String> {
    strings(&node_def(p)["propertyNames"]["enum"])
}

// ---- the lint, run ----

fn descriptor(scope: &str, schema: Value) -> Value {
    json!({"descriptor_version": "1", "schema_version": "1", "schema_digest": format!("sha256:{}", "ab".repeat(32)),
           "package_id": "p", "required_features": [], "scopes": [{"scope": scope, "schema": schema}],
           "fields": [], "callbacks": [], "configless": false})
}

fn lint(d: &Value) -> Result<(), Refusal> {
    pcfg::lint_packed_descriptor(64, d, "p")
}

/// A node of `ty` that is valid in the lint, using every keyword the lint documents for that type.
fn full_node(ty: &str) -> Value {
    match ty {
        "object" => {
            json!({"type": "object", "title": "t", "description": "d", "additionalProperties": false,
                           "properties": {"a": {"type": "boolean"}}, "required": ["a"]})
        }
        "string" => {
            json!({"type": "string", "title": "t", "description": "d", "maxLength": 8, "minLength": 1,
                           "enum": ["x", "y"]})
        }
        "integer" => {
            json!({"type": "integer", "title": "t", "description": "d", "minimum": 1, "maximum": 9,
                            "enum": [1, 3], "x-nv-stx-step": {"size": "2", "base": "1"}})
        }
        "boolean" => json!({"type": "boolean", "title": "t", "description": "d"}),
        "array" => {
            json!({"type": "array", "title": "t", "description": "d", "items": {"type": "boolean"},
                          "maxItems": 4, "minItems": 1})
        }
        _ => panic!("{ty}"),
    }
}

/// `node` as the only property of an object root that also carries `$schema`.
fn rooted(node: Value) -> Value {
    json!({"$schema": SEAM_DIALECT, "type": "object", "additionalProperties": false, "properties": {"f": node}})
}

#[test]
fn both_files_parse_and_carry_the_seam_17_header() {
    let doc = repo("PLANS/architecture/seams/SEAM-17-management-api.md");
    let version = doc
        .lines()
        .find_map(|l| l.strip_prefix("| Version | "))
        .and_then(|r| r.split_whitespace().next())
        .unwrap();
    for (name, f) in [("descriptor-profile", profile()), ("exact-number", exact())] {
        assert_eq!(f["$schema"], SEAM_DIALECT, "{name}");
        assert_eq!(f["x-nv-stx-seam"], "SEAM-17", "{name}");
        assert_eq!(f["x-nv-stx-seam-version"], version, "{name}");
        assert_eq!(
            f["$id"],
            format!("https://nv-stx.invalid/schemas/config/pcfg/{name}.v1.schema.json"),
            "{name}"
        );
    }
}

/// The file's canonical form, applied as a validator would: pattern (unanchored search, so the file anchors it),
/// `maxLength`, and the `not`/`const` exclusion.
fn file_accepts(e: &Value, s: &str) -> bool {
    let c = &e["$defs"]["canonical"];
    let re = regex::Regex::new(c["pattern"].as_str().unwrap()).unwrap();
    re.is_match(s)
        && (s.chars().count() as u64) <= c["maxLength"].as_u64().unwrap()
        && c["not"]["const"].as_str() != Some(s)
}

#[test]
fn the_exact_number_form_is_the_seam_text_and_its_golden_cases_go_the_same_way() {
    let doc = repo("PLANS/architecture/seams/SEAM-17-management-api.md");
    assert!(
        doc.contains(&format!(
            "/// Canonical exact-number string: {SEAM_CANONICAL} and not \"-0\"."
        )),
        "the SEAM-17 §3.16.4 line moved or changed: re-copy the oracle"
    );
    let e = exact();
    assert_eq!(e["$ref"], "#/$defs/canonical");
    let c = &e["$defs"]["canonical"];
    assert_eq!(c["type"], "string");
    assert_eq!(c["pattern"], format!("^{SEAM_CANONICAL}$"));
    assert_eq!(c["not"], json!({"const": "-0"}));
    assert_eq!(c["maxLength"], SEAM_MAX_TOKEN_CHARS);
    // §3.16.4 L2055-L2056 golden cases
    assert!(file_accepts(&e, "18446744073709551617"));
    for s in ["1e3", "+1", "01", "-0"] {
        assert!(!file_accepts(&e, s), "{s}");
    }
    // §3.16.4 L2025-L2026 prose: no exponent, leading plus, redundant zeros or negative zero
    for s in ["0", "7", "-7", "0.5", "-0.05", "12.25"] {
        assert!(file_accepts(&e, s), "{s}");
    }
    for s in [
        "", "-", "1.", ".5", "1.50", "00", "-00", "-0.0", "1E3", " 1", "1 ", "0x10", "1.5e1",
    ] {
        assert!(!file_accepts(&e, s), "{s:?}");
    }
    assert!(file_accepts(&e, &"9".repeat(64)));
    assert!(!file_accepts(&e, &"9".repeat(65)));
    // the keyword: the golden `x-nv-stx-exact-number {kind: integer}`; kinds per PCFG §2 L50
    let k = &e["$defs"]["keyword"];
    assert_eq!(k["required"], json!(["kind"]));
    assert_eq!(
        strings(&k["properties"]["kind"]["enum"]),
        set(&["integer", "decimal"])
    );
    // the lint admits the keyword with a spec the engine admits (the golden `{kind: integer}`, and every member the
    // lint documents), on a string node, as the file's last `allOf` rule requires
    let p = profile();
    let rule = &node_def(&p)["allOf"][2];
    assert_eq!(rule["if"], json!({"required": ["x-nv-stx-exact-number"]}));
    assert_eq!(
        rule["then"]["properties"]["type"],
        json!({"const": "string"})
    );
    let field = |kw: Value| json!({"type": "string", "maxLength": 64, "x-nv-stx-exact-number": kw});
    lint(&descriptor(
        "system",
        rooted(field(json!({"kind": "integer"}))),
    ))
    .expect("the golden {kind: integer}");
    let full = json!({"kind": "decimal", "minimum": "-1.5", "maximum": "10", "step": "0.25", "step_base": "0.5"});
    assert_eq!(keys(&full), set(&PCFG_EXACT_MEMBERS));
    lint(&descriptor("system", rooted(field(full)))).expect("every documented member");
    // a subset, never an acceptance beyond the profile: every member the file names is one the lint knows; the
    // members the lint adds (the bounds) sit in the file's open keyword object (no additionalProperties)
    assert!(keys(&k["properties"]).is_subset(&set(&PCFG_EXACT_MEMBERS)));
    assert!(k.get("additionalProperties").is_none());
    // what the file refuses, the lint refuses: no kind, a kind outside the enum, a step that is not positive, a
    // non-canonical step_base, and the keyword on a non-string node
    for (kw, why) in [
        (json!({}), "kind"),
        (json!({"kind": "rational"}), "kind"),
        (
            json!({"kind": "decimal", "step": "0", "step_base": "0"}),
            "step size",
        ),
        (
            json!({"kind": "decimal", "step": "-1", "step_base": "0"}),
            "step size",
        ),
        (
            json!({"kind": "decimal", "step": "1", "step_base": "1.0"}),
            "step_base",
        ),
    ] {
        match lint(&descriptor("system", rooted(field(kw)))) {
            Err(Refusal::DescriptorInvalid(m)) => assert!(m.contains(why), "{why}: {m}"),
            other => panic!("{why}: {other:?}"),
        }
    }
    let on_integer = json!({"type": "integer", "x-nv-stx-exact-number": {"kind": "integer"}});
    assert!(lint(&descriptor("system", rooted(on_integer))).is_err());
}

#[test]
fn the_descriptor_members_are_the_seam_text_and_cover_what_the_lint_accepts() {
    let p = profile();
    let registered = keys(&p["$defs"]["registered_descriptor"]["properties"]);
    let packed = keys(&p["$defs"]["packed_descriptor"]["properties"]);
    assert_eq!(registered, set(&SEAM_REGISTERED_KEYS));
    let mut want_packed = set(&SEAM_REGISTERED_KEYS);
    for k in SEAM_REGISTERED_ONLY {
        want_packed.remove(k);
    }
    assert_eq!(packed, want_packed);
    for form in ["packed_descriptor", "registered_descriptor"] {
        assert_eq!(p["$defs"][form]["additionalProperties"], false, "{form}");
    }
    assert!(set(&PCFG_DESCRIPTOR_KEYS).is_subset(&packed));
    // run: the lint accepts a descriptor with every documented key, and refuses the registered-only ones
    let d = descriptor("system", json!({"type": "boolean"}));
    assert_eq!(keys(&d), set(&PCFG_DESCRIPTOR_KEYS));
    lint(&d).unwrap();
    for k in SEAM_REGISTERED_ONLY {
        let mut d = d.clone();
        d[k] = json!("x");
        assert!(lint(&d).is_err(), "{k}");
    }
    // scopes: the lint's values are the file's ConfigScope values, and the lint accepts each
    let scopes = strings(&p["$defs"]["config_scope"]["enum"]);
    assert_eq!(scopes, set(&PCFG_SCOPES));
    for s in PCFG_SCOPES {
        lint(&descriptor(s, json!({"type": "boolean"}))).unwrap();
    }
    // schema_digest: the form the lint accepts matches the file; a form the file refuses, the lint refuses
    let re = regex::Regex::new(p["$defs"]["sha256_digest"]["pattern"].as_str().unwrap()).unwrap();
    assert!(re.is_match(d["schema_digest"].as_str().unwrap()));
    let upper = format!("sha256:{}", "AB".repeat(32));
    assert!(!re.is_match(&upper));
    let mut d2 = d.clone();
    d2["schema_digest"] = json!(upper);
    assert!(lint(&d2).is_err());
    // configless: the §3.16.2 L1936 empty object schema
    assert_eq!(
        p["$defs"]["configless_rule"]["then"]["properties"]["scopes"]["items"]["properties"]["schema"]
            ["const"],
        json!({"type": "object", "additionalProperties": false})
    );
}

#[test]
fn the_keyword_profile_is_the_seam_table_and_contains_every_keyword_the_lint_accepts() {
    let p = profile();
    let allowed = file_keywords(&p);
    assert_eq!(allowed, set(&SEAM_KEYWORDS), "§3.16.3 table");
    let node = node_def(&p);
    assert_eq!(node["properties"]["$schema"]["const"], SEAM_DIALECT);
    assert_eq!(
        strings(&node["properties"]["format"]["enum"]),
        set(&SEAM_FORMATS)
    );
    assert_eq!(strings(&p["$defs"]["type_name"]["enum"]), set(&SEAM_TYPES));
    // the file names no keyword outside 2020-12 and the two nv-stx extensions (a typo would allow nothing real)
    let known: BTreeSet<String> = VOCABULARY
        .iter()
        .chain(EXTRA_CANDIDATES.iter())
        .map(|s| (*s).to_owned())
        .collect();
    assert!(
        allowed.is_subset(&known),
        "{:?}",
        allowed.difference(&known).collect::<Vec<_>>()
    );

    // documented subset inside the file
    assert!(set(&PCFG_TYPES).is_subset(&set(&SEAM_TYPES)));
    assert!(set(&PCFG_COMMON).is_subset(&allowed));
    for (ty, kws) in PCFG_KEYWORDS {
        for k in kws {
            assert!(allowed.contains(*k), "{ty}.{k}");
        }
        // run: the lint accepts a node of this type with all of them
        let n = full_node(ty);
        let used: BTreeSet<String> = keys(&n);
        let mut want = set(kws);
        want.extend(["type", "title", "description"].map(str::to_owned));
        assert_eq!(used, want, "{ty}");
        lint(&descriptor("system", rooted(n))).unwrap_or_else(|e| panic!("{ty}: {e}"));
    }
    lint(&descriptor("system", rooted(json!({"type": "boolean"}))))
        .expect("$schema on the root is accepted");
    // the exact-number string row, inside the file, and run
    for k in PCFG_EXACT_STRING {
        assert!(allowed.contains(k), "string.{k}");
    }
    let n = json!({"type": "string", "title": "t", "description": "d", "maxLength": 64,
                   "x-nv-stx-exact-number": {"kind": "decimal"}});
    let mut want = set(&PCFG_EXACT_STRING);
    want.extend(["type", "title", "description"].map(str::to_owned));
    assert_eq!(keys(&n), want);
    lint(&descriptor("system", rooted(n))).expect("the exact-number string row");
    // x-nv-stx-step: the lint's members are the file's, all required, and nothing else is accepted
    let step = &node["properties"]["x-nv-stx-step"];
    assert_eq!(keys(&step["properties"]), set(&PCFG_STEP_MEMBERS));
    assert_eq!(strings(&step["required"]), set(&PCFG_STEP_MEMBERS));
    assert_eq!(step["additionalProperties"], false);
    for extra in ["origin", "multiple"] {
        let n = json!({"type": "integer", "x-nv-stx-step": {"size": "2", "base": "1", extra: "1"}});
        assert!(lint(&descriptor("system", rooted(n))).is_err(), "{extra}");
    }

    // run: on every type, the lint refuses each candidate keyword the file does not allow, naming it
    let mut refused = 0;
    for k in VOCABULARY.iter().chain(EXTRA_CANDIDATES.iter()) {
        if allowed.contains(*k) {
            continue;
        }
        for ty in PCFG_TYPES {
            let mut n = full_node(ty);
            n[*k] = json!({});
            match lint(&descriptor("system", rooted(n))) {
                Err(Refusal::DescriptorInvalid(m)) => {
                    assert!(m.contains(&format!("{k:?}")), "{ty}.{k}: {m}")
                }
                other => {
                    panic!("{ty}.{k}: the lint accepted a keyword the profile forbids: {other:?}")
                }
            }
            refused += 1;
        }
    }
    // 56 2020-12 names, 40 of them in the profile; 9 extras, 3 in it: 16 + 6 = 22 names, on each of 5 types
    assert_eq!(refused, 22 * PCFG_TYPES.len());
}

#[test]
fn the_limits_are_the_seam_table_and_the_lint_stays_within_them() {
    let p = profile();
    let limits = p["x-nv-stx-limits"].as_object().unwrap();
    assert_eq!(limits.len(), SEAM_LIMITS.len());
    for (k, v) in SEAM_LIMITS {
        assert_eq!(limits[k], v, "{k}");
    }
    let node = node_def(&p);
    assert_eq!(node["properties"]["maxLength"]["maximum"], 65_536);
    assert_eq!(node["properties"]["maxItems"]["maximum"], 4_096);
    assert_eq!(node["properties"]["pattern"]["maxLength"], 256);
    assert_eq!(p["$defs"]["fields"]["maxItems"], 512);
    assert_eq!(p["$defs"]["scopes"]["maxItems"], 4);
    let lim = |k: &str| limits[k].as_u64().unwrap();
    assert!(pcfg::MAX_DESCRIPTOR_BYTES as u64 <= lim("descriptor_bytes"));
    assert!(pcfg::MAX_SCHEMA_DEPTH as u64 <= lim("schema_depth"));
    assert!(pcfg::MAX_STRING_LENGTH <= lim("string_max_length_ceiling"));
    assert!(pcfg::MAX_ARRAY_ITEMS <= lim("array_max_items_ceiling"));
    // run: the lint refuses one past each ceiling the file states
    let s = json!({"type": "string", "maxLength": lim("string_max_length_ceiling") + 1});
    assert!(lint(&descriptor("system", rooted(s))).is_err());
    let a = json!({"type": "array", "items": {"type": "boolean"}, "maxItems": lim("array_max_items_ceiling") + 1});
    assert!(lint(&descriptor("system", rooted(a))).is_err());
    let d = descriptor("system", json!({"type": "boolean"}));
    assert!(pcfg::lint_packed_descriptor(lim("descriptor_bytes") as usize + 1, &d, "p").is_err());
}
