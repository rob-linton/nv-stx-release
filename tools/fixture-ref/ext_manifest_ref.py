# Independent reference for SEAM-16 0.9 CT-EXT-81 (hook catalogue) and CT-EXT-82 (package-manifest schema).
#
# CT-EXT-81 reads the SEAM-16 seam document itself: codes, names, subscribability and byte access from the §3.9 table,
# the declarable modes from §3.9's free-text Mode column (a token map, so a §3.9.1 row that disagrees with §3.9 fails),
# the classes from the §3.9.1 table, and each class's policies from the §3.10.4 "Allowed for" column. It compares them
# with schemas/records/ext-hook-catalogue.v1.json, never with the Rust loader under test.
#
# CT-EXT-82 validates the fixtures under schemas/records/fixtures/ext/package-manifest/ with two validators that share
# no code with the Rust verifier: the third-party `jsonschema` Draft 2020-12 validator, and the keyword-subset validator
# of tools/fixture-ref/nvx.py (SEAM-19's reference), which must agree. Valid fixtures must also pass nvx.py's V10
# consistency and V12 checks. Each invalid fixture must fail with exactly one error, at the instance path and keyword
# its `.expect.json` records.
#
#   python3 -I tools/fixture-ref/ext_manifest_ref.py generate   # rewrite the fixtures from the cases below
#   python3 -I tools/fixture-ref/ext_manifest_ref.py check      # CT-EXT-81 and CT-EXT-82 (exit 0 = pass)
import importlib.metadata, importlib.util, json, os, re, sys

import jsonschema

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SEAM = os.path.join(ROOT, "PLANS/architecture/seams/SEAM-16-plugin-extension.md")
CATALOGUE = os.path.join(ROOT, "schemas/records/ext-hook-catalogue.v1.json")
SCHEMA = os.path.join(ROOT, "schemas/records/ext-package-manifest.v1.schema.json")
FIXTURES = os.path.join(ROOT, "schemas/records/fixtures/ext/package-manifest")
SUBSET = {"$schema", "$id", "title", "description", "$defs", "$ref", "type", "const", "enum", "pattern", "minLength",
          "maxLength", "minimum", "maximum", "minItems", "maxItems", "uniqueItems", "items", "required", "properties",
          "additionalProperties", "propertyNames", "maxProperties"}


class Fail(Exception):
    pass


def load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def nvx():
    spec = importlib.util.spec_from_file_location("nvx_ref", os.path.join(ROOT, "tools/fixture-ref/nvx.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# ------------------------------------------------------------------------------------------------ CT-EXT-81
def section(text, start, stop):
    i = text.index(start)
    j = text.index(stop, i + len(start))
    return text[i:j]


def rows(block):
    out = []
    for line in block.splitlines():
        if not line.startswith("| ") or line.startswith("|---"):
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
        out.append(cells)
    return out


def ticked(s):
    return re.findall(r"`([^`]+)`", s)


def modes_from_39(cell):
    """The declarable modes a §3.9 Mode cell states (free text), by token."""
    c = cell.lower()
    if "never subscribable" in c:
        return set()
    m = set()
    if re.search(r"\bsync\b", c): m.add("sync")
    if re.search(r"\basync\b", c): m.add("async")
    if re.search(r"\bstreaming\b", c): m.add("streaming")
    if re.search(r"\bjob\b", c): m.add("job")
    if re.search(r"\bbest-effort\b", c): m.add("best-effort")
    if re.search(r"\bdurable\b", c): m.add("async")
    if "per declaration" in c: m |= {"sync", "async"}
    if not m:
        raise Fail(f"§3.9 Mode cell not understood: {cell!r}")
    return m


BYTE_ACCESS = {"none": "none", "none by default": "none", "-": "none", "granted windows": "windows",
               "part windows": "part-windows", "full candidate": "full-candidate", "`source.read`": "source-read",
               "via `source.read`": "source-read", "per capability": "per-capability"}


def check_catalogue(text, cat):
    s39 = section(text, "### 3.9 Hook catalogue", "#### 3.9.1 ")
    hooks39 = [r for r in rows(s39) if re.fullmatch(r"0x00[0-9A-F]{2}", r[0])]
    if len(hooks39) != 27:
        raise Fail(f"NO DATA: parsed {len(hooks39)} §3.9 hook rows, expected 27")
    s391 = section(text, "#### 3.9.1 ", "### 3.10 ")
    cls391 = {}
    for r in rows(s391):
        if r[0] in ("Hook", "Class") or len(r) != 3:
            continue
        for h in ticked(r[0]):
            if "none: core only" in r[1]:
                cls391[h] = {}
                continue
            pairs = re.findall(r"`([a-z-]+)` → `([a-z-]+)`", r[1])
            if not pairs:
                raise Fail(f"§3.9.1 row not understood: {r[1]!r}")
            cls391[h] = dict(pairs)
    s3104 = section(text, "#### 3.10.4 Failure policies", "### 3.11 ")
    want_classes = {}
    for r in rows(s3104):
        if not r[0].startswith("`") or r[0] == "`FailurePolicy`" or len(r) != 4:
            continue
        policy = ticked(r[0])[0]
        allowed = r[1]
        is_default = "the default" in allowed
        found = re.findall(r"(required|optional|every) declarations? of class `([a-z-]+)`", allowed)
        if not found:
            raise Fail(f"§3.10.4 row not understood: {allowed!r}")
        for who, cls in found:
            for flag in (("required", "optional") if who == "every" else (who,)):
                e = want_classes.setdefault(cls, {}).setdefault(flag, {"allowed": [], "default": None})
                e["allowed"].append(policy)
                if is_default:
                    if e["default"] is not None:
                        raise Fail(f"§3.10.4: two defaults for {cls}/{flag}")
                    e["default"] = policy
    for cls in want_classes.values():
        for e in cls.values():
            e["allowed"].sort()
    got_classes = {c: {f: {"allowed": sorted(p["allowed"]), "default": p["default"]} for f, p in v.items()}
                   for c, v in cat["classes"].items()}
    if got_classes != want_classes:
        raise Fail(f"classes differ from §3.10.4:\n catalogue {got_classes}\n document  {want_classes}")
    by_name = {h["name"]: h for h in cat["hooks"]}
    if len(by_name) != len(cat["hooks"]) or len(cat["hooks"]) != 27:
        raise Fail("catalogue: 27 distinct hooks expected")
    for r in hooks39:
        code, name = int(r[0], 16), ticked(r[1])[0]
        h = by_name.get(name)
        if h is None or h["code"] != code:
            raise Fail(f"{name}: code or presence differs from §3.9")
        modes = modes_from_39(r[5])
        if h["subscribable"] != bool(modes):
            raise Fail(f"{name}: subscribable differs from §3.9")
        got_modes = {m["mode"]: m["class"] for m in h["modes"]}
        if set(got_modes) != modes:
            raise Fail(f"{name}: modes {sorted(got_modes)} differ from §3.9 {sorted(modes)}")
        if got_modes != cls391.get(name):
            raise Fail(f"{name}: classes {got_modes} differ from §3.9.1 {cls391.get(name)}")
        ba = BYTE_ACCESS.get(r[6])
        if ba is None:
            raise Fail(f"{name}: §3.9 byte access {r[6]!r} not understood")
        if h["byte_access"] != ba:
            raise Fail(f"{name}: byte access {h['byte_access']} differs from §3.9 {ba}")
        for m, c in got_modes.items():
            if m in ("sync", "streaming") and c != "gate":
                raise Fail(f"{name}: a {m} declaration must be class gate (§3.9.1)")
    if set(cls391) != set(by_name):
        raise Fail("§3.9.1 does not list every hook exactly once")
    for c, v in cat["classes"].items():
        for flag, p in v.items():
            if p["default"] not in p["allowed"]:
                raise Fail(f"{c}/{flag}: default not allowed")
            if flag == "required" and {"skip-on-timeout", "best-effort"} & set(p["allowed"]):
                raise Fail(f"{c}: a required declaration may fail open")
    return len(hooks39)


# ------------------------------------------------------------------------------------------------ CT-EXT-82
def base_plugin():
    ext = {
        "extension_version": 1, "required_features": [], "class": "bucket-plugin",
        "hosting": {"modes": ["sandboxed-worker"], "entry": "metadata-check"},
        "native_dependencies": [],
        "hooks": [
            {"hook": "put.admit", "bundle": "core", "required": True, "mode": "sync"},
            {"hook": "object.validate", "bundle": "scan", "required": True, "mode": "job"},
            {"hook": "object.committed", "bundle": "describe", "required": False, "mode": "async"},
            {"hook": "get.completed", "bundle": "describe", "required": False, "mode": "best-effort"}],
        "bundles": [
            {"id": "core", "required": True, "hooks": ["put.admit"], "valid_with": []},
            {"id": "scan", "required": False, "hooks": ["object.validate"], "valid_with": ["core"]},
            {"id": "describe", "required": False, "hooks": ["object.committed", "get.completed"], "valid_with": ["core"]}],
        "provides": [],
        "capabilities": [
            {"name": "source.read", "version": "1", "reason": "read the candidate being validated"},
            {"name": "native.op:sha256", "version": "1", "reason": "hash"},
            {"name": "egress:https-audit", "version": "1", "reason": "post the verdict to the audit sink"}],
        "egress": [{"destination_profile": "https-audit", "operations": ["post"], "max_bytes_per_invocation": 4096}],
        "callbacks": [],
        "output_schemas": [{"path": "schemas/output/verdict.json", "sha256": "ab" * 32}],
        "worker_resources": {"pids": 8, "fds": 64, "scratch_bytes": 16777216, "output_ratio": 50},
        "properties": {"deterministic": True, "range_independent": False, "streaming": True},
        "processing_profiles": ["streaming"],
        "state_schemas": [{"name": "scan-state", "version": 1}],
        "failure_modes": [
            {"hook": "put.admit", "on_timeout": "deny", "on_error": "deny", "on_crash": "deny"},
            {"hook": "object.validate", "on_timeout": "queue", "on_error": "queue", "on_crash": "queue"},
            {"hook": "object.committed", "on_timeout": "retry-then-dead-letter", "on_error": "retry-then-dead-letter",
             "on_crash": "retry-then-dead-letter"},
            {"hook": "get.completed", "on_timeout": "best-effort", "on_error": "best-effort", "on_crash": "best-effort"}],
        "errors": [{"code": "dataset.missing", "kind": "validation_failed", "retry": "no",
                    "message": "dataset-id is required"}],
        "compatible_profiles": {"security": [{"id": "trusted-infrastructure", "version": 1}],
                                "transport": ["accelerated-strict"]},
        "unsafe_inventory": {"forbid_unsafe": True, "unsafe_crates": [{"name": "memchr", "version": "2.7.4"}], "ffi": []},
        "upgrade_guidance": "Rebind after upgrading.\nNo state migration is needed.",
        "extensions": {"vendor.note": {"critical": False, "value": {"x": 1}}}}
    priv = {"class": "bucket-plugin", "capabilities": ["egress:https-audit", "native.op:sha256", "source.read"],
            "egress_profiles": ["https-audit"], "native_operations": ["sha256"], "unsafe_exception": False}
    return {"artifact_kind": "plugin", "execution_class": "processing-worker", "extension": ext, "privileges": priv}


def base_data_path():
    ext = {
        "extension_version": 1, "required_features": [], "class": "data-path-provider",
        "hosting": {"modes": ["static-linked", "c-abi-module"], "service": "storage", "entry": "nvstx_provider_api_v1"},
        "native_dependencies": [], "hooks": [], "bundles": [],
        "provides": [{"family": "nv-stx.transform.codec.v1", "versions": [{"major": 1, "minor": 0}],
                      "descriptor": {"path": "data/provider-descriptor.json", "sha256": "cd" * 32}}],
        "capabilities": [], "egress": [], "callbacks": [], "output_schemas": [],
        "properties": {"deterministic": True, "range_independent": True, "streaming": True},
        "processing_profiles": [], "state_schemas": [], "failure_modes": [], "errors": [],
        "compatible_profiles": {"security": [], "transport": []},
        "unsafe_inventory": {"forbid_unsafe": True, "unsafe_crates": [], "ffi": []}}
    priv = {"class": "data-path-provider", "capabilities": [], "egress_profiles": [], "native_operations": [],
            "unsafe_exception": False}
    return {"artifact_kind": "provider", "execution_class": "data-path-provider", "extension": ext, "privileges": priv}


def base_product_service():
    m = base_data_path()
    ext = m["extension"]
    ext.update({"class": "product-service", "product_service_kind": "management-handler",
                "hosting": {"modes": ["provider-process"], "entry": "cp-023"},
                "provides": [{"family": "nv-stx.mgmt-handler.v1", "versions": [{"major": 1, "minor": 2}],
                              "descriptor": {"path": "data/descriptor.json", "sha256": "ef" * 32}}],
                "callbacks": [{"name": "config.validate", "kind": "validate",
                               "input_schema": {"path": "config/schemas/bucket.schema.json", "sha256": "01" * 32},
                               "output_schema": {"path": "schemas/output/validate.json", "sha256": "02" * 32},
                               "budget": {"cpu_ms": 200, "wall_ms": 2000, "memory_bytes": 67108864,
                                          "output_bytes": 262144}}],
                "unsafe_inventory": {"forbid_unsafe": False, "unsafe_crates": [{"name": "nix", "version": "0.29.0"}],
                                     "ffi": [{"library": "libc.so.6", "reason": "process controls"}]},
                # SEAM-16 0.11 (OD-EXT-33 (a)): a declared native dependency carries the soname V8 matches exactly
                "native_dependencies": [{"name": "libpq", "soname": "libpq.so.5", "version": "16.4",
                                         "sha256": "3c" * 32, "qualification_ref": "nvq-native-libpq-16.4"}]})
    m.update(artifact_kind="provider", execution_class="product-service-provider",
             privileges={"class": "product-service", "capabilities": [], "egress_profiles": [], "native_operations": [],
                         "unsafe_exception": True})
    return m


def mut(fn):
    m = base_plugin()
    fn(m)
    return m


VALID = {
    "bucket-plugin-full": base_plugin,
    "data-path-provider-static": base_data_path,
    "product-service-provider-process": base_product_service,
}
# name: (fixture, target, instance path, keyword)
INVALID = {
    "unknown-top-level-field": (lambda: mut(lambda m: m["extension"].update(hook_plan=[])), "extension", "", "additionalProperties"),
    "missing-array-egress": (lambda: mut(lambda m: m["extension"].pop("egress")), "extension", "", "required"),
    "extension-version-2": (lambda: mut(lambda m: m["extension"].update(extension_version=2)), "extension", "/extension_version", "const"),
    "hook-declaration-unknown-key": (lambda: mut(lambda m: m["extension"]["hooks"][0].update(failure_mode="deny")), "extension", "/hooks/0", "additionalProperties"),
    "hook-declaration-missing-mode": (lambda: mut(lambda m: m["extension"]["hooks"][0].pop("mode")), "extension", "/hooks/0", "required"),
    "hook-commit-check": (lambda: mut(lambda m: m["extension"]["hooks"][0].update(hook="object.commit-check")), "extension", "/hooks/0/hook", "enum"),
    "hook-mode-unknown": (lambda: mut(lambda m: m["extension"]["hooks"][0].update(mode="lossy")), "extension", "/hooks/0/mode", "enum"),
    "failure-policy-unknown": (lambda: mut(lambda m: m["extension"]["failure_modes"][0].update(on_timeout="allow")), "extension", "/failure_modes/0/on_timeout", "enum"),
    "capability-version-integer": (lambda: mut(lambda m: m["extension"]["capabilities"][0].update(version=1)), "extension", "/capabilities/0/version", "type"),
    "capability-reason-too-long": (lambda: mut(lambda m: m["extension"]["capabilities"][0].update(reason="r" * 257)), "extension", "/capabilities/0/reason", "maxLength"),
    "output-ratio-float": (lambda: mut(lambda m: m["extension"]["worker_resources"].update(output_ratio=0.5)), "extension", "/worker_resources/output_ratio", "type"),
    "schema-ref-dotdot-path": (lambda: mut(lambda m: m["extension"]["output_schemas"][0].update(path="../verdict.json")), "extension", "/output_schemas/0/path", "pattern"),
    "profile-ref-missing-version": (lambda: mut(lambda m: m["extension"]["compatible_profiles"]["security"][0].pop("version")), "extension", "/compatible_profiles/security/0", "required"),
    "processing-profile-unknown": (lambda: mut(lambda m: m["extension"].update(processing_profiles=["gpu-direct"])), "extension", "/processing_profiles/0", "enum"),
    "hosting-mode-duplicate": (lambda: mut(lambda m: m["extension"]["hosting"].update(modes=["sandboxed-worker", "sandboxed-worker"])), "extension", "/hosting/modes", "uniqueItems"),
    "error-kind-kernel-only": (lambda: mut(lambda m: m["extension"]["errors"][0].update(kind="fenced")), "extension", "/errors/0/kind", "enum"),
    "extension-entry-without-value": (lambda: mut(lambda m: m["extension"]["extensions"]["vendor.note"].pop("value")), "extension", "/extensions/vendor.note", "required"),
    "privileges-unknown-key": (lambda: mut(lambda m: m["privileges"].update(trust="high")), "privileges", "", "additionalProperties"),
    "privileges-unsafe-exception-string": (lambda: mut(lambda m: m["privileges"].update(unsafe_exception="no")), "privileges", "/unsafe_exception", "type"),
    "native-dependency-missing-soname": (lambda: (lambda m: (m["extension"]["native_dependencies"][0].pop("soname"), m)[1])(base_product_service()), "extension", "/native_dependencies/0", "required"),
}


def dump(p, obj):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")


MUTATIONS = os.path.join(FIXTURES, "mutations.v1.json")


def resolve(s, root):
    while isinstance(s, dict) and "$ref" in s:
        s = root["$defs"][s["$ref"][len("#/$defs/"):]]
    return s


def child_schema(s, root, key):
    s = resolve(s, root)
    if isinstance(key, int):
        return resolve(s.get("items", {}), root)
    if key in s.get("properties", {}):
        return resolve(s["properties"][key], root)
    ap = s.get("additionalProperties")
    return resolve(ap, root) if isinstance(ap, dict) else {}


def ptr(tokens):
    return "".join("/" + str(t).replace("~", "~0").replace("/", "~1") for t in tokens)


def candidates(s, cur):
    """Boundary values for one node, from its schema keywords. Never an integral float (JSON Schema reads 1.0 as an
    integer, I-JSON refuses floats) and never a string ending in LF (Python `re`'s `$` matches before a final LF,
    ECMA-262's does not)."""
    out = []
    if "enum" in s or "const" in s:
        out += ["zz-not-listed", 7]
    t = s.get("type")
    if t == "string" or (t is None and isinstance(cur, str)):
        mx, mn = s.get("maxLength"), s.get("minLength", 0)
        out += ["", "a", "A", "a b", "-a", ".a", "a.", "a:b", "a::b", "1", "9", "0", "é", "a/b", "_a", "a_b",
                "nv-stx.x.v1", "nv-stx.v1", "nv-stx.a.b.v0", "nv-stx.a.v10000", "v1", "a" * 63, "a" * 64,
                "a" * 65, "0" * 64, "A" * 64, "0" * 63, 5, True]
        pattern = s.get("pattern", "")
        if mx == 128 or "{0,127}" in pattern or "{1,128}" in pattern:
            out += ["a" * 128, "a" * 129]
        if isinstance(cur, str) and cur:
            out += [cur.upper(), cur + "-", cur + "!", cur[:-1], cur + cur[-1]]
        if mx is not None and mx > 129:
            out += ["a" * mx, "a" * (mx + 1)]
        if mn:
            out += ["a" * (mn - 1)]
    elif t == "integer" or (t is None and isinstance(cur, int) and not isinstance(cur, bool)):
        lo, hi = s.get("minimum"), s.get("maximum")
        out += [0, 1, -1, 2 ** 53 - 1, 2 ** 53, 0.5, "1", False]
        for b in (lo, hi):
            if b is not None:
                out += [b - 1, b, b + 1]
    elif t == "boolean" or isinstance(cur, bool):
        out += ["true", 1, 0]
    elif t == "array" or isinstance(cur, list):
        mx, mn = s.get("maxItems"), s.get("minItems", 0)
        out += [{}, "x", []]
        if cur:
            out += [cur + [cur[0]], cur[:1]]
            if mx is not None and mx <= 64:
                out += [(cur * (mx // len(cur) + 2))[: mx + 1], (cur * (mx // len(cur) + 2))[:mx]]
        if mn:
            out += [cur[: mn - 1]]
    elif t == "object" or isinstance(cur, dict):
        out += [[], "x"]
    return out


def mutations_of(base_name, target, inst, schema, root):
    """(pointer, op, value) patches over every node of `inst`. `extensions[*].value` is any JSON except null."""
    out = []

    def walk(node, s, tokens, in_any):
        s = resolve(s, root)
        p = ptr(tokens)
        if tokens and not in_any:
            for v in candidates(s, node):
                out.append((p, "set", v))
            out.append((p, "set", None))
        if isinstance(node, dict):
            out.append((ptr(tokens + ["zz_unknown"]), "set", 1))
            for k, v in node.items():
                if not in_any:
                    out.append((ptr(tokens + [k]), "remove", None))
                any_here = in_any or (tokens[-2:-1] == ["extensions"] and k == "value")
                walk(v, child_schema(s, root, k), tokens + [k], any_here)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, child_schema(s, root, i), tokens + [i], in_any)

    walk(inst, schema, [], False)
    seen, uniq = set(), []
    for p, op, v in out:
        key = (p, op, json.dumps(v, sort_keys=True))
        if key not in seen:
            seen.add(key)
            uniq.append({"base": base_name, "target": target, "pointer": p, "op": op, "value": v})
    return uniq


def apply_patch(inst, pointer, op, value):
    toks = [t.replace("~1", "/").replace("~0", "~") for t in pointer.split("/")[1:]]
    doc = json.loads(json.dumps(inst))
    if not toks:
        return value
    parent = doc
    for t in toks[:-1]:
        parent = parent[int(t)] if isinstance(parent, list) else parent[t]
    last = toks[-1]
    if isinstance(parent, list):
        if op == "remove":
            del parent[int(last)]
        else:
            parent[int(last)] = value
    elif op == "remove":
        del parent[last]
    else:
        parent[last] = value
    return doc


def build_mutations(schema):
    ext_v, priv_v = validators(schema)
    entries = []
    for name, fn in VALID.items():
        m = fn()
        for target, s in (("extension", schema), ("privileges", schema["$defs"]["privileges"])):
            for e in mutations_of(name, target, m[target], s, schema):
                inst = apply_patch(m[target], e["pointer"], e["op"], e["value"])
                v = ext_v if target == "extension" else priv_v
                e["valid"] = v.is_valid(inst)
                entries.append(e)
    return entries


def validators(schema):
    priv_schema = dict(schema["$defs"]["privileges"], **{"$defs": schema["$defs"]})
    return jsonschema.Draft202012Validator(schema), jsonschema.Draft202012Validator(priv_schema)


def generate():
    for name, fn in VALID.items():
        dump(os.path.join(FIXTURES, "valid", f"{name}.json"), fn())
    for name, (fn, target, path, kw) in INVALID.items():
        dump(os.path.join(FIXTURES, "invalid", f"{name}.json"), fn())
        dump(os.path.join(FIXTURES, "invalid", f"{name}.expect.json"),
             {"target": target, "instance_path": path, "keyword": kw})
    with open(MUTATIONS, "w", encoding="utf-8") as f:
        json.dump({"schema": "nv-stx.ext.manifest-mutations.v1", "entries": build_mutations(load(SCHEMA))}, f,
                  ensure_ascii=False, separators=(",", ":"))
        f.write("\n")


def check_mutations(schema):
    """Every committed corpus entry is re-derived and its verdict re-decided by jsonschema."""
    corpus = load(MUTATIONS)
    want = build_mutations(schema)
    if corpus.get("schema") != "nv-stx.ext.manifest-mutations.v1" or corpus.get("entries") != want:
        raise Fail("mutations.v1.json differs from the reference corpus or its jsonschema verdicts (run generate)")
    n_valid = sum(e["valid"] for e in want)
    if len(want) < 300 or n_valid == 0 or n_valid == len(want):
        raise Fail(f"NO DATA: corpus of {len(want)} entries with {n_valid} valid")
    return len(want), n_valid


def keywords(node, out):
    if isinstance(node, dict):
        for k, v in node.items():
            if k.startswith("x-"):
                continue
            if k not in ("properties", "$defs"):
                out.add(k)
            if k in ("properties", "$defs"):
                for sub in v.values(): keywords(sub, out)
            elif k == "enum" or k == "const":
                continue
            else:
                keywords(v, out)
    elif isinstance(node, list):
        for v in node: keywords(v, out)
    return out


def check_fixtures(schema, ref):
    jsonschema.Draft202012Validator.check_schema(schema)
    used = keywords(schema, set())
    if not used <= SUBSET:
        raise Fail(f"schema keywords outside the nvx.py subset: {sorted(used - SUBSET)}")
    ext_v = jsonschema.Draft202012Validator(schema)
    priv_schema = dict(schema["$defs"]["privileges"], **{"$defs": schema["$defs"]})
    priv_v = jsonschema.Draft202012Validator(priv_schema)

    def subset_ok(inst, target):
        root = schema
        s = schema if target == "extension" else schema["$defs"]["privileges"]
        try:
            ref.validate(inst, s, root)
            return True
        except ref.SchemaError:
            return False

    vdir, idir = os.path.join(FIXTURES, "valid"), os.path.join(FIXTURES, "invalid")
    valid = sorted(f for f in os.listdir(vdir) if f.endswith(".json"))
    invalid = sorted(f for f in os.listdir(idir) if f.endswith(".json") and not f.endswith(".expect.json"))
    if not valid or not invalid:
        raise Fail("NO DATA: no fixtures found")
    if sorted(v[:-5] for v in valid) != sorted(VALID) or sorted(i[:-5] for i in invalid) != sorted(INVALID):
        raise Fail("the committed fixtures differ from this reference's case list (run generate)")
    for f in valid:
        m = load(os.path.join(vdir, f))
        if m != VALID[f[:-5]]():
            raise Fail(f"{f}: committed bytes differ from the reference case")
        for target, v in (("extension", ext_v), ("privileges", priv_v)):
            errs = list(v.iter_errors(m[target]))
            if errs:
                raise Fail(f"valid/{f}: {target}: {errs[0].message}")
            if not subset_ok(m[target], target):
                raise Fail(f"valid/{f}: {target}: the nvx.py subset validator refuses it")
        why = ref.v10_consistency(m)
        if why:
            raise Fail(f"valid/{f}: nvx.py V10 refuses: {why}")
        why = ref.v12_errors(m["extension"])
        if why:
            raise Fail(f"valid/{f}: nvx.py V12 refuses: {why}")
    for f in invalid:
        m = load(os.path.join(idir, f))
        exp = load(os.path.join(idir, f[:-5] + ".expect.json"))
        fn, target, path, kw = INVALID[f[:-5]]
        if m != fn() or exp != {"target": target, "instance_path": path, "keyword": kw}:
            raise Fail(f"{f}: committed bytes differ from the reference case")
        v = ext_v if target == "extension" else priv_v
        errs = list(v.iter_errors(m[target]))
        if len(errs) != 1:
            raise Fail(f"invalid/{f}: {len(errs)} errors, expected exactly 1: {[e.message for e in errs]}")
        e = errs[0]
        got = "".join(f"/{p}" for p in e.absolute_path)
        if (got, e.validator) != (path, kw):
            raise Fail(f"invalid/{f}: failed at {got!r} {e.validator}, expected {path!r} {kw}")
        if subset_ok(m[target], target):
            raise Fail(f"invalid/{f}: the nvx.py subset validator accepts it")
        # paired positive: the same document with the other target untouched validates on that target
        other = "privileges" if target == "extension" else "extension"
        if list((priv_v if other == "privileges" else ext_v).iter_errors(m[other])):
            raise Fail(f"invalid/{f}: more than one defect ({other} is also invalid)")
    return len(valid), len(invalid)


def main(argv):
    if argv[1:] == ["generate"]:
        generate()
        return 0
    if argv[1:] != ["check"]:
        print(__doc__ or "usage: ext_manifest_ref.py generate|check", file=sys.stderr)
        return 2
    try:
        with open(SEAM, encoding="utf-8") as f:
            text = f.read()
        n = check_catalogue(text, load(CATALOGUE))
        print(f"CT-EXT-81: hook catalogue equals SEAM-16 §3.9/§3.9.1/§3.10.4 ({n} hooks)")
        nv, ni = check_fixtures(load(SCHEMA), nvx())
        print(f"CT-EXT-82: {nv} valid and {ni} invalid fixtures agree with jsonschema {importlib.metadata.version('jsonschema')}, "
              f"the nvx.py subset validator and nvx.py V10/V12")
        nm, nmv = check_mutations(load(SCHEMA))
        print(f"CT-EXT-82: mutation corpus of {nm} entries ({nmv} valid) re-decided by jsonschema")
    except Fail as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
