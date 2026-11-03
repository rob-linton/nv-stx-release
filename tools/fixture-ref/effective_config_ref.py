#!/usr/bin/env python3
"""Independent writer of SEAM-19 §3.10 effective-config files (`nv-stx.effective-config.v1`), and the golden cases of
`nv_stx_config::effective`.

Written from SEAM-19 §3.10, not from the Rust code. The envelope is
{schema, role, generation, release, preset, values, provenance, digest}:
- generation is a decimal string, never "0";
- release is the SHA-256 (lowercase hex) of the role release;
- digest is the SHA-256 (lowercase hex) of the canonical JSON of the object without "digest".

Canonical JSON here is the RFC 8785 subset SEAM-19's rules allow:
- keys sorted;
- no whitespace;
- integers only;
- printable-ASCII strings.
`json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)` is that serialization for this subset. The writer
refuses anything outside it.

Write a file (used by the T1 bed launcher):
    python3 -I tools/fixture-ref/effective_config_ref.py write --role lb --generation 1 --release <hex64> \
        --preset <id> --values values.json out.json
Regenerate the golden cases:
    python3 -I tools/fixture-ref/effective_config_ref.py crates/nv-stx-config/tests/fixtures/effective-config.v1.tsv
Check them:
    python3 -I tools/fixture-ref/effective_config_ref.py --check crates/nv-stx-config/tests/fixtures/effective-config.v1.tsv
"""
import hashlib
import json
import sys

SCHEMA = "nv-stx.effective-config.v1"


def check_subset(v):
    if v is None or isinstance(v, bool):
        return
    if isinstance(v, int):
        return
    if isinstance(v, float):
        raise ValueError("floats are not allowed (SEAM-19: integers only)")
    if isinstance(v, str):
        if not all(0x20 <= ord(c) <= 0x7E for c in v):
            raise ValueError("strings must be printable ASCII")
        return
    if isinstance(v, list):
        for x in v:
            check_subset(x)
        return
    if isinstance(v, dict):
        for k, x in v.items():
            check_subset(k)
            check_subset(x)
        return
    raise ValueError(f"unsupported value {v!r}")


def canonical(v):
    check_subset(v)
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def envelope(values, role, generation, release, preset, provenance=None):
    env = {
        "schema": SCHEMA,
        "role": role,
        "generation": str(generation),
        "release": release,
        "preset": preset,
        "values": values,
        "provenance": provenance or {},
    }
    env["digest"] = hashlib.sha256(canonical(env)).hexdigest()
    return env


def write(values, role, generation, release, preset, provenance=None):
    return canonical(envelope(values, role, generation, release, preset, provenance))


RELEASE = "ab" * 32
VALUES = {"a": 7, "net": {"name": "x-1"}}


def cases():
    """(name, file bytes, expected): expected is `ok` or the SEAM-19 rule name the reader must give."""
    ok_env = envelope(VALUES, "lb", 1, RELEASE, "p1", {"a": "Default"})
    good = canonical(ok_env)
    c = [("ok", good, "ok")]
    c.append(("ok-generation-large", write(VALUES, "lb", (1 << 40) + 3, RELEASE, "p1"), "ok"))

    def mutated(**kw):
        e = dict(ok_env)
        e.update(kw)
        return e

    # A digest computed over different contents.
    bad = dict(ok_env)
    bad["values"] = {"a": 8, "net": {"name": "x-1"}}
    c.append(("digest-mismatch", canonical(bad), "DEP_CONFIG_INVALID"))
    # Non-canonical spellings of the valid file.
    c.append(("whitespace", json.dumps(ok_env, sort_keys=True).encode(), "DEP_CONFIG_INVALID"))
    c.append(("keys-unsorted", json.dumps(ok_env, separators=(",", ":")).encode()
              if list(ok_env) != sorted(ok_env) else b"{}", "DEP_CONFIG_INVALID"))
    c.append(("trailing-newline", good + b"\n", "DEP_CONFIG_INVALID"))
    # A float (written by hand: the writer refuses it), with a digest that would otherwise match.
    f = dict(ok_env)
    f["values"] = {"a": 7.0, "net": {"name": "x-1"}}
    c.append(("float", json.dumps(f, sort_keys=True, separators=(",", ":")).encode(), "DEP_CONFIG_INVALID"))
    # Envelope fields, each re-digested so only the named rule fails.
    def redigest(e):
        e = dict(e)
        e.pop("digest", None)
        e["digest"] = hashlib.sha256(canonical(e)).hexdigest()
        return canonical(e)

    c.append(("role-storage", redigest(mutated(role="storage")), "DEP_CONFIG_INVALID"))
    c.append(("schema-other", redigest(mutated(schema="nv-stx.effective-config.v2")), "DEP_CONFIG_INVALID"))
    c.append(("generation-0", redigest(mutated(generation="0")), "DEP_CONFIG_INVALID"))
    c.append(("generation-not-decimal", redigest(mutated(generation="1x")), "DEP_CONFIG_INVALID"))
    c.append(("release-short", redigest(mutated(release="ab" * 31)), "DEP_CONFIG_INVALID"))
    c.append(("release-upper", redigest(mutated(release="AB" * 32)), "DEP_CONFIG_INVALID"))
    c.append(("unknown-envelope-key", redigest(mutated(extra="x")), "DEP_CONFIG_UNKNOWN_KEY"))
    c.append(("unknown-values-key", redigest(mutated(values={"a": 7, "b": 1, "net": {"name": "x-1"}})),
              "DEP_CONFIG_UNKNOWN_KEY"))
    c.append(("unknown-nested-key", redigest(mutated(values={"a": 7, "net": {"name": "x-1", "z": 1}})),
              "DEP_CONFIG_UNKNOWN_KEY"))
    c.append(("values-wrong-type", redigest(mutated(values={"a": "7", "net": {"name": "x-1"}})),
              "DEP_CONFIG_INVALID"))
    no_values = dict(ok_env)
    del no_values["values"]
    c.append(("values-missing", redigest(no_values), "DEP_CONFIG_INVALID"))
    return c


def render():
    out = ["# name\tfile hex\texpected (ok | SEAM-19 rule name)"]
    for name, body, expected in cases():
        out.append(f"{name}\t{body.hex()}\t{expected}")
    return "\n".join(out) + "\n"


def main(argv):
    if len(argv) >= 2 and argv[1] == "write":
        args = argv[2:]
        opts = {}
        while len(args) > 1 and args[0].startswith("--"):
            opts[args[0][2:]] = args[1]
            args = args[2:]
        if len(args) != 1 or set(opts) != {"role", "generation", "release", "preset", "values"}:
            print(__doc__, file=sys.stderr)
            return 2
        with open(opts["values"], encoding="ascii") as f:
            values = json.load(f)
        body = write(values, opts["role"], int(opts["generation"]), opts["release"], opts["preset"])
        with open(args[0], "wb") as f:
            f.write(body)
        return 0
    # A bare `--check`, or a path starting with `-`, is a usage error: it must never write a file named after a flag.
    if len(argv) == 3 and argv[1] == "--check" and not argv[2].startswith("-"):
        with open(argv[2], encoding="ascii") as f:
            if f.read() != render():
                print("cases differ from the reference", file=sys.stderr)
                return 1
        print(f"ok: {len(cases())} cases")
        return 0
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "w", encoding="ascii") as f:
        f.write(render())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
