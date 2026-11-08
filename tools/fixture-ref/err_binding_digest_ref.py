#!/usr/bin/env python3
"""Independent reference for SEAM-20 §3.16 binding-digest vectors (CT-ERR-14).

Written from the seam text, RFC 8785 and ECMA-262 §7.1.12.1 alone; shares no code with `nv-stx-errors::idempotency` or
`nv-stx-mgmt-api::jcs` (M0 rule F24).

  binding_digest = SHA-256( "nv-stx/idem/v1" 0x00 || tuple )
  tuple: u8 authority_scope (1 node, 2 cluster) | 16 authority_id | u8 actor ScopeKind (0 system, 1 tenant) + 16 id
         (zeros for system) | 16 actor | Str operation_id | Str target | Opt<Bytes> if_match | Opt<[u8;32]>
         schema_digest | 32 body_digest
  Str / Bytes = u16 big-endian length + bytes (DM-CBE's ObjectKey/Issuer form; XO ruling 9 November 2026); a value over
  65,535 bytes is refused, never truncated. Opt = 0x00, or 0x01 then the value.
  body_digest = SHA-256 of the RFC 8785 canonical JSON body (the route's secret inputs removed first), or of the raw
  bytes of a non-JSON body.

RFC 8785 numbers: ECMAScript Number.prototype.toString, implemented here step by step. The shortest digits come from
correctly rounded decimal formatting (`format(x, '.{p}e')`, the first precision that round-trips), not from repr. The
script refuses to print unless it reproduces RFC 8785's own published vectors: Appendix B's number table, the §3.2.2
example object's canonical form and the §3.2.3 member order.

The fixture `crates/nv-stx-mgmt-api/tests/vectors/binding-digest-v1.json` is the output of `--print`. `--check` compares.

Usage (standard library only): python3 -I tools/fixture-ref/err_binding_digest_ref.py --print | --check
"""
import hashlib
import json
import struct
import sys

sys.set_int_max_str_digits(0)       # an integer token of any length parses, so it is refused as out_of_range
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "crates" / "nv-stx-mgmt-api" / "tests" / "vectors" / "binding-digest-v1.json"
MAX_DEPTH = 128


class Refused(Exception):
    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


# ---- ECMA-262 §7.1.12.1 Number::toString (with Note 2), for RFC 8785 §3.2.2.3 ----

def shortest_digits(x):
    """(digits, n) with x = 0.d1..dk * 10^n: k minimal, then the k-digit string nearest x (Note 2), ties to even.

    At each k, the candidates are x correctly rounded to k digits and its two neighbours in the last digit: below a
    power of two the gap under x is half the gap above, so the rounded string can miss while a neighbour round-trips.
    Nearness is decided in exact rational arithmetic (fractions.Fraction), never in floating point."""
    from fractions import Fraction
    fx = Fraction(x)
    for p in range(1, 18):
        mant, exp = format(x, f".{p - 1}e").split("e")
        m, e = int(mant.replace(".", "")), int(exp) - (p - 1)          # x ~ m * 10^e, m has p digits
        best = None
        for c in (m - 1, m, m + 1):
            if c <= 0:
                continue
            s = f"{c}e{e}"
            if float(s) != x:
                continue
            d = abs(Fraction(c) * Fraction(10) ** e - fx)
            if best is None or d < best[0] or (d == best[0] and c % 2 == 0):
                best = (d, c)
        if best is not None:
            c = best[1]
            digits = str(c)
            n = len(digits) + e                                        # x = 0.digits * 10^n
            stripped = digits.rstrip("0") or "0"
            return stripped, n
    raise AssertionError(x)


def es6(x):
    if x != x or x in (float("inf"), float("-inf")):
        raise Refused("out_of_range")
    if x == 0:
        return "0"                                  # step 2: +0 and -0
    if x < 0:
        return "-" + es6(-x)                        # step 4
    digits, n = shortest_digits(x)
    k = len(digits)
    if k <= n <= 21:                                # step 6
        return digits + "0" * (n - k)
    if 0 < n <= 21:                                 # step 7
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:                                 # step 8
        return "0." + "0" * (-n) + digits
    e = n - 1                                       # steps 9 and 10
    sign = "+" if e >= 0 else "-"
    head = digits[0] + ("." + digits[1:] if k > 1 else "")
    return f"{head}e{sign}{abs(e)}"


# ---- I-JSON parse and RFC 8785 serialization ----

def parse(body: bytes):
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("invalid")

    def pairs(kv):
        keys = [k for k, _ in kv]
        if len(keys) != len(set(keys)):
            raise Refused("invalid")
        return {"__obj__": kv}

    def bad_constant(_):
        raise Refused("invalid")

    try:
        v = json.loads(text, object_pairs_hook=pairs, parse_constant=bad_constant)
    except Refused:
        raise
    except (ValueError, RecursionError):
        raise Refused("invalid")

    def check(node, depth):
        if depth > MAX_DEPTH:
            raise Refused("invalid")
        if isinstance(node, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in node):
                raise Refused("invalid")            # a lone surrogate is not I-JSON
        elif isinstance(node, float):
            if node in (float("inf"), float("-inf")):
                raise Refused("out_of_range")
        elif isinstance(node, int) and not isinstance(node, bool):
            try:
                float(node)
            except OverflowError:
                raise Refused("out_of_range")      # an integer token beyond the double range
        elif isinstance(node, list):
            for e in node:
                check(e, depth + 1)
        elif isinstance(node, dict):
            for k, e in node["__obj__"]:
                check(k, depth)
                check(e, depth + 1)
    check(v, 0)
    return v


def ser_str(s):
    out = ['"']
    for c in s:
        o = ord(c)
        if c == '"':
            out.append('\\"')
        elif c == "\\":
            out.append("\\\\")
        elif c == "\b":
            out.append("\\b")
        elif c == "\f":
            out.append("\\f")
        elif c == "\n":
            out.append("\\n")
        elif c == "\r":
            out.append("\\r")
        elif c == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(c)
    out.append('"')
    return "".join(out)


def ser(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return es6(float(v))
    if isinstance(v, str):
        return ser_str(v)
    if isinstance(v, list):
        return "[" + ",".join(ser(e) for e in v) + "]"
    kv = sorted(v["__obj__"], key=lambda p: p[0].encode("utf-16-be"))   # UTF-16 code-unit order
    return "{" + ",".join(ser_str(k) + ":" + ser(e) for k, e in kv) + "}"


def canonical(body: bytes) -> bytes:
    return ser(parse(body)).encode("utf-8")


def body_digest_input(body: bytes, is_json: bool, secrets):
    if not is_json:
        return body
    v = parse(body)
    if secrets:
        if not isinstance(v, dict):
            raise Refused("not_object")
        v = {"__obj__": [(k, e) for k, e in v["__obj__"] if k not in secrets]}
    return ser(v).encode("utf-8")


def strlen(field, b: bytes):
    if len(b) > 0xFFFF:
        raise Refused("too_long:" + field)
    return struct.pack(">H", len(b)) + b


def digest_input(t):
    out = b"nv-stx/idem/v1\x00"
    out += bytes([{"node": 1, "cluster": 2}[t["authority_scope"]]])
    out += bytes.fromhex(t["authority_id"])
    if t["actor_tenant"] is None:
        out += b"\x00" + b"\x00" * 16
    else:
        out += b"\x01" + bytes.fromhex(t["actor_tenant"])
    out += bytes.fromhex(t["actor"])
    out += strlen("operation_id", t["operation_id"].encode("utf-8"))
    out += strlen("target", t["target"].encode("utf-8"))
    out += b"\x00" if t["if_match"] is None else b"\x01" + strlen("if_match", t["if_match"].encode("utf-8"))
    out += b"\x00" if t["schema_digest"] is None else b"\x01" + bytes.fromhex(t["schema_digest"])
    out += bytes.fromhex(t["body_digest"])
    return out


# ---- RFC 8785's own vectors (the second oracle): the script stops unless it reproduces them ----

RFC_APPENDIX_B = [
    ("0000000000000000", "0"), ("8000000000000000", "0"), ("0000000000000001", "5e-324"),
    ("8000000000000001", "-5e-324"), ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("ffefffffffffffff", "-1.7976931348623157e+308"), ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"), ("4430000000000000", "295147905179352830000"),
    ("7fffffffffffffff", None), ("7ff0000000000000", None),
    ("44b52d02c7e14af5", "9.999999999999997e+22"), ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"), ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"), ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"), ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"), ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"), ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"), ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
]
RFC_322_IN = (b'{\n  "numbers": [333333333.33333329, 1E30, 4.50,\n              2e-3, 0.000000000000000000000000001],\n'
              b'  "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",\n'
              b'  "literals": [null, true, false]\n}')
RFC_322_OUT = ('{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
               '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}').encode("utf-8")
RFC_323_IN = (b'{\n  "\\u20ac": "Euro Sign",\n  "\\r": "Carriage Return",\n  "\\ufb33": "Hebrew Letter Dalet With Dagesh",\n'
              b'  "1": "One",\n  "\\ud83d\\ude00": "Emoji: Grinning Face",\n  "\\u0080": "Control",\n'
              b'  "\\u00f6": "Latin Small Letter O With Diaeresis"\n}')
RFC_323_ORDER = ["Carriage Return", "One", "Control", "Latin Small Letter O With Diaeresis", "Euro Sign",
                 "Emoji: Grinning Face", "Hebrew Letter Dalet With Dagesh"]


def self_test():
    for h, want in RFC_APPENDIX_B:
        x = struct.unpack(">d", bytes.fromhex(h))[0]
        try:
            got = es6(x)
        except Refused:
            got = None
        assert got == want, (h, got, want)
    assert canonical(RFC_322_IN) == RFC_322_OUT, canonical(RFC_322_IN)
    order = [e for _, e in sorted(parse(RFC_323_IN)["__obj__"], key=lambda p: p[0].encode("utf-16-be"))]
    assert order == RFC_323_ORDER, order


# ---- the cases ----

def h(b: bytes):
    return b.hex()


JCS_CASES = [
    ("rfc8785-3.2.2-example", RFC_322_IN),
    ("rfc8785-3.2.3-sorting", RFC_323_IN),
    ("whitespace-and-order", b' { "b" : 1 , "a" : [ true , null ] } '),
    ("nested-sort", b'{"z":{"y":1,"x":2},"a":{"c":[{"b":0,"a":1}]}}'),
    ("utf16-order-astral-vs-bmp", '{"\U0001F600":1,"דּ":2}'.encode("utf-8")),
    ("numbers-es6-forms", b'[1e21,1e20,123456789012345678901,0.000001,1e-7,-0,-0.0,1.0,100,1.5e300,4.35]'),
    ("numbers-integers-as-doubles", b'[9007199254740993,18446744073709551617]'),
    ("number-round-to-even", b'[1424953923781206.25]'),
    ("escapes-minimal", b'["\\/","\\u001f","\\u007f","\\u00e9","\\b\\f\\n\\r\\t","\\"\\\\"]'),
    ("empty-containers", b'{"a":{},"b":[]}'),
    ("scalar-root", b'"text"'),
    ("depth-128-ok", b"[" * 128 + b"1" + b"]" * 128),
    ("depth-129-refused", b"[" * 129 + b"1" + b"]" * 129),
    ("duplicate-member-refused", b'{"a":1,"a":2}'),
    ("lone-high-surrogate-refused", b'["\\ud800"]'),
    ("lone-low-surrogate-refused", b'["\\udc00x"]'),
    ("nan-refused", b'[NaN]'),
    ("infinity-literal-refused", b'[Infinity]'),
    ("overflow-number-refused", b'[1e400]'),
    ("overflow-integer-refused", b"[1" + b"0" * 400 + b"]"),
    ("underflow-to-zero", b'[1e-400,-1e-400]'),
    ("trailing-data-refused", b'{"a":1} x'),
    ("leading-zero-refused", b'[01]'),
    ("raw-control-refused", b'["a\tb"]'),
    ("not-utf8-refused", b'["\xff"]'),
    ("bom-refused", b'\xef\xbb\xbf{"a":1}'),
    ("trailing-dot-refused", b'[1.]'),
    ("signed-unicode-escape-refused", b'["\\u+041"]'),
    ("power-of-two-2^-1017", b'[7.120236347223045e-307]'),
    ("power-of-two-2^-1017-long-form-same", b'[7.1202363472230444e-307]'),
]

BODY_CASES = [
    ("json-body", b'{"name":"b1","versioning":true}', True, []),
    ("json-body-reordered-same-digest", b'{ "versioning" : true, "name" : "b1" }', True, []),
    ("json-secret-removed", b'{"user":"admin","password":"hunter2"}', True, ["password"]),
    ("json-secret-other-password-same-digest", b'{"password":"other","user":"admin"}', True, ["password"]),
    ("json-secret-absent", b'{"user":"admin"}', True, ["password"]),
    ("json-secret-not-object-refused", b'["password"]', True, ["password"]),
    ("non-json-raw-bytes", b"\x00\x01binary\xff payload", False, []),
    ("non-json-looks-like-json-not-canonicalized", b'{ "b":1, "a":2 }', False, []),
    ("empty-non-json", b"", False, []),
]

ZERO16, NODE = "00" * 16, "10" + "00" * 14 + "5a"
TENANT, ACTOR = "01" + "00" * 14 + "5a", "0f" + "00" * 14 + "5a"


def tuple_cases(body_digests):
    base = {"authority_scope": "node", "authority_id": NODE, "actor_tenant": None, "actor": ACTOR,
            "operation_id": "createBucket", "target": "/v1/namespaces/{ns}/buckets ns_0000000000000000000000005a",
            "if_match": None, "schema_digest": None, "body_digest": body_digests["json-body"]}
    out = [("node-system-minimal", dict(base))]
    out.append(("cluster-tenant", dict(base, authority_scope="cluster", actor_tenant=TENANT)))
    out.append(("if-match-present", dict(base, if_match='"rev-7"')))
    out.append(("if-match-empty-string", dict(base, if_match="")))
    out.append(("schema-digest-present", dict(base, schema_digest="ab" * 32)))
    out.append(("all-optional-present", dict(base, if_match='W/"x"', schema_digest="cd" * 32,
                                             actor_tenant=TENANT, authority_scope="cluster")))
    out.append(("secret-body", dict(base, operation_id="claimNode", target="/local/v1/claim",
                                    body_digest=body_digests["json-secret-removed"])))
    out.append(("non-json-body", dict(base, operation_id="uploadPart", body_digest=body_digests["non-json-raw-bytes"])))
    out.append(("utf8-operation", dict(base, operation_id="créer")))
    out.append(("target-65535-bytes", dict(base, target="a" * 65535)))
    out.append(("target-65536-bytes-refused", dict(base, target="a" * 65536)))
    out.append(("if-match-65536-bytes-refused", dict(base, if_match="x" * 65536)))
    return out


def render():
    self_test()
    jcs = []
    for name, text in JCS_CASES:
        try:
            jcs.append({"name": name, "input_hex": h(text), "expect": "ok", "canonical_hex": h(canonical(text))})
        except Refused as e:
            jcs.append({"name": name, "input_hex": h(text), "expect": e.kind})
    bodies, digests = [], {}
    for name, body, is_json, secrets in BODY_CASES:
        row = {"name": name, "body_hex": h(body), "json": is_json, "secret_inputs": secrets}
        try:
            b = body_digest_input(body, is_json, secrets)
            digests[name] = hashlib.sha256(b).hexdigest()
            row.update(expect="ok", digest_input_hex=h(b), body_digest=digests[name])
        except Refused as e:
            row.update(expect=e.kind)
        bodies.append(row)
    assert digests["json-body"] == digests["json-body-reordered-same-digest"]
    assert digests["json-secret-removed"] == digests["json-secret-other-password-same-digest"]
    tuples = []
    for name, t in tuple_cases(digests):
        row = {"name": name, "tuple": dict(t)}
        for f in ("target", "if_match"):
            v = t[f]
            if v is not None and len(v) > 1024:     # long values travel as (char, count)
                row["tuple"][f] = {"repeat": v[0], "count": len(v)}
        try:
            di = digest_input(t)
            row.update(expect="ok", binding_digest=hashlib.sha256(di).hexdigest(), digest_input_len=len(di))
            if len(di) <= 4096:
                row["digest_input_hex"] = h(di)
            else:                                   # a long input travels as its first and last 256 bytes
                row.update(digest_input_head_hex=h(di[:256]), digest_input_tail_hex=h(di[-256:]))
        except Refused as e:
            row.update(expect=e.kind)
        tuples.append(row)
    rfc = [{"ieee754": hx, "expect": s} for hx, s in RFC_APPENDIX_B]
    doc = {"seam": "SEAM-20", "section": "3.18", "ct": "CT-ERR-14", "rfc8785_appendix_b": rfc,
           "jcs": jcs, "bodies": bodies, "tuples": tuples}
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def main(argv):
    if argv[1:] == ["--print"]:
        sys.stdout.write(render())
        return 0
    if argv[1:] == ["--check"]:
        ok = FIXTURE.exists() and FIXTURE.read_text(encoding="utf-8") == render()
        if not ok:
            print(f"err_binding_digest_ref: {FIXTURE} differs from the reference")
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
