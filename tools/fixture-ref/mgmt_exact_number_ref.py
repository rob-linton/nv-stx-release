#!/usr/bin/env python3
"""Independent reference for SEAM-17 §3.16.4 exact numeric rules, for CT-MGT-19.

Written from the §3.16.4 text alone, sharing no code with `nv-stx-mgmt-api::pcfg::exact` (M0 rule F24). Python's
`fractions.Fraction` does the arithmetic: no binary floating point, no rounding.

Rules (§3.16.4; PCFG §2 L44-L50):
- an exact-number string is canonical: -?(0|[1-9][0-9]*)(\\.[0-9]*[1-9])? and not "-0" (no exponent, leading plus,
  redundant zeros or negative zero), else `non_canonical`;
- an ordinary JSON number token follows the JSON number grammar (exponents expanded exactly), else `syntax`;
- an `integer` field takes no fraction and no exponent in its token, else `type`;
- a token longer than the field's limit (MAX_NUMERIC_TOKEN_CHARS = 64, a descriptor may lower it) is `too_long`; a
  scale above MAX_SCALE = 38 is `scale`; a value with more than 64 integer digits after expansion is `too_long`;
- bounds with inclusivity (`minimum`, `maximum`); `multipleOf` is a lattice based at zero; `x-nv-stx-step`
  {size, base} asserts (value - base) / size is an integer; when both apply both hold (`multiple_of`, `step`);
- check order: too_long (token), grammar, type, scale, too_long (digits), minimum, maximum, multiple_of, step;
- admission: multipleOf > 0, step size > 0, integral multipleOf / step size / step base on integer fields, a
  non-empty range, multipleOf and step lattices that intersect, and 1 <= max_token_chars <= 64; else `unusable`.

The fixture `crates/nv-stx-mgmt-api/tests/vectors/exact-number-v1.json` is the output of `--print`, committed as is
(written with the editor). `--check` compares the committed file with a fresh rendering.

Usage (standard library only): python3 -I tools/fixture-ref/mgmt_exact_number_ref.py --print | --check
"""
import json
import math
import re
import sys
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "crates" / "nv-stx-mgmt-api" / "tests" / "vectors" / "exact-number-v1.json"
MAX_CHARS = 64
MAX_SCALE = 38
CANON = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?", re.ASCII)
JSONNUM = re.compile(r"(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:([eE])([+-]?[0-9]+))?", re.ASCII)


def value_of(neg, int_part, frac, exp):
    """(Fraction, error): the scale and integer-digit limits are computed before any number is built."""
    scale = len(frac) - exp
    if scale > MAX_SCALE:
        return None, "scale"
    digits = (int_part + frac).lstrip("0")
    int_digits = len(digits) - scale if digits else 0
    if int_digits > MAX_CHARS:
        return None, "too_long"
    if not digits:
        return Fraction(0), None
    n = int(digits)
    v = Fraction(n, 10**scale) if scale >= 0 else Fraction(n * 10 ** (-scale))
    return (-v if neg else v), None


def parse(token, kind, wire, max_chars):
    if len(token) > max_chars:
        return None, "too_long"
    if wire == "exact_string":
        if not CANON.fullmatch(token) or token == "-0":
            return None, "non_canonical"
        neg = token.startswith("-")
        body = token[1:] if neg else token
        int_part, _, frac = body.partition(".")
        has_exp = False
    else:
        m = JSONNUM.fullmatch(token)
        if not m:
            return None, "syntax"
        neg, int_part, frac, e, exp_text = m.group(1) == "-", m.group(2), m.group(3) or "", m.group(4), m.group(5)
        has_exp = e is not None
    if kind == "integer" and (frac or has_exp or "." in token):
        return None, "type"
    exp = int(exp_text) if wire == "json" and has_exp else 0
    return value_of(neg, int_part, frac, exp)


def canonical(v):
    """The canonical exact-number string of a Fraction whose denominator is a power of ten."""
    neg = v < 0
    v = abs(v)
    scale = 0
    while v.denominator != 1:
        v *= 10
        scale += 1
    digits = str(v.numerator)
    if scale:
        digits = digits.rjust(scale + 1, "0")
        digits = digits[:-scale] + "." + digits[-scale:]
        digits = digits.rstrip("0").rstrip(".")
    return ("-" if neg and digits != "0" else "") + digits


def F(s):
    assert CANON.fullmatch(s) and s != "-0", s
    return Fraction(s)


def admit(spec):
    if not 1 <= spec["max_token_chars"] <= MAX_CHARS:
        return "unusable"
    integer = spec["kind"] == "integer"
    mo = spec.get("multiple_of")
    st = spec.get("step")
    if mo is not None and (F(mo) <= 0 or (integer and F(mo).denominator != 1)):
        return "unusable"
    if st is not None and (F(st["size"]) <= 0 or (integer and (F(st["size"]).denominator != 1
                                                                or F(st["base"]).denominator != 1))):
        return "unusable"
    lo, hi = spec.get("minimum"), spec.get("maximum")
    if lo and hi:
        a, b = F(lo["value"]), F(hi["value"])
        if a > b or (a == b and (lo["exclusive"] or hi["exclusive"])):
            return "unusable"
    if mo is not None and st is not None:
        # v = k*m and v = base + j*size have a common solution iff base is a multiple of gcd(m, size)
        m, s, b = F(mo), F(st["size"]), F(st["base"])
        d = math.lcm(m.denominator, s.denominator, b.denominator)
        g = math.gcd(int(m * d), int(s * d))
        if int(b * d) % g:
            return "unusable"
    return "admit"


def validate(spec, token):
    v, err = parse(token, spec["kind"], spec["wire"], spec["max_token_chars"])
    if err:
        return "reject:" + err
    lo, hi = spec.get("minimum"), spec.get("maximum")
    if lo and (v < F(lo["value"]) or (lo["exclusive"] and v == F(lo["value"]))):
        return "reject:minimum"
    if hi and (v > F(hi["value"]) or (hi["exclusive"] and v == F(hi["value"]))):
        return "reject:maximum"
    mo = spec.get("multiple_of")
    if mo is not None and (v / F(mo)).denominator != 1:
        return "reject:multiple_of"
    st = spec.get("step")
    if st is not None and ((v - F(st["base"])) / F(st["size"])).denominator != 1:
        return "reject:step"
    return "accept:" + canonical(v)


def spec(kind="decimal", wire="json", minimum=None, maximum=None, multiple_of=None, step=None, max_token_chars=64):
    s = {"kind": kind, "wire": wire, "max_token_chars": max_token_chars}
    if minimum is not None:
        s["minimum"] = {"value": minimum[0], "exclusive": minimum[1]}
    if maximum is not None:
        s["maximum"] = {"value": maximum[0], "exclusive": maximum[1]}
    if multiple_of is not None:
        s["multiple_of"] = multiple_of
    if step is not None:
        s["step"] = {"size": step[0], "base": step[1]}
    return s


EXACT_INT = spec("integer", "exact_string")
EXACT_DEC = spec("decimal", "exact_string")
JSON_INT = spec("integer")
JSON_DEC = spec()
BOTH = spec(multiple_of="0.5", step=("0.3", "0.1"))

CASES = [
    # §3.16.4 golden cases (PCFG §7 L208, §6 L189)
    ("seam-0.85-multiple-of-0.05", spec(multiple_of="0.05"), "0.85"),
    ("seam-0.3-step-0.2-base-0.1", spec(step=("0.2", "0.1")), "0.3"),
    ("seam-0.83-multiple-of-0.05", spec(multiple_of="0.05"), "0.83"),
    ("seam-3.5-integer-field", JSON_INT, "3.5"),
    ("seam-u64-max-plus-2-exact-integer", EXACT_INT, "18446744073709551617"),
    ("seam-exponent-exact", EXACT_INT, "1e3"),
    ("seam-leading-plus-exact", EXACT_INT, "+1"),
    ("seam-leading-zero-exact", EXACT_INT, "01"),
    ("seam-negative-zero-exact", EXACT_INT, "-0"),
    # binary floating point would refuse these
    ("float-trap-0.3-multiple-of-0.1", spec(multiple_of="0.1"), "0.3"),
    ("float-trap-0.7-step-0.1-base-0", spec(step=("0.1", "0")), "0.7"),
    # JSON tokens
    ("json-exponent-expanded", spec(multiple_of="50"), "1.5e2"),
    ("json-negative-exponent", JSON_DEC, "1E-2"),
    ("json-trailing-zeros-value", JSON_DEC, "1.50"),
    ("json-integer-with-fraction-zero", JSON_INT, "3.0"),
    ("json-integer-with-exponent", JSON_INT, "1e2"),
    ("json-integer-negative-zero", JSON_INT, "-0"),
    ("json-trailing-dot", JSON_DEC, "1."),
    ("json-leading-dot", JSON_DEC, ".5"),
    ("json-hex", JSON_DEC, "0x10"),
    ("json-nan", JSON_DEC, "NaN"),
    ("json-leading-plus", JSON_DEC, "+1"),
    ("json-exponent-64-digits", JSON_DEC, "1e63"),
    ("json-exponent-65-digits", JSON_DEC, "1e64"),
    ("json-huge-exponent", JSON_DEC, "1e999999999"),
    ("json-huge-negative-exponent", JSON_DEC, "1e-999999999"),
    ("json-zero-huge-exponent", JSON_DEC, "0e999999999"),
    # exact strings
    ("exact-decimal-redundant-zero", EXACT_DEC, "1.50"),
    ("exact-decimal-canonical", EXACT_DEC, "1.5"),
    ("exact-integer-with-fraction", EXACT_INT, "2.5"),
    ("exact-64-digit-integer", EXACT_INT, "9" * 64),
    ("exact-65-digit-integer", EXACT_INT, "9" * 65),
    ("exact-scale-38", EXACT_DEC, "0." + "0" * 37 + "1"),
    ("exact-scale-39", EXACT_DEC, "0." + "0" * 38 + "1"),
    ("exact-high-precision-lattice", spec("decimal", "exact_string", multiple_of="0." + "0" * 36 + "1"),
     "0.1234567890123456789012345678901234567"),
    ("exact-negative-within-bounds", spec("decimal", "exact_string", minimum=("-20", False)), "-12.5"),
    ("lowered-token-limit", spec(max_token_chars=4), "12345"),
    # bounds
    ("minimum-inclusive-equal", spec(minimum=("1", False)), "1"),
    ("minimum-exclusive-equal", spec(minimum=("1", True)), "1"),
    ("maximum-exclusive-equal", spec(maximum=("10", True)), "10"),
    ("maximum-exclusive-below", spec(maximum=("10", True)), "9.99"),
    ("maximum-inclusive-above", spec(maximum=("10", False)), "10.000000000000000000000000000000000001"),
    # multipleOf and step together
    ("both-on-both-lattices", BOTH, "1"),
    ("both-off-step", BOTH, "0.5"),
    ("both-off-multiple", BOTH, "0.4"),
]

ADMISSION = [
    ("plain-decimal", JSON_DEC),
    ("multiple-of-zero", spec(multiple_of="0")),
    ("multiple-of-negative", spec(multiple_of="-1")),
    ("step-size-zero", spec(step=("0", "0"))),
    ("integer-fractional-multiple", spec("integer", multiple_of="0.5")),
    ("integer-fractional-step-base", spec("integer", step=("2", "0.5"))),
    ("integer-integral-step", spec("integer", step=("2", "1"))),
    ("range-inverted", spec(minimum=("5", False), maximum=("4", False))),
    ("range-single-exclusive", spec(minimum=("4", False), maximum=("4", True))),
    ("range-single-inclusive", spec(minimum=("4", False), maximum=("4", False))),
    ("lattices-disjoint", spec("integer", multiple_of="2", step=("2", "1"))),
    ("lattices-intersect", BOTH),
    ("token-limit-zero", spec(max_token_chars=0)),
    ("token-limit-65", spec(max_token_chars=65)),
]


def render():
    for name, s in ADMISSION:
        assert name
    doc = {
        "seam": "SEAM-17",
        "section": "3.16.4",
        "ct": "CT-MGT-19",
        "cases": [{"name": n, "spec": s, "token": t, "expect": validate(s, t)} for n, s, t in CASES],
        "admission": [{"name": n, "spec": s, "expect": admit(s)} for n, s in ADMISSION],
    }
    for c in doc["cases"]:
        assert admit(c["spec"]) == "admit", c["name"]
    return json.dumps(doc, sort_keys=True, indent=1) + "\n"


def main(argv):
    if argv[1:] == ["--print"]:
        sys.stdout.write(render())
        return 0
    if argv[1:] == ["--check"]:
        ok = FIXTURE.exists() and FIXTURE.read_text(encoding="utf-8") == render()
        if not ok:
            print(f"mgmt_exact_number_ref: {FIXTURE} differs from the reference")
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
