#!/usr/bin/env python3
"""Trim NIST ACVP ML-KEM / ML-DSA vectors for CT-KMS-40 (WP-M0-16 task 2b; SEAM-22 §10 CT-KMS-40).

Source: https://github.com/usnistgov/ACVP-Server, gen-val/json-files/<set>/internalProjection.json (expected results
included). Keeps only the parameter sets nv-stx admits (ML-KEM-768, ML-DSA-65) and the test groups aws-lc-rs can
exercise; writes them in the repository's line format (`[case]` then `key=hex` lines) and records, per file, the
upstream URL, the upstream SHA-256 and the trimmed SHA-256 in SOURCES.txt.

  python3 -I tools/fixture-ref/acvp_trim.py --from DIR     # DIR holds the three downloaded JSON files
  python3 -I tools/fixture-ref/acvp_trim.py --check DIR    # re-trim from DIR and compare with the committed files

Standard library only. The JSON files are untrusted input: they are parsed with json, never executed.
"""

import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-kms-core", "tests", "vectors", "acvp")
BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files"
SETS = {
    "ML-KEM-encapDecap-FIPS203": "ML-KEM-encapDecap-FIPS203.json",
    "ML-DSA-sigVer-FIPS204": "ML-DSA-sigVer-FIPS204.json",
    "ML-DSA-keyGen-FIPS204": "ML-DSA-keyGen-FIPS204.json",
}


def cases(groups, fields):
    out = []
    for g in groups:
        for t in g["tests"]:
            lines = [f"[tc {g['tgId']}.{t['tcId']}]"]
            for f in fields:
                v = t.get(f, "")
                if isinstance(v, bool):
                    v = "true" if v else "false"
                lines.append(f"{f}={v}")
            out.append("\n".join(lines))
    return out


def trim(src_dir):
    data, sources = {}, {}
    for name, fname in SETS.items():
        raw = open(os.path.join(src_dir, fname), "rb").read()
        sources[name] = hashlib.sha256(raw).hexdigest()
        data[name] = json.loads(raw)
    kem = data["ML-KEM-encapDecap-FIPS203"]["testGroups"]
    dsa_v = data["ML-DSA-sigVer-FIPS204"]["testGroups"]
    dsa_k = data["ML-DSA-keyGen-FIPS204"]["testGroups"]
    pick = lambda gs, **kw: [g for g in gs if all(g.get(k) == v for k, v in kw.items())]
    files = {
        "ml-kem-768-decapsulation.txt": (
            "ML-KEM-encapDecap-FIPS203", "ML-KEM-768 decapsulation (VAL): dk, c -> k; includes implicit-rejection cases",
            cases(pick(kem, parameterSet="ML-KEM-768", function="decapsulation"), ["dk", "c", "k", "reason"])),
        "ml-kem-768-key-checks.txt": (
            "ML-KEM-encapDecap-FIPS203", "ML-KEM-768 encapsulationKeyCheck / decapsulationKeyCheck (VAL)",
            cases(pick(kem, parameterSet="ML-KEM-768", function="encapsulationKeyCheck"), ["ek", "testPassed", "reason"])
            + cases(pick(kem, parameterSet="ML-KEM-768", function="decapsulationKeyCheck"), ["dk", "testPassed", "reason"])),
        "ml-dsa-65-sigver.txt": (
            "ML-DSA-sigVer-FIPS204", "ML-DSA-65 sigVer, external interface, pure (AFT)",
            cases(pick(dsa_v, parameterSet="ML-DSA-65", signatureInterface="external", preHash="pure"),
                  ["pk", "message", "context", "signature", "testPassed", "reason"])),
        "ml-dsa-65-keygen.txt": (
            "ML-DSA-keyGen-FIPS204", "ML-DSA-65 keyGen (AFT): seed -> pk",
            cases(pick(dsa_k, parameterSet="ML-DSA-65"), ["seed", "pk"])),
    }
    unsupported = {
        "ML-KEM-768 encapsulation (AFT)": len(sum((g["tests"] for g in pick(kem, parameterSet="ML-KEM-768", function="encapsulation")), [])),
        "ML-DSA-65 sigVer preHash": len(sum((g["tests"] for g in pick(dsa_v, parameterSet="ML-DSA-65", preHash="preHash")), [])),
        "ML-DSA-65 sigVer internal interface": len(sum((g["tests"] for g in pick(dsa_v, parameterSet="ML-DSA-65", signatureInterface="internal")), [])),
    }
    rendered = {}
    for fname, (src, title, body) in files.items():
        head = [f"# NIST ACVP {title}", f"# source: {BASE}/{src}/internalProjection.json (sha256 {sources[src]})",
                "# trimmed by tools/fixture-ref/acvp_trim.py; public conformance vectors, no deployment key material"]
        rendered[fname] = "\n".join(head) + "\n\n" + "\n\n".join(body) + "\n"
    src_lines = ["# CT-KMS-40 vector provenance (tools/fixture-ref/acvp_trim.py)"]
    for name in SETS:
        src_lines.append(f"upstream {name} {BASE}/{name}/internalProjection.json sha256={sources[name]}")
    for fname, body in rendered.items():
        src_lines.append(f"trimmed {fname} sha256={hashlib.sha256(body.encode()).hexdigest()} cases={body.count(chr(10) + '[tc ')}")
    for k, n in unsupported.items():
        src_lines.append(f"unsupported {k}: {n} cases (aws-lc-rs exposes no injected randomness / interface; reported Unsupported)")
    rendered["SOURCES.txt"] = "\n".join(src_lines) + "\n"
    return rendered


def main(argv):
    if len(argv) != 3 or argv[1] not in ("--from", "--check"):
        print(__doc__)
        return 2
    files = trim(argv[2])
    if argv[1] == "--check":
        bad = [f for f, b in files.items() if open(os.path.join(OUT, f)).read() != b]
        print("acvp_trim: " + ("vectors up to date" if not bad else f"STALE {bad}"))
        return 1 if bad else 0
    os.makedirs(OUT, exist_ok=True)
    for f, b in files.items():
        with open(os.path.join(OUT, f), "w") as fh:
            fh.write(b)
        print(f"acvp_trim: wrote {os.path.relpath(os.path.join(OUT, f), ROOT)} ({len(b)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
