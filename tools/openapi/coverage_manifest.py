#!/usr/bin/env python3
"""The canonical layout of schemas/openapi/coverage-manifest.json, so two PRs that each add a test, an operation or a
note to the same feature merge line by line instead of conflicting on one 16 KiB line.

The canonical form is `json.dumps(ordered, indent=2, ensure_ascii=False)` plus a newline: one array element per
line, two-space indent, every object's keys in sorted order except that the top level starts with the schema header
`x-nv-stx-seam`, `x-nv-stx-seam-version` (SEAM-01 §3.18: check-schemas and the seam stamp read the header in the
first 15 lines). `cargo xtask coverage-check` renders the same form independently and compares
(tools/xtask/src/coverage.rs, `layout`). The order-free string lists (`operations`, `tests`, `cli_commands`,
`requirement_refs`) are sorted, so two PRs that each add one land at different places instead of both appending after
the old last line. A feature's `notes` is a list of sentences (one per line, in reading order); a `notes` string is
split after each ". " or "; " (lossless: the sentences joined with " " give the string back).

Usage (stdlib only; run with `python3 -I`):
  coverage_manifest.py --write   [--root DIR]   rewrite the manifest in the canonical form
  coverage_manifest.py --check   [--root DIR]   exit 1 if it is not in the canonical form
  coverage_manifest.py --resolve [--root DIR]   during a merge that conflicts on the manifest: put the base, ours and
                                                theirs (index stages 1, 2, 3) in the canonical form and merge them as
                                                JSON: features by `feature_id`, the sorted lists as sets (both sides'
                                                additions kept, either side's removals applied), `notes` when both
                                                sides only appended; write the result and `git add` it. Any other
                                                clash falls back to a line merge (`git merge-file`) and exits 1 with
                                                the conflict markers left in the file
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile

PATH = "schemas/openapi/coverage-manifest.json"


def split_notes(text):
    """A notes string as its sentences and clauses; " ".join(result) == text."""
    return re.split(r"(?<=[.;]) ", text)


HEADER = ("x-nv-stx-seam", "x-nv-stx-seam-version")
SORTED_LISTS = ("cli_commands", "operations", "requirement_refs", "tests")


def ordered(value, top=False):
    """`value` with every object's keys sorted, the top level's header keys first."""
    if isinstance(value, dict):
        keys = sorted(value)
        if top:
            keys = [k for k in HEADER if k in value] + [k for k in keys if k not in HEADER]
        return {k: sorted(value[k]) if k in SORTED_LISTS and is_strings(value[k]) else ordered(value[k])
                for k in keys}
    if isinstance(value, list):
        return [ordered(v) for v in value]
    return value


def is_strings(v):
    return isinstance(v, list) and all(isinstance(e, str) for e in v)


def canonical(doc):
    for feature in doc.get("features", []):
        notes = feature.get("notes")
        if isinstance(notes, str):
            feature["notes"] = split_notes(notes)
    return json.dumps(ordered(doc, top=True), indent=2, ensure_ascii=False) + "\n"


def git(root, *args, check=True):
    return subprocess.run(["git", "-C", str(root), *args], check=check, capture_output=True, text=True)


class Clash(Exception):
    pass


def merge3(key, b, o, t):
    """The three-way merge of one value: one side's change wins over an unchanged other; otherwise by shape."""
    if o == t:
        return o
    if o == b:
        return t
    if t == b:
        return o
    if isinstance(o, dict) and isinstance(t, dict):
        b = b if isinstance(b, dict) else {}
        out = {}
        for k in list(o) + [k for k in t if k not in o]:
            v = merge3(k, b.get(k), o.get(k), t.get(k))
            if v is not None:
                out[k] = v
        return out
    if key in SORTED_LISTS and is_strings(o) and is_strings(t) and (b is None or is_strings(b)):
        base = set(b or [])
        return sorted((set(o) | set(t)) - (base - set(o)) - (base - set(t)))
    if key == "notes" and is_strings(o) and is_strings(t) and is_strings(b):
        if o[: len(b)] == b and t[: len(b)] == b:
            return o + t[len(b):]
    if key == "features" and all(isinstance(x, list) for x in (o, t)) and isinstance(b, list):
        return merge_features(b, o, t)
    raise Clash(key)


def merge_features(b, o, t):
    """Features by `feature_id`, in ours' order then theirs' new ones; one removed by either side stays removed."""
    by = lambda fs: {f.get("feature_id"): f for f in fs}
    bb, ob, tb = by(b), by(o), by(t)
    if len(bb) != len(b) or len(ob) != len(o) or len(tb) != len(t):
        raise Clash("features: repeated feature_id")
    out = []
    for fid in [f.get("feature_id") for f in o] + [f.get("feature_id") for f in t if f.get("feature_id") not in ob]:
        v = merge3(None, bb.get(fid), ob.get(fid), tb.get(fid))
        if v is not None:
            out.append(v)
    return out


def resolve(root):
    stages = {}
    for n in (1, 2, 3):
        r = git(root, "show", f":{n}:{PATH}", check=False)
        if r.returncode != 0:
            sys.exit(f"coverage_manifest: no stage {n} of {PATH}: not in a conflicted merge")
        stages[n] = canonical(json.loads(r.stdout))
    try:
        merged = merge3(None, *(json.loads(stages[n]) for n in (1, 2, 3)))
    except Clash as c:
        print(f"coverage_manifest: a JSON merge clash at {c.args[0]}; falling back to a line merge")
    else:
        (root / PATH).write_text(canonical(merged), encoding="utf-8")
        git(root, "add", PATH)
        print(f"coverage_manifest: {PATH} merged (JSON three-way) and staged")
        return 0
    with tempfile.TemporaryDirectory() as d:
        files = []
        for n, name in ((2, "ours"), (1, "base"), (3, "theirs")):
            p = pathlib.Path(d) / name
            p.write_text(stages[n], encoding="utf-8")
            files.append(str(p))
        r = subprocess.run(["git", "merge-file", "-p", "-L", "ours", "-L", "base", "-L", "theirs", *files],
                           capture_output=True, text=True)
    if r.returncode < 0 or r.returncode > 127:
        sys.exit(f"coverage_manifest: git merge-file failed: {r.stderr.strip()}")
    (root / PATH).write_text(r.stdout, encoding="utf-8")
    if r.returncode == 0:
        json.loads(r.stdout)  # a clean line merge is still one JSON document
        git(root, "add", PATH)
        print(f"coverage_manifest: {PATH} merged line by line and staged")
        return 0
    print(f"coverage_manifest: {r.returncode} conflict(s) left in {PATH} (canonical form; resolve by hand)")
    return 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--resolve", action="store_true")
    ap.add_argument("--root", default=None, help="repository root (default: git rev-parse --show-toplevel)")
    a = ap.parse_args()
    root = pathlib.Path(a.root or subprocess.run(["git", "rev-parse", "--show-toplevel"], check=True,
                                                 capture_output=True, text=True).stdout.strip())
    if a.resolve:
        return resolve(root)
    path = root / PATH
    text = path.read_text(encoding="utf-8")
    want = canonical(json.loads(text))
    if a.check:
        if text != want:
            print(f"coverage_manifest: {PATH} is not in the canonical layout; run tools/openapi/coverage_manifest.py --write")
            return 1
        print(f"coverage_manifest: {PATH} is canonical")
        return 0
    if text != want:
        path.write_text(want, encoding="utf-8")
        print(f"coverage_manifest: {PATH} rewritten in the canonical layout")
    return 0


if __name__ == "__main__":
    sys.exit(main())
