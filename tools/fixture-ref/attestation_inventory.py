#!/usr/bin/env python3
"""Independent second source for SEAM-01 INV-WS-62 (the attestation boundary; CT-WS-63; SEAM-16 CT-EXT-92).

A read-only inventory of hardware-attestation vocabulary in first-party Rust code, sharing no code with
`tools/xtask/src/layers.rs`: its own comment stripping, its own tokenizer (written from the INV-WS-62 "Tokens" text of
SEAM-01), a package map from `cargo metadata` and the scope from `schemas/workspace/layers.toml`.

Usage (both modes only read the tree and print; nothing is written):

    python3 -I tools/fixture-ref/attestation_inventory.py <repo-root>
        Token mode. Lists every git-tracked `*.rs` file, maps it to its package (the longest package directory that
        contains it, root workspace and `plugins/`) and layer, strips `//` and `/* */` comments (string literals are
        kept), extracts identifiers and string literals, tokenizes them and prints every banned hit with all its
        locations: IN-SCOPE or out, the layer, the package, ident or literal, the text, and each location marked
        `(dev)` when it is in `tests/`, `benches/` or `examples/`. The last line counts the distinct
        (package, layer, scope, kind, text) hits and those in scope.

    python3 -I tools/fixture-ref/attestation_inventory.py <repo-root> --pattern '(tpm|tss|pcr|spdm|redfish|nitro|esys|tcti|fapi)'
        Broad mode. No tokenizer: every identifier or literal the case-insensitive regex finds anywhere in it, outside
        `vendor/`, one line per (package directory, text) with its count and first location. A superset of token
        mode; its extra hits are the near misses the tokenizer passes (`pcrc`, `LookupCredential`, `filesystem`).

Not modelled, on purpose (so a reviewer classifies each in-scope product hit by hand, as the verification manifest
records): `#[cfg(test)]` spans, target roots outside the package directory, non-`.rs` files an `include!` reaches,
and the `allowed-literals` table. Every tracked `.rs` file under a package directory is read, wherever it sits, so a
module file beside a package-root `lib.rs` or `build.rs` is listed without resolving `mod` declarations (#592 B1).

Tokens (SEAM-01 INV-WS-62): split on every non-alphanumeric character; split each part into letter runs at a
lower->Upper boundary, at the end of an upper-case acronym (Upper, Upper, lower: the cut falls before the last Upper)
and at every letter<->digit boundary; at an acronym end the run that keeps that last Upper is a token too
(`TPMv2Quote` -> tp, tpm, mv, quote; #592 MED-1); digit runs are dropped and runs are case-folded. A token is banned
if it equals a banned word or starts with a banned prefix.
"""
import collections
import json
import os
import re
import subprocess
import sys
import tomllib

WORDS = {"tpm", "tss", "pcr", "pcrs", "spdm", "redfish", "nitro", "nitrotpm", "esys", "tcti", "fapi"}
PREFIXES = ("tpm",)
SCOPE = {"L0", "L1", "L2", "L2n", "L3", "L4", "L5p", "L7"}
TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*')


def tokens(text):
    out = []
    for part in re.split(r"[^0-9A-Za-zÀ-￿]+", text):
        if not part:
            continue
        runs, cur = [], part[0]
        for k in range(1, len(part)):
            a, b = part[k - 1], part[k]
            nxt = part[k + 1] if k + 1 < len(part) else ""
            acronym_end = a.isupper() and b.isupper() and nxt.islower()
            cut = (a.isalpha() != b.isalpha()) or (a.islower() and b.isupper()) or acronym_end
            if cut:
                runs.append(cur)
                if acronym_end:
                    runs.append(cur + b)       # the acronym with its last capital (MED-1)
                cur = b
            else:
                cur += b
        runs.append(cur)
        out += [r.lower() for r in runs if r[0].isalpha()]
    return out


def banned(text):
    return [t for t in tokens(text) if t in WORDS or t.startswith(PREFIXES)]


def strip_comments(s):
    out, i, n = [], 0, len(s)
    while i < n:
        if s.startswith("//", i):
            j = s.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif s.startswith("/*", i):
            d, j = 0, i
            while j < n:
                if s.startswith("/*", j):
                    d += 1
                    j += 2
                elif s.startswith("*/", j):
                    d -= 1
                    j += 2
                    if d == 0:
                        break
                else:
                    j += 1
            out.append(re.sub(r"[^\n]", " ", s[i:j]))
            i = j
        elif s[i] == "'" and i + 2 < n and s[i + 2] == "'":
            out.append(s[i:i + 3])             # a one-char literal such as '"'
            i += 3
        elif s[i] == '"':
            j = i + 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            out.append(s[i:j + 1])
            i = j + 1
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def tracked_rs(root):
    res = subprocess.run(["git", "-C", root, "ls-files", "*.rs"], capture_output=True, text=True, check=True)
    return res.stdout.split()


def read(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError):
        return None


def broad(root, pattern):
    pat = re.compile(pattern, re.I)
    hits = collections.defaultdict(list)
    for f in tracked_rs(root):
        if f.startswith("vendor/"):
            continue
        src = read(os.path.join(root, f))
        if src is None:
            continue
        for ln, line in enumerate(strip_comments(src).split("\n"), 1):
            for m in TOKEN_RE.finditer(line):
                t = m.group(0)
                if pat.search(t):
                    hits[(f.split("/src/")[0].split("/tests/")[0], t)].append(f"{f}:{ln}")
    for (pkg, t), locs in sorted(hits.items()):
        print(f"{pkg:45s} {t[:60]:62s} x{len(locs)} {locs[0]}")
    print(f"# {len(hits)} distinct (package directory, text) hits")


def packages(root):
    pkgs = {}
    for manifest in ("Cargo.toml", "plugins/Cargo.toml"):
        res = subprocess.run(["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked",
                              "--manifest-path", os.path.join(root, manifest)], capture_output=True, text=True)
        if res.returncode != 0:
            if manifest == "Cargo.toml":
                sys.exit(f"attestation_inventory: cargo metadata failed (NO DATA): {res.stderr.strip()}")
            continue
        for p in json.loads(res.stdout)["packages"]:
            pkgs[os.path.dirname(p["manifest_path"])] = p["name"]
    return pkgs


def by_tokens(root):
    root = os.path.realpath(root)
    pkgs = packages(root)
    with open(os.path.join(root, "schemas/workspace/layers.toml"), "rb") as fh:
        lt = tomllib.load(fh)
    layer_of = {n: layer for layer, ns in lt["layers"].items() for n in ns}
    core_only = set(lt["core-only"]["packages"])

    def owner(path):
        best = None
        for d, n in pkgs.items():
            if path.startswith(d + "/") and (best is None or len(d) > len(best[0])):
                best = (d, n)
        return best

    hits = collections.defaultdict(list)
    for f in tracked_rs(root):
        full = os.path.join(root, f)
        o = owner(full)
        if o is None:
            continue
        d, name = o
        rel = full[len(d) + 1:]
        layer = layer_of.get(name, "?")
        scope = layer in SCOPE or name in core_only
        dev = rel.startswith(("tests/", "benches/", "examples/"))
        src = read(full)
        if src is None:
            continue
        for ln, line in enumerate(strip_comments(src).split("\n"), 1):
            for m in TOKEN_RE.finditer(line):
                t = m.group(0)
                kind = "literal" if t.startswith('"') else "ident"
                if banned(t[1:-1] if kind == "literal" else t):
                    hits[(name, layer, scope, kind, t)].append((f"{rel}:{ln}", dev))
    in_scope = 0
    for (name, layer, scope, kind, t), locs in sorted(hits.items()):
        in_scope += scope
        where = ", ".join(f"{loc}{' (dev)' if dv else ''}" for loc, dv in locs)
        print(f"{'IN-SCOPE' if scope else 'out':8s} {layer:3s} {name:32s} {kind:7s} {t[:48]:50s} x{len(locs)} {where}")
    print(f"# {len(hits)} distinct (package, token) hits; {in_scope} in scope")


def main(argv):
    if len(argv) == 2:
        by_tokens(argv[1])
    elif len(argv) == 4 and argv[2] == "--pattern":
        broad(argv[1], argv[3])
    else:
        sys.exit("usage: python3 -I tools/fixture-ref/attestation_inventory.py <repo-root> [--pattern REGEX]")


if __name__ == "__main__":
    main(sys.argv)
