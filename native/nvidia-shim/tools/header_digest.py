#!/usr/bin/env python3
"""Independent second implementation of the vendor header digest (SEAM-10 §3.13; CT-FFI-13 build half).

The CMake build (cmake/HeaderDigest.cmake) computes the same value; this script exists so the pinned digest in
vendor-pins.toml is never checked only against the code that produced it.

Definition (normative for vendor-pins.toml in this tree):
  1. Select the regular files under ROOT matching the patterns. A pattern "**/<glob>" matches recursively from
     ROOT (including ROOT itself); any other pattern matches one directory level, relative to ROOT.
  2. For each file, the line  <lowercase hex SHA-256 of the file bytes><two spaces><path relative to ROOT, '/'
     separated>\n
  3. Sort the lines bytewise by path; concatenate; the digest is the SHA-256 of the result, written "sha256:<hex>".

Usage: header_digest.py --root DIR --pattern GLOB [--pattern GLOB ...] [--list]
"""
import argparse
import fnmatch
import hashlib
import os
import sys


def select(root, patterns):
    found = set()
    for pat in patterns:
        if pat.startswith("**/"):
            leaf = pat[3:]
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames.sort()
                for name in filenames:
                    if fnmatch.fnmatchcase(name, leaf):
                        full = os.path.join(dirpath, name)
                        if os.path.isfile(full) and not os.path.islink(full):
                            found.add(os.path.relpath(full, root).replace(os.sep, "/"))
        else:
            head, leaf = os.path.split(pat)
            base = os.path.join(root, head)
            if not os.path.isdir(base):
                continue
            for name in os.listdir(base):
                full = os.path.join(base, name)
                if fnmatch.fnmatchcase(name, leaf) and os.path.isfile(full) and not os.path.islink(full):
                    found.add(os.path.relpath(full, root).replace(os.sep, "/"))
    return sorted(found, key=lambda p: p.encode("utf-8"))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--pattern", action="append", required=True)
    ap.add_argument("--list", action="store_true", help="print the per-file lines before the digest")
    args = ap.parse_args()
    files = select(args.root, args.pattern)
    if not files:
        print(f"header_digest: no files under {args.root} match {args.pattern}", file=sys.stderr)
        return 2
    lines = []
    for rel in files:
        with open(os.path.join(args.root, rel), "rb") as fh:
            lines.append(f"{hashlib.sha256(fh.read()).hexdigest()}  {rel}\n")
    if args.list:
        sys.stdout.write("".join(lines))
    print(f"files={len(files)} sha256:{hashlib.sha256(''.join(lines).encode('utf-8')).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
