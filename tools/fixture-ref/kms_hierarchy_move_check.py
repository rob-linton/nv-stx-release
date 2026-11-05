#!/usr/bin/env python3
"""Re-runnable proof that the SEAM-01 0.75 Part F move of `nv-stx-kms-core`'s hierarchy tests changed no token.

The XO's condition on the move (b73ea123c, SEAM-22 code only; 5 November 2026): the old inline `mod tests { … }` of
`crates/nv-stx-kms-core/src/hierarchy.rs`, read with `git show <old-rev>:<path>`, and the new
`crates/nv-stx-kms-core/src/hierarchy/tests.rs` must be the same token stream. The only allowed differences are the two
`include_str!` path edits the extra directory level needs, listed in `ALLOWED` below, each exactly once.

It shares no code with xtask or rustfmt: its own small Rust lexer, which keeps every comment, string, char and
identifier as one token (comments and multi-line strings compared byte for byte, apart from a comment's trailing
white space), drops white space between tokens, and reads each other character as a token of its own. So a re-indent
or a rustfmt re-flow is no difference, and any change to an identifier, literal, comment or punctuation is.

Usage (reads only; prints the comparison and exits 0 when the streams match up to `ALLOWED`, 1 when they do not, 2
when an input cannot be read or the module cannot be found):

    python3 -I tools/fixture-ref/kms_hierarchy_move_check.py [--repo DIR] [--old-rev REV] [--new-file PATH]

    --repo      the repository (default: two levels above this script)
    --old-rev   the revision holding the inline module (default 8ef81fdf9, the move commit b73ea123c's parent)
    --new-file  the moved module (default <repo>/crates/nv-stx-kms-core/src/hierarchy/tests.rs); a scratch copy
                with a planted change shows that the check can fail
"""
import argparse
import hashlib
import os
import subprocess
import sys

OLD_PATH = "crates/nv-stx-kms-core/src/hierarchy.rs"
NEW_PATH = "crates/nv-stx-kms-core/src/hierarchy/tests.rs"
DEFAULT_OLD_REV = "8ef81fdf9"
# (old token, new token): the only differences the move may make, each exactly once
ALLOWED = [
    ('"../tests/vectors/kms-kwp-ctx-v1.txt"', '"../../tests/vectors/kms-kwp-ctx-v1.txt"'),
    ('"../tests/vectors/kms-store-gcm-v1.txt"', '"../../tests/vectors/kms-store-gcm-v1.txt"'),
]


class LexError(Exception):
    pass


def lex(text):
    """The tokens of `text` as (kind, value, line)."""
    out = []
    i, n, line = 0, len(text), 1

    def take(j, kind):
        nonlocal i, line
        val = text[i:j]
        out.append((kind, val, line))
        line += val.count("\n")
        i = j

    while i < n:
        c = text[i]
        if c in " \t\r\n":
            if c == "\n":
                line += 1
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(("comment", text[i:j].rstrip(), line))
            i = j
            continue
        if text.startswith("/*", i):
            depth, j = 0, i
            while j < n:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                    if depth == 0:
                        break
                else:
                    j += 1
            if depth != 0:
                raise LexError("unclosed block comment at line %d" % line)
            take(j, "comment")
            continue
        # raw strings: r"…", r#"…"#, br"…", cr"…"
        k = i
        if text[k] in "bc" and k + 1 < n and text[k + 1] == "r":
            k += 1
        if text[k] == "r" and k + 1 < n and text[k + 1] in '#"':
            m = k + 1
            hashes = 0
            while m < n and text[m] == "#":
                hashes, m = hashes + 1, m + 1
            if m < n and text[m] == '"':
                end = text.find('"' + "#" * hashes, m + 1)
                if end < 0:
                    raise LexError("unclosed raw string at line %d" % line)
                take(end + 1 + hashes, "string")
                continue
        # strings: "…", b"…", c"…"
        k = i + 1 if text[i] in "bc" and i + 1 < n and text[i + 1] == '"' else i
        if text[k] == '"':
            j = k + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                raise LexError("unclosed string at line %d" % line)
            take(j + 1, "string")
            continue
        # chars and lifetimes: 'x', '\n', b'x', 'a
        k = i + 1 if text[i] == "b" and i + 1 < n and text[i + 1] == "'" else i
        if text[k] == "'":
            if k + 1 < n and text[k + 1] == "\\":
                j = text.find("'", k + 2)
                if j < 0:
                    raise LexError("unclosed char at line %d" % line)
                take(j + 1, "char")
                continue
            if k + 2 < n and text[k + 2] == "'":
                take(k + 3, "char")
                continue
            take(k + 1, "punct")  # a lifetime's quote; its name follows as an identifier
            continue
        if c.isalnum() or c == "_":
            j = i
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            take(j, "word")
            continue
        take(i + 1, "punct")
    return out


def old_module(tokens):
    """The tokens between the braces of `#[cfg(test)] mod tests {` … `}` in the old file."""
    want = ["#", "[", "cfg", "(", "test", ")", "]", "mod", "tests", "{"]
    vals = [t[1] for t in tokens]
    starts = [k for k in range(len(vals) - len(want) + 1) if vals[k : k + len(want)] == want]
    if len(starts) != 1:
        raise LexError("expected one `#[cfg(test)] mod tests {` in the old file, found %d" % len(starts))
    open_at = starts[0] + len(want) - 1
    depth = 0
    for k in range(open_at, len(tokens)):
        if tokens[k] == ("punct", "{", tokens[k][2]):
            depth += 1
        elif tokens[k] == ("punct", "}", tokens[k][2]):
            depth -= 1
            if depth == 0:
                return tokens[open_at + 1 : k]
    raise LexError("the old `mod tests {` never closes")


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(here)))
    ap.add_argument("--old-rev", default=DEFAULT_OLD_REV)
    ap.add_argument("--new-file", default=None)
    a = ap.parse_args()
    new_file = a.new_file or os.path.join(a.repo, NEW_PATH)
    try:
        old_text = subprocess.run(
            ["git", "-C", a.repo, "show", "%s:%s" % (a.old_rev, OLD_PATH)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        with open(new_file, encoding="utf-8") as fh:
            new_text = fh.read()
        old = old_module(lex(old_text))
        new = lex(new_text)
    except (OSError, subprocess.CalledProcessError, LexError) as e:
        print("kms-hierarchy-move: NO DATA: %s" % e)
        return 2
    print("old: git show %s:%s, module body %d token(s), file sha256 %s"
          % (a.old_rev, OLD_PATH, len(old), hashlib.sha256(old_text.encode()).hexdigest()))
    print("new: %s, %d token(s), sha256 %s" % (new_file, len(new), hashlib.sha256(new_text.encode()).hexdigest()))
    problems = []
    if len(old) != len(new):
        problems.append("token counts differ: old %d, new %d" % (len(old), len(new)))
    diffs = [(o, w) for o, w in zip(old, new) if (o[0], o[1]) != (w[0], w[1])]
    used = {pair: 0 for pair in ALLOWED}
    for o, w in diffs:
        pair = (o[1], w[1])
        if pair in used:
            used[pair] += 1
            print("allowed: old line %d %s -> new line %d %s" % (o[2], o[1], w[2], w[1]))
        else:
            problems.append("old line %d %s %r -> new line %d %s %r" % (o[2], o[0], o[1], w[2], w[0], w[1]))
    for pair, count in used.items():
        if count != 1:
            problems.append("allowed edit %s -> %s seen %d time(s), expected exactly 1" % (pair[0], pair[1], count))
    for p in problems[:20]:
        print("DIFFERENT: %s" % p)
    if problems:
        print("kms-hierarchy-move: FAIL, %d problem(s)" % len(problems))
        return 1
    print("kms-hierarchy-move: PASS, %d token(s) identical apart from the %d listed include_str! path edits"
          % (len(new), len(ALLOWED)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
