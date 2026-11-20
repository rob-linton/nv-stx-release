"""make-sysroot.sh index and UCX checks: no `| head -1` or `| grep -q` race under pipefail (#635).

The functions under test (die, check_index, index_sha_for, ucx_has_transports) are cut out of make-sysroot.sh by name
and run under the script's own `set -euo pipefail` against inputs that put more than 1 MiB after the first match, so
an early-exit reader leaves its writer to SIGPIPE every time. The old (pre-#635) forms are rebuilt here from the
current file by reverse text substitution, never read from git, so the tests keep their meaning after the merge.
Run: python3 -I -B -m unittest discover -s native/nvidia-shim/tools -t native/nvidia-shim/tools
"""
import hashlib
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "make-sysroot.sh"
SYS_PATH = "/usr/bin:/bin"
ROWS = 40000  # repeated matching rows/stanzas: well over 1 MiB in each input

OLD = [
    # S8: check_index
    ('"$index") || want=""\n    want=${want%%$\'\\n\'*}\n', '"$index" | head -1)\n'),
    # S4: index_sha_for (the pre-#635 check_index_row line, as a function body)
    ('  rows=$(grep -F "| \\`upstream/github.com/$rel\\` |" "$index") || rows=""\n'
     '  want=$(grep -oE \'`[0-9a-f]{64}`\' <<<"$rows") || want=""\n'
     '  want=${want%%$\'\\n\'*}\n'
     '  printf \'%s\' "${want//\\`/}"\n',
     '  grep -F "| \\`upstream/github.com/$rel\\` |" "$index" | grep -oE \'`[0-9a-f]{64}`\' | tr -d \'`\' | head -1\n'),
    # S5: ucx_has_transports
    ('  uct=$(grep -E \'^configure: +UCT modules:\' "$1") || uct=""\n'
     '  grep -qE \'[< ]ib[ >]\' <<<"$uct" || die "UCX configure found no ib (verbs) transport"\n'
     '  grep -qE \'[< ]rdmacm[ >]\' <<<"$uct" || die "UCX configure found no rdmacm transport"\n',
     '  uct=$(grep -E \'^configure: +UCT modules:\' "$1" || true)\n'
     '  echo "$uct" | grep -qE \'[< ]ib[ >]\' || die "UCX configure found no ib (verbs) transport"\n'
     '  echo "$uct" | grep -qE \'[< ]rdmacm[ >]\' || die "UCX configure found no rdmacm transport"\n'),
]


def functions(text: str) -> str:
    out = []
    for name in ("die", "check_index", "index_sha_for", "ucx_has_transports", "check_index_row",
                 "index_sha_upstream", "check_upstream_row"):
        # a one-line definition first (`die() { …; }`), else the body up to the first `}` at column 0
        m = (re.search(r"^" + name + r"\(\) \{[^\n]*\}$", text, re.M)
             or re.search(r"^" + name + r"\(\) \{.*?^\}$", text, re.S | re.M))
        assert m, f"function {name} not found in make-sysroot.sh"
        out.append(m.group())
    return "\n".join(out)


def old_text() -> str:
    text = SCRIPT.read_text()
    for new, old in OLD:
        assert text.count(new) == 1, f"fixed form not found exactly once: {new!r}"
        text = text.replace(new, old)
    return text


class MakeSysrootChecks(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def bash(self, text: str, body: str) -> subprocess.CompletedProcess:
        script = "set -euo pipefail\n" + functions(text) + "\n" + body + "\n"
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                              env={"PATH": SYS_PATH, "LC_ALL": "C"}, timeout=120)

    # --- S4: index_sha_for (check_index_row) ---
    def index_md(self, rel: str, first: str, repeat: bool) -> Path:
        p = self.td / "INDEX.md"
        row = "| `upstream/github.com/{rel}` | 1 | `{sha}` |\n"
        text = "# index\n" + row.format(rel=rel, sha=first)
        if repeat:  # more rows for the same path after the first, each with another digest
            text += row.format(rel=rel, sha="f" * 64) * ROWS
        p.write_text(text)
        return p

    def test_index_sha_first_row_with_large_input(self):
        rel, sha = "a/b/v1.tar.gz", "ab" * 32
        idx = self.index_md(rel, sha, True)
        r = self.bash(SCRIPT.read_text(), f'w=$(index_sha_for "{idx}" "{rel}"); echo "got=$w"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"got={sha}", r.stdout)
        r_old = self.bash(old_text(), f'w=$(index_sha_for "{idx}" "{rel}"); echo "got=$w"')
        self.assertNotEqual(r_old.returncode, 0, "the pre-#635 pipe should lose the race on > 1 MiB")

    def test_index_sha_missing_row_is_empty(self):
        idx = self.index_md("other.tar.gz", "ab" * 32, False)
        r = self.bash(SCRIPT.read_text(), f'w=$(index_sha_for "{idx}" "a/b/v1.tar.gz"); echo "got=[$w]"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("got=[]", r.stdout)
        # and check_index_row, its caller, dies with its message (REPO is the script's repository root)
        repo = self.td / "repo"
        (repo / "vendor/nvidia").mkdir(parents=True)
        idx.rename(repo / "vendor/nvidia/INDEX.md")
        r = self.bash(SCRIPT.read_text(), f'REPO="{repo}"; UPSTREAM="{repo}/u"; check_index_row a/b/v1.tar.gz; echo no')
        self.assertEqual(r.returncode, 1)
        self.assertIn("no INDEX.md row for upstream/github.com/a/b/v1.tar.gz", r.stderr)
        self.assertEqual(r.stdout, "")  # it died before the echo

    # --- S0.9 task 4: check_upstream_row (any host under vendor/nvidia/upstream) ---
    def test_check_upstream_row_allow_and_deny(self):
        repo = self.td / "repo"
        rel = "files.pythonhosted.org/packages/aa/bb/tool-1.0-py3-none-any.whl"
        f = repo / "vendor/nvidia/upstream" / rel
        f.parent.mkdir(parents=True)
        f.write_bytes(b"wheel bytes")
        sha = hashlib.sha256(b"wheel bytes").hexdigest()
        row = "| `upstream/{rel}` | src | t | `{sha}` | 11 | LFS |\n"
        idx = repo / "vendor/nvidia/INDEX.md"
        # the right row first, then > 1 MiB of rows for the same path with another digest (#635 race shape)
        idx.write_text("# index\n" + row.format(rel=rel, sha=sha) + row.format(rel=rel, sha="f" * 64) * ROWS)
        r = self.bash(SCRIPT.read_text(), f'REPO="{repo}"; check_upstream_row "{rel}"; echo verified')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("verified", r.stdout)
        # DENY: changed bytes, and a file with no row
        f.write_bytes(b"tampered")
        r = self.bash(SCRIPT.read_text(), f'REPO="{repo}"; check_upstream_row "{rel}"; echo verified')
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"upstream/{rel} does not match its INDEX.md row", r.stderr)
        r = self.bash(SCRIPT.read_text(), f'REPO="{repo}"; check_upstream_row "x/none.whl"; echo verified')
        self.assertEqual(r.returncode, 1)
        self.assertIn("no INDEX.md row for upstream/x/none.whl", r.stderr)

    # --- S8: check_index ---
    def packages(self, f: str, sha: str, repeat: bool) -> Path:
        p = self.td / "Packages"
        stanza = "Package: x\nFilename: pool/main/x/{f}\nSHA256: {sha}\n\n"
        text = stanza.format(f=f, sha=sha)
        if repeat:
            text += stanza.format(f=f, sha="e" * 64) * ROWS
        p.write_text(text)
        return p

    def test_check_index_first_entry_with_large_index(self):
        d = self.td / "debs"
        d.mkdir()
        (d / "x.deb").write_bytes(b"deb content")
        sha = hashlib.sha256(b"deb content").hexdigest()
        idx = self.packages("x.deb", sha, True)
        r = self.bash(SCRIPT.read_text(), f'check_index "{idx}" "{d}" x.deb; echo verified')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("verified", r.stdout)
        r_old = self.bash(old_text(), f'check_index "{idx}" "{d}" x.deb; echo verified')
        self.assertNotIn("verified", r_old.stdout, "the pre-#635 awk | head -1 should abort on > 1 MiB")

    def test_check_index_deny(self):
        d = self.td / "debs"
        d.mkdir()
        (d / "x.deb").write_bytes(b"tampered")
        idx = self.packages("x.deb", hashlib.sha256(b"deb content").hexdigest(), False)
        r = self.bash(SCRIPT.read_text(), f'check_index "{idx}" "{d}" x.deb; echo verified')
        self.assertEqual(r.returncode, 1)
        self.assertIn("x.deb does not match its repository index entry", r.stderr)
        r = self.bash(SCRIPT.read_text(), f'check_index "{idx}" "{d}" y.deb; echo verified')
        self.assertEqual(r.returncode, 1)
        self.assertIn("y.deb not found in index", r.stderr)

    # --- S5: ucx_has_transports ---
    def log(self, modules: str, repeat: bool) -> Path:
        p = self.td / "ucx-configure.log"
        line = f"configure:      UCT modules:   < {modules} >\n"
        # The filler itself matches the UCT line, so it reaches $uct (plan-check M4).
        p.write_text("checking...\n" + line + (line * ROWS if repeat else ""))
        return p

    def test_ucx_transports_with_large_log(self):
        log = self.log("ib rdmacm cma self tcp", True)
        r = self.bash(SCRIPT.read_text(), f'ucx_has_transports "{log}"; echo transports-ok')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("transports-ok", r.stdout)
        r_old = self.bash(old_text(), f'ucx_has_transports "{log}"; echo transports-ok')
        self.assertNotIn("transports-ok", r_old.stdout, "the pre-#635 echo | grep -q should lose the race")

    def test_ucx_transports_deny(self):
        r = self.bash(SCRIPT.read_text(), f'ucx_has_transports "{self.log("rdmacm cma self", False)}"; echo ok')
        self.assertEqual(r.returncode, 1)
        self.assertIn("UCX configure found no ib (verbs) transport", r.stderr)
        r = self.bash(SCRIPT.read_text(), f'ucx_has_transports "{self.log("ib cma self", False)}"; echo ok')
        self.assertEqual(r.returncode, 1)
        self.assertIn("UCX configure found no rdmacm transport", r.stderr)

    def test_old_forms_pass_small_inputs(self):
        # Paired positive for each falsification: the rebuilt old forms work when nothing follows the first match, so
        # their failures above are the SIGPIPE race, not a broken reconstruction.
        old = old_text()
        rel, sha = "a/b/v1.tar.gz", "ab" * 32
        idx = self.index_md(rel, sha, False)
        r = self.bash(old, f'w=$(index_sha_for "{idx}" "{rel}"); echo "got=$w"')
        self.assertIn(f"got={sha}", r.stdout, r.stderr)
        d = self.td / "debs"
        d.mkdir()
        (d / "x.deb").write_bytes(b"deb content")
        pk = self.packages("x.deb", hashlib.sha256(b"deb content").hexdigest(), False)
        r = self.bash(old, f'check_index "{pk}" "{d}" x.deb; echo verified')
        self.assertIn("verified", r.stdout, r.stderr)
        r = self.bash(old, f'ucx_has_transports "{self.log("ib rdmacm cma", False)}"; echo transports-ok')
        self.assertIn("transports-ok", r.stdout, r.stderr)

    def test_script_uses_the_functions(self):
        # The script's own call sites go through the tested functions.
        text = SCRIPT.read_text()
        self.assertIn('want=$(index_sha_for "$REPO/vendor/nvidia/INDEX.md" "$rel")', text)
        self.assertIn('ucx_has_transports "$WORK/ucx-configure.log"', text)
        code = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
        bad = [ln for ln in code if re.search(r"\|\s*head\b|\|\s*grep -q", ln)]
        self.assertEqual(bad, [], "an early-exit reader in a pipe under pipefail")


if __name__ == "__main__":
    unittest.main()
