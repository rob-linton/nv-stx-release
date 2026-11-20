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
    m = re.search(r"^UCX_SYSCONFDIR=\S+$", text, re.M)  # the one constant check_ucx_config_dir reads
    assert m, "UCX_SYSCONFDIR not found in make-sysroot.sh"
    out = [m.group()]
    for name in ("die", "check_index", "index_sha_for", "ucx_has_transports", "check_index_row",
                 "index_sha_upstream", "check_upstream_row", "check_no_ucx_conf", "check_ucx_config_dir",
                 "check_origin_runpaths", "replace_line_once"):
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

    # --- S0.9 task 4, XO ruling (c): check_no_ucx_conf (UCX's install-relative ucx.conf) ---
    def test_check_no_ucx_conf_allow_and_deny(self):
        prefix = self.td / "opt/ucx"
        (prefix / "lib").mkdir(parents=True)
        body = f'check_no_ucx_conf "{prefix}"; echo absent'
        r = self.bash(SCRIPT.read_text(), body)  # ALLOW: no etc/ucx/ucx.conf
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("absent", r.stdout)
        conf = prefix / "etc/ucx/ucx.conf"
        conf.parent.mkdir(parents=True)
        (prefix / "etc/ucx/other.conf").write_text("x\n")  # another file there is not refused
        self.assertEqual(self.bash(SCRIPT.read_text(), body).returncode, 0)
        conf.write_text("[Grace Hopper]\nCPU model=Grace\n")  # DENY: the file UCX's make install writes
        r = self.bash(SCRIPT.read_text(), body)
        self.assertEqual(r.returncode, 1)
        self.assertIn("ucx.conf exists: UCX would read it", r.stderr)
        self.assertEqual(r.stdout, "")
        conf.unlink()
        conf.symlink_to(self.td / "nowhere")  # DENY: a dangling link too
        self.assertEqual(self.bash(SCRIPT.read_text(), body).returncode, 1)

    # --- S0.9 task 4, pilot review M1 (XO: MAJOR): UCX's compiled-in config directory is never a builder path ---
    def test_check_ucx_config_dir_allow_and_deny(self):
        prefix = self.td / "opt/ucx"
        (prefix / "lib").mkdir(parents=True)
        real = prefix / "lib/libucs.so.0.0.0"
        (prefix / "lib/libucs.so.0").symlink_to("libucs.so.0.0.0")
        body = f'check_ucx_config_dir "{prefix}"'
        # ALLOW: libucs names only the root-owned, never-created directory
        real.write_bytes(b"\x7fELF\0junk\0/etc/nv-stx/ucx-none/ucx\0more\0")
        r = self.bash(SCRIPT.read_text(), body)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("UCX config directory: /etc/nv-stx/ucx-none/ucx", r.stdout)
        # DENY: the default <sysconfdir>, the builder prefix's own etc/ucx (what UCX compiled in before the fix)
        real.write_bytes(b"\x7fELF\0" + f"{prefix}/etc/ucx".encode() + b"\0")
        r = self.bash(SCRIPT.read_text(), body)
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not carry the config directory /etc/nv-stx/ucx-none/ucx", r.stderr)
        # DENY: both strings present (a builder path still compiled in) is refused too
        real.write_bytes(b"\x7fELF\0/etc/nv-stx/ucx-none/ucx\0" + f"{prefix}/etc/ucx".encode() + b"\0")
        r = self.bash(SCRIPT.read_text(), body)
        self.assertEqual(r.returncode, 1)
        self.assertIn("carries the builder path", r.stderr)
        # DENY: no libucs at all (fail closed)
        (prefix / "lib/libucs.so.0").unlink()
        real.unlink()
        self.assertEqual(self.bash(SCRIPT.read_text(), body).returncode, 1)

    # --- S0.9 task 4, XO ruling (d): check_origin_runpaths (no build path in a NIXL RUNPATH/RPATH) ---
    def fake_objects(self, dynamic: dict) -> Path:
        """A tree of fake shared objects whose bytes are the `readelf -dW` text a stub readelf prints back."""
        root = self.td / "opt/nixl"
        for rel, entries in dynamic.items():
            f = root / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            lines = [" 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]"]
            lines += [f" 0x000000000000001d ({tag})            Library {tag.lower()}: [{v}]" for tag, v in entries]
            f.write_text("\n".join(lines) + "\n")
        stub = self.td / "bin"
        stub.mkdir(exist_ok=True)
        (stub / "readelf").write_text('#!/bin/sh\n[ "$1" = -dW ] || exit 9\nexec cat "$2"\n')
        (stub / "readelf").chmod(0o755)
        return root

    def runpaths(self, root: Path) -> subprocess.CompletedProcess:
        return self.bash(SCRIPT.read_text(), f'PATH="{self.td / "bin"}:$PATH"; check_origin_runpaths "{root}"; echo clean')

    def test_check_origin_runpaths_allow(self):
        root = self.fake_objects({"lib/libnixl.so": [("RUNPATH", "$ORIGIN")], "lib/libserdes.so": [],
                                  "lib/libcore.so.1.3.0": [], "lib/plugins/libplugin_UCX.so": [("RUNPATH", "$ORIGIN/..")],
                                  "lib/plugins/x.so": [("RPATH", "${ORIGIN}/../lib:$ORIGIN")]})
        r = self.runpaths(root)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RUNPATH/RPATH: 5 shared objects", r.stdout)
        self.assertIn("clean", r.stdout)

    def test_check_origin_runpaths_deny(self):
        build = "/home/ubuntu/nv-stx8/builds/x/sysroot/opt/ucx/lib"
        for bad, why in ((("RUNPATH", f"$ORIGIN/..:{build}"), build),  # probe B's plugin RUNPATH
                         (("RUNPATH", "/home/ubuntu/nv-stx8/builds/x/sysroot/opt/nixl/lib"), "opt/nixl/lib"),
                         (("RPATH", "/opt/nixl/lib"), "/opt/nixl/lib"),  # an absolute install path is refused too
                         (("RUNPATH", "$ORIGIN:"), "''"),  # an empty entry is the working directory
                         (("RUNPATH", "$ORIGINAL/lib"), "$ORIGINAL")):
            with self.subTest(bad=bad):
                self._td.cleanup()
                self._td = tempfile.TemporaryDirectory()
                self.td = Path(self._td.name)
                root = self.fake_objects({"lib/libnixl.so": [("RUNPATH", "$ORIGIN")],
                                          "lib/plugins/libplugin_UCX.so": [bad]})
                r = self.runpaths(root)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn("lib/plugins/libplugin_UCX.so RUNPATH/RPATH entry", r.stderr)
                self.assertIn(why, r.stderr)
                self.assertNotIn("clean", r.stdout)
        # fail closed: no shared object at all, and a readelf that fails
        empty = self.td / "empty"
        empty.mkdir()
        r = self.runpaths(empty)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no shared object under", r.stderr)
        (self.td / "bin/readelf").write_text("#!/bin/sh\nexit 1\n")
        r = self.runpaths(self.td / "opt/nixl")
        self.assertEqual(r.returncode, 1)
        self.assertIn("readelf failed on", r.stderr)

    def test_replace_line_once(self):
        f = self.td / "meson.build"
        f.write_text("a\n  install_rpath: x)\nb\n")
        r = self.bash(SCRIPT.read_text(), f"replace_line_once \"{f}\" '  install_rpath: x)' \"  install_rpath: '\\$ORIGIN')\"")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(f.read_text(), "a\n  install_rpath: '$ORIGIN')\nb\n")
        for text in ("a\n", "x\nx\n", " x\n"):  # no line, two lines, and only a partial match: refused
            f.write_text(text)
            r = self.bash(SCRIPT.read_text(), f'replace_line_once "{f}" x y')
            self.assertEqual(r.returncode, 1, text)
            self.assertIn("expected one line 'x'", r.stderr)
            self.assertEqual(f.read_text(), text)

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
        self.assertIn('make install conf_files_DATA= >/dev/null', text)
        self.assertEqual(text.count('check_no_ucx_conf "$OUT/opt/ucx"\n'), 1)
        self.assertEqual(text.count('check_origin_runpaths "$OUT/opt/nixl"\n'), 1)
        self.assertEqual(text.count('replace_line_once "$NIXL_SRC/src/'), 2)
        code = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
        bad = [ln for ln in code if re.search(r"\|\s*head\b|\|\s*grep -q", ln)]
        self.assertEqual(bad, [], "an early-exit reader in a pipe under pipefail")


if __name__ == "__main__":
    unittest.main()
