"""check_artifact.sh and the capability_probe_null ctest command: no `writer | grep -q` race under pipefail (#635),
and no silent abort at the glibc capture when a library has no GLIBC_ symbol (#660 review).

Hermetic: the tools the script runs (nm, readelf, objdump, the capability probe) are stubs on an explicit PATH, each
printing its matching line followed by more than 1 MiB of filler, so that a reader exiting at the first match leaves
the writer to SIGPIPE every time. The old (pre-#635) forms are rebuilt here from the current files by reverse text
substitution, never read from git, so these tests keep their meaning after the fix merges. Each old form must fail the
large-output case; the fixed form must pass it, and the DENY cases must still fail with their specific line.
Run: python3 -I -B -m unittest discover -s native/nvidia-shim/tests -t native/nvidia-shim/tests
"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check_artifact.sh"
CMAKELISTS = HERE.parent / "CMakeLists.txt"
SYS_PATH = "/usr/bin:/bin"
FILLER_BYTES = 2 * 1024 * 1024
DOCA = ["libdoca_common.so.2", "libdoca_erasure_coding.so.2", "libdoca_compress.so.2", "libdoca_aes_gcm.so.2",
        "libdoca_dma.so.2"]

# (fixed text, pre-#635 text): each must occur exactly once in check_artifact.sh.
OLD_CHECK_ARTIFACT = [
    ('grep -qxF "$s" <<<"$needed" || missing', 'echo "$needed" | grep -qxF "$s" || missing'),
    ("if grep -q '^libdoca_' <<<\"$needed\"; then", "if echo \"$needed\" | grep -q '^libdoca_'; then"),
    ("if grep -q 'Build ID' <<<\"$notes\"; then", "if readelf -nW \"$so\" | grep -q 'Build ID'; then"),
    ("if grep -q 'GNU_RELRO' <<<\"$phdrs\"; then", "if readelf -lW \"$so\" | grep -q 'GNU_RELRO'; then"),
    ("if grep -qE '\\(FLAGS\\).*BIND_NOW|\\(FLAGS_1\\).*NOW' <<<\"$dynamic\"; then",
     "if readelf -dW \"$so\" | grep -qE '\\(FLAGS\\).*BIND_NOW|\\(FLAGS_1\\).*NOW'; then"),
]


# (fixed text, pre-fix text) for L60's glibc capture (#660 review); kept apart so the old_script above is unchanged.
OLD_GLIBC_TOP = [('| sort -V | tail -1) || top=""', '| sort -V | tail -1)')]


def reverse(text: str, pairs) -> str:
    for new, old in pairs:
        assert text.count(new) == 1, f"fixed form not found exactly once: {new!r}"
        text = text.replace(new, old)
    return text


STUB = """#!/bin/bash
# {name} stub: append to the marker, print the canned lines for the flag, then filler (if asked) to the end.
# No `exit 0`: the stub's status is its last writer's, so a writer killed by SIGPIPE shows as 141, as a real
# readelf killed mid-output would.
echo "$0 $*" >> "$STUB_MARKER"
case "$*" in
{cases}
esac
"""


def write_stub(bindir: Path, name: str, cases: dict) -> None:
    """cases: flag -> shell text printed for it (a `filler` call adds the big tail)."""
    body = "\n".join(f'  *{flag}*) {text} ;;' for flag, text in cases.items())
    p = bindir / name
    p.write_text(STUB.format(name=name, cases=body))
    p.chmod(0o755)


FILLER = f"yes '  filler line, not a match' | head -c {FILLER_BYTES}"


class Bed:
    """A temporary directory with tool stubs and a dummy library file."""

    def __init__(self, td: Path, needed, *, build_id=True, relro=True, bind_now=True, big_needed=False,
                 filler=True, objdump_out="printf '0000 DF *UND* 0 GLIBC_2.17 memcpy\\n'", extra_export=False):
        self.td = td
        self.bindir = td / "bin"
        self.bindir.mkdir()
        self.marker = td / "marker"
        self.so = td / "libnvstx_nvidia_shim.so"
        self.so.write_bytes(b"\x7fELF stub")
        tail = f"; {FILLER}" if filler else ""
        needed_lines = "".join(f" 0x0000000000000001 (NEEDED)             Shared library: [{n}]\\n" for n in needed)
        if big_needed:  # make $needed itself bigger than a pipe buffer (> 64 KiB): allowed sonames after the targets
            extra = "; yes ' 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]' | head -n 30000"
        else:
            extra = ""
        flags = " 0x000000000000001e (FLAGS)              BIND_NOW\\n" if bind_now else ""
        write_stub(self.bindir, "readelf", {
            "-dW": f"printf '{needed_lines}{flags}'{extra}{tail}",
            "-nW": (f"printf '  Build ID: 0123456789abcdef0123456789abcdef01234567\\n'{tail}" if build_id
                    else f"printf 'Displaying notes\\n'{tail}"),
            "-lW": (f"printf '  GNU_RELRO      0x000000 0x0 0x0 0x0 0x0 R   0x1\\n'{tail}" if relro
                    else f"printf '  LOAD 0x0\\n'{tail}"),
        })
        exports = "nvstx_shim_query_api T 0000000000001000 0000000000000010\\n"
        if extra_export:  # qualify.sh F3's libtwo.so: a second export
            exports += "nvstx_extra_export T 0000000000002000 0000000000000010\\n"
        write_stub(self.bindir, "nm", {"-D": f"printf '{exports}'"})
        write_stub(self.bindir, "objdump", {"-T": objdump_out})

    def run(self, script: Path, *args, max_glibc="none") -> subprocess.CompletedProcess:
        env = {"PATH": f"{self.bindir}:{SYS_PATH}", "STUB_MARKER": str(self.marker), "LC_ALL": "C"}
        return subprocess.run(["bash", str(script), str(self.so), max_glibc, *args], capture_output=True, text=True,
                              env=env, timeout=120)


class CheckArtifactTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.old_script = self.td / "check_artifact.old.sh"
        self.old_script.write_text(reverse(SCRIPT.read_text(), OLD_CHECK_ARTIFACT))

    def tearDown(self):
        self._td.cleanup()

    def bed(self, name, needed, **kw) -> Bed:
        d = self.td / name
        d.mkdir()
        return Bed(d, needed, **kw)

    def assert_ran(self, bed: Bed, r):
        # Harness health: the stubs were reached, so a result is about the script, not a broken bed.
        self.assertTrue(bed.marker.exists() and "readelf" in bed.marker.read_text(), r.stdout + r.stderr)

    def test_null_build_passes_with_large_readelf_output(self):
        b = self.bed("null", ["libc.so.6", "libstdc++.so.6"])
        r = b.run(SCRIPT)
        self.assert_ran(b, r)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for line in ("PASS GNU build-id present", "PASS PT_GNU_RELRO present", "PASS BIND_NOW",
                     "PASS null build links no DOCA library", "checks=", "failed=0"):
            self.assertIn(line, r.stdout)

    def test_doca_build_passes_with_large_readelf_output(self):
        b = self.bed("doca", ["libc.so.6"] + DOCA)
        r = b.run(SCRIPT, "", "doca")
        self.assert_ran(b, r)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS NEEDED has the five DOCA sonames", r.stdout)

    def test_old_form_fails_the_large_output_case(self):
        # Falsification: the pre-#635 `readelf | grep -q` lines read SIGPIPE as a missing build-id, RELRO, BIND_NOW.
        for i in range(3):
            b = self.bed(f"old{i}", ["libc.so.6"])
            r = b.run(self.old_script)
            self.assert_ran(b, r)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("FAIL no GNU build-id", r.stdout)

    def test_small_output_old_form_passes(self):
        # Paired positive for the falsification: without the filler the old form is fine, so the failure above is
        # the race, not a broken stub.
        b = self.bed("small", ["libc.so.6"], filler=False)
        r = b.run(self.old_script)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_large_needed_doca_lines(self):
        # S1/S2: with $needed bigger than a pipe buffer, the old `echo "$needed" | grep -q` loses the race. Fixed:
        # the right lines. Old: S1 reports present sonames missing, S2 prints PASS for a null build that links DOCA.
        b = self.bed("bigdoca", ["libc.so.6"] + DOCA, big_needed=True)
        r = b.run(SCRIPT, "", "doca")
        self.assert_ran(b, r)
        self.assertIn("PASS NEEDED has the five DOCA sonames", r.stdout)
        r_old = b.run(self.old_script, "", "doca")
        self.assertIn("FAIL NEEDED lacks DOCA sonames:", r_old.stdout)

        b = self.bed("bignull", ["libdoca_common.so.2"], big_needed=True)
        r = b.run(SCRIPT)
        self.assertIn("FAIL null build links a DOCA library", r.stdout)
        self.assertEqual(r.returncode, 1)
        r_old = b.run(self.old_script)
        self.assertIn("PASS null build links no DOCA library", r_old.stdout)  # the wrong line, pre-#635
        self.assertEqual(r_old.returncode, 1)  # still red overall: the NEEDED allowed-set check also fails it

    def test_deny_halves_still_fail(self):
        b = self.bed("nobid", ["libc.so.6"], build_id=False)
        r = b.run(SCRIPT)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL no GNU build-id", r.stdout)

        b = self.bed("norelro", ["libc.so.6"], relro=False, bind_now=False)
        r = b.run(SCRIPT)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL no PT_GNU_RELRO", r.stdout)
        self.assertIn("FAIL no BIND_NOW", r.stdout)

        b = self.bed("nulldoca", ["libc.so.6", "libdoca_dma.so.2"])
        r = b.run(SCRIPT)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL null build links a DOCA library", r.stdout)

        b = self.bed("docamissing", ["libc.so.6"] + DOCA[:4])
        r = b.run(SCRIPT, "", "doca")
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL NEEDED lacks DOCA sonames: libdoca_dma.so.2", r.stdout)

    def assert_objdump_ran(self, bed: Bed, r):
        # Harness health: the objdump stub (not the real objdump, which errors on the fake ELF) answered -T.
        self.assert_ran(bed, r)
        self.assertIn("objdump -T", bed.marker.read_text(), r.stdout + r.stderr)

    def test_no_glibc_symbol_reports_and_fails_closed(self):
        # #660 review (nv-stx8): with no GLIBC_ symbol, grep exits 1 inside L60's pipeline, and under pipefail the
        # assignment aborted the script before its FAIL line and summary. The stub exits 0, so the case is grep
        # finding nothing, never a failing objdump.
        no_glibc = "printf '0000 w D *UND* 0 __gmon_start__\\n'"
        b = self.bed("noglibc", ["libc.so.6"], objdump_out=no_glibc)
        r = b.run(SCRIPT, max_glibc="2.35")
        self.assert_objdump_ran(b, r)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL glibc: no GLIBC_ version read", r.stdout)
        self.assertIn("checks=", r.stdout)  # the script reached its end

        b = self.bed("noglibc-none", ["libc.so.6"], objdump_out=no_glibc)
        r = b.run(SCRIPT)
        self.assert_objdump_ran(b, r)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SKIP glibc ceiling (not the aarch64 builder; highest required here: GLIBC_none)", r.stdout)
        self.assertIn("PASS GNU build-id present", r.stdout)
        self.assertIn("checks=6 failed=0", r.stdout)

        # Paired positive and deny halves of the ceiling itself.
        b = self.bed("glibc-ok", ["libc.so.6"])
        r = b.run(SCRIPT, max_glibc="2.35")
        self.assert_objdump_ran(b, r)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS glibc: highest GLIBC_2.17 <= GLIBC_2.35", r.stdout)

        b = self.bed("glibc-high", ["libc.so.6"], objdump_out="printf '0000 DF *UND* 0 GLIBC_2.38 memcpy\\n'")
        r = b.run(SCRIPT, max_glibc="2.35")
        self.assert_objdump_ran(b, r)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL glibc: GLIBC_2.38 > GLIBC_2.35", r.stdout)

    def test_qualify_f3_fails_for_its_own_reasons(self):
        # qualify.sh F3 (L207), hermetic: a second export and no GLIBC_ symbol, checked with `none`. It must fail on
        # the exports check and still report every check, not "fail" by aborting at the glibc capture.
        b = self.bed("f3", ["libc.so.6"], objdump_out="printf '0000 w D *UND* 0 __cxa_finalize\\n'", extra_export=True)
        r = b.run(SCRIPT)
        self.assert_objdump_ran(b, r)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL exports: expected only nvstx_shim_query_api", r.stdout)
        self.assertIn("SKIP glibc ceiling", r.stdout)
        self.assertIn("checks=", r.stdout)

    def test_old_glibc_top_aborts_silently(self):
        # The pre-fix L60, rebuilt by reverse substitution: on the no-symbol bed it exits 1 under `none` with no SKIP
        # line and no summary (a false FAIL), and with a ceiling it never prints its FAIL line.
        old = self.td / "check_artifact.old-top.sh"
        old.write_text(reverse(SCRIPT.read_text(), OLD_GLIBC_TOP))
        no_glibc = "printf '0000 w D *UND* 0 __gmon_start__\\n'"
        b = self.bed("old-none", ["libc.so.6"], objdump_out=no_glibc)
        r = b.run(old)
        self.assert_objdump_ran(b, r)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("SKIP glibc ceiling", r.stdout)
        self.assertNotIn("checks=", r.stdout)
        b = self.bed("old-ceiling", ["libc.so.6"], objdump_out=no_glibc)
        r = b.run(old, max_glibc="2.35")
        self.assert_objdump_ran(b, r)
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)  # it fails closed, but says nothing
        self.assertNotIn("FAIL glibc", r.stdout)

    def test_readelf_failure_still_reports(self):
        # A readelf that fails leaves the capture empty: the check prints FAIL instead of aborting under set -e.
        # (readelf -dW must still work: L42's `needed=$(readelf -dW …)` aborts on a failure, as it did before #635.)
        b = self.bed("broken", ["libc.so.6"])
        real = b.bindir / "readelf.real"
        (b.bindir / "readelf").rename(real)
        (b.bindir / "readelf").write_text('#!/bin/bash\ncase "$*" in *-nW*) echo "$0 $*" >> "$STUB_MARKER"; exit 1 ;; '
                                          f'esac\nexec {real} "$@"\n')
        (b.bindir / "readelf").chmod(0o755)
        r = b.run(SCRIPT)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL no GNU build-id", r.stdout)
        self.assertIn("checks=", r.stdout)


def cmake_test_command(name: str) -> str:
    """The bash -c script of an add_test(NAME <name> COMMAND bash -c "…"), with CMake's \\" and \\\\ unescaped."""
    text = CMAKELISTS.read_text()
    m = re.search(r'add_test\(NAME ' + re.escape(name) + r'\s+COMMAND bash -c "((?:[^"\\]|\\.)*)"', text)
    assert m, f"add_test {name} not found"
    return re.sub(r'\\(.)', r'\1', m.group(1))


OLD_PROBE_TEST = [
    ("grep -q '\"null_backend\":true' <<<\"$o\";", "echo \"$o\" | grep -q '\"null_backend\":true';"),
    ("grep -q '\"name\":\"nvstx_null0\"' <<<\"$o\";", "echo \"$o\" | grep -q '\"name\":\"nvstx_null0\"';"),
    ("grep -q '\"support\":\"SIMULATED\"' <<<\"$o\";", "echo \"$o\" | grep -q '\"support\":\"SIMULATED\"';"),
    ("grep -q '\"devices\":\\[\\]' <<<\"$p\"", "echo \"$p\" | grep -q '\"devices\":\\[\\]'"),
]


class CapabilityProbeCommandTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.cmd = cmake_test_command("capability_probe_null")

    def tearDown(self):
        self._td.cleanup()

    def probe(self, null_json: str, filler: bool = True) -> Path:
        p = self.td / "probe"
        filler = f"yes ' ' | head -c {FILLER_BYTES}" if filler else ":"
        p.write_text("#!/bin/bash\n"
                     f"echo ran >> {self.td}/marker\n"
                     'case "$2" in\n'
                     f"  nvstx_null0) printf '%s\\n' '{null_json}'; {filler} ;;\n"
                     f"  mlx5_0) printf '%s\\n' '{{\"devices\":[]}}'; {filler} ;;\n"
                     "esac\nexit 0\n")
        p.chmod(0o755)
        return p

    def run_cmd(self, cmd: str, probe: Path) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", "-c", cmd, "_", str(probe), "lib.so"], capture_output=True, text=True,
                              env={"PATH": SYS_PATH, "LC_ALL": "C"}, timeout=120)

    def test_fixed_command_passes_large_output(self):
        p = self.probe('{"null_backend":true,"devices":[{"name":"nvstx_null0","support":"SIMULATED"}]}')
        r = self.run_cmd(self.cmd, p)
        self.assertTrue((self.td / "marker").exists())
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])

    def test_old_command_fails_large_output(self):
        old = reverse(self.cmd, OLD_PROBE_TEST)
        p = self.probe('{"null_backend":true,"devices":[{"name":"nvstx_null0","support":"SIMULATED"}]}')
        for _ in range(3):
            r = self.run_cmd(old, p)
            self.assertNotEqual(r.returncode, 0, "the pre-#635 command should lose the race on > 1 MiB")

    def test_old_command_passes_small_output(self):
        # Paired positive: the rebuilt old command works without the filler, so its failure above is the race.
        old = reverse(self.cmd, OLD_PROBE_TEST)
        p = self.probe('{"null_backend":true,"devices":[{"name":"nvstx_null0","support":"SIMULATED"}]}', False)
        r = self.run_cmd(old, p)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])

    def test_deny_without_null_backend(self):
        p = self.probe('{"null_backend":false,"devices":[{"name":"nvstx_null0","support":"SIMULATED"}]}')
        r = self.run_cmd(self.cmd, p)
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
