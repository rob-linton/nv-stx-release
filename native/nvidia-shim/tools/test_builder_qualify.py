#!/usr/bin/env python3
"""builder_qualify.py's qualification record (S0.2, XO ruling of 13 Nov 2026): what it writes, and that the build
train's own check (tools/build-train/merge_queue.qualify_record_problem, the independent reader) accepts exactly the
records that prove a full, clean qualification and refuses the rest. No builder is started."""
import io
import re
import tarfile
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "tools" / "build-train"))
import builder_qualify as bq  # noqa: E402
import merge_queue as mq  # noqa: E402

HEAD = "ab" * 20
BID = f"20261113T000000Z-{HEAD[:12]}-shim-qualify"
LOG_OK = "# builder_qualify: build id x\n\n== summary\nhost=aarch64 steps=120 unexpected=0\n"


class Record(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, bid=BID, clean=True, measure=False, fuzz=600, exit_status=0, log=LOG_OK):
        return bq.record(self.store, bid, HEAD, clean, measure, fuzz, exit_status, log)

    # PRESERVE: a clean, full, green run is a PASS the train accepts
    def test_a_clean_full_green_run_is_a_pass_the_train_accepts(self):
        rec = self.write()
        self.assertEqual((rec["outcome"], rec["steps"], rec["unexpected"]), ("pass", 120, 0))
        self.assertEqual(bq.verdict_line(rec), f"QUALIFY VERDICT=PASS rev={HEAD} build={BID}")
        self.assertIsNone(mq.qualify_record_problem(self.store, BID, HEAD))
        self.assertIsNone(mq.qualify_verdict_problem(bq.verdict_line(rec), HEAD, store=self.store))
        self.assertTrue(mq.QUALIFY_RE.search(bq.verdict_line(rec)), "the line the tool prints is the one the train reads")

    # DENY: every run that is not a full, clean, green qualification of the head is never a PASS
    def test_anything_less_is_never_a_pass_and_the_train_refuses_it(self):
        cases = {
            "dirty": dict(clean=False),
            "measure": dict(measure=True),
            "short fuzz": dict(fuzz=60),
            "exit 1": dict(exit_status=1),
            "unexpected": dict(log=LOG_OK.replace("unexpected=0", "unexpected=2")),
            "zero steps": dict(log=LOG_OK.replace("steps=120", "steps=0")),
        }
        for n, (why, kw) in enumerate(cases.items()):
            bid = f"20261113T00000{n}Z-{HEAD[:12]}-shim-qualify"
            rec = self.write(bid=bid, **kw)
            self.assertEqual(rec["outcome"], "fail", why)
            self.assertTrue(bq.verdict_line(rec).startswith("QUALIFY VERDICT=FAIL "), why)
            self.assertIsNotNone(mq.qualify_record_problem(self.store, bid, HEAD), why)

    # S0.2 (2): the record carries native_sdk from what the builder printed and the committed pin file
    def test_the_record_carries_native_sdk(self):
        log = ("cmake version 3.22.1\ng++ (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\nUbuntu clang version 14.0.0-1ubuntu1\n"
               "doca = \"3.5.0098\"\ncuobj = \"2.0.0.109\"\nucx = \"1.22.0\"\n" + LOG_OK)
        sdk = self.write(log=log)["native_sdk"]
        self.assertEqual(sdk["vendor_pins"], "native/nvidia-shim/vendor-pins.toml")
        self.assertEqual(sdk["vendor_pins_sha256"],
                         __import__("hashlib").sha256((REPO / sdk["vendor_pins"]).read_bytes()).hexdigest())
        self.assertEqual(sdk["pins"], ['cuobj = "2.0.0.109"', 'doca = "3.5.0098"', 'ucx = "1.22.0"'])
        self.assertEqual(sdk["toolchain"][0], "cmake version 3.22.1")
        self.assertIn("Ubuntu clang version 14.0.0-1ubuntu1", sdk["toolchain"])
        # nothing printed: nothing guessed
        bid = f"20261113T000008Z-{HEAD[:12]}-shim-qualify"
        bare = self.write(bid=bid)["native_sdk"]
        self.assertEqual((bare["pins"], bare["toolchain"]), ([], []))

    def test_no_summary_line_is_no_data(self):
        bid = f"20261113T000009Z-{HEAD[:12]}-shim-qualify"
        rec = self.write(bid=bid, log="# header only\nssh: connection lost\n")
        self.assertEqual((rec["outcome"], rec["steps"]), ("nodata", None))
        self.assertTrue(bq.verdict_line(rec).startswith("QUALIFY VERDICT=NO_DATA "))
        self.assertIsNotNone(mq.qualify_record_problem(self.store, bid, HEAD))

    def test_a_log_changed_after_the_run_is_refused(self):
        self.write()
        log = self.store / "qualify" / BID / "qualify.log"
        log.write_text(log.read_text().replace("unexpected=0", "unexpected=0 "))
        self.assertIn("does not match its recorded digest", mq.qualify_record_problem(self.store, BID, HEAD))


class FakeBuilder:
    """Answers `sha256sum` and `cat` like the builder; `served` lets a test alter the bytes in transit."""

    class R:
        def __init__(self, rc, out):
            self.returncode, self.stdout = rc, out

    def __init__(self, lib, served=None):
        self.lib, self.served = lib, lib if served is None else served

    def ssh(self, cmd, check=True):
        if self.lib is None:
            return self.R(1, b"")
        if cmd.startswith("sha256sum "):
            return self.R(0, f"{bq.hashlib.sha256(self.lib).hexdigest()}  {cmd.split()[1]}\n".encode())
        return self.R(0, self.served)


class FetchLib(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "lib"

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_library_is_staged_with_the_builders_digest(self):
        lib = b"\x7fELF" + bytes(range(256)) * 4
        lines = bq.fetch_lib(FakeBuilder(lib), "/w/build-doca/" + bq.DOCA_LIB, self.out)
        self.assertEqual((self.out / bq.DOCA_LIB).read_bytes(), lib)
        sha = bq.hashlib.sha256(lib).hexdigest()
        self.assertEqual((self.out / f"{bq.DOCA_LIB}.sha256").read_text(), f"{sha}  {bq.DOCA_LIB}\n")
        self.assertIn(sha, lines[0])

    def test_altered_bytes_are_refused_and_nothing_is_staged(self):
        lib = b"\x7fELF" + b"a" * 64
        with self.assertRaises(SystemExit):
            bq.fetch_lib(FakeBuilder(lib, served=lib[:-1]), "/w/build-doca/" + bq.DOCA_LIB, self.out)
        self.assertFalse((self.out / bq.DOCA_LIB).exists())

    def test_an_absent_library_is_reported_not_staged(self):
        lines = bq.fetch_lib(FakeBuilder(None), "/w/build-doca/" + bq.DOCA_LIB, self.out)
        self.assertIn("absent", lines[0])
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()


class ReproducibleSource(unittest.TestCase):
    """R37 (2): two builds of the same tree give the same upload tar bytes and the same source_tree_sha256."""

    def test_the_tar_and_tree_digest_are_reproducible(self):
        files = bq.upload_files()[:20]
        files = [f for f in files if f.startswith("native/")]
        self.assertTrue(files)
        one, two = bq.make_tar(files), bq.make_tar(list(reversed(files)))
        self.assertEqual(one, two)
        self.assertEqual(bq.tree_sha256(files), bq.tree_sha256(list(reversed(files))))
        with tarfile.open(fileobj=io.BytesIO(one)) as tar:
            members = tar.getmembers()
        self.assertEqual([m.name for m in members], sorted(files))
        self.assertTrue(all(m.mtime == 0 and m.uid == 0 and m.gid == 0 and not m.uname for m in members))
        self.assertTrue(all(not m.pax_headers for m in members))


class NixlInputs(unittest.TestCase):
    """S0.9 task 4: the builder receives exactly the NIXL inputs make-sysroot.sh --with-nixl reads on aarch64, and
    each has an INDEX.md row (the oracle make-sysroot checks it against). The make-sysroot lists are read from the
    script's text, independently of builder_qualify.py."""

    def script_inputs(self):
        text = (HERE / "make-sysroot.sh").read_text()
        block = text[text.index('if [ "$WITH_NIXL" = 1 ]; then'):]
        pypi = re.search(r"^ *PYPI=(\S+)$", block, re.M).group(1)
        wheels = {pypi + "/" + m for m in re.findall(r'\$PYPI/(\S+?\.whl)', block) if "x86_64" not in m}
        subp = set(re.findall(r'"((?:github\.com|wrapdb\.mesonbuild\.com)/\S+) \S+"', block))
        return {"vendor/nvidia/upstream/" + p for p in wheels | subp}

    def test_upload_list_is_the_scripts_input_list(self):
        got = self.script_inputs()
        self.assertEqual(len(got), 12, sorted(got))  # 4 wheels, 6 wrap-file inputs, 2 git snapshots
        self.assertEqual(set(bq.NIXL_VENDOR_FILES), got)
        self.assertTrue(set(bq.NIXL_VENDOR_FILES) <= set(bq.VENDOR_FILES))

    def test_every_input_has_an_index_row(self):
        index = (REPO / "vendor/nvidia/INDEX.md").read_text()
        for rel in bq.NIXL_VENDOR_FILES:
            self.assertIn(f"| `{rel[len('vendor/nvidia/'):]}` |", index, rel)

    def test_a_missing_input_is_seen(self):
        # DENY: dropping one file from the upload list breaks the equality above
        self.assertNotEqual(set(bq.NIXL_VENDOR_FILES[1:]), self.script_inputs())
