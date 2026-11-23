# Independent reference for the SEAM-19 `.nvx` v1 golden fixtures (MASTER_PLAN §9.2.5 F24): tar bytes, JCS, I-JSON,
# DSSE PAE, Ed25519 (RFC 8032 §6 algorithm) and the §3.15 verification steps 2-14, written from
# schemas/formats/artifact-container.v1.md and the SEAM-19 §3.14/§3.15 tables, never from the Rust codec under test.
# Standard library only (zstd from Python 3.14 `compression.zstd`). Run with -I:
#   python3 -I tools/fixture-ref/nvx.py selftest
#   python3 -I tools/fixture-ref/nvx.py generate schemas/formats/fixtures/artifact
#   python3 -I tools/fixture-ref/nvx.py check schemas/formats/fixtures/artifact
# A fixture rewritten together with its codec is rejected unless the SEAM-19 document version changes too (F24): the
# change carries a SEAM-19 changelog fragment. Each expect file's `seam_version` is the SEAM-19 version of the tree, a
# SEAM-01 derived region (schemas/workspace/seam-derived.toml): the stamp PR moves it, and this reference writes the
# catalogue's value, never a literal of its own.
# The fixture keys are derived from public seed strings: they are test data, never trusted outside a `fixture` policy.
import base64, hashlib, json, math, os, re, struct, sys, unicodedata
from compression import zstd
from fractions import Fraction

REFERENCE_VERSION = "15"
# SEAM-19 0.18: steps 3 and 8 check the SEAM-16 0.9 `extension` (schema, V10 cross-field, V12 text); 0.19: step 8 runs
# SEAM-16 0.11 §3.6.1's V8 byte rules first; 0.32 (reference v10): step 5 reads the node's version facts strictly;
# reference v11 (PR/plugin-pack-checks): step 8 runs V9, V10's authority half and V11 too, so a plugin is admitted.
# reference v12 (PR/staging-platform-abi, nv-stx ruling R2; ADMIN §5.2 L196, L200): step 6 reads the inventory of the
# run's ABI basis, the installed host's (the platform file's installed_abis, the default) or the platform release's
# (abis-platform-release.json, a run's "abi_basis": "platform_release").
# reference v13 (PR/mgt-19-exact-wiring, SEAM-17 §3.16.4): V9 admits x-nv-stx-exact-number on a string field and
# x-nv-stx-step on an integer field, checked with exact rational arithmetic (fractions), never float.
# reference v13 (PR/agent-supplied-deps, append-only; landed on main by #1616's line): step 7 with a non-empty
# dependency set. A plugin, a profile pinning that plugin's digest, and the card fixture with that digest installed
# (platform-fixture-dependency.json). Two parallel lines both wrote "v13"; v14 is their union.
# reference v14 (WP-D2-02 slice 7, #1836; SEAM-16 owner nv-stx6's ruling and SEAM-18 owner nv-stx3's conditions,
# 10 November 2026; first written as a parallel v13 and unioned here, then merged with main's v13 dependency cases):
# the optional extension.metrics[]
# {name, kind, help}. Step 3 (the schema): name ^[a-z][a-z0-9_]{0,47}$, kind counter|gauge, at most 64 entries. V10:
# names unique, none starting with nvstx_, and metric.emit requested exactly when metrics is non-empty. V12: help is
# plain text by the errors[].message rule.
# reference v15 (PR/dep-step7-vendor-pins; SEAM-19 §3.28.2 step 7, D35 item 2; design agreed by the SEAM-19 owners
# nv-stx and nv-stx3, XO-approved 12 November 2026; scoped by the owner rulings of nv-stx with the XO, 12 November
# 2026): for a core artifact (artifact_kind core, data-service, kms-service or management-service) on a generic-host
# target, step 7 refuses with DEP_PRIVILEGE_EXCEEDED, before the dependency-presence check, (a) any dependencies[]
# entry whose name is vendor-pinned, whatever its kind, and (c) any shipped file whose base name is vendor-pinned, or
# ELF whose DT_SONAME or DT_NEEDED is vendor-pinned or cannot be read within step 9's bounds. Every other kind passes
# step 7 whatever it carries. The set is derived here from native/nvidia-shim/vendor-pins.toml (less libnuma, libnl-3
# and libnl-route-3) and the shim's CMake target (test tooling reads them; the Rust verifier compiles the set in) and
# the selftest holds it equal to the generated Rust constant.
# v15, the XO's ruling of 12 November 2026 (Captain's standing order of a zero-plugin core; still v15, which this
# unmerged PR introduces): rule (c) covers every file of every dependency a core artifact pins, transitively, whatever
# the dependency's kind or name. Every accepted verification, of every kind and profile, reports "vendor_linked": its
# own files meet rule (c) (a pinned base name, a pinned DT_SONAME/DT_NEEDED, or unreadable ELF names), or one of its
# dependencies[] digests is in the platform's optional "vendor_linked_dependencies" (absent = empty), which the agent
# fills from each dependency's own outcome, an unknown status counting as linked. A generic-host core artifact pinning
# such a digest is DEP_PRIVILEGE_EXCEEDED at step 7, after (a) and before its own files.
# The SEAM-19 version itself is read from the catalogue (seam_version()).
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REL_TYPE = "application/vnd.nv-stx.release-statement.v1+json"
INTOTO_TYPE = "application/vnd.in-toto+json"
LAYOUT, MANIFEST, DIGEST = "DEP_ARTIFACT_LAYOUT_INVALID", "DEP_MANIFEST_UNKNOWN_REQUIRED", "DEP_ARTIFACT_DIGEST_MISMATCH"
MAX_MANIFEST, MAX_ENVELOPE, MAX_SIGS, MAX_FILES, MAX_TOTAL = 1 << 20, 64 << 10, 16, 4096, 2 << 30
MAX_RECORD = 64 << 10  # a build-record file listed in build.records (container spec §5)
# SEAM-19 0.9 (CT-DEP-48, INV-DEP-10): the bounded ELF facts step 9 reads, the same bounds as the Rust verifier's
# streaming capture (crates/nv-stx-package/src/elf.rs): a 256 KiB prefix plus PT_DYNAMIC (at most 64 KiB)
ELF_PREFIX, DYN_MAX = 256 << 10, 64 << 10
INTERP_OK = b"/lib/ld-linux-aarch64.so.1"
INTERPRETER_RUNTIMES = (b"libpython", b"libperl", b"libruby", b"libnode", b"liblua", b"libtcl", b"libjvm")
# SEAM-19 0.16 §3.28.1/§3.28.2: the closed triple list, and per triple the ELF e_machine (step 5), the one PT_INTERP
# loader (step 9), the architecture's name in refusals and the generic-host host class
TRIPLES = {"aarch64-unknown-linux-gnu": (183, INTERP_OK, "aarch64", "AArch64", "generic-aarch64-nvme"),
           "x86_64-unknown-linux-gnu": (62, b"/lib64/ld-linux-x86-64.so.2", "x86-64", "x86-64", "generic-x86_64-nvme")}
ALLOWED_PAIRS = {("bluefield", "aarch64-unknown-linux-gnu"), ("generic-host", "aarch64-unknown-linux-gnu"),
                 ("generic-host", "x86_64-unknown-linux-gnu")}


def elf_capture(b, triple):
    """(why step 9 refuses this ELF entrypoint or None, its DT_NEEDED names or None). Only b[:ELF_PREFIX] and
    PT_DYNAMIC's bytes are read. v9 (SEAM-16 0.11 §3.6.1): the names are returned only when the program headers and
    the dynamic section were read completely; a structural failure gives none (V8 then passes, step 9 refuses), while a
    loader or interpreter-runtime refusal keeps them. The step-9 verdict and its order are v8's."""
    p = b[:ELF_PREFIX]
    u = lambda d, o, n: int.from_bytes(d[o:o + n], "little") if o + n <= len(d) else None  # noqa: E731
    phoff, phentsize, phnum = u(p, 0x20, 8), u(p, 0x36, 2), u(p, 0x38, 2)
    if phoff is None or phentsize is None or phnum is None: return "program headers outside the bounded prefix", None
    if phnum == 0: return None, []
    if phentsize != 56: return "program header size is not 56", None
    if phoff + phnum * 56 > len(p): return "program headers outside the bounded prefix", None
    loads, dyn, interp = [], None, None
    for i in range(phnum):
        h = phoff + i * 56
        kind, off, vaddr, filesz = u(p, h, 4), u(p, h + 8, 8), u(p, h + 16, 8), u(p, h + 32, 8)
        if kind == 1: loads.append((off, vaddr, filesz))
        elif kind == 2:
            if dyn is not None: return "more than one PT_DYNAMIC", None
            dyn = (off, filesz)
        elif kind == 3:
            if interp is not None: return "more than one PT_INTERP", None
            interp = (off, filesz)
    loader = None  # the PT_INTERP refusal, reported before any dynamic-section one (the v8 order)
    if interp is not None:
        off, n = interp
        path = p[off:off + n]
        if off + n > len(p): loader = "PT_INTERP outside the bounded prefix"
        elif not path or path[-1] != 0: loader = "PT_INTERP is not a terminated path"
        elif triple not in TRIPLES: loader = "PT_INTERP cannot be checked: the target triple is not supported"
        elif path[:-1] != TRIPLES[triple][1]:
            loader = f"PT_INTERP names a loader other than the {TRIPLES[triple][2]} glibc loader"
    if dyn is None: return loader, []
    off, n = dyn
    if n > DYN_MAX: return loader or "PT_DYNAMIC is larger than 64 KiB", None
    if off + n > len(b): return loader or "PT_DYNAMIC runs past the end of the file", None
    d = b[off:off + n]
    strtab = strsz = None
    needed, terminated = [], False
    for i in range(0, len(d) - len(d) % 16, 16):
        tag, val = u(d, i, 8), u(d, i + 8, 8)
        if tag == 0: terminated = True; break
        if tag == 1: needed.append(val)
        elif tag == 5: strtab = val
        elif tag == 10: strsz = val
    if not terminated: return loader or "PT_DYNAMIC has no DT_NULL", None
    if not needed: return loader, []
    if strtab is None or strsz is None: return loader or "DT_NEEDED without DT_STRTAB and DT_STRSZ", None
    table_off = next((lo + (strtab - va) for (lo, va, sz) in loads if va <= strtab < va + sz), None)
    if table_off is None: return loader or "DT_STRTAB is not inside a PT_LOAD", None
    if table_off + strsz > len(p): return loader or "the dynamic string table lies outside the bounded prefix", None
    table = p[table_off:table_off + strsz]
    runtime_msg = "the entrypoint links an interpreter runtime (DT_NEEDED)"
    names = []
    for at in needed:  # v8 order: a runtime name before a malformed one is the runtime refusal
        seen_runtime = any(n.startswith(INTERPRETER_RUNTIMES) for n in names)
        if at >= len(table):
            return loader or (runtime_msg if seen_runtime else "a DT_NEEDED offset lies outside the string table"), None
        end = table.find(b"\0", at)
        if end < 0: return loader or (runtime_msg if seen_runtime else "a DT_NEEDED name is not terminated"), None
        names.append(table[at:end])
    runtime = any(n.startswith(INTERPRETER_RUNTIMES) for n in names)
    return loader or (runtime_msg if runtime else None), names


DT_VERNEED, DT_VERNEEDNUM, VERNEED_MAX, VERNAUX_MAX = 0x6FFFFFFE, 0x6FFFFFFF, 64, 1024


def glibc_need(b):
    """(why step 5 refuses, the highest GLIBC_x.y version b's DT_VERNEED table names or None). SEAM-19 step 5, WP-D0-02
    (XO ruling, 7 November 2026). Only an ELF whose program headers and dynamic section read cleanly is inspected;
    any other structure is step 9's to refuse, so this returns (None, None) for it. The table and its names must lie
    in b[:ELF_PREFIX]. Names other than GLIBC_<release version> (GLIBC_PRIVATE, GCC_3.0) are ignored."""
    p = b[:ELF_PREFIX]
    u = lambda d, o, n: int.from_bytes(d[o:o + n], "little") if o + n <= len(d) else None  # noqa: E731
    phoff, phentsize, phnum = u(p, 0x20, 8), u(p, 0x36, 2), u(p, 0x38, 2)
    if phoff is None or phentsize is None or phnum is None or phnum == 0 or phentsize != 56 \
            or phoff + phnum * 56 > len(p):
        return None, None
    loads, dyn = [], None
    for i in range(phnum):
        h = phoff + i * 56
        kind, off, vaddr, filesz = u(p, h, 4), u(p, h + 8, 8), u(p, h + 16, 8), u(p, h + 32, 8)
        if kind == 1: loads.append((off, vaddr, filesz))
        elif kind == 2:
            if dyn is not None: return None, None
            dyn = (off, filesz)
        elif kind == 3 and any(u(p, phoff + j * 56, 4) == 3 for j in range(i)): return None, None
    if dyn is None or dyn[1] > DYN_MAX or dyn[0] + dyn[1] > len(b): return None, None
    d = b[dyn[0]:dyn[0] + dyn[1]]
    tags, terminated = {}, False
    for i in range(0, len(d) - len(d) % 16, 16):
        tag, val = u(d, i, 8), u(d, i + 8, 8)
        if tag == 0: terminated = True; break
        if tag in (5, 10, DT_VERNEED, DT_VERNEEDNUM): tags[tag] = val
    if not terminated or DT_VERNEED not in tags: return None, None
    num = tags.get(DT_VERNEEDNUM, 0)
    if num == 0: return "DT_VERNEED without DT_VERNEEDNUM", None
    if num > VERNEED_MAX: return "too many version-needs entries", None
    if 5 not in tags or 10 not in tags: return "DT_VERNEED without DT_STRTAB and DT_STRSZ", None
    to_off = lambda va: next((lo + (va - lva) for (lo, lva, sz) in loads if lva <= va < lva + sz), None)  # noqa: E731
    t_off = to_off(tags[5])
    if t_off is None or t_off + tags[10] > len(p): return "the dynamic string table lies outside the bounded prefix", None
    table = p[t_off:t_off + tags[10]]
    at = to_off(tags[DT_VERNEED])
    if at is None: return "DT_VERNEED is not inside a PT_LOAD", None
    outside = "the version-needs table lies outside the bounded prefix"
    best, aux_total = None, 0
    for i in range(num):
        ver, cnt, aux, nxt = u(p, at, 2), u(p, at + 2, 2), u(p, at + 8, 4), u(p, at + 12, 4)
        if None in (ver, cnt, aux, nxt): return outside, None
        if ver != 1: return "a version-needs entry is not version 1", None
        a = at + aux
        for j in range(cnt):
            aux_total += 1
            if aux_total > VERNAUX_MAX: return "too many version-needs entries", None
            name_at, anext = u(p, a + 8, 4), u(p, a + 12, 4)
            if name_at is None or anext is None: return outside, None
            if name_at >= len(table): return "a version name lies outside the string table", None
            end = table.find(b"\0", name_at)
            if end < 0: return "a version name is not terminated", None
            name = table[name_at:end]
            v = release_version(name[6:].decode("latin-1"), 3) if name.startswith(b"GLIBC_") else None
            if v is not None and (best is None or not version_le(v, best)): best = v
            if j < cnt - 1:
                if anext == 0: return "a version-needs aux chain ends early", None
                a += anext
        if i < num - 1:
            if nxt == 0: return "the version-needs chain ends early", None
            at += nxt
    return None, best


def elf_dynamic_refusal(b, triple):
    """None, or why step 9 refuses this ELF entrypoint (an interpreter runtime, a foreign loader, a malformed or
    unseeable dynamic section)."""
    return elf_capture(b, triple)[0]


# ---------------------------------------------------------------- v15: SEAM-19 §3.28.2 step 7, the vendor pins
VENDOR_PINS_TOML = "native/nvidia-shim/vendor-pins.toml"
SHIM_CMAKE = "native/nvidia-shim/CMakeLists.txt"
VENDOR_PINS_RS = "crates/nv-stx-package/src/generated/vendor_pins.rs"
# general Linux libraries pinned only as transitive dependencies of the card build, not the RDMA/cuObject/DOCA stack
# that SEAM-19 D35.1 bars from generic-host artifacts (owner ruling nv-stx, 12 Nov 2026); every other pin joins the set
VENDOR_PINS_EXCLUDED = ("libnuma", "libnl-3", "libnl-route-3")
_VENDOR_PINS = []


def vendor_pins():
    """The vendor-pins name set, written from the step-7 design: for every [profile.*.libs] entry of every profile but
    the VENDOR_PINS_EXCLUDED keys, its key, the key with `_` as `-` (manifest and dependency names are
    ^[a-z0-9-]{1,64}$), its soname and its file; the same four forms of the shim's CMake target (lib<OUTPUT_NAME>,
    .so.<SOVERSION>, .so.<VERSION>)."""
    if _VENDOR_PINS: return _VENDOR_PINS[0]
    import tomllib
    with open(os.path.join(ROOT, VENDOR_PINS_TOML), "rb") as f:
        pins = tomllib.load(f)
    forms = lambda key, so, fn: {key, key.replace("_", "-"), so, fn}  # noqa: E731
    out = set()
    for prof in pins["profile"].values():
        for key, lib in prof.get("libs", {}).items():
            if key not in VENDOR_PINS_EXCLUDED: out |= forms(key, lib["soname"], lib["file"])
    with open(os.path.join(ROOT, SHIM_CMAKE), encoding="utf-8") as f:
        mt = re.search(r"set_target_properties\(\s*nvstx_nvidia_shim\s+PROPERTIES\s+OUTPUT_NAME\s+([A-Za-z0-9_]+)\s+"
                       r"VERSION\s+([0-9.]+)\s+SOVERSION\s+([0-9]+)\b", f.read())
    if not out or mt is None: raise SystemExit("nvx.py: the vendor pins or the shim's CMake target cannot be read")
    lib = "lib" + mt.group(1)
    out |= forms(lib, f"{lib}.so.{mt.group(3)}", f"{lib}.so.{mt.group(2)}")
    _VENDOR_PINS.append(frozenset(out))
    return _VENDOR_PINS[0]


def pinned(name):
    """`name` (str or bytes) exactly as a vendor-pins name, else None."""
    if isinstance(name, bytes):
        try: name = name.decode("utf-8")
        except UnicodeDecodeError: return None
    return name if name in vendor_pins() else None


def cdylib_library(m, r, rec, decoded):
    """The bytes of the one library a cdylib native-dependency ships, which its one build record binds (the SEAM-19
    owner's ruling (A), nv-stx, 23 Nov 2026; nv-stx-package `verify::cdylib_library`): the record is the only one and
    names the artifact; the payload holds exactly one ELF, lib/*.so, an ELF64 LE ET_DYN of the manifest triple's
    machine, with no entrypoint, executable or bin/ entry; the record was built for the manifest's triple."""
    if len(m["build"]["records"]) != 1 or r["entrypoint"] != m["name"]:
        raise Reject(DIGEST, 4, f"{r['path']}: a native-dependency carries exactly one build record, naming the artifact {m['name']}")
    if m.get("entrypoints"):
        raise Reject(DIGEST, 4, "a cdylib native-dependency has no entrypoint (SEAM-19 INV-DEP-36)")
    for f in m["files"]:
        if f["mode"] == "0555" or f["path"].startswith("bin/"):
            raise Reject(DIGEST, 4, f"{f['path']}: a cdylib native-dependency ships no executable and nothing under bin/")
    elves = [f for f in m["files"] if decoded[f["path"]][1][:4] == b"\x7fELF"]
    if len(elves) != 1:
        raise Reject(DIGEST, 4, f"a cdylib native-dependency ships exactly one ELF file, not {len(elves)}")
    lib = elves[0]["path"]
    if not (lib.startswith("lib/") and lib.endswith(".so")):
        raise Reject(DIGEST, 4, f"{lib}: the library of a cdylib native-dependency is lib/*.so")
    t = m["target"]["triple"]
    if t not in TRIPLES:
        raise Reject("DEP_TARGET_MISMATCH", 4, f"target triple {t} is not a known triple")
    b = decoded[lib][1] + bytes(20)
    ident = (b[4], b[5], int.from_bytes(b[16:18], "little"), int.from_bytes(b[18:20], "little"))
    if ident != (2, 1, 3, TRIPLES[t][0]):
        raise Reject("DEP_TARGET_MISMATCH", 4, f"{lib} is not an {TRIPLES[t][2]} ELF64 LE shared object (ET_DYN)")
    if rec["target"] != t:
        raise Reject("DEP_TARGET_MISMATCH", 4, f"{r['path']}: built for {rec['target']}, not the manifest's {t}")
    return decoded[lib][1]


def elf_pinned_link(b):
    """(why the names cannot be read or None, the first pinned DT_SONAME/DT_NEEDED in dynamic-section order or None)
    for any shipped ELF file of a generic-host artifact, within step 9's bounds: b[:ELF_PREFIX] for the headers and the
    string table, PT_DYNAMIC (at most 64 KiB) anywhere in the file. Not ELF64 LE, or any unreadable structure up to the
    first pinned name, is a reason (fail closed)."""
    p = b[:ELF_PREFIX]
    u = lambda d, o, n: int.from_bytes(d[o:o + n], "little") if o + n <= len(d) else None  # noqa: E731
    if len(p) < 6 or p[4] != 2 or p[5] != 1: return "not an ELF64 little-endian file", None
    phoff, phentsize, phnum = u(p, 0x20, 8), u(p, 0x36, 2), u(p, 0x38, 2)
    if phoff is None or phentsize is None or phnum is None: return "program headers outside the bounded prefix", None
    if phnum == 0: return None, None
    if phentsize != 56: return "program header size is not 56", None
    if phoff + phnum * 56 > len(p): return "program headers outside the bounded prefix", None
    loads, dyn, interp = [], None, None
    for i in range(phnum):
        h = phoff + i * 56
        kind, off, vaddr, filesz = u(p, h, 4), u(p, h + 8, 8), u(p, h + 16, 8), u(p, h + 32, 8)
        if kind == 1: loads.append((off, vaddr, filesz))
        elif kind == 2:
            if dyn is not None: return "more than one PT_DYNAMIC", None
            dyn = (off, filesz)
        elif kind == 3:
            if interp is not None: return "more than one PT_INTERP", None
            interp = (off, filesz)
    if dyn is None: return None, None
    off, n = dyn
    if n > DYN_MAX: return "PT_DYNAMIC is larger than 64 KiB", None
    if off + n > len(b): return "PT_DYNAMIC runs past the end of the file", None
    d = b[off:off + n]
    strtab = strsz = None
    names, terminated = [], False
    for i in range(0, len(d) - len(d) % 16, 16):
        tag, val = u(d, i, 8), u(d, i + 8, 8)
        if tag == 0: terminated = True; break
        if tag in (1, 14): names.append(val)  # DT_NEEDED, DT_SONAME
        elif tag == 5: strtab = val
        elif tag == 10: strsz = val
    if not terminated: return "PT_DYNAMIC has no DT_NULL", None
    if not names: return None, None
    if strtab is None or strsz is None: return "DT_SONAME or DT_NEEDED without DT_STRTAB and DT_STRSZ", None
    table_off = next((lo + (strtab - va) for (lo, va, sz) in loads if va <= strtab < va + sz), None)
    if table_off is None: return "DT_STRTAB is not inside a PT_LOAD", None
    if table_off + strsz > len(p): return "the dynamic string table lies outside the bounded prefix", None
    table = p[table_off:table_off + strsz]
    for at in names:
        if at > len(table): return "a DT_SONAME or DT_NEEDED offset lies outside the string table", None
        end = table.find(b"\0", at)
        if end < 0: return "a DT_SONAME or DT_NEEDED name is not terminated", None
        hit = pinned(table[at:end])
        if hit: return None, hit
    return None, None


# the core kinds step 7's vendor-pins rule covers on a generic-host target (owner ruling nv-stx with the XO, 12 Nov
# 2026: the zero-plugin core carries no vendor code; plugins and providers, generic EFA/libfabric included, may)
CORE_KINDS = ("core", "data-service", "kms-service", "management-service")


def file_vendor_link(path, data):
    """Rule (c) for one shipped file: None when clean, else (what, name or reason): "named" for a pinned base name,
    "unreadable" for an ELF whose names cannot be read (fail closed), "links" for a pinned DT_SONAME/DT_NEEDED."""
    hit = pinned(path.rsplit("/", 1)[-1])
    if hit: return "named", hit
    if data[:4] != b"\x7fELF": return None
    why, hit = elf_pinned_link(data)
    if why: return "unreadable", why
    if hit: return "links", hit
    return None


def linked_dependencies(pf):
    """v15: the platform's vendor-linked dependency digests (optional; absent is none)."""
    return pf.get("vendor_linked_dependencies", [])


def vendor_linked(m, decoded, pf):
    """v15: what every accepted verification reports, of every kind and profile: a file meets rule (c), or a
    dependencies[] digest is in the platform's vendor-linked set (transitive through each dependency's own outcome)."""
    return (any(file_vendor_link(f["path"], decoded[f["path"]][1]) for f in m["files"])
            or any(d["artifact_digest"] in linked_dependencies(pf) for d in m["dependencies"]))


def generic_vendor_pins(m, decoded, pf):
    """None, or why step 7 refuses a generic-host core artifact (v15; the caller selects by kind and target): (a) any
    dependencies[] entry with a pinned name, whatever its kind; then rule (c) through the dependencies: any
    dependencies[] digest in the platform's vendor-linked set, whatever its kind or name; then per file in files[]
    order (c) a pinned base name, then, for an ELF, names that cannot be read or a pinned DT_SONAME/DT_NEEDED."""
    for d in m["dependencies"]:
        hit = pinned(d["name"])
        if hit: return f"dependency {d['name']} ({d['artifact_kind']}) is vendor-pinned (SEAM-10), not allowed on a generic-host core artifact"
    for d in m["dependencies"]:
        if d["artifact_digest"] in linked_dependencies(pf):
            return (f"dependency {d['name']} ({d['artifact_kind']}) carries or links vendor-pinned code (SEAM-10), "
                    f"itself or through its own dependencies, or its status is unknown; not allowed on a generic-host core artifact")
    for f in m["files"]:
        r = file_vendor_link(f["path"], decoded[f["path"]][1])
        if r is None: continue
        what, x = r
        if what == "named": return f"{f['path']} ships vendor-pinned {x} (SEAM-10), not allowed on a generic-host core artifact"
        if what == "unreadable": return f"{f['path']}: its DT_SONAME and DT_NEEDED names cannot be checked against the vendor pins: {x}"
        return f"{f['path']} links vendor-pinned {x} (DT_SONAME or DT_NEEDED; SEAM-10), not allowed on a generic-host core artifact"
    return None


# ---------------------------------------------------------------- SEAM-16 0.11 §3.6.1 V8 byte rules (step 8, first)
V8_CXX_RUNTIMES = (b"libstdc++.so", b"libc++.so", b"libc++abi.so")
V8_BASE = {b"libc.so.6", b"libm.so.6", b"libgcc_s.so.1", b"libpthread.so.0", b"libdl.so.2", b"librt.so.1", b"libutil.so.1"}


def v8_applies(m):
    """V8 covers every plugin, and a provider unless every declared hosting mode is static-linked or c-abi-module (a
    provider without an extension object, or without modes, is covered: fail closed)."""
    if m["artifact_kind"] == "plugin": return True
    if m["artifact_kind"] != "provider": return False
    ext = m.get("extension")
    modes = ext.get("hosting", {}).get("modes") if isinstance(ext, dict) and isinstance(ext.get("hosting"), dict) else None
    return not (isinstance(modes, list) and modes and all(x in ("static-linked", "c-abi-module") for x in modes))


def v8_byte_rules(m, decoded):
    """None, or why SEAM-16 0.11 §3.6.1 V8 refuses, as `subcode: detail`. Per entrypoint in entrypoints[] order: (a)
    the build-record binding, (b) a C++ runtime in DT_NEEDED, (c) any other DT_NEEDED outside the base set; then (d)
    each file outside bin/ and lib/ in files[] order. Sonames match exactly, as bytes; no extension = none declared."""
    ext = m.get("extension") if isinstance(m.get("extension"), dict) else {}
    deps = ext.get("native_dependencies") if isinstance(ext.get("native_dependencies"), list) else []
    declared = {d["soname"].encode() for d in deps if isinstance(d, dict) and isinstance(d.get("soname"), str)}
    triple = m["target"]["triple"]
    base = set(V8_BASE)
    if triple in TRIPLES: base.add(TRIPLES[triple][1].rsplit(b"/", 1)[-1])
    bound = {r.get("entrypoint") for r in m["build"]["records"]}
    for e in m["entrypoints"]:
        if e["name"] not in bound:
            return f"foreign_language_worker: entrypoint {e['name']} has no build record (not first-party Rust)"
        data = decoded[e["path"]][1]
        names = elf_capture(data, triple)[1] if data[:4] == b"\x7fELF" else None
        for n in names or []:
            if n.startswith(V8_CXX_RUNTIMES) and n not in declared:
                return f"foreign_language_worker: {e['path']} needs the C++ runtime {n.decode(errors='replace')}"
        for n in names or []:
            if n not in base and n not in declared:
                return f"undeclared_native_dependency: {e['path']} needs {n.decode(errors='replace')}"
    for f in m["files"]:
        if f["path"].startswith(("bin/", "lib/")): continue
        head = decoded[f["path"]][1][:4]
        if head.startswith(b"\x7fELF") or head.startswith(b"#!"):
            return f"foreign_language_worker: {f['path']} is an ELF or a script outside bin/ and lib/"
    return None
NOW = 1793491200  # 2026-11-01T00:00:00Z
FIXTURE_REPO = "https://nv-stx.invalid/fixture/source.git"
FIXTURE_BUILDER = "fixture-builder"
# step 11 build types (SEAM-19 owner ruling R37, 16 November 2026): native-cmake/v1 only for a native-dependency
BUILD_TYPE_XTASK_DIST = "https://nv-stx.invalid/build/xtask-dist/v1"
BUILD_TYPE_NATIVE_CMAKE = "https://nv-stx.invalid/build/native-cmake/v1"


# ---------------------------------------------------------------- SEAM-16 V10 and V12 (step 8, plugin/provider)
# Written from SEAM-16 0.5 §3.4.2 (the `extension` table, the `privileges` projection, the class table) and §3.6 (V10,
# V12 rows), and SEAM-20 §3.10 and §3.24, never from nv-stx-package's extension.rs (the code under test).
EXT_CLASS_TABLE = {  # SEAM-16 §3.4.2 "`extension.class` and the core classification"
    ("bucket-plugin", None): ("plugin", "processing-worker"),
    ("product-service", "general"): ("provider", "product-service-provider"),
    ("product-service", "management-handler"): ("provider", "product-service-provider"),
    ("product-service", "authentication-provider"): ("provider", "auth-provider"),
    ("product-service", "integration-adapter"): ("provider", "integration-adapter"),
    ("data-path-provider", None): ("provider", "data-path-provider"),
}
PLUGIN_ERROR_KINDS = ("invalid_argument", "validation_failed", "limit_exceeded", "not_found", "state_conflict",
                      "dependency_unavailable", "overloaded", "deadline_exceeded", "internal")  # SEAM-20 §3.24
RETRY_CLASSES = ("no", "after_change", "backoff", "reselect", "refresh", "reconcile", "client_restart")  # SEAM-20 §3.10
ERROR_CODE_RE = re.compile(r"[a-z][a-z0-9_.-]{1,63}")  # SEAM-16 §3.4.2 `errors[]` (matched whole: fullmatch)


class Malformed(Exception):
    """A V10 projection source that is not the §3.4.2 shape (the projection cannot be computed)."""


def _names(ext, field, key):
    """The string `key` of each object in the array `ext[field]`; an absent array projects to [] (§3.4.2)."""
    if field not in ext: return []
    arr = ext[field]
    if not isinstance(arr, list): raise Malformed(f"extension.{field}: malformed")
    out = []
    for e in arr:
        if not isinstance(e, dict) or not isinstance(e.get(key), str): raise Malformed(f"extension.{field}: malformed")
        out.append(e[key])
    return out


def privileges_projection(ext):
    """SEAM-16 0.4 §3.4.2: `privileges` computed from `extension`, lists canonical (code-point order, no duplicates)."""
    caps = _names(ext, "capabilities", "name")
    inv = ext.get("unsafe_inventory")
    # an absent inventory, or one without a boolean forbid_unsafe, is refused, never read as "no exception"
    if not isinstance(inv, dict) or not isinstance(inv.get("forbid_unsafe"), bool):
        raise Malformed("extension.unsafe_inventory: malformed")
    # SEAM-16 OD-EXT-30 (open; recommended (b) refuses duplicates at V10): interim, set() folds duplicate entries, as
    # the Rust verifier's extension::canonical does
    canon = lambda xs: sorted(set(xs))  # noqa: E731  (Python str order is code-point order)
    return {"class": ext.get("class"), "capabilities": canon(caps),
            "egress_profiles": canon(_names(ext, "egress", "destination_profile")),
            "native_operations": canon(c[len("native.op:"):] for c in caps if c.startswith("native.op:")),
            "unsafe_exception": not inv["forbid_unsafe"]}


def v10_consistency(m):
    """None, or why SEAM-16 §3.6 V10's consistency half refuses (subcode `manifest_inconsistent`).

    Shape checks here (an unknown class or product_service_kind) and in v12_errors (a non-array `errors`, entries with
    extra keys) become SEAM-19 step-3 schema failures once `ext-package-manifest.v1.schema.json` exists (SEAM-19 §3.15
    row 3); no golden pins those cases yet, so add them when the schema lands."""
    ext = m.get("extension")
    if not isinstance(ext, dict): return "a plugin or provider artifact has no extension object"
    cls, psk = ext.get("class"), ext.get("product_service_kind")
    if cls not in ("bucket-plugin", "product-service", "data-path-provider"): return "extension.class: unknown"
    if (cls == "product-service") != ("product_service_kind" in ext): return "product_service_kind: required exactly for product-service"
    want = EXT_CLASS_TABLE.get((cls, psk)) if psk is None or isinstance(psk, str) else None
    if want is None: return "product_service_kind: unknown"
    if (m["artifact_kind"], m["execution_class"]) != want: return "extension.class does not match artifact_kind/execution_class"
    try:
        proj = privileges_projection(ext)
    except Malformed as e:
        return str(e)
    # compared as canonical JSON bytes: Python's True == 1 must not make `unsafe_exception: 1` equal to `true`
    if not isinstance(m.get("privileges"), dict) or jcs(m["privileges"]) != jcs(proj):
        return "privileges is not the canonical projection of extension (§3.4.2)"
    return None


def plain_text(s):
    """SEAM-16 0.5 §3.4.2/§3.6 V12: at most 256 UTF-8 bytes, no Unicode Cc or Cf character, no `{` or `}`."""
    return len(s.encode()) <= 256 and not any(unicodedata.category(c) in ("Cc", "Cf") or c in "{}" for c in s)


def v12_errors(ext):
    """None, or why SEAM-16 §3.6 V12 refuses the declared `errors[]` (subcode `error_declaration_invalid`)."""
    if "errors" not in ext: return None
    errs = ext["errors"]
    if not isinstance(errs, list): return "errors: not an array"
    seen = set()
    for i, e in enumerate(errs):
        if not isinstance(e, dict) or set(e) != {"code", "kind", "retry", "message"} \
                or not all(isinstance(v, str) for v in e.values()):
            return f"errors[{i}]: not a {{code, kind, retry, message}} object of strings"
        if not ERROR_CODE_RE.fullmatch(e["code"]): return f"errors[{i}].code: syntax"
        if e["code"] in seen: return f"errors[{i}].code: duplicate"
        seen.add(e["code"])
        if e["kind"] not in PLUGIN_ERROR_KINDS: return f"errors[{i}].kind: not a plugin kind"
        if e["retry"] not in RETRY_CLASSES: return f"errors[{i}].retry: not a retry class"
        if not plain_text(e["message"]): return f"errors[{i}].message: not plain text of at most 256 bytes"
    return None


def _catalogue_hook(name):
    return next((h for h in HOOK_CATALOGUE["hooks"] if h["name"] == name), None)


def v10_cross_field(ext):
    """None, or why SEAM-16 0.9 §3.6 V10's cross-field rules refuse (subcode `manifest_inconsistent`). The extension
    already passed the step-3 schema, so every key and type here is the schema's; this checks only what spans fields
    (§3.2 class x hosting, §3.4.2 rows, §3.9.1 catalogue, §3.10.4 failure policies)."""
    cls = ext["class"]
    bucket = cls == "bucket-plugin"
    if (cls == "product-service") != ("product_service_kind" in ext):
        return "product_service_kind: present exactly for product-service"
    if bucket != ("worker_resources" in ext):
        return "worker_resources: present exactly for bucket-plugin"
    modes = set(ext["hosting"]["modes"])
    worker_modes = {"sandboxed-worker", "remote-worker"}
    if bucket and not modes <= worker_modes:
        return "hosting.modes: a bucket-plugin is hosted only as sandboxed-worker or remote-worker"
    if not bucket and modes & worker_modes:
        return "hosting.modes: only a bucket-plugin is hosted as a worker"
    if ("service" in ext["hosting"]) != bool(modes & {"static-linked", "c-abi-module"}):
        return "hosting.service: present exactly when static-linked or c-abi-module is listed"
    # v13 (WP-D2-02 slice 7): the declared metrics are the approved set; every class, since the capability decides
    metric_names = [m["name"] for m in ext.get("metrics", [])]
    for i, n in enumerate(metric_names):
        if n in metric_names[:i]: return f"metrics: {n} declared twice"
        if n.startswith("nvstx_"): return f"metrics: {n} takes the reserved prefix nvstx_"
    wants_emit = any(c["name"] == "metric.emit" for c in ext["capabilities"])
    if wants_emit != bool(metric_names):
        return "metrics: declared exactly when the capability metric.emit is requested"
    if not bucket:
        for f in ("hooks", "bundles", "processing_profiles"):
            if ext[f]: return f"{f}: only a bucket-plugin declares them"
        return None
    if not ext["processing_profiles"]: return "processing_profiles: a bucket-plugin needs at least one"
    if ext["provides"]: return "provides: a bucket-plugin provides no contract family"
    declared = {}
    for d in ext["hooks"]:
        if d["hook"] in declared: return f"hooks: {d['hook']} declared twice"
        h = _catalogue_hook(d["hook"])
        if h is None or not h["subscribable"]: return f"hooks: {d['hook']} is not a subscribable catalogue hook"
        hook_class = next((mc["class"] for mc in h["modes"] if mc["mode"] == d["mode"]), None)
        if hook_class is None: return f"hooks: {d['hook']} is not offered in mode {d['mode']}"
        sets = HOOK_CATALOGUE["classes"][hook_class]
        allowed = sets.get("required") if d["required"] else sets["optional"]
        if allowed is None: return f"hooks: {d['hook']} in mode {d['mode']} ({hook_class}) cannot be required"
        declared[d["hook"]] = (d, allowed["allowed"])
    bundle_ids = [b["id"] for b in ext["bundles"]]
    if len(set(bundle_ids)) != len(bundle_ids): return "bundles: an id is defined twice"
    for d, _ in declared.values():
        if d["bundle"] not in bundle_ids: return f"hooks: {d['hook']} names undefined bundle {d['bundle']}"
    for b in ext["bundles"]:
        members = {d["hook"] for d, _ in declared.values() if d["bundle"] == b["id"]}
        if set(b["hooks"]) != members or len(b["hooks"]) != len(set(b["hooks"])):
            return f"bundles: {b['id']}.hooks is not exactly the declarations naming it"
    modes_by_hook = {}
    for f in ext["failure_modes"]:
        if f["hook"] in modes_by_hook: return f"failure_modes: {f['hook']} listed twice"
        if f["hook"] not in declared: return f"failure_modes: {f['hook']} is not a declared hook"
        modes_by_hook[f["hook"]] = f
    for name, (d, allowed) in declared.items():
        f = modes_by_hook.get(name)
        if f is None: return f"failure_modes: no entry for declared hook {name}"
        for k in ("on_timeout", "on_error", "on_crash"):
            if f[k] not in allowed:
                return f"failure_modes: {name}.{k} {f[k]} is outside the allowed set for a " \
                       f"{'required' if d['required'] else 'optional'} declaration"
    return None


def v12_declared_text(ext):
    """None, or why SEAM-16 0.9 §3.6 V12's author-text rule refuses (subcode `declared_text_invalid`):
    `capabilities[].reason` at most 256 UTF-8 bytes with no Cc or Cf character; `upgrade_guidance` at most 4096
    bytes with no Cf and no Cc except LF."""
    for i, c in enumerate(ext.get("capabilities", [])):
        r = c["reason"]
        if len(r.encode()) > 256 or any(unicodedata.category(ch) in ("Cc", "Cf") for ch in r):
            return f"capabilities[{i}].reason: not plain text of at most 256 bytes"
    g = ext.get("upgrade_guidance")
    if g is not None and (len(g.encode()) > 4096 or any(
            unicodedata.category(ch) == "Cf" or (unicodedata.category(ch) == "Cc" and ch != "\n") for ch in g)):
        return "upgrade_guidance: not plain text (LF allowed) of at most 4096 bytes"
    for i, m in enumerate(ext.get("metrics", [])):  # v13: the errors[].message rule
        if not plain_text(m["help"]): return f"metrics[{i}].help: not plain text of at most 256 bytes"
    return None


# ---------------------------------------------------------------- SEAM-16 V9 (step 8, plugin/provider; reference v11,
# exact numbers v13)
# The packed ReleaseDescriptor (SEAM-17 §3.16.2) against the accepted subset the SEAM-17 owner ruled for admission
# (7 November 2026), written from that ruling and SEAM-17 §3.16.2/§3.16.8, never from nv_stx_mgmt_api::pcfg (the code
# under test). Subcodes (SEAM-16 §3.6 V9): `descriptor_invalid` and `schema_digest_mismatch`. SEAM-19 §3.14 `config`:
# `schema_sha256` is the packed descriptor's `schema_digest` as bare hex; SEAM-17 §3.16.2: that digest is SHA-256 over
# JCS(`scopes`). The lint runs completely before either digest comparison.
DESC_MAX_BYTES = 256 * 1024          # SEAM-17 §3.16.8 descriptor size
DESC_MAX_DEPTH = 16                  # §3.16.8 schema nesting depth (a scope's root node is level 1)
DESC_MAX_NODES = 512                 # §3.16.8 fields per descriptor bounds the schema nodes
DESC_MAX_STRING = 65536              # §3.16.8 string maxLength ceiling
DESC_MAX_ITEMS = 4096                # §3.16.8 array maxItems ceiling
DESC_MAX_ENUM = 64
DESC_MAX_TEXT = 1024
DESC_DIALECT = "https://json-schema.org/draft/2020-12/schema"
CONFIG_SCOPES = ("system", "tenant_installation", "namespace_provider", "bucket_binding")  # §3.16.2 ConfigScope order
DESC_KEYS = {"descriptor_version", "schema_version", "schema_digest", "package_id", "required_features", "scopes",
             "fields", "callbacks", "configless"}
PROP_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
# the invisible format characters a title or description may not carry, as an explicit list (no Unicode tables)
INVISIBLE = [(0x00AD, 0x00AD), (0x061C, 0x061C), (0x180E, 0x180E), (0x200B, 0x200F), (0x202A, 0x202E),
             (0x2060, 0x2064), (0x2066, 0x206F), (0xFEFF, 0xFEFF)]


class DescInvalid(Exception):
    pass


# v13: exact numbers (SEAM-17 §3.16.4; PCFG §2 L44-L50; the exact-number.v1 and descriptor-profile.v1 schema files).
# A string field carries x-nv-stx-exact-number {kind, minimum?, maximum?, step?, step_base?}: the bound names and their
# inclusivity are the SEAM-17 owner's queued row for this slice (both bounds inclusive); any other member is refused,
# never ignored (SEAM-16 INV-EXT-08), although the schema file leaves the object open. An integer field may carry
# x-nv-stx-step {size, base} (descriptor-profile.v1 additionalProperties false). Every number is a canonical string.
# `type: "number"`, multipleOf and exclusiveMinimum/exclusiveMaximum stay outside the subset.
EXACT_RE = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?")  # §3.16.4 parse_canonical, and not "-0"
EXACT_MAX_CHARS = 64                 # §3.16.4 MAX_NUMERIC_TOKEN_CHARS (exact-number.v1 canonical maxLength 64)
EXACT_MAX_SCALE = 38                 # §3.16.4 MAX_SCALE
EXACT_MEMBERS = ("kind", "minimum", "maximum", "step", "step_base")


def exact_canonical(s, at):
    """The exact value of a canonical exact-number string (a Fraction), or DescInvalid: no exponent, leading plus,
    redundant leading or trailing zero or negative zero, at most 64 characters and 38 fractional digits."""
    if not isinstance(s, str) or len(s) > EXACT_MAX_CHARS or s == "-0" or not EXACT_RE.fullmatch(s):
        raise DescInvalid(f"{at}: not a canonical exact-number string of at most {EXACT_MAX_CHARS} characters")
    whole, _, frac = s.lstrip("-").partition(".")
    if len(frac) > EXACT_MAX_SCALE: raise DescInvalid(f"{at}: more than {EXACT_MAX_SCALE} fractional digits")
    x = Fraction(int(whole + frac), 10 ** len(frac))
    return -x if s.startswith("-") else x


def exact_step_usable(at, size, base, lo, hi, integral):
    """§3.16.4: size > 0, integral size and base on a whole-number field, and (contradictory or unusable controls are
    rejected at admission) at least one value base + k*size inside the inclusive bounds when both are declared."""
    if size <= 0: raise DescInvalid(f"{at}: the step size is not greater than zero")
    if integral and (size.denominator != 1 or base.denominator != 1):
        raise DescInvalid(f"{at}: a fractional step size or base on a whole-number field")
    if lo is not None and hi is not None and base + math.ceil((lo - base) / size) * size > hi:
        raise DescInvalid(f"{at}: no value on the step lies between the bounds")


def exact_number_keyword(k, at):
    if not isinstance(k, dict): raise DescInvalid(f"{at}: not an object")
    _desc_keys(k, EXACT_MEMBERS, ["kind"], at)
    if k["kind"] not in ("integer", "decimal"): raise DescInvalid(f"{at}.kind: not integer or decimal")
    integral = k["kind"] == "integer"
    vals = {m: exact_canonical(k[m], f"{at}.{m}") for m in EXACT_MEMBERS[1:] if m in k}
    lo, hi = vals.get("minimum"), vals.get("maximum")
    if integral and any(vals[m].denominator != 1 for m in ("minimum", "maximum") if m in vals):
        raise DescInvalid(f"{at}: kind integer with a fractional bound")
    if lo is not None and hi is not None and lo > hi: raise DescInvalid(f"{at}: minimum above maximum")
    if ("step" in k) != ("step_base" in k): raise DescInvalid(f"{at}: step and step_base are declared together")
    if "step" in k: exact_step_usable(at, vals["step"], vals["step_base"], lo, hi, integral)


def packed_descriptor(schema=None, configless=True, package_id="nv-stx-fixture", schema_digest=None):
    """A packed descriptor with one `bucket_binding` scope; `schema_digest` defaults to the true SHA-256 of
    JCS(scopes). The default schema is the configless empty object schema (SEAM-16 INV-EXT-45)."""
    scopes = [{"scope": "bucket_binding",
               "schema": {"type": "object", "additionalProperties": False} if schema is None else schema}]
    sd = schema_digest or "sha256:" + hashlib.sha256(jcs(scopes)).hexdigest()
    return {"descriptor_version": "1", "schema_version": "1", "schema_digest": sd, "package_id": package_id,
            "required_features": [], "scopes": scopes, "fields": [], "callbacks": [], "configless": configless}


def _uint(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _desc_text_ok(s):
    def bad(c):
        o = ord(c)
        return o <= 0x1F or 0x7F <= o <= 0x9F or any(a <= o <= b for a, b in INVISIBLE)  # Cc, then the list
    return isinstance(s, str) and len(s.encode()) <= DESC_MAX_TEXT and not any(bad(c) for c in s)


def _desc_keys(obj, allowed, required, at):
    extra = sorted(set(obj) - set(allowed))
    if extra: raise DescInvalid(f"{at}: keyword or member {extra[0]!r} is outside the accepted subset")
    missing = [k for k in required if k not in obj]
    if missing: raise DescInvalid(f"{at}: {missing[0]} is required")


def _desc_node(v, at, depth, root, count):
    if depth > DESC_MAX_DEPTH: raise DescInvalid(f"{at}: deeper than {DESC_MAX_DEPTH} levels")
    count[0] += 1
    if count[0] > DESC_MAX_NODES: raise DescInvalid(f"more than {DESC_MAX_NODES} schema nodes")
    if not isinstance(v, dict): raise DescInvalid(f"{at}: a schema node must be an object")
    if "$schema" in v and (not root or v["$schema"] != DESC_DIALECT):
        raise DescInvalid(f"{at}.$schema: only the 2020-12 dialect, on a scope's root")
    for t in ("title", "description"):
        if t in v and not _desc_text_ok(v[t]): raise DescInvalid(f"{at}.{t}: not plain text")
    common = ["type", "title", "description", "$schema"]
    ty = v.get("type")
    def uint_of(k):
        if k not in v: return None
        if not _uint(v[k]): raise DescInvalid(f"{at}.{k}: not an integer")
        return v[k]
    def enum_of(ok):
        if "enum" not in v: return
        e = v["enum"]
        if not isinstance(e, list) or not 1 <= len(e) <= DESC_MAX_ENUM: raise DescInvalid(f"{at}.enum: bad")
        for i, x in enumerate(e):
            if not ok(x) or x in e[:i]: raise DescInvalid(f"{at}.enum: a value of another type, or a duplicate")
    if ty == "object":
        _desc_keys(v, common + ["properties", "required", "additionalProperties"], ["additionalProperties"], at)
        if v["additionalProperties"] is not False: raise DescInvalid(f"{at}.additionalProperties: only false")
        props = v.get("properties", {})
        if not isinstance(props, dict): raise DescInvalid(f"{at}.properties: not an object")
        for name, child in sorted(props.items()):
            if not PROP_RE.fullmatch(name): raise DescInvalid(f"{at}.properties: a property name outside the grammar")
            _desc_node(child, f"{at}.properties.{name}", depth + 1, False, count)
        if "required" in v:
            req = v["required"]
            if not isinstance(req, list): raise DescInvalid(f"{at}.required: not an array")
            for i, n in enumerate(req):
                if not isinstance(n, str) or n not in props: raise DescInvalid(f"{at}.required: names no property")
                if n in req[:i]: raise DescInvalid(f"{at}.required: a duplicate entry")
    elif ty == "string" and "x-nv-stx-exact-number" in v:
        # v13: an exact number travels as a canonical string (descriptor-profile.v1: type const "string"); its
        # maxLength is the field's token limit, 1..MAX_NUMERIC_TOKEN_CHARS ("a descriptor may lower it"); the value's
        # constraints are the keyword's, so no other string assertion sits beside it
        _desc_keys(v, common + ["maxLength", "x-nv-stx-exact-number"], ["maxLength"], at)
        mx = uint_of("maxLength")
        if not 1 <= mx <= EXACT_MAX_CHARS: raise DescInvalid(f"{at}.maxLength: not 1-{EXACT_MAX_CHARS} (token limit)")
        exact_number_keyword(v["x-nv-stx-exact-number"], f"{at}.x-nv-stx-exact-number")
    elif ty == "string":
        _desc_keys(v, common + ["maxLength", "minLength", "enum"], ["maxLength"], at)
        mx = uint_of("maxLength")
        if mx > DESC_MAX_STRING: raise DescInvalid(f"{at}.maxLength: above {DESC_MAX_STRING}")
        mn = uint_of("minLength")
        if mn is not None and mn > mx: raise DescInvalid(f"{at}.minLength: above maxLength")
        enum_of(lambda x: isinstance(x, str))
    elif ty == "integer":
        _desc_keys(v, common + ["minimum", "maximum", "enum", "x-nv-stx-step"], [], at)
        lo, hi = uint_of("minimum"), uint_of("maximum")
        if lo is not None and hi is not None and lo > hi: raise DescInvalid(f"{at}: minimum above maximum")
        enum_of(_uint)
        if "x-nv-stx-step" in v:  # v13: {size, base}, both canonical strings, integral on an integer field
            s, sat = v["x-nv-stx-step"], f"{at}.x-nv-stx-step"
            if not isinstance(s, dict): raise DescInvalid(f"{sat}: not an object")
            _desc_keys(s, ["size", "base"], ["size", "base"], sat)
            exact_step_usable(sat, exact_canonical(s["size"], f"{sat}.size"), exact_canonical(s["base"], f"{sat}.base"),
                              lo, hi, True)
    elif ty == "boolean":
        _desc_keys(v, common, [], at)
    elif ty == "array":
        _desc_keys(v, common + ["items", "maxItems", "minItems"], ["items", "maxItems"], at)
        mx = uint_of("maxItems")
        if mx > DESC_MAX_ITEMS: raise DescInvalid(f"{at}.maxItems: above {DESC_MAX_ITEMS}")
        mn = uint_of("minItems")
        if mn is not None and mn > mx: raise DescInvalid(f"{at}.minItems: above maxItems")
        _desc_node(v["items"], f"{at}.items", depth + 1, False, count)
    else:
        raise DescInvalid(f"{at}.type: missing, or not one of object, string, integer, boolean, array")


def v9_descriptor(m, decoded):
    """None, or why SEAM-16 §3.6 V9 refuses the packed descriptor at `config.descriptor_path` ("subcode: detail")."""
    path = m["config"]["descriptor_path"]
    b = decoded.get(path, (None, None))[1]
    if b is None or len(b) > DESC_MAX_BYTES:
        return f"descriptor_invalid: {path}: missing, or larger than {DESC_MAX_BYTES} bytes"
    try:
        d = ijson_loads(b)
    except (ValueError, UnicodeDecodeError) as e:
        return f"descriptor_invalid: {path} is not I-JSON: {e}"
    try:
        if not isinstance(d, dict): raise DescInvalid("not a JSON object")
        if "release_id" in d or "artifact_digest" in d: raise DescInvalid("release_id or artifact_digest (packed form)")
        _desc_keys(d, DESC_KEYS, sorted(DESC_KEYS - {"package_id"}), "descriptor")
        if d["descriptor_version"] != "1": raise DescInvalid("descriptor_version: only \"1\"")
        sv = d["schema_version"]
        if not isinstance(sv, str) or not 1 <= len(sv) <= 64 or not all(0x20 <= ord(c) <= 0x7E for c in sv):
            raise DescInvalid("schema_version: not 1-64 printable ASCII bytes")
        sd = d["schema_digest"]
        if not isinstance(sd, str) or not sd.startswith("sha256:") or not HEX64_RE.fullmatch(sd[7:]):
            raise DescInvalid("schema_digest: not sha256: and 64 lowercase hex")
        if "package_id" in d and d["package_id"] != m["name"]:
            raise DescInvalid("package_id: not the artifact manifest's name")
        for k in ("required_features", "fields", "callbacks"):
            if d[k] != []: raise DescInvalid(f"{k}: only [] is accepted")
        if not isinstance(d["configless"], bool): raise DescInvalid("configless: not a boolean")
        scopes = d["scopes"]
        if not isinstance(scopes, list) or not 1 <= len(scopes) <= len(CONFIG_SCOPES):
            raise DescInvalid("scopes: not an array of 1-4 entries")
        last, count = -1, [0]
        for i, s in enumerate(scopes):
            at = f"scopes[{i}]"
            if not isinstance(s, dict): raise DescInvalid(f"{at}: not an object")
            _desc_keys(s, ["scope", "schema"], ["scope", "schema"], at)
            if s["scope"] not in CONFIG_SCOPES: raise DescInvalid(f"{at}.scope: not a ConfigScope")
            pos = CONFIG_SCOPES.index(s["scope"])
            if pos <= last: raise DescInvalid(f"{at}.scope: out of declaration order, or a duplicate")
            last = pos
            # SEAM-16 INV-EXT-45: a configless descriptor carries only the empty object schema
            if d["configless"] and jcs(s["schema"]) != b'{"additionalProperties":false,"type":"object"}':
                raise DescInvalid(f"{at}.schema: a configless descriptor carries only the empty object schema")
            _desc_node(s["schema"], f"{at}.schema", 1, True, count)
    except DescInvalid as e:
        return f"descriptor_invalid: {e}"
    declared = d["schema_digest"][len("sha256:"):]
    if declared != m["config"]["schema_sha256"]:
        return "schema_digest_mismatch: the descriptor's schema_digest is not the manifest's config.schema_sha256"
    if hashlib.sha256(jcs(d["scopes"])).hexdigest() != declared:
        return "schema_digest_mismatch: schema_digest is not the SHA-256 of the canonical (JCS) scopes"
    return None


# ---------------------------------------------------------------- SEAM-16 V10's authority half and V11 (step 8)
# Written from SEAM-16 §3.6 (V10, V11 rows), §3.14.1 (the registry, read from its committed JSON) and §3.30 (the
# sandbox maxima, the interim stand-in for SEAM-21's resource ceilings under OD-EXT-34 (a)), never from
# nv_stx_package::extension::ceilings. A ceilings file (`ceilings-*.json`) is {node: {capabilities: {class: [names]},
# worker: {...}}, tenant?: same shape, system_qualified_native: [sha256]}; a run's `ceilings: "none"` passes none.
SANDBOX_MAXIMA = {"memory_bytes": 256 << 20, "cpu_milli": 1000, "pids": 32, "fds": 64, "scratch_bytes": 64 << 20,
                  "output_ratio": 8000}  # SEAM-16 §3.30: 256 MiB / 1 CPU / 32 / 64 / 64 MiB; output ratio 8 (permille)


def registry_resolve(name):
    """The registry entry `name` resolves to: the name itself, or `<family>:<parameter>` of a parameterised entry
    whose closed set (if any) holds the parameter; None for anything else."""
    family, colon, param = name.partition(":")
    e = next((c for c in CAPABILITY_REGISTRY["capabilities"] if c["name"] == family), None)
    if e is None: return None
    p = e.get("parameters")
    if p is None: return e if not colon else None
    if not colon or not param: return None
    return e if p.get("values") is None or param in p["values"] else None


def interim_node_ceilings():
    caps = {}
    for c in CAPABILITY_REGISTRY["capabilities"]:
        for cls in c["classes"]: caps.setdefault(cls, set()).add(c["name"])
    return {"node": {"capabilities": {k: sorted(v) for k, v in sorted(caps.items())}, "worker": dict(SANDBOX_MAXIMA)},
            "system_qualified_native": []}


def effective_ceiling(ceilings, authority):
    node = ceilings["node"]
    if authority == "node": return node
    t = ceilings.get("tenant")
    if t is None: return None
    # SEAM-16 INV-EXT-14: the tenant's ceiling only narrows the node's (node ∩ tenant)
    caps = {cls: sorted(set(names) & set(t["capabilities"][cls]))
            for cls, names in node["capabilities"].items() if cls in t["capabilities"]}
    return {"capabilities": caps, "worker": {k: min(v, t["worker"][k]) for k, v in node["worker"].items()}}


def v10_authority(ext, authority, ceilings):
    """None, or why V10's authority half refuses ("class_not_permitted: ...", SEAM-16 owner ruling, 7 November 2026):
    under tenant authority a privileged class, an unsafe exception, or a native dependency the node has not
    system-qualified. A privileged capability is V11's (the tenant ceiling excludes it)."""
    if authority == "node": return None
    if ext["class"] != "bucket-plugin": return f"class_not_permitted: class {ext['class']} is privileged"
    if not ext["unsafe_inventory"]["forbid_unsafe"]: return "class_not_permitted: an unsafe exception"
    qualified = set(ceilings["system_qualified_native"]) if ceilings else set()
    for d in ext.get("native_dependencies", []):
        if d["sha256"] not in qualified: return f"class_not_permitted: native dependency {d['name']} is not system-qualified"
    return None


def v11_ceilings(m, ext, authority, ceilings):
    """None, or why V11 refuses ("capability_ceiling: ..." or "resource_ceiling: ...")."""
    if ceilings is None: return "capability_ceiling: no ceilings were supplied (fail closed)"
    eff = effective_ceiling(ceilings, authority)
    if eff is None: return "capability_ceiling: tenant authority without a tenant ceiling (fail closed)"
    cls = ext["class"]
    for c in ext.get("capabilities", []):
        e = registry_resolve(c["name"])
        if e is None: return f"capability_ceiling: {c['name']} is not in the capability registry"
        if e["version"] != c["version"]: return f"capability_ceiling: {c['name']} version {c['version']} is not registered"
        if cls not in e["classes"]: return f"capability_ceiling: {c['name']} is not admissible for {cls}"
        # §3.14.1 "never via tenant approval": the tenant ceiling excludes a privileged capability, whatever it lists
        if authority == "tenant" and e["privileged"]:
            return f"capability_ceiling: {c['name']} is privileged: the tenant ceiling excludes it"
        if e["name"] not in eff["capabilities"].get(cls, []):
            return f"capability_ceiling: {c['name']} is outside the installing authority's ceiling"
    if cls != "bucket-plugin": return None
    wr = ext.get("worker_resources")
    if wr is None: return "resource_ceiling: a bucket plugin without worker_resources"
    mx = eff["worker"]
    for what, got, cap in (("resources.memory_bytes", m["resources"]["memory_bytes"], mx["memory_bytes"]),
                           ("resources.cpu_milli", m["resources"]["cpu_milli"], mx["cpu_milli"]),
                           ("worker_resources.pids", wr["pids"], mx["pids"]), ("worker_resources.fds", wr["fds"], mx["fds"]),
                           ("worker_resources.scratch_bytes", wr["scratch_bytes"], mx["scratch_bytes"]),
                           ("worker_resources.output_ratio", wr["output_ratio"], mx["output_ratio"])):
        if got > cap: return f"resource_ceiling: {what} {got} is above the ceiling {cap}"
    return None


class Reject(Exception):
    def __init__(self, code, step, msg):
        super().__init__(f"{code} (step {step}): {msg}")
        self.code, self.step, self.msg = code, step, msg


MAX_ZSTD_WINDOW = 1 << 23  # container spec §4: 8 MiB


def zstd_window(path, frame):
    """Window size of one zstd frame from its header (RFC 8878 §3.1.1.1), decided here rather than inherited from the
    decoder: the Window_Descriptor, or for a single-segment frame the Frame_Content_Size."""
    if len(frame) < 6 or frame[:4] != bytes.fromhex("28b52ffd"):
        raise Reject(LAYOUT, 2, f"{path}: not a zstd frame")
    fhd = frame[4]
    if fhd & 0x08: raise Reject(LAYOUT, 2, f"{path}: zstd reserved header bit set")
    single, did, fcs_flag = bool(fhd & 0x20), fhd & 0x03, fhd >> 6
    pos = 5
    if single:
        window = None
    else:
        wd = frame[pos]; pos += 1
        base = 1 << (10 + (wd >> 3))
        window = base + (base >> 3) * (wd & 7)
    pos += (0, 1, 2, 4)[did]
    fcs_len = (1 if single else 0, 2, 4, 8)[fcs_flag]
    if len(frame) < pos + fcs_len: raise Reject(LAYOUT, 2, f"{path}: zstd frame header truncated")
    if single:
        window = int.from_bytes(frame[pos:pos + fcs_len], "little") + (256 if fcs_len == 2 else 0)
    if window > MAX_ZSTD_WINDOW:
        raise Reject(LAYOUT, 2, f"{path}: zstd window {window} exceeds {MAX_ZSTD_WINDOW}")
    return window


class PolicyInvalid(Exception):
    pass


# ---------------------------------------------------------------- RFC 8785 JCS (restricted to the I-JSON profile)
def _jcs_str(s):
    out = ['"']
    for ch in s:
        c = ord(ch)
        if ch == '"': out.append('\\"')
        elif ch == '\\': out.append('\\\\')
        elif ch == '\b': out.append('\\b')
        elif ch == '\f': out.append('\\f')
        elif ch == '\n': out.append('\\n')
        elif ch == '\r': out.append('\\r')
        elif ch == '\t': out.append('\\t')
        elif c < 0x20: out.append('\\u%04x' % c)
        else: out.append(ch)
    out.append('"')
    return ''.join(out)


def jcs(v):
    """RFC 8785 for values without floats: keys sorted by UTF-16 code units, minimal escaping, UTF-8 output."""
    def enc(x):
        if x is True: return 'true'
        if x is False: return 'false'
        if x is None: return 'null'
        if isinstance(x, int): return str(x)
        if isinstance(x, str): return _jcs_str(x)
        if isinstance(x, list): return '[' + ','.join(enc(i) for i in x) + ']'
        if isinstance(x, dict):
            ks = sorted(x, key=lambda k: k.encode('utf-16-be'))
            return '{' + ','.join(_jcs_str(k) + ':' + enc(x[k]) for k in ks) + '}'
        raise TypeError(f"JCS profile has no {type(x).__name__}")
    return enc(v).encode('utf-8')


def ijson_loads(b, allow_null=False):
    """Parse I-JSON as profiled by artifact-container.v1.md §3: no duplicate keys, integers 0..2^53-1, no float, and no
    null unless allow_null (SEAM-01 build records carry `native_sdk: null`; the manifest profile forbids null)."""
    def pairs(ps):
        d = {}
        for k, v in ps:
            if k in d: raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d
    def bad_float(s): raise ValueError(f"number {s} is not an integer")
    def bad_const(s): raise ValueError(f"constant {s}")
    v = json.loads(b.decode('utf-8'), object_pairs_hook=pairs, parse_float=bad_float, parse_constant=bad_const)
    def text(s):
        # RFC 7493 §2.1 (artifact-container.v1.md §3): no unpaired surrogate and no noncharacter (U+FDD0..U+FDEF, or a
        # code point whose low 16 bits are FFFE or FFFF; SEAM-19 owner ruling (b), 1 Nov 2026). `json` joins an escaped
        # pair into one code point, so a surrogate left in a str is unpaired (raw surrogate bytes fail the UTF-8 decode)
        for c in s:
            o = ord(c)
            if 0xD800 <= o <= 0xDFFF: raise ValueError("unpaired surrogate")
            if 0xFDD0 <= o <= 0xFDEF or (o & 0xFFFE) == 0xFFFE: raise ValueError(f"noncharacter U+{o:04X}")
    def walk(x):
        if x is None and not allow_null: raise ValueError("null")
        if isinstance(x, bool): return
        if isinstance(x, str): text(x)
        if isinstance(x, int) and not (0 <= x <= 2 ** 53 - 1): raise ValueError(f"integer {x} out of range")
        if isinstance(x, list):
            for i in x: walk(i)
        if isinstance(x, dict):
            for k, i in x.items():
                text(k)
                walk(i)
    walk(v)
    return v


# ---------------------------------------------------------------- a JSON Schema subset (the keywords our schemas use)
class SchemaError(Exception):
    pass


_IGNORED = {"$schema", "$id", "title", "description", "$defs"}


def validate(inst, schema, root, path="$"):
    for k, s in schema.items():
        if k in _IGNORED or k.startswith("x-"):
            continue
        if k == "$ref":
            if not s.startswith("#/$defs/"): raise SchemaError(f"unsupported $ref {s}")
            validate(inst, root["$defs"][s[len("#/$defs/"):]], root, path)
        elif k == "type":
            types = s if isinstance(s, list) else [s]
            ok = any({"object": isinstance(inst, dict), "array": isinstance(inst, list), "string": isinstance(inst, str),
                      "boolean": isinstance(inst, bool), "null": inst is None,
                      "integer": isinstance(inst, int) and not isinstance(inst, bool)}[t] for t in types)
            if not ok: raise SchemaError(f"{path}: type {types}")
        elif k == "const":
            if inst != s or type(inst) is not type(s): raise SchemaError(f"{path}: const {s!r}")
        elif k == "enum":
            if not any(inst == e and type(inst) is type(e) for e in s): raise SchemaError(f"{path}: not in enum")
        elif k == "pattern":
            if isinstance(inst, str) and not re.search(s, inst): raise SchemaError(f"{path}: pattern {s}")
        elif k in ("minLength", "maxLength"):
            if isinstance(inst, str) and (len(inst) < s if k == "minLength" else len(inst) > s): raise SchemaError(f"{path}: {k}")
        elif k in ("minimum", "maximum"):
            if isinstance(inst, int) and not isinstance(inst, bool) and (inst < s if k == "minimum" else inst > s):
                raise SchemaError(f"{path}: {k} {s}")
        elif k in ("minItems", "maxItems"):
            if isinstance(inst, list) and (len(inst) < s if k == "minItems" else len(inst) > s): raise SchemaError(f"{path}: {k}")
        elif k == "uniqueItems":
            if s and isinstance(inst, list) and len({json.dumps(i, sort_keys=True) for i in inst}) != len(inst):
                raise SchemaError(f"{path}: uniqueItems")
        elif k == "items":
            if isinstance(inst, list):
                for i, v in enumerate(inst): validate(v, s, root, f"{path}[{i}]")
        elif k == "required":
            if isinstance(inst, dict):
                for r in s:
                    if r not in inst: raise SchemaError(f"{path}: missing {r}")
        elif k == "properties":
            if isinstance(inst, dict):
                for p, ps in s.items():
                    if p in inst: validate(inst[p], ps, root, f"{path}.{p}")
        elif k == "additionalProperties":
            if isinstance(inst, dict):
                known = set(schema.get("properties", {}))
                for p, v in inst.items():
                    if p in known: continue
                    if s is False: raise SchemaError(f"{path}: unknown field {p}")
                    if isinstance(s, dict): validate(v, s, root, f"{path}.{p}")
        elif k == "propertyNames":
            if isinstance(inst, dict):
                for p in inst: validate(p, s, root, f"{path}<{p}>")
        elif k == "maxProperties":
            if isinstance(inst, dict) and len(inst) > s: raise SchemaError(f"{path}: maxProperties")
        else:
            raise SchemaError(f"schema keyword {k} is outside the reference subset")


def load_schema(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------- Ed25519, RFC 8032 §5.1 / §6
_p = 2 ** 255 - 19
_q = 2 ** 252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _p - 2, _p) % _p
_sqrt_m1 = pow(2, (_p - 1) // 4, _p)


def _inv(x): return pow(x, _p - 2, _p)


def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _p
    C = 2 * P[3] * Q[3] * _d % _p
    D = 2 * P[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


def _recover_x(y, sign):
    if y >= _p: return None
    x2 = (y * y - 1) * _inv(_d * y * y + 1)
    if x2 == 0: return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p != 0: x = x * _sqrt_m1 % _p
    if (x * x - x2) % _p != 0: return None
    if (x & 1) != sign: x = _p - x
    return x


_gy = 4 * _inv(5) % _p
_gx = _recover_x(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % _p)


def _compress(P):
    zi = _inv(P[2]); x = P[0] * zi % _p; y = P[1] * zi % _p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s):
    if len(s) != 32: return None
    y = int.from_bytes(s, "little"); sign = y >> 255; y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _p)


def _h(m): return int.from_bytes(hashlib.sha512(m).digest(), "little") % _q


def _expand(secret):
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little"); a &= (1 << 254) - 8; a |= 1 << 254
    return a, h[32:]


def ed25519_public(secret):
    return _compress(_mul(_expand(secret)[0], _G))


def ed25519_sign(secret, msg):
    a, prefix = _expand(secret)
    A = _compress(_mul(a, _G))
    r = _h(prefix + msg)
    R = _compress(_mul(r, _G))
    s = (r + _h(R + A + msg) * a) % _q
    return R + int.to_bytes(s, 32, "little")


def ed25519_verify(public, msg, sig):
    if len(public) != 32 or len(sig) != 64: return False
    A = _decompress(public); R = _decompress(sig[:32])
    if A is None or R is None: return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _q: return False
    return _eq(_mul(s, _G), _add(R, _mul(_h(sig[:32] + public + msg), A)))


# ---------------------------------------------------------------- DSSE v1
def pae(payload_type, body):
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def b64(b): return base64.b64encode(b).decode()


def b64d(s):
    return base64.b64decode(s.encode(), validate=True)


def envelope(payload_type, body, signers):
    sigs = [{"keyid": kid, "sig": b64(ed25519_sign(sk, pae(payload_type, body)))} for kid, sk in signers]
    return jcs({"payloadType": payload_type, "payload": b64(body), "signatures": sigs})


# ---------------------------------------------------------------- tar: writer (fixtures only) and hand parser
def _octal(n, width):
    return ("%0*o" % (width - 1, n)).encode() + b"\0"


def tar_header(path, size, typeflag=b"0", linkname="", prefix=""):
    h = bytearray(512)
    def put(off, val): h[off:off + len(val)] = val
    put(0, path.encode()[:100]); put(100, _octal(0o644, 8)); put(108, _octal(0, 8)); put(116, _octal(0, 8))
    put(124, _octal(size, 12)); put(136, _octal(0, 12)); h[156:157] = typeflag; put(157, linkname.encode()[:100])
    put(257, b"ustar\0"); put(263, b"00"); put(345, prefix.encode()[:155])
    h[148:156] = b" " * 8
    put(148, ("%06o" % sum(h)).encode() + b"\0 ")
    return bytes(h)


def _pad(b): return b + bytes((-len(b)) % 512)


def tar_entry(path, data, typeflag=b"0", linkname=""):
    return tar_header(path, len(data), typeflag, linkname) + _pad(data)


def pax_entry(records, typeflag=b"x"):
    body = b""
    for k, v in records:
        rec = f" {k}={v}\n".encode()
        n = len(rec) + 1
        while len(str(n).encode()) + len(rec) != n: n += 1
        body += str(n).encode() + rec
    return tar_header("PaxHeader", len(body), typeflag) + _pad(body)


def tar_end(): return bytes(1024)


_SEG = r"(?:[A-Za-z0-9_+-][A-Za-z0-9._+-]*|\.[A-Za-z0-9_+-][A-Za-z0-9._+-]*|\.\.[A-Za-z0-9._+-]+)"
PATH_RE = re.compile(rf"^{_SEG}(?:/{_SEG})*$")  # same rule as the manifest schema's lookaround-free `path` pattern


def _parse_octal(field):
    s = field.rstrip(b"\0 ").lstrip(b" ")
    if not s: return 0
    if any(c not in b"01234567" for c in s): raise Reject(LAYOUT, 2, f"non-octal numeric field {field!r}")
    return int(s, 8)


def read_tar(blob):
    """Hand parser for artifact-container.v1.md §1; returns [(path, bytes)]. Never touches the filesystem."""
    entries, off, pax, n = [], 0, None, len(blob)
    if n % 512: raise Reject(LAYOUT, 2, "length is not a multiple of 512")
    while True:
        if off + 512 > n: raise Reject(LAYOUT, 2, "truncated archive (no end-of-archive blocks)")
        h = blob[off:off + 512]
        if h == bytes(512):
            if off + 1024 > n or blob[off + 512:off + 1024] != bytes(512): raise Reject(LAYOUT, 2, "single zero block")
            if any(blob[off + 1024:]): raise Reject(LAYOUT, 2, "non-zero bytes after end of archive")
            if pax is not None: raise Reject(LAYOUT, 2, "pax header without a following entry")
            return entries
        if h[257:263] != b"ustar\0" or h[263:265] != b"00": raise Reject(LAYOUT, 2, "not a ustar header")
        chk = _parse_octal(h[148:156])
        if chk != sum(h[:148]) + 8 * 32 + sum(h[156:]): raise Reject(LAYOUT, 2, "header checksum mismatch")
        if h[124] & 0x80: raise Reject(LAYOUT, 2, "base-256 size")
        size = _parse_octal(h[124:136])
        tf = h[156:157]
        name, prefix = h[0:100].split(b"\0")[0], h[345:500].split(b"\0")[0]
        path = (prefix + b"/" + name if prefix else name).decode("utf-8", "strict")
        data_end = off + 512 + size + ((-size) % 512)
        if data_end > n: raise Reject(LAYOUT, 2, "entry runs past the end")
        data = blob[off + 512:off + 512 + size]
        # INV-DEP-53 (container spec §1 rule 5): the padding after every entry's data, a pax header's included, is zero
        if any(blob[off + 512 + size:data_end]):
            raise Reject(LAYOUT, 2, f"non-zero padding after entry {path!r}")
        off = data_end
        if tf == b"x":
            if pax is not None: raise Reject(LAYOUT, 2, "two pax headers in a row")
            pax = {}
            body = data
            while body:
                sp = body.find(b" ")
                if sp <= 0: raise Reject(LAYOUT, 2, "malformed pax record")
                ln = int(body[:sp]) if body[:sp].isdigit() else -1
                if ln <= sp or ln > len(body) or body[ln - 1:ln] != b"\n": raise Reject(LAYOUT, 2, "bad pax record length")
                k, _, v = body[sp + 1:ln - 1].partition(b"=")
                if k not in (b"path", b"size"): raise Reject(LAYOUT, 2, f"pax key {k!r} not allowed")
                pax[k.decode()] = v.decode("utf-8", "strict")
                body = body[ln:]
            continue
        if tf not in (b"0", b"\0"): raise Reject(LAYOUT, 2, f"entry type {tf!r} not allowed ({path!r})")
        if any(h[157:257]): raise Reject(LAYOUT, 2, "linkname on a regular file")
        if pax is not None:
            if "path" in pax: path = pax["path"]
            if "size" in pax and int(pax["size"]) != size: raise Reject(LAYOUT, 2, "pax size differs from header size")
            pax = None
        if not PATH_RE.match(path) or len(path.encode()) > 255: raise Reject(LAYOUT, 2, f"entry path {path!r} not allowed")
        entries.append((path, data))
        if len(entries) > MAX_FILES + 2 + MAX_SIGS: raise Reject(LAYOUT, 2, "too many entries")


# ---------------------------------------------------------------- verification, SEAM-19 §3.15 steps 2-14
# SEAM-19 0.32 §3.15 "Version facts" (step 5): a release version is 2..max_parts dot-separated parts of 1-9 ASCII digits;
# anything else is None and step 5 refuses it (DEP_TARGET_MISMATCH), never a number (the Rust verifier read an unparsable
# part as u64::MAX, which passed every target, and this reference raised ValueError: both are replaced by this rule)
def release_version(s, max_parts):
    p = s.split(".", max_parts)  # at most max_parts + 1 pieces, as the Rust splitn: a longer value fails the count
    if not 2 <= len(p) <= max_parts or not all(1 <= len(x) <= 9 and x.isascii() and x.isdigit() for x in p):
        return None
    return tuple(int(x) for x in p)


KERNEL_SUFFIX = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+~-")


def node_kernel_version(s):
    """The node's kernel release (BOM os.kernel, `uname -r`): the release version before the first '-'; if a '-' is
    present, the rest must be non-empty and in [A-Za-z0-9._+~-] and is ignored (`6.8.0-1030-bluefield` reads 6.8.0)."""
    head, dash, rest = s.partition("-")
    if dash and (not rest or not set(rest) <= KERNEL_SUFFIX):
        return None
    return release_version(head, 4)


def node_glibc_version(s):
    """The node's glibc (`gnu_get_libc_version()` form): a release version of 2-3 parts, no suffix."""
    return release_version(s, 3)


def version_le(a, b):
    """a <= b, numeric part by part, a missing trailing part reading as 0."""
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) <= b + (0,) * (n - len(b))


def load_policy(p):
    """Validate a trust policy; F83: production and pre-release policies never list a `fixture-` key."""
    try:
        validate(p, TRUST_SCHEMA, TRUST_SCHEMA)
    except SchemaError as e:
        raise PolicyInvalid(str(e))
    keys = list(p["roots"]) + [k for pub in p["publishers"] for k in pub["keys"]] + [k for b in p["builders"] for k in b["keys"]]
    for k in keys:
        if p["policy_class"] != "fixture" and k["key_id"].startswith("fixture-"):
            raise PolicyInvalid(f"{p['policy_class']} policy lists reserved fixture key {k['key_id']}")
        pk = b64d(k["public_key"])
        if k["fingerprint"] != "sha256:" + hashlib.sha256(pk).hexdigest(): raise PolicyInvalid(f"fingerprint of {k['key_id']}")
        if k["alg"] == "ed25519" and len(pk) != 32: raise PolicyInvalid(f"{k['key_id']}: Ed25519 key length")
    return p


def _sig_ok(key, msg, sig):
    if key["alg"] != "ed25519":
        raise Reject("REFERENCE_UNSUPPORTED", 10, f"reference verifies only ed25519, not {key['alg']}")
    return ed25519_verify(b64d(key["public_key"]), msg, sig)


def verify(blob, mode, policy=None, platform=None, now=NOW, expected_digest=None, authority="node", ceilings=None,
           release_abis=None):
    """`authority` is "node" or "tenant"; `ceilings` the parsed ceilings file, or None (every plugin is refused).
    v12: `release_abis` None is the installed-host basis (step 6 reads the platform's installed_abis); otherwise the
    platform release's host ABIs, which step 6 reads instead (staging, ruling R2)."""
    prod = mode == "production"
    if prod and policy is None: raise ValueError("production needs a policy")
    # ---- step 2: container layout, manifest bytes, payload bounds
    try:
        entries = read_tar(blob)
    except (UnicodeDecodeError, ValueError) as e:  # non-UTF-8 names, malformed pax numbers: a layout error, never a crash
        raise Reject(LAYOUT, 2, f"malformed archive: {e}")
    if len(entries) < 2 or entries[0][0] != "nvx-layout": raise Reject(LAYOUT, 2, "first entry is not nvx-layout")
    if entries[0][1] != b"nvx 1\n": raise Reject(LAYOUT, 2, "unsupported nvx-layout")
    if entries[1][0] != "manifest.json": raise Reject(LAYOUT, 2, "second entry is not manifest.json")
    mb = entries[1][1]
    if len(mb) > MAX_MANIFEST: raise Reject(LAYOUT, 2, "manifest too large")
    try:
        m = ijson_loads(mb)
    except (ValueError, UnicodeDecodeError) as e:
        raise Reject(LAYOUT, 2, f"manifest is not I-JSON: {e}")
    if jcs(m) != mb: raise Reject(LAYOUT, 2, "manifest bytes are not JCS-canonical")
    digest = "sha256:" + hashlib.sha256(mb).hexdigest()
    files = m.get("files") if isinstance(m, dict) else None
    if not isinstance(files, list) or not files or len(files) > MAX_FILES or not all(
            isinstance(f, dict) and isinstance(f.get("path"), str) and isinstance(f.get("size"), int)
            and f.get("encoding") in ("none", "zstd") and (f["encoding"] == "none" or isinstance(f.get("stored_size"), int))
            for f in files):
        raise Reject(LAYOUT, 2, "files table malformed")
    rest = entries[2:]
    if len(rest) < len(files): raise Reject(LAYOUT, 2, "fewer entries than listed files")
    decoded, stored_total = {}, 0
    for i, f in enumerate(files):
        path, data = rest[i]
        if path != f["path"]: raise Reject(LAYOUT, 2, f"entry {path!r} where {f['path']!r} is listed")
        if path in decoded: raise Reject(LAYOUT, 2, f"duplicate {path!r}")
        stored_total += len(data)
        if f["encoding"] == "none":
            if len(data) != f["size"]: raise Reject(LAYOUT, 2, f"{path}: size {len(data)} != {f['size']}")
            decoded[path] = (data, data)
        else:
            if len(data) != f["stored_size"]: raise Reject(LAYOUT, 2, f"{path}: stored size mismatch")
            # window capped at 2^23 = 8 MiB (container spec §4; bounded verifier memory on the card): decided from the
            # frame header first, then enforced again by the decoder's window_log_max
            zstd_window(path, data)
            dec = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 23})
            try:
                out = dec.decompress(data, max_length=f["size"] + 1)
            except zstd.ZstdError as e:
                raise Reject(LAYOUT, 2, f"{path}: zstd: {e}")
            if len(out) != f["size"] or not dec.eof or dec.unused_data:
                raise Reject(LAYOUT, 2, f"{path}: decoded size differs from {f['size']} (expansion defence)")
            decoded[path] = (data, out)
    sig_entries = rest[len(files):]
    if len(sig_entries) > MAX_SIGS: raise Reject(LAYOUT, 2, "too many signatures")
    envs = {}
    for j, (path, data) in enumerate(sig_entries):
        if path != "signatures/%03d.dsse.json" % j: raise Reject(LAYOUT, 2, f"unexpected entry {path!r}")
        if len(data) > MAX_ENVELOPE: raise Reject(LAYOUT, 2, "envelope too large")
        try:
            env = ijson_loads(data)
            validate(env, DSSE_SCHEMA, DSSE_SCHEMA)
        except (ValueError, UnicodeDecodeError, SchemaError) as e:
            raise Reject(LAYOUT, 2, f"{path}: not a DSSE envelope: {e}")
        if env["payloadType"] in envs: raise Reject(LAYOUT, 2, f"second envelope of type {env['payloadType']}")
        envs[env["payloadType"]] = env
    if m.get("total_size_bytes") != stored_total or stored_total > MAX_TOTAL:
        raise Reject(LAYOUT, 2, f"total_size_bytes {m.get('total_size_bytes')} != stored {stored_total}")
    # ---- step 3: manifest core schema and cross-references
    try:
        validate(m, MANIFEST_SCHEMA, MANIFEST_SCHEMA)
    except SchemaError as e:
        raise Reject(MANIFEST, 3, str(e))
    for name, ext in m.get("extensions", {}).items():
        if ext["critical"]: raise Reject(MANIFEST, 3, f"unknown critical extension {name}")
    if "extension" in m and m["artifact_kind"] not in ("plugin", "provider"):
        raise Reject(MANIFEST, 3, "extension object on a non-extension artifact")
    # SEAM-19 0.18 step 3 / SEAM-16 0.9 §3.6 V3: a plugin or provider's `privileges` and `extension` against SEAM-16's
    # schema (shape only; the cross-field rules are V10 at step 8), then the v1 registries: no required feature is
    # defined, and an unknown critical extension is refused. An absent `extension` is V10's (`plugin-no-extension`).
    if m["artifact_kind"] in ("plugin", "provider"):
        try:
            validate(m["privileges"], EXT_SCHEMA["$defs"]["privileges"], EXT_SCHEMA, "$.privileges")
            if "extension" in m:
                validate(m["extension"], EXT_SCHEMA, EXT_SCHEMA, "$.extension")
        except SchemaError as e:
            raise Reject(MANIFEST, 3, str(e))
        ext = m.get("extension", {})
        if ext.get("required_features"):
            raise Reject(MANIFEST, 3, f"unknown required feature {ext['required_features'][0]} (v1 defines none)")
        for name, e in sorted(ext.get("extensions", {}).items()):
            if e["critical"]: raise Reject(MANIFEST, 3, f"unknown critical extension.extensions entry {name}")
    listed = {f["path"]: f for f in files}
    eps = {e["name"]: e for e in m.get("entrypoints", [])}
    refs = [e["path"] for e in eps.values()] + [r["path"] for r in m["build"]["records"]] + [m["sbom"]["path"], m["config"]["descriptor_path"]]
    refs += [u["path"] for u in m.get("units", [])] + ([m["vex"]["path"]] if "vex" in m else [])
    for r in refs:
        if r not in listed: raise Reject(MANIFEST, 3, f"{r} is not listed in files")
    for e in eps.values():
        if listed[e["path"]]["mode"] != "0555": raise Reject(MANIFEST, 3, f"entrypoint {e['path']} is not 0555")
    if m["build"]["records"] and "toolchain_rustc" not in m["build"]: raise Reject(MANIFEST, 3, "toolchain_rustc missing")
    for r in m["build"]["records"]:
        # the SEAM-19 owner's ruling (A) (nv-stx, 23 Nov 2026): a native-dependency has no entrypoint, so its one
        # (cdylib) record names the artifact; step 4 binds it to the one lib/*.so
        native_named = (m["artifact_kind"] == "native-dependency" and not eps and r["entrypoint"] == m["name"])
        if r["entrypoint"] not in eps and not native_named:
            raise Reject(MANIFEST, 3, f"record for unknown entrypoint {r['entrypoint']}")
    # ---- step 4: digests and the build-record binding
    if expected_digest is not None and digest != expected_digest: raise Reject(DIGEST, 4, "artifact digest != reserved digest")
    for f in files:
        stored, out = decoded[f["path"]]
        if hashlib.sha256(out).hexdigest() != f["sha256"]: raise Reject(DIGEST, 4, f"{f['path']}: sha256")
        if f["encoding"] == "zstd" and hashlib.sha256(stored).hexdigest() != f.get("stored_sha256"):
            raise Reject(DIGEST, 4, f"{f['path']}: stored_sha256")
    for u in m.get("units", []):
        if hashlib.sha256(decoded[u["path"]][1]).hexdigest() != u["sha256"]: raise Reject(DIGEST, 4, f"unit {u['unit']}")
    records = []
    for r in m["build"]["records"]:
        if len(decoded[r["path"]][1]) > MAX_RECORD:  # container spec §5: bounded verifier memory
            raise Reject(DIGEST, 4, f"{r['path']}: build record larger than 64 KiB")
        try:
            rec = ijson_loads(decoded[r["path"]][1], allow_null=True)
            validate(rec, BUILD_RECORD_SCHEMA, BUILD_RECORD_SCHEMA)
        except (ValueError, UnicodeDecodeError, SchemaError) as e:
            raise Reject(DIGEST, 4, f"{r['path']} is not a build record: {e}")
        if rec.get("artifact_kind") == "example":  # SEAM-19 INV-DEP-56 / SEAM-01 INV-WS-50: test tooling, never packaged
            raise Reject(DIGEST, 4, f"{r['path']}: an example build record is never packaged")
        if rec.get("artifact_kind") == "cdylib":  # ruling (A): the one record of a native-dependency, bound to its lib
            if m["artifact_kind"] != "native-dependency":
                raise Reject(DIGEST, 4, f"{r['path']}: a cdylib build record is admitted only on a native-dependency")
            ep = cdylib_library(m, r, rec, decoded)
        elif r["entrypoint"] not in eps:  # a non-cdylib record naming the artifact binds no entrypoint (as verify.rs)
            raise Reject(DIGEST, 4, f"{r['path']}: binary digest differs from entrypoint {r['entrypoint']}")
        else:
            ep = decoded[eps[r["entrypoint"]]["path"]][1]
        b = m["build"]
        if rec["binary"]["sha256"] != hashlib.sha256(ep).hexdigest(): raise Reject(DIGEST, 4, "build record binary digest")
        if (rec["source"]["revision"], rec["source"]["tree_sha256"], rec["lockfile_sha256"], rec["toolchain"]["rustc"]) != \
                (b["source_revision"], b["source_tree_sha256"], b["lockfile_sha256"], b["toolchain_rustc"]):
            raise Reject(DIGEST, 4, "build record differs from the manifest build projection")
        # SEAM-19 0.16 §3.28.2 (SEAM-01 §3.22): the record's deployment_profile is the manifest's, absent = bluefield
        if rec.get("deployment_profile", "bluefield") != m["target"].get("deployment_profile", "bluefield"):
            raise Reject(DIGEST, 4, f"{r['path']}: build record deployment_profile differs from the manifest")
        records.append(rec)
    # ---- step 5: target (SEAM-19 0.16 §3.28.2: pair, node facts, profile match, generic cards/doca, then the fields)
    t, pf = m["target"], platform
    profile = t.get("deployment_profile", "bluefield")
    if (profile, t["triple"]) not in ALLOWED_PAIRS:
        raise Reject("DEP_TARGET_MISMATCH", 5, f"target pair ({profile}, {t['triple']}) is not allowed")
    node = pf["deployment_profile"]
    consistent = (pf.get("host_class") is None and pf.get("card", "") != "") if node == "bluefield" else \
        (node == "generic-host" and pf.get("card", "") == "" and pf["triple"] in TRIPLES
         and pf.get("host_class") == TRIPLES[pf["triple"]][4])
    if not consistent: raise Reject("DEP_TARGET_MISMATCH", 5, "the node's platform facts are inconsistent")
    if profile != node: raise Reject("DEP_TARGET_MISMATCH", 5, f"deployment profile {profile} does not match the node ({node})")
    if profile == "generic-host" and (t["cards"] or "doca" in t):
        raise Reject("DEP_TARGET_MISMATCH", 5, "a generic-host target names cards or doca")
    machine, _, _, arch, _ = TRIPLES[t["triple"]]
    matched = ["deployment_profile", "triple", "cpu_features", "glibc", "kernel", "os", "bsp",
               "card" if profile == "bluefield" else "host_class"]
    # SEAM-19 0.32 §3.15 "Version facts": every version is read strictly, the node's and the target's, before comparing
    node_glibc, node_kernel = node_glibc_version(pf.get("glibc", "")), node_kernel_version(pf.get("kernel", ""))
    glibc_max, kernel_min = release_version(t["glibc_max"], 3), release_version(t["kernel_min"], 4)
    if node_kernel is None: raise Reject("DEP_TARGET_MISMATCH", 5, "the node's kernel fact is not a kernel release")
    if node_glibc is None: raise Reject("DEP_TARGET_MISMATCH", 5, "the node's glibc fact is not a release version")
    if glibc_max is None or kernel_min is None:
        raise Reject("DEP_TARGET_MISMATCH", 5, "the target's glibc_max or kernel_min is not a release version")
    if t["triple"] != pf["triple"] or not set(t["cpu_features"]) <= set(pf["cpu_features"]) \
            or not version_le(glibc_max, node_glibc) or not version_le(kernel_min, node_kernel) \
            or (t["os"] and pf["os"] not in t["os"]) or (t["bsp"] and pf.get("bsp", "") not in t["bsp"]) \
            or (t["cards"] and pf.get("card", "") not in t["cards"]) or ("doca" in t and t["doca"] != pf.get("doca")):
        raise Reject("DEP_TARGET_MISMATCH", 5, "target does not match the card")
    if "doca" in t: matched.append("doca")
    for e in eps.values():
        b = decoded[e["path"]][1]
        if b[:4] == b"\x7fELF" and len(b) >= 20:
            matched.append("elf_machine")
            if b[4] != 2 or b[5] != 1 or struct.unpack_from("<H", b, 18)[0] != machine:  # keyed by the triple (0.16)
                raise Reject("DEP_TARGET_MISMATCH", 5, f"{e['path']} is not an {arch} ELF64 LE executable")
    # WP-D0-02 (XO ruling, 7 November 2026): the GLIBC versions each ELF entrypoint needs (DT_VERNEED) are at most the
    # node's glibc, the manifest's glibc_max and its build record's binary.glibc_max ("" = none needed)
    rec_glibc = {r["entrypoint"]: rec["binary"]["glibc_max"] for r, rec in zip(m["build"]["records"], records)}
    for e in eps.values():
        b = decoded[e["path"]][1]
        if b[:4] != b"\x7fELF": continue
        why, need = glibc_need(b)
        if why: raise Reject("DEP_TARGET_MISMATCH", 5, f"{e['path']}: {why}")
        if need is None: continue
        shown = "GLIBC_" + ".".join(str(x) for x in need)
        if not version_le(need, node_glibc):
            raise Reject("DEP_TARGET_MISMATCH", 5, f"{e['path']} needs {shown}, above the node's glibc")
        if not version_le(need, glibc_max):
            raise Reject("DEP_TARGET_MISMATCH", 5, f"{e['path']} needs {shown}, above the manifest's glibc_max")
        if e["name"] in rec_glibc:
            rg = rec_glibc[e["name"]]
            rv = release_version(rg[len("GLIBC_"):], 3) if rg.startswith("GLIBC_") else None
            if rv is None or not version_le(need, rv):
                raise Reject("DEP_TARGET_MISMATCH", 5, f"{e['path']} needs {shown}, above its build record's glibc_max")
    # ---- step 6: ABI; step 7: dependencies
    abis = pf["installed_abis"] if release_abis is None else release_abis  # v12: the run's ABI basis
    for k, v in m["abi"].items():
        if v not in abis.get(k, []): raise Reject("DEP_ABI_INCOMPATIBLE", 6, f"abi {k} {v}")
    # v15: SEAM-19 §3.28.2 step 7, before any dependency's presence; core kinds on a generic-host target only
    if profile == "generic-host" and m["artifact_kind"] in CORE_KINDS:
        why = generic_vendor_pins(m, decoded, pf)
        if why: raise Reject("DEP_PRIVILEGE_EXCEEDED", 7, why)
    for d in m["dependencies"]:
        if d["artifact_digest"] not in pf["installed_dependencies"]: raise Reject("DEP_DEPENDENCY_MISSING", 7, d["name"])
    # ---- step 8. plugin/provider: SEAM-16 §3.6 in order: V8's byte rules (§3.6.1, v9), V9 (the descriptor, v11),
    # V10's consistency half, V10's authority half (v11), V11 (v11), V12. These are a plugin's or provider's privilege
    # ceiling; other kinds: non-empty privileges are refused. Then, for every kind, `.path` units and the staging budget
    is_ext = m["artifact_kind"] in ("plugin", "provider")
    if v8_applies(m):
        why = v8_byte_rules(m, decoded)
        if why: raise Reject("EXT_PACKAGE_REJECTED", 8, why)
    if is_ext:
        why = v9_descriptor(m, decoded)
        if why: raise Reject("EXT_PACKAGE_REJECTED", 8, why)
        why = v10_consistency(m) or v10_cross_field(m["extension"])  # SEAM-19 0.18: + the 0.9 cross-field rules
        if why: raise Reject("EXT_PACKAGE_REJECTED", 8, f"manifest_inconsistent: {why}")
        why = v10_authority(m["extension"], authority, ceilings) or v11_ceilings(m, m["extension"], authority, ceilings)
        if why: raise Reject("EXT_PACKAGE_REJECTED", 8, why)
        why = v12_errors(m["extension"])
        if why: raise Reject("EXT_PACKAGE_REJECTED", 8, f"error_declaration_invalid: {why}")
        why = v12_declared_text(m["extension"])
        if why: raise Reject("EXT_PACKAGE_REJECTED", 8, f"declared_text_invalid: {why}")
    if m["artifact_kind"] != "core" and any(u["unit"].endswith(".path") for u in m.get("units", [])):
        raise Reject("DEP_PRIVILEGE_EXCEEDED", 8, "a .path trigger unit is beyond this kind's ceiling (0.9, INV-DEP-49)")
    if not is_ext and m["privileges"] != {}:
        raise Reject("DEP_PRIVILEGE_EXCEEDED", 8, "non-empty privileges (ceiling table not in the reference)")
    if m["total_size_bytes"] > pf["staging_budget_bytes"]: raise Reject("DEP_PRESET_UNFIT", 8, "staging budget")
    # ---- step 9: source-only content and scripts
    for f in files:
        base = f["path"].rsplit("/", 1)[-1]
        if base.endswith(".crate") or base.endswith(".rs") or base == "Cargo.toml":
            raise Reject("DEP_SOURCE_ARTIFACT_REJECTED", 9, f"source content {f['path']}")
    for e in eps.values():
        if decoded[e["path"]][1][:4] != b"\x7fELF": raise Reject("DEP_SOURCE_ARTIFACT_REJECTED", 9, f"{e['path']} is not ELF")
        why = elf_dynamic_refusal(decoded[e["path"]][1], t["triple"])  # SEAM-19 0.9 INV-DEP-10, CT-DEP-48; 0.16 loader
        if why: raise Reject("DEP_SOURCE_ARTIFACT_REJECTED", 9, f"{e['path']}: {why}")
    # ---- step 10: release signature
    sig_status, signers = "not_required_development", []
    pubs = {}
    for pub in (policy or {}).get("publishers", []):
        for k in pub["keys"]: pubs[k["key_id"]] = (k, pub)
    rel = envs.get(REL_TYPE)
    if rel is None:
        if prod: raise Reject("DEP_SIGNATURE_REQUIRED", 10, "no release envelope")
    else:
        body = b64d(rel["payload"])
        admitted = []
        for s in rel["signatures"]:
            if s["keyid"] not in pubs: continue
            k, pub = pubs[s["keyid"]]
            if not _sig_ok(k, pae(REL_TYPE, body), b64d(s["sig"])):
                raise Reject("DEP_SIGNER_NOT_TRUSTED", 10, f"invalid signature by listed key {s['keyid']}")
            if policy["policy_class"] != "fixture" and s["keyid"].startswith("fixture-"): continue
            if pub["publisher_id"] == m["publisher"]["id"] and m["artifact_kind"] in pub["allowed_kinds"] \
                    and m["execution_class"] in pub["allowed_classes"]:
                admitted.append({"key_id": s["keyid"], "alg": k["alg"], "publisher_id": pub["publisher_id"]})
        if admitted:
            try:
                st = ijson_loads(body)
                validate(st, DSSE_SCHEMA["$defs"]["release_statement"], DSSE_SCHEMA)
            except (ValueError, UnicodeDecodeError, SchemaError) as e:
                raise Reject("DEP_SIGNER_NOT_TRUSTED", 10, f"release statement invalid: {e}")
            want = {"schema": "nv-stx.release-statement.v1", "artifact_digest": digest, "artifact_kind": m["artifact_kind"],
                    "name": m["name"], "version": m["version"], "security_version": m["security_version"],
                    "release_id": m["release_id"]}
            if st != want: raise Reject("DEP_SIGNER_NOT_TRUSTED", 10, "release statement is for another artifact")
            sig_status, signers = "verified", admitted
        elif prod:
            raise Reject("DEP_SIGNER_NOT_TRUSTED", 10, "no signature by an admitted publisher key")
    # ---- step 11: provenance
    prov_status, builder = "unverified", None
    prov = envs.get(INTOTO_TYPE)
    def check_prov():
        if prov is None: return "no provenance envelope"
        body = b64d(prov["payload"])
        try:
            st = ijson_loads(body)
            validate(st, DSSE_SCHEMA["$defs"]["provenance_statement"], DSSE_SCHEMA)
        except (ValueError, UnicodeDecodeError, SchemaError) as e:
            return f"provenance statement invalid: {e}"
        if (st["predicate"]["buildDefinition"]["buildType"] == BUILD_TYPE_NATIVE_CMAKE
                and m["artifact_kind"] != "native-dependency"):
            return f"build type {BUILD_TYPE_NATIVE_CMAKE} is admitted only for a native-dependency, not {m['artifact_kind']}"
        # ruling (A): a cdylib record is built by `xtask dist --cdylib`, so its provenance is xtask-dist
        if (any(rec.get("artifact_kind") == "cdylib" for rec in records)
                and st["predicate"]["buildDefinition"]["buildType"] != BUILD_TYPE_XTASK_DIST):
            return f"a cdylib build record is admitted only with build type {BUILD_TYPE_XTASK_DIST}"
        bid = st["predicate"]["runDetails"]["builder"]["id"]
        repo = st["predicate"]["buildDefinition"]["externalParameters"]["source_repository"]
        rules = [b for b in (policy or {}).get("builders", []) if b["builder_id"] == bid]
        if not rules: return f"builder {bid} not admitted"
        keys = {k["key_id"]: k for k in rules[0]["keys"]}
        if not any(s["keyid"] in keys and not (policy["policy_class"] != "fixture" and s["keyid"].startswith("fixture-"))
                   and _sig_ok(keys[s["keyid"]], pae(INTOTO_TYPE, body), b64d(s["sig"])) for s in prov["signatures"]):
            return "no valid builder signature"
        if st["subject"][0]["digest"]["sha256"] != digest[len("sha256:"):]: return "subject is another artifact"
        if repo not in rules[0]["allowed_source_repos"]: return f"source repository {repo} not allowed"
        if st["predicate"]["buildDefinition"]["externalParameters"]["source_revision"] != m["build"]["source_revision"]:
            return "provenance revision differs from the manifest"
        return bid
    res = check_prov()
    if res in [b["builder_id"] for b in (policy or {}).get("builders", [])]:
        prov_status, builder = "verified", res
    elif prod:
        raise Reject("DEP_PROVENANCE_INVALID", 11, res)
    if prod and any(r["source"]["dirty"] for r in records):
        raise Reject("DEP_PROVENANCE_INVALID", 11, "build record from a dirty tree")
    # ---- step 12: freshness and revocation
    if policy is not None:
        fr = policy["freshness"]
        if prod and not (fr["issued_at_s"] <= now <= fr["expires_at_s"] and now - fr["issued_at_s"] <= policy["freshness_max_age_s"]):
            raise Reject("DEP_REVOCATION_STALE", 12, "trust timestamp stale")
        if digest in fr["revoked_digests"] or any(s["key_id"] in fr["revoked_keys"] for s in signers):
            raise Reject("DEP_ARTIFACT_REVOKED", 12, "revoked")
        # ---- step 13: anti-rollback
        floor = max(policy["anti_rollback"].get(m["name"], 0), fr["min_security_version"].get(m["name"], 0))
        if m["security_version"] < floor: raise Reject("DEP_ROLLBACK_REFUSED", 13, f"security_version below {floor}")
    # ---- step 14: development-only artifacts
    if prod and m["development_only"]: raise Reject("DEP_DEV_ONLY_ARTIFACT", 14, "development_only artifact")
    return {"expect": "ok", "artifact_digest": digest, "signature_status": sig_status, "provenance_status": prov_status,
            "signers": signers, "builder": builder, "platform_match": sorted(set(matched)),
            "vendor_linked": vendor_linked(m, decoded, pf)}  # v15


MANIFEST_SCHEMA = load_schema("schemas/formats/artifact-manifest.v1.schema.json")
DSSE_SCHEMA = load_schema("schemas/formats/dsse-artifact-statement.v1.schema.json")
TRUST_SCHEMA = load_schema("schemas/formats/trust-policy.v1.schema.json")
BUILD_RECORD_SCHEMA = load_schema("schemas/workspace/build-record.v1.schema.json")
# SEAM-16 0.9 §3.4.2 (`extension` and `$defs/privileges`) and §3.9.1 (the hook catalogue V10 reads)
EXT_SCHEMA = load_schema("schemas/records/ext-package-manifest.v1.schema.json")
HOOK_CATALOGUE = load_schema("schemas/records/ext-hook-catalogue.v1.json")
CAPABILITY_REGISTRY = load_schema("schemas/records/ext-capability-registry.v1.json")  # SEAM-16 §3.14.1 (v11)


# ---------------------------------------------------------------- fixture construction
def seed_key(label):
    sk = hashlib.sha256(label.encode()).digest()
    return sk, ed25519_public(sk)


PUB_SK, PUB_PK = seed_key("nv-stx fixture publisher key 1")
BLD_SK, BLD_PK = seed_key("nv-stx fixture builder key 1")
PUB_KID, BLD_KID = "fixture-publisher-1", "fixture-builder-1"
# a key no policy lists (WP-D0-02 task 5's wrong-signer negatives)
STRANGER_SK, STRANGER_PK = seed_key("nv-stx fixture stranger key 1")
STRANGER_KID = "stranger-publisher-1"
REV, TREE, LOCK = "0123456789abcdef0123456789abcdef01234567", "11" * 32, "22" * 32
RUSTC = "rustc 1.98.1 (48a229cea 2026-09-01)\nbinary: rustc\nhost: aarch64-unknown-linux-gnu\nrelease: 1.98.1"


def key_entry(kid, pk):
    return {"key_id": kid, "alg": "ed25519", "public_key": b64(pk), "fingerprint": "sha256:" + hashlib.sha256(pk).hexdigest()}


def policy(cls, keys=True, fixture_key_in_pre_release=False):
    pub_keys = [key_entry(PUB_KID, PUB_PK)] if keys or fixture_key_in_pre_release else []
    return {"schema": "nv-stx.trust-policy.v1", "policy_class": cls, "generation": 1, "roots": [],
            "publishers": [{"publisher_id": "fixture-publisher", "keys": pub_keys,
                            "allowed_kinds": ["core"], "allowed_classes": ["core"]}] if pub_keys else [],
            "builders": [{"builder_id": FIXTURE_BUILDER, "keys": [key_entry(BLD_KID, BLD_PK)],
                          "allowed_source_repos": [FIXTURE_REPO]}] if keys else [],
            "freshness": {"sequence": 1, "issued_at_s": NOW - 3600, "expires_at_s": NOW + 7 * 86400, "revoked_digests": [],
                          "revoked_keys": [], "min_security_version": {}},
            "freshness_max_age_s": 86400, "anti_rollback": {}}


PLATFORM = {"note": "fixture card facts modelled on fsp01 (BF3 B3220, Ubuntu 24.04, glibc 2.39); not a measurement",
            "deployment_profile": "bluefield", "triple": "aarch64-unknown-linux-gnu", "cpu_features": ["aes", "crc", "lse", "neon", "sha2"],
            "glibc": "2.39", "kernel": "6.8", "os": "ubuntu-24.04", "bsp": "BF-BSP-4.16.0", "doca": "3.5.0",
            "card": "bf3-b3220", "installed_abis": {"mgmt_api": ["1.0"], "supervisor": ["1.0"]},
            "installed_dependencies": [], "staging_budget_bytes": 2147483648}
# v12 (ruling R2): the host ABIs the nv-stx release defines, the staging basis, written from the seam text and never from
# the Rust constants it checks: mgmt_api is SEAM-17 §5's management API ABI "1.0"; worker_rpc is SEAM-16 §3.4.2's abi
# row, "<rpc_version>.0" while nvwk has one version (nvwk/1 => "1.0")
PLATFORM_RELEASE_ABIS = {"mgmt_api": ["1.0"], "worker_rpc": ["1.0"]}
ABIS_PLATFORM_RELEASE_FILE = "abis-platform-release.json"
# v12: the card fixture with a worker host (nv-stx-storage and the extension host) installed, so its installed basis
# carries worker_rpc too; every other fact is the card fixture's
WORKER_HOST_PLATFORM_FILE = "platform-fixture-worker-host.json"
WORKER_HOST_PLATFORM = dict(PLATFORM, note="the card fixture with a worker host installed (installed_abis gains "
                            "worker_rpc 1.0); not a measurement",
                            installed_abis=dict(PLATFORM["installed_abis"], worker_rpc=["1.0"]))
# SEAM-19 0.16 §3.28 (CT-DEP-71): generic-host nodes (no card, no BSP, no DOCA), selected by a run's "platform" key
GENERIC_PLATFORMS = {
    "platform-generic-x86_64-nvme.json": {
        "note": "fixture generic-host facts (x86_64, Ubuntu 22.04, glibc 2.35); not a measurement",
        "deployment_profile": "generic-host", "host_class": "generic-x86_64-nvme", "triple": "x86_64-unknown-linux-gnu",
        "cpu_features": ["aes", "avx2", "sse4.2"], "glibc": "2.35", "kernel": "6.8", "os": "ubuntu-22.04",
        "installed_abis": {"mgmt_api": ["1.0"], "supervisor": ["1.0"]}, "installed_dependencies": [],
        "staging_budget_bytes": 2147483648},
    "platform-generic-aarch64-nvme.json": {
        "note": "fixture generic-host facts (aarch64, Ubuntu 22.04, glibc 2.35); not a measurement",
        "deployment_profile": "generic-host", "host_class": "generic-aarch64-nvme", "triple": "aarch64-unknown-linux-gnu",
        "cpu_features": ["aes", "crc", "lse", "neon", "sha2"], "glibc": "2.35", "kernel": "6.8", "os": "ubuntu-22.04",
        "installed_abis": {"mgmt_api": ["1.0"], "supervisor": ["1.0"]}, "installed_dependencies": [],
        "staging_budget_bytes": 2147483648}}
# SEAM-19 0.32 §3.15 "Version facts" (CT-DEP-11): the card fixture with ONE fact changed each, so every DENY run differs
# from its PRESERVE run in that fact alone. The release-form values are the committed r2 BOM's
# (evidence/bom/bf3-b3220-fsp01-dev-r2/bom.json.raw: os.kernel 6.8.0-1030-bluefield, os.bsp 4.16.0.14075)
VERSION_FACT_PLATFORMS = {
    "platform-kernel-release.json": ("kernel", "6.8.0-1030-bluefield", "the r2 BOM's kernel release form"),
    "platform-kernel-rc.json": ("kernel", "6.8-rc1", "a prerelease kernel: reads as its release 6.8"),
    "platform-kernel-empty.json": ("kernel", "", "an unprobed kernel fact"),
    "platform-kernel-nonnumeric.json": ("kernel", "6.x", "a non-numeric kernel part"),
    "platform-kernel-empty-suffix.json": ("kernel", "6.8.0-", "a '-' with nothing after it"),
    "platform-glibc-empty.json": ("glibc", "", "an unprobed glibc fact"),
    "platform-glibc-suffixed.json": ("glibc", "2.39ubuntu", "a glibc with a suffix"),
    "platform-bsp-bom-form.json": ("bsp", "4.16.0.14075", "the r2 BOM's os.bsp form"),
}


def version_fact_platform(name):
    field, value, why = VERSION_FACT_PLATFORMS[name]
    return dict(PLATFORM, **{field: value, "note": f"fixture card facts with {field} = {value!r} ({why}); not a measurement"})


KREL, KRC, KEMPTY, KNONNUM, KEMPTYSFX = ("platform-kernel-release.json", "platform-kernel-rc.json", "platform-kernel-empty.json",
                                         "platform-kernel-nonnumeric.json", "platform-kernel-empty-suffix.json")
GEMPTY, GSFX, BSPBOM = "platform-glibc-empty.json", "platform-glibc-suffixed.json", "platform-bsp-bom-form.json"
GX86, GARM = "platform-generic-x86_64-nvme.json", "platform-generic-aarch64-nvme.json"
X86_TRIPLE = "x86_64-unknown-linux-gnu"


def elf_stub(machine=183, text=b"nv-stx fixture entrypoint\n"):
    h = bytearray(64)
    h[0:4] = b"\x7fELF"; h[4] = 2; h[5] = 1; h[6] = 1
    struct.pack_into("<HHI", h, 16, 2, machine, 1)
    return bytes(h) + text


def elf_stub_dyn(needed, interp=INTERP_OK + b"\0", strtab_vaddr=None, machine=183, verneed=None, soname=None):
    """An ELF64 LE (AArch64 unless `machine` says otherwise) with PT_LOAD over the file, PT_INTERP and PT_DYNAMIC
    (DT_NEEDED, DT_STRTAB, DT_STRSZ): the layout of a real dynamic entrypoint, small. vaddr = file offset. `verneed`,
    [(file, [version names])], adds a .gnu.version_r table and DT_VERNEED/DT_VERNEEDNUM (WP-D0-02 step 5). v15:
    `soname` adds a DT_SONAME after the DT_NEEDED entries (a shared object); None leaves the bytes as before."""
    nph = 3 if interp is not None else 2
    b = bytearray(64 + nph * 56)
    b[0:4] = b"\x7fELF"; b[4] = 2; b[5] = 1; b[6] = 1
    struct.pack_into("<HHI", b, 16, 3, machine, 1)
    struct.pack_into("<Q", b, 0x20, 64); struct.pack_into("<HH", b, 0x36, 56, nph)
    interp_off = len(b)
    if interp is not None: b += interp
    strtab_off = len(b); b += b"\0"
    offs = []
    for n in needed:
        offs.append(len(b) - strtab_off); b += n.encode() + b"\0"
    so_off = None
    if soname is not None:
        so_off = len(b) - strtab_off; b += soname.encode() + b"\0"
    vn_strs = []
    for f, names in verneed or []:
        fo = len(b) - strtab_off; b += f.encode() + b"\0"
        no = []
        for n in names: no.append(len(b) - strtab_off); b += n.encode() + b"\0"
        vn_strs.append((fo, no))
    strsz = len(b) - strtab_off
    b += bytes((-len(b)) % 8)
    vn_off = len(b)
    for i, (fo, no) in enumerate(vn_strs):
        last = i == len(vn_strs) - 1
        b += struct.pack("<HHIII", 1, len(no), fo, 16, 0 if last else 16 + 16 * len(no))
        for j, o in enumerate(no):
            b += struct.pack("<IHHII", 0, 0, 2 + j, o, 0 if j == len(no) - 1 else 16)
    dyn_off = len(b)
    for o in offs: b += struct.pack("<QQ", 1, o)
    if so_off is not None: b += struct.pack("<QQ", 14, so_off)
    b += struct.pack("<QQ", 5, strtab_off if strtab_vaddr is None else strtab_vaddr) + struct.pack("<QQ", 10, strsz)
    if verneed: b += struct.pack("<QQ", DT_VERNEED, vn_off) + struct.pack("<QQ", DT_VERNEEDNUM, len(vn_strs))
    b += struct.pack("<QQ", 0, 0)
    dyn_len = len(b) - dyn_off
    b += b"nv-stx dynamic fixture entrypoint\n"
    ph = lambda i, t, off, sz: struct.pack_into("<IIQQQQQQ", b, 64 + i * 56, t, 4, off, off, off, sz, sz, 8)  # noqa: E731
    ph(0, 1, 0, len(b)); ph(1, 2, dyn_off, dyn_len)
    if interp is not None: ph(2, 3, interp_off, len(interp))
    return bytes(b)


def build_record(ep_bytes, dirty=False, revision=REV, target="aarch64-unknown-linux-gnu", deployment_profile=None):
    x86 = target == X86_TRIPLE
    rec = {"schema": "nv-stx.workspace.build-record.v1", "artifact": "nv-stxctl-fixture", "package": "nv-stxctl-fixture",
           "version": "0.3.0", "artifact_class": "card", "profile": "release", "target": target,
           "cpu_baseline": "sse2" if x86 else "neon", "features": [],
           "source": {"revision": revision, "dirty": dirty, "tree_sha256": TREE},
           "lockfile_sha256": LOCK, "dependency_closure_sha256": "33" * 32,
           "toolchain": {"rustc": RUSTC, "cargo": "cargo 1.98.1", "host": target,
                         "linker": "cc" if x86 else "aarch64-linux-gnu-gcc 11.4.0"},
           "builder": {"image": "fixture", "network": "offline", "kind": "x86_64-native" if x86 else "native-aarch64"},
           "native_sdk": None,
           "binary": {"sha256": hashlib.sha256(ep_bytes).hexdigest(), "size_bytes": len(ep_bytes),
                      "build_id": "44" * 20, "elf_machine": "X86-64" if x86 else "AArch64", "glibc_max": "GLIBC_2.34",
                      "needed": ["libc.so.6", "libgcc_s.so.1"]},
           "debug": {"path": ".build-id/44/" + "44" * 19 + ".debug", "sha256": "55" * 32},
           "sbom": {"sha256": "66" * 32}, "unsafe_inventory": {"sha256": "77" * 32},
           "checks": {"cargo-deny": "pass", "elf": "pass"}}
    if deployment_profile is not None: rec["deployment_profile"] = deployment_profile  # SEAM-01 0.14 §3.22
    return jcs(rec)


class Art:
    """A fixture artifact; every knob is one property so each negative differs from its positive in one place."""
    def __init__(self, **kw):
        self.ep = kw.get("ep", elf_stub())
        self.ep_zstd = kw.get("ep_zstd", True)
        self.record = kw.get("record", None)
        self.files_extra = kw.get("files_extra", [])
        self.manifest_patch = kw.get("manifest_patch", {})
        self.sign = kw.get("sign", False)
        self.provenance = kw.get("provenance", False)
        self.release_mutator = kw.get("release_mutator", None)
        self.build_type = kw.get("build_type", BUILD_TYPE_XTASK_DIST)  # R37: the provenance buildType
        # the bytes at config.descriptor_path; a plugin carries a packed release descriptor instead (v11, V9)
        self.config = kw.get("config", jcs({"type": "object", "additionalProperties": False}))

    def files(self):
        rec = self.record if self.record is not None else build_record(self.ep)
        out = [("bin/nv-stxctl-fixture", self.ep, "0555", self.ep_zstd)]
        if self.record is not NO_RECORD:  # an artifact with no build-record file (records = [])
            out.append(("share/build-record.nv-stxctl-fixture.json", rec, "0444", False))
        out += [("share/sbom.cdx.json", jcs({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}), "0444", False),
                ("share/config.schema.json", self.config, "0444", False)]
        return out + self.files_extra

    def manifest(self, stored):
        files = []
        for path, data, mode, z in self.files():
            st = stored[path]
            e = {"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "mode": mode,
                 "encoding": "zstd" if z else "none"}
            if z: e.update(stored_size=len(st), stored_sha256=hashlib.sha256(st).hexdigest())
            files.append(e)
        m = {"schema": "nv-stx.artifact.v1", "artifact_kind": "core", "name": "nv-stx-fixture", "version": "0.3.0",
             "release_id": "fixture-0.3.0", "publisher": {"id": "fixture-publisher", "display": "nv-stx golden fixtures"},
             "execution_class": "core",
             "target": {"triple": "aarch64-unknown-linux-gnu", "cpu_features": ["neon"], "glibc_max": "2.35",
                        "kernel_min": "5.15", "os": [], "bsp": [], "cards": []},
             "abi": {"mgmt_api": "1.0"},
             "entrypoints": [{"name": "nv-stxctl-fixture", "path": "bin/nv-stxctl-fixture", "kind": "tool"}],
             "files": files, "dependencies": [], "privileges": {},
             "resources": {"memory_bytes": 16 << 20, "memlock_bytes": 0, "cpu_milli": 100, "hugepages_2m": 0, "disk_bytes": 0},
             "config": {"descriptor_path": "share/config.schema.json",
                        "schema_sha256": hashlib.sha256(self.config).hexdigest()},
             "build": {"source_revision": REV, "source_tree_sha256": TREE, "lockfile_sha256": LOCK, "toolchain_rustc": RUSTC,
                       "records": [{"entrypoint": "nv-stxctl-fixture", "path": "share/build-record.nv-stxctl-fixture.json"}]},
             "sbom": {"path": "share/sbom.cdx.json", "format": "cyclonedx-json"},
             "license": {"spdx": "LicenseRef-nv-stx-fixture", "redistribution": False},
             "development_only": False, "security_version": 1,
             "total_size_bytes": sum(len(stored[p]) for p, *_ in self.files())}
        for k, v in self.manifest_patch.items():
            if v is DEL: m.pop(k, None)
            elif callable(v): m[k] = v(m.get(k))
            else: m[k] = v
        return m

    def build(self):
        stored = {}
        for path, data, mode, z in self.files():
            stored[path] = zstd.compress(data, level=19) if z else data
        m = self.manifest(stored)
        mb = jcs(m)
        digest = "sha256:" + hashlib.sha256(mb).hexdigest()
        entries = [("nvx-layout", b"nvx 1\n"), ("manifest.json", mb)] + [(p, stored[p]) for p, *_ in self.files()]
        envs = []
        if self.sign:
            st = {"schema": "nv-stx.release-statement.v1", "artifact_digest": digest, "artifact_kind": m["artifact_kind"],
                  "name": m["name"], "version": m["version"], "security_version": m["security_version"], "release_id": m["release_id"]}
            if self.release_mutator: st = self.release_mutator(st)
            body = jcs(st)
            # WP-D0-02 task 5: "stranger" signs under an unlisted key ID, "wrong-key" under the publisher's listed ID
            signer = {"stranger": (STRANGER_KID, STRANGER_SK), "wrong-key": (PUB_KID, STRANGER_SK)}.get(self.sign, (PUB_KID, PUB_SK))
            env = json.loads(envelope(REL_TYPE, body, [signer]))
            if self.sign == "tamper":
                env["payload"] = b64(body.replace(b"fixture-0.3.0", b"fixture-0.3.9"))
            envs.append(jcs(env))
        if self.provenance:
            st = {"_type": "https://in-toto.io/Statement/v1",
                  "subject": [{"name": m["name"], "digest": {"sha256": digest[len("sha256:"):]}}],
                  "predicateType": "https://slsa.dev/provenance/v1",
                  "predicate": {"buildDefinition": {"buildType": self.build_type,
                                                    "externalParameters": {"source_repository": FIXTURE_REPO, "source_revision": REV}},
                                "runDetails": {"builder": {"id": FIXTURE_BUILDER}}}}
            envs.append(envelope(INTOTO_TYPE, jcs(st), [(BLD_KID, BLD_SK)]))
        entries += [("signatures/%03d.dsse.json" % i, e) for i, e in enumerate(envs)]
        return entries, digest


DEL = object()
NO_RECORD = object()  # Art(record=NO_RECORD): no build-record file


def assemble(entries, end=None):
    return b"".join(tar_entry(p, d) for p, d in entries) + (tar_end() if end is None else end)


def cases():
    """(name, description, bytes, runs) for every golden case; runs give mode, policy, now and expectation."""
    out = []
    def add(name, desc, blob, runs, digest=None):
        out.append((name, desc, blob, [dict(r, expected_digest=r.get("expected_digest", digest)) for r in runs]))
    dev = {"mode": "development", "policy": None}
    prod = {"mode": "production", "policy": "policy-fixture.json"}
    base_entries, base_digest = Art().build()
    add("valid-unsigned-development", "core artifact, zstd entrypoint, one build record, no signatures",
        assemble(base_entries), [dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified"),
                                 # SEAM-19 0.16 CT-DEP-71 DENY: the card artifact on a generic host of the same triple
                                 dict(dev, platform="platform-generic-aarch64-nvme.json", expect="DEP_TARGET_MISMATCH", step=5)],
        base_digest)
    se, sd = Art(sign=True, provenance=True).build()
    add("valid-signed-fixture", "release + provenance envelopes by the fixture publisher and builder keys", assemble(se), [
        dict(prod, expect="ok", signature_status="verified", provenance_status="verified"),
        dict(mode="development", policy="policy-fixture.json", expect="ok", signature_status="verified", provenance_status="verified"),
        dict(mode="development", policy=None, expect="ok", signature_status="not_required_development", provenance_status="unverified"),
        dict(mode="production", policy="policy-pre-release-empty.json", expect="DEP_SIGNER_NOT_TRUSTED", step=10,
             note="F83: a fixture-signed artifact under a pre-release policy")], sd)
    ue, ud = Art(provenance=True).build()
    add("unsigned-production", "provenance only, no release envelope", assemble(ue),
        [dict(prod, expect="DEP_SIGNATURE_REQUIRED", step=10), dict(dev, expect="ok", signature_status="not_required_development",
                                                                      provenance_status="unverified")], ud)
    te, td = Art(sign="tamper", provenance=True).build()
    add("tampered-release-statement", "release payload changed after signing", assemble(te),
        [dict(prod, expect="DEP_SIGNER_NOT_TRUSTED", step=10),
         dict(mode="development", policy="policy-fixture.json", expect="DEP_SIGNER_NOT_TRUSTED", step=10)], td)
    oe, od = Art(sign=True, provenance=True, release_mutator=lambda s: dict(s, artifact_digest="sha256:" + "ab" * 32)).build()
    add("statement-for-other-artifact", "validly signed statement naming another digest", assemble(oe),
        [dict(prod, expect="DEP_SIGNER_NOT_TRUSTED", step=10)], od)
    # WP-D0-02 task 5: wrong signer. A valid signature by a key no policy lists is skipped, so nothing is admitted; the
    # same key under the publisher's listed key ID fails that key's check
    xe, xd = Art(sign="stranger", provenance=True).build()
    add("unknown-signer", "a valid release signature by a key no policy lists", assemble(xe),
        [dict(prod, expect="DEP_SIGNER_NOT_TRUSTED", step=10),
         dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")], xd)
    we, wd = Art(sign="wrong-key", provenance=True).build()
    add("wrong-key-under-listed-id", "a release signature by another key under the publisher's listed key ID", assemble(we),
        [dict(prod, expect="DEP_SIGNER_NOT_TRUSTED", step=10)], wd)
    me, md = Art(sign=True).build()
    add("missing-provenance", "release envelope only", assemble(me), [dict(prod, expect="DEP_PROVENANCE_INVALID", step=11)], md)
    add("stale-trust-timestamp", "valid-signed-fixture bytes at a time after the trust timestamp expired", assemble(se),
        [dict(prod, now=NOW + 8 * 86400, expect="DEP_REVOCATION_STALE", step=12)], sd)
    two = se[:-1] + [("signatures/001.dsse.json", se[-2][1])]
    add("two-release-envelopes", "two envelopes of the release payload type", assemble(two),
        [dict(dev, expect=LAYOUT, step=2)], sd)
    # ---- container layout negatives (all derived from valid-unsigned-development)
    L = dict(dev, expect=LAYOUT, step=2)
    hdr = lambda e: assemble(base_entries[:2] + [e] + base_entries[2:])
    add("traversal-name", "an extra entry named ../escape", hdr(("../escape", b"x")), [L])
    add("absolute-name", "an extra entry named /etc/escape", hdr(("/etc/escape", b"x")), [L])
    def special(tf, link=""):
        return (b"".join(tar_entry(p, d) for p, d in base_entries[:2]) + tar_entry("bin/odd", b"", tf, link)
                + b"".join(tar_entry(p, d) for p, d in base_entries[2:]) + tar_end())
    add("symlink-entry", "a symbolic link entry", special(b"2", "/etc/passwd"), [L])
    add("hardlink-entry", "a hard link entry", special(b"1", "manifest.json"), [L])
    # WP-D0-02 task 5: oversize, a files table one entry over MAX_FILES (refused before any entry is read)
    pad = [{"path": "share/pad/%04d" % i, "size": 0, "sha256": hashlib.sha256(b"").hexdigest(), "mode": "0444",
            "encoding": "none"} for i in range(MAX_FILES + 1 - len(Art().files()))]
    oe2, _ = Art(manifest_patch={"files": lambda fs: fs + pad}).build()
    add("too-many-files", "a files table of MAX_FILES + 1 entries", assemble(oe2), [L])
    add("chardev-entry", "a character device entry", special(b"3"), [L])
    add("fifo-entry", "a FIFO entry", special(b"6"), [L])
    add("directory-entry", "a directory entry", special(b"5"), [L])
    add("gnu-longname", "a GNU long-name record", special(b"L"), [L])
    pg = b"".join(tar_entry(p, d) for p, d in base_entries[:2]) + pax_entry([("comment", "x")], b"g") + \
        b"".join(tar_entry(p, d) for p, d in base_entries[2:]) + tar_end()
    add("pax-global", "a pax global header", pg, [L])
    add("unlisted-file", "a regular file not listed in the manifest", hdr(("share/extra.txt", b"x")), [L])
    add("duplicate-file", "a listed file twice", assemble(base_entries[:3] + [base_entries[2]] + base_entries[3:]), [L])
    add("reordered-files", "two listed files swapped", assemble(base_entries[:2] + [base_entries[3], base_entries[2]] + base_entries[4:]), [L])
    add("missing-layout", "no nvx-layout entry", assemble(base_entries[1:]), [L])
    add("wrong-layout-version", "nvx-layout says nvx 2", assemble([("nvx-layout", b"nvx 2\n")] + base_entries[1:]), [L])
    add("trailing-garbage", "a non-zero byte after the end-of-archive blocks", assemble(base_entries, tar_end() + b"\x01" + bytes(511)), [L])
    # INV-DEP-53 (SEAM-19 0.5): the first padding byte after the 6-byte nvx-layout data (offset 512 + 6) set to 1;
    # the paired positive is valid-unsigned-development, byte-identical except for that byte
    padded = bytearray(assemble(base_entries))
    padded[512 + 6] = 1
    add("nonzero-entry-padding", "one non-zero byte in the padding after the nvx-layout entry", bytes(padded), [L])
    re_ = Art(manifest_patch={"files": lambda fs: [dict(f, size=f["size"] + 1) if f["path"] == "share/sbom.cdx.json" else f for f in fs]}).build()
    add("size-mismatch", "a listed size one byte larger than the tar entry", assemble(re_[0]), [L], re_[1])
    tw = Art(manifest_patch={"total_size_bytes": lambda t: t + 1}).build()
    add("wrong-total-size", "total_size_bytes one larger than the stored sizes", assemble(tw[0]), [L], tw[1])
    bomb = zstd.compress(bytes(1 << 20), level=19)
    be = Art(files_extra=[("share/bomb.bin", bytes(16), "0444", True)]).build()
    bomb_entries = [(p, bomb) if p == "share/bomb.bin" else (p, d) for p, d in be[0]]
    bm = json.loads(bomb_entries[1][1])
    for f in bm["files"]:
        if f["path"] == "share/bomb.bin":
            f.update(stored_size=len(bomb), stored_sha256=hashlib.sha256(bomb).hexdigest())
    bm["total_size_bytes"] = sum(len(d) for p, d in bomb_entries[2:])
    bomb_entries[1] = ("manifest.json", jcs(bm))
    add("zstd-expansion-bomb", "1 MiB of zeros compressed, declared size 16", assemble(bomb_entries), [L],
        "sha256:" + hashlib.sha256(jcs(bm)).hexdigest())
    # zstd window cap (container spec §4: at most 8 MiB, 2^23): hand-assembled frames, one raw block, no content size,
    # so the Window_Descriptor alone sets the window (0x68 = 2^23, 0x70 = 2^24)
    def window_case(name, desc, wd, runs):
        data = b"hello zstd window\n"
        frame = bytes.fromhex("28b52ffd") + bytes([0x00, wd]) + ((len(data) << 3) | 1).to_bytes(3, "little") + data
        frame_case(name, desc, data, frame, runs)

    def frame_case(name, desc, data, frame, runs):
        e, _ = Art(files_extra=[("share/window.bin", data, "0444", True)]).build()
        e = [(p, frame) if p == "share/window.bin" else (p, d) for p, d in e]
        m = json.loads(e[1][1])
        for f in m["files"]:
            if f["path"] == "share/window.bin":
                f.update(stored_size=len(frame), stored_sha256=hashlib.sha256(frame).hexdigest())
        m["total_size_bytes"] = sum(len(d) for p, d in e[2:])
        e[1] = ("manifest.json", jcs(m))
        add(name, desc, assemble(e), runs, "sha256:" + hashlib.sha256(jcs(m)).hexdigest())
    window_case("zstd-window-at-cap", "a zstd frame whose window is exactly 8 MiB (accepted)", 0x68,
                [dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")])
    window_case("zstd-window-too-large", "a zstd frame whose window is 16 MiB (bounded verifier memory)", 0x70, [L])

    # Single-segment frames (RFC 8878 §3.1.1.1.2) have no Window_Descriptor: the window is the frame content size.
    # Hand-assembled: FHD 0xA0 (4-byte Frame_Content_Size, Single_Segment_flag), then RLE blocks of at most 128 KiB,
    # so the content, the declared size and the FCS agree and the window is the only fault.
    def single_segment_frame(n):
        out, left = bytearray(bytes.fromhex("28b52ffd") + bytes([0xA0]) + n.to_bytes(4, "little")), n
        while left:
            k = min(left, 128 << 10)
            left -= k
            out += ((k << 3) | (1 << 1) | (0 if left else 1)).to_bytes(3, "little") + b"a"
        return bytes(out)
    frame_case("zstd-single-segment-at-cap", "a single-segment zstd frame whose content (its window) is exactly 8 MiB "
               "(accepted)", b"a" * (8 << 20), single_segment_frame(8 << 20),
               [dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")])
    frame_case("zstd-single-segment-too-large", "a single-segment zstd frame whose content (its window) is 8 MiB + 1 "
               "(bounded verifier memory)", b"a" * ((8 << 20) + 1), single_segment_frame((8 << 20) + 1), [L])
    nc = json.dumps(json.loads(base_entries[1][1]), indent=1).encode()
    add("non-canonical-manifest", "the same manifest pretty-printed (not JCS)", assemble([base_entries[0], ("manifest.json", nc)] + base_entries[2:]), [L])
    # RFC 7493 §2.1 (artifact-container.v1.md §3): an unpaired surrogate is not I-JSON. JCS cannot write these bytes, so
    # they are spliced into the canonical manifest: one in a value (high), one in an object key (low)
    mb = base_entries[1][1]
    for name, desc, old, new in (
            ("manifest-lone-surrogate", "publisher.display carries an unpaired high surrogate escape (\\ud800)",
             b'"display":"nv-stx golden fixtures"', b'"display":"nv-stx golden fixtures\\ud800"'),
            ("manifest-lone-low-surrogate-key", "an object key carries an unpaired low surrogate escape (\\udc00)",
             b'"display":', b'"display\\udc00":')):
        assert mb.count(old) == 1, name
        add(name, desc, assemble([base_entries[0], ("manifest.json", mb.replace(old, new))] + base_entries[2:]), [L])
    # noncharacters (RFC 7493 §2.1; SEAM-19 owner ruling (b)): canonical JCS manifests, so only the I-JSON rule decides;
    # each refused range is paired with an accepted neighbour, which also shows both JCS writers agree on raw UTF-8
    for name, ch, runs in (
            ("manifest-nonchar-fdd0", "﷐", [L]),
            ("manifest-nonchar-fffe", "￾", [L]),
            ("manifest-nonchar-10ffff", "\U0010ffff", [L]),
            ("manifest-char-fdcf", "﷏", [dict(dev, expect="ok", signature_status="not_required_development",
                                                   provenance_status="unverified")]),
            ("manifest-char-fffd", "�", [dict(dev, expect="ok", signature_status="not_required_development",
                                                   provenance_status="unverified")])):
        a = Art(manifest_patch={"publisher": {"id": "fixture-publisher", "display": f"nv-stx golden fixtures {ch}"}}).build()
        add(name, f"publisher.display ends in U+{ord(ch):04X}", assemble(a[0]), runs, a[1])
    # ---- step 3
    M = dict(dev, expect=MANIFEST, step=3)
    for name, patch, desc in [
            ("unknown-top-level-field", {"x_new_field": 1}, "an unknown top-level field"),
            ("unknown-critical-extension", {"extensions": {"x-future": {"critical": True, "value": 1}}}, "an unknown critical extension"),
            ("uppercase-dependency-digest", {"dependencies": [{"name": "nv-stx-shim", "artifact_kind": "native-dependency",
                                                               "artifact_digest": "sha256:" + "AB" * 32}]}, "an uppercase dependency digest")]:
        a = Art(manifest_patch=patch).build()
        add(name, desc, assemble(a[0]), [M], a[1])
    a = Art(manifest_patch={"extensions": {"x-future": {"critical": False, "value": {"note": "ignored"}}}}).build()
    add("unknown-noncritical-extension", "an unknown non-critical extension (accepted, preserved)", assemble(a[0]),
        [dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")], a[1])
    # ---- step 4
    D = dict(dev, expect=DIGEST, step=4)
    a = Art(manifest_patch={"files": lambda fs: [dict(f, sha256="00" * 32) if f["path"] == "share/sbom.cdx.json" else f for f in fs]}).build()
    add("file-digest-mismatch", "a listed sha256 that does not match the payload", assemble(a[0]), [D], a[1])
    a = Art(record=build_record(elf_stub(text=b"another binary\n"))).build()
    add("build-record-binary-mismatch", "the build record names another binary digest", assemble(a[0]), [D], a[1])
    a = Art(record=build_record(elf_stub(), revision="f" * 40)).build()
    add("build-record-revision-mismatch", "the build record's source revision differs from the manifest", assemble(a[0]), [D], a[1])
    # added with the Rust verifier (WP-M0-08 task 2, Rust part): the F24 cross-check found that a record must conform to
    # the whole SEAM-01 build-record.v1 schema, not only carry its top-level fields
    bad_rec = json.loads(build_record(elf_stub()))
    bad_rec["debug"]["path"] = "x.debug"
    a = Art(record=jcs(bad_rec)).build()
    add("build-record-schema-invalid", "the build record's debug.path violates the SEAM-01 build-record.v1 pattern", assemble(a[0]), [D], a[1])
    big_rec = json.loads(build_record(elf_stub()))
    big_rec["builder"]["image"] = "x" * (64 << 10)
    a = Art(record=jcs(big_rec)).build()
    add("build-record-too-large", "a schema-valid build record larger than 64 KiB", assemble(a[0]), [D], a[1])
    # SEAM-19 0.7 (INV-DEP-56, CT-DEP-69): SEAM-01 0.6's optional artifact_kind. "bin" is schema-valid and accepted;
    # "example" is schema-valid too but is test tooling (SEAM-01 INV-WS-50) and refused at step 4
    for kind, name, desc, runs in (
            ("bin", "build-record-kind-bin", "the build record says artifact_kind bin (SEAM-01 0.6; accepted)",
             [dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")]),
            ("example", "build-record-kind-example", "the build record says artifact_kind example (test tooling)", [D]),
            (None, "build-record-kind-null", "the build record says artifact_kind null (not in the schema enum)", [D])):
        kind_rec = json.loads(build_record(elf_stub()))
        kind_rec["artifact_kind"] = kind
        a = Art(record=jcs(kind_rec)).build()
        add(name, desc, assemble(a[0]), runs, a[1])
    add("artifact-digest-not-reserved", "valid bytes under a reservation for another digest", assemble(base_entries),
        [dict(D, expected_digest="sha256:" + "cd" * 32)], base_digest)
    # ---- steps 5, 9, 11, 14
    a = Art(sign=True, provenance=True, record=build_record(elf_stub(), dirty=True)).build()
    add("dirty-build-production", "signed with provenance; only the build record says dirty", assemble(a[0]),
        [dict(prod, expect="DEP_PROVENANCE_INVALID", step=11),
         dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")], a[1])
    a = Art(sign=True, provenance=True, manifest_patch={"development_only": True}).build()
    add("dev-only-production", "signed with provenance, development_only true", assemble(a[0]),
        [dict(prod, expect="DEP_DEV_ONLY_ARTIFACT", step=14),
         dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")], a[1])
    # ---- operator ruling q78: `debug-tool` is a retired artifact_kind (never reused); both verifiers refuse it at step 3
    a = Art(sign=True, provenance=True, manifest_patch={"artifact_kind": "debug-tool"}).build()
    add("retired-kind-debug-tool", "artifact_kind debug-tool, retired by operator ruling q78: refused at step 3 in both modes",
        assemble(a[0]), [dict(prod, expect=MANIFEST, step=3), dict(dev, expect=MANIFEST, step=3)], a[1])
    a = Art(manifest_patch={"target": lambda t: dict(t, glibc_max="2.40")}).build()
    add("target-glibc-too-new", "glibc_max 2.40 on a 2.39 card", assemble(a[0]), [dict(dev, expect="DEP_TARGET_MISMATCH", step=5)], a[1])
    # ---- SEAM-19 0.32 §3.15 "Version facts" (CT-DEP-11): the node's kernel and glibc facts are read strictly. Each run
    # differs from the card fixture in one fact (VERSION_FACT_PLATFORMS)
    vok = dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")
    vtm = dict(dev, expect="DEP_TARGET_MISMATCH", step=5)
    a = Art().build()
    add("node-version-facts", "kernel_min 5.15, glibc_max 2.35: the BOM kernel release form and a prerelease are read as "
        "their release; an empty, non-numeric or empty-suffix kernel and an empty or suffixed glibc are refused",
        assemble(a[0]), [dict(vok), dict(vok, platform=KREL), dict(vok, platform=KRC), dict(vtm, platform=KEMPTY),
                         dict(vtm, platform=KNONNUM), dict(vtm, platform=KEMPTYSFX), dict(vtm, platform=GEMPTY),
                         dict(vtm, platform=GSFX)], a[1])
    a = Art(manifest_patch={"target": lambda t: dict(t, kernel_min="6.9")}).build()
    add("node-kernel-release-too-old", "kernel_min 6.9 on a 6.8 kernel, in the fixture, BOM-release and prerelease forms",
        assemble(a[0]), [dict(vtm), dict(vtm, platform=KREL), dict(vtm, platform=KRC)], a[1])
    a = Art(manifest_patch={"target": lambda t: dict(t, kernel_min="6.8")}).build()
    add("node-kernel-release-at-minimum", "kernel_min 6.8 on a 6.8 kernel, in the fixture, BOM-release and prerelease forms",
        assemble(a[0]), [dict(vok), dict(vok, platform=KREL), dict(vok, platform=KRC)], a[1])
    a = Art(manifest_patch={"target": lambda t: dict(t, bsp=["BF-BSP-4.16.0"])}).build()
    add("target-bsp-label-vs-bom-form", "bsp [BF-BSP-4.16.0] matches only that exact label, never the BOM's 4.16.0.14075 "
        "(OD-DEP-35 (a), exact match)", assemble(a[0]), [dict(vok), dict(vtm, platform=BSPBOM)], a[1])
    x86 = elf_stub(machine=62)
    a = Art(ep=x86, record=build_record(x86)).build()
    add("x86-64-entrypoint", "the entrypoint is an x86-64 ELF", assemble(a[0]), [dict(dev, expect="DEP_TARGET_MISMATCH", step=5)], a[1])
    # ---- SEAM-19 0.16 §3.28.2 (D35 item 2): CT-DEP-71 host-class match, CT-DEP-72 ELF keyed by triple, and the
    # build-record profile binding; each DENY differs from a PRESERVE in one property (the platform or one field)
    gok = dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")
    TM = dict(dev, expect="DEP_TARGET_MISMATCH", step=5)
    x86_ep = elf_stub(machine=62)

    def generic_art(triple, ep, record_profile="generic-host", target_extra=None, **kw):
        tgt = {"triple": triple, "deployment_profile": "generic-host",
               "cpu_features": ["sse4.2"] if triple == X86_TRIPLE else ["neon"], "glibc_max": "2.35",
               "kernel_min": "5.15", "os": [], "bsp": [], "cards": []}
        tgt.update(target_extra or {})
        return Art(ep=ep, record=build_record(ep, target=triple, deployment_profile=record_profile),
                   manifest_patch={"target": tgt}, **kw).build()
    a = generic_art(X86_TRIPLE, x86_ep)
    add("generic-x86-64-valid", "a generic-host x86_64 artifact: installs on a generic-x86_64-nvme node only",
        assemble(a[0]), [dict(gok, platform=GX86), dict(TM), dict(TM, platform=GARM)], a[1])
    # S1.7's bed proof (XO, 7 November 2026): the same generic-host x86_64 artifact under the production envelopes of
    # valid-signed-fixture (release by the fixture publisher, provenance by the fixture builder)
    a = generic_art(X86_TRIPLE, x86_ep, sign=True, provenance=True)
    add("generic-x86-64-signed-fixture", "a generic-host x86_64 artifact with the fixture publisher's release and provenance envelopes",
        assemble(a[0]), [dict(prod, platform=GX86, expect="ok", signature_status="verified", provenance_status="verified"),
                         dict(prod, expect="DEP_TARGET_MISMATCH", step=5)], a[1])
    a = generic_art("aarch64-unknown-linux-gnu", elf_stub())
    add("generic-aarch64-valid", "a generic-host aarch64 artifact: installs on a generic-aarch64-nvme node only",
        assemble(a[0]), [dict(gok, platform=GARM), dict(TM), dict(TM, platform=GX86)], a[1])
    a = Art(ep=x86_ep, record=build_record(x86_ep, target=X86_TRIPLE),
            manifest_patch={"target": lambda t: dict(t, triple=X86_TRIPLE, cpu_features=[])}).build()
    add("bluefield-x86-64-pair", "a (bluefield, x86_64) manifest: not an allowed pair",
        assemble(a[0]), [dict(TM), dict(TM, platform=GX86)], a[1])
    a = generic_art(X86_TRIPLE, x86_ep, target_extra={"cards": ["bf3-b3220"]})
    add("generic-host-with-cards", "a generic-host target naming a card", assemble(a[0]), [dict(TM, platform=GX86)], a[1])
    a = generic_art(X86_TRIPLE, x86_ep, target_extra={"doca": "3.5.0"})
    add("generic-host-with-doca", "a generic-host target naming a DOCA version", assemble(a[0]), [dict(TM, platform=GX86)], a[1])
    x86_dyn = elf_stub_dyn(["libc.so.6", "libgcc_s.so.1"], interp=TRIPLES[X86_TRIPLE][1] + b"\0", machine=62)
    a = generic_art(X86_TRIPLE, x86_dyn)
    add("generic-x86-64-dynamic", "a dynamic x86-64 entrypoint naming /lib64/ld-linux-x86-64.so.2 (accepted)",
        assemble(a[0]), [dict(gok, platform=GX86)], a[1])
    a = generic_art(X86_TRIPLE, elf_stub())
    add("aarch64-entrypoint-under-x86-manifest", "an AArch64 ELF under a generic-host x86_64 manifest",
        assemble(a[0]), [dict(TM, platform=GX86)], a[1])
    a = generic_art(X86_TRIPLE, elf_stub_dyn(["libc.so.6"], machine=62))
    add("x86-64-interp-aarch64-loader", "an x86-64 entrypoint naming the aarch64 loader",
        assemble(a[0]), [dict(dev, platform=GX86, expect="DEP_SOURCE_ARTIFACT_REJECTED", step=9)], a[1])
    a = Art(manifest_patch={"target": lambda t: dict(t, triple="riscv64gc-unknown-linux-gnu")}).build()
    add("target-triple-riscv64", "a triple outside the closed list", assemble(a[0]), [dict(dev, expect=MANIFEST, step=3)], a[1])
    a = Art(manifest_patch={"target": lambda t: dict(t, deployment_profile="dpu")}).build()
    add("target-profile-unknown", "a deployment_profile outside bluefield and generic-host", assemble(a[0]),
        [dict(dev, expect=MANIFEST, step=3)], a[1])
    a = Art(record=build_record(elf_stub(), deployment_profile="generic-host")).build()
    add("build-record-profile-mismatch", "a generic-host build record under a bluefield manifest",
        assemble(a[0]), [dict(dev, expect=DIGEST, step=4)], a[1])
    a = generic_art("aarch64-unknown-linux-gnu", elf_stub(), record_profile=None)
    add("build-record-profile-absent-under-generic", "a build record with no profile (bluefield) under a generic-host manifest",
        assemble(a[0]), [dict(dev, platform=GARM, expect=DIGEST, step=4)], a[1])
    a = Art(files_extra=[("share/vendor.crate", b"crate bytes", "0444", False)]).build()
    add("crate-file", "a .crate file in the payload", assemble(a[0]), [dict(dev, expect="DEP_SOURCE_ARTIFACT_REJECTED", step=9)], a[1])
    sh = b"#!/bin/sh\necho installed\n"
    a = Art(ep=sh, ep_zstd=False, record=build_record(sh)).build()
    add("install-script", "the entrypoint is a shell script", assemble(a[0]), [dict(dev, expect="DEP_SOURCE_ARTIFACT_REJECTED", step=9)], a[1])
    # ---- SEAM-19 0.9, CT-DEP-48 (INV-DEP-10, INV-DEP-49)
    ok = dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")

    def with_unit(name, kind="core", exec_class="core"):
        text = b"[Unit]\nDescription=nv-stx fixture unit\n"
        path = "share/units/" + name
        return Art(files_extra=[(path, text, "0444", False)],
                   manifest_patch={"units": [{"unit": name, "path": path, "sha256": hashlib.sha256(text).hexdigest()}],
                                   "artifact_kind": kind, "execution_class": exec_class}).build()
    a = with_unit("nv-stx-fixture.timer")
    add("systemd-timer-unit", "a systemd timer unit (not a .service/.socket/.slice/.path name)", assemble(a[0]),
        [dict(dev, expect=MANIFEST, step=3)], a[1])
    a = with_unit("nv-stx-helper.path")
    add("path-unit-in-core", "a .path trigger unit in a core artifact (accepted)", assemble(a[0]), [ok], a[1])
    a = with_unit("nv-stx-fixture.path", kind="data-service", exec_class="data-service")
    add("path-unit-in-data-service", "a .path trigger unit outside the core", assemble(a[0]),
        [dict(dev, expect="DEP_PRIVILEGE_EXCEEDED", step=8)], a[1])
    for name, desc, ep, runs in (
            ("dynamic-entrypoint", "a dynamic entrypoint: libc, libgcc_s, the aarch64 glibc loader (accepted)",
             elf_stub_dyn(["libc.so.6", "libgcc_s.so.1"]), [ok]),
            # WP-D0-02 (XO ruling, 7 November 2026): step 5 reads the GLIBC versions the entrypoint needs (DT_VERNEED).
            # ALLOW: needs at most GLIBC_2.34 (= its build record, below the manifest's 2.35 and the card's 2.39);
            # GLIBC_PRIVATE and GCC_3.0 are not glibc release versions
            ("glibc-need-within-target", "an entrypoint needing GLIBC_2.17 and GLIBC_2.34 (accepted)",
             elf_stub_dyn(["libc.so.6", "libgcc_s.so.1"], verneed=[("libgcc_s.so.1", ["GCC_3.0"]),
                                                                   ("libc.so.6", ["GLIBC_2.17", "GLIBC_2.34", "GLIBC_PRIVATE"])]),
             [ok]),
            # DENY: the manifest (2.35) understates a GLIBC_2.38 need; the card has 2.39, so only the need is caught
            ("glibc-need-above-manifest", "an entrypoint needing GLIBC_2.38 under glibc_max 2.35",
             elf_stub_dyn(["libc.so.6"], verneed=[("libc.so.6", ["GLIBC_2.17", "GLIBC_2.38"])]),
             [dict(dev, expect="DEP_TARGET_MISMATCH", step=5)]),
            # DENY: the build record (GLIBC_2.34) understates a GLIBC_2.35 need the manifest admits
            ("glibc-need-above-record", "an entrypoint needing GLIBC_2.35 whose build record says GLIBC_2.34",
             elf_stub_dyn(["libc.so.6"], verneed=[("libc.so.6", ["GLIBC_2.35"])]),
             [dict(dev, expect="DEP_TARGET_MISMATCH", step=5)]),
            ("interpreter-needed", "the entrypoint links libpython (DT_NEEDED)",
             elf_stub_dyn(["libc.so.6", "libpython3.12.so.1.0"]), [dict(dev, expect="DEP_SOURCE_ARTIFACT_REJECTED", step=9)]),
            ("interp-custom-loader", "PT_INTERP names a loader other than /lib/ld-linux-aarch64.so.1",
             elf_stub_dyn(["libc.so.6"], interp=b"/opt/x/ld.so\0"), [dict(dev, expect="DEP_SOURCE_ARTIFACT_REJECTED", step=9)]),
            ("dynamic-strtab-unmapped", "DT_STRTAB outside every PT_LOAD (malformed dynamic section)",
             elf_stub_dyn(["libc.so.6"], strtab_vaddr=0x7FFF0000), [dict(dev, expect="DEP_SOURCE_ARTIFACT_REJECTED", step=9)])):
        a = Art(ep=ep, record=build_record(ep)).build()
        add(name, desc, assemble(a[0]), runs, a[1])
    # SEAM-16 V10 and V12 (step 8): a bucket plugin that passes both, then one defect per case. Every
    # EXT_PACKAGE_REJECTED run names its §3.6 `subcode`, so a V10 failure reported as V12, or V12 reported first, is
    # caught by ct_dep_11 (which refuses such a run without one)
    def plugin(ext_edit=None, priv_edit=None, art=None, desc=None, **patch):
        # v8 (SEAM-19 0.18): a full, schema-valid and V10-consistent bucket plugin, SEAM-16's own fixture with its
        # hand-written privileges (not computed here), plus a second error declaration the V12 cases edit.
        # v11: it carries the packed configless descriptor (or `desc`, a descriptor object), and config.schema_sha256
        # is the descriptor's schema_digest (SEAM-19 §3.14 `config`), so V9 passes
        d = packed_descriptor() if desc is None else desc
        art = dict({"config": jcs(d)}, **(art or {}))  # an explicit art["config"] replaces the descriptor bytes
        patch.setdefault("config", {"descriptor_path": "share/config.schema.json",
                                    "schema_sha256": d["schema_digest"][len("sha256:"):]})
        full = load_schema("schemas/records/fixtures/ext/package-manifest/valid/bucket-plugin-full.json")
        ext, priv = full["extension"], full["privileges"]
        ext["errors"] = [{"code": "dataset.missing", "kind": "validation_failed", "retry": "no",
                          "message": "dataset-id is required"},
                         {"code": "sink_down", "kind": "dependency_unavailable", "retry": "backoff",
                          "message": "audit sink unavailable"}]
        if ext_edit: ext_edit(ext)
        if priv_edit: priv_edit(priv)
        p = {"artifact_kind": "plugin", "execution_class": "processing-worker", "extension": ext, "privileges": priv,
             "entrypoints": lambda eps: [dict(e, kind="worker") for e in eps]}
        p.update(patch)
        return Art(manifest_patch=p, **art).build()  # v9: `art` sets the entrypoint, files or record
    def ext_rejected(subcode): return [dict(dev, expect="EXT_PACKAGE_REJECTED", step=8, subcode=subcode)]
    V10, V12 = ext_rejected("manifest_inconsistent"), ext_rejected("error_declaration_invalid")
    TXT = ext_rejected("declared_text_invalid")
    FLW, UND = ext_rejected("foreign_language_worker"), ext_rejected("undeclared_native_dependency")  # v9, V8
    # v11: every step-8 check is implemented, so a plugin that passes them all is admitted
    PASS8 = [dict(dev, expect="ok", signature_status="not_required_development", provenance_status="unverified")]
    TENANT = dict(dev, authority="tenant", ceilings="ceilings-tenant.json")
    def tenant_rejected(subcode, ceilings="ceilings-tenant.json"):
        return dict(dev, authority="tenant", ceilings=ceilings, expect="EXT_PACKAGE_REJECTED", step=8, subcode=subcode)
    D9, AUTH = ext_rejected("descriptor_invalid"), tenant_rejected("class_not_permitted")
    def provider_fixture(name):
        # SEAM-16's own valid provider fixture: its extension and privileges replace the bucket plugin's
        f = load_schema(f"schemas/records/fixtures/ext/package-manifest/valid/{name}.json")
        def ext(e): e.clear(); e.update(f["extension"])
        def priv(p): p.clear(); p.update(f["privileges"])
        return dict(ext_edit=ext, priv_edit=priv, artifact_kind=f["artifact_kind"], execution_class=f["execution_class"],
                    entrypoints=lambda eps: [dict(e, kind="service") for e in eps])
    DIG, CAP, RES = ext_rejected("schema_digest_mismatch"), ext_rejected("capability_ceiling"), ext_rejected("resource_ceiling")
    def add_capability(name, version="1"):
        def ext(e): e["capabilities"].append({"name": name, "version": version, "reason": "fixture"})
        def priv(p): p.update(capabilities=sorted(set(p["capabilities"]) | {name}))
        return ext, priv
    def string_field(**extra):
        return {"type": "object", "additionalProperties": False,
                "properties": {"label": dict({"type": "string", "maxLength": 64}, **extra)}}
    def exact_fields(**over):  # v13: `over` replaces members of the decimal field's x-nv-stx-exact-number
        kw = dict({"kind": "decimal", "minimum": "0", "maximum": "1", "step": "0.05", "step_base": "0"}, **over)
        return {"type": "object", "additionalProperties": False,
                "properties": {"ratio": {"type": "string", "maxLength": 16, "x-nv-stx-exact-number": kw},
                               "batch": {"type": "integer", "minimum": 2, "maximum": 4096,
                                         "x-nv-stx-step": {"size": "2", "base": "0"}}}}
    def native(name, soname):
        return lambda e: e.update(native_dependencies=[{"name": name, "soname": soname, "version": "1.0.0",
                                                        "sha256": "ab" * 32, "qualification_ref": "fixture-qualification"}])
    S3 = [dict(dev, expect=MANIFEST, step=3)]  # v8: the SEAM-16 schema and the v1 registries refuse at step 3
    def first_error(**kv): return lambda e: e["errors"][0].update(kv)
    def hook(name, **kv):
        return lambda e: next(d for d in e["hooks"] if d["hook"] == name).update(kv)
    def failure(name, policy):
        return lambda e: next(f for f in e["failure_modes"] if f["hook"] == name).update(
            on_timeout=policy, on_error=policy, on_crash=policy)
    # v13 (WP-D2-02 slice 7): `decls` as extension.metrics (none: no metrics member), with metric.emit requested
    # (in extension and in the privileges projection) when `emit`
    TWO_METRICS = (("rows_seen", "counter", "rows the validator read"), ("queue_depth", "gauge", "rows waiting"))
    def metrics(*decls, emit=True):
        ext_add, priv_add = add_capability("metric.emit")
        def ext(e):
            if emit: ext_add(e)
            if decls: e["metrics"] = [{"name": n, "kind": k, "help": h} for n, k, h in decls]
        return dict(ext_edit=ext, priv_edit=priv_add if emit else None)
    for name, desc, a, runs in (
            ("plugin-v10-v12-pass", "a bucket plugin that passes every step-8 check (v11): admitted under node authority "
             "and under tenant authority with a tenant ceiling equal to the node's; refused with no ceilings, and under "
             "tenant authority without a tenant ceiling (capability_ceiling, fail closed)", plugin(),
             PASS8 + [dict(PASS8[0], **TENANT), dict(dev, ceilings="none", expect="EXT_PACKAGE_REJECTED", step=8,
                                                     subcode="capability_ceiling"),
                      tenant_rejected("capability_ceiling", ceilings="ceilings-node.json")]),
            # v11: V9, the packed descriptor (SEAM-17 §3.16.2) against the admission subset
            ("plugin-v9-schema-sha256-mismatch", "config.schema_sha256 is not the descriptor's schema_digest",
             plugin(config=lambda c: dict(c, schema_sha256="00" * 32)), DIG),
            ("plugin-v9-scopes-digest-mismatch", "the descriptor's schema_digest (which the manifest repeats) is not "
             "the SHA-256 of JCS(scopes)", plugin(desc=packed_descriptor(schema_digest="sha256:" + "ab" * 32)), DIG),
            ("plugin-v9-subset-pass", "a non-configless descriptor inside the subset (one bounded string): passes V9",
             plugin(desc=packed_descriptor(string_field(), configless=False)), PASS8),
            ("plugin-v9-pattern", "the same descriptor with a `pattern` keyword (regular expressions are refused)",
             plugin(desc=packed_descriptor(string_field(pattern="^a+$"), configless=False)), D9),
            ("plugin-v9-ref", "the same descriptor with a `$ref`",
             plugin(desc=packed_descriptor(string_field(**{"$ref": "#/x"}), configless=False)), D9),
            ("plugin-v9-unknown-keyword", "the same descriptor with an unknown keyword (v13: x-nv-stx-step belongs to "
             "integer fields, never a string)",
             plugin(desc=packed_descriptor(string_field(**{"x-nv-stx-step": 1}), configless=False)), D9),
            # v13: exact numbers (SEAM-17 §3.16.4): a canonical-string decimal field and an integer x-nv-stx-step
            ("plugin-v9-exact-number-pass", "a decimal exact-number string field (canonical inclusive bounds 0..1, step "
             "0.05 from 0) and an integer field with x-nv-stx-step {size 2, base 0} inside 2..4096: passes V9",
             plugin(desc=packed_descriptor(exact_fields(), configless=False)), PASS8),
            ("plugin-v9-exact-number-bounds-order", "the same descriptor with the decimal field's minimum \"2\" above "
             "its maximum \"1\"", plugin(desc=packed_descriptor(exact_fields(minimum="2"), configless=False)), D9),
            ("plugin-v9-exact-number-unknown-member", "the same descriptor with a member the keyword does not name "
             "(exclusive_maximum): refused, never ignored",
             plugin(desc=packed_descriptor(exact_fields(exclusive_maximum="1"), configless=False)), D9),
            ("plugin-v9-exact-number-non-canonical", "the same descriptor with the non-canonical bound \"1.50\" (a "
             "redundant trailing zero)", plugin(desc=packed_descriptor(exact_fields(maximum="1.50"), configless=False)),
             D9),
            ("plugin-v9-not-a-descriptor", "the configless schema itself where the packed descriptor belongs",
             plugin(art={"config": jcs({"type": "object", "additionalProperties": False})}, desc=packed_descriptor()), D9),
            # v11: V11, the capability and resource ceilings (registry §3.14.1; interim maxima §3.30, OD-EXT-34 (a))
            ("plugin-v11-unknown-capability", "a capability the registry does not list",
             plugin(ext_edit=add_capability("source.teleport")[0], priv_edit=add_capability("source.teleport")[1]), CAP),
            ("plugin-v11-capability-version", "a registered capability at a version the registry does not have",
             plugin(ext_edit=lambda e: e["capabilities"][0].update(version="2")), CAP),
            ("plugin-v11-pids-33", "worker_resources.pids 33, one above the sandbox maximum 32",
             plugin(ext_edit=lambda e: e["worker_resources"].update(pids=33)), RES),
            ("plugin-v11-pids-32", "worker_resources.pids 32, at the sandbox maximum: admitted",
             plugin(ext_edit=lambda e: e["worker_resources"].update(pids=32)), PASS8),
            ("plugin-v11-memory", "resources.memory_bytes one above 256 MiB",
             plugin(resources=lambda r: dict(r, memory_bytes=(256 << 20) + 1)), RES),
            ("plugin-v11-tenant-narrowed", "the tenant's own ceiling lacks source.read: admitted for the node, refused "
             "for the tenant (node ∩ tenant)", plugin(),
             PASS8 + [tenant_rejected("capability_ceiling", ceilings="ceilings-tenant-narrow.json")]),
            # v11: V10's authority half (class_not_permitted) and V11's tenant exclusion of privileged capabilities
            ("plugin-tenant-privileged-capability", "native.map-window (never via tenant approval): admitted for the "
             "node, refused for the tenant by V11 (the tenant ceiling excludes it)",
             plugin(ext_edit=add_capability("native.map-window")[0], priv_edit=add_capability("native.map-window")[1]),
             PASS8 + [tenant_rejected("capability_ceiling")]),
            ("plugin-tenant-privileged-class", "a data-path-provider (a privileged class): admitted for the node, "
             "refused for the tenant", plugin(**provider_fixture("data-path-provider-static")), PASS8 + [AUTH]),
            ("plugin-tenant-unsafe-exception", "an unsafe exception: admitted for the node, refused for the tenant",
             plugin(ext_edit=lambda e: e["unsafe_inventory"].update(forbid_unsafe=False),
                    priv_edit=lambda p: p.update(unsafe_exception=True)), PASS8 + [AUTH]),
            ("plugin-tenant-native-unqualified", "a declared native dependency: admitted for the node, refused for the "
             "tenant until the node has system-qualified it",
             plugin(ext_edit=native("libfoo", "libfoo.so.1")),
             PASS8 + [AUTH, dict(PASS8[0], authority="tenant", ceilings="ceilings-tenant-qualified.json")]),
            ("plugin-no-extension", "a plugin artifact without an extension object", plugin(extension=DEL), V10),
            ("plugin-class-mismatch", "a provider whose extension.class is bucket-plugin",
             plugin(artifact_kind="provider", execution_class="data-path-provider"), V10),
            ("plugin-privileges-not-projection", "a capability requested in privileges only",
             plugin(priv_edit=lambda p: p.update(capabilities=["native.op:sha256", "source.read", "source.write"])), V10),
            ("plugin-privileges-not-canonical", "privileges lists out of code-point order",
             plugin(priv_edit=lambda p: p.update(capabilities=["source.read", "native.op:sha256"])), V10),
            ("plugin-no-unsafe-inventory", "an extension without unsafe_inventory (refused, not read as no exception;"
             " v8: the schema requires it, step 3)", plugin(ext_edit=lambda e: e.pop("unsafe_inventory")), S3),
            ("plugin-unsafe-exception-as-integer", "privileges.unsafe_exception 0 instead of false (v8: a schema type"
             " error, step 3)", plugin(priv_edit=lambda p: p.update(unsafe_exception=0)), S3),
            ("plugin-error-code-syntax", "an error code with an upper-case letter (v8: the schema pattern, step 3)",
             plugin(ext_edit=first_error(code="Dataset.missing")), S3),
            ("plugin-error-code-duplicate", "two declarations of one code",
             plugin(ext_edit=lambda e: e["errors"][1].update(code="dataset.missing")), V12),
            ("plugin-error-kind-kernel-only", "a kernel-only kind (fenced) (v8: the schema enum, step 3)",
             plugin(ext_edit=first_error(kind="fenced")), S3),
            ("plugin-error-retry-unknown", "a retry class SEAM-20 §3.10 does not define (v8: the schema enum, step 3)",
             plugin(ext_edit=first_error(retry="always")), S3),
            ("plugin-error-message-format-char", "a zero-width space (U+200B, Cf) in a message",
             plugin(ext_edit=first_error(message="dataset-id​ is required")), V12),
            ("plugin-error-message-placeholder", "a {param} placeholder in a message",
             plugin(ext_edit=first_error(message="dataset {id} is required")), V12),
            ("plugin-error-message-too-long", "a 257-byte message (v8: over the schema's 256-character maxLength, step 3)",
             plugin(ext_edit=first_error(message="x" * 257)), S3),
            ("plugin-v10-and-v12-fail", "both checks fail: V10 is reported (the §3.6 order); v8 uses a duplicate code,"
             " schema-valid, since a kernel-only kind is now a step-3 schema refusal",
             plugin(ext_edit=lambda e: e["errors"][1].update(code="dataset.missing"),
                    priv_edit=lambda p: p.update(egress_profiles=[])), V10),
            # v8 (SEAM-19 0.18): step 3, the SEAM-16 schema and the v1 registries
            ("plugin-extension-unknown-key", "an extension key the schema does not define",
             plugin(ext_edit=lambda e: e.update(plugin_debug=True)), S3),
            ("plugin-privileges-unknown-key", "a privileges key the schema does not define",
             plugin(priv_edit=lambda p: p.update(root=True)), S3),
            ("plugin-required-feature", "a required_features entry (v1 defines none)",
             plugin(ext_edit=lambda e: e.update(required_features=["vendor.feature"])), S3),
            ("plugin-critical-extension", "a critical extension.extensions entry (unknown)",
             plugin(ext_edit=lambda e: e["extensions"].update({"vendor.must": {"critical": True, "value": 1}})), S3),
            # v8: the SEAM-16 0.9 V10 cross-field rules
            ("plugin-provider-process-hosting", "a bucket-plugin hosted as provider-process",
             plugin(ext_edit=lambda e: e["hosting"].update(modes=["provider-process"])), V10),
            ("plugin-required-gate-skip-on-timeout", "a required gate (put.admit) given skip-on-timeout: it would fail open",
             plugin(ext_edit=failure("put.admit", "skip-on-timeout")), V10),
            ("plugin-best-effort-required", "get.completed declared required in mode best-effort (that class has no"
             " required set)", plugin(ext_edit=hook("get.completed", required=True)), V10),
            ("plugin-bundle-hooks-mismatch", "bundle core also lists object.validate, which names bundle scan",
             plugin(ext_edit=lambda e: next(b for b in e["bundles"] if b["id"] == "core").update(
                 hooks=["put.admit", "object.validate"])), V10),
            # v8: the SEAM-16 0.9 V12 author-text rule
            ("plugin-reason-bidi-override", "a capability reason with U+202E (right-to-left override, Cf)",
             plugin(ext_edit=lambda e: e["capabilities"][0].update(reason="read the ‮candidate")), TXT),
            # v13 (WP-D2-02 slice 7): extension.metrics, the approved set of host method 0x000A
            ("plugin-metrics-pass", "two declared metrics (a counter and a gauge) with metric.emit requested: admitted "
             "under node and tenant authority", plugin(**metrics(*TWO_METRICS)), PASS8 + [dict(PASS8[0], **TENANT)]),
            ("plugin-metrics-duplicate-name", "one metric name declared twice (a counter and a gauge)",
             plugin(**metrics(*TWO_METRICS, ("rows_seen", "gauge", "again"))), V10),
            ("plugin-metric-emit-without-metrics", "metric.emit requested with no metrics member",
             plugin(**metrics()), V10),
            ("plugin-metrics-without-metric-emit", "two declared metrics without metric.emit requested",
             plugin(**metrics(*TWO_METRICS, emit=False)), V10),
            ("plugin-metric-reserved-prefix", "a metric named nvstx_rows (the platform's reserved prefix)",
             plugin(**metrics(("nvstx_rows", "counter", "rows"))), V10),
            ("plugin-metric-name-syntax", "a metric name with an upper-case letter (the schema pattern, step 3)",
             plugin(**metrics(("Rows_seen", "counter", "rows"))), S3),
            ("plugin-metrics-65", "65 declared metrics, one over the schema's maxItems 64 (step 3)",
             plugin(**metrics(*((f"m{i}", "gauge", "m") for i in range(65)))), S3),
            ("plugin-metric-help-placeholder", "a metric help with a {param} placeholder",
             plugin(**metrics(("rows_seen", "counter", "rows {n} seen"))), TXT),
            ("plugin-metric-help-bidi-override", "a metric help with U+202E (right-to-left override, Cf)",
             plugin(**metrics(("rows_seen", "counter", "rows ‮seen"))), TXT),
            # v9 (SEAM-19 0.19, SEAM-16 0.11 §3.6.1, CT-EXT-83): V8's byte rules, first in step 8; each refusal paired
            # with an acceptance that passes the later checks too (v11: admitted, `ok`)
            ("plugin-v8-no-build-record", "an entrypoint no build.records[] entry binds: not first-party Rust (a)",
             plugin(art={"record": NO_RECORD}, build=lambda b: dict(b, records=[])), FLW),
            ("plugin-v8-cxx-runtime-undeclared", "DT_NEEDED libstdc++.so.6, not declared (b)",
             plugin(art={"ep": elf_stub_dyn(["libc.so.6", "libstdc++.so.6"])}), FLW),
            ("plugin-v8-cxx-runtime-declared", "DT_NEEDED libstdc++.so.6, declared with that exact soname: passes V8 (b)",
             plugin(art={"ep": elf_stub_dyn(["libc.so.6", "libstdc++.so.6"])},
                    ext_edit=native("libstdcxx", "libstdc++.so.6")), PASS8),
            ("plugin-v8-undeclared-native", "DT_NEEDED libfoo.so.1, not declared (c)",
             plugin(art={"ep": elf_stub_dyn(["libc.so.6", "libfoo.so.1"])}), UND),
            ("plugin-v8-declared-native", "DT_NEEDED the base set (libc, libm, the aarch64 loader) and libfoo.so.1, "
             "declared: passes V8 (c)",
             plugin(art={"ep": elf_stub_dyn(["libc.so.6", "libm.so.6", "ld-linux-aarch64.so.1", "libfoo.so.1"])},
                    ext_edit=native("libfoo", "libfoo.so.1")), PASS8),
            ("plugin-v8-native-near-miss", "DT_NEEDED libfoo.so.1 with libfoo.so.2 declared: sonames match exactly (c)",
             plugin(art={"ep": elf_stub_dyn(["libc.so.6", "libfoo.so.1"])},
                    ext_edit=native("libfoo", "libfoo.so.2")), UND),
            ("plugin-v8-other-triple-loader", "DT_NEEDED ld-linux-x86-64.so.2 under an aarch64 target: not in its base "
             "set (c)", plugin(art={"ep": elf_stub_dyn(["libc.so.6", "ld-linux-x86-64.so.2"])}), UND),
            ("plugin-v8-data-script", "a data/ file starting #! (d)",
             plugin(art={"files_extra": [("data/run.sh", b"#!/bin/sh\nexit 0\n", "0444", False)]}), FLW),
            ("plugin-v8-data-elf", "a data/ file starting with the ELF magic (d)",
             plugin(art={"files_extra": [("data/blob.bin", elf_stub(), "0444", False)]}), FLW),
            ("plugin-v8-data-other", "a data/ file of other bytes (# without !): passes V8 (d)",
             plugin(art={"files_extra": [("data/rules.txt", b"#rules\n", "0444", False)]}), PASS8),
            # v12 (ruling R2; ADMIN §5.2 L196, L200): a dev0-noop-like plugin whose only abi key is worker_rpc, as
            # `nv-stx-plugin pack` writes it. On the card fixture (no worker host installed) it stages against the
            # platform release's host ABIs, is refused at step 6 against the installed host's, and passes that basis
            # once a worker host is installed
            ("plugin-worker-rpc", "a plugin declaring only abi.worker_rpc 1.0 (as pack writes it): admitted on the "
             "platform-release basis (staging) on a node with no worker host; refused at step 6 on the installed-host "
             "basis there (installation); admitted on the installed-host basis once a worker host is installed",
             plugin(abi={"worker_rpc": "1.0"}),
             [dict(PASS8[0], abi_basis="platform_release"),
              dict(dev, expect="DEP_ABI_INCOMPATIBLE", step=6),
              dict(PASS8[0], platform=WORKER_HOST_PLATFORM_FILE)])):
        add(name, desc, assemble(a[0]), runs, a[1])
    # v13 (append-only): SEAM-19 §3.15 step 7 with a non-empty set. The plugin differs from plugin-v10-v12-pass in its
    # release_id alone; the profile pins its digest. DENY: the card fixture lists nothing installed, so the profile is
    # DEP_DEPENDENCY_MISSING at step 7. ALLOW: the same bytes on the card fixture with the plugin's digest installed
    a = plugin(release_id=DEP_PLUGIN_RELEASE)
    add(DEP_PLUGIN_CASE, "a bucket plugin, the dependency dependency-supplied-profile pins (v13): admitted with or "
        "without itself installed", assemble(a[0]), PASS8 + [dict(PASS8[0], platform=DEP_PLATFORM_FILE)], a[1])
    a = Art(manifest_patch={"artifact_kind": "profile", "execution_class": "profile", "release_id": DEP_PROFILE_RELEASE,
                            "dependencies": [{"name": "nv-stx-fixture", "artifact_kind": "plugin",
                                              "artifact_digest": dependency_digest(a[1])}]}).build()
    add("dependency-supplied-profile", "a profile pinning dependency-supplied-plugin's digest (v13): refused at step 7 "
        "on a node without it, admitted on one that has it", assemble(a[0]),
        [dict(dev, expect="DEP_DEPENDENCY_MISSING", step=7),
         dict(dev, platform=DEP_PLATFORM_FILE, expect="ok", signature_status="not_required_development",
              provenance_status="unverified")], a[1])
    # v15 (append-only): SEAM-19 §3.28.2 step 7 (D35 item 2), vendor-pinned names on a generic-host x86_64 artifact on
    # the generic-x86_64-nvme node. The rule covers the core kinds only (CORE_KINDS; owner ruling nv-stx with the XO,
    # 12 Nov 2026): each core DENY is paired with a PRESERVE differing in the pinned name alone, and the provider and
    # native-dependency cases carry pinned names and pass step 7
    P7 = dict(dev, platform=GX86, expect="DEP_PRIVILEGE_EXCEEDED", step=7)
    GOK = dict(gok, platform=GX86)
    DS = {"artifact_kind": "data-service", "execution_class": "data-service"}
    # a provider is SEAM-16's own valid product-service provider (its extension and privileges pass step 3)
    prov = load_schema("schemas/records/fixtures/ext/package-manifest/valid/product-service-provider-process.json")
    PROV = {k: prov[k] for k in ("artifact_kind", "execution_class", "extension", "privileges")}
    def ndep(name): return {"artifact_kind": "native-dependency", "execution_class": "data-service", "name": name}
    def dep(name, kind="native-dependency"): return {"dependencies": [{"name": name, "artifact_kind": kind,
                                                                       "artifact_digest": "sha256:" + "ab" * 32}]}
    def g7(patch, ep=x86_ep, files_extra=(), **art):
        tgt = {"triple": X86_TRIPLE, "deployment_profile": "generic-host", "cpu_features": ["sse4.2"],
               "glibc_max": "2.35", "kernel_min": "5.15", "os": [], "bsp": [], "cards": []}
        return Art(ep=ep, record=build_record(ep, target=X86_TRIPLE, deployment_profile="generic-host"),
                   manifest_patch=dict(patch, target=tgt), files_extra=list(files_extra), **art).build()
    def so(soname, needed=("libc.so.6",), machine=62, **kw):
        return elf_stub_dyn(list(needed), interp=None, machine=machine, soname=soname, **kw)
    x86_loader = TRIPLES[X86_TRIPLE][1] + b"\0"
    for name, desc, a, runs in (
            # core DENY and their PRESERVE pairs
            ("generic-step7-dependency-pinned", "a generic-host data-service pinning the native-dependency "
             "libdoca-common (the artifact-name form of libdoca_common): DEP_PRIVILEGE_EXCEEDED at step 7 (a)",
             g7(dict(DS, **dep("libdoca-common"))), [P7]),
            ("generic-step7-dependency-third-party-pinned", "a generic-host data-service pinning a third-party-runtime "
             "named libibverbs: refused at step 7 whatever the dependency's kind (a)",
             g7(dict(DS, **dep("libibverbs", "third-party-runtime"))), [P7]),
            ("generic-step7-dependency-unpinned", "the same data-service pinning libzstd: past the vendor-pins rule, "
             "refused at step 7 only because the dependency is not installed",
             g7(dict(DS, **dep("libzstd"))), [dict(dev, platform=GX86, expect="DEP_DEPENDENCY_MISSING", step=7)]),
            ("generic-step7-dependency-soname-text", "a dependency named libdoca_common.so.2: not an artifact name "
             "(^[a-z0-9-]{1,64}$), refused at step 3 before any vendor-pins check",
             g7(dict(DS, **dep("libdoca_common.so.2"))), [dict(dev, platform=GX86, expect=MANIFEST, step=3)]),
            ("generic-step7-data-service-ships-pinned-name", "a generic-host data-service shipping a file named "
             "libcuobjserver.so.2 (not an ELF): refused at step 7 on the base name (c)",
             g7(DS, files_extra=[("lib/libcuobjserver.so.2", b"fixture payload, not an ELF\n", "0444", False)]), [P7]),
            ("generic-step7-data-service-renamed-soname", "a generic-host data-service shipping lib/libfoo.so.1 whose "
             "DT_SONAME is libdoca_dma.so.2: refused at step 7 (c)",
             g7(DS, files_extra=[("lib/libfoo.so.1", so("libdoca_dma.so.2"), "0444", False)]), [P7]),
            ("generic-step7-data-service-unreadable", "a generic-host data-service shipping an ELF whose DT_STRTAB is "
             "outside every PT_LOAD: its names cannot be checked, refused at step 7 (fail closed)",
             g7(DS, files_extra=[("lib/libbar.so.1", so("libbar.so.1", strtab_vaddr=0x70000000), "0444", False)]),
             [P7]),
            ("generic-step7-entrypoint-needs-pinned", "a generic-host data-service whose x86-64 entrypoint has DT_NEEDED "
             "libibverbs.so.1: refused at step 7 (c)",
             g7(DS, ep=elf_stub_dyn(["libc.so.6", "libibverbs.so.1"], interp=x86_loader, machine=62)), [P7]),
            ("generic-step7-data-service-needs-libnuma", "a generic-host data-service whose x86-64 entrypoint has "
             "DT_NEEDED libnuma.so.1 (excluded from the set by the owner ruling): admitted",
             g7(DS, ep=elf_stub_dyn(["libc.so.6", "libnuma.so.1"], interp=x86_loader, machine=62)),
             [dict(GOK, vendor_linked=False)]),
            # ALLOW: the non-core kinds pass step 7 whatever they carry or link
            ("generic-step7-provider-needs-libibverbs", "a generic-host provider whose x86-64 entrypoint has DT_NEEDED "
             "libibverbs.so.1: not a core kind, so step 7 passes; V8 then refuses the undeclared library at step 8",
             g7(PROV, ep=elf_stub_dyn(["libc.so.6", "libibverbs.so.1"], interp=x86_loader, machine=62)),
             [dict(dev, platform=GX86, expect="EXT_PACKAGE_REJECTED", step=8, subcode="undeclared_native_dependency")]),
            ("generic-step7-native-dep-ships-cuobjserver", "a generic-host native-dependency shipping a file named "
             "libcuobjserver.so.2 (not an ELF): not a core kind, admitted",
             g7(ndep("cuobject-server"), files_extra=[("lib/libcuobjserver.so.2", b"fixture payload, not an ELF\n",
                                                       "0444", False)]), [dict(GOK, vendor_linked=True)]),
            ("generic-step7-native-dep-renamed-soname", "a generic-host native-dependency shipping lib/libfoo.so.1 whose "
             "DT_SONAME is libdoca_dma.so.2: not a core kind, admitted",
             g7(ndep("libfoo"), files_extra=[("lib/libfoo.so.1", so("libdoca_dma.so.2"), "0444", False)]),
             [dict(GOK, vendor_linked=True)]),
            ("generic-step7-native-dep-unreadable", "a generic-host native-dependency shipping an ELF whose DT_STRTAB is "
             "outside every PT_LOAD: not a core kind, so step 7 never reads it; admitted",
             g7(ndep("libbar"), files_extra=[("lib/libbar.so.1", so("libbar.so.1", strtab_vaddr=0x70000000), "0444",
                                              False)]), [dict(GOK, vendor_linked=True)]),
            ("generic-step7-native-dep-libzstd", "a generic-host native-dependency libzstd shipping lib/libzstd.so.1 "
             "(DT_SONAME libzstd.so.1, DT_NEEDED libc.so.6): admitted",
             g7(ndep("libzstd"), files_extra=[("lib/libzstd.so.1", so("libzstd.so.1"), "0444", False)]),
             [dict(GOK, vendor_linked=False)]),
            ("bluefield-step7-native-dep-pinned", "a bluefield native-dependency shipping lib/libcuobjserver.so.2 "
             "(DT_SONAME libcuobjserver.so.2, DT_NEEDED libibverbs.so.1): admitted on the card, no step-7 refusal",
             Art(manifest_patch=ndep("cuobject-server"),
                 files_extra=[("lib/libcuobjserver.so.2", so("libcuobjserver.so.2", ("libc.so.6", "libibverbs.so.1"),
                                                             machine=183), "0444", False)]).build(),
             [dict(gok, vendor_linked=True)])):
        add(name, desc, assemble(a[0]), runs, a[1])
    # v15, the XO's ruling of 12 Nov 2026: rule (c) through the dependencies, transitively, whatever their kind or
    # name. Each native-dependency's own verification reports vendor_linked; the platform files list them installed,
    # with (VL) and without (UL) the agent's vendor-linked set, so every refusal differs from its paired admission in
    # that set alone. rdma-helper and verbs-wrap NEED libibverbs.so.1; storage-helper is clean but pins verbs-wrap
    # (transitive); numa-helper NEEDs only libnuma.so.1
    def depd(name, digest, kind="native-dependency"):
        return {"dependencies": [{"name": name, "artifact_kind": kind, "artifact_digest": digest}]}
    VL, UL = dict(gok, platform=VL_PLATFORM_FILE), dict(gok, platform=UL_PLATFORM_FILE)
    VL7, MISSING = dict(P7, platform=VL_PLATFORM_FILE), dict(dev, platform=GX86, expect="DEP_DEPENDENCY_MISSING", step=7)
    verbs_so = lambda soname: so(soname, ("libc.so.6", "libibverbs.so.1"))  # noqa: E731
    a = g7(ndep("rdma-helper"), files_extra=[("lib/librdmahelper.so.1", verbs_so("librdmahelper.so.1"), "0444", False)])
    _VL_DIGESTS["rdma-helper"] = a[1]
    add("generic-step7-native-dep-needs-libibverbs", "a generic-host native-dependency rdma-helper (not a pinned "
        "name) shipping lib/librdmahelper.so.1 with DT_NEEDED libibverbs.so.1: admitted, and its outcome is vendor_linked",
        assemble(a[0]), [dict(GOK, vendor_linked=True), dict(VL, vendor_linked=True)], a[1])
    a = g7(dict(DS, **depd("rdma-helper", _VL_DIGESTS["rdma-helper"])))
    add("generic-step7-data-service-pins-linked-dep", "a generic-host data-service pinning rdma-helper: refused at step "
        "7 when the agent's vendor-linked set holds its digest; admitted (not vendor_linked) with the same dependency "
        "installed and the set empty; DEP_DEPENDENCY_MISSING where nothing is installed",
        assemble(a[0]), [VL7, dict(UL, vendor_linked=False), MISSING], a[1])
    pd = packed_descriptor()  # V9: a provider carries the packed configless descriptor, as plugin() does
    a = g7(dict(PROV, config={"descriptor_path": "share/config.schema.json",
                              "schema_sha256": pd["schema_digest"][len("sha256:"):]},
                **depd("rdma-helper", _VL_DIGESTS["rdma-helper"])), config=jcs(pd))
    add("generic-step7-provider-pins-linked-dep", "a generic-host provider pinning rdma-helper with the agent's set "
        "holding its digest: not a core kind, so step 7 passes; admitted, and its own outcome is vendor_linked",
        assemble(a[0]), [dict(VL, vendor_linked=True)], a[1])
    a = g7(ndep("verbs-wrap"), files_extra=[("lib/libverbswrap.so.1", verbs_so("libverbswrap.so.1"), "0444", False)])
    _VL_DIGESTS["verbs-wrap"] = a[1]
    add("generic-step7-native-dep-verbs-wrap", "a generic-host native-dependency verbs-wrap shipping "
        "lib/libverbswrap.so.1 with DT_NEEDED libibverbs.so.1: admitted, vendor_linked", assemble(a[0]),
        [dict(GOK, vendor_linked=True)], a[1])
    a = g7(dict(ndep("storage-helper"), **depd("verbs-wrap", _VL_DIGESTS["verbs-wrap"])),
           files_extra=[("lib/libstoragehelper.so.1", so("libstoragehelper.so.1"), "0444", False)])
    _VL_DIGESTS["storage-helper"] = a[1]
    add("generic-step7-native-dep-transitive", "a generic-host native-dependency storage-helper whose own files are "
        "clean, pinning verbs-wrap: vendor_linked when the set holds verbs-wrap (transitive), not when it is empty",
        assemble(a[0]), [dict(VL, vendor_linked=True), dict(UL, vendor_linked=False), MISSING], a[1])
    a = g7(dict(DS, **depd("storage-helper", _VL_DIGESTS["storage-helper"])))
    add("generic-step7-data-service-pins-transitive-dep", "a generic-host data-service pinning storage-helper, which "
        "pins verbs-wrap: refused at step 7 when the set holds storage-helper's digest; admitted with the set empty",
        assemble(a[0]), [VL7, dict(UL, vendor_linked=False)], a[1])
    a = g7(ndep("numa-helper"), files_extra=[("lib/libnumahelper.so.1", so("libnumahelper.so.1", ("libc.so.6",
                                                                                                  "libnuma.so.1")),
                                              "0444", False)])
    _VL_DIGESTS["numa-helper"] = a[1]
    add("generic-step7-native-dep-needs-libnuma", "a generic-host native-dependency numa-helper shipping "
        "lib/libnumahelper.so.1 with DT_NEEDED libnuma.so.1 only: admitted, not vendor_linked", assemble(a[0]),
        [dict(GOK, vendor_linked=False), dict(VL, vendor_linked=False)], a[1])
    a = g7(dict(DS, **depd("numa-helper", _VL_DIGESTS["numa-helper"])))
    add("generic-step7-data-service-pins-numa-dep", "a generic-host data-service pinning numa-helper (libnuma.so.1 "
        "only), with the agent's set holding every linked dependency but not numa-helper: admitted",
        assemble(a[0]), [dict(VL, vendor_linked=False)], a[1])
    return out


# v15 (the XO's ruling of 12 Nov 2026): the generic-host x86_64 node with the step-7 native-dependencies installed,
# with the vendor-linked set the agent builds from their own outcomes (VL) and with an empty one (UL)
VL_PLATFORM_FILE = "platform-generic-x86_64-vendor-linked.json"
UL_PLATFORM_FILE = "platform-generic-x86_64-vendor-unlinked.json"
_VL_DIGESTS = {}


def vendor_linked_files():
    """v15: the two platform files of the vendor-linked dependency cases, from the digests cases() records."""
    if not _VL_DIGESTS: cases()
    d = _VL_DIGESTS
    installed = sorted(d.values())
    base = dict(GENERIC_PLATFORMS["platform-generic-x86_64-nvme.json"], installed_dependencies=installed)
    linked = sorted(d[n] for n in ("rdma-helper", "verbs-wrap", "storage-helper"))
    return {VL_PLATFORM_FILE: dict(base, note="fixture generic-host facts with the step-7 native-dependencies "
                                   "installed; vendor_linked_dependencies is the set the agent builds from their own "
                                   "outcomes; not a measurement", vendor_linked_dependencies=linked),
            UL_PLATFORM_FILE: dict(base, note="the same node with the same dependencies installed and an empty "
                                   "vendor-linked set; not a measurement", vendor_linked_dependencies=[])}


# v13: the dependency pair's release IDs, case name and platform file (the card fixture with the plugin installed)
DEP_PLUGIN_RELEASE, DEP_PROFILE_RELEASE = "fixture-dep-plugin-0.3.0", "fixture-dep-profile-0.3.0"
DEP_PLUGIN_CASE, DEP_PLATFORM_FILE = "dependency-supplied-plugin", "platform-fixture-dependency.json"
_DEP_DIGEST = []


def dependency_digest(digest):
    """v13: records the dependency plugin's digest as cases() builds it, for the platform file."""
    _DEP_DIGEST[:] = [digest]
    return digest


def dependency_files():
    """v13: the card fixture with dependency-supplied-plugin installed; every other fact is the card fixture's."""
    if not _DEP_DIGEST: cases()
    return {DEP_PLATFORM_FILE: dict(PLATFORM, note="the card fixture with dependency-supplied-plugin installed "
                                    "(installed_dependencies lists its digest); not a measurement",
                                    installed_dependencies=list(_DEP_DIGEST))}


def ceilings_files():
    """v11: the ceilings files runs name (`ceilings`): the interim node ceilings, and three with a tenant ceiling."""
    node = interim_node_ceilings()
    tenant = dict(node, tenant=node["node"])
    narrow = dict(node, tenant={"capabilities": {c: [n for n in ns if n != "source.read"]
                                                 for c, ns in node["node"]["capabilities"].items()},
                                "worker": node["node"]["worker"]})
    qualified = dict(tenant, system_qualified_native=["ab" * 32])  # the sha256 the native() fixtures declare
    return {"ceilings-node.json": node, "ceilings-tenant.json": tenant, "ceilings-tenant-narrow.json": narrow,
            "ceilings-tenant-qualified.json": qualified}


def abi_files():
    """v12: the platform release's host ABIs (the staging basis) and the card fixture with a worker host installed."""
    return {ABIS_PLATFORM_RELEASE_FILE: PLATFORM_RELEASE_ABIS, WORKER_HOST_PLATFORM_FILE: WORKER_HOST_PLATFORM}


def policies():
    return {"policy-fixture.json": (policy("fixture"), "ok"),
            "policy-pre-release-empty.json": (policy("pre-release", keys=False), "ok"),
            "policy-pre-release-with-fixture-key.json": (policy("pre-release", keys=False, fixture_key_in_pre_release=True), "policy_invalid")}


# ---------------------------------------------------------------- commands
def run_case(blob, run, d):
    pol = None
    if run.get("policy"):
        with open(os.path.join(d, run["policy"]), "rb") as f:
            pol = load_policy(ijson_loads(f.read()))
    with open(os.path.join(d, run.get("platform", "platform-fixture.json")), "rb") as f:  # SEAM-19 0.16 CT-DEP-71
        pf = ijson_loads(f.read())
    # v11: the installing authority (default node) and the ceilings file (default the interim node ceilings; "none"
    # passes none, which refuses every plugin)
    ceil_file = run.get("ceilings", "ceilings-node.json")
    ceilings = None
    if ceil_file != "none":
        with open(os.path.join(d, ceil_file), "rb") as f:
            ceilings = ijson_loads(f.read())
    # v12: the ABI basis (default the installed host's: the platform file's installed_abis)
    basis, release_abis = run.get("abi_basis", "installed_host"), None
    if basis == "platform_release":
        with open(os.path.join(d, ABIS_PLATFORM_RELEASE_FILE), "rb") as f:
            release_abis = ijson_loads(f.read())
    elif basis != "installed_host":
        raise ValueError(f"unknown abi_basis {basis!r}")
    try:
        return verify(blob, run["mode"], pol, pf, run.get("now", NOW), run.get("expected_digest"),
                      run.get("authority", "node"), ceilings, release_abis)
    except Reject as e:
        return {"expect": e.code, "step": e.step, "detail": str(e), "message": e.msg}


def generate(d):
    version = seam_version()  # first: a missing catalogue version writes nothing
    os.makedirs(d, exist_ok=True)
    for name, (p, _) in policies().items():
        with open(os.path.join(d, name), "wb") as f: f.write(jcs(p) + b"\n")
    with open(os.path.join(d, "platform-fixture.json"), "wb") as f: f.write(jcs(PLATFORM) + b"\n")
    for name, p in GENERIC_PLATFORMS.items():
        with open(os.path.join(d, name), "wb") as f: f.write(jcs(p) + b"\n")
    for name in VERSION_FACT_PLATFORMS:
        with open(os.path.join(d, name), "wb") as f: f.write(jcs(version_fact_platform(name)) + b"\n")
    for name, c in ceilings_files().items():
        with open(os.path.join(d, name), "wb") as f: f.write(jcs(c) + b"\n")
    for name, c in abi_files().items():  # v12
        with open(os.path.join(d, name), "wb") as f: f.write(jcs(c) + b"\n")
    for name, c in dependency_files().items():  # v13
        with open(os.path.join(d, name), "wb") as f: f.write(jcs(c) + b"\n")
    for name, c in vendor_linked_files().items():  # v15
        with open(os.path.join(d, name), "wb") as f: f.write(jcs(c) + b"\n")
    with open(os.path.join(d, "policies.expect.json"), "wb") as f:
        f.write(jcs({"schema": "nv-stx.fixture.policy-expect.v1", "policies": {n: e for n, (_, e) in policies().items()}}) + b"\n")
    for name, desc, blob, runs in cases():
        with open(os.path.join(d, name + ".nvx"), "wb") as f: f.write(blob)
        meta = {"schema": "nv-stx.fixture.nvx-expect.v1", "reference": f"tools/fixture-ref/nvx.py v{REFERENCE_VERSION}",
                "seam": "SEAM-19", "seam_version": version, "description": desc,
                "runs": [{k: v for k, v in r.items() if v is not None} for r in runs]}
        if name.startswith("plugin-"):  # V12's Cf rule reads Python's Unicode tables: pin the version they came from
            meta["unidata_version"] = unicodedata.unidata_version
        with open(os.path.join(d, name + ".expect.json"), "wb") as f: f.write(jcs(meta) + b"\n")
    print(f"wrote {len(cases())} cases and {len(policies())} policies to {d}")


def catalogue_version(seam):
    """The `version` of `seam` in schemas/workspace/seam-catalogue.toml (SEAM-01 §3.8), the source every seam-version
    stamp must equal; None if the seam is not listed."""
    import tomllib
    with open(os.path.join(ROOT, "schemas", "workspace", "seam-catalogue.toml"), "rb") as f:
        return next((s.get("version") for s in tomllib.load(f).get("seam", []) if s.get("id") == seam), None)


def seam_version():
    """The SEAM-19 version every expect file carries: the catalogue's, fail closed when it is missing (never null)."""
    v = catalogue_version("SEAM-19")
    if not isinstance(v, str) or not re.fullmatch(r"\d+\.\d+", v):
        raise SystemExit(f"nvx.py: SEAM-19 has no MAJOR.MINOR version in seam-catalogue.toml (got {v!r})")
    return v


def check(d):
    fails, runs = [], 0
    # every expect file carries the SEAM-19 version of the tree (a SEAM-01 derived region the stamp PR moves with the
    # catalogue); one that differs from the catalogue is a hand edit or a missed stamp
    want_version = seam_version()
    with open(os.path.join(d, "policies.expect.json"), "rb") as f:
        pexp = ijson_loads(f.read())["policies"]
    for name, want in pexp.items():
        with open(os.path.join(d, name), "rb") as f:
            raw = ijson_loads(f.read())
        try:
            load_policy(raw); got = "ok"
        except PolicyInvalid:
            got = "policy_invalid"
        runs += 1
        if got != want: fails.append(f"{name}: policy load {got}, want {want}")
    for name, c in ceilings_files().items():  # v11: the ceilings files are this reference's output, byte for byte
        with open(os.path.join(d, name), "rb") as f:
            if f.read() != jcs(c) + b"\n": fails.append(f"{name}: differs from the reference's ceilings (regenerate)")
    for name, c in abi_files().items():  # v12: so are the ABI-basis files
        with open(os.path.join(d, name), "rb") as f:
            if f.read() != jcs(c) + b"\n": fails.append(f"{name}: differs from the reference's ABI facts (regenerate)")
    for name, c in dependency_files().items():  # v13: and the dependency platform file
        with open(os.path.join(d, name), "rb") as f:
            if f.read() != jcs(c) + b"\n": fails.append(f"{name}: differs from the reference's dependency facts (regenerate)")
    for name, c in vendor_linked_files().items():  # v15: and the vendor-linked platform files
        with open(os.path.join(d, name), "rb") as f:
            if f.read() != jcs(c) + b"\n": fails.append(f"{name}: differs from the reference's vendor-linked facts (regenerate)")
    names = sorted(n[:-len(".expect.json")] for n in os.listdir(d) if n.endswith(".expect.json") and n != "policies.expect.json")
    for name in names:
        with open(os.path.join(d, name + ".nvx"), "rb") as f: blob = f.read()
        with open(os.path.join(d, name + ".expect.json"), "rb") as f: meta = ijson_loads(f.read())
        if meta.get("seam") != "SEAM-19" or meta.get("seam_version") != want_version:
            fails.append(f"{name}: seam {meta.get('seam')!r} version {meta.get('seam_version')!r}, want SEAM-19 "
                         f"{want_version!r} (the catalogue); a hand edit or a missed stamp (cargo xtask seam-stamp)")
        if meta.get("unidata_version", unicodedata.unidata_version) != unicodedata.unidata_version:
            fails.append(f"{name}: generated with Unicode {meta['unidata_version']}, this Python has "
                         f"{unicodedata.unidata_version}; the V12 Cf answer may differ (regenerate deliberately)")
            continue
        for run in meta["runs"]:
            runs += 1
            got = run_case(blob, run, d)
            for k in ("expect", "step", "signature_status", "provenance_status", "vendor_linked"):  # v15: vendor_linked
                if k in run and got.get(k) != run[k]:
                    fails.append(f"{name} [{run['mode']}/{run.get('policy')}]: {k}={got.get(k)!r}, want {run[k]!r} ({got.get('detail', '')})")
            if run["expect"] == "EXT_PACKAGE_REJECTED" and "subcode" not in run:
                fails.append(f"{name}: an EXT_PACKAGE_REJECTED run without a subcode")
            if "subcode" in run and not got.get("message", "").startswith(run["subcode"] + ":"):
                fails.append(f"{name}: message {got.get('message', '')!r} is not subcode {run['subcode']}")
            if run["expect"] == "ok" and run.get("expected_digest") and got.get("artifact_digest") != run["expected_digest"]:
                fails.append(f"{name}: digest {got.get('artifact_digest')} != {run['expected_digest']}")
            # falsification: one flipped byte in each region of a positive must change the outcome (a rejection, or a
            # signature/provenance status that is no longer `verified`). Signature bytes carry no evidence in a run
            # without a trust policy (development ignores them by design), so that region is skipped there.
            if run["expect"] == "ok":
                for label, off in flip_points(blob):
                    if label == "signature" and not run.get("policy"): continue
                    mutated = bytearray(blob); mutated[off] ^= 0x01
                    r2 = run_case(bytes(mutated), run, d)
                    runs += 1
                    same = all(r2.get(k) == got.get(k) for k in ("expect", "signature_status", "provenance_status"))
                    if same: fails.append(f"{name} [{run['mode']}/{run.get('policy')}]: flipping {label} byte {off} changed nothing")
    print(f"checked {len(names)} cases, {runs} runs (incl. falsification), {len(fails)} failures")
    for f in fails: print("FAIL", f)
    return 1 if fails else 0


def flip_points(blob):
    """Offsets of: the first header's checksum field, the first entry-padding byte (after the 6-byte nvx-layout data;
    INV-DEP-53), a manifest byte, a file payload byte, and a signature byte."""
    pts, off, idx = [("tar header checksum", 148), ("entry padding", 512 + 6)], 0, 0
    while off + 512 <= len(blob) and blob[off:off + 512] != bytes(512):
        size = int(blob[off + 124:off + 136].rstrip(b"\0 ") or b"0", 8)
        name = blob[off:off + 100].split(b"\0")[0].decode()
        data = off + 512
        if name == "manifest.json": pts.append(("manifest", data + size // 2))
        elif idx == 2 and size: pts.append(("file payload", data + size - 1))
        elif name.startswith("signatures/") and size: pts.append(("signature", data + size // 2))
        off = data + size + ((-size) % 512); idx += 1
    return pts


def selftest():
    errs = []
    # RFC 8032 §7.1 TEST 1 and TEST 2
    for sk, pk, msg, sig in [
            ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]:
        sk, pk, msg, sig = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
        if ed25519_public(sk) != pk: errs.append("ed25519 public key")
        if ed25519_sign(sk, msg) != sig: errs.append("ed25519 signature")
        if not ed25519_verify(pk, msg, sig): errs.append("ed25519 verify")
        if ed25519_verify(pk, msg + b"x", sig): errs.append("ed25519 accepted a wrong message")
    # DSSE v1 protocol example
    if pae("http://example.com/HelloWorld", b"hello world") != b"DSSEv1 29 http://example.com/HelloWorld 11 hello world":
        errs.append("DSSE PAE")
    # RFC 8785 rules: keys by UTF-16 code units (so U+1F600, 0xD83D..., sorts before U+FB33, the reverse of code-point
    # order), short escapes, \u00XX lowercase, raw non-ASCII
    want = '{"a":"x\\u000f\\n\\"\\\\é","b":[true,false,0],"\U0001f600":1,"דּ":2}'.encode()
    if jcs({"b": [True, False, 0], "a": "x\x0f\n\"\\é", "דּ": 2, "\U0001f600": 1}) != want: errs.append("JCS")
    for bad in (b'{"a":1,"a":2}', b'{"a":1.5}', b'{"a":null}', b'{"a":-1}'):
        try:
            ijson_loads(bad); errs.append(f"I-JSON accepted {bad!r}")
        except ValueError:
            pass
    if zstd.decompress(zstd.compress(b"nv-stx" * 100)) != b"nv-stx" * 100: errs.append("zstd round trip")
    # SEAM-19 0.32 §3.15 "Version facts": the parsers, against the rule text (independent of the Rust verifier)
    for s, want in [("6.8.0-1030-bluefield", (6, 8, 0)), ("6.8-rc1", (6, 8)), ("6.8", (6, 8)), ("5.15.0-1060-aws", (5, 15, 0)),
                    ("", None), ("6", None), ("6.x", None), ("v6.8", None), ("6.8.0-", None), ("6.8.0+", None),
                    ("6.8.0.1.2", None), ("-1030", None), ("6..8", None), ("6.8.0-a b", None), ("６.8", None),
                    ("1234567890.1", None)]:
        if node_kernel_version(s) != want: errs.append(f"node_kernel_version({s!r}) = {node_kernel_version(s)!r}, want {want!r}")
    for s, want in [("2.39", (2, 39)), ("2.35.1", (2, 35, 1)), ("", None), ("2.39ubuntu", None), ("2.39-0ubuntu8", None),
                    ("2", None), ("2.39.1.1", None)]:
        if node_glibc_version(s) != want: errs.append(f"node_glibc_version({s!r}) = {node_glibc_version(s)!r}, want {want!r}")
    for a_, b_, want in [((6, 8), (6, 8, 0), True), ((6, 8, 0), (6, 8), True), ((6, 9), (6, 8, 0), False),
                         ((6, 8, 1), (6, 8), False), ((2, 35), (2, 39), True), ((2, 40), (2, 39), False)]:
        if version_le(a_, b_) != want: errs.append(f"version_le({a_}, {b_}) != {want}")
    # RFC 8878 §3.1.1.1.2 window arithmetic: 0x68 = 2^23; 0x69 = 2^23 + 2^20 (mantissa 1); single-segment 2-byte FCS +256
    magic = bytes.fromhex("28b52ffd")
    try:
        if zstd_window("t", magic + bytes([0x00, 0x68])) != 1 << 23: errs.append("zstd window descriptor")
        if zstd_window("t", magic + bytes([0x60]) + (1000).to_bytes(2, "little")) != 1256: errs.append("zstd fcs +256")
        if zstd_window("t", zstd.compress(b"x" * 1000, level=19)) > 1 << 23: errs.append("zstd encoder window")
    except Reject as e:
        errs.append(f"zstd window parse: {e}")
    try:
        zstd_window("t", magic + bytes([0x00, 0x69])); errs.append("zstd window above cap accepted")
    except Reject:
        pass
    if read_tar(assemble([("a", b"1")])) != [("a", b"1")]: errs.append("tar round trip")
    # v11: V9 against the subset text, and the registry resolution (independent of the Rust verifier)
    def v9(desc, cfg=None, raw=None):
        b = jcs(desc) if raw is None else raw
        m = {"name": "nv-stx-fixture", "config": {"descriptor_path": "d",
                                                  "schema_sha256": cfg or desc["schema_digest"][len("sha256:"):]}}
        r = v9_descriptor(m, {"d": (b, b)})
        return r.split(":", 1)[0] if r else "ok"
    obj = lambda **p: {"type": "object", "additionalProperties": False, "properties": p}  # noqa: E731
    for desc, want in [(packed_descriptor(), "ok"),
                       (packed_descriptor(obj(a={"type": "string", "maxLength": 8})), "descriptor_invalid"),  # configless
                       (packed_descriptor(obj(a={"type": "string", "maxLength": 8}), configless=False), "ok"),
                       (packed_descriptor(obj(a={"type": "string"}), configless=False), "descriptor_invalid"),
                       (packed_descriptor(obj(a={"type": "string", "maxLength": 65537}), configless=False), "descriptor_invalid"),
                       (packed_descriptor(obj(a={"type": "number"}), configless=False), "descriptor_invalid"),
                       (packed_descriptor(obj(a={"type": "boolean", "default": True}), configless=False), "descriptor_invalid"),
                       (packed_descriptor(obj(a={"type": "integer", "enum": [True]}), configless=False), "descriptor_invalid"),
                       (packed_descriptor(obj(A={"type": "boolean"}), configless=False), "descriptor_invalid"),
                       (packed_descriptor(obj(a={"type": "boolean", "title": "x​y"}), configless=False), "descriptor_invalid"),
                       (packed_descriptor(package_id="other"), "descriptor_invalid"),
                       (dict(packed_descriptor(), release_id="r"), "descriptor_invalid"),
                       (packed_descriptor(schema_digest="sha256:" + "0" * 64), "schema_digest_mismatch")]:
        if v9(desc) != want: errs.append(f"v9 {jcs(desc)[:120]!r}: {v9(desc)}, want {want}")
    # v13: exact numbers, from SEAM-17 §3.16.4 and the exact-number.v1 / descriptor-profile.v1 schema files
    xn = lambda **k: {"type": "string", "maxLength": 64, "x-nv-stx-exact-number": k}  # noqa: E731
    ist = lambda size, base, **b: dict({"type": "integer", "x-nv-stx-step": {"size": size, "base": base}}, **b)  # noqa: E731
    no = "descriptor_invalid"
    for schema, want in [
            # ALLOW
            (xn(kind="decimal", minimum="0", maximum="1", step="0.05", step_base="0"), "ok"),
            (xn(kind="decimal", minimum="0.3", maximum="0.3", step="0.2", step_base="0.1"), "ok"),  # §3.16.4 golden
            (xn(kind="integer", minimum="-18446744073709551617", maximum="18446744073709551617"), "ok"),
            (xn(kind="decimal", minimum="-1.5", maximum="-0.25"), "ok"),
            (xn(kind="integer"), "ok"),
            (xn(kind="decimal", minimum="0." + "0" * 37 + "1"), "ok"),  # 38 fractional digits
            (dict(xn(kind="decimal"), maxLength=1), "ok"),
            (ist("2", "0", minimum=1, maximum=4096), "ok"),
            (ist("3", "-1"), "ok"),
            (ist("10", "5", minimum=6, maximum=15), "ok"),
            # DENY: bounds and kind
            (xn(kind="decimal", minimum="2", maximum="1"), no),
            (xn(kind="integer", minimum="0.5"), no),
            (xn(kind="integer", step="2", step_base="0.5"), no),
            (xn(kind="integer", step="0.5", step_base="0"), no),
            (xn(kind="number"), no),
            (xn(), no),
            # DENY: members (unknown, pairing)
            (xn(kind="decimal", exclusive_maximum="1"), no),
            (xn(kind="decimal", inclusive=True), no),
            (xn(kind="decimal", step="0.1"), no),
            (xn(kind="decimal", step_base="0"), no),
            (xn(kind="decimal", step="0", step_base="0"), no),
            (xn(kind="decimal", step="-0.1", step_base="0"), no),
            (xn(kind="decimal", minimum="0.11", maximum="0.19", step="0.1", step_base="0"), no),  # no value on the step
            # DENY: non-canonical numbers
            (xn(kind="decimal", minimum="1.50"), no),
            (xn(kind="integer", minimum="01"), no),
            (xn(kind="integer", maximum="-0"), no),
            (xn(kind="integer", maximum="1e3"), no),
            (xn(kind="integer", maximum="+1"), no),
            (xn(kind="decimal", maximum="1."), no),
            (xn(kind="decimal", maximum=".5"), no),
            (xn(kind="decimal", minimum=0), no),  # a JSON number, not a string
            (xn(kind="integer", minimum="1" * 65), no),
            (xn(kind="decimal", minimum="0." + "0" * 38 + "1"), no),  # 39 fractional digits
            # DENY: maxLength and the keywords beside it
            (dict(xn(kind="decimal"), maxLength=0), no),
            (dict(xn(kind="decimal"), maxLength=65), no),
            ({"type": "string", "x-nv-stx-exact-number": {"kind": "decimal"}}, no),
            (dict(xn(kind="decimal"), minLength=1), no),
            (dict(xn(kind="decimal"), enum=["1"]), no),
            ({"type": "integer", "x-nv-stx-exact-number": {"kind": "integer"}}, no),
            ({"type": "string", "maxLength": 8, "x-nv-stx-step": {"size": "1", "base": "0"}}, no),
            # DENY: x-nv-stx-step on an integer field
            (ist("0.5", "0"), no),
            (ist("1", "0.5"), no),
            (ist("0", "0"), no),
            (ist("1", 0), no),
            (ist("1", "00"), no),
            ({"type": "integer", "x-nv-stx-step": {"size": "1"}}, no),
            ({"type": "integer", "x-nv-stx-step": {"size": "1", "base": "0", "origin": "0"}}, no),
            (ist("10", "5", minimum=6, maximum=14), no),  # 5, 15: no value on the step between the bounds
            # DENY: still outside the subset in v13
            ({"type": "integer", "multipleOf": 2}, no),
            ({"type": "integer", "exclusiveMinimum": 0}, no),
            ({"type": "integer", "exclusiveMaximum": 10}, no),
            ({"type": "number", "x-nv-stx-step": {"size": "0.2", "base": "0.1"}}, no)]:
        desc = packed_descriptor(obj(a=schema), configless=False)
        if v9(desc) != want: errs.append(f"v9 exact {jcs(schema)[:120]!r}: {v9(desc)}, want {want}")
    deep = {"type": "boolean"}
    for _ in range(16): deep = obj(a=deep)
    if v9(packed_descriptor(deep, configless=False)) != "descriptor_invalid": errs.append("v9 depth 17 accepted")
    if v9(packed_descriptor(), cfg="00" * 32) != "schema_digest_mismatch": errs.append("v9 manifest digest")
    if v9(packed_descriptor(), raw=b'{"a":null}') != "descriptor_invalid": errs.append("v9 null accepted")
    for name, want in [("source.read", "source.read"), ("source.read:x", None), ("egress:sink", "egress"), ("egress", None),
                       ("egress:", None), ("mutation.propose:copy", "mutation.propose"), ("mutation.propose:move", None),
                       ("native.map-window", "native.map-window"), ("source.teleport", None)]:
        got = (registry_resolve(name) or {}).get("name")
        if got != want: errs.append(f"registry_resolve({name!r}) = {got!r}, want {want!r}")
    # v13 (WP-D2-02 slice 7): extension.metrics against the rule text: the schema (step 3), V10 and V12
    base = load_schema("schemas/records/fixtures/ext/package-manifest/valid/bucket-plugin-full.json")["extension"]
    def mx(decls=None, emit=True):
        e = json.loads(json.dumps(base))
        if emit: e["capabilities"].append({"name": "metric.emit", "version": "1", "reason": ""})
        if decls is not None: e["metrics"] = [{"name": n, "kind": k, "help": h} for n, k, h in decls]
        return e
    def schema_ok(e):
        try:
            validate(e, EXT_SCHEMA, EXT_SCHEMA); return True
        except SchemaError:
            return False
    two = [("rows_seen", "counter", "rows read"), ("queue_depth", "gauge", "rows waiting")]
    for label, e, want_schema, want10, want12 in [
            ("two metrics", mx(two), True, None, None),
            ("neither metrics nor metric.emit", mx(None, emit=False), True, None, None),
            ("a 48-byte name", mx([("a" * 48, "gauge", "x")]), True, None, None),
            ("a 256-byte help", mx([("a", "gauge", "x" * 256)]), True, None, None),
            ("a 49-byte name", mx([("a" * 49, "gauge", "x")]), False, None, None),
            ("an upper-case name", mx([("Rows", "gauge", "x")]), False, None, None),
            ("a leading digit", mx([("1rows", "gauge", "x")]), False, None, None),
            ("a dash", mx([("rows-seen", "gauge", "x")]), False, None, None),
            ("kind summary", mx([("rows", "summary", "x")]), False, None, None),
            ("64 entries", mx([(f"m{i}", "gauge", "m") for i in range(64)]), True, None, None),
            ("65 entries", mx([(f"m{i}", "gauge", "m") for i in range(65)]), False, None, None),
            ("a duplicate name", mx(two + [("rows_seen", "gauge", "again")]), True, "metrics", None),
            ("metric.emit without metrics", mx(None), True, "metrics", None),
            ("metric.emit with an empty list", mx([]), True, "metrics", None),
            ("metrics without metric.emit", mx(two, emit=False), True, "metrics", None),
            ("the nvstx_ prefix", mx([("nvstx_rows", "counter", "x")]), True, "metrics", None),
            ("nvstx without the underscore", mx([("nvstxrows", "counter", "x")]), True, None, None),
            ("a help with {", mx([("rows", "counter", "rows {n}")]), True, None, "metrics[0].help"),
            ("a help with U+202E", mx([("rows", "counter", "a‮b")]), True, None, "metrics[0].help"),
            ("a help with LF", mx([("rows", "counter", "a\nb")]), True, None, "metrics[0].help"),
            ("a 258-byte help of 129 characters", mx([("rows", "counter", "é" * 129)]), True, None, "metrics[0].help")]:
        got_schema = schema_ok(e)
        got10 = v10_cross_field(e) if got_schema else None
        got12 = v12_declared_text(e) if got_schema else None
        if got_schema != want_schema: errs.append(f"metrics {label}: schema {got_schema}, want {want_schema}")
        if (got10 or "").split(":")[0] != (want10 or ""): errs.append(f"metrics {label}: V10 {got10!r}")
        if (got12 or "").split(":")[0] != (want12 or ""): errs.append(f"metrics {label}: V12 {got12!r}")
    # v15 (SEAM-19 §3.28.2 step 7): the set derived here from the pins and the CMake target equals the constant
    # `cargo xtask codegen` compiled into the Rust verifier, which is sorted bytewise and free of duplicates
    with open(os.path.join(ROOT, VENDOR_PINS_RS), encoding="utf-8") as f:
        body = f.read().split("VENDOR_PINNED_NAMES: &[&str] = &[", 1)[-1].split("];", 1)[0]
    rs = re.findall(r'^\s*"([^"]+)",$', body, re.M)
    if set(rs) != vendor_pins(): errs.append(f"vendor pins: Rust constant differs: {sorted(set(rs) ^ vendor_pins())}")
    if [s.encode() for s in rs] != sorted({s.encode() for s in rs}): errs.append("vendor pins: Rust constant unsorted")
    for n in ("libdoca_common.so.2", "libdoca-common", "libcuobjserver.so.2", "libibverbs.so.1",
              "libnvstx_nvidia_shim.so.1"):
        if n not in vendor_pins(): errs.append(f"vendor pins: {n} missing")
    if pinned("libzstd.so.1") or pinned(b"\xff") or pinned("libdoca_common.so.20"): errs.append("vendor pins: a non-pin matched")
    # the owner ruling's exclusions: no form of libnuma, libnl-3 or libnl-route-3 is pinned; libibverbs stays
    if any(n.startswith(("libnuma", "libnl-")) for n in vendor_pins()) or len(vendor_pins()) != 52:
        errs.append(f"vendor pins: exclusions not applied ({len(vendor_pins())} names)")
    for label, b, want in [
            ("soname", elf_stub_dyn(["libc.so.6"], interp=None, soname="libdoca_dma.so.2"), (None, "libdoca_dma.so.2")),
            ("needed after others", elf_stub_dyn(["libc.so.6", "libibverbs.so.1"], soname="libfoo.so.1"),
             (None, "libibverbs.so.1")),
            ("clean", elf_stub_dyn(["libc.so.6"], interp=None, soname="libzstd.so.1"), (None, None)),
            ("no dynamic", elf_stub(), (None, None)),
            ("strtab outside a PT_LOAD", elf_stub_dyn([], interp=None, soname="libbar.so.1", strtab_vaddr=0x70000000),
             ("DT_STRTAB is not inside a PT_LOAD", None)),
            ("ELF32", b"\x7fELF\x01" + elf_stub()[5:], ("not an ELF64 little-endian file", None))]:
        got = elf_pinned_link(b)
        if got != want: errs.append(f"elf_pinned_link {label}: {got}, want {want}")
    # R37 (SEAM-19, 16 November 2026), step 11: the native CMake build type only for a native-dependency. ALLOW on a
    # native-dependency (and the xtask-dist type there); DENY on core and data-service; DENY an unknown build type
    pol = policy("fixture")
    pol["publishers"][0]["allowed_kinds"] = ["core", "data-service", "native-dependency"]
    pol["publishers"][0]["allowed_classes"] = ["core", "data-service"]
    for kind, cls, bt, want in [
            ("native-dependency", "data-service", BUILD_TYPE_NATIVE_CMAKE, "ok"),
            ("native-dependency", "data-service", BUILD_TYPE_XTASK_DIST, "ok"),
            ("core", "core", BUILD_TYPE_NATIVE_CMAKE, "DEP_PROVENANCE_INVALID"),
            ("data-service", "data-service", BUILD_TYPE_NATIVE_CMAKE, "DEP_PROVENANCE_INVALID"),
            ("core", "core", BUILD_TYPE_XTASK_DIST, "ok"),
            ("native-dependency", "data-service", "https://nv-stx.invalid/build/other/v1", "DEP_PROVENANCE_INVALID")]:
        entries, _ = Art(sign=True, provenance=True, build_type=bt,
                         manifest_patch={"artifact_kind": kind, "execution_class": cls}).build()
        try:
            got = verify(assemble(entries), "production", pol, PLATFORM)["expect"]
        except Reject as e:
            got = e.code if e.step == 11 else f"{e.code} at step {e.step}"
        if got != want: errs.append(f"R37 build type {kind} {bt.rsplit('/', 2)[-2]}: {got}, want {want}")
    # the SEAM-19 owner's ruling (A) (nv-stx, 23 Nov 2026; nv-stx-package verify::cdylib_library): a cdylib record is the
    # one record of a native-dependency, bound to its one ELF lib/*.so (ET_DYN of the triple), under xtask-dist
    class CdylibArt(Art):
        def files(self):
            return [("lib/libnv_stx_fixture.so", self.ep, "0444", False),
                    ("share/build-record.nv-stx-fixture.json", self.record, "0444", False),
                    ("share/sbom.cdx.json", jcs({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}), "0444", False),
                    ("share/config.schema.json", self.config, "0444", False)] + self.files_extra

    def so(machine=183):
        b = bytearray(elf_stub(machine))
        struct.pack_into("<H", b, 16, 3)  # ET_DYN
        return bytes(b)

    def cd_rec(lib, kind="cdylib", target="aarch64-unknown-linux-gnu"):
        r = json.loads(build_record(lib))
        r["artifact_kind"], r["target"] = kind, target
        return jcs(r)

    cd_patch = {"artifact_kind": "native-dependency", "execution_class": "data-service", "entrypoints": [], "abi": {},
                "build": lambda b: dict(b, records=[{"entrypoint": "nv-stx-fixture",
                                                      "path": "share/build-record.nv-stx-fixture.json"}])}
    for label, art, want in [
            ("allow", CdylibArt(ep=so(), record=cd_rec(so())), "ok"),
            ("second .so", CdylibArt(ep=so(), record=cd_rec(so()),
                                     files_extra=[("lib/libother.so", so(), "0444", False)]), "DEP_ARTIFACT_DIGEST_MISMATCH at step 4"),
            ("wrong e_machine", CdylibArt(ep=so(62), record=cd_rec(so(62))), "DEP_TARGET_MISMATCH at step 4"),
            ("record for another triple", CdylibArt(ep=so(), record=cd_rec(so(), target=X86_TRIPLE)),
             "DEP_TARGET_MISMATCH at step 4"),
            ("bin-kind record", CdylibArt(ep=so(), record=cd_rec(so(), kind="bin")), "DEP_ARTIFACT_DIGEST_MISMATCH at step 4"),
            # an older verifier refuses the package at step 4 (it does not know artifact_kind cdylib): accepted
            ("native-cmake", CdylibArt(ep=so(), record=cd_rec(so()), build_type=BUILD_TYPE_NATIVE_CMAKE),
             "DEP_PROVENANCE_INVALID")]:
        art.sign, art.provenance = True, True
        art.manifest_patch = dict(cd_patch)
        entries, _ = art.build()
        try:
            got = verify(assemble(entries), "production", pol, PLATFORM)["expect"]
        except Reject as e:
            got = e.code if e.step == 11 else f"{e.code} at step {e.step}"
        if got != want: errs.append(f"cdylib native-dependency {label}: {got}, want {want}")
    print("selftest:", "ok" if not errs else "FAILED " + ", ".join(errs))
    return 1 if errs else 0


def main(argv):
    if len(argv) == 2 and argv[1] == "selftest": return selftest()
    if len(argv) == 3 and argv[1] == "generate": generate(argv[2]); return 0
    if len(argv) == 3 and argv[1] == "check": return check(argv[2])
    print(__doc__ or "usage: nvx.py selftest | generate DIR | check DIR", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
