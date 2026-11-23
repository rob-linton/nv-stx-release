# C/C++ worker fixture (WP-D2-10 task 2, CT-FFI-24)

A plugin-owned worker package written in C and C++. It exists only to be refused. It is never deployable, never
lives under `plugins/`, and no build of this repository compiles it.

- `nv-stx-plugin.toml`: the author manifest a C/C++ worker author would write (one `put.admit` gate).
- `worker.c.in`, `worker.cpp.in`: the worker in C and in C++. They are checked in as `*.in` so that CT-WS-26 (SEAM-01
  INV-WS-02: first-party C/C++ lives only in the native shim trees) still holds. The harness copies them to a scratch
  directory as `worker.c` and `worker.cpp`.

The harness is `tools/nv-stx-plugin/tests/ct_ffi_24_foreign_language_worker.rs` (SEAM-10 INV-FFI-30, SEAM-16
INV-EXT-10). It checks three things:

1. `nv-stx-plugin pack` refuses the package (`foreign_language_worker`), in the `--check` form and the full form, and
   writes nothing.
2. Because pack refuses the package, the harness assembles one itself. It compiles each source with the host's C or
   C++ compiler and puts the binary in CP-007's real `.nvx` in place of CP-007's worker. The SEAM-19 verifier then
   refuses the package at step 8 with `EXT_PACKAGE_REJECTED`, subcode `foreign_language_worker`:
   - the C worker under rule a, because no build record binds its entrypoint;
   - the C++ worker under rule b, because it needs an undeclared C++ runtime. This holds even when a forged build
     record binds the C++ binary.
3. CP-007 (Rust, no native dependency) is admitted by the same verifier, under the same policy and on the same node.

If the host has no compiler, the test fails with a named message. It is never skipped.

This is off-card development evidence only. The real-card half of CT-FFI-24 is WP-D2-10 task 4.
