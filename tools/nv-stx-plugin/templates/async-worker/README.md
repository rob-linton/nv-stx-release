# `async-worker` template

The SDK content of the template that `nv-stx-plugin new <name> --template async-worker` copies: an async processing
worker, the starting point of CP-008 (WP-D2-01 task 2; DEV-2 §9.6.6). It has the same file set and the same
`nv-stx-plugin new` behaviour as `rust-multi-hook` (see that template's README), with one `object.committed` observer
in place of the metadata gates.

| File | Content |
|---|---|
| `src/main.rs` | `#![forbid(unsafe_code)]`, one `#[hook("object.committed")]` observer (`fn(&CommittedEvent) -> Result<(), Reason>`): it acknowledges an object that asks for no derivation or for `derive=summary`, and answers an author error for a summary of an empty object or an unknown derivation; `plugin!`; and `author_unit_tests`, paired `unit_*` cases (acknowledge and error), unit tests of the author's logic only, never host or integration evidence (INV-EXT-68) |
| `Cargo.toml.tmpl` | As `rust-multi-hook`'s: SDK-only dependency, `unsafe_code = "forbid"`, release profile with `panic = "unwind"` |
| `rust-toolchain.toml` | The workspace pin, checked by `cargo xtask check-seams` (CT-WS-14); `new` writes the same bytes for every template |

The generated author manifest lists the observer as `"object.committed" = { bundle = "observe", required = false }`:
an async hook never gates, so its bundle is optional (SEAM-16 §3.10.4: async optional → retry, then dead-letter). It
requests no capability; reading the object's bytes needs `source.read`, added when the code reads them.

`src/main.rs` is compiled in the workspace as the `nv-stx-plugin-sdk` example `template_async_worker` (`test = true`),
so a template that no longer builds, or whose unit tests fail, fails `cargo test`.
