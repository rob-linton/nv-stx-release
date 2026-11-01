# `rust-multi-hook` template

The SDK content of the template that `nv-stx-plugin new <name> --template rust-multi-hook` copies (WP-D1-06,
lane nv-stx4). WP-M0-15 slice 2 (SEAM-16 §3.13) owns these files:

| File | Content |
|---|---|
| `src/main.rs` | `#![forbid(unsafe_code)]`, two `#[hook]` metadata gates, `plugin!` |
| `Cargo.toml.tmpl` | SDK-only dependency, `unsafe_code = "forbid"`, release profile with `panic = "unwind"` (SEAM-01 §3.12: the SDK's hook aborts on panic) |
| `rust-toolchain.toml` | The workspace pin, checked by `cargo xtask check-seams` (CT-WS-14) |

`src/main.rs` is compiled in the workspace as the `nv-stx-plugin-sdk` example `template_rust_multi_hook`, so a
template that no longer builds fails `cargo test`. `nv-stx-plugin new` adds `nv-stx-plugin.toml`, the empty
descriptor, the fixtures and the scenario stub (WP-D1-06).
