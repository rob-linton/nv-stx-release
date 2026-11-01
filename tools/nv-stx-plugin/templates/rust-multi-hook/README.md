# `rust-multi-hook` template

The SDK content of the template that `nv-stx-plugin new <name> --template rust-multi-hook` copies (WP-D1-06,
lane nv-stx4). WP-M0-15 slice 2 (SEAM-16 §3.13) owns these files:

| File | Content |
|---|---|
| `src/main.rs` | `#![forbid(unsafe_code)]`, two `#[hook]` metadata gates, `plugin!` |
| `Cargo.toml.tmpl` | SDK-only dependency, `unsafe_code = "forbid"`, release profile with `panic = "unwind"` (SEAM-01 §3.12: the SDK's hook aborts on panic) |
| `rust-toolchain.toml` | The workspace pin, checked by `cargo xtask check-seams` (CT-WS-14) |

`src/main.rs` is compiled in the workspace as the `nv-stx-plugin-sdk` example `template_rust_multi_hook`, so a
template that no longer builds fails `cargo test`, and the SDK macro refuses an uncatalogued hook name.

`nv-stx-plugin new <name> [--template rust-multi-hook] [--dir <parent>]` (WP-D1-06 task 1 slice 1;
`tools/nv-stx-plugin/src/scaffold.rs`) compiles these files into the tool and writes `<parent>/<name>/` in one step,
through a temporary directory that is renamed into place. It contains:

- `Cargo.toml`, with `{{name}}` and `{{sdk_version}}` filled in;
- `rust-toolchain.toml` and `src/main.rs`, copied byte for byte, except that the `plugin!` entry takes the plugin's
  name;
- the author manifest `nv-stx-plugin.toml` (SEAM-16 §3.4.1), listing the `#[hook]`s of `src/main.rs` with
  `request = []`;
- the empty descriptor `config.schema.json` (INV-EXT-45).

Still to come in task 1 are the committed `Cargo.lock`, the valid and invalid fixtures, and the scenario stub. The SDK
is not on a registry yet, and there is no fixture or scenario format yet.
