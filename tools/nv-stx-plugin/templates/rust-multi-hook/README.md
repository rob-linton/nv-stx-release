# `rust-multi-hook` template

The SDK content of the template that `nv-stx-plugin new <name> --template rust-multi-hook` copies (WP-D1-06,
lane nv-stx4). WP-M0-15 slice 2 (SEAM-16 §3.13) owns these files:

| File | Content |
|---|---|
| `src/main.rs` | `#![forbid(unsafe_code)]`, two `#[hook]` metadata gates (`put.admit` denies a PUT without `dataset-id`; `head.admit` restricts an embargoed version), `plugin!`, and `author_unit_tests`: paired `unit_*` cases for each hook, unit tests of the author's logic only, never host or integration evidence (INV-EXT-68) |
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

With `--sdk-path <nv-stx checkout>/crates/nv-stx-plugin-sdk` (slice 2), the SDK dependency uses the in-repo path form,
as `plugins/*` do, and `new` writes `Cargo.lock` offline. The lockfile is checked against the checkout's own root
`Cargo.lock`, so `cargo build --locked --offline` works in the new project. The `Cargo.toml` then holds an absolute
path, so the project only builds on the machine that holds that checkout. Without `--sdk-path`, `new` writes the
registry form and no lockfile, because the SDK is not on a registry yet.

The valid and invalid hook cases are the template's `author_unit_tests` (slice 3; agreed by nv-stx3 and nv-stx6), and
`cargo test` runs them in a generated project. The SDK example sets `test = true`, so the workspace runs them too. A
fixture data format waits for WP-D1-06 task 2's `test` runner. Still to come in task 1: the scenario stub, which waits
for a `scenario.v1` schema (SEAM-01 owner ruling).
