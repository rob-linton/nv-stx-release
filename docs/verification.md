# Verification and history

[Overview](../README.md) · [Architecture](architecture.md) · [Write and recovery path](storage-path.md) · [Research paper](research/nv-stx.md)

## What ran

The source preparation check used Rust 1.98.1 on an Apple silicon Mac. Cargo metadata found 89 members of the top-level workspace. The three focused targets passed seven tests in total. The full three-package command passed 320 tests including those seven, with zero failures or ignored tests. Run the commands from the root of the checkout.

```sh
cargo metadata --locked --no-deps --format-version 1
cargo test --locked -p nv-stx-types --test ct_dm_04_object_key
cargo test --locked -p nv-stx-admission --test ct_adm_04_escrow_interleavings
cargo test --locked -p nv-stx-provider-abi --test ct_ext_93_rust_layout
cargo test --locked -p nv-stx-types -p nv-stx-admission -p nv-stx-provider-abi
python3 -I -B -S docs/research/check_results.py
```

### Selecting the pinned compiler

Check `rustc --version` and `cargo --version` before testing. A system installation earlier on `PATH` can bypass the repository's Rust toolchain file. If either version differs, use rustup to select the compiler and Cargo together in the current shell.

```sh
rustup toolchain install 1.98.1 --profile minimal
export PATH="$(dirname "$(rustup which --toolchain 1.98.1 rustc)"):$PATH"
rustc --version
cargo --version
```

### What the checks cover

The Rust suite includes negative compilation tests for APIs that restrict who may construct certain types. The [calculation check](research/check_results.py) reads the [PUT windows](research/nv-stx-put.csv) and [restart group totals](research/nv-stx-restarts.csv). It compares the phase differences and totals with the paper. Empty phase fields indicate unavailable measurements. The original performance and power interruption trials were not repeated.

## Object publication on Linux

On a Linux development host with a C toolchain and CMake, run the two groups that exercise the storage walkthrough.

```sh
cargo test --locked -p nv-stx-object-io --lib -- publication::tests reconcile::tests
```

The [publication tests](../crates/nv-stx-object-io/src/pipeline/publication_tests.rs) buffer writes in an in-memory metadata authority. The [reconciliation tests](../crates/nv-stx-object-io/src/pipeline/reconcile_tests.rs) distinguish a committed write with a lost reply from a write that never committed. The harness checks the marker and resulting object state. These are local protocol tests. They leave real TiKV failures, physical media and restarts to separate integration experiments.

The transport dependency uses Linux interfaces for memory file descriptors, file seals and peer credentials. A native macOS build of this target fails at that boundary. Use the three-package check above on macOS.

## Where the portable check stops

- The [native adapters](../native/) and hardware scenarios require the appropriate Linux systems, drivers, device access, firmware, SDKs and isolated test equipment. The [NVIDIA sysroot preparation script](../native/nvidia-shim/tools/make-sysroot.sh) expects separately obtained packages.
- The architecture distinguishes device-specific builds from generic hosts. The [feature and device notes](architecture.md#native-code-and-device-ownership) explain how target and feature choices affect provider selection. A generic build can still require Linux, transport libraries and a running cluster.
- The lab inventory, platform matrix, topology, discovery, storage startup and some lifecycle tests refer to records collected on the original hardware. Some integration checks also read privileged configuration, assume specific device layouts or start processes. The portable suite deliberately avoids those paths.
- The [fixture and protocol definitions](../schemas/) are useful for studying wire compatibility. The [third-party notices](../THIRD_PARTY.md) identify the sources and restrictions on accompanying inputs. The [safety notes](../SECURITY.md) explain how to treat credentials and trust-policy fixtures.

## How to read the history

The 24 November 2026 implementation snapshot contains all 3,340 Rust files from the original default branch. It also retains the schemas, six service packages, 26 provider packages, native adapters, plugins, selected development tools, the architectural contracts and their change histories. The front page and case study were written after the November experiments.

The source graph covers 19,675 commits across 4,031 branches. Preparation preserved both timestamps with their numeric offsets and the order of every parent, including 5,147 merges. The 13,057 commits whose retained trees differ from their first parent include the root. The other 6,618 remain as points on the timeline. Branch heads can describe earlier or incomplete experiments. Use `main` for the reviewed entry points.

Commit IDs changed when content, authorship metadata and parents changed. Authors use a public alias or a neutral contributor or build identity. The history retains short subjects with private references removed. Original message bodies, signatures, internal account information, raw machine evidence, provisioning and booking records, deployment automation, restricted vendor packages and lab capture files are excluded. The [paper](research/nv-stx.md#evidence-and-references) identifies the measurements, source locations and limitations. Its tables preserve aggregate observations.

The original technical documents use their own decision vocabulary. Some local links, internal revision identifiers and operating instructions refer to the private environment. A historical plan may propose a different behaviour from the selected implementation. Read the named contract, the executable path and the experiment date together.
