# Package fixtures (WP-D0-02 task 5)

WP-D0-02 task 5 (`PLANS/implementation/DEV-0-REAL-FOUNDATION.md`) names a fixture set for the package verifier: a
signed minimal test package, the unsigned development plugin `dev0-noop`, and twelve negatives. Every package fixture
is a SEAM-19 golden under `schemas/formats/fixtures/artifact/`. Each `NAME.nvx` has a `NAME.expect.json` that gives the
mode, policy, expected code and step of each run. They are written by the independent reference
`tools/fixture-ref/nvx.py`, which shares no code with the Rust verifier, and replayed by
`crates/nv-stx-package/tests/ct_dep_11_nvx_golden.rs`. This file maps the task's names to those goldens, and does not
copy them.

Regenerate and check:

```sh
python3 -I tools/fixture-ref/nvx.py generate schemas/formats/fixtures/artifact
python3 -I tools/fixture-ref/nvx.py check schemas/formats/fixtures/artifact
```

## Negatives

| Task 5 negative | Golden(s) | Expected |
|---|---|---|
| tampered digest | `file-digest-mismatch`; `tampered-release-statement`, `statement-for-other-artifact` | `DEP_ARTIFACT_DIGEST_MISMATCH` step 4; `DEP_SIGNER_NOT_TRUSTED` step 10 |
| wrong signer | `unknown-signer` (a valid signature by a key no policy lists); `wrong-key-under-listed-id` (another key under the publisher's key ID) | `DEP_SIGNER_NOT_TRUSTED` step 10 (production) |
| `development_only = true` under a production policy | `dev-only-production` | `DEP_DEV_ONLY_ARTIFACT` step 14 |
| wrong ELF machine | `x86-64-entrypoint`, `aarch64-entrypoint-under-x86-manifest` | `DEP_TARGET_MISMATCH` step 5 |
| newer glibc symbol | `target-glibc-too-new` (declared `glibc_max` above the node's) | `DEP_TARGET_MISMATCH` step 5. See the gap below |
| archive traversal | `traversal-name`, `absolute-name` | `DEP_ARTIFACT_LAYOUT_INVALID` step 2 |
| symlink | `symlink-entry` (and `hardlink-entry`) | `DEP_ARTIFACT_LAYOUT_INVALID` step 2 |
| `.crate` | `crate-file` | `DEP_SOURCE_ARTIFACT_REJECTED` step 9 |
| install script | `install-script` | `DEP_SOURCE_ARTIFACT_REJECTED` step 9 |
| oversize | `too-many-files` (a files table of `MAX_FILES` + 1); the memory bounds `zstd-expansion-bomb`, `zstd-single-segment-too-large`, `zstd-window-too-large` | `DEP_ARTIFACT_LAYOUT_INVALID` step 2 |
| timer unit | `systemd-timer-unit` | `DEP_MANIFEST_UNKNOWN_REQUIRED` step 3 |
| interpreter entrypoint | `interpreter-needed`, `interp-custom-loader` | `DEP_SOURCE_ARTIFACT_REJECTED` step 9 |

The positives built from the same fixture artifact are `valid-signed-fixture` (production, fixture policy: `ok`) and
`valid-unsigned-development` (development: `ok`). `unknown-signer` also carries its own development-mode `ok` run.

## Not yet buildable on main

- **Newer glibc symbol.** Step 5 compares the manifest's declared `glibc_max` with the node's glibc. It never reads the
  ELF's `GLIBC_x.y` version needs (VERNEED). It also parses the build record's `binary.glibc_max` but never compares it
  with the manifest's (`crates/nv-stx-package/src/verify.rs`, `RecordBinary`, `#[allow(dead_code)]`). An entrypoint
  whose manifest declares 2.35 but which links a 2.40 symbol therefore passes step 5. `target-glibc-too-new` covers only
  the declared value. Checking the symbol needs a verifier change (SEAM-19
  §3.15 step 5) before a golden can test it.
- **Signed minimal test package with a static configuration descriptor: owed, open in S1.2 (XO ruling, 7 November
  2026).** SEAM-16 V9, the packed `ReleaseDescriptor` check, now runs in both verifiers (PR/plugin-pack-checks):
  `plugin-v9-subset-pass` is a non-configless descriptor inside the admission subset, and `plugin-v9-*` hold its
  refusals. What is still missing is the agent's install, configure and remove routes
  (`services/nv-stx-agent/src/mgmt/package.rs`: upload, verify and inert staging only), so the CPD §6
  install/configure/remove test has nothing to run against. Node-scope staging passes the interim node ceilings to
  step 8 (`Ceilings::interim_node()`: the capability registry and the SEAM-16 §3.30 maxima; #1116), so an unsigned
  dev plugin stages in Development and is refused in Production (`DEP_SIGNATURE_REQUIRED`). Staging checks the `abi`
  keys against the platform release's host ABIs (`worker_rpc` included); installation re-checks them against the
  installed host (nv-stx ruling R2, #1126).

## Development plugin

- **`dev0-noop`.** `nv-stx-plugin new` + `pack --dir` builds the plugin and its self-verify passes every step, step 8's
  SEAM-16 V8-V12 included (node authority, the interim node ceilings: the capability registry and the SEAM-16 §3.30
  sandbox maxima), so `pack` writes the unsigned `.nvx` with publisher `dev-local`
  (`tools/nv-stx-plugin/src/pack.rs` `dev0_noop_packs_with_publisher_dev_local`). It is built by `pack`, not a golden.

The signed core package (tasks 2 and 3) and its throwaway-key and unsigned negatives were shown on b1 in
`evidence/runs/wp-d0-02-signed-core-nvx-b1-20261107` and `evidence/runs/wp-d0-02-builtin-trust-anchors-b1-20261107`.
