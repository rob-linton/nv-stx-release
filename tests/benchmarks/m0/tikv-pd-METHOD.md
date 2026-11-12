# WP-M0-11 TiKV/PD fit and metadata protocol qualification: pins, aarch64 build route, fit method and test plan

| Field | Value |
|---|---|
| Work package | WP-M0-11 (M0 §4, MASTER_PLAN §9.2.16), lane "Storage data path + Metadata" |
| Document state | Off-card part, version 0.1, 1 November 2026. Method and plan, **not evidence**. No card run has happened |
| Seams | SEAM-03 (owner of every MD rule cited), SEAM-01 (pins, builders, evidence), SEAM-19 (units, paths, presets), SEAM-13 (TiKV/PD TLS, OD-ID-16, CT-ID-24); task-specific seams in §4 |
| Operator decisions | D1 (dedicated card), D2 (30-minute run cap, lifted by the operator ruling of 1 November 2026: no run-length cap; long runs in scope), D11 (DOCA 3.0.0058, no BFB change), D12 (aarch64 builder), D20 (defaults are the working assumption), D24 (single card; TiKV/PD state on `/mnt/kingston1tb`); operator ruling of 1 November 2026 on thermal run control (throttling only; to be recorded as D25 by lane nv-stx2) |
| Gates before any card run | WP-M0-02 workspace merged; WP-M0-03 `card-guard` and runner merged; approval-register rows R03 (install TiKV/PD, approved) and R05 (directories on `/mnt/kingston1tb`, approved) in `tests/benchmarks/m0/APPROVAL-REGISTER.md`, each with its undo, checked before the first start (routine rows are covered by the operator's standing approval of 1 November 2026; the register is kept by lane nv-stx2); card window granted by the orchestrator |

Every number in this document that is not cited to a command output is [PROPOSED]. Every result from fsp01 is
development evidence on one BF3 B3220 with the host-exported NVMe-oF disk: never quorum, failure-domain, durability,
card-owned-disk or BF4 evidence (INV-TOP-48; D24). Multi-card items are `NOT_AVAILABLE`, never simulated.

## 1. Pins (task 1; OD-MD-02)

### 1.1 TiKV and PD release

**Pin: TiKV v8.5.8 and PD v8.5.8, the PingCAP `linux/arm64` release artifacts.** SEAM-03 §9 states that TiKV/PD ARM64
artifacts are taken from PingCAP releases and qualified for the exact card OS [ARCH] (PDE §8 L176). Facts below were
collected on 31 October / 1 November 2026 (Appendix A has the commands).

| Item | TiKV | PD |
|---|---|---|
| Tag, published | `v8.5.8`, 2026-08-27 (66 days before 1 Nov 2026; ≥ 14 days, the INV-WS-38 rule applied to third-party runtimes) | `v8.5.8`, 2026-08-27 |
| Tag commit | `a1fdd6a59bb9c8a282c15677e1894501a52425cf` | `4ecadf2f59e4fa04fe0e611c6d7808e8b1806ce7` |
| Artifact | `https://tiup-mirrors.pingcap.com/tikv-v8.5.8-linux-arm64.tar.gz` | `https://tiup-mirrors.pingcap.com/pd-v8.5.8-linux-arm64.tar.gz` |
| Length, sha256 | 421 225 932 B, `24b73d3bc8af3258177e36242179753fa509c07b8b987b611cdf91d08c28e706` | 62 306 832 B, `29fc1334cfae384741ab27cb53df60ea8cbc1174273b395f1722319c6a9f40b9` |
| tiup component manifest | `7327.tikv.json` (snapshot-listed version 7327) | `7875.pd.json` (version 7875) |
| Binary, build-id | `tikv-server` 515 098 088 B, `cc138b34eebf7442973fbce6a16ac5c8b3e429ae` | `pd-server` 140 351 422 B, `d82b70cafb38fa48088be3866e8f5f22743ba0fb` |
| Binary sha256 (6 Nov 2026, lane nv-stx; extracted from the tarballs above, size and build-id equal; `local_meta.PINS_ARM64`) | `1611b971e58e39c89a067cfc26314f2076c2035eb55fd0764822d91f83fd9fbe` | `3422e1930d45baf56401c95014aa86d17055f72d7813716a0fe60afbeb23a331` |
| ELF | AArch64 PIE, dynamically linked, max symbol `GLIBC_2.17` | AArch64, dynamically linked, max symbol `GLIBC_2.17`, Go build with debug info |
| `NEEDED` | `libdl.so.2`, `libgcc_s.so.1`, `libpthread.so.0`, `libm.so.6`, `libc.so.6`, `ld-linux-aarch64.so.1` | `libresolv.so.2`, `libpthread.so.0`, `libdl.so.2`, `libm.so.6`, `libc.so.6` |
| Reported by `--version` on Ubuntu 22.04.5 aarch64 (glibc 2.35) | Release 8.5.8, commit as tag, rustc 1.95.0-nightly (2026-01-29), features `memory-engine pprof-fp jemalloc mem-profiling portable test-engine-kv-rocksdb test-engine-raft-raft-engine trace-async-tasks openssl-vendored`, profile `dist_release` | v8.5.8, commit as tag, built 2026-08-24 09:00:44 UTC; embedded etcd 3.5.15, go1.25.12 |
| Embedded crypto | Statically vendored OpenSSL 3.5.2 (string `OpenSSL 3.5.2 5 Aug 2025`) | Go standard library TLS |

**D35 generic-host x86_64 pin (2 November 2026, lane nv-stx3; EC2 phase 0b).** The same release, the `linux/amd64`
entries of the same component manifests (7327, 7875). Read from `https://tiup-mirrors.pingcap.com/{7327.tikv.json,
7875.pd.json}`, whose `linux/arm64` entries equal the arm64 pins above (cross-check). The downloaded tarballs' length and
sha256 equal the manifest, and `NEEDED`, interpreter and `GLIBC` come from `readelf` on the extracted binaries.
`tikv-pd-fit verify` picks the pin of its own architecture.

| Item (`linux/amd64`) | TiKV | PD |
|---|---|---|
| Length, sha256 | 421 317 318 B, `34eac1f0e794aa72039766174e691af4d4488286d7cabb7c0585766b03ffeed6` | 65 838 166 B, `ab07f7bc2f0285c30c047f933a54b95a6552d8a73e7302e6bf3ddeb567ff5750` |
| Binary, build-id | `tikv-server` 518 281 896 B, `2548f63e8202af3814868e32d06d9ca9367ca6b1` | `pd-server` 138 478 704 B, `2ea8b4e6bb48f23c0a1fe077d752cf12653233e0` |
| Binary sha256 (D36 S2-min-a, 3 November 2026) | `e96a21e45487c05a7d5833b3bed5446969038ade8976818a5146597a6a89a94d` | `3b75ad40f13f45858a6b5eeb6bef28c8a5503be83ba71d263ec03337b5e664ea` |
| ELF | x86-64, interpreter `/lib64/ld-linux-x86-64.so.2`, max symbol `GLIBC_2.17` | x86-64, interpreter `/lib64/ld-linux-x86-64.so.2`, max symbol `GLIBC_2.14` |
| `NEEDED` | `libdl.so.2`, `libgcc_s.so.1`, `librt.so.1`, `libpthread.so.0`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2` | `libresolv.so.2`, `libpthread.so.0`, `libdl.so.2`, `libm.so.6`, `libc.so.6` |

**Binary sha256 row.** The values come from `tikv-pd-fit verify` on the D35 x86_64 bed
(`evidence/runs/d35-ec2-phase0-0b-20261101/x86_64-tiup-verify.stdout`). A fresh TiUP download on 2 November 2026
reproduced them (`evidence/runs/wp-m0-11-tikv-pd-tls-rule-offcard-20261102/README.md`).

The live mirror's snapshot now lists TiKV manifest 7329, so the pinned manifest chain (7327) no longer verifies against
a fresh download. Until the pin is updated, a fresh download is therefore checked against the tarball length and
sha256 above and these binary digests. `providers/cp-019-tikv-metadata/tests/tikv_authority.rs` refuses to run
anything on a mismatch, and its `binary_pins_are_the_method_values` test ties its constants to this table.

Selection rationale and rejected alternatives:
- v8.5.8 is the newest GA release on the supported 8.5 line; `v9.0.0` exists only as `beta.1` (2025-03-31) and
  `beta.2.pre` tags, never GA, so it is not a candidate. `v7.5.8` (2026-09-17) is the older line. `v8.5.7` is
  superseded by v8.5.8 on the same line.
- `portable` is in the TiKV feature list, so RocksDB is not built for a specific CPU; the BF3 Arm cores need no
  per-SKU build (matches SEAM-01's "default target CPU features, no per-SKU binaries" for first-party code).
- The vendored OpenSSL is inside a third-party runtime (SEAM-19 `execution_class = third-party-runtime`), outside the
  Rust workspace graph that SEAM-01 `deny.toml` governs; it is recorded here and in the platform BOM (WP-M0-05) and
  never hidden. It does not touch the `aws-lc-rs`-only rule for nv-stx crates.
- **Qualification is not support.** The pin is a candidate until the card qualification of §4 passes; any change of
  TiKV, PD or client version is a new platform BOM digest and reruns qualification (SEAM-19 platform BOM; SEAM-03
  "TiKV, PD and client versions are pinned in M0", rerun CT-MD-38).

### 1.2 CP-019 Rust client (OD-MD-02 support/maintenance record)

MVP §6 L395 [ARCH]: pin the exact CP-019 client in M0; the upstream Rust client warned (30 Oct 2026 review) that its
release is not yet production-ready, and M0 records its support/maintenance position and a qualification route.
OD-MD-02 recommended default (a): pin the upstream Rust client and maintain a vendored fork.

Facts (1 November 2026, from crates.io, GitHub and `cargo tree`/`cargo deny` on scratch manifests outside the repo):

| Candidate | Facts | Assessment |
|---|---|---|
| `tikv-client = "=0.4.0"` (crates.io, 2026-02-07; the newest release; previous 0.3.0 on 2023-11-21) | Normal graph with `default-features = false`: tonic 0.10.2 → tokio-rustls 0.24.1 → rustls 0.21.12 (ring provider); h2 0.3.27; rustls-webpki 0.101.7; no openssl. With default features, `prometheus/push` adds reqwest → native-tls → **openssl-sys**. Seven open vulnerability advisories and one unmaintained notice (table below) | **Not acceptable as released**: open vulnerabilities on the metadata mTLS path |
| upstream master `547a216fa1` (2026-10-13, 19 days old; repository active, last push 2026-10-19; crate `version = "0.4.0"`, `rust-version = "1.93.0"`) | tonic 0.12.3, tokio-rustls 0.26.6, rustls 0.23.46, h2 0.4.20, rustls-webpki 0.103.16, prost 0.13.5. `cargo deny check advisories`: **no vulnerability**; only the unmaintained notice RUSTSEC-2025-0134 (rustls-pemfile 2.2.0, pulled by tonic 0.12) | **Selected base** (pin below); vendored, never as a git dependency (SEAM-01 forbids git dependencies) |
| tonic ≥ 0.13 | 0.13.1 and 0.14.6 (2026-05-07, ≥ 14 days) no longer depend on `rustls-pemfile`; offer `tls-aws-lc` | Optional fork delta: clears RUSTSEC-2025-0134 and lets the metadata mTLS use the same `aws-lc-rs` provider as the rest of nv-stx, so `ring` leaves the graph |

`ring` rule (operator rulings, 1 November 2026: "the ring library is not banned for this project, this is not a FIPS
certified project", refined to "only allow ring in third party packages, dont use it yourself"; lane nv-stx records
SEAM-01 OD-WS-15): `ring` may appear only as a transitive dependency of third-party crates; no nv-stx crate depends on
it or calls it, and every nv-stx crypto or digest use goes through `aws-lc-rs`. Third-party crates that pull `ring`
(`cargo tree -i ring -e normal`, 1 November 2026):

| Graph | Crates that depend on `ring` 0.17.14 directly | Path to the client |
|---|---|---|
| Pinned master `547a216fa1` | `rustls` 0.23.46, `rustls-webpki` 0.103.16 | `tokio-rustls` 0.26.6 → `tonic` 0.12.3 → `tikv-client` |
| Released 0.4.0 (not used) | `rustls` 0.21.12, `rustls-webpki` 0.101.7, `sct` 0.7.1 | `tokio-rustls` 0.24.1 → `tonic` 0.10.2 → `tikv-client` |

For `deny.toml` (lane nv-stx): `ring` with `wrappers = ["rustls", "rustls-webpki"]`, plus an xtask check that
`cargo tree -i ring` reaches no nv-stx crate except through the vendored client (nv-stx's own `rustls` use runs
with `default-features = false` and the `aws_lc_rs` provider, so it never enables ring). With the optional tonic
≥ 0.13 `tls-aws-lc` delta, `ring` leaves the graph entirely (to be confirmed by `cargo tree` when the fork is built).

Advisory analysis (RustSec database as fetched by `cargo deny` on 1 November 2026):

| Advisory | Kind | Crate in 0.4.0's graph | Fixed in | Cleared by a newer client release? | Cleared by upstream master `547a216fa1`? |
|---|---|---|---|---|---|
| RUSTSEC-2026-0258 (2026-08-17) h2 unbounded empty DATA frames | vulnerability | h2 0.3.27 (via hyper 0.14 / tonic 0.10) | h2 ≥ 0.4.16 | No: 0.4.0 is the newest release | **Yes**: h2 0.4.20 |
| RUSTSEC-2026-0346 (2026-10-14) `Debug` impls for client session values expose TLS secrets | vulnerability | rustls 0.21.12 | rustls ≥ 0.23.46 | No | **Yes**: rustls 0.23.46 |
| RUSTSEC-2026-0349 (2026-10-14) unauthenticated ServerHello can downgrade later connections to classical key exchange | vulnerability | rustls 0.21.12 | rustls ≥ 0.23.46 | No | **Yes**: rustls 0.23.46 |
| RUSTSEC-2026-0098 (2026-04-14) name constraints for URI names incorrectly accepted | vulnerability | rustls-webpki 0.101.7 | rustls-webpki ≥ 0.103.12 | No | **Yes**: rustls-webpki 0.103.16 |
| RUSTSEC-2026-0099 (2026-04-14) name constraints accepted for certificates asserting a wildcard name | vulnerability | rustls-webpki 0.101.7 | ≥ 0.103.12 | No | **Yes**: 0.103.16 |
| RUSTSEC-2026-0104 (2026-04-22) reachable panic in CRL parsing | vulnerability | rustls-webpki 0.101.7 | ≥ 0.103.13 | No | **Yes**: 0.103.16 |
| RUSTSEC-2026-0382 (2026-10-20) certificate verification may accept distrusted intermediates | vulnerability | rustls-webpki 0.101.7 | ≥ 0.103.16 | No | **Yes**: 0.103.16 (exactly the floor) |
| RUSTSEC-2025-0134 (2025-11-28) rustls-pemfile is unmaintained | unmaintained (no fix exists) | rustls-pemfile 1.0.4 | none | No | **No**: rustls-pemfile 2.2.0 remains (tonic 0.12); cleared only by the tonic ≥ 0.13 fork delta |

The master result holds for the lockfile resolved on 1 November 2026; the vendored copy's `Cargo.lock` must hold
h2 ≥ 0.4.16, rustls ≥ 0.23.46 and rustls-webpki ≥ 0.103.16, and `cargo deny check advisories` runs on every CP-019
build (SEAM-01 CT-WS-05).

**Client pin (OD-MD-02 option (a), recommended for the freeze record):** `tikv/client-rust` at master commit
`547a216fa1` (full SHA recorded when vendored), vendored into the repository (location and crate name per SEAM-01 §3.1
once WP-M0-02 lands), used with `default-features = false` (no prometheus push, so no openssl), linked only by
`providers/cp-019-tikv-metadata` (INV-MD-01; cargo-deny `wrappers`). Recommended but not required fork delta: tonic
≥ 0.13 with `tls-aws-lc`, which clears RUSTSEC-2025-0134. The released crate 0.4.0 is never used.

Support/maintenance position to record in OD-MD-02: upstream is maintained (commits weekly in October 2026) but ships
releases rarely (0.3.0 → 0.4.0 took 26 months) and its only current release carries seven vulnerability advisories;
nv-stx therefore owns a vendored copy, re-runs `cargo deny` daily in CI, rebases on upstream monthly or on any new
advisory, and requalifies (CT-MD-38 plus §4 tasks 2a-4) on every bump. Client-server compatibility of the pinned
commit with TiKV/PD v8.5.8 (kvproto) is **not** assumed: task 1 on the card (§4, row 1) qualifies it.

**Vendored (1 November 2026, WP-M0-11 task 1, PR `PR/wp-m0-11-vendor-tikv-client`).** Under SEAM-01 0.8 (INV-WS-51):

- **Pin.** Full commit `547a216fa1a4c2cca5dce5443b04d59e97014774`, committer date 2026-10-13.
- **Source.** `https://codeload.github.com/tikv/client-rust/tar.gz/<commit>`, tarball sha256
  `6355f0597ec977e02bb4a708910321fa6cc02418ae551c9ed2e6d6d36122e3f3`.
- **Tree.** Copied unmodified to `vendor/rust/client-rust-547a216/`: 171 files, no build script, no C/C++.
  - `tree-sha256 = a81de1a59570b0f996f0f71f903b45b58798cef7cce5410232170f113e7bb03b`. `cargo xtask check-deps` and an
    independent Python implementation of the same algorithm agree on it.
  - It is registered in `schemas/workspace/vendored.toml` with consumer `nv-stx-cp-019-tikv-metadata` only.
- **Resolved graph** with `default-features = false`: tonic 0.12.3, h2 0.4.20, rustls 0.23.46, rustls-webpki
  0.103.16, tokio-rustls 0.26.6, prost 0.13.5. 58 packages were added to `Cargo.lock`, and no existing version
  changed. `cargo tree` shows:
  - only CP-019 depends on tikv-client;
  - `ring` is reached only through `rustls` and `rustls-webpki`;
  - no `openssl-sys`.
- **Advisories.** `cargo deny check` is clean except RUSTSEC-2025-0134. That one carries a disposition with expiry
  2026-12-31 or the WP-M0-18 freeze, in `evidence/advisories/RUSTSEC-2025-0134.md`.
- **Finding: the process crypto provider.** tonic 0.12.3 builds the client TLS with `rustls::ClientConfig::builder()`,
  which uses the process-default provider (`tonic-0.12.3/src/transport/channel/service/tls.rs:36`).
  - nv-stx-storage links both CP-019 (tonic enables rustls `ring`) and nv-stx-identity (`aws_lc_rs`). Its rustls
    therefore has both providers, and `builder()` panics ("Could not automatically determine the process-level
    CryptoProvider").
  - The panic is shown by `providers/cp-019-tikv-metadata/tests/crypto_provider_missing.rs`.
  - CP-019's `client::install_crypto_provider()` installs aws-lc-rs and refuses any other installed default
    (`ERR_INTERNAL`). It must run before the first client is built, which is the task 3 broker start-up.
- **Remaining.** The tonic ≥ 0.13 fork delta would remove both `ring` and RUSTSEC-2025-0134.

### 1.3 What a pin change triggers

A new TiKV, PD or client version is a new platform BOM digest (SEAM-19), reruns §4 tasks 2, 2a, 3, 4 and CT-MD-38,
and updates Appendix A. PingCAP security releases on the 8.5 line are tracked through the tiup mirror manifests.

## 2. Building TiKV/PD for aarch64 off card

Nothing is built or compiled on the card (INV-DEP-10). All steps run on the D12 builder `builder-jammy-aarch64` =
EC2 `securedrop3-warm-build` (Ubuntu 22.04.5 aarch64, glibc 2.35, the card's OS family), which holds no PDK, channel,
SSH or signing credentials.

### 2.1 Primary route: fetch and verify the PingCAP artifacts

1. Fetch `timestamp.json`, `snapshot.json`, the component manifests and the two tarballs from
   `https://tiup-mirrors.pingcap.com/` into an empty lane-owned directory.
2. Verify the chain fail-closed: `snapshot.json` sha256 and length equal `timestamp.json`'s entry; each component
   manifest's length equals the snapshot entry and its version equals the pinned manifest version (7327, 7875); each
   tarball's sha256 and length equal the manifest's `v8.5.8` entry for the verifier's own platform (`linux/arm64` on
   the card and the arm64 bed, `linux/amd64` on the x86_64 bed, D35). **Still to add before the first
   counted card run:** verification of the ed25519 signatures of `root.json` → `index.json` → component manifests
   against a pinned tiup root (the manifests carry signatures by key id `a61b695e2b86…`; this document did not verify
   them). Until then the pinned sha256 values in §1.1 are the trust anchor and any mismatch stops the build.
3. Extract and check: ELF machine AArch64; highest `GLIBC_` symbol ≤ 2.35; `NEEDED` within the §1.1 lists; build-id
   recorded; `--version` reports the pinned release and tag commit; `ldd` resolves on the builder.
4. Configuration check: `tikv-server --config <file> --config-check` must return 0 for the rendered config and must
   return non-zero for a falsification copy containing an unknown key (observed: `unknown configuration options:
   storage.no-such-key-nvstx`, rc 1). **PD does not fail on unknown keys** (observed: `Config contains undefined item`,
   rc 0), so the renderer must treat any `undefined item` line from `pd-server --config-check` as failure.
5. Record a build record (SEAM-01 `build-record.v1` once WP-M0-02 defines it) naming source URL, manifest versions,
   sha256 values, build-ids and the builder image digest; package as a SEAM-19 `third-party-runtime` artifact through
   `cargo xtask dist` when that exists. The tarballs are never copied to the card by SSH/SCP for product use; delivery
   is the package path (INV-CON-40). For the M0 probe the WP-M0-03 runner stages them under the approval-register row.

### 2.2 Fallback route: source build at the pinned tag

Used only if the PingCAP artifact fails card qualification and a rebuild (or a patch) is needed.
- PD: `git clone --branch v8.5.8` (verify HEAD = `4ecadf2f…`), user-level Go `1.25.12` (go.mod `go 1.25.12`; the
  builder's distro Go is 1.18.1, too old) fetched from go.dev and checked against its published sha256, then
  `make pd-server-basic` (no dashboard, no swagger; the full `make pd-server` also needs `unzip` on the builder) with
  `GOTOOLCHAIN=local`.
- TiKV: `git clone --branch v8.5.8` (verify HEAD = `a1fdd6a5…`), rustup with `RUSTUP_HOME`/`CARGO_HOME` under the
  lane directory (toolchain from the tag's `rust-toolchain.toml`: `nightly-2026-01-30`), then `make dist_release`
  (the profile the PingCAP binary reports), `CARGO_BUILD_JOBS` capped. The builder already has git, cmake, clang,
  gcc/g++, make, perl, python3 and curl; it has no rustup, cargo or protoc.
- The rebuilt binary must report the same commit and feature list as §1.1; differences are recorded, and a rebuilt
  binary is a new artifact digest.
- Appendix A.3 records what the probe of this route on 1 November 2026 showed.

### 2.3 The CP-019 client

The client fork (§1.2) is built as part of the workspace's `aarch64-unknown-linux-gnu` build on the same builder
(WP-M0-02), with `cargo deny` clean, `--locked`, and the CP-019 artifact's `NEEDED` list within SEAM-01's allowlist.

## 3. Fit and measurement method (task 2)

### 3.1 Preconditions (each checked, recorded, and fail-closed)

1. WP-M0-03 runner and `card-guard` present; the run goes through them, with pre/post health (SEAM-01 run record).
2. Approval-register row for TiKV/PD (paths, ports, units, undo) present before the first start.
3. Clock pre-check (§6.5 procedure; nv-stx never sets the clock itself).
4. Mount identity: `findmnt -no FSTYPE,SOURCE,UUID /mnt/kingston1tb` returns `xfs`, source `/dev/nvme1n1` and the
   UUID recorded by the WP-M0-01 probe (`evidence/runs/m0-fsp01-probe-20261101-s1/`); otherwise the units do not
   start. **Never fall back to the boot SSD** (D24).
5. Free space above the floor of §3.6.
6. No other TiKV/PD process on the card; every M0 probe process stopped (card state rule, §5).
7. Port check against the WP-M0-04 port table for 2379, 2380, 20160, 20180 and every listener of §4 task 2a.
8. Open-file limit: the unit's `LimitNOFILE` ≥ what the pinned TiKV demands at start-up.
   - That is `3 × max-open-files + 1000` with `rocksdb` and `raftdb` both at `max-open-files`: 13 288 at the §3.3
     value of 4096.
   - It was measured from the pinned v8.5.8's own check: "expect greater or equal to 13288" at 4096 and 7144 at
     2048 (`evidence/runs/wp-m0-11-tikv-open-files-20261102/`), and lane nv-stx2's EC2 0b log agrees.
   - The earlier `2 × max-open-files + 1024` (9216) made both beds' first fit NO DATA (2 November 2026).
   - `tikv-pd-fit preflight` reports this value as `open_files_needed`.
   - Observed off card: soft limit 1024 / hard 1 048 576 for a login shell, so the unit must set it. Any system-wide limit or
   sysctl change is register row R17 with its undo (routine rows: standing approval, 1 November 2026).

### 3.2 Layout, units and listeners (SEAM-19 §3.9, §3.26; OD-MD-21 closed (D24))

| Item | Value |
|---|---|
| Data directories | `/mnt/kingston1tb/nv-stx-dev/nv-stx-meta/tikv/` and `/mnt/kingston1tb/nv-stx-dev/nv-stx-meta/pd/`, never under a SEAM-04 pool root. `nv-stx-dev` is the working directory lane nv-stx2 creates once, `ubuntu:ubuntu 0755`, under R05: the mount root is `root:root 0755` and M0 runs execute as `ubuntu` (window 3, 1 November 2026). The harness reports a missing or read-only data root as NO DATA. The `nvstx-tikv` 0700 ownership applies once the CP-019 units exist. M0 keeps the existing mount; remounting under `/srv/nv-stx/pools/<pool-id>/` is DEV-0's `MountPool` work and needs the operator's go |
| Units | `nv-stx-pd.service`, `nv-stx-tikv.service` in `nvstx-meta.slice`, user `nvstx-tikv`; installed disabled (no `WantedBy=`); `ReadWritePaths` = the `nv-stx-meta/` subtree only; `OOMScoreAdjust=1000`; `MemoryMax=` from the preset; `LimitNOFILE` per §3.1 item 8; stopped at session end and before any approved reboot |
| Listeners | PD client 127.0.0.1:2379, PD peer 127.0.0.1:2380, TiKV 127.0.0.1:20160, TiKV status 127.0.0.1:20180. Off card PD v8.5.8 also opened **two further loopback TCP listeners on ephemeral ports** (observed 42645 and 46673); task 2a identifies them and confirms they are loopback-only on the card |
| TLS | `meta` plane leaves (P-256) under a P-384 `meta` CA; task 2a |

### 3.3 Configuration skeleton (explicit values; SEAM-03 §8 starting preset)

SEAM-03 §8 [PROPOSED] starting dev preset on BF3 B3220: TiKV memory cap 6 GiB with an explicit 2 GiB block cache, 4
cores; PD 1 GiB, 1 core; CP-019 broker 1 GiB. Presets are owned by SEAM-19 and set every cache and memory capacity
explicitly instead of relying on vendor defaults. The off-card run showed why: on a 123 GiB host, v8.5.8 derived
`raft-engine.memory-limit` = 19 898 269 900 B, `server.end-point-memory-quota` = 16 581 891 584 B,
`server.grpc-concurrency` = 8, `storage.scheduler-worker-pool-size` = 8, `import.num-threads` = 8,
`backup.num-threads` = 8 and enabled `log-backup`, `resolved-ts` and `cdc` workers from host size. The card config sets
at least:

| Key | Starting value [PROPOSED] | Why |
|---|---|---|
| `memory-usage-limit` | `6GiB` | SEAM-03 §8 cap |
| `storage.block-cache.capacity` | `2GiB` | SEAM-03 §8 |
| `storage.reserve-space` / `storage.reserve-raft-space` | `5GiB` / `1GiB` (TiKV default or higher, task 2) | Off card TiKV created a 2 079 076 352 B `space_placeholder_file` in its data dir; this counts against the disk |
| `raft-engine.memory-limit` | `512MiB` | Host-derived default is unusable on a card |
| `server.end-point-memory-quota` | `256MiB` | Host-derived default |
| `server.grpc-concurrency` | one per 8 host cores, within 5..=16 (5 on the card, 8 at 64 vCPU; the T1 bed's `local_meta.grpc_concurrency` rule; S6.28 step 1, `config::grpc_floor`) | 2 gRPC threads queued every view read once regions split (nv-stx8, arm64, 12 Nov: cp019.view 7.18 → 1.91 ms and +18.5 % PUT c32 at 8); `tikv-pd-fit` warns below it, and on load-based split left on with one store |
| `readpool.unified.max-thread-count` | `4` | Fit the 4-core budget |
| `storage.scheduler-worker-pool-size` | one per 16 host cores, within 4..=16 (4 on the card and at 64 vCPU; the T1 bed's `local_meta.scheduler_pool` rule; `config::sched_floor`) | 2 scheduler threads ran at 1.67 of 2 cores under 64 KiB PUT c32 (nv-stx5, arm64, 12 Nov, gRPC 8 and load split off); 4 gave +3.6 % with the pool at 1.97 cores; `tikv-pd-fit` warns below it. The card's 4 is unmeasured |
| `rocksdb.max-open-files`, `raftdb.max-open-files` | `4096` each | Bounded file handles (§3.1 item 8) |
| `rocksdb.max-total-wal-size` | `1GiB` | Bounded WAL |
| `log-backup.enable`, `cdc`/`resolved-ts` workers | off / minimum | nv-stx does not use them; SEAM-24 owns backup |
| PD `quota-backend-bytes` | `8GiB` | PD storage bound (task 2) |
| PD `replication.max-replicas` | `1` | Single member; never imitate replicas with extra processes (MVP §3 L232) |

These starting values are tuned by the measurements below and recorded in the preset `dev-combined-bf3-b3220@1`
(WP-M0-20 task 0 owns the preset; this WP supplies the TiKV/PD rows).

### 3.4 Metrics, definitions and how they are taken

| Metric | Definition | Source on the card | Sampling |
|---|---|---|---|
| Startup time | Unit start → PD `/pd/api/v1/health` healthy (PD); PD healthy → TiKV store `Up` with ≥ 1 region leader (TiKV) | runner timestamps, PD API | per start, 5 cold starts |
| Idle CPU | CPU seconds per wall second of each unit's cgroup over a 5-minute idle window after a 2-minute settle | `cpu.stat` `usage_usec` of each unit's cgroup | start/end of window |
| Idle RSS | Cgroup `memory.current` and process RSS | cgroup, `/proc/<pid>/status` | 1 s, report p50/max |
| Loaded CPU/RSS | As idle, during the §3.5 load profile | as above | 1 s |
| Write amplification | Physical bytes written by TiKV+PD ÷ logical bytes committed by the load driver; split into raft log (raft-engine), KV WAL and SST flush/compaction | `/proc/<pid>/io` `write_bytes` per process; directory byte deltas of `raft-engine/` and `db/`; the pinned release's own `/metrics` counters on 20180 (names read from the release's output, never assumed) | start/end of load, plus 1 s |
| Disk usage | Bytes under `nv-stx-meta/` and filesystem free space | `du`, `statfs` | start/end |
| TSO/latency | Client-observed p50/p99 of the load's transactions | load driver | per transaction |

The load profile is SEAM-03-shaped: keys and values of the size distribution measured in task 8 (until then the
SEAM-03 §3.4 header sizes: 1-byte format, 1-byte class, 16-byte tenant, 16-byte namespace, family, key suffix), a mix
of small pessimistic publication transactions of about 19 keys (SEAM-03 §3.9), point reads and 1 000-entry ordered
scans. The driver is the task 3 broker prototype; until it exists, a CP-019 example under
`providers/cp-019-tikv-metadata/examples/` (test tooling, never a product binary, §9.2.5) drives the client directly.
WP-M0-20's `tests/benchmarks/m0/fit-load.toml` references this profile for the whole-stack fit.

The idle fit's benchmark definition is `tests/benchmarks/m0/tikv-pd/benchmark.toml` (`m0-md-tikv-pd-fit`, CT-MD-39 BF3
half, `benchmark.v1`, validated by CT-WS-45). It names the seed (`none`, no load generator), the warm-up runs, the
duration cap and the BOM. `benchmark.v1` has no field for the rate or the barrier/sync settings. The idle fit applies
no load, and its sync settings are those of the rendered configuration that `tikv-pd-fit check-config` validates. The
loaded profile gets its own definition once its driver exists.

### 3.5 Run control

- **Thermal (operator ruling, 1 November 2026):** run as hard as the work needs; never stop or slow a run because of
  temperature alone. `card-guard` samples every 1 s and pulls back only on a throttle signal: CPU `scaling_cur_freq`
  below `scaling_max_freq` under load, any thermal `cooling_device*/cur_state` > 0, kernel or mlx5 thermal/throttle
  messages, or the boot NVMe's thermal-management transition counters or T2 time above the measured idle rate (D31)
  increasing. On a signal: stop or reduce the run, record it, wait until the signal clears, continue. Temperatures and
  the boot NVMe's warning-temperature time are still recorded in every run record, never a pull-back; any
  critical-temperature time growth aborts the run in every mode (operator decision, 1 November 2026 (D32)); its
  `critical_warning` bits other than bit 1 abort too and bit 1 (over-temperature) pulls back, with a run-granularity resume in `run-set` (D34).
- **Run length (operator ruling, 1 November 2026, superseding D2):** no run-length cap on fsp01; 24-hour, drift and
  soak runs are allowed and in scope. Every run, short or long, carries a per-run heartbeat source and a heartbeat
  timeout that covers its whole length, enforced by `card-guard` (M0 §11 V05). Card time is still one heavy run at a
  time inside the window the orchestrator grants.
- **Long runs this WP schedules** (each run alone on the card, TiKV/PD the only nv-stx load, §5 card state):
  (L1) 24-hour idle soak of the single-member cluster: RSS and CPU drift, compaction and GC background work, disk
  growth, PD TSO continuity; (L2) sustained-load run of at least 4 hours at the §3.4 profile, long enough for RocksDB
  compaction to reach steady state, so that the write-amplification figure is the steady-state one and not the
  first-flush one (short runs report both and say which); (L3) the CT-MD-24 protocol cases repeated over a 24-hour
  GC cycle with `min_mvcc_history` at its configured value. Each long run's pre/post harness-health checks are the
  same as §4's; a run that loses its heartbeat is `NoData`.
- **Non-thermal aborts:** NVMe loss or reset; mlx5 fatal; card unreachable > 60 s; memory pressure or OOM; free space
  below the floor (§3.6); a baseline platform service restarted or the DTS pod evicted (a fit failure, not a pull-back);
  a guard source unsampled > 2 s (`NoData`).
- `card-guard` may stop only `nv-stx-*` units or units the run created.

### 3.6 Free-space floor (OD-MD-21 record item)

[PROPOSED], for WP-M0-11 to record: alarm when free space on `/mnt/kingston1tb` falls below **10 % of the filesystem
size**, and refuse to start PD/TiKV (or abort the run) below **5 %**. With the WP-M0-01 probe's facts
(`evidence/runs/m0-fsp01-probe-20261101-s1/`: `nvme1n1`, XFS, 999 716 507 648 B, 992.7 GB free on 1 November 2026)
that is about 100 GB (alarm) and 50 GB (refusal). Basis: TiKV `reserve-space` (5 GiB) plus its placeholder file and PD `quota-backend-bytes` (8 GiB) must fit
above the refusal line, and the WP-M0-12 XFS measurements share the disk. Values are revised from task 2's measured
disk usage; the number recorded in OD-MD-21's row is the measured one.

### 3.7 Labels on every run record

`single-card`, `colocated-processes`, `data-disk-nvme-of-host-exported`, `clock-set-from-host` (after the clock
pre-check) and the §9.1.15 vocabulary from WP-M0-03. Never quorum, failure-domain, durability or card-owned-disk
evidence (INV-TOP-48; D24).

## 4. Test plan by task

Each card task runs inside the WP-M0-03 runner. **Harness health for every card task (F16):** before and after each
run, PD `/pd/api/v1/health` healthy, the TiKV store `Up` with a region leader, and (from task 3 on) an authorised
positive broker read of the seeded two-namespace fixture succeeds; otherwise the run is `NoData`, not a failure. The
probe itself is falsified once per session: run against a stopped PD it must report unhealthy (done off card in
Appendix A.2). A rejection passes only with the expected SEAM-03 `MD_*` code; any other code, a transport error or a
timeout is `NoData`. The cluster is restored to healthy before the next case.

| Task | What is measured or proven | Method | Conformance tests | Pass rule | Paired control / falsification | Level |
|---|---|---|---|---|---|---|
| 1 | Pins and qualification route | §1, §2.1 on the builder; on the card: start, `--version`, `ldd` and a client round trip with the fork against v8.5.8 | CT-MD-38 (pin recorded) | Release and commit as §1.1; glibc resolves; client transaction commits | A tarball with one flipped byte must fail the hash check | off card + real-card |
| 2 | Fit: idle/loaded CPU and RSS, write amplification, startup time; start-up preconditions | §3 | CT-MD-39 (BF3 half) | All values recorded with their conditions; startup succeeds with the §3.3 config; no baseline service restarted | §3.1 item 4: with the mount absent (simulated by pointing the check at an unmounted path in a dry run) the unit must not start and nothing appears on the boot SSD | real-card |
| 2a | Listener TLS (F15) | Run-scoped test `meta` and `svc` CAs in `.nv-stx-dev/` (never committed). Census every listener (`ss -ltnp` for the two PIDs, including PD's ephemeral loopback listeners); connect to each with (a) no client cert, (b) a `svc` leaf, (c) an expired `meta` leaf, (d) a valid `meta` leaf; record certificate reload without restart (OD-ID-16) | CT-ID-24 (TiKV/PD half) | Only (d) succeeds on every listener | (d) is the positive control; a listener where (a) succeeds fails the case | real-card (open, `NOT_AVAILABLE` while the card is held); generic-host row added (D35 R-A, §7.7) |
| 3 | Broker prototype over the real cluster | Seeded two-tenant × two-namespace fixture with identical bucket/key names. Every broker path including empty prefix, range end and admin operations; foreign-scope rejection; continuation tokens. Admin and metadata-health callers only over SEAM-12 `storage.broker.local` 0x0026 (`/run/nv-stx/mdbroker/broker.sock`), never `nvrpc/1` | CT-MD-08, CT-MD-09, CT-MD-10, CT-MD-17 (real-card half) | Every forbidden case rejected with its `MD_*` code before submission | Each rejection paired with the permitted operation on the same fixture (own-scope scan returns the seeded rows; own continuation resumes). Falsification: a test double with the scope check removed must fail CT-MD-08 and CT-MD-09 | real-card |
| 4 | Pessimistic locks and the shared guard (OD-IO-05, OD-LK-04); ambiguous commit; TSO accessor and lease clock margins (OD-MD-16, OD-ERR-16); keyspace mode (OD-MD-08); GC/safe-point APIs; registration and fencing with several broker processes | Fault hooks in the prototype; kill broker/TiKV between publication steps; injected commit timeouts; races against an abandonment CAS; GC advancement racing lease registration | CT-MD-11, CT-MD-12, CT-MD-24 (protocol half), CT-MD-25, CT-MD-33 | Never a partial head/version/index/outbox; exactly one of commit/abandon wins; safe point monotonic; quorum loss fails mutations and fresh reads | Each GC case paired with a successful valid-snapshot read under active GC; CT-MD-33 only after a positive precheck. Several broker processes on one card are protocol evidence only, never quorum | real-card (protocol) |
| 4a | PD/TiKV after a backwards clock step (F31) | Persisted single-member cluster started with wall clock behind PD's saved TSO, then clock stepped forward; record TSO monotonicity/continuity, TSO-vs-wall gap, lease expiry, GC safe-point candidate, TLS failures | CT-MD-24 (with its paired valid-snapshot read) | TSO never goes backwards; leases expire by TSO rules | Paired valid-snapshot read | real-card (protocol), in a post-reboot window: register row R12 (reboot), covered by the operator's standing approval of 1 November 2026, with its undo, after the reserved clock CTs and before the §6.5 clock step. The card clock is never set back by hand; the shared builder cannot host this case (no sudo) |
| 5 | Escrow shard conflict rate; the extra reservation transaction per small PUT (OD-ADM-07, OD-ADM-02) | `S = 8` shards per (scope, dimension); concurrent reservers at 1, 4, 16, 64 lanes; small-PUT latency with and without the reservation transaction | (records for SEAM-21) | Conflict rate and added latency recorded | Same load with the reservation disabled (baseline) | real-card |
| 6 | Barrier read lock resolution for SEAM-24 (OD-BAK-22) | Backup-reader lease + barrier read while writers hold pessimistic locks; record lock resolution and wait | (records for SEAM-24) | Barrier read never returns a partial transaction | Barrier read with no concurrent writers | real-card |
| 7 | Local-IPC LB metadata adapter prototype: `ResolveRead`, `PageWindow`, `SubscribeInvalidations`, `LookupCredential` (plus `ReadPolicyState`, `LookupLimits`, `ReadTimeState`, `AppendMeterCheckpoint`) | `LookupCredential` takes `{endpoint, endpoint_generation, access_key_id, date, region}` and returns a `CredentialAnswer` with exactly the SEAM-07 `SigningKeyGrant` fields, never the secret (OD-MD-12). Subscription dropped and reconnected mid-batch, backlog overflow forced, resume point behind the retained outbox | CT-MD-27, CT-MD-28 (protocol), CT-MD-65 (real-card part) | Forged scope, unassigned namespace, stale policy generation and foreign hints rejected; in each invalidation case the client receives `ResetRequired { resume_from }`, drops the namespace's hints and limit terms, resubscribes | Each rejection paired with the permitted call; a response containing secret bytes fails the case | real-card |
| 8 | Key and value sizes for OD-DM-01 | Sizes of every SEAM-03 family key and value written by tasks 3-7 | CT-MD-04, CT-MD-05, CT-MD-06 (golden; both architectures) | Histogram recorded per family | Golden fixtures identical on aarch64 and x86_64 | golden + real-card |
| 9 | Remote LB metadata adapter over the authenticated session on H2 | — | — | — | — | `NOT_AVAILABLE`: no second card or RDMA switch (D9); EX-M0-05's remote half stays Partial; release-gate evidence only (D24) |

Run definitions for the tasks the harness can run today (task 1 on-card half: `m0-md-tikv-pd-version-1`; task 2:
`m0-md-tikv-pd-fit-1`) are the WP-M0-03 runner plans in `tests/benchmarks/m0/runs/` (expected outcomes, NO DATA paths,
card state and the register rows in `runs/README.md`, where R14/R17 fall under the D28 standing class, each use with its
own action-log row and undo; dry-run off card by `cargo test -p
nv-stx-scenarios --test m0_run_plans`). `tikv-pd-fit fit` reports an unmet precondition as `"verdict": "no-data"` (exit
0), which the plan's `workload_health` check turns into `NoData`. Tasks 2a-8 need the broker prototype and get plans
when it exists. Outputs: run records under `evidence/runs/` (WP-M0-03 schema) with the §3.7 labels; the OD outcomes this WP closes are
recorded by the freeze WPs (WP-M0-18, WP-M0-19 for OD-ID-16) per §9.2.5: OD-MD-02, -06, -08, -16, -21 (floor value);
OD-IO-05; OD-LK-04; OD-ADM-02, -07; OD-ERR-16; OD-TOP-15; OD-ID-16; OD-AUZ-06; OD-BAK-22; input to OD-DM-01.

## 5. Card state lifecycle (M0 F71)

The WP-M0-11 units are **stopped, not removed**, before WP-D0-12 step 2 and during every measurement window
(WP-D0-20 footprint, CT-CON-12, and WP-M0-12 task 1 [PROPOSED]); restarted for WP-D0-14 tasks 2-5; removed only at
WP-D0-19 step 1b with the operator's go. Every run record states the TiKV/PD unit state. Window teardown (`/nv-dev-stop`)
stops both units; the data directories stay unless an approval-register wipe row says otherwise.

## 6. Dependencies and next steps

**Tooling on main:** the fit harness `providers/cp-019-tikv-metadata/examples/tikv-pd-fit/` (test tooling, never a
product binary) implements §2.1 steps 2-4 (`verify`: chain by length and sha256, ELF AArch64, highest GLIBC ≤ 2.35,
`NEEDED` allowlist; `check-config`: TiKV rc and PD `undefined item` lines), §3.3 (`render`: every key explicit, with a
completeness check), §3.1 items 4, 5, 8 (`preflight`: mount identity from `/proc/self/mountinfo`, the 10 %/5 % floor,
open-file limit) and §3.4/§4 harness health (`fit`: the pre-probe must be unhealthy, PD healthy then the store `Up` with
a leader, 1 s RSS/CPU samples, pre-stop probe, SIGTERM to its own children only). `--allow-offcard-dir` is refused on
any host with `/mnt/kingston1tb`. Off-card dry run on the D12 builder, 1 November 2026, against the pinned PingCAP
binaries:
- `verify` passed: both binaries AArch64 with GLIBC 2.17. A tarball with one changed byte failed: "pd tarball does
  not match the pin".
- Every rendered key passed both binaries' `--config-check`. An unknown PD key was rejected (rc 1).
- `fit`, with 60 s of idle sampling:
  - PD was healthy after 0.55 s, and the TiKV store was Up with a leader 10.55 s later.
  - Idle CPU over 59 s: PD 85 ticks and TiKV 45 ticks at `CLK_TCK` 100.
  - RSS: PD 109-126 MiB (111 668 → 128 892 KiB); TiKV 2.40 GiB, flat from the first sample, so the 2 GiB block cache is resident at once.
  - Shutdown: TiKV took 20.8 s (its graceful-shutdown timeout) and PD 0.2 s; no process was left behind.
  
  These Graviton figures are not card evidence. The same 23 unit tests pass on x86_64 and aarch64.

| Next step | Waits for |
|---|---|
| Vendored client (`tikv/client-rust` 547a216fa1), CP-019's explicit `aws-lc-rs` process provider install (rustls then has both providers compiled in), task 1 client round trip | SEAM-01 rule for a vendored third-party source crate (lane nv-stx): an in-repo path crate is treated as first-party by `cargo xtask check-layers`/`check-seams`/`check-deps` today |
| `nv-stx-metadata` key/value codecs, broker (task 3) and LB adapter (task 7) prototypes, key sizes (task 8) | SEAM-03 Gate B defaults (D20), then the vendored client for real-cluster runs |
| tiup root signature verification step in §2.1 | WP-M0-02 build-record schema (folded into the build record) |
| Run records and benchmark definitions for the harness output | Done: the run plans are in `tests/benchmarks/m0/runs/`, and the idle-fit definition is `tests/benchmarks/m0/tikv-pd/benchmark.toml` |
| Card tasks 1-8 | WP-M0-03 `card-guard`; approval-register row; card window |
| Task 4a | A post-reboot card window (reboot row in the register under the standing approval; window from the orchestrator) |
| Task 9 | Operator-provided second card and fabric (release gate) |

## 7. Generic host (D35): the idle fit on x86_64 and arm64

MASTER_PLAN §3 intent 1a (D35, 1 November 2026) adds a generic-host profile beside BlueField. The D35 study lists
"TiKV/PD … on both architectures" as an unconfirmed hypothesis. This section defines the run that confirms or
refutes it on the EC2 beds (lane nv-stx2's beds, lane nv-stx3's phase-0 probes).

### 7.1 What it is, and what it is not

- **What it is:** the §3.4 idle fit (startup, idle RSS and CPU, stop), at level `generic-host`, once per architecture.
  It uses the same pinned v8.5.8 release (each platform's own tarball, §1.1), the same rendered configuration (§3.3)
  and the same harness (`tikv-pd-fit fit … --generic-host`), with the card's 420 s idle window.
- **What it compares:** x86_64 with arm64 on the matched bed pair, never bed with card. vCPU count, CPU model and page
  cache all differ from the BF3, so a bed number is never read as a card number. The host facts (`host-facts.json`) are
  recorded beside every fit (lane nv-stx2, bed owner, 2 November 2026).
- **What it is not:**
  - It never ticks CT-MD-39's real-card row (BF3 and BF4 per SKU). That row stays `NOT_AVAILABLE` until a card run
    (D35 R-A; D35.5; SEAM-03 §3.26 of #260).
  - It is no durability evidence. It runs on instance store, which a stop or terminate loses, and a crash there shows
    crash consistency only (D35.4; SEAM-19 §3.28.4, INV-DEP-60).
  - It is not DPU-owned-disk evidence (INV-DEP-47).
  - It does not cover CT-MD-39's "incremental per namespace" half, which needs the broker, as on the card.
- **Recording:** raw facts only until #260's run-record fields land. Phase 0 keeps the fit JSON and host facts as files
  with no run record and no CT claim (lane nv-stx3's phase-0 plan).

### 7.2 Definitions

Two plans, generated by `runs/gen.py` (`generic_fit`) in the WP-M0-03 runner format:
- `d35-md-tikv-pd-fit-generic-x86_64-1` (host class `generic-x86_64-nvme`, build triple `x86_64-unknown-linux-gnu`,
  TiUP `linux/amd64`);
- `d35-md-tikv-pd-fit-generic-arm64-1` (host class `generic-aarch64-nvme`, triple `aarch64-unknown-linux-gnu`,
  `linux/arm64`).

Both plans use:

| Field | Value |
|---|---|
| Level and CT | `generic-host`, `CT-MD-39` |
| Guard | the host profile (SEAM-19 §3.28.3) on the pool device, by path |
| Data mount and directory | `/mnt/nv-stx-d35-pool`, `/mnt/nv-stx-d35-pool/nv-stx-dev` |
| Workload | `tikv-pd-fit fit <scratch> /mnt/nv-stx-d35-pool/nv-stx-dev <pool device> 420 --generic-host`; the committed plans carry `/dev/nvme1n1` as a WINDOW placeholder, filled per bed and per session with `gen.py --pool-device` (§7.3) |
| Duration | 420 s idle, the card's value (lane nv-stx2's ruling), under a 1 200 s cap |
| Target | `host_class` per architecture; `instance_type` `i4i.2xlarge` (x86_64) and `i8g.2xlarge` (arm64); `virtualization` `virtual` (Nitro); `write_cache` observed on the bed, never in the definition |
| `dev_limitations` | `colocated-processes`, `ephemeral-instance-store`, `crash-consistency-only`, `no-encryption-at-rest` (D35 R-B: no CP-011 yet; the idle fit stores no customer data), `virtualized-host` |
| Assertions | exit 0, `"verdict": "ok"`, `"host": "generic-host"`, `"offcard": true` |
| NO DATA | `"verdict": "no-data"` |

Phase 0 (`tests/benchmarks/m0/d35-ec2-phase0/phase0.sh 0b`) runs the same argv before the generic-host transport
exists. `m0_run_plans::generic_plans_match_phase0_fit_line` keeps the data root, the device variable, the idle seconds
and the mode equal. In phase 1 the runner runs the plans themselves.

### 7.3 Bed requirements

- **Instance type:** non-burstable (D35 R-F). The beds are a matched pair, `i4i.2xlarge` (x86_64) and `i8g.2xlarge`
  (arm64). Both have 8 vCPU, 64 GiB and one 1,875 GB NVMe instance store, and both are virtual (Nitro), not metal
  (lane nv-stx2, 2 November 2026).
- **RAM:** at least 16 GiB, because the configuration caps TiKV at a 6 GiB memory limit with a 2 GiB block cache.
  The beds have 64 GiB, so the caps bind as configured. The Graviton builder dry run (§6) measured TiKV RSS at
  2.40 GiB and PD at about 126 MiB idle.
- **Instance-store size:** at least the TiKV reserve (5 GiB + 1 GiB, §3.3) plus PD's 8 GiB quota bound, plus the 5 %
  floor.
- **Pool device:** an NVMe namespace that `host-facts classify` admits as instance store (EC2 mapping
  `instance_store_model_strings`). It is never EBS, never the root disk, and has nothing mounted on it.
  - **Its index is not fixed.** Phase 0a (#317) read `nvme1n1` on i4i.2xlarge but `nvme0n1` on i8g.2xlarge, where
    `nvme1n1` is the EBS root, and the order may change across a stop/start.
  - So it is resolved per bed and per session by the model string "Amazon EC2 NVMe Instance Storage" and filled into
    the plans with `runs/gen.py --pool-device <dev> --out <dir>`. That rewrites `guard_device` and the workload argv
    of the generic plans only.
  - A test keeps the device out of every other field. A wrong value fails closed at the guard.
  - EC2 SMART temperature is not physical (EBS 0 K, the instance store a constant 273 K) and is never used as a
    signal.
- **Ubuntu 22.04** (D35 R-K). The open-file soft limit is raised to the preflight's `open_files_needed` (phase0.sh),
  or the fit is not attempted.

### 7.4 Order on the bed (phase 0b)

1. `host-facts health pre` and `host-facts facts`.
2. `classify <dev>` exits 0, then `mkfs.xfs` and mount at `/mnt/nv-stx-d35-pool` (only the device `classify`
   admitted). The pool root is `root:root 0755`. Then create the run user's `nv-stx-dev`, mode 0700, mirroring the
   card's R05. This happens only in phase 0b, after a PR adds the model strings captured in phase 0a to the EC2
   mapping; before that, `classify` refuses every device, which is correct.
3. `tikv-pd-fit verify` on the shipped TiUP files (the host platform's pins), then extract.
4. `tikv-pd-fit preflight … --generic-host`: the mount gate gives XFS from that device and not `/`, and the free-space
   floor and the open-file limit hold.
5. `tikv-pd-fit fit … 420 --generic-host`, with `/run/nv-stx-d35/hold` held for the fit's duration so the bed's
   idle watchdog stands down (the watchdog also skips `nv-stx-run-*` processes).
6. `host-facts health post`, then `SHA256SUMS`.
7. Pull everything off the instance before any stop (D35 R-F). The instance-store data is gone after a stop.

`fit` spawns `pd-server`/`tikv-server` as the run user and stops only its own children. Their state is under
`nv-stx-dev/nv-stx-meta/{pd,tikv,cfg}` on the pool (SEAM-19 §3.28.1); nothing goes to the EBS root but the staged
binaries and the outbox.

### 7.5 NO DATA and failures

- **NO DATA:** the harness prints `"verdict": "no-data"` (a precondition is not met, a foreign TiKV/PD process or
  listener exists, or the pre-start probe is healthy with nothing started). So does an unhealthy `host-facts health`,
  a failed or missing `classify`, a `verify` failure, an unmet open-file limit, or any step that never reached its
  output.
- **Product failure:** PD not healthy within 60 s, or the TiKV store not `Up` with a leader within 120 s, after the
  preconditions held. These are real facts about the upstream build on that host class, and they are reported, never
  retried into a pass.

### 7.6 Intake (raw facts now; a record after #260)

| Raw output | Becomes |
|---|---|
| fit JSON `pd_ready_s`, `tikv_up_after_pd_s`, `stop_s`, `samples[].{pd-server,tikv-server}_{rss_kib,cpu_ticks}`, `clk_tck` | the `benchmark.toml` metric names (§3.4), for a generic-host benchmark definition |
| fit JSON `labels`, `host`, `offcard`, `preflight` | checked against the plan, never copied blindly |
| `host-facts.json`: `kernel`, `glibc`, `dmi.virtualization_hint`, `nvme[pool].write_cache`, `memory`, `cpus` | `target.kernel`, `glibc`, `virtualization`, `write_cache` (observed, never guessed: the committed plans omit `write_cache`, and the runner's validator refuses a generic-host record without it), and `instance_type` from the bed log |
| `verify` JSON (`platform`, binary sha256, `e_machine`, `max_glibc`, `needed`) | the platform BOM row for that host class (the SEAM-03 #260 row "which upstream builds fit is qualified in phase 0") |

Every intake value is read from the files pulled off the bed, with their `SHA256SUMS` checked first. The CT-MD-39
generic-host benchmark definition (`benchmark.v1` with `level = "generic-host"`) is written after #260 lands.

**Metric paths (defect found and fixed 2 November 2026, #293):**
- **Defect:** the card definition `tikv-pd/benchmark.toml` named `samples[].pd_*`/`tikv_*`, but the harness emits
  `samples[].pd-server_*`/`tikv-server_*` (the process names).
- **Fix (#293):**
  - the definition names the emitted paths;
  - `tikv-pd-fit` builds each row with `sample_row`;
  - the test `benchmark_metric_paths_are_what_fit_emits` checks every path in the definition file against the tool.
- **The generic-host definition** uses the same names when it is written after #260.

### 7.7 Listener TLS (task 2a) on the generic host

The generic-host row of §4 task 2a (CT-ID-24, TiKV/PD half). The card row stays open, `NOT_AVAILABLE` while the card
is held (D35 R-A). Generic results never satisfy it.

- **Harness.** `tikv-pd-fit tls <bin-dir> <data-root> <device> --generic-host`.
  - Preconditions as `fit`.
  - Run-scoped PKI (`pki.rs`, SEAM-13 §3.12 profile): ECDSA P-384 `meta` and `svc` issuing CAs, ECDSA P-256 leaves.
    Keys are 0600 in a 0700 directory under the data root, removed on every exit path.
  - PD and TiKV start with `https` URLs and `[security]` paths.
  - **Census** (`probe.rs`): every TCP listener of the two PIDs, from `/proc/net/tcp{,6}` and their socket
    descriptors, including PD's ephemeral loopback listeners.
  - **Probes**: each listener is probed as (a) no certificate, (b) an `svc` leaf, (c) an expired `meta` leaf, (d) a
    valid `meta` leaf, and (e) a plaintext HTTP/2 preface. The client offers TLS 1.3 and 1.2 on aws-lc-rs and records
    the negotiated version, suite and group.
  - **Reload** (OD-ID-16): the served leaf is replaced on disk, and every listener is watched in one 90 s window.
- **Pass rule (row 2a).**
  - "Accepted" means the handshake completed with no alert and the server answered or closed with `close_notify`.
  - A listener **fails** if (a), (b), (c) or (e) is accepted, or if it is not TLS.
  - It is **NO DATA** if (d) is not accepted, a case is silent, or the probe cannot connect.
  - The run fails if any listener fails, is NO DATA if any listener is NO DATA or a known port (2379, 2380, 20160,
    20180) is missing, and passes only otherwise. An unhealthy harness (PD health and the store Up with a leader,
    checked over TLS after start and before stop) is NO DATA.
- **Plans.** `d35-md-tikv-pd-tls-generic-{x86_64,arm64}-1` (`runs/gen.py` `generic_tls`): the fit plans' bed, guard,
  limits and target, with workload `tls`, 900 s, and asserting `"verdict": "pass"` and `"harness": "healthy"`.
  `m0_run_plans::generic_tls_plans_are_the_fit_bed_with_the_tls_workload` keeps them equal to the fit bed.
- **What the pinned build did off card** (2 November 2026, `evidence/runs/wp-m0-11-tikv-pd-tls-offcard-20261102/`,
  label `offcard`):
  - PD 2379, PD 2380 and TiKV 20160 pass, and reload a replaced leaf in under 0.02 s.
  - **TiKV status 20180 fails.** It speaks TLS 1.2 only and serves a client with no certificate, an `svc` leaf or an
    expired leaf (`HTTP/1.1 404` to `GET /`). It did not reload within 90 s.
  - PD's two ephemeral `proxy.go` listeners reset every connection (NO DATA).
  - Expect the same verdict on the beds until a configuration change is qualified. `cert-allowed-cn` is a hypothesis
    (OD-ID-16 "name restriction"). The decision on that change is SEAM-13's (owner lane nv-stx7; nv-stx records
    OD-ID-16 under the Gate B1 freeze, WP-M0-19). The run reports the finding and does not adjust the pass rule.
- **OD-ID-16 qualification runs** (purpose `qualification`, not CT; 2 November 2026, nv-stx's three questions;
  `evidence/runs/wp-m0-11-od-id-16-qualification-offcard-20261102/`). The flags were `tls … --cert-allowed-cn` and
  `--tikv-status off`. Both are now the default and those spellings are refused; the baseline Q0 is reproduced with
  `--no-cert-allowed-cn --tikv-status on`. A listener that serves case (a) also gets an unauthenticated status-endpoint census.
  - **Unauthenticated 20180 serves** `/config`, `/metrics`, `/status`, `/engine_type` and a CPU profile, all with 200.
  - **With `security.cert-allowed-cn`** set to the run's `meta` CNs, 20180 refuses (a), (b) and (c). It is still
    TLS 1.2 only, and it now reloads a replaced leaf, in 1.5 s. PD 2379/2380 and TiKV 20160 stay (d)-only.
  - **`status-addr = ""`** starts TiKV with no status listener.
  - PD's two `proxy.go` loopback listeners reset every case in every variant, so they are NO DATA.
  - The decision is SEAM-13's.
- **The CT-ID-24 rule since SEAM-13 0.10** (OD-ID-16 closed in draft, #323, bd07902). `tls` applies it by default:
  - TiKV `status-addr = ""`;
  - `cert-allowed-cn` = the meta peer CNs plus `storage/q/cp-019` on PD and TiKV;
  - 2379, 2380 and 20160 under the full meta rule;
  - a 20180 listener fails the run;
  - every other listener (PD's `proxy.go` loopback ports) must be bound to loopback and serve nothing. Every case,
    plaintext included, must be refused or reset; an acceptance or a non-loopback bind fails it, and silence is NO
    DATA.
  - `--no-cert-allowed-cn` and `--tikv-status on` undo the rule for qualification runs only (the #320 baseline).
  - **Runs before this harness change are not CT-ID-24 evidence** (nv-stx, 2 November 2026).

## Appendix A. Off-card builder verification, 1 November 2026

Not card evidence and not a run record (the WP-M0-03 schema does not exist yet). The builder was started at
2026-11-01T00:03:28+11:00 for this work (it had been stopped since 2026-09-01) and stopped at
2026-11-01T00:53:02+11:00, after a check that no other lane's process or session was running. Raw logs are kept
outside the repository by the lane.

### A.1 Environment

`uname -m` = aarch64; Ubuntu 22.04.5 LTS; `ldd (Ubuntu GLIBC 2.35-0ubuntu3.14) 2.35`; 16 vCPU; 123 GiB memory;
194 GiB root, 168 GiB free; no other user session or build running at start (`who`, `pgrep -a cargo|make|go` empty).
Work confined to `~/nv-stx5-tikv/`. SSH host key accepted on first use (ED25519
`SHA256:y0OVL8Sseue7ocxGcxXPf2XcyfG1l36rG7yN0dJmKVA`): the console log of this boot carried no fingerprints to
compare against.

### A.2 Artifact verification and smoke start

| Check | Result |
|---|---|
| Mirror chain | `timestamp.json` version 153288 (expires 2026-11-29); snapshot sha256 matches; component manifest lengths match; tarball sha256 and length match the `linux/arm64` `v8.5.8` entries (also re-verified independently on the x86_64 workstation) |
| `tikv-server --version`, `pd-server --version` | rc 0, values as §1.1 |
| `ldd` | resolves every `NEEDED` against `/lib/aarch64-linux-gnu` (glibc 2.35) |
| `--config-check` | PD rc 0, TiKV rc 0 for the skeleton; TiKV rc 1 for an unknown key; PD rc 0 with `Config contains undefined item` for an unknown key; a duplicate TOML table makes TiKV panic (rc 101) |
| Health probe falsification | Probe run with nothing started reported unhealthy (as required) |
| Loopback smoke (single PD + single TiKV, data in the lane directory, 60 s idle) | PD healthy 1.55 s after start; TiKV store `Up` (version 8.5.8, 5 leaders) 10.48 s after PD healthy; after ~72 s: PD RSS 124 260 KiB, TiKV RSS 2 527 612 KiB; post-start and pre-stop probes healthy; listeners as §3.2 (PD 2379, 2380 and two ephemeral loopback ports; TiKV 20160, 20180); data: PD 123 MiB, TiKV 2.1 GiB of which 2.0 GiB is `space_placeholder_file`; TiKV logged `failed to enable heap profiling` (jemalloc) at start; TiKV was still running 8 s after SIGTERM and had exited by the next check about 20 s later, logging "Storage stopped." at 13:07:25 UTC (graceful shutdown timeout default 20 s per the config dump); the unit's stop timeout must cover this |

These Graviton r7g numbers say nothing about the BF3's fit; they show the artifacts start on the card's OS family
and which configuration keys and defaults the card run must control.

### A.3 Source-route probe

The §2.2 route was run on the builder on 1 November 2026, with toolchains under the lane directory and no sudo:

| Step | Result |
|---|---|
| Go 1.25.12 | Tarball from go.dev, sha256 `8b5884aef89600aef5b0b051fb971f11f49bb996521e911f30f02a66884f7bd2` (go.dev JSON) verified. A first attempt without following the redirect failed its hash check, as it should |
| PD `make pd-server` | **Fails without `unzip`** (the dashboard asset embed step needs it; not installed on the builder, and installing it needs sudo). The builder image of WP-M0-02 should add `unzip` if the dashboard build is ever wanted |
| PD `make pd-server-basic` (`SWAGGER=0 DASHBOARD=0`) | rc 0 in 33 s; `-V` reports v8.5.8 and commit `4ecadf2f…`; the result is a **statically linked** 76 589 130 B binary (sha256 `7ae55eaa…b921`), whereas PingCAP's is dynamically linked and embeds the dashboard. Without the dashboard, PD serves no dashboard UI on 2379 |
| rustup | Installed under the lane directory; toolchain `nightly-2026-01-30` taken from the tag's `rust-toolchain.toml` |
| TiKV `make dist_release` (`CARGO_BUILD_JOBS=8`) | rc 0 in 43 min 34 s (13:08:09 → 13:51:43 UTC); the build ran `cargo build --release -p tikv-server -p tikv-ctl` with the same feature list as the PingCAP binary plus `-Z build-std`; `--version` reports 8.5.8, commit `a1fdd6a5…`, the same rustc and the same features; 518 850 816 B, sha256 `065dc11d…a7aa` (not bit-identical to PingCAP's binary); `NEEDED` `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-aarch64.so.1`; highest symbol `GLIBC_2.34` (≤ 2.35, because it was built against glibc 2.35 rather than PingCAP's 2.17 baseline); `tikv-ctl` built alongside |

So the fallback route works off card on the D12 builder for both components. Its binaries are new artifacts with
their own digests and need the same card qualification as the primary route.
