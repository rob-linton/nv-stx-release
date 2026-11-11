# vendor/opentelemetry INDEX

Vendored upstream protobuf definitions (not Rust source): the OTLP metrics subset of `opentelemetry-proto` that the
SEAM-18 OTLP export profile v1 (`schemas/telemetry/otlp-export-profile.v1.md`) is written against. Recorded 10 November
2026 by lane nv-stx3 (S4.22 S2b-1; SEAM-01 Q14, nv-stx and nv-stx4).

| Item | Value |
|---|---|
| Upstream | https://github.com/open-telemetry/opentelemetry-proto |
| Release tag | `v1.11.1` (annotated tag object `58232798eae2f0d08ea6682c6885299db08177da`) |
| Commit | `b3f75588eb23c5fca62264edd05d382de49beb1a` ("prepare 1.11.1 release (#870)") |
| Commit date | 2026-09-29 (UTC; provenance only, no minimum age, D30) |
| Licence | `Apache-2.0` (SPDX); the upstream `LICENSE` is vendored beside the files. Upstream has no `NOTICE` file at this commit (`NOTICE` returned HTTP 404 at both the tag and the commit) |
| Kind | `proto`: definitions only. No `protoc`, no `prost-build`, no build script: `crates/nv-stx-telemetry/src/export/otlp.rs` derives the messages by hand |
| Consumer | `nv-stx-telemetry` (`export::otlp`); its tests read these files |
| Modification | None. Every file is byte-identical to upstream, trailing whitespace and missing final newline included |

## Files

Each file was fetched twice, once at the tag and once at the commit, from
`https://raw.githubusercontent.com/open-telemetry/opentelemetry-proto/<ref>/<path>`, each into its own new empty
directory, at 2026-11-10T11:30Z; the two fetches were byte-identical. `SHA256SUMS` in this directory holds the same
digests in `sha256sum -c` form, and `crates/nv-stx-telemetry/tests/otlp_profile_v1.rs` checks them on every test run.

| File (under vendor/opentelemetry/) | SHA-256 | Bytes |
|---|---|---|
| `upstream/raw.githubusercontent.com/open-telemetry/opentelemetry-proto/v1.11.1/LICENSE` | `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4` | 11357 |
| `upstream/raw.githubusercontent.com/open-telemetry/opentelemetry-proto/v1.11.1/opentelemetry/proto/collector/metrics/v1/metrics_service.proto` | `2bb3c6adee5f7609c8a32c5e4b1ec57057320015e298e9cf136699a42abc24d7` | 3388 |
| `upstream/raw.githubusercontent.com/open-telemetry/opentelemetry-proto/v1.11.1/opentelemetry/proto/common/v1/common.proto` | `0429795169e29089cc53490b541a0ae89fa7c80492ac58ed2b3c4171cce4ecee` | 6619 |
| `upstream/raw.githubusercontent.com/open-telemetry/opentelemetry-proto/v1.11.1/opentelemetry/proto/metrics/v1/metrics.proto` | `9663b2670f980041e73a71a7c09fdf4fe0bc64056be762f2fcbd2642c4d112a3` | 31935 |
| `upstream/raw.githubusercontent.com/open-telemetry/opentelemetry-proto/v1.11.1/opentelemetry/proto/resource/v1/resource.proto` | `34fe1c26b8959f09d97656348ae03b105d15a5f07ada0f8f1614ef5dff7d1569` | 1741 |

## Independent pin: upstream git blob SHAs

The SHA-256 table and `SHA256SUMS` above are derived from these files, so an edit to a `.proto` plus `SHA256SUMS`
would pass the crate tests. This pin comes from upstream instead (SEAM-01 Q14 condition, nv-stx4, 10 November 2026). It
lists each file's git blob SHA-1 in upstream's own tree at commit `b3f75588eb23c5fca62264edd05d382de49beb1a`, from the
GitHub git trees API (`GET repos/open-telemetry/opentelemetry-proto/git/trees/<commit>?recursive=1`, 10 November 2026).
Check it with `git hash-object <file>`, which must print the same SHA; all five matched when recorded. Re-check against
upstream, never against this tree.

| File (under `v1.11.1/`) | Upstream git blob SHA-1 at b3f75588 |
|---|---|
| `LICENSE` | `261eeb9e9f8b2b4b0d119366dda99c6fd7d35c64` |
| `opentelemetry/proto/collector/metrics/v1/metrics_service.proto` | `bc0242844151b6f5fd94a16a995d20f3513657da` |
| `opentelemetry/proto/common/v1/common.proto` | `85bd3f2c00ac9a6fe8f9c8d63412870aaee17995` |
| `opentelemetry/proto/metrics/v1/metrics.proto` | `3f06bb83d16100fb2c3238343005a8977bd627eb` |
| `opentelemetry/proto/resource/v1/resource.proto` | `118bfed175d5b673391c40fb84923249bd43c429` |

## Re-vendoring

A new tag replaces the whole `v<tag>/` directory in one change, together with this table, `SHA256SUMS`, the header line
of `export/otlp.rs` and the commit constant its tests check. Re-derive the hand-written structs from the new files; the
field-number test refuses any drift.
