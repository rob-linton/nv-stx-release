<!--
x-nv-stx-seam: SEAM-19
x-nv-stx-seam-version: 0.18
-->
# `.nvx` artifact container v1

Normative byte-level rules for the SEAM-19 §3.14 container (OD-DEP-07 (a)). The manifest is
`artifact-manifest.v1.schema.json`, envelopes are `dsse-artifact-statement.v1.schema.json`, the policy is
`trust-policy.v1.schema.json`, and the record written at step 15 is `verification-record.v1.schema.json`. Golden
fixtures: `fixtures/artifact/`, written by the independent reference `tools/fixture-ref/nvx.py` (MASTER_PLAN §9.2.5
F24). Codes are SEAM-19 §6; "step N" is SEAM-19 §3.15.

## 1 Archive

1. The file is a POSIX tar stream of 512-byte blocks, not compressed as a whole.
2. Every header is a ustar header: magic `ustar\0`, version `00`, a valid checksum (sum of the header bytes with the
   checksum field read as eight spaces). The path is `prefix + "/" + name` when `prefix` is non-empty, else `name`.
   `uid`, `gid`, `mtime`, `mode`, `uname`, `gname`, `devmajor`, `devminor` are ignored.
3. Allowed type flags: `0` and NUL (regular file). A pax extended header (`x`) is allowed only immediately before the
   entry it describes and may carry only the keys `path` and `size`; each record is `<len> <key>=<value>\n` with an
   exact decimal length. Every other type flag is rejected, including directories (`5`), symbolic and hard links
   (`2`, `1`), devices (`3`, `4`), FIFOs (`6`), contiguous files (`7`), pax global headers (`g`) and GNU records
   (`L`, `K`, `S`, `D`, `M`, `N`, `V`).
4. After the last entry come at least two all-zero blocks; every remaining byte must be zero.
5. Every entry's data, a pax extended header's included, is followed by zero bytes up to the next 512-byte boundary;
   a non-zero padding byte is rejected (SEAM-19 0.5, INV-DEP-53), so no byte outside the digest-bound content and
   the fields rule 2 ignores can differ between two files that verify under one digest.
6. Failure of any rule in this section is `DEP_ARTIFACT_LAYOUT_INVALID` (step 2).

## 2 Entries, in this order

| # | Path | Content |
|---|---|---|
| 1 | `nvx-layout` | exactly the 6 bytes `nvx 1\n`; another value (a later major) is rejected |
| 2 | `manifest.json` | the manifest's RFC 8785 (JCS) bytes, at most 1 MiB |
| 3.. | every `files[i].path`, in listed order, each exactly once | the stored bytes of that file |
| last | zero to 16 `signatures/NNN.dsse.json`, `NNN` = `000`, `001`, ... contiguous | one DSSE envelope each, at most 64 KiB, at most one per `payloadType` |

Any other entry, a missing, duplicate or reordered file, or a `signatures/` entry before a listed file, is
`DEP_ARTIFACT_LAYOUT_INVALID`. Entry paths obey the manifest `path` rule: relative, `[A-Za-z0-9._+/-]`, no `.` or `..`
segment, no `//`, no leading or trailing `/`, at most 255 bytes.

## 3 Manifest bytes and artifact identity

- The `manifest.json` entry must parse as I-JSON (RFC 7493): UTF-8, no duplicate object keys, numbers only as
  integers in `0..=2^53-1` (no fraction, exponent or sign), no `null`. Its bytes must equal the JCS serialization of the
  parsed value. Failure is `DEP_ARTIFACT_LAYOUT_INVALID` (step 2): the canonical form is part of the container
  encoding, so a verifier never has to canonicalize.
- `artifact_digest = "sha256:" + lowercase hex(SHA-256(manifest.json entry bytes))`, exactly 64 lowercase hex digits
  (SEAM-02 §3.7b `ArtifactDigest`).
- Step 2 needs only the shape of `files` (each entry has a string `path`, integer `size`, `encoding` and, for `zstd`,
  `stored_size`); a malformed `files` table is `DEP_ARTIFACT_LAYOUT_INVALID`. The full schema is step 3.

## 4 File payloads

- `encoding = none`: the tar size equals `size`; `stored_size`/`stored_sha256` are absent.
- `encoding = zstd`: the tar size equals `stored_size`; the payload is exactly one zstd frame; decoding stops after
  `size + 1` bytes, and output beyond `size` or short of it is `DEP_ARTIFACT_LAYOUT_INVALID` (expansion defence, step
  2). `stored_sha256` is the SHA-256 of the stored bytes. The frame's window (its `Window_Descriptor`, or the content
  size of a single-segment frame) is at most 8 MiB (2^23): a larger window is `DEP_ARTIFACT_LAYOUT_INVALID`, so the
  card's decoder memory stays bounded. Producers compress with `windowLog ≤ 23` (zstd levels up to 19 stay within it
  for inputs of any size).
- `total_size_bytes` equals the sum of the stored sizes (the tar sizes) of the listed files; otherwise
  `DEP_ARTIFACT_LAYOUT_INVALID`. It is at most 2 GiB and never above the card's `staging_budget_bytes`.
- Step 4: every decoded file's SHA-256 equals `sha256` (and every stored SHA-256 equals `stored_sha256`); otherwise
  `DEP_ARTIFACT_DIGEST_MISMATCH`.

## 5 Build-record binding (step 4, INV-DEP-51)

For every `build.records[i]`: the record file is listed in `files` and is at most 64 KiB (a SEAM-01 record is about
2 KiB; the bound keeps the card's verifier memory bounded); it is a SEAM-01 `nv-stx.workspace.build-record.v1`
document conforming to that whole schema; its `binary.sha256` equals the decoded SHA-256 of the file of the entrypoint named `entrypoint`; and its
`source.revision`, `source.tree_sha256`, `lockfile_sha256` and `toolchain.rustc` equal `build.source_revision`,
`build.source_tree_sha256`, `build.lockfile_sha256` and `build.toolchain_rustc`. Any mismatch is
`DEP_ARTIFACT_DIGEST_MISMATCH`. A record with `source.dirty = true` is accepted in development and rejected in
production at step 11 (`DEP_PROVENANCE_INVALID`). "That whole schema" includes SEAM-01 0.6's optional
`artifact_kind` (`bin` when absent): a record with `artifact_kind = "example"` (test tooling, SEAM-01 INV-WS-50) is
`DEP_ARTIFACT_DIGEST_MISMATCH` in both modes (SEAM-19 0.7 INV-DEP-56; golden `build-record-kind-example`, paired with
`build-record-kind-bin`). A present `artifact_kind` must be one of the enum's strings: `null` is a schema violation
(golden `build-record-kind-null`). Entrypoints that are not first-party Rust (`debug-tool`,
`third-party-runtime`, `native-dependency`) will carry SEAM-01's sibling upstream-build record (its own schema ID,
never a wider `build-record.v1`; OD-DEP-30) under the same binding; until SEAM-01 defines that schema they carry no
record and production relies on provenance.

## 6 Entrypoints

An entrypoint file starts with an ELF header (`7F 45 4C 46`, ELFCLASS64, little-endian); anything else (a script, an
interpreter input) is `DEP_SOURCE_ARTIFACT_REJECTED` (step 9). An ELF whose `e_machine` is not AArch64 (183) is
`DEP_TARGET_MISMATCH` (step 5). A `.crate` file, a `Cargo.toml`, or a `.rs` file anywhere in `files` is
`DEP_SOURCE_ARTIFACT_REJECTED` (step 9).

## 7 Signatures (steps 10-12)

- Each envelope is DSSE v1 over PAE (see the envelope schema). The release statement's JCS payload fields equal the
  manifest's; a statement for another artifact is `DEP_SIGNER_NOT_TRUSTED`.
- Step 10, in order: no release envelope ⇒ `DEP_SIGNATURE_REQUIRED` (production) or `not_required_development`; a
  cryptographically invalid signature by a key listed in the policy ⇒ `DEP_SIGNER_NOT_TRUSTED` in both modes; no valid
  signature by a key admitted for this publisher, `artifact_kind` and `execution_class` ⇒ `DEP_SIGNER_NOT_TRUSTED`
  (production) or `not_required_development` (development). Signatures by keys absent from the policy are never
  recorded as verified. Under a `production` or `pre-release` policy a `fixture-` key is never admitted (F83).
- Step 11 (production): exactly one in-toto envelope, valid signature by a builder key, subject digest = the artifact
  digest hex, builder id and source repository admitted, every bound build record clean; else
  `DEP_PROVENANCE_INVALID`. In development provenance is not required (`unverified`), and an envelope that is present
  is verified and recorded as `verified` only when it passes.
- Step 12 (production): the policy's accepted trust timestamp satisfies `issued_at_s <= now <= expires_at_s` and
  `now - issued_at_s <= freshness_max_age_s`, else `DEP_REVOCATION_STALE`; a revoked digest or signing key is
  `DEP_ARTIFACT_REVOKED` in both modes when known.

## 8 OCI projection

Unchanged from SEAM-19 §3.14: `artifactType = application/vnd.nv-stx.artifact.v1`, config blob = the `manifest.json`
bytes (`application/vnd.nv-stx.manifest.v1+json`), one layer per listed file (title annotation = path), envelopes as
referrers. The identity stays `artifact_digest`; an OCI digest is only a transport handle.
