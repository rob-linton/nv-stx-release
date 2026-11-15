<!--
x-nv-stx-seam: SEAM-22
x-nv-stx-seam-version: 1.0
-->
# KmsBackupBundle v1

Byte layout of the SEAM-22 §3.21 `KmsBackupBundle v1` [PROPOSED] at M1. The product writer and reader is
`nv-stx-kms-core::backup` (`assemble_bundle`, `verify_bundle(bytes, ausk_public)`; S4.14 slice 1, #1619), with the
local CLI `nv-stx-kms backup verify --in BUNDLE --ausk-public PUBKEY`. The first writer and reader was the WP-M0-16
feasibility tool (`crates/nv-stx-kms-core/examples/kms-feasibility.rs`, subcommands `export` and `verify-bundle`;
test tooling, never packaged), which now uses that module. Rows marked **(decision)** fill a point SEAM-22 §3.21 leaves open; each is listed for
the seam's daily docs PR and is not a contract until the seam document carries it. No golden fixtures yet: the bundle
holds random IDs, keys and an ECDSA signature, so fixtures wait for an independent reference
(`tools/fixture-ref/`) with injected randomness.

All integers are big-endian. IDs are 16 bytes. The encoding uses the DM-CBE/1 primitives (SEAM-02 §3.16): `name8` is
a 1-byte length then the bytes, `bytes16` a 2-byte length then the bytes, `opt` a tag `0x00` (absent) or `0x01`
(present) then the value; any other tag is malformed.

## 1 File

```
bundle = header ‖ section_1 ‖ ... ‖ section_n ‖ signature_block
```

Sections follow the header back to back, in section-table order: section 1 starts at the first byte after the
header, each next section at the end of the previous one, and the last ends at `signatures_offset`. The signature
block runs from `signatures_offset` to the end of the file. A gap, an overlap, trailing bytes or a section outside the
file is refused. **(decision)** SEAM-22 names the parts but not their order or how the signatures are found.

## 2 Header (plaintext, signed)

| Field | Bytes | Rule |
|---|---|---|
| `magic` | 8 | `"NVKMSBK1"` |
| `format_version` | u16 | `1`; any other value is refused (INV-KMS-34) |
| `authority_id` | 16 | `KeyAuthorityId`; equals the escrow block's `UnsealManifest.authority_id` |
| `epoch` | u32 | `AuthorityEpoch` (u32, as in `UnsealManifest`) **(decision: width)** |
| `backup_id` | 16 | `KmsBackupId` (0x0073 `kb`), non-zero, random per bundle |
| `snapshot_term` | u64 | **(decision)** consensus term of the snapshot; `0` = no replicated log (single-member feasibility tool) |
| `snapshot_index` | u64 | **(decision)** consensus index; `0` with `snapshot_term = 0` |
| `created_at` | i64 | SEAM-06 `UnixMillis` |
| `time_quality` | u8 | SEAM-06 `TimeQuality` code (1 qualified, 2 unqualified, 3 test clock) **(decision: one byte after the instant)** |
| `recovery_generation` | u64 | the escrow block's `recovery_generation`; every section key is wrapped under this generation's ARR |
| `sek_generation` | u32 | `SekGeneration` (u32, never 0) current at export |
| `min_software` | `name8` ‖ u32 | SEAM-19 artifact name (`[a-z0-9-]{1,64}`) ‖ `security_version`: the `ReleaseFloor` encoding of `UnsealManifest` |
| `audit_anchor` | `opt` (u64 ‖ u64 ‖ 32) | last `AuditIndex` ‖ last sealed `batch_seq` ‖ its `batch_digest` **(decision: `opt`)**; absent when the instance has no K1 stream (the feasibility tool) |
| `signatures_offset` | u64 | absolute offset of the signature block |
| `section_count` | u16 | 2..=1,025 (escrow block, infrastructure section, 0..=1,023 namespace sections) **(decision: bound)** |
| section table | `section_count` × 92 | below |

Section-table entry (92 B):

| Field | Bytes | Rule |
|---|---|---|
| `kind` | u16 | **(decision)** `0x0001` escrow block, `0x0002` infrastructure, `0x0003` namespace; `0x0000` and any other code refused |
| `scope` | u16 | `0x0001` authority, `0x0002` namespace (the `EscrowScope` codes of SEAM-22 §3.14) |
| `tenant_id` | 16 | zero for authority scope; non-zero for namespace scope |
| `namespace_id` | 16 | zero for authority scope; non-zero for namespace scope |
| `offset` | u64 | absolute offset of the section |
| `len` | u64 | ≥ 1 for the escrow block; ≥ 68 (40 + 12 + 16) for a wrapped section |
| `sha256` | 32 | SHA-256 of the section's bytes as stored (ciphertext for wrapped sections), so a holder checks it without shares or ARR |

Table rules: entry 1 is the escrow block (authority scope), entry 2 the infrastructure section (authority scope),
entries 3.. namespace sections (namespace scope, `(tenant_id, namespace_id)` strictly ascending, so a namespace
appears once). **(decision)** The escrow block is a table entry so its digest is signed with the others; the fixed
width (`scope` plus two IDs, no variable-length scope) keeps the table seekable.

## 3 Escrow block (kind 0x0001)

The `UnsealManifest` v1 bytes (struct `0x22A0`, `nv-stx-kms-core::seal::manifest`) of the bundle's
`recovery_generation`, verbatim, with their own AuSK signature: ARR-wrapped SEK escrows and the canary escrow. Opening
it needs k officer shares; it is never re-encrypted.

## 4 Wrapped sections (kinds 0x0002, 0x0003)

```
section = wrapped_bk[40] ‖ nonce[12] ‖ ciphertext ‖ tag[16]
```

- `BK` is a fresh 32-byte key per section from the OS CSPRNG (`BK_infra`, `BK_ns`), held only in the locked arena.
- `wrapped_bk = kms-kwp-ctx-v1(ARR, BackupSectionContext, BK)` (SEAM-22 §3.6; 40 bytes for a 32-byte key). The
  context is `NXK1` kind `0x0501` (80 B): `authority_id ‖ backup_id ‖ section_kind ‖ tenant_id ‖ namespace_id ‖
  recovery_generation` from the header and the section's table entry (zero tenant and namespace for the
  infrastructure section). This is ARR's second permitted use (INV-KMS-41).
- **(decision)** The section cipher: AES-256-GCM under `BK` directly (single-use key), `nonce` random, AAD = the same
  80 context bytes. SEAM-22 §3.21 says "encrypted under BK" without naming a construction; the store construction
  `kms-store-gcm-v1` binds a `StoreValueContext` and the SEK, so it is not reused.
- The plaintext is the section layout below. Opening a section needs ARR (k shares); verifying it needs neither.

### 4.1 Infrastructure plaintext, layout 1 **(decision: contents and order)**

| Field | Bytes |
|---|---|
| `layout_version` | u16 = 1 |
| `authority_id`, `epoch`, `recovery_generation`, `sek_generation` | 16, u32, u64, u32 |
| AuSK public key | `sig_alg` u16 (SEAM-15 §3.18: `0x0001` ecdsa-p384-sha384) ‖ `signer_key_id` 16 ‖ `bytes16` (97-byte SEC1 point) |
| officers | `threshold` u8 ‖ `share_count` u8 ‖ count u32 ‖ count × (`officer_id` 16 ‖ `principal_id` 16 ‖ `share_x` u8) |
| members (history) | count u32 ‖ count × (`member_id` 16 ‖ `node_id` 16) |
| revocation floor | `revocation_seq` u64 |

SEAM-22's providers, infrastructure-scope policies and `AdmissionFloor` have no source in the feasibility tool and
have no field in layout 1; the product adds them as layout 2.

**(decision)** Sources in the product export (`nv-stx-kms backup export`, `nv-stx-kms-core::backup::export`; one
encoder, `backup::layout`, shared with the feasibility tool): `authority_id`, `epoch`, `recovery_generation`, the
officers, `threshold` and `share_count` from the unseal manifest, which the store's `AuthorityRecord` must match;
`sek_generation` from the `AuthorityRecord`; the AuSK `key_id` and public key from its SEK-sealed `AuskRecord`
(family `0x01`); members: count 0, since the store has no member family (`0x02`) yet; `revocation_seq` the highest
`RevocationRecord` sequence (family `0x30`). The header's `snapshot_term`/`snapshot_index` are the store's last
applied stamp (`Meta/store.applied`), `(0, 0)` before the first entry.

### 4.2 Namespace plaintext, layout 1 **(decision: contents and order)**

| Field | Bytes |
|---|---|
| `layout_version` | u16 = 1 |
| `tenant_id`, `namespace_id`, `security_domain_id` | 16 each |
| lineages | count u32 ‖ count × (`key_id` 16 ‖ `purpose` u16 (SEAM-15 §3.4) ‖ version count u32 ‖ count × (`version` u64 ‖ `state` u16 (`KeyVersionState` code, §3.7))) |

The tool holds key-version states only (its `lease` decides and releases no key), so layout 1 has no wrapped
material, trust keys, namespace escrow (ARR-wrapped NSK) or rewrap campaigns; the product adds them as layout 2.

**(decision)** Sources in the product export: one section per `NamespaceKeyDomainRecord` (family `0x10`, so
`(tenant_id, namespace_id)` ascending); `security_domain_id` the domain's one security domain, all zero when it has
none (a namespace-wide purpose, SEAM-15 §3.3, names none, so a restore re-derives each lineage's domain from its
purpose and this field); one lineage per `KeyLineageRecord` of the namespace (`key_id` ascending) with its purpose and
`(version, KeyVersionState code)` for versions `1..next_version`. A domain with more than one security domain, or a
lineage outside the domain's one, cannot be carried in layout 1.

### 4.3 Layout 2 **(decision, S4.14 slice 4: what the product export writes)**

Layout 2 is `layout_version` u16 = 2, then layout 1's body (§4.1 or §4.2, field for field), then the store records:

| Field | Bytes |
|---|---|
| records | count u32 (≥ 1) ‖ count × (`family` u8 ‖ `key` bytes16 (its first byte is `family`) ‖ `value` len u32 ‖ the record's DM-CBE bytes, as the store holds them before the SEK seal) |

- Infrastructure: exactly one record, the `AuthorityRecord` (family `0x01`) at its key. A restore takes its
  `trust_domain`, custody and admitted transport, and refuses it when it disagrees with the manifest.
- Namespace: every record of families `0x10` (domain), `0x11` (security-domain default suite, `SecurityDomainRecord`
  `0x2211`), `0x12` (policy), `0x13` (lineage), `0x14` (version), `0x15` (namespace roots), `0x18` (bucket profile)
  and `0x19` (assignment) whose key is `family ‖ tenant ‖ namespace ‖ …`, in family and then key
  order. A version's material is carried as stored: the `kms-kwp-ctx-v1` output under its parent version, or a provider
  handle. It is never an unwrapped key, so ARR opens the section but never the material (SEAM-22 INV-KMS-41). The
  layout-1 body's `security_domain_id` is the domain's one security domain, or all zero when it has none or several;
  a restore never derives a lineage's domain from it.
- Not carried: the seal-nonce log (`0x1A`, rebuilt by the restore), leases (`0x20`, `0x23`) and everything in §5.
- A restore (`Store::restore_records`) re-seals each record under the restored member's SEK in one entry per
  namespace. It refuses a record whose family is outside the set, whose key is outside its namespace or does not
  match the key its own fields derive, or which names another authority. Every version is restored, so
  `lost_versions` is empty. A layout-1 section still restores the authority and reports every version lost.

## 5 Excluded

Leases, request dedup, sessions (including the development recipient's instance and admission IDs), in-memory caches
and any unwrapped key: ARR, SEK, the canary, every `BK`, the AuSK private key and officer shares never appear in a
bundle, in any encoding (the feasibility tool's tests scan for them raw, hex and base64).

## 6 Signature block

```
signature_block = count u32 (1..=2) ‖ count × (sig_alg u16 ‖ signer_key_id[16] ‖ bytes16 signature)
signing_input   = "nvstx-kms-backup-bundle-v1" ‖ header ‖ sha256_1 ‖ ... ‖ sha256_n
```

- The entry encoding is `UnsealManifest`'s `RecordSignature` (SEAM-15 §3.18 entry form). Entries are strictly
  ascending by `sig_alg`; at most one per algorithm.
- The input is the header bytes (which carry the table) followed by the section digests in table order, as §3.21
  says ("over header ‖ section digests"). **(decision)** the domain-separation prefix, so no bundle signature is
  valid as a manifest signature (prefix `"nvstx-kms-unseal-manifest-v1"`) or the reverse.
- M1: one `0x0001 ecdsa-p384-sha384` entry, DER (ASN.1) ECDSA over SHA-384 of the input, by the AuSK; a verifier
  requires it and checks it against the pinned AuSK public key (97-byte SEC1 point).
- M2: plus `0x0002 ml-dsa-65` over the same input. **Not implemented**: a verifier refuses an `ml-dsa-65` entry until
  M2 (fail closed), never skips it.

## 7 Verification (off card, method F35)

Needs only the bundle and the pinned AuSK public key; no shares, ARR or live KMS. Refuse unless: the header parses
strictly; the table follows §2's rules and tiles the file (§1); every section's SHA-256 equals its table entry; the
signature block parses to the end of the file and its ECDSA entry verifies; the escrow block decodes as an
`UnsealManifest` whose authority and recovery generation equal the header's and whose own signature verifies under
the same pinned key.
