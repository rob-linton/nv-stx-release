# nv-stx seam registry

| Field | Value |
|---|---|
| What this is | The index of the nv-stx seam documents: which seams exist, who owns them, which nv-stx services and tools take part in each, how they depend on each other, how they change, and which decisions are still open |
| Date | 1 November 2026 |
| Seams | 26 (SEAM-01 to SEAM-26), frozen by the M0 freeze (operator decision 7b.2, 6 November 2026; record [`PLANS/implementation/M0-FREEZE-D20-BATCH.md`](../../implementation/M0-FREEZE-D20-BATCH.md)): each document as on main is its seam's frozen contract, and its Version row keeps its drafted number, read as the freeze version (the record's §1). Later changes are ordinary edits, with the contract text following the code in the daily docs PR. Each seam's version is its document's Version row, mirrored in `schemas/workspace/seam-catalogue.toml` (checked by `cargo xtask check-seams`); `cargo xtask seam-status` prints them all. This file names no seam's version, so two seam changes on different seams never edit the same line here (SEAM-01 INV-WS-47) |
| Router skill | [`.claude/skills/nv-stx-seams/SKILL.md`](../../../.claude/skills/nv-stx-seams/SKILL.md) |
| Open decisions | Listed per seam in section 9; each seam document's §12 is the authority. Counts (total, open, closed in draft, retired, open by M0 and later) are generated from the documents by `cargo xtask seam-status`, never kept here (SEAM-01 INV-WS-47) |
| Operator decisions | D1-D24 of 31 October 2026 and D25-D32 and D34 of 1 November 2026 (and the XO-settled D33), and D35 with D35.1-D35.5 of 2 November 2026 (generic-host profile; D35.2 pending), in [`PLANS/implementation/OPERATOR-DECISIONS.md`](../../implementation/OPERATOR-DECISIONS.md) (v1.7) are authoritative; how D24 (one card, 1 TB NVMe development storage), D25-D28 and D35 read in every seam is in section 1 |
| Authority | Each seam document is the contract for its seam. This README summarises them; where it disagrees with a seam document, the seam document wins, and the architecture (`PLANS/architecture/*.md`) wins over both |

## 1 Purpose

A **seam** is a boundary where two components, crates, processes, nodes or teams must agree on a contract:
database layout, network, data model, on-disk structures, RPC, FFI, configuration and so on. Each seam has
one document in this folder (`SEAM-NN-<slug>.md`) and one guarding Claude Code skill
(`.claude/skills/nv-stx-seam-<slug>/SKILL.md`). The router skill `nv-stx-seams` sends work to the right
seam skills and runs the cross-seam change protocol of section 7.

The seam documents are the **M0 contract drafts**. The architecture says that M0 "freezes the native Rust
artifact/signature/ABI and console enrollment contracts" (MVP §21 L1566) and delivers the Section 4 extension
contracts, initial versioned record/RPC/profile schemas and reviewed interface/schema ownership (MVP §21
L1570). Each document is therefore written to be implemented against: types, fields, byte layouts, key
encodings, message shapes, state machines and invariants. Each one also says plainly what the architecture
decided ([ARCH]) and what the seam document proposes ([PROPOSED], section 5).

**Scope: every nv-stx service and tool, not only nv-stx-lb and nv-stx-storage.** The documents cover every
seam used by:

- the services `nv-stx-lb`, `nv-stx-storage`, `nv-stx-kms`, `nv-stx-agent` with its built-in management host,
  `nv-stx-console` (headless console and PDK console backend) and `nv-stx-verifier` (device verifier and
  service-admission workers);
- the extension host (shared code inside nv-stx-lb and nv-stx-storage) and the isolated plugin workers;
- the tools `nv-stxctl`, `nv-stx-plugin` and the PDK MCP adapter `nv-stx-pdk-mcp` (`tools/pdk-mcp/`).

The seam documents also define these other nv-stx-named runtime units, and the matrix in section 2 gives
each of them its own row:

- the root oneshots `nv-stx-helper` and `nv-stx-updater`, built from `services/nv-stx-agent` (SEAM-19 §3.2,
  §3.6);
- the provider processes `nv-stx-provider@cp-023` (administration and billing), `@cp-020` (rack telemetry),
  `@cp-005` (backup), `@cp-006` (telemetry export), the authentication providers (`providers/authn-reference/`)
  and the NVIDIA adapters `nv-stx-provider@nvi-*` (SEAM-16 §3.19, SEAM-19 §3.2, SEAM-26);
- the units that run third-party binaries under nv-stx supervision: `nv-stx-frontend` (HAProxy on a
  qualified BlueField), `nv-stx-tikv` and `nv-stx-pd` (SEAM-19 §3.2);
- the build and evidence tooling: `cargo xtask`, the off-card builder and `nv-stx-scenarios` (SEAM-01 §3.21).

The names `nv-stx-console` and `nv-stx-verifier` are a [PROPOSED] decision, named by product owner 31 Oct 2026.
The product owner confirmed both names on that date, so they are fixed for the seam documents. They are still
not [ARCH]: the architecture describes those functions but does not name them. The unit names `nv-stx-helper`,
`nv-stx-updater`, `nv-stx-provider@<cp>`, `nv-stx-frontend`, `nv-stx-tikv` and `nv-stx-pd` come from the
SEAM-19 §3.2 process catalogue, not from the architecture.

How to use this folder:

1. Find the seams your work touches with the router skill `nv-stx-seams`, or with the matrix (section 2) and
   the registry (section 3).
2. Load each seam's guarding skill, then read the sections of the seam document it points you to.
3. Change the contract only through the change protocol in section 7.

**Operator decisions of 31 October 2026.** The product owner and operator answered every pending plan question in
[`PLANS/implementation/OPERATOR-DECISIONS.md`](../../implementation/OPERATOR-DECISIONS.md) (D1-D24). The decisions
are authoritative for every seam document and are cited as "operator decision, 31 October 2026 (Dn)". D7,
D13-D16 and D24 closed 17 open decisions (section 9, IDs kept); under D20 every other open decision due by M0 runs on its
recommended default, tagged with its OD ID in code, until the M0 freeze confirms it.

**Operator decisions of 1 November 2026 (D25-D32 and D34, with the XO-settled D33; OPERATOR-DECISIONS.md v1.6)** are cited as "operator decision,
1 November 2026 (Dn)". D25: thermal run control is throttle-only (pull back on a throttle signal, never on a
temperature threshold; temperatures recorded) and there is no run-length cap; every run keeps a `card-guard`
heartbeat timeout and the non-thermal aborts; it supersedes D2 and D3's abort. D26: the fsp01 pin is DOCA 3.5.0098,
BSP 4.16.0, NIC firmware 32.50.1002, Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, glibc 2.39, 4 KiB pages (BFB
`bf-bundle-3.5.0-89_26.07_ubuntu-24.04_prod`); it supersedes D11, and the off-card builders stay Ubuntu 22.04 /
glibc 2.35. D27: `ring` only inside third-party crates (SEAM-01 0.2). D28 (a): the development KMS state lives at
`/var/lib/nv-stx/dev/kms` on the boot SSD. D29: stage answers (GDB via the console channel; DEV-4 Q5/Q12). D30: no
publication-age quarantine in the product gate (SEAM-01 0.4). D32 corrects D25: the boot NVMe's warning-temperature
time is recorded, never a pull-back, and critical-temperature time aborts a run in every mode (SEAM-19 0.8 §3.27).
D33 (XO decision from standing orders): every `critical_warning` bit of the drive other than bit 1 aborts a run in every mode,
and bit 1 (over-temperature) is recorded (SEAM-19 0.10 §3.27); D34 makes bit 1 on the boot SSD a pull-back signal,
with `run-set` waiting for it to clear and retrying once (SEAM-19 0.12). Seam text
not yet swept is read through OPERATOR-DECISIONS.md "Reading rule for D25-D29"; the seam documents were swept on
1 November 2026 (SEAM-10, owned by another lane, excepted).

D24 is read the same way in every seam, so it is recorded here once rather than in each seam's §9:

- **Development needs exactly one card.** DEV-0..DEV-4 and the PDK must all be completable on the single fsp01
  BF3. Where a seam's §9 stage table, a CT or an OD requires more than one card, a BlueField-4, a fabric (a
  switch or remote RDMA between cards) or card-owned data drives for a DEV stage, that item is M0-M3
  release-gate evidence run only on operator-provided hardware. It never blocks or gates a development
  milestone; on fsp01 it reports `NOT_AVAILABLE`, never a pass, and the M0 verdict stays HOLD only for such
  items. The [ARCH] requirement itself is unchanged: D24 moves where it is proven, not what is required. DEV-3's
  dedicated KMS card and second-card verifier fall back to the colocated single-card development setup
  (`development_boundary = true`).
- **Development storage is the 1 TB NVMe `/mnt/kingston1tb`** (the host's NVMe, reached by the BF3 as an
  NVMe-oF/RDMA export): the XFS object pool and the TiKV/PD state both live there (SEAM-04 OD-PF-20, SEAM-03
  OD-MD-21, SEAM-19 OD-DEP-20). The card's boot SSD carries only the OS and the installed nv-stx software,
  packages, configuration and host journal, plus the colocated development KMS state at `/var/lib/nv-stx/dev/kms`
  (operator decision, 1 November 2026 (D28 (a))); the eMMC is never wiped as part of the plan. D24 supersedes D5
  for development data.
- **Results from `/mnt/kingston1tb` are development storage evidence only**, never durability, card-owned-disk
  or qualification evidence.

D35 (operator directive, 1 November 2026; XO decisions D35.1, D35.3, D35.4 and D35.5, 2 November 2026; D35.2 pending)
adds a second deployment profile, `generic-host`: a plain x86_64 or aarch64 Linux host with direct-attached NVMe and
no BlueField or DOCA (MVP §24; SEAM-19 §3.28). It is read the same way in every seam:
- **`bluefield` statements stay true.** Statements that place a role on a BlueField or DPU Arm domain, require one
  ARM64 target or BlueField-owned disks, or bar x86 host processes describe the `bluefield` profile, and they stay
  true for it. Affected seams mark them and carry a "Deployment profiles (D35)" subsection: SEAM-01, -03, -04, -09,
  -10, -11, -12, -13, -16, -17, -18, -19, -21, -22 and -26.
- **Unmarked seams.** SEAM-23, -24 and -25 use "card" for "node", and their BlueField wording reads the same way
  without a marker.
- **Generic-host results are their own evidence class (D35.3).** They never satisfy a card row. A re-targeted work
  package gains a generic-host row and keeps its card row as a deferred card re-run. BlueField NOT_AVAILABLE rows
  stay open (D35.5), and D24 above is unchanged.
- **Not deployable yet.** A generic host is not deployable before the D35 code exists (MVP §24 L1780), and until
  D35.2 is decided it is development and test only.

## 2 Services and tools to seams

Rows are nv-stx services, tools and units; columns are seams. A cell says what that component does with that
seam. The matrix summarises each document's header row "nv-stx services and tools involved" and its §2
"Parties and responsibilities" table. For the exact duties, read §2 of the seam document.

| Mark | Meaning |
|---|---|
| **P** | Produces: owns or serves the contract, writes its records or bytes, implements its trait, or supplies its inputs |
| **C** | Consumes: calls it, reads its records, or relies on its rules (including through the management API) |
| **E** | Enforces: checks the seam's invariants at its own boundary (guards, gates, budgets, rejections) |
| **G** | Gates through its own seam only: for example the verifier admitting the identities that this seam's parties use |
| **D** | Distributes only: carries the seam's packages, manifests or signed desired state, with no runtime role |
| **X** | Barred: the seam names it only to forbid a role ("must never ...") |
| · | Not a party |

| Service, tool or unit | 01 WS | 02 DM | 03 MD | 04 PF | 05 IO | 06 LK | 07 S3 | 08 RPC | 09 TR | 10 FFI | 11 TOP | 12 NET | 13 ID | 14 AUZ | 15 KEY | 16 EXT | 17 MGT | 18 TEL | 19 DEP | 20 ERR | 21 ADM | 22 KMS | 23 CON | 24 BAK | 25 BIL | 26 NVP |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `nv-stx-lb` | C | CE | C | X | CE | CE | PE | PE | PE | C | CE | PE | CE | PE | C | CE | C | P | C | PE | E | C | C | C | P | C |
| `nv-stx-storage` (kernel, CP-019 broker, CP-014 store, in-process trusted providers) | C | PE | PE | PE | PE | PE | CE | PE | PE | C | PE | PE | CE | PE | CE | PE | C | PE | C | PE | PE | C | C | PE | P | CE |
| `nv-stx-kms` | C | CE | X | X | C | E | X | X | X | C¹ | C | PE | CE | C | PE | C | C | P | C | P | E | PE | C | P | X | C |
| `nv-stx-agent` with built-in management host | C | PC | C | C | C | P | P | C³ | CE | E | P | PE | PE | PE | C | PE | PE | PE | PE | PE | E | C | PE | P | C | PE |
| `nv-stx-helper`, `nv-stx-updater` (root oneshots) | C | · | · | P | · | · | · | · | · | · | · | · | · | · | · | · | C | P | P | · | · | · | C | · | · | E |
| `nv-stx-console` ([PROPOSED] decision, named by product owner 31 Oct 2026) | C | C | X | D | D | D | D | D | D | D | C | P | P | PE | D | D | PC | P | C | P | E | D | PE | D | X | D |
| `nv-stx-verifier` ([PROPOSED] decision, named by product owner 31 Oct 2026) | C | PC | G | G | G | G | G | G | G | X | G | P | PE | G | G | G | PC | P | C | P | E | G | G | G | X | E |
| Extension host (`nv-stx-extension` in lb/storage) | C | C | C | C | CE | C | CE | C | C | C | C | E | C | E | C | PE | C | PE | C | PE | E | · | C | C | P | E |
| Isolated plugin workers (`plugins/*`) | C | C | C | X | C | C | C | X | C | X | X | X | X | C | X | C | C | P | C | P | C | X | C | X | X | X |
| `nv-stx-provider@cp-023` (administration, billing) | C | PC | C | · | C | · | · | X³ | · | · | P | P | C | P | · | C | P | PC | C | P | P | C | P | · | PE | P |
| `nv-stx-provider@cp-020` (rack telemetry) | C | C | · | · | · | · | · | · | C | · | C | P | C | · | · | C | C | P | C | P | E | · | · | · | X | C |
| `nv-stx-provider@cp-005` (backup) | C | C | C | C | C | C | · | · | C | · | · | C | C | · | C | C | C | P | C | P | C | C | · | P | · | · |
| `nv-stx-provider@cp-006` (telemetry export) | C | C | C | · | · | · | · | · | · | · | · | C | C | · | · | C | · | PC | C | P | · | · | · | · | · | C |
| Authentication provider processes (`providers/authn-reference/`) | C | C | · | · | · | · | · | · | · | · | · | C | C | P | · | C | C | · | C | P | · | · | · | · | · | · |
| `nv-stx-provider@nvi-*` (NVIDIA adapters) | C | C | · | · | · | P | · | · | · | C² | P | · | C | P | · | C | · | P | C | P | · | X | · | · | X | P |
| `nv-stxctl` | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C |
| `nv-stx-plugin` | C | C | C | C | C | C | C | C | C | E | C | C | C | C | C | PE | C | C | P | C | C | C | C | C | C | C |
| `nv-stx-pdk-mcp` (`tools/pdk-mcp/`) | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C | C |
| `cargo xtask`, off-card builder, `nv-stx-scenarios` | PE | · | · | · | · | · | · | · | · | P | · | · | · | · | · | · | E | · | P | · | · | · | · | · | · | · |
| `nv-stx-frontend` (HAProxy unit, third-party binary) | · | X | X | · | X | X | C | X | C | · | C | C | C | X | X | · | C | X | C | C | X | X | X | C | X | C |
| `nv-stx-tikv`, `nv-stx-pd` (third-party binaries) | · | · | P | · | · | · | · | · | · | · | C | C | C | · | X | · | X | P | C | P | · | X | X | C | · | C |

Notes:

- ¹ `nv-stx-kms` may use DOCA AES-GCM/SHA/PKA through the shim only after qualification. It does not in M1
  (OD-FFI-12).
- ² An NVIDIA adapter provider may depend on `nv-stx-nvidia` only once it is listed in `[native-providers]`
  (SEAM-01 §3.3, §13). The node agent itself never links vendor libraries (SEAM-26).
- ³ SEAM-08 §2 names nv-stx-agent and `nv-stx-provider@cp-023` as CP-019 broker clients that are not parties
  to `nvrpc/1` under OD-RPC-18's recommended default (b): they reach the broker over SEAM-12's
  `storage.broker.local` (0x0026, OD-NET-23) with SEAM-03's broker protocol (OD-MD-09), and service 5 `BROKER`
  stays reserved and unused. The agent's role on SEAM-08 is the supervisor and configuration source (drain over
  the SEAM-19 §3.7 channel, OD-RPC-13).
- In the `nv-stx-frontend` and `nv-stx-tikv`/`nv-stx-pd` rows, a §2 row for HAProxy or TiKV/PD that only forbids a
  role is shown as X. A §2 row that only says TiKV/PD stores the seam's records behind CP-019 is shown as ·,
  because that role belongs to SEAM-03 (the MD column).
- SEAM-22's §2 party "Extension host, CP-022 adapters" is the custody provider set inside nv-stx-kms. It is part
  of the `nv-stx-kms` row; the extension host row covers only the host in nv-stx-lb and nv-stx-storage.
- `nv-stx-storage` and `nv-stx-lb` host the trusted in-process providers, so the providers' roles appear in
  those rows. For example, CP-019 and CP-014 are in the storage row, and CP-021, CP-018 and CP-015 are in the
  lb row. Only process-mode providers have rows of their own.
- The extension host is shared code inside `nv-stx-lb` (feature `gate` only, OD-EXT-04) and
  `nv-stx-storage`. It never runs inside `nv-stx-agent` (SEAM-01 INV-WS-33).
- Claude Code's `/nv-dev-*` commands and `nv-stx-dev-*` skills consume SEAM-17 discovery and `/dev/v1`, and
  SEAM-23 enrollment approval, as clients. They are not nv-stx components and have no row.
- Other third parties (S3 clients, NVIDIA DOCA/NIXL/cuObject libraries, external HSM/KMS, identity providers,
  telemetry and backup destinations) appear in each document's §2 and are not repeated here.

## 3 Registry

This table changes only when a seam's ownership, schemas, consumers or skill change. Version and status are the header
fields of each seam document, and open-decision counts come from its §12; neither is copied here, because a column
that every seam change edits makes changes on different seams conflict (SEAM-01 INV-WS-47). `cargo xtask seam-status`
prints the current versions and counts. In "Owning crates", an *implementing* service or provider implements the seam
but owns no seam (SEAM-01 §3.2, §3.8). "Main schemas" abridges the header row "Machine-readable schemas"; a file
another seam owns, or only contributes rows to, is listed under its owner.

| ID | Title | Owning crates | Main schemas (header "Machine-readable schemas") | Main consumers | Guarding skill |
|---|---|---|---|---|---|
| [SEAM-01](SEAM-01-workspace-crates.md) (WS) | Rust workspace and crate boundaries | Workspace root files (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/config.toml`, `deny.toml`, `clippy.toml`, `rustfmt.toml`); `tools/xtask`; `tools/nv-stx-build` (the one build pipeline and the build record); conventions of `crates/nv-stx-testkit`, `tests/scenarios`, `tests/benchmarks`; `fuzz/` and `plugins/` nested-workspace roots (layout only); `evidence/` | `schemas/workspace/`, `schemas/evidence/` | Every crate, service and tool (manifests, lints, layering, evidence); SEAM-19 packaging (build records) | [`nv-stx-seam-workspace-crates`](../../../.claude/skills/nv-stx-seam-workspace-crates/SKILL.md) |
| [SEAM-02](SEAM-02-domain-model.md) (DM) | Domain identities and core data model | `nv-stx-types`; `nv-stx-dcbor` (§3.16b deterministic CBOR `nvstx-dcbor-v1` and COSE_Sign1) | `schemas/records/dm/`, `schemas/openapi/components/dm.v1.json`, `schemas/errors/dm.v1.toml` | Every crate; kernel mints IDs and `RequestContext`; nv-stx-lb, nv-stx-storage, nv-stx-kms, nv-stx-agent, nv-stx-console, nv-stx-verifier | [`nv-stx-seam-domain-model`](../../../.claude/skills/nv-stx-seam-domain-model/SKILL.md) |
| [SEAM-03](SEAM-03-metadata-store.md) (MD) | Metadata database (TiKV/PD) and MetadataAuthority | `nv-stx-metadata`; implementing: `providers/cp-019-tikv-metadata` | `schemas/records/md/`, `schemas/rpc/md-lb-adapter.v1.proto`, `schemas/errors/md.v1.toml` | nv-stx-storage kernel; nv-stx-lb (adapter); nv-stx-agent routes and CP-023 (broker reached through `storage.broker.local` with SEAM-03's broker protocol, OD-NET-23, OD-MD-09; not `nvrpc/1`, OD-RPC-18 (b)); extension host (`ScopedCatalog`); CP-005, CP-006 outbox consumers | [`nv-stx-seam-metadata-store`](../../../.claude/skills/nv-stx-seam-metadata-store/SKILL.md) |
| [SEAM-04](SEAM-04-persistence-format.md) (PF) | On-disk XFS layout, record framing and EncodedStore | `nv-stx-format`, `nv-stx-encoded-store`; implementing: `providers/cp-014-xfs-store` | `schemas/formats/pf-*`, `schemas/formats/fixtures/pf/`, `schemas/records/pf-durability-receipt.v1.toml`, `schemas/errors/pf.v1.toml` | nv-stx-storage kernel and CP-009..CP-017 providers; nv-stx-agent (pools); CP-005; MD (locators, manifest pages) | [`nv-stx-seam-persistence-format`](../../../.claude/skills/nv-stx-seam-persistence-format/SKILL.md) |
| [SEAM-05](SEAM-05-object-io-protocol.md) (IO) | Durable write, read and publication protocol | `nv-stx-object-io`; kernel modules `publication`, `protection::pins`, `authority::capability` (tagged) | `schemas/records/io-*`, `schemas/records/fixtures/io/`, `schemas/rpc/io-capability.v0.1.schema.json`, `schemas/errors/io.v1.toml` | nv-stx-storage; nv-stx-lb (permits, relay); extension host (hooks, receipts); nv-stx-agent (status views); CP-023 and CP-005 (outbox) | [`nv-stx-seam-object-io-protocol`](../../../.claude/skills/nv-stx-seam-object-io-protocol/SKILL.md) |
| [SEAM-06](SEAM-06-locking-fencing.md) (LK) | Global writer locks, Object Lock/retention and fencing | `nv-stx-locks` (kernel guard call sites tagged SEAM-06) | `schemas/records/lk/`, `schemas/formats/lk/`, `schemas/openapi/lk-*.json`, `schemas/errors/lk.v1.toml` | nv-stx-storage kernel; nv-stx-lb (token header, trusted time); nv-stx-agent (lock routes); CP-021; nv-stx-kms (retention clearance) | [`nv-stx-seam-locking-fencing`](../../../.claude/skills/nv-stx-seam-locking-fencing/SKILL.md) |
| [SEAM-07](SEAM-07-s3-api.md) (S3) | External S3 protocol surface | `nv-stx-s3`; implementing: `providers/cp-021-s3` | `schemas/s3/`, `schemas/errors/s3-error-codes.v1.json`, `schemas/errors/s3.v1.toml` | nv-stx-lb (CP-021); nv-stx-storage (object I/O); nv-stx-agent (capabilities, endpoints, credentials); HAProxy; S3 clients | [`nv-stx-seam-s3-api`](../../../.claude/skills/nv-stx-seam-s3-api/SKILL.md) |
| [SEAM-08](SEAM-08-lb-storage-rpc.md) (RPC) | nv-stx-lb to nv-stx-storage control RPC | `nv-stx-rpc` (route engine in `services/nv-stx-lb/src/route` gated) | `schemas/rpc/v1/` (including the TR-carrying messages in `exec.proto`), `schemas/rpc/features.toml`, `schemas/errors/rpc.v1.toml`, `schemas/errors/rpc-status.toml`, `schemas/config/rpc.v1.schema.json` | nv-stx-lb (client); nv-stx-storage (server, peer protection); `nv-stx-transport`, kernel, `nv-stx-object-io`; not nv-stx-agent or CP-023, which reach the CP-019 broker over `storage.broker.local` (OD-RPC-18 default (b)) | [`nv-stx-seam-lb-storage-rpc`](../../../.claude/skills/nv-stx-seam-lb-storage-rpc/SKILL.md) |
| [SEAM-09](SEAM-09-data-transport.md) (TR) | Payload transport and typed buffers | `nv-stx-transport`; kernel `resources::buffers` (co-owner; since 0.14 the kernel crate `nv-stx-kernel-buffers`, re-exported) and the seal crate `nv-stx-buffer-seal`; implementing: `providers/cp-015-nvidia-transport` | `schemas/formats/transport-window-header.v1.md`, `schemas/formats/payload-channel-bind.v1.md`, `schemas/config/transport-profile.v1.schema.json`, `schemas/errors/tr.v1.toml`; no `schemas/rpc/` files (OD-TR-17) | nv-stx-lb, nv-stx-storage, kernel buffer broker; extension host native profiles; CP-020 transfer counters; CP-005 encoded fetch | [`nv-stx-seam-data-transport`](../../../.claude/skills/nv-stx-seam-data-transport/SKILL.md) |
| [SEAM-10](SEAM-10-native-ffi.md) (FFI) | NVIDIA native adapter C ABI | `native/nvidia-shim`, `nv-stx-nvidia-sys`, `nv-stx-nvidia` | `schemas/ffi/` (except `ext-provider-abi*`), `schemas/errors/nvstx-shim-status.v1.json`, `schemas/errors/ffi.v1.toml` | CP-015, CP-010, CP-011, CP-012 inside nv-stx-storage and nv-stx-lb; nv-stx-kms optional after qualification | [`nv-stx-seam-native-ffi`](../../../.claude/skills/nv-stx-seam-native-ffi/SKILL.md) |
| [SEAM-11](SEAM-11-cluster-topology.md) (TOP) | Membership, inventory, rack topology and placement hints | `nv-stx-topology`; implementing: `providers/cp-013-placement` | `schemas/records/top/`, `schemas/config/topology.v1.schema.json`, `schemas/errors/top.v1.toml` | nv-stx-agent (inventory, desired state); nv-stx-lb (routing, placement cache); nv-stx-storage (load, placement guard); CP-023 cluster routes; nv-stx-console (rollout groups); nv-stx-kms (member placement) | [`nv-stx-seam-cluster-topology`](../../../.claude/skills/nv-stx-seam-cluster-topology/SKILL.md) |
| [SEAM-12](SEAM-12-network-topology.md) (NET) | Networks, listeners, ports and endpoints | `nv-stx-net`; `nv-stx-peer-seal` (0.8, the sealed peer credential) | `schemas/config/net-*`, `haproxy-frontend.v1`, `firewall-expectations.v1` and their fixtures, `schemas/records/endpoint.v1.proto`, `schemas/records/ingress-group.v1.proto`, `schemas/errors/net.v1.toml` | Every service that binds or dials; nv-stx-agent (activation binder, HAProxy reconciler); HAProxy; provider processes; nv-stxctl | [`nv-stx-seam-network-topology`](../../../.claude/skills/nv-stx-seam-network-topology/SKILL.md) |
| [SEAM-13](SEAM-13-service-identity.md) (ID) | Service identity, mTLS, device attestation and admission | `nv-stx-identity`; implementing: `services/nv-stx-verifier`, the attestation providers `providers/attest-tpm`, `providers/attest-bf3` (format codes 4 and 1, SEAM-16 §3.19.6) | `schemas/records/id/`, `schemas/rpc/id/`, `schemas/config/identity.v1.schema.json`, `schemas/errors/id.v1.toml` | nv-stx-verifier (owner of decisions); nv-stx-agent (activation, evidence, CSR relay); nv-stx-lb, nv-stx-storage, nv-stx-kms (mTLS, admission checks); nv-stx-console; provider processes; TiKV/PD | [`nv-stx-seam-service-identity`](../../../.claude/skills/nv-stx-seam-service-identity/SKILL.md) |
| [SEAM-14](SEAM-14-authn-authz.md) (AUZ) | Authentication, principals and authorization | `nv-stx-auth`; kernel `authority` modules (co-owner); implementing: `providers/cp-018-authz`, `providers/authn-reference` | `schemas/records/auz/`, `schemas/rpc/auz/`, `schemas/openapi/components/auz.v1.json`, `schemas/errors/auz.v1.toml`, `schemas/telemetry/auz-audit-details.v1.proto` | nv-stx-lb (SigV4, `SigningKeyProvider`, CP-018); nv-stx-storage (capability recheck, `CredentialAuthority`); nv-stx-agent (auth broker); nv-stx-console (own broker); nv-stx-kms (`KmsAdminAssertion`); CP-023 (RBAC); extension broker | [`nv-stx-seam-authn-authz`](../../../.claude/skills/nv-stx-seam-authn-authz/SKILL.md) |
| [SEAM-15](SEAM-15-key-provider.md) (KEY) | KeyProvider and nv-stx-kms client | `nv-stx-kms-proto`, `nv-stx-kms-client` (kernel `keys` module tagged) | `schemas/rpc/kms/` (except `v1/admin.proto`, `v1/peer.proto`, `peer-features.toml`), `schemas/records/key/`, `schemas/config/kms-client.v1.schema.json`, `schemas/errors/key.v1.toml`, `schemas/errors/key-status.v1.toml` | nv-stx-storage (main client, kernel `keys`); nv-stx-lb (configured ingress purposes only); nv-stx-kms (server side); nv-stx-agent (descriptor and status only, never a `nvkms/1` client, OD-KEY-19); trusted providers via typed handles | [`nv-stx-seam-key-provider`](../../../.claude/skills/nv-stx-seam-key-provider/SKILL.md) |
| [SEAM-16](SEAM-16-plugin-extension.md) (EXT) | Extension host, hooks, providers and packages | `nv-stx-extension-api`, `nv-stx-extension`, `nv-stx-provider-sdk`, `nv-stx-plugin-sdk`, `-sdk-rt`, `-sdk-macros`, `nv-stx-package` (extension sections, co-owned with DEP), provisional `nv-stx-provider-abi` (the CT-EXT-46 prototype, OD-EXT-03 open); kernel modules `authority::providers`, `publication::release`, `resources::lineage` (tagged); shared enums in `nv-stx-types::processing` (OD-EXT-02) | `schemas/records/ext-*`, `schemas/records/fixtures/ext/`, `schemas/rpc/ext-worker/`, `schemas/rpc/ext-provider/`, `schemas/ffi/ext-provider-abi.v1.h`, `schemas/errors/ext.v1.toml` | nv-stx-storage (host); nv-stx-lb (`gate` feature); nv-stx-agent (package lifecycle); nv-stx-kms (CP-022); plugin workers; provider processes; nv-stx-plugin | [`nv-stx-seam-plugin-extension`](../../../.claude/skills/nv-stx-seam-plugin-extension/SKILL.md) |
| [SEAM-17](SEAM-17-management-api.md) (MGT) | Management API, CLI and console channel | `nv-stx-mgmt-api`; `services/nv-stx-agent/src/mgmt`; `tools/nv-stxctl` | `schemas/openapi/` management, dev, route-registry, coverage, capabilities and readiness files, `schemas/config/pcfg/`, `schemas/rpc/mgmt/`, `schemas/records/mgmt/`, `schemas/errors/mgt.v1.toml` | nv-stxctl; nv-stx-console; nv-stx-plugin and nv-stx-pdk-mcp (`/dev/v1`); CP-023 and other dispatched providers; nv-stx-lb, nv-stx-storage, nv-stx-kms (supervisor channel); HAProxy (readiness) | [`nv-stx-seam-management-api`](../../../.claude/skills/nv-stx-seam-management-api/SKILL.md) |
| [SEAM-18](SEAM-18-telemetry-audit.md) (TEL) | Logs, audit, metrics, traces and rack telemetry | `nv-stx-telemetry`; kernel `resources::audit` (co-owner); implementing: `providers/cp-006-telemetry-export`, `providers/cp-020-rack-telemetry` | `schemas/telemetry/` (including the shared `metrics.v1.toml` and `audit-kinds.v1.toml`, whose rows carry `owner_seam`, and the `audit-event.v1.proto` envelope), `schemas/errors/tel.v1.toml` | Every service and provider (emitters); nv-stx-agent (journal, routes, SSE); CP-006 export; CP-020 rack streams; nv-stxctl and PDK tools (queries) | [`nv-stx-seam-telemetry-audit`](../../../.claude/skills/nv-stx-seam-telemetry-audit/SKILL.md) |
| [SEAM-19](SEAM-19-deployment-runtime.md) (DEP) | Process model, packaging, configuration and on-card layout | `nv-stx-config` (including `devmode::NodeMode` and the readiness record types, SEAM-11 OD-TOP-25 (a)), `nv-stx-runtime`, `nv-stx-package` (co-owned with EXT); agent modules `journal`, `devmode`, `lifecycle`, `supervisor`, `footprint`, `upgrade`, `hardening`, `bom`; `nv-stx-helper`; `packaging/`. `ArtifactDigest` is declared in `nv-stx-types` (SEAM-02 §3.7b; DEP semantics) and re-exported by `nv-stx-package` | `schemas/config/` bootstrap, effective-config, preset, supervision, helper-request and platform-bom files, `schemas/formats/` artifact, trust-policy and host-journal files, `schemas/records/dep/`, `schemas/errors/dep.v1.toml` | Every supervised process and unit; nv-stx-helper and nv-stx-updater; `cargo xtask dist`; `nv-stx-plugin pack`; nv-stxctl (mode and status) | [`nv-stx-seam-deployment-runtime`](../../../.claude/skills/nv-stx-seam-deployment-runtime/SKILL.md) |
| [SEAM-20](SEAM-20-errors-retries.md) (ERR) | Error taxonomy, retries and idempotency | `nv-stx-errors` | `schemas/errors/` (the taxonomy files; each seam's `<code>.v1.toml` fragment is co-owned with that seam) | Every crate and tool; CP-021 renders S3 errors; nv-stx-agent problem documents; nv-stxctl exit codes; CP-019 and CP-015 error classification | [`nv-stx-seam-errors-retries`](../../../.claude/skills/nv-stx-seam-errors-retries/SKILL.md) |
| [SEAM-21](SEAM-21-admission-quotas.md) (ADM) | Admission, quotas, fairness and backpressure | `nv-stx-admission`; kernel `resources::admission` (co-owner) | `schemas/records/adm/`, `schemas/config/admission.v1.schema.json`, `schemas/openapi/fragments/limits-usage.v1.yaml`, `schemas/errors/adm.v1.toml` | nv-stx-lb (pre-auth, rate, credits); nv-stx-storage kernel (reservations, escrow); nv-stx-agent and CP-023 (`/limits`, `/usage`); nv-stx-kms, nv-stx-console, nv-stx-verifier (bounded queues) | [`nv-stx-seam-admission-quotas`](../../../.claude/skills/nv-stx-seam-admission-quotas/SKILL.md) |
| [SEAM-22](SEAM-22-kms-service.md) (KMS) | nv-stx-kms key authority, state and recovery | `nv-stx-kms-core`; `nv-stx-kms-proto::admin`; implementing: `services/nv-stx-kms`, `providers/cp-022-kms-adapters` | `schemas/records/kms/`, `schemas/rpc/kms/v1/admin.proto`, `schemas/rpc/kms/v1/peer.proto`, `schemas/rpc/kms/peer-features.toml`, `schemas/config/kms-service.v1.schema.json`, `schemas/errors/kms.v1.toml`, `schemas/telemetry/kms-audit-details.v1.json` | nv-stx-storage and nv-stx-lb through KEY; nv-stx-agent (SCC relay, routes); nv-stx-verifier (member admission); CP-023 (cluster key routes); nv-stxctl (`kms`, `keys`) | [`nv-stx-seam-kms-service`](../../../.claude/skills/nv-stx-seam-kms-service/SKILL.md) |
| [SEAM-23](SEAM-23-console-distribution.md) (CON) | Console registry, enrollment channel and package distribution | `nv-stx-console-proto`; implementing: `services/nv-stx-console`, `services/nv-stx-agent/src/console`, `tools/nv-stxctl/src/console` | `schemas/rpc/console/`, `schemas/records/con/`, `schemas/openapi/nv-stx-console.v1.openapi.json`, `schemas/config/console.v1.schema.json`, `schemas/errors/con.v1.toml` | nv-stx-agent (card end of the channel); nv-stx-updater; nv-stxctl (`console`); nv-stx-plugin and nv-stx-pdk-mcp (PDK console) | [`nv-stx-seam-console-distribution`](../../../.claude/skills/nv-stx-seam-console-distribution/SKILL.md) |
| [SEAM-24](SEAM-24-backup-recovery.md) (BAK) | Backup, PITR, restore and namespace export | `nv-stx-backup`; kernel `protection::recovery` call sites; implementing: `providers/cp-005-backup` | `schemas/rpc/bak/`, `schemas/records/bak/`, `schemas/formats/bak/`, `schemas/config/bak/`, `schemas/openapi/bak-*.json`, `schemas/errors/bak.v1.toml` | nv-stx-storage kernel `protection`; CP-005 process; nv-stx-agent (backup and restore routes); nv-stx-kms (backup-wrap); nv-stx-verifier (restore targets); nv-stx-lb (backpressure, epochs) | [`nv-stx-seam-backup-recovery`](../../../.claude/skills/nv-stx-seam-backup-recovery/SKILL.md) |
| [SEAM-25](SEAM-25-billing-metering.md) (BIL) | Billing, metering and rating ledger (CP-023) | `nv-stx-billing`; implementing: `providers/cp-023-admin/src/billing` | `schemas/records/bil/`, `schemas/errors/bil.v1.toml` | CP-023 (billing domain); nv-stx-storage kernel (evidence); nv-stx-lb (request and byte counters); extension broker (plugin-work counters); nv-stx-agent (routing) | [`nv-stx-seam-billing-metering`](../../../.claude/skills/nv-stx-seam-billing-metering/SKILL.md) |
| [SEAM-26](SEAM-26-nvidia-platform.md) (NVP) | NVIDIA platform software integration and resource ownership | `nv-stx-platform`; `services/nv-stx-agent/src/platform`; implementing: `providers/nvi-NN-<name>`. The shared types `ResourceOwnerRef` and `ClockQualityObservation` are declared in `nv-stx-types` (SEAM-02 §3.7a; OD-NVP-19 (b) = OD-WS-20 (b)) | `schemas/records/nvp/`, `schemas/rpc/nvp/`, `schemas/formats/nvp/`, `schemas/openapi/nvp-*.json`, `schemas/errors/nvp.v1.toml` | nv-stx-agent (ownership registry, adapter supervision); `nv-stx-provider@nvi-*`; nv-stx-helper/updater; nv-stx-storage (CP-014/CP-015 claims, trusted time); nv-stx-lb; nv-stx-kms; nv-stx-verifier; CP-006, CP-020, CP-023; L0-L2 crates (`nv-stx-net`, `-transport`, `-locks`, `-config`) through the `nv-stx-types` declarations | [`nv-stx-seam-nvidia-platform`](../../../.claude/skills/nv-stx-seam-nvidia-platform/SKILL.md) |

A machine-readable mirror of this table is `schemas/workspace/seam-catalogue.toml` (SEAM-01 §3.8), checked by
`cargo xtask check-seams` (SEAM-01 §3.21); both exist since WP-M0-02 (1 November 2026). The catalogue and each
document's header must agree: `check-seams` fails when a catalogue version differs from its document's Version row
or from an owning crate's `SEAM_VERSION`, and when this file or the open-decision schedule carries a per-seam
version or count again (INV-WS-47).

## 4 Seam dependency graph

An arrow `A --> B` means "A relies on B's contract": A uses B's types, records, calls or rules. The edges come
from each document's §11 "Related seams" table. Two simplifications keep the graph readable:

- Most §11 tables list nearly every other seam. The graph keeps only the direct dependencies that the
  relationship column describes.
- Edges into the six cross-cutting seams are omitted. Every seam depends on WS (crate placement, lints,
  evidence), DM (identities and `RequestContext`) and ERR (error codes and retries). Every runtime seam also
  reports through TEL, is deployed and configured through DEP, and exposes its operator surface through MGT.
  The graph keeps only the specific edges: CON relies on MGT routes and DEP artifacts, MGT on DEP's journal and
  supervisor channel, and NVP on DEP's process model. Edges out of TEL and MGT are shown.

Many contract relationships run both ways (for example, MD stores PF bytes while PF keeps its inventory in
MD). The graph shows the dominant direction only. It is not the crate DAG: the compile-time layering is
SEAM-01 §3.3, which `cargo xtask check-layers` keeps acyclic.

**The graph has no cycles.** It was rechecked on 31 October 2026 after the cross-seam reconciliation: all 75
edges are still backed by a row in the source seam's §11 "Related seams" table, and a depth-first search finds
no cycle. Keep it that way. If a new §11 relationship would close a cycle, the edge is not a dominant direction:
record the relationship in both §11 tables and leave it out of the graph, or, if the two seams genuinely depend
on each other's contracts, record an open decision in the owning seam to break the loop.

```mermaid
flowchart LR
  subgraph foundation["Foundation: every seam depends on these (edges omitted)"]
    S01["SEAM-01 WS<br/>workspace-crates"]
    S02["SEAM-02 DM<br/>domain-model"]
    S20["SEAM-20 ERR<br/>errors-retries"]
  end
  subgraph operations["Operations: every runtime seam reports, deploys and is managed through these"]
    S18["SEAM-18 TEL<br/>telemetry-audit"]
    S19["SEAM-19 DEP<br/>deployment-runtime"]
    S17["SEAM-17 MGT<br/>management-api"]
  end
  S03["SEAM-03 MD<br/>metadata-store"]
  S04["SEAM-04 PF<br/>persistence-format"]
  S05["SEAM-05 IO<br/>object-io-protocol"]
  S06["SEAM-06 LK<br/>locking-fencing"]
  S07["SEAM-07 S3<br/>s3-api"]
  S08["SEAM-08 RPC<br/>lb-storage-rpc"]
  S09["SEAM-09 TR<br/>data-transport"]
  S10["SEAM-10 FFI<br/>native-ffi"]
  S11["SEAM-11 TOP<br/>cluster-topology"]
  S12["SEAM-12 NET<br/>network-topology"]
  S13["SEAM-13 ID<br/>service-identity"]
  S14["SEAM-14 AUZ<br/>authn-authz"]
  S15["SEAM-15 KEY<br/>key-provider"]
  S16["SEAM-16 EXT<br/>plugin-extension"]
  S21["SEAM-21 ADM<br/>admission-quotas"]
  S22["SEAM-22 KMS<br/>kms-service"]
  S23["SEAM-23 CON<br/>console-distribution"]
  S24["SEAM-24 BAK<br/>backup-recovery"]
  S25["SEAM-25 BIL<br/>billing-metering"]
  S26["SEAM-26 NVP<br/>nvidia-platform"]
  S04 --> S03
  S04 --> S09
  S04 --> S10
  S04 --> S15
  S04 --> S11
  S04 --> S26
  S05 --> S03
  S05 --> S04
  S05 --> S06
  S05 --> S07
  S05 --> S08
  S05 --> S09
  S05 --> S14
  S05 --> S15
  S05 --> S16
  S05 --> S21
  S05 --> S11
  S06 --> S03
  S06 --> S26
  S07 --> S14
  S07 --> S06
  S07 --> S12
  S07 --> S09
  S07 --> S13
  S08 --> S07
  S08 --> S09
  S08 --> S13
  S08 --> S14
  S08 --> S11
  S08 --> S21
  S09 --> S10
  S09 --> S13
  S09 --> S12
  S09 --> S26
  S11 --> S03
  S11 --> S13
  S11 --> S12
  S11 --> S26
  S12 --> S03
  S12 --> S26
  S13 --> S12
  S13 --> S26
  S14 --> S03
  S14 --> S13
  S14 --> S26
  S15 --> S13
  S16 --> S04
  S16 --> S09
  S16 --> S14
  S16 --> S11
  S16 --> S03
  S16 --> S10
  S16 --> S15
  S17 --> S14
  S17 --> S13
  S17 --> S19
  S18 --> S03
  S21 --> S11
  S21 --> S03
  S22 --> S15
  S22 --> S13
  S23 --> S17
  S23 --> S13
  S23 --> S19
  S24 --> S03
  S24 --> S06
  S24 --> S16
  S24 --> S04
  S24 --> S05
  S24 --> S15
  S25 --> S03
  S25 --> S05
  S25 --> S21
  S25 --> S16
  S26 --> S19
```

## 5 The [ARCH] / [PROPOSED] convention

Every normative statement in a seam document carries one of two tags:

| Tag | Meaning | Rule |
|---|---|---|
| **[ARCH]** | Stated by the architecture | Must carry a citation in the form `(MVP §6 L468-L501)` or `(ADMIN §5.1 L182)`. Abbreviations: MVP = MVP-ARCHITECTURE.md, ADMIN = ADMIN-MANAGEMENT-API.md, MKT = PLUGIN-MARKETPLACE-ARCHITECTURE.md, CPD = CORE-PLUGIN-DEVELOPMENT.md, PDE = PLUGIN-DEVELOPMENT-ENVIRONMENT.md, DIST = PLUGIN-DISTRIBUTION-AND-ENROLLMENT.md, PCFG = PLUGIN-CONFIGURATION-API.md, COV = API-COVERAGE.md, CONF = CONFIDENTIAL-STORAGE-FEASIBILITY.md, NVI = NVIDIA-SOFTWARE-INTEGRATIONS.md, FPC = FUTURE-PLUGIN-CONTRACTS.md, CHECK = MVP-ARCHITECTURE-PLAN-CHECK.md |
| **[PROPOSED]** | An engineering decision the seam document makes to fill a gap | It is the current contract and is implemented as written, but it is confirmed or changed at the M0 freeze. It is never cited as architecture |

Rules that every seam document and skill follows:

- A [PROPOSED] item must never contradict an [ARCH] item. Where the architecture is ambiguous or
  inconsistent, the seam records an open decision (`OD-<CODE>-NN`) with its options, a recommended default
  and a "decide by" stage.
- NVIDIA, TiKV, HAProxy and cuObject API facts are never invented. A vendor detail the plans do not give is
  marked "qualify in M0", with the development card's versions (DOCA 3.5.0098, BSP 4.16.0, BF3 B3220,
  Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, glibc 2.39; operator decision, 1 November 2026 (D26)).
- Numbers in the architecture are "proposed engineering acceptance criteria, not achieved benchmarks" (MVP §1
  L50). Seam documents keep that framing, and they label their own numbers [PROPOSED].
- The names `nv-stx-console` and `nv-stx-verifier` are always labelled "[PROPOSED] decision, named by product
  owner 31 Oct 2026". They are confirmed names, but never cited as [ARCH], and never as a bare "[PROPOSED name]".
- IDs are append-only: `INV-<CODE>-NN` (invariants), `CT-<CODE>-NN` (conformance tests) and `OD-<CODE>-NN`
  (open decisions). An ID is never renumbered or reused. A withdrawn one is marked "Retired".
- When code implements the recommended default of an open decision, the code tag names the OD, so that the
  M0 outcome can find every dependent site: `// SEAM-03 INV-MD-16 OD-MD-07: stripe guard`.

## 6 Seam tagging convention for code

These rules come from the programme brief §4, refined by SEAM-01 §3.8. All are [PROPOSED] and are checked by
`cargo xtask check-seams` once it exists.

1. **Crate metadata.** Every crate's `Cargo.toml` declares its seams:

   ```toml
   [package.metadata.nv-stx]
   seams-owned    = ["SEAM-03"]                       # [] for services, providers, plugins, tools and nv-stx-kernel
   seams-consumed = ["SEAM-02", "SEAM-20"]            # implementers list the seams they implement here
   ```

   Services, providers, plugins, tools and `nv-stx-kernel` own no seam (SEAM-01 §3.2). Each kernel module is
   tagged by the seam whose rules it enforces (SEAM-01 §3.5).
2. **Enforcement points.** Each enforcement point carries a one-line, grep-able comment:
   `// SEAM-03 INV-MD-04: namespace prefix derived from authenticated context`. The format is checked with
   `//\s*SEAM-(\d{2})\s+INV-([A-Z0-9]+)-(\d{2}):\s+\S`. The code class admits digits because SEAM-07's code is
   `S3`. The seam number and code must agree, and the invariant must exist in the seam document and must not be
   "Retired".
3. **Version constant.** Each owning crate exposes `pub const SEAM_VERSION: &str = "0.1";`, equal to the seam
   document's Version field. A crate that owns two seams (`nv-stx-package`: SEAM-16 and SEAM-19) also exposes
   `SEAM_VERSIONS: &[(&str, &str)]`. A document version bump and the constant change in the same commit.
4. **Schemas.** Machine-readable contracts live under `schemas/` (`rpc/`, `records/`, `formats/`, `openapi/`,
   `config/`, `telemetry/`, `errors/`, `ffi/`, `s3/`, `workspace/`, `evidence/`), are named in the seam
   document's header and declare their owning seam and version (`cargo xtask check-schemas`). Every binary
   format has golden fixtures.
5. **Tests.** Conformance tests are named `ct_<code>_<nn>_<slug>` (for example `ct_ws_07_core_binaries_exclude_providers`, SEAM-01 §3.8)
   and their evidence records carry the CT ID. Real-card scenarios live under `tests/scenarios/<code>/`.

How to find the code that references a seam:

```sh
grep -rn "SEAM-03" crates providers plugins services tools native tests schemas   # tags and comments
grep -rnE "INV-MD-|CT-MD-|OD-MD-|ct_md_" .                                       # rules, tests, decisions
grep -rln '"SEAM-03"' --include=Cargo.toml .                                     # owning and consuming crates
grep -rn "SEAM_VERSION" crates providers services                                 # version constants
cargo xtask consumers <symbol>                                                    # proposed, SEAM-01 §3.21
```

## 7 Change protocol

When a seam changes, everything that depends on it changes in the same commit or pull request, in this order.
The router skill `nv-stx-seams` holds the working checklist.

1. **The seam document first.**
   - Edit the affected sections. Add one changelog fragment,
     `PLANS/architecture/seams/changelog/SEAM-NN/<version>-<slug>.md`, holding the one row that says what changed
     and why (the version bump). Never edit the derived stamps (the header **Version** row, the generated
     **Changelog** block, `SEAM_VERSION`, the catalogue entry, the schema headers and the codegen hash lines):
     `cargo xtask seam-stamp` writes them in the stamp PR (SEAM-01 INV-WS-63, SEAM-01 §13).
   - Update the affected INV, CT and OD rows (append-only) and the §14 source trace.
   - Keep every [ARCH] tag cited, and every new rule tagged.
   - Do this under the seam's own guarding skill.
2. **Then all referencing code, schemas and tests, in the same change.**
   - Update the owning crates and every site that `grep -rn "SEAM-NN"` finds.
   - Update the `[package.metadata.nv-stx]` lists. The `SEAM_VERSION` constant and the
     `schemas/workspace/seam-catalogue.toml` version are derived stamps, left to the stamp PR (INV-WS-63).
   - Update the schemas under `schemas/`, regenerating golden fixtures from the specification.
   - Update the conformance tests and scenarios.
   - A breaking wire or format change follows the seam's own §5 rules: a new major schema file, a new format
     or key version, never a reinterpretation of existing bytes.
3. **Then the dependent seams.**
   - Change each seam in §11 "Related seams" whose shared types or rules the change touches.
   - Each dependent document gets its own changelog fragment (its version bump), under its own skill.
   - Owners do not move silently. A type, record family, error code, route, metric, listener or ID kind
     belongs to exactly one seam, and only that seam's document defines it.
4. **The architecture, when an [ARCH] statement changes.**
   - The architecture says: "Later changes to these decisions must update this plan and affected companion
     contracts in the same change" (MVP §4 L349). The relevant `PLANS/architecture/*.md` file therefore changes
     in the same change as the seam document.
   - Changing an [ARCH] statement is the operator's decision. Get approval first. Until then, record the need
     as an open decision and leave the architecture document untouched.
5. **Then this registry and the routing.**
   - A version bump touches no line of this file: the seam's changelog fragment carries it, and the stamp PR
     derives the Version row, the Changelog block, `seam-catalogue.toml` and the `SEAM_VERSION` constants from it
     (INV-WS-63, SEAM-01 §13). An open decision opened, closed or retired
     changes only that seam's own list in section 9 (its row), never a count, and the matching row of
     `PLANS/implementation/OPEN-DECISION-SCHEDULE.md`. Record the change in the seam's changelog fragment, not in
     this file's Changelog. `cargo xtask seam-status` prints the counts (SEAM-01 INV-WS-47).
   - Update section 3 only when the seam's owning crates, main schemas, consumers or skill change.
   - Update the matrix in section 2 if a party's role changed, and the graph in section 4 if §11 changed.
   - Update the router skill's tables if owned paths, types or keywords changed.
   - Update `.claude/hooks/skillgate-map.json` if owned paths changed, then run
     `bash .claude/hooks/skillgate-test.sh`.
6. **Rerun real consumers and record them.**
   - "Contract changes rerun real consumers/isolation checks" (PDE §7 L148).
   - Each change records its modified files, tests and dependent consumers in a versioned verification
     manifest (MVP §18 L1270).

Version numbers [PROPOSED]:

- 0.x is a draft before the M0 freeze, and the freeze sets each reviewed document to 1.0.
- After the freeze, a backward-compatible addition bumps the minor version and a breaking change bumps the
  major version.
- Wire, record and format versions inside a seam (for example `key_format`, `frame_version`, schema file
  versions) follow that seam's §5. They are separate from the document version.

## 8 How the skill gate enforces the guarding skills

The repository has a map-driven skill gate: `.claude/hooks/skillgate.sh` with `.claude/hooks/skillgate-map.json`
(see `.claude/hooks/README.md`). It works like this:

- `skillgate-map.json` lists `{"skill": "<name>", "paths": ["<glob>", ...]}` entries. Globs are bash `case`
  patterns, matched against repository-relative paths; `*` also crosses `/`.
- On **PreToolUse** for `Edit`, `Write`, `MultiEdit` or `NotebookEdit`, an edit to a mapped path is blocked
  (exit 2) until every skill mapped to that path has been loaded in the session. The block message names the
  skills to load.
- A load is recorded on **PostToolUse** when the `Skill` tool is invoked, or when a `.claude/skills/<name>/SKILL.md`
  file is read (the fallback for subagents without the Skill tool).
- A **SessionStart** after `clear` or `compact` resets the session's loaded set, because the skill text may
  have been summarised away.
- The gate fails open on internal errors. The operator can switch it off by creating
  `.claude/.skillgate/disable`. It is a workflow guardrail, not a security boundary.

The seam entries map each guarding skill to its gate paths: the seam document, its own skill directory and
the owned code, schema and test paths listed in the router skill's path table (table 1.1). The router skill
`nv-stx-seams` is mapped to `PLANS/architecture/*` (this README and every seam document included),
`PLANS/implementation/*`, `.claude/skills/nv-stx-seams/*` and every code root (`crates/*`, `services/*`,
`providers/*`, `plugins/*`, `native/*`, `tools/*`, `schemas/*`, `tests/*`, `packaging/*`), so any code edit
needs the router as well as the owning seam skills. A path that appears in two seams' lists needs both skills.
For example, `crates/nv-stx-package/*` needs EXT and DEP, and `crates/nv-stx-kernel/src/authority/capability*`
needs AUZ and IO.

State on 31 October 2026:

- `skillgate-map.json` holds the `SsmSecrets` entry, the router entry and one entry per seam skill (26). The
  seam entries match the router skill's table 1.1 as it stood before the registry resync of 31 October 2026.
  The resync corrected table 1.1 (see the note under that table); the map still needs the same correction.
- According to `.claude/hooks/README.md`, the hook scripts are not yet registered in Claude settings.

Until the hooks are registered, nothing blocks an edit. The skills still apply through their descriptions and
the router. Whoever changes the entries must take the paths from the router skill's path table and run
`bash .claude/hooks/skillgate-test.sh` afterwards.

## 9 Open decisions to close at the M0 freeze

Every open decision across the 26 seams is listed below, grouped by seam. "Decide by" is the stage the seam
document gives. The M0 freeze must do one of two things for each decision:

- close it; or
- confirm that its recommended default stands as the interim contract until the stated later stage.

"Closed in draft" rows were settled by the cross-seam audit, the cross-seam reconciliation, an operator decision
(section 1) or a work package, and need only confirmation. A row counts as closed when its recommended default in
the seam document starts with "Closed", "Resolved" or "Decided"; a row whose default closes only part of the
question (for example OD-PF-01, OD-TEL-20) stays open. "Retired" rows were merged into another decision and keep
their ID. "Open, decide by M0" counts open rows whose decide-by names M0 or the freeze, including "DEV-0 start
(operator and M0 review)". Where two seams record the same decision, the row names the owning OD with "=" or
"owned by"; both rows carry the same default. Questions and defaults are abridged; the seam document's §12 has the
full options and the reasoning.

The per-seam and total counts (decisions, open, closed in draft, retired, open by M0, open later) are generated by
`cargo xtask seam-status` from the documents by that rule; they are not kept here, so that changes to different
seams never edit the same lines (SEAM-01 INV-WS-47). On 1 November 2026 the generated totals matched the last
hand-kept table (622 decisions: 550 open, 432 of them by M0 and 118 later; 71 closed in draft; 1 retired). The list
is long, so run `seam-status` and then read only the seams you need.

### SEAM-01 WS: Rust workspace and crate boundaries

Source: [SEAM-01 §12](SEAM-01-workspace-crates.md#12-open-decisions). Skill: `nv-stx-seam-workspace-crates`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-WS-01 | Exact Rust toolchain pin (the architecture leaves precise Rust SDK/ABI and OS dependency versions to M0, MKT §17 L776; MVP §23 L1690) | Closed (1 Nov 2026, WP-M0-02): (b), Rust 1.98.1 (released 2026-09-03), pinned in `rust-toolchain.toml` and `plugins/` | M0 freeze | closed |
| OD-WS-02 | CPU feature baseline and glibc floor for BF3 and BF4 | (a) until the BF4 SKU is selected and measured; keep GLIBC ≤ 2.35 unless the qualified BF4 OS … BF3 half measured (WP-M0-05 task 1): closure with (a) proposed; BF4 half `NOT_AVAILABLE` (D8) | M0 (BF4 SKU selection) | interim (M0 freeze, 6 November 2026) |
| OD-WS-03 | Kernel versus object engine split; should the kernel get its own seam | Closed (1 Nov 2026, WP-M0-02): (a), no separate seam; kernel L3 and object-io L4 are separate crates | M0 | closed |
| OD-WS-04 | Provider artifact form, given the requirement that unselected transform packages be "physically absent" (MVP §18 L1342). Tension: option (a) builds … | Mandatory DEV-0 slice (CP-013/014/015/018/019/021) static; optional CP-009..CP-012 as (b), as … | M0 (SEAM-16 measurement) | interim (M0 freeze, 6 November 2026) |
| OD-WS-05 | Where first-party plugins live | (a): same shape as an independent author's workspace, no feature unification with internal crates | DEV-2 | open |
| OD-WS-06 | May `nv-stx-plugin-sdk` depend on internal crates (`nv-stx-types`, `nv-stx-errors`) | Closed (1 Nov 2026, WP-M0-02): (a); the SDK depends only on `-rt`/`-macros`, enforced by `check-layers` | M0 | closed |
| OD-WS-07 | Panic strategy | Closed (1 Nov 2026, WP-M0-02): (a); `nv-stx-runtime` panic policy implemented, CT-WS-22 passing | M0 | closed |
| OD-WS-08 | Crate homes for SEAM-24/25/26 contracts | Closed (1 Nov 2026, WP-M0-02): §3.1 names `nv-stx-backup`, `nv-stx-billing`, `nv-stx-platform` | M0 | closed |
| OD-WS-09 | Production platform of `nv-stx-console` and `nv-stx-verifier` | Closed (1 Nov 2026, WP-M0-02, SEAM-01 0.11): console x86_64 Linux on `mgmt-host` by operator decision D29 (4), against the default; verifier aarch64 at the default; PDK workstation targets … | M0 (SEAM-19, SEAM-23) | closed in draft |
| OD-WS-10 | Evidence storage, given "keep raw benchmark inputs, software versions and results in the repository" (MVP §18 L1366) | Closed in draft (1 Nov 2026, WP-M0-03, SEAM-01 0.7): (c), files over 1 MiB under `evidence/**/lfs/` in Git LFS, enforced by `evidence validate` (INV-WS-39) | DEV-0 | closed in draft |
| OD-WS-11 | Async runtime | Closed (1 Nov 2026, WP-M0-02): (b); L0-L1 runtime-agnostic (enforced by `check-layers`, CT-WS-24) | M0 | closed |
| OD-WS-12 | Code generation mechanism | Closed (1 Nov 2026, WP-M0-02): (a); `cargo xtask codegen [--check]` (CT-WS-13) | M0 | closed |
| OD-WS-13 | Release `overflow-checks`, frame pointers, `codegen-units = 1` | Keep all three unless the M0 measurement shows a cost the performance owners reject | M0 | interim (M0 freeze, 6 November 2026) |
| OD-WS-14 | Keep `nv-stx-runtime` as a separate crate | Closed (1 Nov 2026, WP-M0-02): (a); `crates/nv-stx-runtime` L4, SEAM-19 | M0 (SEAM-19) | closed |
| OD-WS-15 | Ban `ring` (and `openssl`) in release graphs | Closed: operator ruling, 1 Nov 2026: `ring` only as a transitive dependency of third-party crates (`deny.toml` wrappers), never named by first-party code; aws-lc-rs the only crypto API; openssl/native-tls banned; INV-WS-11 amended | M0 (with the MVP §6 L395 client pin) | closed |
| OD-WS-16 | Release builder | Closed (1 Nov 2026, WP-M0-02): (b), native preferred for production; both builders gave the same declared aarch64 payload (CT-WS-29) | M0 | closed |
| OD-WS-17 | Harness failure versus NO DATA. MVP §18 L1289 classes an unavailable test driver or missing fixture as NO DATA; PDE §6 L133 lists … | Closed in draft (1 Nov 2026, WP-M0-03, SEAM-01 0.12): (a), five classes; `HarnessFailure` and `NoData` reported separately with NO DATA weight (SEAM-17 0.5 §3.18.5 corrected to match) | M0 (with SEAM-17 `D/runs`) | closed in draft |
| OD-WS-18 | Build model of `nv-stx-nvidia-sys` (raised by SEAM-10 OD-FFI-18) | (a), adopted in this revision: lb/storage start for raw storage with no NVIDIA library present (PDE … | M0 ABI freeze (with SEAM-10) | interim (M0 freeze, 6 November 2026) |
| OD-WS-19 | Pre-authentication budget types and an `nv-stx-net` → `nv-stx-admission` edge. SEAM-21 §3.16 homes `PreAuthBudgets`/`SourceKey` in … | (a): it matches SEAM-11, SEAM-12 §3.19 and SEAM-21 OD-ADM-12 (a) as written and adds no edge … | M0 with SEAM-11, SEAM-12, SEAM-21 | interim (M0 freeze, 6 November 2026) |
| OD-WS-20 | Home of `ResourceOwnerRef` and `ClockQualityObservation` (SEAM-26 OD-NVP-19 and OD-NVP-14; SEAM-06 §3.15.4 sketches the observation inside … | (b), recorded as the WS default in §3.3: shared types in `nv-stx-types`, only platform → auth; SEAM-26 OD-NVP-14 and OD-NVP-19 carry the same default | M0 with SEAM-02, SEAM-06, SEAM-14 … | interim (M0 freeze, 6 November 2026) |
| OD-WS-21 | When must a `ct` run plan bind every artifact to a build record, and what records a third-party artifact (TiKV/PD, HAProxy, vendor binaries) with no `xtask dist` run? | (a) a sibling upstream-artifact record per SEAM-19 OD-DEP-30, required for `ct` plans once it exists; until then the interim provenance block stays valid for both purposes (INV-WS-49) | M0, before the first CT evidence counted for Gate B | interim (M0 freeze, 6 November 2026) |

### SEAM-02 DM: Domain identities and core data model

Source: [SEAM-02 §12](SEAM-02-domain-model.md#12-open-decisions). Skill: `nv-stx-seam-domain-model`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-DM-01 | Width and structure of entity IDs | (a): guaranteed non-recycling through insert-if-absent, no ordering leak (the catalog must not … | M0 freeze, after MD key-size measurement | interim (M0 freeze, 6 November 2026) |
| OD-DM-02 | Public `versionId` form | (a): one point lookup, no extra index; safe because resolution is scoped to the exact key and … | M0 (with SEAM-07, SEAM-03) | interim (M0 freeze, 6 November 2026) |
| OD-DM-03 | Meaning of `profile_id` in the authenticated control context (CONF §1.2 L48) | Carry both: `profile_id` = instance (`NamespaceProfileId`), `base_profile` = registry ref; the … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-DM-04 | Rack identity: `(site, rack)` names (MVP §11 L791) versus stable rack IDs with names as display aliases (MVP §16 L1111) | (b): `RackKey` stays the uniqueness/identity key for placement policy; `RackId` is allocated per … | M0 (SEAM-11) | interim (M0 freeze, 6 November 2026) |
| OD-DM-05 | MVP §11 "instance ID" versus ADMIN `node_id` | (c), paired with SEAM-11 OD-TOP-24 (c): one `NodeId` and `NodeLabel` per card plus a per-role `InstanceId` (0x002B) minted once, never derived; `InstanceRef` is the fenced identity | M0 (SEAM-11, SEAM-13, SEAM-08), with OD-TOP-24 | closed in draft |
| OD-DM-06 | Security domain for `none` buckets | (a) by default, with namespace policy able to assign per-bucket domains; dedup reuse also needs a … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-DM-07 | Byte validity of object keys | (a): S3 keys are UTF-8 on the wire and the lossless JSON key encoding needs it; SEAM-07 may … | M0 (SEAM-07) | interim (M0 freeze, 6 November 2026) |
| OD-DM-08 | Custody and algorithm for scoped-token sealing keys | (d): sealing keys from SEAM-13 §3.19 `ServiceSecretRing`s per token kind; SEAM-06 lock tokens are kind 3 on the namespace `lock-token` ring; console-scoped and pre-ring node custody split out as SEAM-13 OD-ID-25 | M0 (SEAM-13, SEAM-03, SEAM-06, SEAM-23) | closed in draft |
| OD-DM-09 | Undelete: restore of a namespace in `Deleting` | (a) in M1; recovering deleted data uses a new namespace through authorized import (MVP §6 L466 … | M1 | open |
| OD-DM-10 | Third-party codec/suite codes | (a): admission checks that a provider's declared codes are registered; dynamic allocation would … | M0 (SEAM-16) | interim (M0 freeze, 6 November 2026) |
| OD-DM-11 | Ownership of profile identifiers | (a) for identifiers, versions and the admission rule; semantics stay with consuming seams | M0 | interim (M0 freeze, 6 November 2026) |
| OD-DM-12 | Canonical display order of namespace names | (a) to match the architecture's examples and host-label order; display only | M0 (SEAM-17, SEAM-12) | interim (M0 freeze, 6 November 2026) |
| OD-DM-13 | Which trusted-infrastructure profile changes are downgrade-class, and whether they are allowed at all | (a) for M1 because qualifying new hardware (widening `admitted_hardware`) is routine, but security … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-DM-14 | Bucket name syntax | (a), with dotted names served path-style where wildcard TLS cannot cover them | M0 (SEAM-07) | interim (M0 freeze, 6 November 2026) |
| OD-DM-15 | How newest-first version listing uses `VersionSeq` | (a); DM only requires that newest-first listing is one range read and exact-generation lookup is … | M0 (SEAM-03) | interim (M0 freeze, 6 November 2026) |
| OD-DM-16 | What "same encryption profile" means for reuse when DM issues one `BucketEncryptionProfileId` per bucket | (a): it satisfies both MVP §7 L528 (reuse inside the namespace when the security domain allows) and … | M0 (SEAM-04, SEAM-05, SEAM-15) | interim (M0 freeze, 6 November 2026) |
| OD-DM-17 | Cross-seam alignment with SEAM-01 (and SEAM-20, SEAM-03) on crate edges, mint features and SDK re-export | Closed (1 November 2026, WP-M0-07): crate edge (a) (SEAM-20 OD-ERR-01 (a)); minting (c): per-kind allowlist matching the SEAM-02 issuer column (kernel all kinds; verifier 0x0019, 0x00E0-0x00E7; console 0x0016, 0x0017, 0x001D, 0x00C0-0x00CF, 0x00E8; agent 0x0010 since SEAM-02 0.19, and 0x000F, 0x0018, 0x001B, 0x00D0 since SEAM-02 0.30), enforced by SEAM-01 `[mint]`/`[mint.kinds]` and `check-layers`; SDK part per OD-WS-06 (a) | M0 (SEAM-01, SEAM-03, SEAM-20) | closed in draft |
| OD-DM-18 | Identity of the "production accelerated profile" that forbids silent TCP fallback for inter-DPU bulk transfer (MVP §4 L296) | (c) `transfer-production-accelerated`, so each profile's properties are reported separately and … | M0 (SEAM-09) | interim (M0 freeze, 6 November 2026) |
| OD-DM-19 | Who owns AAD byte layouts, and whether the trust class is an explicit AAD field | Closed: (a) (cross-seam audit, 31 Oct 2026). Kinds 1-2 are retired in §3.16 and replaced by content … | Closed | closed in draft |
| OD-DM-20 | ID-kind requests from neighbour seams, and prefix/name collisions between them | (a), recorded in §3.2: TEL 0x00A0, ADM 0x00B0, CON 0x00C0, AUZ 0x00D0, ID 0x00E0, NET 0x00F0 ranges; TOP 0x0028-0x002B; MD 0x002C; `ug` 0x001C and `mb` 0x00F1 retired | M0 (SEAM-03, SEAM-04, SEAM-05, SEAM-06 … | closed in draft |
| OD-DM-21 | How a namespace `Suspended` with `suspension_reason = dr_fenced` (§3.15) leaves that state | (a): only through `delete`, never `reactivate`, restore promotion or an in-place clear (two authorities, MVP §7 L572); fail-back (b) is designed with SEAM-24/SEAM-06 … | M2 (with SEAM-24, SEAM-06) | open |

### SEAM-03 MD: Metadata database (TiKV/PD) and MetadataAuthority

Source: [SEAM-03 §12](SEAM-03-metadata-store.md#12-open-decisions). Skill: `nv-stx-seam-metadata-store`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-MD-01 | MVP §4 and COV API-C06/C1 say `MetadataAuthority`; MVP §20 and COV API-B07 say `MetadataBackend`/`ScopedCatalog`. Which names? | (a) | M0 freeze (C1 handoff) | interim (M0 freeze, 6 November 2026) |
| OD-MD-02 | Which TiKV client implementation? The upstream Rust client warns it is not production-ready (MVP §6 L395) | (a), with the M0 support/maintenance record; no extra daemon | M0 | interim (M0 freeze, 6 November 2026) |
| OD-MD-03 | Value body encoding | protobuf, aligned with SEAM-08 | M0 | interim (M0 freeze, 6 November 2026) |
| OD-MD-04 | Internal generation identity shape (SEAM-02) | Closed (31 Oct 2026) per SEAM-02 OD-DM-02 and OD-DM-15 (a): the version key ends in the 16-byte … | M0 with SEAM-02 | closed in draft |
| OD-MD-05 | Public S3 versionId mapping | Closed (31 Oct 2026) per SEAM-02 OD-DM-02 and OD-DM-15 (a): `PublicVersionId` is SEAM-02's (`1` + … | M0 with SEAM-07 | closed in draft |
| OD-MD-06 | Outbox commit order | Counter in M1; evaluate commit-timestamp facility in M0 only if it needs no TiDB/TiCDC daemon | M0 | interim (M0 freeze, 6 November 2026) |
| OD-MD-07 | Write-skew guard mechanism for the SEAM-14 §3.12 guard keys (SEAM-14 OD-AUZ-06 defers the mechanism and K to this OD) | Stripes, S = K = 16 for the SEAM-14 §3.12 guard keys; one `BucketPolicy` generation stored as S stripes; `Folder`/`Credential` guards single records; benchmark S in M1 | M1 benchmark | open |
| OD-MD-08 | TiKV API/keyspace mode (whether and how the pinned client/server keyspace facility is used; qualify in M0) | (a) or (b) per pinned client support: (d) adds per-namespace keyspace lifecycle work (any … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-MD-09 | How the CP-023 provider process (outside the nv-stx-agent host failure boundary, CPD §1 L45) and the agent's metadata-backed routes reach CP-019 | (a); keeps TiKV credentials in one service class and the host bootable without TiKV; the broker protocol is SEAM-03's, on SEAM-12 `storage.broker.local` (0x0026, OD-NET-23), never `nvrpc/1` (SEAM-08 OD-RPC-18 (b)) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-MD-10 | Explicit read-lease policy during quorum loss (MVP §6 L500) | None in M1 (fail closed) | M2 | open |
| OD-MD-11 | More than one TiKV/PD deployment per cluster | One in M1; `md_deployment_id` is SEAM-02 `MetadataDeploymentId` (0x002C) | M3 | open |
| OD-MD-12 | How nv-stx-lb gets SigV4 verification material (SEAM-14 OD-AUZ-01) | (a): adapter `LookupCredential` (SEAM-08 C2 method 4; plain `date`/`region`) returns a `CredentialAnswer` (the SEAM-07 `SigningKeyGrant` fields, mapped into the grant in nv-stx-lb) from the SEAM-14 `CredentialAuthority` (OD-AUZ-01 (d)); bounded generation-checked LB cache | M0 with SEAM-14, SEAM-07, SEAM-08 | interim (M0 freeze, 6 November 2026) |
| OD-MD-13 | Restore staging representation | `0x31` (ownership retained per MVP §6 L466) | M1 with SEAM-24 (initial backup/restore … | open |
| OD-MD-14 | Where nv-stx-verifier keeps its state | Own store (avoids circular dependency on TiKV admission); MD stores references only | M0 with SEAM-13 | interim (M0 freeze, 6 November 2026) |
| OD-MD-15 | Rich-metadata page size and protected-blob threshold | 64 KiB pages; larger via SEAM-04 protected records | M1 | open |
| OD-MD-16 | Lease clock | PD TSO physical part with conservative margins; qualify in M0 | M0 | interim (M0 freeze, 6 November 2026) |
| OD-MD-17 | Value CRC32C on top of TiKV checksums | Keep (catches broker serialization and memory faults cheaply) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-MD-18 | Continuation-token key custody | Service credential root (raw profile must not need KMS): the per-namespace key is HKDF-derived from … | M0 with SEAM-13 | interim (M0 freeze, 6 November 2026) |
| OD-MD-19 | No seam explicitly owns the `POST /v1/search` query/keyset-paging/explain contract or the FP-01..FP-04 provider families (ADMIN §9.2 L279; §9.6 … | (a), as written in §1 and §3.11; revisit (b) when FF-004/FF-012 start | M0 freeze, with SEAM-16 and SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-MD-20 | MVP §6 L477 still keys the "Chunk directory" by `(security-domain, strong-content-digest, encoding-version)`, while MVP §23 L1764 recommends a … | Closed: operator decision, 31 October 2026 (D15): (a); MVP §6 L477 now splits the record directory (keyed by record ID) from the optional CP-009 fingerprint index, so the §6 table no longer blocks the CP-019 schema freeze | M0 freeze; closed 31 October 2026 (D15) | closed in draft |
| OD-MD-21 | fsp01 development: TiKV/PD data on the root ext4 filesystem of the 128 GB boot NVMe, or a dedicated partition/filesystem on it (the eMMC is unused … | Closed: operator decision, 31 October 2026 (D24), superseding D5 for development data: (c) TiKV/PD state on the 1 TB NVMe `/mnt/kingston1tb` beside the XFS pool, with the free-space floor alarm; development storage evidence only; the boot SSD holds only OS, software, config, host journal and the dev KMS state (D28 (a)) | M0; closed 31 October 2026 (D5), outcome replaced by D24 | closed in draft |
| OD-MD-22 | Write-only meter checkpoint on the nv-stx-lb adapter (SEAM-25 OD-BIL-02) | (a); read-only is [PROPOSED], MVP §12 L880 forbids only raw credentials and arbitrary queries | M0 with SEAM-25, SEAM-08 | interim (M0 freeze, 6 November 2026) |
| OD-MD-23 | How nv-stx-lb reads the guard values and bucket context its CP-018 evaluation needs (SEAM-14 §3.8 `PolicyState`) | (a): `ReadPolicyState`, a fixed-shape point read for nv-stx-lb, keeping "no arbitrary query interface" (MVP §12 L880); carried as SEAM-08 C2 method 8 | M0 with SEAM-14, SEAM-08 | interim (M0 freeze, 6 November 2026) |
| OD-MD-24 | How a namespace-scope publication guards SEAM-14's cross-domain guard kinds `Principal`, `Tenant` and `System` | (a): namespace-domain mirror rows in PolicyStripe `0x05` kinds `0x03`-`0x05`; (b) contradicts [ARCH] MVP §6 L498; decided with SEAM-14 §3.12 | M0 with SEAM-14 | interim (M0 freeze, 6 November 2026) |
| OD-MD-25 | How `nv-stx-metadata` names SEAM-14 `PolicyGuardKey`/`PolicyGuardSet` (§3.8 guard, §3.16 `ReadPolicyState`) without an unlisted metadata → auth edge | Closed (1 Nov 2026, WP-M0-18, SEAM-03 0.4): (a); SEAM-02 0.7 §3.13b declares both in `nv-stx-types` (DM-CBE); SEAM-14 0.4 keeps the semantics and `nv-stx-auth::guard` re-exports them | M0 with SEAM-14, SEAM-02, SEAM-01 | closed in draft |
| OD-MD-26 | Per-bucket version and delete-marker count for CP-023 metering baselines (paired with SEAM-25 OD-BIL-23) | (a): `count_bucket_versions` under `MeteringReconcile`, a whole-bucket `0x19` count by kind at the lease timestamp, counts only, never keys; closes as (b) if OD-BIL-23 does | M0 (with SEAM-25, SEAM-21); count duration measured in M1 | interim (M0 freeze, 6 November 2026) |
| OD-MD-27 | Folder discovery bound of `ReadPolicyState` (SEAM-14 OD-AUZ-28 note 5) | (a): a separate bounded `folder_prefixes` list read at the same timestamp, discovery only, bound from a CP-019 benchmark (proposal 128) | M0 (with SEAM-14) | interim (M0 freeze, 6 November 2026) |
| OD-MD-28 | RecordDirectory reuse pins and retirement in the §3.7a subset | (a): the existing §3.15 protocol, added with the first slice that reuses or reclaims a record | The first CP-009/COPY or CP-017 slice (DEV-3 at the latest) | open |
| OD-MD-29 | Single-node skeleton subset of the LB adapter: inline-page `ResolveRead`, and fixture-only stand-ins for the credential record, the endpoint directory, the service assignments and the ring keys (0.15); for `ReadPolicyState`, the mirror generations and the `0x08` credential generation, with `Folder` keys refused (0.17), `namespace_owner` (0.18), and the `TokenRootRing` port and cluster `authority_id` (0.19); since 0.21 the credential record and its generation are real (`0x08`), and the other stand-ins may also come from the bed-only `bed-config-source` build (§3.16 (e)); since 0.22 `ResolveRead` (§3.16 (f), `Current`, one inline page) and the holder directory stand-in; since 0.28 the bed pool rows (§3.16 (e)) → Pool `0x08` / Node `0x07` (SEAM-04 OD-PF-17) | (a): refuse other plans with `ERR_FEATURE_DISABLED`; each stand-in is sealed to test-doubles (or the bed-only build, 0.21) until its owner's record or API (SEAM-12, SEAM-11, SEAM-13, OD-MD-24 mirrors, SEAM-06 trusted time) | DEV-1 | open |
| OD-MD-30 | How CP-019's LB adapter reads namespace records without a `MetadataScope`, and which stripe answers a `BucketPolicy` guard (0.17) | (a): typed keys under the endpoint's `(tenant, namespace)` after the acceptance rule, one read-only snapshot with the §3.5 owner check; bucket stripe 0, equal to `BucketRecord.bucket_policy_generation` | M0 | interim (M0 freeze, 6 November 2026) |
| OD-MD-31 | Where the S3 credential's sealed secret lives against the backup rules (R17 field 6 vs CT-MD-62 and SEAM-24 §3.7.4; 0.21) | (b), the owner's ruling (lane nv-stx, 4 November 2026): its own namespace family in the same transaction, not backed up; R17 loses field 6; restored `0x08` promoted `REVOKED` with its `0x45` and the secret rows deleted; an `ACTIVE`/`DISABLED` `0x08` without its secret row is malformed; a `0x08` delete deletes its secret row. Interim: nothing backs up or exports `0x08` or its coupled `0x45` | closes with WP-D0-14's writer; M0 at the latest | interim (M0 freeze, 6 November 2026) |
| OD-MD-32 | `ResolveRead`'s answer when the verified context no longer holds at the read timestamp (0.22) | (a): `AUZ_POLICY_CHANGED` (SEAM-14 §3.11), not `AUZ_STALE_GENERATION` | M0 | closed in draft |
| OD-MD-33 | Which stored response headers (`system_metadata`, `checksums`, storage class) `LbReadPlan` carries (0.22) | (a) for DEV-0: the GET renders fields 1-15 only; then sized fields 16+ with SEAM-08 META-1 and SEAM-07 | before the first PUT storing them (DEV-1) | open |
| OD-MD-34 | Storage-side detection of an abandoned PUT attempt's generation reuse (`IO_GENERATION_EXISTS` covers committed versions only) | (a): none; uniqueness rests on the nv-stx-lb CSPRNG mint and the SEAM-14 PUT token; decided only if a requirement appears | A trigger: multi-lb mint, a PUT-token key-compromise model, an audit finding | open |
| OD-MD-35 | How a §3.7b read snapshot fails closed at or below the GC SafePoint before a GC coordinator or SafePoint read exists (0.24) | (a): the SafePoint check lands with the GC coordinator; until then the deadline bound applies (`MAX_SNAPSHOT_HOLD` 300 s, carried by a pinned `ReadTs`, rechecked on every read; `min_mvcc_history` kept above it) | with the GC coordinator; M0 at the latest | interim (M0 freeze, 6 November 2026) |
| OD-MD-36 | Where the eight stand-in fields of `PolicyStateAnswer.namespace_authority` come from until their records have bodies (0.25; only `policy_generation`, NsPolicy stripe 0, is read at the snapshot) | (a): `GuardStandIns::namespace_authority`, sealed fixture and bed source only (product path refuses `MD_VALUE_MALFORMED`); exits to real reads at the guards' snapshot: NamespaceDescriptor `0x30`/`0x01` (profile, trust class; `storage_format_version` field added with its body), NamespaceFence `0x0F` (epoch), ProviderProfile `0x09` (selection; `ServiceRole::Storage` generation), SEAM-18 OD-TEL-05 (read audit); bed storage validation reads the same stand-in through CP-019 | Each field when its record body and WP-D0-14's namespace-create writer land; M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-MD-37 | Does the PolicyStripe value carry `namespace_epoch` (§3.8 says `{namespace_epoch, policy_generation}`; the v1 body has `policy_generation` only)? (0.27) | (a): yes, body v2 with `namespace_epoch` when the first product policy-stripe writer lands, after the SEAM-06 owner confirms the guard must fail across an epoch change; until then the bed seeds write v1 and readers treat v1 as epoch-unbound; (b) drop the field from §3.8 if the SEAM-06 FenceSet alone fences the epoch | When the first product policy-stripe writer lands; M0 freeze | interim (M0 freeze, 6 November 2026) |

### SEAM-04 PF: On-disk XFS layout, record framing and EncodedStore

Source: [SEAM-04 §12](SEAM-04-persistence-format.md#12-open-decisions). Skill: `nv-stx-seam-persistence-format`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-PF-01 | On-disk width of tenant/namespace/security-domain/node/profile IDs, and the ID kind for staging leases | 16 bytes fixed (SEAM-02 `Id128`); staging-lease part closed 31 Oct 2026: SEAM-02 0x0020 `sl` `StagingLeaseId`, imported by nv-stx-format, never aliased | M0 freeze (with SEAM-02/SEAM-03) | interim (M0 freeze, 6 November 2026) |
| OD-PF-02 | Integrity and digest algorithms | CRC32C (Arm CRC instructions; qualify crate on card) + SHA-256 (FIPS-approved) | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-PF-03 | Record alignment and small-object packing | 4096 in v1; measure 4 KiB/64 KiB object amplification in M0; packed small-record kind as a later … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-PF-04 | Segment scope | per (allocation, security domain) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-PF-05 | I/O backend, and whether a bounded worker pool issuing `pwritev`/`preadv` counts as the architecture's "asynchronous XFS I/O" (MVP §5 L377) | worker pool + buffered + `fdatasync` for DEV-0 (asynchronous to callers, bounded depth); `io_uring` … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-PF-06 | Which process runs `mkfs`/mount | agent helper with a fixed, typed argument schema; nv-stx-storage stays unprivileged | M0 (with SEAM-19) | interim (M0 freeze, 6 November 2026) |
| OD-PF-07 | Manifest page codec owner and size bound | Closed 31 October 2026 (cross-seam audit): PF codec, SEAM-03 stores it verbatim, 32 KiB bound … | Closed (confirm at M0 freeze with … | closed in draft |
| OD-PF-08 | Numeric code registry owner | Representation codes (compression, encryption, chunking) are SEAM-02's … | M0 (with SEAM-02) | interim (M0 freeze, 6 November 2026) |
| OD-PF-09 | Retired 31 Oct 2026: merged into OD-PF-20 (development storage on fsp01) | See OD-PF-20 | Retired | retired |
| OD-PF-10 | Reflink on pools | provision with reflink disabled; allow adoption with code ban + CT-PF-17, recorded in `clone_policy` | M0 | interim (M0 freeze, 6 November 2026) |
| OD-PF-11 | PROFILE_CONTEXT on every record | every record (40 B value, 48 B with the TLV header) so each record is self-describing for restore … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-PF-12 | Offline break-glass segment inspection | API-only in M1; offline metadata-only mode decided at M1 review, audited locally | M1 | open |
| OD-PF-13 | Store keyed fingerprint in record | optional non-critical TLV written only when CP-009 is selected | DEV-3 | open |
| OD-PF-14 | EC scheme codes and matrix identification | register after qualification of DOCA erasure coding on BF3/BF4; no default scheme in v1 | M2 entry | open |
| OD-PF-15 | Group commit window and batch size | 2 ms / 8 MiB, tuned from M0 measurements | M0 | interim (M0 freeze, 6 November 2026) |
| OD-PF-16 | Seal policy for small namespaces | seal after 60 s idle or target size; CP-017 merges small sealed segments | DEV-3 | open |
| OD-PF-17 | Authoritative pool lifecycle state | metadata authoritative; `POOL.desc` holds identity only; local observed `failed`/`read-only` … | M0 (with SEAM-03/11) | interim (M0 freeze, 6 November 2026) |
| OD-PF-18 | Same-profile DEK rewrap on disk. The architecture puts the envelope in the record (MVP §5 L375), keeps records immutable (MVP §5 L373) and allows … | (b): rewrap writes only the superseding envelope; readers take the newest envelope whose key … | M1 (with SEAM-03, SEAM-15) | open |
| OD-PF-19 | Record directory key versus the architecture's chunk-directory key. MVP §6 L477 keys the chunk directory by … | Closed: operator decision, 31 October 2026 (D15): (a); MVP §6 L477 now reads "Record directory and optional fingerprint index", so §3.13/§3.14 and locators stand; SEAM-03 owns the key bytes (OD-MD-20) | M0 (before the CP-019 schema freeze, with SEAM-03); closed 31 October 2026 (D15) | closed in draft |
| OD-PF-20 | Does fsp01's `/mnt/kingston1tb` (host NVMe exported over NVMe-oF/RDMA) satisfy PDE's "real storage accessible to the DPU" and "DPU-accessible … | Closed: operator decisions, 31 October 2026 (D7, D24): (a) for every development stage: every development XFS pool lives on `/mnt/kingston1tb`, labelled `host-exported` / `development-only`, development storage evidence only; no eMMC or boot-NVMe pools; card-owned-disk qualification is M0-M3 release-gate evidence on operator-provided hardware. Single owning OD (absorbs OD-PF-09; SEAM-19 OD-DEP-20 points here) | DEV-0 start (operator and M0 review); closed 31 October 2026 (D5, D7), revised by D24 | closed in draft |
| OD-PF-21 | Dedup "match" for incompressible candidates. MVP §10 L633 requires the candidate's stored representation to match the destination's pinned pipeline … | (a) for v1 (safe, simple, CT-PF-28 unchanged); revisit (b) at DEV-3 with CP-009 dedup-ratio … | DEV-3 (with SEAM-05) | open |
| OD-PF-22 | Where discovery gets a candidate's fs UUID, given nv-stx-storage holds no block-device access … | (c) udev `ID_FS_UUID` (source `udev`, absent when there is no record), plus the authoritative superblock read inside the helper's provision/adopt/MountPool verbs … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-PF-23 | Generic-host attachment (D35): which code marks NVMe on a generic host's own PCIe, and how EBS and other network block devices stay out of pools | Append `host-pcie` = 5, the only pool-eligible generic attachment; EBS and network block devices rejected at discovery by NVMe model string, fail closed | Before the first generic-host pool (D35 item 2) | open |

### SEAM-05 IO: Durable write, read and publication protocol

Source: [SEAM-05 §12](SEAM-05-object-io-protocol.md#12-open-decisions). Skill: `nv-stx-seam-object-io-protocol`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-IO-01 | Where do the guard set and commit-check live? | (a): matches "kernel owns publication guards" (MVP §1 L12) while keeping orchestration out of the … | M0 crate freeze (SEAM-01) | interim (M0 freeze, 6 November 2026) |
| OD-IO-02 | Is `CommitId` separate from `InternalGenerationId`, and are both allocated at W1? | (a): reconciliation needs an identity before commit, and ordering by `VersionSeq` removes the need … | M0 with SEAM-02 | interim (M0 freeze, 6 November 2026) |
| OD-IO-03 | Where are `Reserved`/`DataDurable` persisted, and may small objects publish the manifest inline? | Closed (cross-seam audit, 31 Oct 2026): (a). Every write has a SEAM-03 `StagingLease` record … | Confirm at M0 with SEAM-03/SEAM-04 | closed in draft |
| OD-IO-04 | Permit digest algorithm | Closed (7 November 2026, WP-M0-10): SHA-256 over logical bytes, the default; SHA-2 instructions present on the fsp01 BF3, 1.34 GB/s per A78AE core; with SEAM-08 OD-RPC-12 and SEAM-09 OD-TR-03; BF4 NOT_AVAILABLE | M0 with SEAM-08/SEAM-13 | closed |
| OD-IO-05 | Mechanism of the G2 shared conflict guard in TiKV | Pessimistic locks on the head key and the policy-generation keys in `policy_guard_keys` | Selected and prototyped in M0; proven … | interim (M0 freeze, 6 November 2026) |
| OD-IO-06 | When do ACL changes affect in-flight transfers (MVP §13 L989 leaves it open)? Owned by SEAM-14 OD-AUZ-07, which supersedes the earlier 10 s default here | ≤ 5 s and at every manifest-page boundary and credit grant (SEAM-14 OD-AUZ-07; SEAM-09 OD-TR-14); on revocation stop issuing windows and terminate | M0 with SEAM-14 (OD-AUZ-07) and SEAM-09 | interim (M0 freeze, 6 November 2026) |
| OD-IO-07 | Baseline record size without CP-009 | 1 MiB target; maximum = SEAM-04 `max_record_payload` (default 4 MiB, ≤ 16 MiB per pool) | M0 measurement with SEAM-04 | interim (M0 freeze, 6 November 2026) |
| OD-IO-08 | Manifest page bound and inline threshold | ≤ 509 entries (SEAM-04 32 KiB page: 128 B header, 64 B entries, 4 B CRC, within the SEAM-03 32 KiB … | M0 with SEAM-03/SEAM-04 | interim (M0 freeze, 6 November 2026) |
| OD-IO-09 | Copies under the SEAM-11 `local-dev` policy on one card | 1 by default; 2 allowed on distinct pools, always labelled one failure domain | DEV-0 | open |
| OD-IO-10 | DeleteObjects execution | Per-key transactions, parallelism 16 | M1 | open |
| OD-IO-11 | Superseded generation retention in unversioned/suspended buckets | After read pins drain and the reclamation delay | M1 with SEAM-07 | open |
| OD-IO-12 | Descriptor inheritance on COPY (MVP §13 L985 requires documentation) | Inherit from the destination prefix chain; never copy the source descriptor implicitly | M1 with SEAM-14 | open |
| OD-IO-13 | Read-pin persistence (MVP §10 L748 names durable pins among the mechanisms protecting active reads; option (a) must show that the reclamation delay … | Node-local up to 15 min, durable registration beyond | M1 with SEAM-03 | open |
| OD-IO-14 | Commit-conflict retry count (all publications; G1..G13 re-evaluated on each attempt, INV-IO-52) | 3 retries, then `IO_PUBLISH_CONFLICT` | M1 | open |
| OD-IO-15 | Staging lease, heartbeat and abandonment timing given unsynchronised clocks | Lease generations fenced by CAS; durations 300 s / 30 s; time from SEAM-06 | M0 with SEAM-06 | interim (M0 freeze, 6 November 2026) |
| OD-IO-16 | Whole-object `get.inspect` gates | Prior valid receipt by default; full staging only with an explicit binding budget | M2 with SEAM-16 | open |
| OD-IO-17 | Metadata-only COPY when the destination protection policy differs | Reuse only if existing protection satisfies the destination policy; otherwise fresh records | M1 | open |
| OD-IO-18 | Audit capture for publication | Closed (WP-M0-18 task 8, Gate A): outbox event in the commit is the audit source; SEAM-18 decides export | M0 with SEAM-18 | closed in draft |
| OD-IO-19 | Exclusion key outcome: the earlier SEAM-03 draft's `PublicationMarker` had only outcome `Committed` and treated presence as proof of commit | Closed (31 Oct 2026): (a); SEAM-03 §3.6.2 gives `PublicationMarker` the outcome `Committed \| Abandoned` | Confirm at M0 with SEAM-03 | closed in draft |
| OD-IO-20 | HEAD/LIST disclosure of pending/denied (quarantined) versions (MKT §7 L261 requires a specification) | (a): silent omission is prohibited by MKT §7 L261; (b) only as an explicit owner-selected policy | M2 with SEAM-07/SEAM-16 | open |
| OD-IO-21 | Integrity granularity for sub-record range reads | Closed (cross-seam audit, 31 Oct 2026): (b) for raw records, using the SEAM-04 §3.8 per-block … | Confirm at M0 with SEAM-04 | closed in draft |
| OD-IO-22 | Type of the bucket hook-plan generation (`WriteContext.binding_set_generation`, `RequiredReceiptSet.binding_set_generation`, formerly … | Closed (cross-seam audit, 31 Oct 2026): (a), named `BindingSetGeneration` (the name SEAM-03 … | Confirm at M0 with SEAM-02/SEAM-16 | closed in draft |
| OD-IO-23 | Which data is "suitable" for 4+2 EC (MVP §11 L772 names larger immutable chunks or sealed groups) | Sealed segment groups (no further appends) whose data fragments are each at least one record target … | M2 with SEAM-04/SEAM-11 | open |

### SEAM-06 LK: Global writer locks, Object Lock/retention and fencing

Source: [SEAM-06 §12](SEAM-06-locking-fencing.md#12-open-decisions). Skill: `nv-stx-seam-locking-fencing`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-LK-01 | Final writer-lock route and token header names (MVP §7 L564 calls them proposed) | Keep both; ADMIN §9.2 L281 already uses `N/writer-locks` | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-LK-02 | S3 responses for lock conflicts and retention denials | 409 `OperationAborted` + `x-nv-stx-error-code` for lock conflicts; retention denials follow the … | M0 freeze with SEAM-07/SEAM-20 | interim (M0 freeze, 6 November 2026) |
| OD-LK-03 | Meaning of "generation" in the writer-lock record (MVP §6 L475) and "lock generation" in the version record (MVP §6 L474) | Lock record: `record_revision` (CAS); version record: `published_under = WriterFenceRef` | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-LK-04 | Shared-guard mechanism (MVP §6 L498) for lock record, policy generation and namespace fence without a hot key | SEAM-03 guard primitive if the pinned TiKV client qualifies it in M0; otherwise the drain barrier … | M0 (with SEAM-03) | interim (M0 freeze, 6 November 2026) |
| OD-LK-05 | Lock-token key custody | Namespace-scoped SEAM-13 §3.19 ring purpose `lock-token`, delivered only to nv-stx-storage and the … | M0 freeze (with SEAM-13, SEAM-02) | interim (M0 freeze, 6 November 2026) |
| OD-LK-06 | Are retention/legal-hold changes blocked by a writer lock held by another session? | Not blocked: protection must remain applicable while an edit session is open; protection changes … | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-LK-07 | Object Lock writes needing "now" while time is unqualified | Reject with `LK_TIME_UNQUALIFIED`; extensions and holds proceed | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-LK-08 | Host of the trusted-time evaluator, home of the time records and admitted source kinds. MVP §6 L424 limits the shared catalog to ownership, routing … | Closed (WP-M0-18 task 8, Gate A): evaluator in nv-stx-storage and nv-stx-lb; records in SEAM-03 infrastructure `0x0F`, `0x16`-`0x18` (lb reads them via `ReadTimeState`); adapter host `nv-stx-provider@nvi-NN-*`; source kinds `nts` (after M0 qualification) and `development_test_clock` (development only) | M0 | closed in draft |
| OD-LK-09 | Principal equality between management-API acquirer and S3 publisher | Require equal `PrincipalId`; allow lock routes to accept the namespace S3 credential via SigV4 if … | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-LK-10 | Tokens for DeleteObjects | Comma list ≤ 16 tokens in the signed header | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-LK-11 | Expose ownership `transfer` in M1 (MVP §7 L568 names transfer; ADMIN lists no route) | M1 route `.../transfer` | M1 planning | open |
| OD-LK-12 | Mode transitions and config cases outside the MVP §7 table: governance→compliance, removing the default rule, enabling Object Lock on an existing … | Strengthening allowed without bypass; enabling on existing buckets rejected until the matrix … | M0 matrix pin, M2 conformance | interim (M0 freeze, 6 November 2026) |
| OD-LK-13 | Fan-out of system time events to namespace audit streams (MVP §7 L552) | Outbox fan-out to namespaces with lock-enabled buckets, one event per state transition | M0 freeze (with SEAM-18) | interim (M0 freeze, 6 November 2026) |
| OD-LK-14 | Does namespace suspension advance the epoch? | Yes: suspension fences capabilities (MVP §6 L464); owners reconcile after reactivation | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-LK-15 | Heartbeat/orphan defaults and a maximum hold time | 10 s/60 s; no product maximum; policy may add one later | M1 measurement | open |
| OD-LK-16 | Where management lock actions execute | In-process in the management host with identical guard code; the database is the only authority | M0 freeze (with SEAM-17) | interim (M0 freeze, 6 November 2026) |
| OD-LK-17 | Strict retention hardening scope and whether a non-strict profile exists | One product rule set (no API escape ever); `strict` attests OS-level hardening in M2 | M2 | open |
| OD-LK-18 | Retention period bounds | 1 day - 36,500 days default period; explicit dates ≤ 100 years ahead, pending matrix | M0 matrix pin | interim (M0 freeze, 6 November 2026) |
| OD-LK-19 | Tombstone retention and counter floor | 7 days (≥ capability TTL) + namespace floor | M1 | open |
| OD-LK-20 | Identifier widths in the token and digest | Follow SEAM-02; layout version bumps if widths differ from 16 bytes | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-LK-21 | Writer-lock policy modes. MVP §7 L566 defines inherited policy for explicit workflow locking that a child cannot turn off, and says policy never … | Keep `off`/`optional`/`required` with `required` opt-in per scope and visible in the S3 conflict … | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-LK-22 | Evidence that the old authority is fenced before DR promotion (MVP §7 L572; ADMIN §9.4 L318, L320) | The three SEAM-24 §3.15.3 kinds, each recorded by an independent authority with a security-administrator approval that is not the requester; never operator attestation alone (= SEAM-24 OD-BAK-19) | M1 (with SEAM-24, SEAM-13) | open |
| OD-LK-23 | Value of the SEAM-02 §3.14 envelope `scope_generation` for `token_kind` 3. SEAM-02 names `EndpointGeneration` for data tokens, but an endpoint alias … | `NamespaceEpoch` at issue, repeated in the encrypted payload and compared there (§3.8 step 5) … | M0 freeze (with SEAM-02) | interim (M0 freeze, 6 November 2026) |
| OD-LK-24 | May an authenticated clock-quality source (for example authenticated PTP through `ClockQualitySource`) ever count toward qualified time? | (a): not admitted in M1; reconsider only once such a source kind is qualified | M2 (with SEAM-26) | open |
| OD-LK-25 | The lb's `QualifiedNow` source before `TrustedClock` (the lb hosts no `time::Evaluator` yet) | (a) a bed-only system-clock producer (`bed-file-identity`, `dev-<id>` trust domain; SigV4 skew and head-time credential validity only, both refuse-only; host clock sync a hard dependency enforced by the P5-3d-5 launcher; refused at start otherwise with the SEAM-19 §6 name `DEP_CONFIG_INVALID`, not yet registered in SEAM-20), a named exception to §3.15.4 rule 8 | With SEAM-06's `TrustedClock` producer; M0 at the latest | interim (M0 freeze, 6 November 2026) |

### SEAM-07 S3: External S3 protocol surface

Source: [SEAM-07 §12](SEAM-07-s3-api.md#12-open-decisions). Skill: `nv-stx-seam-s3-api`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-S3-01 | Single PUT maximum (MVP §8 L578 says it is a separate protocol limit without a value) | (a) 5 GiB = 5,368,709,120 bytes; `400 EntityTooLarge` above | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-S3-02 | Final names of nv-stx extensions: `x-nv-stx-lock-token`, `x-nv-stx-processing-state`, `x-nv-stx-lock-state`, `x-nv-stx-error-code` (also proposed by … | Keep the proposed names; freeze at M0 with SEAM-06/SEAM-17/SEAM-20 | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-03 | Retryable conflict response for a held writer lock | (a); check SDK retry behaviour in the M0 client matrix and document it | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-04 | HTTP/2 on S3 listeners | (a); add HTTP/2 after per-stream authority, GOAWAY drain and flow-control budgets are qualified | M1 planning | open |
| OD-S3-05 | TLS version floor | (b) per-endpoint configurable, default allowing 1.2 AEAD for SDK compatibility | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-06 | Signing region | (a); `GetBucketLocation`/`x-amz-bucket-region` return it | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-07 | Anonymous (unsigned) requests | Reject in MVP; revisit with FF-022 | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-08 | S3 grant-ACL APIs and canned ACL headers | (a); synthesized views risk misrepresenting CP-018 decisions | M1 planning | open |
| OD-S3-09 | Custody of the per-namespace LIST-token sealing key | (a), aligned with SEAM-03 and SEAM-02 OD-DM-08: nv-stx-lb never needs the key because tokens are … | M0 with SEAM-02/SEAM-03/SEAM-13 | interim (M0 freeze, 6 November 2026) |
| OD-S3-10 | Quota-exceeded wire code | (a) | M0 with SEAM-21 | interim (M0 freeze, 6 November 2026) |
| OD-S3-11 | CompleteMultipartUpload keep-alive (`200` then error body) | Avoid in M1; hold headers until outcome; revisit if long completion gates exceed SDK timeouts | M1 | open |
| OD-S3-12 | Wire behaviour for pending/denied versions | HEAD 200 + `x-nv-stx-processing-state`; GET/COPY/cuObject 403 `InvalidObjectState` | DEV-2 | open |
| OD-S3-13 | Multi-range `Range` headers | Reject with `501 NotImplemented` until the reference client matrix says otherwise | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-14 | Keys containing XML 1.0-forbidden characters in unencoded listings | Accept on PUT; an unencoded listing page that would contain such a key returns … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-15 | Checksum algorithm set and trailer support timing | CRC32, CRC32C, SHA1, SHA256, CRC64NVME plus `STREAMING-UNSIGNED-PAYLOAD-TRAILER` by DEV-1, because … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-16 | Wire result when the audit reserve fills (shared with SEAM-18) | `503 ServiceUnavailable` for audited mutations; permitted reads continue | M0 with SEAM-18 | interim (M0 freeze, 6 November 2026) |
| OD-S3-17 | Clients without SNI (IP-literal access) | Reject; direct-node access uses a registered alias | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-18 | Compatibility manifest ownership and publication point; the architecture requires the manifest (MVP §7 L504) and the TLS group/wire pin in it (MVP … | S3 owns format/versioning; KEY/KMS contribute TLS pins; MGT publishes through discovery; CON … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-19 | Location of S3 machine-readable schemas | `schemas/s3/`; SEAM-01 to confirm | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-20 | CopyObject ETag semantics, CopyObject source size limit, and MD5 cost on BF4 | Pin against the client matrix; 5 GiB CopyObject limit; measure MD5 cycles/byte on BF3 in M0 (BF4 … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-21 | Exact Object Lock error codes and messages | Follow the pinned Cloudian release where it differs, documented as deviations | M0 / M2 | interim (M0 freeze, 6 November 2026) |
| OD-S3-22 | Response to a request whose bucket is unknown in this namespace vs exists without permission | `404` for absent, `403` for present without permission (names are namespace-local, so no … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-23 | Trusted-time unavailability at the S3 listener, and placement of the TrustedTime service on nv-stx-lb per SEAM-06 OD-LK-08 (SigV4 skew and presigned … | Not ready + `503` (`TrustedTime::now()` = `Err(TimeUnavailable)`, kind `freshness_unavailable`) … | M0 with SEAM-06 | interim (M0 freeze, 6 November 2026) |
| OD-S3-24 | cuObject header mapping, signing and lifetime; multi-registration part sequencing (MVP §22 L1593) | Qualify the server side with `libcuobjserver` 2.0 on fsp01 (DOCA 3.5.0098, D26) in M0, then on BF4 … | M0 / M2 | interim (M0 freeze, 6 November 2026) |
| OD-S3-25 | Object tag limits | AWS-compatible | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-26 | Error code for an oversize header block | `400 RequestHeaderSectionTooLarge`; confirm in M0 that the pinned AWS error-code list and client … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-S3-27 | ListObjects v1 / ListObjectVersions when the scan budget is exhausted before any visible entry (markers are client-visible keys) | Continue scanning up to a hard budget of 100,000 examined keys or 2 s (10 x the SEAM-03 per-page … | DEV-3 | open |
| OD-S3-28 | Where an S3 `CreateBucket` (which carries no nv-stx profile field) gets the bucket's immutable creation-time encryption/transform profile; the … | (a), with the default defined and changed only through the management API (SEAM-17/SEAM-02) and … | M0 with SEAM-02/SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-S3-29 | S3 behaviour for cuObject-selecting requests before direct cuObject is qualified (M2) | (a) until the release manifest marks the operation `accelerated: cuObject` qualified; (b) only for … | M0 (record), M2 (qualify) | interim (M0 freeze, 6 November 2026) |
| OD-S3-30 | Continuation-token format ownership and lifetime: SEAM-02 §3.14 defines a shared scoped-token envelope, SEAM-03 §3.10 a continuation payload with 24 … | (a); lifetime per SEAM-03 (24 h) unless the M0 client matrix shows SDK paginators holding tokens … | M0 with SEAM-02/SEAM-03 | interim (M0 freeze, 6 November 2026) |

### SEAM-08 RPC: nv-stx-lb to nv-stx-storage control RPC

Source: [SEAM-08 §12](SEAM-08-lb-storage-rpc.md#12-open-decisions). Skill: `nv-stx-seam-lb-storage-rpc`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-RPC-01 | Wire encoding | (a): one codec for UDS and TLS, explicit required-feature bits compensate for protobuf dropping … | M0 schema freeze | interim (M0 freeze, 6 November 2026) |
| OD-RPC-02 | Granularity of "namespace-private" local IPC (MVP §12 L934) | (b), because listeners and machinery are pooled and active contexts are on demand (MVP §12 L866 … | M0 (local IPC ownership, MVP §23 L1678) | interim (M0 freeze, 6 November 2026) |
| OD-RPC-03 | MVP §9 L611 says "namespace-private load balancer" while §3 L162 and §12 L866 describe a trusted pooled multi-namespace `nv-stx-lb` | Closed: operator decision, 31 October 2026 (D16): (b) pooled nv-stx-lb with namespace-bound contexts, keys, caches and buffers; MVP §9 L611 read as the namespace-bound context (interpretation, MVP text unchanged); same decision as OD-TOP-01 | M0 review; closed 31 October 2026 (D16) | closed in draft |
| OD-RPC-04 | Small-payload inline threshold value (MVP §12 L958) | 0 until M0 measurements show benefit; never above 64 KiB | M0 measurements | interim (M0 freeze, 6 November 2026) |
| OD-RPC-05 | Where the CP-019 metadata adapter endpoint runs (MVP §12 L880; diagram L128-L129) | (a); (c) contradicts "no raw database/PD credential" for the LB, so it is excluded unless the … | M0 with SEAM-03 | interim (M0 freeze, 6 November 2026) |
| OD-RPC-06 | Load report distribution at 64 nodes | (a) up to 64 storage nodes; measure; must not reuse the CP-020 telemetry path (MVP §16 L1163) | M3 scale test | open |
| OD-RPC-07 | Capability issuer | (a), with format owned by SEAM-14 | M0 with SEAM-14 | interim (M0 freeze, 6 November 2026) |
| OD-RPC-08 | Permit authentication form | (b), so reconcile and recovery can prove delivery after session loss; (b) adopted by OD-RPC-17 (31 … | M0 with SEAM-13/05 | open |
| OD-RPC-09 | Capability expiry time base on cards with unreliable clocks | defer to SEAM-14/06 time policy; this seam uses relative budgets only | M0 | interim (M0 freeze, 6 November 2026) |
| OD-RPC-10 | Who mints `CommitId` | Decided (b): the storage kernel allocates the CommitId at W1 when it accepts the Dispatch (SEAM-05 … | Decided 31 October 2026 (cross-seam … | closed in draft |
| OD-RPC-11 | Protection write topology | (a): no forwarding chains, simpler fencing | M0 with SEAM-05/11 | interim (M0 freeze, 6 November 2026) |
| OD-RPC-12 | Permit digest algorithm | Closed (7 November 2026, WP-M0-10): SHA-256 (`digest_alg` 1), the default; SHA-2 instructions present on the fsp01 BF3, 1.34 GB/s per A78AE core, paid once by nv-stx-lb and once by the worker; BF4 NOT_AVAILABLE | M0 | closed |
| OD-RPC-13 | Whether nv-stx-lb/nv-stx-storage expose their own management listeners or are managed only through nv-stx-agent (COV L33 lists only node `/services`) | Decided (a), per SEAM-17 OD-MGT-14 and SEAM-19 OD-DEP-27: no management listeners on lb/storage; drain over the SEAM-19 §3.7 supervisor channel; SEAM-08 only propagates `GOAWAY` | Decided 31 Oct 2026 | closed in draft |
| OD-RPC-14 | Default `route.mode` at M1 before profile evidence, and the tuned thresholds | `round_robin` with eligibility and load filtering; switch per workload profile once MVP §18 L1364 … | M1 (thresholds re-tuned at M3) | open |
| OD-RPC-15 | Does an atomic reserve-on-dispatch (`ReserveInline`) satisfy MVP §12 L896 "reserve bounded execution credits at the chosen worker before dispatch"? | Closed (1.1, 7 November 2026): (b) under bit 12, negotiated and required; reserved and consumed at the credit check, a full table declines before any execution (XO GO with co-owner nv-stx; SEAM-21 review owed) | M0 review with SEAM-21; closed 7 November 2026 | closed in draft |
| OD-RPC-16 | Presigned requests: MVP §12 L874 requires preserving the original query when delegating, but the query carries `X-Amz-Signature`, a bearer-like … | (a), because it is the reading consistent with the ARCH preservation rule; (b) needs … | M0 with SEAM-07/14 | interim (M0 freeze, 6 November 2026) |
| OD-RPC-17 | Ownership of the `FinalValidationPermit` field set and its authentication (SEAM-08, SEAM-09 and SEAM-05 each described a version) | Decided: SEAM-08 owns the FinalValidationPermit message: fields, authentication (OD-RPC-08 option … | Decided 31 October 2026 (cross-seam … | closed in draft |
| OD-RPC-18 | Does `nvrpc/1` carry the CP-019 broker's `InfraCatalog`/`AdminDomain`/metadata-health operations for nv-stx-agent and `nv-stx-provider@cp-023` (SEAM-12 E-22, SEAM-03 OD-MD-09)? | (b): no; nv-stx-agent and CP-023 reach the broker over SEAM-12 `storage.broker.local` (0x0026, OD-NET-23 (a)) with SEAM-03's broker protocol (OD-MD-09); HELLO roles stay {`Lb`, `Storage`}; service 5 `BROKER` stays reserved and unused, is rejected with `METHOD_UNSUPPORTED` and is never reassigned; no nv-stx-agent → `nv-stx-rpc` edge | M0 with SEAM-03, SEAM-01, SEAM-12, SEAM-17, SEAM-19 | interim (M0 freeze, 6 November 2026) |
| OD-RPC-19 | How a C2 `AppendMeterCheckpoint` larger than `max_frame_body` crosses (up to 832 KiB against a 64 KiB default frame) | (a): the LB bounds each checkpoint to the negotiated limit and splits by consecutive `seq`; no protocol change (INV-RPC-28); SEAM-25 still to confirm that a split checkpoint keeps its evidence semantics | M0 with SEAM-25 and SEAM-03 | interim (M0 freeze, 6 November 2026) |
| OD-RPC-20 | What a `STREAM_CREDIT` on stream 0 means (no session-scoped event consumes a credit) | (a): refused as `PROTOCOL_VIOLATION` until a session-scoped credited event is defined; reversible under a later feature bit | M0 | interim (M0 freeze, 6 November 2026) |
| OD-RPC-21 | What the bed peers send as HELLO `schema_bundle_digest` before a shared schema-bundle digest exists (both send 32 zero bytes today) | (a): keep 32 zero bytes until `nv_stx_rpc::hello::schema_bundle_digest()` exists, then both peers send it; a zero digest is never a match or proof of schema equality | M0 | interim (M0 freeze, 6 November 2026) |

### SEAM-09 TR: Payload transport and typed buffers

Source: [SEAM-09 §12](SEAM-09-data-transport.md#12-open-decisions). Skill: `nv-stx-seam-data-transport`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-TR-01 | Where do the `TransferBroker`/`RegisteredBufferLease` traits live? | (a): keeps the kernel free of device types and lets CP-015 depend on `nv-stx-transport` without the … | M0 freeze with SEAM-01 | interim (M0 freeze, 6 November 2026) |
| OD-TR-02 | Relay window size and credits | 1 MiB windows, 8 credits, 16 MiB max; tune from M0 relay measurements | M0 | interim (M0 freeze, 6 November 2026) |
| OD-TR-03 | Permit stream digest algorithm (decided jointly with SEAM-08 OD-RPC-12, which owns the permit) | Closed (7 November 2026, WP-M0-10, jointly with SEAM-08 OD-RPC-12): SHA-256 over decoded logical bytes in offset order, the default; the per-window CRC-32C stays a transport check under SEAM-04 OD-PF-02's open card run | M0 with SEAM-08 | closed |
| OD-TR-04 | Local IPC payload channel and loans; meaning of "namespace-private" (MVP §12 L934) when one SEAM-08 local session carries several namespaces (SEAM-08 … | SEQPACKET control (SEAM-08) + 1..=K STREAM payload channels per (session, namespace) (0.8, K default 16), each one namespace, so no socket … | M0 (channel), M1 (loans) | interim (M0 freeze, 6 November 2026) |
| OD-TR-05 | Local peer authentication | `SO_PEERCRED` + distinct service uids + bind token from the authenticated control session … | M0 with SEAM-13 | interim (M0 freeze, 6 November 2026) |
| OD-TR-06 | Remote exposure mechanism on BF3/BF4 | Exact-range mechanism the pinned stack enforces; else isolated registration; else brokered staging … | M0 qualification | interim (M0 freeze, 6 November 2026) |
| OD-TR-07 | Production fabric protection | Baseline profiles declare `PlaintextIsolatedFabric` explicitly; production BF4 profile choice after … | M0/M1 | interim (M0 freeze, 6 November 2026) |
| OD-TR-08 | Push vs pull for TL-03/TL-04 | Push by the data holder (sender accounting); pull allowed when the provider requires, accounted at … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-TR-09 | Small-payload inline threshold | 0 (disabled) until M1 measurements show setup cost matters | M1 | open |
| OD-TR-10 | cuObject mapping and the unavoidable supporting-protocol exceptions to the "DOCA, cuStorage, NIXL and RDMA exclusively" requirement (MVP §22 L1593) | Closed: operator decision, 31 October 2026 (D13): (a) cuObject client-facing only, NIXL internal; cuStorage = cuObject; supporting TCP/TLS control protocols allowed; same-DPU IPC and the compatibility relay stay payload exceptions on their own [ARCH] citations; same ruling closes OD-FFI-14 | M0; closed 31 October 2026 (D13) | closed in draft |
| OD-TR-11 | Descriptor expiry clock | Relative TTL: the dev card clock is unreliable and wall clocks are not a fencing primitive | M0 | interim (M0 freeze, 6 November 2026) |
| OD-TR-12 | Where the native accelerator adapter runs (MVP §3 L166 lists an "adapter pool") | In-process, one adapter instance per data-service process: trusted fast providers run inside … | M0 with SEAM-10/19 | interim (M0 freeze, 6 November 2026) |
| OD-TR-13 | kTLS with registered relay windows | Software TLS from the relay window (one counted copy) until kTLS/offload is qualified | M1 | open |
| OD-TR-14 | When ACL/policy/transport-profile changes affect in-flight transfers (MVP §13 L989) | Recheck at every window grant and at least every 5 s; on revocation, or when the stream's actual … | M0 with SEAM-14 | interim (M0 freeze, 6 November 2026) |
| OD-TR-15 | Does M1 include a direct cuObject (TL-05) prototype? MVP §1 L42 says the first MVP proves "the accelerated path on a small BF4 cluster", while §21 … | (a): it satisfies every cited line without claiming an unqualified accelerated client path; any … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-TR-16 | Oversize parts under `accelerated-strict`: MVP §8 L582 retains HTTPS for parts above one client registration, MVP §12 L958 says a profile that … | (a): §8 L582 states the HTTPS path explicitly and preserves the full object-size contract … | M0 with SEAM-07 | interim (M0 freeze, 6 November 2026) |
| OD-TR-17 | Crate placement of wire-carried TR types and broker dependencies under SEAM-01 layering (`nv-stx-rpc` L1 below `nv-stx-transport` L2 … | (a), adopted by SEAM-08 (§3.2, §3.9): TR-carrying wire messages (`WindowGrant`, `StreamEnd`, `PayloadChannelToken`) are in `schemas/rpc/v1/exec.proto`; TR keeps no `schemas/rpc/` files | M0 with SEAM-01 and SEAM-08 | interim (M0 freeze, 6 November 2026) |
| OD-TR-18 | Owner tags across processes. §3.6 mints `owner_tag` per process, but SEAM-10 §3.16 (export envelope `owner_tag` "must equal the importing operation's … | (a): keeps "strictly increasing, never reused" per broker and the per-slot ledger mapping, and … | M0 with SEAM-10, before the ABI v1 … | interim (M0 freeze, 6 November 2026) |
| OD-TR-19 | Where a `compat-only` profile is refused when a qualified, admitted RDMA path exists for TL-01..TL-04 (§3.2; MVP §12 L942) | Closed in draft (2 Nov 2026, SEAM-09 0.5): (a), configuration-time refusal specified in SEAM-17 0.7 §3.20 "Transport profiles" (`check_profile_config` on both edges); the per-request refusal `ProfileBypassesRdma` stays as defence in depth; route code M1 | M0 with SEAM-17 | closed in draft |
| OD-TR-20 | Vendor-neutral RDMA (D35): `TransportKind` 0x02-0x04 and §3.3 step 4 name NVIDIA mechanisms | Closed in draft (2 Nov 2026, SEAM-09 0.4): (a), `RdmaVerbs` 0x08 and `RdmaLibfabric` 0x09 appended; step 4 reports the registered provider's `RdmaKind`; 0x02-0x04 unchanged (CT-TR-52) | Before any non-NVIDIA RDMA plugin (D35 item 4) | closed in draft |
| OD-TR-21 | Kernel-sourced `RecordCheck`: the record verifier's expected values reach `seal_record` through public kernel API, so their provenance is the GET path's duty, not a type guarantee | (b): the kernel builds `RecordCheck` from the directory entry it read under the authenticated manifest, and `into_verified` takes only that sealed value | M1, and before any second caller of `into_verified` | open |

### SEAM-10 FFI: NVIDIA native adapter C ABI

Source: [SEAM-10 §12](SEAM-10-native-ffi.md#12-open-decisions). Skill: `nv-stx-seam-native-ffi`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-FFI-01 | How is the shim linked and loaded? | (a): keeps lb/storage startable without NVIDIA libraries for DEV-0 raw storage and the core package … | M0 ABI freeze | interim (M0 freeze, 6 November 2026) |
| OD-FFI-02 | Handle representation | Generational values (stale-handle detection instead of UB) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-FFI-03 | Completion delivery | Poll only in ABI v1; no Rust callbacks | M0 | interim (M0 freeze, 6 November 2026) |
| OD-FFI-04 | Which DOCA release is pinned? The dev card runs DOCA 3.0.0058; the architecture cites DOCA 3.4/3.5 documentation | Develop on 3.0.0058 now (no BFB change); development pin decided by operator decision, 31 October 2026 (D11) for M0 and the DEV stages; the production release is still chosen with the BF4 BOM (no BF4 yet, D8) … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-FFI-05 | DOCA AES-GCM GA vs alpha discrepancy (MVP §2 L72; §10 L696; NVI §2 L99; CHECK L208) | Advertise DOCA AES-GCM as `present_unqualified`; CP-011 uses a qualified Arm software … | M0 (vendor answer), before M1 … | interim (M0 freeze, 6 November 2026) |
| OD-FFI-06 | Which process links the cuObject server library, and does `nv-stx-lb` need any cuObject call for control/completion? | Worker (`nv-stx-storage`) only; LB forwards the token bytes opaquely and performs HTTP completion. … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-FFI-07 | Shim build system | CMake for the `.so`; `cc` only for the layout probe; pinned `bindgen` output checked in | M0 | interim (M0 freeze, 6 November 2026) |
| OD-FFI-08 | Cross-namespace reuse of an exported window: how is old remote access revoked? | Deregister + reregister (`region_rekey`), cost measured in M0; switch only with vendor-documented … | M0 measurement, M2 qualification | interim (M0 freeze, 6 November 2026) |
| OD-FFI-09 | Scope of the NIXL runtime instance that owns registrations inside the shim (the exact NIXL object and its thread-safety qualify in M0) | One per process with per-window registrations and owner tags; no per-namespace instances (no … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-FFI-10 | Qualified native processing workers: the architecture lets an approved Rust worker "submit compatible native work through separately qualified narrow … | (a) for M1 (API-P05 is M2, COV §5 L135); decide (b) vs (c) at M2 with OD-FFI-20, keeping device … | M2 | open |
| OD-FFI-11 | Should independently loaded C-ABI providers (EXT) adopt this seam's `nvstx_hdr_t`/`required_flags`/status conventions? | Yes: one convention set in `native/include/nvstx_common.h`, included by the shim and the SEAM-16 provider header (§3.20; paired with OD-EXT-07) | M0 (with SEAM-16) | closed in draft |
| OD-FFI-12 | Does `nv-stx-kms` use DOCA AES-GCM/SHA/PKA through the shim? | Not in M1; optional qualified profile later; Arm software crypto remains the qualified default (MVP … | M2 (with SEAM-22) | open |
| OD-FFI-13 | Is device evidence (SPDM) ever collected through the shim? | Not through the shim; ID/NVP own the BMC collection path (MVP §3 L272) | M0 (with SEAM-13) | interim (M0 freeze, 6 November 2026) |
| OD-FFI-14 | Literal "DOCA, cuStorage, NIXL and RDMA exclusively" requirement and supporting-protocol exceptions (MVP §22 L1593; §23 L1682) | Closed: operator decision, 31 October 2026 (D13): (a); cuStorage means cuObject; recorded exceptions (HTTPS/TLS control, TCP to TiKV/PD, Linux XFS I/O, Unix-domain local IPC, Arm CPU codecs/crypto) are supporting protocols; same ruling closes OD-TR-10 | M0; closed 31 October 2026 (D13) | closed in draft |
| OD-FFI-15 | Which LZ4 framing does DOCA decompression accept, and does CP-010's Arm compressor emit it? | Qualify on DOCA 3.0.0058 and the BF4 release; CP-010 emits only the accepted framing; PF records it … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-FFI-16 | Which engines can prove quiescence after `STOP` (`fence_proof`)? | Treat every engine as `none` until vendor documentation or qualified tests justify more; production … | M0 → M2 | interim (M0 freeze, 6 November 2026) |
| OD-FFI-17 | Who owns the `NativeContext` and device contexts? CPD §4 L155 gives CP-015 "selected device contexts" and MVP §10 L617 says CP-015 supplies hardware … | (a): one owner of device contexts per process as the architecture assigns, no per-chunk RPC (CPD §4 … | M0 (with SEAM-09, SEAM-16, SEAM-01) | interim (M0 freeze, 6 November 2026) |
| OD-FFI-18 | An earlier SEAM-01 draft described `nv-stx-nvidia-sys` as compiling the shim behind feature `native` with `links = "nv_stx_shim"`, an … | Decided (a): adopted by SEAM-01 OD-WS-18 (SEAM-01 §3.2 crate table and §3.9 feature rule). (a) … | M0 ABI freeze (with SEAM-01) | closed in draft |
| OD-FFI-19 | Export envelope size: 4096-byte bound and 3968-byte vendor payload (§3.16) versus the actual size of the pinned NIXL release's remote-access … | Measure in M0 against the pinned NIXL release and set the bound before the v1 freeze; never … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-FFI-20 | Isolated active device domains for raw/native RDMA profiles (MKT §12 L612; CPD §1 L63; MVP §6 L430): does ABI v1 need a per-owner domain handle … | (b): M1 uses brokered profiles with exact-range per-window registration in the shared context … | M2 | open |

### SEAM-11 TOP: Membership, inventory, rack topology and placement hints

Source: [SEAM-11 §12](SEAM-11-cluster-topology.md#12-open-decisions). Skill: `nv-stx-seam-cluster-topology`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-TOP-01 | MVP §9 L611 says "namespace-private load balancer" while §1 L34, §3 L162, §12 L822/L866 and CONF L179 describe a pooled multi-namespace `nv-stx-lb` | Closed: operator decision, 31 October 2026 (D16): (b), nv-stx-lb is a pooled service with namespace-bound contexts, caches and buffers; identical to OD-RPC-03; per-namespace instances contradict MVP §5 L361 | Closed (D16; was M0 review with SEAM-08) | closed in draft |
| OD-TOP-02 | Instance identity form | (c), read through OD-TOP-24 option (c): the readable MVP `instance_id` is the per-card `NodeLabel` … | M0 with SEAM-02 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-03 | Stable `RackId`/`SiteId` under `(site, rack)` names | (b), per MVP §16 L1111; `(site, rack)` stays the pool key at the API | M0 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-04 | Topology generation scope | (a) plus per-node `domain_changed_at` (INV-TOP-41) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-05 | Where `PlacementPolicy`/`MaintenancePlanner`/`RequestScorer` traits live | (a): argument types are topology types; SEAM-08 already names `nv_stx_topology::RequestScorer` | M0 with SEAM-01/16 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-06 | Operator inventory import format and route | (a) as §3.7; NVP adapter emits the same document | M0 with SEAM-17/26 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-07 | Who declares a node failed | (b) with conservative T (≥ 60 s) and quorum-committed transition, limited to fencing (MVP §17 … | M1 with SEAM-17 | open |
| OD-TOP-08 | Relationship of node `/v1/health`, `/v1/readiness` and cluster `/v1/system/health` (ADMIN L26, L138) | (b): node routes report host + per-role readiness for that node only; system health aggregates … | M0 with SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-09 | Membership authority before CP-023 exists (DEV-0 single node) | (b) through the real CP-019 slice in DEV-0; node journal never becomes a cluster database (MVP §20 … | DEV-0 | open |
| OD-TOP-10 | Declared limits for ingress instances and KMS members (MVP §3 L82) | placeholder 256 ingress instances, 5 KMS members; replace with M0/M3 measurements | M0 (placeholder), M3 (published) | interim (M0 freeze, 6 November 2026) |
| OD-TOP-11 | Pool high/low-water marks | 80/75% initially, per-media override; replaced by the topology capacity model (MVP §5 L369) | M1 | open |
| OD-TOP-12 | Anti-herding parameters (minimum improvement, EWMA) | (b) 5% and 200 µs; α = 0.3; tune from complete-path measurements (MVP §23 L1684) | M1-M3 | open |
| OD-TOP-13 | Placement-cache global cap on BF4 | 64 MiB BF3 dev; BF4 value from M0 whole-stack fit | M0 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-14 | Power-domain independence evidence form | **Closed (a)** (9 November 2026, WP-D4-01, SEAM-11 owner): `independence_evidence` reference, operator-attested, audited, one per claimed domain; first instance fsp01 (WP-D4-01 note §5, #1742) | M1 | closed |
| OD-TOP-15 | Mapping topology to TiKV/PD placement configuration | qualify in M0 against the pinned TiKV/PD release; this seam only verifies outcomes | M0 with SEAM-03 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-16 | "Development membership/key services" (PDE L64) are undefined | (a): development identities never mix with production membership (MVP §3 L252) | M0 with SEAM-13/22 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-17 | Recording the provisional 99.99% availability target and durability-model inputs (MVP §11 L814), which no seam owns | **Closed (b)** (9 November 2026, WP-D4-01, SEAM-11 owner): a qualification plan outside the seams owned by WP-D4-01; no achieved SLA or durability nines asserted; fsp01 records each input `NOT_AVAILABLE` (#1742) | M1 | closed |
| OD-TOP-18 | Ingress capacity-planning and benchmark method (MVP §12 L832-L836; benchmark profiles from one node to 64 storage nodes, MKT L624) | calculator here (§3.16); benchmark protocol in a qualification plan; CT-TOP-22/48 consume it | M1 | open |
| OD-TOP-19 | KMS placement when fewer than three racks exist | (b) with explicit server-only label (MVP §10 L676 "where those racks exist") | M0 with SEAM-22 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-20 | Network-services node with an operator-accessible BlueField (MVP §19 L1388) | keep `ServerKind::NetworkServicesNode` but refuse admission until its bill of materials is qualified | M3 | open |
| OD-TOP-21 | Default node/rack/site fault policy and rebuild reserve per deployment (MVP §23 L1680: "select the required node/rack/site fault policy and reserve … | (a) for M1 (3-4 node BF4 clusters rarely span 3 racks); the deployment's chosen policy and its … | M1 | open |
| OD-TOP-22 | Per-rack `1+N` counts, cross-rack surviving-capacity budget and the ingress group-membership reconciliation method (MVP §23 L1684); HAProxy version … | (b) pull by `view_generation` with reconcile-on-restart (MVP §12 L856), `N_r = 1` minimum per … | M1 (counts re-qualified M3) | open |
| OD-TOP-23 | Is the rack-local PUT preference active while `route.mode = round_robin`? MVP §12 L906 makes it the PUT default; MVP §18 L1364 gates "locality/load … | (a): L906/L910 state it as the default and give its own override rules; L1364 is read as the … | M1 with SEAM-08 (OD-RPC-14) | open |
| OD-TOP-24 | Identity and role types against SEAM-02 v0.1: SEAM-02 OD-DM-05 reads the MVP `instance_id` as a per-card `NodeLabel` and keys service instances as … | (c): per-role `InstanceId` minted once at role assignment, never derived; SEAM-02 has recorded `st`, `pw`, `dp`, `is` (0x0028-0x002B), `InstanceRef` and the generations; paired with OD-DM-05 | M0 with SEAM-02, SEAM-08, SEAM-13 … | closed in draft |
| OD-TOP-25 | Layering of the per-role readiness record: `NodeInventoryReport.roles_present` and `selection_eligible` (§3.5, §3.9) use SEAM-19 §3.11 … | (a): one owner (SEAM-19); interim path `nv_stx_config::readiness::RoleReadiness`, re-exported by nv-stx-runtime (SEAM-01 §3.4; SEAM-19 OD-DEP-29) | M0 with SEAM-01, SEAM-19 | interim (M0 freeze, 6 November 2026) |
| OD-TOP-26 | Generic node classes and execution domain for `generic-host` nodes (D35) | (a) refined: `DpuClass` stays DPU-only; `host_class: Option<HostClass>` (SEAM-02 §3.7) present exactly on generic, report `dpu` optional and absent on generic, `execution_domain` `HostCpu` (generic only); code in `report.rs` | D35 item 2 | closed in draft |

### SEAM-12 NET: Networks, listeners, ports and endpoints

Source: [SEAM-12 §12](SEAM-12-network-topology.md#12-open-decisions). Skill: `nv-stx-seam-network-topology`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-NET-01 | Who writes and reconciles HAProxy backends: nv-stx-agent, the console, or customer-managed (MVP §12 L856, L860 do not say) | Rendering always in the management authority (`S/ingress-groups/{id}/frontend-config`); delivery … | M0 (with SEAM-17, SEAM-23) | interim (M0 freeze, 6 November 2026) |
| OD-NET-02 | HAProxy check mechanism | (a); (b) only if bounded dynamic weights prove necessary in M1 measurements, on a source-restricted … | M0 (pinned HAProxy) | interim (M0 freeze, 6 November 2026) |
| OD-NET-03 | HAProxy version pin and VIP/failover arrangement (MVP §23 L1684) | Pin one HAProxy LTS release in M0; nv-stx runs no VIP daemon on cards by default; deployment … | M0 pin, M1 arrangement | interim (M0 freeze, 6 November 2026) |
| OD-NET-04 | MVP §9 L611 "namespace-private load balancer" versus pooled nv-stx-lb (MVP §12 L866; §19 L1392) | Closed: operator decision, 31 October 2026 (D16): (a) namespace-scoped contexts inside pooled instances; MVP §9 L611 read as that context (interpretation); same decision as OD-RPC-03 and OD-TOP-01 | Closed (D16; was M0) | closed in draft |
| OD-NET-05 | `/v1/recovery` "explicitly configured recovery HTTPS access" (ADMIN §9.4 L320): same listener or separate | (a), disabled unless configured; the local recovery socket is always present | M0 | closed in draft |
| OD-NET-06 | Default port numbers | As §3.3; M0 checks the BF3 and BF4 platform baselines (DTS, DMS, kubelet, OVS) for conflicts | M0 | interim (M0 freeze, 6 November 2026) |
| OD-NET-07 | Producer-to-publisher fast batch transport | QUIC datagrams remotely, `AF_UNIX` locally; reliable checkpoints over TCP mTLS (with SEAM-18) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-NET-08 | Which process hosts the CP-020 baseline service and `cp020.telemetry.checkpoint` (formerly `agent.telemetry.checkpoint`) | Decided with SEAM-18: (c) `nv-stx-provider@cp-020` in its baseline role on nodes assigned SEAM-11 `DeploymentRole::TelemetryBaseline`; listeners `RoleAssigned(TelemetryBaseline)` | Decided 31 Oct 2026 (with SEAM-18) | closed in draft |
| OD-NET-09 | RDMA connection establishment and metadata exchange for NIXL/UCX and DOCA RDMA | Exchange endpoint data over the authenticated SEAM-08 session if the pinned NIXL/UCX supports it … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-NET-10 | Plane collapse in production; KMS card separation reading | Allow by explicit declaration with firewall expectations on lb/storage cards; never on KMS cards | M0 | interim (M0 freeze, 6 November 2026) |
| OD-NET-11 | Rebinding a retired alias string to another namespace | Only after an explicit audited super-administrator release | M1 | open |
| OD-NET-12 | PROXY protocol v2 by default in production | On for managed frontends (budgets and audit source need it); optional for customer-managed | M1 | open |
| OD-NET-13 | Cluster management endpoint form | DNS name listing the `agent.mgmt.cluster` addresses of management-authority hosts with client … | M1 | open |
| OD-NET-14 | Development card management plane and PDK console address | Probe in DEV-0; use `oob_net0` if reachable, otherwise a declared Management+Frontend collapse on … | DEV-0 | closed in draft |
| OD-NET-15 | Outbound HTTP `CONNECT` proxy for the console channel | Supported when explicitly configured, TLS end to end, never a TLS-intercepting proxy | M1 | open |
| OD-NET-16 | New DM ID kinds for `IngressGroupId` (also SEAM-11 `IngressGroup.group_id`), `FrontendId`, `EgressGrantId`; ingress members are keyed by SEAM-11 … | Closed: NET `0x00F0-0x00FF` as recorded in SEAM-02 §3.2 (`ig` 0x00F0 `IngressGroupId`, `fr` 0x00F2 `FrontendId`); `EgressGrantId` = EXT 0x0049 `xg`; 0x00F1 `mb` retired | Closed 31 Oct 2026 (with SEAM-02) | closed in draft |
| OD-NET-17 | IPv6 | Dual-stack in code and tests from DEV-0; qualification on IPv4 first, IPv6 by M3 | M1 | open |
| OD-NET-18 | TLS 1.2 on management/control listeners | TLS 1.3 only for all non-S3 listeners; S3 per OD-S3-05 | M0 | closed in draft |
| OD-NET-19 | Who dials the BMC Redfish `ComponentIntegrity` interface for BF3 SPDM evidence: the architecture says the evidence "may" be collected that way (CONF … | = SEAM-13 OD-ID-05 (owner), same default: (a) agent-mediated; (b) verifier-direct only where BMC credentials must not reach the card; NET keeps the E-15 initiator and `Platform`-plane grant | M0 (with SEAM-13 OD-ID-05) | interim (M0 freeze, 6 November 2026) |
| OD-NET-20 | How connector workers reach external services: MKT L186 requires default-deny egress, MKT L174 speaks of a connector's "approved egress" and MKT L673 … | (a) for DEV-2 and M1 (single enforcement point, no host firewall change, INV-NET-02); revisit (c) … | M0 (with SEAM-16) | interim (M0 freeze, 6 November 2026) |
| OD-NET-21 | Alignment of local sockets with SEAM-17/SEAM-19: (1) `svc.supervisor` listening side (SEAM-17 §3.21.1: services connect to the agent's socket … | Decided (cross-seam audit, 31 Oct 2026, aligned with the SEAM-17 and SEAM-19 fixes): (1a), the role … | Decided 31 Oct 2026 (with SEAM-17 … | closed in draft |
| OD-NET-22 | How a browser presents the WebTransport session credential to a rack publisher without putting it in the URL (MVP §16 L1157, L1189) | (a), closing the session if no valid credential arrives within 5 s; (b) only if M0 qualification of … | M0 (with SEAM-18) | interim (M0 freeze, 6 November 2026) |
| OD-NET-23 | How nv-stx-agent and `nv-stx-provider@cp-023` reach the CP-019 broker in nv-stx-storage for `InfraCatalog`/`AdminDomain` (E-22) | (a): the local listener 0x0026 `storage.broker.local`, keeping data-path sockets closed to the agent; protocol SEAM-03's per OD-MD-09, not `nvrpc/1` (SEAM-08 OD-RPC-18 (b)) | M0 (with SEAM-03, SEAM-08, SEAM-17, SEAM-19) | interim (M0 freeze, 6 November 2026) |

### SEAM-13 ID: Service identity, mTLS, device attestation and admission

Source: [SEAM-13 §12](SEAM-13-service-identity.md#12-open-decisions). Skill: `nv-stx-seam-service-identity`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-ID-01 | Custody of the cluster identity root | (a) for M1, signing only member certificates, issuing CAs, trust bundles and bootstrap admissions … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-ID-02 | Signature algorithms for MK, service leaves, CAs and decisions | Closed (7 November 2026, WP-M0-10): ECDSA P-256 leaves, P-384 CAs, ES256 decisions for M1, the default; rustls/webpki card ↔ x86_64 shown, TiKV/PD off card only (the CT-ID-24 card half open); ML-DSA for `kms` after M2; Ed25519 not adopted | M0 | closed |
| OD-ID-03 | Verifier state store and HA | (a), three members for HA, at least two on distinct cards in production, one in development; avoids … | M0 with SEAM-22 | interim (M0 freeze, 6 November 2026) |
| OD-ID-04 | Hybrid key exchange on `svc`/`meta` planes. The baseline requires the hybrid group only for `hybrid-kms` (MVP §10 L726); the companion plan requires … | preferred with reporting at M1 (required already on `kms`); required for any confidential-profile … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-ID-05 | Evidence collection path | agent-mediated (MVP §3 L142); verifier-direct only where BMC credentials must not reach the card | M0 (after fsp01 BMC probe) | interim (M0 freeze, 6 November 2026) |
| OD-ID-06 | Endpoint private-key custody across a 1+N pool | both, default per-member CSR keys (key never leaves the member); imported keys for operators whose … | M0 with SEAM-07/SEAM-12 | interim (M0 freeze, 6 November 2026) |
| OD-ID-07 | Verifier placement and naming (the architecture places verifier/admission workers in "trusted shared management services" but names neither the … | BF cards in the shared management pool: with a KMS fleet, co-located on KMS cards (separate uid and … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-ID-08 | Who serves `/v1/system/admission` (COV L221 vs API-B16 COV L48) | cluster scope served by the verifier through management-host forwarding; node scope read-only … | M0 with SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-ID-09 | Enrollment protocol and message shapes (DIST §3 L86) | RFC 8628 pattern with §3.6 fields; exact shapes frozen with CON | M0 with SEAM-23 | closed in draft |
| OD-ID-10 | Bounded unattended enrollment grant (DIST §3 L90) | §3.6 rule 7 | M0 with SEAM-23 | closed in draft |
| OD-ID-11 | Enrollment-claim verbs differ: node create/inspect/cancel (ADMIN §1.3 L62) vs `S/enrollment-claims` inspect/consume/renew (ADMIN §9.3 L295) | = SEAM-17 OD-MGT-03 (a): one node-authority `/v1/system/enrollment-claims` resource with `kind`; `cluster_join` consumed via `/{claim_id}/consume`; no cluster `S/enrollment-claims` | M0 with SEAM-17/SEAM-23 | closed in draft |
| OD-ID-12 | ID kinds (challenges, evidence, reference sets, policies, issued certificates, members, revocations, bundles, grants) and new generation newtypes … | Closed (WP-M0-19 S1): SEAM-02 range `0x00E0-0x00EF` (recorded under SEAM-02 OD-DM-20; `RevocationId` prefix `rx`, since … | M0 with SEAM-02 | closed |
| OD-ID-13 | Lifetimes and refresh defaults | §3.25, then tuned from fsp01 BMC latency and M3 load | M0 (MVP §3 L278) | interim (M0 freeze, 6 November 2026) |
| OD-ID-14 | MK and service-key storage (MVP §15 L1017 requires "qualified local protected storage" for the card identity key) | file-backed baseline, qualified in M0 as the "local protected storage" (permissions, uid … | M0 | closed in draft |
| OD-ID-15 | BF4 evidence schema and fixtures (MVP §3 L272; CONF §3 L110) | obtain BF4 fixtures for the M0 exit evidence (MVP §21 L1570 requires "actual BF3/BF4 … | M0 exit (fixtures); M1 (BF4 production … | interim (M0 freeze, 6 November 2026) |
| OD-ID-16 | TiKV/PD TLS capabilities on the pinned build (name restriction, certificate reload) | Closed in draft (#320 measurement): `meta` listeners 2379/2380/20160 with in-place reload; TiKV status server disabled; `cert-allowed-cn` as defence in depth; CT-ID-24 asserts 20180 absent | M0 | closed in draft |
| OD-ID-17 | Identity issuance in a single-card development domain. Tension: no requester self-approval and a host-installed verifier cannot approve its host (MVP … | (c): violates neither rule, matches SEAM-15 OD-KEY-13 (development trust anchors generated at mode … | DEV-0 | open |
| OD-ID-18 | Service-key persistence across process restart | persisted under §3.12 conditions, so TiKV/PD restarts survive short verifier outages | M0 | interim (M0 freeze, 6 November 2026) |
| OD-ID-19 | One card key or two: MVP §15 L1017 speaks of a "unique identity key", DIST §3 L85 of an "immutable local identity and locally generated management … | (a): `NodeId` is the immutable identity (MVP §3 L256), so a separate long-lived identity key adds a … | M0 with SEAM-23 | closed in draft |
| OD-ID-20 | Is the built-in management host one process with the node agent? MVP §3 L170 names `nv-stx-agent`, MVP §3 L181/L187 a "small resident management … | Closed: operator decision, 31 October 2026 (D16): (a) one process `services/nv-stx-agent` for the node agent and its built-in management host; `MK`, `MTK` and the host journal floors stay in one process and uid (interpretation, MVP text unchanged) | M0 with SEAM-19 | closed in draft |
| OD-ID-21 | Custody of service secret rings (§3.19) given that verifier credentials/state are separate from key custody (MVP §3 L169) | (a) for M1, with ring keys in a store separate from decision/CA keys and audited as service … | M0 with SEAM-02/SEAM-03/SEAM-07 | interim (M0 freeze, 6 November 2026) |
| OD-ID-22 | Single console owner: absolute or default? MVP §3 L242 ("One logical console owner is active at a time") and §15 L1025 read as absolute; ADMIN §1.3 … | Closed: operator decision, 31 October 2026 (D16): (a) a single console owner per card is absolute for M0-M3; no multi-owner mode is specified anywhere, and INV-ID-38 enforces one owner | M0 with SEAM-23 | closed in draft |
| OD-ID-23 | Server certificate of `agent.mgmt.cluster` (SEAM-12 0x0007) behind the shared name `mgmt.{cluster_zone}` | (c): `svc` leaf `agent` with that SAN by default; an operator-installed certificate when configured | M1 with SEAM-12 (OD-NET-13) | open |
| OD-ID-24 | HPKE implementation and recipient key for secret-ring delivery (§3.19); aws-lc-rs 1.18.2 has no HPKE API and the `svc` key is signature-only | (a)+(i): the pinned rustls HPKE module (DHKEM P-256, HKDF-SHA256, AES-256-GCM, base mode) to a dedicated ring-recipient key carried in the CSR; envelope signed by the decision-signing key; CT-ID-53 on the CFRG vector | M0 (WP-M0-10 measured 7 November 2026; WP-M0-19 closes with OD-ID-21) | interim (M0 freeze, 6 November 2026) |
| OD-ID-25 | Sealing-key custody for scoped tokens no §3.19 ring reaches: console-scoped tokens (`authority_scope` 3) and node-scoped tokens on a node with no cluster ring yet (split from SEAM-02 OD-DM-08) | (a) issuer-local rings: nv-stx-console holds its console ring, nv-stx-agent a node ring in its role key store; §3.19 rotation; node ring replaced on every `development_epoch` change | M0 Gate B, with SEAM-17, SEAM-23, SEAM-02 | interim (M0 freeze, 6 November 2026) |
| OD-ID-26 | What evidence, if any, admits a `generic-host` node to production (no NVIDIA identity, no `EvidenceFormat`)? (D35.2) | Closed in draft (0.11; D35.2 decided 2 November 2026): (a)+(b) `Tpm20QuoteV1` (TPM 2.0, NitroTPM as the same format), EC2 IID as provenance only; qualify in M0 | D35.2 (operator) | closed in draft |
| OD-ID-27 | Generic production `MK` custody and the TPM software stack | (a) TPM-resident non-exportable `MK` via a pure-Rust TPM command layer; no native TSS without a SEAM-01 change | M0 (with SEAM-01) | interim (M0 freeze, 6 November 2026) |
| OD-ID-28 | TPM-backed HPKE decap path for the generic-production ring-recipient key | (a) `nv-stx-identity::secrets` beside the rustls path; TPM does the ECDH only; qualified against rustls on the CFRG vector | M0 (with OD-ID-27) | interim (M0 freeze, 6 November 2026) |
| OD-ID-29 | Generic production measurement past boot (IMA) for the nv-stx binaries | (a) not in v1: PCRs cover boot, SEAM-19 signature verification covers the binaries | M1 | open |
| OD-ID-30 | Decision signer-key selection without a COSE `kid` (`nvstx-dcbor-v1` has none) | (a) try the current member keys (at most 16), exactly one must verify, key 16 names that member | M0 | closed in draft |

### SEAM-14 AUZ: Authentication, principals and authorization

Source: [SEAM-14 §12](SEAM-14-authn-authz.md#12-open-decisions). Skill: `nv-stx-seam-authn-authz`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-AUZ-01 | Where SigV4 secrets are unsealed | (d) `CredentialAuthority` in nv-stx-storage beside the CP-019 broker; nv-stx-lb derives only through SEAM-08 C2 method 4 (SEAM-03 OD-MD-12) and implements `SigningKeyProvider` in nv-stx-lb | M0 with SEAM-13, SEAM-07, SEAM-08 … | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-02 | Custody and AEAD for the credential sealing key (management tokens are opaque and need no MAC key, OD-AUZ-14) | (a): identity must work without data KMS (ADMIN §3 L97); align with OD-DM-08; the credential … | M0 with SEAM-13 | closed in draft |
| OD-AUZ-03 | Password hash | Closed (WP-M0-10): (a) default with (b) as a selectable named policy; Argon2id from the pinned `argon2` 0.6.0 (aws-lc-rs has none); measured on the A78AE 7 November 2026 (236.9 ms at the default, 243.2 ms at 2 concurrent), so m/t stay at the default | M0 after A78AE measurement (closed at the default, 0.3; measured 7 November 2026) | closed in draft |
| OD-AUZ-04 | Capability authentication | (a), defined in §3.15.1: TLS exporter on mTLS, X25519 ECDH + HKDF on Unix-domain sockets, keyed by SEAM-08 HELLO `cap_key_id` | M0 with SEAM-08, SEAM-13 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-05 | Expiry time base on cards with unreliable clocks | (b), aligning OD-RPC-09 | M0 with SEAM-06, SEAM-08 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-06 | Guard granularity | Follows SEAM-03 OD-MD-07 (stripes, S = K = 16, benchmark in M1) and OD-MD-24 (a) (namespace mirrors), with the same defaults | M0 with SEAM-03 (S benchmark M1) | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-07 | When ACL changes affect in-flight transfers (MVP §13 L989 leaves this open) | ≤ 5 s and at every credit grant and manifest-page boundary; supersedes the 10 s figure in OD-IO-06 … | M0 with SEAM-05, SEAM-09 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-08 | Bucket policy grammar | (a): avoids implying IAM compatibility (ADMIN §1 L15); S3 `?policy` stays `501` in the MVP. FF-010 … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-09 | Role catalogue, action names and condition grammar (ADMIN §2 L89 does not enumerate them), and how a management `ActionId` is derived from its route | §3.9 as v1; custom roles narrow only; `ActionId` = `mgmt:` + SEAM-17 `OperationName` (console routes `console:`); the `node:` and `recovery:` planes are retired; multi-word segments keep SEAM-17's underscores; every `mgmt:` ID is generated from the SEAM-17 route registry, never hand-written | M0 freeze of the action/resource matrix … | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-10 | Identity/SID source (MVP §23 L1682) | (c): (a) by default, (b) per namespace through admin-approved mappings | M1 planning; confirm with product owner | open |
| OD-AUZ-11 | LIST entry visibility in Windows mode | (b): matches "no unauthorized name disclosure" (MVP §18 L1266); report scan cost separately | M1 | open |
| OD-AUZ-12 | Traverse checking | (a) default, (b) per namespace profile | M2 | open |
| OD-AUZ-13 | M1 reference `AuthenticationProvider` mechanism | (a): real exchange, no external dependency, runs on the card; (b) later for MFA flow tests | M0 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-14 | Token form, spelling and lifetime table (conflict with SEAM-17 §3.10.2) | (b): every use already checks session state (ADMIN §3.1 L118), so a MAC adds no revocation benefit … | M0 with SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-15 | Cluster-scope login transaction storage without sticky sessions | (b) for single-step, (a) for multi-step callbacks | M1 | open |
| OD-AUZ-16 | How a namespace selects Windows ACL mode | (a): an authorization-model change is a migration, never a toggle | M1 with SEAM-02 | open |
| OD-AUZ-17 | Value-schema ownership split with MD for AUZ record families | AUZ owns logical schemas and descriptor/SID-mapping schema; MD owns key bytes and storage (reader … | M0 with SEAM-03 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-18 | Card versus console authority on the shared `/v1/system/` prefix (DIST §6 L147) | Every token is audience-bound (`NodeMgmt`, `ClusterMgmt`, `ConsoleMgmt`, `Recovery`); `Audience::Dev` retired; `Audience::Kms(KeyAuthorityId)` for assertions only; SEAM-17 owns the text forms | M0 with SEAM-02, SEAM-17, SEAM-23 | closed in draft |
| OD-AUZ-19 | Behaviour when a namespace's selected authorization provider (CP-018 or another) is absent but CP-021 is installed | Refuse S3 readiness until that provider is admitted; requests 503, never owner-only (an explicit none is served by owner-only, §3.11.1) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-20 | First login of an unmapped external identity | (a) default; (b) per realm, off by default, never auto-active | M1 | open |
| OD-AUZ-21 | Signing-key grant lifetime for long presigned URLs | as §3.8, with credential guard read per request | M0 with SEAM-07 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-22 | Future confidential owner trust/key policy | reserved constraint and extension field; policy defined by the confidential phase (CONF) | Confidential C0 | open |
| OD-AUZ-23 | Node recovery credential form | (a), provisioned at enablement/enrollment, held offline | M0 with SEAM-17 | closed in draft |
| OD-AUZ-24 | Secret delivery versus idempotent replay of credential creation | (a): honours "returned once" (ADMIN §3 L97) | M0 with SEAM-20 | closed in draft |
| OD-AUZ-25 | ID kind codes, prefixes and the scoped-capability type name | (b); SEAM-02 §3.2 has recorded the range and the prefixes, including `sk` (OD-DM-20), and SEAM-04 … | M0 with SEAM-02, SEAM-04, SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-26 | Whether bucket creation gives the creator a data binding | (c) with default (a) for ordinary namespaces and (b) for Windows-mode namespaces, where the … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-27 | `KmsAdminAssertion` and the KMS administration role names (shared with SEAM-22 OD-KMS-15) | (a): this seam owns it; roles `system.kms-admin` and `node.kms-officer` (node authority, so officers act while TiKV or CP-023 are down); signed with the minter's `svc` leaf (SEAM-13 §3.19.1 `authz-assertion`); signer check ships only with CT-ID-52 | M0 with SEAM-22, SEAM-17, SEAM-13 | closed in draft |
| OD-AUZ-28 | Guarding absence: binding a guard key with no record (SEAM-03 `GuardRead::Absent`) | (b): never bound absent; non-folder kinds exist by construction (mirrors at the current administrative generation, fenced two-step creation); a folder create or delete bumps the nearest explicit ancestor's guard or `BucketPolicy` | M0 with SEAM-03 | interim (M0 freeze, 6 November 2026) |
| OD-AUZ-29 | Ring availability: storage restart while the ring holder is unreachable; (0.27) the outage residual: `derive` step 7's 503 tells an `Active` key from an unknown one before the signature; (0.28) what remains of it: the generation-skew window across storage members | (a) no local persistence, with (c) verifier HA; (b) a TPM-sealed local ring cache is the fallback; operator decides. Residual: (0.28) decided at (r2) for the not-held case: no ring held for the endpoint's scope answers every key 503 before the lookup (step 3a, CP-019 host gate); the skew window: (s1) interim, (s2) recommended: SEAM-13's "deliver before seal" rule | M1 (operator); skew window: nv-stx7 with SEAM-13, before D9-4 or the first external-facing bed | open |
| OD-AUZ-30 | Namespace-scope rights with no authorization provider | Closed: XO ruling D38.1 under operator directive D38. Only the namespace owner (tenant root) may `CreateBucket`; `ListBuckets` filtered to owned buckets; all else denied | M0 (operator) | closed |
| OD-AUZ-31 | Activation-claim secret text form (today 43 bare base64url characters) | (a) a scanner-matchable kind prefix in the `nvx1` family, spelled by SEAM-17 §3.10.2/§3.10.3; code unchanged until then | DEV-0, before the WP-D0-05 S4 remote consume route ships (with SEAM-17) | open |
| OD-AUZ-32 | `node_activation` claim lifetime (SEAM-17 owns the `0x8023` expiry) | Recommended to SEAM-17: (b) a boot-bound lifetime (no expiry would fail MVP §18 L1340's expired-code check); SEAM-14 sets none; an expired claim is refused `AUZ_BOOTSTRAP_CLOSED` | DEV-0, before the WP-D0-05 S4 remote consume route ships (with SEAM-17) | open |
| OD-AUZ-33 | A capability for a LIST or search page (`CapabilityBinding` has no prefix target) | (a) none: LIST pages stay on C2 `PageWindow`; the lb issuer refuses LIST in v1, fail closed | M1, or earlier if a LIST page is dispatched under an EXEC capability (with SEAM-02, SEAM-08) | open |
| OD-AUZ-34 | Telling a marker-creating DELETE from a version DELETE at the issuer (`with_resolved` drops the selector) | Closed in draft (0.20) at (a), with SEAM-02 0.33: the resolved target keeps the selector, and K1 issues `ObjectDelete` only for a `versionId` (`Id`/`Null`), refusing every DELETE without one | DEV-0, before the P5-3d-4 DELETE wiring or SEAM-05's DELETE conditions land (with SEAM-02) | closed in draft |
| OD-AUZ-35 | The `HostMaintenance` claim session's action set | (a) self-service, the `node.read-only` set and the ADMIN §1.1 L46 enrollment packages; everything else denied | DEV-0, before the WP-D0-05 S4 restricted session is wired (with SEAM-17) | open |
| OD-AUZ-36 | The scope of the `HostMaintenance` restriction (§3.19 S4-14; the action set is OD-AUZ-35): the claim session only, or (d) every node-realm `NodeMgmt` session until production admission | (a) the claim session only; a later password login is unrestricted at node scope, bounded by INV-AUZ-34, INV-AUZ-13 and INV-AUZ-47 | DEV-0, with WP-D0-05 S4c-2 | open |
| OD-AUZ-37 | What `AUZ_SECRET_ALREADY_DELIVERED` (409) answers, when a replay answers SEAM-20 §3.16's recorded result | (a) a replay never raises it (the recorded 2xx without the secret, §3.7); the code is reserved, raised nowhere (nv-stx's ruling as SEAM-20 co-owner, 5 November 2026) | DEV-0, before the first secret-bearing create route or the S4 claim-route replay ships (with SEAM-20) | closed in draft |

### SEAM-15 KEY: KeyProvider and nv-stx-kms client

Source: [SEAM-15 §12](SEAM-15-key-provider.md#12-open-decisions). Skill: `nv-stx-seam-key-provider`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-KEY-01 | MVP §10 L732 describes `KeyProvider` with KMS/HSM adapter detail (KMIP, PKCS#11, per-namespace HSM sessions), while MVP §4 L290 and ADMIN §9.4 L316 … | (b), closed in draft (WP-M0-19 S2a): the client never sees HSM sessions, and LB/storage must not link adapter code (MVP §4 L290) | M0 (with SEAM-22) | closed in draft |
| OD-KEY-02 | Wrap construction for `object-record` and `backup-wrap` | (a), closed in draft (WP-M0-19 S2b): `aes256-kwp-ctx-v1` on crypto review #315 under its conditions C1-C6; its §6 items stay open for WP-M0-23 | M0 | closed in draft |
| OD-KEY-03 | Lease timing, revocation classes and documented deadline (MVP §3 L278 leaves values to M0) | §3.11.3 `standard` as default, `strict` selectable per namespace policy; publish the deadline … | M0 qualification | interim (M0 freeze, 6 November 2026) |
| OD-KEY-04 | What are nv-stx-lb's "configured ingress key purposes" (MVP §3 L137)? | (a), closed in draft (WP-M0-19 S2a): empty in v1; any lb purpose is a SEAM-15 change with SEAM-18 … | M0 (with SEAM-18, SEAM-09) | closed in draft |
| OD-KEY-05 | Colocated development transport | (a), closed in draft (WP-M0-19 S2a), interim on evidence (no `nvkms/1` transport code yet): one code path; still run the remote PQ endpoint in interop tests (MVP §10 L682) | M0 | closed in draft |
| OD-KEY-06 | Session granularity and framing: "no cross-namespace session reuse" (MVP §10 L738) versus connection reuse (L682, L730); share the `nvrpc/1` codec? | (a), closed in draft (WP-M0-19 S2a), interim on WP-M0-16 session evidence: a separate `NVKM` codec in `nv-stx-kms-proto` … | M0 | closed in draft |
| OD-KEY-07 | `nv-stx-kms-client` is `forbid(unsafe)` in SEAM-01, but the locked arena needs `mlock`/`madvise` | (b): one reviewed implementation for both sides; SEAM-01 updated in the same change | M0 (with SEAM-01) | interim (M0 freeze, 6 November 2026) |
| OD-KEY-08 | Signature algorithms: M1 classical record signatures and ML-DSA-65 mode/context string | Closed (7 November 2026, WP-M0-10): ECDSA P-384 for M1; ML-DSA-65 pure with the empty context (the pinned `aws-lc-rs` 1.18.2 offers no context string); `0x0002` byte forms and ML-DSA qualification at M2 | M0 (M2 for ML-DSA) | closed |
| OD-KEY-09 | Are RDMA-compatible fabric protection keys (MVP §12 L956) released through the KMS? | (b), closed in draft (WP-M0-19 S2a), interim until a qualified fabric suite requires KMS keying; keep code 0x0008 reserved | M0 (with SEAM-09) | closed in draft |
| OD-KEY-10 | Non-leader member behaviour | (b), closed in draft (WP-M0-19 S2a): simpler fencing, explicit to the client; SEAM-22 may add (a) later behind a feature bit | M0 (with SEAM-22) | closed in draft |
| OD-KEY-11 | Read-side DEK caching in mode 1 | (a) with the small bounds of §3.16; measure; (b) is acceptable if the unwrap cost is negligible on … | M0 measurement | interim (M0 freeze, 6 November 2026) |
| OD-KEY-12 | `manifest-auth` algorithm and trigger | HMAC-SHA-384, required for every encrypted domain (MVP §10 L639 "independently authenticate … | M0 (with SEAM-04) | interim (M0 freeze, 6 November 2026) |
| OD-KEY-13 | "Development membership/key services" are undefined (PDE §3 L64) | (a); production KMS refuses development identities; anchors discarded at mode exit | M0 (with SEAM-13, SEAM-19) | interim (M0 freeze, 6 November 2026) |
| OD-KEY-14 | Sealing construction for `metadata-value` and `audit-seal` (many values per key) | per-process subkey … | M0 (with SEAM-03, SEAM-18) | interim (M0 freeze, 6 November 2026) |
| OD-KEY-15 | Fingerprint secret delivery | (a), closed in draft (WP-M0-19 S2a); (b) would be a per-chunk network call (MVP §10 L641) | M0 | closed in draft |
| OD-KEY-16 | Registering ID kinds `0x0060-0x0064` and struct code `0x1501` (KeyRef v1, SEAM-15 range `0x15xx`) in SEAM-02 | Closed (WP-M0-19 S1): done; the rows are in SEAM-02 (`id-kinds.v1.json`, `struct-codes.v1.json`) | M0 | closed |
| OD-KEY-17 | In-flight operations at revocation | (a), closed in draft (WP-M0-19 S2a); a grace period would weaken the documented deadline | M0 | closed in draft |
| OD-KEY-18 | MVP §10 L633 allows dedup reuse within "the same bucket encryption-profile/domain", while MVP §9 L590 and §18 L1337 forbid envelope/dedup reuse … | Closed 31 October 2026 with (a): SEAM-02 owns `BucketEncryptionProfile` and the reuse rule, and its … | Closed (follows SEAM-02 OD-DM-16, M0) | closed in draft |
| OD-KEY-19 | Which processes host the non-storage key roles, and is nv-stx-agent a `nvkms/1` client? | Decided (a): every working key stays in storage processes; nv-stx-agent is never a `nvkms/1` client (SEAM-13 §3.13, SEAM-22 §3.16, SEAM-12 E-03); `BackupWorker` host stays SEAM-24 OD-BAK-21 | Decided 31 Oct 2026 (with SEAM-12, SEAM-13, SEAM-22; SEAM-24 OD-BAK-21 open) | closed in draft |
| OD-KEY-20 | Error envelope on the KMS wire: SEAM-20 §3 says the KMS protocol carries `ErrorStatus`, and seeds only some `KEY_*`/`KMS_*` codes | (a), closed in draft (WP-M0-19 S2b): `KeyStatus` keeps exhaustive client matching, SEAM-20 stays the single taxonomy (the twelve codes are SEAM-20 0.9 §3.6 rows); wire `DEVELOPMENT_MODE_CONFLICT` uses SEAM-22 `KMS_DEV_MODE_CONFLICT` | M0 (with SEAM-20) | closed in draft |
| OD-KEY-21 | Where KMS administration (member/quorum/sealed state, unseal/recovery, `/v1/system/key-providers`, `N/keys`) is served: COV §2 L46 lists it as … | Closed (a), by SEAM-22 OD-KMS-01 and SEAM-17 OD-MGT-08 (a): `KmsAdmin` reaches nv-stx-kms only through the KMS card's `agent.mgmt` and the SCC; nothing on `kms.client` | Closed (owner SEAM-22 OD-KMS-01, with SEAM-17 OD-MGT-08) | closed in draft |
| OD-KEY-22 | Exact `aws-lc-rs`/`rustls` releases, the hybrid group wire specification and the APIs used for group restriction, negotiated-group readout, KWP and … | Closed (7 November 2026, WP-M0-10): exact `=` pins in the workspace `Cargo.toml`/`Cargo.lock` (`aws-lc-rs` 1.18.2, `rustls` 0.23.46, `rustls-webpki` 0.103.16, `tokio-rustls` 0.26.6), no separate compatibility manifest; `X25519MLKEM768` `0x11EC`, `0x1302`, TLS 1.3 only, qualified on the fsp01 BF3 (glibc 2.39, D26) | M0 | closed |
| OD-KEY-23 | **Security-relevant.** `aws-lc-rs` key state (AES-GCM schedules, HKDF pseudo-random keys, HMAC keys) held in aws-lc's heap, outside the locked arena, against INV-KEY-12 [ARCH] | (a) accept with process-wide protections: core dumps disabled; all memory locked where the memlock budget allows, failing closed otherwise; each tested both ways. Confirmed explicitly in WP-M0-23, never silently | M0 | interim (M0 freeze, 6 November 2026) |
| OD-KEY-24 | `svc` leaf of a KMS client TPM-resident on generic production, or file-backed | (a) TPM-resident on generic production, file-backed in development; TPM signature latency qualified in M0 | M0 (with SEAM-13 OD-ID-27) | interim (M0 freeze, 6 November 2026) |

### SEAM-16 EXT: Extension host, hooks, providers and packages

Source: [SEAM-16 §12](SEAM-16-plugin-extension.md#12-open-decisions). Skill: `nv-stx-seam-plugin-extension`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-EXT-01 | SEAM-05 places `HookGate`/`PublicationApi` in `nv-stx-object-io` with `nv-stx-extension` depending on it; SEAM-01 forbids same-layer L4 edges | (a); update SEAM-05 §3.3 in the same change | M0 freeze with SEAM-01/SEAM-05 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-02 | Home of `EvidenceState`, `ReleaseState`, `PublicationProfile`, `ReceiptRef` needed by MD (L2), IO (L4) and EXT | (a), adopting SEAM-05's six `ReleaseState` values plus the separate per-gate `EvidenceState` of MKT … | M0 with SEAM-02/03/05 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-03 | Provider artifact form (resolves OD-WS-04) given "unselected packages physically absent" (MVP §18 L1342) | Foundation static; CP-009..CP-012 (b) with a generated native shim crate `nv-stx-provider-abi` … | M0 measurement | interim (M0 freeze, 6 November 2026) |
| OD-EXT-04 | How nv-stx-lb runs metadata gates (SEAM-01 linkage omits the extension runtime from lb) | Closed: (a), SEAM-19 owner's and XO pilot rulings of 10 November 2026, built by #1889: lb gate workers `nvstx-lbworker@<uid>` in `nvstx-data-workers-lb.slice`, uid range [1 065 536, 1 069 631]; `put.admit` before the body; storage re-verifies | M0 with SEAM-01/SEAM-08/SEAM-19 | closed |
| OD-EXT-05 | Worker spawn and confinement mechanism | (a), qualified on kernel 6.8 (the D26 pin), for plugin and preview workers alike (paired with SEAM-19 OD-DEP-06 …; proposed replacement drafted in SEAM-16 §12.2 (systemd worker template, pending card evidence) | M0 with SEAM-19 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-06 | Worker RPC encoding | (a), same toolchain as OD-RPC-01; raw `DATA` frames avoid payload re-encoding | M0 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-07 | Provider C ABI conventions | Adopt: `schemas/ffi/ext-provider-abi.v1.h` includes the shared `nvstx_common.h` (in `native/include/`, by name) (paired with OD-FFI-11) | M0 with SEAM-10 | closed in draft |
| OD-EXT-08 | Package container, signature and provenance envelope: DIST fixes the bound fields and one immutable format for unsigned development and signed … | Closed in draft with its owner, SEAM-19 0.4 OD-DEP-07/08: `.nvx` v1 with embedded DSSE and an OCI projection; `artifact_digest` = sha256(JCS(`manifest.json`)); OCI mapping per SEAM-23 OD-CON-26 | M0 with SEAM-19 (owner), SEAM-23 | closed in draft |
| OD-EXT-09 | Evidence state wire name `malicious` for non-scanner rejects | Keep MKT names; add closed enum `reject_kind` = `content-policy` \| `malware` \| `schema` \| … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-10 | Ownership of the secret-reference store and whether scoped tokens may reach workers | (a); `Injected` default, `ScopedTokenToWorker` only for destination-scoped short-lived tokens | M1 with SEAM-03/15/17 | open |
| OD-EXT-11 | Who runs `get.admit` | (a) [ARCH basis MVP §9 L613] | M1 | open |
| OD-EXT-12 | Authenticating receipts between services | (a) | M0 with SEAM-08/SEAM-13 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-13 | Job claiming | (a); revisit if CP-019 contention measured in M1 | M1 | open |
| OD-EXT-14 | Default limits (§3.30) | Measure on BF3 in M0 and BF4 in M1; publish in the compatibility manifest | M0/M1 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-15 | Home of the PCFG engine | Resolved: SEAM-17 owns the engine (OD-MGT-06); this seam carries, lints and runs callbacks (§3.22.1) | Resolved 31 October 2026 (cross-seam … | closed in draft |
| OD-EXT-16 | Remote worker transport and stage | `nvwk/1` over TLS 1.3, no 0-RTT; M2 | M2 | open |
| OD-EXT-17 | Names of HEAD/LIST completion observations | `head.completed`, `list.completed` | M0 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-18 | `PipelineGeneration` vs SEAM-03 `binding_set_generation` | Two values (SEAM-16 0.2, aligned with SEAM-05 OD-IO-22 (a)): `BindingSetGeneration` for the hook plan and release decision, `PipelineGeneration` for transform selection (read only in EXT); plan cache keyed by both | M0 with SEAM-03 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-19 | Where configuration callback preview workers run, including on a host with no data service (owner SEAM-19 OD-DEP-17) | = SEAM-19 OD-DEP-17: the storage extension host, or the CP-023 process with no data service; never the agent; with neither, pending validation | M0 with SEAM-19 (owner, OD-DEP-17) and SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-20 | Effect of receipt expiry on already released versions | Opt-in per binding; default none | M2 | open |
| OD-EXT-21 | `throttle-source` backlog policy | Required-gate bindings only | M1 with SEAM-21 | open |
| OD-EXT-22 | CP-001 HTTPS destination protocol/security profile (CPD §3 L97 says decide in M0) | Egress profile `https-webhook-v1`: TLS 1.3, broker-injected HMAC-SHA256 signature header, no … | M0 with CP-001 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-23 | Licence/entitlement expiry contract (MKT §13 L669 requires an explicit contract) | Binding `Suspended(entitlement)` for new work; required gates follow their failure policy … | M1 | open |
| OD-EXT-24 | Deduplication across mutually distrustful principals inside one namespace creates an existence oracle (CONF §5.2 L202 asks for an assessment; MVP §10 … | (b): baseline keeps (a) semantics, CP-009 accepts a `reduction_domain` narrowing that bucket owners … | M1 with SEAM-04/SEAM-15 | open |
| OD-EXT-25 | CP-011 implementation used for M0 measurements and the first BF3 profile, given that DOCA AES-GCM status is inconsistent (GA vs alpha) between the … | (a) as the baseline; add (b) only after it is qualified in M0 on DOCA 3.5.0098 (fsp01, D26) and … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-26 | NVIDIA adapters whose vendor contracts do not exist yet (Sentry/Tower: announced, no public versioned SDK/wire schema; DOCA Memos: no public … | (a): families and manifest `integration` slot reserved, every method `EXT_UNSUPPORTED`, no endpoint … | each adapter's profile gate | open |
| OD-EXT-27 | Channel between a systemd provider unit and its host (agent or data service) for `nvpv/1`, and between nv-stx-agent and a provider hosted by a data service that declares `nv-stx.mgmt-handler.v1` | (a): `nv-stx-provider@<cp>.socket` at `providers/<cp>/nvpv.sock` for the host, plus `nv-stx-provider-mgmt@<cp>.socket` at `provider-mgmt/<cp>/mgmt.sock` (group `nvstx-agent`, SEAM-12 0x0063, `nv-stx.mgmt-handler.v1` only) for a provider hosted by nv-stx-lb or nv-stx-storage; (c) loopback TCP and (d) relay through the data service are rejected. Closed (WP-M0-15 tasks 1-2, SEAM-16 0.6) | M0 with SEAM-19/SEAM-12 | closed in draft |
| OD-EXT-28 | Home of the `ProcessingAuthority` trait (SEAM-01 §3.4 places it in `nv-stx-extension`, but the kernel publication guards and `nv-stx-object-io` must … | (a), consistent with OD-EXT-01; update SEAM-01 §3.4 in the same change | M0 with SEAM-01/SEAM-05 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-29 | Provider-initiated requests on `nvpv/1`: CP-005 must call the kernel (`RecoveryHost`, `RestoreHost`, `ImportHost`) while `nvpv/1` v1 had only host → … | (a), as SEAM-24 OD-BAK-20 recommends: provider-initiated `REQUEST`/`RESPONSE` scoped to the family's `host_methods[]` (§3.19.5); one authenticated channel | M0 with SEAM-24 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-30 | Duplicate `capabilities[]` names or `egress[]` destination profiles in one `extension` (each entry carries its own parameters; the `privileges` projection keeps each name once) | (b) refuse at V10 as `manifest_inconsistent`; interim, the verifier folds (no exposure while step 8 refuses every plugin artifact) | M0 (WP-M0-23) | interim (M0 freeze, 6 November 2026) |
| OD-EXT-31 | How CP-010/011/012 split into a portable software provider plus an optional DOCA engine (D35) | (a) one crate per provider with a `doca` feature, off in generic builds; the graph audit proves no engine in generic artifacts | D35 item 3 | open |
| OD-EXT-32 | Is a dependency-policy (cargo-deny) gate required to admit a plugin artifact, and against which policy? | (a) required in Production, optional (recorded not run) in Development, against the SEAM-01 floor `plugin-deny.v1.toml` (OD-WS-22) | M0, with OD-WS-22 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-33 | How does V8 match a `DT_NEEDED` name to a declared native dependency? | (a) a required `soname` in `native_dependency`, matched exactly | M0 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-34 | Where does the verifier get V11's ceilings at staging? | (a) SEAM-19 `VerificationPolicy` gains agent-supplied ceilings against a SEAM-16 capability registry; absent ceilings refuse | M0 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-35 | Can the zero-plugin path skip the plan lookup? | (a′) SEAM-02 `BucketContext` carries `binding_set: BindingSetPin { generation, empty }` (no sentinel, INV-DM-22); `empty` takes `PlanRef::Empty` without a lookup, and G5 re-checks the generation as today (nv-stx's ruling; SEAM-02/05 text pending) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-EXT-36 | How does a provider process adopt its socket unit's listening socket without first-party `unsafe`? | Closed: (a), XO ruling (i) of 8 November 2026; `nv-stx-provider-sdk::activation::listener` over `listenfd` 1.0.2, with the `LISTEN_PID`, one-named-fd and socket-type checks in safe code (CT-EXT-99) | DEV-0 | closed |
| OD-EXT-37 | Do attestation providers get CP numbers? | (a) none: `nv-stx-attest-<vendor>` under `providers/attest-<vendor>`, like `fabric-transport` | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-EXT-38 | Where do TPM-resident node-key (`MK`) operations run? | Closed: (a), XO ruling 2026-11-03 14:2x under operator directive 12:1x; in the TPM attestation provider, `nv-stx.attest.v1` methods 2-3; never in nv-stx-agent (INV-EXT-82); SEAM-13 OD-ID-27 follows | M0 | closed |
### SEAM-17 MGT: Management API, CLI and console channel

Source: [SEAM-17 §12](SEAM-17-management-api.md#12-open-decisions). Skill: `nv-stx-seam-management-api`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-MGT-01 | How are the node and cluster endpoints separated? | (a): distinct listeners; SEAM-12 implements it with `agent.mgmt.cluster` (0x0007, port 7445) and OD-NET-13 (DNS name plus optional VIP) | M0 with SEAM-12 | closed in draft |
| OD-MGT-02 | Product dispatch and the SCC reused SEAM-08's `nvrpc/1` frame, but SEAM-01's `nv-stx-agent` dependency list omits `nv-stx-rpc` | Resolved (cross-seam audit, 31 Oct 2026): the agent links `nv-stx-extension-api` (`nvpv/1` codec … | Closed | closed in draft |
| OD-MGT-03 | Enrollment-claim verbs differ between ADMIN §1.3 L62 (create/inspect/cancel) and §9.3 L295 (inspect/consume/renew) | (a) as §3.17.1 | M0 with SEAM-23, SEAM-13 | closed in draft |
| OD-MGT-04 | Relationship of `/v1/health`, `/v1/readiness` and `/v1/system/health` | (a) | M0 | closed in draft |
| OD-MGT-05 | Upload route for core artifacts (ADMIN names only `/v1/system/plugin-packages/uploads`; ADMIN §1.1 L38 says core upload reuses the machinery with … | (a): the architecture says to reuse the machinery, and uploads are not installations | M0 with SEAM-19, SEAM-23 | closed in draft |
| OD-MGT-06 | Owner of the PCFG descriptor profile and engine | (a) as §3.16.1 | M0 with SEAM-16 | closed in draft |
| OD-MGT-07 | "Explicitly configured recovery HTTPS access": separate listener or the node listener | (a): consistent with the no-second-listener rule for development (ADMIN §9.5 L338), the footprint … | M0 with SEAM-12 | closed in draft |
| OD-MGT-08 | Where KMS administration terminates | (a), the SEAM-22 OD-KMS-01 path: member-local over the SCC; cluster operations CP-023 → KMS card `agent.mgmt` `/v1/system/kms/admin-requests` → SCC, with `KMS_NOT_LEADER` retry | M0 with SEAM-22, SEAM-15 | interim (M0 freeze, 6 November 2026) |
| OD-MGT-09 | Behaviour when the audit reserve fills (MVP §16 L1195) | (a) | M0 with SEAM-18 | closed in draft |
| OD-MGT-10 | Mode counter name (PDE "mode generation" vs DIST "mode epoch") and type | Closed in favour of SEAM-19 OD-DEP-12: `development_epoch` (SEAM-02 `DevelopmentEpoch`) on every … | Closed | closed in draft |
| OD-MGT-11 | Who serves `S/admission/*` and `/v1/system/admission` | (a) | M0 with SEAM-13 | interim (M0 freeze, 6 November 2026) |
| OD-MGT-12 | `AuthorityScope` in SEAM-02 had `Node` and `Cluster` only, but console endpoints advertise their own scope | Resolved (a): SEAM-02 §3.6 has `AuthorityScope::Console(ConsoleId)` (wire value 3); the console audience text form is added | Closed | closed in draft |
| OD-MGT-13 | Is the uid-0 peer credential on `agent.mgmt.local` enough for node-scope administration? | (a): sudo is the architecture's local authority for `development enable` and `console register` … | M0 with SEAM-14 | closed in draft |
| OD-MGT-14 | Do lb/storage/kms expose management listeners (OD-RPC-13)? | Resolved (a) with SEAM-12 OD-NET-21 option (1a): the role binds … | Closed | closed in draft |
| OD-MGT-15 | Which process terminates FP-01 service operations (`N/vector-queries`, `N/rag-queries`, `N/context-caches`, `N/datasets`, `N/resource-reservations`)? | (a), decided when the owning FF stage ships; registry keeps them `Reserved` until then | Owning FF/A stage | open |
| OD-MGT-16 | `/dev/v1` hosting and schema ownership | (a) as PDE §4 L78 places it on the PDK console API | M0 with SEAM-23 | closed in draft |
| OD-MGT-17 | Schema directories `schemas/config/pcfg/` and `schemas/rpc/mgmt/` versus SEAM-19's configuration schemas | (a) | M0 with SEAM-01, SEAM-19 | closed in draft |
| OD-MGT-18 | SEAM-02 ID kinds for MGT resources | Upload sessions use SEAM-16 `PackageUploadId` (`pu_`, 0x004E) for every `artifact_kind`, including … | M0 with SEAM-02 | closed in draft |
| OD-MGT-19 | Which cards serve `agent.mgmt.cluster`, and how they reach CP-018/CP-019 (nv-stx-storage) and CP-021 (nv-stx-lb) when not running that role service | (a): a SEAM-11 §3.8 `DeploymentRole` (`ClusterManagement` requested); HA by the DNS name plus optional VIP of SEAM-12 OD-NET-13; cross-card reach (i), a relay over the data card's `agent.mgmt` and SCC as for `KmsAdmin`; card-local SCC dispatch until decided | M1 with SEAM-11, SEAM-12, SEAM-13 | open |
| OD-MGT-20 | Token format | (a): immediate revocation, small state; the same decision as SEAM-14 OD-AUZ-14, which also fixes … | M0 with SEAM-14 | closed in draft |
| OD-MGT-21 | Failpoint registry ownership and build gating | (a) | M0 with SEAM-01, SEAM-05, SEAM-19 … | closed in draft |
| OD-MGT-22 | Reproduction bundle schema ownership | (a) | M0 with SEAM-18 | interim (M0 freeze, 6 November 2026) |
| OD-MGT-23 | Qualification-manifest, capability-manifest and supported profile/API/format matrix ownership (shared by agent, harness, console, release process and … | (a) | M0 with SEAM-01, SEAM-13, SEAM-26 | interim (M0 freeze, 6 November 2026) |
| OD-MGT-24 | Catalogue on cards versus the console | (a) | M1 with SEAM-23 | open |
| OD-MGT-25 | Arbitrary-precision arithmetic for exact numbers | (a), subject to SEAM-01 dependency policy | M0 with SEAM-01 | closed in draft |
| OD-MGT-26 | Must node desired configuration be signed when applied by an authenticated node administrator? | (a); the session is the authentication for direct applies | M0 with SEAM-13, SEAM-23 | interim (M0 freeze, 6 November 2026) |
| OD-MGT-27 | Unauthenticated `/v1/health` minimal form; tension with "TLS/authentication and bounded pre-authentication queues still apply on a private management … | (b) (SEAM-17 0.2, changed from (a)): `/v1/health` needs a session; the harness uses a read-only service account and, before any local account exists, gates on unit state and the TLS handshake (MVP §3 L185; CT-MGT-70) | M0 | closed in draft |
| OD-MGT-28 | Browser sessions for the later graphical console: "an authenticated same-origin session or authorized fetch stream" (MVP §16 L1157) | (a); the graphical console is later work (MVP §21 L1574) and (a) keeps CSRF surface off cards | Before the graphical console design | open |
| OD-MGT-29 | Dispatch bodies larger than one control frame | Resolved (d): dispatch runs on `nvpv/1`; bodies up to `max_body` (256 KiB) travel whole, larger ones up to the family `body_bound` (1 MiB request / 4 MiB response) as `BODY_FOLLOWS` + `DATA` 0x13 frames under `CREDIT` (SEAM-16 §3.19.5) | Closed | closed in draft |
| OD-MGT-30 | Are `nv-stx-agent` (MVP §3 service table L170) and the "built-in management host"/"small resident management agent" (MVP §3 L181, §20 L1416) one … | Closed: operator decision, 31 October 2026 (D16): (a) one process `services/nv-stx-agent` with its built-in management host; product handlers and native providers in separate processes (MVP §3 L187); same decision as SEAM-19 OD-DEP-18 | M0 with SEAM-19; closed 31 October 2026 (D16) | closed in draft |
| OD-MGT-31 | Node and console routes share `/v1/system/...` and are told apart only by advertised authority (ADMIN §1.3 L68; DIST §6 L147; COV §5 L144): which … | (a) keeps the architecture's paths; `nv-stxctl` profiles name the endpoint and therefore the … | M0 with SEAM-23 | closed in draft |
| OD-MGT-32 | Envelope of the "capability-checked frames" that carry node operations and `/dev/v1` actions over the card channel (PDE §4 L78) | (a) | M0 with SEAM-23 | closed in draft |
| OD-MGT-33 | Transition graph of the per-card rollout states (`desired`, `downloading`, `verified/staged`, `installing`, `waiting`, `active`, `failed` … | (a) | M0 with SEAM-23 | closed in draft |
| OD-MGT-34 | Final names of the writer-lock routes and header (`/v1/namespaces/{id}/writer-locks`, `x-nv-stx-lock-token` are stated as proposed nv-stx extensions … | (a) | M0 with SEAM-06, SEAM-07 | interim (M0 freeze, 6 November 2026) |
| OD-MGT-35 | Ordering of the admin-domain `Operation` record (family `0x0A`) with a namespace-scoped mutation answered 202 | (a) two-step, as §3.7 (no new record family); (b) if SEAM-03 prefers one transaction | M0 with SEAM-03 | interim (M0 freeze, 6 November 2026) |
| OD-MGT-36 | How ADMIN's `/v1/system/recovery` (ADMIN §4 L140) relates to `/v1/recovery` and `S/recovery-plans` | (c) as §3.20: a cluster read-only recovery-status route, not an alias (the drift check forbids aliases, COV §1 L27) | M0 with SEAM-24 | interim (M0 freeze, 6 November 2026) |
| OD-MGT-37 | The `node_activation` claim secret's lifetime (SEAM-14 OD-AUZ-32; binds only the remote consume) | (b) a boot-bound lifetime on the monotonic clock (24 h proposed); a reboot expires every open secret, which a local `claim-info` replaces | DEV-0, before WP-D0-05 S4e | open |
| OD-MGT-38 | How a `u64` `Measured<T>` value travels in JSON (§3.11.1) | Closed in draft (b), SEAM-17 owner ruling, 5 November 2026: a canonical decimal string for every `u64` `value`, whatever its size; (a), a JSON integer with `unavailable` above 2^53 - 1, recorded and rejected | M0 | closed in draft |
| OD-MGT-39 | Which `Widget` values a descriptor may use (§3.16.2 nine; PCFG §2 L37 approves five) | (a) only the five approved; `Text`, `TextArea`, `List`, `Group` refused | M0 freeze | interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026) |
| OD-MGT-40 | Whether an optional descriptor or configuration member may carry `null` to mean unset | (a) no: absent = unset (INV-MGT-20) | M0 freeze | interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026) |
| OD-MGT-41 | What `additionalProperties` may hold | (a) `false` only | M0 freeze | interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026) |
| OD-MGT-42 | The least number of scopes a descriptor lists | (a) at least 1 | M0 freeze | interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026) |
| OD-MGT-43 | Whether `x-nv-stx-step` `size`/`base` must be canonical exact-number strings | (a) canonical only | M0 freeze | interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026) |
| OD-MGT-44 | The unit of the `pattern` length bound (≤ 256) | (a) UTF-8 bytes | M0 freeze | interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026) |

### SEAM-18 TEL: Logs, audit, metrics, traces and rack telemetry

Source: [SEAM-18 §12](SEAM-18-telemetry-audit.md#12-open-decisions). Skill: `nv-stx-seam-telemetry-audit`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-TEL-01 | Which party issues the assignment descriptor ("the existing namespace management authority", MVP §16 L1145) | (a): CP-020 planner proposes, the management authority validates against TOP's topology generation … | M0 with SEAM-03, SEAM-11, SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-TEL-02 | Is the headless `nv-stx-console` on the telemetry path? | (a); `nv-stx-console` may later serve the static UI assets (CON) but never relays or aggregates … | M0 with SEAM-23 | interim (M0 freeze, 6 November 2026) |
| OD-TEL-03 | Audit reserve full behaviour (MVP §16 L1195 says "such as") | (a) | M0 with SEAM-07, SEAM-21 | closed in draft |
| OD-TEL-04 | Where R1 lives for infrastructure/administrative audit | (a) | M0 with SEAM-03 | closed in draft |
| OD-TEL-05 | Read-access audit when namespace policy requires it | (a) | M0 with SEAM-07, SEAM-05 | interim (M0 freeze, 6 November 2026) |
| OD-TEL-06 | QUIC/WebTransport stack and browser matrix (MVP §23 L1686) | One stack, exact pins, added to the SEAM-01 allowlist with `rustls` for `cp-020-rack-telemetry` and … | M0 with SEAM-01, SEAM-12 | interim (M0 freeze, 6 November 2026) |
| OD-TEL-07 | Internal fast-batch transport collector → publisher | (a), same stack as OD-TEL-06; `AF_UNIX` seqpacket on the same card; reliable checkpoints over TCP … | M0 with SEAM-12 | interim (M0 freeze, 6 November 2026) |
| OD-TEL-08 | Baseline service placement and partitioning | (a), placement constrained so the checkpoint route never depends on a single fast publisher … | Hosting process: decided; partitioning … | open |
| OD-TEL-09 | SSE payload encoding | JSON (browser-native, low rate) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-TEL-10 | Trace identity for console/PDK-originated operations | Mint new `RequestId` on the card with a span link (`parent_untrusted`) | M0 with SEAM-23 | closed in draft |
| OD-TEL-11 | Producer `boot_seq` persistence | Persisted counter + random nonce, owned by each producer process at SEAM-19 `/var/lib/nv-stx/producers/<account>/boot-seq` (SEAM-18 0.2, §3.18; CT-TEL-57) | M0 with SEAM-19 | closed in draft |
| OD-TEL-12 | Histogram representation | Fixed explicit sets in v1; evaluate exponential in M3 | M0 | interim (M0 freeze, 6 November 2026) |
| OD-TEL-13 | `bucket` label in namespace metrics | Opt-in per namespace, bounded by bucket limit and series budget | M1 | open |
| OD-TEL-14 | Audit batch signature algorithm and key | Closed (WP-M0-10, SEAM-18 0.5): the sealer's `svc` leaf (ECDSA P-256) under SEAM-13 §3.19.2 `audit-seal`, over a `seal_input` binding batch, certificate and time; certificate archived in-stream; `storage` and admitted `agent` sealers, and `kms` for K1 since SEAM-18 0.8 (others OD-TEL-22) | M0 with SEAM-13 | closed in draft |
| OD-TEL-15 | Browser rendering budget (30 FPS paint, decode, resume) has no catalogue seam | Leave to the M4 console design; TEL keeps only stream-side obligations | M4 planning | open |
| OD-TEL-16 | Fast-channel client in the core-only `nv-stxctl` | Feature-gated: included only if the measured core-only installed size stays within MVP §3 L195 …; P-10 selects "included" (client ≤ 5.05 MiB stripped) | M0 with SEAM-19 | closed in draft |
| OD-TEL-17 | Split of the 16 MiB empty-host state budget and log sink | Own bounded files with SEAM-19's proposed split (identity/config 1 MiB, journal 4 MiB, audit 6 MiB … | M0 with SEAM-19, SEAM-20 | closed in draft |
| OD-TEL-18 | OS audit source for SSH/OS reconciliation on the card | Discover on the qualified image; journald + sshd records as minimum, recorded as … | DEV-1 | open |
| OD-TEL-19 | Route paths for fast-session tickets and causal explanations | `POST /v1/namespaces/{id}/observability/racks/sessions`; `D/requests/{id}/explanation` per PDE | M0 with SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-TEL-20 | Where the authoritative telemetry assignment lives and how wide `ShardId` is: SEAM-03 allocates infrastructure family `0x11 TelemetryAssignment` … | Width decided 31 Oct 2026: `shard_id` = 16-byte SEAM-02 kind 0x00A2 (`hd`) in SEAM-03 family `0x11` and NVTB/NVTF; location still open, default (a) | Width decided; location M0 with SEAM-03, SEAM-11 | interim (M0 freeze, 6 November 2026) |
| OD-TEL-21 | Management problem document when the audit reserve fills | (c): management problem per SEAM-20 §3.21: `code = resource_exhausted` … | M0 with SEAM-17, SEAM-20, SEAM-21 | closed in draft |
| OD-TEL-22 | Audit sealers without a qualifying `svc`-leaf signing use: pre-admission agent (`MK`), nv-stx-console (C1), nv-stx-verifier (V1) | (a) hash-chained, unsigned until anchored by the first signed batch; reported `unsigned_until_anchored`, never a full pass; K1 left this decision in SEAM-18 0.8 (the kms leaf signs, SEAM-13 0.8, SEAM-22 0.8) | M0 with SEAM-13, SEAM-23 | interim (M0 freeze, 6 November 2026) |
| OD-TEL-23 | Who admits the management host's J1 audit events before the kernel `AuditAdmission` runs in nv-stx-agent | (a) the agent's journal writer, in the mutation's own NVJ1 batch, the host-journal audit share's tier checked first, local-only refusals folded per peer uid (one record per 60 s with `suppressed`); the kernel admission replaces it with the same bytes | DEV-0 (the kernel audit slice) with SEAM-17, SEAM-19 | open |
| OD-TEL-24 | The node spool's forwarder: when and how S1 events leave the spool (in SEAM-18 0.15 nothing forwards, seals, exports or trims it) | (a) the kernel forwarder and sealer (S1 into T1, or T2 for `rpc.request.rejected`); acceptable unforwarded only before multi-node or customer-data deployment | M1 with SEAM-03, SEAM-19 | open |

### SEAM-19 DEP: Process model, packaging, configuration and on-card layout

Source: [SEAM-19 §12](SEAM-19-deployment-runtime.md#12-open-decisions). Skill: `nv-stx-seam-deployment-runtime`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-DEP-01 | Container of the core-only package for "one package-manager operation", and whether "offline verification/install and inventory/removal through … | (a'): the package manager can verify, install, inventory and remove offline with normal host … | M0 | closed in draft |
| OD-DEP-02 | Core upgrade mechanism | (a) | M0 | closed in draft |
| OD-DEP-03 | New core never reaches readiness before commit | (b): option (a) is an automatic rollback, which DIST §5 L140 ("failure after an authorized … | M0 | closed in draft |
| OD-DEP-04 | Agent privilege model | (a) | M0 | closed in draft |
| OD-DEP-05 | Role unit lifecycle | (a) (single lifecycle owner, MVP §3 L170) | M0 | closed in draft |
| OD-DEP-06 | Plugin/preview worker spawning and UID allocation | (d) root-owned `nvstx-worker@<uid>` template started by systemd, storage without capabilities, polkit start/stop/kill only (D-9, SEAM-19 0.6); open until the card window's kernel log; decide with SEAM-16 | M0 (SEAM-16), after that window | interim (M0 freeze, 6 November 2026) |
| OD-DEP-07 | Artifact container | Closed in draft (0.4, for nv-stx review): (a), `.nvx` v1 byte rules in `schemas/formats/artifact-container.v1.md` | M0 freeze | closed in draft |
| OD-DEP-08 | Signature envelope and algorithms | Closed in draft (0.4, for nv-stx review): (a) DSSE v1, Ed25519 raw and ECDSA P-256 DER; ML-DSA-65 reserved; `fixture-` key prefix reserved | M0 freeze | closed in draft |
| OD-DEP-09 | Full `artifact_kind` enumeration (only `core` is named) | Closed in draft (0.4, for nv-stx review): the §3.14 list of ten kinds | M0 (with SEAM-16/17/23) | closed in draft |
| OD-DEP-10 | Journal payload encoding | deterministic CBOR (compact, bounded state budget) | M0 | closed in draft |
| OD-DEP-11 | Bootstrap file format | TOML with the same key names; `nv-stxctl` may accept YAML for authoring desired state | M0 | closed in draft |
| OD-DEP-12 | Name of the mode counter (PDE "transition generation" vs DIST "mode epoch") | `development_epoch` (`DevelopmentEpoch`, SEAM-02) everywhere; no alias | M0 | closed in draft |
| OD-DEP-13 | Local privileged path for `development enable/disable` | (a); fail closed when the agent is down | M0 | closed in draft |
| OD-DEP-14 | KMS state store process model | (a), library chosen by SEAM-22 at M0 (MVP §10 L676) | M0 (SEAM-22) | interim (M0 freeze, 6 November 2026) |
| OD-DEP-15 | Verifier placement and member count (the architecture places the pool in "trusted shared management services" on admitted cards, MVP §3 L169, L260 … | (a), with (b) allowed; (c) is excluded because it would put a server service off BlueField (MVP §22 … | M0 (SEAM-13) | interim (M0 freeze, 6 November 2026) |
| OD-DEP-16 | Production platform, process identity and HA model of the headless console backend (OD-WS-09; the verifier is fixed to admitted BlueField cards by … | (a) per "all server services on Arm" (MVP §22 L1592), with workstation targets for the PDK console …; closed by operator decision (D29 (4)): x86_64 Linux on `mgmt-host` | M0 | closed in draft |
| OD-DEP-17 | Where configuration preview workers run (PCFG §3 L81) | storage extension host (or CP-023 process when no data service), never the agent; absent ⇒ "pending … | M0 (SEAM-16/17) | closed in draft |
| OD-DEP-18 | `nv-stx-agent` and the built-in management host as one process and binary | Closed: operator decision, 31 October 2026 (D16): one process and binary (MVP §3 L187 "one supervised resident host process"); interpretation, MVP text unchanged; same decision as SEAM-17 OD-MGT-30 | M0; closed 31 October 2026 | closed in draft |
| OD-DEP-19 | Top-level `packaging/` directory | add (SEAM-01 to confirm) | M0 (SEAM-01) | closed in draft |
| OD-DEP-20 | Pointer: fsp01 development storage (host-exported NVMe-oF XFS disk), owned by SEAM-04 OD-PF-20 | Closed with SEAM-04 OD-PF-20 (operator decisions, 31 October 2026, D5, D7, D24): the XFS pool and the TiKV/PD state (`nv-stx-meta/` beside the pool root) on `/mnt/kingston1tb`, labelled development-only, BOM `qualification_eligible = false`; the boot SSD holds only OS, software, config, host journal and the dev KMS state (D28 (a)); DPU-owned-disk evidence is release-gate evidence on operator-provided hardware | DEV-0 (operator and M0 review, with SEAM-04); closed 31 October 2026 (D5, D7, D24) | closed in draft |
| OD-DEP-21 | Agent `WatchdogSec` vs idle wakeups | 60 s (one ping per 30 s), measured against the wakeup target | M0 | closed in draft |
| OD-DEP-22 | Revoking development SSH access on disable | runbook plus recorded fingerprints; helper verb only if M0 qualifies a safe edit of … | DEV-1 | open |
| OD-DEP-23 | Minimum systemd/cgroup for qualified OSes | require unified v2; preflight fails with `DEP_PLATFORM_UNSUPPORTED` otherwise | M0 | closed in draft |
| OD-DEP-24 | Pointer: upload route for core artifacts, owned by SEAM-17 OD-MGT-05 (also SEAM-23 OD-CON-21) | (a): one uploads route with an immutable `artifact_kind` | M0 (SEAM-17, with SEAM-19, SEAM-23) | closed in draft |
| OD-DEP-25 | Pointer: "explicitly configured recovery HTTPS access" (ADMIN §9.4 L320), owned by SEAM-12 OD-NET-05 (also SEAM-17 OD-MGT-07) | (a): a route family on `agent.mgmt`, disabled unless configured; no second listener | M0 (SEAM-12, with SEAM-17) | closed in draft |
| OD-DEP-26 | CP-020 publisher and 1 Hz baseline process model | separate process with its own budget ("resource-bounded companion", MVP §16 L1141) | M0 (SEAM-18) | interim (M0 freeze, 6 November 2026) |
| OD-DEP-27 | Do `nv-stx-lb`, `nv-stx-storage` and `nv-stx-kms` expose their own management listeners, or are they managed only through the agent (COV §2 L33 lists … | Resolved by SEAM-17 OD-MGT-14 (a) and SEAM-12 OD-NET-21 (1a): one management surface; the per-role health probe was dropped; only `lb.readiness` (0x0012) remains | Closed | closed in draft |
| OD-DEP-28 | Is KMS colocated on a production LB/storage card a supported profile in M1? MVP §3 L218 says production KMS placement is dedicated by default and … | Closed: operator decision, 31 October 2026 (D16): (b) reserve the profile id; dedicated KMS only in M1; the colocated KMS is not a production profile in the first release; same decision as SEAM-22 OD-KMS-17 | M0; closed 31 October 2026 | closed in draft |
| OD-DEP-29 | Cross-reference: crate home of the per-role readiness record types and `NodeMode` (SEAM-11 OD-TOP-25) | (a), as OD-TOP-25: the types live in `nv-stx-config`, with SEAM-19 as type owner; the working assumption until the M0 freeze (operator decision, 31 October 2026 (D20)), so WP-D0-04 proceeds on (a), tagged in code, and WP-M0-23 confirms it | M0 (SEAM-11 closes OD-TOP-25 with SEAM-01, SEAM-19) | interim (M0 freeze, 6 November 2026) |
| OD-DEP-30 | Build record for entrypoints that are not first-party Rust (`debug-tool`, `third-party-runtime`, `native-dependency`) | Closed in draft (nv-stx review of #55): (a) as a sibling SEAM-01 upstream-build record with its own schema ID, not a wider `build-record.v1`; until SEAM-01 defines it, no record and production needs provenance | M0 (with SEAM-01) | closed in draft |
| OD-DEP-31 | Byte-canonical `.nvx` headers: the ustar fields the container ignores (`uid`, `gid`, `mtime`, `mode`, `uname`, `gname`, `devmajor`, `devminor`), the octal spelling and header bytes 500-511 | (a) require the writers' exact canonical header and compare every header with it | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-DEP-32 | Host match for `generic-host` presets and BOMs (D35): `ResourcePreset.card`/`PlatformBom.card` cannot name a generic host | (a) a `HostMatch { host_class, instance_type?, cpu_model? }` beside `CardMatch`, and `PlatformBom` host facts | DEV-0 on generic hosts (D35 item 2) | open |
| OD-DEP-33 | The §3.23 statistic for idle core counters: G2a's A/A found a relative ±1 % of a near-zero idle baseline unresolvable (RULE 3) | (a) slice-attributed absolute [ARCH] budgets as a one-sample, one-sided 95 % upper bound (t(0.95; n − 1)), inconclusive above 50 % of the budget, `not demonstrated` apart from `not met`; relative ±1 % kept for workload throughput/latency only; pre-registered background `NO DATA` rule | M0 (WP-M0-20) | interim (M0 freeze, 6 November 2026) |
| OD-DEP-34 | How the core `.nvx` exposes the core executables to the §3.15 step 9 ELF checks while its payload is the `.deb` | (a) the three binaries as `.nvx` entrypoints plus the `.deb`, each `data.tar` executable checked byte-identical to its verified entrypoint before install | DEV-0 (WP-D0-02 slice B) | open |
| OD-DEP-35 | The form of manifest `target.bsp` entries against the node's BOM `os.bsp` release (§3.15 "Version facts") | (a) exact match to the node's `os.bsp` release, as today | M0 freeze | interim (M0 freeze, 6 November 2026) |
| OD-DEP-36 | Where nv-stx-lb's S1 audit spool lives (an lb card may have no data NVMe; the storage spool moved to the data NVMe) | (b) forwarded to a storage spool where the lb shares a node with storage, else (a) a bounded boot-SSD spool with an operator exception; recommended, not decided | D9-4's lb-side audit, or M1 | open |
| OD-DEP-37 | The bounded way out after a host-journal compaction is refused with `Budget` (§3.20 **Compaction (0.44)**) | (a) chunked compaction under the transient bound; (b) a recovery-tier or operator action is the alternative | DEV-0 (before WP-D0-05 S4c-2d, the product caller of `compact()`, lands) | open |

### SEAM-20 ERR: Error taxonomy, retries and idempotency

Source: [SEAM-20 §12](SEAM-20-errors-retries.md#12-open-decisions). Skill: `nv-stx-seam-errors-retries`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-ERR-01 | Dependency direction between `nv-stx-types` and `nv-stx-errors`: SEAM-01 says `nv-stx-errors` has no internal deps and the L0 edge is … | Closed (1 November 2026, WP-M0-07): (a), matching SEAM-01; `nv-stx-types` depends on `nv-stx-errors` (`seams-consumed = ["SEAM-20"]`) | M0 | closed in draft |
| OD-ERR-02 | Registry fragment format and names. Before the 31 October 2026 cross-seam audit the neighbours proposed: SEAM-03 `md.toml`; SEAM-05 … | Closed (1 November 2026, WP-M0-07): (a); `err.v1.toml` and `kinds.v1.toml` exist and the `errors-registry` generator validates every fragment … | M0 | closed in draft |
| OD-ERR-03 | Management error document format | (a) | M0 with SEAM-17 | closed in draft |
| OD-ERR-04 | HTTP status for validation failures and revision conflicts | 422 `validation_failed`, 412 `revision_conflict` (`If-Match`), 409 for state conflicts | M0 with SEAM-17 | closed in draft |
| OD-ERR-05 | S3 status for a missing selected provider or failed provider (SEAM-05 left 500/503 open) | `503 ServiceUnavailable`, no `Retry-After` unless the provider is restarting | M0 with SEAM-07 | interim (M0 freeze, 6 November 2026) |
| OD-ERR-06 | Idempotency retention and node-journal capacity | 24 h default, configurable 1 h-7 d; node journal 1,024 records or 1 MiB inside SEAM-19's 4 MiB journal share; inline replay bodies ≤ 1 KiB | M0, measured in DEV-0 | closed in draft |
| OD-ERR-07 | Deadline type in `NormalizedOperation` (an earlier SEAM-07 draft used absolute `UnixMillis`) | Decided (a), applied in SEAM-07: `NormalizedOperation` tag 14 is a process-local `Deadline`; `budget_ms` across processes | Decided 31 Oct 2026 | closed in draft |
| OD-ERR-08 | How negative tests read the rejecting guard | (a); no new response headers | M0 with SEAM-01/SEAM-18 | interim (M0 freeze, 6 November 2026) |
| OD-ERR-09 | Retry budget parameters | 10 %/10, configurable per profile | DEV-1 measurement | open |
| OD-ERR-10 | Default `Retry-After` for `SlowDown` and lock conflicts | ADM supplies the value per SEAM-21 §3.11 (rate deficit, clamped 1..30 s, ±20 % jitter); 1 s only … | M0 with SEAM-21/SEAM-06 | interim (M0 freeze, 6 November 2026) |
| OD-ERR-11 | Kind for feature state `disabled` | `unsupported_feature` with `ERR_FEATURE_DISABLED` | M0 with SEAM-17 | closed in draft |
| OD-ERR-12 | Audit reserve full (shared with OD-S3-16 and SEAM-18) | `resource_exhausted` → 503 for audited mutations, reads and recovery continue | M0 with SEAM-07/SEAM-18 | interim (M0 freeze, 6 November 2026) |
| OD-ERR-13 | Response to `CompleteMultipartUpload` retried after it completed | Return the stored result for the idempotency window, subject to the SEAM-07 client matrix | M0 with SEAM-05/SEAM-07 | interim (M0 freeze, 6 November 2026) |
| OD-ERR-14 | Whether plugin-declared codes may appear on the S3 wire | Never on S3; own-scope management and job results only | M0 with SEAM-16 | interim (M0 freeze, 6 November 2026) |
| OD-ERR-15 | nv-stxctl exit-code scheme | Custom table, stable from M1 | M0 with SEAM-17 | closed in draft |
| OD-ERR-16 | Idempotency-record timestamps for cluster scope | TSO physical time if the pinned client exposes it (qualify in M0); never node wall clock | M0 with SEAM-03 | interim (M0 freeze, 6 November 2026) |
| OD-ERR-17 | Behaviour when a feature in state `implemented-unqualified` is invoked outside development mode. COV §3 L75 defines the state; MVP §6 L395 requires … | (a) for production profiles, (b) inside development mode only | M0 with SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-ERR-18 | Management `code` for metadata quorum loss behind a configured function. ADMIN §1.1 L42 says configured functions with failed/missing dependencies … | (b) on management routes; S3 (503) and internal wires keep kind `quorum_unavailable`; §3.21's … | M0 with SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-ERR-19 | Reconcile the management problem document with SEAM-17's earlier draft (§3.8 and its catalogue, `mgmt-error-codes.v1.json` renamed `mgt.v1.toml` … | Decided (a), applied in SEAM-17 §3.8: closed `code` vocabulary, e.g. `session_expired` → `AUZ_TOKEN_EXPIRED` (`AUZ_SESSION_REVOKED` when revoked); `MGT_SESSION_EXPIRED` retired | Decided 31 Oct 2026 | closed in draft |

### SEAM-21 ADM: Admission, quotas, fairness and backpressure

Source: [SEAM-21 §12](SEAM-21-admission-quotas.md#12-open-decisions). Skill: `nv-stx-seam-admission-quotas`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-ADM-01 | S3 wire code for quota exceeded and over-limit | (a), with detail `over_limit` when applicable; shared with OD-S3-10 | M0 with SEAM-07 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-02 | Reservation mode for small single-request PUTs | (a) for DEV-0 and M1; adopt (b) per profile only if M0 shows the extra transaction dominates … | M0 measurement | interim (M0 freeze, 6 November 2026) |
| OD-ADM-03 | Meaning of `Disabled` versus `UnlimitedWithinParent` (ADMIN §6 L210 names both without defining them) | (a) | M0 with SEAM-17 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-04 | Storage ceiling composition | (a) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-05 | Rate/concurrency shares across nv-stx-lb members | (a) for M1; evaluate (b) at M3 against HAProxy connection skew | M3 | open |
| OD-ADM-06 | Overwrites while over-limit | (b): (a) would block capacity-reducing writes that ADMIN §6 L216 says must stay available and would … | M1 | open |
| OD-ADM-07 | Escrow layout | (a); measure conflict rates in M0; (b) needs a SEAM-03 change | M0 with SEAM-03 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-08 | Grant sizing when a namespace or principal has no own ceiling | (b), chunk max(1 GiB, 5 % of the tenant ceiling), extend at 25 % remaining | M1 | open |
| OD-ADM-09 | Who may extend grants, and what `budget.extend` is | (b) with (b1): a SEAM-14 `CapKind` `BudgetExtend` (code 12, allocated in SEAM-14 §3.15), storage kernel → in-process CP-019 `InfraCatalog`; envelopes and reclaims stay (a) | M0 with SEAM-14 (SEAM-03, SEAM-13) | interim (M0 freeze, 6 November 2026) |
| OD-ADM-10 | Record placement | As stated in §3.8; requires SEAM-03 additions | M0 with SEAM-03 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-11 | New ID kinds and generations | ADM `0x00B0-0x00BF` as recorded in SEAM-02 §3.2 (OD-DM-20): `qr` `ReservationId`, `qg` `GrantId`, `qc` `QuotaReconciliationId`; generations requested for SEAM-02 §3.8 | M0 with SEAM-02 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-12 | Crate edge for capacity vectors | (a), listed in `layers.toml` | M0 with SEAM-01/11 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-13 | `object_count` semantics | (a) | M1 | open |
| OD-ADM-14 | Data reduction in guarantee arithmetic | (a), because reduction is not guaranteed | M1 | open |
| OD-ADM-15 | Management code for queue-full overload | (a), as SEAM-20 §3.3 and §3.21 define it; per-caller rate limits (`ADM_RATE_LIMITED` … | M0 with SEAM-17/20 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-16 | Pre-auth source key granularity and its shared encoding | /32 and /64; one shared `SourceKey` byte encoding under SEAM-01 OD-WS-19 (a), pinned by `schemas/records/adm/fixtures/source-key/v1/` (CT-ADM-58) | M0 with SEAM-07 and SEAM-12 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-17 | LB counter checkpoint interval, unacknowledged bound and gap reporting | Follow OD-BIL-02 and OD-BIL-19 (a): `CHECKPOINT_PERIOD_MS` 60 s; at most 16 unacknowledged checkpoints or 15 min per namespace, then `StopBillable` | M0 with SEAM-25 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-18 | Split of fit checking between DEP and ADM | (a) | M0 with SEAM-19 | closed in draft |
| OD-ADM-19 | `active_writer_locks` and `background_jobs` semantics | concurrency counts; `active_writer_locks` reported only in M1 | M1 with SEAM-06 | open |
| OD-ADM-20 | Management problem code when the audit reserve fills | (c): Management problem per SEAM-20 §3.21 (`code = resource_exhausted` … | M0 with SEAM-17/18/20 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-21 | Which process executes infrastructure-domain grant and envelope transactions (the architecture names an "infrastructure authority" but no process … | (a): (c) would put tenant budget state into the recovery host, against CPD §1 L45 and COV §4 L123 … | M0 with SEAM-03/13/17 | interim (M0 freeze, 6 November 2026) |
| OD-ADM-22 | What "the sum of all namespace demands" means in the surviving-capacity test (MVP §12 L822 names demands "with separate per-namespace guarantees and … | (a), because burst is best effort and unreserved (MVP §6 L438) and (b) would make large ceilings … | M1 with SEAM-11 | open |

### SEAM-22 KMS: nv-stx-kms key authority, state and recovery

Source: [SEAM-22 §12](SEAM-22-kms-service.md#12-open-decisions). Skill: `nv-stx-seam-kms-service`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-KMS-01 | Where do `KmsAdmin` types live and how do cluster key routes (CP-023 on another card) reach the KMS? COV §2 L46 lists KMS administration as … | Resolved (31 October 2026 cross-seam audit) to the SCC-only path: types stay in the … | closed | closed in draft |
| OD-KMS-02 | Consensus/state library (MVP §10 L676 leaves the choice to M0) | (a) if its aarch64 build, snapshot API, initial-term control (OD-KMS-07), campaign control … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-KMS-03 | Does an authority recovery root (ARR) that unwraps every NSK escrow conflict with "no tenant-wide or cluster-wide root that unwraps every namespace" … | Closed: operator decision, 31 October 2026 (D14): (a) ARR as the unseal authority on these terms: it restores only the KMS, never decrypts customer data and needs k-of-n officers (INV-KMS-41, CT-KMS-43); honest statement kept that k officers together can restore every namespace's key state | M0 (architecture owner); closed 31 October 2026 (D14) | closed in draft |
| OD-KMS-04 | Escrow and share format | (a) for M1 with a reviewed GF(256) implementation and test vectors; revisit (c) at M2 | M0 (M2 for PQ escrow) | interim (M0 freeze, 6 November 2026) |
| OD-KMS-05 | Automatic peer unseal on member restart | (a) by default with policy switch `peer_unseal = false` for stricter sites | M0 | interim (M0 freeze, 6 November 2026) |
| OD-KMS-06 | Commit every lease issuance/renewal through quorum (with audit) versus leader-local decisions under a leader lease with asynchronous audit | (a): it gives the "current quorum-authorized decision" and durable audit by construction; measure … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-KMS-07 | How a restored authority dominates stamps clients saw before the loss | (a): no wire change; confirm the selected library accepts an initial term | M0 (with SEAM-15) | interim (M0 freeze, 6 November 2026) |
| OD-KMS-08 | Backup-before-use for new key versions/domains | (a) with automatic incremental push when a destination is configured | M0 | interim (M0 freeze, 6 November 2026) |
| OD-KMS-09 | KMS backup destinations | (a) mandatory and (b) optional for M1; (c) only if that cluster is independent of this one and … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-KMS-10 | Reinstating revoked versions | (a): old versions must stay recoverable while objects, WORM versions or backups depend on them (MVP … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-KMS-11 | Destruction approvals and cooling period | 2 approvers excluding the requester; 7 days | M0 | interim (M0 freeze, 6 November 2026) |
| OD-KMS-12 | Store value construction | (a) pending crypto review | M0 | interim (M0 freeze, 6 November 2026) |
| OD-KMS-13 | TLS resumption on KMS listeners | (a): connections are long-lived; revisit only with handshake-cost evidence. Compatible with SEAM-15 … | M0 (with SEAM-15) | interim (M0 freeze, 6 November 2026) |
| OD-KMS-14 | Development local socket path: SEAM-12 lists `kms/kms.sock`, SEAM-19 lists `/run/nv-stx/kms/local.sock` | Resolved (31 October 2026 verification): SEAM-12 §3.3 (`kms.local`) now names `kms/local.sock` … | closed | closed in draft |
| OD-KMS-15 | Role names for fleet KMS administration and officers, officer authentication when TiKV/CP-023 are down, and the signed authorization assertion type … | (a), closed in draft with SEAM-14 OD-AUZ-27 (WP-M0-19 S1): separation of key and platform duties (MVP §10 L667); `KmsAdminAssertion`, `system.kms-admin`, `node.kms-officer` | M0 (owned by SEAM-14; with SEAM-17) | closed in draft |
| OD-KMS-16 | May sealed members campaign for leadership? | (a) if the selected library supports it; otherwise (b) with immediate leadership transfer after … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-KMS-17 | The "explicitly weaker" colocated production profile (MVP §10 L682). MVP §3 L218 says "production KMS placement is dedicated by default; combined … | Closed: operator decision, 31 October 2026 (D16): not a production profile in the first release (M1); any later offer decided at M3 with separate qualification and labels; `kms-custody-colocated-production` stays reserved and rejected; same decision as SEAM-19 OD-DEP-28 | M0 (reading), M3 (offer); closed 31 October 2026 (D16) | closed in draft |
| OD-KMS-18 | Register ID kinds `0x0070-0x0076` in SEAM-02 | Resolved: SEAM-02 §3.2 records `0x0070`-`0x0076` (OD-DM-20) | closed | closed in draft |
| OD-KMS-19 | Home of the optional RustCrypto provider: SEAM-01 puts `rustcrypto-pqc` in `nv-stx-kms-core`, MVP §20 L1477 puts KMS crypto in CP-022 | (b) with SEAM-01 updated in the same change | M0 (with SEAM-01) | interim (M0 freeze, 6 November 2026) |
| OD-KMS-20 | Provider connection pools: MVP §10 L667 allows shared pools, L732 requires per-namespace connection/session pools | (a) | M0 / M2 per provider | interim (M0 freeze, 6 November 2026) |
| OD-KMS-21 | Multiple consensus groups per authority for scale ("shared group ... by default", MVP §10 L676) | (a); revisit with M3 measurements | M3 | open |
| OD-KMS-22 | Limits: namespaces per authority, sessions per member, audit budget | measure in M0 on BF3, publish at M3 | M0 / M3 | interim (M0 freeze, 6 November 2026) |
| OD-KMS-23 | Verifier co-located on KMS cards (MVP §3 L274 allows it) | (a) per SEAM-19 `kms-card` profile, with hardening record covering both | M0 (with SEAM-13, SEAM-19) | interim (M0 freeze, 6 November 2026) |
| OD-KMS-24 | `EnsureKeyDomain` authorization: may CP-023 create a domain automatically when a namespace first selects a key-using feature? | (a) for creation; destruction always needs key admins and approvals | M0 (with SEAM-14) | interim (M0 freeze, 6 November 2026) |
| OD-KMS-25 | `NXK1` StoreValue/BackupSection/TpmBundle field lists sum to 60/80/66 bytes, not the 62/92/74 in §3.6 | Closed (a) by the document owner: field lists win, byte column corrected to 60/80/66; an `authority_epoch` binding would be new kinds 0x0502/0x0602 | M0 (before WP-M0-16 task 2b) | closed in draft |
| OD-KMS-26 | `shamir-gf256-v1` field polynomial, share x encoding and coefficient order | (a) AES polynomial 0x11B (FIPS 197 §4.2), x = officer index, coefficient 0 = secret, Horner; vectors from an independent reference | M0 (with OD-KMS-04) | interim (M0 freeze, 6 November 2026) |
| OD-KMS-27 | `LeaseId` issuance for the leader-drawn `LeaseProposal.lease_id` | Closed (XO ruling): kernel route; the nv-stx-kms leader draws `LeaseId` through the `nv-stx-kernel` allocation API (SEAM-01 §3.5), no `mint-ids` grant | DEV-3 | closed in draft |
| OD-KMS-28 | Cloud KMS or cloud HSM as an external custody provider on generic hosts | (a) not in v1; revisit with qualification and a threat review | M1 | open |
| OD-KMS-29 | KMS state placement on generic production hosts | (a) host-local NVMe (instance store on EC2), loss treated as member replacement; never a network disk | M0 | interim (M0 freeze, 6 November 2026) |

### SEAM-23 CON: Console registry, enrollment channel and package distribution

Source: [SEAM-23 §12](SEAM-23-console-distribution.md#12-open-decisions). Skill: `nv-stx-seam-console-distribution`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-CON-01 | Console store backend and HA | (a) for M0-M1 behind the `ConsoleStore` trait; (b) qualified in M3; never the storage TiKV/PD | M0 | closed in draft |
| OD-CON-02 | Channel transport binding (ADMIN §1.3 L65 says "pull/control framing") | (a) default, (c) as feature `transport.pull` for proxy-hostile networks; direct HTTPS (DIST §4 … | M0 | closed in draft |
| OD-CON-03 | Channel body encoding | (a) | M0 with SEAM-08, SEAM-19 | closed in draft |
| OD-CON-04 | Enrollment protocol shape (DIST §3 L86 "where that protocol is selected") | (a); route name `/redeem` instead of a separate token endpoint | M0 with SEAM-13 (OD-ID-09) | closed in draft |
| OD-CON-05 | Which process serves which `/v1/system/` route and how clients choose authority | (a) (with OD-AUZ-18, OD-MGT-12) | M0 | closed in draft |
| OD-CON-06 | Per-card state machine details: meaning of `waiting`, place of `verifying`, retry edges | §3.18.2 (union of ADMIN and DIST; `waiting` with reason) | M0 with SEAM-19 | closed in draft |
| OD-CON-07 | Console process name, platform and HA model (DIST §4 L113 leaves them open) | closed by operator decision (D29 (4)): `nv-stx-console`; x86_64 Linux on `mgmt-host` for production (default was aarch64), workstation targets for PDK | M0 with SEAM-01, SEAM-19 | closed in draft |
| OD-CON-08 | Offline bundle container (MKT §13 L667) | (a): no new container | M0 with SEAM-19 | closed in draft |
| OD-CON-09 | Package source configuration route | `S/package-sources` with write-only credential references | M0 with SEAM-17 | closed in draft |
| OD-CON-10 | Scope and signing of console desired state (MVP §15 L1027 "signed, versioned desired state" covering networking, tenant/namespace lifecycle … | (a); cluster desired state stays with the cluster authority | M0 with SEAM-17, SEAM-11 | closed in draft |
| OD-CON-11 | Expired credential recovery | (a) | M0 with SEAM-13 | closed in draft |
| OD-CON-12 | Home of console-administration CLI | (a): one CLI generated from both OpenAPI documents | M0 with SEAM-17 | closed in draft |
| OD-CON-13 | Custody of console keys (TLS, device-management CA, desired-state key) | (a) for PDK and M1 with documented rotation; (b) for production M3; never the customer KMS roots … | M1 | open |
| OD-CON-14 | Owner-authorized remote transfer vs SEAM-17 "transfer never over the channel" | (a) default off; reconcile SEAM-17 §3.17.4 wording | M0 with SEAM-17 | closed in draft |
| OD-CON-15 | Bounded unattended enrollment grant contents (DIST §3 L90) | adopt SEAM-13 shape; never wildcard | M0 with SEAM-13 (OD-ID-10) | closed in draft |
| OD-CON-16 | Console access to cluster offline-safety reports and coexistence with CP-023 rollout | (a), with node-level generation checks preventing concurrent orchestrators | M1 with SEAM-11, SEAM-17 | open |
| OD-CON-17 | Cache and artifact size defaults | adopt; revise from M0 measurements | M0 | closed in draft |
| OD-CON-18 | Enrollment-claim verbs (ADMIN §1.3 L62 vs §9.3 L295) | adopt SEAM-17's: node `console_pairing`/`transfer`/`reauthorization` kinds here | M0 with SEAM-17, SEAM-13 (OD-ID-11) | closed in draft |
| OD-CON-19 | ID kind codes `0x00C0-0x00C6` and their prefixes | (b): SEAM-02 §3.2 records `0x00C0-0x00CF`; MGT kinds `cb`, `nc`, `ds`, `db` (0x001A, 0x001B, 0x001D, 0x001E; `ds` issued by the PDK console); core upgrades use `OperationId` 0x0017; 0x001C `ug` retired | M0 with SEAM-02 | closed in draft |
| OD-CON-20 | Layer edges for `nv-stx-console-proto` | add edges | M0 with SEAM-01 | closed in draft |
| OD-CON-21 | Core upload route naming (`artifact_kind=core` through `S/plugin-packages/uploads`, ADMIN §1.1 L38) | keep single route with immutable `artifact_kind` (SEAM-17 OD-MGT-05) | M0 with SEAM-17, SEAM-19 | closed in draft |
| OD-CON-22 | Trusted time on cards for credential validity (fsp01 clock > 1 year behind) | require trusted time (SEAM-06/SEAM-13); DEV-0 prerequisite step sets it from the host | DEV-0 with SEAM-06 | closed in draft |
| OD-CON-23 | Tenant-private package availability: console fanout or cluster placement service (DIST §5 L132) | (a) for M1; revisit at M3 | M1 with SEAM-16 | open |
| OD-CON-24 | One name and type for the development-mode counter: "mode epoch" (DIST §2.1 L51, L55; ADMIN §9.5 L336), "mode and transition generation" (PDE §3 … | (a) (§3.3): `development_epoch`, typed as the SEAM-02 `Generation` (`NonZeroU64`, first value 1) | M0 with SEAM-02, SEAM-17, SEAM-19 | closed in draft |
| OD-CON-25 | May a production-role console host development sessions for a card it already owns? PDE §3 L60 lets "the same logical console relationship" manage … | (a): keeps unsigned artifacts out of production caches (§3.16.4) | M0 with SEAM-17 | closed in draft |
| OD-CON-26 | Registry protocol and identity mapping for imports: the architecture says only "OCI-compatible registry with ORAS", enterprise mirrors and offline … | (a); OCI layout, artifact type and media types from the SEAM-19 §3.14 OCI projection (OD-DEP-07); only auth schemes and registry products are qualified in M0 | M0 with SEAM-19 | closed in draft |
| OD-CON-27 | Group size for jobs that affect active roles: MVP §15 L1081 says appliance updates drain one node at a time; DIST §5 L138 allows bounded rolling … | (a) until M3 scale evidence justifies (b) through an architecture change | M3 with SEAM-11 | open |
| OD-CON-28 | Coexistence with an external DPF/fleet controller (MVP §3 L212; NVI §2 NVI-04 L43) | (a) for M1; (b) only with a qualified adapter (SEAM-26) | M1 with SEAM-26, SEAM-19 | open |
| OD-CON-29 | Binding-generation arithmetic across consoles: a transfer back, a re-registration or a fresh console can repeat or undercut a generation already issued, against SEAM-13's floor and `ConsoleBinding` subject and SEAM-17 kind 2's `old + 1` … | **Closed in draft (5 November 2026)**: the card reserves a new binding's generation (its floor + 1, `binding_floor` covered by the CSR digest) and the console accepts exactly that or refuses; `ConsoleBinding` bounds clamped in a capped map (64, `CON_CLAMP_MAP_FULL`); co-decided with SEAM-13 0.32 §3.16; the XO's (a) superseded by the A1 ruling | DEV-0, before WP-D0-10's binding code, with SEAM-13, SEAM-17 | closed in draft |

### SEAM-24 BAK: Backup, PITR, restore and namespace export

Source: [SEAM-24 §12](SEAM-24-backup-recovery.md#12-open-decisions). Skill: `nv-stx-seam-backup-recovery`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-BAK-01 | Body encoding of manifests and seals | (a), matching SEAM-03 record bodies | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BAK-02 | PITR granularity | (a) in M2; (b) later, because per-event full values are not in segments | M2 | open |
| OD-BAK-03 | Receipt authentication | (a); add (b) as a sampled check in `verify` | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BAK-04 | Manifest signing key | (a), works without a KMS; ML-DSA when SEAM-13 admits it | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BAK-05 | `Rollback` handling of unprotected post-checkpoint data | (a); protected data always carried forward | M1 | open |
| OD-BAK-06 | Lock state after restore: SEAM-03 §3.21 "Orphaned" vs SEAM-06 "recovery_blocked" | Resolved (31 Oct 2026 verification): SEAM-03 §3.21 now says `RecoveryBlocked` (SEAM-06); no change … | Resolved | closed in draft |
| OD-BAK-07 | MD interface additions: `touched_keys` in outbox events, `retiring_since_ts` on reclamation candidates, and a `sub:u64` tuple suffix for `0xB0` kind … | (a) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BAK-08 | Bucket-scoped restore | (a); export/import covers selective copies | M2 | open |
| OD-BAK-09 | In-progress multipart uploads at restore | (a); documented S3 behaviour: clients restart uploads | M1 | open |
| OD-BAK-10 | Identity preservation at restore (the DR attestation part moved to OD-BAK-19) | (b) keep `RecordId`s (changed from (a)): SEAM-04 binds `record_id` into the header, the trailer and the AEAD associated data | M1 | open |
| OD-BAK-11 | Restoring an unsealed checkpoint | (a) | M1 | open |
| OD-BAK-12 | Full checkpoint duration vs snapshot-lease maximum (24 h) | (a), qualified in M2 against MVCC growth | M2 | open |
| OD-BAK-13 | Namespace lifecycle for staging and DR | Resolved (a): SEAM-02 §3.15, SEAM-03 §3.20 and SEAM-06 §3.17 step 1 enter `Restoring` at promotion | Resolved | closed in draft |
| OD-BAK-14 | Split of the shared `0x0080-0x009F` ID range | split as stated | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BAK-15 | Baseline export encryption | (a); (b) reserved for the confidential layer (API-C08) | M2 | open |
| OD-BAK-16 | Route names not in ADMIN (`N/imports`, fence-evidence sub-resource) | Resolved: names kept, registered in SEAM-17 §3.20 (`N/imports`, `N/restores/{restore_id}/fence-evidence`) | Resolved | closed in draft |
| OD-BAK-17 | Development destination on fsp01 | (a) first (no host change); (b) only with the operator's approval because fsp01 is shared | DEV-3 | open |
| OD-BAK-18 | CP-005 hosting | (a): outside the data-path failure boundary; revisit if the sync gate latency budget needs (b) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BAK-19 | Evidence that the old authority is fenced before DR promotion (shared with SEAM-06 OD-LK-22) | Accept (a)-(c), each with a security-administrator approval that is not the requester; never (d) … | M1 (with SEAM-06, SEAM-13) | open |
| OD-BAK-20 | Transport direction for CP-005 → kernel calls (`RecoveryHost`, `RestoreHost`, `ImportHost`) over `nvpv/1`; the same decision as SEAM-16 OD-EXT-29 (owner) | (a), as OD-EXT-29: provider-initiated `REQUEST`/`RESPONSE` (SEAM-16 §3.19.5) scoped to declared `host_methods[]` | M0 (with SEAM-16, OD-EXT-29) | interim (M0 freeze, 6 November 2026) |
| OD-BAK-21 | Where backup bodies are encrypted when `backup_encryption = Encrypted` | (b) if the per-object cost fits the M0 resource presets, else (a); never (c), to keep working keys … | M0 (with SEAM-15) | interim (M0 freeze, 6 November 2026) |
| OD-BAK-22 | Stage that qualifies recovery ordering and the transactional TiKV backup/restore path, which MVP §14 L1007 makes "part of the backup gate" | (a) for ordering and the whole-deployment TiKV path, re-run at M2 under the continuous profile | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BAK-23 | Are the namespace audit families `0x90`-`0x93` (SEAM-18 R1 sealed batches, stream heads, cursors) part of a namespace backup? | (a) no: the independent copy is SEAM-18 R2; (b) only if M0 review finds a namespace may run without an R2 sink | M0 (with SEAM-18) | interim (M0 freeze, 6 November 2026) |
| OD-BAK-24 | Operator-directed import from a confidential namespace into a baseline namespace | (a): refused | C-phase (with CONF C6) | open |

### SEAM-25 BIL: Billing, metering and rating ledger (CP-023)

Source: [SEAM-25 §12](SEAM-25-billing-metering.md#12-open-decisions). Skill: `nv-stx-seam-billing-metering`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-BIL-01 | Split of the SEAM-02 BAK/BIL ID range and prefixes | (a), matching the KEY/KMS split; SEAM-02 §3.2 already records the rows (OD-DM-20), to be confirmed … | M0 (with SEAM-24, SEAM-02) | interim (M0 freeze, 6 November 2026) |
| OD-BIL-02 | How nv-stx-lb counter checkpoints become durable | (a): one bounded write, no read, scoped by ServiceAssignment; keeps the LB without DB credentials … | M0 (with SEAM-03, SEAM-08) | interim (M0 freeze, 6 November 2026) |
| OD-BIL-03 | Ledger interval length | 1 h fixed per release (finer effective dates, bounded rows); reconsider at M3 scale tests | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BIL-04 | Month in pricing units | fixed 730 h; calendar presentation can be added as a display unit | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BIL-05 | Which 4xx responses are billable requests | authenticated 4xx except 403 and 429, published in the request-class table | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BIL-06 | Retroactive rate versions inside an open (unfinalized) period | forbid in M1; revisit with FF-013 | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BIL-07 | Default retention of billing records | 2,557 days default, minimum 400 days, configurable per deployment | M1 | open |
| OD-BIL-08 | Outbox headroom for capacity-reducing operations when the billable reserve is full | reserve 10% for deletes/aborts and management events, so capacity can still be reduced | M0 (with SEAM-03, SEAM-21) | interim (M0 freeze, 6 November 2026) |
| OD-BIL-09 | Package-declared plugin units (commercial packages) | broker counters only in M1; package units advisory until an admitted metering provider is specified | M1 | open |
| OD-BIL-10 | Invoice numbering | gap-free counter per prefix, assigned in the finalization transaction | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BIL-11 | Class-filtered outbox consumer and family-restricted reads for CP-023 | broker-side filter; requires SEAM-03 consumer registration fields `class_filter` … | M0 (with SEAM-03) | interim (M0 freeze, 6 November 2026) |
| OD-BIL-12 | `schema_id` allocation for BIL record bodies | `0x19xx` (seam number as high byte) unless SEAM-03 adopts a registry first | M0 (with SEAM-03) | interim (M0 freeze, 6 November 2026) |
| OD-BIL-13 | Display aliases (tenant/bucket/principal names) in exports | off; opt-in per export, scope-checked, never for restricted namespaces | M1 | open |
| OD-BIL-14 | Recurring fees on mid-period plan change | full fee by plan at period start in rating-v1; proration would be rating-v2 | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BIL-15 | Personal data in billing contacts after retention | redact contact fields, keep IDs and amounts | M1 | open |
| OD-BIL-16 | Kernel capture point for staged parts (SEAM-05 lists outbox events only for complete/abort) | evidence in the part-commit transaction (exact integration); SEAM-05 adds the transition | M0 (with SEAM-05) | interim (M0 freeze, 6 November 2026) |
| OD-BIL-17 | Time stamp of lifecycle evidence | Trusted time at begin with `CLOSING_GRACE_MS` (SEAM-21 uses `effective_ms`); any TiKV/PD commit-timestamp mapping is qualified in M0 first | M0 (with SEAM-06, SEAM-21) | interim (M0 freeze, 6 November 2026) |
| OD-BIL-18 | Who defines the `metering.evidence` payload and what CP-023 consumes. An earlier SEAM-21 §3.9.3 draft sketched a flat event (`event_id` from … | Closed (a): SEAM-05 §3.28 and SEAM-21 §3.9.2-§3.9.3 adopt the SEAM-25 payload; `ReconcileDelta` is defined | Confirm at M0 (with SEAM-21, SEAM-03) | closed in draft |
| OD-BIL-19 | Bound on unacknowledged LB counter checkpoints. An earlier SEAM-21 §3.9.4 draft let the LB hold "at most one unacknowledged interval"; this seam … | Closed (a): SEAM-21 §3.9.4 uses `MAX_UNACKED_CHECKPOINTS` (16) or 15 min | Confirm at M0 (with SEAM-21) | closed in draft |
| OD-BIL-20 | Billing periods. [ARCH] super administrators manage billing periods (ADMIN §7 L222); this seam fixes `BillingCycle::CalendarMonthUtc` | (a) for M1, keeping `BillingCycle` an append-only enum so (b) can be added without changing … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BIL-21 | Tenant "statements" (ADMIN §7 L222, L226) | (a): no new stored record or route family; the projection is derived from finalized documents | M0 (with SEAM-17) | interim (M0 freeze, 6 November 2026) |
| OD-BIL-22 | Billability of client retries given ADMIN §7 L233 "retries" | (a): every terminal external request counts; no durable ID links two client requests | M0 | interim (M0 freeze, 6 November 2026) |
| OD-BIL-23 | Source of `storage.versions` levels, which ADM does not count | (a): broker per-bucket count at the barrier (SEAM-03 `count_bucket_versions`, OD-MD-26, same default), ledger-derived level at transfers, no ADM reconciliation | M0 (with SEAM-21, SEAM-03) | interim (M0 freeze, 6 November 2026) |
| OD-BIL-24 | Storage levels after a restore promotion (SEAM-24 does not restore ADM counter families `0x60`-`0x63`) | (b): empty levels, a restore-rebaseline gap, then a rebaseline after SEAM-21's post-promotion reconciliation | M0 (with SEAM-24, SEAM-21) | interim (M0 freeze, 6 November 2026) |

### SEAM-26 NVP: NVIDIA platform software integration and resource ownership

Source: [SEAM-26 §12](SEAM-26-nvidia-platform.md#12-open-decisions). Skill: `nv-stx-seam-nvidia-platform`.

| ID | Question (abridged) | Recommended default (abridged) | Decide by | State |
|---|---|---|---|---|
| OD-NVP-01 | Where is ownership authoritative? MVP §6 L424 limits the shared infrastructure catalog to "only the minimum" … | (c), §3.6, if the M0 review accepts platform ownership as a record "needed to operate the … | M0 (with SEAM-03, SEAM-19, SEAM-06 … | interim (M0 freeze, 6 November 2026) |
| OD-NVP-02 | Which nv-stx process hosts the adapters? NVI §3 L123 requires the existing SDK/provider host and forbids a second integration daemon but never names … | (a): node lifecycle and service lifecycle are node-agent duties (MVP §3 L170); providers stay … | M0, decided jointly with SEAM-19 DEP … | interim (M0 freeze, 6 November 2026) |
| OD-NVP-03 | Management surface for ownership | Closed in draft (2 Nov 2026, WP-M0-04, SEAM-26 0.4): (a), node `/resource-ownership` + `S/config` section; generic core; SEAM-17 routes already registered | M0 (with SEAM-17) | closed in draft |
| OD-NVP-04 | Adapter crate location and naming | `providers/nvi-NN-<name>/`, package `nv-stx-nvi-NN-<name>`, `link-mode = "process"` | M0 (with SEAM-01) | interim (M0 freeze, 6 November 2026) |
| OD-NVP-05 | Granularity of `DeviceLifecycle` | One per card; components only as sub-delegations from that owner (prevents two owners racing on one … | M0 | interim (M0 freeze, 6 November 2026) |
| OD-NVP-06 | Effect of a non-firmware matrix dimension change on readiness | Demote claims and alarm; firmware/BSP/security changes block via SEAM-13 re-admission | M0 | interim (M0 freeze, 6 November 2026) |
| OD-NVP-07 | Proposal approval defaults and approval route | All classes `Disabled` by default; `OperatorApproval` by administrator, `Auto` only for `AddDenial`/`RequireStepUp`; approve/reject via SEAM-17 `POST /v1/operations/{operation_id}/approve` and `/reject` | M0 (with SEAM-17, SEAM-14) | interim (M0 freeze, 6 November 2026) |
| OD-NVP-08 | Cluster-wide propagation of advice | Node-local; cluster-wide only via AUZ policy change or an approved `AddDenial` proposal | M1 | open |
| OD-NVP-09 | Is the nv-stx release a matrix dimension? | Yes (stricter; any component change re-qualifies) | M0 | interim (M0 freeze, 6 November 2026) |
| OD-NVP-10 | Baseline observation mechanism | Closed in draft (2 Nov 2026, WP-M0-04, SEAM-26 0.4): (a), declaration + on-request bounded local read; no vendor API; generic core, the DTS static-pod read `bluefield` content | M0 | closed in draft |
| OD-NVP-11 | Freshness/expiry when the wall clock is unqualified (fsp01 clock > 1 year behind) | Monotonic receipt-age for expiry and replay windows; vendor timestamps advisory while LK time is … | M0 (with SEAM-06) | interim (M0 freeze, 6 November 2026) |
| OD-NVP-12 | Owners whose API lacks client correlation IDs | Declare `correlation_support`; `None` ⇒ operator-observed workflow only | M0 per adapter | interim (M0 freeze, 6 November 2026) |
| OD-NVP-13 | Matrix row storage and signing | Signed artifacts + import (aligns with OD-MGT-23) | M0 (with SEAM-17, SEAM-23) | interim (M0 freeze, 6 November 2026) |
| OD-NVP-14 | `ClockQualityObservation` type home | `nv-stx-types`, re-exported by `nv-stx-platform` and `nv-stx-locks`; the same decision as SEAM-01 OD-WS-20 (b) and OD-NVP-19 | M0 (with SEAM-01 OD-WS-20, SEAM-02, SEAM-06) | interim (M0 freeze, 6 November 2026) |
| OD-NVP-15 | May a `DrainServiceInstance` proposal that fails offline-safety escalate to isolation automatically? | No: reject; an administrator may request `IsolateNode` explicitly | M0 | interim (M0 freeze, 6 November 2026) |
| OD-NVP-16 | How nv-stx readiness is exported to DPF/Kubernetes | Qualify against the DPF 26.8 API in M0; whichever is supported without editing generated objects | M0 (needs DPF lab) | interim (M0 freeze, 6 November 2026) |
| OD-NVP-17 | Does any external controller manage the fsp01 kubelet/DTS pod? | Closed (2 Nov 2026, WP-M0-04, SEAM-26 0.4): none (standalone kubelet, static DTS pod; probe and post-upgrade records) ⇒ `platform-os` owner; `bluefield` only | M0 | closed |
| OD-NVP-18 | Unit/slice for adapters | `nvstx-prov.slice` with per-unit budgets from descriptors (no new slice) | M0 (with SEAM-19) | interim (M0 freeze, 6 November 2026) |
| OD-NVP-19 | Dependency direction of `nv-stx-platform` among L2 crates | (b), = SEAM-01 OD-WS-20 (b): `ResourceOwnerRef` and `ClockQualityObservation` in `nv-stx-types`; the only same-layer edge is platform → auth; see OD-NVP-14 | M0 (with SEAM-01 OD-WS-20, SEAM-02, SEAM-06, SEAM-14) | interim (M0 freeze, 6 November 2026) |
| OD-NVP-20 | Embedded compute-tray BF4: who owns `DeviceLifecycle`, `SteeringDomain` (flow rules, port configuration) and the recovery channels, and what may … | (b): keeps one owner per resource and lets maintenance observe the owner's tasks; (c) is not … | M0 embedded-feasibility record when … | interim (M0 freeze, 6 November 2026) |
| OD-NVP-21 | One profile-tagged SEAM-26, or a separate NVIDIA-platform seam later (D35) | Keep one document with the §3.31 scope table until the M0 freeze | M0 freeze | interim (M0 freeze, 6 November 2026) |

## Changelog

Since SEAM-01 0.5 this changelog records changes to this file's own structure only (a new seam, section or column).
A seam's version bump or open-decision change is recorded in that seam document's Changelog and nowhere here, so
changes to different seams never append to the same place (SEAM-01 INV-WS-47).

| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial registry: purpose and scope, services-to-seams matrix (including `nv-stx-helper`, `nv-stx-updater`, the `nv-stx-provider@*` processes, `nv-stx-frontend`, `nv-stx-tikv`/`nv-stx-pd` and the build tooling), registry table, dependency graph, conventions, change protocol, skill gate and the consolidated open decisions |
| 0.1 | 31 October 2026 | Resync after the cross-seam reconciliation. Section 9 recounted from every §12 (615 decisions: 579 open, 35 closed in draft, 1 retired; new Retired column) and its rows regenerated: added OD-MD-23/24, OD-LK-24, OD-RPC-18/19, OD-NET-23, OD-ID-23, OD-AUZ-27, OD-MGT-35/36, OD-DEP-29, OD-BAK-23/24, OD-BIL-22/23/24; closed OD-IO-19, OD-RPC-13, OD-NET-16, OD-KEY-19/21, OD-MGT-12, OD-DEP-27, OD-ERR-07/19, OD-KMS-18, OD-BAK-13/16, OD-BIL-18/19; retired OD-PF-09; refreshed changed defaults (among them OD-NET-16/19, OD-ADM-11, OD-IO-06/07, OD-ERR-06, OD-DM-05, OD-ID-11, OD-MGT-29, OD-NVP-14/19 = OD-WS-20 (b)). OD-BAK-20 and OD-EXT-29 stay open (one decision, owned by SEAM-16). Section 3: new "Main schemas" column, owning crates aligned with the headers (SEAM-01 nested-workspace roots, SEAM-19 `bom` module and readiness types, SEAM-26 shared types in `nv-stx-types`), consumers updated for OD-NET-23, OD-RPC-18, OD-KEY-19 and OD-AUZ-01. Section 2: console and verifier rows labelled "[PROPOSED] decision, named by product owner 31 Oct 2026"; cells aligned with §2 of SEAM-08 (note ³), SEAM-23 (CP-023 cluster rollout) and the HAProxy rows of SEAM-06, SEAM-15, SEAM-18, SEAM-22, SEAM-23 and SEAM-24. Section 4: acyclicity rechecked and stated. Section 8: gate-map state updated |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 1). Section 9 recounted (618 decisions: 582 open, 35 closed in draft, 1 retired; SEAM-02 21 (20 open), SEAM-03 26 (24 open)): added OD-DM-21 (exit from the SEAM-02 `dr_fenced` suspension reason; default: only through delete), OD-MD-25 (home of `PolicyGuardKey`/`PolicyGuardSet` for `nv-stx-metadata`, default `nv-stx-types`) and OD-MD-26 (`count_bucket_versions` under `MeteringReconcile`, paired with SEAM-25 OD-BIL-23, default (a); two adjudications both proposed OD-MD-25, which SEAM-14 already cites for the guard-key home, so the count takes the next free ID). Defaults refreshed: OD-MD-12 (`CredentialAnswer`), OD-MD-23 (C2 method 8), OD-BIL-23 (names the SEAM-03 count), OD-RPC-18 (now (b): no `nvrpc/1` broker service, service 5 `BROKER` reserved and unused) with OD-MD-09 and OD-NET-23, OD-EXT-27 (agent-to-provider `provider-mgmt/<cp>/mgmt.sock`, SEAM-12 0x0063), OD-MGT-19 (cross-card reach (i)), OD-MGT-29 (synced with SEAM-17 §12: Closed (d) on SEAM-16 §3.19.5 `BODY_FOLLOWS` + `DATA` 0x13 up to the family `body_bound`, 1 MiB / 4 MiB; counts unchanged), OD-AUZ-09 (generated `mgmt:` IDs keep SEAM-17's underscores), OD-AUZ-27 (signed with the minter's `svc` leaf, `authz-assertion`), OD-DM-17 (mint allowlist matches the SEAM-02 issuer column), OD-CON-19 (MGT kinds), OD-ADM-09 (`CapKind` 12 allocated in SEAM-14 §3.15). Section 2 note ³ and the section 3 SEAM-03 and SEAM-08 consumers follow OD-RPC-18 (b); the section 3 SEAM-19 row notes `ArtifactDigest` in `nv-stx-types` (SEAM-02 §3.7b) |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 2, `ProducerKind` on the CP-019 LB adapter): SEAM-03 §3.16 carries `producer_kind` as the `u8` SEAM-18 code (1 = `LbRelay`), and SEAM-08 C2 method 7, SEAM-25 §3.10 and SEAM-18 §3.18 mirror it. The §6 crate-metadata example's `seams-consumed` is now `["SEAM-02", "SEAM-20"]`. No OD added; section 9 counts unchanged. |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 3, `ProducerKind` integer encoding): SEAM-18 §3.18 no longer cites SEAM-25 `CounterCheckpoint` as a crate without an `nv-stx-telemetry` edge. `uint32` is the protobuf encoding of the code, and `nv-stx-billing` keeps the SEAM-01 §3.3 L1 edge to `nv-stx-telemetry` for its `ProducerKind` re-export. SEAM-18 §3.3/§11 and SEAM-25 §3.2 now state the edge as listed, and the SEAM-25 skill's drift note is removed. No OD, matrix or graph change; section 9 counts unchanged. |
| 0.1 | 31 October 2026 | Final resync after the cross-seam convergence (rounds 1-3). Section 9 recounted from every §12 by state: unchanged at 618 decisions (582 open, 35 closed in draft, 1 retired; 464 open decide by M0, 118 later), and every per-seam summary row and section 3 count still matches; the header row now also states the M0/later split. Every section 9 row was compared with its §12 row (same IDs, order and states); abridged cells refreshed where §12 carries more: OD-IO-06 (the 10 s supersession moved into the question; revocation stops windows and terminates), OD-RPC-19 (SEAM-25 still to confirm that a split checkpoint keeps its evidence semantics), OD-MD-26 (count duration measured in M1), OD-KEY-19 and OD-KEY-21 (decide-by names the co-deciding seams), OD-EXT-19 (decide-by adds SEAM-17). Section 3 header facts rechecked against every document header (owning crates, schemas, guarding skill, version, status): the SEAM-16 row now lists its tagged kernel modules and `nv-stx-types::processing` (OD-EXT-02); the SEAM-25 implementing module stays a non-owner (`providers/cp-023-admin` keeps `seams-owned = []`, SEAM-25 §3.2). No ID added, renumbered or reused. |
| 0.1 | 31 October 2026 | 31 October 2026: operator decision D24 recorded (single card, 1 TB NVMe development storage); header row and section 1 note "Operator decisions of 31 October 2026" link `PLANS/implementation/OPERATOR-DECISIONS.md` (D1-D24) and state the D24 reading for every seam (a §9 stage row, CT or OD needing more than one card, a BF4, a fabric or card-owned drives for a DEV stage is M0-M3 release-gate evidence on operator-provided hardware and never blocks development; development storage is `/mnt/kingston1tb`; its results are development storage evidence only); section 9 recounted from every §12: 618 decisions, 565 open (447 by M0, 118 later), 52 closed in draft, 1 retired; 17 closed by operator decision: OD-MD-20 and OD-PF-19 (D15), OD-MD-21, OD-PF-20 and OD-DEP-20 (D7, D24, superseding D5), OD-TR-10 and OD-FFI-14 (D13), OD-KMS-03 (D14), OD-RPC-03, OD-TOP-01, OD-NET-04, OD-ID-20, OD-ID-22, OD-MGT-30, OD-DEP-18, OD-DEP-28 and OD-KMS-17 (D16); section 3 counts and the section 9 summary rows for SEAM-03, -04, -08, -09, -10, -11, -12, -13, -17, -19 and -22 updated; abridged defaults refreshed for OD-FFI-04 (D11 development pin) and OD-DEP-29 (D20 working assumption). No ID added, renumbered or reused |
| 0.1 | 1 November 2026 | WP-M0-02: SEAM-01 at 0.2. Ten SEAM-01 decisions closed: OD-WS-01, -03, -06, -07, -08, -11, -12, -14 and -16 by WP-M0-02 with evidence, and OD-WS-15 by operator ruling of 1 November 2026 (`ring` only as a transitive dependency of third-party crates; INV-WS-11 amended). Recount 618 (555 open, 62 closed in draft, 1 retired; 437 decide by M0, 118 later). Section 3: `seam-catalogue.toml` and `cargo xtask check-seams` now exist. No ID added, renumbered or reused |
| 0.1 | 1 November 2026 | SEAM-16 moved to version 0.2 (WP-M0-15 deltas D-8 and D-7): the header "Seams" row and the section 3 version cell are updated, and the section 9 OD-EXT-18 abridged default now reads two typed generations, aligned with SEAM-05 OD-IO-22 (a). No OD opened, closed or retired; counts unchanged (618; SEAM-16 29, 28 open). The matrix, graph and owning crates are unchanged |
| 0.1 | 1 November 2026 | SEAM-19 0.2 and SEAM-17 0.2: the on-card debugger is GDB via the channel (operator answer, 1 November 2026; DEV-1 OQ-D1-05, DEV-2 Q3). SEAM-19 admits `debug-tool` (GDB `gdbserver`, built off card, development-only, channel-delivered) and adds `HelperAction::LaunchDebugger`, INV-DEP-50 and CT-DEP-59; SEAM-17 §3.18.4 `dev.processes.attach` queues it (stdio as SEAM-23 `DATA` frames on the attach stream; not a resident relay). Header and section 3 Version cells updated; `seam-catalogue.toml` and the owning crates' `SEAM_VERSION` constants moved to 0.2 in the same change. No OD added, closed or renumbered, so section 9 counts are unchanged by this change (rebased onto WP-M0-02: 618; 555 open, 437 by M0, 118 later; 62 closed in draft; 1 retired) |
| 0.1 | 1 November 2026 | SEAM-17 moved to version 0.3 (lane nv-stx3, WP-M0-14 Gate A/B default record R-1; rebased onto WP-D1-11's 0.2): OD-MGT-27's recommended default is now (b), an authenticated `/v1/health` (MVP §3 L185), with CT-MGT-70 appended. The header "Seams" row, the section 3 version cell and the section 9 OD-MGT-27 abridged default are updated; `seam-catalogue.toml` and `nv-stx-mgmt-api` `SEAM_VERSION` move to 0.3 in the same change. No OD opened, closed or retired, so section 9 counts are unchanged by this change |
| 0.1 | 1 November 2026 | WP-M0-07 slice 1: SEAM-20 and SEAM-02 at 0.2. OD-ERR-01 (a), OD-ERR-02 (a) and OD-DM-17 (crate edge (a), minting (c)) closed; header "Seams" and "Open decisions" rows, section 3 version and count cells, the section 9 summary rows and the three section 9 rows updated, and OD-DM-17 removed from the "closes only part of the question" examples. Recount after rebasing onto SEAM-17 0.3 and WP-M0-16's OD-KMS-25/26: 620 (554 open, 436 by M0, 118 later; 65 closed in draft; 1 retired). SEAM-20 §3.4 gains `effect_allowed` and `[[reserved]]` in the fragment format; main schemas unchanged (`schemas/errors/`). Matrix, graph and owning crates unchanged |
| 0.1 | 1 November 2026 | SEAM-01 0.3 (WP-M0-03 task 1, evidence contract; rebased onto SEAM-17 0.3 and WP-M0-07's SEAM-02/-20 0.2): §3.20 defines the run record `nv-stx.evidence.run.v1` (helper types, `ProbeRecord`, `observed_guard`, `harness_failure`, optional `labels` with `throttled` per operator decision D25), registers the shared `dev_limitations` vocabulary and states that a product failure is never relabelled (SEAM-01 owner review of #47); `cargo xtask evidence validate` now validates run records. Header and section 3 Version cells updated; `seam-catalogue.toml`, the SEAM-01 schema headers and the owning crates' `SEAM_VERSION` moved to 0.3 in the same change. No OD added, closed or renumbered, so section 9 counts are unchanged by this change (620; 554 open, 436 by M0, 118 later; 65 closed in draft; 1 retired) |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): header "Operator decisions" row and section 1 cite D1-D29 (OPERATOR-DECISIONS.md v1.1) with the D25-D29 reading and the reading-rule pointer; section 1's boot-SSD sentence and the OD-MD-21 / OD-DEP-20 cells add the development KMS state (D28 (a)); section 5's card versions and the OD-S3-24 / OD-KEY-22 / OD-EXT-05 / OD-EXT-25 cells follow the D26 pin. SEAM-10's OD-FFI-04 and OD-FFI-15 cells are left to SEAM-10's owner. No OD opened, closed or retired; counts unchanged |
| 0.1 | 1 November 2026 | SEAM-18 moved to version 0.2 (lane nv-stx3, WP-M0-14 Gate A/B default record R-2; rebased onto WP-D1-11, the SEAM-17 0.3 change, WP-M0-07 slice 1, whose recount stands, WP-M0-03's SEAM-01 0.3 and the D25-D29 sweep): OD-TEL-11 now names the owner of the persisted `boot_seq` (each producer process, at SEAM-19 `/var/lib/nv-stx/producers/<account>/boot-seq`), with CT-TEL-57 appended. SEAM-19 (0.3, after WP-D1-11's 0.2: §3.9 path row and rule, §3.3 account table, lb and storage `ReadWritePaths`) and SEAM-25 (0.2: `ProducerEpoch` sketch comment) changed with it. The header "Seams" row, the three section 3 version cells and the section 9 OD-TEL-11 abridged default are updated; `seam-catalogue.toml` and the owning crates' `SEAM_VERSION` constants (`nv-stx-telemetry` 0.2; `nv-stx-config`, `nv-stx-runtime`, `nv-stx-package` 0.3; `nv-stx-billing` 0.2) move in the same change. No OD opened, closed or retired, so section 9 counts are unchanged by this change. The matrix, graph and owning crates are unchanged |
| 0.1 | 1 November 2026 | SEAM-19 moved to version 0.4 (on top of WP-M0-14's 0.3; drafted as 0.3 and renumbered when #29 took 0.3) (WP-M0-08 task 2, artifact-container part, drafted by lane nv-stx4 for nv-stx review): `.nvx` v1, manifest core (`extensions` map, `build.records[]`, `provenance` field retired), DSSE encoding, trust-policy `policy_class` and the reserved `fixture-` key prefix, build-record binding; INV-DEP-51/52 and CT-DEP-60..62 added. OD-DEP-07, -08 and -09 closed in draft; OD-DEP-30 opened. Header "Seams" and "Open decisions" rows, the section 3 SEAM-19 row and the section 9 summary and SEAM-19 rows updated; recount (after WP-M0-07 slice 1, and with OD-DEP-30 closed in draft by nv-stx's review of #55) 621 decisions: 551 open (433 by M0, 118 later), 69 closed in draft, 1 retired (SEAM-19 30, 22 open, 21 by M0). Matrix, graph and owning crates unchanged; SEAM-16 OD-EXT-08 (a pointer to OD-DEP-07/08) follows after SEAM-16's open PR |
| 0.1 | 1 November 2026 | SEAM-20 0.3 (WP-M0-07, DEP registration): §3.6 classifies `DEP_DEPENDENCY_MISSING`, `DEP_PRIVILEGE_EXCEEDED` and `DEP_PRESET_UNFIT` and states the partial-registration rule; new fragment `schemas/errors/dep.v1.toml` (19 codes). Section 3 Version cell updated; `seam-catalogue.toml`, the SEAM-20 schema headers and `nv-stx-errors` `SEAM_VERSION` moved to 0.3 in the same change. No OD opened, closed or retired; counts unchanged |
| 0.1 | 1 November 2026 | Editorial (lane nv-stx, found by nv-stx7): the header "Seams" row now lists SEAM-20 at 0.3, as section 3 has since #71; #71 updated only the section 3 cell. No version, OD or count change |
| 0.1 | 1 November 2026 | SEAM-19 moved to version 0.5 (zero entry padding in `.nvx` v1, XO decision of 1 November 2026, drafted by lane nv-stx4 for nv-stx review): INV-DEP-53, CT-DEP-63 and OD-DEP-31 (open, decide by the M0 freeze: byte-canonical ustar headers) added; the same version folds in the D25 `BomLimits` amendment (information only, no thermal abort or start bar; INV-DEP-54, CT-DEP-64; no open decision changes). Header "Seams" and "Open decisions" rows, the section 3 SEAM-19 row, the section 9 summary SEAM-19 and All rows and the SEAM-19 list updated; recount 622 decisions: 552 open (434 by M0, 118 later), 69 closed in draft, 1 retired (SEAM-19 31, 23 open, 22 by M0); after rebasing onto WP-M0-16's OD-KMS-25 closure, 622: 551 open (433 by M0, 118 later), 70 closed in draft, 1 retired. Matrix, graph and owning crates unchanged |
| 0.1 | 1 November 2026 | SEAM-01 0.4 (lane nv-stx; operator decision, 1 November 2026 (D30)): the 14-day quarantine is removed from `cargo xtask check-deps`; INV-WS-38 and CT-WS-28 rewritten (classified third-party versions, no publication age); CT-WS-05 gains the `xtask ci` advisory canary. Header row and section 3 updated. No OD, matrix or graph change |
| 0.1 | 1 November 2026 | SEAM-16 moved to version 0.3 (WP-M0-15 slice 2 and the #34 review): `nvwk/1` `LAUNCH` frame (spawn nonce), `END_STREAM` flag, frame direction, stream and length rules, `Hello.features_required`, a capability body class (allow-list hook mask) and `EXT_WORKER_UNAUTHENTICATED`. The header "Seams" row and the section 3 version cell are updated; `seam-catalogue.toml` and the owning crates' `SEAM_VERSION` constants moved to 0.3 in the same change. No OD opened, closed or retired; counts unchanged (SEAM-16 29, 28 open). The matrix, graph, owning crates and gate paths are unchanged |
| 0.1 | 1 November 2026 | SEAM-16 OD-EXT-08 closed in draft, following its owner (SEAM-19 0.4 closed OD-DEP-07 and OD-DEP-08 in draft); this is the follow-up the SEAM-19 0.4 row names. SEAM-16 stays at 0.3: the row only mirrors its owner and changes no SEAM-16 contract. Header "Open decisions" row, the section 3 SEAM-16 count cell, the section 9 SEAM-16 summary row and the section 9 OD-EXT-08 row are updated. Recount from every §12 (after SEAM-19 0.5 and the OD-KMS-25 closure): 622 decisions, 550 open (432 by M0, 118 later), 71 closed in draft, 1 retired; SEAM-16 29, 27 open (18 by M0). Matrix, graph and owning crates unchanged |
| 0.1 | 1 November 2026 | SEAM-16 §12.1 adds M0 resolution proposals (P-01 to P-10 for the ten rows WP-M0-18 closes, plus a status table for the other eight open M0 rows), for nv-stx's review. Proposals only: no OD changes state and no contract text changes, so SEAM-16 stays at 0.3. The section 9 tables, the counts and the matrix are unchanged (recount still 622: 550 open, 71 closed in draft, 1 retired) |
| 0.2 | 1 November 2026 | Merge-safe registry (SEAM-01 0.5, INV-WS-47, CT-WS-41; super-tick order after build trains 1 and 2 dropped 8 of 9 contract PRs on this file). The header "Seams" and "Open decisions" rows no longer name versions or counts; section 3 drops its Version, Status and Open decisions columns; section 9 drops the per-seam summary table and its count prose; section 7 step 5 and this changelog say where a seam change records itself instead. Versions stay in each seam document and `seam-catalogue.toml`; counts come from the new `cargo xtask seam-status` (its totals matched the removed table: 622, 550 open, 71 closed in draft, 1 retired, 432 open by M0, 118 later). `check-seams` rejects any of these blocks coming back. The per-seam lists in section 9 stay. No seam document, OD, matrix or graph change |
