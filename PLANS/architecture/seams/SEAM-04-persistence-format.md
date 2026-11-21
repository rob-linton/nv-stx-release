# SEAM-04 On-disk XFS layout, record framing and EncodedStore

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-04 / persistence-format / PF |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-persistence-format/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-storage** (hosts the kernel guards and the CP-014 XFS provider that produces, reads, verifies, relocates and reclaims every on-disk structure; also hosts CP-009/010/011 transforms, CP-012 EC, CP-013 placement, CP-016 repair, CP-017 GC/compaction and CP-005 backup as trusted in-process providers); **nv-stx-agent** with its built-in management host (serves node `/storage-discoveries` and pool lifecycle routes, reports pool/device inventory, runs the proposed privileged provisioning helper; its own host journal must never live on a CP-014 pool); **nv-stx-lb** (never touches pools; receives only decoded, authorised bytes and non-authoritative placement hints; in combined profiles it shares the card but not the pool root); **nv-stx-kms** (supplies the wrapped-DEK/key-context content of the envelope extension for encrypted records only; never stores its own state on CP-014 pools); **nv-stx-verifier** (service name: [PROPOSED] decision, named by product owner 31 Oct 2026; admits the storage node identity before the kernel issues store capabilities to it; replacement cards and media get fresh identities); **nv-stx-console** (service name: [PROPOSED] decision, named by product owner 31 Oct 2026; distributes the signed CP-014/CP-012 provider packages and shows pool health through the management API; never receives segment bytes); **extension host and isolated plugin workers** (provider traits live behind the extension host; tenant workers never receive pool paths, locators or devices); **nv-stxctl** (`pool` lifecycle commands and read-only integrity inspection, `storage inspect`, through the management API); **nv-stx-plugin** and **pdk-mcp** (developer scenarios on the physical card: disposable development pool, format round-trip and recovery scenarios, development-only labelling of evidence); third parties: Linux XFS/VFS (fsync, openat2, project quotas), device firmware (flush/FUA, power-loss protection), TiKV/PD (stores locators, segment inventory and manifest page values through CP-019), NVIDIA DOCA erasure-coding/compress/aes-gcm (buffer operations only) |
| Owning crates | `crates/nv-stx-format/` (pure on-disk codecs, no I/O; `[package.metadata.nv-stx] seams-owned = ["SEAM-04"]`, `seams-consumed = ["SEAM-02", "SEAM-20"]`), `crates/nv-stx-encoded-store/` (`EncodedStore`/`ProtectionProvider`/`PoolLifecycle` traits, durability receipts, store scopes; `seams-owned = ["SEAM-04"]`; it also houses the type of SEAM-05's `ProtectionReceipt`, whose semantics SEAM-05 owns, per SEAM-01 §3.4). Primary implementation: `providers/cp-014-xfs-store/` (`seams-consumed` includes `"SEAM-04"`). Identity types (`RecordId`, `SegmentId`, `PoolId`, `AllocationId`, `EcGroupId`, `ManifestId`, tenant/namespace/security-domain/node/cluster IDs) and representation tags (`ReprTag`) are owned by `crates/nv-stx-types/` (SEAM-02); this seam owns only their on-disk placement and byte encoding |
| Consuming crates/services | `crates/nv-stx-kernel/`, `crates/nv-stx-object-io/`, `crates/nv-stx-metadata/`, `crates/nv-stx-transport/`, `crates/nv-stx-nvidia/`, `crates/nv-stx-telemetry/`, `crates/nv-stx-config/`, `crates/nv-stx-mgmt-api/`, `crates/nv-stx-admission/`, `crates/nv-stx-testkit/`; providers `cp-013-placement/`, `cp-015-nvidia-transport/`, `cp-019-tikv-metadata/` and `cp-005-backup/`, `cp-009-dedup/`, `cp-010-compression/`, `cp-011-crypto-at-rest/`, `cp-012-ec/`, `cp-016-repair/`, `cp-017-gc/` (directory names as fixed by SEAM-01 §3); `services/nv-stx-storage/`, `services/nv-stx-agent/`, `tools/nv-stxctl/`, `tools/nv-stx-plugin/` |
| Machine-readable schemas | golden fixtures under `schemas/formats/fixtures/pf/` |
| Planned schemas (created with the code that first needs them) | `schemas/formats/pf-codes.v1.toml` (PF-local code registry: record kinds, checksum, qualification, attachment, flush profile, lane and media classes, TLV types, `StorageFormatVersion` values; compression/encryption/chunking codes are consumed from SEAM-02's `schemas/records/dm/representation-codes.v1.json`), `schemas/formats/pf-pool-descriptor.v1.toml`, `schemas/formats/pf-allocation-descriptor.v1.toml`, `schemas/formats/pf-segment.v1.toml`, `schemas/formats/pf-record.v1.toml`, `schemas/formats/pf-manifest-page.v1.toml`, `schemas/formats/pf-ec-stripe.v1.toml`, `schemas/formats/pf-locator.v1.toml`, `schemas/records/pf-durability-receipt.v1.toml` (all to be created) |
| Architecture sources | MVP §1 (L10, L24, L40, L48, L50, L61), §2 (L70), §3 (L82, L155, L163, L183, L189, L212, L218, L222, L227, L232, L254), §4 (L302, L318, L323-L324, L333-L339, L349), §5 (L353-L379), §6 (L405, L413-L417, L428, L440-L442, L476-L477, L488, L494-L496), §7 (L528, L550), §8 (L576-L584), §9 (L590-L613), §10 (L617-L652, L678, L738, L746-L752), §11 (L756-L812), §12 (L884, L886, L900, L916), §14 (L1001-L1007), §16 (L1123), §17 (L1199-L1208), §18 (L1231-L1366), §19 (L1398, L1408), §20 (L1418-L1530), §21 (L1560-L1584), §22 (L1603-L1605, L1661), §23 (L1688, L1704, L1764); CPD §1 (L43-L63), §2 (L79), §4 (L149-L154), §5 (L187-L202), §6 (L248-L275); PDE §2 (L25-L41), §7 (L145-L149), §8 (L157, L164); ADMIN §1.1 (L21, L36), §9.3 (L296), §9.4 (L319, L324); MKT §1 (L46-L50), §3 (L74-L88, L125), §6 (L232, L244), §9 (L427-L428), §14 (L675), §17 (L755-L760); COV §2 (L38, L45, L63), §4 (L114, L117), §6 (L171); CONF §1 (L17-L74), §5 (L187-L212), §6 (L306), §7 (L316), §8 (L335), §10 (L363), §11 (L392), §12 (L416-L436), §14 (L533-L539); NVI §2 (L73, L97), §3 (L134), §4 (L142); CHECK (L11, L54, L101, L146-L147, L207, L229); DIST §2.2 (L69); PCFG §3 (L56), §4 (L95); FPC §2 (L38-L40), §5 (L96); FF (L108, L205-L208); FAI §9 (L147); additionally MVP §3 L82, §5 L369, §7 L550, §8 L578, §10 L712, L718, L750, §13 L979-L985, §18 L1316, L1335-L1337, §19 L1370, §21 L1566, L1576, L1580; ADMIN §1 L15, L17, §4 L138, §9.3 L295, §9.7 L366; MKT §3 L82, §6 L226, §7 L259, §9 L483; CPD §4 L181, §6 L267, §7 L289; PDE §6 L135, §8 L157; COV §9 L224-L228, §10 L240. Abbreviations beyond brief §2: FF = FUTURE-FEATURES.md, FAI = FUTURE-AI-DATA-CENTER-PLAN.md |

## 1 Purpose and boundary

This seam fixes everything that is written to, or read from, customer data XFS filesystems by nv-stx, and the
Rust contract (`EncodedStore`) through which the object engine reaches that persistence. It is the
"explicit raw/transformed persistence boundary" that M0 must review (MVP §21 L1570).

**What crosses the seam**

| Crosses | Direction | Notes |
|---|---|---|
| Encoded records (raw, compressed, encrypted) with explicit representation tags | object execution → `EncodedStore` → XFS | [ARCH] persistence receives raw or transformed records with explicit tags, opaque IDs and bounded operations (MVP §4 L335) |
| Durability receipts (PF-owned, §3.16) and protection receipts (type owned by SEAM-05 §3.11, returned by `ProtectionProvider`) | `EncodedStore` → kernel → metadata (via SEAM-03) | [ARCH] receipts only after the qualified XFS/device boundary (MVP §9 L595) |
| Record locators (opaque physical handles) | `EncodedStore` ⇄ metadata record directory | [ARCH] opaque namespace/chunk handles (MVP §4 L324); byte layout here, storage in SEAM-03 |
| Manifest page bodies | object-io ⇄ metadata or `EncodedStore` | [ARCH] paged immutable manifests (MVP §5 L375); page body codec here, key layout in SEAM-03 |
| Pool, allocation and segment descriptors | CP-014 ⇄ XFS; summaries to SEAM-11/SEAM-17 | [ARCH] pool descriptor and namespace allocation descriptors (MVP §5 L357) |
| Scoped store capabilities | kernel → CP-014 | [ARCH] the kernel retains scoped allocation capabilities and generation checks (MVP §5 L353) |
| Read-only integrity inspection reports | CP-014 → management API | [ARCH] read-only scoped segment/manifest inspection through approved handles (ADMIN §9.4 L319) |

**Explicit non-goals (owned by neighbours)**

- The PUT/GET/COPY/multipart ordering, crash states and publication transaction: SEAM-05 (IO). This seam
  supplies the "data durable" step and its receipts.
- Metadata key bytes, value envelopes and the record directory/segment inventory storage: SEAM-03 (MD). This seam
  defines the locator and page-body bytes those values carry.
- Placement decisions, pool weighting, tier selection, rack/failure-domain tags and topology generations: SEAM-11 (TOP).
- Transform algorithms (chunking/fingerprints, codecs, AEAD) and their provider traits: SEAM-16 (EXT) for the traits,
  SEAM-15 (KEY) for envelope semantics. This seam owns the on-disk bytes those transforms produce.
- Typed buffers, alignment and DMA lifetimes: SEAM-09 (TR). Replication messages between storage nodes: SEAM-08 (RPC).
- Error code names and retry classes: SEAM-20 (ERR). Process, UID, mount units and on-card paths for the service: SEAM-19 (DEP).
- Who owns a writable disk among nv-stx and NVIDIA/OEM software (SNAP/SPDK, DPF): SEAM-26 (NVP).

**Layering inside this seam** [PROPOSED]

```text
nv-stx-object-io (SEAM-05) ──calls──▶ ProtectionProvider (cluster: replicas now, EC in M2)
                                          │  fans out over SEAM-08/SEAM-09 to storage nodes
                                          ▼
                                     EncodedStore (node-local, implemented by CP-014)
                                          │  uses
                                          ▼
                                     nv-stx-format (pure codecs: descriptors, segments, records, pages, locators)
                                          │
                                          ▼
                                     XFS files under a verified pool root (openat2-confined)
```

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| nv-stx-storage: kernel (`crates/nv-stx-kernel/`) | Issues scoped store capabilities; validates receipts; commits locations and generations; orders destructive operations | Issue capabilities scoped to tenant/namespace/allocation/generation [ARCH] (MVP §5 L353); recheck reachability, retention and pins before any destructive op [ARCH] (MVP §10 L746); validate protection count/domains and topology generation at publication [ARCH] (MVP §11 L756) | Implement XFS persistence or baseline framing itself: both are extracted from the object engine into CP-014 [ARCH] (MVP §20 L1470-L1471); accept a provider receipt as proof of physical flush [ARCH] (MVP §20 L1440) |
| nv-stx-storage: CP-014 XFS provider (`providers/cp-014-xfs-store/`) | Implements `EncodedStore`: pool registration, segments, record framing, durability, reads, verification, relocation, reclamation, recovery | Frame, segment, checksum, allocate, write, flush, read [ARCH] (CPD §4 L154; COV §4 L114); verify ownership on every open/recovery [ARCH] (MVP §5 L357); prove torn-write detection, clearing/relabelling and the device flush boundary [ARCH] (CPD §4 L154) | Delegate raw paths/devices to tenant code [ARCH] (CPD §4 L154); redefine what durable means [ARCH] (MVP §20 L1496); call a KMS for raw records [ARCH] (MVP §10 L631) |
| nv-stx-storage: CP-009/CP-010/CP-011 transform providers | Produce transformed payloads and the representation tags and envelope extension that describe them | Record per-record codec/suite context [ARCH] (MKT §9 L427); record `none` for incompressible content [ARCH] (MVP §10 L635) | Be invoked as dummy pass-through for raw records [ARCH] (MVP §10 L631) |
| nv-stx-storage: CP-012 EC provider | Encodes/decodes stripes on buffers through the protected-record interface (M2) | Persist coding matrix/version, fragment order, lengths, checksums [ARCH] (MVP §11 L772) | Own durability or placement decisions; DOCA only computes parity [ARCH] (MVP §11 L770) |
| nv-stx-storage: CP-013 placement | Proposes pool/allocation targets and tiers | Propose; the kernel retains admitted topology/resources, namespace eligibility and protection constraints [ARCH] (CPD §4 L153; MVP §20 L1473) | Grant access to another namespace's allocation [ARCH] (MVP §5 L353) |
| nv-stx-storage: CP-016 repair, CP-017 GC/compaction | Plan scrub/repair/compaction/reclamation; call verify/relocate/reclaim with kernel-issued capabilities | Name exact generations in proposals [ARCH] (MVP §10 L746) | Delete without the kernel's scoped destructive capability [ARCH] (MVP §10 L746) |
| nv-stx-storage: CP-005 backup provider | Copies namespace-private records, manifests and transform descriptors | Copy only that namespace's records with explicit transform descriptors and required envelopes [ARCH] (MVP §14 L1005); preserve record identity and scope across reconnects and retries, and accept a destination receipt only after the destination's declared durability boundary [ARCH] (CPD §3 L121-L123) | Decrypt an encrypted source because backup selected `none` [ARCH] (MVP §14 L1001) |
| nv-stx-agent + built-in management host | Node `/storage-discoveries`, `S/storage-pools` routes (SEAM-17), inventory (SEAM-11), proposed provisioning helper | Keep its journal on the ordinary OS state area [ARCH] (ADMIN §1.1 L36); require an explicit provisioning policy to format/reclaim [ARCH] (ADMIN §9.3 L296) | Probe/format/mount customer storage in the empty core [ARCH] (MVP §3 L189); depend on CP-014/data XFS [ARCH] (ADMIN §1.1 L21) |
| nv-stx-lb | Ingress; relays bytes; holds namespace-keyed placement hints | Treat hints as non-authoritative [ARCH] (MVP §6 L487) | Open pool roots or segment files, hold locators [PROPOSED]; receive stored records: storage holders send raw/transformed records or EC fragments to the selected namespace worker, which verifies and decodes them [ARCH] (MVP §12 L900), and the LB relays only the worker's decoded, authorised response bytes [PROPOSED]; keep key material, plaintext or raw RDMA descriptors in its hints [ARCH] (MVP §12 L882) |
| nv-stx-kms | Supplies key context and wrapped DEKs for encrypted records via SEAM-15 | Only for selected key-using features [ARCH] (MVP §20 L1483) | Keep its key state on CP-014 pools: KMS state lives on independent DPU-local storage [ARCH] (MVP §10 L678) |
| nv-stx-verifier (name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Admits storage node/service identity (SEAM-13) | Admit before operational identity and key leases are issued [ARCH] (MVP §17 L1202); bind authenticated enrollment and device evidence before operational access [ARCH] (ADMIN §9.3 L295) | Be treated as attesting disk identity; media identity is verified by CP-014 [PROPOSED] |
| nv-stx-console (name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Signed package distribution for CP-014/CP-012 (SEAM-23); displays pool state through SEAM-17 | Carry provider packages and record rollout state [ARCH] (MVP §21 L1566) | Receive segment bytes, locators or payload in diagnostics [PROPOSED] |
| Extension host and isolated plugin workers | Provider traits hosted by the extension host; tenant workers see logical windows only | Run tenant code without pool access [ARCH] (MKT §14 L675) | Obtain raw XFS paths, devices or pool authority [ARCH] (MVP §5 L359; MKT §14 L675) |
| nv-stxctl | `pool` lifecycle commands and `storage inspect` (SEAM-17 §3.24.2) through the management API | Use the same management API [ARCH] (MVP §3 table L173) | Offer arbitrary file/block read/write [ARCH] (ADMIN §9.3 L296) |
| nv-stx-plugin, pdk-mcp | Developer scenarios on the physical card | Use real on-card XFS; label host-exported storage development-only [ARCH]/[PROPOSED] (PDE §2 L25; brief §6) | Substitute a host filesystem while claiming XFS [ARCH] (PDE §2 L25) |
| Linux XFS/VFS (third party) | Filesystem, allocator, journal | Provide fsync/fdatasync barrier semantics [ARCH] (CHECK L229) | Be relied on for reflink/clone sharing across namespaces [ARCH] (MVP §5 L375) |
| Device firmware/controller (third party) | Media | Honour flush/FUA; power-loss behaviour qualified [ARCH] (MVP §5 L355, L377) | Be trusted without qualification evidence: CP-014 must prove "the actual device flush boundary" [ARCH] (MVP §5 L355; CPD §4 L154) |
| TiKV/PD via CP-019 (third party) | Stores locators, segment inventory, manifest pages, stripe descriptors | Hold authoritative locations [ARCH] (MVP §6 L500) | Be exposed through segment access [ARCH] (MVP §5 L359) |
| NVIDIA DOCA EC/compress/aes-gcm (third party) | Buffer computation | Compute parity/reconstruction on buffers [ARCH] (MVP §11 L770) | Implement XFS; DOCA does not implement XFS [ARCH] (MVP §3 L155) |

## 3 Contract

### 3.1 Encoding conventions

| Rule | Tag | Source |
|---|---|---|
| All multi-byte integers on disk are little-endian, fixed width; every structure is encoded and decoded field by field (no `#[repr(C)]` transmute, no `bytemuck` casts of untrusted bytes) | [PROPOSED] | follows from identical format across Arm64 and x86_64 [ARCH] (CONF §7 L316) |
| Identity fields (tenant, namespace, security domain, record, segment, pool, allocation, node, cluster, manifest, EC group/stripe, staging lease) are the 16 canonical bytes of SEAM-02's `Id128` (all-zero is never a valid ID). An all-zero 16-byte field on disk means "absent" and is legal only in fields this document marks as zero-when-absent (locator kind 2 `pool_id`/`allocation_id`) | [PROPOSED] (width and encoding owned by SEAM-02) | OD-PF-01 |
| Generations, epochs, sequences, lengths and offsets are `u64`; arithmetic is checked | [ARCH] checked 64-bit-or-wider arithmetic; [PROPOSED] `u64` width | MVP §8 L582 |
| Integrity checksum is CRC32C (Castagnoli) over defined byte ranges; per-block table for payloads. CRC32C is an integrity check only: it is never a record identity, a dedup key or proof of authenticity | [PROPOSED] algorithm; [ARCH] "never use a noncryptographic checksum as the sole data identity" (MVP §10 L633) and "a checksum is not proof of cryptographic authenticity" (MKT §6 L244) | the architecture requires an integrity checksum without naming it (MVP §5 L375), see OD-PF-02 |
| Content-binding digests (seal index, manifest pages, EC group) are SHA-256; a raw EC stripe of a body of several stripes carries no group digest (zero; R-F q44, XO ruling of 17 November 2026, option (d); §3.12) | [PROPOSED] | OD-PF-02 |
| Record IDs are 128-bit values from a CSPRNG, never unkeyed content hashes | [ARCH] unique record/chunk IDs (MVP §5 L375; §10 L631) and, for the confidential layer, random opaque identifiers instead of unkeyed content hashes (CONF §5.2 L202); [PROPOSED] random 128-bit IDs in the baseline too | MVP §5 L375; CONF §5.2 L202 |
| Code value `0` in every enumerated code field (codec, suite, chunking, checksum, kind, state) means *invalid/missing* and is rejected; `none` has its own non-zero code | [PROPOSED] | enforces "never interpret missing as `none`" [ARCH] (MVP §4 L339) |
| No wall-clock time is used for ordering, expiry or validity in any on-disk structure; timestamps, if present, are informational | [PROPOSED] | card clock is unreliable (brief §6); clock rules are SEAM-06 |
| `StorageFormatVersion` u16: PF-owned registry value naming the cluster-pinned set of per-structure versions (v1 = pool 1, allocation 1, segment 1, record header 1, manifest page 1, locator 1, receipt 1); this is the value SEAM-02 `RequestContext.storage_format` carries and the value the §5 cluster write-format advance changes. Value 0 is invalid; values are registered in `pf-codes.v1.toml` and never reused | [PROPOSED]; the context carries a storage format version [ARCH] (CONF §1.2 L48) | SEAM-02 §3.13 (`storage_format`, "values owned by PF") |
| Page numbers inside a manifest are SEAM-02 `ManifestPageNo` (`u32`) wherever they appear on disk (page header, MANIFEST_BINDING TLV, interior entries), each followed by a reserved `u32` so 8-byte field alignment is kept | [PROPOSED] (type owned by SEAM-02) | SEAM-02 §3.5; SEAM-03 key family `0x20` (`page:u32`) |

```rust
// crates/nv-stx-format/src/lib.rs carries #![forbid(unsafe_code)] and pub const SEAM_VERSION: &str = "0.1";
// crates/nv-stx-format/src/ids.rs  (SEAM-04 encodes; SEAM-02 owns the types, brief §4 / SEAM-01)
// ID kinds from SEAM-02's registry: ManifestId 0x0007, RecordId 0x0008, SegmentId 0x0009,
// AllocationId 0x000A, EcGroupId 0x000B (called "stripe" below), SecurityDomainId 0x000C,
// NodeId 0x0010, ClusterId 0x0011, PoolId 0x0012, StagingLeaseId 0x0020 `sl` (the SEAM-03
// StagingLease `staging_id`, family 0x24). PF declares no ID type of its own: every kind is a
// SEAM-02 typed ID (`TypedId<K>` or a newtype over it), so no kind converts implicitly to another. Paths are the nv-stx-types crate
// root; the defining modules are SEAM-02 §3.18 `id`, `handle` and `topology` (OD-PF-01).
pub use nv_stx_types::{
    AllocationId, ClusterId, EcGroupId as StripeId, Id128, ManifestId, NamespaceId, NodeId,
    PoolId, RecordId, SecurityDomainId, SegmentId, StagingLeaseId, TenantId,
};
// ManifestPageNo: u32 (SEAM-02 §3.5). ProfileVersion: u64 generation (SEAM-02 §3.9).
// TrustClass: encoded on disk with its SEAM-02 DM-CBE variant code (1 trusted-infrastructure,
// 2 confidential-namespace). Module paths inside nv-stx-types are SEAM-02's.
pub use nv_stx_types::{ManifestPageNo, ProfileVersion, TrustClass};

/// PF-owned registry value carried by SEAM-02 `RequestContext.storage_format` (§3.1 table).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct StorageFormatVersion(pub u16);                  // 0 invalid; 1 = the v1 structure set
pub const STORAGE_FORMAT_V1: StorageFormatVersion = StorageFormatVersion(1);

/// Field-by-field codec helpers; never transmute. All-zero input is rejected by SEAM-02's
/// `from_bytes` except in fields declared zero-when-absent, which use `decode_optional_id`.
pub fn decode_id<T: From<Id128>>(b: &[u8; 16]) -> Result<T, FormatError>;
pub fn decode_optional_id<T: From<Id128>>(b: &[u8; 16]) -> Result<Option<T>, FormatError>;
// SEAM-04 INV-PF-34: record, segment and stripe IDs are minted from the OS CSPRNG by their
// issuing authority (SEAM-02 rule), never derived from content.
```

### 3.2 Pool discovery and registration

[ARCH] Each node discovers approved XFS mounts and registers them by filesystem UUID and physical device identity;
mount paths are configuration references, not identities; a missing mount must never cause writes into the empty
mountpoint (MVP §5 L357). [ARCH] Automated discovery is safe; formatting or reclaiming an occupied device needs an
explicit remotely supplied provisioning policy, and existing filesystems are never silently erased (MVP §5 L367;
ADMIN §9.3 L296). [ARCH] The empty core does not probe customer storage (MVP §3 L189).

**Discovery** [PROPOSED] runs only after the storage role and CP-014 are installed and enabled. It is read-only:

1. Enumerate XFS mounts from `/proc/self/mountinfo` (fstype `xfs`) and block devices from sysfs.
2. For each candidate, report the filesystem UUID and read the device identity (NVMe NGUID/EUI-64 and serial,
   SAS/SATA WWN and serial). [PROPOSED] (0.6; OD-PF-22 recommended default):
   - **Source.** Discovery takes the UUID from udev's probe: `ID_FS_UUID` in the udev record for the mounted device
     number (`/run/udev/data/b<maj>:<min>`), used only when that record also says `ID_FS_TYPE=xfs`, and labelled
     source `udev`. With no such record, or a value that is not a well-formed UUID, the UUID is reported **absent**,
     never guessed.
   - **No device access.** Discovery opens no block-device node, and nv-stx-storage holds no access to one.
   - **Authoritative read.** The superblock read that counts happens where the privilege already is: in the helper's
     provision, adopt and MountPool verbs (SEAM-19), which check the device against the provisioning policy (fs UUID
     plus device identity, INV-PF-22) before acting. A wrong or missing udev answer can therefore never cause a
     format, adoption or mount.
   - **After mounting.** The §3.4 pre-write check compares the mounted filesystem's UUID with `POOL.desc`. How
     nv-stx-storage reads that UUID without privilege is qualified on the card in M0.
3. Classify the attachment path. A device reached through a host-side storage service (for example NVMe-oF exported
   by the host, detected from the NVMe controller transport attribute; probe qualified in M0) is classified
   `development-only` [PROPOSED], because a host-owned path fails the all-on-BlueField condition [ARCH] (MVP §1 L48, §5 L355) (`bluefield` profile; `generic-host`: §3.24).
   The classification from the controller's `transport` attribute (one trailing newline stripped, then an exact,
   case-sensitive match) is [PROPOSED] (0.4); the value set is qualified on fsp01 in M0:

   | `transport` value | `attachment` | Discovery `qualification` |
   |---|---|---|
   | `pcie` | `dpu-pcie` (`bluefield` profile; `generic-host`: §3.24, OD-PF-23) | `unqualified` |
   | `rdma`, `tcp`, `fc` | `host-exported{transport}` | `development-only` (INV-PF-42) |
   | `loop` (nvme-loop: a software target in the same kernel, not a device; grouped here because it is not DPU-owned media) | `host-exported{loop}` | `development-only` |
   | any other value, or a device with no NVMe controller (SAS/SATA until the HBA probe is qualified in M0) | `unknown` | `unqualified` |

   Every row other than `pcie` fails closed: none can produce `production`. Discovery never reports `production` for
   any device. A pool becomes `production` only when a qualified flush profile is recorded for its device (§3.15,
   INV-PF-11, INV-PF-32), and that is never a discovery result. `dpu-pcie` and `dpu-hba` are the DPU-owned attachment
   values that SEAM-19 (INV-DEP-47, and the `qualification_eligible` row of its BOM rules) and SEAM-26 (field 11
   `qualification_eligible`) refer to. Those seams own that field, and this seam does not define it.

   **Read on fsp01** (card window 5, 1 November 2026, `evidence/runs/wp-m0-03-window-5-20261101/w51-sysfs-nvme.txt`):
   the boot NVMe controller reads `pcie` and the NVMe-oF data disk's controller reads `rdma`, as the table expects.
   `tcp`, `fc` and `loop` have not been read on a card; they fail closed whatever they turn out to be.

   [PROPOSED] (0.5) Reading the attribute from sysfs:
   - **Plain namespace.** When the block device's sysfs directory sits under its controller, the controller's
     `transport` is used.
   - **Multipath namespace.** When it sits under an `nvme-subsystem` device (fsp01's `nvme1n1` is
     `/sys/devices/virtual/nvme-subsystem/nvme-subsys1/nvme1n1`, with the path `nvme1c1n1` under controller `nvme1`),
     the transport comes from every controller in `/sys/class/nvme/` whose `subsysnqn` equals the subsystem's.
     - If all of them read `pcie`, the result is `pcie`.
     - If any other value is present, the result is the first such value in controller-name order, so one
       host-exported path makes the whole device non-DPU-owned.
     - If no controller matches, or `subsysnqn` is unreadable, the result is `unknown`.
   - **Stacked devices** (a non-empty `slaves/`: device-mapper, md) are not disks. An OS mount on one fails discovery
     (row below). An `xfs` candidate on one also fails discovery (`PF_IO`), because its device identity cannot be
     established, rather than being reported without one.
   - **Software block devices** under `/sys/devices/virtual/block/` (loop, ram, zram) are not candidates.
   - **Device identity** (step 2) for NVMe is the namespace's `nguid` when it holds 16 bytes that are not all zero
     (hexadecimal, `-`, `:` and space ignored). Otherwise the kind is "none", never a guessed identity. The serial
     comes from the controller, or the subsystem for a multipath head. The `nguid` format is qualified on the card in
     M0.
4. Look for `nv-stx/POOL.desc` under the mount; report `none`, `ours` (cluster ID matches), or `foreign`.
5. Emit a `StorageDiscovery` record to the management host (served as node `/storage-discoveries`, SEAM-17).

**Never candidates** for enrollment, whatever discovery reports:

| Excluded device or filesystem | Tag | Source |
|---|---|---|
| The device holding the card's root filesystem and the ordinary OS state area used by the management host journal. [PROPOSED] (0.4): this is the whole disk (all of its partitions) behind any mount at `/`, `/boot`, `/boot/efi`, `/var` or `/var/lib/nv-stx`, matched by device number from `/proc/self/mountinfo`; discovery reports it `excluded = RootOrOsState`. Discovery fails closed (`PF_IO`), never leaving the OS disk unexcluded, when an OS mount on a block device (device major ≠ 0, or a source naming a `/dev/` path, as btrfs does with its anonymous major-0 device) does not match a known disk, for example a device-mapper or btrfs root, until stacked and btrfs devices are resolved | [ARCH] the host uses ordinary OS state storage, not CP-014/data XFS; [PROPOSED] exclusion rule | MVP §1 L14; ADMIN §1.1 L21, L36; CPD §1 L45 |
| Compute-tray cache/boot drives in the embedded ingress profile: never implicitly enrolled | [ARCH] | MVP §3 L82; §18 L1316 |
| Any storage on an installed compute-tray DPU unless the operator explicitly enrols DPU-accessible storage for co-hosting and the complete resource gate passes | [ARCH] | MVP §19 L1370 |
| A device another admitted owner writes (SPDK/SNAP engine, DPF, another nv-stx pool) | [ARCH] | MVP §3 L212; NVI §2 L73; ADMIN §9.7 L366 |

Discovery output is reported, never acted on: listing a candidate changes nothing on disk (CT-PF-30) [ARCH] (MVP §5 L367).
[PROPOSED] (0.4) A candidate is an `xfs` mount whose mountinfo `root` field is `/`. A bind mount of a subdirectory is
never a candidate, because the fs UUID would then identify more than the pool's mount.

```rust
// crates/nv-stx-encoded-store/src/pool.rs
pub struct StorageDiscovery {
    pub mount_ref: String,              // configuration reference only, never an identity (INV-PF-10)
    pub fs_uuid: Option<ReportedUuid>,  // { uuid: [u8; 16], source: Udev }; None when udev has no record (0.6, OD-PF-22)
    pub device: DeviceIdentity,         // kind + bytes (NGUID/EUI-64/WWN, serial)
    pub attachment: Attachment,         // DpuPcie | DpuHba | HostExported{transport} | Unknown
    pub size_bytes: u64, pub free_bytes: u64,
    pub media_class: MediaClass,        // Nvme | Hdd | Ssd | Emmc  (guess; operator confirms)
    pub descriptor: DescriptorPresence, // None | Ours{pool_id, generation} | Foreign{cluster_id}
    pub occupied: bool,                 // non-nv-stx entries exist at the mount root
    pub qualification: Qualification,   // Production | DevelopmentOnly | Unqualified
    pub excluded: Option<Exclusion>,    // RootOrOsState | TrayCacheOrBoot | NotEnrolledForCoHosting | OtherOwner;
                                        // Some(_) ⇒ approve/provision/adopt are refused (INV-PF-44, INV-PF-45)
}
```

**Registration actions** (routes in SEAM-17: node `/storage-discoveries`, `S/storage-pools` and the super administrator's `/v1/system/storage-pools` [ARCH] (ADMIN §4 L138; §9.3 L296; COV §2 L38); actions per ADMIN §9.3 L296 [ARCH]: approve, provision, activate, drain, retire):

| Action | Precondition | Effect on disk | Tag |
|---|---|---|---|
| approve | discovery present; operator authorises | none | [ARCH] action exists (ADMIN §9.3 L296); no disk effect [PROPOSED] |
| provision (format) | explicit provisioning policy naming fs UUID or device identity; device not owned by another admitted owner (SEAM-26) | `mkfs.xfs` with the policy's parameters (reflink disabled, see OD-PF-10), mount, then pool root creation | [ARCH] explicit policy (MVP §5 L367); parameters [PROPOSED] |
| adopt (existing XFS) | approved; the provisioning policy names the fs UUID and device identity and asserts that nv-stx-storage becomes the sole writer of the device (no other process or service writes the filesystem); policy permits creating `nv-stx/` beside existing content | create `nv-stx/` pool root and `POOL.desc`; never delete or modify existing entries; their bytes are reported as unavailable capacity | [PROPOSED] (no silent erase [ARCH] MVP §5 L367; one owner per writable disk [ARCH] MVP §3 L212, ADMIN §9.7 L366) |
| activate | `POOL.desc` valid; flush profile known; recovery scan clean | pool accepts new allocations | [ARCH] lifecycle (MVP §5 L367) |
| drain | active | no new allocations; relocation moves records out via §3.18 | [ARCH] (MVP §5 L363, L367) |
| retire | drained: no live records, no pins | pool root removed only under a reclaim policy; descriptor marked retired | [ARCH] lifecycle; removal rule [PROPOSED] |

### 3.3 Pool lifecycle state machine

[ARCH] `discovered -> approved -> active -> draining -> retired`, with separate `degraded`, `read-only` and
`failed` states (MVP §5 L367). Transition triggers below are [PROPOSED]. [PROPOSED] The authoritative state is the
cluster routing state in metadata (SEAM-03), which the architecture defines as holding "approved volumes" [ARCH]
(MVP §6 L488); `POOL.desc` carries identity, not live state (OD-PF-17).

```mermaid
stateDiagram-v2
    [*] --> discovered: CP-014 discovery (read-only)
    discovered --> approved: approve (operator)
    approved --> approved: provision / adopt (explicit policy) writes POOL.desc
    approved --> active: activate (descriptor + flush profile + recovery scan ok)
    active --> draining: drain (operator or CP-013 proposal)
    draining --> retired: no live records, no pins, reclaim policy
    active --> degraded: device errors below fail threshold / scrub finds corruption
    degraded --> active: repaired and re-verified
    active --> read_only: high-water (SEAM-11 pool.high_water_pct) reached or ENOSPC
    read_only --> active: capacity restored below low-water (SEAM-11 pool.low_water_pct)
    active --> failed: mount missing, UUID/descriptor mismatch, XFS shutdown, fdatasync EIO
    degraded --> failed
    read_only --> failed
    failed --> active: remount + full verification + recovery scan + kernel reconciles storage generations (MVP §17 L1208)
    failed --> draining: operator decides to evacuate remaining replicas
    retired --> [*]
```

[ARCH] Shared filesystem shutdown, journal recovery, device failure and drain are correlated effects on every
resident namespace; separate allocation directories are not separate failure domains (MVP §5 L361). A pool entering
`failed` therefore reports every resident allocation as unavailable in one event (SEAM-18) [PROPOSED].

### 3.4 Pool root, path resolution and directory layout

```text
<mount_ref>/                                   XFS mount; identity = fs UUID + POOL.desc, never this path
  nv-stx/                                      pool root: owner = nv-stx-storage service UID, mode 0700
    POOL.desc                                  pool descriptor (4096 bytes, §3.5)
    LOCK                                       exclusive flock held by the one owning nv-stx-storage process
    a/<aa>/<allocation-id-hex>/                namespace allocation directory (aa = first byte of allocation ID)
        ALLOC.desc                             allocation descriptor (4096 bytes, §3.6)
        s/<ss>/<segment-id-hex>.seg            segment files (ss = first byte of segment ID, 256-way fan-out)
    q/                                         quarantine: files failing ownership verification; never read for data
    t/                                         temporary descriptor writes only (never payload)
```

| Rule | Tag | Source |
|---|---|---|
| No S3 names, tenant names, namespace names or bucket names appear in any path; only opaque hex IDs | [ARCH] keys are never local paths; [PROPOSED] opaque-only paths | MVP §7 L528; §5 L373 |
| Segment filenames are spread across hashed directories; no inode per S3 object | [ARCH] | MVP §5 L373 |
| CP-014 opens the pool root once with `O_PATH|O_DIRECTORY|O_NOFOLLOW` after verification, keeps the descriptor for the pool lifetime, and resolves every other path with `openat2` relative to it using `RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` | [ARCH] race-safe confined resolution; [PROPOSED] exact flags | MVP §5 L359 |
| Before the first write after start or remount: `statfs` type is XFS, the mount ID of the pool root equals the mount of `mount_ref`, the fs UUID equals the registered UUID, and `POOL.desc` matches cluster/node/pool IDs and the fs UUID; a pool registered `attachment = host-exported` whose `POOL.desc` says `qualification = production` is refused too (INV-PF-42, 0.4); any mismatch ⇒ pool `failed` (`PF_POOL_UNAVAILABLE`), zero writes | [ARCH] missing mount never causes writes; [PROPOSED] checks | MVP §5 L357 |
| `LOCK` is taken with an exclusive non-blocking `flock`; failure ⇒ pool `failed` (another owner) | [PROPOSED] | one owner per writable disk and one named storage owner per resource [ARCH] (MVP §3 L212; NVI §4 L142; ADMIN §9.7 L366) |
| Each allocation directory may carry an XFS project ID (`PROJINHERIT`) for project quotas; quotas bound use but are not a security boundary | [ARCH] quotas not a boundary; [PROPOSED] mechanism | MVP §5 L359 |
| Pool root mode 0700, files 0600, no ACL entries; tenant worker UIDs cannot traverse it; MAC profile in SEAM-19 | [ARCH] filesystem permissions/MAC; [PROPOSED] modes | MVP §5 L359 |
| Database files (TiKV WAL/SST) never live under a pool root reachable by segment access | [ARCH] shared database files are governed by MVP §6 | MVP §5 L359 |

### 3.5 Pool descriptor (`POOL.desc`)

[ARCH] Persist cluster ID, node ID, pool ID, media class and format version (MVP §5 L357). Remaining fields
[PROPOSED]. Fixed 4096-byte file, little-endian. Updated only by: write the new image to a fresh file in `t/`,
`fdatasync` it, `renameat` it over the target, then `fsync` the destination directory (the pool root for `POOL.desc`,
the allocation directory for `ALLOC.desc`) and `fsync(t/)`. A reader that finds a descriptor with a bad CRC uses no
fallback copy: the pool or allocation goes `failed`/quarantined and the operator decides.

| Off | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 8 | magic | `[u8;8]` | `b"NVSTXPOL"` |
| 8 | 2 | pool_format_version | u16 | 1 |
| 10 | 2 | fixed_len | u16 | 256 |
| 12 | 4 | required_features | u32 | unknown bit ⇒ reject pool (INV-PF-04) |
| 16 | 4 | optional_features | u32 | unknown bits ignored |
| 20 | 4 | reserved | u32 | must be 0 |
| 24 | 16 | cluster_id | id16 | [ARCH] |
| 40 | 16 | node_id | id16 | [ARCH]; rewritten only on verified adoption by a replacement node (§3.19) |
| 56 | 16 | pool_id | id16 | [ARCH]; random at provisioning/adoption |
| 72 | 16 | fs_uuid | `[u8;16]` | registration identity [ARCH] (MVP §5 L357) |
| 88 | 2 | media_class | u16 | 1 nvme, 2 hdd, 3 ssd, 4 emmc |
| 90 | 2 | qualification | u16 | 1 production, 2 development-only, 3 unqualified |
| 92 | 4 | record_alignment | u32 | bytes, power of two, ≥ 512, default 4096 |
| 96 | 4 | check_block_size | u32 | bytes, power of two, default 65536 |
| 100 | 2 | flush_profile_code | u16 | §3.15 |
| 102 | 2 | clone_policy | u16 | 1 = reflink disabled at mkfs, 2 = reflink present but banned in code (OD-PF-10) |
| 104 | 8 | pool_generation | u64 | bumped on adoption/descriptor change |
| 112 | 4 | device_identity_kind | u16+u16 | kind, length |
| 116 | 60 | device_identity | bytes | NGUID/EUI-64/WWN + serial |
| 176 | 16 | provisioning_policy_id | id16 | the policy that formatted/adopted it |
| 192 | 8 | descriptor_seq | u64 | monotonic |
| 200 | 56 | reserved | | zero |
| 256 | ≤3836 | TLV area | §3.9 TLVs | optional extensions |
| 4092 | 4 | crc32c | u32 | over bytes 0..4092 |

**TLV area of a header image** [PROPOSED] (0.2; lane nv-stx rulings on #57, 1 November 2026). This applies to
`POOL.desc`, `ALLOC.desc` (§3.6) and the segment header block (§3.7), none of which has a TLV-length field.
- The reader verifies the image CRC at 4092 first.
- TLVs are then read from `fixed_len`. The area ends at the first 8-byte TLV header that is all zero, and every
  byte from there to 4092 must be zero.
- TLV type 0 is never a TLV; padding is zero; a TLV must end before 4092.
- A CRC-valid image that breaks one of these rules was written that way: it is malformed and rejected with
  `PF_FORMAT_UNSUPPORTED`, never torn (§6).
- Only a TLV that runs past 4092 (length evidence) is `PF_TORN_RECORD`.
- Writers zero-fill.

**Classification of every image rule** [PROPOSED] (0.3; the principle lane nv-stx ruled on #72: only evidence of an
incomplete write makes a structure torn). This covers `POOL.desc`, `ALLOC.desc`, the segment header and the seal
block (§3.7).
- An image that is not 4096 bytes, or whose CRC fails, is incomplete: `PF_TORN_RECORD` or `PF_CHECKSUM_MISMATCH`.
- For the seal block alone, the CRC and the magic together decide whether the last 4 KiB is a seal block at all, so
  a wrong magic there is `PF_TORN_RECORD`: the segment is open (§3.7).
- Every other rule broken in a CRC-valid image is `PF_FORMAT_UNSUPPORTED`, including a wrong magic in `POOL.desc`,
  `ALLOC.desc` or the segment header. Their location comes from a path, and the CRC span (bytes 0..4092) does not
  depend on the magic. A torn result would make `POOL.desc` read as absent, or put a CRC-valid segment on the
  truncation path (lane nv-stx's ruling on #113). The rest includes:
  - reserved bytes set;
  - an all-zero identity field;
  - the PROFILE_CONTEXT rules (flags, exactly one, length, profile_id, trust_class, reserved bytes);
  - `target_size_bytes` 0;
  - flush profile 99 on a production pool;
  - `device_identity_kind` against an empty identity, and non-zero bytes after the identity.

### 3.6 Allocation descriptor (`ALLOC.desc`)

[ARCH] Namespace-owned allocation descriptors persist immutable tenant/namespace ID, allocation ID and generation;
a whole filesystem is never assigned per namespace (MVP §5 L357, L361). [ARCH] Allocations are created lazily; small
namespaces must not preallocate large empty files (MVP §6 L440). Layout [PROPOSED], same update protocol as `POOL.desc`.

| Off | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 8 | magic | `[u8;8]` | `b"NVSTXALC"` |
| 8 | 2 | alloc_format_version | u16 | 1 |
| 10 | 2 | fixed_len | u16 | 160 |
| 12 | 4 | required_features | u32 | |
| 16 | 4 | optional_features | u32 | |
| 20 | 4 | xfs_project_id | u32 | 0 = none |
| 24 | 16 | allocation_id | id16 | random |
| 40 | 16 | pool_id | id16 | must equal `POOL.desc` |
| 56 | 16 | tenant_id | id16 | immutable |
| 72 | 16 | namespace_id | id16 | immutable |
| 88 | 8 | allocation_generation | u64 | from the kernel capability; bumped on fencing/relabel |
| 96 | 8 | segment_generation_reserved_to | u64 | high-water of reserved segment generations (reserved in blocks of 1024) |
| 104 | 2 | state | u16 | 1 active, 2 draining, 3 retiring |
| 106 | 2 | reserved | u16 | |
| 108 | 4 | reserved | u32 | |
| 112 | 16 | granted_by_capability | id16 | audit link to the kernel capability |
| 128 | 8 | descriptor_seq | u64 | |
| 136 | 24 | reserved | | zero |
| 160 | … | TLV area | | |
| 4092 | 4 | crc32c | u32 | |

The TLV area follows the §3.5 header-image rules [PROPOSED] (0.2).

### 3.7 Segment files

[ARCH] Immutable, append-oriented segment files with bounded size, initially 256 MiB to 1 GiB for evaluation; each
contains independently addressable chunk records; small objects are packed together (MVP §5 L373). [ARCH] Segment
files contain data from one namespace only (MVP §5 L375). [PROPOSED] A segment additionally holds a single security
domain (OD-PF-04) and is written by exactly one write lane.

**Write lanes** [PROPOSED]: one open segment per `(node, pool, allocation, security_domain, lane_class)`.
`lane_class`: 1 small/active-ingest, 2 large-sequential, 3 manifest/descriptor records, 4 EC fragments (M2),
5 compaction output. Idle lanes seal after 60 s (OD-PF-16) so fds and preallocation stay bounded.

**Stream lanes** [PROPOSED] (0.14, PILOT; the XO's GO of 6 November 2026): a `WriteBatch` may name a `stream`, the
writer's `StagingLeaseId`. Its records then go to a lane keyed by the tuple above plus that stream, so every segment
the stream opens holds only that stream's records; a batch naming a stream must carry only records of that lease
(otherwise `PF_OWNERSHIP_MISMATCH` before any I/O). SEAM-05 uses it for a PUT of more records than one manifest page,
so that the PUT's segments can be reclaimed whole if it is abandoned before publication (§3.18 "Abandoned stream
segments"). `EncodedStore::release_stream` ends the stream's lanes; a stream lane is never reused after it. A stream
segment is an ordinary segment on disk: no byte, header field or code changes. Each one takes a segment generation,
so a stream burns at least one generation (INV-PF-51).

**File layout**

```text
offset 0        +-------------------------------+
                | segment header block (4096 B) |
4096            +-------------------------------+
                | unused gap                    |   only when record_alignment > 4096
F               +-------------------------------+   F = first_record_offset
                | record 1 span (aligned)       |
                | record 2 span (aligned)       |
                | ...                           |
                | seal index record (kind 5)    |   only when sealed
                +-------------------------------+
end-4096        | seal block (4096 B)           |   only when sealed
                +-------------------------------+
```

**First record offset** [PROPOSED] (0.9). The first record span of a segment starts at
`first_record_offset = max(4096, record_alignment)`. This is the smallest multiple of the segment's `record_alignment`
that is not inside the header block (§3.8 "every record starts at a multiple of `record_alignment`").
- For an alignment of 512..4096 it is 4096, so the layout is the one every earlier version described.
- For an alignment of 8192..65536 (§3.22) it is the alignment itself. The bytes in `[4096, first_record_offset)` carry
  no structure: writers leave them unwritten, and readers, recovery (§3.19) and inspection (§3.20) never read or
  check them.
- A record span, a seal index record or a locator offset below `first_record_offset` is `PF_FORMAT_UNSUPPORTED`
  (§3.14, `verify_seal`).

No byte layout changes and no format version changes (§5). The two cases:
- For an alignment up to 4096, `first_record_offset` is the 4096 every earlier version used.
- For a larger alignment, 0.8 described no layout that could hold: a record at 4096 is not a multiple of the
  alignment. The only segment writer, the CP-014 lane, refused to create such a segment, so none exists on disk.

**Segment header block** [PROPOSED]

| Off | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 8 | magic | `[u8;8]` | `b"NVSTXSEG"` |
| 8 | 2 | segment_format_version | u16 | 1 |
| 10 | 2 | fixed_len | u16 | 192 |
| 12 | 4 | required_features | u32 | |
| 16 | 4 | optional_features | u32 | |
| 20 | 4 | record_alignment | u32 | copy of pool value at creation |
| 24 | 4 | check_block_size | u32 | copy of pool value at creation |
| 28 | 4 | reserved | u32 | |
| 32 | 16 | segment_id | id16 | random |
| 48 | 16 | pool_id | id16 | |
| 64 | 16 | allocation_id | id16 | |
| 80 | 16 | tenant_id | id16 | [ARCH] one namespace |
| 96 | 16 | namespace_id | id16 | [ARCH] one namespace |
| 112 | 16 | security_domain_id | id16 | [PROPOSED] one domain |
| 128 | 8 | segment_generation | u64 | from the allocation's reserved block; copied into every record |
| 136 | 8 | allocation_generation | u64 | |
| 144 | 8 | target_size_bytes | u64 | sealing threshold |
| 152 | 2 | media_class | u16 | |
| 154 | 2 | lane_class | u16 | |
| 156 | 4 | reserved | u32 | |
| 160 | 16 | created_by_node_id | id16 | |
| 176 | 8 | writer_epoch | u64 | the writing node's placement epoch (SEAM-11 row of the SEAM-06 §3.3 registry) at segment creation; PF defines no lane or segment epoch of its own |
| 184 | 8 | reserved | u64 | |
| 192 | … | TLV area | | profile context TLV (§3.9) |
| 4092 | 4 | crc32c | u32 | |

**Seal index record** (record kind 5) payload: `magic b"NVSTXSIX"`, `version u16`, `reserved u16`,
`entry_count u32`, `segment_id`, `segment_generation u64`, `sealed_length u64` (offset where the seal index record
starts), `digest [u8;32]` (SHA-256 over the entry array), then entries of 40 bytes:
`record_id [16] | offset u64 | span u32 | kind u16 | flags u16 | prefix_crc32c u32 | payload_crc32c u32`.
The header block's TLV area follows the §3.5 header-image rules. No entry `flags` bit is defined in v1, so a set bit
in a digest-verified index is `PF_FORMAT_UNSUPPORTED` (§5) [PROPOSED] (0.2).
The seal index record belongs to no upload, but no record header carries a zero ID (§3.8, INV-PF-34), so its
`staging_lease_id` is the seal record's own random `record_id`, which no StagingLease row holds; recovery never
publishes a kind-5 record (CP-014 `lane.rs` `seal()`, #2411) [PROPOSED] (1.0, 15 November 2026).

The seal index is decoded only from the payload of a complete kind-5 record (§3.8), so its bytes were written as they
are [PROPOSED] (0.3, the principle ruled on #72):
- A set `reserved` u16, a wrong magic and an `entry_count` that disagrees with the payload length are all
  `PF_FORMAT_UNSUPPORTED`. None of them locates or identifies bytes a check depends on: the payload length belongs to
  the verified record, and the entry array's own check is the digest (lane nv-stx's review on #113).
- The digest covers only the entry array; the header bytes are protected by the enclosing record's framing. A torn
  kind-5 record fails its own framing (`PF_CHECKSUM_MISMATCH` or `PF_TORN_RECORD`) and never reaches the seal-index
  decoder.

**Torn or unsupported: which field decides** [PROPOSED] (0.3, the reviewer's test on #113):
- A field that locates or identifies the bytes a CRC or digest covers makes a bad value torn, because then the check
  itself proves nothing. Examples:
  - the record-prefix length fields and magic, checked before the CRC;
  - the trailer magic;
  - the seal-block probe (CRC and magic), which decides whether a segment is sealed at all.
- A field that sits inside bytes a check has already verified was written as it is, so a broken rule there is
  `PF_FORMAT_UNSUPPORTED`. Examples:
  - the seal-index magic and `entry_count` inside a verified kind-5 payload;
  - the magic of `POOL.desc`, `ALLOC.desc` and the segment header after the image CRC;
  - the manifest-page magic after the page CRC.

  These structures are located through a path or a verified reference, and a fixed span does not depend on their
  magic.
- This matters for recovery: a torn segment is truncated and treated as open, while an unsupported one is reported and
  left alone (§3.19 step 3). Classing a fault in a sealed segment as torn would put its durable records in the
  truncation path.

**Seal block** (last 4096 bytes): `magic b"NVSTXEND"`, `version u16`, `reserved u16+u32`, `seal_index_offset u64`,
`seal_index_span u32`, `reserved u32`, `sealed_length u64`, `segment_id`, `segment_generation u64`, zero fill,
`crc32c u32` at 4092. Sealing truncates the file so the seal block ends the file, releasing unused preallocation
[PROPOSED]. A segment without a valid seal block is *open* (or torn) and is handled by recovery (§3.19).

**What makes a seal block valid** [PROPOSED] (0.3, the principle ruled on #72):
- The image CRC and the magic decide whether the last 4 KiB is a seal block at all. If either fails, the segment is
  open, and recovery scans it.
- Once both hold, the block was written by a sealing writer, and each of these is `PF_FORMAT_UNSUPPORTED`:
  - a set reserved field or a non-zero zero fill;
  - any `verify_seal` disagreement among the verified header, seal block and seal index: another `segment_id` or
    `segment_generation`, `sealed_length` against `seal_index_offset`, alignment, the seal block not ending the file,
    a kind-5 entry, a zero entry `record_id`, misaligned or overlapping entries, an entry beyond `sealed_length`.
- Recovery stops on such a segment with a report. It is never reopened, truncated or resealed (§3.19).

**Segment state machine** [PROPOSED]

```mermaid
stateDiagram-v2
    [*] --> creating: O_CREAT + O_EXCL, write header, fdatasync, fsync(dir)
    creating --> open: header durable
    open --> open: append records + group fdatasync
    open --> sealing: target size reached / idle timeout / drain
    sealing --> sealed: seal index + seal block + fdatasync
    open --> poisoned: fdatasync or write error
    poisoned --> sealed: truncate to synced_len (end of the contiguous receipted prefix), write seal, fdatasync
    poisoned --> quarantined: sealing fdatasync fails too (pool goes failed; next start runs recovery)
    sealed --> compaction_source: CP-017 relocation plan accepted by kernel
    compaction_source --> retiring: kernel committed new locations
    sealed --> retiring: no live records (whole segment dead)
    retiring --> deleted: kernel reclaim capability after pins/reads/backups drain, then unlink + fsync(dir)
    open --> quarantined: ownership mismatch
    sealed --> quarantined: ownership mismatch
```

**Preallocation** [PROPOSED]: CP-014 preallocates a non-stream lane's segment by writing zeros ahead of its records
("zero-ahead"), never with `fallocate`: an append changes the file size and allocates, so a record's `fdatasync` also
commits the filesystem journal, and `fallocate` leaves unwritten extents whose conversion still logs; an overwrite
inside written extents below EOF needs no metadata (development measurements, 7 November 2026, `fdatasync` p50 after
one record write, append / `fallocate` / pre-zeroed: EC2 gp3 ext4 4.37 / 4.23 / 1.66 ms at 64 KiB; fsp01 XFS 1.19 /
1.17 / 0.48 ms). Never the full segment up front, so small namespaces do not hold large empty files [ARCH] (MVP §6 L440).
- A per-lane background zeroer, off the PUT path, writes one step of zeros ahead of the reserved end: 4 MiB, doubling
  to 64 MiB, capped at `target_size_bytes`; at most two steps (128 MiB) ahead of a lane's records. It starts only
  on the lane's first record whose span is at most 2 MiB (lazy, MVP §6 L440; larger records are writeback-bound).
- Stream lanes (§3.7, 0.14) never zero ahead.
- Each step is written through the zeroer's own open of the segment (`O_DIRECT`, else a separate buffered open) and
  made durable by its own `fdatasync` before any record counts on it. The zeroer never shares an open file
  description with the lane writer: a shared one could let its `fdatasync` consume a record's write-back error
  (INV-PF-11, INV-PF-12). INV-PF-11 stays per record: a record written into zeroed space is durable only by its own
  covering `fdatasync`; the zero sync matters only for the gain.
- The zeroer claims its range before writing, starting at the first 4 KiB boundary at or after the end of every
  reserved span, so no page is shared between the buffered record path and the `O_DIRECT` zero path; a writer whose
  spans reach into a claim waits for it. Zeros never overlap a record.
- A zeroing failure ends zero-ahead for that lane, with no retry and no poison (the zeros are not records).
- No structure changes: the file length of an unsealed segment is its written-ahead end (no header field, no format
  version). Sealing (S8) truncates the tail as this section already says.
- The stale-byte rule (§3.18) holds: zeros are spans CP-014 wrote whole.

**End of log for the reclaim scan** [PROPOSED]: the reclaim scan (`scan_segment`, which feeds dead-segment reclaim
and `release_stream`) ends the log cleanly at the first undecodable prefix only when every byte from there to EOF is
zero (a pure zero-ahead tail). Any non-zero byte in that range — a torn record, a CRC-valid but unsupported record, a
record past a zero gap — and a record whose span runs past EOF leave the scan not clean: the segment is reported and
never reclaimed. A payload that happens to hold bytes resembling a record prefix fails safe the same way (not clean,
reported, never cut).

**Poisoned segments** [PROPOSED]: after a failed write or `fdatasync`, page-cache contents no longer prove what is on
the medium (a failed `fdatasync` can leave pages marked clean that never reached the device), so CP-014 never
"verifies" unsynced records by reading them back. It truncates to the in-memory `synced_len`, the end of the
contiguous prefix covered by the last successful `fdatasync` (§3.15 step 5), seals, and opens a new segment.

### 3.8 Record framing

[ARCH] A record contains format and representation versions, logical length, stored length, tenant ID, namespace
ID, security-domain ID, unique record/chunk ID, integrity checksum and segment generation; compression is explicitly
`none` or a selected codec/version; encryption is explicitly `none` or a selected suite/version with key reference,
envelope and nonce/tag as applicable (MVP §5 L375). [ARCH] Raw records allocate no payload DEK, envelope or key-cache
entry (MVP §5 L375). [ARCH] Logical lengths are recorded before padding (MVP §9 L609). [ARCH] Framing and checksums
remain necessary for durable storage and imply neither deduplication nor encryption (MVP §5 L375).

[ARCH] The fixed transform order is: logical bytes -> bounded framing/chunking -> deduplication (if selected) ->
compression (if selected) -> encryption (if selected) -> replication or EC -> durable XFS records (MVP §10
L624-L628). A record header therefore describes, in order, the chunking that bounded the payload, the codec applied to
the chunk and the suite applied to the codec output; `stored_length` is the length after the last applied stage and
`logical_length` the length before the first.

**Record span** (every record starts at a multiple of `record_alignment`, the first at the segment's
`first_record_offset`, §3.7):

```text
+--------------------------------------------+  record offset (aligned)
| fixed header (192 B)                        |
| TLV extension area (0..n, 8-byte aligned)   |  total_header_len covers fixed + TLVs
| block checksum table (4 B x n_blocks, pad8) |  n_blocks = ceil(stored_length / check_block_size), 0 if stored_length = 0
+--------------------------------------------+  = prefix (prefix_len)
| payload (stored_length bytes)               |
| zero padding                                |
| trailer (48 B)                              |  at span_len - 48
+--------------------------------------------+  span_len = align_up(prefix_len + stored_length + 48, record_alignment)
```

**Fixed header (192 bytes)** [PROPOSED layout; field set [ARCH] as cited above]

| Off | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 8 | magic | `[u8;8]` | `b"NVSTXREC"` |
| 8 | 2 | header_format_version | u16 | 1 [ARCH format version] |
| 10 | 2 | fixed_header_len | u16 | 192 |
| 12 | 4 | total_header_len | u32 | fixed + TLV area, multiple of 8 |
| 16 | 4 | required_features | u32 | §3.10 |
| 20 | 4 | optional_features | u32 | §3.10 |
| 24 | 2 | record_kind | u16 | §3.10 |
| 26 | 2 | representation_version | u16 | version of the code registry in force [ARCH representation version] |
| 28 | 2 | chunking_code | u16 | SEAM-02 `ReprTag.code`, family 0x03 (§3.10); version at offset 156 |
| 30 | 2 | checksum_code | u16 | 1 = crc32c-blocked |
| 32 | 16 | tenant_id | id16 | [ARCH] |
| 48 | 16 | namespace_id | id16 | [ARCH] |
| 64 | 16 | security_domain_id | id16 | [ARCH]; the bucket encryption-profile domain, including the `none` domain |
| 80 | 16 | record_id | id16 | [ARCH] unique (MVP §5 L375); random [PROPOSED] |
| 96 | 16 | allocation_id | id16 | physical (excluded from AAD) [ARCH allocation ID in records, MVP §5 L357] |
| 112 | 8 | allocation_generation | u64 | physical (excluded from AAD) |
| 120 | 8 | segment_generation | u64 | physical (excluded from AAD) [ARCH] |
| 128 | 8 | logical_length | u64 | bytes before any transform and before padding [ARCH] |
| 136 | 8 | stored_length | u64 | exact payload bytes on disk [ARCH]; for AES-GCM equals ciphertext without tag |
| 144 | 2 | compression_code | u16 | SEAM-02 `ReprTag.code`, family 0x01; 0x0101 = `none` [ARCH explicit none] |
| 146 | 2 | compression_version | u16 | `ReprTag.version`; 1 for `none` |
| 148 | 2 | encryption_code | u16 | SEAM-02 `ReprTag.code`, family 0x02; 0x0201 = `none` [ARCH explicit none] |
| 150 | 2 | encryption_version | u16 | `ReprTag.version`; 1 for `none` |
| 152 | 4 | check_block_size | u32 | copy of segment value |
| 156 | 2 | chunking_version | u16 | `ReprTag.version` of `chunking_code` (framing or algorithm version) |
| 158 | 2 | reserved | u16 | must be 0 |
| 160 | 8 | record_sequence | u64 | monotonic per segment; physical |
| 168 | 16 | staging_lease_id | id16 | upload/staging lease that wrote it; used by recovery reconciliation (SEAM-05) |
| 184 | 4 | prefix_crc32c | u32 | CRC32C over the whole prefix with this field zeroed |
| 188 | 4 | reserved | u32 | must be 0 |

**Block checksum table** [PROPOSED]: `n_blocks` × CRC32C of each `check_block_size` block of the stored payload (last
block short), padded to 8 bytes. It lets a raw-record range read verify only the blocks it reads, so small ranges do
not read the whole record [ARCH] (MVP §18 L1232). Transformed records (compressed or encrypted) are always read and
verified whole, because decoding needs the whole record.

**Trailer (48 bytes)** [PROPOSED]

| Off | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 4 | magic | `[u8;4]` | `b"NVXT"` |
| 4 | 4 | n_blocks | u32 | |
| 8 | 16 | record_id | id16 | must equal header |
| 24 | 8 | record_sequence | u64 | must equal header |
| 32 | 4 | prefix_crc32c | u32 | copy; binds trailer to header |
| 36 | 4 | payload_crc32c | u32 | CRC32C of the whole payload |
| 40 | 4 | reserved | u32 | |
| 44 | 4 | trailer_crc32c | u32 | over trailer bytes 0..44 |

A record is **complete** only if: magic and versions are known; `prefix_crc32c` verifies; every required feature,
critical TLV and code is understood; the trailer at `span_len - 48` verifies and repeats `record_id`,
`record_sequence` and `prefix_crc32c`; and (for full reads) `payload_crc32c` and the block table verify. Anything
else is torn or corrupt [ARCH] torn tails detected by checksummed records (MVP §5 L377).

Order and classification on read [PROPOSED] (0.2; rulings on #57):
- Magic, `header_format_version` and `fixed_header_len` are checked first, because they fix the layout.
- Every other field is read raw, and `prefix_crc32c` is verified before any field rule is applied.
- A prefix that fails its CRC, its length bounds or its trailer is incomplete: `PF_CHECKSUM_MISMATCH` or
  `PF_TORN_RECORD`, treated as absent.
- A CRC-valid prefix that breaks a field rule was written that way and is rejected explicitly with
  `PF_FORMAT_UNSUPPORTED`. Such rules include an unknown `record_kind`, an undefined TLV flag bit and non-zero
  TLV or block-table padding. Since the review on #72 they also include:
  - reserved fields set (the u16 at 158 and the u32 at 188, which are read raw and checked after the CRC);
  - an all-zero identity field (no writer of any version issues one, INV-PF-34);
  - flag/code consistency: `CONFIDENTIAL_PROFILE` on an unencrypted record, `ENCRYPTED` or `COMPRESSED`
    disagreeing with its code, key/envelope TLVs present without encryption or missing with it (INV-PF-25);
  - `check_block_size` outside 4 KiB..1 MiB (the CRC covered a block table sized from it).

  Since 0.3 they also include every §3.9 TLV value and presence rule:
  - a known TLV with the wrong flags or value length;
  - a duplicate TLV;
  - PROFILE_CONTEXT missing, a zero `profile_id`, an undefined `trust_class`, or reserved bytes set;
  - AEAD_PARAMS reserved bytes set;
  - MANIFEST_BINDING present other than exactly for manifest-page records, or a zero `manifest_id` or reserved bytes
    in it.

  More than 32 TLVs in a CRC-valid prefix is `PF_LENGTH_OVERFLOW`. The trailer checks (magic, CRC, the repeated
  `record_id`, `record_sequence` and `prefix_crc32c`, `n_blocks`) and the payload length are trailer and length
  evidence and stay `PF_TORN_RECORD` / `PF_CHECKSUM_MISMATCH`.
- Only the length evidence needed to locate the CRC'd span is checked before the CRC, and it is `PF_TORN_RECORD`:
  - `total_header_len` out of bounds or not a multiple of 8;
  - a TLV running past `total_header_len`;
  - `check_block_size` 0;
  - an `n_blocks` that overflows;
  - a block table or prefix beyond the buffer.

  No other exit precedes the CRC: the TLV walk is bounded by `total_header_len ≤ 8192`, so a garbage tail always
  reaches the CRC check and is treated as absent, never stalled on a length error.
- An `Unsupported` record at the tail of an unsealed segment stops recovery of that segment with a report (§3.19);
  it is not truncated.

This keeps recovery from truncating a valid record written by a newer writer. [PROPOSED] (0.2, review on #72)

**Size bounds** [PROPOSED]: `stored_length ≤ max_record_payload` (default 4 MiB, configurable 64 KiB..16 MiB per
pool); `span_len ≤ 2^32 - 1`; `total_header_len ≤ 8192`. These bound a *record*, never an object [ARCH] (MVP §8 L582).

```rust
// crates/nv-stx-format/src/record.rs
pub const RECORD_MAGIC: [u8; 8] = *b"NVSTXREC";
pub const RECORD_HEADER_V1_LEN: u16 = 192;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordHeaderV1 {
    pub required_features: RequiredFeatures,   // bitflags; unknown bit ⇒ FormatError::UnknownRequired
    pub optional_features: OptionalFeatures,
    pub kind: RecordKind,
    pub representation: Representation,       // validated codes, see §3.10
    pub tenant: [u8; 16], pub namespace: [u8; 16], pub security_domain: [u8; 16],
    pub record_id: RecordId,
    pub physical: PhysicalFields,              // allocation_id, allocation_generation, segment_generation, record_sequence
    pub logical_length: u64,
    pub stored_length: u64,
    pub check_block_size: u32,
    pub staging_lease: StagingLeaseId,
    pub tlvs: Vec<Tlv>,                        // parsed, bounded (≤ 32 entries, ≤ 8192 bytes)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Representation {
    pub version: u16,                          // representation_version (registry generation in force)
    pub tags: nv_stx_types::repr::RecordRepresentation, // SEAM-02: compression, encryption, chunking ReprTags,
                                               // decoded with the known registry; 0x0000 or unknown ⇒ error
    pub checksum: ChecksumCode,                // PF-local registry
}

/// Pure functions; no I/O; fuzzed (CT-PF-05).
pub fn encode_record_prefix(h: &RecordHeaderV1, block_crcs: &[u32], out: &mut Vec<u8>) -> Result<usize, FormatError>;
pub fn decode_record_prefix(buf: &[u8]) -> Result<(RecordHeaderV1, BlockTable), FormatError>;
pub fn encode_trailer(h: &RecordHeaderV1, prefix_crc: u32, payload_crc: u32, n_blocks: u32) -> [u8; 48];
pub fn verify_trailer(h: &RecordHeaderV1, prefix_crc: u32, t: &[u8; 48]) -> Result<TrailerV1, FormatError>;
pub fn span_len(prefix_len: u64, stored_length: u64, align: u32) -> Result<u64, FormatError>; // checked
```

### 3.9 Extension TLVs

[ARCH] Envelope and policy-reference fields are extensible and optional with explicit required-capability handling
(MVP §4 L339). [ARCH] Baseline formats reserve an authenticated extension context from the first implementation
(CONF §1.3 L74). TLV encoding [PROPOSED]:

```text
+0  type    u16
+2  flags   u16   bit0 CRITICAL (unknown ⇒ reject), bit1 IN_AAD (value bytes appended to AAD), others 0
+4  length  u32   value bytes
+8  value   [length] then zero pad to 8
```

| Type | Name | Critical | IN_AAD | Present when | Value layout | Tag |
|---|---|---|---|---|---|---|
| 0x0001 | PROFILE_CONTEXT | yes | yes | every record and segment header | `profile_id[16] profile_version u64 trust_class u16 reserved u16 reserved u32 policy_generation u64` (40 B). `profile_version` is SEAM-02 `ProfileVersion` (u64 generation), so the IN_AAD bytes carry the full context value; `trust_class` uses the SEAM-02 `TrustClass` DM-CBE variant codes (1 trusted-infrastructure, 2 confidential-namespace; registered in SEAM-02, not here; 0 and other values rejected); reserved fields must be 0 | [ARCH] context fields (CONF §1.2 L46-L48); always-present [PROPOSED] (OD-PF-11) |
| 0x0002 | KEY_CONTEXT | yes | yes | only when `encryption_code != none` | stable envelope context: `envelope_version u16 key_purpose u16 reserved u32 key_provider_id[16] bucket_encryption_profile_id[16]` (40 B); code semantics owned by SEAM-15 | [ARCH] persisted envelope fields (MVP §10 L738); [PROPOSED] split and layout |
| 0x0003 | AEAD_PARAMS | yes | no | only when encrypted | `nonce[12] tag[16] reserved[4]` (32 B) | [ARCH] 96-bit nonce, 128-bit tag (MVP §10 L639) |
| 0x0004 | EC_FRAGMENT | yes | no | `record_kind = 3` (M2) | §3.12 | [ARCH] persist EC layout (MVP §11 L772) |
| 0x0005 | DEDUP_FINGERPRINT | no | no | only when CP-009 selected for the write | `alg u16 version u16 len u16 reserved u16 keyed_fingerprint[len ≤ 64]` | [PROPOSED] (OD-PF-13); keyed under the namespace fingerprint secret [ARCH] (MVP §10 L633) |
| 0x0006 | MANIFEST_BINDING | yes | yes | `record_kind = 2` | `manifest_id[16] page_number u32 reserved u32 page_level u8 reserved[7]` (32 B); `page_number` is SEAM-02 `ManifestPageNo` (u32); reserved bytes must be 0 | [PROPOSED] |
| 0x0007 | WRAPPED_DEK | yes | no | only when encrypted | `wrap_alg u16 wrapped_dek_len u16 reserved u32 key_id[16] key_version u64 wrapped_dek[wrapped_dek_len] sub-TLVs (PQ parameter/protocol identifiers)`; the wrap construction itself authenticates namespace, purpose, key/version and suite | [ARCH] authenticated wrapping (MVP §10 L713, L738); [PROPOSED] kept out of AAD so same-profile rewrap needs no re-encryption (MVP §10 L643) |
| 0x0008 | OBJECT_META | yes | yes | only on a one-sync carrier record (the record that is the whole object; storage `object_meta_one_sync`, operator ruling q76) | §3.9.1 (v1 and v2, at most 7936 B) | [PROPOSED] (1.0, 9 November 2026) |
| 0x0009 | SEGMENT_BINDING | yes | no | exactly on the records of a `RECYCLED` segment (segment header required bit `SEG_REQ_RECYCLED`), checked by `SegmentHeaderV1::owns_record` | `segment_id[16]` of the recycled segment the record was written into, never all zero; not in the AAD because it names a physical place, like the locator (`nv-stx-format::record::TLV_SEGMENT_BINDING`) | [PROPOSED] (1.0, 15 November 2026: as built on main) |
| 0x000A | CHUNK_LINK | yes | yes | with the `object-meta` feature only: on the last record of every chunk of a chained one-sync body except the final chunk; at most one per record, only on a `DataChunk` record, never beside `OBJECT_META`; the record also sets required bit 3 `CHAINED` (§3.10) | magic `NVXCLINK`, `version u16` = 1, `earlier_count u16` (0..=15), `chunk_index u32` (0..=507), `commit_id[16] manifest_id[16]` (never all zero), then `prev` (128 B, present exactly when `chunk_index` > 0) and `earlier_count` earlier entries of 128 B; 48..=2096 B (`nv-stx-format::object_meta::TLV_CHUNK_LINK`, `MAX_CHUNK_LINK_LEN`). A reader without `object-meta` refuses it as an unknown critical TLV | [PROPOSED] (1.0, 15 November 2026: as built on main, q79 C1) |
| 0x000B | reserved (EC escrow) | — | — | not written; no code on main | ruled for nv-stx's q125 work on 14 November 2026; layout defined when that work lands | [PROPOSED] (1.0, 15 November 2026: reserved) |
| 0x000C-0x7FFF | reserved baseline | n/a | n/a | — | — | [PROPOSED] |
| 0x8000-0x8FFF | confidential-layer authenticated extension context | set by writer | set by writer | never written by baseline | baseline readers: CRITICAL ⇒ reject `ProfileUnsupported` | [ARCH] reserved context (CONF §1.3 L74) |
| 0xF000-0xFFFF | test-only | — | — | fixtures only | rejected on production-qualified pools | [PROPOSED] |

TLV rules tied to architecture statements:

| Rule | Tag | Source |
|---|---|---|
| WRAPPED_DEK holds the creation-time envelope. Its PQ sub-TLVs carry only parameter/protocol identifiers; they never carry raw KEM shared secrets, and no application-defined hybrid combiner is encoded here. A KEM-based wrap needs a separately reviewed interoperable KEM/KDF/AEAD specification (SEAM-15/SEAM-22) before a `wrap_alg` code for it is registered | [ARCH] | MVP §10 L718 |
| No TLS-session identifier is persisted as a decryption dependency; TLS-session evidence belongs in scoped audit (SEAM-18) | [ARCH] | MVP §10 L738 |
| DEDUP_FINGERPRINT is an internal keyed digest; it is never returned as an S3 ETag or substituted for full-object/part checksums, which SEAM-03/SEAM-07 keep in separate fields | [ARCH] | MVP §7 L528 |
| Key/envelope TLVs (KEY_CONTEXT, WRAPPED_DEK, AEAD_PARAMS) are present only when the record is encrypted | [ARCH] | MKT §3 L125; CPD §4 L154 |
| A TLV `flags` bit other than CRITICAL and IN_AAD is undefined, so it is a required bit of a newer writer. In a CRC-valid record or header image it is rejected with `PF_FORMAT_UNSUPPORTED`, never torn (§3.8, §5). TLV type 0 is never a TLV | [PROPOSED] (0.2, rulings on #57) | enforces INV-PF-04 |

#### 3.9.1 OBJECT_META (0x0008)

[PROPOSED] (1.0, 9 November 2026; option (A) of `PLANS/architecture/proposals/small-put-parity.md`, default ON by
operator ruling q76; SEAM-04 owner lane nv-stx5; S6.20 E3a and the S4.6 tag set, lane nv-stx3, XO rulings of
9 November 2026). OBJECT_META is a PUT's object metadata written into its own data segment after the PUT's verdict.
Its presence in a CRC-verified record header is the commit mark, so the blocks hold what a crash replay publishes
into the index. The TLV is CRITICAL and IN_AAD. The codec is `nv_stx_format::object_meta`; a reader built without
it refuses the TLV as an unknown critical TLV (`PF_FORMAT_UNSUPPORTED`, INV-PF-04).

**Value layout v1** (§3.1 conventions: little-endian, fixed width, then the variable parts in this order, no
padding). The fixed part is 156 bytes:

| Bytes | Field |
|---|---|
| 8 | magic `NVXOMETA` |
| 2 | `version` = 1 |
| 1 | `state`: 1 = committed (written only after the PUT's verdict); any other value is unsupported |
| 1 | `carrier`: 0 = a separate commit record (the two-sync form; `records` lists every data record, at least one); 1 = the record carrying this TLV is the whole object (the one-sync form: the mark rides the data's own `fdatasync`; `records` is empty) |
| 4 | reserved, zero |
| 16 × 4 | `bucket`, `generation`, `commit_id`, `manifest_id` (SEAM-02 canonical bytes) |
| 8 × 4 | `policy_generation`, `placement_generation`, `committed_at_ns` (i64), `logical_length` |
| 32 | `sha256` of the payload |
| 2 × 6 | `etag_len` (≤ 64), `key_len` (1..=1024), `content_type_len` (≤ 1024), `metadata_count`, `record_count`, `principal_len` (1..=128) |
| … | `etag`, `key`, `content_type`, `principal` (the PUT's SEAM-02 DM-CBE `PrincipalContext`, opaque here), then per metadata entry `name_len u16, value_len u16, name, value`, then per record `record_id[16], locator[80]` (§3.14) |

**Value layout v2.** `version` = 2. Three fixed fields follow the length block, so the fixed part is 190 bytes:

| Bytes | Field |
|---|---|
| 16 | `request_id`: the PUT's SEAM-02 `RequestId` (its T1 audit event's `request_id` and `trace_id`, SEAM-18 INV-TEL-45); never all zero |
| 16 | `audit_event_id`: the `AuditEventId` of the PUT's T1 `io.object.published` event, drawn before the answer (SEAM-18 INV-TEL-02); never all zero |
| 2 | `tag_count` (0..=10): the size of the PUT's S4.6 `x-amz-tagging` set |

Then v1's variable parts in v1's order (`etag`, `key`, `content_type`, `principal`, the metadata entries), then per
tag `key_len u16` (1..=128), `value_len u16` (0..=256), `key`, `value`, in the PUT's order, then the records.

| Rule | Tag |
|---|---|
| The value is at most 7936 bytes (`MAX_OBJECT_META_LEN`: the 8,192-byte header less the 192-byte fixed header, PROFILE_CONTEXT (48) and this TLV's own 8-byte header, rounded down to 8) in both versions | [PROPOSED] |
| A decoder accepts version 1 (no audit fields, an empty tag set) and version 2; any other version is `PF_FORMAT_UNSUPPORTED` | [PROPOSED]; enforces INV-PF-04 |
| The value decodes whole or not at all: any field out of its bounds (including `tag_count` over 10, a tag `key_len` of 0 or over 128, a `value_len` over 256), an all-zero v2 ID, a short value or bytes left over is `PF_FORMAT_UNSUPPORTED`. A damaged tag section never yields an accepted value with an empty or partial tag set | [PROPOSED]; enforces INV-PF-04 |
| The codec applies no tag-set dedup or order rule; the lb refuses a duplicate key at admission, and the publication applies SEAM-03's tag-set rule | [PROPOSED] |
| The writer writes v2 whenever it holds the audit fields; a tag set needs v2. A PUT whose v2 value would exceed the bound takes the two-sync path, with its tags and audit event published in the commit; it is never refused for size | [PROPOSED] |
| The one-sync form is written only for an unencrypted bucket (`encryption = none`); the fields it holds are the ones SEAM-03's object version records hold, in the object's own namespace segment (INV-PF-06) | [PROPOSED] |
| The current writer writes only `carrier` = 1. `carrier` = 0 (a commit record of the retired two-sync arm) still decodes; the replay refuses an unpublished one as the record's own content (`IO_INTEGRITY_FAILURE`), so it is quarantined after three attempts | [PROPOSED] |

**Start replay of carriers** (SEAM-05 owns reconciliation; this records what the PF scan hands it) [PROPOSED]: the
start's scan lists every committed OBJECT_META carrier. A carrier whose OBJECT_META does not decode stops that start
attempt at that record, naming (segment, offset). A record refused for its own content on three consecutive start
attempts is quarantined, and every other record publishes. A quarantined record is never published (in particular
never published without its tags). Its segment stays off the replay floor (§3.9.2) and is held from this process's
reclaim sweep (in memory; every start holds it again, since the segment stays off the floor).

| Case | Quarantined region |
|---|---|
| A CRC-valid record the reader cannot accept (its length is trusted) | its own span only; the scan goes on at the next record |
| A record whose prefix does not verify (its span is unknown) | the scan resyncs, and every record found after it in that segment is quarantined (S6.20 E5: a CRC is not a MAC) |
| A segment header refused at offset 0 | the whole segment |

Refusals that count as the record's own content (the allow-list; any other refusal, such as the metadata store, a
guard or an ID draw, never counts toward quarantine):
- a scan stop with `PF_FORMAT_UNSUPPORTED`, `PF_OWNERSHIP_MISMATCH` or `PF_LENGTH_OVERFLOW`;
- an OBJECT_META that does not decode or validate, including carried IDs that do not decode;
- a carried tag set that the publication's tag-set rule refuses (checked before the publication);
- `IO_GENERATION_EXISTS` on publish: a different commit holds that generation. The record's own landed commit is
  read as current or settled before any publish, so it never reaches this case.

#### 3.9.2 Replay floor (`REPLAY.floor`)

[PROPOSED] (1.0, 9 November 2026; S6.20 E5, #1651; SEAM-04 owner lane nv-stx5). The replay floor bounds the start's
crash-replay scan by what can still be pending instead of by the pool. It lives at `a/<aa>/<allocation>/REPLAY.floor`
and names the segments of one allocation that are closed for appends and whose every OBJECT_META carrier is settled
(published, superseded or never answered). The codec is `nv_stx_format::replay_floor`; only a build with the
object-meta feature reads or writes the file. Layout v1, little-endian, field by field, no padding:

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 8 | magic | `NVSTXRFL` |
| 8 | 2 | `version` | 1 |
| 10 | 2 | reserved | 0 |
| 12 | 4 | `entry_count` | the number of 16-byte entries after the fixed part, at most 2^20 |
| 16 | 16 | `allocation_id` | the allocation the floor belongs to; non-zero |
| 32 | 8 | `allocation_generation` | the allocation generation it was written under |
| 40 | 8 | `floor_seq` | one more on each write; diagnostics only, never orders anything |
| 48 | 8 | `max_committed_at_ns` | i64: at least the newest `committed_at_ns` of any OBJECT_META in a listed segment (the commit clock's seed for what the start no longer reads) |
| 56 | 8 | reserved | 0 |
| 64 | 16 × n | `segment_id` | the settled segments, strictly ascending, each non-zero |
| 64 + 16n | 4 | `crc32c` | over bytes `0 .. 64 + 16n` |

| Rule | Tag |
|---|---|
| Classification follows §3.7 ("which field decides"): a file shorter than 68 bytes is torn; a failing CRC is a checksum mismatch; any rule broken in CRC-valid bytes (magic, version, reserved, `entry_count` against the length, the entry bound, a zero ID, entry order) is `PF_FORMAT_UNSUPPORTED` | [PROPOSED]; enforces INV-PF-04 |
| Fail-safe: a missing or undecodable floor, or one of another allocation or allocation generation, means a full scan, never a skip. The floor only removes segments from the scan; a stale floor is only more scan | [PROPOSED] |
| A segment is listed only when it is closed for appends and every carrier in it is settled. A segment with a damaged, quarantined or unverified region, or with a refused meta, is never listed. Today the rule is namespace-coarse: a start whose replay refused or quarantined any meta of a namespace lists none of that namespace's scanned segments | [PROPOSED] |
| Written by the §3.5 protocol: a temporary file under `t/`, `fdatasync`, `renameat`, `fsync` of the allocation directory, `fsync` of `t/` | [PROPOSED] |

### 3.10 Code registry (`schemas/formats/pf-codes.v1.toml`)

[ARCH] `encryption=none` and `compression=none` are persisted when absent; unknown or missing metadata is never
`none` (MVP §4 L339). [ARCH] Raw persistence is CP-014 behaviour, not a dummy transform (MVP §10 L631). Codes
[PROPOSED]. Representation codes (compression, encryption, chunking) are **not** defined here: PF stores SEAM-02's
`ReprTag` values unchanged (`schemas/records/dm/representation-codes.v1.json`, family in the high byte, 0x0000
invalid in every family). `pf-codes.v1.toml` registers only PF-local codes (OD-PF-08).

Representation codes PF must accept in v1 (values copied from SEAM-02 §3.11 for reading convenience; SEAM-02 is
authoritative):

| Field | Invalid | `none` / baseline | Selected | Reserved | Unknown |
|---|---|---|---|---|---|
| chunking_code | 0x0000 | 0x0301 `raw-framing` (CP-014 bounded raw records, unique ID, no content lookup/reuse) | 0x0302 `fixed-size` (CP-009; 1 MiB for evaluation) | 0x0303 `content-defined`: not writable until measured and qualified [ARCH] (MVP §10 L633) | reject |
| compression_code | 0x0000 | 0x0101 `none` | 0x0102 `lz4` (CP-010; the form is the record's `compression_version`, SEAM-02 §3.11 0.11: 1 block, 2 frame, 3 frame with checksums; any other version is `PF_FORMAT_UNSUPPORTED` at decode, never read as raw (INV-PF-04), refused by the codec; 0.8) | 0x0103-0x01FF per SEAM-02 | reject |
| encryption_code | 0x0000 | 0x0201 `none` | 0x0202 `aes-256-gcm` (CP-011) | 0x0203-0x02FF per SEAM-02 | reject |

PF-local codes (`pf-codes.v1.toml`):

| Field | 0 | 1 | 2 | 3 | 4 | 5 | other |
|---|---|---|---|---|---|---|---|
| record_kind | invalid | data chunk | manifest page | EC fragment (M2) | stripe descriptor (M2) | segment seal index | reject |
| checksum_code | invalid | `crc32c-blocked` | — | — | — | — | reject |
| qualification | invalid | production | development-only | unqualified | — | — | reject |
| attachment (`generic-host`: §3.24, OD-PF-23) | invalid | dpu-pcie (NVMe on a DPU-reachable PCIe hierarchy) | dpu-hba (HDD/SSD behind a DPU-reachable HBA) | host-exported (for example NVMe-oF from the host) | unknown | — | reject |
| media_class | invalid | nvme | hdd | ssd | emmc | — | reject |
| lane_class | invalid | small/active-ingest | large-sequential | manifest/descriptor | EC fragment (M2) | compaction output | reject |

No `attachment` value names the card's eMMC: an eMMC pool is Not selected (operator decision, 31 October 2026 (D24);
APPROVAL-REGISTER row R04; lane nv-stx2's WP-M0-05 BOM finding), so `media_class` 4 `emmc` stays a registered code
and no attachment path is defined for it [PROPOSED] (0.3).

**Required feature bits** (record header `required_features`; a reader that does not know a set bit rejects) [PROPOSED]:

| Bit | Name | Meaning |
|---|---|---|
| 0 | `ENCRYPTED` | KEY_CONTEXT, WRAPPED_DEK and AEAD_PARAMS present; must match `encryption_code != 0x0201` |
| 1 | `COMPRESSED` | must match `compression_code != 0x0101` |
| 2 | `EC_FRAGMENT` | EC_FRAGMENT TLV present |
| 3 | `CHAINED` | (1.0, 15 November 2026: as built on main, q79 C10; `nv-stx-format::record::REQ_CHAINED`) the record belongs to a chained one-sync body: it carries a `CHUNK_LINK` TLV (§3.9) or a version 6 `OBJECT_META` TLV ending the chain, and the bit must agree with those TLVs or the record is refused (`PF_FORMAT_UNSUPPORTED`, INV-PF-25). Known only to readers built with `object-meta`; any other reader refuses it as an unknown required bit, so a rollback neither replays nor serves part of a chained body. (Bit 3 was `DEDUP_ELIGIBLE` in an earlier draft, moved to optional bit 0, and was never set before q79 C10.) |
| 31 | `CONFIDENTIAL_PROFILE` | reserved for the confidential layer; baseline readers and writers reject |

**Optional feature bits** (record header `optional_features`; unknown bits are ignored) [PROPOSED]:

| Bit | Name | Meaning |
|---|---|---|
| 0 | `DEDUP_ELIGIBLE` | record may be offered as a reuse candidate (chunking 0x0302/0x0303); decoding is unaffected |

**Consistency rules** checked by `decode_record_prefix` [PROPOSED]: `ENCRYPTED` ⇔ `encryption_code ≠ 0x0201 (none)` ⇔ KEY_CONTEXT,
WRAPPED_DEK and AEAD_PARAMS present; `COMPRESSED` ⇔ `compression_code ≠ 0x0101 (none)`; a code from the wrong SEAM-02
family in a field (for example 0x0201 in `compression_code`) ⇒ reject; `encryption_code = none` ⇒ no KEY_CONTEXT,
no WRAPPED_DEK, no AEAD_PARAMS, `stored_length` unrelated to any tag; `trust_class = confidential` ⇒ reject in baseline; `CONFIDENTIAL_PROFILE`
set with `encryption_code = none` ⇒ reject as corrupt (a raw record cannot become confidential by a flag [ARCH] MVP §4 L339).

**Reuse compatibility** (used by SEAM-05/CP-009, defined here because it compares stored representation) [ARCH]
(MVP §10 L633; MKT §1 L50):

```rust
/// SEAM-04 INV-PF-38: a dedup candidate is reusable only if its stored representation equals the
/// destination's pinned selected pipeline; otherwise the writer allocates a fresh record.
/// This is the format half of the check only. SEAM-05/CP-009 must also confirm, in the same admission:
/// compatible retention domain (MVP §10 L633), current protection and a durable reclamation pin
/// (MVP §9 L595; MKT §1 L50), and independent content verification of the candidate; a mismatch
/// allocates a collision-disambiguated fresh record (MVP §10 L633). No historical scan.
const CHUNKING_RAW_FRAMING: u16 = 0x0301;   // SEAM-02 `raw-framing`
pub fn reuse_compatible(candidate: &RecordHeaderV1, dest: &PinnedPipeline) -> bool {
    candidate.tenant == dest.tenant && candidate.namespace == dest.namespace
        && candidate.security_domain == dest.security_domain
        && candidate.representation.tags.compression == dest.compression // code AND version; `none` never reuses lz4
        && candidate.representation.tags.encryption == dest.encryption   // code AND suite version
        && candidate.representation.tags.chunking == dest.chunking       // same chunking algorithm and version
        && dest.chunking.code != CHUNKING_RAW_FRAMING                    // raw-framing records are never reuse targets
        && candidate.optional_features.contains(OptionalFeatures::DEDUP_ELIGIBLE)
        && candidate.header_format_supported()
}
```

[PROPOSED] Equality is deliberately strict: a candidate stored with `compression=none` (incompressible content) is
not reused by a destination whose pinned pipeline selected `lz4`, even though it would add no codec dependency,
because the architecture states the rule as a match against the pinned pipeline (MVP §10 L633); the writer stores a
fresh record instead. Because deduplication runs before compression (MVP §10 L624-L628), this means incompressible
chunks in an `lz4` bucket never deduplicate; whether "match" may admit a `none` candidate is OD-PF-21.

### 3.11 Associated data for encrypted records

[ARCH] Format, domain, length and chunk identity are authenticated as AEAD associated data; namespace, bucket/domain
and format identity are bound into envelope context (MVP §10 L637-L639). [PROPOSED] canonical AAD bytes:

```text
AAD = "NVSTX-AAD-v1"                     12 bytes ASCII
    || header_format_version u16 || representation_version u16 || record_kind u16
    || tenant_id[16] || namespace_id[16] || security_domain_id[16] || record_id[16]
    || logical_length u64 || stored_length u64
    || chunking_code u16 || chunking_version u16 || compression_code u16 || compression_version u16
    || encryption_code u16 || encryption_version u16
    || for each TLV with IN_AAD in header order: type u16 || length u32 || value
```

Physical fields (allocation ID/generation, segment generation, record sequence, staging lease) and the WRAPPED_DEK
TLV are excluded, so relocation, compaction and same-profile rewrap move or keep ciphertext without re-encryption
[PROPOSED]; the wrapped DEK is authenticated by its own wrapping construction [ARCH] (MVP §10 L713). Fragment placement metadata is
authenticated separately (§3.12, MVP §10 L639 [ARCH]). Nonce rule: a fresh random DEK per newly encoded immutable
record, and a re-encode always takes a new DEK [ARCH] (MVP §10 L639). PF never generates or sees DEKs in plaintext;
CP-011 does, on the object-execution side [ARCH] (MVP §4 L335). [ARCH] Bulk record encryption is AES-256-GCM with
qualified DOCA acceleration where the device supports it; PQ operations stay outside the per-chunk data path, so no
PQ field is ever part of a record's AAD or payload (MVP §10 L639, L712). Whether the qualified DOCA AES-GCM path on the
BF3 dev card (DOCA 3.5.0098, operator decision, 1 November 2026 (D26)) produces byte-identical ciphertext and tags to the CPU path is qualified in M0,
not assumed (CT-PF-02 covers the fixtures).

### 3.12 Erasure-coded layout (reserved in v1, written from M2)

[ARCH] DOCA computes parity and reconstruction on buffers; nv-stx implements stripe layout, padding, immutable
versions, placement and durable acknowledgement; persist coding matrix/version, fragment order, lengths, checksums and
encryption descriptors (MVP §11 L770-L772). [ARCH] nv-stx EC stripes contain data from one namespace only, and EC is
applied to suitable larger immutable chunks or sealed groups (MVP §5 L375; §11 L772); for the confidential layer EC
is computed over namespace-owned ciphertext groups including framing and integrity requirements (CONF §5.2 L195).
[ARCH] Healthy EC reads read only the required data fragments (MVP §9 L609). [ARCH] EC and repair need no
data-decryption keys; they may compare stored-byte hashes and rebuild fragments while authoritative integrity stays
with the manifest and record checks (CONF §5.2 L200; MVP §18 L1325). [ARCH] Exact DOCA erasure-coding task limits and
repair bandwidth are qualified, not assumed (CONF §12 L417); this seam fixes no DOCA buffer-size or matrix fact
(qualify in M0, DOCA 3.5.0098 on the dev card, D26).

[PROPOSED] **Protected group**: one or more *complete* record spans of one namespace and one security domain,
concatenated, zero-padded to `k × fragment_length`, split into `k` data fragments plus `m` parity fragments. Each
fragment is persisted as a record of kind 3 in a lane-class-4 segment on a distinct node. Because member records keep
their own headers and checksums, a reader of one member record fetches only the data fragment(s) covering its span,
verifies the record framing, and needs no reconstruction when healthy.

EC_FRAGMENT TLV value (56 B): `stripe_id[16] coding_scheme u16 coding_matrix_version u16 k u8 m u8 fragment_index u8
reserved u8 stripe_data_length u64 fragment_length u64 stripe_generation u64 topology_generation u64`.
`coding_scheme` codes are registered only after the DOCA erasure-coding matrix type is qualified (OD-PF-14); there is
no default scheme in v1.

Stripe descriptor body (kind 4; stored as a metadata value through SEAM-03 and optionally as a replicated record):
`magic b"NVSTXSTR" version u16 k u8 m u8 coding_scheme u16 coding_matrix_version u16 stripe_id[16] tenant_id[16]
namespace_id[16] security_domain_id[16] stripe_generation u64 topology_generation u64 stripe_data_length u64
fragment_length u64 member_count u32 reserved u32`, then members `record_id[16] group_offset u64 span u32 reserved u32`,
then fragments `fragment_index u8 reserved[3] fragment_crc32c u32`, then `group_sha256[32]`, then `crc32c`.
[PROPOSED] `group_sha256` (R-F, operator q44: one SHA-256 per PUT byte; XO ruling of 17 November 2026, option (d)): a
sealed stripe's is the SHA-256 of its stored ciphertext, bound by the descriptor's authentication tag below; a raw
stripe of a one-stripe body has the body's own SHA-256; a raw stripe of a body of several stripes has none and stores
zero, its members' integrity resting on their record CRCs and the fragment CRC32Cs (a CRC is never authenticity,
MVP §10 L633). A raw descriptor written before the ruling with its stripe's SHA-256 stays valid. No layout or version
change: zero was already a well-formed value of the field.
When the security domain is encrypted, an authentication tag over the descriptor is appended under a key purpose
defined by SEAM-15 [ARCH] (MVP §10 L639).

[ARCH] For a fresh 4+2 stripe, intended protection is acknowledged only after all six fragments are durable on
independent nodes and metadata publication succeeds (MVP §11 L770). [ARCH] Replication-to-EC conversion validates new
protection and publishes the new layout before releasing replicas (MVP §11 L772).

### 3.13 Manifest page body

[ARCH] Large objects have paged immutable manifests mapping logical ranges to chunk records; no manifest must fit in
one database value or transaction (MVP §5 L375). [ARCH] Manifest page key `(tenant-id, namespace-id, manifest-id,
page-number)` → bounded logical extent references; larger pages may be namespace-owned protected records (MVP §6 L476).
[ARCH] Manifests authenticate the object/version/range-to-record mapping separately from records (MVP §4 L339).
[ARCH] Manifests resolve immutable namespace-owned record IDs, and location/protection/pins/generation are keyed
by record ID in the mandatory record directory; the CP-009 fingerprint index is optional and maps to candidate record
IDs (MVP §6 L477, "Record directory and optional fingerprint index"), the architecture's advisory recommendation (MVP
§23 L1764, "Recommendations from this review (MEDIUM, advisory)"). The former tension with the §6 chunk-directory key
shape is resolved by the MVP §6 L477 update (OD-PF-19 closed, D15; operator decision, 31 October 2026 (D15)).

[ARCH] Multipart completion references the already protected part manifests without gathering all payloads into one
rack (MVP §12 L916). [PROPOSED] A completed multipart object's manifest is therefore an *assembly* manifest (root flag
`ASSEMBLY`, below) whose part-manifest entries reference each part's own manifest by `manifest_id` and root digest.
Completion copies no extents: no part record and no part extent entry is copied, rewritten or flattened into the
object manifest; the part manifests' pages stay exactly as staged and become reachable from the completed version
(pins and reachability are SEAM-03/SEAM-05). This is the on-disk form of SEAM-05's
`ManifestKind::MultipartAssembly { parts: Vec<PartRef> }` (SEAM-05 §3.12, step C5 of §3.17).

[PROPOSED] One canonical page body, identical whether stored as a TiKV value (SEAM-03 stores it verbatim inside its
value envelope) or as a kind-2 record. Pages form a tree: level-0 pages hold leaf entries (record extents) or, in an
assembly manifest only, part-manifest entries; interior pages hold child references with child digests;
the root page's SHA-256 is stored by SEAM-03 in the object version record (`manifest_root_digest`), so every page is
authenticated by a digest chain anchored in authoritative metadata, without keys in the raw profile. The
object/version → `(manifest_id, manifest_root_digest)` binding lives in the SEAM-03 version record, so the page body
needs no S3 name.

| Off | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 8 | magic | `[u8;8]` | `b"NVSTXMPG"` |
| 8 | 2 | page_format_version | u16 | 1 |
| 10 | 1 | page_level | u8 | 0 = leaf level (leaf or part-manifest entries) |
| 11 | 1 | flags | u8 | bit0 ROOT, bit1 AUTH_TAG_PRESENT, bit2 ASSEMBLY (set on the root page of an assembly manifest and repeated on every page of that manifest, so a page decoded alone is self-describing; a page whose bit2 differs from its root's is rejected); bits 3-7 must be 0 |
| 12 | 4 | entry_count | u32 | ≤ `max_page_entries` (509) |
| 16 | 16 | manifest_id | id16 | |
| 32 | 4 | page_number | u32 | SEAM-02 `ManifestPageNo`; the root page is page 0 (SEAM-03 §3.6.3) |
| 36 | 4 | reserved | u32 | must be 0 |
| 40 | 8 | logical_start | u64 | inclusive |
| 48 | 8 | logical_end | u64 | exclusive, ≤ object_logical_length |
| 56 | 8 | object_logical_length | u64 | |
| 64 | 16 | tenant_id | id16 | |
| 80 | 16 | namespace_id | id16 | |
| 96 | 32 | reserved | | zero in v1 |
| 128 | 64 × n | entries | | one entry form per page (leaf, part-manifest or interior), sorted, contiguous, non-overlapping |
| … | 4+len | auth_tag (optional) | `len u32 tag[len]` | only when the security domain requires authenticated manifests (key purpose in SEAM-15) |
| end-4 | 4 | crc32c | u32 | over all preceding bytes |

Leaf entry (64 B): `logical_offset u64 | logical_length u64 | record_id[16] | record_logical_offset u64 |
record_logical_length u64 | record_kind u16 | flags u16 | reserved u32 | reserved u64`.
Part-manifest entry (64 B): `part_manifest_id[16] | logical_start u64 | logical_end u64 | part_root_sha256[32]`.
Allowed only in level-0 pages of a manifest whose root page sets bit2 `ASSEMBLY`; `logical_start`/`logical_end` are
object coordinates, and `part_root_sha256` is the SHA-256 of the referenced part manifest's root page body.
Interior entry (64 B): `child_page_number u32 | reserved u32 | logical_start u64 | logical_end u64 | child_sha256[32] |
reserved u64` (`child_page_number` is SEAM-02 `ManifestPageNo`; reserved bytes must be 0).

**Assembly manifests** [PROPOSED]: an assembly root tiles the whole object with part-manifest entries, in part order.
With at most 509 parts the root is itself the single level-0 page; with more, level-0 pages of part-manifest entries
sit under interior pages exactly as leaf pages do in an ordinary manifest (10,000 parts: 20 level-0 pages and one
level-1 root). A reader that reaches a part-manifest entry fetches the referenced part manifest's root page (page 0)
under the same tenant and namespace, verifies that its SHA-256 equals `part_root_sha256`, and descends that manifest's
own tree with offsets translated by `logical_start` (object offset `x` maps to part offset `x - logical_start`); the
part's root digest anchors the part's own digest chain, which in turn is anchored through the assembly chain in the
SEAM-03 version record.

Validation [PROPOSED]: leaf entries tile `[logical_start, logical_end)` exactly; `record_logical_offset +
logical_length ≤ record_logical_length`; all sums checked; an empty object is one ROOT leaf with zero entries and
`logical_end = 0`. A page holds only one entry form, chosen by `page_level` and `ASSEMBLY`: level ≥ 1 ⇒ interior
entries; level 0 without `ASSEMBLY` ⇒ leaf entries; level 0 with `ASSEMBLY` ⇒ part-manifest entries. Part-manifest
entries additionally: tile `[logical_start, logical_end)` of their page exactly, each with `logical_start <
logical_end`; the referenced part manifest's root page carries the same `tenant_id` and `namespace_id` as this page
(otherwise `PF_OWNERSHIP_MISMATCH`), does not itself set `ASSEMBLY` (no nesting, so depth stays bounded), and has
`object_logical_length = logical_end - logical_start`; a digest mismatch is `PF_CHECKSUM_MISMATCH`.

Digest and flags [PROPOSED] (0.2, rulings on #57):
- A page's digest (`manifest_root_digest`, `child_sha256`, `part_root_sha256`) is SHA-256 over bytes `0..page_len`
  of the page as stored, including the trailing CRC32C. A verifier never re-encodes or strips anything.
- On read, the digest is checked against the parent entry (or against SEAM-03's `manifest_root_digest` for the
  root) before the page is interpreted; then the CRC; then the field rules.
- Page flag bits 3-7 and the leaf entry `flags` field are undefined, so a set bit in a CRC-valid page is
  `PF_FORMAT_UNSUPPORTED` (§5).
- The reserved bytes of entries stay zero. Set reserved bytes in a leaf entry of a digest- and CRC-valid page are
  `PF_FORMAT_UNSUPPORTED` (0.2, review on #72).
- Since 0.3 (the principle ruled on #72), every rule after the page CRC is `PF_FORMAT_UNSUPPORTED`:
  - the page reserved u32 and 32-byte block, and the interior entries' reserved fields;
  - bytes after the last entry (or after the auth_tag);
  - every Validation rule above: zero IDs, ROOT on page 0 only, the entry form, an empty `auth_tag`, the range, root
    coverage, empty pages, tiling, the leaf extent, an interior entry naming page 0;
  - every chain relation between two digest-verified pages: a root digest naming a non-root page, a child that
    disagrees with its interior entry, a part that is not a part root, nesting, and the part length.

  These stay incomplete-write failures:
  - a page shorter than its CRC (`PF_TORN_RECORD`), or a CRC or digest mismatch (`PF_CHECKSUM_MISMATCH`);
  - entries or an auth_tag that run past the body (length evidence).

  A wrong magic after a valid page CRC is `PF_FORMAT_UNSUPPORTED`: the page is found through a verified reference
  (lane nv-stx's ruling on #113).

  An ownership disagreement stays `PF_OWNERSHIP_MISMATCH`.

Bounds [PROPOSED] (OD-PF-07, closed): `max_page_bytes = 32 KiB` including the 128-byte header, entries, optional
`auth_tag` and CRC, hence `max_page_entries = 509` (128 + 509 × 64 + 4 = 32,708 bytes, leaving 60 bytes for an
optional `auth_tag` of up to 56 tag bytes). A 32 KiB page fits SEAM-03's value bound (≤ 64 KiB including the value
header, length and CRC; SEAM-03 §3.5), which stores the page body verbatim. [PROPOSED] (0.11) As a SEAM-03
ManifestPage `0x20` value body the page format is `schema_id` `0x0401` (SEAM-04's number as the high byte, SEAM-03
§3.5) with `schema_version` = `page_format_version` (1); the value header names it and MD never re-encodes the bytes.
With 1 MiB records, a 50,000 GiB layout
(the S3 multipart maximum [ARCH], MVP §8 L578) described by one ordinary manifest needs about 51.2 million leaf entries:
about 100,590 leaf pages, about 198 level-1 pages and 1 root, i.e. a depth-3 tree. The same object completed as a
multipart upload (10,000 parts of 5 GiB, MVP §8 L578) is an assembly of depth 2 (20 level-0 pages, 1 root) over part
manifests of depth 2 (5,120 entries: 11 leaf pages, 1 root), so a reader traverses at most 4 pages before the first
record. Depth is bounded by `ceil(log_509(entries))` for an ordinary manifest and by the assembly depth plus the
deepest part depth for an assembly, so no full manifest scan precedes the first byte [ARCH] (MVP §12 L884).

### 3.14 Record locators

[ARCH] Persistence uses opaque namespace/chunk handles; logical placement stays with namespace authority (MVP §4
L324, L335). [PROPOSED] A locator names one physical copy (or one stripe member) and is stored by SEAM-03 in the record
directory under the record ID; only CP-014 interprets the physical part.

| Off | Size | Field | Notes |
|---|---|---|---|
| 0 | 1 | locator_version | 1 |
| 1 | 1 | locator_kind | 1 segment copy, 2 stripe member (M2) |
| 2 | 2 | flags | |
| 4 | 4 | span_len | u32 |
| 8 | 8 | offset | u64; for kind 2 the group offset |
| 16 | 8 | segment_generation | u64; for kind 2 the stripe generation |
| 24 | 16 | pool_id | routes to a node through the pool registry (SEAM-11); zero for kind 2 |
| 40 | 16 | allocation_id | zero for kind 2 (fragment copies are found through the stripe descriptor, SEAM-03) |
| 56 | 16 | segment_id or stripe_id | |
| 72 | 4 | prefix_crc32c | expected record prefix CRC; early mismatch detection |
| 76 | 4 | locator_crc32c | over bytes 0..76 |

The locator is 80 bytes. The kernel may read `pool_id` for routing and compare locators for equality; nothing else.

Locator checks [PROPOSED] (0.2, rulings on #57):
- No `flags` bit is defined in v1, so a set bit in a CRC-valid locator is `PF_FORMAT_UNSUPPORTED` (§5).
- Since 0.3 (the principle ruled on #72), each of these is `PF_FORMAT_UNSUPPORTED`, never torn:
  - in a CRC-valid locator: a zero identity field, `span_len` 0, or an offset inside the segment header block;
  - an `offset` or `span_len` not aligned to the record alignment of the segment opened for it, or an `offset` below
    that segment's `first_record_offset` (§3.7, 0.9; implied by the alignment rule for every power-of-two
    alignment, and checked explicitly).

  A locator that is not 80 bytes, or whose CRC fails, stays an incomplete-write failure.
- Against the segment opened for it, a locator whose `segment_generation` is older than the segment header's is
  `PF_STALE_GENERATION`: retry after a metadata refresh.
- A newer one is `PF_OWNERSHIP_MISMATCH` and is not retryable. A locator exists only after a `DurabilityReceipt`
  (§3.15), which requires the segment header to be durable first, with `segment_generation` drawn monotonically
  from the allocation's reserved block. So a locator naming a future generation cannot come from authoritative
  metadata: it is corruption or forgery, and is never refreshed into success.
[ARCH] The provider's placement catalog holds only opaque allocation handles, physical capacity and rack
information; the namespace authority maps handles to objects (CONF §5.3 L212; MVP §4 L335).
[PROPOSED] Locators never leave trusted processes (nv-stx-storage kernel, CP-014, CP-016/017, CP-005, CP-019); this
follows from [ARCH] "a node possessing a chunk location or RDMA token is not automatically authorized to disclose that
chunk" (MVP §9 L613), plugins receiving no raw XFS paths (MKT §14 L675), and LB placement hints carrying candidate
workers and layouts rather than locations or descriptors (MVP §12 L882).

### 3.15 Durability protocol and flush profiles

[ARCH] Use asynchronous XFS I/O, bounded submission depth, preallocation and aligned buffers; evaluate `io_uring` and
`O_DIRECT`; direct I/O is not a durability barrier; require successful `fdatasync`/`fsync`, directory sync for newly
published files and working device flush/FUA before reporting persistence (MVP §5 L377; CHECK L229).

**Write algorithm (one lane)** [PROPOSED]

1. Validate the `StoreScope` against the lane's allocation descriptor (tenant, namespace, allocation, generation) —
   mismatch ⇒ `PF_OWNERSHIP_MISMATCH`. Compare its `writer_epoch` (the node placement epoch, §3.21) with the open
   segment's header: an older epoch ⇒ `PF_CAPABILITY_INVALID`; a newer one seals the open segment first and the
   records go to a new segment stamped with the new epoch.
2. For each `RecordWrite` in the batch: check `logical_length`, `stored_length`, code consistency and TLV rules
   (§3.10); compute block CRCs and payload CRC over a buffer the store owns exclusively for the whole operation: an
   owned typed buffer handed over through SEAM-09 is used directly; a buffer that a remote RDMA peer, a plugin worker or
   another process can still write is first copied into a store-owned aligned buffer, so bytes cannot change between
   checksum and write [PROPOSED], adopting for the baseline the confidential layer's private-snapshot rule (CONF §6 L306).
3. Assign `record_sequence`, offsets (aligned), build prefix and trailer; when the new span's end offset exceeds the
   zero-ahead end, the write appends past it (§3.7 Preallocation; no `fallocate`); a span that would exceed
   `target_size_bytes` seals the segment first and goes to a new one.
4. Submit `pwritev` (or io_uring writes) of whole spans; bounded queue depth per device (§3.22).
5. Group commit: track `completed_len`, the end offset of the longest *contiguous* run of completed span writes from
   the segment start. One `fdatasync(segment_fd)` is issued when the window closes (≤ 2 ms or ≤ 8 MiB, whichever first,
   OD-PF-15); on success `synced_len := completed_len` as sampled *before* the call. Only records wholly below
   `synced_len` are covered. A record whose write completed after a gap (an earlier span still in flight) waits for the
   next sync even if its bytes were included, so recovery's "truncate at the first incomplete record" (§3.19) can never
   drop a receipted record [PROPOSED] (INV-PF-43).
6. If the segment was created in this batch: its header was made durable at creation (`fdatasync` of the segment, then
   `fsync` of `s/<ss>/`, and of every ancestor directory created for it: `s/`, the allocation directory, `a/<aa>/`
   and `a/`).
7. Only after step 5 (and 6) succeed, emit one `DurabilityReceipt` per covered record with the lane's `sync_seq`.
8. If any write or `fdatasync` fails: mark the segment `poisoned`, emit `PF_FLUSH_FAILED` for every record not covered
   by an earlier successful sync, never retry `fdatasync` to manufacture success, seal the segment at `synced_len`
   (§3.7 "Poisoned segments"), open a new segment (possibly on another pool) for retries. Pool goes `degraded` on a
   single `EIO` with the filesystem still mounted read-write, `read-only` on `ENOSPC` (§3.3), and `failed` on XFS
   shutdown, a second failure within the same lane, or a failed sealing `fdatasync` [PROPOSED].

```mermaid
sequenceDiagram
    participant IO as nv-stx-object-io (SEAM-05)
    participant K as kernel (scoped capability)
    participant PP as ProtectionProvider
    participant L as CP-014 local EncodedStore
    participant R as CP-014 on peer node (via SEAM-08/09)
    participant MD as metadata (SEAM-03)
    IO->>K: request store scope for (ns, allocation, generation, epoch)
    K-->>IO: StoreScope (WRITE)
    IO->>PP: protect(records, policy = 3 replicas, topology gen)
    PP->>L: write_records(scope, batch)
    PP->>R: replicate(scope', batch) over authenticated RPC
    L->>L: pwrite spans, fdatasync, dir fsync if new segment
    R->>R: same on its pool
    L-->>PP: DurabilityReceipt x n
    R-->>PP: DurabilityReceipt x n
    PP-->>IO: ProtectionReceipt (SEAM-05 §3.11: members, topology + placement gen)
    IO->>K: validate receipts vs policy and domains
    IO->>MD: stage manifest + record directory entries (not yet visible)
    Note over IO,MD: publication transaction is SEAM-05, PF ends at data durable
```

**Flush profile**: [ARCH] a pool's flush profile is an inspectable/admitted CP-014 attribute (COV §4 L114), and
production receipts require proof of "the actual device flush boundary" (CPD §4 L154). Codes and semantics below are
[PROPOSED]; device flush/FUA behaviour for any code is qualified per device and never assumed from vendor
datasheets (qualify in M0).

| Code | Name | Data barrier | New-file barrier | Device cache assumption | Allowed qualification |
|---|---|---|---|---|---|
| 1 | `xfs-buffered-fdatasync` | `fdatasync` | `fsync(dir)` | flush/FUA honoured (qualified per device) | production after qualification; development |
| 2 | `xfs-direct-fdatasync` | `O_DIRECT` writes + `fdatasync` | `fsync(dir)` | as above | production after M0 evaluation |
| 3 | `xfs-plp-device` | as 1 or 2 | as 1 or 2 | device with qualified power-loss protection | production after power-pull evidence |
| 99 | `development-unqualified` | as 1 | as 1 | unknown, e.g. host-exported NVMe-oF | development-only receipts |

### 3.16 Receipts

[ARCH] A provider receipt is bound to operation, scope and generation, but cannot prove a physical flush; such
providers stay in the TCB and require qualification (MVP §20 L1440; MKT §16 L728). [ARCH] Persist the
topology/placement generation with protection receipts (MVP §11 L810). [ARCH] No fake successful durability receipts
(CPD §5 L194). [ARCH] Provider receipts alone never prove correct ACL evaluation or physical durability, and a
provider's signature or success receipt never substitutes for durability qualification (MKT §3 L82; §17 L755).
[ARCH] Persistence/protection providers do not redefine what a durable acknowledgement means (MVP §20 L1496).
Field set and Rust shapes below are [PROPOSED].

```rust
// crates/nv-stx-encoded-store/src/receipt.rs   (schemas/records/pf-durability-receipt.v1.toml)
pub struct DurabilityReceipt {
    pub receipt_version: u16,                 // 1
    pub record_id: RecordId,
    pub tenant: TenantId, pub namespace: NamespaceId, pub security_domain: SecurityDomainId,
    pub node: NodeId,
    pub locator: RecordLocatorV1,             // 80-byte form, §3.14
    pub allocation_generation: u64,
    pub logical_length: u64, pub stored_length: u64,
    pub prefix_crc32c: u32, pub payload_crc32c: u32,
    pub representation: Representation,      // echoed from the written header, never from bucket defaults
    pub flush_profile: FlushProfileCode,
    pub qualification: Qualification,         // Production | DevelopmentOnly; kernel rejects DevelopmentOnly in production profiles
    pub sync_seq: u64,                        // lane's successful fdatasync sequence
    pub writer_epoch: u64,                    // node placement epoch (SEAM-11 row of the SEAM-06 §3.3 registry)
    pub staging_lease_id: StagingLeaseId,     // copied from the record header (offset 168); SEAM-05 links this copy
                                              // to its CommitId through the SEAM-03 StagingLease record
    pub provider_digest: PackageDigest,       // CP-014 build identity (SEAM-16)
    pub scope_capability: ScopedCapabilityId, // SEAM-14 kind 0x00D6; binds receipt to operation and scope
}
```

[PROPOSED] `ProtectionReceipt` (one per record or stripe, aggregating `DurabilityReceipt`s) is defined by SEAM-05
§3.11. IO owns protection (brief §3). The type is housed in `nv-stx-encoded-store` per SEAM-01 §3.4. This seam owns
only `DurabilityReceipt` above and its on-disk and wire encoding. [ARCH] The topology/placement generation is
persisted with protection receipts (MVP §11 L810); SEAM-05 carries both fields.

### 3.17 Read and verification

[ARCH] Readers verify checksums and any applicable AEAD and decode only what each record records; explicit `none`
needs no transform provider or key call; a missing decoder is an explicit error, never raw reinterpretation (MVP §9
L605; MKT §6 L244). [ARCH] Hints are never trusted for integrity: recheck fragment identities, generations and
checksums before use (MVP §12 L886). [ARCH] A checksum does not prove cryptographic authenticity (MKT §6 L244).

`read_record` [PROPOSED]:

1. Check the scope (READ, tenant, namespace) and that `locator.pool_id` is a pool on this node in a readable state.
2. `openat2` the segment through the pool root (fd cache bounded, §3.22); verify the segment header once per open:
   tenant, namespace, allocation, segment ID and generation equal the locator and the allocation descriptor
   [ARCH] verify ownership on every open (MVP §5 L357).
3. Read the prefix (normally the first 4 KiB of the span); decode; reject unknown required features, critical TLVs,
   codes or versions; check `record_id`, tenant, namespace, security domain against the scope and the request.
4. Raw record and partial range: read only the blocks covering the range; verify their CRCs. Otherwise read the whole
   payload, verify block CRCs, `payload_crc32c` and the trailer. Since 0.12 a range read (`req.range` is `Some`)
   works as follows [PROPOSED] (INV-PF-50, CT-PF-51):
   - The requested `[start, start + len)` may be unaligned. The store aligns it to its **covering window**
     `[⌊start / cbs⌋ × cbs, min(⌈(start + len) / cbs⌉ × cbs, stored_length))`, where `cbs` is the record's
     `check_block_size`. It reads only that window, verifies every block of it against the record's block table, and
     writes it to `buf[0 .. window_len]`.
   - A covering window longer than `MAX_READ_WINDOW` (§3.22) or than `buf` is `PF_LENGTH_OVERFLOW`. That is decided
     after the prefix decode and before any payload byte is read: refused, never truncated (small ranges never read a
     whole object [ARCH] (MVP §18 L1232)).
   - `payload` and `verified` are exactly the covering window. `blocks` carries that window's CRCs, copied from the
     record's decoded block table, which the prefix CRC protects and step 3 ties to the record's identity; they are
     never computed from the bytes read. The store never returns bytes outside the covering window: a reader that
     wants the requested sub-range narrows to it at `start − verified.start`.
   - A whole read (`req.range` is `None`) returns `blocks: None`. Its check stays the trailer and `payload_crc32c`,
     and it is never bounded by `MAX_READ_WINDOW`.
   - §3.8 range-checks `check_block_size` (4 KiB-1 MiB) but does not require a power of two. A reader that splits a
     range at power-of-two window boundaries can therefore receive `PF_LENGTH_OVERFLOW` for a CRC-valid record with an
     odd block size; it fails closed and serves nothing.
   - At the full MAX_READ_WINDOW (1 MiB), a whole-record read of a record whose stored_length exceeds MAX_READ_WINDOW
     is issued as read-window range pieces [PROPOSED] (with SEAM-05 OD-IO-21, the GET planner). Each piece takes the
     range read's checks: the covering window, its blocks against the prefix-CRC-protected table, then
     CheckRange::Blocks. The pieces' table CRCs, combined in order, must equal the directory's payload_crc32c; on a
     mismatch the record's last piece is not released. A window that ends at the record's end also checks the record
     trailer. Records of at most MAX_READ_WINDOW keep the sealed whole read.
5. Return an `EncodedRecord` whose typed buffer kind follows the stored representation (`Raw`, `Compressed`,
   `Encrypted`; SEAM-09) plus the parsed header. PF never decompresses or decrypts; the namespace worker does, after
   integrity verification [ARCH] (MVP §12 L900).
6. On CRC failure: return `PF_CHECKSUM_MISMATCH` with the locator, report to CP-016 for repair, and let SEAM-05 read
   another copy. Never return bytes that failed verification.

What a reader of `read_record` does with the result (0.12) [PROPOSED]:
- A reader mints `Verified` only through SEAM-09's record verifier (`HostLease::into_verified`, SEAM-09 §3.4, 0.12).
  The store's verification is never the reader's only check (the deferral of D36 X5-c1).
- For a range read the reader builds SEAM-09's `CheckRange::Blocks` from `EncodedRecord.blocks`: the store's word,
  as SEAM-05 OD-IO-21 (b) accepts. First it checks that `verified` is the covering window of the range it asked for,
  that `blocks` names that window's first block and block count at the header's `check_block_size`, and that the
  payload is the window's length. Without that check, a window shifted by whole blocks with its own correct CRCs would
  pass the verifier, which checks only CRC against bytes and length against `first_block`.
- The GET slot limit (nv-stx ruling, option (b), 4 November 2026). The object engine's GET refuses a record whose
  `stored_length` exceeds its read slot, for every GET kind (whole object, record-aligned range and sub-record
  range), with one code and before any read or lease. This is a stated limit tied to the deployment rule "GET slot ≥
  maximum record size" (`max_record_payload`, §3.22), which SEAM-21 and SEAM-19 slot sizing are to guarantee. Serving
  such a record as block windows, with the whole-object digest, is later work. Within a record that fits, a
  sub-record range reads only its covering block windows, each at most `min(slot, MAX_READ_WINDOW)` long.

### 3.18 Relocation, compaction and reclamation

[ARCH] Compaction writes new durable segments, switches locations transactionally, and removes old segments only
after readers, backups and recovery no longer need them (MVP §10 L752). [ARCH] Relocation uses verified copy,
generation changes, fencing and durability/retention guards before old allocations are released (MVP §6 L442).
[ARCH] The kernel fences replaced identities, validates protection and commits new generations before CP-017
reclaims (MVP §17 L1199). [ARCH] Reclaimed space is reassigned only after prior references retire and the new owner
cannot retrieve stale bytes (MVP §5 L375; MKT §3 L88).

Guards the kernel checks before it issues a RELOCATE or RECLAIM scope (all [ARCH]; the checks run in SEAM-03/SEAM-05,
this seam only executes under the resulting scope):

| Guard | Source |
|---|---|
| Reachability, retention and read/upload/backup pins rechecked in the authoritative transaction | MVP §10 L746 |
| Every committed version, multipart upload, active read, staging lease, retained snapshot and incomplete backup checkpoint protected; immutable-root reachability, durable pins, generation fences and a conservative reclamation delay | MVP §10 L748; §14 L1007 |
| Reference counts may accelerate reclamation but never prove that a shared chunk can be deleted | MVP §10 L748 |
| GC flips the chunk's coordination record (live generation → retiring) before deletion so no new reuse pin can be taken; reclamation waits for existing pins, read epochs and retention barriers (the record family lives in SEAM-03) | MVP §10 L750 |
| Object/chunk pins and TiKV MVCC retention are separate obligations; both must cover a valid inventory or recovery point before a segment is reclaimed | MVP §6 L405; CHECK §H1 L54 |
| A retained manifest and every chunk it references stay pinned; retention-aware relocation replaces redundant copies only after verified replacement protection is durable | MVP §7 L550 |
| Relocation, compaction migration, rebalance and repair use topology tags and verify the protection policy before committing authoritative placement | MVP §11 L808 |

[ARCH] COPY is not relocation: COPY goes through the ordinary object path (SEAM-05), decodes only the source's
recorded transforms, applies only the destination's selected transforms and writes independent destination records;
it never clones source envelopes or dedup references across encryption profiles (MVP §9 L590; §18 L1337; MKT §9
L483). [PROPOSED] CP-014 therefore never copies a record span into an allocation of another namespace or another
security domain; only relocation within the same `(tenant, namespace, security_domain)` copies spans.

[PROPOSED] **Relocation copies record spans verbatim** except physical fields (allocation ID/generation, segment
generation, record sequence), recomputes `prefix_crc32c` and the trailer, and verifies the source span before
writing. Record ID, representation, IN_AAD TLVs, AEAD_PARAMS, payload and payload CRCs are unchanged; the only
non-physical change allowed is replacing WRAPPED_DEK with the current superseding envelope (OD-PF-18). The target
segment must have the same tenant, namespace and security domain as the record header; otherwise
`PF_OWNERSHIP_MISMATCH`. Copies go through buffers;
`copy_file_range`, `FICLONE`, `FICLONERANGE` and `FIDEDUPERANGE` are never used (INV-PF-08).

```mermaid
sequenceDiagram
    participant P as CP-017 planner
    participant K as kernel
    participant S as CP-014
    participant MD as metadata (SEAM-03)
    P->>K: proposal(segment X gen g, live records, target allocation)
    K->>K: check reachability, retention, pins, generations (snapshot + live pins)
    K-->>S: StoreScope(RELOCATE, exact generations)
    S->>S: verify source spans, write to compaction lane, fdatasync
    S-->>K: RelocationReceipt(old -> new locators)
    K->>MD: txn: replace locators, bump protection generation, mark X compaction_source
    Note over K,MD: readers already holding old locators keep working: X is not deleted yet
    K->>K: wait for read epochs, backup checkpoints, recovery pins on X
    K-->>S: StoreScope(RECLAIM, segment X, generation g)
    S->>S: re-check segment generation = g, move to retiring, unlink, fsync(dir)
    S-->>K: ReclaimReceipt
```

**Abandoned stream segments** [PROPOSED] (0.14, PILOT): the one RECLAIM path before CP-017. When a stream (§3.7
"Stream lanes") is abandoned before its publication began, nothing in metadata references its records: no version,
manifest, chunk staging or RecordDirectory row was written, the staging lease is the writer's own and dies with the
stream, and no pin, read or backup can name an unpublished record (the §3.18 guards hold trivially). The storage
kernel then issues a `StoreScope` with `RECLAIM` and calls `EncodedStore::release_stream(scope, stream, segments)`,
naming the exact `(segment_id, segment_generation)` of every segment the stream's own receipts name. CP-014 refuses
the whole call with `PF_OWNERSHIP_MISMATCH`, before any unlink, unless each named segment is one it opened for that
stream in the scope's allocation; then, per segment, it re-checks the generation in the on-disk header, unlinks the
file and `fsync`s its directory (INV-PF-21). A release with no segments needs only WRITE and keeps everything (a
completed stream, or one whose publication began and so may be referenced). Not covered, left for CP-017: a crash
between abandonment and the unlink, a segment opened with no receipt (its first append failed), every non-stream
record, and segment generations, which are never returned.

**Stale-byte rule** [PROPOSED]: CP-014 never exposes bytes it did not write in the current segment lifetime: new
segment space comes from spans CP-014 wrote whole, including zero padding and the zero-ahead zeros (§3.7); a locator into a reused region fails the header `record_id`/`segment_generation` checks. No
raw block or extent access exists for anyone, so there is no block-level reuse path. CT-PF-24 proves this on a real
card.

### 3.19 Recovery

[ARCH] Keep checksummed recovery records for torn tails and incomplete writes (MVP §5 L377). [ARCH] Recovery
reconciles durable receipts with metadata and never exposes a partial object (MVP §9 L601). [ARCH] A returning old
node stays quarantined until membership and storage generations are reconciled; replacement media get new
identities and reused media are verified before adoption (MVP §17 L1203, L1208).

**Node start sequence** [PROPOSED]

1. For each configured pool: run the §3.4 mount and descriptor checks; take `LOCK`; failures set the pool `failed`.
2. Load and verify every `ALLOC.desc`; a descriptor whose IDs do not match its directory is moved to `q/`.
3. For each segment: a segment header or seal block that decodes as `PF_FORMAT_UNSUPPORTED`, or a seal that
   fails `verify_seal` with it (§3.7), is reported and left as it is. It is not scanned, truncated or resealed
   [PROPOSED] (0.3, the principle ruled on #72). Valid seal block ⇒ verify seal index digest lazily (scrub) and
   mark `sealed`. No seal block (CRC or magic fails, §3.7) ⇒
   scan forward from the segment's `first_record_offset` (§3.7; 4096 for an alignment up to 4096, 0.9): decode prefix, verify the block table, `payload_crc32c` and trailer (full
   verification, because unsynced writes can reach the medium out of order, so a valid header and trailer do not prove
   the payload between them); stop at the first incomplete record. A record that decodes as
   `PF_FORMAT_UNSUPPORTED` (a CRC-valid record that this reader cannot accept, §3.8) is not incomplete: the scan stops,
   the segment is left untruncated and unsealed and is never reopened for appends, and the record is reported in the
   `RecoveryReport` [PROPOSED] (0.2, review on #72). After an incomplete record, `ftruncate` to the end of the last
   complete record,
   `fdatasync`, write seal index + seal block, `fdatasync`. The segment is never reopened for appends. Records beyond
   the truncation point never had receipts (INV-PF-43), so truncation loses nothing that was acknowledged.
4. Segment header ownership mismatch (tenant/namespace/allocation differ from `ALLOC.desc`) ⇒ move to `q/`, raise an
   isolation alarm (SEAM-18), never read it for data.
5. Build a `RecoveryReport` per allocation: complete records found (record ID, staging lease, locator, CRCs) and
   segments truncated. Hand it to the kernel; SEAM-05 reconciles with the record directory: referenced and present ⇒
   fine; referenced and missing/corrupt ⇒ under-protected (CP-016 repair); present and unreferenced after its staging
   lease expired ⇒ orphan for CP-017.
6. Only then accept new WRITE scopes on this node.

**Torn tail as absent** [PROPOSED, separate item, no code yet]: recovery may treat a torn tail followed only by zeros as
absent (as it treats a torn tail today) only after checking the torn offset against the RecordDirectory: an offset a
live `0x22` entry or a locator references is corruption, not a torn write (`PF_FORMAT_UNSUPPORTED` or an alarm; the
segment is not reclaimable; INV-PF-33's kernel recheck of reachability).

**Adoption of existing media** (card replacement) [PROPOSED]: the pool keeps `pool_id` only if the cluster's
metadata still lists it, the fs UUID and device identity match, and a full recovery scan plus scrub pass; then
`node_id` is rewritten and `pool_generation` bumped. Otherwise it is registered as a new pool. Admission of the new
node identity itself is SEAM-13. [ARCH] The failed node's identity and placement epoch are fenced before a
replacement is admitted, and copying old state does not inherit the failed card's trusted status (MVP §17 L1201-L1202);
[ARCH] role and network changes cannot erase retained storage (ADMIN §9.3 L295), and a failed admission cannot delete
retained replicas or falsely create another independent failure domain (CONF §14 L579), so a pool whose adoption fails
is left untouched and reported, never reformatted, and its copies are not counted toward protection until adopted.

**Development snapshots** [ARCH]: consistent snapshots of a development pool use real quiescing/checkpoints; any other
capture is labelled crash-consistent and is recovered through this ordinary start sequence, never by a special
loader (PDE §6 L135).

### 3.20 Inspection diagnostics

[ARCH] Read-only scoped segment/manifest integrity inspection through approved handles (ADMIN §9.4 L319); emergency
tools for segment inspection and checksummed manifests exist, but independent database snapshots stay the recovery
basis (MVP §11 L812). [PROPOSED] `inspect` returns headers, codes, lengths, CRC/digest status and segment state; never
payload bytes, keys, wrapped DEKs or another namespace's entries. Namespace-scoped inspection requires a namespace
INSPECT scope; infrastructure-scoped inspection returns counts and states only. The routes and CLI are SEAM-17's
[PROPOSED]: `POST S/storage-pools/{pool_id}/inspections` (infrastructure scope, counts and states only) and
`POST N/storage-inspections` (namespace INSPECT scope), each with list/item reads (SEAM-17 §3.20), exposed as
`nv-stxctl storage inspect` (SEAM-17 §3.24.2 group `storage`); an offline break-glass mode is OD-PF-12.
Inspection reports each unsealed segment's zero-tail length (bytes from the end of its last record to EOF) [PROPOSED].

### 3.21 Rust contract

[ARCH] `EncodedStore`/`ProtectionProvider` provide namespace-scoped raw/transformed record I/O, durability receipts,
replication/EC results and exact protected-generation references, and providers do not redefine durable
acknowledgement (MVP §20 L1496). [ARCH] Trusted data-path providers are typed direct/batched Rust calls resolved at
initialization or request-plan construction (MVP §20 L1446; MKT §3 L80). The trait shapes, method set and the
`PoolLifecycle` split below are [PROPOSED].

```rust
// crates/nv-stx-encoded-store/src/lib.rs
// [package.metadata.nv-stx] seams-owned = ["SEAM-04"]
// seams-consumed = ["SEAM-02", "SEAM-06", "SEAM-09", "SEAM-11", "SEAM-14", "SEAM-20"]
pub const SEAM_VERSION: &str = "0.1";

/// Scope carried by every call. In-process value form of a SEAM-14 `ScopedCapability` of
/// `CapKind::StoreScope` (9), issued by nv-stx-kernel; its expiry and generations (SEAM-14: TTL,
/// admission and policy generation) bound the scope, so PF adds no lease epoch of its own.
/// CP-014 re-verifies it against on-disk descriptors and headers (INV-PF-09).
pub struct StoreScope {
    pub capability: ScopedCapabilityId,    // SEAM-14 ID kind 0x00D6 (not SEAM-02's feature `CapabilityId`)
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    pub allocation: AllocationId,
    pub allocation_generation: u64,
    pub ops: StoreOps,                     // bitflags: WRITE | READ | VERIFY | RELOCATE | RECLAIM | INSPECT | RECOVER
    pub writer_epoch: Option<u64>,         // required for WRITE: the holder node's placement epoch
                                           // (SEAM-11 row of the SEAM-06 §3.3 registry)
    pub exact_generations: Vec<SegmentGen>,// RELOCATE / RECLAIM name exact (segment, generation) pairs
}

pub struct RecordWrite<'a> {
    pub record_id: RecordId,               // fresh CSPRNG Id128 from the issuing authority (SEAM-02); never content-derived
    pub kind: RecordKind,
    pub security_domain: SecurityDomainId,
    pub representation: Representation,    // what was actually applied to THIS payload
    pub logical_length: u64,
    pub payload: EncodedBuf<'a>,           // SEAM-09 typed buffer: Raw | Compressed | Encrypted | Metadata
    pub tlvs: &'a [TlvRef<'a>],            // PROFILE_CONTEXT always; KEY_CONTEXT/WRAPPED_DEK/AEAD_PARAMS only if encrypted
    pub staging_lease: StagingLeaseId,
}

pub struct WriteBatch<'a> { pub lane: LaneClass, pub media: MediaClass, pub records: &'a [RecordWrite<'a>] }

pub struct ReadRequest { pub record_id: RecordId, pub locator: RecordLocatorV1, pub range: Option<StoredRange> }

pub struct EncodedRecord<B> {
    pub header: RecordHeaderV1, pub payload: B, pub verified: VerifiedExtent,
    pub blocks: Option<VerifiedBlocks>,    // 0.12: Some exactly for a range read (§3.17 step 4, §3.21a)
}

/// Node-local persistence. Implemented by CP-014. Static dispatch in the hot path; a `dyn` adapter exists for
/// conformance substitution tests (MVP §4 L343: no per-byte virtual dispatch).
pub trait EncodedStore: Send + Sync + 'static {
    fn descriptor(&self) -> &StoreDescriptor;   // provider digest, format versions, codes, features, flush profiles
    fn write_records(&self, scope: &StoreScope, batch: WriteBatch<'_>)
        -> impl Future<Output = Result<Vec<DurabilityReceipt>, PfError>> + Send;
    fn read_record<B: AlignedBufMut>(&self, scope: &StoreScope, req: ReadRequest, buf: B)
        -> impl Future<Output = Result<EncodedRecord<B>, PfError>> + Send;
    fn verify(&self, scope: &StoreScope, target: VerifyTarget)            // record | segment | allocation (scrub)
        -> impl Future<Output = Result<VerifyReport, PfError>> + Send;
    fn relocate(&self, scope: &StoreScope, plan: RelocationPlan)
        -> impl Future<Output = Result<RelocationReceipt, PfError>> + Send;
    fn reclaim(&self, scope: &StoreScope, op: ReclaimOp)                  // whole segments only
        -> impl Future<Output = Result<ReclaimReceipt, PfError>> + Send;
    fn seal_lanes(&self, scope: &StoreScope) -> impl Future<Output = Result<(), PfError>> + Send;
    fn recover(&self, scope: &StoreScope) -> impl Future<Output = Result<RecoveryReport, PfError>> + Send;
    fn inspect(&self, scope: &StoreScope, target: InspectTarget)
        -> impl Future<Output = Result<InspectionReport, PfError>> + Send;
    fn capacity(&self) -> CapacityReport;       // per pool: usable, reserved, live (committed protected), staging,
                                                // migration (temporary relocation copies), dead (reclaimable),
                                                // foreign (pre-existing non-nv-stx bytes on adopted XFS) (SEAM-11/21)
}
// [ARCH] Placement accounting keeps committed protected data, staging, temporary migration copies and reclaimable
// bytes apart, and never sums deduplicated logical object bytes as physical rack usage (MVP §16 L1123);
// deduplication does not waive logical-byte charges, which SEAM-25 measures separately (ADMIN §6 L212).
// CapacityReport counts physical bytes on disk (spans incl. framing and padding), never logical bytes.

/// Pool lifecycle on this node (CP-014). Routes in SEAM-17; decisions by operator/CP-013; state of record in SEAM-03.
pub trait PoolLifecycle: Send + Sync + 'static {
    type Pool: EncodedStore;                                                                       // (0.13, §3.21a)
    fn open(&self, mount_ref: &Path, reg: &PoolRegistration)                                       // (0.13, §3.21a)
        -> impl Future<Output = Result<Self::Pool, PfError>> + Send;   // §3.4 pre-write checks, then LOCK; one owner
    fn discover(&self) -> impl Future<Output = Result<Vec<StorageDiscovery>, PfError>> + Send;    // read-only
    fn adopt(&self, policy: &ProvisioningPolicy) -> impl Future<Output = Result<PoolDescriptor, PfError>> + Send;
    fn activate(&self, pool: PoolId) -> impl Future<Output = Result<(), PfError>> + Send;
    fn set_state(&self, pool: PoolId, s: PoolState) -> impl Future<Output = Result<(), PfError>> + Send;
    fn create_allocation(&self, scope: &AllocationGrant) -> impl Future<Output = Result<AllocationDescriptor, PfError>> + Send;
}

/// Cluster protection (replicas now, EC in M2). Composes local EncodedStore, SEAM-08 replication and CP-012.
/// `ProtectionReceipt` and `ProtectedSubject` (Record(RecordId) | Stripe(StripeId)) are SEAM-05 §3.11 types,
/// housed in this crate per SEAM-01 §3.4; the receipt carries subject, topology_generation and
/// placement_generation (MVP §11 L810) and aggregates the PF `DurabilityReceipt`s of §3.16.
pub trait ProtectionProvider: Send + Sync + 'static {
    fn protect(&self, scope: &ProtectScope, req: ProtectRequest<'_>)
        -> impl Future<Output = Result<ProtectionReceipt /* SEAM-05 §3.11 */, PfError>> + Send;
    fn read_protected<B: AlignedBufMut>(&self, scope: &ProtectScope, subject: ProtectedSubject, range: StoredRange, buf: B)
        -> impl Future<Output = Result<EncodedRecord<B>, PfError>> + Send;   // healthy EC: data fragments only;
                                                                            // `blocks` for EC reads: deferred with this trait (M2)
    fn rebuild(&self, scope: &ProtectScope, plan: RebuildPlan)
        -> impl Future<Output = Result<ProtectionReceipt /* SEAM-05 §3.11 */, PfError>> + Send;
}
```

### 3.21a Write/read subset v1 (0.10)

[PROPOSED] (D36 WP-D0-15 S4b-1; lane nv-stx's WP-D0-13 S2 engine stages records to CP-014 through it.)
`nv-stx-encoded-store::store` ships the part of §3.16 and §3.21 that one durable write and its read use. §3.16 and
§3.21 name types that no seam defines. Each is mapped below onto its owner's existing type, so nothing gets a second
owner. Everything the subset leaves out is **deferred, never stood in for**.

| §3.16/§3.21 name | v1 subset |
|---|---|
| `PfError` | SEAM-20 `NvStxError` carrying a registered `PF_*` code. There is no separate type |
| `EncodedBuf<'a>` | `&'a [u8]`: the bytes of a SEAM-09 kernel `HostLease` (`view()`), or of any in-process buffer the caller borrows for the whole call. A shared borrow cannot be written by anyone while the call runs, so it meets §3.15 step 2 ("write only from a buffer the store owns"). The caller copies a buffer that a peer, a worker or another process can still write before passing it. No buffer trait is defined here (SEAM-09 owns buffer types) |
| `AlignedBufMut` | `&mut [u8]` (for example a `HostLease::spare(n)`, committed by the caller afterwards). Buffered I/O (OD-PF-05 (a)) needs no alignment. An aligned buffer type arrives with `O_DIRECT`, which is deferred. Since 0.12 its length is at least the covering window's length for a range read (§3.17 step 4) and at least `stored_length` for a whole read; the store writes from `buf[0]` and the caller commits `payload.len()` bytes |
| `Representation` | `{ representation_version: u16, chunking: ReprTag, checksum_code: u16, compression: ReprTag, encryption: ReprTag }`, using SEAM-02 `ReprTag`s and echoed from the written header (INV-PF-30) |
| `PackageDigest` | SEAM-02 `ArtifactDigest` (§3.7b there; SEAM-19 owns its meaning): the digest of the artifact containing CP-014, given to the store at construction. SEAM-16 to confirm the alias |
| `FlushProfileCode` | The §3.5 `flush_profile_code` enum (`nv-stx-format::desc::FlushProfile`), with `Qualification` from the same table |
| `StoredRange` | `{ start: u64, len: u64 }` within the stored payload, with `start + len ≤ stored_length` (checked) |
| `VerifiedExtent` | The `StoredRange` actually read and verified: `[0, stored_length)` for a whole read; for a range read, since 0.12, exactly the covering window of §3.17 step 4 (INV-PF-50) |
| `VerifiedBlocks` (0.12) | `{ check_block_size: u32, first_block: u64, count: u32, crcs: [u32; MAX_VERIFIED_BLOCKS] }` in `EncodedRecord.blocks`, `Some` exactly for a range read. Fields are private. The one constructor, `VerifiedBlocks::from_table`, copies a slice of the record's decoded block table and refuses more than `MAX_VERIFIED_BLOCKS` entries (`PF_LENGTH_OVERFLOW`). Accessors read it; `crcs()` is exactly `count` entries. It is fixed-size and `Copy` (1 KiB inline), so a reader carries it with its lease without allocating. The CRCs are the blocks `verified` covers, never computed from the bytes read (INV-PF-50) |
| `ReadRequest` | `{ record_id, security_domain: SecurityDomainId, locator, range: Option<StoredRange> }`. §3.21's form lacks the domain. A segment holds one domain (INV-PF-07), and CP-014 checks a segment's owner, domain included, on every open (INV-PF-09). The record directory knows the domain, so the reader names it, and a mismatch is `PF_OWNERSHIP_MISMATCH`. The check is never dropped |

**In the subset:**
- `StoreScope { capability, tenant, namespace, allocation, allocation_generation, ops, writer_epoch }`.
- `StoreOps` with `WRITE` and `READ`, and since 0.14 `RECLAIM` (bit 4), for §3.18 "Abandoned stream segments" only.
  Any other bit is refused (`PF_OWNERSHIP_MISMATCH`).
- Since 0.14: `WriteBatch.stream: Option<StagingLeaseId>` (§3.7 "Stream lanes"), `SegmentRef { segment_id,
  segment_generation }` (built from a receipt's locator), and `EncodedStore::release_stream(scope, stream, reclaim:
  &[SegmentRef])` with the §3.18 rules. Its trait default, for a store without stream lanes, keeps everything and
  refuses any reclaim.
- `RecordWrite`, `WriteBatch`, `ReadRequest`, `EncodedRecord` and `DurabilityReceipt` (§3.16's fields, with the
  mapping above).
- Since 0.12: `EncodedRecord.blocks`, `VerifiedBlocks`, and the constants `MAX_READ_WINDOW` and `MAX_VERIFIED_BLOCKS`
  (§3.22), with the range-read contract of §3.17 step 4. CP-014 reads the covering window straight into the caller's
  buffer and copies the CRCs from its decoded prefix, with no allocation in the warm range path.
- `EncodedStore { write_records, read_record }`. In CP-014, `write_records` checks the scope before any I/O, then:
  - a WRITE op is required, with `writer_epoch` present;
  - the allocation's `ALLOC.desc` (§3.6) must be `Active` and name this pool and the scope's tenant, namespace,
    allocation and allocation generation, and a new segment's generation must not exceed its
    `segment_generation_reserved_to`. Record headers are built from the scope, so `ALLOC.desc` is the on-disk owner
    a write is checked against (INV-PF-09);
  - every record's tenant, namespace, allocation and generation come from the scope;
  - a segment's owner comes from the scope, never from a record;
  - records go to one lane per (allocation, security domain, lane class, PROFILE_CONTEXT), with one `fdatasync` per
    lane per call, and each receipt is issued after it (INV-PF-11).
- Since 0.13 (D9 E2b), the `open` subset of `PoolLifecycle`, through which nv-stx-storage binds its configured pools:
  - `PoolRegistration { cluster_id, node_id, pool_id, fs_uuid, attachment }` (the §3.4 registration, moved unchanged
    from CP-014 into `nv-stx-encoded-store::pool`). `attachment` is the attachment discovery observed, after the
    caller checked its class against the registered one.
  - `PoolLifecycle { type Pool: EncodedStore; open(mount_ref, reg) }`. `mount_ref` is a configuration reference,
    never an identity (INV-PF-10). `open` writes nothing until every §3.4 "before the first write" check has passed,
    in this order:
    1. the mount is opened without following a symlink, and its `statx` mount ID selects the mountinfo entry, whose
       mount point must equal `mount_ref` and whose device must equal the opened fd's;
    2. the `statfs` type;
    3. `nv-stx` is opened beneath the mount (§3.4 resolution flags), and its mount ID must equal the mount's;
    4. the fs UUID is udev's for that device, and an absent one refuses (never guessed, never read from `POOL.desc`);
    5. `POOL.desc` is read beneath that pool-root fd, and the §3.4 identity checks run.
    An absent `nv-stx` is "descriptor absent": `open` never creates a pool root. An observed `unknown` attachment
    admits no `production` descriptor, because the device may be host-exported (INV-PF-42, fail-closed). The first
    write is `LOCK`. It is opened or created `O_CLOEXEC`, mode 0600, beneath the pool root, refused unless it is a
    regular file, and `flock`ed exclusive and non-blocking; a held lock refuses (INV-PF-36). The lock lives as long as
    the returned pool. Every refusal is `PF_POOL_UNAVAILABLE` (or `PF_IO` for an I/O failure), and the store's values
    come from the verified descriptor. CT-PF-52 covers this on the build host.

**Deferred** (named, so no caller expects them):
- `descriptor`/`StoreDescriptor`, `verify`, `relocate`, `reclaim`, `seal_lanes`, `recover`, `inspect` and `capacity`.
- `exact_generations` and the RELOCATE/VERIFY/INSPECT/RECOVER ops, and RECLAIM beyond a stream's own segments.
- The rest of `PoolLifecycle` (`discover` as a trait method, `adopt`, `activate`, `set_state`, `create_allocation`),
  and `ProtectionProvider`.
- The `DurabilityReceipt` wire and on-disk encoding (`schemas/records/pf-durability-receipt.v1.toml`).
- The OD-PF-05 worker pool. Until it lands, v1's futures do their blocking I/O on the thread that polls them, so a
  caller drives them from a blocking-capable thread.
- The OD-PF-15 window: the WP-D0-13 engine's durability stage batches records into one call.
- `segment_generation` from the allocation's reserved block (S8 adoption). v1 takes a configured start and labels it
  stubbed.

### 3.22 Defaults and limits

| Parameter | Default | Range / bound | Tag / source |
|---|---|---|---|
| Segment target size | 256 MiB (NVMe), 1 GiB (HDD) | 256 MiB–1 GiB for evaluation | [ARCH] range (MVP §5 L373); per-media default [PROPOSED] |
| Dedup chunk size (CP-009) | 1 MiB fixed | content-defined only after cost measurement | [ARCH] (MVP §10 L633) |
| Raw frame size (CP-014, no dedup) | 1 MiB | 64 KiB–`max_record_payload` | [PROPOSED]; tuned independently of multipart part and wire window [ARCH] (MVP §18 L1231) |
| `max_record_payload` | 4 MiB | ≤ 16 MiB | [PROPOSED] |
| `record_alignment` | 4096 B | 512–65536, power of two | [PROPOSED] (OD-PF-03) |
| `check_block_size` | 64 KiB | 4 KiB–1 MiB | [PROPOSED] |
| `MAX_READ_WINDOW` (0.12) | 1 MiB | fixed: the longest covering window of one range read (§3.17 step 4); equal to the largest `check_block_size`, so every record admits a one-block window. Not coupled to any reader's slot | [PROPOSED]; small ranges never read a whole object [ARCH] (MVP §18 L1232) |
| `MAX_VERIFIED_BLOCKS` (0.12) | 256 | fixed: `MAX_READ_WINDOW` / the smallest `check_block_size` (4 KiB) | [PROPOSED] |
| Manifest page max | 32 KiB including header and CRC / ≤ 509 64-byte entries | fixed; fits SEAM-03's ≤ 64 KiB value bound, which stores the page verbatim | [PROPOSED] (OD-PF-07, closed) |
| Group commit window | 2 ms or 8 MiB | measured in M0 | [PROPOSED] (OD-PF-15) |
| Submission depth per device | 64 | bounded | [ARCH] bounded (MVP §5 L377); value [PROPOSED] |
| Preallocation step | 4 MiB doubling to 64 MiB | ≤ segment target | [PROPOSED] |
| Idle lane seal | 60 s | | [PROPOSED] |
| Open segment fds per node | 4096 | bounded LRU | [PROPOSED] |
| Pool repair/compaction reserve | 20% planning reserve (SEAM-11 `cluster.repair_reserve_pct`) | replace with a topology capacity model | [ARCH] (MVP §5 L369) |
| High-water / low-water: stop new allocation / resume | SEAM-11 `pool.high_water_pct` / `pool.low_water_pct` (80 % / 75 % of usable bytes, OD-TOP-11) | owned by SEAM-11; reject writes before repair ability is lost | [ARCH] behaviour (MVP §5 L369); thresholds [PROPOSED] (SEAM-11 §3.28, OD-TOP-11) |
| Replicas for small objects, manifests, active ingestion | 3 | — | [ARCH] (MVP §11 L772) |
| EC | 4+2 on six distinct nodes (M2) | — | [ARCH] (MVP §11 L766) |
| One-node development protection | local copies only, never advertised HA; extra processes or extra pools on one card never count as independent replicas, EC domains or voters | — | [ARCH] (MVP §11 L762; §3 L232; §5 L363) |

### 3.23 Extension points and confidential-layer reservations

These are the persistence hooks later phases and optional integrations rely on. Baseline v1 writes none of the
confidential fields but must reject them correctly and keep the contract shape stable.

| Extension point | What the baseline must already provide | Tag | Source |
|---|---|---|---|
| Confidential profile on the same persistence path | `EncodedStore` accepts raw or transformed records in the baseline and only encrypted immutable records plus allowed opaque placement data for the confidential profile, on the same XFS/EC/repair path and without working keys or S3 names; it returns durability receipts with authenticated namespace and record ownership | [ARCH] | MVP §4 L324; CONF §1 L19; §1.3 L64; COV §9 L224; FF L208 |
| Reserved authenticated extension context | TLV range 0x8000-0x8FFF and required bit 31 (§3.9, §3.10); baseline readers reject them with `PF_PROFILE_UNSUPPORTED` | [ARCH] reservation (CONF §1.3 L74); [PROPOSED] encoding | CONF §1.3 L74; MVP §23 L1688 |
| Confidential record authentication | record identity, suite, lengths and key generation are authenticated (§3.11 AAD plus WRAPPED_DEK `key_version`); the manifest's object/version/range-to-record mapping is authenticated separately (§3.13) | [ARCH] | CONF §5.2 L194; MVP §4 L339 |
| Ciphertext-only BF tier | EC, repair and relocation run without data-decryption keys; infrastructure administrators rebuild ciphertext without plaintext access | [ARCH] | CONF §5.2 L200; COV §9 L228; CONF §14 L557 |
| Untrusted-buffer validation | store-owned snapshot of every received buffer before checksum, parse and write (§3.15 step 2) | [ARCH] for confidential (CONF §6 L306); [PROPOSED] for baseline | CONF §6 L306 |
| Range reads | independently verifiable records; confidential range reads use authenticated chunking, never unauthenticated partial decryption | [ARCH] | CONF §5.2 L198; §11 L392 |
| Nonce safety after restore | a restored or cloned pool never resumes a nonce sequence: every newly encoded record takes a fresh random DEK (§3.11); unqualified snapshot/migration paths stay disabled for confidential pools | [ARCH] | MVP §10 L639; CONF §5.2 L198; §8 L335 |
| Interface freeze | versioned `EncodedStore`, `TransformProvider` and record schemas are frozen at the C1 handoff; baseline raw/no-transform operation stays independently supported | [ARCH] | COV §10 L240; CONF §14 L535; MVP §21 L1576-L1578 |
| Same engine, same formats | the confidential layer uses the same S3 engine, formats and cluster services; any schema extension follows the compatibility protocol (§5) rather than a second object engine | [ARCH] | MVP §21 L1576, L1578 |
| FP-03 `ContextCacheProvider` | may use CP-014 backing records through existing scoped buffer/transfer leases; its fingerprint, lineage, expiry and ephemeral-acknowledgement contracts stay distinct from S3 records and from this seam's durability receipts | [ARCH] | CPD §7 L289; FPC §5 L96 |
| Cache/index packages | declare supported representations and reject incompatible ones; they cannot silently require an unselected transform or data KMS | [ARCH] | FPC §2 L40 |
| SNAP/SPDK storage attachment | optional CP-013/CP-014 attachment profile; XFS remains the baseline backend; attachments record device/controller and block-device ownership, flush semantics and failure dependencies; a writable device is never shared with an independently owning SPDK/SNAP engine | [ARCH] | NVI §2 L73 |
| cuFile/GDS and cuObject | client-side or transport integrations; they do not replace DPU XFS persistence, do not accelerate XFS on the DPU and create no parallel raw device, database or object namespace | [ARCH] | MVP §2 L61; NVI §2 L97; §3 L134; CPD §4 L181 |
| Future file protocols | internal XFS segment files are never exported over NFS/SMB; a writable file contract needs a separately frozen design | [ARCH] | COV §6 L171; FF L108 |
| Operator import into a confidential namespace | goes through an authorised client/export-import path: raw source records are read directly only when the source selected no transforms, otherwise decoded with the source's providers; the destination re-encrypts; never a segment-file copy | [ARCH] | CONF §15.3 L635; MVP §5 L379 |

### 3.24 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). SEAM-19 §3.28 defines the profiles, the host classes and when "a BlueField exists";
this subsection does not redefine them. It lists each BlueField-only statement of this seam and how it reads in each
profile. Every statement not listed applies to both profiles unchanged, and nothing here relaxes a `bluefield` rule.
The on-disk format is the same in both profiles (INV-PF-27).

- [ARCH] (MVP §24 L1776) Until the operator decides D35.2, `generic-host` is for development and test only: no
  production device admission, no production key release, and only the development KMS. [PROPOSED] Until then no
  generic-host pool is ever qualified `production`.
- [ARCH] (MVP §24 L1780) A `generic-host` node is not deployable, and records no generic-host evidence, until its code
  exists. [PROPOSED] For this seam, that code is OD-PF-23's: until OD-PF-23 is decided and its code lands (D35 item 2),
  no generic-host pool exists, and no device on a generic host is provisioned, adopted or mounted as a pool.
- [ARCH] (MVP §24 L1778) Power-loss durability is never claimed on EC2. [PROPOSED, D35 item 2] A pool on EC2 never
  records `xfs-plp-device` or any other flush profile that claims power-loss protection, and a kernel crash or an
  instance kill there establishes crash consistency only (SEAM-19 §3.28.4, INV-DEP-60).
- [ARCH] (MVP §24 L1778) On EC2, data pools live only on instance-store NVMe, labelled ephemeral; EBS never holds a
  data pool. [PROPOSED, D35 item 2] How a pool records the `ephemeral` label is part of OD-PF-23's code.

**Attachment classification on a generic host** [PROPOSED, D35 item 2; recommended default of OD-PF-23]:
- A new `attachment` value, `host-pcie`, means NVMe on the generic host's own PCIe hierarchy, owned by nv-stx. It is the
  `generic-host` profile's only pool-eligible attachment. It is not DPU-owned and never satisfies a DPU-owned-disk row
  (SEAM-19 §3.28.5).
- EBS and any other network block device (NVMe-oF over `rdma`, `tcp` or `fc`) are rejected at discovery: discovery
  reports them as never a candidate, and provision and adopt refuse them. `loop`, `unknown` and non-NVMe devices are not
  pool-eligible either.
- On EC2, a device is classified from its NVMe model string, read at preflight, and the rule fails closed: a device not
  positively classified as local NVMe (instance store) is not eligible. Hypothesis, not verified: EBS volumes also
  report the `pcie` transport, so §3.2's transport attribute alone cannot tell them apart. The exact model strings, and
  the positive rule for each non-EC2 host class, are qualified in phase 0 and recorded before first use (SEAM-19
  §3.28.4).
- `dpu-pcie` and `dpu-hba` keep their meaning and are never reported on a generic host.
- The §3.10 `attachment` row gains the `host-pcie` code only when OD-PF-23 is decided and its code lands (D35 item 2):
  the `nv-stx-format` `AttachmentClass` enum, the `nv-stx-encoded-store` `Attachment` type, `pf-codes.v1.toml` and the
  golden fixtures, in one change.

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §3.2 step 3: a host-side storage service path is `development-only` "because a host-owned path fails the all-on-BlueField condition" (MVP §1 L48, §5 L355) | Unchanged | No host-side storage service sits between the node and its disks: the generic host owns its NVMe directly. A network block device is rejected, never a pool (OD-PF-23) |
| §3.2 step 3 table, row `pcie` → `dpu-pcie` | Unchanged | Not used. A device is `host-pcie` only when positively classified as local NVMe, as above (OD-PF-23) |
| §3.2 step 3 table, rows `rdma`/`tcp`/`fc` and `loop` → `host-exported`, `development-only` (INV-PF-42) | Unchanged | Rejected at discovery and never a pool; a generic host has no host-exported development path (OD-PF-23). This is stricter than INV-PF-42, never weaker |
| §3.2 step 3: "`dpu-pcie` and `dpu-hba` are the DPU-owned attachment values"; §3.10 `attachment` codes 1 and 2 | Unchanged | Never reported. `host-pcie` is not DPU-owned (OD-PF-23) |
| §3.2 "Never candidates": the card's root filesystem and OS-state device; INV-PF-44 | Unchanged | Reads "the generic host's root filesystem and OS-state disk", found by the same mount rule. On EC2 that is the EBS root volume, which is never a pool in any case (SEAM-19 §3.28.4) |
| §3.2 "Never candidates": compute-tray drives and storage on an installed compute-tray DPU (MVP §3 L82; §19 L1370); INV-PF-44 | Unchanged | Not applicable to a `generic-host` node |
| §2 nv-stx-kms: "KMS state lives on independent DPU-local storage" (MVP §10 L678) | Unchanged | Until D35.2, only the colocated development KMS runs on a generic host (SEAM-19 §3.28.1) [ARCH] (MVP §24 L1776). Its state is never on a CP-014 pool, as in both profiles |
| §2 nv-stx-plugin and pdk-mcp "use real on-card XFS"; CT-PF-50 "CP-014 on actual on-card XFS" (MVP §18 L1335) | Unchanged: card integration evidence needs on-card XFS | Integration evidence uses CP-014 on actual XFS on the host's own NVMe. It is generic-host evidence only and never satisfies a card or multi-card row [ARCH] (MVP §24 L1777). A mock store, an in-memory `EncodedStore` or a host metadata fallback never counts, as on a card. A virtual EC2 instance's results carry `virtualized-host` (SEAM-19 §3.28.4) |
| §3.15 flush profiles; INV-PF-11 and INV-PF-32 qualification | Unchanged | On EC2, no flush profile or receipt claims power-loss durability (above). Until D35.2, no generic-host pool is `production` (above) |
| §3.11 "qualified DOCA acceleration" of AES-256-GCM; §3.12 and OD-PF-14 DOCA erasure coding; §3.23 cuFile/GDS and cuObject | Unchanged | No DOCA engine and no cuObject exist on a generic host [ARCH] (MVP §24 L1775). Transforms come from portable software providers that write the same record bytes (MVP §24 L1775; SEAM-16, D35 item 3). No format, code or AAD input changes |
| INV-PF-27 and CT-PF-02: byte identity across BF3/BF4, Arm64/x86_64 | Unchanged | Applies unchanged to both generic triples |
| INV-PF-49: requalification when "BlueField SKU, DOCA/BSP/firmware, kernel, device, CP-014 build" changes | Unchanged | The matrix reads host class (and instance type on EC2), kernel, device and CP-014 build. Generic-host evidence never implies BlueField results, nor the reverse [PROPOSED] |
| §9 stage rows and §9.1 (fsp01) | Unchanged; BlueField `NOT_AVAILABLE` rows stay open (D35.5) | A generic-host run of a CT-PF is recorded at level `generic-host` or `multi-host` and never ticks a real-card or multi-card row [ARCH] (MVP §24 L1777, L1779; SEAM-19 §3.28.5) |

## 4 Invariants

| ID | Invariant | Tag | Source |
|---|---|---|---|
| INV-PF-01 | Every record header carries format version, representation version, logical length, stored length, tenant ID, namespace ID, security-domain ID, unique record ID, integrity checksum and segment generation. | [ARCH] | MVP §5 L375 |
| INV-PF-02 | Compression and encryption are explicit in every record (`none` or codec/suite + version); missing or unknown is never `none`. | [ARCH] | MVP §4 L339; §5 L375 |
| INV-PF-03 | Code value 0 in any code field is invalid and rejected; `none` has a non-zero code. | [PROPOSED] | enforces INV-PF-02 |
| INV-PF-04 | An unknown format version, required feature bit, critical TLV, codec, suite or chunking code causes an explicit rejection; the reader never strips, ignores or substitutes a weaker interpretation. | [ARCH] | MVP §4 L333; CONF §1.3 L74; MVP §18 L1325 |
| INV-PF-05 | A raw (`encryption=none`) record has no KEY_CONTEXT/WRAPPED_DEK/AEAD_PARAMS, and writing or reading it makes no KMS or KeyProvider call. | [ARCH] | MVP §5 L375; §10 L631; MKT §17 L760 |
| INV-PF-06 | A segment file, EC stripe/protected group and manifest page contain data of exactly one namespace; appends are refused when record and segment owners differ. | [ARCH] | MVP §5 L375; MKT §3 L84 |
| INV-PF-07 | A segment holds records of one security domain. | [PROPOSED] | OD-PF-04 |
| INV-PF-08 | No hardlink, reflink, clone, shared extent or dedup reference crosses namespaces; CP-014 never calls `FICLONE`, `FICLONERANGE`, `FIDEDUPERANGE` or `copy_file_range` (lint-enforced). | [ARCH] rule (MVP §5 L375); syscall ban [PROPOSED] | MVP §5 L375; CPD §1 L61 |
| INV-PF-09 | Ownership (tenant, namespace, allocation, record ID, generations) is verified against the scope and on-disk headers on every open, read, relocation and recovery. | [ARCH] | MVP §5 L357; §6 L413 |
| INV-PF-10 | No write happens to a pool until fs type, mount identity, fs UUID and `POOL.desc` are verified; all paths are resolved beneath the verified pool root without crossing mounts or symlinks. | [ARCH] (missing mount rule, confined resolution); mechanism [PROPOSED] | MVP §5 L357, L359 |
| INV-PF-11 | A durability receipt is issued only after successful `fdatasync`/`fsync` of the data, directory sync for new segment files, under a flush profile whose device flush/FUA behaviour is qualified (or labelled development-only). | [ARCH] | MVP §5 L377; §9 L595; CHECK L229 |
| INV-PF-12 | After a failed `fdatasync` or write, the segment is poisoned; no receipt covers data not covered by an earlier successful sync; `fdatasync` is never retried to create a success. | [PROPOSED] | supports INV-PF-11 |
| INV-PF-13 | Torn or incomplete records are detected by prefix CRC, block CRCs and trailer, and are never returned or counted as durable. | [ARCH] detection by checksummed records; [PROPOSED] the three-part mechanism | MVP §5 L377; §9 L601 |
| INV-PF-14 | Records and sealed segments are immutable and operators do not edit segment files; CP-014 deletes only whole segments. | [ARCH] immutability, no operator edits; [PROPOSED] whole-segment deletion | MVP §5 L373, L379 |
| INV-PF-15 | No inode per S3 object; S3 keys, bucket names and object names never appear in paths or on-disk structures. | [ARCH] | MVP §5 L373; §7 L528; §8 L580 |
| INV-PF-16 | `EncodedStore`, EC, repair, allocation and placement never require S3 names, DEKs or a decrypting callback. | [ARCH] | MVP §4 L335; §18 L1325 |
| INV-PF-17 | Lengths and offsets use checked 64-bit arithmetic; segment, record, page and SDK limits never limit object size. | [ARCH] | MVP §8 L582; CONF §5.2 L198 |
| INV-PF-18 | Space is reassigned to a new owner only after prior references retire, and the new owner cannot read stale bytes. | [ARCH] | MVP §5 L375; MKT §3 L88; CPD §4 L154 |
| INV-PF-19 | Relocation/compaction writes durable copies first; the kernel switches locations transactionally; old segments are deleted only after readers, backups and recovery release them. | [ARCH] | MVP §6 L442; §10 L752; §17 L1199 |
| INV-PF-20 | Relocation changes only physical header fields (and may fold in the current envelope from OD-PF-18 by replacing the WRAPPED_DEK TLV); record ID, representation, IN_AAD TLVs and payload are unchanged; AAD excludes physical fields and WRAPPED_DEK. A same-profile rewrap never rewrites or relocates a record by itself. | [PROPOSED]; rewrap without rewriting object data [ARCH] (MVP §10 L643) | §3.11, §3.18; MVP §10 L643 |
| INV-PF-21 | CP-014 performs a destructive operation only under a kernel-issued RECLAIM scope naming exact segment generations, and rechecks the generation before unlinking. | [ARCH] | MVP §10 L746 |
| INV-PF-22 | Existing filesystems are never silently erased; formatting or reclaiming an occupied device requires an explicit authorised provisioning policy and verified device identity. | [ARCH] | MVP §5 L367; ADMIN §9.3 L296; DIST §2.2 L69 |
| INV-PF-23 | The empty core never probes, formats or mounts customer storage, and the management host journal never lives on a CP-014 pool. | [ARCH] | MVP §3 L189; ADMIN §1.1 L21, L36 |
| INV-PF-24 | Tenant workers, bucket plugins, nv-stx-lb and management clients never receive pool paths, pool descriptors, locators or device access. | [ARCH] (workers/plugins); [PROPOSED] (lb, clients) | MVP §5 L359; MKT §14 L675; COV §1 L25 |
| INV-PF-25 | A raw or baseline record can never be read as confidential by changing a flag; baseline code rejects `trust_class = confidential` and the `CONFIDENTIAL_PROFILE` bit. | [ARCH] | MVP §4 L339; §23 L1688; CONF §1 L19 |
| INV-PF-26 | PF returns the representation tags exactly as stored; it never reports a transformed record as raw, and a missing decoder downstream is an explicit error. | [ARCH] | MVP §9 L605; CPD §1 L55 |
| INV-PF-27 | The on-disk format is byte-identical across BF3/BF4, Arm64/x86_64 and role placements. | [ARCH] | MVP §3 L218, L227; §19 L1408; CONF §7 L316 |
| INV-PF-28 | Protection receipts carry the topology/placement generation (the `ProtectionReceipt` type is SEAM-05 §3.11's; every `ProtectionProvider` implementation fills both fields). | [ARCH] | MVP §11 L810 |
| INV-PF-29 | EC layouts persist coding matrix/version, fragment order, lengths, checksums and encryption descriptors; a fresh 4+2 stripe is acknowledged only when all six fragments are durable on independent nodes. | [ARCH] | MVP §11 L770-L772 |
| INV-PF-30 | Logical length before padding is recorded so compressed and padded records are recovered exactly. | [ARCH] | MVP §9 L609 |
| INV-PF-31 | Representation fields describe the transforms actually applied to that record (incompressible content stored with `compression=none`), never bucket defaults. | [ARCH] | MVP §10 L635; §18 L1342 |
| INV-PF-32 | Receipts from pools whose flush profile is not qualified are labelled development-only and are rejected by the kernel in production profiles; no code path fabricates a receipt. | [ARCH] (no fake receipts, qualification); label [PROPOSED] | CPD §4 L154; §5 L194 |
| INV-PF-33 | Manifest pages are bounded; no manifest needs one database value or transaction; every page is authenticated by a digest chain anchored in metadata. | [ARCH] (bounded, separate authentication); digest chain [PROPOSED] | MVP §4 L339; §5 L375 |
| INV-PF-34 | Record, segment, stripe and allocation IDs are random; no identifier is an unkeyed content hash. | [ARCH] for the confidential layer and "never a noncryptographic checksum as sole identity"; [PROPOSED] random IDs in the baseline | CONF §5.2 L202; MVP §10 L633 |
| INV-PF-35 | `POOL.desc` persists cluster, node, pool ID, media class and format version; `ALLOC.desc` persists tenant, namespace, allocation ID and generation; no filesystem is assigned per namespace. | [ARCH] | MVP §5 L357, L361 |
| INV-PF-36 | One owning process per pool (`LOCK`), and a writable device is never shared between kernel XFS and an independently owning SPDK/SNAP engine. | [ARCH] | MVP §3 L212; NVI §2 L73 |
| INV-PF-37 | Raw persistence needs no installed transform provider and no dummy pass-through provider. | [ARCH] | MVP §10 L631; MKT §3 L125; CPD §1 L47 |
| INV-PF-38 | A dedup candidate is reused only if its stored representation, security domain and namespace equal the destination's pinned pipeline; otherwise a fresh record is written. | [ARCH] | MVP §10 L633; MKT §1 L50; CPD §4 L149 |
| INV-PF-39 | No per-namespace filesystem, volume, pool or device mode exists, even as a fallback; namespace creation allocates no dedicated volume. | [ARCH] | MVP §5 L361; §18 L1297; CPD §1 L61; ADMIN §1 L17; CHECK L9 |
| INV-PF-40 | A pool failure is reported as affecting every resident namespace; two mounts on one server never count as independent replicas. | [ARCH] | MVP §5 L361, L363 |
| INV-PF-41 | No on-disk field uses wall-clock time for ordering, expiry or validity. | [PROPOSED] | brief §6 clock fact; SEAM-06 |
| INV-PF-42 | Storage on a host-exported or otherwise host-serviced path is classified development-only and cannot be admitted to a production profile. | [ARCH] (host proxy fails) ; classification [PROPOSED] | MVP §1 L48; §5 L355 |
| INV-PF-43 | A durability receipt covers a record only if every byte from the segment start to the record's end was written and covered by one successful `fdatasync`; recovery truncation at the first incomplete record therefore never discards a receipted record. | [PROPOSED] | supports INV-PF-11, INV-PF-13; MVP §5 L377 |
| INV-PF-44 | The device holding the card's root filesystem and OS state area, and compute-tray cache/boot drives in the embedded profile, are never enrolled implicitly; co-hosting storage on a compute-tray DPU needs explicitly enrolled DPU-accessible storage (`bluefield` profile; `generic-host`: §3.24). | [ARCH] | MVP §3 L82; §18 L1316; §19 L1370; ADMIN §1.1 L36 |
| INV-PF-45 | An adopted or provisioned device has nv-stx-storage as its sole writer; a device with another active writer is refused. | [ARCH] one owner per writable disk; [PROPOSED] adoption check | MVP §3 L212; ADMIN §9.7 L366 |
| INV-PF-46 | CRC32C and other non-cryptographic checksums are integrity checks only; they are never a record identity, a dedup key or a claim of authenticity. | [ARCH] | MVP §10 L633; MKT §6 L244 |
| INV-PF-47 | A segment is reclaimed only when both obligations hold: object/chunk pins and the TiKV MVCC retention that protects the covering inventory or recovery point. | [ARCH] | MVP §6 L405; CHECK §H1 L54 |
| INV-PF-48 | A failed pool returns to `active` only after full verification, a recovery scan and kernel reconciliation of its storage generations. | [ARCH] reconciliation before a returning node rejoins; [PROPOSED] per-pool application | MVP §17 L1208 |
| INV-PF-49 | Data-integrity and throughput qualification of the persistence path is re-run whenever any matrix component (BlueField SKU, DOCA/BSP/firmware, kernel, device, CP-014 build) changes; BF3 development evidence never implies BF3 production storage support or BF4-equivalent throughput. | [ARCH] | MVP §19 L1408 |
| INV-PF-50 | A range read returns exactly the covering block window of the requested range (`payload` and `verified` are that window) and, in `EncodedRecord.blocks`, exactly the CRCs of the window's blocks copied from the record's decoded, prefix-CRC-protected block table, never computed from the bytes read. A whole read returns no blocks. A covering window longer than `MAX_READ_WINDOW` or than the caller's buffer is refused before any payload byte is read (0.12). | [ARCH] checksummed reads, no whole-object read for a small range; [PROPOSED] the window contract | MVP §9 L605; §18 L1232 |
| INV-PF-51 | A stream lane's segments hold only that stream's records, and `release_stream` unlinks only segments CP-014 opened for that stream in the scope's allocation, each named by its exact generation under a RECLAIM scope and re-checked on disk, all checked before the first unlink; a release with no segments unlinks nothing (0.14). | [ARCH] delete whole segments only, under the kernel's exact-generation scope; [PROPOSED] stream lanes | MVP §10 L746; §5 L373 |

## 5 Versioning and compatibility

| Rule | Tag | Source |
|---|---|---|
| Formats are versioned from the first stored object and the first prototype | [ARCH] | MVP §4 L339; §21 L1584 |
| Each structure has its own `*_format_version` (pool, allocation, segment, record header, manifest page, stripe, locator, receipt). The representation code registry has `representation_version`. | [PROPOSED] | |
| Additive change without semantic change: new optional feature bit or non-critical TLV; no version bump; older readers ignore it | [PROPOSED] | extensible optional fields [ARCH] (MVP §4 L339) |
| Change that older readers must understand: new required bit, critical TLV or code; older readers reject explicitly | [ARCH] | MVP §4 L333 |
| The `flags` fields with no defined bit carry required bits only: the locator `flags`, the manifest page flag bits 3-7, the leaf entry `flags`, the seal-index entry `flags`, and TLV flag bits beyond CRITICAL/IN_AAD. An older reader rejects a set bit with `PF_FORMAT_UNSUPPORTED`. A new flag therefore needs a bump of the structure's `*_format_version`, or a bit in a feature-bits field, never a silent reuse of these bits | [PROPOSED] (0.2, rulings on #57) | enforces INV-PF-04 |
| Layout change: new `*_format_version`; readers support an explicit set of versions; writers write exactly one cluster-pinned version | [PROPOSED] | |
| Staged rollout: every storage node advertises supported format versions, codes and features through capability negotiation (SEAM-08/SEAM-11); the cluster write format (a new `StorageFormatVersion`, §3.1) is advanced (SEAM-19 config) only after every member that can hold a replica or fragment supports it | [ARCH] staged rollout; [PROPOSED] mechanism | CONF §1.3 L74 |
| No automatic migration, historical compatibility scans, legacy-reader retention, rollback or removal blockers; a changed stored format uses a new bucket and ordinary copy | [ARCH] | MVP §20 L1458; CPD §1 L57; MKT §9 L487 |
| Old records keep their recorded representation; changing bucket config never rewrites or reinterprets them | [ARCH] | MVP §18 L1342; MKT §17 L759 |
| Same-provider key rotation may rewrap DEKs without rewriting object data. The record and its segment are not touched: the rewrapped envelope is stored as a superseding envelope entry keyed by record ID, key ID and inverted key version (SEAM-03 family `0x26`, SEAM-15 semantics); the in-record WRAPPED_DEK stays the creation envelope; a later relocation for other reasons may fold the current envelope into the copy (INV-PF-20) (OD-PF-18) | [ARCH] rewrap without rewriting object data; [PROPOSED] mechanism | MVP §10 L643 |
| Changing the encryption provider/algorithm (or enabling/disabling encryption) needs a new bucket and ordinary copy; no in-place re-encryption or manifest switch | [ARCH] | MVP §10 L643; CPD §4 L151 |
| Confidential layer extends without a second object engine, using the same S3 engine, formats and cluster services | [ARCH] | MVP §21 L1576, L1578; CONF §1.3 L74 |
| The extension uses the reserved TLV range 0x8000-0x8FFF and required bit 31 | [PROPOSED] | §3.9, §3.10 |
| Mixed-generation clusters (BF3 with BF4, or different DOCA/BSP) need separate codec, capability, resource and scheduling qualification before they hold replicas of one record set; the on-disk format itself is identical | [ARCH] | MVP §19 L1408; CONF §7 L316 |
| Keeping a running provider generation until a safe cutover is runtime coordination only, not a promise to preserve historical decoders; missing provider/key or incompatible state yields explicit errors | [ARCH] | PCFG §4 L95; MVP §18 L1337 |
| The versioned `EncodedStore` and record schemas are frozen for the C1 confidential handoff and maintained M1-M3; versioning contracts are owned by kernel/provider admission and schema owners | [ARCH] | COV §2 L63; §10 L240 |
| Changes to these decisions update the architecture plan and companion contracts in the same change | [ARCH] | MVP §4 L349 |
| `SEAM_VERSION` in `nv-stx-format` and `nv-stx-encoded-store` equals this document's version; golden fixtures are regenerated only with a version bump | [PROPOSED] | brief §4 |

## 6 Failure semantics

Error names are proposals for SEAM-20; SEAM-20 owns final codes, S3 mapping and retry classes.

| Proposed code | Raised when | Retry class (SEAM-20) | Caller behaviour |
|---|---|---|---|
| `PF_FORMAT_UNSUPPORTED` | unknown version/feature/critical TLV/code; a CRC- or digest-valid structure that breaks a field rule (undefined flag bit, TLV type 0, non-zero padding, bytes after a TLV-area terminator; reserved bytes, zero IDs, flag/code consistency, out-of-range values; 0.2), in every structure (record TLV rules, images, seal index and seal block, manifest pages, locators) and between verified structures (`verify_seal`, the manifest chain, locator alignment; 0.3) | not retryable | explicit error; never treat as raw [ARCH] (MVP §9 L605); never truncated or discarded by recovery |
| `PF_PROFILE_UNSUPPORTED` | confidential trust class or bit 31 in baseline | not retryable | reject before keys or data [ARCH] (MVP §18 L1325) |
| `PF_CHECKSUM_MISMATCH` | prefix/block/payload/trailer CRC fails | retry another copy | read another replica/fragments; report to CP-016 |
| `PF_TORN_RECORD` | incomplete record during recovery or read: CRC, length or trailer evidence of an incomplete write only (0.2) | not retryable on this copy | treated as absent |
| `PF_OWNERSHIP_MISMATCH` | scope vs header/descriptor mismatch | not retryable | isolation alarm (SEAM-18), quarantine |
| `PF_STALE_GENERATION` | locator or scope generation older than on disk | retry after metadata refresh | re-resolve through SEAM-03 |
| `PF_CAPABILITY_INVALID` | scope expired, wrong ops, fenced epoch | retry with new scope | kernel re-issues or fails the operation |
| `PF_POOL_UNAVAILABLE` | pool `failed`, mount missing, `LOCK` held elsewhere | retry elsewhere | place on another pool/node (CP-013) |
| `PF_POOL_READ_ONLY` | high-water, ENOSPC | retry elsewhere | CP-013 selects another pool; admission backpressure (SEAM-21) |
| `PF_NO_CAPACITY` | no eligible pool for policy | not retryable now | reject the write; never reduce protection [ARCH] (MVP §11 L770) |
| `PF_FLUSH_FAILED` | write or `fdatasync` error | retry elsewhere | segment poisoned; records re-written in a new segment |
| `PF_LENGTH_OVERFLOW` | checked arithmetic fails | not retryable | precise error, never truncation [ARCH] (MVP §8 L584) |
| `PF_IO` | other I/O errors | retry elsewhere | pool may go `degraded` |

| Situation | Behaviour | Tag |
|---|---|---|
| Crash between writes and `fdatasync` | records without receipts are not referenced; recovery truncates and seals; SEAM-05 reconciles | [ARCH] (MVP §9 L601); procedure [PROPOSED] |
| Power loss after receipt | records must survive under the qualified flush profile; tested by power-pull | [ARCH] (MVP §18 L1266) |
| XFS shutdown / journal recovery | pool `failed`; correlated impact on all resident namespaces reported; reads move to other copies; repair scheduled | [ARCH] (MVP §5 L361; FAI §9 L147) |
| Missing mount | pool `failed`, zero writes; mountpoint on the boot fs is never written | [ARCH] (MVP §5 L357) |
| Corrupt fragment / replica | verification fails; repair from healthy copies before redundancy is exhausted | [ARCH] (MVP §11 L812) |
| The process open-file limit (`EMFILE`/`ENFILE`) on the store's data-path opens (segment, `ALLOC.desc` and floor descriptor opens, lane fd duplicates and directory reads, the ones behind `lane::open_err`/`fd_err`) (1.0, #3177, operator order of 19 November 2026: an fd limit is never a client throttle). The pool-open pass (`lifecycle`, `probe`) keeps its own refusals (`PoolRootUnusable`, `LockOpen`, `DescriptorUnreadable`), and a zeroer open that fails runs the lane without zero-ahead | never a client throttle: CP-014 raises plain `ERR_INTERNAL` (S3 500 `InternalError`, no backoff hint), never `PF_BACKPRESSURE`, which is retired (`0x0400000F`, kind and ordinal unchanged in `schemas/errors/pf.v1.toml`); nothing raises `PF_BACKPRESSURE` anywhere; a read open or a write batch at the limit closes the idle lanes and runs once more (`XfsStore::fd_retry`), logging an `error!` with the fd count if it fails again; an `O_DIRECT` read open at the limit reads buffered (a write-side `O_DIRECT` open is `ERR_INTERNAL` after the retry); it never latches a drive, never marks a pool degraded, and a scrub or EC member read failing at it is unverifiable, never `scrub_bad`, and is not rebuilt from other members; at start storage raises its soft `NOFILE` to the hard limit and logs an `error!` naming its unit below the 65,536 need (it never refuses to start) | [PROPOSED] |
| Insufficient healthy domains | admission failure, never a silent reduction | [ARCH] (MVP §11 L770, L808) |
| Selected codec/crypto missing or failing on write | explicit error; never fall back to raw | [ARCH] (MVP §10 L619; CPD §1 L55) |
| Ambiguous outcome (timeout after submit) | receipts are idempotent by `record_id`; a retried write uses a *new* record ID; the old one becomes an orphan if unreferenced | [PROPOSED]; recovery by IDs [ARCH] (MVP §9 L597) |
| Interrupted compaction | old segment untouched until kernel commit; new partial segment truncated/sealed and its records orphaned | [ARCH] (MVP §10 L752; §18 L1266) |

## 7 Security and isolation

| Rule | Tag | Source |
|---|---|---|
| Namespaces share filesystems, allocators, journals and devices; segments, chunks, manifests and EC groups stay independently owned | [ARCH] | MVP §5 L359; MKT §3 L84 |
| The trusted persistence provider confines operations to namespace allocation handles; tenant workers get neither raw block access nor pool-root authority | [ARCH] | MVP §5 L359 |
| Quotas and directory names are not a security boundary; enforcement is scope + header verification + confined resolution + permissions/MAC | [ARCH] | MVP §5 L359 |
| Identical content in another namespace is stored independently and separately encrypted when encryption is selected; raw copies may be byte-identical with independent ownership | [ARCH] | MVP §6 L417; §18 L1297 |
| Lower-layer content dedup or clone mechanisms that create cross-namespace shared extents are disabled | [ARCH] | MVP §5 L375 |
| Shared journals, allocators and lower-device parity are permitted infrastructure with documented correlated failure and no tenant access to raw structures | [ARCH] | MVP §5 L375; CONF §1.2 L52 |
| Reuse of storage across namespaces only after fencing old references, protecting retained data and clearing/relabelling, before a new capability | [ARCH] | MKT §3 L88; CPD §1 L63 |
| Persistence never needs S3 names or DEKs; working keys stay on the object-execution side | [ARCH] | MVP §4 L335 |
| Chunk identifiers are random; fingerprints are keyed by a private namespace secret | [ARCH] | CONF §5.2 L202; MVP §10 L633 |
| Received shared buffers are treated as mutable adversarial memory: CP-014 checksums and writes from a store-owned snapshot | [PROPOSED] (the rule is [ARCH] for the confidential layer; adopted here for the baseline) | CONF §6 L306 |
| Internal XFS files are never exported over NFS/SMB or file protocols | [ARCH] | COV §6 L171; FF FF-009 L108 |
| APIs exposing filesystem paths, raw files or blocks to tenant code are rejected; no arbitrary file/block read/write management API | [ARCH] | MVP §20 L1503; ADMIN §9.3 L296 |
| First-party plugins get no hidden filesystem privileges | [ARCH] | MVP §20 L1530 |
| Inspection output never contains payload, keys, wrapped DEKs or foreign-namespace entries | [PROPOSED] | §3.20 |
| Provider receipts are trusted assertions within the TCB and are qualified, not independent proof | [ARCH] | CPD §4 L154; MKT §16 L728 |
| Without encryption the product claims no at-rest confidentiality for those bytes and reports it truthfully | [ARCH] | MVP §10 L649; MKT §17 L760 |
| No supported function requires backend filesystem access; operators import/export through the object API or an explicit future ingestion tool, never by editing segment files | [ARCH] | ADMIN §1 L15; MVP §5 L379 |
| XFS POSIX permissions and modes on pool files are infrastructure protection only; they are never an object ACL, and Windows security descriptors and S3 grants live in metadata (SEAM-14), never in segment files | [ARCH] | MVP §13 L979, L985 |
| Core framing/authentication, ciphertext manipulation, EC writes and record persistence stay with product providers, never tenant callbacks; vendor adapters create no parallel raw device, database or object namespace | [ARCH] | MKT §6 L226; NVI §3 L134; CPD §4 L181 |
| Record-level redundancy/repair continues for quarantined objects without granting content access; raw repair stays inside the admitted infrastructure boundary | [ARCH] | MKT §7 L259 |
| A confidential namespace never deduplicates, reflinks or shares record references with any other namespace, including a baseline namespace of the same tenant | [ARCH] | CONF §1.2 L50 |
| Shared-failure qualification (disk-full, journal recovery, exhausted device pools) and namespace-scoped recovery/export preserve every owner even though journals and allocators mix records of many namespaces | [ARCH] | FAI §9 L147; FF L206; MVP §18 L1297 |

What must never cross this seam: S3 names, DEKs or unwrapped keys, decryption callbacks, pool paths or locators to
tenant code, cross-namespace references of any kind, and unverified bytes to a client.

## 8 Performance and resource budgets

All numbers are proposed engineering acceptance criteria, not achieved benchmarks [ARCH] (MVP §1 L50).

| Item | Statement | Tag |
|---|---|---|
| I/O model | asynchronous I/O, bounded submission depth, preallocation, aligned buffers; `io_uring` and `O_DIRECT` evaluated on the selected kernel | [ARCH] (MVP §5 L377) |
| First implementation | asynchronous to every caller (futures with a bounded in-flight count per device), executed as `pwritev`/`preadv` on a bounded I/O worker pool, buffered I/O + `fdatasync`; `io_uring`/`O_DIRECT` backends added behind the same trait after M0 measurements on kernel 6.8.0-1030-bluefield (the D26 pin). Whether a worker-pool backend satisfies "asynchronous XFS I/O" for production is part of OD-PF-05 | [PROPOSED] (OD-PF-05) |
| Small range reads | read only covering check blocks of raw records; never the whole object | [ARCH] (MVP §18 L1232) |
| NVMe vs HDD | NVMe for manifests, active ingestion, latency-sensitive data and metadata WAL/SST; HDD for large sequential segments; NVMe metadata isolated from bulk writes | [ARCH] (MVP §5 L365; §18 L1232) |
| Write-back tier | NVMe acknowledges only after required replicas/fragments are durable; destage preserves protection | [ARCH] (MVP §5 L365) |
| Healthy EC reads | data fragments only, no full-stripe reconstruction | [ARCH] (MVP §9 L609) |
| EC overhead | 4+2 ≈ 1.5× encoded size before framing/alignment | [ARCH] (CONF §10 L363) |
| Framing overhead | 192 B header + 48 B PROFILE_CONTEXT TLV (8 B TLV header + 40 B value) + 4 B per 64 KiB block (64 B for 16 blocks) + 48 B trailer = 352 B for a 1 MiB raw record (≈0.03%), but 4096-byte alignment then rounds the span to 1 MiB + 4 KiB (≈0.39%); a 4 KiB object needs an 8 KiB span (2×). Choosing a raw frame payload of 1 MiB − 4 KiB, or packed small records, are the OD-PF-03 options to measure in M0 | [PROPOSED] |
| Per-chunk calls | typed provider calls, no per-chunk REST hop, no mandatory copies for extension points | [ARCH] (CPD §5 L202; MVP §4 L343) |
| Idle footprint | no open lanes, fds or preallocation for dormant namespaces | [ARCH] lazy allocation (MVP §6 L440; §18 L1295) |
| Causal traces | persistence spans carry the request/job ID, provider digest and configuration generation so traces correlate metadata transactions, persistence and publication. Span names are SEAM-18 §3.14's (`span-names.v1.yaml`): `pf.append` (`write_records`), `pf.fsync` (group-commit `fdatasync`), `pf.read` (`read_record`); `pf.relocate` (`relocate`) and `pf.reclaim` (`reclaim`) are requested from SEAM-18 | [ARCH] correlation (CPD §6 L267); [PROPOSED] span names (SEAM-18 §3.14) |
| Metrics to emit (rows of SEAM-18 `schemas/telemetry/metrics.v1.toml` with `owner_seam` SEAM-04, named under SEAM-18 §3.11) | `nvstx_pf_fdatasync_duration_seconds` histogram, `nvstx_pf_group_commit_bytes`, `nvstx_pf_records_written_total{repr}`, `nvstx_pf_checksum_failures_total`, `nvstx_pf_torn_records_recovered_total`, `nvstx_pf_pool_state`, `nvstx_pf_pool_bytes{state=usable\|reserved\|live\|staging\|migration\|dead\|foreign}` (the `CapacityReport` classes, §3.21), `nvstx_pf_open_lanes`, `nvstx_pf_segments{state}`; SEAM-18's floor table also registers `nvstx_pf_disk_io_duration_seconds` and `nvstx_pf_media_wear_ratio`, which CP-014 emits | [PROPOSED] |

## 9 Stage applicability

Stage definitions from MVP §21 L1558-L1584 (internal DEV milestones L1560-L1564, M stages L1570-L1573, stop/go
L1582, post-M0 critical path L1584) and PDE §7 L139-L153, §8 L157. [ARCH] Contract and format work completes before
broad feature growth (MVP §4 L349); early raw storage need not wait for billing, EC, optional transforms or full
Windows conformance, whose release gates are unchanged (MVP §21 L1566; PDE §7 L151).

| Stage | Frozen / built / qualified for this seam | fsp01 (single BF3 B3220) can show | Needs more hardware |
|---|---|---|---|
| M0 | [ARCH] Section 4 contracts and initial versioned record schemas, reviewed interface/schema ownership and an explicit raw/transformed persistence boundary; record/envelope extension strategy pinned; durable I/O measurements; DPU-owned shared XFS pools; actual BF3/BF4 access and DPU-accessible development storage (MVP §21 L1570; §23 L1688; PDE §8 L157). [PROPOSED] Concretely: freeze v1 of every structure in §3, the PF-local code registry, `EncodedStore`/`ProtectionProvider`/`PoolLifecycle` traits, receipt schema and golden fixtures; evaluate `io_uring`/`O_DIRECT` (MVP §5 L377 [ARCH]); pin the flush-profile qualification method. [ARCH] M0 is stop/go: failure to access local disks without host services forces an architecture revision, with no unqualified substitute (MVP §21 L1582) | Codec fixtures off card and on card (Arm64 = x86_64 bytes); `fdatasync` latency and group-commit curves on the development XFS pool on `/mnt/kingston1tb` labelled development-only; mount/UUID/descriptor negative tests with fixture-labelled loop XFS images. Every development XFS pool lives on the 1 TB NVMe `/mnt/kingston1tb`; the eMMC and the boot NVMe carry no pool (operator decision, 31 October 2026 (D24), which supersedes D5 for development data; OD-PF-20). That disk is acceptable BF3 development storage (operator decision, 31 October 2026 (D7)) but **cannot** satisfy the M0 stop/go disk-access condition, and its results are development storage evidence only, never durability or card-owned-disk evidence (D24); the BF3 half of the M0 plan's stop/go SG-2 is not an M0 stop/go requirement (D7) (OD-PF-20) | DPU-owned storage topology qualification (NVMe on a DPU-reachable PCIe hierarchy or HDDs behind a DPU-reachable HBA; Arm drivers, DMA/IOMMU mappings, reset, power-loss, independent boot) [ARCH] (MVP §5 L355; §21 L1582; CHECK L98): needs a BF3/BF4 with non-boot DPU-attached data media; the BF4 production baseline. For the M0 stop/go only the BF4 half is required (operator decision, 31 October 2026 (D7)). Card-owned-disk qualification is M0-M3 release-gate evidence run only on operator-provided hardware and never gates a development milestone (operator decision, 31 October 2026 (D24)) |
| DEV-0 | [ARCH] Real CP-014 XFS slice (with CP-019, CP-021, CP-013, CP-018, CP-023 slices) for raw object operations and restart recovery; full-stack resource fit measured; no fake durability receipts (PDE §7 L145; MVP §21 L1560; CPD §5 L194). [PROPOSED] Scope here: discovery, adopt, activate, segments, framing, `fdatasync`, read, restart recovery, one-node local protection | All of it on the development XFS pool on `/mnt/kingston1tb` (development-only receipts; OD-PF-20, D24); `kill -9`/restart recovery; torn-tail injection via test-build fault points; raw path with no nv-stx-kms running; resource fit of CP-014 alongside TiKV/PD, OVS, kubelet, DMS (≈2 GB baseline RAM measured, brief §6) | Power-pull durability; independent failure domains (both release-gate evidence on operator-provided hardware; neither gates DEV-0, operator decision, 31 October 2026 (D24)) |
| DEV-1 | [ARCH] Physical-card PDK, real S3 scenarios, causal traces, debugging and SSH/OS recovery (MVP §21 L1561; PDE §7 L146). [PROPOSED] For this seam: PDK scenarios exercise PF paths; persistence spans in traces (§8); read-only inspection via nv-stxctl; SSH recovery of a crashed storage service preserves pools | Yes, on fsp01 with a `card-guard` heartbeat timeout, pulling back only on a throttle signal (operator decision, 1 November 2026 (D25)) | — |
| DEV-2 | [ARCH] CP-007/CP-008 through the public SDK with real receipt/job/publication paths (MVP §21 L1562; PDE §7 L147). [PROPOSED] For this seam: negative tests that CP-007/CP-008 workers get no pool paths or locators (CT-PF-33) | Yes | — |
| DEV-3 | [ARCH] Remaining first-party providers at their M1/M2 scope; contract changes rerun real consumers (MVP §21 L1563; PDE §7 L148). [PROPOSED] For this seam: CP-009/010/011 transformed records (envelope/AEAD TLVs, LZ4 code), CP-016 scrub, CP-017 compaction/reclaim, CP-005 record copy, CP-012 codec on buffers | LZ4 compression on the CPU and LZ4 decompression on DOCA (BF3 DOCA Compress documents DEFLATE/LZ4 decompression and lists no BF3 hardware compression, so LZ4 compression runs on the Arm CPU [ARCH] (MVP §2 L70); behaviour on DOCA 3.5.0098 (D26) is qualified in M0); AES-256-GCM records with development keys (PDE §2 L35); DOCA erasure-coding encode/decode correctness on one card's buffers; compaction and scrub on the development pool | EC fragment placement on six distinct nodes; KMS on a dedicated card (SEAM-22). Both are release-gate evidence on operator-provided hardware and never gate DEV-3, which uses the colocated single-card development KMS (`development_boundary = true`) (operator decision, 31 October 2026 (D24)) |
| DEV-4 | [ARCH] Single-card BF3/BF4/DOCA/resource/attestation qualification continues on the one development card and the cluster/production suites are prepared; multi-card failure tests, remote RDMA, BF4-specific and card-owned-disk qualification are M0-M3 release-gate evidence on operator-provided hardware and never block development; development success waives no gate (MVP §21 L1564; PDE §7 L149, both as updated for operator decision, 31 October 2026 (D24)). [PROPOSED] For this seam: single-card qualification on the `/mnt/kingston1tb` development pool, and prepared release-gate suites for multi-card replication receipts, flush/FUA and power-loss qualification, card-owned-disk and HDD/HBA topology, BF4 and rack placement | Single-card qualification and the prepared suites; all results labelled single-card and development storage evidence only (D24) | Release-gate runs only, on operator-provided hardware (D24): ≥3 cards for replica receipts; ≥6 for 4+2; DPU-owned NVMe/HDD per SKU; lab power control |
| M1 | [ARCH] Explicit no-transform storage plus independently selected encryption/reduction; the no-transform/no-data-KMS configuration; combined BF3/BF4 single-node development and 3–4-node BF4 replicated storage; exit evidence includes crash recovery, no host storage process, format compatibility and unknown-security-profile rejection; all eight transform combinations with unselected packages absent; CP-014 `EncodedStore` and storage-pool system operations (MVP §21 L1571, L1580; §18 L1342; MKT §17 L759; COV §2 L38, L45; §4 L114) | Single-node combined BF3 development profile only, labelled development-only; its NVMe-oF data disk fails the "no host storage process" exit evidence | BF4 cards; multi-node fabric; DPU-owned data media |
| M2 | [ARCH] Rack-aware DOCA 4+2 EC, automatic shared pools with private logical allocations, storage-pool automation refinement (MVP §21 L1572; §22 L1605; COV §2 L38). [PROPOSED] For this seam: EC layout written (kind 3/4 records, stripe descriptors), replication-to-EC conversion | EC codec unit evidence only | ≥6 nodes across racks; ≥8 recommended for rebuild [PROPOSED] |
| M3 | [ARCH] 8–64-node operations, rolling upgrades, sustained performance; BF3 development results reported separately (MVP §21 L1573). [PROPOSED] For this seam: staged format-version advance during rolling upgrades (§5), repair under load | — | Production lab |

### 9.1 What the single fsp01 card can and cannot prove

- It **can** prove codec correctness, framing, recovery, verification, compaction and the raw/no-KMS path on real
  XFS mounted on the card, and measure CP-014's resource share next to the card's resident software (kubelet, OVS,
  DMS, XLIO; brief §6) [PROPOSED].
- `/mnt/kingston1tb` is the fsp01 host's 1 TB NVMe, which sits on the host bus and is reached by the card as an
  NVMe-oF/RDMA export from the host (observed 31 October 2026). Every nv-stx development XFS pool lives on it, beside
  the TiKV/PD development state (SEAM-03), and one card plus this disk is enough to complete DEV-0..DEV-4 and the PDK
  (operator decision, 31 October 2026 (D24)). It fails "a BlueField must actually own or access the disks without a
  host storage service" [ARCH] (MVP §1 L48; §5 L355). Its pool is registered `attachment = host-exported`,
  `qualification = development-only` with flush profile 99, and every receipt and report from it carries that label
  [PROPOSED]. OD-PF-20 (closed D7, D24) decided that it satisfies PDE's "real storage accessible to the DPU" (PDE §2
  L25) for development: it is acceptable BF3 development storage (operator decision, 31 October 2026 (D7)), labelled as
  above, and its results are development storage evidence only, never durability or card-owned-disk evidence
  (operator decision, 31 October 2026 (D24)). Since 0.13, the bed's descriptors are written by the test tool
  `examples/bed-pool-init`, a stand-in for adopt until OD-PF-06. Its `provisioning_policy_id` and
  `granted_by_capability` name no policy or capability [PROPOSED].
- The boot NVMe sits behind the BF3 SoC's own PCIe bridges, so the card can own NVMe on its own PCIe (brief §6). It
  carries only the OS and the installed nv-stx software, packages, configuration and host journal (the journal stays
  card-local so the empty host boots without a data disk, INV-PF-23), is excluded from enrollment (INV-PF-44), holds no
  pool and is never repartitioned or reformatted (operator decisions, 31 October 2026 (D5, D24)). The 38.8 GB eMMC is
  on the card and unused (brief §6); it holds no pool and is never wiped as part of the plan. D24 supersedes D5 for
  development data: D5's permission to wipe and format the eMMC stands, but nothing relies on it (operator decision,
  31 October 2026 (D24)).
- Development needs no card-owned data media. Card-owned-disk qualification (NVMe on a DPU-reachable PCIe hierarchy or
  HDDs behind a DPU-reachable HBA) is M0-M3 release-gate evidence run only on operator-provided hardware and never
  blocks or gates a development milestone [ARCH] (MVP §21 L1564; PDE §7 L149; operator decision, 31 October 2026
  (D24)).
- The card clock is unreliable (>1 year behind after reboot, brief §6); nothing in this seam depends on wall-clock time
  (INV-PF-41), so recovery and reclaim tests remain valid on it.
- It **cannot** prove independent-node HA, multi-node receipts, rack placement, EC fragment independence, remote RDMA
  replication or quorum survival [ARCH] (MVP §3 L254; PDE §2 L41); BF4 behaviour, HDD/HBA topology or production
  throughput [ARCH] (MVP §19 L1408); nor power-loss durability, because the card shares power and a thermally limited
  lab host with other sessions [PROPOSED] (brief §6). All of these are M0-M3 release-gate evidence on
  operator-provided hardware; none blocks or gates a development milestone (operator decision, 31 October 2026 (D24)).

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-PF-01 | Encode/decode round trip of every v1 structure (pool, allocation, segment header, seal index/block, record prefix, trailer, TLVs, manifest page, stripe descriptor, locator, receipt) against golden fixtures in `schemas/formats/fixtures/pf/`. Fixtures include: a 40-byte PROFILE_CONTEXT value with `profile_version > 2^32` and each `trust_class` code (1 accepted, 2 rejected in baseline, 0 rejected); MANIFEST_BINDING and page headers with a `u32` page number and non-zero reserved bytes rejected; a full 509-entry 32 KiB leaf page (510 entries, or 32 KiB exceeded, rejected); an interior page; an `ASSEMBLY` level-0 page of part-manifest entries; a `DurabilityReceipt` with `staging_lease_id` and a `ScopedCapabilityId` | golden-fixture |
| CT-PF-02 | Byte identity of fixtures produced on x86_64 (off-card) and aarch64 (on card) | golden-fixture + real-card |
| CT-PF-03 | Every code field with value 0x0000 is rejected; `none` decodes only from 0x0101 (compression) or 0x0201 (encryption); a code from the wrong SEAM-02 family is rejected | unit |
| CT-PF-04 | Unknown version, required bit, critical TLV, codec, suite, chunking code ⇒ `PF_FORMAT_UNSUPPORTED`; unknown optional bit/non-critical TLV ignored | unit + golden-fixture |
| CT-PF-05 | Fuzz `decode_record_prefix`, `verify_trailer`, manifest page and descriptor decoders (no panic, bounded allocation, checked arithmetic) | unit (cargo-fuzz) |
| CT-PF-06 | Consistency rules: ENCRYPTED ⇔ KEY_CONTEXT, WRAPPED_DEK and AEAD_PARAMS present; raw with any of them rejected; bit 31 or trust_class confidential rejected in baseline | unit |
| CT-PF-07 | Raw write/read makes zero KeyProvider calls and works with no nv-stx-kms deployed | real-card |
| CT-PF-08 | Missing mount: unmount the pool (fixture loop XFS), restart; no file appears under the empty mountpoint; pool `failed` | real-card |
| CT-PF-09 | Wrong fs UUID, foreign `POOL.desc`, mismatched `ALLOC.desc`, symlink and bind-mount inside pool root ⇒ refused | real-card |
| CT-PF-10 | Second process cannot take `LOCK`; pool reported `failed` for that process | real-card |
| CT-PF-11 | Receipts only after `fdatasync`: fault hook delays/forces failure of `fdatasync`; no receipt observed before success; failure poisons the segment | real-card |
| CT-PF-12 | Torn tails: truncate/corrupt at every byte offset class of the last record (header, table, payload, trailer); recovery truncates to the last complete record and seals | unit + real-card |
| CT-PF-13 | Power pull after acknowledgements under each claimed flush profile; every acknowledged record survives | multi-card (lab) |
| CT-PF-14 | Ownership: a locator of namespace A used with a scope of namespace B fails `PF_OWNERSHIP_MISMATCH`, no bytes returned | unit + real-card |
| CT-PF-15 | Two tenants × two namespaces with identical names/contents produce distinct allocations, segments and record IDs on the same pool; raw bytes may match, ownership differs | real-card |
| CT-PF-16 | Encrypted domains: identical plaintext in two namespaces yields distinct ciphertext, DEKs and envelopes | real-card (DEV-3) |
| CT-PF-17 | Static check: no `FICLONE`, `FICLONERANGE`, `FIDEDUPERANGE`, `copy_file_range`, `link`/`linkat` in CP-014 (clippy `disallowed-methods` + grep gate) | unit (CI) |
| CT-PF-18 | Range read of a raw record reads only covering check blocks (I/O accounting) and verifies them | real-card |
| CT-PF-19 | Corrupt one check block: range read outside it succeeds, inside fails; full read fails; scrub reports the record | real-card |
| CT-PF-20 | Relocation keeps record ID, representation, IN_AAD TLVs and payload; AEAD verification of a relocated encrypted record still passes, including when relocation folds in a superseding envelope (OD-PF-18) | unit + real-card |
| CT-PF-21 | Relocation into an allocation of another namespace is refused | unit |
| CT-PF-22 | Compaction interrupted at each step leaves the old segment readable and the new one orphaned/sealed; no visible loss | real-card |
| CT-PF-23 | Reclaim with a stale segment generation is refused; reclaim without RECLAIM scope is refused | unit |
| CT-PF-24 | Stale bytes: after reclaiming namespace A's segment and allocating namespace B's on the same pool, every read B can issue returns only B's written bytes or zeros; old locators fail | real-card |
| CT-PF-25 | Manifest pages: tiling, bounds (≤ 509 entries, ≤ 32 KiB including header and CRC, `u32` page numbers), digest chain verification, depth bound for a 50,000 GiB synthetic layout (arithmetic only, sparse: 51.2 M leaf entries ⇒ 100,590 leaf pages, 198 level-1 pages, 1 root, depth 3). Assembly case: an `ASSEMBLY` root over 10,000 part manifests (20 level-0 pages, 1 root) tiles the object and resolves through each part root digest with no extent copied; a gap or overlap between part-manifest entries, a part manifest of another tenant or namespace, a nested assembly, a part length that differs from its entry, a part-root digest mismatch, a part-manifest entry in a non-`ASSEMBLY` manifest, and mixed entry forms on one page are each rejected | unit |
| CT-PF-26 | Maximum-size unique object stored and recovered on real devices (not sparse) | multi-card (M1/M3) |
| CT-PF-27 | All eight dedup × compression × encryption combinations with unselected packages absent; records carry truthful codes; raw path segments, checksums and recovers | real-card (DEV-3) + multi-card (M1) |
| CT-PF-28 | After disabling compression, a dedup write with identical content does not reuse the compressed record; fresh record has `compression=none` | real-card |
| CT-PF-29 | Incompressible input with compression selected stores `compression=none` and no expansion | unit + real-card |
| CT-PF-30 | Discovery is read-only: file-level and block-level checksums of all discovered devices unchanged; empty-core boot performs no discovery | real-card |
| CT-PF-31 | Provisioning without a policy, or with a policy naming a different device identity, is refused; occupied filesystems untouched on adopt | real-card (fixture devices) |
| CT-PF-32 | Host-exported NVMe-oF pool classified development-only; kernel refuses its receipts in a production profile | unit (classification, 0.4) + real-card |
| CT-PF-33 | Plugin worker sandbox cannot open the pool root, list it, or obtain a locator (DEV-2 reference plugins) | real-card |
| CT-PF-34 | Replica protection receipts on three distinct nodes carry the topology generation; kernel rejects two copies on one server | multi-card |
| CT-PF-35 | EC 4+2: layout fields persisted; healthy reads touch data fragments only; loss of any two fragments reconstructs exactly; acknowledgement only after six durable fragments | multi-card (M2) |
| CT-PF-36 | XFS shutdown/ENOSPC/journal recovery: correlated unavailability reported for every resident namespace; recovery preserves all owners | real-card + multi-card |
| CT-PF-37 | Replacement media: reused pool adopted only after UUID/identity match and full scan; otherwise new pool ID | multi-card |
| CT-PF-38 | Inspection output contains no payload, keys or foreign entries | real-card |
| CT-PF-39 | Adapter substitution: a test `EncodedStore` (in-memory, labelled fixture-only) and CP-014 pass the same contract suite; integration acceptance uses CP-014 only | unit + real-card |
| CT-PF-40 | Staged format rollout: a node not advertising a format version receives no replica in that version; reader rejects unknown version explicitly | multi-card |
| CT-PF-41 | Out-of-order completion: a fault hook delays span N's write while span N+1 completes and a group `fdatasync` succeeds; no receipt is issued for N+1 until N is covered; crash at that point and recovery loses no receipted record (INV-PF-43) | unit + real-card |
| CT-PF-42 | Fault injection between every write-phase step of §3.15 (after prefix build, after submit, after write completion, around `fdatasync`, after receipt, during seal) and during descriptor updates; restart recovers to a state consistent with issued receipts [ARCH] (MVP §18 L1266) | real-card |
| CT-PF-43 | Qualification sizes and content: empty, 4 KiB, 64 KiB, 1 MiB, 64 MiB, multi-GiB objects and multipart boundaries, with unique incompressible, compressible, duplicate, partially duplicate and already-encrypted datasets, through all representation combinations; records carry truthful codes and lengths [ARCH] (MVP §18 L1245-L1246) | real-card (DEV-3) + multi-card (M1) |
| CT-PF-44 | Discovery never offers the root/OS-state device as an enrollment candidate, and an embedded-profile cache/boot drive is never enrolled without an explicit enrollment (INV-PF-44) | real-card |
| CT-PF-45 | Same-profile rewrap leaves the record's segment file byte-identical (checksum before/after) while reads succeed with the superseding envelope (MVP §10 L643; OD-PF-18) | real-card (DEV-3) |
| CT-PF-46 | Adoption is refused while another process holds the device writable or the filesystem is written by another service; adoption of a sole-writer filesystem leaves existing entries untouched (INV-PF-45) | real-card (fixture devices) |
| CT-PF-47 | A `failed` pool is not reactivated until verification, recovery scan and storage-generation reconciliation complete; writes are refused meanwhile (INV-PF-48) | real-card |
| CT-PF-48 | Reclaim is refused while either an object/chunk pin or the TiKV MVCC retention covering the inventory point is still required (INV-PF-47) | real-card (with SEAM-03 fixtures) |
| CT-PF-49 | Shared-profile namespace scope: two-namespace fixture on actual shared card services, XFS and TiKV/PD with separate owned records; foreign reads, scans, stale handles after cross-namespace capacity reuse and backup/restore requests fail without leaking names or content [ARCH] (MKT §11 L586; §17 L756-L757; CPD §6 L242) | real-card + multi-card |
| CT-PF-50 | Integration evidence for every real-card/multi-card CT above uses CP-014 on actual on-card XFS; no VM, mock store, in-memory `EncodedStore` or host metadata fallback counts as integration evidence [ARCH] (MVP §18 L1335; MKT intro L11; CPD intro L11) (`bluefield` profile; `generic-host`: §3.24) | real-card (policy check on evidence bundles) |
| CT-PF-51 | Range-read contract (INV-PF-50, 0.12), CP-014 on the build host's filesystem. An unaligned range returns exactly its covering window, its `verified` and the window's CRCs. The oracle is the test's own source payload: `crc32c_table` (the byte-table reference, independent of the `crc-fast` product path) over each block of the bytes the test wrote, never bytes re-read and never the store's table. A flipped byte in a covering block is `PF_CHECKSUM_MISMATCH` with no bytes; a flipped byte outside the window still reads. A covering window longer than `MAX_READ_WINDOW` or than `buf` is `PF_LENGTH_OVERFLOW`, paired with the same record read as a range of at most 1 MiB and whole (`blocks: None`). `VerifiedBlocks::from_table` refuses more than `MAX_VERIFIED_BLOCKS` CRCs. Range reads stay allocation-free once warm | unit |
| CT-PF-52 | `PoolLifecycle::open` subset (§3.21a, 0.13; INV-PF-10, INV-PF-36, INV-PF-42), CP-014 on the build host's filesystem, with the `statfs`/mount-ID facts injected through a test double, a fake mountinfo and a fake udev record. The tree is laid out as `examples/bed-pool-init` writes it. A verified pool opens, holds `LOCK` (0600, `O_CLOEXEC`), and a record written through it reads back byte for byte through a second open. Each §3.4 mismatch is `PF_POOL_UNAVAILABLE` with the pool tree byte-identical and no `LOCK`: a non-XFS type, no mountinfo entry for the fd's mount ID, an entry whose mount point is not `mount_ref`, a pool root on another mount, an absent, non-XFS or different udev UUID, a descriptor that is absent, invalid or names another cluster, node, pool or fs UUID, a zero registration node, host-exported production, and production with an observed `unknown` attachment (development-only with `unknown` opens). A missing `nv-stx` is never created. A symlinked `nv-stx`, `POOL.desc` or mount is refused, and so is a `LOCK` that is a directory, FIFO or symlink. A second `open` while the first pool lives is refused, and succeeds after the drop. The oracle for the real reader is the kernel's own answers taken another way: `fstatfs` equals `stat -f`, and the `statx` mount ID is an entry at the longest mountinfo prefix. A missing `stat` is NO DATA. The real-card halves stay CT-PF-09 and CT-PF-10 | unit |
| CT-PF-53 | Stream lanes and `release_stream` (§3.7, §3.18 "Abandoned stream segments", 0.14; INV-PF-51, INV-PF-21), CP-014 on the build host's filesystem. A stream's records, written in separate calls, share one segment apart from another writer's shared-lane record. DENY, with nothing unlinked: a stream batch holding another lease's record; a reclaim under a WRITE-only scope, at another generation, of the shared segment, or for a lease never written as a stream; the same release twice. PRESERVE: the stream's RECLAIM release unlinks exactly its segment, the `.seg` count and bytes return to the baseline, and the other record still reads back; a keep release leaves the segment readable and the stream's next write opens a new one. The oracle is the filesystem (file count and sizes), never the store's report | unit |

## 11 Related seams

| Seam | Relationship | Shared types / rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | crate placement and layering (`nv-stx-format` L1, `nv-stx-encoded-store` L2, both `forbid(unsafe_code)`); CP-014's `unsafe` allowance is set by SEAM-01, and any `unsafe` an io_uring backend needs (OD-PF-05) is confined to one module with `// SAFETY:` comments | crate paths, seam metadata, provider directory names |
| SEAM-02 domain-model (DM) | owns identity types and the representation-code registry PF stores; `RequestContext.storage_format` carries PF's `StorageFormatVersion` | `Id128` kinds (`RecordId`, `SegmentId`, `PoolId`, `AllocationId`, `EcGroupId`, `ManifestId`, `StagingLeaseId` 0x0020, tenant/namespace/security-domain/node/cluster IDs), `ManifestPageNo` (u32), `ProfileVersion` (u64), `TrustClass` DM-CBE variant codes (1, 2), `ReprTag`/`RecordRepresentation`, profile IDs (`trusted-infrastructure`, `confidential-namespace`), `StorageFormatVersion` values (PF-owned, §3.1); OD-PF-01, OD-PF-08 |
| SEAM-03 metadata-store (MD) | stores record directory (record ID → locators, protection generation, pins), per-chunk coordination records (live/retiring), superseding envelopes, segment inventory, manifest pages (PF page body stored verbatim, ≤ 32 KiB, keyed by `page:u32`), stripe descriptors, `StagingLease` records (link a receipt's `staging_lease_id` to its `CommitId`), pool/allocation authoritative state, MVCC retention coordination | locator bytes (§3.14), page body (§3.13), `manifest_root_digest`; OD-PF-07 (closed), OD-PF-17, OD-PF-18, OD-PF-19 (closed, D15) |
| SEAM-05 object-io-protocol (IO) | calls `ProtectionProvider`; owns `ProtectionReceipt` (SEAM-05 §3.11: IO's type, housed in `nv-stx-encoded-store` per SEAM-01 §3.4), crash states, publication, multipart assembly and reconciliation of `RecoveryReport` | `DurabilityReceipt` (PF's, incl. `staging_lease_id`), `ProtectionReceipt` (IO's), staging lease IDs, `ManifestKind::MultipartAssembly` ⇔ `ASSEMBLY` pages (§3.13), `PageRef.page_number` u32, reuse-compatibility function |
| SEAM-06 locking-fencing (LK) | its §3.3 registry lists the epochs PF stores; clock rules | `writer_epoch` = node placement epoch (SEAM-11 row of the §3.3 registry); PF defines no lane, segment or lease epoch |
| SEAM-07 s3-api (S3) | S3 object, part and key limits must never be narrowed by record, segment or page bounds; S3 names never reach PF | MVP §8 L578-L582 limits |
| SEAM-08 lb-storage-rpc (RPC) | storage⇄storage replication carries record batches and receipts; capability negotiation advertises format versions | `RecordWrite`, `DurabilityReceipt` wire forms |
| SEAM-09 data-transport (TR) | typed, aligned, store-owned buffers; DMA fencing before reuse | `EncodedBuf`, `AlignedBufMut`; since 0.12 `EncodedRecord.blocks` feeds SEAM-09's `CheckRange::Blocks` (§3.17) |
| SEAM-10 native-ffi (FFI) | DOCA EC/compress/AES-GCM used by CP-012/010/011 on buffers | none on disk |
| SEAM-11 cluster-topology (TOP) | pool inventory, media class, failure domains, placement proposals (CP-013), topology generation, node placement epoch (stored as `writer_epoch`) | `PoolId`, `ProtectionPolicyRef`, topology generation, node placement epoch |
| SEAM-12 network-topology (NET) | none directly; replication traffic plane | — |
| SEAM-13 service-identity (ID) | node admission before scopes are issued; replacement identities | node identity |
| SEAM-14 authn-authz (AUZ) | capability type behind `StoreScope` (`CapKind::StoreScope`); its expiry and generations bound the scope | `ScopedCapabilityId` (ID kind 0x00D6, OD-AUZ-25; not SEAM-02's feature `CapabilityId`), scope ops |
| SEAM-15 key-provider (KEY) | semantics of KEY_CONTEXT, WRAPPED_DEK, AEAD_PARAMS, manifest/stripe auth tags | key purpose, wrap algorithm codes |
| SEAM-16 plugin-extension (EXT) | provider traits, CP-014/CP-012 packaging, provider digest in receipts; tenant workers without pool access | `PackageDigest` |
| SEAM-17 management-api (MGT) | node `/storage-discoveries`, `S/storage-pools` actions, inspection routes `S/storage-pools/{pool_id}/inspections` and `N/storage-inspections`, CLI groups `pool` and `storage inspect` | `StorageDiscovery`, `InspectionReport` |
| SEAM-18 telemetry-audit (TEL) | metrics (§8), spans, isolation alarms, provisioning audit | `nvstx_pf_*` metric rows in `metrics.v1.toml` (SEAM-18 §3.11); spans `pf.append`, `pf.fsync`, `pf.read` (SEAM-18 §3.14; `pf.relocate`, `pf.reclaim` requested) |
| SEAM-19 deployment-runtime (DEP) | service UID, pool root permissions/MAC, mount units, cluster write-format config, provisioning helper process; fsp01 development storage (OD-DEP-20 references OD-PF-20, owned here; closed D7, D24: development pools on `/mnt/kingston1tb`, none on the eMMC or boot NVMe) | config keys for pools |
| SEAM-20 errors-retries (ERR) | `PF_*` codes and retry classes | §6 |
| SEAM-21 admission-quotas (ADM) | capacity reports, high-water backpressure, physical vs logical usage | `CapacityReport` |
| SEAM-22 kms-service (KMS) | KMS state never on CP-014 pools | — |
| SEAM-23 console-distribution (CON) | distribution of CP-014/CP-012 packages | — |
| SEAM-24 backup-recovery (BAK) | backup copies records/manifests with transform descriptors; source pins block reclaim | record bytes, receipts |
| SEAM-25 billing-metering (BIL) | physical usage from PF capacity reports is separate from logical charges | — |
| SEAM-26 nvidia-platform (NVP) | single owner of writable disks/controllers; SNAP/SPDK exclusion | device identity |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-PF-01 | On-disk width of tenant/namespace/security-domain/node/profile IDs, and the ID kind for staging leases | 16 bytes; 8 bytes; variable | Interim (M0 freeze, 6 November 2026): 16 bytes fixed, using SEAM-02's `Id128` canonical bytes (SEAM-02 §3.2 already fixes 128 bits and rejects all-zero); PF uses all-zero only in fields marked zero-when-absent. Staging-lease kind **closed 31 October 2026 (cross-seam reconciliation):** SEAM-02 kind 0x0020 `sl` `StagingLeaseId` (SEAM-02 §3.2), imported by nv-stx-format (§3.1), never a PF alias of `Id128` | M0 freeze (with SEAM-02/SEAM-03); staging-lease part closed |
| OD-PF-02 | Integrity and digest algorithms | CRC32C blocked + SHA-256 digests; XXH3-128; BLAKE3 | Interim (M0 freeze, 6 November 2026; card measurement 7 November 2026, WP-M0-10): CRC32C (Arm CRC instructions; qualify crate on card) + SHA-256 (FIPS-approved). The CRC32C crate is `crc-fast` 1.10.0 (`std` only, run-time CPU detection), the product `nv_stx_format::crc32c` since D36 WP-D0-15, with `crc32c_table` as the oracle. On the fsp01 BF3 A78AE, CRC and PMULL are detected at run time and SHA-3 (EOR3) is not; `crc-fast` runs at 14.4 GB/s per core (1 MiB median 72.7 µs; the `crc32c` 0.6.8 candidate 4.0 GB/s) and SHA-256 at 1.34 GB/s (1 MiB median 784.6 µs), and both pass their known answers on the card. The card known answers for `crc-fast` cover only inputs of at most 32 bytes, so the crate qualification closes when `ct_pf_crc32c_differential` passes on the card itself; it has passed only on the native aarch64 builder. | M0 freeze |
| OD-PF-03 | Record alignment and small-object packing | 4096 for all; 512 where device allows; packed sub-records | Interim (M0 freeze, 6 November 2026): 4096 in v1; measure 4 KiB/64 KiB object amplification in M0; packed small-record kind as a later required feature | M0 |
| OD-PF-04 | Segment scope | per allocation; per (allocation, security domain) | Interim (M0 freeze, 6 November 2026): per (allocation, security domain) | M0 |
| OD-PF-05 | I/O backend, and whether a bounded worker pool issuing `pwritev`/`preadv` counts as the architecture's "asynchronous XFS I/O" (MVP §5 L377) | worker-pool `pwritev` + buffered; `O_DIRECT`; `io_uring`; libaio | Interim (M0 freeze, 6 November 2026): worker pool + buffered + `fdatasync` for DEV-0 (asynchronous to callers, bounded depth); `io_uring` or `O_DIRECT` adopted for production only if M0 measurements on kernel 6.8.0-1030-bluefield (D26) show a gain; record the interpretation in the M0 review | M0 |
| OD-PF-06 | Which process runs `mkfs`/mount | nv-stx-agent privileged helper; nv-stx-storage with extra capabilities; operator-only | Interim (M0 freeze, 6 November 2026): agent helper with a fixed, typed argument schema; nv-stx-storage stays unprivileged | M0 (with SEAM-19) |
| OD-PF-07 | Manifest page codec owner and size bound | PF codec, MD envelope; MD owns all | **Closed 31 October 2026 (cross-seam audit):** PF codec, SEAM-03 stores it verbatim, 32 KiB bound (including header and CRC, ≤ 509 entries; fits SEAM-03's 64 KiB value bound) | Closed (confirm at M0 freeze with SEAM-03) |
| OD-PF-08 | Numeric code registry owner | PF registry for all codes; DM registry for representation codes and PF registry for PF-local codes | Interim (M0 freeze, 6 November 2026): Representation codes (compression, encryption, chunking) are SEAM-02's `representation-codes.v1.json` (family-prefixed `ReprTag`, 0x0000 invalid), stored unchanged by PF; `pf-codes.v1.toml` holds only PF-local codes (§3.10); a test in `nv-stx-testkit` checks that every code PF accepts exists in the DM registry | M0 (with SEAM-02) |
| OD-PF-09 | **Retired 31 October 2026 (cross-seam reconciliation): merged into OD-PF-20.** Development storage on fsp01 | see OD-PF-20 | see OD-PF-20 (its default now carries this row's loop-image rule) | Retired |
| OD-PF-10 | Reflink on pools | require reflink disabled at mkfs; allow adoption of reflink-enabled XFS with code ban | Interim (M0 freeze, 6 November 2026): provision with reflink disabled; allow adoption with code ban + CT-PF-17, recorded in `clone_policy` | M0 |
| OD-PF-11 | PROFILE_CONTEXT on every record | every record; segment header only | Interim (M0 freeze, 6 November 2026): every record (40 B value, 48 B with the TLV header) so each record is self-describing for restore and audit | M0 |
| OD-PF-12 | Offline break-glass segment inspection | API-only; offline metadata-only mode on card | API-only in M1; offline metadata-only mode decided at M1 review, audited locally | M1 |
| OD-PF-13 | Store keyed fingerprint in record | TLV in record; metadata only | optional non-critical TLV written only when CP-009 is selected | DEV-3 |
| OD-PF-14 | EC scheme codes and matrix identification | register after DOCA qualification; define own matrix | register after qualification of DOCA erasure coding on BF3/BF4; no default scheme in v1 | M2 entry |
| OD-PF-15 | Group commit window and batch size | 1–5 ms; 4–16 MiB | Interim (M0 freeze, 6 November 2026): 2 ms / 8 MiB, tuned from M0 measurements | M0 |
| OD-PF-16 | Seal policy for small namespaces | idle timeout; size only | seal after 60 s idle or target size; CP-017 merges small sealed segments | DEV-3 |
| OD-PF-17 | Authoritative pool lifecycle state | metadata cluster routing state; `POOL.desc` | Interim (M0 freeze, 6 November 2026): metadata authoritative; `POOL.desc` holds identity only; local observed `failed`/`read-only` reported, not persisted | M0 (with SEAM-03/11) |
| OD-PF-18 | Same-profile DEK rewrap on disk. The architecture puts the envelope in the record (MVP §5 L375), keeps records immutable (MVP §5 L373) and allows rewrap "without rewriting object data" (MVP §10 L643) | (a) relocation-style rewrite of the record (copies payload: conflicts with L643, rejected); (b) superseding envelope entry in metadata, keyed by record ID, key ID and inverted key version (SEAM-03 family `0x26`) with the in-record WRAPPED_DEK kept as the creation envelope; (c) wrapped DEKs in metadata only, none in the record (conflicts with L375) | (b): rewrap writes only the superseding envelope; readers take the newest envelope whose key version is still valid; CP-017 may fold it into a copy when it relocates for other reasons; SEAM-15 confirms the wrap construction binds namespace, purpose, key/version and suite | M1 (with SEAM-03, SEAM-15) |
| OD-PF-19 | Record directory key versus the architecture's chunk-directory key. MVP §6 L477 keys the chunk directory by `(tenant, namespace, security-domain, strong-content-digest, encoding-version)`, which would make a content digest mandatory even for raw records; the advisory MVP §23 L1764 recommends immutable record IDs for location/protection/pins/generation and an optional fingerprint index; raw records must work with no fingerprint index or secret (MVP §18 L1342) | (a) record-ID-keyed record directory plus optional CP-009 fingerprint index → candidate record IDs; (b) the L477 shape for every record | **Closed 31 October 2026 (D15)**: (a). Operator decision, 31 October 2026 (D15): the MVP §6 key-layout row is split; the mandatory record directory is keyed by record ID and the optional CP-009 fingerprint index maps to candidate record IDs. MVP §6 L477 now reads "Record directory and optional fingerprint index" (same line, so no citation shifts), so §3.13/§3.14 and locators stand as written; SEAM-03 owns the key bytes (OD-MD-20, closed with this row, D15) | M0 (before the CP-019 schema freeze, with SEAM-03); closed 31 October 2026 (D15) |
| OD-PF-20 | Does fsp01's `/mnt/kingston1tb` (host NVMe exported over NVMe-oF/RDMA) satisfy PDE's "real storage accessible to the DPU" and "DPU-accessible development storage" for DEV-0/M0 development work (PDE §2 L25; §8 L157), given that it fails MVP §1 L48 / §5 L355 for qualification? | (a) accept for DEV-0 functional work only, every pool/receipt/report labelled development-only and excluded from any qualification or exit evidence; (b) require DPU-attached media (eMMC or an added NVMe behind the card's PCIe) even for DEV-0; (c) both: NVMe-oF for functional iteration, eMMC smoke for the flush path | **Closed 31 October 2026 (operator decisions D7, D24; D24 supersedes D5 for development data)**: (a), extended to every development stage - every nv-stx development XFS pool on fsp01 lives on the 1 TB NVMe `/mnt/kingston1tb` (the host's NVMe, reached by the card as an NVMe-oF/RDMA export), which is acceptable BF3 development storage for DEV-0..DEV-4 and the PDK (D7, D24), labelled `attachment = host-exported` / `qualification = development-only`; its results are development storage evidence only, never durability or card-owned-disk evidence (D24). The eMMC and the boot NVMe are not used for pools: the eMMC is never wiped as part of the plan (D5's wipe permission stands but nothing relies on it), and the boot NVMe carries only the OS and the installed nv-stx software, packages, configuration and host journal and is never repartitioned or reformatted. Card-owned-disk qualification (DPU-owned media, MVP §5 L355; §21 L1582) is M0-M3 release-gate evidence run only on operator-provided hardware and never gates a development milestone (D24; MVP §21 L1564); the BF3 half of SG-2 is not an M0 stop/go requirement (D7), and the BF4 half must come from DPU-owned media. Loop XFS images on `/mnt/kingston1tb` serve only fixture-labelled negative tests. This is the single owning OD for fsp01 development storage (OD-PF-09 merged here; SEAM-19 OD-DEP-20 references it with this outcome). No pool, receipt or report from fsp01 is M0 "DPU-owned shared XFS pools" qualification or M1 "no host storage process" exit evidence (§9). History: first closed the same day at (c) with (a)'s labelling under D5 and D7 (an eMMC smoke pool for DPU-owned flush-path tests); D24 replaced that with (a). Cited as operator decision, 31 October 2026 (D7) and operator decision, 31 October 2026 (D24). **Outcome record (1.0, WP-M0-12 task 6; the text of `tests/benchmarks/m0/xfs-METHOD.md` §4, approved by the SEAM-04 owner):** OD-PF-20 (with its pointer OD-DEP-20) closed 31 October 2026 (operator decisions D5, D7), outcome revised the same day by D24 to option (a): the NVMe-oF disk `/mnt/kingston1tb` is the BF3 development storage for every development stage (DEV-0..DEV-4 and the PDK) and for the BF3 fit, labelled `data-disk-nvme-of-host-exported` (`attachment = host-exported`, `qualification = development-only`), holding both the XFS object pool (`nv-stx/`) and the TiKV/PD state (`nv-stx-meta/{tikv,pd}/`, beside the pool root). The eMMC is never wiped as part of the plan. The boot NVMe carries only the OS and the installed nv-stx software, packages, configuration and host journal, and is never repartitioned or reformatted. No fsp01 pool is durability, DPU-owned-disk or SG-2 evidence. WP-M0-12 task 1 values for OD-PF-05, OD-PF-15 and OD-IO-07 came from this disk and are interim `[H3]` values | DEV-0 start (operator and M0 review); closed 31 October 2026 (D5, D7), outcome revised the same day (D24) |
| OD-PF-21 | Dedup "match" for incompressible candidates. MVP §10 L633 requires the candidate's stored representation to match the destination's pinned pipeline and forbids acquiring an *unselected* codec dependency; a candidate stored with `compression=none` because its content was incompressible (MVP §10 L635) adds no dependency to an `lz4` destination, but is not literally equal | (a) strict equality of compression tags; (b) also accept a `none` candidate when the destination selected a codec, never the reverse | (a) for v1 (safe, simple, CT-PF-28 unchanged); revisit (b) at DEV-3 with CP-009 dedup-ratio measurements on the "already-encrypted" and incompressible datasets of MVP §18 L1246 | DEV-3 (with SEAM-05) |
| OD-PF-22 | Where does discovery get a candidate's fs UUID? §3.2 step 2 said "from the superblock", but discovery runs in CP-014 inside nv-stx-storage, which holds no access to block-device nodes (SEAM-19), and a mounted device is normally `root:disk 0660` | (a) a read-only device grant to nv-stx-storage (udev ACL or `DeviceAllow=` for candidate disks); (b) a helper verb that reads the superblock per candidate; (c) udev's `ID_FS_UUID` for the mounted device number, labelled source `udev`, absent when udev has no record, with the authoritative superblock read inside the helper's provision, adopt and MountPool verbs | Interim (M0 freeze, 6 November 2026): (c), plus the helper-side authoritative read checked against the provisioning policy (INV-PF-22). Lane nv-stx's owner ruling for SEAM-04 and SEAM-19, 1 November 2026: (a) rejected (a whole-disk grant reaches unenrolled and host-exported disks and their non-nv-stx data; group `disk` would expose the OS disk); (b) rejected as a probe verb (a root round-trip and journal traffic for information the helper already reads when it matters). SEAM-19 carries the matching helper-verb pointer row | M0 |
| OD-PF-23 | Generic-host attachment (D35, §3.24). Which `attachment` value marks NVMe on a `generic-host` node's own PCIe hierarchy, and how are EBS and other network block devices kept out of pools? Hypothesis, not verified: on EC2 the `pcie` transport alone cannot tell instance store from EBS | (a) append `host-pcie` = 5, used only in the `generic-host` profile; network block devices rejected at discovery, classified on EC2 from the NVMe model string, failing closed; (b) report generic-host NVMe as `dpu-pcie` (rejected: it changes the DPU-owned meaning that SEAM-19 INV-DEP-47 and SEAM-26 field 11 rely on); (c) no discovery classification: the operator declares each device's attachment in the provisioning policy (rejected: an operator error could put a data pool on EBS, against MVP §24 L1778) | (a): `host-pcie` = 5 means NVMe on the generic host's own PCIe hierarchy, owned by nv-stx, and is the `generic-host` profile's only pool-eligible attachment. EBS and any network block device are rejected at discovery and are never a pool; on EC2 the device is classified from its NVMe model string and the rule fails closed (SEAM-19 §3.28.4, INV-DEP-60). `dpu-pcie` and `dpu-hba` keep their meaning. Until this lands, no generic-host pool exists (MVP §24 L1780). The code is D35 item 2: the `nv-stx-format` `AttachmentClass` enum, `pf-codes.v1.toml` and the golden fixtures | Before the first generic-host pool (D35 item 2) |

## 13 Change protocol

Files that must change together when this seam changes (see router skill `nv-stx-seams` and guard skill
`.claude/skills/nv-stx-seam-persistence-format/SKILL.md`):

1. This document (`PLANS/architecture/seams/SEAM-04-persistence-format.md`): version, changelog, affected INV/CT/OD rows
   (IDs are append-only; retired IDs are marked "Retired").
2. `schemas/formats/pf-*.toml`, `schemas/records/pf-durability-receipt.v1.toml` and fixtures under
   `schemas/formats/fixtures/pf/` (regenerated only with a format or seam version change). A new or changed
   representation code is a SEAM-02 change to `schemas/records/dm/representation-codes.v1.json` first.
3. `crates/nv-stx-format/` and `crates/nv-stx-encoded-store/` including `SEAM_VERSION` and their
   `[package.metadata.nv-stx] seams-owned = ["SEAM-04"]`; CP-014 and every provider crate that reads or writes PF
   structures lists `"SEAM-04"` in `seams-consumed`; every enforcement point carries `// SEAM-04 INV-PF-NN: <reason>`.
4. `providers/cp-014-xfs-store/` and any provider writing or reading PF structures (CP-005, CP-009..CP-012, CP-016,
   CP-017) in the same change.
5. Neighbour seam documents when a shared type moves: SEAM-02 (ID widths, `ManifestPageNo`, `ProfileVersion`,
   `TrustClass` codes, `StorageFormatVersion` carriage, representation codes), SEAM-03 (locator, page body, page
   bound, digests), SEAM-05 (`DurabilityReceipt` fields, assembly pages, recovery report; a `ProtectionReceipt`
   change starts in SEAM-05, which owns it), SEAM-06/SEAM-11 (`writer_epoch` meaning), SEAM-14
   (`ScopedCapabilityId`), SEAM-15 (envelope TLVs), SEAM-20 (codes).
6. If a change contradicts an [ARCH] item, the architecture plan and its companion contracts must be updated in the
   same change [ARCH] (MVP §4 L349); seam documents never silently override the plan.
7. Real consumers rerun on contract change [ARCH] (PDE §7 L148).

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| XFS on DPU-accessible storage; DPU owns disks without host storage service | MVP §1 L10, L48 |
| cuFile/GDS do not replace DPU XFS persistence | MVP §2 L61 |
| Disk access remains Linux/XFS I/O; DOCA does not implement XFS | MVP §3 L155 |
| Empty core does not probe/format/mount customer storage; disk changes are explicit later operations | MVP §3 L183, L189 |
| One owner per writable disk/controller | MVP §3 L212; NVI §4 L142 |
| Same object format across role moves, BF3/BF4, single-node development | MVP §3 L218, L227, L232; §19 L1398, L1408 |
| Physical developer card with DPU-accessible XFS; no host fallback | MVP §3 L222, L254; PDE §2 L25 |
| Versioned on-disk formats for in-process and isolated providers | MVP §4 L302 |
| `EncodedStore` baseline and next-phase rows | MVP §4 L324; CONF §1.3 L64 |
| Older nodes reject unknown required profiles | MVP §4 L333 |
| Logical execution separated from persistence; no S3 names/DEKs in persistence | MVP §4 L335 |
| Versioned formats, explicit `none`, never missing ⇒ none, no relabel to confidential | MVP §4 L339 |
| Baseline acceptance: format round trips, unknown-capability rejection | MVP §4 L349 |
| CP-013/CP-014 split; kernel keeps scoped capabilities | MVP §5 L353 |
| DPU-owned topology qualification | MVP §5 L355 |
| Pool discovery by fs UUID/device identity; descriptors; ownership checks; missing mount | MVP §5 L357 |
| Shared XFS pools; confined resolution; project quotas not a boundary | MVP §5 L359 |
| No per-namespace filesystem; correlated failure | MVP §5 L361 |
| Multiple mounts; two mounts on one server not independent | MVP §5 L363 |
| NVMe/HDD roles; write-back tier acknowledgement | MVP §5 L365 |
| Pool lifecycle states; explicit provisioning policy; no silent erase | MVP §5 L367 |
| 20% planning reserve; high-water behaviour | MVP §5 L369 |
| Segment files 256 MiB–1 GiB, hashed dirs, no inode per object | MVP §5 L373 |
| Record fields; explicit none; raw no DEK; one namespace per segment; no cross-namespace reflink; stale bytes; paged manifests | MVP §5 L375 |
| Async I/O, fsync, dir sync, flush/FUA, torn tails | MVP §5 L377; CHECK L229 |
| Segment files internal; no operator edits | MVP §5 L379 |
| Identical content stored independently per namespace | MVP §6 L417 |
| Lazy segments and write lanes | MVP §6 L440 |
| Verified-copy relocation with generations and fencing | MVP §6 L442 |
| Manifest page key, record directory and optional fingerprint index | MVP §6 L476-L477 |
| Keys never local paths | MVP §7 L528; §8 L580 |
| Checked arithmetic; limits never object limits | MVP §8 L582-L584 |
| Write protocol steps 3-4; receipts after XFS/device boundary | MVP §9 L594-L595 |
| Crash states and recovery reconciliation | MVP §9 L601 |
| Read decoding by recorded representation; explicit errors | MVP §9 L605 |
| Healthy EC reads; logical lengths before padding | MVP §9 L609 |
| Transform order; raw path is CP-014, not a dummy plugin | MVP §10 L624-L631 |
| Dedup compatibility, 1 MiB chunks, keyed fingerprints | MVP §10 L633 |
| LZ4; incompressible stored with `none` | MVP §10 L635 |
| Envelope encryption, AES-256-GCM, 96-bit nonce, 128-bit tag, AAD | MVP §10 L637-L639 |
| Same-profile rewrap | MVP §10 L643 |
| KMS state on independent DPU-local storage | MVP §10 L678 |
| Persisted envelope fields | MVP §10 L738 |
| GC/compaction guards and handshake | MVP §10 L746-L752 |
| Kernel enforces protection; EC layout persistence; 3 replicas default | MVP §11 L756, L766, L770-L772 |
| Topology generation with receipts; scrub/repair; emergency tools | MVP §11 L808-L812 |
| Recheck identities/checksums; worker-side decode | MVP §12 L886, L900 |
| No full manifest scan before the first byte | MVP §12 L884 |
| Multipart completion references already protected part manifests | MVP §12 L916 |
| Storage format version in the authenticated control context | CONF §1.2 L48 |
| Backup copies records with transform descriptors; `none` backup does not decrypt | MVP §14 L1001-L1007 |
| Physical vs logical accounting | MVP §16 L1123 |
| Rebuild ordering; new identities for replacement media | MVP §17 L1199-L1208 |
| Chunk size tuning; range reads; NVMe isolation | MVP §18 L1231-L1232 |
| Qualification axes, sizes, content, isolation, future contracts | MVP §18 L1243-L1259 |
| Fault injection incl. power pull and interrupted compaction | MVP §18 L1266 |
| Pooling and isolation acceptance | MVP §18 L1295-L1300 |
| Test 25 (EncodedStore without DEKs/names), test 34 (eight combinations) | MVP §18 L1325, L1342 |
| Real devices for maximum-size objects | MVP §18 L1366 |
| Receipts cannot prove flush; TCB | MVP §20 L1440 |
| No migration/scans/rollback | MVP §20 L1458; CPD §1 L57 |
| CP-014 ownership row; transform rows; CP-016/017 row | MVP §20 L1470-L1474 |
| `EncodedStore`/`ProtectionProvider` row | MVP §20 L1495-L1496 |
| No filesystem paths to tenant code; no hidden privileges | MVP §20 L1503, L1530 |
| Stage definitions and exit evidence | MVP §21 L1560-L1584; PDE §7 L145-L149 |
| XFS requirements coverage | MVP §22 L1603-L1605, L1661 |
| Pin record/envelope extension strategy in M0 | MVP §23 L1688 |
| All transforms absent supported | MVP §23 L1704 |
| Record directory vs dedup index; record IDs | MVP §23 L1764 |
| CP-014 minimum evidence | CPD §4 L154 |
| CP-009/010/011/012 evidence | CPD §4 L149-L152 |
| Storage foundation, no fake receipts, raw slice | CPD §5 L194, L200 |
| Host journal on OS state area | ADMIN §1.1 L21, L36; MKT §3 L74; CPD §1 L45 |
| Storage discovery/provisioning routes | ADMIN §9.3 L296; COV §2 L38 |
| Read-only integrity inspection | ADMIN §9.4 L319, L324 |
| Plugins get no raw XFS paths | MKT §14 L675 |
| Allocator reuse after clearing/relabelling | MKT §3 L88; CPD §1 L63 |
| `EncodedStore` per-record metadata; no dummy provider | MKT §3 L125; §9 L428 |
| Acceptance 15-20 | MKT §17 L755-L760 |
| CP-014 COV row | COV §4 L114 |
| Internal XFS files never exported | COV §6 L171 |
| Trust class bound to record context | CONF §1.2 L46-L48 |
| Reserved authenticated extension context; staged rollout | CONF §1.3 L74 |
| EC over namespace-owned groups incl. framing | CONF §5.2 L195 |
| Random opaque chunk IDs | CONF §5.2 L202 |
| Shared buffers adversarial; private snapshot | CONF §6 L306 |
| Format identical Arm64/x86_64 | CONF §7 L316 |
| SNAP/SPDK exclusion | NVI §2 L73 |
| `EncodedStore` rename from `CiphertextStore` | CHECK L11 |
| Bootstrap performs no disk formatting | DIST §2.2 L69 |
| Raw storage creates no payload keys; confidential restricts to ciphertext | FF L205-L208 |
| Host uses ordinary OS state storage, not the customer XFS stack | MVP §1 L14 |
| Optional transforms; no mandatory kernel transformation | MVP §1 L24; §23 L1704; CHECK L11 |
| Exclusive namespace ownership with pooled infrastructure | MVP §1 L40; MKT §3 L84; CPD §1 L61; FPC §2 L38 |
| Tray cache/boot drives never implicitly enrolled; co-hosting needs explicit enrollment | MVP §3 L82; §18 L1316; §19 L1370 |
| Every recovery record carries verified ownership | MVP §6 L413 |
| Pins and MVCC retention are separate obligations | MVP §6 L405; CHECK §H1 L54 |
| Retained manifests pin chunks; retention-aware relocation | MVP §7 L550 |
| S3 multipart maximum 50,000 GiB | MVP §8 L578 |
| COPY writes independent destination records | MVP §9 L590; §18 L1337; MKT §9 L483 |
| PQ outside per-chunk path; no invented hybrid combiner | MVP §10 L712, L718 |
| Per-chunk coordination record live/retiring | MVP §10 L750 |
| XFS POSIX permissions separate from object ACLs | MVP §13 L979, L985 |
| Integration excludes VM/mock store | MVP §18 L1335; MKT intro L11; CPD intro L11 |
| Early raw storage; stage gates unchanged | MVP §21 L1566; PDE §7 L151 |
| Confidential layer uses same formats; schema extension via compatibility protocol | MVP §21 L1576, L1578 |
| M1 no-transform/no-data-KMS configuration | MVP §21 L1580 |
| No backend filesystem access needed; no per-tenant filesystem | ADMIN §1 L15, L17; CHECK L9 |
| `/v1/system/storage-pools` route | ADMIN §4 L138 |
| Dedup does not waive logical charges | ADMIN §6 L212 |
| Device evidence before operational access; role changes cannot erase storage | ADMIN §9.3 L295 |
| Sole named storage owner | ADMIN §9.7 L366 |
| Receipts never prove durability | MKT §3 L82; §17 L755 |
| Core framing stays with product providers | MKT §6 L226 |
| Repair during quarantine without content access | MKT §7 L259 |
| Two-namespace isolation fixture; pooled reuse acceptance | MKT §11 L586; §17 L756-L757; CPD §6 L242 |
| No independent raw-device path | CPD §4 L181; NVI §3 L134 |
| Causal traces include persistence | CPD §6 L267 |
| FP-03 context cache over CP-014 | CPD §7 L289; FPC §5 L96 |
| Cache/index packages declare representations | FPC §2 L40 |
| Crash-consistent captures recovered by normal startup | PDE §6 L135 |
| M0 needs DPU-accessible development storage | PDE §8 L157 |
| Inspecting packages introduces no data-XFS dependency | PCFG §3 L56 |
| Running generation is not a decoder-retention promise | PCFG §4 L95 |
| DPU disk access is a measured gate; durable writes precede publication | CHECK L98, L101 |
| BF3 DOCA Compress: decompression only | MVP §2 L70 (anchor CHECK L207) |
| `CiphertextStore` anchor row | CHECK L147 |
| Confidential cannot dedup with same-tenant baseline | CONF §1.2 L50 |
| Confidential record authentication; BF EC/repair keyless | CONF §5.2 L194, L200 |
| Nonce reuse after snapshot restore; authenticated range chunking | CONF §8 L335; §11 L392 |
| DOCA EC task limits qualified | CONF §12 L417 |
| C1 handoff reuses `EncodedStore`; freeze | CONF §14 L535; COV §10 L240 |
| Confidential `EncodedStore` ciphertext only; keyless rebuild | COV §9 L224, L228 |
| GDS/cuFile does not accelerate XFS on DPU | NVI §2 L97 |
| Shared-failure qualification preserves owners | FAI §9 L147 |
| Mixed-generation qualification; BF3 dev not BF3 production | MVP §19 L1408 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-04/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft for the M0 freeze: pool/allocation/segment/record/manifest/stripe/locator layouts, code registry, `EncodedStore`/`ProtectionProvider`/`PoolLifecycle` traits, durability protocol, recovery, INV-PF-01..42, CT-PF-01..40, OD-PF-01..18 |
| 0.1 | 31 October 2026 | Verification pass (no format version change; nothing frozen yet): citations corrected (verifier L1202, advisory L1764, CONF-only rules retagged); IDs and representation codes now taken from SEAM-02 (`Id128`, family-prefixed `ReprTag`, new `chunking_version` header field at offset 156); `DEDUP_ELIGIBLE` moved to optional bit 0; contiguous-prefix receipt rule and full-verification recovery scan (out-of-order completion durability bug fixed); poisoned-segment handling no longer reads back unsynced data; rewrap no longer rewrites records (OD-PF-18 default changed to match MVP §10 L643); adoption requires a sole writer; enrollment exclusions; framing-overhead arithmetic corrected; stage table split into [ARCH]/[PROPOSED] and made explicit about fsp01's NVMe-oF limits; §3.23 extension points; INV-PF-43..49, CT-PF-41..50, OD-PF-19..21 added; provider directory names aligned with SEAM-01 |
| 0.1 | 31 October 2026 | Cross-seam audit fixes: manifest page numbers are SEAM-02 `ManifestPageNo` (u32 + reserved u32) in the page header, MANIFEST_BINDING TLV and interior entries; manifest page bound 32 KiB including header and CRC (≤ 509 entries), §3.13 example recomputed (depth 3), OD-PF-07 closed; new part-manifest entry and `ASSEMBLY` flag (bit2) so a completed multipart object references part manifests without copying extents (SEAM-05 `MultipartAssembly`), with validation rules; `ProtectionReceipt` struct removed (SEAM-05 §3.11 owns it), `ProtectionProvider` returns the SEAM-05 type, `DurabilityReceipt` gains `staging_lease_id`; PROFILE_CONTEXT is 40 B with `profile_version` u64 and SEAM-02 `TrustClass` codes, framing overhead now 352 B; `ScopedCapabilityId` (SEAM-14) replaces `CapabilityId`; `writer_epoch` defined as the node placement epoch, `StoreScope.lease_epoch` deleted; `StorageFormatVersion` defined in §3.1; time-to-first-byte citation corrected to MVP §12 L884; CT-PF-01, CT-PF-25, INV-PF-28 and §11 rows updated |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: `StagingLeaseId` imported from `nv_stx_types` crate root as SEAM-02 kind 0x0020 `sl` (PF alias of `Id128` removed; `nv_stx_types::ids` path dropped), staging-lease part of OD-PF-01 closed; SupersedingEnvelope keyed by record ID, key ID and inverted key version (SEAM-03 family `0x26`) in §5 and OD-PF-18 (b); §8 spans use SEAM-18 `pf.append`/`pf.fsync`/`pf.read` (`pf.relocate`/`pf.reclaim` requested) and metrics renamed `nvstx_pf_*` as `metrics.v1.yaml` rows with a `state` label on `nvstx_pf_pool_bytes`; §3.20 inspection cites SEAM-17 routes `S/storage-pools/{pool_id}/inspections` and `N/storage-inspections` and CLI `storage inspect`, pool lifecycle CLI group `pool`; OD-PF-09 retired into OD-PF-20, whose default now carries the loop-image rule and SEAM-19 OD-DEP-20's eMMC/NVMe-oF split; pool high/low-water are SEAM-11 `pool.high_water_pct`/`pool.low_water_pct` (80 %/75 %, OD-TOP-11); DEV-3 DOCA Compress statement cites MVP §2 L70 (no longer "qualified"; M0 qualifies DOCA 3.0.0058); console/verifier names marked as [PROPOSED] decision named by product owner 31 Oct 2026; no IDs renumbered |
| 0.1 | 31 October 2026 | operator decisions D1-D23 recorded; OD-PF-19 closed at (a) (D15): §3.13 record-ID keying now cites the updated MVP §6 L477 as [ARCH] and the chunk-directory tension is marked resolved, §11 SEAM-03 row and §14 source trace ("record directory and optional fingerprint index") updated; OD-PF-20 closed at (c) with (a)'s labelling (D5, D7): fsp01's NVMe-oF disk accepted as labelled BF3 development storage, eMMC approved for wipe and format for testing under a provisioning policy, boot NVMe never repartitioned or reformatted, BF3 half of SG-2 not an M0 stop/go requirement; §9 M0 row, §9.1 notes and §11 SEAM-19 row updated to match; decide-by stages kept with the closure appended; version stays 0.1; no IDs renumbered |
| 0.1 | 31 October 2026 | 31 October 2026: operator decision D24 recorded (single card, 1 TB NVMe development storage); OD-PF-20 outcome revised to (a) for every development stage (D7, D24; D24 supersedes D5 for development data): development XFS pools live on `/mnt/kingston1tb`, labelled development storage and never durability or card-owned-disk evidence; the eMMC and boot NVMe carry no pool and the eMMC is never wiped as part of the plan; loop images moved off the boot disk; card-owned-disk qualification is release-gate evidence on operator-provided hardware; §9 M0, DEV-0, DEV-3 and DEV-4 rows (DEV-4 [ARCH] text follows the updated MVP §21 L1564 and PDE §7 L149), §9.1 notes and §11 SEAM-19 row updated to match; version stays 0.1; no IDs renumbered |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): DOCA AES-GCM/LZ4 qualification and the I/O backend measurements now name the D26 pin (DOCA 3.5.0098, kernel 6.8.0-1030-bluefield); the §9 DEV-1 fsp01 cell follows D25 (`card-guard` heartbeat, throttle-signal pull-back, no run cap); version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | Rulings of lane nv-stx (the doc owner) on #53/#57 written in, implemented by lane nv-stx5; all [PROPOSED]. §3.5: header-image TLV-area rules (terminator, type 0, zero padding, image CRC first); a CRC-valid image that breaks them is malformed (`PF_FORMAT_UNSUPPORTED`), not torn. §3.6 and §3.7 refer to it. §3.7: seal-index entry `flags`. §3.8: read order (prefix CRC before any field rule) and classification. §3.9: undefined TLV flag bits are `PF_FORMAT_UNSUPPORTED`. §3.13: the digest covers bytes 0..page_len including the CRC and is checked first; page flag bits 3-7 and leaf `flags` are unsupported. §3.14: locator `flags`, and generation direction (older is stale and refreshed, newer is an ownership mismatch, with the reason). §5: flags fields with no defined bit carry required bits only, and a new flag needs a format-version bump or a feature bit. §6: `PF_TORN_RECORD` only for CRC, length or trailer evidence; `PF_FORMAT_UNSUPPORTED` covers malformed CRC-valid structures. Reason: torn means "treated as absent", so recovery could have truncated a valid record from a newer writer. No bytes on disk change; golden fixtures keep their bytes, three expected codes change and seven negative fixtures are added. No ID renumbered. Review on #72 (nv-stx, 1 November 2026) folded into 0.2. §3.8: the record-prefix reserved fields are checked after the CRC; zero IDs, flag/code consistency (including key/envelope TLV presence) and an out-of-range `check_block_size` in a CRC-valid prefix are `PF_FORMAT_UNSUPPORTED`; only span-locating length evidence precedes the CRC and is torn, an overflowing `n_blocks` included; the pre-CRC 32-TLV exit is removed, so the 32-TLV rule applies after the CRC; an `Unsupported` tail record stops recovery with a report and is not truncated. §3.13: leaf-entry reserved bytes are unsupported. §3.19 step 3 states the recovery stop. §6: the `PF_FORMAT_UNSUPPORTED` row. Fixture bytes are unchanged; `key-context-on-raw-record` now expects `PF_FORMAT_UNSUPPORTED`; ten record-prefix fixtures and one manifest fixture are added |
| 0.3 | 1 November 2026 | The principle lane nv-stx ruled on #72 ("only evidence of an incomplete write, a CRC, length or trailer mismatch, makes a record torn; a CRC-valid structure that breaks a rule is unsupported and never discarded") applied to every remaining check site, by lane nv-stx5; all [PROPOSED]. §3.5: classification of every image rule (`POOL.desc`, `ALLOC.desc`, segment header, seal block); a wrong magic after a valid image CRC is unsupported for `POOL.desc`, `ALLOC.desc` and the segment header (lane nv-stx's ruling on #113), while the seal-block probe stays torn. §3.7: the seal index is decoded only from a complete kind-5 record, so its reserved field, magic and `entry_count` against the length are unsupported (magic and count after lane nv-stx's review on #113), and a "which field decides" rule states the split (a field that locates or identifies checked bytes is torn; a field inside verified bytes is unsupported); the seal block's CRC and magic decide whether a segment is sealed, and a reserved field, a non-zero fill or any `verify_seal` disagreement after them is unsupported. §3.8: every §3.9 TLV value and presence rule is unsupported; the trailer checks stay torn. §3.13: page and interior reserved fields, trailing bytes, every Validation rule and every chain relation are unsupported; overruns and the CRC/digest stay incomplete-write failures, and a wrong magic after the page CRC is unsupported (ruling on #113). §3.14: a zero locator ID, `span_len` 0, an offset in the header block and misalignment against the segment are unsupported. §3.19 step 3: such a segment is reported and left as it is, never scanned, truncated or resealed. §6: the `PF_FORMAT_UNSUPPORTED` row. §3.10: a note that no `attachment` value names the eMMC because an eMMC pool is Not selected (D24; register R04; lane nv-stx2's BOM finding). The caller-argument exits of `verify_child`/`verify_part` (parent not interior, index out of range) are unchanged. No bytes on disk change: every existing fixture keeps its bytes, 15 change their expected code from `PF_TORN_RECORD` to `PF_FORMAT_UNSUPPORTED`, and 134 are added (59 CRC- or digest-valid rule breaks, including the three wrong-magic images and pages, 72 `torn-tail-` twins with the CRC or digest broken, and three positive controls, `child-mismatch-root`, `part-id-mismatch-assembly-root` and the kind-5 record `seal-index-record/sealed-index`). The seal-index pairs are whole kind-5 records, because the torn half exists only at the record's framing. Two rules no decoded fixture can reach (the entry form against `page_level`/ASSEMBLY, which decode derives, and an inverted part range in an unvalidated parent) are covered by a paired unit test. No error code is added or renumbered, and no ID is renumbered |
| 0.4 | 1 November 2026 | WP-M0-12 task 3 off-card half, by lane nv-stx5; all [PROPOSED], filling details §3.2 left open. §3.2 step 3: the NVMe `transport` attribute table (`pcie` gives `dpu-pcie`; `rdma`, `tcp`, `fc` and `loop` give `host-exported`; anything else, or a non-NVMe device, gives `unknown`). Discovery never reports `production`: host-exported is `development-only`, and every other attachment is `unqualified` until a qualified flush profile is recorded. `qualification_eligible` is cited (SEAM-19, SEAM-26), not defined. The Never-candidates root/OS row names the mounts that mark the OS disk (`/`, `/boot`, `/boot/efi`, `/var`, `/var/lib/nv-stx`). A candidate must be an `xfs` mount with mountinfo root `/`. §3.4 pre-write row: `POOL.desc` must also match the fs UUID, and a host-exported registration with a production descriptor is refused (INV-PF-42), each as `PF_POOL_UNAVAILABLE`. §10: CT-PF-32 gains a unit half. Implemented: `AttachmentClass` codes in nv-stx-format, the `StorageDiscovery` types in nv-stx-encoded-store, and CP-014 `discovery` and `pool_identity`. No bytes on disk change, no code or ID is added or renumbered, and the `transport` value set is still to be read on fsp01 (read-only) |
| 0.5 | 1 November 2026 | WP-M0-12 task 3 discovery I/O half, by lane nv-stx5; all [PROPOSED], filling details §3.2 left open. §3.2 step 3 gains five rules: how the transport is read from sysfs (plain and multipath namespaces: every controller sharing the subsystem's `subsysnqn`, any non-`pcie` controller making the device non-DPU-owned, none giving `unknown`); stacked devices (`slaves/`) are not disks; software block devices are not candidates; NVMe identity is the namespace `nguid`, or kind "none"; and the fsp01 reading of `pcie` and `rdma` in card window 5 (`evidence/runs/wp-m0-03-window-5-20261101/w51-sysfs-nvme.txt`, #145). `tcp`, `fc` and `loop` are still unread and fail closed. Implemented by CP-014 `discovery::sysfs` (`read_disks`) and `discovery::read_mountinfo`, tested against window 5's verbatim mountinfo and a sysfs tree mirroring its layout. No bytes on disk change, and no code or ID is added or renumbered |
| 0.6 | 1 November 2026 | Lane nv-stx's owner ruling (SEAM-04 and SEAM-19) on the fs-UUID source, written in by lane nv-stx5; all [PROPOSED]. New **OD-PF-22** with recommended default (c). §3.2 step 2: discovery reports the fs UUID from udev (`ID_FS_UUID` of the mounted device number, only with `ID_FS_TYPE=xfs`, source `udev`) and reports it absent when there is no record, never guessed. Discovery opens no block-device node. The authoritative superblock read moves to the helper's provision, adopt and MountPool verbs, checked against the provisioning policy (INV-PF-22). The post-mount §3.4 comparison's unprivileged UUID read is qualified on the card in M0. The `StorageDiscovery` sketch now has `fs_uuid: Option<ReportedUuid>`. SEAM-19 carries the helper-verb pointer row (lane nv-stx, through SEAM-19 0.9). Implemented: `nv-stx-encoded-store::pool::{ReportedUuid, UuidSource}`; CP-014 `probe::udev_fs_uuid` replaces #156's raw device read `fs_uuid_of`. No bytes on disk change, and no error code or existing ID is renumbered |
| 0.7 | 2 November 2026 | D35 contract PR (a), by lane nv-stx. Operator directive D35 and the XO decisions D35.1, D35.3, D35.4 and D35.5 (MVP §24) add the `generic-host` deployment profile beside `bluefield`, defined once in SEAM-19 §3.28; D35.2 is pending, so `generic-host` is for development and test only. New §3.24 lists this seam's BlueField-only statements and how each reads in `generic-host`, and records the generic-host attachment rule: until OD-PF-23 lands no generic-host pool exists, EBS and any network block device are never a pool, and power-loss durability is never claimed on EC2. New **OD-PF-23** (generic-host attachment), recommended default (a): append `host-pcie` = 5 as the generic profile's only pool-eligible attachment, classify EC2 devices from the NVMe model string and fail closed; decide before the first generic-host pool. The code value is not yet in the §3.10 table. The §3.2 step 3 sentence and `pcie` row, the §3.10 `attachment` row, INV-PF-44 and CT-PF-50 carry a profile marker. `dpu-pcie` and `dpu-hba` keep their meaning, no bytes on disk change, and no existing ID is renumbered. No BlueField rule is relaxed. The rules tagged "D35 item 2" (the `host-pcie` code, the model-string classification and the `ephemeral` label) are not implemented yet |
| 0.8 | 2 November 2026 | Lane nv-stx as doc owner, with SEAM-02 0.11 (the LZ4 representation versions). The §3.10 `compression_code` row's `0x0102` `lz4` cell no longer leaves "the exact frame/block form" to CP-010 qualification: the form is the record's `compression_version` (SEAM-02 §3.11: 1 block, 2 frame without checksums, 3 frame with block and content checksums). A record with any other lz4 version is `PF_FORMAT_UNSUPPORTED` at decode (INV-PF-04), refused by the codec (CP-010 `Lz4Form::from_compression_version`). `nv-stx-format` does not interpret codec versions, so it needs no code change. No byte layout, offset, code or ID changed |
| 0.9 | 2 November 2026 | Lane nv-stx5 (D36 WP-D0-15), HELD for review by the doc owner, lane nv-stx; all [PROPOSED]. §3.7 and §3.8 disagreed for a `record_alignment` above 4096. §3.8 says every record starts at a multiple of the alignment; §3.7 put the first record at 4096, right after the header block. §3.22 and OD-PF-03 allow 512..65536. §3.19 step 3 scanned from offset 4096, so a recovery of such a segment would have found no record there and truncated acknowledged data. The fixes: §3.7 defines `first_record_offset = max(4096, record_alignment)` and an unused gap `[4096, first_record_offset)` that is never written or read; §3.8, §3.14 and §3.19 step 3 use it. Code: `nv-stx-format::segment::first_record_offset`, which `verify_seal` (its walk's start) and `RecordLocatorV1`'s check against a header use. The CP-014 lane drops its refusal of alignments above 4096 (S4a, #371) and starts at `first_record_offset`. No byte layout or format version changes: for alignments up to 4096 the offset is the old 4096, and no segment with a larger alignment could exist (0.8 admitted none and the lane refused to write one). No code or ID is added or renumbered |
| 0.10 | 3 November 2026 | D36 WP-D0-15 S4b-1, lane nv-stx5. HELD for review by lane nv-stx: SEAM-04 doc owner, SEAM-09 co-owner of the payload mapping, and WP-D0-13 consumer. All [PROPOSED]. New §3.21a, the write/read subset of §3.16/§3.21.<br>Names §3.16/§3.21 used but no seam defined are mapped onto existing owners' types: `PfError` = SEAM-20 `NvStxError`; `EncodedBuf<'a>` = `&'a [u8]` from a SEAM-09 kernel `HostLease` or another exclusively borrowed in-process buffer (the §3.15 step 2 ownership reading); `AlignedBufMut` = `&mut [u8]`; `Representation` = SEAM-02 `ReprTag`s; `PackageDigest` = SEAM-02 `ArtifactDigest` (SEAM-16 to confirm); `FlushProfileCode` = the §3.5 enum; `StoredRange` and `VerifiedExtent` = a checked range.<br>`ReadRequest` gains `security_domain`, because CP-014's owner check on every open includes the domain (INV-PF-07, INV-PF-09).<br>In the subset: `StoreScope` (WRITE/READ only), `RecordWrite`, `WriteBatch`, `ReadRequest`, `EncodedRecord`, `DurabilityReceipt`, and `EncodedStore { write_records, read_record }`.<br>The rest of §3.21 is deferred by name: the other methods and ops, `PoolLifecycle`, `ProtectionProvider`, the receipt's encoding, the OD-PF-05 worker pool (v1's futures do blocking I/O on the polling thread), the OD-PF-15 window, and the reserved `segment_generation` source. No byte layout, format version, code, INV, CT or OD is added or renumbered |
| 0.11 | 3 November 2026 | D36 WP-D0-14 B4 for WP-D0-13 S2b-2 (lane nv-stx5; HELD; owner review lane nv-stx). §3.13 assigns the page format's identity as a SEAM-03 value body: `schema_id` `0x0401`, `schema_version` = `page_format_version` (1). SEAM-03 §3.5 requires the owning seam to assign the low byte of a verbatim body's `schema_id`; SEAM-03 0.13 registers ManifestPage `0x20` with it for the inline pages that the publication transaction writes (SEAM-05 E3). No byte layout, format version, code, INV, CT or OD is added or renumbered |
| 0.12 | 4 November 2026 | D36 X5-c4, lane nv-stx6 (SEAM-04 owner); version assigned by the XO. Block-level sub-record ranges on the GET path; all [PROPOSED].<br>§3.17 step 4: a range read takes any `[start, start + len)` inside the payload. The store aligns it to the covering block window, reads and verifies only that window into `buf[0 .. window_len]`, and returns `payload` = `verified` = the window and `EncodedRecord.blocks` = the window's CRCs, copied from the record's decoded, prefix-CRC-protected block table. A whole read returns `blocks: None` and keeps the trailer and `payload_crc32c` check. A window longer than `MAX_READ_WINDOW` or `buf` is `PF_LENGTH_OVERFLOW` before any payload byte is read. An odd (non-power-of-two) `check_block_size` can make a power-of-two-windowed reader fail closed.<br>§3.17 also states what a reader does with the result: `Verified` only through SEAM-09's record verifier; `CheckRange::Blocks` from `blocks`, after checking that `verified` is the covering window of the range asked for (a shifted window with its own correct CRCs would otherwise verify); and the GET slot limit (nv-stx ruling, option (b), 4 November 2026): a record longer than the GET slot is refused for every GET kind with one code, tied to the deployment rule "slot ≥ maximum record size".<br>§3.21: `EncodedRecord` gains `blocks: Option<VerifiedBlocks>`; `ProtectionProvider::read_protected`'s `blocks` is deferred with the trait (M2). §3.21a: `VerifiedBlocks` (private fields, checked constructor, `Copy`, 1 KiB inline), the `VerifiedExtent` and `AlignedBufMut` rows for range reads. §3.22: `MAX_READ_WINDOW` = 1 MiB and `MAX_VERIFIED_BLOCKS` = 256. §11: the SEAM-09 row.<br>New INV-PF-50 and CT-PF-51. No byte layout, format version or code changes; `PF_LENGTH_OVERFLOW` is reused and `schemas/errors/pf.v1.toml` keeps ordinals 1-13 (header stamp only). SEAM-05 OD-IO-21 (b) already accepts the store's block word; a clarifying SEAM-09 §3.4 sentence (`Blocks` values come from `EncodedRecord.blocks`) is asked of SEAM-09's owner for its next version |
| 0.13 | 5 November 2026 | D9 E2b, lane nv-stx5. Version assigned by the XO. All [PROPOSED].<br>§3.21a gains the `open` subset of `PoolLifecycle`, through which nv-stx-storage binds its configured pools. `PoolRegistration` moves unchanged from CP-014 into `nv-stx-encoded-store::pool`, and its `attachment` is the observed attachment after the caller's class check. `PoolLifecycle { type Pool: EncodedStore; open(mount_ref, reg) }` runs every §3.4 pre-write check before its first write, in a fixed order: the mount (by the fd's `statx` mount ID and device against mountinfo, with `mount_ref` only a reference), the `statfs` type, `nv-stx` beneath the mount on the same mount, udev's fs UUID (absent refuses), and `POOL.desc` beneath the kept pool-root fd. Only then does it take `LOCK` (`O_CLOEXEC`, 0600, a regular file, exclusive non-blocking `flock`, held as long as the pool, INV-PF-36). An absent `nv-stx` is "descriptor absent": `open` creates no pool root. An observed `unknown` attachment admits no production descriptor (INV-PF-42, fail-closed). §3.21's sketch gains `type Pool` and `open`. The Deferred line becomes the rest of `PoolLifecycle` plus `ProtectionProvider`.<br>§9.1 names `examples/bed-pool-init` as the writer of the bed's descriptors, a stand-in for adopt until OD-PF-06, whose `provisioning_policy_id` and `granted_by_capability` name no policy or capability.<br>New CT-PF-52, the build-host half of the open; the real-card halves stay CT-PF-09 and CT-PF-10. No byte layout, format version, code, INV or OD is added or renumbered |
| 0.14 | 6 November 2026 | PILOT, lane nv-stx6 (the XO's GO of 6 November 2026, after nv-stx2's b1 Tier 2 baseline held 57 GB in its pool for about 20 GiB committed, and nv-stx6's bed proof: 16 cancelled 64 MiB PUTs left 468 MiB that nothing reclaimed). All [PROPOSED]. §3.7 "Stream lanes": `WriteBatch.stream: Option<StagingLeaseId>` puts a batch on a lane keyed also by that stream, so the stream's segments hold only its records (a batch with another lease's record is `PF_OWNERSHIP_MISMATCH` before any I/O); no byte, header field or code changes on disk. §3.18 "Abandoned stream segments": `StoreOps::RECLAIM` (bit 4) and `EncodedStore::release_stream(scope, stream, reclaim: &[SegmentRef])`. An empty `reclaim` (WRITE) ends the stream's lanes and keeps its segments; a non-empty one (RECLAIM) names exact `(segment_id, segment_generation)` pairs from the stream's own receipts, all checked to be segments CP-014 opened for that stream in the scope's allocation before the first unlink, each generation re-checked in the on-disk header, then unlinked with an `fsync` of its directory (INV-PF-21). The trait default (stores without stream lanes) keeps everything and refuses any reclaim. Segment generations are never returned, and a stream burns at least one. Not covered, left to CP-017: a crash between abandonment and the unlink, a segment opened with no receipt, non-stream records. §3.21a subset and deferred list updated. New INV-PF-51, CT-PF-53 (`tests/store_io.rs`, both halves, the filesystem as the oracle). Consumers: SEAM-05 0.9 (a chunked PUT writes on its own stream; storage reclaims it only when abandoned before publication). |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 12 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | OD-PF-02 stays open with an updated interim that records the WP-M0-10 card measurement (lane nv-stx7; `m0-crypto-bench-1`, #982): `crc-fast` 14.4 GB/s and SHA-256 1.34 GB/s per A78AE core, known answers passing, and the crate qualification still owed a card run of `ct_pf_crc32c_differential` (the card answers cover only inputs of at most 32 bytes); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | OD-PF-20: the decision cell carries its outcome record, the text of `tests/benchmarks/m0/xfs-METHOD.md` §4 (WP-M0-12 task 6), approved by the SEAM-04 owner (lane nv-stx5); SEAM-19 OD-DEP-20 points to it; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | Contracts follow merged code; clarified in place at 1.0, all [PROPOSED]. (1) Pre-zeroed CP-014 segments (#1212, dac08e4f1; SEAM-04 owner lane nv-stx5 ruled 7 November 2026, text from lane nv-stx2): §3.7 Preallocation is zero-ahead by a per-lane background zeroer (4 MiB doubling to 64 MiB, at most two steps ahead, lazy on the first record of at most 2 MiB, its own open and `fdatasync`, a claimed 4 KiB-aligned range, no retry or poison on failure, stream lanes never), never `fallocate`; INV-PF-11 stays per record; no structure or format-version change. §3.7 end of log for the reclaim scan: a clean end only over an all-zero tail, anything else reported and never reclaimed. §3.19 torn tail followed by zeros as absent only after a RecordDirectory check (separate item, no code yet). §3.20 inspection reports the zero-tail length. §3.15 step 3 and the §3.18 stale-byte rule no longer name `fallocate`. (2) §3.17 step 4 (#1191, 515fe60eb, lane nv-stx4, XO ruling M1 (a); with SEAM-05 OD-IO-21): a whole-record read of a record longer than `MAX_READ_WINDOW` is issued as read-window range pieces with the range read's checks, the pieces' table CRCs combined in order equal to `payload_crc32c` (on a mismatch the last piece is not released); the trailer is checked on a window ending at the record's end (#1208, 8d8340df1) |
| 1.0 | 9 November 2026 | Registers two stored formats before they ship; clarified in place at 1.0, all [PROPOSED]. SEAM-04 owner lane nv-stx5's ruling of 9 November 2026: "the OBJECT_META 0x0008 registration (§3.9 row and §3.9.1, v1 and v2, all [PROPOSED]) is approved … clarified in place at 1.0 (fragment 1.0-05) with no SEAM_VERSION move"; §5 is met because an older reader rejects the unknown critical TLV (INV-PF-04). Text from lane nv-stx3; XO: "a format must never ship unregistered". (1) §3.9: TLV 0x0008 OBJECT_META (CRITICAL, IN_AAD), only on a one-sync carrier record (operator ruling q76, `object_meta_one_sync` default ON); the reserved baseline range becomes 0x0009-0x7FFF. (2) New §3.9.1, the OBJECT_META value: layout v1 (fixed part 156 B) and v2 (190 B: v1 plus `request_id[16]`, `audit_event_id[16]` and `tag_count`, then a per-tag section of at most 10 tags, key 1..=128 B, value 0..=256 B, after the metadata entries; S6.20 E3a and the S4.6 tag set, #1661); at most 7936 B; versions 1 and 2 only; a whole-value decode, so any bound violation is `PF_FORMAT_UNSUPPORTED` and never a partial tag set; an oversized v2 value takes the two-sync path, never refused; one-sync only for unencrypted buckets; `carrier` 0 still decodes, and an unpublished one is quarantined. The start replay stops an attempt at a record refused for its own content (the allow-list: scan stops `PF_FORMAT_UNSUPPORTED`, `PF_OWNERSHIP_MISMATCH`, `PF_LENGTH_OVERFLOW`; an undecodable OBJECT_META; a carried tag set the publication's tag-set rule refuses; `IO_GENERATION_EXISTS`) and quarantines it after three attempts: its own span when its length is trusted, every later record in the segment after an unverified prefix, the whole segment for a refused header. A quarantined record is never published and is held off the replay floor and from the process's reclaim sweep (#1651, #1661). (3) New §3.9.2, the replay floor `a/<aa>/<allocation>/REPLAY.floor` v1 (S6.20 E5, #1651): a 64 B fixed part, ascending segment IDs, CRC-32C; §3.7 classification; fail-safe (anything else is a full scan); lists only closed, fully settled segments; written by the §3.5 protocol. No other structure, code or format version changes |
| 1.0 | 9 November 2026 | `.yaml` registry mentions follow #1396 (f323dfcb3): metrics.v1.toml. §8's metrics row and §11's SEAM-18 row name SEAM-18's `schemas/telemetry/metrics.v1.toml`; history rows keep their wording. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 15 November 2026 | Daily docs 20261115 (lane nv-stx5, SEAM-04 owner): the §3.9 TLV registry and the §3.10 required feature bits catch up with code on main. §3.9 registers `0x0009` SEGMENT_BINDING (critical, not in the AAD, the recycled segment's `segment_id`, `nv-stx-format` `record.rs` `TLV_SEGMENT_BINDING`) and `0x000A` CHUNK_LINK (critical, in the AAD, `object-meta` only, `object_meta.rs` `TLV_CHUNK_LINK`, q79 C1) as built, and reserves `0x000B` for the EC escrow TLV ruled for nv-stx's q125 work on 14 November 2026 (no code yet); the reserved baseline range starts at `0x000C`. §3.10 required bit 3 is `CHAINED` (`record.rs` `REQ_CHAINED`, q79 C10), which must agree with the record's CHUNK_LINK or v6 OBJECT_META TLV. §3.7: the kind-5 seal index record's `staging_lease_id` is the seal record's own random ID, since no header ID may be zero (INV-PF-34; CP-014 `lane.rs` `seal()`, #2411 3af537bfc). No byte, code or ID changed by this row; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 16 November 2026 | Daily docs 20261116c: §3.18 and INV-PF-20 rows for the repair's same-ID rewrite, recorded as built (SEAM-04 owner nv-stx5's rulings of 16 November 2026 on S4.12b R1-S, including M2, and the XO's MAJOR of 16 November 2026 on R1c; code on main through the R1 fold #2698, which carries #2625 and #2650). `EncodedStore::rewrite_record` (default: refused, as `relocate`'s; CP-014 `rewrite_record_blocking`) writes a lost record again under the same record ID into a compaction lane of the scope's allocation, in a segment other than the lost copy's, and answers its `RelocatedRecord` only after the copy's `fdatasync` (INV-PF-11; copies through buffers, INV-PF-08). Before any write: the scope grants RELOCATE, READ and WRITE and passes the allocation check (INV-PF-09); `replaces` is in this pool and allocation and not in an unreleased stream's segment; the recomputed payload CRC-32C equals `expected_payload_crc32c` (INV-PF-20); and the copy at `replaces` must be lost (a missing segment file or pool, `PF_CHECKSUM_MISMATCH`, `PF_TORN_RECORD` or `PF_IO`). A copy that reads and verifies is refused with the new code `PF_REPAIR_NOT_NEEDED` (`pf.v1.toml` ordinal 14, state_conflict, retry no, effect none) and nothing is written; any other refusal of that read is returned unchanged. When the lost copy's prefix still verifies (payload-only damage), the rewrite must carry its kind, representation, logical length, staging lease and TLVs, else `PF_OWNERSHIP_MISMATCH` with nothing written. That TLV comparison is "every TLV other than SEGMENT_BINDING, byte for byte, in order": SEGMENT_BINDING (`0x0009`) is physical (the recycled segment's own `segment_id`, set by the store, never in the AAD; INV-PF-18), so it is left out on both sides, and the new copy carries its own segment's binding, never the source's (test `recycling::a_repair_from_a_copy_in_another_recycled_segment_ignores_only_segment_binding`: any other TLV difference still refuses). No byte layout, TLV or feature bit changed; one PF error code added. No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: SEAM-04 rows whose code is on main, recorded as built. (1) §3.9.1 OBJECT_META v9 (#2747; operator ruling q143 = B and the SEAM-04 owner nv-stx's format ruling (i), both of 16 November 2026: the whole-body SHA-256 is opt-in). v9 is v2 with `version` = 9: it carries the audit fields, carrier code 0, 1 or 2 and every entry in the CRC form, and it always has a `sections` byte right after `tag_count`. Bit 0 is the part section, bit 1 the whole SHA, bit 2 v8's chain section (carrier 2 only) and bit 3 v4's complete section (carrier 1 only, never with bit 0); bits 4-7 are reserved and an undefined set bit is unsupported. With bit 1 set, the 32 `sha256` bytes are the body's SHA-256 (a Complete's: its root page's). With bit 1 clear, they must be all zero and decode as no digest (`None`); a clear flag with any non-zero byte is `PF_FORMAT_UNSUPPORTED`. v1-v8 decode unchanged, and their 32 bytes are always a digest, zero included. The writer emits v9 only (`crates/nv-stx-format/src/object_meta.rs` `SECTION_WHOLE_SHA`). Rollback (MINOR-LOG): after a node's first v9 write, no binary that cannot read v9 runs on it; an older reader refuses v9 as an unknown version (INV-PF-04), and there is no down-convert. (2) §3.21 `verify` for a segment (#2601, S4.4 slice 2, CT-PF-19): CP-014 `XfsStore::verify_segment_blocking(scope, segment)` (feature `object-meta`) checks READ on the scope, the allocation against its `ALLOC.desc` and the header IDs against the scope (INV-PF-09). It then walks every record with its payload fully checked (prefix CRC, block table, `payload_crc32c`, trailer) in windows of at most 1 MiB in a buffer it owns, and checks the seal, including the seal index digest; an open segment is reported unsealed and is not read. A media or format finding is a `corrupt` entry, never an error. CP-016 `scrub::ScrubPlanner` picks the sealed segments under a byte budget (storage `[scrub] bytes_per_s`, off by default), and storage holds a segment with a corrupt record out of CP-017 compaction and reclaim. No on-disk byte changed by item (2); clarified in place at 1.0. [PROPOSED] |
| 1.0 | 20 November 2026 | Daily docs 20261120: §6 records #3177 as built (operator order of 19 November 2026, "an fd limit is never a client throttle"). An `EMFILE`/`ENFILE` on the store's data-path opens (segment, `ALLOC.desc` and floor descriptor opens, lane fd duplicates and directory reads, behind `lane::open_err`/`fd_err`) is plain `ERR_INTERNAL` (S3 500 `InternalError`), never `PF_BACKPRESSURE`, which is retired (`0x0400000F`, kind and ordinal unchanged in the append-only `pf.v1.toml`) and raised nowhere. The pool-open pass (`lifecycle`, `probe`) keeps its own refusals. A read open or write batch at the limit closes the idle lanes and retries once (`XfsStore::fd_retry`); an `O_DIRECT` read open at the limit reads buffered; the limit never latches a drive or degrades a pool, and a member read failing at it is unverifiable, never `scrub_bad`. Storage raises its soft `NOFILE` to the hard limit at start and logs an `error!` below the 65,536 need, never refusing to start. No on-disk byte changed; clarified in place at 1.0. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
