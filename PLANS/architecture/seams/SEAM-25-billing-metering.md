# SEAM-25 Billing, metering and rating ledger (CP-023)

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-25 / billing-metering / BIL |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 31 October 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-billing-metering/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-agent** with its built-in management host (authenticates and routes `/v1/system/billing/*` and `/v1/tenants/{tenant_id}/billing/*` as `ProductDispatch(ProductAdmin)` to CP-023; supervises the CP-023 provider process `nv-stx-provider@cp-023`; keeps no billing data in the host journal; reports billing routes unavailable when CP-023 is absent); **CP-023 provider process** (`providers/cp-023-admin`, the billing domain itself: evidence intake, usage ledger, interval closure, rating, invoices, adjustments, credit notes, payment references, exports, reconciliation); **nv-stx-storage** (its kernel captures lifecycle metering evidence inside the same CP-019 transaction as every billable object/upload/ownership transition; it produces counters for direct RDMA transfers it completes; it hosts the extension broker whose trusted plugin-work counters become evidence; it hosts the CP-019 broker that stores every billing record and accepts counter checkpoints); **nv-stx-lb** (canonical accounting point for external S3 requests and HTTPS relay ingress/egress bytes; seals and appends acknowledged counter checkpoints; applies the stop-billable reserve policy at admission); **extension host and plugin workers** (broker counters are trusted metering evidence; worker self-reports are advisory only); **nv-stxctl** (`billing` and `usage` command groups, generated from OpenAPI); **nv-stx-plugin** and the **PDK MCP adapter** (`tools/pdk-mcp`, package `nv-stx-pdk-mcp`: run billing scenarios through the same API and validate advisory usage-unit declarations at `pack`; neither can submit billable usage); **nv-stx-kms** (produces no evidence in v1; must never consult billing, licensing or payment state for key release, rotation or revocation); **nv-stx-verifier** (produces no evidence; admission decisions never consult billing state); **nv-stx-console** (stores no billing or usage records and carries no billing route over the console channel, because billing routes are cluster-authority routes; the later graphical console is an ordinary API client). The service names `nv-stx-console` and `nv-stx-verifier` are a [PROPOSED] decision (named by product owner 31 Oct 2026); the architecture describes the components but does not name them. Third parties: TiKV/PD (record storage only, through CP-019), external finance/payment systems (export consumers and sources of payment references; never synchronous), HAProxy (no role: it never counts billable requests), NVIDIA DOCA/cuObject/NIXL (library and NIC counters are never billing evidence) |
| Owning crates | `crates/nv-stx-billing/` (L1, pure, no I/O; only what producers and intake share: ID re-exports, money and quantity types with checked arithmetic, the `RatingEngineVersion` and rounding-mode identities, meter definitions and the base meter catalogue, request classes, metering-evidence payload types, producer counter sets and checkpoint sealing, ledger integration functions, administrative-domain family tuples, `BIL_*` error constants); implementing module, which owns no seam (the `providers/cp-023-admin` crate keeps `seams-owned = []` and lists "SEAM-25" in `seams-consumed`, §3.2; SEAM-01 §3.2, §3.8): `providers/cp-023-admin/src/billing/` (intake consumer, ledger store, interval closer, reconciliation, rating and invoice jobs, documents, exports, route handlers, and the pure `model/` module holding rate-plan types, the deterministic rating engine, invoice/document types and the export field registry, so no data-path binary links rating code [PROPOSED] applying [ARCH] "keep billing presentation/rating/workflows here [CP-023]" (CPD §4 L163) and "outside the small kernel" (MVP §23 L1708)) |
| Consuming crates/services | `crates/nv-stx-kernel/` (`kernel::resources` evidence capture and the producer counter sets), `crates/nv-stx-object-io/` (calls the kernel at each billable transition), `crates/nv-stx-metadata/` (key codec, value header, outbox, `AdminDomain`), `crates/nv-stx-admission/` (reserve policy, committed-use counters used for reconciliation), `crates/nv-stx-extension/` (broker counters for plugin work), `crates/nv-stx-mgmt-api/` (route registry rows and JSON types), `crates/nv-stx-telemetry/` (`bil.*` audit kinds, `nvstx_billing_*` metrics), `crates/nv-stx-errors/` (`BIL_*` registry), `crates/nv-stx-types/` (ID kinds `0x0090-0x009F`), `providers/cp-019-tikv-metadata/` (stores the families, class-filtered metering consumer, checkpoint append), `providers/cp-021-s3/` (request classification in nv-stx-lb), `providers/cp-015-nvidia-transport/` (direct-transfer completion bytes), `services/nv-stx-lb/`, `services/nv-stx-storage/`, `services/nv-stx-agent/`, `tools/nv-stxctl/`, `tools/pdk-mcp/`, `tools/nv-stx-plugin/`, `crates/nv-stx-testkit/`, `tests/scenarios/bil/` |
| Machine-readable schemas | `schemas/telemetry/audit-kinds.v1.toml` (TEL owns the file) and `schemas/rpc/md-lb-adapter.v1.proto` (MD owns the file; OD-BIL-02, SEAM-03 OD-MD-22) |
| Planned schemas (created with the code that first needs them) | `schemas/records/bil/meters.v1.toml` (base meter catalogue and ordinals), `schemas/records/bil/request-classes.v1.toml`, `schemas/records/bil/currencies.v1.toml`, `schemas/records/bil/families.v1.toml` (administrative-domain tuples `0x10`-`0x1F`), `schemas/records/bil/metering-evidence.v1.proto`, `schemas/records/bil/ledger.v1.proto`, `schemas/records/bil/pricing.v1.proto`, `schemas/records/bil/invoice.v1.proto`, `schemas/records/bil/documents.v1.proto`, `schemas/records/bil/export-fields.v1.toml`, `schemas/records/bil/export-manifest.v1.schema.json`, golden fixtures under `schemas/records/bil/fixtures/` (evidence, ledger integration, rating), `schemas/errors/bil.v1.toml`, contributions to `schemas/openapi/route-registry.v1.json` (MGT owns the file) (all to be created) |
| Architecture sources | MVP §1 (L14, L28, L48), §3 (L161, L169-L173), §4 (L333, L349), §6 (L387, L456, L458, L481), §10 (L678), §12 (L880), §14 (L1005), §15 (L1029, L1041-L1043, L1059, L1063-L1067, L1077), §16 (L1085, L1127-L1135, L1163), §18 (L1344), §20 (L1478, L1534), §21 (L1560-L1574, L1580), §22 (L1662), §23 (L1708); ADMIN §1 (L11-L17), §1.1 (L34-L42), §2 (L80-L91), §3 (L95-L106), §4 (L134, L149, L154), §6 (L206-L218), §7 (L220-L241), §8 (L245-L261); CPD intro (L9), §1 (L41-L45), §4 (L163), §5 (L222, L234), §6 (L248-L269); MKT §3 (L74, L129), §4 (L135, L145), §9 (L289, L298, L306), §13 (L669), §16 (L720, L726), §17 (L763, L764, L769); COV §2 (L57), §4 (L123), §5 (L140), §6 (L175), §7 (L196), §8 (L209), §9 (L230), §11 (L251); CONF §5.6 (L241-L245), §7 (L316), §15.1 (L617); PCFG §1 (L15), §2 (L44-L50); PDE §7 (L145-L151); DIST §6 (L151); FPC §4.1 (L64), §7 (L128); NVI §3 (L132), §6 (L176); CHECK preamble (L13); FUTURE-FEATURES FF-013 (L130-L134) |

## 1 Purpose and boundary

### 1.1 What crosses this seam

This seam is the contract of the native billing domain that CP-023 adds to the management host, and of every
component that feeds it evidence or reads its records. [ARCH] Billing is a core administrative capability
implemented by CP-023 on shared services; it does not wait for the public plugin marketplace or graphical
console (ADMIN §7 L222; MVP §15 L1067). [ARCH] M0 freezes the CP-023 ledger/rating identities (CPD §6 L248),
and M1 ships the baseline usage ledger, versioned prices, invoices, corrections/credits and export (CPD §6
L249; MVP §21 L1571).

What crosses the seam:

1. **Meter definitions**: stable meter identities, units, attribution, rounding, interval, pricing basis and
   correction policy for every billable dimension [ARCH] (ADMIN §7 L235).
2. **Metering evidence**: the payloads that the nv-stx-storage kernel captures at billable lifecycle
   transitions, the acknowledged counter checkpoints that nv-stx-lb, nv-stx-storage and the extension broker
   seal, their source epochs, sequences and watermarks, and how they reach CP-023 [ARCH] (MVP §15 L1067;
   ADMIN §7 L233).
3. **Intake, deduplication and gap recording** into the usage ledger, provisional versus closed intervals
   [ARCH] (ADMIN §7 L233).
4. **Billing accounts, contacts, plans, entitlements, plan assignment and effective-dated rate-plan
   versions** [ARCH] (ADMIN §7 L222-L227).
5. **Deterministic rating** with integer/fixed-point arithmetic, explicit currency and precision [ARCH]
   (ADMIN §7 L235; CPD §4 L163).
6. **Invoices**: drafts, recalculation and finalization with a pinned metering watermark and immutable
   calculation inputs [ARCH] (ADMIN §7 L229, L237).
7. **Adjustments, credit notes, estimates and payment-reference records**, all append-only [ARCH] (ADMIN §7
   L230-L231, L237).
8. **Scoped exports** and the registry of permitted fields [ARCH] (ADMIN §7 L241; MKT §13 L669; CONF §5.6
   L245).
9. **Billing attribution at ownership-transfer boundaries** [ARCH] (ADMIN §6 L218).
10. **Reserve, spool and backpressure behaviour** when metering capacity fills [ARCH] (ADMIN §7 L239).
11. **The administrative-domain billing record families** `0x10`-`0x1F` (tuples and value schemas; byte
    framing is MD) [ARCH] protected administrative metadata domains (MVP §15 L1065); [PROPOSED] the tag range
    `0x10`-`0x1F`, reserved for BIL by SEAM-03 §3.4.6.

### 1.2 Non-goals

| Not this seam | Owner |
|---|---|
| Route paths, HTTP conventions, revisions, idempotency records, operations, problem documents, OpenAPI and CLI generation | SEAM-17 MGT (this seam supplies the billing semantics and schemas behind `/billing/*`) |
| Key bytes, value header, outbox envelope, partitions, consumer records, MVCC snapshots and the broker | SEAM-03 MD |
| Quotas, reservations, committed-use counters, usage accounting for limits (`/limits`, `/usage` at tenant/namespace/user/bucket scope), fairness, S3 overload responses | SEAM-21 ADM (`SEAM-21-admission-quotas.md`); this seam reads committed-use counters as reconciliation inputs |
| 1 Hz reliable and 30 Hz best-effort streams, metric naming, audit envelope and ordering | SEAM-18 TEL; these streams are never the ledger [ARCH] (MVP §15 L1067) |
| Billing roles' action sets in the role registry | SEAM-14 AUZ (`system.billing-admin`, `tenant.billing-viewer`); the billing `mgmt:` actions are generated from SEAM-17 operation names (§3.25) and this seam proposes which of them each role holds |
| Where object transitions happen and their ordering | SEAM-05 IO; this seam defines the evidence each transition must capture |
| Byte bases and canonical accounting points of transfers | SEAM-18 TEL and SEAM-09 TR define the counting rules; this seam selects which counts are billable |
| Tax calculation, automated payment collection, external ERP/payment/tax connectors, advanced project chargeback | Later integrations (FF-013) [ARCH] (ADMIN §7 L241; FUTURE-FEATURES FF-013 L132) |
| Public marketplace commerce, publisher portal, marketplace license authority | M4 optional extension, separate from native tenant billing [ARCH] (ADMIN §8 L245; COV §5 L140; MVP §21 L1574; MKT §13 L669) |
| Payment-card data | Never stored in nv-stx [ARCH] (ADMIN §7 L241) |

### 1.3 Neighbouring seams at a glance

| Neighbour | Interface with this seam |
|---|---|
| SEAM-02 DM | ID kinds `0x0090`-`0x009F` (§3.4); `TenantId`, `NamespaceId`, `BucketId`, `PrincipalId`, `NodeId` |
| SEAM-03 MD | Administrative-domain families `0x10`-`0x1F`; outbox class `metering.evidence`; class-filtered mandatory consumer; checkpoint append operation `AppendMeterCheckpoint` in SEAM-03's closed `LbAdapterRequest` set (OD-BIL-02, SEAM-03 OD-MD-22); per-bucket version and delete-marker count `count_bucket_versions` under `ScopePurpose::MeteringReconcile` for the `storage.versions` baseline (OD-BIL-23, SEAM-03 OD-MD-26) |
| SEAM-05 IO | Billable transitions that capture lifecycle evidence (§3.8) |
| SEAM-06 LK | Trusted time and time quality for interval boundaries; billing suspension never bypasses Object Lock (INV-LK-46) |
| SEAM-13 ID | Producer identity checks for appends; SEAM-13 owns the `EvidenceSource` trait (device evidence), so this seam's source enum is `MeterEvidenceSource` (§3.6) |
| SEAM-14 AUZ | Billing actions and roles; billing roles never imply data rights |
| SEAM-15 KEY / SEAM-22 KMS | Billing and licensing state never gate or revoke keys (INV-KEY-23) |
| SEAM-16 EXT | Trusted broker counters `ext.*` for plugin work; advisory self-reports |
| SEAM-17 MGT | Routes, dispatch, CLI, operations |
| SEAM-18 TEL | `bil.*` audit kinds; `nvstx_billing_*` display metrics; streams are never evidence; producer identity `ProducerId`/`ProducerKind` (SEAM-18 §3.18), re-exported by this seam (§3.9) |
| SEAM-20 ERR | Domain `0x19` codes `BIL_*` |
| SEAM-21 ADM | Committed-use counters, ownership-transfer reservations, overload mapping |
| SEAM-24 BAK | Restore promotion is a metering level boundary; billing records are infrastructure recovery material |

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| CP-023 provider process (`providers/cp-023-admin`, unit `nv-stx-provider@cp-023`) | Owner of the billing domain at cluster authority | Supply billing accounts, effective-dated plans and rate versions, durable usage reconciliation, invoice drafts/finalization, credits/adjustments, payment-reference records and exports [ARCH] (MVP §15 L1065); use existing authority, CP-019 records, audit, counters/outbox and durable jobs [ARCH] (CPD §4 L163); deduplicate, record gaps, expose provisional versus closed intervals [ARCH] (ADMIN §7 L233); run rating and exports outside object completion callbacks and metadata commit transactions with bounded queues [ARCH] (ADMIN §7 L239); report its routes unavailable when removed or failed [ARCH] (CPD §4 L163) | Own host boot, node authentication or package recovery [ARCH] (MKT §3 L129); create a local substitute ledger or global role authority [ARCH] (CPD §4 L163); acquire undocumented database or namespace privileges [ARCH] (CPD §5 L234); read non-metering outbox events or object keys [PROPOSED] (INV-BIL-29) |
| `nv-stx-agent` + built-in management host | Router, authentication, dispatch, supervision of CP-023 | Serve billing routes only as `ProductDispatch(ProductAdmin)` at cluster authority [ARCH] (CPD §1 L45; MKT §3 L74); remain management-ready when CP-023 is absent or failed [ARCH] (MVP §1 L14; CPD §6 L253) | Hold a billing ledger in the host journal [ARCH] (ADMIN §1.1 L36); reinterpret a failed cluster billing request as a node-local write [ARCH] (ADMIN §1.1 L34); return an empty successful billing list when CP-023 is unavailable [ARCH] (ADMIN §1.1 L42) |
| `nv-stx-storage` (kernel, object engine, extension broker, CP-019 broker, CP-015) | Producer of lifecycle evidence and of storage-side counters; host of the record store | Capture one bounded `metering.evidence` record in the same transaction as each billable transition (§3.8) [PROPOSED] implementing [ARCH] "meter from authoritative durable lifecycle/outbox events" (MVP §15 L1067) and "keep scoped event/counter emission ... in the kernel" (MVP §16 L1085); count direct-RDMA client transfers at the canonical accounting point [ARCH] (MVP §16 L1129); seal and append its counter checkpoints (§3.9) | Rate, aggregate, price or call CP-023 on the I/O completion path [ARCH] (MVP §15 L1067; ADMIN §7 L239); write a TiKV mutation or send a message per I/O for counters [PROPOSED], applying [ARCH basis] the telemetry counter rule "do not poll TiKV ... or send a message for each I/O" (MVP §16 L1163); drop a mandatory metering event [ARCH] (ADMIN §7 L239) |
| `nv-stx-lb` | Canonical accounting point for external S3 requests and HTTPS relay payload bytes | Count each external request once at its terminal response and each relay transfer at its sender (§3.7) [ARCH basis] (MVP §16 L1129); seal and append counter checkpoints for its assigned namespaces only (§3.9, §3.10) [PROPOSED]; stop billable admission when its reserve policy says so (§3.22) [ARCH] (ADMIN §7 L239) | Hold TiKV/PD credentials or an arbitrary query interface [ARCH] (MVP §12 L880); read billing records [PROPOSED]; count internal re-dispatch or retries as additional billable requests [ARCH] (ADMIN §7 L233); use the S3 data RPC to carry metering evidence [PROPOSED] (SEAM-08 §1) |
| Extension host (in nv-stx-storage) and plugin workers | Producer of trusted plugin-work counters; source of advisory self-reports | Emit broker counters per `(namespace, binding, binding_generation)` (SEAM-16 §3.25) as checkpoints [PROPOSED]; treat worker self-reports as advisory [ARCH] (ADMIN §7 L233) | Let tenant code submit billable usage, or usage for another account [ARCH] (ADMIN §7 L233); let a license expiry revoke keys or delete outputs [ARCH] (MKT §13 L669) |
| `nv-stxctl` | CLI client | Expose `billing` and `usage` command groups generated from OpenAPI [ARCH] (MVP §15 L1077; ADMIN §3 L95) | Keep private CLI-only state [ARCH basis] (MKT §9 L298: no private CLI-only state for plugin management); accept payment references as command-line arguments [PROPOSED], following the rule for recovery secrets (MVP §10 L678); handle card data at all [ARCH] (ADMIN §7 L241); round money through floating point [ARCH basis] (exact decimal handling for configuration, MVP §15 L1059; PCFG §2 L48; applied to all management numbers by SEAM-17 §3.3) |
| `nv-stx-plugin`, PDK MCP adapter | Developer tools | Call the same versioned billing operations in scenarios [ARCH] (MVP §20 L1534); validate that package manifests declare plugin-work units for advisory reporting only [PROPOSED] | Submit billable usage; scrape CLI text [ARCH] (MKT §17 L764) |
| `nv-stx-kms` | Independent key authority | Keep key release, rotation and revocation independent of billing, licensing and payment state [ARCH] (MVP §15 L1067; ADMIN §7 L239; MKT §13 L669); server side enforced by SEAM-22 INV-KMS-21 (`KMS_REASON_REJECTED` for billing/licensing reasons) | Revoke or withhold keys for license expiry or billing outage [ARCH] (ADMIN §7 L239; MVP §15 L1067) |
| `nv-stx-verifier` (name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Device and service admission | Decide admission from evidence and policy only [ARCH] (MVP §3 L169) | Consult billing or payment state in an admission decision [PROPOSED], consistent with [ARCH] billing never becoming a synchronous dependency (MVP §15 L1067) |
| `nv-stx-console` (name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Registry/distribution backend; later graphical console client | Use published APIs only [ARCH] (MVP §15 L1029) | Store tenant billing or usage records [ARCH basis] (the console registry stores management associations and rollout records, not a duplicate customer-object database, DIST §6 L151); act as a metering source [PROPOSED] |
| Third party: TiKV/PD | Shared transactional storage | Store billing families through the CP-019 broker only [ARCH] (MVP §15 L1065; MVP §6 L387) | Be reached by CP-023, nv-stx-lb or tools directly [ARCH] (MVP §6 L387) |
| Third party: external finance/payment systems | Export consumers; sources of payment references | Receive scoped exports asynchronously; provide references recorded as payment records [ARCH] (ADMIN §7 L231) | Become a synchronous S3 or key-release dependency [ARCH] (MVP §15 L1067); edit raw usage [ARCH] (COV §6 L175) |
| Third party: HAProxy | TCP frontend | Nothing billing-related [PROPOSED] | Be treated as a request-count source (it does not terminate TLS, MVP §3 L161) |
| Third party: NVIDIA DOCA/cuObject/NIXL and NIC counters | Data path and hardware view | Nothing billing-related | Become billing evidence: vendor exports are not billing acknowledgments [ARCH] (NVI §3 L132); hardware link bytes are a separate byte base [ARCH] (MVP §16 L1129) |

## 3 Contract

### 3.1 Vocabulary

| Term | Meaning |
|---|---|
| Meter | A billable or informational dimension with a stable `MeterId`, a compact `MeterOrdinal`, a base unit and the rules of §3.6 |
| Evidence | A durable record from which usage is derived: a lifecycle delta, a counter checkpoint, an attribution transfer or a boundary (§3.8-§3.9) |
| Source | The origin of an evidence sequence: a namespace outbox partition (lifecycle) or a producer epoch within a namespace (counters) |
| Watermark | The per-source position up to which evidence has been applied, plus the interval closure state derived from it |
| Ledger interval | A fixed UTC-aligned interval (`LEDGER_INTERVAL_MS`, default 1 h) to which every quantity is assigned |
| Provisional / closed | An interval still accepting evidence / an interval whose quantities are frozen; later changes are linked corrections [ARCH] (ADMIN §7 L233, L237) |
| Gap | A recorded range of a source for which evidence is known to be missing [ARCH] (ADMIN §7 L233) |
| Billing period | The invoicing period of an account: calendar month UTC in v1 [PROPOSED] (OD-BIL-20; [ARCH] super administrators manage billing periods, ADMIN §7 L222) |
| Statement | The read-only per-period projection of an account that tenant administrators inspect: finalized invoices, credit notes, payment records and derived amount due for the period [PROPOSED] (OD-BIL-21); [ARCH] tenant administrators inspect their own statements (ADMIN §7 L222) and versions referenced by existing statements are retained (ADMIN §7 L226) |
| Rating | The pure function from closed usage, pinned rate-plan versions, entitlements and adjustments to invoice lines |
| Finalization | The explicit authorized action that pins a watermark and immutable calculation inputs and makes an invoice immutable [ARCH] (ADMIN §7 L229, L237) |
| Billing account | The single commercial account of a tenant; every charge in a tenant's namespaces is billed to it [PROPOSED] |

### 3.2 Crate layout and code tagging

```
crates/nv-stx-billing/              L1, #![forbid(unsafe_code)], no I/O, no async runtime (SEAM-01 §3.3)
  Cargo.toml                        [package.metadata.nv-stx] seams-owned = ["SEAM-25"]
                                    seams-consumed = ["SEAM-02", "SEAM-18", "SEAM-20"]
  src/lib.rs                        pub const SEAM_VERSION: &str = "0.1";
  src/ids.rs                        re-exports of the SEAM-02 ID kinds 0x0090-0x009F
  src/money.rs                      Currency, Money, UnitPrice, RoundingMode
  src/rating_id.rs                  RatingEngineVersion (identity only; the engine is CP-023's model/rating)
  src/quantity.rs                   BaseUnit, Quantity, DisplayUnit
  src/meter.rs                      MeterId, MeterOrdinal, MeterDefinition, AttributionRule, CorrectionPolicy
  src/catalogue.rs                  base meter catalogue v1 (generated from schemas/records/bil/meters.v1.toml)
  src/request_class.rs              RequestClass and the success rules (§3.7)
  src/evidence.rs                   MeteringEvidence and its bodies (hand-written to metering-evidence.v1.proto)
  src/producer.rs                   ProducerId/ProducerKind re-exports (SEAM-18), SeriesKey, MeterCounterSet,
                                    SealedCheckpoint
  src/ledger.rs                     interval arithmetic, level integration, dedup decisions, IntervalState,
                                    ADM dimension → storage meter mapping (§3.13)
  src/records.rs                    administrative-domain family tags and tuple layouts (bytes built by nv-stx-metadata)
  src/error.rs                      BIL_* constants generated from schemas/errors/bil.v1.toml
providers/cp-023-admin/src/billing/
  intake.rs  ledger_store.rs  closer.rs  reconcile.rs  rating_job.rs  invoices.rs  documents.rs
  exports.rs  handlers.rs  reserve.rs
  model/                            pure: no I/O, clock, async or crypto (same lints as nv-stx-billing)
    pricing.rs                      BillingPlan, RatePlan, RatePlanVersion, PriceComponent, Tier, Entitlement
    rating/mod.rs                   RatingInputs, RatingResult, canonical encoding
    rating/exact.rs                 Exact (rating-only rational, num-bigint), round_to_minor
    rating/v1.rs                    engine "rating-v1" (kept forever, §5)
    invoice.rs                      Invoice, InvoiceLine, FinalizationRecord, MeteringWatermark
    documents.rs                    Adjustment, CreditNote, PaymentRecord, Reconciliation
    export.rs                       ExportProfile, field registry, ExportManifest
```

Rules [PROPOSED]:

- `nv-stx-billing` holds only what producers and intake share, because the kernel, nv-stx-lb, nv-stx-storage,
  the extension host and CP-019 link it for `MeterCounterSet` and the evidence types. Pricing, rating, invoices,
  documents and exports live in CP-023's `billing::model`, applying [ARCH] "keep billing presentation/rating/
  workflows here [CP-023]; the kernel retains identity, limit reservations, publication and audit guards" (CPD §4
  L163) and "CP-023 keeps product/tenant administration and billing outside the small kernel" (MVP §23 L1708).
  CT-BIL-36 checks that `nv-stx-billing` has no such module.
- `evidence.rs` conforms to `metering-evidence.v1.proto` (hand-written; the golden vectors from
  `tools/fixture-ref/bil_evidence.py` are the oracle) (owner ruling, nv-stx3, review of #983).
- `nv-stx-billing` depends only on `nv-stx-types`, `nv-stx-errors`, `nv-stx-telemetry` (a same-layer L1 edge
  that SEAM-01 §3.3 lists in its complete L1 same-layer allowlist and in `layers.toml` as
  `["nv-stx-billing", "nv-stx-telemetry"]`, and that SEAM-18 §3.3 lists as a same-layer consumer; the edge
  supplies the re-exported `ProducerKind` and `ProducerEpoch`, §3.9, and is never dropped while that re-export
  exists. `CounterCheckpoint.producer_kind` is `uint32` only because protobuf has no 8-bit scalar, not because
  the edge is absent) and pure crates (`serde`, `prost`). Its root sets
  `#![deny(clippy::float_arithmetic, clippy::float_cmp, clippy::cast_precision_loss)]` and contains no `f32`/`f64`
  type (CT-BIL-01); CP-023's `billing::model` sets the same lints.
- Digests over canonical encodings (§3.16.1, §3.16.3) are computed by `providers/cp-023-admin` through the
  `nv-stx-identity` crypto facade, so the L1 crate stays outside the crypto allowlist (same pattern as SEAM-18).
- Enforcement points carry `// SEAM-25 INV-BIL-NN: <reason>`, for example in `kernel::resources` where
  lifecycle evidence is captured and in nv-stx-lb where requests are counted.
- `providers/cp-023-admin/Cargo.toml` keeps `seams-owned = []`. CP-023 is a `provider`-role crate, and
  providers implement seams but own none (SEAM-01 §3.2, §3.8; CT-WS-34; README §6). It lists `"SEAM-25"`
  together with `"SEAM-02"`, `"SEAM-03"`, `"SEAM-14"`, `"SEAM-17"`, `"SEAM-18"`, `"SEAM-20"` and `"SEAM-21"`
  in `seams-consumed`. Cargo metadata is per crate, so these are the entries the `src/billing/` module needs;
  other seams whose contracts the rest of the crate implements add their own entries to the same
  `seams-consumed` array. SEAM-25 enforcement points in `src/billing/` carry `// SEAM-25 INV-BIL-NN:` tags,
  and `crates/nv-stx-billing` is the only crate with `seams-owned = ["SEAM-25"]`.

### 3.3 Placement and data flow

[ARCH] CP-023 extends the built-in management router through bounded typed dispatch across a process
boundary (CPD §1 L45; MKT §3 L74) and stores product records through CP-019 (MVP §20 L1478; PCFG §1 L15).
[ARCH] It runs outside the host supervisor's failure boundary (CPD §1 L45). [PROPOSED] Its unit is
`nv-stx-provider@cp-023` (SEAM-19 §3.2 process catalogue; 512 MiB `MemoryMax` in the SEAM-19 §3.8 preset) and
it reaches CP-019 over the authenticated broker RPC of OD-MD-09.

```mermaid
flowchart LR
  subgraph LB["nv-stx-lb"]
    LBC["MeterCounterSet<br/>(requests, relay bytes)"]
  end
  subgraph ST["nv-stx-storage"]
    K["kernel::resources<br/>lifecycle evidence capture"]
    SC["MeterCounterSet<br/>(direct RDMA bytes)"]
    XB["extension broker<br/>ext.* counters"]
    B["CP-019 broker"]
  end
  subgraph DB["TiKV/PD"]
    OB[("namespace outbox<br/>class metering.evidence")]
    AD[("administrative domain<br/>billing families 0x10-0x1F")]
    UC[("ADM committed-use counters")]
  end
  subgraph AG["management card"]
    H["nv-stx-agent router"]
    C23["CP-023 billing<br/>(nv-stx-provider@cp-023)"]
  end
  CLI["nv-stxctl / SDK / later console"]
  FIN["external finance systems"]
  K -->|"same txn as transition"| B
  SC -->|"sealed checkpoint"| B
  XB -->|"sealed checkpoint"| B
  LBC -->|"AppendMeterCheckpoint (OD-BIL-02)"| B
  B --> OB
  B --> AD
  B --> UC
  C23 -->|"class-filtered read/ack"| B
  C23 -->|"AdminDomain txns"| B
  CLI --> H -->|"ProductDispatch"| C23
  C23 -->|"async export"| FIN
```

No arrow touches the 1 Hz or 30 Hz streams: [ARCH] neither 30 Hz UDP traffic nor the reliable live view is a
billing ledger (MVP §15 L1067; ADMIN §7 L233).

### 3.4 Identity kinds (rows to add to the SEAM-02 registry)

[PROPOSED] SEAM-02 §3.2 allocates BIL `0x0090`-`0x009F` (and BAK `0x0080`-`0x008F`), following the KEY/KMS
precedent (SEAM-15 §3.3; OD-BIL-01, SEAM-02 OD-DM-20). All are random 128-bit SEAM-02 `TypedId`s issued by
CP-023, the issuer the SEAM-02 §3.2 registry names. The bytes are drawn only through the SEAM-02 minting path:
only `nv-stx-kernel` draws BIL kinds under `mint-ids`, because the two non-kernel holders, `nv-stx-verifier` and
`nv-stx-console`, are limited by SEAM-01 `[mint.kinds]` to the kinds they issue (SEAM-02 INV-DM-32, OD-DM-17
default (c)). CP-023, a provider that cannot depend on the kernel, obtains them through a kernel allocation
capability and never enables a mint feature (SEAM-01 §3.5; SEAM-02 §3.2 registry rules, OD-DM-20). The CP-019 broker only inserts them and never
generates them (SEAM-03 §3.18, INV-MD-59). None is derived from content, time or counters.

| Code | Prefix | Rust type | Entity | Issued by |
|---|---|---|---|---|
| 0x0090 | `ba` | `BillingAccountId` | A tenant's billing account | CP-023 |
| 0x0091 | `bn` | `BillingPlanId` | A commercial plan (entitlements + rate plan reference) | CP-023 |
| 0x0092 | `rt` | `RatePlanId` | A rate plan (a lineage of versions) | CP-023 |
| 0x0093 | `vr` | `RatePlanVersionId` | One immutable rate-plan version | CP-023 |
| 0x0094 | `pa` | `PlanAssignmentId` | One effective-dated plan assignment | CP-023 |
| 0x0095 | `ix` | `InvoiceId` | An invoice (draft or finalized) | CP-023 |
| 0x0096 | `aj` | `AdjustmentId` | An adjustment, estimate or true-up | CP-023 |
| 0x0097 | `cd` | `CreditNoteId` | A credit note | CP-023 |
| 0x0098 | `py` | `PaymentRecordId` | A payment-reference record | CP-023 |
| 0x0099 | `bx` | `BillingExportId` | A usage or billing export | CP-023 |
| 0x009A | `rn` | `ReconciliationId` | A reconciliation run | CP-023 |
| 0x009B | `bg` | `GapRecordId` | A recorded evidence gap | CP-023 |
| 0x009C | `uc` | `UsageCorrectionId` | A linked usage correction | CP-023 |
| 0x009D | `et` | `EntitlementId` | An entitlement record | CP-023 |
| 0x009E | `bc` | `BillingContactId` | A billing contact | CP-023 |
| 0x009F | - | - | Reserved for BIL | - |

[PROPOSED] Prefixes are unique across every seam's ID rows (SEAM-02 `PREFIX` rule). The first draft used `rv`,
`gp` and `cn`, which collide with SEAM-16 `RepresentationId` (`rv`, 0x004D), SEAM-23 `DeviceGroupId` (`gp`,
0x00C3) and SEAM-23 `ChannelSessionId` (`cn`, 0x00C5); they are replaced by `vr`, `bg` and `cd` before the M0
freeze (CT-BIL-46).

Evidence is **not** identified by random IDs: its deduplication key is the natural source position (§3.11),
which is what [ARCH] "deduplicate retries/events by durable IDs" requires (ADMIN §7 L233).

### 3.5 Money, quantities and exact arithmetic

[ARCH] Prefer deterministic integer/fixed-point quantities and amounts with explicit currency/precision; no
floating-point balance accumulation (ADMIN §7 L235; MVP §15 L1067).

```rust
// crates/nv-stx-billing/src/money.rs   [PROPOSED]
/// ISO 4217 alphabetic code plus its minor-unit exponent, taken only from the pinned table
/// schemas/records/bil/currencies.v1.toml. v1 rows: every active ISO 4217 alphabetic code that has a defined
/// minor unit (0..=4), copied from the ISO 4217 list snapshot pinned at M0 (snapshot date recorded in the file),
/// e.g. USD/2, EUR/2, JPY/0, BHD/3, CLF/4; codes without a minor unit (XAU, XDR, XXX ...) are excluded.
/// Never from a request body.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Currency { code: [u8; 3], minor_exponent: u8 }      // minor_exponent 0..=4

impl Currency {
    pub fn lookup(code: &str) -> Result<Currency, BilError>;     // BIL_CURRENCY_UNKNOWN
    pub fn code(&self) -> &str;
    pub fn minor_exponent(&self) -> u8;
}

/// An amount in minor units of one currency (cents for USD). Signed; never a float.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Money { currency: Currency, minor: i128 }

impl Money {
    pub fn zero(c: Currency) -> Money;
    pub fn checked_add(self, o: Money) -> Result<Money, BilError>;  // BIL_CURRENCY_MISMATCH, BIL_ARITHMETIC_OVERFLOW
    pub fn checked_sub(self, o: Money) -> Result<Money, BilError>;
    pub fn checked_neg(self) -> Result<Money, BilError>;
    /// Bound for every stored amount: |minor| < 10^30 (fits i128 with headroom; BIL_ARITHMETIC_OVERFLOW otherwise).
    pub const MAX_ABS_MINOR: i128 = 1_000_000_000_000_000_000_000_000_000_000;
}

/// Price of one pricing unit: value × 10^-scale major currency units; scale 0..=12.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnitPrice { currency: Currency, value: i128, scale: u8 }

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RoundingMode { HalfEven = 1, HalfAwayFromZero = 2, AwayFromZero = 3, TowardZero = 4 }

```

```rust
// providers/cp-023-admin/src/billing/model/rating/exact.rs   [PROPOSED] (rating-only; not in nv-stx-billing)
/// Exact rational used only inside rating: value = num / den, den > 0, arbitrary precision.
pub(crate) struct Exact { num: num_bigint::BigInt, den: num_bigint::BigUint }
pub(crate) fn round_to_minor(x: &Exact, c: Currency, mode: RoundingMode) -> Result<i128, BilError>;
```

```rust
// crates/nv-stx-billing/src/quantity.rs   [PROPOSED]
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BaseUnit {
    Byte = 1,               // application payload or logical object bytes, per meter
    ByteMillisecond = 2,    // time integral of a byte level
    Request = 3,
    Invocation = 4,
    CpuMillisecond = 5,
    VersionMillisecond = 6, // time integral of a retained-version count
}

/// Exact signed quantity in a meter's base unit. 1 EiB held for one year is about 2^95 byte-ms, so
/// i128 never overflows for a bounded period; every operation is checked (BIL_ARITHMETIC_OVERFLOW).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Quantity(pub i128);

/// Presentation unit: base units per display unit is an exact integer.
pub struct DisplayUnit { pub name: &'static str, pub base_units_per_unit: u128 }
```

Wire representation [PROPOSED], aligned with the MGT exact-number rules (SEAM-17 §3.16.4):

| Value | JSON form | Example |
|---|---|---|
| Money | `{"currency": "USD", "amount": "<canonical exact decimal>"}`; decimals ≤ the currency exponent | `{"currency": "USD", "amount": "1.32"}` (canonical strings drop trailing zeros, so `"1.3"` is 1.30) |
| Unit price | `{"currency": "USD", "amount": "<exact decimal>", "per": "<pricing unit name>"}`; decimals ≤ 12 | `{"currency": "USD", "amount": "0.023", "per": "GiB-month"}` |
| Quantity | Integer string in base units, `x-nv-stx-exact-number {kind: integer}`; optional display block with explicit scale and rounding, informational only | `"quantity": "386547056640000000"` |
| Timestamps | RFC 3339 UTC milliseconds plus `time_quality` (SEAM-06) | `"2026-10-01T00:00:00.000Z"` |

A JSON number is never accepted for money or base-unit quantities (`BIL_NUMBER_FORM`), so no client or SDK
can round them through binary floating point [PROPOSED] implementing [ARCH] exact numeric handling (SEAM-17
§3.3; PCFG §2 L44-L50).

### 3.6 Meter definitions and the base meter catalogue

[ARCH] Define each meter's unit, attribution, rounding, interval, pricing basis and correction policy (ADMIN §7
L235); meter storage as a defined time-integrated quantity, transfers and requests with documented
success/retry rules, and plugin work under its declared units (ADMIN §7 L233); only expose dimensions that
the implementation actually enforces, and fail unsupported ones explicitly (ADMIN §6 L210).

```rust
// crates/nv-stx-billing/src/meter.rs   [PROPOSED]
/// ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$, at most 64 bytes, never reused for another meaning.
pub struct MeterId(std::borrow::Cow<'static, str>);
/// Compact append-only ordinal used inside evidence payloads.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct MeterOrdinal(pub u16);

#[repr(u8)] pub enum Aggregation { SumOfDeltas = 1, TimeIntegralOfLevel = 2 }
/// Named `MeterEvidenceSource`, not `EvidenceSource`: SEAM-13 owns `pub trait EvidenceSource` (device evidence
/// collection in nv-stx-identity), and the two must never share a name.
#[repr(u8)] pub enum MeterEvidenceSource { KernelLifecycle = 1, LbCounter = 2, StorageCounter = 3,
                                           BrokerCounter = 4, /* 5 = admitted metering provider, reserved */ }
#[repr(u8)] pub enum ChargeTo { BucketOwner = 1, AuthenticatedActor = 2, BindingPrincipal = 3 }
#[repr(u8)] pub enum CorrectionPolicy {
    RecalculateOpenDraft = 1,        // late evidence updates any open draft that covers the interval
    LinkedAdjustmentNextPeriod = 2,  // after finalization: a linked correction adjustment in the next draft
    CreditNoteOnRequest = 3,         // after finalization: billing admin may instead issue a credit note
}
#[repr(u8)] pub enum MeterState { Draft = 1, Active = 2, Retired = 3, Unsupported = 4 }

pub struct QuantityRounding { pub increment_base_units: u128 /* 1 = none */, pub mode: RoundingMode }
pub struct PricingBasis { pub unit_name: &'static str, pub base_units_per_pricing_unit: u128 }

pub struct MeterDefinition {
    pub id: MeterId,
    pub ordinal: MeterOrdinal,
    pub version: u32,                     // a parameter change is a new version; versions are immutable once Active
    pub state: MeterState,
    pub base_unit: BaseUnit,
    pub aggregation: Aggregation,
    pub sources: Vec<MeterEvidenceSource>, // ≥ 1, sorted; each transfer is counted at exactly one of them (§3.7)
    pub charge_to: ChargeTo,              // attribution dimension besides bucket/namespace/tenant
    pub success_rule: SuccessRule,        // §3.7
    pub interval_ms: u64,                 // = LEDGER_INTERVAL_MS in v1
    pub rounding: QuantityRounding,       // applied once per invoice line, never per event (§3.16)
    pub pricing_basis: PricingBasis,
    pub correction: CorrectionPolicy,
    pub billable: bool,                   // false = informational (shown, never rated)
}
```

Base meter catalogue v1 (`schemas/records/bil/meters.v1.toml`) [PROPOSED; dimensions from ADMIN §6 L210-L212,
§7 L233 and MVP §6 L456]:

| Ordinal | MeterId | Base unit | Aggregation | Source | Charge to | Pricing unit (base units) | Default correction |
|---|---|---|---|---|---|---|---|
| `0x0001` | `storage.logical_retained` | ByteMillisecond | TimeIntegralOfLevel | KernelLifecycle | BucketOwner | GiB-month = 2^30 × 2,628,000,000 = 2,821,793,513,472,000,000 | LinkedAdjustmentNextPeriod |
| `0x0002` | `storage.staged` | ByteMillisecond | TimeIntegralOfLevel | KernelLifecycle | BucketOwner | GiB-month (as above) | LinkedAdjustmentNextPeriod |
| `0x0003` | `storage.versions` | VersionMillisecond | TimeIntegralOfLevel | KernelLifecycle | BucketOwner | 1,000 version-months = 1,000 × 2,628,000,000 | LinkedAdjustmentNextPeriod |
| `0x0010` | `requests.read` | Request | SumOfDeltas | LbCounter | AuthenticatedActor | 1,000 requests | LinkedAdjustmentNextPeriod |
| `0x0011` | `requests.write` | Request | SumOfDeltas | LbCounter | AuthenticatedActor | 1,000 requests | as above |
| `0x0012` | `requests.list` | Request | SumOfDeltas | LbCounter | AuthenticatedActor | 1,000 requests | as above |
| `0x0013` | `requests.delete` | Request | SumOfDeltas | LbCounter | AuthenticatedActor | 1,000 requests | as above |
| `0x0014` | `requests.other` | Request | SumOfDeltas | LbCounter | AuthenticatedActor | 1,000 requests | as above |
| `0x0020` | `transfer.client_egress` | Byte | SumOfDeltas | LbCounter, StorageCounter (direct RDMA) | AuthenticatedActor | GiB = 1,073,741,824 | as above |
| `0x0021` | `transfer.client_ingress` | Byte | SumOfDeltas | LbCounter, StorageCounter (direct RDMA) | AuthenticatedActor | GiB | as above |
| `0x0030` | `plugin.invocations` | Invocation | SumOfDeltas | BrokerCounter | BindingPrincipal | 1,000 invocations | as above |
| `0x0031` | `plugin.cpu_ms` | CpuMillisecond | SumOfDeltas | BrokerCounter | BindingPrincipal | CPU-hour = 3,600,000 | as above |
| `0x0032` | `plugin.output_bytes` | Byte | SumOfDeltas | BrokerCounter | BindingPrincipal | GiB | as above |
| `0x0033` | `plugin.egress_bytes` | Byte | SumOfDeltas | BrokerCounter | BindingPrincipal | GiB | as above |
| `0x0040`-`0x00FF` | reserved: `storage.metadata_bytes`, `transfer.backup_egress`, `kms.operations`, package-declared units (OD-BIL-09) | - | - | - | - | - | `Unsupported` until a producer exists |

Rules:

| Rule | Tag |
|---|---|
| A "month" in a pricing unit is a fixed 730 h (2,628,000,000 ms), so a price per GiB-month is exact and independent of calendar length (OD-BIL-04) | [PROPOSED] |
| `storage.logical_retained` counts logical object bytes of every retained version, current or noncurrent, including versions under retention or legal hold; deduplication, compression and erasure coding never reduce it | [ARCH] charge retained versions; reduction does not bypass logical quotas (MVP §6 L456; ADMIN §6 L212) |
| `storage.logical_retained` is **not** ADM's `logical_retained_bytes`: ADM `0x0002` counts noncurrent versions only, so this meter equals ADM `0x0001` `logical_live_bytes` + `0x0002` `logical_retained_bytes`; `storage.staged` equals ADM `0x0003` `logical_staged_bytes`; `storage.versions` (versions plus delete markers) has no ADM counterpart, because ADM `0x0005` `object_count` is opt-in and excludes delete markers (SEAM-21 §3.4, §3.6, OD-ADM-13). The mapping is used by §3.13 and §3.21 | [PROPOSED] |
| Physical (encoded) usage is a separate measurement and is not a billable meter in v1 | [ARCH] separate measurement (ADMIN §6 L212; MVP §6 L456); [PROPOSED] not billed |
| A meter whose producer is not implemented in the running release is `Unsupported`; usage queries for it return `unsupported_feature`, never zero | [ARCH basis] only enforced dimensions are exposed and unsupported ones fail explicitly (ADMIN §6 L210, stated for limits); an unsupported feature is a distinct error (ADMIN §3 L102); [PROPOSED] applied to meters |
| Only system billing administrators create meter-definition versions, and only for parameters (rounding, pricing basis, correction policy, billable flag); a new evidence source requires a release that adds code | [PROPOSED] |
| Rate-plan versions pin `(meter_id, meter_version)`; activating a new meter version never reprices a period already priced under the old one | [ARCH] pinned pricing versions (MVP §15 L1067); [PROPOSED] meter-version pinning |

### 3.7 Attribution, request classes, success rules and byte bases

[ARCH] Charge stored, staged and retained data to its bucket and owner account, namespace and tenant; charge
request/concurrency/egress/processing activity to the authenticated actor where the dimension is defined that
way, as well as its bucket/namespace/tenant budgets; publish the attribution rule for each dimension;
delegated writes cannot evade an owner's storage ceiling by changing the uploader; user deletion does not
erase consumed ownership charges (ADMIN §6 L212).

Attribution key of every ledger row [PROPOSED]:

```rust
// crates/nv-stx-billing/src/ledger.rs
pub struct AttributionKey {
    pub namespace: NamespaceId,          // always present
    pub bucket: Option<BucketId>,        // None only for namespace-level meters (none in v1)
    pub principal: PrincipalRef,         // per ChargeTo: bucket owner, actor, or binding principal
}
pub enum PrincipalRef { Principal(PrincipalId), Anonymous, Deleted(PrincipalId) }
```

| Rule | Tag |
|---|---|
| The billing account charged is always the account of the tenant that owns the namespace; principals and buckets are attribution dimensions inside that account | [PROPOSED] implementing [ARCH] hierarchy tenant → namespace → bucket with users as accounting dimensions (ADMIN §6 L206) |
| Anonymous requests to a public bucket attribute to `Anonymous` and still charge the namespace's tenant | [PROPOSED] |
| A deleted principal keeps its ledger rows under `Deleted(id)`; deletion never removes or reassigns past charges | [ARCH] (ADMIN §6 L212; ADMIN §2 L91) |

Request classes (`schemas/records/bil/request-classes.v1.toml`, keyed by SEAM-07 `S3OperationId` code; every
SEAM-07 operation must have exactly one class, and because `S3OperationId` is `#[non_exhaustive]` a new
operation without a class fails CT-BIL-05) [PROPOSED]. The v1 mapping covers all 37 operations of SEAM-07 §3.9:

| Class meter | `S3OperationId` (code) |
|---|---|
| `requests.read` | GetObject (21), HeadObject (22), GetObjectTagging (26), GetObjectRetention (43), GetObjectLegalHold (45) |
| `requests.write` | PutObject (20), CopyObject (25), PutObjectTagging (27), DeleteObjectTagging (28), CreateMultipartUpload (30), UploadPart (31), UploadPartCopy (32), CompleteMultipartUpload (33), PutObjectRetention (42), PutObjectLegalHold (44) |
| `requests.list` | ListBuckets (1), ListObjectsV2 (10), ListObjects (11), ListObjectVersions (12), ListParts (35), ListMultipartUploads (36) |
| `requests.delete` | DeleteObject (23), DeleteObjects (24; one request per call, not per key), AbortMultipartUpload (34) |
| `requests.other` | CreateBucket (2), DeleteBucket (3), HeadBucket (4), GetBucketLocation (5), GetBucketVersioning (6), PutBucketVersioning (7), PutBucketPolicy (8), GetBucketPolicy (9), DeleteBucketPolicy (13), PutObjectLockConfiguration (40), GetObjectLockConfiguration (41), PutBucketLifecycleConfiguration (50), GetBucketLifecycleConfiguration (51), DeleteBucketLifecycle (52), PutBucketNotificationConfiguration (53), GetBucketNotificationConfiguration (54), CreateTenantPrincipal (55; S1.14 task 3 pilot allocation), CreateDestinationGrant (56) and RevokeDestinationGrant (57) (WP-D2-05 task 2 pilot allocation, #1682) |

Success and retry rules [PROPOSED unless marked]:

| Meter family | Counted when | Not counted | Canonical counting point |
|---|---|---|---|
| `requests.*` | Once per external request (`RequestId`) at its terminal response with status 2xx, 3xx (including 304), or a 4xx produced after successful authentication other than 403 and 429 (OD-BIL-05) | 5xx; `SlowDown`/503 and other admission rejections; authentication failures; internal LB→storage re-dispatch, replica writes, repair and relay legs [ARCH] (ADMIN §7 L233) | nv-stx-lb, after CP-021 classifies the operation |
| `transfer.client_egress` | Application payload bytes the canonical sender wrote for response bodies, including measured bytes of a response aborted mid-stream | TLS/HTTP framing, retransmissions, hardware link bytes [ARCH basis] (MVP §16 L1129-L1131, telemetry byte bases); internal chunk fetches and cross-rack relay legs [ARCH] (ADMIN §7 L233) | nv-stx-lb for HTTPS relay; the storage worker (CP-015) for direct cuObject/RDMA transfers, or the designated completing receiver for a pull [ARCH] (MVP §16 L1129) |
| `transfer.client_ingress` | Decoded request payload bytes accepted for PUT/UploadPart bodies (excluding aws-chunked signature framing) | Bytes of requests rejected before payload acceptance | as for egress |
| `storage.*` | Committed lifecycle transitions only (§3.8) | Aborted transactions (they emit nothing) | nv-stx-storage kernel |
| `plugin.*` | Broker-accounted work of admitted invocations (SEAM-16 §3.25) | Worker self-reports (advisory) [ARCH] (ADMIN §7 L233) | extension broker in nv-stx-storage |

[PROPOSED] (OD-BIL-22) A client retry that arrives as a new external request (new `RequestId`) is a new
billable request, and its completed payload bytes are counted again, applying [ARCH basis] the telemetry rule
that completed retried transfer attempts consume payload traffic again (MVP §16 L1131). Internal retries and
re-dispatch are never counted again [ARCH] (ADMIN §7 L233). [ARCH] Do not double-count backend replicas,
retries, internal cross-rack traffic and client egress as the same billable unit (ADMIN §7 L233); whether
"retries" there also covers client retries is OD-BIL-22.

### 3.8 Lifecycle evidence captured by the kernel

[ARCH] Meter from authoritative durable lifecycle/outbox events (MVP §15 L1067); namespace-scoped mutations
are published into the namespace's private transactional outbox (MVP §14 L1005); scoped event/counter
emission stays in the kernel (MVP §16 L1085). SEAM-03 §3.9 already lists `metering.evidence` among the events
emitted in the publication transaction.

[PROPOSED] For every transition below, `kernel::resources` adds exactly one bounded `metering.evidence`
outbox event (≤ 2 KiB in practice, ≤ 16 KiB by the SEAM-03 limit) to the same CP-019 transaction that commits
the transition, in the same outbox partition as the object's lifecycle event. Inside the transaction the
kernel only copies values it already holds (lengths, owner, actor); it performs no lookup, aggregation,
pricing or call to CP-023. All metering processing runs later, outside the transaction [ARCH] (ADMIN §7 L239).
When metering is disabled for the deployment (§3.22.4), nothing is captured.

| Transition (SEAM-05) | `storage.logical_retained` δ | `storage.staged` δ | `storage.versions` δ | Charge to |
|---|---|---|---|---|
| Version published by PUT, COPY or CompleteMultipartUpload | `+L` (logical length) | Complete: `−S` (all staged bytes of the upload, selected or not) | `+1` | bucket owner at commit |
| Null-version overwrite in an unversioned or suspended bucket | `+L_new − L_old` | | `0` | bucket owner |
| Delete marker committed | `0` | | `+1` | bucket owner |
| Version permanently deleted (versioned delete, unversioned delete, lifecycle expiration) | `−L` | | `−1` | bucket owner |
| Part staged by UploadPart/UploadPartCopy (replacing a part number: `+P_new − P_old`) | | `+P` | | bucket owner |
| Upload aborted or expired | | `−S` | | bucket owner |
| Bucket ownership transfer | `AttributionTransfer` (§3.21) | | | old → new owner |
| Restore promotion (SEAM-24) | `MeteringBoundary` kind `Restored` (levels per OD-BIL-24) | | | owners after restore |
| Quota reconciliation correction (SEAM-21 §3.9.2) | `ReconcileDelta` (drift) | `ReconcileDelta` (drift) | - | bucket owner |

[PROPOSED] Each transition row gets a stable u32 code, never 0, append-only, starting VersionPublished = 1,
NullVersionOverwrite = 2, then the remaining rows in table order (owner ruling, nv-stx3, review of #983). The
kernel produces 1 and 2 today (`kernel::resources::metering::LifecycleTransition`); `nv_stx_billing::evidence`
refuses transition 0, and the golden sample `lifecycle-delete-anonymous` carries 4 (version permanently deleted).

Payload (`schemas/records/bil/metering-evidence.v1.proto`) [PROPOSED]:

```protobuf
message MeteringEvidence {
  uint32 schema_version = 1;                 // 1
  oneof body {
    LifecycleDelta lifecycle = 2;
    CounterCheckpoint counter = 3;           // §3.9
    AttributionTransfer transfer = 4;        // §3.21
    MeteringBoundary boundary = 5;           // enable/disable, namespace closed, restore promotion
    ReconcileDelta reconcile = 6;            // SEAM-21 quota reconciliation correction (§3.13)
  }
}
message LifecycleDelta {
  bytes bucket_id = 1;                       // 16 bytes
  bytes owner_principal = 2;                 // bucket owner read in the same transaction
  bytes actor_principal = 3;                 // authenticated actor; empty = anonymous
  uint32 transition = 4;                     // enum LifecycleTransition (table above)
  repeated LevelDelta deltas = 5;            // ≤ 4 entries
  int64 effective_ms = 6;                    // trusted authority time at transaction begin (SEAM-06)
  uint32 time_quality = 7;                   // SEAM-06 TimeQuality
  bytes commit_ref = 8;                      // CommitId or UploadId (opaque; for audit cross-reference only)
}
message LevelDelta { uint32 meter_ordinal = 1; sint64 delta = 2; }   // bytes or version count
message MeteringBoundary {
  uint32 kind = 1;                           // 1 Enabled, 2 Disabled, 3 NamespaceClosed, 4 Restored
  int64 effective_ms = 2;                    // trusted authority time (SEAM-06)
  uint32 time_quality = 3;                   // SEAM-06 TimeQuality
  uint64 config_generation = 4;              // Enabled/Disabled: the configuration generation now effective (§3.22.4)
  bytes restore_id = 5;                      // Restored only: SEAM-24 RestoreId (0x0083), 16 bytes
  repeated BucketLevels levels = 6;          // Restored only: restored per-bucket levels; empty under OD-BIL-24 (b)
}
message BucketLevels { bytes bucket_id = 1; bytes owner_principal = 2; repeated LevelDelta levels = 3; }
message ReconcileDelta {
  bytes bucket_id = 1; bytes owner_principal = 2;
  bytes reconciliation_id = 3;               // SEAM-21 QuotaReconciliationId (0x00B2), 16 bytes
  uint64 reconciliation_generation = 4;      // SEAM-21 UsageReconciliation generation
  int64 effective_ms = 5;                    // trusted time of the reconciliation snapshot T (SEAM-21 §3.9.2)
  uint32 time_quality = 6;
  repeated LevelDelta drift = 7;             // per byte storage meter, mapped from ADM dimensions by §3.13
}
```

[PROPOSED] `MeteringBoundary` and `ReconcileDelta` are appended by the transaction that causes them: the
metering enable/disable step (§3.22.4), the namespace close, the SEAM-24 final promotion transaction (SEAM-24
§3.15.1) and the SEAM-21 reconciliation correction transaction (SEAM-21 §3.9.2-§3.9.3), where ADM supplies the
drift per dimension and the kernel maps it to meter ordinals with the §3.13 table (`object_count` drift is never
mapped). Both use partition 0 (§3.10).

[PROPOSED] The payload carries no object key, version ID, user metadata, tags, ACLs or content (INV-BIL-29).
`commit_ref` is an opaque internal identity that lets an auditor with namespace authority cross-reference the
namespace's own audit stream; it never appears in exports (§3.20).

### 3.9 Counter checkpoints sealed by producers

[ARCH] Meter from reconciled acknowledged counters with stable IDs, explicit units/attribution and sequence
watermarks (MVP §15 L1067), with source epochs/sequences (ADMIN §7 L233). [ARCH basis] The telemetry counter
rules, which this seam applies to billing counters [PROPOSED]: publish cumulative counters with producer ID,
boot/epoch, sequence and interval bounds; a restart, reset, duplicate, missing interval or out-of-order sample
cannot create a negative rate, false spike or false zero (MVP §16 L1133); do not poll TiKV or send a message
for each I/O (MVP §16 L1163, stated for the 30 Hz fast view).

```rust
// crates/nv-stx-billing/src/producer.rs   [PROPOSED]
pub use nv_stx_telemetry::{ProducerId, ProducerKind, ProducerEpoch};  // SEAM-18 §3.18: ProducerId is a random SEAM-02
        // TypedId (0x00A0 `tp`) minted through the kernel when the producer (node_id, kind, index) is first recorded;
        // ProducerEpoch { boot_seq: u32 (per-producer-process counter persisted on the node, SEAM-18 §3.18),
        //                 boot_nonce: u32 (random) } (OD-TEL-11)

/// Billing wire form of a SEAM-18 ProducerEpoch: (boot_seq << 32) | boot_nonce, so epochs order by boot_seq and
/// SEAM-03's `boot_epoch: u64` (§3.16 there) stays unchanged.
pub fn pack_epoch(e: ProducerEpoch) -> u64 { (u64::from(e.boot_seq) << 32) | u64::from(e.boot_nonce) }

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct SeriesKey {
    pub namespace: NamespaceId,
    pub bucket: Option<BucketId>,
    pub principal: PrincipalRef,               // actor or binding principal (§3.7)
    pub binding: Option<(BindingId, u64)>,     // plugin meters: binding and binding generation
    pub meter: MeterOrdinal,
}

/// Bounded per-process counter table. `add` is the only hot-path call: per-core sharded u64 cells,
/// no allocation and no lock for an existing series.
pub struct MeterCounterSet { /* … */ }

impl MeterCounterSet {
    pub fn new(limits: CounterLimits) -> Self;
    pub fn add(&self, key: &SeriesKey, amount: u64) -> Result<(), ReserveFull>;     // §3.22
    /// Cut at an aligned boundary; returns at most one sealed checkpoint per namespace with activity.
    pub fn seal(&mut self, boundary: CheckpointBoundary) -> Vec<SealedCheckpoint>;
    /// Called only after the append committed; releases the sealed bytes and advances the base.
    pub fn acknowledge(&mut self, namespace: NamespaceId, seq: u64);
    pub fn state(&self, namespace: NamespaceId) -> ProducerMeteringState;           // §3.22.2
}

pub struct SealedCheckpoint { pub namespace: NamespaceId, pub seq: u64, pub bytes: Vec<u8> /* immutable */ }
```

Producer identity [PROPOSED]: this seam defines no producer identity or epoch of its own. TEL owns counting and
producer rules, including `ProducerId`, `ProducerKind` and `ProducerEpoch` (SEAM-18 §3.18, OD-TEL-11), and
`ProducerId` is registered as SEAM-02 ID kind `0x00A0` `tp`. The first draft's `ProducerId { node, service, slot }`
and `ProducerService` are removed. Each billing producer maps to one SEAM-18 kind:

| Billing producer (first-draft `ProducerService`) | SEAM-18 `ProducerKind` | `index` | Meters it counts |
|---|---|---|---|
| nv-stx-lb request and HTTPS relay-byte counters (`Lb`) | `LbRelay` (1) | the LB process's SEAM-18 index on its node | `requests.*`; `transfer.client_*` for HTTPS relay |
| nv-stx-storage direct cuObject/RDMA transfer counters, CP-015 (`Storage`) | `StorageWorker` (2) | the storage worker's SEAM-18 index on its node | `transfer.client_*` for direct transfers |
| Extension broker plugin-work counters in nv-stx-storage (`ExtensionBroker`) | `ExtensionHost` (6) | the extension host's SEAM-18 index on its node | `plugin.*` |
| Any other kind (`NvidiaAdapter`, `NicPort`, `IngressRole`, `VendorSource`) | - | - | None: the broker rejects the checkpoint (`BIL_EVIDENCE_REJECTED`), applying [ARCH] vendor exports are not billing acknowledgments and hardware link bytes are a separate byte base (NVI §3 L132; MVP §16 L1129) |

SEAM-18 never derives `ProducerId` from inventory: the management authority mints it once, when it first records
the producer `(node_id, ProducerKind, index)`, and stores the mapping in the telemetry assignment records (SEAM-03
`0x11`; SEAM-18 §3.18). A producer therefore keeps the same ID across process restarts and takes it from its
installed assignment; restarts are told apart by the SEAM-18 `ProducerEpoch`, carried as `boot_epoch` (§3.11).

```protobuf
message CounterCheckpoint {
  bytes producer_id = 1;                     // 16 bytes, SEAM-18 ProducerId from the installed assignment
  uint32 producer_kind = 2;                  // SEAM-18 ProducerKind: LbRelay, StorageWorker or ExtensionHost only
  uint32 producer_index = 3;                 // SEAM-18 index (u16); the broker resolves producer_id in the SEAM-18
                                             // assignment records and rejects it unless it maps to (authenticated
                                             // peer's NodeId, producer_kind, producer_index) (INV-BIL-30)
  fixed64 boot_epoch = 4;                    // SEAM-18 ProducerEpoch packed as (boot_seq << 32) | boot_nonce
                                             // (SEAM-18 §3.18, OD-TEL-11); never 0
  uint64 seq = 5;                            // per (producer, boot_epoch, namespace), starts at 1, +1 per checkpoint
  int64 interval_start_ms = 6;               // aligned to CHECKPOINT_PERIOD_MS when time is qualified
  int64 interval_end_ms = 7;
  uint64 monotonic_elapsed_ms = 8;
  uint32 time_quality = 9;                   // SEAM-06
  bool final = 10;                           // graceful end of this epoch for this namespace
  uint32 part = 11; uint32 parts = 12;       // ≤ 160 series per event (≤ 95 B each encoded, so ≤ 16 KiB);
                                             // ≤ 52 parts (8,192 series / 160); parts share seq, one txn
  uint64 topology_generation = 13;
  repeated SeriesDelta series = 14;
}
message SeriesDelta {
  bytes bucket_id = 1; bytes principal_id = 2; uint32 principal_kind = 3;   // principal | anonymous
  bytes binding_id = 4; uint64 binding_generation = 5;
  uint32 meter_ordinal = 6;
  uint64 delta = 7;                          // since the previous acknowledged checkpoint of this epoch
  uint64 cumulative = 8;                     // since epoch start; cross-check: Σ delta == cumulative
}
```

Producer rules [PROPOSED]:

1. A checkpoint is cut at every `CHECKPOINT_PERIOD_MS` boundary (default 60 s) of trusted time, and at every
   ledger-interval boundary, so one checkpoint never straddles a ledger interval. If time is not qualified
   the cut uses monotonic time and carries `time_quality = unqualified`.
2. A sealed checkpoint is immutable. Until its append is acknowledged (the CP-019 commit returned), the
   producer retries the identical bytes; new increments go into `seq + 1`. At most
   `MAX_UNACKED_CHECKPOINTS` (16) per namespace may be outstanding.
3. On graceful shutdown or drain the producer seals `final = true` for every namespace with activity.
4. A crash loses only unacknowledged deltas of that epoch; intake records the loss as a gap (§3.11). Nothing
   is estimated. The restarted process uses the next SEAM-18 `ProducerEpoch` (higher `boot_seq`, new
   `boot_nonce`), the same epoch the producer publishes to telemetry, so billing gaps and the telemetry
   `reset_seen` rules refer to one restart identity (SEAM-18 §3.18, OD-TEL-11).

### 3.10 Evidence delivery and the metering consumer

| Rule | Tag |
|---|---|
| All evidence travels through the namespace's private outbox as class `metering.evidence`; lifecycle evidence uses the object's partition, counter checkpoints, attribution transfers, boundaries and reconcile deltas use partition 0 | [PROPOSED]; outbox semantics [ARCH] (MVP §14 L1005), partitions SEAM-03 §3.12 |
| nv-stx-storage producers (kernel, extension broker, CP-015 counters) append through the in-process CP-019 broker | [PROPOSED] |
| nv-stx-lb appends through one write-only operation `AppendMeterCheckpoint` added to the CP-019 LB adapter; the adapter accepts it only for namespaces the LB member's admitted identity is assigned to (ServiceAssignment) and only when the checkpoint's `producer_id` maps, in the SEAM-18 assignment records (SEAM-03 `0x11`; SEAM-18 §3.18), to the authenticated peer's `NodeId` with kind `LbRelay` and the checkpoint's `producer_index`, so the producer is on the peer's own node (SEAM-03 §3.16 checks the node); it returns `Committed { commit_order }` or `Duplicate` and exposes no read | [PROPOSED] (OD-BIL-02, SEAM-03 OD-MD-22); keeps [ARCH] "no raw database/PD credential or arbitrary query interface" for nv-stx-lb (MVP §12 L880) |
| CP-023 registers per namespace one mandatory outbox consumer `cp023.metering` with `class_filter = ["metering.evidence"]`; the broker returns only events of that class plus the frontier reached, so the consumer never receives object events that may carry keys | [PROPOSED] (OD-BIL-11); mandatory consumer [PROPOSED] in SEAM-03 §3.12 and SEAM-16 §3.18.4 |
| The consumer is fenced: only the CP-023 instance holding the current `consumer_fence` can ack | [PROPOSED] using SEAM-03 `OutboxConsumer.consumer_fence` |

[PROPOSED] Proposed addition to SEAM-03's closed `LbAdapterRequest` set, recorded there as OD-MD-22:
`AppendMeterCheckpoint { namespace, producer_id: ProducerId, producer_kind: u8 /* SEAM-18 ProducerKind code; must be 1 = LbRelay */, producer_index: u16, boot_epoch /* packed ProducerEpoch, §3.9 */, seq, parts }` (idempotent on `(producer_id, boot_epoch, seq)`, carried as SEAM-08 C2 method 7) (≤ 52 parts of ≤ 16 KiB
inside the 1 MiB / 256-key transaction bound). Each part is one encoded `MeteringEvidence` carrying a
`CounterCheckpoint` (§3.9); the operation appends all parts in one transaction and answers with SEAM-03's
`AppendMeterCheckpointResult` (`Committed { commit_order }` or `Duplicate { commit_order }`). SEAM-03 §3.16
owns the Rust and wire definitions, in `schemas/rpc/md-lb-adapter.v1.proto` (envelope SEAM-08); this seam
does not re-declare them. SEAM-03 carries `producer_kind` as a plain `u8` so that `nv-stx-metadata` needs no
`nv-stx-telemetry` edge (SEAM-03 §3.2). nv-stx-lb fills it with `ProducerKind::LbRelay as u8` from the §3.9
re-export. The design choice itself stays OD-BIL-02 here.

```mermaid
sequenceDiagram
  participant C as S3 client
  participant L as nv-stx-lb
  participant K as storage kernel
  participant B as CP-019 broker
  participant T as TiKV/PD
  participant X as CP-023 intake
  C->>L: PUT (authenticated)
  L->>K: forwarded operation (SEAM-08)
  K->>B: publication txn: head, version, object.committed,<br/>metering.evidence{+L, owner, actor, effective_ms}, usage counters
  B->>T: commit
  K-->>L: committed
  L-->>C: 200 OK
  Note over L: requests.write += 1, transfer.client_ingress += L (in memory)
  L->>B: AppendMeterCheckpoint(seq n) at the 60 s cut
  B->>T: namespace txn: metering.evidence (partition 0)
  B-->>L: Committed → acknowledge(seq n)
  X->>B: read_outbox(cp023.metering, class filter)
  B-->>X: metering events + frontier
  X->>B: admin txn: IntakeCursor + UsageBatch + IntervalUsage updates
  X->>B: ack_outbox(frontier, fence)
```

The admin transaction and the namespace ack are two transactions in two scopes, because a transaction carries
exactly one scope (SEAM-03 §3.3, tagged there [ARCH] from MVP §6 L387 "reject cross-namespace customer
transactions"). Exactly-once application therefore rests on the
administrative-domain `IntakeCursor` (§3.11), not on the outbox ack.

### 3.11 Intake, deduplication and gap recording

[ARCH] Deduplicate retries/events by durable IDs, record gaps, reconcile cumulative quantities and expose
provisional versus closed intervals (ADMIN §7 L233). [ARCH] Delivery is at least once; consumers use stable
scoped IDs and idempotent application (MVP §14 L1005).

Deduplication keys [PROPOSED]:

| Evidence | Source | Durable position | Cursor record (`IntakeCursor`, §3.24) |
|---|---|---|---|
| Lifecycle, transfer, boundary, reconcile | `(namespace, partition)` | `commit_order` (gap-free per partition, SEAM-03 §3.12) | `cursor_kind = 1`, key `partition:u16` → `last_applied_order` |
| Counter checkpoint | `(namespace, producer, boot_epoch)` | `seq` (and `part` within it) | `cursor_kind = 2`, key `producer ‖ boot_epoch` (packed SEAM-18 `ProducerEpoch`, big-endian, so a producer's epochs sort by `boot_seq`) → `last_applied_seq`, `last_interval_end_ms`, `cumulative[]`, `final` |

Intake loop (CP-023, one fenced worker per namespace) [PROPOSED]:

```text
loop:
  batch = read_outbox(ns, "cp023.metering", from = acked frontier, limit ≤ 1,000 events or 4 MiB)
  plan  = pure nv_stx_billing::ledger::plan_batch(batch, cursors, level_state, interval_states)
            - lifecycle event: the class-filtered batch is complete for (from, frontier] of each partition
              (other classes are skipped by the broker, so metering events are not consecutive in commit_order);
              apply iff cursor.last_applied_order < commit_order ≤ frontier[partition]; ≤ cursor → duplicate
              (skip); the cursor then advances to frontier[partition]; a frontier that moves backwards or an
              event above the frontier raises BIL_EVIDENCE_SEQUENCE and stops the cursor
            - checkpoint: apply iff seq == last_applied_seq + 1 and all parts present;
              seq ≤ last → duplicate; seq > last + 1 → hold until predecessor or epoch end
            - new epoch (higher boot_seq, SEAM-18 §3.18) for a producer whose previous epoch lacks `final` → GapRecord
              { source, from = previous last_interval_end_ms, to = new interval_start_ms, reason = producer-restart }
            - boot_seq equal to or lower than the producer's latest epoch with a different boot_nonce (lost
              producer state, SEAM-18 OD-TEL-11) → GapRecord { reason = producer-restart, reset_seen = true }
            - reconcile body (ReconcileDelta) → no level change; append a Reconciliation document (BillingDocument
              kind 4) proposing UsageCorrection rows from its drift (§3.13)
            - boundary kind Restored → storage levels per OD-BIL-24
            - Σ delta ≠ cumulative − cumulative_at_epoch_start → GapRecord { reason = cumulative-mismatch }
              and apply only the cumulative difference (never a negative quantity)
            - unknown schema_version or meter ordinal → stop this cursor, alarm (never skip, §5)
  admin txn (tenant scope): put_if_revision(IntakeCursor), put UsageBatch (append-only, key includes to_position),
                            update IntervalUsage rows (partial integral and level delta per open interval),
                            put GapRecords, put UsageCorrections for closed intervals (§3.12.3)
  ack_outbox(ns, frontier, fence)                         // separate namespace txn; safe to repeat
```

A replay after a crash between the admin commit and the ack re-reads the same events; the cursor shows them
applied, so they are skipped and the ack is repeated. [PROPOSED] `UsageBatch` rows (the provenance log:
source, position range, per-row deltas and their digest) are append-only and keyed by
`(namespace, cursor_kind, cursor_key, to_position)`, so a duplicate batch write collides with the existing key
and is rejected before it can double count (INV-BIL-03).

Gaps [PROPOSED]:

| Gap reason | Detected when | Effect |
|---|---|---|
| `producer-restart` | New SEAM-18 epoch (higher `boot_seq`) while the previous epoch has no `final`; or an equal or lower `boot_seq` with a different `boot_nonce`, recorded with `reset_seen` (SEAM-18 §3.18, OD-TEL-11) | Affected intervals become `ClosedWithGaps` when closed |
| `producer-silent` | A producer assigned to the namespace sent nothing covering an interval by `MAX_CLOSE_DELAY_MS` | As above |
| `cumulative-mismatch` | Cross-check of §3.9 fails | As above, plus integrity alarm |
| `feed-reset` | The broker returns `MD_FEED_GAP` for the mandatory consumer (only after misconfiguration or restore) | All intervals overlapping the lost range; reconciliation required (§3.13) |
| `metering-disabled` | Metering was disabled then re-enabled (§3.22.4) | Explicit "not metered" range; never billed as zero usage |
| `restore-rebaseline` | A `Restored` boundary without levels (OD-BIL-24 (b)) | Storage meters of the namespace from promotion until the §3.13 rebaseline; never billed as zero usage |

[ARCH] Missing source intervals remain visible and prevent unqualified finalization (ADMIN §7 L237).
[PROPOSED] A gap is never filled, interpolated or zeroed by intake; only an authorized `Estimate` adjustment
(§3.18) can price it.

### 3.12 Usage ledger, intervals and closure

#### 3.12.1 Interval assignment and storage integration

[PROPOSED] Every quantity is assigned to the ledger interval `I = [t0, t1)` with
`t0 = floor(t / LEDGER_INTERVAL_MS) × LEDGER_INTERVAL_MS` (UTC epoch milliseconds; default 1 h, OD-BIL-03):
lifecycle evidence by `effective_ms`, a counter checkpoint by `interval_start_ms` (checkpoints never straddle
intervals, §3.9).

For a level meter `m` and attribution key `a` [PROPOSED]:

```text
Q(m, a, I)       = L_open(m, a, I) × (t1 − t0)  +  Σ over lifecycle deltas e in I:  δ_e × (t1 − t_e)
L_close(m, a, I) = L_open(m, a, I) + Σ δ_e
L_open(m, a, next(I)) = L_close(m, a, I)
```

All terms are exact integers (bytes or version counts × milliseconds, i128). Because every delta contributes
independently, the result does not depend on the arrival order of events from different partitions. Intake
adds `δ_e × (t1 − t_e)` and `δ_e` to the interval's row as events arrive; the closer adds
`L_open × (t1 − t0)` when it closes the interval. This is the "defined time-integrated quantity" of [ARCH]
ADMIN §7 L233. A level that would become negative is a reconciliation discrepancy (§3.13), never a negative
charge.

Worked example: 100 GiB retained for the whole hour 2026-10-01T00:00Z: `Q = 107,374,182,400 × 3,600,000 =
386,547,056,640,000,000` byte-ms, displayed as 0.136986301 GiB-month (scale 9, half-even, informational).

#### 3.12.2 Interval states and closure

```mermaid
stateDiagram-v2
  [*] --> Open: first evidence or interval start
  Open --> Closing: now ≥ t1 + CLOSING_GRACE_MS
  Closing --> Closed: all closure conditions hold
  Closing --> ClosedWithGaps: gap recorded or MAX_CLOSE_DELAY_MS reached
  Closed --> [*]
  ClosedWithGaps --> [*]
  note right of Closing: late evidence after close becomes a UsageCorrection (3.12.3)
```

An interval of a namespace closes [PROPOSED] when all of the following hold:

1. **Lifecycle completeness**: CP-023 took a recovery barrier (SEAM-03 `recovery_barrier`) at a protected
   timestamp whose trusted time is ≥ `t1 + CLOSING_GRACE_MS`, and the intake cursor has applied every
   partition up to that barrier. `CLOSING_GRACE_MS` (default 300 s) exceeds the short-transaction lifetime
   (≤ 30 s, SEAM-03 §3.7) plus the trusted-time uncertainty bound (SEAM-06 `max_uncertainty_ms`), so no
   evidence stamped inside `I` can commit after the barrier.
2. **Counter completeness**: for every producer epoch that appended to the namespace in or before `I`, either
   a checkpoint with `interval_end_ms ≥ t1` or a `final` checkpoint has been applied, or a gap has been
   recorded.
3. **Reconciliation**: the closing levels of `storage.logical_retained` and `storage.staged` match the mapped
   ADM committed-use counters at the barrier (§3.13), or the discrepancy is recorded.
4. **Time**: every boundary decision used qualified trusted time (SEAM-06), or the interval carries
   `time_unqualified` and stays `Closing` until time is qualified; under the SEAM-06 development test clock
   the interval closes with `development_clock = true`.

If conditions 1 and 4 hold but 2 does not by `t1 + MAX_CLOSE_DELAY_MS` (default 24 h), the closer records
`producer-silent` gaps and closes the interval as `ClosedWithGaps`. Closing is per namespace; a tenant's
billing period is fully closed when every interval of every namespace of the tenant in the period is
closed.

#### 3.12.3 Late evidence and usage corrections

[ARCH] Late usage produces a linked correction or later-period adjustment; finalized invoices, usage evidence
and credits are append-only and correcting them never overwrites the original (ADMIN §7 L237). [PROPOSED]
Evidence assigned to a closed interval `I_k` (possible after a producer outage beyond `MAX_CLOSE_DELAY_MS` or a
`feed-reset` replay) never edits the closed row. Intake appends one `UsageCorrection` that records
`(meter, attribution, t_e, δ, first_interval = I_k, through_interval = I_{n−1})`; its per-interval quantities
are derived deterministically (`δ × (t1_k − t_e)` for `I_k`, `δ × LEDGER_INTERVAL_MS` for each later closed
interval), and the open interval `I_n` takes `δ` into its opening level. The correction is consumed by the next
rating according to the meter's `CorrectionPolicy` (§3.18).

### 3.13 Reconciliation with ADM counters

[ARCH] Reconcile cumulative quantities (ADMIN §7 L233); system billing administrators initiate reconciliation
and never PATCH raw usage totals (ADMIN §7 L228). [ARCH] Quota and usage records are namespace-scoped
reservations, tenant allocation grants, committed use and reconciliation generations (MVP §6 L481; L458); their
semantics are ADM's (SEAM-21 §3.9) and their bytes MD's (SEAM-03 §3.13).

| Step | Rule | Tag |
|---|---|---|
| Dimension mapping | `storage.logical_retained` ↔ Σ committed(`0x0001` `logical_live_bytes`) + Σ committed(`0x0002` `logical_retained_bytes`) of the bucket; `storage.staged` ↔ Σ committed(`0x0003` `logical_staged_bytes`); Σ committed is over the bucket's escrow shards (SEAM-21 §3.4, §3.9.1). `storage.versions` has no ADM counter and is excluded from ADM reconciliation (§3.6; OD-BIL-23) | [PROPOSED]; dimension semantics SEAM-21 |
| Baseline | When metering is enabled for a namespace, CP-023 takes a barrier `T`, reads the mapped ADM committed-use counters for each bucket at `T` as the opening levels `L_open` of `storage.logical_retained` and `storage.staged`, takes the opening level of `storage.versions` as `versions + delete_markers` from SEAM-03 `count_bucket_versions`, called with the snapshot lease of barrier `T` (counts only, no keys; OD-BIL-23 (a), SEAM-03 OD-MD-26), and starts the cursor at the barrier frontier | [PROPOSED] |
| Closing check | At each interval close the closer compares `L_close(m, bucket)` summed over owners, for `storage.logical_retained` and `storage.staged` only, with the mapped ADM committed-use value at the closing barrier | [PROPOSED] |
| Discrepancy | A mismatch writes a `Reconciliation` document with per-bucket differences; the interval closes as `ClosedWithGaps` (reason `reconciliation-discrepancy`) | [PROPOSED] |
| Resolution | `POST T/billing/reconciliations` (202) re-derives levels from the baseline and the provenance log and proposes `UsageCorrection` rows; a billing administrator accepts them, which appends the corrections and an audit event; no route writes a usage total | [ARCH] initiate, never PATCH (ADMIN §7 L228); [PROPOSED] mechanism |
| ADM reconciliation | A SEAM-21 quota reconciliation correction (SEAM-21 §3.9.2) emits one `ReconcileDelta` per bucket with non-zero drift in a mapped dimension (§3.8). Intake never applies it as a level change: it appends a `Reconciliation` document referencing the `QuotaReconciliationId` whose proposed `UsageCorrection` rows (`δ` = drift at `effective_ms`) take effect only when a billing administrator accepts them through `POST T/billing/reconciliations/{reconciliation_id}/accept` | [PROPOSED] (OD-BIL-18 (a)); [ARCH] never PATCH raw usage totals (ADMIN §7 L228) |
| Read path | CP-023 reads the ADM counters through the broker with `AuthorityKind::Admin` and purpose `MeteringReconcile`, limited to the usage-counter families of the namespace; under OD-BIL-23 (a) the same purpose also allows SEAM-03 `count_bucket_versions` (SEAM-03 §3.3, §3.7), which returns `BucketVersionCount` (per-bucket version and delete-marker counts at the lease's timestamp, a whole-bucket count or an error), never keys | [PROPOSED] (OD-BIL-11, OD-BIL-23; SEAM-03 OD-MD-26) |

The ADM counters and the metering evidence are written in the same publication transaction (SEAM-03 §3.9),
so a snapshot at a barrier is consistent with the evidence frontier at that barrier.

### 3.14 Billing accounts, contacts, plans, entitlements and assignment

[ARCH] Super administrators manage tenant billing accounts, plans/entitlements, effective-dated rate versions,
billing periods, invoice drafts, finalization, credits/adjustments and exports; tenant administrators inspect
their own account, plan, usage, statements and invoices and edit delegated billing contacts or references
(ADMIN §7 L222). [ARCH] Do not create a database, filesystem, daemon or deployment per billing account
(ADMIN §1 L17).

```rust
// providers/cp-023-admin/src/billing/model/pricing.rs   [PROPOSED]
pub struct BillingAccount {
    pub id: BillingAccountId,
    pub tenant: TenantId,                 // exactly one account per tenant in v1
    pub status: AccountStatus,            // Active | Closing | Closed (explicit actions only)
    pub currency: Currency,               // immutable once any invoice exists
    pub billing_cycle: BillingCycle,      // CalendarMonthUtc (only value in v1; append-only enum, OD-BIL-20)
    pub payment_terms_days: u16,          // due date = finalized_at + terms
    pub invoice_number_prefix: String,    // ≤ 16 chars [A-Z0-9-]
    pub delinquency_note: Option<String>, // informational; no automatic effect (§3.23)
}

pub struct BillingContact {               // tenant-admin writable fields only
    pub id: BillingContactId,
    pub role: ContactRole,                // Primary | Invoice | Technical
    pub name: String, pub email: String, pub phone: Option<String>,
    pub postal_address: Option<PostalAddress>,
    pub purchase_order_ref: Option<String>, pub tax_reference: Option<String>,
}

pub struct BillingPlan {                  // commercial plan; S/billing/plans
    pub id: BillingPlanId, pub name: String,
    pub state: PlanState,                 // Draft | Available | Retired
    pub rate_plan: RatePlanId,
    pub entitlement_templates: Vec<EntitlementTemplate>,
}

pub struct PlanAssignment {               // T/billing/plan-assignment (append-only history)
    pub id: PlanAssignmentId, pub tenant: TenantId, pub plan: BillingPlanId,
    pub effective_from_ms: i64,           // aligned to a ledger interval boundary; never inside a finalized period
    pub effective_until_ms: Option<i64>,
    pub reason: String, pub actor: PrincipalId,
    pub grant_reconciliation: GrantReconciliationProposal,   // returned, never applied by BIL
}

pub enum Entitlement {                    // T/billing/entitlements; commercial records only
    IncludedQuantity { meter: MeterId, per_period_base_units: u128 },
    PackageEntitlement { package: PackageId, terms_ref: String },   // private package entitlement metadata (COV §5 L140)
}
```

| Rule | Tag |
|---|---|
| Tenant administrators may read their own account, plan, assignment, usage, statements and invoices, and edit contacts and the reference fields of a contact (`purchase_order_ref`, `tax_reference`) | [ARCH] inspect own account/plan/usage/statements/invoices and assignments, edit delegated billing contacts or references (ADMIN §7 L222, L227; ADMIN §2 L81) |
| Tenant administrators may also read their own entitlements, credit notes and payment records, and create and delete contacts | [PROPOSED] |
| Tenant callers cannot edit metered totals, system prices, credits or payment state without an explicit granted billing action | [ARCH] (ADMIN §7 L222) |
| In the v1 default role set those actions are held only by system roles (`system.billing-admin`, `system.super-admin`); a narrower delegated billing role (ADMIN §2 L89) can be granted a subset by an administrator whose delegable authority covers it, never by self-grant | [PROPOSED] default; delegation rules [ARCH] (ADMIN §2 L89, L91) |
| Pricing and usage fields cannot be changed through ordinary tenant configuration (`T/config`, PCFG forms) | [ARCH] (MVP §15 L1065) |
| Server-owned fields (totals, metered usage, invoice state, payment status) are not in any writable schema; a body naming them is rejected (`BIL_FIELD_NOT_WRITABLE`) | [ARCH] no mass assignment (ADMIN §3 L98) |
| Entitlements are commercial records, distinct from resource authorization: assigning or changing a plan returns a `GrantReconciliationProposal` (the ADM limit changes an administrator may apply through `/limits`) and never allocates capacity or broadens plugin privileges by itself | [ARCH] (ADMIN §7 L235); [PROPOSED] proposal shape |
| A new plan assignment takes effect at its `effective_from_ms`; it never rewrites intervals of a finalized period | [ARCH] (ADMIN §7 L235) |

### 3.15 Rate plans and effective-dated versions

[ARCH] List/create/read/update drafts, activate effective-dated versions and retire future availability;
retain versions referenced by existing statements (ADMIN §7 L226). [ARCH] Require explicit effective dates for
repricing; do not rewrite historical charges by editing today's plan (ADMIN §7 L235).

```rust
// providers/cp-023-admin/src/billing/model/pricing.rs   [PROPOSED]
pub struct RatePlanVersion {
    pub id: RatePlanVersionId,
    pub rate_plan: RatePlanId,
    pub version: u32,                         // 1, 2, … per rate plan
    pub state: RateVersionState,              // Draft | Active | Retired
    pub currency: Currency,
    pub effective_from_ms: i64,               // set at activation; aligned to LEDGER_INTERVAL_MS
    pub effective_until_ms: Option<i64>,      // set by the next activation or by retire
    pub engine: RatingEngineVersion,          // "rating-v1"
    pub line_rounding: RoundingMode,          // default HalfEven
    pub components: Vec<PriceComponent>,      // sorted by meter id; at most one per meter
    pub recurring: Vec<RecurringFee>,
    pub digest: [u8; 32],                     // SHA-256 of the canonical encoding, set at activation
}
pub struct PriceComponent {
    pub meter: (MeterId, u32),                // pinned meter definition version
    pub pricing: Pricing,
}
pub enum Pricing {
    PerUnit(UnitPrice),
    Graduated(Vec<Tier>),                     // each tier prices only the quantity inside it
    Volume(Vec<Tier>),                        // the tier reached by the period total prices all of it
}
pub struct Tier { pub up_to_pricing_units: Option<u128> /* None = unbounded, last only */, pub price: UnitPrice }
pub struct RecurringFee { pub name: String, pub amount: Money }   // charged per billing period (§3.16)
```

```mermaid
stateDiagram-v2
  [*] --> Draft: POST versions
  Draft --> Draft: PATCH (If-Match)
  Draft --> Active: POST activate {effective_from}
  Active --> Retired: POST retire {effective_until} or next version activated
  Retired --> [*]
  note right of Active: immutable; kept while any invoice references it
```

Validation at activation [PROPOSED]: currency in the pinned table; every component references an `Active`
meter version with `billable = true`; tiers strictly ascending with only the last unbounded; unit price scale
≤ 12; `effective_from_ms` aligned and ≥ the end of the latest finalized period of every account assigned to the
rate plan and ≥ the next interval boundary after now (retroactive pricing inside an open period is OD-BIL-06);
no overlap with another active version of the same rate plan. A referenced version is never deleted
(`BIL_RATE_VERSION_REFERENCED`).

### 3.16 Deterministic rating engine

[ARCH] Rate outside the I/O completion path, use explicit currency/precision and pinned pricing versions
(MVP §15 L1067); deterministic rating against recorded plan versions (CPD §4 L163); recomputed draft totals
match the recorded units (ADMIN §8 L255).

#### 3.16.1 Interface

```rust
// providers/cp-023-admin/src/billing/model/rating/mod.rs   [PROPOSED]
pub use nv_stx_billing::RatingEngineVersion;             // identity: crates/nv-stx-billing/src/rating_id.rs
// #[derive(Clone, Copy, PartialEq, Eq, Debug)] pub struct RatingEngineVersion(pub &'static str);  // "rating-v1"

pub struct RatingInputs {
    pub engine: RatingEngineVersion,
    pub account: BillingAccountId,
    pub currency: Currency,
    pub period: BillingPeriod,                           // [start_ms, end_ms), aligned
    pub segments: Vec<PlanSegment>,                      // ascending, contiguous, cover the period
    pub usage: Vec<UsageRollup>,                         // closed rows only, sorted (meter, interval_start, attribution)
    pub corrections: Vec<UsageCorrectionInput>,          // linked corrections consumed by this draft
    pub entitlements: Vec<EntitlementInput>,
    pub adjustments: Vec<AdjustmentInput>,               // explicit money or quantity adjustments (§3.18)
}
pub struct PlanSegment { pub start_ms: i64, pub end_ms: i64, pub rate_version: RatePlanVersion, pub plan: BillingPlanId }

pub struct RatingResult {
    pub lines: Vec<InvoiceLine>,                         // deterministic order (§3.16.3)
    pub subtotal: Money, pub adjustments_total: Money, pub total: Money,
    pub input_digest: [u8; 32], pub output_digest: [u8; 32],   // filled by CP-023 (§3.2)
}

/// Pure: no clock, randomness, I/O, environment, locale, hash-map iteration or floating point.
pub fn rate(inputs: &RatingInputs) -> Result<RatingResult, BilError>;
pub fn canonical_inputs(inputs: &RatingInputs) -> Vec<u8>;      // DM-CBE/1 style canonical bytes (SEAM-02)
pub fn canonical_result(r: &RatingResult) -> Vec<u8>;
```

#### 3.16.2 Algorithm `rating-v1`

1. Validate: segments contiguous and aligned; all usage rows `Closed`/`ClosedWithGaps`; every gap overlapping
   the period is covered by an `Estimate` or `AcceptGap` adjustment, otherwise `BIL_UNRESOLVED_GAP`.
2. For each meter with a price component, walk segments in time order and intervals in time order inside a
   segment; sum the quantity `q_i` (usage plus corrections for that interval) across attribution keys.
3. Included quantities: the period allowance `A` (sum of applicable `IncludedQuantity` entitlements, in base
   units) is consumed in interval order; only the remainder is priced. Only intervals whose segment's version
   prices the meter consume the allowance; usage under a version without a price component for the meter
   consumes neither the allowance nor tier position.
4. Tiers: tier position is the cumulative priced quantity of the period, carried across segments; each interval
   quantity is priced at the tier price of the version in force for that interval. `Volume` pricing takes the
   tier index k of the period total under the last segment's version; each segment's quantity is then priced at
   its own version's tier-k price, one line per (meter, segment, tier), and a version with fewer than k tiers
   prices at its highest tier. When versions in one period price a meter in different tier modes, each segment
   is priced in its own version's mode; `Volume` takes k under the last segment's version that prices the meter
   `Volume`, and the tier position for `Graduated` segments is the cumulative priced quantity across all priced
   segments.
5. For each `(meter, segment, tier)` the engine forms the exact amount
   `Σ q × price.value / (base_units_per_pricing_unit × 10^price.scale)` as an `Exact` rational and applies the
   meter's `QuantityRounding` once to the summed quantity before pricing.
6. Each line amount is rounded **once** to currency minor units with the version's `line_rounding`. Totals are
   exact sums of rounded lines; nothing is re-rounded.
7. Recurring fees: a fee is charged in full for each period whose first segment's version lists it; plan
   changes inside a period change usage pricing at the boundary but not recurring fees until the next period
   (OD-BIL-14).
8. Adjustments are appended as their own lines (money adjustments as given; quantity adjustments priced by the
   version in force for their interval).
9. Every arithmetic step is checked; any overflow fails the whole run with `BIL_ARITHMETIC_OVERFLOW` and no
   partial invoice is stored.

#### 3.16.3 Determinism rules [PROPOSED]

| Rule | Why |
|---|---|
| Inputs are sorted into canonical order before rating; containers are `Vec` or `BTreeMap` only | Same bytes on every platform |
| Lines are ordered by `(kind, meter_id, segment_start, tier_index, adjustment_id)` | Stable output digest |
| No `f32`/`f64`, no `HashMap` iteration, no clock, no environment, no locale (CT-BIL-01) | Reproducibility |
| The engine version is part of the inputs and the digest; a behaviour change is a new engine version and old versions stay callable (§5) | Finalized invoices can be recomputed for audit |
| Golden fixtures under `schemas/records/bil/fixtures/rating/` run on x86_64 builders and on the aarch64 card (CT-BIL-12) | Cross-architecture identity [ARCH basis] (CONF §7 L316, formats identical across Arm64 and x86_64) |

Golden example (USD, `HalfEven`, October 2026 = 744 h):

| Line | Quantity | Price | Exact amount | Rounded |
|---|---|---|---|---|
| `storage.logical_retained` | 1 GiB for 744 h = 744/730 GiB-month | 0.023 per GiB-month | 0.023441095… | `0.02` |
| `requests.read` | 1,234,567 requests | 0.0004 per 1,000 | 0.4938268 | `0.49` |
| `transfer.client_egress` | 10 GiB, 1 GiB included | 0.09 per GiB | 0.81 | `0.81` |
| Total | | | | `1.32` |

### 3.17 Invoices: drafts, recalculation and finalization

[ARCH] Create/list/read/recalculate drafts using pinned usage/rate versions; finalize only under explicit
authority and a recorded usage watermark (ADMIN §7 L229). [ARCH] Persist a metering watermark and immutable
calculation inputs when finalizing (ADMIN §7 L237); immutable finalization (CPD §4 L163).

```mermaid
stateDiagram-v2
  [*] --> Draft: POST invoices {period}
  Draft --> Draft: recalculate (explicit, or new closed usage / corrections / adjustments)
  Draft --> Discarded: discard (drafts only)
  Draft --> Finalizing: POST finalize (mgmt:tenants.billing.invoices.finalize, Idempotency-Key, If-Match)
  Finalizing --> Draft: precondition failed (no state change persisted)
  Finalizing --> Finalized: one admin txn writes FinalizationRecord, invoice number, state
  Finalized --> [*]
  note right of Finalized: never rewritten; credit notes, payments and corrections are separate records
```

```rust
// providers/cp-023-admin/src/billing/model/invoice.rs   [PROPOSED]
pub struct Invoice {
    pub id: InvoiceId, pub tenant: TenantId, pub account: BillingAccountId,
    pub period: BillingPeriod, pub state: InvoiceState,      // Draft | Finalizing | Finalized | Discarded
    pub currency: Currency,
    pub lines: LinesRef,                                       // inline ≤ 256 lines, else InvoiceInputPage pages
    pub subtotal: Money, pub adjustments_total: Money, pub total: Money,
    pub draft_inputs_digest: [u8; 32],                         // inputs of the current draft calculation
    pub invoice_number: Option<String>,                        // "<prefix>-<yyyy>-<seq:06>", set at finalization
    pub finalization: Option<FinalizationRecord>,
    pub labels: InvoiceLabels,                                 // development_clock, development_interval (§9)
}
pub struct InvoiceLine {
    pub kind: LineKind,                       // Usage | Recurring | Correction | Adjustment | Estimate | TrueUp
    pub meter: Option<(MeterId, u32)>, pub segment: Option<(i64, i64)>, pub tier_index: Option<u16>,
    pub quantity_base_units: Option<i128>, pub pricing_units: Option<String>,  // exact decimal string
    pub unit_price: Option<UnitPrice>, pub amount: Money,
    pub refs: Vec<SourceRef>,                 // rate version, correction, adjustment, gap IDs
}
pub struct FinalizationRecord {
    pub watermark: MeteringWatermark,
    pub engine: RatingEngineVersion,
    pub rate_versions: Vec<(RatePlanVersionId, [u8; 32])>,
    pub meter_versions: Vec<(MeterId, u32)>,
    pub input_digest: [u8; 32], pub output_digest: [u8; 32],
    pub input_pages: u32,                     // InvoiceInputPage count holding the per-meter roll-ups and row digests
    pub finalized_at_ms: i64, pub time_quality: u8,
    pub actor: PrincipalId, pub operation: OperationId, pub audit_ref: AuditRef,
}
pub struct MeteringWatermark {
    pub period_end_ms: i64,
    pub namespaces: Vec<NamespaceWatermark>,  // sorted by namespace id
}
pub struct NamespaceWatermark {
    pub namespace: NamespaceId,
    pub partitions: Vec<(u16, u64)>,          // last applied commit_order per partition at the closing barrier
    pub producers: Vec<(ProducerId, u64 /* boot_epoch: packed SEAM-18 ProducerEpoch, §3.9 */, u64 /* last seq */, bool /* final */)>,
    pub intervals_digest: [u8; 32],           // digest of the IntervalStatus rows of the period
    pub gaps: Vec<GapRecordId>,               // each covered by an Estimate/AcceptGap adjustment
}
```

Finalization preconditions [ARCH where cited, otherwise PROPOSED]:

| # | Precondition | Error if not met | Tag |
|---|---|---|---|
| 1 | Caller holds `mgmt:tenants.billing.invoices.finalize` (SEAM-14 §3.9 grammar; held by `system.billing-admin` and `system.super-admin`) | `permission_denied` | [ARCH] explicit authority (ADMIN §7 L229); [PROPOSED] action ID and holders |
| 2 | `Idempotency-Key` present; `If-Match` equals the draft revision | `idempotency_conflict` / `revision_conflict` | [ARCH] (ADMIN §3 L100) |
| 3 | Every interval of every namespace of the tenant in the period is `Closed` or `ClosedWithGaps` | `BIL_INTERVAL_NOT_CLOSED` | [ARCH] missing intervals prevent unqualified finalization (ADMIN §7 L237); [PROPOSED] closure states (§3.12.2) |
| 4 | Every gap overlapping the period is covered by an `Estimate` or `AcceptGap` adjustment | `BIL_UNRESOLVED_GAP` | [ARCH] missing source intervals prevent unqualified finalization; estimates are explicit adjustments (ADMIN §7 L237); [PROPOSED] `AcceptGap` |
| 5 | Interval closures used qualified time; development-clock invoices are labelled and can be finalized only while development mode is enabled on every participating card | `BIL_TIME_UNQUALIFIED` | [PROPOSED] |
| 6 | Referenced rate versions are `Active` or `Retired` with recorded digests | `BIL_RATE_VERSION_INVALID` | [ARCH] pinned versions (MVP §15 L1067) |
| 7 | Inputs at commit equal the inputs that were rated (interval status revisions, correction/adjustment sets unchanged) | `BIL_INVOICE_STALE_INPUTS` (retry recalculates) | [PROPOSED] |

```mermaid
sequenceDiagram
  participant A as billing admin (nv-stxctl)
  participant H as nv-stx-agent router
  participant X as CP-023
  participant B as CP-019 broker
  A->>H: POST T/billing/invoices/{id}/finalize (If-Match, Idempotency-Key)
  H->>X: DispatchRequest (principal, target chain, deadline)
  X-->>H: 202 + operation_id
  X->>B: snapshot read: IntervalStatus, IntervalUsage, corrections, adjustments, rate versions
  Note over X: rate() off the I/O path; digests via identity crypto facade
  X->>B: admin txn: guard revisions, put FinalizationRecord + InvoiceInputPages,<br/>next invoice number, invoice.state = Finalized, audit bil.invoice.finalized
  B-->>X: Committed
  X-->>A: operation succeeded (GET /v1/operations/{id})
```

[PROPOSED] Invoice numbers come from one system-scope counter per prefix (`BillingSystem` kind 1) read and
incremented in the finalization transaction, so numbers are gap-free per prefix (OD-BIL-10). Payment state is
not part of the invoice record; it is derived from payment records (§3.19).

### 3.18 Adjustments, credit notes and estimates

[ARCH] Append reasoned, attributed corrections with references; preserve finalized invoice and original usage
history (ADMIN §7 L230). [ARCH] An authorized documented estimate can only be an explicit separately identified
adjustment (ADMIN §7 L237).

```rust
// providers/cp-023-admin/src/billing/model/documents.rs   [PROPOSED]
pub struct Adjustment {
    pub id: AdjustmentId, pub tenant: TenantId,
    pub kind: AdjustmentKind,      // Charge | Credit | Correction | Estimate | AcceptGap | TrueUp | Reversal
    pub target: AdjustmentTarget,  // DraftInvoice(InvoiceId) | NextPeriod
    pub value: AdjustmentValue,    // Money(Money) | Quantity { meter: (MeterId, u32), interval_start_ms: i64, base_units: i128 }
    pub reason_code: ReasonCode,   // registry in schemas/records/bil/documents.v1.proto
    pub reason_text: String,       // ≤ 1 KiB, no secrets
    pub refs: Vec<SourceRef>,      // gap, correction, reconciliation, invoice, reversed adjustment
    pub estimate_basis: Option<String>,   // required for Estimate: documented method and inputs
    pub actor: PrincipalId, pub created_at_ms: i64,
}
pub struct CreditNote {
    pub id: CreditNoteId, pub invoice: InvoiceId,          // a finalized invoice
    pub number: String,                                     // "<prefix>-CN-<yyyy>-<seq:06>"
    pub lines: Vec<CreditLine>,                             // reference invoice lines; amounts negative
    pub total: Money,                                       // |total| ≤ invoice total − previously credited
    pub reason_code: ReasonCode, pub actor: PrincipalId, pub issued_at_ms: i64,
}
```

| Rule | Tag |
|---|---|
| Adjustments and credit notes are append-only; an error is reversed by a new `Reversal` adjustment linked to the original | [ARCH] append-only histories (ADMIN §7 L237) |
| A `Correction` produced from a `UsageCorrection` follows the meter's `CorrectionPolicy`: an open draft is recalculated; after finalization the correction becomes a linked adjustment in the next period's draft, or the billing administrator issues a credit note | [ARCH] linked correction or later-period adjustment (ADMIN §7 L237); [PROPOSED] policy |
| An `Estimate` covers one or more gaps, states its basis and is shown as its own line; when late evidence for the gap arrives, a `TrueUp` adjustment linked to the estimate is created, never an edit | [ARCH] (ADMIN §7 L237); [PROPOSED] true-up |
| `AcceptGap` explicitly prices a gap at zero with a reason; it is visible on the invoice | [PROPOSED] |
| Credit-note totals never exceed the invoice total minus earlier credit notes (`BIL_CREDIT_EXCEEDS_INVOICE`) | [PROPOSED] |
| Creating adjustments or credit notes requires an explicit granted billing action (`mgmt:tenants.billing.adjustments.create`, `mgmt:tenants.billing.credit_notes.create`, §3.25); the default tenant roles do not hold it | [ARCH] tenant administrators cannot edit credits without an explicit granted billing action (ADMIN §7 L222); [PROPOSED] action names and defaults |

### 3.19 Payment-reference records

[ARCH] Record/reconcile authorized external payment references or manual status entries with source/audit; no
direct arbitrary paid/unpaid toggle on invoice totals (ADMIN §7 L231). [ARCH] Store no payment-card secrets in
nv-stx (ADMIN §7 L241).

```rust
pub struct PaymentRecord {
    pub id: PaymentRecordId, pub invoice: InvoiceId,
    pub kind: PaymentKind,               // ExternalReference | ManualEntry | Refund | Reversal
    pub amount: Money,                   // same currency as the invoice
    pub external_reference: Option<String>,   // ≤ 256 bytes, opaque
    pub source: PaymentSource,           // Manual { actor } | Integration { integration_id } (FF-013, reserved)
    pub received_at_ms: i64, pub recorded_at_ms: i64, pub actor: PrincipalId,
    pub reverses: Option<PaymentRecordId>,
}
pub enum PaymentStatus { Unpaid, PartiallyPaid, Paid, Overpaid }   // derived, never stored as writable state
```

| Rule | Tag |
|---|---|
| `amount_due = total − Σ credit notes − Σ payments + Σ refunds/reversals`; status is computed from it on read | [PROPOSED] implementing [ARCH] no toggle (ADMIN §7 L231) |
| `external_reference` is rejected (`BIL_PAYMENT_SECRET_REJECTED`) if it contains a 13-19 digit sequence that passes the Luhn check, a card-verification-like field name, or track-data markers | [PROPOSED] implementing [ARCH] (ADMIN §7 L241) |
| Payment records are append-only; a mistake is corrected by a `Reversal` record | [PROPOSED] implementing [ARCH] payment references recorded with source/audit and no direct toggle (ADMIN §7 L231) and the append-only billing histories rule (ADMIN §7 L237, which names invoices, usage evidence and credits) |

### 3.20 Exports and permitted fields

[ARCH] Bounded exports (ADMIN §7 L228); commercial terms do not authorize customer-content export; billing
contains only approved identity/contact and accounting information (ADMIN §7 L241); billing must not export
object names/content by default and bucket usage can be metered using approved aggregate counts (MKT §13
L669); define the permitted commercial/accounting fields and owner-authorized usage aggregates (CONF §5.6
L245) and do not disclose object contents, names or private query/index state to billing administrators (CONF
§5.6 L245); neither baseline nor advanced reports may expose another namespace's activity or reduction
characteristics (FUTURE-FEATURES FF-013 L134).

Export profiles [PROPOSED]: `usage.v1` (interval rows), `invoices.v1` (finalized invoices, lines, credit
notes), `payments.v1`, `ledger-provenance.v1` (system billing administrators only: batches, gaps,
corrections, watermarks). Output: JSON Lines (`application/x-ndjson`) or CSV, plus a manifest
(`export-manifest.v1.schema.json`: export ID, scope, profile and version, generated time and quality, row
count, SHA-256 per file, the watermark used).

Field registry v1 (`schemas/records/bil/export-fields.v1.toml`) [PROPOSED]. The registry is closed: a field not
listed below is not exportable in v1 (`BIL_EXPORT_FIELD_NOT_PERMITTED`).

| Field | Profiles | Visible to | Notes |
|---|---|---|---|
| `tenant_id`, `billing_account_id` | all | own tenant; system billing roles | opaque IDs |
| `invoice_id`, `invoice_number`, `credit_note_id`, `credit_note_number`, `line_kind`, `period_start`, `period_end`, `finalized_at` | `invoices.v1` | own tenant; system billing roles | opaque IDs and document metadata |
| `payment_record_id`, `invoice_id`, `payment_kind`, `received_at`, `recorded_at`, `reverses` | `payments.v1` | own tenant; system billing roles | |
| `usage_batch_key`, `gap_id`, `gap_reason`, `correction_id`, `reconciliation_id`, `watermark` (per-namespace partition and producer positions) | `ledger-provenance.v1` | system billing roles only | no tenant access |
| `namespace_id`, `bucket_id`, `principal_id` (or `anonymous`/`deleted`) | `usage.v1` | own tenant; system billing roles | opaque IDs; per-attribution rows only at the granularity requested |
| `tenant_name`, `bucket_name`, `principal_display_name` | `usage.v1`, `invoices.v1` | only with `include_aliases = true` and a caller allowed to read those names; excluded for confidential namespaces, whose names are never disclosed to billing administrators (CONF §5.6 L245) | default off (OD-BIL-13) |
| `meter_id`, `meter_version`, `interval_start`, `interval_state`, `quantity`, `base_unit` | `usage.v1` | as above | |
| `amount`, `currency`, `unit_price`, `rate_plan_version_id` | `invoices.v1` | as above | |
| `contact.role`, `contact.name`, `contact.email`, `contact.phone`, `contact.postal_address`, `contact.purchase_order_ref`, `contact.tax_reference` | `invoices.v1` | own tenant; system billing roles | the `BillingContact` fields of §3.14, nothing else |
| `payment.amount`, `payment.currency`, `payment.external_reference` | `payments.v1` | system billing roles; own tenant | reference passed the §3.19 screen |
| **Never exported** | - | - | object keys, version IDs, user metadata, tags, ACLs, content, index/query state, `commit_ref`, physical/encoded bytes, data-reduction ratios, other tenants' IDs |

| Rule | Tag |
|---|---|
| An export is an asynchronous operation (`202`) bound to the caller's scope; its content link is scoped, expires (default 24 h) and re-checks authority on download | [ARCH] long-running work returns an operation (ADMIN §3 L101); [PROPOSED] link |
| Bounds: ≤ 10,000,000 rows and ≤ 1 GiB per file, ≤ 64 files per export, ≤ 4 concurrent exports per deployment and ≤ 1 per tenant, ≤ 64 queued | [PROPOSED] |
| A push to an external destination (FF-013 integrations, reserved route) retries with backoff while the records stay in the ledger; an outage never discards records or affects S3 or key release | [ARCH] (MVP §15 L1067; ADMIN §7 L239) |
| For a confidential namespace (C-stages) the export contains only the owner-authorized aggregate level (namespace totals by default) | [ARCH] (CONF §5.6 L245); [PROPOSED] default |

### 3.21 Ownership transfer: the attribution boundary

[ARCH] Bucket ownership transfer and user-account reassignment reserve the target budget and reconcile
outstanding work before atomically changing attribution; never make data temporarily uncharged,
double-billed or cross namespace; update billing attribution at a recorded boundary while preserving
prior-period history (ADMIN §6 L218).

[PROPOSED] The kernel captures `AttributionTransfer` in the same transaction that commits the ownership change
(after ADM has reserved the target budget, SEAM-21):

```protobuf
message AttributionTransfer {
  bytes bucket_id = 1; bytes from_owner = 2; bytes to_owner = 3;
  int64 effective_ms = 4; uint32 time_quality = 5;
  repeated LevelDelta levels = 6;   // current level of the byte storage meters, read from the ADM escrow counters in
                                    // this txn with the §3.13 mapping: storage.logical_retained = 0x0001 + 0x0002,
                                    // storage.staged = 0x0003; storage.versions is absent (no ADM counter)
  bytes transfer_operation = 7;     // OperationId of the management action
}
```

[PROPOSED] Because ADM has no counter for `storage.versions` (§3.6), intake moves that meter's level of
`(bucket, from_owner)` from its own level state; the closer resolves it once every partition is applied up to
the transfer's commit (OD-BIL-23 (a)).

Intake applies it as `−level` for `(bucket, from_owner)` and `+level` for `(bucket, to_owner)` at
`effective_ms`, and appends an `AttributionBoundary` row (§3.24). By §3.12.1 the old owner is charged up to
`effective_ms` and the new owner from it: the sum over owners is unchanged, so the bucket is never uncharged or
double-billed. Counter meters attribute to actors (§3.7) and are unaffected. Prior intervals are not touched.

### 3.22 Reserve, spool and backpressure

[ARCH] Metering, rating and external exports run outside object completion callbacks and metadata commit
transactions, using bounded queues and durable outbox/spool capacity; define behaviour when that reserve
fills: stop additional billable admission under the declared policy rather than lose records silently, while
preserving management/recovery and eligible reads (ADMIN §7 L239). SEAM-03 §3.12 implements this for the
outbox: mandatory events are never dropped ([ARCH] there, from ADMIN §7 L239) and a full namespace outbox budget
yields `MD_OUTBOX_BACKPRESSURE` ([PROPOSED] code); this seam relies on that rule.

#### 3.22.1 Reserves

| Reserve | Holder | Bound (default) | When full | What continues |
|---|---|---|---|---|
| Namespace outbox budget with `cp023.metering` as a mandatory consumer | CP-019 (MD) | SEAM-03 budget | New billable mutations get `MD_OUTBOX_BACKPRESSURE`, mapped by ADM/ERR to S3 `SlowDown`/503 | Reads, management, recovery; capacity-reducing operations use the reserved headroom (OD-BIL-08) |
| Producer counter table | nv-stx-lb, nv-stx-storage, broker | 65,536 series per process, 8,192 per namespace | `add` on a new series returns `ReserveFull`; the producer forces a seal; if still full, requests that would create a new series in that namespace are rejected with `BIL_METER_RESERVE_FULL` (→ `SlowDown`) | Existing series keep counting |
| Unacknowledged checkpoints | each producer, per namespace | 16 sealed checkpoints or 15 min age | Producer state `StopBillable` for that namespace (§3.22.2) | Per `MeteringReservePolicy.reads` |
| CP-023 intake | CP-023 | pull-based; ≤ 1,000 events / 4 MiB per batch | Lag grows in the outbox (first row applies) | Everything else |
| Export spool | CP-023 | §3.20 bounds | `Overloaded` on create | Ledger, rating, invoices |

#### 3.22.2 Producer metering state

```mermaid
stateDiagram-v2
  [*] --> Normal
  Normal --> Lagging: unacked > 2 checkpoints
  Lagging --> Normal: acks resume
  Lagging --> StopBillable: unacked ≥ MAX_UNACKED_CHECKPOINTS or oldest ≥ MAX_UNACKED_AGE_MS
  StopBillable --> Normal: backlog acknowledged
```

`MeteringReservePolicy` (system billing settings, super-administrator only) [PROPOSED]:

```rust
pub struct MeteringReservePolicy {
    pub on_full: OnReserveFull,        // StopBillableAdmission (the only v1 value)
    pub reads: ReadsWhenStopped,       // ContinueEligibleReads (default) | StopAllBillable
}
```

With `ContinueEligibleReads`, a producer in `StopBillable` rejects new billable writes for that namespace and
keeps serving reads, whose counts accumulate in its in-memory cumulative counters. If that producer then
crashes, the unacknowledged counts are lost and recorded as a `producer-restart` gap: an explicit, visible
loss, not a silent one. `StopAllBillable` also rejects billable reads. Management, recovery and
`/v1/recovery` never pass through these checks [ARCH] (ADMIN §7 L239).

#### 3.22.3 External outages

[ARCH] A slow or unavailable external payment/billing service must not become a synchronous S3 or key-release
dependency (ADMIN §7 L239; MVP §15 L1067). [PROPOSED] No code on the S3, KMS or verifier paths calls CP-023 or an
external billing system; CP-023 unavailability affects only billing routes and, after the reserves fill,
billable admission as above.

#### 3.22.4 Enabling and disabling metering

[PROPOSED] `metering_enabled` (default `false` until CP-023 is installed and a super administrator sets it
through `S/billing/settings`) is stored in `BillingSystem` kind 2 and reaches nv-stx-lb and nv-stx-storage as
an ordinary configuration generation through the desired-configuration path (SEAM-19). Enabling writes a
`MeteringBoundary::Enabled` event per namespace once every storage and LB member reports the new configuration
generation effective (`config_generation`, §3.8); CP-023 then baselines levels (§3.13). Disabling writes `MeteringBoundary::Disabled` and
deregisters the mandatory consumer after it has applied everything; the disabled range is a
`metering-disabled` gap. This [PROPOSED] switch is how early raw storage runs before billing exists, which [ARCH]
allows: early raw storage need not wait for billing (MVP §21 L1566; PDE §7 L151).

### 3.23 Account lifecycle, suspension, tenant deletion and retention

```mermaid
stateDiagram-v2
  [*] --> Active: POST T/billing/account
  Active --> Closing: POST account/close (tenant deletion or end of contract)
  Closing --> Active: POST account/reopen (before final invoice is finalized)
  Closing --> Closed: final invoice finalized and every document settled or written off by adjustment
  Closed --> [*]
```

| Rule | Tag |
|---|---|
| Billing suspension is an explicit authorized tenant policy transition with visible effect, using the tenant lifecycle action of MGT/ADM with reason `billing`; BIL never suspends a tenant by itself and a `delinquency_note` has no automatic effect | [ARCH] (ADMIN §7 L239); [PROPOSED] mechanism |
| Suspension never deletes retained data, never revokes decryption keys merely for license expiry and never bypasses Object Lock | [ARCH] (ADMIN §7 L239; MKT §13 L669); SEAM-06 INV-LK-46, SEAM-15 INV-KEY-23 |
| Administrative deletion of a tenant first moves its account to `Closing`; the tenant can be deleted only when the account is `Closed`; billing and audit records are retained for `billing.record_retention_days` (default 2,557 days, OD-BIL-07) without customer payloads | [ARCH] resolve retained billing/audit obligations without retaining unnecessary customer payloads or silently discarding history; histories under configured retention (ADMIN §7 L237); [PROPOSED] closed-account precondition and default |
| After the retention period, contact personal data is redacted while amounts and IDs stay for the ledger's own retention | [PROPOSED] (OD-BIL-15) |
| User deletion keeps the user's past charges (`PrincipalRef::Deleted`) | [ARCH] (ADMIN §6 L212) |

### 3.24 Administrative-domain record families

[ARCH] Keep tenant billing records in protected administrative metadata domains of the shared engine, separate
from the minimal routing catalogue and object namespace state (MVP §15 L1065). Key prefix
`01 20 scope [tenant_id] family` and component encodings are SEAM-03 §3.4; tuples and value schemas below are
this seam's [PROPOSED] content of SEAM-03's reserved range `0x10`-`0x1F`. Value bodies are protobuf in
`schemas/records/bil/*.proto` with `schema_id` in `0x1900`-`0x19FF` (high byte = seam number; OD-BIL-12).

| Tag | Family | Scope | Tuple after the family byte | Mutability |
|---|---|---|---|---|
| `0x10` | MeterDefinition | system | `meter_id:esc`, `version:u32` | Draft mutable; Active immutable |
| `0x11` | PricingCatalog | system | `kind:u8` (1 plan, 2 rate plan, 3 rate-plan version), `id:id128`, `version:u32` (0 if n/a) | Draft mutable; Active/Retired immutable except retire |
| `0x12` | BillingAccount | tenant | (none) | revisioned; status by actions only |
| `0x13` | AccountSubRecord | tenant | `kind:u8` (1 contact, 2 entitlement, 3 plan assignment), `effective_from_ms:u64` (0 for contacts), `id:id128` | contacts mutable; assignments and entitlements append-only |
| `0x14` | IntakeCursor | tenant | `namespace_id`, `cursor_kind:u8`, `cursor_key:esc` | compare-and-swap |
| `0x15` | UsageBatch | tenant | `namespace_id`, `cursor_kind:u8`, `cursor_key:esc`, `to_position:u64` | append-only |
| `0x16` | IntervalUsage | tenant | `interval_start_ms:u64`, `meter_ordinal:u16`, `namespace_id`, `bucket_id` (zero if none), `principal_kind:u8`, `principal_id` (zero if anonymous) | mutable while the interval is open; immutable after close |
| `0x17` | IntervalStatus | tenant | `namespace_id`, `interval_start_ms:u64` | state machine §3.12.2 |
| `0x18` | LevelCarry | tenant | `namespace_id`, `bucket_id`, `principal_id`, `meter_ordinal:u16` | updated at close |
| `0x19` | AttributionBoundary | tenant | `namespace_id`, `bucket_id`, `effective_ms:u64` | append-only |
| `0x1A` | GapRecord | tenant | `namespace_id`, `gap_id` | append-only (resolution is a linked adjustment) |
| `0x1B` | UsageCorrection | tenant | `namespace_id`, `interval_start_ms:u64`, `correction_id` | append-only (insert-only); ADMINISTRATIVE domain; namespace in key and value |
| `0x1C` | Invoice | tenant | `invoice_id` | Draft mutable; Finalized immutable |
| `0x1D` | InvoiceInputPage | tenant | `invoice_id`, `page:u32` | written once at finalization |
| `0x1E` | BillingDocument | tenant | `doc_kind:u8` (1 adjustment, 2 credit note, 3 payment record, 4 reconciliation, 5 export), `invoice_id` (the invoice the document is issued against; one invoice's documents of a kind are one contiguous range), `doc_id` | append-only (export status fields are the only updates) |
| `0x1F` | BillingSystem | system | `kind:u8` (1 invoice-number counter, 2 settings, 3 reserve policy), `key:esc` | revisioned |

Size and count guidance [PROPOSED]: values ≤ 64 KiB (SEAM-03 limit); `IntervalUsage` rows per tenant per
interval ≤ 100,000 (beyond that the closer rejects new attribution keys for the interval and records
`attribution-overflow` with namespace-level totals, visible as a gap reason); `InvoiceInputPage` ≤ 60 KiB each.
`IntervalUsage` ordering by `interval_start_ms` first makes "usage for a period" one bounded range scan.

### 3.25 Management routes, actions and CLI

Paths are [ARCH] where ADMIN lists them (ADMIN §7 L226-L231; COV §6 L175); conventions (revisions, idempotency, operations, problem
documents) are SEAM-17 §3.3-§3.8; dispatch is `ProductDispatch(ProductAdmin)` to CP-023 (SEAM-17 §3.20).
Rows and sub-routes marked [PROPOSED] are action sub-routes or read routes this seam asks SEAM-17 to add to the
registry (SEAM-17 §3.20 lists them as [PROPOSED] additions requested by this section).
In the table, `…/billing` abbreviates `/v1/tenants/{tenant_id}/billing`; OpenAPI publishes full paths [ARCH] (ADMIN §4 L154).

Action IDs [PROPOSED]: each operation's action is `mgmt:` + its SEAM-17 operation name, generated by SEAM-17
(`ActionSelector::Fixed`, SEAM-17 §3.2) in the SEAM-14 form `mgmt:` + `OperationName` (SEAM-14 §3.9, OD-AUZ-09; spelling SEAM-17 §3.2);
path parameters are dropped and path segments take SEAM-17's operation-name spelling (`credit-notes` →
`credit_notes`, as `plugin-packages` → `plugin_packages`). `{a,b}` in the table lists one action per operation.
The role sets of `system.billing-admin`, `tenant.billing-viewer` and the other defaults below are expressed in
these IDs in SEAM-14 §3.9; a wildcard such as `mgmt:tenants.billing.*` appears only as role-definition shorthand.

| Route | Methods | Action | Granted to (defaults, SEAM-14) | Notes |
|---|---|---|---|---|
| `/v1/system/billing/meters` [PROPOSED] | GET list, GET `/{meter_id}`, GET `/{meter_id}/versions`; POST `/{meter_id}/versions` (new Draft parameter version), PATCH `/{meter_id}/versions/{version}` (Draft only, `If-Match`), POST `/{meter_id}/versions/{version}/activate` (`If-Match`, `Idempotency-Key`) | `mgmt:system.billing.meters.{list,get}`, `mgmt:system.billing.meters.versions.{list,create,update,activate}` | read: any administrator; manage: billing-admin, super-admin | parameter fields only (§3.6); no route creates a new meter ID or evidence source |
| `/v1/system/billing/plans` | GET, POST; item GET, PATCH; `/{plan_id}/publish`, `/retire` [PROPOSED] | `mgmt:system.billing.plans.{list,create,get,update,publish,retire}` | billing-admin, super-admin | |
| `/v1/system/billing/rate-plans` | GET, POST; item GET, PATCH | `mgmt:system.billing.rate_plans.{list,create,get,update}` | billing-admin, super-admin | |
| `/v1/system/billing/rate-plans/{rate_plan_id}/versions` | GET, POST; item GET, PATCH (Draft); `/{version}/activate`, `/retire` [PROPOSED] | `mgmt:system.billing.rate_plans.versions.{list,create,get,update,activate,retire}` | billing-admin, super-admin | `If-Match` + `Idempotency-Key` on actions |
| `/v1/system/billing/settings` [PROPOSED] | GET, PATCH | `mgmt:system.billing.settings.{get,update}` | super-admin | metering enable, reserve policy, retention, number prefix |
| `/v1/system/billing/integrations` | reserved | - | - | "system billing integration settings" (ADMIN §7 L231); connectors are FF-013 and separately qualified (ADMIN §7 L241); reserved until its feature passes its gate [ARCH] (COV §11 L251) |
| `…/billing/allocations`, `…/billing/reports` | reserved | - | - | proposed for FF-013 advanced chargeback over this ledger [ARCH] (COV §6 L175; FPC §7 L128); `unsupported_feature` until FF-013 passes its gate (COV §11 L251) |
| `/v1/tenants/{tenant_id}/billing/account` | GET, POST (create), PATCH; `/close`, `/reopen` [PROPOSED] | `mgmt:tenants.billing.account.{get,create,update,close,reopen}` | read: tenant admin, billing-viewer; write: billing-admin, super-admin | GET `?period=YYYY-MM` returns the statement projection of that period [PROPOSED] (OD-BIL-21) |
| `…/billing/plan-assignment` | GET (current and history), POST (new effective-dated assignment) | `mgmt:tenants.billing.plan_assignment.{get,create}` | read: tenant roles; POST: billing-admin, super-admin | response carries `GrantReconciliationProposal` |
| `…/billing/contacts` | GET, POST; item GET, PATCH, DELETE | `mgmt:tenants.billing.contacts.{list,create,get,update,delete}` | tenant admin, billing-admin, super-admin | only the contact schema is writable |
| `…/billing/entitlements` | GET | `mgmt:tenants.billing.entitlements.list` | tenant roles, system billing roles | |
| `…/billing/usage` | GET (filters: `from`, `to`, `meter`, `namespace_id`, `bucket_id`, `principal_id`, `granularity` = interval/day/period, `state`) | `mgmt:tenants.billing.usage.get` | tenant roles (own scope), system billing roles | returns watermarks and provisional/closed state |
| `…/billing/usage-exports` | GET, POST (202); item GET, `/content` [PROPOSED] | `mgmt:tenants.billing.usage_exports.{list,create,get,content}` | as usage | |
| `…/billing/reconciliations` | GET, POST (202); item GET, `/accept` [PROPOSED] | `mgmt:tenants.billing.reconciliations.{list,create,get,accept}` | billing-admin, super-admin | never edits totals |
| `…/billing/invoices` | GET, POST (create draft for a period); item GET; `/finalize` [ARCH]; `/recalculate`, `/discard` [PROPOSED] (recalculation is a behaviour ADMIN §7 L229 names, not a listed path) | `mgmt:tenants.billing.invoices.{list,create,get,finalize,recalculate,discard}` | read: tenant roles; actions: billing-admin, super-admin | finalize is 202 + operation |
| `…/billing/adjustments` | GET, POST; item GET | `mgmt:tenants.billing.adjustments.{list,create,get}` | read: tenant roles; POST: billing-admin, super-admin | |
| `…/billing/credit-notes` | GET, POST (issue); item GET | `mgmt:tenants.billing.credit_notes.{list,create,get}` | as adjustments | |
| `…/billing/payment-records` | GET, POST; item GET | `mgmt:tenants.billing.payment_records.{list,create,get}` | read: tenant roles; POST: billing-admin, super-admin | append-only |
| `…/billing/exports` | GET, POST (202); item GET, `/content` [PROPOSED] | `mgmt:tenants.billing.exports.{list,create,get,content}` | as usage | invoice/payment profiles |

[ARCH] Immutable evidence and metering records are read-only, and state transitions use explicit action
endpoints rather than writable status fields (ADMIN §4 L134). [ARCH] Errors, cursors and counts never leak
another scope (ADMIN §3 L99; CPD §6 L269); foreign IDs return `not_found` [PROPOSED].

Example `GET /v1/tenants/{tenant_id}/billing/usage?from=2026-10-01T00:00:00.000Z&to=2026-10-01T02:00:00.000Z&meter=storage.logical_retained`:

```json
{
  "tenant_id": "tn_0abc…",
  "watermark": { "closed_through": "2026-10-01T01:00:00.000Z", "open_intervals": 1, "gap_count": 0,
                 "time_quality": "qualified" },
  "items": [
    { "interval_start": "2026-10-01T00:00:00.000Z", "interval_state": "closed",
      "meter_id": "storage.logical_retained", "meter_version": 1, "base_unit": "byte_millisecond",
      "namespace_id": "ns_1def…", "bucket_id": "bk_2aa0…", "principal": { "kind": "principal", "id": "pr_3bb1…" },
      "quantity": "386547056640000000",
      "display": { "unit": "GiB-month", "quantity": "0.136986301", "scale": 9, "rounding": "half_even" } },
    { "interval_start": "2026-10-01T01:00:00.000Z", "interval_state": "provisional",
      "meter_id": "storage.logical_retained", "meter_version": 1, "base_unit": "byte_millisecond",
      "namespace_id": "ns_1def…", "bucket_id": "bk_2aa0…", "principal": { "kind": "principal", "id": "pr_3bb1…" },
      "quantity": "193273528320000000" }
  ],
  "next_cursor": null
}
```

CLI (generated from OpenAPI; group names [ARCH] MVP §15 L1077, verbs [PROPOSED]):

| Command | Operation |
|---|---|
| `nv-stxctl billing meters list/get` | `/v1/system/billing/meters` |
| `nv-stxctl billing plans list/get/create/update/publish/retire` | `/v1/system/billing/plans` |
| `nv-stxctl billing rate-plans list/get/create`, `billing rate-versions list/get/create/update/activate/retire` | rate plans and versions |
| `nv-stxctl billing settings get/set` | `/v1/system/billing/settings` |
| `nv-stxctl billing account get/create/update/close/reopen --tenant` | account |
| `nv-stxctl billing assignment get/set`, `billing contacts list/get/add/update/remove`, `billing entitlements list` | assignment, contacts, entitlements |
| `nv-stxctl billing statement get --tenant --period` | account statement projection (OD-BIL-21) |
| `nv-stxctl billing invoices list/get/draft/recalculate/finalize/discard` | invoices |
| `nv-stxctl billing adjustments list/add`, `billing credit-notes list/issue`, `billing payments list/record` | documents |
| `nv-stxctl billing reconcile start/get/accept`, `billing exports create/get/download` | reconciliation, exports |
| `nv-stxctl usage get --scope tenant\|namespace\|user\|bucket` | ADM `/usage` (verb owned by SEAM-21 §3.20) |
| `nv-stxctl usage metered --tenant --from --to [--meter] [--namespace] [--bucket] [--principal] [--granularity interval\|day\|period] [--state provisional\|closed]`, `usage export --tenant --from --to --format jsonl\|csv` | `…/billing/usage`, `…/billing/usage-exports` |

Money arguments are passed as exact decimal strings and printed without float conversion [ARCH basis]
(exact decimal handling, MVP §15 L1059; PCFG §2 L48-L50; SEAM-17 §3.3 and §3.16.4). Payment references are read from a file or stdin, never from argv [PROPOSED], following
the architecture's rule that recovery secrets never appear in CLI arguments (MVP §10 L678).

### 3.26 Audit events and metrics

[ARCH] Audit every administrative mutation, including rejected privilege escalation, old/new revisions,
actor/service identity, target scope, effective permissions, idempotency/operation ID and outcome (ADMIN §3
L106). Audit kinds in TEL range `0x0007xxxx` (SEAM-18 §3.6) [PROPOSED]:

| Kind | Emitted when |
|---|---|
| `bil.settings.changed`, `bil.metering.enabled`, `bil.metering.disabled` | settings and boundaries |
| `bil.meter.version_activated`, `bil.plan.published`, `bil.plan.retired`, `bil.rate_version.activated`, `bil.rate_version.retired` | pricing catalogue changes |
| `bil.account.created`, `bil.account.updated`, `bil.account.status_changed`, `bil.contact.changed`, `bil.assignment.created` | account changes |
| `bil.interval.closed`, `bil.gap.recorded`, `bil.correction.appended`, `bil.reconciliation.completed`, `bil.reconciliation.accepted` | ledger events (namespace IDs only) |
| `bil.invoice.drafted`, `bil.invoice.recalculated`, `bil.invoice.finalized` (named in SEAM-18), `bil.invoice.discarded` | invoices |
| `bil.adjustment.appended` (named in SEAM-18), `bil.credit_note.issued`, `bil.payment.recorded` | documents |
| `bil.export.created`, `bil.export.delivered`, `bil.export.failed` | exports |
| `bil.reserve.stop_billable_entered`, `bil.reserve.stop_billable_left` | reserve transitions per producer and namespace |

Display metrics (TEL subsystem `billing`, "display progress only", SEAM-18 §3.11) [PROPOSED]:
`nvstx_billing_intake_lag_events`, `nvstx_billing_intake_lag_seconds`, `nvstx_billing_open_intervals`,
`nvstx_billing_gaps_total`, `nvstx_billing_close_duration_seconds`, `nvstx_billing_rating_duration_seconds`,
`nvstx_billing_producer_unacked_checkpoints`, `nvstx_billing_reserve_state`. They carry no tenant-private
labels beyond the scope rules of SEAM-18 and are never evidence (INV-BIL-01).

### 3.27 Ledger and rating identities frozen at M0

[ARCH] M0 freezes the CP-023 ledger/rating identities with the other initial typed contracts (CPD §6 L248).
[PROPOSED] The frozen set is:

| Identity | Frozen form | Where |
|---|---|---|
| Meter identity | `MeterId` grammar, `MeterOrdinal` u16 and the v1 catalogue rows (§3.6) | `meters.v1.toml` |
| Base units and pricing-unit constants | `BaseUnit` codes, GiB = 2^30, month = 730 h | `meters.v1.toml` |
| Evidence identity | `MeteringEvidence` v1 with bodies `LifecycleDelta`, `CounterCheckpoint`, `AttributionTransfer`, `MeteringBoundary` (kinds 1-4) and `ReconcileDelta` (§3.8-§3.9, §3.21), and its dedup keys: `(namespace, partition, commit_order)`, `(namespace, producer, boot_epoch, seq, part)` | `metering-evidence.v1.proto` |
| Producer identity | `ProducerId`, `ProducerKind` and `ProducerEpoch` are SEAM-18's and are not frozen here (SEAM-18 §3.18, OD-TEL-11; SEAM-02 ID kind `0x00A0` `tp`); this seam freezes the kinds allowed to produce billing evidence (`LbRelay`, `StorageWorker`, `ExtensionHost`, §3.9) and the `boot_epoch` wire form: fixed64 `(boot_seq << 32) \| boot_nonce` of the SEAM-18 `ProducerEpoch` | `metering-evidence.v1.proto`; SEAM-18 |
| Ledger identity | Administrative family tags `0x10`-`0x1F` and tuples (§3.24); `LEDGER_INTERVAL_MS` | `families.v1.toml` |
| Entity IDs | ID kinds `0x0090`-`0x009E` and prefixes (§3.4) | SEAM-02 registry |
| Rating identity | `RatingEngineVersion("rating-v1")`, canonical input/result encodings, digest algorithm SHA-256, rounding modes | `nv-stx-billing` `rating_id.rs` and `money.rs` (identities); `providers/cp-023-admin/src/billing/model/rating/v1.rs` (engine); fixtures |
| Money identity | Currency table v1 and wire forms (§3.5) | `currencies.v1.toml` |
| Request classes | Class per SEAM-07 operation | `request-classes.v1.toml` |
| Error and audit codes | `BIL_*` ordinals; `bil.*` kinds | `bil.v1.toml`; TEL registry |

### 3.28 Defaults and limits

All values are [PROPOSED] engineering defaults, not measurements [ARCH framing] (MVP §1).

| Parameter | Default | Bound |
|---|---|---|
| `LEDGER_INTERVAL_MS` | 3,600,000 (1 h, UTC aligned) | fixed per release; development override §9 |
| `CHECKPOINT_PERIOD_MS` | 60,000 | divides `LEDGER_INTERVAL_MS` |
| `CLOSING_GRACE_MS` | 300,000 | > short-txn lifetime + time uncertainty |
| `MAX_CLOSE_DELAY_MS` | 86,400,000 (24 h) | 1 h-7 d |
| `MAX_UNACKED_CHECKPOINTS` | 16 per namespace per producer | 4-64 |
| `MAX_UNACKED_AGE_MS` | 900,000 (15 min) | 5-60 min |
| Producer series | 65,536 per process; 8,192 per namespace | SEAM-19 memory budget |
| Series per checkpoint event | 160 | event ≤ 16 KiB (≤ 95 B per encoded series) |
| Parts per checkpoint append | ≤ 52 | ≤ 832 KiB, inside the SEAM-03 1 MiB / 256-key transaction bound |
| Intake batch | 1,000 events or 4 MiB | |
| Usage page size | ≤ 500 rows (default 100) | SEAM-17 §3.5 (larger values rejected, not clamped) |
| Invoice lines | 10,000 | |
| Unit price scale | ≤ 12 | |
| Currency minor exponent | from table, 0-4 | |
| Absolute value of `Money.minor` | < 10^30 | i128 |
| Billing period | calendar month UTC | v1 only (OD-BIL-20) |
| Retention of billing records | 2,557 days | ≥ 400 days (OD-BIL-07) |
| Export content link expiry | 24 h | 1 h-7 d |

## 4 Invariants

| ID | Invariant | Tag |
|---|---|---|
| INV-BIL-01 | Neither the best-effort 30 Hz stream nor the reliable 1 Hz live view is billing evidence; loss, delay or duplication on either has no effect on any ledger row or invoice. | [ARCH] (MVP §15 L1067; ADMIN §7 L233; ADMIN §8 L255) |
| INV-BIL-02 | Usage enters the ledger only from authoritative durable lifecycle/outbox evidence and acknowledged scoped counters with stable IDs, explicit units/attribution, source epochs/sequences and watermarks. | [ARCH] (MVP §15 L1067; ADMIN §7 L233) |
| INV-BIL-03 | Evidence is deduplicated by its durable source position; replaying an event, a checkpoint or an intake batch changes no quantity. | [ARCH] (ADMIN §7 L233; CPD §4 L163); [PROPOSED] keys |
| INV-BIL-04 | Gaps are recorded and visible; intake never fills, interpolates or zeroes missing evidence. | [ARCH] (ADMIN §7 L233, L237) |
| INV-BIL-05 | Metering processing, rating and export run outside I/O completion callbacks and metadata commit transactions; inside a commit only one bounded evidence record is captured from values already held. | [ARCH] (MVP §15 L1067; ADMIN §7 L239); [PROPOSED] capture rule |
| INV-BIL-06 | Every quantity and amount is an integer or fixed-point value with explicit unit, currency and precision; billing code contains no floating-point type or arithmetic. | [ARCH] no floating-point balance accumulation, explicit currency/precision (ADMIN §7 L235; MVP §15 L1067); [PROPOSED] no float type in billing code |
| INV-BIL-07 | Rating is a pure function: the same canonical inputs and engine version give byte-identical results and digests on x86_64 and aarch64. | [PROPOSED] implementing [ARCH] deterministic rating (CPD §4 L163) |
| INV-BIL-08 | Finalization persists the metering watermark and immutable calculation inputs (input pages, digests, pinned versions, engine version); a finalized invoice record is never rewritten. | [ARCH] (ADMIN §7 L229, L237; CPD §4 L163) |
| INV-BIL-09 | An invoice cannot be finalized while any interval of the period is open or any overlapping gap lacks an explicit `Estimate` or `AcceptGap` adjustment. | [ARCH] missing source intervals prevent unqualified finalization; estimates are explicit adjustments (ADMIN §7 L237); [PROPOSED] closure states and `AcceptGap` |
| INV-BIL-10 | Late evidence and reconciliation results become linked `UsageCorrection` rows and adjustments; closed intervals, finalized invoices, usage evidence, adjustments, credit notes and payment records are append-only. | [ARCH] for linked corrections and for finalized invoices, usage evidence and credits (ADMIN §7 L230, L237; MVP §15 L1067); [PROPOSED] extension to closed intervals, adjustments and payment records |
| INV-BIL-11 | Repricing needs an explicit effective date; activating or editing pricing never changes a charge of a finalized period; a rate-plan version referenced by any invoice is retained. | [ARCH] (ADMIN §7 L226, L235; ADMIN §8 L255) |
| INV-BIL-12 | No route writes a raw usage total; reconciliation is initiated and its corrections are appended. | [ARCH] (ADMIN §7 L228; ADMIN §4 L134) |
| INV-BIL-13 | Tenant callers cannot edit metered totals, system prices, credits or payment state without an explicit granted billing action; ordinary tenant configuration cannot change pricing or usage fields; server-owned fields are not mass-assignable. | [ARCH] (ADMIN §7 L222; MVP §15 L1065; ADMIN §3 L98) |
| INV-BIL-14 | Invoice payment status is derived from appended payment records; there is no direct paid/unpaid toggle. | [ARCH] (ADMIN §7 L231) |
| INV-BIL-15 | No payment-card secret is stored in any billing record, log, export or audit detail. | [ARCH] (ADMIN §7 L241) |
| INV-BIL-16 | Exports and billing views contain only fields in the permitted registry; never object keys, content, user metadata, tags, ACLs, index/query state or data-reduction characteristics. | [ARCH] (ADMIN §7 L241; MKT §13 L669; CONF §5.6 L245; FUTURE-FEATURES FF-013 L134) |
| INV-BIL-17 | No billing list, count, cursor, error, log, metric or export reveals another scope's private data; a foreign ID behaves as not found. | [ARCH] (CPD §6 L269; ADMIN §3 L99; MKT §9 L306) |
| INV-BIL-18 | No S3, KMS or verifier code path calls CP-023 or an external billing system; billing or payment outages never block S3 or key release and never discard accounting records. | [ARCH] no synchronous S3/key-release dependency and no silent discard (MVP §15 L1067; ADMIN §7 L239); [PROPOSED] the no-call rule and the verifier |
| INV-BIL-19 | When a metering reserve fills, additional billable admission stops under the declared policy; no record is dropped silently; management, recovery and eligible reads continue. | [ARCH] (ADMIN §7 L239) |
| INV-BIL-20 | Billing state never suspends a tenant automatically; suspension is an explicit authorized transition and never deletes retained data, revokes keys for license expiry or bypasses Object Lock. | [ARCH] (ADMIN §7 L239; MKT §13 L669) |
| INV-BIL-21 | Plan entitlements never allocate capacity, change limits or broaden plugin privileges; plan changes only return a grant reconciliation proposal. | [ARCH] entitlements distinct from authorization; a plan change explicitly reconciles grants (ADMIN §7 L235); [PROPOSED] proposal mechanism |
| INV-BIL-22 | An ownership transfer moves storage attribution at exactly one recorded instant; the sum over owners is continuous, so no time is uncharged or double-billed, and earlier intervals are untouched. | [ARCH] (ADMIN §6 L218) |
| INV-BIL-23 | Stored, staged and retained data are charged to the bucket and its owner; changing the uploader cannot move storage charges; deduplication, compression and EC never reduce logical-byte charges. | [ARCH] (ADMIN §6 L212; MVP §6 L456); [PROPOSED] for EC (a protection layout, not data reduction) |
| INV-BIL-24 | Each billable transfer and request has one canonical counting point; replicas, internal retries, re-dispatch, cross-rack relay legs and client egress are never counted as the same billable unit. | [ARCH] (ADMIN §7 L233; MVP §16 L1129-L1131) |
| INV-BIL-25 | Plugin self-reported usage is advisory and never rated until corroborated by trusted broker/scheduler counters or an admitted metering provider; tenant code cannot submit billable usage, least of all for another account. | [ARCH] (ADMIN §7 L233) |
| INV-BIL-26 | Billing records live only in the administrative domain of the shared engine through CP-019; never in the host journal, a per-tenant or per-account store, or a local substitute ledger. | [ARCH] (MVP §15 L1065; ADMIN §1 L17; ADMIN §1.1 L36; CPD §4 L163) |
| INV-BIL-27 | Removing or failing CP-023 leaves built-in host management usable; billing routes report `feature_not_installed`/`provider_unavailable`, never an empty success. | [ARCH] (MVP §1 L14; CPD §4 L163; ADMIN §1.1 L42; MKT §9 L306) |
| INV-BIL-28 | Deleting a user never erases its charges; deleting a tenant requires its billing account to be closed and keeps billing/audit history for the retention period. | [ARCH] user deletion and retained billing/audit obligations (ADMIN §6 L212; ADMIN §7 L237); [PROPOSED] closed-account precondition |
| INV-BIL-29 | Metering evidence payloads never carry object keys, version IDs, user metadata, tags or content; the CP-023 metering consumer receives only `metering.evidence` events. | [PROPOSED] |
| INV-BIL-30 | A producer appends counter checkpoints only for namespaces its admitted identity is assigned to and only under its own `ProducerId`; the broker rejects anything else. | [PROPOSED] implementing [ARCH] (MVP §12 L880; ADMIN §7 L233) |
| INV-BIL-31 | A sealed checkpoint is immutable; retries resend identical bytes; a producer never acknowledges before the append committed. | [PROPOSED] |
| INV-BIL-32 | A closed interval's `IntervalUsage` rows never change; every later change is a `UsageCorrection` that names the interval. | [PROPOSED] implementing [ARCH] (ADMIN §7 L237) |
| INV-BIL-33 | Interval boundaries are decided only with qualified trusted time or the SEAM-06 development test clock; development-clock and development-interval results are labelled and never finalized as production invoices. | [PROPOSED] |
| INV-BIL-34 | Recomputing a finalized invoice from its recorded inputs with its recorded engine version reproduces its output digest. | [PROPOSED] implementing [ARCH] (ADMIN §8 L255) |
| INV-BIL-35 | Every billing mutation carries `If-Match` where the resource exists and an idempotency key for create/action requests, and is audited with actor, target, revisions, operation ID and outcome before acknowledgment. | [ARCH] (ADMIN §3 L100, L106) |
| INV-BIL-36 | Money and base-unit quantities cross the API only as canonical exact-number strings with an explicit currency or unit; a JSON number is rejected. | [PROPOSED] implementing [ARCH] exact numeric handling (MVP §15 L1059) |
| INV-BIL-37 | The billing account charged is the tenant that owns the namespace; the attribution rule of every meter is published in the meter definition. | [ARCH] publish the attribution rule (ADMIN §6 L212); [PROPOSED] account rule |
| INV-BIL-38 | Billing roles and billing records never grant object-data rights or reveal non-exportable keys. | [ARCH] (ADMIN §2 L87; MVP §15 L1065) |
| INV-BIL-39 | Metering never emits a negative storage level or a negative counter delta; a mismatch becomes a recorded gap or reconciliation discrepancy. | [PROPOSED] applying [ARCH basis] no negative or false values from resets/duplicates (MVP §16 L1133, telemetry counters) |
| INV-BIL-40 | A meter whose producer is not implemented returns `unsupported_feature`, never zero usage. | [ARCH basis] only enforced dimensions exposed, unsupported fail explicitly (ADMIN §6 L210, stated for limits); unsupported feature is a distinct error (ADMIN §3 L102); [PROPOSED] applied to meters |

## 5 Versioning and compatibility

| Element | Version carrier | Evolution rule | Tag |
|---|---|---|---|
| This seam | `SEAM_VERSION = "0.1"` in `nv-stx-billing` and the `billing` module of CP-023 | Bumped with this document | [PROPOSED] (brief §4) |
| Evidence payload | `MeteringEvidence.schema_version` (1) | Additive fields only within v1 (protobuf field numbers never reused). A v2 is emitted only after every running CP-023 instance advertises support in its consumer registration (`max_evidence_version`). Intake meeting an unknown `schema_version`, `transition`, or meter ordinal stops that cursor with `BIL_EVIDENCE_UNSUPPORTED` and raises an alarm; it never skips | [ARCH] reject unknown required profiles or capabilities rather than strip fields (MVP §4 L333), applied to evidence; [PROPOSED] mechanism |
| Meter catalogue | `MeterOrdinal`, `MeterId`, per-meter `version` | Append-only; a retired meter keeps its ordinal and ID forever; a parameter change is a new meter version, pinned by rate versions | [PROPOSED] |
| Record families | SEAM-03 value header `schema_id` `0x19xx` and `schema_version` | Protobuf additive evolution; a semantic change creates a new `schema_version` readable by the previous broker or gated by a required capability (SEAM-03 §3.5) | [PROPOSED] |
| Rating engine | `RatingEngineVersion` | A behaviour change (rounding, tier walk, proration) is a new engine version; all engine versions stay compiled in CP-023's `billing/model/rating/` so finalized invoices can be recomputed; a rate version pins its engine | [PROPOSED] |
| Pricing | Rate-plan versions | Never edited after activation; repricing is a new version with an explicit effective date | [ARCH] (ADMIN §7 L226, L235) |
| Currency table | `currencies.v1.toml` | Append-only; an ISO exponent change creates a new table version; existing accounts keep the exponent recorded at creation | [PROPOSED] |
| Export profiles | `usage.v1`, `invoices.v1`, `payments.v1`, `ledger-provenance.v1` (§3.20) | A column added or changed is a new profile version (`usage.v2` ...); old profiles remain selectable for at least one minor release | [PROPOSED] |
| Routes | `/v1` | Additive under SEAM-17 rules; breaking changes create `/v2` | [ARCH] versioned API (ADMIN §1 L11); mechanism SEAM-17 |
| Errors and audit kinds | `BIL_*` ordinals; `bil.*` kinds | Append-only; retired codes stay listed | [PROPOSED] (SEAM-20 §3.4; SEAM-18 §3.6) |

Migration: there is no deployed prior version, so v1 starts empty. A later schema change never rewrites closed
intervals, finalized invoices or documents; readers keep decoding every historical `schema_version` for the
retention period [PROPOSED].

## 6 Failure semantics

Errors use SEAM-20 domain `0x19` (`schemas/errors/bil.v1.toml`). Codes [PROPOSED; kinds per SEAM-20 §3.3; the
Retry column uses only the SEAM-20 retry classes `no`, `after_change`, `backoff`, `refresh`, `reconcile`]:

| Code | Kind | Retry | Raised when |
|---|---|---|---|
| `BIL_NOT_INSTALLED` | feature_not_installed | after_change | CP-023 absent (already registered in SEAM-20; MKT §9 L306) |
| `BIL_PROVIDER_UNAVAILABLE` | provider_unavailable | backoff | CP-023 installed but failed (already registered in SEAM-20; CPD §4 L163) |
| `BIL_CURRENCY_UNKNOWN` | invalid_argument | no | Currency not in the pinned table |
| `BIL_CURRENCY_MISMATCH` | validation_failed | after_change | Amounts or versions of different currencies combined |
| `BIL_NUMBER_FORM` | invalid_argument | no | Money or quantity sent as a JSON number or non-canonical string |
| `BIL_PRECISION_EXCEEDED` | validation_failed | no | More decimals than the currency exponent or price scale allows |
| `BIL_ARITHMETIC_OVERFLOW` | limit_exceeded | no | A checked operation overflowed |
| `BIL_FIELD_NOT_WRITABLE` | validation_failed | no | A body names a server-owned field |
| `BIL_ACCOUNT_EXISTS` / `BIL_ACCOUNT_CLOSED` | already_exists / state_conflict | no / after_change | Account lifecycle |
| `BIL_RATE_VERSION_NOT_EDITABLE` | state_conflict | no | PATCH of an Active/Retired version |
| `BIL_RATE_VERSION_OVERLAP` | state_conflict | after_change | Effective windows overlap |
| `BIL_RATE_VERSION_REFERENCED` | state_conflict | no | Deleting a referenced version |
| `BIL_RATE_VERSION_INVALID` | validation_failed | after_change | Activation validation failed |
| `BIL_EFFECTIVE_DATE_INVALID` | validation_failed | after_change | Not aligned, in the past, or inside a finalized period |
| `BIL_INTERVAL_NOT_CLOSED` | state_conflict | after_change | Finalize before the period is closed |
| `BIL_UNRESOLVED_GAP` | state_conflict | after_change | Finalize with uncovered gaps |
| `BIL_TIME_UNQUALIFIED` | freshness_unavailable | backoff | Closure or finalization without qualified time |
| `BIL_INVOICE_FINALIZED` | state_conflict | no | Mutation of a finalized invoice |
| `BIL_INVOICE_STALE_INPUTS` | revision_conflict | refresh (re-read inputs, recalculate, retry once) | Inputs changed during finalization |
| `BIL_CREDIT_EXCEEDS_INVOICE` | validation_failed | no | Credit note larger than creditable amount |
| `BIL_PAYMENT_SECRET_REJECTED` | validation_failed | no | Payment reference looks like card data |
| `BIL_EXPORT_FIELD_NOT_PERMITTED` | permission_denied | no | Export profile/field outside caller scope |
| `BIL_EXPORT_DESTINATION_UNAVAILABLE` | dependency_unavailable | backoff | External destination down (asynchronous job only) |
| `BIL_METER_RESERVE_FULL` | overloaded | backoff | Producer reserve full (§3.22); S3 maps to `SlowDown` |
| `BIL_EVIDENCE_REJECTED` | protocol_violation | no | Malformed evidence, foreign namespace or impersonated producer |
| `BIL_EVIDENCE_UNSUPPORTED` | unsupported_feature | after_change | Unknown evidence version or ordinal (cursor stopped) |
| `BIL_EVIDENCE_SEQUENCE` | integrity_failure | no | Sequence violation inside a gap-free source |
| `BIL_FEED_RESET_REQUIRED` | state_conflict | after_change | `MD_FEED_GAP` on the metering consumer |
| `BIL_METER_UNSUPPORTED` | unsupported_feature | no | Query or price for a meter without a producer |
| `BIL_PLAN_RECONCILIATION_REQUIRED` | state_conflict | after_change | Plan change acknowledged without its grant proposal reference |

Failure behaviour:

| Failure | Behaviour | Tag |
|---|---|---|
| CP-023 absent, crashed or removed | Billing routes return `feature_not_installed` (`BIL_NOT_INSTALLED`) or `provider_unavailable` (`BIL_PROVIDER_UNAVAILABLE`); host management continues; evidence accumulates in the outbox; once the outbox budget fills, billable writes get `SlowDown` (§3.22) | [ARCH] (CPD §4 L163; MVP §1 L14; ADMIN §7 L239) |
| CP-019 or TiKV/PD unavailable | Billing routes `dependency_unavailable`; producers cannot append, counters accumulate in memory until `StopBillable`; lifecycle transitions fail with the transition itself (no evidence without the commit) | [ARCH] dependencies explicit (ADMIN §1.1 L42); [PROPOSED] |
| Producer crash | Unacknowledged deltas of the epoch are lost; intake records a `producer-restart` gap; intervals close `ClosedWithGaps`; finalization needs an explicit estimate or accept-gap | [ARCH] record gaps (ADMIN §7 L233, L237) |
| Lost append response | Producer resends identical bytes; broker or intake deduplicates by `(producer, epoch, namespace, seq)` | [PROPOSED] |
| Crash between intake admin commit and outbox ack | Events are re-read and skipped by the cursor; ack repeated | [PROPOSED] |
| Two CP-023 instances | Only the holder of the consumer fence and of the per-account job lease commits; the other's commits fail the fence guard | [PROPOSED] |
| Unknown evidence version | Cursor stops, alarm; the interval cannot close; no skip | [PROPOSED] |
| `MD_FEED_GAP` on the metering consumer | `feed-reset` gap over the lost range, reconciliation required (§3.13) | [ARCH basis] a feed gap beyond retained history requires an explicit rebuild/reconciliation (FPC §4.1 L64, stated for index builds); [PROPOSED] applied to metering |
| Rating overflow or invalid inputs | The draft keeps its previous calculation and reports the error; no partial invoice | [PROPOSED] |
| Finalization crash | Nothing visible until the single admin transaction commits; a retry with the same idempotency key returns the recorded outcome | [ARCH] (ADMIN §3 L100) |
| Ambiguous finalization commit | Resolved by reading the invoice state and idempotency record before any retry (retry class `reconcile`) | [PROPOSED] (SEAM-20 `outcome_unknown` / `reconcile`) |
| Export destination outage | Export job retries with backoff and exposes status; ledger untouched; nothing on the S3 or key path | [ARCH] (ADMIN §7 L239) |
| Clock unqualified or rolled back | Intervals stay `Closing` with `time_unqualified`; finalization refused | [PROPOSED] using SEAM-06 |
| Namespace restore promotion (SEAM-24) | `MeteringBoundary` kind `Restored` resets storage levels at promotion time as explicit deltas, to its `levels` when present or, under OD-BIL-24 (b), to the §3.13 rebaseline taken after SEAM-21's post-promotion reconciliation with a `restore-rebaseline` gap in between; history before promotion unchanged | [PROPOSED] |
| Late evidence after close | `UsageCorrection` appended, consumed by the next draft per correction policy | [ARCH] (ADMIN §7 L237) |

Retries follow SEAM-20 retry classes and deadline propagation. Export jobs use the SEAM-20 §3.12 profile
`bil.export` (initial 30 s, cap 1 h, unbounded; SEAM-20 owns the values). Intake, close and rating jobs use
profile `bil.background` (full jitter, initial 1 s, cap 5 min, unbounded while the job holds its fence)
[PROPOSED], which this seam requests SEAM-20 to register in `schemas/errors/backoff-profiles.v1.toml` (§13).

## 7 Security and isolation

- [ARCH] Billing records sit in the protected administrative domain, separate from the routing catalogue and
  object namespace state (MVP §15 L1065); only the CP-019 broker touches TiKV (MVP §6 L387).
- [ARCH] Super administration and billing roles carry no object-data rights and never reveal non-exportable
  keys (ADMIN §2 L87). [PROPOSED] CP-023's namespace reads are limited to the `metering.evidence` outbox class,
  the ADM usage-counter families (OD-BIL-11) and, under OD-BIL-23 (a), the per-bucket counts of SEAM-03
  `count_bucket_versions` (SEAM-03 OD-MD-26), which carry no key or version ID; it holds no object-read
  capability.
- [ARCH] Tenant views are own-scope projections; IDs in paths, filters and cursors must resolve under the
  caller's authorized parent chain (MKT §9 L306; ADMIN §4 L154 via SEAM-17 §3.4). [PROPOSED] Cursors bind
  tenant, filters and caller; a foreign or unknown ID returns `not_found` with the same shape.
- [ARCH] Evidence is produced only by trusted core components; tenant code cannot submit billable usage for
  any account (ADMIN §7 L233). [PROPOSED] The broker resolves each checkpoint's SEAM-18 `ProducerId` in the
  SEAM-18 assignment records (SEAM-03 `0x11`; SEAM-18 §3.18), rejects it unless it maps to the authenticated
  peer's `NodeId` (SEAM-13 identity) and the checkpoint's kind and index, rejects a kind outside §3.9's billing
  kinds, and checks that the peer is assigned to the namespace (INV-BIL-30).
- [ARCH] No payment-card secrets (ADMIN §7 L241); [PROPOSED] the Luhn screen of §3.19 and redaction of
  payment references in logs and audit diffs (only a SHA-256 prefix of the reference is logged).
- [ARCH] Exports carry approved accounting fields only; confidential namespaces expose only owner-authorized
  aggregates and keep sensitive meter production inside the admitted boundary where required (CONF §5.6
  L245; CONF §15.1 L617).
- [ARCH] Billing never becomes a key-release, S3 or admission dependency (MVP §15 L1067); nv-stx-kms and
  nv-stx-verifier link no billing client [PROPOSED] (`cargo xtask check-layers` forbids `nv-stx-billing` in
  `nv-stx-kms` and `nv-stx-verifier`, CT-BIL-36). The rating engine, pricing, invoices, documents and exports
  live only in CP-023, so no data-path binary that links `nv-stx-billing` carries them [PROPOSED] (§3.2,
  CT-BIL-36).
- **Must never cross this seam**: object keys or content into evidence, ledger, logs or exports; another
  tenant's rows into any response; card data; billing state into key, admission or retention decisions;
  telemetry stream samples into the ledger.

## 8 Performance and resource budgets

| Item | Budget or rule | Tag |
|---|---|---|
| Data-path cost of lifecycle evidence | One extra outbox key (≤ 2 KiB) in transactions that already write an outbox event; within the SEAM-03 publication key budget (≈ 16 keys) | [PROPOSED] |
| Data-path cost of counters | One in-memory add on per-core sharded cells at the terminal response; no allocation, lock, RPC or TiKV write per request | [ARCH basis] no TiKV polling or message per I/O for counters (MVP §16 L1163, stated for the 30 Hz view); [PROPOSED] applied to billing counters and form |
| Checkpoint traffic | One append per producer per namespace with activity per 60 s (≤ 52 parts, ≤ 832 KiB) | [PROPOSED] |
| Rating and close | Run in CP-023 off the I/O path in separate bounded management work queues; billing close/reconciliation must be benchmarked under foreground S3 load | [ARCH] (MVP §15 L1067; ADMIN §8 L256) |
| CP-023 process | `nv-stx-provider@cp-023` 512 MiB `MemoryMax`, low CPU weight (SEAM-19 §3.8 preset table); billing share ≤ 256 MiB | [PROPOSED] |
| Producer memory | 65,536 series × ≈ 96 B per core-shard set ≈ 6 MiB per core worst case on the A78AE; counted in the lb/storage presets | [PROPOSED]; measured in DEV-0 fit |
| Intake throughput target | ≥ 5,000 evidence events/s per CP-023 instance on BF3 (to be measured) | [PROPOSED] |
| Monthly close target | Finalize a tenant with 10,000 buckets × 744 hourly intervals × 3 storage meters in ≤ 10 min (to be measured) | [PROPOSED] |

Numbers are engineering acceptance proposals, not measured results [ARCH framing] (MVP §1).

## 9 Stage applicability

| Stage | Frozen | Built | Qualified / evidence | On fsp01 BF3 (B3220, single card) | Needs more hardware |
|---|---|---|---|---|---|
| **M0** | [ARCH] CP-023 ledger/rating identities with the other typed contracts (CPD §6 L248) and initial versioned record/RPC schemas with interface/schema ownership (MVP §21 L1570): §3.27 set, ID kinds, families `0x10`-`0x1F`, evidence v1, `AppendMeterCheckpoint` (OD-BIL-02, SEAM-03 OD-MD-22), route rows, `BIL_*`, `bil.*`, export field registry v1, rating-v1 golden fixtures | `nv-stx-billing` crate and CP-023's pure `billing::model` module (rating-v1) with unit, property and golden tests; CP-023 workstream setup [ARCH] (MVP §21 L1570) | Rating fixtures identical on x86_64 and aarch64 [ARCH basis] (CONF §7 L316); numeric semantics qualified [ARCH] (CPD §6 L248) | Yes: run the pure crate tests on the card's aarch64 userspace (built off card, glibc 2.35); measure counter `add` cost on A78AE | None for this seam's freeze; the M0 stage exit itself also needs a BF4 SKU and DPU-owned disks (MVP §21 L1570; MVP §1 L48), which fsp01 does not provide |
| **DEV-0** | - | [ARCH] CP-023 management slices for raw object operations and recovery (PDE §7 L145; MVP §21 L1560); metering disabled, which is allowed because raw storage need not wait for billing (MVP §21 L1566; PDE §7 L151); kernel capture point and `metering_enabled = false` path present | [ARCH] full-stack resource fit measured (PDE §7 L145), [PROPOSED] including `nv-stx-provider@cp-023`; zero-capture overhead with metering disabled | Yes, development-labelled: XFS on the host-exported NVMe-oF disk does not meet MVP §1 L48 ("own or access the disks without a host storage service"), and on-card resident software (kubelet, OVS, DMS, XLIO) is counted in the fit | A card with DPU-owned NVMe for qualifying evidence |
| **DEV-1** | - | Billing routes visible in OpenAPI/CLI/MCP with honest feature states (`unsupported_feature` until DEV-3); intake/close jobs appear in causal traces | Real API/CLI/MCP calls (PDE §7 L146; MKT §17 L764), no direct database edits [ARCH] (PDE §7 L147, L153) | Yes | - |
| **DEV-2** | - | Broker `MeterCounterSet` series populated and sealed for CP-007/CP-008 work (SEAM-16 §3.25); metering stays disabled, because intake, ledger and rating are built in DEV-3 and an enabled `cp023.metering` consumer without intake would fill the outbox budget (§3.22.1) | Counter emission and sealing checked by unit tests and on the real card (sealed checkpoints inspected, not appended) | Yes | - |
| **DEV-3** | - | [ARCH] CP-023 baseline billing at its M1 scope on the same environment (PDE §7 L148; MVP §21 L1563): evidence capture, LB/storage/broker checkpoints, intake, ledger, closure, reconciliation, rating, invoices, adjustments, credit notes, payment records, exports, CLI | ADMIN §8 item 7 functionally: known-volume workload, retention histories, duplicates/replays, delayed/missing intervals, source restart (service restart = new epoch), rate change, ownership transfer, credits, export outage, 30 Hz loss (ADMIN §8 L255); advisory self-report versus broker counter divergence once intake and rating exist (CT-BIL-24, with SEAM-16 CT-EXT-64); contract changes rerun real consumers, and capabilities the card lacks need suitable actual hardware [ARCH] (PDE §7 L148) | Functional single-node evidence with one LB, one storage and one broker producer, single-member TiKV/PD; development interval override (`LEDGER_INTERVAL_MS` 60 s, checkpoint 10 s, labelled) to keep runs short (no run-length cap applies since D25; runs carry a `card-guard` heartbeat timeout and pull back only on a throttle signal); SEAM-06 development test clock or host-set time because the card has no time sync, so invoices are development-labelled | Multiple producers per namespace; real producer node loss |
| **DEV-4** | - | Multi-card producers and CP-023 placement | Producer and CP-023 failover with consumer fencing; node loss mid-interval produces exactly the expected gaps; multiple LB members behind HAProxy each counting their own requests without double counting [ARCH] (MVP §21 L1564; PDE §7 L149) | No | ≥ 3 independent cards, HAProxy frontend, real fabric, BF4 |
| **M1** | Billing contract frozen for M1 features | [ARCH] CP-023 basic billing/metering (MVP §21 L1571): account/plan/rate administration, durable base meters, scoped usage, invoice drafts/finalization, adjustments, machine-readable exports and payment-reference records (ADMIN §7 L241; CPD §6 L249) | [ARCH] Administrative acceptance suite including billing reconciliation, rate versions, invoice finalization and corrections with lossy telemetry (MVP §18 L1344; ADMIN §8 L255-L256); CPD §6 L269 role/leak tests; MKT §17 L763 | BF3 functional single-node evidence only, development-labelled; it cannot serve as the M1 "combined single-DPU development on qualified BF3" evidence (MVP §21 L1580) because the M1 exit requires "no host storage process" (MVP §21 L1571) and the fsp01 data disk is host-exported NVMe-oF; production-labelled finalization also needs qualified time | 3-4 BF4 nodes with separate/combined roles and 1+N ingress (MVP §21 L1571); a qualified BF3 and a BF4 with DPU-owned disks for the combined single-DPU profile (MVP §21 L1580) |
| **M2** | Any evidence v2 needed for EC and direct-path meters | [ARCH] M2/M3 hardening of the administrative API and CP-023 (MKT §16 L726) and qualified direct cuObject/NIXL acceleration (MVP §21 L1572); [PROPOSED] direct-path egress counted at its canonical point once that acceleration is qualified; EC never changes logical charges; backup egress meter if selected | [PROPOSED] apply the M2 exit gate "bounded backlog under failed destinations" (MVP §21 L1572, stated for backup/telemetry providers) to billing exports; [ARCH] billing with failed destinations (MKT §17 L763) | Functional checks only | Rack-scale EC and direct RDMA clients |
| **M3** | - | [ARCH] scale hardening (MKT §16 L726) | [ARCH] billing close/reconciliation benchmarked under foreground S3 load (ADMIN §8 L256) and 8-64-node operations (MVP §21 L1573); [PROPOSED] producer cardinality at that scale | No | Production BF4 cluster, 8-64 nodes |
| **Later** | - | FF-013 advanced chargeback, ERP/payment/tax connectors over this ledger; M4 marketplace commerce stays separate | [ARCH] no second usage ledger (FUTURE-FEATURES FF-013 L134; FPC §7 L128); native billing independent of marketplace (COV §5 L140) | - | - |

fsp01 notes [PROPOSED unless marked]:

- **Time**: the card has no time sync and boots more than a year behind. Interval boundaries, closure and
  invoice timestamps depend on trusted time, so every DEV run sets time from the host and uses the SEAM-06
  development test clock or a single-source development time policy; all resulting intervals and invoices
  carry `development_clock = true` and cannot be finalized as production (INV-BIL-33).
- **Data disk**: the object pool on `/mnt/kingston1tb` is host-exported NVMe-oF and development-only [ARCH]
  (MVP §1 L48 constraint 3; brief §6); storage meters work functionally on it, but no durability or M1 qualification
  claim follows.
- **No BF4**: every BF4-specific row (M0 SKU baseline, M1 3-4-node profile, M3 production cluster) is out of
  reach on fsp01.
- **Thermal**: runs stay short; the development interval override exists so a full close/rate/finalize cycle
  fits in minutes, not hours.
- **Single card**: one producer of each kind per namespace, one CP-023 instance; producer failover, CP-023
  failover and multi-LB double-counting tests need DEV-4 hardware [ARCH] (PDE §7 L149).
- **Build**: nothing is built on the card; the pure crate and CP-023 are cross-built off card for
  `aarch64-unknown-linux-gnu` (brief §6).

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-BIL-01 | `nv-stx-billing` and the CP-023 billing module contain no `f32`/`f64` (clippy lints plus a source scan); no `HashMap` iteration in `providers/cp-023-admin/src/billing/model/rating/` | unit |
| CT-BIL-02 | `Money`/`UnitPrice` checked arithmetic: currency mismatch, overflow at `10^30`, negation, every rounding mode on ±x.5, ±x.4999…, ±x.5000…1 | unit + property |
| CT-BIL-03 | Exact-number wire forms: canonical strings accepted; JSON numbers, `1e3`, `+1`, `01`, `-0`, excess decimals rejected (`BIL_NUMBER_FORM`, `BIL_PRECISION_EXCEEDED`) | unit + golden-fixture |
| CT-BIL-04 | Currency table loader rejects duplicates, exponents > 4, unknown codes | unit |
| CT-BIL-05 | Every SEAM-07 normalized operation maps to exactly one request class; table and generated code agree | golden-fixture |
| CT-BIL-06 | Evidence v1 encode/decode golden bytes for every body (`LifecycleDelta`, `CounterCheckpoint`, `AttributionTransfer`, `MeteringBoundary` kinds 1-4, `ReconcileDelta`) and transition; `boot_epoch` packs a SEAM-18 `ProducerEpoch`; payload has no field able to hold an object key (schema lint) | golden-fixture |
| CT-BIL-07 | Level integration: random event sets in random arrival order give identical `Q` and `L_close`; worked example of §3.12.1 | unit + property |
| CT-BIL-08 | Intake dedup: replayed lifecycle events, duplicated checkpoints, duplicated batches and crash between admin commit and ack change nothing | unit + real-card |
| CT-BIL-09 | Gap detection: epoch change (higher `boot_seq`) without `final`, equal `boot_seq` with a different `boot_nonce` (`reset_seen`), silent producer, cumulative mismatch, feed reset, restore without levels (OD-BIL-24) each produce the specified gap and `ClosedWithGaps` | unit + real-card |
| CT-BIL-10 | Interval closure waits for the barrier at `t1 + CLOSING_GRACE_MS`, all producers, and qualified time; closes in order per namespace | unit + real-card |
| CT-BIL-11 | Late evidence after close creates one `UsageCorrection` with the derived per-interval quantities; closed rows unchanged | unit + real-card |
| CT-BIL-12 | Rating golden fixtures (including §3.16.3) produce identical lines and digests on x86_64 builder and the aarch64 card | golden-fixture + real-card |
| CT-BIL-13 | Rating property tests: graduated vs volume tiers, included quantities, segment splits at version boundaries, rounding once per line, totals equal Σ lines | unit + property |
| CT-BIL-14 | Rating overflow fails the whole run; previous draft calculation retained | unit |
| CT-BIL-15 | Rate version lifecycle: Draft edits, activation validation, overlap rejection, PATCH of Active rejected, referenced version cannot be deleted | unit + real-card |
| CT-BIL-16 | Repricing after finalization leaves finalized invoices byte-identical and recomputation reproduces their output digest | real-card |
| CT-BIL-17 | Finalization preconditions 1-7 each fail with the specified code when violated, and succeed when met | real-card |
| CT-BIL-18 | Finalization is idempotent under lost responses and process kill at every step; invoice numbers stay gap-free | real-card |
| CT-BIL-19 | Estimate, AcceptGap, TrueUp and Reversal adjustments appear as their own lines and link correctly; nothing is overwritten | real-card |
| CT-BIL-20 | Credit notes cannot exceed the creditable amount; payment status derived from records; no route toggles paid state | real-card |
| CT-BIL-21 | Payment references with Luhn-valid PANs, track markers or CVV-like fields rejected; references redacted in logs/audit | unit + real-card |
| CT-BIL-22 | Ownership transfer mid-interval: old owner charged until `effective_ms`, new owner after, sum continuous; prior intervals unchanged | real-card |
| CT-BIL-23 | Storage charges follow the bucket owner when delegated writers upload; dedup/compression enabled does not change `storage.logical_retained` | real-card |
| CT-BIL-24 | Plugin self-reports differ from broker counters; only broker counters are rated; tenant code cannot submit usage | real-card |
| CT-BIL-25 | Request and egress counting: internal re-dispatch, replica writes, relay legs and repair are not counted; client retries (new `RequestId`) are, per the OD-BIL-22 default; 5xx and `SlowDown` not counted | real-card |
| CT-BIL-26 | Drop, delay, duplicate and reorder all 30 Hz and 1 Hz traffic: no ledger row or invoice changes | real-card |
| CT-BIL-27 | Reserve: fill the outbox budget with CP-023 stopped ⇒ billable writes `SlowDown`, reads/management/recovery continue, no event dropped; restart CP-023 ⇒ recovery without loss | real-card |
| CT-BIL-28 | Producer `StopBillable` under each `MeteringReservePolicy.reads` value; crash during `StopBillable` produces an explicit gap | real-card |
| CT-BIL-29 | External export destination down: export job retries, status visible, S3 latency and KMS lease renewals unaffected | real-card |
| CT-BIL-30 | CP-023 removed or crashed: host management stays ready; billing routes `feature_not_installed`/`provider_unavailable`; no empty successful list | real-card |
| CT-BIL-31 | Role matrix for every billing route: tenant admin, billing viewer, user, delegate, service account, billing admin, super admin, each paired with a permitted same-resource case; every route checks its §3.25 `mgmt:` action ID, and each ID exists in SEAM-14 `actions.v1.json` | real-card |
| CT-BIL-32 | Cross-tenant IDs at every nested level, foreign cursors, filters and export requests leak nothing (same `not_found` shape) | real-card |
| CT-BIL-33 | Exports contain only registry fields; scan output for object keys, names and any field outside the profile | real-card |
| CT-BIL-34 | Plan change returns a grant proposal and changes no ADM limit or plugin privilege | real-card |
| CT-BIL-35 | Billing suspension through the tenant transition: data retained, keys still released, Object Lock enforced (with SEAM-06 CT-LK-25 and SEAM-15 CT-KEY-31) | real-card |
| CT-BIL-36 | Layer check: `nv-stx-billing` absent from the dependency graphs of `nv-stx-kms` and `nv-stx-verifier`; no billing call on S3 or key paths; `nv-stx-billing` contains no pricing, rating, invoice, document or export module (source scan), so the kernel, nv-stx-lb, nv-stx-storage and the extension host link no rating code | unit (xtask) |
| CT-BIL-37 | LB `AppendMeterCheckpoint` rejects foreign namespaces, a `producer_id` that the SEAM-18 assignment records do not map to the authenticated peer's `NodeId` with the checkpoint's kind and index (impersonated producer), a producer kind other than `LbRelay`, oversized parts; returns `Duplicate` on resend | real-card |
| CT-BIL-38 | Unknown evidence version or meter ordinal stops the cursor and blocks closure; no skip | unit + real-card |
| CT-BIL-39 | Tenant deletion requires a closed account; records retained; contact redaction after retention | real-card |
| CT-BIL-40 | Metering enable/disable boundaries: byte baselines from the mapped ADM counters (`0x0001` + `0x0002`, `0x0003`), `storage.versions` baseline equal to `versions + delete_markers` from SEAM-03 `count_bucket_versions` at the barrier (OD-BIL-23 (a), SEAM-03 OD-MD-26, CT-MD-61), disabled range is a `metering-disabled` gap, never zero usage | real-card |
| CT-BIL-41 | Reconciliation discrepancy injected in ADM counters: interval `ClosedWithGaps`, reconciliation proposes corrections, acceptance appends them; a SEAM-21 `ReconcileDelta` becomes a `Reconciliation` proposal and changes no level until accepted | real-card |
| CT-BIL-42 | Development clock and development interval labels propagate to intervals and invoices; production finalization refused | real-card |
| CT-BIL-43 | Multi-producer: two LB members and one storage node checkpoint the same namespace; LB failover mid-interval; totals equal the known workload | multi-card |
| CT-BIL-44 | CP-023 failover with fencing during intake and during finalization; no double application | multi-card |
| CT-BIL-45 | Billing close and reconciliation under sustained foreground S3 load meet the §8 targets without starving S3, quorum or repair | multi-card |
| CT-BIL-46 | ID registry: every BIL prefix (`ba`, `bn`, `rt`, `vr`, `pa`, `ix`, `aj`, `cd`, `py`, `bx`, `rn`, `bg`, `uc`, `et`, `bc`) is unique across the SEAM-02 registry including every seam's rows, and text forms round-trip | unit |
| CT-BIL-47 | Statement projection for a period equals the finalized invoices, credit notes and payment records of that period and its derived amount due; no writable field | unit + real-card |

## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 WS (`SEAM-01-workspace-crates.md`) | Crate `nv-stx-billing` at L1 (OD-WS-08), holding only shared types (rating stays in CP-023, §3.2); L1 same-layer edge `nv-stx-billing` → `nv-stx-telemetry`, listed in SEAM-01 §3.3 and `layers.toml` (it carries the §3.9 re-export); CP-023 is a `process` provider that receives IDs through a kernel allocation capability (SEAM-01 §3.5); as a provider it owns no seam: `providers/cp-023-admin` keeps `seams-owned = []` and lists "SEAM-25" in `seams-consumed` (§3.2; SEAM-01 §3.2, §3.8, CT-WS-34) | layering, `seams-owned`/`seams-consumed` metadata |
| SEAM-02 DM (`SEAM-02-domain-model.md`) | ID kinds `0x0090`-`0x009E`, issuer CP-023, kernel-minted (§3.4; INV-DM-32, OD-DM-17, OD-DM-20); scope and principal types | `TypedId`, `PrincipalId`, `NodeId` |
| SEAM-03 MD (`SEAM-03-metadata-store.md`) | Stores families `0x10`-`0x1F`; outbox class `metering.evidence`; class-filtered mandatory consumer; LB adapter append `AppendMeterCheckpoint`, defined in SEAM-03 §3.16's closed `LbAdapterRequest` set (OD-BIL-02, OD-MD-22) | `AdminDomain`, `read_outbox`, `ack_outbox`, `recovery_barrier`, `count_bucket_versions` (`MeteringReconcile`; SEAM-03 OD-MD-26, paired with OD-BIL-23 (a)), value header, `schemas/rpc/md-lb-adapter.v1.proto` |
| SEAM-05 IO (`SEAM-05-object-io-protocol.md`) | Billable transitions capture evidence in their commit; SEAM-05 §3.28 emits `metering.evidence` with the SEAM-25 §3.8 payload; part-commit evidence pending OD-BIL-16 | transition list §3.8 |
| SEAM-06 LK (`SEAM-06-locking-fencing.md`) | Trusted time and time quality; suspension never bypasses Object Lock | `TimeQuality`, test clock, INV-LK-46 |
| SEAM-07 S3 (`SEAM-07-s3-api.md`) | Normalized operation names for request classes; billing outage never affects S3 | request-class table |
| SEAM-08 RPC (`SEAM-08-lb-storage-rpc.md`) | Carries nv-stx-lb counter checkpoints only, as the opaque `parts` of C2 `AppendMeterCheckpoint` (method 7, feature bit 14; SEAM-03 §3.16); all other evidence travels through the outbox | C2 method 7, checkpoint size versus `max_frame_body` (OD-RPC-19) |
| SEAM-09 TR (`SEAM-09-data-transport.md`) | Canonical counting points of transfers | byte bases |
| SEAM-11 TOP (`SEAM-11-cluster-topology.md`) | `topology_generation` in checkpoints; producer identities by node | `NodeId` |
| SEAM-13 ID (`SEAM-13-service-identity.md`) | Producer identity checks for appends; CP-023 service identity; SEAM-13 owns the `EvidenceSource` trait (device evidence collection), so this seam's enum is `MeterEvidenceSource` | admitted service identities |
| SEAM-14 AUZ (`SEAM-14-authn-authz.md`) | Billing `mgmt:` actions (§3.25, SEAM-14 §3.9 grammar, generated from SEAM-17 operation names) and billing roles | `system.billing-admin`, `tenant.billing-viewer` |
| SEAM-15 KEY (`SEAM-15-key-provider.md`), SEAM-22 KMS (`SEAM-22-kms-service.md`) | Billing never a key dependency; KMS rejects billing/licensing reasons for revocation | INV-KEY-23, CT-KEY-31; INV-KMS-21, CT-KMS-23 |
| SEAM-16 EXT (`SEAM-16-plugin-extension.md`) | Broker counters for plugin work (SEAM-16 §3.25: `ext.invocations`, `ext.cpu_ms`, `ext.output_bytes`, `ext.egress_bytes` feed `plugin.*`); advisory self-reports (INV-EXT-61, CT-EXT-64); product dispatch ABI for CP-023; `RepresentationId` prefix `rv` forced the BIL prefix change (§3.4) | `ext.*` counters, `nv-stx.mgmt-handler.v1` |
| SEAM-17 MGT (`SEAM-17-management-api.md`) | Routes, dispatch, operations, CLI | §3.25 rows |
| SEAM-18 TEL (`SEAM-18-telemetry-audit.md`) | `bil.*` audit kinds, display metrics; streams never evidence; owns producer identity, epoch and the assignment mapping the broker checks, re-exported by `nv-stx-billing` (§3.9) | audit envelope, `ProducerId`, `ProducerKind`, `ProducerEpoch` (OD-TEL-11) |
| SEAM-19 DEP (`SEAM-19-deployment-runtime.md`) | `nv-stx-provider@cp-023` placement and budget; `metering_enabled` in desired config | presets |
| SEAM-20 ERR (`SEAM-20-errors-retries.md`) | Domain `0x19`; backoff profiles `bil.export` (SEAM-20 §3.12) and requested `bil.background` (§6) | `BIL_*` |
| SEAM-21 ADM (`SEAM-21-admission-quotas.md`) | Committed-use counters `0x0001`-`0x0003` as reconciliation inputs (mapping §3.13); ownership-transfer reservations; overload mapping of reserve backpressure; SEAM-21 §3.9.2-§3.9.4 emit this seam's bodies (`LifecycleDelta`, `AttributionTransfer`, `ReconcileDelta`) and follow `MAX_UNACKED_CHECKPOINTS` (OD-BIL-18, OD-BIL-19 closed in draft); owner of the `nv-stxctl usage get` verb for `/usage` | dimensions, `SlowDown` mapping, `QuotaReconciliationId` |
| SEAM-23 CON (`SEAM-23-console-distribution.md`) | Console stores no billing data; its ID prefixes `gp` and `cn` forced the BIL prefix change (§3.4) | prefix uniqueness |
| SEAM-24 BAK (`SEAM-24-backup-recovery.md`) | ID range split; restore promotion appends `MeteringBoundary` kind `Restored` (levels per OD-BIL-24); billing records in infrastructure recovery | `0x0080`-`0x008F` vs `0x0090`-`0x009F`, `RestoreId` |
| SEAM-26 NVP (`SEAM-26-nvidia-platform.md`) | Vendor telemetry never billing evidence | NVI §3 L132 |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-BIL-01 | Split of the SEAM-02 BAK/BIL ID range and prefixes | (a) BAK `0x0080`-`0x008F`, BIL `0x0090`-`0x009F`; (b) interleaved | Interim (M0 freeze, 6 November 2026): (a), matching the KEY/KMS split; SEAM-02 §3.2 already records the rows (OD-DM-20), to be confirmed with SEAM-24 OD-BAK-14 at the freeze | M0 (with SEAM-24, SEAM-02) |
| OD-BIL-02 | How nv-stx-lb counter checkpoints become durable | (a) write-only `AppendMeterCheckpoint` on the CP-019 LB adapter; (b) CP-023 pulls via each card's agent and the service control channel; (c) relay through nv-stx-storage on a new non-S3 message | Interim (M0 freeze, 6 November 2026): (a): one bounded write, no read, scoped by ServiceAssignment; keeps the LB without DB credentials; needs a SEAM-03 change, recorded there as OD-MD-22 (SEAM-03 §3.16 owns the `LbAdapterRequest` definition) | M0 (with SEAM-03, SEAM-08) |
| OD-BIL-03 | Ledger interval length | 1 h; 1 day; configurable | Interim (M0 freeze, 6 November 2026): 1 h fixed per release (finer effective dates, bounded rows); reconsider at M3 scale tests | M0 |
| OD-BIL-04 | Month in pricing units | fixed 730 h; calendar month | Interim (M0 freeze, 6 November 2026): fixed 730 h; calendar presentation can be added as a display unit | M0 |
| OD-BIL-05 | Which 4xx responses are billable requests | none; authenticated 4xx except 403/429; all | Interim (M0 freeze, 6 November 2026): authenticated 4xx except 403 and 429, published in the request-class table | M0 |
| OD-BIL-06 | Retroactive rate versions inside an open (unfinalized) period | forbid; allow with explicit flag and audit | Interim (M0 freeze, 6 November 2026): forbid in M1; revisit with FF-013 | M0 |
| OD-BIL-07 | Default retention of billing records | 7 years; configurable minimum only | 2,557 days default, minimum 400 days, configurable per deployment | M1 |
| OD-BIL-08 | Outbox headroom for capacity-reducing operations when the billable reserve is full | reserve 10% of the namespace outbox budget; no reserve | Interim (M0 freeze, 6 November 2026): reserve 10% for deletes/aborts and management events, so capacity can still be reduced | M0 (with SEAM-03, SEAM-21) |
| OD-BIL-09 | Package-declared plugin units (commercial packages) | broker counters only in M1; admitted metering provider in M1 | broker counters only in M1; package units advisory until an admitted metering provider is specified | M1 |
| OD-BIL-10 | Invoice numbering | gap-free counter per prefix; random | Interim (M0 freeze, 6 November 2026): gap-free counter per prefix, assigned in the finalization transaction | M0 |
| OD-BIL-11 | Class-filtered outbox consumer and family-restricted reads for CP-023 | broker-side class filter and purpose-restricted reads; CP-023 reads all events | Interim (M0 freeze, 6 November 2026): broker-side filter; requires SEAM-03 consumer registration fields `class_filter`, `max_evidence_version` and purpose `MeteringReconcile` | M0 (with SEAM-03) |
| OD-BIL-12 | `schema_id` allocation for BIL record bodies | `0x1900`-`0x19FF`; a SEAM-03-managed registry | Interim (M0 freeze, 6 November 2026): `0x19xx` (seam number as high byte) unless SEAM-03 adopts a registry first | M0 (with SEAM-03) |
| OD-BIL-13 | Display aliases (tenant/bucket/principal names) in exports | default off; default on | off; opt-in per export, scope-checked, never for restricted namespaces | M1 |
| OD-BIL-14 | Recurring fees on mid-period plan change | full fee by plan at period start; daily proration | Interim (M0 freeze, 6 November 2026): full fee by plan at period start in rating-v1; proration would be rating-v2 | M0 |
| OD-BIL-15 | Personal data in billing contacts after retention | redact; delete record | redact contact fields, keep IDs and amounts | M1 |
| OD-BIL-16 | Kernel capture point for staged parts (SEAM-05 lists outbox events only for complete/abort) | add evidence to the part-commit transaction; sample ADM staged counters | Interim (M0 freeze, 6 November 2026): evidence in the part-commit transaction (exact integration); SEAM-05 adds the transition | M0 (with SEAM-05) |
| OD-BIL-17 | Time stamp of lifecycle evidence | trusted time at transaction begin plus closing grace; commit timestamp from the pinned TiKV/PD (an earlier SEAM-21 draft sketched `at_tso_ms`; SEAM-21 §3.9.3 now uses `effective_ms` and leaves the mapping to this OD) | Interim (M0 freeze, 6 November 2026): trusted time at begin with `CLOSING_GRACE_MS`; whether and how a TiKV/PD commit timestamp maps to wall-clock time is a vendor behaviour to qualify in M0 against the pinned TiKV/PD release before any change | M0 (with SEAM-06, SEAM-21) |
| OD-BIL-18 | Who defines the `metering.evidence` payload and what CP-023 consumes. An earlier SEAM-21 §3.9.3 draft sketched a flat event (`event_id` from `CommitId` + dimension, `at_tso_ms`, `cause` including `reconcile`); this seam defines `MeteringEvidence` v1 (§3.8-§3.9, §3.21) consumed through a class filter | (a) BIL owns the payload (`metering-evidence.v1.proto`); SEAM-21 emits it, using the `ReconcileDelta` body for its quota reconciliation, which intake applies as a linked `UsageCorrection` proposal, never as a silent level change; (b) ADM owns a flat payload and BIL adapts; (c) both coexist | Closed (cross-seam reconciliation, 31 Oct 2026): (a). SEAM-05 §3.28 lists CP-023 only for `metering.evidence` with the §3.8 payload; SEAM-21 §3.9.2-§3.9.3 defines no payload of its own and emits `LifecycleDelta`, `AttributionTransfer` and `ReconcileDelta`, now defined in §3.8 | Confirm at M0 (with SEAM-21, SEAM-03) |
| OD-BIL-19 | Bound on unacknowledged LB counter checkpoints. An earlier SEAM-21 §3.9.4 draft let the LB hold "at most one unacknowledged interval"; this seam allows `MAX_UNACKED_CHECKPOINTS` = 16 per namespace (§3.9, §3.22) | (a) 16 sealed checkpoints or 15 min, then `StopBillable`; (b) 1, then `StopBillable` | Closed (cross-seam reconciliation, 31 Oct 2026): (a); SEAM-21 §3.9.4 now states `MAX_UNACKED_CHECKPOINTS` (16) or `MAX_UNACKED_AGE_MS` (15 min), then `StopBillable` (OD-ADM-17) | Confirm at M0 (with SEAM-21) |
| OD-BIL-20 | Billing periods. [ARCH] super administrators manage billing periods (ADMIN §7 L222); this seam fixes `BillingCycle::CalendarMonthUtc` | (a) calendar month UTC only in v1; super administrators manage periods through draft creation, recalculation, finalization and account terms; (b) per-account anchor day or custom period boundaries aligned to `LEDGER_INTERVAL_MS` | Interim (M0 freeze, 6 November 2026): (a) for M1, keeping `BillingCycle` an append-only enum so (b) can be added without changing rating-v1 inputs (`BillingPeriod` is already `[start_ms, end_ms)`) | M0 |
| OD-BIL-21 | Tenant "statements" (ADMIN §7 L222, L226) | (a) a read-only projection: `GET T/billing/account?period=YYYY-MM`; (b) a separate `T/billing/statements` collection with its own records | Interim (M0 freeze, 6 November 2026): (a): no new stored record or route family; the projection is derived from finalized documents | M0 (with SEAM-17) |
| OD-BIL-22 | Billability of client retries. ADMIN §7 L233 says "deduplicate retries/events by durable IDs" and "do not double-count backend replicas, retries, internal cross-rack traffic and client egress as the same billable unit"; it does not say whether "retries" covers a client that resends a request. MVP §16 L1131 (completed retried transfers consume payload traffic again) is a telemetry rule | (a) every terminal external request counts, including client retries, and its completed payload bytes count again; (b) deduplicate client retries that carry the same idempotency token | Interim (M0 freeze, 6 November 2026): (a): no durable ID links two client requests (each gets a new `RequestId`), and S3 has no general request idempotency token; internal retries and re-dispatch are never counted (§3.7, CT-BIL-25) | M0 |
| OD-BIL-23 | Source of `storage.versions` levels, which ADM does not count (ADM `object_count` is opt-in and excludes delete markers, SEAM-21 §3.4, OD-ADM-13) | (a) opening level at metering enable from a bounded broker-side per-bucket count of versions and delete markers at the barrier (counts only, purpose `MeteringReconcile`, through SEAM-03 `count_bucket_versions`), attribution transfers moved from the ledger's own level state, and no ADM reconciliation for this meter; (b) SEAM-21 adds a non-opt-in stock dimension counting versions and delete markers, used for baseline, transfer and reconciliation like the byte counters | Interim (M0 freeze, 6 November 2026): (a) for M1: no new per-commit counter. The broker count is SEAM-03 `count_bucket_versions` under `MeteringReconcile`, recorded there as OD-MD-26 with the same default (a); if this OD closes as (b), OD-MD-26 closes as (b) and SEAM-03 removes `count_bucket_versions` in the same change. (b) would be a new request to SEAM-21 | M0 (with SEAM-21, SEAM-03) |
| OD-BIL-24 | Storage levels after a restore promotion. SEAM-24 does not restore the ADM counter families `0x60`-`0x63`, which SEAM-21 reconciles after promotion (SEAM-24 §3.7.4), so the promotion transaction holds no reconciled levels for `MeteringBoundary` kind `Restored` | (a) SEAM-24's promotion supplies per-bucket levels computed from the staged records (logical bytes and version counts only) in `levels`; (b) `levels` stays empty: intake records a `restore-rebaseline` gap for the namespace's storage meters from promotion until CP-023 re-runs the §3.13 baseline at the first barrier after SEAM-21's post-promotion reconciliation; a `ReconcileDelta` whose snapshot precedes that baseline is kept in the provenance log without a correction proposal | Interim (M0 freeze, 6 November 2026): (b): no new SEAM-24 computation, and an explicit gap instead of guessed levels | M0 (with SEAM-24, SEAM-21) |

The architecture itself is not self-inconsistent on billing. It is ambiguous on one point, whether client
retries are billable (OD-BIL-22). OD-BIL-01 to OD-BIL-17, OD-BIL-20, OD-BIL-21, OD-BIL-23 and OD-BIL-24 are gaps
the plans leave to implementation. OD-BIL-18 and OD-BIL-19 recorded conflicts between seam drafts; both are closed
in draft and need confirmation at the M0 freeze.

## 13 Change protocol

When this seam changes, the following change together in one commit or pull request (router skill
`nv-stx-seams`, guarding skill `.claude/skills/nv-stx-seam-billing-metering/SKILL.md`):

1. This document: bump **Version**, add a Changelog line, update affected INV/CT/OD rows (IDs are append-only;
   retired IDs are marked "Retired").
2. `crates/nv-stx-billing/`: `SEAM_VERSION`, the affected modules, generated tables; and
   `providers/cp-023-admin/src/billing/model/` (pricing, rating engines, invoices, documents, exports).
3. `schemas/records/bil/` (`meters.v1.toml`, `request-classes.v1.toml`, `currencies.v1.toml`,
   `families.v1.toml`, `*.proto`, `export-fields.v1.toml`, `export-manifest.v1.schema.json`, `fixtures/`) and
   `schemas/errors/bil.v1.toml`.
4. `providers/cp-023-admin/src/billing/` and every enforcement point carrying `// SEAM-25 INV-BIL-NN:`
   (find them with `grep -rn "SEAM-25"`), including `kernel::resources`, nv-stx-lb request counting, the
   extension broker counters and the CP-019 append handler.
5. Neighbour artefacts owned elsewhere, through their own seam's change protocol: SEAM-01 §3.3 same-layer
   allowlist and `layers.toml` (`nv-stx-billing` → `nv-stx-telemetry`), SEAM-02 ID rows, SEAM-03
   family/consumer/adapter changes (`schemas/rpc/md-lb-adapter.v1.proto`; the OD-BIL-23 broker count `count_bucket_versions`, SEAM-03 OD-MD-26), SEAM-05
   transition list (OD-BIL-16), SEAM-21 §3.4 dimension codes used by §3.13 and §3.9.2-§3.9.4 (`ReconcileDelta`,
   counter bounds), SEAM-24 promotion (`Restored` boundary, OD-BIL-24), SEAM-14 role action sets in `mgmt:` IDs,
   SEAM-17 route registry, operation names and OpenAPI, SEAM-18 `audit-kinds.v1.yaml`, `ProducerKind` and
   `ProducerEpoch` (a new billing producer kind is added there first), SEAM-20 registry review and backoff profile
   `bil.background`, SEAM-21 overload mapping.
6. Real consumers rerun: CT-BIL tests at their levels plus the DEV-3 billing scenarios in
   `tests/scenarios/bil/` [ARCH] (contract changes rerun real consumers, PDE §7 L148).
7. [ARCH] Section 4-level contract changes also update the architecture plan and companion contracts in the
   same change (MVP §4 L349). This document does not edit `PLANS/architecture/*.md`; it records the need in
   Open decisions until the architecture owner makes that edit.

## 14 Source trace

| Requirement or statement | Citation |
|---|---|
| Zero-plugin host; removing CP-023 never removes the API to reinstall it | MVP §1 L14 |
| Full administrative API in M1; CP-023 implements billing/metering through existing authority and metadata | MVP §1 L28; MVP §23 L1708 |
| Core produces scoped events/counters; kernel owns emission and spool | MVP §3 L171; MVP §16 L1085 |
| `nv-stxctl` uses the same management API; `billing` and `usage` command groups | MVP §3 L173; MVP §15 L1077 |
| Charge retained versions and staging; reduction does not bypass logical quotas; physical usage separate | MVP §6 L456; ADMIN §6 L212 |
| Quota reservation and counters in shared metadata | MVP §6 L458 |
| Quota and usage records: reservations, grants, committed use, reconciliation generations | MVP §6 L481 |
| BlueField must own or access the disks without a host storage service (fsp01 data disk does not) | MVP §1 L48 |
| LB has no DB credential or arbitrary query interface | MVP §12 L880 |
| Namespace-private transactional outbox | MVP §14 L1005 |
| Super admins manage billing; tenant admins inspect billing and edit contacts | MVP §15 L1041-L1042; ADMIN §2 L80-L81; ADMIN §7 L222 |
| Billing records in protected administrative domains; pricing not editable via tenant configuration | MVP §15 L1065 |
| Meter from durable lifecycle/outbox events and acknowledged counters; streams are not a ledger; rate outside I/O; explicit currency; external outages not synchronous | MVP §15 L1067 |
| Transfer byte bases, canonical accounting points, counter epochs/sequences | MVP §16 L1127-L1135 |
| No TiKV polling or message per I/O for counters | MVP §16 L1163 |
| Acceptance: billing reconciliation, rate versions, finalization, corrections with lossy telemetry | MVP §18 L1344 |
| CP-023 extends the management API through CP-019 and product authority | MVP §20 L1478; CPD intro L9; PCFG §1 L15 |
| DEV stages, early raw storage need not wait for billing, M0 schemas, M1 basic billing, M2/M3 gates | MVP §21 L1560-L1573; PDE §7 L145-L151 |
| M4 public commercial marketplace separate; combined single-DPU development on qualified BF3/BF4 mandatory in M1 | MVP §21 L1574, L1580 |
| Requirement coverage row for administrative API and CP-023 billing | MVP §22 L1662 |
| No database/daemon per tenant or billing account | ADMIN §1 L17 |
| Host journal holds no billing ledger | ADMIN §1.1 L36; PCFG §1 L15 |
| Unavailable features reported explicitly, never empty success | ADMIN §1.1 L42 |
| Billing roles never imply data rights | ADMIN §2 L87 |
| Narrower billing roles | ADMIN §2 L89 |
| User deletion keeps consumed charges | ADMIN §2 L91; ADMIN §6 L212 |
| OpenAPI, IDs/revisions, no mass assignment, If-Match/idempotency, operations, errors, audit | ADMIN §3 L95-L106 |
| Immutable evidence/metering records read-only; explicit action endpoints | ADMIN §4 L134 |
| Hierarchy and attribution; publish the rule per dimension | ADMIN §6 L206, L212 |
| Only enforced dimensions exposed | ADMIN §6 L210 |
| Ownership transfer at a recorded boundary | ADMIN §6 L218 |
| Billing routes; system billing integration settings | ADMIN §7 L224-L231; COV §6 L175 |
| Reserved FF-013 routes `T/billing/allocations`, `/reports`, `/v1/system/billing/integrations` | COV §6 L175 |
| Super administrators manage billing periods; tenant administrators inspect statements and edit contacts or references | ADMIN §7 L222 |
| Evidence, dedup, gaps, provisional/closed, storage integral, no double count, advisory plugin usage | ADMIN §7 L233 |
| Meter definition fields, fixed-point, entitlements distinct from authorization, effective-dated repricing | ADMIN §7 L235 |
| Watermark and immutable inputs at finalization; estimates as adjustments; append-only histories; tenant deletion | ADMIN §7 L237 |
| Outside commit transactions; bounded queues; reserve behaviour; suspension rules | ADMIN §7 L239 |
| M1 scope; no card secrets; approved fields only | ADMIN §7 L241 |
| M0 freeze of action/resource matrix and schemas; marketplace commerce separate | ADMIN §8 L245 |
| Billing acceptance evidence; close/reconciliation under load | ADMIN §8 L255-L256 |
| Process boundary for product handlers | CPD §1 L45; MKT §3 L74 |
| CP-023 billing scope, kernel/provider split, test list, removal behaviour | CPD §4 L163 |
| CP-023 uses the same scoped interfaces; no undocumented privileges | CPD §5 L234 |
| M0 freezes CP-023 ledger/rating identities; M1 ships the baseline ledger | CPD §6 L248-L249 |
| No billing export leaks another scope; stable meter identities; recorded rate versions | CPD §6 L269 |
| CP-023 product/tenant administration, metering, rating and billing; no second authority | MKT §3 L129; MKT §9 L289, L306 |
| Approved aggregate counts; no object names in billing exports; license expiry limits | MKT §13 L669 |
| M1 delivery and M2/M3 hardening of CP-023; acceptance: replay-safe metering, deterministic rating, immutable final invoices, no external marketplace/payment dependency | MKT §16 L720, L726 |
| Billing acceptance with duplicate/replayed/late events and failed destinations | MKT §17 L763 |
| API-B25 native billing and metering | COV §2 L57 |
| CP-023 coverage row | COV §4 L123 |
| Marketplace entitlements independent of native billing | COV §5 L140; COV §7 L196 |
| Namespace economics consumes CP-023 usage | COV §8 L209 |
| UDP data never creates billing authority; approved accounting aggregates | COV §9 L230 |
| Billing administration reused by the confidential phase; owner-authorized aggregates | CONF §5.6 L241-L245; CONF §15.1 L617 |
| Formats identical across Arm64 and x86_64 | CONF §7 L316 |
| Full billing not a prerequisite of the first loop | PDE §7 L151 |
| Client retries: retries deduplicated and not double-counted (ambiguous for client retries, OD-BIL-22) | ADMIN §7 L233; MVP §16 L1131 (telemetry basis) |
| Unsupported feature is a distinct error | ADMIN §3 L102 |
| Console registry stores associations and rollout records, not customer-object data | DIST §6 L151 |
| Billing rating and workflows in CP-023; kernel keeps identity, reservations, publication and audit guards | CPD §4 L163; MVP §23 L1708 |
| FF-013 consumes the existing ledger; no second metering authority | FPC §7 L128; FUTURE-FEATURES FF-013 L130-L134 |
| Vendor telemetry is not a billing acknowledgment | NVI §3 L132; NVI §6 L176 |
| Native billing became an M1 requirement on 30 October 2026 | CHECK preamble L13 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-25/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | initial draft for the M0 freeze. |
| 0.1 | 31 October 2026 | (verification pass, same version): citations re-checked against the architecture. ID prefixes `rv`/`gp`/`cn` replaced by `vr`/`bg`/`cd` (collisions with SEAM-16 and SEAM-23; CT-BIL-46); telemetry-only rules (MVP §16 L1133, L1163; FPC §4.1 L64) retagged [ARCH basis]; tenant billing-action rule restated as "without an explicit granted billing action" (ADMIN §7 L222); append-only, tenant-deletion, entitlement and verifier invariants split into [ARCH] and [PROPOSED] parts; SEAM-19 and SEAM-18 section references corrected; request classes mapped to all 37 SEAM-07 `S3OperationId` codes; `MeterDefinition.sources` made plural; checkpoint parts bounded to 52 × 16 KiB to fit the SEAM-03 transaction bound; error retry classes aligned with SEAM-20 and `BIL_NOT_INSTALLED`/`BIL_PROVIDER_UNAVAILABLE` listed; stage table made explicit about the host-exported NVMe-oF disk, the missing BF4 and the M2 claims; reserved FF-013 routes, statements (OD-BIL-21), billing periods (OD-BIL-20) and cross-seam conflicts with SEAM-05/SEAM-21 (OD-BIL-18, OD-BIL-19) added. |
| 0.1 | 31 October 2026 | cross-seam audit fixes (same version, no IDs renumbered). Own `ProducerId { node, service, slot }` and `ProducerService` deleted: `nv-stx-billing` re-exports SEAM-18 `ProducerId`/`ProducerKind` (SEAM-02 ID kind `0x00A0` `tp`); billing producers map to `LbRelay`, `StorageWorker` and `ExtensionHost`; `CounterCheckpoint` carries `bytes producer_id = 1` plus the kind and index the broker uses to recompute it from the authenticated peer's `NodeId` (§3.9, §3.10, §7, §3.27, CT-BIL-37). Enum `EvidenceSource` renamed `MeterEvidenceSource` (collided with the SEAM-13 `EvidenceSource` trait). The re-declared `LbAdapterRequest` replaced by prose pointing to SEAM-03 §3.16 and OD-MD-22 (OD-BIL-02 kept). Schema path `schemas/rpc/md-lb-adapter-v1.proto` corrected to `md-lb-adapter.v1.proto` (SEAM-01 §3.18). |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: BIL IDs issued by CP-023 and kernel-minted, CP-019 only inserts (SEAM-02 INV-DM-32, OD-DM-17/20; SEAM-01 §3.5; SEAM-03 INV-MD-59), range sentence follows SEAM-02 §3.2; `MeteringBoundary` (kinds 1-4), `BucketLevels` and `ReconcileDelta` (oneof 6) defined, intake turns `ReconcileDelta` into an accepted-only `Reconciliation` proposal; §3.13 and §3.21 map `storage.logical_retained` to ADM `0x0001` + `0x0002` and `storage.staged` to `0x0003`, `storage.versions` excluded from ADM reconciliation; `boot_epoch` is the packed SEAM-18 `ProducerEpoch` and the broker checks `ProducerId` against the SEAM-18 assignment records (no hash derivation); rating, pricing, invoices, documents and exports moved from `nv-stx-billing` to CP-023 `billing::model` (CPD §4 L163; CT-BIL-36); billing actions respelled `mgmt:` + SEAM-17 operation name (SEAM-14 §3.9); `/recalculate`, `/content` tagged [PROPOSED]; `nv-stxctl usage get`; usage page ≤ 500; export backoff = SEAM-20 `bil.export`, `bil.background` requested; telemetry edge cited to SEAM-01 §3.3 (requested); [ARCH] overreach retagged (client retries, egress exclusions, INV-BIL-06/09/39/40, §3.6 unsupported rule, §3.14 tenant reads, precondition 4) and citations fixed (MVP L1067, DIST §6 L151, COV §11 L251, §3.16.1/§3.16.3, PDE §7 L151); DEV-2 leaves metering disabled, CT-BIL-24 moved to DEV-3; stale SEAM-05/SEAM-21 drift text removed; OD-BIL-18 and OD-BIL-19 closed in draft (a); OD-BIL-01 and OD-BIL-17 text updated; OD-BIL-22 (client retries), OD-BIL-23 (`storage.versions` source) and OD-BIL-24 (restored levels) added |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 1, same version): the OD-BIL-23 (a) broker count is SEAM-03 `count_bucket_versions` (`BucketVersionCount`) under `MeteringReconcile`, recorded there as OD-MD-26 with the same default; §1.3, §3.13 Baseline and Read path rows, §7, CT-BIL-40, §11 SEAM-03 row, §12 OD-BIL-23 and §13 updated. No ID renumbered. |
| 0.1 | 31 October 2026 | Cross-seam adjudication (SEAM-14 OD-AUZ-09): the §3.25 action-ID sentence cites the SEAM-14 form `mgmt:` + `OperationName` and the SEAM-17 §3.2 spelling instead of a `mgmt:<resource-path>.<verb>` grammar; no action ID changed. |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: §3.10 `AppendMeterCheckpoint` mirrors SEAM-03 §3.16 (`producer_id`, `producer_kind` = `LbRelay`, `producer_index`, idempotent on `(producer_id, boot_epoch, seq)`, SEAM-08 C2 method 7); §11 SEAM-08 row now carries LB counter checkpoints as opaque C2 `parts` (feature bit 14, `max_frame_body` OD-RPC-19); §3.4 mint sentence follows SEAM-02 OD-DM-17 default (c) (`[mint.kinds]` limits `nv-stx-verifier` and `nv-stx-console`; only `nv-stx-kernel` draws BIL kinds); OD-BIL-23 broker count `count_bucket_versions` (SEAM-03 OD-MD-26); §3.25 action-ID form `mgmt:` + `OperationName` (SEAM-14 OD-AUZ-09). No ID renumbered or reused. |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 2, same version): every citation of the SEAM-03 OD paired with OD-BIL-23 for `count_bucket_versions` now reads SEAM-03 OD-MD-26, the number SEAM-03 §12 and the registry assign. This covers the §1.3 SEAM-03 row, the §3.13 Baseline and Read path rows, §7, CT-BIL-40, the §11 SEAM-03 row, the §12 OD-BIL-23 default and coupling clause (which now also states that SEAM-03 removes `count_bucket_versions` if OD-BIL-23 closes as (b), as SEAM-03 OD-MD-26 says), §13 item 5, and the two round-1 changelog rows above, corrected in place. The earlier number was SEAM-03's `PolicyGuardKey`/`PolicyGuardSet` type-home OD, which BIL does not depend on. No BIL ID, default or rule changed. |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 2; no ID renumbered or reused): the §3.10 `AppendMeterCheckpoint` mirror now reads `producer_kind: u8` (the SEAM-18 `ProducerKind` code, 1 = `LbRelay`), as in SEAM-03 §3.16. `nv-stx-billing` still re-exports `ProducerKind`, and `CounterCheckpoint.producer_kind` stays `uint32`. |
| 0.1 | 31 October 2026 | Cross-seam convergence round 2: SEAM-03 OD-MD-26 cited for the OD-BIL-23 broker count `count_bucket_versions` throughout; §3.10 `AppendMeterCheckpoint` mirror carries `producer_kind` as a plain `u8` (SEAM-18 `ProducerKind` code 1 = `LbRelay`), so `nv-stx-metadata` needs no `nv-stx-telemetry` edge. No ID renumbered or reused. |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 3; no ID, OD, code, wire field or edge changed): the §3.2 dependency rule now states that SEAM-01 §3.3 and `layers.toml` list the L1 edge `["nv-stx-billing", "nv-stx-telemetry"]` and that SEAM-18 §3.3 lists `nv-stx-billing` as a consumer. It was formerly worded as a pending request. The rule also notes that `CounterCheckpoint.producer_kind` is `uint32` only as the protobuf encoding of the SEAM-18 code. SEAM-18 §3.18 no longer cites `CounterCheckpoint` as a crate without the edge. |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 3, same version): `providers/cp-023-admin` owns no seam. Its `Cargo.toml` keeps `seams-owned = []` and lists "SEAM-25" in `seams-consumed` with SEAM-02, -03, -14, -17, -18, -20 and -21, as SEAM-01 §3.2, §3.8 and CT-WS-34 require for every `provider`-role crate (README §6). The §3.2 rule formerly put "SEAM-25" in its `seams-owned`, which `check-seams` rejects. `crates/nv-stx-billing` stays the only crate with `seams-owned = ["SEAM-25"]`. Updated: the header 'Owning crates' row, the §3.2 rule and the §11 SEAM-01 row; the guarding skill and its checklist follow. No ID added, renumbered or reused; no OD added. |
| 0.1 | 31 October 2026 | Cross-seam convergence round 3: §3.2 telemetry-edge rule states the edge as listed in SEAM-01 §3.3, `layers.toml` and SEAM-18 §3.3 (no longer a request) and `CounterCheckpoint.producer_kind` `uint32` as protobuf encoding only; §11 SEAM-01 row calls the edge listed; `providers/cp-023-admin` keeps `seams-owned = []` and lists SEAM-25 in `seams-consumed` (header 'Owning crates' row, §3.2 rule, §11 SEAM-01 row; SEAM-01 §3.2, §3.8, CT-WS-34). No ID, OD, code, wire field or crate edge changed. |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): the §9 DEV-3 interval-override note follows D25 (`card-guard` heartbeat, throttle-signal pull-back, no run cap); the off-card glibc 2.35 build target is unchanged; version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | Dependent change for SEAM-18 0.2 (OD-TEL-11, lane nv-stx3): the §3.9 `ProducerEpoch` sketch comment now calls `boot_seq` a per-producer-process counter persisted on the node (SEAM-18 §3.18), not a per-node counter. `boot_epoch` packing, gap rules and wire fields are unchanged. No ID, OD, code or crate edge changed. |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 18 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | Owner ruling (nv-stx3, 7 November 2026, XO-confirmed, #969): §3.16.2 steps 3 and 4 state how the allowance and Volume tiers behave across a plan-version boundary; no ID, code or wire change |
| 1.0 | 7 November 2026 | §3.7 classifies the SEAM-07 bucket-policy operations PutBucketPolicy (8), GetBucketPolicy (9) and DeleteBucketPolicy (13) as `requests.other`, as `request-classes.v1.toml` and `nv-stx-billing::request_class` do since #963 (lane nv-stx; XO order of 7 November 2026); clarified in place at 1.0. No meter, ID or wire change |
| 1.0 | 7 November 2026 | §3.16.2 step 4 states how a period whose versions price one meter in different tier modes is rated, as `rating-v1` does since #991 (owner text nv-stx3); clarified in place at 1.0, no engine, ID or wire change |
| 1.0 | 7 November 2026 | Owner text from the review of #983 (nv-stx3): §3.8 gives each transition row a stable u32 code, never 0 and append-only, from VersionPublished = 1 and NullVersionOverwrite = 2 in table order, as the kernel and `nv_stx_billing::evidence` use them; §3.2 says `evidence.rs` is hand-written to `metering-evidence.v1.proto` with the `bil_evidence.py` golden vectors as the oracle; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.7 classifies the SEAM-07 operation CreateTenantPrincipal (55; S1.14 task 3 pilot allocation) as `requests.other`, as #1020 built it (lane nv-stx5); clarified in place at 1.0. No meter, ID or wire change |
| 1.0 | 9 November 2026 | §3.7 classifies the SEAM-07 operations CreateDestinationGrant (56) and RevokeDestinationGrant (57) (WP-D2-05 task 2 pilot allocation) as `requests.other`, as #1682 built them (`request-classes.v1.toml`, `nv-stx-billing::request_class`); clarified in place at 1.0. No meter, ID or wire change [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119, recorded as built (owner rulings nv-stx3): (1) §3.9 and §3.10, #2732 (S4.20 slice 1 PR2) with #2861: with the product key `metering.append` on, nv-stx-lb appends each sealed LbRelay checkpoint through C2 `AppendMeterCheckpoint` (method 7; feature bit 14 offered in the lb HELLO only when appending) instead of discarding it, so owner ruling B1 (sealed checkpoints inspected, then discarded) is replaced when append is on. The default is on since #2861 (XO ruling of 17 November 2026); `append = false` keeps B1, and without a producer assignment the key is inert with one warning. `Committed` or `Duplicate` acknowledges (INV-BIL-31: only after the CP-019 commit returned); `BIL_EVIDENCE_REJECTED` discards the checkpoint with an ERROR line; a request over one frame is kept, never split; any other failure keeps the bytes; the last two stop that namespace's flush. The orderly end flushes the `final` checkpoints after the drain, bounded at 5 s. (2) §3.9 producer rules, the producer MUST of #2906 (S4.21 task 5; XO ruling (A), 17 November 2026), pinned by #2732's appender: a producer sends a `(producer, boot_epoch, namespace)`'s checkpoints oldest first, in seq order, with one flush at a time, and MUST send N + 1 only after N was answered `Committed` or `Duplicate`; a restart starts a new boot epoch and never resends the old one's checkpoints. CP-019's bound of one `0x0B` dedup row per `(producer, boot_epoch, namespace)` relies on it (`services/nv-stx-lb/src/pipeline/metering/append.rs:6`). (3) §3.10 and §3.11, #2725 (S4.20 slice 1 PR1): CP-019 decodes every part with SEAM-25's evidence decoder before reading anything; each must be a `CounterCheckpoint` whose producer, kind, index, boot epoch and seq equal the request's and whose `part`/`parts` match its position and count, or the answer is `BIL_EVIDENCE_REJECTED` with nothing read or written (INV-BIL-30). Deduplication uses the producer's `0x0B` row keyed by SHA-256(`"nvstx.meter-ckpt.v1"` ‖ boot_epoch ‖ seq): the same request digest answers `Duplicate` with the stored first commit order and writes nothing; another digest is `BIL_EVIDENCE_REJECTED`; absent, one `metering.evidence` event per part is written on partition 0 in the same transaction (`providers/cp-019-tikv-metadata/src/meter_append.rs:8`). |
<!-- nv-stx:seam-changelog end -->
