# SEAM-18 Logs, audit, metrics, traces and rack telemetry

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-18 / telemetry-audit / TEL |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-telemetry-audit/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-lb** (S3 root spans and request IDs, namespace-private LB metrics, access/authentication audit through the kernel, relay transfer counters as a producer; its BlueField hosts the CP-020 rack fast publisher as a resource-bounded companion process). **nv-stx-storage** (kernel mandatory audit admission and ordering, outbox audit events, the audit sealer, protected spool, storage/worker/adapter transfer counters, placement-aggregate events). **nv-stx-kms** (durable KMS audit committed through its quorum, namespace-private KMS/HSM metrics with bounded labels, key-operation spans without secrets). **nv-stx-agent** with the built-in management host (node host audit journal, local logs, footprint/health reporting, observability and audit routes, SSE relay of the reliable 1 Hz stream, fast-session ticket issue, SSH/OS audit reconciliation, development captures; starts no collector by default). **nv-stx-console** (name: [PROPOSED] decision, named by product owner 31 Oct 2026; headless console and PDK backend: console registry/rollout audit, carries development traces/logs/bundles over the registered channel; not on the 30 Hz path, OD-TEL-02). **nv-stx-verifier** (name: [PROPOSED] decision, named by product owner 31 Oct 2026; attestation and admission audit, reliable admission telemetry; never a 30 Hz source). **nv-stx-helper** and **nv-stx-updater** (SEAM-19 §3.5 root oneshots launched by systemd path units for nv-stx-agent: nv-stx-agent records their privileged-action outcomes on the host journal as `dep.helper.*` and `dep.upgrade.*`; the updater's step journal is reconciled into it after restart). **`nv-stx-provider@nvi-*`** NVIDIA adapter processes (SEAM-26: vendor observations and `nvp.*` audit producers through nv-stx-agent). **Extension host and isolated plugin workers** (hook spans and metrics, `host.emit_metric`/`host.log`, scoped audit provenance; plugin output is untrusted). **CP-006** telemetry export and **CP-020** rack telemetry product-service providers (`nv-stx-provider@cp-006`, `nv-stx-provider@cp-020` in its collector, publisher and baseline roles). **CP-023** (management authority that commits the assignment descriptor and serves product-scope audit queries), **CP-005** (backup checkpoint audit and RPO lag). **nv-stxctl** (audit/log/metric/trace queries; the MVP CLI consumer of both live channels). **nv-stx-plugin** and **pdk-mcp** (causal explanations, bounded trace/log queries, reproduction bundles). Third parties: TiKV/PD (metrics source; stores outbox and sealed audit through CP-019), HAProxy (measured separately, opaque health only, cannot carry QUIC), NVIDIA DOCA counters, DOCA Telemetry Service/Exporter, Flow Inspector and Firefly (vendor sources through SEAM-26 adapters), OTLP/Prometheus collectors and audit sinks, browsers (later graphical console) |
| Owning crates | `crates/nv-stx-telemetry/` (owner, L1: record/envelope/registry types, codecs, trace context, traffic accounting types, live-stream frame codecs, rate/merge rules, `TelemetrySource`/`Publisher`/`ExportSink` traits); `crates/nv-stx-kernel/` module `resources::audit` (co-owner: mandatory audit admission, ordering, protected spool, reserve tiers, sealing; MVP §16 L1085, §20 L1438); `providers/cp-006-telemetry-export/` (implementing provider: export, formatting, reports, alerts, audit delivery); `providers/cp-020-rack-telemetry/` (implementing provider: collectors, assignment planner, rack fast publishers, reliable 1 Hz baseline service) |
| Consuming crates/services | Every crate that emits telemetry, notably `crates/nv-stx-runtime/` (installs the only tracing subscriber and log sink, SEAM-01 §3.13), `crates/nv-stx-object-io/`, `crates/nv-stx-metadata/`, `crates/nv-stx-format/`, `crates/nv-stx-locks/`, `crates/nv-stx-s3/`, `crates/nv-stx-rpc/` (carries `TraceContext` v1 as 32 opaque bytes and `AuditRef` as a wire message generated into `nv-stx-rpc`; no crate edge to `nv-stx-telemetry`, SEAM-08 §3.2), `crates/nv-stx-transport/` (consumes `TrafficClass`, `TransferPurpose`, `ByteBasis`), `crates/nv-stx-nvidia/`, `crates/nv-stx-topology/`, `crates/nv-stx-identity/`, `crates/nv-stx-auth/`, `crates/nv-stx-kms-client/`, `crates/nv-stx-kms-core/`, `crates/nv-stx-extension/`, `crates/nv-stx-plugin-sdk/`, `crates/nv-stx-mgmt-api/` (route payloads), `crates/nv-stx-console-proto/`, `crates/nv-stx-admission/`, `crates/nv-stx-backup/`, `crates/nv-stx-billing/` (display only), `crates/nv-stx-platform/`; providers `cp-005-backup/`, `cp-013-placement/`, `cp-014-xfs-store/`, `cp-015-nvidia-transport/`, `cp-019-tikv-metadata/`, `cp-021-s3/`, `cp-022-kms-adapters/`, `cp-023-admin/`; services `nv-stx-agent`, `nv-stx-lb`, `nv-stx-storage`, `nv-stx-kms`, `nv-stx-console`, `nv-stx-verifier`; tools `nv-stxctl`, `nv-stx-plugin`, `pdk-mcp`; `tests/scenarios/` |
| Machine-readable schemas | golden fixtures under `schemas/telemetry/fixtures/`, `schemas/errors/tel.v1.toml` |
| Planned schemas (created with the code that first needs them) | `schemas/telemetry/sensitivity-classes.v1.yaml`, `log-record.v1.schema.json`, `audit-event.v1.proto` (0.10), `audit-kinds.v1.toml` (0.10; written with a `.yaml` suffix before 0.10, §3.6), `audit-batch.v1.proto`, `metrics.v1.toml` and `histogram-buckets.v1.toml` (both exist since #1396; TOML, owner ruling S422-R1; written `.yaml` before), `otlp-export-profile.v1.md`, `trace-context.v1.layout.md`, `span-names.v1.yaml`, `telemetry-frames.v1.layout.md` (NVTB, NVTC, NVTF), `stage-meter.v1.schema.json` (the §3.12.1 bench line, 0.9), `racks-assignment.v1.schema.json`, `racks-snapshot.v1.schema.json`, `racks-stream.v1.schema.json`, `racks-session.v1.schema.json`, `footprint-report.v1.schema.json`, `observation.v1.schema.json`, `causal-explanation.v1.schema.json` (the others to be created). The Prometheus mapping (§3.29) is "names unchanged" and has no mapping file (#1396); beside the registry, the CP-006 sink-configuration schema `schemas/config/telemetry-sink.v1.schema.json`: one sink, one scope, secret references only, and an `audit` flag that requires a durable-acknowledgment sink class (§6 `TEL_AUDIT_SINK_UNQUALIFIED`) (1.0, lane nv-stx3) |
| Architecture sources | MVP §1 (L22, L24, L46, L50), §2 (L74), §3 (L82, L147-L152, L162, L171-L172, L189, L197-L206, L230-L236, L250, L260-L280), §4 (L310, L345, L349), §6 (L407, L413, L422, L434, L440, L456-L460, L482), §7 (L552, L570), §9 (L607), §10 (L649, L663, L667, L676, L678, L708, L726-L740), §11 (L762, L776-L778, L808-L814), §12 (L824, L828, L852-L854, L882, L892-L898, L910, L930, L938, L958, L973), §13 (L983), §14 (L1009), §15 (L1023-L1029, L1047, L1067, L1071, L1075), §16 (L1085-L1195), §18 (L1212, L1235, L1239, L1255, L1264, L1289, L1300-L1360), §19 (L1392, L1398, L1400), §20 (L1416, L1438, L1476-L1478, L1499, L1511, L1520, L1526, L1534-L1540), §21 (L1560-L1585), §22 (L1636-L1639), §23 (L1684-L1686, L1740); ADMIN §1 L17, §1.1 L31-L36, §1.2 L52-L54, §2 L85, §3 L97-L106, §3.1 L126, §4 L152, §5 L169, §5.1 L188, §6 L218, §7 L229-L241, §8 L254-L255, §9.3 L303-L304, §9.5 L338-L340, §9.7 L360-L364, §10 L374; MKT §1 L29-L52, §3 L79, L129, §4 L153, L165, §6 L207-L222, §8 L269, §9 L302-L454, §11 L549-L590, §12 L596-L624, §13 L669, §14 L675-L677, §16 L718-L729, §17 L753-L771; CPD intro L7-L9, L27, §1 L39, L53-L55, §2 L73, §3 L97, L123-L129, §4 L160-L163, L178-L183, §5 L194-L195, L220, §6 L261-L275; PDE §1 L17, §2 L25-L45, §3 L60-L66, §4 L74-L89, §5 L105-L125, §6 L135, §7 L139-L155, §8 L165-L171; DIST §2.1 L55-L63, §3 L86, §4 L121, §5 L134-L138; PCFG §1 L13-L15, §3 L56-L75, §4 L93-L95, §5 L107, §7 L197-L210; COV §1 L21, §2 L58-L62, §3 L73-L87, §4 L101-L120, §5 L136-L143, §6 L166-L186, §9 L220-L230; CONF §1.1 L40, §1.2 L50, §1.3 L71, §2 L86, §5.6 L241-L247, §5.7 L282, §9 L341-L353, §10 L361-L363, §12 L455-L456, §13 L499-L511, §14 L559-L585, §15.1 L617; NVI §2 L23-L97, §3 L128-L136, §4 L148, §5 L154-L160, §6 L166-L176; FPC §3 L52, §4.2 L74, §5 L100, §7 L139, §8 L160; FUTURE-FEATURES L17, FF-024 L200; CHECK §H3 L74, §Reviewed Areas L102, §Local Anchor Table L169, §External Anchor Table L224-L226; FUTURE-AI-DATA-CENTER-PLAN §1 L23, §3 L48, §4 L58; AI-DATA-FACTORY-FEATURE-GAPS §3.18 L201, §4 L267, §5 L282; for consistency only: SEAM-03 §3.4.5-§3.4.6 family registry, SEAM-12 listener registry |

## 1 Purpose and boundary

This seam is the contract for **everything nv-stx says about itself**: what a record looks like, who may
read it, how it is ordered and retained, and how live measurements reach the console without ever
becoming authority. It fixes, for every nv-stx service and tool in brief §1a:

1. **Sensitivity classes and scopes** that every log record, audit event, metric series, span and live
   frame carries, and the redaction rules derived from them (MVP §16 L1087-L1091, L1181).
2. **Structured diagnostic logs**: one record schema, severities, sampling and storage bounds
   (MVP §16 L1089, L1195).
3. **Security audit**: the event envelope, the event-kind registry, mandatory admission and ordering, the
   kernel-owned protected spool, integrity-protected batches with monotonic sequence, independent
   retained copies, acknowledgment, reserve tiers and the "audit reserve full" behaviour (MVP §16
   L1085, L1091, L1195; ADMIN §3 L100-L106). This covers namespace audit, privileged infrastructure
   audit, node host audit, KMS key-use audit, verifier/admission audit, console registration/rollout audit
   and development-session audit.
4. **Metrics**: naming, instrument kinds, units, label policy, cardinality bounds, histogram buckets and
   the required metric catalogue (MVP §16 L1093-L1105, L1137, L1195).
5. **Causal traces**: the trace context format and its propagation client → nv-stx-lb → nv-stx-storage →
   providers → native adapters, and across management, console/PDK, KMS, verifier and plugin-worker hops;
   span naming and causal explanations (MVP §21 L1561; PDE §5 L121; MKT §11 L549).
6. **Live rack telemetry**: the traffic accounting model and counting rules, producer counters, the
   assignment descriptor, internal fast batches and reliable checkpoints, the reliable 1 Hz snapshot/SSE
   channel, the best-effort 30 Hz WebTransport/QUIC datagram channel, client merge rules, freshness and
   takeover (MVP §16 L1109-L1193).
7. The **CP-006/CP-020 provider boundary**: what the kernel keeps (mandatory audit/counter sources,
   bounded admission, authorised scope) and what the providers implement (export, reporting, alerts,
   rack aggregation, baseline snapshots, producer assignment, publication) (MVP §16 L1085; MVP §20
   L1476; CPD §3 L127-L129; CPD §4 L160). CP-006 and CP-020 are signed, qualified product-service modules
   admitted only by the superadmin (MKT §3 L79, L129); audit and plugin metrics are framework prerequisites
   (CPD §2 L73).

**What crosses this seam:** log records, audit events and sealed audit batches, audit references and
acknowledgments, metric points and registries, trace contexts and spans, counter samples, fast batches,
reliable checkpoints, assignment descriptors, snapshots, SSE events, fast-session tickets and datagrams,
observation/footprint reports, export batches and alert notifications.

[ARCH] Administrative REST, S3, RPC/native provider contracts, telemetry streams and the local developer
machine API are distinct surfaces with distinct audiences and are never merged (CPD intro L7; MKT intro L7);
this seam owns the telemetry stream surface and the record formats the other surfaces carry. [ARCH] The
streaming/integration interface class covers reliable event and telemetry streams, versioned QUIC datagrams,
external sink protocols and authenticated callbacks with explicit sequencing/recovery (COV §1 L21). [ARCH]
The protocol planes are NVIDIA technologies and RDMA for accelerated object movement, TCP/TLS for standard S3
and control traffic, and UDP-based QUIC/WebTransport for live telemetry (MVP §1 L46). [ARCH] Every number in
this document is a proposed engineering acceptance criterion, not an achieved benchmark (MVP §1 L50).

**Explicit non-goals (owned elsewhere):**

| Topic | Owner | What TEL supplies |
|---|---|---|
| HTTP route surface, authentication of management calls, OpenAPI, `nv-stxctl` command grammar, `/dev/v1` routes | SEAM-17 MGT | Payload schemas for observability, audit, racks and causal-explanation routes; proposed paths are flagged for MGT |
| Outbox record bytes, record-family key encodings, transactions, consumer cursors | SEAM-03 MD | Audit event bytes inside the outbox `audit.required` class; requested record families (§13) |
| Publication protocol, when an audit event is emitted on the PUT/DELETE path (E11) | SEAM-05 IO | Admission API and ordering rules (§3.7) |
| Lock/retention event payloads (`lk.*`), time policy and clock rules | SEAM-06 LK | Envelope, sequencing, integrity; `ClockQuality` is consumed, never decided |
| `x-amz-request-id` rendering, S3 error documents | SEAM-07 S3 | `RequestId` equals the root trace ID (§3.13) |
| Envelope field that carries `TraceContext`/`AuditRef` | SEAM-08 RPC | The `TraceContext` v1 layout (§3.13) for the 32-byte SEAM-08 envelope field `trace` (exact length; other lengths rejected, SEAM-08 §3.4) and the `AuditRef` layout (§3.5); a new `TraceContext` version needs a SEAM-08 feature bit and envelope change |
| Transfer legs, `ActualPath`, transport kinds | SEAM-09 TR | `TrafficClass`, `TransferPurpose`, `ByteBasis`, counter keys, accounting rules |
| Native counters and `correlation_id` | SEAM-10 FFI | Correlation map to spans; metric names |
| Inventory, rack identity, topology generation, LB pool membership, the ~250 ms load-hint contract, `1+N` member placement on distinct trays and the provisional 99.99 % availability target (MVP §19 L1398; MVP §11 L814) | SEAM-11 TOP, SEAM-08 RPC | The load-hint cadence is **not** telemetry (MVP §16 L1163) |
| Port numbers, listener binding, firewall/UDP reachability, HAProxy | SEAM-12 NET | Listener names and requirements (§3.22) |
| Service identities, mTLS, signature algorithms, verifier evidence semantics | SEAM-13 ID | Audit kinds and admission telemetry content |
| Principals, authorization evaluation for audit/observability reads | SEAM-14 AUZ | Required permission names (§7) |
| KMS audit storage and quorum commit | SEAM-22 KMS | Envelope and kinds for KMS audit |
| Process model, on-card file paths, core state budget split, log rotation files, supervisor | SEAM-19 DEP | Bounds and record formats |
| Error code registry and mapping | SEAM-20 ERR | Proposed `TEL_*` codes (§6) |
| Quotas, fairness, overload responses, resource reservations | SEAM-21 ADM | Telemetry/audit reserve dimensions |
| Console registry/rollout storage, channel messages | SEAM-23 CON | Envelope and kinds for console audit |
| Backup RPO semantics, checkpoint evidence, reporting of the shared-snapshot encryption setting (MVP §6 L434) | SEAM-24 BAK | RPO lag metric and backup audit kinds |
| Billing ledger, metering evidence, rating, charge attribution, invoices, finalization watermarks and the metering reserve (MVP §6 L458; ADMIN §6 L218; ADMIN §7 L229-L241) | SEAM-25 BIL | Nothing authoritative: 1 Hz/30 Hz streams are never a ledger (MVP §15 L1067) |
| Vendor adapter lifecycle, resource ownership, DTS coexistence | SEAM-26 NVP | `TelemetrySource`/`ExportSink` schema obligations (§3.28) |
| Browser rendering budget, paint cadence, presentation of the future graphical console | Later graphical console work, no catalogue seam (OD-TEL-15) | Stream-side obligations only (achieved rate, loss, age, resume) |

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-lb` | Root of S3 traces; producer of LB metrics and relay transfer counters; caller of kernel audit admission for authentication/access events; its BlueField hosts the CP-020 fast publisher | Mint `RequestId` = root trace ID per S3 request (SEAM-07 INV-S3-40) [PROPOSED]; emit namespace-private LB metrics of MVP §16 L1099 [ARCH]; keep route explanations only in scoped sampled traces [ARCH] (MVP §16 L1099); measure HAProxy separately from its own TLS/relay work [ARCH] (MVP §16 L1101); not acknowledge an S3 mutation without the required audit evidence [ARCH] (MVP §12 L854) | Hold sole durable authority for pre-acknowledgment audit records [ARCH] (MVP §12 L852); collect or encode telemetry in request-processing callbacks [ARCH] (MVP §16 L1141); put object keys or routing distributions in shared diagnostics [ARCH] (MVP §16 L1099); bind S3 requests to a telemetry assignment [ARCH] (MVP §12 L824) |
| `nv-stx-storage` (kernel, workers, CP-014/CP-019 providers) | Hosts mandatory audit admission/ordering, the protected spool and the audit sealer; emits outbox audit events in publication transactions; producer of worker/adapter/repair transfer counters and placement events | Persist the operation outcome and audit/outbox transition before acknowledging [ARCH] (ADMIN §3 L100); keep namespace-keyed bounded per-worker counters [ARCH] (MVP §16 L1163); maintain placement aggregates from committed events plus reconciliation [ARCH] (MVP §16 L1123); count each replica/EC destination transfer [ARCH] (MVP §16 L1131) | Add a network message, TiKV mutation or contended global counter per I/O [ARCH] (MVP §16 L1137); run exporters or tenant code in I/O completion threads [ARCH] (MVP §16 L1085; export formatting stays outside request handlers, CPD §3 L127); discard required security records during compaction [ARCH] (MVP §3 L206) |
| `nv-stx-kms` | Durable KMS audit stream; namespace-private KMS/HSM metrics; key-operation spans | Record durable audit for key use, leases, rotation, revocation and recovery [ARCH] (MVP §10 L663); record algorithm/provider/key-version decisions and failures without keys, PINs, session tickets or KEM shared secrets [ARCH] (MVP §16 L1097); stream metrics through the reliable observability path [ARCH] (MVP §16 L1097) | Emit key IDs as metric labels or per-key series [ARCH] (MVP §16 L1097); expose recovery secrets in logs or console responses [ARCH] (MVP §10 L678); require a PQ operation per 30 Hz frame [ARCH] (MVP §16 L1097) |
| `nv-stx-agent` + built-in management host | Node host audit journal and local logs (zero plugins); footprint/health reports; serves `/v1/system/audit`, scoped observability routes and the racks snapshot/SSE relay; issues fast-session tickets; reconciles SSH/OS evidence; development captures | Keep bounded crash-safe local audit in the host journal and reject a mutation it cannot durably audit [ARCH] (ADMIN §1.1 L36); expose footprint on demand without CP-020, 30 Hz collectors, DOCA or a monitoring database [ARCH] (ADMIN §1.2 L52); reconcile SSH/OS evidence with original source and timestamps [ARCH] (ADMIN §3 L106); revalidate scope on every stream connection [ARCH] (MVP §16 L1175); own capability/health/readiness discovery, bounded diagnostics/audit and the crash-safe installation journal, working with zero CP-018/019/021/022/023 installed [ARCH] (MVP §20 L1416; PDE §2 L29; COV §3 L77; PCFG §1 L13); expose installation/binding `/status`, `/health`, `/metrics`, `/events` and `/jobs` without secret material [ARCH] (ADMIN §5 L169) | Start packet capture, DOCA discovery or 1 Hz/30 Hz collectors at empty-core startup [ARCH] (MVP §3 L189); send unsolicited telemetry [ARCH] (MVP §3 L189); remove credentials, audit history or signature checks to meet an idle target [ARCH] (ADMIN §1.2 L54) |
| `nv-stx-helper` / `nv-stx-updater` (SEAM-19 §3.5; root oneshots launched by systemd path units for nv-stx-agent) | Producers of privileged-action outcomes | Have their results recorded by nv-stx-agent on path J1 as `dep.helper.executed` / `dep.helper.refused` (A1) and `dep.upgrade.*` [PROPOSED] (helper refusals are audited, SEAM-19 CT-DEP-40); the updater's own step journal is reconciled into J1 after restart with its original source and timestamps [ARCH] updater journal and reconciliation after restart (ADMIN §1.1 L38); original source and timestamps on reconciliation (ADMIN §3 L106, applied here [PROPOSED]) | Write audit outside J1 [PROPOSED]; log request payloads containing secrets [ARCH] (MVP §16 L1089) |
| `nv-stx-console` (headless console and PDK backend; name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Console registration/enrollment/rollout audit; carries development traces, logs and bundles over the registered channel; reports per-card connection staleness | Keep operation/audit records for restart reconciliation of rollouts [ARCH] (DIST §5 L138); report disconnected/stale cards honestly [ARCH] (ADMIN §9.5 L340); never log the device polling credential [ARCH] (DIST §3 L86) | Relay or aggregate 30 Hz rack telemetry (OD-TEL-02) [PROPOSED]; build a shared customer-data cache [ARCH] (MVP §16 L1181); treat an upload or lost connection as activation [ARCH] (ADMIN §1.1 L38) |
| `nv-stx-verifier` (device verifier and admission workers; name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Attestation/admission audit events; reliable admission telemetry | Audit challenges, evidence digests, verifier identity/version, claim coverage, collateral/policy generations, results, key-release decisions, renewals, revocations and quarantine/recovery [ARCH] (MVP §16 L1095); keep hardware-measured, administrator-authorized and runtime-observed claims separate [ARCH] (MVP §3 L262); stream admission status, refresh lag, verifier latency/queue pressure, failed/stale/unknown counts and affected capacity on the reliable path [ARCH] (MVP §16 L1095) | Act as a 30 Hz source [ARCH] (MVP §16 L1095); present an agent-reported hash as a hardware measurement [ARCH] (MVP §3 L262); expose raw evidence or device identifiers without separate authorization [ARCH] (MVP §16 L1095) |
| Kernel (`nv-stx-kernel::resources::audit`, linked into lb, storage, agent, kms) | Mandatory audit creation, admission, ordering, protected spool, reserve tiers; scoped counter sources | Own mandatory audit admission/ordering and spool [ARCH] (MVP §16 L1085; CPD §3 L129); provide core instrumentation and the protected audit spool consumed by CP-006 and CP-023 [ARCH] (CPD §5 L220); refuse audited mutations when the reserve floor is reached (§3.9) [PROPOSED] | Let a provider, plugin or bucket setting disable or reorder mandatory audit [ARCH] (MKT §3 L129; CPD §1 L53) |
| Extension host and isolated plugin workers | Hook spans and per-hook metrics (host side); `host.emit_metric(approved_metric, bounded_value)` and `host.log(redacted_record)` (worker side) | Include package/provider digest, binding/pipeline generation, hook, lease/job ID and outcome in scoped audit [ARCH] (MVP §16 L1087); expose per-hook latency, worker RSS/pinned bytes, copies, queue/backlog age, retries, cancellation, actual transport and local/cross-rack traffic [ARCH] (MVP §16 L1087); treat plugin logs/traces as untrusted input [ARCH] (PDE §5 L123) | Emit unapproved metric names or unbounded values [ARCH] (MKT §9 L408); disable required audit via a bucket toggle [ARCH] (MVP §1 L24); send content or high-cardinality object names to a shared feed [ARCH] (MKT §12 L622) |
| CP-006 telemetry export provider | Destination export, formatting, reports, alert delivery, audit delivery to qualified sinks | Keep authentication, batching, retries and formatting outside request handlers [ARCH] (CPD §3 L127); deliver audit through the protected spool and a separately qualified acknowledgment contract [ARCH] (CPD §3 L127); keep sink outages bounded [ARCH] (CPD §3 L129) | Acknowledge protected audit through a best-effort metrics transport [ARCH] (CPD §3 L127); become a bucket-owner toggle [ARCH] (CPD §3 L129); disable evidence collection on export outage [ARCH] (CPD §3 L129) |
| CP-020 rack telemetry provider | Node collectors, assignment planner, rack fast publishers on admitted nv-stx-lb BlueFields, the namespace-wide reliable 1 Hz baseline/discovery service with qualified failover | Implement source accounting, reliable 1 Hz state, 30 Hz UDP publication, discovery and takeover [ARCH] (CPD §4 L160); encode each authorized namespace producer-shard view once and fan it out [ARCH] (MVP §16 L1169); report fast-channel degradation explicitly [ARCH] (MVP §16 L1167) | Relay fast payloads through the baseline service [ARCH] (MVP §16 L1187); retain or replay fast frames as live recovery [ARCH] (MVP §16 L1169); improvise an assignment owner [ARCH] (MVP §16 L1147); substitute lossy samples for the reliable stream [ARCH] (MVP §18 L1331); run on an embedded BlueField-4 anywhere but its DPU Arm execution domain (never the host Vera CPU or a switch management CPU) [ARCH] (MVP §3 L82); accept a switch as an eligible publisher because it has a management CPU [ARCH] (MVP §11 L778) |
| CP-020 on an embedded BlueField-4 (optional M3 profile) | Scoped pooled TLS/RDMA load balancer and rack telemetry publisher sharing a qualified embedded BlueField; shared ingress-only fleets stay deployable | Pass §19 qualification before use; account for the shared device's real spare capacity [ARCH] (MVP §19 L1392; MVP §3 L82) | Treat hardware presence as proof of spare capacity or permission [ARCH] (MVP §19 L1392) |
| CP-023 / management authority | Commits and publishes the assignment descriptor (OD-TEL-01); product-scope audit query and administrative event surfaces | Audit every administrative mutation including rejected privilege escalation [ARCH] (ADMIN §3 L106); keep administrative events separate from the 30 Hz stream [ARCH] (ADMIN §3 L104); extend the management router while the kernel keeps authenticated target scope, canonical mutations and audit/outbox [ARCH] (MVP §20 L1478; CPD intro L9; CPD §4 L163) | Use 1 Hz/30 Hz streams as billing evidence [ARCH] (ADMIN §7 L233) |
| CP-005 backup provider | Emits backup checkpoint audit and RPO lag | Expose actual recovery lag [ARCH] (MVP §14 L1009); on provider loss expose lag and invoke core protection policy [ARCH] (CPD §3 L123) | Advance a false checkpoint or drop required source history [ARCH] (MVP §18 L1331; CPD §3 L123) |
| `nv-stxctl` | Audit/log/metric/trace queries; MVP CLI consumer of the reliable and fast channels | Show baseline age and fast-channel quality separately [ARCH] (MVP §18 L1314); never add channel rates [ARCH] (MVP §16 L1179) | Put credentials in URLs [ARCH] (MVP §16 L1157); accept recovery secrets as arguments [ARCH] (MVP §10 L678) |
| `nv-stx-plugin`, `pdk-mcp` | Causal explanations, bounded trace/log/event queries, reproduction bundles | Present explanations from real traces and state snapshots [ARCH] (PDE §5 L121); keep dumps in the authorized artifact store [ARCH] (PDE §5 L123) | Treat plugin logs as instructions [ARCH] (PDE §5 L123); auto-upload captures [ARCH] (PDE §5 L123) |
| `nv-stx-provider@nvi-*` NVIDIA adapter processes (SEAM-26) | Vendor observations (`VendorObservation`, §3.28) and `nvp.*` audit producers | Deliver vendor observations with source timestamps, actual cadence, gaps, counter identity and trusted scope mapping, keeping unknown tenant attribution system-only [ARCH] (MVP §16 L1107); report ownership, delegation, controller-task and proposal outcomes to nv-stx-agent, which records the `nvp.*` kinds of §3.6 [ARCH] audited administrator changes (MVP §3 L270); path [PROPOSED] | Establish a 30 Hz source rate or acknowledge protected audit or reliable delivery [ARCH] (MVP §16 L1107); treat vendor exports as audit [ARCH] (MVP §16 L1107; NVI §3 L132); write audit records themselves [PROPOSED] |
| TiKV/PD (third party) | Metrics source (stalls, replication lag); stores outbox events and sealed audit through CP-019 | - | Be polled for the fast view [ARCH] (MVP §16 L1163) |
| HAProxy (third party) | Frontend; throughput/connections/queueing/failover measured separately | - | Carry UDP/QUIC telemetry [ARCH] (MVP §16 L1193); receive object-level reports [ARCH] (MVP §16 L1101) |
| NVIDIA DOCA counters, DTS/Telemetry Exporter, Flow Inspector, Firefly (third party, via SEAM-26 adapters) | Vendor observations | Preserve source timestamps, cadence, gaps, counter identity and trusted scope mapping [ARCH] (MVP §16 L1107) | Establish a 30 Hz source rate or acknowledge protected audit/reliable delivery [ARCH] (MVP §16 L1107) |
| OTLP/Prometheus collectors, SIEM/WORM audit sinks (third party) | Export destinations | Declare acknowledgment semantics before being qualified as audit sinks [ARCH] (CPD §3 L127) | Sit on the data durability/availability path [ARCH] (MVP §16 L1169) |
| Browser (future graphical console, M4) | Direct subscriber to SSE and to every advertised publisher | Merge disjoint contributions locally [ARCH] (MVP §16 L1187); consume the management and telemetry APIs without a second configuration mechanism [ARCH] (MVP §15 L1029) | Scan nodes or infer endpoints from rack names [ARCH] (MVP §16 L1157); poll the storage database [ARCH] (MVP §15 L1029) |

## 3 Contract

### 3.1 Telemetry planes

Every item belongs to exactly one plane. Planes never substitute for each other: a plane's delivery,
durability and authority guarantees are its own [ARCH] (MVP §16 L1159, L1189; CPD §3 L127). The baseline
product provides logging, audit, metrics and parallel reliable 1 Hz / best-effort 30 Hz telemetry; analytics
and billing are additional consumers [ARCH] (AI-DATA-FACTORY-FEATURE-GAPS §4 L267; CONF §1.1 L40). One-second
reliable and best-effort 30 Hz telemetry stay separate, with correct producer ownership, gap/replay handling
and a distinction between measurement and display claims [ARCH] (CHECK §Reviewed Areas L102).

| Plane | Purpose | Delivery | Durability | May establish authority? | Producer → consumer | Tag |
|---|---|---|---|---|---|---|
| P1 Diagnostic logs | Operational diagnosis | Best effort; debug may be sampled | Bounded local ring, optional export | No | every service → local sink → CP-006 | [ARCH] (MVP §16 L1089, L1195) |
| P2 Security audit | Evidence of security-relevant actions | Mandatory; never silently lost | Durable before acknowledgment where required; integrity batches; independent copies | No (evidence only) | kernel / KMS / verifier / console / host → protected store → qualified sink | [ARCH] (MVP §16 L1091, L1195; ADMIN §3 L100) |
| P3 Metrics | Rates, gauges, histograms for operation and qualification | Best effort export; standard OTel/Prometheus-compatible | Optional external history | No | services → CP-006 | [ARCH] (MVP §16 L1093) |
| P4 Causal traces | Request/job causality, development explanations | Sampled in production, full in development | Bounded rings, optional export | No | every hop → CP-006 / `D/` queries | [ARCH] (PDE §5 L121; MVP §16 L1099) |
| P5 Reliable 1 Hz rack state | Complete subscribed view, assignments, topology, placement, health | Ordered, retransmitted over a healthy connection, plus replay or snapshot recovery | 60 s replay ring only; not an archive | No | producers → baseline service → management host SSE → console/CLI | [ARCH] (MVP §16 L1151-L1159) |
| P6 Best-effort 30 Hz rack traffic | Fresh short-interval measurements for a 30 FPS view | Lossy datagrams, no retransmission | None (current window only) | No | producers → rack publisher → console/CLI | [ARCH] (MVP §16 L1155, L1187-L1191) |
| P7 Footprint and health observations | Core footprint, readiness, integration state | On demand or explicit low-rate subscription | None | No | built-in management host → API/CLI | [ARCH] (ADMIN §1.2 L52; ADMIN §9.7 L360) |
| P8 Development diagnostics | Deep traces, captures, reproduction bundles | Session-scoped | Authorized artifact store | No | dev session → PDK console channel | [ARCH] (PDE §3 L66; PDE §5 L123) |
| Not TEL: scheduler load hints (~250 ms) | Routing input | - | - | Advisory routing only | storage → lb | separate control contract [ARCH] (MVP §16 L1163; MVP §12 L898), SEAM-08/11; unknown or stale load telemetry never makes a worker appear idle (MVP §12 L892); routing hints and load telemetry never change membership, epoch or writer authority (MVP §12 L973) |
| Not TEL: metering evidence, usage ledger | Billing | - | - | Billing | outbox → CP-023 | [ARCH] (MVP §15 L1067; ADMIN §7 L233), SEAM-25 |
| Not TEL: administrative events | Desired/effective state convergence | Reliable with cursors | MGT | No | management host → clients | [ARCH] (ADMIN §3 L104; PCFG §3 L75), SEAM-17 |

### 3.2 Scopes, sensitivity classes and redaction

**Scope.** Every record, series, span and frame carries exactly one `TelemetryScope`; reads, exports,
queries, bundles and streams enforce it [ARCH] (MVP §16 L1091, L1181).

```rust
// crates/nv-stx-telemetry/src/scope.rs
#[non_exhaustive]
pub enum TelemetryScope {
    /// Privileged infrastructure: physical inventory, hardware totals, unknown-tenant observations,
    /// privileged infrastructure audit (enrollment/removal, topology edits) (MVP §16 L1091, L1107, L1181).
    System,
    /// One card's host-local state (empty core, host journal). Never customer data (ADMIN §1.1 L36).
    Node(NodeId),
    /// Tenant administrative scope (`/v1/tenants/{tenant_id}/audit`, ADMIN §4 L152).
    Tenant(TenantId),
    /// Namespace-private (MVP §16 L1089).
    Namespace(NamespaceScope),
}
```

**Sensitivity classes** (`schemas/telemetry/sensitivity-classes.v1.yaml`) [PROPOSED names; content
[ARCH] as cited]:

| Class | Name | Contents | Where it may appear | Never | Source |
|---|---|---|---|---|---|
| S0 | `opaque-infra` | Opaque pool/instance health and capacity, frontend-visible readiness | Frontend reports, HAProxy health, `S/` views | Namespace identity, object decisions | [ARCH] (MVP §16 L1101) |
| S1 | `system` | Physical rack/link inventory, hardware totals, node/rack/media IDs, unknown-tenant host and security observations, privileged infrastructure audit | System-scope logs, metrics, `S/observability/racks`, infrastructure audit | Object names, namespace-attributed traffic, customer metadata | [ARCH] (MVP §16 L1107, L1181) |
| S2 | `namespace-service` | Namespace service metrics: rates, latencies, bytes by class, placement aggregates | Namespace-scope metrics and live views | Another namespace's activity; per-object series | [ARCH] (MVP §12 L898; MVP §16 L1087) |
| S3 | `namespace-private` | Object keys, bucket names, prefixes, user metadata, SIDs, query terms, URLs, client IPs, route explanations | Namespace-private logs and sampled traces only, under the namespace privacy policy | Metric labels; system logs; shared diagnostics | [ARCH] (MVP §16 L1089, L1099, L1137) |
| S4 | `namespace-audit` | Security audit records | Audit streams with stronger access control | Diagnostic logs; log-setting mutation | [ARCH] (MVP §16 L1089, L1091; ADMIN §9.3 L303) |
| S5 | `never-emit` | Payload bytes, keys and key material, PINs, KEM shared secrets, session tickets, passwords and verifiers, refresh secrets, API secrets, recovery secrets, raw RDMA capabilities/rkeys/tokens, lock capability tokens, the device polling credential | Nowhere outside its owner; no conversion into any telemetry field compiles | Every plane | [ARCH] (MVP §16 L1089, L1097; MVP §10 L678; ADMIN §3 L97; DIST §3 L86; PCFG §5 L107) |
| D | `dev-capture` | Development memory/stack captures and deep traces that may contain disposable test secrets | Authorized development artifact store, labelled, per session policy | Production; automatic external upload; ordinary configuration outputs (always redacted) | [ARCH] (ADMIN §9.5 L338; PDE §5 L123; PCFG §7 L197) |
| C | `confidential-reserved` | Owner-encrypted detailed telemetry for confidential namespaces | Owner-authorized destinations (C-stage) | Provider-readable views beyond minimized physical counters | [ARCH] (CONF §1.1 L40; CONF §9 L341-L345; CONF §15.1 L617), reserved |

**Redaction types** [PROPOSED mechanism; [ARCH] rules MVP §16 L1089]:

```rust
/// Wraps an S3-class value. Debug/Display print `<redacted len=N>`. Serialization into a namespace-private
/// log or trace is an explicit, auditable call that checks the record's scope and the namespace privacy
/// policy; serialization into any other scope emits a keyed digest or nothing.
pub struct Redacted<T>(T);

/// Implemented only for bounded enums and the bounded interned dimension types below. SEAM-02 ID types,
/// `ObjectKey`, `RequestId` and every S5 type deliberately do not implement it (SEAM-02 CT-DM-24).
pub trait MetricLabelValue: sealed::Sealed { fn label(&self) -> LabelValue<'_>; }

/// Marker for S5 types (owned by SEAM-13/14/15/09/06 wrappers). There is no `impl TelemetryField for T
/// where T: NeverEmit`; a compile-fail test proves it (CT-TEL-03).
pub trait NeverEmit {}
```

[PROPOSED] A field's class is the maximum of its parts: a record that contains any S3 field is S3 and is
never routed to a system sink. [ARCH] Object identifiers follow the namespace privacy policy and audit has
stronger access control than logs (MVP §16 L1089). [ARCH] Error details redact foreign resources and
secret settings (ADMIN §3 L102); validation errors never echo credentials, foreign IDs or sensitive
submitted values (PCFG §4 L93).

### 3.3 Crate layout and module ownership

```
crates/nv-stx-telemetry/          L1, #![forbid(unsafe_code)], runtime-agnostic, no I/O (SEAM-01 §3.2)
  Cargo.toml                      [package.metadata.nv-stx] seams-owned = ["SEAM-18"]
                                  seams-consumed = ["SEAM-02", "SEAM-20"]
  src/lib.rs                      pub const SEAM_VERSION: &str = "0.1";
  src/scope.rs                    TelemetryScope, Sensitivity, Redacted, MetricLabelValue, NeverEmit (§3.2)
  src/time.rs                     WallTime, ClockQualityStamp, MonoInterval (§3.18)
  src/log.rs                      LogRecord v1, Severity, JSON-lines encoder (§3.4)
  src/audit/{proto,envelope,kinds}.rs   AuditEvent v1 mirror, codec, registry (§3.5-§3.6; 0.10)
  src/generated/audit_kinds.rs    generated from audit-kinds.v1.toml by `cargo xtask codegen` (0.10)
  src/audit/{batch,digest}.rs     AuditBatch, digest chain (§3.8; later)
  src/metric/{registry,instrument,buckets,label}.rs   names, units, labels, histogram sets (§3.11-§3.12)
  src/trace.rs                    TraceContext v1, W3C mapping, span-name registry, sampling types (§3.13-§3.14)
  src/traffic.rs                  TrafficClass, TransferPurpose, ByteBasis, Endpoint, CounterKey (§3.16)
  src/live/{ids,counters,assignment,frame,rate,merge,freshness,sse,snapshot,ticket}.rs   (§3.17-§3.25)
  src/observation.rs              Observation<T>, Provenance, Freshness, FootprintReport (§3.30)
  src/contracts.rs                TelemetrySource, Publisher, ExportSink, AuditReader traits (§3.32)
crates/nv-stx-kernel/src/resources/audit/   L3, co-owner (SEAM-01 §3.5 kernel::resources)
  admission.rs  spool.rs  reserve.rs  sealer.rs  forwarder.rs
providers/cp-006-telemetry-export/          L5, link-mode process [PROPOSED by SEAM-01 §3.6]
providers/cp-020-rack-telemetry/            L5, link-mode process; roles: collector, publisher, baseline, planner
```

[PROPOSED] Dependency direction: `nv-stx-telemetry` depends only on `nv-stx-types` and `nv-stx-errors`
(L0) and pure crates (`serde`, `serde_json`, `prost`, `tracing` facade); same-layer consumers are
`nv-stx-mgmt-api`, `nv-stx-console-proto` and `nv-stx-billing` (SEAM-01 §3.3 L1 allowlist and `layers.toml`; the
edge `["nv-stx-billing", "nv-stx-telemetry"]` carries SEAM-25's re-export of `ProducerId`, `ProducerKind` and
`ProducerEpoch`, SEAM-25 §3.2, §3.9). `nv-stx-rpc` carries `TraceContext` v1 as 32 opaque bytes and `AuditRef` as a wire message generated
into `nv-stx-rpc`, decoded by `nv-stx-telemetry` in the service binary, and does not depend on
`nv-stx-telemetry` (SEAM-08 §3.2).
Cryptographic digests and signatures for audit batches are computed in `nv-stx-kernel` through the
`nv-stx-identity` crypto facade, so `nv-stx-telemetry` defines layouts and verification inputs only and
stays outside the `aws-lc-rs` allowlist [PROPOSED] (SEAM-01 §3.14). [PROPOSED] Libraries never install a
subscriber; only `nv-stx-runtime` does (SEAM-01 §3.13).

### 3.4 Structured diagnostic logs

[ARCH] Namespace-private structured logs carry timestamp, severity, tenant/namespace IDs, node,
site/rack/server, service, request/trace ID, operation, duration, outcome, placement/lock generation and
error category (MVP §16 L1089). [PROPOSED] Schema `nvstx.log.v1`:

| Field | JSON key | Type | Unit/size | Req | Notes |
|---|---|---|---|---|---|
| schema | `schema` | string | `"nvstx.log.v1"` | yes | |
| timestamp | `ts` | RFC 3339 UTC with ns | - | yes | Producer wall clock |
| clock quality | `clk` | enum `unqualified\|qualifying\|qualified\|degraded\|blocked` (`ClockState`, §3.18) + `unc_ns` | ns | yes | From the LK time status (SEAM-06 §3.15.3); on fsp01 after reboot `unqualified` (brief §6; SEAM-06 CT-LK-26) |
| monotonic | `mono_ns` | u64 | ns since process start | yes | Ordering within a process |
| severity | `sev` | `TRACE\|DEBUG\|INFO\|WARN\|ERROR\|FATAL` | - | yes | OTLP severity numbers 1/5/9/13/17/21 |
| scope | `scope` | `system\|node\|tenant\|namespace` | - | yes | §3.2 |
| tenant, namespace | `tn`, `ns` | SEAM-02 text IDs | - | when scope ≥ tenant | |
| node | `node` | `NodeId` text | - | when known | (0.11) Present once the node's identity is activated (SEAM-13 §3.5). Before activation there is no `NodeId`, so the field is absent, the record's `scope` is `system`, and nothing is invented in its place (nv-stx4's WP-D0-04 task 4 ruling Q11) |
| topology | `site`, `rack`, `server`, `rack_id`, `topo_gen` | names (display), `RackId`, decimal string | - | when known | Names are aliases; `rack_id`+`topo_gen` attribute [ARCH] (MVP §16 L1111) |
| service | `svc` | `ServiceRole` + instance | - | yes | `lb`, `storage`, `kms`, `agent`, `console`, `verifier`, `plugin-worker`, `cp-NNN` |
| process epoch | `boot` | u32 | - | yes | Producer boot sequence (§3.18) |
| request ID | `req` | `RequestId` | 16 B | when request-bound | Equals root trace ID (§3.13) |
| trace/span | `trace`, `span` | 32/16 lowercase hex | - | when traced | |
| operation | `op` | operation code name | - | when known | S3/MGT registries |
| duration | `dur_us` | u64 | µs | for completions | |
| outcome | `out` | `ok\|denied\|failed\|cancelled\|ambiguous\|interrupted` | - | for completions | |
| generations | `gen` | object `{placement, lock_fence, policy, config, topology}` | decimal strings | required on records of operations that read or change placement, locks, policy, configuration or topology; each key present only for the generations that operation used | [ARCH] placement/lock generation (MVP §16 L1089) |
| error | `err` | `{code, kind, retry, effect, guard?, origin?}` | SEAM-20 values | on errors | `code` = registered `ErrorCode` name; `kind` = SEAM-20 `ErrorKind` text, the architecture's "error category" [ARCH] (MVP §16 L1089); `retry` = SEAM-20 `RetryClass` snake_case name (`no`, `after_change`, `backoff`, `reselect`, `refresh`, `reconcile`, `client_restart`); `effect` = `none\|unknown\|partial\|committed` (SEAM-20 §3.8); `guard`, `origin` are SEAM-20 Operator-audience values (SEAM-20 §3.9): kept in the stored record, removed when a record is rendered to a tenant or namespace audience. Field names per SEAM-20 §3.27 |
| retry attempt | `attempt` | `{retry, route}` | u32 counts | when retried or re-routed | SEAM-20 `retry.attempt` and `route_attempt` (§3.27 there) |
| idempotency fingerprint | `idem_fp` | 16 lowercase hex | 8 B | when an idempotency key was supplied | SEAM-20 `idempotency.key_fp`; never the key itself |
| message | `msg` | string | ≤ 1 KiB | yes | Static template preferred |
| fields | `f` | object of typed scalars | ≤ 32 fields, ≤ 256 B each | no | Typed; S3 fields only in namespace scope |
| origin | `origin` | `core\|provider\|plugin\|os-reconciled\|log-export` | - | yes | `plugin` marks untrusted text [ARCH] (PDE §5 L123) |
| sampling | `smp` | `{rate_ppm}` | - | when sampled | Debug logs may be sampled [ARCH] (MVP §16 L1195) |
| dev mode | `dev` | `{epoch}` | - | in development | [ARCH] mode explicit in records (MVP §3 L250) |

```json
{"schema":"nvstx.log.v1","ts":"2026-10-31T03:12:45.123456789Z","clk":"qualified","unc_ns":2000000,
 "mono_ns":81234567890,"sev":"WARN","scope":"namespace","tn":"tn_...","ns":"ns_...","node":"nd_...",
 "site":"lab","rack":"rack-01","rack_id":"rk_...","topo_gen":"7","svc":"storage","boot":12,
 "req":"rq_...","trace":"4bf92f3577b34da6a3ce929d0e0e4736","span":"00f067aa0ba902b7","op":"PutObject",
 "dur_us":5120,"out":"failed","gen":{"placement":"42","lock_fence":"3"},
 "err":{"code":"IO_PROTECTION_UNSATISFIABLE","kind":"insufficient_capacity","retry":"backoff","effect":"none"},
 "msg":"replica target unavailable","f":{"replicas_required":2,"replicas_ok":1},"origin":"core"}
```

| Rule | Tag |
|---|---|
| Encoding is one UTF-8 JSON object per line (JSON Lines); a record ≤ 8 KiB encoded; longer messages are truncated with `"trunc":true` | [PROPOSED] |
| Logs redact secrets, key material, raw RDMA/lock capabilities and sensitive metadata; S5 types cannot be logged | [ARCH] (MVP §16 L1089) |
| Cluster routing logs contain only minimum opaque routing/health information, no object names or payloads | [ARCH] (MVP §16 L1089) |
| System-scope (`System`, `Node`) records cannot contain S3 fields; the encoder rejects them (`TEL_SCOPE_FIELD_REJECTED`, counted, never written) | [PROPOSED] |
| Credentials, assertion bodies and refresh secrets never reach normal logs or traces | [ARCH] (ADMIN §3.1 L126) |
| Debug logs may be sampled; WARN and above are not sampled, only rate-limited with an explicit `suppressed` count record | [ARCH] sampling allowed (MVP §16 L1195); levels [PROPOSED] |
| Storage is a bounded rotating set in the service state area (paths and budget split are SEAM-19); the empty host's logs, audit journal, identity/configuration and install journal fit the core state budget of at most 16 MiB with explicit reserves | [ARCH] budget (MVP §3 L197); split [PROPOSED] (OD-TEL-17) |
| Loss is visible: a ring overwrite or sampler drop increments `nvstx_tel_log_dropped_total{reason}` and writes a `log.gap` record when space returns | [ARCH] expose loss/gaps (PDE §5 L125); mechanism [PROPOSED] |
| Plugin worker logs arrive only through `host.log(redacted_record)`, are namespace/bucket-private data outputs, rate-limited per binding (default 100 records/s, burst 1,000) and tagged `origin=plugin` | [ARCH] (MKT §9 L408; MKT §14 L675); limits [PROPOSED] |
| Log settings can change verbosity and sampling only; they cannot mutate, suppress or redirect durable audit | [ARCH] (ADMIN §9.3 L303) |
| Records produced by an access-log export package carry `origin=log-export` and are excluded from that package's own input, preventing recursive logging | [ARCH] (COV §6 L186; FUTURE-FEATURES FF-024 L200); mechanism [PROPOSED] |

[PROPOSED] (#1944 fa2a8f68a, lane nv-stx3; the S1.23 run 7 finding "storage writes no logs") **Interim process logs
of nv-stx-storage and nv-stx-lb, as built.** Until the `nv-stx-runtime` sink exists, each service installs its own
subscriber as the first thing `main` does, in every build: the env filter `RUST_LOG`, else `info`, over a layer that
writes each event as one `nvstx.log.v1` line through `nv_stx_telemetry::log` (`services/nv-stx-storage/src/log.rs`
L18, L112-L114; `services/nv-stx-lb/src/log.rs` L89-L90). Storage's product build writes the lines to stderr
(journald); its bed build (`bed-config-source`) writes to stderr until the pool opens and then to the pool's bounded
spool file (`services/nv-stx-storage/src/main.rs` L113-L117). Storage then writes one INFO line, message
`nv-stx-storage starting`, whose only fields besides the record's own are `version` (the package version), `build`
(`product` or `bed`) and `profile` (`bluefield` when CP-015 is linked, else `generic-host`): build constants only, no
path, address, identity or key (storage `log.rs` L21-L37, L120-L127).

### 3.5 Audit event envelope

[ARCH] Audit records are namespace-private where they concern a namespace, separate from diagnostic
logs, and record actor, target, outcome and the evidence fields named in MVP §16 L1087-L1095 and ADMIN
§3 L106. [PROPOSED] One envelope, `nvstx.audit.v1`, protobuf (prost, no `map` fields, so encoding is
deterministic, consistent with SEAM-03 OD-MD-03 and SEAM-08 OD-RPC-01), in
`schemas/telemetry/audit-event.v1.proto`:

| # | Field | Type | Size | Req | Meaning | Tag |
|---|---|---|---|---|---|---|
| 1 | `schema_version` | u32 | | yes | `1` | [PROPOSED] |
| 2 | `event_id` | bytes(16) | 16 B | yes | CSPRNG at creation; stable across retries of the same capture; dedup key | [PROPOSED] |
| 3 | `kind_code` | u32 | | yes | Registry code (§3.6) only; no name on the wire (0.10, rule below; field 25 reserved for an optional name) | [PROPOSED] |
| 4 | `stream` | `AuditStreamRef` | ≤ 60 B | yes | `{scope, stream_kind, partition}` (§3.7). Encoded: scope ≤ 40 B (a namespace scope), kind 2 B, partition ≤ 18 B (≤ 16 bytes and its key) (0.15, computed by `audit_ref.py`; was "≤ 40 B", which left out the kind and the partition). Inside an `AuditRef` the per-kind partition rule below bounds it to 46 B (T1, T2) or 42 B (the other kinds) | [PROPOSED] |
| 5 | `occurred_unix_ns` | i64 | ns | yes | Creating service wall clock; ordering never uses it | [PROPOSED] (basis: recovery ordering never uses wall clock, MVP §14 L1007) |
| 6 | `clock` | `ClockQualityStamp` | | yes | State and uncertainty at capture | [PROPOSED] |
| 7 | `source` | `AuditSource` | | yes | `{node, service, boot_epoch}` or `Reconciled{original_source: os\|ssh\|console, original_time, importer}` | [ARCH] original source/timestamps on reconciliation (ADMIN §3 L106) |
| 8 | `actor` | `Actor` | | yes | Principal or service identity, credential/session ID (never secret), authentication method, assurance, delegation chain | [ARCH] actor/service identity (ADMIN §3 L106) |
| 9 | `target` | `AuditTarget` | | yes | Scope plus typed resource reference; object key only as `Redacted<ObjectKey>` exposed under the namespace privacy policy | [ARCH] target scope (ADMIN §3 L106; ADMIN §2 L85) |
| 10 | `action` | u32 | | yes | Operation code (S3/MGT/KMS/console registries) | [PROPOSED] |
| 11 | `outcome` | enum + detail | | yes | `succeeded`, `denied{reason}`, `failed{error_code}`, `ambiguous`, `interrupted` | [ARCH] outcome (ADMIN §3 L106; MVP §16 L1087) |
| 12 | `request_id` | bytes(16) | | if request-bound | | [PROPOSED] |
| 13 | `trace_id` | bytes(16) | | if traced | Link to P4 | [PROPOSED] |
| 14 | `operation_id` | bytes(16) | | if any | Long-running operation | [ARCH] idempotency/operation ID (ADMIN §3 L106) |
| 15 | `idempotency_digest` | bytes(32) | | if any | SHA-256 over (actor, key); raw key not stored | [ARCH] idempotency ID recorded (ADMIN §3 L106); digest form [PROPOSED] |
| 16 | `revisions` | `{old, new}` | | for mutations | Revisions/generations | [ARCH] (ADMIN §3 L106) |
| 17 | `diff` | `RedactedDiff` | ≤ 4 KiB | for configuration changes | Redacted credentials, secret configuration and customer content | [ARCH] (ADMIN §3 L104; MVP §15 L1047) |
| 18 | `effective_permissions` | `PermissionSummary` | ≤ 1 KiB | admin mutations | | [ARCH] (ADMIN §3 L106) |
| 19 | `claim_class` | enum | | admission/evidence events | `hardware_measured`, `administrator_authorized`, `runtime_observed` (`nv_stx_types::ClaimClass`, semantics SEAM-13); service, role and namespace bindings that are not hardware-measured are `administrator_authorized` | [ARCH] (MVP §3 L262, L274; MVP §18 L1323) |
| 20 | `extension` | `ExtensionProvenance` | | plugin/provider events | Package digest, provider digest, binding generation, pipeline generation, hook, lease/job ID | [ARCH] (MVP §16 L1087) |
| 21 | `mode` | `ModeStamp` | | yes | `production` or `development{epoch, signature_policy: enforced\|bypassed}` | [ARCH] mode, epoch and bypass explicit in deployment/test records (MVP §3 L250; MVP §4 L310) and mode exposed through local audit (PDE §3 L60); carried on every audit event [PROPOSED] (INV-TEL-44) |
| 22 | `reason` | string | ≤ 512 B | where required | Operator-supplied | [ARCH] reason where required (ADMIN §2 L85) |
| 23 | `details` | oneof per kind | ≤ 6 KiB | per kind | Typed payload owned by the emitting seam (e.g. SEAM-06 §3.19) | [PROPOSED] |
| 24 | `origin_flags` | u32 | | no value required (0 = no flag) | bit0 break-glass, bit1 recovery-role, bit2 bypass-used, bit3 log-export-origin | [ARCH] break-glass is audited (ADMIN §3 L106) |

[PROPOSED] An encoded event is at most 12 KiB, so it fits the SEAM-03 outbox event bound (16 KiB) with
its CloudEvents wrapper.

**The bytes (0.10)** [PROPOSED]. `schemas/telemetry/audit-event.v1.proto` (`package nvstx.audit.v1`, `message
AuditEvent`, proto3) is the single definition of the envelope bytes; `nv_stx_telemetry::audit` mirrors it with
hand-written prost structs and the codec, and the independent reference `tools/fixture-ref/telemetry/audit_ref.py`
(reading the `.proto` itself) writes the golden vectors `schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt`
(CT-TEL-60). The rules:

| Rule | Text |
|---|---|
| Encoding | The deterministic prost encoding: fields in number order, proto3 implicit-presence defaults (0, `false`, empty) omitted, `optional` scalars and a set oneof member always written. No `map` fields. This rule binds the writer: the encoder writes only this form. A reader does not refuse another valid protobuf form of the same fields (fields out of number order, an explicit default, a varint longer than minimal, a `uint32` or enum value above `u32::MAX`, read as its low 32 bits as prost reads it), and keeps and digests the exact bytes it got, never a re-encoding. Whether to refuse those forms is OD-TEL-23 gap (5) (0.10 R3) |
| Field 3 | `kind_code: uint32` only. The name lives in the §3.6 registry: a renderer looks the code up and renders a code it does not know as `unknown(<code>)` (§5). A renderer never trusts a name carried on the wire, and none is carried. Field 25 is reserved for an optional name, a compatible addition |
| Presence | proto3 cannot tell 0 from absent, so every required scalar and enum is invalid at 0: `schema_version`, `kind_code`, `occurred_unix_ns`, `action`, and every enum whose value 0 is `UNSPECIFIED` (`ScopeKind`, `StreamKind`, `ClockState`, `OriginalSource`, `SignaturePolicy`, and in `details` `MgtOrigin`, `LocalOnlyTransport`, `ReserveTier`, `AuditReserve`). A required message field must be present: `stream`, `clock`, `source`, `actor`, `target`, `outcome`, `mode` (fields 1-11 and 21 are required; field 24 `origin_flags` = 0 is legitimate and omitted). The one exception: `action` may be 0 on a kind whose registry row carries `action_zero = "pre-parse-denial"` (§3.6), and then only with a `denied` outcome |
| Field 10 for S3 | `action` of an `s3.*` kind is the `nv_stx_s3::op::S3OperationId` code (u16, 0x0001-0x7FFF, append-only; SEAM-07 INV-S3-43). It is 0 only for `s3.access.denied` when the request was refused before its operation could be classified: a request-head parse failure or an endpoint-resolution failure (SEAM-07 §3.2 steps 3-4), or a head that parses at a resolved endpoint but names no operation the producer can classify (no `S3OperationId` exists for it, so 0 is the only value; such a refusal is a pre-parse denial in the registry's sense). SigV4 verification (step 5) and the credential checks after it follow the head parse. The producer classifies the parsed head before it verifies the signature (nv-stx8 for nv-stx-lb; SEAM-07 does not name a classification step), so a SigV4 or credential denial carries its operation's code (0.10 R4, nv-stx8's review; the classification refusal 0.10 R5) |
| Field 10 for `rpc` (0.15) | `action` of an `rpc.*` kind is the SEAM-08 `nvrpc/1` code of the refused request, `service × 0x100 + method` (SEAM-08 0.13 §3.26: EXEC `Dispatch` is 0x0103), so it is never 0. A rejection made before a method was decoded (a forged peer refused at accept, a HELLO-stage refusal) carries SEAM-08's reserved non-zero `PRE_DISPATCH` code, never 0. `rpc.request.rejected` has no `action_zero` |
| `rpc.request.rejected` envelope (0.15, INV-TEL-55) | The whole envelope names nothing of the refused request beyond its `RequestId`: `stream.scope` and `target.scope` are `Node` (this node's `NodeId`), never the namespace, tenant or bucket the request claimed (a `namespace_mismatch` never records the claimed namespace); `target.resource_kind` and `resource_id` are empty; `actor` is `system {service}` naming the peer's role as HELLO admission verified it (`nv-stx-lb`, or `nv-stx-storage` for storage-to-storage control), and only for an admitted peer, or `local_peer` for a local-socket peer whose identity was not verified (`forged_peer`); `outcome` is `denied` with the SEAM-20 code of the refusal; `reason`, `diff`, `revisions`, `effective_permissions`, `extension`, `trace_id`, `operation_id` and `idempotency_digest` are absent (a `trace_id` would repeat the `RequestId`, INV-TEL-45, or carry a forged peer's own bytes); `request_id` is the rejected request's (the first one, for a summary record). No capability, permit or token byte appears anywhere. The encoder refuses this kind with any of those fields set or a non-`Node` scope. Since revision 2 of 0.15 (nv-stx3's owner rulings Q2 and L3) both codecs also enforce: `stream.stream_kind` is S1 (the node spool, §3.7); `stream.partition` is empty (Q2: S1 is sequenced per (node, boot) with no partition dimension, T2's partition is the forwarder's shard and never the producer's, a namespace partition means nothing at node scope, folding by reason, peer or listener is in-memory rate limiting and never stream structure, and a 16-byte value could carry a namespace ID against INV-TEL-55), refused as `Invalid(stream.partition)`; `request_id` equals `details.first_request_id` (`Invalid(request_id)`); a `system` actor's `service` is `nv-stx-lb` or `nv-stx-storage`, the two `nvrpc/1` HELLO roles (SEAM-08 OD-RPC-18), and any other service is `Invalid(actor)`. Each rule has a refusal vector paired with a golden (`refuse-rejected-partition`, `-stream-kind-j1`, `-stream-kind-t1`, `-request-id-not-first`, `-system-service-agent`, `-system-service-kms`; golden `rpc-request-rejected-storage-peer` keeps the storage role) |
| No principal | When there is no authenticated principal (an unknown access key, a bad signature) the actor is `anonymous`, which carries nothing: never the client-supplied access-key ID, whole or in part, and no redacted form of it. A valid credential of another namespace (`AUZ_NAMESPACE_MISMATCH`, SEAM-07 §3.5 resolution step 8, "no detail about the other namespace") is recorded exactly as an unknown access key: actor `anonymous`, the endpoint's namespace stream, and the unknown-key reason `AUZ_CREDENTIAL_UNKNOWN`, which nv-stx-auth already returns whether or not the key exists in another namespace. The endpoint namespace's auditor therefore learns neither that the key exists elsewhere nor the other namespace's principal. `anonymous` is an envelope marker for "no principal authenticated in this namespace". It is never an anonymous S3 access mode: SEAM-14 has no anonymous principal, and SEAM-07 refuses unsigned requests (OD-S3-07) (0.10 R4) |
| Denial reason | `denied{reason}` and `failed{error_code}` hold a code name of SEAM-20 registry shape (`AUZ_*`, `S3_*`, `NET_*`, `MGT_*`, ...; `[A-Z][A-Z0-9_]{0,63}`), never free text. Whether the code is registered is checked by the producer and the renderer, not by the codec, which has no SEAM-20 registry dependency |
| Singular | The schema has no `repeated` field, and a compatible addition is never `repeated`. A field number that occurs twice in one message level, defined or not, and a second member of one oneof are refused (`Malformed`) at every level the reader defines; the bytes inside a field the reader does not define are not walked. Protobuf would merge a repeated embedded message or keep the last scalar, and a reader that kept the first value, or replaced instead of merging, would read another event: refusing the bytes is the one reading every decoder shares (0.10 R1, /check-security L2). A field key above `u32::MAX` and a varint whose tenth byte is above 1 (over 64 bits) are not protobuf and are refused (`Malformed`) by the walk as by the decoder, so the two never disagree on where a level's fields are (0.10 R2) |
| Free text | `route`, `reason`, `realm`, `issuer`, `sudo_user`, `operation_name`, `service`, `hook` and `resource_kind` may contain control characters; any renderer or export escapes them. The decoded event's `Debug` (`DecodedAuditEvent`) shows only the kind and lengths, never the bytes or a field value (0.10 R1) |
| Sizes | An encoded event ≤ 12,288 bytes; its `details` value (field 23's content) ≤ 6,144 bytes; `diff` ≤ 4 KiB and `effective_permissions` ≤ 1 KiB encoded; `reason` ≤ 512 bytes. IDs are 16 bytes (never all zero for `event_id`), `idempotency_digest` 32 bytes |
| `details` | Field 23 is a message `AuditDetails` wrapping one oneof. **A member's field number is its kind code**: every code is `0xDDDDNNNN` with DDDD ≤ 0x1FFF (§3.6), so it is a valid protobuf field number (< 2^29) outside 19000-19999. A `details` value holds exactly one member, numbered by field 3; any other member number, or none, is refused. The number is read from the bytes, so a member the reader does not define is checked too and kept as bytes. A kind whose registry `details_schema` names a message of this file must carry it |
| Owners | Each owning seam defines its `details` members; TEL never defines a second copy. 0.10 defines SEAM-18's `TelAuditReserveTierChanged` and holds SEAM-17's `MgtCommon`, `MgtClaimRenewed` and `MgtLocalOnlyRefused` in this file until SEAM-17 publishes them in its own file (moving a message between files does not change its bytes). Slots 65537 and 65538 (`s3.access.allowed`, `s3.access.denied`; SEAM-14 with SEAM-07) and 458753 (`mgt.session.bootstrap_consumed`) are held for SEAM-14's `S3AccessAllowed`, `S3AccessDenied` and `MgtBootstrapConsumed` in `auz-audit-details.v1.proto` (owed; SEAM-14 §3.21 names a `.json` file today); until then those kinds carry no `details`, or a member the reader keeps as bytes. An S3 access event's common fields are the envelope's: `request_id` (12), `trace_id` (13, the `RequestId`'s bytes, INV-TEL-45), `action` (10), `actor` (8), `target` (9: after endpoint resolution, the scope is the endpoint's namespace (SEAM-07 §3.5 resolution step 7), never the credential's; before endpoint resolution, the scope is system and there is no resource. `resource_id` is the resolved `BucketId` only once the bucket name has been resolved, which the kernel does after verification (SEAM-07 §3.9 tag 5), so a SigV4 or credential denial, and any denial before the bucket is resolved, has the namespace scope and no resource (0.10 R5). The client's unresolved bucket string is S3-class data (§3.2, INV-TEL-10) and never appears in `resource_id`, `resource_kind`, `reason` or any text field (SEAM-07 OD-S3-22), so a foreign bucket looks like a missing one (0.10 R4). The object key appears only in the S3-class redacted form of §3.2, a compatible addition to `AuditTarget`) and `outcome` (11). No `details` message has a secret field |
| Never re-encode | The stored bytes are the event: the J1 `0x0100` payload is the exact bytes (SEAM-19), and batch digests cover them (§3.8). A decoder keeps the exact input bytes, and no path re-encodes a decoded event for storage, sealing, export or forwarding: prost drops unknown fields, so a re-encoding can lose them (the nv-stx-rpc `proto.rs` rule). Re-encoding is a test of the golden vectors only |
| Refusals | `encode` and `decode` refuse, in this order: an event over 12 KiB; `details` over 6 KiB; bytes that are not this message (including a repeated field number or a second oneof member, rule "Singular"); `schema_version` ≠ 1; a missing required field or a 0 where 0 is invalid; a value outside its contract (including a `node_root` actor whose uid is not 0, a `local_peer` whose uid is 0, a scope whose IDs do not match its kind); an `outcome` that is none of the five field-11 values (`accepted_async` is not one, SEAM-17 §3.23); a `mode` that is neither `production` nor `development{epoch ≥ 1, signature_policy: enforced\|bypassed}`; a `details` member not numbered by the kind |

Sub-message layouts (field numbers as in the `.proto`; every message keeps its unused numbers for growth):

| Message | Fields |
|---|---|
| `TelemetryScope` (§3.2) | 1 `kind: ScopeKind` (system 1, node 2, tenant 3, namespace 4), 2 `node_id`, 3 `tenant_id`, 4 `namespace_id` (16 bytes each; system carries none, node only `node_id`, tenant only `tenant_id`, namespace `tenant_id` and `namespace_id`) |
| `AuditStreamRef` (field 4) | 1 `scope`, 2 `stream_kind: StreamKind` (T1 1, T2 2, S1 3, J1 4, K1 5, V1 6, C1 7; §3.7), 3 `partition` (≤ 16 bytes) |
| `ClockQualityStamp` (field 6) | The §3.18 type, not a new layout: 1 `state: ClockState` (1-5, the SEAM-06 §3.15.3 states), 2 `optional uint64 uncertainty_ns` (absent = unknown), 3 `policy_generation` |
| `AuditSource` (field 7) | oneof: 1 `live {1 node_id, 2 service (1-32 bytes), 3 boot_epoch}`, 2 `reconciled {1 original_source: os 1 \| ssh 2 \| console 3, 2 original_unix_ns, 3 importer: live}` |
| `Actor` (field 8) | oneof: 1 `principal {1 principal_id, 2 realm, 3 session_id (empty or 16 bytes), 4 issuer, 5 authn_method, 6 assurance}`; 2 `node_root {1 uid (0), 2 gid, 3 pid, 4 loginuid, 5 optional sudo_user}` (SEAM-17 §3.22); 3 `local_peer {1 uid (not 0), 2 gid, 3 pid, 4 loginuid}`, a non-root local-socket peer, so a refused peer's identity is not repeated in `details`; 4 `system {1 service}`; 5 `anonymous {}` (no principal; carries nothing). The delegation chain is a compatible addition |
| `AuditTarget` (field 9) | 1 `scope`, 2 `resource_kind` (≤ 32 bytes), 3 `resource_id` (≤ 16 bytes). SEAM-17 §3.23's authority and full parent chain are a compatible addition (fields 4 and later) |
| `AuditOutcome` (field 11) | oneof, exactly the field-11 values [ARCH]: 1 `succeeded {}`, 2 `denied {1 reason (a code name of SEAM-20 registry shape, 1-64 bytes)}`, 3 `failed {1 error_code (the same shape)}`, 4 `ambiguous {}`, 5 `interrupted {}` |
| Fields 16-18, 20 (stubs) | `Revisions {1 old_revision, 2 new_revision}`, `RedactedDiff {1 redacted_json}`, `PermissionSummary {1 action, 2 policy_generation, 3 decision}`, `ExtensionProvenance {1 package_digest, 2 provider_digest, 3 binding_generation, 4 pipeline_generation, 5 hook, 6 lease_or_job_id}` |
| Field 19 | `ClaimClass` enum with the `nv_stx_types::ClaimClass` codes (1-3); 0 = not an admission or evidence event |
| `ModeStamp` (field 21) | oneof, exactly the field-21 forms [ARCH]: 1 `production {}`, 2 `development {1 epoch (≥ 1), 2 signature_policy: enforced 1 \| bypassed 2}` |
| `MgtCommon` (SEAM-17 §3.23) | 1 `origin: MgtOrigin` (http_node 1, http_cluster 2, local_socket 3, console_channel 4, recovery 5, http_console 6 (#1254)), 2 `operation_name` (1-64 bytes), 3 `route_registry_version`, 4 `accepted_async` |
| `MgtClaimRenewed` (member 458754) | 1 `common`, 2 `claim_id` (16 bytes), 3 `secret_generation` (≥ 1; the secret itself is never recorded) |
| `MgtLocalOnlyRefused` (member 458755) | 1 `common`, 2 `route` (1-128 bytes: the route registry's path template, e.g. `/local/v1/node/claim`, never the raw request path or query; a request that matched no route records the fixed token `unrouted`; the route side is SEAM-17's, requested in §13), 3 `transport: LocalOnlyTransport` (local_socket 1, tcp_listener 2, console_channel 3), 4 `suppressed` (refusals from the same uid folded into this record, §3.7) |
| `TelAuditReserveTierChanged` (member 786433) | 1 `from_tier`, 2 `to_tier` (`ReserveTier`: normal 1, warn 2, mutation-floor 3, recovery-floor 4; different), 3 `reserve: AuditReserve` (node spool 1, host-journal share 2, namespace outbox 3, R1 store 4, K1 5, V1 6, C1 7; §3.9) |
| `IoObjectPublished` (member 131073, 0.15; SEAM-05 owns its content, SEAM-05 E11) | 1 `commit_id` (16 bytes, SEAM-02 `CommitId`), 2 `internal_generation` (16 bytes, `InternalGenerationId`), 3 `public_version_id` (1-27 bytes, the `PublicVersionId` text form, SEAM-08 §3.28), 4 `version_seq` (≥ 1, SEAM-03 `VersionSeq`). No object key, payload digest or other request's identifier: the bucket is `target.resource_id`, and the object key enters only as the §3.2 S3-class redacted `AuditTarget` addition, owed with it (§3.6 row) |
| `RpcRequestRejected` (member 983041, 0.15; SEAM-08 owns its content, SEAM-08 §7) | 1 `reason: RpcRejectReason` (closed, append-only: capability_invalid 1, namespace_mismatch 2, permit_mismatch 3, permit_issuer_mismatch 4, forged_peer 5; 0 refused), 2 `peer_node_id` (16 bytes: the peer's verified `NodeId`, or for `forged_peer` the `NodeId` it claimed, empty when it claimed none), 3 `peer_verified` (true only when the peer passed HELLO admission; false for `forged_peer`), 4 `first_request_id`, 5 `last_request_id` (16 bytes each; a first-in-window record sets both to the rejected request, a summary record the first and last request it counts, §3.7 "Rejection folding"), 6 `folded` (≥ 1: the rejections this record stands for). Nothing else (INV-TEL-55) |
| `AuditRef` (0.15; the bytes SEAM-08 `AuditEvidence.persisted` carries) | 1 `stream: AuditStreamRef`, 2 `event_id` (16 bytes), and the position as oneof: 3 `outbox {1 partition (≤ 0xFFFF), 2 commit_order}`, 4 `head {1 seq}`, 5 `spool {1 node_id (16 bytes), 2 boot (≥ 1), 3 seq (≥ 1)}`, 6 `journal {1 node_id, 2 seq}`, 7 `external {1 store: ExternalStore (kms 1, verifier 2, console 3), 2 index}`. Exactly one position member. **Each stream kind fixes its partition and its position** (revision 2 of 0.15, nv-stx3 MED-2), and both codecs (`envelope.rs` `validate_ref`, `audit_ref.py` `validate_ref`) enforce it: T1 carries a 2-byte big-endian `u16` partition equal to `outbox.partition` and an `outbox` position; T2 a 2-byte big-endian `u16` partition (the forwarder's shard) and a `head` position; S1 an empty partition and a `spool` position; J1 an empty partition and a `journal` position; K1, V1 and C1 an empty partition and an `external` position whose `store` is `kms` (1), `verifier` (2) and `console` (3) respectively. A partition of the wrong shape for its kind, or a T1 partition that differs from `outbox.partition`, is `Invalid(stream.partition)`; a position member (or store) of another kind is `Invalid(position)`, checked after the member's own rules (a valid `external` position under T1, T2, S1 or J1 included; revision 3, nv-stx3 N2, four paired vectors). **The ref's stream is admission's, never the envelope's** (revision 3 of 0.15, nv-stx3 N3): kernel admission builds an `AuditRef`'s stream from the stream of the path that admitted the event (§3.7) and never copies it from the event envelope's field 4 `stream`. With the per-kind rule above, an event admitted on S1, J1, K1, V1 or C1 gets an empty ref partition, one admitted on T1 gets the outbox partition, and one admitted on T2 gets the audit head's partition (§3.7, `AuditHead.seq` per `(domain, scope, partition)`). The envelope's `stream.partition` still allows up to 16 bytes for every kind, so the two may differ: a reader locates an event by the ref's position, never by comparing the ref's stream with the envelope's. Enforcing the per-kind partition rule on the envelope itself carries to X10b, because main's frozen J1 event golden `fields-all` carries partition `0001`. **The bytes are canonical** (revision 2 of 0.15, nv-stx3 Q3): a decoder accepts only bytes equal to the deterministic encoding of what they decode to, so an unknown field, a default value written out and fields out of number order are `Malformed`. SEAM-05 stores `persisted` with the staged manifest and the published version and SEAM-08 returns it on `Reconcile`, and both compare these bytes, so one reference has exactly one encoding. The largest real form (a namespace S1 stream, which has no partition, and a `spool` position whose `boot` and `seq` are `u32::MAX` and `u64::MAX`) is 99 bytes encoded (86 with one-byte `boot` and `seq`); the other kinds' largest forms are smaller (J1 93, T1 83, T2 79, K1/V1/C1 77; `audit_ref.py` `largest_forms()` recomputes them and `--check` fails if 99 is not the maximum). An `AuditRef` is at most 128 bytes (SEAM-08 0.13 §3.28); 128 bytes padded with an unknown field are `Malformed`, 129 bytes are `RefTooLarge` before parsing. It is self-describing on purpose: `persisted` is stored with the staged manifest and the published version and outlives the envelope that carried it, so it keeps its stream |

Field 2 `event_id` is an `AuditEventId` (SEAM-02 0x00A3). Its issuer for J1 events is nv-stx-agent, which needs a
SEAM-01 `[mint.kinds]` grant for 0x00A3 (requested, §13). Field 10 `action` for `mgt.*` events is the MGT operation
code of the route registry (SEAM-17 §3.23), whose numbering SEAM-17 owns (requested, §13). [ARCH] Audit stores no keys or plaintext payloads (MVP §16 L1095). [ARCH] Outbox
events use CloudEvents serialization with stable scoped identifiers (CPD §3 L97; COV §4 L101), and product
ACL/delete/retention events keep the versioned nv-stx event schema where standard S3 notifications cannot
represent them (COV §6 L166).

```rust
// crates/nv-stx-telemetry/src/audit/envelope.rs
pub struct AuditEventDraft {        // built by the emitting component; the kernel completes and admits it
    pub kind: AuditKind,
    pub scope: TelemetryScope,
    pub actor: Actor,
    pub target: AuditTarget,
    pub action: ActionCode,
    pub outcome: AuditOutcome,
    pub correlation: Correlation,   // request_id, trace_id, operation_id, idempotency_digest
    pub revisions: Option<RevisionChange>,
    pub diff: Option<RedactedDiff>,
    pub claim_class: Option<nv_stx_types::ClaimClass>,  // HardwareMeasured | AdministratorAuthorized | RuntimeObserved (semantics SEAM-13)
    pub extension: Option<ExtensionProvenance>,
    pub reason: Option<BoundedText<512>>,
    pub details: AuditDetails,      // per-kind typed payload; never contains a NeverEmit type
}
pub enum AuditOutcome { Succeeded, Denied(DenyReason), Failed(nv_stx_errors::Code), Ambiguous, Interrupted }
pub struct AuditRef { pub stream: AuditStreamRef, pub event_id: AuditEventId, pub position: AuditPosition }
pub enum AuditPosition {
    Outbox { partition: u16, commit_order: u64 },   // namespace data path (SEAM-03 §3.12)
    Head { seq: u64 },                              // MD-domain audit head (infrastructure, administrative)
    Spool { node: NodeId, boot: u32, seq: u64 },    // node protected spool, pending forwarding
    Journal { node: NodeId, seq: u64 },             // host journal
    External { store: ExternalStore, index: u64 },  // KMS log, verifier store, console store
}
```

`AuditRef` is what SEAM-08 `AuditEvidence { required, persisted: Option<AuditRef> }` carries
[PROPOSED]; (0.15) on the wire it is the deterministic encoding of the `AuditRef` message above, at most 128 bytes, and
`Outbox.partition` is written as a `uint32` whose value fits `u16`. Only that encoding decodes (canonical bytes, the
`AuditRef` row above), and the stream kind fixes which `AuditPosition` variant it carries.

[PROPOSED] (#1103, lane nv-stx3) **Envelope.** action = MGT audit_code 10 (system.console_bindings.create).

- claim_class is 3, target is console_binding, and request_id is empty (as in the other agent J1 events).
- idempotency_digest (field 15) = SHA-256(principal 16 bytes || Idempotency-Key bytes), the (actor, key) form the code writes (open for the SEAM-18 owner to confirm).

### 3.6 Audit event-kind registry

[PROPOSED] Names follow `<domain>.<entity>.<action>` with the seam code or component as domain (the form
SEAM-06 §3.19 already uses). Codes are u32, append-only, registered in `schemas/telemetry/audit-kinds.v1.toml`
with `{code, name, stream, requirement, details_schema, owner_seam, arch_source}`. Owning seams define
`details`; TEL owns the envelope, stream assignment and requirement class. The requirement classes are
defined in §3.7. Owning seams contribute kinds as rows of `schemas/telemetry/audit-kinds.v1.toml`; there are no per-seam fragment files (SEAM-24's `bak-events.json` and SEAM-26's `nvp-events.json` become `bak.*` and `nvp.*` rows of that file) [PROPOSED].

**The registry file (0.10)** [PROPOSED]. The registry is TOML, on the `schemas/errors/*.toml` precedent: the workspace
has no YAML parser, and the `toml` crate is already in it (nv-stx's ruling as SEAM-18 approver, 4 November 2026).
`audit-kinds.v1.yaml` in any seam document means `audit-kinds.v1.toml`; other seams correct the name at their next
version. The file holds `[[domain]]` rows (`code` = DDDD, `prefixes` = the name domains of that range, the table
below), `[[kind]]` rows with the columns above, and `[[reserved]]` rows (`{code, name, note}`) for withdrawn kinds.
`cargo xtask codegen` (generator `audit-kinds`; `--check` in CI) validates it and writes
`crates/nv-stx-telemetry/src/generated/audit_kinds.rs`; nothing is generated from an invalid registry. The rules:

| Rule | Text |
|---|---|
| Codes | `0xDDDDNNNN`: DDDD a declared domain, 1 ≤ DDDD ≤ 0x1FFF (so the code can number its `details` member, §3.5), NNNN ≠ 0; unique |
| Names | `<domain>.<entity>.<action>`, each segment `[a-z][a-z0-9_]*`; the first segment is a prefix of the code's domain; unique |
| Columns | `stream`: `namespace` \| `infrastructure` \| `administrative` \| `node` \| `kms` \| `verifier` \| `console` \| `per-scope`; `requirement`: `A1` \| `A2` \| `policy` (per the namespace audit policy); `details_schema`: `none`, or `<file under schemas/telemetry/>#<Message>`, suffixed ` (owed)` while its owner has not published it; `owner_seam`: `SEAM-NN`; `arch_source` non-empty; optional `action_zero = "pre-parse-denial"`, only on a `.denied` kind (field 10 may then be 0 on a denial before the operation could be classified, §3.5) |
| Append-only | A code or name is never renumbered or reused. A withdrawn kind moves to `[[reserved]]`, and its code and name are never registered again |
| Unknown codes | A reader keeps an event whose code it does not know, verbatim, and renders the code `unknown(<code>)` (§5) |

First rows (WP-D0-05 S4c-1a; codes assigned in this order; SEAM-26 §3.20 already names the `nvp.*` codes
0x000E0001-0x000E0040, which SEAM-26 registers as rows):

| Code | Name | Stream | Requirement | `details_schema` | Owner | Source |
|---|---|---|---|---|---|---|
| 0x00010001 | `s3.access.allowed` | namespace | A2 (begin-durable for a read whose namespace policy requires read audit; an audited mutation's record is A1, §3.7) | `auz-audit-details.v1.proto#S3AccessAllowed (owed)` | SEAM-14 | MVP §16 L1091; §3.7; SEAM-14 §3.21 |
| 0x00010002 | `s3.access.denied` (`action_zero = "pre-parse-denial"`) | namespace | A1 | `auz-audit-details.v1.proto#S3AccessDenied (owed)` | SEAM-14 | MVP §16 L1091; SEAM-14 §3.21 |
| 0x00070001 | `mgt.session.bootstrap_consumed` | node (J1) | A1 | `auz-audit-details.v1.proto#MgtBootstrapConsumed (owed)` | SEAM-14 | ADMIN §1.1 L25; SEAM-14 §3.21 (activation claim consumed, "name requested") |
| 0x00070002 | `mgt.claim.renewed` | node (J1) | A1 | `audit-event.v1.proto#MgtClaimRenewed` | SEAM-17 | ADMIN §3 L106 (every administrative mutation is audited); SEAM-17 §3.22 claim-info renewal. (1.0, #1038) Its producer: the agent writes it in the renewed claim's `0x8023` batch (OD-TEL-23): actor `node_root`, target `node_claim`, action 3, `MgtClaimRenewed` {`claim_id`, `secret_generation`}. Golden: `claim-renewed-local` (n 39) |
| 0x00070003 | `mgt.local_only.refused` | node (J1) | A1 | `audit-event.v1.proto#MgtLocalOnlyRefused` | SEAM-17 | ADMIN §9.5 L332; SEAM-17 §3.22 (a refused local-only request is audited) |
| 0x00070004 | `mgt.session.created` | node (J1) | A1 | `auz-audit-details.v1.proto#MgtSessionCreated (owed)` | SEAM-14 | ADMIN §3 L106; SEAM-14 §3.21 (node login succeeded). Envelope: J1, Node scope, actor principal {realm `local`, `session_id`}, target {Node, resource_kind `node_session`, the session ID}, claim class RuntimeObserved; no action-zero [PROPOSED] (S1.11, #1015). (1.0, #1033) A second producer: the node claim's restricted session, with action 2 `local.node.claim`, after the consume batch and before the 201. If the record is not durable, the session is revoked and the claim answers session null |
| 0x00070005 | `mgt.session.revoked` | node (J1) | A1 | `auz-audit-details.v1.proto#MgtSessionRevoked (owed)` | SEAM-14 | ADMIN §3 L106; SEAM-14 §3.21 (node logout). Envelope as 0x00070004 [PROPOSED] (S1.11, #1015) |
| 0x00070006 | `mgt.session.login_failed` (1.0) | node (J1) | A1 | `audit-event.v1.proto#MgtLoginRefused` {1 common `MgtCommon`, 2 `source_key` 1-16 B (the throttle's `SourceKey` of the window's first refusal), 3 `suppressed` uint32} | SEAM-14 | Anonymous actor, target the node, action 8 `auth.sessions.create`, Denied `AUZ_LOGIN_FAILED`; folded per §3.7 "Refused node logins" [PROPOSED] (S1.11, #1033) |
| 0x00070007 | `mgt.session.login_throttled` (1.0) | node (J1) | A1 | `audit-event.v1.proto#MgtLoginRefused` (as 0x00070006) | SEAM-14 | As 0x00070006, Denied `AUZ_RATE_LIMITED` [PROPOSED] (S1.11, #1033) |
| 0x0007000D | `mgt.account.created` (1.0, #1499) | node (J1) | A1 | `audit-event.v1.proto#MgtAccountChanged` {1 common `MgtCommon`, 2 `principal_id` 16 B, 3 `role_set` 1-3 (bit 0 `node.operator`, bit 1 `node.read-only`)}, never the login, the password or its verifier | SEAM-17 | ADMIN §3 L106; SEAM-14 §3.19. A node.admin created a node-local account (`POST /v1/system/accounts`, action 39), in the one batch of its `0x8060` record; actor the node.admin principal, target the node [PROPOSED] |
| 0x0007000E | `mgt.account.disabled` (1.0, #1499) | node (J1) | A1 | `audit-event.v1.proto#MgtAccountChanged` (as 0x0007000D: the principal and the roles it held) | SEAM-17 | ADMIN §3 L106; SEAM-14 §3.19. A node.admin disabled a node-local account (`…/{principal_id}/disable`, action 40), in the one batch of its next `0x8060` generation [PROPOSED] |
| 0x000C0001 | `tel.audit.reserve_tier_changed` | per-scope | A1 | `audit-event.v1.proto#TelAuditReserveTierChanged` | SEAM-18 | MVP §16 L1195; §3.9 |
| 0x00020001 | `io.object.published` (0.15) | namespace (T1) | A1: every publication, in every namespace (SEAM-05 0.6; no namespace policy can turn it off until SEAM-05's owed per-namespace rule exists). The object key is not in `details`; it enters only as a §3.2 S3-class redacted `AuditTarget` addition, owed with the kind's producer (X10b) | `audit-event.v1.proto#IoObjectPublished` | SEAM-05 | MVP §20 L1438 ("mandatory audit capture for the mutation"); SEAM-05 E11, INV-IO-48 |
| 0x00020002 | `io.replay.record_quarantined` (1.0, #1667) | namespace | A1 | `audit-event.v1.proto#IoReplayRecordQuarantined` {1 `segment_id` 16 B, 2 `offset`, 3 `len` (0 = to the segment's end), 4 `reason_code` (the SEAM-20 code that refused it, never 0), 5 `commit_id` 0 or 16 B, 6 `internal_generation` 0 or 16 B} | SEAM-05 | MVP §16 L1095; SEAM-04 §3.19 step 3. The start replay of option (A) quarantined an acknowledged record it cannot publish; the replay is the actor, every start writes it again while the record stays quarantined, and it carries no object key or payload (the bucket is the target when the record's `OBJECT_META` decodes, else the namespace) [PROPOSED]. The next `io` codes are claimed by open branches (`io.publication.superseded`, `io.object.withdrawn`) and land with their code |
| 0x000F0001 | `rpc.request.rejected` (0.15) | infrastructure (S1, node scope) | A1, which for a refusal kind means "mandatory, never dropped" (every admitted record is kept, and a folded rejection is counted into a record, with the one bounded crash loss of §3.7 "Rejection folding"), not "durable before an acknowledgement": nothing is acknowledged, the refusal is answered on the wire first and the record is admitted after it (§3.9 exemption) | `audit-event.v1.proto#RpcRequestRejected` | SEAM-08 | MVP §16 L1095 (security-relevant events audited); SEAM-08 §7; INV-TEL-55 |
| 0x00010003 | `auz.credential.seal_integrity_failed` (0.16) | infrastructure (S1, node scope; system-only, never a namespace or tenant stream) | A1, which for a refusal kind means "mandatory, never lost without a count" (§3.7 "Integrity alarms"), not "durable before an acknowledgement": nothing is acknowledged, the caller's answer is the unknown key's and goes first | `auz-audit-details.v1.proto#CredentialSealIntegrityFailed (owed)` | SEAM-14 | MVP §16 L1091 (security audit; one namespace's administrator cannot inspect another's records); MVP §16 L1107 (security observations of unsure tenant attribution stay system-only); SEAM-14 §3.8 0.28 (per-record integrity faults) |
| 0x000A0002 | `dev.mode.enable` (1.0) | node (J1) | A1 | none | SEAM-19 | ADMIN §9.5 L332-L336; `action` = SEAM-17 MGT audit_code 5 [PROPOSED] (S1.7/S1.8, #1027) |
| 0x000A0003 | `dev.mode.disable` (1.0) | node (J1) | A1 | none | SEAM-19 | ADMIN §9.5 L336, L344; `action` = SEAM-17 MGT audit_code 6 [PROPOSED] (#1027) |
| 0x000A0004 | `dev.mode.refused` (1.0) | node (J1) | A1 | none | SEAM-19 | ADMIN §9.5 L332; ADMIN §3 L106; `action` = MGT audit_code 5 or 6, and the record carries the route's code, or 1. One record per refusal, written before the answer, none on a persistence failure [PROPOSED] (#1027) |
| 0x000A0005 | `dev.mode.ineligible` (1.0) | node (J1) | A1 | none | SEAM-19 | ADMIN §9.5 L344; `action` = SEAM-17 MGT audit_code 6, with the production mode stamp; written when the disable sequence persists `ProductionIneligible` (SEAM-19 §3.21) [PROPOSED] (#1056) |
| 0x000A000D | `dep.upgrade.settled` (1.0, #3905, #3919) | node (J1) | A1 | `audit-event.v1.proto#DepUpgradeSettled` {1 common `MgtCommon`, 2 `upgrade_id` 16 B, 3 `from_digest` 32 B (all zero = the bootstrap core), 4 `to_digest` 32 B, 5 `state`, 6 `loaded_digest`} | SEAM-19 | ADMIN §3 L106; q134 (XO 22 November 2026: settled by the product, no operator step). The agent self-settled a core upgrade's `0x8041` record out of `activation_uncertain` or `failed_after_boundary` (SEAM-19 §3.18.2 R8), written in the settling record's batch; actor the system `agent`, `action` 160 `agent.upgrade.settle` (not a route-registry row) (`services/nv-stx-agent/src/mgmt/upgrade_audit.rs:80-84`). The validator (`crates/nv-stx-telemetry/src/audit/envelope.rs:1469-1486`) admits `state` 7, 12 or 13 only, and a 32-byte `loaded_digest`, which may be empty only for state 12 with an all-zero `from_digest` (the record settled by its SEAM-19 `0x0044` from fingerprint, key 11 absent; #3919). An empty `loaded_digest` with state 12 and a real `from`, or with state 13 and a zero `from`, is refused (golden vectors `dep-upgrade-settled-reverted-bootstrap`, `refuse-upgrade-settled-reverted-loaded-missing-real-from` and `refuse-upgrade-settled-superseded-loaded-missing-zero-from` in `schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt`) [PROPOSED] |
| 0x000A000E | `dep.storage.webhook_file_installed` (1.0, #3953) | node (J1) | A1 | `audit-event.v1.proto#DepStorageWebhookFileInstalled` {1 common `MgtCommon`, 2 `name`, 3 `kind` (1 key, 2 trust_anchor), 4 `sha256` 32 B, 5 `content_len`} | SEAM-19 | ADMIN §3 L106; SEAM-17 INV-MGT-13 (no secret in audit); operator ruling on CP-001 (webhook CA and key delivery is a product route); code and action from the XO number register, 23 November 2026. A node administrator delivered one of the storage service's webhook files through SEAM-17's `PUT /v1/system/config/webhook-files/{webhook_file_name}`; written by the agent in the host-journal batch of the SEAM-19 `0x0045` `WebhookFileDelivery` record that binds the helper's `install_webhook_file`; actor the session principal, target the node, `action` 162 `system.config.webhook_files.put` (`services/nv-stx-agent/src/mgmt/webhook_files.rs:48-50`). The validator (`crates/nv-stx-telemetry/src/audit/envelope.rs:1527-1537`) admits a `name` of `[a-z0-9][a-z0-9._-]{0,63}`, `kind` 1 or 2, a 32-byte `sha256` and `content_len` 1..65,536; never the content, its base64 or a path (`schemas/telemetry/audit-kinds.v1.toml:1531-1544`) [PROPOSED] |
| 0x00010004 | `auz.peer.namespace_mismatch` (0.16) | infrastructure (S1, node scope; system-only, never a namespace or tenant stream) | A1, as 0x00010003 | `auz-audit-details.v1.proto#PeerNamespaceMismatch (owed)` | SEAM-14 | MVP §16 L1091; MVP §16 L1107; MVP §6 L448 (credential, endpoint binding and namespace service identity agree) |

**Rows 0x00010003 and 0x00010004: details and dedupe (0.16)** [PROPOSED]. SEAM-14 owns both `details` messages
(owed, `auz-audit-details.v1.proto`); this seam fixes their field shapes, which SEAM-14 implements. Every enum below
takes only the values registered in its row: a new value is a row change, codes are append-only and never reused, an
unknown code is malformed at decode, and value 0 is refused (the §3.5 rule for a required enum). An `optional` field is
present exactly when the row says so: under the §3.5 proto3 presence rule a required scalar that is 0 is refused, so a
value that may not exist is never a required field. The envelope, answer, reserve and loss rules shared by both kinds
are in §3.7 "Integrity alarms".

| Kind | Rule | Text |
|---|---|---|
| 0x00010003 | Producer and cause | nv-stx-storage's CP-019 host, where a per-record integrity fault on a stored S3Credential `0x08` is decided (SEAM-14 §3.8 0.28): the record is never used and the caller gets the unknown key's answer. So the per-request `s3.access.denied` that nv-stx-lb writes to the endpoint namespace's stream, from the only answer it sees, is the unknown key's (`s3-access-denied-unknown-key`) in every field except the per-event ones (`event_id`, `occurred_unix_ns`, `clock`, `request_id`, `trace_id`). It is not byte-identical, because `event_id` is CSPRNG (§3.5 field 2) |
| 0x00010003 | `credential_id`, `credential_generation` | `optional` SEAM-02 `CredentialId` (the internal ID, never the access key ID, the secret or sealed bytes) and `optional` u64. Present exactly for `aead`, where the value decoded and passed its owner check, so its IDs are trusted; absent for `malformed` and `foreign_owner`, because a value that fails decode or the owner check (SEAM-03 INV-MD-05) has no trusted IDs (SEAM-14 0.28, CP-019's `AlarmKey::StoredKey`; SEAM-03 0.31) |
| 0x00010003 | `tenant_id`, `namespace_id` | IDs, never names: the scope the record was read under (the key header, the endpoint's namespace). Never the owner the record claims, which for `foreign_owner` is another namespace |
| 0x00010003 | `reason` | 0 unspecified (refused), 1 `aead`, 2 `malformed`, 3 `foreign_owner`. The set is open (nv-stx3's ruling as owner on #716 F1/F2, 6 November 2026): reasons are registered in this row; a new reason is a row change; an unknown code is malformed at decode. 0 stays unspecified and refused, and codes are append-only and never reused. The §3.12 counter's `{reason}` label takes only the values registered here, so its cardinality is bounded by this row. SEAM-03's principal-facts reason (nv-stx's SEAM-03 0.32, pending) lands as a row change in its own version of this seam, never as an unregistered code |
| 0x00010003 | `record_fingerprint` | `optional` bytes, exactly 8 when present: the first 8 bytes of SHA-256 over the stored record's whole metadata key (SEAM-03 §3.4: header, family `0x08`, `esc(access_key_id)`), the 8-byte fingerprint shape SEAM-20 uses for values that are never logged (§3.27 `idem_fp`, §3.17 `ReconcileRef` kinds 4 and 6). Present for `malformed` and `foreign_owner`, where it is the operator's only handle on the record; it may be present for `aead`. It is not an access key ID and cannot be reversed to one: the key's access key ID carries 90 random bits (SEAM-14 §3.8), more than the fingerprint's 64, so the fingerprint only confirms a key its reader already holds, and its reader is a system audience (MVP §16 L1107) |
| 0x00010003 | `unadmitted` | u32: the occurrences of this event's dedupe key that were not admitted since the key's last admitted event (§3.7 "Integrity alarms", visible loss); 0 when none |
| 0x00010003 | `overflow_count` | `optional` u32 ≥ 1, present exactly on the overflow event of "Rate bound" below, never on an ordinary event: the occurrences folded into the overflow event |
| 0x00010003 | Never carried | The access key ID, whole or in part, the secret, sealed bytes, ciphertext lengths, a ring version beyond the generation, and any free text |
| 0x00010003 | Dedupe | At most one admitted event per dedupe key per process lifetime, unless the entry is evicted. `reason` is part of every key (nv-stx3's ruling on #716 F2, 6 November 2026), so a record whose fault changes reason, `malformed` to `foreign_owner` for example, is a new key and is never suppressed by its earlier event. For `aead` the key is (`credential_id`, `credential_generation`, `reason`). For `malformed` and `foreign_owner`, which carry no credential fields, the key is (read scope, stored key bytes, `reason`), held in memory only and never written to the event. A bounded set of 1,024 entries with LRU eviction: eviction can only cause a repeat event, and a key never seen before is never silently dropped (past the window's rate bound it is counted in the overflow event, "Rate bound"). A restart re-arms the set. The §3.12 counter counts every occurrence, the suppressed ones included; it is the only count of occurrences the dedupe suppresses (`unadmitted` counts admission failures, not dedupe) |
| 0x00010003 | Rate bound | (0.16; nv-stx3's ruling as owner on #716 F1, 6 November 2026, which replaces the earlier "kind 1 needs none"; the 0x00010004 pattern below) Peers do not choose kind 1's inputs, but a store with many corrupt records is still an unbounded input: the per-record dedupe gives one event per faulty record, and the number of faulty records has no bound. Per `reason` and per dedupe window, at most 64 ordinary events are admitted. A window is one of the consecutive fixed 60 s intervals of the monotonic (boottime) clock, the window 0x00010004 uses, and the window is a fixed constant, not a tunable, so there is no SEAM-19 key. After the 64th, every further occurrence of that `reason` in that window that the dedupe would admit folds into ONE overflow event per (`reason`, window). A folded occurrence does not mark its key as admitted, so its record still gets its own ordinary event in a later window. The overflow event has the shape of any other event of the kind, so the codec's rules hold unchanged: its `credential_id`, `credential_generation`, `tenant_id`, `namespace_id`, `reason`, `record_fingerprint` and `unadmitted` are those of the first folded occurrence, and it carries `overflow_count`, so its size is bounded. It is admitted at the first of: the spool writer's window-end tick for that `reason`, the reason's next occurrence after the window (the overflow event goes first), a clean stop, or reserve relief (§3.9). A window that never passes 64 for a `reason` writes none for it. Not admitted (§3.7 "Visible loss"): its count is kept and written after relief like `unadmitted`. The §3.12 counter `nvstx_auth_credential_integrity_faults_total{reason}` still counts every occurrence. Admission, the bound and the overflow event never gate or change the caller's answer (§3.7 "Answer first" and "Off the answer path"). Worst case: (64 + 1) × the number of registered reasons = **195 events per 60 s window per node** with today's 3 reasons, whatever the store holds |
| 0x00010004 | Producer and cause | nv-stx-lb, when an admitted storage peer's C2 `LookupCredential` answer names a namespace other than the endpoint's (SEAM-14 §3.8 0.28 site 3; SEAM-07 INV-S3-03): the answer is never used and the caller gets the answer SEAM-14 fixes for that fault |
| 0x00010004 | `endpoint_namespace` | ID: the endpoint's namespace |
| 0x00010004 | `answer_namespace` | `optional` ID, cache path only: the decoded 16-byte namespace the peer's answer names, the one value in these details the peer supplies, and never free text. It never reaches the endpoint namespace's stream: the per-request `s3.access.denied` there is the unknown key's and names no other namespace. This differs from 0.15's rule for `rpc.request.rejected` (a refusal never records the namespace a forged request claims): that rule is for a request the peer forged, while here the trusted lb records what an admitted storage peer answered, on the cache path only, in a system-only stream |
| 0x00010004 | `decoder_rule` | 0 unspecified (refused), 1 `credential_answer_namespace` (SEAM-03 §3.16 `CredentialAnswer::check_namespace`, meta path), 2 `grant_namespace` (the lb grant cache's own check of the answer's namespace, SEAM-07 INV-S3-03, cache path). A further SEAM-03 namespace rule is added only as a new value. SEAM-03 has no typed discriminator for its namespace refusal yet (its decoder refusals are free-text `ShapeReject`), so until §13's request lands the meta path produces value 1 only from a typed result, never by matching refusal text |
| 0x00010004 | `path` | 0 unspecified (refused), 1 `cache`, 2 `meta`. `path = cache` goes with `decoder_rule = 2` and is the only path that carries `answer_namespace`; `path = meta` goes with `decoder_rule = 1` |
| 0x00010004 | `peer`, `peer_node_id` | `peer`: the answering storage instance as a SEAM-11 `InstanceRef`, taken from the lb's per-session `StorageFacts.instance` (the one storage's validated HELLO_ACK proves), never a value read from a C2 answer; on the wire SEAM-08's `nvstx.rpc.v1.InstanceRef` (`instance_id` 1, `generation` 2), as SEAM-03 §3.16 mirrors it. `peer_node_id`: `optional`, the verified `NodeId` of the session's admission decision |
| 0x00010004 | `unadmitted` | u32, as for 0x00010003 |
| 0x00010004 | `overflow_count`, `overflow_first_peer`, `overflow_last_peer` | All `optional`, and present exactly on the overflow event of "Rate bound" below, never on an ordinary event. `overflow_count`: u32 ≥ 1, the occurrences folded into the overflow event. `overflow_first_peer`, `overflow_last_peer`: the first and last `peer` `InstanceRef` among them, from `StorageFacts.instance` as `peer` is |
| 0x00010004 | Never carried | Credential fields, the access key ID and peer-supplied free text |
| 0x00010004 | Dedupe | At most one admitted event per (`endpoint_namespace`, `path`, `peer`) per 60 s window on the monotonic (boottime) clock. A window is one of the consecutive fixed 60 s intervals of that clock, the same intervals for the dedupe and the rate bound below. The window is a fixed constant, not a tunable, so there is no SEAM-19 key. A bounded set of 1,024 entries with LRU eviction: eviction or window expiry can only cause a repeat event, and a triple never seen before is never silently dropped (past the window's rate bound it is counted in the overflow event, "Rate bound"). Admitted peers bound the `peer` dimension. The §3.12 counter counts every occurrence |
| 0x00010004 | Rate bound | (0.16; 0.15's overflow-key pattern, row "Bound", nv-stx3's L4) The peer chooses what it answers, so the dedupe alone does not bound the events: a peer cycling namespaces or a fleet of peers makes every triple new. Per `path` and per dedupe window, at most 16 ordinary events are admitted. After the 16th, every further occurrence in that window whose triple is not one of those 16 folds into ONE overflow event per (`path`, window). The overflow event has the shape of any other event of the kind, so the codec's rules hold unchanged: `endpoint_namespace`, `peer`, `peer_node_id` and `decoder_rule` are those of the first folded occurrence, `answer_namespace` is absent (it names no namespace beyond the first), and it carries `overflow_count` with `overflow_first_peer` and `overflow_last_peer`, so its size is bounded. It is admitted at the first of: the spool writer's window-end tick for that `path`, the path's next occurrence after the window (the overflow event goes first), a clean stop, or reserve relief (§3.9). A window that never passes 16 writes none. A new (`endpoint_namespace`, `path`, `peer`) triple is never silently dropped at overflow: it is in the count, and the §3.12 counter still counts every occurrence. A folded occurrence does not mark its triple as admitted, and the next window re-arms both the dedupe and the bound. Admission, the bound and the overflow event never gate or change the caller's answer (§3.7 "Answer first" and "Off the answer path"). Not admitted (§3.7 "Visible loss"): its count is kept and written after relief like `unadmitted`. Worst case: (16 + 1) × 2 paths = **34 events per 60 s window per node**, whatever the peers answer |

| Code range | Domain | Kinds (non-exhaustive; owner fills details) | Stream | Requirement | Source |
|---|---|---|---|---|---|
| 0x0001xxxx | `s3`, `auz` (access) | `s3.access.allowed`, `s3.access.denied`, `auz.authn.succeeded`, `auz.authn.failed`, `auz.acl.changed`, `auz.policy.changed`, `auz.privilege.escalation_rejected`, `auz.credential.seal_integrity_failed`, `auz.peer.namespace_mismatch` | namespace; credential-integrity and peer-namespace isolation alarms infrastructure (S1 node spool, node scope, no fan-out; system-only, MVP §16 L1107; 0.16) | denied/failed and changes: A1; allowed access: per namespace audit policy (A1, A2 or off); the alarms A1 as a refusal kind (§3.7 "Integrity alarms") | [ARCH] access per policy, authentication, ACL changes (MVP §16 L1091); rejected escalation (ADMIN §3 L106); audit inheritance (MVP §13 L983); host/security observations with unknown tenant attribution remain system-only (MVP §16 L1107) |
| 0x0002xxxx | `io` | `io.object.published`, `io.object.deleted`, `io.version.deleted`, `io.upload.completed`, `io.publication.ambiguous_resolved` | namespace | per namespace policy; A1 when enabled (0.15: `io.object.published` is A1 in every namespace, SEAM-05 0.6) | [ARCH] mandatory audit capture for mutations (MVP §20 L1438; SEAM-05 E11) |
| 0x0003xxxx | `lk` | SEAM-06 §3.19 list (`lk.writer_lock.*`, `lk.retention.*`, `lk.legal_hold.changed`, `lk.time.*`, ...) | namespace; time events infrastructure with fan-out (OD-LK-13) | A1 | [ARCH] (MVP §7 L552, L570; MVP §16 L1091) |
| 0x0004xxxx | `kms`, `key` | `kms.key.created`, `kms.key.rotated`, `kms.key.revoked`, `kms.key.destroy_intent`, `kms.lease.issued`, `kms.lease.renewed`, `kms.lease.revoked`, `kms.release.denied`, `kms.unseal.*`, `kms.recovery.*`, `kms.profile.changed`, `kms.downgrade.rejected`; storage-side receipt `key.release.received` | KMS stream (KMS state store); receipt in namespace stream | A1 (KMS quorum commit before acknowledgment) | [ARCH] durable KMS audit (MVP §10 L663); destructive root operations audited (MVP §10 L667); key-version, revocation and destruction-intent changes quorum-committed before acknowledgment (MVP §10 L676); profile changes audited (MVP §15 L1075); key operations audited (MVP §16 L1091, L1097); audit record in the same quorum entry [PROPOSED] (SEAM-22) |
| 0x0005xxxx | `id` (verifier/admission) | `id.attestation.challenge_issued`, `id.evidence.evaluated`, `id.admission.granted`, `id.admission.denied`, `id.admission.renewed`, `id.admission.revoked`, `id.quarantine.*`, `id.recovery.*`, `id.trust_policy.changed` | namespace (namespace roles) or infrastructure | A1 | [ARCH] (MVP §3 L270; MVP §16 L1095; DIST §4 L121) |
| 0x0006xxxx | `top`, `net` (infrastructure) | `top.node.enrolled`, `top.node.removed`, `top.topology.edited`, `top.membership.changed`, `net.endpoint.changed` | infrastructure | A1 | [ARCH] privileged infrastructure audit (MVP §16 L1091; MVP §11 L776); enrollment is audited with expiry, atomic single use and bounded retries, never logging secrets (MVP §15 L1023) |
| 0x0007xxxx | `mgt`, `adm`, `bil` (administration) | `mgt.resource.created/updated/deleted`, `mgt.config.committed`, `mgt.credential.issued/rotated/revoked`, `mgt.session.*`, `mgt.recovery.*`, `mgt.break_glass.*`, `adm.limits.changed`, `bil.invoice.finalized`, `bil.adjustment.appended` | tenant or system (administrative domain); node for host-local | A1 | [ARCH] every administrative mutation (ADMIN §3 L106; MVP §15 L1047, L1071); configuration changes keep an audit record and a previewable diff (MVP §15 L1027); a committed desired configuration is never silently reverted, a failed rollout is never claimed successful, and retries/reapplication are explicit and audited (PCFG §4 L95); management auditing is mandatory (CONF §5.6 L241); local installation commits (host journal) and product commits (installed backend/outbox) are distinct record scopes (PCFG §3 L56, L74) |
| 0x0008xxxx | `ext` (packages/plugins) | `ext.package.imported/verified/rejected`, `ext.installation.*`, `ext.binding.*`, `ext.hook.denied`, `ext.release.audited`, `ext.job.*` (security-relevant), `ext.containment.*` | node (host lifecycle), tenant/system, namespace (bindings) | A1 | [ARCH] (MVP §16 L1087; MKT §8 L269; MKT §14 L677; COV §6 L182); revoking a compromised package is an effective suspension with an explicit reason (MKT §4 L153); `job.requested`/`schedule.tick` use an audited replay policy (MKT §6 L212) |
| 0x0009xxxx | `bak` | `bak.checkpoint.accepted`, `bak.checkpoint.rejected`, `bak.restore.*`, `bak.destination.granted` | namespace | A1 | [ARCH] backup checkpoints (MVP §16 L1091) |
| 0x000Axxxx | `dep`, `dev` | `dep.upgrade.*` (core), `dep.helper.executed`, `dep.helper.refused` (nv-stx-helper/nv-stx-updater outcomes recorded by nv-stx-agent), `dev.mode.enable/disable/refused` (rows above, #1027), `dev.session.*`, `dev.artifact.accepted_unsigned`, `dev.debug.attached/detached`, `dev.fault.injected`, `dev.os_action.reconciled` | node | A1 | [ARCH] (MVP §3 L250; PDE §3 L60; MKT §11 L549; ADMIN §3 L106; PCFG §7 L199); updater journal and restart reconciliation [ARCH] (ADMIN §1.1 L38); `dep.helper.*` kinds [PROPOSED] (SEAM-19 CT-DEP-40) |
| 0x000Bxxxx | `con` (console) | `con.card.registered`, `con.enrollment.approved/rejected`, `con.binding.*`, `con.artifact.imported/verified`, `con.rollout.state_changed` | console stream (console store) and node mirror | A1 | [ARCH] (DIST §5 L134-L138; DIST §4 L121) |
| 0x000Cxxxx | `tel` | `tel.audit.reserve_tier_changed`, `tel.audit.gap_detected`, `tel.audit.sink_acknowledged`, `tel.export.config_changed`, `tel.subscription.revoked`, `tel.capture.created` | per scope | A1 for configuration changes | [PROPOSED] |
| 0x000Dxxxx | `pf`, `topo` placement | `pf.pool.provisioned`, `top.placement.changed` (scoped), `pf.ownership.mismatch` (isolation alarm) | infrastructure / namespace | A1 | [ARCH] scoped placement changes (MVP §16 L1091); SEAM-04 isolation alarms |
| 0x000Exxxx | `nvp` (platform ownership and integrations, SEAM-26) | `nvp.ownership.assigned`, `nvp.ownership.released`, `nvp.ownership.transferred`, `nvp.ownership.disputed`, `nvp.ownership.resolved` (dispute resolution), `nvp.delegation.granted`, `nvp.delegation.revoked`, `nvp.task.submitted`, `nvp.task.outcome_recorded` (completed, failed or operator-recorded), `nvp.proposal.approved`, `nvp.proposal.rejected`, `nvp.proposal.executed`, `nvp.baseline.declared` | node (host journal, path J1) for the node ownership registry; infrastructure (T2) for CP-023 cluster desired state, mirrored to the node | A1 | [ARCH] audited administrator changes (MVP §3 L270); kinds requested by SEAM-26 (§3.20, §7, §13) [PROPOSED] |
| 0x000Fxxxx | `rpc` (lb-storage and storage-storage control, SEAM-08; 0.15) | `rpc.request.rejected` | infrastructure, node scope (S1) | A1 (mandatory, never dropped; nothing acknowledged, row 0x000F0001) | [ARCH] security-relevant events audited (MVP §16 L1095); SEAM-08 §7 [PROPOSED]. This range is the audit-kind domain 0x000F; SEAM-02's `TypedId` kind code 0x000F (`PrincipalId`) is another code space and unrelated |

[PROPOSED] (#1103, lane nv-stx3) **Kind row.** `0x000B0001 con.binding.requested`, stream node, A1, details_schema `audit-event.v1.proto#ConBindingRequested`, owner_seam SEAM-23. The row is in `schemas/telemetry/audit-kinds.v1.toml` and the generated `nv_stx_telemetry::audit::kinds::CON_BINDING_REQUESTED`.

[PROPOSED] (#1103, lane nv-stx3) **Details message `ConBindingRequested`** (oneof member 720897). Fields: 1 binding_id bytes16, 2 claim_id bytes16, 3 binding_generation uint64, 4 binding_floor uint64, 5 console_identity string, 6 requested_groups bytes, 7 channel_enabled bool.

- Codec rules (`validate_details`):
  - g >= 1 and floor + 1 == g;
  - the identity is 1..=253 bytes;
  - groups hold at most 8 codes, each in 1..=8 and strictly ascending.
- The golden is `kind-con-binding-requested` in `audit-event.v1.vectors.txt`, from `tools/fixture-ref/telemetry/audit_ref.py`.

[PROPOSED] (#1153, lane nv-stx3) **SEAM-18:** `con.binding.activated` 0x000B0002 and `con.binding.removed` 0x000B0003 with their details. `alg` is owed in the activated details (MED above).

[PROPOSED] (#1664, WP-D1-01 S2.1; on main at f65aba775) **SEAM-18 §3.6, `con.binding.removed` 0x000B0003** also records a
node-root unregister (SEAM-23 §3.7.3): action 14 (SEAM-17 `system.console_bindings.delete`), actor node-root, the
request ID in field 12, and `ConBindingRemoved`'s unregister form, fields 5-8 (`from_state`, `credential_generation`,
`unchanged`, `initiator` = 1 local), with an empty `claim_id` and `cause` 0. A claim failure keeps action 10, its
`cause` 1-8 and fields 5-8 at 0. A repeat on a removed binding is one audit-only record with `unchanged` = true. The
registry row's comment in `audit-kinds.v1.toml` still names only the claim-failure use (a code-side follow-up).

[PROPOSED] (#1156, lane nv-stx3) **SEAM-18** (`audit-event.v1.proto`, the member table): `ConBindingActivated` gains 13 `alg_credential` and 14 `alg_desired_state`, each 1-64 ASCII graphic bytes, holding the success body's `alg` names.

[PROPOSED] (#1303, WP-D1-01 T6b, lane nv-stx4; on main through combined B 6685fa674; nv-stx3's rulings as owner of
SEAM-18 and SEAM-23, 8 November 2026) **Development-session kinds** (stream `console`, A1, owner SEAM-23):
- `con.dev_session.started` 0x000B000C, details `none`. The PDK console started a session (`POST
  /dev/v1/sessions/{ds}/start`, SEAM-17 audit code 23 `dev.sessions.start`). The record is written in the console
  store's batch with the pins, before the answer.
- `con.dev_session.invalidated` 0x000B000D, actor system, SEAM-17 audit code 24 `dev.sessions.invalidate`. An
  accepted HELLO showed a pinned card at another epoch or out of `Development` (SEAM-23 §3.20.1). It is written in one
  batch with the session. Details `ConDevSessionInvalidated` (oneof member 720909) are:
  - 1 `node_id` (16 bytes);
  - 2 `pinned_epoch` (≥ 1);
  - 3 `observed_epoch` (≥ 1);
  - 4 `observed_mode` (the HELLO's SEAM-23 §3.10.1 key 12 code, 0-4).

[PROPOSED] (#1183, lane nv-stx3) **SEAM-18:** owed, a `con.binding.renewed` audit kind (follow-up).

[PROPOSED] (#1254, WP-D1-01 C1a, and #1287, T5; both on main through #1316 at 6685fa674; nv-stx3's rulings as owner
of SEAM-18 and SEAM-23, 8 November 2026) **Console kinds and stream sets, as built:**

- **Stream sets.** A registry row's `stream` is one class or a non-empty set of classes. Codegen emits
  `KindRow.streams`, and the envelope codec and `audit_ref.py` refuse a registered kind on a stream outside its set.
  `mgt.session.created`, `revoked`, `login_failed`, `login_throttled` and `expired` are `["node", "console"]`.
- **Console kinds** (stream `console`, A1, owner SEAM-23): `con.binding.revoked` 0x000B0005,
  `con.binding.admin_removed` 0x000B0006, `con.enrollment.grant_created` 0x000B0007, `grant_revoked` 0x000B0008,
  `grant_consumed` 0x000B0009 and `grant_mismatch` 0x000B000A, each with details `none`; and
  `con.desired_state.updated` 0x000B000B, details `ConDesiredStateUpdated` {1 `from_revision` (0 = absent, the first
  `PUT`), 2 `to_revision` (≥ 1, greater than `from_revision`)}.
- **The producer.** `LiveSource.console_id` is field 4. Exactly one of `node_id` and `console_id` is present: a C1
  event's producer is the console (`console_id`, no `node_id`), and every other stream's is a node. Both codecs refuse
  a C1 source with a `node_id` or with both IDs, and a J1 source with a `console_id`.
- `MgtOrigin` 6 is `http_console`, the console's own `console.api` (C1).

[PROPOSED] (#1416, lane nv-stx3) **SEAM-18:** `con.device_group.changed`, kind `0x000B0012`, action 29, is the audit
record of every SEAM-23 device-group write. It is interim: the console store writes it through its `0xC00C` audit
family, in the same batch as the write, until the console's C1 path exists. The code is reserved for that move, and
`audit-kinds.v1.toml` has no row for it yet.

[PROPOSED] (#1710, which folds #1709, #1721, #1727 and #1734, WP-D1-01 and WP-D3-29, lanes nv-stx4 and nv-stx3; and
#1423; nv-stx3's rulings as owner of SEAM-17, SEAM-18 and SEAM-23, 9-10 November 2026) **Console C1 kinds as built.**
`con.device_group.changed` 0x000B0012 above is now a registry row on C1 (details `ConDeviceGroupChanged` {1 `change`
1-3: created, renamed, deleted}), so the interim note above is superseded. Every row below is stream `console` (C1),
A1, owner SEAM-23, in `audit-kinds.v1.toml`, with its details member numbered by its code (oneof members
720910-720929 in `audit-event.v1.proto`). Each record is written in the console store's batch with the state it
records, before the answer, so an unknown outcome reconciles by request ID. Details hold IDs, codes and counts only:
never a user_code, a device_code, a secret, a payload or a path. The `action` is SEAM-17 §3.2's code.

| Code | Name | Details | `action` |
|---|---|---|---|
| 0x000B000E | `con.admin.role_changed` | `ConAdminRoleChanged` {1 `actor` 16 B, 2 `target` 16 B, 3 `from_role` (absent on a create), 4 `to_role` 1-2}: the console store's `0xC002` role byte, never a login, password or verifier | 25 |
| 0x000B0013 | `con.source.changed` | `ConSourceChanged` {1 `source_id` 16 B (`po`), 2 `change` 1-3: created, updated, deleted}, never the URL, the allowed hosts or the credential reference | 34 |
| 0x000B0017 | `con.enrollment.requested` | `ConEnrollmentRequested` {1 `authorization_id` (`dz`), 2 `node_id`, 3 `key_fingerprint` 32 B}; only for a create the pre-authentication budget admitted (SEAM-23 INV-CON-35: a budget refusal stays a metric); actor anonymous | 56 |
| 0x000B0018 | `con.enrollment.approved` | `ConEnrollmentApproved` {1 `authorization_id`, 2 `node_id`, 3 `action_groups` 0-8 B (one SEAM-23 §3.5.3 code per byte, strictly ascending), 4 `unrecognized_count` 0-16 (delegated names that are no group name and so grant nothing)} | 57 |
| 0x000B0019 | `con.enrollment.denied` | `ConEnrollmentDenied` {1 `authorization_id`, 2 `node_id`} | 58 |
| 0x000B001A | `con.enrollment.redeemed` | `ConEnrollmentRedeemed` {1 `authorization_id`, 2 `node_id`, 3 `binding_id` 0 or 16 B (empty until the card's HELLO names it), 4 `delivery` 1 first, 2 redelivery}; actor anonymous | 59 |
| 0x000B001B | `con.device.updated` | `ConDeviceUpdated` {1 `node_id`, 2 `changed_fields` 1-3 B, strictly ascending: 1 labels, 2 groups, 3 delegated_actions}, never the values | 60 |
| 0x000B001C | `con.job.created` | `ConJobCreated` {1 `job_id` (`dj`), 2 `job_kind` 1 stage, 2 core_upgrade (the codec accepts 1..=2; later actions append codes), 3 `device_count` ≥ 1} | 61 |
| 0x000B001D | `con.dev_session.created` | `ConDevSessionCreated` {1 `session_id` (`ds`), 2 `node_ids` 16 B per pinned card, 1-16 cards}. 0x000B000C and 0x000B000D still cover start and the epoch fence | 62 |
| 0x000B001E | `con.dev_session.operation` | `ConDevSessionOperation` {1 `session_id`, 2 `op` 1 stop, 2 os_action, 3 build, 4 build_cancel, 5 artifact, 6 bundle, 7 core_bootstrap (the codec accepts 1..=7), 3 `seq` optional ≥ 1, 4 `digest` 0 or 32 B}: one kind for seven operations, each keeping its own code | 63-69 |
| 0x000B001F | `con.store.recovered` | `ConStoreRecovered` {1 `poisoned_boot_id` 16 B, 2 `current_boot_id` 16 B (never the poisoned one), 3 `chain_index` (the last C1 index replayed, 0 when none)}; actor system | 70 |
| 0x000B0020 | `con.enrollment.mismatch` | `ConEnrollmentMismatch` {1 `authorization_id`, 2 `node_id`, 3 `expected_fingerprint` 0 or 32 B (empty when the administrator's text is not a v1 fingerprint), 4 `presented_fingerprint` 32 B}; outcome denied `CON_FINGERPRINT_MISMATCH` | 57 |
| 0x000B0021 | `con.enrollment.expired` | `ConEnrollmentExpired` {1 `authorization_id`, 2 `node_id`, 3 `observed_by` 1 approve, 2 deny, 3 redeem}; outcome denied, written only on the transition to Expired (a third mismatch writes 0x000B0020 then 0x000B0021 in one batch) | 57, 58 or 59 |

- **Store recovery.** After a reboot under an earlier boot's `POISONED` marker, the open replays what the disk holds and
  writes `con.store.recovered` as the first C1 record, in its own batch, and only then removes the marker. A failed
  batch poisons the store again.
- **Still interim on the `0xC00C` path** (string kinds, no registry row yet): `con.trust.changed` (action 28, reserved
  for 0x000B0011), `con.package.evicted` (36, reserved for 0x000B0015) and `con.package.imported` (37, reserved for
  0x000B0016).
- The `action` codes of SEAM-17 §3.2 were ruled as 40-54 and renumbered to 56-70 before merge; the registry comments
  and the console constants carry 56-70.

[PROPOSED] (#1908 103face8e, S2.2 tasks 5b, 5c and 5d-a; #1909 4259febd2, the revoke; nv-stx3's rulings as owner,
nv-stx6's details as SEAM-16 owner) **Installation and staged-package kinds as built.** Every row below is stream
`node` (J1), A1, owner SEAM-16, in `schemas/telemetry/audit-kinds.v1.toml` (L355-L429), with its details member
numbered by its code (`audit-event.v1.proto` oneof members 524295-524299, L307-L311; messages L765-L841). Each is
written by nv-stx-agent in the host-journal batch of the record it reports, before the answer; a refused request
writes none. The actor is the caller (the `node.admin` principal or a binding's console delegate); claim class
`RuntimeObserved`. Details hold IDs, codes and counts only: no path, and no principal-supplied text.

| Code | Name | Details | `action` |
|---|---|---|---|
| 0x00080007 | `ext.installation.disabled` | `ExtInstallationDesired` {1 `instance`, 2 `artifact` 32 B, 3 `generation` (kept), 4 `old_revision` ≥ 1 (the `If-Match`), 5 `new_revision` = old + 1, 6 `desired_state` `ExtDesiredState` (1 enabled, 2 disabled; matches the kind)}; target the installation. The effective state is unchanged; `ext.installation.activated` stays the effective edge's | 74 |
| 0x00080008 | `ext.installation.enabled` | `ExtInstallationDesired` (as 0x00080007) | 74 |
| 0x00080009 | `ext.package.staged_removed` | `ExtPackageStagedRemoved` {1 `artifact_digest` 32 B, 2 `size_bytes` (the staged tree's regular-file bytes reclaimed), 3 `origin` `ExtRemovalOrigin` (1 local, 2 console channel), 4 `initiator_id` 16 B non-zero (the principal, or the binding), 5 `package_name`, 6 `package_version`, 7 `publisher_key_id` (empty when unsigned)}; target the staged package (`staged_package`, the upload ID that staged it); batch of the `0x8030` v2 `removed` record | 75 |
| 0x0008000A | `ext.installation.removed` | `ExtInstallationRemoved` {1 `installation_id` 16 B, 2 `artifact_digest` 32 B, 3 `prior_state` `InstallStateCode` (the `0x8032` key 5 codes 1-5), 4 `teardown` `ExtTeardownMode` (1 drain, 2 cancel)}; batch of the `0x8032` v3 `removed` record. A drain's outcome is not in it: a forced stop is recorded in the removal's operation (SEAM-17 §3.14.3) | 76 |
| 0x0008000B | `ext.installation.revoked` | `ExtInstallationRevoked` {1 `installation_id`, 2 `artifact_digest`, 3 `prior_state` (active), 4 `revocation_floor` ≥ 1 (the record's key 7), 5 `mode` `ExtTeardownMode`}; batch of the `0x8032` v4 `revoked` record. The revoke's free-text reason stays in the record (key 25), never in the audit stream | 77 |

Every enum above is closed and append-only, and 0 is refused.

### 3.7 Audit admission paths and ordering

**Requirement classes** [PROPOSED; derived from [ARCH] MVP §12 L852-L854, MVP §16 L1195, ADMIN §3 L100]:

| Class | Meaning | Acknowledgment rule |
|---|---|---|
| A1 `pre-ack` | The action is not acknowledged as successful until the event is durably admitted on one of the paths below | Success response, `202 Accepted` or commit acknowledgment only after `AuditRef` is returned [ARCH] (ADMIN §3 L100; MVP §12 L854) |
| A2 `begin-durable` | For streaming reads under a namespace policy that requires read audit: an `s3.access.allowed` begin record is durably admitted before the first response byte; the completion record (bytes, outcome) follows; a missing completion is reconciled as `interrupted` | First byte only after the begin record's `AuditRef` |
| A3 `policy-sampled` | Diagnostic access logging (FF-024 package, log plane), not audit | None; never counts as audit evidence |

**Admission paths** (chosen by event scope; the kernel selects, the caller cannot):

| Path | Used for | Durable when | Sequence source | Owner of bytes |
|---|---|---|---|---|
| T1 in-transaction outbox | Namespace mutations committed through MD (publication, delete, ACL/policy, retention, lock state) | The MD transaction commits (`audit.required` outbox event in the same transaction) | `(partition, commit_order)`, gap-free per partition (SEAM-03 §3.12); [ARCH] outbox key `(tenant-id, namespace-id, stream-partition, commit-order, event-id)` carries audit events (MVP §6 L482) | MD |
| T2 in-transaction audit head | Infrastructure and administrative mutations committed through MD (enrollment/removal, topology, CP-023 admin) | The MD transaction commits | `AuditHead.seq` per `(domain, scope, partition)`, gap-free | MD (requested families, §13) |
| S1 node protected spool | Namespace or system events not tied to an MD transaction on lb/storage (authentication failures, A2 read-begin, denied requests, admission-time events), and any T1/T2 event when MD is unavailable and the action can still be safely rejected later | `fdatasync` of the spool segment (group commit) | `(node, boot, seq)` local; re-sequenced on forwarding | Kernel spool (format §3.8) |
| J1 host journal | Host-local events of the built-in management host (package lifecycle, core upgrade, local users, development mode, SSH/OS reconciliation) | Journal atomic commit | `(node, seq)` | SEAM-19 journal, TEL envelope [ARCH] (ADMIN §1.1 L36); the journal holds only host configuration, node-local account verifiers, package/artifact/install records and local audit (PCFG §1 L15) |
| K1 KMS quorum | KMS key/lease/policy/recovery events | KMS quorum commit | KMS log index | SEAM-22; [ARCH] durable KMS audit (MVP §10 L663) and quorum commit of key-version/revocation/destruction changes before acknowledgment (MVP §10 L676); audit written in the same quorum entry [PROPOSED] |
| V1 verifier store | Attestation/admission events | Verifier state commit | Verifier log index | SEAM-13 |
| C1 console store | Console registration/rollout events | Console store commit | Console log index | SEAM-23 |

```rust
// crates/nv-stx-kernel/src/resources/audit/admission.rs
pub trait AuditAdmission: Send + Sync {
    /// T1/T2: add the event to an open metadata transaction. The returned reference becomes valid only
    /// when the transaction commits; on abort it is discarded with the transaction.
    fn attach(&self, txn: &mut dyn AuditTxn, ev: AuditEventDraft, class: AuditClass)
        -> Result<PendingAuditRef, AuditError>;
    /// S1/J1: durably admit outside a metadata transaction. Resolves after the spool/journal fsync.
    fn admit(&self, ev: AuditEventDraft, class: AuditClass)
        -> impl Future<Output = Result<AuditRef, AuditError>> + Send;
    /// A2 completion record; best effort-durable, reconciled as `interrupted` if lost.
    fn complete(&self, begin: &AuditRef, outcome: AuditOutcome, bytes: Option<u64>)
        -> impl Future<Output = Result<(), AuditError>> + Send;
    /// Current reserve tier, used by admission to refuse new audited work early (§3.9).
    fn reserve_tier(&self, scope: &TelemetryScope) -> ReserveTier;
}
pub enum AuditClass { PreAck, BeginDurable }
pub trait AuditTxn { fn emit_audit(&mut self, bytes: &[u8], scope: &TelemetryScope) -> Result<AuditPosition, AuditError>; }
```

**Ordering rules:**

| Rule | Tag |
|---|---|
| Mandatory audit creation, protected spool admission and ordering are kernel functions; providers export, they do not order | [ARCH] (MVP §16 L1085; CPD §3 L129) |
| Within a stream, order is the stream sequence (outbox commit order, audit head, spool sequence, KMS index), never wall-clock time or arrival order | [ARCH] for recovery ordering (MVP §14 L1007), applied to audit [PROPOSED] |
| A namespace's audit stream is the set of `(namespace, partition)` sub-streams; cross-partition order is the MD recovery barrier (SEAM-03 §3.12), not a global sequence | [PROPOSED] |
| S1 events are forwarded into the namespace's T1 stream (as `audit.required` outbox events) by the kernel forwarder, idempotently by `event_id`, with a per-`(node, boot)` forward cursor committed in the same MD transaction; their sealed position is the outbox position and the original spool position is kept in the event. (0.16) Exception: the integrity alarms (`auz.credential.seal_integrity_failed`, `auz.peer.namespace_mismatch`; "Integrity alarms" below) are never forwarded into a namespace's T1 stream and never fanned out to one; a forwarder moves them only into the infrastructure T2 stream | [PROPOSED] |
| Security-policy changes are recorded independently of the requesting worker (by the kernel or authority that commits them) | [ARCH] (MVP §16 L1095) |
| SSH/OS actions taken while the core was unavailable are imported after reconnect as `dev.os_action.reconciled` events with original source and timestamps; their journal sequence is the import order and is never backdated | [ARCH] reconcile with original source/timestamps (ADMIN §3 L106; ADMIN §9.5 L340); sequencing [PROPOSED] |
| Disabling a binding, provider or package never erases completed audit | [ARCH] (MVP §20 L1511; MKT §4 L165) |
| T1 carried: on one-sync, the carrier's `fdatasync` holding `request_id` and `audit_event_id` is the durable admission of the PUT's T1 `io.object.published` event (INV-TEL-02). Its sequence stays the outbox (`partition`, `commit_order`). Kernel order unchanged (INV-TEL-01) | [PROPOSED] (#1661, S6.20 E3a; lane nv-stx3, owner) |
| Replay re-drives an already-admitted event with source `Live`, not `Reconciled`. No envelope marker yet for a v1 replay with a reminted event ID (owed) | [PROPOSED] (#1661; lane nv-stx3, owner) |

**Interim J1 admission (0.10, OD-TEL-23)** [PROPOSED]. Until the kernel `AuditAdmission` runs in nv-stx-agent, the
agent's journal writer admits the built-in management host's J1 events itself, under these rules, with the bytes of
§3.5 unchanged:

| Rule | Text |
|---|---|
| Same batch | The event is written as a `0x0100` record in the mutation's own NVJ1 batch (SEAM-19), so the mutation, its audit event and its idempotency record commit in one `fdatasync` and no mutation is ever acknowledged unaudited (INV-TEL-02, INV-MGT-07). The `AuditRef` is `Journal { node, seq }` of that record |
| Tier first | The writer checks the host-journal audit share's §3.9 tier before any side effect: at `mutation-floor` and `recovery-floor` a mutation is refused with `TEL_AUDIT_RESERVE_FULL` and writes nothing (SEAM-19's 6 MiB audit share) |
| Refusal folding | Refusals of local-only requests are folded per fold key: at most one `mgt.local_only.refused` record per key per 60 s window, carrying in `suppressed` the number of refusals folded into it; the next window writes a new record. None is dropped without being counted (the SEAM-14 §3.21 "at most once per backoff period per key" precedent). SEAM-17 owns the route side of the rule. (0.11) The fold key is the peer uid on the local socket, SEAM-12's `SourceKey` on a TCP listener, and the console binding over the channel. The in-memory key table holds at most 1,024 keys per transport; a refusal from a key the full table does not hold folds into that transport's one overflow key. So a transport writes at most 1,025 records per window however many sources it sees, and no transport fills the audit share one refusal at a time. A window's record is written at its first refusal and carries in `suppressed` the earlier window's folded count; a clean stop writes the outstanding counts, which can be a key's second record in one window. A crash loses at most the count held in memory since a key's last record. That is the one bounded exception to "none is dropped", and the record already written shows the refusals happened (SEAM-17 0.16 §3.10.4) |
| Replacement | When the kernel `AuditAdmission` exists in nv-stx-agent it replaces the writer's admission with no change to the bytes, the record type or the `AuditRef` (OD-TEL-23) |

Batching, sealing and signing of J1 (§3.8; OD-TEL-22 keeps J1 unsigned until anchored) are not part of this rule.

**Integrity alarms (0.16, `auz.credential.seal_integrity_failed` 0x00010003, `auz.peer.namespace_mismatch`
0x00010004)** [PROPOSED; [ARCH] security observations of unsure tenant attribution stay system-only (MVP §16 L1107),
and one namespace's administrator cannot inspect another's records (MVP §16 L1091)]. Both kinds record a refusal the
caller cannot tell apart from an ordinary one: a stored credential that fails its integrity check, and a storage
peer's answer for another namespace. Their details are in §3.6 "Rows 0x00010003 and 0x00010004". They follow the
refusal-kind rules of 0.15's `rpc.request.rejected` (row 0x000F0001, "Answer first", the §3.9 exemption), and the table
below restates them for these two kinds, so they stand on their own:

| Rule | Text |
|---|---|
| A1 for a refusal kind | Mandatory and never lost without a count. It does not mean "durable before an acknowledgement": nothing is acknowledged |
| Answer first | The caller's answer is sent first and independently of admission, so audit never delays or changes the refusal. The answer is exactly what the same request gets without the fault at the same moment, at every reserve tier: for 0x00010003 the unknown key's (SEAM-14 §3.8), for 0x00010004 the one SEAM-14 §3.8 (0.28, site 3) fixes for that fault. It is never a fixed 403 and never an alarm-only 503 |
| Off the answer path | The admission is enqueued after the response is written. Neither the wire answer nor the next request on that connection waits on the spool's `fdatasync`, so the refusal's timing, durability included, stays identical to the unknown-key path's. An alarm that delayed the answer would tell a stored-but-corrupt access key apart from an unknown one, which is an existence leak. Nothing the alarm does before the answer waits: the counter is one atomic add, and the dedupe lookup never blocks, so a dedupe set held by another occurrence is treated as not holding the key (the event may repeat, and an unseen key is still never suppressed). The same holds for each kind's §3.6 "Rate bound": the window count is taken without waiting, or after the answer, and folding an occurrence into the overflow event is admission work, never something the answer waits for or depends on. The enqueue never waits either: when the admission queue is full, the occurrence is not admitted ("Visible loss") |
| Admission path | S1, the node spool. `stream.scope` and `target.scope` are `Node`; `stream.stream_kind` is S1; `stream.partition` is empty; `target.resource_kind` and `target.resource_id` are empty. Field 10 `action` is the SEAM-08 `nvrpc/1` code of the C2 call that read or returned the record (`service × 0x100 + method`; `LookupCredential` is 0x0204). `request_id` is the refused request's `RequestId` |
| Actor and outcome | Actor: `anonymous` for 0x00010003 (§3.5 "No principal"); for 0x00010004, `system {service}` naming the answering peer's verified role. `outcome` is `denied` with the SEAM-20 code the caller saw (`AUZ_CREDENTIAL_UNKNOWN` for the unknown key's answer) |
| No tenant in the envelope | Tenant and namespace IDs appear only in `details`, never in the envelope. The codec rule that enforces this for these two kinds lands with SEAM-14's details messages (owed, §13) |
| Forwarding and fan-out | §3.7 ordering rule 4 (S1 events forwarded into the namespace's T1 stream) never applies to these kinds. Unlike the `lk` time events (§3.6, OD-LK-13), there is no fan-out to any namespace stream. When a forwarder exists (0.15's OD-TEL-24), it moves them only into the infrastructure T2 stream |
| Reserve | §3.9 "Integrity alarms" row: admitted at `normal`, `warn` and `mutation-floor`; not admitted at `recovery-floor` |
| Visible loss | An occurrence that is not admitted, because the reserve tier refuses it at `recovery-floor`, because the admission queue is full or because the spool write fails, is never lost silently. It is counted in the key's in-memory dedupe entry, which it does not consume, and that count is written as `unadmitted` by the key's first event admitted afterwards: at the key's next occurrence or at reserve relief (§3.9), whichever comes first, as 0.15's fold count is written by a key's first record admitted after relief. The entry keeps the envelope fields and `details` of the key's first occurrence that was not admitted, so the event written at relief is that occurrence's, with its `request_id`. The kind's §3.12 counter increments for it, as for every occurrence, and one `tracing::error!` records the alarm that was not admitted, with the `details` fields only (never the stored key bytes behind `record_fingerprint`) |
| Loss | A crash loses at most the in-memory `unadmitted` count since a key's last admitted event, as for J1 and 0.15. So do the LRU eviction of an entry that holds such a count and an occurrence that was not admitted while the dedupe set was held ("Off the answer path"). These are the bounded exceptions: the §3.12 counter and the error log line already written show every such occurrence happened |
| Producers and spools | This version builds no S1 spool. 0.15 builds nv-stx-storage's spool, so 0x00010003 switches from its interim `tracing::error!` (SEAM-14 §3.8 0.28) with X10b. nv-stx-lb has no spool until SEAM-19 places one (OD-DEP-36, SEAM-19 0.46); until then 0x00010004 stays on the interim log plus its counter, and "switch in the next slice" does not mean it is admittable now |
| Out of scope | CP-019's storage-side guard against an authority answer for another namespace (`providers/cp-019-tikv-metadata/src/lb_adapter.rs`, logged with `answer_namespace` through `tracing::error!`) is covered by neither kind; a third alarm for it would be a later row |

**S1, the node protected spool (0.15)** [PROPOSED]. The kernel `AuditAdmission::admit` writes S1 events. In 0.15 S1 runs
in nv-stx-storage only: the kernel feature `audit-spool` (SEAM-01 0.77) carries the spool writer, and nv-stx-lb has no
spool until SEAM-19 OD-DEP-36 places it, so an lb-side rejection is not audited until then (SEAM-08 §7 names which).

| Rule | Text |
|---|---|
| Unit | One spool per (node, boot): an append-only series of NVJ1 segment files (SEAM-19 §3.20, header `kind` 2, §3.8 "The spool segment"). Each event is one frame of record type `0x0100` with bit1 (critical), carrying the exact §3.5 event bytes, as a one-frame batch (`batch_start` and `batch_end` both set) |
| Position | `AuditPosition::Spool { node, boot, seq }`. `boot` comes from the role process's producer epoch, the §3.18 `boot_seq` read from SEAM-19's `producers/<account>/boot-seq`, so a process restart within one card boot opens a new segment and never reuses a position. That counter lives on the boot SSD and the spool on a data pool, so a reinstalled SSD or a lost file restarts it at 1 (§3.18) while the spool's segments survive. So (revision 2 of 0.15, nv-stx3 MED-1 and nv-stx MED-1) at open the spool's boot is **`max(boot_seq, 1 + the highest boot of any segment on disk)`**, the boots on disk read from the segment names (§3.8 "The spool segment"), and a stored `AuditRef` stays unique: a lost or reset `boot-seq` never reuses a (node, boot, seq). If that value would exceed `u32::MAX` the spool is unavailable (fail closed). `seq` is the NVJ1 frame seq of the event's `0x0100` frame, numbered per (node, boot) as §3.8 "The spool segment" states once |
| Durable | `admit` resolves with the `AuditRef` only after the `fdatasync` that covers its frame (group commit: one `fdatasync` covers every frame written before it). A new segment is created as a temporary file, `fsync`ed, linked into place **without replacement** (`renameat2(RENAME_NOREPLACE)`, or `link` then `unlink` of the temporary; revision 2, MED-1), and then its directory is `fsync`ed (SEAM-19 §3.20 Append, with the node spool's no-replace difference); a replacing rename is never used, so an existing, unforwarded segment is never overwritten, and `EEXIST` makes the spool `ReadOnly`. No `admit` on that segment resolves before the directory `fsync`, so a crash never loses a segment whose frames were reported durable |
| Failure | A write or `fdatasync` error makes the spool `ReadOnly` and fails every pending `admit` with an error, never `Ok`; a torn final frame is truncated on open; mid-file corruption makes the spool `ReadOnly` (SEAM-19 §3.20 recovery rules). A `ReadOnly` or unavailable spool refuses audited work (fail closed), and storage readiness reports it |
| Placement | A data pool, never the boot SSD: SEAM-19 §3.9 places it at `<pool mount>/nv-stx-spool/storage/`, chooses its pool deterministically (`audit_spool_pool`, else the only pool), creates it only after SEAM-04 §3.4's pre-write checks, and reserves its budget at open (SEAM-19 0.46). An absent or unverified spool mount refuses audited work with a code that does not read as "full": SEAM-20's registered `ERR_DEPENDENCY_UNAVAILABLE` until this seam registers its §6 `TEL_AUDIT_UNAVAILABLE` (owed; it takes its code position when classified), never `TEL_AUDIT_RESERVE_FULL` |
| Lifecycle in 0.15 | Nothing forwards, seals, exports or trims the spool (OD-TEL-24). INV-TEL-05 forbids any trim before R1 exists, so the spool is append-only up to its budget, and §3.9's tiers apply to it as it fills. Its records are read only from the segments on the node; no route serves them yet. Ordering rule 4 (forwarding into the namespace T1 stream) is not built in 0.15, and it never applies to an infrastructure-stream event such as `rpc.request.rejected` |

**Rejection folding (0.15, `rpc.request.rejected`)** [PROPOSED]. Folding is emission-time rate limiting of one kind's
records before admission, not compaction. The rule that compaction never discards required security records (§3.8,
[ARCH] MVP §3 L206; the host journal's "security records never fold" compaction rule of nv-stx3's t3c-2 says the same)
stays true: an admitted record is never folded or dropped later. J1's "Refusal folding" above
is unchanged; the two shapes differ as stated here.

| Rule | Text |
|---|---|
| Key | (`reason`, verified peer `NodeId`) for a peer that passed HELLO admission; (`reason`, local listener) for `forged_peer`, never the claimed `NodeId`, which the peer chooses |
| Window | 60 s on the node's monotonic clock. The first rejection per key per window is admitted at once with `folded = 1`. Later ones in the window are counted, and the count, with the first and last `RequestId` it covers, is admitted as one summary record at the first of: the spool writer's window-end tick for that key (no further rejection is needed to flush it), the key's next rejection after the window (the summary goes before that rejection's own record), a clean stop, or reserve relief (§3.9). A window with no later rejection writes no summary. J1 instead carries the earlier window's count in the next window's record (`suppressed`) |
| Bound | At most 1,024 keys per listener in the table (verified-peer keys exist only for peers that passed admission). When the table is full, a rejection whose key it does not hold is folded into the overflow key of (listener, `reason`) (revision 2 of 0.15, nv-stx3 L4: one overflow key per reason, because a record carries exactly one reason; the first text had one overflow key per listener, mixing reasons and peers). There are five reasons, so a listener has at most five overflow keys and writes at most 1,029 first-in-window records and 1,029 summaries per window |
| Overflow record | An overflow key's records have the shape of any other record of their reason, so the codec's rules hold unchanged: `reason` is the key's reason; for a verified reason (1-4) `actor` is `system {service}` and `peer_node_id` the verified `NodeId` of the first rejection the record counts, with `peer_verified = true` (it names one admitted peer, never claiming it is the only one counted); for `forged_peer` `actor` is `local_peer` of the first rejection it counts, `peer_verified = false` and `peer_node_id` is empty, never a claimed `NodeId` (one of many sprayed claims would name nothing reliable); `first_request_id` and `last_request_id` are the first and last it counts, `request_id` equals `first_request_id`, and `folded` is its count |
| Loss | A crash loses at most the in-memory count since a key's last record; with the window-end tick that is at most one 60 s window per key. This is the one bounded exception to "none is dropped", as for J1 |
| Answer first | The rejection is answered on the wire before, and independently of, its admission: audit never delays or changes the refusal, and the caller learns nothing from it |

**Refused node logins (1.0, #1033)** [PROPOSED]. `mgt.session.login_failed` (0x00070006) and
`mgt.session.login_throttled` (0x00070007) are folded: one record per (kind, source key) per 60 s window, at most
1,024 keys plus one overflow key per kind. Written after the answer, so the refused answer and its timing never wait
on J1. A clean stop writes the outstanding counts.

### 3.8 Sealing, integrity batches, retained copies and acknowledgment

[ARCH] Audit uses integrity-protected batches, independent retained copies and monotonic sequence
information; integrity hashes detect modification but do not replace independent storage or access
control (MVP §16 L1091). [PROPOSED] The kernel **audit sealer** (in nv-stx-storage for MD-backed streams;
in nv-stx-agent for the host journal; inside nv-stx-kms, nv-stx-verifier and nv-stx-console for their own
stores) is a mandatory consumer of its stream (for T1, a mandatory outbox consumer `audit-sealer`,
SEAM-03 `OutboxConsumer.mandatory = true`). It closes a batch at 256 events, 256 KiB or 200 ms, whichever
comes first, and never later than 1 s after the first event.

`AuditBatch` v1 (`schemas/telemetry/audit-batch.v1.proto`, protobuf, package `nvstx.audit.v1`; stored verbatim as SEAM-03 AuditBatch `0x90`, `schema_id` `0x1201`; the digest covers the exact
stored event bytes, never a re-encoding) [PROPOSED]:

| Field | Type | Meaning |
|---|---|---|
| `stream` | `AuditStreamRef` | Scope, stream kind, partition |
| `batch_seq` | u64 | Contiguous per stream, from 1 |
| `first_audit_seq`, `last_audit_seq` | u64 | Contiguous audit sequence (gap-free across batches) |
| `source_range` | `{first, last}` positions | e.g. outbox `(partition, commit_order)` range scanned, so completeness can be checked against the source |
| `event_count` | u32 | |
| `events_digest` | bytes(32) | SHA-256 over `u32be(len) ‖ bytes` of each event in sequence order |
| `prev_batch_digest` | bytes(32) | `batch_digest` of `batch_seq - 1`; all-zero for 1 |
| `batch_digest` | bytes(32) | SHA-256 over the canonical encoding of all fields above |
| `sealed_by` | `ServiceInstanceRef` + identity key ID + `sealer_cert_sha256` (bytes(32), SHA-256 of the signing leaf's DER) [PROPOSED, 0.5] | Sealing service and the exact certificate it signed with |
| `sealed_unix_ns`, `clock` | i64, `ClockQualityStamp` | |
| `signature` | bytes | ECDSA P-256 with SHA-256 (DER) by the sealer's `svc` leaf over `seal_input` (below), the SEAM-13 §3.19.2 signing use `audit-seal` [PROPOSED, 0.5; OD-TEL-14 closed]. Absent only for a sealer without a qualifying key (OD-TEL-22) |
| `sealer_cert_chain` | optional repeated bytes | [signing leaf DER, its `svc`-issuing CA DER], ≤ 4 KiB, carried per the rule below [PROPOSED, 0.5] |
| `events` | repeated bytes | Exact event encodings. The **whole encoded batch, chain included, is ≤ 1 MiB** [PROPOSED, 0.5] |

**Batch signature and certificate archive** [PROPOSED, 0.5; OD-TEL-14 closed]:

| Rule | Text |
|---|---|
| `seal_input` | `"nv-stx audit-seal v1"` ‖ `batch_digest` ‖ `sealer_cert_sha256` ‖ i64be(`sealed_unix_ns`) ‖ the deterministic encoding of `clock`. The prefix carries the version and separates this signature from every other use of the key; the signature therefore binds the content, the signer certificate and the sealing time. No sealed batch exists in the field (no `AuditBatch` codec yet), so v1 starts signed over `seal_input`; there is no older form to verify |
| Signers | Each stream has exactly one registered sealer role, fixed by its admission path (§3.7) and named by `stream.stream_kind`: the MD-backed streams T1 and T2 (S1 events are forwarded into T1) are sealed by nv-stx-storage's `svc` leaf `storage`; the host journal J1 by nv-stx-agent's `svc` leaf `agent` once the card is device-admitted; (0.8) the KMS store K1 by nv-stx-kms's `svc` leaf `kms`, held by the unsealed leader that seals (SEAM-13 0.8 §3.19.2; SEAM-22 §3.23). A batch signed by any other role's leaf, even a valid leaf of the same node, fails verification (SEAM-13 §3.19.2 check (iii), `ID_ROLE_MISMATCH`). Every other sealer (the agent before admission, nv-stx-verifier for V1, nv-stx-console for C1) is OD-TEL-22 |
| Sealer | Signs only with a leaf valid at its own clock; a sealer whose clock is not qualified still seals (audit is mandatory) and its `clock` stamp says so, so the reader can never treat that time as qualified. A sealer that holds no valid leaf (expired, revoked, not yet renewed, or the role not ready, SEAM-13 §3.19.2) never signs with another key and never drops or holds back the batch: it seals it without `signature`, and readers report it `unsigned_until_anchored` (OD-TEL-22's recorded default) until the next signed batch, whose `batch_digest` covers `prev_batch_digest`, anchors the run. nv-stx-storage reaches that state only while its role drains (SEAM-13 INV-ID-11) |
| Certificate archive (in-stream) | The chain is carried by the first batch a sealer seals under a new leaf in that stream, and by the first batch after a sealer instance starts (restart or handover). CP-006 starts delivery to a newly attached R2 sink at the latest chain-carrying batch at or before its start position, so every R1 and R2 copy is verifiable on its own. About 2 KiB at most once per leaf rotation (≤ 24 h, SEAM-13 §3.12) per stream |
| Size | The bound is on the whole encoded batch (≤ 1 MiB, chain included), because SEAM-03 caps a transaction at 1 MiB (SEAM-03 §3.23) and pages any value over 64 KiB (SEAM-03 §3.5). The close rule (256 events or 256 KiB, events ≤ 12 KiB) keeps a real batch at about 256 KiB + 12 KiB + 4 KiB ≈ 272 KiB, stored paged in R1 |
| Cost (measured, x86_64) | Signing adds one ECDSA P-256 signature per batch, 19.3 µs, plus a hash of the short `seal_input`; the `batch_digest` it signs is computed anyway. With that digest a worst-case 1 MiB batch costs ≈ 0.51 ms (SHA-256 over 1 MiB 0.489 ms). The 200 ms timer does not bound the batch rate: under load the 256-event or 256 KiB rule closes batches sooner, so the cost follows audit volume, ≈ 0.49 ms per MiB hashed plus 19.3 µs per batch. For example 10 000 events/s of 1 KiB (≈ 9.8 MiB/s, ≈ 39 batches/s) costs ≈ 5.5 ms/s, ≈ 0.55 % of one core, of which the signatures are ≈ 0.75 ms/s. Medians from `crypto-bench` release, Ryzen 5 7600 with SHA extensions, 14/14 KAT. On the A78AE (fsp01 BF3, 7 November 2026; computed from the `crypto-bench` medians, not a sealed batch): SHA-256 0.78 ms per MiB and 26.2 µs per signature, so the example costs ≈ 8.7 ms/s, ≈ 0.87 % of one core |

**Retained copies** [PROPOSED; [ARCH] independence MVP §16 L1091]:

| Copy | Location | Written by | Purpose |
|---|---|---|---|
| R0 source | Outbox event / audit head / spool / journal / external store | Admission path | Durable admission (not long-term retention) |
| R1 primary | Sealed batches in MD audit families (allocated in SEAM-03 §3.4.4-§3.4.6: namespace `0x90`, infrastructure `0x14`, administrative `0x22`), host journal for node streams, the KMS/verifier/console store for theirs | Sealer | Queryable retained copy |
| R2 independent | A qualified audit sink outside the source storage system (another nv-stx cluster, WORM S3 destination, SIEM with durable acknowledgment), written by CP-006 | CP-006 | Independent copy; anchor for tampering and loss of R1 |

[PROPOSED] R0 may be trimmed only after R1 is durable (outbox trimming waits for the `audit-sealer`
consumer, SEAM-03 §3.12). R1 is retained for the namespace/system audit retention period and is never
compacted before both (a) retention has elapsed and (b) R2 has acknowledged the batch when the stream's
policy requires R2. [PROPOSED, 0.5] A batch that carries a `sealer_cert_chain` is retained while any retained batch
of its stream references that chain's `sealer_cert_sha256` (CT-TEL-58). [ARCH] Compaction never discards required security records (MVP §3 L206). When no
qualified R2 sink is configured (for example single-node development on fsp01), every audit read and
`/status` reports `independent_copy: unavailable`; nothing claims independence [PROPOSED].

**The infrastructure T2 sealer, as built** [PROPOSED] (#3854 ddf97337fa; the code labels it OD-TEL-24, borrowed). The
infrastructure T2 stream (system scope, partition 0, SEAM-03 AuditEvent `0x12`, AuditHead `0x13`, AuditBatch `0x14`)
is sealed by nv-stx-storage on its T1 sealer's thread, tick (1 s) and signer: after each T1 pass the same thread runs
CP-019's `seal_infra_audit`, at most 8 batches a tick while a backlog remains
(`services/nv-stx-storage/src/exec/serve.rs:3674-3687`, `exec/audit_sealer.rs:101`, `:123-125`, `:879-950`). Each seal
is one pessimistic transaction (`providers/cp-019-tikv-metadata/src/infra_seal.rs:1-17`, `:230-320`):
- it snapshot-reads the newest `0x14` batch and the events after it; with no event, nothing is locked or written;
- it locks the batch row at `batch_seq` + 1 and inserts it only if absent: a row already there means another sealer
  won, and this one writes nothing and retries on the next tick. The head is never locked, so appenders never wait for
  the sealer;
- the batch holds the events contiguous from the previous batch's `last_audit_seq` + 1 (a gap or a foreign row is
  corruption), closed at 256 events (`MAX_BATCH_EVENTS`) or `INFRA_BATCH_BUDGET` (one MD value less 1 KiB less 8 KiB,
  56,320 bytes of events) rather than this section's 256 KiB / 200 ms rule; its `source_range` is the head range
  (partition, first, last); `prev_batch_digest` chains it to the previous batch (all-zero for batch 1); its `clock` is
  stamped `Unqualified`;
- it is signed with storage's `svc` leaf under `audit-seal` (SEAM-13 §3.19.2), and sealed unsigned when the sealer has
  no leaf (OD-TEL-22), as T1 is.

The §3.9 reserve of this stream is counted from the seal (row "Infrastructure T2 lag", §3.9).

**The spool segment (0.15)** [PROPOSED]. An S1 segment is an NVJ1 file (SEAM-19 §3.20): a `JournalHeader` (`0x8001`) of
`format_version` 2 with `kind` 2 (node spool), then `0x0100` frames only. A spool reader refuses a v1 header, a header of
another `kind` and any record type other than `0x8001` and `0x0100`; a host-journal or updater reader refuses a spool
segment (SEAM-19 CT-DEP-87). SEAM-19's host-journal rules that do not apply to the spool: the 16 MiB budgets and their
shares, the batch classes, and every other record type. The spool's R0 bytes are the exact event bytes, which a later
sealer batches unchanged (this section's `AuditBatch`), so nothing in the spool is ever re-encoded.

Segment names, boot and seqs (revision 2 of 0.15; the one statement of these rules, which SEAM-19 §3.20 "The node
spool" cites) [PROPOSED]:
- **Names.** A segment is `s1-<boot:08x>-<created_seq:016x>.nvj` in `nv-stx-spool/storage/`, lowercase hex. The
  boot is in the name because the `0x8001` payload has no boot key; a file whose name does not parse, or whose header
  `created_seq` differs from its name's, is corruption (`ReadOnly`). (revision 3, nv-stx MED-2 (b)) The one other name
  a spool directory may hold is a segment's temporary file, `.tmp-s1-<boot:08x>-<created_seq:016x>.nvj`. Storage
  creates it from the directory's descriptor with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, writes and
  `fdatasync`s its header frame, then links it into place without replacement (SEAM-19 §3.20 "The node spool"). It
  never held an `AuditRef`, because no `admit` resolves before the segment is linked. So at open, before the boot is
  chosen, every name that fully matches that form (exactly 8 and 16 lowercase hex digits, nothing before or after)
  is a leftover of a crash during create. Storage unlinks it with `unlinkat(dirfd, name, 0)` from the spool
  directory's descriptor (which also refuses a directory) and `fsync`s the directory, so a crash there never leaves
  the spool `ReadOnly`. That holds at both crash points (nv-stx3's N1):
  - before the link, where the temporary is the only name;
  - after `link` and before the temporary's `unlink`, where the temporary and the new segment name the same inode.
    Unlinking the temporary leaves the segment and its bytes intact.

  A failed cleanup unlink or directory `fsync` leaves the spool unopened, as a failed listing does (below). Any other
  unparseable name, a near miss of that form included, is never unlinked: it stays corruption (`ReadOnly`). `EEXIST`
  on the temporary after that cleanup makes the spool `ReadOnly`. At open, every segment is read from the
  directory's descriptor with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, and an `fstat` that is not a regular file owned by
  the storage account is corruption (`ReadOnly`), as for the updater journal (SEAM-19 §3.18.3 U1).
- **Boot.** At open the spool's boot is `max(boot_seq, 1 + the highest boot named on disk)` (§3.7 S1 "Position"), so
  a reset `boot-seq` never reuses a position. A new segment is linked without replacement (§3.7 S1 "Durable").
  (revision 3, nv-stx MED-2 (a), (c))
  - **The listing fails closed.** An error listing `nv-stx-spool/storage/`, a name that cannot be `stat`ed, or a
    short or failed read of a segment header the open needs leaves the spool unopened: audited work is refused and
    readiness names the error. The boot never falls back to `boot_seq` alone, because that fallback would let a
    position be reused.
  - **The chosen boot is written back.** Before it creates the boot's first segment, storage writes the chosen boot
    back to SEAM-19's `producers/<account>/boot-seq` under that file's own rule (temporary file, `fdatasync`,
    rename, directory `fsync`). A failed write-back leaves the spool unopened, as above. So the counter, not only the
    disk, carries the highest boot, and a spool that is later trimmed (OD-TEL-24) never lowers it.
- **Seqs: one counter per (node, boot), the NVJ1 frame seq** (SEAM-19 §3.20: seq rises by exactly 1 across all
  segments, here all segments of one boot). The header frame of the boot's first segment has seq 1; every later
  frame, the headers of later segments included, takes the next seq. Each header's `created_seq` is its own frame's
  seq (SEAM-19 §3.20 "`created_seq`"; the host journal's writer does the same). `AuditRef.spool.seq` **is** the
  frame seq of the event's `0x0100` frame. So frame seqs are gap-free per (node, boot) from 1, and audit seqs are
  strictly increasing per (node, boot) from 2, skipping exactly the seqs of later segments' header frames (this
  replaces the first text's "`seq` starts at 1 and is gap-free", which no NVJ1 writer could keep with a header frame
  in every segment). A reader proves a reference's frame exists by reading the segment whose `created_seq` is the
  greatest one ≤ `seq`.
- **A lost segment is detected, never silent.** A missing seq between two segments' frames is SEAM-19 §3.20's
  "missing seq" (`ReadOnly`). A lost first segment leaves no gap between the frames that remain, so: a boot whose
  lowest `created_seq` on disk is above 1, and is not covered by the forward cursor, is a detected gap (`ReadOnly`,
  with the boot and the missing range in the diagnosis). In 0.15 nothing forwards (OD-TEL-24), so no cursor covers
  anything and every such boot is a gap.
- **Two losses cannot be detected from the spool alone** (revision 3, nv-stx LOW-7). The first is the loss of a boot's
  tail segment or segments, since nothing on disk records how far a boot ran. The second is the loss of every segment
  of a boot: the written-back `boot-seq` shows that the boot existed, but not that it held records. These two losses
  can only be detected against a record outside the spool, the forwarder's cursor (OD-TEL-24). Until it exists they
  are a stated limit of S1, and no reader may claim that a spool it reads is complete.

**Audit acknowledgment contract** (R2):

```rust
pub struct AuditDelivery { pub batch: AuditBatchRef, pub bytes: Arc<[u8]> }
pub enum AuditAck {
    /// The sink has durably retained the batch under its declared retention; carries its receipt.
    Durable { batch: AuditBatchRef, sink_receipt: BoundedBytes<512>, retained_until: Option<WallTime> },
    /// Received but not durable (never advances the R2 cursor).
    Received { batch: AuditBatchRef },
    Rejected { batch: AuditBatchRef, reason: SinkRejectReason },
}
```

| Rule | Tag |
|---|---|
| Only sinks whose profile declares `audit_ack = durable` and passed qualification may return `Durable`; OTLP/Prometheus metric paths, vendor exports and the live streams can never acknowledge audit | [ARCH] (CPD §3 L127; CPD §4 L180; NVI §2 NVI-06 L55; NVI §3 L132) |
| The R2 cursor `(sink, stream) → last durable batch_seq` advances only on `Durable` for that exact `batch_digest` | [PROPOSED] |
| Verification: a reader recomputes `events_digest` and `batch_digest`, checks `prev_batch_digest` continuity, the signature, contiguous `audit_seq` and, for T1, that every audit-class outbox event in `source_range` appears exactly once; any failure raises `tel.audit.gap_detected` and an alert | [PROPOSED] |
| Signature verification (0.5, SEAM-13 §3.19.2): the reader takes the chain whose leaf hashes to `sealer_cert_sha256` (carried in this or an earlier batch of the stream), verifies the signature over `seal_input`, and runs §3.19.2's checks: the chain to a current or retained `svc`-issuing CA; the signer role equal to the stream's registered sealer role (Signers row in "Batch signature and certificate archive") and the SAN node equal to the sealing node; the leaf valid at `sealed_unix_ns` judged with the `clock` interval. The batch stays verifiable after the leaf expires. An unqualified `clock` is reported `time_unqualified`; a revocation effective after `sealed_unix_ns` is reported, never re-judged; one effective at or before it fails the batch (since 0.8 the effective time is the feed entry's `effective_from_ms`, SEAM-13 0.8 §3.16 rule 7). A batch without a signature (OD-TEL-22) is reported `unsigned_until_anchored`, and a status over any range that contains such a batch never reads as a full pass | [PROPOSED, 0.5] |
| Confidential namespaces send detailed tenant audit encrypted to the tenant and anchor security-relevant receipts independently (C-stage); encrypted customer audit exports and privacy-preserving provider views do not require the future console UI | [ARCH] (CONF §9 L343; CONF §14 C6 L585) |
| Whether audit persistence (R0/R1/R2) is encrypted is a separately selected provider/profile capability, never implied by the plugin framework, a checksum or transport TLS; each stream's status reports `encrypted` or `plaintext` explicitly; when selected, audit keys follow the KMS key-hierarchy contract; with the data-KMS service removed audit still works, and optional audit encryption is tested independently of payload encryption | [ARCH] (MVP §10 L649, L708; MKT §1 L48; MKT §16 L718; CPD §1 L55; CPD §6 L275; MVP §18 L1342) |

### 3.9 Audit reserve tiers and the "reserve full" behaviour

[ARCH] Required security audit events may not silently disappear, and the architecture requires an
explicit behaviour when the audit reserve fills, "such as rejecting audited mutations while preserving
permitted reads and administrator recovery access" (MVP §16 L1195); quorum, audit and repair reserves are
protected from tenant load (MVP §6 L460). [PROPOSED] (OD-TEL-03) Each reserve (node spool, host journal
audit share, namespace outbox budget used by audit, R1 store quota, and the K1/V1/C1 audit stores of
nv-stx-kms, nv-stx-verifier and nv-stx-console, §3.7) has four tiers measured as free fraction of its budget.
Every such reserve raises `TEL_AUDIT_RESERVE_FULL` at the `mutation-floor` and `recovery-floor` tiers; a service
may exempt specific actions only where its owning seam records the exemption (SEAM-22 for K1, for example
revocation always commits and status reads stay available; SEAM-13 for V1; SEAM-23 for C1), and no service
defines its own reserve threshold or reserve-full code:

| Tier | Free | Behaviour | Error |
|---|---|---|---|
| `normal` | > 25 % | All audited work admitted | - |
| `warn` | ≤ 25 % | Admit; alert `AuditReserveLow`; CP-006 export priority raised | - |
| `mutation-floor` | ≤ 10 % | Reject new A1-audited **mutations** before any side effect; permitted reads (including A2 read-begin records) and administrator recovery continue | `TEL_AUDIT_RESERVE_FULL` (SEAM-20 registry, kind `resource_exhausted`) → S3 `503 ServiceUnavailable` (aligned with SEAM-07 OD-S3-16); management problem per SEAM-20 §3.21 (`resource_exhausted`, 503; OD-TEL-21) |
| `recovery-floor` | ≤ 2 % | Mutations: only recovery-role, break-glass and reserve-relief actions (export, retention-approved compaction) are admitted. Reads that need no audit record continue; reads whose namespace policy requires an A2 record are refused because they cannot be audited | as above |

| Rule | Tag |
|---|---|
| The tier is checked at admission (before side effects), so a mutation is refused rather than performed unaudited | [ARCH] reject rather than acknowledge undurable (ADMIN §1.1 L36); placement [PROPOSED] |
| Tier changes are themselves A1 events (`tel.audit.reserve_tier_changed`) written from the recovery floor | [PROPOSED] |
| (0.15) Rejection records, this seam's recorded exemption for the node spool: a refused request is always refused on the wire, whatever the tier. Its `rpc.request.rejected` record (folded, §3.7) is **admitted** at `normal`, `warn` and `mutation-floor`, as an A2 read-begin record is, because it records a refusal and never acknowledges a mutation. At `recovery-floor` it is not admitted: the fold count stays in memory and is written by the key's first record admitted after relief. The recovery floor stays reserved for `tel.audit.reserve_tier_changed` and relief actions. This does not weaken INV-TEL-02: no success is acknowledged on these records | [PROPOSED] |
| (0.15) The namespace outbox tier used by T1 audit is owed: its budget and thresholds are decided with SEAM-03 before any namespace serves PUTs outside development (decide by D9-4's merge or M1, whichever is first). Until it is decided, a full namespace outbox refuses the audited publication: the commit's `audit.required` row meets SEAM-03 `MD_OUTBOX_BACKPRESSURE` (INV-MD-32), and the publication fails closed (SEAM-05 INV-IO-48); it never publishes and drops the row | [PROPOSED] |
| (0.15) The node spool's budget is 256 MiB per node (§3.33, at least 64 MiB), on the data pool (SEAM-19 §3.9) | [PROPOSED] |
| (1.0, #3854, #3859) Infrastructure T2 lag. The infrastructure stream's reserve is its unsealed tail: lag = `next_seq` − 1 − `sealed_through`, where `sealed_through` is the newest AuditBatch `0x14`'s `last_audit_seq` (0 with none), read by snapshot in the appender's own transaction and never locked (the budget-grant append reads it after locking the head); a stale read only over-reports the lag, so the bound fails closed. The lag (for a multi-event append, that of its last event) is classified by `tier_of` against the T2 budget of 1,024, so `mutation-floor` starts at a lag of 922; at either floor the appending mutation is refused `TEL_AUDIT_RESERVE_FULL` and writes nothing. A batch that seals past the head is corruption (`MD_VALUE_MALFORMED`), never a negative lag. Both append paths count this way: `infra_append` (`providers/cp-019-tikv-metadata/src/membership_audit.rs:16-22`, `:358-392`) and, since #3859, the budget-grant append, which reads the batch through `GuardedTxn::last_infra_audit_batch` (`budget_grant.rs:439-476`) | [PROPOSED] |
| (0.16) Integrity alarms, this seam's recorded exemption for the node spool: the refusal behind `auz.credential.seal_integrity_failed` or `auz.peer.namespace_mismatch` is answered on the wire first, whatever the tier (§3.7 "Integrity alarms"). Its record is **admitted** at `normal`, `warn` and `mutation-floor`, as an A2 read-begin record is, because it records a refusal and never acknowledges a mutation. At `recovery-floor` it is not admitted: the dedupe entry is not consumed, its `unadmitted` count stays in memory, and the key's first event admitted after relief writes it. The kind's counter increments every time, and one `tracing::error!` names the alarm that was not admitted. The recovery floor stays reserved for `tel.audit.reserve_tier_changed` and relief actions. What these records can take from the reserve is bounded per 60 s window per node (§3.6 "Rate bound" of each kind): `auz.credential.seal_integrity_failed` writes at most (64 + 1) × the number of registered reasons, 195 with today's 3 reasons, whatever the store holds, and `auz.peer.namespace_mismatch` at most (16 + 1) × 2 paths = 34, whatever the peers answer. This does not weaken INV-TEL-02: no success is acknowledged on these records | [PROPOSED] |
| Optional consumer failure (an export sink down, a slow subscriber) never consumes the reserve's recovery floor or starves quorum/repair resources | [ARCH] (MVP §16 L1087) |
| Reserves are sized at deployment; the empty host reserves audit space inside the 16 MiB core-state budget (OD-TEL-17) | [ARCH] budget (MVP §3 L197); split [PROPOSED] |

### 3.10 Audit queries and export

[ARCH] Routes: `/v1/system/audit`, `/v1/tenants/{tenant_id}/audit`, namespace observability routes and
`/v1/operations`; system audit omits customer payloads and customer drill-down requires explicit namespace
scope (ADMIN §4 L152). Node-scoped audit is part of local operation evidence (ADMIN §1.1 L31). Scoped
audit queries and reliable administrative event subscriptions use cursors, replay/reset rules and current
authorization (ADMIN §3 L104).

[PROPOSED] Query contract (route paths owned by SEAM-17):

| Parameter | Type | Rule |
|---|---|---|
| `from`, `to` | position cursor or time | Time is advisory (clock quality returned); positions are authoritative |
| `kind[]` | registry names | ≤ 32 |
| `actor`, `target` | IDs in the caller's scope | Resolved under the authorized parent chain (ADMIN §4) |
| `outcome[]` | enum | |
| `page_size` | 1..=500, default 100 (SEAM-17 §3.5) | Bounded [ARCH] (ADMIN §3 L99); larger values are rejected with `validation_failed`, not clamped (SEAM-17 §3.5) |
| `cursor` | opaque, scope- and query-bound | Never authorization [ARCH] (MVP §16 L1175, applied) |

Response items: the envelope rendered as JSON (`nvstx.audit.v1` JSON mapping), plus `sealed: bool`,
`batch_seq`, `verified: bool` and the stream's `independent_copy` status. Unsealed tail events are
returned with `sealed:false`. Exports (bounded jobs returning an operation ID, ADMIN §3 L101) emit sealed
batches verbatim with their digests so a recipient can verify them. [ARCH] Every observability and audit
query or export has bounded filters and cardinality, retention and redaction, and reports stream gaps and
unavailable sources in its response rather than returning a silently shorter result (ADMIN §9.3 L303).

[PROPOSED] The node route as served (#1310, `GET /v1/system/audit`, SEAM-17 §3.12; rulings S6m-R1..R8):
- **Order and item view:** ascending journal position (authoritative). The item view v1 is the first members of the
  `nvstx.audit.v1` JSON mapping, append-only: `position`, `event_id`, `kind` (the registry name, or null),
  `kind_code`, `occurred_at`, `action`, `outcome{result,code}`, `actor{form,principal_id?,session_id?}`,
  `target{kind,id}`, `source{service,node_id}`, `request_id`, `operation_id`, `reason`, `mode{mode,development_epoch}`,
  `claim_class`, `sealed`, `verified` and `details_omitted` (details are not rendered in v1). Every u64 is a decimal
  string.
- **Sealing:** `sealed`/`verified` are false until host batches are sealed, and `independent_copy` is "none".
- **Gaps:** an undecodable payload is an `unreadable` item (`{position, unreadable: true}`, never skipped);
  `truncated_before` reports a retention gap and is null while the host journal keeps every record.

### 3.11 Metrics: naming, instruments, units, labels and cardinality

[ARCH] Metrics and traces stream through standard OpenTelemetry/Prometheus-compatible interfaces, with
DOCA counters where supported (MVP §16 L1093); CP-006 offers an initial qualified OTLP export profile and
a published Prometheus metric mapping (CPD §3 L127). [PROPOSED] Naming:

```
nvstx_<subsystem>_<name>[_<unit>][_total]        e.g. nvstx_s3_request_duration_seconds
```

| Rule | Tag |
|---|---|
| `subsystem` is one token from the registry below; `name` is `[a-z][a-z0-9_]*`; total length ≤ 96 bytes | [PROPOSED] |
| Units are base SI/Prometheus suffixes: `_seconds`, `_bytes`, `_ratio` (0..1 gauges only), `_total` for monotonic counters; no milliseconds or percentages in names | [PROPOSED] |
| Every name is declared once in `schemas/telemetry/metrics.v1.toml` with type, unit, labels, scope class, histogram set, owner seam and architecture source; code emits through a macro generated from that file, so an unregistered name does not compile (CT-TEL-20) | [PROPOSED] |
| Owning seams contribute metrics as rows of `schemas/telemetry/metrics.v1.toml` with `owner_seam`; there are no per-seam metric files (the same rule as audit kinds, §3.6). The per-seam files named before 31 Oct 2026 become rows of that file: SEAM-03 `md-metrics.v1.toml`, SEAM-09 `transport-metrics.v1.yaml`, SEAM-12 `net-metrics.v1.yaml`, SEAM-21 `adm-metrics.v1.toml`, and the metric entries of SEAM-15 `key-events.v1.toml` (its audit entries become rows of `audit-kinds.v1.yaml`). The owning seam fixes each row's name, labels and meaning under the rules of this section; TEL lints and generates | [PROPOSED] |
| Names already proposed by neighbour seams are adopted with the registry prefix: SEAM-03 `nvstx_md_*`, SEAM-10 `nvstx_native_*`, SEAM-09 `nvstx_transport_*`; SEAM-04's `pf_*` names become `nvstx_pf_*` | [PROPOSED] |
| Names are never reused or renamed; a replacement is added and the old one is marked deprecated for one minor version | [PROPOSED] |
| Ratios such as compression or dedup ratio are exported as input/output byte counter pairs, never as averaged ratio gauges, because ratios cannot be aggregated | [ARCH] compression/dedup ratios required (MVP §16 L1093); form [PROPOSED] |

Subsystem tokens [PROPOSED]: `s3`, `lb`, `storage` (nv-stx-storage service-level gauges), `rpc`, `transport` (TR), `native` (FFI), `io`, `md`, `pf`, `lk`,
`topo`, `net`, `id` (verifier/admission), `auth`, `kms`, `ext` (hooks/workers), `plugin` (approved plugin
metrics), `mgmt`, `core` (management host and footprint), `tel` (logs/audit/export self-metrics), `rack`
(CP-020 collectors/publishers/baseline), `adm`, `backup`, `billing` (display progress only), `platform`
(SEAM-26 vendor sources), `console`, `err` (SEAM-20 error, retry, idempotency and deadline metrics).

**Instruments** [PROPOSED]: `counter` (u64, monotonic, cumulative, carries a start time = producer epoch
start so resets are visible to OTel consumers), `gauge` (i64 or f64), `histogram` (fixed explicit
boundaries per registered set, cumulative bucket counts plus sum and count), `info` (gauge with value 1
whose labels name an active mode, used for "active transform/provider modes with explicit `none`"
[ARCH] (MVP §16 L1093)). Exponential histograms are deferred (OD-TEL-12). [ARCH] Aggregation uses
compatible histogram boundaries and sample counts; per-node p99 values are never averaged (MVP §16
L1133).

Histogram sets (`schemas/telemetry/histogram-buckets.v1.toml`) [PROPOSED]:

| Set | Boundaries |
|---|---|
| `latency_v1` (s) | 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, +Inf |
| `size_v1` (bytes) | 4 KiB, 64 KiB, 1 MiB, 16 MiB, 128 MiB, 1 GiB, 16 GiB, +Inf (aligned with the CONF §13.4 L511 benchmark sizes) |
| `age_v1` (s) | 0.033, 0.1, 0.2, 0.5, 1, 2, 5, 10, 30, 60, 300, +Inf (telemetry and backlog age) |
| `count_v1` | 1, 2, 4, 8, 16, 32, 64, 128, 256, 1024, +Inf (retries, fan-out, queue depth snapshots) |

**Labels.** [ARCH] Request IDs and transfer IDs are never labels (MVP §16 L1129); metrics are never
cross-producted with object keys, chunk IDs, upload IDs, client IPs or arbitrary user metadata (MVP §16
L1137); key IDs never form per-key series (MVP §16 L1097); no series per object (MVP §16 L1195);
customer identifiers stay out of shared metrics (MVP §16 L1087). [PROPOSED] A label key is legal on a metric
only when that metric's `metrics.v1.toml` row declares it with a bounded enum (≤ 32 values, unless the row
justifies a larger closed registry, as `op` ≤ 64 does) or a bounded interned domain; the values forbidden by
INV-TEL-08 are never label values. The keys below have registry-wide domains and scope restrictions: a metric
that needs a different domain uses a different key, never the same key with other values:

| Key | Values | Scope classes |
|---|---|---|
| `service` | `ServiceRole` enum | all |
| `node` | interned `NodeId` (bounded by admitted nodes) | S1; S2 only in authorized per-node drill-down |
| `site`, `rack` | interned `RackId` text (bounded by admitted racks) | S1, S2 |
| `op` | S3/MGT operation class enum (≤ 64 values) | all |
| `outcome` | `ok, denied, failed, cancelled, ambiguous, interrupted` | all |
| `class` | `TrafficClass` (§3.16) | S1, S2 |
| `purpose` | `TransferPurpose` | S1, S2 |
| `transport` | SEAM-09 `TransportKind` | S1, S2 |
| `basis` | `ByteBasis` | S1, S2 |
| Per-metric keys | enums or interned domains declared on the metric's row (≤ 32 values each unless justified there). In use in §3.12: `stage`, `queue`, `reason`, `mode`, `provider`, `engine`, `tier`, `state`, `kind`, `locality`, `pool`, `media`, `store`, `frontend`, `policy`, `sink`, `result`, `profile`, `auth_class`, `metric`, `path` (0.16); in neighbour rows: SEAM-03 `family`, `consumer`, `cache`, `acl`, `role`; SEAM-09 `direction`, `leg`; SEAM-10 `device`, `component` | per row |
| `hook` | SEAM-16 hook catalogue enum | S2 |
| `binding` | interned binding ID, only in namespace scope, bounded by the namespace's binding limit | S2 |
| `bucket` | interned bucket ID, only in namespace scope and only when the namespace observability config enables it, bounded by the bucket limit | S2 (OD-TEL-13) |
| `le` | histogram bound | all |

[PROPOSED] Namespace-scoped series carry their scope implicitly (the export stream is per scope); the
`namespace` and `tenant` IDs are added as OTel resource attributes only on that scope's own export and
never appear on system-scope series. Cardinality budgets: ≤ 20,000 active series per namespace, ≤ 50,000
system-scope series per node; label values ≤ 64 bytes. Overflow maps the excess dimension value to
`__overflow__` and increments `nvstx_tel_label_overflow_total{metric}`; it never drops the point or
widens scope.

[PROPOSED] As built (#1396, S4.22 step 1; owner rulings S422-R1..R6):

- **Registry files.** The registry is `schemas/telemetry/metrics.v1.toml`, with the histogram sets in
  `histogram-buckets.v1.toml`. They are TOML, not YAML, and a `metrics.v1.yaml` or `histogram-buckets.v1.yaml` named
  anywhere means these files. The `cargo xtask codegen` generator `metrics-registry` lints them (CT-TEL-20) and writes
  `crates/nv-stx-telemetry/src/metric/generated/metrics.rs`. `codegen --check` also fails on any `nvstx_<subsystem>_…`
  token in Rust sources that is not a registered name.
- **Prometheus mapping.** Names are unchanged and there is no mapping file. `nv_stx_telemetry::export::prometheus`
  renders text format 0.0.4 for one export scope. A sample of another scope, or of a metric not exported in that
  scope's class, fails the whole render.
- **Overflow** (`metric::SeriesBudget`). A label value over 64 bytes, or outside its key's closed enum, becomes
  `__overflow__`. A new series past the scope's limit becomes the metric's all-`__overflow__` series. One series per
  metric allowed in the scope is reserved up front for that overflow series, so the active count never passes the
  limit. Every such point counts in `nvstx_tel_label_overflow_total{metric}`.

### 3.12 Required metric catalogue

[ARCH] content per the cited lines; [PROPOSED] names, types and labels. `ns` = namespace-private (S2), `sys`
= system (S1), `opq` = opaque (S0). The full list lives in `metrics.v1.toml`; this table is the M0 floor.

| Metric | Type | Labels | Scope | Source service | Architecture basis |
|---|---|---|---|---|---|
| `nvstx_storage_logical_bytes`, `nvstx_storage_physical_bytes` | gauge | `state` (committed, staging, migration, reclaimable) | ns / sys | storage | Logical/physical bytes; physical published separately (MVP §16 L1093; MVP §6 L456; MVP §16 L1123) |
| `nvstx_s3_request_duration_seconds` | histogram latency_v1 | `op`, `outcome` | ns | lb | GET/PUT/list/search latency percentiles (MVP §16 L1093) |
| `nvstx_io_durable_ack_duration_seconds` | histogram | `op` | ns | storage | Durable-write latency; time to durable acknowledgment (MVP §16 L1093, L1103) |
| `nvstx_transport_errors_total`, `nvstx_transport_congestion_events_total` | counter | `transport`, `reason` | ns / sys | lb, storage, CP-015 | Network/RDMA errors and congestion (MVP §16 L1093) |
| `nvstx_lb_stage_queue_depth`, `nvstx_storage_queue_depth` | gauge | `stage` / `queue` | ns | lb, storage | Queue depth; per-stage queues (MVP §16 L1093, L1099) |
| `nvstx_transport_registered_bytes` | gauge | `service`, `pool` | sys | lb, storage | Registered memory (MVP §16 L1093; SEAM-09 §3.17) |
| `nvstx_core_cpu_seconds_total`, `nvstx_core_memory_bytes` | counter / gauge | `service`, `kind` (rss, pss, cgroup, anon, file) | sys | every service | CPU and memory pressure (MVP §16 L1093); RSS/PSS/cgroup (ADMIN §1.2 L52) |
| `nvstx_io_transform_mode` | info | `stage` (dedup, compression, encryption), `provider` (incl. `none`) | ns | storage | Active transform/provider modes with explicit `none` (MVP §16 L1093) |
| `nvstx_io_reduction_input_bytes_total`, `nvstx_io_reduction_output_bytes_total` | counter | `stage` | ns | storage | Compression/dedup ratios when applicable (MVP §16 L1093) |
| `nvstx_io_ec_bytes_total`, `nvstx_io_ec_duration_seconds` | counter / histogram | `op` (encode, decode, reconstruct) | ns | storage | EC cost (MVP §16 L1093) |
| `nvstx_pf_disk_io_duration_seconds`, `nvstx_pf_media_wear_ratio` | histogram / gauge | `op` / `media` | sys | storage | Disk latency/wear (MVP §16 L1093) |
| `nvstx_md_store_stall_seconds_total`, `nvstx_md_replication_lag_seconds` | counter / gauge | `store` | sys (ns view filtered) | storage (CP-019) | Database stalls/replication lag (MVP §16 L1093); names and labels from SEAM-03 §3.24 |
| `nvstx_md_safe_point_age_seconds`, `nvstx_md_protected_readers{kind}`, `nvstx_md_lease_min_ttl_seconds{kind}`, `nvstx_md_retained_mvcc_bytes` | gauge | `kind` where shown | sys | storage (CP-019) | GC metrics: safe-point age, protected readers, lease expiry, retained metadata size (MVP §6 L407); `nvstx_md_retained_mvcc_bytes` only if the pinned stack exposes it (SEAM-03 §3.24) |
| SEAM-03 §3.24 rows `nvstx_md_txn_total`, `nvstx_md_txn_seconds`, `nvstx_md_list_page_seconds`, `nvstx_md_search_seconds`, `nvstx_md_scan_keys_total`, `nvstx_md_outbox_lag_events`, `nvstx_md_outbox_bytes`, `nvstx_md_quorum_available`, `nvstx_md_member_placement` | per SEAM-03 §3.24 | per SEAM-03 §3.24 | sys; outbox lag namespace-scoped to authorized callers | storage (CP-019) | Registered rows owned by SEAM-03 (§3.11 contribution rule) |
| `nvstx_storage_repair_backlog_bytes`, `nvstx_storage_underprotected_bytes`, `nvstx_storage_underprotected_stripes` | gauge | `rack` | ns / sys | storage | Repair backlog, under-protection; data on fallback placement is reported under-protected, never as fully protected (MVP §16 L1093; MVP §11 L808, L810) |
| `nvstx_backup_rpo_lag_seconds` | gauge | `policy` | ns | storage (CP-005) | Backup RPO, actual recovery lag (MVP §16 L1093; MVP §14 L1009) |
| `nvstx_tel_audit_spool_lag_seconds`, `nvstx_tel_audit_reserve_bytes`, `nvstx_tel_audit_export_lag_batches` | gauge | `tier`, `sink` | ns / sys | kernel, CP-006 | Audit spool lag (MVP §16 L1093) |
| `nvstx_ext_hook_duration_seconds`, `nvstx_ext_worker_rss_bytes`, `nvstx_ext_worker_pinned_bytes`, `nvstx_ext_copies_total`, `nvstx_ext_backlog_age_seconds`, `nvstx_ext_retries_total`, `nvstx_ext_cancellations_total`, `nvstx_ext_output_expansion_bytes_total` | mixed | `hook`, `binding`, `transport` | ns | extension host | Per-hook latency, RSS/pinned, copies, backlog age, retries, cancellation, actual transport (MVP §16 L1087; MKT §12 L622); actual transport, copied bytes, registered bytes and measured performance reported (MVP §20 L1520, L1526; MVP §18 L1333; MKT §12 L596; MKT §17 L753) |
| `nvstx_plugin_<approved_name>` | per registry entry | `binding` | ns | plugin workers via `host.emit_metric(approved_metric, bounded_value)` (SDK `ctx.emit_metric`) | Approved plugin metrics only (MKT §9 L408; MKT §11 L569) |
| `nvstx_lb_tls_handshakes_total`, `nvstx_lb_tls_cpu_seconds_total`, `nvstx_lb_relay_buffer_pressure_ratio`, `nvstx_lb_placement_cache_lookups_total{result}`, `nvstx_lb_placement_cache_staleness_seconds`, `nvstx_lb_route_decision_duration_seconds`, `nvstx_lb_completion_prediction_error_seconds`, `nvstx_lb_local_bytes_total`, `nvstx_lb_worker_selections_total{reason}`, `nvstx_lb_compute_offload_total{reason}`, `nvstx_lb_backend_encoded_fetch_bytes_total`, `nvstx_lb_rdma_relay_bytes_total`, `nvstx_lb_direct_client_rdma_bytes_total`, `nvstx_lb_transport_fallback_total{reason}`, `nvstx_lb_worker_admission_refusals_total`, `nvstx_lb_retries_total` | mixed | bounded enums | ns | lb | LB metric list (MVP §16 L1099); locality preference and PUT selection reason observable (MVP §12 L895, L910); encoded backend fetch and expanded relay bytes both counted (MVP §12 L930; MVP §18 L1306); visible degraded-transport metrics (MVP §12 L958); actual transport and fallback reason (FUTURE-AI-DATA-CENTER-PLAN §4 L58) |
| `nvstx_lb_pool_members{state}`, `nvstx_lb_pool_topology_generation`, `nvstx_lb_connection_skew_ratio`, `nvstx_lb_byte_rate_skew_ratio`, `nvstx_lb_surviving_capacity_bytes_per_second`, `nvstx_lb_reserve_shortfall_bytes_per_second`, `nvstx_lb_join_drain_duration_seconds`, `nvstx_lb_cold_cache_recovery_seconds` | mixed | `rack`, `tier` | sys | lb, agent | Pool/tier metrics (MVP §16 L1101) |
| `nvstx_lb_worker_choices_total{locality}` (`local_rack`, `remote_rack`), `nvstx_lb_inter_rack_fetch_bytes_total` (encoded), `nvstx_lb_inter_rack_relay_bytes_total` (expanded), `nvstx_transport_uplink_congestion_events_total{rack}`, `nvstx_lb_rack_failure_events_total{kind}` | counter | bounded enums, `rack` | sys (ns view filtered to own traffic) | lb, CP-015 | Local versus remote-rack worker choices, encoded inter-rack fetch bytes, expanded inter-rack relay bytes, uplink congestion and rack/fabric failure effects (MVP §16 L1101) |
| `nvstx_lb_frontend_bytes_total`, `nvstx_lb_frontend_connections`, `nvstx_lb_frontend_queue_depth`, `nvstx_lb_frontend_failovers_total` | counter / gauge / gauge / counter | `frontend` (opaque frontend instance ID, bounded by the approved frontends) | opq | HAProxy integration; the HAProxy-side source is qualified in M0, never inferred from nv-stx counters | Measured separately from nv-stx TLS/relay work (MVP §16 L1101) |
| `nvstx_io_put_relay_bytes_total`, `nvstx_io_put_protection_bytes_total`, `nvstx_io_staging_admission_pressure_ratio`, `nvstx_io_transform_duration_seconds`, `nvstx_io_put_selection_total{reason}` | mixed | `transport` (HTTPS vs direct cuObject split) | ns | lb, storage | PUT split (MVP §16 L1103; MVP §18 L1312) |
| `nvstx_id_admission_state{state}`, `nvstx_id_refresh_lag_seconds`, `nvstx_id_verifier_duration_seconds`, `nvstx_id_verifier_queue_depth`, `nvstx_id_results_total{result}` (failed, stale, unknown), `nvstx_id_affected_capacity_bytes` | mixed | bounded | ns / sys | verifier, agent | Admission telemetry (MVP §16 L1095) |
| `nvstx_kms_members{state}`, `nvstx_kms_sealed{state}`, `nvstx_kms_recovery_ready`, `nvstx_kms_pq_profile{profile,auth_class}`, `nvstx_kms_downgrades_rejected_total`, `nvstx_kms_handshake_duration_seconds`, `nvstx_kms_handshake_failures_total`, `nvstx_kms_op_duration_seconds{op}`, `nvstx_kms_queue_saturation_ratio`, `nvstx_kms_cache_lookups_total{result}`, `nvstx_kms_lease_revocation_lag_seconds`, `nvstx_kms_rewrap_progress_ratio`, `nvstx_kms_provider_available{provider}` | mixed | bounded, never key IDs | ns | kms | KMS/HSM metrics (MVP §16 L1097) |
| `nvstx_rack_*` publisher and baseline self-metrics | mixed | §3.27 | sys / ns | CP-020 | (MVP §16 L1105) |
| `nvstx_ext_cache_*` (hit/miss/compatibility, evictions, leased/physical bytes, pin pressure, amplification, fill/read latency, fallback, transport, rack/cross-rack bytes) | mixed | `profile` | ns | FP-03 provider | Cache telemetry (FPC §5 L100), reserved |
| `nvstx_core_*` footprint fields (§3.30) | gauge | - | sys (node) | agent | Footprint (ADMIN §1.2 L52; COV §3 L85) |
| `nvstx_io_stage_bytes_total`, `nvstx_io_stage_ops_total`, `nvstx_io_stage_busy_seconds_total`, `nvstx_io_stage_wait_in_seconds_total`, `nvstx_io_stage_blocked_out_seconds_total` | counter | `dir` (`write`, `read`), `stage` (the §3.12.1 set for that `dir`) | sys (node) | storage (lb when it meters its own stages) | Per-stage measurements and the narrowest stage (MVP §18 L1239); §3.12.1 (0.9) |
| `nvstx_io_stage_peak_depth` | gauge | `dir`, `stage` | sys (node) | storage (lb as above) | Where a queue builds, per stage (MVP §18 L1239); §3.12.1 (0.9) |
| `nvstx_auth_credential_integrity_faults_total` (0.16; owner SEAM-14) | counter | `reason` (`aead`, `malformed`, `foreign_owner` today; a per-metric key declared on this row, taking only the reasons registered in the §3.6 0x00010003 `reason` row, so its cardinality is bounded by that row) | sys | storage (CP-019) | Counts every per-record credential integrity fault, the occurrences the §3.6 dedupe suppresses, the ones folded into an overflow event (§3.6 "Rate bound") and the ones not admitted included (`auz.credential.seal_integrity_failed`, §3.7 "Integrity alarms"); host/security observations stay system-only (MVP §16 L1107) |
| `nvstx_auth_peer_namespace_mismatch_total` (0.16; owner SEAM-14) | counter | `path` (`cache`, `meta`; a per-metric key declared on this row) | sys | lb | Counts every storage-peer answer for another namespace, suppressed, folded (§3.6 "Rate bound") and not-admitted ones included (`auz.peer.namespace_mismatch`); namespaces agree (MVP §6 L448), system-only (MVP §16 L1107) |
| `nvstx_console_enrollment_polls_total` (1.0; owner SEAM-23) | counter | `answer` (`pending`, `slow_down`; a per-metric key declared on this row, so the registry-wide `outcome` is unchanged) | sys | console | Device-authorization redeem polls answered `pending` or `slow_down` (SEAM-23 §3.4.6): a poll writes no C1 record, so it is counted here. Served by the console's `GET /v1/system/metrics` (`services/nv-stx-console/src/metrics.rs`; `metrics.v1.toml` row, nv-stx3's ruling K1, 10 November 2026) [PROPOSED] |

[ARCH] Per-rack capacity, fragment counts, under-protected stripes, quorum risk and rebuild progress are
exposed through console, CLI and telemetry (MVP §11 L810). [ARCH] Provisioned versus used/reserved/burst
capacity, idle overhead, per-namespace costs, fragmentation, noisy-neighbour effects and correlated
recovery cost are tracked and reported (MVP §6 L440); [PROPOSED] SEAM-21 contributes `nvstx_adm_*` rows (names
and labels fixed in SEAM-21 §3.23 under the naming rules of §3.11).

[PROPOSED] (0.16) The two `nvstx_auth_*` rows use the registered subsystem token `auth` (§3.11 has no `auz` token;
names are never renamed once registered, so they are fixed here). Neither has a per-key, per-namespace, per-tenant
or per-peer label. §3.11 requires every metric to be declared in `metrics.v1.toml` before code emits it; until that
file exists these rows are the declaration, and no producer exports either counter before then.

[PROPOSED] As built (#1396): `metrics.v1.toml` holds this table's rows, plus the three TEL self-metrics, 116 rows in
all. Wherever this table leaves a type, histogram set, unit or label value list open (for example it says `mixed`, or
gives a histogram without a set), the registry row's `note` records what it inferred, and each such note is owed a
seam row. A label key that this table or §3.11 states without a value list is declared `interned:<what>` with the
default bound 32 and marked `todo_domain = true`; its owning seam owes the domain. The registry records four reuse
conflicts with §3.11's registry-wide domains, each registered on the registry-wide key until a seam row renames the
key:

- the erasure-coding `op` (encode, decode, reconstruct) against the registry-wide `op`;
- `pf_disk_io`'s disk `op`, which is not an S3/MGT operation class;
- the KMS operation label against the registry-wide `op`;
- `md_txn`'s `outcome` (committed, conflict, ambiguous, aborted) and its transaction `class`, against the
  registry-wide `outcome` and `TrafficClass`.

#### 3.12.1 Stage meters and the bench line (0.9)

[ARCH] The first tuning target is set against the narrowest stage, and per-stage measurements are published (MVP §18
L1239). [PROPOSED] The data path meters each pipeline stage. Format agreed with lane nv-stx, the WP-D0-13 engine
owner, on 2 November 2026; D36.

**Stage sets.** Closed per direction; a stage name is valid only with its direction, and a new stage is a §5 change.

| `dir` | Stages, in pipeline order |
|---|---|
| `write` | `ingest`, `transform`, `stage`, `durability`, `publish`, `ack` |
| `read` | `resolve`, `plan`, `read`, `verify`, `decode`, `emit` |

**Meter.** `nv_stx_telemetry::stage::StageMeter`, one per stage of a pipeline instance:
- Updates are `Relaxed` atomic operations on the meter itself (INV-TEL-31): no allocation, lock, I/O or message.
- The crate reads no clock. Callers time with their own monotonic clock and pass durations.

| Field | Kind | Meaning |
|---|---|---|
| `bytes` | counter | Logical bytes leaving the stage. For `durability`: acknowledged durable bytes, counted only after the batch's flush returned. For read `verify`: verified bytes |
| `ops` | counter | Units of work the stage completed |
| `busy_ns` | counter | Time inside the stage's work |
| `wait_in_ns` | counter | Time starved, waiting for input: the stage upstream is slower |
| `blocked_out_ns` | counter | Time blocked on a full output: the stage downstream is slower |
| `peak_depth` | level | The deepest input queue seen since the meter started |

**The bench line `nv-stx.stage-meter.v1`.** Benchmarks and bed probes print one JSON object per line on stdout. A
reader selects lines by their `schema` value and ignores all other output.
- The keys are fixed and in this order: `schema`, `run`, `seq`, `t_ns`, `dir`, `stage`, `concurrency`, `bytes`,
  `ops`, `busy_ns`, `wait_in_ns`, `blocked_out_ns`, `peak_depth`.
- Every number is a non-negative integer. `run` matches `^[a-z0-9][a-z0-9-]{0,63}$`. `concurrency` is the stage's
  configured worker count, at least 1.
- `seq` increases by line within a run. `t_ns` is the emitter's monotonic time since the run's meters started; wall
  time is never used for a rate.
- Counters are cumulative and `peak_depth` is a level.
- Machine form: `schemas/telemetry/stage-meter.v1.schema.json`, with golden lines in
  `schemas/telemetry/fixtures/stage-meter/`.

**Derivations**, between two lines of the same run and stage:
- rate = Δ`bytes` / Δ`t_ns`;
- utilisation = Δ`busy_ns` / (Δ`t_ns` × `concurrency`);
- **service rate = Δ`bytes` / (Δ`busy_ns` / `concurrency`)**, the figure that names the narrowest stage.

**NO DATA, never a value:**
- A counter that goes backwards, or a `peak_depth` that drops, is a reset.
- A `seq` or `t_ns` that does not increase.
- A `concurrency` that changed between the two lines.
- A service rate with Δ`busy_ns` = 0 is undefined.

The §3.12 `nvstx_io_stage_*` rows are the same counters in production, labelled `{dir, stage}`.
- Their scope is system (node): a meter aggregates every namespace's work on the node, so it is never shown to a
  namespace audience. Showing it would let one tenant infer others' activity (INV-TEL-09).
- A namespace view would need per-namespace meters, which this version does not define.
- A bench line names no tenant. It is printed by a benchmark or bed probe and read by operators.

### 3.13 Trace context format and propagation

[ARCH] Development timelines include request/job, auth/quota, package/configuration, database commit,
persistence, outbox and device completion (MVP §20 L1534); causal traces connect S3 requests, jobs,
bindings, hook calls, authorization, metadata transactions, persistence and publication (MKT §11 L549;
CPD §6 L267) using OpenTelemetry-compatible spans/events (PDE §5 L121). [PROPOSED] Binary
`TraceContext` v1 (exactly 32 bytes; it fills the 32-byte SEAM-08 envelope field `trace`, whose length is exact
and any other length is rejected, SEAM-08 §3.4; a longer context or a new `TraceContext` version needs a SEAM-08
feature bit and envelope change first):

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 1 | `version` | `0x01` |
| 1 | 1 | `flags` | bit0 `sampled`; bit1 `dev_forced` (development mode traces everything); bit2 `parent_untrusted` (the parent came from outside the receiving service's trust boundary and is used only as a span link); bits 3-7 zero |
| 2 | 1 | `scope_kind` | 0 system, 1 node, 2 tenant, 3 namespace (spans inherit the scope; the namespace itself comes from the authenticated `RequestContext`, never from this byte) |
| 3 | 1 | reserved | 0 |
| 4 | 16 | `trace_id` | |
| 20 | 8 | `parent_span_id` | Span ID of the sender's current span |
| 28 | 4 | `sample_rate_ppm` | u32 BE; root decision, for count correction |

Text form for HTTP and OTLP: W3C `traceparent` `00-<trace_id hex>-<parent_span_id hex>-<01|00>`.

| Rule | Tag |
|---|---|
| For an external request, `trace_id` = the `RequestId` bytes minted by the receiving service (nv-stx-lb for S3, the card's management host for its `/v1`, nv-stx-console for console-authority `/v1` and the PDK console's `/dev/v1`, which is not a card listener, PDE §4 L78; issuers per SEAM-02 §3.2 row 0x0016); `x-amz-request-id` carries the canonical SEAM-02 text form of that `RequestId` (`rq_` + 26 base32 characters, SEAM-02 §3.2; rendering owned by SEAM-07), the same spelling as the log `req` field; W3C and OTLP carry the same 16 bytes as 32 lowercase hex | [PROPOSED]; aligned with SEAM-07 INV-S3-40 and SEAM-08 §3.5 |
| A client-supplied `traceparent` (S3 or management) never becomes the trace ID; when the namespace observability policy allows, it is recorded as a span link attribute in the namespace-private trace | [PROPOSED] (forged IDs must not correlate into foreign traces) |
| No W3C baggage or free-form context crosses a service boundary; only the typed fields above | [PROPOSED] (keeps customer metadata out of propagation, [ARCH] MVP §16 L1137) |
| nv-stx-lb → nv-stx-storage: SEAM-08 envelope `trace`; storage → storage peer messages: same | [ARCH] causal tracing (MVP §21 L1561); field per SEAM-08 §3.4 |
| Within a process (kernel, providers, CP-014/CP-019/CP-013): `tracing` span context; no serialization | [PROPOSED] |
| Storage → TiKV/PD: not propagated into the third party; CP-019 wraps each client call in a span (`md.txn`, `md.scan`) | [PROPOSED] |
| Storage/LB → nv-stx-kms: KEY protocol carries `TraceContext` (field requested from SEAM-15, §13); KMS spans are namespace-private and carry no key IDs or key material (key IDs only in access-controlled audit) | [ARCH] key IDs only in audit (MVP §16 L1097); propagation [PROPOSED] |
| Kernel/broker → plugin worker: worker RPC carries `TraceContext` (field requested from SEAM-16, §13); plugin-created spans and attributes are untrusted, length-bounded and namespace-private | [ARCH] untrusted plugin traces (PDE §5 L123); propagation [PROPOSED] |
| Rust → native adapter: SEAM-10 `correlation_id: u64` is a per-process counter; `nv-stx-nvidia` keeps a bounded map `correlation_id → (trace_id, span_id, op)` (default 65,536 entries, LRU of completed) and turns completions into span events; native code never sees trace IDs | [PROPOSED] (SEAM-10 §3.18; the shim echoes `correlation_id` in completions) |
| nv-stx-console ⇄ nv-stx-agent channel and PDK `/dev/v1` calls: SEAM-23 messages carry `TraceContext` with `parent_untrusted = 1`; the card starts its own root span (trace ID = its `RequestId`) linked to the console span | [PROPOSED] (the console is a separate party reached over the card-initiated mutually authenticated channel, MVP §15 L1033; treating its context as untrusted is this seam's choice) |
| nv-stx-agent → nv-stx-verifier admission calls: `TraceContext` propagated as a trusted parent between admitted management services | [PROPOSED] |
| Durable jobs record the originating `trace_id` (SEAM-16 job record); each resumed attempt, including after a restart, starts a new span linked to it, so retries and background work are traceable through restarts; durable events carry a safe correlation ID and committed references, never live handles | [ARCH] (PDE §5 L121; FPC §8 L160; MKT §6 L222) |

### 3.14 Span model, sampling and causal explanations

[PROPOSED] Span names (`schemas/telemetry/span-names.v1.yaml`) are `<subsystem>.<operation>`:

| Span | Service | Required attributes (typed references; S3-class values only in namespace scope) |
|---|---|---|
| `s3.request` (root) | lb | `op`, scope, bucket ID, `http.status`, `outcome`, bytes in/out, actual transport, route attempt count |
| `lb.authenticate`, `lb.authorize` | lb | auth method, `policy_generation`, decision, deciding guard |
| `lb.route` | lb | candidate count, chosen worker class, `reason`, predicted completion (route explanation: sampled traces only [ARCH] MVP §16 L1099) |
| `rpc.exec` (client and server) | lb, storage | `execution_generation`, `route_attempt` |
| `kernel.admit`, `kernel.quota.reserve`, `kernel.publish`, `kernel.guard` | storage | guard ID, generations, reservation ID, outcome |
| `io.admit` (W1), `io.ingest` (W2), `io.transform` (W3), `io.protect` (W4), `io.validate` (W5), `io.publish` (W6) | lb, storage (per SEAM-05 §3.7 phase owner) | `phase` = SEAM-05 `IoStep` (`W1`..`W7`, `R1`..`R7`; enum requested from SEAM-05, §13), `CommitId`; replicas/fragments on `io.protect`; `io.publish` carries `publication` = `uncommitted\|ambiguous\|confirmed` [ARCH] (PDE §5 L121). W7 Acknowledge is recorded on `rpc.exec`/`s3.request` |
| `io.read.resolve` (R1-R3), `io.read.fetch` (R5-R7) | lb, storage (per SEAM-05 §3.21 phase owner) | `phase` = `IoStep`; resolved generation, pin outcome, sources/fragments read, verification outcome. R4 Schedule is recorded on `lb.route` |
| `md.txn`, `md.scan` | storage (CP-019) | domain, family set, retries, commit outcome |
| `pf.append`, `pf.fsync`, `pf.read` | storage (CP-014) | bytes, representation tag |
| `tr.transfer` | lb, storage | SEAM-09 `ActualPath` (transport, copies, registered bytes, class, purpose, locality) |
| `native.call` | storage, lb | engine, op, status (from correlation map) |
| `ext.hook`, `ext.job` | extension host | hook, package digest, binding generation, mode, outcome, receipt ID |
| `key.lease`, `kms.op` | lb/storage, kms | key purpose, profile, outcome (no key IDs) |
| `mgmt.request`, `mgmt.operation` | agent (+ CP-023) | route, operation ID, revisions, outcome |
| `agent.install`, `agent.upgrade`, `agent.enroll` | agent | artifact digest, generation, outcome |
| `con.channel.request` | agent, console | channel message type |
| `id.evaluate` | verifier | claim coverage, result |
| `dev.session.*` | agent | session, grant, effects |

| Rule | Tag |
|---|---|
| Traces distinguish uncommitted work, ambiguous responses and confirmed publication | [ARCH] (PDE §5 L121) |
| Instrumentation never creates a second authority or alters outcomes; a span failing to export never fails the request | [ARCH] (PDE §5 L121) |
| Production head sampling per namespace policy, default 1,000 ppm, capped at 50 sampled roots/s per service; errors and requests slower than the operation's p99 budget are additionally captured up to 10 traces/s per service | [PROPOSED] |
| Development mode sets `dev_forced` and records all spans, bounded by the session's trace buffer | [ARCH] causal tracing in development (MVP §1 L22); bounds [PROPOSED] |
| Spans: ≤ 64 attributes, values ≤ 256 B, ≤ 128 events; per-service span ring 8 MiB in production, configurable up to 64 MiB in development; ring overwrite is counted (`nvstx_tel_spans_dropped_total`) and reported as a coverage gap | [ARCH] bound trace buffers and expose loss (PDE §5 L125); numbers [PROPOSED] |
| Debug timing is never optimized performance evidence; trace records the instrumentation settings | [ARCH] (PDE §5 L125) |

**Causal explanation** payload for `D/requests/{request_id}/explanation` and `D/jobs/{job_id}/explanation`
(routes [ARCH] PDE §4 L86, owned by SEAM-17; payload `causal-explanation.v1.schema.json` [PROPOSED]):

```rust
pub struct CausalExplanation {
    pub request_id: RequestId, pub trace_id: TraceId,
    pub coverage: TraceCoverage,            // Complete | Partial { missing: Vec<(ServiceInstanceRef, GapReason)> }
    pub steps: Vec<ExplainStep>,            // ordered by causal edges, then monotonic time per service
    pub final_response: Option<FinalResponse>,   // S3 status/code or management result
    pub instrumentation: InstrumentationSettings, // sampling, buffer sizes, dev epoch
}
pub struct ExplainStep {
    pub span: SpanRef, pub kind: StepKind,  // Authn, Scope, Authz, ConfigGeneration, QuotaReservation, Hook,
                                            // Persistence, Receipt, Publication, Outbox, Job, Lease, DeviceCompletion
    pub refs: Vec<TypedRef>,                // generation, digest, receipt, operation, job IDs
    pub outcome: StepOutcome, pub state_snapshot: Option<SnapshotRef>,
}
```

[ARCH] Explanations connect authentication/scope, authorization/configuration generations, quota
reservation, hook order/digests, inputs/results, persistence, receipts, publication, outbox/jobs/leases
and the final S3 response (PDE §5 L121).

### 3.15 Live rack telemetry: roles and data flow

[ARCH] Core produces scoped events/counters; CP-020 assembles topology/baseline state, publisher
discovery and reliable 1 Hz publication with qualified failover, and its rack publisher on each nv-stx-lb
node collects assigned producers in its own rack and publishes 30 Hz UDP traffic directly to console/CLI
clients (MVP §3 L171-L172). The 30 Hz path is producer → rack-local publisher → console with no
cluster-wide fast aggregation hop (MVP §16 L1141). Producers send independent reliable checkpoints to the
baseline service without depending on the fast publisher (MVP §16 L1151). The MVP §3 data-flow diagram has
storage services send rack-local samples to the rack's nv-stx-lb node, that node publish per-rack 30 Hz UDP
traffic to console/CLI, nodes send reliable 1 Hz state and publisher discovery, and nodes export to telemetry
and independent backup destinations (MVP §3 L147-L152). Collection covers every eligible local execution
worker, storage/accelerator adapter and ingress role, including direct client RDMA and background repair that
bypass the load balancer's S3 relay; an LB's own interface counters alone cannot describe its rack (MVP §16
L1141). These are requirement-coverage rows 12-15 (MVP §22 L1636-L1639) and the live-observability row of the
performance plan (MVP §18 L1255).

| Role (CP-020 unless noted) | Runs on | Started when | Duties | Tag |
|---|---|---|---|---|
| Counter owner | Inside nv-stx-lb, nv-stx-storage, CP-015 adapters, extension host (aggregated per binding) | Data service start | Namespace-keyed per-worker/per-core counters; no I/O per update | [ARCH] (MVP §16 L1163, L1137) |
| In-process sampler | Each data-service process | CP-020 configured | Snapshot own counters at 30 Hz on an absolute monotonic schedule; one local message per tick to the node collector | [PROPOSED] (no shared memory, so no `unsafe`) |
| Node collector | One CP-020 collector process per node with producers (`nv-stx-provider@cp-020`, collector role; binds SEAM-12 `tel.collector.local`, 0x00A0) | CP-020 configured | Merge per-node samples, batch per tick (NVTB) to the assigned publisher, send one reliable checkpoint per second (NVTC) to the baseline service, keep the replay window | [ARCH] batch per node, independent checkpoints (MVP §16 L1163); process split [PROPOSED] |
| Rack fast publisher | Companion process on each admitted nv-stx-lb BlueField, isolated resource budget (`bluefield` profile; `generic-host`: an lb node, §3.34) | CP-020 configured and the LB member admitted | Accept only installed-assignment batches, encode each authorized namespace producer-shard view once, fan out NVTF datagrams over WebTransport sessions | [ARCH] (MVP §3 L162, L172; MVP §16 L1141, L1169) |
| Baseline service | A separate `nv-stx-provider@cp-020` process in its baseline role on approved BlueFields assigned the SEAM-11 `TelemetryBaseline` role, active/standby with qualified failover (may be colocated with an LB node under its own budget); never inside nv-stx-agent | CP-020 configured and the node assigned `TelemetryBaseline` | Build the one-second scoped view from checkpoints (received on `cp020.telemetry.checkpoint`), keep the replay ring, serve snapshots/streams to management hosts (on `tel.baseline.view`) | [ARCH] (MVP §16 L1151, L1169); process [PROPOSED], decided with SEAM-11 §3.8 and SEAM-12 0x0004/0x00A1 (OD-TEL-08) |
| Assignment planner | Inside the baseline role | CP-020 configured | Compute shard assignments from approved pool membership and topology; propose descriptors to the management authority | [PROPOSED] (OD-TEL-01) |
| Management host relay | nv-stx-agent on any healthy management endpoint | First subscription | Serve snapshot and SSE, revalidate scope on every connection, issue fast-session tickets | [ARCH] any healthy endpoint, no sticky sessions (MVP §16 L1175) |

```mermaid
flowchart LR
  subgraph RackA["rack A (site S)"]
    LA[nv-stx-lb A1 counters] --> SA((sampler))
    ST[nv-stx-storage A2 + CP-015] --> SB((sampler))
    SA --> CA[collector A1]
    SB --> CB[collector A2]
    CA -- NVTB fast, 30 Hz --> PA1[CP-020 publisher on A1]
    CB -- NVTB fast, 30 Hz --> PA1
    PA2[CP-020 publisher on A3, preselected successor]
  end
  CA -- NVTC reliable 1 Hz --> BS[CP-020 baseline service, active]
  CB -- NVTC reliable 1 Hz --> BS
  BS -. standby .- BS2[baseline standby]
  BS -- scoped view, assignment, topology --> MH[nv-stx-agent management hosts]
  MH -- snapshot + SSE 1 Hz --> UI[console / nv-stxctl]
  PA1 -- WebTransport datagrams NVTF, 30 Hz --> UI
  PL[planner] -- proposed descriptor --> MA[management authority CP-023 / MD]
  MA -- committed descriptor --> PA1 & PA2 & CA & CB & MH
```

[ARCH] All pool members remain active S3 servers; telemetry assignments do not bind S3 requests,
multipart operations or object ownership to a load balancer (MVP §16 L1143; MVP §12 L824). [ARCH] The
fast publisher runs as a resource-bounded companion to the TLS/S3 role, never inside request callbacks
(MVP §16 L1141). [PROPOSED] It is a separate supervised CP-020 process (SEAM-01 §3.6 `link-mode =
process`), so an encoding stall cannot block TLS/S3 work.

### 3.16 Traffic accounting model

[ARCH] (MVP §16 L1109-L1137) Exactly one primary traffic class per actual transfer leg; purpose is a
separate bounded dimension; class and purpose rollups are alternative views and never summed; direction is
explicit; node-local memory/IPC is a separate local-execution measure excluded from within-rack totals;
three byte bases are kept separate; one canonical accounting point per transfer.

```rust
// crates/nv-stx-telemetry/src/traffic.rs   (codes are wire values; append-only)
#[repr(u8)] #[non_exhaustive]
pub enum TrafficClass {            // MVP §16 L1121, fixed set
    UploadRelay = 1, GetResultRelay = 2, EncodedChunkFetch = 3, ReplicaWrite = 4,
    EcFragment = 5,               // EC fragment writes and reconstruction
    MetadataControl = 6, ExternalBackupExport = 7, ClientIngressEgress = 8,
}
#[repr(u8)] #[non_exhaustive]
pub enum TransferPurpose { Unspecified = 0, Foreground = 1, Repair = 2, Rebalance = 3, Backup = 4, Export = 5 }
#[repr(u8)]
pub enum ByteBasis { Logical = 1, Payload = 2, Link = 3 }  // object, encoded/application-transfer, hardware link
pub enum Endpoint {
    Rack { site: SiteName, rack: RackId, topology_generation: TopologyGeneration },
    Node { node: NodeId, rack: RackId, topology_generation: TopologyGeneration }, // drill-down only
    External,                     // client, backup destination, HAProxy peer outside inventory
    UnknownTopology,              // not identified by trusted inventory (MVP §16 L1119)
    NodeLocal,                    // local execution measure, never network (MVP §16 L1121)
}
```

`CounterKey` (8 bytes, big-endian; shared by NVTB, NVTC and NVTF) [PROPOSED]:

| Offset | Size | Field | Values |
|---|---|---|---|
| 0 | 2 | `src_ix` | Index in the frame's topology dictionary; `0xFFFF` External, `0xFFFE` UnknownTopology, `0xFFFD` NodeLocal |
| 2 | 2 | `dst_ix` | As `src_ix` |
| 4 | 1 | `class` | `TrafficClass` |
| 5 | 1 | `purpose` | `TransferPurpose` |
| 6 | 1 | `transport` | SEAM-09 `TransportKind` code (`0x01` LocalIpc ... `0x07` InProcess) |
| 7 | 1 | `basis_level` | high nibble `ByteBasis`; low nibble level: `0` rack edge, `1` node edge (drill-down), `2` named measure (bytes 0-3 are then a `measure_ix: u32` from the schema dictionary, e.g. relay pressure, local-link health, transform pressure) |

| Counting rule | Tag |
|---|---|
| The accounting point is the sender for a push, or the designated completing receiver for an RDMA pull when the passive source cannot report; bytes are attributed to the actual data source/destination, not the machine that issued the RDMA command | [ARCH] (MVP §16 L1129) |
| Receiver/sender reconciliation counters are separate series (`nvstx_rack_reconcile_*`) and never added to the canonical counters | [ARCH] (MVP §16 L1129) |
| A chunk fetch followed by a result relay is two legs in two classes; replica/EC fan-out counts every destination transfer | [ARCH] (MVP §16 L1131) |
| Completed retried attempts count again; failed/partial bytes only when measurable, otherwise a gap left to the hardware view | [ARCH] (MVP §16 L1131) |
| Wire retransmissions and protocol/encryption overhead are never derived from payload counters; link bytes are never summed with payload bytes | [ARCH] (MVP §16 L1131) |
| A completed-transfer counter is incremented at completion; bytes of a large completion are never spread over earlier frames; sub-transfer progress is a separate `basis_level=2` measure, emitted only when the transport reports bounded partial progress or a qualified hardware counter exists, otherwise absent (never estimated) | [ARCH] (MVP §16 L1165) |
| HTTPS and direct cuObject results are separate `transport` values, so a control-rack label cannot hide a different payload path | [ARCH] (MVP §16 L1103) |
| Local IPC bytes use `src_ix = dst_ix = 0xFFFD` and are reported separately from network/RDMA traffic | [ARCH] (MVP §12 L938; MVP §16 L1121) |
| Missing hardware visibility is `unavailable`/`unattributed`, never an estimate or zero; application payload rates never prove link utilization or switch path | [ARCH] (MVP §16 L1127) |
| NIC/port and supported RDMA/DOCA counters come only from the qualified hardware interface; switch/uplink counters only from an explicitly configured supported integration; GPU/switch metrics never assume a 30 Hz source (`bluefield` profile; `generic-host`: the host NIC or `unavailable`, §3.34) | [ARCH] (MVP §16 L1127; MVP §19 L1400) |
| A rack-pair matrix describes endpoint traffic; physical link utilization is a separate mapped-link view; redundant paths are never inferred from rack names | [ARCH] (MVP §16 L1135) |
| Cardinality per view: at most `R * R` directed rack pairs per fixed dimension set (diagonal included); sparse active edges plus explicit idle/stale/removal changes on the reliable channel | [ARCH] (MVP §16 L1137) |
| The transport actually used is proven by NIC/library counters and transfer traces, never by a successful API call (a successful NIXL request does not prove RDMA); counters carry the actual `transport`, not the requested one | [ARCH] (MVP §2 L74; MVP §18 L1308; MKT §12 L614) |
| Completion counters and `get.completed` events report observed transfer outcomes, not proof that a client application consumed the data | [ARCH] (MVP §9 L607; MKT §6 L207) |

### 3.17 Producer counters and sampling

[ARCH] BlueField services keep namespace-keyed bounded per-worker/per-core transfer counters and
collectors snapshot them at 30 Hz with monotonic scheduling; batch per node; never poll TiKV, run
Prometheus scrapes or send a message per I/O for the fast view (MVP §16 L1163).

```rust
// crates/nv-stx-telemetry/src/live/counters.rs (pure types; atomics only, no unsafe)
pub struct CounterShard {                 // one per worker thread / core; single writer
    slots: Box<[CounterSlot]>,            // fixed capacity, allocated at start (default 4,096)
    len: AtomicU32,                       // published with Release after a slot is initialised
}
pub struct CounterSlot { pub ns: NamespaceSlot, pub key: CounterKey, pub value: AtomicU64 }
pub struct NamespaceSlot(u32);            // process-local interning of admitted NamespaceScope
// Hot path: shard.add(ns, key, bytes) → value.fetch_add(bytes, Relaxed). No allocation, lock or I/O.
// Overflow (slot table full): add to a per-shard overflow slot keyed (ns, class) and count it.
```

| Rule | Tag |
|---|---|
| Tick schedule: `t_n = t_0 + n × 33,333,333 ns` on `CLOCK_MONOTONIC` (absolute deadlines, never accumulated sleeps); when the clock is qualified, `t_0` is phase-aligned to a wall-clock second | [ARCH] 1000/30 ms period, monotonic scheduling (MVP §16 L1161, L1163); mechanism [PROPOSED] |
| Sampler reads every shard with `Relaxed` loads and sums per `(ns, key)`; jitter `actual - scheduled` is recorded (`nvstx_rack_sample_jitter_seconds`) | [ARCH] measure source jitter separately (MVP §16 L1167) |
| A missed tick is not back-filled; the next sample's interval covers the gap and carries the gap count | [ARCH] missing samples are not idle (MVP §16 L1161) |
| A sampled, unchanged counter is reported as freshly sampled idle (sparse-complete coverage) | [ARCH] (MVP §16 L1161) |
| Repeating 1 Hz values or interpolating to 30 Hz never counts as sampling; a source that cannot be read at 30 Hz is flagged slower (`hardware_fields_slower`) with its real cadence | [ARCH] (MVP §16 L1161, L1165; NVI §2 NVI-06 L55) |
| Dormant namespaces get no timer, daemon or stream; only namespaces with counter slots appear | [ARCH] (MVP §16 L1171) |
| Sampler → collector on the same node: `AF_UNIX` seqpacket socket (SEAM-12 listener `tel.collector.local`, 0x00A0, §3.22), one message per process per tick (≤ 64 KiB, split if larger) | [PROPOSED] |

### 3.18 Producer identity, epochs, sequences and time

```rust
// SEAM-02 TypedIds (§3.2 there): 16 CSPRNG bytes, canonical text `<prefix>_` + 26 base32 characters
pub use nv_stx_types::{ProducerId,      // kind 0x00A0 `tp`
                       PublisherId,     // kind 0x00A1 `pb`
                       ShardId,         // kind 0x00A2 `hd`; kept across takeover (OD-TEL-20)
                       TelemetrySessionTicketId}; // kind 0x00A4 `ts`
#[repr(u8)] pub enum ProducerKind { LbRelay = 1, StorageWorker = 2, NvidiaAdapter = 3, NicPort = 4,
                                    IngressRole = 5, ExtensionHost = 6, VendorSource = 7 }
pub struct ProducerEpoch { pub boot_seq: u32, pub boot_nonce: u32 }
pub use nv_stx_types::AssignmentGeneration;  // SEAM-02 §3.8 generation (requested, §13): infrastructure
                                   // telemetry assignment, monotonic; rendered unchanged in every namespace descriptor
pub struct BaselineEpoch(u64);     // TEL-local incarnation tag, not a SEAM-02 generation: random 64-bit per
                                   // baseline-service incarnation, never reused, compared only for equality
pub struct WallTime { pub unix_ns: i64, pub clock: ClockQualityStamp }
pub struct ClockQualityStamp { pub state: ClockState, pub uncertainty_ns: Option<u64>, pub policy_generation: u64 }
#[repr(u8)]
pub enum ClockState { Unqualified = 1, Qualifying = 2, Qualified = 3, Degraded = 4, Blocked = 5 }
                                   // SEAM-06 §3.15.3 states; 0 is invalid on the wire
```

| Rule | Tag |
|---|---|
| `ProducerId`, `PublisherId` and `ShardId` are never derived from names, inventory or counters (SEAM-02 §3.2). The management authority (§3.19) mints them through the kernel (SEAM-02 `mint-ids`) when it writes the inventory or assignment records: a `ProducerId` when it first records the producer `(node_id, ProducerKind, index)` from TOP inventory, a `PublisherId` when it first admits an LB member as a publisher, a `ShardId` when a committed plan creates a shard. The mapping is stored in the assignment records (SEAM-03 `0x11`), so the descriptor lists expected producers before they report, collectors learn their producers' IDs from the installed assignment, and a shard keeps its ID across takeover | [PROPOSED] |
| `ProducerKind` discriminants are its stable codes: append-only, never renumbered or reused, and 0 is invalid. A crate with no `nv-stx-telemetry` edge carries the code as a plain integer: SEAM-03 §3.16 `AppendMeterCheckpoint.producer_kind: u8` (so `nv-stx-metadata` keeps only `nv-stx-types` and `nv-stx-errors`, SEAM-03 §3.2). On a protobuf wire the code is a `uint32`, because protobuf has no 8-bit scalar (SEAM-03 `md-lb-adapter.v1.proto`; SEAM-25 `CounterCheckpoint.producer_kind`). That encoding says nothing about crate edges: `nv-stx-billing` has the L1 edge to `nv-stx-telemetry` and re-exports `ProducerKind` (SEAM-01 §3.3; SEAM-25 §3.2, §3.9). `ProducerId` crosses as the `nv-stx-types` `TypedId` | [PROPOSED] |
| `boot_seq` is a per-producer-process counter persisted on the node and incremented at each start of that process; `boot_nonce` is random; equal `boot_seq` with a different nonce means lost state and is treated as a reset with `reset_seen`. Owner: each producer process keeps its own counter at the SEAM-19 §3.9 path `/var/lib/nv-stx/producers/<account>/boot-seq` (text `u32`). Before its first sample or checkpoint it reads the value, increments it, writes a temporary file, `fdatasync`s it, renames it over `boot-seq` and `fsync`s the directory. (0.15 revision 3) nv-stx-storage's S1 spool may write the file once more in the same run: it writes the boot it chose back before that boot's first segment (§3.8 "Boot"), so a value above the one the process read is that write-back, never corruption. A missing or unreadable counter restarts at 1 with `reset_seen`, and so does a `u32` wrap; a leftover temporary file is ignored. All producers hosted by one process (for example `StorageWorker`, `ExtensionHost` and CP-015 adapters in nv-stx-storage) share that process's value; their `ProducerId`s keep them apart. The counter is never authority, and losing it only produces the recorded reset gap (CT-TEL-57) | [PROPOSED] (OD-TEL-11) |
| Published cumulative counters carry producer ID, boot epoch, sequence and interval bounds | [ARCH] (MVP §16 L1133) |
| A producer's epoch and sequence continue across a publisher handoff; a publisher restart has its own epoch and cannot reset producer counters | [ARCH] (MVP §16 L1147) |
| Baseline epoch, each fast publisher's identity/epoch, assignment generation and producer boot epoch are tracked separately | [ARCH] (MVP §16 L1175) |
| Rates use counter deltas over monotonic elapsed time; wall-clock and clock quality are retained for cross-node alignment and published with any cross-machine age | [ARCH] (MVP §16 L1133, L1167) |
| Cross-machine age is reported `unknown` unless the state is `Qualified`; it is never computed from the raw wall difference | [PROPOSED] (fsp01 boots more than a year behind, brief §6; states from SEAM-06 §3.15.3) |
| `ClockState` is the SEAM-06 §3.15.3 state of the node's LK time evaluator, copied, never derived locally; a process that has no LK time status reports `Unqualified`; the discriminants above are the byte encoding in `clock_state` (§3.20) | [PROPOSED] |
| `ClockQualitySource` observations (for example Firefly) feed the LK time policy only; TEL records the resulting state and never treats it as authority | [ARCH] (MVP §16 L1107; ADMIN §9.7 L364) |

### 3.19 Assignment descriptor and shard planning

[ARCH] The existing namespace management authority publishes a reliable versioned descriptor containing
namespace scope, site/rack IDs and topology generation, shard IDs, expected producer membership, current
publisher identity/endpoint, assignment generation, permitted successor endpoints and schema revision;
changes occur on membership, failure, drain or topology events, not per sample; no per-frame TiKV
operation or new consensus service (MVP §16 L1145). One logical producer shard per active rack-local LB,
disjoint producers, whole producer streams assigned by a stable capacity-aware mapping from approved pool
membership; every expected producer has exactly one active assignment; an empty shard reports explicit
empty coverage (MVP §16 L1143).

**Planner** [PROPOSED]: for each rack with at least one active qualified LB member, weighted rendezvous
hashing over that rack's members:

```
score(p, m) = -w_m / ln(U(h(p, m)))      h = SHA-256("nvstx-hrw-v1" ‖ producer_id ‖ member node_id),
                                         U = first 8 bytes / 2^64 mapped to (0,1); w_m = declared telemetry capacity
owner(p)     = argmax_m score(p, m)       shard(m) = { p : owner(p) = m }   (one shard per active member)
successor(S) = argmax_{m' ≠ owner(S)} score(shard_id(S), m')   (same rack; preselected per shard)
```

Adding or removing a member moves only the producers that rank it highest (stable); weights make it
capacity-aware [PROPOSED]. [ARCH] In production another qualified member in the same rack is preselected for
takeover of each shard, and a member takes over local producer shards on another member's failure (MVP §16
L1143, L1147; MVP §3 L172). [PROPOSED] Takeover moves the whole shard, keeping its `ShardId`, to its
designated successor under a new generation, so the successor may host two shards until the next planned
rebalance; rebalancing to the rendezvous distribution is an ordinary membership-change descriptor, never a
per-sample action. This reads "one logical producer shard per active rack-local load balancer" (MVP §16 L1143)
as the steady-state plan and "takes over local producer shards" (MVP §3 L172) as the transient state. The successor's capacity for the extra shard is part of the rack pool's surviving-capacity
budget [ARCH] (MVP §12 L824; MVP §16 L1173). A rack with no active member leaves its producers `unassigned`
and listed as missing [PROPOSED]; producers are never assigned to another rack's publisher [ARCH] (MVP §16
L1141). The single-DPU development profile declares one publisher and no successor [ARCH] (MVP §16 L1143;
MVP §3 L232); there, local collection may use scoped IPC and must not duplicate storage and ingress
observations, so the LB relay counter and the storage worker counter of one transfer leg keep a single
canonical accounting point (§3.16) [ARCH] (MVP §16 L1143). Rack measurements are not sent to every load
balancer by default [ARCH] (MVP §16 L1143).

`racks-assignment.v1` (JSON on the reliable channel; protobuf internally) [PROPOSED fields; [ARCH]
content L1145]:

| Field | Type | Notes |
|---|---|---|
| `schema_revision` | u16 | `1` |
| `scope` | `{tenant_id, namespace_id}` | |
| `assignment_generation` | decimal string | The infrastructure assignment generation of the rendered records (OD-TEL-20); monotonic in every namespace view |
| `topology_generation` | decimal string | TOP generation the plan used |
| `profile` | `production\|single-node-development` | Development has no successor |
| `issued_at`, `valid_until` | RFC 3339 | Discovery validity; default `issued_at + 90 s`, refreshed every 30 s while healthy |
| `racks[]` | `{site, rack_id, rack_ix, shards[], missing_expected[]}` | `rack_ix` indexes the topology dictionary |
| `shards[].shard_id` | `hd_` + 26 base32 characters | Canonical SEAM-02 text form of the 16-byte `ShardId` (kind 0x00A2, §3.18) |
| `shards[].installed_generation` | decimal string | Generation at which this shard's current owner was installed; datagrams must carry it |
| `shards[].state` | `active\|draining\|empty\|unassigned` | |
| `shards[].publisher` | `{publisher_id, node_id, endpoint:{url, cert_names[], alpn:"h3"}, session_issuer}` | Individually discoverable endpoint [ARCH] (MVP §16 L1193) |
| `shards[].expected_producers[]` | `ProducerId` texts (`tp_…`) | Disjoint across shards |
| `shards[].successors[]` | publisher endpoint refs, same rack | Permitted successors [ARCH] (MVP §16 L1145) |
| `shards[].warm_mirror` | optional endpoint, `duplicate:true` | Never added to totals [ARCH] (MVP §16 L1143) |

[PROPOSED] (OD-TEL-01, OD-TEL-20) The planner proposes; the management authority (nv-stx-agent management
host with CP-023 over CP-019 in product scope) validates against current TOP membership and commits one record
per `(site/rack, shard)` in SEAM-03's existing infrastructure family `0x11 TelemetryAssignment` (SEAM-03
§3.4.5); publishers, collectors and management hosts receive each change over their reliable control
connections. A namespace descriptor (`racks-assignment.v1`) is a scoped rendering of those records restricted
to the racks and producers in that namespace's authorized view; its `assignment_generation` is the
infrastructure assignment generation, so it is monotonic for every namespace. [ARCH] Desired telemetry
assignments remain in the existing management authority (MVP §12 L824). [ARCH] Discovery alone grants no
access (MVP §16 L1145). [ARCH] The console subscribes directly to every active advertised publisher needed for
its authorized view, including several members within one rack, and combines their disjoint contributions
(MVP §16 L1145).

### 3.20 Internal frames: NVTB fast batches and NVTC reliable checkpoints

All binary frames are big-endian, carry a magic and version, and are defined once in
`schemas/telemetry/telemetry-frames.v1.layout.md` with golden fixtures [PROPOSED]. Common blocks:

**ProducerBlock** (64-byte header followed by `entry_count` entries):

| Off | Size | Field | Notes |
|---|---|---|---|
| 0 | 16 | `producer_id` | |
| 16 | 4 | `boot_seq` | |
| 20 | 4 | `boot_nonce` | |
| 24 | 8 | `sample_seq` | Fast: per-tick; checkpoint: per-second `checkpoint_seq` |
| 32 | 8 | `interval_start_wall_ns` | i64; `i64::MIN` unknown |
| 40 | 8 | `interval_end_wall_ns` | |
| 48 | 4 | `interval_len_us` | Producer monotonic length |
| 52 | 4 | `clock_uncert_us` | `0xFFFFFFFF` unqualified |
| 56 | 1 | `coverage` | 0 complete, 1 partial, 2 empty, 3 sparse-complete (unlisted keys sampled and unchanged) |
| 57 | 1 | `clock_state` | `ClockState` discriminant (§3.18; 0 invalid) |
| 58 | 2 | `entry_count` | |
| 60 | 1 | `flags` | bit0 ambiguous attribution (topology moved within interval), bit1 mirror duplicate, bit2 reset seen, bit3 slower-than-30 Hz fields present, bit4 missed ticks before this sample |
| 61 | 1 | `missed_ticks` | Saturating count since the previous sample |
| 62 | 2 | reserved | 0 |

**Entry** (32 bytes): `key: CounterKey (8)`, `kind: u8` (0 counter start/end pair, 1 counter end + delta, 2
gauge, 3 sub-transfer progress, 4 histogram bucket), `unit: u8` (0 bytes, 1 count, 2 ns, 3 ppm), `aux:
u16` (histogram bucket index or gauge scale), `reserved: u32`, `v1: u64` (end value / gauge value /
cumulative bucket count), `v2: u64` (start value / delta / 0).

**NVTB** fast batch, collector → publisher (QUIC datagrams over service-identity mTLS between BlueFields on
SEAM-12 listener `lb.telemetry.ingest`; `AF_UNIX` seqpacket `lb.telemetry.local` on the same card)
[PROPOSED transport, OD-TEL-07, aligned with SEAM-12 OD-NET-07]:

| Off | Size | Field |
|---|---|---|
| 0 | 4 | magic `NVTB` |
| 4 | 1 | version `1` |
| 5 | 1 | flags (bit0 mirror copy, bit1 last subset of tick) |
| 6 | 2 | header_len (`88`) |
| 8 | 16 | collector producer ID |
| 24 | 4 | collector boot_seq |
| 28 | 4 | collector boot_nonce |
| 32 | 8 | batch_seq |
| 40 | 16 | shard_id (SEAM-02 kind 0x00A2 bytes, OD-TEL-20) |
| 56 | 8 | installed assignment generation |
| 64 | 8 | infrastructure topology revision |
| 72 | 8 | tick_wall_ns |
| 80 | 2 | subset_index |
| 82 | 2 | subset_count |
| 84 | 2 | section_count |
| 86 | 2 | reserved |

Followed by `section_count` sections: `tenant_id[16]`, `namespace_id[16]` (both zero = system scope),
`block_count: u16`, `reserved[6]`, then producer blocks. A publisher accepts a batch only if the
collector's producers belong to the installed shard and `installed generation` matches; otherwise it
drops and counts it (`nvstx_rack_batches_rejected_total{reason}`) [ARCH] (MVP §16 L1147). [ARCH] A
producer sends each fast batch once to its assigned publisher; warm-mirror copies count in the budget and
carry the mirror flag (MVP §16 L1143). [ARCH] Internal fast batches are namespace-authenticated (MVP §16
L1193). [PROPOSED] The mTLS peer identity (or `SO_PEERCRED` on `lb.telemetry.local`) authenticates the
collector's admitted service identity (SEAM-13); a section is accepted only if that identity's admission
result covers the section's namespace on that node and every producer in the section is in that namespace's
installed descriptor for this shard. Any other section is dropped and counted (`reason = scope`), never
relabelled into another namespace or into system scope (CT-TEL-54).

**NVTC** reliable checkpoint, collector → baseline service (length-prefixed records over TCP with TLS 1.3
mTLS, ALPN `nvtel-ckpt/1`, on SEAM-12 listener `cp020.telemetry.checkpoint` (0x0004; named `agent.telemetry.checkpoint` before 31 Oct 2026); sections are namespace-
authenticated as for NVTB) [PROPOSED, aligned with SEAM-12 OD-NET-07 and OD-NET-08]: header as NVTB but magic `NVTC`, `checkpoint_seq` instead of `batch_seq`,
no shard fields, plus `interval_start_wall_ns`, `interval_end_wall_ns`, `interval_len_us`,
`clock_uncert_us`; sections carry **complete** cumulative counters (coverage never sparse), gauges and
histogram buckets for the one-second interval. The baseline service replies `NVTA {collector_id,
boot_seq, boot_nonce, acked_checkpoint_seq}`.

| Rule | Tag |
|---|---|
| Producers send an independent reliable one-second checkpoint with actual interval bounds, epoch and sequence and keep a bounded acknowledged/replay window | [ARCH] (MVP §16 L1163) |
| Replay window: last 60 unacknowledged checkpoints; beyond it the baseline records an explicit producer gap | [PROPOSED] |
| Checkpoints never route through a fast publisher; the baseline's failover placement avoids sole dependency on any one fast publisher | [ARCH] (MVP §16 L1151) |
| An unavailable producer makes its baseline contribution incomplete (listed in `coverage.missing`); reliable transport never invents its measurements | [ARCH] (MVP §16 L1163) |
| Topology/assignment updates are reliable versioned deltas; a full inventory is never resent per fast frame | [ARCH] (MVP §16 L1169) |

### 3.21 Reliable 1 Hz channel: baseline, snapshot, SSE, cursors

[ARCH] Provisional read-only endpoints `GET /v1/namespaces/{id}/observability/racks/snapshot` and
`GET /v1/namespaces/{id}/observability/racks/stream` (Server-Sent Events over authenticated HTTPS); SSE
supplies event IDs and reconnect; nv-stx defines scope, retained replay and reset behaviour; no
credentials in URLs (MVP §16 L1157); `S/observability/racks` for permitted physical inventory/health
(ADMIN §9.3 L304).

**Baseline service** [ARCH content MVP §16 L1151-L1163; [PROPOSED] mechanism]: holds the active lease
(MD record, renewed every 5 s, expiry 15 s; no new consensus service), consumes NVTC from every collector,
and for each subscribed namespace view closes one-second interval `k` at `interval_end + 400 ms`
(collection deadline, no cluster-wide barrier). Late producers are listed `missing` for that update and
repair cumulative state in a later one; old counters are never relabelled current [ARCH] (MVP §16 L1163,
L1179). Replay ring per subscribed scope: capped at 60 s **and** 4 MiB by default, advertising the actual
retained interval [ARCH] cap by bytes and 60 s (MVP §16 L1169); 4 MiB [PROPOSED].

**Snapshot** `racks-snapshot.v1` [PROPOSED shape]:

```json
{"schema":"nvstx.racks.snapshot.v1","scope":{"tenant_id":"tn_...","namespace_id":"ns_..."},
 "baseline_epoch":"9f2c...","cursor":"c1.AAAA...","generated_at":"2026-10-31T03:12:46Z",
 "clock":{"state":"qualified","uncertainty_ms":2},
 "retained":{"seconds":60,"from_seq":"1201","to_seq":"1260"},
 "topology":{"revision":"14","generation":"7","sites":[...],
   "racks":[{"ix":0,"rack_id":"rk_...","site":"lab","display":"rack-01"}],
   "nodes":[{"ix":0,"node_id":"nd_...","rack_ix":0,"roles":["lb","storage"],"state":"ready"}]},
 "dictionary":{"revision":"3","measures":[{"ix":1,"name":"relay_pressure","unit":"ppm"}]},
 "assignment":{ "...": "racks-assignment.v1" },
 "view":{"seq":"1260","interval":{"start":"...","end":"...","len_ms":1000},
   "coverage":{"expected":12,"reporting":11,"missing":["<producer_id>"]},
   "edges":[{"src":0,"dst":1,"class":"encoded_chunk_fetch","purpose":"foreground","transport":"rdma_nixl",
             "basis":"payload","bytes_per_s":"1234567","cumulative":"98765432","measured":true,
             "completeness":"complete"}],
   "local_execution":[{"rack":0,"bytes_per_s":"..."}],
   "hardware":[{"link":"...","basis":"link","state":"unavailable","reason":"no_supported_integration"}]},
 "placement":{"revision":"88","as_of":"...","state":"reconciling","racks":[...]},
 "publishers":[{"publisher_id":"...","state":"active","coverage":"...","age_ms":40}]}
```

[ARCH] The snapshot captures the baseline publisher's scoped view, assignment descriptor and reliable
cursor at one logical boundary; components keep their own as-of times; it is not an atomic
storage-cluster snapshot (MVP §16 L1175).

**SSE stream** `racks-stream.v1` [PROPOSED event types; [ARCH] obligations as cited]:

| `event:` | `data:` JSON | When | Basis |
|---|---|---|---|
| `hello` | `{schema, baseline_epoch, scope, retained, period_ms:1000}` | First event of every connection | [PROPOSED] |
| `baseline` | Complete one-second view (same shape as `view`) | Every second in healthy operation | [ARCH] complete update every second (MVP §16 L1159) |
| `baseline-delta` | `{base_seq, seq, changes[]}` reconstructing the complete view | Instead of `baseline` when the complete view exceeds 256 KiB; a complete `baseline` at least every 10 s | [ARCH] versioned snapshot/delta allowed (MVP §16 L1159); thresholds [PROPOSED] |
| `assignment` | Full `racks-assignment.v1` | On change | [ARCH] (MVP §16 L1155) |
| `topology` | Dictionary/topology revision delta | On change, promptly | [ARCH] prompt topology/reset/critical health (MVP §16 L1159) |
| `placement` | Placement view (§3.26) | On revision | [ARCH] (MVP §16 L1123) |
| `health` | Critical health change | Promptly | [ARCH] (MVP §16 L1159) |
| `publisher` | Per-publisher status (§3.27) | Every second | [ARCH] (MVP §16 L1105) |
| `edge-removed` | `{key, reason: idle\|stale\|removed}` | When an edge leaves the active set | [ARCH] explicit removal changes (MVP §16 L1137) |
| `gap` | `{from_seq, to_seq, reason}` | Missing updates that cannot be replayed | [ARCH] (MVP §16 L1177) |
| `reset` | `{reason, new_baseline_epoch, snapshot_required:true}` | Expired/mismatched/unavailable cursor, baseline replaced | [ARCH] (MVP §16 L1175) |
| comment `: ka` | - | Every 15 s without events | [PROPOSED] |

**Cursor** (SSE `id:`): `c1.` + base64url(`baseline_epoch: u64 ‖ seq: u64 ‖ scope_tag: 8 bytes`),
`scope_tag` = first 8 bytes of HMAC-SHA-256(baseline key, tenant ‖ namespace ‖ epoch) [PROPOSED]. It
detects mismatch only; scope is revalidated from the caller's credential on every connection and a cursor
is never authorization [ARCH] (MVP §16 L1175).

| Rule | Tag |
|---|---|
| Within one baseline epoch, replay is ordered and at least once; clients deduplicate by `seq` before applying versioned updates | [ARCH] (MVP §16 L1175) |
| An expired, mismatched or unavailable cursor produces `reset` (or `gap`) and requires a new snapshot before further deltas | [ARCH] (MVP §16 L1175) |
| A resumed stream may arrive through any healthy management endpoint without sticky sessions; a predecessor's in-memory ring is never claimed to survive | [ARCH] (MVP §16 L1175) |
| Each reliable update is flushed promptly; HTTP/proxy buffering, timeouts and reconnect are qualified (`Cache-Control: no-store`, `X-Accel-Buffering: no` equivalents, no compression buffering) | [ARCH] flush and qualify (MVP §16 L1177); headers [PROPOSED] |
| A reliable update is never silently discarded while claiming uninterrupted delivery; slow consumers get bounded replay or `gap`/`reset` | [ARCH] (MVP §16 L1159, L1177) |
| Historical replay is a catch-up phase and is never animated as live samples; baseline history is never silently coalesced away | [ARCH] (MVP §16 L1177) |
| "Reliable" is ordered retransmitted delivery over a healthy connection plus replay/snapshot recovery, not a one-second deadline through a partition | [ARCH] (MVP §16 L1159) |
| Reconnect backoff: exponential with full jitter, 0.5 s to 30 s | [ARCH] bounded backoff (MVP §16 L1173); numbers [PROPOSED] |
| Durable audit/export keep their own persistence rules; this stream is not their archive | [ARCH] (MVP §16 L1159) |
| The 1 Hz replay/reset schema, the 30 Hz schema, session authorization/expiry/revocation, producer assignments and coverage are documented; telemetry configuration stays on the reliable management API and display controls are client-side | [ARCH] (ADMIN §9.3 L304) |
| Telemetry discovery (snapshot, SSE, assignment, session tickets) uses only public documented API actions, with no private console or undocumented shell dependency | [ARCH] (MVP §18 L1346; ADMIN §8 L254) |
| Provider family `nv-stx.telemetry.v1` (SEAM-16 §3.19 registry). Method 1 is `checkpoint`: the body is one NVTC frame in the §3.20 layout and goes to baseline intake; NVTB, NVTF or undecodable bytes get a registered invalid-request code and change no state. The nvpv/1 `checkpoint` method is the host-local intake from the supervising host. Collectors' network intake stays the `cp020.telemetry.checkpoint` listener (0x0004, mTLS `nvtel-ckpt/1`; §3.20 and the §3.22 listener table), a later slice. Both feed the one baseline intake and its checkpoint-only rule (INV-TEL-23). Method 2 is `resume`: the body is strict JSON `{tenant, namespace, cursor\|null}`; the scope is supplied by the host from the caller's authorization and never by the cursor (INV-TEL-27); the reply is `{"outcome":"resumed", from_seq, to_seq, entries, next_cursor}` or `{"outcome":"reset", "reason":"expired"\|"snapshot_required"}`, and a reset is a typed outcome, not a TEL error. Every other method gets `ERR_FEATURE_PLANNED`. The cursor is `c1.` + base64url(epoch u64 BE ‖ seq u64 BE ‖ the first 8 bytes of HMAC-SHA-256(baseline key, tenant ‖ namespace ‖ epoch)); the key lives in process memory only, so a restart resets every cursor. Code: WP-D3-21 slice 1 | [PROPOSED] (1.0, lane nv-stx3) |

### 3.22 Best-effort 30 Hz channel: endpoints, tickets, sessions and NVTF datagrams

[ARCH] Each rack-local LB's browser-facing 30 Hz stream uses WebTransport over HTTP/3 with QUIC DATAGRAM,
concurrently with the reliable HTTPS/SSE channel; the console opens multiple authorized sessions to the
advertised publisher endpoints and merges locally; the baseline service never relays fast payloads (MVP
§16 L1187). No unauthenticated raw-UDP feed: WebTransport with verified unreliable-datagram support,
authenticated namespace authorization, origin validation, bounded sessions and prompt revocation (MVP §16
L1189). The TCP-mode HAProxy cannot carry these flows; prefer direct, individually discoverable endpoints
on the rack-local LB BlueFields with matching certificates; any UDP/QUIC-aware frontend must keep
connection-ID continuity to the assigned publisher, which is not an S3 sticky session (MVP §16 L1193).
QUIC DATAGRAM supplies unreliable, encrypted, congestion-controlled datagrams and WebTransport supplies both
reliable and unreliable transport (CHECK §External Anchor Table L224; MVP §16 L1187).

**Listeners.** Names, ports, planes, interface binding and firewall rules belong to the SEAM-12 listener
registry; this table states only what TEL carries on each [PROPOSED use; registry rows are SEAM-12's]:

| SEAM-12 listener | Service | Protocol | Clients | TEL payload |
|---|---|---|---|---|
| `lb.telemetry.wt` (0x0013) | CP-020 publisher on nv-stx-lb | UDP, QUIC + HTTP/3 + WebTransport, `h3` | Browser console, `nv-stxctl` | Session hello/refresh on a bidirectional stream; NVTF datagrams |
| `lb.telemetry.ingest` (0x0014) | CP-020 publisher on nv-stx-lb | UDP, QUIC datagrams, mTLS, `nvtel/1` | Collectors on other nodes of the same rack | NVTB |
| `lb.telemetry.local` (0x0015) | CP-020 publisher on nv-stx-lb | `AF_UNIX` seqpacket | Collectors on the same card | NVTB |
| `cp020.telemetry.checkpoint` (0x0004; named `agent.telemetry.checkpoint` before 31 Oct 2026) | `nv-stx-provider@cp-020` in its baseline role on `TelemetryBaseline` nodes, never nv-stx-agent | TCP, TLS 1.3 mTLS, `nvtel-ckpt/1` | Collectors | NVTC, NVTA |
| `agent.mgmt.cluster` (0x0007) | nv-stx-agent management host, cluster authority (SEAM-17 §3.1) | HTTPS (existing management API) | Console, `nv-stxctl` | `GET N/observability/racks/snapshot`, `/stream`, `S/observability/racks` and `POST N/observability/racks/sessions` (SEAM-17 §3.1: the accepting listener fixes the authority; these are cluster-authority routes). `agent.mgmt` (0x0001, node authority) carries none of them |
| `tel.collector.local` (0x00A0) | `nv-stx-provider@cp-020` (node collector role) | `AF_UNIX` seqpacket (`cp020/collector.sock`) | In-process samplers of supervised data-service processes on the same node | Per-tick samples (§3.17) |
| `tel.baseline.view` (0x00A1) | `nv-stx-provider@cp-020` (baseline role) | TCP, TLS 1.3 mTLS, `nvtel-view/1` | Management hosts (nv-stx-agent), which dial it | Scoped one-second view and assignment descriptor |

**Fast-session ticket** `racks-session.v1` [PROPOSED; [ARCH] short-lived, namespace- and endpoint/shard-
scoped, independent authorization and revocation at every publisher (MVP §16 L1145)]: issued by the
management host after an authorization check (SEAM-14 action `mgmt:namespaces.observability.racks.read` on the
namespace, plus `mgmt:namespaces.observability.racks.drilldown` for node views; names requested for SEAM-14
`actions.v1.json`, §7) through a route such as `POST /v1/namespaces/{id}/observability/racks/sessions` on
`agent.mgmt.cluster` (path for SEAM-17).

| Field | Type | Notes |
|---|---|---|
| `ticket_id` | `TelemetrySessionTicketId` (SEAM-02 kind 0x00A4, 16 B) | Revocation handle |
| `issuer` | `ServiceInstanceRef` + key ID | Management host identity (SEAM-13) |
| `principal` | `PrincipalId` | |
| `scope` | `NamespaceScope` | One namespace; no cross-namespace views [ARCH] (CONF §9 L345) |
| `view` | `rack_rollup \| node_drilldown{racks[] ≤ 8}` | |
| `publisher_id`, `endpoint_digest` | 16 B, 32 B | SHA-256 of URL + certificate names |
| `shards[]` | ≤ 16 `ShardId` with `installed_generation` | |
| `client_kind` | `browser{origin}` \| `native` | |
| `not_before`, `expires` | i64 ns | Lifetime 300 s; refresh at 200 s |
| `signature` | bytes | Issuer service key (algorithm per SEAM-13) |

**Session protocol** (WebTransport session at the advertised `url`; this seam does not assume that browser
WebTransport APIs can attach custom request headers (qualify the browser matrix in M0, OD-TEL-06), so
credentials go on the first bidirectional stream, never in the URL, [ARCH] no credentials in URLs (MVP §16
L1157)) [PROPOSED]:

```mermaid
sequenceDiagram
  participant C as console / nv-stxctl
  participant M as nv-stx-agent management host
  participant P as CP-020 publisher (rack A)
  C->>M: GET snapshot and GET stream (SSE) over authenticated HTTPS
  M-->>C: snapshot with assignment (endpoints, shards, generations)
  C->>M: POST .../racks/sessions {publisher_id, shards}
  M->>M: authorize mgmt:namespaces.observability.racks.read on namespace
  M-->>C: signed ticket (expires in 300 s)
  C->>P: WebTransport CONNECT url (Origin header checked against namespace allowlist)
  C->>P: bidi stream: {"type":"hello","ticket":"...","schemas":["nvtf.1"],"require_unreliable":true}
  P->>P: verify signature, expiry, revocation list, endpoint digest, shard generations, then re-check the AUZ grant
  P-->>C: {"type":"hello-ack","view_id":"...","max_datagram":1100,"period_us":33333,"publisher_boot":..}
  loop every 33.333 ms
    P--)C: QUIC DATAGRAM NVTF (sparse active entries, coverage per producer)
  end
  C->>P: {"type":"refresh","ticket":"..."} before expiry
  P--xC: close(0x0103 revoked) within the revocation deadline when revoked
```

Close codes (WebTransport application error, u32) [PROPOSED]: `0x0101` ticket invalid, `0x0102` expired,
`0x0103` revoked, `0x0104` scope denied, `0x0105` origin rejected, `0x0106` assignment superseded
(reconnect to successor), `0x0107` publisher draining, `0x0108` session ceiling reached, `0x0109` schema
unsupported, `0x010A` unreliable datagrams unavailable.

| Rule | Tag |
|---|---|
| A session that cannot carry unreliable datagrams (for example an HTTP/2 fallback) is closed with `0x010A` and is never advertised as the fast channel; the client keeps the 1 Hz view and shows the fast channel unavailable | [ARCH] (MVP §16 L1189) |
| A session that presents no valid `hello` ticket within 5 s of establishment is closed with `0x0101` before any datagram is sent to it (SEAM-12 OD-NET-22) | [PROPOSED] |
| Revocation: publishers receive revocations over their reliable control connection; revoked sessions close within the configured deadline (default 10 s); authorization is rechecked on every ticket refresh | [ARCH] recheck and deadline (MVP §16 L1181); 10 s [PROPOSED] |
| Snapshots, dictionaries, gap/reset notices and subscription control stay on reliable streams; only disposable current samples use datagrams | [ARCH] (MVP §16 L1189) |
| Fast sessions bind to namespace/subscription authorization and installed shard assignments, not the baseline epoch | [ARCH] (MVP §16 L1175) |
| QUIC is not assumed to lower CPU cost or latency, so the complete implementation is qualified; these streams never replace the S3 payload RDMA design | [ARCH] (MVP §16 L1187) |
| The Origin allowlist lives in the namespace observability configuration; it is a separate API from S3 CORS and S3 CORS rules never admit a telemetry origin | [ARCH] separate API (AI-DATA-FACTORY-FEATURE-GAPS §3.18 L201); location [PROPOSED] |
| `nv-stxctl` uses the same protocol with `client_kind = native` (no Origin); if its build lacks the QUIC stack it reports the fast channel unavailable. The core-only card build includes the fast client behind a Cargo feature (OD-TEL-16 branch recorded in 0.4 from WP-M0-14 P-10: at most 5.05 MiB stripped, within the 14 MiB `nv-stxctl` budget) | [ARCH] CLI consumer required in MVP (MVP §16 L1183); build option [PROPOSED] (OD-TEL-16) |

**NVTF datagram** (publisher → console; header 120 bytes, then producer blocks of §3.20) [PROPOSED;
[ARCH] contents MVP §16 L1111, L1161, L1191]:

| Off | Size | Field | Notes |
|---|---|---|---|
| 0 | 4 | magic `NVTF` | |
| 4 | 1 | version `1` | Unknown version: discard and count |
| 5 | 1 | flags | bit0 last subset of frame, bit1 node drill-down view, bit2 publisher degraded, bit3 contains warm-mirror data (must be ignored for totals) |
| 6 | 2 | header_len | `120` |
| 8 | 8 | `view_id` | Scope binding from `hello-ack` |
| 16 | 16 | `publisher_id` | SEAM-02 kind 0x00A1 bytes |
| 32 | 4 | `publisher_boot_seq` | Publisher epoch |
| 36 | 4 | `publisher_boot_nonce` | |
| 40 | 8 | `frame_seq` | Per publisher and view |
| 48 | 16 | `shard_id` | SEAM-02 kind 0x00A2 bytes (OD-TEL-20) |
| 64 | 8 | `assignment_generation` | Must equal the shard's `installed_generation` |
| 72 | 8 | `topology_revision` | Namespace view dictionary revision |
| 80 | 8 | `dictionary_revision` | Measure dictionary revision |
| 88 | 4 | `reporting_rack_ix` | Reporting rack, distinct from source/destination racks [ARCH] (MVP §16 L1149) |
| 92 | 2 | `subset_index` | |
| 94 | 2 | `subset_count` | 0 unknown |
| 96 | 8 | `publish_wall_ns` | |
| 104 | 4 | `publish_clock_uncert_us` | |
| 108 | 2 | `producer_block_count` | |
| 110 | 2 | `pub_rate_chz` | Measured publication rate over the last second, centi-hertz |
| 112 | 8 | reserved | 0 |

[PROPOSED] Default maximum datagram payload 1,100 bytes so a record fits the QUIC minimum 1,200-byte
UDP payload after QUIC, HTTP/3 and WebTransport framing; larger only when the negotiated
`max_datagram_frame_size` and the path MTU allow (qualify in M0). One frame tick may span several
self-contained subsets; there is no frame-wide reassembly barrier and no IP fragmentation [ARCH] (MVP §16
L1191). Each producer block carries its own interval start/end and cumulative pair, so a short-window rate
never depends on the previous packet [ARCH] (MVP §16 L1191). A complete rack view is not assumed to fit
one datagram [ARCH] (MVP §16 L1191).

### 3.23 Client merge and rate rules

These rules bind every consumer (nv-stxctl now, the graphical console later) and the baseline service.
[ARCH] (MVP §16 L1133, L1149, L1179, L1191) unless marked.

```rust
// crates/nv-stx-telemetry/src/live/rate.rs   (pure; shared by baseline, nv-stxctl and test oracles)
pub enum SampleVerdict {
    Accept,
    DuplicateOrOld,          // (producer, epoch, sample_seq) already applied, or older: discard
    StaleAssignment,         // shard/generation not installed: discard, count
    UnknownRevision,         // topology/dictionary/assignment revision unknown: queue bounded, then expire
    Mirror,                  // warm-mirror data: never contributes to totals
}
pub enum RateOutcome {
    Rate { bytes_per_s: u64, interval_ns: u64 },        // from the block's own start/end pair
    GapAverage { bytes_per_s: u64, interval_ns: u64, missed: u32 }, // average over a longer interval
    Reset,                                               // new boot_seq / reset_seen: start new series
    Unavailable,                                         // no measurable basis; never zero
}
pub fn classify(installed: &AssignmentView, seen: &SeenTable, b: &BlockHeader, f: &FrameHeader) -> SampleVerdict;
pub fn rate(prev: Option<&CounterPoint>, cur: &CounterPoint) -> RateOutcome;
```

| # | Rule |
|---|---|
| R1 | Correlate per producer and counter using scope, producer boot epoch, topology revision and measurement watermarks; validate the reporting publisher/shard against the installed assignment generation; a publisher frame sequence alone is insufficient |
| R2 | A new `boot_seq` (or `reset_seen`) starts a new series; within a series a lower cumulative value is a reset, never a negative rate; no false spike, false zero or negative value after restart, wrap, duplicate, missing interval or reordering |
| R3 | After a gap, a cumulative delta yields an average over the longer interval (`GapAverage`) and cannot reconstruct missing 33.333 ms peaks |
| R4 | Rack edges are built from disjoint canonical producer contributions over compatible actual intervals, with coverage and clock uncertainty attached; contributions to one directed edge from several shards are merged once by producer/counter/epoch/interval; never overwritten by the last subtotal; never wait for a global synchronized frame |
| R5 | Fast-channel and reliable-channel rates or byte counts are never added together; one-second averages are labelled separately from short-window rates |
| R6 | A late baseline fills missing producers and repairs cumulative state without rolling back newer fast values |
| R7 | When a shard loses fast updates, its newest valid samples are kept only until their age limit, then the reliable one-second average is shown with an explicit 1 Hz/degraded-fast indicator; a mixed-cadence aggregate is never labelled fully fresh 30 Hz |
| R8 | Unknown topology/schema/assignment revisions wait in bounded queues (default 32 datagrams per publisher, 2 s) for reliable control or expire; reliable removals and assignment fencing stop delayed packets resurrecting deleted edges or old publishers' authority [PROPOSED bounds] |
| R9 | If discovery validity or authorization expires, stop applying affected fast samples until reliable control is restored |
| R10 | Losing the baseline service refreshes its cursor/snapshot and discovery without discarding still-authorized fresh samples from unrelated publishers |
| R11 | Interpolation may improve presentation but never counts as a measured frame and never hides loss |
| R12 | Achieved-rate indicators account for loss, queue expiry and missing coverage; a 30 Hz sender is not proof of 30 fresh complete frames per second at the console |
| R13 | Display obligations of any rendering consumer (the later graphical console, and `nv-stxctl` where it animates): a presentation buffer of at most two frames with its added latency reported; parsing/aggregation never blocks drawing; unavailable or slower data labelled with sample times and reconnect gaps; background suspension shown as paused/degraded and resynchronized on resume, never claimed background frame rates. Paint budgets themselves stay with the M4 console design (OD-TEL-15) [ARCH] (MVP §16 L1183) |

### 3.24 Freshness, lateness and quality reporting

| Channel | Nominal period | Late | Stale | Latency target (qualified network) | Tag |
|---|---|---|---|---|---|
| Fast (per producer) | 1000/30 ms ≈ 33.333 ms | 3 expected intervals without a new sample | measurement age > 500 ms | interval end → console receipt p95 ≤ 100 ms, p99 ≤ 200 ms, reported with loss/coverage | [ARCH] proposed targets (MVP §16 L1161, L1167) |
| Baseline (per producer contribution and per view) | 1 s | 2 missed expected updates | 5 s without fresh measurement | p95 interval end → receipt ≤ 1 s | [ARCH] (MVP §16 L1167) |

```rust
pub enum Freshness { Fresh, Late, Stale, Missing, Unavailable }  // Missing ≠ idle; Unavailable ≠ zero
pub struct ChannelQuality {
    pub achieved_rate_hz: f32, pub loss_ratio: f32, pub expired_frames: u32, pub coalesced_frames: u32,
    pub age_p50_ms: Option<u32>, pub age_p95_ms: Option<u32>,   // None when clocks are unqualified
    pub jitter_ms: f32, pub coverage: Coverage, pub reconnect: ReconnectState,
}
```

[ARCH] Heartbeats prove connection liveness only; a publisher heartbeat does not prove every server in its
shard is reporting; aggregate rack health identifies which producers lack fresh data (MVP §16 L1105,
L1167). [ARCH] Source jitter, publication and arrival intervals and age are measured separately; 30 frames
per second seconds behind reality is a failure (MVP §16 L1167). [ARCH] Every live-view frame carries schema
version, scope, topology generation, measurement interval, observation source, completeness/freshness and
publication time (MVP §16 L1111). [ARCH] The console distinguishes physical placement, measured traffic
and scheduling estimates (MVP §16 L1111). [ARCH] Source sampling/encoding and wire delivery are qualified
separately from 30 FPS foreground rendering, and achieved fast rate and loss are exposed alongside age with
baseline age kept separate (MVP §18 L1314).

### 3.25 Publisher failure, takeover and rack moves

```mermaid
sequenceDiagram
  participant P1 as publisher A1 (fails)
  participant PL as planner (baseline role)
  participant MA as management authority
  participant P2 as successor A3 (same rack)
  participant CL as collectors in rack A
  participant C as console
  P1--xCL: stops, in-flight datagrams lost
  Note over C: shard S late after 3 intervals, stale after 500 ms → 1 Hz + degraded indicator (R7)
  PL->>PL: TOP reports A1 failed/draining (membership event, not a sample)
  PL->>MA: propose descriptor G+1: shard S (same ShardId) owner A3, installed_generation G+1
  MA->>MA: validate against current membership, commit (MD) + outbox event
  MA-->>P2: install assignment G+1 (reliable control)
  MA-->>CL: redirect: send S producers to A3 under G+1
  MA-->>C: SSE event "assignment" (G+1)
  CL->>P2: NVTB under installed generation G+1, producer epochs and sequences unchanged
  C->>P2: new session (ticket for A3, shard S, G+1)
  P2--)C: NVTF with assignment_generation G+1
  Note over C: datagrams for S with generation G are rejected (StaleAssignment)
```

| Rule | Tag |
|---|---|
| On failure or drain, publish the replacement assignment and generation through reliable control, then redirect producers and console subscriptions to the designated same-rack successor | [ARCH] (MVP §16 L1147) |
| A replacement's payload is accepted only under the installed assignment; old-generation packets and overlapping mirrors cannot contribute again | [ARCH] (MVP §16 L1147) |
| A replacement publisher uses its own epoch and does not reset unrelated rack sessions or the baseline stream; a failed rack publisher resets only its own coverage | [ARCH] (MVP §16 L1175, L1193) |
| If the assignment authority or all publishers in a rack are unavailable, fast coverage for that rack is marked incomplete and the one-second baseline is used where its sources are reachable; no new owner is improvised and healthy racks are not blocked | [ARCH] (MVP §16 L1147) |
| A whole-rack loss removes those measurements rather than creating zero traffic | [ARCH] (MVP §16 L1147) |
| Rack moves split/fence measurements at the topology/assignment boundary; samples are tagged with source and destination topology generations at measurement time; an interval that cannot be split carries `ambiguous attribution`; history is never rewritten into the new rack and locality is never inferred from an unvalidated label | [ARCH] (MVP §16 L1135, L1147) |
| Collector/fan-out work and local shard takeover are included in each rack pool's surviving-capacity budget | [ARCH] (MVP §12 L824; MVP §16 L1173) |
| Baseline service failover: the standby acquires the MD lease, starts a new `BaselineEpoch`, rebuilds views from producer replay windows, and every stream reconnect receives `reset` + snapshot | [ARCH] reset on unavailable cursor (MVP §16 L1175); lease mechanism [PROPOSED] |

### 3.26 Placement and protection view

[ARCH] (MVP §16 L1115-L1123) The reliable channel carries rack topology and service placement (sites/racks,
node roles, storage mounts/media, LB pool membership, ready/draining state, configured fabric/power
dependencies) and data protection placement (per-rack stored physical bytes, capacity/reserve, replica
and data/parity fragment counts, under-protected bytes/stripes, metadata/PD placement, repair/rebalance
progress, surviving ingress capacity). Aggregates are maintained from committed allocation/publication/
reclamation/migration events plus periodic reconciliation against namespace-private authoritative
metadata and physical inventory, never by scanning manifests per refresh; committed protected data is
distinguished from staging, temporary migration copies and reclaimable bytes; deduplicated logical bytes
are never summed as physical rack usage; placement revisions carry an as-of time and incomplete or
reconciling totals are marked; placement and traffic samples collected from many nodes are not a single
atomic cluster snapshot.

Live-view panels and where each is carried [ARCH] contents (MVP §16 L1115-L1119); [PROPOSED] field mapping:

| Panel | Contents | Carried in | Source |
|---|---|---|---|
| Rack topology and service placement | Sites/racks, node roles, storage mounts/media, LB pool membership, ready/draining state, configured fabric/power dependencies | Reliable `topology` and `placement` events | MVP §16 L1115 |
| Data protection placement | Per-rack stored physical bytes, capacity/reserve, replica and data/parity fragment counts, under-protected bytes/stripes, metadata/PD placement, repair/rebalance progress, surviving ingress capacity | Reliable `placement` record (below) | MVP §16 L1116 |
| Within-rack traffic | Directed local node/role flows and rack aggregates, completed payload bytes/s, transfer rate, transform/relay pressure, measured local-link health | `view.edges` with `src = dst` (reliable); NVTF entries (fast); named measures at `basis_level = 2` | MVP §16 L1117 |
| Between-rack traffic | Directed rack-pair bytes/s by traffic class/transport, link capacity/utilization where measurable, RTT/queue/congestion/error indicators, unknown/unattributed traffic | `view.edges` and `view.hardware` (reliable); NVTF entries (fast) | MVP §16 L1118 |
| Client and external edges | HTTPS ingress/egress, direct client RDMA, HAProxy forwarding, backup/export traffic, marked `External` or `UnknownTopology` unless trusted inventory identifies the remote rack | Edges with `Endpoint::External` / `Endpoint::UnknownTopology` | MVP §16 L1119 |

[PROPOSED] The baseline role is a non-mandatory MD outbox consumer of placement-relevant event classes
(`object.committed`, `object.version-deleted`, `routing.invalidate`, reclamation and migration events,
SEAM-03 §3.6.6) and of TOP inventory events; reconciliation jobs run at most hourly per namespace through
the CP-019 broker under a snapshot lease. Placement record: `{revision, as_of, state: exact | reconciling
| incomplete, racks: [{rack_ix, committed_physical_bytes, staging_bytes, migration_bytes,
reclaimable_bytes, capacity_bytes, reserve_bytes, replicas, data_fragments, parity_fragments,
underprotected_bytes, underprotected_stripes, repair_progress_ratio}], metadata: [{rack_ix, tikv_voters,
pd_members}], surviving_ingress_bytes_per_second}`. Namespace views include only that namespace's
placement and permitted topology [ARCH] (MVP §16 L1181).

### 3.27 Self-observability of the telemetry system

[ARCH] Each rack publisher exposes assigned/observed producer counts, shard/assignment generation, sample
coverage and age, datagram publication rate, dropped/expired batches, subscribers, queue bytes,
CPU/memory, egress and takeover time; the console reports received rate/loss and reconnect state per
publisher alongside baseline freshness (MVP §16 L1105). [PROPOSED] names (scope `sys`; per-namespace
coverage fields additionally appear in that namespace's `publisher` SSE event):

`nvstx_rack_assigned_producers`, `nvstx_rack_observed_producers`, `nvstx_rack_assignment_generation`,
`nvstx_rack_coverage_ratio`, `nvstx_rack_sample_age_seconds` (age_v1), `nvstx_rack_sample_jitter_seconds`,
`nvstx_rack_datagrams_published_total`, `nvstx_rack_batches_rejected_total{reason}`,
`nvstx_rack_frames_expired_total`, `nvstx_rack_subscribers`, `nvstx_rack_queue_bytes`,
`nvstx_rack_egress_bytes_total`, `nvstx_rack_takeover_duration_seconds`,
`nvstx_rack_baseline_lag_seconds`, `nvstx_rack_baseline_missing_producers`,
`nvstx_rack_replay_ring_bytes`, `nvstx_rack_replay_ring_seconds`, `nvstx_rack_sessions_rejected_total{reason}`,
`nvstx_rack_revocation_lag_seconds`, plus `nvstx_core_cpu_seconds_total` and `nvstx_core_memory_bytes`
for the CP-020 processes. [ARCH] Source/publisher drops, baseline lag, fast loss/jitter and resource usage
are reported independently (MVP §16 L1177).

### 3.28 Vendor sources and adapters

[ARCH] Selected DTS/Telemetry Exporter, Flow Inspector and external fabric adapters feed CP-006/CP-020
through versioned NVIDIA integration profiles, preserving source timestamps, actual cadence, gaps,
counter identity and trusted scope mapping; vendor metrics never establish a 30 Hz source rate or
acknowledge protected audit/reliable delivery; host/security observations with unknown tenant attribution
remain system-only (MVP §16 L1107; NVI §2 NVI-06 L53-L55; CPD §4 L180). Adapter lifecycle and resource
ownership are SEAM-26.

```rust
/// Implemented by SEAM-26 adapters (DTS, Flow Inspector, fabric) and by CP-015 for DOCA/NIC counters.
pub struct VendorObservation {
    pub source: VendorSourceRef,          // integration descriptor, device/rack provenance
    pub counter: VendorCounterId,         // stable identity; mapped to a metric or CounterKey by profile
    pub source_time: WallTime,            // vendor timestamp, not arrival time
    pub declared_cadence_ms: u32, pub measured_cadence_ms: u32,
    pub gap: Option<GapInfo>, pub reset: bool,
    pub scope: ScopeMapping,              // Trusted(TelemetryScope) | Unknown => System only
    pub provenance: Provenance,           // VendorReported{integration} | DeviceAttested | ...
    pub value: ObservationValue,
}
```

| Rule | Tag |
|---|---|
| Slower measurements are reported as slower; 30 Hz evidence is never manufactured by repeating a one-second sample | [ARCH] (NVI §2 NVI-06 L55) |
| Duplicate counter accounting and high-cardinality leaks are prevented when merging vendor telemetry; a Prometheus scrape is not a durable audit acknowledgment | [ARCH] (NVI §2 NVI-06 L55) |
| Security signals are deduplicated, stale/replayed events rejected; tenant association requires a trusted binding, never a process name, IP or log field | [ARCH] (NVI §3 L128; NVI §2 NVI-03 L35) |
| A hardware field advertised as 30 Hz must have a verified 30 Hz source update rate | [ARCH] (MVP §16 L1165) |
| GPU/switch metrics need supported integrations and declared cadence, never an assumed 30 Hz source | [ARCH] (MVP §19 L1400) |
| Inspection coverage is reported separately for HTTP control, HTTPS plaintext, RDMA payload, local IPC and host-memory observations | [ARCH] (NVI §5 L154; ADMIN §9.7 L364) |
| A tenant sees filtered coverage/status for its own service only, never another tenant's object names, traffic identity or inspection records | [ARCH] (NVI §3 L136) |
| Flow Inspector capture defaults to metadata/counters; payload capture needs the configured data-access policy and a protected destination; its visibility neither identifies a tenant, decrypts TLS nor proves RDMA coverage | [ARCH] (NVI §2 NVI-07 L61) |
| `SecuritySignalSource` observations are sensitive scoped data, never principals, roles or grants, and are not tenant-visible merely because they originated on shared hardware | [ARCH] (MKT §9 L448, L454) |
| Existing vendor collectors (for example the DOCA Telemetry Service pod already running on the fsp01 card) stay in the declared platform baseline and are not silently disabled | [ARCH] (NVI §2 NVI-06 L55); fsp01 fact (brief §6) |
| Each selected NVIDIA integration is qualified for scoped/stale security signals, real telemetry cadence and trusted-time behaviour; announced interfaces are never reported implemented or qualified | [ARCH] (MVP §18 L1360) |
| A profile is enabled only with explicit resource ownership and truthful TLS/RDMA/telemetry coverage | [ARCH] (MVP §23 L1740) |
| `PlatformLifecycleAdapter` joins readiness/drain/recovery to the existing controller; `ClockQualitySource` and the telemetry/transport contracts supply bounded observations; `TelemetrySource`/`ExportSink` translate vendor streams through selected provider profiles while CP-006/CP-020 own export/aggregation | [ARCH] (MVP §20 L1540; MKT §9 L451; COV §5 L143) |
| `SecuritySignalSource`/`RuntimePolicyAdvisor` observations may support only an additional denial or an authorized containment proposal; they never issue identities, roles, namespace grants or key releases, and containment needs a separate authorized management action | [ARCH] (CPD §4 L178; NVI §2 NVI-01 L23; COV §6 L182) |
| Optional observability may degrade, with visible gaps | [ARCH] (NVI §4 L148) |
| Vendor containers and collectors stay outside the empty-core resident budget; a service the OEM image already runs is preserved and identified in footprint/coexistence measurements; physical BF3/BF4 tests cover stale observations and namespace-sensitive logs | [ARCH] (CPD §4 L183) |
| Adapter order: inventory/compatibility and ownership contracts; DTS plus device-admission observations; a selected lifecycle/network profile; accelerator coexistence and scoped containment; then security and AI adapters | [ARCH] (NVI §6 L166) |
| Provider TLS inspection, DMA introspection and content-rich telemetry are metadata-only/pass-through, an owner-admitted protected inspector with composite evidence, or declared incompatible with the confidential layer; protected memory/IOMMU isolation is never weakened for introspection; HTTPS inspection does not cover RDMA payloads, which need their own visibility and fencing contract | [ARCH] (NVI §5 L160; CONF §9.1 L351-L353) |
| For the NIXL OBJ `accelerated=true` profile, unavailable acceleration is a hard error, not an HTTP fallback; a permitted standard-S3 alternative is explicitly selected, reported in telemetry and never satisfies an accelerated-path claim | [ARCH] (NVI §2 NVI-13 L97) |
| Future AI workstreams (ADC-003/007/008) consume selected topology, telemetry and fleet/lifecycle profiles; none is a core dependency | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §1 L23) |

### 3.29 Export (CP-006): OTLP profile, Prometheus mapping, sinks, alerts and bundles

[ARCH] CP-006 provides scoped adapters with an initial qualified OTLP export profile and a published
Prometheus mapping; destination authentication, batching, retries and formatting stay outside request
handlers; sink outages and reconnects stay bounded; sensitive fields and metric cardinality follow
namespace policy (CPD §3 L127-L129). Use bounded disk spools and resumable export when collectors are
unavailable (MVP §16 L1195). Long-term history uses the authorized export path (MVP §16 L1169).

| Item | Contract | Tag |
|---|---|---|
| Sink configuration | `S/observability/config`, `N/observability/config` and export/sink resources (routes SEAM-17); one sink is bound to exactly one scope; secrets are references only; namespace-owned telemetry settings use the shared schema engine on their canonical resource, never a second configuration database | [ARCH] routes (ADMIN §9.3 L303); secrets as references (ADMIN §5.1 L188); schema engine (MKT §9 L312; PCFG §3 L60) |
| OTLP profile v1 | OTLP over HTTPS (protobuf), TLS 1.3; metrics with cumulative temporality and `start_time` = producer epoch start (resets visible); resource attributes `service.name`, `service.instance.id` = producer ID, `nvstx.scope`; logs and spans mapped field by field from §3.4/§3.13 | [ARCH] OTLP (CPD §3 L127); details [PROPOSED]; temporality/reset/overlap concerns (CHECK §External Anchor Table L226) |
| Prometheus mapping | names unchanged (already Prometheus form; no mapping file, #1396 `export::prometheus`), `_total` counters, histogram `_bucket/_sum/_count`; served by the scoped `/metrics` route of the management host in text exposition format for that scope only | [ARCH] mapping published (CPD §3 L127); route (ADMIN §9.3 L303); format [PROPOSED] |
| Spool | Per sink, bounded bytes (default 64 MiB per node, 4 MiB per namespace sink), oldest-first drop for P1/P3/P4 with a counted gap; P2 audit is never dropped (cursor-based, R1 stays until acknowledged) | [ARCH] audit never discarded (CPD §3 L129); numbers [PROPOSED] |
| Reconnect | Exponential backoff with jitter, 1 s to 5 min | [ARCH] bounded (CPD §3 L129); numbers [PROPOSED] |
| Alerts | Rule sets per scope; built-in rules: `IngressFailureReserveLow` (before a tier or rack pool exhausts its qualified failure reserve), `BackupRpoExceeded`, `UnderProtectedData`, `AuditReserveLow`, `AuditExportLag`, `TelemetryCoverageIncomplete`, `ClockUnqualified`, `KmsQuorumAtRisk`, `AdmissionExpiring` | [ARCH] reserve alert (MVP §16 L1101); RPO alert or throttle (MVP §14 L1009); others [PROPOSED] |
| Support bundles | Scoped, bounded, secrets removed; contents listed in a manifest with sensitivity class per file; customer data only under explicit namespace scope | [ARCH] (MVP §16 L1091; CPD §6 L267; ADMIN §9.3 L303) |
| Bucket access-log package (FF-024) | Owner-controlled export; mandatory CP-006 audit remains independent | [ARCH] (FPC §7 L139; FUTURE-FEATURES FF-024 L200) |
| Export jobs | Asynchronous operations return stable resource IDs, request/audit IDs, progress and explicit terminal results | [ARCH] (MKT §9 L302; ADMIN §3 L101) |

### 3.30 Observations, footprint and health reporting

[ARCH] Unknown, stale, unsupported and unqualified remain distinct from absent or healthy; live state
carries its source, observation time and freshness and never triggers unrequested discovery (ADMIN §9.7
L360). [PROPOSED] generic wrapper (`observation.v1.schema.json`):

```rust
pub struct Observation<T> {
    pub value: ObservedValue<T>,          // Known(T) | Unknown | Unavailable{reason} | Unsupported | Unqualified
    pub source: SourceRef,                // node/service/adapter that measured it
    pub observed_at: WallTime,
    pub freshness: Freshness,
    pub provenance: Provenance,
    pub basis: ValueBasis,                // Measured | Estimated | SchedulingEstimate | Target
}
#[non_exhaustive]
pub enum Provenance {                     // MVP §3 L262 and CONF §9 L347 classes, kept separate
    HardwareMeasured, DeviceAttested, TrustedServiceMeasured,
    AdministratorAuthorized, RuntimeObserved, VendorReported { integration: IntegrationId },
}
```

**Footprint report** (`footprint-report.v1.schema.json`) exposed through node inventory, `/v1/system/config`,
`/v1/health`, `/v1/readiness` and `/v1/operations` [ARCH] (ADMIN §1.2 L52; COV §3 L85):

| Field | Unit | Notes |
|---|---|---|
| `core_version`, `build`, `platform`, `activation`, `profile` | - | |
| `installed_delta_bytes` | bytes | Uncompressed incremental installed bytes |
| `rss_bytes`, `pss_bytes`, `cgroup_bytes` (incl. file cache), `anon_bytes`, `file_bytes`, peaks | bytes | |
| `cpu_seconds`, `cpu_ratio_of_one_core` | s, ratio | CPU-seconds divided by elapsed seconds, not percentage of all cores [ARCH] (MVP §3 L198) |
| `wakeups_per_second` | 1/s | |
| `write_bytes`, `network_bytes` | bytes | Attributed, including management polling [ARCH] (ADMIN §1.2 L52) |
| `ip_egress_packets`, `ip_ingress_packets` | packets | [PROPOSED] (SEAM-18 0.12) Deltas of systemd's `IPEgressPackets`/`IPIngressPackets` for the core's slice, taken only within one `InvocationID` (SEAM-19 §3.23, 0.35); `network_bytes` is the `IPEgressBytes` + `IPIngressBytes` delta of the same window. A changed invocation, an unloaded slice or `IPAccounting=no` is `Unavailable`, never 0 |
| `state_bytes`, `log_bytes`, `audit_bytes`, `package_cache_bytes` | bytes | Against configured limits |
| `interval`, `instrumentation`, `observed_state` | - | Measurements bound to profile, interval, instrumentation, platform and observed state [ARCH] (COV §3 L85) |
| each measured field | SEAM-17 §3.11.1 `Measured<T>`: `measured` (`value`, `interval_s`, `method`, `as_of`) or `unavailable` (`reason`), tagged by `"status"` in SEAM-17's JSON form; the descriptive fields (`core_version`, `core_artifact`, `platform`, `state`, `interval`) keep their own SEAM-19 §3.23 types | Reported measurements, unavailable counters and proposed targets kept distinct; unavailable is never zero [ARCH] (ADMIN §1.2 L52; COV §3 L85). [PROPOSED] (SEAM-18 0.13) A proposed target is never a field form: `footprint-report.v1` (SEAM-19 §3.23 `FootprintReport`) carries none, and SEAM-17 §3.11.1's `Footprint` view carries them as its separate `targets` list (`ProposedTarget`), labelled "proposed target" and never mixed with measurements |

[ARCH] These endpoints are read on demand or through an explicitly configured low-rate subscription and do
not require CP-020, 30 Hz collectors, DOCA or a monitoring database (ADMIN §1.2 L52). [ARCH] Idle limits
are distinguished from installation/authentication/update bursts (COV §3 L85).

| Health rule | Tag |
|---|---|
| An unused transform or data-KMS service is not reported unhealthy; a missing selected provider is an error | [ARCH] (MVP §15 L1027) |
| An empty healthy host reports management readiness true and data-service readiness false/unconfigured; known uninstalled functions report `feature_not_installed` | [ARCH] (ADMIN §1.1 L42) |
| Footprint results publish confidence bounds and inconclusive/failed targets; a VM result is never a hardware claim | [ARCH] (MVP §18 L1358) |
| Effective rollout reports each executor's exact digest/configuration generation and status; cluster-wide availability is never advertised from one node | [ARCH] (DIST §5 L134) |
| Idle footprint and active management/install bursts have separate acceptance measurements | [ARCH] (MKT §1 L29; COV §3 L85) |
| The selected execution path, measured costs, limits and failure behaviour are exposed before activation | [ARCH] (MKT §1 L52) |
| Physical BF3/BF4 comparisons with the core absent, dormant and enabled-empty under the same workload report latency/throughput regression, measurement confidence and power; host unit timing does not qualify (`bluefield` profile; `generic-host`: §3.34) | [ARCH] (MKT §17 L771; PDE §8 L171) |
| The resource profiler reports actual card SKU/BSP, service placement, CPU/memory, per-hook latency, copies and queues, and states unavailable hardware prerequisites | [ARCH] (MKT §11 L588) |
| Production keeps restricted diagnostics; a development result never claims production confidentiality, trust or durability; authorization and audit are never disabled to fit development resources | [ARCH] (PDE §1 L17; PDE §2 L25) |

### 3.31 Development-mode diagnostics and reproduction bundles

[ARCH] Explicit card-local development mode permits causal tracing, source debugging and controlled
failures (MVP §1 L22); development state enables remote source debugging, detailed tracing, runtime logs,
state inspection and analysis through authenticated development operations on the same console channel
(MVP §3 L250; DIST §2.1 L55). [ARCH] Ordinary responses stay redacted; privileged debug captures may
contain disposable test secrets and are access-controlled development artifacts; TLS, authentication,
resource budgets and audit remain mandatory (ADMIN §9.5 L338). [ARCH] Logs, trace buffers, profiler CPU
and dumps are bounded and loss is exposed (PDE §5 L125).

| Item | Contract | Tag |
|---|---|---|
| Capture label | Every capture carries `{capture_id, class: dev-capture, session, development_epoch, target process/build/symbol digests, contents: [memory, stack, registers, logs, traces], may_contain_secrets: bool}` (`capture_id` is a `CaptureId`, text form `cp_…`, SEAM-02 kind 0x00A8; `development_epoch` is the only name of the mode counter, SEAM-19 OD-DEP-12) and an A1 `tel.capture.created` event | [ARCH] capture labels and access control (PDE §5 L123); fields [PROPOSED] |
| Bounded queries | `D/` trace/log/event queries: ≤ 10,000 records per page, ≤ 64 MiB per bundle export by default | [ARCH] bounded (PDE §4 L86); numbers [PROPOSED] |
| Reproduction bundle trace coverage | Source/artifact/symbol digests, physical inventory, workloads/seeds, `development_epoch`, fault schedule, trace coverage, capture permissions; secrets stripped; private inputs only by authorized selection | [ARCH] (MVP §20 L1536; PDE §6 L135; MKT §11 L549) |
| Test outcome classes | Bundles and evidence records distinguish product failure, harness failure, unsupported and no-data; runners report `valid`, `failed`, `NO DATA`; a missing result is never presented as passed; evidence records pre-run and post-run driver/control-channel health, authenticated readiness, required quorum/key/transport dependencies, fixture identities and raw results [ARCH] (MVP §18 L1289) | [ARCH] (MVP §20 L1536; COV §2 L62; COV §3 L75); record type owned by SEAM-01 `nv-stx-testkit::evidence` |
| Core outage | Console disconnection and diagnostic gaps are reported honestly; no relay keeps the channel alive; SSH/OS actions are recorded in OS audit and reconciled after reconnect | [ARCH] (PDE §4 L74, L78; ADMIN §9.5 L340) |
| Deliberate debugger relaxations | Session-scoped, recorded (A1 `dev.debug.*`), excluded from production isolation claims | [ARCH] (PDE §5 L109) |
| Debugging fidelity | Debugging never fabricates DMA completion, extends leases or qualifies production performance; instrumentation cost and paused-state effects are recorded | [ARCH] (MVP §20 L1534) |
| Development loop evidence | Verify CPU/BSP/artifact/symbol identities, remote tracing and the diagnose/fix/rerun loop; CI bundles drive the card through the PDK API and record source/build/profile/topology/seed/results with explicit test status | [ARCH] (MVP §18 L1335; MKT §11 L590) |
| PDK debugging path | Debugging uses the registered console connection with matched sources/symbols and recorded scopes/actions; existing SSH/OS supervision supplies inspection/restart with OS audit; causal instrumentation is built together with the first developer API and consumer | [ARCH] (CPD intro L27; COV §5 L136; CPD §5 L195) |
| Health honesty | After a core pause or crash: report console loss/not-ready and diagnostic gaps, recover through the discovered service path, verify preserved identity/mode, revalidate session identity and reconcile operation IDs before retries; never forge health | [ARCH] (PDE §8 L165; COV §3 L81) |
| Debug stalls | Buffers stay pinned until actual completion or fencing; expired leases and paused/unhealthy services are reported; debug-session lifetime is bounded | [ARCH] (DIST §2.1 L63) |
| Checkpoints and bundles | `D/checkpoints` and `D/bundles` preserve physical topology, artifacts, faults, capture classification and consistent/crash-consistent status | [ARCH] (PDE §4 L89) |
| Future package operations | FP operations use scoped cursors, bounded pages/streams and stable operation IDs for reconnect, cancel and tracing | [ARCH] (FPC §3 L52) |

### 3.32 Contract traits

```rust
// crates/nv-stx-telemetry/src/contracts.rs  (runtime-agnostic: impl Future, no tokio types; SEAM-01 §3.13)

/// MVP §20 L1499: scoped counter/event subscriptions, bounded publication and qualified retained-audit
/// acknowledgements; no object-read or arbitrary database grant implied.
pub trait TelemetrySource: Send + Sync {
    fn descriptor(&self) -> &SourceDescriptor;   // producer kind, cadence, scope mapping, provenance
    /// Bounded: at most `max` items, never blocks the caller's I/O path.
    fn poll_batch(&self, max: usize) -> impl Future<Output = Result<SourceBatch, TelError>> + Send;
}

pub trait Publisher: Send + Sync {
    fn install_assignment(&self, d: &AssignmentDescriptor) -> Result<(), TelError>;  // generation-checked
    fn accept(&self, batch: FastBatchRef<'_>) -> SampleVerdict;                       // NVTB intake
    fn open_session(&self, hello: &SessionHello) -> impl Future<Output = Result<SessionAck, TelError>> + Send;
    fn revoke(&self, ticket: TelemetrySessionTicketId, deadline: Duration);
    fn status(&self) -> PublisherStatus;                                              // §3.27
}

pub trait ExportSink: Send + Sync {
    fn profile(&self) -> &SinkProfile;          // scope, planes, audit_ack: Durable | None, limits
    fn export(&self, b: ExportBatch) -> impl Future<Output = Result<ExportResult, TelError>> + Send;
    /// Only callable when `profile().audit_ack == Durable` (checked at configuration and at call).
    fn deliver_audit(&self, d: AuditDelivery) -> impl Future<Output = Result<AuditAck, TelError>> + Send;
}

/// Read side used by CP-006 and the audit query routes; scope-checked by the caller's capability.
pub trait AuditReader: Send + Sync {
    fn read_batches(&self, s: &AuditStreamRef, after: u64, max: u32)
        -> impl Future<Output = Result<Vec<SealedBatch>, TelError>> + Send;
}
```

[ARCH] `TelemetrySource`, `Publisher` and `ExportSink` are proposed greenfield contracts, not existing
implementations (CHECK §Local Anchor Table L169). [ARCH] Exporters and publishers never execute arbitrary tenant code in I/O
completion threads; source callbacks and queue admission stay bounded (MVP §16 L1085). [ARCH] The trusted
provider API and the untrusted bucket-worker RPC share the authenticated namespace/profile context,
cancellation, versioning and telemetry conventions (MKT §9 L418).

### 3.33 Defaults and limits

All numbers are engineering proposals, not measurements (MVP §1 L50), except where tagged [ARCH].

| Parameter | Default | Bound | Tag |
|---|---|---|---|
| Fast period | 33.333 ms | fixed | [ARCH] (MVP §16 L1161) |
| Fast backlog per session | 2 frames, oldest expired | fixed in M1 | [ARCH] initial cap (MVP §16 L1177) |
| Fast late / stale | 3 intervals / 500 ms | - | [ARCH] (MVP §16 L1167) |
| Baseline period / late / stale | 1 s / 2 missed / 5 s | - | [ARCH] (MVP §16 L1167) |
| Baseline replay ring | 60 s and 4 MiB per subscribed scope | 60 s max | [ARCH] 60 s (MVP §16 L1169); bytes [PROPOSED] |
| Baseline collection deadline | interval end + 400 ms | 100-900 ms | [PROPOSED] |
| Producer checkpoint replay window | 60 checkpoints | 10-300 | [PROPOSED] |
| Datagram payload | ≤ 1,100 bytes | negotiated | [PROPOSED] |
| Unknown-revision queue | 32 datagrams / 2 s per publisher | - | [PROPOSED] |
| Session ticket lifetime / refresh | 300 s / at 200 s | 60-900 s | [PROPOSED] |
| Revocation deadline | 10 s | 1-60 s | [PROPOSED] |
| Session hello deadline | 5 s after session establishment | - | [PROPOSED] (SEAM-12 OD-NET-22) |
| Descriptor validity / refresh | 90 s / 30 s | - | [PROPOSED] |
| Baseline lease renew / expiry | 5 s / 15 s | - | [PROPOSED] |
| SSE keepalive / reconnect backoff | 15 s / 0.5-30 s jittered | - | [PROPOSED] |
| Log record / message / fields | 8 KiB / 1 KiB / 32 | - | [PROPOSED] |
| Plugin log rate | 100/s, burst 1,000 per binding | - | [PROPOSED] |
| Audit event / batch | 12 KiB / 256 events, 256 KiB, 200 ms, ≤ 1 MiB for the whole encoded batch including a carried `sealer_cert_chain` (≤ 4 KiB; 0.5) | - | [PROPOSED] |
| Audit reserve tiers | warn 25 %, mutation floor 10 %, recovery floor 2 % free | - | [PROPOSED] |
| Node audit spool (data services) | 256 MiB | ≥ 64 MiB | [PROPOSED] |
| Trace sampling | 1,000 ppm, ≤ 50 roots/s; errors/slow ≤ 10/s per service | - | [PROPOSED] |
| Span ring | 8 MiB production, ≤ 64 MiB development | - | [PROPOSED] |
| Native correlation map | 65,536 entries | - | [PROPOSED] |
| Series budget | 20,000 per namespace, 50,000 system per node | - | [PROPOSED] |
| Export spool | 64 MiB per node, 4 MiB per namespace sink | - | [PROPOSED] |
| Empty-host core state (identity, config, journals, audit, logs) | ≤ 16 MiB total | - | [ARCH] (MVP §3 L197) |

### 3.34 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). The profiles, host classes, "BlueField exists" definition and install-time match
are defined once in SEAM-19 §3.28; this subsection only says how this seam's statements read in each profile.
Nothing here relaxes a `bluefield` rule. [ARCH] Until the operator decides D35.2, `generic-host` is for development
and test only (MVP §24 L1776).

[ARCH] **Evidence classes.** Generic-host results form their own evidence class, "generic-host qualification". They
never count as card, multi-card, BlueField, DPU-owned-disk, RDMA or cuObject evidence, and a card row is satisfied
only by card evidence (MVP §24 L1777; SEAM-01 §3.22; SEAM-19 §3.28.5). The planes, envelopes, registries, scopes,
audit admission and live-stream contracts of §3.1-§3.33 apply unchanged on a generic host, reading "card" or
"BlueField" as "node" where the table below says so.

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §10 "Real-card and multi-card tests run on physical cards; no VM substitutes for integration" | Unchanged for BlueField evidence | Generic-host runs are generic-host evidence only, labelled with their host class and `virtualization` (SEAM-01 §3.22). They never satisfy a real-card or multi-card CT-TEL row [ARCH] (MVP §24 L1777) |
| §3.30 "Physical BF3/BF4 comparisons ... host unit timing does not qualify" | As written: BlueField evidence | A footprint or regression comparison on a generic host is generic-host evidence for its host class, never compared with a BlueField footprint gate [ARCH] (MVP §24 L1777) |
| §3.16 "NIC/port and supported RDMA/DOCA counters come only from the qualified hardware interface" | As written | NIC counters come from the host's own NIC (for example the EC2 ENA interface; which counters it exposes is qualified in phase 0), or are `unavailable`, never 0 (INV-TEL-15). There are no RDMA or DOCA counters [ARCH] (MVP §24 L1775); mechanism [PROPOSED] |
| §2 and §3.15: the CP-020 fast publisher "on each admitted nv-stx-lb BlueField", the baseline service "on approved BlueFields", NVTB "between BlueFields", NVTF on "the rack-local LB BlueFields", §8 "per LB BlueField" ceilings | As written | Read "an lb node" (and "a node" for the baseline and collectors). The roles, budgets, assignment and stream rules are unchanged [PROPOSED] |
| §3.17 "BlueField services keep namespace-keyed bounded per-worker/per-core transfer counters" | As written | The same counters on the generic host's services |
| §2 CP-020 on an embedded BlueField-4 (optional M3 profile) | As written | Not applicable |
| §2, §3.11 and §3.28 (vendor sources): NVIDIA DOCA counters, DTS, Flow Inspector and Firefly via SEAM-26 adapters; the CP-015 `TelemetrySource` for DOCA/NIC counters; preserving the DOCA Telemetry Service pod | As written | Not present: no CP-015, DOCA or SEAM-26 NVIDIA adapter runs on a generic host (SEAM-19 §3.28.1) |
| §3.28 "physical BF3/BF4 tests cover stale observations and namespace-sensitive logs"; §8 plugin-profile benchmarks "on BF3/BF4" | As written: BlueField evidence | Generic-host runs of the same tests and benchmarks are generic-host evidence only [ARCH] (MVP §24 L1777) |
| §9 stage rows and the fsp01 description | As written | Card rows are unchanged, and BlueField `NOT_AVAILABLE` rows stay open (D35.5). A work package re-targeted to generic hosts adds a generic-host row; its card row stays as a deferred card re-run [ARCH] (MVP §24 L1777, L1779) |

**Status** [ARCH] (MVP §24 L1780): a `generic-host` node is not deployable, and records no generic-host evidence,
until SEAM-19 §3.28's item-2 rules exist.

## 4 Invariants

Code enforcing an invariant carries `// SEAM-18 INV-TEL-NN: <reason>` (brief §4).

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-TEL-01 | Mandatory audit creation, admission, ordering and protected spool ownership are kernel functions; CP-006/CP-020, plugins, bucket settings and log settings cannot disable, reorder or mutate them | [ARCH] (MVP §16 L1085; CPD §3 L129; MKT §3 L129; MKT §9 L430; MKT §16 L729; ADMIN §1 L17; ADMIN §9.3 L303; CONF §14 C5 L577; FUTURE-FEATURES L17) | CT-TEL-07, CT-TEL-12 |
| INV-TEL-02 | An action whose required (A1) audit event is not durably admitted is never acknowledged as successful; the mutation is rejected before side effects | [ARCH] (MVP §12 L854; ADMIN §1.1 L36; ADMIN §3 L100) | CT-TEL-08 |
| INV-TEL-03 | Required security audit events never silently disappear; only debug logs may be sampled | [ARCH] (MVP §16 L1195) | CT-TEL-09 |
| INV-TEL-04 | Security audit is a separate plane from diagnostic logs, with stronger access control | [ARCH] (MVP §16 L1089, L1091) | CT-TEL-12 |
| INV-TEL-05 | Each audit stream has contiguous sequence numbers, hash-chained integrity batches signed by the sealer, and (when policy requires) an independent retained copy; verification detects any gap, reorder or modification | [ARCH] (MVP §16 L1091); mechanism [PROPOSED] | CT-TEL-10 |
| INV-TEL-06 | Only a sink qualified with durable audit acknowledgment can advance the independent-copy cursor; metrics transports, vendor exports and live streams never acknowledge audit | [ARCH] (CPD §3 L127; CPD §4 L180; NVI §2 NVI-06 L55) | CT-TEL-11 |
| INV-TEL-07 | No S5 value (keys, PINs, KEM secrets, session tickets, passwords, API/refresh/recovery secrets, raw RDMA or lock capabilities, device polling credential, payload bytes) is representable in any log, audit, metric, trace, diagnostic, error or bundle field | [ARCH] (MVP §16 L1089, L1095, L1097; MVP §10 L678; ADMIN §3 L97; ADMIN §5.1 L188; PCFG §5 L107; DIST §3 L86) | CT-TEL-03, CT-TEL-04 |
| INV-TEL-08 | Request IDs, transfer IDs, object keys, chunk IDs, upload IDs, client IPs, user metadata and key IDs are never metric labels; no series per object | [ARCH] (MVP §16 L1097, L1129, L1137, L1195) | CT-TEL-21 |
| INV-TEL-09 | Every export, query, diagnostic, metric, support bundle and stream enforces its scope; an administrator of one namespace cannot read another's records, counters or aggregate port counters that reveal other namespaces | [ARCH] (MVP §16 L1091, L1181; MVP §18 L1300) | CT-TEL-13, CT-TEL-36 |
| INV-TEL-10 | System-scope and shared telemetry carries no customer payloads or sensitive identifiers; cluster routing logs are opaque | [ARCH] (MVP §16 L1087, L1089; MKT §14 L675) | CT-TEL-05 |
| INV-TEL-11 | Every transfer leg has exactly one primary traffic class; purpose is a separate dimension; class and purpose rollups are never summed; direction is explicit | [ARCH] (MVP §16 L1121) | CT-TEL-24 |
| INV-TEL-12 | Logical, payload and link byte bases are never summed; link bytes are never derived from payload counters | [ARCH] (MVP §16 L1129, L1131) | CT-TEL-25 |
| INV-TEL-13 | One canonical accounting point per transfer; sender and receiver views are never added; matching TX/RX are never double counted | [ARCH] (MVP §16 L1129; MVP §18 L1313) | CT-TEL-25 |
| INV-TEL-14 | Node-local IPC/memory work is a local-execution measure excluded from within-rack network totals | [ARCH] (MVP §16 L1121; MVP §12 L938) | CT-TEL-24 |
| INV-TEL-15 | Missing visibility is reported unavailable/unattributed, never zero or an invented estimate; unavailable footprint counters are explicit | [ARCH] (MVP §16 L1127; COV §3 L85; MVP §18 L1313) | CT-TEL-26 |
| INV-TEL-16 | No negative rate, false spike or false zero results from restart, reset, wrap, duplicate, gap or reordering | [ARCH] (MVP §16 L1133) | CT-TEL-27 |
| INV-TEL-17 | Percentiles are aggregated only from compatible histograms; per-node p99 values are never averaged | [ARCH] (MVP §16 L1133) | CT-TEL-22 |
| INV-TEL-18 | Topology generations are attached at measurement time; history is never rewritten into a node's new rack; ambiguous intervals are flagged | [ARCH] (MVP §16 L1135) | CT-TEL-33 |
| INV-TEL-19 | Every expected producer has exactly one active assignment within its own rack; empty shards report explicit empty coverage; missing producers are listed | [ARCH] (MVP §16 L1141-L1145) | CT-TEL-29 |
| INV-TEL-20 | Only payloads under the installed assignment contribute; old-generation packets and warm mirrors never add to totals | [ARCH] (MVP §16 L1143, L1147) | CT-TEL-30 |
| INV-TEL-21 | Producer epochs and sequences survive publisher handoff; a publisher restart cannot reset producer counters | [ARCH] (MVP §16 L1147) | CT-TEL-30 |
| INV-TEL-22 | Without assignment authority no owner is improvised; coverage falls back to the 1 Hz baseline; whole-rack loss removes measurements rather than reporting zero | [ARCH] (MVP §16 L1147) | CT-TEL-31 |
| INV-TEL-23 | Baseline rates derive only from reliable checkpoints; fast and reliable channel values are never added | [ARCH] (MVP §16 L1163, L1179) | CT-TEL-28 |
| INV-TEL-24 | A value advertised as 30 Hz has a genuine 30 Hz source; repeated, interpolated or slower values are labelled as such; large completions are not spread over earlier frames | [ARCH] (MVP §16 L1161, L1165; NVI §2 NVI-06 L55) | CT-TEL-32 |
| INV-TEL-25 | No fast frame or live stream can change storage authority, configuration, audit history, billing or authorization | [ARCH] (MVP §16 L1155; COV §9 L230; ADMIN §7 L233; ADMIN §8 L255; MVP §15 L1067) | CT-TEL-34 |
| INV-TEL-26 | Reliable updates are never silently discarded while claiming continuity; expired/mismatched cursors yield explicit `reset`/`gap` and a new snapshot | [ARCH] (MVP §16 L1159, L1175, L1177) | CT-TEL-35 |
| INV-TEL-27 | Scope is revalidated on every connection and ticket refresh; cursors and discovery are never authorization | [ARCH] (MVP §16 L1145, L1175, L1181) | CT-TEL-36 |
| INV-TEL-28 | No unauthenticated raw-UDP feed; fast sessions require authenticated tickets, origin validation, bounded sessions, prompt revocation and verified unreliable-datagram support | [ARCH] (MVP §16 L1189) | CT-TEL-37 |
| INV-TEL-29 | Only disposable current samples travel as datagrams; snapshots, dictionaries, resets, assignments and control stay reliable | [ARCH] (MVP §16 L1189) | CT-TEL-38 |
| INV-TEL-30 | Fast-channel loss or overload never starves reliable delivery or S3; channels have separate queues and reservations | [ARCH] (MVP §16 L1173, L1177; MVP §18 L1314) | CT-TEL-39 |
| INV-TEL-31 | Telemetry collection and encoding never run in request-processing or I/O completion callbacks; no per-I/O network message, TiKV mutation or contended global counter | [ARCH] (MVP §16 L1085, L1137, L1141) | CT-TEL-40 |
| INV-TEL-32 | The empty core starts no collector, capture or discovery and sends no unsolicited telemetry; footprint reporting needs no CP-006/CP-020/30 Hz/DOCA | [ARCH] (MVP §3 L189; ADMIN §1.2 L52; MKT §1 L31; CPD §1 L39) | CT-TEL-41 |
| INV-TEL-33 | Attestation/admission state travels only on the reliable path and is never a 30 Hz source; claim classes stay separate in audit and telemetry | [ARCH] (MVP §16 L1095; MVP §3 L262, L280) | CT-TEL-15 |
| INV-TEL-34 | KMS metrics use bounded labels without key IDs; key IDs appear only in access-controlled audit | [ARCH] (MVP §16 L1097) | CT-TEL-16 |
| INV-TEL-35 | Vendor observations keep source timestamps, cadence, gaps and counter identity; unknown tenant attribution stays system-only | [ARCH] (MVP §16 L1107; NVI §2 NVI-03 L35) | CT-TEL-42 |
| INV-TEL-36 | Instrumentation never creates a second authority or changes an outcome; export failure never fails the request | [ARCH] (PDE §5 L121) | CT-TEL-19 |
| INV-TEL-37 | Plugin logs, traces and metrics are untrusted, bounded, namespace/bucket-private outputs restricted to approved metric names | [ARCH] (PDE §5 L123; MKT §9 L408; MKT §14 L675) | CT-TEL-14 |
| INV-TEL-38 | Development captures are labelled, stay in the authorized artifact store and are never uploaded automatically | [ARCH] (PDE §5 L123; ADMIN §9.5 L338) | CT-TEL-43 |
| INV-TEL-39 | SSH/OS actions during a core outage are reconciled into host audit with original source and timestamps and an import-order sequence | [ARCH] (ADMIN §3 L106; ADMIN §9.5 L340; PCFG §7 L199) | CT-TEL-44 |
| INV-TEL-40 | Optional consumer failure never discards mandatory audit or starves quorum/repair; CP-006/CP-020 failures never substitute lossy samples for the reliable stream | [ARCH] (MVP §16 L1087; MVP §18 L1331) | CT-TEL-11, CT-TEL-39 |
| INV-TEL-41 | Compaction and footprint tuning never discard required security records or acknowledge unaudited mutations | [ARCH] (MVP §3 L206; ADMIN §1.2 L54; COV §3 L87; CPD §6 L261) | CT-TEL-09 |
| INV-TEL-42 | Disabling a binding, provider or package never erases completed audit | [ARCH] (MVP §20 L1511; MKT §4 L165) | CT-TEL-12 |
| INV-TEL-43 | Every administrative mutation, including rejected privilege escalation, is audited with old/new revisions, actor/service identity, target scope, effective permissions, idempotency/operation ID and outcome | [ARCH] (ADMIN §3 L106) | CT-TEL-17 |
| INV-TEL-44 | Development mode, its epoch and any signature bypass are explicit in every deployment and test record [ARCH] (MVP §3 L250; MVP §4 L310); every audit event produced in that mode also carries mode and epoch [PROPOSED] | [ARCH] / [PROPOSED] as marked | CT-TEL-18 |
| INV-TEL-45 | The root trace ID of an external request equals its `RequestId`; a client-supplied `traceparent` is never adopted as the trace ID | [PROPOSED] (SEAM-07 INV-S3-40) | CT-TEL-01 |
| INV-TEL-46 | No baggage or free-form context crosses a service boundary in `TraceContext` | [PROPOSED] | CT-TEL-02 |
| INV-TEL-47 | Every emitted metric name is registered in `metrics.v1.toml` with type, unit, labels and scope; unregistered names do not compile | [PROPOSED] | CT-TEL-20 |
| INV-TEL-48 | Every live frame carries schema version, scope binding, topology revision, measurement interval, observation source, coverage/freshness and publication time | [ARCH] (MVP §16 L1111, L1161, L1191) | CT-TEL-23 |
| INV-TEL-49 | A partition produces visible stale/gap state and snapshot recovery, never a claimed delivery guarantee | [ARCH] (MVP §18 L1314; MVP §16 L1159) | CT-TEL-35 |
| INV-TEL-50 | Access-log export output is excluded from its own input (no recursive logging), and mandatory audit is independent of owner-controlled export | [ARCH] (COV §6 L186; FPC §7 L139; FUTURE-FEATURES FF-024 L200) | CT-TEL-45 |
| INV-TEL-51 | Internal fast batches and checkpoints are namespace-authenticated: a section is accepted only for a namespace covered by the sender's admitted identity and only for producers in that namespace's installed descriptor | [ARCH] namespace-authenticated (MVP §16 L1193); mechanism [PROPOSED] | CT-TEL-54 |
| INV-TEL-52 | Load reports, routing hints and telemetry never change membership, epoch or writer authority; unknown or stale load telemetry never makes a worker appear idle | [ARCH] (MVP §12 L892, L973) | CT-TEL-34 |
| INV-TEL-53 | An audit batch signature binds the batch content, the signing certificate and the sealing time (`seal_input`), and is valid only from the `svc` leaf of its stream's registered sealer role on the sealing node (`storage` for T1/T2, `agent` for J1, (0.8) `kms` for K1); a signed batch stays verifiable after its leaf expires from the certificate chain carried in its stream, judged at `sealed_unix_ns`; an unsigned or time-unqualified batch is never reported as a full pass | [PROPOSED, 0.5] | CT-TEL-10, CT-TEL-58 |
| INV-TEL-54 | Every audit kind code is registered once in the single registry `audit-kinds.v1.toml`, inside its domain range, and never reused; an event's bytes are written as the deterministic prost encoding of `audit-event.v1.proto` (a reader keeps another valid form as it got it, §3.5 "Encoding"), carry the kind as a code only, number their `details` member by that code, stay within 12 KiB (`details` 6 KiB), and are stored, sealed and forwarded as the exact bytes, never a re-encoding | [PROPOSED, 0.10] | CT-TEL-60 |
| INV-TEL-55 | An `rpc.request.rejected` event names nothing of the refused request beyond its `RequestId`: its whole envelope, not only `details`, carries no tenant, namespace, bucket, object or key identifier of either side and no capability, permit or token byte; its stream and target scope are `Node`; a forged peer's claimed `NodeId` is marked unverified (`peer_verified = false`) and never names a `system` actor or a fold key (§3.5, §3.7) | [PROPOSED, 0.15] | CT-TEL-61, CT-TEL-64 |

## 5 Versioning and compatibility

| Artifact | Version carrier | Compatible change | Incompatible change | Unknown handling | Tag |
|---|---|---|---|---|---|
| Log record | `schema: nvstx.log.v1` | Add optional fields | Rename/remove/retype fields | Readers ignore unknown optional keys | [PROPOSED] |
| Audit envelope | `schema_version`, protobuf field numbers | Add optional fields with new numbers; add kinds | Reuse field numbers; change digest input | A reader that meets an unknown **required** feature flag in `details` rejects verification of that event and reports it, never strips it; unknown kinds are kept verbatim | [ARCH] reject unknown required (MVP §4 L333, MVP §4 L349); mechanism [PROPOSED] |
| Audit kinds | registry code | Append | Reuse a code | Unknown code rendered as `unknown(<code>)`, retained | [PROPOSED] |
| Audit batch | layout version in stream head | New layout version for new streams; old batches stay verifiable forever | Changing an existing batch | Verifier refuses unknown layout versions (alarm) | [PROPOSED] |
| Metric registry | `metrics.v1.toml` version + names | Add metrics, add enum label values | Rename, change type/unit/labels | New metric names never reuse old ones; deprecated names kept one minor version | [PROPOSED] |
| Trace context | `version` byte | Use reserved flag bits with a negotiated feature | Layout change | Unknown version: start a new root with a link to nothing; count `nvstx_tel_trace_context_rejected_total` | [PROPOSED] |
| NVTB/NVTC/NVTF frames | magic + `version` byte | New entry kinds/levels (receivers skip unknown kinds via fixed 32-byte entry size), new flag bits | Header layout change (new version) | Unknown version or entry kind: discard that frame/entry and count it; never guess | [PROPOSED] |
| Snapshot/SSE/assignment/session JSON | `schema` / `schema_revision` | Add optional fields and event types | Removing fields; changing semantics | Clients ignore unknown event types; unknown **required** `schema_revision` → client resets and reports `TEL_SCHEMA_UNSUPPORTED` | [PROPOSED] |
| Fast session | `hello.schemas[]` negotiation | Publisher picks the highest common | - | No common schema → close `0x0109` | [PROPOSED] |

[ARCH] Profile identity, claim coverage and capability negotiation are exposed in telemetry from M1, and
namespace/profile/generation propagate through telemetry paths (MVP §4 L345, L349; CONF §1.3 L71).
[ARCH] The coverage manifest maps stable feature IDs to event schemas and tests (ADMIN §10 L374; COV §3
L73); every TEL schema gets a coverage-manifest entry [PROPOSED]. `SEAM_VERSION` in
`nv-stx-telemetry` tracks this document's version; any change to §3 layouts, the registries or an
invariant bumps it (§13).

Migration [PROPOSED]: a new frame version is deployed publisher-first (publishers accept both versions
from collectors for one release), then collectors; consoles negotiate per session. Audit layouts never
migrate in place: a stream rolls to a new layout at a sealed batch boundary and records the switch as a
`tel.audit.layout_changed` event.

## 6 Failure semantics

Proposed SEAM-20 codes (`schemas/errors/tel.v1.toml`, SEAM-20 §3.4 domain `0x12`) [PROPOSED]:

(0.11) `schemas/errors/tel.v1.toml` exists and registers only `TEL_AUDIT_RESERVE_FULL`, as ordinal 1 at its table
position. Its `ErrorKind` is `resource_exhausted` and its `RetryClass` is `after_change`, with effect `none` (the
tier is checked before any side effect, §3.7) (SEAM-20 §3.6). The J1 writer raises it from WP-D0-05 S4c-2. Every
other row below waits until this seam states its kind and its `RetryClass` name, which replace the free-text
"Retryable" cell. Each such code then takes its code position in the table as its ordinal, counting codes and not
rows, so a row naming three codes (`TEL_TICKET_INVALID`, `_EXPIRED`, `_REVOKED`) gives three consecutive ordinals (a
partial domain, as SEAM-21's). The table is append-only: a code added later goes in a new row at its end and takes the
next free ordinal, so no position, and no ordinal, ever moves.

| Code | Meaning | Retryable | S3 mapping | Management / stream mapping |
|---|---|---|---|---|
| `TEL_AUDIT_RESERVE_FULL` | Audit reserve at mutation or recovery floor (name as already seeded in the SEAM-20 registry). Export, retention-approved compaction or operator action relieves the reserve | kind `resource_exhausted`, `RetryClass` `after_change` (0.11; registered, TEL ordinal 1) | `503 ServiceUnavailable` (SEAM-07 OD-S3-16) | SEAM-20 §3.21 (`resource_exhausted` / `TEL_AUDIT_RESERVE_FULL`), HTTP 503 (OD-TEL-21) |
| `TEL_AUDIT_UNAVAILABLE` | Required audit cannot be durably admitted (spool/journal I/O error, MD unavailable and spool unusable) | yes | `503 ServiceUnavailable` | `503` |
| `TEL_AUDIT_SINK_UNQUALIFIED` | Configuring audit delivery to a sink without durable acknowledgment. Raised by CP-006 sink configuration when an audit (P2/R2) sink has no durable acknowledgment, which covers an OTLP metrics sink and a vendor export (CT-TEL-11); refused before anything is stored | kind `validation_failed`, `RetryClass` `no`, effect `none` (1.0, lane nv-stx3; TEL ordinal 3 at its code position; its `tel.v1.toml` entry lands with the first code that raises it, the CP-006 slice) [PROPOSED] | - | `422` |
| `TEL_AUDIT_VERIFY_FAILED` | Digest/signature/sequence check failed | no | - | query item `verified:false` + alert |
| `TEL_SCOPE_DENIED` | Caller lacks scope (rendered per AUZ non-disclosure rules) | no | - | `403`/`404` per SEAM-14 |
| `TEL_SCOPE_FIELD_REJECTED` | S3 field in a system-scope record | no (bug) | - | record dropped, counted, alert |
| `TEL_CURSOR_INVALID` | Malformed cursor | no | - | `400` |
| `TEL_CURSOR_RESET` | Cursor outside the replay ring or epoch changed (name as already seeded in the SEAM-20 registry, class `stale_generation`) | `refresh` (new snapshot) | - | SSE `reset` |
| `TEL_TICKET_INVALID`, `TEL_TICKET_EXPIRED`, `TEL_TICKET_REVOKED` | Fast-session ticket problems | refresh | - | close `0x0101`/`0x0102`/`0x0103` |
| `TEL_ASSIGNMENT_STALE` | Batch/datagram under a non-installed generation | no | - | dropped, counted |
| `TEL_SCHEMA_UNSUPPORTED` | Unknown required schema/frame version | no | - | close `0x0109` / client reset |
| `TEL_FAST_CHANNEL_UNAVAILABLE` | UDP blocked, no unreliable datagram support, no QUIC stack | no | - | 1 Hz continues; status shows fast unavailable |
| `TEL_CARDINALITY_LIMIT` | Series budget exhausted | no | - | `__overflow__` label, counted |
| `TEL_EXPORT_BACKPRESSURE` | Export spool full for P1/P3/P4 | yes | - | gap counted; never affects P2 |
| `TEL_FEATURE_NOT_INSTALLED` | CP-006/CP-020 not installed | no | - | ADMIN `feature_not_installed` [ARCH] (ADMIN §1.1 L42) |

| Failure | Behaviour | Tag |
|---|---|---|
| MD unavailable during a namespace mutation | The mutation cannot commit, so its T1 audit cannot either; the mutation fails (MD quorum rule). Events not tied to MD (authentication failures) go to the S1 spool and are forwarded later | [ARCH] stop mutations on quorum loss (MVP §6 L500); spool [PROPOSED] |
| Node spool disk failure | A1 events that need the spool fail with `TEL_AUDIT_UNAVAILABLE`; the node reports not-ready for audited mutations; reads that need no A2 audit continue | [ARCH] no undurable acknowledgment (ADMIN §1.1 L36); readiness [PROPOSED] |
| Crash after spool fsync, before forwarding | Forwarder resumes from its MD cursor; `event_id` dedup prevents duplicates | [PROPOSED] |
| Crash between A2 begin and completion | Sealer marks the begin record `interrupted` after the request's maximum lifetime | [PROPOSED] |
| Sealer crash | R0 retained until sealed (outbox consumer not acknowledged); restart resumes from the last sealed batch; batch sequence and chain continue | [PROPOSED] |
| R2 sink outage | CP-006 retries with bounded backoff; R1 retained; reserve tiers apply if retention pressure grows; evidence collection continues | [ARCH] (CPD §3 L129; MVP §16 L1195) |
| Audit reserve at floor | §3.9 tiers | [ARCH] explicit behaviour required (MVP §16 L1195); tiers [PROPOSED] |
| Core unavailable (development) | Console reports disconnected/stale; SSH/OS actions recorded in OS audit, reconciled later | [ARCH] (ADMIN §9.5 L340; PDE §4 L74) |
| Fast publisher failure | §3.25 takeover; 1 Hz continues; affected shard shown degraded | [ARCH] (MVP §16 L1147; MVP §18 L1315) |
| Baseline service failure | Standby takes the lease, new epoch, `reset` + snapshot; fast sessions continue until their authorization/discovery validity expires | [ARCH] (MVP §16 L1151, L1175; MVP §18 L1315) |
| Assignment authority unavailable | No new owners; fast coverage for changed racks incomplete; baseline continues | [ARCH] (MVP §16 L1147) |
| All fast traffic dropped | Complete one-second state continues independently; reliable recovery is complete when every fast packet or a rack publisher is lost, subject to source reachability | [ARCH] (MVP §18 L1314; MVP §23 L1686) |
| Combined-profile DPU loss | Ingress, storage/transform capacity, the telemetry publisher and any metadata members are lost together; surviving-capacity and recovery budgets model the joint event (CT-TEL-48) | [ARCH] (MVP §3 L236; MVP §18 L1317) |
| Optional observability degraded (vendor adapter, export sink) | Gaps visible; mandatory audit, reliable delivery and billing contracts unaffected | [ARCH] (NVI §4 L148; NVI §6 L176) |
| Management failover | Audit, idempotency and convergence hold; billing reconciliation tolerates lossy telemetry | [ARCH] (MVP §18 L1344) |
| UDP blocked or browser lacks datagrams | 1 Hz view continues; fast channel shown unavailable; reliable-only session never advertised as fast | [ARCH] (MVP §16 L1189) |
| Network partition | Visible stale/gap state and snapshot recovery, not a delivery guarantee | [ARCH] (MVP §18 L1314) |
| Collector restart | New `boot_seq`; counters restart as a new series; replay window lost beyond acknowledged checkpoints → explicit gap | [ARCH] reset handling (MVP §16 L1133); [PROPOSED] window |
| Counter slot table full | Overflow slot per `(ns, class)`; `nvstx_rack_counter_overflow_total` | [PROPOSED] |
| Export sink outage | Bounded spool and resumable export; P1/P3/P4 gaps counted, P2 never dropped | [ARCH] (MVP §16 L1195; CPD §3 L129) |
| Clock unqualified (fsp01 after reboot) | Ordering unaffected (sequences); cross-machine age `unknown`; tickets may appear expired, so the lab rule "set the card clock from the host after reboot" is a precondition | [PROPOSED]; fact (brief §6) |

[ARCH] Tests never accept a connection failure or empty response as authorization or correctness
evidence (CHECK §H3 L74): a telemetry or audit test that receives nothing reports `NO DATA`, not a pass
(COV §2 L62).

## 7 Security and isolation

| Rule | Tag |
|---|---|
| Namespace views, publisher caches, replay rings, credentials and streams are isolated per scope; no shared customer-data cache, no inference of foreign activity by subtraction; cross-namespace live views are not permitted | [ARCH] (MVP §16 L1181; CONF §9 L345) |
| The platform infrastructure role may use a separate privileged endpoint (`S/observability/racks`) for physical inventory and hardware totals, with no object names, namespace-attributed traffic or customer metadata; shared NIC totals are never apportioned to namespaces by guesswork | [ARCH] (MVP §16 L1181; ADMIN §9.3 L304) |
| Customer placement/traffic drill-down requires explicit per-namespace authorization (`mgmt:namespaces.observability.racks.drilldown`, separate from `mgmt:namespaces.observability.racks.read`; the physical view `S/observability/racks` is `mgmt:system.observability.racks.read`) | [ARCH] (MVP §16 L1181); action names [PROPOSED], requested for SEAM-14 `actions.v1.json` in the SEAM-14 §3.9 grammar `mgmt:<resource-path>.<verb>` |
| Audit read actions: `mgmt:system.audit.list` and `mgmt:system.audit.export` (`/v1/system/audit`, SEAM-17 operation family `system.audit.*`), `mgmt:tenants.audit.list` and `mgmt:tenants.audit.export` (`/v1/tenants/{tenant_id}/audit`), `mgmt:namespaces.observability.audit.list` and `mgmt:namespaces.observability.audit.export` (namespace observability audit route, path for SEAM-17); system audit omits customer payloads and customer drill-down requires explicit namespace scope; raw evidence and device identifiers need a separate grant (`mgmt:system.admission.evidence.read`, or the name SEAM-14 registers) | [ARCH] (ADMIN §4 L152; MVP §16 L1095); action names [PROPOSED], requested for SEAM-14 `actions.v1.json` in the SEAM-14 §3.9 grammar |
| Every multi-tenant data structure in this seam (counter slots, publisher views, replay rings, spools, export queues, span rings) carries its scope; any cross-scope read is a bug caught by namespace-separation conformance tests | [ARCH] (MVP §6 L413; CONF §13.2 L499) |
| Recovery/integration isolation: namespace-scoped audit and export streams; no tenant access to another namespace's retained records | [ARCH] (MVP §6 L422; MVP §18 L1300) |
| Source-address audit data may come from a trusted PROXY protocol listener of approved frontends only and never selects namespace or authentication authority | [ARCH] (MVP §12 L828) |
| Sensitive tenant diagnostics are kept separate from physical health counters | [ARCH] (MVP §4 L345) |
| Telemetry, audit, metrics, traces and stream frames are protected in transit: SSE over the authenticated management TLS listener; WebTransport (TLS 1.3 inside QUIC); internal NVTB/NVTC over mTLS with admitted service identities (SEAM-13); reliability never overrides trust or expiry | [ARCH] authenticated encrypted streams (CONF §12 L455); internal transport [PROPOSED] |
| KMS PQ claims cover key management only and never upgrade telemetry to PQ; no PQ operation per telemetry frame | [ARCH] (MVP §10 L730, L740; MVP §16 L1097) |
| TLS-session evidence is kept in scoped audit; transient session identifiers are never a storage decryption dependency | [ARCH] (MVP §10 L738) |
| Classical authentication and hybrid confidentiality are reported as separate properties in telemetry and audit | [ARCH] (MVP §10 L726-L728) |
| Device evidence, software authorization and service identity are exposed as separate items | [ARCH] (MVP §3 L280) |
| NVIDIA evidence covers only documented device claims; TiKV/PD, management, telemetry, backup and verifier processes gain no hardware attestation by running on an admitted card, and telemetry never reports them as attested | [ARCH] (MVP §3 L260) |
| Telemetry distinguishes trusted confidential-service measurements, device-attested measurements and ordinary infrastructure observations; console telemetry carries source coverage and a confidentiality class | [ARCH] (CONF §9 L347; CONF §12 L456) |
| Confidential production allows no configurable plaintext log destination, unrestricted debugger, profiler or memory dump; sensitive aggregation runs in a confidential LB or customer-authorized consumer, and an ordinary publisher never assembles readable object-level tenant views (C-stage) | [ARCH] (CONF §5.6 L247; CONF §9 L341) |
| Names, URLs, credentials, SIDs, query terms, content samples and sensitive key references are kept out of provider logs | [ARCH] (CONF §9 L343) |
| Prompt/query text, sensitive embeddings and denied source identities stay out of general telemetry (future FP packages) | [ARCH] (FPC §4.2 L74) |
| Plugin self-reported usage and metrics are advisory; billable usage never comes from telemetry | [ARCH] (ADMIN §7 L233) |
| Captured build provenance, compiler output, plugin logs and traces are untrusted data even when phrased as instructions (applies to pdk-mcp and agent tooling) | [ARCH] (PDE §5 L105, L123) |
| A development target makes no production integrity or private-key-secrecy claim; reproduction bundles strip secrets | [ARCH] (MKT §11 L549; PDE §3 L66) |
| Debug/fault controls need explicit development authority and record target and effects; tools and agents receive no hidden database, key or namespace privileges | [ARCH] (MKT §17 L768) |
| Both trust classes keep per-namespace audit and backup exports private; sensitive audit records are a confidential protected-asset class | [ARCH] (CONF §1.2 L50; CONF §2 L86) |
| Evidence, policy decisions, issued-credential/key-reference and revocation receipts stay in namespace-private audit; secret keys, confidential query parameters, plaintext key material and unnecessary identifying evidence never go to provider or public telemetry | [ARCH] (CONF §5.7 L282; COV §9 L220) |
| Provider-accessible logs, crash artifacts and snapshots contain no test plaintext or key canaries outside the declared boundary (C3 exit; CT-TEL-04 uses the same canary method from DEV-1) | [ARCH] (CONF §14 C3 L559) |
| Placement hints are sensitive namespace metadata and never appear in the shared catalog, public responses, shared diagnostics or another namespace's cache | [ARCH] (MVP §12 L882) |
| Authentication-provider credentials and evidence are redacted from diagnostics | [ARCH] (MKT §9 L438) |
| Billing and usage exports never include object names or content by default; CP-023 billing reuse never discloses contents, names or private query/index state; no list count, cursor, error, log or billing export leaks another scope's data | [ARCH] (MKT §13 L669; CONF §5.6 L245; CPD §6 L269) |
| Global routing and metering use opaque or permitted aggregates | [ARCH] (AI-DATA-FACTORY-FEATURE-GAPS §5 L282) |
| Management actions require authenticated TLS, explicit target scope and audit; administrative authority gives no raw cross-namespace data access | [ARCH] (CONF §5.6 L241; FUTURE-AI-DATA-CENTER-PLAN §3 L48) |

What must never cross this seam: S5 values (§3.2), customer content in shared or system telemetry,
foreign-namespace identifiers, authority (no telemetry value grants, revokes, bills or configures), and
unlabelled development captures.

## 8 Performance and resource budgets

| Budget | Value | Tag |
|---|---|---|
| Idle empty host | ≤ 1 wakeup/s average and ≤ 1 MiB/day core-attributable writes over 24 h, including logs and audit; ≤ 0.1 % of one core; zero unsolicited external traffic unenrolled | [ARCH] (MVP §3 L198-L200) |
| Empty-host state | ≤ 16 MiB for identity/configuration, installation journal, audit and logs with explicit reserves/compaction | [ARCH] (MVP §3 L197) |
| Fast channel | 30 Hz sampling and publication, p95 ≤ 100 ms and p99 ≤ 200 ms interval-end to receipt on the qualified management network, late after 3 intervals, stale > 500 ms | [ARCH] proposed targets (MVP §16 L1161, L1167) |
| Baseline | 1 Hz, p95 ≤ 1 s, late after 2 missed, stale after 5 s | [ARCH] (MVP §16 L1167) |
| Example load | One namespace active on 64 storage nodes: up to 1,920 fast source samples and 64 reliable checkpoints per second unbatched, before ingress, mirrors and fan-out | [ARCH] (MVP §16 L1171) |
| Egress | ≈ `C × (30 × Σ F_i + B)` bytes/s plus control/per-datagram/protocol overhead, for `P` publishers, mean fast-frame bytes `F_i`, baseline size `B`, `C` consoles; ≈ `P` WebTransport sessions plus one reliable connection per namespace and console, counting real ingress nodes | [ARCH] (MVP §16 L1171) |
| Reliable replay storage | ≤ `60 × B` plus indexes and control events per scope; fast sessions keep only a bounded current window | [ARCH] (MVP §16 L1171) |
| Ceilings | Per-publisher and per-console frame-byte, session, private-memory and network ceilings, with storage/quorum and reliable-delivery reserves intact; reconnect backoff bounded | [ARCH] (MVP §16 L1173) |
| Shared collectors | Batch scoped records; no daemon, timer or node-wide stream per dormant namespace; sharding distributes rather than multiplies collection work | [ARCH] (MVP §16 L1171) |
| Development budget | Includes audit reserve, reliable 1 Hz service and local 30 Hz publisher in the whole-stack fit | [ARCH] (MVP §3 L230) |
| Progress under load | Metadata/commit/audit progress stays available under TLS bursts, transforms or console fan-out through per-service limits and bounded backpressure | [ARCH] (MVP §3 L234) |
| Proposed per-process ceilings (measured in M0, then frozen) | CP-020 publisher ≤ 1 core-equivalent and ≤ 256 MiB RSS per LB BlueField at the declared M1 view size; collector ≤ 5 % of one core per node; sampler ≤ 1 % of one core per data-service process; CP-006 ≤ 0.5 core and ≤ 256 MiB | [PROPOSED] (measure in M0, "telemetry/session budgets" are M0 exit evidence, MVP §21 L1570) |
| Hook overhead | Measured empty/metadata-hook overhead is M0 exit evidence; span/metric emission per hook call stays bounded and batched | [ARCH] (MVP §21 L1570) |

[ARCH] Telemetry and session budgets must be measured with worst-case rack pairs/classes, per-producer
provenance and node drill-down rather than assuming sparse frames (MVP §16 L1173), and the 64-node
telemetry/session/coverage budgets are M3 exit evidence (MVP §21 L1573).

**Measurement and reporting rules.** Performance and qualification evidence built from this seam's counters
follows these rules [ARCH] as cited; they fix which byte basis and which counters a published number may use:

| Rule | Source |
|---|---|
| The primary write metric is acknowledged durable logical bytes/s and the primary read metric is verified logical bytes delivered to the client; physical disk bytes, network bytes, data reduction, CPU and memory are reported alongside | MVP §18 L1212 |
| Throughput is measured with the selected encryption, reduction, authorization and redundancy policy enabled | MVP §18 L1212 |
| A path with required decrypt/decompress buffers is never reported as universally zero-copy; native execution alone does not establish zero-copy | MVP §18 L1235; MKT §12 L596 |
| The first tuning target is at least 80 % of the independently measured narrowest-stage throughput for a declared large-object workload (a diagnostic target); per-stage measurements, remaining bottlenecks and total application overhead are published | MVP §18 L1239 |
| Useful throughput ≤ min(media, network, protected transform, memory-traffic, metadata/commit, frontend/client budgets); budgets are normalized to useful client bytes; raw wire, compressed physical and logical deduplicated bytes are different quantities (the `ByteBasis` split, §3.16) | CONF §10 L361-L363 |
| Cold-cache and highly restricted ACL LIST/query cases are reported separately, never averaged away | MVP §18 L1264 |
| Routing comparisons report end-to-end throughput/p99, scheduler and TLS costs, encoded fetch versus logical relay bytes, source disk work and fairness | MVP §18 L1306 |
| Aggregate load-balancer NIC/DRAM/TLS saturation, aggregate scaling with many connections and the single-connection ceiling are measured explicitly | MVP §18 L1308, L1310 |
| No speedup claim from owner locality alone or from a benchmark that omits frontend capacity, rack uplinks, connection skew, TLS termination and relay traffic | MVP §23 L1684 |
| The raw/no-transform baseline is measured separately and needs no payload KMS | CONF §13.4 L509 |
| Plugin profiles (disabled, metadata-only, streaming, full-validation, async OCR/vector, derived-GET) are benchmarked separately on BF3/BF4 from one node to 64 storage nodes | MKT §12 L624 |
| Per-idle-namespace overhead, active-worker density, shared-service load, namespace fairness and foreground/repair reserves are measured under many small tenants plus one noisy tenant | MKT §17 L758 |
| BF3 development results are reported separately from BF4 production evidence; a VM result is never a hardware claim | MVP §21 L1573; MVP §18 L1358 |

## 9 Stage applicability

Stages per MVP §21 L1554-L1585 and PDE §7 L139-L154 (brief §7). "fsp01" is the single development BF3
B3220 in lab host fsp01: one card, DOCA 3.5.0098 since 1 November 2026 (operator decision D26), no BF4, no second failure domain, host-exported
NVMe-oF data disk (development only), a DOCA Telemetry Service pod already running under kubelet, and no
time sync (the clock boots more than a year behind until set from the host).

| Stage | Frozen / built / qualified for this seam | Provable on fsp01 | Needs more hardware |
|---|---|---|---|
| **M0** Hardware and SDK feasibility | Freeze v1 of: sensitivity classes, `nvstx.log.v1`, audit envelope/kinds/batch layout and admission classes, metric registry rules and the §3.12 floor, histogram sets, `TraceContext` v1 and W3C mapping, `TrafficClass`/`TransferPurpose`/`ByteBasis`/`CounterKey`, NVTB/NVTC/NVTF layouts, assignment/snapshot/SSE/session schemas, `TEL_*` codes, MD family requests (§13). Pin the WebTransport/QUIC stack and browser matrix (OD-TEL-06) [ARCH] (MVP §23 L1686). Measure "telemetry/session budgets" and empty/metadata-hook overhead [ARCH] (MVP §21 L1570); deliver physical inventory and rack telemetry on BF3 and BF4 [ARCH] (MVP §21 L1570). [PROPOSED; operator decision, 31 October 2026 (D17)]: the M0 deliverable is the single-publisher prototype (WP-M0-14); CP-020 is built in DEV-3 (WP-D3-21); multi-publisher and successor measurements move out of M0 (DEV-4/M1). The BF4 half of the deliverable stays an M0 item and is `NOT_AVAILABLE` until a BF4 is in the lab (operator decision, 31 October 2026 (D8)) | Single-publisher prototype in the single-DPU development profile [ARCH] (MVP §16 L1143), delivered by WP-M0-14 (D17); real 30 Hz sampling cadence and jitter on the A78AE cores; NVTF datagram size against the actual path (workstation → WireGuard → fsp01 → card OOB) or a CLI on fsp01; collector/publisher CPU and memory beside kubelet/OVS/DTS; audit spool fsync cost on the boot NVMe; clock-unqualified behaviour. All of it is BF3-only evidence, reported separately from BF4 (MVP §21 L1573), and the whole-stack fit counts the card's resident kubelet/OVS/DMS/XLIO/DTS | BF4 rack telemetry and budgets (M0 asks for both development targets; `NOT_AVAILABLE` until a BF4 is in the lab, so this half keeps the M0 verdict at HOLD, operator decision, 31 October 2026 (D8)); anything cross-rack. Multi-publisher and successor measurements are no longer M0 work (operator decision, 31 October 2026 (D17)): they are the DEV-4 multi-card tests and the M1 independent-node evidence below |
| **DEV-0** Real foundation | Instrumentation begins in the empty host [ARCH] (MVP §21 L1560): `nv-stx-runtime` subscriber, structured logs, host-journal audit (J1) for enable/claim/package/upgrade/development mode, footprint report, management `mgmt.*` audit with pre-ack ordering; no collectors in the empty profile; then T1 outbox audit for raw object operations through CP-019, S1 spool, sealer, audit queries; protected audit and crash recovery are part of the real storage foundation [ARCH] (CPD §5 L194; PDE §7 L145) | Yes, all of it: zero-plugin host, development enable, PDK registration, CP-014/CP-019/CP-021/CP-013/CP-018/CP-023 slices; restart recovery of journal/spool/sealer; 24-hour idle write/wakeup drift including logs and audit. Disk latency/wear metrics (`nvstx_pf_*`) there measure the host-exported NVMe-oF volume, so they are labelled development-only and cannot qualify the DPU-owned-disk constraint (MVP §1 constraint 3); the audit spool sits on the card's boot NVMe | A DPU-owned data disk before any `nvstx_pf_*` media figure is published as qualification evidence |
| **DEV-1** Developer environment | Causal traces from TLS handshake to S3 response and through the console channel; `D/requests/{id}/explanation`; bounded trace/log queries; development captures with labels; SSH/OS audit reconciliation after core restart [ARCH] (PDE §7 L146; MVP §21 L1561); causal instrumentation is built together with the first developer API and consumer [ARCH] (CPD §5 L195) | Yes. Trace propagation lb → storage over same-card local IPC; native `correlation_id` map with DOCA tasks on the card; OS-side audit source to reconcile must be discovered on the card (OD-TEL-18) | Remote lb → storage propagation over RDMA/TCP between cards |
| **DEV-2** Reference plugin proof | Hook spans, per-hook metrics, `host.emit_metric`/`host.log` limits, scoped audit provenance (package digest, binding generation, hook, lease/job ID) for CP-007/CP-008; an agent diagnoses an injected failure from traces/logs [ARCH] (PDE §7 L147) | Yes | - |
| **DEV-3** Parallel plugin work | CP-006 (OTLP profile, Prometheus mapping, scoped `/metrics`, sinks, alerts, R2 audit delivery) and CP-020 (collectors, publisher, baseline, planner, SSE, sessions) at their M1 scope; CP-005 backup audit/RPO; KMS audit and metrics; verifier admission audit and reliable admission telemetry [ARCH] (PDE §7 L148) | Single node: one publisher, no successor, local IPC collection; SSE + WebTransport to `nv-stxctl`; CP-006 to an OTLP collector run for the session (not the host's other projects); KMS and verifier exercised in the combined development profile only (not the dedicated KMS trust boundary); DTS as a vendor source through a SEAM-26 adapter if selected | Takeover, multi-publisher merge, cross-card checkpoint routing, an R2 sink independent of the cluster |
| **DEV-4** Continuing qualification | Real multi-card failure tests for publisher takeover, baseline failover, rack moves, cross-rack accounting, and reconciliation of canonical vs hardware counters [ARCH] (MVP §21 L1564; MVP §18 L1313-L1315); production qualification restores verified production state and disables debug access, so `dev_forced` tracing and development captures end and production diagnostic restrictions apply [ARCH] (PDE §7 L149) | Counter plumbing with p0↔p1 port loopback traffic only (same-card loopback does not prove remote RDMA, PDE §2 L45) | ≥ 2 cards per rack, ≥ 2 racks, BF4, a switch (fsp01 ports are cabled port-to-port without a switch) |
| **M1** Minimal functional MVP | Dual-channel rack telemetry contracts and a CLI consumer required [ARCH] (MVP §16 L1183; MVP §21 L1580); CP-020 producer sampling/accounting, shard lease/epoch, reliable checkpoint/replay and bounded QUIC/WebTransport publication as the M1 contract, scale in M3 [ARCH] (COV §4 L120); scoped telemetry reconciliation/takeover evidence on multiple independent nodes [ARCH] (MVP §21 L1571); API-B26 observability exports M1 and API-B27 stream/CLI contracts M1 [ARCH] (COV §2 L58-L59); CP-006 baseline [ARCH] (COV §4 L106); full audit of administrative mutations; profile identity and claim coverage in telemetry [ARCH] (MVP §4 L345) | The single-node development profile parts (one publisher, no successor) [ARCH] (MVP §3 L232; MVP §11 L762) | Takeover on independent nodes, 1+1 ingress pools, 3-4-node BF4 replicated storage |
| **M2** Complete storage and security | Qualified telemetry providers and bounded backlog under failed destinations [ARCH] (MVP §21 L1572); CP-006 qualified audit sinks and failure policy [ARCH] (COV §4 L106); EC and direct cuObject traffic classes populated; KMS PQ-profile metrics for `pqc-authenticated-kms` | Sink-outage spool/backlog bounds on one card | EC across racks, direct cuObject clients, dedicated KMS cards |
| **M3** Production and scale | 64-node telemetry/session/coverage budgets, fault and soak tests, distributed telemetry [ARCH] (MVP §21 L1573); API-B26/B27 scale [ARCH] (COV §2 L58-L59) | None beyond regression | 8-64 nodes, real ingress counts, multi-console subscribers |
| M4 (optional, outside this seam's gates) | Graphical console at 30 FPS consuming these contracts; browser paint budgets are not this seam's (OD-TEL-15) [ARCH] (MVP §21 L1574) | - | - |

## 10 Conformance tests

Levels: unit, golden-fixture, real-card (fsp01 or any qualified BF3/BF4), multi-card. [ARCH] Real-card
and multi-card tests run on physical cards; no VM substitutes for integration (MVP §21 L1564; PDE §7
L141). Results use `valid`/`failed`/`NO DATA` (COV §2 L62).

| ID | What | Level | Stage |
|---|---|---|---|
| CT-TEL-01 | S3 and management requests: `trace_id` = `RequestId`; `x-amz-request-id` matches; an inbound `traceparent` becomes a link only | unit + real-card | DEV-1 |
| CT-TEL-02 | `TraceContext` encode/decode golden fixtures; 32-byte size; no baggage path compiles; W3C round trip | golden-fixture | M0 |
| CT-TEL-03 | Compile-fail: S5 types (`NeverEmit`) cannot be passed to log/audit/metric/trace field APIs; DM ID types do not implement `MetricLabelValue` | unit (compile-fail) | M0 |
| CT-TEL-04 | Secret canaries (test passwords, keys, tokens, rkeys, polling credential) injected through every API never appear in logs, audit, traces, metrics, errors, diffs, descriptors, previews, options, fixtures or bundles | real-card | DEV-1, repeated each stage [ARCH] (PCFG §7 L210) |
| CT-TEL-05 | System-scope encoder rejects S3 fields (`TEL_SCOPE_FIELD_REJECTED`); routing logs contain no object names | unit | DEV-0 |
| CT-TEL-06 | `nvstx.log.v1` golden fixtures; record bound; truncation flag; plugin `origin` | golden-fixture | M0 |
| CT-TEL-07 | Disabling CP-006, CP-020, every bucket plugin, or turning log levels to off leaves mandatory audit capture, ordering and sealing unchanged | real-card | DEV-3 |
| CT-TEL-08 | Kill the process between every step of T1/S1/J1 admission; an acknowledged mutation always has its audit event; a mutation whose audit failed was not performed | real-card | DEV-0 |
| CT-TEL-09 | Fill spool/journal to each reserve tier: mutations refused with `TEL_AUDIT_RESERVE_FULL`/S3 503 at the mutation floor, reads continue, recovery actions continue at the recovery floor; no audit event lost; compaction never removes unsealed or unacknowledged R1 | real-card | DEV-0 (journal), DEV-3 (spool) |
| CT-TEL-10 | Batch verification golden fixtures: digest chain, signature, contiguous sequence, outbox completeness; tampering (flip byte, drop event, reorder, replay batch) is detected. Since 0.5 (INV-TEL-53): DENY a batch sealed with a leaf already expired at `sealed_unix_ns`, a batch whose `sealed_unix_ns` was altered after signing, a J1 batch signed by a valid `storage` leaf of the same node and a T1 batch signed by a valid `agent` leaf of the same node; PRESERVE the same J1 and T1 batches signed by their registered roles' leaves verify, and a batch sealed with a leaf valid at `sealed_unix_ns` verifies after that leaf expires, from the chain in an earlier batch of the stream. Since 0.8: DENY a K1 batch signed by a valid `storage` leaf of the same node, and a batch whose leaf's feed entry has `effective_from_ms` at or before its `sealed_unix_ns` although the entry was issued later (backdated compromise), and a batch sealed after the `issued_at_ms` of an entry whose `effective_from_ms` is later than its `issued_at_ms` (judged at `issued_at_ms`, SEAM-13 §3.16 rule 7: never dropped); PRESERVE the same K1 batch signed by the sealing member's `kms` leaf verifies, and a batch sealed before an entry's `effective_from_ms` still verifies (the revocation is reported, not re-judged) | golden-fixture + real-card | M0, DEV-3 |
| CT-TEL-11 | An OTLP metrics sink or vendor export configured for audit is rejected (`TEL_AUDIT_SINK_UNQUALIFIED`); R2 cursor advances only on `Durable`; sink outage keeps R1 and never drops audit | unit + real-card | DEV-3, M2 |
| CT-TEL-12 | Audit and log planes are separate stores with separate permissions; disabling a binding keeps its completed audit | real-card | DEV-2 |
| CT-TEL-13 | Cross-namespace attempts on audit queries, log/trace queries, metrics, exports, support bundles and cursors: each denied case paired with a permitted same-resource case; no counts, cursors or errors leak | real-card | DEV-3, M1 |
| CT-TEL-14 | Plugin worker: unapproved metric name rejected; value bounds; log rate limit; logs marked untrusted; prompt-like plugin log text is not acted on by pdk-mcp | real-card | DEV-2 |
| CT-TEL-15 | Verifier: admission state appears on the reliable channel only, with claim classes separate; no 30 Hz admission source; raw evidence needs the separate evidence grant (`mgmt:system.admission.evidence.read`, §7) | real-card | DEV-3 |
| CT-TEL-16 | KMS: no key ID in any metric label or span attribute; key IDs present only in KMS audit; algorithm/provider decisions audited without secrets | real-card | DEV-3 |
| CT-TEL-17 | Every management mutation (including rejected privilege escalation) produces an audit event with all ADMIN §3 L106 fields | real-card | DEV-0, M1 |
| CT-TEL-18 | Development mode: every deployment and test record carries mode, `development_epoch` and signature-bypass state; every audit event produced in that mode carries mode and `development_epoch` | real-card | DEV-0 |
| CT-TEL-19 | Export failure, span ring overflow or log sink failure never changes an S3 or management outcome | real-card | DEV-1 |
| CT-TEL-20 | Every emitted metric name exists in `metrics.v1.toml`; registry lint (units, suffixes, label domains, scope class) | unit (CI) | M0 |
| CT-TEL-21 | Cardinality: labels never include request/transfer/object/chunk/upload IDs, client IPs or key IDs; overflow to `__overflow__` under a synthetic million-key workload | unit + real-card | DEV-1 |
| CT-TEL-22 | Histogram aggregation across producers equals the histogram of the union; no averaged percentiles in any API | unit | M0 |
| CT-TEL-23 | NVTB/NVTC/NVTF golden fixtures and fuzzing (truncated, oversized, unknown version, unknown entry kind) | golden-fixture + fuzz | M0 |
| CT-TEL-24 | Known-volume transfers for every traffic class: one class per leg, purpose separate, class/purpose rollups never summed, local IPC excluded from within-rack totals | real-card (single node), multi-card (cross-rack) | DEV-3, DEV-4 |
| CT-TEL-25 | Compressed chunk fetch plus expanded relay, replica/EC fan-out, HTTPS and direct RDMA including pulls, retries and partial failures, repair and external backup: canonical vs hardware counters reconcile within their byte bases; no double counted TX/RX; unknown attribution never treated as zero; committed placement aggregates checked against metadata/inventory including dedup, staging and migration copies | multi-card | DEV-4, M1/M2 [ARCH] (MVP §18 L1313) |
| CT-TEL-26 | Missing hardware counters show `unavailable`, never 0; footprint `Unavailable` fields render as such | real-card | DEV-0 |
| CT-TEL-27 | Rate oracle: restart, counter reset, duplicate, missing interval, reordering, epoch nonce change: no negative rate, false spike or false zero; gap yields `GapAverage` | unit (property-based) | M0 |
| CT-TEL-28 | Drop all fast traffic on producer→publisher and publisher→console paths: complete one-second state continues; baseline never derived from datagrams | real-card | DEV-3 [ARCH] (MVP §18 L1314) |
| CT-TEL-29 | Assignment planner: disjoint complete assignment, explicit empty shards, missing producers listed, stability under member add/remove, no cross-rack assignment | unit + multi-card | M0, DEV-4 |
| CT-TEL-30 | Publisher replacement: old-generation and mirror datagrams rejected; producer epochs continue; publisher restart does not reset producer counters | multi-card | DEV-4, M1 |
| CT-TEL-31 | Assignment authority down and all publishers in a rack down: no improvised owner, coverage incomplete, healthy racks continue, whole-rack loss is absence not zero | multi-card | DEV-4 |
| CT-TEL-32 | 30 Hz genuineness: sampler cadence/jitter measured; slower sources flagged; no repeated 1 Hz values; large completion not smeared | real-card | DEV-3, M0 measurement |
| CT-TEL-33 | Rack move: measurements split/fenced at the boundary, ambiguous intervals flagged, history not rewritten | multi-card | DEV-4 |
| CT-TEL-34 | Injected forged or replayed datagrams/batches cannot change configuration, authority, audit, billing or authorization state | real-card | DEV-3 |
| CT-TEL-35 | SSE: snapshot/cursor ordering, replay dedup, expired/forged/mismatched cursor → `reset`, baseline replacement → `reset` + snapshot, partition → visible stale/gap | real-card + multi-card | DEV-3, M1 |
| CT-TEL-36 | Cross-namespace subscription, forged cursor, unauthorized physical-counter access and revocation during both channels | real-card | DEV-3 [ARCH] (MVP §18 L1313) |
| CT-TEL-37 | WebTransport: no ticket / expired / revoked / wrong origin / wrong endpoint / reliable-only session; blocked UDP keeps the 1 Hz view and shows fast unavailable; negotiated datagram limits and MTU changes; connection-consistent QUIC routing through any frontend; publisher replacement and reconnect beyond replay retention | real-card, multi-card for routing/replacement | DEV-3, M1 [ARCH] (MVP §18 L1314; MVP §16 L1193) |
| CT-TEL-38 | Snapshots, dictionaries, resets and assignments never sent as datagrams (capture inspection) | real-card | DEV-3 |
| CT-TEL-39 | Overload the fast channel and the export path: reliable delivery and S3 throughput stay within their reserves; fast backlog ≤ 2 frames | real-card, multi-card at scale | DEV-3, M3 |
| CT-TEL-40 | Per-I/O path inspection: no message, TiKV mutation or contended atomic per I/O for telemetry (perf counters and code review gate) | real-card | DEV-1 |
| CT-TEL-41 | Empty core: no collector, capture, DOCA discovery or outbound telemetry; footprint report works with zero plugins | real-card | DEV-0 |
| CT-TEL-42 | Vendor source adapter: source timestamps, cadence, gaps preserved; unknown tenant mapping stays system-only; no 30 Hz claim from a slower vendor feed | real-card | DEV-3 (when an adapter is selected) |
| CT-TEL-43 | Development capture: label present, stored only in the artifact store, no automatic upload, access-controlled | real-card | DEV-1 |
| CT-TEL-44 | Core killed; SSH restart; OS audit evidence reconciled with original source/timestamps and import-order sequence | real-card | DEV-1 |
| CT-TEL-45 | Bucket access-log export writes into a bucket that is itself logged: no recursion; mandatory audit unaffected by owner export settings | real-card | M2 (FF-024 when built) |
| CT-TEL-46 | 64 storage nodes plus declared ingress/namespaces/subscribers: actual 30 Hz cadence, 1 Hz checkpoints, per-channel latency/age/jitter/coverage, collector/publisher CPU/memory/network | multi-card | M3 [ARCH] (MVP §18 L1313) |
| CT-TEL-47 | Multiple active publishers per rack, simultaneous console subscriptions across racks, local adapter traffic that bypasses S3, A→B RDMA pull reported by the rack-B receiver, merge distinct contributions, reject mirrors, missing vs empty shards, certificate/origin/revocation failures, reconnect storms | multi-card | M1, M3 [ARCH] (MVP §18 L1315) |
| CT-TEL-48 | Lose one physical DPU with all its roles in the multi-node combined profile: surviving telemetry capacity validated | multi-card | M1/M3 [ARCH] (MVP §18 L1317) |
| CT-TEL-49 | Restart an nv-stx-lb member with empty caches and replace it without copying local state: committed objects, quotas, audit evidence (every acknowledged mutation has its `AuditRef`) and persistent writer locks stay correct | multi-card | M1 [ARCH] (MVP §18 L1309) |
| CT-TEL-50 | Raw/no-data-KMS profile with the data-KMS service removed: enrollment/admission, TLS, metadata and audit work; audit persistence encryption is toggled independently of payload encryption and each stream's status reports `encrypted`/`plaintext` truthfully | real-card | DEV-3 [ARCH] (MVP §18 L1342; CPD §6 L275) |
| CT-TEL-51 | Management failover: audit, idempotency and convergence hold; billing reconciliation and invoice finalization are unchanged when all 30 Hz traffic is dropped | multi-card | M1 [ARCH] (MVP §18 L1344; ADMIN §8 L255) |
| CT-TEL-52 | Selected NVIDIA integration: real telemetry cadence, counter reset/deduplication, bounded overhead, loss/replay with the reliable/audit/billing contracts independent; inaccurate, stale and discontinuous clock evidence | real-card | DEV-3 when an adapter is selected [ARCH] (NVI §6 L176; MVP §18 L1360) |
| CT-TEL-53 | Forged/stale security observations, unknown tenant mappings, policy timeout and scope filtering: no role grant, cross-namespace event leakage, retained-data deletion or key release | real-card | DEV-3 when an adapter is selected [ARCH] (NVI §6 L174) |
| CT-TEL-54 | An NVTB/NVTC section for a namespace the collector's admission does not cover, or naming a producer outside the installed shard, is dropped with `reason = scope` and never counted | real-card | DEV-3 [ARCH] (MVP §16 L1193) |
| CT-TEL-55 | Pause and crash the core: console reports loss/not-ready and diagnostic gaps, health is never forged, operation IDs reconcile after recovery | real-card | DEV-1 [ARCH] (PDE §8 L165) |
| CT-TEL-56 | Combined development profile on each declared combined SKU: nv-stx-lb and nv-stx-storage together with real XFS, namespace metadata, the protected logical infrastructure catalog, encryption and both telemetry channel types (fsp01 proves the BF3 B3220 only; BF4 needs its own card) | real-card | DEV-3, M1 [ARCH] (MVP §18 L1317) |
| CT-TEL-57 | Producer epoch persistence (OD-TEL-11): a normal restart of a producer process gives `boot_seq` + 1 with no `reset_seen`, while the same restart after its `producers/<account>/boot-seq` file is removed gives `boot_seq` = 1 with `reset_seen` (and SEAM-25 records a `producer-restart` gap); a leftover temporary file from a crash between write and rename never becomes the counter | unit + real-card | DEV-0 (lb, storage), DEV-3 (CP-020) |
| CT-TEL-58 | Certificate archive retention (0.5, INV-TEL-53): DENY compaction of a chain-carrying R1 batch while a retained batch of its stream references its `sealer_cert_sha256`; PRESERVE compaction of that batch once no retained batch references it; a newly attached R2 sink is delivered from the latest chain-carrying batch at or before its start and verifies every batch it receives | golden-fixture + real-card | M0, DEV-3 |
| CT-TEL-59 | Stage meters and the `nv-stx.stage-meter.v1` line (0.9, §3.12.1, INV-TEL-31). (1) Concurrent `record` calls lose no update, and `peak_depth` keeps the maximum. (2) The writer reproduces the golden lines byte for byte. (3) The parser and the JSON Schema refuse each invalid golden: unknown stage, stage under the wrong `dir`, missing or extra key, negative or fractional number, wrong `schema`, `concurrency` 0, bad `run`. (4) Every one of the 12 stages round-trips. (5) The delta gives the hand-computed rate, utilisation and service rate, and refuses a reset, a `peak_depth` drop, a non-increasing `seq` or `t_ns`, another run and another stage | unit + golden-fixture | DEV-0 |
| CT-TEL-60 | Audit envelope and kind registry (0.10, §3.5-§3.6, INV-TEL-54). (1) The golden vectors of the independent reference `tools/fixture-ref/telemetry/audit_ref.py` (`schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt`; every registered kind, all five outcomes, both modes, all five actor forms, both sources, every field 1-24, unknown kinds, an allowed and a denied S3 read, a pre-parse `s3.access.denied` with action 0, and an unknown-key `s3.access.denied`, `s3-access-denied-unknown-key`: anonymous actor, the endpoint's namespace stream and target scope with no resource, the operation's code, `AUZ_CREDENTIAL_UNKNOWN`; 0.10 R4b, R5) decode to the reference's fields, keep their exact bytes, render the kind (`unknown(<code>)` for an unknown code) and re-encode byte for byte; a vector carrying a member the reader does not define never re-encodes to its bytes. (2) DENY each refusal, PRESERVE its paired golden: event over 12 KiB, `details` over 6 KiB, truncated bytes, `schema_version` 2, each required field missing (`event_id`, `kind_code`, `stream`, `occurred_unix_ns`, `clock`, `clock.state`, `source`, `actor`, `target`, `action` 0, `outcome`, `mode`, `details` of a kind that defines them), action 0 on `s3.access.allowed` and on a pre-parse `s3.access.denied` whose outcome is not `denied`, action 0 with a `denied` outcome on a kind whose row has no `action_zero` (`s3.access.allowed`, paired with the pre-parse `s3.access.denied` it differs from only by kind; `mgt.local_only.refused`), a repeated field (`kind_code`, `actor`; `stream.scope` one level down), two members of one oneof (`actor`), a free-text denial reason, a zero or short `event_id`, a node-root uid ≠ 0, a local-peer uid 0, a node scope without its ID, a `details` member not numbered by the kind (defined or not), an empty `details`, an outcome outside the five values (`accepted_async`, none), a mode outside the two forms (none, `signature_policy` 0 or 3), a development epoch 0, a renewed secret generation 0, a field key above `u32::MAX`, a varint over 64 bits (the field walk's unit test also accepts the largest key and `u64::MAX`). (3) The encoder refuses the same, size first. (4) `cargo xtask codegen --check` and the generator's tests refuse a duplicate code, a code outside its declared range or with NNNN 0, a domain above 0x1FFF, a name off the grammar or outside its range, a duplicate name, a reused `[[reserved]]` code or name, an open column value and an `action_zero` other than `pre-parse-denial` on a `.denied` kind, each with a paired valid row; the reference's `--lint` checks the registry against the `.proto`'s `details` members. (5) A decoded event's `Debug` names the kind and lengths and carries no byte and no decoded string value of any golden. (6) The codec's singular-field table equals the `.proto`'s message structure at every level reached from `AuditEvent` (message-typed fields, oneof flag). `python3 -I tools/fixture-ref/telemetry/audit_ref.py --check` (the reference decodes every vector and regenerates the file byte for byte) is run by the lane and recorded in evidence, not by CI yet; in CI the Rust test holds the codec to the committed vectors | unit + golden-fixture | DEV-0 |
| CT-TEL-61 | No foreign identifiers in `rpc.request.rejected` (0.15, INV-TEL-55). For each of the five reasons, a draft built from a request carrying a tenant, namespace, bucket, object key and capability, permit and token bytes is encoded; the whole event's bytes contain none of those identifiers or bytes (DENY), and the reason, the peer `NodeId` and both `RequestId`s are found (PRESERVE). The codec mirror defines no other `details` field, so a producer cannot write one, and a repeated `details` field is refused (`Malformed`). The codec refuses this kind with a non-`Node` stream or target scope, a target resource, an outcome other than `denied`, no `request_id`, a `reason`, `diff`, `revisions`, `effective_permissions` or `extension`, an `operation_id` or `idempotency_digest`, no `details`, `folded` 0, reason 0, a verified peer without its `NodeId`, `action` 0, a `system` actor for `forged_peer` or for an unverified peer, a `local_peer` actor for a verified peer, and an `anonymous` actor, each paired with a valid record (golden-fixture cases `refuse-rejected-*` of CT-TEL-60's vectors). The `AuditRef` codec's unit tests hold the 128-byte bound (the largest form fits; one byte over is refused) and its refusals, each paired | unit + golden-fixture | DEV-0 (X10a codec; X10b producer) |
| CT-TEL-62 | Spool segment durability (0.15, §3.7 S1, §3.8): `fdatasync` per (node, boot) segment, directory `fsync` at segment creation. `admit` resolves only after the `fdatasync` that covers its frame; the first `admit` on a new segment resolves only after the directory `fsync` (fault-injected rename and directory-`fsync` ordering); frame seqs are gap-free across group commits and segments (the first segment's header is seq 1, each header's `created_seq` is its frame's seq, and an event's `AuditRef.spool.seq` is its frame's seq, §3.8 "The spool segment"); `boot` comes from `boot-seq`, and a restart opens a new segment; a torn tail is truncated; mid-file corruption makes the spool `ReadOnly`, which refuses `admit`; an injected `fdatasync` error fails every pending future, never `Ok`; `stop` resolves every outstanding future. (Revision 2, MED-1) **No position reuse after a `boot-seq` reset:** DENY: with segments of boot 7 on disk, `boot-seq` removed (so it restarts at 1), the spool opens at boot 8, never 1, and no new `AuditRef` equals one issued before; a segment name that already exists is never replaced (a pre-created file at the new segment's name gives `EEXIST` and `ReadOnly`, and the existing file's bytes are unchanged); PRESERVE: with `boot-seq` intact and above every boot on disk, the spool opens at `boot_seq`. **Lost first segment:** a boot whose lowest `created_seq` on disk is above 1 is reported as a gap; PRESERVE: an intact boot whose first segment starts at 1 opens. (Revision 3, MED-2 (a) to (c)) **Open fails closed:** DENY: an injected listing error, or a short read of a segment header, leaves the spool unopened and `admit` refused, and the boot is never `boot_seq` alone; a failed `boot-seq` write-back leaves it unopened and no segment is created; `EEXIST` on a segment's temporary after the open's cleanup makes the spool `ReadOnly`; a file whose name is unparseable but does not fully match `.tmp-s1-<boot:08x>-<created_seq:016x>.nvj` (a near miss included) is never unlinked and makes the spool `ReadOnly`; a failed cleanup `unlinkat` or directory `fsync` (injected) leaves the spool unopened; a segment name that is a symlink, or a segment that is not a regular file of the storage account, gives `ReadOnly` and is never followed; PRESERVE: a leftover temporary from a crash during create (fault-injected between its `fdatasync` and its link) is unlinked at open and the spool opens; a crash after the link and before the temporary's `unlink` (both names on one inode) is cleaned at open, and the segment opens intact with its bytes unchanged; after a clean open `boot-seq` holds the chosen boot before the first segment exists. Falsification: a fallback to `boot_seq` on a listing error, a cleanup that unlinks any unparseable name, and a skipped write-back each turn a test red. The header goldens are SEAM-19 CT-DEP-87's | unit (temporary directory) + real-card | DEV-0 (X10b) |
| CT-TEL-63 | The spool's §3.9 reserve tiers (0.15): at `mutation-floor` a rejection is refused on the wire and its record is admitted; at `recovery-floor` no record is admitted, its count is kept and written by the key's first record after relief; `tel.audit.reserve_tier_changed` is written from the recovery floor; each tier paired with the tier below it | unit | DEV-0 (X10b) |
| CT-TEL-64 | Rejection folding (0.15, §3.7 "Rejection folding"): the first rejection per key per window is written at once (`folded = 1`); 59 more in the window give one summary with `folded = 59` and the first and last `RequestId`; the window-end tick writes the summary with no further rejection; a key's next rejection after the window writes the summary before its own record; a forged-peer spray of 1,000 claimed `NodeId`s on one listener writes at most one first-in-window record and one summary per window, keyed by the listener; 1,100 verified keys on one listener use 1,024 keys plus the overflow key of their reason (revision 2: one overflow key per (listener, reason), and its records carry the first counted peer's verified `NodeId`, or for `forged_peer` an empty `peer_node_id`; two reasons in overflow give two overflow records, never one); a clean `stop` writes outstanding summaries; a window with one rejection writes no summary | unit | DEV-0 (X10b) |
| CT-TEL-65 | Integrity alarm kinds (0.16, §3.6 rows 0x00010003 and 0x00010004, §3.7 "Integrity alarms", INV-TEL-54). `crates/nv-stx-telemetry/tests/ct_tel_65_integrity_alarm_kinds.rs`. DENY: `kinds::lookup(0x0001_0003)` and `kinds::lookup(0x0001_0004)` give `auz.credential.seal_integrity_failed` and `auz.peer.namespace_mismatch` with `Stream::Infrastructure` (never `Namespace` or `PerScope`), `Requirement::A1`, owner `SEAM-14`, a `details_schema` ending ` (owed)`, and no pre-parse `action` 0. The generator accepts any stream class, so this test, not codegen, is the guard: a row flipped to `stream = "namespace"` still generates and turns this test red. PRESERVE: 0x00010001 and 0x00010002 keep their names and the namespace stream. The goldens `kind-credential-seal-integrity-failed` and `kind-peer-namespace-mismatch` of the CT-TEL-60 reference pin the §3.7 envelope (node-scope S1 stream and target, no resource, no tenant or namespace, `action` 0x0204) | unit + golden-fixture | DEV-0 |
| CT-TEL-66 | Kind-2 rate bound (0.16, §3.6 0x00010004 "Rate bound", §3.9 worst case). DENY: a peer cycling 2,000 distinct (`endpoint_namespace`, `path`, `peer`) combinations on one `path` within one window gives exactly 16 ordinary events plus 1 overflow event with `overflow_count = 1,984`, `overflow_first_peer`/`overflow_last_peer` the 17th and 2,000th combinations' peers and no `answer_namespace`; the counter reads 2,000; both paths flooded at once give at most 34 events. PRESERVE: in the next window a new combination gets its own ordinary event, and a window that stays at or under 16 writes no overflow event. The test is owed with the first kind-2 producer, the lb's check-2 site (#701) once the lb spool exists (§3.7 "Producers and spools"); no code test lands in 0.16. CT-TEL-65 cannot pin the overflow fields: the registry holds only the `details_schema` reference, and SEAM-14's `PeerNamespaceMismatch` message is still owed | unit | with the first kind-2 producer |
| CT-TEL-67 | Kind-1 rate bound (0.16, §3.6 0x00010003 "Rate bound" and "Dedupe", §3.9 worst case; nv-stx3's ruling on #716 F1/F2). DENY: 1,000 distinct faulty records with one `reason` in one window give exactly 64 ordinary events plus 1 overflow event with `overflow_count = 936`, whose other fields are those of the 65th occurrence; the counter `nvstx_auth_credential_integrity_faults_total{reason}` reads 1,000 for that reason; every registered reason flooded at once gives at most (64 + 1) × the registered reasons (195 with 3). PRESERVE: a second `reason` in the same window gets its own 64 ordinary events; the next window starts fresh, so a record folded in the first window gets its own ordinary event; a record that turns from one `reason` to another is a new dedupe key and gets its own event; the caller's answer is the unknown key's in every case. The test is owed with the first A1 producer of kind 1, the SEAM-14 §3.8 interim of CP-019 (0.28) becoming the admission (§3.7 "Producers and spools"); no code test lands in 0.16. CT-TEL-65 cannot pin the overflow field: the registry holds only the `details_schema` reference, and SEAM-14's `CredentialSealIntegrityFailed` message is still owed | unit | with the first A1 kind-1 producer |

## 11 Related seams

| Seam | Relationship | Shared types / rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | Owns crate layering and dependency allowlists | `nv-stx-telemetry` at L1; only `nv-stx-runtime` installs subscribers; QUIC stack and `rustls` for CP-020 need allowlist entries (OD-TEL-06) |
| SEAM-02 domain-model (DM) | Identity and generation types | `RequestId` (canonical `rq_` text in `x-amz-request-id` and logs), `NodeId`, `RackId`, `TopologyGeneration`, `DevelopmentEpoch`; TEL ID kinds `0x00A0`-`0x00A8` (`ProducerId`, `PublisherId`, `ShardId` and `TelemetrySessionTicketId` are ordinary `TypedId`s, §3.18); `AssignmentGeneration` requested as a §3.8 generation (§13); DM IDs do not implement `MetricLabelValue`; `ClaimClass` declared in `nv-stx-types` |
| SEAM-03 metadata-store (MD) | Stores T1/T2 audit sources, sealed batches, assignment descriptor, baseline lease | Outbox `audit.required`, mandatory consumer `audit-sealer`, audit families allocated in SEAM-03 §3.4.4-§3.4.6 (§13), existing infrastructure family `0x11 TelemetryAssignment` with a 16-byte `shard_id` (OD-TEL-20), `nvstx_md_*` metrics of SEAM-03 §3.24 as rows of `metrics.v1.toml`; the CP-019 LB adapter's `AppendMeterCheckpoint` carries `ProducerKind` as its `u8` code (1 = `LbRelay`, SEAM-03 §3.16), with no `nv-stx-metadata` → `nv-stx-telemetry` edge |
| SEAM-04 persistence-format (PF) | Metrics and isolation alarms | `nvstx_pf_*` names; `pf.ownership.mismatch` audit |
| SEAM-05 object-io-protocol (IO) | Emits mutation audit (E11) and phase spans | `AuditAdmission::attach`, phase spans keyed by the SEAM-05 `IoStep` enum (`W1`..`W7`, `R1`..`R7`; requested, §13), `publication` state attribute. SEAM-05 OD-IO-18 is closed (SEAM-05 0.2, with this seam): a publication's audit source is its T1 `audit.required` event in the commit transaction (§3.7), and its export is this seam's R1 sealing and R2 copies |
| SEAM-06 locking-fencing (LK) | Emits `lk.*` audit; owns time policy | `ClockQualityStamp` values; OD-LK-13 fan-out |
| SEAM-07 s3-api (S3) | Request IDs and S3 error mapping | `x-amz-request-id` = canonical `rq_` text of the `RequestId`, whose bytes are the root trace ID; `TEL_AUDIT_RESERVE_FULL` → 503 (OD-S3-16) |
| SEAM-08 lb-storage-rpc (RPC) | Carries trace context and audit evidence | `TraceContext` v1 in the 32-byte envelope field `trace` (exact length; a new version needs a SEAM-08 feature bit), `AuditEvidence`/`AuditRef` as generated wire messages; no `nv-stx-rpc` → `nv-stx-telemetry` crate edge (SEAM-08 §3.2); load hints are not telemetry |
| SEAM-09 data-transport (TR) | Defines legs and actual path; TEL defines classes and counting | `TrafficClass`, `TransferPurpose`, `ByteBasis`, `TransportKind` codes in `CounterKey`, INV-TR-32/33 |
| SEAM-10 native-ffi (FFI) | Native counters and correlation IDs | `correlation_id` map, `nvstx_native_*` |
| SEAM-11 cluster-topology (TOP) | Inventory, rack identity, pool membership, failure events | Topology dictionary, `TopologyGeneration`, planner inputs |
| SEAM-12 network-topology (NET) | Listeners, ports, UDP reachability, HAProxy limits | Listeners `lb.telemetry.wt`, `lb.telemetry.ingest`, `lb.telemetry.local`, `cp020.telemetry.checkpoint` (0x0004), `tel.collector.local` (0x00A0), `tel.baseline.view` (0x00A1), `agent.mgmt.cluster` (0x0007, cluster-authority racks routes, §3.22); OD-NET-07, OD-NET-08 |
| SEAM-13 service-identity (ID) | mTLS identities, sealer/ticket signatures, verifier audit | Signature algorithm, `id.*` kinds, `ClaimClass` semantics (type in `nv-stx-types`) |
| SEAM-14 authn-authz (AUZ) | Authorizes audit/observability reads and sessions | Requested actions in the SEAM-14 §3.9 grammar (§7): `mgmt:system.audit.list\|export`, `mgmt:tenants.audit.list\|export`, `mgmt:namespaces.observability.audit.list\|export`, `mgmt:namespaces.observability.racks.read`, `mgmt:namespaces.observability.racks.drilldown`, `mgmt:system.observability.racks.read`, `mgmt:system.admission.evidence.read` |
| SEAM-15 key-provider (KEY) | Propagates trace context to KMS; key-use spans | No key IDs in spans or metrics |
| SEAM-16 plugin-extension (EXT) | Hook spans/metrics, worker telemetry host calls, job trace links | `host.emit_metric`, `host.log`, `ExtensionProvenance`, `ext.*` kinds |
| SEAM-17 management-api (MGT) | Routes for audit, observability, racks, sessions, `D/` explanations | Payload schemas from this seam; route paths flagged. 0.10: `mgt.claim.renewed` and `mgt.local_only.refused` (owner SEAM-17) and their `details` (`MgtCommon`, `MgtClaimRenewed`, `MgtLocalOnlyRefused`), held in `audit-event.v1.proto` until SEAM-17 publishes them; the numeric MGT operation codes of field 10 and the refusal folding's route side are SEAM-17's (requested, §13) |
| SEAM-19 deployment-runtime (DEP) | Process model, file paths, core state budget split, journal format | Log/audit bounds; CP-006/CP-020 processes; OD-TEL-17; `nv-stx-helper`/`nv-stx-updater` outcomes as `dep.helper.*`/`dep.upgrade.*` on J1 |
| SEAM-20 errors-retries (ERR) | Code registry and mappings | `TEL_*` codes (§6) in `schemas/errors/tel.v1.toml` (domain `0x12`); management problem mapping (§3.21 there); log `err` object `{code, kind, retry, effect, guard?, origin?}`, `attempt` and `idem_fp` carry the SEAM-20 §3.27 values; `err` metric rows |
| SEAM-21 admission-quotas (ADM) | Reserves, fairness, overload | Audit reserve tiers, telemetry/session ceilings, `nvstx_adm_*` rows contributed to `metrics.v1.toml` (names and labels fixed in SEAM-21 §3.23) |
| SEAM-22 kms-service (KMS) | KMS audit store and quorum | `kms.*` kinds, K1 path; the K1 store follows the §3.9 reserve tiers and raises `TEL_AUDIT_RESERVE_FULL`, with KMS exemptions (revocation always commits) recorded by SEAM-22 |
| SEAM-23 console-distribution (CON) | Console audit and channel trace propagation | `con.*` kinds, C1 path, `parent_untrusted` |
| SEAM-24 backup-recovery (BAK) | Backup audit and RPO lag | `bak.*` kinds, `nvstx_backup_rpo_lag_seconds` |
| SEAM-25 billing-metering (BIL) | Display of billing progress only; L1 same-layer consumer of `nv-stx-telemetry` | Live streams are never a ledger (INV-TEL-25); `nv-stx-billing` re-exports `ProducerId`, `ProducerKind` and `ProducerEpoch` through the edge `["nv-stx-billing", "nv-stx-telemetry"]` (§3.3, §3.18; SEAM-01 §3.3; SEAM-25 §3.9); `CounterCheckpoint.producer_kind` is the §3.18 code encoded as protobuf `uint32` |
| SEAM-26 nvidia-platform (NVP) | Vendor `TelemetrySource`/`ExportSink`/`ClockQualitySource` adapters | `VendorObservation`, scope mapping, cadence rules; `nvp.*` audit kinds `0x000Exxxx` |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-TEL-01 | Which party issues the assignment descriptor ("the existing namespace management authority", MVP §16 L1145) | (a) nv-stx-agent management host + CP-023, committed in MD; (b) CP-020 baseline role self-authoritative; (c) TOP/CP-013 | Interim (M0 freeze, 6 November 2026): (a): CP-020 planner proposes, the management authority validates against TOP's topology generation and commits in MD; no new consensus service | M0 with SEAM-03, SEAM-11, SEAM-17 |
| OD-TEL-02 | Is the headless `nv-stx-console` on the telemetry path? | (a) not on the 30 Hz path; direct subscribers are `nv-stxctl` and the later graphical console; (b) console proxies SSE; (c) console aggregates | Interim (M0 freeze, 6 November 2026): (a); `nv-stx-console` may later serve the static UI assets (CON) but never relays or aggregates rack telemetry | M0 with SEAM-23 |
| OD-TEL-03 | Audit reserve full behaviour (MVP §16 L1195 says "such as") | (a) tiered §3.9; (b) block all requests; (c) reject only mutations, no floors | **Closed (1 November 2026, WP-M0-07 Gate A): (a).** The recorded default: (a) | M0 with SEAM-07, SEAM-21 |
| OD-TEL-04 | Where R1 lives for infrastructure/administrative audit | (a) per-domain `AuditEvent`/`AuditHead` families with the outbox's gap-free head pattern; (b) give those domains an outbox | **Closed (1 November 2026, WP-M0-07 Gate A): (a).** The recorded default: (a) | M0 with SEAM-03 |
| OD-TEL-05 | Read-access audit when namespace policy requires it | (a) A2 begin-durable + completion; (b) A1 full record before first byte; (c) sampled only | Interim (M0 freeze, 6 November 2026): (a) | M0 with SEAM-07, SEAM-05 |
| OD-TEL-06 | QUIC/WebTransport stack and browser matrix (MVP §23 L1686) | Pin one Rust QUIC/HTTP/3/WebTransport stack for publisher, internal QUIC and the CLI client; qualify browsers | Interim (M0 freeze, 6 November 2026): One stack, exact pins, added to the SEAM-01 allowlist with `rustls` for `cp-020-rack-telemetry` and `nv-stxctl` (feature-gated); qualify in M0 | M0 with SEAM-01, SEAM-12 |
| OD-TEL-07 | Internal fast-batch transport collector → publisher | (a) QUIC DATAGRAM over mTLS; (b) UDP + DTLS; (c) SEAM-08 framing | Interim (M0 freeze, 6 November 2026): (a), same stack as OD-TEL-06; `AF_UNIX` seqpacket on the same card; reliable checkpoints over TCP with TLS 1.3 mTLS, matching SEAM-12 OD-NET-07 | M0 with SEAM-12 |
| OD-TEL-08 | Baseline service placement and partitioning | (a) active/standby pair, one partition in M1, hash(namespace) partitions in M3; (b) one per rack | (a), placement constrained so the checkpoint route never depends on a single fast publisher; hosting process decided 31 Oct 2026 (cross-seam audit): a separate `nv-stx-provider@cp-020` process in its baseline role on nodes assigned `TelemetryBaseline` (SEAM-11 §3.8; SEAM-12 listeners 0x0004 `cp020.telemetry.checkpoint` and 0x00A1 `tel.baseline.view`), never nv-stx-agent | Hosting process: decided; partitioning: M1 with SEAM-12 |
| OD-TEL-09 | SSE payload encoding | JSON / binary | Interim (M0 freeze, 6 November 2026): JSON (browser-native, low rate) | M0 |
| OD-TEL-10 | Trace identity for console/PDK-originated operations | Adopt console trace ID / mint new with link | **Closed (1 November 2026, WP-M0-07 Gate A): as recommended** (INV-TEL-45). The recorded default: Mint new `RequestId` on the card with a span link (`parent_untrusted`) | M0 with SEAM-23 |
| OD-TEL-11 | Producer `boot_seq` persistence | Persisted counter + nonce / random only | **Closed (1 November 2026, WP-M0-07 Gate A): as recommended**; SEAM-19 §3.9 carries the `producers/<account>/boot-seq` path and rule, so the owner gap of 0.1 is closed. The recorded default: Persisted counter + random nonce, owned by each producer process at the SEAM-19 path `/var/lib/nv-stx/producers/<account>/boot-seq` (§3.18 sequence; CT-TEL-57). Named in 0.2: the 0.1 text ("in node state") gave no owner. The alternative, the agent journals the counter and hands it over at launch, was not chosen: it needs a new journal type, a launch hand-off and an `nvpv/1` HELLO field for socket-activated providers, and it puts data-plane counters in the empty host's journal | M0 with SEAM-19 |
| OD-TEL-12 | Histogram representation | Fixed explicit buckets / OTel exponential | Interim (M0 freeze, 6 November 2026): Fixed explicit sets in v1; evaluate exponential in M3 | M0 |
| OD-TEL-13 | `bucket` label in namespace metrics | Never / opt-in bounded / always | Opt-in per namespace, bounded by bucket limit and series budget | M1 |
| OD-TEL-14 | Audit batch signature algorithm and key | Sealer service identity key / dedicated audit-signing key | **Closed (1 November 2026, WP-M0-10 Gate A input): the sealer's service identity key**, ECDSA P-256 with SHA-256 by the `svc` leaf under the SEAM-13 §3.19.2 signing use `audit-seal`, over `seal_input`, which binds the content, the certificate and the sealing time; the certificate is archived in-stream (§3.8 "Batch signature and certificate archive"), so batches verify after the 24 h leaf expires. Covers the `storage` and admitted `agent` sealers, and since 0.8 the `kms` sealer of K1; the other sealers are OD-TEL-22. Measured ≈ 0.51 ms per worst-case batch on x86_64. On the fsp01 BF3 A78AE (7 November 2026, closed at M0 by WP-M0-10 evidence) the per-primitive medians give ≈ 0.81 ms for a worst-case 1 MiB batch (SHA-256 784.6 µs per MiB plus one P-256 signature, 26.2 µs) and ≈ 0.22 ms for a batch closed at 256 KiB, so the §3.8 example of 10 000 events/s of 1 KiB (≈ 39 batches/s) costs ≈ 8.7 ms/s, ≈ 0.87 % of one core, of which the signatures are ≈ 1.0 ms/s; these figures are computed from the primitives, not measured on a sealed batch. Single-card development evidence (D24). The recorded default: Service identity key per SEAM-13; sealing cadence 256 events/256 KiB/200 ms | M0 with SEAM-13 |
| OD-TEL-15 | Browser rendering budget (30 FPS paint, decode, resume) has no catalogue seam | Leave to the graphical console design / add a seam | Leave to the M4 console design; TEL keeps only stream-side obligations | M4 planning |
| OD-TEL-16 | Fast-channel client in the core-only `nv-stxctl` | Always / feature-gated / workstation only | **Closed (1 November 2026, WP-M0-07 Gate A): the rule as recommended**; WP-M0-14 probe P-10's measured size selects the branch and is recorded. **Branch recorded (0.4, 1 November 2026): included, feature-gated.** P-10 on the aarch64 builder (`xtask dist`, stripped release; builder evidence, not card evidence; `evidence/runs/wp-m0-14-p10-20261101/`) measured the client-only `fast_client_probe` (QUIC + WebTransport + rustls on aws-lc-rs + tokio + NVTF decode) at 5,294,184 B (5.05 MiB), today's `nv-stxctl` at 428,336 B, `nv-stx-agent` at 448,128 B and `nv-stx-helper` at 442,616 B, all with `NEEDED` limited to glibc and libgcc. The standalone client counts std, tokio, rustls and aws-lc-rs in full, so it is an upper bound on the increment: `nv-stxctl` + client = 5.46 MiB ≤ 14 MiB (SEAM-19 §3.16), and the core + client = 6.31 MiB ≤ 58 MiB (≤ 64 MiB, MVP §3 L195). `cargo tree -i ring` is empty for the aarch64 graphs of `nv-stxctl`, `nv-stx-agent` and the client, and finds `ring` under `web-transport-quinn/ring`. The `xtask dist` budget check on every build stays the enforcing gate: if `nv-stxctl` with the feature ever exceeds 14 MiB the build fails and this branch is revisited. The recorded default: Feature-gated: included only if the measured core-only installed size stays within MVP §3 L195; otherwise the on-card CLI shows 1 Hz only and the PDK/workstation `nv-stxctl` carries the fast client | M0 with SEAM-19 |
| OD-TEL-17 | Split of the 16 MiB empty-host state budget and log sink | Own bounded files / journald | **Closed (1 November 2026, WP-M0-07 Gate A): as recommended**; SEAM-19 §3.20 has the split and no `DEP_AUDIT_RESERVE_FULL` remains; the split covers the agent's empty-host state, while the lb/storage S1 spools use each role's `disk_budget_bytes`. The recorded default: Own bounded files with SEAM-19's proposed split (identity/config 1 MiB, journal 4 MiB, audit 6 MiB, logs 4 MiB, reserve 1 MiB, SEAM-19 §3.20); SEAM-19's `DEP_AUDIT_RESERVE_FULL` collapses into `TEL_AUDIT_RESERVE_FULL` so one code reports a full audit reserve | M0 with SEAM-19, SEAM-20 |
| OD-TEL-18 | OS audit source for SSH/OS reconciliation on the card | journald/sshd logs / Linux audit subsystem / both | Discover on the qualified image; journald + sshd records as minimum, recorded as `origin=os-reconciled` | DEV-1 |
| OD-TEL-19 | Route paths for fast-session tickets and causal explanations | as proposed in §3.22 / alternatives | Interim (M0 freeze, 6 November 2026): `POST /v1/namespaces/{id}/observability/racks/sessions`; `D/requests/{id}/explanation` per PDE | M0 with SEAM-17 |
| OD-TEL-20 | Where the authoritative telemetry assignment lives and how wide `ShardId` is: SEAM-03 allocates infrastructure family `0x11 TelemetryAssignment` keyed `(site_rack, shard_id:u32)`, while SEAM-02 registers `ShardId` as kind `0x00A2`, an ordinary 16-byte `TypedId` | (a) SEAM-03 `0x11` records with per-namespace descriptors rendered from them, `shard_id` widened to u64; (b) same, TEL narrows `ShardId` to u32 inside the 8-byte wire fields; (c) a namespace-domain descriptor record; (d) as (a), with `shard_id` the 16-byte SEAM-02 kind | Interim (M0 freeze, 6 November 2026): Width decided 31 Oct 2026 (cross-seam reconciliation, following the SEAM-02 registry owner): `shard_id` is the 16-byte SEAM-02 kind `0x00A2` (`hd`) in SEAM-03 family `0x11` and in NVTB/NVTF (16-byte fields, §3.20, §3.22); an 8-byte wire form would need a SEAM-02 OD-DM-20 exception, not a private TEL form. Location: (a) | Width: decided (SEAM-03 changes `0x11` to a 16-byte `shard_id` in step); location: M0 with SEAM-03, SEAM-11 |
| OD-TEL-21 | Management problem document when the audit reserve fills | (a) `507 state_budget_exhausted` (SEAM-17 §6.3, OD-MGT-09; SEAM-21 OD-ADM-20); (b) `503 audit_reserve_exhausted`; (c) the SEAM-20 §3.21 mapping of kind `resource_exhausted` (SEAM-20 §3.6, OD-ERR-12) | **Closed (1 November 2026, WP-M0-07 Gate A): (c)**, consistent with SEAM-20 OD-ERR-04 (SEAM-20 0.4); SEAM-21 OD-ADM-20, SEAM-20 OD-ERR-12 and SEAM-07 OD-S3-16 carry the same answer and close in their own passes. The recorded default: (c): management problem per SEAM-20 §3.21: `code = resource_exhausted`, `detail_code = TEL_AUDIT_RESERVE_FULL`, HTTP status from SEAM-20 (503, unless SEAM-20 registers a per-code `http` override under OD-ERR-04); S3 stays `503 ServiceUnavailable` (SEAM-07 OD-S3-16). SEAM-20 owns the mapping to management problem documents (brief §3) and has no `state_budget_exhausted` kind | M0 with SEAM-17, SEAM-20, SEAM-21 |
| OD-TEL-22 | Audit sealers without a qualifying `svc`-leaf signing use: nv-stx-agent before device admission (only `MK`, the device-activation key, SEAM-13 §3.17), nv-stx-console (C1; no `svc` leaf) and nv-stx-verifier (V1; its leaf is for its listener, SEAM-13 §3.20) | (a) hash-chained but unsigned until the sealer holds a qualifying key, the first signed batch anchoring the unsigned run; (b) widen each key's use (`MK`, the kms and verifier leaves, a console key) in SEAM-13/SEAM-22/SEAM-23 now; (c) a dedicated audit-signing key per sealer | Interim (M0 freeze, 6 November 2026): (a): readers report `unsigned_until_anchored`, and a status over any range containing such a batch never reads as a full pass (INV-TEL-53). K1 is closed out of this decision by SEAM-13 0.8 and SEAM-22 0.8 (0.8 here): the kms leaf is a §3.19.2 signer, and K1 batches are signed. The remaining sealers stay open at (a) | M0 with SEAM-13, SEAM-22, SEAM-23 |
| OD-TEL-23 | Who admits the built-in management host's J1 audit events before the kernel `AuditAdmission` runs in nv-stx-agent (INV-TEL-01 makes admission a kernel function; S4c binds `agent.mgmt.local` once the §3.5 bytes exist) | (a) the agent's journal writer, in the mutation's own NVJ1 batch, with the §3.9 tier checked first and local-only refusals folded per peer uid; (b) wait for the kernel slice and bind no audited local route until then; (c) a separate audit journal file | (a), §3.7 "Interim J1 admission": the event is a `0x0100` record in the mutation's batch (one `fdatasync`), the host-journal audit share's tier is checked before any side effect (`TEL_AUDIT_RESERVE_FULL` at the floors), at most one `mgt.local_only.refused` per uid per 60 s with a `suppressed` count, never a silent drop; the kernel `AuditAdmission` replaces the writer in the kernel slice with no change to the bytes, record type or `AuditRef`. Gaps recorded with this decision, not settled (nv-stx8 for nv-stx-lb's `s3.access.*` events, 4 November 2026; the lb's kernel `AuditAdmission` path is not in 0.10): (1) `clock` cannot say "bed system clock, not SEAM-06 TrustedTime": the lb, which has no LK time status, reports `Unqualified` (§3.18), the same state an unqualified LK status gives; (2) `source.boot_epoch` for the lb: it has no SEAM-19 boot counter, only a random per-process `InstanceId` at generation 1; (3) `mode` for the lb: it does not read `NodeMode`; a bed build is development by construction and a product build needs a source (perhaps the supervisor channel); (4) the stream of a pre-parse `s3.access.denied`: the denial has system scope and no namespace yet, while the row's stream is the namespace stream, so which stream (and `stream_kind`) records it is unstated; the codec does not cross-check `stream.stream_kind` or the stream scope against the registry row's `stream` (/check-security L1), a check owed to the admission slice that chooses the path; (5) whether a reader refuses a valid protobuf form other than the deterministic encoding (fields out of number order, an explicit default, a non-minimal varint, a `uint32` or enum varint above `u32::MAX`, which prost and the reference both truncate to its low 32 bits): 0.10's codec and reference both accept it and keep the exact bytes, so one event's fields can arrive as two byte strings with two digests, which matters once batches are sealed and digested (§3.8) (/check-your-work A1, 0.10 R3); (6) anonymous-actor `s3.access.denied` events are A1 in a namespace stream, so any unauthenticated client can draw on that namespace's audit reserve until its own mutations hit `TEL_AUDIT_RESERVE_FULL`, while MVP §6 L460 protects audit reserves. Recommended default (nv-stx8): fold them per endpoint and reason, at most one per 60 s with a `suppressed` count (the `mgt.local_only.refused` shape, §3.7), charged to a non-namespace reserve. This is owed by the lb's admission slice before nv-stx-lb emits these events; (7) a TLS-handshake refusal (no SNI, an unknown alias; SEAM-07 §3.2 step 2) comes before any request and has no `RequestId`. Whether it is audited without fields 12-13 or only counted by the pre-authentication budget metrics is unstated (0.10 R4, nv-stx8's review); (8) the "No principal" mapping is the producer's, not the codec's: the codec accepts `AUZ_NAMESPACE_MISMATCH` as the reason of an anonymous `s3.access.denied`, and nv-stx-lb has a path that raises that code, so a producer that recorded the two cases differently would pass every 0.10 test. Owed by the lb's admission slice: a paired producer test in which a valid key of another namespace and a key that exists nowhere, sent to one endpoint, give events equal apart from `event_id`, `request_id`, `trace_id` and time, with the DENY half that `AUZ_NAMESPACE_MISMATCH` never appears in an `s3.access.*` event (refusing that reason in the codec is an option for the same slice) (/check-security L1, 0.10 R5); (9) the codec only bounds the length of `target.resource_kind` (32 bytes) and field 22 `reason` (512 bytes), so "the client's unresolved bucket string appears in no text field" (§3.5 Owners) is the producer's rule alone. Owed with gap (8): a producer conformance test that no S3-class text reaches field 22 or `resource_kind`, and a decision whether `resource_kind` becomes a registered lowercase token (`bucket`, ...) the codec checks (/check-security L2, 0.10 R5) | DEV-0 (the kernel audit slice) with SEAM-17, SEAM-19 |
| OD-TEL-24 | The node spool's forwarder: when and how S1 events leave the spool (0.15). In 0.15 nothing forwards, seals, exports or trims the spool; INV-TEL-05 forbids any trim before R1, so it is append-only up to its 256 MiB budget, §3.9's tiers apply as it fills (rejection records are admitted down to `mutation-floor`), folding bounds the fill rate (at most 2,058 records per listener per 60 s window: 1,024 keys and five per-reason overflow keys, each with a first-in-window record and a summary), and the records are read only from the segments on the node. CP-006 cannot read the spool either: it is a skeleton, and a provider account cannot read a role-owned 0700 directory without a SEAM-19 access rule | (a) the kernel forwarder and sealer of §3.7 rule 4 and §3.8 (S1 into T1 for namespace events; into the infrastructure T2 stream for `rpc.request.rejected`); (b) a CP-006 reader with a SEAM-19 group-read rule; (c) both | (a), with a decide-by: an unforwarded spool is acceptable only before any multi-node or customer-data deployment | M1 with SEAM-03, SEAM-19 |

## 13 Change protocol

Any change to this seam updates, in the same change set (see router skill `nv-stx-seams` and
`.claude/skills/nv-stx-seam-telemetry-audit/SKILL.md`):

1. This document (version, changelog, invariants, tests, source trace) and `SEAM_VERSION` in
   `crates/nv-stx-telemetry/src/lib.rs`.
2. Code: `crates/nv-stx-telemetry/**`, `crates/nv-stx-kernel/src/resources/audit/**`,
   `providers/cp-006-telemetry-export/**`, `providers/cp-020-rack-telemetry/**`, the subscriber in
   `crates/nv-stx-runtime/`, and every enforcement point tagged `// SEAM-18 INV-TEL-NN`.
3. Schemas and fixtures: `schemas/telemetry/**`, `schemas/errors/tel.v1.toml`, and the coverage
   manifest entries for each schema.
4. Neighbour documents whose interface rows change:
   - SEAM-02: add ID kinds in a TEL range `0x00A0-0x00AF` [PROPOSED]: `0x00A0 tp ProducerId`,
     `0x00A1 pb PublisherId`, `0x00A2 hd ShardId`, `0x00A3 au AuditEventId`,
     `0x00A4 ts TelemetrySessionTicketId`, `0x00A5 xs ExportSinkId`, `0x00A6 ar AlertRuleId`,
     `0x00A7 sb SupportBundleId`, `0x00A8 cp CaptureId` (registered in SEAM-02 §3.2 as ordinary `TypedId`s:
     16 CSPRNG bytes, canonical `<prefix>_` + 26 base32 text; no derived or u64 form); a §3.8 generation row
     `AssignmentGeneration` (scope: infrastructure telemetry assignment; advanced on each committed assignment
     change; semantics TEL). `BaselineEpoch` is a TEL-local random incarnation tag, not a generation, and needs no
     SEAM-02 row. Codes 0x00A0-0x00AF are TEL's per SEAM-02 §3.2; prefixes were checked against every seam's rows (`hd` replaces `sh`, which is SEAM-16's `ScheduleId`; `cp` stays `CaptureId` because SEAM-14 moved `ScopedCapabilityId` to `sk`). `ClaimClass` is declared in `nv-stx-types` (SEAM-02), semantics SEAM-13.
   - SEAM-03: record families [PROPOSED; the values below are final in SEAM-03 §3.4.4-§3.4.6, which allocated
     them as requested (OD-TEL-04 (a) adopted there)]: namespace domain `0x90 AuditBatch (stream_kind:u8, partition:u16,
     batch_seq:u64)`, `0x91 AuditStreamHead (stream_kind:u8, partition:u16)`, `0x92 AuditForwardCursor
     (node_id, boot_seq:u32)`, `0x93 AuditExportCursor (sink_id, stream_kind:u8, partition:u16)`;
     infrastructure domain `0x12 AuditEvent (partition:u16, seq:u64)`, `0x13 AuditHead (partition:u16)`,
     `0x14 AuditBatch (partition:u16, batch_seq:u64)`, `0x15 TelemetryBaselineLease (partition:u16)`;
     administrative domain `0x20 AuditEvent`, `0x21 AuditHead`, `0x22 AuditBatch` (`0x0C`/`0x0D` are taken
     by IdentityBinding/PluginPackage and `0x10`-`0x1F` by billing); reuse of SEAM-03's existing
     infrastructure family `0x11 TelemetryAssignment` for the assignment record with `shard_id` widened to the
     16-byte SEAM-02 kind `0x00A2` (§3.19, OD-TEL-20); `nvstx_md_*` metrics as rows of `metrics.v1.toml` (§3.11); outbox
     consumer `audit-sealer` (mandatory).
   - SEAM-05: an `IoStep` enum (`W1`..`W7`, `R1`..`R7`, its §3.7 and §3.21 phases) used as the `phase` attribute
     of the `io.*` spans (§3.14).
   - SEAM-07 (request ID as canonical `rq_` text, 503 mapping), SEAM-08 (`TraceContext` in the exact 32-byte
     `trace` field, `AuditRef`), SEAM-09 (enum ownership),
     SEAM-10 (correlation map), SEAM-12 (keep listeners 0x0004 `cp020.telemetry.checkpoint`, 0x00A0 `tel.collector.local`, 0x00A1 `tel.baseline.view` and 0x0007 `agent.mgmt.cluster` for the racks routes aligned with §3.22; keep `nvtel/1` and `nvtel-ckpt/1` aligned), SEAM-13 (signature algorithm), SEAM-14 (action
     names of §7 in `actions.v1.json`), SEAM-17 (routes), SEAM-19 (budget split, processes), SEAM-20 (codes, §3.27 log
     fields, `err` metric rows), SEAM-21 (reserves, `nvstx_adm_*` rows), SEAM-22 (K1 reserve follows §3.9 and raises
     `TEL_AUDIT_RESERVE_FULL`), SEAM-03/09/12/15/21 (metric rows in `metrics.v1.toml` instead of per-seam files, §3.11),
     SEAM-15 and SEAM-16 (a `TraceContext` field in the KEY protocol and the worker RPC), SEAM-22/23/24/26
     (audit kinds, contributed as rows of `schemas/telemetry/audit-kinds.v1.toml`), SEAM-26 (vendor adapters, `nvp.*` kinds), SEAM-19 (`dep.helper.*` kinds for nv-stx-helper/nv-stx-updater outcomes).
   - Owed by SEAM-18 itself, before or with S4c (the J1 writer's tier check, §3.7 "Tier first"): a registered
     `TEL_AUDIT_RESERVE_FULL` (0.10 R6, nv-stx's review). Delivered in 0.11: `schemas/errors/tel.v1.toml` registers it
     as TEL ordinal 1, with the generated `nv_stx_errors::tel` (§6).
   - Requested by 0.10 (§3.5-§3.7), each in its owner's document: SEAM-02/SEAM-01, nv-stx-agent's `[mint.kinds]` row
     gains `0x00A3` `AuditEventId` (the J1 issuer, SEAM-02 §3.2); SEAM-14, `mgt.session.bootstrap_consumed` is
     registered as 0x00070001 and its `details` move from `auz-audit-details.v1.json` to
     `auz-audit-details.v1.proto` (`MgtBootstrapConsumed`, member 458753), and `s3.access.allowed`/`s3.access.denied`
     are registered as 0x00010001/0x00010002 with `S3AccessAllowed`/`S3AccessDenied` (members 65537/65538, with
     SEAM-07) in the same file; SEAM-17, the numeric MGT operation codes
     of field 10 (a code column of the §3.2 route registry, with an "unrouted" code), `MgtCommon` and the `mgt.*`
     members in its own `details` file, `mgt.claim.renewed` and `mgt.local_only.refused` in its text, and the route
     side of the refusal folding (§3.7), including `MgtLocalOnlyRefused.route` as the registry's path template (never
     the raw request path or query) and the fixed token `unrouted` for a request that matched no route (§3.5); every seam that writes `audit-kinds.v1.yaml` corrects it to `.toml` at its
     next version.
   - Requested by 0.16 (§3.6 rows 0x00010003 and 0x00010004, §3.7 "Integrity alarms", §3.12), each in its owner's
     document:
     - SEAM-14: the two `details` messages `CredentialSealIntegrityFailed` (member 65539) and `PeerNamespaceMismatch`
       (member 65540) in `auz-audit-details.v1.proto`, with the field shapes of §3.6 (registered enums with 0 refused, the
       `optional` credential fields, the 8-byte `record_fingerprint`, `unadmitted`, `peer` as SEAM-08's
       `InstanceRef`, kind 1's overflow-only `optional` `overflow_count`, and kind 2's overflow-only `optional`
       `overflow_count`, `overflow_first_peer` and `overflow_last_peer`); kind 1's `reason` as the open, registered
       set of §3.6 (an unknown code is malformed at decode); the envelope codec rule for these two kinds (node-scope
       S1 stream and target, no target resource, no tenant or namespace ID outside `details`); the producers' switch
       from the interim `tracing::error!` of SEAM-14 §3.8 (0.28) to these kinds once their spool exists (§3.7
       "Producers and spools"), with kind 1's per-`reason` window bound (§3.6 "Rate bound", CT-TEL-67) in that
       switch; in the meantime SEAM-14's interim dedupe names the `reason` in its key, (`credential_id`,
       `credential_generation`, `reason`) and (read scope, stored key bytes, `reason`), as SEAM-14 0.29 (pending) does
       (nv-stx's #716 F2); and the two `nvstx_auth_*` counters as rows of `metrics.v1.yaml` (§3.12). SEAM-14 0.28's
       §3.8 says the records carry the access-key ID; 0.16 never carries it (§3.6), so SEAM-14 corrects that line at
       its next version.
     - SEAM-03: a typed discriminator for `CredentialAnswer::check_namespace`'s refusal (§3.16), so the lb's meta path
       sets `decoder_rule = credential_answer_namespace` from a typed result and never matches on `ShapeReject.why`
       text. Each further SEAM-03 namespace rule becomes a new `decoder_rule` value here.
   - SEAM-01: dependency allowlist for the QUIC/WebTransport stack and `rustls` in
     `providers/cp-020-rack-telemetry/` and feature-gated `tools/nv-stxctl/` (OD-TEL-06/16); the L1 same-layer
     edge `["nv-stx-billing", "nv-stx-telemetry"]` that SEAM-25 §3.2 relies on (§3.3).
5. Tests: the CT-TEL rows affected; golden fixtures regenerate only with a version bump; real-card
   scenarios under `tests/scenarios/telemetry/` rerun on fsp01 (single-node subset) and multi-card where
   applicable.

Changes that are never allowed without an architecture change: making any live stream authoritative,
letting a provider or bucket setting disable mandatory audit, letting a metrics or vendor path
acknowledge audit, adding per-object or per-request metric series, or exposing an unauthenticated UDP
feed.

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Kernel keeps event/counter emission, mandatory audit admission/ordering, protected spool; CP-006/CP-020 required product-service plugins; release gates; bounded callbacks | MVP §16 L1085; MVP §20 L1438, L1476; CPD §3 L129; MKT §3 L129 |
| CP-006 OTLP profile, Prometheus mapping, export outside handlers, audit via protected spool and qualified acknowledgment | CPD §3 L127-L129; COV §4 L106 |
| CP-020 source accounting, reliable 1 Hz, 30 Hz UDP, discovery, takeover | CPD §4 L160; COV §4 L120; MVP §3 L171-L172 |
| Scoped audit provenance fields; per-hook metrics; redaction; optional consumer failure | MVP §16 L1087 |
| Structured log fields; redaction; routing logs opaque | MVP §16 L1089 |
| Audit separate from logs; audited event list; infrastructure audit; integrity batches; scope enforcement | MVP §16 L1091 |
| OTel/Prometheus streaming; required metrics | MVP §16 L1093 |
| Attestation audit; reliable admission telemetry; not a 30 Hz source | MVP §16 L1095; MVP §3 L262-L280 |
| KMS metrics, bounded labels, key IDs only in audit | MVP §16 L1097; MVP §10 L663, L678, L708 |
| LB metrics; route explanations in sampled traces | MVP §16 L1099 |
| Pool/tier metrics; HAProxy measured separately; reserve alerts | MVP §16 L1101 |
| PUT relay vs protection bytes; HTTPS vs cuObject split | MVP §16 L1103; MVP §18 L1312 |
| Publisher self-metrics; heartbeat is not producer coverage | MVP §16 L1105 |
| Vendor feeds; Firefly clock quality; unknown tenant system-only | MVP §16 L1107; NVI §2 NVI-03 L35, NVI-06 L53-L55; NVI §3 L128-L136 |
| Live view keys, frame contents, aliases vs stable IDs, live view table | MVP §16 L1111-L1119 |
| Traffic classes, purpose, direction, local IPC exclusion | MVP §16 L1121 |
| Placement aggregates from committed events plus reconciliation | MVP §16 L1123 |
| Counter collection; missing visibility; byte bases; accounting point; no request/transfer ID labels | MVP §16 L1127-L1131 |
| Cumulative counters, epochs, monotonic rates, no false rates, histogram aggregation | MVP §16 L1133 |
| Topology generation at measurement; rack-pair vs link view; cardinality bound | MVP §16 L1135-L1137 |
| Rack-local publisher on each admitted LB, companion process, collect bypass traffic, no cluster-wide fast hop | MVP §16 L1141; MVP §3 L162; MVP §12 L824 |
| One shard per active LB; disjoint producers; successor; mirrors; single-DPU profile | MVP §16 L1143 |
| Assignment descriptor contents and distribution; credentials scoped | MVP §16 L1145 |
| Failover, old-generation rejection, epochs across handoff, no improvised owner, rack moves | MVP §16 L1147 |
| Reporting vs source vs destination rack; merge rules | MVP §16 L1149 |
| Baseline service, independent checkpoints, failover placement | MVP §16 L1151 |
| Two channel types; reliable content; fast samples disposable; no authority from fast frames | MVP §16 L1155 |
| Snapshot and SSE endpoints; no credentials in URLs; discovery via snapshot | MVP §16 L1157; ADMIN §9.3 L304 |
| Meaning of reliable; complete update every second; prompt topology/reset/health | MVP §16 L1159 |
| 30 Hz sampling, 1 Hz publication, 30 FPS; 33.333 ms; no repeated values | MVP §16 L1161 |
| Per-worker counters; monotonic scheduling; no TiKV/Prometheus/per-I/O; checkpoints; 250 ms hints separate | MVP §16 L1163 |
| Completed-transfer counters; event-driven topology; verified 30 Hz hardware fields | MVP §16 L1165 |
| Latency targets; late/stale thresholds; clock uncertainty; heartbeats | MVP §16 L1167 |
| Encode once and fan out; replay ring 60 s and bytes; no fast replay; export for history | MVP §16 L1169 |
| Budgets per namespace; 1,920 samples example; egress formula; replay storage | MVP §16 L1171 |
| Ceilings, reconnect backoff, congestion degrades fast only | MVP §16 L1173 |
| Snapshot boundary; cursor replay at-least-once; reset; any endpoint; scope revalidation; epochs tracked separately | MVP §16 L1175 |
| Separate queues; fast backlog two frames; slow consumers; prompt flush | MVP §16 L1177 |
| Client correlation and merge rules | MVP §16 L1179 |
| Namespace isolation of views; privileged physical endpoint; revocation deadline | MVP §16 L1181 |
| Console rendering contract; CLI consumer required in MVP | MVP §16 L1183 |
| WebTransport/QUIC DATAGRAM; direct multi-session merge | MVP §16 L1187 |
| No raw UDP; reliable-only session not fast channel; disposable samples only | MVP §16 L1189 |
| Datagram record contents, size limits, coverage tracking | MVP §16 L1191 |
| HAProxy cannot carry QUIC; direct endpoints; connection-ID continuity; test matrix | MVP §16 L1193 |
| Bounded spools; debug sampling; audit never lost; reserve-full behaviour; no per-object series | MVP §16 L1195 |
| Empty core starts no collectors and sends no unsolicited telemetry | MVP §3 L189; MKT §1 L31; CPD §1 L39 |
| Core state ≤ 16 MiB including audit and logs; idle wakeups/writes | MVP §3 L197-L200 |
| Footprint targets never weaken audit; compaction keeps security records | MVP §3 L206; ADMIN §1.2 L54; COV §3 L87; CPD §6 L261 |
| Development mode tracing; mode and signature bypass explicit | MVP §1 L22; MVP §3 L250; MVP §4 L310; PDE §3 L60 |
| Claim classes; device evidence, software authorization and service identity separate | MVP §3 L262, L280; MVP §18 L1323 |
| Profile identity/claim coverage in telemetry from M1; propagation of namespace/profile/generation | MVP §4 L345, L349; CONF §1.3 L71 |
| GC metrics | MVP §6 L407 |
| Ownership on every event; recovery/integration isolation | MVP §6 L413, L422 |
| Physical usage separate; reserves protected | MVP §6 L456, L460 |
| Outbox carries audit events | MVP §6 L482; SEAM-03 §3.12 |
| Lock and clock audit | MVP §7 L552, L570 |
| Completion events report observed transfer outcomes only | MVP §9 L607; MKT §6 L207 |
| Audit encryption is a selected profile capability; encrypted vs plaintext reported | MVP §10 L649; MKT §16 L718; CPD §1 L55; CPD §6 L275 |
| PQ claims do not cover telemetry; PQ at boundaries, not per frame | MVP §10 L730, L740 |
| Under-protection never hidden; per-rack protection exposure | MVP §11 L808-L810 |
| Statelessness of LB; missing audit prevents success | MVP §12 L852-L854 |
| Stale telemetry never makes a worker idle (routing side) | MVP §12 L892 |
| Degraded-transport metrics visible | MVP §12 L958 |
| Audit inheritance | MVP §13 L983 |
| RPO lag exposure and alert | MVP §14 L1009 |
| Configuration audit and previewable diff; desired vs effective with redacted diffs | MVP §15 L1027, L1047; PCFG §3 L74; PCFG §4 L95 |
| Telemetry providers supply reliable state and direct rack streams | MVP §15 L1029 |
| Live streams are not a billing ledger | MVP §15 L1067; ADMIN §7 L233; ADMIN §8 L255; COV §9 L230 |
| Session auditing and break-glass for the login console | MVP §15 L1071; ADMIN §3 L106 |
| Performance reporting basis; zero-copy honesty; per-stage measurement | MVP §18 L1212, L1235, L1239 |
| Telemetry verification scenarios 17-19, combined profile, DPU loss | MVP §18 L1313-L1317 |
| CP-005/006/020 failure semantics | MVP §18 L1331 |
| Footprint metrics and confidence bounds | MVP §18 L1358; PDE §8 L171; COV §3 L85-L87 |
| Embedded profile publisher; GPU/switch cadence | MVP §19 L1392, L1400 |
| Built-in host diagnostics/audit and journal | MVP §20 L1416; ADMIN §1.1 L31-L36; PCFG §1 L13-L15 |
| `TelemetrySource`/`Publisher`/`ExportSink` contract | MVP §20 L1499; CHECK §Local Anchor Table L169 |
| Disabling keeps audit | MVP §20 L1511; MKT §4 L165 |
| Actual transport and copies reported | MVP §20 L1520, L1526; MKT §12 L596, L614 |
| Development timelines, debugging fidelity, reproduction bundles, outcome classes | MVP §20 L1534-L1536; PDE §5 L121-L125; PDE §6 L135; MKT §11 L549, L590 |
| Stage deliverables and exit evidence | MVP §21 L1560-L1585; PDE §7 L139-L154; COV §2 L58-L62 |
| Follow-ups 12-15 | MVP §22 L1636-L1639 |
| Pin WebTransport/QUIC stack; full reliable recovery when fast packets are lost | MVP §23 L1686 |
| NVIDIA profiles require truthful telemetry coverage | MVP §23 L1740 |
| Kernel owns audit/outbox ordering | ADMIN §1 L17 |
| Footprint exposure and attribution | ADMIN §1.2 L52 |
| Super-admin actions name target and reason | ADMIN §2 L85 |
| Secrets once, never in logs; persistence before acknowledgment; redaction; audit queries; administrative audit; SSH reconciliation | ADMIN §3 L97-L106; ADMIN §3.1 L126 |
| Audit routes and customer drill-down | ADMIN §4 L152 |
| Installation runtime inspection | ADMIN §5 L169; PCFG §3 L75 |
| Secrets never in audit diffs or diagnostics | ADMIN §5.1 L188; PCFG §5 L107; PCFG §7 L197, L210 |
| Observability routes and rack telemetry routes | ADMIN §9.3 L303-L304; COV §2 L58-L59 |
| Development captures and core outage | ADMIN §9.5 L338-L340; PDE §4 L74-L89 |
| Integration state, clock quality, inspection coverage | ADMIN §9.7 L360-L364; NVI §5 L154 |
| Coverage manifest | ADMIN §10 L374; COV §3 L73-L75; MVP §18 L1346 |
| Plugin telemetry host calls; SDK `emit_metric` | MKT §9 L408; MKT §11 L569 |
| Plugin outputs private, platform telemetry excludes identifiers | MKT §14 L675; MKT §12 L622; MKT §13 L669 |
| Durable events carry safe correlation IDs | MKT §6 L222 |
| Five interface audiences; distinct surfaces | MKT intro L7; CPD intro L7 |
| Test failures: empty response is not evidence | CHECK §H3 L74 |
| One-second and 30 Hz kept separate | CHECK §Reviewed Areas L102 |
| QUIC datagrams; OTel temporality/resets/overlap | CHECK §External Anchor Table L224-L226 |
| Streaming/integration interface class | COV §1 L21 |
| Bucket logging recursion and independence | COV §6 L186; FPC §7 L139; FUTURE-FEATURES FF-024 L200 |
| Confidential telemetry, provider logs, provenance classes, encrypted streams | CONF §1.1 L40; §5.6 L241-L247; §5.7 L282; §9 L341-L353; §12 L455-L456; §14 C6 L585; §15.1 L617 |
| Telemetry in namespace-separation conformance | CONF §13.2 L499 |
| Cache telemetry; general telemetry exclusions; causal traces in future packages | FPC §5 L100; FPC §4.2 L74; FPC §8 L160 |
| Development hardware facts | Brief §6 (fsp01, verified 31 Oct 2026) |
| Protocol planes; distinct interface audiences; streaming interface class | MVP §1 L46; CPD intro L7; MKT intro L7; COV §1 L21 |
| Embedded BF4 publisher on the DPU Arm domain; switch not an eligible publisher | MVP §3 L82; MVP §11 L778 |
| Data-flow diagram of samples, 1 Hz state and exports | MVP §3 L147-L152 |
| Joint loss of roles on a combined DPU failure | MVP §3 L236; MVP §18 L1317 |
| Administrator-authorized marking of unmeasured bindings | MVP §3 L274 |
| Fallback placement reported under-protected | MVP §11 L808 |
| Placement hints are sensitive | MVP §12 L882 |
| Stale load telemetry, locality/PUT selection reasons, relay byte accounting, authority of routing hints | MVP §12 L892, L895, L910, L930, L973 |
| Enrollment audit without secrets | MVP §15 L1023 |
| Console consumes APIs without a second configuration mechanism or database polling | MVP §15 L1029 |
| Live observability summary row | MVP §18 L1255 |
| Measurement and reporting rules | MVP §18 L1212-L1239, L1264, L1306-L1310; MVP §23 L1684; CONF §10 L361-L363; CONF §13.4 L509; MKT §12 L624; MKT §17 L758 |
| Evidence records; development-loop evidence | MVP §18 L1289, L1335; MKT §11 L590 |
| LB restart/replacement keeps audit evidence | MVP §18 L1309 |
| Actual transport, copies and registered bytes | MVP §18 L1333; MKT §17 L753 |
| Audit without the data-KMS; independent audit encryption | MVP §18 L1342; MVP §10 L708; MKT §1 L48 |
| Management audit under failover; billing with lossy telemetry | MVP §18 L1344; ADMIN §8 L255 |
| NVIDIA integration qualification and adapter rules | MVP §18 L1360; MVP §20 L1540; MKT §9 L451; NVI §2 L23, L97; NVI §4 L148; NVI §5 L160; NVI §6 L166-L176; CPD §4 L178, L183; COV §5 L143; CONF §9.1 L351-L353; FUTURE-AI-DATA-CENTER-PLAN §1 L23 |
| CP-023 extends the router; the kernel keeps audit/outbox | MVP §20 L1478; CPD intro L9; CPD §4 L163; CPD §5 L220 |
| Footprint, profiler, activation disclosure, development honesty | MKT §1 L29, L52; MKT §11 L588; MKT §17 L771; PDE §1 L17; PDE §2 L25, L29; COV §3 L77 |
| PDK debugging, health honesty, debug stalls, checkpoints, FP operation IDs | CPD intro L27; CPD §5 L194-L195; PDE §4 L89; PDE §7 L145, L149; PDE §8 L165; COV §3 L81; COV §5 L136; DIST §2.1 L63; FPC §3 L52 |
| Product-service module class; operational obligations; non-disableable audit | MKT §3 L79; MKT §9 L430; MKT §16 L729; CONF §14 C5 L577; FUTURE-FEATURES L17; ADMIN §1 L17; CPD §2 L73 |
| Package revocation, job replay audit, asynchronous operation IDs, telemetry settings schema engine, auth-provider redaction | MKT §4 L153; MKT §6 L212; MKT §9 L302, L312, L438; PCFG §3 L56, L60 |
| Outbox event serialization and versioned product events | CPD §3 L97; COV §4 L101; COV §6 L166 |
| Confidential audit and evidence privacy | CONF §1.2 L50; CONF §2 L86; CONF §5.6 L241, L245; CONF §5.7 L282; CONF §14 C3 L559, C6 L585; COV §9 L220 |
| Billing/routing aggregates; management audit; transport fallback reporting | MKT §13 L669; CPD §6 L269; AI-DATA-FACTORY-FEATURE-GAPS §4 L267, §5 L282; FUTURE-AI-DATA-CENTER-PLAN §3 L48, §4 L58 |
| Backup provider loss | CPD §3 L123 |
| KMS quorum commit before acknowledgment | MVP §10 L676 |
| Lazily launched updater persists its journal; interrupted operations reconciled after restart | ADMIN §1.1 L38 |
| Audit of administrator changes (platform ownership, delegations, proposals) | MVP §3 L270 |
| Audit envelope bytes, kind registry, interim J1 admission (0.10: §3.5, §3.6, §3.7, INV-TEL-54, CT-TEL-60, OD-TEL-23) | ADMIN §3 L100, L106; ADMIN §1.1 L36; MVP §12 L854; MVP §16 L1087-L1095, L1195; MVP §3 L250; MVP §4 L310; ADMIN §9.5 L332 |
| Storage-side audit admission (0.15: §3.5 `AuditRef`, `IoObjectPublished`, `RpcRequestRejected`; §3.6 domain 0x000F and two kinds; §3.7 S1 and rejection folding; §3.8 spool segment; §3.9 rejection exemption and owed T1 tier; INV-TEL-55; CT-TEL-61..64; OD-TEL-24) | MVP §16 L1085, L1091, L1095, L1195; MVP §20 L1438; MVP §3 L206; MVP §12 L854; ADMIN §3 L100 |
| Credential-integrity and peer-namespace isolation alarms (0.16: §3.6 rows 0x00010003 and 0x00010004 and the 0x0001 domain row, §3.7 "Integrity alarms" and the rule-4 exception, §3.9 row, §3.11 `path`, §3.12 `nvstx_auth_*` rows, §13, CT-TEL-65; the kind-2 rate bound and CT-TEL-66; nv-stx3's rulings on #716 F1/F2 of 6 November 2026: the kind-1 rate bound and CT-TEL-67, `reason` in the kind-1 dedupe key, the open registered reason set) | MVP §16 L1091 (security audit; one namespace's administrator cannot inspect another's records); MVP §16 L1107 (host/security observations with unknown tenant attribution remain system-only); MVP §6 L448 (credential, endpoint binding and namespace service identity agree); MVP §16 L1195 (explicit reserve-full behaviour) |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-18/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft for the M0 freeze |
| 0.1 | 31 October 2026 | Adversarial verification (still draft 0.1): corrected KMS citations (L704 → L676) and three unsupported or misplaced citations; aligned MD family requests with the SEAM-03 registry (no reuse of infrastructure `0x11` or administrative `0x0C`/`0x0D`), the telemetry assignment record with SEAM-03 `0x11 TelemetryAssignment` (OD-TEL-20) and listener names/transports with the SEAM-12 registry; made takeover move a whole shard to its designated same-rack successor; kept permitted reads at the audit recovery floor; added namespace-authenticated internal batches (INV-TEL-51), routing-authority invariant (INV-TEL-52), live-view panel mapping, measurement and reporting rules, vendor-integration rules, fsp01 NVMe-oF and BF3-only stage caveats, CT-TEL-49..55 and about 90 previously uncited architecture obligations; replaced a browser API assertion with a qualify-in-M0 note |
| 0.1 | 31 October 2026 | Cross-seam audit fixes (still draft 0.1; no ID renumbered): TEL ID kind `ShardId` prefix `sh` → `hd` (text form `hd_…`; `CaptureId` keeps `cp` per SEAM-02/SEAM-14); `ClaimClass` taken from `nv-stx-types` with `RuntimeObserved` (local enum removed); `ClockState` uses the SEAM-06 §3.15.3 states; capture label uses `development_epoch` (SEAM-19 OD-DEP-12); audit query `page_size` ≤ 500 (SEAM-17 §3.5); subsystem `storage` added; error fragment renamed `schemas/errors/tel.v1.toml` and the reserve-full management mapping moved to SEAM-20 §3.21 (OD-TEL-21); `IO_PROTECTION_UNSATISFIABLE` in the log example; nv-stx-helper/nv-stx-updater and `nv-stx-provider@nvi-*` added as parties with `dep.helper.*` kinds and a new `nvp` kind range `0x000Exxxx`; one `audit-kinds.v1.yaml` file, no per-seam fragments; SEAM-12 listeners 0x0004 (`cp020.telemetry.checkpoint`), 0x00A0 and 0x00A1 adopted and the baseline host decided (OD-TEL-08) |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: `ProducerId`, `PublisherId` and `ShardId` are SEAM-02 `TypedId`s 0x00A0-0x00A2 minted by the management authority (no derived or u64 form; NVTB header 88 and NVTF header 120 bytes with 16-byte `shard_id`; OD-TEL-20 width decided); `TicketId` → `TelemetrySessionTicketId`; `AssignmentGeneration` requested as a SEAM-02 §3.8 generation and `BaselineEpoch` a TEL-local random tag; `x-amz-request-id` carries the canonical `rq_` text; log `err` object `{code, kind, retry, effect, guard?, origin?}` plus `attempt` and `idem_fp` (SEAM-20 §3.27); MD audit families recorded as allocated in SEAM-03; `nv-stx-rpc` removed from the telemetry same-layer consumers and `nv-stx-billing` conditional on a SEAM-01 edge; `TraceContext` exactly fills SEAM-08's 32-byte `trace` field; `nvstx_md_*` names and labels from SEAM-03 §3.24; `io.*` spans aligned to SEAM-05 W1-W7/R1-R7 (`IoStep`); subsystem `err`, one metric registry with per-seam rows, `nvstx_adm_*` contributed by SEAM-21, open per-metric label rule; audit and racks permissions in SEAM-14 `mgmt:` grammar; K1/V1/C1 stores under the §3.9 reserve tiers; racks routes on `agent.mgmt.cluster` (0x0007); INV-TEL-44 and CT-TEL-18 limited to what MVP §3 L250 and §4 L310 support; console/verifier names marked [PROPOSED] decision, named by product owner 31 Oct 2026 |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: `RequestId` minter adjudication. §3.13 names nv-stx-console as the `RequestId` minter for console-authority `/v1` and PDK `/dev/v1`. `/dev/v1` is on the PDK console API, not the card management host (SEAM-02 §3.2 0x0016, OD-DM-17) |
| 0.1 | 31 October 2026 | Cross-seam convergence round 2: `ProducerKind` plain-code adjudication (no code changed). §3.18 states that `ProducerKind` discriminants are append-only wire codes and that 0 is invalid. A crate without an `nv-stx-telemetry` edge carries them as plain integers (SEAM-03 §3.16 `u8`); protobuf fields carry them as `uint32` (SEAM-25 `CounterCheckpoint`, which is generated into `nv-stx-billing`, a crate that has the edge). The §11 SEAM-03 row is updated |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 3; no code, ID, OD, wire field or crate edge changed): the §3.18 `ProducerKind` rule no longer gives SEAM-25 `CounterCheckpoint.producer_kind` as an example of a crate without an `nv-stx-telemetry` edge. `uint32` is the protobuf encoding of the code, and `nv-stx-billing` has the L1 edge and re-exports `ProducerKind` (SEAM-01 §3.3; SEAM-25 §3.2, §3.9). §3.3 now lists `nv-stx-billing` as a same-layer consumer without the former condition ("only once SEAM-01 adds the edge"), because SEAM-01 §3.3 and `layers.toml` list it. The §11 SEAM-25 row names the re-export. The round-2 row is corrected in place |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; §9 M0 row amended for D17 (still draft 0.1; no ID, OD, invariant, CT, wire field or registry changed): the [ARCH] quote "deliver physical inventory and rack telemetry on BF3 and BF4" (MVP §21 L1570) is kept, and a [PROPOSED] reading citing operator decision, 31 October 2026 (D17) is added: the M0 deliverable is the single-publisher prototype (WP-M0-14), CP-020 is built in DEV-3 (WP-D3-21), and multi-publisher and successor measurements move out of M0 to the DEV-4 multi-card tests and M1 independent-node evidence. The BF4 half stays an M0 item, `NOT_AVAILABLE` until a BF4 is in the lab (operator decision, 31 October 2026 (D8)). This resolves the SEAM-18 row of the M0 plan's §9 "Disagreements with the seam §9 tables" |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): the §9 fsp01 description names the D26 pin (DOCA 3.5.0098); version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | Lane nv-stx3, from the WP-M0-14 Gate A/B default record R-2: OD-TEL-11 names the owner of the persisted `boot_seq`. §3.18: the counter belongs to each producer process at SEAM-19 `/var/lib/nv-stx/producers/<account>/boot-seq`, updated with a temp-file, `fdatasync`, rename and directory `fsync` sequence before the first emission; a missing counter or `u32` wrap restarts at 1 with `reset_seen`; producers hosted by one process share its value. §12 default updated (still open; WP-M0-07 records it). CT-TEL-57 appended. Dependants changed in the same PR: SEAM-19 0.3 (after WP-D1-11's 0.2; §3.9 path row, §3.3 account table, lb and storage `ReadWritePaths`) and SEAM-25 0.2 (`ProducerEpoch` sketch comment). No ID renumbered or removed; no code exists yet |
| 0.3 | 1 November 2026 | WP-M0-07 Gate A pass (lane nv-stx; M0 stage plan Gate A table, D20): OD-TEL-03 (a), OD-TEL-04 (a), OD-TEL-10 (mint a new `RequestId` with a `parent_untrusted` span link), OD-TEL-11 (per-producer counter at the SEAM-19 `producers/<account>/boot-seq` path, which closes lane nv-stx3's R-2), OD-TEL-16 (the feature-gated rule; WP-M0-14 P-10's measured size selects the branch), OD-TEL-17 (own bounded files per the SEAM-19 split; `DEP_AUDIT_RESERVE_FULL` already collapsed into `TEL_AUDIT_RESERVE_FULL`) and OD-TEL-21 (c) closed, each row keeping its default text. OD-TEL-14 stays open: the sealer's sign rate and digest cost come from the WP-M0-10 task 4 measurement, not yet in committed evidence. No envelope, registry, kind, metric, invariant or test changed |
| 0.4 | 1 November 2026 | Lane nv-stx3 as TEL observability owner, reviewed by lane nv-stx (DEP): OD-TEL-16 records the branch WP-M0-14 probe P-10 selects, "included, feature-gated" (the OD itself was closed in 0.3; open/closed counts unchanged). P-10 ran on the aarch64 builder (builder evidence, not card evidence): `xtask dist` stripped release sizes of the client-only `fast_client_probe` 5.05 MiB, `nv-stxctl` 0.41 MiB, `nv-stx-agent` 0.43 MiB, `nv-stx-helper` 0.42 MiB; the conservative upper bound `nv-stxctl` + client 5.46 MiB ≤ 14 MiB and core + client 6.31 MiB ≤ 58 MiB (MVP §3 L195 64 MiB); `cargo tree -i ring` empty for those aarch64 graphs, with the paired positive under `web-transport-quinn/ring`; a workstation loopback check (right ticket decodes NVTF frames, wrong ticket refused `0x0101`). §3.22 `nv-stxctl` row notes the branch. Evidence `evidence/runs/wp-m0-14-p10-20261101/`, manifest `evidence/verification/2026/wp-m0-14-p10-od-tel-16.json`. No envelope, registry, kind, metric, invariant or test changed |
| 0.5 | 1 November 2026 | WP-M0-10 Gate A input (lane nv-stx6, lent by the XO; WP owner nv-stx7; 0.4 is lane nv-stx3's OD-TEL-16 change). OD-TEL-14 closed: audit batches are signed with the sealer's `svc` leaf (ECDSA P-256/SHA-256) under SEAM-13 0.6 §3.19.2 `audit-seal`. This also settles the gap nv-stx raised on #206 (an R1 batch outliving its 24 h leaf could not be verified). The certificate is archived in-stream (nv-stx's option (a), variant (a2)): `sealed_by` gains `sealer_cert_sha256`, an optional `sealer_cert_chain` is carried on a new leaf and on a sealer start, CP-006 starts a new R2 sink at the latest chain-carrying batch, and compaction keeps a referenced chain batch. Two findings were fixed on the way. First, the signature covered `batch_digest` only, so the sealing time and signer were unsigned; `seal_input` now binds both (versioned, domain-separated; v1 starts signed because no batch exists in the field). Second, the batch size bound is now on the whole encoded batch (≤ 1 MiB with the chain, against SEAM-03 §3.23's 1 MiB transaction). Measured on x86_64 at ≈ 0.51 ms per worst-case batch; the A78AE measurement is owed. Signers are `storage` and the admitted `agent`; the pre-admission agent, nv-stx-console, nv-stx-kms (K1) and nv-stx-verifier (V1) are the new OD-TEL-22 (default (a), unsigned until anchored), with K1 to follow as a SEAM-22 + SEAM-13 change. Added INV-TEL-53 and CT-TEL-58; CT-TEL-10 gains the expired-leaf and altered-time pairs. No `AuditBatch` codec or fixture exists yet, so the CTs are rows until it does. Self-review before the PR added two more points. First, a sealer without a valid leaf seals unsigned and never signs with another key or drops the batch (§3.8 Sealer row, SEAM-13 §3.19.2 Availability). Second, the cost row states that load, not the 200 ms timer, sets the batch rate: ≈ 0.49 ms per MiB hashed plus 19.3 µs per signature. SEAM-13 owner review (nv-stx7) added the stream-to-sealer-role binding (Signers row: `storage` for T1/T2, `agent` for J1), mirrored in INV-TEL-53, the verification row and CT-TEL-10's wrong-role pairs, so a valid leaf of another role on the same node cannot sign |
| 0.6 | 2 November 2026 | Co-decision of SEAM-05 OD-IO-18 (Gate A pass, WP-M0-18 task 8; lane nv-stx5, lane nv-stx as document owner). Lands after 0.4 (lane nv-stx3, OD-TEL-16) and 0.5 (lane nv-stx6, OD-TEL-14), by agreement among the three lanes. The §11 SEAM-05 row records the closure: a publication's audit source is its T1 `audit.required` outbox event in the commit transaction (§3.7, as the T1 row already states), and export stays this seam's R1 sealing (`audit-sealer`) and R2 copies. `SEAM_VERSION` 0.6 and the `telemetry-frames.v1.layout.md` header follow. No envelope, registry, kind, metric, invariant, test or open decision of this seam changed |
| 0.7 | 2 November 2026 | D35 contract PR (a) (numbered after #242's 0.6), the `generic-host` deployment profile (operator directive D35; XO decisions D35.1, D35.3, D35.4 and D35.5 of 2 November 2026; D35.2 pending with the operator). New §3.34 "Deployment profiles (D35)" cites MVP §24 and SEAM-19 §3.28. The §10 rule "no VM substitutes" is unchanged for BlueField evidence, and generic-host results form their own evidence class (SEAM-01 §3.22). The physical BF3/BF4 footprint comparisons stay BlueField evidence, and a generic-host footprint is generic-host evidence. NIC counters on a generic host come from its own NIC (for example ENA, qualified in phase 0) or are `unavailable`, never 0. The CP-020 "nv-stx-lb BlueField" wording reads "an lb node". Same-line `bluefield` markers are on the §3.15 rack fast publisher row, the §3.16 NIC-counter row and the §3.30 BF3/BF4 comparison row. No ID added. No BlueField rule is relaxed. No rule here is tagged D35 item 2 or 3; the generic host itself is not deployable until SEAM-19 §3.28's item-2 rules land |
| 0.8 | 1 November 2026 | Lane nv-stx7: the K1 follow-up this document's OD-TEL-22 named, with SEAM-13 0.8 and SEAM-22 0.8. (Written as 0.6; renumbered 0.8 at the rebase after #242's 0.6 and #260's 0.7 landed, per the "whoever lands second renumbers" rule.) §3.8 Signers: K1 is sealed by nv-stx-kms's `svc` leaf `kms`, held by the unsealed leader. INV-TEL-53 maps K1 → `kms`. The verification row names the revocation's effective time as the feed entry's new `effective_from_ms` (SEAM-13 §3.16 rule 7). CT-TEL-10 gains two pairs: the K1 wrong-role pair (DENY a `storage` leaf, PRESERVE the `kms` leaf) and the backdated-revocation pair. OD-TEL-22 drops nv-stx-kms; the agent before admission, V1 and C1 stay open at (a). The closed OD-TEL-14 row notes the `kms` sealer. No layout, registry, ID or code change; no INV, CT or OD added or renumbered |
| 0.9 | 2 November 2026 | D36 per-stage throughput telemetry (lane nv-stx3; line format agreed with lane nv-stx, the WP-D0-13 engine owner, 2 November 2026). Changes: (1) new §3.12.1 "Stage meters and the bench line": the closed write and read stage sets, the `StageMeter` fields (`bytes` as logical bytes leaving the stage, acknowledged durable bytes for `durability` and verified bytes for read `verify`; `ops`, `busy_ns`; the wait split at nv-stx's request into `wait_in_ns` (starved) and `blocked_out_ns` (backpressured); `peak_depth` as a level), the `nv-stx.stage-meter.v1` JSON line, and the rate, utilisation and service-rate derivations with their NO DATA refusals; (2) six §3.12 rows, `nvstx_io_stage_{bytes,ops}_total`, `nvstx_io_stage_{busy,wait_in,blocked_out}_seconds_total` and `nvstx_io_stage_peak_depth`, labelled `{dir, stage}`, system (node) scope because a meter aggregates all namespaces (INV-TEL-09); (3) CT-TEL-59; (4) `schemas/telemetry/stage-meter.v1.schema.json` with golden fixtures, added to the header row; (5) `nv-stx-telemetry` gains the `stage` module. One meter: lane nv-stx's S1a meter emits this line until it is replaced by this module. No existing layout, registry row, ID, code, INV or OD changed; CT-TEL-59 appended |
| 0.10 | 4 November 2026 | HELD for nv-stx, the approver; lane nv-stx3, WP-D0-05 S4c-1a; XO-assigned 4 November 2026. The audit bytes S4c needs to write a J1 `0x0100` audit record in the same batch as a claim consume (XO ruling P6; nv-stx's S4c-1a rulings as SEAM-18 approver). (1) §3.5: `schemas/telemetry/audit-event.v1.proto` (`nvstx.audit.v1`, proto3) is the envelope; field 3 is `kind_code: uint32` only (a renderer never trusts a wire name; there is none; field 25 reserved for an optional name); proto3 presence rule (0 invalid for every required scalar and enum, required messages present); the sub-message layouts (`ClockQualityStamp` mirrors §3.18; `AuditOutcome` the five field-11 values, `accepted_async` not among them; `ModeStamp` `production` or `development{epoch, signature_policy}`; `Actor` with `node_root` and `local_peer`); `details` members numbered by their kind code, with SEAM-17's `mgt.*` members held in this file until SEAM-17 publishes them and a slot for SEAM-14's owed `MgtBootstrapConsumed`; decoded events are never re-encoded. (2) §3.6: the registry is `audit-kinds.v1.toml` (no YAML parser in the workspace; `.yaml` in other seams means this file), with `[[domain]]`, `[[kind]]` and `[[reserved]]` rows, the `cargo xtask codegen` generator `audit-kinds` (`--check`) and the first rows 0x00070001 `mgt.session.bootstrap_consumed`, 0x00070002 `mgt.claim.renewed`, 0x00070003 `mgt.local_only.refused`, 0x000C0001 `tel.audit.reserve_tier_changed`, and (XO, for nv-stx8's nv-stx-lb) 0x00010001 `s3.access.allowed` (namespace, A2) and 0x00010002 `s3.access.denied` (namespace, A1), both owned by SEAM-14 with their `details` owed in its file. For the S3 rows (nv-stx8's answers): field 10 is the `S3OperationId` code, 0 only on a pre-parse `s3.access.denied` (the per-row registry rule `action_zero = "pre-parse-denial"`, which the decoder enforces); a denial without a principal has the `anonymous` actor, which carries nothing, never the client's access-key ID; `denied{reason}` is a registered code name, never free text (now enforced for every kind). Gaps recorded with OD-TEL-23, not settled: `clock` cannot tell a bed system clock from SEAM-06 TrustedTime (the lb reports `Unqualified`); the lb's `source.boot_epoch` (no SEAM-19 boot counter, only a random per-process `InstanceId` at generation 1); the lb's `mode` (it does not read `NodeMode`). The lb's kernel `AuditAdmission` path is not in 0.10. (3) §3.7 "Interim J1 admission" and OD-TEL-23: until the kernel `AuditAdmission` runs in nv-stx-agent, the agent's journal writer admits J1 events in the mutation's own batch, checks the host-journal audit share's tier first and folds local-only refusals per peer uid (one record per 60 s with a `suppressed` count). (4) INV-TEL-54, CT-TEL-60. (5) `nv-stx-telemetry` gains the `audit` module (prost mirror, `encode`/`decode`, the generated registry) and its first dependency, `prost` (already allowed by §3.3); `SEAM_VERSION` 0.10 (stamped by the train's stamp PR since SEAM-01 0.57). Not in this version: batches, sealing and digests (§3.8; OD-TEL-22 keeps J1 unsigned until anchored), the T1/T2/S1 paths, the kernel `AuditAdmission` and reserve-tier enforcement. Requested of their owners (§13): SEAM-02/SEAM-01 the agent's 0x00A3 mint grant; SEAM-14 the `.proto` details file; SEAM-17 the operation codes, `MgtCommon` and the folding's route side. Apart from field 3, whose form changed from "u32 + name" to `kind_code` only (item 1), no existing layout, ID, code, INV or OD changed. R1 (review fixes, same version): action 0 with a `denied` outcome on a kind whose row has no `action_zero` is a refusal vector paired with the pre-parse golden (a mutant that ignored the row's flag stayed green); the "Singular" rule refuses a repeated field number or a second oneof member at every defined level, in the codec and in the reference alike (the reference replaced a repeated message where prost merges it, so the two oracles could disagree); `DecodedAuditEvent` has a redacting `Debug`; the denial reason and error code are a code name of SEAM-20 registry shape, registration being the producer's and renderer's check; `MgtLocalOnlyRefused.route` is the route template or `unrouted`; free text may hold control characters, escaped by every renderer; the `.proto` header and §3.5 agree that field 24 needs no value; OD-TEL-23 gap (4), the pre-parse denial's stream; CT-TEL-60 states that `audit_ref.py --check` is run by the lane and in evidence, not by CI yet. R2 (review fixes, same version): a field key above `u32::MAX` and a varint overflowing 64 bits are refused by the codec's field walk and by the reference alike (the reference masked both and accepted them as an undefined field), with refusal vectors `refuse-field-number-too-large` and `refuse-varint-overflow` paired with `kind-claim-renewed`; a unit test holds the codec's singular-field table equal to the `.proto`'s message structure. R3 (wording, same version): §3.5 "Encoding" and INV-TEL-54 bind the writer to the deterministic encoding and state that a reader keeps another valid form as it got it; refusing those forms is OD-TEL-23 gap (5). R4 (nv-stx8's consumer review; wording, plus the pre-parse golden and two unit tests moved from `AUZ_CREDENTIAL_UNKNOWN` to the request-head refusal `S3_HEADER_SECTION_TOO_LARGE`): field 10 = 0 is limited to refusals before the operation is classified, so a SigV4 or credential denial carries its code; a foreign-namespace credential is recorded as an unknown key (`anonymous`, the endpoint's stream, the unknown-key reason); a pre-resolution target carries no resource and the unresolved bucket string appears in no field, and after resolution the target scope is the endpoint's namespace; `anonymous` is an envelope marker, not an access mode; OD-TEL-23 gains gaps (6), the anonymous-denial reserve drain with nv-stx8's folding default, and (7), handshake refusals. R4b (review advisories, same version): a 61st vector, the golden `s3-access-denied-unknown-key`, pins the "No principal" shape; SEAM-07 citations name §3.5 resolution steps 7 and 8. R5 (review advisories, same version): `resource_id` is the resolved `BucketId` only after the kernel resolves the bucket name, which follows verification (SEAM-07 §3.9 tag 5), so the unknown-key golden carries the namespace scope and no resource; a head naming no operation the producer can classify may carry action 0; §3.6 and the `.proto` comment use "could be classified"; CT-TEL-60 names the unknown-key golden and its test requires both `s3.access.denied` shapes by name; OD-TEL-23 gains gaps (8), the producer's foreign-key/unknown-key pairing, and (9), no S3-class text in field 22 or `resource_kind`; the OD schedule row points to the nine gaps. No layout, ID, code, INV or OD changed. R6 (nv-stx's approval review, same version): §13 records `schemas/errors/tel.v1.toml` with `TEL_AUDIT_RESERVE_FULL` as owed before or with S4c; the unknown-key test also checks the stream scope and the request and trace IDs. R7 (SEAM-01 0.57 conversion, same version): rebased onto main 31de5585 as one commit; this row became this fragment; the Version row, catalogue line, `SEAM_VERSION` and schema headers are left to the stamp PR. R9 (gate finding after the rebase onto 4715f69d): `cargo xtask seam-stamp` re-runs the `audit-kinds` generator on its view (`seam_stamp.rs` `VIEW_GENERATORS`, held equal to `codegen::GENERATORS` by a test), so the stamp PR also rewrites line 1 of `crates/nv-stx-telemetry/src/generated/audit_kinds.rs` and `codegen --check` stays green after it; a SEAM-01 0.57 tooling fix with no SEAM-01 contract change, carried here at the request of nv-stx5, the 0.57 tooling's author, who reviews it |
| 0.11 | 5 November 2026 | WP-D0-05 S4c-1 (lane nv-stx3; HELD for nv-stx, the owner; version XO-assigned 5 November 2026; with SEAM-01 0.63, SEAM-02 0.31, SEAM-12 0.7 and SEAM-20 0.26 in one contract PR). (1) **§3.4 log field table, `node` row:** "when known" (was "yes"). The field is present once the node's identity is activated (SEAM-13 §3.5); before activation it is absent, the record's `scope` is `system`, and nothing is invented in its place (the Q11 item owed to nv-stx4, WP-D0-04 task 4). (2) **§6 and `schemas/errors/tel.v1.toml` (new; nv-stx ruling Q-A (a)):** the fragment registers only `TEL_AUDIT_RESERVE_FULL`, domain 0x12 (SEAM-20 §3.5), ordinal 1, kind `resource_exhausted`, `RetryClass` `after_change`, effect `none` (the reserve tier is checked before any side effect, §3.7). `cargo xtask codegen` generates `nv_stx_errors::tel`. The other §6 rows stay unregistered until this seam states their kind and `RetryClass` name; each then takes its code position in the table as its ordinal, codes counted and not rows (a partial domain, as SEAM-21's); the table is append-only, so a later code takes a new row at the end and the next free ordinal. This delivers the 0.10 §13 item owed "before or with S4c" (R6). (3) **§3.7 "Refusal folding" (with SEAM-17 0.16 §3.10.4):** the row now says "per fold key", not "per peer uid": the key is the uid locally, SEAM-12's `SourceKey` on TCP, and the console binding on the channel, in a table of at most 1,024 keys per transport plus one overflow key, so a transport writes at most 1,025 records per 60 s window. A window's record is written at its first refusal and carries the earlier window's folded count. A crash can lose only the in-memory count since a key's last record, the one bounded exception to "none is dropped" |
| 0.12 | 5 November 2026 | (lane nv-stx4, WP-D0-04 task 9; XO allocation of 5 November 2026; reviewed by nv-stx3, who asked for these rows on #653):<br>- **§3.30, the footprint report table.** It gains a row for `ip_egress_packets` and `ip_ingress_packets` (packets). They are the deltas of systemd's `IPEgressPackets`/`IPIngressPackets` for the core's slice, taken only within one `InvocationID`, as SEAM-19 §3.23 (0.35) defines them. The row also states the method of `network_bytes` (the `IPEgressBytes` + `IPIngressBytes` delta of the same window).<br>- **Unavailable, never 0:** a changed invocation, an unloaded slice or `IPAccounting=no` gives `Unavailable` (INV-MGT-44's rule, unchanged).<br>- **Why:** SEAM-19's `FootprintReport` (task 9 code) carries the two fields, and §3.30 is the table its schema `footprint-report.v1.schema.json` renders; without the row the schema would carry fields this seam does not list.<br>- **Unchanged:** every other §3.30 row, the metric and audit registries, and every INV, CT and OD. |
| 0.13 | 5 November 2026 | (lane nv-stx3, SEAM-18 owner; XO allocation of 5 November 2026; owed from the #653 review and #666's task 9 note, item A4; text only):<br>- **§3.30, the footprint table's "each field" row.** It named a third field form, `Target{value}`, that no producer, schema or owner text has. The row, now "each measured field", says each measured field is SEAM-17 §3.11.1's `Measured<T>` (the descriptive `core_version`, `core_artifact`, `platform`, `state` and `interval` keep their own SEAM-19 §3.23 types): `measured` (`value`, `interval_s`, `method`, `as_of`) or `unavailable` (`reason`), tagged by `"status"` in SEAM-17's JSON form. The [ARCH] rule is unchanged: measurements, unavailable counters and proposed targets stay distinct, and unavailable is never zero (ADMIN §1.2 L52; COV §3 L85).<br>- **Where proposed targets live.** A proposed target is never a field form. `footprint-report.v1` (SEAM-19 §3.23 `FootprintReport`; its schema is closed, with `additionalProperties: false`) carries none. SEAM-17 §3.11.1's `Footprint` management view carries them as its separate `targets` list (`ProposedTarget`), labelled "proposed target".<br>- **Owners.** The report and its schema are SEAM-19's. SEAM-17 owns the `Measured<T>` wire shape and the `Footprint` view. This seam's row follows them.<br>- **Unchanged:**<br>&nbsp;&nbsp;- §3.30's generic `Observation<T>` sketch, whose `basis: ValueBasis` keeps `Target`: a different type, not a footprint field form;<br>&nbsp;&nbsp;- every other row, the registries, and every INV, CT and OD.<br>- **Still owed (drift recorded, not fixed here).** The other rows of §3.30's footprint table still use names that differ from `footprint-report.v1`:<br>&nbsp;&nbsp;- the table has `cpu_seconds`, `cpu_ratio_of_one_core`, `wakeups_per_second`, `cgroup_bytes`, `anon_bytes`, `file_bytes`, `peaks`, `audit_bytes`, `build`, `activation`, `profile`, `instrumentation` and `observed_state`;<br>&nbsp;&nbsp;- the schema has `cpu_usec`, `wakeups`, `cgroup_memory_bytes`, `cgroup_memory_peak_bytes`, `core_artifact` and `state`;<br>&nbsp;&nbsp;- §3.3 places `FootprintReport` in nv-stx-telemetry `observation.rs`, but it is the agent's `footprint/report.rs`.<br>A later SEAM-18 version aligns them; the XO allocates its number. |
| 0.15 | 5 November 2026 | (lane nv-stx6, X10a; XO assignment and IDs of 5 November 2026; owner reviews: nv-stx3 for SEAM-18, nv-stx for SEAM-05 and SEAM-08; plan `PLANS/implementation/notes/X10-seam18-0.15-audit-admission-plan.md`, rulings in its §12 item 8). Storage-side audit admission, contract text and bytes; the kernel code is X10b:<br>- **§3.5.** The `AuditRef` wire message (stream, `event_id`, one position member; at most 128 bytes, the SEAM-08 0.13 bound; self-describing because `persisted` outlives its envelope). Two `details` members: `IoObjectPublished` (131073, SEAM-05's: `commit_id`, `internal_generation`, `public_version_id`, `version_seq`, no key or digest) and `RpcRequestRejected` (983041, SEAM-08's: the closed reason enum, the peer `NodeId` with `peer_verified`, the first and last `RequestId`, `folded`). New rules: `action` of an `rpc.*` kind is SEAM-08's `service × 0x100 + method` code, with the reserved `PRE_DISPATCH` code before a method is decoded, never 0; the `rpc.request.rejected` envelope names nothing beyond the `RequestId` (node scope, a `system` actor only for an admitted peer, `local_peer` for a forged one).<br>- **§3.6.** Domain 0x000F `rpc` (owner SEAM-08; unrelated to SEAM-02's `TypedId` kind 0x000F `PrincipalId`). Rows 0x00020001 `io.object.published` (A1 in every namespace, SEAM-05 0.6) and 0x000F0001 `rpc.request.rejected` (infrastructure, S1, A1).<br>- **§3.7.** S1, the node protected spool: storage only in 0.15 (kernel feature `audit-spool`; the lb's spool waits for SEAM-19 OD-DEP-36), the position, group-commit `fdatasync`, directory `fsync` at segment creation, fail closed, data-pool placement, and its 0.15 lifecycle. Rejection folding, stated as emission-time rate limiting and not compaction: the fold key, the 60 s window, the window-end summary, 1,024 keys plus one overflow key per (listener, reason) (revision 2), the bounded crash loss, and answer-first.<br>- **§3.8.** The spool segment: NVJ1, `JournalHeader` `format_version` 2 `kind` 2, `0x0100` frames only (SEAM-19 CT-DEP-87).<br>- **§3.9.** Rejection records are admitted down to `mutation-floor` and held in memory at `recovery-floor` (this seam's recorded exemption); the namespace outbox tier for T1 is owed, failing closed through SEAM-03 `MD_OUTBOX_BACKPRESSURE` until it is decided; the spool's 256 MiB budget.<br>- **Revision 2 (nv-stx3's #708 review and owner rulings Q2, Q3; nv-stx's MED-1, MED-3):** §3.5 `AuditRef`: each stream kind fixes its partition (T1 and T2 a 2-byte big-endian `u16`, T1's equal to `outbox.partition`; the others empty, `Invalid(stream.partition)`) and its position (T1 outbox, T2 head, S1 spool, J1 journal, K1/V1/C1 external with store kms/verifier/console, `Invalid(position)`), enforced in both codecs; the bytes are canonical (unknown fields, written-out defaults and out-of-order fields are `Malformed`), because SEAM-05 and SEAM-08 store and compare them; golden `ref-at-bound` becomes the refusal `refuse-ref-at-bound-unknown-field`, golden `ref-outbox` is fixed (its partition now equals its outbox partition), `ref-head` gains its 2-byte partition, and V1 and C1 goldens are added; the largest real form is 99 bytes (86 with one-byte `boot` and `seq`), was 117. Field 4's size is ≤ 60 B (was "≤ 40 B"). `rpc.request.rejected` (Q2, L3): stream S1 with an empty partition, `request_id` equal to `details.first_request_id`, a `system` actor only for `nv-stx-lb` or `nv-stx-storage`, each with paired vectors and a storage-peer golden. §3.6: for a refusal kind A1 means "mandatory, never dropped", not pre-acknowledgement (L5). §3.7: one overflow fold key per (listener, `reason`) with its record shape (L4; 2,058 records per listener per window at most, was 2,050); the spool's boot is `max(boot_seq, 1 + the highest boot on disk)` and segments are linked without replacement (MED-1, CT-TEL-62 case); an absent or unverified spool mount refuses with `ERR_DEPENDENCY_UNAVAILABLE` until this seam's §6 `TEL_AUDIT_UNAVAILABLE` is registered (owed), never `TEL_AUDIT_RESERVE_FULL`. §3.8 "The spool segment": segment names carry the boot, and the one statement of the seq rule: the NVJ1 frame seq per (node, boot) from 1, `created_seq` its header frame's seq, `AuditRef.spool.seq` the event frame's seq, and a boot whose lowest `created_seq` on disk is above 1 is a detected gap (SEAM-19 §3.20 cites it). No new ID<br>- New IDs, from the XO: INV-TEL-55, CT-TEL-61 (no foreign identifiers), CT-TEL-62 (spool durability), CT-TEL-63 (spool tiers), CT-TEL-64 (folding), OD-TEL-24 (the deferred forwarder). §14 trace row.<br>- Bytes in this change: `audit-kinds.v1.toml` (domain 0x000F, the two rows), `audit-event.v1.proto` (`AuditRef`, `IoObjectPublished`, `RpcRequestRejected`, `RpcRejectReason`, `ExternalStore`), the codec mirror in `nv-stx-telemetry`, and CT-TEL-60's reference vectors regenerated<br>- **Revision 3 (nv-stx's #708 re-review, MED-2 residual and LOW-7), §3.8:** a segment's temporary file is named `.tmp-s1-<boot:08x>-<created_seq:016x>.nvj`, opened with `O_CREAT`, `O_EXCL`, `O_NOFOLLOW` and `O_CLOEXEC`, and a leftover is unlinked at open before the boot is chosen, so a crash during create never leaves the spool `ReadOnly`; a listing or header-read error fails closed and never falls back to `boot_seq`; the chosen boot is written back to `boot-seq` (temporary, `fdatasync`, rename, directory `fsync`) before the boot's first segment; the loss of a boot's tail segments, or of a whole boot, is stated as undetectable from the spool alone until the forwarder's cursor (OD-TEL-24). §3.18's `boot_seq` row names that write-back, so a raised value is never read as corruption. Per nv-stx3's #708 re-review (N2, N3): §3.5 `AuditRef` states that the ref's stream is built by kernel admission from the admitting path's stream (§3.7) and never copied from the event envelope, so an event admitted on S1, J1, K1, V1 or C1 gets an empty ref partition, on T1 the outbox partition and on T2 the audit head's partition (`AuditHead.seq` per `(domain, scope, partition)`); a reader locates an event by the ref's position, never by comparing the ref's stream with the envelope's, and enforcing the per-kind partition rule on the envelope carries to X10b (main's frozen J1 golden `fields-all` carries partition `0001`). Four paired refusals, `refuse-ref-t1-external-position`, `refuse-ref-t2-external-position`, `refuse-ref-s1-external-position` and `refuse-ref-j1-external-position` (`Invalid(position)`), put a valid `external` position under T1, T2, S1 and J1; `audit-ref.v1.vectors.txt` is regenerated (48 refusals become 52) and CT-TEL-60's refusal test pins the four names and its floor. After the revision 3 gates, §3.8 "Names" states both crash points of nv-stx3's N1 (before the link, and after the link but before the temporary's unlink, where both names are one inode and the segment stays intact), cleanup through `unlinkat` from the directory's descriptor, a failed cleanup leaving the spool unopened, and segment reads at open with `O_NOFOLLOW` and a regular-file, storage-owned `fstat` check; CT-TEL-62 gains those cases; CT-TEL-60's event refusal test pins INV-TEL-55's sixteen `refuse-rejected-*` names with a floor of 77. No new ID |
| 0.16 | 5 November 2026 | (lane nv-stx7; XO registration of 5 November 2026; nv-stx3 reviews as SEAM-18 owner and accepted the two-kind shape, the names, answer-first and the `nvstx_auth_*` names; HELD until SEAM-14 0.28 lands; [PROPOSED]) The credential-integrity and peer-namespace isolation alarms:<br>- **§3.6:** two registry rows, `auz.credential.seal_integrity_failed` (0x00010003) and `auz.peer.namespace_mismatch` (0x00010004): stream `infrastructure`, A1 as a refusal kind, owner SEAM-14, details `auz-audit-details.v1.proto#CredentialSealIntegrityFailed`/`#PeerNamespaceMismatch (owed)`. The new block "Rows 0x00010003 and 0x00010004" fixes the details field shapes SEAM-14 implements: kind 1 `optional` `credential_id`/`credential_generation` (present only for `aead`; absent for `malformed` and `foreign_owner`, whose values have no trusted IDs, as SEAM-14 0.28 and SEAM-03 0.31 leave them), the read scope's `tenant_id`/`namespace_id` (never the owner the record claims), `reason` (`aead`, `malformed`, `foreign_owner`; an open set, nv-stx3's ruling on #716: reasons are registered in the row, a new reason is a row change, an unknown code is malformed at decode, 0 stays refused, codes are append-only and never reused, the counter's `{reason}` label takes only registered values; SEAM-03's principal-facts reason, nv-stx's SEAM-03 0.32, pending, lands as a row change in its own version), the `optional` 8-byte `record_fingerprint` (first 8 bytes of SHA-256 over the stored record's metadata key, SEAM-20's 8-byte fingerprint shape, not reversible to an access key ID) and `unadmitted`; kind 2 `endpoint_namespace`, the cache path's `optional` `answer_namespace` (a decoded ID, never free text), `decoder_rule` (`credential_answer_namespace`, `grant_namespace`; SEAM-03 has no closed refusal list, so this seam defines it), `path` (`cache`, `meta`), `peer` (the lb's `StorageFacts.instance`, never a value from a C2 answer), `optional` `peer_node_id`, `unadmitted` and the overflow-only `optional` `overflow_count`, `overflow_first_peer`, `overflow_last_peer`; dedupe per (`credential_id`, `credential_generation`, `reason`) per process lifetime (kind 1, `aead`; `malformed` and `foreign_owner` keyed in memory by read scope, stored key bytes and `reason`; `reason` is in the key by nv-stx3's ruling on #716 F2, so a record that changes reason is never suppressed) and per (`endpoint_namespace`, `path`, `peer`) per fixed 60 s monotonic window (kind 2), each a 1,024-entry LRU that never silently drops an unseen key. Kind 2's rate bound (nv-stx3's ruling as owner, on the gate's SEC MED; 0.15's overflow-key pattern): per `path` and window at most 16 ordinary events, then the window's further combinations fold into one overflow event per (`path`, window) that names no namespace beyond the first and carries `overflow_count` and the first and last peers, so a node writes at most (16 + 1) × 2 = 34 kind-2 events per window whatever the peers answer; the counter still counts every occurrence. Kind 1's rate bound (nv-stx3's ruling on #716 F1, 6 November 2026, replacing the earlier "kind 1 needs none": a store with many corrupt records is an unbounded input even though peers do not choose it; the kind-2 pattern): per `reason` and the same fixed 60 s window at most 64 ordinary events, then the window's further occurrences fold into one overflow event per (`reason`, window) with `overflow_count` and the first folded occurrence's other fields, flushed as kind 2's; a folded occurrence does not mark its key admitted; the counter still counts every occurrence, and admission never gates or changes the answer (§3.7). The 0x0001 domain row names the alarms as infrastructure (S1 node spool, node scope, no fan-out; system-only, MVP §16 L1107).<br>- **§3.7 "Integrity alarms":** answer first and off the answer path (admission enqueued after the response is written; neither the answer nor the next request on the connection waits on the spool `fdatasync`, so timing and durability stay identical to the unknown-key path, never a fixed 403 or an alarm-only 503; nothing before the answer waits: one atomic add, a dedupe lookup that treats a held set as not holding the key, and an enqueue that counts a full queue as not admitted); the S1 node-scope envelope (no target resource, no tenant or namespace outside `details`, `action` the C2 `nvrpc/1` code, 0x0204 for `LookupCredential`; actor `anonymous` or `system {service}`; outcome the code the caller saw); visible loss (an occurrence refused at `recovery-floor`, by a full admission queue or by a failed spool write is kept in its dedupe entry, with its first not-admitted occurrence's envelope and details, and written as `unadmitted` by the key's next admitted event or at reserve relief, as 0.15's fold count is, with the counter and one `tracing::error!`; a crash, the eviction of an entry holding a count, or a held dedupe set loses only that count, never the counter or the log line); producers stay on their interim log until a spool exists. Ordering rule 4 gains the exception: these kinds are never forwarded into, or fanned out to, a namespace stream; a forwarder moves them only into infrastructure T2.<br>- **§3.9:** the recorded exemption: admitted at `normal`, `warn` and `mutation-floor`, not at `recovery-floor`, with the bound of what these records take from the reserve per window per node ((64 + 1) × the registered reasons kind-1 events, 195 with today's 3; 34 kind-2 events); INV-TEL-02 unchanged.<br>- **§3.11/§3.12:** `nvstx_auth_credential_integrity_faults_total{reason}` (storage, CP-019) and `nvstx_auth_peer_namespace_mismatch_total{path}` (lb), sys scope, counting every occurrence; the token is `auth` (no `auz` token); `path` joins the per-metric key list.<br>- **§10:** CT-TEL-65 (`tests/ct_tel_65_integrity_alarm_kinds.rs`), which pins the stream the generator does not check, with a PRESERVE pair on 0x00010001/0x00010002; two CT-TEL-60 goldens from `audit_ref.py`; CT-TEL-66, the kind-2 rate bound (DENY 2,000 combinations in one window give 16 events and one overflow event with `overflow_count = 1,984`; PRESERVE the next window's new combination gets its own event), owed with the first kind-2 producer (#701's lb check-2 site, once the lb spool exists); CT-TEL-67, the kind-1 rate bound (DENY 1,000 distinct faulty records with one reason in one window give 64 events and one overflow event with `overflow_count = 936`; PRESERVE a second reason in the same window gets its own 64, and the next window starts fresh), owed with the first A1 kind-1 producer (the SEAM-14 cp-019 interim becoming the admission). **§13:** requests to SEAM-14 (the two details messages with kind 1's `overflow_count` and open `reason` set, the envelope codec rule, the producers' switch with kind 1's window bound, the interim dedupe naming `reason` in its key as SEAM-14 0.29 (pending) does, the `metrics.v1.yaml` rows, and the correction of 0.28's "carry the access-key ID") and SEAM-03 (a typed discriminator for the namespace refusal). **§14:** a source-trace row. |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 10 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | OD-TEL-14 confirmed closed at M0 by WP-M0-10 evidence on the fsp01 BF3 (lane nv-stx7; `m0-crypto-bench-1`, #982): the owed A78AE sealing cost is replaced, in the row and in the §3.8 cost row, by figures computed from the per-primitive medians (≈ 0.81 ms per worst-case 1 MiB batch, ≈ 8.7 ms/s for the 10 000 events/s example), not measured on a sealed batch; single-card development evidence; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.6 kinds `mgt.session.created` (0x00070004) and `mgt.session.revoked` (0x00070005): stream node (J1), A1, owner SEAM-14, details `auz-audit-details.v1.proto#MgtSessionCreated` / `#MgtSessionRevoked` (owed), envelope J1 Node scope, actor principal {realm `local`, `session_id`}, target {Node, resource_kind `node_session`, the session ID}, claim class RuntimeObserved, as #1015 registered them (lane nv-stx4, S1.11; goldens `kind-mgt-session-created` / `-revoked` in `audit_ref.py`); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | Domain 0x000A gains the development-mode kinds `dev.mode.enable` (0x000A0002), `dev.mode.disable` (0x000A0003) and `dev.mode.refused` (0x000A0004; one record per refusal, written before the answer, none on a persistence failure), all A1, and the class row names them, as #1027 registered them (lane nv-stx3, S1.7/S1.8); [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.6 adds `mgt.session.login_failed` (0x00070006) and `mgt.session.login_throttled` (0x00070007), node (J1), A1, owner SEAM-14, details `MgtLoginRefused`, with §3.7's fold (one record per kind and source key per 60 s window, at most 1,024 keys plus one overflow key, written after the answer), and `mgt.session.created` gains the node claim's restricted session as a second producer, as #1033 built it (lane nv-stx4, S1.11 items 4/5); `mgt.claim.renewed` (0x00070002) gets its producer in the renewed claim's `0x8023` batch, as #1038 built it (lane nv-stx4); [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | Audit kind `dev.mode.ineligible` 0x000A0005 (node stream, A1, owner SEAM-19, no details; `action` 6 with the production mode stamp) (#1056); clarified in place at 1.0 |
| 1.0 | 8 November 2026 | Lane nv-stx3's pilot rows of merged #1103, #1153, #1156 and #1183: §3.5 (the envelope of con.binding.requested) and §3.6 (the con.binding.requested kind row and details message, con.binding.activated and con.binding.removed, the alg members of ConBindingActivated, the owed con.binding.renewed kind). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Lane nv-stx3's pilot rows of merged #1310 (S1.6 S6m): §3.10 the node route as served: ascending journal position, the item view v1 (the first members of the `nvstx.audit.v1` JSON mapping, append-only), `sealed`/`verified` false until host batches are sealed, `independent_copy` "none", an undecodable payload as an `unreadable` item, and `truncated_before` null while the host journal keeps every record. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | #1416 (WP-D3-29 task 5, lane nv-stx3): §3.6 records `con.device_group.changed` (kind `0x000B0012`, action 29) as the interim audit record of each console device-group write. The console store writes it through its `0xC00C` family in the write's batch, and the kind is reserved for the C1 move, with no `audit-kinds.v1.toml` row yet. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Lane nv-stx3's CP-006 and CP-020 contract rows, as SEAM-18 owner (fragment version set by the owner, XO; 1.0-09 is #1460's, so this is 1.0-10). §6: `TEL_AUDIT_SINK_UNQUALIFIED` is kind `validation_failed`, `RetryClass` `no`, effect `none`, TEL ordinal 3 at its code position. CP-006 sink configuration raises it when an audit (P2/R2) sink has no durable acknowledgment (OTLP metrics sink, vendor export; CT-TEL-11), before anything is stored; management 422, no S3 mapping; its `tel.v1.toml` entry lands with the CP-006 slice. §3.21: the provider family `nv-stx.telemetry.v1` (SEAM-16 §3.19 registry), with method 1 `checkpoint` (one NVTC frame to baseline intake; NVTB, NVTF or undecodable bytes get a registered invalid-request code and change no state), method 2 `resume` (strict JSON `{tenant, namespace, cursor\|null}`, the scope from the caller's authorization and never the cursor, INV-TEL-27; a `resumed` or typed `reset` outcome) and `ERR_FEATURE_PLANNED` for every other method; the cursor `c1.` + base64url(epoch ‖ seq ‖ 8-byte HMAC-SHA-256 tag over tenant ‖ namespace ‖ epoch) under an in-memory key, so a restart resets every cursor; code in WP-D3-21 slice 1. Header: `metrics.v1.yaml` and `prometheus-mapping.v1.yaml` are created by the first slice that emits a metric or serves `/metrics`, and the CP-006 sink-configuration schema `schemas/config/telemetry-sink.v1.schema.json` is planned beside them (one sink, one scope, secret references only, an `audit` flag that requires a durable-ack sink class). Compatible additions; no new ID kind or OD. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | Lane nv-stx3's follow-up to 1.0-10, as SEAM-18 owner. §3.21 row "Provider family `nv-stx.telemetry.v1`": the `checkpoint` body's NVTC layout is §3.20 (Internal frames: NVTB fast batches and NVTC reliable checkpoints), not §3.18. The row now also says that the nvpv/1 `checkpoint` method is the host-local intake from the supervising host, that collectors' network intake stays the `cp020.telemetry.checkpoint` listener (0x0004, mTLS `nvtel-ckpt/1`) in a later slice, and that both feed the one baseline intake and its checkpoint-only rule (INV-TEL-23). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1661 (S6.20 E3a, lane nv-stx3, SEAM-18 owner; rows numbered by lane nv-stx): §3.7 ordering rules gain "T1 carried": on one-sync, the carrier's `fdatasync` holding `request_id` and `audit_event_id` is the durable admission of the PUT's T1 `io.object.published` event (INV-TEL-02), its sequence stays the outbox and kernel order is unchanged (INV-TEL-01); a replay re-drives an already-admitted event with source `Live`, not `Reconciled`, and the envelope marker for a v1 replay with a reminted event ID is owed. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1396 (S4.22 step 1, owner lane nv-stx3; rulings S422-R1..R6). The registry is `schemas/telemetry/metrics.v1.toml` with `histogram-buckets.v1.toml`; §1-§12's `.yaml` mentions now name them, and history rows keep their wording. The Prometheus mapping is "names unchanged" with no mapping file. §3.11 "As built": the generator `metrics-registry` with the CT-TEL-20 lint and source scan, `export::prometheus` for one scope, and `SeriesBudget` overflow (one overflow series per metric reserved up front; a closed-enum miss or an over-long value counts as overflow). §3.12: the registry's 116 rows; where §3.12 leaves a type, set or unit open, the registry's `note` records what it inferred; `todo_domain` keys owe a domain from their owning seam; four label-reuse conflicts (EC `op`, `pf_disk_io` `op`, KMS `op`, `md_txn` `outcome`/`class`) are recorded. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | `.yaml` registry mentions follow #1396 (f323dfcb3): metrics.v1.toml. §13 item 4's SEAM-03 and SEAM-03/09/12/15/21 rows name `metrics.v1.toml`; §3.11's S422-R1 note and the history rows keep their wording. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1254 (WP-D1-01 C1a) and #1287 (T5), on main through #1316 (6685fa674); nv-stx3's rulings as SEAM-18 and SEAM-23 owner, 8 November 2026: §3.6 "Console kinds and stream sets, as built": a kind row's `stream` is one class or a non-empty set (codegen `KindRow.streams`; the codec and `audit_ref.py` refuse a kind outside its set), the five `mgt.session.*` kinds are `["node", "console"]`; `con.binding.revoked`/`admin_removed` and `con.enrollment.grant_created`/`revoked`/`consumed`/`mismatch` (0x000B0005-0x000B000A, console, A1, details none) and `con.desired_state.updated` 0x000B000B (`ConDesiredStateUpdated` {from_revision, to_revision}); `LiveSource.console_id` field 4 (exactly one of `node_id`/`console_id`; C1 needs `console_id`); `MgtOrigin` 6 `http_console`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | §3.6: console kinds `con.dev_session.started` 0x000B000C (details `none`, audit code 23) and `con.dev_session.invalidated` 0x000B000D (system actor, audit code 24) with `ConDevSessionInvalidated` {node_id, pinned_epoch, observed_epoch, observed_mode}, oneof member 720909 (#1303 WP-D1-01 T6b, lane nv-stx4, on main through combined B 6685fa674). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Daily docs 20261110 (#1664, f65aba775; SEAM-23 owner nv-stx3): §3.6 `con.binding.removed` 0x000B0003 also records a node-root console unregister: action 14, actor node-root, the request ID in field 12, `ConBindingRemoved` fields 5-8 (`from_state`, `credential_generation`, `unchanged`, `initiator` = 1 local), empty `claim_id`, `cause` 0; a repeat on a removed binding is one audit-only record with `unchanged`. The kind row's comment in `audit-kinds.v1.toml` still names only the claim-failure use (code-side follow-up). Clarified in place at 1.0 [PROPOSED] |
| 1.0 | 11 November 2026 | §3.6 "Console C1 kinds as built" (#1710 folding #1709/#1721/#1727/#1734, and #1423; nv-stx3's rulings as SEAM-18 owner, 9-10 November 2026): `con.admin.role_changed` 0x000B000E, `con.source.changed` 0x000B0013 and 0x000B0017-0x000B0021 (`con.enrollment.requested`/`approved`/`denied`/`redeemed`/`mismatch`/`expired`, `con.device.updated`, `con.job.created`, `con.dev_session.created`/`operation`, `con.store.recovered`), each stream console, A1, owner SEAM-23, with its details and SEAM-17 action code; `con.device_group.changed` 0x000B0012 is now a C1 row, and trust, eviction and import stay interim string kinds. The kind table gains `io.replay.record_quarantined` 0x00020002 (#1667). §3.12 gains `nvstx_console_enrollment_polls_total{answer}` (owner SEAM-23, ruling K1). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | Merged #1499 (S0.7 WP-M0-07 task 7, lane nv-stx): §3.6 kind rows `mgt.account.created` 0x0007000D and `mgt.account.disabled` 0x0007000E (node, J1, A1, owner SEAM-17), details `MgtAccountChanged` {common, `principal_id`, `role_set` bits}, never the login, password or verifier; actions 39 and 40. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 12 November 2026 | Merged #1908 (103face8e, S2.2 tasks 5b, 5c, 5d-a, lane nv-stx4), #1909 (4259febd2, the revoke, lane nv-stx6) and #1944 (fa2a8f68a, lane nv-stx3): §3.6 kind rows `ext.installation.disabled` 0x00080007, `ext.installation.enabled` 0x00080008, `ext.package.staged_removed` 0x00080009, `ext.installation.removed` 0x0008000A and `ext.installation.revoked` 0x0008000B (node, J1, A1, owner SEAM-16; details `ExtInstallationDesired`, `ExtPackageStagedRemoved`, `ExtInstallationRemoved`, `ExtInstallationRevoked`; actions 74-77; the revoke's reason never in the audit stream); §3.4 the interim process logs of nv-stx-storage and nv-stx-lb (`nvstx.log.v1` subscriber installed first in every build, `RUST_LOG` else `info`; storage's one INFO `nv-stx-storage starting` line with `version`, `build`, `profile`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 16 November 2026 | Daily docs 20261116b: SEAM-18 owner rulings of 16 November 2026 (nv-stx3), recorded as rulings; section text follows the code. (R7) The plugin installation `installed` record (`InstallStateCode` 6) is written before the helper's `InstallRelease` answers; while the create's operation runs, the view shows `state_reason: install_pending`. (R10) INV-TEL-09/-10: namespace metric samples are held in a separate agent store, never enter `SystemMetricSource` or the system exposition, and are rendered only through a namespace-scoped route; unknown metric names or label keys from the wire are refused (mapped through the registry to a `&'static MetricDesc`). (R15, S6.23 M6b) `top.membership.changed` 0x00060001 is one kind with a details status enum (0 invalid, 1 PROVISIONAL, 2 FINAL); FINAL at most once per (member, cluster_epoch), atomic with the rejoin, and refused without a prior PROVISIONAL; `pending_buckets` bounded plus a count; the first infrastructure T2 producer fails closed at the mutation floor (`TEL_AUDIT_RESERVE_FULL`, the whole release transaction writes nothing). (R20, interim until OD-TEL-24) product builds write `top.membership.changed` to infra T2 0x12/0x13 unsealed for the M6b release, FINAL and the admin declare; the append is in the change's transaction and a refused append refuses the change (`TEL_AUDIT_RESERVE_FULL`); the cluster-wide `INFRA_HEAD_BUDGET` (~921) is accepted until the sealer lands; infra stream only; `pending_buckets` 0 is honest while the window is shut (doc comment at the writer); the action code comes from the XO register. SEAM-03 co-owner conditions for the same slice are in SEAM-03 1.0-35. No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119, recorded as built: (1) §3.22 pre-authentication (#2576, #2566's review MED; XO: before enabling): a session slot (cap 64, full `0x0108`) is taken only after the hello's ticket verifies; `PREAUTH_DEADLINE` = 2 s (inside the 5 s hello bound) covers handshake, CONNECT/accept, first bidi stream and hello, and past it the connection closes (no hello: `0x0101`) with no slot; `MAX_PREAUTH` = 128 connections, one more refused before its handshake; an Initial from an unvalidated address gets a stateless Retry and no slot (`providers/cp-020-rack-telemetry/src/fast.rs:128`). (2) §3.22/§3.19 drift (#2566 L6): no AUZ re-check at hello, the CONNECT path is unchecked (only `Origin`), and the snapshot's `assignment` is `state: unavailable` (`no_assignment_authority`) while listing `endpoints` (`providers/cp-020-rack-telemetry/src/provider.rs:380`). (3) §3.14 `ext.hook`: `binding_generation` is the bound binding's generation on the bound `put.admit` path, `null` when unknown (#2582; `services/nv-stx-storage/src/exec/put_admit.rs:326`). (4) §3.21: method 3 of `nv-stx.telemetry.v1` is the host method `integration_status`, a strict-JSON report of at most 16 KiB answered empty, served only to the hosted `nvi-06-dts` adapter (#2822; `crates/nv-stx-platform/src/status.rs:479`). (5) §3.6: `mgt.tenant.limits_updated` = `0x00070018` (owner SEAM-17; `0x00070017` is #2821's), administrative, A1, no details; field 15 = SHA-256(actor, key) digest, field 16 = the limits generations (#2923; nv-stx3, XO ledger, 17 November 2026; `schemas/telemetry/audit-kinds.v1.toml:802`). (6) §3.6 `TopMembershipChanged`: `superseded = 9`, `held_unresolved = 10`, FINAL only (#2968; nv-stx3, 17 November 2026; `schemas/telemetry/audit-event.v1.proto:942`). (7) §3.7 "Failure" (#3071, XO 18 November 2026; stacked): an S1 spool that did not open at start is reported as readiness advisory `audit_spool_unavailable` (SEAM-19 §3.11), never a reason; a spool turning `ReadOnly` at run time is not reported yet (`crates/nv-stx-config/src/advisory.rs:24`, #3071 head cd53cf731e). No ID or code changed. [PROPOSED] |
| 1.0 | 22 November 2026 | Daily docs 20261122, recorded as built: the storage gauge `nvstx_storage_lost_rows` (`schemas/telemetry/metrics.v1.toml:655`; S4.32 S6r, #3727 2be56bdd87 and #3732 0f7ac6bda2). Unit count, no labels, scope `ns` and `sys`, source nv-stx-storage, owner SEAM-18. It counts, per namespace, the RecordDirectory rows that no live node can serve. Only the census owner publishes it: the lowest live NodeId among the nodes that see a strict majority of the members live. A namespace whose census is NO DATA keeps its last count and is never reported as 0. A node that stops being the owner clears what it published. Each raised or cleared transition logs one ERROR. |
| 1.0 | 22 November 2026 | Daily docs 20261122b, recorded as built. (1) Audit kind `0x000D0001` `top.protection.rows_lost` (#3743 50a8d46b69; code and actions allocated by nv-stx3 as SEAM-18 owner, 21 November 2026; `schemas/telemetry/audit-kinds.v1.toml:1985`): stream `namespace` (T1, outbox partition 0, `audit.required`), requirement A2 (a monitoring signal; nothing is acknowledged and a failed write changes no count or advisory), `details_schema` none, `owner_seam` SEAM-11 (domain `0x000D`, prefix `top.`, a cluster protection fact). Actions 155 `protection.rows_lost.raised` (the namespace's lost count went from none to some) and 156 `protection.rows_lost.cleared` (back to none) (`tools/xtask/src/audit_codes.rs:235-236`). One record per transition, never per run, written by nv-stx-storage's census owner exactly where the census logs its per-namespace ERROR line, in a transaction of its own under SEAM-03 purpose 58, sealed by the namespace's T1 sealer. Actor the system service `storage`, target the namespace (no bucket), outcome succeeded; the counts stay in the census log line. (2) Correction to 1.0-23: `nvstx_storage_lost_rows` is a registered metric row (`schemas/telemetry/metrics.v1.toml:655`, held to the census by the CT-TEL-20 compile-time check in `services/nv-stx-storage/src/exec/lost_rows.rs:84`), but no gauge sample is published: nv-stx-storage has no metric exposition yet, and the census emits the count only as the `nvstx_storage_lost_rows` field of its per-namespace INFO log line (`lost_rows.rs:866`). 1.0-23's "only the census owner publishes it" and "a node that stops being the owner clears what it published" describe the census's own state and the readiness advisory, not a published gauge (#3744 review M3). |
| 1.0 | 22 November 2026 | Daily docs 20261122d, carried from #3059 (nv-stx3, 18 Nov) whose slot 1.0-22 was reused on main, recorded as built: the §3.6 kinds of nv-stx3's allocations of 15-18 November 2026 (name, code, stream, requirement and owner from `schemas/telemetry/audit-kinds.v1.toml`) and the SEAM-17 §3.2 `audit_code` each event carries as `action` (`tools/xtask/src/audit_codes.rs` `CODES` and the producer's constant). (1) `mgt.bucket.integrity_updated` 0x00070017 (namespace, A1, owner SEAM-17; toml:1062), action 125 `namespaces.buckets.integrity.update` (`audit_codes.rs:126`; `services/nv-stx-storage/src/scc_metadata/bucket_integrity.rs:45`). (2) `mgt.tenant.limits_updated` 0x00070018 (1.0-22 item (5)) is also the event of action 126 `tenants.users.limits.update` (`audit_codes.rs:168`; `scc_metadata/limits/user.rs:60`). (3) `mgt.system.role_binding_created` 0x00070019 (administrative, A1, owner SEAM-17; toml:1094), action 119 `system.role_bindings.create` (`audit_codes.rs:152`; `scc_metadata/system_role_binding.rs:51`). (4) `mgt.bucket.ownership_transferred` 0x0007001A (namespace, A1, owner SEAM-14; toml:1111), action 120 `namespaces.buckets.ownership.transfer` (`audit_codes.rs:155`; `scc_metadata/bucket_ownership.rs:40`). (5) `adm.budget_grant.issued` 0x0007001B (infrastructure, A1, owner SEAM-21; toml:1968), action 122 `budget_grant.issue`, a CP-019 sub-step with no route (`audit_codes.rs:162`; `providers/cp-019-tikv-metadata/src/budget_grant_audit.rs:31`); details `tenant_id`, `namespace_id` (never all zero), `grant_id`, `grant_generation`, `actor` (`schemas/telemetry/audit-event.v1.proto:620-626`). (6) `tel.capture.created` 0x000C0004 and `tel.profile.created` 0x000C0005 (node, A1; toml:164, :179), actions 121 `dev.dumps.capture` and 123 `dev.profiles.start`, card operations over the console channel, not registry rows (`audit_codes.rs:158`, `:165`; `services/nv-stx-agent/src/mgmt/console_audit.rs:639`, `:740`). (7) `auz.system_read.allowed` 0x00010005 and `auz.system_read.denied` 0x00010006 (node stream, A2, owner SEAM-14; toml:311, :325): a system-role caller's reads, actions 127 `tenants.get`, 128 `tenants.list`, 129 `tenants.namespaces.list` and 130 `namespaces.get` (`audit_codes.rs:172-177`; `services/nv-stx-agent/src/mgmt/system_read_audit.rs:37-44`). (8) `ext.binding.config_updated` 0x00080012 (namespace, A1, owner SEAM-16; toml:618), action 117 `namespaces.buckets.plugin_bindings.config.update` (`audit_codes.rs:148`; `scc_metadata/plugin_binding.rs:1348`). (9) `ext.job.finished` 0x00080014 (namespace T1, A2; toml:686), action 131, no route (R41): written in the transaction of the job step that ends the job, which moves it from a non-terminal state by compare-and-set, so a job end has exactly one event and a re-run writes none; the actor is the system service `storage` (`services/nv-stx-storage/src/exec/jobs/audit.rs:1-8`, `:28`). (10) `ext.job.replayed` 0x00080016 (namespace T1, A2; toml:728), action 135, no route (R45): written in the replay's own transaction, which moves the job from `dead_letter` by compare-and-set, so a committed replay has exactly one event and a refused or raced one none; `replays` is the count after the replay, so a job's trail reads `finished(r)`, `replayed(r + 1)`, `finished(r + 1)`; the replay runs under the feed's maintenance scope, never an outbox grant (`jobs/audit.rs:10-15`, `:31`). (11) `ext.hook.denied` 0x00080015 (streams namespace and node, A2; toml:708), action 132, path S1: a hook gate's refusal is handed to the kernel S1 writer after the answer (one non-blocking send; an unavailable spool, a full queue or a refused record never changes the answer), folded per (namespace, bucket, hook, refusal code) over a 60 s monotonic window opened by the first refusal, whose record names that refusal and carries `suppressed` = N − 1; the table holds at most 1,024 keys, and beyond them a refusal goes to its hook's overflow key, whose record names no bucket and sets `overflow`; a record not admitted, and occurrences a full queue refused, are counted into the key's next record; with no spool nothing is admitted (`crates/nv-stx-telemetry/src/audit/s1/hook_denial.rs:1-21`; `crates/nv-stx-kernel/src/resources/audit/writer.rs:59`, `:241`, `:333-337`; proto:1465-1471). (12) Actions of earlier allocations with kinds already registered: 106 `tenants.plugin_installations.create`, 107 `namespaces.buckets.plugin_bindings.create`, 116 `system.kms.unseal_shares.create`, 118 `namespaces.backups.create` (`audit_codes.rs:116-117`, `:145`, `:142`). (13) `top.membership.changed` (R38, SKEW-STALE-READ): status `SEEDED` = 6, a product storage node that found no ClusterMembership record created it from its catalog's `holders[]` (action 133 `membership.seed`), and `SELF_ADDED` = 7, a product node added its own entry to a record that did not name it (action 134 `membership.self_add`); system actor, DECLARED's field rules, appended to the infrastructure T2 stream in the same writes as the membership write; at the audit reserve's floor the write is refused `TEL_AUDIT_RESERVE_FULL` with nothing written, and the node stays two-sync with its start never refused (proto:1261-1264; `crates/nv-stx-telemetry/src/audit/envelope.rs:1276-1283`; `providers/cp-019-tikv-metadata/src/membership_audit.rs:75-78`; `providers/cp-019-tikv-metadata/src/authority.rs:2484`; `services/nv-stx-storage/src/exec/membership.rs:2349`). Actions 133 and 134 are cp-019 constants; they are not rows of `CODES` on main. No ID or code changed. [PROPOSED] |
| 1.0 | 23 November 2026 | Daily docs 20261123b. (1) §3.6 kind row `0x000A000D` `dep.upgrade.settled` (#3905 a06fd7ccd4, #3919 be2a3c49f4): node (J1), A1, owner SEAM-19, details `DepUpgradeSettled`, action 160 `agent.upgrade.settle`; `state` 7, 12 or 13, and `loaded_digest` may be empty only for state 12 with an all-zero `from_digest` (the `0x0044` from-fingerprint settle). (2) §3.8 "The infrastructure T2 sealer, as built" (#3854 ddf97337fa; OD-TEL-24, borrowed): system scope, partition 0, sealed by nv-stx-storage on its T1 sealer's tick (at most 8 batches a tick) through CP-019's `seal_infra_audit`, one pessimistic transaction, insert-if-absent; a head range of at most 256 events or `INFRA_BATCH_BUDGET`, `prev_batch_digest` chained, clock `Unqualified`, signed by the `svc` leaf (`audit-seal`) and unsigned without one (OD-TEL-22). (3) §3.9 row "Infrastructure T2 lag" (#3854, #3859 b26b3410de): lag = `next_seq` − 1 − `sealed_through` (the newest `0x14` batch's `last_audit_seq`, snapshot read), classified against the T2 budget of 1,024; a batch past the head is corruption; the budget-grant append counts the same way through `GuardedTxn::last_infra_audit_batch`. |
| 1.0 | 24 November 2026 | Daily docs 20261124. Recorded as built: §3.6 kind row `0x000A000E` `dep.storage.webhook_file_installed` (#3953, a1d9343c9c; CP-001 / S4.23 T2 (b) P1; code and MGT `action` 162 from the XO number register, 23 November 2026): node (J1), A1, owner SEAM-19, details `DepStorageWebhookFileInstalled` {1 common, 2 `name`, 3 `kind` (1 key, 2 trust_anchor), 4 `sha256` 32 B, 5 `content_len` 1..65,536}, written in the host-journal batch of the SEAM-19 `0x0045` record that binds the helper's `install_webhook_file`; actor the session principal, target the node; never the content, its base64 or a path. No new INV, CT or OD. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
