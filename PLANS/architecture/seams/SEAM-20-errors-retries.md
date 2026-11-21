# SEAM-20 Error taxonomy, retries and idempotency

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-20 / errors-retries / ERR |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-errors-retries/SKILL.md` |
| nv-stx services and tools involved | Every nv-stx component raises, carries, maps or renders errors under this seam. **`nv-stx-lb`** (deadline origin for S3 requests, worker reselection, the single alternate candidate, S3 error rendering through CP-021, `Retry-After`, ambiguous-write reconciliation); **`nv-stx-storage`** (kernel, object I/O, metadata broker, persistence and native adapters raise most data-path codes; reconciliation and abandonment; FFI status translation); **`nv-stx-kms`** (key, lease and policy failures, fail-closed outage behaviour, no profile weakening on retry); **`nv-stx-agent` with its built-in management host** (management problem documents, `feature_not_installed` / `provider_unavailable` / `dependency_unavailable`, idempotency records in the host journal, `202` operations, persistence-failure rejection, reconnect reconciliation); **`nv-stx-console`** (headless console and PDK console backend: channel request identity, idempotent resume by digest and operation ID, rollout partial states, `NOT_AVAILABLE`; [PROPOSED] decision, named by product owner 31 Oct 2026); **`nv-stx-verifier`** (device verifier and service-admission workers: admission and evidence errors, no self-approval, expiry never extended by timeout; [PROPOSED] decision, named by product owner 31 Oct 2026); the **extension host** (`nv-stx-extension`) and **isolated plugin workers** (hook outcomes, plugin-declared errors, job retry/dead-letter/indeterminate, idempotent outputs); **trusted providers** CP-013/014/015/018/019/021/023 and others (map their internal errors into registered codes; CP-021 renders S3 XML errors, CP-019 classifies TiKV/PD client errors, CP-015 maps native status); the **native adapter pool** (`native/nvidia-shim` status codes); **`nv-stxctl`** (problem rendering, exit codes, automatic idempotency keys, never reports a missing response as success); **`nv-stx-plugin`** and the **PDK MCP adapter** (stable SDK errors, run-outcome classes, prerequisite failures, `NOT_AVAILABLE`) |
| Owning crates | `crates/nv-stx-errors/` (L0, no internal dependencies; SEAM-01 §3.2) |
| Consuming crates/services | Every workspace crate and binary: `crates/nv-stx-types/`, `crates/nv-stx-kernel/`, `crates/nv-stx-metadata/`, `crates/nv-stx-format/`, `crates/nv-stx-encoded-store/`, `crates/nv-stx-object-io/`, `crates/nv-stx-locks/`, `crates/nv-stx-s3/`, `crates/nv-stx-rpc/`, `crates/nv-stx-transport/`, `crates/nv-stx-nvidia-sys/`, `crates/nv-stx-nvidia/`, `crates/nv-stx-topology/`, `crates/nv-stx-net/`, `crates/nv-stx-identity/`, `crates/nv-stx-auth/`, `crates/nv-stx-kms-client/`, `crates/nv-stx-kms-proto/`, `crates/nv-stx-kms-core/`, `crates/nv-stx-console-proto/`, `crates/nv-stx-extension/`, `crates/nv-stx-plugin-sdk/` (generated error types only, OD-WS-06), `crates/nv-stx-mgmt-api/`, `crates/nv-stx-telemetry/`, `crates/nv-stx-config/`, `crates/nv-stx-admission/`, `crates/nv-stx-testkit/`; `services/nv-stx-agent/`, `services/nv-stx-lb/`, `services/nv-stx-storage/`, `services/nv-stx-kms/`, `services/nv-stx-console/`, `services/nv-stx-verifier/`; `providers/cp-0*/`; `plugins/*` (through the SDK); `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/` |
| Machine-readable schemas | `schemas/errors/registry.v1.schema.json` (fragment schema), `schemas/errors/kinds.v1.toml` (closed `ErrorKind` table with every surface mapping), `schemas/errors/<code>.v1.toml` (one code fragment per owning seam, where `<code>` is the lowercase seam code: `md`, `io`, `lk`, `rpc`, `tr`, `ext`, `adm`, ...; §3.4), `schemas/errors/error-status.v1.proto` (wire form shared by RPC, worker RPC, console channel and KMS protocol), `schemas/errors/problem.v1.schema.json` (management problem document), `schemas/errors/s3-mapping.v1.toml` (kind and code to S3 code), `schemas/errors/nvstx-shim-status.v1.json` (shared with SEAM-10), `schemas/errors/cli-exit-codes.v1.toml`, `schemas/errors/fixtures/` (golden vectors) |
| Planned schemas (created with the code that first needs them) | `schemas/errors/detail-keys.v1.toml` (detail parameter registry with sensitivity), `schemas/errors/rpc-status.toml` (shared with SEAM-08), `schemas/errors/backoff-profiles.v1.toml`, all to be created |
| Architecture sources | MVP §1 (L48, L50), §3 (L80, L161-L173, L189, L204-L206, L224, L236, L252-L254, L278), §4 (L292-L296, L333, L349), §5 (L369), §6 (L395, L405, L413, L426, L446, L485, L500), §7 (L504, L508, L522, L530, L556, L564-L570), §8 (L584), §9 (L597-L605, L613), §10 (L619, L635, L645, L659, L663, L674-L676, L730, L740), §11 (L756, L764, L770, L808, L812), §12 (L840-L973), §13 (L989-L991), §14 (L1005), §15 (L1023, L1047, L1067), §16 (L1089, L1131, L1163, L1173-L1175, L1195), §18 (L1237, L1289-L1291, L1298, L1307-L1308, L1333-L1344), §20 (L1418-L1420, L1448, L1458-L1460, L1507-L1511, L1524, L1536), §21 (L1556-L1584); ADMIN §1.1 (L34-L42), §1.2 (L50), §1.3 (L65, L74), §2 (L91), §3 (L99-L106), §3.1 (L118, L126), §5 (L180), §5.2 (L202), §6 (L210, L218), §7 (L233), §9.2 (L289), §9.5 (L342), §9.7 (L366); MKT §1 (L27, L48), §3 (L129), §5 (L182, L188), §6 (L211, L226, L237, L244), §7 (L265), §8 (L273-L275), §9 (L283-L322, L372, L403, L414-L436, L469, L479), §10 (L499-L503), §11 (L513, L553, L592), §12 (L622), §14 (L675), §16 (L716-L726), §17 (L742, L759-L769); CPD §1 (L43, L55), §2 (L71, L83, L89), §3 (L99-L123), §4 (L163, L167), §5 (L200), §6 (L242-L275), §7 (L294); PDE §2 (L25-L45), §3 (L58), §4 (L87-L93), §5 (L115-L121), §6 (L129-L133), §7 (L139-L153); DIST §2.1 (L55-L59), §2.2 (L71), §3 (L87, L94), §4 (L115, L123), §5 (L138); PCFG §1 (L15), §3 (L56, L74), §4 (L87-L107), §6 (L189), §7 (L199-L212); COV §3 (L73-L91), §4 (L103, L121, L125), §5 (L141, L150), §6 (L155-L157), §10-§11 (L247-L251); CONF (L11-L19, L54, L74, L200, L314, L332-L333, L428, L435, L505, L539-L607, L637); NVI §2 (L67, L97, L119), §4-§5 (L148, L154); FPC §2-§4 (L34, L48, L60-L64); FUTURE-FEATURES §FF-023 (L194), §Shared requirements (L208); FUTURE-AI-DATA-CENTER-PLAN §3 (L51), §6 (L87-L91); CHECK §H3 (L74-L78), Recommendations (L87) |

## 1 Purpose and boundary

SEAM-20 is the contract that makes every nv-stx failure **explicit, classified, safe to show and safe to
retry**. It fixes how an error is named (a registered `ErrorCode`), what class it belongs to (a closed
`ErrorKind`), what a caller may do next (a `RetryClass`), what may already have happened (an `Effect`),
how much time is left (a `Deadline`), and how duplicate requests are recognised (idempotency identities and
reconciliation references). It then fixes the one mapping from that model to each external surface: S3 XML
errors, management problem documents, RPC status, native status, plugin SDK errors, CLI exit codes and test
outcomes.

The architecture repeats one rule in many forms: absent, failed or unauthorised functionality returns an
explicit error and never a fabricated success, an empty list, a weaker profile or a silent fallback [ARCH]
(MVP §4 L292; MVP §20 L1420; ADMIN §1.1 L42; MKT §9 L469; CPD §6 L244). This seam turns that rule into
types, tables and tests.

### 1.1 What crosses this seam

| Crossing item | Producer | Consumer |
|---|---|---|
| `NvStxError` values across crate boundaries (Rust) | Every crate | Every caller; the boundary renderer of each surface |
| `ErrorStatus` on internal wires (`schemas/errors/error-status.v1.proto`) | nv-stx-lb, nv-stx-storage, nv-stx-kms, nv-stx-agent, nv-stx-console, nv-stx-verifier, plugin workers | The peer on the other side of SEAM-08, SEAM-15, SEAM-16 worker RPC, SEAM-23 channel |
| S3 error documents and status codes | CP-021 inside nv-stx-lb (mapping function owned here, codes owned by SEAM-07) | S3 clients, HAProxy (connection-level only) |
| Management problem documents | nv-stx-agent management host, CP-023 routes, nv-stx-console API | nv-stxctl, console UI, SDKs, PDK, MCP adapter |
| Native status (`nvstx_status_t`) | `native/nvidia-shim` (SEAM-10) | `crates/nv-stx-nvidia` translation into `NvStxError` |
| Retry decisions, backoff profiles, retry budgets | This seam's pure functions | Every retrying component (§3.10 ownership table) |
| Deadlines and remaining budgets | The request's first receiver | Every hop, every provider call, every hook |
| Idempotency keys, binding digests, idempotency records (logical) | Management callers, nv-stx-agent, CP-023 | The management host and CP-019 (record bytes owned by SEAM-03) |
| Reconciliation references (`ReconcileRef`) | Whoever lost an outcome | The reconciler of that identity (SEAM-05, SEAM-17, SEAM-23, SEAM-16, SEAM-26) |
| Partial-outcome reports | Bulk and multi-item operations | Clients, operation status resources |
| Guard identifiers on rejections | Every enforcement point | Traces/audit (SEAM-18) and the evidence harness (SEAM-01) |

### 1.2 Non-goals (owned elsewhere)

| Topic | Owner |
|---|---|
| The S3 error-code catalogue, XML shape, which S3 codes exist and their HTTP status | SEAM-07 S3 (§3.22-§3.23 there); this seam owns the function from nv-stx errors to those codes |
| Management routes, OpenAPI documents, the operation resource and its state machine | SEAM-17 MGT; this seam owns the problem document schema and error vocabulary |
| Commit reconciliation algorithm and crash states of a publication | SEAM-05 IO (§3.25 there) |
| The `Reconcile` RPC, route attempt IDs, credits and RPC status values | SEAM-08 RPC |
| Byte encoding of idempotency and job records in TiKV | SEAM-03 MD (families `0x0B` Idempotency / AdminIdempotency, job `0x82`) |
| Admission thresholds, quota semantics, overload detection | SEAM-21 ADM; this seam fixes the resulting error kinds and retry hints |
| Fencing epochs, writer-lock tokens, lease semantics | SEAM-06 LK |
| Log, audit and metric formats; trace propagation | SEAM-18 TEL; this seam supplies the error fields |
| Evidence records and run-outcome taxonomy (PASS, product failure, harness failure, unsupported, NO DATA) | SEAM-01 WS (`nv-stx-testkit`); this seam supplies guard IDs and the error-to-outcome mapping |
| Hook catalogue and job state machine | SEAM-16 EXT; this seam fixes outcome vocabulary and retry semantics |
| Native status values and their C names | SEAM-10 FFI; this seam fixes their final classification |
| Panic hook installation and fail-stop scopes | SEAM-01 WS §3.12; this seam fixes the resulting error |

### 1.3 Layering at a glance

```mermaid
flowchart LR
  subgraph Origin["Error origin (any crate)"]
    G["guard / provider / FFI / peer"] --> E["NvStxError{code, kind, retry, effect, guard, detail, reconcile}"]
  end
  E --> D{"retry decision (§3.11)"}
  D -- "retry here" --> G
  D -- "surface" --> B["boundary renderer"]
  B --> S3["S3 XML (CP-021, §3.20)"]
  B --> PD["problem+json (management host, §3.21)"]
  B --> RPC["ErrorStatus in RPC/channel/KMS (§3.22)"]
  B --> CLI["nv-stxctl exit code (§3.26)"]
  B --> SDK["plugin SDK error (§3.24)"]
  E --> TEL["log/audit/trace fields (§3.27)"]
```

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-lb` | Receives S3 requests; mints the request deadline and `RequestId`; selects workers; renders S3 errors via CP-021 | Re-select only before payload execution and try at most one other eligible candidate before bounded local admission or a retryable overload response [ARCH] (MVP §12 L896, L971); reconcile the same commit ID after an uncertain permitted write [ARCH] (MVP §12 L954); return a precise S3 error for protocol limits [ARCH] (MVP §8 L584); send `Retry-After` on `SlowDown` and lock conflicts [PROPOSED] | Restart or splice another object version after response bytes started [ARCH] (MVP §12 L971); fall back on quorum loss, expired key lease or lost namespace authority [ARCH] (MVP §12 L969); emit a success header and later turn a failure into a denial [ARCH] (MKT §8 L275) |
| `nv-stx-storage` (kernel, object I/O, metadata broker, persistence) | Raises most data-path codes; owns publication, abandonment and reconciliation | Translate every provider, metadata and native failure into a registered code with the correct `Effect` [PROPOSED]; never report success unless publication committed under the declared profile [ARCH] (MVP §9 L597); fail explicitly for a missing decoder or provider [ARCH] (MVP §9 L605; §10 L619) | Reinterpret records as raw, select a weaker profile or skip protection on provider failure [ARCH] (MVP §10 L659; §11 L756; §20 L1448); reclaim device-owned buffers while translating an error [ARCH] (MVP §4 L292) |
| `nv-stx-kms` | Key authority; answers with `KEY_*`/`KMS_*` codes in `ErrorStatus` | Fail new unwraps closed during outage while valid leases continue [ARCH] (MVP §10 L645); stop new grants immediately on known revocation [ARCH] (MVP §3 L278) | Let a retry, failover, proxy path or resumption weaken the required profile [ARCH] (MVP §10 L730); let an HSM outage trigger classical negotiation or indefinite caching [ARCH] (MVP §10 L740); extend a lease because a call timed out [ARCH] (MVP §3 L278) |
| `nv-stx-agent` + built-in management host | Renders management problem documents; owns node-local idempotency records and operations in the host journal | Return `feature_not_installed`, `provider_unavailable` or `dependency_unavailable` [ARCH] (ADMIN §1.1 L42); reject a mutation explicitly when it cannot persist it and its audit record, keeping read-only diagnosis [ARCH] (ADMIN §1.1 L36; MVP §20 L1418); return `202` with an operation ID for long work [ARCH] (ADMIN §3 L101); revalidate identity and inspect the operation journal before retrying an uncertain request [ARCH] (ADMIN §9.5 L342) | Reinterpret an unavailable cluster request as a local mutation, or return success, an empty tenant list or empty object list for unavailable authority [ARCH] (ADMIN §1.1 L34, L42) |
| `nv-stx-console` (headless console and PDK console backend; [PROPOSED] decision, named by product owner 31 Oct 2026) | Issues channel requests bound to target, operation identity, authorization generation and expected revision; tracks rollouts | Resume distribution idempotently by artifact digest and operation ID [ARCH] (DIST §4 L123); report failed and incomplete rollouts as such [ARCH] (ADMIN §3 L103; DIST §5 L138) | Treat upload or restart success as completed activation [ARCH] (DIST §2.2 L71); create duplicate registrations on retry [ARCH] (DIST §3 L87) |
| `nv-stx-verifier` (device verifier and admission workers; [PROPOSED] decision, named by product owner 31 Oct 2026) | Raises `ID_*` admission and evidence codes | Enforce required security expiry when refresh fails [ARCH] (MVP §3 L189); reject requester self-approval [ARCH] (MVP §3 L169) | Extend an admission lease because a dependency timed out [ARCH] (MVP §3 L189, L278); manufacture production evidence in development [ARCH] (MKT §11 L553) |
| Extension host (`nv-stx-extension`, in lb/storage) | Maps hook outcomes and plugin errors; runs job retry policy | Apply success/reject/indeterminate/error semantics [ARCH] (MVP §20 L1511); keep required gates closed on timeout or error [ARCH] (MKT §6 L226); key job idempotence by the MKT §10 tuple [ARCH] (MKT §10 L499) | Let core cleanup depend on a plugin callback [ARCH] (MKT §6 L211); silently drop committed required jobs [ARCH] (MKT §12 L622) |
| Plugin workers (`plugins/*`) | Return SDK errors and hook outcomes | Describe results accurately [ARCH] (MKT §7 L265); make cleanup idempotent [ARCH] (MKT §6 L211) | Emit kernel-only kinds (quorum, key, fenced, committed effect) [PROPOSED]; put foreign data in errors (plugin errors are private data outputs) [ARCH] (MKT §14 L675) |
| Trusted providers (`providers/cp-*`) | Classify their backend errors into registered codes | CP-019 classifies the pinned TiKV/PD client errors (exact client variants: qualify in M0, MVP §6 L395); CP-021 owns typed protocol/error mapping and renders S3 errors protocol-correctly [ARCH] (COV §4 L121; ADMIN §1.1 L42); CP-015 maps native status; CP-023 reports unavailable when absent [ARCH] (MKT §9 L306); every provider advertises its supported methods and never reports success for an unsupported protocol operation [ARCH] (CPD §2 L83) | Invent a substitute authority, ledger or success [ARCH] (CPD §4 L163) |
| Native adapter pool (`native/nvidia-shim`) | Returns `nvstx_status_t` | Catch exceptions in `noexcept` wrappers and return bounded status [ARCH] (MVP §4 L292) | Let an exception cross the ABI or report success after a failure [ARCH] (MVP §4 L292) |
| `nv-stxctl` | Renders problem documents; maps to exit codes | Send an idempotency key on every create/action/job request [ARCH] keys required (ADMIN §3 L100), [PROPOSED] auto-generation; report a missing response as unknown, never success [ARCH] (PCFG §7 L199) | Reissue a committed mutation blindly [ARCH] (PCFG §7 L199) |
| `nv-stx-plugin` (PDK CLI) | Renders SDK and run errors | Expose stable errors [ARCH] (MKT §11 L592); report failed prerequisites, not simulated runtimes [ARCH] (PDE §2 L25; PDE §4 L93) | Report unsupported operations as passing placeholders [ARCH] (PDE §6 L129) |
| PDK MCP adapter (`tools/pdk-mcp/`) | Passes PDK errors to Claude Code unchanged | Report `NOT_AVAILABLE` when a planned interface is missing [ARCH] (DIST §3 L94) | Invent requests or successful enrollment [ARCH] (DIST §3 L94) |
| TiKV/PD (third party) | Error source behind CP-019 | Be qualified for conflict retry, ambiguous commit, pessimistic lock cleanup, TLS and failover on Arm [ARCH] (MVP §6 L395; §18 L1339; CHECK §Recommendations L87) | — (no nv-stx code runs inside it; its client error variants are not described here: qualify in M0) |
| HAProxy (third party) | TCP round-robin front end | Consume readiness only; never terminates TLS [ARCH] (MVP §3 L161) | Interpret or retry HTTP errors (TCP mode) [PROPOSED] |
| NVIDIA DOCA / cuObject / NIXL (third party) | Vendor error sources behind the shim | Vendor codes are preserved as operator-only detail [PROPOSED]; never invent vendor semantics here (qualify in M0 against DOCA 3.5.0098 on the fsp01 BF3, operator decision, 1 November 2026 (D26)) | — |
| External HSM/KMS, identity providers, sinks (third parties) | Remote error sources | Provider failure closes its path [ARCH] (ADMIN §3.1 L118; CPD §2 L89); non-idempotent sinks get reconciliation and explicit indeterminate outcomes [ARCH] (MKT §10 L499) | Cause a silent retry against a local account or another provider [ARCH] (MKT §9 L436) |
| S3 clients and SDKs | Retry per their own policy | — | — (nv-stx gives retryable codes and `Retry-After`; client behaviour per code is pinned in the SEAM-07 client matrix) |

## 3 Contract

### 3.1 Crate layout, dependency position and seam tags

`crates/nv-stx-errors/` is an L0 crate with no internal dependencies, `#![forbid(unsafe_code)]`, no I/O and
no async runtime [PROPOSED] (SEAM-01 §3.2-§3.3). It owns the types and pure functions of this document; the
code tables are generated from `schemas/errors/*.toml` by `cargo xtask codegen` so documents, schemas and code
cannot drift [PROPOSED].

```toml
# crates/nv-stx-errors/Cargo.toml (sketch)
[package]
name = "nv-stx-errors"
[package.metadata.nv-stx]
seams-owned = ["SEAM-20"]
seams-consumed = []                 # leaf crate (SEAM-01 §3.3; OD-ERR-01 (a), closed)
[features]
default = []
serde = ["dep:serde"]              # JSON forms for nv-stx-mgmt-api, nv-stxctl and the PDK
proto = []                          # ErrorStatus <-> protobuf helpers (no codec dependency; nv-stx-rpc encodes)
[dependencies]
serde = { version = "<pinned by SEAM-01>", optional = true, default-features = false, features = ["derive"] }
rand_core = { version = "<pinned by SEAM-01>", default-features = false }   # RngCore trait only; RNG supplied by caller
```

```text
crates/nv-stx-errors/src/
  lib.rs           pub const SEAM_VERSION (= this document's Version); re-exports
  generated.rs     declares the generated modules and the domain table (hand-written; the generator checks it)
  code.rs          ErrorCode layout (§3.4); ErrorKind/ErrorFamily (§3.3) and the per-domain consts are generated
  registry.rs      CodeEntry, lookup over the generated tables (§3.4-§3.6)
  error.rs         NvStxError, Repr, builders (§3.7)
  effect.rs        Effect, ResponsePhase, ErrorDelivery (§3.8)
  detail.rs        DetailKey, Sensitivity, SafeDetail, Audience, ScopeTag (§3.9)
  retry.rs         RetryClass, RetryContext, RetryDecision, decide() (§3.10-§3.11)
  backoff.rs       BackoffPolicy, RetryBudget, RetryAfter (§3.12)
  deadline.rs      Deadline, RemainingBudget, HopReserve, ProgressDeadline (§3.13)
  cancel.rs        CancelReason (§3.14)
  idempotency.rs   IdempotencyKey, BindingInput (encoding only), IdempotencyState (§3.15-§3.16)
  reconcile.rs     ReconcileRef, Reconciled (§3.17)
  partial.rs       PartialOutcome, ItemResult, ItemStatus (§3.18)
  map/s3.rs        to_s3(): kind/code -> S3 code descriptor (§3.20)
  map/problem.rs   to_problem(): problem document model (§3.21)
  map/rpc.rs       ErrorStatus wire model, to_status, the decoding rules (0.14); RpcStatus <-> kind table (§3.22)
  map/ffi.rs       nvstx_status_t value -> code table (§3.23)
  map/cli.rs       exit codes (§3.26)
  generated/       registry tables emitted by `cargo xtask codegen` (committed; checked by `codegen --check`)
```

Seam tagging [PROPOSED] (brief §4): every enforcement point that raises a code for a guard carries
`// SEAM-20 INV-ERR-NN: <reason>`; every mapping site carries `// SEAM-20 <surface> mapping`. Each consuming
crate lists `"SEAM-20"` in `seams-consumed`.

### 3.2 The error model at a glance

Every error has four orthogonal facts [PROPOSED]; the mapping tables of §3.20-§3.26 depend only on them.

| Axis | Question it answers | Type | Set by |
|---|---|---|---|
| Code | Exactly what failed? | `ErrorCode` (u32, registered, stable) | The raising site (registry entry) |
| Kind | Which class of failure, for every surface mapping? | `ErrorKind` (closed enum, 44 values) | The registry entry of the code (never the raising site) |
| Retry class | What may the caller do next? | `RetryClass` (7 values) | Registry default; the raising site may choose any class listed in the entry's `retry_allowed` |
| Effect | What may already have happened? | `Effect` (`None`, `Unknown`, `Partial`, `Committed`) | The raising site, which knows how far execution got |

Supporting facts: the rejecting **guard** (`GuardId`), a **retry-after** hint, a **reconcile** reference for
unknown outcomes, bounded **safe detail** parameters, an optional **partial-outcome** summary, and the static
**origin** component. The four-axis split is what lets one S3 `503 ServiceUnavailable` still carry, in traces,
whether it was a quorum loss, a missing provider or an expired key lease, which COV requires recovery tests to
distinguish [ARCH] (COV §3 L91).

### 3.3 `ErrorKind`: the closed class vocabulary

[PROPOSED] `ErrorKind` is closed and `#[non_exhaustive]` only towards future minor versions (§5). The
snake-case name is the stable public management `code` (§3.21); three names are fixed by the architecture:
`feature_not_installed`, `provider_unavailable`, `dependency_unavailable` [ARCH] (ADMIN §1.1 L42). Where the
"Why distinct" column cites an architecture line, that distinction is [ARCH]; rows citing a seam or showing
"—" exist for mapping precision and are [PROPOSED], as are all numbers and the other names.

| # | Kind (`code`) | Family | Meaning | Default retry | Default effect | Why distinct (source) |
|---|---|---|---|---|---|---|
| 1 | `invalid_argument` | client | Malformed or invalid request input | `no` | `none` | — (S3 XML errors exist, MVP §7 L508; the split from `validation_failed`/`limit_exceeded` is [PROPOSED]) |
| 2 | `validation_failed` | client | Schema/field validation failed; carries field errors | `no` | `none` | Structured field errors (PCFG §4 L93; MKT §9 L322) |
| 3 | `limit_exceeded` | client | A documented protocol or resource limit was exceeded | `no` | `none` | Precise error, never truncation (MVP §8 L584) |
| 4 | `payload_invalid` | client | Client payload fails digest, signature, trailer, length or permit check | `no` | `none` | Invalid upload signatures/trailers, lost permits (MVP §18 L1308; §12 L954) |
| 5 | `protocol_violation` | client | Malformed frame or message from a peer | `no` | `none` | Bounded parsers (MVP §7 L504) |
| 6 | `misdirected` | client | Request reached a member or endpoint that does not serve it | `client_restart` | `none` | Endpoint binding (SEAM-07 §3.5) |
| 7 | `unauthenticated` | access | Credential missing, invalid, expired or revoked | `no` | `none` | Authentication vs authorization (ADMIN §3 L102) |
| 8 | `permission_denied` | access | Authenticated but not authorised; also concealed foreign-scope access | `no` | `none` | (ADMIN §3 L102; MVP §18 L1298) |
| 9 | `not_found` | access | Authoritative absence in the caller's scope (never from a cache miss) | `no` | `none` | A cached miss never proves `NoSuchKey` (MVP §12 L882) |
| 10 | `already_exists` | conflict | Create of an existing identity | `no` | `none` | — |
| 11 | `revision_conflict` | conflict | Expected revision/ETag/condition did not match | `refresh` | `none` | Revision conflict (ADMIN §3 L102) |
| 12 | `precondition_required` | conflict | A required `If-Match`, expected revision or lock token is missing | `no` | `none` | `If-Match` required on existing resources (ADMIN §3 L100) |
| 13 | `state_conflict` | conflict | Resource state forbids the action (not empty, irreversible, illegal transition) | `no` | `none` | — |
| 14 | `lock_conflict` | conflict | Another session holds the writer lock | `backoff` | `none` | Documented retryable conflict (MVP §7 L564) |
| 15 | `idempotency_conflict` | conflict | Idempotency key reused for a different request | `no` | `none` | Changed body conflicts (ADMIN §3 L100) |
| 16 | `retention_protected` | conflict | Object Lock retention, legal hold or protective hold blocks the action | `no` | `none` | Retention checks (MVP §7 L522) |
| 17 | `fenced` | conflict | The actor's lease, epoch, token or admission is no longer valid | `refresh` | `none` | Reject writes under old epochs (MVP §12 L973) |
| 18 | `stale_generation` | conflict | The caller's cached generation/location/hint is stale; re-derive | `refresh` | `none` | Stale location vs missing object (MVP §12 L969) |
| 19 | `quota_exceeded` | limits | Quota or reservation insufficient | `after_change` | `none` | Hierarchical limits (ADMIN §6 L210) |
| 20 | `parent_limit_exceeded` | limits | Child setting exceeds a parent ceiling or mandatory parent policy | `no` | `none` | Parent-limit violation (ADMIN §3 L102; §2 L91) |
| 21 | `insufficient_capacity` | limits | Shared capacity or healthy failure domains insufficient | `after_change` | `none` | Insufficient shared capacity (ADMIN §3 L102; §6 L218); admission failure not weaker durability (MVP §11 L770) |
| 22 | `gate_rejected` | gate | A required gate/validator rejected the candidate | `no` | `none` | Hook outcome `reject` (MVP §20 L1511) |
| 23 | `gate_indeterminate` | gate | A required gate returned indeterminate, error or timed out | `after_change` | `none` | Hook outcome `indeterminate`/`error`; never fail open (MKT §6 L226) |
| 24 | `not_released` | gate | Version exists but is pending or denied release | `after_change` | `none` | Pending-read state (MVP §9 L597) |
| 25 | `unsupported_feature` | capability | Not offered by this release, stage, profile, device or deployment | `no` | `none` | Unsupported feature (ADMIN §3 L102); reserved routes (MKT §9 L469) |
| 26 | `feature_not_installed` | capability | Known function whose provider package is not installed | `after_change` | `none` | Fixed name (ADMIN §1.1 L42) |
| 27 | `plugin_missing` | capability | A selected plugin/provider/decoder is missing | `after_change` | `none` | Missing selected plugin (ADMIN §3 L102; MKT §1 L48) |
| 28 | `runtime_abi_incompatible` | capability | Runtime API/ABI of an artifact is incompatible | `after_change` | `none` | Incompatible runtime ABI (ADMIN §3 L102; MKT §5 L182) |
| 29 | `provider_unavailable` | availability | A configured function's provider failed or is not running | `backoff` | `none` | Fixed name (ADMIN §1.1 L42) |
| 30 | `dependency_unavailable` | availability | A configured function's dependency is missing/failed; external dependency down | `backoff` | `none` | Fixed name (ADMIN §1.1 L42); external dependency (COV §3 L91) |
| 31 | `authority_unavailable` | availability | Namespace authority, fresh authorization, catalog or signed generation unavailable | `backoff` | `none` | Temporarily unavailable authority (ADMIN §3 L102) |
| 32 | `quorum_unavailable` | availability | Metadata (TiKV/PD) or KMS quorum lost | `backoff` | `none` | "No quorum" distinct (COV §3 L91) |
| 33 | `key_unavailable` | availability | Required key lease expired or unwrap failed closed | `backoff` | `none` | Expired key leases are security failures (MVP §12 L969; §10 L645) |
| 34 | `freshness_unavailable` | availability | Required trusted time, evidence or freshness cannot be established | `backoff` | `none` | (CONF §8 L332; NVI §2 NVI-08 L67; MVP §3 L189) |
| 35 | `device_lost` | availability | Device, engine, pool or disk failed or fenced | `reselect` | `none` | "Lost device" distinct (COV §3 L91) |
| 36 | `not_ready` | availability | Instance draining, starting, or host-ready but data-unavailable | `reselect` | `none` | Host vs data readiness (MKT §9 L283) |
| 37 | `overloaded` | availability | Admission declined or contention; retry later | `backoff` | `none` | Clear retryable errors under overload (MVP §18 L1237) |
| 38 | `resource_exhausted` | availability | A reserve (state, audit, journal, spool) is exhausted; mutations fail | `after_change` | `none` | Exhausted reserves fail mutations explicitly (MVP §3 L206; §16 L1195) |
| 39 | `deadline_exceeded` | lifecycle | The budget expired | `backoff` | `none` or `unknown` | Timeouts never extend leases (MVP §3 L278) |
| 40 | `cancelled` | lifecycle | Cancelled by client, drain, revocation or operator | `no` | `none` or `committed` | Cancel after commit implies no rollback (ADMIN §3 L101) |
| 41 | `outcome_unknown` | lifecycle | A mutation may or may not have committed; reconcile | `reconcile` | `unknown` | Ambiguous commit (MVP §9 L597; §12 L954) |
| 42 | `transport_failure` | lifecycle | Connection, peer or stream lost | `client_restart` | `none` | Existing TLS connections do not migrate (MVP §12 L969) |
| 43 | `integrity_failure` | integrity | Stored data failed checksum/AEAD/ownership verification | `reselect` | `none` | No bad bytes released (MVP §9 L605; MKT §6 L244) |
| 44 | `internal` | internal | Invariant violated, contained panic, unmapped native status | `no` | `none` | Never success on error (MVP §4 L292) |

Value `0` is invalid on every wire; values 45-511 are reserved for later minor versions; 512-1023 are reserved
for the confidential layer (C0-C8) [PROPOSED].

```rust
// crates/nv-stx-errors/src/kind.rs (sketch)
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    InvalidArgument = 1, ValidationFailed = 2, LimitExceeded = 3, PayloadInvalid = 4,
    ProtocolViolation = 5, Misdirected = 6, Unauthenticated = 7, PermissionDenied = 8, NotFound = 9,
    AlreadyExists = 10, RevisionConflict = 11, PreconditionRequired = 12, StateConflict = 13,
    LockConflict = 14, IdempotencyConflict = 15, RetentionProtected = 16, Fenced = 17,
    StaleGeneration = 18, QuotaExceeded = 19, ParentLimitExceeded = 20, InsufficientCapacity = 21,
    GateRejected = 22, GateIndeterminate = 23, NotReleased = 24, UnsupportedFeature = 25,
    FeatureNotInstalled = 26, PluginMissing = 27, RuntimeAbiIncompatible = 28,
    ProviderUnavailable = 29, DependencyUnavailable = 30, AuthorityUnavailable = 31,
    QuorumUnavailable = 32, KeyUnavailable = 33, FreshnessUnavailable = 34, DeviceLost = 35,
    NotReady = 36, Overloaded = 37, ResourceExhausted = 38, DeadlineExceeded = 39, Cancelled = 40,
    OutcomeUnknown = 41, TransportFailure = 42, IntegrityFailure = 43, Internal = 44,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorFamily { Client, Access, Conflict, Limits, Gate, Capability, Availability, Lifecycle, Integrity, Internal }
impl ErrorKind {
    pub const fn public_code(self) -> &'static str;   // "provider_unavailable", ...
    pub const fn family(self) -> ErrorFamily;
    pub const fn from_wire(v: u16) -> Option<Self>;   // None for 0 and unknown values
}
```

### 3.4 `ErrorCode`: numbering, naming and the registry

**Layout** [PROPOSED]. `ErrorCode` is a `u32`:

| Bits | Field | Rule |
|---|---|---|
| 31-24 | `domain` | Seam number of the owning seam (`0x01` = SEAM-01 … `0x1A` = SEAM-26; `0x14` = this seam). `0x00` invalid. `0x1B`-`0x6F` future seams (byte = seam number). `0x70`-`0x7E` confidential layer. `0x7F` = plugin-declared: not in the global registry; the ordinal is package-local, assigned from the package manifest at installation, and kind/retry come from that manifest (§3.24). `0x80`-`0xFF` invalid in v1 |
| 23-16 | `reserved` | Zero in v1; a non-zero value is an unknown code (handled by kind, §5) |
| 15-0 | `ordinal` | Per-domain ordinal, `0` invalid, assigned append-only at registration |

**Name** [PROPOSED]: `^[A-Z][A-Z0-9]{1,3}_[A-Z0-9_]{2,60}$`, prefix = the owning seam's code (`ERR`, `DM`, `MD`,
…). The name and the number are both stable; the name is canonical in documents, logs and problem
documents; the number is canonical on binary wires. `Display` prints `MD_QUORUM_UNAVAILABLE`; `{:#x}` prints
`0x03000003`.

| Domain byte | Prefix | Seam | Fragment file (target name) | Current neighbour file name |
|---|---|---|---|---|
| `0x01` | `WS` | SEAM-01 | `schemas/errors/ws.v1.toml` | — |
| `0x02` | `DM` | SEAM-02 | `schemas/errors/dm.v1.toml` | — (`DomainError` enum, SEAM-02 §6) |
| `0x03` | `MD` | SEAM-03 | `schemas/errors/md.v1.toml` | — |
| `0x04` | `PF` | SEAM-04 | `schemas/errors/pf.v1.toml` | — |
| `0x05` | `IO` | SEAM-05 | `schemas/errors/io.v1.toml` | — |
| `0x06` | `LK` | SEAM-06 | `schemas/errors/lk.v1.toml` | — |
| `0x07` | `S3` | SEAM-07 | `schemas/errors/s3.v1.toml` (nv-stx codes) | `schemas/errors/s3-error-codes.v1.json` (S3 wire catalogue, stays SEAM-07's) |
| `0x08` | `RPC` | SEAM-08 | `schemas/errors/rpc.v1.toml` | `schemas/errors/rpc-status.toml` (status mapping, kept) |
| `0x09` | `TR` | SEAM-09 | `schemas/errors/tr.v1.toml` | — (SEAM-09 already uses `tr.v1.toml`) |
| `0x0A` | `FFI` | SEAM-10 | `schemas/errors/ffi.v1.toml` | `schemas/errors/nvstx-shim-status.v1.json` (C status table, kept) |
| `0x0B` | `TOP` | SEAM-11 | `schemas/errors/top.v1.toml` | — |
| `0x0C` | `NET` | SEAM-12 | `schemas/errors/net.v1.toml` | — |
| `0x0D` | `ID` | SEAM-13 | `schemas/errors/id.v1.toml` | — |
| `0x0E` | `AUZ` | SEAM-14 | `schemas/errors/auz.v1.toml` | — |
| `0x0F` | `KEY` | SEAM-15 | `schemas/errors/key.v1.toml` | `schemas/errors/key-status.v1.toml` (status mapping, kept) |
| `0x10` | `EXT` | SEAM-16 | `schemas/errors/ext.v1.toml` | — |
| `0x11` | `MGT` | SEAM-17 | `schemas/errors/mgt.v1.toml` | — |
| `0x12` | `TEL` | SEAM-18 | `schemas/errors/tel.v1.toml` | — |
| `0x13` | `DEP` | SEAM-19 | `schemas/errors/dep.v1.toml` | — |
| `0x14` | `ERR` | SEAM-20 | `schemas/errors/err.v1.toml` | — |
| `0x15` | `ADM` | SEAM-21 | `schemas/errors/adm.v1.toml` | — |
| `0x16` | `KMS` | SEAM-22 | `schemas/errors/kms.v1.toml` | — |
| `0x17` | `CON` | SEAM-23 | `schemas/errors/con.v1.toml` | — |
| `0x18` | `BAK` | SEAM-24 | `schemas/errors/bak.v1.toml` | — |
| `0x19` | `BIL` | SEAM-25 | `schemas/errors/bil.v1.toml` | — |
| `0x1A` | `NVP` | SEAM-26 | `schemas/errors/nvp.v1.toml` | — |

The last column names only the side files a neighbour keeps beside its fragment (a wire catalogue or a status
mapping); "—" means the seam keeps no side file and uses only its target fragment
`schemas/errors/<code>.v1.toml`. The pre-registry file and code names that neighbours replaced with the target
names in the 31 October 2026 cross-seam audit are listed in OD-ERR-02.

**Fragment entry** [PROPOSED] (validated by `schemas/errors/registry.v1.schema.json`):

```toml
# schemas/errors/md.v1.toml
x-nv-stx-seam = "SEAM-03"
x-nv-stx-seam-version = "0.1"
domain = 0x03
prefix = "MD"

[[code]]
name          = "MD_QUORUM_UNAVAILABLE"
ordinal       = 3
kind          = "quorum_unavailable"            # one ErrorKind public code; never changes once published
retry         = "backoff"                       # default RetryClass
retry_allowed = ["backoff", "after_change"]     # classes a raising site may choose
effect        = "none"                          # default Effect
effect_allowed = []                             # further Effects a raising site may set (e.g. ["committed"] for a
                                                # cancel after commit, ["unknown"] where the row allows it); [PROPOSED, 0.2]
message_id    = "md.quorum_unavailable"         # stable message template ID (English text below)
message       = "Metadata quorum is unavailable."
params        = []                              # detail keys from detail-keys.v1.toml
guards        = []                              # GuardIds that may raise this code
s3            = ""                              # optional per-code S3 override (S3 code name from SEAM-07)
http          = 0                               # optional per-code management HTTP override
sdk           = false                           # exported to the plugin SDK (§3.24)
status        = "active"                        # active | retired (retired codes stay listed forever)
since         = "0.1"
source        = "MVP §6 L500"

[[reserved]]                                    # an ordinal that is never raised and never reused [PROPOSED, 0.2]
ordinal = 19
note    = "formerly ERR_IDEMPOTENCY_IN_PROGRESS"
```

The kind table of §3.3 is `schemas/errors/kinds.v1.toml` (one row per kind: `value`, `code`, `family`, `retry`,
`effect`). `cargo xtask codegen` (generator `errors-registry`) validates every fragment against it and against the
rules below (CT-ERR-01) and emits `crates/nv-stx-errors/src/generated/` [PROPOSED, 0.2].

Registry rules:

| Rule | Tag |
|---|---|
| Codes are stable machine-readable identifiers on every surface | [ARCH] (ADMIN §3 L102; PDE §4 L91; MKT §11 L592) |
| Names and ordinals are append-only; a retired code is marked `retired`, never deleted or reused | [PROPOSED] |
| A code's `kind` never changes after publication; a reclassification creates a new code and retires the old | [PROPOSED] |
| Every raise site uses a generated constant; constructing an `ErrorCode` from a literal is only allowed in decoding | [PROPOSED] |
| `cargo xtask codegen --check` fails when a fragment, a generated table or a Rust constant disagree | [PROPOSED] |
| Each owning seam proposes its codes' names, meanings, kinds and retry classes; this seam approves the kind, retry and effect defaults (owner proposals are accepted unless §3.6 lists an override) and owns the surface mappings | [PROPOSED] (SEAM-03 §6, SEAM-04 §6, SEAM-05 §6, SEAM-06 §6.2, SEAM-09 §6, SEAM-10 §3.5 defer to SEAM-20) |
| Message templates are English, contain only `{param}` placeholders from the code's `params`, and never contain identifiers of other scopes or secrets | [ARCH] redaction (ADMIN §3 L102; PCFG §5 L107), [PROPOSED] template rule |

### 3.5 ERR-owned codes (`ERR_*`, domain `0x14`)

These are the cross-cutting codes; seams raise them when no more specific code of their own applies.
Names, ordinals, kinds and retry classes are [PROPOSED]; the Source column cites the [ARCH] requirement each
code implements, or says [PROPOSED] when the code exists only for this seam's mechanisms.

| Ordinal | Code | Kind | Retry (allowed) | Effect | Meaning | Source |
|---|---|---|---|---|---|---|
| 1 | `ERR_INTERNAL` | `internal` | `no` | `none` | Invariant violated | (MVP §4 L292) |
| 2 | `ERR_PANIC_CONTAINED` | `internal` | `no` | `none`/`unknown` | Panic inside a request task contained by the runtime (SEAM-01 §3.12) | (MVP §4 L292) |
| 3 | `ERR_DEADLINE_EXCEEDED` | `deadline_exceeded` | `backoff` (`no`, `reconcile`) | per site | Budget expired | (MVP §3 L278) |
| 4 | `ERR_DEADLINE_TOO_SHORT` | `deadline_exceeded` | `no` | `none` | Remaining budget below the minimum forwardable budget; not dispatched | [PROPOSED] |
| 5 | `ERR_CANCELLED` | `cancelled` | `no` | `none`/`committed` | Cancelled (reason in detail) | (ADMIN §3 L101) |
| 6 | `ERR_OUTCOME_UNKNOWN` | `outcome_unknown` | `reconcile` | `unknown` | Generic ambiguous outcome; carries `ReconcileRef` | (MVP §9 L597) |
| 7 | `ERR_FEATURE_NOT_INSTALLED` | `feature_not_installed` | `after_change` | `none` | Known function, provider not installed | (ADMIN §1.1 L42) |
| 8 | `ERR_PROVIDER_UNAVAILABLE` | `provider_unavailable` | `backoff` (`after_change`) | `none` | Configured provider failed or not running | (ADMIN §1.1 L42) |
| 9 | `ERR_DEPENDENCY_UNAVAILABLE` | `dependency_unavailable` | `backoff` (`after_change`) | `none` | Configured dependency missing or failed | (ADMIN §1.1 L42) |
| 10 | `ERR_UNSUPPORTED` | `unsupported_feature` | `no` | `none` | Not supported by this release/profile | (MVP §20 L1420) |
| 11 | `ERR_FEATURE_PLANNED` | `unsupported_feature` | `no` | `none` | Reserved route or planned feature (feature state `planned`) | (MKT §9 L469; COV §3 L75; CPD §7 L294) |
| 12 | `ERR_FEATURE_UNQUALIFIED` | `unsupported_feature` | `no` | `none` | Feature state `implemented-unqualified` outside development mode; whether such a feature is refused or admitted with a warning is OD-ERR-17 | (COV §3 L75; MVP §6 L395) |
| 13 | `ERR_FEATURE_DISABLED` | `unsupported_feature` | `after_change` | `none` | Feature state `disabled` (OD-ERR-11) | (COV §3 L75) |
| 14 | `ERR_NOT_AVAILABLE` | `feature_not_installed` | `after_change` | `none` | A planned tool interface is missing in the actual implementation (PDK/automation) | (DIST §3 L94) |
| 15 | `ERR_UNKNOWN_REQUIRED_CAPABILITY` | `unsupported_feature` | `no` (`reselect`) | `none` | Unknown required profile, capability, field or feature bit | (MVP §4 L333) |
| 16 | `ERR_IDEMPOTENCY_KEY_REQUIRED` | `invalid_argument` | `no` | `none` | Create/action/job request without an idempotency key | (ADMIN §3 L100) |
| 17 | `ERR_IDEMPOTENCY_KEY_INVALID` | `invalid_argument` | `no` | `none` | Key violates the format of §3.16 | [PROPOSED] |
| 18 | `ERR_IDEMPOTENCY_KEY_REUSED` | `idempotency_conflict` | `no` | `none` | Same key, different binding digest | (ADMIN §3 L100; MKT §9 L302) |
| 19 | *(reserved, never raised)* | — | — | — | Formerly `ERR_IDEMPOTENCY_IN_PROGRESS`: concurrent duplicates replay the winner's result (§3.16), so no in-progress state is observable; the ordinal stays unused | [PROPOSED] |
| 20 | `ERR_IDEMPOTENCY_STORE_UNAVAILABLE` | `dependency_unavailable` | `backoff` | `none` | Cannot read/write the idempotency record; mutation not executed | (ADMIN §1.1 L36; §3 L100) |
| 21 | `ERR_REVISION_CONFLICT` | `revision_conflict` | `refresh` | `none` | `If-Match`/expected revision mismatch | (ADMIN §3 L100) |
| 22 | `ERR_PRECONDITION_REQUIRED` | `precondition_required` | `no` | `none` | Mutation of an existing resource without `If-Match`/expected revision | (ADMIN §3 L100) |
| 23 | `ERR_PERSISTENCE_FAILED` | `resource_exhausted` | `after_change` (`backoff`) | `none` | Persistence failure in a service that has no seam-specific code (for example the nv-stx-console store); mutation rejected. The management host never raises it: it uses `MGT_LOCAL_PERSIST_FAILED` (SEAM-17 §3.8) | [PROPOSED]; the management-host rule (ADMIN §1.1 L36; MVP §20 L1418) is `MGT_LOCAL_PERSIST_FAILED` |
| 24 | `ERR_RESERVE_EXHAUSTED` | `resource_exhausted` | `after_change` | `none` | Diagnosis/recovery reserve would be consumed; work rejected | (MVP §3 L204-L206) |
| 25 | *(reserved, never raised)* | — | — | — | Retry-budget exhaustion is reported as the original error with detail `retry_budget_exhausted = true` (§3.12); the ordinal stays unused | [PROPOSED] |
| 26 | `ERR_RESPONSE_TERMINATED` | `transport_failure` | `client_restart` | `none` (reads) | Response aborted after bytes started | (MVP §12 L971) |
| 27 | `ERR_TRANSPORT_LOST` | `transport_failure` | `client_restart` (`reselect`) | `none`/`unknown` | Connection or peer lost | (MVP §12 L854) |
| 28 | `ERR_MALFORMED_MESSAGE` | `protocol_violation` | `no` | `none` | Undecodable internal message | [PROPOSED] |
| 29 | `ERR_UNKNOWN_CODE` | `internal` | `no` | — | Decoder received a code with unknown domain or invalid layout and no usable kind | [PROPOSED] |
| 30 | `ERR_CONCEALED_NOT_FOUND` | `not_found` | `no` | `none` | Foreign-scope identifier; renders exactly like an own-scope unknown identifier (§3.9); the true reason goes to audit only | (MVP §18 L1298) |
| 31 | `ERR_CLUSTER_AUTHORITY_UNAVAILABLE` | `authority_unavailable` | `backoff` | `none` | Cluster request while cluster authority (CP-023/CP-019) is unavailable; never served from the host journal | (ADMIN §1.1 L34; PDE §2 L33; COV §3 L79) |
| 32 | `ERR_FAILED_PREREQUISITE` | `unsupported_feature` | `after_change` | `none` | PDK/dev workflow prerequisite missing (hardware, storage, capacity) | (PDE §2 L25; PDE §4 L93) |
| 33 | `ERR_SNAPSHOT_EXPIRED` | `fenced` | `after_change` | `none` | Snapshot/reader lease expired; never partial or mixed-time results | (MVP §6 L405; §18 L1339; CPD §3 L105) |
| 34 | `ERR_LIMIT_EXCEEDED` | `limit_exceeded` | `no` | `none` | Generic documented limit (detail: `limit`, `actual`) | (MVP §8 L584) |
| 35 | `ERR_OPERATION_NOT_CANCELLABLE` | `state_conflict` | `no` | `none` | Cancellation not supported for this operation or already committed | (ADMIN §3 L101) |
| 36 | `ERR_CONCEALED_DENIED` | `permission_denied` | `no` | `none` | Foreign-scope capability/token/descriptor; renders as a plain denial without detail; audited | (MVP §18 L1298) |
| 37 | `ERR_PLUGIN_CODE_UNDECLARED` | `internal` | `no` | `none` | A plugin returned a code its manifest does not declare (§3.24) | [PROPOSED] |

### 3.6 Final classification of codes proposed by neighbour seams

Each owning seam proposes its codes' names, meanings, kinds and retry classes in its §6 table. [PROPOSED, final
at the M0 freeze] **Kinds, retry and effect proposed in an owning seam's §6 table are accepted as written, except
the rows listed in this section**: a row here is either this seam's override of the owner's proposal (the row
wins and the owner's table is corrected) or a classification the owner's table does not yet give. Every owner
fragment (`schemas/errors/<code>.v1.toml`) states `kind` (a §3.3 public code) and `retry` (a §3.10 `RetryClass`
name) for every code; CT-ERR-01 rejects an entry without them. The §6 tables of SEAM-11 (TOP),
SEAM-14 (AUZ), SEAM-18 (TEL) and SEAM-19 (DEP) give free-text retry and no kind; their codes are
not registrable until the owner adds both, and until then only the rows below classify them. (0.15) SEAM-12 0.4's §6
table gives a §3.3 kind and a `RetryClass` name for every live row, and this seam accepts it as written (no override
row): `schemas/errors/net.v1.toml` (domain `0x0C`) registers its 25 live codes (ordinals 1-26 in table order, effect
`none`, `retry_allowed` the row's class alone), and ordinal 7, the `NET_PREAUTH_EXHAUSTED` row SEAM-12 retired before
first use (exhaustion is SEAM-21 `ADM_PREAUTH_BUDGET`, ADM table below), is a reserved ordinal whose name is never
registered. `NET_MISDIRECTED` keeps this seam's classification (`misdirected`, `client_restart`), which the owner's
row now states, so its seed row below is removed. (0.12) SEAM-13's §6.1
table gives a §3.3 kind and a `RetryClass` name for every live row, so `schemas/errors/id.v1.toml` (domain `0x0D`)
registers its 29 Active codes (ordinals 1-29, in table order, combined rows split in written order, effect `none`);
the two codes it retires before first use, `ID_ENDPOINT_AUTHORITY_MISMATCH` and `ID_ENDPOINT_UNKNOWN`, are never
registered, and the former ID seed rows below are removed because the owner's table now matches each. Effect defaults to
`none` unless the kind's default effect (§3.3) or a row here says otherwise. Ordinals are assigned by the owning
fragment, in the owner's table order unless the owner numbers them. A fragment may register only the codes this
section classifies; it numbers them in the owner's table order, and a code classified later takes the next free
ordinal (append-only, INV-ERR-03). `schemas/errors/dep.v1.toml` registers the 25 DEP codes the rows below classify:
ordinals 1-19, and since 0.20 ordinals 20-25 in the order of their rows below. (1.0) It also registers ordinals 26-29,
code first, each classified by its row below (`DEP_HELPER_REFUSED`, `DEP_MODE_EPOCH_STALE`, `DEP_GENERATION_CONFLICT`,
`DEP_ROLL_QUORUM_UNSAFE`), so 29 DEP codes in all. The other SEAM-19 §6 codes stay unregistered until classified
[PROPOSED].

(0.21) IO registration [PROPOSED]. SEAM-05 0.4's §6 table gives a §3.3 kind and a `RetryClass` name for every live
row and states that each row's effect is its kind's §3.3 default; this seam accepts the table as written (no override
row). SEAM-05 §6 is the only copy of the IO classification, so this section keeps no IO table. Ordinals are SEAM-05 §6
table positions. `schemas/errors/io.v1.toml` (domain `0x05`) registers ten codes at their positions: 1, 8, 9, 19,
20, 21, 22, 23, 24 and 26. 0.21 registered nine; (0.23) SEAM-05 0.5 registers `IO_NOT_RELEASED` at its held ordinal 23,
under the held rule below and with the kind and retry class of its SEAM-05 §6 row. Ordinal 7, the retired
`IO_PERMIT_MISMATCH`, is `[[reserved]]`. **Held rule** (the IO
exception to "a code classified later takes the next free ordinal" above):
- An unregistered live IO row keeps its table position as its ordinal, and no other code may take that ordinal.
- A held row is registered only at that ordinal.
- A held row is never deleted, renamed or moved.
- A withdrawn held row becomes a Retired row whose ordinal is `[[reserved]]`.

CT-ERR-02 `ct_err_02_io_no_ordinal_reused` enforces the rule against two oracles: the SEAM-05 §6 table, and the
hand-written golden fixture `schemas/errors/fixtures/io/codes.v1.json`, which pins all 30 positions.

**DM (`DomainError`, SEAM-02 §6)** — `impl From<DomainError> for NvStxError` (location per OD-ERR-01):

| Variant(s) | Code | Kind | Retry |
|---|---|---|---|
| `InvalidId`, `NonCanonicalText`, `InvalidUtf8`, `InvalidName{..}` | `DM_INVALID_ID`, `DM_NON_CANONICAL_TEXT`, `DM_INVALID_UTF8`, `DM_INVALID_NAME` | `invalid_argument` | `no` |
| `KeyTooLong`, `LengthOverflow` | `DM_KEY_TOO_LONG`, `DM_LENGTH_OVERFLOW` | `limit_exceeded` | `no` |
| `RangeInvalid` | `DM_RANGE_INVALID` | `invalid_argument` (S3 `InvalidRange` 416) | `no` |
| `MissingRepresentation`, `UnknownRepresentation` | `DM_REPRESENTATION_UNKNOWN` | `integrity_failure` (never served as raw, MVP §9 L605) | `no` |
| `UnknownProfile`, `ProfileNotImplemented`, `ProfileNotAdmitted`, `UnknownRequiredCapability`, `UnknownCriticalExtension` | `DM_PROFILE_UNSUPPORTED`, `DM_UNKNOWN_REQUIRED_CAPABILITY` | `unsupported_feature` | `no` |
| `UnsupportedSchema` | `DM_UNSUPPORTED_SCHEMA` | `unsupported_feature` | `reselect` (compatible peer) |
| `ProfileDowngradeForbidden`, `TrustClassImmutable`, `EncryptionProfileImmutable`, `IllegalTransition` | `DM_IMMUTABLE`, `DM_ILLEGAL_TRANSITION` | `state_conflict` | `no` |
| `OwnershipMissing`, `OwnershipMismatch`, `ScopeMismatch` | `DM_OWNERSHIP` | `permission_denied`, rendered through the concealment table (§3.9) | `no` |
| `TokenInvalid` | `DM_TOKEN_INVALID` | `invalid_argument` | `no` |
| `StaleGeneration` | `DM_STALE_GENERATION` | `stale_generation` | `refresh` (once; SEAM-02 §6) |
| `Tombstoned` | `DM_TOMBSTONED` | `not_found` | `no` |
| `GenerationOverflow`, `ContextWidening` | `DM_GENERATION_OVERFLOW`, `DM_CONTEXT_WIDENING` | `internal` (security alarm for widening) | `no` |

**MD (SEAM-03 §6)**:

| Code | Kind | Retry | Effect | Note |
|---|---|---|---|---|
| `MD_CONFLICT` | `overloaded` | `backoff` | `none` | Contention after the broker's own bounded retries; S3 `SlowDown` |
| `MD_AMBIGUOUS_COMMIT` | `outcome_unknown` | `reconcile` | `unknown` | Carries the `CommitId` (`ReconcileRef::Commit`; SEAM-03 §3.8, §6) |
| `MD_QUORUM_UNAVAILABLE` | `quorum_unavailable` | `backoff` | `none` | No fallback; mutations stop; reads that need fresh authorization or namespace state fail unless their validity is established under an explicit lease policy [ARCH] (MVP §6 L500) |
| `MD_AUTHORITY_UNAVAILABLE`, `MD_CATALOG_UNAVAILABLE` | `authority_unavailable` | `backoff` | `none` | Never empty success; during catalog unavailability only operations using a still-valid signed routing/configuration generation and a healthy namespace authority continue; membership, budget allocation and placement changes fail explicitly [ARCH] (MVP §6 L426), with `MD_CATALOG_UNAVAILABLE` propagated unchanged by TOP and ADM [PROPOSED] |
| `MD_SCOPE_VIOLATION` | `permission_denied` (concealed) | `no` | `none` | Audit |
| `MD_OWNERSHIP_MISMATCH`, `MD_KEY_MALFORMED`, `MD_VALUE_MALFORMED` | `integrity_failure` | `no` | `none` | Isolation/integrity alarm (`MD_VALUE_MALFORMED`: bad value magic, header/key mismatch, invalid or unknown `value_protection` including `0x00`, CRC mismatch; never decoded as none, SEAM-03 §6, CT-MD-05); missing, inconsistent or stale ownership is always a rejection, never a best-effort filter [ARCH] (MVP §6 L413); rendered to callers through the concealment table (§3.9) |
| `MD_BOUND_EXCEEDED` | `limit_exceeded` | `no` | `none` | |
| `MD_UNKNOWN_REQUIRED_CAPABILITY` | `unsupported_feature` | `no` | `none` | |
| `MD_SCHEMA_TOO_NEW` | `unsupported_feature` | `reselect` | `none` | Another (upgraded) broker instance |
| `MD_SNAPSHOT_TOO_OLD`, `MD_LEASE_FENCED` | `fenced` | `after_change` | `none` | Job restarts from a new explicit snapshot |
| `MD_INSTANCE_FENCED` | `fenced` | `reselect` | `none` | |
| `MD_TOKEN_INVALID` | `invalid_argument` | `no` | `none` | |
| `MD_INDEX_NOT_READY` | `not_ready` | `backoff` | `none` | |
| `MD_FEED_GAP` | `stale_generation` | `after_change` | `none` | Explicit reset/rebuild (FPC §4.1 L64) |
| `MD_OUTBOX_BACKPRESSURE` | `overloaded` | `backoff` | `none` | |
| `MD_DEADLINE` | `deadline_exceeded` | `backoff` | `none` | If the commit request was sent, `MD_AMBIGUOUS_COMMIT` is raised instead |
| `MD_GUARD_KEY_UNKNOWN` | `stale_generation` | `refresh` | `none` | (0.19) C2 `ReadPolicyState` only: a key naming a caller-chosen ID has no record in the namespace (SEAM-03 §3.16 skeleton item (d)); one concealed refusal for foreign, deleted and invented IDs; the LB refreshes its view and retries once, then fails the request closed as its own decision. Never `integrity_failure`: that stays `MD_VALUE_MALFORMED` for a present record that fails its checks |
| `MD_BUCKET_EXISTS`, `MD_BUCKET_OWNED` | `already_exists` | `no` | `none` | (0.29) CreateBucket (SEAM-03 0.32 §3.6.1): the name is taken in the namespace, by another owner's bucket (`MD_BUCKET_EXISTS`, S3 `BucketAlreadyExists`) or by the caller's own (`MD_BUCKET_OWNED`, S3 `BucketAlreadyOwnedByYou`, the kind default). `MD_BUCKET_EXISTS` carries the per-code `s3 = "BucketAlreadyExists"` override (a SEAM-07 §3.23 `already_exists` catalogue code, 409) |
| `MD_BUCKET_NOT_EMPTY` | `state_conflict` | `no` | `none` | (0.29) DeleteBucket (SEAM-03 0.32 §3.6.1): the bucket holds an object head or a multipart upload; the per-code `s3 = "BucketNotEmpty"` override (a SEAM-07 §3.23 `state_conflict` catalogue code, 409; the kind default is 400 `InvalidRequest`) |

**PF (SEAM-04 §6)**:

| Code | Kind | Retry | Note |
|---|---|---|---|
| `PF_FORMAT_UNSUPPORTED`, `PF_PROFILE_UNSUPPORTED` | `unsupported_feature` | `no` | Never treated as raw |
| `PF_CHECKSUM_MISMATCH`, `PF_TORN_RECORD` | `integrity_failure` | `reselect` | Another replica/fragments |
| `PF_OWNERSHIP_MISMATCH` | `integrity_failure` | `no` | Quarantine + isolation alarm |
| `PF_STALE_GENERATION` | `stale_generation` | `refresh` | |
| `PF_CAPABILITY_INVALID` | `fenced` | `refresh` | Kernel re-issues scope or fails |
| `PF_POOL_UNAVAILABLE`, `PF_FLUSH_FAILED`, `PF_IO` | `device_lost` | `reselect` | Effect `none` (poisoned segment not referenced) |
| `PF_POOL_READ_ONLY` | `insufficient_capacity` | `reselect` | High-water: stop new allocation and reject writes before repair ability is lost (MVP §5 L369) |
| `PF_NO_CAPACITY` | `insufficient_capacity` | `after_change` | Never reduce protection |
| `PF_LENGTH_OVERFLOW` | `limit_exceeded` | `no` | |

**IO (SEAM-05 §6)**: no table here since 0.21. SEAM-05 §6 is the single copy of the IO classification, accepted as
written ("(0.21) IO registration" above), as 0.12 removed the ID seed rows once SEAM-13's table matched them.
`IO_PERMIT_MISMATCH` stays retired before first use: the permit mismatch is `TR_PERMIT_MISMATCH`, raised by the SEAM-09
matcher (TR table below).

Protection failures are admission failures, never weaker durability [ARCH]: if the protection policy cannot be
satisfied anywhere, admission fails rather than weakening it (MVP §12 L914; §11 L770); in the three-node
profile after one node loss, strict three-copy new writes pause (`IO_PROTECTION_UNSATISFIABLE`) until capacity
returns while surviving data stays readable when authorization/quorum permits (MVP §11 L764); when required
racks or capacity are unavailable, new protected allocation is rejected or existing data is reported
under-protected, never silently placed same-rack while reporting full protection (MVP §11 L808); at pool
high-water marks writes are rejected before repair ability is lost (`PF_POOL_READ_ONLY`, MVP §5 L369).

**LK (SEAM-06 §6.2)**:

| Code | Kind | Retry |
|---|---|---|
| `LK_LOCK_HELD`, `LK_LOCK_ORPHANED`, `LK_OPERATION_IN_PROGRESS`, `LK_OPERATION_IN_DOUBT` | `lock_conflict` | `backoff` |
| `LK_LOCK_RECOVERY_BLOCKED`, `LK_OBJECT_LOCK_IRREVERSIBLE`, `LK_OBJECT_LOCK_NOT_ENABLED` | `state_conflict` | `no` (`after_change` for recovery) |
| `LK_LOCK_REQUIRED` | `precondition_required` (S3 override `AccessDenied` per SEAM-06) | `no` |
| `LK_FENCED` | `fenced` | `no` |
| `LK_NAMESPACE_EPOCH_STALE` | `stale_generation` | `refresh` |
| `LK_TOKEN_INVALID` | `invalid_argument`; a foreign-namespace token (caught by the header-namespace check or the AEAD open, SEAM-06 §3) raises `LK_TOKEN_INVALID` exactly like an unknown token, rendered with the kind default (`InvalidArgument` 400) for every cause (concealment table, §3.9; INV-ERR-06) | `no` |
| `LK_RETENTION_ACTIVE`, `LK_COMPLIANCE_IMMUTABLE`, `LK_LEGAL_HOLD_ACTIVE`, `LK_PROTECTION_UNCERTAIN` | `retention_protected` | `no` (`after_change` for protective hold) |
| `LK_BYPASS_NOT_PERMITTED` | `permission_denied` | `no` |
| `LK_UNSUPPORTED_LOCK_FIELD`, `LK_UNSUPPORTED_RECORD` | `unsupported_feature` | `no` |
| `LK_TIME_UNQUALIFIED`, `LK_FRESHNESS_UNAVAILABLE`, `LK_EXPIRY_BLOCKED` | `freshness_unavailable` | `backoff` (long hint) / `after_change` |
| `LK_POLICY_VIOLATION` | `parent_limit_exceeded` | `no` |
| `LK_AUTHORITY_UNAVAILABLE` | `authority_unavailable` | `backoff` |

**RPC (SEAM-08 §6.1)**: each registered `RPC_*` code is classified exactly as its `RpcStatus` row in §3.22.
`RpcStatus` values whose row there names no `RPC_*` code carry the owning seam's code in `ErrorStatus`.

| Code | `RpcStatus` | Kind | Retry | Effect |
|---|---|---|---|---|
| `RPC_DECLINED_OVERLOAD` | 1 | `overloaded` | `reselect` (one alternate), then `backoff` (bounded local admission or `SlowDown`) | `none` |
| `RPC_DECLINED_INELIGIBLE` | 2 | `not_ready` | `reselect` (counts as the alternate) | `none` |
| `RPC_STALE_GENERATION` | 3 | `stale_generation` | `refresh`, reselect before execution; writes never proceed | `none` |
| `RPC_CAPABILITY_INVALID` | 4 | `permission_denied` | `no` (audit); raised only when a message that requires a capability carries none (SEAM-08 §6.1); failures of SEAM-08 §3.8 checks 2-5 carry SEAM-14 `AUZ_CAPABILITY_INVALID` instead (seed row below, `refresh`) | `none` |
| `RPC_NAMESPACE_MISMATCH` | 5 | `permission_denied` (concealed, §3.9) | `no` (audit) | `none` |
| `RPC_VERSION_UNSUPPORTED`, `RPC_REQUIRED_FEATURE_UNKNOWN` | 6, 7 | `unsupported_feature` | `reselect` (a compatible peer) | `none` |
| `RPC_METHOD_UNSUPPORTED` | 8 | `unsupported_feature` | `no` | `none` |
| `RPC_DEADLINE_EXCEEDED` | 9 | `deadline_exceeded` | reads: `reselect` if no bytes were sent; writes: `reconcile` | `none` (reads), `unknown` (writes after `Accepted`) |
| `RPC_SOURCE_MOVED` | 14 | `stale_generation` | `refresh`, bounded alternate source of the same version | `none` |
| `RPC_TRANSPORT_UNAVAILABLE` | 17 | `dependency_unavailable` | `reselect` (another qualified worker; explicit profile only) | `none` |
| `RPC_DRAINING` | 18 | `not_ready` | `reselect` before execution | `none` |
| `RPC_RESOURCE_EXHAUSTED` | 20 | `overloaded` | `backoff` (backpressure) | `none` |
| `RPC_PROTOCOL_VIOLATION` | 21 | `protocol_violation` | `no` (close the session) | `none` |

**TR (SEAM-09 §6)**: the proposed dotted names `transport.<x>` become `TR_<X>` (OD-ERR-02).

| Code | Kind | Retry |
|---|---|---|
| `TR_PATH_UNAVAILABLE`, `TR_PROTECTION_UNAVAILABLE` | `dependency_unavailable` | `reselect`, then surfaced; never silent TCP fallback (MVP §4 L296) |
| `TR_PEER_NOT_ADMITTED`, `TR_LEASE_EXPIRED` | `fenced` | `no` / `client_restart` |
| `TR_DESCRIPTOR_INVALID`, `TR_CLIENT_DESCRIPTOR_INVALID` | `invalid_argument` (audit) | `no` |
| `TR_STALE_GENERATION` | `stale_generation` | `no` (dropped and counted) |
| `TR_BACKPRESSURE` | `overloaded` | `backoff` |
| `TR_DEVICE_ERROR`, `TR_NATIVE_FAILURE` | `device_lost` | `reselect` |
| `TR_PEER_LOST`, `TR_STREAM_TERMINATED` | `transport_failure` | `client_restart` (`reselect` before execution) |
| `TR_PERMIT_MISMATCH` | `payload_invalid` | `no` |
| `TR_REQUIRES_HTTPS`, `TR_UNSUPPORTED_CAPABILITY` | `unsupported_feature` | `no` / `reselect` |
| `TR_NOT_ENABLED` | `feature_not_installed` | `after_change` |

**ADM (SEAM-21 §6.1)**: SEAM-21 owns the names and the overload behaviour (`Retry-After` values, §3.12);
this table fixes kind and default retry. Every row's effect is `none`. (0.16) `schemas/errors/adm.v1.toml` (domain
`0x15`) registers only the two codes §3.21 approves a per-code `http = 429` for, `ADM_RATE_LIMITED` and
`ADM_PREAUTH_BUDGET`, at their SEAM-21 §6.1 table positions (ordinals 6 and 8), with the rows below. It is a partial
domain: the other §6.1 rows wait for SEAM-21's own fragment, which registers them at their table positions, so that
completion is additive and moves no ordinal.

| Code | Kind | Retry | Note |
|---|---|---|---|
| `ADM_QUOTA_EXCEEDED` | `quota_exceeded` | `after_change` | S3 override `TooManyBuckets` 400 when the dimension is `bucket_count` (ADMIN §6 L210) |
| `ADM_OVER_LIMIT` | `quota_exceeded` | `after_change` | Scope over limit after a lowering; growth blocked |
| `ADM_PARENT_LIMIT` | `parent_limit_exceeded` | `no` | (MKT §9 L302; ADMIN §3 L102) |
| `ADM_INSUFFICIENT_SHARED_CAPACITY` | `insufficient_capacity` | `after_change` | (ADMIN §3 L102; §6 L218) |
| `ADM_TRANSFER_TARGET_CAPACITY` | `insufficient_capacity` | `after_change` | Explicit allocation conflict until limits or usage change (ADMIN §6 L218) |
| `ADM_CAPACITY_EXHAUSTED` | `insufficient_capacity` | `backoff` | No eligible pool or protection placement; never weaker durability (MVP §11 L770) |
| `ADM_NAMESPACE_ADMISSION_REJECTED` | `insufficient_capacity` | `after_change` | Namespace creation does not fit |
| `ADM_ACTIVATION_DEFERRED` | `overloaded` | `backoff` | Activation of an active context does not fit now (S3 `SlowDown`); SEAM-21 §6.1 defines it, split from `ADM_NAMESPACE_ADMISSION_REJECTED` so that each code has one kind (§3.4) |
| `ADM_RATE_LIMITED` | `overloaded` | `backoff` | Management HTTP override 429 |
| `ADM_PREAUTH_BUDGET` | `overloaded` | `backoff` | Management HTTP override 429 at the HTTP stage; also raised by SEAM-12 `PreAuthGate` at the connection and handshake stages of every listener, where nothing is rendered (TCP close or TLS handshake failure); SEAM-12's `NET_PREAUTH_EXHAUSTED` is retired before first use and not registered |
| `ADM_OVERLOADED` | `overloaded` | `backoff` | Clear retryable overload (MVP §18 L1237) |
| `ADM_THROTTLED` | `overloaded` | `backoff` | Throttle signal (backup lag, backlog, outbox, metering, KMS unwrap) |
| `ADM_AUTHORITY_UNAVAILABLE` | `authority_unavailable` | `backoff` | (ADMIN §3 L102) |
| `ADM_RESERVATION_FENCED` | `fenced` | `no` | Holder fenced or reservation released before commit; abandon |
| `ADM_STALE_GENERATION` | `stale_generation` | `refresh` | At most 2 internal refreshes, then `ADM_OVERLOADED` (SEAM-21 §6.1) |
| `ADM_DIMENSION_UNSUPPORTED` | `unsupported_feature` | `no` | Unsupported dimensions fail explicitly (ADMIN §6 L210) |
| `ADM_DIMENSION_UNKNOWN` | `dependency_unavailable` | `after_change` | Enforced dimension unknown to this binary; fails closed until upgrade |
| `ADM_CLASS_NOT_ALLOWED` | `permission_denied` | `no` | Class not in `allowed_classes` |
| `ADM_LIMIT_ENCODING_INVALID` | `validation_failed` | `no` | Malformed tri-state or sentinel value |

`TEL_AUDIT_RESERVE_FULL` (SEAM-18) is the only audit-reserve code; SEAM-21's `ADM_AUDIT_RESERVE` is not
registered. The earlier seeds `ADM_SLOWDOWN` and `ADM_ALLOCATION_CONFLICT`, which SEAM-21 never defined, are withdrawn
before first use: `ADM_OVERLOADED`/`ADM_RATE_LIMITED` and `ADM_TRANSFER_TARGET_CAPACITY` replace them.

**Seed codes** [PROPOSED]. These seeds predate the owners' §6 tables, which now define each live name below
(SEAM-16 §6.1 defines `EXT_PROVIDER_MISSING`); `EXT_PACKAGE_UNTRUSTED` and `EXT_ARTIFACT_INCOMPATIBLE` are
retired before first use (rows below). Where an owner's table gives the same kind and retry, the owner's table supersedes the seed row; a seed row stays in force
only where the owner gives no kind (TOP, AUZ, TEL, DEP) or a different one, and is removed once the
owner's table matches (0.12: the ID seeds, now SEAM-13 §6.1 and `id.v1.toml`; 0.15: the `NET_MISDIRECTED` seed, now
SEAM-12 §6 and `net.v1.toml`):

| Code | Kind | Retry | Basis |
|---|---|---|---|
| `TOP_INSUFFICIENT_DOMAINS` | `insufficient_capacity` | `after_change` | (MVP §11 L770, L808) |
| `TOP_MEMBER_UNSAFE` | `not_ready` | `reselect` | Moved/retagged member removed from selection (MVP §12 L840) |
| `AUZ_DENIED` | `permission_denied` | `no` | (ADMIN §3 L102) |
| `AUZ_CREDENTIAL_UNKNOWN`, `AUZ_TOKEN_INVALID`, `AUZ_SESSION_REVOKED` | `unauthenticated` | `no` | (ADMIN §3.1 L118) |
| `AUZ_PROVIDER_UNAVAILABLE` | `provider_unavailable` | `backoff` | No same-name local fallback (ADMIN §3.1 L118; CPD §2 L89) |
| `AUZ_ESCALATION_REJECTED` | `permission_denied` | `no` | (ADMIN §2 L91) |
| `AUZ_CAPABILITY_INVALID` | `permission_denied` | `refresh` | Capability decode, MAC, holder worker or device context, lifetime, scope or revocation-list failure at the holder (SEAM-14 §3.15 steps 1-2, 3a, 4, 5, 7; SEAM-08 §3.8 checks 2-5, `RpcStatus` 4). The issuing kernel (the SEAM-14 §3.15 `CapKind` issuer: the nv-stx-lb kernel for a `Dispatch`) re-issues a fresh capability once and redispatches before execution, then surfaces (S3 `403 AccessDenied`); the rejected token is never presented again; always audited. One re-issue as SEAM-14 §6 proposes [PROPOSED]; short-lived holder-bound capabilities revalidated at each trust boundary [ARCH] (MVP §9 L613; MVP §4 L333; MVP §12 L874) |
| `KEY_LEASE_EXPIRED`, `KEY_UNWRAP_UNAVAILABLE` | `key_unavailable` | `backoff` | (MVP §10 L645) |
| `KEY_PROFILE_NOT_SATISFIABLE` | `dependency_unavailable` | `after_change` | No weaker profile on retry (MVP §10 L730) |
| `KEY_REVOKED` | `fenced` | `no` | (MVP §3 L278; §10 L645) |
| `KEY_WRONG_PURPOSE`, `KEY_FOREIGN_NAMESPACE` | `permission_denied` (concealed) | `no` | (CONF §14 C1 L539; FUTURE-FEATURES L194) |
| `KEY_POLICY_DENIED` | `permission_denied` | `no` | Key policy or advisor denial on the caller's own namespace key (foreign scope is `KEY_FOREIGN_NAMESPACE`, concealed), so not concealed (CPD §4 L178); SEAM-15 §6 row 3 (0.9, OD-KEY-20 (a)) |
| `KEY_NAMESPACE_INACTIVE` | `fenced` | `no` | Suspended or deleting namespace, or a restoring key domain; the owner's `no` replaces the kind default `refresh`, as for `KEY_REVOKED`; SEAM-15 §6 row 5 (0.9, OD-KEY-20 (a)) |
| `KEY_OVERLOADED`, `KEY_RATE_LIMITED` | `overloaded` | `backoff` | Honouring `retry_after_ms`; bounded KMS queues and namespace/HSM unwrap budgets (MVP §10 L740, L641); SEAM-15 §6 rows 10-11 (0.9, OD-KEY-20 (a)) |
| `KEY_PROFILE_UNSUPPORTED`, `KEY_VERSION_UNSUPPORTED` | `unsupported_feature` | `no` | Unknown or unimplemented profile, capability, version or required feature; explicit failure (MVP §18 L1325; §4 L333); SEAM-15 §6 rows 14, 21 (0.9, OD-KEY-20 (a)) |
| `KEY_ENVELOPE_INVALID` | `integrity_failure` | `reselect` | Malformed TLV, unknown `wrap_alg`/version, context mismatch or unwrap authentication failure; no bytes released, alternate replica or repair (MVP §18 L1319; §9 L605); SEAM-15 §6 row 15 (0.9, OD-KEY-20 (a)) |
| `KEY_POLICY_STALE`, `KEY_STALE_AUTHORITY` | `stale_generation` | `refresh` | Older key policy presented, or a grant older than one already seen; SEAM-15 §6 rows 17-18 (0.9, OD-KEY-20 (a)) |
| `KEY_REPLAY_REJECTED` | `idempotency_conflict` | `no` | Reused `request_id` with a different body (MVP §18 L1319); SEAM-15 §6 row 19 (0.9, OD-KEY-20 (a)) |
| `KEY_PROTOCOL_VIOLATION` | `protocol_violation` | `no` | Malformed `nvkms/1` frame; the session closes; SEAM-15 §6 row 22 (0.9, OD-KEY-20 (a)) |
| `KEY_DEADLINE_EXCEEDED` | `deadline_exceeded` | `backoff` | Request budget spent; a timeout never extends a lease (MVP §3 L278); SEAM-15 §6 row 23 (0.9, OD-KEY-20 (a)) |
| `KMS_QUORUM_UNAVAILABLE` | `quorum_unavailable` | `backoff` | Minority cannot extend leases (MVP §10 L676) |
| `KMS_SEALED`, `KMS_HSM_UNAVAILABLE` | `dependency_unavailable` | `backoff` | No classical fallback (MVP §10 L740) |
| `EXT_FEATURE_NOT_INSTALLED` | `feature_not_installed` | `after_change` | Known function whose package is not installed (ADMIN §1.1 L42) |
| `EXT_PROVIDER_MISSING` | `plugin_missing` | `after_change` | A selected provider or plugin is absent; explicit error, never a silent `none` (MKT §1 L48; MKT §17 L759; ADMIN §3 L102). A registered code has exactly one kind (§3.4), so the absent case is split from `EXT_PROVIDER_UNAVAILABLE`; SEAM-16 §6.1 defines it with this kind and retry |
| `EXT_PROVIDER_UNAVAILABLE` | `provider_unavailable` | `backoff` (`after_change`) | A selected provider failed or fail-stopped (ADMIN §1.1 L42; MVP §20 L1448) |
| `EXT_ABI_INCOMPATIBLE` | `runtime_abi_incompatible` | `after_change` | No on-card recompilation (MKT §5 L182) |
| `EXT_PACKAGE_REJECTED` | `validation_failed` | `no` | SEAM-16 §3.6 extension checks V8 (extension part), V9, V10, V11 and V12, run inside SEAM-19 §3.15 step 8; the subcode is a detail param (SEAM-16 §6.1); malformed or over-ceiling packages are rejected (CPD §6 L253; ADMIN §1.3 L72). Generic artifact failures (SEAM-16 V1-V7 and the source-only part of V8) are SEAM-19 `DEP_*` codes (DEP rows below) |
| `EXT_CHECKS_NOT_IMPLEMENTED` | `unsupported_feature` | `no` | SEAM-16 §6.1 (0.7): the interim SEAM-19 step 8 refusal of a `plugin` or `provider` artifact that passed every extension check the verifier implements while V8 (extension part), V9, V10 or V11 is not yet implemented. Absent functionality is an explicit error, never a silent admission on partial checks (MVP §4 L292; MVP §20 L1420); retired once the verifier implements the full set [PROPOSED, 0.6] |
| `EXT_PACKAGE_UNTRUSTED` | Retired before first use (31 Oct 2026): SEAM-16 §3.6 V5 failures are SEAM-19 `DEP_SIGNATURE_REQUIRED`, `DEP_SIGNER_NOT_TRUSTED`, `DEP_PROVENANCE_INVALID`, `DEP_REVOCATION_STALE`, `DEP_ARTIFACT_REVOKED`, `DEP_ROLLBACK_REFUSED` or `DEP_DEV_ONLY_ARTIFACT` (SEAM-19 §3.15 steps 10-14); the name is never registered or reused | — | — |
| `EXT_ARTIFACT_INCOMPATIBLE` | Retired before first use (31 Oct 2026): SEAM-16 §3.6 V6 failures are SEAM-19 `DEP_TARGET_MISMATCH` (step 5) and V7 failures `DEP_ABI_INCOMPATIBLE` (step 6); ABI failures at activation stay `EXT_ABI_INCOMPATIBLE`; the name is never registered or reused | — | — |
| `EXT_HOOK_DENIED` | `gate_rejected` | `no` | (MVP §20 L1511) |
| `EXT_BINDING_SUSPENDED`, `EXT_BINDING_REVOKED` | `state_conflict` | `after_change` | Gate or delivery for a suspended or revoked binding; SEAM-16 §6.1; `ext.v1.toml` ordinals 9-10, effect `none` (#1655 d39f07bc1) [PROPOSED] |
| `EXT_CAPABILITY_DENIED` | `permission_denied` | `no` | Host call or provider answer outside the effective capability set; SEAM-16 §6.1; `ext.v1.toml` ordinal 11, effect `none` (#1655 d39f07bc1) [PROPOSED] |
| `EXT_PACKAGE_REFERENCED` | `state_conflict` | `no` | `DELETE /v1/system/plugin-packages/staged/{artifact_digest}` refused while an installation in any state but `removed`, an upload still `open` or `completing`, a provider process running from its release or (a `core` artifact) the running core or an unsettled core upgrade still references the digest; nothing removed or journalled; classified as `BIL_RATE_VERSION_REFERENCED`; SEAM-16 §6.1; `ext.v1.toml` ordinal 12 (`0x1000000c`), effect `none` (#1908 103face8e) [PROPOSED] |
| `EXT_INSTALLATION_ACTIVE` | `state_conflict` | `after_change` | An installation `DELETE` or revoke refused because the installation is not in a removable or revocable state (an install pending, `activating`; for the removal also a `failed` or `revoked` installation with a provider session up from its release; for the revoke anything but `active`); nothing journalled; SEAM-16 §6.1; `ext.v1.toml` ordinal 13 (`0x1000000d`), effect `none` (#1908 103face8e; since #1969 an `active` installation is removable) [PROPOSED] |
| `EXT_REVOKE_STOP_PENDING` | `state_conflict` | `backoff` | `POST /v1/system/plugin-installations` refused while a revoked installation of the same provider instance is still stopping: the create's preempting Stop was refused or did not finish within the preempt wait; refused before any journal write; SEAM-16 §6.1; `ext.v1.toml` ordinal 16 (`0x10000010`), effect `none` (#1940 9341ef8a0) [PROPOSED] |
| `EXT_PROVIDER_STOP_FORCED` | `deadline_exceeded` | `no` | Never a refusal: only the terminal `error_detail_code` of the `plugin_installation` operation of an installation `DELETE` with `teardown=drain`, when the provider missed the drain grace (or a re-install cut the drain short) and the helper's Stop stopped it anyway; the removal record and its `ext.installation.removed` audit were journalled before the drain; SEAM-16 §6.1; `ext.v1.toml` ordinal 17 (`0x10000011`), effect `committed` (#1969 e9839f185) [PROPOSED] |
| `EXT_HOOK_INDETERMINATE`, `EXT_HOOK_ERROR`, `EXT_HOOK_TIMEOUT` | `gate_indeterminate` | `after_change` | Never fail open (MKT §6 L226) |
| `EXT_JOB_DEAD_LETTER` | `state_conflict` | `after_change` | Dead-letter inspection (MKT §10 L503) |
| `EXT_SINK_INDETERMINATE` | `outcome_unknown` | `reconcile` | (MKT §10 L499) |
| `MGT_VALIDATION_UNAVAILABLE` | `dependency_unavailable` | `backoff` | Dynamic-choice or semantic-validation callback unavailable: unavailable/pending validation; no fabricated choices, no activation of invalid configuration (ADMIN §1.1 L40; PCFG §4 L93; MKT §9 L318). PCFG callbacks are SEAM-17's; this is the registered form of its `validation_unavailable` (SEAM-17 §3.8 ordinal 13; OD-ERR-19 decided (a)) |
| `EXT_HOOK_COMBINATION_UNSUPPORTED` | `unsupported_feature` | `no` | Unsupported hook combination in one package fails with an actionable diagnostic (MKT §17 L742) |
| `MGT_LOCAL_PERSIST_FAILED` | `resource_exhausted` | `after_change` | (ADMIN §1.1 L36) |
| `MGT_MODE_ENTRY_REJECTED` | `state_conflict` | `after_change` | Development-mode entry refused while production/customer roles, active work, attached customer data or unsafe outstanding DMA remain; nothing is discarded or migrated automatically (PDE §3 L58; MVP §3 L252) |
| `TR_INSPECTION_NOT_COVERED` | `unsupported_feature` | `reselect` (a qualified inspecting path), then surfaced | A required-inspection policy cannot use an uninspected direct RDMA path; reject the operation/profile (MVP §12 L876; NVI §5 L154); defined in SEAM-09 §6 |
| `MGT_FIELD_INVALID` | `validation_failed` | `no` | (PCFG §4 L93) |
| `MGT_PATCH_PATH_INVALID` | `validation_failed` | `no` | Duplicate/overlapping/out-of-schema/protected paths (PCFG §4 L87) |
| `MGT_TRANSPORT_PROFILE_NOT_FOR_NODE`, `MGT_TRANSPORT_PROFILE_BYPASSES_RDMA` | `validation_failed` | `no` | Field-error codes of the configuration-time transport-profile check: `generic` on a node that is not `generic-host`; a relay-only profile on a node with an admitted RDMA provider (MVP §12 L942; SEAM-17 §3.20, SEAM-09 OD-TR-19 (a); 0.8) |
| `MGT_TRANSPORT_PROFILE_CONFLICT` | `state_conflict` | `after_change` | Admitting a `RemoteBulkTransport` provider on a node configured with a relay-only profile; change the profile first (MVP §12 L942; SEAM-17 §3.20; 0.8) |
| `TEL_AUDIT_RESERVE_FULL` | `resource_exhausted` | `after_change` | Audited mutations rejected (MVP §16 L1195). (0.26) Registered in `schemas/errors/tel.v1.toml` as TEL ordinal 1, effect `none` (SEAM-18 0.11 §6; partial domain: no other TEL code is registered until SEAM-18 states its kind and `RetryClass`) |
| `TEL_CURSOR_RESET` | `stale_generation` | `refresh` | Explicit reset/gap and new snapshot (MVP §16 L1175) |
| `DEP_NOT_READY`, `DEP_DRAINING` | `not_ready` | `reselect` | (MVP §12 L858-L860) |
| `DEP_UPLOAD_UNBOUND`, `DEP_ARTIFACT_LAYOUT_INVALID`, `DEP_MANIFEST_UNKNOWN_REQUIRED`, `DEP_ARTIFACT_DIGEST_MISMATCH`, `DEP_SOURCE_ARTIFACT_REJECTED` | `validation_failed` | `no` | SEAM-19 §3.15 steps 1-4 and 9 (SEAM-16 §3.6 V1-V4 and the source-only part of V8): tampered or malformed packages are rejected (CPD §6 L253; ADMIN §5.2 L202) |
| `DEP_TARGET_MISMATCH`, `DEP_ABI_INCOMPATIBLE` | `runtime_abi_incompatible` | `after_change` | SEAM-19 §3.15 steps 5-6 (SEAM-16 §3.6 V6-V7): explicit failure, never an on-card rebuild (MKT §5 L182); incompatible runtime ABI kept distinguishable (ADMIN §3 L102; SEAM-17 §3.8 `incompatible_runtime_abi`); replaces the retired `EXT_ARTIFACT_INCOMPATIBLE` |
| `DEP_SIGNATURE_REQUIRED`, `DEP_SIGNER_NOT_TRUSTED`, `DEP_PROVENANCE_INVALID`, `DEP_ARTIFACT_REVOKED`, `DEP_ROLLBACK_REFUSED`, `DEP_DEV_ONLY_ARTIFACT` | `permission_denied` | `no` | SEAM-19 §3.15 steps 10-14 (SEAM-16 §3.6 V5): unauthorised packages are rejected (CPD §6 L253); production rejects unsigned and development-only artifacts (ADMIN §9.5 L344); replaces the retired `EXT_PACKAGE_UNTRUSTED` |
| `DEP_REVOCATION_STALE` | `freshness_unavailable` | `after_change` | SEAM-19 §3.15 step 12: revocation evidence is older than `freshness_max_age_s`; new admissions are rejected until a trust refresh (SEAM-19 §6; MVP §3 L278) |
| `DEP_DEPENDENCY_MISSING` | `state_conflict` | `after_change` | SEAM-19 §3.15 step 7: a declared dependency is not installed at its exact digest; retry only after installing or admitting that dependency (XO decision, 1 November 2026; SEAM-19 §6 states the same since SEAM-19 0.4); explicit failure, never an on-card rebuild (MKT §5 L182; DIST §2 L39) [PROPOSED] |
| `DEP_PRIVILEGE_EXCEEDED` | `validation_failed` | `no` | SEAM-19 §3.15 step 8 for an artifact without an `extension` object: requested privileges exceed the `execution_class` ceiling; the same kind as `EXT_PACKAGE_REJECTED` for the extension half of step 8 (malformed or over-ceiling packages are rejected, CPD §6 L253) [PROPOSED] |
| `DEP_PRESET_UNFIT` | `insufficient_capacity` | `after_change` | SEAM-19 §3.8 fit check and the end of §3.15 step 8: the request does not fit the preset; retry only after a profile change (SEAM-19 §6); the same kind and retry as SEAM-26's `NVP_INTEGRATION_UNFIT` in the same fit sum (NVI §4 L144) [PROPOSED] |
| `DEP_CONFIG_UNKNOWN_KEY` | `validation_failed` | `no` | (0.20, ordinal 20) SEAM-19 §3.10 and INV-DEP-41: an unknown key in any configuration layer rejects that layer, and the previous generation stays effective. Effect `none` [PROPOSED] |
| `DEP_ACTIVATION_UNCERTAIN` | `outcome_unknown` | `reconcile` | (0.20, ordinal 21) SEAM-19 §3.18.2 R5/R6: a core upgrade whose running digest cannot be determined, or whose `committing` gate expired. Effect `unknown`, and the raise site carries `ReconcileRef::Operation` with the upgrade's `OperationId` (INV-ERR-13). It is reconciled by operation ID and loaded digest, never repeated blindly [ARCH] (PDE §5 L115) |
| `DEP_UPGRADE_INTERRUPTED` | `state_conflict` | `no` | (0.20, ordinal 22) SEAM-19 §3.18.2 R1: the agent restarted before the unsafe boundary and nothing was installed, so the operation fails and the operator re-plans with a new request. Effect `none` [PROPOSED] |
| `DEP_LOADED_DIGEST_MISMATCH`, `DEP_INSTALL_INCOMPLETE` | `state_conflict` | `no` | (0.20, ordinals 23 and 24) SEAM-19 §3.18.2 R4/R6: after the boundary, the known loaded digest is not `to_digest`; `DEP_INSTALL_INCOMPLETE` means the updater journal never reached "installed". The upgrade ends `failed_after_boundary` and nothing reverts by itself (SEAM-19 OD-DEP-03). Default effect `none`, with `partial` allowed: the raise site reports `partial` with a `PartialOutcome` naming the installed steps (§3.18), because installation began [PROPOSED] |
| `DEP_PLATFORM_UNSUPPORTED` | `unsupported_feature` | `no` | (0.20, ordinal 25) SEAM-19 §3.27 BOM preflight and CT-DEP-43: the card's OS, BSP, kernel, SKU, systemd or cgroup mode is not in the qualified BOM of the selected preset. It is checked before any role starts, and card workloads are untouched [ARCH] (PDE §2 L23; ADMIN §1.2 L50). Effect `none`. The agent process exits 69 (SEAM-19 §6); that is the service's exit status, not the nv-stxctl exit, which the §3.24 table gives for the kind (9) [PROPOSED] |
| `DEP_HELPER_REFUSED` | `permission_denied` | `no` | (1.0, ordinal 26; registered code-first in `schemas/errors/dep.v1.toml`, `since` 0.25) SEAM-19 §6, the §3.6 prepare rules, INV-DEP-66 and CT-DEP-80: the root helper refused a request, or the card's state, on its validation or ownership checks; an operator must correct it before a retry. It is also the `failed` code of a `third-party-runtime` roll whose activation or restart the helper refused (SEAM-19 §3.19). Default effect `none`, with `partial` allowed, because a `prepare` refusal may follow accounts it created. Rendered 403 by the kind; no per-code `http` [PROPOSED] |
| `DEP_MODE_EPOCH_STALE` | `fenced` | `no` | (1.0, ordinal 27; registered code-first in the development-mode PR #1027, nv-stx3's ruling of 7 November 2026) SEAM-19 §3.21 and §6: work, an upload, a grant or a preview is bound to a development epoch that is no longer current (SEAM-17 §3.8 `mode_epoch_stale`). Retry is `no`, not the kind's default `refresh`, because SEAM-19 §6 says "not retryable in that epoch": the same work under the current epoch is a new request. Effect `none`: the refusal comes before the stale work is committed (the fence: [ARCH] ADMIN §5.2 L200; DIST §2.1 L55). Rendered 409 by the kind; no per-code `http` [PROPOSED] |
| `DEP_GENERATION_CONFLICT` | `stale_generation` | `refresh` | (1.0, ordinal 28; registered code-first in S1.7 PR-1, SEAM-19 owner ruling Q5 of 10 November 2026) SEAM-19 §3.17 step 3 and §6: `ActivateGeneration` or a local configuration commit names a stale expected generation; the caller re-reads the state and retries. Effect `none`: `ActivateGeneration` compares the generation before it touches the link [ARCH] (ADMIN §1.1 L34). Rendered 409 by the kind; no per-code `http` [PROPOSED] |
| `DEP_ROLL_QUORUM_UNSAFE` | `insufficient_capacity` | `after_change` | (1.0, ordinal 29; OQ-D0-17 (B) slice 1, registered code-first in `schemas/errors/dep.v1.toml`) SEAM-19 §3.19 step (2): the quorum gate of a `third-party-runtime` plan refuses because restarting this node's PD member or TiKV store would leave PD or TiKV without a quorum, or because the quorum could not be read (SEAM-11 `SafetyReport`: unknown counts as unsafe). Only adding or healing members changes the answer. Effect `none`: the gate runs at plan, before anything is journalled, drained or restarted. (OQ-D0-17 (B) slice 3) It is also the `failed` code of a started roll whose gate, run again before the drain and before every restart, refuses (the cluster roll lease not held, another roll's evidence, `Unsafe` or `Unknown`): the member was not restarted, and the roll's resume has run. Rendered 409 by the kind; no per-code `http` [PROPOSED] |
| `CON_BINDING_STALE`, `CON_CREDENTIAL_REVOKED` | `fenced` | `no` | (ADMIN §1.3 L74; DIST §4 L115) |
| `CON_CHANNEL_DISCONNECTED` | `transport_failure` | `reconcile` | Durable bounded progress (ADMIN §1.3 L74) |
| `CON_AUTHORIZATION_CONSUMED` | `state_conflict` | `no` | Single-use enrollment authorization (MVP §15 L1023) |
| `CON_ARTIFACT_UNVERIFIED` | `permission_denied` | `no` | Unexecutable artifacts (DIST §4 L123) |
| `CON_MODE_EPOCH_STALE` | `fenced` | `no` | Mode changes invalidate stale work (DIST §2.1 L55) |
| `BAK_CHECKPOINT_NOT_DURABLE` | `outcome_unknown` | `reconcile` | Receipt only after durability boundary (CPD §3 L123) |
| `BAK_DESTINATION_UNAVAILABLE` | `dependency_unavailable` | `backoff` | Lag exposed, no false checkpoint (CPD §3 L123) |
| `BIL_NOT_INSTALLED` | `feature_not_installed` | `after_change` | CP-023 absent (MKT §9 L306) |
| `BIL_PROVIDER_UNAVAILABLE` | `provider_unavailable` | `backoff` | CP-023 installed but failed (CPD §4 L163) |
| `NVP_OWNERSHIP_CONFLICT` | `state_conflict` | `no` | Reject conflicting ownership (ADMIN §9.7 L366) |
| `NVP_VENDOR_OUTCOME_UNCERTAIN` | `outcome_unknown` | `reconcile` | Never repeat flash/reset (ADMIN §9.7 L366; NVI §2 NVI-16 L119) |

**MGT registration** [PROPOSED] (0.13):
- **Fragment:** `schemas/errors/mgt.v1.toml`, domain `0x11`, header SEAM-17.
- **What it registers:** SEAM-17 §3.8's `MGT_*` table gives a §3.3 kind and a `RetryClass` name for every live
  row, so the fragment registers all 17 live codes: ordinals 1-5 and 7-18, in the owner's table order.
- **Ordinal 6:** `MGT_SESSION_EXPIRED`, retired before first use because it duplicated SEAM-14's
  `AUZ_TOKEN_EXPIRED`. It is a `[[reserved]]` ordinal, never raised and never reused.
- **Classification:** the eight MGT rows above agree with the owner's table. The other nine are accepted as SEAM-17
  proposes them:

  | Code | Kind | Retry |
  |---|---|---|
  | `MGT_FIELD_NOT_INTEGER` | `validation_failed` | `no` |
  | `MGT_INVALID_CURSOR` | `invalid_argument` | `no` |
  | `MGT_AUTHORITY_MISMATCH` | `misdirected` | `no` |
  | `MGT_LOCAL_ONLY_OPERATION` | `permission_denied` | `no` |
  | `MGT_DEV_MODE_REQUIRED` | `state_conflict` | `no` |
  | `MGT_UPLOAD_RANGE_CONFLICT` | `state_conflict` | `no` |
  | `MGT_UPLOAD_EXPIRED` | `state_conflict` | `no` |
  | `MGT_DESCRIPTOR_PROFILE_UNSUPPORTED` | `unsupported_feature` | `no` |
  | `MGT_OPERATION_NOT_APPROVABLE` | `state_conflict` | `no` |

  - `MGT_OPERATION_NOT_APPROVABLE` is approved here.
  - `MGT_AUTHORITY_MISMATCH` keeps the owner's `no` over the `misdirected` default `client_restart`: the token's
    audience is wrong, so a retry to the same endpoint cannot succeed.
- **Effect:** `none` for all 17. Each one refuses before a side effect; `MGT_LOCAL_PERSIST_FAILED` acknowledges
  nothing.
- **HTTP:** each code renders its kind's §3.21 status, which equals every SEAM-17 HTTP cell, so no per-code
  override is added.
- **Params:** none yet. SEAM-17's `params.reasons[]`, `params.node_id` and `params.profile` wait for
  `detail-keys.v1.toml`.

**CON registration** [PROPOSED] (0.17):
- **Fragment:** `schemas/errors/con.v1.toml`, domain `0x17`, header SEAM-23.
- **What it registers:** SEAM-23 §6.1 gives a §3.3 kind and a `RetryClass` name for all 33 ordinals, and the fragment
  registers all **33**, in the owner's table order (32 at 0.17; (0.28) ordinal 33 below).
- **Ordinal 33** [PROPOSED] (0.28): `CON_CLAMP_MAP_FULL` (SEAM-23 0.6 §6.1, OD-CON-29): the `ConsoleBinding` clamp
  map a new-binding reservation must write would hold more than 64 entries after settled entries are pruned (a map of
  exactly 64 that the reservation does not grow succeeds), so the reservation is refused alone at the card before
  any journal write and needs operator action (SEAM-23 §3.5.1). Only the card raises it: a console that receives a
  create it cannot honour, `binding_floor` = `u64::MAX` included, answers `CON_OWNER_CONFLICT` (SEAM-23 §3.4.2),
  never an `internal`-kind code such as `DM_GENERATION_OVERFLOW`. Kind `resource_exhausted` with its default retry
  `after_change` (never retried automatically) and default effect `none`, so no override bullet is needed; no
  per-code `http`, so it renders the kind's 503.
- **Per-code `http`:** ordinals 6, 7, 9 and 12 (`CON_AUTHORIZATION_PENDING`, `CON_AUTHORIZATION_SLOW_DOWN`,
  `CON_AUTHORIZATION_EXPIRED` and `CON_ENROLLMENT_BUDGET_EXHAUSTED`) carry their §3.21 approved overrides, `http` =
  400, 400, 410 and 429, through the 0.16 per-code support. The other 29 render their kind's §3.21 status and carry
  no override.
- **Classification:** the six CON rows above agree with SEAM-23. The other 27 codes are accepted as SEAM-23 §6.1
  proposes them.
  - The owner's retry stands over the kind default for `CON_BINDING_STALE`, `CON_CREDENTIAL_REVOKED` and
    `CON_MODE_EPOCH_STALE` (`fenced`, `no` over `refresh`): a stale binding or epoch cannot become current by
    re-reading.
  - It also stands for `CON_WRONG_CONSOLE` (`misdirected`, `no` over `client_restart`), `CON_REQUEST_EXPIRED`
    (`deadline_exceeded`, `no` over `backoff`; nothing executed, and the console reconciles by `operation_key`),
    `CON_CHANNEL_DISCONNECTED` (`transport_failure`, `reconcile`, as above) and `CON_SESSION_SUPERSEDED`
    (`transport_failure`, `client_restart`).
- **Effect:** default `none` for all 33; every row refuses before a side effect or, for `CON_REQUEST_EXPIRED`, before
  dispatch. `CON_CHANNEL_DISCONNECTED` also allows `unknown`, so a raise site with requests in flight reports
  `Effect::Unknown` with `ReconcileRef::ChannelOperation` (INV-ERR-13) and never `none` for work that may have run.
- **HTTP:** the four codes above render their approved per-code status; every other CON code renders its kind's
  §3.21 status. **Params:** none until `detail-keys.v1.toml`.

### 3.7 `NvStxError`: the error value

```rust
// crates/nv-stx-errors/src/error.rs (sketch)
/// Two words (a tag and a pointer; one word would need a tagged pointer, i.e. `unsafe`, which the crate
/// forbids). Static errors (overload, deadline, unsupported) need no allocation, so an overload
/// storm cannot turn error construction into memory pressure (MVP §18 L1237).
#[must_use]
pub struct NvStxError(Repr);
enum Repr {
    Static(&'static StaticError),        // code + kind + retry + effect fixed at compile time
    Boxed(Box<Inner>),
}
pub struct StaticError { code: ErrorCode, retry: RetryClass, effect: Effect } // only from the registry
                                         // (CodeEntry::static_error), so it always holds registry defaults
struct Inner {
    code: ErrorCode,                     // registered; kind derived from the registry, never stored separately
    retry: RetryClass,                   // ∈ registry retry_allowed
    effect: Effect,
    guard: Option<GuardId>,              // which guard rejected (§3.9, INV-ERR-35)
    retry_after: Option<RetryAfter>,     // server hint, milliseconds
    reconcile: Option<ReconcileRef>,     // required when effect == Unknown (INV-ERR-13)
    detail: SafeDetail,                  // ≤ 16 typed params, rendered per audience
    partial: Option<Box<PartialOutcome>>,// multi-item operations only
    origin: &'static str,                // "nv-stx-storage/kernel.publication"; operator audience only
    vendor: Option<VendorDetail>,        // native/vendor code, operator audience only (§3.23)
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>, // in-process only, never serialised
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ErrorCode(core::num::NonZeroU32);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GuardId(&'static str);        // "<seam-code-lower>.<guard>", e.g. "io.g4", "lk.writer_lock";
                                         // wire-decoded guards are looked up in the generated guard table
pub struct RetryAfter(core::num::NonZeroU32); // milliseconds

impl NvStxError {
    pub fn builder(code: ErrorCode) -> Builder;      // registry defaults applied
    pub const fn from_static(e: &'static StaticError) -> Self;
    pub fn code(&self) -> ErrorCode;
    pub fn kind(&self) -> ErrorKind;                 // registry lookup by code
    pub fn retry(&self) -> RetryClass;
    pub fn effect(&self) -> Effect;
    pub fn guard(&self) -> Option<GuardId>;
    pub fn reconcile(&self) -> Option<&ReconcileRef>;
    pub fn to_status(&self, audience: Audience) -> ErrorStatus;   // wire form, redacted for audience
}
pub struct Builder { /* ... */ }
impl Builder {
    pub fn retry(self, r: RetryClass) -> Self;        // debug_assert!(registry allows r); release: clamps to default
    pub fn effect(self, e: Effect) -> Self;           // default or effect_allowed; same debug/release rule as retry
    pub fn guard(self, g: GuardId) -> Self;
    pub fn retry_after(self, ms: u32) -> Self;
    pub fn reconcile(self, r: ReconcileRef) -> Self;
    pub fn param(self, k: DetailKey, v: impl Into<DetailValue>) -> Self;  // key must be in the code's params
    pub fn scoped_param(self, k: DetailKey, owner: ScopeTag, v: impl Into<DetailValue>) -> Self;
    pub fn partial(self, p: PartialOutcome) -> Self;
    pub fn origin(self, o: &'static str) -> Self;
    pub fn source(self, e: impl std::error::Error + Send + Sync + 'static) -> Self;
    pub fn build(self) -> NvStxError;                 // panics in debug if effect == Unknown without reconcile;
                                                      // release: ERR_INTERNAL, effect Unknown, retry `no` (§3.17)
                                                      // registry defaults and no extra field: Repr::Static
}
```

| Field | Type | Size/unit | Rule | Tag |
|---|---|---|---|---|
| `code` | `ErrorCode` | 4 B | Registered constant | [ARCH] stable codes (ADMIN §3 L102); layout [PROPOSED] |
| `kind` | derived | 2 B on wire | From registry; on the wire it is carried so an older peer can classify a newer code | [PROPOSED] |
| `retry` | `RetryClass` | 1 B | Must be in `retry_allowed` | [PROPOSED] |
| `effect` | `Effect` | 1 B | `Unknown` requires `reconcile`; `Partial` requires `partial` | [PROPOSED] |
| `guard` | `GuardId` | ≤ 64 B | Required when the error comes from a guard | [ARCH] a negative test must show the intended guard was reached, since a rejection before it proves nothing (MVP §18 L1291; CHECK §H3 L74); field [PROPOSED] |
| `retry_after` | u32 ms | 1..=3,600,000 | Rendered as `Retry-After` seconds (rounded up, ≥ 1) | [PROPOSED] |
| `reconcile` | `ReconcileRef` | ≤ 64 B | §3.17 | [ARCH] reconcile by identity (MVP §12 L954) |
| `detail` | `SafeDetail` | ≤ 16 params, ≤ 1 KiB | §3.9 | [ARCH] scoped details (ADMIN §3 L102) |
| `partial` | `PartialOutcome` | ≤ 64 inline items | §3.18 | [ARCH] (MVP §7 L522) |
| `origin` | `&'static str` | ≤ 64 B | Operator audience only | [PROPOSED] |
| `vendor` | `VendorDetail` | ≤ 128 B | Operator audience only | [PROPOSED] |
| `source` | boxed error | in-process | Never serialised, never rendered to callers | [PROPOSED] |

`Result<T, NvStxError>` is the only error type that crosses a crate boundary in first-party code [PROPOSED];
crate-local enums (`MdError`, `LkError`, `TransportError`, `DomainError`, …) are allowed inside a crate and
convert through `From` at its public API.

### 3.8 Effect certainty and "never publish success on error"

```rust
// crates/nv-stx-errors/src/effect.rs (sketch)
#[repr(u8)]
pub enum Effect {
    None = 1,       // guaranteed: nothing durable or visible changed
    Unknown = 2,    // may have committed; ReconcileRef required
    Partial = 3,    // multi-item: some items committed; PartialOutcome required
    Committed = 4,  // the mutation committed; the error concerns a later step (response, post-commit work, cancel)
}
#[repr(u8)]
pub enum ResponsePhase { NotStarted = 1, HeadersSent = 2, BodyStreaming = 3, Finished = 4, Aborted = 5 }
pub enum ErrorDelivery {
    Document,          // full error document with status
    AbortConnection,   // HTTP/1.1: close without the terminating chunk; HTTP/2: RST_STREAM; never a trailer claiming success
    LogOnly,           // response already finished or aborted
}
impl ResponsePhase { pub const fn on_error(self) -> ErrorDelivery; }
```

| Rule | Tag |
|---|---|
| Error translation never publishes success; `0`/`OK`/`2xx` are produced only on the success path | [ARCH] (MVP §4 L292; MVP §20 L1420; PDE §6 L129) |
| S3 success is returned only under the declared durable publication/processing profile; after-commit jobs cannot veto an acknowledged PUT | [ARCH] (MVP §9 L597) |
| A success response header is never followed by an attempt to convert a later failure into a denial; once bytes leave the protected worker they cannot be recalled | [ARCH] (MKT §8 L275) |
| After response bytes have started, an error is delivered as `AbortConnection`; recovery is limited to verified missing chunks of the same version | [ARCH] (MVP §12 L971) |
| Missing required audit or validation evidence prevents success; statelessness cannot weaken durable acknowledgment | [ARCH] (MVP §12 L854) |
| `Effect::Committed` errors never imply rollback; a cancelled action already committed is reported as committed | [ARCH] (ADMIN §3 L101; DIST §5 L138) |
| The management host acknowledges a mutation only after the mutation, its outcome and its audit/outbox record are durable; otherwise it rejects the mutation with `MGT_LOCAL_PERSIST_FAILED`, the one management-host code (SEAM-17 §3.8 owns that surface): the host-journal causes SEAM-19 names (`DEP_JOURNAL_UNAVAILABLE`, `DEP_STATE_BUDGET_EXHAUSTED`) reach management callers as this code, while a full audit reserve stays `TEL_AUDIT_RESERVE_FULL` (CT-ERR-43). (0.22) That code (effect `none`) covers only a batch refused before its first `write()`. A failed `write()` or `fdatasync()` may have made the batch durable, so it is `ERR_OUTCOME_UNKNOWN` with a `ReconcileRef::Operation`, and the restart replay decides (INV-ERR-13; nv-stx ruling, 4 November 2026) | [ARCH] (ADMIN §1.1 L36; ADMIN §3 L100; MVP §20 L1418); code choice [PROPOSED] |
| The idempotency record (where used) is durable in the same step as the mutation | [PROPOSED] (§3.16) |
| The renderer refuses to produce a `2xx`/`OK` from an `NvStxError` (type-level: success responses are built only from success values; the error renderer has no success branch) | [PROPOSED] |
| A client tool that receives no response never reports success and never reissues a committed mutation blindly | [ARCH] (PCFG §7 L199) |
| It reports `outcome_unknown`, or `transport_failure` with `effect=none` when the request provably never left the client | [PROPOSED] |
| Upload, transfer or restart success is not activation, installation or a passing test | [ARCH] (DIST §2.2 L71; PDE §4 L91) |

```mermaid
stateDiagram-v2
  [*] --> NotStarted
  NotStarted --> HeadersSent: success headers (2xx) only from a success value
  NotStarted --> Finished: error document (Document)
  HeadersSent --> BodyStreaming: first body byte
  BodyStreaming --> Finished: all bytes verified and sent
  HeadersSent --> Aborted: error (AbortConnection)
  BodyStreaming --> Aborted: error (AbortConnection); same-version chunk recovery first if possible
  Finished --> [*]
  Aborted --> [*]
```

### 3.9 Safe detail, audiences and non-disclosure

Errors are a disclosure channel, so detail is typed and rendered per audience [PROPOSED]; the rules behind it
are architecture requirements.

```rust
// crates/nv-stx-errors/src/detail.rs (sketch)
#[derive(Clone, Copy)]
pub struct DetailKey(&'static DetailKeyDef);          // generated from detail-keys.v1.toml
pub struct DetailKeyDef { pub name: &'static str, pub ty: DetailType, pub sensitivity: Sensitivity, pub max_len: u16 }
pub enum DetailType { U64, I64, Str, Id128, Enum(&'static [&'static str]) }
#[repr(u8)]
pub enum Sensitivity {
    Public = 1,     // any audience: limits, field pointers, feature IDs, retry hints
    OwnScope = 2,   // only when the value's owner scope ⊆ caller's authorised scope: own resource IDs, own bucket names, own upload IDs
    Operator = 3,   // system operators and audit: node IDs, vendor codes, component, commit IDs, guard IDs
}                   // there is no "secret" class: secrets cannot be registered as detail keys at all
pub struct ScopeTag { pub kind: ScopeKind, pub id: u128 }  // tenant or namespace ID as raw bytes (L0, no DM dependency)
pub enum ScopeKind { System, Tenant, Namespace }
pub enum Audience {
    S3Client { namespace: u128 },
    ManagementCaller { scopes: AuthorisedScopes },     // derived from the caller's current grants
    Operator,                                         // super administrator / node operator views and audit
    Internal,                                         // peer services on authenticated internal wires
}
```

| Rule | Tag |
|---|---|
| Error responses, cursors, counts and continuation tokens enforce the same scope as ordinary reads | [ARCH] (ADMIN §3 L99; MVP §15 L1047) |
| Cross-namespace attempts on every surface fail without disclosing foreign names, contents or metadata | [ARCH] (MVP §18 L1298) |
| Object mutation and index API errors never disclose inaccessible names, field values or counts | [ARCH] (ADMIN §9.2 L289) |
| Error details redact foreign resources and secret settings | [ARCH] (ADMIN §3 L102) |
| Validation errors never echo credentials, foreign IDs or sensitive submitted values | [ARCH] (PCFG §4 L93) |
| No secret appears in an error, trace or audit | [ARCH] (PCFG §5 L107; MVP §16 L1089) |
| Pre-authentication method discovery and challenge errors expose only public login choices; they never reveal whether a user exists | [ARCH] (ADMIN §3.1 L126) |
| Plugin errors and logs are data outputs with private namespace/bucket authorisation and bounded content | [ARCH] (MKT §14 L675) |
| A foreign-scope rejection renders byte-identically (code, status, message, headers except request IDs) to the own-scope result for a non-existent identifier of the same type; `ERR_CONCEALED_NOT_FOUND`/`ERR_CONCEALED_DENIED` never reveal their names to the caller (no `detail_code`) | [PROPOSED] (implements MVP §18 L1298; ADMIN §3 L99) |
| `OwnScope` params whose owner is not within the audience's authorised scope are dropped silently; the error stays well formed | [PROPOSED] |
| `Operator` params and `guard`, `origin`, `vendor` never reach `S3Client` or tenant `ManagementCaller` audiences | [PROPOSED] |
| Rendering never formats a value that is not a registered param; free-form text from sources (including `source`) is never rendered | [PROPOSED] |

Concealment table [PROPOSED] (S3 codes from SEAM-07 §3.23):

| Foreign or forged identifier | Rendered as |
|---|---|
| Bucket name owned by another namespace | Own-namespace `NoSuchBucket` (bucket names are namespace-local, MVP §6 L446) |
| Upload ID, version ID, continuation token, writer-lock token, operation ID or job ID from another scope | The same result as a syntactically valid unknown identifier of that type in the caller's scope (`NoSuchUpload`, `NoSuchVersion`, `InvalidArgument`, `not_found`) |
| Capability, RDMA token or descriptor of another namespace | `AccessDenied` / `permission_denied` without detail (audited internally) |
| Management resource ID outside the caller's grants | `404 not_found`, identical to a never-issued ID (ADMIN §3 L99) |
| Tenant inventory/count of another tenant | Never returned; global inventory only for granted system administrators (ADMIN §3 L99) |

### 3.10 Retry classes and retry ownership

```rust
// crates/nv-stx-errors/src/retry.rs (sketch)
#[repr(u8)]
pub enum RetryClass {
    No = 1,             // the same request fails the same way; do not retry
    AfterChange = 2,    // fails until configuration/state/operator change; no automatic loop
    Backoff = 3,        // transient; retry the same request after jittered backoff, within deadline and budget
    Reselect = 4,       // internal: try another eligible target before execution (bounded)
    Refresh = 5,        // re-read authoritative state, re-derive the request, retry once; never upgrade in place
    Reconcile = 6,      // outcome unknown: resolve by identity before any replay
    ClientRestart = 7,  // the client must restart the whole request (new connection/new request)
}
```

| Class | Who may act | Bound | Never | Tag |
|---|---|---|---|---|
| `no` | Nobody automatically | — | Retry without changing the request | [PROPOSED] |
| `after_change` | Operator or caller after a change; clients may poll with long intervals | Poll ≥ 30 s | Tight retry loops; raising a limit or reserve implicitly to make the retry pass (a limit is raised only through an explicit reported configuration change) | [PROPOSED] class; [ARCH] limit rule (MVP §3 L204) |
| `backoff` | The single owning layer (table below) | Attempts, deadline and retry budget (§3.12) | Retry a non-idempotent request whose effect may not be `none` | [PROPOSED]; bounded retries [ARCH] (MVP §18 L1307; §15 L1023) |
| `reselect` | nv-stx-lb, read executors, broker clients | Worker selection: at most one other eligible candidate; read sources: bounded alternate sources of the same pinned version | Reselect after payload execution began; reselect to bypass authorization/quorum or invent placement | [ARCH] (MVP §12 L886, L896, L969, L971) |
| `refresh` | The component holding the stale state | Once per request, then surface | Upgrade a claim or context in place; treat a stale allow as valid | [ARCH] (MVP §13 L989; MKT §16 L716), [PROPOSED] once |
| `reconcile` | The party that lost the outcome | Reconcile deadline (default 30 s, SEAM-05 §3.25) | Blind replay; assuming an HTTP retry means failure | [ARCH] (MVP §9 L597; §12 L954, L971) |
| `client_restart` | The external client | Client policy | Server-side replay of a write whose payload windows were sent without a permit | [ARCH] no whole-object buffering (MVP §12 L952) |

**Retry ownership** [PROPOSED]: each failure is retried by exactly one layer, the lowest one that knows the
operation's idempotency; upper layers receive the error after that layer's budget is spent and do not loop
again (prevents multiplicative retry storms).

| Failure | Retrying layer | Upper layers | Tag |
|---|---|---|---|
| TiKV conflict in an idempotent (closure) transaction builder | CP-019 broker: up to 3 retries (4 attempts), 5-50 ms jitter, within the deadline (`md.txn_conflict`; SEAM-03 §3.8), then `MD_CONFLICT` | Kernel and LB do not retry `MD_CONFLICT`; client gets `SlowDown` | [PROPOSED] (SEAM-03 §3.8) |
| Publication transaction conflict | Kernel IO executor: up to 3 retries, guards G1..G13 re-evaluated on each attempt (`io.publish_conflict`; SEAM-05 §3.14, OD-IO-14, INV-IO-52), then `IO_PUBLISH_CONFLICT`; the broker does not auto-retry interactive publication transactions | nv-stx-lb does not retry; client gets `SlowDown` | [PROPOSED] (SEAM-05 OD-IO-14) |
| Quota reservation transaction conflict | `nv-stx-admission` in the storage kernel: up to 3 retries, 1-8 ms jitter (`adm.reservation_conflict`; SEAM-21 §6.2), then `ADM_OVERLOADED` | Upper layers do not retry; client gets `SlowDown` | [PROPOSED] (SEAM-21 §6.2) |
| Worker declines / overload | nv-stx-lb: one alternate, then bounded local admission | Client via `503 SlowDown` | [ARCH] (MVP §12 L896, L910) |
| Capability rejected at the holder (`AUZ_CAPABILITY_INVALID`, SEAM-08 §3.8 checks 2-5) | The issuing kernel (the SEAM-14 §3.15 `CapKind` issuer: the nv-stx-lb kernel for a `Dispatch`, the sending storage kernel for a PEER call): one re-issue of a fresh capability from current authorization state and one redispatch before execution (`refresh`, §3.6; SEAM-14 §6); the rejected token is never presented again | No further retry; the S3 client gets `403 AccessDenied` | [ARCH] revalidation at each trust boundary (MVP §4 L333; MVP §12 L874); [PROPOSED] one re-issue (SEAM-08 §3.8; SEAM-14 §6) |
| Stale hint, routing-index lag, stale location, placement-hint/load-estimator failure | nv-stx-lb / read executor: authoritative metadata, then health/load-aware round robin; bounded alternate source of the same version; hint failure is loss of an optimization only | None | [ARCH] (MVP §12 L886, L969) |
| Integrity failure on one copy | Read executor: another replica or fragment set of the same pinned version, verified before release | Client sees `InternalError` only when all usable sources fail; the bad copy is queued for repair | [ARCH] verify before release, bounded alternate source (MVP §9 L605; §12 L969; MKT §6 L244); repair (MVP §11 L812); [PROPOSED] retry on another copy |
| Ambiguous publication | The party that lost the outcome, via `reconcile(commit_id)` | Client retry resolves through the same reconciliation | [ARCH] (MVP §12 L954; SEAM-05 §3.25) |
| KMS transient failure | `nv-stx-kms-client` within the lease deadline | Never extends a lease; on expiry `key_unavailable` | [ARCH] (MVP §3 L278; §10 L645) |
| Console channel loss | nv-stx-agent reconnects with bounded backoff; nv-stx-console resumes by operation ID and digest | No operator action for routine reconnect | [ARCH] (DIST §4 L123; ADMIN §1.3 L65, L74) |
| Enrollment exchange | nv-stx-agent, same request identity, bounded attempts | — | [ARCH] (MVP §15 L1023; DIST §3 L87) |
| Telemetry subscription | Subscriber (console/CLI), bounded reconnect backoff | — | [ARCH] (MVP §16 L1173-L1175) |
| Plugin job failure, worker death | `JobCoordinator` per binding `failure_policy` after lease expiry, on the framework's durable jobs, leases, cancellation fencing, checkpoints, bounded retries and replay | Worker never self-retries outside its lease | [ARCH] (MKT §16 L716; MKT §10 L503; CPD §2 L71) |
| External sink write | Job with sink idempotency or reconciliation | `indeterminate` when unresolved | [ARCH] (MKT §10 L499) |
| Management mutation lost response | nv-stxctl / SDK with the **same** idempotency key | — | [ARCH] (ADMIN §3 L100; PCFG §7 L199) |
| Vendor/platform operation started | Never retried automatically; reconcile with the owning controller | — | [ARCH] (ADMIN §9.7 L366; NVI §2 NVI-16 L119) |
| Admission/evidence refresh | nv-stx-agent and verifier client, staggered | Expiry enforced regardless | [ARCH] (MVP §3 L189, L278) |
| S3 request | S3 client SDK | Server supplies retryable codes and `Retry-After` | [ARCH] retryable errors (MVP §18 L1237) |

### 3.11 The retry decision procedure

`decide()` is a pure function; every retrying layer calls it rather than writing its own rules [PROPOSED].

```rust
// crates/nv-stx-errors/src/retry.rs (continued)
#[repr(u8)]
pub enum ExecutionPhase {
    NotDispatched = 1,     // nothing sent to an executor
    Dispatched = 2,        // sent, executor has not accepted/started payload execution
    ExecutionStarted = 3,  // payload windows sent / executor accepted; no permit yet
    PermitDelivered = 4,   // final-validation permit (or commit request) delivered
    ResponseStarted = 5,   // response bytes have left towards the client
    Completed = 6,
}
pub enum Idempotence {
    Natural,                       // reads, HEAD, LIST pages, DELETE of a key (S3 semantics), unwrap
    Keyed,                         // carries an idempotency key or stable identity (management, jobs, events)
    Reconcilable(ReconcileRef),    // the outcome can be resolved by identity (commit ID, upload ID, operation ID)
    None,                          // replay could duplicate an effect
}
pub struct RetryContext {
    pub phase: ExecutionPhase,
    pub idempotence: Idempotence,
    pub attempts: u32,             // attempts already made at this layer (1 after the first try)
    pub alternates_used: u32,      // reselections already made
    pub refreshes_used: u32,
    pub remaining: Option<core::time::Duration>, // None = deadline already expired
    pub budget_available: bool,    // RetryBudget::try_acquire() result (§3.12)
}
pub enum RetryDecision {
    RetryAfter(core::time::Duration),   // same target
    Reselect,                           // another eligible target, no delay
    RefreshThenRetry,
    Reconcile(ReconcileRef),
    Surface,                            // give the error to the caller (with retry class for the caller)
}
pub fn decide(err: &NvStxError, ctx: &RetryContext, policy: &BackoffPolicy,
              rng: &mut impl rand_core::RngCore) -> RetryDecision;
```

Rules, applied in order (the first rule that yields a decision wins; rule 6 decides `Surface` only when no same-authority target exists, otherwise it restricts the targets rules 7-10 may choose):

| # | Condition | Decision | Tag |
|---|---|---|---|
| 1 | `effect == Committed` | `Surface` (never re-execute) | [ARCH] (ADMIN §3 L101) |
| 2 | `effect == Unknown` or `retry == Reconcile` | `Reconcile(ref)`; if no ref: `Surface` as `outcome_unknown` | [ARCH] (MVP §9 L597; §12 L954, L971) |
| 3 | `effect == Partial` | `Surface` with the partial outcome; only failed items with `effect == None` may be retried individually | [ARCH] (MVP §7 L522; CPD §3 L111) |
| 4 | `phase == ResponseStarted` | `Surface` → `AbortConnection`, after same-version chunk recovery is exhausted (SEAM-05/SEAM-08) | [ARCH] (MVP §12 L971) |
| 5 | `phase ∈ {ExecutionStarted, PermitDelivered}` and the operation is a write | `Surface` (`client_restart` before a permit, `reconcile` after) | [ARCH] (MVP §12 L952-L954, L971) |
| 6 | Kind ∈ {`quorum_unavailable`, `key_unavailable`, `authority_unavailable`, `fenced`} | Target restriction, then continue with rules 7-10: `Reselect` may only choose another instance of the **same** authority (another CP-019 broker instance, another admitted member of the same KMS group) and `RefreshThenRetry` may only re-read that authority; the retry layer never substitutes a cache, routing fallback, host journal, other provider or weaker profile. With no same-authority target the decision is `Surface` | [ARCH] no fallback (MVP §12 L969; §6 L500; ADMIN §1.1 L34); [PROPOSED] same-authority reselection |
| 7 | `retry == Reselect`, `phase ≤ Dispatched`, `alternates_used < policy.max_alternates` | `Reselect` | [ARCH] (MVP §12 L896, L971) |
| 8 | `retry == Refresh`, `refreshes_used == 0` | `RefreshThenRetry` | [PROPOSED] |
| 9 | `retry == Backoff`; (`idempotence ≠ None`) or (`phase ≤ Dispatched` and `effect == None`); `attempts < policy.max_attempts`; `budget_available`; and `remaining > delay + policy.min_attempt_budget` | `RetryAfter(policy.delay(attempts, rng))` | [PROPOSED]; bounded (MVP §18 L1307) |
| 10 | Otherwise | `Surface` | [PROPOSED] |

```mermaid
flowchart TD
  A[error] --> B{effect?}
  B -- committed --> S[Surface]
  B -- unknown --> R[Reconcile by identity]
  B -- partial --> P["Surface partial, retry failed items only"]
  B -- none --> C{phase}
  C -- ResponseStarted --> X["same-version recovery or AbortConnection"]
  C -- write after payload or permit --> S
  C -- NotDispatched/Dispatched --> D{security/consistency kind?}
  D -- yes --> E{same-authority target exists?}
  E -- yes --> F
  E -- no --> S
  D -- no --> F{retry class}
  F -- reselect and alternates left --> RS[Reselect]
  F -- refresh and not yet refreshed --> RF[Refresh then retry once]
  F -- backoff and attempts, budget, deadline allow --> W[RetryAfter jitter]
  F -- other --> S
```

### 3.12 Backoff, retry budgets and `Retry-After`

```rust
// crates/nv-stx-errors/src/backoff.rs (sketch)
pub struct BackoffPolicy {
    pub initial: Duration,          // first delay ceiling
    pub multiplier: u32,            // integer multiplier (2)
    pub cap: Duration,              // maximum delay ceiling
    pub max_attempts: u32,          // including the first attempt
    pub max_alternates: u32,        // reselection bound
    pub min_attempt_budget: Duration,
    pub jitter: Jitter,             // Full unless the owning seam fixed another form (profile table)
}
pub enum Jitter {
    Full,                           // uniform in [0, c]
    Proportional { pct: u8 },       // uniform in [c * (1 - pct/100), c * (1 + pct/100)], clamped to cap
}
impl BackoffPolicy {
    /// c = min(cap, initial * multiplier^(attempts-1)); the delay is drawn from c per `jitter`. The RNG is
    /// supplied by the caller (L0 crate has no RNG); tests pass a deterministic source.
    pub fn delay(&self, attempts: u32, rng: &mut impl rand_core::RngCore) -> Duration;
}
pub struct RetryBudget { /* token bucket: deposit `ratio` per first attempt, spend 1 per retry */ }
impl RetryBudget { pub fn new(ratio_milli: u32, burst: u32) -> Self; pub fn on_first_attempt(&self); pub fn try_acquire(&self) -> bool; }
```

As implemented (#1642, WP-D2-04 task 2) [PROPOSED]: `crates/nv-stx-errors/src/backoff.rs` has `BackoffPolicy {initial,
multiplier, cap, max_attempts, jitter}`; `max_alternates` and `min_attempt_budget` are not there yet. `delay(attempts,
draw: u64)` takes one uniform draw from the caller instead of a `rand_core` RNG (the L0 leaf has no dependency). The
`EXT_JOB` const is the `ext.job` row below; its consumer is nv-stx-storage's `exec::jobs::Jobs::finish`.

Profiles (`schemas/errors/backoff-profiles.v1.toml`; values configurable through SEAM-19 within the bounds). Where
a neighbour seam owns the retrying component, the row mirrors that seam's values and cites it; changing a value
changes both documents in one commit. Jitter is `Full` unless the Notes say otherwise:

| Profile | Initial | Cap | Max attempts | Alternates | Notes | Tag |
|---|---|---|---|---|---|---|
| `md.txn_conflict` | 5 ms | 50 ms | 4 (3 retries) | 0 | CP-019 broker, idempotent builders only; within the transaction deadline | [PROPOSED] (SEAM-03 §3.8) |
| `io.publish_conflict` | 1 ms | 8 ms | 4 (3 retries) | 0 | Kernel publication loop; G1..G13 re-evaluated each attempt; then `IO_PUBLISH_CONFLICT` | count [PROPOSED] (SEAM-05 §3.14, OD-IO-14); delays [PROPOSED] (SEAM-05 states no delay) |
| `adm.reservation_conflict` | 1 ms | 8 ms | 4 (3 retries) | 0 | Then `ADM_OVERLOADED` | [PROPOSED] (SEAM-21 §6.2) |
| `lb.worker_select` | 0 | 0 | 1 | 1 | Then bounded local admission or retryable overload | [ARCH] (MVP §12 L896) |
| `read.alternate_source` | 0 | 0 | 1 | 2 | Same pinned version only | [ARCH] bounded alternate (MVP §12 L969); count [PROPOSED] |
| `kms.call` | 250 ms | 15 s | until the lease's `local_deadline` | 1 (another admitted KMS member) | Lease renewal and other KMS calls; never extends the lease; staggered renewals | [ARCH] (MVP §10 L740; §3 L278); values [PROPOSED] (SEAM-15 §3.11.3 renewal retry, OD-KEY-03) |
| `kms.reconnect` | 100 ms | 30 s | unbounded while a lease or request needs the authority | any admitted KMS member | New handshakes ≤ 2/s per process per authority | [ARCH] bounded reconnect rates (MVP §10 L740); values [PROPOSED] (SEAM-15 §3.24) |
| `con.channel_reconnect` | 1 s | 300 s | unbounded while enrolled | 0 | Counted in the enrolled footprint; the bound is the rate (300 s cap), not a give-up count, so an enrolled card is never stranded; reset after 60 s connected; a larger `GOAWAY.retry_after_ms` wins | [ARCH] explicit intervals/backoff, bounded reconnect/backoff (MVP §3 L189; ADMIN §1.3 L65, L74); values and that reading [PROPOSED] (SEAM-23 §3.14.4) |
| `con.enrollment` | 1 s | 30 s | 5 per authorization | 0 | Same request identity on every attempt | [ARCH] bounded retries (MVP §15 L1023); values [PROPOSED] |
| `con.job_step` | 1 s | 60 s (configurable 10-600 s) | until `job.step_deadline_s` (30 min) | 0 | Console rollout step retries of `backoff` errors | [PROPOSED] (SEAM-23 §3.26, §6.2) |
| `tel.reconnect` | 500 ms | 30 s | unbounded | any healthy endpoint | Reliable-stream (SSE) subscribers; avoids handshake storms | [ARCH] (MVP §16 L1173, L1175); values [PROPOSED] (SEAM-18 §3.21) |
| `tel.export_reconnect` | 1 s | 5 min | unbounded | — | Export sinks; spool bounded, audit never dropped | [ARCH] bounded (CPD §3 L129); values [PROPOSED] (SEAM-18 §3.29) |
| `id.evidence_refresh` | start at 50 % of validity ± 10 % stagger | 60 s | until expiry | other verifier member | Expiry enforced at deadline | [ARCH] stagger (MVP §3 L278); values [PROPOSED] |
| `ext.job` (`retry-then-dead-letter`) | 1 s | 5 min | 5, then dead-letter | — | Declared per binding; bounded; `Jitter::Proportional { pct: 20 }` (±20 %) | [ARCH] retries/backoff, dead-letter (MKT §10 L503; MKT §9 L372); values [PROPOSED] (SEAM-16 §3.30) |
| `ext.outbox_consumer` | 1 s | 5 min | unbounded within retained history | — | Gap → explicit reset (`MD_FEED_GAP`) | [ARCH] (FPC §4.1 L64); values [PROPOSED] |
| `bil.export` | 1 s | 5 min | unbounded | — | Never a synchronous S3/key dependency | [ARCH] (MVP §15 L1067); values [PROPOSED] (SEAM-25 §6) |
| `bil.background` | 1 s | 5 min | unbounded | — | CP-023 intake, interval close and rating jobs | [PROPOSED] (SEAM-25 §6) |
| `cli.mutation` | 200 ms | 5 s | 3 | 0 | Same idempotency key | [PROPOSED] |
| `cli.read` | 200 ms | 5 s | 3 | any endpoint | | [PROPOSED] |

Retry budget [PROPOSED] (OD-ERR-09): one `RetryBudget` per (service instance, downstream class); each first
attempt deposits 0.1 token, each retry spends 1 token, burst 10. When empty, `decide()` returns `Surface` and
the original error carries detail `retry_budget_exhausted = true`; metric
`nvstx_err_retry_budget_exhausted_total` increments. This caps retries at about 10 % of traffic plus a burst, so a
partial outage cannot multiply load (MVP §18 L1237: admission control instead of collapse).

`Retry-After` [PROPOSED]:

| Surface | When sent | Value |
|---|---|---|
| S3 `503 SlowDown` | Always | ADM's value (SEAM-21 §3.11, §6.1: `ceil(deficit / rate)` clamped to 1..30 s with ±20 % jitter, never encoding another scope's state); 1 s only when no ADM hint exists (OD-ERR-10) |
| S3 `409 OperationAborted` (lock conflict) | Always (OD-S3-03) | 1 s default; never derived from another session's private lease data beyond "held" |
| S3 `503 ServiceUnavailable` | When the hint is known (not ready, maintenance) | Hint |
| S3 `503 ServiceUnavailable` from nv-stx-lb while a storage session is down (q81) | The code's rule is `WhenHintKnown`, the error carries no hint, no effect and no reconcile reference, and at least one of the lb's storage session places (exec or META) is marked lost | 1 s: the lb's first re-establish interval (`SESSION_RETRY`). It never encodes storage state beyond "a session is down". Cleared per place; held until the last lost place is re-established [PROPOSED] (#1666) |
| Management `429`/`503` | Always for `overloaded`; when known otherwise | ADM's value for `ADM_*` codes (as for `SlowDown`, 1..30 s with jitter); otherwise the hint; 1 s only when no hint exists |

Header value: integer seconds, `ceil(ms / 1000)`, minimum 1, maximum 3,600.

### 3.13 Deadlines and budgets

```rust
// crates/nv-stx-errors/src/deadline.rs (sketch)
/// Process-local, monotonic. Never serialised as a wall-clock instant.
#[derive(Clone, Copy)]
pub struct Deadline { at: std::time::Instant }
/// Remaining milliseconds at send time; 0 is invalid on every wire (SEAM-08 §3.4 `budget_ms`).
#[derive(Clone, Copy)]
pub struct RemainingBudget(core::num::NonZeroU32);
pub struct HopReserve { pub fraction_milli: u16, pub min: Duration, pub max: Duration }
pub struct ProgressDeadline { pub idle: Duration, pub head: Duration }   // streams: no total-duration limit
impl Deadline {
    pub fn after(now: Instant, budget: Duration) -> Self;
    pub fn remaining(self, now: Instant) -> Option<Duration>;            // None = expired
    pub fn earliest(self, other: Deadline) -> Deadline;
    /// Budget to forward to the next hop after keeping this hop's reserve; Err(ERR_DEADLINE_TOO_SHORT)
    /// if the forwardable budget is below `MIN_FORWARD`.
    pub fn forward(self, now: Instant, reserve: &HopReserve) -> Result<RemainingBudget, NvStxError>;
    pub fn from_wire(b: RemainingBudget, received_at: Instant) -> Self;
}
pub const MIN_FORWARD: Duration = Duration::from_millis(10);
pub const MAX_WIRE_BUDGET: Duration = Duration::from_secs(900);
```

| Rule | Tag |
|---|---|
| Deadlines cross process and node boundaries only as a relative remaining budget, converted to the receiver's monotonic clock on arrival; no request deadline compares wall-clock times between nodes | [PROPOSED] (agrees with SEAM-08 §3.18; motivated by the fsp01 card clock, which is more than a year behind after reboot, brief §6, and by loss of qualified time never relaxing safety, NVI §2 NVI-08 L67) |
| `RequestContext.deadline` carries `RemainingBudget` in its canonical encoding (u32 ms) | [PROPOSED] (SEAM-02 §3.13 field table) |
| Each hop keeps a reserve `clamp(5 % of remaining, 2 ms, 250 ms)` for its own cleanup and error reporting and forwards the rest | [PROPOSED] |
| A hop never dispatches with less than `MIN_FORWARD`; it returns `ERR_DEADLINE_TOO_SHORT` with `effect = none` | [PROPOSED] |
| A child deadline is never later than its parent's; providers, hooks and KMS calls take `earliest(parent, own limit)` | [PROPOSED] |
| Deadline expiry is a cancellation request, not completion: outstanding DMA is completed or fenced before buffers are reused | [ARCH] (MVP §12 L936; MVP §20 L1524; MKT §5 L188) |
| A timeout never extends a lease, admission or credential; a timed-out probe never deletes data or rewrites database membership | [ARCH] (MVP §3 L278) |
| Slow clients are governed by idle/progress deadlines while bounded streaming of the full advertised object size is still allowed | [ARCH] (MVP §7 L504) |
| A stream that keeps progressing within its advertised size has no separate total-duration limit; the idle deadline is the bound | [PROPOSED] (SEAM-08 §3.18) |
| Metadata lookups/retries and time to first byte for huge manifests are bounded | [ARCH] (MVP §18 L1307) |
| Cooperative cancellation of a plugin worker has a deadline after which the supervisor may terminate it; process death is not DMA completion | [ARCH] (MKT §5 L188) |
| Hook descriptors declare their deadlines | [ARCH] (MVP §20 L1507); defaults in SEAM-16 |

Default budgets [PROPOSED] (configured in SEAM-19; S3 pre-authentication budgets are SEAM-07's):

| Context | Default | Bounds |
|---|---|---|
| S3 metadata-class request (HEAD, LIST page, DELETE, tagging, lock and retention calls), from complete headers | 10 s | 1-60 s |
| S3 GET/range GET time to first byte | 10 s | 1-60 s |
| S3 body streams (PUT, UploadPart, GET body) | idle 60 s (SEAM-08 exec stream idle), no total limit while progressing | idle 5-600 s |
| S3 CompleteMultipartUpload | 60 s | 5-600 s |
| LB→storage control calls | 2 s (SEAM-08 §3.18) | 0.1-30 s |
| CP-019 short transaction | ≤ 30 s (SEAM-03 §3.8) | — |
| KMS lease operation / unwrap call | 2 s / 500 ms (SEAM-15 §3.24) | 0.1-10 s |
| Management synchronous request | 30 s; longer work returns `202` | 1-120 s |
| Console channel request | 60 s per request; operations continue asynchronously | 5-600 s |
| Cooperative cancel before worker termination | 2 s (SEAM-16 §3.30 cancellation grace) | ≤ 10 s |
| Reconcile deadline | 30 s (SEAM-05 §3.25) | 5-300 s |
| Drain interval | 30 s (SEAM-08 §3.18) | finite always [ARCH] (MVP §12 L860) |

### 3.14 Cancellation

```rust
// crates/nv-stx-errors/src/cancel.rs (sketch)
#[repr(u8)]
pub enum CancelReason {
    ClientGone = 1, DeadlineExceeded = 2, Drain = 3, Revoked = 4, OperatorCancel = 5,
    ModeEpochChanged = 6,   // development mode change invalidates stale work (DIST §2.1 L55)
    Superseded = 7,         // newer generation/binding/configuration
    PayloadInvalid = 8,
}
```

| Rule | Tag |
|---|---|
| Cancellation stops future work and handles current transfers/drains through their real completion contracts; it never claims to undo an irreversible side effect | [ARCH] (DIST §5 L138) |
| Cancellation, process restart and stale-generation messages cannot permit early buffer reuse; a cancelled task keeps its registered buffers until DMA completes or is fenced | [ARCH] (MVP §12 L936; MVP §20 L1524) |
| A cancel after publication committed has no effect; the outcome stays committed (`Effect::Committed`) | [ARCH] (ADMIN §3 L101; SEAM-08 §3.17) |
| Long-running operations are cancellable only where supported; otherwise `ERR_OPERATION_NOT_CANCELLABLE` | [ARCH] (ADMIN §3 L101) |
| A failed ingress cannot be assumed to have cancelled a remote DMA | [ARCH] (MVP §12 L971) |
| Disabling a binding stops new dispatch and drains or cancels existing work explicitly | [ARCH] (MVP §20 L1511) |
| Cancellation fences new dispatch for event delivery | [ARCH] (CPD §3 L99) |

### 3.15 Idempotency identities across the system

[ARCH] Every replayable request has an identity that lets a retry recover the original result rather than
repeat the effect (ADMIN §3 L100; MVP §12 L971; MKT §10 L499; MVP §14 L1005). The table fixes which identity
each surface uses [identities ARCH as cited; ownership and stores PROPOSED unless cited].

| Surface | Identity | Minted by | Bound to | Dedup store | On replay | On conflicting reuse | Source |
|---|---|---|---|---|---|---|---|
| Management create/action/job | `Idempotency-Key` + binding digest | Caller (nv-stxctl auto-generates) | Actor scope, target, operation, body | Host journal (node scope) or CP-019 `AdminIdempotency`/`Idempotency` (`0x0B`) | Same result | `idempotency_conflict` | ADMIN §3 L100; MKT §9 L302 |
| Management update | `If-Match` ETag / expected revision | Server | Resource generation | Resource record | Second apply fails `revision_conflict` unless the key replay matches | `revision_conflict` | ADMIN §3 L100 |
| Configuration PATCH | `If-Match` + schema digest/version + idempotency key | Caller | As above plus pinned schema | As above | Same convergence status/operation | `revision_conflict` / `idempotency_conflict` | PCFG §3 L74 |
| S3 relayed mutation (internal) | `CommitId` (+ `PermitNonce` (field `permit_id`, SEAM-08 §3.5), execution generation) | nv-stx-storage kernel at W1 (SEAM-05 §3.5), returned to nv-stx-lb in SEAM-08 `Accepted` | Namespace, upload/part, execution generation, length, digest | Version record / exclusion key (SEAM-05) | `reconcile(commit_id)` | — | MVP §12 L954; MVP §9 L597 |
| S3 multipart | `UploadId`, part number, part generation, attempt | Storage kernel | Namespace, bucket, key | Upload records | Part: independently retryable; Complete: reconciles via the upload record | Per SEAM-07 | MVP §9 L599; MVP §12 L854 |
| S3 DeleteObjects | Per key | — | Bucket | — | Idempotent per key (absent key reports `Deleted`) | — | MVP §7 L522; SEAM-07 §3.14 |
| LB→storage dispatch | `RequestId` + `RouteAttemptId` + execution generation + delegation depth | nv-stx-lb | One S3 request | Worker dedupe table (SEAM-08 §3.19) | A duplicate (`RequestId`, `RouteAttemptId`) at the same worker attaches to the existing execution (SEAM-08 §3.9); a stale execution generation is rejected | — | MVP §12 L971 |
| Durable job | (namespace, binding generation, source immutable version, processing revision, intended output action) | Extension host | That tuple | CP-019 job `0x82` | Recorded result; no republish | — | MKT §10 L499; MVP §6 L485 |
| Derived output | `host.begin_output(destination_grant, idempotency_key, schema)` | Plugin via SDK | Grant + key | Extension host | Same output handle | Rejected | MKT §9 L403 |
| External SDK worker | claim/heartbeat/checkpoint/complete idempotency + lease generation | SDK | Job lease | Job record | Same result | Fenced | MKT §9 L414 |
| Outbox event | Stable scoped event ID (namespace, partition, sequence) | CP-019 | Namespace | Consumer watermark | Applied once | — | MVP §14 L1005; FPC §4.1 L60 |
| Reliable telemetry and administrative event subscription | Opaque scope-bound event ID + baseline epoch | Publisher | Subscription scope (revalidated on every connection; a cursor is never authorization) | Subscriber | At-least-once ordered replay within one epoch; subscriber deduplicates IDs before applying versioned updates | Expired, mismatched or unavailable cursor → explicit reset/gap and new snapshot/epoch (`TEL_CURSOR_RESET`) | MVP §16 L1175; ADMIN §3 L104 |
| Metering evidence | Durable IDs (source epoch, sequence) | Producer | Meter | Usage ledger (SEAM-25) | Deduplicated; gaps recorded | — | ADMIN §7 L233; MVP §15 L1067 |
| Console channel request | `operation_key` (§3.16 key format; it becomes the node route's `Idempotency-Key`) + artifact digest, bound to target, authorization generation, expected revision | nv-stx-console | Card + node identity | Card host-journal idempotency record + console rollout record | Same result via the card's idempotency record; resume by digest and operation key | Stale binding rejected | DIST §4 L115, L123; SEAM-23 §3.11.1 field 9 |
| Enrollment exchange | Request identity of the single-use authorization | nv-stx-agent | Card key, intended console | Console registry | Reconciled; no duplicate registration; claim not reset | `CON_AUTHORIZATION_CONSUMED` | DIST §3 L87; MVP §15 L1023 |
| PDK `/dev/v1` operations | Stable operation IDs; same revision/idempotency rules | PDK | Mode epoch, node, console | Host journal | Durable status after reconnect | As management | PDE §4 L91 |
| Core update | Update operation ID + loaded digest | nv-stx-console | Node | Host journal | Reconciled after reconnect | — | DIST §2.2 L71 |
| Package/artifact chunked upload | Upload/transfer ID + chunk offset + chunk digest | Uploader (nv-stxctl, nv-stx-console, PDK) | Package release | Host journal staging | Identical chunk retry idempotent; verified resume state survives restart | Conflicting chunk rejected | ADMIN §5.2 L202 |
| Writer-lock release | Lock token + committed version | Lock owner | Object key | LK records (SEAM-06) | Release after a crash is idempotently recoverable; release only after the committed version is durable and visible | — | MVP §7 L570 |
| KMS lease/unwrap | Request ID + lease generation | `nv-stx-kms-client` | Instance identity, purpose, namespace | KMS state (SEAM-22) | Unwrap natural; lease issue returns the live lease for the same request ID [PROPOSED] | — | MVP §10 L645 |
| Vendor/platform task | Vendor task/operation ID | Owning controller | Resource | Controller | Reconcile with owner; never repeat | — | ADMIN §9.7 L366 |
| Resource reservation (future) | Reservation ID, generation, idempotency identity | Reservation API | Namespace | Namespace authority | No duplicate allocation after timeout/restart | Fenced | FUTURE-AI-DATA-CENTER-PLAN §6 L87-L91 |

### 3.16 Management idempotency keys

**Wire** [PROPOSED] (route rules are SEAM-17's): request header `Idempotency-Key`; value 16-128 bytes of
`[A-Za-z0-9._~-]`; required on every create, action and job request [ARCH] (ADMIN §3 L100), else
`ERR_IDEMPOTENCY_KEY_REQUIRED`. nv-stxctl generates `ik_` + 26-character Crockford base32 of 16 random bytes.
Replayed responses carry `Idempotent-Replayed: true`.

**Binding digest** [PROPOSED]. The architecture binds a record to actor scope, target, operation and request
body [ARCH] (ADMIN §3 L100). `nv-stx-errors` defines the input encoding; the SHA-256 itself is computed by
`nv-stx-mgmt-api` with the workspace's approved crypto provider (SEAM-01 §3.14).

```text
binding_digest = SHA-256( "nv-stx/idem/v1" 0x00 || DM-CBE/1 tuple )
tuple, in this order (DM-CBE/1 encodings, SEAM-02 §3.16):
  u8      authority_scope        1 = node, 2 = cluster
  Id128   authority_id           node_id or cluster_id
  u8+Id128 actor_scope           ScopeKind (0 system, 1 tenant) + tenant ID or zero
  Id128   actor                  PrincipalId (service accounts included)
  Str     operation_id           OpenAPI operationId, e.g. "createBucket"
  Str     target                 route template + resolved immutable IDs, e.g. "/v1/namespaces/{ns}/buckets" + ns_id
  Opt<Bytes> if_match            exact If-Match value when present
  Opt<[u8;32]> schema_digest     pinned configuration schema digest (PCFG §3 L74)
  [u8;32] body_digest            SHA-256 of RFC 8785 (JCS) canonical JSON body; SHA-256 of raw bytes for non-JSON bodies
```

[PROPOSED] (#1540, on main through #1542; XO ruling option (a), 9 November 2026) **The tuple's encodings as built**
(`nv_stx_errors::idempotency`; the hash and `body_digest` are `nv_stx_mgmt_api`'s): `u8` is one byte; `Str` is a u16
big-endian length then the UTF-8 bytes; `Bytes` is a u16 big-endian length then the bytes; `Opt` is the tag 0x00, or
0x01 then the value. These are DM-CBE's 2-byte length forms (SEAM-02: `ObjectKey`, `Issuer`, `Subject`). A `Str` or
`Bytes` over 65,535 bytes is refused, never truncated. CT-ERR-14's vectors are
`crates/nv-stx-mgmt-api/tests/vectors/binding-digest-v1.json`.

(0.26) [PROPOSED] **Secret inputs are never digested.** On a route its owning seam names secret-bearing, the members
it names as secret inputs are removed from the JSON body before JCS canonicalization, and `body_digest` covers the
rest (SEAM-17 §3.10.5: the claim's `password`). A SHA-256 of a body holding a password is a fast, unsalted hash
that an offline guesser can test, and it would sit at rest beside the record's other, guessable fields.

A changed body still conflicts and is never executed [ARCH] (ADMIN §3 L100; INV-ERR-24). So the owning seam names,
for each secret input it leaves out, verification material its own records already hold (SEAM-17 §3.10.5: the
account's SEAM-14 `LocalAccountVerifier`, `0x8060`). On a replay whose `binding_digest` matches, the host checks
each supplied secret input against that material, under the owner's hash permit (SEAM-14 §3.4), before it answers
anything. A mismatch is `409` `ERR_IDEMPOTENCY_KEY_REUSED`, exactly as a changed `body_digest` would be: nothing
runs, and the recorded status and `resource_id` are not shown. The check uses the material current at replay, so a
secret changed since the first request also gives `409`, never a second execution. A route may leave a secret input
out only if its owner names such a check; a secret input with nothing to check against stays in `body_digest`, or
the route is not secret-bearing. Because a wrong secret recovers nothing, holding the `Idempotency-Key` alone never
discloses a result, including on a pre-auth route (CT-ERR-11).

**Record** (logical fields; byte encoding is SEAM-03's `0x0B` family for cluster scope and the host journal
format of SEAM-19 for node scope) [PROPOSED]:

| Field | Type | Rule |
|---|---|---|
| `key` | bytes ≤ 128 | Part of the record key with `actor_id` and scope |
| `binding_digest` | `[u8; 32]` | Compared on every replay |
| `state` | `Accepted` \| `Completed` | Only committed outcomes are recorded (below) |
| `operation_id` | `Option<OperationId>` | For `202` operations |
| `result` | `{ http_status: u16, resource_id: Option<Id128>, body: inline ≤ 16 KiB (CP-019) or ≤ 1 KiB (node journal), else digest + resource link }` | Replayed verbatim after a scope check. (0.26; nv-stx ruling P12, 4 November 2026) The exception is a route its owning seam names secret-bearing, whose response returns a secret once (SEAM-17 §3.10.5: the local claim routes). Its record holds `http_status` and `resource_id` only, with no body. A replay passes the same scope check first, so a different principal never sees the status or `resource_id`, and then answers that status and resource with the owner's warning that the secret is not replayed. Its `binding_digest` leaves out the secret inputs, and the replay checks each against the owner's stored verifier before answering, `409` on a mismatch (above). A secret is never stored to make a replay possible, the rule SEAM-14 already applies to a replayed credential create (`secret: null`, SEAM-14 INV-AUZ-42, OD-AUZ-24) [ARCH] secrets returned once (ADMIN §3 L97) |
| `created_at` | authority timestamp | Cluster: metadata-authority time (qualify in M0 whether PD TSO physical time is used); node: host wall clock with its qualification state |
| `expires_at` | authority timestamp | `created_at + retention` (default 24 h, OD-ERR-06) |
| `audit_ref` | audit event ID | The audit record written in the same atomic step |

Protocol rules:

| Rule | Tag |
|---|---|
| The operation outcome and its audit/outbox transition are persisted before durable acceptance is acknowledged | [ARCH] (ADMIN §3 L100); configuration commits persist desired generation and audit/event record atomically (PCFG §3 L74) |
| The idempotency record is written in the same atomic persistence step as the mutation, outcome and audit/outbox transition | [PROPOSED] |
| A mutation that cannot commit effect, outcome, audit and idempotency record in one atomic persistence step runs as an asynchronous operation (`202`), whose acceptance is that atomic step | [PROPOSED] |
| Requests rejected before execution (validation, authorization, unavailable dependency with `effect = none`) record nothing; a retry with the same key executes afresh | [PROPOSED] |
| Same key + same digest + record present → replay the recorded result after re-checking that the actor may still read it; no second effect, no second audit mutation (a replay audit event is allowed) | [ARCH] same result (ADMIN §3 L100); [PROPOSED] re-check |
| Same key + different digest → `409 idempotency_conflict` (`ERR_IDEMPOTENCY_KEY_REUSED`); the other request is never executed | [ARCH] (ADMIN §3 L100; MKT §9 L302) |
| Concurrent first requests with the same key → exactly one atomic write wins; the loser observes the conflict, re-reads and replays the winner's result | [PROPOSED] |
| Keys are scoped per actor: the same key from two actors is two independent requests | [ARCH] records bound to actor scope (ADMIN §3 L100); [PROPOSED] per-actor independence |
| Idempotency store unreadable or unwritable → `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`; the mutation is not executed | [PROPOSED] (follows ADMIN §1.1 L36) |
| Retention expiry never runs while the node's time is unqualified; expiry waits (bounded by capacity) rather than risk dropping a live key; when the node journal's idempotency capacity is full of unexpired keys, new mutations fail `resource_exhausted` | [PROPOSED] (follows NVI §2 NVI-08 L67; MVP §3 L206) |
| (#1874, INV-MGT-07; SEAM-20 owner and XO rulings, 10 November 2026; as built in `services/nv-stx-agent/src/mgmt/idempotency.rs`) On a node, `0x0042` retention R is measured on the boot clock, without wall-clock qualification, so the row above applies to wall-clock retention only. R is OD-ERR-06's 24 h default (`DEFAULT_RETENTION_MS`; no configuration key sets it on the node today). Each record stores the boot it was written in (`boot_id` from `/proc/sys/kernel/random/boot_id`) and `CLOCK_BOOTTIME` in nanoseconds at its terminal outcome (`/proc/uptime`). It has expired when it is of the current boot and `boottime_now − boottime_rec ≥ R`, or of another boot and `boottime_now ≥ R`: both are lower bounds on the time elapsed. It fails to keep, never to drop: no readable boot clock, an unstamped (legacy) record, or a journal whose `node_id` is not this node's is never expired. One `expired()` serves the lookup and the capacity count (1,024 unexpired records or 1 MiB, then `MGT_LOCAL_PERSIST_FAILED`). The journal has no per-row delete: replay skips expired records at read time, and `0x0042` is not fold-eligible (SEAM-19 §3.20), so its journal bytes are not bounded yet; the compaction rule is owed with S4c-2d | [PROPOSED] |
| An unavailable cluster request never falls back to a node-journal idempotency record | [ARCH] (PCFG §3 L56; ADMIN §1.1 L34) |

```mermaid
stateDiagram-v2
  [*] --> Absent
  Absent --> Completed: sync mutation committed atomically with record + audit
  Absent --> Accepted: async operation accepted atomically (202 + operation_id)
  Absent --> Absent: rejected before execution (nothing recorded)
  Accepted --> Completed: operation reaches terminal state (result = terminal status link)
  Completed --> Absent: retention expired (only while time is qualified)
  Accepted --> Accepted: replay returns 202 + same operation_id
  Completed --> Completed: replay returns recorded result
```

```mermaid
sequenceDiagram
  participant C as nv-stxctl
  participant H as nv-stx-agent management host
  participant S as Store (host journal or CP-019)
  C->>H: POST .../buckets  Idempotency-Key: ik_X  body B
  H->>H: authenticate, authorize, validate; digest D = H(scope, actor, op, target, B)
  H->>S: atomic { create bucket; audit; record(ik_X, D, Completed, result) }
  S-->>H: committed
  H--xC: response lost (connection reset)
  C->>H: retry POST same key ik_X, same body B
  H->>S: read record(actor, ik_X)
  S-->>H: Completed, digest D
  H-->>C: 201 recorded result, Idempotent-Replayed: true
  C->>H: POST same key ik_X, body B' (different)
  H-->>C: 409 idempotency_conflict (ERR_IDEMPOTENCY_KEY_REUSED)
```

### 3.17 Ambiguous outcomes and reconciliation

```rust
// crates/nv-stx-errors/src/reconcile.rs (sketch; IDs as raw u128 to keep L0 dependency-free)
pub enum ReconcileRef {
    Commit { commit_id: u128 },                                     // SEAM-05/SEAM-08, SEAM-03 MD_AMBIGUOUS_COMMIT (operator audience)
    Upload { upload_id: u128, part: Option<u32> },                  // own scope
    Operation { operation_id: u128 },                               // SEAM-17/SEAM-23 (own scope)
    Idempotency { key_fingerprint: [u8; 8] },                       // replay with the same key
    Job { job_id: u128, attempt: u32 },                             // SEAM-16
    ChannelOperation { key_fingerprint: [u8; 8], artifact_digest: Option<[u8; 32]> }, // SEAM-23 `operation_key` (§3.15)
    // `Publication { publication_id }` withdrawn before first use: SEAM-03 defines no publication ID;
    // MD_AMBIGUOUS_COMMIT carries the CommitId (SEAM-02 ID kind 0x0006) and reconciles as `Commit`.
    KeyLease { lease_id: u128 },                                    // SEAM-15
    VendorTask { owner: u16, task: [u8; 16] },                      // SEAM-26
    Checkpoint { checkpoint_id: u128 },                             // SEAM-24
}
pub enum Reconciled<T> {
    Committed(T),          // the original effect happened; return its result
    NotCommitted,          // proven absent and fenced: it can never commit later; safe to retry as new
    StillUnknown,          // deadline reached; surface outcome_unknown again (never success)
}
```

| Rule | Tag |
|---|---|
| On an ambiguous timeout, recover using the upload/commit ID and version state; an HTTP retry is not assumed to mean failure | [ARCH] (MVP §9 L597) |
| Crash states are explicit (reserved, data durable, manifest staged, committed, abandoned); recovery reconciles durable receipts and metadata and never exposes a partial object | [ARCH] (MVP §9 L601) |
| If a permit was delivered but the outcome is uncertain, reconcile the same commit ID rather than replay | [ARCH] (MVP §12 L954) |
| Retrying writes after an ambiguous outcome reconciles upload/commit identity and locks before replay | [ARCH] (MVP §12 L971) |
| `NotCommitted` is only returned after the identity is fenced so it cannot commit later (SEAM-05 abandonment CAS; SEAM-08 `fence_if_unpublished`) | [PROPOSED] (SEAM-05 §3.25; SEAM-08 §3.19) |
| A restart does not establish whether a timed-out write or deployment committed; ambiguous operations are not duplicated until reconciled | [ARCH] (PDE §5 L115; DIST §2.1 L59) |
| After reconnect: revalidate node identity, console binding, mode epoch and session authority; inspect the durable operation journal and effective generations before retrying | [ARCH] (ADMIN §9.5 L342; PCFG §7 L199; COV §3 L81) |
| Once a vendor operation starts, timeout or connection loss means an uncertain outcome to reconcile with its owner, never permission to repeat a flash/reset or take over another controller | [ARCH] (ADMIN §9.7 L366; NVI §2 NVI-16 L119) |
| Non-idempotent external sinks need reconciliation and an explicit `indeterminate` outcome; local publication is not atomic with remote systems | [ARCH] (MKT §10 L499; FPC §4.1 L64) |
| Backup destination receipts are accepted only after the declared durability boundary; reconnect preserves record identity | [ARCH] (CPD §3 L123) |
| `effect = Unknown` without a `ReconcileRef` is a build-time error in debug and a logged `internal` defect in release | [PROPOSED] |

```mermaid
sequenceDiagram
  participant Cl as S3 client
  participant LB as nv-stx-lb (kernel)
  participant W as nv-stx-storage executor
  participant MD as CP-019 (TiKV/PD)
  Cl->>LB: PUT (body)
  LB->>W: Dispatch
  W-->>LB: Accepted(commit_id C, minted at W1)
  LB->>W: Exec windows ... permit(commit_id C)
  W->>MD: publication txn (C)
  MD--xW: timeout (commit outcome unknown)
  W--xLB: session lost
  LB->>W: Reconcile(C, fence_if_unpublished) via any storage path
  alt version with C exists
    W-->>LB: Committed(version, etag)
    LB-->>Cl: 200 (only now)
  else not published
    W->>MD: abandonment CAS on exclusion key
    W-->>LB: NotCommitted (fenced)
    LB-->>Cl: 503 ServiceUnavailable (original deadline/transport kind, effect none); client retries as a new request
  else deadline
    W-->>LB: StillUnknown
    LB-->>Cl: 500 InternalError (outcome_unknown), never 200
  end
```

### 3.18 Partial-failure reporting

```rust
// crates/nv-stx-errors/src/partial.rs (sketch)
pub struct PartialOutcome {
    pub total: u64, pub succeeded: u64, pub failed: u64, pub indeterminate: u64, pub skipped: u64, pub cancelled: u64,
    pub items: Vec<ItemResult>,          // ≤ 64 inline, failures and indeterminates first
    pub items_cursor: Option<Vec<u8>>,   // opaque, scope-bound cursor to page the rest (SEAM-17)
}
pub struct ItemResult { pub item: ItemRef, pub status: ItemStatus, pub error: Option<ErrorStatus> }
pub enum ItemRef { Key(Vec<u8>), Id(u128), Index(u64) }   // own-scope only
#[repr(u8)] pub enum ItemStatus { Succeeded = 1, Failed = 2, Indeterminate = 3, Skipped = 4, Cancelled = 5 }
```

| Rule | Tag |
|---|---|
| DeleteObjects is not atomic; it reports per-key results with per-object retention and authorization checks | [ARCH] (MVP §7 L522) |
| One failed item never invents all-or-nothing success; bulk job results expose per-object retry/indeterminate outcomes | [ARCH] (CPD §3 L111; COV §4 L103) |
| An overall result is "succeeded" only when `failed + indeterminate == 0` | [PROPOSED] |
| Operation states are SEAM-17's (§3.7 there: terminal `succeeded`, `failed`, `cancelled`; `awaiting_reconciliation` while the outcome is unknown); jobs keep the SEAM-16 job states (MKT §10 L499). A partial terminal result is `failed`, and its terminal `error` problem document (§3.21) has `effect = partial` and a `partial` summary; an unresolved outcome stays `awaiting_reconciliation` (job: `indeterminate`) and is never reported as `succeeded`. Distinct partial or indeterminate terminal operation states would be a SEAM-17 open decision, not a value this seam adds | [PROPOSED] |
| Configuration rollouts report old effective and new desired generations; a failed or incomplete rollout is shown as such and a committed desired configuration is never silently reverted | [ARCH] (PCFG §4 L95; ADMIN §3 L103) |
| Distribution rollouts track desired, downloading, verified/staged, installing, waiting, active, failed and cancelled per card | [ARCH] (DIST §5 L138) |
| Package installation preserves recoverable state and records explicit failed/incomplete outcomes; a failed upload leaves an inspectable scoped outcome and a partial package is never executed; host configuration/status distinguish staged, waiting-for-dependencies, active, failed and removed | [ARCH] (CPD §6 L253; ADMIN §5.2 L202; ADMIN §1.1 L36) |
| Telemetry gaps and missing producers are visible, never filled with old counters | [ARCH] (MVP §16 L1163; NVI §4 L148) |
| Metering records gaps and marks provisional versus closed intervals | [ARCH] (ADMIN §7 L233) |
| Failed/partial transfer bytes are reported only when measurable; completed retried attempts count again | [ARCH] (MVP §16 L1131) |

### 3.19 Unsupported, not installed, unavailable: one decision table

| Situation | Kind | Code (example) | Management | S3 | Tag |
|---|---|---|---|---|---|
| Feature not in this release/stage; reserved route; planned capability | `unsupported_feature` | `ERR_FEATURE_PLANNED` | 501 | 501 `NotImplemented` | [ARCH] (MKT §9 L469; CPD §6 L244; COV §6 L155) |
| Feature implemented but unqualified, outside development mode | `unsupported_feature` | `ERR_FEATURE_UNQUALIFIED` | 501 | 501 | [ARCH] states (COV §3 L75); refusal [PROPOSED] (OD-ERR-17) |
| Unknown required profile/capability/field | `unsupported_feature` | `ERR_UNKNOWN_REQUIRED_CAPABILITY` | 400/501 | 501 or 400 per SEAM-07 | [ARCH] (MVP §4 L333; MVP §13 L991; MVP §7 L556) |
| Hardware capability absent on this card | `unsupported_feature` | `FFI_CAPABILITY_UNSUPPORTED` | 501 | reject; another worker if eligible | [ARCH] (MVP §3 L254; PDE §2 L45) |
| Known function, provider package not installed | `feature_not_installed` | `ERR_FEATURE_NOT_INSTALLED` | 501 `feature_not_installed` | 501 (or no S3 listener without CP-021) | [ARCH] (ADMIN §1.1 L42; PDE §2 L33; PCFG §1 L15) |
| Planned tool interface absent in this build (automation) | `feature_not_installed` | `ERR_NOT_AVAILABLE` | rendered `NOT_AVAILABLE` by PDK/MCP | — | [ARCH] (DIST §3 L94) |
| Installed and configured, provider failed | `provider_unavailable` | `ERR_PROVIDER_UNAVAILABLE` | 503 | 503 `ServiceUnavailable` | [ARCH] (ADMIN §1.1 L42) |
| Installed and configured, dependency missing/failed (data KMS service, IdP, billing export target, backup destination, HSM) | `dependency_unavailable` | `ERR_DEPENDENCY_UNAVAILABLE` | 503 | 503 | [ARCH] (ADMIN §1.1 L42; COV §3 L83) |
| Metadata quorum (TiKV/PD) lost | `quorum_unavailable` | `MD_QUORUM_UNAVAILABLE` | 503 (management `code` per OD-ERR-18) | 503 | [ARCH] "no quorum" distinct from provider unavailable, lost device and external dependency (COV §3 L91); mutations stop (MVP §6 L500) |
| Per-bucket selected plugin/transform/decoder missing, or a required configured provider missing | `plugin_missing` | `IO_PROVIDER_MISSING` | 503 | 503; readiness blocked for the affected function; no unknown module or `none` substituted | [ARCH] (MKT §1 L48; CPD §1 L55; MKT §9 L418) |
| Installed optional transform not selected | not an error (`none` selection) | — | — | — | [ARCH] distinct from failed selected providers (COV §3 L75; COV §4 L125) |
| Cluster authority unavailable for a cluster request | `authority_unavailable` | `ERR_CLUSTER_AUTHORITY_UNAVAILABLE` | 503 | 503 | [ARCH] (ADMIN §1.1 L34; PDE §2 L33) |
| Healthy empty host asked for object/data function | `feature_not_installed` or `not_ready` | `ERR_FEATURE_NOT_INSTALLED` / `DEP_NOT_READY` | 501/503; management readiness true, data readiness false | listener absent or 503 | [ARCH] (MKT §1 L27; CPD §1 L43; MKT §3 L129) |
| Missing hardware/storage/resources in the dev workflow | `unsupported_feature` | `ERR_FAILED_PREREQUISITE` | 501 with an actionable prerequisite detail (`feature_id`, missing resource) | — | [ARCH] (PDE §2 L25; PDE §4 L93; MKT §11 L513; CPD §5 L200) |
| Local storage failed and namespace authority/metadata lost on a single-node development installation | `authority_unavailable` | `MD_AUTHORITY_UNAVAILABLE` | 503 | 503 | [ARCH] remote workers only while authority is healthy (MVP §3 L236) |

No row returns success, an empty list, an empty inventory or a node-local substitute [ARCH] (ADMIN §1.1 L42;
COV §3 L83; PCFG §7 L212).

Feature states (COV §3 L75) map to errors as follows when a caller invokes a feature in that state [ARCH]
states, [PROPOSED] mapping:

| Feature state | Invocation result | Code | `/v1/capabilities` advertisement |
|---|---|---|---|
| `planned` | `unsupported_feature`, 501 | `ERR_FEATURE_PLANNED` | Listed as planned, never as operational (COV §6 L155) |
| `implemented-unqualified` | Development mode: executes with the unqualified status visible; otherwise per OD-ERR-17 (default `unsupported_feature`, 501) | `ERR_FEATURE_UNQUALIFIED` | Listed as unqualified; never as qualified (COV §3 L75; MVP §6 L395) |
| `qualified` | Executes | — | Operational |
| `disabled` | `unsupported_feature`, 501, `after_change` | `ERR_FEATURE_DISABLED` | Listed as disabled |
| `unavailable` (installed, dependency or authority missing) | `provider_unavailable` / `dependency_unavailable` / `authority_unavailable` / `quorum_unavailable` per cause, 503 | `ERR_PROVIDER_UNAVAILABLE`, `ERR_DEPENDENCY_UNAVAILABLE`, `ERR_CLUSTER_AUTHORITY_UNAVAILABLE`, `MD_QUORUM_UNAVAILABLE` | Listed as unavailable with the cause class |
| `failed` (selected provider failed) | `provider_unavailable`, 503; never treated as the installed-but-unselected `none` state (COV §3 L75; COV §4 L125) | `ERR_PROVIDER_UNAVAILABLE` / `IO_PROVIDER_FAILED` | Listed as failed |

### 3.20 Mapping to S3

The S3 codes and statuses are SEAM-07's catalogue (§3.23 there); this seam owns which code an nv-stx error
becomes [PROPOSED throughout unless cited; the client-behaviour check is in the SEAM-07 M0 client matrix].
Per-code overrides in a fragment (`s3 = "..."`) win over the kind default. `map::s3::to_s3(&err, resource)` takes
the resource the request names (`S3Resource`: `Object`, `Bucket`, `Upload`, `Version`, `ObjectLockConfiguration`,
`ObjectLockSetting`, `Service`) because `not_found` depends on it (for example `NoSuchKey` vs `NoSuchUpload`).
`nv-stx-errors` is L0 and cannot name `nv-stx-s3`'s operation type, so the protocol adapter maps its operation to the
resource (0.24). A `not_found` with `Service` (a request that names no S3 resource) is a defect and renders
`InternalError` 500, never a success; the renderer sends nothing beyond the request ID and logs the code at `error!`
(0.24). The architecture names no S3 error code or HTTP status: an [ARCH] tag in the Tag column covers the behaviour
(explicit, precise, fail closed, never success); every S3 code and status choice in this table is [PROPOSED]
and must exist in the SEAM-07 catalogue.

Registration [PROPOSED] (0.24). `schemas/errors/s3-mapping.v1.toml` is this table's machine form: one row per kind
(the default code, its status and the `Retry-After` rule: `never`, `always`, or `when_hint_known` for "optional" and
"when hint known"), and a `[not_found]` table with one row per `S3Resource`. It machine-reads the free-text cells as
follows: `cancelled` and `transport_failure` render `ServiceUnavailable` 503 when a response can still be sent,
`gate_indeterminate` renders `AccessDenied` 403, and `idempotency_conflict` renders `InternalError` 500 as a defensive
default. It holds no copy of the catalogue. The `errors-registry` generator reads SEAM-07 §3.23 from its document, as
it reads §3.21. It refuses a mapping row whose code is not a catalogue code or whose status differs from it. It does
not check a mapping row against the §3.23 kind column. This table is the kind defaults' one source, and two of its
rows are SEAM-20's defensive defaults that SEAM-07 does not list: `idempotency_conflict` → `InternalError` and
`not_found` + `Service` → `InternalError`. A parenthetical in a §3.23 kind cell is an aside, not a listed kind. The
`ServiceUnavailable` row's "(`overloaded` is `SlowDown`)" names the one kind that row excludes. The generator accepts
a fragment's `s3` only if all of these hold:
- it is a catalogue code with status 400-599;
- the §3.23 "SEAM-20 kind" column lists the code's kind;
- it differs from the kind default (an override is written only where it differs);
- the code is not a concealed code (§3.9; every name starting `ERR_CONCEALED_`, today `ERR_CONCEALED_NOT_FOUND` and
  `ERR_CONCEALED_DENIED`);
- the code's kind is not `not_found`. A `not_found` code maps by resource, so it renders exactly as
  `ERR_CONCEALED_NOT_FOUND` for every resource (INV-ERR-06).

`CodeEntry::s3_override` carries the override and its status (CT-ERR-01). `ct_err_04_s3_overrides` compares the
effective rendering of every code that SEAM-07 §3.23 or SEAM-14 §6 documents with that owner's column, and compares
`s3-mapping.v1.toml` with this table, each read from its document (CT-ERR-04).

| Kind | Default S3 code / HTTP | Common per-code overrides | Retry header | Tag |
|---|---|---|---|---|
| `invalid_argument` | `InvalidArgument` 400 | `MalformedXML`, `InvalidURI`, `InvalidBucketName`, `InvalidRequest`, `InvalidRange` 416, `InvalidPart`, `InvalidPartOrder`, `InvalidDigest`, `MissingContentLength` 411, `MethodNotAllowed` 405, `AuthorizationHeaderMalformed`, `InvalidLocationConstraint`, `InvalidStorageClass`, `MissingRequestBodyError` | — | [PROPOSED] |
| `validation_failed` | `InvalidArgument` 400 | `MalformedXML` | — | [PROPOSED] |
| `limit_exceeded` | `InvalidArgument` 400 | `EntityTooLarge`, `EntityTooSmall`, `KeyTooLongError`, `MetadataTooLarge`, `MaxMessageLengthExceeded`, `RequestHeaderSectionTooLarge` | — | [ARCH] precise error (MVP §8 L584) |
| `payload_invalid` | `InvalidRequest` 400 | `BadDigest`, `XAmzContentSHA256Mismatch`, `IncompleteBody`, `SignatureDoesNotMatch` 403 (chunk/trailer signature) | — | [ARCH] (MVP §12 L952-L954) |
| `protocol_violation` | `InvalidRequest` 400 | — | — | [PROPOSED] |
| `misdirected` | `MisdirectedRequest` 421 | — | — | [PROPOSED] (SEAM-07) |
| `unauthenticated` | `AccessDenied` 403 | `InvalidAccessKeyId`, `SignatureDoesNotMatch`, `RequestTimeTooSkewed` | — | [PROPOSED] |
| `permission_denied` | `AccessDenied` 403 | — (concealed rejections use the concealment table, §3.9) | — | [ARCH] no disclosure (MVP §18 L1298) |
| `not_found` | by resource: `NoSuchKey`, `NoSuchBucket`, `NoSuchUpload`, `NoSuchVersion`, `ObjectLockConfigurationNotFoundError`, `NoSuchObjectLockConfiguration` 404 | — | — | [ARCH] authoritative only (MVP §12 L882) |
| `already_exists` | `BucketAlreadyOwnedByYou` 409 | `BucketAlreadyExists` | — | [PROPOSED] |
| `revision_conflict` | `PreconditionFailed` 412 | `ConditionalRequestConflict` 409 (lost concurrent conditional write) | — | [PROPOSED] |
| `precondition_required` | `AccessDenied` 403 (lock `required` policy, SEAM-06) | — | — | [PROPOSED] (SEAM-06 §6.2) |
| `state_conflict` | `InvalidRequest` 400 | `BucketNotEmpty` 409, `InvalidBucketState` 409, `MethodNotAllowed` 405 | — | [PROPOSED] |
| `lock_conflict` | `OperationAborted` 409 | — | `Retry-After` | [ARCH] documented retryable conflict; an existing lock is never ignored because the client lacks extension support (MVP §7 L564); code (OD-S3-03) |
| `idempotency_conflict` | not used on S3 | — | — | — |
| `retention_protected` | `AccessDenied` 403 | per Cloudian/S3 reference matrix (OD-LK-02) | — | [PROPOSED] |
| `fenced` | `OperationAborted` 409 | `ServiceUnavailable` 503 when the fenced party is a server instance, not the client's lock | — | [PROPOSED] (SEAM-06) |
| `stale_generation` | `ServiceUnavailable` 503 (after the internal refresh failed) | — | optional | [PROPOSED] |
| `quota_exceeded` | `QuotaExceeded` 403 (OD-S3-10) | `TooManyBuckets` 400 | — | [PROPOSED] |
| `parent_limit_exceeded` | `QuotaExceeded` 403 | — | — | [PROPOSED] |
| `insufficient_capacity` | `ServiceUnavailable` 503 | — | optional | [ARCH] admission failure, never weaker durability (MVP §11 L770, L808) |
| `gate_rejected` | `AccessDenied` 403 + product extension (SEAM-07 §3.19) | — | — | [ARCH] nothing published (MVP §20 L1509) |
| `gate_indeterminate` | `AccessDenied` 403 + product extension, or the store-then-quarantine acknowledgement defined by the selected profile | — | — | [ARCH] never fail open (MKT §6 L226) |
| `not_released` | `InvalidObjectState` 403 | — | — | [PROPOSED] (SEAM-07) |
| `unsupported_feature`, `feature_not_installed` | `NotImplemented` 501 | `InvalidRequest` 400 for unsupported header combinations listed in the manifest | — | [ARCH] explicit unsupported (MVP §7 L530) |
| `plugin_missing`, `runtime_abi_incompatible`, `provider_unavailable`, `dependency_unavailable`, `authority_unavailable`, `quorum_unavailable`, `key_unavailable`, `freshness_unavailable`, `device_lost`, `not_ready` | `ServiceUnavailable` 503 | — | when hint known | [ARCH] fail closed, no fallback (MVP §12 L969; §10 L645; §6 L500) |
| `overloaded` | `SlowDown` 503 | — | `Retry-After` | [ARCH] retryable overload (MVP §12 L896; §18 L1237) |
| `resource_exhausted` | `ServiceUnavailable` 503 for affected mutations; reads continue | — | optional | [ARCH] (MVP §3 L206; §16 L1195), OD-S3-16 |
| `deadline_exceeded` | `ServiceUnavailable` 503 (server budget) | `RequestTimeout` 400 (client progress/idle deadline) | — | [PROPOSED] |
| `cancelled` | none (client gone); drain-cancelled → `ServiceUnavailable` 503 | — | — | [PROPOSED] |
| `outcome_unknown` | `InternalError` 500 | — | — | [ARCH] never success (MVP §9 L597); code [PROPOSED] (SEAM-05) |
| `transport_failure` | connection abort when the response started; else `ServiceUnavailable` 503 after reselection | — | — | [ARCH] (MVP §12 L971) |
| `integrity_failure` | `InternalError` 500 | — | — | [ARCH] no bad bytes released (MVP §9 L605) |
| `internal` | `InternalError` 500 | — | — | [PROPOSED] |

Rendering rules:

| Rule | Tag |
|---|---|
| Every S3 response, including errors, carries the request ID | [ARCH] (MVP §7 L508) |
| `HEAD` errors carry status only, no body | [PROPOSED] (SEAM-07 §3.22) |
| `<Message>` is the code's registry template rendered for the `S3Client` audience; never foreign names, internal IDs, node names, paths or secrets | [ARCH] (MVP §18 L1298); [PROPOSED] template |
| The optional `<NvStxDetail>` element and `x-nv-stx-error-code` response header (SEAM-07 §3.22, OD-S3-02) carry only the registered code name and only when the published compatibility manifest lists it; guard IDs, origins and vendor codes never appear on S3 | [PROPOSED] |
| With CP-021 absent the S3 listener may be absent; when present its wire errors stay protocol-correct | [ARCH] (ADMIN §1.1 L42) |
| DeleteObjects returns `200` with per-key `<Error>` entries for partial failure | [ARCH] (MVP §7 L522; SEAM-07 §3.14) |
| Unsupported range/transform combinations are rejected explicitly; a source range is never returned as the transformed range | [ARCH] (MKT §8 L273) |

### 3.21 Mapping to management problem documents

[ARCH] Every management error returns a stable machine-readable code, a request ID and scoped details, and
distinguishes authentication/authorization, revision conflict, parent-limit violation, insufficient shared
capacity, missing selected plugin, incompatible runtime ABI, unsupported feature and temporarily unavailable
authority (ADMIN §3 L102). [PROPOSED] The document is RFC 9457 `application/problem+json` with nv-stx
extension members (OD-ERR-03), schema `schemas/errors/problem.v1.schema.json`, used identically by the
nv-stx-agent management host, CP-023 routes, the `/dev/v1` PDK namespace and the nv-stx-console API.

| Member | Type | Required | Rule | Tag |
|---|---|---|---|---|
| `type` | URI string | yes | `urn:nv-stx:problem:<kind public code>` | [PROPOSED] |
| `title` | string ≤ 120 | yes | Fixed per kind: the kind code in sentence case ("Problem title per kind", below) | [PROPOSED] |
| `status` | integer | yes | HTTP status (table below) | [PROPOSED] |
| `code` | string | yes | `ErrorKind` public code, closed vocabulary; includes `feature_not_installed`, `provider_unavailable`, `dependency_unavailable`; quorum loss behind a configured function per OD-ERR-18; SEAM-17 §3.8 uses this shape unchanged (OD-ERR-19 decided (a)) | [ARCH] three names (ADMIN §1.1 L42); others [PROPOSED] |
| `detail_code` | string | when allowed | Registered code name (`MD_QUORUM_UNAVAILABLE`); omitted when the code itself would disclose foreign state | [PROPOSED] |
| `detail` | string ≤ 512 | yes | Rendered registry template for the audience | [ARCH] redacted (ADMIN §3 L102) |
| `request_id` | string | yes | `rq_` text form of `RequestId` (SEAM-02) | [ARCH] (ADMIN §3 L102) |
| `retry` | object `{class, after_ms?}` | yes | `RetryClass` snake case | [PROPOSED] |
| `effect` | string | yes | `none` \| `unknown` \| `partial` \| `committed` | [PROPOSED] |
| `reconcile` | object `{kind, id}` | when `effect = unknown` | Own-scope references only (`operation`, `idempotency`, `upload`, `job`, `request`); `commit` is operator-only | [PROPOSED] |
| `operation_id` | string | when an async operation is involved | Never grants access to another scope | [ARCH] (MKT §9 L294) |
| `field_errors` | array ≤ 64 | `validation_failed` | Below | [ARCH] fields (PCFG §4 L93) |
| `partial` | object | `effect = partial` | `PartialOutcome` summary + cursor | [ARCH] (CPD §3 L111) |
| `params` | object | optional | Registered params rendered for the audience | [PROPOSED] |
| `guard`, `origin`, `vendor` | strings | operator audience only | Never for tenant callers | [PROPOSED] |

[PROPOSED] (#1321, lane nv-stx3; SEAM-20 owner ruling, 8 November 2026) **`reconcile.kind` `request`.** The kind
vocabulary is `operation`, `idempotency`, `upload`, `job`, `commit`, `request`, append-only
(`ProblemReconcileKind`, `nv_stx_errors::map::problem`; `problem.v1.schema.json`).
- **What it names:** `id` is the document's own `request_id` (`rq_` text). The reconcile path is the audit trail:
  the record holding that request ID is present exactly when the batch is durable.
- **Where it is allowed:** only on a route whose journal batch carries an audit record holding that `request_id`
  in the same batch. As built: the claim consume, the claim-info renewal and `PUT /v1/system/trust`. Routes whose
  batch has no such record render no `request` reference. `idempotency` is used only where the batch persisted an
  idempotency record under the caller's key.
- **The check:** `Problem::check` refuses a `request` reference whose `id` is not the document's `request_id`, an
  empty one included (`RequestReconcileNotThisRequest`).
- **The audit read:** after an unknown outcome the node audit read (`GET /v1/system/audit`) answers 503
  `ERR_DEPENDENCY_UNAVAILABLE` (retry `backoff`) until the journal settles at restart, never "absent" or a short
  page.

Field error (one per offending field) [ARCH] identifies stable code, field ID, JSON Pointer, schema digest,
violated constraint and safe correction information, never echoing credentials, foreign IDs or sensitive
values (PCFG §4 L93); it is identical whether submitted by the console, CLI or a direct API caller [ARCH]
(PCFG §6 L189; MKT §9 L322).

```json
{
  "type": "urn:nv-stx:problem:validation_failed",
  "title": "Validation failed",
  "status": 422,
  "code": "validation_failed",
  "detail_code": "MGT_FIELD_INVALID",
  "detail": "One or more configuration fields are invalid.",
  "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz",
  "retry": { "class": "no" },
  "effect": "none",
  "field_errors": [
    { "code": "MGT_FIELD_NOT_INTEGER", "field_id": "batch_size", "pointer": "/batch_size",
      "schema_digest": "sha256:9f2c…", "constraint": "type integer, minimum 1, maximum 64",
      "correction": "Use an integer between 1 and 64." }
  ]
}
```

Management HTTP status per kind [PROPOSED] (per-code `http` overrides allowed; OD-ERR-04):

| Status | Kinds |
|---|---|
| 400 | `invalid_argument`, `limit_exceeded` (413 when the body itself is too large), `payload_invalid`, `protocol_violation` |
| 401 | `unauthenticated` |
| 403 | `permission_denied`, `gate_rejected` |
| 404 | `not_found` (also every concealed foreign-scope identifier) |
| 409 | `already_exists`, `state_conflict`, `lock_conflict`, `idempotency_conflict`, `retention_protected`, `fenced`, `stale_generation`, `quota_exceeded`, `parent_limit_exceeded`, `insufficient_capacity`, `gate_indeterminate`, `not_released`, `runtime_abi_incompatible` |
| 412 | `revision_conflict` |
| 421 | `misdirected` |
| 422 | `validation_failed` |
| 428 | `precondition_required` |
| 429 | No kind by default: `overloaded` codes for per-caller rate limits and pre-authentication budgets carry a per-code `http = 429` override (`ADM_RATE_LIMITED`, `ADM_PREAUTH_BUDGET`, `AUZ_RATE_LIMITED`, `CON_ENROLLMENT_BUDGET_EXHAUSTED`; table below) |
| 500 | `internal`, `integrity_failure`, `outcome_unknown` |
| 501 | `unsupported_feature`, `feature_not_installed` |
| 503 | `plugin_missing`, `provider_unavailable`, `dependency_unavailable`, `authority_unavailable`, `quorum_unavailable`, `key_unavailable`, `freshness_unavailable`, `device_lost`, `not_ready`, `overloaded`, `resource_exhausted`, `cancelled` (server-side drain) |
| 504 | `deadline_exceeded`, `transport_failure` (upstream lost before response) |

Problem title per kind [PROPOSED] (0.10; SEAM-20 owner ruling, 2 November 2026):
- **The rule:** a `title` is the kind's public `code` in sentence case. Underscores become spaces and the first
  letter is upper case, with **no exceptions**, so acronyms are lowercased too ("Runtime abi incompatible").
- **Form:** ASCII, at most 120 characters, and never an ID, name or scope datum.
- **Fixed per kind:** it never varies by cause, code or audience, and `detail` carries the instance specifics. A
  concealed rejection takes the title of the kind it renders as (`not_found`, `permission_denied`), so it stays
  neutral (§3.9).
- **Machine form:** the `title` key of `schemas/errors/kinds.v1.toml`, generated into `ErrorKind::title()`.
  `cargo xtask codegen` refuses a title that breaks the rule, and CT-ERR-05 compares the code with this table.
- **Change control:** titles are append-only with their kinds, and changing one is a §5 change.

| Kind (`code`) | `title` |
|---|---|
| `invalid_argument` | Invalid argument |
| `validation_failed` | Validation failed |
| `limit_exceeded` | Limit exceeded |
| `payload_invalid` | Payload invalid |
| `protocol_violation` | Protocol violation |
| `misdirected` | Misdirected |
| `unauthenticated` | Unauthenticated |
| `permission_denied` | Permission denied |
| `not_found` | Not found |
| `already_exists` | Already exists |
| `revision_conflict` | Revision conflict |
| `precondition_required` | Precondition required |
| `state_conflict` | State conflict |
| `lock_conflict` | Lock conflict |
| `idempotency_conflict` | Idempotency conflict |
| `retention_protected` | Retention protected |
| `fenced` | Fenced |
| `stale_generation` | Stale generation |
| `quota_exceeded` | Quota exceeded |
| `parent_limit_exceeded` | Parent limit exceeded |
| `insufficient_capacity` | Insufficient capacity |
| `gate_rejected` | Gate rejected |
| `gate_indeterminate` | Gate indeterminate |
| `not_released` | Not released |
| `unsupported_feature` | Unsupported feature |
| `feature_not_installed` | Feature not installed |
| `plugin_missing` | Plugin missing |
| `runtime_abi_incompatible` | Runtime abi incompatible |
| `provider_unavailable` | Provider unavailable |
| `dependency_unavailable` | Dependency unavailable |
| `authority_unavailable` | Authority unavailable |
| `quorum_unavailable` | Quorum unavailable |
| `key_unavailable` | Key unavailable |
| `freshness_unavailable` | Freshness unavailable |
| `device_lost` | Device lost |
| `not_ready` | Not ready |
| `overloaded` | Overloaded |
| `resource_exhausted` | Resource exhausted |
| `deadline_exceeded` | Deadline exceeded |
| `cancelled` | Cancelled |
| `outcome_unknown` | Outcome unknown |
| `transport_failure` | Transport failure |
| `integrity_failure` | Integrity failure |
| `internal` | Internal |

Approved per-code `http` overrides [PROPOSED] (declared in the owning fragment's `http` field, §3.4; any other
override needs a row here, and every other code renders its kind's status above). Since 0.16 the `errors-registry`
generator reads this table from this document and accepts a fragment's `http` only as a row of it, with the row's kind
and status; it refuses an approved code whose fragment omits `http`, and allows a row whose code no fragment registers
yet (CT-ERR-01). `CodeEntry::http_override` carries the status, `map::problem::http_status_for` renders it (otherwise
the kind's status), and `Problem::check` refuses a document whose `status` is not the registered `detail_code`'s
override when it has one, or else the status of its `code` kind (413 allowed for `limit_exceeded`; `StatusMismatch`).
The override is the problem document's `status` only. It never affects S3, which follows §3.20 (the kind default or
the code's `s3`), nor RPC `ErrorStatus` (§3.22) or CLI exits (§3.26), which stay kind-based. Registered: `AUZ_RATE_LIMITED` (AUZ 30), `ADM_RATE_LIMITED`, `ADM_PREAUTH_BUDGET` (0.16) and the
four `CON_*` rows in SEAM-23's `con.v1.toml` (CON ordinals 6, 7, 9, 12; 0.17) (CT-ERR-01, CT-ERR-05):

| Code | Kind | HTTP | Reason |
|---|---|---|---|
| `ADM_RATE_LIMITED`, `ADM_PREAUTH_BUDGET` | `overloaded` | 429 | Per-caller rate limit / pre-authentication budget (SEAM-21 §6.1) |
| `AUZ_RATE_LIMITED` | `overloaded` | 429 | Per-account or per-principal login-attempt throttle (SEAM-14 §6); pre-authentication budgets are `ADM_PREAUTH_BUDGET` |
| `CON_ENROLLMENT_BUDGET_EXHAUSTED` | `overloaded` | 429 | Per-caller pre-authentication enrollment budget (SEAM-23 §3.4.6) |
| `CON_AUTHORIZATION_PENDING` | `not_ready` | 400 | Device-authorization polling convention (RFC 8628 §3.5 token endpoint; SEAM-23 §3.4.4, OD-CON-04) |
| `CON_AUTHORIZATION_SLOW_DOWN` | `overloaded` | 400 | Same device-flow convention; the client widens its polling `interval` (SEAM-23 §3.4.4) |
| `CON_AUTHORIZATION_EXPIRED` | `state_conflict` | 410 | Expired authorization (SEAM-23 §3.4.4) |

Async results [ARCH]: long work returns `202 Accepted` with an operation ID; `GET /v1/operations/{id}`
exposes scoped progress, warnings, effective generation, errors and result links; acceptance is not
completion (ADMIN §3 L101). Namespace work may instead use the existing `N/jobs/{job_id}` state machine
[ARCH] (COV §6 L157). The operation's or job's terminal `error` member is a problem document of this section
[PROPOSED].

### 3.22 Mapping to and from RPC status (SEAM-08)

`RpcStatus` is SEAM-08's coarse status. Every non-`OK` response also carries an `ErrorStatus`
(`schemas/errors/error-status.v1.proto`), which is authoritative; the table below derives a kind only when the
detail is absent and fixes which `RpcStatus` a sender uses for a kind [PROPOSED].

| RpcStatus | Kind (default code) | Retry at the LB | Tag |
|---|---|---|---|
| 1 `DECLINED_OVERLOAD` | `overloaded` (`RPC_DECLINED_OVERLOAD`) | one alternate, then local admission or `SlowDown` | [ARCH] (MVP §12 L896) |
| 2 `DECLINED_INELIGIBLE` | `not_ready` (`RPC_DECLINED_INELIGIBLE`) | reselect (counts as the alternate) | [ARCH] (MVP §12 L892) |
| 3 `STALE_GENERATION` | `stale_generation` | refresh, reselect before execution; writes never proceed | [ARCH] (MVP §12 L973) |
| 4 `CAPABILITY_INVALID` | `permission_denied` (`RPC_CAPABILITY_INVALID` when a message that requires a capability carries none; SEAM-14 `AUZ_CAPABILITY_INVALID` for SEAM-08 §3.8 checks 2-5) | per `ErrorStatus.retry`: `AUZ_CAPABILITY_INVALID` is `refresh` (§3.6), so the issuing kernel (the nv-stx-lb kernel for a `Dispatch`) re-issues the capability once and redispatches before execution, then surfaces; the rejected token is never presented again; `RPC_CAPABILITY_INVALID`, or status 4 without `ErrorStatus`: none; always audit | [ARCH] (MVP §9 L613); one re-issue [PROPOSED] (SEAM-08 §3.8; SEAM-14 §6) |
| 5 `NAMESPACE_MISMATCH` | `permission_denied` (concealed) | none; audit | [ARCH] (MVP §12 L874) |
| 6 `VERSION_UNSUPPORTED`, 7 `REQUIRED_FEATURE_UNKNOWN` | `unsupported_feature` | reselect a compatible peer | [ARCH] (MVP §4 L333) |
| 8 `METHOD_UNSUPPORTED` | `unsupported_feature` | none | [PROPOSED] |
| 9 `DEADLINE_EXCEEDED` | `deadline_exceeded` | reads: reselect if no bytes sent; writes: reconcile | [PROPOSED] (SEAM-08 §6.1) |
| 10 `CANCELLED` | `cancelled` | none | [PROPOSED] |
| 11 `OUTCOME_UNKNOWN` | `outcome_unknown` | `Reconcile` | [ARCH] (MVP §12 L954) |
| 12 `AUTHORITY_UNAVAILABLE` | `authority_unavailable` / `quorum_unavailable` / `key_unavailable` per detail | no routing fallback; fail closed | [ARCH] (MVP §12 L969) |
| 13 `NOT_FOUND` | `not_found` | none | [ARCH] (MVP §12 L882) |
| 14 `SOURCE_MOVED` | `stale_generation` | refresh, bounded alternate source, same version | [ARCH] (MVP §12 L969) |
| 15 `PERMIT_MISMATCH`, 16 `PAYLOAD_INVALID` | `payload_invalid` (15: `TR_PERMIT_MISMATCH` from the SEAM-09 matcher) | none; abandon | [ARCH] (MVP §12 L952-L954) |
| 17 `TRANSPORT_UNAVAILABLE` | `dependency_unavailable` (`RPC_TRANSPORT_UNAVAILABLE`; `TR_PATH_UNAVAILABLE` when SEAM-09 raised it) | another qualified worker; explicit profile only | [ARCH] (MVP §12 L958) |
| 18 `DRAINING` | `not_ready` | reselect before execution | [ARCH] (MVP §12 L860) |
| 19 `CONFLICT` | `lock_conflict` / `revision_conflict` / `retention_protected` / `fenced` per detail | SEAM-06/07 mapping | [ARCH] (MVP §7 L568) |
| 20 `RESOURCE_EXHAUSTED` | `overloaded` | backpressure | [ARCH] (MVP §12 L938, L952) |
| 21 `PROTOCOL_VIOLATION` | `protocol_violation` | close session | [PROPOSED] |
| 22 `INTERNAL` | `internal` | none; never reported as success | [ARCH] (MVP §4 L292) |
| 23 `FAILED` | kind = `ErrorStatus.kind` (authoritative); used for every kind without a dedicated `RpcStatus` above (`invalid_argument`, `validation_failed`, `limit_exceeded`, `already_exists`, `state_conflict`, `quota_exceeded`, `parent_limit_exceeded`, `insufficient_capacity`, `gate_rejected`, `gate_indeterminate`, `not_released`, `plugin_missing`, `provider_unavailable`, `dependency_unavailable` other than a transport path (row 17), `integrity_failure`, and any other kind without a row, for example `feature_not_installed`, `runtime_abi_incompatible`, `freshness_unavailable`, `device_lost`, `resource_exhausted`) | per `ErrorStatus.retry` | [PROPOSED] (SEAM-08 §6.1) |

A sender never maps these kinds to `INTERNAL`. A worker that rejects a `Dispatch` at W1 (for example
`ADM_QUOTA_EXCEEDED`) returns `FAILED` before `Accepted`, with no window granted (SEAM-08 §6.1). `FAILED` has no
kind of its own, so a `FAILED` response without an `ErrorStatus` is a peer defect, decoded like an unknown code
with an unknown kind (`ERR_UNKNOWN_CODE`, decoding rules below) [PROPOSED]. `schemas/errors/rpc-status.toml` carries the same row.

`ErrorStatus` wire form (shared by SEAM-08 `StatusDetail`, SEAM-16 worker RPC, SEAM-23 channel and SEAM-15
KMS protocol) [PROPOSED]:

```proto
// schemas/errors/error-status.v1.proto
syntax = "proto3";
package nvstx.errors.v1;

message ErrorStatus {
  fixed32 code = 1;               // ErrorCode; 0 invalid
  uint32  kind = 2;               // ErrorKind (authoritative for codes the receiver does not know)
  uint32  retry = 3;              // RetryClass
  uint32  effect = 4;             // Effect
  string  guard = 5;              // GuardId, ≤ 64 bytes; dropped when sent to a lower-trust audience
  uint32  retry_after_ms = 6;     // 0 = none
  ReconcileRef reconcile = 7;
  repeated DetailParam params = 8;// ≤ 16, ≤ 1 KiB total
  PartialSummary partial = 9;
  string  origin = 10;            // ≤ 64 bytes, operator audience
  string  message_id = 11;        // registry message ID
  bytes   vendor = 12;            // ≤ 128 bytes, operator audience
}
message DetailParam {
  string key = 1;                 // registered detail key
  oneof value { uint64 u = 2; sint64 i = 3; string s = 4; bytes id = 5; }
  bytes owner_scope = 6;          // empty, or 1-byte ScopeKind + 16-byte ID for OwnScope params
}
message ReconcileRef { uint32 kind = 1; bytes id = 2; uint32 part = 3; bytes digest = 4; uint32 attempt = 5; }
message PartialSummary {
  uint64 total = 1; uint64 succeeded = 2; uint64 failed = 3; uint64 indeterminate = 4;
  uint64 skipped = 5; uint64 cancelled = 6; bytes items_cursor = 7;
}
```

Decoding rules [PROPOSED]: encoded size ≤ 2 KiB (larger: params truncated, code kept); known code → registry
kind wins over the wire `kind` (a mismatch is logged as a peer defect); unknown code with known kind → use the
wire kind, retry and effect; unknown code and unknown/zero kind → `ERR_UNKNOWN_CODE` (`internal`, `no`) with
`effect = unknown` if the call was a mutation, else `none`; `effect = unknown` without `reconcile` →
`internal` defect plus `outcome_unknown` to the caller.

[PROPOSED] (0.14) **The schema file and the rules made exact.** `schemas/errors/error-status.v1.proto` holds the
messages above, with these fields unchanged and append-only. `nv_stx_errors::map::rpc` holds the dependency-free
model: `NvStxError::to_status`, `decode_status`, `decode_missing` and `decode_malformed`. Each wire crate mirrors the
proto in prost, and `schemas/errors/fixtures/error-status.v1/` holds the golden encodings (CT-ERR-03).

`ReconcileRef` on the wire:

| `kind` | Variant | `id` | `part` | `digest` | `attempt` |
|---|---|---|---|---|---|
| 1 | `Commit` | 16-byte `commit_id`, big-endian | 0 | empty | 0 |
| 2 | `Upload` | 16-byte `upload_id` | part number; 0 = the whole upload | empty | 0 |
| 3 | `Operation` | 16-byte `operation_id` | 0 | empty | 0 |
| 4 | `Idempotency` | 8-byte key fingerprint | 0 | empty | 0 |
| 5 | `Job` | 16-byte `job_id` | 0 | empty | attempt |
| 6 | `ChannelOperation` | 8-byte `operation_key` fingerprint | 0 | 32-byte artifact digest, or empty | 0 |
| 7 | `KeyLease` | 16-byte `lease_id` | 0 | empty | 0 |
| 8 | `VendorTask` | 16-byte task | owner code (≤ 0xFFFF) | empty | 0 |
| 9 | `Checkpoint` | 16-byte `checkpoint_id` | 0 | empty | 0 |

Kinds are append-only, and 0 is invalid. Kind 0, an unknown kind, or a field outside its row or of the wrong length
makes the reference invalid: it is treated as absent, and a peer defect is recorded. A 16-byte ID (kinds 1, 2, 3, 5,
7, 8 and 9) is never all zeros, since no SEAM-02 ID or task identity is zero, so an all-zero ID makes the reference
invalid too. Otherwise a zero `Commit` would win over the caller's own identity, and CP-019 could never reconcile it
(nv-stx5's MD review of #462; SEAM-03 R1). The 8-byte fingerprints (kinds 4 and 6) are hashes and are not checked.

Rules:
- **Audience.** `ErrorStatus` travels only on authenticated internal wires, to the `Internal` audience, where it
  carries `guard`, `origin` and `message_id`. S3 clients get §3.20 XML and management callers get §3.21 problem
  documents, never an `ErrorStatus`.
- **Known codes.** For a known code, a wire `retry` outside `retry_allowed` takes the registry default, with a
  defect.
- **A peer's effect is never weakened.** For a known code, a wire effect outside the allowed effects is a defect.
  For a mutation it decodes as `unknown` unless the wire said `none`; for a read, as the registry default.
- **`partial`.** `effect = partial` decodes as `unknown` for a mutation, with a defect, until `PartialOutcome`
  (§3.18) exists.
- **Reads.** A read's effect is always `none`.
- **Unknown values.** Wire integers wider than the model (`kind` above `u16`, `retry` or `effect` above `u8`) are
  unknown values.
- **Reconcile identity.** A mutation's caller passes the reconcile identity of its own request. An `unknown` effect
  carries the peer's valid `reconcile`, else the caller's. When the peer sent `unknown` with no valid `reconcile`,
  or there is no identity at all, the caller sees `ERR_OUTCOME_UNKNOWN`. With no identity, it must not replay
  (INV-ERR-13).
- **Bounds:**
  - an encoding over 2 KiB keeps the code and drops params and partial;
  - more than 16 params, or more than 1 KiB of them (key, value with 8 for an integer, and owner scope), drops them
    all;
  - an invalid or over-long `guard`, an `origin` over 64 bytes and a `vendor` over 128 bytes are each dropped.

  Each is a defect, and an over-bound field is never trusted.
- **Malformed or missing status.** An undecodable `ErrorStatus` is `ERR_MALFORMED_MESSAGE`, with `effect = unknown`
  for a mutation (§3.27). A non-OK reply without an `ErrorStatus` is `ERR_UNKNOWN_CODE`. Both codes therefore allow
  `unknown` in `err.v1.toml`.

### 3.23 FFI status translation (SEAM-10)

[ARCH] `0` is the only success value; C++ `noexcept` wrappers translate exceptions into bounded status; error
translation never publishes success or reclaims buffers still owned by a device; after fail-stop the failed
operation/device context is fenced before memory reuse (MVP §4 L292). Final classification [PROPOSED] of
SEAM-10 §3.5:

| `nvstx_status_t` | Code | Kind | Retry | Extra rule |
|---|---|---|---|---|
| `NVSTX_E_INVALID_ARGUMENT` (-1), `OUT_OF_BOUNDS` (-2), `STALE_HANDLE` (-3), `WRONG_HANDLE_KIND` (-4), `LIMIT_EXCEEDED` (-12), `BUSY` (-23) | `FFI_INVALID_ARGUMENT`, `FFI_OUT_OF_BOUNDS`, `FFI_STALE_HANDLE`, `FFI_WRONG_HANDLE_KIND`, `FFI_LIMIT_EXCEEDED`, `FFI_BUSY` | `internal` | `no` | Caller bug: bounds are validated in Rust before every native call [ARCH] (MVP §4 L294) |
| `NVSTX_E_ABI_MISMATCH` (-5) | `FFI_ABI_MISMATCH` | `runtime_abi_incompatible` | `after_change` | Capability not offered |
| `NVSTX_E_OWNER_MISMATCH` (-6) | `FFI_OWNER_MISMATCH` | `internal` | `no` | Isolation alarm + security audit |
| `NVSTX_E_UNSUPPORTED` (-10), `NOT_QUALIFIED` (-11) | `FFI_CAPABILITY_UNSUPPORTED`, `FFI_NOT_QUALIFIED` | `unsupported_feature` | `reselect` / `after_change` | Never silently emulated [ARCH] (MVP §3 L254) |
| `NVSTX_E_QUEUE_FULL` (-20) | `FFI_QUEUE_FULL` | `overloaded` | `backoff` | After a completion |
| `NVSTX_E_NO_MEMORY` (-21), `RESOURCE_EXHAUSTED` (-22) | `FFI_NO_MEMORY`, `FFI_RESOURCE_EXHAUSTED` | `overloaded` | `backoff` (bounded) | |
| `NVSTX_E_NOT_CANCELLABLE` (-24) | none (informational) | — | — | Cancel stays `Pending`; caller waits for the completion (SEAM-09) |
| `NVSTX_E_CANCELLED` (-30) | `ERR_CANCELLED` | `cancelled` | `no` | |
| `NVSTX_E_DEVICE_ERROR` (-40) | `FFI_DEVICE_ERROR` | `device_lost` | `reselect` once; engine marked failed after the M0-qualified threshold | |
| `NVSTX_E_DATA_INTEGRITY` (-41) | `FFI_DATA_INTEGRITY` | `integrity_failure` | `reselect` (another copy), never the same input | Repair path (SEAM-05) |
| `NVSTX_E_REMOTE_ERROR` (-42) | `FFI_REMOTE_ERROR` | `transport_failure` | `reselect` before execution | |
| `NVSTX_E_TRANSPORT_UNAVAILABLE` (-43) | `FFI_TRANSPORT_UNAVAILABLE` | `unsupported_feature` | `reselect` | No silent fallback [ARCH] (MVP §4 L296) |
| `NVSTX_E_FENCED` (-50) | `FFI_FENCED` | `device_lost` | `reselect` after re-open | Quiescence proven |
| `NVSTX_E_FENCE_UNPROVEN` (-51) | `FFI_FENCE_UNPROVEN` | `device_lost` | `no` | Memory quarantined; process restart; agent reports "DMA cleanup unresolved" (SEAM-09 §6) |
| `NVSTX_E_INTERNAL_EXCEPTION` (-60), `INTERNAL` (-61), `VENDOR_UNKNOWN` (-62) | `FFI_NATIVE_EXCEPTION`, `FFI_SHIM_INTERNAL`, `FFI_VENDOR_UNKNOWN` | `internal` | `no` | Engine/context fail-stop |
| `NVSTX_E_PANIC` (-63) | `FFI_PROVIDER_PANIC` | `internal` | `no` | (0.20; SEAM-10 0.7, F47) A Rust panic caught at a SEAM-16 provider C ABI export, which the shim itself never returns. Provider fail-stop, the same as -60; the panic never unwinds across the ABI (INV-ERR-32) |
| any other value | `FFI_UNKNOWN_STATUS` | `internal` | `no` | Never success [PROPOSED] |

`nvstx_error_detail_t.vendor_code`, `vendor_component` and `message` become `VendorDetail` (operator audience
only) [PROPOSED]. Rust panics [ARCH] (MVP §4 L292): no Rust panic may unwind into native code; Rust callbacks
use `catch_unwind` only where unwinding and safe recovery are supported, and aborting panics or
unsafe-to-recover state use qualified fail-stop behaviour. Mechanism [PROPOSED] (SEAM-01 §3.12): inside a
request task a contained panic becomes `ERR_PANIC_CONTAINED` with no success response; inside a fail-stop
scope the process aborts before unwinding. Native providers and helpers inherit the same translation, panic
and DMA-safe fail-stop rules and are tested with boundary failure injection [ARCH] (CPD §6 L242; MKT §9 L432;
MVP §18 L1333).

### 3.24 Plugins, providers and hook outcomes

**Hook outcomes** [ARCH] generic success/reject/indeterminate/error semantics (MVP §20 L1511; MKT §7 L265):

| Hook outcome | Required gate | Optional observer | Error kind surfaced | Tag |
|---|---|---|---|---|
| `success` | Receipt recorded; other required gates still needed | Recorded | — | [ARCH] all required validators succeed for the exact candidate (MVP §20 L1509) |
| `reject` | Candidate not published | Recorded only | `gate_rejected` (`EXT_HOOK_DENIED`) | [ARCH] (MVP §20 L1511) |
| `indeterminate` | Owner's release policy: deny or store-then-quarantine; never release | Recorded only | `gate_indeterminate` (`EXT_HOOK_INDETERMINATE`) | [ARCH] (MKT §7 L265; MVP §9 L597) |
| `error`, timeout, worker death | As `indeterminate`; never fail open | May skip-on-timeout if declared; grants no permission | `gate_indeterminate` (`EXT_HOOK_ERROR`/`EXT_HOOK_TIMEOUT`) | [ARCH] (MKT §6 L226) |
| No admitted runtime for an enabled required hook | Reject or queue per the hook's declared policy; never disappears from the pipeline | — | Reject: `plugin_missing`; queue: no error while queued, `overloaded` when the declared queue is full | [ARCH] (CONF §14 C3 L557); [PROPOSED] kinds |

**Plugin-declared errors** [PROPOSED]. Plugins use the SDK's generated `SdkError` (generated from registry
entries with `sdk = true`; no crate dependency on `nv-stx-errors`, OD-WS-06). A plugin may additionally
declare package-local codes in its manifest: `{ code: "^[a-z][a-z0-9_.-]{1,63}$", kind, retry, message }` with
`kind` restricted to `invalid_argument`, `validation_failed`, `limit_exceeded`, `not_found` (own scope),
`state_conflict`, `dependency_unavailable` (external sink), `overloaded`, `deadline_exceeded`, `internal`.
The extension host registers them at installation as domain `0x7F` codes (package-local ordinals) and
renders the declared string as the param `plugin_code` (`OwnScope`); an undeclared code from a worker becomes
`ERR_PLUGIN_CODE_UNDECLARED`. Plugins cannot produce kernel-only kinds (`quorum_unavailable`, `key_unavailable`, `fenced`,
`outcome_unknown` for core publication, `permission_denied` for core authority) or `Effect::Committed` for
core state.

**Jobs** [ARCH] job states queued, leased, running, staged-output, succeeded, retryable, indeterminate,
dead-letter, cancelled (MKT §10 L499); a binding declares its `failure_policy` (MKT §9 L372); worker death
causes lease expiry and idempotent retry, and quorum fencing stops a stale worker publishing (MKT §16 L716).
[PROPOSED] `failure_policy` values are SEAM-16 §3.10.4 `FailurePolicy` (`deny`, `queue`, `skip-on-timeout`,
`retry-then-dead-letter`, `best-effort`). This seam fixes only their error outcomes: `deny` → `gate_rejected`
(`EXT_HOOK_DENIED`) or `gate_indeterminate` (`EXT_HOOK_*`); `queue` → no error while queued, `overloaded` when the
declared queue is full; `skip-on-timeout` (optional observers only) → no error, the skip is recorded and grants no
permission; `retry-then-dead-letter` → profile `ext.job` (§3.12), then `EXT_JOB_DEAD_LETTER`; `best-effort` →
dropped and counted, no error.

| Rule | Tag |
|---|---|
| Cleanup hooks (`upload.aborted`, `request.failed`, `job.cancelled`) are idempotent; core resource cleanup never depends on a successful plugin callback | [ARCH] (MKT §6 L211) |
| Retries recover a durable candidate/commit identity rather than run unbounded new scans | [ARCH] (MKT §6 L237) |
| Missing or incompatible plugins produce explicit failures, never an unauthorised substitute or skipped protection | [ARCH] (MVP §20 L1460) |
| An incompatible artifact fails explicitly and never triggers on-card recompilation | [ARCH] (MKT §5 L182) |
| Provider manifests declare limits, deadlines, cancellation, retry/idempotency rules and errors | [ARCH] (FPC §3 L48) |
| Every provider method specifies cancellation/error ownership, re-entry and thread safety | [ARCH] (MKT §9 L432) |
| A provider failure invokes only an explicitly qualified alternate provider with the same guarantees, or makes the operation unavailable | [ARCH] (MVP §20 L1448) |
| External authentication provider failure closes that login path; no retry against a local account or another provider | [ARCH] (MKT §9 L436; CPD §2 L89; COV §3 L89; FPC §2 L34) |
| Providers advertise supported methods; an unsupported protocol operation never reports success | [ARCH] (CPD §2 L83) |
| A required configured provider that is missing blocks the affected operation/readiness; no unknown module or `none` selection is substituted silently | [ARCH] (MKT §9 L418) |
| Records carry their own codec/suite context; a failed selected transform never falls back to raw and dedup never crosses namespaces | [ARCH] (MKT §9 L427; MVP §10 L635) |
| Unsupported hook combinations in one package fail with actionable diagnostics (`EXT_HOOK_COMBINATION_UNSUPPORTED`) | [ARCH] (MKT §17 L742) |
| When processing falls behind, the declared backpressure/rejection policy applies before accepting more required work; committed required jobs are never dropped | [ARCH] (MKT §12 L622) |
| Event delivery: duplicate and out-of-order delivery is documented, retries never lose committed events, and a failing sink cannot exhaust foreground S3 resources | [ARCH] (CPD §3 L99) |
| A plugin update creates a new processing revision; retries and replay never relabel previous outputs as newly processed | [ARCH] (MKT §10 L503) |
| Lifecycle plugin failure delays eligible actions and reports lag; it never causes premature deletion | [ARCH] (CPD §3 L117) |
| Dynamic-choice and semantic-validation callbacks that are unavailable report unavailable/pending validation, never fabricated choices or activation of invalid configuration, and never block teardown | [ARCH] (ADMIN §1.1 L40; CPD §4 L167; MKT §9 L310; COV §5 L141) |

### 3.25 Console channel, enrollment, KMS, verifier and vendor operations

| Party/flow | Error behaviour | Tag |
|---|---|---|
| nv-stx-console ⇄ nv-stx-agent channel | Each request binds target, operation identity, authorization generation and expected state revision; cross-card replay, expired/revoked credentials and cluster operations masquerading as local maintenance are rejected (`CON_*`, `fenced`/`permission_denied`) | [ARCH] (DIST §4 L115) |
| Channel disconnect | Durable bounded progress preserved, expired commands fenced, reconciliation idempotent after reconnect; no indefinite offline authority | [ARCH] (ADMIN §1.3 L74) |
| Console loss | Already-authorised work continues subject to key leases and security policy; new distribution pauses | [ARCH] (MVP §3 L80; DIST §4 L123) |
| Core update interrupted | Reconcile the same update operation and loaded digest after reconnect; upload/restart success is not activation | [ARCH] (DIST §2.2 L71) |
| Development mode change | Stale queued/bound work is invalidated (`CON_MODE_EPOCH_STALE`) | [ARCH] (DIST §2.1 L55) |
| Enrollment | Expiry, atomic single use, bounded retries, audit without secrets; retry never duplicates registration or resets revocation floors | [ARCH] (MVP §15 L1023; DIST §3 L87) |
| nv-stx-kms outage | Cached keys usable only within valid leases; new unwraps fail closed (`key_unavailable`); rebooted nodes cannot decrypt; unrelated raw-object I/O unaffected | [ARCH] (MVP §10 L645, L663) |
| KMS retries | No retry, failover, proxy or resumption weakens the required profile; HSM outage never triggers classical negotiation, root-key export or indefinite caching | [ARCH] (MVP §10 L730, L740) |
| Revocation | Known revocation stops new grants immediately; caches refresh or reject; a stale cache cannot bypass a newly enabled gate | [ARCH] (MVP §3 L278; MKT §16 L716) |
| nv-stx-verifier | Expired or unrefreshable admission drains/fences the role, including outstanding RDMA; a timed-out probe never deletes data or rewrites membership | [ARCH] (MVP §3 L278) |
| Vendor/platform operations (NVP) | Started operation + timeout = uncertain outcome reconciled with the owner; a controller outage neither transfers ownership nor permits repetition | [ARCH] (ADMIN §9.7 L366; NVI §2 NVI-16 L119) |
| Unsupported platform/network configuration | Explicit actionable failure that leaves existing card workloads unchanged | [ARCH] (ADMIN §1.2 L50) |
| Core paused or crashed (development) | Console channel interruption is reported; recovery uses authenticated SSH/OS supervision without a new prompt per routine restart; operation identities are reconciled after reconnect, never re-issued | [ARCH] (MVP §3 L252; PDE §2 L27; DIST §2.1 L59) |
| Core stopped | Its channel operations are unavailable (`CON_CHANNEL_DISCONNECTED` to the console/PDK); no helper or public debugger endpoint substitutes | [ARCH] (PDE §4 L87) |
| Development-mode entry | Refused with `MGT_MODE_ENTRY_REJECTED` while production/customer roles, active work, attached customer data or unsafe outstanding DMA remain; nothing is discarded or migrated; the production drain workflow runs first | [ARCH] (PDE §3 L58; MVP §3 L252) |
| Isolated, policy-failing or removed nv-stx-lb member | Fails closed when it loses required authority (readiness false, `DEP_NOT_READY` / `authority_unavailable`); removed when its required namespace services cannot meet policy, not only when its TCP port closes; existing connections may fail and need client recovery; removed/replaced instances are fenced, old-epoch writes rejected (`fenced`), rejoin requires explicit reconciliation | [ARCH] (MVP §12 L846, L858, L864, L973) |
| Restore of plugin state and packages | Current revocation/security floors applied before work resumes; disabled state and retention preserved; unavailable or incompatible packages reported (`EXT_PROVIDER_MISSING` for a selected package that is absent, `EXT_FEATURE_NOT_INSTALLED` for a known function with no package, `EXT_ABI_INCOMPATIBLE`), never an unverified substitute; unavailable-artifact errors never widen grants or replay disabled bindings | [ARCH] (MKT §16 L718; CONF §14 C5 L577; CONF §14 C6 L587) |
| Confidential freshness (C-stages only) | Strict freshness: operations fail (`freshness_unavailable`) when required freshness cannot be established; bounded rollback detection: new writes stop being acknowledged once the maximum checkpoint age is exceeded, including during witness loss | [ARCH] (CONF §8 L332-L333) |
| Shared filesystem/database/ingress/KMS failure | May affect several namespaces; the failure scope is reported per namespace, never claimed as independent availability | [ARCH] (CONF §1.2 L54) |

[PROPOSED] (#1175, lane nv-stx3) **SEAM-20:** whether channel ErrorStatus carries reconcile kinds beyond those defined today is open (#1175 review MED-1).

[PROPOSED] (#1196, lane nv-stx3) **SEAM-20:** `ERR_DEADLINE_EXCEEDED` is the GOAWAY reason when the card closes on a renewal timeout (as the code sends it; open for the SEAM-20 owner to confirm).

### 3.26 nv-stxctl, nv-stx-plugin and PDK MCP rendering

nv-stxctl exit codes (`schemas/errors/cli-exit-codes.v1.toml`) [PROPOSED] (OD-ERR-15):

| Exit | Meaning | Kinds |
|---|---|---|
| 0 | Completed successfully (a `202` is not completion) | — |
| 1 | Internal or unexpected error | `internal` |
| 2 | Usage or request invalid | `invalid_argument`, `validation_failed`, `limit_exceeded`, `payload_invalid`, `protocol_violation`, `misdirected` |
| 3 | Not authenticated | `unauthenticated` |
| 4 | Permission denied | `permission_denied` |
| 5 | Not found | `not_found` |
| 6 | Conflict | `already_exists`, `revision_conflict`, `precondition_required`, `state_conflict`, `lock_conflict`, `idempotency_conflict`, `retention_protected`, `fenced`, `stale_generation` |
| 7 | Limit, quota or capacity | `quota_exceeded`, `parent_limit_exceeded`, `insufficient_capacity` |
| 8 | Gate decision | `gate_rejected`, `gate_indeterminate`, `not_released` |
| 9 | Not supported or not installed | `unsupported_feature`, `feature_not_installed`, `plugin_missing`, `runtime_abi_incompatible` |
| 10 | Unavailable, retry later | `provider_unavailable`, `dependency_unavailable`, `authority_unavailable`, `quorum_unavailable`, `key_unavailable`, `freshness_unavailable`, `device_lost`, `not_ready` |
| 11 | Overloaded or exhausted | `overloaded`, `resource_exhausted` |
| 12 | Outcome unknown: reconcile before retrying (also: no response received for a mutation) | `outcome_unknown`; any kind with `effect = unknown` |
| 13 | Deadline, cancellation or transport failure with nothing done | `deadline_exceeded`, `transport_failure` and `cancelled` with `effect = none` |
| 14 | Integrity failure | `integrity_failure` |
| 15 | Partially succeeded | `effect = partial` |
| 17 | Accepted, not complete (`--no-wait`, or `--wait` timed out) | — |

| Rule | Tag |
|---|---|
| nv-stxctl uses the same management API for local and remote use, so it renders the same problem document | [ARCH] same API (MVP §3 L173); [PROPOSED] rendering |
| nv-stxctl sends an idempotency key on every create/action/job request and reuses it on every retry of that request | [ARCH] keys (ADMIN §3 L100); [PROPOSED] reuse |
| A missing response to a mutation exits 12 and prints how to reconcile (operation ID or `nv-stxctl ... --idempotency-key <k>` replay); never 0 | [ARCH] (PCFG §7 L199) |
| The CLI half of INV-ERR-14: no server sent a kind for a missing response, so the client renders it as `outcome_unknown` (exit 12), and the retry or replay reuses the same `Idempotency-Key` (the reuse row above) | [ARCH] (PCFG §7 L199); [PROPOSED] rendering |
| Exits follow the kind table (§3.3, `schemas/errors/kinds.v1.toml`), resolved in this order: `effect = partial` gives 15 and `effect = unknown` gives 12 for any kind; then `(cancelled, committed)` has no exit; then the kind's row. A cancel after commit completed the work and the error renderer has no success branch (INV-ERR-01, INV-ERR-26), so the CLI renders the committed outcome (the operation's result), never a bare 0. A lifecycle kind with an effect neither row 12 nor row 13 names (`committed` on `deadline_exceeded` or `transport_failure`, which §3.3 does not allow) exits 12: reconcile, never success | [PROPOSED] |
| `--output json` prints the problem document unchanged | [PROPOSED] |
| nv-stx-plugin and the PDK MCP adapter return PDK results with stable IDs, structured errors and bounded progress | [ARCH] (PDE §4 L91) |
| Run outcomes are reported as separate classes `PASS`, product assertion failure, harness/environment failure, unsupported capability, `NO DATA` (taxonomy owned by SEAM-01 `nv-stx-testkit`) | [ARCH] (PDE §6 L133; MVP §20 L1536) |
| Mapping into run outcomes: `unsupported_feature`/`feature_not_installed`/`ERR_FAILED_PREREQUISITE` → unsupported; a harness driver or fixture failure → harness failure or `NO DATA`; a system-under-test error contradicting its contract → product failure; a reproducible product fault is never relabelled harness breakage; a negative assertion counts only with a working positive control and a deliberate falsification | [ARCH] (MVP §18 L1289-L1291; CHECK §H3 L76-L78; CPD §5 L200; MKT §11 L553); mapping [PROPOSED] |
| nv-stx-plugin exit codes: 0 PASS, 20 product failure, 21 harness failure, 22 unsupported, 23 NO DATA | [PROPOSED] |
| nv-stx-plugin's non-run commands (`new`, `pack` and later deploy-type commands) exit with the nv-stxctl table above, by the failure's kind and effect; its run commands (`test` and `dev` runs) report the run outcome with the row above | [PROPOSED] |
| A run command's argument or project-location failure, before any suite starts, exits with the nv-stxctl table (usage 2, missing project 5); once a suite has started, the exit is a run outcome (0/20-23) | [PROPOSED] |
| A run command that reports several suites (the host unit suite and the physical suite of `nv-stx-plugin test`) reports each separately and exits with the most severe outcome, in the order product failure (20), harness failure (21), `NO DATA` (23), unsupported (22), `PASS` (0): a product fault is never relabelled, and a missing suite never reads as a pass. A harness failure keeps NO DATA weight in evidence (SEAM-01 OD-WS-17 (a)) even though it outranks `NO DATA` for the exit | [PROPOSED] |
| A suite the caller did not request (`test --host-only` leaves out the physical suite) is reported as `not_requested` and does not count toward the exit; a host-only result is labelled `unit`, records the host triple, and is generic-host unit evidence (x86_64 or arm64; D35), never card or integration evidence (SEAM-16 INV-EXT-68). A physical suite with no `D/runs` client in the build is `ERR_NOT_AVAILABLE`, so unsupported (22) | [PROPOSED] |
| A suite that executed no test is `NO DATA`, never `PASS` (SEAM-01 §3.20: `PASS` needs at least one assertion, and every assertion passed) | [PROPOSED] |
| Planned PDK interfaces missing in the actual build are reported `NOT_AVAILABLE` (`ERR_NOT_AVAILABLE`) | [ARCH] (DIST §3 L94) |
| `nv-stx-kms backup verify` (the service binary's local verb, SEAM-22 §3.21, SEAM-17 §3.21.3) exits 0 verified, 1 refused, 64 usage (any other flag, share flags included), 78 input unreadable | [PROPOSED] (#1619) |
| `nv-stx-kms backup export` (the service binary's local verb, SEAM-22 §3.21, SEAM-17 §3.21.3) exits 0 exported, 1 refused (`verdict=REFUSED reason=<kind>`), 64 usage (any other flag, or a share-looking argument), 78 an unreadable state directory, manifest or share descriptor, or an `--out` that exists or cannot be written, 70 a local failure (no locked memory, the clock) | [PROPOSED] (#1641) |

### 3.27 Error telemetry

Field and metric names are SEAM-18's (`nvstx.log.v1`, SEAM-18 §3.4; metric naming, SEAM-18 §3.11); values come
from this seam [PROPOSED].

| Item | Content | Tag |
|---|---|---|
| Structured log fields on every error | The `nvstx.log.v1` object `err`: `err.code` (registered code name), `err.kind` (`ErrorKind` public code, the architecture's "error category"), `err.retry` (`RetryClass` name), `err.effect`, `err.guard` and `err.origin` (Operator-audience values: kept in the stored record, removed when a record is rendered to a tenant or namespace audience); `attempt.retry` and `attempt.route` (u32 counts, when retried or re-routed); `idem_fp` (8-byte idempotency-key fingerprint as 16 lowercase hex, never the key) | [ARCH] error category in logs (MVP §16 L1089); names [PROPOSED] (SEAM-18 §3.4) |
| Audit | Every administrative mutation records idempotency/operation ID and outcome, including rejected privilege escalation | [ARCH] (ADMIN §3 L106) |
| Traces | Retries, reconciliations and background work are linked through restart, distinguishing uncommitted work, ambiguous responses and confirmed publication | [ARCH] (PDE §5 L121) |
| Metrics | Subsystem `err` (SEAM-18 §3.11), rows of `schemas/telemetry/metrics.v1.toml` with `owner_seam = SEAM-20`: `nvstx_err_errors_total{service,kind}`, `nvstx_err_retries_total{service,retry_class,profile}`, `nvstx_err_retry_budget_exhausted_total{service,profile}`, `nvstx_err_idempotent_replays_total{surface}`, `nvstx_err_reconciles_total{surface,result}`, `nvstx_err_deadline_exceeded_total{service,hop}`. `kind` is the closed 44-value `ErrorKind` registry (the row justifies more than 32 values, as `op` does); `retry_class` is the 7 `RetryClass` names (the registry-wide key `class` means `TrafficClass` and is not reused); `code` is never a label, per-code detail goes to logs; no namespace, key or object labels in shared metrics | [ARCH] bounded cardinality (MVP §16 L1195); no object names in shared feeds (MKT §12 L622); names [PROPOSED] |
| Transfer accounting | Completed retried transfer attempts count payload traffic again | [ARCH] (MVP §16 L1131) |
| Redaction | Secrets, keys, raw RDMA/lock capabilities never logged | [ARCH] (MVP §16 L1089) |

### 3.28 Failpoints for error paths

Error-path conformance uses named development failpoints that exercise real failures and affect only
resources the development session owns [ARCH] (MVP §20 L1536; PDE §6 L131). They are compiled only with a
`dev-failpoints` feature and armed only through the PDK fault API [PROPOSED]. Names follow SEAM-05 §3.29
(`<domain>.<step>.<point>`); this seam needs these [PROPOSED]:

| Failpoint | Purpose | Used by |
|---|---|---|
| `io.w6.before_commit`, `io.w6.after_commit_before_reply`, `io.mpu.complete.after_commit` (SEAM-05) | Crash before vs after commit | CT-ERR-19, CT-ERR-20 |
| `rpc.reconcile.drop_reply` | Lose the response after a permit | CT-ERR-19 |
| `mgt.journal.after_persist_before_reply` | Lose a management response after commit | CT-ERR-12 |
| `mgt.idempotency.store_fail` | Idempotency store unavailable | CT-ERR-13 |
| `mgt.journal.persist_fail` | Local persistence failure | CT-ERR-44 |
| `kms.unwrap.timeout`, `kms.lease.renew_fail` | KMS outage and lease expiry | CT-ERR-33 |
| `ffi.status.inject:<value>`, `ffi.throw`, `ffi.callback.panic` (SEAM-10 §3.19) | Native translation | CT-ERR-26 |
| `con.channel.drop_mid_op` | Channel loss during install/update | CT-ERR-31 |
| `ext.hook.timeout`, `ext.worker.kill`, `ext.outbox.duplicate` | Gate and job behaviour | CT-ERR-28..30 |
| `adm.admission.force_decline` | Overload path | CT-ERR-22 |
| `err.retry_budget.drain` | Budget exhaustion | CT-ERR-16 (unit), CT-ERR-22 |
| `tr.peer.unreachable`, `tr.permit.drop`, `tr.descriptor.expire` (SEAM-09 confirms the names) | Transport failure matrix | CT-ERR-48 |
| `md.catalog.unavailable` (SEAM-03 confirms the name) | Catalog domain unavailable while namespace authority stays healthy | CT-ERR-50 |

### 3.29 Defaults and limits summary

| Item | Value | Tag |
|---|---|---|
| `NvStxError` size | one pointer + discriminant (16 B on aarch64) | [PROPOSED] |
| Detail params per error | ≤ 16, ≤ 1 KiB rendered | [PROPOSED] |
| `ErrorStatus` encoded | ≤ 2 KiB | [PROPOSED] |
| S3 error document | ≤ 4 KiB | [PROPOSED] |
| Problem document | ≤ 16 KiB; `field_errors` ≤ 64; partial items inline ≤ 64 | [PROPOSED] |
| Idempotency key | 16-128 bytes `[A-Za-z0-9._~-]` | [PROPOSED] |
| Idempotency retention | 24 h (configurable 1 h-7 d) | [PROPOSED] (OD-ERR-06) |
| Stored replay body | Inline ≤ 16 KiB in CP-019 records and ≤ 1 KiB in the node journal; above that, digest + resource link | [PROPOSED] |
| Node-journal idempotency capacity | 1,024 records or 1 MiB, whichever first: a share of the 4 MiB host-journal budget (SEAM-19 §3.20, shared with NVP's ≤ 512 KiB, SEAM-26) inside the 16 MiB core-owned state budget [ARCH] (MVP §3 L197) | [PROPOSED] (OD-ERR-06) |
| Hop reserve | `clamp(5 %, 2 ms, 250 ms)`; `MIN_FORWARD` 10 ms; `MAX_WIRE_BUDGET` 900 s | [PROPOSED] |
| Retry budget | 10 % of first attempts + burst 10 | [PROPOSED] (OD-ERR-09) |
| Worker-selection alternates | 1 | [ARCH] (MVP §12 L896) |
| `Retry-After` | 1-3,600 s | [PROPOSED] |

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-ERR-01 | Error translation never publishes success: no error path yields `0`/`OK`/`2xx`, and the error renderer has no success branch | [ARCH] (MVP §4 L292; MVP §20 L1420; PDE §6 L129) | CT-ERR-04, CT-ERR-26 |
| INV-ERR-02 | Every error crossing a crate, process or wire boundary carries a registered `ErrorCode`; unregistered codes fail `codegen --check` | [ARCH] stable codes (ADMIN §3 L102); [PROPOSED] mechanism | CT-ERR-01, CT-ERR-02 |
| INV-ERR-03 | Code names, ordinals and kind numbers are append-only; a code's kind never changes; retired codes are never reused | [PROPOSED] | CT-ERR-01 |
| INV-ERR-04 | Every external error response (S3, management, PDK, channel) carries the request ID | [ARCH] (MVP §7 L508; ADMIN §3 L102; PDE §4 L91) | CT-ERR-04, CT-ERR-05 |
| INV-ERR-05 | Error details never contain foreign-scope names, IDs, counts or metadata, secrets, credentials or sensitive submitted values | [ARCH] (MVP §18 L1298; ADMIN §3 L102; ADMIN §9.2 L289; PCFG §4 L93; PCFG §5 L107) | CT-ERR-06, CT-ERR-07 |
| INV-ERR-06 | A foreign-scope rejection is indistinguishable (code, status, message, headers except request IDs) from the own-scope result for a non-existent identifier of the same type | [ARCH] no disclosure, no enumeration (MVP §18 L1298; ADMIN §3 L99); [PROPOSED] byte-identity | CT-ERR-07 |
| INV-ERR-07 | Pre-authentication errors expose only public login choices and never reveal whether a user exists | [ARCH] (ADMIN §3.1 L126) | CT-ERR-07 |
| INV-ERR-08 | "Not supported/not installed" and "installed but unavailable" are distinct kinds; neither returns success or empty data; an unsupported protocol operation never reports success | [ARCH] (ADMIN §1.1 L42; PDE §2 L33; COV §3 L83; CPD §2 L83) | CT-ERR-08, CT-ERR-09 |
| INV-ERR-09 | Unavailable authority never yields success, an empty tenant/object list, a node-local mutation or a node inventory presented as cluster inventory | [ARCH] (ADMIN §1.1 L34, L42; MKT §9 L283; PDE §2 L33; COV §3 L79) | CT-ERR-46 |
| INV-ERR-10 | A missing or failed selected provider, plugin, decoder, codec or key yields an explicit error; never raw reinterpretation, `none`, a weaker profile, another provider or skipped protection | [ARCH] (MVP §9 L605; §10 L619, L635, L659; §11 L756; §18 L1337, L1342; §20 L1448, L1460; MKT §1 L48; MKT §9 L418, L427; CPD §1 L55; CPD §6 L275; ADMIN §5 L180) | CT-ERR-10 |
| INV-ERR-11 | Metadata quorum loss, expired key leases and loss of namespace authority never trigger routing, cache or local-state fallback | [ARCH] (MVP §12 L886, L969; §6 L500) | CT-ERR-36 |
| INV-ERR-12 | No automatic retry, failover, proxy path or resumption weakens the required security, inspection or transport profile; accelerated-required paths fail rather than fall back; a CPU fallback for acceleration exists only as a declared profile; a required-inspection policy never succeeds over an uninspected RDMA path | [ARCH] (MVP §10 L730, L740; §12 L876, L958; MKT §9 L414; NVI §2 NVI-13 L97; NVI §5 L154; CONF §1 L15; CONF §12 L435) | CT-ERR-33, CT-ERR-15, CT-ERR-51 |
| INV-ERR-13 | An ambiguous outcome is reconciled by identity before any replay; `effect = unknown` always carries a `ReconcileRef`; `NotCommitted` only after fencing | [ARCH] (MVP §9 L597; §12 L954, L971; PDE §5 L115); [PROPOSED] fencing rule | CT-ERR-19, CT-ERR-15 |
| INV-ERR-14 | No client tool (nv-stxctl, nv-stx-plugin, PDK MCP, console) reports a missing response as success or reissues a committed mutation blindly | [ARCH] (PCFG §7 L199; DIST §2.2 L71) | CT-ERR-34 |
| INV-ERR-15 | After response bytes start, an error aborts the response; no other version is spliced, no success header is turned into a denial | [ARCH] (MVP §12 L971; MKT §8 L275) | CT-ERR-21 |
| INV-ERR-16 | Worker reselection happens only before payload execution, with at most one other eligible candidate for admission declines | [ARCH] (MVP §12 L896, L910, L971) | CT-ERR-38 |
| INV-ERR-17 | After RDMA starts, no retry into an overlapping client descriptor until the previous DMA completed or was fenced; a failed ingress is not assumed to have cancelled a remote DMA | [ARCH] (MVP §12 L971) | CT-ERR-18 |
| INV-ERR-18 | Deadline expiry and cancellation are requests, not completion: buffers stay held until DMA completes or is fenced; timeouts never extend leases or admissions; a timed-out probe never deletes data or rewrites membership | [ARCH] (MVP §3 L278; §12 L936; §20 L1524; MKT §5 L188) | CT-ERR-18 |
| INV-ERR-19 | Deadlines cross process boundaries only as relative budgets; no deadline compares wall-clock times between nodes | [PROPOSED] | CT-ERR-17 |
| INV-ERR-20 | Every retry loop is bounded by attempts, deadline and retry budget and uses jittered backoff; reconnect loops use bounded backoff | [ARCH] bounded retries/backoff (MVP §3 L189; §15 L1023; §16 L1173; §18 L1307); [PROPOSED] budget | CT-ERR-16, CT-ERR-39 |
| INV-ERR-21 | Each failure is retried by exactly one layer (§3.10 ownership table) | [PROPOSED] | CT-ERR-15 |
| INV-ERR-22 | Overload produces a clear retryable error before memory exhaustion; reserves for quorum, repair, audit, control and diagnosis stay available | [ARCH] (MVP §18 L1237; §3 L204) | CT-ERR-22 |
| INV-ERR-23 | Exhausted reserves or failed local persistence make affected mutations fail explicitly while read-only diagnostics remain | [ARCH] (MVP §3 L206; ADMIN §1.1 L36; MVP §20 L1418; MVP §16 L1195) | CT-ERR-43, CT-ERR-44 |
| INV-ERR-24 | A management idempotency record binds actor scope, target, operation and body; a repeat recovers the same result; a changed body conflicts and is never executed. (0.26) On a secret-bearing route a secret input left out of `body_digest` is checked on replay against the owner's stored verifier, and a mismatch conflicts the same way (§3.16) | [ARCH] (ADMIN §3 L100; MKT §9 L302) | CT-ERR-11, CT-ERR-14 |
| INV-ERR-25 | Mutation, outcome, audit/outbox transition and idempotency record are persisted atomically before acknowledgement | [ARCH] outcome and audit/outbox persisted before acknowledgement (ADMIN §3 L100; PCFG §3 L74); [PROPOSED] idempotency record in the same atomic step | CT-ERR-12 |
| INV-ERR-26 | Long work returns `202` with an operation ID; acceptance is never reported as completion; cancellation of committed work never implies rollback | [ARCH] (ADMIN §3 L101; DIST §5 L138) | CT-ERR-31, CT-ERR-34 |
| INV-ERR-27 | Multi-item operations report per-item outcomes; one failure never invents all-or-nothing success; overall success requires zero failed and zero indeterminate items | [ARCH] (MVP §7 L522; CPD §3 L111; COV §4 L103) | CT-ERR-24, CT-ERR-25 |
| INV-ERR-28 | Event and outbox delivery is at least once; consumers deduplicate by stable scoped IDs; an event ID is never a grant | [ARCH] (MVP §14 L1005; §20 L1509; FPC §4.1 L60) | CT-ERR-30 |
| INV-ERR-29 | Job idempotence is keyed by (namespace, binding generation, source version, processing revision, output action); a recorded result permits retry without republishing; non-idempotent sinks end `indeterminate` until reconciled | [ARCH] (MKT §10 L499; MKT §16 L716) | CT-ERR-29 |
| INV-ERR-30 | Required gates never fail open on reject, indeterminate, error, timeout or missing runtime; optional observers' skip-on-timeout grants no permission | [ARCH] (MKT §6 L226; CONF §14 C3 L557) | CT-ERR-28 |
| INV-ERR-31 | Native status `0` is the only success; unknown status values are errors; exceptions never cross the ABI | [ARCH] (MVP §4 L292); [PROPOSED] unknown mapping | CT-ERR-26 |
| INV-ERR-32 | No Rust panic unwinds into native code; `catch_unwind` is used only where unwinding and safe recovery are supported; a contained panic in a request task becomes `ERR_PANIC_CONTAINED` with no success; a panic inside a fail-stop scope aborts before unwinding | [ARCH] (MVP §4 L292); [PROPOSED] mechanism (SEAM-01 §3.12) | CT-ERR-27, CT-ERR-26 |
| INV-ERR-33 | Enrollment and channel retries never duplicate registration, reset claim state or reset revocation floors | [ARCH] (MVP §15 L1023; DIST §3 L87; DIST §4 L123) | CT-ERR-31, CT-ERR-32 |
| INV-ERR-34 | A started vendor/platform operation that times out is reconciled with its owner and never repeated | [ARCH] (ADMIN §9.7 L366; NVI §2 NVI-16 L119) | CT-ERR-47 |
| INV-ERR-35 | Every rejection by a guard records the guard ID in scoped trace/audit so negative tests can prove the intended guard fired | [ARCH] (MVP §18 L1291; CHECK §H3 L74); [PROPOSED] mechanism | CT-ERR-35 |
| INV-ERR-36 | Run outcomes keep product failure, harness failure, unsupported and NO DATA separate; a reproducible product fault is never relabelled harness breakage; unsupported is never a passing placeholder | [ARCH] (MVP §18 L1289; PDE §6 L129, L133; MVP §20 L1536; CHECK §H3 L78) | CT-ERR-35 |
| INV-ERR-37 | Every error log carries the error category (kind) and code; retries and reconciliations are linked in traces | [ARCH] (MVP §16 L1089; PDE §5 L121) | CT-ERR-41 |
| INV-ERR-38 | A request beyond a documented protocol limit gets a precise error, never truncation, overflow or partial success | [ARCH] (MVP §8 L584) | CT-ERR-04 |
| INV-ERR-39 | External billing outages never become synchronous S3 or key-release dependencies, never invent usage and never discard accounting records | [ARCH] (MVP §15 L1067; CPD §6 L269) | CT-ERR-09 |
| INV-ERR-40 | Unknown required profiles, capabilities, fields or descriptor forms are rejected, never stripped or downgraded | [ARCH] (MVP §4 L333; §13 L991) | CT-ERR-45 |
| INV-ERR-41 | Known revocation stops new grants immediately; a stale cache refreshes or rejects and never bypasses a newly enabled gate | [ARCH] (MVP §3 L278; MKT §16 L716) | CT-ERR-33 |
| INV-ERR-42 | Expired snapshots or reader leases fail explicitly; never partial, mixed-time or silently newer results | [ARCH] (MVP §6 L405; §18 L1339; CPD §3 L105) | CT-ERR-46 |
| INV-ERR-43 | A committed desired configuration is never silently reverted and a failed rollout is never reported as successful | [ARCH] (PCFG §4 L95; ADMIN §3 L103) | CT-ERR-42 |
| INV-ERR-44 | Missing required audit or validation evidence prevents success | [ARCH] (MVP §12 L854) | CT-ERR-43 |
| INV-ERR-45 | An idempotent replay re-checks that the actor may still read the recorded result | [PROPOSED] | CT-ERR-11 |
| INV-ERR-46 | Plugins cannot emit kernel-only kinds or a committed effect for core state; plugin error details are own-scope data | [ARCH] plugin errors are private outputs (MKT §14 L675); [PROPOSED] restriction | CT-ERR-28 |
| INV-ERR-47 | Missing, inconsistent or stale namespace ownership causes rejection (rendered through the concealment table), never best-effort filtering; namespace IDs are never reassigned after deletion | [ARCH] (MVP §6 L413) | CT-ERR-50 |
| INV-ERR-48 | During catalog unavailability only operations using a still-valid signed routing/configuration generation and a healthy namespace authority continue; membership, budget allocation and placement changes fail explicitly | [ARCH] (MVP §6 L426) | CT-ERR-50 |
| INV-ERR-49 | Development-mode entry is refused while production/customer roles, active work, attached customer data or unsafe outstanding DMA remain; nothing is discarded or migrated automatically | [ARCH] (PDE §3 L58; MVP §3 L252) | CT-ERR-49 |
| INV-ERR-50 | Unsatisfiable protection is an admission failure or a paused write, never a weaker durability: strict copies pause after node loss, required racks/capacity missing rejects new protected allocation or reports under-protection, high-water marks reject writes before repair ability is lost | [ARCH] (MVP §5 L369; §11 L764, L770, L808; §12 L914) | CT-ERR-52 |
| INV-ERR-51 | Crash states are explicit and recovery never exposes a partial object | [ARCH] (MVP §9 L601) | CT-ERR-20 |

## 5 Versioning and compatibility

| Rule | Tag |
|---|---|
| `crates/nv-stx-errors` exports `pub const SEAM_VERSION: &str = "0.1";` equal to this document's version | [PROPOSED] (brief §4) |
| Schema files follow SEAM-01 naming (`<name>.v<major>.<ext>`) and declare `x-nv-stx-seam = "SEAM-20"` | [PROPOSED] (SEAM-01 §3.18) |
| Adding a code is a minor change; changing a code's kind, removing a code or reusing an ordinal is forbidden (retire and add) | [PROPOSED] |
| Adding an `ErrorKind` is a minor change that requires a row in every mapping table (S3, problem, RPC, CLI) in the same change; old peers classify the unknown kind as `internal`/`no` and old management clients treat an unknown `code` by HTTP status class | [PROPOSED] |
| The management `code` vocabulary is stable for the life of the `/v1` API; OpenAPI declares it as an open enum with documented fallback by status class | [PROPOSED] |
| Changing a kind's S3 mapping changes client-visible behaviour: it is a compatibility-manifest change under SEAM-07 and is re-run against the client matrix | [PROPOSED] |
| Older nodes reject unknown required profiles or capabilities rather than strip fields or select weaker implementations; staged rollout of record/RPC versions is permitted | [ARCH] (MVP §4 L333; CONF §1.3 L74) |
| A receiver that does not know a code uses the wire kind/retry/effect (§3.22); this lets a newer peer add codes without a lock-step upgrade | [PROPOSED] |
| Plugin changes follow the warning-only rule: no historical compatibility machinery for plugin error codes; missing or incompatible implementations, providers, keys or state surface as ordinary explicit errors, with no legacy implementations, compatibility scans or automatic migration/rollback | [ARCH] (MVP §20 L1458-L1460; MVP §18 L1337; MKT §9 L479; CONF §15.3 L637) |
| Every advertised operation ships with documented state/error behaviour; an API release gate needs complete error/recovery and conformance evidence for each advertised capability, and per-feature gates enumerate failure/cancellation behaviour | [ARCH] (COV §5 L150; COV §10 L247; COV §11 L251; CONF preamble L11) |
| M0 freezes the configuration route/error schemas together with this seam's registry | [ARCH] (PCFG §7 L203) |
| The plugin SDK's error types are generated from registry entries with `sdk = true` and follow the SDK version policy | [ARCH] stable errors and SDK version policy (MKT §11 L592); [PROPOSED] generation |
| Future features advertise unsupported until their phase ships; the error contract of each new API is frozen with it | [ARCH] (MKT intro L7; COV §6 L155; COV §3 L73) |
| Confidential-layer codes use domain bytes `0x70`-`0x7E` and kinds 512-1023; a feature unsupported under a stronger profile fails explicitly instead of using a weaker path | [ARCH] (FUTURE-FEATURES L208; CONF §1 L19); [PROPOSED] ranges |

## 6 Failure semantics

This section covers failures of the error machinery itself; the error behaviour of every other seam is the
content of §3.

| Failure | Behaviour | Code | Tag |
|---|---|---|---|
| Renderer cannot render a code's template (bug, missing param) | Render the kind's fixed title and status with the request ID; log `ERR_INTERNAL` with the original code | original code + `ERR_INTERNAL` log | [PROPOSED] |
| Rendered detail exceeds its size cap | Drop params from the end; keep code, kind, request ID | — | [PROPOSED] |
| Panic while building or rendering an error | Contained like any request-task panic → `500`/`internal`; never a success | `ERR_PANIC_CONTAINED` | [ARCH] (MVP §4 L292) |
| Peer sends an undecodable `ErrorStatus` | Treat as `protocol_violation`; for a mutation the effect is `unknown` and reconciliation follows | `ERR_MALFORMED_MESSAGE` | [PROPOSED] |
| Idempotency store unavailable | Reject the mutation without executing it | `ERR_IDEMPOTENCY_STORE_UNAVAILABLE` | [PROPOSED] (ADMIN §1.1 L36) |
| Idempotency record found in `Accepted` state but the operation record is missing (corruption) | `outcome_unknown` with the operation reference; never re-execute; integrity alarm | `ERR_OUTCOME_UNKNOWN` | [PROPOSED] |
| Retry budget exhausted | Surface the original error with `retry_budget_exhausted` | original | [PROPOSED] |
| Deadline already expired on arrival | Reject before work with `effect = none` | `ERR_DEADLINE_TOO_SHORT` | [PROPOSED] |
| Monotonic clock jump (suspend/resume) | Deadlines compare monotonic instants only; a resumed process re-reads remaining budgets from callers, never from wall clock | — | [PROPOSED] |
| Unqualified wall clock (fsp01 after reboot) | Idempotency retention expiry and `Retry-After` arithmetic do not depend on it; expiry waits | — | [PROPOSED] (NVI §2 NVI-08 L67) |
| Reconciler unavailable within its deadline | `StillUnknown` → `outcome_unknown` to the caller; never success | `ERR_OUTCOME_UNKNOWN` | [ARCH] (MVP §9 L597) |
| Process crash after commit, before response | Client sees transport loss; a retry reconciles (S3) or replays the idempotency record (management) | — | [ARCH] (PDE §6 L131; ADMIN §3 L100) |

## 7 Security and isolation

| Rule | Tag |
|---|---|
| Errors, counts, cursors, continuation tokens and operation results enforce the same scope as ordinary reads; an operation ID never grants access to another scope | [ARCH] (ADMIN §3 L99; MKT §9 L294; MVP §15 L1047) |
| Cross-namespace attempts on GET/HEAD/LIST/search, COPY, upload-part-copy, bulk jobs, ACLs, locks and management endpoints fail without disclosing foreign names, contents or metadata | [ARCH] (MVP §18 L1298) |
| No list count, cursor, error, log or billing export leaks another scope's private data; each denied case has a permitted same-resource control | [ARCH] (CPD §6 L269; MKT §17 L762) |
| Secrets never appear in errors, traces, audit, schema defaults, validation diffs or dynamic-choice dependencies | [ARCH] (PCFG §5 L107) |
| Authentication errors do not reveal whether an account exists; provider failure never falls back to a same-named local account | [ARCH] (ADMIN §3.1 L118, L126) |
| Guard IDs, origins, node names and vendor codes are operator-audience data; they never reach S3 clients or tenant management callers | [PROPOSED] |
| Idempotency keys are bearer-like correlation values: logged only as 8-byte fingerprints; records are scoped per actor; a replay re-checks authorization (INV-ERR-45) | [PROPOSED] |
| An event ID or reconcile reference is an idempotency/correlation key, never a grant to read or export data | [ARCH] (FPC §4.1 L60) |
| Retry and failover never weaken namespace security profile, key-transport profile, inspection or confidential execution; unavailable mandatory accelerated or confidential transport causes rejection or queueing | [ARCH] (MVP §10 L730; MKT §9 L414; NVI §5 L154; CONF §7 L314; FUTURE-AI-DATA-CENTER-PLAN §3 L51) |
| HTTP inspection does not cover direct RDMA payloads: a required-inspection policy selects a qualified covered path or rejects the operation/profile (`TR_INSPECTION_NOT_COVERED`); a security finding may add a scoped denial but never supplies an object grant | [ARCH] (MVP §12 L876; NVI §5 L154) |
| A CPU fallback for RDMA/acceleration exists only as a declared profile; every shipped confidential profile has complete plaintext-path coverage and no silent fallback | [ARCH] (CONF §12 L435; CONF §14 C8 L607) |
| A profile requiring fresh security approval stops affected operations when freshness expires; it never downgrades to uninspected access | [ARCH] (NVI §4 L148) |
| Key/evidence/collateral expiry may intentionally deny service; availability loss is quantified, never masked by an insecure grace period | [ARCH] (CONF §12 L428; CONF §13.3 L505) |
| A malicious or failing worker produces detection or unavailability, not disclosure | [ARCH] (CONF §5.2 L200) |
| Development mode never waives these rules; development admission never manufactures production device evidence | [ARCH] (MKT §11 L553; PDE §5 L119) |

## 8 Performance and resource budgets

All numbers are [PROPOSED] engineering targets, not measurements: the architecture's own numbers are "proposed engineering acceptance criteria, not achieved benchmarks" (MVP §1 L50).

| Item | Budget | Reason |
|---|---|---|
| Error construction on hot paths (`overloaded`, `deadline_exceeded`, `unsupported_feature`, `not_found`) | Zero heap allocation (`Repr::Static`) | Overload must not allocate per rejected request (MVP §18 L1237) |
| `Result<T, NvStxError>` overhead | One pointer-sized error | Hot loops in transport and object I/O |
| Registry lookups (`kind()`, templates) | Constant-time table index by (domain, ordinal) | Generated arrays |
| Rendering | Lazy, only at the boundary and only for the chosen audience | Avoid formatting errors that are retried internally |
| `ErrorStatus` on the wire | ≤ 2 KiB | RPC frame budgets (SEAM-08) |
| Idempotency check | One point read in the same transaction as the mutation (CP-019) or one journal lookup | ADMIN §3 L100 |
| Idempotency storage | 24 h retention; node journal ≤ 1 MiB / 1,024 records, inline replay bodies ≤ 1 KiB | A share of SEAM-19's 4 MiB host-journal budget inside the 16 MiB core-state budget (SEAM-19 §3.20; MVP §3 L197; bounded journal, ADMIN §1.1 L36) |
| Retry amplification | ≤ 10 % extra attempts per (service, downstream) plus burst 10 | Prevent retry storms under partial outage |
| Reconnect storms | Jittered backoff (full jitter unless the profile says otherwise) with caps of §3.12; 64-node fleet staggering | MVP §16 L1173; MVP §10 L740 |
| Metrics cardinality | `service × kind` (44 kinds); `code` is not a label; no namespace/object labels | MVP §16 L1195 |

## 9 Stage applicability

| Stage | Frozen / built / qualified for ERR | On the single fsp01 BF3 (brief §6) | Needs more hardware or other evidence |
|---|---|---|---|
| M0 | Freeze the `nv-stx-errors` contract at this document's version: `ErrorKind` table, `RetryClass`, `Effect`, `ErrorCode` layout and domain table, registry fragment schema, `ERR_*` codes, final classification of neighbour codes (§3.6), `ErrorStatus` proto, problem document schema, S3/management/RPC/FFI/CLI mapping tables, idempotency binding digest and record semantics, deadline representation and propagation, backoff profiles and retry budget; golden fixtures; resolve the open decisions OD-ERR-01..06 and OD-ERR-08..18 (OD-ERR-07 and OD-ERR-19 are decided). These are part of "Section 4 extension contracts and initial versioned record/RPC/profile schemas" and "reviewed interface/schema ownership" (MVP §21 L1570); the configuration route/error schemas freeze in the same stage (PCFG §7 L203). Zero-plugin management, including its explicit unavailable errors, is an M0 foundation (CPD §6 L253) | Unit and golden tests built off card for `aarch64-unknown-linux-gnu` (glibc 2.35) and run on the card; deadline arithmetic exercised with the card's unsynced clock (> 1 year behind after reboot); zero-plugin host error surface (`feature_not_installed`, management-ready/data-unavailable) on the real card | BF4 half of the M0 evidence (MVP §21 L1570 requires both BF3 and BF4 development targets; no BF4 is available). Off-card: S3 client SDK retry behaviour for `409 OperationAborted`, `503 SlowDown`, `500` (SEAM-07 client matrix); pinned TiKV Rust client error variants classified for CP-019 (qualify in M0, MVP §6 L395) |
| DEV-0 | Zero-plugin host returns `feature_not_installed` / `provider_unavailable` / `dependency_unavailable`, never empty success (MKT §17 L769 acceptance shape); management idempotency in the host journal; `MGT_LOCAL_PERSIST_FAILED`; real CP-014/019/021/013/018/023 slices for raw object operations and restart recovery (MVP §21 L1560; PDE §7 L145) map `PF_*`/`MD_*`/`IO_*`/`LK_*` into S3 and problem documents; crash before/after commit; metadata failure leaves host inventory/configuration/diagnostics usable and never yields an empty tenant result (PCFG §7 L212) [PROPOSED test selection] | All of it, with the XFS data disk labelled development-only: `/mnt/kingston1tb` is the fsp01 host's NVMe exported over NVMe-oF/RDMA, which does not meet MVP §1 constraint 3 (L48), so no durability claim is made from it (brief §6); stopping the single TiKV/PD member exercises the "metadata unavailable" path (`MD_QUORUM_UNAVAILABLE`), not minority-partition behaviour of a 3-voter group; fault runs carry a `card-guard` heartbeat timeout and pull back only on a throttle signal (D25) | A DPU-owned data disk for durability claims (MVP §1 L48); 3-voter quorum behaviour (DEV-4) |
| DEV-1 | nv-stxctl exit codes and problem rendering; console/CLI/MCP error parity; reconnect reconciliation of channel operations and core updates (DIST §2.2 L71); failpoints for publication-phase crashes (PDE §6 L131); deadline propagation lb→storage over local IPC; `SlowDown` under forced admission decline; traces linking retries (PDE §5 L121); SSH/OS recovery of a stopped core (MVP §21 L1561; PDE §7 L146) | Yes, including SSH/OS recovery of a stopped core and reconnect; same-card local IPC only (it does not prove remote RDMA, PDE §2 L45) | — |
| DEV-2 | Hook outcomes (CP-007 validator: reject/indeterminate/error/timeout), job retry and dead-letter, idempotent derived outputs (CP-008), plugin-declared error codes through the public SDK; the agent diagnoses an injected failure by its code and guard (MVP §21 L1562; PDE §7 L147) | Yes | — |
| DEV-3 | CP-003 bulk partial outcomes; CP-001 duplicate/out-of-order delivery; CP-005 backup reconnect/receipt rules; CP-023 metering dedupe and unavailable reporting; selected-but-missing transforms; KMS `key_unavailable` with a colocated development KMS process, which is a development boundary only (MVP §3 L224, L236; §10 L674) (MVP §21 L1563; PDE §7 L148) | Yes, single node; colocated KMS gives real key-protocol semantics but one trusted OS/failure domain | Dedicated KMS cards for KMS-boundary and KMS-quorum claims |
| DEV-4 | Multi-card: one-alternate reselection across nodes, LB member loss behind HAProxy with client retry, remote RDMA failure and fencing, 3-voter quorum loss, cross-node reconciliation, verifier/admission expiry fencing, catalog-domain loss (MVP §21 L1564; PDE §7 L149) | Not provable on one card: one BF3, uplinks `p0`/`p1` cabled port-to-port with no switch, no independent failure domains, no BF4; "remote RDMA, multi-node quorum and rack-failure claims require actual additional cards, fabric and failure domains" (MVP §3 L254) | ≥ 3 independent BF3/BF4 nodes, a switch fabric and an HAProxy tier |
| M1 | All M1 surfaces conform: COV's ETag/idempotency/replay, status and cancellation under failure, and "no quorum / provider unavailable / lost device / unavailable external dependency" recovery distinctions (COV §3 L91); ambiguous-commit reconciliation, conflict retry and pessimistic lock cleanup on the pinned TiKV client (MVP §6 L395; §18 L1339); administrative acceptance incl. idempotency under failover (MVP §18 L1344) and the Administrative API/CP-023 exit (no scope/cursor/error leakage, ETag/idempotent mutations, replay-safe metering; MKT §16 L726); configuration acceptance 5-6 (stale schema/ETag conflicts, idempotent retries, failover, explicit missing dynamic dependencies; PCFG §7 L211-L212); FFI exception/panic injection (MVP §18 L1333); key outage, crash recovery and unknown-security-profile rejection (MVP §21 L1571) | BF3 half of the mandatory combined single-node development profile only (MVP §21 L1571, L1580); no HA, multi-node or BF4 claim | BF4 single-node development target; 3-4-node BF4 replicated storage; 1+1 ingress behind HAProxy; dedicated KMS cards |
| M2 | Direct cuObject/NIXL failure paths with no HTTP fallback for accelerated-required profiles (NVI §2 NVI-13 L97); EC reconstruction integrity errors; PQ KMS retries without downgrade; continuous backup retry and checkpoint receipts; required-inspection rejection on RDMA paths (MVP §12 L876) (MVP §21 L1572) | Functional regression of the same-card paths only; prior lab evidence ran `libcuobjserver` with a GPU-less verbs client (brief §6), which is not a client-RDMA qualification | Multi-node with RDMA fabric, GPU clients, dedicated KMS cards |
| M3 | Retry and reconnect storms at 8-64 nodes, rolling upgrades with mixed registry minors (unknown-code handling), sustained-load soak of error paths (MVP §21 L1573) | BF3 development results reported separately (MVP §21 L1573) | 64-node BF4 deployment |

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-ERR-01 | Registry lint: unique names/ordinals, prefix matches domain byte, every entry declares a valid `kind` and a `RetryClass` `retry` (§3.6), `http` overrides only from the §3.21 approved list (read from this document; the row's kind and status; an approved code must declare it), default retry ∈ `retry_allowed`, `effect=unknown` codes declare a reconcile kind, params registered, no retired ordinal reused; 0.24: `s3` overrides only as a SEAM-07 §3.23 catalogue code (read from that document) of status 400-599 whose kind column lists the code's kind, never the kind default, never on a concealed code, and `s3-mapping.v1.toml` rows only as catalogue codes with their catalogue status (`ct_err_01_s3_override_only_from_the_catalogue`, `ct_err_01_s3_mapping_rules`, `ct_err_01_reads_the_s3_catalogue`) | unit |
| CT-ERR-02 | `cargo xtask codegen --check`: generated tables and constants equal the fragments | unit |
| CT-ERR-03 | `ErrorStatus` golden encodings; decoding rules of §3.22 (unknown code with known kind, unknown kind, oversize, missing reconcile, `FAILED` without `ErrorStatus`); every `FAILED` kind round-trips and none decodes as `INTERNAL`. 0.14: fixtures `schemas/errors/fixtures/error-status.v1/` from the independent `tools/fixture-ref/error_status.py`; tests `ct_err_03_error_status_golden` (re-encode byte-exact, classification equals the reference) and the `map::rpc` unit tests (each rule with both halves) | golden-fixture + unit |
| CT-ERR-04 | Every kind and every per-code override renders the expected S3 code/status/XML; HEAD has no body; no `2xx` from any error; protocol-limit errors are precise. 0.24, the mapping half: `ct_err_04_s3_overrides` (every code SEAM-07 §3.23 or SEAM-14 §6 documents renders that owner's code, and `s3-mapping.v1.toml` equals §3.20, each read from its document) and the `map::s3` unit tests (`not_found` by resource, `Service` → `InternalError` 500, concealed codes render as their own-scope kind, no status below 400). The XML and HEAD halves are the renderer's (SEAM-07, C2) | golden-fixture + unit |
| CT-ERR-05 | Problem documents validate against `problem.v1.schema.json`; operator-only members absent for tenant audiences; request ID present; `status` is the §3.21 approved per-code override of a registered `detail_code`, otherwise the `code` kind's status (`StatusMismatch`) | golden-fixture |
| CT-ERR-06 | Redaction property test: `OwnScope` params dropped for foreign scopes, `Operator` params never rendered to S3/tenant audiences, unregistered params impossible | unit |
| CT-ERR-07 | Two namespaces with identical bucket names: foreign upload IDs, version IDs, continuation tokens, lock tokens, operation IDs and capabilities produce responses byte-identical (except request IDs) to own-scope unknown identifiers; pre-auth errors reveal no user existence; each paired with a permitted control | real-card |
| CT-ERR-08 | Zero-plugin host: CP-021/CP-023 functions return `feature_not_installed`; management ready, data not ready; no empty tenant/object lists | real-card |
| CT-ERR-09 | `provider_unavailable` (kill a configured provider) vs `dependency_unavailable` (stop the development KMS process, IdP or billing export target) vs `quorum_unavailable` (stop TiKV/PD) are distinct; billing outage does not affect S3 | real-card |
| CT-ERR-10 | Selected-but-missing compression/encryption/dedup provider → explicit `plugin_missing`, never raw or `none`; unselected installed transforms do not block readiness | real-card |
| CT-ERR-11 | Idempotency: same key+body replays (with `Idempotent-Replayed`), changed body → `409` (0.26: on a secret-bearing route also a changed secret input, checked against the stored verifier, with no status or `resource_id` shown), other actor same key → independent, concurrent duplicates → one execution, revoked actor replay → `permission_denied` | unit + real-card |
| CT-ERR-12 | Failpoint `mgt.journal.after_persist_before_reply`; nv-stxctl retry with the same key gets the original result; exactly one effect and one mutation audit record | real-card |
| CT-ERR-13 | Failpoint `mgt.idempotency.store_fail`: mutation rejected and not executed | real-card |
| CT-ERR-14 | Binding digest golden vectors (JCS canonicalisation, field order, optional fields, non-JSON bodies) | golden-fixture |
| CT-ERR-15 | Exhaustive `decide()` table over effect × phase × kind × retry × idempotence; property: never reselect after execution start, never fall back on security kinds, never retry `committed`; named case: `AUZ_CAPABILITY_INVALID` (`permission_denied`, `refresh`) at `phase ≤ Dispatched` yields exactly one `RefreshThenRetry`, then `Surface`, while `RPC_CAPABILITY_INVALID` yields `Surface` | unit |
| CT-ERR-16 | Backoff bounds for `Jitter::Full` and `Jitter::Proportional`, deadline clamp, retry budget deposit/spend/exhaustion; every §3.12 profile row equals the owning seam's cited value | unit |
| CT-ERR-17 | lb→storage deadline propagation over local IPC with the card clock skewed by more than a year: no premature expiry, no unbounded wait | real-card |
| CT-ERR-18 | Deadline expiry and client disconnect during a transfer: cancel requested, buffers not reused until completion/fence (with SEAM-09) | real-card |
| CT-ERR-19 | Ambiguous PUT (`rpc.reconcile.drop_reply`, `io.w6.after_commit_before_reply`): reconcile yields exactly one outcome; no success without `Committed`; client retry never duplicates the same commit | real-card |
| CT-ERR-20 | Crash after persistence before commit vs after commit before response, both via real S3 (PDE §6 L131) | real-card |
| CT-ERR-21 | Source failure after response bytes started: connection aborted, no error XML appended, no other version spliced | real-card |
| CT-ERR-22 | Forced admission decline and memory pressure: `503 SlowDown` with `Retry-After`; RSS within the preset; diagnostics and recovery paths still served | real-card |
| CT-ERR-23 | Writer lock held by another session: `409 OperationAborted` with `Retry-After`; owner succeeds | real-card |
| CT-ERR-24 | DeleteObjects with mixed retention/authorization outcomes returns `200` with per-key errors; idempotent retry | real-card |
| CT-ERR-25 | CP-003 bulk job with mixed per-object outcomes: per-object results with retry/indeterminate counts; the terminal error has `effect = partial` and a `partial` summary whose `succeeded`/`failed`/`indeterminate` counts match the per-object results; never reported as `succeeded` | real-card |
| CT-ERR-26 | Every `nvstx_status_t` value plus an unknown value maps per §3.23; injected C++ exception and recoverable Rust callback panic give bounded errors, no ABI unwind, no false publication, no early buffer reuse; paired with a successful transfer (MVP §18 L1333) | unit (shim sanitizers) + real-card |
| CT-ERR-27 | Panic in a request task → `500 InternalError`, process survives; panic in a fail-stop scope → abort and supervised restart | unit + real-card |
| CT-ERR-28 | CP-007 required gate returning reject, indeterminate, error, timeout and missing runtime: never released; optional observer skip-on-timeout recorded, no permission granted; plugin cannot emit kernel-only kinds | real-card |
| CT-ERR-29 | Job with SEAM-16 `failure_policy = retry-then-dead-letter`: retries follow profile `ext.job` and end in `EXT_JOB_DEAD_LETTER`; worker killed mid-job → lease expiry, idempotent retry, no duplicate derived output; non-idempotent sink ends `indeterminate`; a `best-effort` hook failure is dropped and counted with no error | real-card |
| CT-ERR-30 | Duplicate and out-of-order outbox delivery (`ext.outbox.duplicate`): consumer applies once | real-card |
| CT-ERR-31 | Channel drop mid-install and mid-core-update: reconnect resumes by operation ID and digest; no duplicate install; CLI reports outcome unknown then the reconciled result | real-card |
| CT-ERR-32 | Interrupted enrollment: no duplicate registration, claim and revocation floors unchanged | real-card |
| CT-ERR-33 | KMS outage: raw-object I/O unaffected; key-requiring operations `key_unavailable`; cached lease honoured only until expiry; retries never extend leases or weaken the profile; revocation stops new grants immediately | real-card (colocated dev), multi-card (M1) |
| CT-ERR-34 | nv-stxctl exit codes for each kind; a dropped response to a mutation exits 12, never 0; `--no-wait` exits 17 | unit + real-card |
| CT-ERR-35 | Negative tests: the guard recorded in the trace for the rejected request equals `expected_guard`; a rejection by an earlier guard makes the assertion `NO DATA`; product failures stay product failures on rerun | unit (testkit) + real-card |
| CT-ERR-36 | Metadata quorum loss with three voters: mutations `503`, reads needing fresh authorization fail, no fallback to caches or the host journal | multi-card |
| CT-ERR-37 | nv-stx-lb member killed mid-request behind HAProxy: client retry served elsewhere; committed upload identity resolved; no inherited TLS, permit or registered memory | multi-card |
| CT-ERR-38 | Cross-node selection: at most one alternate, route attempt IDs, no forwarding loops, no duplicate dispatch | multi-card |
| CT-ERR-39 | Reconnect storm across the fleet (console, telemetry, KMS renewals): bounded backoff, no handshake storm | multi-card (M3) |
| CT-ERR-40 | Mixed registry minors during rolling upgrade: newer codes classified by wire kind on older nodes; unknown required features rejected | golden-fixture + multi-card |
| CT-ERR-41 | Every error log record has `err.kind` and `err.code` (SEAM-18 `nvstx.log.v1`); `err.guard`/`err.origin` absent from tenant/namespace renderings; `nvstx_err_*` label sets bounded, no `code` label; no namespace/object labels | unit + real-card |
| CT-ERR-42 | Config PATCH with invalid values (batch size 3.5, threshold 0.83, mode `turbo`, allocation above the tenant ceiling; PCFG §6 L189) gives identical field errors via console, CLI and direct API, with no echo of secrets; stale schema/ETag conflicts and idempotent retries behave per §3.16 (PCFG §7 L211); failed rollout reported as failed | real-card |
| CT-ERR-43 | Audit reserve fill: audited mutations rejected explicitly; permitted reads and administrator recovery continue | real-card |
| CT-ERR-44 | Failpoint `mgt.journal.persist_fail` (a refusal before the first write): mutation rejected with `MGT_LOCAL_PERSIST_FAILED`; read-only diagnosis available; no undurable install acknowledged. (0.22) A failure injected at `write()` or `fdatasync()` gives `ERR_OUTCOME_UNKNOWN` with a `ReconcileRef::Operation`, never `MGT_LOCAL_PERSIST_FAILED` | real-card |
| CT-ERR-45 | Unknown required capability/profile/field/descriptor form rejected on S3, RPC and management surfaces, never stripped | golden-fixture + real-card |
| CT-ERR-46 | Cluster request with CP-019/CP-023 failed: `authority_unavailable`, never a node-journal write or empty inventory; expired snapshot lease fails explicitly | real-card |
| CT-ERR-47 | Platform adapter operation timed out after start (simulated owner silence on a non-destructive vendor operation): reported uncertain, reconciled, never repeated | real-card (only with a qualified non-destructive operation; no firmware actions without operator approval, brief §6) |
| CT-ERR-48 | Transport failure matrix (MVP §18 L1308): unreachable worker, compatibility fallback only when explicitly configured, slow client on the idle deadline, buffer exhaustion → backpressure, invalid final upload signature/trailer and lost permit → no publication, cancellation, descriptor expiry, stale DMA after failover; each paired with a successful transfer | real-card (local IPC subset), multi-card (remote RDMA and failover, DEV-4) |
| CT-ERR-49 | Development-mode entry with an active production role or customer data → `MGT_MODE_ENTRY_REJECTED`, nothing discarded; stopped core → channel operations unavailable, no substitute endpoint | real-card |
| CT-ERR-50 | Forged/stale namespace ownership on metadata records and capabilities → rejected and rendered as concealed; catalog domain unavailable (`md.catalog.unavailable`) → operations with a valid signed generation continue, membership, budget-allocation and placement changes fail `MD_CATALOG_UNAVAILABLE` | unit (broker) + multi-card (catalog quorum loss) |
| CT-ERR-51 | Required-inspection profile with a direct RDMA path → rejected (`TR_INSPECTION_NOT_COVERED`) or routed to a qualified inspecting path; never reported as inspected | multi-card (M2) |
| CT-ERR-52 | Protection unsatisfiable: 3-node profile after one node loss pauses strict new writes while reads continue; missing racks reject new protected allocation or report under-protection; pool high-water rejects writes; never a weaker placement reported as full protection | multi-card (protection domains); unit for the admission decision |

## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | Places `nv-stx-errors` at L0 with no internal deps; owns panic policy and evidence outcomes | OD-ERR-01 direction; guard IDs feed `AssertionRecord.expected_guard`; outcome mapping §3.26 |
| SEAM-02 domain-model (DM) | `DomainError` → `DM_*`; `RequestId`, `OperationId`, `CommitId` types; DM-CBE for the binding digest; `RequestContext.deadline` | §3.6 DM table; §3.13; §3.16 |
| SEAM-03 metadata-store (MD) | `MD_*` codes; stores idempotency (`0x0B`) and job (`0x82`) records; transaction retry and ambiguous-commit handling | §3.6 MD table; §3.16 record |
| SEAM-04 persistence-format (PF) | `PF_*` codes; integrity and device classes | §3.6 PF table |
| SEAM-05 object-io-protocol (IO) | `IO_*` codes (SEAM-05 §6 is their single classification table; `io.v1.toml` registers ten (nine since 0.21, `IO_NOT_RELEASED` at ordinal 23 since 0.23 with SEAM-05 0.5), the rest held at their table positions); crash states and commit reconciliation; failpoints | §3.6 "(0.21) IO registration" and held rule; §3.17; §3.28 |
| SEAM-06 locking-fencing (LK) | `LK_*` codes; lock-conflict retryable response; fencing | §3.6 LK table; §3.20 |
| SEAM-07 s3-api (S3) | Owns S3 code catalogue and XML; this seam owns the mapping function; deadlines in `NormalizedOperation` | §3.20; OD-ERR-07 (decided (a): tag 14 is a process-local `Deadline`) |
| SEAM-08 lb-storage-rpc (RPC) | `RpcStatus` (including 23 `FAILED`), `StatusDetail` embeds `ErrorStatus`; `budget_ms`; `Reconcile`; dedupe table (duplicate dispatch attaches); `CommitId` returned in `Accepted` | §3.6 RPC table; §3.15; §3.22; §3.13 |
| SEAM-09 data-transport (TR) | `transport.*` → `TR_*`; cancel/fence before reuse | §3.6 TR table; INV-ERR-17/18 |
| SEAM-10 native-ffi (FFI) | `nvstx_status_t` final classification; vendor detail | §3.23 |
| SEAM-11 cluster-topology (TOP) | Insufficient domains, unsafe members, reselection eligibility | Seed `TOP_*` codes |
| SEAM-12 network-topology (NET) | Misdirected requests, readiness for HAProxy; `PreAuthGate` exhaustion raises SEAM-21 `ADM_PREAUTH_BUDGET`; the 25 `NET_*` codes SEAM-12 §6 classifies (0.15) | `NET_MISDIRECTED`; `schemas/errors/net.v1.toml`; `not_ready`; §3.6 ADM table |
| SEAM-13 service-identity (ID) | Admission/evidence expiry, no self-approval | Seed `ID_*` codes |
| SEAM-14 authn-authz (AUZ) | Authentication vs authorization kinds, provider failure without fallback, pre-auth non-disclosure | Seed `AUZ_*` codes; §3.9 |
| SEAM-15 key-provider (KEY) | `key_unavailable`, lease rules, no profile weakening on retry; `ErrorStatus` on the KMS wire | Seed `KEY_*` codes plus the twelve SEAM-15 §6 codes classified in §3.6 since 0.9 (SEAM-15 OD-KEY-20 (a)); fragment `schemas/errors/key.v1.toml` and its ordinals still to be registered by the owner; §3.25 |
| SEAM-16 plugin-extension (EXT) | Hook outcomes, plugin-declared errors, job retry and idempotence, SDK error generation | §3.24; `EXT_*` names per SEAM-16 §6.1 in §3.6 |
| SEAM-17 management-api (MGT) | Problem documents, operation resource, `Idempotency-Key`, `If-Match`, request ID header | §3.16; §3.21 |
| SEAM-18 telemetry-audit (TEL) | Error fields in logs/audit/traces, metrics, audit reserve | §3.27; `TEL_*` seeds |
| SEAM-19 deployment-runtime (DEP) | Configures budgets and backoff profiles; host-journal format for node idempotency; readiness | §3.12-§3.13; `DEP_*` seeds |
| SEAM-21 admission-quotas (ADM) | Overload, quota, parent limits, capacity; `Retry-After` values (SEAM-21 §3.11) | §3.6 ADM table; §3.12; §3.20 |
| SEAM-22 kms-service (KMS) | KMS-side codes and quorum/HSM outage behaviour | `KMS_*` seeds |
| SEAM-23 console-distribution (CON) | Channel request identity, idempotent resume, enrollment, rollouts, `NOT_AVAILABLE` | §3.25; `CON_*` seeds |
| SEAM-24 backup-recovery (BAK) | Checkpoint receipts, destination outages, expired snapshots | `BAK_*` seeds; `ERR_SNAPSHOT_EXPIRED` |
| SEAM-25 billing-metering (BIL) | Metering dedupe and gaps; billing outages isolated from S3 | `BIL_NOT_INSTALLED`, `BIL_PROVIDER_UNAVAILABLE`; INV-ERR-39 |
| SEAM-26 nvidia-platform (NVP) | Vendor operation uncertainty and ownership conflicts | `NVP_*` seeds; INV-ERR-34 |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-ERR-01 | Dependency direction between `nv-stx-types` and `nv-stx-errors`: SEAM-01 says `nv-stx-errors` has no internal deps and the L0 edge is `nv-stx-types → nv-stx-errors`; SEAM-02 §3.18 declares `nv-stx-types` a leaf with "nv-stx-errors maps DomainError" | (a) errors is the leaf; types depends on errors and implements `From<DomainError> for NvStxError`; `Deadline` lives in errors; (b) errors depends on types; (c) neither, mapping in `nv-stx-kernel` | **Closed (1 November 2026, WP-M0-07): (a)**, matching SEAM-01: `nv-stx-errors` is the L0 leaf (`seams-consumed = []`, no internal dependency); `crates/nv-stx-types` depends on it (SEAM-01 `layers.toml` `[same-layer] L0`, enforced by `check-layers` since WP-M0-02) and implements `From<DomainError> for NvStxError` when `DomainError` lands; `Deadline` lives in `nv-stx-errors`. SEAM-02 OD-DM-17's crate-edge part was already closed on this decision | M0 |
| OD-ERR-02 | Registry fragment format and names. Before the 31 October 2026 cross-seam audit the neighbours proposed: SEAM-03 `md.toml`; SEAM-05 `io-errors.v0.1.json`; SEAM-06 `lk.json`; SEAM-09 `transport.v1.yaml` (dotted `transport.*` names); SEAM-11 dotted `topology.*` names, no file; SEAM-12 `net.v1.yaml` (dotted `net.*` names); SEAM-13 `id-codes.toml`; SEAM-14 `auz-errors.v1.json`; SEAM-15 `key-status.toml`; SEAM-16 `ext-errors.v1.json`; SEAM-17 `mgmt-error-codes.v1.json`; SEAM-18 `telemetry.v1.yaml`; SEAM-19 `dep.toml`; SEAM-21 `adm.toml` (all under `schemas/errors/`) | (a) TOML `schemas/errors/<code>.v1.toml` (`<code>` = lowercase seam code), upper-snake names; (b) keep per-seam formats | **Closed (1 November 2026, WP-M0-07): (a)**; every listed neighbour renames to its target name (§3.4), applied in the 31 October 2026 cross-seam audit; only the side files `s3-error-codes.v1.json` (SEAM-07 S3 wire catalogue), `rpc-status.toml` (SEAM-08 status mapping), `nvstx-shim-status.v1.json` (SEAM-10 C status table) and `key-status.v1.toml` (SEAM-15 status mapping) stay. `schemas/errors/err.v1.toml` and `kinds.v1.toml` exist in this format; `cargo xtask codegen` (generator `errors-registry`) validates every `schemas/errors/<code>.v1.toml` and emits `crates/nv-stx-errors/src/generated/` | M0 |
| OD-ERR-03 | Management error document format | (a) RFC 9457 `application/problem+json` with extension members; (b) custom envelope | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**, as SEAM-17 §3.8 already applies it. The recorded default: (a) | M0 with SEAM-17 |
| OD-ERR-04 | HTTP status for validation failures and revision conflicts | 400 vs 422; 409 vs 412 | **Closed (1 November 2026, WP-M0-07 Gate A): as recommended**; SEAM-17 §3.6 and §3.8 already use these statuses (and 428 for a missing `If-Match`). The recorded default: 422 `validation_failed`, 412 `revision_conflict` (`If-Match`), 409 for state conflicts | M0 with SEAM-17 |
| OD-ERR-05 | S3 status for a missing selected provider or failed provider (SEAM-05 left 500/503 open) | `500 InternalError`; `503 ServiceUnavailable` | Interim (M0 freeze, 6 November 2026): `503 ServiceUnavailable`, no `Retry-After` unless the provider is restarting | M0 with SEAM-07 |
| OD-ERR-06 | Idempotency retention and node-journal capacity | 24 h / 1,024 records; 7 d; configurable; or SEAM-19 re-splits the 16 MiB core-state budget (the shares must still sum to 16 MiB, MVP §3 L197) | **Closed (1 November 2026, WP-M0-07 Gate A): as recommended**; the DEV-0 measurement can only tighten these bounds, through the change protocol. The recorded default: 24 h default, configurable 1 h-7 d; node journal 1,024 records or 1 MiB, whichever first, inside SEAM-19's 4 MiB journal share (§3.20 there), inline replay bodies ≤ 1 KiB | M0, measured in DEV-0 |
| OD-ERR-07 | Deadline type in `NormalizedOperation` (an earlier SEAM-07 draft used absolute `UnixMillis`) | (a) monotonic `Deadline` in-process, relative budget across processes; (b) wall-clock absolute | **Decided (a), applied in SEAM-07** (`NormalizedOperation` tag 14 `deadline` is a process-local `nv_stx_errors::Deadline`, never serialised; across processes only SEAM-08 `budget_ms`); wall-clock request head time may stay as a separate log field | Decided 31 October 2026 (cross-seam reconciliation with SEAM-07) |
| OD-ERR-08 | How negative tests read the rejecting guard | (a) from scoped traces/audit via PDK `D/runs`; (b) a development-only response header | Interim (M0 freeze, 6 November 2026): (a); no new response headers | M0 with SEAM-01/SEAM-18 |
| OD-ERR-09 | Retry budget parameters | ratio 10 %/burst 10; per-target adaptive | 10 %/10, configurable per profile | DEV-1 measurement |
| OD-ERR-10 | Default `Retry-After` for `SlowDown` and lock conflicts | fixed 1 s; computed from queue depth or lease remainder | Interim (M0 freeze, 6 November 2026): ADM supplies the value per SEAM-21 §3.11 (rate deficit, clamped 1..30 s, ±20 % jitter); 1 s only when no ADM hint exists. Lock conflicts keep the fixed 1 s, never derived from another session's lease | M0 with SEAM-21/SEAM-06 |
| OD-ERR-11 | Kind for feature state `disabled` | `unsupported_feature` (`ERR_FEATURE_DISABLED`); separate kind | **Closed (1 November 2026, WP-M0-07 Gate A): as recommended.** The recorded default: `unsupported_feature` with `ERR_FEATURE_DISABLED` | M0 with SEAM-17 |
| OD-ERR-12 | Audit reserve full (shared with OD-S3-16 and SEAM-18) | 503 for audited mutations; block all | Interim (M0 freeze, 6 November 2026): `resource_exhausted` → 503 for audited mutations, reads and recovery continue | M0 with SEAM-07/SEAM-18 |
| OD-ERR-13 | Response to `CompleteMultipartUpload` retried after it completed | Return the stored completion result; `NoSuchUpload` | Interim (M0 freeze, 6 November 2026): Return the stored result for the idempotency window, subject to the SEAM-07 client matrix | M0 with SEAM-05/SEAM-07 |
| OD-ERR-14 | Whether plugin-declared codes may appear on the S3 wire | Never; via `<NvStxDetail>` when listed | Interim (M0 freeze, 6 November 2026): Never on S3; own-scope management and job results only | M0 with SEAM-16 |
| OD-ERR-15 | nv-stxctl exit-code scheme | Custom table (§3.26); `sysexits.h` | **Closed (1 November 2026, WP-M0-07 Gate A): the custom table**; SEAM-17 already cites its codes (for example exit 17 for a `--wait` timeout). The recorded default: Custom table, stable from M1 | M0 with SEAM-17 |
| OD-ERR-16 | Idempotency-record timestamps for cluster scope | PD TSO physical time; storage-node wall clock | Interim (M0 freeze, 6 November 2026): TSO physical time if the pinned client exposes it (qualify in M0); never node wall clock | M0 with SEAM-03 |
| OD-ERR-17 | Behaviour when a feature in state `implemented-unqualified` is invoked outside development mode. COV §3 L75 defines the state; MVP §6 L395 requires evidence "before advertising production support"; neither says whether invocation is refused | (a) refuse with `ERR_FEATURE_UNQUALIFIED` (501); (b) execute and attach an "unqualified" warning to the response and operation; (c) per-profile admission switch | Interim (M0 freeze, 6 November 2026): (a) for production profiles, (b) inside development mode only | M0 with SEAM-17 |
| OD-ERR-18 | Management `code` for metadata quorum loss behind a configured function. ADMIN §1.1 L42 says configured functions with failed/missing dependencies return `provider_unavailable` or `dependency_unavailable`; COV §3 L91 requires "no quorum" to be distinguishable from an unavailable external dependency | (a) `code = quorum_unavailable` (kind public code; distinct, but outside ADMIN's two names); (b) `code = dependency_unavailable` with `detail_code = MD_QUORUM_UNAVAILABLE` (ADMIN vocabulary kept; distinction carried in `detail_code`, `ErrorStatus.kind` and traces) | Interim (M0 freeze, 6 November 2026): (b) on management routes; S3 (503) and internal wires keep kind `quorum_unavailable`; §3.21's "`code` = kind" rule then has this one documented exception | M0 with SEAM-17 |
| OD-ERR-19 | Reconcile the management problem document with SEAM-17's earlier draft (§3.8 and its catalogue, `mgmt-error-codes.v1.json` renamed `mgt.v1.toml` under OD-ERR-02): that draft put fine-grained codes (`session_expired`, `invalid_cursor`, `idempotency_key_required`, `revision_required`, `authority_mismatch`) in `code`, named field errors `errors[]` with `hint`, placed `retry_after_ms` top-level and allowed `Idempotency-Key` of 1-128 characters; this document puts the kind in `code`, the registered code in `detail_code`, uses `field_errors` with `correction`, a `retry` object and 16-128 characters | (a) this document's shape; SEAM-17's catalogue entries become registered `MGT_*`/`ERR_*` codes shown in `detail_code`; (b) SEAM-17's shape; `ErrorKind` carried in a separate `kind` member; (c) hybrid | **Decided (a), applied in SEAM-17 §3.8**: `code` stays a closed, OpenAPI-enumerable vocabulary that old clients can classify; SEAM-17 maps each former catalogue name to a registered code shown in `detail_code` (for example `session_expired` → `AUZ_TOKEN_EXPIRED`, or `AUZ_SESSION_REVOKED` when the session was revoked, kind `unauthenticated`; `MGT_SESSION_EXPIRED` retired before first use) and emits no `errors[]`, `hint` or top-level `retry_after_ms`; key length 16-128 (SEAM-17 §3.6) so keys carry enough entropy to be unique per actor | Decided 31 October 2026 (cross-seam reconciliation with SEAM-17) |

## 13 Change protocol

[ARCH] Changes to Section 4 contract decisions update the architecture plan and affected companion contracts
in the same change (MVP §4 L349). [PROPOSED] A change to this seam changes, in the same commit or PR (router
skill `nv-stx-seams`):

1. This document (version, changelog, affected INV/CT/OD rows; IDs append-only, retired IDs marked "Retired").
2. `crates/nv-stx-errors/**`, its `SEAM_VERSION`, and the generated tables (`cargo xtask codegen`).
3. `schemas/errors/**`: `kinds.v1.toml`, the touched `<code>.v1.toml` fragments, `detail-keys.v1.toml`,
   `error-status.v1.proto`, `problem.v1.schema.json`, `s3-mapping.v1.toml`, `cli-exit-codes.v1.toml`,
   `backoff-profiles.v1.toml`, and `schemas/errors/fixtures/`.
4. Every site found by `grep -rn "SEAM-20" crates providers plugins services tools` that the change affects:
   CP-021 S3 rendering, the management host problem renderer, `nv-stx-rpc` status mapping, `nv-stx-nvidia`
   status translation, the `nv-stx-plugin-sdk` generated error module, nv-stxctl exit handling, PDK/MCP result
   mapping.
5. OpenAPI error schemas under `schemas/openapi/` (SEAM-17) when the problem document or the `code`
   vocabulary changes; the S3 compatibility manifest (SEAM-07) when an S3 mapping changes.
6. Neighbour documents whose rows change: the owning seam of every added or reclassified code; SEAM-07 (S3
   mapping), SEAM-08 (`RpcStatus`), SEAM-10 (status table), SEAM-16 (SDK errors), SEAM-17 (problem documents),
   SEAM-18 (fields, metrics), SEAM-01 (evidence outcomes, guard IDs).
7. `tests/scenarios/err-*` real-card scenarios and `crates/nv-stx-testkit/` fixtures.
8. `.claude/skills/nv-stx-seam-errors-retries/SKILL.md` when the enforcement checklist changes.

A new code in another seam's domain needs only that seam's fragment, this seam's classification row (§3.6)
and the generated tables; a new `ErrorKind` needs every mapping table here in the same change.

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Never publish success on error; native error translation and fail-stop | MVP §4 L292-L294 |
| Missing capabilities return explicit unsupported/unavailable errors, never fake success | MVP §20 L1420; PDE §2 L33, L45; PDE §6 L129; CPD §6 L244; MKT §9 L469 |
| `feature_not_installed`, `provider_unavailable`, `dependency_unavailable`; no empty success | ADMIN §1.1 L42; COV §3 L83; PCFG §1 L15 |
| Stable codes, request ID, scoped details, required error distinctions, redaction | ADMIN §3 L102 |
| No cross-scope disclosure in errors, cursors, counts | MVP §18 L1298; ADMIN §3 L99; ADMIN §9.2 L289; CPD §6 L269; MVP §15 L1047 |
| Pre-auth errors expose only public login choices | ADMIN §3.1 L126 |
| Provider failure closes authentication path, no local fallback | ADMIN §3.1 L118; MKT §9 L436; CPD §2 L89; COV §3 L89; FPC §2 L34 |
| Validation errors: stable code, field ID, JSON Pointer, schema digest, constraint, correction; no echo of secrets | PCFG §4 L93; PCFG §6 L189; MKT §9 L322 |
| No secrets in errors, traces or audit | PCFG §5 L107; MVP §16 L1089 |
| Idempotency keys bound to actor scope, target, operation, body; persisted with outcome and audit before acknowledgement | ADMIN §3 L100; MKT §9 L302; MVP §15 L1047 |
| `202` operations, acceptance not completion, no implied rollback | ADMIN §3 L101; MKT §9 L294; COV §6 L157 |
| Reject mutation when local persistence fails; keep diagnostics | ADMIN §1.1 L36; MVP §20 L1418; MVP §3 L206 |
| Unavailable cluster request never becomes local; no node inventory as cluster | ADMIN §1.1 L34; MKT §9 L283; PCFG §3 L56; COV §3 L79; PDE §2 L33 |
| Ambiguous timeout reconciled by upload/commit ID; never blind replay | MVP §9 L597; MVP §12 L954, L971; MVP §6 L395; MVP §18 L1339 |
| Crash states and no partial object | MVP §9 L601; PDE §6 L131 |
| Reselection only before execution; one alternate; bounded alternate source | MVP §12 L896, L910, L969, L971 |
| No fallback on quorum loss, key lease expiry, lost authority | MVP §12 L969; MVP §6 L500; MVP §12 L886 |
| After response bytes start: no splice; recover or terminate | MVP §12 L971; MKT §8 L275 |
| DMA safety on retry and cancel | MVP §12 L936, L971; MVP §20 L1524; MKT §5 L188 |
| Timeouts never extend leases; probes never delete data | MVP §3 L278 |
| Bounded retries, explicit backoff, reconnect storms | MVP §3 L189; MVP §15 L1023; MVP §16 L1173-L1175; MVP §18 L1307 |
| Overload returns retryable errors; reserves preserved | MVP §18 L1237; MVP §3 L204-L206 |
| Audit reserve behaviour must be defined | MVP §16 L1195 |
| Protocol limits get precise errors | MVP §8 L584 |
| DeleteObjects partial results, idempotent retries | MVP §7 L522; CPD §3 L111; COV §4 L103 |
| Retryable conflict for writer locks | MVP §7 L564 |
| Missing decoder/provider/key: explicit error, no fallback | MVP §9 L605; MVP §10 L619, L635, L659; MVP §11 L756; MVP §18 L1342; CPD §1 L55; CPD §6 L275; MKT §17 L759 |
| KMS outage and profile rules | MVP §10 L645, L663, L730, L740; MVP §3 L278 |
| Protection never weakened; admission failure instead | MVP §11 L764, L770, L808; MVP §12 L914; MVP §20 L1448 |
| Unknown required profiles/capabilities rejected | MVP §4 L333; MVP §13 L991; CONF §1.3 L74 |
| Expired snapshots fail explicitly | MVP §6 L405; MVP §18 L1339; CPD §3 L105 |
| At-least-once events; scoped idempotent consumers; event ID not a grant | MVP §14 L1005; MVP §20 L1509; FPC §4.1 L60; CPD §3 L99 |
| Job idempotence key, retry/dead-letter, sink reconciliation | MKT §10 L499-L503; MVP §6 L485; MKT §16 L716; MKT §9 L372, L403, L414 |
| Hook outcome vocabulary; required gates never fail open | MVP §20 L1511; MKT §7 L265; MKT §6 L226; CONF §14 C3 L557 |
| Cleanup idempotent; core cleanup independent of plugins | MKT §6 L211 |
| Retries recover durable candidate identity | MKT §6 L237 |
| Plugin errors are private data outputs | MKT §14 L675 |
| Stable SDK errors, generated bindings | MKT §11 L592 |
| Enrollment single use, bounded retries, no duplicate registration | MVP §15 L1023; DIST §3 L87 |
| Channel request binding; idempotent resume; disconnect semantics | DIST §4 L115, L123; ADMIN §1.3 L74 |
| Core update reconciliation; restart does not prove commit | DIST §2.1 L59; DIST §2.2 L71; PDE §5 L115; ADMIN §9.5 L342; PCFG §7 L199; COV §3 L81 |
| `NOT_AVAILABLE` for missing planned interfaces | DIST §3 L94 |
| Vendor operations: uncertain outcome, never repeated | ADMIN §9.7 L366; NVI §2 NVI-16 L119 |
| Accelerated-required paths fail rather than fall back | NVI §2 NVI-13 L97; MVP §12 L958; MVP §4 L296; MKT §9 L414 |
| Error category in logs; retries linked in traces; retried transfers counted | MVP §16 L1089, L1131; PDE §5 L121 |
| Test outcome classes; NO DATA vs product failure; guard proof | MVP §18 L1289-L1291; PDE §6 L133; MVP §20 L1536; CHECK §H3 L74-L78 |
| Recovery tests distinguish no quorum, provider unavailable, lost device, external dependency | COV §3 L91 |
| API specs include errors and failure semantics; release gates need error evidence | COV §3 L73; COV §10 L247; COV §11 L251; CONF preamble L11 |
| Feature states | COV §3 L75 |
| Rollouts: no silent revert, no false success | PCFG §4 L95; ADMIN §3 L103; DIST §5 L138 |
| Billing outages isolated | MVP §15 L1067; CPD §6 L269; CPD §4 L163 |
| Confidential: no fallback to baseline, fail closed | CONF §1 L15-L19; CONF §7 L314; CONF §8 L332-L333; CONF §14 C8 L607; FUTURE-FEATURES L208; FUTURE-AI-DATA-CENTER-PLAN §3 L51 |
| Reservations: idempotent renew/release, no duplicate allocation | FUTURE-AI-DATA-CENTER-PLAN §6 L87-L91 |
| M0 freezes initial versioned schemas and interface ownership; DEV stages | MVP §21 L1556-L1584; PDE §7 L139-L153 |
| Restore reports unavailable/incompatible packages and applies current security floors before resuming | MKT §16 L718; CONF §14 C5 L577; CONF §14 C6 L587 |
| Administrative API exit: no scope/cursor/error leakage, ETag/idempotent mutations, replay-safe metering | MKT §16 L726; MKT §17 L762 |
| Unsupported hook combinations fail with actionable diagnostics; zero-plugin host reports absent features as unavailable | MKT §17 L742, L769 |
| Ingress members fail closed when isolated; instances removed when namespace services cannot meet policy | MVP §12 L846, L864 |
| Strict three-copy writes pause rather than weaken after node loss | MVP §11 L764 |
| Reject writes at high-water before repair ability is lost | MVP §5 L369 |
| Shared-infrastructure failures can affect several namespaces; failure scope must be qualified | CONF §1.2 L54 |
| Core pause/crash recovery through SSH/OS supervision; identity and operation IDs preserved | MVP §3 L252; PDE §2 L27 |
| Local storage failure: remote workers only while authority healthy | MVP §3 L236 |
| Unsupported AWS fields rejected explicitly | MVP §7 L556 |
| Missing still-selected provider never silently becomes `none` | ADMIN §5 L180; MKT §1 L48 |
| Chunked upload retries idempotent; conflicting chunks rejected | ADMIN §5.2 L202 |
| Workflow lock release idempotently recoverable | MVP §7 L570 |
| Tests needing missing hardware are unavailable, never a substitute pass | CPD §5 L200; MKT §11 L513, L553 |
| Missing, inconsistent or stale ownership rejected; namespace IDs never reassigned | MVP §6 L413 |
| Catalog unavailability: only still-valid signed generations with healthy namespace authority continue | MVP §6 L426 |
| Required inspection cannot be met over direct RDMA; select a covered path or reject | MVP §12 L876; NVI §5 L154 |
| CPU fallback for acceleration only as a declared profile | CONF §12 L435 |
| Providers advertise supported methods; unsupported operation never reports success | CPD §2 L83 |
| Framework retry primitives: outbox, durable jobs, leases, cancellation fencing, checkpoints, bounded retries, replay | CPD §2 L71 |
| Native providers: declared FFI error/exception translation, panic policy, boundary failure injection | CPD §6 L242; MKT §9 L432; MVP §4 L292 |
| Missing required configured provider blocks readiness; record-specific codec context, no raw fallback | MKT §9 L418, L427; MVP §10 L635 |
| Dynamic options and semantic validation report unavailable/pending, never fabricated or activated | ADMIN §1.1 L40 |
| Feature states and their error mapping; host status states | COV §3 L75; ADMIN §1.1 L36; COV §6 L155 |
| Development-mode entry refused while production state remains; stopped core makes channel operations unavailable | PDE §3 L58; PDE §4 L87; MVP §3 L252 |
| Configuration route/error schemas frozen in M0; configuration acceptance 5-6 | PCFG §7 L203, L211-L212 |
| CP-021 typed protocol/error mapping | COV §4 L121 |
| Every advertised operation documents its state/error behaviour | COV §5 L150 |
| Limits raised only through an explicit reported configuration change | MVP §3 L204 |
| Existing writer lock never ignored for clients without the extension | MVP §7 L564 |
| Reliable event subscription replay, deduplication and explicit reset | MVP §16 L1175; ADMIN §3 L104 |
| Unsupported hook combinations fail with actionable diagnostics | MKT §17 L742 |
| Colocated development KMS is a development boundary only | MVP §3 L224, L236; MVP §10 L674 |
| Single-card limits: local path only; remote RDMA, quorum and rack claims need more hardware | MVP §3 L254; PDE §2 L45; MVP §21 L1570, L1580 |
| Console name `nv-stx-console`, verifier name `nv-stx-verifier` | [PROPOSED] decision, named by product owner 31 Oct 2026 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-20/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft; same-day adversarial verification: citation corrections and retags, `decide()` rule 6 fixed (same-authority reselect/refresh), coverage additions (ownership, catalog, inspection, protection, mode entry, feature-state mapping, restore, confidential freshness), INV-ERR-47..51, CT-ERR-48..52, OD-ERR-17..19, stage table made explicit about the single fsp01 BF3 |
| 0.1 | 31 October 2026 | Cross-seam audit fixes: §3.22 adds `RpcStatus` 23 `FAILED` (kind from `ErrorStatus`, never mapped to `INTERNAL`; SEAM-08 §6.1), row 15 names `TR_PERMIT_MISMATCH`, row 17 names `RPC_TRANSPORT_UNAVAILABLE`; §3.6 gains an RPC block classifying every SEAM-08 `RPC_*` code as its §3.22 row, marks `IO_PERMIT_MISMATCH` retired before first use (SEAM-09 matcher raises `TR_PERMIT_MISMATCH`), replaces the ADM seeds with an ADM table matching SEAM-21 §6.1 (`ADM_SLOWDOWN` and `ADM_ALLOCATION_CONFLICT` withdrawn, `ADM_AUDIT_RESERVE` not registered in favour of `TEL_AUDIT_RESERVE_FULL`, `ADM_ACTIVATION_DEFERRED` split from `ADM_NAMESPACE_ADMISSION_REJECTED` so each code has one kind), renames seeds to the defining seams' names (`ID_SELF_APPROVAL_FORBIDDEN`; `AUZ_CREDENTIAL_UNKNOWN`, `AUZ_TOKEN_INVALID`, `AUZ_PROVIDER_UNAVAILABLE`, `AUZ_ESCALATION_REJECTED`; `EXT_FEATURE_NOT_INSTALLED`, `EXT_PROVIDER_UNAVAILABLE`, `EXT_ABI_INCOMPATIBLE`, `EXT_PACKAGE_REJECTED`, `EXT_HOOK_DENIED`, `EXT_HOOK_INDETERMINATE`/`ERROR`/`TIMEOUT`; `MGT_VALIDATION_UNAVAILABLE` for PCFG callbacks) and seeds `EXT_PROVIDER_MISSING` (`plugin_missing`) because a registered code has one kind; §3.24 and §3.25 use the new EXT names; §3.15 `CommitId` minted by the nv-stx-storage kernel at W1 and returned in `Accepted` (SEAM-05 §3.5, SEAM-08 OD-RPC-10), duplicate dispatch attaches to the existing execution (SEAM-08 §3.9), §3.17 sequence shows `Accepted(commit_id)`; §3.12 and OD-ERR-10 take `Retry-After` from ADM (SEAM-21 §3.11, 1..30 s with jitter, 1 s only without a hint), management 429 adds `ADM_PREAUTH_BUDGET`; §3.4 neighbour-file column keeps only retained side files (`s3-error-codes.v1.json`, `rpc-status.toml`, `nvstx-shim-status.v1.json`, `key-status.v1.toml`), header names `schemas/errors/<code>.v1.toml`, OD-ERR-02 lists every pre-audit neighbour file name; CT-ERR-03 covers `FAILED` |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: `ReconcileRef::Publication` withdrawn before first use (`MD_AMBIGUOUS_COMMIT` carries the `CommitId`, `ReconcileRef::Commit`; SEAM-03); `ReconcileRef::ChannelOperation` keyed by the SEAM-23 `operation_key` fingerprint and the §3.15 console row uses `operation_key` with the card's idempotency record; §3.21 example uses the lowercase canonical `rq_` form (SEAM-02); `LK_TOKEN_INVALID` covers foreign-namespace tokens with one rendering (no `ERR_CONCEALED_DENIED` branch); §3.24 `failure_policy` values are SEAM-16 §3.10.4's, this seam maps only their error outcomes (CT-ERR-29); OD-ERR-07 decided (a) (SEAM-07 tag 14) and OD-ERR-19 decided (a) (SEAM-17 §3.8; example `session_expired` → `AUZ_TOKEN_EXPIRED`), stale SEAM-17 paragraph and "1-128" note removed, M0 row lists only open ODs; `ERR_*` ordinal 19 (`ERR_IDEMPOTENCY_IN_PROGRESS`) reserved and never raised, in-progress `Retry-After` row removed, kind 15 reworded; `MGT_LOCAL_PERSIST_FAILED` is the one management-host persistence code (§3.8, DEV-0, CT-ERR-44) and `ERR_PERSISTENCE_FAILED` is narrowed to services without a seam code; `EXT_PACKAGE_REJECTED` split into `EXT_PACKAGE_REJECTED` (`validation_failed`), `EXT_PACKAGE_UNTRUSTED` (`permission_denied`) and `EXT_ARTIFACT_INCOMPATIBLE` (`runtime_abi_incompatible`) per SEAM-16 V1-V11; §3.6 accepts owner-proposed kinds/retry unless listed here, requires `kind` and a `RetryClass` in every fragment entry (CT-ERR-01) and marks the seed table superseded where owners agree; §3.21 adds the approved per-code `http` overrides (429 for `ADM_RATE_LIMITED`, `ADM_PREAUTH_BUDGET`, `AUZ_RATE_LIMITED`, `CON_ENROLLMENT_BUDGET_EXHAUSTED`; 400/400/410 for the SEAM-23 device-flow codes); §3.18 operation states are SEAM-17's (partial = `failed` with `effect = partial`; CT-ERR-25); §3.27 log fields are SEAM-18's `err` object plus `attempt` and `idem_fp`, metrics renamed `nvstx_err_*` with `retry_class` and no `code` label (§3.12, §8, CT-ERR-41); §3.10 splits TiKV conflicts into broker closures (`md.txn_conflict`, now 4 attempts), kernel publication (`io.publish_conflict`, SEAM-05 OD-IO-14) and ADM reservations (`adm.reservation_conflict`); §3.12 profiles mirror their owners (`kms.call` 250 ms/15 s, new `kms.reconnect`, `con.job_step`, `tel.export_reconnect`, `bil.background`; `ext.job` 5 attempts/5 min/±20 % via new `BackoffPolicy.jitter`; `bil.export` 1 s/5 min) and `con.enrollment`/`tel.reconnect` values tagged [PROPOSED]; §3.13 KMS budgets 2 s/500 ms and cooperative cancel 2 s (≤ 10 s); node-journal idempotency capacity 1,024 records or 1 MiB with ≤ 1 KiB inline bodies inside SEAM-19's 4 MiB journal share (§3.16, §3.29, §8, OD-ERR-06); `MD_CATALOG_UNAVAILABLE` code retagged [PROPOSED] and CT-ERR-50 covers budget allocation; stale `ADM_ACTIVATION_DEFERRED` and `TR_INSPECTION_NOT_COVERED` notes updated; console/verifier names labelled "[PROPOSED] decision, named by product owner 31 Oct 2026" |
| 0.1 | 31 October 2026 | SEAM-16 mirror: §3.6 retires `EXT_PACKAGE_UNTRUSTED` and `EXT_ARTIFACT_INCOMPATIBLE` before first use (SEAM-16 §3.6 V5-V7 failures are SEAM-19 `DEP_*` codes from steps 5-6 and 10-14); the `EXT_PACKAGE_REJECTED` basis is narrowed to V8 (extension part), V9, V10, V11 and V12 inside SEAM-19 step 8; `EXT_PROVIDER_MISSING` is defined by SEAM-16 §6.1, so the seed note no longer lists owed names; DEP seeds added for the §3.15 verification codes of steps 1-6 and 9-14 (`validation_failed`, `runtime_abi_incompatible`, `permission_denied`, and `freshness_unavailable` for `DEP_REVOCATION_STALE`) |
| 0.1 | 31 October 2026 | Cross-seam adjudication (`RpcStatus` 4): §3.6 seeds SEAM-14 `AUZ_CAPABILITY_INVALID` as `permission_denied`/`refresh` (SEAM-14 §6: the issuing kernel re-issues once before execution, then `403 AccessDenied`); §3.22 row 4 takes retry from `ErrorStatus.retry` and names both codes, and its 'none' retry, which MVP §9 L613 never supported, is withdrawn; `RPC_CAPABILITY_INVALID` (`no`) is only the missing-capability case (SEAM-08 §6.1); §3.10 gains a retry-ownership row for capability re-issue; CT-ERR-15 gains a named case; §3.15 uses SEAM-08 `PermitNonce` |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: SEAM-16 package-verification mirror (EXT seeds retired, `EXT_PACKAGE_REJECTED` narrowed, DEP verification seeds); `RpcStatus` 4 / `AUZ_CAPABILITY_INVALID` one re-issue (§3.6, §3.10, §3.15, §3.22, CT-ERR-15); `PreAuthGate` exhaustion is SEAM-21 `ADM_PREAUTH_BUDGET`, SEAM-12 `NET_PREAUTH_EXHAUSTED` retired and not registered (§3.6 ADM table, §3.21 `AUZ_RATE_LIMITED` reason narrowed to login-attempt throttles, §11 SEAM-12 row) |
| 0.2 | 1 November 2026 | WP-M0-07 slice 1. Closed OD-ERR-01 (a) and OD-ERR-02 (a). §3.4 fragment format gains `effect_allowed` (further Effects a raising site may set; the §3.5 rows listing two effects record the first as `effect` and the rest here) and `[[reserved]]` ordinals (never raised, never reused: ERR 19 and 25); `schemas/errors/kinds.v1.toml` is the machine form of the §3.3 table. `crates/nv-stx-errors` implements `ErrorKind`, `ErrorFamily`, `ErrorCode` (§3.4 layout), `RetryClass`, `Effect`, `ResponsePhase`/`ErrorDelivery`, `ReconcileRef`/`Reconciled`, `NvStxError` (static and boxed) and the registry tables generated from the fragments. §3.7 sketch: the constructor is `NvStxError::builder(code)` (was `new`, which returned a `Builder`); the value is two words, not one (a single word needs a tagged pointer, which `forbid(unsafe_code)` rules out); `StaticError` fields are private (only the registry creates one); `Builder::effect` follows the same debug-assert/release-clamp rule as `retry`; `build()` in release turns an `Unknown` effect without `ReconcileRef` into `ERR_INTERNAL` with effect `Unknown` and retry `no`, the "logged internal defect" of §3.17. §3.5 rows with "per site" or "—" effects use default `none`. No code, kind or ordinal renumbered |
| 0.2 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): the vendor-code row names the D26 pin (DOCA 3.5.0098); the §9 DEV-0 fault-run note follows D25 (`card-guard` heartbeat, throttle-signal pull-back); console job deadlines and the off-card glibc 2.35 build target unchanged; version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | §3.6 MD table records `MD_VALUE_MALFORMED` (registered in `schemas/errors/md.v1.toml` by #60 under the §3.4 owner-proposal rule) on the `MD_OWNERSHIP_MISMATCH`/`MD_KEY_MALFORMED` row: `integrity_failure`, `no`, `none`, accepting SEAM-03 §6's proposal unchanged. The effective classification does not change, so the version is unchanged (editorial); the fragment's "no §3.6 row yet" comment is corrected and `generated/md.rs` regenerated |
| 0.3 | 1 November 2026 | WP-M0-07 (DEP registration, for the `.nvx` verifier of WP-M0-08). §3.6 classifies three SEAM-19 §6 codes the owner's table gives without a kind: `DEP_DEPENDENCY_MISSING` (`state_conflict`, `after_change`: retry after installing the dependency, an XO decision of 1 November 2026 that SEAM-19 0.4 §6 also records), `DEP_PRIVILEGE_EXCEEDED` (`validation_failed`, `no`) and `DEP_PRESET_UNFIT` (`insufficient_capacity`, `after_change`), the last two as SEAM-19 §6 already says. §3.6 states the partial-registration rule (classified codes in owner order, later codes appended). New fragment `schemas/errors/dep.v1.toml` (domain `0x13`, 19 codes) with golden values in `schemas/errors/fixtures/dep/codes.v1.json` (CT-ERR-02) and `generated/dep.rs`. No existing code, kind or ordinal changes |
| 0.4 | 1 November 2026 | WP-M0-07 Gate A pass (lane nv-stx; M0 stage plan Gate A table, D20), together with SEAM-17 0.4: OD-ERR-03 (a) RFC 9457 problem documents, OD-ERR-04 (422 validation, 412 revision with `If-Match`, 409 state), OD-ERR-06 (24 h idempotency retention, configurable 1 h-7 d; node journal 1,024 records or 1 MiB inside SEAM-19's 4 MiB share; inline replay bodies ≤ 1 KiB; the DEV-0 measurement can only tighten these), OD-ERR-11 (`unsupported_feature` with `ERR_FEATURE_DISABLED`) and OD-ERR-15 (the §3.26 exit-code table, stable from M1) closed at their recorded defaults, each row keeping its default text; SEAM-17 §3.6, §3.8 and its CLI rows already apply them. OD-ERR-19 (Decided (a)) is confirmed, its row unchanged. With OD-ERR-01 and -02 (0.2), every SEAM-20 Gate A decision is closed. No kind, code, ordinal, mapping or invariant changed |
| 0.5 | 1 November 2026 | §3.26 follows the §3.3 kind table, as the owner (lane nv-stx) ruled on #227, the first implementation (`cli-exit-codes.v1.toml`, `nv_stx_errors::map::cli`). Row 12 was "`outcome_unknown`; `deadline_exceeded`/`transport_failure`/`cancelled` with `effect = unknown`", but §3.3 allows `unknown` for neither `transport_failure` nor `cancelled`. It is now "`outcome_unknown`; any kind with `effect = unknown`", which also keeps INV-ERR-14 if a future kind gains `unknown`. Row 13 names its three kinds instead of "same kinds" (meaning unchanged). New rule rows: the resolution order, (`cancelled`, `committed`) with no exit (the CLI renders the committed outcome), `committed` on the other two lifecycle kinds → 12, the CLI half of INV-ERR-14 (a missing response renders as `outcome_unknown`; the retry reuses the same `Idempotency-Key`), and `nv-stx-plugin`'s non-run commands on the nv-stxctl table with its run commands on the 0/20-23 row. SEAM-17 §3.24.3's reference copy of the table follows editorially. No kind, code, ordinal, exit number, INV, CT or OD changed |
| 0.6 | 1 November 2026 | SEAM-16's error fragment `schemas/errors/ext.v1.toml` (domain `0x10`, SEAM-16 0.7) registers two codes for nv-stx4's plugin exit-code mapping: `EXT_PACKAGE_REJECTED` (`validation_failed`, `no`; its §3.6 row unchanged) and `EXT_CHECKS_NOT_IMPLEMENTED` (new §3.6 row: `unsupported_feature`, `no`), the interim step-8 refusal of an artifact whose extension checks the verifier does not all implement. Golden fixture `schemas/errors/fixtures/ext/codes.v1.json` (CT-ERR-02), generated `generated/ext.rs`. `EXT_PACKAGE_REJECTED`'s subcode becomes a typed param once `detail-keys.v1.toml` exists. 0.5 is #233 (lane nv-stx4, the §3.26 CLI rules); this change was drafted on 0.4 and rebased onto it. No kind, ordinal of an existing code, mapping or invariant changed |
| 0.7 | 2 November 2026 | Run-command exit rules for `nv-stx-plugin test` (lane nv-stx4, WP-D1-06 task 2; owner rulings lane nv-stx, 2 Nov 2026; follows 0.6 #251). Four §3.26 rule rows: (1) failures before any suite starts use the nv-stxctl table, and a started suite gives a run outcome; (2) several suites exit with the most severe outcome, product failure > harness failure > `NO DATA` > unsupported > `PASS`, a harness failure keeping NO DATA weight in evidence; (3) an unrequested suite (`--host-only`) is `not_requested` and does not count, a host-only result is `unit` evidence of the named host triple and never card or integration evidence (SEAM-16 INV-EXT-68, D35), and a physical suite with no `D/runs` client is `ERR_NOT_AVAILABLE`, so unsupported; (4) a suite with no executed test is `NO DATA`. `nv_stx_errors::map::cli` gains the run-exit constants 0/20/21/22/23 with a document-row oracle. No kind, code, ordinal, exit number, INV, CT or OD changed |
| 0.8 | 2 November 2026 | Lane nv-stx as owner, together with SEAM-17 0.7 (the SEAM-09 OD-TR-19 configuration-time refusal; XO ruling R-J). §3.6 MGT table: classifies the three codes SEAM-17 §6.1 appends as ordinals 16-18. `MGT_TRANSPORT_PROFILE_NOT_FOR_NODE` and `MGT_TRANSPORT_PROFILE_BYPASSES_RDMA` are `validation_failed`, `no` (field-error codes under `MGT_FIELD_INVALID`). `MGT_TRANSPORT_PROFILE_CONFLICT` is `state_conflict`, `after_change`, as for `MGT_MODE_ENTRY_REJECTED`. Effect `none` for all three: the refusal happens before any write. HTTP follows the per-kind table (422, 409), with no §3.21 override. No `mgt.v1.toml` fragment exists yet, so the codes are registered there when code first raises them, as for SEAM-16's `ext.v1.toml`. No existing kind, code, ordinal, exit number, INV, CT or OD changed |
| 0.9 | 2 November 2026 | Lane nv-stx as owner, with SEAM-15 0.11 (WP-M0-19 S2b; SEAM-15 OD-KEY-20 closed in draft at (a)). §3.6 KEY table: classifies the twelve codes SEAM-15 §6 proposed (its † rows): `KEY_POLICY_DENIED` (`permission_denied`, `no`; not concealed), `KEY_NAMESPACE_INACTIVE` (`fenced`, `no`), `KEY_OVERLOADED` and `KEY_RATE_LIMITED` (`overloaded`, `backoff`), `KEY_PROFILE_UNSUPPORTED` and `KEY_VERSION_UNSUPPORTED` (`unsupported_feature`, `no`), `KEY_ENVELOPE_INVALID` (`integrity_failure`, `reselect`), `KEY_POLICY_STALE` and `KEY_STALE_AUTHORITY` (`stale_generation`, `refresh`), `KEY_REPLAY_REJECTED` (`idempotency_conflict`, `no`), `KEY_PROTOCOL_VIOLATION` (`protocol_violation`, `no`) and `KEY_DEADLINE_EXCEEDED` (`deadline_exceeded`, `backoff`). Each takes the owner's kind and retry unchanged, under the §3.6 owner-proposal rule; effect `none`. `KEY_PROFILE_UNSUPPORTED` was already raised by `nv-stx-kms-proto` (`registry.rs`). §11 SEAM-15 row updated. The KEY fragment `schemas/errors/key.v1.toml` is not created here: SEAM-15 registers it and assigns ordinals append-only, and then golden fixtures and generated code follow, as for `ext.v1.toml`. No existing kind, code, ordinal, exit number, INV, CT or OD changed |
| 0.10 | 2 November 2026 | Problem titles per kind (lane nv-stx3, from the WP-D0-06 slice 2 gap report on #362; owner ruling, lane nv-stx, 2 November 2026). §3.21 said `title` is "Fixed per kind" but listed no titles. **Changes:** (1) the new "Problem title per kind" table after the §3.21 status table, one row per kind, because the status table groups several kinds per row and so cannot hold them; (2) one rule with no exceptions: the title is the kind `code` in sentence case (ASCII, ≤ 120 characters, no ID, name or scope datum, fixed per kind; a concealed rejection takes the title of the kind it renders as); (3) `kinds.v1.toml` gains a required `title` key, `cargo xtask codegen` refuses a title that breaks the rule and generates `ErrorKind::title()`, and CT-ERR-05 compares the code with the table; (4) the §3.21 example title is aligned from "Request validation failed" to "Validation failed". Titles are append-only with their kinds, and changing one is a §5 change. `nv-stx-errors` `SEAM_VERSION` and every SEAM-20 schema header move to 0.10. No kind, code, ordinal, exit number, status, INV, CT or OD changed |
| 0.12 | 3 November 2026 | SEAM-13's error fragment `schemas/errors/id.v1.toml` (domain `0x0D`, header SEAM-13 0.17 after #454), drafted by lane nv-stx7 (SEAM-13 owner) on the XO's order because the WP-D0-03 DEV-0 runner refuses a negative assertion whose expected code is not registered (Milestone A). SEAM-13 §6.1 now gives a §3.3 kind and a `RetryClass` name for every live row, so the fragment registers its 29 Active codes, ordinals 1-29 in table order with combined rows split in written order, effect `none` (every §6.1 refusal precedes a grant), messages naming no node, key, certificate or tenant. The two codes SEAM-13 retired before first use are never registered. §3.6: SEAM-13 leaves the "no kind" list, and the five ID seed rows are removed because the owner's table matches each (§3.6's own rule). Golden fixture `schemas/errors/fixtures/id/codes.v1.json`, hand-written from SEAM-13 §6.1 (CT-ERR-02), generated `generated/id.rs`; `ct_err_02_id_codes_resolve` (named codes resolve, retired and invented names do not); `nv-stx-identity` gains a test-only dev-dependency on `nv-stx-errors` so that every `IdCode` it raises is checked against the registry. 0.11 is reserved for nv-stx8's `ErrorStatus` wire form. `nv-stx-errors` `SEAM_VERSION` and every SEAM-20 schema header move to 0.12. No kind, existing code, ordinal, mapping, exit number, INV, CT or OD changed |
| 0.13 | 3 November 2026 | SEAM-17's error fragment `schemas/errors/mgt.v1.toml` (domain `0x11`, header SEAM-17 0.12). Drafted by lane nv-stx4 on the XO's order, because nv-stx2's WP-D0-03 DEV-0 runner refuses a negative whose expected `detail_code` is not registered (Milestone A). HELD for nv-stx, the SEAM-17 and SEAM-20 owner. Numbered after #462's 0.11 and #460's 0.12, and renumbered at merge in merge order. **What it registers:** a §3.6 "MGT registration" paragraph records that SEAM-17 §3.8 gives a kind and a `RetryClass` for every live row, so the fragment registers 17 codes (ordinals 1-5 and 7-18). Ordinal 6 (`MGT_SESSION_EXPIRED`, retired before first use) is `[[reserved]]`. **Classification:** the nine codes §3.6 did not list are accepted as SEAM-17 proposes them, which approves `MGT_OPERATION_NOT_APPROVABLE`; `MGT_AUTHORITY_MISMATCH` keeps the owner's `no` over the `misdirected` default. Effect is `none` and HTTP is the kind default for all 17, so there is no override. **Moving together:** `schemas/errors/fixtures/mgt/codes.v1.json` (hand-copied golden, CT-ERR-02); `generated/mgt.rs` (codegen) wired into `DOMAINS`; a document oracle test that reads SEAM-17 §3.8's table; `nv-stx-errors` `SEAM_VERSION` and the SEAM-20 schema headers at 0.13; both skills. No kind, existing code, ordinal, exit number, INV, CT or OD changed |
| 0.14 | 3 November 2026 | The `ErrorStatus` wire form (lane nv-stx8; drafted as 0.11 and renumbered after #460 merged 0.12 and #469 merged 0.13; XO order of 3 November 2026; D36, needed for the SEAM-08 SESSION_ERROR body; HELD; reviewers nv-stx, plus nv-stx5 for the MD side). New `schemas/errors/error-status.v1.proto` (the §3.22 messages, unchanged), with golden encodings in `schemas/errors/fixtures/error-status.v1/` from the independent encoder `tools/fixture-ref/error_status.py`. §3.22 now numbers the `ReconcileRef` wire kinds (1-9) with their field rows, and makes the decoding rules exact: the `Internal`-only audience, a peer's effect never weakened, `partial` read as `unknown` until §3.18, the caller's reconcile identity, the bounds, and malformed or missing statuses. `err.v1.toml`: `ERR_UNKNOWN_CODE` and `ERR_MALFORMED_MESSAGE` gain `effect_allowed = ["unknown"]`, which these rules and §3.27 need. `nv_stx_errors::map::rpc` implements them (CT-ERR-03, unit and golden halves). `SEAM_VERSION` and the five SEAM-20 schema headers move to 0.14. No kind, ordinal, exit number, INV, CT or OD changed |
| 0.15 | 3 November 2026 | SEAM-12's error fragment `schemas/errors/net.v1.toml` (domain `0x0C`, header SEAM-12 0.4), drafted by lane nv-stx2 on the XO's order because the WP-D0-03 DEV-0 runner refuses a negative assertion whose expected code is not registered (Milestone A). SEAM-12 0.4's §6 table gives a §3.3 kind and a §3.10 `RetryClass` name for every live row, and §3.6 accepts it as written, with no override row: the fragment registers the 25 live codes, ordinals 1-26 in table order, effect `none` (every §6 refusal precedes any work), `retry_allowed` the row's class alone, messages naming no address, interface, port holder, host, endpoint, alias or tenant (INV-ERR-05). Ordinal 7, `NET_PREAUTH_EXHAUSTED`, retired before first use in favour of SEAM-21 `ADM_PREAUTH_BUDGET`, is a `[[reserved]]` ordinal and its name is never registered, as for SEAM-07's ordinal 31. §3.6: SEAM-12 leaves the "no kind" list, and the `NET_MISDIRECTED` seed row is removed because the owner's row now states the same `misdirected`, `client_restart`; §11 SEAM-12 row updated. Every kind the fragment uses already has a §3.20 S3 row and a §3.21 status, and no NET code carries an `s3` or `http` override: the listener codes reach S3 clients only as a TLS alert, a closed connection or SEAM-07's `421`, never an error document. Golden fixture `schemas/errors/fixtures/net/codes.v1.json`, hand-written from SEAM-12 §6 (CT-ERR-02), generated `generated/net.rs`; `ct_err_02_net_codes_resolve` (every fixture code resolves Active with its kind and retry; ordinal 7, `NET_PREAUTH_EXHAUSTED` and an invented name do not); the `nv-stx-testkit` runner accepts `NET_TLS_SNI_UNKNOWN` as an expected guard and still refuses unregistered NET names. `ct_err_02_net_registry_equals_seam12_table` reads SEAM-12 §6 itself, so the owner's table, not the fragment or the fixture, is its oracle (as `ct_err_02_mgt_registry_equals_seam17_table` does for MGT). Drafted as 0.13 and renumbered twice: #469 merged 0.13 (MGT) and nv-stx8's `ErrorStatus` wire form (#462) merged 0.14. `nv-stx-errors` `SEAM_VERSION` and every SEAM-20 schema header move to 0.15. No kind, existing code, ordinal, mapping, exit number, INV, CT or OD changed |
| 0.16 | 3 November 2026 | Per-code management HTTP status (lane nv-stx2, XO order of 3 November 2026; HELD; SEAM-20 owner review nv-stx). §3.21's approved per-code `http` overrides become registrable. The `errors-registry` generator reads the §3.21 table from this document and accepts a fragment's `http` only as a row of it, with the row's kind and status, refuses an approved code whose fragment omits it, and allows a row whose code is not registered yet (CT-ERR-01). `CodeEntry` carries the status (`http_override`), an overridden entry is generated as `CodeEntry::new(...).with_http(N)` (every other generated file is byte-unchanged), and `map::problem::http_status_for` / `http_status_of` render it, otherwise the kind's status, which `http_status(kind)` keeps unchanged (no kind maps to 429). `Problem::check` gains `StatusMismatch`: the `status` is the registered `detail_code`'s override when it has one, otherwise the status of the `code` kind (413 for `limit_exceeded`) (CT-ERR-05). The override is the problem document's status only: S3, RPC `ErrorStatus` and CLI exits stay kind-based. Registered: `AUZ_RATE_LIMITED` as AUZ ordinal 30 (`overloaded`, `backoff`, `http = 429`; the next free ordinal, signed off by the SEAM-14 owner; `auz.v1.toml` header comment only, no SEAM-14 change), and the new partial `schemas/errors/adm.v1.toml` (domain `0x15`, header SEAM-21 0.3) with `ADM_RATE_LIMITED` and `ADM_PREAUTH_BUDGET` at their SEAM-21 §6.1 table positions, ordinals 6 and 8 (`overloaded`, `backoff`, `http = 429`). The other 20 ADM rows wait for SEAM-21's own fragment, an additive completion (§3.6). The four `CON_*` rows register with SEAM-23's `con.v1.toml`. Oracles: `tests/ct_err_01_http_overrides.rs` reads the §3.21 table itself (every approved registered code carries the row; every other code has no override and keeps its kind's status; a per-code status shows on the wire), the golden fixture `fixtures/adm/`, and SEAM-14's `auz_error_registry.rs` (ordinal 30, `http` 429). `nv-stx-errors` `SEAM_VERSION` and every SEAM-20 schema header move to 0.16. No kind, existing code's classification, ordinal, mapping, exit number, INV or OD changed |
| 0.17 | 3 November 2026 | SEAM-23's error fragment `schemas/errors/con.v1.toml` (domain `0x17`, header SEAM-23 0.4). Drafted by lane nv-stx3 on the XO's order; HELD for nv-stx, the SEAM-20 owner and SEAM-23 reviewer. Drafted as 0.15 behind #473 (NET, merged 0.15) and nv-stx2's per-code `http` (#488, merged 0.16), then renumbered. **What it registers:** a §3.6 "CON registration" paragraph. SEAM-23 §6.1 classifies all 32 ordinals and the fragment registers all 32 in table order. Ordinals 6, 7, 9 and 12 (`CON_AUTHORIZATION_PENDING` 400, `CON_AUTHORIZATION_SLOW_DOWN` 400, `CON_AUTHORIZATION_EXPIRED` 410, `CON_ENROLLMENT_BUDGET_EXHAUSTED` 429) carry their §3.21 approved `http` overrides through the 0.16 generator, which now finds every approved row registered; §3.21's "Registered" sentence names them. **Classification:** the 26 codes §3.6 did not list are accepted as SEAM-23 proposes them; the owner's retry stands over the kind default for the three `fenced` rows, `CON_WRONG_CONSOLE`, `CON_REQUEST_EXPIRED` and the two `transport_failure` rows. Effect `none`; `CON_CHANNEL_DISCONNECTED` also allows `unknown` (requests in flight, `ReconcileRef::ChannelOperation`). **Moving together:** `schemas/errors/fixtures/con/codes.v1.json` (hand-copied golden of all 32, CT-ERR-02); `generated/con.rs` (codegen) wired into `DOMAINS`; `tests/ct_err_02_con_seam23_table.rs`, a document oracle that reads SEAM-23 §6.1 (every row registered with its kind and retry) and its §6.1 HTTP paragraph (the four statuses as `http_override`, none on the other 28); `nv-stx-errors` `SEAM_VERSION` and every SEAM-20 schema header at 0.17; both skills. No kind, existing code, ordinal, mapping, exit number, INV, CT or OD changed |
| 0.19 | 3 November 2026 | §3.6 MD table: classifies SEAM-03's new code `MD_GUARD_KEY_UNKNOWN` (ordinal 21 of `schemas/errors/md.v1.toml`; SEAM-03 0.17 §3.16 skeleton item (d), lane nv-stx's owner ruling of 3 November 2026 on #535): `stale_generation`, retry `refresh`, effect `none`, C2 only. A caller-named ID with no record is a concealed refusal the LB refreshes once, never `integrity_failure`. Drafted as 0.19 because open #531 holds 0.18; the number follows merge order at rebase (lane nv-stx5; the SEAM-03 owner reviews the row). `nv-stx-errors` `SEAM_VERSION` and every SEAM-20 schema header at 0.19; `generated/md.rs` regenerated by `cargo xtask codegen`. No kind, existing code, ordinal, mapping, exit number, INV, CT or OD changed |
| 0.20 | 3 November 2026 | DEP classifications and the FFI panic row (lane nv-stx, owner; drafted as 0.18 and renumbered 0.20 after #535 took 0.19). These are follow-ups of #492 (SEAM-19 0.25, core-upgrade reconciliation), #516 (`node.toml`, SEAM-19 §3.10), #527 (the SEAM-19 §3.27 BOM preflight) and #487 (SEAM-10 0.7, F47). **§3.6:** six SEAM-19 §6 codes gain a kind and a retry class: `DEP_CONFIG_UNKNOWN_KEY` (`validation_failed`, `no`), `DEP_ACTIVATION_UNCERTAIN` (`outcome_unknown`, `reconcile`, `ReconcileRef::Operation`), `DEP_UPGRADE_INTERRUPTED` (`state_conflict`, `no`), `DEP_LOADED_DIGEST_MISMATCH` and `DEP_INSTALL_INCOMPLETE` (`state_conflict`, `no`, `partial` allowed), and `DEP_PLATFORM_UNSUPPORTED` (`unsupported_feature`, `no`; the agent's process exit 69 is SEAM-19's service status, not the CLI exit). `schemas/errors/dep.v1.toml` registers them as ordinals 20-25, appended in row order. **§3.23:** `NVSTX_E_PANIC` (-63) maps to `FFI_PROVIDER_PANIC`, `internal`, `no`, provider fail-stop. There is no FFI fragment yet, so this row is documentation until one exists. Oracle: `ct_err_02_dep_018_rows_equal_the_registry` reads the §3.6 rows and checks the generated registry. `SEAM_VERSION` and every SEAM-20 schema header move to 0.20. No kind, existing code, ordinal, mapping, exit number, INV, CT or OD changed |
| 0.21 | 4 November 2026 | IO-REG, SEAM-05's error fragment `schemas/errors/io.v1.toml` (domain `0x05`, header SEAM-05 0.4). Lane nv-stx owns SEAM-20, SEAM-05 and SEAM-03 and decided it on 4 November 2026; the XO ruled that IO-REG ships before X7 and X5-b2. [PROPOSED]. **§3.6 "(0.21) IO registration":** SEAM-05 0.4 §6 gives every live row a kind and a `RetryClass`, and states that each row's effect is its kind's default; this seam accepts the table as written, with no override row. **Nine codes registered** at their table positions, the ones raised from X5-b2 and D9-3/D9-4: `IO_ADMISSION_REJECTED` 1, `IO_PRECONDITION_FAILED` 8, `IO_PUBLISH_CONFLICT` 9, `IO_CANDIDATE_ABANDONED` 19, `IO_GENERATION_EXISTS` 20 (new in SEAM-05 0.4, `internal`, retry `no`: a reused generation is not retryable), `IO_COMMIT_AMBIGUOUS` 21 (effect `unknown`, `ReconcileRef::Commit`), `IO_NOT_FOUND` 22, `IO_INTEGRITY_FAILURE` 24, `IO_STREAM_TERMINATED` 26. Ordinal 7, the retired `IO_PERMIT_MISMATCH`, is `[[reserved]]`. **Held rule** (the IO exception to "next free ordinal"): an unregistered live row keeps its table position as its ordinal, which no other code takes; it is registered only there, never deleted, renamed or moved, and a withdrawn one becomes a Retired row with a reserved ordinal. Every live row is not registered at once because a registered kind is append-only (INV-ERR-03) while §3.6 is final only at the M0 freeze. **IO table removed:** the §3.6 IO table is replaced by a pointer, so SEAM-05 §6 is the single copy (as 0.12 did for the ID seed rows). **No overrides needed:** every IO mapping is its kind's default, so no code carries a per-code `s3` or §3.21 `http` override. **Moving together:** the golden fixture `schemas/errors/fixtures/io/codes.v1.json`, hand-written from SEAM-05 §6, with the nine codes and all 30 positions (CT-ERR-02); generated `generated/io.rs`; tests `ct_err_02_io_codes_resolve`, `ct_err_02_io_retry_and_effect`, `tests/ct_err_02_io_seam05_table.rs` (the document oracle, `ct_err_02_io_registry_equals_seam05_table`) and `ct_err_02_io_no_ordinal_reused`; the `nv-stx-testkit` runner accepts `IO_PRECONDITION_FAILED` as an expected guard and refuses held and retired IO names; §11 SEAM-05 row updated. `nv-stx-errors` `SEAM_VERSION` and every SEAM-20 schema header move to 0.21. No kind, existing code, ordinal, mapping, exit number, INV, CT or OD changed |
| 0.22 | 4 November 2026 | Persist-failure narrowing (drafted by lane nv-stx3 for WP-D0-05 S4b, HELD for nv-stx, the owner; nv-stx ruling of 4 November 2026; provisional behind IO-REG's 0.21). X7's 0.23 (#619) merged first, so this row follows the 0.23 row and merges after it, and the Version row, `SEAM_VERSION`, the catalogue and every SEAM-20 schema header stay at 0.23. §4 management-host row: `MGT_LOCAL_PERSIST_FAILED` (effect `none`) covers only a batch refused before its first `write()`. A failed `write()` or `fdatasync()` is `ERR_OUTCOME_UNKNOWN` with a `ReconcileRef::Operation` (INV-ERR-13), and the restart replay decides. CT-ERR-44 names both halves. Lands with SEAM-17 0.15 (§3.6, the §3.8 row) and SEAM-19 0.28 (§3.20, §6). No kind, code, ordinal, mapping, exit number, INV, CT or OD changed |
| 0.23 | 4 November 2026 | The IO count after X7 (lane nv-stx, owner; in the X7 contract PR with SEAM-05 0.5, SEAM-14 0.16, SEAM-08 0.10 and SEAM-02 0.28; HELD). Drafted as 0.23 because open #613 holds 0.22; the number follows merge order at rebase. [PROPOSED]. **Why:** SEAM-05 0.5 registers `IO_NOT_RELEASED` at its held ordinal 23 in `schemas/errors/io.v1.toml`, so the fragment holds ten codes, while §3.6 "(0.21) IO registration", the §11 SEAM-05 row and this seam's skill still said nine. **§3.6:** ten codes at positions 1, 8, 9, 19, 20, 21, 22, 23, 24 and 26; `IO_NOT_RELEASED` takes its held ordinal under the held rule, with the kind and retry class of its SEAM-05 §6 row (no override row). **§11 SEAM-05 row:** ten. The skill's 0.21 and IO-registration sentences say ten. Text only: the fragment, `generated/io.rs`, the golden fixture `fixtures/io/codes.v1.json` and the CT-ERR-02 IO tests already carry ten codes from SEAM-05 0.5. `nv-stx-errors` `SEAM_VERSION`, the catalogue and every SEAM-20 schema header move to 0.23, and the `generated/` files whose source header moved get their new line-1 digest. No kind, code, ordinal, mapping, exit number, INV, CT or OD changed |
| 0.24 | 5 November 2026 | C2a, the S3 mapping registered (lane nv-stx8, XO ruling of 5 November 2026; HELD for nv-stx as SEAM-20, SEAM-01 and SEAM-07 owner and nv-stx7 as SEAM-14 owner; provisional number, the stamp derives it). **§3.20 becomes code.** `schemas/errors/s3-mapping.v1.toml` is §3.20's machine form: one row per kind (code, status, `Retry-After` rule) and a `[not_found]` table by `S3Resource`; `cancelled` and `transport_failure` → `ServiceUnavailable` 503, `gate_indeterminate` → `AccessDenied` 403, `idempotency_conflict` → `InternalError` 500 (defensive). The `errors-registry` generator reads SEAM-07 §3.23 from its document (no catalogue copy) and accepts a fragment's `s3` only as a catalogue code of status 400-599 whose kind column lists the code's kind, never the kind default, never on `ERR_CONCEALED_*` or a `not_found` code (which maps by resource, like `ERR_CONCEALED_NOT_FOUND`; INV-ERR-06); it emits `CodeEntry::with_s3` and `generated/s3_mapping.rs`. `nv_stx_errors::map::s3::to_s3(&err, S3Resource)` renders the override else the kind default; an unknown code renders `internal`. **Amended:** `to_s3` takes the resource, not the operation (L0 cannot name `nv-stx-s3`'s type), and `not_found` + `Service` renders `InternalError` 500 with nothing beyond the request ID and an `error!` log at the renderer (nv-stx's conditions). §3.21's "S3 stays kind-based" now reads "the `http` override never affects S3". Fragments: `s3.v1.toml` takes the 23 non-default SEAM-07 §3.23 overrides (SEAM-07 0.4) and `auz.v1.toml` `AUZ_CREDENTIAL_UNKNOWN`/`_REVOKED` → `InvalidAccessKeyId` (SEAM-14 §6). CT-ERR-01 and CT-ERR-04 rows name the new tests; `ct_err_04_s3_overrides` was red on main (25 codes) and is green. No kind, code, ordinal, retry class, effect, INV or OD changed |
| 0.26 | 5 November 2026 | WP-D0-05 S4c-1 (lane nv-stx3; HELD for nv-stx, the owner; version XO-assigned 5 November 2026; with SEAM-01 0.63, SEAM-02 0.31, SEAM-12 0.7 and SEAM-18 0.11 in one contract PR). (1) **§3.6 TEL row:** `TEL_AUDIT_RESERVE_FULL` is registered in SEAM-18's `schemas/errors/tel.v1.toml` as TEL ordinal 1, effect `none`, with the kind and retry class this table already gave (`resource_exhausted`, `after_change`); generated `nv_stx_errors::tel`. TEL is a partial domain: no other TEL code is registered until SEAM-18 states its kind and `RetryClass`. (2) **§3.16 idempotency record, `result` row (nv-stx ruling P12, 4 November 2026):** a route its owning seam names secret-bearing (SEAM-17 0.16 §3.10.5, the local claim routes) stores `http_status` and `resource_id` only, with no body. A replay passes the same scope check first, then answers that status and resource with the owner's warning that the secret is not replayed; a secret is never stored to make a replay possible (SEAM-14 INV-AUZ-42). (3) **§3.16 binding digest:** on such a route the members the owner names as secret inputs (the claim's `password`) are removed from the body before JCS, so `body_digest` is never a fast, unsalted hash of a secret at rest. A changed body still conflicts ([ARCH] ADMIN §3 L100, INV-ERR-24): the owner names verification material its records already hold for each secret input left out (SEAM-17: the account's `LocalAccountVerifier`), and a replay checks the supplied secret against it under the owner's hash permit before answering; a mismatch is `409` `ERR_IDEMPOTENCY_KEY_REUSED`, with no status or `resource_id` shown, so holding the key alone discloses nothing. A secret input with nothing to check against stays in the digest. INV-ERR-24 and CT-ERR-11 gain the same note |
| 0.28 | 5 November 2026 | `CON_CLAMP_MAP_FULL` registered (lane nv-stx3, SEAM-23 owner, for SEAM-23 0.6's OD-CON-29; version XO-assigned; HELD for nv-stx, the SEAM-20 owner). **§3.6 "CON registration":** SEAM-23 §6.1 now classifies 33 ordinals and the fragment registers all 33; the new bullet "Ordinal 33" accepts `CON_CLAMP_MAP_FULL` as SEAM-23 proposes it: the `ConsoleBinding` clamp map a new-binding reservation must write would hold more than 64 entries after settled entries are pruned (a map of exactly 64 that the reservation does not grow succeeds), so the reservation is refused alone at the card before any journal write and needs operator action (SEAM-23 §3.5.1); a console that receives a create it cannot honour, `binding_floor` = `u64::MAX` included, answers `CON_OWNER_CONFLICT`, never an `internal`-kind code (SEAM-23 §3.4.2). Kind `resource_exhausted` with its default retry `after_change` and effect `none`, so no override bullet; no per-code `http` (the kind's 503). The derived counts follow: 29 codes render their kind's status, 27 are accepted beyond the six seed rows, effect `none` for all 33. **Moving together:** `schemas/errors/con.v1.toml` (ordinal 33, `since = "0.6"`, header comment), the hand-written golden line `"CON_CLAMP_MAP_FULL": "0x17000021 resource_exhausted after_change none"` in `schemas/errors/fixtures/con/codes.v1.json`, the CON count 33 in `crates/nv-stx-errors/src/registry.rs`'s golden test and in `tests/ct_err_02_con_seam23_table.rs` (which reads SEAM-23 §6.1 from the document), both skills' counts, and `crates/nv-stx-errors/src/generated/con.rs`, regenerated by `cargo xtask codegen`, never by hand. No kind, existing code, ordinal, mapping, exit number, INV, CT or OD changed |
| 0.29 | 6 November 2026 | §3.6 MD table: classifies SEAM-03 0.32's three bucket-admin codes (ordinals 22-24 of `schemas/errors/md.v1.toml`; lane nv-stx3; the number is the XO's; [PROPOSED]): `MD_BUCKET_EXISTS` and `MD_BUCKET_OWNED` `already_exists`, `MD_BUCKET_NOT_EMPTY` `state_conflict`, all retry `no`, effect `none`. The S3 kind default of `already_exists` is `BucketAlreadyOwnedByYou` and of `state_conflict` 400 `InvalidRequest`; so `MD_BUCKET_EXISTS` carries the per-code `s3 = "BucketAlreadyExists"` and `MD_BUCKET_NOT_EMPTY` `s3 = "BucketNotEmpty"` (SEAM-07 §3.23 catalogue codes, 409, each listing the code's kind); `MD_BUCKET_OWNED` renders its kind default. `generated/md.rs` regenerated by `cargo xtask codegen`; the MD golden fixture and the registry count (24) follow. No kind, existing code, ordinal, mapping, exit number, INV, CT or OD changed |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 9 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 8 November 2026 | Lane nv-stx3's pilot rows of merged #1175 and #1196: §3.25 (channel ErrorStatus reconcile kinds, ERR_DEADLINE_EXCEEDED as the GOAWAY reason on a renewal timeout). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | Lane nv-stx3's row of merged #1321 (SEAM-20 owner ruling, 8 November 2026): §3.21 `reconcile.kind` gains `request` (appended): `id` is the document's own `request_id`, allowed only where the route's journal batch carries an audit record holding it; `Problem::check` refuses any other id; the node audit read answers 503 after an unknown outcome until the journal settles. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | §3.12 Retry-After: an nv-stx-lb 503 ServiceUnavailable with no hint of its own carries 1 s while any storage session is down. The lb no longer exits on storage loss: it stays up, answers 503 and re-establishes (q81, #1666; lane nv-stx6's draft, agreed by owner lane nv-stx) [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1642 (WP-D2-04 task 2, lane nv-stx6; row by owner lane nv-stx): §3.12 records the backoff as implemented in `crates/nv-stx-errors/src/backoff.rs`: `BackoffPolicy {initial, multiplier, cap, max_attempts, jitter}` (no `max_alternates` or `min_attempt_budget` yet), `delay(attempts, draw: u64)` with one caller-supplied uniform draw instead of a `rand_core` RNG, the `EXT_JOB` const as the `ext.job` row, consumed by nv-stx-storage `exec::jobs::Jobs::finish`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1619 (S4.14 slice 1, lane nv-stx7; row by owner lane nv-stx): §3.26 `nv-stx-kms backup verify` exits 0 verified, 1 refused, 64 usage (any other flag, share flags included), 78 input unreadable. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1641 (S4.14 task 7 slice 2, lane nv-stx7): §3.26 lists `nv-stx-kms backup export`'s exits: 0 exported, 1 refused, 64 usage (any other flag or a share-looking argument), 78 unreadable state, manifest or descriptor or an existing or unwritable `--out`, 70 local failure. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | `.yaml` registry mentions follow #1396 (f323dfcb3): metrics.v1.toml. §3.27's metrics row names SEAM-18's `schemas/telemetry/metrics.v1.toml`; history rows keep their wording. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | §3.6 classifies SEAM-16's newly registered `EXT_BINDING_SUSPENDED`/`EXT_BINDING_REVOKED` (`state_conflict`, `after_change`) and `EXT_CAPABILITY_DENIED` (`permission_denied`, `no`), `ext.v1.toml` ordinals 9-11 (#1655 d39f07bc1), as the owner proposed. The ordinals 12/13 rows wait for #1592. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | §3.16: the binding-digest tuple's encodings as built (#1540 via #1542; XO ruling option (a), 9 November 2026): `u8` one byte, `Str`/`Bytes` a u16 big-endian length then the bytes, `Opt` tag 0x00 or 0x01 + value, over 65,535 bytes refused, never truncated; CT-ERR-14 vectors. Node `0x0042` retention on the boot clock (#1874; SEAM-20 owner and XO rulings, 10 November 2026): R = OD-ERR-06's 24 h, each record stamped with `boot_id` and `CLOCK_BOOTTIME` ns at its terminal outcome, expired only when the elapsed time is proven (same boot: the difference; another boot: the current boot clock), kept when unprovable or foreign; one `expired()` for lookup and capacity; no row deleted, replay skips expired records, compaction rule owed with S4c-2d. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 12 November 2026 | §3.6 classifies the four EXT codes of the S2.2 installation slices as registered in `schemas/errors/ext.v1.toml` on main: `EXT_PACKAGE_REFERENCED` (ordinal 12, `state_conflict`, `no`; the staged-artifact DELETE, #1908 103face8e), `EXT_INSTALLATION_ACTIVE` (13, `state_conflict`, `after_change`; an installation DELETE or revoke in a state that does not allow it, #1908), `EXT_REVOKE_STOP_PENDING` (16, `state_conflict`, `backoff`; a create whose preempting Stop of a revoked provider did not finish, #1940 9341ef8a0) and `EXT_PROVIDER_STOP_FORCED` (17, `deadline_exceeded`, `no`, effect `committed`; only the terminal detail code of a DELETE drain whose provider was stopped after the grace, #1969 e9839f185). Ordinals 14-15 stay `EXT_HOOK_ERROR` and `EXT_HOOK_INDETERMINATE`. Text only, no code change. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: §3.6 KMS registration, recorded as built by #3076 (lane nv-stx7, SEAM-22 B0; SEAM-20 §3.6 review by the owner nv-stx, 18 November 2026, no HIGH). `schemas/errors/kms.v1.toml` registers domain `0x16` (`KMS`, the §3.2 row) with the 23 live `KMS_*` codes of SEAM-22 §6. Ordinals follow that table's order. Ordinal 8 (`KMS_AUDIT_UNAVAILABLE`, retired before first use on 31 October 2026) is `[[reserved]]`, never registered and never reused. `TEL_AUDIT_RESERVE_FULL` stays SEAM-18's code and is not registered here. Kinds and retry classes are exactly §6's, including the seeded `KMS_SEALED`, `KMS_HSM_UNAVAILABLE` (`dependency_unavailable`, `backoff`) and `KMS_QUORUM_UNAVAILABLE` (`quorum_unavailable`, `backoff`). The non-default retry classes are SEAM-22's rulings: `fenced` -> `no` (`KMS_MEMBER_NOT_ADMITTED`, `KMS_ROLLBACK_DETECTED`, `KMS_DEV_MODE_CONFLICT`); `not_ready` -> `backoff` (`KMS_PROVISIONING`, `KMS_BACKUP_PENDING`); `state_conflict` -> `after_change` (`KMS_BACKUP_DEPENDENCY`) or `backoff` (`KMS_LIVE_LEASES`); `deadline_exceeded` -> `after_change` (`KMS_CEREMONY_EXPIRED`). Effect is `none` for every code. `KMS_QUORUM_UNAVAILABLE` also allows `unknown`, because a quorum commit that failed after the proposal left the leader may still have committed; the client retries with the same `request_id` (INV-ERR-13; SEAM-22 §6 "Leader crash between commit and response"). No `http` override: each code renders its kind's §3.21 status. CT-ERR-02 (`crates/nv-stx-errors/tests/ct_err_02_kms_seam22_table.rs`) checks the registry against the SEAM-22 §6 table read from the seam document. |
| 1.0 | 19 November 2026 | Daily docs 20261119: §3.28, recorded as built by #2582 (S3.7 part 1, XO-accepted design 15 November 2026): `ext.hook.timeout` and `ext.worker.kill` are armed through the bed fault path, not the PDK fault API. `NVSTX_BED_FAILPOINTS` (`<name>=<prefix>` or `<name>@<hook>=<prefix>`) is read once at nv-stx-storage start in a storage built with `dev-worker,dev-failpoints`, and their rows in `schemas/records/mgmt/failpoints.v1.json` carry `armed_by: bed-env`, where `dev.faults.arm` marks the rows the PDK fault API arms. `ext.outbox.duplicate`, the same §3.28 row's third name, is armed the same way (#3033, `armed_by: bed-env`). The compile rule is unchanged: only `dev-failpoints` builds carry them, and `xtask dist` refuses the feature in every artifact graph (`crates/nv-stx-extension/Cargo.toml:28`). |
| 1.0 | 20 November 2026 | Docs for OQ-D0-17 (B) slice 1 (#3336): the §3.6 row classifies `DEP_ROLL_QUORUM_UNSAFE`, registered code-first at DEP ordinal 29 in `schemas/errors/dep.v1.toml`: `insufficient_capacity`, `after_change`, effect `none`, 409 by the kind, no per-code `http`. It is the SEAM-19 §3.19 step (2) quorum gate of a `third-party-runtime` plan, where unknown counts as unsafe (SEAM-11 `SafetyReport`). No code changed. [PROPOSED] |
| 1.0 | 20 November 2026 | Docs for OQ-D0-17 (B) slices 2-4: §3.6 adds the rows owed for the three DEP codes registered code-first in `schemas/errors/dep.v1.toml`, each with no per-code `http`. `DEP_HELPER_REFUSED` (ordinal 26): `permission_denied`, `no`, effect `none` with `partial` allowed, 403; it is also the roll's refused activation or restart. `DEP_MODE_EPOCH_STALE` (ordinal 27): `fenced`, `no` (not the kind's `refresh`: not retryable in that epoch), effect `none`, 409. `DEP_GENERATION_CONFLICT` (ordinal 28): `stale_generation`, `refresh`, effect `none`, 409. The registration paragraph now counts 29 DEP codes, and the `DEP_ROLL_QUORUM_UNSAFE` row also names the started roll's gate refusal (slice 3). The rows use the `(1.0, ordinal N` marker, so `ct_err_02_dep_018_rows` still reads only the 0.20 rows 20-25. |
<!-- nv-stx:seam-changelog end -->
