<!-- x-nv-stx-seam: SEAM-18 -->
<!-- x-nv-stx-seam-version: 1.0 -->
# OTLP export profile v1

Owner: SEAM-18 (§3.29 row "OTLP profile v1"). This file is the profile the row names: how CP-006 sends one node's
system-scope metrics to an OTLP collector. The transport rules are the S4.22 owner ruling Q3 (lane nv-stx3, 10 November
2026); the mapping rules are what `crates/nv-stx-telemetry/src/export/otlp.rs` implements. Everything here is
[PROPOSED] unless tagged [ARCH]; the [ARCH] base is "CP-006 provides scoped adapters with an initial qualified OTLP export
profile" (CPD §3 L127), with cumulative temporality and resets visible (SEAM-18 §3.29; CHECK §External Anchor Table L226).

Upstream definitions: `opentelemetry-proto` `v1.11.1` (commit `b3f75588eb23c5fca62264edd05d382de49beb1a`), vendored
unmodified under `vendor/opentelemetry/upstream/raw.githubusercontent.com/open-telemetry/opentelemetry-proto/v1.11.1/`
with their digests in `vendor/opentelemetry/INDEX.md` and `SHA256SUMS`. The Rust messages are written by hand with prost
derive (no protoc, no prost-build, no build script) and carry only the fields this profile sets or reads.

## 1 Scope of v1

- **Metrics only in DEV-3.** Logs and traces are not exported by v1; a later profile version adds them field by field
  from SEAM-18 §3.4 and §3.13.
- **System scope only.** One request carries one node's system-scope (S1) series. A namespace sink is not served by
  v1.
- **Never audit.** An OTLP sink never receives or acknowledges audit (SEAM-18 INV-TEL-06, CT-TEL-11; refused at
  configuration with `TEL_AUDIT_SINK_UNQUALIFIED`).
- **Off the request path.** Export failure never changes an S3 or management outcome (SEAM-18 INV-TEL-36, CT-TEL-19).

## 2 Transport

| Item | Rule |
|---|---|
| Protocol | OTLP/HTTP, HTTP/1.1 |
| Method and path | `POST /v1/metrics` |
| Request body | The protobuf encoding of `opentelemetry.proto.collector.metrics.v1.ExportMetricsServiceRequest` |
| `Content-Type` | `application/x-protobuf` (request; a protobuf response is read as the same type) |
| Compression | None: no `Content-Encoding` header, the body is sent as encoded |
| TLS | TLS 1.3 only, server certificate verified against the trust anchors and server identity of the sink's egress grant (SEAM-12); never the OS trust store (SEAM-01 INV-WS-53). No client certificate in DEV-3: a sink that names `credential_ref` is refused at validate and apply (ruling Q5) |
| Destination | Exactly the grant's scheme, host and port (SEAM-12; ruling Q13); no redirect is followed |
| Request target | The endpoint's path with `v1/metrics` appended after one `/` (the OTLP/HTTP base-endpoint rule); an endpoint with no path gives `/v1/metrics` (owner ruling, 10 November 2026) |

## 3 Responses

| Response | Exporter action |
|---|---|
| `200` | Success. The body is an `ExportMetricsServiceResponse`; `partial_success.rejected_data_points` points are counted as dropped (plane `metrics`). An empty body or an absent `partial_success` means none were rejected. A non-empty body is decoded only when the response's `Content-Type`, without parameters and compared case-insensitively, is `application/x-protobuf`; any other type, a body that does not decode, or a negative count is counted as a rejected batch and never retried |
| `429`, `502`, `503`, `504` | Retried (the OTLP/HTTP retryable statuses): exponential backoff from 1 s, doubling to at most 5 min, each delay drawn uniformly from its upper half (jitter). A `Retry-After` given in seconds is honoured, clamped to 1 s to 5 min; an HTTP date is ignored |
| Connection, TLS or timeout failure | Retried as `429` |
| `3xx` | Refused, never followed (SEAM-12: the egress grant's redirect policy is deny); counted as a rejected batch |
| Any other status, a non-200 `2xx` included | Rejected: the batch is dropped and counted; not retried (owner ruling, 10 November 2026) |

A retried batch stays queued (S4.22 S3): every batch waits in the exporter's per-node spool (64 MiB over all sinks,
metrics only, in memory) until it is accepted or rejected. While a retry is pending the sink is `backing_off` and
nothing else is sent to it; the next attempt is due at the delay above, and a success resets the delay to 1 s. When a
new batch does not fit, the oldest batches of the whole spool are dropped first and counted on their sinks. A new
configuration generation starts with an empty spool. Because every series is cumulative, a later batch still
carries the totals.

The counters behind "counted" are the S4.22 Q2 export rows owned by SEAM-18 (sink, plane and outcome labels); they are
registered with the exporter (S2b-2), not by this file.

## 4 Mapping (what `export::otlp` encodes)

Input: the same families and samples `export::prometheus` renders, every sample in the system scope, plus two resource
strings, the producer epoch and the observation time, all from the caller. The encoder is pure: no I/O and no clock.

### 4.1 Request shape

- Exactly one `ResourceMetrics` with exactly one `ScopeMetrics`.
- Resource attributes, in this order, each a string `AnyValue`:
  - `service.name`: the emitting service (for example `nv-stx-storage`);
  - `service.instance.id`: the producer's identity text. SEAM-18 §3.29 names the `ProducerId` here; until SEAM-02 kind
    0x00A0 has an issuer (ruling Q4, SEAM-01 Q14), the caller supplies the text;
  - `nvstx.scope`: `system`.
  Each of the first two must be 1 to 64 bytes, or nothing is encoded.
- Instrumentation scope: name `nv-stx-telemetry`, no version.
- No `schema_url`, exemplars, flags, min or max.

### 4.2 Metrics

| Registry type | OTLP | Points |
|---|---|---|
| counter | `Sum`, `is_monotonic = true`, `AGGREGATION_TEMPORALITY_CUMULATIVE` | `NumberDataPoint`, `start_time_unix_nano` = producer epoch |
| gauge | `Gauge` | `NumberDataPoint`, no start time |
| info | `Gauge` | `NumberDataPoint`, integer value 1, no start time |
| histogram | `Histogram`, `AGGREGATION_TEMPORALITY_CUMULATIVE` | `HistogramDataPoint`, `start_time_unix_nano` = producer epoch |

- `name` is the registry name unchanged (counters keep `_total`); `description` is the registry row's help text;
  `unit` is UCUM: seconds `s`, bytes `By`, ratio `1`, a count or unitless metric none (so a collector adds no suffix).
- Every point carries `time_unix_nano` = the observation time. The producer epoch must not be after it.
- The exporter reads one wall clock once per batch, and that reading gives both times. The producer epoch is the
  observation time of the first batch of a producer instance. It is re-anchored to the current observation time when
  the producer instance changes (a restart of the producing service) or when the observation time is before the epoch
  (the wall clock stepped back). A collector sees a reset; a batch is never refused for a clock step.
- A value of an exact integer kind is `as_int` (`sfixed64`); one above 2^63 - 1 is `as_double`. A float is `as_double`.
- A histogram point carries `count` = the sum of the bucket counts, `sum`, `bucket_counts` = the registry set's
  per-bucket counts as given (OTLP counts are per bucket, not cumulative, one more than the bounds), and
  `explicit_bounds` = the registry set's bounds without the final `+Inf`.
- Attributes are the sample's labels as string `AnyValue`s, in the registry row's key order.
- A family with no samples is left out; metrics appear in the input order.

### 4.3 What never leaves (SEAM-18 INV-TEL-09, INV-TEL-10; CT-TEL-05)

The request is refused as a whole, so no byte of it exists, when any family or sample:

- is a metric the registry does not export in the system class, or a sample of another scope;
- carries a label key the row does not declare, a key twice, a value of the wrong kind or a wrong bucket count (the
  `export::prometheus` checks);
- carries a registry-wide key whose scopes exclude the system scope (`bucket`, `binding`, `hook`), or a value the series
  budget would not admit: outside its closed enum, or over 64 bytes, unless it is `__overflow__`.

Label values are plain strings: no `Redacted<T>` or `NeverEmit` type has a path into a sample.

## 5 Versioning

This file is version 1 of the profile. A change to §2 or §3 that a collector can observe, or to §4's encoding, is a new
profile version (`otlp-export-profile.v2.md`) chosen per sink; v1 stays as written. Re-vendoring a newer upstream tag
changes no rule here unless the encoding changes.

## 6 Open items

- **`service.instance.id`.** Caller-supplied text until the agent mints `ProducerId` (ruling Q4); the agent supplies
  its node ID's text.

The request target (§2) and the treatment of a non-200 `2xx`, an undecodable `200` and a negative count (§3) are
settled by the owner rulings of 10 November 2026. `502` and `504` joined the retried statuses, and the `Content-Type`
check and the epoch re-anchor were written, before any exporter used this profile (S2b-1 review, applied in S2b-2).
