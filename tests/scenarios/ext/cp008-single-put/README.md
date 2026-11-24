# CP-008 real-card scenario set (S3.9, WP-D2-09 task 6)

Eleven scenarios, `tests/scenarios/ext/cp008-*/scenario.toml`, one per row of the WP-D2-09 table. The behaviour they
check is `plugins/cp-008-derived-output/README.md`; the format is `tests/scenarios/src/scenario/mod.rs`. Each file's
header states what it shows, what it needs and what it cannot assert.

| # | Scenario | CT | Runs on the card today |
|---|---|---|---|
| 1 | `cp008-single-put` | CT-IO-25, CT-S3-19 (subset) | Yes; body, HEAD headers and range not asserted (H1, H2, H3) |
| 2 | `cp008-duplicate-event` | CT-EXT-39, CT-ERR-30 | Yes, on bed B2; output version count not asserted (H5) |
| 3 | `cp008-two-versions` | CT-EXT-39 | Yes, on bed B2 and an unversioned bucket, version 1 settled before version 2; two live versions reordered NOT_AVAILABLE (P5); per-summary content not asserted (H1, H5) |
| 4 | `cp008-worker-killed` | CT-ERR-29 | Yes on bed B3 with #4047's one-shot arm: one kill, retry on a fresh worker, its summary published; lease expiry NOT_AVAILABLE (P3), output version count not asserted (H5) |
| 5 | `cp008-cancel-disable` | CT-EXT-38 | Stops `Unsupported` at the disable with `cancel` (P1); stale in-flight worker NOT_AVAILABLE (P4) |
| 6 | `cp008-job-failure` | CT-EXT-29 | Yes |
| 7 | `cp008-source-acl-revoked` | CT-EXT-32, CT-AUZ-49 | Yes, on bed B4 (class `tier-b`); range and COPY source NOT_AVAILABLE (H3, H4) |
| 8 | `cp008-second-bucket` | CT-AUZ-34 | Deny half yes; allow half NOT_AVAILABLE (P2), its steps kept commented out |
| 9 | `cp008-lock-retention-quota` | CT-EXT-31, CT-LK-32 | Lock third yes; retention (H6) and quota (H7) NOT_AVAILABLE |
| 10 | `cp008-self-trigger` | CT-EXT-40 (subset) | Yes |
| 11 | `cp008-multipart-copy` | CT-IO-50 (CP-008 half) | Multipart half yes (unversioned bucket, P5); COPY half NOT_AVAILABLE (H4) |

## Package

An unsigned development build of CP-008, packed with `nv-stx-plugin pack` from `plugins/cp-008-derived-output/` and
deployed through the console channel only (`/nv-dev-deploy plugin ...`), never copied onto the card. Its release digest
(`sha256:<64 lower hex>`) is `--var cp008_release`.

## Bed

- **B1 (every scenario but 4).** CP-008 installed or staged on the node. One FRESH bucket per scenario run, because no
  route deletes a binding, and the Idempotency-Keys derive from `{bucket_id}`. A destination grant per bucket for the
  CP-008 release (`nv-stxctl grant create --bucket <b> --release <64 hex>`). It prints the SEAM-02 `gt_…` text, while
  the binding body's `output.destination_grant` takes the same ID as 32 lower-case hex, so the kit converts the ID
  (`--var destination_grant`). Scenario 6 needs no grant. A management token of the tenant root (install) and the bucket
  owner (bind). Every scenario uses an unversioned bucket (P5). Scenario 8 also needs a second bucket of the same namespace
  with no CP-008 grant.
- **B2 (scenarios 2, 3).** nv-stx-storage built with `dev-failpoints` and started with
  `NVSTX_BED_FAILPOINTS=ext.outbox.duplicate=scenarios/ext/cp008-duplicate-event/,ext.outbox.duplicate=scenarios/ext/cp008-two-versions/`.
  Capture storage's log: the WARN `bed failpoint hit: ext.outbox.duplicate …` is the evidence that the duplicate was
  delivered.
- **B3 (scenario 4 only).** The bed `[dev_worker]` route instead of a /v1 binding: `exe` and `release_digest` of the
  CP-008 worker, `slot_uid`, `committed = true`, `output_grant` = the run bucket's grant (32 hex),
  `capabilities = ["derived.create", "source.read"]`, built with `dev-worker` and `dev-failpoints`, and started with
  `NVSTX_BED_FAILPOINTS=ext.worker.kill@object.committed:1=scenarios/ext/cp008-worker-killed/killed/` (the
  one-shot form of #4047; the always-on form kills every retry and is not what the scenario asserts).
- **B4 (scenario 7).** `[dev_gate] lineage = true` and `[dev_gate] owner_principal` = the bucket owner. CP-018 selected
  for the namespace. A second principal `n` of the namespace that is not the owner and holds `s3:GetObject` through a
  namespace role binding. An owner-only security descriptor file (`--var sd_owner_only`). The nv-stxctl binding
  (`--nvstxctl`).

Run each scenario with `--probes <probes.toml>` (the seven standard probes, `tests/scenarios/src/probes.rs`), at level
`real-card` with `dev_limitations` `single-card`, `no-bf4`, `colocated-processes`, `data-disk-nvme-of-host-exported`
and `unsigned-development`. The run commands are in each file's header.

## Gaps

Scenario format (`tests/scenarios/src/scenario/`, SEAM-01's driver; the S3 operations are SEAM-07's):

- H1: a GET body can only be compared with `same-as-put`. There is no expected-bytes, JSON-member, content-type or
  sha256 check, so a summary's content (`size`, `sha256`, `version_seq`) is never asserted.
- H2: HEAD is checked on its status only (no Content-Length, ETag or checksum assertion).
- H3: there is no range GET.
- H4: there is no CopyObject or UploadPartCopy step (neither a COPY source nor a COPY of an output).
- H5: there is no ListObjectVersions and no capture of `x-amz-version-id`, so extra versions of one output key are
  never counted.
- H6: there is no Object Lock retention or legal-hold step.
- H7: there is no bucket-limits step (SEAM-21 S3 extension operation 64 `PUT /{bucket}?x-nv-stx-limits`).

Product:

- P1 (SEAM-16, S3.6). A binding disable with `{"teardown": "cancel"}` answers `ERR_FEATURE_PLANNED` (501).
  Source: `services/nv-stx-storage/src/scc_metadata/plugin_binding.rs`, `change_input`.
- P2 (SEAM-16/SEAM-14, CP-019). A binding's output grant must cover the binding's own bucket
  (`providers/cp-019-tikv-metadata/src/plugin_binding.rs`, `output_grant`), and the sink publishes into the source
  bucket (`services/nv-stx-storage/src/exec/derived.rs`). Writing into a second bucket under a DestinationGrant
  (INV-AUZ-36, CT-AUZ-34) is therefore not possible.
- P3 (SEAM-16, failpoint registry SEAM-17). Closed by #4047 except lease expiry: `ext.worker.kill` takes a hit count
  (`:1`, bed form) and is armable at run time through `dev.faults.arm` with `max_hits`, also on the binding resolver's
  supervisors. Still open: no failpoint holds a job's worker past its lease, so lease expiry cannot be shown.
- P4 (SEAM-16). No failpoint holds a job's worker in flight across a disable or past its lease, so a scenario cannot
  test CT-EXT-38's stale worker.
- P5 (SEAM-05/SEAM-16). Derived output is refused in a versioned bucket: the sink publishes with `versioning: None`
  (`services/nv-stx-storage/src/exec/derived.rs:1539-1541`) and `publish_disposition` answers `ERR_FEATURE_NOT_INSTALLED`
  for any bucket that is not unversioned (`crates/nv-stx-object-io/src/pipeline/versioning.rs:329-330`). Scenarios 3
  and 11 therefore run on unversioned buckets, and two live versions with reordered events cannot be shown.
