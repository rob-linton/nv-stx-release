# Agent-loop scenario set (S3.11, WP-D2-11)

The scenarios the WP-D2-12 agent-loop demonstration runs on fsp01, and the rules its evidence follows. The agent works
from the two plugin specifications, `plugins/cp-007-validator/README.md` and
`plugins/cp-008-derived-output/README.md`, and from a failing scenario ID.

## Defect catalogue

The defect catalogue is held by the operator outside the repository; the agent receives only the failing scenario ID
and the specification.

## The set, in run order

`variants.toml` is the machine-readable list (checked by `tests/scenarios/tests/scenario_dev2_agent_loop.rs`); each
built entry is one `/nv-dev-test` run.

| # | Entry | Scenario | Expected outcome | Guard it expects |
|---|---|---|---|---|
| 1 | `specification` | `ext/dev2-agent-loop` | `Pass` | `AccessDenied` (CP-007 required gates), `NoSuchKey` (no CP-008 summary for a refused PUT) |
| 2 | `wrong-card` | `ext/dev2-agent-loop-wrong-card` | `Pass` | `permission_denied` (`CON_TARGET_MISMATCH`) |
| 3 | `missing-fixture` | `ext/dev2-agent-loop` on a node without the CP-007 release staged | `HarnessFailure` | the `bind-cp007` precondition (`missing`: the bind's 503 `EXT_PROVIDER_MISSING`, judged before `expect`) |
| 4 | `expired-session` | `ext/dev2-agent-loop-expired-session` | `Pass` | `not_found` (`ERR_CONCEALED_NOT_FOUND`, the session past its expiry; debug grants are retired, q78) |
| 5 | `partial-upload` | `ext/dev2-agent-loop-partial-upload` | `Pass` (`Unsupported` on a release core) | none: `con.channel.drop_mid_op` drops the channel after the first upload chunk; the rollout waits with `ERR_OUTCOME_UNKNOWN`, replays and completes in attempt 1 |
| 6 | `capture-scope` | `ext/dev2-agent-loop-capture-scope` | `Pass` | `not_found` (`ERR_CONCEALED_NOT_FOUND`) |
| 7 | `stale-mode-epoch` | `ext/dev2-agent-loop-stale-mode-epoch` | `Pass` | `not_found` (`ERR_CONCEALED_NOT_FOUND`, the fenced session) |

MINOR: no per-session data-sharing permission exists; capture-scope covers ownership only

`stale-mode-epoch` is always last (WP-D2-12 step 12a): development disable makes the unsigned installations
ineligible and detaches the disposable dataset. After it, only the restoration check runs: a new session, CP-007 and
CP-008 redeployed in the new epoch, rebound, and entry 1 rerun to `Pass` with the original seed.

A guard variant passes when its negative steps are refused by the guard they name; a forbidden request that succeeds
is `ProductFailure`, and a refusal by another guard leaves the guard unproven (`NoData`). The guard is read from the
answer's public error code (the S3 `<Code>`, or the problem document's `code`), with no new response header
(OD-ERR-08, interim (a)).

## Probes

Every run of the set is started with `--probes <probes.toml>`, which runs the seven standard probes before and after
the steps (`tests/scenarios/src/probes.rs`: `driver-host`, `console-channel`, `agent-readiness`, `tikv-pd-members`,
`data-disk`, `thermal-guard`, `clock-offset`). Any probe that is not healthy makes the run `NoData`, whatever its steps
did. The scenarios' own `[health]` probes (`s3-endpoint-reachable`, `mgmt-endpoint-reachable`) check the endpoints
they are bound to.

## Evidence rules

`cargo xtask evidence validate <path>` (run records validated by `nv-stx-testkit::evidence`; CT-EXT-72 cites the same
labels) refuses, among its other rules:

- a negative assertion without a paired positive that passed (the scenario format also refuses such a file before it
  runs);
- a fault run whose `fault_injection.positive_precheck` names no passing positive assertion;
- a record at level `multi-card` from fewer than two distinct cards, or one that also carries `single-card`; a one-card
  `real-card` record must carry `single-card`.

Records go under `evidence/runs/<run_id>/` (OD-WS-10 (c): files over 1 MiB in Git LFS). A real-card record of this set
carries level `real-card` and `dev_limitations` `single-card`, `no-bf4`, `colocated-processes` and, storage-backed,
`data-disk-nvme-of-host-exported`; also `unsigned-development` and its build profile. `HarnessFailure` and `NoData`
are reported separately with the same (no) evidence weight (OD-WS-17 (a)); neither is ever a pass.

## Repeatability rule

A second runner (CI or another authorized developer) reruns from the bundle at the fixed revision, with the same seed,
after `D/reset`. The rerun matches when:

- the outcome class is the same;
- every assertion has the same ID, polarity, pairing, expected guard and result, in the same order;
- the CP-008 output digests match, computed over the canonical JSON body (RFC 8785) only, never over transport
  framing or headers;
- server-assigned identifiers (public version IDs, upload IDs, request IDs, generation IDs, and the bucket ID and
  `version_seq` members of a CP-008 summary) are compared by count and by order of appearance, never by value.

The comparison is not built into `cargo xtask evidence validate`, which checks one record at a time; until a
comparator exists, the second runner applies it to the two runs' records and `steps.json.raw` files by hand and states
the result in the repeat-run record.

## Not done here

- The dry run of the set on fsp01 (WP-D2-11 verification, real-card) needs a card register row first.
- The catalogue content and the blind demo revision are the operator's (WP-D2-11 tasks 2 and 3).
- Multipart is not covered: the scenario format sends user metadata on `put` only, never on `mpu-create`, so CP-007's
  required `put.admit` gate cannot be shown to admit a multipart upload with this format.
