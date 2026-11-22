# CP-001 object notifications: delivery semantics

CP-001 is a bucket plugin with one hook, the `object.committed` observer. For each committed object whose key passes
the binding's filter, it builds one CloudEvents 1.0 JSON event and, when the settings name a `destination`, sends it
once through the broker's egress as a signed Standard Webhooks v1 POST. This page states what a sink can rely on.
Every claim cites code or a test on main (S4.23, WP-D3-23 deliverable "documented duplicate and out-of-order
behaviour"). Paths are relative to the repository root.

## Delivery is at least once

- The PUT never waits for a notification. Storage's committed feed reads the event from the outbox only after the PUT
  committed and was answered (`services/nv-stx-storage/src/exec/committed_feed.rs:30-33`).
- Each event is delivered as one HookDelivery job: enqueued, claimed under a lease, heartbeated before the observer
  runs, then finished (`committed_feed.rs:13-18`).
- CP-001 sends one POST per delivery and never retries on its own (`plugins/cp-001-notifications/src/main.rs:253-269`).
  The broker marks the delivery undelivered unless the sink answered a 2xx
  (`crates/nv-stx-extension/src/rpc/session.rs:2395-2397`, `:2444`; test
  `crates/nv-stx-extension/tests/s423c_webhook_undelivered.rs:155`). A 3xx is the answer and is never followed
  (`crates/nv-stx-extension/src/broker/egress/webhook_egress.rs:377`; test
  `tests/scenarios/tests/ct_ext_webhook_egress.rs:245`).
- A sink can receive the same event more than once. If the process stops after the sink's 2xx and before the job is
  finished, the job is taken over once the dead holder's lease lapses and the event is sent again. Test:
  `services/nv-stx-storage/src/exec/committed_feed/tests.rs:1458`
  (`a_dead_holder_s_live_lease_blocks_the_resumed_job_until_it_lapses`).
- An event whose job already ended is not sent again, even after a restart that lost the cursor commit. Tests:
  `committed_feed/tests.rs:139`, `:2169`
  (`s423c_after_a_restart_a_delivered_or_dead_lettered_webhook_event_is_never_sent_again`).

## Duplicate detection: no stable webhook-id today

The MINOR-LOG row for S4.23 piece C and the comments in `plugins/cp-001-notifications/src/main.rs:13-16` and
`:202-203` say a redelivered event keeps its `webhook-id`. The code does not do that:

- CP-001 sets the event `id`, and so the `webhook-id`, to the invocation's correlation key in hex
  (`plugins/cp-001-notifications/src/main.rs:280-283`, `:295`). The broker signs with that id unchanged and sends
  it as the `webhook-id` header (`crates/nv-stx-extension/src/broker/webhook.rs:123-146`; test
  `tests/scenarios/tests/ct_ext_webhook_egress.rs:199`).
- The worker launchers draw that correlation fresh, from 16 random bytes, on every `object.committed` delivery
  (`crates/nv-stx-extension/src/sandbox/unit_launch.rs:543`, `:556-567`;
  `crates/nv-stx-extension/src/sandbox/local_dev.rs:468`, `:489`).
- So each delivery attempt of the same event has a different `webhook-id` and a different body `id`. A sink cannot
  drop a redelivery by `webhook-id`. `webhook-timestamp` and `webhook-signature` also change on each send
  (`crates/nv-stx-extension/src/broker/egress/webhook_egress.rs:310-312`).
- The body is rebuilt on each delivery from the outbox event and the version row read then. A version deleted in the
  meantime yields an event with no `contentType` (`committed_feed.rs:35-37`), so the body can also differ.

Nothing else in the event names one committed version across deliveries either: the body carries the bucket, key,
size and content type, and no version id (`plugins/cp-001-notifications/src/main.rs:204-221`). Two PUTs of the same
key with the same size and type look alike to a sink.

## Order

- One outbox partition is delivered in commit order (`committed_feed.rs:13`). An object's events go to partition
  SHA-256(bucket_id ‖ esc(key)) mod 256 (`crates/nv-stx-object-io/src/pipeline/committed_event.rs:120-125`;
  `crates/nv-stx-metadata/src/authority.rs:8556-8561`), so the events of one key share a partition.
- A failing event holds its partition: later events of that partition wait until it is delivered or dead-lettered
  (`committed_feed.rs:23-26`). Tests: `committed_feed/tests.rs:1588`, `:2120`.
- Partitions are independent, so there is no order across partitions, and so in general none across keys.
- An event dead-lettered for an availability reason (`EXT_PROVIDER_UNAVAILABLE`, `EXT_PROVIDER_MISSING`,
  `EXT_HOOK_TIMEOUT`, `EXT_WORKER_CRASHED`) is replayed automatically later, after events that followed it
  (`services/nv-stx-storage/src/exec/jobs.rs:878-890`: first after 60 s, doubling, at most 24 replays). Such an event
  arrives out of commit order, even within one key. Test: `committed_feed/tests.rs:1926`.

## Retry and dead-letter

- An undelivered webhook is recorded as `ERR_DEPENDENCY_UNAVAILABLE` (`committed_feed.rs:686-696`) and retried on
  the SEAM-20 `ext.job` profile: 1 s doubling to a 5 min cap, 5 attempts, ±20 %
  (`crates/nv-stx-errors/src/backoff.rs:30-38`; applied at `jobs.rs:486-496`). With 5 attempts the waits are about
  1, 2, 4 and 8 s, so the cap is never reached.
- After the fifth attempt the job is dead-lettered and the partition moves on. The event is never sent a sixth time.
  Test: `committed_feed/tests.rs:2120`
  (`s423c_a_failing_webhook_is_retried_then_dead_lettered_after_five_attempts`).
- That dead-letter is never replayed automatically: `ERR_DEPENDENCY_UNAVAILABLE` is not in `jobs::REPLAYABLE`
  (`committed_feed.rs:28-30`, `:692-694`; `jobs.rs:874-883`). Tests: `committed_feed/tests.rs:2089`, `:2169`. From the
  sink's point of view the event is lost.

## Dead-letter inspection: not available

Main has no route or `nv-stxctl` command that lists, reads or replays dead-lettered jobs.

- What exists: the job record's `DeadLetter` state (`crates/nv-stx-metadata/src/records/job.rs:40`) with its outcome
  code and attempt count, and one WARN line `ext.job: dead-letter` naming the job, outcome and attempt when a job
  reaches it (`jobs.rs:794-798`).
- The only jobs route is `POST /v1/namespaces/{namespace_id}/jobs` (`namespaces.jobs.create`,
  `crates/nv-stx-mgmt-api/src/generated/routes.rs:1797-1802`, `crates/nv-stx-mgmt-api/src/jobs.rs:1-10`), used by
  `nv-stxctl job reprocess` (`tools/nv-stxctl/src/commands/table.rs:831-832`). It queues a new `job.requested` job for
  one object version. It does not read or replay a dead-letter.
- Replay rules: only the automatic replay above, and only for the four availability codes. `jobs.rs:887-890` says a job
  past its automatic replays waits for an operator replay, but main has no route for one.

## A failing sink cannot exhaust foreground S3 resources (WP-D3-23 task 4)

What bounds a failing or silent sink:

- The feed runs on its own OS thread, `ext-committed` (`services/nv-stx-storage/src/exec/serve.rs:4013-4026`), and
  each job delivery on its own thread (`committed_feed.rs:1438-1443`). A PUT only queues its partition, under a short
  lock (`committed_feed.rs:2333-2367`). The deliverer is its own provider session, never the one `put.admit` uses
  (`committed_feed.rs:31-33`).
- One delivery may take at most 30 s (`committed_feed/resolver_deliver.rs:41`). The egress gets half of what the
  invocation has left (`session.rs:2433-2441`; test `session.rs:3173`), and the whole HTTPS exchange ends at that
  deadline (tests `tests/scenarios/tests/ct_ext_webhook_egress.rs:309`,
  `crates/nv-stx-extension/src/broker/egress/webhook_egress/tests.rs:200`).
- Each invocation makes at most 4 egress calls with bodies of at most 32 KiB
  (`crates/nv-stx-extension/src/broker/egress.rs:23-28`; test `session.rs:3378`).

The test: `services/nv-stx-storage/src/exec/bench_replay_tests/committed_once.rs:570`
(`s423c_a_silent_or_failing_sink_never_holds_a_foreground_put_or_get`). It holds the feed thread inside a sink that
never answers while 20 PUT publications (the real `MdPublisher`) and their GET metadata reads run. Every foreground
call finishes within 2 s, and all 20 commit their events. The released sink then fails, and its job is retried, not
consumed. This is unit-level evidence (no lb, no wire, no worker process), not real-card evidence.

Not covered by a test: the feed is one thread and delivers one event at a time, so a silent sink delays the
notifications of every other binding on the node by up to the delivery deadline per attempt. That delay affects
notifications only, never S3 requests.
