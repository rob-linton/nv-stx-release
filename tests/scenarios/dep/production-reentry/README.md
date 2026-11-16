# production-reentry: a card's way back from development mode (WP-D4-05 task 6)

This is the re-entry runbook that WP-D4-05 task 6 asks for (MASTER_PLAN §9.8.13, §9.8.40 "Task 6 runbook"). Follow
it every time a card moves from tier A (development) to tier B (production). It takes a card from `Development`
through `Disabling` and `ProductionIneligible` back to `Production` (SEAM-19 §3.21). Nothing in it is new mechanism:
each step names the command or route that already does the work and the check that proves it was done.

Two rules hold throughout (SEAM-19 §3.21 [ARCH], PDE §8):
- **A flag toggle is never production-ready.** The only way out of `ProductionIneligible` is
  `development requalify`. The agent accepts it only when it reads every requirement met *live*, and it never takes
  an operator's word for any of them.
- **Interruption fails closed.** A card that stops at any point below stays in `Disabling` or
  `ProductionIneligible`, never in `Production`. You resume from the step it stopped at; nothing is undone by hand.

## Where it runs (D24)

| Part | Where | Status |
|---|---|---|
| Steps 1-3 and 5-6 on the card | A tier-A card: card #2 first. fsp01 only with the operator's go (Q11): leaving development pauses all DEV work there | Release-gate; card #2 not available (D9), so `NOT_AVAILABLE` |
| Step 4: fresh device admission | A verifier member on **another** card (INV-ID-44, CT-DEP-44: a verifier never admits its own card) | Release-gate; `NOT_AVAILABLE` until card #2 and the verifier card exist (H1). The development verifier (`nv-stx-verifier serve`) refuses any trust domain that is not `dev-*`, so it cannot stand in for this step |
| Steps 1 and 2 (local half) | fsp01, with the operator's go | DEV-4, and only with that go |
| This runbook | Off card | DEV-4 deliverable |

Every card step runs under the session contract: register row first, then `card-guard` (skills `nv-stx-dev-session`,
`nv-stx-dev-test`). Before you start, read the card's *current* state (`sudo nv-stxctl development status`) and its
console binding. IPs, modes, epochs and binding IDs written anywhere else are point-in-time.

## 0. Before you start

- `sudo nv-stxctl development status` shows `mode: development` at epoch `E`. Note `E`.
- The signed production core artifact (`sha256:<digest>`) and the signed provider and configuration set are staged
  and verified. You need them in step 2. Development builds never count as production evidence (PDE §2, §8).
- Note the card's console binding ID (`cb_…`, from `GET /v1/system/console-bindings/{binding_id}` or the console).
  You need it in step 3.
- Close the PDK session (`/nv-dev-stop`). Entering `Disabling` revokes it anyway (SEAM-23), so close it first and no
  test work gets cut off mid-run.

## 1. Disable (task 1; CT-DEP-18)

```sh
sudo nv-stxctl development disable --reason "<why, ticket>"
```

The agent persists `Disabling` at epoch `E+1` first. Then it runs, in order: `fence_roles`,
`stop_debug_attachments` (retired, q78: a no-op), `revoke_development_capabilities` (destroys the development root
`/var/lib/nv-stx/agent/dev-identity/`), `drain_transfers`, `detach_disposable_data` and `mark_unsigned_ineligible`.
Then it persists `ProductionIneligible` at the same epoch. Each step is its own LocalOnly batch, with its `0x8013`
floor advance and its audit record (SEAM-19 §3.21 "Disable as built").

Check:
- `development status` shows `mode: production_ineligible`, `development_epoch: E+1` and `production_eligible: false`,
  and `reentry_requirements` lists the six requirements below, each unmet except those already true.
- `/var/lib/nv-stx/agent/dev-identity/` no longer exists.
- Every development-only installation reads `failed: DEP_DEV_ONLY_ARTIFACT`.
- Development SSH sessions are closed and scoped development access is revoked through the OS access policy
  (OD-DEP-22). Ordinary administrative recovery access is a separate control. Follow
  `PLANS/implementation/notes/OD-DEP-22-dev-ssh-revocation-runbook.md` (WP-D1-12 task 8, #2541):
  - Its §2 step 2 comes first. Prove an administrative route outside the revocation set before you revoke anything,
    otherwise report NO_DATA to the operator. On fsp01 the development key may be the only key `ssh bf3` uses.
  - §3 removes the development fingerprints and ends their sessions.
  - §4 V3 is the deny (the revoked key is refused), and V6 is the allow (the administrative route still works).
  - Write its §5 run-record fields beside this runbook's record.

If it stops part-way, the agent finds the card in `Disabling` at its next start and resumes the sequence as actor
`agent` (CT-DEP-18, `ct_dep_18_an_interrupted_disable_resumes_at_start`). A failed resume stays in `Disabling`.
Restart the agent and read `development status` again. Never edit the journal.

## 2. Restore signed core, providers and configuration (task 2)

```sh
sudo nv-stxctl core update --artifact sha256:<signed production core digest>
```

The agent plans the core upgrade against the staged artifact and queues the updater only when every plan check
passes. The answer is 202 with `upgrade_id`. Providers and configuration come back through the production console's
signed deployment (SEAM-23). In `ProductionIneligible` only signature-verified artifacts can stage.

Check, using `development status` → `reentry_requirements`:
- `verified_core_restored`: the running core's staged record says verified.
- `verified_providers_and_config_restored`: every active installation's artifact is signature-verified, and the
  configuration holds no development state (INV-DEP-14).
- `dev_artifacts_removed`: no staged artifact that is not signature-verified, and no development root store.
- `state_sanitized_or_reprovisioned`: no development root store and no disposable data area attached.

An interrupted core upgrade leaves the card in `ProductionIneligible`, because the mode does not depend on the
upgrade. Read the upgrade's state and re-issue `core update` for the same digest.

## 3. Rotate the credentials (task 3; SEAM-13 §3.5 recovery rotation)

```sh
sudo nv-stxctl development rotate-mk --reason "dev exit <ticket>"
```

This works only in `ProductionIneligible`. The agent generates a new `MK` and writes one Recovery batch: the `0x8010`
rotation record (with the prior floors, proved under the old `MK`), the `0x8013` advance to `key_epoch+1` with the new
fingerprint, and the audit record. It destroys the old `MK` only once that batch is durable. `NodeId` and every floor
are preserved. The command prints the new key epoch and the new `nvfp1:` fingerprint.

1. **Restart the agent.** Until it restarts, its TLS identities and the attester still hold the old `MK` certificate.
   After the rotation the console channel is down and fails closed: no dial, no grace period. The binding stays
   `Active`.
2. **Approve the new fingerprint out of band, at the verifier.** Get the printed `nvfp1:` value to the verifier's
   administrator over a channel other than the card. They add or replace the card's association line
   `<node_id> <nvfp1 fingerprint> <key_epoch>` and reload. The key epoch must be strictly greater than the old one.
3. **Renew the console credential against the new `MK`:**
   ```sh
   sudo nv-stxctl console renew <cb_…> --recovery
   ```
   The redeem is signed by the new `MK`. On the console, an owner holding `console:devices.recover` confirms the new
   and old `nvfp1` out of band (SEAM-23 §3.6.3, §3.7.1 "Registered to this console, different MK"). The result keeps
   the same `binding_id` and binding generation, with `credential_generation + 1`. The channel then reconnects on the
   same binding.

Check: `reentry_requirements` → `credentials_rotated` is met (the floors' key epoch is above the one recorded in
the disable's batch).

Crash windows (both tested in the rotation PR): if the agent crashes after the batch is durable but before the old
`MK` is destroyed, it destroys the old key at its next start, idempotently, with an audit record. If it crashes before
the batch is durable, it discards the orphan new key at start, and the old `MK` and floors stay as they were. Run
`rotate-mk` again.

## 4. Fresh admission from another card (task 4; release-gate)

The card's attester presents device evidence under the new `MK` to a verifier member on another card. The verifier
signs a production device decision at the new key epoch (SEAM-13). Then the card's services request service admission
(SEAM-13 §3.12).

Check: `fresh_admission` is met only by a verified production device decision at the current key epoch, issued after
the disable began. A decision from before the rotation, or at the old key epoch, does not count. A self-issued
decision does not count either.

## 5. Requalify (CT-DEP-18, CT-MGT-26, CT-ID-20)

```sh
sudo nv-stxctl development requalify --reason "re-entry <ticket>"
```

The agent reads all six requirements live, under its write lock. If any is unmet, the refusal names each unmet one
and changes nothing: fix the named step and run it again. When all six are met, it writes `Production` at the same
development epoch, with the completed requalification record, its `0x8013` advance and its audit record, all in one
batch.

Check:
- `development status` shows `mode: production`, `production_eligible: true` and every requirement met.
- After an agent restart it still reads `Production`.

A failed write leaves the state as it was. Read `development status` and run `requalify` again.

## 6. Negative controls to record (task 5)

Record each of these as a row of the card's run record (`nv-stx.evidence.run.v1`, level `real-card`). Off-card unit
coverage does not stand in for them.

| Control | How to show it on the card | Off-card coverage today |
|---|---|---|
| A flag toggle never reports production-ready | Before step 5, `development status` shows `production_eligible: false`. A `requalify` with any requirement unmet is refused and names it | `crates/nv-stx-config/src/devmode/tests.rs` `no_record_is_never_eligible`; agent devmode requalify tests |
| An interrupted restoration fails closed and is recoverable | Stop the agent mid-disable (step 1) and mid-rotation (step 3). It restarts in `Disabling` or `ProductionIneligible` and the step completes on resume or re-run | `ct_dep_18_an_interrupted_disable_resumes_at_start`; the rotation PR's two crash-window tests |
| Production peers reject `dev` certificates (CT-ID-19) | After step 5, a leaf from the destroyed development root is refused by a production peer | `crates/nv-stx-identity/tests/dev_root.rs` `check_3_a_prod_expectation_refuses_and_the_dev_expectation_accepts` |
| The PDK cannot reach a production-owned card | After step 1, `/nv-dev-setup` against the card is refused. The `dev` channel needs a `pdk` binding and `Development` at the session epoch | `services/nv-stx-agent/src/mgmt/console/tests/delegation.rs` `a_dev_group_node_route_needs_development_mode_at_the_session_epoch` |

## The run record

Write one `nv-stx.evidence.run.v1` record per re-entry, with `qualifies: ["WP-D4-05"]` and level `real-card`. It
holds:
- the card;
- the epochs `E` and `E+1`;
- the old and new key epochs and `nvfp1` fingerprints;
- the verifier member and the decision's ID;
- the `upgrade_id`;
- the binding ID and its `credential_generation` before and after;
- each check above, with the command output that proves it.

A card that cannot complete a step is recorded `NOT_AVAILABLE` with the hardware it needs, never as passed (EX-D4-22).
