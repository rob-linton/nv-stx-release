---
allowed-tools: Agent, Bash(git rev-parse*), Bash(git fetch*), Bash(git merge-base*), Bash(git diff*), Bash(git status*), Bash(git log*), Bash(git ls-files*), Bash(gitleaks*), Bash(cargo deny*), Bash(cargo tree*), Bash(tools/build-train/remote-cargo*), Bash(shellcheck*), Bash(bash -n*), Bash(grep*), Bash(rg*), Bash(sed*), Bash(awk*), Bash(sort*), Bash(wc*), Bash(mktemp*), Bash(echo*), Bash(printf*), Read, Grep, Glob
description: Execute real security detectors (secrets, cargo-deny, unsafe/FFI, shellcheck + authz both-halves) on the merge-base change-set and emit the machine-verdict line. Non-interactive, unattended.
argument-hint: "(no args — scans the current branch's change-set vs origin/main)"
---

# /check-security — real-detector security gate

> **PROCESS: pilot (operator decision, 6 November 2026):** this is not a merge gate. Each PR gets one combined
> review instead: `/pilot-review` (one reviewer subagent, one pass, only HIGH findings block). Run this command
> only when someone asks for it.

**Strictly non-interactive.** No picker, no `AskUserQuestion`, no prompt of any kind. Every path is
`$ROOT`-anchored (git toplevel), so it completes unattended.

This step must **EXECUTE detectors, not describe them**. Reading code is not an oracle; running it is.

**detect ≠ fix.** This command DETECTS and REPORTS. It NEVER auto-applies a critical/high security
fix and merges it — a BLOCK is relayed to a human for review, never silently patched.

**Run it in ONE fresh-context subagent (cost).** Every tool turn re-reads the caller's whole context: 86
completed lane runs (31 Oct-3 Nov 2026) cost a median 5.9M tokens, 99% of it the lane's own ~550K context
re-read on each of ~12 turns. Unless you are already the subagent running this gate (your prompt says so),
resolve `ROOT="$(git rev-parse --show-toplevel)"` in the tree you changed, then make exactly ONE `Agent`
call (`subagent_type: general-purpose`, in the foreground: pass `run_in_background: false`, and wait for its
result in this turn) with this prompt:
```
You are the subagent running /check-security. Read <ROOT>/.claude/commands/check-security.md and follow
its Procedure from Step 0 through Step 4, skipping this paragraph. Run every command from <ROOT> (cd there
first). Lane, for remote-cargo --lane: <LANE>.
Rules: detect and report only, never edit code; absolute paths only; Read takes integer offset/limit and
only files; compiling cargo (build/test/clippy/check/run/xtask) only through tools/build-train/remote-cargo,
while cargo deny, cargo tree, cargo metadata and cargo fmt run locally exactly as the Procedure says (never
skip one: a Cargo.lock or Cargo.toml change is not checked without cargo deny); never git stash/checkout/switch/reset/
restore/clean or sudo in any form. Return the full report, ending with the SECURITY VERDICT line as the
last line.
```
Print the agent's report verbatim, its verdict line last, then go on per "After the verdict". If it
returns no parseable verdict line, run the Agent once more; if that fails too, run the Procedure yourself.

---

## Procedure

### Step 0 — compute the scope (committed ∪ staged ∪ working tree ∪ untracked)

`/fast-track` runs this gate *before* the commit, so a committed-only scope would see nothing and
vacuously pass. Scan the union, including brand-new untracked files:

```bash
ROOT="$(git rev-parse --show-toplevel)"; cd "$ROOT"
git fetch origin main --quiet 2>/dev/null || true
BASE="$(git merge-base origin/main HEAD 2>/dev/null || git merge-base main HEAD 2>/dev/null || echo HEAD)"
SCOPE="$( { git status --porcelain --untracked-files=all | sed 's/^...//; s/.* -> //'
            git diff --name-only HEAD
            git diff --name-only "$BASE"..HEAD 2>/dev/null; } | sort -u | sed '/^$/d' )"
SCANNED=$(printf '%s\n' "$SCOPE" | sed '/^$/d' | wc -l | tr -d ' ')
OUT="$(mktemp -d)"
# Every added line, as "<file>: <line>" — tracked changes vs BASE, plus whole untracked files.
{ git diff "$BASE" --unified=0 2>/dev/null | awk '/^\+\+\+ b\//{f=substr($(0),7)} /^\+[^+]/{print f": "substr($(0),2)}'
  git ls-files --others --exclude-standard | while IFS= read -r f; do [ -f "$f" ] && sed "s|^|$f: |" "$f"; done
} > "$OUT/added.txt"
echo "files in scope: $SCANNED   added lines: $(wc -l < "$OUT/added.txt" | tr -d ' ')   scratch: $OUT"
```

**`SCANNED == 0` ⇒ STOP** with `SECURITY VERDICT=FAIL scanned=0 detectors_run=0 handlers_reviewed=0 crit=0 high=0 med=0 low=0 reason=nothing-in-scope`.
Check that `files in scope` matches the real change-set size; a mismatch means the gate did not look
at everything.

### Step 1 — run the mechanical detectors (each that applies; count `DETECTORS_RUN`)

Run every detector whose trigger matches. A missing tool is **reported as a coverage gap** (never
counted as "clean") and its fallback runs.

| # | Detector | Runs when | Blocking finding |
|---|----------|-----------|------------------|
| 1 | **secrets** — provider-prefix + generic regex over added lines; `gitleaks` too when installed | always | provider key / private-key block → CRIT; generic `key = "literal"` → HIGH (after you adjudicate it) |
| 2 | **supply-chain** — `cargo deny check` | `Cargo.toml` / `Cargo.lock` / `deny.toml` changed, and a workspace exists | un-waivered advisory / ban / bad source / bad licence → HIGH |
| 3 | **unsafe / forbid-drop** — added-line grep | `*.rs` changed | added `unsafe` without a `// SAFETY:` invariant → HIGH; removed `#![forbid(unsafe_code)]` → CRIT |
| 4 | **native boundary** — added `extern "C"` / `#[no_mangle]` and C/C++ adapter changes | `*.rs` with FFI, or `*.c`/`*.cc`/`*.cpp`/`*.h`/`*.hpp` changed | a panic that can unwind across `extern "C"`, a C++ exception that can cross the ABI, or a native call without a bounds check → HIGH |
| 5 | **shell** — `shellcheck` (or `bash -n` fallback) | `*.sh` / shebang script changed | error-level / syntax error → HIGH; warnings → MED |

**1 · Secrets**

```bash
PROVIDER='AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{36}|gh[osru]_[A-Za-z0-9]{36}|xox[baprs]-[0-9A-Za-z-]{10,}|sk_live_[0-9A-Za-z]{20,}|AIza[0-9A-Za-z_-]{35}'
GENERIC='(password|passwd|secret|token|api_?key|apikey|access_?key)[A-Za-z0-9_]*["'"'"']?([^=]{0,30}=|[[:space:]]*:)[[:space:]]*["'"'"'][^"'"'"'$]{12,}["'"'"']'
REDACT='s/(AKIA|ASIA|ghp_|gh[osru]_|xox[baprs]-|sk_live_|AIza)[A-Za-z0-9_-]+/\1<redacted>/g; s/["'"'"'][^"'"'"']{12,}["'"'"']/"<redacted>"/g'
echo "== provider-prefix hits (CRIT):"; { grep -nE "$PROVIDER" "$OUT/added.txt" || echo "  none"; } | sed -E "$REDACT" | cut -c1-160
echo "== generic key=literal hits (HIGH once confirmed):"; { grep -niE "$GENERIC" "$OUT/added.txt" || echo "  none"; } | sed -E "$REDACT" | cut -c1-160
if command -v gitleaks >/dev/null; then
  gitleaks detect --no-banner --redact --log-opts="$BASE..HEAD" > "$OUT/gl.commit" 2>&1; echo "gitleaks(commits) exit=$?"
  gitleaks protect --no-banner --redact --staged > "$OUT/gl.staged" 2>&1; echo "gitleaks(staged) exit=$?"
else
  echo "COVERAGE GAP: gitleaks not installed — regex only (install: brew install gitleaks)"
fi
```

gitleaks: exit 0 = clean, 1 = leaks found, anything else = tool error (a coverage gap, not clean).
The hit lines are printed with quoted literals and provider tokens redacted. **Never print a matched
secret value in your report** — cite `file: line-number` and the rule only; to adjudicate a hit, read
the surrounding code, not the value.
The generic rule has false positives (a test fixture, a value read from a file or env var, a doc
example). Adjudicate each by reading it; count only real ones. If one is a genuine secret, it must be
removed from the change **and** rotated — committing then deleting it does not un-leak it.

**2 · Supply chain**

```bash
if printf '%s\n' "$SCOPE" | grep -qE '(^|/)(Cargo\.toml|Cargo\.lock|deny\.toml)$' && [ -f "$ROOT/Cargo.toml" ]; then
  if command -v cargo-deny >/dev/null; then
    if [ -f "$ROOT/deny.toml" ]; then (cd "$ROOT" && cargo deny check advisories bans sources licenses) > "$OUT/deny" 2>&1
    else (cd "$ROOT" && cargo deny check advisories) > "$OUT/deny" 2>&1; fi
    echo "cargo-deny exit=$?"; tail -30 "$OUT/deny"
  else echo "COVERAGE GAP: cargo-deny not installed (cargo install cargo-deny)"; fi
else echo "supply-chain: n/a (no manifest change)"; fi
```

No `deny.toml` yet ⇒ only advisories are checked; say so (bans/sources/licences are a coverage gap
until the repo has a policy file). For an advisory, check whether the crate is actually in the build
graph (`cargo tree -i <crate>`) before rating it.

**3 · unsafe / forbid-drop**

```bash
echo "== added unsafe (read each for a // SAFETY: invariant on the same or preceding line):"
grep -nE '\.rs:.*[^A-Za-z0-9_]unsafe([^A-Za-z0-9_]|$)' "$OUT/added.txt" || echo "  none"
echo "== removed #![forbid(unsafe_code)] (CRIT):"
git diff "$BASE" -- '*.rs' 2>/dev/null | grep -nE '^-[[:space:]]*#!\[[[:space:]]*forbid\([^)]*unsafe_code' || echo "  none"
```

The forbid-drop pattern matches a removed line (`-` then optional indentation) that starts the
`#![forbid(...)]` attribute and lists `unsafe_code` anywhere inside it. It never matches the `--- a/…`
file header, an unchanged context line or an added line. An earlier form, `^-[^-].*#!\[`, could never fire,
because `[^-]` consumed the `#`. `cargo xtask ci` runs `check_security_forbid_drop_pattern_matches_a_removed_forbid`
(tools/xtask), which reads this pattern from this file and runs it through `grep -E` against diff fixtures, so the
gate cannot silently stop matching again.

For each added `unsafe`, read the source around it: a `// SAFETY:` comment stating an invariant that
actually holds → MED (recorded); no justification, or one that does not hold → HIGH.

**4 · Native boundary**

```bash
echo "== added FFI surface:"
grep -nE '\.rs:.*(extern[[:space:]]+"C"|#\[(unsafe\()?no_mangle)' "$OUT/added.txt" || echo "  none"
echo "== native adapter files changed:"
printf '%s\n' "$SCOPE" | grep -E '\.(c|cc|cpp|cxx|h|hpp)$' || echo "  none"
```

For each hit, read the code and confirm: every Rust `extern "C"` entry point catches panics
(`std::panic::catch_unwind`) and converts them to an error code; every C++ function exposed to Rust is
`noexcept` or catches everything at the boundary; buffer lengths are validated before each native
call; registered/DMA memory cannot be freed or reused before its completion is drained. A gap on any
of these is HIGH.

**5 · Shell**

```bash
printf '%s\n' "$SCOPE" | while IFS= read -r f; do
  [ -f "$f" ] || continue
  case "$f" in *.sh) ;; *) head -1 "$f" | grep -qE '^#!.*(ba|z|da)?sh' || continue;; esac
  if command -v shellcheck >/dev/null; then shellcheck -S warning -f gcc "$f"; echo "shellcheck $f exit=$?"
  else bash -n "$f"; echo "bash -n $f exit=$? (COVERAGE GAP: shellcheck not installed)"; fi
done
```

### Step 2 — semantic pre-pass (the classes a grep cannot CONFIRM)

Read the change-set (`git diff "$BASE"` plus untracked files) and confirm each class, counting only
findings you can substantiate:

- **Namespace isolation** — can a request in one tenant/namespace read, list, infer or overwrite
  another's objects, buckets, keys or metadata? Any such path is CRIT.
- **Existence leaks** — a refusal that reveals whether a resource the caller may not know about
  exists.
- **Path traversal** — any user-supplied name that reaches a filesystem path must be
  canonicalized-then-confined (see the reference below), not string-scrubbed.
- **Information disclosure** — an internal error, metadata-store detail, key material or PII in a log
  or in an error body that reaches the client.
- **Arithmetic on parsed sizes** — an unchecked `start + len` (or `*`) on a size or range read from a
  request or an on-disk header that feeds a slice index or allocation still panics (a DoS) even when
  `with_capacity` is bounded. Expect `checked_add`/`checked_mul` or an explicit bound.
- **Rate limiting / quotas** — a missing limit on a public, abuse-prone path (authentication failures,
  presigned-URL verification, expensive listings) is a finding.
- **Key handling** — key material zeroized after use, never logged, never cached in plaintext beyond
  its documented lifetime.

### Step 3 — the both-halves authz/authn requirement

*In plain English: a change to an access decision must prove it still stops the wrong caller AND
still serves the right one. Testing only the DENY half lets a "fix" quietly refuse everyone; testing
only the PRESERVE half lets it authorize everyone.*

For every **touched** handler or access decision in the diff, a paired test must prove **both**:

- **DENY** — an unauthorized / wrong-namespace / bad-signature / wrong-owner caller is refused with the
  documented error (and without revealing that the resource exists where the design requires that),
  **and**
- **PRESERVE** — an authorized principal still gets the expected success **with real content**,
  through the real handler (not a mocked one).

Grep the owning crate's tests for each touched handler (by function name or route), then **read the
actual tests**. Severity:

- **HIGH (blocks)** — a **NEW** authenticated handler with **zero** tests referencing it, or a touched
  access decision where a DENY or PRESERVE half is genuinely absent.
- **MED (advisory)** — a **MODIFIED** handler with no test of its *own* route that is plausibly
  exercised through a sibling route; or coverage that exists under a helper you could not fully
  confirm. Do **not** hand-block correct work.

Count `handlers_reviewed` = the number of touched handlers/decisions you checked.

### Step 4 — tally and print the verdict (the gate's FINAL action)

Set `DETECTORS_RUN` = the number of Step 1 detectors that actually executed (a tool that was missing
and fell back to regex/`bash -n` counts as run; one that could not run at all does not). Tally the
confirmed findings from Steps 1–3 as `CRIT HIGH MED LOW`, then:

```bash
CRIT=${CRIT:-0}; HIGH=${HIGH:-0}; MED=${MED:-0}; LOW=${LOW:-0}; DETECTORS_RUN=${DETECTORS_RUN:-0}; HANDLERS=${HANDLERS:-0}
V=PASS; REASON=""
if   [ "$SCANNED" -eq 0 ];       then V=FAIL; REASON="nothing-in-scope"
elif [ "$DETECTORS_RUN" -eq 0 ]; then V=FAIL; REASON="no-detectors-ran"
elif [ $((CRIT+HIGH)) -gt 0 ];   then V=FAIL; REASON="crit-or-high-findings"
fi
rm -rf "$OUT"
echo "SECURITY VERDICT=$V scanned=$SCANNED detectors_run=$DETECTORS_RUN handlers_reviewed=$HANDLERS crit=$CRIT high=$HIGH med=$MED low=$LOW${REASON:+ reason=$REASON}"
```

**The verdict line is the last line of this gate's report. Print NOTHING after it.** An absent or
unparseable line is treated as FAIL.

- **PASS** ⇔ `scanned ≥ 1` AND `detectors_run ≥ 1` AND `crit + high == 0`.
- **FAIL** ⇔ any `crit`/`high`, OR `reason=nothing-in-scope`, OR `reason=no-detectors-ran`.
- `med`/`low` are recorded but never block and never loop.

### Relay, don't fix

If the verdict is `FAIL` with `crit`/`high` > 0: summarise the findings (file:line, class, why — never
a secret value) for human review and STOP. Do not auto-apply a critical/high fix and ship it — a
model-authored mitigation can be subtly bypassable (the classic `.replace("..","")` path-traversal
"fix" is one).

---

## Reference — path traversal: canonicalize-then-confine (NOT string-scrubbing)

String-scrubbing is not a defense. `.replace("..","").replace("/","")` is defeated by `....//` (the
inner `..` is removed leaving `../`), by percent-/unicode-encoded separators, and it does nothing about
a **symlink** that points outside the base. Prefer never using a client-supplied object key as a
filesystem path at all (map it to an internal ID). Where a user-supplied name must reach the
filesystem, resolve the real path and confine it:

```rust
use std::path::{Component, Path, PathBuf};

/// Resolve a user-supplied relative path and CONFINE it to `base`.
/// Defeats `../` traversal AND symlink escape; leaks nothing on refusal.
fn resolve_within(base: &Path, user_supplied: &str) -> Result<PathBuf, Error> {
    // Reject absolute paths / explicit parent components up front.
    let p = Path::new(user_supplied);
    if p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(Error::NotFound); // indistinguishable from "missing"
    }
    let real_base = std::fs::canonicalize(base).map_err(|_| Error::Internal)?;
    // canonicalize() resolves `.`/`..` and FOLLOWS symlinks to a real path.
    let real = std::fs::canonicalize(real_base.join(p)).map_err(|_| Error::NotFound)?;
    // The confinement check — this is the actual security boundary.
    if !real.starts_with(&real_base) {
        return Err(Error::NotFound);
    }
    Ok(real)
}
```

For a target that does not exist yet (a new file), canonicalize the **parent** directory, confine
that, then append a final component you have validated contains no `/` or `..`.

---

## Retro verdict on an already-merged commit

The scope is `merge-base(HEAD, origin/main)`, which is empty for a commit `M` already on `main`.
Recreate exactly `M`'s scope in a throwaway worktree whose merge-base is `M^`:

```bash
W="$(mktemp -d)/w-M"
git worktree add --detach "$W" M^
git -C "$W" -c core.hooksPath=/dev/null cherry-pick M
# run Steps 0–4 with ROOT="$W" and BASE="M^"
git worktree remove --force "$W"
```

Record each adjudicated gitleaks false positive as one fingerprint in `.gitleaksignore`, with the
adjudication beside it, never as a blanket rule.

---

## After the verdict: the verdict ends the REPORT, not your TURN

When this gate is one step of a job you are carrying out yourself (a plan, or a `/fast-track` run):

- **FAIL with crit/high** — relay the findings for review (above); do not fix-and-ship them yourself.
  A FAIL for `nothing-in-scope` or `no-detectors-ran` — fix the cause and re-run.
- **PASS** — in the same response, make the tool call for the next step (`/commit-pull-push`). The
  next step is a tool call, not text, so the verdict line stays last.
- End your turn only when the whole job is done or you are genuinely blocked. Restate every gate's
  verdict line in your end-of-turn summary.

A standalone request for this check, or a bare command injected by a controller that reads the
screen, is unchanged: print the report, end on the verdict line, and stop.
