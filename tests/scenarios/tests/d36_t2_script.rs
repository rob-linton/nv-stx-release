//! D36 T2-E bed-script checks (`tests/benchmarks/d36-raw-s3/t2/t2.sh`; lane nv-stx6).
//!
//! The script runs with bash against a temporary bindir of stub tools that log what they do, so every gate is exercised
//! without a bed:
//! - **DENY:** the front gates (mode, session, architecture, argument count, shipped-file sums, test-only overrides, a
//!   reused session) exit 2 before any tool runs; a failed known-answer gate, a noisy A/A or a cap that leaves no room
//!   ends the session as NO DATA before any provider row; a `restarted` delta or background CPU above one core
//!   excludes its group; more than two exclusions make the session NO DATA.
//! - **PRESERVE:** a clean session runs the A/A first, then the stage E rows, then the pairs; every provider_cost
//!   process is held so that its before snapshot precedes its timing and its after snapshot precedes its exit; the
//!   line-rate flags are collected; the outbox sums check.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The script under test; `NV_STX_T2_SCRIPT` points the tests at a mutated copy (falsification) instead.
fn script() -> PathBuf {
    std::env::var_os("NV_STX_T2_SCRIPT").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/benchmarks/d36-raw-s3/t2/t2.sh")
        },
        PathBuf::from,
    )
}

fn arch() -> &'static str {
    if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "x86_64"
    }
}

fn other_arch() -> &'static str {
    if arch() == "arm64" { "x86_64" } else { "arm64" }
}

/// `provider_cost`: logs its argv, honours `--hold` (ready/go, done/release) and `--json`, logs `timing <group>` once
/// it may time and `released <group>` once it may exit. `$T2_STUB_PC`: `kat` fails the known-answer gate (exit 2
/// before `ready`); `aa-noisy` makes a `--pair null` run report a noisy A/A (exit 2).
const PROVIDER_COST: &str = r#"#!/usr/bin/env bash
printf 'provider_cost %s\n' "$*" >> "$T2_STUB_LOG"
hold= json= pair= rows=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --hold) hold=$2; shift ;;
    --json) json=$2; shift ;;
    --pair) pair=$2; shift ;;
    --rows) rows=$2; shift ;;
  esac
  shift
done
g=$(basename "$hold"); g=${g#hold-}
if [ "${T2_STUB_PC:-}" = kat ]; then echo 'nv-stx-provider-cost-nodata: known-answer cp011'; exit 2; fi
waitf() { for _ in $(seq 400); do [ -e "$1" ] && return 0; sleep 0.05; done; return 1; }
: > "$hold/ready"; echo 'nv-stx-provider-cost-hold: ready'
waitf "$hold/go" || exit 2
printf 'timing %s\n' "$g" >> "$T2_STUB_LOG"
if [ "$g" = "${T2_STUB_STEAL:-none}" ]; then
  sleep "${T2_STUB_STEAL_SLEEP:-0}"
  awk -v n="${T2_STUB_STEAL_TICKS:-1000000}" '{ if ($1 == "cpu") $9 += n; print }' "$T2_PROC/stat" > "$T2_PROC/stat.n" && mv "$T2_PROC/stat.n" "$T2_PROC/stat"
fi
if [ "$g" = "${T2_STUB_BUSY:-none}" ]; then
  sleep "${T2_STUB_BUSY_SLEEP:-0}"
  awk -v n="${T2_STUB_BUSY_TICKS:-1000000}" '{ if ($1 == "cpu") $2 += n; print }' "$T2_PROC/stat" > "$T2_PROC/stat.n" && mv "$T2_PROC/stat.n" "$T2_PROC/stat"
fi
[ "$rows" = cp011 ] && echo 'nv-stx-provider-cost-below-95: cp011.seal-in-place 1048576 100G single-core nominal'
rc=0
if [ "$pair" = null ] && [ "${T2_STUB_PC:-}" = aa-noisy ]; then echo 'nv-stx-provider-cost-aa-noisy: 4096 incompressible'; rc=2; fi
echo '{"schema":"nv-stx.provider-cost.v1"}' > "$json"
: > "$hold/done"; echo 'nv-stx-provider-cost-hold: done'
waitf "$hold/release" || true
printf 'released %s\n' "$g" >> "$T2_STUB_LOG"
echo 'nv-stx-provider-cost-done'
exit "$rc"
"#;

/// `host-facts`: logs its argv; `counters` writes `counters-<label>.json`; `delta` prints `cpu_ticks` 10, or
/// `restarted` when the before file is `$T2_STUB_RESTART`'s group. (`provider_cost` adds a million busy ticks to the
/// fake `/proc/stat` while `$T2_STUB_BUSY`'s group is timing: background load.)
const HOST_FACTS: &str = r#"#!/usr/bin/env bash
printf 'host-facts %s\n' "$*" >> "$T2_STUB_LOG"
case "$1" in
  counters)
    out= label=
    while [ "$#" -gt 0 ]; do case "$1" in --out) out=$2; shift ;; --label) label=$2; shift ;; esac; shift; done
    echo '{}' > "$out/counters-$label.json" ;;
  delta)
    case "$2" in
      *"-${T2_STUB_RESTART:-none}-"*before.json) echo '{ "roles": { "provider_cost": { "restarted": true } } }' ;;
      *) echo '{ "roles": { "provider_cost": { "cpu_ticks": 10, "cpu_s": 0.1 } } }' ;;
    esac ;;
esac
exit 0
"#;

fn write_exec(p: &Path, body: &str) {
    std::fs::write(p, body).unwrap();
    let st = Command::new("chmod").arg("755").arg(p).status().unwrap();
    assert!(st.success());
}

struct Bed {
    root: PathBuf,
    bin: PathBuf,
    proc_: PathBuf,
    log: PathBuf,
    out: PathBuf,
}

fn bed(tag: &str) -> Bed {
    let root = std::env::temp_dir().join(format!("nvstx-d36-t2-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (bin, proc_, out) = (root.join("bin"), root.join("proc"), root.join("out"));
    for d in [&bin, &proc_, &out] {
        std::fs::create_dir_all(d).unwrap();
    }
    write_exec(&bin.join("provider_cost"), PROVIDER_COST);
    write_exec(&bin.join("host-facts"), HOST_FACTS);
    write_exec(
        &bin.join("membw"),
        "#!/usr/bin/env bash\nprintf 'membw %s\\n' \"$*\" >> \"$T2_STUB_LOG\"\n",
    );
    std::fs::write(
        bin.join("ec2-generic-host.v1.toml"),
        "instance_store_model_strings = [\"Amazon EC2 NVMe Instance Storage\"]\n",
    )
    .unwrap();
    let st = Command::new("bash")
        .arg("-c")
        .arg("cd \"$1\" && sha256sum provider_cost host-facts membw ec2-generic-host.v1.toml > SHA256SUMS")
        .arg("_")
        .arg(&bin)
        .status()
        .unwrap();
    assert!(st.success());
    std::fs::write(proc_.join("meminfo"), "MemTotal:       67108864 kB\n").unwrap();
    std::fs::write(proc_.join("stat"), "cpu  100 0 100 5000 0 0 0 0 0 0\n").unwrap();
    let log = root.join("stub.log");
    std::fs::write(&log, "").unwrap();
    Bed {
        root,
        bin,
        proc_,
        log,
        out,
    }
}

impl Bed {
    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut c = Command::new("bash");
        c.arg(script()).args(args);
        c.env("T2_STUB_LOG", &self.log)
            .env("T2_TEST", "1")
            .env("T2_OUTROOT", &self.out)
            .env("T2_SUDO", "")
            .env("T2_PROC", &self.proc_);
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    fn bin(&self) -> &str {
        self.bin.to_str().unwrap()
    }

    fn file(&self, s: &str, f: &str) -> String {
        std::fs::read_to_string(self.out.join(s).join(f)).unwrap_or_default()
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The measured line rate every run passes (T0's x86_64 32-flow figure).
const M: &str = "36.94";

fn session(a: &str) -> String {
    format!("d36-t2-20261102T0100Z-e-{a}")
}

fn code(o: &Output) -> Option<i32> {
    o.status.code()
}

fn why(o: &Output) -> String {
    format!(
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn front_gates_refuse_before_any_tool_runs() {
    let b = bed("gates");
    let s = session(arch());
    let bin = b.bin().to_owned();
    let m = M.to_owned();
    let cases: Vec<Vec<String>> = vec![
        vec!["bogus".into(), bin.clone(), s.clone(), m.clone()],
        vec!["delta".into(), bin.clone(), s.clone(), m.clone()],
        vec!["e".into(), bin.clone(), "d36-t2-bad".into(), m.clone()],
        vec![
            "e".into(),
            bin.clone(),
            "d36-t0-20261102T0100Z-e-x86_64".into(),
            m.clone(),
        ],
        vec![
            "e".into(),
            bin.clone(),
            "d36-t2-20261102T0100Z-storage-x86_64".into(),
            m.clone(),
        ],
        vec!["e".into(), bin.clone(), session(other_arch()), m.clone()],
        vec!["e".into(), bin.clone()],
        // the measured line rate is required, and only one or two plain decimal Gbit/s values pass
        vec!["e".into(), bin.clone(), s.clone()],
        vec!["e".into(), bin.clone(), s.clone(), "abc".into()],
        vec!["e".into(), bin.clone(), s.clone(), "0.5".into()],
        vec!["e".into(), bin.clone(), s.clone(), "-36".into()],
        vec!["e".into(), bin.clone(), s.clone(), "36.94,".into()],
        vec!["e".into(), bin.clone(), s.clone(), "36.94,98.7,12".into()],
        vec![
            "e".into(),
            bin.clone(),
            s.clone(),
            m.clone(),
            "extra".into(),
        ],
        vec![
            "e".into(),
            "/nonexistent-t2-bindir".into(),
            s.clone(),
            m.clone(),
        ],
    ];
    for c in &cases {
        let args: Vec<&str> = c.iter().map(String::as_str).collect();
        let o = b.run(&args, &[]);
        assert_eq!(code(&o), Some(2), "{c:?}: {}", why(&o));
    }
    // a non-numeric cap
    let o = b.run(&["e", b.bin(), &s, M], &[("T2_CAP_S", "soon")]);
    assert_eq!(code(&o), Some(2), "{}", why(&o));
    // a shipped file that differs from SHA256SUMS
    std::fs::write(b.bin.join("membw"), "#!/usr/bin/env bash\nexit 0\n").unwrap();
    let o = b.run(&["e", b.bin(), &s, M], &[]);
    assert_eq!(code(&o), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("SHA256SUMS"));
    assert_eq!(b.log(), "", "no tool ran on any refused front gate");
    assert!(!b.out.join(&s).exists(), "no outbox for a refused session");
}

#[test]
fn test_only_overrides_are_refused_on_a_bed() {
    let b = bed("override");
    let s = session(arch());
    for var in ["T2_OUTROOT", "T2_SUDO", "T2_CAP_S", "T2_PC_ARGS", "T2_PROC"] {
        let o = Command::new("bash")
            .arg(script())
            .args(["e", b.bin(), &s, M])
            .env(var, "x")
            .env("T2_STUB_LOG", &b.log)
            .output()
            .unwrap();
        assert_eq!(code(&o), Some(2), "{var}: {}", why(&o));
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("test-only"),
            "{var}"
        );
    }
    assert_eq!(b.log(), "");
}

#[test]
fn a_clean_session_runs_aa_rows_then_pairs_with_held_snapshots() {
    let b = bed("ok");
    let s = session(arch());
    let o = b.run(&["e", b.bin(), &s, M], &[]);
    assert_eq!(code(&o), Some(0), "{}", why(&o));
    let log = b.log();
    let pos = |needle: &str| {
        log.find(needle)
            .unwrap_or_else(|| panic!("missing {needle}: {log}"))
    };
    // order: health, membw, the A/A, the stage E rows, the pairs, health post
    assert!(pos("host-facts health --out") < pos("membw --mib 8192 --threads 1"));
    assert!(pos("membw --mib 8192 --threads all") < pos("--pair null"));
    assert!(pos("--pair null") < pos("--rows none,null,memcpy"));
    assert!(pos("--rows cp012") < pos("--pair cp010.block.encode-into"));
    assert!(pos("--pair cp012.cauchy-8+3.reconstruct-2-lost") < pos("--phase post"));
    let first_rows = pos("--rows");
    for line in log.lines().filter(|l| l.starts_with("provider_cost ")) {
        // every process gets the session seed, the scaled batch, the line rates and a hold directory
        assert!(line.contains("--seed 202611020100"), "{line}");
        assert!(line.contains("--line-gbit 37.5,100"), "{line}");
        assert!(line.contains("--line-measured-gbit 36.94"), "{line}");
        assert!(line.contains("--threads "), "{line}");
        assert!(line.contains("--batch-bytes "), "{line}");
        assert!(line.contains("--hold "), "{line}");
    }
    assert!(
        !log[..first_rows].contains("--pair cp0"),
        "no provider pair before the stage E rows: {log}"
    );
    // every group: the before snapshot precedes its timing; the after snapshot precedes its release
    let groups: Vec<String> = log
        .lines()
        .filter_map(|l| l.strip_prefix("timing "))
        .map(str::to_owned)
        .collect();
    // the script runs every group at one thread and, on a multi-core host, at its CPU count
    let ncpu: usize = b
        .file(&s, "params.tsv")
        .lines()
        .find_map(|l| l.strip_prefix("ncpu\t"))
        .unwrap()
        .parse()
        .unwrap();
    let threads = if ncpu > 1 { 2 } else { 1 };
    assert_eq!(groups.len(), threads * (1 + 4 + 10), "{log}");
    for g in &groups {
        let before = pos(&format!("-{g}-before --role provider_cost"));
        let timing = pos(&format!("timing {g}\n"));
        let after = pos(&format!("-{g}-after --role provider_cost"));
        let released = pos(&format!("released {g}\n"));
        assert!(
            before < timing && timing < after && after < released,
            "{g}: {log}"
        );
    }
    let gt = b.file(&s, "groups.tsv");
    assert_eq!(
        gt.lines().filter(|l| l.contains("\tok\t")).count(),
        groups.len(),
        "{gt}"
    );
    // the background limit is 0.25 core for a single-core group and 1 core for an all-cores one, in the TSV and in
    // each group's JSON
    for line in gt.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let want = if f[0].ends_with("-t1") { "0.25" } else { "1.0" };
        assert_eq!(f.get(7).copied(), Some(want), "{line}");
        let j = b.file(&s, &format!("{}.group.json", f[0]));
        assert!(
            j.contains(&format!("\"background_limit\":{want}")) && j.contains("\"verdict\":\"ok\""),
            "{j}"
        );
    }
    assert!(
        b.file(&s, "below-95.txt")
            .contains("cp011.seal-in-place 1048576 100G single-core nominal")
    );
    assert!(
        b.file(&s, "params.tsv")
            .contains("line_gbit_measured\t36.94")
    );
    assert!(b.file(&s, "params.tsv").contains("seed\t202611020100"));
    assert!(b.file(&s, "steps.tsv").contains("verdict\te complete"));
    let st = Command::new("bash")
        .arg("-c")
        .arg("cd \"$1\" && sha256sum --check --quiet --strict SHA256SUMS")
        .arg("_")
        .arg(b.out.join(&s))
        .status()
        .unwrap();
    assert!(st.success());
    // a session directory is never reused
    let o = b.run(&["e", b.bin(), &s, M], &[]);
    assert_eq!(code(&o), Some(2));
}

#[test]
fn a_failed_known_answer_or_noisy_aa_ends_the_session_before_any_row() {
    for (mode, verdict) in [
        ("kat", "no-data: the A/A at 1 thread(s)"),
        ("aa-noisy", "no-data: the A/A at 1 thread(s)"),
    ] {
        let b = bed(mode);
        let s = session(arch());
        let o = b.run(&["e", b.bin(), &s, M], &[("T2_STUB_PC", mode)]);
        assert_eq!(code(&o), Some(3), "{mode}: {}", why(&o));
        let log = b.log();
        assert!(log.contains("--pair null"), "{mode}: {log}");
        assert!(
            !log.contains("--rows"),
            "{mode}: a row ran after a failed A/A: {log}"
        );
        assert!(!log.contains("--pair cp0"), "{mode}: {log}");
        assert!(b.file(&s, "steps.tsv").contains(verdict), "{mode}");
        assert!(b.out.join(&s).join("SHA256SUMS").is_file());
    }
}

#[test]
fn a_restarted_or_loaded_group_is_excluded_and_three_exclusions_are_no_data() {
    // one restarted group: excluded, the session is partial
    let b = bed("restart");
    let s = session(arch());
    let o = b.run(
        &["e", b.bin(), &s, M],
        &[("T2_STUB_RESTART", "rows-cp011-t1")],
    );
    assert_eq!(code(&o), Some(4), "{}", why(&o));
    let gt = b.file(&s, "groups.tsv");
    let row = gt
        .lines()
        .find(|l| l.starts_with("rows-cp011-t1\t"))
        .unwrap();
    assert!(row.contains("excluded: provider_cost restarted"), "{gt}");
    assert_eq!(
        gt.lines().filter(|l| l.contains("excluded")).count(),
        1,
        "{gt}"
    );
    drop(b);
    // background CPU above one core over the group's window: excluded
    let b = bed("busy");
    let o = b.run(&["e", b.bin(), &s, M], &[("T2_STUB_BUSY", "rows-base-t1")]);
    assert_eq!(code(&o), Some(4), "{}", why(&o));
    let gt = b.file(&s, "groups.tsv");
    let row = gt
        .lines()
        .find(|l| l.starts_with("rows-base-t1\t"))
        .unwrap();
    assert!(row.contains("excluded: background"), "{gt}");
    assert_eq!(
        gt.lines().filter(|l| l.contains("excluded")).count(),
        1,
        "{gt}"
    );
    drop(b);
    // the restarted pattern on every cp012 pair group (4 per thread count): more than 2 exclusions, NO DATA
    let b = bed("many");
    let o = b.run(&["e", b.bin(), &s, M], &[("T2_STUB_RESTART", "pair-cp012")]);
    assert_eq!(code(&o), Some(3), "{}", why(&o));
    assert!(
        b.file(&s, "steps.tsv")
            .contains("groups excluded for background load or a restart")
    );
}

/// The background limit depends on the group's scope. About half a core of background (60 ticks at USER_HZ 100 over a
/// window of 1-1.4 s) is above the single-core limit (0.25) and below the all-cores one (1.0): DENY for `rows-base-t1`,
/// PRESERVE for `rows-base-t<ncpu>` (on a multi-core host).
#[test]
fn the_background_limit_is_a_quarter_core_single_and_one_core_all_cores() {
    let clk = Command::new("getconf").arg("CLK_TCK").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&clk.stdout).trim(),
        "100",
        "harness: USER_HZ"
    );
    let half_core = [("T2_STUB_BUSY_TICKS", "60"), ("T2_STUB_BUSY_SLEEP", "1")];
    let b = bed("limit1");
    let s = session(arch());
    let mut env = vec![("T2_STUB_BUSY", "rows-base-t1")];
    env.extend(half_core);
    let o = b.run(&["e", b.bin(), &s, M], &env);
    assert_eq!(code(&o), Some(4), "{}", why(&o));
    let gt = b.file(&s, "groups.tsv");
    let row = gt
        .lines()
        .find(|l| l.starts_with("rows-base-t1\t"))
        .unwrap();
    assert!(
        row.contains("excluded: background") && row.contains("above 0.25"),
        "{gt}"
    );
    let ncpu: usize = b
        .file(&s, "params.tsv")
        .lines()
        .find_map(|l| l.strip_prefix("ncpu\t"))
        .unwrap()
        .parse()
        .unwrap();
    drop(b);
    if ncpu > 1 {
        let b = bed("limitn");
        let g = format!("rows-base-t{ncpu}");
        let mut env = vec![("T2_STUB_BUSY", g.as_str())];
        env.extend(half_core);
        let o = b.run(&["e", b.bin(), &s, M], &env);
        assert_eq!(code(&o), Some(0), "{}", why(&o));
        let gt = b.file(&s, "groups.tsv");
        let row: Vec<&str> = gt
            .lines()
            .find(|l| l.starts_with(&format!("{g}\t")))
            .unwrap()
            .split('\t')
            .collect();
        let bg: f64 = row[6].parse().unwrap();
        assert!(row[2] == "ok" && bg > 0.25 && bg < 1.0, "{gt}");
    }
}

/// Steal is its own rule, never background CPU (nv-stx2's and nv-stx3's reviews of #364).
/// - DENY: heavy steal on a single-core group excludes it **for steal** (above 1 % of the host's vCPU-seconds, T1's
///   rule), with the background figure still 0: steal never enters busy CPU. It counts in the exclusion tally.
/// - PRESERVE: one tick of steal over a window of at least a second (under 1 % on any host) keeps the group's data.
#[test]
fn steal_above_one_percent_excludes_and_is_never_background() {
    let b = bed("steal");
    let s = session(arch());
    let o = b.run(&["e", b.bin(), &s, M], &[("T2_STUB_STEAL", "rows-base-t1")]);
    assert_eq!(code(&o), Some(4), "{}", why(&o));
    let gt = b.file(&s, "groups.tsv");
    let row: Vec<&str> = gt
        .lines()
        .find(|l| l.starts_with("rows-base-t1\t"))
        .unwrap()
        .split('\t')
        .collect();
    assert!(row[2].starts_with("excluded: steal "), "{gt}");
    assert_eq!(
        (row[6], row[7], row[8]),
        ("0.000", "0.25", "1000000"),
        "{gt}"
    );
    assert!(
        b.file(&s, "steps.tsv").contains("1 excluded"),
        "the tally counts it"
    );
    let j = b.file(&s, "rows-base-t1.group.json");
    assert!(
        j.contains("\"steal_ticks\":1000000") && j.contains("\"steal_pct\":"),
        "{j}"
    );
    drop(b);
    let b = bed("steal-low");
    let o = b.run(
        &["e", b.bin(), &s, M],
        &[
            ("T2_STUB_STEAL", "rows-base-t1"),
            ("T2_STUB_STEAL_TICKS", "1"),
            ("T2_STUB_STEAL_SLEEP", "1"),
        ],
    );
    assert_eq!(code(&o), Some(0), "{}", why(&o));
    let gt = b.file(&s, "groups.tsv");
    let row: Vec<&str> = gt
        .lines()
        .find(|l| l.starts_with("rows-base-t1\t"))
        .unwrap()
        .split('\t')
        .collect();
    assert_eq!((row[2], row[8]), ("ok", "1"), "{gt}");
}

#[test]
fn a_cap_with_no_room_for_the_aa_is_no_data_and_runs_nothing() {
    let b = bed("cap");
    let s = session(arch());
    let o = b.run(&["e", b.bin(), &s, M], &[("T2_CAP_S", "599")]);
    assert_eq!(code(&o), Some(3), "{}", why(&o));
    assert!(!b.log().contains("provider_cost"), "{}", b.log());
    assert!(b.file(&s, "groups.tsv").contains("not run: session cap"));
    assert!(
        b.file(&s, "steps.tsv")
            .contains("the session cap left no time")
    );
}

/// t2.sh's output root is chowned only when another user owns it, the same rule as t0.sh. The aarch64 test leg's
/// unmapped user namespace made chown to the caller's own overflow id EINVAL (found on the aarch64 builder once
/// d36_t0_script passed: every admitted d36_t2_script path stopped at `chown $OUTROOT`).
/// - PRESERVE: the caller owns the root, so chown is never called, and a clean session completes with a failing chown
///   stub on PATH.
/// - DENY: a stat stub reports 0:0, so chown is called with the caller's ids, and its failure exits 2, naming them.
#[test]
fn the_output_root_is_chowned_only_when_another_user_owns_it() {
    let fail_chown = "#!/usr/bin/env bash\nprintf 'chown %s\\n' \"$*\" >> \"$T2_STUB_LOG\"\n\
                      echo \"chown: changing ownership of '$2': Invalid argument\" >&2; exit 1\n";
    let s = session(arch());
    let path_with = |b: &Bed, extra: &[(&str, &str)]| {
        let dir = b.root.join("path");
        std::fs::create_dir_all(&dir).unwrap();
        for (name, body) in extra {
            write_exec(&dir.join(name), body);
        }
        format!("{}:{}", dir.display(), std::env::var("PATH").unwrap())
    };
    let b = bed("chown-own");
    let p = path_with(&b, &[("chown", fail_chown)]);
    let o = b.run(&["e", b.bin(), &s, M], &[("PATH", &p)]);
    assert_eq!(code(&o), Some(0), "PRESERVE: {}", why(&o));
    assert!(!b.log().contains("chown "), "chown was called: {}", b.log());

    let b = bed("chown-other");
    let p = path_with(
        &b,
        &[
            ("chown", fail_chown),
            ("stat", "#!/usr/bin/env bash\necho 0:0\n"),
        ],
    );
    let o = b.run(&["e", b.bin(), &s, M], &[("PATH", &p)]);
    assert_eq!(code(&o), Some(2), "DENY: {}", why(&o));
    let id = |f: &str| {
        let o = Command::new("id").arg(f).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_owned()
    };
    let want = format!("{}:{}", id("-u"), id("-g"));
    assert!(
        b.log().contains(&format!("chown {want} ")),
        "chown not called with {want}: {}",
        b.log()
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains(&format!("to {want} failed (owner 0:0")),
        "{err}"
    );
}
