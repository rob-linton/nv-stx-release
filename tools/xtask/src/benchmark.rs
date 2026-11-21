//! `benchmark.v1` definitions (`tests/benchmarks/<profile>/**/benchmark.toml`, schema ID
//! `nv-stx.evidence.benchmark.v1`, `schemas/evidence/benchmark.v1.schema.json`; SEAM-01 §3.20, CT-WS-45), validated by
//! `cargo xtask evidence validate`.
//!
//! A benchmark names the run plans it consists of. Each must exist, pass the runner's plan validation and carry the
//! benchmark's purpose and the same CT IDs or qualification references; a `multi-card` benchmark is refused over a
//! one-card topology (D24: fsp01 is one card), and a threshold is never `achieved` without a run record.

use crate::util::{Findings, read};
use nv_stx_testkit::evidence::{DEV_LIMITATIONS, HOST_CLASSES, Purpose, purpose_errors};
use nv_stx_testkit::runner::{RunPlan, Target, validate_plan};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;

/// Schema ID of a benchmark definition.
pub const BENCHMARK: &str = "nv-stx.evidence.benchmark.v1";

/// One threshold: `proposed` until set from the measured baseline (SEAM-01 §3.20 "Thresholds").
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    /// Metric name (one of `metrics`).
    pub metric: String,
    /// Comparison, for example `<= 2.0`.
    pub bound: String,
    /// Unit of the bound (SEAM-01 0.7), for example `ms`.
    #[serde(default)]
    pub unit: Option<String>,
    /// `proposed` or `achieved`.
    pub state: String,
    /// Repository path of the run record that achieved it (required for `achieved`).
    #[serde(default)]
    pub record: Option<String>,
}

/// `nv-stx.evidence.benchmark.v1`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Benchmark {
    /// Schema ID.
    pub schema: String,
    /// Benchmark ID.
    pub id: String,
    /// `ct` or `qualification` (SEAM-01 INV-WS-48).
    #[serde(default)]
    pub purpose: Purpose,
    /// CT IDs (purpose `ct`).
    #[serde(default)]
    pub ct_ids: Vec<String>,
    /// Qualification references (purpose `qualification`).
    #[serde(default)]
    pub qualifies: Vec<String>,
    /// Methodology profile (§3.20 names, or `m0-lab`).
    pub profile: String,
    /// Card SKUs (`bf3`, `bf4`), reported separately; empty for a generic-host level (SEAM-01 §3.20, §3.22).
    #[serde(default)]
    pub cards: Vec<String>,
    /// Generic-host classes ([`HOST_CLASSES`]); generic-host levels only, never with a card SKU (SEAM-01 §3.20,
    /// §3.22, INV-WS-54).
    #[serde(default)]
    pub host_classes: Vec<String>,
    /// Node count.
    pub nodes: u32,
    /// `real-card` or `multi-card`, or `generic-host` or `multi-host` (SEAM-01 §3.20, §3.22).
    pub level: String,
    /// Metric names (counting rules are SEAM-18's).
    pub metrics: Vec<String>,
    /// Thresholds.
    #[serde(default)]
    pub thresholds: Vec<Threshold>,
    /// Repository paths of the run plans the benchmark consists of.
    pub runs: Vec<String>,
    /// Workload seed, or `"none"` for a deterministic workload (SEAM-01 0.7; required for `ct`).
    #[serde(default)]
    pub seed: Option<String>,
    /// Warm-up runs discarded before measurement (SEAM-01 0.7).
    #[serde(default)]
    pub warmup_runs: u32,
    /// Measured repetitions, at least 1 (SEAM-01 0.7; named explicitly for `ct`).
    #[serde(default)]
    pub repetitions: Option<u32>,
    /// Duration cap over every run's `guard.max_duration_s` (SEAM-01 0.7; required for `ct`).
    #[serde(default)]
    pub max_duration_s: Option<u64>,
    /// `dev_limitations` every listed run plan must carry (SEAM-01 0.7).
    #[serde(default)]
    pub required_dev_limitations: Vec<String>,
    /// The committed BOM the benchmark ran on (SEAM-01 0.7; required for `ct`).
    #[serde(default)]
    pub bom: Option<BomRef>,
}

/// `bom = { path, sha256 }`: a committed `evidence/bom/**/bom.json.raw` and the SHA-256 of its bytes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BomRef {
    /// Repository path under `evidence/bom/`, ending in `bom.json.raw`.
    pub path: String,
    /// Lower-case SHA-256 of the committed file bytes.
    pub sha256: String,
}

/// Errors binding `bom` to the file under `root`: the path is confined to `evidence/bom/**/bom.json.raw` and the
/// SHA-256 is computed from the file's bytes, never read from the BOM or the benchmark.
pub fn bom_errors(root: &Path, bom: &BomRef) -> Vec<String> {
    if !repo_relative(&bom.path)
        || !bom.path.starts_with("evidence/bom/")
        || !bom.path.ends_with("/bom.json.raw")
    {
        return vec![format!(
            "bom.path {} is not a committed evidence/bom/**/bom.json.raw",
            bom.path
        )];
    }
    match std::fs::read(root.join(&bom.path)) {
        Ok(bytes) => {
            let sha = crate::util::sha256_hex(&bytes);
            if sha == bom.sha256 {
                Vec::new()
            } else {
                vec![format!(
                    "bom {}: file bytes hash to {sha}, not bom.sha256 {}",
                    bom.path, bom.sha256
                )]
            }
        }
        Err(e) => vec![format!("bom {}: {e}", bom.path)],
    }
}

/// A repository-relative path: not absolute, no `..` or empty component (a benchmark never reads outside the tree).
fn repo_relative(p: &str) -> bool {
    !p.is_empty() && !p.starts_with('/') && p.split('/').all(|c| !c.is_empty() && c != "..")
}

fn sorted(v: &[String]) -> BTreeSet<String> {
    v.iter().cloned().collect()
}

/// Checks a parsed benchmark against the repository at `root`; errors are prefixed with `at`.
pub fn check(root: &Path, at: &str, b: &Benchmark, f: &mut Findings) {
    let mut err = |m: String| f.err(format!("CT-WS-45: {at}: {m}"));
    if b.schema != BENCHMARK {
        err(format!("schema `{}` is not {BENCHMARK}", b.schema));
    }
    if b.id.is_empty()
        || !b
            .id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        err(format!("id `{}` is not [A-Za-z0-9._-]+", b.id));
    }
    // Methodology fields (SEAM-01 0.7): a ct benchmark produces counted evidence and must name all four.
    if b.purpose == Purpose::Ct {
        for (name, missing) in [
            ("seed", b.seed.is_none()),
            ("repetitions", b.repetitions.is_none()),
            ("max_duration_s", b.max_duration_s.is_none()),
            ("bom", b.bom.is_none()),
        ] {
            if missing {
                err(format!("a ct benchmark must name {name}"));
            }
        }
    }
    if b.repetitions == Some(0) {
        err("repetitions must be at least 1".into());
    }
    for l in &b.required_dev_limitations {
        if !DEV_LIMITATIONS.contains(&l.as_str()) {
            err(format!(
                "required dev_limitation `{l}` is not registered (SEAM-01 §3.20)"
            ));
        }
    }
    if let Some(bom) = &b.bom {
        for e in bom_errors(root, bom) {
            err(e);
        }
    }
    for e in purpose_errors(b.purpose, &b.ct_ids, &b.qualifies) {
        err(e);
    }
    // SEAM-01 INV-WS-54: a card level names card SKUs and no host class; a generic-host level names registered
    // host classes and never a card SKU (SEAM-01 §3.20 and §3.22).
    let generic = match b.level.as_str() {
        "real-card" | "multi-card" => false,
        "generic-host" | "multi-host" => true,
        other => {
            err(format!(
                "level `{other}` is not real-card, multi-card, generic-host or multi-host"
            ));
            false
        }
    };
    if generic {
        if !b.cards.is_empty() {
            err("a generic-host benchmark names no card SKU (INV-WS-54)".into());
        }
        if b.host_classes.is_empty() {
            err("a generic-host benchmark must list host_classes".into());
        }
        for h in &b.host_classes {
            if !HOST_CLASSES.contains(&h.as_str()) {
                err(format!(
                    "host class `{h}` is not registered (SEAM-01 §3.22)"
                ));
            }
        }
    } else {
        if b.cards.is_empty() || b.cards.iter().any(|c| c != "bf3" && c != "bf4") {
            err("cards must list bf3 and/or bf4".into());
        }
        if !b.host_classes.is_empty() {
            err("a card benchmark names no host class (INV-WS-54)".into());
        }
    }
    if b.nodes == 0 {
        err("nodes must be at least 1".into());
    }
    if b.metrics.is_empty() {
        err("metrics is empty".into());
    }
    for t in &b.thresholds {
        if !b.metrics.contains(&t.metric) {
            err(format!("threshold metric `{}` is not in metrics", t.metric));
        }
        match (t.state.as_str(), &t.record) {
            ("proposed", _) => {}
            ("achieved", Some(r)) if repo_relative(r) && root.join(r).is_file() => {}
            ("achieved", _) => err(format!(
                "threshold `{}` is achieved without an existing run record",
                t.metric
            )),
            (s, _) => err(format!("threshold state `{s}` is not proposed or achieved")),
        }
    }
    if b.runs.is_empty() {
        err("runs is empty".into());
    }
    for r in &b.runs {
        if !repo_relative(r) {
            err(format!("run plan {r} is not a repository-relative path"));
            continue;
        }
        let p = root.join(r);
        let text = match read(&p) {
            Ok(t) => t,
            Err(_) => {
                err(format!("run plan {r} does not exist"));
                continue;
            }
        };
        let plan: RunPlan = match serde_json::from_str(&text) {
            Ok(x) => x,
            Err(e) => {
                err(format!("run plan {r}: not a run plan: {e}"));
                continue;
            }
        };
        if let Err(es) = validate_plan(&plan, Target::OffCardDryRun) {
            err(format!("run plan {r}: {}", es.join("; ")));
        }
        if plan.purpose != b.purpose {
            err(format!(
                "run plan {r}: purpose differs from the benchmark's"
            ));
        }
        if sorted(&plan.ct_ids) != sorted(&b.ct_ids) {
            err(format!("run plan {r}: ct_ids differ from the benchmark's"));
        }
        if sorted(&plan.qualifies) != sorted(&b.qualifies) {
            err(format!(
                "run plan {r}: qualifies differ from the benchmark's"
            ));
        }
        if let Some(cap) = b.max_duration_s
            && plan.guard.max_duration_s > cap
        {
            err(format!(
                "run plan {r}: guard.max_duration_s {} exceeds the cap {cap}",
                plan.guard.max_duration_s
            ));
        }
        for l in &b.required_dev_limitations {
            if !plan.dev_limitations.contains(l) {
                err(format!("run plan {r}: does not carry dev_limitation `{l}`"));
            }
        }
        let cards: BTreeSet<&str> = plan.topology.iter().map(|n| n.card.as_str()).collect();
        if b.level == "multi-card" && cards.len() < 2 {
            err(format!(
                "run plan {r}: a multi-card benchmark over a {}-card topology (D24: report NOT_AVAILABLE)",
                cards.len()
            ));
        }
        // INV-WS-54: a generic-host benchmark consists of generic-host runs of its host classes only, and a card
        // benchmark never takes a generic-host run.
        if generic {
            if !plan.level.is_generic_host() {
                err(format!(
                    "run plan {r}: a generic-host benchmark over a card-level run"
                ));
            }
            let class = plan.target.as_ref().and_then(|t| t.host_class.as_deref());
            if !class.is_some_and(|c| b.host_classes.iter().any(|h| h == c)) {
                err(format!(
                    "run plan {r}: target.host_class {class:?} is not one of the benchmark's host_classes"
                ));
            }
            if b.level == "multi-host" && cards.len() < 2 {
                err(format!(
                    "run plan {r}: a multi-host benchmark over a {}-host topology",
                    cards.len()
                ));
            }
        } else if plan.level.is_generic_host() {
            err(format!(
                "run plan {r}: a card benchmark over a generic-host run (INV-WS-54)"
            ));
        }
    }
}

/// Parses and checks one `benchmark.toml`.
pub fn validate_file(root: &Path, at: &str, text: &str, f: &mut Findings) {
    let v: toml::Value = match toml::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            f.err(format!("{at}: not TOML: {e}"));
            return;
        }
    };
    match v.get("schema").and_then(|s| s.as_str()) {
        None => f.err(format!("CT-WS-40: {at}: no `schema` ID; rejected")),
        Some(BENCHMARK) => match v.try_into::<Benchmark>() {
            Ok(b) => check(root, at, &b, f),
            Err(e) => f.err(format!("{at}: not a valid {BENCHMARK}: {e}")),
        },
        Some(other) => f.err(format!(
            "CT-WS-40: {at}: unknown schema `{other}`; rejected"
        )),
    }
}

/// Validates every `benchmark.toml` under `path` (run plans and other files there are not records).
pub fn run(root: &Path, path: &str) -> anyhow::Result<bool> {
    let mut f = Findings::default();
    let mut n = 0;
    for p in crate::util::walk(&root.join(path))
        .iter()
        .filter(|p| p.file_name().is_some_and(|x| x == "benchmark.toml"))
    {
        n += 1;
        validate_file(root, &crate::util::rel(root, p), &read(p)?, &mut f);
    }
    #[allow(clippy::print_stdout)]
    {
        println!("benchmark validate: {n} definition(s) under {path}");
    }
    if n == 0 {
        f.err(format!("CT-WS-45: no benchmark.toml under {path}"));
    }
    Ok(f.report("benchmark validate"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> &'static Path {
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
    }

    fn errs(text: &str) -> Findings {
        let mut f = Findings::default();
        validate_file(root(), "b", text, &mut f);
        f
    }

    const COMMITTED: &str = "tests/benchmarks/m0/cg-qual/benchmark.toml";

    fn committed() -> String {
        std::fs::read_to_string(root().join(COMMITTED)).unwrap()
    }

    #[test]
    fn ct_ws_45_committed_benchmark_is_valid() {
        let f = errs(&committed());
        assert!(f.ok(), "{f:?}");
    }

    #[test]
    fn ct_ws_45_benchmark_rules_deny() {
        let base = committed();
        let cases: [(&str, String); 15] = [
            (
                "repository-relative",
                base.replace(
                    "tests/benchmarks/m0/runs/cg-qual-r2-ssh-cut.json",
                    "../outside.json",
                ),
            ),
            (
                "does not exist",
                base.replace("cg-qual-r2-ssh-cut.json", "missing.json"),
            ),
            (
                "purpose",
                base.replace(
                    "purpose = \"qualification\"",
                    "purpose = \"ct\"\nct_ids = [\"CT-WS-15\"]",
                )
                .replace("qualifies = [\"WP-M0-03\", \"M0-F08\"]", "qualifies = []"),
            ),
            (
                "qualifies differ",
                base.replace("\"M0-F08\"]", "\"M0-F09\"]"),
            ),
            (
                "multi-card",
                base.replace("level = \"real-card\"", "level = \"multi-card\""),
            ),
            (
                "achieved without",
                base.replace("state = \"proposed\"", "state = \"achieved\""),
            ),
            (
                "unknown schema",
                base.replace("benchmark.v1", "benchmark.v9"),
            ),
            ("not a valid", format!("{base}\nsurprise = 1\n")),
            // the methodology rules of SEAM-01 0.7
            (
                "is not [A-Za-z0-9._-]+",
                base.replace("id = \"m0-cg-qual\"", "id = \"m0 cg qual\""),
            ),
            (
                "at least 1",
                base.replace("repetitions = 1", "repetitions = 0"),
            ),
            (
                "exceeds the cap",
                base.replace("max_duration_s = 400", "max_duration_s = 300"),
            ),
            (
                "is not registered",
                base.replace(
                    "\"thermal-guarded\"]",
                    "\"thermal-guarded\", \"no-such-limitation\"]",
                ),
            ),
            (
                "does not carry dev_limitation `no-bf4`",
                base.replace("\"thermal-guarded\"]", "\"thermal-guarded\", \"no-bf4\"]"),
            ),
            (
                "not bom.sha256",
                base.replace("sha256 = \"2a16dbb8", "sha256 = \"3a16dbb8"),
            ),
            (
                "is not a committed evidence/bom",
                base.replace(
                    "path = \"evidence/bom/bf3-b3220-fsp01-dev/bom.json.raw\"",
                    "path = \"tests/benchmarks/m0/runs/cg-qual-r1-positive.json\"",
                ),
            ),
        ];
        for (want, text) in cases {
            let f = errs(&text);
            assert!(f.has(want), "{want}: {f:?}");
        }
        assert!(errs("id = \"x\"").has("no `schema`"));
    }

    #[test]
    fn ct_ws_45_a_ct_benchmark_must_name_seed_repetitions_cap_and_bom() {
        // A ct definition over a ct plan (the committed TiKV/PD version plan, CT-MD-38), with every field present.
        let ct = |drop: &str| -> String {
            let mut s = String::from(
                "schema = \"nv-stx.evidence.benchmark.v1\"\nid = \"m0-md-version\"\npurpose = \"ct\"\n\
                 ct_ids = [\"CT-MD-38\"]\nprofile = \"m0-lab\"\ncards = [\"bf3\"]\nnodes = 1\nlevel = \"real-card\"\n\
                 metrics = [\"exit_code\"]\nruns = [\"tests/benchmarks/m0/runs/m0-md-tikv-pd-version-1.plan.json\"]\n",
            );
            for (k, line) in [
                ("seed", "seed = \"none\"\n"),
                ("repetitions", "repetitions = 1\n"),
                ("max_duration_s", "max_duration_s = 3600\n"),
            ] {
                if k != drop {
                    s.push_str(line);
                }
            }
            if drop != "bom" {
                s.push_str(
                    "[bom]\npath = \"evidence/bom/bf3-b3220-fsp01-dev/bom.json.raw\"\n\
                     sha256 = \"2a16dbb8fd472e61beba6b69e9322879a7c027599779eac377a0de67bb1f24fe\"\n",
                );
            }
            s
        };
        // PRESERVE: the complete ct definition is valid
        let f = errs(&ct(""));
        assert!(f.ok(), "{f:?}");
        // DENY: each of the four missing
        for k in ["seed", "repetitions", "max_duration_s", "bom"] {
            assert!(errs(&ct(k)).has(&format!("must name {k}")), "{k}");
        }
    }

    #[test]
    fn ct_ws_45_bom_binding_follows_the_file_bytes() {
        let root = std::env::temp_dir().join(format!("nvstx-bom-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let rel = "evidence/bom/card-x/bom.json.raw";
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let bytes = br#"{"schema":"nv-stx.platform-bom.v1"}"#.to_vec();
        std::fs::write(&p, &bytes).unwrap();
        let bom = BomRef {
            path: rel.into(),
            sha256: crate::util::sha256_hex(&bytes),
        };
        // PRESERVE: the committed bytes match
        assert!(bom_errors(&root, &bom).is_empty());
        // DENY: one byte changed in the file
        let mut changed = bytes.clone();
        changed[3] ^= 1;
        std::fs::write(&p, &changed).unwrap();
        assert!(bom_errors(&root, &bom)[0].contains("not bom.sha256"));
        // DENY: a path outside evidence/bom, and a missing file
        for path in [
            "../bom.json.raw",
            "evidence/runs/x/bom.json.raw",
            "evidence/bom/none/bom.json.raw",
        ] {
            let b = BomRef {
                path: path.into(),
                sha256: bom.sha256.clone(),
            };
            assert!(!bom_errors(&root, &b).is_empty(), "{path}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    const DEV4: &str = "tests/benchmarks/dev4/raw-s3-put-64m/benchmark.toml";
    const DEV4_PLAN: &str = "tests/benchmarks/dev4/raw-s3-put-64m/runs/dev4-raw-s3-put-64m-c32-generic-x86_64-1.plan.json";

    /// S5.19 (WP-D4-19, DEV-4): the generic-host profile prepared from T1 data validates (PRESERVE), and each broken
    /// copy is refused for its own reason (DENY), so the green result is not vacuous.
    #[test]
    fn s5_19_dev4_generic_host_benchmark_validates_and_broken_copies_are_refused() {
        let base = std::fs::read_to_string(root().join(DEV4)).unwrap();
        let f = errs(&base);
        assert!(f.ok(), "{f:?}");
        // every threshold's record is a committed file, though `proposed` does not require one
        let b: Benchmark = toml::from_str(&base).unwrap();
        assert!(!b.thresholds.is_empty());
        for t in &b.thresholds {
            assert_eq!(t.state, "proposed", "{}", t.metric);
            let r = t.record.as_deref().unwrap();
            assert!(root().join(r).is_file(), "{r}");
        }
        let cases: [(&str, String); 8] = [
            (
                "names no card SKU",
                base.replace("cards = []", "cards = [\"bf3\"]"),
            ),
            (
                "must list host_classes",
                base.replace(
                    "host_classes = [\"generic-x86_64-nvme\"]",
                    "host_classes = []",
                ),
            ),
            (
                "is not registered (SEAM-01 §3.22)",
                base.replace(
                    "host_classes = [\"generic-x86_64-nvme\"]",
                    "host_classes = [\"generic-x86_64-nvme\", \"generic-riscv\"]",
                ),
            ),
            (
                "is not one of the benchmark's host_classes",
                base.replace("\"generic-x86_64-nvme\"]", "\"generic-aarch64-nvme\"]"),
            ),
            (
                "over a 1-host topology",
                base.replace("level = \"generic-host\"", "level = \"multi-host\""),
            ),
            (
                "is not real-card, multi-card, generic-host or multi-host",
                base.replace("level = \"generic-host\"", "level = \"laptop\""),
            ),
            (
                "over a card-level run",
                base.replace(
                    DEV4_PLAN,
                    "tests/benchmarks/m0/runs/cg-qual-r2-ssh-cut.json",
                ),
            ),
            (
                "qualifies differ",
                base.replace("qualifies = [\"WP-D4-19\"]", "qualifies = [\"WP-D4-20\"]"),
            ),
        ];
        for (want, text) in cases {
            assert_ne!(text, base, "{want}: the edit did not apply");
            let f = errs(&text);
            assert!(f.has(want), "{want}: {f:?}");
        }
        // a card benchmark never takes a generic-host run, nor names a host class (INV-WS-54)
        let card = committed();
        let over_generic = card.replace(
            "tests/benchmarks/m0/runs/cg-qual-r2-ssh-cut.json",
            DEV4_PLAN,
        );
        assert_ne!(over_generic, card);
        assert!(errs(&over_generic).has("a card benchmark over a generic-host run"));
        let with_class = card.replace(
            "nodes = 1",
            "nodes = 1\nhost_classes = [\"generic-x86_64-nvme\"]",
        );
        assert_ne!(with_class, card);
        assert!(errs(&with_class).has("a card benchmark names no host class"));
    }

    const DEV4_BF3: &str = "tests/benchmarks/dev4/s3-get-64m-bf3/benchmark.toml";
    const DEV4_BF3_PLAN: &str = "tests/benchmarks/dev4/runs/dev4-s3-get-64m-c1-bf3-1.plan.json";

    /// S5.19 slice 2 (WP-D4-19, DEV-4): the BF3 single-card profile prepared from S6 card data (RDMA R4 step (b),
    /// N-TCP 64 MiB GET c1) validates (PRESERVE), its GB/s bound is the worst window of the committed summary it cites
    /// (recomputed here from the summary's bytes, the independent source, not copied from the definition), and each
    /// broken copy is refused for its own reason (DENY), so the green result is not vacuous.
    #[test]
    fn s5_19_dev4_bf3_card_benchmark_validates_and_broken_copies_are_refused() {
        let base = std::fs::read_to_string(root().join(DEV4_BF3)).unwrap();
        let f = errs(&base);
        assert!(f.ok(), "{f:?}");
        let b: Benchmark = toml::from_str(&base).unwrap();
        assert_eq!(b.level, "real-card");
        assert_eq!(b.cards, ["bf3"]);
        assert_eq!(b.nodes, 1);
        assert!(b.host_classes.is_empty());
        assert_eq!(b.thresholds.len(), 1, "latency has no source figure");
        let t = &b.thresholds[0];
        assert_eq!(t.state, "proposed");
        assert_eq!(t.metric, "get_64m_c1.prorated_gb_per_s");
        let rec = t.record.as_deref().unwrap();
        let summary: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root().join(rec)).unwrap()).unwrap();
        assert_eq!(summary["session_id"], "r4b06-get64mibc1-4-ntcp");
        let windows = summary["windows"].as_array().unwrap();
        assert_eq!(windows.len(), 5);
        let mut worst = f64::MAX;
        for w in windows {
            assert_eq!(w["verdict"], "ok", "{w}");
            assert_eq!(w["op"], "get");
            assert_eq!(w["size"], 67_108_864);
            assert_eq!(w["c"], 1);
            assert_eq!(w["cuobject"], false, "N-TCP, not the RDMA arm");
            worst = worst.min(w["GBps_prorated"].as_f64().unwrap());
        }
        let bound: f64 = t.bound.strip_prefix(">= ").unwrap().parse().unwrap();
        assert!(
            bound <= worst && worst - bound < 0.001,
            "bound {bound} is not the worst window {worst} truncated"
        );
        let cases: [(&str, String); 9] = [
            (
                "a card benchmark names no host class",
                base.replace(
                    "nodes = 1",
                    "nodes = 1\nhost_classes = [\"generic-aarch64-nvme\"]",
                ),
            ),
            (
                "cards must list bf3 and/or bf4",
                base.replace("cards = [\"bf3\"]", "cards = []"),
            ),
            (
                "a card benchmark over a generic-host run",
                base.replace(DEV4_BF3_PLAN, DEV4_PLAN),
            ),
            (
                "a multi-card benchmark over a 1-card topology",
                base.replace("level = \"real-card\"", "level = \"multi-card\""),
            ),
            (
                "exceeds the cap 600",
                base.replace("max_duration_s = 1200", "max_duration_s = 600"),
            ),
            (
                "does not carry dev_limitation `unsigned-development`",
                base.replace(
                    "  \"colocated-processes\",\n]",
                    "  \"colocated-processes\",\n  \"unsigned-development\",\n]",
                ),
            ),
            (
                "qualifies differ",
                base.replace("qualifies = [\"WP-D4-19\"]", "qualifies = [\"WP-D4-20\"]"),
            ),
            (
                "is achieved without an existing run record",
                base.replace("state = \"proposed\"", "state = \"achieved\"")
                    .replace(
                        rec,
                        "evidence/runs/rdma-r4b-20261112/summaries/missing.json",
                    ),
            ),
            (
                "is not in metrics",
                base.replace(
                    "metric = \"get_64m_c1.prorated_gb_per_s\"",
                    "metric = \"get_64m_c1.gb_per_s\"",
                ),
            ),
        ];
        for (want, text) in cases {
            assert_ne!(text, base, "{want}: the edit did not apply");
            let f = errs(&text);
            assert!(f.has(want), "{want}: {f:?}");
        }
    }
}
