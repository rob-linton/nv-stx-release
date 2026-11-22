//! Single-member TiKV/PD configuration rendering with every capacity set explicitly
//! (`tests/benchmarks/m0/tikv-pd-METHOD.md` §3.3; SEAM-03 §8 starting preset; SEAM-19 presets own the values).

use std::fmt::Write as _;

// the sibling module, by `super` (not `crate`): nv-stx-storage's derived-output e2e test includes these modules below
// its crate root (S3.5 pre-key item 6)
use super::pki::TlsFiles;

/// Starting values [PROPOSED] from the method §3.3; tuned by the WP-M0-11 task 2 measurements.
#[derive(Clone, Debug)]
pub(crate) struct FitConfig {
    /// Directory that holds `nv-stx-meta/{pd,tikv}` (on fsp01: `/mnt/kingston1tb`, SEAM-19 §3.26).
    pub(crate) data_root: String,
    pub(crate) pd_client_port: u16,
    pub(crate) pd_peer_port: u16,
    pub(crate) tikv_port: u16,
    pub(crate) tikv_status_port: u16,
    pub(crate) memory_usage_limit: String,
    pub(crate) block_cache: String,
    pub(crate) reserve_space: String,
    pub(crate) reserve_raft_space: String,
    pub(crate) raft_engine_memory_limit: String,
    pub(crate) end_point_memory_quota: String,
    pub(crate) grpc_concurrency: u32,
    pub(crate) readpool_max_threads: u32,
    pub(crate) scheduler_pool: u32,
    pub(crate) max_open_files: u32,
    pub(crate) max_total_wal: String,
    pub(crate) pd_quota_backend: String,
    /// TLS on every PD and TiKV listener (WP-M0-11 task 2a); `None` renders the plain-text fit configuration
    /// byte for byte as before.
    pub(crate) tls: Option<TlsFiles>,
    /// OD-ID-16 qualification: `security.cert-allowed-cn` on PD and TiKV (rendered only with TLS and when non-empty).
    pub(crate) cert_allowed_cn: Vec<String>,
    /// OD-ID-16 qualification: `false` renders TiKV `status-addr = ""` (whether that disables the status server on
    /// the pinned build is what the run shows).
    pub(crate) tikv_status: bool,
    /// TiKV `gc.enable-compaction-filter` (TiKV's default `true`: MVCC versions below the GC safe point are dropped
    /// only when RocksDB compacts them). `false` renders the eager GC worker, which deletes them soon after PD's
    /// safe point moves: the same end state, reached deterministically, for CT-MD-66's real-TiKV half (S24). Not
    /// rendered while `true`, so a fit run's configuration is byte for byte as before.
    pub(crate) gc_compaction_filter: bool,
    /// PD `tso-save-interval` (PD's default `3s`: PD persists a TSO upper bound that far ahead of its clock).
    /// `Some` only for the `clockstep` run (WP-M0-11 task 4a), which restarts PD inside a long save window so that the
    /// wall clock is behind PD's saved TSO. Not rendered while `None`, so every other run is byte for byte as before.
    pub(crate) pd_tso_save_interval: Option<String>,
}

/// `cert-allowed-cn = ["a", "b"]` (TOML strings; the CNs are run-generated and contain no quote or backslash).
fn cn_list(cns: &[String]) -> String {
    let items: Vec<String> = cns.iter().map(|c| format!("\"{c}\"")).collect();
    format!("cert-allowed-cn = [{}]", items.join(", "))
}

/// S6.28 step 1 [PROPOSED]: the least `server.grpc-concurrency` a store on `cores` CPUs should run: one gRPC thread
/// per 8 cores, within 5..=16 (TiKV's stock 5 at the low end). It is the one rule the T1 bed renders too
/// (`local_meta.grpc_concurrency`, nv-stx8), so a bed config never trips this warning. Measured (nv-stx8, arm64 64 vCPU,
/// PUT c32 after region splits, main c075f06da): 2 gRPC threads ran at 1.87 of 2 cores and queued every view read
/// (cp019.view 7.18 ms); 8 (this rule at 64) cut it to 1.91 ms and gave +18.5 % obj/s. The 8-core card gets 5, which
/// awaits its own card cell.
#[must_use]
pub(crate) fn grpc_floor(cores: usize) -> u32 {
    u32::try_from(cores / 8).unwrap_or(u32::MAX).clamp(5, 16)
}

/// S6.28 [PROPOSED]: the least `storage.scheduler-worker-pool-size` a store on `cores` CPUs should run: one scheduler
/// thread per 16 cores, within 4..=16. It is the one rule the T1 bed renders too (`local_meta.scheduler_pool`), so a bed
/// config never trips this warning. Measured (nv-stx5, arm64 64 vCPU, gRPC 8, load split off, #2012's A/B arm S): 2
/// threads ran at 1.67 of 2 cores under 64 KiB PUT c32; 4 (this rule at 64) gave +3.6 % obj/s with the pool at 1.97
/// cores. The 8-core card gets the floor 4, which awaits its own card cell.
#[must_use]
pub(crate) fn sched_floor(cores: usize) -> u32 {
    u32::try_from(cores / 16).unwrap_or(u32::MAX).clamp(4, 16)
}

/// The CPUs this process may run on (`nr_cpus=8` on the card); 2 when the host does not say.
pub(crate) fn host_cores() -> usize {
    std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get)
}

/// The value of `key` in `[table]` of `toml_text`, unparsed (`""` is the root table); `None` when not set.
fn value_of<'a>(toml_text: &'a str, table: &str, key: &str) -> Option<&'a str> {
    let mut current = "";
    for line in toml_text.lines().map(str::trim) {
        if let Some(t) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            current = t.trim();
        } else if let Some((k, v)) = line.split_once('=')
            && current == table
            && k.trim() == key
        {
            return Some(v.trim().trim_matches('"'));
        }
    }
    None
}

/// S6.28 step 1: what a TiKV configuration for a store on `cores` CPUs, in a deployment of `stores` TiKV stores, leaves
/// slow (warnings, never a refusal: the operator qualifies the values, SEAM-03 §8):
/// - `server.grpc-concurrency` unset (TiKV's own default) or below [`grpc_floor`];
/// - `storage.scheduler-worker-pool-size` unset (TiKV's own default) or below [`sched_floor`];
/// - with one store, load-based region splitting left on: it moves load between stores, so with one it only splits a
///   PUT's write set across regions (nv-stx8: 9 load splits in a minute of PUT c32, 1PC 99 % → 0 %). Off means
///   `[split]` `qps-threshold` ≥ 1e8, `byte-threshold` ≥ 1e11 and `region-cpu-overload-threshold-ratio` ≥ 1.0.
///   Unmeasured on its own yet, so not rendered: a warning only.
#[must_use]
pub(crate) fn tuning_warnings(tikv_text: &str, cores: usize, stores: usize) -> Vec<String> {
    let mut out = Vec::new();
    let floor = grpc_floor(cores);
    match value_of(tikv_text, "server", "grpc-concurrency").map(str::parse::<u32>) {
        Some(Ok(n)) if n >= floor => {}
        Some(Ok(n)) => out.push(format!(
            "server.grpc-concurrency = {n} is below {floor} for {cores} cores: view reads queue on the gRPC threads"
        )),
        _ => out.push(format!(
            "server.grpc-concurrency is not set as a number; set at least {floor} for {cores} cores"
        )),
    }
    let sched = sched_floor(cores);
    match value_of(tikv_text, "storage", "scheduler-worker-pool-size").map(str::parse::<u32>) {
        Some(Ok(n)) if n >= sched => {}
        Some(Ok(n)) => out.push(format!(
            "storage.scheduler-worker-pool-size = {n} is below {sched} for {cores} cores: PUT prewrites and commits \
             queue on the scheduler threads"
        )),
        _ => out.push(format!(
            "storage.scheduler-worker-pool-size is not set as a number; set at least {sched} for {cores} cores"
        )),
    }
    let at_least = |key: &str, min: f64| {
        value_of(tikv_text, "split", key)
            .and_then(|v| v.parse::<f64>().ok())
            .is_some_and(|v| v >= min)
    };
    let load_split_off = at_least("qps-threshold", 1e8)
        && at_least("byte-threshold", 1e11)
        && at_least("region-cpu-overload-threshold-ratio", 1.0);
    if stores == 1 && !load_split_off {
        out.push(
            "load-based region split is on with one store: it only spreads a PUT's write set over more regions"
                .to_string(),
        );
    }
    out
}

impl FitConfig {
    pub(crate) fn starting(data_root: &str) -> Self {
        Self::starting_on(data_root, host_cores())
    }

    /// [`FitConfig::starting`] for a host of `cores` CPUs (the gRPC threads follow [`grpc_floor`], the scheduler
    /// threads [`sched_floor`]).
    pub(crate) fn starting_on(data_root: &str, cores: usize) -> Self {
        Self {
            data_root: data_root.trim_end_matches('/').to_string(),
            pd_client_port: 2379,
            pd_peer_port: 2380,
            tikv_port: 20160,
            tikv_status_port: 20180,
            memory_usage_limit: "6GiB".into(),
            block_cache: "2GiB".into(),
            reserve_space: "5GiB".into(),
            reserve_raft_space: "1GiB".into(),
            raft_engine_memory_limit: "512MiB".into(),
            end_point_memory_quota: "256MiB".into(),
            grpc_concurrency: grpc_floor(cores),
            readpool_max_threads: 4,
            scheduler_pool: sched_floor(cores),
            max_open_files: 4096,
            max_total_wal: "1GiB".into(),
            pd_quota_backend: "8GiB".into(),
            tls: None,
            cert_allowed_cn: Vec::new(),
            tikv_status: true,
            gc_compaction_filter: true,
            pd_tso_save_interval: None,
        }
    }

    fn scheme(&self) -> &'static str {
        if self.tls.is_some() { "https" } else { "http" }
    }

    pub(crate) fn pd_dir(&self) -> String {
        format!("{}/nv-stx-meta/pd", self.data_root)
    }

    pub(crate) fn tikv_dir(&self) -> String {
        format!("{}/nv-stx-meta/tikv", self.data_root)
    }

    /// The open-file limit the pinned TiKV v8.5.8 requires at start-up for this configuration (method §3.1 item 8):
    /// `3 * max_open_files + 1000`, with `rocksdb` and `raftdb` both at `max_open_files`. Measured, not derived: the
    /// pinned binary's own check (`common.rs:454`, "expect greater or equal to N") reports 13288 at 4096 and 7144 at
    /// 2048 (lane nv-stx5, 2 November 2026, `evidence/runs/wp-m0-11-tikv-open-files-20261102/`), and lane nv-stx2's
    /// EC2 0b log shows the same 13288. The earlier `2 * max_open_files + 1024` (9216) made every bed run NO DATA.
    pub(crate) fn open_files_needed(&self) -> u64 {
        u64::from(self.max_open_files) * 3 + 1000
    }

    /// PD configuration. Every listener on 127.0.0.1 (SEAM-12 port table check is the caller's).
    pub(crate) fn render_pd(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "name = \"pd-m0\"");
        let _ = writeln!(s, "data-dir = \"{}\"", self.pd_dir());
        let sc = self.scheme();
        let _ = writeln!(
            s,
            "client-urls = \"{sc}://127.0.0.1:{}\"",
            self.pd_client_port
        );
        let _ = writeln!(s, "peer-urls = \"{sc}://127.0.0.1:{}\"", self.pd_peer_port);
        let _ = writeln!(
            s,
            "initial-cluster = \"pd-m0={sc}://127.0.0.1:{}\"",
            self.pd_peer_port
        );
        let _ = writeln!(s, "quota-backend-bytes = \"{}\"", self.pd_quota_backend);
        if let Some(i) = &self.pd_tso_save_interval {
            let _ = writeln!(s, "tso-save-interval = \"{i}\"");
        }
        let _ = writeln!(s, "\n[replication]\nmax-replicas = 1");
        if let Some(t) = &self.tls {
            // key names: hypothesis until `--config-check` and the run qualify them (SEAM-13 OD-ID-16, "qualify in M0")
            let _ = writeln!(s, "\n[security]");
            let _ = writeln!(s, "cacert-path = \"{}\"", t.ca);
            let _ = writeln!(s, "cert-path = \"{}\"", t.cert);
            let _ = writeln!(s, "key-path = \"{}\"", t.key);
            if !self.cert_allowed_cn.is_empty() {
                let _ = writeln!(s, "{}", cn_list(&self.cert_allowed_cn));
            }
        }
        s
    }

    /// TiKV configuration with the host-derived defaults pinned (method §3.3).
    pub(crate) fn render_tikv(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "memory-usage-limit = \"{}\"", self.memory_usage_limit);
        let _ = writeln!(s, "\n[server]");
        let _ = writeln!(s, "addr = \"127.0.0.1:{}\"", self.tikv_port);
        if self.tikv_status {
            let _ = writeln!(s, "status-addr = \"127.0.0.1:{}\"", self.tikv_status_port);
        } else {
            let _ = writeln!(s, "status-addr = \"\"");
        }
        let _ = writeln!(s, "grpc-concurrency = {}", self.grpc_concurrency);
        let _ = writeln!(
            s,
            "end-point-memory-quota = \"{}\"",
            self.end_point_memory_quota
        );
        let _ = writeln!(
            s,
            "\n[pd]\nendpoints = [\"127.0.0.1:{}\"]",
            self.pd_client_port
        );
        let _ = writeln!(s, "\n[storage]");
        let _ = writeln!(s, "data-dir = \"{}\"", self.tikv_dir());
        let _ = writeln!(s, "reserve-space = \"{}\"", self.reserve_space);
        let _ = writeln!(s, "reserve-raft-space = \"{}\"", self.reserve_raft_space);
        let _ = writeln!(s, "scheduler-worker-pool-size = {}", self.scheduler_pool);
        let _ = writeln!(
            s,
            "\n[storage.block-cache]\ncapacity = \"{}\"",
            self.block_cache
        );
        let _ = writeln!(
            s,
            "\n[readpool.unified]\nmax-thread-count = {}",
            self.readpool_max_threads
        );
        let _ = writeln!(s, "\n[rocksdb]\nmax-open-files = {}", self.max_open_files);
        let _ = writeln!(s, "max-total-wal-size = \"{}\"", self.max_total_wal);
        let _ = writeln!(s, "\n[raftdb]\nmax-open-files = {}", self.max_open_files);
        let _ = writeln!(s, "\n[raft-engine]\nenable = true");
        let _ = writeln!(s, "memory-limit = \"{}\"", self.raft_engine_memory_limit);
        let _ = writeln!(s, "\n[log-backup]\nenable = false");
        if !self.gc_compaction_filter {
            let _ = writeln!(s, "\n[gc]\nenable-compaction-filter = false");
        }
        if let Some(t) = &self.tls {
            let _ = writeln!(s, "\n[security]");
            let _ = writeln!(s, "ca-path = \"{}\"", t.ca);
            let _ = writeln!(s, "cert-path = \"{}\"", t.cert);
            let _ = writeln!(s, "key-path = \"{}\"", t.key);
            if !self.cert_allowed_cn.is_empty() {
                let _ = writeln!(s, "{}", cn_list(&self.cert_allowed_cn));
            }
        }
        s
    }
}

/// The keys a TLS configuration must set besides [`PD_REQUIRED`] / [`TIKV_REQUIRED`].
pub(crate) const PD_TLS_REQUIRED: &[(&str, &str)] = &[
    ("security", "cacert-path"),
    ("security", "cert-path"),
    ("security", "key-path"),
];
pub(crate) const TIKV_TLS_REQUIRED: &[(&str, &str)] = &[
    ("security", "ca-path"),
    ("security", "cert-path"),
    ("security", "key-path"),
];

/// Every key the card configuration must set explicitly, as `(table, key)`; `""` is the root table.
pub(crate) const TIKV_REQUIRED: &[(&str, &str)] = &[
    ("", "memory-usage-limit"),
    ("server", "addr"),
    ("server", "status-addr"),
    ("server", "grpc-concurrency"),
    ("server", "end-point-memory-quota"),
    ("pd", "endpoints"),
    ("storage", "data-dir"),
    ("storage", "reserve-space"),
    ("storage", "reserve-raft-space"),
    ("storage", "scheduler-worker-pool-size"),
    ("storage.block-cache", "capacity"),
    ("readpool.unified", "max-thread-count"),
    ("rocksdb", "max-open-files"),
    ("rocksdb", "max-total-wal-size"),
    ("raftdb", "max-open-files"),
    ("raft-engine", "memory-limit"),
    ("log-backup", "enable"),
];

pub(crate) const PD_REQUIRED: &[(&str, &str)] = &[
    ("", "data-dir"),
    ("", "client-urls"),
    ("", "peer-urls"),
    ("", "quota-backend-bytes"),
    ("replication", "max-replicas"),
];

/// Returns the `(table, key)` pairs from `required` that `toml_text` does not set (fail closed: any missing key).
pub(crate) fn missing_keys(toml_text: &str, required: &[(&str, &str)]) -> Vec<String> {
    let mut table = String::new();
    let mut present: Vec<(String, String)> = Vec::new();
    for line in toml_text.lines().map(str::trim) {
        if let Some(t) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            table = t.trim().to_string();
        } else if let Some((k, _)) = line.split_once('=') {
            present.push((table.clone(), k.trim().to_string()));
        }
    }
    required
        .iter()
        .filter(|(t, k)| !present.iter().any(|(pt, pk)| pt == t && pk == k))
        .map(|(t, k)| {
            if t.is_empty() {
                (*k).to_string()
            } else {
                format!("{t}.{k}")
            }
        })
        .collect()
}

/// Judges `--config-check` output. TiKV rejects unknown keys itself (non-zero exit); PD exits 0 and only logs
/// `Config contains undefined item`, so any such line is a failure (method §2.1 step 4).
pub(crate) fn config_check_ok(exit_ok: bool, output: &str) -> Result<(), String> {
    if !exit_ok {
        return Err(format!(
            "config check exited non-zero: {}",
            first_line(output)
        ));
    }
    if let Some(l) = output
        .lines()
        .find(|l| l.contains("undefined item") || l.contains("unknown configuration"))
    {
        return Err(format!("config check reported an unknown key: {l}"));
    }
    if !output.contains("config check successful") {
        return Err("config check did not report success".into());
    }
    Ok(())
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendered_configs_set_every_required_key() {
        let c = FitConfig::starting("/mnt/kingston1tb/");
        assert!(missing_keys(&c.render_tikv(), TIKV_REQUIRED).is_empty());
        assert!(missing_keys(&c.render_pd(), PD_REQUIRED).is_empty());
        assert_eq!(c.tikv_dir(), "/mnt/kingston1tb/nv-stx-meta/tikv");
        assert!(c.render_pd().contains("127.0.0.1:2379"));
    }

    /// The TLS rendering adds `https` and the `[security]` paths and changes nothing else; with `tls = None` the
    /// fit configuration is unchanged (PRESERVE: no `https`, no `[security]`).
    #[test]
    fn tls_rendering_adds_security_only_when_asked() {
        let plain = FitConfig::starting("/r");
        assert!(!plain.render_pd().contains("https") && !plain.render_pd().contains("[security]"));
        assert!(!plain.render_tikv().contains("[security]"));
        assert!(!missing_keys(&plain.render_pd(), PD_TLS_REQUIRED).is_empty());
        let mut t = plain.clone();
        t.tls = Some(TlsFiles {
            ca: "/r/tls/ca.pem".into(),
            cert: "/r/tls/server.pem".into(),
            key: "/r/tls/server-key.pem".into(),
        });
        let (pd, tikv) = (t.render_pd(), t.render_tikv());
        assert!(missing_keys(&pd, PD_REQUIRED).is_empty());
        assert!(missing_keys(&pd, PD_TLS_REQUIRED).is_empty());
        assert!(missing_keys(&tikv, TIKV_REQUIRED).is_empty());
        assert!(missing_keys(&tikv, TIKV_TLS_REQUIRED).is_empty());
        assert!(pd.contains("client-urls = \"https://127.0.0.1:2379\""));
        assert!(pd.contains("initial-cluster = \"pd-m0=https://127.0.0.1:2380\""));
        assert!(!pd.contains("http://"));
        assert!(tikv.contains("key-path = \"/r/tls/server-key.pem\""));
        // nothing else moved: removing the TLS additions gives back the plain text
        let strip = |s: &str| {
            s.split("\n[security]")
                .next()
                .unwrap_or("")
                .replace("https://", "http://")
        };
        assert_eq!(strip(&pd).trim_end(), plain.render_pd().trim_end());
        assert_eq!(strip(&tikv).trim_end(), plain.render_tikv().trim_end());
    }

    /// OD-ID-16 qualification options: `cert-allowed-cn` is rendered on both only with TLS and a non-empty list, and
    /// the status switch changes only TiKV's `status-addr`. The defaults render exactly as before (PRESERVE).
    #[test]
    fn qualification_options_render_only_when_set() {
        let files = TlsFiles {
            ca: "/r/ca.pem".into(),
            cert: "/r/s.pem".into(),
            key: "/r/k.pem".into(),
        };
        let mut t = FitConfig::starting("/r");
        t.tls = Some(files);
        let (pd0, tikv0) = (t.render_pd(), t.render_tikv());
        assert!(!pd0.contains("cert-allowed-cn") && !tikv0.contains("cert-allowed-cn"));
        assert!(tikv0.contains("status-addr = \"127.0.0.1:20180\""));
        let mut q = t.clone();
        q.cert_allowed_cn = vec!["tikv-pd.r".into(), "storage/q/cp-019.r".into()];
        let line = "cert-allowed-cn = [\"tikv-pd.r\", \"storage/q/cp-019.r\"]";
        assert!(q.render_pd().contains(line) && q.render_tikv().contains(line));
        assert!(missing_keys(&q.render_pd(), &[("security", "cert-allowed-cn")]).is_empty());
        assert!(missing_keys(&q.render_tikv(), &[("security", "cert-allowed-cn")]).is_empty());
        // without TLS the list is never rendered
        let mut plain = FitConfig::starting("/r");
        plain.cert_allowed_cn = q.cert_allowed_cn.clone();
        assert_eq!(plain.render_pd(), FitConfig::starting("/r").render_pd());
        // status off changes exactly the one line
        let mut off = t.clone();
        off.tikv_status = false;
        assert_eq!(
            off.render_tikv(),
            tikv0.replace("status-addr = \"127.0.0.1:20180\"", "status-addr = \"\"")
        );
        assert_eq!(off.render_pd(), pd0);
    }

    /// The open-file requirement equals what the pinned TiKV demands at both measured points (its own start-up check
    /// is the oracle), and the old value 9216 that failed on the EC2 beds is short of it.
    #[test]
    fn open_files_needed_matches_the_pinned_tikv_check() {
        let c = FitConfig::starting("/r");
        assert_eq!(c.max_open_files, 4096, "harness: the starting config");
        assert_eq!(c.open_files_needed(), 13_288);
        let mut half = c.clone();
        half.max_open_files = 2048;
        assert_eq!(half.open_files_needed(), 7_144);
        // the EC2 0b NO DATA value: below what TiKV requires
        assert!(9_216 < c.open_files_needed());
    }

    #[test]
    fn completeness_check_can_fail() {
        let c = FitConfig::starting("/x");
        let without = c
            .render_tikv()
            .lines()
            .filter(|l| !l.starts_with("memory-limit"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            missing_keys(&without, TIKV_REQUIRED),
            vec!["raft-engine.memory-limit".to_string()]
        );
        // the same key name under another table does not count
        assert_eq!(
            missing_keys("[server]\ndata-dir = 1\n", &[("storage", "data-dir")]),
            vec!["storage.data-dir"]
        );
    }

    /// S6.28 step 1: the gRPC floor is the T1 bed's rule (one thread per 8 cores, within 5..=16). The pairs are the
    /// bed's values (nv-stx8 a932b5bc7: 5 on the 8-core card, 8 on the 64 vCPU host measured, 9 and 12 on T1-100's 72
    /// and 96 vCPU hosts); the sweep 4..=192 shows the bed's rendered line never trips this check's gRPC warning.
    #[test]
    fn the_rendered_grpc_threads_follow_the_cores() {
        for (cores, floor) in [
            (1, 5),
            (4, 5),
            (8, 5),
            (16, 5),
            (64, 8),
            (72, 9),
            (96, 12),
            (192, 16),
            (512, 16),
        ] {
            assert_eq!(grpc_floor(cores), floor, "{cores} cores");
            let c = FitConfig::starting_on("/r", cores);
            assert!(
                c.render_tikv()
                    .contains(&format!("grpc-concurrency = {floor}\n")),
                "{cores} cores"
            );
            assert!(
                tuning_warnings(&c.render_tikv(), cores, 1)
                    .iter()
                    .all(|w| !w.contains("grpc"))
            );
        }
        for cpus in 4..=192_usize {
            // local_meta.grpc_concurrency: max(5, min(16, cpus // 8))
            let bed = (cpus / 8).clamp(5, 16);
            let line = format!("[server]\ngrpc-concurrency = {bed}\n");
            assert!(
                tuning_warnings(&line, cpus, 1)
                    .iter()
                    .all(|w| !w.contains("grpc")),
                "the bed's {bed} on {cpus} CPUs warns"
            );
        }
    }

    /// S6.28 step 1: the warnings. gRPC threads below the floor, or not set, are named; load-based split left on is named
    /// with one store only, and not once all three thresholds turn it off (nv-stx8's unsplit arm E values).
    #[test]
    fn tuning_warnings_name_slow_grpc_and_load_split_on_one_store() {
        let two = "[server]\ngrpc-concurrency = 2\n";
        let w = tuning_warnings(two, 64, 1);
        assert!(
            w.iter()
                .any(|w| w.contains("grpc-concurrency = 2 is below 8")),
            "{w:?}"
        );
        assert!(
            w.iter().any(|w| w.contains("load-based region split")),
            "{w:?}"
        );
        // gRPC threads and scheduler threads both unset: both named
        let unset = tuning_warnings("[server]\naddr = \"x\"\n", 8, 3);
        assert_eq!(unset.len(), 2, "{unset:?}");
        assert!(unset.iter().all(|w| w.contains("not set")), "{unset:?}");
        let off = "[server]\ngrpc-concurrency = 8\n\n[storage]\nscheduler-worker-pool-size = 4\n\n[split]\n\
                   qps-threshold = 100000000\nbyte-threshold = 107374182400\n\
                   region-cpu-overload-threshold-ratio = 1.0\n";
        assert!(tuning_warnings(off, 16, 1).is_empty());
        // a threshold left at TiKV's value keeps load split on
        let partly = off.replace("qps-threshold = 100000000", "qps-threshold = 3000");
        assert_eq!(tuning_warnings(&partly, 16, 1).len(), 1);
        // more than one store: load split spreads load between stores, so it is not named
        assert!(tuning_warnings(&partly, 16, 3).is_empty());
        // the same key in another table does not count (gRPC and scheduler both unset)
        assert_eq!(
            tuning_warnings("[readpool]\ngrpc-concurrency = 8\n", 16, 3).len(),
            2
        );
    }

    /// The scheduler floor is the T1 bed's rule (one thread per 16 cores, within 4..=16): 4 on the 8-core card and on the
    /// 64 vCPU host measured (#2012's arm S, +3.6 % over 2). The sweep 4..=192 shows the bed's rendered line never trips
    /// this check's scheduler warning; the old literal 2 does on every host.
    #[test]
    fn the_rendered_scheduler_threads_follow_the_cores() {
        for (cores, floor) in [
            (1, 4),
            (8, 4),
            (64, 4),
            (80, 5),
            (128, 8),
            (256, 16),
            (512, 16),
        ] {
            assert_eq!(sched_floor(cores), floor, "{cores} cores");
            let c = FitConfig::starting_on("/r", cores);
            assert!(
                c.render_tikv()
                    .contains(&format!("scheduler-worker-pool-size = {floor}\n")),
                "{cores} cores"
            );
            assert!(
                tuning_warnings(&c.render_tikv(), cores, 1)
                    .iter()
                    .all(|w| !w.contains("scheduler")),
                "{cores} cores"
            );
        }
        for cpus in 4..=192_usize {
            // local_meta.scheduler_pool: max(4, min(16, cpus // 16))
            let bed = (cpus / 16).clamp(4, 16);
            let line = format!("[storage]\nscheduler-worker-pool-size = {bed}\n");
            assert!(
                tuning_warnings(&line, cpus, 1)
                    .iter()
                    .all(|w| !w.contains("scheduler")),
                "the bed's {bed} on {cpus} CPUs warns"
            );
            let old = tuning_warnings("[storage]\nscheduler-worker-pool-size = 2\n", cpus, 1);
            assert!(
                old.iter()
                    .any(|w| w.contains("scheduler-worker-pool-size = 2 is below")),
                "{cpus} CPUs: {old:?}"
            );
        }
    }

    #[test]
    fn config_check_judgement() {
        assert!(config_check_ok(true, "config check successful\n").is_ok());
        assert!(
            config_check_ok(
                true,
                "Config contains undefined item: x\nconfig check successful"
            )
            .is_err()
        );
        assert!(config_check_ok(false, "unknown configuration options: storage.x").is_err());
        assert!(config_check_ok(true, "").is_err());
    }
}
