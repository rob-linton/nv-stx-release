//! `nv-stx-storage`: nv-stx-storage service binary (skeleton); first-party edges per SEAM-01 §3.6.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate. The first startup step is already fixed: the process-wide
//! rustls provider (SEAM-01 INV-WS-52). D36 D9-1a adds the CLI (SEAM-19 §3.2: `nv-stx-storage --config <path>`), the
//! `nv-stx.storage-config.v1` validation in [`config`], and the local start in [`serve`]: pool subtrees, the two local
//! listeners, `READY=1`, and the stop on `SIGTERM`. D9-1b adds the bed build's nvrpc/1 acceptor on `rpc.sock` in
//! [`acceptor`] (HELLO, HELLO_ACK, HELLO_FINISH, then PING and liveness; no method served before D9-1). D9-1 adds
//! [`exec`], the admission of one `Dispatch` (SEAM-08 §3.8 checks 1-5), compiled in every build and not yet wired:
//! the acceptor keeps answering every REQUEST `METHOD_UNSUPPORTED` until D9-4 wires the exec server.
#![forbid(unsafe_code)]

#[cfg(feature = "bed-file-identity")]
mod acceptor;
// S4.2 c: storage.broker.local (SEAM-12 0x0026), the CP-019 broker socket for the agent, beside the META host
#[cfg(feature = "bed-config-source")]
mod broker;
mod config;
mod engines;
// Q8: the C2 META host (CP-019's LbAdapter over the bed metadata source), in a bed-config-source build only
#[cfg(feature = "bed-config-source")]
mod meta_host;
// pilot shortcut 7b.3 (1): the node mode is a constant, read at start with no supervisor-channel wait
mod node_mode;
// D9 E2b: the pool-open pass and the GET engine's hosting; opened in a bed-config-source build (the one registration
// source), unit-tested in every build that links CP-014
#[cfg(all(feature = "provider-cp-014", any(test, feature = "bed-config-source")))]
mod pools;
// D36 D9-1 (plan §4): not wired. Since D9 E3 the bed build has a live authority source (`exec::bed_authority`), but the
// session passes it from E4, the production session peer arrives with D9-4, and an admitted Dispatch has no engine
// yet; unit-tested here
#[allow(dead_code, reason = "wired by D9-4")]
mod exec;
/// nv6 kprobe (scratch): wall-clock us when the session handed the last Dispatch to exec
pub(crate) static NV6_DISP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// nv6 kprobe (scratch): wall-clock us when the session's last `recv` returned a packet
pub(crate) static NV6_RX: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// nv6 kprobe (scratch): `NVSTX_KP_SPIN=1` busy-polls the session socket for up to 1 ms before blocking, while active
pub(crate) fn nv6_spin() -> bool {
    static ON: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var_os("NVSTX_KP_SPIN").is_some_and(|v| v == "1"));
    *ON
}
thread_local! {
    /// nv6 kprobe (scratch): when this session thread last received a packet
    pub(crate) static NV6_LAST_RX: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
}
mod serve;
// D36 D9-2a (plan §4): the lease pools and the PUT ingress, wired by D9-4 like `exec`; unit-tested here
#[allow(dead_code, reason = "wired by D9-4")]
mod windows;

use std::process::ExitCode;

use nv_stx_errors::NvStxError;

/// SEAM-19 L553 exit code `64`, usage: no `--config`, or an extra argument. Never restarted.
const EXIT_USAGE: u8 = 64;
/// SEAM-19 §3.5 exit code `70`, internal error: a startup invariant failed and a restart would not fix it.
const EXIT_INTERNAL: u8 = 70;
/// SEAM-19 L553 exit code `78`, configuration invalid. Never restarted, never ready (INV-DEP-30).
const EXIT_CONFIG: u8 = 78;

/// Installs aws-lc-rs as the process-default rustls provider before anything can build a TLS client. CP-019's TiKV
/// client (tonic 0.12) uses the process default, and this binary's rustls also carries the `ring` provider, so without
/// it the first meta-plane connection would panic, or run on a provider nv-stx does not use.
fn install_providers() -> Result<(), NvStxError> {
    // SEAM-01 INV-WS-52: the artifact installs aws-lc-rs as the process default before any third-party TLS client
    #[cfg(feature = "provider-cp-019")]
    nv_stx_cp_019_tikv_metadata::client::install_crypto_provider()?;
    Ok(())
}

fn main() -> ExitCode {
    #[cfg(feature = "bed-config-source")]
    install_bed_log();
    if install_providers().is_err() {
        return ExitCode::from(EXIT_INTERNAL);
    }
    ExitCode::from(run(std::env::args_os().skip(1)))
}

/// The bed's log, bed builds only (WP-D0-11 PR-3, replacing the stderr fmt subscriber of the XO ruling of 6 November
/// 2026): one `nvstx.log.v1` JSON line per event (SEAM-18 §3.4), env filter `RUST_LOG`, else `info`. Lines go to
/// stderr until the pool opens, then to the bounded file `<mount>/nv-stx-spool/storage/log.v1.jsonl`
/// ([`pools::spool::LogSink`]). A product build installs no subscriber and links none (tests/bed_log.rs), so its events
/// are still written nowhere until SEAM-18's `nv-stx-runtime` sink exists.
#[cfg(feature = "bed-config-source")]
fn install_bed_log() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // Installed once, first thing; a failed install leaves the events unwritten, as in a product build
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(pools::spool::LogLayer::new(&pools::spool::LOG))
        .try_init();
}

/// Storage's start, from its arguments (SEAM-19 §3.2 L386: `nv-stx-storage --config <path>`, nothing else).
///
/// A valid configuration goes on to [`serve::run`], which binds, reports `READY=1` and serves until `SIGTERM` (exit 0).
/// A refusal is a `tracing::error!` event naming the rule and the key path, plus one stderr line for the launcher
/// (SEAM-18 owns the subscriber; until it is installed the event is not written anywhere).
fn run(args: impl IntoIterator<Item = std::ffi::OsString>) -> u8 {
    let mut args = args.into_iter();
    let path = match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(path), None) if flag == "--config" => std::path::PathBuf::from(path),
        _ => {
            // SEAM-19 INV-DEP-30: a usage error exits 64, never restarted
            tracing::error!(
                rule = "usage",
                "nv-stx-storage takes exactly `--config <path>`"
            );
            return EXIT_USAGE;
        }
    };
    match config::load(&path) {
        Ok(cfg) => {
            tracing::info!(
                generation = cfg.generation,
                pools = ?cfg.pools,
                pd_endpoints = ?cfg.pd_endpoints,
                rpc = %cfg.rpc_socket().display(),
                payload = %cfg.payload_socket().display(),
                subtrees = ?cfg.pool_subtrees().collect::<Vec<_>>(),
                "configuration valid"
            );
            #[cfg(feature = "bed-file-identity")]
            tracing::info!(identity = ?cfg.identity, "bed file identity (paths only)");
            serve::run(&cfg)
        }
        Err(e) => {
            // SEAM-19 INV-DEP-30: exit 78 is never restarted and never looks ready
            tracing::error!(rule = e.rule(), error = %e, "configuration refused");
            config_refused(&e);
            EXIT_CONFIG
        }
    }
}

/// The one stderr line the T1 launcher prints on a refused start (a product build installs no tracing subscriber; a
/// `bed-config-source` build also writes the event above).
#[allow(
    clippy::print_stderr,
    reason = "the launcher's refusal line; no subscriber yet"
)]
fn config_refused(e: &config::StorageConfigError) {
    eprintln!("nv-stx-storage: configuration refused ({}): {e}", e.rule());
}

/// The argv contract: exactly `--config <path>`; everything else is a usage error before any file is read.
#[cfg(test)]
mod cli {
    use std::ffi::OsString;

    fn run(args: &[&str]) -> u8 {
        super::run(args.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn only_config_and_a_path_is_accepted() {
        // DENY: no argument, a flag without a value, another flag, and an extra argument are usage errors (64)
        assert_eq!(run(&[]), super::EXIT_USAGE);
        assert_eq!(run(&["--config"]), super::EXIT_USAGE);
        assert_eq!(run(&["--data-dir", "/srv/p"]), super::EXIT_USAGE);
        assert_eq!(run(&["--config", "/a", "--extra"]), super::EXIT_USAGE);
        // the placeholder argv the T1 launcher carried before D9-1a is refused, not half-accepted
        assert_eq!(
            run(&[
                "--run-dir",
                "/r",
                "--runtime-dir",
                "/r/run",
                "--data-dir",
                "/d"
            ]),
            super::EXIT_USAGE
        );
        // PRESERVE pair: `--config <path>` passes argv and reaches the configuration (here unreadable: 78, not 64)
        assert_eq!(
            run(&["--config", "/nonexistent/nvstx/storage.json"]),
            super::EXIT_CONFIG
        );
    }
}

/// CT-FFI-11 (SEAM-10 §10, unit half, generic host): with or without CP-015 built in, this process maps no shim or
/// vendor library, locks no memory and holds no device context. CP-015 is never activated here, so its being linked
/// must change nothing (SEAM-10 §2: the shim loads only when an admitted profile activates a native provider). The
/// test binary links this crate's graph with the same features. The startup step is not run here, because
/// `tests::startup_installs_aws_lc_as_the_process_default` needs a process in which nothing was installed yet. The
/// real binary's startup, run to exit, is `tests/ct_ffi_11_artifact.rs`.
#[cfg(all(test, target_os = "linux"))]
mod ct_ffi_11 {
    use nv_stx_testkit::native_absence::observe_self;

    #[test]
    fn ct_ffi_11_idle_storage_loads_no_native_code() {
        let o = observe_self().unwrap();
        assert!(
            o.harness_healthy(),
            "harness: NO DATA, /proc/self unreadable: {o:?}"
        );
        assert!(o.is_clean(), "idle storage holds native state: {o:?}");
    }
}

/// Q8, C1's manifest half for storage (CP-019's `bed_source_feature_is_bed_only` is the model): `bed-config-source` is
/// in neither `default` nor `generic`, and no other feature of this crate names it, so only a build that names it hosts
/// the META adapter. Runs in every build.
#[cfg(test)]
mod bed_config_source_feature_is_bed_only {
    const MANIFEST: &str = include_str!("../Cargo.toml");

    /// `(name, value)` of every entry of `[features]`, values joined across continuation lines.
    fn features() -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut inside = false;
        for line in MANIFEST.lines() {
            let t = line.trim();
            if t.starts_with('[') && !t.starts_with("[\"") {
                inside = t == "[features]";
                continue;
            }
            if !inside || t.is_empty() || t.starts_with('#') {
                continue;
            }
            match t.split_once('=') {
                Some((k, v)) if !k.trim().starts_with('"') => {
                    out.push((k.trim().to_string(), v.trim().to_string()));
                }
                _ => {
                    if let Some(last) = out.last_mut() {
                        last.1.push_str(t);
                    }
                }
            }
        }
        out
    }

    #[test]
    fn only_its_own_entry_names_the_bed_feature() {
        let f = features();
        let own = f
            .iter()
            .find(|(k, _)| k == "bed-config-source")
            .unwrap_or_else(|| panic!("harness: the feature is not declared: {f:?}"));
        // it carries the bed identity, CP-019 and CP-019's own bed source (the plan's exact set)
        for part in [
            "\"bed-file-identity\"",
            "\"provider-cp-014\"",
            "\"provider-cp-019\"",
            "\"nv-stx-cp-019-tikv-metadata?/bed-config-source\"",
        ] {
            assert!(
                own.1.contains(part),
                "bed-config-source lacks {part}: {}",
                own.1
            );
        }
        // DENY: no other entry (default and generic included) names it, except `dev-gate` (WP-D1-07 slice 2), itself a
        // bed feature built on it; and no other entry names `dev-gate` either, so neither reaches a release set
        for (k, v) in &f {
            if k != "bed-config-source" && k != "dev-gate" {
                assert!(!v.contains("bed-config-source"), "{k} = {v}");
                assert!(!v.contains("\"dev-gate\""), "{k} = {v}");
            }
        }
        let dev_gate = f
            .iter()
            .find(|(k, _)| k == "dev-gate")
            .unwrap_or_else(|| panic!("harness: no dev-gate entry: {f:?}"));
        assert!(
            dev_gate.1.contains("\"bed-config-source\""),
            "dev-gate is bed only: {}",
            dev_gate.1
        );
        // PRESERVE pair: the parser does see the entries that exist, with their members
        let generic = f
            .iter()
            .find(|(k, _)| k == "generic")
            .unwrap_or_else(|| panic!("harness: no generic entry: {f:?}"));
        assert!(generic.1.contains("\"provider-cp-019\""), "{}", generic.1);
        assert!(
            f.iter()
                .any(|(k, v)| k == "default" && v.contains("provider-cp-015"))
        );
    }
}

#[cfg(all(test, feature = "provider-cp-019"))]
mod tests {
    use super::*;

    /// The startup step installs aws-lc-rs as the process default, and is repeatable. Nothing is installed before it,
    /// and CP-019's read-only query (no install of its own) confirms the provider afterwards, without this crate
    /// naming rustls (SEAM-01 §3.14 confines rustls).
    #[test]
    fn startup_installs_aws_lc_as_the_process_default() {
        use nv_stx_cp_019_tikv_metadata::client::aws_lc_is_process_default;
        assert!(
            !aws_lc_is_process_default(),
            "harness: fresh process, nothing installed"
        );
        assert!(install_providers().is_ok());
        assert!(aws_lc_is_process_default());
        assert!(install_providers().is_ok());
        assert!(aws_lc_is_process_default());
    }
}
