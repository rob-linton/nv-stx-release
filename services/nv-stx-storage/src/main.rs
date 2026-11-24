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

// P3a of the product data path: built in every build. A product build checks the product identity (`[identity.store]`)
// at start (P9, `product_start`) but starts no acceptor yet (P3b): it keeps D9-1a's accept-and-close
#[cfg_attr(
    not(feature = "bed-file-identity"),
    allow(dead_code, reason = "a product start runs no acceptor until P3b")
)]
mod acceptor;
// S1.23 P9: the product start's time, identity, rings and bootstrap statement (SEAM-06 OD-LK-25 widened)
mod product_start;
// S1.23 P3b-2 S2: the exec path's informational stamps (the bed's system clock, or the synced kernel clock)
#[cfg_attr(
    not(feature = "bed-config-source"),
    allow(
        dead_code,
        reason = "the exec server compiles in a product build from P3b-2 S4"
    )
)]
mod stamp;
// S4.2 c: storage.broker.local (SEAM-12 0x0026), the CP-019 broker socket for the agent, beside the META host of
// every build that links CP-019 (default and generic: the product META host; the bed's META host)
#[cfg(feature = "provider-cp-019")]
mod broker;
// S1.23 P6 slice 2: the signed metadata catalog and its floor file; the product start loads it once (P7b, step 5 of
// `product_start`) for the pools' rows and P5b's product META host
#[cfg(feature = "provider-cp-019")]
mod catalog_source;
mod config;
mod engines;
// The XO's S1.23 e2e finding (11 November 2026, the lb's ruling of 10 November 2026): the nvstx.log.v1 subscriber
// `main` installs first, every build
mod log;
// S1.23 P5b/P3b: the product C2 META host over the signed catalog and the meta-plane client, built by a product start
// (step 2) and served by the product acceptor
#[cfg(feature = "provider-cp-019")]
mod product_meta;
// S1.23 P3b-2 S3: the start's delivered rings as the product META host's credential-seal and token-root ports
#[cfg(feature = "provider-cp-019")]
mod product_rings;
// KMS slice 2e (ii-a1): the supervisor channel's ProductDispatch(Metadata) to the linked CP-019 (SEAM-17 §3.2.1),
// started beside the product exec server
#[cfg(all(feature = "provider-cp-019", feature = "data-path"))]
mod scc_metadata;
// S4.13 slice 1 (WP-D3-13 T1): the accelerator capability report decided once at start and answered on that channel
#[cfg(all(feature = "provider-cp-019", feature = "data-path"))]
mod capability;
// S1.18 verifier step 4: the Authorization role's `internal.auz.session_resolve` on that channel
#[cfg(all(feature = "provider-cp-019", feature = "data-path"))]
mod scc_session;
// S1.18 issuer: the Authorization role's `internal.auz.account_lookup`, `internal.auz.session_issue` and
// `internal.auz.realm_confirm` on that channel
#[cfg(all(feature = "provider-cp-019", feature = "data-path"))]
mod scc_issue;
// S1.6 task 5: the storage discovery query on that channel (node /storage-discoveries), one read-only discovery pass
#[cfg(all(feature = "provider-cp-019", feature = "data-path"))]
mod scc_discovery;
// P9 9b-2: the first-tenant driver, the kernel bootstrap funnel's one listed caller
#[cfg(feature = "first-tenant")]
mod first_tenant;
// Q8: the C2 META host (CP-019's LbAdapter over the bed metadata source), in a bed-config-source build only
#[cfg(feature = "bed-config-source")]
mod meta_host;
// S4.20 slice 1: storage's half of C2 AppendMeterCheckpoint (kernel-minted IDs), wired by the bed's META host and,
// since S4.21 5a, the product's (`product_meta::meter_ports`)
#[cfg(feature = "provider-cp-019")]
mod meter_log;
// S3.4 T7 follow-up M1: the plugin-work producer of the dev worker's supervisor, from the bed's `[metering]`; S3.4 (A):
// and of the product binding resolver's supervisors, from the cluster's TelemetryAssignment records
#[cfg(feature = "data-path")]
mod plugin_metering;
// S1.23 P3b: the C2 META host's serving rules (CP-019's adapter on the process runtime, behind `acceptor::MetaServe`),
// shared by the bed's host and the product's
#[cfg(feature = "provider-cp-019")]
mod meta_serve;
// storage's own admission "now" (SEAM-13 §3.10 rule 2), the pure check a crash replay's recovery context waits on
mod own_admission;
// WP-D3-17 L2: storage's decision fetched from the agent over agent.svcadmit.local
mod svcadmit_client;
// pilot shortcut 7b.3 (1): the node mode is a constant, read at start with no supervisor-channel wait
mod node_mode;
// operator order (19 November 2026): the soft open-file limit raised to the hard limit at start and checked
mod nofile;
// D9 E2b: the pool-open pass and the GET engine's hosting. P7: built in every build that links CP-014; the bed file's
// pool rows are the bed's registration source, the signed catalog's (P7b, loaded at start) the product's
#[cfg(feature = "provider-cp-014")]
mod pools;
// S6.27: the per-drive submission workers (SEAM-04 OD-PF-05, per device) and the node's pool routing: the GET host's
// store over every open pool, which the exec server's data path writes and reads through
#[cfg(feature = "provider-cp-014")]
#[cfg_attr(
    not(feature = "data-path"),
    allow(
        dead_code,
        reason = "the GET host and the exec server that use it are data-path only"
    )
)]
mod drives;
// D36 D9-1 (plan §4): not wired. Since D9 E3 the bed build has a live authority source (`exec::bed_authority`), but the
// session passes it from E4, the production session peer arrives with D9-4, and an admitted Dispatch has no engine
// yet; unit-tested here
#[allow(dead_code, reason = "wired by D9-4")]
mod exec;
// S4.12 slice 1: the `ec_layout` key, the parity-coder injection point and the start's refusal without a coder
#[cfg(feature = "data-path")]
mod ec;
// WP-M0-20 task 4c slice 1: `[kms]`, storage's data-KMS key provider over kms.local, built where the exec server is
#[cfg(feature = "data-path")]
mod kms;
// WP-M0-20 task 4c slice 2b: CP-011 seal and open of an encrypted bucket's records (off by default)
#[cfg(feature = "provider-cp-011")]
mod cp011;
// S4.8 task 3: CP-010 compression and decoding of a compressed bucket's records (in default and generic)
#[cfg(feature = "provider-cp-010")]
mod cp010;
// S4.9 slice 1: the keyed CP-009 dedup fingerprint over the data-KMS fingerprint working-key lease (default, generic)
#[cfg(feature = "provider-cp-009")]
mod fingerprint_key;
// S4.12b C2b-2: the manifest-auth stripe-descriptor authenticator over the data-KMS working-key lease
mod serve;
#[cfg(feature = "provider-cp-011")]
mod stripe_auth;
// TrustedTime T2b-3 (SEAM-06 §3.15.4): the time sampler and the STATUS `time=` cell; since XO ruling TT-A1 in every
// build with a data path (the bed's metadata source and the product start alike)
#[cfg(feature = "data-path")]
mod time_sampler;
mod time_status;
// S5.10 task 3 (SEAM-09 §3.17): the payload pool bytes gauge, one log line per change
mod registered_bytes;
// D36 D9-2a (plan §4): the lease pools and the PUT ingress, wired by D9-4 like `exec`; unit-tested here
#[allow(dead_code, reason = "wired by D9-4")]
mod windows;
// S4.18 T2-0: the `nv-stx.recovery.v1` host session to CP-005 (SEAM-24 §3.6), started by every build's start; the
// kernel's BuildCheckpoint caller and the session's state reader arrive with T2-1
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the kernel's BuildCheckpoint caller arrives with S4.18 T2-1"
    )
)]
mod recovery_host;
// S4.18 T2-1c: storage's recovery host methods (OpenCheckpoint, ReadSnapshot, PutRepositoryObject, ProposeCheckpoint,
// AbandonCheckpoint), served on the recovery session
#[cfg(feature = "data-path")]
mod recovery_methods;
// OD-DEP-06 (SEAM-19 §3.5): storage's pool of nvstx-worker@<uid>.service slots for the shared systemd unit control
// and worker launcher (nv-stx-extension `systemd-units`); wired by `[dev_worker] slot_uid` in `dev-worker` builds (WP-D1-07 t2b-2), by the
// extension host's worker pool later
#[cfg_attr(
    not(any(feature = "dev-worker", feature = "data-path")),
    allow(
        dead_code,
        reason = "wired by the binding resolver (data-path) and [dev_worker] slot_uid (dev-worker)"
    )
)]
mod workers;
// S2.7 3e: the plugin releases installed on this node (`/var/lib/nv-stx/releases/<hex>/`), read by the binding create
// routes and the binding resolver
#[cfg(feature = "data-path")]
mod releases;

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
    // The XO's S1.23 e2e finding (11 November 2026; the lb's ruling of 10 November 2026): the log first, in every build
    // (`log`): one `nvstx.log.v1` line per event under `RUST_LOG`, else `info`, to stderr (journald); a bed build's
    // lines move to the pool's spool once it opens (`pools::spool::LOG`, WP-D0-11 PR-3). Then the one startup line.
    #[cfg(not(feature = "bed-config-source"))]
    log::install(log::Stderr);
    #[cfg(feature = "bed-config-source")]
    log::install(&pools::spool::LOG);
    log::startup();
    // measurement-only: the reserve drain profile's knob, read once (off: nothing recorded, no thread)
    #[cfg(feature = "data-path")]
    exec::reserve_prof::start();
    // measurement-only (S6.28 q126, lab): the PD timestamp call profile (off: nothing runs)
    #[cfg(feature = "data-path")]
    exec::tso_prof::start();
    if install_providers().is_err() {
        return ExitCode::from(EXIT_INTERNAL);
    }
    let code = run(std::env::args_os().skip(1));
    // the spool log writer lingers between batches and its static is never dropped, so the last lines (the exit's own
    // reason among them) are flushed here, bounded; the span writer flushes when the engine drops it
    #[cfg(feature = "bed-config-source")]
    pools::spool::LOG.flush(pools::spool::EXIT_FLUSH);
    ExitCode::from(code)
}

/// Storage's start, from its arguments (SEAM-19 §3.2 L386: `nv-stx-storage --config <path>`, nothing else).
///
/// A valid configuration goes on to [`serve::run`], which binds, reports `READY=1` and serves until `SIGTERM` (exit 0).
/// A refusal is a `tracing::error!` event naming the rule and the key path, written as an `nvstx.log.v1` line by the
/// subscriber `main` installs (`log`, every build), plus one plain stderr line for the launcher.
fn run(args: impl IntoIterator<Item = std::ffi::OsString>) -> u8 {
    let args: Vec<std::ffi::OsString> = args.into_iter().collect();
    // S1.23 P6: the `check-front` subcommand (#1834's phase-2 contract), the one argv besides `--config <path>`
    #[cfg(feature = "first-tenant")]
    if let Some((first, rest)) = args.split_first()
        && first == first_tenant::CHECK_FRONT
    {
        return check_front(rest);
    }
    // S1.23 P6: `read-latch --config <path>` (nv-stx8's launcher contract): the latched first pair, read through CP-019
    #[cfg(feature = "first-tenant")]
    if let Some((first, rest)) = args.split_first()
        && first == first_tenant::READ_LATCH
    {
        return read_latch(rest);
    }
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
                versioning = cfg.versioning,
                "configuration valid"
            );
            // S4.32 S5 (XO, 22 Nov 2026): the object-data protection this node serves with, named once at start, so a
            // run reads it from the product rather than declaring it
            #[cfg(feature = "data-path")]
            {
                let p = ec::protection(cfg.ec_layout);
                // nv-stx7 MINOR (24 Nov 2026): `copies` and `servers_tolerated` are this node's own; a bed with a
                // server binding writes bound PUTs to the W1 view's cross-server target, named here
                #[cfg(feature = "bed-config-source")]
                let cross_server_target = exec::bed_servers::cross_server_target(
                    cfg.server.is_some(),
                    !cfg.storage_peers.is_empty(),
                );
                #[cfg(not(feature = "bed-config-source"))]
                let cross_server_target = "none";
                tracing::info!(
                    protection.cross_server_target = cross_server_target,
                    protection.layout = p.layout,
                    protection.copies = p.copies,
                    protection.ec_k = p.ec_k,
                    protection.ec_m = p.ec_m,
                    protection.pools_tolerated = p.pools_tolerated,
                    protection.servers_tolerated = p.servers_tolerated,
                    protection.domain = p.domain,
                    "{}",
                    ec::PROTECTION_LINE
                );
            }
            // S4.6 (Rob, q140): `[metadata] versioning`, set before the first request is served
            #[cfg(feature = "data-path")]
            exec::versioning::set_enabled(cfg.versioning);
            // S4.6 (XO, 15 Nov 2026, F5 MINOR): an off node is named in the log, so a cluster whose nodes disagree shows
            // there (set it the same on every node)
            if !cfg.versioning {
                tracing::warn!(
                    key = config::VERSIONING_KEY,
                    value = "off",
                    "versioning is off on this node: no version-lifecycle provider is bound, DELETE takes no versioning \
                     fence and PutBucketVersioning answers 501; set the same value on every node of the cluster"
                );
            }
            #[cfg(feature = "bed-file-identity")]
            tracing::info!(identity = ?cfg.identity, "bed file identity (paths only)");
            // Quiet placement (SEAM-19 §3.10, default off): storage's load is its session threads holding a request
            if let Some(p) = &cfg.placement {
                nv_stx_runtime::placement::install(p.cpus.clone(), p.threshold, p.settle_ms);
            }
            // operator order (19 November 2026): the soft open-file limit to the hard limit before any pool or socket
            // opens, and a limit below the measured need logged at error naming the unit (never a refused start)
            nofile::raise_and_check();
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

/// `nv-stx-storage check-front --config <path> --tenant <tn_…> --namespace <ns_…>` (S1.23 P6): one stdout line and
/// the exit code of `first_tenant::front_report` (0 the latched pair, 3 not latched, 4 another tenant, 5 another
/// namespace, 1 unchecked). It writes nothing, so it can run beside the service.
#[cfg(feature = "first-tenant")]
#[allow(
    clippy::print_stdout,
    reason = "check-front's one output line is its contract with the launcher (#1834)"
)]
fn check_front(args: &[std::ffi::OsString]) -> u8 {
    let checked = check_front_checked(args);
    let (line, code) = first_tenant::front_report(&checked);
    println!("{line}");
    u8::try_from(code).unwrap_or(1)
}

#[cfg(feature = "first-tenant")]
fn check_front_checked(
    args: &[std::ffi::OsString],
) -> Result<Result<(), nv_stx_cp_019_tikv_metadata::first_tenant::FrontRefusal>, String> {
    let args = args
        .iter()
        .map(|a| a.to_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
        .ok_or("the arguments are not UTF-8")?;
    let a = first_tenant::parse_check_front(&args)?;
    let cfg = config::load(&a.config)
        .map_err(|e| format!("configuration refused ({}): {e}", e.rule()))?;
    let rt = nv_stx_runtime::service::build_runtime(&nv_stx_runtime::service::RuntimeSpec::new(
        "storage-check-front",
    ))
    .map_err(|e| format!("runtime: {e}"))?;
    rt.block_on(first_tenant::check_front_run(&cfg, a.tenant, a.namespace))
}

/// `nv-stx-storage read-latch --config <path>` (S1.23 P6, nv-stx8's launcher contract): one stdout line and the exit
/// code of `first_tenant::latch_report` (`latch: <tn_…> <ns_…>` 0, `latch: none` 3, `latch: unchecked <reason>` 1).
/// It writes nothing, so it can run beside the service.
#[cfg(feature = "first-tenant")]
#[allow(
    clippy::print_stdout,
    reason = "read-latch's one output line is its contract with the launcher"
)]
fn read_latch(args: &[std::ffi::OsString]) -> u8 {
    let read = read_latch_read(args);
    let (line, code) = first_tenant::latch_report(&read);
    println!("{line}");
    u8::try_from(code).unwrap_or(1)
}

#[cfg(feature = "first-tenant")]
fn read_latch_read(
    args: &[std::ffi::OsString],
) -> Result<Option<nv_stx_cp_019_tikv_metadata::first_tenant::BootstrapLatch>, String> {
    let args = args
        .iter()
        .map(|a| a.to_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
        .ok_or("the arguments are not UTF-8")?;
    let path = first_tenant::parse_read_latch(&args)?;
    let cfg =
        config::load(&path).map_err(|e| format!("configuration refused ({}): {e}", e.rule()))?;
    let rt = nv_stx_runtime::service::build_runtime(&nv_stx_runtime::service::RuntimeSpec::new(
        "storage-read-latch",
    ))
    .map_err(|e| format!("runtime: {e}"))?;
    rt.block_on(first_tenant::read_latch_run(&cfg))
}

/// The one plain stderr line the T1 launcher prints on a refused start; every build also writes the event above as an
/// `nvstx.log.v1` record (`log`).
#[allow(
    clippy::print_stderr,
    reason = "the launcher's plain refusal line (its contract), beside the nvstx.log.v1 record"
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

    /// S1.23 P6: `check-front` is recognised only as the first argument, and a check that cannot run (bad flags, an
    /// unreadable config) is `unchecked` (1), never a verdict code and never a start (64/78).
    #[cfg(feature = "first-tenant")]
    #[test]
    #[allow(clippy::unwrap_used)]
    fn check_front_is_the_one_subcommand() {
        let (t, n) = (
            nv_stx_types::id::TenantId::from_bytes([0x0A; 16])
                .unwrap()
                .to_string(),
            nv_stx_types::id::NamespaceId::from_bytes([0x0B; 16])
                .unwrap()
                .to_string(),
        );
        assert_eq!(run(&["check-front"]), 1);
        assert_eq!(run(&["check-front", "--config", "/c", "--tenant", &t]), 1);
        assert_eq!(
            run(&[
                "check-front",
                "--config",
                "/nonexistent/nvstx/storage.json",
                "--tenant",
                &t,
                "--namespace",
                &n
            ]),
            1
        );
        assert_eq!(run(&["--config", "/a", "check-front"]), super::EXIT_USAGE);
    }

    /// S1.23 P6: `read-latch` is recognised only as the first argument, and a read that cannot run (bad flags, an
    /// unreadable config) is `unchecked` (1), never 0 or 3 and never a start (64/78).
    #[cfg(feature = "first-tenant")]
    #[test]
    fn read_latch_is_a_subcommand_and_unrunnable_reads_are_unchecked() {
        assert_eq!(run(&["read-latch"]), 1);
        assert_eq!(run(&["read-latch", "--config"]), 1);
        assert_eq!(run(&["read-latch", "--config", "/c", "--tenant", "x"]), 1);
        assert_eq!(
            run(&["read-latch", "--config", "/nonexistent/nvstx/storage.json"]),
            1
        );
        assert_eq!(run(&["--config", "/a", "read-latch"]), super::EXIT_USAGE);
    }
}

/// CT-FFI-11 (SEAM-10 §10, unit half, generic host): with or without CP-015 built in, this process maps no shim or
/// vendor library, locks no memory and holds no device context. CP-015 is never activated here, so its being linked
/// must change nothing (SEAM-10 §2: the shim loads only when an admitted profile activates a native provider). The
/// test binary links this crate's graph with the same features. The startup step is not run here, because
/// `tests::startup_installs_aws_lc_as_the_process_default` needs a process in which nothing was installed yet. The
/// real binary's startup, run to exit, is `tests/ct_ffi_11_artifact.rs`.
///
/// The observation is process-wide, so it runs in a fresh process of this test binary that runs this test alone:
/// another test of the binary sharing the process (a kms-client session's mlocked secret-mem arena, since #2328) is
/// that test's state, not idle storage's. The parent re-runs this test by exact name and requires exactly one pass.
#[cfg(all(test, target_os = "linux"))]
mod ct_ffi_11 {
    use nv_stx_testkit::native_absence::observe_self;

    /// Set in the child: this process runs only this test.
    const CHILD: &str = "NVSTX_CT_FFI_11_CHILD";
    const NAME: &str = "ct_ffi_11::ct_ffi_11_idle_storage_loads_no_native_code";

    #[test]
    fn ct_ffi_11_idle_storage_loads_no_native_code() {
        if std::env::var_os(CHILD).is_some() {
            let o = observe_self().unwrap();
            assert!(
                o.harness_healthy(),
                "harness: NO DATA, /proc/self unreadable: {o:?}"
            );
            assert!(o.is_clean(), "idle storage holds native state: {o:?}");
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "the idle child failed:\n{stdout}\n{stderr}"
        );
        // never vacuous: the child ran exactly this one test, and it passed
        assert!(
            stdout.contains("test result: ok. 1 passed; 0 failed"),
            "harness: NO DATA, the child did not run exactly this test:\n{stdout}\n{stderr}"
        );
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
        // DENY: no other entry (default and generic included) names it, except `dev-gate` (WP-D1-07 slice 2) and the
        // bench ceiling `bench-ack-before-publish`, each itself a bed feature built on it; and no other entry names
        // either of those, so none of the three reaches a release set (the bench one: `bench_ack_feature_is_never_in_a_
        // release_set` below)
        // `dev-worker` (WP-D1-07 task 2 t2b) is built on `dev-gate`, so it is bed only too, and no entry names it
        const BUILT_ON_IT: [&str; 3] = ["dev-gate", "bench-ack-before-publish", "dev-worker"];
        for (k, v) in &f {
            if k != "bed-config-source" && !BUILT_ON_IT.contains(&k.as_str()) {
                assert!(!v.contains("bed-config-source"), "{k} = {v}");
                assert!(!v.contains("\"dev-gate\""), "{k} = {v}");
            }
            assert!(!v.contains("\"dev-worker\""), "{k} = {v}");
        }
        let dev_worker = f
            .iter()
            .find(|(k, _)| k == "dev-worker")
            .unwrap_or_else(|| panic!("harness: no dev-worker entry: {f:?}"));
        assert!(
            dev_worker.1.contains("\"dev-gate\""),
            "dev-worker is bed only: {}",
            dev_worker.1
        );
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

    /// The feature names one `[features]` value lists (`"a", "dep:b", "c?/d"` → `a`, `dep:b`, `c?/d`).
    fn members(value: &str) -> Vec<String> {
        value
            .split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    }

    /// Every feature `root` enables in this manifest, transitively (itself included).
    fn closure(f: &[(String, String)], root: &str) -> std::collections::BTreeSet<String> {
        let mut seen = std::collections::BTreeSet::new();
        let mut stack = vec![root.to_owned()];
        while let Some(x) = stack.pop() {
            if !seen.insert(x.clone()) {
                continue;
            }
            if let Some((_, v)) = f.iter().find(|(k, _)| *k == x) {
                stack.extend(members(v));
            }
        }
        seen
    }

    /// The bench ceiling's hard gate, manifest half (XO GO 8 November 2026): `bench-ack-before-publish` is in the
    /// closure of neither feature set `xtask dist` builds (`default` for bluefield, `generic` for generic-host,
    /// `xtask::dist::profile_features`), and no other entry names it. The dist half reads xtask's own selection
    /// (`xtask::dist` `the_bench_ceiling_is_in_no_dist_build_and_refused_in_every_artifact`).
    #[test]
    fn bench_ack_feature_is_never_in_a_release_set() {
        const BENCH: &str = "bench-ack-before-publish";
        let f = features();
        let own = f
            .iter()
            .find(|(k, _)| k == BENCH)
            .unwrap_or_else(|| panic!("harness: the feature is not declared: {f:?}"));
        // it is a bed build: it carries bed-config-source (so its code sits behind the bed's own gates too)
        assert!(own.1.contains("\"bed-config-source\""), "{}", own.1);
        // DENY: neither release set reaches it, and no other entry names it (option (A) left the bench flag and is on
        // the data path, `bed-config-source`; its old `bench-object-meta` entry is gone)
        assert!(!f.iter().any(|(k, _)| k == "bench-object-meta"), "{f:?}");
        for set in ["default", "generic"] {
            let c = closure(&f, set);
            assert!(!c.contains(BENCH), "{set} reaches {BENCH}: {c:?}");
        }
        for (k, v) in &f {
            if k != BENCH {
                assert!(!members(v).iter().any(|m| m == BENCH), "{k} = {v}");
            }
        }
        // PRESERVE pair (the closure is not vacuous): the bench feature's own closure reaches the bed build and CP-019,
        // and `generic`'s reaches CP-019
        let own = closure(&f, BENCH);
        assert!(
            own.contains("bed-config-source") && own.contains("provider-cp-019"),
            "{own:?}"
        );
        assert!(closure(&f, "generic").contains("provider-cp-019"));
    }

    /// S4.18 F1 (nv-stx3's SEAM-19 ruling and nv-stx's feature ruling, 21 November 2026): `backup-loopback` names
    /// exactly the backup read mint (no bed identity, no bed config source, so a product build may carry it), and
    /// DENY: neither release set (`default`, `generic`) reaches it, and the only other entry that names it is
    /// `dev-gate` (so bed builds keep the loopback). PRESERVE pair: `dev-gate`'s closure reaches it and the mint.
    #[test]
    fn backup_loopback_is_never_in_a_release_set() {
        const BL: &str = "backup-loopback";
        const MINT: &str = "nv-stx-kernel/backup-read-mint";
        let f = features();
        let own = f
            .iter()
            .find(|(k, _)| k == BL)
            .unwrap_or_else(|| panic!("harness: the feature is not declared: {f:?}"));
        assert_eq!(members(&own.1), [MINT], "{}", own.1);
        for set in ["default", "generic"] {
            let c = closure(&f, set);
            assert!(!c.contains(BL), "{set} reaches {BL}: {c:?}");
            assert!(!c.contains(MINT), "{set} reaches {MINT}: {c:?}");
        }
        for (k, v) in &f {
            if k != BL && k != "dev-gate" {
                assert!(!members(v).iter().any(|m| m == BL), "{k} = {v}");
            }
            if k != BL {
                assert!(!members(v).iter().any(|m| m == MINT), "{k} = {v}");
            }
        }
        let dev_gate = closure(&f, "dev-gate");
        assert!(
            dev_gate.contains(BL) && dev_gate.contains(MINT),
            "{dev_gate:?}"
        );
    }

    /// S4.6 (XO, 15 November 2026): versioning ships. ALLOW: both release sets, `default` (card) and `generic`
    /// (generic-host), reach `provider-version-lifecycle`, and so the reference provider's crate; every `xtask dist`
    /// build is one of them. DENY pair: the feature's own closure is exactly the provider's dependency (it pulls in no
    /// bed or test code), and a bed-only feature such as `bed-config-source` is not what brings it in.
    #[test]
    fn version_lifecycle_is_in_every_release_set() {
        const VL: &str = "provider-version-lifecycle";
        let f = features();
        let own = f
            .iter()
            .find(|(k, _)| k == VL)
            .unwrap_or_else(|| panic!("harness: the feature is not declared: {f:?}"));
        assert_eq!(
            members(&own.1),
            ["dep:nv-stx-version-lifecycle-reference"],
            "{}",
            own.1
        );
        for set in ["default", "generic"] {
            let c = closure(&f, set);
            assert!(c.contains(VL), "{set} does not ship versioning: {c:?}");
            assert!(
                !c.contains("bed-config-source"),
                "{set} reaches the bed build: {c:?}"
            );
        }
    }

    /// S6.20 E3 (SEAM-05 owner condition (a)): the `io.w7.after_ack` failpoint's feature never reaches a release set.
    /// DENY: neither `default` nor `generic` reaches `dev-failpoints`, and no other entry names it. PRESERVE pair: the
    /// feature is declared (so the closure check can see it) and names exactly two things, the worker supervisor's
    /// failpoints (S3.7: `nv-stx-extension/dev-failpoints`) and nv-stx-mgmt-api's feature of the same name (S2.13 PR-3:
    /// the SCC decoder for the fault messages, refused by dist alike), so it pulls in no other code either.
    #[test]
    fn dev_failpoints_is_never_in_a_release_set() {
        const FP: &str = "dev-failpoints";
        let f = features();
        let own = f
            .iter()
            .find(|(k, _)| k == FP)
            .unwrap_or_else(|| panic!("harness: the feature is not declared: {f:?}"));
        const EXT_FP: &str = "nv-stx-extension/dev-failpoints";
        assert_eq!(
            members(&own.1),
            [EXT_FP, "nv-stx-mgmt-api/dev-failpoints"],
            "{}",
            own.1
        );
        for set in ["default", "generic"] {
            let c = closure(&f, set);
            assert!(!c.contains(FP), "{set} reaches {FP}: {c:?}");
            assert!(!c.contains(EXT_FP), "{set} reaches {EXT_FP}: {c:?}");
        }
        for (k, v) in &f {
            if k != FP {
                assert!(
                    !members(v).iter().any(|m| m == FP || m == EXT_FP),
                    "{k} = {v}"
                );
                // the storage/SEAM-05 owner's conditions of 13 November 2026 (S2.13 PR-3): no other feature reaches
                // nv-stx-mgmt-api's dev-failpoints, nor any crate's `<dep>/dev-failpoints` (`dep?/` included)
                assert!(
                    !members(v).iter().any(|m| m.ends_with("/dev-failpoints")),
                    "{k} = {v}"
                );
            }
        }
        // and the dependency itself does not turn it on: storage's `nv-stx-mgmt-api` entry (inline or as its own
        // table) names no `dev-failpoints` in a `features = [...]` list
        let mut dep_lines = 0;
        let mut in_dep_table = false;
        for line in MANIFEST.lines().map(str::trim) {
            if line.starts_with('[') {
                in_dep_table = line.ends_with("dependencies.nv-stx-mgmt-api]");
                assert!(!in_dep_table || !line.contains("dev-failpoints"), "{line}");
                dep_lines += usize::from(in_dep_table);
                continue;
            }
            let inline =
                line.starts_with("nv-stx-mgmt-api ") || line.starts_with("nv-stx-mgmt-api=");
            dep_lines += usize::from(inline);
            if inline || in_dep_table {
                assert!(!line.contains("dev-failpoints"), "{line}");
            }
        }
        // PRESERVE pair: the scan sees the dependency (it is not vacuous), and the closure sees a real member
        assert!(
            dep_lines >= 1,
            "harness: no nv-stx-mgmt-api dependency entry seen"
        );
        assert!(closure(&f, "default").contains("provider-cp-019"));
    }

    /// s39cp8 (the XO's condition): the bed resolver's module, which holds the bed slot launcher, is declared exactly
    /// once in `exec/resolver.rs`, directly under the exact bed gate (`dev-failpoints` and `dev-worker`, with
    /// `dev-gate` and `bed-config-source` spelled out), so no other code can name it. DENY: neither release set
    /// reaches `dev-failpoints` or `dev-worker`. PRESERVE pair: `dev-worker` reaches `dev-gate` and
    /// `bed-config-source` (the gate is strictly bed), and the declaration is found (the scan is not vacuous).
    #[test]
    fn the_bed_resolver_is_declared_once_under_the_bed_gate() {
        const RESOLVER: &str = include_str!("exec/resolver.rs");
        const GATE: &str = "#[cfg(all(\n    feature = \"dev-failpoints\",\n    feature = \"dev-worker\",\n    \
                            feature = \"dev-gate\",\n    feature = \"bed-config-source\"\n))]";
        let declared = RESOLVER
            .lines()
            .filter(|l| {
                let w: Vec<&str> = l.split_whitespace().collect();
                w.windows(2)
                    .any(|p| p[0] == "mod" && p[1].trim_end_matches([';', '{']) == "bed")
            })
            .count();
        assert_eq!(declared, 1, "mod bed is declared once");
        assert_eq!(
            RESOLVER
                .matches(&format!("{GATE}\npub(crate) mod bed;\n"))
                .count(),
            1,
            "mod bed sits directly under the exact gate"
        );
        let f = features();
        for set in ["default", "generic"] {
            let c = closure(&f, set);
            for gate in ["dev-failpoints", "dev-worker"] {
                assert!(!c.contains(gate), "{set} reaches {gate}: {c:?}");
            }
        }
        let w = closure(&f, "dev-worker");
        assert!(
            w.contains("dev-gate") && w.contains("bed-config-source"),
            "{w:?}"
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
