//! `nv-stx-plugin dev --invoke <hook>` (WP-D1-07 slice 1): build the project for the host, start its worker under
//! the local-development sandbox plan (`nv_stx_extension::sandbox::local_dev`, SEAM-16 §3.21 "Local development
//! launch") and call one metadata gate on the real SDK loop.
//!
//! local development, never isolation evidence: the plan has seccomp, Landlock, rlimits, no-new-privs, fd hygiene
//! and parent death, and no namespace, private mount, uid map or cgroup. The report says so in its `label`, and a
//! result is never host, integration or card evidence (SEAM-16 INV-EXT-68). Nothing is installed, bound or sent to a
//! card. The build is the project's own `cargo build --offline --locked` for the host target (no `--target`, D35),
//! never the release pipeline of `pack`.

use crate::failure::Failure;
use nv_stx_errors::{ErrorKind, registry};
use nv_stx_extension::sandbox::local_dev::{
    self, ExtError, GateOutcome, HookId, LOCAL_DEV_LABEL, LaunchError, PrePublishOutcome,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// How long the gate may take (the worker is then cancelled and the run fails, never passes).
const INVOKE_DEADLINE: Duration = Duration::from_secs(2);
/// How long the worker gets to exit after `GOAWAY` before it is killed.
const EXIT_GRACE: Duration = Duration::from_secs(2);
/// The characters of cargo's stderr shown after a failed build.
const TAIL_CHARS: usize = 1200;

/// Parsed `dev` arguments: exactly one of `hook` (`--invoke`) and `serve` (`--serve`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DevArgs {
    pub(crate) dir: PathBuf,
    pub(crate) hook: Option<String>,
    pub(crate) serve: Option<PathBuf>,
    /// `--worker`: a worker executable already built for this host, run instead of building `dir` (a host with no
    /// cargo, such as a bench host; exclusive with `--dir`).
    pub(crate) worker: Option<PathBuf>,
    pub(crate) meta: BTreeMap<String, String>,
    pub(crate) content_type: String,
    /// `--invoke object.committed` or `object.pre-publish` only: the object's bucket, key and length.
    pub(crate) object: Option<(String, String, u64)>,
}

/// The observer hook `--bucket`, `--key` and `--size` describe.
const COMMITTED: &str = "object.committed";
/// The candidate gate they describe too (WP-D2-02): the candidate's bucket, key and length.
const PRE_PUBLISH: &str = "object.pre-publish";
/// The hooks whose input is an object, not request metadata alone.
const OBJECT_HOOKS: [&str; 2] = [COMMITTED, PRE_PUBLISH];

/// `dev --invoke <hook> [--dir <project> | --worker <exe>] [--meta <key>=<value>]... [--content-type <type>]
/// [--bucket <b> --key <k> --size <n>]` (the last three with `object.committed` and `object.pre-publish` only), or
/// `dev --serve <socket> [--dir <project> | --worker <exe>]`.
pub(crate) fn parse_dev(args: &[String]) -> Result<DevArgs, String> {
    let (mut dir, mut hook, mut content_type, mut serve) = (None, None, None, None);
    let mut worker = None;
    let (mut bucket, mut key, mut size) = (None, None, None);
    let mut meta = BTreeMap::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--dir" => {
                if dir.replace(PathBuf::from(value()?)).is_some() {
                    return Err("--dir given twice".into());
                }
            }
            "--invoke" => {
                if hook.replace(value()?.clone()).is_some() {
                    return Err("--invoke given twice".into());
                }
            }
            "--content-type" => {
                if content_type.replace(value()?.clone()).is_some() {
                    return Err("--content-type given twice".into());
                }
            }
            "--serve" => {
                if serve.replace(PathBuf::from(value()?)).is_some() {
                    return Err("--serve given twice".into());
                }
            }
            "--worker" => {
                if worker.replace(PathBuf::from(value()?)).is_some() {
                    return Err("--worker given twice".into());
                }
            }
            "--bucket" => {
                if bucket.replace(value()?.clone()).is_some() {
                    return Err("--bucket given twice".into());
                }
            }
            "--key" => {
                if key.replace(value()?.clone()).is_some() {
                    return Err("--key given twice".into());
                }
            }
            "--size" => {
                let v = value()?;
                let n = v
                    .parse::<u64>()
                    .map_err(|_| format!("--size {v:?} is not a byte count"))?;
                if size.replace(n).is_some() {
                    return Err("--size given twice".into());
                }
            }
            "--meta" => {
                let v = value()?;
                let (k, val) = v
                    .split_once('=')
                    .ok_or_else(|| format!("--meta {v:?} is not <key>=<value>"))?;
                if k.is_empty() {
                    return Err(format!("--meta {v:?} has an empty key"));
                }
                if meta.insert(k.to_owned(), val.to_owned()).is_some() {
                    return Err(format!("--meta key {k:?} given twice"));
                }
            }
            other => return Err(format!("unknown dev argument {other:?}")),
        }
    }
    match (&hook, &serve) {
        (None, None) => return Err("dev needs --invoke <hook> or --serve <socket>".into()),
        (Some(_), Some(_)) => return Err("--invoke and --serve are exclusive".into()),
        // the host sends each gate's metadata; a served worker takes none from the command line
        (None, Some(_)) if !meta.is_empty() || content_type.is_some() => {
            return Err("--meta and --content-type go with --invoke only".into());
        }
        _ => {}
    }
    if dir.is_some() && worker.is_some() {
        return Err("--dir and --worker are exclusive".into());
    }
    // the committed object is an observer's input and the candidate a pre-publish gate's; put.admit sees request
    // metadata only (INV-EXT-32)
    let object_hook = hook.as_deref().filter(|h| OBJECT_HOOKS.contains(h));
    let object = match (object_hook, bucket, key, size) {
        (Some(_), Some(b), Some(k), Some(n)) => Some((b, k, n)),
        (Some(h), ..) => {
            return Err(format!("--invoke {h} needs --bucket, --key and --size"));
        }
        (None, None, None, None) => None,
        (None, ..) => {
            return Err(format!(
                "--bucket, --key and --size go with --invoke {COMMITTED} or {PRE_PUBLISH} only"
            ));
        }
    };
    Ok(DevArgs {
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
        hook,
        serve,
        worker,
        meta,
        content_type: content_type.unwrap_or_else(|| "application/octet-stream".to_owned()),
        object,
    })
}

/// The one worker executable the host build produced, from cargo's JSON build records.
pub(crate) fn worker_executable(cargo_stdout: &str) -> Result<PathBuf, String> {
    let exes: Vec<PathBuf> = cargo_stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["reason"] == "compiler-artifact")
        .filter(|v| {
            v["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "bin"))
        })
        .filter_map(|v| v["executable"].as_str().map(PathBuf::from))
        .collect();
    match exes.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err("the build produced no worker executable (no bin target)".into()),
        _ => Err(format!(
            "the build produced {} executables; a worker project has one bin target",
            exes.len()
        )),
    }
}

fn build_host(dir: &Path) -> Result<PathBuf, Failure> {
    let manifest = dir.join("Cargo.toml");
    if !manifest.is_file() {
        return Err(Failure::new(
            ErrorKind::NotFound,
            format!("{}: no Cargo.toml", dir.display()),
        ));
    }
    // the project directory is the working directory, so rustup honours the project's rust-toolchain.toml
    let out = Command::new("cargo")
        .args(["build", "--offline", "--locked", "--message-format", "json"])
        .arg("--manifest-path")
        .arg(&manifest)
        .current_dir(dir)
        .output()
        .map_err(|e| Failure::internal(format!("cargo did not start: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let start = err.len().saturating_sub(TAIL_CHARS);
        let tail = err.get(start..).unwrap_or(&err);
        return Err(Failure::invalid(format!(
            "the host build failed ({}):\n{tail}",
            out.status
        )));
    }
    worker_executable(&String::from_utf8_lossy(&out.stdout)).map_err(Failure::invalid)
}

fn outcome_json(o: &GateOutcome) -> Value {
    let (name, why) = match o {
        GateOutcome::Continue => ("continue", None),
        GateOutcome::Deny { reason } => ("deny", Some(reason.as_str())),
        GateOutcome::Restrict { restriction } => ("restrict", Some(restriction.as_str())),
        GateOutcome::RequireProfile { profile } => ("require_profile", Some(profile.as_str())),
        GateOutcome::Indeterminate { reason } => ("indeterminate", Some(reason.as_str())),
    };
    json!({ "outcome": name, "reason": why })
}

/// A pre-publish answer as the run prints it: `publish` with the proposal exactly as the gate answered (storage
/// prefixes it with `x-nvstx-plugin-<binding>-` and rechecks it before anything is stored), or `deny`/`indeterminate`
/// with the reason.
fn prepublish_json(o: &PrePublishOutcome) -> Value {
    match o {
        PrePublishOutcome::Publish { metadata } => {
            let proposal: Vec<Value> = metadata
                .iter()
                .map(|(n, v)| {
                    json!({
                        "name": String::from_utf8_lossy(n),
                        "value": String::from_utf8_lossy(v),
                    })
                })
                .collect();
            json!({ "outcome": "publish", "reason": null, "metadata": proposal })
        }
        PrePublishOutcome::Deny { reason } => {
            json!({ "outcome": "deny", "reason": reason.as_str() })
        }
        PrePublishOutcome::Indeterminate { reason } => {
            json!({ "outcome": "indeterminate", "reason": reason.as_str() })
        }
    }
}

/// A gate failure takes its EXT code's registered kind (`internal` if the code is not registered).
fn gate_failure(hook: &str, e: ExtError) -> Failure {
    let code = e.code_name();
    let kind = registry::lookup_name(code).map_or(ErrorKind::Internal, |entry| entry.kind());
    Failure::new(kind, format!("{hook}: the gate failed: {code}"))
}

fn launch_failure(e: LaunchError) -> Failure {
    match e {
        LaunchError::Executable(ref io) if io.kind() == std::io::ErrorKind::NotFound => {
            Failure::new(ErrorKind::NotFound, e.to_string())
        }
        other => Failure::internal(other.to_string()),
    }
}

/// Creates the worker's scratch directory: a fresh, unguessable name under the temp directory, made by this call
/// (never one that already exists, so another user cannot pre-create or symlink it) with mode 0700.
fn make_scratch() -> Result<PathBuf, Failure> {
    use std::hash::{BuildHasher, RandomState};
    use std::os::unix::fs::DirBuilderExt;
    let base = std::env::temp_dir();
    let mut last = None;
    for attempt in 0u32..16 {
        // RandomState's keys come from the system random source (once per thread, then stepped per new state)
        let tag = RandomState::new().hash_one((std::process::id(), attempt));
        let dir = base.join(format!("nvstx-plugin-dev-{tag:016x}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some((dir, e)),
            Err(e) => return Err(Failure::io(&dir, &e)),
        }
    }
    let (dir, e) = last.unwrap_or_else(|| {
        (
            base.clone(),
            std::io::Error::other("no scratch directory attempt"),
        )
    });
    Err(Failure::io(&dir, &e))
}

/// Runs `dev --invoke` or `dev --serve`.
pub(crate) fn run_dev(a: &DevArgs) -> Result<Value, Failure> {
    match (&a.hook, &a.serve) {
        (Some(h), _) => run_invoke(a, h),
        (None, Some(sock)) => run_serve(a, sock),
        (None, None) => Err(Failure::usage(
            "dev needs --invoke <hook> or --serve <socket>",
        )),
    }
}

/// The worker to run: `--worker` as given (it must be an existing file), else the project's host build.
fn worker_exe(a: &DevArgs) -> Result<PathBuf, Failure> {
    match &a.worker {
        Some(w) if w.is_file() => Ok(w.clone()),
        Some(w) => Err(Failure::new(
            ErrorKind::NotFound,
            format!("{}: no worker executable", w.display()),
        )),
        None => build_host(&a.dir),
    }
}

/// Removes the socket `dev --serve` bound, when it stops: created only after its own `bind` succeeded, so a path it
/// never bound (one that already existed, or another instance's live socket) is never unlinked.
struct BoundSocket(PathBuf);

impl Drop for BoundSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `dev --serve <socket>`: builds the project, starts its worker under the local-development plan, binds `socket`
/// (a path that must not exist yet; mode 0600) and answers each `nvpv/1` session of `nv-stx.dev-gate.v1` from a bed's
/// nv-stx-storage built with `dev-gate` (SEAM-16 §3.19.5). Once listening it prints one JSON line with the `label`, the
/// `socket`, the worker's `release_digest` and the `provider_uid`, the values storage's `[dev_gate]` table takes. It
/// serves until killed. Each session runs on its own thread and its own worker, which dies with the session (parent
/// death), so storage's `put.admit` session and its `object.committed` session never wait on each other. Local
/// development, never isolation evidence.
#[allow(clippy::print_stderr)] // each session's end, on stderr so stdout stays the one ready line
fn run_serve(a: &DevArgs, sock: &Path) -> Result<Value, Failure> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    // storage's [dev_gate].socket must be absolute, so the ready line names the absolute path
    let sock = std::path::absolute(sock).map_err(|e| Failure::io(sock, &e))?;
    let sock = sock.as_path();
    let exe = worker_exe(a)?;
    let scratch = make_scratch()?;
    let served = (|| {
        // a first launch proves the worker starts and gives the ready line its digest; each session then runs on a
        // worker of its own (below), so this one is stopped once the digest is read
        let worker = local_dev::launch(&exe, &scratch).map_err(launch_failure)?;
        let digest = worker.digest();
        drop(worker);
        // bind refuses a path that exists, so an old socket or another file is never replaced, and only a socket this
        // call bound is removed when it stops
        let listener = UnixListener::bind(sock).map_err(|e| Failure::io(sock, &e))?;
        let _bound = BoundSocket(sock.to_path_buf());
        std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| Failure::io(sock, &e))?;
        let ready = json!({
            "label": LOCAL_DEV_LABEL,
            "socket": sock.display().to_string(),
            "release_digest": hex(&digest),
            "provider_uid": local_dev::serve_uid(),
            "worker": exe.display().to_string(),
        });
        let mut out = std::io::stdout().lock();
        writeln!(out, "{ready}").map_err(|e| Failure::internal(format!("stdout: {e}")))?;
        out.flush()
            .map_err(|e| Failure::internal(format!("stdout: {e}")))?;
        drop(out);
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("nv-stx-plugin dev --serve: accept failed: {e}");
                    continue;
                }
            };
            // WP-D1-07 task 5 slice 2 (the XO's condition): every host session runs on its own thread and worker, so
            // a slow or wedged object.committed observer holds only its own session, never put.admit's
            let exe = exe.clone();
            let spawned = std::thread::Builder::new()
                .name("dev-serve-session".to_owned())
                .spawn(move || serve_session(&exe, digest, stream));
            if let Err(e) = spawned {
                eprintln!("nv-stx-plugin dev --serve: session thread failed: {e}");
            }
        }
        Err::<Value, _>(Failure::internal("the listener stopped"))
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    served
}

/// One host session of `dev --serve`, on a worker launched for it (its scratch directory its own, removed after). The
/// worker is launched from this thread, so it dies with the session; a launch that fails closes the stream unanswered,
/// and the host's gate fails closed (SEAM-16 INV-EXT-18). Every launch, the session's first included, runs only the
/// release the ready line announced (`pinned`): bytes swapped on disk are refused before the spawn, never run.
#[allow(clippy::print_stderr)] // each session's end, on stderr so stdout stays the one ready line
fn serve_session(exe: &Path, pinned: [u8; 32], mut stream: std::os::unix::net::UnixStream) {
    let scratch = match make_scratch() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("nv-stx-plugin dev --serve: session scratch failed: {e:?}");
            return;
        }
    };
    // SEAM-16 INV-EXT-29: the session's first worker is the announced release too, checked before the spawn
    match local_dev::launch_pinned(exe, &scratch, Some(pinned)) {
        // WP-D1-07 task 7: a worker that crashed or timed out is replaced by a fresh one before the session's next
        // dispatch, so one bad hook never wedges the session; the replacement runs only if the executable's bytes are
        // still the release this session's HELLO pinned (checked on the descriptor it executes, before the spawn)
        Ok(mut worker) => {
            let served = local_dev::serve_dev_gate(&mut stream, &mut worker, || {
                local_dev::launch_pinned(exe, &scratch, Some(pinned))
            });
            match served {
                Ok(end) => eprintln!("nv-stx-plugin dev --serve: session ended: {end:?}"),
                Err(e) => eprintln!("nv-stx-plugin dev --serve: session failed: {e:?}"),
            }
        }
        Err(e) => eprintln!("nv-stx-plugin dev --serve: session worker failed to launch: {e:?}"),
    }
    let _ = std::fs::remove_dir_all(&scratch);
}

/// Runs `dev --invoke`: the report names the hook, the outcome, the worker's exit and the label. A `Continue` or a
/// `Deny` is a successful run (exit 0): the gate answered. A gate that times out, errors or crashes is a failure.
fn run_invoke(a: &DevArgs, name: &str) -> Result<Value, Failure> {
    let hook = HookId::from_name(name)
        .ok_or_else(|| Failure::usage(format!("{name:?} is not a catalogued hook")))?;
    let exe = worker_exe(a)?;
    let scratch = make_scratch()?;
    let run = (|| {
        let mut worker = local_dev::launch(&exe, &scratch).map_err(launch_failure)?;
        let outcome = match &a.object {
            // a candidate gate: its proposal, DENY or INDETERMINATE is the answer (an author error, timeout or crash
            // fails the run, never a publish)
            Some((bucket, key, size)) if name == PRE_PUBLISH => {
                let input = local_dev::CandidateInput {
                    bucket: bucket.clone(),
                    key: key.clone(),
                    size: *size,
                    content_type: a.content_type.clone(),
                    user_metadata: a.meta.clone(),
                };
                worker
                    .pre_publish(hook, input, INVOKE_DEADLINE)
                    .map(|o| prepublish_json(&o))
            }
            // an observer: its Ack is the answer (an author error, timeout or crash fails the run)
            Some((bucket, key, size)) => {
                let input = local_dev::CommittedInput {
                    bucket: bucket.clone(),
                    key: key.clone(),
                    size: *size,
                    content_type: a.content_type.clone(),
                    user_metadata: a.meta.clone(),
                };
                worker
                    .notify(hook, input, INVOKE_DEADLINE)
                    .map(|()| json!({ "outcome": "ack", "reason": null }))
            }
            None => worker
                .invoke(hook, a.meta.clone(), &a.content_type, INVOKE_DEADLINE)
                .map(|o| outcome_json(&o)),
        };
        let exit = worker.finish(EXIT_GRACE);
        let outcome = outcome.map_err(|e| gate_failure(name, e))?;
        let exit = exit.map_err(|e| Failure::internal(format!("waiting for the worker: {e}")))?;
        Ok::<_, Failure>(json!({
            "label": LOCAL_DEV_LABEL,
            "hook": name,
            "result": outcome,
            "worker": exe.display().to_string(),
            "worker_exit": format!("{exit:?}"),
        }))
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    run
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn dev_arguments() {
        let a = parse_dev(&v(&[
            "--invoke",
            "put.admit",
            "--meta",
            "dataset-id=ds-1",
            "--meta",
            "note=a=b",
            "--dir",
            "p",
        ]))
        .unwrap();
        assert_eq!(a.hook.as_deref(), Some("put.admit"));
        assert_eq!(a.serve, None);
        let s = parse_dev(&v(&["--serve", "/run/g.sock", "--dir", "p"])).unwrap();
        assert_eq!(
            (s.hook, s.serve),
            (None, Some(PathBuf::from("/run/g.sock")))
        );
        let w = parse_dev(&v(&["--serve", "/run/g.sock", "--worker", "/w/demo"])).unwrap();
        assert_eq!(w.worker, Some(PathBuf::from("/w/demo")));
        assert_eq!(a.dir, PathBuf::from("p"));
        assert_eq!(a.meta.get("dataset-id").map(String::as_str), Some("ds-1"));
        assert_eq!(a.meta.get("note").map(String::as_str), Some("a=b"));
        assert_eq!(a.content_type, "application/octet-stream");
        assert_eq!(a.object, None);
        let c = parse_dev(&v(&[
            "--invoke",
            "object.committed",
            "--bucket",
            "b1",
            "--key",
            "k/1",
            "--size",
            "65536",
            "--meta",
            "dataset-id=ds-7",
        ]))
        .unwrap();
        assert_eq!(c.object, Some(("b1".into(), "k/1".into(), 65536)));
        // WP-D2-02: a candidate gate takes the candidate's bucket, key and size too
        let pp = parse_dev(&v(&[
            "--invoke",
            "object.pre-publish",
            "--bucket",
            "b1",
            "--key",
            "k/1",
            "--size",
            "3",
        ]))
        .unwrap();
        assert_eq!(pp.object, Some(("b1".into(), "k/1".into(), 3)));
        for bad in [
            &[
                "--invoke",
                "object.pre-publish",
                "--bucket",
                "b",
                "--key",
                "k",
            ][..],
            &["--invoke", "object.pre-publish"][..],
            &[
                "--invoke",
                "object.committed",
                "--bucket",
                "b",
                "--key",
                "k",
            ][..],
            &["--invoke", "put.admit", "--bucket", "b"][..],
            &[
                "--invoke",
                "object.committed",
                "--bucket",
                "b",
                "--key",
                "k",
                "--size",
                "-1",
            ][..],
            &["--invoke", "object.committed", "--size", "1", "--size", "2"][..],
            &["--serve", "/s", "--key", "k"][..],
            &["--dir", "p"][..],
            &["--invoke"][..],
            &["--invoke", "put.admit", "--meta", "novalue"][..],
            &["--invoke", "put.admit", "--meta", "=x"][..],
            &["--invoke", "put.admit", "--meta", "k=1", "--meta", "k=2"][..],
            &["--invoke", "put.admit", "--invoke", "head.admit"][..],
            &["--invoke", "put.admit", "--bogus"][..],
            &["--serve"][..],
            &["--invoke", "put.admit", "--serve", "/s"][..],
            &["--serve", "/s", "--serve", "/t"][..],
            &["--serve", "/s", "--meta", "k=v"][..],
            &["--serve", "/s", "--content-type", "text/csv"][..],
            &["--serve", "/s", "--worker", "/w", "--dir", "p"][..],
            &["--serve", "/s", "--worker", "/w", "--worker", "/x"][..],
        ] {
            assert!(parse_dev(&v(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_worker_is_the_one_bin_artifact() {
        let lib = r#"{"reason":"compiler-artifact","target":{"kind":["lib"]},"executable":null}"#;
        let bin = r#"{"reason":"compiler-artifact","target":{"kind":["bin"]},"executable":"/t/debug/demo"}"#;
        let bin2 = r#"{"reason":"compiler-artifact","target":{"kind":["bin"]},"executable":"/t/debug/other"}"#;
        let done = r#"{"reason":"build-finished","success":true}"#;
        assert_eq!(
            worker_executable(&[lib, bin, done].join("\n")),
            Ok(PathBuf::from("/t/debug/demo"))
        );
        assert!(worker_executable(&[lib, done].join("\n")).is_err());
        assert!(worker_executable(&[bin, bin2].join("\n")).is_err());
    }

    #[test]
    fn scratch_directories_are_fresh_private_and_distinct() {
        use std::os::unix::fs::PermissionsExt;
        let a = make_scratch().unwrap();
        let b = make_scratch().unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let (ma, mb) = (mode(&a), mode(&b));
        std::fs::remove_dir(&a).unwrap();
        std::fs::remove_dir(&b).unwrap();
        assert_ne!(a, b);
        assert_eq!((ma, mb), (0o700, 0o700));
        assert!(
            a.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("nvstx-plugin-dev-") && n.len() == 17 + 16)
        );
    }
}
