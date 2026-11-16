//! `scc_socket_probe`: binds or dials a role's supervisor socket (SEAM-12 `svc.supervisor` 0x0005, SEAM-19 §3.7)
//! through the same `nv_stx_net::bind` calls as the product. `bind` does what nv-stx-storage's `scc_metadata::bind` and
//! nv-stx-kms's `supervisor` do: registry row 0x0005, `bind_unix_seqpacket` with the `nvstx-agent` group read from
//! `/etc/group`. `connect` does what the agent's `connect_unix_seqpacket` does. Test tooling only, never a product
//! binary. `tools/bed/scc-socket-group/userns-run.sh` runs it under the accounts that the real `sysusers.d` and
//! `tmpfiles.d` fragments create in a user namespace.
//!
//! ```text
//! scc_socket_probe bind <runtime_dir> storage|kms   binds, prints the socket's lstat, accepts one peer (30 s)
//! scc_socket_probe connect <socket path>            dials and sends one packet
//! ```
//!
//! Each result is one line starting with `PROBE`. The exit status is 0 on success, 3 when the bind or connect is
//! refused and 2 for a usage error.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::Duration;

use nv_stx_net::bind::{BindPlan, bind_unix_seqpacket, connect_unix_seqpacket, read_group_gid};
use nv_stx_net::registry::{self, ListenerId};
use nv_stx_types::topology::ServiceRole;

/// The agent's account and the supervisor socket's group (SEAM-19 §3.7, §3.9), as nv-stx-storage names it.
const AGENT_GROUP: &str = "nvstx-agent";

fn bind(runtime: &Path, role: ServiceRole) -> ExitCode {
    let gid = match read_group_gid(AGENT_GROUP) {
        Ok(g) => g,
        Err(e) => {
            println!("PROBE bind refused group={AGENT_GROUP} err={e:?}");
            return ExitCode::from(3);
        }
    };
    let Some(spec) = registry::listener(ListenerId(0x0005)) else {
        println!("PROBE bind refused err=listener 0x0005 is not registered");
        return ExitCode::from(3);
    };
    let Some(template) = spec.default_socket else {
        println!("PROBE bind refused err=listener 0x0005 has no socket path");
        return ExitCode::from(3);
    };
    let listener = match bind_unix_seqpacket(
        spec,
        &BindPlan::Unix { path: template },
        runtime,
        Some(gid),
        role,
    ) {
        Ok(l) => l,
        Err(e) => {
            println!("PROBE bind refused agent_gid={gid} err={e:?}");
            return ExitCode::from(3);
        }
    };
    let path = listener.path().to_path_buf();
    match std::fs::symlink_metadata(&path) {
        Ok(m) => println!(
            "PROBE bind ok path={} socket={} uid={} gid={} mode={:04o} agent_gid={gid}",
            path.display(),
            m.file_type().is_socket(),
            m.uid(),
            m.gid(),
            m.mode() & 0o7777,
        ),
        Err(e) => {
            println!("PROBE bind refused err=lstat {e}");
            return ExitCode::from(3);
        }
    }
    // one peer, then done; the accept runs on its own thread so that a missing peer ends the probe after 30 s
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let got = listener.accept().map(|(conn, cred)| {
            let mut buf = [0u8; 64];
            let n = conn.recv(&mut buf).unwrap_or(0);
            (cred.uid(), cred.gid(), n)
        });
        let _ = tx.send(got);
    });
    match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(Ok((uid, gid, n))) => {
            println!("PROBE accept ok peer_uid={uid} peer_gid={gid} bytes={n}");
            ExitCode::SUCCESS
        }
        Ok(Err(e)) => {
            println!("PROBE accept refused err={e:?}");
            ExitCode::from(3)
        }
        Err(_) => {
            println!("PROBE accept refused err=no peer within 30 s");
            ExitCode::from(3)
        }
    }
}

fn connect(socket: &Path) -> ExitCode {
    match connect_unix_seqpacket(socket, Duration::from_secs(5)) {
        Ok(conn) => match conn.send(b"probe") {
            Ok(()) => {
                println!("PROBE connect ok path={}", socket.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!("PROBE connect refused err=send {e}");
                ExitCode::from(3)
            }
        },
        Err(e) => {
            println!("PROBE connect refused path={} err={e:?}", socket.display());
            ExitCode::from(3)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["bind", runtime, "storage"] => bind(Path::new(runtime), ServiceRole::Storage),
        ["bind", runtime, "kms"] => bind(Path::new(runtime), ServiceRole::Kms),
        ["connect", socket] => connect(Path::new(socket)),
        _ => {
            eprintln!(
                "usage: scc_socket_probe bind <runtime_dir> storage|kms | scc_socket_probe connect <socket>"
            );
            ExitCode::from(2)
        }
    }
}
