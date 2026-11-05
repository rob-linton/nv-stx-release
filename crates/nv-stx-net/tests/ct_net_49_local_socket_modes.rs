//! CT-NET-49 (SEAM-12 0.8, INV-NET-40): SEAM-12 §3.3.1's local socket owner, group and mode against independent
//! sources: SEAM-19 §3.9's `/run/nv-stx/` layout (the owner of paths, accounts and groups), the packaged unit of the
//! binding service (`User=`, `RuntimeDirectory=`, `RuntimeDirectoryMode=`) and the core `sysusers.d` membership
//! lines. The cross-check reads documents and packaging only, never the code: a wrong mode in the code is CT-NET-48's,
//! a wrong mode in the registry text is this test's. One test then binds through the real `Binder` under the shipped
//! `RuntimeDirectoryMode=` (PRESERVE) and under looser directories (DENY), so the packaging and the u2 rule agree.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

#[derive(Debug)]
struct Row {
    id: String,
    socket: String,
    owner: String,
    group: Option<String>,
    mode: u32,
}

/// The rows of SEAM-12 §3.3.1.
fn seam12_rows() -> Vec<Row> {
    let doc = read("PLANS/architecture/seams/SEAM-12-network-topology.md");
    let start = doc.find("#### 3.3.1 ").expect("SEAM-12 §3.3.1");
    let body = &doc[start..];
    let end = body.find("\n### ").expect("end of §3.3.1");
    let mut rows = Vec::new();
    for line in body[..end].lines().filter(|l| l.starts_with("| 0x")) {
        let c: Vec<String> = line
            .split('|')
            .map(|s| s.trim().trim_matches('`').to_string())
            .collect();
        assert_eq!(c.len(), 7, "{line}");
        let group = if c[4].starts_with("nvstx-") {
            Some(c[4].clone())
        } else {
            assert!(c[4].contains("no group"), "{line}");
            None
        };
        rows.push(Row {
            id: c[1].clone(),
            socket: c[2].clone(),
            owner: c[3].clone(),
            group,
            mode: u32::from_str_radix(&c[5], 8).expect("octal mode"),
        });
    }
    rows
}

/// SEAM-19 §3.9's entry for `socket` (`agent/mgmt.sock`) under `/run/nv-stx/`: the directory line's owner and the
/// socket's line with its continuation lines.
fn seam19_entry(socket: &str) -> (String, String) {
    let doc = read("PLANS/architecture/seams/SEAM-19-deployment-runtime.md");
    let run = doc
        .lines()
        .position(|l| l.starts_with("/run/nv-stx/ "))
        .expect("SEAM-19 §3.9 /run/nv-stx/");
    let lines: Vec<&str> = doc
        .lines()
        .skip(run + 1)
        .take_while(|l| l.starts_with(' '))
        .collect();
    let (dir, name) = socket.rsplit_once('/').expect("dir/name");
    let di = lines
        .iter()
        .position(|l| l.starts_with(&format!("  {dir}/ ")))
        .unwrap_or_else(|| panic!("SEAM-19 has no {dir}/ line"));
    let dir_owner = lines[di]
        .split_whitespace()
        .nth(1)
        .expect("directory owner")
        .to_string();
    let si = lines[di + 1..]
        .iter()
        .take_while(|l| l.starts_with("    "))
        .position(|l| l.trim_start().starts_with(&format!("{name} ")))
        .unwrap_or_else(|| panic!("SEAM-19 has no {socket} line"))
        + di
        + 1;
    // the socket line and its continuation lines (indented past the name column)
    let mut entry = lines[si].to_string();
    for l in &lines[si + 1..] {
        if l.starts_with("      ") && !l.trim().is_empty() && !l.trim_start().contains(".sock ") {
            entry.push(' ');
            entry.push_str(l.trim());
        } else {
            break;
        }
    }
    (dir_owner, entry)
}

/// `owner:group 0NNN` or a bare `0NNN` in a SEAM-19 entry.
fn seam19_spec(entry: &str) -> (Option<(String, String)>, u32) {
    let words: Vec<&str> = entry
        .split(|c: char| c.is_whitespace() || c == ',' || c == '(' || c == ')')
        .filter(|w| !w.is_empty())
        .collect();
    for (i, w) in words.iter().enumerate() {
        if let Some((o, g)) = w.split_once(':')
            && o.starts_with("nvstx-")
            && g.starts_with("nvstx-")
        {
            let m = words.get(i + 1).expect("mode after owner:group");
            return (
                Some((o.to_string(), g.to_string())),
                u32::from_str_radix(m, 8).expect("octal"),
            );
        }
    }
    let modes: Vec<u32> = words
        .iter()
        .filter(|w| {
            w.len() == 4 && w.starts_with('0') && w.bytes().all(|b| (b'0'..=b'7').contains(&b))
        })
        .map(|w| u32::from_str_radix(w, 8).expect("octal"))
        .collect();
    assert_eq!(modes.len(), 1, "one mode in {entry}");
    (None, modes[0])
}

fn unit_for(owner: &str) -> &'static str {
    match owner {
        "nvstx-agent" => "packaging/core/systemd/nv-stx-agent.service",
        other => panic!(
            "CT-NET-49 knows no unit for {other}; extend unit_for with the binding service's unit"
        ),
    }
}

fn unit_value(unit: &str, key: &str) -> String {
    let v: Vec<&str> = unit
        .lines()
        .filter_map(|l| l.strip_prefix(&format!("{key}=")))
        .collect();
    assert_eq!(v.len(), 1, "one {key}= line");
    v[0].split_whitespace().next().unwrap_or("").to_string()
}

#[test]
fn ct_net_49_local_socket_modes_agree_with_seam19_and_packaging() {
    let rows = seam12_rows();
    assert_eq!(rows.len(), 3, "§3.3.1 rows: {rows:?}");
    let sysusers = read("packaging/core/sysusers.d/nv-stx.conf");
    for r in &rows {
        // SEAM-12 INV-NET-40: never an "other" bit, never a group bit without a group
        assert_eq!(r.mode & 0o007, 0, "{r:?}");
        if r.group.is_none() {
            assert_eq!(r.mode & 0o070, 0, "{r:?}");
        }
        // the deployment-runtime seam's §3.9 states the same owner, group and mode
        let (dir_owner, entry) = seam19_entry(&r.socket);
        assert!(
            entry.contains(&format!("SEAM-12 {}", r.id)),
            "{entry} cites {}",
            r.id
        );
        let (og, mode) = seam19_spec(&entry);
        assert_eq!(mode, r.mode, "{}: SEAM-19 {entry}", r.socket);
        match (&og, &r.group) {
            (Some((o, g)), Some(rg)) => {
                assert_eq!(o, &r.owner, "{}", r.socket);
                assert_eq!(g, rg, "{}", r.socket);
            }
            (None, None) => assert_eq!(dir_owner, r.owner, "{}", r.socket),
            _ => panic!(
                "{}: SEAM-19 {entry} and SEAM-12 disagree on the group",
                r.socket
            ),
        }
        // the binding service runs as the owner, in a runtime directory others cannot write
        let unit = read(unit_for(&r.owner));
        assert_eq!(unit_value(&unit, "User"), r.owner);
        let (dir, _) = r.socket.rsplit_once('/').expect("dir");
        assert_eq!(
            unit_value(&unit, "RuntimeDirectory"),
            format!("nv-stx/{dir}")
        );
        let dmode =
            u32::from_str_radix(&unit_value(&unit, "RuntimeDirectoryMode"), 8).expect("octal");
        // the Binder's step 2 refuses a directory writable by its group or others (SEAM-12 §3.4 u2)
        assert_eq!(dmode & 0o022, 0, "RuntimeDirectoryMode {dmode:o}");
        // the owner is a member of the group, so chown needs no CAP_CHOWN (SEAM-19 §3.3)
        if let Some(g) = &r.group {
            assert!(
                sysusers.lines().any(|l| {
                    let w: Vec<&str> = l.split_whitespace().collect();
                    w.len() == 3 && w[0] == "m" && w[1] == r.owner && w[2] == g
                }),
                "sysusers.d has no `m {} {g}`",
                r.owner
            );
        }
    }
}

/// The parser is not vacuous: a SEAM-19 entry with another mode or group reads as that value.
#[test]
fn ct_net_49_parser_reads_what_seam19_says() {
    assert_eq!(
        seam19_spec(
            "mgmt.sock   local API, nvstx-agent:nvstx-admin 0660 (SEAM-12 0x0002): node routes"
        ),
        (Some(("nvstx-agent".into(), "nvstx-admin".into())), 0o660)
    );
    assert_eq!(
        seam19_spec("admin.sock   root-only (SEAM-17 §3.10.4; OD-DEP-13), 0600 (SEAM-12 0x0006)"),
        (None, 0o600)
    );
    assert_ne!(
        seam19_spec("recovery.sock (SEAM-12 0x0003), nvstx-agent:nvstx-recovery 0640").1,
        0o660
    );
}

/// Both halves of the directory rule against the shipped packaging (nv-stx's condition, 5 November 2026; SEAM-12 §3.4
/// u2). PRESERVE: a socket directory at the agent unit's own `RuntimeDirectoryMode=` under a 0755 runtime directory
/// (`/run/nv-stx`, SEAM-19 §3.9) binds every §3.3.1 row of that unit. DENY: the same directory at 0775 (group-writable),
/// and a 0757 runtime directory above it (other-writable ancestor), are refused and leave nothing behind. Unprivileged,
/// with the process's own primary gid standing in for the row's group (CT-NET-48 covers a foreign group).
#[cfg(target_os = "linux")]
#[test]
fn ct_net_49_shipped_runtime_directory_mode_binds_and_looser_ones_do_not() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use nv_stx_net::bind::{BindPlan, bind_unix};
    use nv_stx_net::error::NetError;
    use nv_stx_net::plane::NetworkPlane;
    use nv_stx_net::registry::{
        EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
    };

    let unit = read(unit_for("nvstx-agent"));
    let shipped =
        u32::from_str_radix(&unit_value(&unit, "RuntimeDirectoryMode"), 8).expect("octal");
    let set = |p: &std::path::Path, m: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("chmod")
    };
    // every directory under one top, removed at the end
    let top = std::env::temp_dir().join(format!("nvstx-ct-net-49-{}", std::process::id()));
    std::fs::create_dir_all(&top).expect("mkdir top");
    let mut n = 0;
    let mut fresh = |agent_mode: u32, rt_mode: u32| {
        n += 1;
        let rt = top.join(format!("{n}"));
        std::fs::create_dir_all(rt.join("agent")).expect("mkdir");
        set(&rt.join("agent"), agent_mode);
        set(&rt, rt_mode);
        rt
    };
    for r in seam12_rows() {
        let path: &'static str = Box::leak(r.socket.clone().into_boxed_str());
        let spec = ListenerSpec {
            id: ListenerId(u16::from_str_radix(r.id.trim_start_matches("0x"), 16).expect("id")),
            name: "ct-net-49",
            service: ServiceKind::Agent,
            plane: NetworkPlane::Local,
            transport: ListenerTransport::UnixStream,
            default_port: None,
            default_socket: Some(path),
            socket_mode: Some(r.mode),
            tls_policy: None,
            preauth: PreAuthClass::Local,
            enabled_when: EnableCondition::HostEnabled,
        };
        let plan = BindPlan::Unix { path };
        let probe = top.join("gid-probe");
        std::fs::write(&probe, b"x").expect("probe");
        let group = r
            .group
            .as_ref()
            .map(|_| std::fs::metadata(&probe).expect("meta").gid());

        let ok = fresh(shipped, 0o755);
        bind_unix(&spec, &plan, &ok, group).unwrap_or_else(|e| {
            panic!(
                "PRESERVE {} at RuntimeDirectoryMode={shipped:o}: {e:?}",
                r.id
            )
        });
        for (agent_mode, rt_mode) in [(0o775, 0o755), (shipped, 0o757)] {
            let rt = fresh(agent_mode, rt_mode);
            assert_eq!(
                bind_unix(&spec, &plan, &rt, group).unwrap_err(),
                NetError::SocketPathUnsafe,
                "{} agent/ {agent_mode:o} under {rt_mode:o}",
                r.id
            );
            assert!(std::fs::symlink_metadata(rt.join(path)).is_err());
        }
    }
    // every directory here keeps the owner's rwx, so the tree removes as is
    std::fs::remove_dir_all(&top).expect("cleanup");
}
