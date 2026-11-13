//! `kms-client-canary`: the client half of the induced-core-dump canary check (SEAM-15 CT-KEY-19, INV-KEY-12;
//! OD-KEY-07 interim ruling (b)), the method SEAM-22 CT-KMS-30 used for the KMS's arena
//! (`evidence/runs/ct-kms-30-fsp01-20261109/`, `tools/kms-card-run/ct-kms-30.sh`). Test tooling built off card, never
//! packaged (SEAM-01 INV-WS-50).
//!
//! - `canary-hold --arena-canary-fd A --heap-canary-fd H`: reads two 32-byte canaries from inherited descriptors (via
//!   `/dev/fd/N`, never argv), puts the first straight into a slot of `nv_stx_kms_client::secret::DekArena` (the
//!   client's locked `MADV_DONTDUMP` arena; the read goes into the slot, so no other copy of it is made in this
//!   process) and keeps the second in ordinary heap, prints `ready pid=<pid>` and blocks until killed. A core dump
//!   taken meanwhile is then scanned with `kms-feasibility scan`: the heap canary must be in it (the dump is real),
//!   the arena canary must not be (SEAM-15 INV-KEY-12).
//!
//! Exit 2 for a refusal (bad arguments, a canary that is not 32 bytes, equal canaries, an arena that cannot be locked
//! or excluded from dumps: never an unlocked fallback). No BlueField path or fact is assumed.

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a command-line tool reports on stdout/stderr (SEAM-01 §3.11)

use std::fs::File;
use std::io::{self, Read};
use std::process::ExitCode;

use nv_stx_kms_client::secret::{DEK_LEN, DekArena, SecretSlot};

/// The canary length `ct-kms-30.sh` writes (`head -c 32 /dev/urandom`), one DEK slot.
const CANARY_LEN: usize = DEK_LEN;

/// Exit status of a refusal.
const EXIT_REFUSED: u8 = 2;

const USAGE: &str = "usage: kms-client-canary canary-hold --arena-canary-fd A --heap-canary-fd H";

fn main() -> ExitCode {
    // `args_os`, so a non-UTF-8 argument is refused rather than panicking.
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect()
    {
        Ok(a) => a,
        Err(_) => {
            eprintln!("kms-client-canary: arguments must be UTF-8");
            return ExitCode::from(EXIT_REFUSED);
        }
    };
    match args.split_first() {
        Some((cmd, rest)) if cmd == "canary-hold" => ExitCode::from(cmd_canary_hold(rest)),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(EXIT_REFUSED)
        }
    }
}

/// Parsed arguments: `(name, value)` options and positional arguments.
type Parsed = (Vec<(String, String)>, Vec<String>);

/// `--name value` / `--name=value` options; anything else is a positional argument.
fn parse(args: &[String]) -> Result<Parsed, String> {
    let mut opts = Vec::new();
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            if let Some((n, v)) = name.split_once('=') {
                opts.push((n.to_owned(), v.to_owned()));
            } else {
                let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
                opts.push((name.to_owned(), v.clone()));
            }
        } else {
            pos.push(a.clone());
        }
    }
    Ok((opts, pos))
}

/// The one value of option `name`; refused when given twice.
fn one<'a>(opts: &'a [(String, String)], name: &str) -> Result<Option<&'a str>, String> {
    let mut found = opts.iter().filter(|(n, _)| n == name);
    let first = found.next().map(|(_, v)| v.as_str());
    if found.next().is_some() {
        return Err(format!("--{name} given twice"));
    }
    Ok(first)
}

/// Opens inherited descriptor `fd` through `/dev/fd/N` (no `unsafe`).
fn open_fd(fd: &str) -> Result<File, String> {
    let n: u32 = fd
        .parse()
        .map_err(|_| format!("descriptor `{fd}` is not a number"))?;
    File::open(format!("/dev/fd/{n}")).map_err(|e| format!("descriptor {n}: {e}"))
}

/// Reads exactly [`CANARY_LEN`] bytes from `f` into `buf`, then checks the input ends there. A longer input is refused;
/// its extra byte lands in a one-byte stack buffer that is cleared before returning.
fn read_exactly(f: &mut File, buf: &mut [u8]) -> Result<(), String> {
    f.read_exact(buf)
        .map_err(|e| format!("canary shorter than {CANARY_LEN} bytes or unreadable: {e}"))?;
    let mut extra = [0u8; 1];
    let more = f
        .read(&mut extra)
        .map_err(|e| format!("canary unreadable: {e}"))?;
    extra[0] = 0;
    std::hint::black_box(&extra);
    if more != 0 {
        return Err(format!("canary longer than {CANARY_LEN} bytes"));
    }
    Ok(())
}

/// What `canary-hold` keeps while it blocks: the arena canary in a slot of the client's locked `MADV_DONTDUMP` arena,
/// and the heap canary in ordinary heap memory.
struct Held {
    slot: SecretSlot,
    heap: Vec<u8>,
    _arena: DekArena,
}

/// Reads both canaries from their descriptors and places them (module doc, `canary-hold`).
fn canary_hold_setup(args: &[String]) -> Result<Held, String> {
    let (opts, pos) = parse(args)?;
    if let Some((n, _)) = opts
        .iter()
        .find(|(n, _)| n != "arena-canary-fd" && n != "heap-canary-fd")
    {
        return Err(format!("unknown option --{n}"));
    }
    if !pos.is_empty() {
        return Err("canary-hold takes no positional arguments".to_owned());
    }
    let arena_fd = one(&opts, "arena-canary-fd")?.ok_or("--arena-canary-fd is required")?;
    let heap_fd = one(&opts, "heap-canary-fd")?.ok_or("--heap-canary-fd is required")?;
    if arena_fd == heap_fd {
        return Err("the two canaries need two descriptors".to_owned());
    }
    // SEAM-15 INV-KEY-12: the client's arena is locked and excluded from dumps, or there is no arena (no fallback)
    let arena = DekArena::new(1).map_err(|e| e.to_string())?;
    let mut slot = arena.alloc().map_err(|e| e.to_string())?;
    // ordinary memory on purpose: the dump must show this one (the falsification half)
    let mut heap = vec![0u8; CANARY_LEN];
    read_exactly(&mut open_fd(heap_fd)?, &mut heap)?;
    // the arena canary goes from the descriptor straight into the slot: its only copy in this process
    let mut af = open_fd(arena_fd)?;
    slot.fill(|b| read_exactly(&mut af, b))
        .ok_or("arena slot unavailable")??;
    // equal canaries make the scan unattributable (a heap hit would also read as an arena leak)
    if slot.expose(|b| b == heap.as_slice()).unwrap_or(true) {
        return Err("the two canaries must differ, or a dump hit cannot be attributed".to_owned());
    }
    Ok(Held {
        slot,
        heap,
        _arena: arena,
    })
}

/// Blocks until the process is killed, keeping both canaries live.
fn hold_forever(held: Held) -> ! {
    loop {
        std::hint::black_box(&held.heap);
        let _ = held.slot.expose(|b| std::hint::black_box(b.len()));
        std::thread::park();
    }
}

fn cmd_canary_hold(args: &[String]) -> u8 {
    match canary_hold_setup(args) {
        Ok(held) => {
            println!("ready pid={}", std::process::id());
            let _ = io::Write::flush(&mut io::stdout());
            hold_forever(held)
        }
        Err(e) => {
            eprintln!("kms-client-canary canary-hold: {e}");
            EXIT_REFUSED
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::path::PathBuf;

    /// A private scratch directory removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            use std::os::unix::fs::DirBuilderExt;
            let p = std::env::temp_dir().join(format!(
                "kms-client-canary-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            TempDir(p)
        }
        fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let p = self.0.join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The VmFlags words of the `/proc/self/smaps` entry that contains `addr`.
    fn vm_flags(addr: usize) -> Vec<String> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut inside = false;
        for line in smaps.lines() {
            if let Some((range, _)) = line.split_once(' ')
                && let Some((a, b)) = range.split_once('-')
                && let (Ok(s), Ok(e)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16))
            {
                inside = s <= addr && addr < e;
                continue;
            }
            if inside && let Some(flags) = line.strip_prefix("VmFlags:") {
                return flags.split_whitespace().map(str::to_owned).collect();
            }
        }
        panic!("{addr:#x} is in no smaps entry");
    }

    /// SEAM-15 CT-KEY-19's hook, ALLOW: `canary-hold` puts the arena canary, byte for byte, in a `DekArena` slot the
    /// kernel reports locked (`lo`) and excluded from core dumps (`dd`), and keeps the heap canary in memory a dump
    /// includes (no `dd`), so a dump of the held process can show the one and must not show the other. The slot's
    /// `Debug` shows no canary byte.
    #[test]
    fn ct_key_19_canary_hold_places_the_arena_canary_undumpable_and_the_heap_canary_dumpable() {
        let d = TempDir::new("hold");
        let (arena_c, heap_c) = ([0xA5u8; CANARY_LEN], [0x5Au8; CANARY_LEN]);
        let fa = File::open(d.file("arena", &arena_c)).unwrap();
        let fh = File::open(d.file("heap", &heap_c)).unwrap();
        let args: Vec<String> = [
            "--arena-canary-fd",
            &fa.as_raw_fd().to_string(),
            "--heap-canary-fd",
            &fh.as_raw_fd().to_string(),
        ]
        .map(str::to_owned)
        .to_vec();
        let held = canary_hold_setup(&args).unwrap();
        let (equal, at) = held
            .slot
            .expose(|b| (b == arena_c, b.as_ptr().addr()))
            .unwrap();
        assert!(equal, "the arena slot holds the arena canary");
        let flags = vm_flags(at);
        assert!(
            flags.iter().any(|f| f == "lo"),
            "arena canary not locked: {flags:?}"
        );
        assert!(
            flags.iter().any(|f| f == "dd"),
            "arena canary dumpable: {flags:?}"
        );
        assert_eq!(held.heap, heap_c, "the heap canary as read");
        let heap_flags = vm_flags(held.heap.as_ptr().addr());
        assert!(
            !heap_flags.iter().any(|f| f == "dd"),
            "the heap canary must be dumpable (the falsification half): {heap_flags:?}"
        );
        let dbg = format!("{:?}", held.slot);
        assert_eq!(dbg, "SecretSlot(<redacted>)");
    }

    /// SEAM-15 CT-KEY-19's hook, DENY: a canary of 31 or 33 bytes, one descriptor for both canaries, equal canaries, a
    /// missing descriptor, an unknown option and a positional argument are each refused before anything is held;
    /// PRESERVE: two good descriptors on the same files are held.
    #[test]
    fn ct_key_19_canary_hold_refuses_a_bad_canary_or_bad_arguments() {
        let d = TempDir::new("deny");
        let ok = File::open(d.file("ok", &[1u8; CANARY_LEN])).unwrap();
        let short = File::open(d.file("short", &[1u8; CANARY_LEN - 1])).unwrap();
        let long = File::open(d.file("long", &[1u8; CANARY_LEN + 1])).unwrap();
        let ok2 = File::open(d.file("ok2", &[2u8; CANARY_LEN])).unwrap();
        let same = File::open(d.file("same", &[1u8; CANARY_LEN])).unwrap();
        let fd = |f: &File| f.as_raw_fd().to_string();
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<String>>();
        for (case, args) in [
            (
                "short arena",
                a(&[
                    "--arena-canary-fd",
                    &fd(&short),
                    "--heap-canary-fd",
                    &fd(&ok2),
                ]),
            ),
            (
                "long heap",
                a(&[
                    "--arena-canary-fd",
                    &fd(&ok),
                    "--heap-canary-fd",
                    &fd(&long),
                ]),
            ),
            (
                "one fd",
                a(&["--arena-canary-fd", &fd(&ok), "--heap-canary-fd", &fd(&ok)]),
            ),
            (
                "equal canaries",
                a(&[
                    "--arena-canary-fd",
                    &fd(&ok),
                    "--heap-canary-fd",
                    &fd(&same),
                ]),
            ),
            ("no heap fd", a(&["--arena-canary-fd", &fd(&ok)])),
            (
                "unknown option",
                a(&[
                    "--arena-canary-fd",
                    &fd(&ok),
                    "--heap-canary-fd",
                    &fd(&ok2),
                    "--x",
                    "1",
                ]),
            ),
            (
                "positional",
                a(&[
                    "--arena-canary-fd",
                    &fd(&ok),
                    "--heap-canary-fd",
                    &fd(&ok2),
                    "p",
                ]),
            ),
            (
                "not a number",
                a(&["--arena-canary-fd", "x", "--heap-canary-fd", &fd(&ok2)]),
            ),
        ] {
            assert!(canary_hold_setup(&args).is_err(), "DENY {case}");
        }
        // PRESERVE on fresh descriptors of the same files: /dev/fd/N reopens at offset 0
        assert!(
            canary_hold_setup(&a(&[
                "--arena-canary-fd",
                &fd(&ok),
                "--heap-canary-fd",
                &fd(&ok2),
            ]))
            .is_ok(),
            "PRESERVE: two good, different canaries are held"
        );
    }
}
