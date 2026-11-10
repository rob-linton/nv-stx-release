//! `nv-stx-kms backup verify --in BUNDLE --ausk-public PUBKEY` (S4.14 slice 1; SEAM-22 §3.21, method F35).
//!
//! Verifies a `KmsBackupBundle v1` with `nv-stx-kms-core::backup::verify_bundle`: the bundle file and the pinned AuSK
//! public key file (the 97-byte SEC1 P-384 point genesis publishes) only. It takes no share and no ARR, and needs no
//! live KMS, state store, S3, TiKV or console; there is no flag that could carry a share (SEAM-22 INV-KMS-13).
//!
//! One result line on stdout:
//!
//! - `backup verify authority=<hex> backup_id=<hex> recovery_generation=<n> sections=<n>
//!   signatures=ecdsa-p384-sha384 verdict=VERIFIED`, exit [`EXIT_VERIFIED`];
//! - `backup verify verdict=REFUSED reason=<kind>`, exit [`EXIT_REFUSED`], with the refusal's detail on stderr.
//!
//! A usage error exits [`EXIT_USAGE`] (sysexits `EX_USAGE`); an input file that cannot be read exits
//! [`EXIT_UNREADABLE`] (`EX_CONFIG`), so a refused bundle is never confused with a missing one.
//!
//! `nv-stx-kms backup export --state DIR --out FILE --share-fd N [--share-fd N ...]` (S4.14 slice 2; SEAM-22 §3.21)
//! writes a `KmsBackupBundle v1` of the state store in `DIR` with `nv-stx-kms-core::backup::export::export_bundle`:
//!
//! - **Shares** (SEAM-22 INV-KMS-13) are read only from the inherited descriptors named by `--share-fd`, each read as
//!   it is (kms-core `read_share_fds`, which owns the exec protocol; never a reopen of `/dev/fd/N`, which would
//!   re-check the target's permissions and refuse an officer's 0600 file or pipe to the service uid) straight into a
//!   locked arena slot, each number at most once per process; never from an argument, the environment or a path. A share-looking argument (a run of 64
//!   or more hex digits) or any other flag is a usage error, refused before any descriptor is read. Descriptors 0, 1
//!   and 2 are refused; one descriptor is named once.
//! - **State**: `serve`'s layout, the store below `DIR/state` and `DIR/unseal/manifest.v1` (SEAM-22 §3.14), opened
//!   read-only. The AuSK the bundle is
//!   signed with, and verifies under, is the store's own (no `--ausk-public`: the trust chain starts at the shares).
//! - **Output**: built in full in memory, then written to a temporary file (`O_EXCL`, 0600) in `FILE`'s directory,
//!   fsynced and hard-linked to `FILE` (never replacing a file), the temporary removed and the directory fsynced. A
//!   refusal writes nothing: no `FILE` and no temporary.
//!
//! `nv-stx-kms backup restore --in BUNDLE --ausk-public PUBKEY --state DIR --ausk-public-out FILE --share-fd N
//! [--share-fd N ...]` (S4.14 slice 3; SEAM-22 §3.21 R3) rebuilds the bundle's authority into the empty state directory
//! `DIR` with `nv-stx-kms-core::backup::restore::restore_bundle`: the bundle verifies under the pinned `PUBKEY`, the
//! shares (the same descriptor rules as `export`) rebuild ARR, and `DIR/state` and `DIR/unseal/manifest.v1` are written
//! at the next authority epoch under a new member ID, with a new AuSK whose public key is published at `FILE` (never
//! replacing a file). A `DIR` that already holds a store or a manifest is refused. Layout 1 restores no namespace: each
//! version the bundle names is one `lost_version` line on stderr. One stdout line: `backup restore authority=<hex>
//! epoch=<n> member=<hex> signer=<hex> revocation_floor=<n> namespaces=<n> lost_versions=<n>
//! rejected_shares=<x,...|none> verdict=RESTORED` (exit 0), or `backup restore verdict=REFUSED reason=<kind>` (exit 1,
//! `RestoreRefusalKind`); 64 usage, 78 unreadable input or an existing `--ausk-public-out`, 70 a local failure.
//!
//! One stdout line: `backup export authority=<hex> backup_id=<hex> recovery_generation=<n> sections=<n>
//! signer=<hex> rejected_shares=<x,...|none> signatures=ecdsa-p384-sha384 verdict=EXPORTED` (exit 0), or
//! `backup export verdict=REFUSED reason=<kind>` (exit 1, the kinds of `ExportRefusalKind`: a wrong, corrupted,
//! foreign, repeated or missing share, an ARR that does not match `arr_commitment`, a store that was never created, a
//! refused store). Exit 64 usage; 78 an unreadable state directory, manifest or descriptor, or an `--out` that exists
//! or cannot be written; 70 a local failure (no locked memory, the clock). There is no management-API export route.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::SystemRandom;
use nv_stx_kms_core::backup::export::{
    ExportRefusal, ExportRefusalKind, ExportRequest, ExportedBundle, export_bundle, read_share_fds,
    share_arena,
};
use nv_stx_kms_core::backup::restore::{
    RestoreRefusal, RestoreRefusalKind, RestoreRequest, Restored, STATE_SUBDIR, restore_bundle,
};
use nv_stx_kms_core::backup::{BUNDLE_MAX, verify_bundle};
use nv_stx_kms_core::hierarchy::Id16;
use nv_stx_kms_core::seal::manifest::ReleaseFloor;
use nv_stx_kms_core::seal::shamir::MAX_SHARES;
use nv_stx_kms_core::secret_memory::SecretSlot;
use nv_stx_locks::TimeQuality;

/// The bundle verified.
pub(crate) const EXIT_VERIFIED: u8 = 0;
/// The bundle was exported.
pub(crate) const EXIT_EXPORTED: u8 = 0;
/// The bundle was read and refused.
pub(crate) const EXIT_REFUSED: u8 = 1;
/// A local failure (no locked memory, the clock).
pub(crate) const EXIT_INTERNAL: u8 = 70;
/// Bad arguments; nothing was read.
pub(crate) const EXIT_USAGE: u8 = 64;
/// The bundle or the key file could not be read.
pub(crate) const EXIT_UNREADABLE: u8 = 78;

/// Largest AuSK public-key file read (the key is 97 bytes; anything longer is refused by the verification).
const PUBLIC_KEY_MAX: u64 = 4096;
/// Largest unseal manifest read.
const MANIFEST_MAX: u64 = 1 << 20;
/// This binary's SEAM-19 artifact name: the manifest's and the store's release floor must name it.
const ARTIFACT: &str = "nv-stx-kms";
/// A run of this many hex digits in an argument is a share (66 hex digits) or another secret, never a path.
const SECRET_HEX_RUN: usize = 64;

const USAGE: &str = "usage: nv-stx-kms backup verify --in BUNDLE --ausk-public PUBKEY\n       \
                     nv-stx-kms backup export --state DIR --out FILE --share-fd N [--share-fd N ...]\n       \
                     nv-stx-kms backup restore --in BUNDLE --ausk-public PUBKEY --state DIR --ausk-public-out FILE \
                     --share-fd N [--share-fd N ...]";

/// Runs `backup ...` and returns its exit status; `None` when the first argument is not `backup`, which leaves the
/// invocation to the skeleton.
pub(crate) fn dispatch(args: &[OsString]) -> Option<u8> {
    let (first, rest) = args.split_first()?;
    if first.to_str() != Some("backup") {
        return None;
    }
    Some(match rest.split_first() {
        Some((verb, flags)) if verb.to_str() == Some("verify") => match parse_verify(flags) {
            Ok((bundle, public)) => verify(Path::new(&bundle), Path::new(&public)),
            Err(e) => usage(&e),
        },
        Some((verb, flags)) if verb.to_str() == Some("export") => match parse_export(flags) {
            Ok(a) => export(&a),
            Err(e) => usage(&e),
        },
        Some((verb, flags)) if verb.to_str() == Some("restore") => match parse_restore(flags) {
            Ok(a) => restore(&a),
            Err(e) => usage(&e),
        },
        _ => usage("backup takes the verb verify, export or restore"),
    })
}

/// `export`'s parsed arguments: paths and descriptor numbers only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExportArgs {
    pub(crate) state: PathBuf,
    pub(crate) out: PathBuf,
    pub(crate) share_fds: Vec<i32>,
}

/// Whether `arg` holds a run of [`SECRET_HEX_RUN`] or more hex digits.
fn share_looking(arg: &OsStr) -> bool {
    let mut run = 0usize;
    for b in arg.as_encoded_bytes() {
        run = if b.is_ascii_hexdigit() {
            run.saturating_add(1)
        } else {
            0
        };
        if run >= SECRET_HEX_RUN {
            return true;
        }
    }
    false
}

/// The path flags `names` once each and `--share-fd N` 1..=16 times; nothing else. Returns the paths in `names` order.
fn parse_paths_and_fds(
    flags: &[OsString],
    names: &[&'static str],
) -> Result<(Vec<PathBuf>, Vec<i32>), String> {
    // SEAM-22 INV-KMS-13: a share never arrives as an argument; one that looks like it is refused before anything
    // else, so it is never parsed, echoed or used.
    if flags.iter().any(|f| share_looking(f)) {
        return Err(
            "an argument looks like a share or a key: shares are read only from --share-fd descriptors".to_owned(),
        );
    }
    let mut paths: Vec<Option<PathBuf>> = vec![None; names.len()];
    let mut share_fds: Vec<i32> = Vec::new();
    let mut it = flags.iter();
    while let Some(flag) = it.next() {
        let name = flag.to_str().unwrap_or_default();
        let at = names.iter().position(|n| *n == name);
        if at.is_none() && name != "--share-fd" {
            return Err(format!("unknown argument {}", flag.to_string_lossy()));
        }
        let value = it.next().ok_or_else(|| format!("{name} needs a value"))?;
        if let Some(i) = at {
            let slot = paths.get_mut(i).ok_or("flag index")?;
            if slot.replace(PathBuf::from(value)).is_some() {
                return Err(format!("{name} given twice"));
            }
            continue;
        }
        let v = value.to_str().unwrap_or_default();
        let canonical = !v.is_empty()
            && v.bytes().all(|b| b.is_ascii_digit())
            && (v == "0" || !v.starts_with('0'));
        let fd: i32 = canonical.then(|| v.parse().ok()).flatten().ok_or_else(|| {
            format!(
                "--share-fd {}: not a descriptor number",
                value.to_string_lossy()
            )
        })?;
        if fd <= 2 {
            return Err(format!(
                "--share-fd {fd}: stdin, stdout and stderr never carry a share"
            ));
        }
        if share_fds.contains(&fd) {
            return Err(format!("--share-fd {fd} given twice"));
        }
        share_fds.push(fd);
    }
    if share_fds.is_empty() {
        return Err("--share-fd is required (one per officer share)".to_owned());
    }
    if share_fds.len() > usize::from(MAX_SHARES) {
        return Err(format!("at most {MAX_SHARES} --share-fd"));
    }
    let paths = paths
        .into_iter()
        .zip(names)
        .map(|(p, n)| p.ok_or_else(|| format!("{n} is required")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((paths, share_fds))
}

/// `--state DIR --out FILE` once each and `--share-fd N` 1..=16 times; nothing else.
pub(crate) fn parse_export(flags: &[OsString]) -> Result<ExportArgs, String> {
    let (paths, share_fds) = parse_paths_and_fds(flags, &["--state", "--out"])?;
    let [state, out] = <[PathBuf; 2]>::try_from(paths).map_err(|_| "flags")?;
    if out.file_name().is_none() {
        return Err("--out must name a file".to_owned());
    }
    Ok(ExportArgs {
        state,
        out,
        share_fds,
    })
}

/// `restore`'s parsed arguments: paths and descriptor numbers only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestoreArgs {
    pub(crate) bundle: PathBuf,
    pub(crate) ausk_public: PathBuf,
    pub(crate) state: PathBuf,
    pub(crate) ausk_public_out: PathBuf,
    pub(crate) share_fds: Vec<i32>,
}

/// `--in BUNDLE --ausk-public PUBKEY --state DIR --ausk-public-out FILE` once each and `--share-fd N` 1..=16 times.
pub(crate) fn parse_restore(flags: &[OsString]) -> Result<RestoreArgs, String> {
    let (paths, share_fds) = parse_paths_and_fds(
        flags,
        &["--in", "--ausk-public", "--state", "--ausk-public-out"],
    )?;
    let [bundle, ausk_public, state, ausk_public_out] =
        <[PathBuf; 4]>::try_from(paths).map_err(|_| "flags")?;
    if ausk_public_out.file_name().is_none() {
        return Err("--ausk-public-out must name a file".to_owned());
    }
    Ok(RestoreArgs {
        bundle,
        ausk_public,
        state,
        ausk_public_out,
        share_fds,
    })
}

/// The directory `--out` is published in (`.` for a bare file name).
fn out_dir(out: &Path) -> PathBuf {
    match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn export(a: &ExportArgs) -> u8 {
    let fail = |code: u8, what: &str| {
        diagnostic(&format!("nv-stx-kms backup export: {what}"));
        code
    };
    // Nothing is read before the output is known to be publishable: an existing file is never replaced.
    if fs::symlink_metadata(&a.out).is_ok() {
        return fail(
            EXIT_UNREADABLE,
            &format!(
                "--out {} exists; export never replaces a file",
                a.out.display()
            ),
        );
    }
    let dir = out_dir(&a.out);
    if !fs::metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return fail(
            EXIT_UNREADABLE,
            &format!("--out: {} is not a directory", dir.display()),
        );
    }
    if !fs::metadata(&a.state).is_ok_and(|m| m.is_dir()) {
        return fail(
            EXIT_UNREADABLE,
            &format!("--state {} is not a readable directory", a.state.display()),
        );
    }
    let manifest_path = a.state.join("unseal").join("manifest.v1");
    let manifest = match read_capped(&manifest_path, MANIFEST_MAX) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return refused(&ExportRefusal::new(
                ExportRefusalKind::Uninitialized,
                "no unseal manifest: genesis never ran in this state directory",
            ));
        }
        Err(e) => {
            return fail(
                EXIT_UNREADABLE,
                &format!("{}: {e}", manifest_path.display()),
            );
        }
    };
    let arena = match share_arena() {
        Ok(arena) => arena,
        Err(e) => return refused(&e),
    };
    // SEAM-22 INV-KMS-13: the shares come only from the argv-named inherited descriptors, each read once as it is
    // (never reopened, so another uid's 0600 file or pipe reads) straight into locked memory. This CLI is
    // single-threaded and holds no descriptor of its own here (the manifest file above is already closed): the exec
    // protocol `read_share_fds` documents.
    let shares: Vec<SecretSlot> = match read_share_fds(&arena, &a.share_fds) {
        Ok(shares) => shares,
        Err(e) => return refused(&e),
    };
    let created_at = match crate::session::wall_clock_ms() {
        Ok(t) => t,
        Err(e) => return fail(EXIT_INTERNAL, &e),
    };
    let software = ReleaseFloor {
        artifact_name: ARTIFACT.to_owned(),
        security_version: crate::serve::SECURITY_VERSION,
    };
    // `serve`'s layout: the store below `<state>/state`, the manifest at `<state>/unseal/manifest.v1`
    let store_dir = a.state.join(STATE_SUBDIR);
    let req = ExportRequest {
        state_dir: &store_dir,
        manifest: &manifest,
        software: &software,
        created_at,
        // The wall clock, labelled unqualified: this command has no SEAM-06 time source.
        time_quality: TimeQuality::Unqualified,
    };
    let bundle = match export_bundle(&req, &shares, &SystemRandom::new()) {
        Ok(b) => b,
        Err(e) => return refused(&e),
    };
    drop(shares);
    if let Err(e) = publish_no_clobber(&a.out, &dir, &bundle.bytes) {
        return fail(EXIT_UNREADABLE, &format!("--out {}: {e}", a.out.display()));
    }
    report(&exported_line(&bundle));
    EXIT_EXPORTED
}

fn restore(a: &RestoreArgs) -> u8 {
    let fail = |code: u8, what: &str| {
        diagnostic(&format!("nv-stx-kms backup restore: {what}"));
        code
    };
    // Nothing is read before the AuSK output is known to be publishable: an existing file is never replaced.
    if fs::symlink_metadata(&a.ausk_public_out).is_ok() {
        return fail(
            EXIT_UNREADABLE,
            &format!(
                "--ausk-public-out {} exists; restore never replaces a file",
                a.ausk_public_out.display()
            ),
        );
    }
    let out_dir = out_dir(&a.ausk_public_out);
    if !fs::metadata(&out_dir).is_ok_and(|m| m.is_dir()) {
        return fail(
            EXIT_UNREADABLE,
            &format!(
                "--ausk-public-out: {} is not a directory",
                out_dir.display()
            ),
        );
    }
    let public = match read_capped(&a.ausk_public, PUBLIC_KEY_MAX) {
        Ok(p) => p,
        Err(e) => {
            return fail(
                EXIT_UNREADABLE,
                &format!("--ausk-public {}: {e}", a.ausk_public.display()),
            );
        }
    };
    let bundle = match read_capped(&a.bundle, BUNDLE_MAX) {
        Ok(b) => b,
        Err(e) => {
            return fail(
                EXIT_UNREADABLE,
                &format!("--in {}: {e}", a.bundle.display()),
            );
        }
    };
    let arena = match share_arena() {
        Ok(arena) => arena,
        Err(e) => return fail(EXIT_INTERNAL, &e.to_string()),
    };
    // SEAM-22 INV-KMS-13: the shares come only from the argv-named inherited descriptors (export's exec protocol;
    // the two files above are already closed)
    let shares: Vec<SecretSlot> = match read_share_fds(&arena, &a.share_fds) {
        Ok(shares) => shares,
        Err(e) => return restore_refused(&RestoreRefusal::from(e)),
    };
    let now = match crate::session::restore_now() {
        Ok(t) => t,
        Err(e) => return fail(EXIT_INTERNAL, &e),
    };
    let software = ReleaseFloor {
        artifact_name: ARTIFACT.to_owned(),
        security_version: crate::serve::SECURITY_VERSION,
    };
    let req = RestoreRequest {
        bundle: &bundle,
        ausk_public: &public,
        state_dir: &a.state,
        software: &software,
        now,
    };
    let r = match restore_bundle(&req, &shares, &SystemRandom::new()) {
        Ok(r) => r,
        Err(e) => return restore_refused(&e),
    };
    drop(shares);
    // R3: uncovered versions are reported, never silently dropped (layout 1 carries no version material)
    for l in &r.lost_versions {
        diagnostic(&format!(
            "nv-stx-kms backup restore: lost_version tenant={} namespace={} key={} version={} state={}",
            hex16(&l.tenant_id),
            hex16(&l.namespace_id),
            hex16(&l.key_id),
            l.version,
            l.state
        ));
    }
    let line = restored_line(&r);
    if let Err(e) = publish_no_clobber(&a.ausk_public_out, &out_dir, &r.ausk_public) {
        // the member is restored; the operator still gets the key's identity on stdout
        report(&line);
        return fail(
            EXIT_UNREADABLE,
            &format!("--ausk-public-out {}: {e}", a.ausk_public_out.display()),
        );
    }
    report(&line);
    EXIT_EXPORTED
}

fn restored_line(r: &Restored) -> String {
    let rejected = if r.rejected_shares.is_empty() {
        "none".to_owned()
    } else {
        r.rejected_shares
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "backup restore authority={} epoch={} member={} signer={} revocation_floor={} namespaces={} \
         lost_versions={} rejected_shares={rejected} verdict=RESTORED",
        hex16(&r.authority_id),
        r.epoch,
        hex16(&r.member_id),
        hex16(&r.ausk_key_id),
        r.revocation_floor,
        r.namespaces,
        r.lost_versions.len(),
    )
}

/// Prints a restore refusal (exit 1), or the diagnostic of an unreadable input (78) or a local failure (70).
fn restore_refused(e: &RestoreRefusal) -> u8 {
    match e.kind() {
        RestoreRefusalKind::Unreadable => {
            diagnostic(&format!("nv-stx-kms backup restore: {e}"));
            EXIT_UNREADABLE
        }
        RestoreRefusalKind::Internal => {
            diagnostic(&format!("nv-stx-kms backup restore: {e}"));
            EXIT_INTERNAL
        }
        kind => {
            report(&format!(
                "backup restore verdict=REFUSED reason={}",
                kind.as_str()
            ));
            // The refusal detail carries no share, ARR, SEK or AuSK byte (RestoreRefusal).
            diagnostic(&format!("nv-stx-kms backup restore: {e}"));
            EXIT_REFUSED
        }
    }
}

fn exported_line(b: &ExportedBundle) -> String {
    let rejected = if b.rejected_shares.is_empty() {
        "none".to_owned()
    } else {
        b.rejected_shares
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "backup export authority={} backup_id={} recovery_generation={} sections={} signer={} \
         rejected_shares={rejected} signatures=ecdsa-p384-sha384 verdict=EXPORTED",
        hex16(&b.header.authority_id),
        hex16(&b.header.backup_id),
        b.header.recovery_generation,
        b.header.sections.len(),
        hex16(&b.ausk_key_id),
    )
}

/// Prints a refusal (exit 1), or the diagnostic of an unreadable input (78) or a local failure (70).
fn refused(e: &ExportRefusal) -> u8 {
    match e.kind() {
        ExportRefusalKind::Unreadable => {
            diagnostic(&format!("nv-stx-kms backup export: {e}"));
            EXIT_UNREADABLE
        }
        ExportRefusalKind::Internal => {
            diagnostic(&format!("nv-stx-kms backup export: {e}"));
            EXIT_INTERNAL
        }
        kind => {
            report(&format!(
                "backup export verdict=REFUSED reason={}",
                kind.as_str()
            ));
            // The refusal detail carries no share, ARR, SEK or AuSK byte (ExportRefusal).
            diagnostic(&format!("nv-stx-kms backup export: {e}"));
            EXIT_REFUSED
        }
    }
}

/// Publishes `bytes` at `path` in `dir` atomically and durably, never replacing a file: a temporary file in the same
/// directory (`O_EXCL`, 0600), fsynced, hard-linked to `path` (which fails if it exists), the temporary removed, the
/// directory fsynced. On any failure the temporary is removed.
fn publish_no_clobber(path: &Path, dir: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "no file name"))?;
    let mut tmp_name = OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".export-{}.tmp", std::process::id()));
    let tmp = dir.join(tmp_name);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    let linked = written.and_then(|()| fs::hard_link(&tmp, path));
    let removed = fs::remove_file(&tmp);
    linked?;
    removed?;
    File::open(dir)?.sync_all()
}

/// `--in BUNDLE --ausk-public PUBKEY`, each exactly once, nothing else.
fn parse_verify(flags: &[OsString]) -> Result<(OsString, OsString), String> {
    let (mut bundle, mut public) = (None, None);
    let mut it = flags.iter();
    while let Some(flag) = it.next() {
        let slot = match flag.to_str() {
            Some("--in") => &mut bundle,
            Some("--ausk-public") => &mut public,
            _ => return Err(format!("unknown argument {}", flag.to_string_lossy())),
        };
        let value = it
            .next()
            .ok_or_else(|| format!("{} needs a value", flag.to_string_lossy()))?;
        if slot.replace(value.clone()).is_some() {
            return Err(format!("{} given twice", flag.to_string_lossy()));
        }
    }
    match (bundle, public) {
        (Some(b), Some(p)) => Ok((b, p)),
        (None, _) => Err("--in is required".to_owned()),
        (_, None) => Err("--ausk-public is required".to_owned()),
    }
}

/// Reads at most `max + 1` bytes, so an oversized file reaches the verification and is refused there.
fn read_capped(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    File::open(path)?
        .take(max.saturating_add(1))
        .read_to_end(&mut raw)?;
    Ok(raw)
}

fn verify(bundle: &Path, public: &Path) -> u8 {
    let public = match read_capped(public, PUBLIC_KEY_MAX) {
        Ok(p) => p,
        Err(e) => return unreadable("--ausk-public", public, &e),
    };
    let bytes = match read_capped(bundle, BUNDLE_MAX) {
        Ok(b) => b,
        Err(e) => return unreadable("--in", bundle, &e),
    };
    match verify_bundle(&bytes, &public) {
        Ok(v) => {
            report(&format!(
                "backup verify authority={} backup_id={} recovery_generation={} sections={} \
                 signatures=ecdsa-p384-sha384 verdict=VERIFIED",
                hex16(&v.header.authority_id),
                hex16(&v.header.backup_id),
                v.header.recovery_generation,
                v.header.sections.len()
            ));
            EXIT_VERIFIED
        }
        Err(e) => {
            report(&format!(
                "backup verify verdict=REFUSED reason={}",
                e.kind().as_str()
            ));
            diagnostic(&format!("nv-stx-kms backup verify: {e}"));
            EXIT_REFUSED
        }
    }
}

fn hex16(id: &Id16) -> String {
    id.0.iter().map(|b| format!("{b:02x}")).collect()
}

fn usage(why: &str) -> u8 {
    diagnostic(&format!("nv-stx-kms backup: {why}\n{USAGE}"));
    EXIT_USAGE
}

fn unreadable(flag: &str, path: &Path, e: &std::io::Error) -> u8 {
    diagnostic(&format!(
        "nv-stx-kms backup verify: {flag} {}: {e}",
        path.display()
    ));
    EXIT_UNREADABLE
}

#[allow(
    clippy::print_stdout,
    reason = "the backup verify contract is one stdout result line"
)]
fn report(line: &str) {
    println!("{line}");
}

#[allow(
    clippy::print_stderr,
    reason = "a CLI's usage line and refusal detail for the operator; the bundle holds no secret in the clear"
)]
fn diagnostic(line: &str) {
    eprintln!("{line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    /// The skeleton keeps every invocation that is not `backup`.
    #[test]
    fn other_invocations_are_left_to_the_skeleton() {
        assert_eq!(dispatch(&os(&[])), None);
        assert_eq!(dispatch(&os(&["serve"])), None);
        assert_eq!(dispatch(&os(&["--version"])), None);
    }

    /// DENY: an unknown flag (a share flag included), a missing or repeated flag, a missing value. ALLOW: both flags.
    #[test]
    fn verify_flags_are_exactly_in_and_ausk_public() {
        for bad in [
            &["--in", "b"][..],
            &["--ausk-public", "k"],
            &["--in", "b", "--ausk-public"],
            &["--in", "b", "--in", "c", "--ausk-public", "k"],
            &["--in", "b", "--ausk-public", "k", "--share-fd", "3"],
            &["--in", "b", "--ausk-public", "k", "extra"],
        ] {
            assert!(parse_verify(&os(bad)).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse_verify(&os(&["--ausk-public", "k", "--in", "b"])).unwrap(),
            (OsString::from("b"), OsString::from("k"))
        );
    }

    /// DENY (SEAM-22 INV-KMS-13): a share on argv in any flag or position, any other share flag, a descriptor that is
    /// not a number, stdout/stderr, a repeated descriptor, no descriptor, more than 16, a missing or repeated path.
    /// ALLOW: the paths and one or more descriptors, in any order.
    #[test]
    fn export_flags_are_state_out_and_share_descriptors_only() {
        let share = "01".repeat(33);
        // Whitespace-separated argument lists; SHARE stands for a share in hex.
        let args = |s: &str| -> Vec<OsString> {
            s.split(' ')
                .map(|a| OsString::from(if a == "SHARE" { share.as_str() } else { a }))
                .collect()
        };
        for bad in [
            "--state s --out o --share SHARE",
            "--state s --out o --share-fd 3 SHARE",
            "--state s --out SHARE --share-fd 3",
            "--state s --out o --share-fd SHARE",
            "--state s --out o --share-file /tmp/share",
            "--state s --out o --share-fd three",
            "--state s --out o --share-fd 03",
            "--state s --out o --share-fd 0",
            "--state s --out o --share-fd 1",
            "--state s --out o --share-fd 2",
            "--state s --out o --share-fd -3",
            "--state s --out o --share-fd 2147483648",
            "--state s --out o --share-fd 3 --share-fd 3",
            "--state s --out o",
            "--out o --share-fd 3",
            "--state s --share-fd 3",
            "--state s --state t --out o --share-fd 3",
            "--state s --out o --share-fd",
            "--state s --out / --share-fd 3",
        ] {
            assert!(parse_export(&args(bad)).is_err(), "{bad}");
        }
        let many: String = (3..20).map(|n| format!(" --share-fd {n}")).collect();
        assert!(
            parse_export(&args(&format!("--state s --out o{many}"))).is_err(),
            "17 descriptors"
        );
        assert_eq!(
            parse_export(&args(
                "--share-fd 4 --out d/b.v1 --share-fd 5 --state /var/lib/k"
            ))
            .unwrap(),
            ExportArgs {
                state: PathBuf::from("/var/lib/k"),
                out: PathBuf::from("d/b.v1"),
                share_fds: vec![4, 5],
            }
        );
        let mut argv = args("backup export --share SHARE");
        assert_eq!(dispatch(&argv), Some(EXIT_USAGE));
        argv.truncate(2);
        assert_eq!(dispatch(&argv), Some(EXIT_USAGE), "no flags at all");
    }
}
