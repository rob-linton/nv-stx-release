//! A provider service's `ExecStart=` (S2.2 task 5d-b-1, amendment A3 of the SEAM-19 co-owners, 10 November 2026): the
//! helper derives it itself, from the admitted release, never from the request, the journal or configuration.
//!
//! 1. The release is the `0x8032` record's artifact, which `UnitControl` has already checked equals the request's
//!    `expected_release` and the admitted release (`release.rs`).
//! 2. Its manifest is the staged one bound to that digest (`install::pinned`: bytes that hash to the artifact), of
//!    kind `provider`.
//! 3. The provider entrypoint is the manifest's one `entrypoints[]` entry of kind `service` (the manifest's kind for a
//!    long-running process; the manifest has no `provider` entrypoint kind): none, or more than one, is refused.
//! 4. Its path is relative, below `bin/`, with no `.` or `..` component, in the closed charset `[A-Za-z0-9._-]` per
//!    component (no `%` specifier, space, quote or `+` prefix systemd would interpret), and listed in `files[]` as a
//!    0555 file.
//! 5. It resolves inside `releases/<hex>/bin/` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` (no `..` and no symlink
//!    escape), every directory down to `releases/<hex>/bin/` opened beneath its parent with no symlink, root-owned and
//!    not group- or other-writable, and it is a root-owned regular file of mode 0555 (a symlink as its last component
//!    is seen as a symlink and refused, never followed).
//!
//! Rules 2-4 are checked before anything is resolved or rendered ([`provider_entrypoint`]); rule 4's `bin/` and 0555
//! listing are the SEAM-16 owner's (SEAM-16 §3.6.1, V8).
//!
//! The result is the card-absolute path `/var/lib/nv-stx/releases/<hex>/<path>`, with no argument.

use std::os::fd::OwnedFd;

use nv_stx_package::ArtifactDigest;
use nv_stx_package::digest::hex;
use nv_stx_package::manifest::{ArtifactKind, ArtifactManifest, EntrypointKind, FileMode};
use rustix::fs::FileType;
use rustix::io::Errno;

use crate::install::{self, Owners};
use crate::queue::{Refusal, errno};
use crate::release::CARD_STATE;

/// The longest entrypoint path accepted (the manifest's own bound).
const MAX_PATH_BYTES: usize = 255;

/// Rule 4: `bin/<…>`, plain components, closed charset.
fn exec_path_ok(p: &str) -> bool {
    p.len() <= MAX_PATH_BYTES
        && p.strip_prefix("bin/").is_some_and(|rest| {
            rest.split('/').all(|c| {
                !c.is_empty()
                    && c != "."
                    && c != ".."
                    && c.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            })
        })
}

/// The provider entrypoint's path in `m` (module doc, rules 2-4), checked before anything is resolved or rendered:
/// a `provider` artifact; exactly one `service` entrypoint; its path below `bin/` in the closed charset; and listed in
/// `files[]` with mode 0555 (SEAM-16 §3.6.1: only `bin/` and `lib/` files may be executable, and V8 binds the
/// entrypoint to a build record; the SEAM-16 owner's ack). The manifest's own step-3 references
/// (`PinnedManifest::open`) already refuse an entrypoint not listed or not 0555; the helper checks again rather than
/// trust that layer.
fn provider_entrypoint(m: &ArtifactManifest) -> Result<&str, Refusal> {
    if m.artifact_kind != ArtifactKind::Provider {
        return Err(Refusal::refused(format!(
            "a {:?} release has no provider entrypoint",
            m.artifact_kind
        )));
    }
    let services: Vec<_> = m
        .entrypoints
        .iter()
        .filter(|e| e.kind == EntrypointKind::Service)
        .collect();
    let [entry] = services.as_slice() else {
        return Err(Refusal::refused(format!(
            "the release has {} service entrypoints, not exactly one provider entrypoint",
            services.len()
        )));
    };
    let path = entry.path.as_str();
    // SEAM-19 INV-DEP-34: a closed charset below bin/, so nothing in ExecStart= is interpreted by systemd
    if !exec_path_ok(path) {
        return Err(Refusal::refused(format!(
            "the provider entrypoint {path:?} is not bin/<[A-Za-z0-9._-] components>"
        )));
    }
    // SEAM-16 INV-EXT-08: only a listed 0555 file of the verified release runs, never an unlisted or read-only one
    // (§3.6.1)
    match m.files.iter().find(|f| f.path == path) {
        None => Err(Refusal::refused(format!(
            "the provider entrypoint {path} is not listed in the release's files[]"
        ))),
        Some(f) if f.mode != FileMode::Executable => Err(Refusal::refused(format!(
            "the provider entrypoint {path} is listed in files[] with a mode other than 0555"
        ))),
        Some(_) => Ok(path),
    }
}

/// The `ExecStart=` value of the provider in release `artifact` (module doc).
pub(crate) fn provider_exec_start(
    root: &OwnedFd,
    o: &Owners,
    artifact: &ArtifactDigest,
) -> Result<String, Refusal> {
    // SEAM-19 INV-DEP-13: the manifest is the verified one only when its bytes hash to the record's artifact
    let m = install::pinned(root, artifact, o)?;
    let path = provider_entrypoint(m.manifest())?;
    let in_bin = path.strip_prefix("bin/").unwrap_or_default();
    let name = hex(&artifact.0);
    let state = install::state_dir(root, o)?;
    let releases = install::dir_at(&state, "releases", o.root_uid)?;
    let release = install::dir_at(&releases, &name, o.root_uid)?;
    // the entrypoint resolves under the release tree's own bin/, opened with no symlink (SEAM-16 §3.6.1, nv-stx6's ack)
    let bin = install::dir_at(&release, "bin", o.root_uid)?;
    // SEAM-19 INV-DEP-36: resolved beneath bin/ with no symlink and no `..`, so it cannot leave the tree
    let st = install::stat_beneath(&bin, in_bin).map_err(|e| match e {
        Errno::LOOP | Errno::XDEV | Errno::NOTDIR => Refusal::refused(format!(
            "the provider entrypoint {path} leaves releases/{name} (a symlink or `..` on its way)"
        )),
        Errno::NOENT => Refusal::refused(format!(
            "the provider entrypoint {path} is missing from releases/{name}"
        )),
        e => errno(path, e),
    })?;
    // the last component is opened O_PATH|O_NOFOLLOW, so a symlink there is seen as one, never followed
    if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
        return Err(Refusal::refused(format!(
            "the provider entrypoint {path} is a symlink in releases/{name}; ExecStart= never follows one"
        )));
    }
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != o.root_uid
        || st.st_mode & 0o7777 != 0o555
    {
        return Err(Refusal::refused(format!(
            "the provider entrypoint releases/{name}/{path} is not a root-owned 0555 regular file"
        )));
    }
    Ok(format!("/{}/releases/{name}/{path}", CARD_STATE.join("/")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::{exec_path_ok, provider_entrypoint};
    use crate::install::tests::{files, manifest};
    use nv_stx_package::manifest::{ArtifactManifest, Entrypoint, EntrypointKind, FileMode};

    const EP: &str = "nv-stx-cp-023-admin";

    /// CP-023's provider manifest as parsed, with no step-3 reference check (so this layer's checks are reached).
    fn parsed() -> ArtifactManifest {
        serde_json::from_slice(&manifest(
            "provider",
            "product-service-provider",
            EP,
            &files(EP),
        ))
        .unwrap()
    }

    /// `parsed()` with its one `service` entrypoint at `path`.
    fn with_entry(path: &str) -> ArtifactManifest {
        let mut m = parsed();
        m.entrypoints = vec![Entrypoint {
            name: "p".to_owned(),
            path: path.to_owned(),
            kind: EntrypointKind::Service,
        }];
        m
    }

    fn refused(m: &ArtifactManifest, cause: &str) {
        let e = provider_entrypoint(m).unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED");
        assert!(
            e.detail.contains(cause),
            "{} does not name {cause}",
            e.detail
        );
    }

    /// S2.2 5d-b-1 A3 ALLOW: the one `service` entrypoint, listed 0555 under `bin/`, is the provider entrypoint.
    #[test]
    fn s22_5db1_allow_a_listed_0555_bin_entrypoint() {
        assert_eq!(provider_entrypoint(&parsed()).unwrap(), format!("bin/{EP}"));
    }

    /// S2.2 5d-b-1 A3 DENY (SEAM-16 §3.6.1, nv-stx6's ack): an entrypoint under `lib/` or elsewhere in the tree is
    /// refused even when it is listed 0555, before anything is resolved.
    #[test]
    fn s22_5db1_deny_an_entrypoint_outside_bin_before_resolving() {
        for path in [
            "lib/deep/data.bin",
            "share/config.json",
            "nv-stx-cp-023-admin",
            "sbin/x",
        ] {
            let mut m = with_entry(path);
            for f in &mut m.files {
                f.mode = FileMode::Executable;
            }
            if !m.files.iter().any(|f| f.path == path) {
                let mut f = m.files[0].clone();
                f.path = path.to_owned();
                m.files.push(f);
            }
            refused(&m, "is not bin/<");
        }
    }

    /// S2.2 5d-b-1 A3 DENY (SEAM-16 §3.6.1): a `bin/` entrypoint not listed in `files[]` is refused.
    #[test]
    fn s22_5db1_deny_an_entrypoint_not_listed_in_files() {
        refused(
            &with_entry("bin/unlisted"),
            "is not listed in the release's files[]",
        );
        let mut m = parsed();
        m.files.retain(|f| !f.path.starts_with("bin/"));
        refused(&m, "is not listed in the release's files[]");
    }

    /// S2.2 5d-b-1 A3 DENY (SEAM-16 §3.6.1): a `bin/` entrypoint listed in `files[]` with a mode other than 0555 is
    /// refused.
    #[test]
    fn s22_5db1_deny_an_entrypoint_listed_with_a_mode_other_than_0555() {
        let mut m = parsed();
        for f in m.files.iter_mut().filter(|f| f.path.starts_with("bin/")) {
            f.mode = FileMode::ReadOnly;
        }
        refused(&m, "with a mode other than 0555");
    }

    #[test]
    fn only_a_plain_bin_path_in_the_closed_charset_is_an_exec_path() {
        for ok in ["bin/nv-stx-cp-023-admin", "bin/a.b_c-1", "bin/sub/x"] {
            assert!(exec_path_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "bin/",
            "bin",
            "nv-stx-cp-023-admin",
            "share/x",
            "/bin/x",
            "bin/../x",
            "bin/./x",
            "bin//x",
            "bin/x y",
            "bin/x%i",
            "bin/+x",
            "bin/x;y",
            "bin/x\"",
            "bin/x$y",
        ] {
            assert!(!exec_path_ok(bad), "{bad:?}");
        }
        assert!(!exec_path_ok(&format!("bin/{}", "a".repeat(252))));
    }
}
