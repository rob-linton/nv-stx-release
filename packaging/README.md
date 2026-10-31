# packaging/

Top-level home for systemd units and slices, `sysusers.d`/`tmpfiles.d` fragments, the core-only `.deb` recipe and
`supervision-profile.json` (SEAM-19 §3.5, §3.15; SEAM-01 §3.1).

The directory itself embodies SEAM-19 OD-DEP-19's recommended default ("add" a top-level `packaging/`), which
SEAM-01 §3.1 confirms for the workspace; the OD stays open until the M0 freeze confirms it (operator decision,
31 October 2026 (D20)). Its content is SEAM-19's and arrives with the DEV-0 agent and packaging work. Packaging
consumes only what `cargo xtask dist` hands over by digest (compiled executables, debug files, SBOMs and
`build-record.v1.json`), never a checkout, a `.crate`, an `.rlib` or a build command (SEAM-01 §3.6).

Created by WP-M0-02.
