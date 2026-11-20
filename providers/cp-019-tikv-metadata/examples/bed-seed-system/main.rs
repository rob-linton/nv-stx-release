//! `bed-seed-system`: writes the bed's system-scope rows for the S5.8 ingress-group reads (part J): one IngressGroup
//! `0x0B` from a JSON file, or one Active System RoleBinding `0x06` of a named principal to
//! `system.infrastructure-admin` (with its system-home Principal `0x04`, and with `--login` its PrincipalByLoginName
//! `0x05` and LocalCredential `0x25`, the password from a 0600 file), or (`tenant`, S2.9) a second tenant's TenantRecord
//! `0x01`, TenantNameIndex `0x02` and root Principal `0x04` with the root's `0x05` and `0x25`. Bed tooling, built only with
//! `bed-config-source`, never packaged (SEAM-01 INV-WS-50). See `seed.rs`.
#![forbid(unsafe_code)]

mod seed;

fn main() -> std::process::ExitCode {
    let code = seed::run(
        std::env::args_os().skip(1),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    // the codes are 0, 1 and 2 (seed.rs); anything else would be a defect, reported as refused
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}
