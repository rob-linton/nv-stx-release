//! Run-scoped test PKI for the listener TLS check (WP-M0-11 task 2a; `tests/benchmarks/m0/tikv-pd-METHOD.md` §4 row
//! 2a; CT-ID-24, TiKV/PD half).
//!
//! The shape follows the SEAM-13 §3.12 leaf profile: an ECDSA P-384 issuing CA per plane (`meta` and `svc`), ECDSA
//! P-256 leaves with a 16-byte random serial (top bit clear), a `nvstx://` SAN URI naming the role, KU
//! digitalSignature, EKU serverAuth + clientAuth and `CA:FALSE`. The keys exist only for one run: they are generated
//! here, written under the run's data root in a 0700 directory (keys 0600) that [`TlsDir`] removes on every exit
//! path, and trusted by nothing else. Only SHA-256 fingerprints of certificates leave the tool; key bytes never do.

use std::fs::{DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};

/// One leaf: its certificate and its PKCS#8 private key, both DER.
pub(crate) struct Leaf {
    pub(crate) cert_der: Vec<u8>,
    pub(crate) key_pkcs8: Vec<u8>,
}

impl std::fmt::Debug for Leaf {
    // never the key bytes
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Leaf(cert sha256 {})", sha256_hex(&self.cert_der))
    }
}

/// The run's CAs and leaves (method §4 row 2a: (a) no certificate, (b) a `svc` leaf, (c) an expired `meta` leaf,
/// (d) a valid `meta` leaf; plus the PD/TiKV server leaf and its replacement for the reload check, OD-ID-16).
#[derive(Debug)]
pub(crate) struct RunPki {
    pub(crate) meta_ca_der: Vec<u8>,
    pub(crate) svc_ca_der: Vec<u8>,
    /// Served by PD and TiKV (and presented by them as clients of each other).
    pub(crate) server: Leaf,
    /// Installed over `server` for the reload check.
    pub(crate) server_next: Leaf,
    /// Case (d): the CP-019 broker's `meta` client identity (SEAM-13 `storage/q/cp-019`).
    pub(crate) client_meta: Leaf,
    /// Case (c): the same identity with a validity that ended five days ago.
    pub(crate) client_meta_expired: Leaf,
    /// Case (b): an `svc` leaf (role `lb`) from the separate `svc` CA: the plane-separation case.
    pub(crate) client_svc: Leaf,
}

/// The signature algorithms the run uses, reported with the result (OD-ID-02 input: P-256 leaves under a P-384 CA).
pub(crate) const CA_ALG: &str = "ECDSA P-384 SHA-384";
pub(crate) const LEAF_ALG: &str = "ECDSA P-256 SHA-256";

const LOOPBACK: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

impl RunPki {
    /// Generates every key and certificate for one run. `run` tags the SAN URIs and subjects (informational only).
    pub(crate) fn generate(run: &str) -> Result<Self, String> {
        let today = days_since_epoch_now()?;
        let meta = ca(&format!("nv-stx run-scoped test meta-issuing {run}"), today)?;
        let svc = ca(&format!("nv-stx run-scoped test svc-issuing {run}"), today)?;
        let valid = (today - 1, today + 2);
        let leaf_in = |issuer: &Issuer<'_, KeyPair>, role: &str, server: bool, v: (i64, i64)| {
            leaf(issuer, run, role, server, v)
        };
        Ok(Self {
            meta_ca_der: meta.der().to_vec(),
            svc_ca_der: svc.der().to_vec(),
            server: leaf_in(&meta, "tikv-pd", true, valid)?,
            server_next: leaf_in(&meta, "tikv-pd", true, valid)?,
            client_meta: leaf_in(&meta, "storage/q/cp-019", false, valid)?,
            client_meta_expired: leaf_in(
                &meta,
                "storage/q/cp-019",
                false,
                (today - 10, today - 5),
            )?,
            client_svc: leaf_in(&svc, "lb", false, valid)?,
        })
    }
}

/// Today as whole days since 1970-01-01 on the host's wall clock. Certificate validity is checked by PD, TiKV and
/// webpki against that same wall clock, so the test leaves must be dated from it; nothing nv-stx decides depends on
/// it, so trusted time (SEAM-06) is not involved (the reasoning of CP-020's `baseline_proto.rs`).
/// The subject CNs of the run's `meta` leaves that PD and TiKV must accept as clients: the server leaf (PD and TiKV
/// present it to each other) and the CP-019 client leaf of case (d). Same form as [`leaf`]'s `"{role}.{run}"`.
pub(crate) fn meta_cns(run: &str) -> Vec<String> {
    vec![format!("tikv-pd.{run}"), format!("storage/q/cp-019.{run}")]
}

fn days_since_epoch_now() -> Result<i64, String> {
    #[allow(clippy::disallowed_methods)]
    let s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("system clock before 1970: {e}"))?
        .as_secs();
    i64::try_from(s / 86_400).map_err(|e| e.to_string())
}

/// Civil date of a day count since 1970-01-01 (proleptic Gregorian; H. Hinnant's `civil_from_days`).
pub(crate) fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    // the ranges are small by construction (d in 1..=31, m in 1..=12; y within i32 for any realistic clock)
    (
        i32::try_from(y).unwrap_or(i32::MAX),
        u8::try_from(m).unwrap_or(1),
        u8::try_from(d).unwrap_or(1),
    )
}

/// Sets `p`'s validity to the whole days `from..=to` (days since 1970-01-01, UTC midnight). The `time` type stays
/// inside rcgen: this crate has no `time` dependency.
fn set_validity(p: &mut CertificateParams, from: i64, to: i64) {
    let (y, m, d) = civil_from_days(from);
    p.not_before = rcgen::date_time_ymd(y, m, d);
    let (y, m, d) = civil_from_days(to);
    p.not_after = rcgen::date_time_ymd(y, m, d);
}

fn serial() -> Result<SerialNumber, String> {
    let mut b = [0u8; 16];
    aws_lc_rs::rand::fill(&mut b)
        .map_err(|_| "random serial: aws-lc-rs rand failed".to_string())?;
    b[0] &= 0x7f; // 16 random bytes with the top bit cleared (the SEAM-13 §3.12 serial rule)
    Ok(SerialNumber::from_slice(&b))
}

fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::CommonName, cn);
    d
}

fn ca(cn: &str, today: i64) -> Result<CertifiedIssuer<'static, KeyPair>, String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).map_err(e2s)?;
    let mut p = CertificateParams::default();
    p.distinguished_name = dn(cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.serial_number = Some(serial()?);
    set_validity(&mut p, today - 1, today + 3);
    CertifiedIssuer::self_signed(p, key).map_err(e2s)
}

/// The run's development trust domain, `dev-` + 1..=16 `[a-z0-9]` (SEAM-13 §3.12 ABNF, the form
/// `nv_stx_identity::names` parses): the run tag's lowercase letters and digits, at most 16, `run` if none.
pub(crate) fn run_domain(run: &str) -> String {
    let id: String = run
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .take(16)
        .collect();
    format!("dev-{}", if id.is_empty() { "run" } else { &id })
}

/// SAN URI 1 of a run leaf (SEAM-13 §3.12): the run's dev domain, a fresh random cluster and node ID per leaf in their
/// SEAM-02 text forms (nothing in the fit run compares them across leaves), and the role. The CN label `role` maps onto the §3.12 role set: `tikv-pd` (the leaf PD and TiKV present) is
/// role `metadata-tikv`; `storage/q/cp-019` keeps its qualifier, tagged with the run's ID.
fn svc_uri(run: &str, role: &str) -> Result<String, String> {
    use nv_stx_types::id::{ClusterId, NodeId};
    let domain = run_domain(run);
    let dev_id = domain.trim_start_matches("dev-");
    let mut b = [0u8; 32];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| "random source".to_string())?;
    // a random 16-byte ID is all-zero with negligible probability; set one bit so it never is (SEAM-02 INV-DM-24)
    b[0] |= 1;
    b[16] |= 1;
    let (mut c, mut n) = ([0u8; 16], [0u8; 16]);
    c.copy_from_slice(&b[..16]);
    n.copy_from_slice(&b[16..]);
    let cl = ClusterId::from_bytes(c).map_err(e2s)?.to_text();
    let nd = NodeId::from_bytes(n).map_err(e2s)?.to_text();
    let tail = match role {
        "tikv-pd" => "metadata-tikv".to_string(),
        "storage/q/cp-019" => format!("storage/q/cp-019.{dev_id}"),
        other => other.to_string(),
    };
    Ok(format!("nvstx://{domain}/{cl}/node/{nd}/role/{tail}"))
}

fn leaf(
    issuer: &Issuer<'_, KeyPair>,
    run: &str,
    role: &str,
    server: bool,
    (from, to): (i64, i64),
) -> Result<Leaf, String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(e2s)?;
    let mut p = CertificateParams::default();
    p.distinguished_name = dn(&format!("{role}.{run}")); // informational only (SEAM-13 §3.12)
    let uri = svc_uri(run, role)?;
    p.subject_alt_names = vec![SanType::URI(Ia5String::try_from(uri).map_err(e2s)?)];
    if server {
        p.subject_alt_names.push(SanType::IpAddress(LOOPBACK));
    }
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    p.serial_number = Some(serial()?);
    p.use_authority_key_identifier_extension = true;
    set_validity(&mut p, from, to);
    let cert = p.signed_by(&key, issuer).map_err(e2s)?;
    Ok(Leaf {
        cert_der: cert.der().to_vec(),
        key_pkcs8: key.serialize_der(),
    })
}

fn e2s(e: impl std::fmt::Display) -> String {
    e.to_string()
}

pub(crate) fn sha256_hex(b: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// RFC 4648 base64 with padding (the workspace rcgen has no `pem` feature).
pub(crate) fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        let idx = |shift: u32| char::from(B64[usize::try_from((n >> shift) & 63).unwrap_or(0)]);
        out.push(idx(18));
        out.push(idx(12));
        out.push(if c.len() > 1 { idx(6) } else { '=' });
        out.push(if c.len() > 2 { idx(0) } else { '=' });
    }
    out
}

/// PEM text of one DER object, 64-character lines.
pub(crate) fn pem(label: &str, der: &[u8]) -> String {
    let b = base64(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap_or_default());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

/// The PEM files PD and TiKV read (their `[security]` paths).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TlsFiles {
    pub(crate) ca: String,
    pub(crate) cert: String,
    pub(crate) key: String,
}

/// The run's key directory: created 0700 and removed on drop, so keys never outlive the run on any exit path.
pub(crate) struct TlsDir(PathBuf);

impl TlsDir {
    /// Creates `dir` (which must not exist yet: a leftover from another run is refused, never reused).
    pub(crate) fn create(dir: &Path) -> Result<Self, String> {
        DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Self(dir.to_path_buf()))
    }

    /// Writes the CA and the server leaf as `ca.pem`, `server.pem` and `server-key.pem` (key 0600).
    pub(crate) fn write(&self, pki: &RunPki) -> Result<TlsFiles, String> {
        let f = TlsFiles {
            ca: self.path("ca.pem"),
            cert: self.path("server.pem"),
            key: self.path("server-key.pem"),
        };
        write_mode(
            &f.ca,
            pem("CERTIFICATE", &pki.meta_ca_der).as_bytes(),
            0o644,
        )?;
        install(&f, &pki.server)?;
        Ok(f)
    }

    /// Writes `leaf` as the meta-plane client credentials `client.pem` and `client-key.pem` (key 0600) for the
    /// `authority` run's CP-019 client; they go with the directory.
    pub(crate) fn write_client(&self, leaf: &Leaf) -> Result<(String, String), String> {
        let (cert, key) = (self.path("client.pem"), self.path("client-key.pem"));
        write_mode(&key, pem("PRIVATE KEY", &leaf.key_pkcs8).as_bytes(), 0o600)?;
        write_mode(&cert, pem("CERTIFICATE", &leaf.cert_der).as_bytes(), 0o644)?;
        Ok((cert, key))
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }

    /// Removes the directory now; true when it is gone.
    pub(crate) fn remove(&self) -> bool {
        let _ = std::fs::remove_dir_all(&self.0);
        !self.0.exists()
    }
}

impl Drop for TlsDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Puts `leaf` in place of the served certificate and key: each file is written beside its target and renamed over
/// it, key first, so a reader sees either the old or the new file, never a partial one.
pub(crate) fn install(f: &TlsFiles, leaf: &Leaf) -> Result<(), String> {
    for (target, bytes, mode) in [
        (&f.key, pem("PRIVATE KEY", &leaf.key_pkcs8), 0o600),
        (&f.cert, pem("CERTIFICATE", &leaf.cert_der), 0o644),
    ] {
        let tmp = format!("{target}.next");
        let _ = std::fs::remove_file(&tmp);
        write_mode(&tmp, bytes.as_bytes(), mode)?;
        std::fs::rename(&tmp, target).map_err(|e| format!("{target}: {e}"))?;
    }
    Ok(())
}

fn write_mode(path: &str, bytes: &[u8], mode: u32) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    f.write_all(bytes).map_err(|e| format!("{path}: {e}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_match_an_independent_calendar() {
        // day counts from Python's datetime.date (an independent implementation)
        for (days, ymd) in [
            (0, (1970, 1, 1)),
            (-1, (1969, 12, 31)),
            (11_016, (2000, 2, 29)),
            (11_017, (2000, 3, 1)),
            (20_759, (2026, 11, 2)),
            (47_541, (2100, 3, 1)),
        ] {
            assert_eq!(civil_from_days(days), ymd, "{days}");
        }
    }

    #[test]
    fn base64_matches_rfc_4648_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o, "{i}");
        }
        let p = pem("CERTIFICATE", &[0u8; 60]);
        assert!(
            p.starts_with("-----BEGIN CERTIFICATE-----\n")
                && p.ends_with("-----END CERTIFICATE-----\n")
        );
        assert!(p.lines().all(|l| l.len() <= 64), "{p}");
    }

    #[test]
    fn leaves_are_distinct_and_keys_never_print() {
        let pki = RunPki::generate("t").unwrap();
        let all = [
            &pki.server,
            &pki.server_next,
            &pki.client_meta,
            &pki.client_meta_expired,
            &pki.client_svc,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a.cert_der, b.cert_der);
                assert_ne!(a.key_pkcs8, b.key_pkcs8);
            }
        }
        assert_ne!(pki.meta_ca_der, pki.svc_ca_der);
        let shown = format!("{pki:?}");
        assert!(!shown.contains("key_pkcs8"), "{shown}");
        assert!(shown.contains("cert sha256"), "{shown}");
    }

    #[test]
    fn key_directory_is_private_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!("tikv-pd-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let pki = RunPki::generate("t").unwrap();
        {
            let d = TlsDir::create(&base).unwrap();
            // DENY: an existing directory is never reused
            assert!(TlsDir::create(&base).is_err());
            let f = d.write(&pki).unwrap();
            let mode = |p: &str| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(base.to_str().unwrap()), 0o700);
            assert_eq!(mode(&f.key), 0o600);
            let before = std::fs::read(&f.cert).unwrap();
            install(&f, &pki.server_next).unwrap();
            assert_ne!(
                std::fs::read(&f.cert).unwrap(),
                before,
                "reload replaced the leaf"
            );
            assert_eq!(mode(&f.key), 0o600, "the replacement key is private too");
        }
        assert!(!base.exists(), "removed on drop");
    }
}
