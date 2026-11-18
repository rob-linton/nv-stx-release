//! The adapter's configuration, from the environment a launcher writes (hosting-neutral: the card agent's unit or a
//! host-profile launcher, R2). Two things are required and two are optional:
//!
//! | Variable | Value |
//! |---|---|
//! | [`ENV_BASE_URL`] | `https://<IPv4>[:443]` or `https://[<IPv6>][:443]`, an optional trailing `/`; nothing else (S4.28 R2: port 443 only, the SEAM-12 E-16 row) |
//! | [`ENV_TLS_PIN`] | `spki-sha256:<64 lowercase hex>` or `cert-sha256:<64 lowercase hex>` ([`CertPin`]) |
//! | [`ENV_CREDENTIAL_FILE`] | the absolute path of the credential file (a reference; [`crate::credential`]); absent is [`CREDENTIAL_FILE_DEFAULT`] |
//! | [`ENV_INTERVAL_S`] | the poll interval in seconds, [`INTERVAL_MIN_S`]..=[`INTERVAL_MAX_S`]; absent is [`INTERVAL_DEFAULT_S`] |
//!
//! The endpoint comes only from this configuration (§3.11 `api.discovery: configured`); there is no scan. A refusal
//! names the variable and the rule, never the value.

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

/// The BMC's base URL.
pub const ENV_BASE_URL: &str = "NVSTX_NVI11BMC_BASE_URL";
/// The BMC certificate's pin.
pub const ENV_TLS_PIN: &str = "NVSTX_NVI11BMC_TLS_PIN";
/// The credential file's path: a reference the launcher fills, never the secret itself (SEAM-26 INV-NVP-34).
pub const ENV_CREDENTIAL_FILE: &str = "NVSTX_NVI11BMC_CREDENTIAL_FILE";
/// The poll interval in seconds.
pub const ENV_INTERVAL_S: &str = "NVSTX_NVI11BMC_INTERVAL_S";

/// The default poll interval.
pub const INTERVAL_DEFAULT_S: u64 = 60;
/// The shortest poll interval: one poll is up to six requests to a shared BMC.
pub const INTERVAL_MIN_S: u64 = 10;
/// The longest poll interval.
pub const INTERVAL_MAX_S: u64 = 3600;

/// The HTTPS port, and the only one a configuration may name (S4.28 R2: the SEAM-12 E-16 row of this adapter is https
/// on 443 to the one configured address).
pub const HTTPS_PORT: u16 = 443;

/// The credential file the adapter reads when [`ENV_CREDENTIAL_FILE`] is absent (S4.28 R2, operator q147 option A): the
/// `/etc/nv-stx/providers/<instance>/` convention of the reference provider's key file, in a directory `nv-stx-helper`
/// creates 0700 for `nvstx-nvi11bmc` when it installs this adapter's release, right after the release's account is
/// applied (S4.28 R2b, XO q134: no operator step makes it); the lab launcher installs the file 0600 owned by that
/// account into it. Read by reference; its bytes never reach a log, a report or an argument.
pub const CREDENTIAL_FILE_DEFAULT: &str = "/etc/nv-stx/providers/nvi-11-bmc/bmc-credential";

/// sysexits(3) `EX_CONFIG`: every configuration refusal (SEAM-19 §3.5: 78 is never restarted).
pub const EX_CONFIG: u8 = 78;

/// A refused configuration: the variable and what is wrong with it. It never carries the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    /// The variable's name.
    pub variable: &'static str,
    /// What is wrong.
    pub reason: &'static str,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.variable, self.reason)
    }
}

impl std::error::Error for ConfigError {}

pub(crate) const fn err(variable: &'static str, reason: &'static str) -> ConfigError {
    ConfigError { variable, reason }
}

/// The one BMC endpoint: an IP literal and a port. A DNS name is refused: the address is configured, never resolved
/// (no resolver in the trust path; the pin is the only trust).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseUrl {
    /// The BMC's address.
    pub ip: IpAddr,
    /// The HTTPS port.
    pub port: u16,
}

impl BaseUrl {
    /// Parses `https://<ip>[:port][/]`.
    ///
    /// # Errors
    /// The rule that failed (no value is echoed).
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let rest = s
            .strip_prefix("https://")
            .ok_or("must start with https://")?;
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty() {
            return Err("names no host");
        }
        // no userinfo, path, query or fragment: the paths are the client's constants
        if authority
            .bytes()
            .any(|b| matches!(b, b'@' | b'/' | b'?' | b'#' | b'%') || !b.is_ascii_graphic())
        {
            return Err("must be https://<ip>[:port] with no userinfo, path, query or fragment");
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6
                .split_once(']')
                .ok_or("an IPv6 literal must be bracketed")?;
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':').ok_or("bad port")?),
            };
            (h, port)
        } else {
            match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        let ip: IpAddr = host
            .parse()
            .map_err(|_| "the host must be an IP literal (no DNS name)")?;
        if authority.starts_with('[') != ip.is_ipv6() {
            return Err("an IPv6 literal must be bracketed");
        }
        if ip.is_unspecified() || ip.is_multicast() {
            return Err("the host must be a unicast address");
        }
        let port = match port {
            None => HTTPS_PORT,
            Some(p) => parse_decimal(p)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| *n != 0)
                .ok_or("bad port")?,
        };
        // SEAM-12 INV-NET-28: the E-16 row admits https on 443 to the one address; no other port is configurable
        if port != HTTPS_PORT {
            return Err("the port must be 443");
        }
        Ok(Self { ip, port })
    }
}

/// The BMC certificate's pin: the SHA-256 of the leaf's SubjectPublicKeyInfo (survives a re-issue with the same key)
/// or of the leaf's whole DER. There is no "no pin": [`CertPin::parse`] refuses an empty value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CertPin {
    /// SHA-256 of the leaf's DER SubjectPublicKeyInfo.
    Spki([u8; 32]),
    /// SHA-256 of the leaf certificate's DER.
    Cert([u8; 32]),
}

impl fmt::Debug for CertPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // a pin is public, but short is enough to tell two apart in a log
        let (kind, h) = match self {
            Self::Spki(h) => ("spki-sha256", h),
            Self::Cert(h) => ("cert-sha256", h),
        };
        write!(f, "{kind}:")?;
        for b in h.iter().take(4) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("…")
    }
}

impl CertPin {
    /// Parses `spki-sha256:<64 lowercase hex>` or `cert-sha256:<64 lowercase hex>`.
    ///
    /// # Errors
    /// The rule that failed.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let (kind, hex) = s
            .split_once(':')
            .ok_or("must be spki-sha256:<hex> or cert-sha256:<hex>")?;
        let digest = parse_sha256_hex(hex).ok_or("the digest must be 64 lowercase hex digits")?;
        match kind {
            "spki-sha256" => Ok(Self::Spki(digest)),
            "cert-sha256" => Ok(Self::Cert(digest)),
            _ => Err("must be spki-sha256:<hex> or cert-sha256:<hex>"),
        }
    }
}

/// What the adapter reads with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedfishConfig {
    /// The BMC.
    pub base: BaseUrl,
    /// Its certificate's pin.
    pub pin: CertPin,
    /// The credential file (a reference).
    pub credential_file: PathBuf,
    /// The poll interval.
    pub interval: Duration,
}

impl RedfishConfig {
    /// Reads the configuration through `get` (the process environment in `main`).
    ///
    /// # Errors
    /// [`ConfigError`] naming the variable; an absent base URL, pin or credential reference is refused.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let base = get(ENV_BASE_URL).ok_or_else(|| err(ENV_BASE_URL, "is not set"))?;
        let base = BaseUrl::parse(&base).map_err(|r| err(ENV_BASE_URL, r))?;
        // SEAM-26 INV-NVP-34: no pin, no client; there is no system-trust fallback (the R1 pin rule)
        let pin = get(ENV_TLS_PIN).ok_or_else(|| err(ENV_TLS_PIN, "is not set"))?;
        let pin = CertPin::parse(&pin).map_err(|r| err(ENV_TLS_PIN, r))?;
        let path = get(ENV_CREDENTIAL_FILE).unwrap_or_else(|| CREDENTIAL_FILE_DEFAULT.to_owned());
        let credential_file = PathBuf::from(path);
        if !credential_file.is_absolute() {
            return Err(err(ENV_CREDENTIAL_FILE, "must be an absolute path"));
        }
        let interval_s = match get(ENV_INTERVAL_S) {
            None => INTERVAL_DEFAULT_S,
            Some(v) => parse_decimal(&v)
                .filter(|n| (INTERVAL_MIN_S..=INTERVAL_MAX_S).contains(n))
                .ok_or_else(|| err(ENV_INTERVAL_S, "must be a decimal 10..=3600"))?,
        };
        Ok(Self {
            base,
            pin,
            credential_file,
            interval: Duration::from_secs(interval_s),
        })
    }
}

/// A plain decimal (no sign, no leading `+`, at most 10 digits).
pub(crate) fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// 64 lowercase hex digits as 32 bytes.
pub(crate) fn parse_sha256_hex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    // the length is exactly 64 (checked above), so there is no remainder
    let (pairs, _) = s.as_bytes().as_chunks::<2>();
    for (o, [hi, lo]) in out.iter_mut().zip(pairs) {
        *o = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::collections::BTreeMap;

    const PIN: &str =
        "spki-sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn allow_full_config() {
        let c = RedfishConfig::from_env(env(&[
            (ENV_BASE_URL, "https://192.0.2.10/"),
            (ENV_TLS_PIN, PIN),
            (ENV_CREDENTIAL_FILE, "/run/nvi-11/credential"),
        ]))
        .unwrap();
        assert_eq!(c.base.port, 443);
        assert_eq!(c.interval, Duration::from_secs(INTERVAL_DEFAULT_S));
        assert!(matches!(c.pin, CertPin::Spki(_)));
    }

    #[test]
    fn deny_absent_pin() {
        // DENY: an absent pin never yields a configuration (no system-trust fallback)
        let e = RedfishConfig::from_env(env(&[
            (ENV_BASE_URL, "https://192.0.2.10"),
            (ENV_CREDENTIAL_FILE, "/run/nvi-11/credential"),
        ]))
        .unwrap_err();
        assert_eq!(e.variable, ENV_TLS_PIN);
        for bad in ["", "none", "sha256//abc", "spki-sha256:", "md5:00"] {
            assert!(CertPin::parse(bad).is_err(), "{bad}");
        }
        // upper-case hex is not the canonical form
        assert!(CertPin::parse(&PIN.to_uppercase()).is_err());
    }

    #[test]
    fn deny_bad_base_urls_and_never_echo_them() {
        for bad in [
            "http://192.0.2.10",
            "https://bmc.example",
            "https://user:pw@192.0.2.10",
            "https://192.0.2.10/redfish/v1/",
            "https://192.0.2.10?x=1",
            "https://192.0.2.10:0",
            "https://192.0.2.10:70000",
            "https://::1",
            "https://0.0.0.0",
            "https://",
            // S4.28 R2 DENY: the E-16 row is https on 443 only; another port or scheme never yields a client
            "https://192.0.2.10:8443",
            "https://192.0.2.10:80",
            "https://[2001:db8::1]:8443",
            "ftp://192.0.2.10",
            "HTTPS://192.0.2.10",
        ] {
            let e = RedfishConfig::from_env(env(&[
                (ENV_BASE_URL, bad),
                (ENV_TLS_PIN, PIN),
                (ENV_CREDENTIAL_FILE, "/run/c"),
            ]))
            .unwrap_err();
            assert_eq!(e.variable, ENV_BASE_URL, "{bad}");
            assert!(!e.to_string().contains("192.0.2"), "{bad}: {e}");
        }
        let v6 = BaseUrl::parse("https://[2001:db8::1]:443").unwrap();
        assert_eq!(v6.port, 443);
        assert_eq!(BaseUrl::parse("https://192.0.2.10:443/").unwrap().port, 443);
    }

    /// S4.28 R2 ALLOW: no credential variable reads the fixed reference path (the launcher's install target).
    #[test]
    fn the_credential_reference_defaults_to_the_installed_path() {
        let c = RedfishConfig::from_env(env(&[
            (ENV_BASE_URL, "https://192.0.2.10"),
            (ENV_TLS_PIN, PIN),
        ]))
        .unwrap();
        assert_eq!(
            c.credential_file,
            PathBuf::from("/etc/nv-stx/providers/nvi-11-bmc/bmc-credential")
        );
    }

    #[test]
    fn deny_relative_credential_reference_and_bad_interval() {
        let e = RedfishConfig::from_env(env(&[
            (ENV_BASE_URL, "https://192.0.2.10"),
            (ENV_TLS_PIN, PIN),
            (ENV_CREDENTIAL_FILE, "credential"),
        ]))
        .unwrap_err();
        assert_eq!(e.variable, ENV_CREDENTIAL_FILE);
        let e = RedfishConfig::from_env(env(&[
            (ENV_BASE_URL, "https://192.0.2.10"),
            (ENV_TLS_PIN, PIN),
            (ENV_CREDENTIAL_FILE, "/run/c"),
            (ENV_INTERVAL_S, "1"),
        ]))
        .unwrap_err();
        assert_eq!(e.variable, ENV_INTERVAL_S);
    }
}
