//! `HELLO` negotiation (SEAM-16 §3.12.3 steps 2-4).
//!
//! [DESIGN] The offers carry required and optional feature bits as two masks. SEAM-16 0.2 §3.12.2 names a single
//! `features: u64`; how "required" is marked on the wire is fixed with the generated protobuf bodies (WP-M0-15
//! slice 2) and recorded in SEAM-16 then.

use nv_stx_extension_api::errors::ExtError;

/// What the worker's `HELLO` offers.
#[derive(Clone, Debug)]
pub struct HelloOffer {
    /// Lowest `nvwk` version the worker speaks.
    pub rpc_min: u16,
    /// Highest `nvwk` version the worker speaks.
    pub rpc_max: u16,
    /// Feature bits the worker cannot work without.
    pub required_features: u64,
    /// Feature bits the worker can use if offered.
    pub optional_features: u64,
    /// Release digest the worker reports.
    pub release_digest: [u8; 32],
    /// Nonce echoed from the launch descriptor.
    pub spawn_nonce: [u8; 32],
}

/// What the broker accepts for this worker session.
#[derive(Clone, Debug)]
pub struct BrokerOffer {
    /// Lowest `nvwk` version the broker speaks.
    pub rpc_min: u16,
    /// Highest `nvwk` version the broker speaks.
    pub rpc_max: u16,
    /// Feature bits the broker implements.
    pub known_features: u64,
    /// Feature bits the broker requires of the worker.
    pub required_features: u64,
    /// The binding's pinned release digest.
    pub pinned_digest: [u8; 32],
    /// Digest of the executable the supervisor actually launched.
    pub launched_digest: [u8; 32],
    /// Nonce the supervisor delivered to this spawn.
    pub spawn_nonce: [u8; 32],
    /// The binding's settings, sent in `HELLO_ACK` (WP-D2-02 slice 4).
    pub config: BindingConfigOffer,
}

/// The most bytes a binding's settings may have in `HELLO_ACK`: over it, the session does not start (never truncated).
pub const MAX_SETTINGS_JSON: usize = 32 * 1024;

/// The binding's settings the broker sends the worker (WP-D2-02 slice 4): canonical JSON (RFC 8785) that the caller
/// validated with the PCFG engine (SEAM-17 owns the descriptor and its validation, INV-EXT-46). The broker only bounds
/// them ([`Self::check`]) and computes their digest. `Default` is `{}`, a configless package (INV-EXT-45).
#[derive(Clone, PartialEq, Eq)]
pub struct BindingConfigOffer {
    /// The settings' JCS bytes.
    pub settings_json: Vec<u8>,
}

impl Default for BindingConfigOffer {
    fn default() -> BindingConfigOffer {
        BindingConfigOffer {
            settings_json: b"{}".to_vec(),
        }
    }
}

// The settings are the binding's data: `Debug` shows their length, never their content.
impl std::fmt::Debug for BindingConfigOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BindingConfigOffer")
            .field("len", &self.settings_json.len())
            .finish()
    }
}

/// Why the broker refused to start a session with these settings (`EXT_BINDING_INVALID`, nothing was sent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigRefusal {
    /// Over [`MAX_SETTINGS_JSON`].
    TooLarge,
    /// Not UTF-8.
    NotUtf8,
    /// The first character after JSON whitespace is not `{`.
    NotAnObject,
}

impl BindingConfigOffer {
    /// The bounds the broker holds the settings to before any frame is sent: at most 32 KiB, UTF-8, and a JSON
    /// object (the first character after JSON whitespace is `{`; the caller's PCFG validation parsed them).
    pub fn check(&self) -> Result<(), ConfigRefusal> {
        let s = &self.settings_json;
        if s.len() > MAX_SETTINGS_JSON {
            return Err(ConfigRefusal::TooLarge);
        }
        if std::str::from_utf8(s).is_err() {
            return Err(ConfigRefusal::NotUtf8);
        }
        match s
            .iter()
            .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            Some(b'{') => Ok(()),
            _ => Err(ConfigRefusal::NotAnObject),
        }
    }

    /// SHA-256 of the settings' bytes: the `config_digest` of `HELLO_ACK` and of the receipts (SEAM-16 §3.16).
    pub fn digest(&self) -> [u8; 32] {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.settings_json);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

/// The agreed session parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agreed {
    /// Highest common version.
    pub rpc_version: u16,
    /// Features both sides use.
    pub features: u64,
}

/// Why a `HELLO` was refused; the broker answers `SESSION_ERROR` and kills the worker's cgroup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloRefusal {
    /// No common version (`EXT_RPC_VERSION_UNSUPPORTED`).
    NoCommonVersion,
    /// The worker requires a feature the broker does not know.
    UnknownRequiredFeature,
    /// The broker requires a feature the worker does not offer.
    MissingRequiredFeature,
    /// Reported digest ≠ binding pin or ≠ launched executable.
    DigestMismatch,
    /// Nonce does not match the spawn.
    NonceMismatch,
    /// The kernel-attached credentials of `HELLO` are not the spawned worker's (pid from `clone3`, slot uid).
    PeerMismatch,
}

impl HelloRefusal {
    /// The EXT code the refusal maps to. Digest and nonce failures are peer-authentication failures
    /// (`EXT_WORKER_UNAUTHENTICATED`, SEAM-16 0.3 §6.1); the gate fails closed either way.
    pub fn ext_error(self) -> ExtError {
        match self {
            HelloRefusal::NoCommonVersion
            | HelloRefusal::UnknownRequiredFeature
            | HelloRefusal::MissingRequiredFeature => ExtError::RpcVersionUnsupported,
            HelloRefusal::DigestMismatch
            | HelloRefusal::NonceMismatch
            | HelloRefusal::PeerMismatch => ExtError::WorkerUnauthenticated,
        }
    }
}

/// Compares two 32-byte values without an early exit. Best effort: `black_box` keeps the optimiser from turning the
/// fold into a short-circuit, but no constant-time guarantee is claimed for every target.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Negotiates a worker session. Peer identity (kernel-attached `SCM_CREDENTIALS` against the spawn pidfd,
/// SEAM-16 §3.12.1) is checked by the supervisor before this runs.
pub fn negotiate(w: &HelloOffer, b: &BrokerOffer) -> Result<Agreed, HelloRefusal> {
    // The nonce authenticates the peer (SEAM-16 §3.12.1 check 3), so it is checked before anything the worker
    // reports, and both 32-byte values are compared without an early exit.
    if !ct_eq_32(&w.spawn_nonce, &b.spawn_nonce) {
        return Err(HelloRefusal::NonceMismatch);
    }
    // SEAM-16 INV-EXT-59: a session is bound to the release digest of the executable the supervisor launched.
    let pinned = ct_eq_32(&w.release_digest, &b.pinned_digest);
    let launched = ct_eq_32(&w.release_digest, &b.launched_digest);
    if !(pinned & launched) {
        return Err(HelloRefusal::DigestMismatch);
    }
    let lo = w.rpc_min.max(b.rpc_min);
    let hi = w.rpc_max.min(b.rpc_max);
    if lo > hi || w.rpc_min > w.rpc_max {
        return Err(HelloRefusal::NoCommonVersion);
    }
    // SEAM-16 INV-EXT-05: an unknown required feature bit is rejected, never ignored.
    if w.required_features & !b.known_features != 0 {
        return Err(HelloRefusal::UnknownRequiredFeature);
    }
    if b.required_features & !(w.required_features | w.optional_features) != 0 {
        return Err(HelloRefusal::MissingRequiredFeature);
    }
    Ok(Agreed {
        rpc_version: hi,
        features: (w.required_features | w.optional_features) & b.known_features,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (HelloOffer, BrokerOffer) {
        (
            HelloOffer {
                rpc_min: 1,
                rpc_max: 3,
                required_features: 0b0001,
                optional_features: 0b0110,
                release_digest: [7; 32],
                spawn_nonce: [9; 32],
            },
            BrokerOffer {
                rpc_min: 1,
                rpc_max: 2,
                known_features: 0b0011,
                required_features: 0b0001,
                pinned_digest: [7; 32],
                launched_digest: [7; 32],
                spawn_nonce: [9; 32],
                config: BindingConfigOffer::default(),
            },
        )
    }

    /// The broker's bounds on the settings: ALLOW an object of up to 32 KiB (leading JSON whitespace allowed);
    /// DENY one byte over, non-UTF-8 bytes and every non-object.
    #[test]
    fn binding_config_bounds() {
        let offer = |b: &[u8]| BindingConfigOffer {
            settings_json: b.to_vec(),
        };
        assert_eq!(BindingConfigOffer::default().check(), Ok(()));
        let mut full = vec![b' '; MAX_SETTINGS_JSON - 2];
        full.extend_from_slice(b"{}");
        assert_eq!(offer(&full).check(), Ok(()));
        assert_eq!(offer(b"\n {\"a\":1}").check(), Ok(()));
        let mut over = full.clone();
        over.push(b' ');
        assert_eq!(offer(&over).check(), Err(ConfigRefusal::TooLarge));
        assert_eq!(offer(b"{\"\xff\":1}").check(), Err(ConfigRefusal::NotUtf8));
        for bad in [&b"[]"[..], b"\"x\"", b"1", b"null", b"", b"  ", b"\x0c{}"] {
            assert_eq!(
                offer(bad).check(),
                Err(ConfigRefusal::NotAnObject),
                "{bad:?}"
            );
        }
        assert!(!format!("{:?}", offer(b"{\"token\":\"hunter2\"}")).contains("hunter2"));
    }

    #[test]
    fn ct_ext_21_hello_negotiation() {
        let (w, b) = pair();
        assert_eq!(
            negotiate(&w, &b),
            Ok(Agreed {
                rpc_version: 2,
                features: 0b0011
            }),
            "positive: highest common version, optional bit 0b0100 ignored"
        );

        let mut w2 = w.clone();
        w2.rpc_min = 3;
        assert_eq!(negotiate(&w2, &b), Err(HelloRefusal::NoCommonVersion));
        assert_eq!(
            HelloRefusal::NoCommonVersion.ext_error(),
            ExtError::RpcVersionUnsupported
        );

        let mut w3 = w.clone();
        w3.required_features = 0b1000;
        assert_eq!(
            negotiate(&w3, &b),
            Err(HelloRefusal::UnknownRequiredFeature)
        );

        let mut b4 = b.clone();
        b4.required_features = 0b0010;
        b4.known_features = 0b0011;
        let mut w4 = w.clone();
        w4.optional_features = 0;
        assert_eq!(
            negotiate(&w4, &b4),
            Err(HelloRefusal::MissingRequiredFeature)
        );
        w4.optional_features = 0b0010;
        assert!(
            negotiate(&w4, &b4).is_ok(),
            "positive pair: offering the required bit succeeds"
        );

        let mut b5 = b.clone();
        b5.launched_digest = [8; 32];
        assert_eq!(negotiate(&w, &b5), Err(HelloRefusal::DigestMismatch));
        let mut b6 = b.clone();
        b6.pinned_digest = [8; 32];
        assert_eq!(negotiate(&w, &b6), Err(HelloRefusal::DigestMismatch));

        let mut b7 = b;
        b7.spawn_nonce = [0; 32];
        assert_eq!(negotiate(&w, &b7), Err(HelloRefusal::NonceMismatch));
    }

    #[test]
    fn nonce_checked_before_digest_and_version() {
        let (w, mut b) = pair();
        b.spawn_nonce = [0; 32];
        b.pinned_digest = [8; 32];
        b.rpc_min = 9;
        b.rpc_max = 9;
        assert_eq!(negotiate(&w, &b), Err(HelloRefusal::NonceMismatch));
        // with the nonce right, the digest is reported next
        b.spawn_nonce = w.spawn_nonce;
        assert_eq!(negotiate(&w, &b), Err(HelloRefusal::DigestMismatch));
        // both are peer-authentication failures (§6.1 since 0.3); version problems are not
        for r in [HelloRefusal::NonceMismatch, HelloRefusal::DigestMismatch] {
            assert_eq!(r.ext_error(), ExtError::WorkerUnauthenticated);
        }
        assert_eq!(
            HelloRefusal::NoCommonVersion.ext_error(),
            ExtError::RpcVersionUnsupported
        );
    }

    #[test]
    fn ct_eq_32_pairs() {
        let a = [5u8; 32];
        assert!(ct_eq_32(&a, &a.clone()));
        for i in [0usize, 15, 31] {
            let mut d = a;
            d[i] ^= 1;
            assert!(!ct_eq_32(&a, &d), "difference at byte {i} not seen");
        }
    }
}
