//! The per-launch supervisor-channel instance token (SEAM-19 §3.6 `UnitControl.instance_token`, §3.7 peer check;
//! SEAM-17 §3.21.1 `HelloAck.instance_token`).
//!
//! - **Who makes it.** nv-stx-agent draws a fresh token from the OS CSPRNG ([`InstanceToken::generate`]) for every
//!   start or restart of a role unit and hands it to the helper's `UnitControl`, which places it in that launch's unit
//!   environment as [`INSTANCE_TOKEN_ENV`]: 64 lowercase hex characters ([`InstanceToken::env_value`]).
//! - **Who returns it.** The role reads the variable ([`InstanceToken::from_env`]) and returns the 32 raw bytes in
//!   `HelloAck.instance_token` ([`InstanceToken::wire_bytes`]).
//! - **Who checks it.** The agent compares the returned bytes with the current launch's token in constant time
//!   ([`InstanceToken::matches_wire`]) and refuses to manage the role when they differ, so a stale or foreign process
//!   with the right uid is never managed as the current launch.
//!
//! A missing, malformed (not exactly 64 lowercase hex characters, or not 32 bytes on the wire) or all-zero token is
//! refused. The type has no `Clone`, `PartialEq`, `Display` or serde form, and its `Debug` prints no byte of it, so it
//! cannot reach a log through formatting.
//!
//! It lives here, beside SEAM-19's helper types, because both ends need it: `nv-stx-mgmt-api` (the SCC message set,
//! SEAM-17) depends on this crate through the listed L1 same-layer edge (`schemas/workspace/layers.toml`).

use core::fmt;
use std::ffi::OsStr;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

/// Length of the token in bytes (the `HelloAck.instance_token` wire form).
pub const INSTANCE_TOKEN_LEN: usize = 32;

/// Length of the token's unit-environment form: two lowercase hex characters per byte.
pub const INSTANCE_TOKEN_HEX_LEN: usize = 64;

/// The unit-environment variable that carries the token to the role process (SEAM-19 §3.6).
pub const INSTANCE_TOKEN_ENV: &str = "NVSTX_INSTANCE_TOKEN";

/// Why a token was refused. Carries no byte of the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceTokenError {
    /// The environment variable is not set.
    Missing,
    /// The environment form is not exactly 64 characters, or the wire form not exactly 32 bytes.
    Length {
        /// The length seen (characters or bytes).
        got: usize,
    },
    /// The environment form holds a character outside `0-9a-f` (upper case included) or is not UTF-8.
    NotLowerHex,
    /// Every byte is zero.
    AllZero,
    /// The OS CSPRNG failed; no token was made.
    Rng,
}

impl fmt::Display for InstanceTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(f, "{INSTANCE_TOKEN_ENV} is not set"),
            Self::Length { got } => write!(f, "instance token has length {got}"),
            Self::NotLowerHex => write!(f, "instance token is not lowercase hex"),
            Self::AllZero => write!(f, "instance token is all zero"),
            Self::Rng => write!(f, "the OS random source failed"),
        }
    }
}

impl std::error::Error for InstanceTokenError {}

/// The 32-byte per-launch token. Never all zero.
pub struct InstanceToken([u8; INSTANCE_TOKEN_LEN]);

impl InstanceToken {
    /// A fresh token from the OS CSPRNG (`aws-lc-rs` `SystemRandom`), for one launch of one role unit.
    ///
    /// # Errors
    /// [`InstanceTokenError::Rng`] if the random source fails; [`InstanceTokenError::AllZero`] for an all-zero draw.
    pub fn generate() -> Result<Self, InstanceTokenError> {
        let mut bytes = [0u8; INSTANCE_TOKEN_LEN];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| InstanceTokenError::Rng)?;
        Self::from_array(bytes)
    }

    fn from_array(bytes: [u8; INSTANCE_TOKEN_LEN]) -> Result<Self, InstanceTokenError> {
        if bytes.iter().all(|b| *b == 0) {
            return Err(InstanceTokenError::AllZero);
        }
        Ok(Self(bytes))
    }

    /// The wire form (`HelloAck.instance_token`): exactly 32 bytes, not all zero.
    ///
    /// # Errors
    /// [`InstanceTokenError::Length`] or [`InstanceTokenError::AllZero`].
    pub fn from_wire(bytes: &[u8]) -> Result<Self, InstanceTokenError> {
        let arr: [u8; INSTANCE_TOKEN_LEN] = bytes
            .try_into()
            .map_err(|_| InstanceTokenError::Length { got: bytes.len() })?;
        Self::from_array(arr)
    }

    /// The unit-environment form: exactly 64 lowercase hex characters, not all zero.
    ///
    /// # Errors
    /// [`InstanceTokenError::Length`], [`InstanceTokenError::NotLowerHex`] or [`InstanceTokenError::AllZero`].
    pub fn from_env_value(value: &str) -> Result<Self, InstanceTokenError> {
        let raw = value.as_bytes();
        if raw.len() != INSTANCE_TOKEN_HEX_LEN {
            return Err(InstanceTokenError::Length { got: raw.len() });
        }
        let mut bytes = [0u8; INSTANCE_TOKEN_LEN];
        let (pairs, _) = raw.as_chunks::<2>();
        for (out, [hi, lo]) in bytes.iter_mut().zip(pairs) {
            let (Some(hi), Some(lo)) = (lower_hex(*hi), lower_hex(*lo)) else {
                return Err(InstanceTokenError::NotLowerHex);
            };
            *out = hi.wrapping_shl(4) | lo;
        }
        Self::from_array(bytes)
    }

    /// The token from the role's environment, as `std::env::var_os(INSTANCE_TOKEN_ENV)` returns it (the caller reads
    /// the environment; this crate does no I/O).
    ///
    /// # Errors
    /// [`InstanceTokenError::Missing`] for `None`, [`InstanceTokenError::NotLowerHex`] for a value that is not UTF-8,
    /// otherwise as [`InstanceToken::from_env_value`].
    pub fn from_env(value: Option<&OsStr>) -> Result<Self, InstanceTokenError> {
        let value = value.ok_or(InstanceTokenError::Missing)?;
        let text = value.to_str().ok_or(InstanceTokenError::NotLowerHex)?;
        Self::from_env_value(text)
    }

    /// The unit-environment value: 64 lowercase hex characters. Only for the helper's `UnitControl` drop-in; never log
    /// it.
    pub fn env_value(&self) -> String {
        use fmt::Write as _;
        let mut s = String::with_capacity(INSTANCE_TOKEN_HEX_LEN);
        for b in &self.0 {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// The wire bytes for `HelloAck.instance_token`.
    pub fn wire_bytes(&self) -> &[u8; INSTANCE_TOKEN_LEN] {
        &self.0
    }

    /// Whether `wire` is exactly this token, compared in constant time over the 32 bytes (a different length is
    /// refused without comparing contents).
    pub fn matches_wire(&self, wire: &[u8]) -> bool {
        verify_slices_are_equal(&self.0, wire).is_ok()
    }
}

impl fmt::Debug for InstanceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstanceToken(<redacted>)")
    }
}

const fn lower_hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}
