//! The session-control bodies of `nvcc/1` that S1.9 C1b carries besides HELLO / HELLO_ACK (SEAM-23 §3.9.2; owner
//! ruling R-C3, 7 November 2026): `GOAWAY` and `SESSION_ERROR`. `PING` and `PONG` carry 8 opaque bytes and need no
//! codec ([`PING_BODY_LEN`]).
//!
//! Both bodies follow the §3.9.3 rules in [`crate::cbor`] (deterministic CBOR, integer keys, key `0` the critical
//! list, unlisted unknown keys ignored).
//!
//! - `GOAWAY` (§3.9.2): `{1: last_accepted_stream uint, 2: reason uint, 3: retry_after_ms uint}`. The seam gives the
//!   reason no code table; this crate carries a SEAM-20 `ErrorCode` value there (for a superseded session
//!   `CON_SESSION_SUPERSEDED`). The seam text owes that row.
//! - `SESSION_ERROR` (§3.9.2): `{1: error-status, 2: detail tstr ≤ 256}`. The seam names SEAM-20's `ErrorStatus` and
//!   gives it no CBOR form; this crate carries its first four fields under their `ErrorStatus` field numbers, `{1:
//!   code, 2: kind, 3: retry, 4: effect}` (u32 each), the rest of `ErrorStatus` (guard, origin, vendor, ...) never
//!   crossing the channel to the card. Unknown keys inside it are ignored, like every nested map (R-C1). The seam text
//!   owes that row too.

use nv_stx_dcbor::DValue;

use crate::cbor::{
    BodyError, Res, body, decode_value, encode_body, need, nested_map, text, u, uint,
};

/// A `PING` / `PONG` body is exactly 8 opaque bytes, echoed (§3.9.2).
pub const PING_BODY_LEN: usize = 8;

/// §3.8 channel route: its last segment, after `/v1/system/registered-devices/{device_id}` (both ends name it).
pub const CHANNEL_SUFFIX: &str = "/channel";
/// §3.8 request and response content type of the channel route.
pub const CHANNEL_CONTENT_TYPE: &str = "application/vnd.nv-stx.channel.v1";
/// §3.8 request header: the card's binding generation (redundant with HELLO key 8).
pub const BINDING_GENERATION_HEADER: &str = "nv-stx-binding-generation";
/// §3.8 request header: the card's credential generation (redundant with HELLO key 9).
pub const CREDENTIAL_GENERATION_HEADER: &str = "nv-stx-credential-generation";

/// The longest `SESSION_ERROR` detail, in bytes (§3.9.2 `detail tstr ≤ 256`).
pub const MAX_DETAIL: usize = 256;

/// The `GOAWAY` body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoAway {
    /// Key 1: the highest stream the sender accepted.
    pub last_accepted_stream: u64,
    /// Key 2: a SEAM-20 `ErrorCode` value.
    pub reason: u32,
    /// Key 3: 0 = no hint.
    pub retry_after_ms: u64,
}

impl GoAway {
    /// Encode the body.
    ///
    /// # Errors
    /// `Malformed` if the encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        encode_body(
            vec![
                (u(1), u(self.last_accepted_stream)),
                (u(2), u(u64::from(self.reason))),
                (u(3), u(self.retry_after_ms)),
            ],
            &[],
            3,
        )
    }

    /// Decode a `GOAWAY` body.
    ///
    /// # Errors
    /// `Malformed` (not one `nvstx-dcbor-v1` item), `UnknownCriticalKey`, `Rule` (a missing key, a wrong type, a
    /// reason above `u32`).
    pub fn decode(bytes: &[u8]) -> Result<GoAway, BodyError> {
        let v = decode_value(bytes)?;
        let b = body(&v, 3, "GOAWAY is not a map")?;
        Ok(GoAway {
            last_accepted_stream: uint(
                b.need(1, "GOAWAY key 1 is missing")?,
                "GOAWAY key 1 is not a uint",
            )?,
            reason: u32_of(
                b.need(2, "GOAWAY key 2 is missing")?,
                "GOAWAY key 2 is not a u32",
            )?,
            retry_after_ms: uint(
                b.need(3, "GOAWAY key 3 is missing")?,
                "GOAWAY key 3 is not a uint",
            )?,
        })
    }
}

/// The four `ErrorStatus` fields `SESSION_ERROR` carries (SEAM-20 `ErrorStatus` fields 1-4, wire values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusFields {
    /// `ErrorStatus` \[1\]: the `ErrorCode`; never 0.
    pub code: u32,
    /// \[2\]: the `ErrorKind` wire value.
    pub kind: u32,
    /// \[3\]: the `RetryClass` wire value.
    pub retry: u32,
    /// \[4\]: the `Effect` wire value.
    pub effect: u32,
}

/// The `SESSION_ERROR` body; the sender closes after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionError {
    /// Key 1.
    pub status: StatusFields,
    /// Key 2: at most [`MAX_DETAIL`] bytes; never secret material.
    pub detail: String,
}

impl SessionError {
    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for a code of 0 or a detail over [`MAX_DETAIL`] bytes, so the encoder never writes what the decoder
    /// refuses.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        check(self.status.code, &self.detail)?;
        let s = self.status;
        encode_body(
            vec![
                (
                    u(1),
                    DValue::Map(vec![
                        (u(1), u(u64::from(s.code))),
                        (u(2), u(u64::from(s.kind))),
                        (u(3), u(u64::from(s.retry))),
                        (u(4), u(u64::from(s.effect))),
                    ]),
                ),
                (u(2), DValue::Text(self.detail.clone())),
            ],
            &[],
            2,
        )
    }

    /// Decode a `SESSION_ERROR` body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `UnknownKey` (key 0 or a non-uint key in the status map), `Rule`.
    pub fn decode(bytes: &[u8]) -> Result<SessionError, BodyError> {
        let v = decode_value(bytes)?;
        let b = body(&v, 2, "SESSION_ERROR is not a map")?;
        let e = nested_map(
            b.need(1, "SESSION_ERROR key 1 is missing")?,
            "SESSION_ERROR key 1 is not a map",
        )?;
        let field = |k: u64, what: &'static str| -> Res<u32> { u32_of(need(e, k, what)?, what) };
        let status = StatusFields {
            code: field(1, "error-status code is not a u32")?,
            kind: field(2, "error-status kind is not a u32")?,
            retry: field(3, "error-status retry is not a u32")?,
            effect: field(4, "error-status effect is not a u32")?,
        };
        let detail = text(
            b.need(2, "SESSION_ERROR key 2 is missing")?,
            "SESSION_ERROR key 2 is not text",
        )?
        .to_owned();
        check(status.code, &detail)?;
        Ok(SessionError { status, detail })
    }
}

fn check(code: u32, detail: &str) -> Res<()> {
    if code == 0 {
        return Err(BodyError::Rule("error-status code is 0"));
    }
    if detail.len() > MAX_DETAIL {
        return Err(BodyError::Rule("SESSION_ERROR detail is over 256 bytes"));
    }
    Ok(())
}

fn u32_of(v: &DValue, what: &'static str) -> Res<u32> {
    u32::try_from(uint(v, what)?).map_err(|_| BodyError::Rule(what))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The bytes are written by hand from RFC 8949 §4.2.1 (shortest heads, keys ascending), not from the encoder.
    #[test]
    fn goaway_encodes_to_the_hand_written_bytes_and_back() {
        let g = GoAway {
            last_accepted_stream: 0,
            reason: 0x0017_0021,
            retry_after_ms: 1000,
        };
        // a3 | 01 00 | 02 1a 00170021 | 03 19 03e8
        let want = unhex("a30100021a00170021031903e8");
        assert_eq!(g.encode().unwrap(), want);
        assert_eq!(GoAway::decode(&want).unwrap(), g);
        // an unlisted unknown key is ignored; a listed unknown critical key and a reason above u32 are refused
        let extra = unhex("a401000201030004f5");
        assert_eq!(GoAway::decode(&extra).unwrap().reason, 1);
        assert_eq!(
            GoAway::decode(&unhex("a50081040100020103000400")),
            Err(BodyError::UnknownCriticalKey(4))
        );
        assert!(matches!(
            GoAway::decode(&unhex("a30100021b00000001000000000300")),
            Err(BodyError::Rule(_))
        ));
    }

    #[test]
    fn session_error_encodes_to_the_hand_written_bytes_and_back() {
        let e = SessionError {
            status: StatusFields {
                code: 0x0017_000a,
                kind: 3,
                retry: 1,
                effect: 0,
            },
            detail: "stale".into(),
        };
        // a2 | 01 a4 01 1a 0017000a 02 03 03 01 04 00 | 02 65 "stale"
        let want = unhex("a201a4011a0017000a02030301040002657374616c65");
        assert_eq!(e.encode().unwrap(), want);
        assert_eq!(SessionError::decode(&want).unwrap(), e);
        // R-C1: an unknown key 5 in the status map is ignored; key 0 there is refused
        let five = unhex("a201a5011a0017000a020303010400050002657374616c65");
        assert_eq!(SessionError::decode(&five).unwrap(), e);
        let zero = unhex("a201a50000011a0017000a02030301040002657374616c65");
        assert_eq!(SessionError::decode(&zero), Err(BodyError::UnknownKey));
        // code 0 and a 257-byte detail are refused both ways
        let mut bad = e.clone();
        bad.status.code = 0;
        assert!(bad.encode().is_err());
        let mut long = e.clone();
        long.detail = "x".repeat(MAX_DETAIL + 1);
        assert!(long.encode().is_err());
        long.detail.pop();
        let ok = long.encode().unwrap();
        assert_eq!(SessionError::decode(&ok).unwrap().detail.len(), MAX_DETAIL);
    }
}
