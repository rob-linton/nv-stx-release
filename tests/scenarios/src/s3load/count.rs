//! The counting rules: the only place the driver credits bytes (D36 T1 pre-registration §3; MASTER_PLAN §9.11.18).
//!
//! - **PUT:** an object is *acknowledged* when the response is 200 and its ETag is `"` + the generator's MD5 hex
//!   + `"` (SEAM-07 §3.11 single-PUT ETag). It is *credited* only after a later read-back returns exactly its bytes.
//! - **GET:** a body is credited only when the status is 200, its length is the object's size and its streamed
//!   SHA-256 equals the generator's.
//!
//! Everything else credits nothing and is recorded with its [`Refusal`] reason.

use std::collections::BTreeMap;

/// Why an operation was not credited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The HTTP status was not 200.
    Status(u16),
    /// A PUT response carried no `ETag`.
    EtagMissing,
    /// A PUT response's `ETag` was not the generator's MD5.
    EtagMismatch,
    /// A GET body's length differed from the object's size.
    LengthMismatch { got: u64, want: u64 },
    /// A GET body's SHA-256 differed from the generator's.
    DigestMismatch,
    /// A PUT was acknowledged but its read-back failed (with the read-back's own reason).
    ReadbackFailed(Box<Refusal>),
    /// The request never got a complete response (connection error, timeout, malformed response).
    Transport(String),
}

impl Refusal {
    /// A stable label for counting.
    pub fn label(&self) -> String {
        match self {
            Self::Status(s) => format!("status-{s}"),
            Self::EtagMissing => "etag-missing".into(),
            Self::EtagMismatch => "etag-mismatch".into(),
            Self::LengthMismatch { .. } => "length-mismatch".into(),
            Self::DigestMismatch => "digest-mismatch".into(),
            Self::ReadbackFailed(r) => format!("readback-{}", r.label()),
            Self::Transport(_) => "transport".into(),
        }
    }
}

/// The PUT acknowledgement rule.
pub fn check_put(status: u16, etag: Option<&str>, want_md5_hex: &str) -> Result<(), Refusal> {
    if status != 200 {
        return Err(Refusal::Status(status));
    }
    let e = etag.ok_or(Refusal::EtagMissing)?;
    if e.trim() != format!("\"{want_md5_hex}\"") {
        return Err(Refusal::EtagMismatch);
    }
    Ok(())
}

/// The GET verification rule.
pub fn check_get(
    status: u16,
    got_len: u64,
    want_len: u64,
    got_sha: &[u8; 32],
    want_sha: &[u8; 32],
) -> Result<(), Refusal> {
    if status != 200 {
        return Err(Refusal::Status(status));
    }
    if got_len != want_len {
        return Err(Refusal::LengthMismatch {
            got: got_len,
            want: want_len,
        });
    }
    if got_sha != want_sha {
        return Err(Refusal::DigestMismatch);
    }
    Ok(())
}

/// How many transport error texts a tally keeps (the first ones, in completion order).
pub const TRANSPORT_SAMPLE: usize = 4;
/// The longest transport error text kept, in characters.
pub const TRANSPORT_TEXT_MAX: usize = 240;

/// Credited bytes and objects, and refusals by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    pub credited_bytes: u64,
    pub credited_objects: u64,
    pub refused: BTreeMap<String, u64>,
    /// The first [`TRANSPORT_SAMPLE`] texts of the `transport` refusals, a read-back's included. A `transport` count
    /// alone cannot say why the request got no complete response (T1-37 r4's one refused PUT, D36 T1-37 plan §2.2).
    /// It is record-only: the count in `refused` stays the figure, and nothing is decided on the text.
    pub transport_errors: Vec<String>,
}

impl Tally {
    pub fn credit(&mut self, bytes: u64) {
        self.credited_bytes += bytes;
        self.credited_objects += 1;
    }

    pub fn refuse(&mut self, r: &Refusal) {
        *self.refused.entry(r.label()).or_default() += 1;
        let mut cur = r;
        while let Refusal::ReadbackFailed(inner) = cur {
            cur = inner;
        }
        if let Refusal::Transport(text) = cur
            && self.transport_errors.len() < TRANSPORT_SAMPLE
        {
            self.transport_errors
                .push(text.chars().take(TRANSPORT_TEXT_MAX).collect());
        }
    }

    pub fn refused_total(&self) -> u64 {
        self.refused.values().sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_is_acknowledged_only_with_the_exact_md5_etag() {
        let md5 = "900150983cd24fb0d6963f7d28e17f72";
        // PRESERVE
        assert_eq!(
            check_put(200, Some("\"900150983cd24fb0d6963f7d28e17f72\""), md5),
            Ok(())
        );
        // DENY
        assert_eq!(
            check_put(500, Some("\"900150983cd24fb0d6963f7d28e17f72\""), md5),
            Err(Refusal::Status(500))
        );
        assert_eq!(check_put(200, None, md5), Err(Refusal::EtagMissing));
        assert_eq!(
            check_put(200, Some("\"900150983cd24fb0d6963f7d28e17f73\""), md5),
            Err(Refusal::EtagMismatch)
        );
        assert_eq!(
            check_put(200, Some("900150983cd24fb0d6963f7d28e17f72"), md5),
            Err(Refusal::EtagMismatch),
            "unquoted"
        );
        assert_eq!(
            check_put(200, Some("\"900150983cd24fb0d6963f7d28e17f72-1\""), md5),
            Err(Refusal::EtagMismatch),
            "multipart form"
        );
    }

    #[test]
    fn get_is_credited_only_with_exact_length_and_digest() {
        let a = [1u8; 32];
        let mut b = a;
        b[31] ^= 1;
        assert_eq!(check_get(200, 10, 10, &a, &a), Ok(()));
        assert_eq!(check_get(404, 10, 10, &a, &a), Err(Refusal::Status(404)));
        assert_eq!(
            check_get(200, 9, 10, &a, &a),
            Err(Refusal::LengthMismatch { got: 9, want: 10 })
        );
        assert_eq!(check_get(200, 10, 10, &b, &a), Err(Refusal::DigestMismatch));
    }

    #[test]
    fn tally_counts_credit_and_refusals_apart() {
        let mut t = Tally::default();
        t.credit(64);
        t.credit(64);
        t.refuse(&Refusal::DigestMismatch);
        t.refuse(&Refusal::ReadbackFailed(Box::new(Refusal::DigestMismatch)));
        assert_eq!(
            (t.credited_bytes, t.credited_objects, t.refused_total()),
            (128, 2, 2)
        );
        assert_eq!(t.refused.get("readback-digest-mismatch"), Some(&1));
        // no transport refusal, no text
        assert!(t.transport_errors.is_empty());
    }

    #[test]
    fn transport_refusals_keep_their_first_texts_bounded() {
        let mut t = Tally::default();
        t.refuse(&Refusal::Status(503)); // a status refusal has no transport text
        t.refuse(&Refusal::Transport(
            "read response: connection reset".into(),
        ));
        t.refuse(&Refusal::ReadbackFailed(Box::new(Refusal::Transport(
            "x".repeat(TRANSPORT_TEXT_MAX + 50),
        ))));
        for i in 0..5 {
            t.refuse(&Refusal::Transport(format!("timeout {i}")));
        }
        assert_eq!(t.refused.get("transport"), Some(&6), "every one is counted");
        assert_eq!(t.refused.get("readback-transport"), Some(&1));
        assert_eq!(
            t.transport_errors.len(),
            TRANSPORT_SAMPLE,
            "the texts are capped"
        );
        assert_eq!(t.transport_errors[0], "read response: connection reset");
        assert_eq!(t.transport_errors[1].chars().count(), TRANSPORT_TEXT_MAX);
        assert_eq!(t.transport_errors[2], "timeout 0");
    }
}
