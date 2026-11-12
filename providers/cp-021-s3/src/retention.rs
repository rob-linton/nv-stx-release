//! S4.6 Object Lock slice 2 (route A, WIP): PutObjectRetention and GetObjectRetention on the wire (SEAM-07 §3.17).
//!
//! - [`parse_retention`] reads the `Retention` document, `<Mode>GOVERNANCE|COMPLIANCE</Mode>` then
//!   `<RetainUntilDate>`, through the same bounded cursor as `LegalHold`, so a DTD, an entity or any other element is
//!   refused (SEAM-07 INV-S3-08). An empty `<Retention/>` asks to clear the retention, which storage allows only as a
//!   GOVERNANCE weakening (SEAM-06 §3.14.2).
//! - [`parse_retain_until`] reads an RFC 3339 UTC instant (`YYYY-MM-DDTHH:MM:SS[.fraction]Z`) to Unix milliseconds;
//!   a fraction below a millisecond is truncated, never rounded up. An offset other than `Z` is refused.
//! - [`bypass_governance`] is `true` only for exactly one `x-amz-bypass-governance-retention: true` (SEAM-07
//!   INV-S3-26: the literal `true`). It is the header half of the bypass; the permission half is SEAM-14's decision,
//!   and storage takes the bypass only from a verified `RETENTION_BYPASS` token (SEAM-06 §3.14.2).
//! - [`render_retention`] writes GetObjectRetention's document.
//!
//! The rules themselves (COMPLIANCE never weakened, GOVERNANCE weakened only with permission and header, a new date
//! after the qualified upper bound) are `nv_stx_locks::retention::evaluate_retention_change`, run by storage; nothing
//! here decides a change.

use nv_stx_errors::s3 as codes;
use nv_stx_s3::adapter::{ParsedRequest, S3Error};

/// The largest `Retention` document read (the tagging bound).
pub const BODY_MAX: usize = crate::tagging::BODY_MAX;

/// A parsed `Retention` document: `None` clears the retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionDoc {
    /// `true` for COMPLIANCE, `false` for GOVERNANCE.
    pub compliance: bool,
    /// The RetainUntilDate, Unix milliseconds.
    pub retain_until_ms: i64,
}

fn malformed() -> S3Error {
    S3Error::code(codes::S3_XML_MALFORMED)
}

/// A PutObjectRetention body (module documentation).
///
/// # Errors
/// `S3_MISSING_BODY` for an empty body; `S3_CONTROL_TOO_LARGE` above [`BODY_MAX`]; `S3_XML_MALFORMED` for a document
/// outside the shape, a mode other than exactly `GOVERNANCE` or `COMPLIANCE`, a mode without a date or a date without
/// a mode, or a date [`parse_retain_until`] refuses.
pub fn parse_retention(body: &[u8]) -> Result<Option<RetentionDoc>, S3Error> {
    use crate::complete::Cursor;
    if body.is_empty() {
        return Err(S3Error::code(codes::S3_MISSING_BODY));
    }
    if body.len() > BODY_MAX {
        return Err(S3Error::code(codes::S3_CONTROL_TOO_LARGE));
    }
    let mut c = Cursor::new(body);
    c.prolog()?;
    c.open("Retention", true)?;
    c.ws();
    // an empty document clears the retention
    if c.close("Retention").is_ok() {
        c.ws();
        return if c.at_end() {
            Ok(None)
        } else {
            Err(malformed())
        };
    }
    c.open("Mode", false)?;
    let compliance = match c.text(10)?.as_slice() {
        b"GOVERNANCE" => false,
        b"COMPLIANCE" => true,
        _ => return Err(malformed()),
    };
    c.close("Mode")?;
    c.ws();
    c.open("RetainUntilDate", false)?;
    let text = c.text(40)?;
    let retain_until_ms = parse_retain_until(&text).ok_or_else(malformed)?;
    c.close("RetainUntilDate")?;
    c.ws();
    c.close("Retention")?;
    c.ws();
    if !c.at_end() {
        return Err(malformed());
    }
    Ok(Some(RetentionDoc {
        compliance,
        retain_until_ms,
    }))
}

fn digits(b: &[u8]) -> Option<i64> {
    if b.is_empty() {
        return None;
    }
    b.iter().try_fold(0i64, |acc, &c| {
        if c.is_ascii_digit() {
            acc.checked_mul(10)?
                .checked_add(i64::from(c.wrapping_sub(b'0')))
        } else {
            None
        }
    })
}

/// An RFC 3339 UTC instant, `YYYY-MM-DDTHH:MM:SS[.fraction]Z` (years 1970..=9999), to Unix milliseconds; `None` for
/// any other form, an impossible date or time, or an offset other than `Z`.
pub fn parse_retain_until(text: &[u8]) -> Option<i64> {
    let field = |a: usize, b: usize| text.get(a..b).and_then(digits);
    let at = |i: usize, c: u8| text.get(i) == Some(&c);
    if !(at(4, b'-')
        && at(7, b'-')
        && (at(10, b'T') || at(10, b't'))
        && at(13, b':')
        && at(16, b':'))
    {
        return None;
    }
    let (y, mo, d) = (field(0, 4)?, field(5, 7)?, field(8, 10)?);
    let (h, mi, s) = (field(11, 13)?, field(14, 16)?, field(17, 19)?);
    // the rest: an optional fraction of 1..=9 digits, then exactly `Z`
    let rest = text.get(19..)?;
    let (fraction, zone) = match rest.first() {
        Some(b'.') => {
            let n = rest
                .get(1..)?
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count();
            if n == 0 || n > 9 {
                return None;
            }
            (
                rest.get(1..n.checked_add(1)?)?,
                rest.get(n.checked_add(1)?..)?,
            )
        }
        _ => (&b""[..], rest),
    };
    if zone != b"Z" && zone != b"z" {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if y < 1970 || d == 0 || d > dim || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    // milliseconds: the first three fraction digits, padded; the rest truncated
    let mut ms = 0i64;
    for i in 0..3 {
        let digit = fraction
            .get(i)
            .map_or(0, |c| i64::from(c.wrapping_sub(b'0')));
        ms = ms.checked_mul(10)?.checked_add(digit)?;
    }
    crate::sigv4::time::days_from_civil(y, mo, d)?
        .checked_mul(86_400)?
        .checked_add(h.checked_mul(3_600)?)?
        .checked_add(mi.checked_mul(60)?)?
        .checked_add(s)?
        .checked_mul(1_000)?
        .checked_add(ms)
}

/// Whether the request asks for the GOVERNANCE bypass: exactly one `x-amz-bypass-governance-retention` whose value is
/// the literal `true` (SEAM-07 INV-S3-26; any other value, or the header twice, is no bypass, never an error).
pub fn bypass_governance(req: &ParsedRequest<'_>) -> bool {
    let mut values = req
        .headers()
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"x-amz-bypass-governance-retention"))
        .map(|(_, v)| v.trim_ascii());
    matches!((values.next(), values.next()), (Some(b"true"), None))
}

/// GetObjectRetention's document for a retention.
pub fn render_retention(doc: RetentionDoc) -> Option<String> {
    let date = crate::list::iso8601_ms(u64::try_from(doc.retain_until_ms).ok()?)?;
    let mut body = String::from(crate::adapter::XML_DECL);
    body.push_str("<Retention xmlns=\"");
    body.push_str(crate::adapter::S3_XMLNS);
    body.push_str("\"><Mode>");
    body.push_str(if doc.compliance {
        "COMPLIANCE"
    } else {
        "GOVERNANCE"
    });
    body.push_str("</Mode><RetainUntilDate>");
    body.push_str(&date);
    body.push_str("</RetainUntilDate></Retention>");
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ALLOW: the AWS document (with and without the declaration and namespace), both modes, a fraction, and the empty
    /// document (a clear). DENY: an empty body, another root, a missing, repeated or lower-case mode, a mode without a
    /// date, a date without a mode, a bad date, trailing content and a DTD.
    #[test]
    fn a_retention_document_names_a_mode_and_a_date_or_nothing() {
        let ns = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                  <Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>COMPLIANCE</Mode>\
                  <RetainUntilDate>2030-01-02T03:04:05Z</RetainUntilDate></Retention>";
        assert_eq!(
            parse_retention(ns.as_bytes()).unwrap(),
            Some(RetentionDoc {
                compliance: true,
                retain_until_ms: 1_893_553_445_000
            })
        );
        assert_eq!(
            parse_retention(
                b"<Retention>\n  <Mode>GOVERNANCE</Mode>\n  \
                  <RetainUntilDate>2030-01-02T03:04:05.678912Z</RetainUntilDate>\n</Retention>"
            )
            .unwrap(),
            Some(RetentionDoc {
                compliance: false,
                retain_until_ms: 1_893_553_445_678
            })
        );
        assert_eq!(parse_retention(b"<Retention></Retention>").unwrap(), None);
        assert_eq!(
            parse_retention(b"").unwrap_err().error().code(),
            codes::S3_MISSING_BODY
        );
        for bad in [
            &b"<LegalHold><Status>ON</Status></LegalHold>"[..],
            b"<Retention><Mode>GOVERNANCE</Mode></Retention>",
            b"<Retention><RetainUntilDate>2030-01-02T03:04:05Z</RetainUntilDate></Retention>",
            b"<Retention><Mode>governance</Mode><RetainUntilDate>2030-01-02T03:04:05Z</RetainUntilDate></Retention>",
            b"<Retention><Mode>LEGAL</Mode><RetainUntilDate>2030-01-02T03:04:05Z</RetainUntilDate></Retention>",
            b"<Retention><Mode>GOVERNANCE</Mode><Mode>GOVERNANCE</Mode></Retention>",
            b"<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2030-13-02T03:04:05Z</RetainUntilDate></Retention>",
            b"<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2030-01-02T03:04:05Z</RetainUntilDate></Retention>x",
            b"<!DOCTYPE Retention [<!ENTITY m \"GOVERNANCE\">]><Retention><Mode>&m;</Mode></Retention>",
        ] {
            assert!(
                parse_retention(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    /// ALLOW: `Z` (either case), 1 to 9 fraction digits (truncated to milliseconds), 29 February of a leap year, the
    /// epoch. DENY: an offset, no zone, no seconds, a space separator, 10 fraction digits, an empty fraction, 29
    /// February of a common year, hour 24, a year before 1970.
    #[test]
    fn a_retain_until_date_is_rfc3339_utc() {
        for (text, ms) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2030-01-02T03:04:05z", 1_893_553_445_000),
            ("2030-01-02t03:04:05.1Z", 1_893_553_445_100),
            ("2030-01-02T03:04:05.123456789Z", 1_893_553_445_123),
            ("2028-02-29T00:00:00Z", 1_835_395_200_000),
        ] {
            assert_eq!(parse_retain_until(text.as_bytes()), Some(ms), "{text}");
        }
        for text in [
            "2030-01-02T03:04:05+00:00",
            "2030-01-02T03:04:05",
            "2030-01-02T03:04Z",
            "2030-01-02 03:04:05Z",
            "2030-01-02T03:04:05.1234567891Z",
            "2030-01-02T03:04:05.Z",
            "2027-02-29T00:00:00Z",
            "2030-01-02T24:00:00Z",
            "1969-12-31T23:59:59Z",
        ] {
            assert_eq!(parse_retain_until(text.as_bytes()), None, "{text}");
        }
    }

    /// A rendered document parses back to the same retention.
    #[test]
    fn a_rendered_retention_parses_back() {
        for doc in [
            RetentionDoc {
                compliance: true,
                retain_until_ms: 1_893_553_445_678,
            },
            RetentionDoc {
                compliance: false,
                retain_until_ms: 0,
            },
        ] {
            let text = render_retention(doc).unwrap();
            assert_eq!(parse_retention(text.as_bytes()).unwrap(), Some(doc));
        }
    }
}
