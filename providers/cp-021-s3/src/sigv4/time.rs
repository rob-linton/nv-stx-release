//! `x-amz-date` (`yyyymmddThhmmssZ`, UTC) to Unix milliseconds.

use super::SigV4Error;

fn digits(b: &[u8]) -> Option<i64> {
    b.iter().try_fold(0i64, |acc, &c| {
        if c.is_ascii_digit() {
            acc.checked_mul(10)?
                .checked_add(i64::from(c.wrapping_sub(b'0')))
        } else {
            None
        }
    })
}

/// Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant's `days_from_civil`), for years 1970..=9999.
/// (S4.6 Object Lock slice 2: `retention::parse_retain_until` reads a RetainUntilDate with it too.)
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> Option<i64> {
    let (y, m) = if m <= 2 {
        (y.checked_sub(1)?, m.checked_add(9)?)
    } else {
        (y, m.checked_sub(3)?)
    };
    let era = y.checked_div(400)?;
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let doy = m
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(d)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe.checked_div(4)?)?
        .checked_sub(yoe.checked_div(100)?)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Parse `x-amz-date`. Returns the 16 bytes and the Unix-millisecond time.
///
/// # Errors
/// [`SigV4Error::AuthHeaderMalformed`] for any other form or an impossible date or time.
pub fn parse_amz_date(value: &[u8]) -> Result<([u8; 16], i64), SigV4Error> {
    let bad = SigV4Error::AuthHeaderMalformed;
    let raw: [u8; 16] = value.try_into().map_err(|_| bad)?;
    let field = |a: usize, b: usize| raw.get(a..b).and_then(digits);
    if raw.get(8) != Some(&b'T') || raw.get(15) != Some(&b'Z') {
        return Err(bad);
    }
    let (y, mo, d) = (
        field(0, 4).ok_or(bad)?,
        field(4, 6).ok_or(bad)?,
        field(6, 8).ok_or(bad)?,
    );
    let (h, mi, s) = (
        field(9, 11).ok_or(bad)?,
        field(11, 13).ok_or(bad)?,
        field(13, 15).ok_or(bad)?,
    );
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(bad),
    };
    if y < 1970 || d == 0 || d > dim || h > 23 || mi > 59 || s > 59 {
        return Err(bad);
    }
    let secs = days_from_civil(y, mo, d)
        .and_then(|days| days.checked_mul(86_400))
        .and_then(|v| v.checked_add(h.checked_mul(3_600)?))
        .and_then(|v| v.checked_add(mi.checked_mul(60)?))
        .and_then(|v| v.checked_add(s))
        .ok_or(bad)?;
    Ok((raw, secs.checked_mul(1_000).ok_or(bad)?))
}
