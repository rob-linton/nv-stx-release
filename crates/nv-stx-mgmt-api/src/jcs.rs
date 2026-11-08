//! RFC 8785 JSON Canonicalization Scheme for the idempotency `body_digest` (SEAM-20 §3.16 "Binding digest").
//!
//! [`canonicalize`] parses a body as I-JSON (RFC 7493: UTF-8, no duplicate member names, no lone surrogate, numbers
//! that fit an IEEE 754 double) and writes its RFC 8785 form: members sorted by their names' UTF-16 code units,
//! strings with the minimal escapes of RFC 8785 §3.2.2.2, and numbers in the ECMAScript `Number.prototype.toString`
//! form (ECMA-262 §7.1.12.1, with "Note 2"), [`es6_number`]. Its own parser keeps each number's token text, so the
//! double is the correctly rounded value of the token (`str::parse::<f64>`), never serde_json's best-effort float.
//!
//! [`body_digest_input`] is what the caller hashes for `body_digest`: the canonical JSON with the route's secret
//! inputs removed first (SEAM-20 §3.16 "Secret inputs are never digested"), or the raw bytes of a non-JSON body.

use core::fmt;

/// The deepest nesting accepted (arrays and objects).
pub const MAX_DEPTH: usize = 128;

/// Why a body has no canonical form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JcsError {
    /// Not JSON, or not I-JSON (the text says which rule, and where).
    Invalid(String),
    /// A number outside the double range (RFC 8785 §3.2.2.3: NaN and Infinity are refused).
    NumberOutOfRange,
    /// Secret inputs were named, but the body is not a JSON object.
    NotAnObject,
}

impl fmt::Display for JcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(why) => write!(f, "not I-JSON: {why}"),
            Self::NumberOutOfRange => f.write_str("a number is outside the IEEE 754 double range"),
            Self::NotAnObject => f.write_str("secret inputs need a JSON object body"),
        }
    }
}

impl std::error::Error for JcsError {}

enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

fn invalid<T>(why: impl Into<String>) -> Result<T, JcsError> {
    Err(JcsError::Invalid(why.into()))
}

impl Parser<'_> {
    fn ws(&mut self) {
        while let Some(c) = self.b.get(self.i) {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                self.i = self.i.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn eat(&mut self, lit: &[u8]) -> bool {
        if self.b.get(self.i..self.i.saturating_add(lit.len())) == Some(lit) {
            self.i = self.i.saturating_add(lit.len());
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, JcsError> {
        if depth > MAX_DEPTH {
            return invalid(format!("nesting deeper than {MAX_DEPTH}"));
        }
        self.ws();
        match self.peek() {
            Some(b'n') if self.eat(b"null") => Ok(Json::Null),
            Some(b't') if self.eat(b"true") => Ok(Json::Bool(true)),
            Some(b'f') if self.eat(b"false") => Ok(Json::Bool(false)),
            Some(b'"') => self.string().map(Json::Str),
            Some(b'[') => {
                self.i = self.i.saturating_add(1);
                let mut v = Vec::new();
                self.ws();
                if self.eat(b"]") {
                    return Ok(Json::Arr(v));
                }
                loop {
                    v.push(self.value(depth.saturating_add(1))?);
                    self.ws();
                    if self.eat(b",") {
                        continue;
                    }
                    if self.eat(b"]") {
                        return Ok(Json::Arr(v));
                    }
                    return invalid(format!("expected , or ] at byte {}", self.i));
                }
            }
            Some(b'{') => {
                self.i = self.i.saturating_add(1);
                let mut v: Vec<(String, Json)> = Vec::new();
                let mut seen = std::collections::BTreeSet::new();
                self.ws();
                if self.eat(b"}") {
                    return Ok(Json::Obj(v));
                }
                loop {
                    self.ws();
                    if self.peek() != Some(b'"') {
                        return invalid(format!("expected a member name at byte {}", self.i));
                    }
                    let k = self.string()?;
                    if !seen.insert(k.clone()) {
                        return invalid(format!("duplicate member name at byte {}", self.i));
                    }
                    self.ws();
                    if !self.eat(b":") {
                        return invalid(format!("expected : at byte {}", self.i));
                    }
                    let val = self.value(depth.saturating_add(1))?;
                    v.push((k, val));
                    self.ws();
                    if self.eat(b",") {
                        continue;
                    }
                    if self.eat(b"}") {
                        return Ok(Json::Obj(v));
                    }
                    return invalid(format!("expected , or }} at byte {}", self.i));
                }
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => invalid(format!("unexpected input at byte {}", self.i)),
        }
    }

    fn digits(&mut self) -> usize {
        let s = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i = self.i.saturating_add(1);
        }
        self.i.saturating_sub(s)
    }

    fn number(&mut self) -> Result<Json, JcsError> {
        let start = self.i;
        self.eat(b"-");
        let int_start = self.i;
        let n = self.digits();
        if n == 0 || (n > 1 && self.b.get(int_start) == Some(&b'0')) {
            return invalid(format!("bad number at byte {start}"));
        }
        if self.eat(b".") && self.digits() == 0 {
            return invalid(format!("bad fraction at byte {start}"));
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i = self.i.saturating_add(1);
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i = self.i.saturating_add(1);
            }
            if self.digits() == 0 {
                return invalid(format!("bad exponent at byte {start}"));
            }
        }
        let tok = core::str::from_utf8(self.b.get(start..self.i).unwrap_or_default())
            .map_err(|_| JcsError::Invalid("number".into()))?;
        // Rust's float parser is correctly rounded (round-half-even on the exact decimal value)
        let x: f64 = tok
            .parse()
            .map_err(|_| JcsError::Invalid(format!("number {tok}")))?;
        if !x.is_finite() {
            return Err(JcsError::NumberOutOfRange);
        }
        Ok(Json::Num(x))
    }

    fn hex4(&mut self) -> Result<u32, JcsError> {
        let h = self
            .b
            .get(self.i..self.i.saturating_add(4))
            // four hex digits exactly: from_str_radix alone would take a sign ("\\u+041")
            .filter(|s| s.iter().all(u8::is_ascii_hexdigit))
            .and_then(|s| core::str::from_utf8(s).ok())
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .ok_or_else(|| JcsError::Invalid(format!("bad \\u escape at byte {}", self.i)))?;
        self.i = self.i.saturating_add(4);
        Ok(h)
    }

    fn string(&mut self) -> Result<String, JcsError> {
        self.i = self.i.saturating_add(1); // the opening quote
        let mut out = String::new();
        loop {
            let Some(c) = self.peek() else {
                return invalid("unterminated string");
            };
            match c {
                b'"' => {
                    self.i = self.i.saturating_add(1);
                    return Ok(out);
                }
                b'\\' => {
                    self.i = self.i.saturating_add(1);
                    let e = self.peek();
                    self.i = self.i.saturating_add(1);
                    match e {
                        Some(b'"') => out.push('"'),
                        Some(b'\\') => out.push('\\'),
                        Some(b'/') => out.push('/'),
                        Some(b'b') => out.push('\u{8}'),
                        Some(b'f') => out.push('\u{c}'),
                        Some(b'n') => out.push('\n'),
                        Some(b'r') => out.push('\r'),
                        Some(b't') => out.push('\t'),
                        Some(b'u') => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if !self.eat(b"\\u") {
                                    return invalid("lone high surrogate");
                                }
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return invalid("lone high surrogate");
                                }
                                0x10000_u32
                                    .wrapping_add((hi & 0x3FF).wrapping_shl(10))
                                    .wrapping_add(lo & 0x3FF)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return invalid("lone low surrogate");
                            } else {
                                hi
                            };
                            out.push(
                                char::from_u32(cp)
                                    .ok_or_else(|| JcsError::Invalid("bad code point".into()))?,
                            );
                        }
                        _ => return invalid(format!("bad escape at byte {}", self.i)),
                    }
                }
                0x00..=0x1F => return invalid(format!("raw control character at byte {}", self.i)),
                _ => {
                    // one UTF-8 scalar (the input was checked as UTF-8 up front): its length from the lead byte
                    let len = match c {
                        0x00..=0x7F => 1,
                        0xC0..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        _ => 4,
                    };
                    let ch = self
                        .b
                        .get(self.i..self.i.saturating_add(len))
                        .and_then(|s| core::str::from_utf8(s).ok())
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| JcsError::Invalid("not UTF-8".into()))?;
                    out.push(ch);
                    self.i = self.i.saturating_add(ch.len_utf8());
                }
            }
        }
    }
}

/// ECMAScript `Number.prototype.toString(x)` for a finite double (ECMA-262 §7.1.12.1 with "Note 2"; RFC 8785
/// §3.2.2.3). The digits are the shortest that round-trip, nearest to `x` (Rust's shortest float formatting); the
/// layout below is the ECMAScript algorithm, step by step.
///
/// # Errors
/// [`JcsError::NumberOutOfRange`] for NaN or an infinity.
pub fn es6_number(x: f64) -> Result<String, JcsError> {
    if !x.is_finite() {
        return Err(JcsError::NumberOutOfRange);
    }
    if x == 0.0 {
        return Ok("0".to_owned()); // step 2: +0 and -0 are "0"
    }
    let neg = x < 0.0;
    let ax = x.abs();
    // k: the shortest digit count that round-trips (Rust's shortest formatting, d[.ddd]e<exp>)
    let shortest = format!("{ax:e}");
    let k_min = shortest
        .split_once('e')
        .map_or(1, |(m, _)| m.chars().filter(char::is_ascii_digit).count());
    // Note 2: of the k-digit strings that round-trip, the one nearest x, ties to even. That is x correctly rounded to
    // k digits (`{:.*e}` is exact, half to even); the shortest algorithm may pick the other of two at a tie
    // (1424953923781206.25 -> ...206.2, never ...206.3; RFC 8785 Appendix B).
    let nearest = format!("{ax:.*e}", k_min.saturating_sub(1));
    let sci = if nearest.parse::<f64>() == Ok(ax) {
        nearest
    } else {
        shortest
    };
    let (mant, exp) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let e: i64 = exp.parse().unwrap_or(0);
    // x = 0.d1d2..dk * 10^n, so n = e + 1 (ECMA-262 names the digit count k and the exponent n)
    let k = i64::try_from(digits.len()).unwrap_or(i64::MAX);
    let n = e.saturating_add(1);
    let uk = digits.len();
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    let zeros = |m: i64| "0".repeat(usize::try_from(m).unwrap_or(0));
    if k <= n && n <= 21 {
        // step 6: the digits, then n - k zeros
        s.push_str(&digits);
        s.push_str(&zeros(n.saturating_sub(k)));
    } else if 0 < n && n <= 21 {
        // step 7: the first n digits, a point, the remaining k - n digits
        let split = usize::try_from(n).unwrap_or(uk).min(uk);
        let (int, frac) = digits.split_at(split);
        s.push_str(int);
        s.push('.');
        s.push_str(frac);
    } else if -6 < n && n <= 0 {
        // step 8: "0.", -n zeros, the digits
        s.push_str("0.");
        s.push_str(&zeros(n.saturating_neg()));
        s.push_str(&digits);
    } else {
        // steps 9-10: exponential, the exponent n - 1 always signed
        let ex = n.saturating_sub(1);
        let (first, rest) = digits.split_at(1.min(uk));
        s.push_str(first);
        if !rest.is_empty() {
            s.push('.');
            s.push_str(rest);
        }
        s.push('e');
        s.push(if ex < 0 { '-' } else { '+' });
        s.push_str(&ex.unsigned_abs().to_string());
    }
    Ok(s)
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write(v: &Json, out: &mut String) -> Result<(), JcsError> {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Num(x) => out.push_str(&es6_number(*x)?),
        Json::Str(s) => write_str(s, out),
        Json::Arr(a) => {
            out.push('[');
            for (i, e) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(e, out)?;
            }
            out.push(']');
        }
        Json::Obj(m) => {
            let mut sorted: Vec<&(String, Json)> = m.iter().collect();
            // RFC 8785 §3.2.3: member names compared as arrays of UTF-16 code units
            sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (k, e)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write(e, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn parse(body: &[u8]) -> Result<Json, JcsError> {
    if core::str::from_utf8(body).is_err() {
        return invalid("not UTF-8");
    }
    let mut p = Parser { b: body, i: 0 };
    let v = p.value(0)?;
    p.ws();
    if p.i != body.len() {
        return invalid(format!("trailing data at byte {}", p.i));
    }
    Ok(v)
}

/// The RFC 8785 canonical form of an I-JSON text.
///
/// # Errors
/// [`JcsError`] when the text is not I-JSON or holds a number outside the double range.
pub fn canonicalize(body: &[u8]) -> Result<Vec<u8>, JcsError> {
    let v = parse(body)?;
    let mut out = String::new();
    write(&v, &mut out)?;
    Ok(out.into_bytes())
}

/// The bytes the caller hashes for `body_digest` (SEAM-20 §3.16): for a JSON body, its canonical form after the
/// top-level members named in `secret_inputs` are removed; for a non-JSON body, the raw bytes.
///
/// # Errors
/// [`JcsError`] for a JSON body that is not I-JSON, or that is not an object while `secret_inputs` is not empty.
pub fn body_digest_input(
    body: &[u8],
    json: bool,
    secret_inputs: &[&str],
) -> Result<Vec<u8>, JcsError> {
    if !json {
        return Ok(body.to_vec());
    }
    let mut v = parse(body)?;
    if !secret_inputs.is_empty() {
        let Json::Obj(m) = &mut v else {
            return Err(JcsError::NotAnObject);
        };
        // SEAM-20 INV-ERR-24: a secret input is never digested (§3.16, 0.26)
        m.retain(|(k, _)| !secret_inputs.contains(&k.as_str()));
    }
    let mut out = String::new();
    write(&v, &mut out)?;
    Ok(out.into_bytes())
}
