//! `#[config]` (SEAM-16 §3.13, §3.22.1; WP-D1-08 task 2 slice C1): a plugin's typed bucket-binding settings struct,
//! from which the macro generates the scope's JSON Schema in the subset the agent admits today (SEAM-16 V9,
//! `nv_stx_mgmt_api::pcfg`; SEAM-17 owner ruling of 7 November 2026), and the bytes `nv-stx-plugin pack` finds in the
//! built worker.
//!
//! Field forms (every field named; no generics, no tuple struct):
//!
//! | Rust type | Attribute | Schema node |
//! |---|---|---|
//! | `String` | `#[config(max_len = N)]`, 1 ≤ N ≤ 65 536 | `{"maxLength":N,"type":"string"}` |
//! | `String` | `#[config(one_of = ["a", "b"])]`, 1-64 unique values | `{"enum":[..],"maxLength":<longest>,"type":"string"}` |
//! | `i8`..`i64`, `u8`..`u64` | `#[config(min = A, max = B)]`, A ≤ B, both in the type's range | `{"maximum":B,"minimum":A,"type":"integer"}` |
//! | `i8`..`i64`, `u8`..`u64` | `#[config(min = A, max = B, step = S)]`, as above, S ≥ 1, B = A + k·S | `{"maximum":B,"minimum":A,"type":"integer","x-nv-stx-step":{"base":"A","size":"S"}}` |
//! | `bool` | none | `{"type":"boolean"}` |
//! | `Decimal` | `#[config(min = "A", max = "B", step = "S")]`, canonical decimal strings, A ≤ B, S > 0, B = A + k·S, at most 18 digits before and 18 after the point | `{"maxLength":N,"type":"string","x-nv-stx-exact-number":{"kind":"decimal","maximum":"B","minimum":"A","step":"S","step_base":"A"}}` |
//!
//! A stepped integer admits A, A + S, A + 2S, .. up to B: the step's base is the minimum, and the maximum must be on
//! the grid so that it can be chosen (SEAM-17 §3.16.4 `x-nv-stx-step`, admitted by `nv_stx_mgmt_api::pcfg` since the
//! exact-number engine; its size and base are canonical decimal strings).
//!
//! A `Decimal` (`nv_stx_plugin_sdk::Decimal`, PCFG §2 exact numbers) travels as a canonical exact-number string, so no
//! client rounds it through a binary float; its grid is the same A + k·S, and `N` is the longest canonical value on
//! it (the sign, the integer digits of the larger bound, the point and the grid's fraction digits).
//!
//! `Option<T>` of any row is the same node, left out of `required`; every other field is required. The root is
//! `{"additionalProperties":false,"properties":{..},"required":[..],"type":"object"}`. Anything else (another type, a
//! callback, an unknown attribute key) is a compile error: the subset is widened in SEAM-17 first, never here.
//!
//! The embedded form is [`MAGIC`], the schema's length as 4 little-endian bytes, then the schema. `plugin!(..,
//! config = T, ..)` keeps it in the worker's bytes; nothing reads it at run time.

use proc_macro::{Delimiter, TokenStream, TokenTree};
use std::collections::BTreeMap;

/// The marker `nv-stx-plugin pack` searches the built worker for (`tools/nv-stx-plugin/src/pack.rs` `CONFIG_MAGIC`).
pub(crate) const MAGIC: &[u8] = b"\0nv-stx-plugin-config-schema/v1\0";
/// The largest string `maxLength` the admission subset allows (`nv_stx_mgmt_api::pcfg::MAX_STRING_LENGTH`).
const MAX_STRING_LENGTH: u64 = 65_536;
/// The most `enum` values the admission subset allows.
const MAX_ENUM: usize = 64;

/// One field's schema node and whether it is required.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Field {
    pub(crate) name: String,
    pub(crate) node: String,
    pub(crate) required: bool,
    /// (slice C2) The field's `nv_stx_plugin_sdk::settings::Rule` as a Rust expression: the same constraints `node`
    /// states, which the generated `from_fields` checks the bound value against.
    pub(crate) rule: String,
}

/// What `#[config(..)]` said about one field.
#[derive(Debug, Default, PartialEq, Eq)]
struct Opts {
    max_len: Option<u64>,
    one_of: Option<Vec<String>>,
    min: Option<i128>,
    max: Option<i128>,
    step: Option<i128>,
    /// A `Decimal` field's `min`, `max` and `step`: canonical decimal strings.
    dmin: Option<String>,
    dmax: Option<String>,
    dstep: Option<String>,
}

pub(crate) fn expand(attr: TokenStream, item: TokenStream) -> Result<TokenStream, String> {
    if !attr.is_empty() {
        return Err("#[config] takes no arguments; put #[config(..)] on the fields".to_owned());
    }
    let tokens: Vec<TokenTree> = item.into_iter().collect();
    let (name, body_at) = struct_head(&tokens)?;
    let Some(TokenTree::Group(body)) = tokens.get(body_at) else {
        return Err("#[config] applies to a struct with named fields".to_owned());
    };
    let (fields, stripped) = fields(body.stream())?;
    let schema = schema(&fields);
    let mut out: TokenStream = tokens[..body_at].iter().cloned().collect();
    let mut g = proc_macro::Group::new(Delimiter::Brace, stripped);
    g.set_span(body.span());
    out.extend([TokenTree::Group(g)]);
    out.extend(tokens[body_at + 1..].iter().cloned());
    // slice C2: each field taken from the settings object under its own rule (an unknown key is refused after)
    let takes: Vec<String> = fields
        .iter()
        .map(|f| format!("{n}: fields.take({n:?}, &{r})?,", n = f.name, r = f.rule))
        .collect();
    let impl_ = format!(
        "impl ::nv_stx_plugin_sdk::Config for {name} {{ \
         const SCHEMA: &'static str = {schema:?}; \
         const EMBEDDED: &'static [u8] = {}; \
         fn from_fields(fields: &mut ::nv_stx_plugin_sdk::settings::Fields) \
         -> ::core::result::Result<Self, ::nv_stx_plugin_sdk::settings::ConfigError> {{ \
         ::core::result::Result::Ok(Self {{ {} }}) }} }}",
        byte_literal(&embedded(&schema)?),
        takes.join(" ")
    );
    out.extend(
        impl_
            .parse::<TokenStream>()
            .map_err(|_| "#[config]: internal expansion error".to_owned())?,
    );
    Ok(out)
}

/// The struct's name and the index of its brace group; refuses generics and tuple or unit structs.
fn struct_head(tokens: &[TokenTree]) -> Result<(String, usize), String> {
    let at = tokens
        .iter()
        .position(|t| matches!(t, TokenTree::Ident(i) if i.to_string() == "struct"))
        .ok_or("#[config] applies to a struct")?;
    let Some(TokenTree::Ident(name)) = tokens.get(at + 1) else {
        return Err("#[config] applies to a struct".to_owned());
    };
    match tokens.get(at + 2) {
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {}
        Some(TokenTree::Punct(p)) if p.as_char() == '<' => {
            return Err("#[config] structs take no generic parameters".to_owned());
        }
        _ => return Err("#[config] applies to a struct with named fields".to_owned()),
    }
    if at + 3 != tokens.len() {
        return Err(
            "#[config] applies to a struct with named fields and no where clause".to_owned(),
        );
    }
    Ok((name.to_string(), at + 2))
}

/// Each field's schema node, and the field list with the `#[config(..)]` attributes removed.
fn fields(body: TokenStream) -> Result<(Vec<Field>, TokenStream), String> {
    let mut out = Vec::new();
    let mut stripped = TokenStream::new();
    for field in split_commas(body) {
        let mut opts = None;
        let mut keep: Vec<TokenTree> = Vec::new();
        let mut i = 0;
        while i < field.len() {
            if let (TokenTree::Punct(p), Some(TokenTree::Group(g))) = (&field[i], field.get(i + 1))
                && p.as_char() == '#'
                && g.delimiter() == Delimiter::Bracket
            {
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                if matches!(inner.first(), Some(TokenTree::Ident(id)) if id.to_string() == "config")
                {
                    if opts.is_some() {
                        return Err("#[config(..)] given twice on one field".to_owned());
                    }
                    opts = Some(parse_opts(&inner[1..])?);
                    i += 2;
                    continue;
                }
            }
            keep.push(field[i].clone());
            i += 1;
        }
        let f = field_node(&keep, opts.unwrap_or_default())?;
        if out.iter().any(|o: &Field| o.name == f.name) {
            return Err(format!("#[config]: field {} twice", f.name));
        }
        out.push(f);
        stripped.extend(keep);
        stripped.extend([TokenTree::Punct(proc_macro::Punct::new(
            ',',
            proc_macro::Spacing::Alone,
        ))]);
    }
    if out.is_empty() {
        return Err(
            "#[config] needs at least one field; a plugin without settings declares no config"
                .to_owned(),
        );
    }
    Ok((out, stripped))
}

/// The top-level comma-separated pieces of a token stream (groups are single tokens, so only `<..>` needs care).
fn split_commas(ts: TokenStream) -> Vec<Vec<TokenTree>> {
    let mut parts = vec![Vec::new()];
    let mut angle = 0usize;
    for t in ts {
        if let TokenTree::Punct(p) = &t {
            match p.as_char() {
                '<' => angle += 1,
                '>' => angle = angle.saturating_sub(1),
                ',' if angle == 0 => {
                    parts.push(Vec::new());
                    continue;
                }
                _ => {}
            }
        }
        if let Some(last) = parts.last_mut() {
            last.push(t);
        }
    }
    parts.retain(|p| !p.is_empty());
    parts
}

/// `config(<key> = <value>, ..)`: the tokens after `config`.
fn parse_opts(rest: &[TokenTree]) -> Result<Opts, String> {
    let [TokenTree::Group(g)] = rest else {
        return Err("#[config(..)]: write #[config(key = value, ..)]".to_owned());
    };
    if g.delimiter() != Delimiter::Parenthesis {
        return Err("#[config(..)]: write #[config(key = value, ..)]".to_owned());
    }
    let mut o = Opts::default();
    for kv in split_commas(g.stream()) {
        let (Some(TokenTree::Ident(k)), Some(TokenTree::Punct(eq))) = (kv.first(), kv.get(1))
        else {
            return Err("#[config(..)]: write key = value".to_owned());
        };
        if eq.as_char() != '=' {
            return Err("#[config(..)]: write key = value".to_owned());
        }
        let v = &kv[2..];
        let dup = |set: bool| {
            if set {
                Err(format!("#[config(..)]: {k} given twice"))
            } else {
                Ok(())
            }
        };
        match k.to_string().as_str() {
            "max_len" => {
                dup(o.max_len.is_some())?;
                let n = integer(v)?;
                if !(1..=i128::from(MAX_STRING_LENGTH)).contains(&n) {
                    return Err(format!("#[config(max_len)]: 1..={MAX_STRING_LENGTH}"));
                }
                o.max_len = u64::try_from(n).ok();
            }
            "one_of" => {
                dup(o.one_of.is_some())?;
                o.one_of = Some(string_list(v)?);
            }
            "min" | "max" | "step" => {
                let (int, dec) = match k.to_string().as_str() {
                    "min" => (&mut o.min, &mut o.dmin),
                    "max" => (&mut o.max, &mut o.dmax),
                    _ => (&mut o.step, &mut o.dstep),
                };
                dup(int.is_some() || dec.is_some())?;
                // a string literal is a Decimal field's bound; an integer literal an integer field's
                match v {
                    [TokenTree::Literal(l)] if l.to_string().starts_with('"') => {
                        *dec = Some(decimal_literal(&l.to_string())?);
                    }
                    _ => *int = Some(integer(v)?),
                }
            }
            other => {
                return Err(format!(
                    "#[config(..)]: unknown key {other} (max_len, one_of, min, max, step; a callback is not in the \
                     admitted subset yet)"
                ));
            }
        }
    }
    Ok(o)
}

/// An integer literal, optionally negative, with no suffix.
fn integer(v: &[TokenTree]) -> Result<i128, String> {
    let (neg, lit) = match v {
        [TokenTree::Punct(p), TokenTree::Literal(l)] if p.as_char() == '-' => (true, l),
        [TokenTree::Literal(l)] => (false, l),
        _ => return Err("#[config(..)]: an integer value".to_owned()),
    };
    let s = lit.to_string().replace('_', "");
    let n: i128 = s
        .parse()
        .map_err(|_| format!("#[config(..)]: {s} is not a plain integer"))?;
    Ok(if neg { -n } else { n })
}

/// The text of a `"…"` literal holding a canonical decimal: `-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?`, never `-0`, with at
/// most [`MAX_DECIMAL_DIGITS`] digits on each side of the point.
fn decimal_literal(text: &str) -> Result<String, String> {
    let s = text
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or_default();
    if decimal_parts(s).is_none() {
        return Err(format!(
            "#[config(..)]: {text} is not a canonical decimal (no exponent, plus sign, redundant zero or -0; at most \
             {MAX_DECIMAL_DIGITS} digits before and after the point)"
        ));
    }
    Ok(s.to_owned())
}

/// The most digits before, and after, the point of a `Decimal` field's bounds and step, so that every value on its grid
/// fits the SDK's `Decimal` (36 digits).
const MAX_DECIMAL_DIGITS: usize = 18;

/// A canonical decimal's sign, integer digits and fraction digits.
fn decimal_parts(s: &str) -> Option<(bool, &str, &str)> {
    let (neg, rest) = s.strip_prefix('-').map_or((false, s), |r| (true, r));
    let (int, frac) = rest.split_once('.').unwrap_or((rest, ""));
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit());
    let ok = digits(int)
        && !(int.len() > 1 && int.starts_with('0'))
        && (!rest.contains('.') || (digits(frac) && !frac.ends_with('0')))
        && !(neg && int == "0" && frac.is_empty())
        && int.len() <= MAX_DECIMAL_DIGITS
        && frac.len() <= MAX_DECIMAL_DIGITS;
    ok.then_some((neg, int, frac))
}

/// A canonical decimal on `scale` fraction digits (`scale` ≥ its own, ≤ [`MAX_DECIMAL_DIGITS`]): below 10^36, so it
/// fits.
fn decimal_scaled(s: &str, scale: usize) -> i128 {
    let Some((neg, int, frac)) = decimal_parts(s) else {
        return 0;
    };
    let digits = format!(
        "{int}{frac}{}",
        "0".repeat(scale.saturating_sub(frac.len()))
    );
    let m: i128 = digits.parse().unwrap_or(0);
    if neg { -m } else { m }
}

/// `["a", "b"]`: 1-64 unique plain string literals.
fn string_list(v: &[TokenTree]) -> Result<Vec<String>, String> {
    let [TokenTree::Group(g)] = v else {
        return Err("#[config(one_of)]: a list, for example [\"a\", \"b\"]".to_owned());
    };
    if g.delimiter() != Delimiter::Bracket {
        return Err("#[config(one_of)]: a list, for example [\"a\", \"b\"]".to_owned());
    }
    let mut out = Vec::new();
    for item in split_commas(g.stream()) {
        let [TokenTree::Literal(l)] = item.as_slice() else {
            return Err("#[config(one_of)]: string literals only".to_owned());
        };
        let s = plain_string(&l.to_string())?;
        if out.contains(&s) {
            return Err(format!("#[config(one_of)]: {s:?} twice"));
        }
        out.push(s);
    }
    if out.is_empty() || out.len() > MAX_ENUM {
        return Err(format!("#[config(one_of)]: 1..={MAX_ENUM} values"));
    }
    Ok(out)
}

/// The text of a plain `"..."` literal with no escape and no control character.
fn plain_string(text: &str) -> Result<String, String> {
    let inner = text
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .ok_or("#[config(one_of)]: plain string literals only")?;
    if inner.contains(['\\', '"']) || inner.chars().any(char::is_control) {
        return Err("#[config(one_of)]: values contain no escape or control character".to_owned());
    }
    Ok(inner.to_owned())
}

/// The field's name, type and schema node (attributes already removed).
fn field_node(tokens: &[TokenTree], mut o: Opts) -> Result<Field, String> {
    // skip other attributes (doc comments) and the visibility
    let mut i = 0;
    while let (Some(TokenTree::Punct(p)), Some(TokenTree::Group(_))) =
        (tokens.get(i), tokens.get(i + 1))
    {
        if p.as_char() != '#' {
            break;
        }
        i += 2;
    }
    if matches!(tokens.get(i), Some(TokenTree::Ident(id)) if id.to_string() == "pub") {
        i += 1;
        if matches!(tokens.get(i), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
        {
            i += 1;
        }
    }
    let (Some(TokenTree::Ident(name)), Some(TokenTree::Punct(colon))) =
        (tokens.get(i), tokens.get(i + 1))
    else {
        return Err("#[config] fields are named: name: Type".to_owned());
    };
    if colon.as_char() != ':' {
        return Err("#[config] fields are named: name: Type".to_owned());
    }
    let name = name.to_string();
    if !valid_name(&name) {
        return Err(format!(
            "#[config]: field {name}: names are [a-z][a-z0-9_]{{0,63}}"
        ));
    }
    let ty: Vec<String> = tokens[i + 2..].iter().map(ToString::to_string).collect();
    let (required, inner) = match ty.as_slice() {
        [o, lt, rest @ .., gt] if o == "Option" && lt == "<" && gt == ">" => (false, rest.to_vec()),
        _ => (true, ty.clone()),
    };
    let node = match inner.as_slice() {
        [t] if t == "String" => string_node(&name, &o)?,
        [t] if t == "bool" => {
            if o != Opts::default() {
                return Err(format!(
                    "#[config]: field {name}: a bool takes no #[config(..)] keys"
                ));
            }
            r#"{"type":"boolean"}"#.to_owned()
        }
        [t] if int_range(t).is_some() => int_node(&name, t, &o)?,
        [t] if t == "Decimal" => {
            let (node, n) = decimal_node(&name, &o)?;
            // the SDK checks the value's length too, as the schema's maxLength
            o.max_len = Some(n);
            node
        }
        _ => {
            return Err(format!(
                "#[config]: field {name}: the type is String, bool, an integer type, Decimal or Option of one (the \
                 admitted subset; no float, list or nested struct yet)"
            ));
        }
    };
    let rule = rule_expr(&o);
    Ok(Field {
        name,
        node,
        required,
        rule,
    })
}

/// (slice C2) `o` as a `nv_stx_plugin_sdk::settings::Rule` expression.
fn rule_expr(o: &Opts) -> String {
    let opt = |v: Option<String>| {
        v.map_or_else(
            || "::core::option::Option::None".to_owned(),
            |v| format!("::core::option::Option::Some({v})"),
        )
    };
    let one_of = o.one_of.as_ref().map(|set| {
        let items: Vec<String> = set.iter().map(|s| format!("{s:?}")).collect();
        format!("&[{}]", items.join(", "))
    });
    let decimal = match (&o.dmin, &o.dmax, &o.dstep) {
        (Some(min), Some(max), Some(step)) => Some(format!(
            "::nv_stx_plugin_sdk::settings::DecimalRule {{ min: {min:?}, max: {max:?}, step: {step:?} }}"
        )),
        _ => None,
    };
    format!(
        "::nv_stx_plugin_sdk::settings::Rule {{ max_len: {}, one_of: {}, min: {}, max: {}, step: {}, decimal: {} }}",
        opt(o.max_len.map(|n| format!("{n}u64"))),
        opt(one_of),
        opt(o.min.map(|n| format!("{n}i128"))),
        opt(o.max.map(|n| format!("{n}i128"))),
        opt(o.step.map(|n| format!("{n}i128"))),
        opt(decimal),
    )
}

fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn string_node(name: &str, o: &Opts) -> Result<String, String> {
    if o.min.is_some() || o.max.is_some() || o.step.is_some() || o.has_decimal() {
        return Err(format!(
            "#[config]: field {name}: a String takes max_len or one_of, not min/max/step"
        ));
    }
    match (&o.one_of, o.max_len) {
        (Some(vals), max_len) => {
            let longest = vals.iter().map(|v| v.chars().count()).max().unwrap_or(0) as u64;
            let n = max_len.unwrap_or(longest.max(1));
            if n < longest {
                return Err(format!(
                    "#[config]: field {name}: max_len is below the longest one_of value"
                ));
            }
            let list: Vec<String> = vals.iter().map(|v| json_string(v)).collect();
            Ok(format!(
                r#"{{"enum":[{}],"maxLength":{n},"type":"string"}}"#,
                list.join(",")
            ))
        }
        (None, Some(n)) => Ok(format!(r#"{{"maxLength":{n},"type":"string"}}"#)),
        (None, None) => Err(format!(
            "#[config]: field {name}: a String needs #[config(max_len = N)] or #[config(one_of = [..])]"
        )),
    }
}

/// The range of a Rust integer type name.
fn int_range(t: &str) -> Option<(i128, i128)> {
    Some(match t {
        "i8" => (i8::MIN.into(), i8::MAX.into()),
        "i16" => (i16::MIN.into(), i16::MAX.into()),
        "i32" => (i32::MIN.into(), i32::MAX.into()),
        "i64" => (i64::MIN.into(), i64::MAX.into()),
        "u8" => (0, u8::MAX.into()),
        "u16" => (0, u16::MAX.into()),
        "u32" => (0, u32::MAX.into()),
        "u64" => (0, u64::MAX.into()),
        _ => return None,
    })
}

fn int_node(name: &str, t: &str, o: &Opts) -> Result<String, String> {
    if o.max_len.is_some() || o.one_of.is_some() || o.has_decimal() {
        return Err(format!(
            "#[config]: field {name}: an integer takes min and max (integer literals)"
        ));
    }
    let (Some(min), Some(max)) = (o.min, o.max) else {
        return Err(format!(
            "#[config]: field {name}: an integer needs #[config(min = A, max = B)]"
        ));
    };
    let (lo, hi) = int_range(t).unwrap_or((0, 0));
    // I-JSON integers: the strict parser admits exactly the doubles' safe range
    const SAFE: i128 = (1 << 53) - 1;
    if min > max || min < lo || max > hi || min < -SAFE || max > SAFE {
        return Err(format!(
            "#[config]: field {name}: min ≤ max, both within {t} and within ±(2^53 - 1)"
        ));
    }
    let Some(step) = o.step else {
        return Ok(format!(
            r#"{{"maximum":{max},"minimum":{min},"type":"integer"}}"#
        ));
    };
    // the step's base is the minimum; a maximum off the grid could never be chosen, so it is refused here
    if step < 1 || (max - min) % step != 0 {
        return Err(format!(
            "#[config]: field {name}: step ≥ 1, and max - min is a multiple of step"
        ));
    }
    Ok(format!(
        r#"{{"maximum":{max},"minimum":{min},"type":"integer","x-nv-stx-step":{{"base":"{min}","size":"{step}"}}}}"#
    ))
}

impl Opts {
    fn has_decimal(&self) -> bool {
        self.dmin.is_some() || self.dmax.is_some() || self.dstep.is_some()
    }
}

/// A `Decimal` field's node (an `x-nv-stx-exact-number` string of kind `decimal`) and its `maxLength`.
fn decimal_node(name: &str, o: &Opts) -> Result<(String, u64), String> {
    let usage = || {
        format!(
            "#[config]: field {name}: a Decimal takes exactly #[config(min = \"A\", max = \"B\", step = \"S\")], \
             decimal strings"
        )
    };
    if o.max_len.is_some()
        || o.one_of.is_some()
        || o.min.is_some()
        || o.max.is_some()
        || o.step.is_some()
    {
        return Err(usage());
    }
    let (Some(min), Some(max), Some(step)) = (&o.dmin, &o.dmax, &o.dstep) else {
        return Err(usage());
    };
    fn parts(s: &str) -> (bool, &str, &str) {
        decimal_parts(s).unwrap_or((false, "0", ""))
    }
    let ((min_neg, min_int, min_frac), (_, max_int, max_frac), (_, _, step_frac)) =
        (parts(min), parts(max), parts(step));
    let scale = min_frac.len().max(max_frac.len()).max(step_frac.len());
    let (lo, hi, size) = (
        decimal_scaled(min, scale),
        decimal_scaled(max, scale),
        decimal_scaled(step, scale),
    );
    // the step's base is the minimum; a maximum off the grid could never be chosen, so it is refused here
    if lo > hi || size <= 0 || (hi - lo) % size != 0 {
        return Err(format!(
            "#[config]: field {name}: min ≤ max, step > 0, and max - min is a multiple of step"
        ));
    }
    // the longest canonical value on the grid: a value's fraction is never finer than the base's or the step's
    let grid_frac = min_frac.len().max(step_frac.len());
    let n = usize::from(min_neg)
        + min_int.len().max(max_int.len())
        + if grid_frac > 0 { 1 + grid_frac } else { 0 };
    Ok((
        format!(
            r#"{{"maxLength":{n},"type":"string","x-nv-stx-exact-number":{{"kind":"decimal","maximum":"{max}","minimum":"{min}","step":"{step}","step_base":"{min}"}}}}"#
        ),
        u64::try_from(n).unwrap_or(u64::MAX),
    ))
}

/// A JSON string of `s` (callers pass only text with no escape or control character).
fn json_string(s: &str) -> String {
    format!("\"{s}\"")
}

/// The root object schema, keys in canonical (sorted) order.
pub(crate) fn schema(fields: &[Field]) -> String {
    let props: BTreeMap<&str, &str> = fields
        .iter()
        .map(|f| (f.name.as_str(), f.node.as_str()))
        .collect();
    let props: Vec<String> = props
        .iter()
        .map(|(k, v)| format!("{}:{v}", json_string(k)))
        .collect();
    let mut required: Vec<&str> = fields
        .iter()
        .filter(|f| f.required)
        .map(|f| f.name.as_str())
        .collect();
    required.sort_unstable();
    let required: Vec<String> = required.iter().map(|r| json_string(r)).collect();
    let req = if required.is_empty() {
        String::new()
    } else {
        format!(r#","required":[{}]"#, required.join(","))
    };
    format!(
        r#"{{"additionalProperties":false,"properties":{{{}}}{req},"type":"object"}}"#,
        props.join(",")
    )
}

/// [`MAGIC`], the schema length (u32 little-endian), the schema.
pub(crate) fn embedded(schema: &str) -> Result<Vec<u8>, String> {
    let len = u32::try_from(schema.len()).map_err(|_| "#[config]: schema too large".to_owned())?;
    let mut v = MAGIC.to_vec();
    v.extend_from_slice(&len.to_le_bytes());
    v.extend_from_slice(schema.as_bytes());
    Ok(v)
}

/// A byte-string literal of `bytes`, every byte escaped.
fn byte_literal(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 4 + 3);
    s.push_str("b\"");
    for b in bytes {
        s.push_str(&format!("\\x{b:02x}"));
    }
    s.push('"');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(name: &str, node: &str, required: bool) -> Field {
        Field {
            name: name.into(),
            node: node.into(),
            required,
            rule: String::new(),
        }
    }

    #[test]
    fn schema_is_sorted_and_lists_the_required_fields() {
        let s = schema(&[
            f("mode", r#"{"type":"boolean"}"#, true),
            f("key", r#"{"maxLength":4,"type":"string"}"#, false),
        ]);
        assert_eq!(
            s,
            r#"{"additionalProperties":false,"properties":{"key":{"maxLength":4,"type":"string"},"mode":{"type":"boolean"}},"required":["mode"],"type":"object"}"#
        );
        let none = schema(&[f("key", r#"{"type":"boolean"}"#, false)]);
        assert!(!none.contains("required"), "{none}");
    }

    #[test]
    fn embedded_is_magic_length_schema() {
        let e = embedded("{}").unwrap();
        assert_eq!(&e[..MAGIC.len()], MAGIC);
        assert_eq!(&e[MAGIC.len()..MAGIC.len() + 4], &2u32.to_le_bytes());
        assert_eq!(&e[MAGIC.len() + 4..], b"{}");
    }

    #[test]
    fn nodes_pair_allow_and_deny() {
        let o = |max_len, one_of: Option<&[&str]>, min, max| Opts {
            max_len,
            one_of: one_of.map(|v| v.iter().map(|s| (*s).to_owned()).collect()),
            min,
            max,
            ..Opts::default()
        };
        assert_eq!(
            string_node("k", &o(Some(64), None, None, None)).unwrap(),
            r#"{"maxLength":64,"type":"string"}"#
        );
        assert_eq!(
            string_node("m", &o(None, Some(&["enforce", "observe"]), None, None)).unwrap(),
            r#"{"enum":["enforce","observe"],"maxLength":7,"type":"string"}"#
        );
        assert!(string_node("k", &o(None, None, None, None)).is_err());
        assert!(string_node("k", &o(Some(2), Some(&["abc"]), None, None)).is_err());
        assert!(string_node("k", &o(Some(4), None, Some(1), None)).is_err());
        assert_eq!(
            int_node("n", "u32", &o(None, None, Some(1), Some(256))).unwrap(),
            r#"{"maximum":256,"minimum":1,"type":"integer"}"#
        );
        assert!(int_node("n", "u32", &o(None, None, Some(-1), Some(5))).is_err());
        assert!(int_node("n", "u8", &o(None, None, Some(0), Some(256))).is_err());
        assert!(int_node("n", "i64", &o(None, None, Some(5), Some(4))).is_err());
        assert!(int_node("n", "i64", &o(None, None, Some(1), None)).is_err());
        assert!(int_node("n", "u64", &o(None, None, Some(0), Some(1 << 53))).is_err());
    }

    #[test]
    fn a_stepped_integer_pairs_allow_and_deny() {
        let o = |min, max, step| Opts {
            min: Some(min),
            max: Some(max),
            step,
            ..Opts::default()
        };
        assert_eq!(
            int_node("n", "u32", &o(4, 256, Some(4))).unwrap(),
            r#"{"maximum":256,"minimum":4,"type":"integer","x-nv-stx-step":{"base":"4","size":"4"}}"#
        );
        assert_eq!(
            int_node("n", "i32", &o(-10, 10, Some(5))).unwrap(),
            r#"{"maximum":10,"minimum":-10,"type":"integer","x-nv-stx-step":{"base":"-10","size":"5"}}"#
        );
        // one value is a grid of one
        assert!(int_node("n", "u8", &o(7, 7, Some(3))).is_ok());
        assert!(int_node("n", "u32", &o(4, 256, Some(0))).is_err(), "step 0");
        assert!(
            int_node("n", "u32", &o(4, 256, Some(-4))).is_err(),
            "step < 0"
        );
        assert!(
            int_node("n", "u32", &o(4, 255, Some(4))).is_err(),
            "max off the grid"
        );
        let s = Opts {
            max_len: Some(4),
            step: Some(1),
            ..Opts::default()
        };
        assert!(string_node("k", &s).is_err(), "a String takes no step");
    }

    #[test]
    fn names_follow_the_subset() {
        assert!(valid_name("probe_key"));
        assert!(valid_name("a9"));
        assert!(!valid_name("Mode"));
        assert!(!valid_name("_x"));
        assert!(!valid_name(&"a".repeat(65)));
    }

    #[test]
    fn byte_literal_escapes_every_byte() {
        assert_eq!(byte_literal(b"\0A"), r#"b"\x00\x41""#);
    }

    /// PCFG §7 golden values: 0.85 on a 0.05 quantum (base 0), 0.3 on base 0.1 and step 0.2.
    #[test]
    fn a_decimal_pairs_allow_and_deny() {
        let o = |min: &str, max: &str, step: &str| Opts {
            dmin: Some(min.to_owned()),
            dmax: Some(max.to_owned()),
            dstep: Some(step.to_owned()),
            ..Opts::default()
        };
        assert_eq!(
            decimal_node("r", &o("0", "1", "0.05")).unwrap(),
            (
                r#"{"maxLength":4,"type":"string","x-nv-stx-exact-number":{"kind":"decimal","maximum":"1","minimum":"0","step":"0.05","step_base":"0"}}"#.to_owned(),
                4
            )
        );
        assert_eq!(decimal_node("r", &o("0.1", "0.9", "0.2")).unwrap().1, 3);
        // a negative minimum and a wider integer part count in the longest value: -12.5
        assert_eq!(decimal_node("r", &o("-12.5", "3", "0.5")).unwrap().1, 5);
        assert!(decimal_node("r", &o("0", "1", "0")).is_err(), "step 0");
        assert!(
            decimal_node("r", &o("0", "1", "-0.05")).is_err(),
            "step < 0"
        );
        assert!(
            decimal_node("r", &o("1", "0", "0.05")).is_err(),
            "min > max"
        );
        assert!(
            decimal_node("r", &o("0.1", "1", "0.2")).is_err(),
            "max off the grid"
        );
        let mut no_step = o("0", "1", "0.05");
        no_step.dstep = None;
        assert!(
            decimal_node("r", &no_step).is_err(),
            "a Decimal takes a step"
        );
        let mut with_int = o("0", "1", "0.05");
        with_int.max_len = Some(4);
        assert!(decimal_node("r", &with_int).is_err(), "no max_len");
        assert!(
            string_node(
                "k",
                &Opts {
                    max_len: Some(4),
                    ..o("0", "1", "0.05")
                }
            )
            .is_err()
        );
        assert!(
            int_node(
                "n",
                "u8",
                &Opts {
                    min: Some(0),
                    max: Some(1),
                    ..o("0", "1", "0.05")
                }
            )
            .is_err()
        );
        for bad in [
            "\"0.50\"", "\"+1\"", "\"-0\"", "\"1e2\"", "\"01\"", "\".5\"", "\"x\"",
        ] {
            assert!(decimal_literal(bad).is_err(), "{bad}");
        }
        assert!(
            decimal_literal(&format!("\"{}\"", "9".repeat(19))).is_err(),
            "19 digits"
        );
        assert_eq!(decimal_literal("\"-0.05\"").unwrap(), "-0.05");
        assert_eq!(decimal_scaled("-0.05", 3), -50);
    }
}
