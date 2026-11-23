//! SEAM-25 §3.5/§3.27 money and rating identities: CT-BIL-01 (no float), CT-BIL-02 (checked money arithmetic),
//! CT-BIL-03 (exact-number wire forms), CT-BIL-04 (currency table loader).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_billing::money::{CurrencyTableError, parse_currency_table};
use nv_stx_billing::{
    BilError, Currency, DigestAlgorithm, Money, RatingEngineVersion, RoundingMode, UnitPrice,
};

fn usd() -> Currency {
    Currency::lookup("USD").unwrap()
}

/// The rows §3.5 names, an oracle independent of the generated table: USD/2, EUR/2, JPY/0, BHD/3, CLF/4, and no
/// code without a minor unit.
#[test]
fn the_pinned_table_has_the_rows_the_seam_names() {
    for (code, exp) in [("USD", 2), ("EUR", 2), ("JPY", 0), ("BHD", 3), ("CLF", 4)] {
        let c = Currency::lookup(code).unwrap();
        assert_eq!((c.code(), c.minor_exponent()), (code, exp));
    }
    for code in ["XAU", "XDR", "XXX", "XTS", "usd", "US", "USDX", ""] {
        assert_eq!(
            Currency::lookup(code),
            Err(BilError::CurrencyUnknown),
            "{code}"
        );
    }
    let all = Currency::all().unwrap();
    assert!(
        all.len() > 150,
        "every active ISO 4217 code with a minor unit"
    );
    assert!(all.windows(2).all(|w| w[0].code() < w[1].code()));
}

/// CT-BIL-04: the loader refuses duplicates, exponents above 4 and malformed codes.
#[test]
fn ct_bil_04_currency_table_loader() {
    let ok = "snapshot = \"x\"\n\n[currencies]\nEUR = 2 # euro\nJPY = 0\n";
    let t = parse_currency_table(ok).unwrap();
    assert_eq!(t.len(), 2);
    let err = |s: &str| parse_currency_table(s).unwrap_err();
    for (text, line, reason) in [
        ("[currencies]\nEUR = 2\nEUR = 2\n", 3, "duplicate code"),
        ("[currencies]\nJPY = 0\nEUR = 2\n", 3, "codes out of order"),
        ("[currencies]\nEUR = 5\n", 2, "exponent above 4"),
        ("[currencies]\nEUR = 12\n", 2, "exponent is not one digit"),
        ("[currencies]\nEUR = -1\n", 2, "exponent is not one digit"),
        (
            "[currencies]\neur = 2\n",
            2,
            "code is not three ASCII capitals",
        ),
        ("[currencies]\nEURO = 2\n", 2, "code is not three letters"),
        ("[currencies]\nEUR 2\n", 2, "not `CODE = exponent`"),
        ("[currencies]\n[other]\n", 2, "unexpected section"),
        ("snapshot = \"x\"\n", 1, "no currencies"),
    ] {
        assert_eq!(err(text), CurrencyTableError { line, reason }, "{text:?}");
    }
}

/// CT-BIL-02: currency mismatch, the `10^30` bound, negation.
#[test]
fn ct_bil_02_checked_money_arithmetic() {
    let (u, e) = (usd(), Currency::lookup("EUR").unwrap());
    let a = Money::from_minor(u, 150).unwrap();
    let b = Money::from_minor(u, -200).unwrap();
    assert_eq!(a.checked_add(b).unwrap().minor(), -50);
    assert_eq!(a.checked_sub(b).unwrap().minor(), 350);
    assert_eq!(b.checked_neg().unwrap().minor(), 200);
    assert_eq!(Money::zero(u).checked_neg().unwrap().minor(), 0);
    assert_eq!(
        a.checked_add(Money::zero(e)),
        Err(BilError::CurrencyMismatch)
    );
    assert_eq!(
        a.checked_sub(Money::zero(e)),
        Err(BilError::CurrencyMismatch)
    );

    let max = Money::MAX_ABS_MINOR - 1;
    let top = Money::from_minor(u, max).unwrap();
    let bottom = Money::from_minor(u, -max).unwrap();
    assert_eq!(top.checked_neg().unwrap(), bottom);
    for v in [
        Money::MAX_ABS_MINOR,
        -Money::MAX_ABS_MINOR,
        i128::MAX,
        i128::MIN,
    ] {
        assert_eq!(Money::from_minor(u, v), Err(BilError::ArithmeticOverflow));
    }
    let one = Money::from_minor(u, 1).unwrap();
    assert_eq!(top.checked_add(one), Err(BilError::ArithmeticOverflow));
    assert_eq!(bottom.checked_sub(one), Err(BilError::ArithmeticOverflow));
    assert_eq!(
        BilError::ArithmeticOverflow.code(),
        "BIL_ARITHMETIC_OVERFLOW"
    );
}

/// CT-BIL-03: canonical strings accepted and reproduced; non-canonical forms and excess decimals refused.
#[test]
fn ct_bil_03_exact_number_wire_forms() {
    let u = usd();
    let jpy = Currency::lookup("JPY").unwrap();
    let bhd = Currency::lookup("BHD").unwrap();
    for (c, s, minor) in [
        (u, "1.32", 132),
        (u, "1.3", 130),
        (u, "0", 0),
        (u, "0.01", 1),
        (u, "-0.5", -50),
        (u, "1234567", 123_456_700),
        (jpy, "250", 250),
        (bhd, "0.001", 1),
    ] {
        let m = Money::parse_amount(c, s).unwrap();
        assert_eq!(m.minor(), minor, "{s}");
        assert_eq!(m.amount(), s, "canonical round trip");
    }
    assert_eq!(Money::from_minor(u, 130).unwrap().amount(), "1.3");
    assert_eq!(Money::from_minor(u, -7).unwrap().amount(), "-0.07");

    for s in [
        "1e3", "+1", "01", "-0", "1.", ".5", "1.30", "0.0", "1,000", " 1", "1 ", "", "-", "1.2.3",
        "0x10", "١",
    ] {
        assert_eq!(
            Money::parse_amount(u, s),
            Err(BilError::NumberForm),
            "{s:?}"
        );
    }
    let long = format!("1{}", "0".repeat(64));
    assert_eq!(Money::parse_amount(u, &long), Err(BilError::NumberForm));
    assert_eq!(
        Money::parse_amount(u, "1.001"),
        Err(BilError::PrecisionExceeded)
    );
    assert_eq!(
        Money::parse_amount(jpy, "1.5"),
        Err(BilError::PrecisionExceeded)
    );
    // 10^28 major USD units = 10^30 minor: at the bound
    let at_bound = format!("1{}", "0".repeat(28));
    assert_eq!(
        Money::parse_amount(u, &at_bound),
        Err(BilError::ArithmeticOverflow)
    );
    assert_eq!(BilError::NumberForm.code(), "BIL_NUMBER_FORM");
    assert_eq!(BilError::PrecisionExceeded.code(), "BIL_PRECISION_EXCEEDED");

    // unit prices: up to 12 decimals, held canonical
    let p = UnitPrice::parse_amount(u, "0.023").unwrap();
    assert_eq!(
        (p.value(), p.scale(), p.amount().as_str()),
        (23, 3, "0.023")
    );
    assert_eq!(UnitPrice::new(u, 23_000, 6).unwrap(), p);
    assert_eq!(
        UnitPrice::parse_amount(u, "0.000000000001")
            .unwrap()
            .scale(),
        12
    );
    assert_eq!(
        UnitPrice::parse_amount(u, "0.0000000000001"),
        Err(BilError::PrecisionExceeded)
    );
    assert_eq!(UnitPrice::new(u, 1, 13), Err(BilError::PrecisionExceeded));
    assert_eq!(UnitPrice::new(u, 10, 13).unwrap().scale(), 12);
    assert_eq!(
        UnitPrice::parse_amount(u, "0.0230"),
        Err(BilError::NumberForm)
    );
}

/// The §3.16.3 golden example's lines sum to its total exactly, in the canonical form.
#[test]
fn the_golden_example_total_is_an_exact_sum() {
    let u = usd();
    let total = ["0.02", "0.49", "0.81"]
        .iter()
        .map(|s| Money::parse_amount(u, s).unwrap())
        .try_fold(Money::zero(u), Money::checked_add)
        .unwrap();
    assert_eq!(total.amount(), "1.32");
}

#[test]
fn rounding_modes_and_rating_identity() {
    for (code, m) in [
        (1, RoundingMode::HalfEven),
        (2, RoundingMode::HalfAwayFromZero),
        (3, RoundingMode::AwayFromZero),
        (4, RoundingMode::TowardZero),
    ] {
        assert_eq!(RoundingMode::from_code(code), Some(m));
        assert_eq!(m.code(), code);
    }
    for code in [0, 5, 255] {
        assert_eq!(RoundingMode::from_code(code), None);
    }
    assert_eq!(RatingEngineVersion::V1.as_str(), "rating-v1");
    assert_eq!(
        RatingEngineVersion::lookup("rating-v1"),
        Some(RatingEngineVersion::V1)
    );
    assert_eq!(RatingEngineVersion::lookup("rating-v2"), None);
    assert_eq!(RatingEngineVersion::lookup(""), None);
    assert_eq!(DigestAlgorithm::RATING_V1.name(), "SHA-256");
    assert_eq!(DigestAlgorithm::RATING_V1.digest_len(), 32);
}

/// CT-BIL-01 source scan: no `f32`/`f64` in the crate's sources ((S4.20 P4a) every file under `src`, a module directory
/// such as `src/records/` included).
#[test]
fn ct_bil_01_no_float_in_the_crate() {
    let mut dirs = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src"
    ))];
    let mut files = Vec::new();
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                files.push(p);
            }
        }
    }
    assert!(files.len() > 10, "the scan found the sources");
    for p in files {
        let text = std::fs::read_to_string(&p).unwrap();
        for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            assert!(word != "f32" && word != "f64", "{}: {word}", p.display());
        }
    }
}

/// CT-BIL-02/03 golden vectors from the independent Python reference (`tools/fixture-ref/bil_money.py`): every parse
/// result and refusal code, every canonical formatting, and the round trip of each accepted input.
#[test]
fn ct_bil_03_reference_vectors() {
    let text = include_str!("../../../schemas/records/bil/fixtures/money/amounts.v1.txt");
    let (mut parsed, mut formatted) = (0, 0);
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        let c = Currency::lookup(f[2]).unwrap();
        match (f[0], f[1]) {
            ("parse", kind) => {
                let got = if kind == "money" {
                    Money::parse_amount(c, f[3])
                        .map(|m| (m.minor(), c.minor_exponent(), m.amount()))
                } else {
                    UnitPrice::parse_amount(c, f[3]).map(|p| (p.value(), p.scale(), p.amount()))
                };
                match f[4] {
                    "ok" => {
                        let (v, scale, back) = got.unwrap_or_else(|e| panic!("{line:?}: {e}"));
                        assert_eq!(v.to_string(), f[5], "{line:?}");
                        assert_eq!(scale.to_string(), f[6], "{line:?}");
                        assert_eq!(back, f[3], "{line:?}: canonical round trip");
                    }
                    _ => assert_eq!(got.map(|_| ()).unwrap_err().code(), f[5], "{line:?}"),
                }
                parsed += 1;
            }
            ("format", "money") => {
                let m = Money::from_minor(c, f[3].parse().unwrap()).unwrap();
                assert_eq!(m.amount(), f[4], "{line:?}");
                assert_eq!(Money::parse_amount(c, f[4]).unwrap(), m, "{line:?}");
                formatted += 1;
            }
            _ => panic!("unknown vector {line:?}"),
        }
    }
    assert!(parsed > 4000 && formatted > 200, "{parsed} {formatted}");
}
