//! SEAM-25 rating-v1 core: the rounding half of CT-BIL-02 (every mode on ±x.5, ±x.4999…, ±x.5000…1 and random
//! rationals), the flat-price half of CT-BIL-12's golden fixtures (x86_64 builder half), and the CT-BIL-01 source scan of
//! CP-023's billing module. Expected values come from the independent Python reference
//! (`tools/fixture-ref/bil_rating.py`) and, for the §3.16.3 example, from the seam document's own table.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::path::Path;
use std::str::FromStr;

use num_bigint::{BigInt, BigUint};
use nv_stx_billing::{Currency, MeterOrdinal, Quantity, RoundingMode, UnitPrice};
use nv_stx_cp_023_admin::billing::model::rating::RatingEngineVersion;
use nv_stx_cp_023_admin::billing::model::rating::exact::{Exact, round_to_minor};
use nv_stx_cp_023_admin::billing::model::rating::v1::{
    FlatRatingInputs, MeterPrice, RatingError, rate_flat,
};

const VECTORS: &str = include_str!("../../../schemas/records/bil/fixtures/rating/v1-core.txt");
const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-25-billing-metering.md");

fn currency_for_exponent(exp: &str) -> Currency {
    let code = match exp {
        "0" => "JPY",
        "2" => "USD",
        "3" => "BHD",
        "4" => "CLF",
        _ => panic!("exponent {exp}"),
    };
    Currency::lookup(code).unwrap()
}

fn mode(code: &str) -> RoundingMode {
    RoundingMode::from_code(code.parse().unwrap()).unwrap()
}

#[test]
fn ct_bil_02_rounding_vectors() {
    let mut n = 0;
    for l in VECTORS.lines().filter(|l| l.starts_with("round ")) {
        let f: Vec<&str> = l.split(' ').collect();
        let x = Exact::ratio(
            BigInt::from_str(f[1]).unwrap(),
            BigUint::from_str(f[2]).unwrap(),
        )
        .unwrap();
        let got = round_to_minor(&x, currency_for_exponent(f[3]), mode(f[4]));
        match f[5] {
            "BIL_ARITHMETIC_OVERFLOW" => assert_eq!(got.unwrap_err().code(), f[5], "{l}"),
            v => assert_eq!(got.unwrap().to_string(), v, "{l}"),
        }
        n += 1;
    }
    assert!(n > 1000, "{n} rounding vectors");
}

struct Case {
    name: String,
    inputs: FlatRatingInputs,
    lines: Vec<(u16, i128, String)>,
    total: String,
}

fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    let mut cur: Option<Case> = None;
    for l in VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.starts_with("round "))
    {
        let f: Vec<&str> = l.split(' ').collect();
        match f[0] {
            "case" => {
                cur = Some(Case {
                    name: f[1].to_owned(),
                    inputs: FlatRatingInputs {
                        engine: RatingEngineVersion::V1,
                        currency: Currency::lookup(f[2]).unwrap(),
                        line_rounding: mode(f[3]),
                        prices: Vec::new(),
                        usage: Vec::new(),
                    },
                    lines: Vec::new(),
                    total: String::new(),
                });
            }
            "price" => {
                let c = cur.as_mut().unwrap();
                c.inputs.prices.push(MeterPrice {
                    meter: MeterOrdinal(f[1].parse().unwrap()),
                    price: UnitPrice::parse_amount(c.inputs.currency, f[2]).unwrap(),
                    included: Quantity(f[3].parse().unwrap()),
                });
            }
            "usage" => cur.as_mut().unwrap().inputs.usage.push((
                MeterOrdinal(f[1].parse().unwrap()),
                Quantity(f[2].parse().unwrap()),
            )),
            "line" => cur.as_mut().unwrap().lines.push((
                f[1].parse().unwrap(),
                f[2].parse().unwrap(),
                f[3].to_owned(),
            )),
            "total" => cur.as_mut().unwrap().total = f[1].to_owned(),
            "end" => out.push(cur.take().unwrap()),
            _ => panic!("unknown vector line {l:?}"),
        }
    }
    out
}

#[test]
fn ct_bil_12_flat_cases_match_the_reference() {
    let all = cases();
    assert!(all.len() > 40, "{} cases", all.len());
    for c in &all {
        let r = rate_flat(&c.inputs).unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
        let got: Vec<(u16, i128, String)> = r
            .lines
            .iter()
            .map(|l| (l.meter.0, l.priced_quantity.0, l.amount.amount()))
            .collect();
        assert_eq!(got, c.lines, "{}", c.name);
        assert_eq!(r.total.amount(), c.total, "{}", c.name);
        // determinism: input order does not change the result
        let mut rev = c.inputs.clone();
        rev.prices.reverse();
        rev.usage.reverse();
        assert_eq!(rate_flat(&rev).unwrap(), r, "{}", c.name);
    }
}

/// The §3.16.3 golden example, against the seam document's own "Rounded" column and total.
#[test]
fn the_seam_golden_example() {
    let block = SEAM.split("Golden example (USD").nth(1).unwrap();
    let mut seam = Vec::new();
    for l in block.lines().skip(1).skip_while(|l| !l.starts_with('|')) {
        if !l.starts_with('|') {
            break;
        }
        let cells: Vec<&str> = l.split('|').map(str::trim).collect();
        if cells[1].starts_with('`') || cells[1] == "Total" {
            seam.push((
                cells[1].trim_matches('`').to_owned(),
                cells[cells.len() - 2].trim_matches('`').to_owned(),
            ));
        }
    }
    assert_eq!(seam.len(), 4, "{seam:?}");
    let golden = cases()
        .into_iter()
        .find(|c| c.name == "golden-3.16.3")
        .unwrap();
    let r = rate_flat(&golden.inputs).unwrap();
    let mut ours: Vec<(String, String)> = r
        .lines
        .iter()
        .map(|l| {
            let id = nv_stx_billing::meter::by_ordinal(l.meter)
                .unwrap()
                .id
                .as_str()
                .to_owned();
            (id, l.amount.amount())
        })
        .collect();
    ours.push(("Total".to_owned(), r.total.amount()));
    seam.sort();
    ours.sort();
    assert_eq!(ours, seam);
}

#[test]
fn refusals() {
    let usd = Currency::lookup("USD").unwrap();
    let eur = Currency::lookup("EUR").unwrap();
    let price = |c, m| MeterPrice {
        meter: MeterOrdinal(m),
        price: UnitPrice::parse_amount(c, "0.01").unwrap(),
        included: Quantity(0),
    };
    let base = FlatRatingInputs {
        engine: RatingEngineVersion::V1,
        currency: usd,
        line_rounding: RoundingMode::HalfEven,
        prices: vec![price(usd, 0x0010)],
        usage: vec![(MeterOrdinal(0x0010), Quantity(5))],
    };
    assert!(rate_flat(&base).is_ok());
    let with = |f: &dyn Fn(&mut FlatRatingInputs)| {
        let mut i = base.clone();
        f(&mut i);
        rate_flat(&i).unwrap_err()
    };
    assert_eq!(
        with(&|i| i.engine = RatingEngineVersion("rating-v2")),
        RatingError::EngineUnsupported
    );
    assert_eq!(
        with(&|i| i.prices.push(price(usd, 0x0010))),
        RatingError::DuplicatePrice(MeterOrdinal(0x0010))
    );
    assert_eq!(
        with(&|i| i.prices.push(price(usd, 0x0040))),
        RatingError::UnknownMeter(MeterOrdinal(0x0040))
    );
    assert_eq!(
        with(&|i| i.usage.push((MeterOrdinal(0x00FF), Quantity(1)))),
        RatingError::UnknownMeter(MeterOrdinal(0x00FF))
    );
    assert_eq!(
        with(&|i| i.prices[0] = price(eur, 0x0010)).code(),
        "BIL_CURRENCY_MISMATCH"
    );
    assert_eq!(
        with(&|i| i.usage.push((MeterOrdinal(0x0010), Quantity(i128::MAX)))).code(),
        "BIL_ARITHMETIC_OVERFLOW"
    );
    assert_eq!(
        RatingError::EngineUnsupported.code(),
        "BIL_RATE_VERSION_INVALID"
    );
}

fn scan(dir: &Path, f: &mut dyn FnMut(&Path, &str)) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            scan(&p, f);
        } else {
            f(&p, &std::fs::read_to_string(&p).unwrap());
        }
    }
}

/// CT-BIL-01: no `f32`/`f64` in CP-023's billing module; no `HashMap` in its rating module.
#[test]
fn ct_bil_01_no_float_and_no_hashmap_in_rating() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/billing");
    let mut files = 0;
    scan(&root, &mut |p, text| {
        files += 1;
        for w in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            assert!(w != "f32" && w != "f64", "{}: {w}", p.display());
            if p.components().any(|c| c.as_os_str() == "rating") {
                assert!(w != "HashMap", "{}: HashMap", p.display());
            }
        }
    });
    assert!(files >= 5);
}
