//! `Ipe.Decimal` kernels — arbitrary-precision decimal arithmetic backed by
//! `rust_decimal::Decimal` (96-bit mantissa + scale).

use super::IpeResult;
use crate::core::{DecimalOp, IntOp, RuntimeTrip, trip};
use rust_decimal::{Decimal as RD, prelude::FromPrimitive};

/// Opaque Ipê `Decimal` — newtype around `rust_decimal::Decimal`. The serde
/// derives are gated on the `serde` feature; `serde` in turn weakly enables
/// `rust_decimal/serde` (`rust_decimal?/serde`) so the inner `RD` gains its serde
/// impls only when both `decimal` and `serde` are selected, so this type carries
/// no serde impls when the `serde` feature is off. (The `rust_decimal` crate's
/// own default features still link `serde`; dropping that crate for a
/// decimal-only program needs `default-features = false` — a separate dep-shrink.)
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Decimal(pub RD);

// The canonical renderer (normalized, no trailing zeros), as `Decimal.toString`.
crate::stringify::show_row!("Decimal", Value, [] Decimal, |d| decimal_to_string(*d));

// A fixed-size mantissa and scale: the inline size is the whole measure.
crate::retained::inline_measure!(Decimal);

use rust_decimal::RoundingStrategy;
use rust_decimal::prelude::ToPrimitive;

// Refusals
//
// Every kernel below returns the value it was asked for or refuses: with `Err`
// where its type has one, else with a typed trip. None substitutes a default,
// a bound or a coarser value.

/// End the computation with the decimal refusal `op`.
fn refuse(op: DecimalOp) -> ! {
    trip(RuntimeTrip::DecimalDomain { op })
}

/// The value `s` spells, plain or scientific, or an error when a `Decimal`
/// cannot hold it without rounding.
pub(crate) fn parse_exact(s: &str) -> Result<RD, rust_decimal::Error> {
    match s.split_once(['e', 'E']) {
        // `from_scientific` rounds an over-long base, so the base is proven
        // exact first.
        Some((base, _)) => RD::from_str_exact(base).and_then(|_| RD::from_scientific(s)),
        None => RD::from_str_exact(s),
    }
}

/// `mantissa * 10^-scale`, or `None` when a `Decimal` cannot hold every digit of
/// it. Trailing zeros are dropped only where the value needs it to fit.
pub(crate) fn exact_scaled(mantissa: i128, scale: u32) -> Option<RD> {
    let mut mantissa = mantissa;
    // Zero has no digit to lose at any scale, and never ends the loop below.
    let mut scale = if mantissa == 0 {
        scale.min(RD::MAX_SCALE)
    } else {
        scale
    };
    loop {
        if let Ok(d) = RD::try_from_i128_with_scale(mantissa, scale) {
            return Some(d);
        }
        if scale == 0 || mantissa % 10 != 0 {
            return None;
        }
        mantissa /= 10;
        scale -= 1;
    }
}

/// `d` spelled with exactly `places` fraction digits, for a `d` already rounded
/// to at most that many.
///
/// The zeros are appended here: `rust_decimal`'s precision formatting panics
/// once the digits pass its fixed 32-byte buffer.
pub(crate) fn fixed_places(d: RD, places: u32) -> String {
    let mut out = d.to_string();
    let scale = d.scale();
    if places > scale {
        if scale == 0 {
            out.push('.');
        }
        out.push_str(&"0".repeat(places.saturating_sub(scale) as usize));
    }
    out
}

/// The rounding precision `places` asks for. A `Decimal` holds no digit past
/// its 28th place, so a larger count leaves the value as it is.
fn round_places(places: i64, op: DecimalOp) -> u32 {
    if places < 0 {
        refuse(op);
    }
    u32::try_from(places).map_or(RD::MAX_SCALE, |p| p.min(RD::MAX_SCALE))
}

/// The count of fraction digits a rendering asks for.
fn fixed_width(places: i64, op: DecimalOp) -> u32 {
    u32::try_from(places)
        .ok()
        .filter(|p| *p <= RD::MAX_SCALE)
        .unwrap_or_else(|| refuse(op))
}

// Constructors

#[must_use]
pub fn decimal_from_string<E: From<String>>(s: String) -> IpeResult<E, Decimal> {
    match parse_exact(&s) {
        Ok(d) => IpeResult::Ok(Decimal(d)),
        Err(e) => IpeResult::Err(format!("Ipe.Decimal: parse: {e}").into()),
    }
}
#[must_use]
pub fn decimal_from_int(n: i64) -> Decimal {
    Decimal(RD::from(n))
}
#[must_use]
pub fn decimal_from_float(f: f64) -> Decimal {
    // A non-zero `Float` that converts to zero has lost the whole value.
    let exact = RD::from_f64(f).filter(|d| !d.is_zero() || f == 0.0);
    Decimal(exact.unwrap_or_else(|| refuse(DecimalOp::FromFloat)))
}
// Ipe.Decimal.fromMinor places minor  (e.g. fromMinor 2 12345 -> 123.45).
// Arg order is (places, minor): places is the scale, minor is the integer
// value in minor units. Mantissa = minor, scale = places.
#[must_use]
pub fn decimal_from_minor(places: i64, minor: i64) -> Decimal {
    let exact = u32::try_from(places)
        .ok()
        .and_then(|scale| exact_scaled(i128::from(minor), scale));
    Decimal(exact.unwrap_or_else(|| refuse(DecimalOp::FromMinor)))
}
#[must_use]
pub fn decimal_zero() -> Decimal {
    Decimal(RD::ZERO)
}
#[must_use]
pub fn decimal_one() -> Decimal {
    Decimal(RD::ONE)
}
#[must_use]
pub fn decimal_one_hundred() -> Decimal {
    Decimal(RD::from(100))
}

// Conversions

#[must_use]
pub fn decimal_to_string(d: Decimal) -> String {
    d.0.normalize().to_string()
}
#[must_use]
pub fn decimal_to_string_fixed(places: i64, d: Decimal) -> String {
    let p = fixed_width(places, DecimalOp::ToStringFixed);
    // Use half-away-from-zero rounding (not banker's rounding) so tie values
    // (e.g. "2.545" at 2 dp → "2.55") behave as expected by callers.
    let r =
        d.0.round_dp_with_strategy(p, RoundingStrategy::MidpointAwayFromZero);
    fixed_places(r, p)
}
#[must_use]
pub fn decimal_to_float(d: Decimal) -> f64 {
    d.0.to_f64().unwrap_or(0.0)
}
#[must_use]
pub fn decimal_to_int(d: Decimal) -> i64 {
    d.0.trunc().to_i64().unwrap_or_else(|| {
        trip(RuntimeTrip::IntOverflow {
            op: IntOp::DecimalToInt,
        })
    })
}
#[must_use]
pub fn decimal_to_minor(scale: i64, d: Decimal) -> i64 {
    if scale < 0 {
        refuse(DecimalOp::ToMinorScale);
    }
    let mantissa = d.0.mantissa();
    if mantissa == 0 {
        return 0;
    }
    let have = i64::from(d.0.scale());
    let minor = if scale >= have {
        u32::try_from(scale - have)
            .ok()
            .and_then(|up| 10_i128.checked_pow(up))
            .and_then(|factor| mantissa.checked_mul(factor))
    } else {
        let unit = u32::try_from(have - scale)
            .ok()
            .and_then(|down| 10_i128.checked_pow(down))
            .filter(|unit| mantissa % unit == 0);
        let Some(unit) = unit else {
            refuse(DecimalOp::ToMinorInexact)
        };
        Some(mantissa / unit)
    };
    minor
        .and_then(|m| i64::try_from(m).ok())
        .unwrap_or_else(|| {
            trip(RuntimeTrip::IntOverflow {
                op: IntOp::DecimalToMinor,
            })
        })
}

// Arithmetic
//
// The checked operations, never the bare operators: `rust_decimal`'s panic on
// 96-bit mantissa overflow.

/// `a + b`, refusing as `op` outside the range.
fn add_or_refuse(a: RD, b: RD, op: DecimalOp) -> RD {
    a.checked_add(b).unwrap_or_else(|| refuse(op))
}

/// `a - b`, refusing as `op` outside the range.
fn sub_or_refuse(a: RD, b: RD, op: DecimalOp) -> RD {
    a.checked_sub(b).unwrap_or_else(|| refuse(op))
}

/// `a * b`, refusing as `op` outside the range.
fn mul_or_refuse(a: RD, b: RD, op: DecimalOp) -> RD {
    a.checked_mul(b).unwrap_or_else(|| refuse(op))
}

#[must_use]
pub fn decimal_add(a: Decimal, b: Decimal) -> Decimal {
    Decimal(add_or_refuse(a.0, b.0, DecimalOp::Add))
}
#[must_use]
pub fn decimal_sub(a: Decimal, b: Decimal) -> Decimal {
    Decimal(sub_or_refuse(a.0, b.0, DecimalOp::Sub))
}
#[must_use]
pub fn decimal_mul(a: Decimal, b: Decimal) -> Decimal {
    Decimal(mul_or_refuse(a.0, b.0, DecimalOp::Mul))
}
#[must_use]
pub fn decimal_div<E: From<String>>(a: Decimal, b: Decimal) -> IpeResult<E, Decimal> {
    if b.0.is_zero() {
        return IpeResult::Err("Ipe.Decimal: divide by zero".to_string().into());
    }
    let Some(quotient) = a.0.checked_div(b.0) else {
        return IpeResult::Err(
            "Ipe.Decimal: div: the result is outside the Decimal range"
                .to_string()
                .into(),
        );
    };
    // Cap the quotient to 16 decimal places with half-away-from-zero rounding.
    // Exact fractions with ≤16 dp are unaffected; non-terminating quotients
    // (1/3, 2/3, 1/7, …) round at 16 dp.
    IpeResult::Ok(Decimal(
        quotient.round_dp_with_strategy(16, RoundingStrategy::MidpointAwayFromZero),
    ))
}
#[must_use]
pub fn decimal_mod<E: From<String>>(a: Decimal, b: Decimal) -> IpeResult<E, Decimal> {
    if b.0.is_zero() {
        return IpeResult::Err("Ipe.Decimal: mod by zero".to_string().into());
    }
    match a.0.checked_rem(b.0) {
        Some(r) => IpeResult::Ok(Decimal(r)),
        None => IpeResult::Err(
            "Ipe.Decimal: mod: the computation is outside the Decimal range"
                .to_string()
                .into(),
        ),
    }
}
#[must_use]
pub fn decimal_neg(d: Decimal) -> Decimal {
    Decimal(-d.0)
}
#[must_use]
pub fn decimal_abs(d: Decimal) -> Decimal {
    Decimal(d.0.abs())
}

// Rounding / truncation

#[must_use]
pub fn decimal_round(places: i64, d: Decimal) -> Decimal {
    let p = round_places(places, DecimalOp::Round);
    Decimal(d.0.round_dp_with_strategy(p, RoundingStrategy::MidpointNearestEven))
}
#[must_use]
pub fn decimal_round_half_up(places: i64, d: Decimal) -> Decimal {
    let p = round_places(places, DecimalOp::RoundHalfUp);
    Decimal(d.0.round_dp_with_strategy(p, RoundingStrategy::MidpointAwayFromZero))
}
#[must_use]
pub fn decimal_truncate(places: i64, d: Decimal) -> Decimal {
    let p = round_places(places, DecimalOp::Truncate);
    Decimal(d.0.round_dp_with_strategy(p, RoundingStrategy::ToZero))
}
#[must_use]
pub fn decimal_floor(d: Decimal) -> Decimal {
    Decimal(d.0.floor())
}
#[must_use]
pub fn decimal_ceil(d: Decimal) -> Decimal {
    Decimal(d.0.ceil())
}

// Comparison

#[must_use]
pub fn decimal_compare(a: Decimal, b: Decimal) -> i64 {
    use std::cmp::Ordering;
    match a.0.cmp(&b.0) {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

// Ipe.Decimal completion (15 kernels)

// === Bool comparisons ===
#[must_use]
pub fn decimal_eq(a: Decimal, b: Decimal) -> bool {
    a.0 == b.0
}
#[must_use]
pub fn decimal_neq(a: Decimal, b: Decimal) -> bool {
    a.0 != b.0
}
#[must_use]
pub fn decimal_lt(a: Decimal, b: Decimal) -> bool {
    a.0 < b.0
}
#[must_use]
pub fn decimal_lte(a: Decimal, b: Decimal) -> bool {
    a.0 <= b.0
}
#[must_use]
pub fn decimal_gt(a: Decimal, b: Decimal) -> bool {
    a.0 > b.0
}
#[must_use]
pub fn decimal_gte(a: Decimal, b: Decimal) -> bool {
    a.0 >= b.0
}

// === min / max ===
#[must_use]
pub fn decimal_min(a: Decimal, b: Decimal) -> Decimal {
    if a.0 <= b.0 { a } else { b }
}
#[must_use]
pub fn decimal_max(a: Decimal, b: Decimal) -> Decimal {
    if a.0 >= b.0 { a } else { b }
}

// === sign predicates ===
#[must_use]
pub fn decimal_is_zero(d: Decimal) -> bool {
    d.0.is_zero()
}
#[must_use]
pub fn decimal_is_positive(d: Decimal) -> bool {
    d.0 > RD::ZERO
}
#[must_use]
pub fn decimal_is_negative(d: Decimal) -> bool {
    d.0 < RD::ZERO
}

// === percent ===

/// `pct`% of `base`, refusing as `op` when the computation leaves the range.
fn percentage(pct: Decimal, base: Decimal, op: DecimalOp) -> RD {
    mul_or_refuse(pct.0, base.0, op)
        .checked_div(RD::ONE_HUNDRED)
        .unwrap_or_else(|| refuse(op))
}

#[must_use]
pub fn decimal_percent_of(pct: Decimal, of_: Decimal) -> Decimal {
    Decimal(percentage(pct, of_, DecimalOp::PercentOf))
}
#[must_use]
pub fn decimal_add_percent(pct: Decimal, base: Decimal) -> Decimal {
    let op = DecimalOp::AddPercent;
    Decimal(add_or_refuse(base.0, percentage(pct, base, op), op))
}
#[must_use]
pub fn decimal_sub_percent(pct: Decimal, base: Decimal) -> Decimal {
    let op = DecimalOp::SubPercent;
    Decimal(sub_or_refuse(base.0, percentage(pct, base, op), op))
}

// === formatWith — Ipê source: formatWith thousandsSep decimalSep places d ===
// (group every 3 digits right-to-left)
#[must_use]
pub fn decimal_format_with(grp_sep: String, dec_sep: String, places: i64, d: Decimal) -> String {
    let p = fixed_width(places, DecimalOp::FormatWith);
    // Use half-away-from-zero rounding (not banker's rounding) so tie values
    // (e.g. "2.545" at 2 dp → "2.55") behave as expected.
    let rounded =
        d.0.round_dp_with_strategy(p, RoundingStrategy::MidpointAwayFromZero);
    // StringFixed-equivalent: pad trailing zeros to `p` places.
    let fixed = fixed_places(rounded, p);
    let neg = fixed.starts_with('-');
    let unsigned: &str = if neg { &fixed[1..] } else { &fixed[..] };
    let (int_part, frac_part) = match unsigned.find('.') {
        Some(i) => (&unsigned[..i], &unsigned[i + 1..]),
        None => (unsigned, ""),
    };
    // Group the integer part with grp_sep every 3 digits from the right.
    let chars: Vec<char> = int_part.chars().rev().collect();
    let mut grouped_rev = String::new();
    for (i, c) in chars.iter().enumerate() {
        if i > 0 && i % 3 == 0 && !grp_sep.is_empty() {
            grouped_rev.push_str(&grp_sep.chars().rev().collect::<String>());
        }
        grouped_rev.push(*c);
    }
    let grouped: String = grouped_rev.chars().rev().collect();
    let sign = if neg { "-" } else { "" };
    if p == 0 {
        format!("{sign}{grouped}")
    } else {
        format!("{sign}{grouped}{dec_sep}{frac_part}")
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;
    use crate::core::runtime_trip;
    use std::str::FromStr;

    fn d(s: &str) -> Decimal {
        Decimal(RD::from_str(s).unwrap())
    }

    #[test]
    fn test_from_string() {
        let r: IpeResult<String, Decimal> = decimal_from_string("12.345".to_string());
        assert!(matches!(r, IpeResult::Ok(_)));
        let r2: IpeResult<String, Decimal> = decimal_from_string("not a number".to_string());
        assert!(matches!(r2, IpeResult::Err(_)));
    }

    #[test]
    fn test_arith() {
        assert_eq!(decimal_to_string(decimal_add(d("1.5"), d("2.25"))), "3.75");
        assert_eq!(decimal_to_string(decimal_sub(d("5"), d("2.5"))), "2.5");
        assert_eq!(decimal_to_string(decimal_mul(d("1.5"), d("4"))), "6");
        let div: IpeResult<String, Decimal> = decimal_div(d("10"), d("4"));
        assert_eq!(
            decimal_to_string(match div {
                IpeResult::Ok(v) => v,
                IpeResult::Err(_) => panic!(),
            }),
            "2.5"
        );
        let div_zero: IpeResult<String, Decimal> = decimal_div(d("1"), d("0"));
        assert!(matches!(div_zero, IpeResult::Err(_)));
    }

    #[test]
    fn test_round_banker() {
        // Banker's rounding: ties go to even
        assert_eq!(decimal_to_string(decimal_round(0, d("0.5"))), "0");
        assert_eq!(decimal_to_string(decimal_round(0, d("1.5"))), "2");
        assert_eq!(decimal_to_string(decimal_round(0, d("2.5"))), "2");
        assert_eq!(decimal_to_string(decimal_round(0, d("3.5"))), "4");
    }

    #[test]
    fn test_compare() {
        assert_eq!(decimal_compare(d("1"), d("2")), -1);
        assert_eq!(decimal_compare(d("2"), d("2")), 0);
        assert_eq!(decimal_compare(d("3"), d("2")), 1);
    }

    // completion tests

    #[test]
    fn test_decimal_comparisons() {
        let a = d("3");
        let b = d("5");
        assert!(decimal_lt(a, b));
        assert!(decimal_lte(a, b));
        assert!(!decimal_gt(a, b));
        assert!(!decimal_gte(a, b));
        assert!(decimal_eq(a, a));
        assert!(decimal_neq(a, b));
        assert!(decimal_lte(d("5"), d("5"))); // equal
        assert!(decimal_gte(d("5"), d("5"))); // equal
    }

    #[test]
    fn test_decimal_min_max() {
        assert!(decimal_eq(decimal_min(d("3"), d("5")), d("3")));
        assert!(decimal_eq(decimal_max(d("3"), d("5")), d("5")));
        assert!(decimal_eq(decimal_min(d("-2"), d("-5")), d("-5")));
    }

    #[test]
    fn test_decimal_sign_predicates() {
        assert!(decimal_is_zero(decimal_zero()));
        assert!(!decimal_is_zero(d("1")));
        assert!(decimal_is_positive(d("1")));
        assert!(!decimal_is_positive(decimal_zero()));
        assert!(!decimal_is_positive(d("-1")));
        assert!(decimal_is_negative(d("-1")));
        assert!(!decimal_is_negative(decimal_zero()));
    }

    #[test]
    fn test_decimal_percent() {
        // 10% of 100 = 10
        assert!(decimal_eq(decimal_percent_of(d("10"), d("100")), d("10")));
        // 100 + 10% = 110
        assert!(decimal_eq(decimal_add_percent(d("10"), d("100")), d("110")));
        // 100 - 10% = 90
        assert!(decimal_eq(decimal_sub_percent(d("10"), d("100")), d("90")));
    }

    #[test]
    fn test_decimal_format_with() {
        // "1050000.5" -> "1,050,000.50" with 2 places, "." dec, "," group
        assert_eq!(
            decimal_format_with(",".to_string(), ".".to_string(), 2, d("1050000.5")),
            "1,050,000.50"
        );
        // Negative + grouping
        assert_eq!(
            decimal_format_with(",".to_string(), ".".to_string(), 2, d("-1234.5")),
            "-1,234.50"
        );
        // Zero places, no grouping
        assert_eq!(
            decimal_format_with(String::new(), ".".to_string(), 0, d("12345")),
            "12345"
        );
        // European convention: ',' decimal, '.' grouping
        assert_eq!(
            decimal_format_with(".".to_string(), ",".to_string(), 2, d("1234.56")),
            "1.234,56"
        );
    }

    // refusals: no kernel substitutes a default, a bound or a coarser value

    /// The value `f` returns, or the `RuntimeTrip` it unwinds with.
    fn outcome<T>(
        f: impl FnOnce() -> T + std::panic::UnwindSafe,
    ) -> Result<T, Option<RuntimeTrip>> {
        std::panic::catch_unwind(f).map_err(|payload| runtime_trip(payload.as_ref()))
    }

    /// The decimal trip of `op`, as [`outcome`] reports it.
    const fn refused<T>(op: DecimalOp) -> Result<T, Option<RuntimeTrip>> {
        Err(Some(RuntimeTrip::DecimalDomain { op }))
    }

    /// The `IntOverflow` trip of `op`, as [`outcome`] reports it.
    const fn overflow<T>(op: IntOp) -> Result<T, Option<RuntimeTrip>> {
        Err(Some(RuntimeTrip::IntOverflow { op }))
    }

    const MAX: Decimal = Decimal(RD::MAX);
    const MIN: Decimal = Decimal(RD::MIN);

    #[test]
    fn to_int_outside_the_int_range_trips() {
        assert_eq!(decimal_to_int(d("9223372036854775807.9")), i64::MAX);
        assert_eq!(decimal_to_int(d("-9223372036854775808.9")), i64::MIN);
        for over in [
            d("9223372036854775808"),
            d("-9223372036854775809"),
            MAX,
            MIN,
        ] {
            assert_eq!(
                outcome(move || decimal_to_int(over)),
                overflow(IntOp::DecimalToInt)
            );
        }
    }

    #[test]
    fn to_minor_is_exact_or_trips() {
        assert_eq!(decimal_to_minor(2, d("3.14")), 314);
        assert_eq!(decimal_to_minor(2, d("3.1400")), 314);
        assert_eq!(decimal_to_minor(2, d("-3.1")), -310);
        assert_eq!(decimal_to_minor(i64::MAX, d("0")), 0);
        assert_eq!(decimal_to_minor(0, d("9223372036854775807")), i64::MAX);
        for (scale, amount) in [
            (2, d("92233720368547758.08")),
            (19, d("1")),
            (i64::MAX, d("1")),
            (2, MIN),
        ] {
            assert_eq!(
                outcome(move || decimal_to_minor(scale, amount)),
                overflow(IntOp::DecimalToMinor)
            );
        }
        assert_eq!(
            outcome(|| decimal_to_minor(2, d("3.145"))),
            refused(DecimalOp::ToMinorInexact)
        );
        assert_eq!(
            outcome(|| decimal_to_minor(-1, d("30"))),
            refused(DecimalOp::ToMinorScale)
        );
    }

    #[test]
    fn arithmetic_outside_the_range_trips() {
        assert_eq!(
            outcome(|| decimal_add(MAX, d("1"))),
            refused(DecimalOp::Add)
        );
        assert_eq!(
            outcome(|| decimal_sub(MIN, d("1"))),
            refused(DecimalOp::Sub)
        );
        assert_eq!(
            outcome(|| decimal_mul(MAX, d("-2"))),
            refused(DecimalOp::Mul)
        );
        assert_eq!(
            outcome(|| decimal_percent_of(d("200"), MAX)),
            refused(DecimalOp::PercentOf)
        );
        assert_eq!(
            outcome(|| decimal_add_percent(d("1"), MAX)),
            refused(DecimalOp::AddPercent)
        );
        assert_eq!(
            outcome(|| decimal_sub_percent(d("-1"), MAX)),
            refused(DecimalOp::SubPercent)
        );
        let quotient: IpeResult<String, Decimal> = decimal_div(MAX, d("0.1"));
        assert!(matches!(quotient, IpeResult::Err(_)));
    }

    #[test]
    fn from_string_refuses_digits_it_cannot_hold() {
        for spelled in [
            "0.00000000000000000000000000001",
            "1.00000000000000000000000000001",
            "1.00000000000000000000000000001e1",
            "1e-29",
            "1e29",
            "79228162514264337593543950336",
        ] {
            let r: IpeResult<String, Decimal> = decimal_from_string(spelled.to_string());
            assert!(matches!(r, IpeResult::Err(_)), "{spelled} must be refused");
        }
        let r: IpeResult<String, Decimal> = decimal_from_string("1.5e3".to_string());
        assert!(matches!(r, IpeResult::Ok(v) if v == d("1500")));
    }

    #[test]
    fn from_float_without_a_decimal_value_trips() {
        for f in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1e29,
            -1e300,
            1e-40,
        ] {
            assert_eq!(
                outcome(move || decimal_from_float(f)),
                refused(DecimalOp::FromFloat),
                "{f}"
            );
        }
        assert!(decimal_is_zero(decimal_from_float(-0.0)));
        assert_eq!(decimal_from_float(0.5), d("0.5"));
    }

    #[test]
    fn from_minor_is_exact_or_trips() {
        assert_eq!(decimal_from_minor(2, 314), d("3.14"));
        assert_eq!(
            decimal_from_minor(30, 100),
            d("0.0000000000000000000000000001")
        );
        assert!(decimal_is_zero(decimal_from_minor(i64::from(u32::MAX), 0)));
        for (places, minor) in [(-1, 1), (29, 1), (i64::MAX, 1)] {
            assert_eq!(
                outcome(move || decimal_from_minor(places, minor)),
                refused(DecimalOp::FromMinor)
            );
        }
    }

    #[test]
    fn negative_rounding_places_trip() {
        let amount = d("12.5");
        assert_eq!(
            outcome(move || decimal_round(-1, amount)),
            refused(DecimalOp::Round)
        );
        assert_eq!(
            outcome(move || decimal_round_half_up(-1, amount)),
            refused(DecimalOp::RoundHalfUp)
        );
        assert_eq!(
            outcome(move || decimal_truncate(-1, amount)),
            refused(DecimalOp::Truncate)
        );
        assert_eq!(decimal_round(i64::MAX, amount), amount);
    }

    #[test]
    fn rendering_places_outside_the_range_trip() {
        for places in [-1, 29, i64::MAX] {
            assert_eq!(
                outcome(move || decimal_to_string_fixed(places, d("1"))),
                refused(DecimalOp::ToStringFixed)
            );
            assert_eq!(
                outcome(move || decimal_format_with(
                    ",".to_string(),
                    ".".to_string(),
                    places,
                    d("1")
                )),
                refused(DecimalOp::FormatWith)
            );
        }
    }

    // A wide value at a wide precision passes `rust_decimal`'s 32-byte
    // formatting buffer, which panics rather than truncating.
    #[test]
    fn wide_values_render_at_every_precision() {
        let zeros = "0".repeat(28);
        assert_eq!(
            decimal_to_string_fixed(28, MAX),
            format!("79228162514264337593543950335.{zeros}")
        );
        assert_eq!(
            decimal_to_string_fixed(28, MIN),
            format!("-79228162514264337593543950335.{zeros}")
        );
        assert_eq!(
            decimal_format_with(String::new(), ".".to_string(), 28, MAX),
            format!("79228162514264337593543950335.{zeros}")
        );
        assert_eq!(decimal_to_string_fixed(0, d("2.5")), "3");
        assert_eq!(decimal_to_string_fixed(3, d("0")), "0.000");
    }
}
