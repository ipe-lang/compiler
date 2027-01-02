//! Ipe.Money kernels — currency table + format / rate registry / allocate.
//!
//!
//! The Ipê-side `Money` ADT carries a typed `Currency` enum + a `Decimal`
//! amount. At the Ffi boundary, the wrappers in `ipe-stdlib/Std/Money.ipe`
//! convert the Currency into its ISO 4217 code (a String) before calling
//! these kernels — so every function below takes the code as a plain String.

use super::decimal::{exact_scaled, fixed_places};
use super::{Decimal, IpeMaybe, IpeResult, IpeTask, ok_res};
use crate::core::{CeilingKernel, DecimalOp, RuntimeTrip, trip};
use crate::error::{FromIpeError, IpeError};
use rust_decimal::Decimal as RD;
use rust_decimal::RoundingStrategy;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

// ── Currency table ─────────────────────────────────────────────────

/// One row of the ISO 4217 / cryptocurrency lookup table.
struct CurrencyInfo {
    minor_units: u32,
    symbol: &'static str,
    name: &'static str,
}

fn lookup_currency(code: &str) -> Option<CurrencyInfo> {
    let c = code.trim().to_uppercase();
    let (minor_units, symbol, name) = match c.as_str() {
        "USD" => (2u32, "$", "US Dollar"),
        "EUR" => (2, "€", "Euro"),
        "GBP" => (2, "£", "British Pound"),
        "JPY" => (0, "¥", "Japanese Yen"),
        "CNY" => (2, "¥", "Chinese Yuan"),
        "AUD" => (2, "A$", "Australian Dollar"),
        "CAD" => (2, "C$", "Canadian Dollar"),
        "CHF" => (2, "Fr.", "Swiss Franc"),
        "HKD" => (2, "HK$", "Hong Kong Dollar"),
        "SGD" => (2, "S$", "Singapore Dollar"),
        "NZD" => (2, "NZ$", "New Zealand Dollar"),
        "SEK" => (2, "kr", "Swedish Krona"),
        "NOK" => (2, "kr", "Norwegian Krone"),
        "DKK" => (2, "kr", "Danish Krone"),
        "PLN" => (2, "zł", "Polish Złoty"),
        "CZK" => (2, "Kč", "Czech Koruna"),
        "HUF" => (2, "Ft", "Hungarian Forint"),
        "RON" => (2, "lei", "Romanian Leu"),
        "BGN" => (2, "лв", "Bulgarian Lev"),
        "TRY" => (2, "₺", "Turkish Lira"),
        "ZAR" => (2, "R", "South African Rand"),
        "BRL" => (2, "R$", "Brazilian Real"),
        "MXN" => (2, "$", "Mexican Peso"),
        "ARS" => (2, "$", "Argentine Peso"),
        "CLP" => (0, "$", "Chilean Peso"),
        "INR" => (2, "₹", "Indian Rupee"),
        "PKR" => (2, "₨", "Pakistani Rupee"),
        "BDT" => (2, "৳", "Bangladeshi Taka"),
        "LKR" => (2, "₨", "Sri Lankan Rupee"),
        "NPR" => (2, "₨", "Nepalese Rupee"),
        "KRW" => (0, "₩", "South Korean Won"),
        "TWD" => (2, "NT$", "Taiwan Dollar"),
        "THB" => (2, "฿", "Thai Baht"),
        "VND" => (0, "₫", "Vietnamese Đồng"),
        "PHP" => (2, "₱", "Philippine Peso"),
        "IDR" => (2, "Rp", "Indonesian Rupiah"),
        "MYR" => (2, "RM", "Malaysian Ringgit"),
        "AED" => (2, "د.إ", "UAE Dirham"),
        "SAR" => (2, "﷼", "Saudi Riyal"),
        "QAR" => (2, "﷼", "Qatari Riyal"),
        "KWD" => (3, "د.ك", "Kuwaiti Dinar"),
        "BHD" => (3, "ب.د", "Bahraini Dinar"),
        "OMR" => (3, "﷼", "Omani Rial"),
        "JOD" => (3, "د.أ", "Jordanian Dinar"),
        "ILS" => (2, "₪", "Israeli Shekel"),
        "EGP" => (2, "ج.م", "Egyptian Pound"),
        "NGN" => (2, "₦", "Nigerian Naira"),
        "KES" => (2, "Sh", "Kenyan Shilling"),
        "GHS" => (2, "₵", "Ghanaian Cedi"),
        "MAD" => (2, "د.م.", "Moroccan Dirham"),
        "TND" => (3, "د.ت", "Tunisian Dinar"),
        "DZD" => (2, "د.ج", "Algerian Dinar"),
        "RUB" => (2, "₽", "Russian Ruble"),
        "UAH" => (2, "₴", "Ukrainian Hryvnia"),
        "BTC" => (8, "₿", "Bitcoin"),
        "ETH" => (18, "Ξ", "Ether"),
        "USDT" => (6, "₮", "Tether"),
        "USDC" => (6, "$", "USD Coin"),
        _ => return None,
    };
    Some(CurrencyInfo {
        minor_units,
        symbol,
        name,
    })
}

/// "Is this a known ISO 4217 / crypto code?" — used by `money_is_known_currency`.
fn is_known(code: &str) -> bool {
    lookup_currency(code).is_some()
}

// ── Property kernels ───────────────────────────────────────────────

#[must_use]
pub fn money_minor_units(code: String) -> i64 {
    match lookup_currency(&code) {
        Some(c) => i64::from(c.minor_units),
        None => 2,
    }
}

#[must_use]
pub fn money_symbol(code: String) -> String {
    let upper = code.trim().to_uppercase();
    match lookup_currency(&upper) {
        Some(c) => c.symbol.to_string(),
        None => upper,
    }
}

#[must_use]
pub fn money_currency_name(code: String) -> String {
    let upper = code.trim().to_uppercase();
    match lookup_currency(&upper) {
        Some(c) => c.name.to_string(),
        None => upper,
    }
}

#[must_use]
pub fn money_is_known_currency(code: String) -> bool {
    is_known(&code)
}

/// Every ISO 4217 / crypto code the runtime currency table recognises.
///
/// This is the canonical enumeration of the `lookup_currency` match arms.
/// External consumers (tests, the `Money_allCodes` kernel) use this function
/// as the single source of truth for the full code set — asserting that the
/// Ipê-side enum, `currencyCode`, `parseCurrency`, and `knownCurrency` all
/// cover exactly this set.
#[must_use]
pub fn money_all_codes() -> Vec<String> {
    [
        "USD", "EUR", "GBP", "JPY", "CNY", "AUD", "CAD", "CHF", "HKD", "SGD", "NZD", "SEK", "NOK",
        "DKK", "PLN", "CZK", "HUF", "RON", "BGN", "TRY", "ZAR", "BRL", "MXN", "ARS", "CLP", "INR",
        "PKR", "BDT", "LKR", "NPR", "KRW", "TWD", "THB", "VND", "PHP", "IDR", "MYR", "AED", "SAR",
        "QAR", "KWD", "BHD", "OMR", "JOD", "ILS", "EGP", "NGN", "KES", "GHS", "MAD", "TND", "DZD",
        "RUB", "UAH", "BTC", "ETH", "USDT", "USDC",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

// ── Format kernels ─────────────────────────────────────────────────

/// `format : Code -> Decimal -> String` — "$12.34" / "-$12.34".
#[must_use]
pub fn money_format(code: String, amount: Decimal) -> String {
    let upper = code.trim().to_uppercase();
    let (minor, symbol) = match lookup_currency(&upper) {
        Some(c) => (c.minor_units, c.symbol.to_string()),
        None => (2, upper.clone()),
    };
    let neg = amount.0.is_sign_negative();
    let abs = if neg { -amount.0 } else { amount.0 };
    // Round HALF-AWAY-FROM-ZERO to the minor units first, so "2.545" → "2.55",
    // then pad to exactly that many places.
    let rounded = abs.round_dp_with_strategy(minor, RoundingStrategy::MidpointAwayFromZero);
    let fixed = fixed_places(rounded, minor);
    if neg {
        format!("-{symbol}{fixed}")
    } else {
        format!("{symbol}{fixed}")
    }
}

/// `formatWithCode : Code -> Decimal -> String` — "12.34 USD" for B2B output.
#[must_use]
pub fn money_format_with_code(code: String, amount: Decimal) -> String {
    let upper = code.trim().to_uppercase();
    let minor = match lookup_currency(&upper) {
        Some(c) => c.minor_units,
        None => 2,
    };
    // Round half-away-from-zero to the minor units, then pad to exactly that
    // many places.
    let rounded = amount
        .0
        .round_dp_with_strategy(minor, RoundingStrategy::MidpointAwayFromZero);
    format!("{} {upper}", fixed_places(rounded, minor))
}

// ── FX rate registry ───────────────────────────────────────────────

fn rates() -> &'static Mutex<HashMap<(String, String), RD>> {
    static RATES: OnceLock<Mutex<HashMap<(String, String), RD>>> = OnceLock::new();
    RATES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `setRate : Code -> Code -> Decimal -> Task Error ()`.
///
/// Negative or zero rate → error. The inverse, rounded to 16 decimal places, is
/// auto-registered; an inverse that rounds to zero is never registered. The
/// registry changes when the task runs, not when it is built.
#[must_use]
pub fn money_set_rate<E: FromIpeError + Send + 'static>(
    from: String,
    to: String,
    rate: Decimal,
) -> IpeTask<E, ()> {
    Box::pin(async move { set_rate(&from, &to, rate) })
}

/// Registers `rate` and its inverse under one hold of the registry lock.
fn set_rate<E: FromIpeError>(from: &str, to: &str, rate: Decimal) -> IpeResult<E, ()> {
    // Reject absurd codes (real ISO-4217 / crypto tickers are ≤ ~5 chars; 16 is
    // generous) so the registry key can't be a memory-amplification vector.
    const MAX_CODE_LEN: usize = 16;
    // Bound the registry: distinct (from,to) pairs would otherwise accumulate
    // without limit (memory-DoS). Updating an existing pair is always allowed.
    const MAX_RATES: usize = 4096;
    if rate.0.is_zero() || rate.0.is_sign_negative() {
        return refused(IpeError::invalid_input(
            "Money.setRate: rate must be positive".to_owned(),
        ));
    }
    let from = from.trim().to_uppercase();
    let to = to.trim().to_uppercase();
    if from.len() > MAX_CODE_LEN || to.len() > MAX_CODE_LEN {
        return refused(IpeError::invalid_input(
            "Money.setRate: currency code too long".to_owned(),
        ));
    }
    let mut map = rates()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if map.len() >= MAX_RATES && !map.contains_key(&(from.clone(), to.clone())) {
        return refused(IpeError::limit_exceeded(
            "Money.setRate: rate registry is full",
        ));
    }
    map.insert((from.clone(), to.clone()), rate.0);
    // Auto-inverse so consumers don't need both directions, capped at 16 decimal
    // places: a non-terminating inverse (1/3) would otherwise carry the full
    // mantissa. An inverse that rounds to zero is no rate at all.
    let inverse = RD::ONE
        .checked_div(rate.0)
        .map(|inv| inv.round_dp_with_strategy(16, RoundingStrategy::MidpointAwayFromZero))
        .filter(|inv| !inv.is_zero());
    let reverse = (to, from);
    match inverse {
        // Honour MAX_RATES for the auto-inverse too: at capacity, a reverse pair
        // that does not already exist is not added.
        Some(inv) => {
            if map.len() < MAX_RATES || map.contains_key(&reverse) {
                map.insert(reverse, inv);
            }
        }
        // No inverse of this rate can be stated, so none of an earlier one stays.
        None => {
            map.remove(&reverse);
        }
    }
    IpeResult::Ok(())
}

/// `error` as the failed result of a rate task.
fn refused<E: FromIpeError, T>(error: IpeError) -> IpeResult<E, T> {
    IpeResult::Err(E::from_ipe_error(error))
}

/// `getRate : Code -> Code -> Task Error Decimal`.
///
/// from == to returns 1.0; else looks up when the task runs. Missing → Err.
#[must_use]
pub fn money_get_rate<E: FromIpeError + Send + 'static>(
    from: String,
    to: String,
) -> IpeTask<E, Decimal> {
    Box::pin(async move { get_rate(&from, &to) })
}

/// The rate registered for the pair now.
fn get_rate<E: FromIpeError>(from: &str, to: &str) -> IpeResult<E, Decimal> {
    let from = from.trim().to_uppercase();
    let to = to.trim().to_uppercase();
    if from == to {
        return IpeResult::Ok(Decimal(RD::from(1)));
    }
    let map = rates()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match map.get(&(from.clone(), to.clone())) {
        Some(r) => IpeResult::Ok(Decimal(*r)),
        None => refused(IpeError::missing(format!(
            "Money.getRate: no rate registered for {from}→{to}"
        ))),
    }
}

/// `hasRate : Code -> Code -> Task Error Bool`.
#[must_use]
pub fn money_has_rate<E: Send + 'static>(from: String, to: String) -> IpeTask<E, bool> {
    Box::pin(async move { ok_res(has_rate(&from, &to)) })
}

/// Whether a rate is registered for the pair now.
fn has_rate(from: &str, to: &str) -> bool {
    let from = from.trim().to_uppercase();
    let to = to.trim().to_uppercase();
    if from == to {
        return true;
    }
    let map = rates()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.contains_key(&(from, to))
}

/// `clearRates : () -> Task Error ()` — test/admin only.
///
/// The compiled-source `Ipe.Money.clearRates` is a point-free `Kernel.kernel`
/// alias, so the emit passes a unit argument (the arity-1 unit-kernel
/// convention, as in `uuid_v4(_: ())`).
#[must_use]
pub fn money_clear_rates<E: Send + 'static>(_: ()) -> IpeTask<E, ()> {
    Box::pin(async move {
        clear_rates();
        ok_res(())
    })
}

/// Empties the rate registry now.
fn clear_rates() {
    rates()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

// ── Allocate (fair split with residue distributed early) ───────────

/// `allocate : Int -> Int -> Decimal -> List Decimal`.
/// Splits `amount` into `parts` shares that sum to it exactly. The shares differ
/// by at most one minor unit (the first |remainder| take it, with the total's
/// sign); digits of `amount` below the minor unit go whole to the first share.
/// `parts <= 0` gives no shares. A count past
/// [`CeilingKernel::MoneyAllocate`]'s ceiling trips `OutputCeiling`, and a share
/// a `Decimal` cannot hold trips `DecimalDomain`.
#[must_use]
pub fn money_allocate(places: i64, parts: i64, amount: Decimal) -> Vec<Decimal> {
    if parts <= 0 {
        return Vec::new();
    }
    let kernel = CeilingKernel::MoneyAllocate;
    let count = match usize::try_from(parts) {
        Ok(count) if count <= kernel.ceiling() => count,
        Ok(_) | Err(_) => trip(RuntimeTrip::OutputCeiling { kernel }),
    };
    split_exact(places, count, amount.0).unwrap_or_else(|| {
        trip(RuntimeTrip::DecimalDomain {
            op: DecimalOp::Allocate,
        })
    })
}

/// The `count` shares of `amount` at `places` minor-unit digits, or `None` when
/// a `Decimal` cannot hold one of them exactly. `count` is at least one.
fn split_exact(places: i64, count: usize, amount: RD) -> Option<Vec<Decimal>> {
    let places = u32::try_from(places).ok().filter(|p| *p <= RD::MAX_SCALE)?;
    let mantissa = amount.mantissa();
    let scale = amount.scale();
    // The whole minor units, the residue below one of them at `scale`, and how
    // many steps of `scale` make one minor unit.
    let (total, sub_minor, unit) = if scale <= places {
        let up = 10_i128.checked_pow(places - scale)?;
        (mantissa.checked_mul(up)?, 0, 1)
    } else {
        let unit = 10_i128.checked_pow(scale - places)?;
        (mantissa / unit, mantissa % unit, unit)
    };
    let parts = i128::try_from(count).ok()?;
    let base = total.checked_div(parts)?;
    let remainder = total.checked_rem(parts)?;
    let extra = usize::try_from(remainder.unsigned_abs()).ok()?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let share = if i < extra {
            base.checked_add(remainder.signum())?
        } else {
            base
        };
        let value = if i == 0 && sub_minor != 0 {
            exact_scaled(share.checked_mul(unit)?.checked_add(sub_minor)?, scale)?
        } else {
            exact_scaled(share, places)?
        };
        out.push(Decimal(value.normalize()));
    }
    Some(out)
}

// Silence unused-warning on IpeMaybe import (kept for symmetry with sibling kernels).
#[allow(dead_code)]
fn _unused_ipemaybe<T>() -> IpeMaybe<T> {
    IpeMaybe::Nothing
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;
    use rust_decimal::Decimal as RD;
    use std::str::FromStr;

    fn d(s: &str) -> Decimal {
        Decimal(RD::from_str(s).unwrap())
    }

    // Serialise tests that mutate the process-global fx-rate registry
    // (`rates()`). cargo runs tests in parallel, so without this guard one
    // test's clear/set lands mid-assertion in another and the round-trip
    // flakes. Poison-tolerant: a panic in one rate test must not wedge the
    // next via an unwrap on a poisoned lock.
    fn rate_test_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn test_allocate_negative_total_shares_sum_to_input() {
        // CORRECTNESS regression: a NEGATIVE total must still have its residue
        // distributed (the old `.max(0)` dropped it → shares summed to -99.99).
        let shares = money_allocate(2, 3, d("-100.00"));
        assert_eq!(shares.len(), 3);
        let sum: RD = shares.iter().fold(RD::from(0), |acc, s| acc + s.0);
        assert_eq!(
            sum,
            RD::from_str("-100.00").unwrap(),
            "negative shares must sum to the input"
        );
        // Residue lands on the first slot, toward zero by sign (more negative).
        assert_eq!(shares[0].0, RD::from_str("-33.34").unwrap());
    }

    #[test]
    fn test_allocate_distributes_remainder_pennies() {
        // 100.00 / 3 at 2 places → [33.34, 33.33, 33.33], summing to 100.00.
        // The remainder penny MUST land on the first share — the old
        // `to_string().parse::<i64>()` rendered the remainder as "1.00" and
        // failed to parse, dropping it (shares would sum to 99.99).
        let shares = money_allocate(2, 3, d("100.00"));
        assert_eq!(shares.len(), 3);
        assert_eq!(shares[0].0, RD::from_str("33.34").unwrap());
        assert_eq!(shares[1].0, RD::from_str("33.33").unwrap());
        assert_eq!(shares[2].0, RD::from_str("33.33").unwrap());
        let sum: RD = shares.iter().fold(RD::from(0), |acc, s| acc + s.0);
        assert_eq!(sum, RD::from_str("100.00").unwrap());
    }

    #[test]
    fn test_money_format_rounds_half_away_from_zero() {
        // CORRECTNESS: format must pre-ROUND to the currency's minor units
        // (half-away-from-zero), NOT truncate.
        // "2.545" at 2dp → "2.55" (truncation would give "2.54").
        assert_eq!(money_format("USD".into(), d("2.545")), "$2.55");
        assert_eq!(money_format_with_code("USD".into(), d("2.545")), "2.55 USD");
        // 12.345 → 12.35 (was 12.34 under truncation).
        assert_eq!(money_format("USD".into(), d("12.345")), "$12.35");
        // Negative ties round away from zero in magnitude: -2.545 → -$2.55.
        assert_eq!(money_format("USD".into(), d("-2.545")), "-$2.55");
        // JPY has 0 minor units: 2.5 → 3 (half-away-from-zero).
        assert_eq!(money_format("JPY".into(), d("2.5")), "¥3");
    }

    #[test]
    fn test_money_minor_units() {
        assert_eq!(money_minor_units("USD".into()), 2);
        assert_eq!(money_minor_units("JPY".into()), 0);
        assert_eq!(money_minor_units("BHD".into()), 3);
        assert_eq!(money_minor_units("BTC".into()), 8);
        // Unknown code → fallback to 2
        assert_eq!(money_minor_units("XYZ".into()), 2);
    }

    #[test]
    fn test_money_symbol_and_name() {
        assert_eq!(money_symbol("USD".into()), "$");
        assert_eq!(money_symbol("EUR".into()), "€");
        assert_eq!(money_symbol("xyz".into()), "XYZ");
        assert_eq!(money_currency_name("USD".into()), "US Dollar");
        assert_eq!(money_currency_name("XYZ".into()), "XYZ");
    }

    #[test]
    fn test_money_is_known() {
        assert!(money_is_known_currency("USD".into()));
        assert!(money_is_known_currency("usd".into()));
        assert!(!money_is_known_currency("XYZ".into()));
    }

    #[test]
    fn test_money_format() {
        assert_eq!(money_format("USD".into(), d("12.34")), "$12.34");
        assert_eq!(money_format("USD".into(), d("-12.34")), "-$12.34");
        assert_eq!(money_format("JPY".into(), d("1234")), "¥1234");
        // Unknown code → fallback to code as symbol
        assert_eq!(money_format("XYZ".into(), d("100")), "XYZ100.00");
    }

    #[test]
    fn test_money_format_with_code() {
        assert_eq!(
            money_format_with_code("USD".into(), d("12.34")),
            "12.34 USD"
        );
        assert_eq!(money_format_with_code("jpy".into(), d("1234")), "1234 JPY");
        // BHD has 3 minor units
        assert_eq!(
            money_format_with_code("BHD".into(), d("1.234")),
            "1.234 BHD"
        );
    }

    #[test]
    fn test_money_rates_roundtrip() {
        let _guard = rate_test_lock();
        // Clear any rates from prior tests
        clear_rates();
        // Set USD->EUR = 0.9; auto-registers EUR->USD ≈ 1.111
        let _: IpeResult<String, ()> = set_rate("USD", "EUR", d("0.9"));
        assert!(has_rate("USD", "EUR"));
        assert!(has_rate("EUR", "USD"));
        let r: IpeResult<String, Decimal> = get_rate("USD", "EUR");
        match r {
            IpeResult::Ok(v) => assert_eq!(v.0.to_string(), "0.9"),
            IpeResult::Err(_) => panic!("getRate USD->EUR failed"),
        }
        // Identity
        let r2: IpeResult<String, Decimal> = get_rate("USD", "USD");
        if let IpeResult::Ok(v) = r2 {
            assert_eq!(v.0, RD::from(1));
        } else {
            panic!("identity rate failed");
        }
        // Missing
        let r3: IpeResult<String, Decimal> = get_rate("USD", "XYZ");
        assert!(matches!(r3, IpeResult::Err(_)));
    }

    #[test]
    fn test_money_set_rate_negative_rejected() {
        let _guard = rate_test_lock();
        clear_rates();
        let r: IpeResult<String, ()> = set_rate("USD", "EUR", d("-1"));
        assert!(matches!(r, IpeResult::Err(_)));
        let r: IpeResult<String, ()> = set_rate("USD", "EUR", d("0"));
        assert!(matches!(r, IpeResult::Err(_)));
    }

    #[test]
    fn test_money_allocate_three_ways() {
        // $100.00 split 1:1:1 → [33.34, 33.33, 33.33], sum = 100.00
        let parts = money_allocate(2, 3, d("100"));
        assert_eq!(parts.len(), 3);
        // Sum must equal input exactly (no drift).
        let sum: RD = parts.iter().map(|p| p.0).sum();
        assert_eq!(sum, RD::from_str("100.00").unwrap());
        // First slot carries the extra cent.
        assert_eq!(parts[0].0, RD::from_str("33.34").unwrap());
        assert_eq!(parts[1].0, RD::from_str("33.33").unwrap());
        assert_eq!(parts[2].0, RD::from_str("33.33").unwrap());
    }

    #[test]
    fn test_money_allocate_zero_parts() {
        assert!(money_allocate(2, 0, d("100")).is_empty());
    }

    /// `money_all_codes` is the SSOT for the runtime currency table.
    /// Every code must round-trip through `is_known` and be free of duplicates.
    #[test]
    fn money_all_codes_complete_and_unique() {
        let codes = money_all_codes();
        assert_eq!(codes.len(), 58, "expected 58 known currency codes");

        // No duplicates.
        let mut seen = std::collections::HashSet::new();
        for code in &codes {
            assert!(seen.insert(code.as_str()), "duplicate code: {code}");
        }

        // Every listed code is recognised by `is_known`.
        for code in &codes {
            assert!(
                is_known(code),
                "code {code} in money_all_codes but not in lookup_currency"
            );
        }
    }

    /// An unrecognised code is rejected at every gate.
    #[test]
    fn money_unknown_code_rejected() {
        let unknown = "XYZ";
        assert!(!is_known(unknown));
        assert!(!money_is_known_currency(unknown.to_string()));
        assert!(lookup_currency(unknown).is_none());
    }

    // refusals: no share, rendering or rate substitutes another value

    /// The share count `money_allocate` returns, or the `RuntimeTrip` it
    /// unwinds with.
    fn allocated(places: i64, parts: i64, amount: Decimal) -> Result<usize, Option<RuntimeTrip>> {
        std::panic::catch_unwind(move || money_allocate(places, parts, amount).len())
            .map_err(|payload| crate::core::runtime_trip(payload.as_ref()))
    }

    #[test]
    fn allocate_past_the_ceiling_trips() {
        let kernel = CeilingKernel::MoneyAllocate;
        let at = i64::try_from(kernel.ceiling()).unwrap_or(i64::MAX);
        assert_eq!(allocated(2, at, d("1")), Ok(kernel.ceiling()));
        for parts in [at + 1, i64::MAX] {
            assert_eq!(
                allocated(2, parts, d("1")),
                Err(Some(RuntimeTrip::OutputCeiling { kernel }))
            );
        }
    }

    #[test]
    fn allocate_of_an_unholdable_share_trips() {
        let refused = Err(Some(RuntimeTrip::DecimalDomain {
            op: DecimalOp::Allocate,
        }));
        // The minor-unit total of the largest value at 18 places passes 128 bits.
        assert_eq!(allocated(18, 1, Decimal(RD::MAX)), refused);
        assert_eq!(allocated(29, 2, d("1")), refused);
        assert_eq!(allocated(-1, 2, d("1")), refused);
    }

    #[test]
    fn allocate_keeps_sub_minor_digits_and_the_exact_sum() {
        let shares = money_allocate(2, 3, d("100.005"));
        assert_eq!(shares, vec![d("33.345"), d("33.33"), d("33.33")]);
        let negative = money_allocate(2, 2, d("-0.015"));
        assert_eq!(negative, vec![d("-0.015"), d("0")]);
        let widest = money_allocate(2, 1, Decimal(RD::MAX));
        assert_eq!(widest, vec![Decimal(RD::MAX)]);
    }

    // `ETH` has 18 minor units, so a large amount passes `rust_decimal`'s 32-byte
    // formatting buffer, which panics rather than truncating.
    #[test]
    fn a_wide_amount_formats_at_the_currency_precision() {
        let amount = d("12345678901234567890");
        let zeros = "0".repeat(18);
        assert_eq!(
            money_format_with_code("ETH".to_string(), amount),
            format!("12345678901234567890.{zeros} ETH")
        );
        assert!(
            money_format("ETH".to_string(), amount)
                .ends_with(&format!("12345678901234567890.{zeros}"))
        );
    }

    #[test]
    fn a_rate_task_touches_the_registry_only_when_run() {
        let _guard = rate_test_lock();
        clear_rates();
        let code = |c: &str| c.to_string();
        let set: IpeTask<crate::error::IpeError, ()> =
            money_set_rate(code("QQC"), code("QQD"), d("2"));
        let has: IpeTask<crate::error::IpeError, bool> = money_has_rate(code("QQC"), code("QQD"));
        assert!(
            !has_rate("QQC", "QQD"),
            "building the task registered a rate"
        );
        assert!(crate::task::block_on(set).is_ok());
        assert!(matches!(crate::task::block_on(has), IpeResult::Ok(true)));
        let clear: IpeTask<crate::error::IpeError, ()> = money_clear_rates(());
        assert!(
            has_rate("QQC", "QQD"),
            "building the task cleared the registry"
        );
        assert!(crate::task::block_on(clear).is_ok());
        assert!(!has_rate("QQC", "QQD"));
    }

    #[test]
    fn each_rate_refusal_carries_its_kind() {
        use crate::error::IpeErrorKind;
        fn kind_of<T>(result: IpeResult<IpeError, T>) -> Option<IpeErrorKind> {
            match result {
                IpeResult::Err(IpeError::Error(kind, _)) => Some(kind),
                IpeResult::Ok(_) => None,
            }
        }
        let _guard = rate_test_lock();
        clear_rates();
        assert_eq!(
            kind_of(set_rate("USD", "EUR", d("0"))),
            Some(IpeErrorKind::InvalidInput)
        );
        assert_eq!(
            kind_of(set_rate(&"X".repeat(17), "EUR", d("1"))),
            Some(IpeErrorKind::InvalidInput)
        );
        assert_eq!(
            kind_of(get_rate("USD", "XYZ")),
            Some(IpeErrorKind::NotFound)
        );
        // 2048 distinct pairs, each with its inverse, fill the registry.
        for n in 0..2048_u32 {
            let filled: IpeResult<IpeError, ()> = set_rate(&format!("A{n}"), "B", d("2"));
            assert!(matches!(filled, IpeResult::Ok(())));
        }
        assert_eq!(
            kind_of(set_rate("OVER", "B", d("2"))),
            Some(IpeErrorKind::LimitExceeded)
        );
        clear_rates();
    }

    #[test]
    fn a_zero_rounding_inverse_is_never_registered() {
        let _guard = rate_test_lock();
        let set = |rate: &str| -> bool {
            let r: IpeResult<String, ()> = set_rate("QQA", "QQB", d(rate));
            matches!(r, IpeResult::Ok(()))
        };
        assert!(set("2"));
        assert!(has_rate("QQB", "QQA"));
        assert!(set("100000000000000000000"));
        assert!(has_rate("QQA", "QQB"));
        assert!(!has_rate("QQB", "QQA"));
    }
}
