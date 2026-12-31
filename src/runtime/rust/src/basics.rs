//! Ipe.Basics kernels: modBy, compare, the numerics (`negate`, `abs`,
//! `toFloat`) and errorToString.
//!
//! The one `i64 -> f64` cast is `int_to_float`; any other precision-losing
//! cast in this module is a clippy error.
#![deny(clippy::cast_precision_loss)]

use crate::core::{IntOp, RuntimeTrip, trip};

/// The bound of a generic form handler's payload: a submitted form decodes into
/// it. Without a web build no form is ever submitted, so every type meets it.
#[cfg(feature = "web-core")]
pub trait FormTarget: serde::de::DeserializeOwned {}
#[cfg(feature = "web-core")]
impl<T: serde::de::DeserializeOwned> FormTarget for T {}

/// The bound of a generic form handler's payload: a submitted form decodes into
/// it. Without a web build no form is ever submitted, so every type meets it.
#[cfg(not(feature = "web-core"))]
pub trait FormTarget {}
#[cfg(not(feature = "web-core"))]
impl<T> FormTarget for T {}

/// Ipê `modBy : Int -> Int -> Int` — floored modulo, result takes the divisor's sign.
///
/// Divisor-first (Elm/pipeline order). `divisor == 0` yields `0`. Otherwise the
/// result lies in `[0, divisor)` for a positive divisor and `(divisor, 0]` for a
/// negative one. `i64::MIN % -1` overflows in Rust; `checked_rem` maps it to the
/// mathematical remainder `0`. When the truncated remainder and the divisor have
/// opposite signs, `|r + divisor| < |divisor|`, so the adjusting add is exact.
#[must_use]
pub fn basics_mod_by(divisor: i64, n: i64) -> i64 {
    if divisor == 0 {
        return 0;
    }
    let r = n.checked_rem(divisor).unwrap_or(0);
    if r != 0 && (r < 0) != (divisor < 0) {
        // Opposite signs: the sum lies strictly between `divisor` and `0`.
        r + divisor
    } else {
        r
    }
}

/// The result of Ipê's `Basics.compare` — a typed three-way comparison.
///
/// Returns a typed enum so pattern-match on `LT / EQ / GT` is sound and
/// exhaustive without a range-check. Sanctioned divergence §B-compare.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u8)]
pub enum IpeOrder {
    LT = 0,
    EQ = 1,
    GT = 2,
}

crate::stringify::show_row!("Order", Value, [] IpeOrder, |o| match o {
    IpeOrder::LT => "LT".to_owned(),
    IpeOrder::EQ => "EQ".to_owned(),
    IpeOrder::GT => "GT".to_owned(),
});

/// Ipê `compare : comparable -> comparable -> Order`.
///
/// `LT` when `a < b`, `GT` when `a > b`, `EQ` otherwise. The `PartialOrd`
/// bound covers Ipê's `comparable` types: `Int`, `Float`, `String`, `Char`,
/// `Bool`. NaN-producing `Float` operations follow Rust's `PartialOrd`
/// (NaN is unordered); Ipê exposes no `Float` NaN literal so this is sound.
pub fn basics_compare<T: PartialOrd>(a: T, b: T) -> IpeOrder {
    if a < b {
        IpeOrder::LT
    } else if a > b {
        IpeOrder::GT
    } else {
        IpeOrder::EQ
    }
}

/// Ipê `fst : (a, b) -> a` / `snd : (a, b) -> b`. Pure in stdlib, but the
/// Prelude re-export lowers as a `VarKernel "Basics" "fst"`, so the Rust
/// backend routes it to a runtime kernel. Tuples lower to Rust tuples.
pub fn basics_fst<A, B>(t: (A, B)) -> A {
    t.0
}
pub fn basics_snd<A, B>(t: (A, B)) -> B {
    t.1
}

/// Ipê `identity : a -> a` and `always : a -> b -> a`. Pure in the stdlib
/// (`identity x = x`, `always x _ = x`) but the Prelude re-export lowers each as
/// a `VarKernel "Basics" …`, so the Rust backend routes them to runtime kernels
/// (same convention as `fst`/`snd`). `always` is the tupled 2-arg form the
/// codegen emits; partial application (`always 0`) is wrapped into a closure by
/// the codegen, so the plain `(A, B) -> A` shape here is correct.
pub fn basics_identity<A>(x: A) -> A {
    x
}
pub fn basics_always<A, B>(x: A, _y: B) -> A {
    x
}

/// Ipê `not : Bool -> Bool` — boolean negation.
#[must_use]
pub fn basics_not(b: bool) -> bool {
    !b
}

/// Ipê `clamp : comparable -> comparable -> comparable -> comparable`
/// (`clamp lo hi x`). Polymorphic over any `PartialOrd` type — mirrors
/// `math_min` / `math_max`, so the type-checker's `Comparable a` obligation
/// (an `Ord` super-var, see `constrain_var_kernel`) rejects a function / record
/// argument before this monomorphises. Total: returns `lo` below the range,
/// `hi` above it, `x` within — no panic path. When `lo > hi` the lower bound
/// wins (matches Elm's `if x < lo then lo else if x > hi then hi else x`).
pub fn basics_clamp<T: PartialOrd>(lo: T, hi: T, x: T) -> T {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

// ── Basics numerics ──────────────────────────────────────────────────

/// Ipê `negate : number -> number`, unary negation on Int or Float.
///
/// The runtime target of the parser's `-x` desugar too. `negate i64::MIN`,
/// whose exact result `2^63` is outside the `Int` range, trips `IntOverflow`.
/// `f64` negation is total and byte-identical to the plain `-x` form.
pub fn basics_negate<T: IpeNegate>(x: T) -> T {
    x.ipe_checked_neg()
        .unwrap_or_else(|| trip(RuntimeTrip::IntOverflow { op: IntOp::Negate }))
}

/// Exact negation for Ipê numeric types, the one definition `negate` and
/// `abs` share.
///
/// `i64` answers `None` for `i64::MIN`, whose negation has no `Int` value;
/// `f64` negation is total in IEEE 754.
pub trait IpeNegate: Sized {
    /// The exact negation, or `None` when it leaves the type's range.
    #[must_use]
    fn ipe_checked_neg(self) -> Option<Self>;
}
impl IpeNegate for i64 {
    fn ipe_checked_neg(self) -> Option<Self> {
        self.checked_neg()
    }
}
impl IpeNegate for f64 {
    fn ipe_checked_neg(self) -> Option<Self> {
        Some(-self)
    }
}

/// Addition for polymorphic `Number a` functions.
///
/// The emitted name of generic `+`. `i64` delegates to `math::ipe_int_add`, the
/// one `Int` `+` definition, so a sum outside the `Int` range trips
/// `IntOverflow`; `f64` uses plain IEEE 754 addition (total — overflow yields
/// ±∞). The generic body is the same under any `overflow-checks` setting.
pub trait IpeWrappingAdd<Rhs = Self>: Sized {
    type Output;
    /// The additive identity — the seed an additive fold starts from, so an
    /// empty fold yields `0` / `0.0`.
    const IPE_ADD_IDENTITY: Self;
    #[must_use]
    fn ipe_wrapping_add(self, rhs: Rhs) -> Self::Output;
    /// The exact sum, or `None` when it leaves the type's range.
    #[must_use]
    fn ipe_exact_add(self, rhs: Rhs) -> Option<Self::Output>;
}
impl IpeWrappingAdd for i64 {
    type Output = i64;
    const IPE_ADD_IDENTITY: i64 = 0;
    fn ipe_wrapping_add(self, rhs: i64) -> i64 {
        crate::math::ipe_int_add(self, rhs)
    }
    fn ipe_exact_add(self, rhs: i64) -> Option<i64> {
        crate::math::ipe_int_exact_add(self, rhs)
    }
}
impl IpeWrappingAdd for f64 {
    type Output = f64;
    const IPE_ADD_IDENTITY: f64 = 0.0;
    fn ipe_wrapping_add(self, rhs: f64) -> f64 {
        self + rhs
    }
    fn ipe_exact_add(self, rhs: f64) -> Option<f64> {
        Some(self + rhs)
    }
}

/// Subtraction for polymorphic `Number a` functions.
///
/// `i64` delegates to `math::ipe_int_sub` (out of range trips `IntOverflow`);
/// `f64` is total.
pub trait IpeWrappingSub<Rhs = Self>: Sized {
    type Output;
    #[must_use]
    fn ipe_wrapping_sub(self, rhs: Rhs) -> Self::Output;
}
impl IpeWrappingSub for i64 {
    type Output = i64;
    fn ipe_wrapping_sub(self, rhs: i64) -> i64 {
        crate::math::ipe_int_sub(self, rhs)
    }
}
impl IpeWrappingSub for f64 {
    type Output = f64;
    fn ipe_wrapping_sub(self, rhs: f64) -> f64 {
        self - rhs
    }
}

/// Multiplication for polymorphic `Number a` functions.
///
/// `i64` delegates to `math::ipe_int_mul` (out of range trips `IntOverflow`);
/// `f64` is total.
pub trait IpeWrappingMul<Rhs = Self>: Sized {
    type Output;
    /// The multiplicative identity — the seed a multiplicative fold starts
    /// from, so an empty fold yields `1` / `1.0`.
    const IPE_MUL_IDENTITY: Self;
    #[must_use]
    fn ipe_wrapping_mul(self, rhs: Rhs) -> Self::Output;
    /// The exact product, or `None` when it leaves the type's range.
    #[must_use]
    fn ipe_exact_mul(self, rhs: Rhs) -> Option<Self::Output>;
}
impl IpeWrappingMul for i64 {
    type Output = i64;
    const IPE_MUL_IDENTITY: i64 = 1;
    fn ipe_wrapping_mul(self, rhs: i64) -> i64 {
        crate::math::ipe_int_mul(self, rhs)
    }
    fn ipe_exact_mul(self, rhs: i64) -> Option<i64> {
        crate::math::ipe_int_exact_mul(self, rhs)
    }
}
impl IpeWrappingMul for f64 {
    type Output = f64;
    const IPE_MUL_IDENTITY: f64 = 1.0;
    fn ipe_wrapping_mul(self, rhs: f64) -> f64 {
        self * rhs
    }
    fn ipe_exact_mul(self, rhs: f64) -> Option<f64> {
        Some(self * rhs)
    }
}

/// Ipê `abs : number -> number` — absolute value on Int or Float.
///
/// Uses `T::default()` as the zero sentinel (`0_i64` / `0.0_f64`). The `Copy`
/// bound allows reusing `x` after the comparison without a clone. `abs
/// i64::MIN`, whose exact result `2^63` is outside the `Int` range, trips
/// `IntOverflow`, so `abs x >= 0` holds for every `Int` it returns.
pub fn basics_abs<T: PartialOrd + IpeNegate + Copy + Default>(x: T) -> T {
    let zero = T::default();
    if x < zero {
        x.ipe_checked_neg()
            .unwrap_or_else(|| trip(RuntimeTrip::IntOverflow { op: IntOp::Abs }))
    } else {
        x
    }
}

/// Ipê `toFloat : Int -> Float` — the nearest `Float` to `n`.
///
/// Exact whenever `|n| <= 2^53`. Past that, ties round to even. Total: never
/// NaN, never infinite, never a panic.
#[must_use]
pub fn int_to_float(n: i64) -> f64 {
    crate::narrow::int_to_f64(n)
}

// ── end Basics numerics ──────────────────────────────────────────────

/// Ipê `errorToString : a -> String` — universal Ipê stringifier.
/// Used by `Ipe.Test.debugShow` and friends to render any Ipê value into a
/// diagnostic string. Backed by the total `IpeStringify` trait: a `String`
/// renders UNQUOTED (`hi`, not `"hi"`), scalars render as their display form,
/// and slices/tuples/maps use space-separated layout. Every codegen-emitted
/// record/ADT gets an `IpeStringify` impl, so the bound is always satisfiable.
pub fn basics_error_to_string<T: crate::stringify::IpeStringify>(v: T) -> String {
    v.ipe_show()
}

// Ipe.Error's runtime kernels live in `error.rs` — `Error` is the real
// `ipe_runtime::error::IpeError` ADT, not a bare `String`. `Error.toString`
// reuses `basics_error_to_string` above.

/// The `{{expr}}` string-interpolation renderer (internal kernel `Interpolate`).
///
/// Bounded by the sealed `IpeInterpolate`, implemented for exactly `String` /
/// `Int` / `Float` / `Bool` / `Char`: a `String` interpolates as itself and each
/// other scalar as its `String.from*` conversion. Any other type is refused at
/// type-check, and has no impl here to fall back on.
pub fn interpolate_to_string<T: crate::stringify::IpeInterpolate>(v: T) -> String {
    v.ipe_interpolate()
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;
    use crate::core::runtime_trip;

    /// The value `f` returns, or the `RuntimeTrip` it unwinds with.
    fn outcome<T>(
        f: impl FnOnce() -> T + std::panic::UnwindSafe,
    ) -> Result<T, Option<RuntimeTrip>> {
        std::panic::catch_unwind(f).map_err(|payload| runtime_trip(payload.as_ref()))
    }

    /// The `IntOverflow` trip of `op`, as [`outcome`] reports it.
    const fn overflow<T>(op: IntOp) -> Result<T, Option<RuntimeTrip>> {
        Err(Some(RuntimeTrip::IntOverflow { op }))
    }

    #[test]
    fn error_to_string_renders_kind_and_message() {
        // `Error.toString` reuses `basics_error_to_string`, dispatching through
        // `IpeStringify` to `IpeError::to_ipe_string`'s `"<Kind>: <message>"`.
        assert_eq!(
            basics_error_to_string(crate::error::IpeError::io("boom".to_owned())),
            "Io: boom"
        );
    }

    #[test]
    fn test_mod_by_positive_divisor() {
        assert_eq!(basics_mod_by(3, 10), 1);
    }
    #[test]
    fn test_mod_by_zero_divisor() {
        assert_eq!(basics_mod_by(0, 5), 0);
    }
    #[test]
    fn test_mod_by_negative_dividend_positive_divisor() {
        // -1 % 3 = -1 in Rust; Ipê/Elm wants 2 (same sign as divisor)
        assert_eq!(basics_mod_by(3, -1), 2);
        assert_eq!(basics_mod_by(3, -4), 2);
    }
    #[test]
    fn test_mod_by_exact() {
        assert_eq!(basics_mod_by(5, 10), 0);
    }

    // adjust fires only when r < 0.
    // positive divisor, positive dividend — no adjust needed.
    #[test]
    fn test_mod_by_pos_div_pos_n() {
        assert_eq!(basics_mod_by(3, 7), 1);
    }
    // Floored modulo: every nonzero result carries the divisor's sign.
    #[test]
    fn mod_by_floors_to_divisor_sign() {
        let table: [(i64, i64, i64); 10] = [
            (-3, -1, -1),
            (-3, 10, -2),
            (3, -10, 2),
            (-3, -3, 0),
            (-1, i64::MIN, 0),
            (i64::MIN, -1, -1),
            (i64::MIN, 1, i64::MIN + 1),
            (-3, 7, -2),
            (-3, -7, -1),
            (0, 42, 0),
        ];
        for (divisor, n, expected) in table {
            assert_eq!(basics_mod_by(divisor, n), expected, "modBy {divisor} {n}");
        }
    }
    // Overflow guard: i64::MIN % -1 must not panic, result = 0.
    #[test]
    fn test_mod_by_min_i64_neg1() {
        assert_eq!(basics_mod_by(-1, i64::MIN), 0);
    }

    #[test]
    fn test_error_to_string_i64() {
        assert_eq!(basics_error_to_string(42i64), "42");
    }
    // String renders UNQUOTED.
    #[test]
    fn test_error_to_string_string() {
        assert_eq!(basics_error_to_string("hi".to_string()), "hi");
    }
    // Vec renders space-separated (`[1 2 3]`, NOT `[1, 2, 3]`).
    #[test]
    fn test_error_to_string_vec() {
        assert_eq!(basics_error_to_string(vec![1i64, 2, 3]), "[ 1, 2, 3 ]");
    }

    // ── negate (IpeNegate) ─────────────────────────────────────────────
    // negate(i64::MIN) has no Int value: it trips `IntOverflow`, never wraps
    // to i64::MIN and never panics with a foreign payload.
    #[test]
    fn negate_trips_at_min_i64() {
        assert_eq!(outcome(|| basics_negate(i64::MIN)), overflow(IntOp::Negate));
        assert_eq!(basics_negate(i64::MIN + 1), i64::MAX);
    }
    // abs(i64::MIN) trips `IntOverflow`, never saturates to i64::MAX.
    #[test]
    fn abs_trips_at_min_i64() {
        assert_eq!(outcome(|| basics_abs(i64::MIN)), overflow(IntOp::Abs));
        assert_eq!(basics_abs(i64::MIN + 1), i64::MAX);
        assert_eq!(basics_abs(-7_i64), 7);
    }
    #[test]
    fn negate_negates_positive_i64() {
        assert_eq!(basics_negate(42i64), -42i64);
    }
    #[test]
    fn negate_negates_negative_i64() {
        assert_eq!(basics_negate(-1i64), 1i64);
    }
    #[test]
    #[allow(clippy::float_cmp)]
    fn negate_f64_is_plain_neg() {
        assert_eq!(basics_negate(1.5f64), -1.5f64);
        assert_eq!(basics_negate(-0.0f64), 0.0f64);
    }

    // ── IpeWrappingAdd ─────────────────────────────────────────────────
    #[test]
    fn ipe_wrapping_add_i64_max_plus_one_trips() {
        assert_eq!(
            outcome(|| i64::MAX.ipe_wrapping_add(1)),
            overflow(IntOp::Add)
        );
        assert_eq!(i64::MAX.ipe_exact_add(1), None);
    }
    #[test]
    fn ipe_wrapping_add_i64_min_plus_neg_one_trips() {
        assert_eq!(
            outcome(|| i64::MIN.ipe_wrapping_add(-1)),
            overflow(IntOp::Add)
        );
        assert_eq!(i64::MIN.ipe_exact_add(1), Some(i64::MIN + 1));
    }
    #[test]
    #[allow(clippy::float_cmp)]
    fn ipe_wrapping_add_f64_matches_plain() {
        assert_eq!(1.0f64.ipe_wrapping_add(2.0), 1.0 + 2.0);
    }

    // ── IpeWrappingSub ─────────────────────────────────────────────────
    #[test]
    fn ipe_wrapping_sub_i64_min_minus_one_trips() {
        assert_eq!(
            outcome(|| i64::MIN.ipe_wrapping_sub(1)),
            overflow(IntOp::Sub)
        );
    }
    #[test]
    fn ipe_wrapping_sub_i64_max_minus_neg_one_trips() {
        assert_eq!(
            outcome(|| i64::MAX.ipe_wrapping_sub(-1)),
            overflow(IntOp::Sub)
        );
    }
    #[test]
    #[allow(clippy::float_cmp)]
    fn ipe_wrapping_sub_f64_matches_plain() {
        assert_eq!(3.0f64.ipe_wrapping_sub(1.5), 1.5);
    }

    // ── IpeWrappingMul ─────────────────────────────────────────────────
    #[test]
    fn ipe_wrapping_mul_i64_max_times_two_trips() {
        assert_eq!(
            outcome(|| i64::MAX.ipe_wrapping_mul(2)),
            overflow(IntOp::Mul)
        );
        assert_eq!(i64::MAX.ipe_exact_mul(2), None);
    }
    #[test]
    fn ipe_wrapping_mul_i64_min_times_neg_one_trips() {
        assert_eq!(
            outcome(|| i64::MIN.ipe_wrapping_mul(-1)),
            overflow(IntOp::Mul)
        );
        assert_eq!(i64::MIN.ipe_exact_mul(1), Some(i64::MIN));
    }
    #[test]
    #[allow(clippy::float_cmp)]
    fn ipe_wrapping_mul_f64_matches_plain() {
        assert_eq!(2.0f64.ipe_wrapping_mul(3.0), 6.0);
    }

    // Regression: identity/always were missing from the runtime (emitted as
    // `basics_identity`/`basics_always` calls but undefined → E0425).
    #[test]
    fn test_identity() {
        assert_eq!(basics_identity(7i64), 7);
    }
    #[test]
    fn test_always_returns_first() {
        assert_eq!(basics_always(7i64, "discarded"), 7);
    }

    // Interpolation renderer: unquoted strings, clean scalars.
    #[test]
    fn test_interpolate_int() {
        assert_eq!(interpolate_to_string(42i64), "42");
    }
    #[test]
    fn test_interpolate_bool() {
        assert_eq!(interpolate_to_string(true), "true");
    }
    #[test]
    fn test_interpolate_string_unquoted() {
        assert_eq!(interpolate_to_string("hi".to_string()), "hi");
    }
    #[test]
    fn test_interpolate_float() {
        assert_eq!(interpolate_to_string(42.5f64), "42.5");
    }
    #[test]
    fn test_interpolate_char() {
        assert_eq!(interpolate_to_string('x'), "x");
    }
}
