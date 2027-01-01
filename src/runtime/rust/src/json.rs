#![allow(clippy::type_complexity)]
// JSON encode/decode, pipeline, and currying helpers.
// Generic over E for error type.
use super::*;

pub use crate::json_val::{JsonMap, JsonVal};

// Compact JSON text; a `JsonVal`'s `Display` is infallible at any depth.
crate::stringify::show_row!("Json", Value, [] JsonVal, |j| j.to_string());

impl crate::retained::RetainedBytes for JsonVal {
    // Walked with an explicit worklist, so a deeply nested document is measured
    // without recursion. Each node counts its inline size once; an array adds
    // its spare slots, a string its capacity, an object its entry and index
    // tables (`json_object_tables`) and each entry its key.
    fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
        use crate::retained::Bytes;
        let node = Bytes::inline::<Self>()?;
        let mut total = Bytes::ZERO;
        let mut pending: Vec<&Self> = vec![self];
        while let Some(value) = pending.pop() {
            total = total.checked_add(node)?;
            match value {
                Self::Null | Self::Bool(_) | Self::Number(_) => {}
                Self::String(s) => total = total.plus_count(s.capacity())?,
                Self::Array(items) => {
                    let spare = items.capacity().checked_sub(items.len())?;
                    total = total.checked_add(Bytes::slots::<Self>(spare)?)?;
                    pending.extend(items);
                }
                Self::Object(entries) => {
                    total = total.checked_add(json_object_tables(entries.len())?)?;
                    for (key, item) in entries {
                        total = total.plus(key)?;
                        pending.push(item);
                    }
                }
            }
        }
        Some(total)
    }
}

/// An upper bound on the tables an insertion-order JSON object of `len` entries allocates.
///
/// The object keeps a vector of `(hash, key, value)` entries and a hash table
/// of entry indices; neither capacity is observable. A table grown one insert
/// at a time, or built at its exact length, reports at most `2 * len + 3`
/// slots, so both tables count at that capacity.
fn json_object_tables(len: usize) -> Option<crate::retained::Bytes> {
    use crate::retained::{Bytes, hash_table};
    if len == 0 {
        return Some(Bytes::ZERO);
    }
    let capacity = len.checked_mul(2)?.checked_add(3)?;
    Bytes::slots::<(usize, String, JsonVal)>(capacity)?.checked_add(hash_table::<usize>(capacity)?)
}

/// `Decoder<E, T>` — the unified decoder type shared by JsonDec, DbDec, and Config.
///
/// Changed from a bare `Box<dyn Fn>` type alias to a struct carrying:
///   - `run`: the decoding function (called against a `&JsonVal`).
///   - `fields`: the object fields this decoder reads from the input JsonVal::Object.
///     ∅ for leaf / combinator decoders (succeed, fail, string, int, …).
///     Named fields for `decode_field` and the `db_decode_*` primitives.
///     Union of inner fields for combinators (map2..5, and_map).
///     Used by `db_decode_nullable`
///     to determine whether ALL the fields the inner decoder reads are NULL/absent
///     before delegating to the inner run.
///
/// The carrier is `Arc`, not `Box`, so a `Decoder` is `Clone` (a refcount bump):
/// a decoder stored in a value (a `Codec a`'s `dec` field) can be read back out
/// and reused, which the `Box` carrier — non-`Clone`, non-`Copy` — could not
/// support without a move-out-of-`Fn` (E0507). `run` is `Send + Sync` so the
/// `Arc` is `Send + Sync`, keeping every `T: Send` kernel bound and the
/// cross-thread decoder usage sound.
pub struct Decoder<E, T> {
    pub run: std::sync::Arc<dyn Fn(&JsonVal) -> IpeResult<E, T> + Send + Sync>,
    pub fields: Vec<String>,
}

crate::stringify::show_row!("Decoder", Internals, [E, T] Decoder<E, T>, |_| "<Ipe.Json.Decoder>".to_owned());

// Manual `Clone` (not derived): the carrier `Arc` and `Vec<String>` are always
// `Clone` regardless of `E`/`T`, so a `Decoder` clones without bounding them —
// a derived `impl` would spuriously require `E: Clone, T: Clone`.
impl<E, T> Clone for Decoder<E, T> {
    fn clone(&self) -> Self {
        Decoder {
            run: std::sync::Arc::clone(&self.run),
            fields: self.fields.clone(),
        }
    }
}

impl<E, T> Decoder<E, T> {
    pub fn new(
        run: Box<dyn Fn(&JsonVal) -> IpeResult<E, T> + Send + Sync>,
        fields: Vec<String>,
    ) -> Self {
        Decoder {
            run: std::sync::Arc::from(run),
            fields,
        }
    }
}

/// Append every field from `extra` into `base` that isn't already present.
/// The shared field-union used by every multi-decoder combinator (map2..5,
/// and_map, the pipeline helpers) so the open-coded O(n²) merge lives in one
/// place instead of ~10 copies.
fn union_fields(base: &mut Vec<String>, extra: &[String]) {
    for fld in extra {
        if !base.contains(fld) {
            base.push(fld.clone());
        }
    }
}

pub fn decode_ok<E, T>(t: T) -> IpeResult<E, T> {
    IpeResult::Ok(t)
}
pub fn decode_err_str<E: crate::DecodeErrorSink, T>(s: String) -> IpeResult<E, T> {
    IpeResult::Err(E::from_decode_failure(s))
}

/// Where a `serde_json::Error` was raised, which decides whether its position
/// names anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JsonSource {
    /// Parsed from text (`from_str`, `from_slice`): the line and column point
    /// into that text.
    Text,
    /// Converted from an in-memory value (`from_value`): there is no text, so
    /// there is no position.
    Value,
}

/// The single renderer of a `serde_json::Error` as text: a fixed phrase per
/// category, plus a position for a text parse, never the input.
///
/// `Category::Syntax` and `Category::Eof` carry no input bytes in their
/// `Display` — a fixed grammar phrase plus a line and column — so a text parse
/// keeps it verbatim. `Category::Data`'s `Display` quotes the offending value
/// (a type mismatch names the mistyped field's value, an unknown variant names
/// the tag), so only the position survives, and a value conversion keeps not
/// even that. `Category::Io` names no input and gets a fixed phrase.
pub(crate) fn json_failure_text(error: &serde_json::Error, source: JsonSource) -> String {
    use serde_json::error::Category;
    match (error.classify(), source) {
        (Category::Syntax | Category::Eof, JsonSource::Text) => format!("json parse: {error}"),
        (Category::Data, JsonSource::Text) => format!(
            "json parse: invalid value at line {} column {}",
            error.line(),
            error.column()
        ),
        (Category::Syntax | Category::Eof | Category::Data, JsonSource::Value) => {
            "json decode: invalid value".to_owned()
        }
        (Category::Io, _) => "json read: io failure".to_owned(),
    }
}

// --- Encode ---
/// `Json.Encode.encode`: `indent` 0 (or below) is compact JSON, `N` is
/// `N`-space pretty JSON with the width saturating at
/// [`crate::json_val::MAX_JSON_INDENT`] (an input-chosen width must not size
/// the output per line). Strings are HTML-escaped and floats take the
/// [`crate::json_val::go_format_f64`] form. Infallible at any depth.
pub fn json_enc_encode(indent: i64, val: JsonVal) -> String {
    use crate::json_val::{Layout, MAX_JSON_INDENT, Policy, write_json};
    let layout = if indent > 0 {
        Layout::Pretty(usize::try_from(indent).map_or(MAX_JSON_INDENT, |w| w.min(MAX_JSON_INDENT)))
    } else {
        Layout::Compact
    };
    let mut out = String::new();
    write_json(&mut out, &val, layout, Policy::Encode);
    out
}

pub fn json_enc_string(s: String) -> JsonVal {
    JsonVal::String(s)
}
pub fn json_enc_int(i: i64) -> JsonVal {
    JsonVal::Number(i.into())
}
pub fn json_enc_float(f: f64) -> JsonVal {
    JsonVal::from(f)
}
pub fn json_enc_bool(b: bool) -> JsonVal {
    JsonVal::Bool(b)
}
pub fn json_enc_null() -> JsonVal {
    JsonVal::Null
}
pub fn json_enc_list<A>(f: impl Fn(A) -> JsonVal, items: Vec<A>) -> JsonVal {
    JsonVal::Array(items.into_iter().map(f).collect())
}
pub fn json_enc_object(pairs: Vec<(String, JsonVal)>) -> JsonVal {
    JsonVal::Object(pairs.into_iter().collect())
}

/// Internal deterministic form for the JWT/seal wire — NOT RFC 8785 (JCS).
///
/// Object keys are sorted ascending by Rust code-point order (`str::cmp`) at
/// every nesting depth, then written with [`json_enc_encode`]'s compact
/// (`indent = 0`) rule — the same five script-embedding escapes and the same
/// float form `Json.Encode.encode` uses. JCS instead sorts keys by UTF-16
/// code unit (differs from code-point order only above U+FFFF) and escapes
/// none of the five. Two values with the same key/value content always
/// produce identical bytes, which signed payloads (JWT, auth tokens) depend
/// on for a stable signature — a property proven here rather than inherited
/// from a global encoder-ordering setting. Internal use only — called from
/// `jwt.rs` and from `seal_codec::seal_encode` (which the browser `js_port`
/// wire calls in turn for its seal-encoded messages).
pub fn json_enc_sorted(val: &JsonVal) -> String {
    json_enc_encode(0, crate::json_val::sorted_keys(val))
}

/// `Json.Encode.canonical`: the RFC 8785 (JCS) text of `val`, or a refusal when
/// it holds an integer beyond `2^53`. The error text never carries the value.
pub fn json_enc_canonical_jcs(val: JsonVal) -> IpeResult<crate::error::IpeError, String> {
    use crate::json_val::{Jcs, JcsRefusal, write_jcs};
    match Jcs::parse(&val) {
        Ok(jcs) => IpeResult::Ok(write_jcs(&jcs)),
        Err(JcsRefusal::IntegerBeyondDouble) => {
            IpeResult::Err(crate::error::IpeError::invalid_input(
                "Json.Encode.canonical: an integer beyond 2^53 has no exact JSON number".to_owned(),
            ))
        }
    }
}

// --- Decode primitives ---
pub fn json_decode_string<E: crate::DecodeErrorSink + 'static>() -> Decoder<E, String> {
    Decoder::new(
        Box::new(|v| match v {
            JsonVal::String(s) => decode_ok(s.clone()),
            _ => decode_err_str("expected string".into()),
        }),
        vec![],
    )
}
/// The first magnitude at which an `f64` no longer names one integer: `2^53`.
const EXACT_INT_BOUND: f64 = 9_007_199_254_740_992.0;

/// The `i64` an integral float denotes, or `None` when it is fractional or its
/// magnitude is `2^53` or more.
///
/// From `2^53` on, neighbouring integers round to one float (`2^53 + 1` reads as
/// `2^53`), so such a float names no one integer and admitting it would yield a
/// silently wrong value. An integer written in digits arrives as an integer
/// through `Number::as_i64` and keeps the full `i64` range. `NaN` and the
/// infinities have a `NaN` fraction, so they are `None`. It is the one rule by
/// which a float is read as an `Int`: [`int_of`] (the JSON and Db `Int`
/// decoders) and the Db row's float-cell text share it, so a row cell reads the
/// same through every path.
pub(crate) fn integral_i64(f: f64) -> Option<i64> {
    if f.fract() != 0.0 || f.abs() >= EXACT_INT_BOUND {
        return None;
    }
    crate::narrow::f64_trunc_to_i64(f)
}

/// Why a JSON number or a decimal text reads as no `Int`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntRefusal {
    /// The number has a fraction.
    Fractional,
    /// A whole number outside the `i64` range, or a float form of magnitude
    /// `2^63` or more.
    OutOfRange,
    /// A float form of magnitude `2^53` or more, inside the `i64` range.
    Inexact,
    /// A text that is not a whole number written in digits.
    #[cfg(feature = "db")]
    NotDigits,
}

impl IntRefusal {
    /// The decode error text; it never names the input's value.
    pub(crate) const fn text(self) -> &'static str {
        match self {
            Self::Fractional => "expected int, got a non-integer number",
            Self::OutOfRange => "expected int, got an integer outside the Int range",
            Self::Inexact => "expected int, got a float-form number too large to be exact",
            #[cfg(feature = "db")]
            Self::NotDigits => "expected int, got a string that is not a whole number in digits",
        }
    }
}

/// The `Int` a JSON number denotes: an integer in the `i64` range, or a float
/// form [`integral_i64`] reads exactly (`1.0`, `1e3`).
pub(crate) fn int_of(n: &serde_json::Number) -> Result<i64, IntRefusal> {
    if let Some(i) = n.as_i64() {
        return Ok(i);
    }
    // An unsigned integer `as_i64` refused is past `i64::MAX`.
    if n.is_u64() {
        return Err(IntRefusal::OutOfRange);
    }
    // Every remaining number is held as a finite float.
    let Some(f) = n.as_f64() else {
        return Err(IntRefusal::OutOfRange);
    };
    if let Some(i) = integral_i64(f) {
        return Ok(i);
    }
    Err(if f.fract() != 0.0 {
        IntRefusal::Fractional
    } else if f.abs() >= 9_223_372_036_854_775_808.0 {
        IntRefusal::OutOfRange
    } else {
        IntRefusal::Inexact
    })
}

/// The `Int` a decimal text denotes: signed digits, optionally followed by a
/// fraction of zeros (`"3"`, `"-3.0"`), over the full `i64` range.
///
/// Read from the digits, never through a float: parsing as `f64` first rounds
/// `"4503599627370496.2"` to a whole number and would return another value.
#[cfg(feature = "db")]
pub(crate) fn int_of_text(text: &str) -> Result<i64, IntRefusal> {
    let whole = match text.split_once('.') {
        None => text,
        Some((whole, zeros)) if !zeros.is_empty() && zeros.bytes().all(|b| b == b'0') => whole,
        Some(_) => return Err(IntRefusal::NotDigits),
    };
    whole.parse::<i64>().map_err(|e| {
        use std::num::IntErrorKind::{NegOverflow, PosOverflow};
        if matches!(e.kind(), PosOverflow | NegOverflow) {
            IntRefusal::OutOfRange
        } else {
            IntRefusal::NotDigits
        }
    })
}

pub fn json_decode_int<E: crate::DecodeErrorSink + 'static>() -> Decoder<E, i64> {
    Decoder::new(
        // Parse-don't-validate: an integer decoder yields an integer or a typed
        // rejection, never a truncated or rounded value.
        Box::new(|v| match v {
            JsonVal::Number(n) => match int_of(n) {
                Ok(i) => decode_ok(i),
                Err(refused) => decode_err_str(refused.text().into()),
            },
            _ => decode_err_str("expected int".into()),
        }),
        vec![],
    )
}
pub fn json_decode_float<E: crate::DecodeErrorSink + 'static>() -> Decoder<E, f64> {
    Decoder::new(
        Box::new(|v| match v.as_f64() {
            Some(f) => decode_ok(f),
            None => decode_err_str("expected float".into()),
        }),
        vec![],
    )
}
pub fn json_decode_bool<E: crate::DecodeErrorSink + 'static>() -> Decoder<E, bool> {
    Decoder::new(
        Box::new(|v| match v.as_bool() {
            Some(b) => decode_ok(b),
            None => decode_err_str("expected bool".into()),
        }),
        vec![],
    )
}
pub fn json_decode_null<E: crate::DecodeErrorSink + 'static, A: Default + Send>() -> Decoder<E, A> {
    Decoder::new(
        Box::new(|v| match v {
            JsonVal::Null => decode_ok(A::default()),
            _ => decode_err_str("expected null".into()),
        }),
        vec![],
    )
}

// --- Decode combinators ---
pub fn decode_field<E: crate::DecodeErrorSink + 'static, T: 'static + Send>(
    name: String,
    decoder: Decoder<E, T>,
) -> Decoder<E, T> {
    let fields = vec![name.clone()];
    Decoder::new(
        Box::new(move |v| match v.get(&name) {
            Some(field) => (decoder.run)(field),
            None => decode_err_str(format!("missing field: {}", name)),
        }),
        fields,
    )
}

/// The array position an Ipê `Int` index names in an array of `len` elements.
///
/// `None` for a negative index and for one at or past `len`. The index is
/// narrowed by `usize::try_from`, so on a 32-bit target `2^32` is out of
/// range rather than wrapped to `0`.
pub(crate) fn index_of(n: i64, len: usize) -> Option<usize> {
    usize::try_from(n).ok().filter(|&idx| idx < len)
}

/// `JsonDec.index : Int -> Decoder a -> Decoder a` — decode the n-th element
/// of a JSON array. Out-of-bounds or non-array input is `Err`. The path prefix
/// `"[N]"` is inlined in the error message.
pub fn decode_index<E: crate::DecodeErrorSink + 'static, T: 'static + Send>(
    n: i64,
    decoder: Decoder<E, T>,
) -> Decoder<E, T> {
    let inner_fields = decoder.fields.clone();
    Decoder::new(
        Box::new(move |v| match v.as_array() {
            None => decode_err_str(format!("[{}]: expected array", n)),
            Some(arr) => match index_of(n, arr.len()).and_then(|idx| arr.get(idx)) {
                None => decode_err_str(format!("[{}]: index out of range (len={})", n, arr.len())),
                Some(elem) => (decoder.run)(elem),
            },
        }),
        inner_fields,
    )
}

pub fn decode_at<E: crate::DecodeErrorSink + 'static, T: 'static + Send>(
    path: Vec<String>,
    decoder: Decoder<E, T>,
) -> Decoder<E, T> {
    let inner_fields = decoder.fields.clone();
    Decoder::new(
        Box::new(move |v| {
            let mut cur = v;
            for key in &path {
                match cur.get(key) {
                    Some(n) => cur = n,
                    None => return decode_err_str(format!("missing path: {}", key)),
                }
            }
            (decoder.run)(cur)
        }),
        inner_fields,
    )
}
pub fn decode_list<E: crate::DecodeErrorSink + 'static, T: 'static + Send>(
    decoder: Decoder<E, T>,
) -> Decoder<E, Vec<T>> {
    Decoder::new(
        Box::new(move |v| match v.as_array() {
            Some(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                // `Decoder::run` is a `Fn`, so one decoder instance decodes every
                // element of every document this list-decoder runs against — the
                // captured `decoder` is borrowed, never moved or rebuilt.
                let d = &decoder;
                for item in arr {
                    match (d.run)(item) {
                        IpeResult::Ok(t) => out.push(t),
                        // Surface the REAL inner-element error rather than
                        // collapsing it to a generic "decode error" — preserves
                        // the per-element diagnostic.
                        IpeResult::Err(e) => return IpeResult::Err(e),
                    }
                }
                decode_ok(out)
            }
            None => decode_err_str("expected array".into()),
        }),
        vec![],
    )
}
pub fn decode_map<E: crate::DecodeErrorSink + 'static, A: 'static + Send, B: 'static + Send>(
    f: impl Fn(A) -> B + Send + Sync + 'static,
    decoder: Decoder<E, A>,
) -> Decoder<E, B> {
    let inner_fields = decoder.fields.clone();
    Decoder::new(
        Box::new(move |v| match (decoder.run)(v) {
            IpeResult::Ok(a) => decode_ok(f(a)),
            IpeResult::Err(e) => IpeResult::Err(e),
        }),
        inner_fields,
    )
}
// `map2`/`map3`/`map4` — combine 2/3/4 decoders over the SAME JSON value with an
// N-ary function. Each runs against `v`; the first Err short-circuits (real
// error propagated, not collapsed to a generic string). Total, no panic.
pub fn decode_map2<
    E: crate::DecodeErrorSink + 'static,
    A: 'static + Send,
    B: 'static + Send,
    C: 'static + Send,
>(
    f: impl Fn(A, B) -> C + Send + Sync + 'static,
    da: Decoder<E, A>,
    db: Decoder<E, B>,
) -> Decoder<E, C> {
    let mut fields = da.fields.clone();
    union_fields(&mut fields, &db.fields);
    Decoder::new(
        Box::new(move |v| {
            let a = match (da.run)(v) {
                IpeResult::Ok(a) => a,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let b = match (db.run)(v) {
                IpeResult::Ok(b) => b,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            decode_ok(f(a, b))
        }),
        fields,
    )
}
pub fn decode_map3<
    E: crate::DecodeErrorSink + 'static,
    A: 'static + Send,
    B: 'static + Send,
    C: 'static + Send,
    D: 'static + Send,
>(
    f: impl Fn(A, B, C) -> D + Send + Sync + 'static,
    da: Decoder<E, A>,
    db: Decoder<E, B>,
    dc: Decoder<E, C>,
) -> Decoder<E, D> {
    let mut fields = da.fields.clone();
    union_fields(&mut fields, &db.fields);
    union_fields(&mut fields, &dc.fields);
    Decoder::new(
        Box::new(move |v| {
            let a = match (da.run)(v) {
                IpeResult::Ok(a) => a,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let b = match (db.run)(v) {
                IpeResult::Ok(b) => b,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let c = match (dc.run)(v) {
                IpeResult::Ok(c) => c,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            decode_ok(f(a, b, c))
        }),
        fields,
    )
}
pub fn decode_map4<
    E: crate::DecodeErrorSink + 'static,
    A: 'static + Send,
    B: 'static + Send,
    C: 'static + Send,
    D: 'static + Send,
    G: 'static + Send,
>(
    f: impl Fn(A, B, C, D) -> G + Send + Sync + 'static,
    da: Decoder<E, A>,
    db: Decoder<E, B>,
    dc: Decoder<E, C>,
    dd: Decoder<E, D>,
) -> Decoder<E, G> {
    let mut fields = da.fields.clone();
    union_fields(&mut fields, &db.fields);
    union_fields(&mut fields, &dc.fields);
    union_fields(&mut fields, &dd.fields);
    Decoder::new(
        Box::new(move |v| {
            let a = match (da.run)(v) {
                IpeResult::Ok(a) => a,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let b = match (db.run)(v) {
                IpeResult::Ok(b) => b,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let c = match (dc.run)(v) {
                IpeResult::Ok(c) => c,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let d = match (dd.run)(v) {
                IpeResult::Ok(d) => d,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            decode_ok(f(a, b, c, d))
        }),
        fields,
    )
}
// `map5` — combine 5 decoders over the SAME value with a 5-arg function.
// Mirrors map2/map3/map4 exactly; first Err short-circuits with the real error.
pub fn decode_map5<
    E: crate::DecodeErrorSink + 'static,
    A: 'static + Send,
    B: 'static + Send,
    C: 'static + Send,
    D: 'static + Send,
    G: 'static + Send,
    H: 'static + Send,
>(
    f: impl Fn(A, B, C, D, G) -> H + Send + Sync + 'static,
    da: Decoder<E, A>,
    db: Decoder<E, B>,
    dc: Decoder<E, C>,
    dd: Decoder<E, D>,
    de: Decoder<E, G>,
) -> Decoder<E, H> {
    let mut fields = da.fields.clone();
    union_fields(&mut fields, &db.fields);
    union_fields(&mut fields, &dc.fields);
    union_fields(&mut fields, &dd.fields);
    union_fields(&mut fields, &de.fields);
    Decoder::new(
        Box::new(move |v| {
            let a = match (da.run)(v) {
                IpeResult::Ok(a) => a,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let b = match (db.run)(v) {
                IpeResult::Ok(b) => b,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let c = match (dc.run)(v) {
                IpeResult::Ok(c) => c,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let d = match (dd.run)(v) {
                IpeResult::Ok(d) => d,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let e = match (de.run)(v) {
                IpeResult::Ok(e) => e,
                IpeResult::Err(err) => return IpeResult::Err(err),
            };
            decode_ok(f(a, b, c, d, e))
        }),
        fields,
    )
}

// `map6`/`map7`/`map8` — combine 6/7/8 decoders over the SAME value with an
// N-ary function. Mirror map2..5 exactly; first Err short-circuits with the real
// error. Total, no panic.
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub fn decode_map6<
    E: crate::DecodeErrorSink + 'static,
    A: 'static + Send,
    B: 'static + Send,
    C: 'static + Send,
    D: 'static + Send,
    G: 'static + Send,
    H: 'static + Send,
    R: 'static + Send,
>(
    f: impl Fn(A, B, C, D, G, H) -> R + Send + Sync + 'static,
    da: Decoder<E, A>,
    db: Decoder<E, B>,
    dc: Decoder<E, C>,
    dd: Decoder<E, D>,
    de: Decoder<E, G>,
    df: Decoder<E, H>,
) -> Decoder<E, R> {
    let mut fields = da.fields.clone();
    union_fields(&mut fields, &db.fields);
    union_fields(&mut fields, &dc.fields);
    union_fields(&mut fields, &dd.fields);
    union_fields(&mut fields, &de.fields);
    union_fields(&mut fields, &df.fields);
    Decoder::new(
        Box::new(move |v| {
            let a = match (da.run)(v) {
                IpeResult::Ok(a) => a,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let b = match (db.run)(v) {
                IpeResult::Ok(b) => b,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let c = match (dc.run)(v) {
                IpeResult::Ok(c) => c,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let d = match (dd.run)(v) {
                IpeResult::Ok(d) => d,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let g = match (de.run)(v) {
                IpeResult::Ok(g) => g,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let h = match (df.run)(v) {
                IpeResult::Ok(h) => h,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            decode_ok(f(a, b, c, d, g, h))
        }),
        fields,
    )
}
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub fn decode_map7<
    E: crate::DecodeErrorSink + 'static,
    A: 'static + Send,
    B: 'static + Send,
    C: 'static + Send,
    D: 'static + Send,
    G: 'static + Send,
    H: 'static + Send,
    I: 'static + Send,
    R: 'static + Send,
>(
    f: impl Fn(A, B, C, D, G, H, I) -> R + Send + Sync + 'static,
    da: Decoder<E, A>,
    db: Decoder<E, B>,
    dc: Decoder<E, C>,
    dd: Decoder<E, D>,
    de: Decoder<E, G>,
    df: Decoder<E, H>,
    dg: Decoder<E, I>,
) -> Decoder<E, R> {
    let mut fields = da.fields.clone();
    union_fields(&mut fields, &db.fields);
    union_fields(&mut fields, &dc.fields);
    union_fields(&mut fields, &dd.fields);
    union_fields(&mut fields, &de.fields);
    union_fields(&mut fields, &df.fields);
    union_fields(&mut fields, &dg.fields);
    Decoder::new(
        Box::new(move |v| {
            let a = match (da.run)(v) {
                IpeResult::Ok(a) => a,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let b = match (db.run)(v) {
                IpeResult::Ok(b) => b,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let c = match (dc.run)(v) {
                IpeResult::Ok(c) => c,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let d = match (dd.run)(v) {
                IpeResult::Ok(d) => d,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let g = match (de.run)(v) {
                IpeResult::Ok(g) => g,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let h = match (df.run)(v) {
                IpeResult::Ok(h) => h,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let i = match (dg.run)(v) {
                IpeResult::Ok(i) => i,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            decode_ok(f(a, b, c, d, g, h, i))
        }),
        fields,
    )
}
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub fn decode_map8<
    E: crate::DecodeErrorSink + 'static,
    A: 'static + Send,
    B: 'static + Send,
    C: 'static + Send,
    D: 'static + Send,
    G: 'static + Send,
    H: 'static + Send,
    I: 'static + Send,
    J: 'static + Send,
    R: 'static + Send,
>(
    f: impl Fn(A, B, C, D, G, H, I, J) -> R + Send + Sync + 'static,
    da: Decoder<E, A>,
    db: Decoder<E, B>,
    dc: Decoder<E, C>,
    dd: Decoder<E, D>,
    de: Decoder<E, G>,
    df: Decoder<E, H>,
    dg: Decoder<E, I>,
    dh: Decoder<E, J>,
) -> Decoder<E, R> {
    let mut fields = da.fields.clone();
    union_fields(&mut fields, &db.fields);
    union_fields(&mut fields, &dc.fields);
    union_fields(&mut fields, &dd.fields);
    union_fields(&mut fields, &de.fields);
    union_fields(&mut fields, &df.fields);
    union_fields(&mut fields, &dg.fields);
    union_fields(&mut fields, &dh.fields);
    Decoder::new(
        Box::new(move |v| {
            let a = match (da.run)(v) {
                IpeResult::Ok(a) => a,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let b = match (db.run)(v) {
                IpeResult::Ok(b) => b,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let c = match (dc.run)(v) {
                IpeResult::Ok(c) => c,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let d = match (dd.run)(v) {
                IpeResult::Ok(d) => d,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let g = match (de.run)(v) {
                IpeResult::Ok(g) => g,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let h = match (df.run)(v) {
                IpeResult::Ok(h) => h,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let i = match (dg.run)(v) {
                IpeResult::Ok(i) => i,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let j = match (dh.run)(v) {
                IpeResult::Ok(j) => j,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            decode_ok(f(a, b, c, d, g, h, i, j))
        }),
        fields,
    )
}

/// `andMap : Decoder a -> Decoder (a -> b) -> Decoder b` — applicative apply.
/// Ipê's pipe form: `succeed Ctor |> andMap decA |> andMap decB` chains as
/// `andMap decB (andMap decA (succeed Ctor))` — the VALUE decoder is the first
/// arg, the FUNCTION decoder is the second.
/// Matches Ipê's `Ipe.Db.Decode.ipe` line: `andMap : Decoder a -> Decoder (a -> b) -> Decoder b`.
pub fn decode_and_map<E: crate::DecodeErrorSink + 'static, A: 'static + Send, B: 'static + Send>(
    dec_val: Decoder<E, A>,
    dec_fn: Decoder<E, Box<dyn FnOnce(A) -> B + Send>>,
) -> Decoder<E, B> {
    let mut fields = dec_fn.fields.clone();
    union_fields(&mut fields, &dec_val.fields);
    Decoder::new(
        Box::new(move |v| {
            // Evaluate the function decoder first (pipeline accumulator), then the value.
            let f = match (dec_fn.run)(v) {
                IpeResult::Ok(f) => f,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            let a = match (dec_val.run)(v) {
                IpeResult::Ok(a) => a,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            decode_ok(f(a))
        }),
        fields,
    )
}
pub fn decode_and_then<
    E: crate::DecodeErrorSink + 'static,
    A: 'static + Send,
    B: 'static + Send,
>(
    decoder: Decoder<E, A>,
    f: impl Fn(A) -> Decoder<E, B> + Send + Sync + 'static,
) -> Decoder<E, B> {
    let inner_fields = decoder.fields.clone();
    Decoder::new(
        Box::new(move |val| match (decoder.run)(val) {
            IpeResult::Ok(a) => (f(a).run)(val),
            IpeResult::Err(e) => IpeResult::Err(e),
        }),
        inner_fields,
    )
}

// --- Succeed / Fail / OneOf ---
/// `Decode.succeed : a -> Decoder a`
///
/// Accepts a **factory** `Box<dyn Fn() -> A + Send>` that produces a fresh `A`
/// on every call to the decoder's `run`.  This makes the decoder reusable across
/// multiple rows (`db_query_decode` calls `run` once per row).
///
/// The generated Rust code always calls this as `decode_succeed(curryN(ctor))`
/// where `curryN` now returns a factory closure that produces a fresh `FnOnce`
/// chain on each invocation.  Since `ctor` is either a `fn` pointer (Copy) or a
/// non-capturing closure (also Copy/Clone in Rust), the factory can capture it
/// by value and produce fresh chains on demand.
///
/// Multi-row correctness: each call to `succeed.run` calls `factory()` to get a
/// fresh `A`; the `FnOnce` chain is consumed exactly once per row by the
/// enclosing pipeline combinators — correct by construction.
pub fn decode_succeed<E: crate::DecodeErrorSink + 'static, A: 'static + Send>(
    factory: Box<dyn Fn() -> A + Send + Sync>,
) -> Decoder<E, A> {
    Decoder::new(Box::new(move |_| decode_ok((factory)())), vec![])
}
pub fn decode_fail<E: crate::DecodeErrorSink + 'static, A: 'static + Send>(
    msg: String,
) -> Decoder<E, A> {
    let m = msg;
    Decoder::new(Box::new(move |_| decode_err_str(m.clone())), vec![])
}
pub fn decode_one_of<E: crate::DecodeErrorSink + 'static, T: 'static + Send>(
    decoders: Vec<Decoder<E, T>>,
) -> Decoder<E, T> {
    Decoder::new(
        Box::new(move |v| {
            // Try each branch; on total failure surface the LAST branch's real
            // error rather than a generic "oneOf: no match".
            let mut last_err: Option<IpeResult<E, T>> = None;
            for d in &decoders {
                let r = (d.run)(v);
                if r.is_ok() {
                    return r;
                }
                last_err = Some(r);
            }
            last_err.unwrap_or_else(|| decode_err_str("oneOf: no match".into()))
        }),
        vec![],
    )
}
/// `nullable : Decoder a -> Decoder (Maybe a)` — a JSON `null` decodes to
/// `Nothing`; any other value decodes to `Just` of the inner decode, and an
/// inner failure on a present (non-null) value PROPAGATES (it is not swallowed).
/// Returns Ipê's `IpeMaybe` so the decoded value matches the `Maybe a` the Ipê
/// annotation lowers to. Shared by `Json.Decode`, `Config`, and `Db.Decode`
/// over the unified `Decoder` carrier.
pub fn decode_nullable<E: crate::DecodeErrorSink + 'static, T: 'static + Send>(
    decoder: Decoder<E, T>,
) -> Decoder<E, IpeMaybe<T>> {
    let inner_fields = decoder.fields.clone();
    Decoder::new(
        Box::new(move |v| match v {
            JsonVal::Null => IpeResult::Ok(IpeMaybe::Nothing),
            _ => match (decoder.run)(v) {
                IpeResult::Ok(t) => IpeResult::Ok(IpeMaybe::Just(t)),
                IpeResult::Err(e) => IpeResult::Err(e),
            },
        }),
        inner_fields,
    )
}

/// `keyValuePairs : Decoder a -> Decoder (List (String, a))` — decode every
/// entry of a JSON object, applying `decoder` to each value. Non-object input
/// is `Err`; the first entry whose value fails to decode short-circuits with
/// its real error. The one decoder instance is borrowed across entries and
/// across every document this decoder runs against (like `decode_list`).
pub fn decode_key_value_pairs<E: crate::DecodeErrorSink + 'static, T: 'static + Send>(
    decoder: Decoder<E, T>,
) -> Decoder<E, Vec<(String, T)>> {
    Decoder::new(
        Box::new(move |v| match v.as_object() {
            Some(obj) => {
                let d = &decoder;
                let mut out = Vec::with_capacity(obj.len());
                for (key, val) in obj {
                    match (d.run)(val) {
                        IpeResult::Ok(t) => out.push((key.clone(), t)),
                        IpeResult::Err(e) => return IpeResult::Err(e),
                    }
                }
                decode_ok(out)
            }
            None => decode_err_str("expected object".into()),
        }),
        vec![],
    )
}

/// `maybe : Decoder a -> Decoder (Maybe a)` — `Just` on success, `Nothing` on any decode error.
///
/// Never fails, unlike [`decode_nullable`], which turns only `null` into
/// `Nothing`.
pub fn decode_maybe<E: crate::DecodeErrorSink + 'static, T: 'static + Send>(
    decoder: Decoder<E, T>,
) -> Decoder<E, IpeMaybe<T>> {
    let inner_fields = decoder.fields.clone();
    Decoder::new(
        Box::new(move |v| match (decoder.run)(v) {
            IpeResult::Ok(t) => decode_ok(IpeMaybe::Just(t)),
            IpeResult::Err(_) => decode_ok(IpeMaybe::Nothing),
        }),
        inner_fields,
    )
}

/// `dict : Decoder a -> Decoder (Dict String a)` — decode every entry of a JSON object into a `Dict`.
///
/// Non-object input is `Err`; the first entry whose value fails to decode
/// short-circuits with its real error.
pub fn decode_dict<E: crate::DecodeErrorSink + 'static, T: 'static + Send>(
    decoder: Decoder<E, T>,
) -> Decoder<E, IpeDict<T>> {
    Decoder::new(
        Box::new(move |v| match v.as_object() {
            Some(obj) => {
                let d = &decoder;
                let mut out: IpeDict<T> = IpeDict::new();
                for (key, val) in obj {
                    match (d.run)(val) {
                        IpeResult::Ok(t) => {
                            out.insert(key.clone(), t);
                        }
                        IpeResult::Err(e) => return IpeResult::Err(e),
                    }
                }
                decode_ok(out)
            }
            None => decode_err_str("expected object".into()),
        }),
        vec![],
    )
}

pub fn decode_from_json_string<E: crate::DecodeErrorSink + 'static, T>(
    decoder: Decoder<E, T>,
    json: String,
) -> IpeResult<E, T> {
    match crate::json_text::parse_str(&json) {
        Ok(val) => (decoder.run)(&val),
        Err(e) => decode_err_str(e.render()),
    }
}

/// `Json.Decode.value : Decoder Value` — the identity decoder.
///
/// Yields the JSON node it is run against, unchanged, so a caller can
/// re-serialise it (`Json.Encode.encode`) or run a further decoder on it. This
/// is the same node the encode direction of a codec produces, so no re-parse and
/// no second decoder are involved.
pub fn decode_value_identity<E: crate::DecodeErrorSink + 'static>() -> Decoder<E, JsonVal> {
    Decoder::new(Box::new(move |v| decode_ok(v.clone())), vec![])
}

/// `Json.Decode.decodeValue : Decoder a -> Value -> Result Error a` — run a
/// decoder against an in-memory `Value`.
///
/// This is exactly the tail of `decode_from_json_string` after its parse step:
/// the SAME `(decoder.run)(&val)` decode path, given a `Value` already in memory
/// rather than a string to parse. There is no second decoder and no string
/// round-trip; a value the decoder rejects is a typed `Err`, never a panic.
pub fn decode_from_json_value<E: crate::DecodeErrorSink + 'static, T>(
    decoder: Decoder<E, T>,
    val: JsonVal,
) -> IpeResult<E, T> {
    (decoder.run)(&val)
}

// --- Currying helpers (for pipeline decoder composition) ---
//
// Each helper now returns a FACTORY: `Box<dyn Fn() -> Box<dyn FnOnce(A1) -> ...> + Send>`.
//
// This is the key change that enables multi-row decoding.  `decode_succeed`
// stores this factory and calls it once per `run` invocation (once per DB row).
// Each factory call produces a fresh `FnOnce` chain that can be threaded through
// the pipeline combinators exactly once — which is all that's needed per row.
//
// Correctness argument:
//   - The factory closure captures `f` by COPY (fn pointers and non-capturing
//     closures in Rust are `Copy`, hence `Clone`; `F: Fn + Clone` covers both).
//   - Each factory call produces a genuinely fresh `Box<dyn FnOnce>` chain —
//     no shared state, no interior mutability, fully total.
//   - `decode_pipeline_required` / `db_decode_required` etc. call `(nd.run)(v)` once
//     per row, consuming the `FnOnce` exactly once — correct.
//   - Total: no panic, no unwrap — only `IpeResult::Err` on decode failure.
//
// Bounds: `F: Fn(A1,..) -> R + Clone + Send` — fn pointers are Copy ⊆ Clone;
// non-capturing closures in Rust are Copy ⊆ Clone.
pub fn curry1<
    A: 'static + Send,
    R: 'static + Send,
    F: Fn(A) -> R + Clone + Send + Sync + 'static,
>(
    f: F,
) -> Box<dyn Fn() -> Box<dyn FnOnce(A) -> R + Send> + Send + Sync> {
    Box::new(move || {
        let f = f.clone();
        Box::new(f)
    })
}
pub fn curry2<
    A1: 'static + Send,
    A2: 'static + Send,
    R: 'static + Send,
    F: Fn(A1, A2) -> R + Clone + Send + Sync + 'static,
>(
    f: F,
) -> Box<dyn Fn() -> Box<dyn FnOnce(A1) -> Box<dyn FnOnce(A2) -> R + Send> + Send> + Send + Sync> {
    Box::new(move || {
        let f = f.clone();
        Box::new(move |a1| {
            let f = f;
            Box::new(move |a2| f(a1, a2))
        })
    })
}
pub fn curry3<
    A1: 'static + Send,
    A2: 'static + Send,
    A3: 'static + Send,
    R: 'static + Send,
    F: Fn(A1, A2, A3) -> R + Clone + Send + Sync + 'static,
>(
    f: F,
) -> Box<
    dyn Fn() -> Box<
            dyn FnOnce(A1) -> Box<dyn FnOnce(A2) -> Box<dyn FnOnce(A3) -> R + Send> + Send> + Send,
        > + Send
        + Sync,
> {
    Box::new(move || {
        let f = f.clone();
        Box::new(move |a1| {
            let f = f;
            Box::new(move |a2| {
                let f = f;
                Box::new(move |a3| f(a1, a2, a3))
            })
        })
    })
}
pub fn curry4<
    A1: 'static + Send,
    A2: 'static + Send,
    A3: 'static + Send,
    A4: 'static + Send,
    R: 'static + Send,
    F: Fn(A1, A2, A3, A4) -> R + Clone + Send + Sync + 'static,
>(
    f: F,
) -> Box<
    dyn Fn() -> Box<
            dyn FnOnce(
                    A1,
                ) -> Box<
                    dyn FnOnce(A2) -> Box<dyn FnOnce(A3) -> Box<dyn FnOnce(A4) -> R + Send> + Send>
                        + Send,
                > + Send,
        > + Send
        + Sync,
> {
    Box::new(move || {
        let f = f.clone();
        Box::new(move |a1| {
            let f = f;
            Box::new(move |a2| {
                let f = f;
                Box::new(move |a3| {
                    let f = f;
                    Box::new(move |a4| f(a1, a2, a3, a4))
                })
            })
        })
    })
}
pub fn curry5<
    A1: 'static + Send,
    A2: 'static + Send,
    A3: 'static + Send,
    A4: 'static + Send,
    A5: 'static + Send,
    R: 'static + Send,
    F: Fn(A1, A2, A3, A4, A5) -> R + Clone + Send + Sync + 'static,
>(
    f: F,
) -> Box<
    dyn Fn() -> Box<
            dyn FnOnce(
                    A1,
                ) -> Box<
                    dyn FnOnce(
                            A2,
                        ) -> Box<
                            dyn FnOnce(
                                    A3,
                                ) -> Box<
                                    dyn FnOnce(A4) -> Box<dyn FnOnce(A5) -> R + Send> + Send,
                                > + Send,
                        > + Send,
                > + Send,
        > + Send
        + Sync,
> {
    Box::new(move || {
        let f = f.clone();
        Box::new(move |a1| {
            let f = f;
            Box::new(move |a2| {
                let f = f;
                Box::new(move |a3| {
                    let f = f;
                    Box::new(move |a4| {
                        let f = f;
                        Box::new(move |a5| f(a1, a2, a3, a4, a5))
                    })
                })
            })
        })
    })
}
pub fn curry6<
    A1: 'static + Send,
    A2: 'static + Send,
    A3: 'static + Send,
    A4: 'static + Send,
    A5: 'static + Send,
    A6: 'static + Send,
    R: 'static + Send,
    F: Fn(A1, A2, A3, A4, A5, A6) -> R + Clone + Send + Sync + 'static,
>(
    f: F,
) -> Box<
    dyn Fn() -> Box<
            dyn FnOnce(
                    A1,
                ) -> Box<
                    dyn FnOnce(
                            A2,
                        ) -> Box<
                            dyn FnOnce(
                                    A3,
                                ) -> Box<
                                    dyn FnOnce(
                                            A4,
                                        ) -> Box<
                                            dyn FnOnce(A5) -> Box<dyn FnOnce(A6) -> R + Send>
                                                + Send,
                                        > + Send,
                                > + Send,
                        > + Send,
                > + Send,
        > + Send
        + Sync,
> {
    Box::new(move || {
        let f = f.clone();
        Box::new(move |a1| {
            let f = f;
            Box::new(move |a2| {
                let f = f;
                Box::new(move |a3| {
                    let f = f;
                    Box::new(move |a4| {
                        let f = f;
                        Box::new(move |a5| {
                            let f = f;
                            Box::new(move |a6| f(a1, a2, a3, a4, a5, a6))
                        })
                    })
                })
            })
        })
    })
}
pub fn curry7<
    A1: 'static + Send,
    A2: 'static + Send,
    A3: 'static + Send,
    A4: 'static + Send,
    A5: 'static + Send,
    A6: 'static + Send,
    A7: 'static + Send,
    R: 'static + Send,
    F: Fn(A1, A2, A3, A4, A5, A6, A7) -> R + Clone + Send + Sync + 'static,
>(
    f: F,
) -> Box<
    dyn Fn() -> Box<
            dyn FnOnce(
                    A1,
                ) -> Box<
                    dyn FnOnce(
                            A2,
                        ) -> Box<
                            dyn FnOnce(
                                    A3,
                                ) -> Box<
                                    dyn FnOnce(
                                            A4,
                                        ) -> Box<
                                            dyn FnOnce(
                                                    A5,
                                                )
                                                    -> Box<
                                                    dyn FnOnce(
                                                            A6,
                                                        )
                                                            -> Box<dyn FnOnce(A7) -> R + Send>
                                                        + Send,
                                                > + Send,
                                        > + Send,
                                > + Send,
                        > + Send,
                > + Send,
        > + Send
        + Sync,
> {
    Box::new(move || {
        let f = f.clone();
        Box::new(move |a1| {
            let f = f;
            Box::new(move |a2| {
                let f = f;
                Box::new(move |a3| {
                    let f = f;
                    Box::new(move |a4| {
                        let f = f;
                        Box::new(move |a5| {
                            let f = f;
                            Box::new(move |a6| {
                                let f = f;
                                Box::new(move |a7| f(a1, a2, a3, a4, a5, a6, a7))
                            })
                        })
                    })
                })
            })
        })
    })
}
pub fn curry8<
    A1: 'static + Send,
    A2: 'static + Send,
    A3: 'static + Send,
    A4: 'static + Send,
    A5: 'static + Send,
    A6: 'static + Send,
    A7: 'static + Send,
    A8: 'static + Send,
    R: 'static + Send,
    F: Fn(A1, A2, A3, A4, A5, A6, A7, A8) -> R + Clone + Send + Sync + 'static,
>(
    f: F,
) -> Box<
    dyn Fn() -> Box<
            dyn FnOnce(
                    A1,
                ) -> Box<
                    dyn FnOnce(
                            A2,
                        ) -> Box<
                            dyn FnOnce(
                                    A3,
                                ) -> Box<
                                    dyn FnOnce(
                                            A4,
                                        ) -> Box<
                                            dyn FnOnce(
                                                    A5,
                                                )
                                                    -> Box<
                                                    dyn FnOnce(
                                                            A6,
                                                        )
                                                            -> Box<
                                                            dyn FnOnce(
                                                                    A7,
                                                                )
                                                                    -> Box<
                                                                    dyn FnOnce(A8) -> R + Send,
                                                                > + Send,
                                                        > + Send,
                                                > + Send,
                                        > + Send,
                                > + Send,
                        > + Send,
                > + Send,
        > + Send
        + Sync,
> {
    Box::new(move || {
        let f = f.clone();
        Box::new(move |a1| {
            let f = f;
            Box::new(move |a2| {
                let f = f;
                Box::new(move |a3| {
                    let f = f;
                    Box::new(move |a4| {
                        let f = f;
                        Box::new(move |a5| {
                            let f = f;
                            Box::new(move |a6| {
                                let f = f;
                                Box::new(move |a7| {
                                    let f = f;
                                    Box::new(move |a8| f(a1, a2, a3, a4, a5, a6, a7, a8))
                                })
                            })
                        })
                    })
                })
            })
        })
    })
}
// type_complexity (accepted, cosmetic): the nested `Box<dyn FnOnce>` tower IS the
// 9-arity curry shape; no type alias can simplify a per-arity boxed-closure
// chain. Not a soundness concern.
#[allow(clippy::type_complexity)]
pub fn curry9<
    A1: 'static + Send,
    A2: 'static + Send,
    A3: 'static + Send,
    A4: 'static + Send,
    A5: 'static + Send,
    A6: 'static + Send,
    A7: 'static + Send,
    A8: 'static + Send,
    A9: 'static + Send,
    R: 'static + Send,
    F: Fn(A1, A2, A3, A4, A5, A6, A7, A8, A9) -> R + Clone + Send + Sync + 'static,
>(
    f: F,
) -> Box<
    dyn Fn() -> Box<
            dyn FnOnce(
                    A1,
                ) -> Box<
                    dyn FnOnce(
                            A2,
                        ) -> Box<
                            dyn FnOnce(
                                    A3,
                                ) -> Box<
                                    dyn FnOnce(
                                            A4,
                                        ) -> Box<
                                            dyn FnOnce(
                                                    A5,
                                                )
                                                    -> Box<
                                                    dyn FnOnce(
                                                            A6,
                                                        )
                                                            -> Box<
                                                            dyn FnOnce(
                                                                    A7,
                                                                )
                                                                    -> Box<
                                                                    dyn FnOnce(
                                                                            A8,
                                                                        )
                                                                            -> Box<
                                                                            dyn FnOnce(A9) -> R
                                                                                + Send,
                                                                        > + Send,
                                                                > + Send,
                                                        > + Send,
                                                > + Send,
                                        > + Send,
                                > + Send,
                        > + Send,
                > + Send,
        > + Send
        + Sync,
> {
    Box::new(move || {
        let f = f.clone();
        Box::new(move |a1| {
            let f = f;
            Box::new(move |a2| {
                let f = f;
                Box::new(move |a3| {
                    let f = f;
                    Box::new(move |a4| {
                        let f = f;
                        Box::new(move |a5| {
                            let f = f;
                            Box::new(move |a6| {
                                let f = f;
                                Box::new(move |a7| {
                                    let f = f;
                                    Box::new(move |a8| {
                                        let f = f;
                                        Box::new(move |a9| f(a1, a2, a3, a4, a5, a6, a7, a8, a9))
                                    })
                                })
                            })
                        })
                    })
                })
            })
        })
    })
}
// type_complexity (accepted, cosmetic): the nested `Box<dyn FnOnce>` tower IS the
// 10-arity curry shape; no type alias can simplify a per-arity boxed-closure
// chain. Not a soundness concern.
#[allow(clippy::type_complexity)]
pub fn curry10<
    A1: 'static + Send,
    A2: 'static + Send,
    A3: 'static + Send,
    A4: 'static + Send,
    A5: 'static + Send,
    A6: 'static + Send,
    A7: 'static + Send,
    A8: 'static + Send,
    A9: 'static + Send,
    A10: 'static + Send,
    R: 'static + Send,
    F: Fn(A1, A2, A3, A4, A5, A6, A7, A8, A9, A10) -> R + Clone + Send + Sync + 'static,
>(
    f: F,
) -> Box<
    dyn Fn() -> Box<
            dyn FnOnce(
                    A1,
                ) -> Box<
                    dyn FnOnce(
                            A2,
                        ) -> Box<
                            dyn FnOnce(
                                    A3,
                                ) -> Box<
                                    dyn FnOnce(
                                            A4,
                                        ) -> Box<
                                            dyn FnOnce(
                                                    A5,
                                                )
                                                    -> Box<
                                                    dyn FnOnce(
                                                            A6,
                                                        )
                                                            -> Box<
                                                            dyn FnOnce(
                                                                    A7,
                                                                )
                                                                    -> Box<
                                                                    dyn FnOnce(
                                                                            A8,
                                                                        )
                                                                            -> Box<
                                                                            dyn FnOnce(
                                                                                    A9,
                                                                                )
                                                                                    -> Box<
                                                                                    dyn FnOnce(
                                                                                            A10,
                                                                                        )
                                                                                            -> R
                                                                                        + Send,
                                                                                > + Send,
                                                                        > + Send,
                                                                > + Send,
                                                        > + Send,
                                                > + Send,
                                        > + Send,
                                > + Send,
                        > + Send,
                > + Send,
        > + Send
        + Sync,
> {
    Box::new(move || {
        let f = f.clone();
        Box::new(move |a1| {
            let f = f;
            Box::new(move |a2| {
                let f = f;
                Box::new(move |a3| {
                    let f = f;
                    Box::new(move |a4| {
                        let f = f;
                        Box::new(move |a5| {
                            let f = f;
                            Box::new(move |a6| {
                                let f = f;
                                Box::new(move |a7| {
                                    let f = f;
                                    Box::new(move |a8| {
                                        let f = f;
                                        Box::new(move |a9| {
                                            let f = f;
                                            Box::new(move |a10| {
                                                f(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10)
                                            })
                                        })
                                    })
                                })
                            })
                        })
                    })
                })
            })
        })
    })
}

/// The curried chain a `curryN` factory yields: `A1`, then `A2`, ..., then `R`.
macro_rules! curried_chain {
    ($r:ty; $a:ident) => { Box<dyn FnOnce($a) -> $r + Send> };
    ($r:ty; $a:ident, $($rest:ident),+) => {
        Box<dyn FnOnce($a) -> curried_chain!($r; $($rest),+) + Send>
    };
}

/// The closures of a curried chain over `f`, one per parameter, calling `f` with every parameter at the last.
macro_rules! curried_body {
    ($f:ident; ($($all:ident),+); $a:ident) => {
        Box::new(move |$a| $f($($all),+))
    };
    ($f:ident; ($($all:ident),+); $a:ident, $($rest:ident),+) => {
        Box::new(move |$a| {
            let $f = $f;
            curried_body!($f; ($($all),+); $($rest),+)
        })
    };
}

/// One `curryN` helper, the same shape as `curry1`..`curry10`, over the listed parameter types and names.
macro_rules! define_curry {
    ($name:ident; $($ty:ident $arg:ident),+) => {
        pub fn $name<
            $($ty: 'static + Send,)+
            R: 'static + Send,
            F: Fn($($ty),+) -> R + Clone + Send + Sync + 'static,
        >(
            f: F,
        ) -> Box<dyn Fn() -> curried_chain!(R; $($ty),+) + Send + Sync> {
            Box::new(move || {
                let f = f.clone();
                curried_body!(f; ($($arg),+); $($arg),+)
            })
        }
    };
}
define_curry!(
    curry11;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11
);
define_curry!(
    curry12;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12
);
define_curry!(
    curry13;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13
);
define_curry!(
    curry14;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14
);
define_curry!(
    curry15;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15
);
define_curry!(
    curry16;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16
);
define_curry!(
    curry17;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17
);
define_curry!(
    curry18;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18
);
define_curry!(
    curry19;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19
);
define_curry!(
    curry20;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20
);
define_curry!(
    curry21;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21
);
define_curry!(
    curry22;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22
);
define_curry!(
    curry23;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22, A23 a23
);
define_curry!(
    curry24;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22, A23 a23, A24 a24
);
define_curry!(
    curry25;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22, A23 a23, A24 a24,
    A25 a25
);
define_curry!(
    curry26;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22, A23 a23, A24 a24,
    A25 a25, A26 a26
);
define_curry!(
    curry27;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22, A23 a23, A24 a24,
    A25 a25, A26 a26, A27 a27
);
define_curry!(
    curry28;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22, A23 a23, A24 a24,
    A25 a25, A26 a26, A27 a27, A28 a28
);
define_curry!(
    curry29;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22, A23 a23, A24 a24,
    A25 a25, A26 a26, A27 a27, A28 a28, A29 a29
);
define_curry!(
    curry30;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22, A23 a23, A24 a24,
    A25 a25, A26 a26, A27 a27, A28 a28, A29 a29, A30 a30
);
define_curry!(
    curry31;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22, A23 a23, A24 a24,
    A25 a25, A26 a26, A27 a27, A28 a28, A29 a29, A30 a30, A31 a31
);
define_curry!(
    curry32;
    A1 a1, A2 a2, A3 a3, A4 a4, A5 a5, A6 a6, A7 a7, A8 a8,
    A9 a9, A10 a10, A11 a11, A12 a12, A13 a13, A14 a14, A15 a15, A16 a16,
    A17 a17, A18 a18, A19 a19, A20 a20, A21 a21, A22 a22, A23 a23, A24 a24,
    A25 a25, A26 a26, A27 a27, A28 a28, A29 a29, A30 a30, A31 a31, A32 a32
);

// --- Pipeline (curried decoder combinators) ---
// Curried by design. Pipeline-decoder helpers
// thread Box<dyn FnOnce> chains that Rust's static trait system can't
// express in tupled form. These are the ONLY functions in the runtime
// that intentionally return impl FnOnce.
// UNCURRIED: the codegen lowers `decode |> Pipeline.required "x" dec` to a
// direct 3-arg call `decode_pipeline_required("x", dec, decode)` (the accumulator
// decoder is the pipe's left side, threaded as the last arg). Taking
// next_decoder as a normal parameter — rather than returning a closure over it
// — matches that shape (35-composite-generics; was a 2-arg curried fn → E0061).
pub fn decode_pipeline_required<E: crate::DecodeErrorSink + 'static, T: 'static, F: 'static>(
    name: String,
    decoder: Decoder<E, T>,
    next_decoder: Decoder<E, Box<dyn FnOnce(T) -> F + Send>>,
) -> Decoder<E, F> {
    let mut fields = next_decoder.fields.clone();
    union_fields(&mut fields, &decoder.fields);
    let n = name;
    let d = decoder;
    let nd = next_decoder;
    Decoder::new(
        Box::new(move |v| {
            let field_val = match v.get(&n) {
                Some(f) => match (d.run)(f) {
                    IpeResult::Ok(t) => t,
                    IpeResult::Err(e) => return IpeResult::Err(e),
                },
                None => return decode_err_str(format!("missing required: {}", n)),
            };
            match (nd.run)(v) {
                IpeResult::Ok(f) => ok_res(f(field_val)),
                IpeResult::Err(e) => IpeResult::Err(e),
            }
        }),
        fields,
    )
}
pub fn decode_pipeline_optional<
    E: crate::DecodeErrorSink + 'static,
    T: Clone + 'static + Send + Sync,
    F: 'static,
>(
    name: String,
    decoder: Decoder<E, T>,
    default: T,
    next_decoder: Decoder<E, Box<dyn FnOnce(T) -> F + Send>>,
) -> Decoder<E, F> {
    let mut fields = next_decoder.fields.clone();
    union_fields(&mut fields, &decoder.fields);
    let n = name;
    let d = decoder;
    let nd = next_decoder;
    let def = default;
    Decoder::new(
        Box::new(move |v| {
            // `optional` contract: the default is used ONLY when the field is
            // genuinely ABSENT or null. A field that is PRESENT but fails to
            // decode (e.g. {"age":"x"} with an int decoder) must PROPAGATE the
            // decode error — swallowing it into the default would mask malformed
            // / adversarial input (a validation bypass).
            let field_val = match v.get(&n) {
                Some(val) if !val.is_null() => match (d.run)(val) {
                    IpeResult::Ok(t) => t,
                    IpeResult::Err(e) => return IpeResult::Err(e),
                },
                _ => def.clone(),
            };
            match (nd.run)(v) {
                IpeResult::Ok(f) => IpeResult::Ok(f(field_val)),
                IpeResult::Err(e) => IpeResult::Err(e),
            }
        }),
        fields,
    )
}

/// `JsonDecP.requiredAt : List String -> Decoder a -> Decoder (a -> b) -> Decoder b`.
/// Like `required` but walks a nested path before decoding. Iterates the
/// `List String` path by successive `.get(key)` calls, hard-erroring on any
/// missing segment or non-object node.
pub fn decode_pipeline_required_at<E: crate::DecodeErrorSink + 'static, T: 'static, F: 'static>(
    path: Vec<String>,
    decoder: Decoder<E, T>,
    next_decoder: Decoder<E, Box<dyn FnOnce(T) -> F + Send>>,
) -> Decoder<E, F> {
    let mut fields = next_decoder.fields.clone();
    union_fields(&mut fields, &decoder.fields);
    let p = path;
    let d = decoder;
    let nd = next_decoder;
    Decoder::new(
        Box::new(move |v| {
            // Walk the path into the JSON value.
            let mut cur: &JsonVal = v;
            for key in &p {
                match cur.get(key) {
                    Some(next) => cur = next,
                    None => {
                        return decode_err_str(format!(
                            "requiredAt: missing path segment {:?}",
                            key
                        ));
                    }
                }
            }
            // Decode the target value.
            let field_val = match (d.run)(cur) {
                IpeResult::Ok(t) => t,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            // Apply the accumulator function from the pipeline.
            match (nd.run)(v) {
                IpeResult::Ok(f) => ok_res(f(field_val)),
                IpeResult::Err(e) => IpeResult::Err(e),
            }
        }),
        fields,
    )
}

/// `JsonDec.Pipeline.custom decoder next` — like `required`, but the custom
/// `decoder` runs on the WHOLE value (not a single field) and supplies the next
/// pipeline argument. A custom decode failure aborts the pipeline.
pub fn decode_pipeline_custom<E: crate::DecodeErrorSink + 'static, T: 'static, F: 'static>(
    decoder: Decoder<E, T>,
    next_decoder: Decoder<E, Box<dyn FnOnce(T) -> F + Send>>,
) -> Decoder<E, F> {
    let mut fields = next_decoder.fields.clone();
    union_fields(&mut fields, &decoder.fields);
    let d = decoder;
    let nd = next_decoder;
    Decoder::new(
        Box::new(move |v| {
            let t = match (d.run)(v) {
                IpeResult::Ok(t) => t,
                IpeResult::Err(e) => return IpeResult::Err(e),
            };
            match (nd.run)(v) {
                IpeResult::Ok(f) => IpeResult::Ok(f(t)),
                IpeResult::Err(e) => IpeResult::Err(e),
            }
        }),
        fields,
    )
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod enc_tests {
    use super::*;

    /// Malformed JSON text and a decoder mismatch are both `Decode`.
    #[test]
    fn malformed_json_is_decode_kind() {
        let parsed = decode_from_json_string::<IpeError, _>(json_decode_int(), "{oops".to_owned());
        assert!(
            matches!(&parsed, IpeResult::Err(IpeError::Error(crate::IpeErrorKind::Decode, info))
                if info.message.starts_with("json parse: ")),
            "{parsed:?}"
        );
        let mismatched =
            decode_from_json_string::<IpeError, _>(json_decode_int(), "\"7\"".to_owned());
        assert!(
            matches!(
                &mismatched,
                IpeResult::Err(IpeError::Error(crate::IpeErrorKind::Decode, _))
            ),
            "{mismatched:?}"
        );
    }

    #[test]
    fn json_encode_indent_is_clamped() {
        // A pathological attacker-supplied indent must not trigger an unbounded
        // `str::repeat`: the per-level indent width saturates at 16 spaces.
        let val = json_enc_object(vec![("k".to_string(), json_enc_int(1))]);
        let out = json_enc_encode(1_000_000_000, val);
        let sixteen = " ".repeat(16);
        let seventeen = " ".repeat(17);
        assert!(
            out.contains(&sixteen),
            "expected clamped 16-space indent: {out:?}"
        );
        assert!(
            !out.contains(&seventeen),
            "indent exceeded the clamp: {out:?}"
        );
        assert!(
            out.len() < 1000,
            "output unexpectedly large ({} bytes)",
            out.len()
        );
    }

    /// `Category::Data` is a type mismatch whose `Display` quotes the
    /// offending value — `json_failure_text` must keep only the position, never
    /// that value, so a decode failure can never echo input content (e.g. a
    /// secret) back into a log or diagnostic.
    #[test]
    fn json_data_error_does_not_echo_value() {
        let err = serde_json::from_str::<i64>("\"SENTINEL\"")
            .expect_err("a JSON string is not a valid i64");
        assert!(
            matches!(err.classify(), serde_json::error::Category::Data),
            "{err:?}"
        );
        let message = json_failure_text(&err, JsonSource::Text);
        assert!(
            !message.contains("SENTINEL"),
            "decode message echoed the input value: {message}"
        );
    }

    /// A value conversion has no text to point into, so its failure text is a
    /// fixed phrase: neither the rejected value nor a meaningless position.
    #[test]
    fn json_value_failure_text_is_fixed() {
        let value = serde_json::Value::String("SENTINEL".to_owned());
        let err =
            serde_json::from_value::<i64>(value).expect_err("a JSON string is not a valid i64");
        assert!(
            matches!(err.classify(), serde_json::error::Category::Data),
            "{err:?}"
        );
        assert_eq!(
            json_failure_text(&err, JsonSource::Value),
            "json decode: invalid value"
        );
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod optional_tests {
    use super::*;
    use crate::json_val::json_val;

    fn build() -> Decoder<String, i64> {
        // next_decoder is the identity continuation: Decoder<.., FnOnce(i64)->i64>.
        let nd: Decoder<String, Box<dyn FnOnce(i64) -> i64 + Send>> =
            decode_succeed(Box::new(|| {
                Box::new(|x: i64| x) as Box<dyn FnOnce(i64) -> i64 + Send>
            }));
        decode_pipeline_optional::<String, i64, i64>(
            "age".to_string(),
            json_decode_int(),
            -1, // default
            nd,
        )
    }

    #[test]
    fn optional_present_but_wrong_type_propagates_error() {
        // PRESENT-but-malformed field must PROPAGATE the decode error, not fall
        // back to the default (`optional` contract).
        let dec = build();
        let v: JsonVal = json_val!({ "age": "not-an-int" });
        assert!(
            matches!((dec.run)(&v), IpeResult::Err(_)),
            "present-but-wrong-type must yield Err"
        );
    }

    #[test]
    fn optional_absent_uses_default() {
        let dec = build();
        let v: JsonVal = json_val!({});
        assert!(matches!((dec.run)(&v), IpeResult::Ok(-1)));
    }

    #[test]
    fn optional_null_uses_default() {
        let dec = build();
        let v: JsonVal = json_val!({ "age": null });
        assert!(matches!((dec.run)(&v), IpeResult::Ok(-1)));
    }

    #[test]
    fn optional_present_valid_decodes() {
        let dec = build();
        let v: JsonVal = json_val!({ "age": 42 });
        assert!(matches!((dec.run)(&v), IpeResult::Ok(42)));
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod key_value_pairs_tests {
    use super::*;
    use crate::json_val::json_val;

    #[test]
    fn decodes_object_entries() {
        let dec = decode_key_value_pairs::<String, i64>(json_decode_int());
        let v: JsonVal = json_val!({ "a": 1, "b": 2 });
        match (dec.run)(&v) {
            IpeResult::Ok(mut pairs) => {
                pairs.sort();
                assert_eq!(pairs, vec![("a".to_owned(), 1), ("b".to_owned(), 2)]);
            }
            IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
        }
    }

    #[test]
    fn non_object_is_err() {
        let dec = decode_key_value_pairs::<String, i64>(json_decode_int());
        let v: JsonVal = json_val!([1, 2, 3]);
        assert!(matches!((dec.run)(&v), IpeResult::Err(_)));
    }

    #[test]
    fn value_decode_error_propagates() {
        let dec = decode_key_value_pairs::<String, i64>(json_decode_int());
        let v: JsonVal = json_val!({ "a": "not-an-int" });
        assert!(matches!((dec.run)(&v), IpeResult::Err(_)));
    }

    #[test]
    fn empty_object_is_empty_list() {
        let dec = decode_key_value_pairs::<String, i64>(json_decode_int());
        let v: JsonVal = json_val!({});
        assert!(matches!((dec.run)(&v), IpeResult::Ok(ref p) if p.is_empty()));
    }

    const UNSORTED: &str = r#"{"b":1,"a":2,"10":3,"2":4}"#;

    /// The error text of `r`, empty when `r` is `Ok`.
    fn err_text<T>(r: IpeResult<String, T>) -> String {
        match r {
            IpeResult::Ok(_) => String::new(),
            IpeResult::Err(e) => e,
        }
    }

    #[test]
    fn key_value_pairs_keeps_document_order() {
        let dec = decode_key_value_pairs::<String, i64>(json_decode_int());
        let keys: Vec<String> = match decode_from_json_string(dec, UNSORTED.to_owned()) {
            IpeResult::Ok(pairs) => pairs.into_iter().map(|(k, _)| k).collect(),
            IpeResult::Err(_) => Vec::new(),
        };
        assert_eq!(keys, vec!["b", "a", "10", "2"]);
    }

    #[test]
    fn dict_traverses_sorted() {
        let dec = decode_dict::<String, i64>(json_decode_int());
        let keys: Vec<String> = match decode_from_json_string(dec, UNSORTED.to_owned()) {
            IpeResult::Ok(d) => dict_to_list(d).into_iter().map(|(k, _)| k).collect(),
            IpeResult::Err(_) => Vec::new(),
        };
        assert_eq!(keys, vec!["10", "2", "a", "b"]);
    }

    #[test]
    fn dict_of_empty_object_is_empty() {
        let dec = decode_dict::<String, i64>(json_decode_int());
        assert!(matches!((dec.run)(&json_val!({})), IpeResult::Ok(ref d) if d.is_empty()));
    }

    #[test]
    fn key_value_pairs_and_dict_refuse_a_non_object() {
        let kvp = decode_key_value_pairs::<String, i64>(json_decode_int());
        let dict = decode_dict::<String, i64>(json_decode_int());
        for v in [
            json_val!([]),
            json_val!("s"),
            json_val!(1),
            json_val!(null),
            json_val!(true),
        ] {
            assert_eq!(err_text((kvp.run)(&v)), "expected object", "{v:?}");
            assert_eq!(err_text((dict.run)(&v)), "expected object", "{v:?}");
        }
    }

    #[test]
    fn first_failing_entry_error_never_names_the_key() {
        let kvp = decode_key_value_pairs::<String, i64>(json_decode_int());
        let dict = decode_dict::<String, i64>(json_decode_int());
        let v: JsonVal = json_val!({ "attacker\u{1b}[31m": "x" });
        for e in [err_text((kvp.run)(&v)), err_text((dict.run)(&v))] {
            assert!(!e.is_empty(), "a failing entry must be an error");
            assert!(!e.contains("attacker") && !e.contains('\u{1b}'), "{e:?}");
        }
    }

    #[test]
    fn maybe_turns_any_failure_into_nothing() {
        let dec = decode_maybe::<String, i64>(json_decode_int());
        assert!(matches!(
            (dec.run)(&json_val!(5)),
            IpeResult::Ok(IpeMaybe::Just(5))
        ));
        for v in [json_val!(null), json_val!("x"), json_val!({})] {
            assert!(
                matches!((dec.run)(&v), IpeResult::Ok(IpeMaybe::Nothing)),
                "{v:?}"
            );
        }
    }
}

// Behaviour verdicts audited against Elm's documented `elm/json` semantics.
// Each test pins one verdict from `docs/topics/elm-coverage/behaviour-verdicts.md`.
#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod elm_behaviour_verdicts {
    use super::*;
    use crate::json_val::json_val;

    // Verdict: fix-to-most-correct. Elm's `Decode.int` rejects non-integer
    // numbers; parse-don't-validate forbids the old silent truncation. `1.5`
    // and `1e21` (past i64) fail closed; `1` and integral-float `1.0` decode.
    #[test]
    fn int_decoder_accepts_plain_integer() {
        let dec = json_decode_int::<String>();
        assert!(matches!((dec.run)(&json_val!(42)), IpeResult::Ok(42)));
    }
    #[test]
    fn int_decoder_accepts_integral_float() {
        let dec = json_decode_int::<String>();
        assert!(matches!((dec.run)(&json_val!(1.0)), IpeResult::Ok(1)));
    }
    #[test]
    fn int_decoder_rejects_fractional() {
        let dec = json_decode_int::<String>();
        assert!(matches!((dec.run)(&json_val!(1.5)), IpeResult::Err(_)));
    }
    #[test]
    fn int_decoder_rejects_out_of_range_magnitude() {
        let dec = json_decode_int::<String>();
        assert!(matches!((dec.run)(&json_val!(1e21)), IpeResult::Err(_)));
    }
    #[test]
    fn int_decoder_rejects_non_number() {
        let dec = json_decode_int::<String>();
        assert!(matches!((dec.run)(&json_val!("7")), IpeResult::Err(_)));
    }

    // The i64 boundary: `i64::MAX as f64` rounds up to 2^63, so a naive
    // float-range gate would admit an out-of-range integer and let `f as i64`
    // saturate to the limit — a silently-wrong value at an attacker-controlled
    // boundary. The exact bounds must decode; one past either must reject.
    #[test]
    fn int_decoder_accepts_i64_max() {
        let dec = json_decode_int::<String>();
        let v: JsonVal = serde_json::from_str("9223372036854775807").unwrap();
        assert!(matches!((dec.run)(&v), IpeResult::Ok(i64::MAX)));
    }
    #[test]
    fn int_decoder_accepts_i64_min() {
        let dec = json_decode_int::<String>();
        let v: JsonVal = serde_json::from_str("-9223372036854775808").unwrap();
        assert!(matches!((dec.run)(&v), IpeResult::Ok(i64::MIN)));
    }
    #[test]
    fn int_decoder_rejects_i64_max_plus_one() {
        let dec = json_decode_int::<String>();
        let v: JsonVal = serde_json::from_str("9223372036854775808").unwrap();
        assert!(
            matches!((dec.run)(&v), IpeResult::Err(_)),
            "i64::MAX+1 must reject, not saturate to i64::MAX; got {:?}",
            (dec.run)(&v)
        );
    }
    #[test]
    fn int_decoder_rejects_i64_min_minus_one() {
        let dec = json_decode_int::<String>();
        let v: JsonVal = serde_json::from_str("-9223372036854775809").unwrap();
        assert!(
            matches!((dec.run)(&v), IpeResult::Err(_)),
            "i64::MIN-1 must reject, not saturate to i64::MIN; got {:?}",
            (dec.run)(&v)
        );
    }

    #[test]
    fn int_decoder_reads_a_whole_exponent_form() {
        let dec = json_decode_int::<String>();
        for source in ["1000.0", "1e3"] {
            let v: JsonVal = serde_json::from_str(source).unwrap();
            assert!(matches!((dec.run)(&v), IpeResult::Ok(1000)), "{source}");
        }
    }

    /// An out-of-range integer, a fraction and a rounded float form are each
    /// refused with their own text.
    #[test]
    fn int_decoder_names_each_refusal() {
        let dec = json_decode_int::<String>();
        for (source, refused) in [
            ("9223372036854775808", IntRefusal::OutOfRange),
            ("18446744073709551615", IntRefusal::OutOfRange),
            ("18446744073709551616", IntRefusal::OutOfRange),
            ("-9223372036854775809", IntRefusal::OutOfRange),
            ("1e21", IntRefusal::OutOfRange),
            ("9007199254740993.0", IntRefusal::Inexact),
            ("1e17", IntRefusal::Inexact),
            ("1.5", IntRefusal::Fractional),
        ] {
            let v: JsonVal = serde_json::from_str(source).unwrap();
            let got = (dec.run)(&v);
            assert!(
                matches!(&got, IpeResult::Err(e) if e.contains(refused.text())),
                "{source}: {got:?}"
            );
        }
    }

    #[test]
    fn int_decoder_accepts_ordinary_in_range() {
        let dec = json_decode_int::<String>();
        assert!(matches!((dec.run)(&json_val!(-7)), IpeResult::Ok(-7)));
        assert!(matches!(
            (dec.run)(&json_val!(1_000_000_000_000_i64)),
            IpeResult::Ok(1_000_000_000_000)
        ));
    }

    // `Encode.object` takes an ordered `List (String, Value)` whose order is part
    // of the contract, so keys are emitted in list order — not sorted. The keys
    // here (`name`, `age`, `active`) are deliberately in reverse-alphabetical
    // order so a regression to sorted output changes the bytes and fails.
    #[test]
    fn encode_object_preserves_list_order() {
        let val = json_enc_object(vec![
            ("name".to_string(), json_enc_string("Alice".to_string())),
            ("age".to_string(), json_enc_int(30)),
            ("active".to_string(), json_enc_bool(true)),
        ]);
        let out = json_enc_encode(0, val);
        assert_eq!(out, r#"{"name":"Alice","age":30,"active":true}"#);
    }

    // A nested object follows its own list order independently of the outer one.
    #[test]
    fn encode_nested_object_preserves_list_order() {
        let inner = json_enc_object(vec![
            ("zeta".to_string(), json_enc_int(1)),
            ("alpha".to_string(), json_enc_int(2)),
        ]);
        let val = json_enc_object(vec![
            ("second".to_string(), json_enc_bool(false)),
            ("first".to_string(), inner),
        ]);
        let out = json_enc_encode(0, val);
        assert_eq!(out, r#"{"second":false,"first":{"zeta":1,"alpha":2}}"#);
    }

    // A repeated key keeps its first position but its last value --
    // `IndexMap::insert` on an existing key overwrites the value without
    // moving it, the same rule a JavaScript object literal follows.
    #[test]
    fn object_repeated_key_keeps_first_position_last_value() {
        let val = json_enc_object(vec![
            ("b".to_string(), json_enc_int(1)),
            ("a".to_string(), json_enc_int(2)),
            ("b".to_string(), json_enc_int(3)),
        ]);
        let out = json_enc_encode(0, val);
        assert_eq!(out, r#"{"b":3,"a":2}"#);
    }

    // Every escape, number, and empty-container rule `kernel-docs/JsonEnc.ipe`
    // documents, pinned together so a drift in any one goes red.
    #[test]
    fn encode_writes_the_documented_rules() {
        // `"` / `\` short forms; `\b \f \n \r \t` short forms; every other C0
        // control as lowercase `\u00xx`; the five script-embedding escapes
        // (`<`, `>`, `&`, U+2028, U+2029); raw UTF-8 everywhere else.
        let s = "a\"b\\c\u{8}\u{c}\n\r\t\u{1}<>&\u{2028}\u{2029}\u{e9}";
        assert_eq!(
            json_enc_encode(0, json_enc_string(s.to_string())),
            "\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u003c\\u003e\\u0026\\u2028\\u2029\u{e9}\""
        );

        // `int`: exact decimal digits across the full `i64` range, no
        // exponent form, no precision loss.
        assert_eq!(
            json_enc_encode(0, json_enc_int(i64::MIN)),
            i64::MIN.to_string()
        );
        assert_eq!(
            json_enc_encode(0, json_enc_int(i64::MAX)),
            i64::MAX.to_string()
        );

        // `float`: decimal form inside `[1e-6, 1e21)`, exponent form outside
        // it, shortest round-trip digits either way.
        assert_eq!(json_enc_encode(0, json_enc_float(1.5)), "1.5");
        assert_eq!(json_enc_encode(0, json_enc_float(1e-6)), "0.000001");
        assert_eq!(json_enc_encode(0, json_enc_float(1e-7)), "1e-7");
        assert_eq!(json_enc_encode(0, json_enc_float(1e21)), "1e+21");
        // NaN and the infinities encode `null`; a negative zero encodes `-0`.
        assert_eq!(json_enc_encode(0, json_enc_float(f64::NAN)), "null");
        assert_eq!(json_enc_encode(0, json_enc_float(f64::INFINITY)), "null");
        assert_eq!(
            json_enc_encode(0, json_enc_float(f64::NEG_INFINITY)),
            "null"
        );
        assert_eq!(json_enc_encode(0, json_enc_float(-0.0)), "-0");

        // An empty array or object still writes as `[]`/`{}`.
        assert_eq!(
            json_enc_encode(0, json_enc_list(json_enc_int, Vec::<i64>::new())),
            "[]"
        );
        assert_eq!(json_enc_encode(0, json_enc_object(vec![])), "{}");
    }

    // Verdict: keep-Elm (already matches). `nullable` yields `Nothing` on JSON
    // null, `Just x` on a value the inner decoder accepts, and propagates the
    // inner decoder's error otherwise — Elm's `Json.Decode.nullable` contract.
    #[test]
    fn nullable_null_is_nothing() {
        let dec = decode_nullable::<String, i64>(json_decode_int());
        assert!(matches!(
            (dec.run)(&json_val!(null)),
            IpeResult::Ok(IpeMaybe::Nothing)
        ));
    }
    #[test]
    fn nullable_value_is_just() {
        let dec = decode_nullable::<String, i64>(json_decode_int());
        assert!(matches!(
            (dec.run)(&json_val!(5)),
            IpeResult::Ok(IpeMaybe::Just(5))
        ));
    }
    #[test]
    fn nullable_non_null_inner_failure_propagates() {
        let dec = decode_nullable::<String, i64>(json_decode_int());
        assert!(matches!((dec.run)(&json_val!("nope")), IpeResult::Err(_)));
    }

    // `JsonDec.nullable` (backing `Decode.nullable` in the browser-sensor
    // whole-frame decoders): a JSON `null` yields `Nothing`, a well-typed value
    // yields `Just`, and a present-but-wrong-type value fails the decode CLOSED
    // rather than coercing to `Nothing` — so a type-mismatched field drops the
    // whole frame instead of fabricating a plausible-but-wrong partial reading.
    #[test]
    fn json_nullable_null_is_nothing() {
        let dec = decode_nullable::<String, f64>(json_decode_float());
        assert!(matches!(
            (dec.run)(&json_val!(null)),
            IpeResult::Ok(IpeMaybe::Nothing)
        ));
    }
    #[test]
    fn json_nullable_number_is_just() {
        let dec = decode_nullable::<String, f64>(json_decode_float());
        assert!(matches!(
            (dec.run)(&json_val!(1.5)),
            IpeResult::Ok(IpeMaybe::Just(_))
        ));
    }
    #[test]
    fn json_nullable_wrong_type_fails_closed() {
        let dec = decode_nullable::<String, f64>(json_decode_float());
        assert!(matches!((dec.run)(&json_val!("fast")), IpeResult::Err(_)));
        assert!(matches!((dec.run)(&json_val!({})), IpeResult::Err(_)));
    }

    // Verdict: keep-Elm (already matches). `oneOf` returns the first branch that
    // succeeds; an empty branch list (or all-failing) is an `Err`, never a panic.
    #[test]
    fn one_of_returns_first_success() {
        let decoders = vec![json_decode_int::<String>(), json_decode_int::<String>()];
        let dec = decode_one_of(decoders);
        assert!(matches!((dec.run)(&json_val!(9)), IpeResult::Ok(9)));
    }
    #[test]
    fn one_of_empty_is_err_not_panic() {
        let dec = decode_one_of::<String, i64>(vec![]);
        assert!(matches!((dec.run)(&json_val!(1)), IpeResult::Err(_)));
    }
    #[test]
    fn one_of_all_fail_is_err() {
        let decoders = vec![json_decode_int::<String>()];
        let dec = decode_one_of(decoders);
        assert!(matches!((dec.run)(&json_val!("x")), IpeResult::Err(_)));
    }

    // Verdict: keep-ours (documented divergence). JSON number rendering drops
    // the fraction for integral floats (`1.0` -> `1`) and uses shortest
    // round-tripping digits (`0.1 + 0.2` -> `0.30000000000000004`).
    #[test]
    fn encode_float_integral_drops_fraction() {
        assert_eq!(json_enc_encode(0, json_enc_float(1.0)), "1");
    }
    #[test]
    fn encode_float_shortest_round_trip() {
        assert_eq!(
            json_enc_encode(0, json_enc_float(0.1 + 0.2)),
            "0.30000000000000004"
        );
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod retained_tests {
    use super::*;
    use crate::retained::RetainedBytes;

    // An object keeps an entry vector and an index table beside its keys and
    // values, so its measure covers one entry slot and one index per entry.
    #[test]
    fn a_json_object_counts_its_entry_and_index_tables() {
        let n = 100_usize;
        let object: JsonMap = (0..n).map(|i| (format!("k{i}"), JsonVal::Null)).collect();
        let value = JsonVal::Object(object);
        let entry = size_of::<(usize, String, JsonVal)>() + size_of::<usize>();
        let floor = (n + 1) * size_of::<JsonVal>() + n * entry;
        let measured = value.retained_bytes().map(crate::retained::Bytes::get);
        assert!(
            measured.is_some_and(|m| m >= u64::try_from(floor).unwrap_or(u64::MAX)),
            "{measured:?} < {floor}"
        );
    }
}

/// The encoder as `serde_json` drives it, kept as the byte oracle the
/// worklist writer is checked against.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod serde_oracle {
    use crate::json_val::go_format_f64;

    /// `Json.Encode.encode` through `serde_json`'s serializer and `GoFormatter`.
    pub(super) fn encode(indent: i64, val: &serde_json::Value) -> String {
        let mut buf = Vec::new();
        let written = if indent > 0 {
            let width = usize::try_from(indent).map_or(16, |w| w.min(16));
            let indent_string = " ".repeat(width);
            let inner = serde_json::ser::PrettyFormatter::with_indent(indent_string.as_bytes());
            let mut ser = serde_json::Serializer::with_formatter(&mut buf, GoFormatter(inner));
            serde::Serialize::serialize(val, &mut ser)
        } else {
            let mut ser = serde_json::Serializer::with_formatter(
                &mut buf,
                GoFormatter(serde_json::ser::CompactFormatter),
            );
            serde::Serialize::serialize(val, &mut ser)
        };
        match (written, String::from_utf8(buf)) {
            (Ok(()), Ok(text)) => text,
            (written, text) => panic!("oracle encode failed: {written:?} {text:?}"),
        }
    }

    /// A [`serde_json::ser::Formatter`] that wraps an inner formatter and produces
    /// JSON byte-compatible with Ipê's JSON encoder. Every structural / scalar
    /// method delegates to the inner formatter (preserving compact-vs-pretty
    /// layout); only `write_f64` and `write_string_fragment` are overridden.
    struct GoFormatter<F>(F);

    impl<F: serde_json::ser::Formatter> serde_json::ser::Formatter for GoFormatter<F> {
        fn write_f64<W>(&mut self, writer: &mut W, value: f64) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            writer.write_all(go_format_f64(value).as_bytes())
        }

        fn write_string_fragment<W>(
            &mut self,
            writer: &mut W,
            fragment: &str,
        ) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            // HTML-escape inside every JSON string (values AND keys):
            // `<`→<, `>`→>, `&`→&, and the JS line/paragraph
            // separators U+2028/U+2029. None of them can occur outside a string in
            // valid JSON, so escaping per-fragment is sufficient and exact.
            let bytes = fragment.as_bytes();
            let mut start = 0usize;
            for (i, c) in fragment.char_indices() {
                let escaped: Option<&[u8]> = match c {
                    '<' => Some(b"\\u003c"),
                    '>' => Some(b"\\u003e"),
                    '&' => Some(b"\\u0026"),
                    '\u{2028}' => Some(b"\\u2028"),
                    '\u{2029}' => Some(b"\\u2029"),
                    _ => None,
                };
                if let Some(esc) = escaped {
                    if let Some(seg) = bytes.get(start..i) {
                        writer.write_all(seg)?;
                    }
                    writer.write_all(esc)?;
                    start = i + c.len_utf8();
                }
            }
            if let Some(seg) = bytes.get(start..) {
                writer.write_all(seg)?;
            }
            Ok(())
        }

        // ── delegate everything else to the inner formatter ──────────────────────
        fn write_null<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_null(writer)
        }
        fn write_bool<W>(&mut self, writer: &mut W, value: bool) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_bool(writer, value)
        }
        fn write_i8<W>(&mut self, writer: &mut W, value: i8) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_i8(writer, value)
        }
        fn write_i16<W>(&mut self, writer: &mut W, value: i16) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_i16(writer, value)
        }
        fn write_i32<W>(&mut self, writer: &mut W, value: i32) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_i32(writer, value)
        }
        fn write_i64<W>(&mut self, writer: &mut W, value: i64) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_i64(writer, value)
        }
        fn write_i128<W>(&mut self, writer: &mut W, value: i128) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_i128(writer, value)
        }
        fn write_u8<W>(&mut self, writer: &mut W, value: u8) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_u8(writer, value)
        }
        fn write_u16<W>(&mut self, writer: &mut W, value: u16) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_u16(writer, value)
        }
        fn write_u32<W>(&mut self, writer: &mut W, value: u32) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_u32(writer, value)
        }
        fn write_u64<W>(&mut self, writer: &mut W, value: u64) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_u64(writer, value)
        }
        fn write_u128<W>(&mut self, writer: &mut W, value: u128) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_u128(writer, value)
        }
        fn write_f32<W>(&mut self, writer: &mut W, value: f32) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_f32(writer, value)
        }
        fn write_number_str<W>(&mut self, writer: &mut W, value: &str) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_number_str(writer, value)
        }
        fn begin_string<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.begin_string(writer)
        }
        fn end_string<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.end_string(writer)
        }
        fn write_char_escape<W>(
            &mut self,
            writer: &mut W,
            char_escape: serde_json::ser::CharEscape,
        ) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_char_escape(writer, char_escape)
        }
        fn begin_array<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.begin_array(writer)
        }
        fn end_array<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.end_array(writer)
        }
        fn begin_array_value<W>(&mut self, writer: &mut W, first: bool) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.begin_array_value(writer, first)
        }
        fn end_array_value<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.end_array_value(writer)
        }
        fn begin_object<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.begin_object(writer)
        }
        fn end_object<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.end_object(writer)
        }
        fn begin_object_key<W>(&mut self, writer: &mut W, first: bool) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.begin_object_key(writer, first)
        }
        fn end_object_key<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.end_object_key(writer)
        }
        fn begin_object_value<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.begin_object_value(writer)
        }
        fn end_object_value<W>(&mut self, writer: &mut W) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.end_object_value(writer)
        }
        fn write_raw_fragment<W>(&mut self, writer: &mut W, fragment: &str) -> std::io::Result<()>
        where
            W: ?Sized + std::io::Write,
        {
            self.0.write_raw_fragment(writer, fragment)
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod writer_parity {
    use super::*;
    use proptest::prelude::*;

    fn text() -> impl Strategy<Value = String> {
        let chars = prop_oneof![
            Just('a'),
            Just('Z'),
            Just(' '),
            Just('<'),
            Just('>'),
            Just('&'),
            Just('"'),
            Just('\\'),
            Just('/'),
            Just('\u{2028}'),
            Just('\u{2029}'),
            Just('\u{7f}'),
            Just('\u{e9}'),
            Just('\u{1F600}'),
            (0u32..0x20).prop_map(|c| char::from_u32(c).unwrap_or('?')),
        ];
        prop::collection::vec(chars, 0..8).prop_map(|cs| cs.into_iter().collect())
    }

    fn value() -> impl Strategy<Value = serde_json::Value> {
        let leaf = prop_oneof![
            Just(serde_json::Value::Null),
            any::<bool>().prop_map(serde_json::Value::Bool),
            any::<i64>().prop_map(|i| serde_json::Value::Number(i.into())),
            any::<u64>().prop_map(|u| serde_json::Value::Number(u.into())),
            (prop::num::f64::POSITIVE
                | prop::num::f64::NEGATIVE
                | prop::num::f64::NORMAL
                | prop::num::f64::SUBNORMAL
                | prop::num::f64::ZERO)
                .prop_map(|f| serde_json::Number::from_f64(f)
                    .map_or(serde_json::Value::Null, serde_json::Value::Number)),
            text().prop_map(serde_json::Value::String),
        ];
        leaf.prop_recursive(64, 256, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(serde_json::Value::Array),
                prop::collection::vec((text(), inner), 0..6)
                    .prop_map(|entries| serde_json::Value::Object(entries.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn encode_parity_with_serde_oracle(v in value(), indent in prop_oneof![Just(0i64), Just(4i64)]) {
            let ours = json_enc_encode(indent, JsonVal::from_serde(v.clone()));
            prop_assert_eq!(ours, serde_oracle::encode(indent, &v));
        }

        #[test]
        fn display_parity_with_serde_oracle(v in value()) {
            let ours = JsonVal::from_serde(v.clone());
            prop_assert_eq!(ours.to_string(), v.to_string());
            prop_assert_eq!(format!("{ours:#}"), format!("{v:#}"));
            prop_assert_eq!(format!("{ours:?}"), format!("{v:?}"));
        }
    }

    #[test]
    fn object_order_is_insertion_order() {
        let val = json_enc_object(vec![
            ("b".to_owned(), json_enc_int(1)),
            ("a".to_owned(), json_enc_int(2)),
        ]);
        assert_eq!(json_enc_encode(0, val.clone()), r#"{"b":1,"a":2}"#);
        assert_eq!(val.to_string(), r#"{"b":1,"a":2}"#);
        let parsed: Result<JsonVal, _> = serde_json::from_str(r#"{"b":1,"a":2}"#);
        assert_eq!(
            parsed.map(|v| json_enc_encode(0, v)).ok().as_deref(),
            Some(r#"{"b":1,"a":2}"#)
        );
    }
}

// The wasm32 leg of the `index_of` refusals lives in `src/wasm/`, the only
// test code the wasm32 library test binary admits.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod index_tests {
    use super::*;
    use crate::json_val::json_val;

    /// `2^32`: the first index a 32-bit `usize` narrowing wraps back to `0`.
    const WRAP: i64 = 1 << 32;

    #[test]
    fn index_of_refuses_negative_and_out_of_range() {
        assert_eq!(index_of(WRAP, 1), None);
        assert_eq!(index_of(-WRAP, 1), None);
        assert_eq!(index_of(WRAP + 1, 2), None);
        assert_eq!(index_of(-1, 1), None);
        assert_eq!(index_of(i64::MIN, 1), None);
        assert_eq!(index_of(1, 1), None);
        assert_eq!(index_of(0, 0), None);
        assert_eq!(index_of(0, 1), Some(0));
        assert_eq!(index_of(2, 3), Some(2));
    }

    #[test]
    fn decode_index_past_the_32_bit_width_is_out_of_range() {
        let arr = json_val!([10, 20]);
        for n in [WRAP, -WRAP, WRAP + 1, -1, 2] {
            let got = (decode_index(n, json_decode_int::<String>()).run)(&arr);
            assert!(
                matches!(&got, IpeResult::Err(e) if e.contains("index out of range")),
                "index {n}: {got:?}"
            );
        }
        let got = (decode_index(1, json_decode_int::<String>()).run)(&arr);
        assert!(matches!(got, IpeResult::Ok(20)), "{got:?}");
    }

    #[test]
    fn integral_i64_admits_only_exact_integers() {
        let two_53 = 9_007_199_254_740_992.0_f64;
        for f in [
            -two_53,
            two_53,
            -9_223_372_036_854_775_808.0,
            9_223_372_036_854_775_808.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1.5,
        ] {
            assert_eq!(integral_i64(f), None, "{f}");
        }
        assert_eq!(
            integral_i64(9_007_199_254_740_991.0),
            Some(9_007_199_254_740_991)
        );
        assert_eq!(
            integral_i64(-9_007_199_254_740_991.0),
            Some(-9_007_199_254_740_991)
        );
        assert_eq!(integral_i64(-0.0), Some(0));
        assert_eq!(integral_i64(-3.0), Some(-3));
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod canonical_jcs_tests {
    use super::*;

    fn jcs(value: JsonVal) -> Option<String> {
        match json_enc_canonical_jcs(value) {
            IpeResult::Ok(text) => Some(text),
            IpeResult::Err(_) => None,
        }
    }

    /// RFC 8785 Appendix B, "Number Serialization Samples".
    #[test]
    fn rfc8785_appendix_b_numbers() {
        const SAMPLES: [(u64, &str); 24] = [
            (0x0000_0000_0000_0000, "0"),
            (0x8000_0000_0000_0000, "0"),
            (0x0000_0000_0000_0001, "5e-324"),
            (0x8000_0000_0000_0001, "-5e-324"),
            (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
            (0xffef_ffff_ffff_ffff, "-1.7976931348623157e+308"),
            (0x4340_0000_0000_0000, "9007199254740992"),
            (0xc340_0000_0000_0000, "-9007199254740992"),
            (0x4430_0000_0000_0000, "295147905179352830000"),
            (0x44b5_2d02_c7e1_4af5, "9.999999999999997e+22"),
            (0x44b5_2d02_c7e1_4af6, "1e+23"),
            (0x44b5_2d02_c7e1_4af7, "1.0000000000000001e+23"),
            (0x444b_1ae4_d6e2_ef4e, "999999999999999700000"),
            (0x444b_1ae4_d6e2_ef4f, "999999999999999900000"),
            (0x444b_1ae4_d6e2_ef50, "1e+21"),
            (0x3eb0_c6f7_a0b5_ed8c, "9.999999999999997e-7"),
            (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
            (0x41b3_de43_5555_5553, "333333333.3333332"),
            (0x41b3_de43_5555_5554, "333333333.33333325"),
            (0x41b3_de43_5555_5555, "333333333.3333333"),
            (0x41b3_de43_5555_5556, "333333333.3333334"),
            (0x41b3_de43_5555_5557, "333333333.33333343"),
            (0xbecb_f647_612f_3696, "-0.0000033333333333333333"),
            (0x4314_3ff3_c1cb_0959, "1424953923781206.2"),
        ];
        for (bits, expected) in SAMPLES {
            let value = json_enc_float(f64::from_bits(bits));
            assert_eq!(jcs(value).as_deref(), Some(expected), "bits {bits:#018x}");
        }
    }

    /// RFC 8785 section 3.2.3: keys sort by UTF-16 code unit.
    #[test]
    fn rfc8785_key_sorting_sample() {
        let value = json_enc_object(
            [
                ("\u{20ac}", "Euro Sign"),
                ("\r", "Carriage Return"),
                ("\u{fb33}", "Hebrew Letter Dalet With Dagesh"),
                ("1", "One"),
                ("\u{1f600}", "Emoji: Grinning Face"),
                ("\u{80}", "Control"),
                ("\u{f6}", "Latin Small Letter O With Diaeresis"),
            ]
            .into_iter()
            .map(|(key, text)| (key.to_owned(), json_enc_string(text.to_owned())))
            .collect(),
        );
        let expected = concat!(
            "{\"\\r\":\"Carriage Return\",",
            "\"1\":\"One\",",
            "\"\u{80}\":\"Control\",",
            "\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",",
            "\"\u{20ac}\":\"Euro Sign\",",
            "\"\u{1f600}\":\"Emoji: Grinning Face\",",
            "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
        );
        assert_eq!(jcs(value).as_deref(), Some(expected));
    }

    #[test]
    fn canonical_escapes_only_quote_backslash_and_c0() {
        let value = json_enc_string("\u{1}\n<>&\u{2028}\u{2029}\u{7f}\"\\".to_owned());
        assert_eq!(
            jcs(value).as_deref(),
            Some("\"\\u0001\\n<>&\u{2028}\u{2029}\u{7f}\\\"\\\\\"")
        );
    }

    #[test]
    fn canonical_refuses_an_integer_a_double_cannot_hold() {
        const BOUND: i64 = 1 << 53;
        assert_eq!(
            jcs(json_enc_int(BOUND)).as_deref(),
            Some("9007199254740992")
        );
        assert_eq!(
            jcs(json_enc_int(-BOUND)).as_deref(),
            Some("-9007199254740992")
        );
        for refused in [BOUND + 1, -BOUND - 1, i64::MAX, i64::MIN] {
            assert_eq!(jcs(json_enc_int(refused)), None, "{refused}");
        }
        assert_eq!(jcs(JsonVal::Number(u64::MAX.into())), None);
        let nested = json_enc_object(vec![(
            "a".to_owned(),
            JsonVal::Array(vec![json_enc_int(BOUND + 1)]),
        )]);
        assert!(matches!(json_enc_canonical_jcs(nested), IpeResult::Err(_)));
    }

    #[test]
    fn canonical_writes_containers_without_whitespace() {
        let value = json_enc_object(vec![
            ("b".to_owned(), JsonVal::Array(vec![])),
            (
                "a".to_owned(),
                JsonVal::Array(vec![
                    json_enc_null(),
                    json_enc_bool(true),
                    json_enc_float(1.0),
                ]),
            ),
            ("".to_owned(), json_enc_object(vec![])),
        ]);
        assert_eq!(
            jcs(value).as_deref(),
            Some("{\"\":{},\"a\":[null,true,1],\"b\":[]}")
        );
    }
}
