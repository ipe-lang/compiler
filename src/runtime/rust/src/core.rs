#![allow(clippy::ptr_arg)]
// Ipê Runtime — Core types (always included)
// Generic over E (error type).  Builder.hs emits `use ipe_runtime::*;`
// and thin wrappers that instantiate E = IpeError.
//
// This module is the home for the core TYPES (IpeMaybe / IpeResult / IpeTask)
// and their combinators, plus the byte-sequence FFI coercion. The String and
// List kernels live in their named Ipê-module homes — `string.rs` and
// `list.rs` — re-exported through `mod.rs`'s glob so call sites are unaffected.

use std::future::Future;
use std::pin::Pin;

// ===========================================
// Task type (generic over error type E)
// ===========================================
// The `Send` bound backs tokio `spawn`/`block_on` on native hosts. On wasm32
// the runtime is single-threaded and browser futures (`JsFuture`, DOM-touching
// async) are `!Send`, so the bound is relaxed there — one type, cfg-split,
// never a fork or a `MaybeSend` trait (the native assertion in
// `tests/wasm_floor_scope.rs` pins the native half).
#[cfg(not(target_arch = "wasm32"))]
pub type IpeTask<E, A> = Pin<Box<dyn Future<Output = IpeResult<E, A>> + Send + 'static>>;
#[cfg(target_arch = "wasm32")]
pub type IpeTask<E, A> = Pin<Box<dyn Future<Output = IpeResult<E, A>> + 'static>>;

crate::stringify::show_row!("Task", Internals, [E, A] IpeTask<E, A>, |_| "<Ipe.Task.Task>".to_owned());

/// Construct Ok with generic error type.  Use `ok_res::<IpeError>` to
/// instantiate with the project's concrete error type.
pub fn ok_res<E, A>(a: A) -> IpeResult<E, A> {
    IpeResult::Ok(a)
}

/// Construct an error value from a string.  Requires `E: From<String>`.
/// When E = `IpeCoreErrorError`, the generated code provides the impl.
#[must_use]
pub fn str_err<E: From<String>>(s: &str) -> E {
    s.to_string().into()
}

/// Convert a foreign FFI error into the project's error type — REDACTED.
///
/// Used by the fallible(-async) FFI wrapper bodies to flatten a foreign
/// `Result<T, E>` Err arm into a Ipê-compatible error:
///
///   `Ok(Err(e)) => IpeResult::Err(ipe_error_from_foreign(e))`
///
/// C5: `tokio::task::spawn(...).await` already catches panics via `JoinError`;
/// this fn handles the non-panic `Err(e)` arm. Any `Debug`-able foreign error
/// type is accepted — `Debug` is universal and always available.
///
/// [B8 SECURITY — load-bearing] The foreign error's raw `Debug` is NEVER
/// surfaced to the Ipê side. A real network/auth client error (a reqwest/hyper
/// transport failure, a stripe API error) can echo the request URL, request
/// headers, a bearer token, or an API key in its `Debug`. So we follow
/// two-level error pattern: the raw `Debug` detail is logged SERVER-SIDE under a
/// fresh correlation id (operators can trace it), and ONLY a fixed generic
/// message carrying that id is returned to Ipê (`Error.toString` shows
/// `external operation failed (ref <id>)`, never the secret-bearing detail).
///
/// The error is kinded `Ffi`, so a program can branch on a foreign failure;
/// a bare `String` sink keeps its `Error.toString` text. Total — no
/// unwrap/index/panic.
pub fn ipe_error_from_foreign<ForeignE: std::fmt::Debug, E: crate::FromIpeError>(e: ForeignE) -> E {
    E::from_ipe_error(crate::IpeError::ffi(redacted_foreign_message(e)))
}

/// The Ipê-visible text of a foreign error: the fixed message plus the
/// correlation id its raw `Debug` is logged under, never the detail itself.
pub(crate) fn redacted_foreign_message<ForeignE: std::fmt::Debug>(e: ForeignE) -> String {
    let err_id = note_foreign_error(e);
    format!("external operation failed (ref {err_id})")
}

/// Funnel-log a foreign error's raw `Debug` under a fresh correlation id and
/// return the id. The direct entry for wrapper arms with NO error channel (a
/// `Maybe`-fold, for example) that must still surface the failure to operators;
/// `ipe_error_from_foreign` builds its Ipê-visible message on top of this.
/// Total — no unwrap/index/panic.
pub fn note_foreign_error<ForeignE: std::fmt::Debug>(e: ForeignE) -> String {
    log_runtime_failure("ForeignError", None, &format!("{e:?}"))
}

/// Convert a CAUGHT foreign panic payload into the project's error type —
/// REDACTED, same funnel as `ipe_error_from_foreign`.
///
/// The `catch_unwind` FFI wrapper arms hand the payload here. Its text is
/// foreign-controlled (it can carry secrets / PII / internal paths exactly like
/// a foreign error's `Debug`), so it is logged SERVER-SIDE only; the Ipê-visible
/// value is `context` — an emitter-owned constant such as
/// `"foreign call panicked"` — plus the correlation id, never the payload.
/// The error is kinded `Ffi`, unless the payload is the runtime's own
/// [`RuntimeTrip`], which keeps its typed kind (see [`ipe_error_from_unwind`]).
/// Total — no unwrap/index/panic.
pub fn ipe_error_from_panic<E: crate::FromIpeError>(
    context: &str,
    payload: Box<dyn std::any::Any + Send>,
) -> E {
    ipe_error_from_unwind(UnwindBoundary::Foreign(context), payload)
}

/// The boundary a caught unwind is converted at.
///
/// The boundary fixes the kind of a payload that is NOT a [`RuntimeTrip`]; a
/// trip keeps its own kind at every boundary. Each variant carries the fixed,
/// runtime- or emitter-owned context text Ipê sees in place of the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnwindBoundary<'a> {
    /// A foreign call or foreign task: any other payload is a foreign panic,
    /// kinded `Ffi`.
    Foreign(&'a str),
    /// An Ipê task boundary (the entry `block_on`, a `Task.parallel` child):
    /// any other payload is a defect in compiled or runtime code, kinded
    /// `Unexpected`.
    Task(&'a str),
}

/// Convert a caught unwind payload into the caller's typed error.
///
/// The single funnel every catch boundary in the runtime routes through. A
/// [`RuntimeTrip`] payload becomes its typed error ([`RuntimeTrip::to_ipe_error`])
/// with no foreign-panic record: the classifying hook already logged it once.
/// Any other payload is foreign-controlled text, so it is logged server-side
/// under a correlation id and the Ipê-visible value is the boundary's context
/// plus that id, kinded by the boundary. Total — no unwrap/index/panic.
pub fn ipe_error_from_unwind<E: crate::FromIpeError>(
    boundary: UnwindBoundary<'_>,
    payload: Box<dyn std::any::Any + Send>,
) -> E {
    let error = runtime_trip(payload.as_ref()).map_or_else(
        || match boundary {
            UnwindBoundary::Foreign(context) => {
                crate::IpeError::ffi(redacted_panic_message(context, payload))
            }
            UnwindBoundary::Task(context) => {
                crate::IpeError::unexpected(redacted_panic_message(context, payload))
            }
        },
        RuntimeTrip::to_ipe_error,
    );
    E::from_ipe_error(error)
}

/// The context a non-trip payload caught by [`test_catch_trip`] is reported under.
const PROPERTY_UNWIND_CONTEXT: &str = "property raised an unexpected failure";

/// `Test.catchTrip : (() -> a) -> Result Error a` — the thunk's value, or the
/// typed error of a trip it raises.
///
/// The property runner evaluates one example here, so a trip inside it becomes
/// that example's failure (shrunk and printed) instead of ending the test
/// binary. The payload routes through [`ipe_error_from_unwind`]: a trip keeps
/// its kind, and any other payload is a defect kinded `Unexpected`. A build
/// whose panics abort never returns `Err`; the trip ends the process, which
/// still fails the run.
pub fn test_catch_trip<E: crate::FromIpeError, A>(thunk: impl FnOnce(()) -> A) -> IpeResult<E, A> {
    let outer = TRIP_CONTAINED.with(|contained| contained.replace(true));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| thunk(())));
    TRIP_CONTAINED.with(|contained| contained.set(outer));
    caught.map_or_else(
        |payload| {
            IpeResult::Err(ipe_error_from_unwind(
                UnwindBoundary::Task(PROPERTY_UNWIND_CONTEXT),
                payload,
            ))
        },
        IpeResult::Ok,
    )
}

/// Whether `payload` is a trip raised inside [`test_catch_trip`] on this thread.
fn trip_is_contained(payload: &(dyn std::any::Any + Send)) -> bool {
    runtime_trip(payload).is_some() && TRIP_CONTAINED.with(std::cell::Cell::get)
}

/// The FNV-1a 64 offset basis.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// The FNV-1a 64 prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Every bit of a `u64` but the one an `i64` reads as its sign.
const SIGN_CLEAR: u64 = 0x7fff_ffff_ffff_ffff;

/// `Test.nameSeed : String -> Int` — a property's base seed: the FNV-1a 64
/// hash of `name`'s UTF-8 bytes with the sign bit cleared.
///
/// The seed is a pure function of the test name, so a property draws the same
/// examples every run, and it is never negative, so a printed seed is an `Int`
/// literal a reader can paste back. FNV's multiply is modulo 2^64 by
/// definition, which is why the hash lives here and not in Ipê, where `*`
/// trips on overflow.
#[must_use]
pub fn test_name_seed(name: String) -> i64 {
    let hash = name.bytes().fold(FNV_OFFSET_BASIS, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME)
    });
    i64::try_from(hash & SIGN_CLEAR).unwrap_or(0)
}

/// Resume an unwind that carries a [`RuntimeTrip`]; hand any other payload back.
///
/// A catch site that contains a panic it owns (a sort's comparator-contract
/// violation) calls this first, so the runtime's own typed trip is never
/// absorbed there and still reaches the entry boundary that types it.
pub fn resume_runtime_trip(
    payload: Box<dyn std::any::Any + Send>,
) -> Box<dyn std::any::Any + Send> {
    if runtime_trip(payload.as_ref()).is_some() {
        std::panic::resume_unwind(payload);
    }
    payload
}

/// The Ipê-visible text of a caught panic: `context` plus the correlation id
/// its payload is logged under, never the payload itself.
fn redacted_panic_message(context: &str, payload: Box<dyn std::any::Any + Send>) -> String {
    let err_id = note_foreign_panic(context, payload);
    format!("{context} (ref {err_id})")
}

/// Funnel-log a caught foreign panic payload under a fresh correlation id and
/// return the id. The direct entry for wrapper arms with NO error channel (a
/// `Maybe`-fold, a total-return abort site); `ipe_error_from_panic` builds its
/// Ipê-visible message on top of this.
///
/// The payload is dropped inside its own `catch_unwind` guard: the payload is a
/// foreign value whose `Drop` may itself panic, and that panic must not
/// re-escape the boundary the caller just closed. Total — no
/// unwrap/index/panic of its own.
pub fn note_foreign_panic(context: &str, payload: Box<dyn std::any::Any + Send>) -> String {
    let detail = panic_payload_message(payload.as_ref());
    let err_id = log_runtime_failure("ForeignPanic", None, &format!("{context}: {detail}"));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(payload)));
    err_id
}

/// An unwind caught where foreign code called an Ipê closure, classified once.
///
/// The two variants are the only outcomes a closure adapter distinguishes: the
/// runtime's own typed trip, which must end typed, and any other payload,
/// which is foreign-controlled text the adapter answers in its own channel.
#[derive(Debug)]
pub enum ClosureUnwind {
    /// The runtime's typed trip, raised by the Ipê code the closure ran.
    Trip(RuntimeTrip),
    /// Any other payload; it is logged redacted, never shown to Ipê.
    Foreign(Box<dyn std::any::Any + Send>),
}

/// Classify a caught unwind payload as a [`RuntimeTrip`] or a foreign payload.
#[must_use]
pub fn closure_unwind(payload: Box<dyn std::any::Any + Send>) -> ClosureUnwind {
    match payload.downcast::<RuntimeTrip>() {
        Ok(fault) => ClosureUnwind::Trip(*fault),
        Err(payload) => ClosureUnwind::Foreign(payload),
    }
}

/// End the process on an unwind caught at a boundary with no error channel.
///
/// A trip prints its typed error; any other payload is a foreign panic, logged
/// redacted and printed as an `Ffi` error naming `context` and its correlation
/// id. Both end through the one exit funnel with status 1, so the pre-exit
/// stages run.
/// `context` is an emitter- or runtime-owned constant, never payload text.
pub fn end_on_unchanneled_unwind(context: &'static str, unwind: ClosureUnwind) -> ! {
    let error = match unwind {
        ClosureUnwind::Trip(fault) => fault.to_ipe_error(),
        ClosureUnwind::Foreign(payload) => {
            ipe_error_from_panic::<crate::IpeError>(context, payload)
        }
    };
    eprint_task_error(&error.to_string());
    crate::system::exit_process(crate::system::ProcessStatus::FAILURE)
}

/// Bake a config-derived default for an env var: set `key=val` ONLY when the
/// var is unset, so shell env / `.env` still win (precedence: process env >
/// baked default). the generated `init()`'s `rt.SetPortDefault` +
/// `tomlIpeEnv` family. Routed through the process-global env lock
/// (`locked_set_var_if_absent`) so it is sound by construction even if a thread
/// is already reading the environment.
pub fn set_env_default(key: &str, val: &str) {
    crate::system::locked_set_var_if_absent(key, val);
}

// ===========================================
// Disconnected-store placeholders (closure-Model `Default`)
// ===========================================
// A Ipe.Web Model with function-typed fields (`Arc<dyn Fn(..) -> IpeTask<..>>`,
// e.g. the console's `store`) can't be serialized, so the codegen serde-skips
// those fields and reconstructs them via `Default` from these helpers. Each is a
// closure of the right arity that yields a STRUCTURED `Task` error (never a
// panic / unwrap) — a closure-Model whose session is restored gets a disconnected
// store and the app re-fetches. Closure-Models are memory-store-only (the memory
// store never serialises, so these are never instantiated at runtime there); the
// codegen makes persisting a closure-Model a hard compile error.
const DISCONNECTED_MSG: &str = "disconnected store: a closure-Model session was restored — closure-Models require [live] store = memory";

#[must_use]
pub fn disconnected_fn0<T: Send + 'static, E: From<String> + Send + 'static>()
-> std::sync::Arc<dyn Fn() -> IpeTask<E, T> + Send + Sync> {
    std::sync::Arc::new(|| -> IpeTask<E, T> {
        Box::pin(std::future::ready(IpeResult::Err(str_err::<E>(
            DISCONNECTED_MSG,
        ))))
    })
}
#[must_use]
pub fn disconnected_fn1<A: 'static, T: Send + 'static, E: From<String> + Send + 'static>()
-> std::sync::Arc<dyn Fn(A) -> IpeTask<E, T> + Send + Sync> {
    std::sync::Arc::new(|_a| -> IpeTask<E, T> {
        Box::pin(std::future::ready(IpeResult::Err(str_err::<E>(
            DISCONNECTED_MSG,
        ))))
    })
}
#[must_use]
pub fn disconnected_fn2<
    A1: 'static,
    A2: 'static,
    T: Send + 'static,
    E: From<String> + Send + 'static,
>() -> std::sync::Arc<dyn Fn(A1, A2) -> IpeTask<E, T> + Send + Sync> {
    std::sync::Arc::new(|_a1, _a2| -> IpeTask<E, T> {
        Box::pin(std::future::ready(IpeResult::Err(str_err::<E>(
            DISCONNECTED_MSG,
        ))))
    })
}
#[must_use]
pub fn disconnected_fn3<
    A1: 'static,
    A2: 'static,
    A3: 'static,
    T: Send + 'static,
    E: From<String> + Send + 'static,
>() -> std::sync::Arc<dyn Fn(A1, A2, A3) -> IpeTask<E, T> + Send + Sync> {
    std::sync::Arc::new(|_a1, _a2, _a3| -> IpeTask<E, T> {
        Box::pin(std::future::ready(IpeResult::Err(str_err::<E>(
            DISCONNECTED_MSG,
        ))))
    })
}

// ===========================================
// Byte-sequence FFI coercion (Ipê List Int <-> Rust bytes)
// ===========================================

/// Ipê `List Int` (Vec<i64>) -> owned bytes, for `&[u8]` and `Vec<u8>` parameters.
///
/// Each element clamps into `0..=255` through [`super::narrow::byte_saturating`],
/// the rule a scalar `u8` FFI argument follows, so `256` is `255` and `-1` is
/// `0` on every target.
#[must_use]
#[deny(clippy::as_conversions)]
pub fn to_u8_vec(xs: &[i64]) -> Vec<u8> {
    xs.iter()
        .copied()
        .map(super::narrow::byte_saturating)
        .collect()
}

/// Owned/borrowed bytes -> Ipê `List Int` (Vec<i64>). Used for byte results.
#[must_use]
pub fn from_u8_slice(bs: &[u8]) -> Vec<i64> {
    bs.iter().map(|&b| i64::from(b)).collect()
}

/// Ipê `List Int` -> `[u8; N]`, for `[u8; N]` / `&[u8; N]` parameters.
///
/// A length mismatch returns an `InvalidInput` `Err` and never panics; each
/// element clamps into `0..=255` as [`to_u8_vec`] does. The generated wrapper
/// instantiates `E = IpeError` and the concrete `N`.
#[must_use]
#[deny(clippy::as_conversions)]
pub fn to_u8_array<E: crate::FromIpeError, const N: usize>(xs: &[i64]) -> IpeResult<E, [u8; N]> {
    if xs.len() != N {
        return IpeResult::Err(E::from_ipe_error(crate::IpeError::invalid_input(format!(
            "expected {} bytes, got {}",
            N,
            xs.len()
        ))));
    }
    let mut a = [0u8; N];
    // len == N checked above; zip is total (no indexing).
    for (slot, &x) in a.iter_mut().zip(xs.iter()) {
        *slot = super::narrow::byte_saturating(x);
    }
    ok_res(a)
}

/// Ipê `List T` (Rust `&[T]`) -> fixed-size `[T; N]` with length check.
///
/// Mirrors `to_u8_array`'s never-panic discipline: a length mismatch returns
/// an `InvalidInput` `Err`. `T: Clone` is sufficient — the elements are cloned
/// out into the array only when the length matches.
pub fn to_array<E: crate::FromIpeError, T: Clone, const N: usize>(
    xs: &[T],
) -> IpeResult<E, [T; N]> {
    match <&[T; N]>::try_from(xs) {
        Ok(a) => ok_res(a.clone()),
        Err(_) => IpeResult::Err(E::from_ipe_error(crate::IpeError::invalid_input(format!(
            "expected array of length {}, got {}",
            N,
            xs.len()
        )))),
    }
}

// ===========================================
// Maybe
// ===========================================
// The serde derive is generic-BOUND (the macro emits `impl<T: Serialize> … for
// IpeMaybe<T>`), so a `IpeMaybe<NonSerde>` is unaffected — yet a Ipe.Web model
// carrying a `Maybe X` field (X serde-able) serialises for the session store.
// Without this, any model with a `Maybe`/`Result` field failed E0277. The derive
// is gated on the `serde` feature: a program that reaches no serializing surface
// (no Json/Web/Db/config) drops `serde` entirely, and `IpeMaybe` still compiles —
// it simply carries no serde impls. Every serializing surface implies `serde`, so
// the derive is always present where a floor type actually crosses a wire.
//
// `Deserialize` is NOT derived — we use a manual impl (see below) that accepts
// BOTH the externally-tagged repr (session-store round-trip) AND a bare value
// (form data: `note=hello` → `Just("hello")`). `Serialize` stays derived (tagged)
// so the session store writes `{"Just":"x"}` / `"Nothing"` and the manual
// `Deserialize` reads those back correctly.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum IpeMaybe<T> {
    Nothing,
    Just(T),
}

// Custom `Deserialize` for `IpeMaybe<T>`.
//
// Accepted input shapes:
//   - Externally-tagged map `{"Just": v}` → `Just(T::deserialize(v))`.
//     This is what `Serialize` emits → session-store round-trip is preserved.
//   - Externally-tagged string `"Nothing"` (unit variant) → `Nothing`.
//   - Bare non-null value `v` → `Just(T::deserialize(v))`.
//     This is the form-data case: `note=hello` → the urlencoded deserialiser
//     presents a bare string, which the tagged derive rejects.
//   - `null` / absent (handled by `Default` + `#[serde(default)]` at the struct
//     field level) → `Nothing`.
//
// The "Nothing" string-variant sentinel is accepted for backward compat with
// any stored sessions, even though the serialiser now no longer writes bare
// `"Nothing"` (it stays externally-tagged as the unit variant string).
//
// Edge case: a bare string value of exactly `"Nothing"` in form data decodes as
// `Nothing`, not `Just("Nothing")`. This is the same trade-off as the tagged
// derive and is acceptable — form fields named `note` with the literal value
// "Nothing" are pathological; real user notes should not hit this.
//
// Gated on `serde`: the whole hand-written deserializer disappears when no
// serializing surface is reached, mirroring the derived `Serialize` above.
#[cfg(feature = "serde")]
impl<'de, T: serde::de::Deserialize<'de>> serde::de::Deserialize<'de> for IpeMaybe<T> {
    fn deserialize<D: serde::de::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(IpeMaybeVisitor(std::marker::PhantomData))
    }
}

#[cfg(feature = "serde")]
struct IpeMaybeVisitor<T>(std::marker::PhantomData<T>);

#[cfg(feature = "serde")]
impl<'de, T: serde::de::Deserialize<'de>> serde::de::Visitor<'de> for IpeMaybeVisitor<T> {
    type Value = IpeMaybe<T>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a IpeMaybe value: `{\"Just\": v}`, `\"Nothing\"`, or a bare value")
    }

    // --- bare unit / null → Nothing ---
    fn visit_unit<E: serde::de::Error>(self) -> Result<IpeMaybe<T>, E> {
        Ok(IpeMaybe::Nothing)
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<IpeMaybe<T>, E> {
        Ok(IpeMaybe::Nothing)
    }
    fn visit_some<D: serde::de::Deserializer<'de>>(self, d: D) -> Result<IpeMaybe<T>, D::Error> {
        T::deserialize(d).map(IpeMaybe::Just)
    }

    // --- bare string → "Nothing" sentinel OR Just(T) ---
    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<IpeMaybe<T>, E> {
        if v == "Nothing" {
            return Ok(IpeMaybe::Nothing);
        }
        // Bare non-sentinel string: deserialize T from it.
        T::deserialize(serde::de::value::StrDeserializer::new(v)).map(IpeMaybe::Just)
    }

    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<IpeMaybe<T>, E> {
        if v == "Nothing" {
            return Ok(IpeMaybe::Nothing);
        }
        T::deserialize(serde::de::value::StringDeserializer::new(v)).map(IpeMaybe::Just)
    }

    // --- externally-tagged map `{"Just": v}` → Just(T) ---
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<IpeMaybe<T>, A::Error> {
        use serde::de::Error as _;
        let key: Option<String> = map.next_key()?;
        match key.as_deref() {
            Some("Just") => {
                let val: T = map.next_value()?;
                // Consume any remaining entries (defensive; tagged enums have one).
                while map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                    let _: serde::de::IgnoredAny = map.next_value()?;
                }
                Ok(IpeMaybe::Just(val))
            }
            Some("Nothing") => {
                // Unit variant as a map key (edge case from some serialisers).
                while map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                    let _: serde::de::IgnoredAny = map.next_value()?;
                }
                Ok(IpeMaybe::Nothing)
            }
            Some(other) => Err(A::Error::unknown_variant(other, &["Just", "Nothing"])),
            None => Err(A::Error::missing_field("Just")),
        }
    }

    // --- bare numerics / bool → Just(T) ---
    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<IpeMaybe<T>, E> {
        T::deserialize(serde::de::value::BoolDeserializer::new(v)).map(IpeMaybe::Just)
    }
    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<IpeMaybe<T>, E> {
        T::deserialize(serde::de::value::I64Deserializer::new(v)).map(IpeMaybe::Just)
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<IpeMaybe<T>, E> {
        T::deserialize(serde::de::value::U64Deserializer::new(v)).map(IpeMaybe::Just)
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<IpeMaybe<T>, E> {
        T::deserialize(serde::de::value::F64Deserializer::new(v)).map(IpeMaybe::Just)
    }
}

impl<T> IpeMaybe<T> {
    pub fn with_default(self, def: T) -> T {
        match self {
            IpeMaybe::Just(v) => v,
            IpeMaybe::Nothing => def,
        }
    }
    pub fn is_just(&self) -> bool {
        matches!(self, IpeMaybe::Just(_))
    }
    pub fn is_nothing(&self) -> bool {
        matches!(self, IpeMaybe::Nothing)
    }
}

// `Nothing` is the natural zero of an absent `Maybe`, mirroring
// `json.Unmarshal` decoding a missing nullable field to nil. This MANUAL impl
// (the derive would demand `T: Default`, which a `IpeMaybe<NonDefault>` field
// cannot satisfy) lets a form-target record carrying a `Maybe X` field qualify
// for the lenient `#[serde(default)]` form-decode stamp without an E0277.
// Deliberately NOT provided for `IpeResult`: an absent `Result` has no canonical
// zero (`Ok` vs `Err` is undecidable), so a Result-typed form field keeps the
// strict (non-Default) emission instead — see Emitter.hs `allFieldsDefaultable`.
//
// NOT `#[derive(Default)]` (clippy::derivable_impls): the derive stamps a
// `T: Default` bound on EVERY type param, which would defeat the point — a
// `IpeMaybe<NonDefault>` field must still have a default (its inner `T` is never
// constructed in the `Nothing` zero). This MANUAL impl is unbounded in `T`.
#[allow(clippy::derivable_impls)]
impl<T> Default for IpeMaybe<T> {
    fn default() -> Self {
        IpeMaybe::Nothing
    }
}

pub fn ipe_maybe_map<T, U>(m: IpeMaybe<T>, f: impl FnOnce(T) -> U) -> IpeMaybe<U> {
    match m {
        IpeMaybe::Just(v) => IpeMaybe::Just(f(v)),
        IpeMaybe::Nothing => IpeMaybe::Nothing,
    }
}

pub fn ipe_maybe_and_then<T, U>(m: IpeMaybe<T>, f: impl FnOnce(T) -> IpeMaybe<U>) -> IpeMaybe<U> {
    match m {
        IpeMaybe::Just(v) => f(v),
        IpeMaybe::Nothing => IpeMaybe::Nothing,
    }
}

/// `IpeMaybe<T>` -> `Option<T>` for FFI parameter coercion: a Ipê `Maybe X`
/// argument reaches the wrapper as `IpeMaybe<X>` but the underlying crate fn
/// takes `Option<…>`. The generated wrapper calls this then adapts the inner
/// value (`.as_deref()` for `Option<&str>`, the saturating `num_saturate` form
/// `.map(|x| (x).clamp(0, u16::MAX as i64) as u16)` for narrowed numerics,
/// identity otherwise). Total: `Just -> Some`, `Nothing -> None`.
pub fn ipe_maybe_to_option<T>(m: IpeMaybe<T>) -> Option<T> {
    match m {
        IpeMaybe::Just(v) => Some(v),
        IpeMaybe::Nothing => None,
    }
}

// ===========================================
// Result (generic over error type E)
// ===========================================
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum IpeResult<E, A> {
    Ok(A),
    Err(E),
}

impl<E, A> IpeResult<E, A> {
    pub fn is_ok(&self) -> bool {
        matches!(self, IpeResult::Ok(_))
    }
    pub fn is_err(&self) -> bool {
        matches!(self, IpeResult::Err(_))
    }
    pub fn with_default(self, def: A) -> A {
        match self {
            IpeResult::Ok(v) => v,
            IpeResult::Err(_) => def,
        }
    }
}

pub fn ipe_result_map<E, A, B>(r: IpeResult<E, A>, f: impl FnOnce(A) -> B) -> IpeResult<E, B> {
    match r {
        IpeResult::Ok(v) => IpeResult::Ok(f(v)),
        IpeResult::Err(e) => IpeResult::Err(e),
    }
}

pub fn ipe_result_and_then<E, A, B>(
    r: IpeResult<E, A>,
    f: impl FnOnce(A) -> IpeResult<E, B>,
) -> IpeResult<E, B> {
    match r {
        IpeResult::Ok(v) => f(v),
        IpeResult::Err(e) => IpeResult::Err(e),
    }
}

/// `Result.mapError : (e -> f) -> Result e a -> Result f a`. Container-first in
/// the runtime (matching `ipe_result_map` / `ipe_result_and_then`); the emitter
/// reverses the Ipê `(fn, result)` order per the row's `ArgOrder::ContainerFirst`. Maps the
/// `Err` channel and leaves the `Ok` value untouched — total, no panic path.
pub fn ipe_result_map_error<E, F, A>(
    r: IpeResult<E, A>,
    f: impl FnOnce(E) -> F,
) -> IpeResult<F, A> {
    match r {
        IpeResult::Ok(v) => IpeResult::Ok(v),
        IpeResult::Err(e) => IpeResult::Err(f(e)),
    }
}

/// `Result.toMaybe : Result e a -> Maybe a` — `Ok v` → `Just v`, `Err _` →
/// `Nothing` (the error is discarded). Total.
pub fn ipe_result_to_maybe<E, A>(r: IpeResult<E, A>) -> IpeMaybe<A> {
    match r {
        IpeResult::Ok(v) => IpeMaybe::Just(v),
        IpeResult::Err(_) => IpeMaybe::Nothing,
    }
}

/// `Result.fromMaybe : e -> Maybe a -> Result e a` — `Just v` → `Ok v`,
/// `Nothing` → `Err err` (the supplied error fills the missing case). Total.
/// Takes its arguments in Ipê order (`err`, then `maybe`), so no emitter arg
/// swap is needed.
pub fn ipe_result_from_maybe<E, A>(err: E, m: IpeMaybe<A>) -> IpeResult<E, A> {
    match m {
        IpeMaybe::Just(v) => IpeResult::Ok(v),
        IpeMaybe::Nothing => IpeResult::Err(err),
    }
}

// ===========================================
// Maybe / Result default + traverse helpers
// ===========================================
pub fn result_with_default<E, A>(def: A, r: IpeResult<E, A>) -> A {
    match r {
        IpeResult::Ok(v) => v,
        IpeResult::Err(_) => def,
    }
}

pub fn maybe_with_default<A>(def: A, m: IpeMaybe<A>) -> A {
    match m {
        IpeMaybe::Just(v) => v,
        IpeMaybe::Nothing => def,
    }
}

pub fn maybe_is_just<A>(m: IpeMaybe<A>) -> bool {
    matches!(m, IpeMaybe::Just(_))
}

pub fn maybe_is_nothing<A>(m: IpeMaybe<A>) -> bool {
    matches!(m, IpeMaybe::Nothing)
}

// `Result.traverse : (a -> Result e b) -> List a -> Result e (List b)`. Maps
// `f` across the list, collecting the `Ok` values; the FIRST `Err` (in list
// order) short-circuits with the real error. No `Clone` bound — each element is
// MOVED into `f`, matching the Ipê pure-Ipê one-pass definition. Total: no
// unwrap/index/panic (`Vec::push` grows, never indexes).
pub fn result_traverse<T0, T1, E>(
    f: impl Fn(T0) -> IpeResult<E, T1>,
    items: Vec<T0>,
) -> IpeResult<E, Vec<T1>> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match f(item) {
            IpeResult::Ok(v) => out.push(v),
            IpeResult::Err(e) => return IpeResult::Err(e),
        }
    }
    IpeResult::Ok(out)
}

// ===========================================
// Result / Maybe applicative combinators (mapN / andMap / combine)
// ===========================================
// FUNCTION-FIRST argument order (matches the Ipê call surface AND the JsonDec
// `decode_mapN` runtime shape), so the kernel rows declare `ArgOrder::IpeOrder`.
// The N-ary function is a MULTI-ARG Rust fn value — a Ipê arity-N function /
// record-alias auto-constructor lowers to `impl Fn(A, .., N) -> V`, so `f(a, b,
// ..)` type-checks. Each combinator is TOTAL: the first `Err` / `Nothing` in
// Ipê evaluation order short-circuits; the `Ok` / `Just` value type is never
// indexed or unwrapped. No panic, no `unsafe`, no allocation beyond the result.

/// `Result.map2 : (a -> b -> v) -> Result e a -> Result e b -> Result e v`.
/// First `Err` in (ra, rb) order wins — matches the nested-case `.ipe` def.
pub fn result_map2<E, A, B, V>(
    f: impl FnOnce(A, B) -> V,
    ra: IpeResult<E, A>,
    rb: IpeResult<E, B>,
) -> IpeResult<E, V> {
    let a = match ra {
        IpeResult::Ok(a) => a,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let b = match rb {
        IpeResult::Ok(b) => b,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    IpeResult::Ok(f(a, b))
}

/// `Result.map3 : (a -> b -> c -> v) -> Result e a -> Result e b -> Result e c
/// -> Result e v`.
pub fn result_map3<E, A, B, C, V>(
    f: impl FnOnce(A, B, C) -> V,
    ra: IpeResult<E, A>,
    rb: IpeResult<E, B>,
    rc: IpeResult<E, C>,
) -> IpeResult<E, V> {
    let a = match ra {
        IpeResult::Ok(a) => a,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let b = match rb {
        IpeResult::Ok(b) => b,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let c = match rc {
        IpeResult::Ok(c) => c,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    IpeResult::Ok(f(a, b, c))
}

/// `Result.map4 : (a -> b -> c -> d -> v) -> Result e a -> .. -> Result e v`.
pub fn result_map4<E, A, B, C, D, V>(
    f: impl FnOnce(A, B, C, D) -> V,
    ra: IpeResult<E, A>,
    rb: IpeResult<E, B>,
    rc: IpeResult<E, C>,
    rd: IpeResult<E, D>,
) -> IpeResult<E, V> {
    let a = match ra {
        IpeResult::Ok(a) => a,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let b = match rb {
        IpeResult::Ok(b) => b,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let c = match rc {
        IpeResult::Ok(c) => c,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let d = match rd {
        IpeResult::Ok(d) => d,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    IpeResult::Ok(f(a, b, c, d))
}

/// `Result.map5 : (a -> b -> c -> d -> e -> v) -> Result er a -> .. -> Result
/// er v`. (`er` is the shared error channel; `e` is the fifth `Ok` value.)
pub fn result_map5<Er, A, B, C, D, E, V>(
    f: impl FnOnce(A, B, C, D, E) -> V,
    ra: IpeResult<Er, A>,
    rb: IpeResult<Er, B>,
    rc: IpeResult<Er, C>,
    rd: IpeResult<Er, D>,
    re: IpeResult<Er, E>,
) -> IpeResult<Er, V> {
    let a = match ra {
        IpeResult::Ok(a) => a,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let b = match rb {
        IpeResult::Ok(b) => b,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let c = match rc {
        IpeResult::Ok(c) => c,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let d = match rd {
        IpeResult::Ok(d) => d,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let e_val = match re {
        IpeResult::Ok(v) => v,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    IpeResult::Ok(f(a, b, c, d, e_val))
}

/// `Result.andMap : Result e a -> Result e (a -> b) -> Result e b`. The `.ipe`
/// definition inspects the FUNCTION result first, so its `Err` wins over the
/// value's `Err`. The function is applied only when BOTH are `Ok`.
pub fn result_and_map<E, A, B, F: FnOnce(A) -> B>(
    ra: IpeResult<E, A>,
    rf: IpeResult<E, F>,
) -> IpeResult<E, B> {
    match rf {
        IpeResult::Ok(f) => match ra {
            IpeResult::Ok(a) => IpeResult::Ok(f(a)),
            IpeResult::Err(e) => IpeResult::Err(e),
        },
        IpeResult::Err(e) => IpeResult::Err(e),
    }
}

/// `Result.combine : List (Result e a) -> Result e (List a)`. Collects every
/// `Ok`; the first `Err` in list order short-circuits.
#[must_use]
pub fn result_combine<E, A>(results: Vec<IpeResult<E, A>>) -> IpeResult<E, Vec<A>> {
    let mut out = Vec::with_capacity(results.len());
    for r in results {
        match r {
            IpeResult::Ok(v) => out.push(v),
            IpeResult::Err(e) => return IpeResult::Err(e),
        }
    }
    IpeResult::Ok(out)
}

/// `Maybe.map2 : (a -> b -> v) -> Maybe a -> Maybe b -> Maybe v`.
pub fn maybe_map2<A, B, V>(
    f: impl FnOnce(A, B) -> V,
    ma: IpeMaybe<A>,
    mb: IpeMaybe<B>,
) -> IpeMaybe<V> {
    let a = match ma {
        IpeMaybe::Just(a) => a,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    let b = match mb {
        IpeMaybe::Just(b) => b,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    IpeMaybe::Just(f(a, b))
}

/// `Maybe.map3 : (a -> b -> c -> v) -> Maybe a -> Maybe b -> Maybe c -> Maybe v`.
pub fn maybe_map3<A, B, C, V>(
    f: impl FnOnce(A, B, C) -> V,
    ma: IpeMaybe<A>,
    mb: IpeMaybe<B>,
    mc: IpeMaybe<C>,
) -> IpeMaybe<V> {
    let a = match ma {
        IpeMaybe::Just(a) => a,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    let b = match mb {
        IpeMaybe::Just(b) => b,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    let c = match mc {
        IpeMaybe::Just(c) => c,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    IpeMaybe::Just(f(a, b, c))
}

/// `Maybe.map4 : (a -> b -> c -> d -> v) -> Maybe a -> .. -> Maybe v`.
pub fn maybe_map4<A, B, C, D, V>(
    f: impl FnOnce(A, B, C, D) -> V,
    ma: IpeMaybe<A>,
    mb: IpeMaybe<B>,
    mc: IpeMaybe<C>,
    md: IpeMaybe<D>,
) -> IpeMaybe<V> {
    let a = match ma {
        IpeMaybe::Just(a) => a,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    let b = match mb {
        IpeMaybe::Just(b) => b,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    let c = match mc {
        IpeMaybe::Just(c) => c,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    let d = match md {
        IpeMaybe::Just(d) => d,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    IpeMaybe::Just(f(a, b, c, d))
}

/// `Maybe.map5 : (a -> b -> c -> d -> e -> v) -> Maybe a -> .. -> Maybe v`.
pub fn maybe_map5<A, B, C, D, E, V>(
    f: impl FnOnce(A, B, C, D, E) -> V,
    ma: IpeMaybe<A>,
    mb: IpeMaybe<B>,
    mc: IpeMaybe<C>,
    md: IpeMaybe<D>,
    me: IpeMaybe<E>,
) -> IpeMaybe<V> {
    let a = match ma {
        IpeMaybe::Just(a) => a,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    let b = match mb {
        IpeMaybe::Just(b) => b,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    let c = match mc {
        IpeMaybe::Just(c) => c,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    let d = match md {
        IpeMaybe::Just(d) => d,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    let e = match me {
        IpeMaybe::Just(e) => e,
        IpeMaybe::Nothing => return IpeMaybe::Nothing,
    };
    IpeMaybe::Just(f(a, b, c, d, e))
}

/// `Maybe.andMap : Maybe a -> Maybe (a -> b) -> Maybe b`. Function-Maybe
/// inspected first (matches the `.ipe` definition).
pub fn maybe_and_map<A, B, F: FnOnce(A) -> B>(ma: IpeMaybe<A>, mf: IpeMaybe<F>) -> IpeMaybe<B> {
    match mf {
        IpeMaybe::Just(f) => match ma {
            IpeMaybe::Just(a) => IpeMaybe::Just(f(a)),
            IpeMaybe::Nothing => IpeMaybe::Nothing,
        },
        IpeMaybe::Nothing => IpeMaybe::Nothing,
    }
}

/// `Maybe.combine : List (Maybe a) -> Maybe (List a)`. Collects every `Just`;
/// the first `Nothing` short-circuits.
#[must_use]
pub fn maybe_combine<A>(maybes: Vec<IpeMaybe<A>>) -> IpeMaybe<Vec<A>> {
    let mut out = Vec::with_capacity(maybes.len());
    for m in maybes {
        match m {
            IpeMaybe::Just(v) => out.push(v),
            IpeMaybe::Nothing => return IpeMaybe::Nothing,
        }
    }
    IpeMaybe::Just(out)
}

// ===========================================
// Recursion depth guard
// ===========================================
// A user function that recurses without a reachable base case grows the native
// stack until it hits the guard page. A native stack overflow is an immediate
// `abort()` — it does NOT unwind, so every panic-containment mechanism the
// runtime has (the classifying panic hook, the `catch_unwind` task funnels, the
// server's per-request `CatchPanicLayer`) is bypassed and the whole process
// dies. On a long-lived server that is a one-request denial of service against
// every in-flight request.
//
// The guard converts that uncatchable abort into an ordinary classified panic.
// The emitter prepends `let _ipe_recursion_guard = crate::recursion_guard();`
// to every user function body; the RAII guard increments a per-thread depth
// counter on entry (and, on native targets, probes the remaining stack), trips
// with a fixed-message `panic!` when either bound is exceeded, and decrements on
// drop. Because a panic unwinds, the existing containment isolates the trip per
// request / per task / per process exit. The counter stays exact across the
// unwind: every frame between the trip and the catcher restores its decrement as
// it unwinds.
//
// Two independent bounds, either of which trips:
//
//   * Depth budget — a per-thread counter against a configurable limit. Fires
//     in the common case (typical emitted frames are small), so the failure is
//     reproducible at the same depth on every platform and the diagnostic is
//     teachable. Catches direct, mutual, and function-value-mediated recursion:
//     any unbounded chain re-enters some emitted function infinitely often, and
//     every emitted function is guarded.
//   * Remaining-stack red zone (native only) — the runtime records a stack floor
//     for every thread it owns; the guard compares the address of a local
//     against `floor + RED_ZONE`. This is the soundness backstop for frames of
//     any size: even a single hundred-kilobyte frame trips while a comfortable
//     margin remains for the panic/unwind machinery. A thread whose floor was
//     never recorded (a foreign thread calling into emitted code) degrades to
//     depth-only — fail-safe, never a false trip. Compiled out on wasm32 (no
//     native stack introspection); the depth budget remains.

/// The default recursion depth budget while `IPE_RECURSION_LIMIT` is unset.
/// Calibrated against the 8 MiB runtime-owned stacks: at
/// ~100–800 bytes per emitted frame, 10 000 frames occupy ~1–8 MiB, so the depth
/// budget trips deterministically for typical frames and the red-zone probe
/// covers the fat-frame tail.
pub(crate) const DEFAULT_RECURSION_LIMIT: usize = 10_000;

/// The remaining-stack margin that must stay free when the guard admits a call.
/// Its contract: one emitted frame plus the deepest non-guarded call chain
/// beneath it must fit in this margin, so the panic/unwind machinery and any
/// runtime kernels beneath the last guarded entry always have room. An internal
/// soundness constant, not a user-facing tunable.
#[cfg(not(target_arch = "wasm32"))]
const RECURSION_RED_ZONE: usize = 256 * 1024;

/// The stack size the runtime requests for every thread it spawns, and the size
/// the recorded floor (`record_stack_floor`) is derived against. Uniform so the
/// same program trips at the same depth whether the recursion started from a CLI
/// `main`, an HTTP handler, or a live-session driver.
#[cfg(not(target_arch = "wasm32"))]
pub const RUNTIME_THREAD_STACK_SIZE: usize = 8 * 1024 * 1024;

thread_local! {
    /// The current guarded recursion depth on this thread. Incremented by
    /// `recursion_guard()`, decremented by `RecursionGuard::drop` — exact under
    /// both normal return and unwind.
    static RECURSION_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The lowest stack address this thread may descend to before the guard
    /// trips (`stack base − stack size + red zone`, since every supported target
    /// grows the stack downward). `None` on a thread whose floor was never
    /// recorded — the probe then degrades to depth-only.
    #[cfg(not(target_arch = "wasm32"))]
    static STACK_FLOOR: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// Whether this thread is running a property example inside
    /// [`test_catch_trip`], which reports a trip as the example's failure, so
    /// the classifying hook leaves that trip unlogged.
    static TRIP_CONTAINED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The largest `IPE_RECURSION_LIMIT` the wasm32 target accepts.
///
/// Native threads add the red-zone probe as a second bound; wasm32 has no stack
/// introspection, so the depth budget alone keeps real recursion inside the
/// wasm stack and a larger value is refused rather than left to trap.
pub(crate) const WASM_RECURSION_BOUND: u64 = DEFAULT_RECURSION_LIMIT as u64;

/// The recursion depth budget read from `IPE_RECURSION_LIMIT`.
///
/// A present value must be a positive decimal integer; anything else (`0`,
/// padding and signs included) refuses the program at startup. Native targets
/// accept any positive value: the red-zone probe still backstops a value set
/// recklessly high. On wasm32 a value above [`WASM_RECURSION_BOUND`] is refused
/// too; lowering stays possible.
const RECURSION_CEILING: crate::system::EnvCeiling =
    crate::env_registry::telemetry::RECURSION_LIMIT.ceiling();

/// The `IPE_RECURSION_LIMIT` snapshot taken by [`recursion_startup_check`],
/// once per process.
static RECURSION_LIMIT: std::sync::OnceLock<Result<usize, crate::system::EnvCeilingRefusal>> =
    std::sync::OnceLock::new();

/// Parses a raw `IPE_RECURSION_LIMIT` lookup into a depth budget.
fn settle_recursion_limit(
    raw: Result<String, std::env::VarError>,
) -> Result<usize, crate::system::EnvCeilingRefusal> {
    RECURSION_CEILING.parse_as::<usize>(raw)
}

/// Snapshots `IPE_RECURSION_LIMIT` before the program's first line.
///
/// A later call keeps the first snapshot, and a variable set after startup
/// (`System.setenv`) does not move it.
///
/// # Errors
///
/// The refusal naming the variable when its value is present but malformed.
pub(crate) fn recursion_startup_check() -> Result<(), crate::system::EnvCeilingRefusal> {
    RECURSION_LIMIT
        .get_or_init(|| settle_recursion_limit(RECURSION_CEILING.lookup()))
        .as_ref()
        .map(|_| ())
        .map_err(Clone::clone)
}

/// The process's recursion depth budget: the startup snapshot, or
/// [`DEFAULT_RECURSION_LIMIT`] on an entry that runs no startup check (the wasm
/// client, runtime unit tests), which never reads the environment.
fn recursion_limit() -> usize {
    RECURSION_LIMIT
        .get()
        .and_then(|settled| settled.as_ref().ok())
        .copied()
        .unwrap_or(DEFAULT_RECURSION_LIMIT)
}

/// An approximation of the current stack pointer: the address of a stack local.
/// Stacks grow downward on every supported native target, so a deeper call
/// yields a smaller address. Reading the address of a local — never
/// dereferencing a dangling pointer — is safe.
///
/// The floor recorded from this address and every later probe against it must
/// live on the SAME stack, or the descent comparison is meaningless. Under
/// AddressSanitizer's stack-use-after-return instrumentation, an ordinary
/// local is spilled to a per-frame heap "fake frame" whose address bears no
/// monotonic relation to real-stack depth — recording the floor there and
/// probing there would leave the red-zone backstop inert and let a runaway
/// recursion reach a native overflow. Excluding this one function from
/// instrumentation keeps `anchor` on the real stack, so the floor and every
/// probe share the real, downward-growing address space the guard reasons
/// about. `#[inline(never)]` is required with the exclusion: an inlined body
/// would take its caller's (instrumented) frame and the local would move back
/// onto the fake stack.
///
/// `pub(crate)`: the retained-size measure's [`crate::retained::within_stack`]
/// reads this same probe, so the recursion guard's floor and the measure's
/// depth backstop read one stack address, never two that could drift.
#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(ipe_asan, sanitize(address = "off"), inline(never))]
#[cfg_attr(not(ipe_asan), inline)]
pub(crate) fn approx_stack_pointer() -> usize {
    let anchor: u8 = 0;
    std::ptr::from_ref(&anchor) as usize
}

/// Record the calling thread's stack floor so the guard's red-zone probe has a
/// reference point. Called once, first thing, on every thread the runtime owns
/// (the main thread via the panic classifier, the `block_on` entry thread, and
/// each tokio worker via `on_thread_start`), passing that thread's known stack
/// size. The floor is `current stack pointer − usable_below + RED_ZONE`, where
/// `usable_below` is how far this thread may still descend; the guard then trips
/// once a probed pointer drops below the floor. Idempotent per thread: recording
/// again simply overwrites with an equivalent value.
///
/// `usable_below` is derived conservatively as `stack_size` minus the space
/// already consumed above the recording point, which is unknown here, so the
/// caller passes the full `stack_size` and the recording happens as early as
/// possible on the thread (where consumption above is minimal). A floor set a
/// little high only trips the guard slightly sooner — never later — so the
/// soundness direction is preserved.
#[cfg(not(target_arch = "wasm32"))]
pub fn record_stack_floor(stack_size: usize) {
    let sp = approx_stack_pointer();
    // Saturating throughout: on the (impossible for supported targets) chance
    // that `stack_size` exceeds the addressable space below `sp`, the floor
    // saturates to 0 and the probe simply never trips — depth-only, fail-safe.
    let floor = sp
        .saturating_sub(stack_size)
        .saturating_add(RECURSION_RED_ZONE);
    STACK_FLOOR.with(|c| c.set(Some(floor)));
}

/// Read this thread's recorded stack floor, if any. Test-only accessor for the
/// floor-recording regressions; production code never needs to read it directly.
#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn stack_floor_for_test() -> Option<usize> {
    STACK_FLOOR.with(std::cell::Cell::get)
}

/// Read the calling frame's approximate stack pointer.
///
/// Test-only accessor for the constant-stack-depth regressions, which compare
/// the pointer across the steps of a repeated task.
#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn stack_pointer_for_test() -> usize {
    approx_stack_pointer()
}

/// Read this thread's current guarded recursion depth. Test-only accessor for
/// the RAII-balance regressions.
#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn recursion_depth_for_test() -> usize {
    RECURSION_DEPTH.with(std::cell::Cell::get)
}

/// A typed fault the runtime raises inside pure code.
///
/// The one payload `trip` unwinds with. A guard deep inside a pure
/// computation has no error channel to return through, so it unwinds with a
/// value of this type, and every catch boundary reads it back with
/// [`runtime_trip`] — by type, never by a substring of a message — and turns it
/// into the variant's typed error ([`Self::to_ipe_error`]). Each variant owns
/// its log label, its message and its error kind in one exhaustive `match`, so
/// a new variant cannot reach a boundary without all three. A variant carries
/// only `Copy` data (static names, counts), so the payload stays trivially
/// droppable on the unwind path.
///
/// Only the runtime mints a trip: every variant is `#[non_exhaustive]`, so code
/// outside the crate reads one by pattern (`RuntimeTrip::RecursionLimit { .. }`)
/// but cannot build one, and `trip` is crate-private. A catch boundary can
/// therefore trust a payload that downcasts to this type as the runtime's own.
///
/// ```compile_fail,E0639
/// use ipe_runtime_rust::core::{IntOp, RuntimeTrip};
/// let _forged = RuntimeTrip::IntOverflow { op: IntOp::Add };
/// ```
///
/// ```compile_fail
/// use ipe_runtime_rust::core::RuntimeTrip;
/// let _forged = RuntimeTrip::RecursionLimit;
/// ```
///
/// ```compile_fail
/// use ipe_runtime_rust::core::{IntOp, RuntimeTrip, runtime_trip};
/// let caught = std::panic::catch_unwind(|| ipe_runtime_rust::math::ipe_int_add(i64::MAX, 1));
/// let tripped = caught.err().and_then(|payload| runtime_trip(payload.as_ref()));
/// if let Some(fault @ RuntimeTrip::IntOverflow { op: IntOp::Add, .. }) = tripped {
///     ipe_runtime_rust::core::trip(fault);
/// }
/// ```
///
/// The same imports read a trip the runtime raised:
///
/// ```
/// use ipe_runtime_rust::core::{IntOp, RuntimeTrip, runtime_trip};
/// let caught = std::panic::catch_unwind(|| ipe_runtime_rust::math::ipe_int_add(i64::MAX, 1));
/// let tripped = caught.err().and_then(|payload| runtime_trip(payload.as_ref()));
/// assert!(matches!(tripped, Some(RuntimeTrip::IntOverflow { op: IntOp::Add, .. })));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeTrip {
    /// The per-thread recursion depth budget, or the stack red zone, was
    /// exceeded.
    #[non_exhaustive]
    RecursionLimit,
    /// An `Int` operation's exact result lies outside the 64-bit `Int` range.
    #[non_exhaustive]
    IntOverflow {
        /// The operation whose result left the range.
        op: IntOp,
    },
    /// A `Float` to `Int` conversion met NaN or an infinity.
    #[non_exhaustive]
    NonFiniteToInt {
        /// The conversion that met the non-finite value.
        op: FloatToIntOp,
    },
    /// A kernel was asked for more output than its declared ceiling
    /// ([`CeilingKernel::ceiling`]).
    #[non_exhaustive]
    OutputCeiling {
        /// The kernel whose requested output passed its ceiling.
        kernel: CeilingKernel,
    },
    /// An `Ipe.Time` kernel met an argument outside its calendar domain.
    ///
    /// Each kernel refuses by exactly one rule ([`TimeOp::cause`]), so the
    /// rule is read from the kernel, never stored beside it: a kernel paired
    /// with a rule it cannot break has no representation.
    #[non_exhaustive]
    TimeDomain {
        /// The kernel that refused the argument.
        op: TimeOp,
    },
    /// An `Ipe.Decimal` or `Ipe.Money` kernel was asked for a value a `Decimal`
    /// cannot give: one outside its range, or one it could only reach by
    /// dropping or changing digits of the operands.
    #[non_exhaustive]
    DecimalDomain {
        /// The refused computation.
        op: DecimalOp,
    },
    /// `Db.Unsafe.unsafeGetInt` met a field whose text reads as no `Int`.
    #[non_exhaustive]
    UnreadableIntField {
        /// Why the text reads as no `Int`.
        refusal: IntFieldRefusal,
    },
    /// `Db.Unsafe.unsafeGetBool` met a field whose text spells no `Bool`.
    UnreadableBoolField,
}

/// Why a stored field reads as no `Int`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntFieldRefusal {
    /// The text is not a whole number written in digits.
    NotWhole,
    /// A whole number outside the 64-bit `Int` range.
    OutOfRange,
}

/// Declares [`DecimalOp`], [`DecimalOp::ALL`] and each refusal's message from
/// one list.
macro_rules! decimal_ops {
    ($($(#[$meta:meta])* $variant:ident => $message:literal,)+) => {
        /// The refusals of the `Ipe.Decimal` and `Ipe.Money` kernels.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum DecimalOp {
            $($(#[$meta])* $variant,)+
        }

        impl DecimalOp {
            /// Every refusal, once each, in declaration order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$variant),+];

            const COUNT: usize = [$(Self::$variant),+].len();

            const fn message(self) -> &'static str {
                match self {
                    $(Self::$variant => $message,)+
                }
            }
        }
    };
}

decimal_ops! {
    /// A sum outside the range.
    Add => "`Decimal.add`: the result is outside the Decimal range",
    /// A difference outside the range.
    Sub => "`Decimal.sub`: the result is outside the Decimal range",
    /// A product outside the range.
    Mul => "`Decimal.mul`: the result is outside the Decimal range",
    /// A percentage whose computation leaves the range.
    PercentOf => "`Decimal.percentOf`: the computation is outside the Decimal range",
    /// An increase whose computation leaves the range.
    AddPercent => "`Decimal.addPercent`: the computation is outside the Decimal range",
    /// A decrease whose computation leaves the range.
    SubPercent => "`Decimal.subPercent`: the computation is outside the Decimal range",
    /// A `Float` that is NaN, infinite, past the range, or too small to hold.
    FromFloat => "`Decimal.fromFloat`: the Float has no Decimal value",
    /// A negative place count, or a value finer than a `Decimal` holds.
    FromMinor => "`Decimal.fromMinor`: the places and minor units name no Decimal value",
    /// A negative precision.
    Round => "`Decimal.round`: the decimal places must not be negative",
    /// A negative precision.
    RoundHalfUp => "`Decimal.roundHalfUp`: the decimal places must not be negative",
    /// A negative precision.
    Truncate => "`Decimal.truncate`: the decimal places must not be negative",
    /// A width outside what a `Decimal` spells.
    ToStringFixed => "`Decimal.toStringFixed`: the decimal places must be 0 to 28",
    /// A width outside what a `Decimal` spells.
    FormatWith => "`Decimal.formatWith`: the decimal places must be 0 to 28",
    /// A negative scale.
    ToMinorScale => "`Decimal.toMinor`: the scale must not be negative",
    /// An amount with non-zero digits below the minor unit asked for.
    ToMinorInexact => "`Decimal.toMinor`: the amount has digits below the minor unit",
    /// Shares a `Decimal` cannot hold.
    Allocate => "`Money.allocate`: the amount is outside the range of its minor unit",
}

/// Declares [`TimeOp`] and [`TimeOp::ALL`] from one list.
///
/// A variant cannot be missing from `ALL`: both expand from the same rows.
macro_rules! time_ops {
    ($($(#[$meta:meta])* $variant:ident,)+) => {
        /// The `Ipe.Time` kernels that refuse an argument outside the calendar.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum TimeOp {
            $($(#[$meta])* $variant,)+
        }

        impl TimeOp {
            /// Every kernel, once each, in declaration order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$variant),+];

            const COUNT: usize = [$(Self::$variant),+].len();
        }
    };
}

time_ops! {
    /// `Time.daysInMonth`.
    DaysInMonth,
    /// `Time.timeString`.
    TimeString,
    /// `Time.format`.
    Format,
    /// `Time.formatHTTP`.
    FormatHttp,
    /// `Time.formatISO8601`.
    FormatIso8601,
    /// `Time.formatRFC3339`.
    FormatRfc3339,
}

impl TimeOp {
    /// The one calendar rule this kernel refuses an argument by.
    #[must_use]
    pub const fn cause(self) -> TimeDomainCause {
        match self {
            Self::DaysInMonth => TimeDomainCause::MonthOutsideYear,
            Self::TimeString
            | Self::Format
            | Self::FormatHttp
            | Self::FormatIso8601
            | Self::FormatRfc3339 => TimeDomainCause::InstantOutsideCalendar,
        }
    }
}

/// The calendar rule a [`RuntimeTrip::TimeDomain`] argument broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeDomainCause {
    /// A month number outside `1..=12`.
    MonthOutsideYear,
    /// An instant before the first or after the last calendar year the
    /// formatters render.
    InstantOutsideCalendar,
}

/// The text of [`TimeDomainCause::MonthOutsideYear`].
macro_rules! month_rule {
    () => {
        "the month must be 1 to 12"
    };
}

/// The text of [`TimeDomainCause::InstantOutsideCalendar`].
macro_rules! instant_rule {
    () => {
        "the instant lies outside the calendar years `Ipe.Time` renders"
    };
}

impl TimeDomainCause {
    /// The rule as a refusal message states it.
    #[must_use]
    pub const fn rule(self) -> &'static str {
        match self {
            Self::MonthOutsideYear => month_rule!(),
            Self::InstantOutsideCalendar => instant_rule!(),
        }
    }
}

/// The message of `Ipe.Time` kernel `$kernel` refusing an argument by `$rule`.
macro_rules! time_domain_message {
    ($kernel:literal, $rule:expr) => {
        concat!("`", $kernel, "`: ", $rule)
    };
}

/// Declares [`CeilingKernel`] and [`CeilingKernel::ALL`] from one list.
///
/// A variant cannot be missing from `ALL`: both expand from the same rows.
macro_rules! ceiling_kernels {
    ($($(#[$meta:meta])* $variant:ident,)+) => {
        /// The kernels whose output size an `Int` argument chooses.
        ///
        /// The program computes the count or span from its input, so it picks the
        /// allocation size: each kernel refuses a request past its
        /// [`ceiling`](Self::ceiling) with [`RuntimeTrip::OutputCeiling`], never
        /// truncating and never allocating.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum CeilingKernel {
            $($(#[$meta])* $variant,)+
        }

        impl CeilingKernel {
            /// Every kernel, once each, in declaration order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$variant),+];

            const COUNT: usize = [$(Self::$variant),+].len();
        }
    };
}

ceiling_kernels! {
    /// `List.repeat`: the count of elements built.
    ListRepeat,
    /// `List.range`: the count of integers in the span.
    ListRange,
    /// `String.repeat`: the UTF-8 bytes of the result, `n` times the bytes of
    /// the repeated string.
    StringRepeat,
    /// `String.padLeft`: the requested width, in characters (code points).
    StringPadLeft,
    /// `String.padRight`: the requested width, in characters (code points).
    StringPadRight,
    /// `String.pad`: the requested width, in characters (code points).
    StringPad,
    /// `Money.allocate`: the count of parts.
    MoneyAllocate,
}

impl CeilingKernel {
    /// The most output one call of the kernel builds, in its [`unit`](Self::unit).
    ///
    /// The one ceiling table. [`RuntimeTrip::message`] spells each number; a
    /// test pins the two equal.
    #[must_use]
    pub const fn ceiling(self) -> usize {
        match self {
            Self::ListRepeat | Self::ListRange => 10_000_000,
            Self::StringRepeat => 64 * 1024 * 1024,
            Self::StringPadLeft | Self::StringPadRight | Self::StringPad => 16_000_000,
            Self::MoneyAllocate => 100_000,
        }
    }

    /// The unit [`ceiling`](Self::ceiling) counts, as the trip message spells it.
    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            Self::ListRepeat | Self::ListRange | Self::MoneyAllocate => "element",
            Self::StringRepeat => "byte",
            Self::StringPadLeft | Self::StringPadRight | Self::StringPad => "character",
        }
    }
}

/// The message of kernel `$kernel` asked past its `$ceiling`-`$unit` ceiling.
macro_rules! output_ceiling_message {
    ($kernel:literal, $ceiling:literal, $unit:literal) => {
        concat!(
            "`",
            $kernel,
            "` output exceeds the ",
            $ceiling,
            "-",
            $unit,
            " ceiling"
        )
    };
}

/// The `Int` operations whose exact result can leave the 64-bit range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntOp {
    /// `+`.
    Add,
    /// `-`.
    Sub,
    /// `*`.
    Mul,
    /// `//`.
    Div,
    /// `negate`.
    Negate,
    /// `abs`.
    Abs,
    /// `List.sum`.
    Sum,
    /// `List.product`.
    Product,
    /// A `Float` to `Int` conversion of a finite value beyond the `Int` range.
    FromFloat(FloatToIntOp),
    /// `Decimal.toInt`.
    DecimalToInt,
    /// `Decimal.toMinor`.
    DecimalToMinor,
}

/// The `Float` to `Int` conversions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatToIntOp {
    /// `floor`.
    Floor,
    /// `ceil`.
    Ceiling,
    /// `round`.
    Round,
    /// `trunc`.
    Truncate,
}

/// The message of an `Int` overflow in operation `$op`.
macro_rules! int_overflow_message {
    ($op:literal) => {
        concat!(
            "Int overflow: the result of `",
            $op,
            "` is outside the 64-bit Int range"
        )
    };
}

/// The message of a non-finite `Float` met by conversion `$op`.
macro_rules! non_finite_message {
    ($op:literal) => {
        concat!("`", $op, "` of NaN or an infinity has no Int value")
    };
}

impl RuntimeTrip {
    /// The fixed message of a recursion trip.
    ///
    /// Byte-stable (golden- and E2E-asserted) and deliberately omits the word
    /// "overflow" so no message path can misclassify it as an arithmetic
    /// overflow.
    pub const RECURSION_LIMIT_MESSAGE: &'static str = "maximum recursion depth exceeded";

    /// The classification label the panic hook logs the trip under.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::RecursionLimit => "RecursionLimit",
            Self::IntOverflow { .. } => "IntOverflow",
            Self::NonFiniteToInt { .. } => "NonFiniteToInt",
            Self::OutputCeiling { .. } => "OutputCeiling",
            Self::TimeDomain { .. } => "TimeDomain",
            Self::DecimalDomain { .. } => "DecimalDomain",
            Self::UnreadableIntField { .. } => "UnreadableIntField",
            Self::UnreadableBoolField => "UnreadableBoolField",
        }
    }

    /// The human-facing message the trip's error and log line carry.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::RecursionLimit => Self::RECURSION_LIMIT_MESSAGE,
            Self::IntOverflow { op } => match op {
                IntOp::Add => int_overflow_message!("+"),
                IntOp::Sub => int_overflow_message!("-"),
                IntOp::Mul => int_overflow_message!("*"),
                IntOp::Div => int_overflow_message!("//"),
                IntOp::Negate => int_overflow_message!("negate"),
                IntOp::Abs => int_overflow_message!("abs"),
                IntOp::Sum => int_overflow_message!("List.sum"),
                IntOp::Product => int_overflow_message!("List.product"),
                IntOp::FromFloat(FloatToIntOp::Floor) => int_overflow_message!("floor"),
                IntOp::FromFloat(FloatToIntOp::Ceiling) => int_overflow_message!("ceil"),
                IntOp::FromFloat(FloatToIntOp::Round) => int_overflow_message!("round"),
                IntOp::FromFloat(FloatToIntOp::Truncate) => int_overflow_message!("trunc"),
                IntOp::DecimalToInt => int_overflow_message!("Decimal.toInt"),
                IntOp::DecimalToMinor => int_overflow_message!("Decimal.toMinor"),
            },
            Self::NonFiniteToInt { op } => match op {
                FloatToIntOp::Floor => non_finite_message!("floor"),
                FloatToIntOp::Ceiling => non_finite_message!("ceil"),
                FloatToIntOp::Round => non_finite_message!("round"),
                FloatToIntOp::Truncate => non_finite_message!("trunc"),
            },
            Self::OutputCeiling { kernel } => match kernel {
                CeilingKernel::ListRepeat => {
                    output_ceiling_message!("List.repeat", "10000000", "element")
                }
                CeilingKernel::ListRange => {
                    output_ceiling_message!("List.range", "10000000", "element")
                }
                CeilingKernel::StringRepeat => {
                    output_ceiling_message!("String.repeat", "67108864", "byte")
                }
                CeilingKernel::StringPadLeft => {
                    output_ceiling_message!("String.padLeft", "16000000", "character")
                }
                CeilingKernel::StringPadRight => {
                    output_ceiling_message!("String.padRight", "16000000", "character")
                }
                CeilingKernel::StringPad => {
                    output_ceiling_message!("String.pad", "16000000", "character")
                }
                CeilingKernel::MoneyAllocate => {
                    output_ceiling_message!("Money.allocate", "100000", "element")
                }
            },
            Self::TimeDomain { op } => Self::time_domain_message(op),
            Self::DecimalDomain { op } => op.message(),
            Self::UnreadableIntField { refusal } => match refusal {
                IntFieldRefusal::NotWhole => {
                    "`Db.Unsafe.unsafeGetInt`: the field is not a whole number written in digits"
                }
                IntFieldRefusal::OutOfRange => {
                    "`Db.Unsafe.unsafeGetInt`: the field is outside the 64-bit Int range"
                }
            },
            Self::UnreadableBoolField => {
                "`Db.Unsafe.unsafeGetBool`: the field does not spell a Bool"
            }
        }
    }

    /// The message of an `Ipe.Time` kernel refusing an argument by its one
    /// rule ([`TimeOp::cause`]).
    const fn time_domain_message(op: TimeOp) -> &'static str {
        /// The month rule.
        macro_rules! month {
            ($kernel:literal) => {
                time_domain_message!($kernel, month_rule!())
            };
        }
        /// The calendar-range rule.
        macro_rules! instant {
            ($kernel:literal) => {
                time_domain_message!($kernel, instant_rule!())
            };
        }
        match op {
            TimeOp::DaysInMonth => month!("Time.daysInMonth"),
            TimeOp::TimeString => instant!("Time.timeString"),
            TimeOp::Format => instant!("Time.format"),
            TimeOp::FormatHttp => instant!("Time.formatHTTP"),
            TimeOp::FormatIso8601 => instant!("Time.formatISO8601"),
            TimeOp::FormatRfc3339 => instant!("Time.formatRFC3339"),
        }
    }

    /// The typed error a catch boundary hands the program for this trip.
    ///
    /// An arithmetic, calendar, decimal or unreadable-field trip is `InvalidInput`:
    /// the operands admit no result at any bound, so no larger limit would accept
    /// them. A recursion
    /// or output-ceiling trip is `LimitExceeded`: a larger declared bound would
    /// accept the same input.
    #[must_use]
    pub fn to_ipe_error(self) -> crate::IpeError {
        match self {
            Self::RecursionLimit | Self::OutputCeiling { .. } => {
                crate::IpeError::limit_exceeded(self.message().to_owned())
            }
            Self::IntOverflow { .. }
            | Self::NonFiniteToInt { .. }
            | Self::TimeDomain { .. }
            | Self::DecimalDomain { .. }
            | Self::UnreadableIntField { .. }
            | Self::UnreadableBoolField => {
                crate::IpeError::invalid_input(self.message().to_owned())
            }
        }
    }
}

impl std::fmt::Display for RuntimeTrip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

/// Raise `fault` as a typed unwind that a catch boundary converts to its error.
///
/// The runtime's sole deliberate `panic_any` site: every guard that trips
/// unwinds through here with a [`RuntimeTrip`] payload. Crate-private, so only
/// the runtime raises a trip.
#[cold]
pub(crate) fn trip(fault: RuntimeTrip) -> ! {
    // IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — the deliberate, sole trip path: it converts a fault pure code cannot return (an uncatchable stack-overflow abort, among others) into a containable unwind carrying the typed `RuntimeTrip` payload, which every catch boundary converts by type through `ipe_error_from_unwind` [ledger #boundary]
    #[allow(clippy::panic, clippy::disallowed_methods)]
    // panic_any is the trip: a typed payload the catch boundary downcasts, not a stringly-typed message
    std::panic::panic_any(fault)
}

/// The [`RuntimeTrip`] an unwind payload carries, if it is one.
#[must_use]
pub fn runtime_trip(payload: &(dyn std::any::Any + Send)) -> Option<RuntimeTrip> {
    payload.downcast_ref::<RuntimeTrip>().copied()
}

/// The RAII recursion guard. Its construction (`recursion_guard`) enters one
/// level of guarded recursion; its `Drop` leaves it. The type carries no public
/// field — it exists only to tie the decrement to the caller's scope.
#[must_use = "the guard must be bound to a named local for the whole function body; \
              dropping it immediately (e.g. `let _ = recursion_guard();`) would decrement \
              the depth counter at once and defeat the guard"]
pub struct RecursionGuard {
    // Zero-sized: the depth lives in the thread-local, not here. A private field
    // keeps the type unconstructible outside this module.
    _private: (),
}

/// Enter one level of guarded recursion, returning a [`RecursionGuard`] whose
/// drop leaves it. Called at the top of every emitted user function body. Trips
/// with [`RuntimeTrip::RecursionLimit`] (through `trip`) when the per-thread
/// depth budget is exceeded or — on native targets with a recorded floor — when
/// the remaining stack falls into the red zone. Every boundary reads that type
/// back (never a message substring), so the trip can never misclassify as
/// `ArithmeticOverflow`.
///
/// Total apart from the deliberate trip: the increment is a `Cell` bump, the
/// probe an address compare, and the trip a `panic_any` with a fieldless variant
/// — no allocation on the trip path beyond the panic itself, no unwrap, no
/// index. It runs on the panic path (a trip deeper in the same chain unwinds
/// through outer guards' drops), so it must stay total, and it is.
#[inline]
pub fn recursion_guard() -> RecursionGuard {
    let depth = RECURSION_DEPTH.with(|c| {
        let next = c.get().saturating_add(1);
        c.set(next);
        next
    });
    // On a trip, NO `RecursionGuard` is returned, so no `Drop` will restore this
    // frame's increment — the trip path must undo it itself before unwinding.
    // (Outer frames each own a guard whose drop restores their own increment as
    // the panic unwinds, so the counter returns exactly to zero once caught.)
    let exceeded = depth > recursion_limit() || {
        #[cfg(not(target_arch = "wasm32"))]
        {
            STACK_FLOOR
                .with(std::cell::Cell::get)
                .is_some_and(|floor| approx_stack_pointer() <= floor)
        }
        #[cfg(target_arch = "wasm32")]
        {
            false
        }
    };
    if exceeded {
        RECURSION_DEPTH.with(|c| c.set(c.get().saturating_sub(1)));
        trip(RuntimeTrip::RecursionLimit);
    }
    RecursionGuard { _private: () }
}

impl Drop for RecursionGuard {
    fn drop(&mut self) {
        RECURSION_DEPTH.with(|c| c.set(c.get().saturating_sub(1)));
    }
}

// ===========================================
// Synchronous-panic gate
// ===========================================
// The generated `fn main()` installs this FIRST so any panic that escapes the
// synchronous Ipê path — a typed `RuntimeTrip` from Ipê code, or a raw panic
// from foreign or runtime Rust code — is CLASSIFIED into a Ipê error kind,
// logged structurally with a short correlation id, and the process exits 1 —
// instead of dumping a raw Rust backtrace. Implements `defer rt.LogPanicAndExit()` on
// every emitted `func main()` (AGENTS.md "Synchronous-panic gate"). The hook is
// total (no unwrap/index/panic of its own) and honours `IPE_LOG_FORMAT=json`.

/// Map a raw Rust panic message to a Ipê error classification.
///
/// Well-typed Ipê code never reaches this path: its integer arithmetic is total
/// or trips a typed [`RuntimeTrip`], which [`classify_and_log_panic`] labels
/// first. A message reaches here only from foreign (FFI) or runtime Rust code,
/// so each arm names the panic that code can raise — `/` on a zero divisor
/// included, though Ipê's own `x // 0` is `0`.
fn classify_panic(msg: &str) -> &'static str {
    let m = msg.to_ascii_lowercase();
    if m.contains("divide by zero") || m.contains("divisor of zero") {
        "DivisionByZero"
    } else if m.contains("index out of bounds") || m.contains("out of range") {
        "IndexOutOfRange"
    } else if m.contains("recursion depth") {
        // The live recursion trip is classified by its typed `RuntimeTrip`
        // payload in `classify_and_log_panic`, before this message path is
        // reached. This arm remains the fallback for a panic that carries the
        // recursion wording only as a message string. Ordered before the
        // `"overflow"` arm, and the wording omits "overflow", so it can never
        // misclassify as `ArithmeticOverflow`.
        "RecursionLimit"
    } else if m.contains("overflow") {
        "ArithmeticOverflow"
    } else {
        "Unexpected"
    }
}

/// A panic payload's human-readable message: a typed [`RuntimeTrip`] renders to
/// its own message, then the standard `&str` / `String` payload downcasts, with
/// a fixed fallback for any other payload type. Total — no unwrap/index/panic.
fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(fault) = runtime_trip(payload) {
        fault.message().to_owned()
    } else if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic".to_string()
    }
}

/// 8 hex chars (4 bytes) of correlation id, drawn from the OS random source.
///
/// A client reads the id in a `500` body, so it discloses nothing about the
/// server: no clock reading, no counter, no secret. Total: a host whose random
/// source refuses the draw gets `00000000`, never a state-derived substitute.
fn short_err_id() -> String {
    let mut bytes = [0_u8; 4];
    let n = crate::entropy::fill_entropy(&mut bytes).map_or(0, |()| u32::from_be_bytes(bytes));
    format!("{n:08x}")
}

/// Extract a panic payload's message, classify it, emit the structured/plain
/// server-side log line (honouring `IPE_LOG_FORMAT=json`), and RETURN the 8-hex
/// correlation errId. SHARED by the exit-on-panic hook (`install_panic_classifier`,
/// used for Ipe.Console/Tui binaries) and the server/live `CatchPanicLayer` responder
/// (`server::panic_response`).
///
/// Two load-bearing properties:
/// 1. **Total** — it runs in a panic-unwinding context; a panic of ITS OWN would
///    abort the process. Downcast falls back to `"panic"`; no unwrap/index.
/// 2. **Does NOT exit** — the raw message goes to the SERVER LOG only; the caller
///    decides the fate (the hook adds `process::exit(1)`; the HTTP layer returns a
///    500 carrying ONLY the errId, never the message — so a panic message that
///    happens to contain a secret / PII / internal path is never sent to a client).
pub fn classify_and_log_panic(payload: &(dyn std::any::Any + Send)) -> String {
    let msg = panic_payload_message(payload);
    // A runtime trip carries a typed [`RuntimeTrip`] payload: classify it by its
    // type, never by matching the message wording. Every other panic (a caught
    // foreign `&str`/`String`, an arithmetic overflow, an index out of bounds)
    // has no typed payload here, so it falls through to the message-based
    // `classify_panic` unchanged.
    let kind = runtime_trip(payload).map_or_else(|| classify_panic(&msg), RuntimeTrip::label);
    log_runtime_failure(kind, None, &msg)
}

/// Where a served request failed: its method and the route that served it.
///
/// Both are program-side facts, never request data: `method` is a routable
/// method's fixed spelling and `route` is the label of the route that served
/// it, built only from its parsed pattern.
#[cfg(feature = "encoding")]
#[derive(Clone, Debug)]
pub(crate) struct FailureSite {
    /// The request's method, one of the routable methods' spellings.
    pub method: &'static str,
    /// The route that served the request (`/users/:id`).
    pub route: crate::encoding::RouteLabel,
}

/// Where a served request failed; no value without the route parser, which
/// every served request needs.
#[cfg(not(feature = "encoding"))]
#[derive(Clone, Debug)]
pub(crate) enum FailureSite {}

impl FailureSite {
    /// The method and the rendered route label, as the failure line names them.
    #[cfg(feature = "encoding")]
    fn fields(&self) -> (&'static str, String) {
        (self.method, self.route.to_string())
    }

    /// The method and the rendered route label, as the failure line names them.
    #[cfg(not(feature = "encoding"))]
    const fn fields(&self) -> (&'static str, String) {
        match *self {}
    }
}

/// Longest scrubbed text, in bytes, one field of a runtime failure line holds.
pub(crate) const FAILURE_FIELD_MAX_BYTES: usize = 512;

/// Log one runtime failure to stderr under a fresh correlation id and return the id.
///
/// The single failure-log writer: a classified panic, a foreign FFI failure
/// and a failed `Server` handler all log through it, honouring
/// `IPE_LOG_FORMAT=json`. The line is for operators only; a caller answering a
/// client sends the returned id, never `message`. Total: no unwrap, index or
/// panic, since it runs while a panic unwinds.
pub(crate) fn log_runtime_failure(
    kind: &'static str,
    site: Option<&FailureSite>,
    message: &str,
) -> String {
    let err_id = short_err_id();
    let json = crate::env_registry::observe::LOG_FORMAT
        .raw()
        .is_ok_and(|v| v.eq_ignore_ascii_case("json"));
    crate::system::write_stderr_line(&failure_line(json, kind, &err_id, site, message));
    err_id
}

/// The one log line of a runtime failure, plain or JSON.
///
/// Every field is scrubbed and capped at [`FAILURE_FIELD_MAX_BYTES`] before it
/// is placed, so no field can forge a record, carry a terminal escape or grow
/// the line without bound; the JSON form escapes the same scrubbed text.
fn failure_line(
    json: bool,
    kind: &str,
    err_id: &str,
    site: Option<&FailureSite>,
    message: &str,
) -> String {
    let cap = |text: &str| crate::system::scrub_log_controls_capped(text, FAILURE_FIELD_MAX_BYTES);
    if json {
        let field = |text: &str| crate::telemetry::json_escape(&cap(text));
        let site = site.map_or_else(String::new, |at| {
            let (method, route) = at.fields();
            format!(
                ",\"method\":\"{}\",\"route\":\"{}\"",
                field(method),
                field(&route)
            )
        });
        format!(
            "{{\"level\":\"error\",\"kind\":\"{}\",\"errId\":\"{}\"{site},\"message\":\"{}\"}}",
            field(kind),
            field(err_id),
            field(message)
        )
    } else {
        let site = site.map_or_else(String::new, |at| {
            let (method, route) = at.fields();
            format!(" {} {}", cap(method), cap(&route))
        });
        format!(
            "[error] {} (ref {}){site}: {}",
            cap(kind),
            cap(err_id),
            cap(message)
        )
    }
}

/// The JSON body for a server `CatchPanicLayer` 500: classifies + logs the panic
/// SERVER-SIDE (errId) via `classify_and_log_panic`, then returns a body carrying
/// ONLY the errId — NEVER the panic message. The SINGLE source of the 500 body
/// shape, shared by Ipe.Http.Server and Ipe.Web (each wraps it in a 500 Response
/// at its own `CatchPanicLayer::custom` site). Axum-free, so it lives in the
/// always-compiled `core` — the generated project includes `server.rs` only for
/// Ipe.Http.Server apps, so a Web-only app can't reference a server-module fn.
///
/// SECURITY: `err_id` (8 lowercase-hex chars) is the ONLY value interpolated; the
/// rest is a fixed literal. A panic message (free-form, may carry secrets / PII /
/// paths) never reaches this body.
pub fn panic_500_body(payload: &(dyn std::any::Any + Send)) -> String {
    internal_error_body(&classify_and_log_panic(payload))
}

/// The JSON body of a 500 whose fault is already logged under `err_id`.
///
/// SECURITY: `err_id` is the only value interpolated.
#[must_use]
pub fn internal_error_body(err_id: &str) -> String {
    format!("{{\"error\":\"internal server error\",\"ref\":\"{err_id}\"}}")
}

/// Install the classifying panic hook. Idempotent in effect (re-installing just
/// replaces the hook). The first statement of every generated native and WASI
/// `fn main()`; server/live handlers additionally catch a panic per request
/// (`CatchPanicLayer`, so a handler panic returns a 500, not exit).
///
/// Before installing the hook it judges every registered operator variable
/// (`env_registry::startup_check`): each malformed one writes its refusal to
/// stderr, all of them in one run, and the program exits 1 before its first line.
///
/// **Design note — hook logs then RESUMES the unwind (never calls exit).** Calling
/// `process::exit(1)` from the hook would prevent `catch_unwind` anywhere in the
/// process from absorbing panics, which breaks two load-bearing mechanisms:
///
///   1. `tokio::task::spawn(...)` internally uses `catch_unwind` to turn a task
///      panic into a `JoinError`.  The async-FFI binding bodies use this to satisfy
///      C5 (foreign `async fn` panics → `IpeResult::Err`).
///
///   2. `block_on` polls the entry future on a thread started through
///      `std::thread::Builder::spawn`; its `.join()` catches a panicking entry
///      future at the OS-thread boundary and maps it to `IpeResult::Err`.
///
/// By resuming the unwind, both mechanisms can absorb the panic after the hook
/// has logged the classified error.  For a truly uncaught panic (nothing catches
/// it), the Rust runtime prints a backtrace and aborts/exits — still a clean
/// non-zero exit. The classified log line always fires first.
pub fn install_panic_classifier() {
    // The main thread carries the platform-default 8 MiB stack by convention; the
    // std-only and current-thread `block_on` entries poll on it, so record its
    // floor here — the one call every emitted `main()` already makes — giving the
    // recursion guard's red-zone probe a reference point on the main thread. A
    // shape that never installs the hook simply runs depth-only there.
    #[cfg(not(target_arch = "wasm32"))]
    record_stack_floor(RUNTIME_THREAD_STACK_SIZE);
    // A malformed operator variable refuses the program before its first line;
    // the values read once per process are fixed here.
    if let Err(refusals) = crate::env_registry::startup_check() {
        for refusal in &refusals {
            eprint_task_error(&refusal.to_string());
        }
        crate::system::exit_process(crate::system::ProcessStatus::FAILURE);
    }
    std::panic::set_hook(Box::new(|info| {
        // Log (classified, with errId) — diagnostic fires regardless of whether
        // the panic is subsequently caught by catch_unwind / tokio::task::spawn.
        // A trip a property example raises is that example's reported failure
        // (`test_catch_trip`), so it is not logged a second time.
        if trip_is_contained(info.payload()) {
            return;
        }
        let _ = classify_and_log_panic(info.payload());
        // Do NOT call process::exit — let the panic unwind propagate so that
        // catch_unwind callers (tokio task spawn, block_on thread join, async-FFI
        // wrappers) can absorb it and map it to a Ipê Err value.
    }));
}

/// Two-space gutter matching the CLI's own `GUTTER` constant (2 spaces).
/// Duplicated here because the runtime must not depend on `ipe-cli`; the
/// drift test in `install_style_drift.rs` asserts these agree.
const EPRINT_GUTTER: &str = "  ";

/// Format a task-error message as styled text. Each line is guttered; the first
/// line is prefixed with the failure glyph. ANSI colour is applied only when
/// `use_color` is true.
///
/// The message can carry untrusted text (a peer's error body, a decoded
/// field), so each line passes through
/// [`scrub_log_controls`](crate::system::scrub_log_controls): the only escape
/// codes that reach stderr are this function's own colour codes.
pub(crate) fn format_task_error(msg: &str, use_color: bool) -> String {
    use crate::system::scrub_log_controls;
    let (red, reset) = if use_color {
        ("\x1b[31m", "\x1b[0m")
    } else {
        ("", "")
    };
    let mut out = String::new();
    let mut lines = msg.lines();
    if let Some(first) = lines.next() {
        let first = scrub_log_controls(first);
        out.push_str(&format!("{EPRINT_GUTTER}{red}✗{reset} {first}\n"));
        for rest in lines {
            let rest = scrub_log_controls(rest);
            out.push_str(&format!("{EPRINT_GUTTER}  {rest}\n"));
        }
    }
    out
}

/// Print a task-error message to stderr, styled like the CLI: a red `✗` glyph
/// on the first line with a 2-space gutter, then each continuation line
/// indented by the same gutter. When stderr is not a terminal or
/// [`crate::color::no_color_requested`] holds, the glyph and gutter are still
/// printed but without ANSI colour codes.
///
/// Intended for the emitted app's `fn main` to replace the raw `{:?}` debug
/// print with a readable, consistently styled failure.
pub fn eprint_task_error(msg: &str) {
    use std::io::{IsTerminal as _, Write as _};
    let use_color = std::io::stderr().is_terminal() && !super::color::no_color_requested();
    let formatted = format_task_error(msg, use_color);
    let _ = std::io::stderr().write_all(formatted.as_bytes());
}

// The whole test module exercises the `IpeMaybe` serde round-trip (its
// `Serialize` derive + hand-written `Deserialize` visitor), so it compiles only
// when the `serde` feature is on. `cargo test --features serde` (or `json`) runs
// them; a `--no-default-features` test build has no serde impls to exercise.
#[cfg(all(test, feature = "serde"))]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Property-runner primitives.
    // -----------------------------------------------------------------------

    /// The base seed is the published FNV-1a 64 hash with the sign bit cleared.
    #[test]
    fn name_seed_matches_fnv1a_vectors() {
        assert_eq!(test_name_seed(String::new()), 0x4bf2_9ce4_8422_2325);
        assert_eq!(test_name_seed("a".to_owned()), 0x2f63_dc4c_8601_ec8c);
        assert_eq!(test_name_seed("foobar".to_owned()), 0x0594_4171_f739_67e8);
        assert_eq!(
            test_name_seed("a\u{e7}\u{e3}o \u{2713}".to_owned()),
            0x5d32_fe35_34bd_c0f2
        );
    }

    /// No name yields a negative seed, so a printed seed is a pasteable literal.
    #[test]
    fn name_seed_is_never_negative() {
        for name in ["", "a", "foobar", "base64 round-trips", "\u{1F600}"] {
            assert!(test_name_seed(name.to_owned()) >= 0, "{name:?}");
        }
    }

    /// A value the thunk returns passes through as `Ok`.
    #[test]
    fn catch_trip_returns_the_value() {
        let caught: IpeResult<crate::IpeError, i64> = test_catch_trip(|()| 7);
        assert!(matches!(caught, IpeResult::Ok(7)));
    }

    /// A trip the thunk raises comes back as that trip's typed error, and the
    /// thread is no longer marked as containing a trip.
    #[test]
    fn catch_trip_types_a_trip() {
        let fault = RuntimeTrip::IntOverflow { op: IntOp::Add };
        let caught: IpeResult<crate::IpeError, i64> = test_catch_trip(|()| trip(fault));
        let expected = fault.to_ipe_error();
        assert!(matches!(caught, IpeResult::Err(ref e) if *e == expected));
        assert!(!TRIP_CONTAINED.with(std::cell::Cell::get));
    }

    /// A nested catch restores the outer one's mark when it returns.
    #[test]
    fn catch_trip_restores_the_outer_mark() {
        let inner: IpeResult<crate::IpeError, bool> = test_catch_trip(|()| {
            let nested: IpeResult<crate::IpeError, i64> =
                test_catch_trip(|()| trip(RuntimeTrip::RecursionLimit));
            matches!(nested, IpeResult::Err(_)) && TRIP_CONTAINED.with(std::cell::Cell::get)
        });
        assert!(matches!(inner, IpeResult::Ok(true)));
        assert!(!TRIP_CONTAINED.with(std::cell::Cell::get));
    }

    // -----------------------------------------------------------------------
    // IpeMaybe<T> Deserialize regressions — pinned in-tree for every T.
    // -----------------------------------------------------------------------

    // --- IpeMaybe<i64> ---

    #[test]
    fn ipe_maybe_i64_tagged_just() {
        let v: IpeMaybe<i64> = serde_json::from_str(r#"{"Just":5}"#).unwrap();
        assert_eq!(v, IpeMaybe::Just(5_i64));
    }

    #[test]
    fn ipe_maybe_i64_bare_int_becomes_just() {
        let v: IpeMaybe<i64> = serde_json::from_str("5").unwrap();
        assert_eq!(v, IpeMaybe::Just(5_i64));
    }

    #[test]
    fn ipe_maybe_i64_nothing_string() {
        let v: IpeMaybe<i64> = serde_json::from_str(r#""Nothing""#).unwrap();
        assert_eq!(v, IpeMaybe::Nothing);
    }

    #[test]
    fn ipe_maybe_i64_null_becomes_nothing() {
        let v: IpeMaybe<i64> = serde_json::from_str("null").unwrap();
        assert_eq!(v, IpeMaybe::Nothing);
    }

    #[test]
    fn ipe_maybe_i64_round_trip() {
        let original = IpeMaybe::Just(42_i64);
        let json = serde_json::to_string(&original).unwrap();
        let decoded: IpeMaybe<i64> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);

        let nothing: IpeMaybe<i64> = IpeMaybe::Nothing;
        let json2 = serde_json::to_string(&nothing).unwrap();
        let decoded2: IpeMaybe<i64> = serde_json::from_str(&json2).unwrap();
        assert_eq!(decoded2, nothing);
    }

    // --- IpeMaybe<bool> ---

    #[test]
    fn ipe_maybe_bool_bare_true_becomes_just() {
        let v: IpeMaybe<bool> = serde_json::from_str("true").unwrap();
        assert_eq!(v, IpeMaybe::Just(true));
    }

    #[test]
    fn ipe_maybe_bool_tagged_just() {
        let v: IpeMaybe<bool> = serde_json::from_str(r#"{"Just":false}"#).unwrap();
        assert_eq!(v, IpeMaybe::Just(false));
    }

    #[test]
    fn ipe_maybe_bool_null_becomes_nothing() {
        let v: IpeMaybe<bool> = serde_json::from_str("null").unwrap();
        assert_eq!(v, IpeMaybe::Nothing);
    }

    // --- IpeMaybe<f64> ---

    #[test]
    fn ipe_maybe_f64_bare_float_becomes_just() {
        let v: IpeMaybe<f64> = serde_json::from_str("1.5").unwrap();
        assert_eq!(v, IpeMaybe::Just(1.5_f64));
    }

    #[test]
    fn ipe_maybe_f64_tagged_just() {
        let v: IpeMaybe<f64> = serde_json::from_str(r#"{"Just":2.5}"#).unwrap();
        assert_eq!(v, IpeMaybe::Just(2.5_f64));
    }

    #[test]
    fn ipe_maybe_f64_round_trip() {
        let original = IpeMaybe::Just(0.25_f64);
        let json = serde_json::to_string(&original).unwrap();
        let decoded: IpeMaybe<f64> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);
    }

    // --- IpeMaybe<SmallStruct> ---
    //
    // The guardian confirmed that a bare map `{...}` is REJECTED (Err), NOT
    // mis-decoded as Just(struct).  A bare object arrives via visit_map; the
    // visitor matches on the first key — if it is not "Just"/"Nothing" it
    // returns unknown_variant Err, which is the correct safe behaviour.

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct SmallPoint {
        x: i32,
        y: i32,
    }

    #[test]
    fn ipe_maybe_struct_tagged_just() {
        let v: IpeMaybe<SmallPoint> = serde_json::from_str(r#"{"Just":{"x":1,"y":2}}"#).unwrap();
        assert_eq!(v, IpeMaybe::Just(SmallPoint { x: 1, y: 2 }));
    }

    #[test]
    fn ipe_maybe_struct_bare_map_is_rejected_not_mis_just() {
        // A bare `{"x":1,"y":2}` must NOT decode as Just(SmallPoint{1,2}).
        // The visitor's map arm checks the first key: "x" is not "Just"/"Nothing"
        // → unknown_variant error.  Correct, safe behaviour confirmed by guardian.
        let result: Result<IpeMaybe<SmallPoint>, _> = serde_json::from_str(r#"{"x":1,"y":2}"#);
        assert!(
            result.is_err(),
            "bare struct map must not silently decode as Just"
        );
    }

    #[test]
    fn ipe_maybe_struct_null_becomes_nothing() {
        let v: IpeMaybe<SmallPoint> = serde_json::from_str("null").unwrap();
        assert_eq!(v, IpeMaybe::Nothing);
    }

    #[test]
    fn ipe_maybe_struct_round_trip() {
        let original = IpeMaybe::Just(SmallPoint { x: 10, y: 20 });
        let json = serde_json::to_string(&original).unwrap();
        let decoded: IpeMaybe<SmallPoint> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);
    }

    // --- IpeMaybe<Vec<i64>> ---

    #[test]
    fn ipe_maybe_vec_i64_tagged_just() {
        let v: IpeMaybe<Vec<i64>> = serde_json::from_str(r#"{"Just":[1,2,3]}"#).unwrap();
        assert_eq!(v, IpeMaybe::Just(vec![1_i64, 2, 3]));
    }

    #[test]
    fn ipe_maybe_vec_i64_null_becomes_nothing() {
        let v: IpeMaybe<Vec<i64>> = serde_json::from_str("null").unwrap();
        assert_eq!(v, IpeMaybe::Nothing);
    }

    #[test]
    fn ipe_maybe_vec_i64_round_trip() {
        let original = IpeMaybe::Just(vec![10_i64, 20, 30]);
        let json = serde_json::to_string(&original).unwrap();
        let decoded: IpeMaybe<Vec<i64>> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);
    }

    // --- IpeMaybe<IpeMaybe<i64>> (nested) ---

    #[test]
    fn ipe_maybe_nested_just_just() {
        // {"Just":{"Just":5}} → Just(Just(5))
        let v: IpeMaybe<IpeMaybe<i64>> = serde_json::from_str(r#"{"Just":{"Just":5}}"#).unwrap();
        assert_eq!(v, IpeMaybe::Just(IpeMaybe::Just(5_i64)));
    }

    #[test]
    fn ipe_maybe_nested_just_nothing() {
        // {"Just":"Nothing"} → Just(Nothing)
        let v: IpeMaybe<IpeMaybe<i64>> = serde_json::from_str(r#"{"Just":"Nothing"}"#).unwrap();
        assert_eq!(v, IpeMaybe::Just(IpeMaybe::Nothing));
    }

    #[test]
    fn ipe_maybe_nested_nothing() {
        let v: IpeMaybe<IpeMaybe<i64>> = serde_json::from_str(r#""Nothing""#).unwrap();
        assert_eq!(v, IpeMaybe::Nothing);
    }

    #[test]
    fn ipe_maybe_nested_null_becomes_nothing() {
        let v: IpeMaybe<IpeMaybe<i64>> = serde_json::from_str("null").unwrap();
        assert_eq!(v, IpeMaybe::Nothing);
    }

    #[test]
    fn ipe_maybe_nested_round_trip() {
        let original: IpeMaybe<IpeMaybe<i64>> = IpeMaybe::Just(IpeMaybe::Just(99_i64));
        let json = serde_json::to_string(&original).unwrap();
        let decoded: IpeMaybe<IpeMaybe<i64>> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);
    }

    // -----------------------------------------------------------------------
    // Existing panic-classifier tests
    // -----------------------------------------------------------------------

    #[test]
    fn classify_and_log_panic_returns_8hex_errid_and_never_panics() {
        // &str, String, and a non-string payload all yield an 8-hex errId — and
        // the call itself never panics (it runs in a panic-unwinding context).
        let s: &str = "divide by zero";
        let e1 = classify_and_log_panic(&s);
        let owned: String = "index out of bounds: the len is 0".to_string();
        let e2 = classify_and_log_panic(&owned);
        let other: i32 = 42; // non-string payload → "panic" fallback
        let e3 = classify_and_log_panic(&other);
        for id in [&e1, &e2, &e3] {
            assert_eq!(id.len(), 8, "errId not 8 chars: {id}");
            // The errId is the ONLY value interpolated into the HTTP 500 body, so
            // its charset MUST be [0-9a-f] — proving the body can carry nothing
            // attacker-influenced.
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "errId not lowercase hex: {id}"
            );
        }
    }

    /// Prove the refusal: an error ref is a random 32-bit draw, never a
    /// sub-second clock reading a client could read the server's time from.
    /// A nanosecond count stays below `0x3b9aca00`, so 64 ids that all do are
    /// a clock, not a draw (chance under 1e-40 for a uniform one).
    #[test]
    fn err_id_is_a_random_draw_not_a_clock_reading() {
        let ids: Vec<u32> = (0..64)
            .filter_map(|_| u32::from_str_radix(&short_err_id(), 16).ok())
            .collect();
        assert_eq!(ids.len(), 64, "every errId is 8 hex digits");
        assert!(
            ids.iter().any(|&id| id >= 1_000_000_000),
            "every errId is below 1e9, a sub-second clock: {ids:x?}"
        );
    }

    /// Prove the refusal: a failure message cannot forge a record, carry a
    /// terminal escape or grow the line past its cap, in either format.
    #[test]
    #[cfg(feature = "encoding")]
    #[allow(clippy::expect_used)] // test: the JSON line must parse
    fn failure_log_caps_and_escapes_message() {
        let message = format!(
            "\u{1b}[31m\u{202e}forged\n[error] Fake (ref 0)\r{}",
            "x".repeat(10 * 1024)
        );
        let route = crate::encoding::RouteLabel::of_server(
            &crate::encoding::ServerPattern::parse("/users/:id").expect("a valid pattern"),
        );
        let site = Some(FailureSite {
            method: "POST",
            route,
        });
        let plain = failure_line(false, "Unexpected", "1a2b3c4d", site.as_ref(), &message);
        let prefix = "[error] Unexpected (ref 1a2b3c4d) POST /users/:id: ";
        let Some(logged) = plain.strip_prefix(prefix) else {
            assert!(plain.starts_with(prefix), "{plain}");
            return;
        };
        assert!(
            logged.len() <= FAILURE_FIELD_MAX_BYTES + crate::system::SCRUB_TRUNCATED.len(),
            "{} bytes",
            logged.len()
        );
        assert!(logged.ends_with(crate::system::SCRUB_TRUNCATED), "{logged}");
        assert!(
            logged.starts_with("\\u{1b}[31m\\u{202e}forged\\n[error] Fake (ref 0)\\r"),
            "{logged}"
        );
        assert!(
            !plain.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{plain}"
        );
        let json = failure_line(true, "Unexpected", "1a2b3c4d", site.as_ref(), &message);
        assert!(!json.chars().any(char::is_control), "{json}");
        let value: serde_json::Value = serde_json::from_str(&json).expect("one JSON object");
        assert_eq!(
            value.get("message").and_then(serde_json::Value::as_str),
            Some(logged)
        );
        assert_eq!(
            value.get("route").and_then(serde_json::Value::as_str),
            Some("/users/:id")
        );
        let bare = failure_line(false, "Panic", "1a2b3c4d", None, "short");
        assert_eq!(bare, "[error] Panic (ref 1a2b3c4d): short");
    }

    /// Prove the refusal: a failure message of exactly 512 bytes is logged
    /// whole and one of 513 is cut to 512 and marked, in either format.
    #[test]
    #[allow(clippy::expect_used)] // test: the JSON line must parse
    fn failure_log_cap_holds_at_512_and_cuts_at_513() {
        assert_eq!(FAILURE_FIELD_MAX_BYTES, 512);
        let at_cap = "a".repeat(FAILURE_FIELD_MAX_BYTES);
        let past_cap = format!("{at_cap}b");
        let cut = format!("{at_cap}{}", crate::system::SCRUB_TRUNCATED);
        for (message, logged) in [(&at_cap, &at_cap), (&past_cap, &cut)] {
            assert_eq!(
                failure_line(false, "Unexpected", "1a2b3c4d", None, message),
                format!("[error] Unexpected (ref 1a2b3c4d): {logged}")
            );
            let json = failure_line(true, "Unexpected", "1a2b3c4d", None, message);
            let value: serde_json::Value = serde_json::from_str(&json).expect("one JSON object");
            assert_eq!(
                value.get("message").and_then(serde_json::Value::as_str),
                Some(logged.as_str())
            );
        }
    }

    /// Marks the re-exec child of [`panic_failure_line_is_capped_like_a_handler_failure`].
    const PANIC_LOG_CHILD: &str = "IPE_PANIC_FAILURE_LOG_CHILD";

    /// Prove the refusal: a classified panic logs through the same capped
    /// writer as a failed handler, so a 10 KiB panic message reaches stderr
    /// cut to 512 bytes and marked.
    #[test]
    #[allow(clippy::expect_used)] // test: the private test root holds the child's stderr file
    fn panic_failure_line_is_capped_like_a_handler_failure() {
        let message = "p".repeat(10 * 1024);
        if crate::system::read_env_var(PANIC_LOG_CHILD).is_ok() {
            let _ = classify_and_log_panic(&message);
            return;
        }
        let module = module_path!();
        let name = format!(
            "{}::panic_failure_line_is_capped_like_a_handler_failure",
            module.split_once("::").map_or(module, |(_, rest)| rest)
        );
        let path = crate::scratch_core::test_private_root()
            .join(format!("panic-failure-{}.log", std::process::id()));
        let file = std::fs::File::create(&path).expect("the stderr file opens");
        let rerun = e2e_support::rerun_this_test_exact(&name, |cmd| {
            cmd.arg("--test-threads=1")
                .env(PANIC_LOG_CHILD, "1")
                .env("IPE_LOG_FORMAT", "text")
                .stderr(file);
        });
        let text = std::fs::read_to_string(&path).expect("the stderr file reads");
        let _ = std::fs::remove_file(&path);
        assert!(rerun.is_ok(), "re-exec did not pass: {rerun:?}\n{text}");
        let failures: Vec<&str> = text
            .lines()
            .filter(|line| line.starts_with("[error] "))
            .collect();
        let [line] = failures.as_slice() else {
            assert_eq!(failures.len(), 1, "one failure line\n{text}");
            return;
        };
        let logged = line.split_once("): ").map_or("", |(_, rest)| rest);
        assert_eq!(
            logged,
            format!(
                "{}{}",
                "p".repeat(FAILURE_FIELD_MAX_BYTES),
                crate::system::SCRUB_TRUNCATED
            ),
            "{line}"
        );
    }

    #[test]
    fn classify_panic_maps_known_kinds() {
        assert_eq!(
            classify_panic("attempt to divide by zero"),
            "DivisionByZero"
        );
        assert_eq!(
            classify_panic("index out of bounds: the len is 3"),
            "IndexOutOfRange"
        );
        assert_eq!(
            classify_panic("attempt to add with overflow"),
            "ArithmeticOverflow"
        );
        assert_eq!(
            classify_panic("maximum recursion depth exceeded"),
            "RecursionLimit"
        );
        assert_eq!(classify_panic("something else entirely"), "Unexpected");
    }

    // The `RecursionLimit` arm is matched BEFORE the `"overflow"` arm and the trip
    // message omits "overflow", so a recursion trip can never misclassify as
    // `ArithmeticOverflow`, and a genuine overflow message is unaffected.
    #[test]
    fn recursion_trip_never_misclassifies_as_overflow() {
        assert_eq!(
            classify_panic("maximum recursion depth exceeded"),
            "RecursionLimit"
        );
        assert_eq!(
            classify_panic("attempt to multiply with overflow"),
            "ArithmeticOverflow"
        );
    }

    // The typed `RuntimeTrip` payload renders to the fixed human message and is
    // recognised regardless of any wording — the classification is type-driven,
    // not string-driven. A genuine overflow, carried only as a message string,
    // still classifies as `ArithmeticOverflow`, unaffected by the typed path.
    #[test]
    fn typed_recursion_payload_renders_fixed_message() {
        let payload: Box<dyn std::any::Any + Send> = Box::new(RuntimeTrip::RecursionLimit);
        assert_eq!(
            panic_payload_message(payload.as_ref()),
            "maximum recursion depth exceeded"
        );
        assert_eq!(
            RuntimeTrip::RECURSION_LIMIT_MESSAGE,
            "maximum recursion depth exceeded"
        );
        assert_eq!(
            RuntimeTrip::RecursionLimit.to_string(),
            "maximum recursion depth exceeded"
        );
        assert_eq!(RuntimeTrip::RecursionLimit.label(), "RecursionLimit");

        let overflow: Box<dyn std::any::Any + Send> = Box::new("attempt to multiply with overflow");
        assert!(runtime_trip(overflow.as_ref()).is_none());
        assert_eq!(
            classify_panic(&panic_payload_message(overflow.as_ref())),
            "ArithmeticOverflow"
        );
    }

    // An arithmetic trip carries its own label and message and converts to an
    // `InvalidInput` error, read back by type at every unwind boundary.
    #[test]
    fn arithmetic_trips_are_typed_invalid_input() -> Result<(), &'static str> {
        let trips = [
            (
                RuntimeTrip::IntOverflow { op: IntOp::Add },
                "IntOverflow",
                "Int overflow: the result of `+` is outside the 64-bit Int range",
            ),
            (
                RuntimeTrip::IntOverflow {
                    op: IntOp::FromFloat(FloatToIntOp::Round),
                },
                "IntOverflow",
                "Int overflow: the result of `round` is outside the 64-bit Int range",
            ),
            (
                RuntimeTrip::NonFiniteToInt {
                    op: FloatToIntOp::Floor,
                },
                "NonFiniteToInt",
                "`floor` of NaN or an infinity has no Int value",
            ),
            (
                RuntimeTrip::IntOverflow {
                    op: IntOp::DecimalToInt,
                },
                "IntOverflow",
                "Int overflow: the result of `Decimal.toInt` is outside the 64-bit Int range",
            ),
            (
                RuntimeTrip::IntOverflow {
                    op: IntOp::DecimalToMinor,
                },
                "IntOverflow",
                "Int overflow: the result of `Decimal.toMinor` is outside the 64-bit Int range",
            ),
        ];
        for (fault, label, message) in trips {
            if fault.label() != label || fault.message() != message {
                return Err("an arithmetic trip renders its own label and message");
            }
            let crate::IpeError::Error(kind, _) = fault.to_ipe_error();
            if kind != crate::IpeErrorKind::InvalidInput {
                return Err("an arithmetic trip converts to InvalidInput");
            }
            for boundary in [
                UnwindBoundary::Foreign("foreign call panicked"),
                UnwindBoundary::Task("async task panicked"),
            ] {
                let payload: Box<dyn std::any::Any + Send> = Box::new(fault);
                let err: crate::IpeError = ipe_error_from_unwind(boundary, payload);
                if err != fault.to_ipe_error() {
                    return Err("an arithmetic trip keeps its kind at every boundary");
                }
            }
        }
        Ok(())
    }

    // Every decimal refusal names its kernel, never an operand, and converts
    // to `InvalidInput` at every boundary.
    #[test]
    fn decimal_domain_trips_are_typed_invalid_input() -> Result<(), String> {
        for op in DecimalOp::ALL {
            let fault = RuntimeTrip::DecimalDomain { op };
            let message = fault.message();
            if fault.label() != "DecimalDomain"
                || !(message.starts_with("`Decimal.") || message.starts_with("`Money."))
            {
                return Err(format!("{op:?}: {message:?} does not name its kernel"));
            }
            let crate::IpeError::Error(kind, _) = fault.to_ipe_error();
            if kind != crate::IpeErrorKind::InvalidInput {
                return Err(format!("{op:?}: a decimal trip converts to InvalidInput"));
            }
            for boundary in [
                UnwindBoundary::Foreign("foreign call panicked"),
                UnwindBoundary::Task("async task panicked"),
            ] {
                let payload: Box<dyn std::any::Any + Send> = Box::new(fault);
                if ipe_error_from_unwind::<crate::IpeError>(boundary, payload)
                    != fault.to_ipe_error()
                {
                    return Err(format!("{op:?}: a decimal trip keeps its kind"));
                }
            }
        }
        Ok(())
    }

    // A calendar trip names its kernel and the kernel's one rule, never the
    // argument, and converts to `InvalidInput` at every boundary.
    #[test]
    fn time_domain_trips_are_typed_invalid_input() -> Result<(), String> {
        let month = "the month must be 1 to 12";
        let instant = "the instant lies outside the calendar years `Ipe.Time` renders";
        if TimeDomainCause::MonthOutsideYear.rule() != month
            || TimeDomainCause::InstantOutsideCalendar.rule() != instant
        {
            return Err("each calendar rule states its own text".to_owned());
        }
        for op in TimeOp::ALL {
            let (kernel, rule) = match op {
                TimeOp::DaysInMonth => ("`Time.daysInMonth`", month),
                TimeOp::TimeString => ("`Time.timeString`", instant),
                TimeOp::Format => ("`Time.format`", instant),
                TimeOp::FormatHttp => ("`Time.formatHTTP`", instant),
                TimeOp::FormatIso8601 => ("`Time.formatISO8601`", instant),
                TimeOp::FormatRfc3339 => ("`Time.formatRFC3339`", instant),
            };
            if op.cause().rule() != rule {
                return Err(format!("{op:?} refuses by {:?}, not {rule:?}", op.cause()));
            }
            let fault = RuntimeTrip::TimeDomain { op };
            let message = format!("{kernel}: {rule}");
            if fault.label() != "TimeDomain" || fault.message() != message {
                return Err(format!("{op:?}: {:?} is not {message:?}", fault.message()));
            }
            let crate::IpeError::Error(kind, _) = fault.to_ipe_error();
            if kind != crate::IpeErrorKind::InvalidInput {
                return Err(format!("{op:?}: a calendar trip converts to InvalidInput"));
            }
            for boundary in [
                UnwindBoundary::Foreign("foreign call panicked"),
                UnwindBoundary::Task("async task panicked"),
            ] {
                let payload: Box<dyn std::any::Any + Send> = Box::new(fault);
                if ipe_error_from_unwind::<crate::IpeError>(boundary, payload)
                    != fault.to_ipe_error()
                {
                    return Err(format!("{op:?}: a calendar trip keeps its kind"));
                }
            }
        }
        Ok(())
    }

    // An output-ceiling trip names its kernel, spells the kernel's ceiling
    // from the one table and converts to `LimitExceeded` at a boundary.
    #[test]
    fn output_ceiling_trips_are_typed_limit_exceeded() -> Result<(), &'static str> {
        for kernel in CeilingKernel::ALL {
            let name = match kernel {
                CeilingKernel::ListRepeat => "`List.repeat` ",
                CeilingKernel::ListRange => "`List.range` ",
                CeilingKernel::StringRepeat => "`String.repeat` ",
                CeilingKernel::StringPadLeft => "`String.padLeft` ",
                CeilingKernel::StringPadRight => "`String.padRight` ",
                CeilingKernel::StringPad => "`String.pad` ",
                CeilingKernel::MoneyAllocate => "`Money.allocate` ",
            };
            let fault = RuntimeTrip::OutputCeiling { kernel };
            let ceiling = format!(" {}-{} ceiling", kernel.ceiling(), kernel.unit());
            let message = fault.message();
            if fault.label() != "OutputCeiling"
                || !message.starts_with(name)
                || !message.contains(ceiling.as_str())
            {
                return Err("an output-ceiling trip names its kernel and its table ceiling");
            }
            let crate::IpeError::Error(kind, _) = fault.to_ipe_error();
            if kind != crate::IpeErrorKind::LimitExceeded {
                return Err("an output-ceiling trip converts to LimitExceeded");
            }
            let payload: Box<dyn std::any::Any + Send> = Box::new(fault);
            let err: crate::IpeError =
                ipe_error_from_unwind(UnwindBoundary::Task("async task panicked"), payload);
            if err != fault.to_ipe_error() {
                return Err("an output-ceiling trip keeps its kind at a boundary");
            }
        }
        Ok(())
    }

    /// The stdlib source of each kernel's doc, and the function it documents.
    const fn ceiling_doc_site(kernel: CeilingKernel) -> (&'static str, &'static str) {
        const LIST: &str = include_str!("../../../stdlib/Ipe/List.ipe");
        const STRING: &str = include_str!("../../../stdlib/Ipe/String.ipe");
        const MONEY: &str = include_str!("../../../stdlib/Ipe/Money.ipe");
        match kernel {
            CeilingKernel::ListRepeat => (LIST, "repeat"),
            CeilingKernel::ListRange => (LIST, "range"),
            CeilingKernel::StringRepeat => (STRING, "repeat"),
            CeilingKernel::StringPadLeft => (STRING, "padLeft"),
            CeilingKernel::StringPadRight => (STRING, "padRight"),
            CeilingKernel::StringPad => (STRING, "pad"),
            CeilingKernel::MoneyAllocate => (MONEY, "allocate"),
        }
    }

    /// The long numbers `text` spells: digit runs of six or more digits.
    fn long_numbers(text: &str) -> Vec<&str> {
        text.split(|c: char| !c.is_ascii_digit())
            .filter(|run| run.len() >= 6)
            .collect()
    }

    /// Whether `text` spells `ceiling` and every other long number it spells
    /// is one of `known`.
    fn spells_ceiling(text: &str, ceiling: usize, known: &[usize]) -> bool {
        let numbers = long_numbers(text);
        let want = ceiling.to_string();
        numbers.contains(&want.as_str())
            && numbers
                .iter()
                .all(|n| known.iter().any(|k| k.to_string() == *n))
    }

    // Every kernel's stdlib doc spells its ceiling from the one table and no
    // other long number; its `docs/divergences-from-elm.md` section spells it
    // too, beside no number outside the table.
    #[test]
    fn ceiling_docs_spell_the_table_ceiling() -> Result<(), String> {
        const DIVERGENCES: &str = include_str!("../../../../docs/divergences-from-elm.md");
        let table: Vec<usize> = CeilingKernel::ALL.iter().map(|k| k.ceiling()).collect();
        for kernel in CeilingKernel::ALL {
            let ceiling = kernel.ceiling();
            let (source, function) = ceiling_doc_site(kernel);
            let signature = format!("\n{function} : ");
            let doc = source
                .find(&signature)
                .and_then(|at| source.get(..at))
                .and_then(|before| before.rfind("{-|").and_then(|open| before.get(open..)))
                .ok_or_else(|| format!("{kernel:?}: no doc block above `{function} :`"))?;
            if !spells_ceiling(doc, ceiling, &[ceiling]) {
                return Err(format!(
                    "{kernel:?}: the `{function}` doc must spell {ceiling} and no other long number"
                ));
            }
            let name = RuntimeTrip::OutputCeiling { kernel }
                .message()
                .split('`')
                .nth(1)
                .ok_or_else(|| format!("{kernel:?}: the trip message names no kernel"))?;
            let section = DIVERGENCES
                .split("\n## ")
                .find(|section| {
                    [format!("`{name}`"), format!("`{name} ")]
                        .iter()
                        .any(|spelled| section.contains(spelled.as_str()))
                })
                .ok_or_else(|| format!("{kernel:?}: no divergences section names `{name}`"))?;
            if !spells_ceiling(section, ceiling, &table) {
                return Err(format!(
                    "{kernel:?}: the divergences section for `{name}` must spell {ceiling} \
                     and no number outside the table"
                ));
            }
        }
        Ok(())
    }

    // The doc pin goes red on a stale, foreign or missing number.
    #[test]
    fn a_stale_ceiling_doc_is_refused() {
        let at = 16_000_000;
        assert!(spells_ceiling("more than 16000000 characters", at, &[at]));
        assert!(!spells_ceiling("more than 16000001 characters", at, &[at]));
        assert!(!spells_ceiling(
            "more than 16000000, was 8000000",
            at,
            &[at]
        ));
        assert!(!spells_ceiling("no number at all", at, &[at]));
    }

    // [B8] The Ipê-visible message NEVER contains the foreign error's Debug detail
    // (which can carry a bearer token / API key / URL from a transport error). It
    // is a fixed generic message + a correlation id only.
    #[derive(Debug)]
    struct SecretBearingError {
        #[allow(dead_code)]
        bearer: &'static str,
    }

    #[test]
    fn foreign_error_redacts_secret_from_ipe_message() {
        let e = SecretBearingError {
            bearer: "Bearer sk_live_SUPERSECRET_KEY",
        };
        let crate::IpeError::Error(kind, info) = ipe_error_from_foreign(e);
        assert_eq!(kind, crate::IpeErrorKind::Ffi);
        let msg = info.message;
        assert!(
            !msg.contains("SUPERSECRET") && !msg.contains("Bearer") && !msg.contains("bearer"),
            "the foreign Debug detail (with the bearer token) must NOT reach the Ipe-visible \
             message — got: {msg:?}"
        );
        assert!(
            msg.starts_with("external operation failed (ref ") && msg.ends_with(')'),
            "the Ipe-visible message must be the fixed generic message + correlation id — \
             got: {msg:?}"
        );
        // The 8-hex correlation id is present between the fixed prefix and `)`.
        let id = msg
            .trim_start_matches("external operation failed (ref ")
            .trim_end_matches(')');
        assert_eq!(id.len(), 8, "correlation id is 8 hex chars — got: {id:?}");
        assert!(
            id.chars().all(|c| c.is_ascii_hexdigit()),
            "id must be hex — got: {id:?}"
        );
    }

    #[test]
    fn panic_payload_redacts_secret_from_ipe_message() {
        // A foreign panic message is foreign-controlled free text — it must be
        // funnel-redacted exactly like a foreign error's Debug.
        let payload: Box<dyn std::any::Any + Send> =
            Box::new("token=sk_live_SUPERSECRET_KEY".to_string());
        let crate::IpeError::Error(kind, info) =
            ipe_error_from_panic("foreign call panicked", payload);
        assert_eq!(kind, crate::IpeErrorKind::Ffi);
        let msg = info.message;
        assert!(
            !msg.contains("SUPERSECRET") && !msg.contains("token"),
            "the panic payload must NOT reach the Ipe-visible message — got: {msg:?}"
        );
        assert!(
            msg.starts_with("foreign call panicked (ref ") && msg.ends_with(')'),
            "the Ipe-visible message is the emitter-owned context + correlation id — got: {msg:?}"
        );
        let id = msg
            .trim_start_matches("foreign call panicked (ref ")
            .trim_end_matches(')');
        assert_eq!(id.len(), 8, "correlation id is 8 hex chars — got: {id:?}");
        assert!(
            id.chars().all(|c| c.is_ascii_hexdigit()),
            "id must be hex — got: {id:?}"
        );
    }

    // A foreign failure reaches the program under `ErrorKind.Ffi`, never the
    // unclassified `Unexpected` a bare-`String` bridge would give it.
    #[test]
    fn foreign_error_is_ffi_kind() {
        let err: crate::IpeError = ipe_error_from_foreign("connection reset");
        assert_eq!(crate::ipe_error_kind(err), crate::IpeErrorKind::Ffi);
        let shown: String = ipe_error_from_foreign("connection reset");
        assert!(
            shown.starts_with("Ffi: external operation failed (ref "),
            "a bare String sink keeps the kinded Error.toString text — got: {shown:?}"
        );
    }

    #[test]
    fn foreign_panic_is_ffi_kind() {
        let payload: Box<dyn std::any::Any + Send> = Box::new("boom");
        let err: crate::IpeError = ipe_error_from_panic("foreign call panicked", payload);
        assert_eq!(crate::ipe_error_kind(err), crate::IpeErrorKind::Ffi);
        let payload: Box<dyn std::any::Any + Send> = Box::new("boom");
        let shown: String = ipe_error_from_panic("foreign call panicked", payload);
        assert!(
            shown.starts_with("Ffi: foreign call panicked (ref "),
            "a bare String sink keeps the kinded Error.toString text — got: {shown:?}"
        );
    }

    // A runtime trip keeps its typed kind and its fixed message at every
    // boundary, the foreign-call funnel included: it is never relabelled `Ffi`
    // or `Unexpected` and never redacted behind a correlation id.
    #[test]
    fn runtime_trip_keeps_its_kind_at_every_boundary() {
        for boundary in [
            UnwindBoundary::Foreign("foreign call panicked"),
            UnwindBoundary::Task("async task panicked"),
        ] {
            let payload: Box<dyn std::any::Any + Send> = Box::new(RuntimeTrip::RecursionLimit);
            let crate::IpeError::Error(kind, info) = ipe_error_from_unwind(boundary, payload);
            assert_eq!(kind, crate::IpeErrorKind::LimitExceeded, "at {boundary:?}");
            assert_eq!(info.message, "maximum recursion depth exceeded");
        }
        let payload: Box<dyn std::any::Any + Send> = Box::new(RuntimeTrip::RecursionLimit);
        let err: crate::IpeError = ipe_error_from_panic("foreign call panicked", payload);
        assert_eq!(err, RuntimeTrip::RecursionLimit.to_ipe_error());
        let payload: Box<dyn std::any::Any + Send> = Box::new(RuntimeTrip::RecursionLimit);
        let shown: String = ipe_error_from_unwind(UnwindBoundary::Task("t"), payload);
        assert!(
            shown.contains("maximum recursion depth exceeded") && !shown.contains("(ref "),
            "a bare String sink keeps the trip's own text — got: {shown:?}"
        );
    }

    // A foreign payload is never mistaken for a trip: one that merely carries
    // the trip's wording stays redacted under the boundary's own kind, so a
    // foreign panic can neither forge `LimitExceeded` nor leak its text.
    #[test]
    fn foreign_payload_still_redacted() {
        for (boundary, expected) in [
            (
                UnwindBoundary::Foreign("foreign call panicked"),
                crate::IpeErrorKind::Ffi,
            ),
            (
                UnwindBoundary::Task("async task panicked"),
                crate::IpeErrorKind::Unexpected,
            ),
        ] {
            let payload: Box<dyn std::any::Any + Send> =
                Box::new("maximum recursion depth exceeded sk_live_SECRET".to_string());
            let crate::IpeError::Error(kind, info) = ipe_error_from_unwind(boundary, payload);
            assert_eq!(kind, expected, "at {boundary:?}");
            assert!(
                !info.message.contains("SECRET") && !info.message.contains("recursion"),
                "the payload text must not reach Ipê — got: {:?}",
                info.message
            );
            assert!(
                info.message.contains("panicked (ref "),
                "the context plus correlation id stands in for the payload — got: {:?}",
                info.message
            );
        }
    }

    // A catch site that owns its panic hands a foreign payload back and resumes
    // a trip, so the trip reaches the entry boundary still typed.
    #[test]
    fn resume_runtime_trip_resumes_only_trips() {
        let foreign: Box<dyn std::any::Any + Send> = Box::new("comparator");
        let back = resume_runtime_trip(foreign);
        assert_eq!(back.downcast_ref::<&str>(), Some(&"comparator"));
        let resumed =
            std::panic::catch_unwind(|| resume_runtime_trip(Box::new(RuntimeTrip::RecursionLimit)));
        assert!(resumed.is_err(), "a trip payload must resume unwinding");
        let Err(payload) = resumed else { return };
        assert_eq!(
            runtime_trip(payload.as_ref()),
            Some(RuntimeTrip::RecursionLimit)
        );
    }

    // A closure adapter tells the runtime's own trip from a foreign panic, so
    // a trip is never answered as a foreign `None`.
    #[test]
    fn closure_unwind_separates_a_trip_from_a_foreign_payload() {
        let Err(payload) = std::panic::catch_unwind(|| trip(RuntimeTrip::RecursionLimit));
        assert!(matches!(
            closure_unwind(payload),
            ClosureUnwind::Trip(RuntimeTrip::RecursionLimit)
        ));
        let foreign: Box<dyn std::any::Any + Send> = Box::new("x");
        let classified = closure_unwind(foreign);
        assert!(
            matches!(&classified, ClosureUnwind::Foreign(p) if p.downcast_ref::<&str>() == Some(&"x")),
            "a foreign payload stays foreign and intact: {classified:?}"
        );
    }

    // A wrong-length list handed to a fixed-size foreign parameter is the
    // caller's input, so it is `InvalidInput`, never `Unexpected`.
    #[test]
    fn array_length_mismatch_is_invalid_input_kind() {
        let bytes: IpeResult<crate::IpeError, [u8; 2]> = to_u8_array(&[1, 2, 3]);
        assert!(
            matches!(
                &bytes,
                IpeResult::Err(crate::IpeError::Error(crate::IpeErrorKind::InvalidInput, _))
            ),
            "got: {bytes:?}"
        );
        let items: IpeResult<crate::IpeError, [i64; 2]> = to_array(&[1_i64]);
        assert!(
            matches!(
                &items,
                IpeResult::Err(crate::IpeError::Error(crate::IpeErrorKind::InvalidInput, _))
            ),
            "got: {items:?}"
        );
        let exact: IpeResult<crate::IpeError, [i64; 2]> = to_array(&[1_i64, 2]);
        assert!(
            matches!(exact, IpeResult::Ok([1, 2])),
            "an exact length converts"
        );
    }

    #[test]
    fn a_panicking_payload_drop_is_contained() {
        // A foreign panic payload can be an arbitrary type whose Drop panics;
        // disposing of it inside the funnel must not re-open the boundary the
        // wrapper just closed.
        struct PanicsOnDrop;
        impl Drop for PanicsOnDrop {
            fn drop(&mut self) {
                // Only the funnel's guarded drop may run this.
                if !std::thread::panicking() {
                    panic!("drop bomb");
                }
            }
        }
        let payload: Box<dyn std::any::Any + Send> = Box::new(PanicsOnDrop);
        let id = note_foreign_panic("foreign call panicked", payload);
        assert_eq!(id.len(), 8, "the funnel survives a panicking payload Drop");
    }

    #[test]
    fn non_string_panic_payload_falls_back_to_fixed_message() {
        let payload: Box<dyn std::any::Any + Send> = Box::new(42_u32);
        let crate::IpeError::Error(_, info) =
            ipe_error_from_panic("foreign closure panicked", payload);
        let msg = info.message;
        assert!(
            msg.starts_with("foreign closure panicked (ref "),
            "a non-string payload still yields the generic context message — got: {msg:?}"
        );
    }

    // ── Result ↔ Maybe bridges — Elm-matching semantics ───────────────────

    #[test]
    fn result_to_maybe_matches_elm() {
        // Elm: toMaybe (Ok 5) == Just 5; toMaybe (Err e) == Nothing.
        let ok: IpeResult<String, i64> = IpeResult::Ok(5);
        assert_eq!(ipe_result_to_maybe(ok), IpeMaybe::Just(5));
        let err: IpeResult<String, i64> = IpeResult::Err("boom".to_string());
        assert_eq!(ipe_result_to_maybe(err), IpeMaybe::Nothing);
    }

    #[test]
    fn result_from_maybe_matches_elm() {
        // Elm: fromMaybe e (Just v) == Ok v; fromMaybe e Nothing == Err e.
        let just: IpeResult<String, i64> =
            ipe_result_from_maybe("missing".to_string(), IpeMaybe::Just(9));
        assert_eq!(just, IpeResult::Ok(9));
        let nothing: IpeResult<String, i64> =
            ipe_result_from_maybe("missing".to_string(), IpeMaybe::Nothing);
        assert_eq!(nothing, IpeResult::Err("missing".to_string()));
    }
}

// The recursion-guard tests need no serde impls, so they live in their own
// always-on module. Each depth-sensitive test runs on a dedicated thread so the
// thread-local depth counter and stack floor start clean and never race another
// test on the process's threads.
#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod recursion_guard_tests {
    use super::*;
    use crate::env_registry::telemetry::recursion_ceiling;

    // Every malformed `IPE_RECURSION_LIMIT` (zero and padding included) is a
    // refusal naming the variable, never the default; absent is the default and
    // a positive decimal is taken verbatim.
    #[test]
    fn recursion_ceiling_refuses_malformed() {
        use std::env::VarError;
        let refused = |raw: Result<String, VarError>| {
            let shown = format!("{raw:?}");
            let outcome = settle_recursion_limit(raw);
            assert!(
                outcome
                    .as_ref()
                    .is_err_and(|r| r.name() == "IPE_RECURSION_LIMIT"
                        && r.to_string().starts_with("IPE_RECURSION_LIMIT")),
                "{shown} must be refused naming the variable, got {outcome:?}"
            );
        };
        for raw in [
            "",
            "abc",
            "garbage",
            "0",
            "-5",
            " 42",
            "  42  ",
            "16MiB",
            "18446744073709551616",
        ] {
            refused(Ok(raw.to_owned()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            refused(Err(VarError::NotUnicode(std::ffi::OsString::from_vec(
                vec![b'1', 0xFF],
            ))));
        }
        assert_eq!(settle_recursion_limit(Ok("1".to_owned())), Ok(1));
        assert_eq!(
            settle_recursion_limit(Err(VarError::NotPresent)),
            Ok(DEFAULT_RECURSION_LIMIT)
        );
        crate::system::assert_env_ceiling_contract(RECURSION_CEILING);
    }

    // The wasm32 bound is a parameter of the ceiling, so the refusal of a raised
    // limit is proven on every target.
    #[test]
    fn wasm_recursion_bound_refuses_a_raised_limit() {
        let bounded = recursion_ceiling(Some(WASM_RECURSION_BOUND));
        assert_eq!(WASM_RECURSION_BOUND, 10_000);
        let limit = |raw: &str| bounded.parse_as::<usize>(Ok(raw.to_owned()));
        assert_eq!(limit("1"), Ok(1));
        assert_eq!(limit("10000"), Ok(DEFAULT_RECURSION_LIMIT));
        for raw in ["10001", "20000", "18446744073709551615"] {
            let outcome = limit(raw);
            assert!(
                outcome
                    .as_ref()
                    .is_err_and(|r| r.name() == "IPE_RECURSION_LIMIT"
                        && r.to_string().starts_with("IPE_RECURSION_LIMIT")),
                "{raw} must be refused naming the variable, got {outcome:?}"
            );
        }
        assert_eq!(
            bounded.parse_as::<usize>(Err(std::env::VarError::NotPresent)),
            Ok(DEFAULT_RECURSION_LIMIT)
        );
        crate::system::assert_env_ceiling_contract(bounded);
        assert_eq!(recursion_ceiling(None).max_value(), u64::MAX);
    }

    // The runtime's unit tests run no startup check, so the budget is the
    // default and the environment is never read for it.
    #[test]
    fn recursion_limit_without_startup_is_default() {
        assert_eq!(recursion_limit(), DEFAULT_RECURSION_LIMIT);
    }

    // A balanced enter/leave returns the depth counter to where it started, and a
    // guard held across a nested guard sees a strictly deeper level.
    #[test]
    fn raii_decrement_balances_on_normal_return() {
        std::thread::Builder::new()
            .stack_size(RUNTIME_THREAD_STACK_SIZE)
            .spawn(|| {
                assert_eq!(recursion_depth_for_test(), 0);
                {
                    let _outer = recursion_guard();
                    assert_eq!(recursion_depth_for_test(), 1);
                    {
                        let _inner = recursion_guard();
                        assert_eq!(recursion_depth_for_test(), 2);
                    }
                    assert_eq!(recursion_depth_for_test(), 1);
                }
                assert_eq!(recursion_depth_for_test(), 0);
            })
            .expect("spawn test thread")
            .join()
            .expect("test thread panicked");
    }

    // The RAII decrement fires as the stack unwinds through a caught panic, so the
    // depth counter returns to zero even when a guarded call chain is torn down by
    // an unwind rather than a normal return.
    #[test]
    fn raii_decrement_balances_across_caught_unwind() {
        std::thread::Builder::new()
            .stack_size(RUNTIME_THREAD_STACK_SIZE)
            .spawn(|| {
                let r = std::panic::catch_unwind(|| {
                    let _g0 = recursion_guard();
                    let _g1 = recursion_guard();
                    let _g2 = recursion_guard();
                    assert_eq!(recursion_depth_for_test(), 3);
                    panic!("unwind through three guards");
                });
                assert!(r.is_err(), "the deliberate panic must propagate");
                assert_eq!(
                    recursion_depth_for_test(),
                    0,
                    "every guard's drop must restore its decrement across the unwind"
                );
            })
            .expect("spawn test thread")
            .join()
            .expect("test thread panicked");
    }

    // Unbounded recursion trips at the depth budget with the fixed message — a
    // clean, catchable panic, never a process abort. Driven with the real default
    // limit so the test pins the shipped budget.
    #[test]
    fn depth_budget_trips_with_fixed_message() {
        // Unbounded by construction — the guard, not a base case, is what stops it.
        #[allow(unconditional_recursion)]
        fn recurse() {
            let _g = recursion_guard();
            recurse();
        }
        // A stack large enough to hold DEFAULT_RECURSION_LIMIT guarded frames so
        // the DEPTH budget — not a native overflow — is what trips. No floor is
        // recorded on this thread, so the probe is inert (depth-only).
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(|| {
                let r = std::panic::catch_unwind(recurse);
                let payload = r.expect_err("unbounded recursion must trip the guard");
                // The trip carries the TYPED `RuntimeTrip` payload, not a string.
                assert!(
                    runtime_trip(payload.as_ref()) == Some(RuntimeTrip::RecursionLimit),
                    "the trip must panic with the typed RuntimeTrip payload"
                );
                // The human message the classifier renders stays byte-identical.
                assert_eq!(
                    panic_payload_message(payload.as_ref()),
                    "maximum recursion depth exceeded"
                );
                assert_eq!(
                    recursion_depth_for_test(),
                    0,
                    "the counter must unwind back to zero after the trip"
                );
            })
            .expect("spawn test thread")
            .join()
            .expect("test thread panicked");
    }

    // A correct bounded recursion well under the limit never trips — the guard is
    // invisible to working programs.
    #[test]
    fn bounded_recursion_under_limit_does_not_trip() {
        fn sum_to(n: u64) -> u64 {
            let _g = recursion_guard();
            if n == 0 { 0 } else { n + sum_to(n - 1) }
        }
        std::thread::Builder::new()
            .stack_size(RUNTIME_THREAD_STACK_SIZE)
            .spawn(|| {
                assert_eq!(sum_to(1_000), 500_500);
                assert_eq!(recursion_depth_for_test(), 0);
            })
            .expect("spawn test thread")
            .join()
            .expect("test thread panicked");
    }

    // On a deliberately small stack WITH a recorded floor, the red-zone probe
    // trips before the depth budget: a runaway recursion on a small stack fails
    // via the remaining-stack backstop, not a native overflow, and well below
    // DEFAULT_RECURSION_LIMIT frames.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn red_zone_probe_trips_below_depth_limit_on_small_stack() {
        // 512 KiB: above the 256 KiB red zone (so a floor can be recorded with
        // headroom), but far too small to hold 10 000 frames — the probe must
        // trip first.
        let small_stack = 512 * 1024;
        std::thread::Builder::new()
            .stack_size(small_stack)
            .spawn(move || {
                record_stack_floor(small_stack);
                assert!(stack_floor_for_test().is_some(), "floor must be recorded");
                // Unbounded by construction — the red-zone probe, not a base case,
                // is what stops it on this deliberately small stack.
                #[allow(unconditional_recursion)]
                fn recurse() -> usize {
                    let _g = recursion_guard();
                    // A non-trivial local array grows the frame so the probe is
                    // exercised well before 10 000 depth.
                    let pad = [0u8; 256];
                    std::hint::black_box(&pad);
                    recurse() + usize::from(pad[0])
                }
                let r = std::panic::catch_unwind(recurse);
                let payload = r.expect_err("small stack must trip the guard, not overflow");
                assert!(
                    runtime_trip(payload.as_ref()) == Some(RuntimeTrip::RecursionLimit),
                    "the red-zone trip must panic with the typed RuntimeTrip payload"
                );
                assert_eq!(
                    panic_payload_message(payload.as_ref()),
                    "maximum recursion depth exceeded"
                );
                assert!(
                    recursion_depth_for_test() < DEFAULT_RECURSION_LIMIT,
                    "the probe must trip BELOW the depth budget on a small stack; \
                     tripped at depth {}",
                    recursion_depth_for_test()
                );
            })
            .expect("spawn test thread")
            .join()
            .expect("test thread panicked");
    }

    // A thread whose floor was never recorded runs depth-only: the probe is inert
    // (fail-safe, never a false trip), so a shallow guarded call always succeeds.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn floorless_thread_runs_depth_only() {
        std::thread::Builder::new()
            .stack_size(RUNTIME_THREAD_STACK_SIZE)
            .spawn(|| {
                assert!(
                    stack_floor_for_test().is_none(),
                    "a fresh thread has no recorded floor"
                );
                // Shallow guarded calls must succeed with no floor present.
                let _g0 = recursion_guard();
                let _g1 = recursion_guard();
                assert_eq!(recursion_depth_for_test(), 2);
            })
            .expect("spawn test thread")
            .join()
            .expect("test thread panicked");
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod eprint_tests {
    use super::*;

    /// In plain (no-colour) mode the first line is guttered with a ✗ glyph and
    /// continuation lines get the matching indent, with no ANSI escapes.
    #[test]
    fn eprint_task_error_plain_single_line() {
        let out = format_task_error("something went wrong", false);
        assert_eq!(out, "  ✗ something went wrong\n");
        assert!(!out.contains('\x1b'), "no ANSI in plain mode");
    }

    #[test]
    fn eprint_task_error_plain_multi_line() {
        let msg = "port 8000 is already in use.\nSet a different port.";
        let out = format_task_error(msg, false);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].starts_with("  ✗ "),
            "first line has gutter + glyph"
        );
        assert!(
            lines[1].starts_with("    "),
            "continuation line is indented"
        );
        assert!(!out.contains('\x1b'), "no ANSI in plain mode");
    }

    #[test]
    fn eprint_task_error_colour_mode_has_ansi() {
        let out = format_task_error("error", true);
        assert!(out.contains('\x1b'), "colour mode carries ANSI escapes");
        assert!(out.contains("✗"), "failure glyph present");
    }

    #[test]
    fn eprint_task_error_empty_message_produces_no_output() {
        let out = format_task_error("", false);
        assert!(out.is_empty(), "empty message → no output");
    }

    /// Untrusted control text in the message cannot drive the terminal or
    /// forge a line: ESC, a bare CR, U+2028, and bidi controls are escaped on
    /// every line, while the gutter, glyph, and line split stay intact.
    #[test]
    fn eprint_task_error_scrubs_controls_in_every_line() {
        let msg = "bad \x1b[2Jpeer\rforged\u{2028}x\nnext \u{202e}rev\u{2066}\x07";
        let out = format_task_error(msg, false);
        assert_eq!(
            out,
            "  ✗ bad \\u{1b}[2Jpeer\\rforged\\u{2028}x\n    next \\u{202e}rev\\u{2066}\\u{7}\n"
        );
        assert!(!out.contains('\x1b'), "no escape survives in plain mode");
    }

    /// In colour mode the only escapes are the glyph's own red/reset pair.
    #[test]
    fn eprint_task_error_colour_mode_keeps_only_its_own_escapes() {
        let out = format_task_error("\x1b[31mfake\x1b[0m", true);
        assert_eq!(out, "  \x1b[31m✗\x1b[0m \\u{1b}[31mfake\\u{1b}[0m\n");
    }
}
