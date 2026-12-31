//! `IpeStringify` — the total Ipê value stringifier — and `IpeInterpolate`,
//! the closed scalar renderer behind `{{expr}}` interpolation and `Log.*With`.
//!
//! `IpeInterpolate` is sealed and implemented for exactly the five interpolable
//! scalars ([`INTERPOLABLE_IPE_TYPES`]); no record, ADT, container or opaque
//! runtime type can reach an interpolation or a log attribute, so neither path
//! has a `Debug` fallback.
//!
//! `IpeStringify` backs `Basics.errorToString` (and `Ipe.Test.debugShow`, which
//! is just `errorToString v`). A value becomes text through this trait only:
//! there is no fallback to `Debug`, so a type with no impl cannot be shown and
//! the compiler refuses the program before the Rust build.
//!
//! Every lowered type leaf has exactly one [`ShowPolicy`], declared by the one
//! `show_row!` invocation that writes its impl, in the module that owns the
//! type. [`SHOWN_RUNTIME_TYPES`] lists every leaf in the compiler's leaf order;
//! the build asserts it equal to the compiler's leaf table (`ipe-cli`), each
//! `show_row!` asserts its leaf and policy are listed, and `tests/show_rows.rs`
//! pins every listed leaf to the runtime type that renders it. Carriers
//! (`Vec`, `HashMap`, `BTreeSet`, tuples, `IpeMaybe`, `IpeResult`, references,
//! boxes) are structural impls in this module.
//!
//! Every rendering is the shown [`View`] except `Debug.log` in a dev-posture
//! build, which renders the dev view: each `Redacted` row states, in its
//! `show_row!`, whether the dev view reveals its contents (`Reveal`, through a
//! dev rendering written beside the shown one) or keeps the marker
//! (`Withhold`, for a secret, a key or a credential). The dev view is a
//! [`View::Dev`] carrying a [`DevToken`] only this module builds, and it
//! exists in no release build.
//!
//! Why a trait, not `Debug`: `Debug` writes Rust syntax, not Ipê, and prints
//! every field of a runtime struct, secrets included.
//!
//! Totality contract: `ipe_show` NEVER panics — no `unwrap`/`expect`/indexing.
//!
//! Rendering conventions (a value reads as the Ipê that writes it):
//! - String, Char: the text itself on its own (`hi`); the quoted literal
//!   inside another value (`[ "hi" ]`, `Just 'c'`)
//! - Numbers/Bool: Display
//! - Unit: `()`
//! - List: `[ 1, 2, 3 ]`, empty `[]`
//! - Set: `Set.fromList [ 1, 2 ]`, elements ascending
//! - Dict: `Dict.fromList [ ( "a", 1 ) ]`, keys ascending
//! - Tuple: `( 1, "a" )`
//! - Record: `{ a = 1, b = 2 }`, fields by name
//! - Constructor: `Just 1`; an argument that is itself an application or a
//!   negative number is parenthesised (`Just (Just 1)`, `Just (-1)`)
//! - `Redacted` leaves: `<redacted>`; `Bytes`: `<N bytes>`
//! - `Internals` leaves: `<Module.Type>`

use crate::core::{IpeMaybe, IpeResult};
use std::collections::{BTreeSet, HashMap};

/// Total Ipê stringifier, infallible and panic-free.
///
/// `ipe_show` is the shown view, the one every implicit rendering uses.
/// `ipe_render` renders a chosen [`View`]; its provided body ignores the view
/// and renders the shown form, so a type that states no dev view is never
/// revealed.
///
/// A type with only a `Debug` impl has no rendering:
///
/// ```compile_fail
/// use ipe_runtime_rust::stringify::IpeStringify;
/// #[derive(Debug)]
/// struct OnlyDebug;
/// let _ = IpeStringify::ipe_show(&OnlyDebug);
/// ```
pub trait IpeStringify {
    /// Render `self` byte-identically to `Basics_errorToString` / `%v`.
    fn ipe_show(&self) -> String;

    /// Render `self` in `view`.
    ///
    /// The provided body renders the shown form whatever the view.
    fn ipe_render(&self, _view: View) -> String {
        self.ipe_show()
    }

    /// Render `self` in `view` as it reads inside another value.
    ///
    /// The provided body is [`IpeStringify::ipe_render`]; a text type
    /// overrides it to write its quoted literal, and a type delegating to
    /// another value forwards it.
    fn ipe_literal(&self, view: View) -> String {
        self.ipe_render(view)
    }

    /// The shown rendering of `self` as a record field.
    fn ipe_field(&self) -> String {
        self.ipe_literal(View::Shown)
    }

    /// The shown rendering of `self` as a constructor argument.
    fn ipe_argument(&self) -> String {
        parenthesised(self.ipe_literal(View::Shown))
    }
}

/// `text` as one constructor argument: an application or a negative number is
/// parenthesised, so it does not read as several arguments.
fn parenthesised(text: String) -> String {
    let negative = text.starts_with('-');
    let application = text.starts_with(char::is_uppercase) && text.contains(' ');
    if negative || application {
        format!("({text})")
    } else {
        text
    }
}

/// The escapes a quoted rendering writes, as `(letter, value)` pairs: the Ipê
/// literal escape table (`ipe-cli` asserts the two equal at build time).
pub const LITERAL_ESCAPES: [(char, char); 7] = [
    ('n', '\n'),
    ('t', '\t'),
    ('r', '\r'),
    ('\\', '\\'),
    ('"', '"'),
    ('\'', '\''),
    ('0', '\0'),
];

/// `value` as an Ipê literal delimited by `quote`: every [`LITERAL_ESCAPES`]
/// value is written `\letter`, except the other literal kind's delimiter.
fn quoted(value: &str, quote: char) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push(quote);
    for c in value.chars() {
        let other_delimiter = matches!(c, '"' | '\'') && c != quote;
        match LITERAL_ESCAPES.iter().find(|(_, v)| *v == c) {
            Some((letter, _)) if !other_delimiter => {
                out.push('\\');
                out.push(*letter);
            }
            _ => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Which rendering of a value is produced.
///
/// `Shown` is every implicit rendering: error text, logs, web, the debugger.
/// `Dev` exists only in a dev-posture build and carries a [`DevToken`], which
/// only `dev_view` builds, so no state outside the argument selects it.
#[derive(Clone, Copy)]
pub enum View {
    /// The redacted rendering every implicit path uses.
    Shown,
    /// The developer rendering `Debug.log` prints.
    #[cfg(feature = "dev-posture")]
    Dev(DevToken),
}

/// Proof that a [`View::Dev`] was built by `dev_view`.
///
/// The field is private, so no other module can construct one.
#[cfg(feature = "dev-posture")]
#[derive(Clone, Copy)]
pub struct DevToken(());

/// The dev view, the rendering `Debug.log` prints.
#[cfg(feature = "dev-posture")]
#[must_use]
pub(crate) const fn dev_view() -> View {
    View::Dev(DevToken(()))
}

/// How a lowered type leaf becomes text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShowPolicy {
    /// The value itself.
    Value,
    /// A fixed marker that never carries the value's content.
    Redacted,
    /// A `<Module.Type>` marker for opaque runtime machinery.
    Internals,
    /// No rendering: the compiler refuses to show the leaf.
    Refused,
}

impl ShowPolicy {
    /// The policy as a number, comparable in a `const` context.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Value => 0,
            Self::Redacted => 1,
            Self::Internals => 2,
            Self::Refused => 3,
        }
    }
}

/// What a leaf renders in the dev view.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DevView {
    /// The shown rendering: the leaf redacts nothing.
    Same,
    /// The leaf's contents, through the dev rendering its row states.
    Reveal,
    /// The shown rendering: the leaf is a credential.
    Withhold,
}

impl DevView {
    /// The dev view as a number, comparable in a `const` context.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Same => 0,
            Self::Reveal => 1,
            Self::Withhold => 2,
        }
    }
}

/// A runtime type that a lowered leaf renders to, with that leaf's show policy.
///
/// Implemented only by `show_row!`, beside the type's `IpeStringify` impl.
pub trait ShownRow: IpeStringify {
    /// The compiler leaf name this type renders.
    const LEAF: &'static str;
    /// The leaf's show policy.
    const POLICY: ShowPolicy;
    /// The leaf's dev view.
    const DEV: DevView;
}

/// Write a type's `IpeStringify` impl and its [`ShownRow`] facts in one place.
///
/// `show_row!("Leaf", Policy, [generics] Type, |binder| body)` for a `Value`,
/// `Internals` or `Refused` leaf: `body` renders `binder` (a `&Type`) in every
/// view. A `Redacted` leaf states its dev view:
///
/// - `Redacted(Withhold)` takes one closure, rendered in every view;
/// - `Redacted(Reveal)` takes `shown: |binder| ..` and `dev: |binder, view| ..`,
///   and the dev closure exists only in a dev-posture build.
///
/// Invoked in the module that owns `Type`, so the impl exists in every build
/// that has the type.
///
/// A `Redacted` leaf that states no dev view does not compile:
///
/// ```compile_fail
/// struct Token;
/// ipe_runtime_rust::show_row!("Secret", Redacted, [] Token, |_| String::new());
/// ```
///
/// The same leaf with its dev view stated compiles:
///
/// ```
/// struct Token;
/// ipe_runtime_rust::show_row!("Secret", Redacted(Withhold), [] Token, |_| String::new());
/// ```
#[doc(hidden)]
#[macro_export]
macro_rules! show_row {
    (@facts $leaf:literal, $policy:ident, $dev:ident, [$($gen:tt)*] $ty:ty) => {
        impl<$($gen)*> $crate::stringify::ShownRow for $ty {
            const LEAF: &'static str = $leaf;
            const POLICY: $crate::stringify::ShowPolicy =
                $crate::stringify::ShowPolicy::$policy;
            const DEV: $crate::stringify::DevView = $crate::stringify::DevView::$dev;
        }
        // IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a show row's leaf, policy or dev view is missing from `SHOWN_ROWS` [ledger #boundary]
        const _: () = assert!(
            $crate::stringify::leaf_listed(
                $leaf,
                $crate::stringify::ShowPolicy::$policy,
                $crate::stringify::DevView::$dev,
            ),
            concat!("show row not listed with its policy and dev view: ", $leaf)
        );
    };
    (@one $leaf:literal, $policy:ident, $dev:ident, [$($gen:tt)*] $ty:ty, |$v:pat_param| $body:expr) => {
        impl<$($gen)*> $crate::stringify::IpeStringify for $ty {
            fn ipe_show(&self) -> String {
                let $v = self;
                $body
            }
        }
        $crate::show_row!(@facts $leaf, $policy, $dev, [$($gen)*] $ty);
    };
    (
        $leaf:literal, Value, [$($gen:tt)*] $ty:ty,
        |$v:pat_param| $body:expr,
        literal: |$lv:pat_param| $literal:expr $(,)?
    ) => {
        impl<$($gen)*> $crate::stringify::IpeStringify for $ty {
            fn ipe_show(&self) -> String {
                let $v = self;
                $body
            }

            fn ipe_literal(&self, _view: $crate::stringify::View) -> String {
                let $lv = self;
                $literal
            }
        }
        $crate::show_row!(@facts $leaf, Value, Same, [$($gen)*] $ty);
    };
    ($leaf:literal, Value, $($rest:tt)*) => {
        $crate::show_row!(@one $leaf, Value, Same, $($rest)*);
    };
    ($leaf:literal, Internals, $($rest:tt)*) => {
        $crate::show_row!(@one $leaf, Internals, Same, $($rest)*);
    };
    ($leaf:literal, Refused, $($rest:tt)*) => {
        $crate::show_row!(@one $leaf, Refused, Same, $($rest)*);
    };
    ($leaf:literal, Redacted(Withhold), $($rest:tt)*) => {
        $crate::show_row!(@one $leaf, Redacted, Withhold, $($rest)*);
    };
    (
        $leaf:literal, Redacted(Reveal), [$($gen:tt)*] $ty:ty,
        shown: |$sv:pat_param| $shown:expr,
        dev: |$dv:pat_param, $dview:pat_param| $dev:expr $(,)?
    ) => {
        impl<$($gen)*> $crate::stringify::IpeStringify for $ty {
            fn ipe_show(&self) -> String {
                $crate::stringify::IpeStringify::ipe_render(self, $crate::stringify::View::Shown)
            }

            fn ipe_render(&self, view: $crate::stringify::View) -> String {
                match view {
                    $crate::stringify::View::Shown => {
                        let $sv = self;
                        $shown
                    }
                    #[cfg(feature = "dev-posture")]
                    $crate::stringify::View::Dev(_) => {
                        let $dv = self;
                        let $dview = view;
                        $dev
                    }
                }
            }
        }
        $crate::show_row!(@facts $leaf, Redacted, Reveal, [$($gen)*] $ty);
    };
    ($leaf:literal, Redacted, $($rest:tt)*) => {
        compile_error!(concat!(
            "a Redacted show row states its dev view, Redacted(Reveal) or Redacted(Withhold): ",
            $leaf
        ));
    };
}
pub(crate) use crate::show_row;

/// The marker a `Redacted` leaf renders.
pub const REDACTED_SHOW: &str = crate::redact::REDACTED;

/// Byte equality of two `&str` in a `const` context.
#[must_use]
pub const fn str_eq(a: &str, b: &str) -> bool {
    let mut a = a.as_bytes();
    let mut b = b.as_bytes();
    loop {
        match (a, b) {
            ([], []) => return true,
            ([x, a_rest @ ..], [y, b_rest @ ..]) if *x == *y => {
                a = a_rest;
                b = b_rest;
            }
            _ => return false,
        }
    }
}

/// A row's dev-view column: `Same` when the row states none.
macro_rules! dev_column {
    () => {
        DevView::Same
    };
    ($dev:ident) => {
        DevView::$dev
    };
}

/// Every compiler leaf, its show policy and, for a `Redacted` leaf, its dev
/// view, in the compiler's leaf order: `"Leaf" => Policy;` or
/// `"Leaf" => Redacted(Dev);`. Generates [`SHOWN_RUNTIME_TYPES`], asserted
/// equal to the compiler's table at build time (`ipe-cli`), and
/// [`SHOWN_ROWS`], which adds the runtime-only dev column. The table names no
/// runtime type, so it compiles in every vendored module set; each `show_row!`
/// asserts its own leaf, policy and dev view are listed here, and
/// `tests/show_rows.rs` pins every listed leaf to the runtime type that
/// renders it.
macro_rules! shown_leaves {
    ($($leaf:literal => $policy:ident $(($dev:ident))?;)*) => {
        /// Every compiler leaf and its show policy, in the compiler's leaf
        /// order.
        pub const SHOWN_RUNTIME_TYPES: [(&str, ShowPolicy); [$($leaf),*].len()] =
            [$(($leaf, ShowPolicy::$policy)),*];

        /// Every compiler leaf with its show policy and dev view, in the
        /// compiler's leaf order.
        pub const SHOWN_ROWS: [(&str, ShowPolicy, DevView); [$($leaf),*].len()] =
            [$(($leaf, ShowPolicy::$policy, dev_column!($($dev)?))),*];
    };
}

/// Whether [`SHOWN_ROWS`] lists `leaf` with `policy` and `dev`.
#[must_use]
pub const fn leaf_listed(leaf: &str, policy: ShowPolicy, dev: DevView) -> bool {
    let mut rows: &[(&str, ShowPolicy, DevView)] = &SHOWN_ROWS;
    while let [(name, listed, listed_dev), rest @ ..] = rows {
        if str_eq(name, leaf) && listed.tag() == policy.tag() && listed_dev.tag() == dev.tag() {
            return true;
        }
        rows = rest;
    }
    false
}

/// Whether every row's dev view agrees with its policy: a `Redacted` row
/// states `Reveal` or `Withhold`, and every other row is `Same`.
const fn dev_views_agree(rows: &[(&str, ShowPolicy, DevView)]) -> bool {
    let mut rows = rows;
    while let [(_, policy, dev), rest @ ..] = rows {
        let redacted = policy.tag() == ShowPolicy::Redacted.tag();
        let same = dev.tag() == DevView::Same.tag();
        if redacted == same {
            return false;
        }
        rows = rest;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a `Redacted` row states no dev view or another row states one [ledger #boundary]
const _: () = assert!(
    dev_views_agree(&SHOWN_ROWS),
    "a Redacted row states Reveal or Withhold, every other row Same"
);

/// Instantiable only for a type that round-trips through serde.
#[cfg(feature = "serde")]
const fn round_trips<T: serde::Serialize + serde::de::DeserializeOwned>() {}

/// One row per serde leaf: its name, and the type the compiler emits for it.
///
/// The names are cfg-independent; each type is pinned under its own feature.
macro_rules! serde_types {
    ($($(#[$cfg:meta])? $name:literal => $ty:ty;)*) => {
        /// The show leaves whose type implements `Serialize` and
        /// `DeserializeOwned` under the `serde` feature.
        pub const SERDE_RUNTIME_TYPES: [&str; [$($name),*].len()] = [$($name),*];
        $(
            #[cfg(feature = "serde")]
            $(#[$cfg])?
            const _: () = round_trips::<$ty>();
        )*
    };
}

serde_types! {
    "Int" => i64;
    "Float" => f64;
    "Bool" => bool;
    "String" => String;
    "Char" => char;
    "Unit" => ();
    "Order" => crate::basics::IpeOrder;
    "HttpMethod" => crate::http_method::HttpMethod;
    #[cfg(feature = "decimal")]
    "Decimal" => crate::decimal::Decimal;
    "ErrorKind" => crate::error::IpeErrorKind;
    "Error" => crate::error::IpeError;
    "ErrorDetails" => crate::error::IpeErrorDetails;
    "ErrorInfo" => crate::error::IpeErrorInfo;
    "PanicInfo" => crate::error::IpePanicInfo;
    "TypeInfo" => crate::error::IpeTypeInfo;
    #[cfg(feature = "json")]
    "Json" => crate::json_val::JsonVal;
    "Bytes" => Vec<u8>;
}

shown_leaves! {
    "Int" => Value;
    "Float" => Value;
    "Bool" => Value;
    "String" => Value;
    "Char" => Value;
    "Unit" => Value;
    "Order" => Value;
    "BackoffStrategy" => Value;
    "HttpMethod" => Value;
    "RedirectPolicy" => Value;
    "Decimal" => Value;
    "ErrorKind" => Value;
    "Error" => Value;
    "ErrorDetails" => Value;
    "ErrorInfo" => Value;
    "PanicInfo" => Value;
    "TypeInfo" => Value;
    "DbFailure" => Value;
    "AuthError" => Value;
    "Path" => Value;
    "UrlRelative" => Value;
    "Locale" => Value;
    "EmailAddress" => Value;
    "CryptoMac" => Redacted(Reveal);
    "CryptoDigest" => Redacted(Reveal);
    "CryptoAad" => Redacted(Reveal);
    "CryptoCiphertext" => Redacted(Reveal);
    "CryptoPublicKey" => Redacted(Withhold);
    "CryptoSignature" => Redacted(Reveal);
    "Color" => Value;
    "ColorError" => Value;
    "WcagLevel" => Value;
    "TextSize" => Value;
    "Deficiency" => Value;
    "CsvDoc" => Value;
    "CacheStats" => Value;
    "StreamId" => Value;
    "Json" => Value;
    "Bytes" => Redacted(Reveal);
    "Url" => Redacted(Reveal);
    "Secret" => Redacted(Withhold);
    "CryptoKey" => Redacted(Withhold);
    "Principal" => Redacted(Reveal);
    "Dsn" => Redacted(Reveal);
    "DbLocation" => Redacted(Reveal);
    "SqlFragment" => Redacted(Reveal);
    "ServerRequest" => Redacted(Reveal);
    "ServerResponse" => Redacted(Reveal);
    "ServerCookie" => Redacted(Reveal);
    "WebReq" => Redacted(Reveal);
    "HttpRequest" => Redacted(Reveal);
    "AuthConfig" => Redacted(Reveal);
    "TokenSource" => Redacted(Reveal);
    "WebSocketClientCfg" => Redacted(Reveal);
    "ProcessRunWithCfg" => Redacted(Reveal);
    "ProcessRunInPtyCfg" => Redacted(Reveal);
    "CacheCfg" => Redacted(Reveal);
    "Regex" => Redacted(Reveal);
    "EmailMessage" => Redacted(Reveal);
    "EmailAttachment" => Redacted(Reveal);
    "EmailSesConfig" => Redacted(Reveal);
    "EmailSmtpConfig" => Redacted(Reveal);
    "Task" => Internals;
    "Cmd" => Internals;
    "Sub" => Internals;
    "Decoder" => Internals;
    "Db" => Internals;
    "Connection" => Internals;
    "Setting" => Internals;
    "StreamWriter" => Internals;
    "ServerRoute" => Internals;
    "WebSocketServer" => Internals;
    "WebSocketServerCfg" => Internals;
    "WebApp" => Internals;
    "TuiApp" => Internals;
    "CliApp" => Internals;
    "WorkerApp" => Internals;
    "WebRoute" => Internals;
    "CustomElement" => Internals;
    "CacheHandle" => Internals;
    "ChunkEvent" => Internals;
    "EmailProvider" => Internals;
    "TermProfile" => Internals;
    "AnsiColor" => Internals;
    "Html" => Internals;
    "Element" => Internals;
    "Cells" => Internals;
    "UiAttribute" => Internals;
    "TuiAttribute" => Internals;
    "CliLines" => Internals;
    "CliAttribute" => Internals;
    "HtmlAttribute" => Internals;
    "HtmlEvent" => Internals;
    "Label" => Internals;
    "Placeholder" => Internals;
    "RadioOption" => Internals;
    "Length" => Internals;
    "HAlign" => Internals;
    "VAlign" => Internals;
    "Location" => Internals;
    "PseudoClass" => Internals;
    "Description" => Internals;
    "LayoutContext" => Internals;
    "ProjectionTerm" => Internals;
    "ProjectionOperand" => Internals;
    "ArithOp" => Internals;
    "Fun" => Refused;
    "SharedFun" => Refused;
    "FnOnceChain" => Refused;
    "Foreign" => Refused;
}

// ─── Interpolation: the closed scalar set ───────────────────────────────────

/// Renders an interpolable scalar for `{{expr}}` and `Log.*With` attributes.
///
/// Sealed and implemented for exactly the rows of the `interpolable_scalars!`
/// table below, each through the same function its `String.from*` conversion
/// uses, so an interpolation and the explicit conversion never disagree.
pub trait IpeInterpolate: sealed::Sealed {
    /// The rendered text of `self`.
    fn ipe_interpolate(&self) -> String;
}

/// One table — `Rust type => Ipê name, render` — generates the sealing impls,
/// the `IpeInterpolate` impls and [`INTERPOLABLE_IPE_TYPES`], so the name list
/// the compiler is checked against and the impl set cannot drift apart.
macro_rules! interpolable_scalars {
    ($($rust:ty => $ipe:literal, |$v:ident| $render:expr;)*) => {
        /// The Ipê types [`IpeInterpolate`] is implemented for, by Ipê name —
        /// the runtime side of the compiler's interpolable set, asserted equal
        /// to it at build time (`ipe-cli`) so the two cannot drift.
        pub const INTERPOLABLE_IPE_TYPES: [&str; [$($ipe),*].len()] = [$($ipe),*];

        mod sealed {
            /// Seals [`super::IpeInterpolate`]: only this module can implement it.
            pub trait Sealed {}
            $(impl Sealed for $rust {})*
        }

        $(
            impl IpeInterpolate for $rust {
                fn ipe_interpolate(&self) -> String {
                    let $v = self;
                    $render
                }
            }
        )*
    };
}

interpolable_scalars! {
    String => "String", |s| s.clone();
    i64 => "Int", |n| crate::string::string_from_int(*n);
    f64 => "Float", |x| crate::string::string_from_float(*x);
    bool => "Bool", |b| crate::string::string_from_bool(*b);
    char => "Char", |c| crate::string::string_from_char(*c);
}

// ─── Scalars ────────────────────────────────────────────────────────────────

// A String or Char on its own is its text; inside another value it is its
// quoted literal.
crate::show_row!(
    "String",
    Value,
    [] String,
    |s| s.clone(),
    literal: |s| quoted(s, '"'),
);
crate::show_row!(
    "Char",
    Value,
    [] char,
    |c| crate::string::string_from_char(*c),
    literal: |c| quoted(&crate::string::string_from_char(*c), '\''),
);

impl IpeStringify for str {
    fn ipe_show(&self) -> String {
        self.to_string()
    }

    fn ipe_literal(&self, _view: View) -> String {
        quoted(self, '"')
    }
}

crate::show_row!("Int", Value, [] i64, |n| n.to_string());

crate::show_row!("Float", Value, [] f64, |x| float_show(*x));

/// The `%g` rendering of a float.
fn float_show(f: f64) -> String {
    //  `%v` on a float64 is `strconv.FormatFloat(f, 'g', -1, 64)`: the
    // shortest round-trippable digits, formatted with `%e` when the decimal
    // exponent is < -4 or >= 6 and `%f` otherwise, with `+Inf`/`-Inf`/`NaN`
    // for the non-finite values. Rust's `f64::to_string` matches  `%f`
    // branch exactly (42.5 -> "42.5", 1.0 -> "1", 0.0001 -> "0.0001"), but
    // diverges on infinities (`inf`/`-inf`) and never emits exponent form
    // (1e21 -> "1000000000000000000000" instead of "1e+21"). Bridge the
    // gap totally: handle the non-finite cases, then reformat Rust's shortest
    // scientific output to `%g`-`%e` shape when needed.
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    // `{:e}` gives the shortest mantissa + decimal exponent, lowercase `e`,
    // no `+` and no zero-padding on the exponent (e.g. "1e21", "1.5e-5").
    let sci = format!("{f:e}");
    match sci.split_once('e') {
        // Exponent form iff exp < -4 || exp >= 6 (shortest-mode cut, same
        // as `strconv.FormatFloat(f,'g',-1,64)`): 1e6 -> "1e+06", 1e15 ->
        // "1e+15", 999999 -> "999999" (see reference-audit.md item 27 for
        // the oracle probe).
        Some((mantissa, exp_str)) => match exp_str.parse::<i32>() {
            Ok(exp) if !(-4..6).contains(&exp) => {
                //  `%e` exponent: explicit sign, minimum two digits.
                // i64 widen so `-exp` can't overflow for any i32.
                let (sign, mag) = if exp < 0 {
                    ('-', -i64::from(exp))
                } else {
                    ('+', i64::from(exp))
                };
                format!("{mantissa}e{sign}{mag:02}")
            }
            _ => f.to_string(),
        },
        None => f.to_string(),
    }
}

crate::show_row!("Bool", Value, [] bool, |b| crate::string::string_from_bool(*b));

crate::show_row!("Unit", Value, [](), |_| "()".to_owned());

// Bytes often carry key material or a file body: the shown view is the length,
// the dev view the length and a bounded hex prefix.
crate::show_row!(
    "Bytes",
    Redacted(Reveal),
    [] Vec<u8>,
    shown: |b| format!("<{} bytes>", b.len()),
    dev: |b, _| dev_bytes(b),
);

// ─── Dev-view helpers ───────────────────────────────────────────────────────

/// The most bytes of a `Bytes` value the dev view prints as hex.
#[cfg(feature = "dev-posture")]
pub const DEV_BYTES_SHOWN: usize = 64;

/// The dev view of a byte string: its length and the hex of its first
/// [`DEV_BYTES_SHOWN`] bytes, `…` marking a longer value.
#[cfg(feature = "dev-posture")]
#[must_use]
pub fn dev_bytes(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(DEV_BYTES_SHOWN.saturating_mul(2));
    for byte in b.iter().take(DEV_BYTES_SHOWN) {
        let _ = write!(hex, "{byte:02x}");
    }
    let more = if b.len() > DEV_BYTES_SHOWN { "…" } else { "" };
    format!("<{} bytes: {hex}{more}>", b.len())
}

/// A record in the dev view: `Name { a = .., b = .. }`.
///
/// Each value arrives already rendered by its caller, so a field the caller
/// withholds is the marker here, and only the named fields appear.
#[cfg(feature = "dev-posture")]
#[must_use]
pub fn dev_record(name: &str, fields: &[(&str, String)]) -> String {
    if fields.is_empty() {
        return format!("{name} {{}}");
    }
    let parts: Vec<String> = fields.iter().map(|(k, v)| format!("{k} = {v}")).collect();
    format!("{name} {{ {} }}", parts.join(", "))
}

/// A header value in the dev view: the marker for a credential position, the
/// value otherwise.
///
/// The position is decided by `crate::redact::classify_header_text`, the one
/// credential rule for header names; a name outside the header grammar is a
/// credential position, so its value is withheld.
#[cfg(feature = "dev-posture")]
#[must_use]
pub fn dev_header_value<'a>(name: &str, value: &'a str) -> &'a str {
    use crate::redact::{HeaderClass, classify_header_text};
    match classify_header_text(name) {
        HeaderClass::Credential => REDACTED_SHOW,
        HeaderClass::Plain => value,
    }
}

/// A header map in the dev view: `map[k:v ..]` sorted by name, with every
/// credential position's value withheld.
#[cfg(feature = "dev-posture")]
#[must_use]
pub fn dev_header_map(headers: &HashMap<String, String>) -> String {
    let mut entries: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), dev_header_value(k, v)))
        .collect();
    entries.sort_unstable();
    let parts: Vec<String> = entries.iter().map(|(k, v)| format!("{k}:{v}")).collect();
    format!("map[{}]", parts.join(" "))
}

/// A header list in the dev view: `[{k v} ..]` in its own order, with every
/// credential position's value withheld.
#[cfg(feature = "dev-posture")]
#[must_use]
pub fn dev_header_list(headers: &[(String, String)]) -> String {
    let parts: Vec<String> = headers
        .iter()
        .map(|(k, v)| format!("{{{k} {}}}", dev_header_value(k, v)))
        .collect();
    format!("[{}]", parts.join(" "))
}

/// A cookie map in the dev view: `map[name:<redacted> ..]` sorted by name.
///
/// A cookie value is a session id or a token, so only the names appear.
#[cfg(feature = "dev-posture")]
#[must_use]
pub fn dev_cookie_names<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let mut names: Vec<&str> = names.collect();
    names.sort_unstable();
    let parts: Vec<String> = names
        .iter()
        .map(|name| format!("{name}:{REDACTED_SHOW}"))
        .collect();
    format!("map[{}]", parts.join(" "))
}

// ─── References / boxes (delegate) ───────────────────────────────────────────

impl<T: IpeStringify + ?Sized> IpeStringify for &T {
    fn ipe_show(&self) -> String {
        self.ipe_render(View::Shown)
    }

    fn ipe_render(&self, view: View) -> String {
        (**self).ipe_render(view)
    }

    fn ipe_literal(&self, view: View) -> String {
        (**self).ipe_literal(view)
    }
}

impl<T: IpeStringify + ?Sized> IpeStringify for Box<T> {
    fn ipe_show(&self) -> String {
        self.ipe_render(View::Shown)
    }

    fn ipe_render(&self, view: View) -> String {
        (**self).ipe_render(view)
    }

    fn ipe_literal(&self, view: View) -> String {
        (**self).ipe_literal(view)
    }
}

// ─── Lists ───────────────────────────────────────────────────────────────────

/// Elements rendered in `view`, as a list literal; empty is `[]`.
fn bracketed<'a, T: IpeStringify + 'a>(items: impl Iterator<Item = &'a T>, view: View) -> String {
    let parts: Vec<String> = items.map(|item| item.ipe_literal(view)).collect();
    if parts.is_empty() {
        "[]".to_owned()
    } else {
        format!("[ {} ]", parts.join(", "))
    }
}

impl<T: IpeStringify> IpeStringify for Vec<T> {
    fn ipe_show(&self) -> String {
        self.ipe_render(View::Shown)
    }

    fn ipe_render(&self, view: View) -> String {
        bracketed(self.iter(), view)
    }
}

impl<T: IpeStringify> IpeStringify for [T] {
    fn ipe_show(&self) -> String {
        self.ipe_render(View::Shown)
    }

    fn ipe_render(&self, view: View) -> String {
        bracketed(self.iter(), view)
    }
}

// ─── Maps ────────────────────────────────────────────────────────────────────

impl<K: IpeStringify + Ord, V: IpeStringify> IpeStringify for HashMap<K, V> {
    fn ipe_show(&self) -> String {
        self.ipe_render(View::Shown)
    }

    // Dict: `Dict.fromList [ ( k, v ) ]`, keys ascending.
    fn ipe_render(&self, view: View) -> String {
        let mut entries: Vec<(&K, &V)> = self.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        format!("Dict.fromList {}", bracketed(entries.iter(), view))
    }
}

// ─── Sets ────────────────────────────────────────────────────────────────────

impl<T: IpeStringify> IpeStringify for BTreeSet<T> {
    fn ipe_show(&self) -> String {
        self.ipe_render(View::Shown)
    }

    // Set: `Set.fromList [ .. ]`, elements ascending.
    fn ipe_render(&self, view: View) -> String {
        format!("Set.fromList {}", bracketed(self.iter(), view))
    }
}

// ─── Tuples (`( a, b )`) ────────────────────────────────────────────────────

/// The widest tuple with a structural impl, the arity Rust's own trait impls
/// stop at; the compiler refuses to show a wider one.
pub const MAX_SHOWN_TUPLE_ARITY: usize = 12;

macro_rules! tuple_shows {
    ($(($($t:ident $i:tt),+);)*) => {
        $(
            impl<$($t: IpeStringify),+> IpeStringify for ($($t,)+) {
                fn ipe_show(&self) -> String {
                    self.ipe_render(View::Shown)
                }

                fn ipe_render(&self, view: View) -> String {
                    let parts = [$(self.$i.ipe_literal(view)),+];
                    format!("( {} )", parts.join(", "))
                }
            }
        )*
    };
}

tuple_shows! {
    (A 0, B 1);
    (A 0, B 1, C 2);
    (A 0, B 1, C 2, D 3);
    (A 0, B 1, C 2, D 3, E 4);
    (A 0, B 1, C 2, D 3, E 4, F 5);
    (A 0, B 1, C 2, D 3, E 4, F 5, G 6);
    (A 0, B 1, C 2, D 3, E 4, F 5, G 6, H 7);
    (A 0, B 1, C 2, D 3, E 4, F 5, G 6, H 7, I 8);
    (A 0, B 1, C 2, D 3, E 4, F 5, G 6, H 7, I 8, J 9);
    (A 0, B 1, C 2, D 3, E 4, F 5, G 6, H 7, I 8, J 9, K 10);
    (A 0, B 1, C 2, D 3, E 4, F 5, G 6, H 7, I 8, J 9, K 10, L 11);
}

// ─── Ipê core ADTs ───────────────────────────────────────────────────────────

impl<T: IpeStringify> IpeStringify for IpeMaybe<T> {
    fn ipe_show(&self) -> String {
        self.ipe_render(View::Shown)
    }

    // `Just v` / `Nothing`.
    fn ipe_render(&self, view: View) -> String {
        match self {
            IpeMaybe::Just(v) => format!("Just {}", parenthesised(v.ipe_literal(view))),
            IpeMaybe::Nothing => "Nothing".to_string(),
        }
    }
}

impl<E: IpeStringify, A: IpeStringify> IpeStringify for IpeResult<E, A> {
    fn ipe_show(&self) -> String {
        self.ipe_render(View::Shown)
    }

    // `Ok a` / `Err e`.
    fn ipe_render(&self, view: View) -> String {
        match self {
            IpeResult::Ok(a) => format!("Ok {}", parenthesised(a.ipe_literal(view))),
            IpeResult::Err(e) => format!("Err {}", parenthesised(e.ipe_literal(view))),
        }
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    // Every credential position's value is the marker in the dev view, a
    // plain header's value is shown, and a name outside the header grammar is
    // withheld rather than folded.
    #[cfg(feature = "dev-posture")]
    #[test]
    fn dev_posture_pin_dev_header_value_withholds_every_credential_position() {
        for name in [
            "Authorization",
            "cookie",
            "Set-Cookie",
            "X-Api-Key",
            "Proxy-Authorization",
            "X-Amz-Security-Token",
            "X-Custom-Token",
            "X-Client-Secret",
            "X-Amz-Date",
            "Authorizatıon",
            "",
        ] {
            assert_eq!(dev_header_value(name, "S3CR3T"), REDACTED_SHOW, "{name:?}");
        }
        for name in ["Content-Type", "Host", "X-Request-Id"] {
            assert_eq!(dev_header_value(name, "shown"), "shown", "{name}");
        }
        let headers = [
            ("X-Api-Key".to_owned(), "S3CR3T".to_owned()),
            ("Content-Type".to_owned(), "text/plain".to_owned()),
        ];
        let listed = dev_header_list(&headers);
        assert!(!listed.contains("S3CR3T"), "{listed}");
        assert_eq!(listed, "[{X-Api-Key <redacted>} {Content-Type text/plain}]");
        let mapped = dev_header_map(&HashMap::from(headers));
        assert!(!mapped.contains("S3CR3T"), "{mapped}");
        assert_eq!(mapped, "map[Content-Type:text/plain X-Api-Key:<redacted>]");
    }

    #[test]
    fn string_unquoted() {
        assert_eq!("hi".to_string().ipe_show(), "hi");
    }
    #[test]
    fn str_unquoted() {
        assert_eq!("hi".ipe_show(), "hi");
    }
    #[test]
    fn empty_string() {
        assert_eq!(String::new().ipe_show(), "");
    }
    #[test]
    fn int_plain() {
        assert_eq!(42i64.ipe_show(), "42");
    }
    #[test]
    fn bool_plain() {
        assert_eq!(true.ipe_show(), "true");
    }
    #[test]
    fn float_plain() {
        assert_eq!(42.5f64.ipe_show(), "42.5");
    }
    #[test]
    fn float_whole() {
        assert_eq!(1.0f64.ipe_show(), "1");
    }

    #[test]
    fn float_go_v_parity() {
        // `strconv.FormatFloat(f,'g',-1,64)` format. The cut to scientific
        // notation is a FLAT decimal-exponent >= 6 (and < -4), NOT 21.
        // Positional class (exp in [-4, 6)):
        assert_eq!(99999.0f64.ipe_show(), "99999"); // exp 4
        assert_eq!(1e5f64.ipe_show(), "100000"); // exp 5
        assert_eq!(999_999.0_f64.ipe_show(), "999999"); // exp 5 (lower guard)
        assert_eq!(123_456.789_f64.ipe_show(), "123456.789");
        assert_eq!(0.0001f64.ipe_show(), "0.0001"); // exp -4 boundary
        // Scientific class (exp >= 6) — these DISCRIMINATE 6 from 21:
        assert_eq!(1e6f64.ipe_show(), "1e+06"); // exp 6 — 21 would print "1000000"
        assert_eq!(1_000_001.0_f64.ipe_show(), "1.000001e+06"); // not a 1e6 special-case
        assert_eq!(1_234_567.0_f64.ipe_show(), "1.234567e+06");
        assert_eq!(1e15f64.ipe_show(), "1e+15"); // 21 would print 16 zeros
        assert_eq!(1e20f64.ipe_show(), "1e+20"); // 21 would print 21 digits
        assert_eq!(1e21f64.ipe_show(), "1e+21");
        // Scientific class (exp <= -5):
        assert_eq!(1e-5f64.ipe_show(), "1e-05");
        // Negative zero: -0.0 -> "-0".
        assert_eq!((-0.0f64).ipe_show(), "-0");
        // Non-finite (shared branch):
        assert_eq!(f64::INFINITY.ipe_show(), "+Inf");
        assert_eq!(f64::NEG_INFINITY.ipe_show(), "-Inf");
        assert_eq!(f64::NAN.ipe_show(), "NaN");
        assert_eq!((-1.5f64).ipe_show(), "-1.5");
    }

    #[test]
    fn vec_int_reads_as_a_list_literal() {
        assert_eq!(vec![1i64, 2, 3].ipe_show(), "[ 1, 2, 3 ]");
    }
    #[test]
    fn a_string_element_is_quoted() {
        assert_eq!(
            vec!["a b".to_string(), "c".to_string()].ipe_show(),
            r#"[ "a b", "c" ]"#
        );
    }
    #[test]
    fn vec_empty() {
        let v: Vec<i64> = vec![];
        assert_eq!(v.ipe_show(), "[]");
    }
    #[test]
    fn vec_nested() {
        assert_eq!(
            vec![vec![1i64, 2], vec![3, 4]].ipe_show(),
            "[ [ 1, 2 ], [ 3, 4 ] ]"
        );
    }

    #[test]
    fn tuple2() {
        assert_eq!((1i64, "a".to_string()).ipe_show(), r#"( 1, "a" )"#);
    }
    #[test]
    fn tuple3() {
        assert_eq!(
            (1i64, "a".to_string(), true).ipe_show(),
            r#"( 1, "a", true )"#
        );
    }

    #[test]
    fn map_sorted() {
        let mut m: HashMap<String, i64> = HashMap::new();
        m.insert("b".to_string(), 2);
        m.insert("a".to_string(), 1);
        m.insert("c".to_string(), 3);
        assert_eq!(
            m.ipe_show(),
            r#"Dict.fromList [ ( "a", 1 ), ( "b", 2 ), ( "c", 3 ) ]"#
        );
    }

    #[test]
    fn maybe_just() {
        assert_eq!(IpeMaybe::Just(5i64).ipe_show(), "Just 5");
    }
    #[test]
    fn maybe_nothing() {
        let n: IpeMaybe<i64> = IpeMaybe::Nothing;
        assert_eq!(n.ipe_show(), "Nothing");
    }
    #[test]
    fn result_ok() {
        let r: IpeResult<String, i64> = IpeResult::Ok(7);
        assert_eq!(r.ipe_show(), "Ok 7");
    }
    #[test]
    fn result_err() {
        let r: IpeResult<String, i64> = IpeResult::Err("boom".to_string());
        assert_eq!(r.ipe_show(), r#"Err "boom""#);
    }

    #[test]
    fn char_and_set_render_their_values() {
        assert_eq!('x'.ipe_show(), "x");
        assert_eq!(
            BTreeSet::from([3i64, 1, 2]).ipe_show(),
            "Set.fromList [ 1, 2, 3 ]"
        );
    }

    #[test]
    fn a_twelve_tuple_renders_every_element() {
        let t = (
            1i64, 2i64, 3i64, 4i64, 5i64, 6i64, 7i64, 8i64, 9i64, 10i64, 11i64, 12i64,
        );
        assert_eq!(t.ipe_show(), "( 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 )");
    }

    // A constructor argument that is itself an application or a negative
    // number is parenthesised; a nullary one, a literal and a list are not.
    #[test]
    fn a_compound_constructor_argument_is_parenthesised() {
        type M = IpeMaybe<i64>;
        assert_eq!(
            IpeMaybe::Just(IpeMaybe::Just(1i64)).ipe_show(),
            "Just (Just 1)"
        );
        assert_eq!(IpeMaybe::Just(M::Nothing).ipe_show(), "Just Nothing");
        assert_eq!(IpeMaybe::Just(-1i64).ipe_show(), "Just (-1)");
        assert_eq!(IpeMaybe::Just(vec![1i64]).ipe_show(), "Just [ 1 ]");
        assert_eq!(
            IpeMaybe::Just("A b".to_string()).ipe_show(),
            r#"Just "A b""#
        );
        assert_eq!(IpeMaybe::Just(()).ipe_show(), "Just ()");
        assert_eq!(vec![IpeMaybe::Just(-1i64)].ipe_show(), "[ Just (-1) ]");
    }

    // A nested String or Char is the literal the lexer reads back; the other
    // literal kind's delimiter stays bare.
    #[test]
    fn a_nested_text_is_an_escaped_literal() {
        let text = "q\"uo'te\\ \n\t\r\0".to_string();
        assert_eq!(text.ipe_show(), text);
        assert_eq!(vec![text].ipe_show(), r#"[ "q\"uo'te\\ \n\t\r\0" ]"#);
        assert_eq!(vec!['\'', '"', 'x'].ipe_show(), r#"[ '\'', '"', 'x' ]"#);
    }

    // Carrying a secret inside a container or constructor changes nothing: the
    // marker is all that renders.
    #[cfg(feature = "secret")]
    #[test]
    fn a_nested_secret_stays_redacted() {
        let secret = || crate::secret::secret_from_string("S3CR3T".to_owned());
        let listed = vec![secret()].ipe_show();
        assert_eq!(listed, "[ <redacted> ]");
        let wrapped: IpeResult<String, _> = IpeResult::Ok((secret(), secret()));
        let shown = wrapped.ipe_show();
        assert!(!shown.contains("S3CR3T"), "{shown}");
        assert_eq!(shown, "Ok ( <redacted>, <redacted> )");
    }

    // Bytes render their length, never a byte of their content.
    #[test]
    fn bytes_show_their_length_only() {
        let shown = vec![0x53u8, 0x33, 0x43].ipe_show();
        assert_eq!(shown, "<3 bytes>");
        assert!(!shown.contains("83"), "{shown}");
        assert!(!shown.contains("67"), "{shown}");
        assert_eq!(<Vec<u8> as ShownRow>::POLICY, ShowPolicy::Redacted);
    }

    // Interpolation renders each scalar exactly as its `String.from*` does.
    #[test]
    fn interpolate_matches_the_string_conversions() {
        for f in [42.5, 1e6, 1e21, -0.0, 0.0001, f64::INFINITY, f64::NAN] {
            assert_eq!(f.ipe_interpolate(), crate::string::string_from_float(f));
        }
        assert_eq!(7i64.ipe_interpolate(), "7");
        assert_eq!(true.ipe_interpolate(), "true");
        assert_eq!('x'.ipe_interpolate(), "x");
        assert_eq!("hi".to_string().ipe_interpolate(), "hi");
    }

    // Every leaf is listed once, so the compiler-side agreement is a bijection.
    #[test]
    fn every_leaf_is_listed_once() {
        for (i, (a, _)) in SHOWN_RUNTIME_TYPES.iter().enumerate() {
            for (b, _) in SHOWN_RUNTIME_TYPES.iter().skip(i + 1) {
                assert_ne!(a, b, "leaf listed twice");
            }
        }
    }

    // A record-shaped value holding secret-role runtime values renders none
    // of their secrets: each is a `Redacted` row.
    #[cfg(feature = "server")]
    #[test]
    fn redacted_rows_render_no_secret() {
        use std::collections::BTreeMap;
        let pair = |k: &str, v: &str| HashMap::from([(k.to_owned(), v.to_owned())]);
        #[allow(clippy::expect_used)] // fixture: a non-empty cookie name always parses
        let cookie = match crate::server::server_cookie("sid".to_owned(), "S3CR3T".to_owned()) {
            IpeResult::Ok(c) => Some(c),
            IpeResult::Err(_) => None,
        }
        .expect("a non-empty cookie name");
        let req = crate::server::ServerRequest {
            method: "S3CR3T".to_owned(),
            path: "/S3CR3T".to_owned(),
            body: "S3CR3T".to_owned(),
            headers: pair("Authorization", "Bearer S3CR3T"),
            params: pair("id", "S3CR3T"),
            query: pair("q", "S3CR3T"),
            cookies: pair("sid", "S3CR3T"),
            remoteAddr: "S3CR3T".to_owned(),
            route: crate::encoding::RouteLabel::unlabeled(),
        };
        let who = crate::principal::principal_mint_with_claims(
            "user-S3CR3T".to_owned(),
            BTreeMap::from([("email".to_owned(), "S3CR3T@example.com".to_owned())]),
        );
        let shown = format!(
            "{{{} {} {}}}",
            IpeStringify::ipe_show(&req),
            IpeStringify::ipe_show(&cookie),
            IpeStringify::ipe_show(&who)
        );
        assert!(!shown.contains("S3CR3T"), "{shown}");
        assert_eq!(shown, "{<redacted> <redacted> <redacted>}");
    }

    // A `Secret` and a parsed `Dsn` shown directly render the marker only.
    #[cfg(all(feature = "secret", feature = "db"))]
    #[test]
    fn secret_and_dsn_rows_render_no_secret() {
        let secret = crate::secret::secret_from_string("S3CR3T".to_owned());
        #[allow(clippy::expect_used)] // fixture: a literal DSN always parses
        let dsn = match crate::dsn::dsn_parse::<String>(
            "postgres://user:S3CR3T@localhost/app".to_owned(),
        ) {
            IpeResult::Ok(d) => Some(d),
            IpeResult::Err(_) => None,
        }
        .expect("a literal DSN");
        let shown = format!(
            "{} {}",
            IpeStringify::ipe_show(&secret),
            IpeStringify::ipe_show(&dsn)
        );
        assert!(!shown.contains("S3CR3T"), "{shown}");
        assert_eq!(shown, "<redacted> <redacted>");
    }

    // A URL's userinfo, path, query and fragment never reach its implicit
    // rendering, `Debug` included; its scheme, host and port do.
    #[cfg(feature = "url")]
    #[test]
    fn url_show_keeps_no_userinfo_query_or_fragment() {
        #[allow(clippy::expect_used)] // fixture: a literal absolute URL always parses
        let url = match crate::url::url_from_string::<String>(
            "https://S3CR3TUSER:S3CR3TPW@example.com:8443/a/b?token=S3CR3TQ#frag=S3CR3TF"
                .to_owned(),
        ) {
            IpeResult::Ok(u) => Some(u),
            IpeResult::Err(_) => None,
        }
        .expect("a literal absolute URL");
        let shown = url.ipe_show();
        assert!(!shown.contains("S3CR3T"), "{shown}");
        assert!(!shown.contains(['@', '?', '#']), "{shown}");
        assert!(!shown.contains("/a/b"), "{shown}");
        assert_eq!(shown, "https://example.com:8443/<redacted>");
        assert_eq!(format!("{url:?}"), format!("Url({shown})"));
    }

    // A credential that spilled out of the userinfo — a scheme-confused
    // `user:pw@host`, a host read from the user name, an opaque payload — never
    // reaches a URL's implicit rendering: only a nameable scheme is shown.
    #[cfg(feature = "url")]
    #[test]
    fn url_show_withholds_a_spilled_credential() {
        let r = REDACTED_SHOW;
        let cases = [
            ("s3cr3tuser:S3CR3TPW@db.internal", r.to_owned()),
            ("data:text/plain,S3CR3T", format!("data:{r}")),
            ("mailto:S3CR3T@example.com", format!("mailto:{r}")),
            (
                "https://S3CR3TUSER:1/S3CR3TPW@example.com/x",
                format!("https:{r}"),
            ),
            (
                "https://S3CR3TUSER#S3CR3TPW@example.com",
                format!("https:{r}"),
            ),
            (
                "https://S3CR3TUSER?S3CR3TPW@example.com",
                format!("https:{r}"),
            ),
            (
                "s3cr3tuser://example.com/a",
                format!("{r}://example.com/{r}"),
            ),
        ];
        for (raw, expected) in cases {
            #[allow(clippy::expect_used)] // fixture: each literal is an absolute URL
            let url = match crate::url::url_from_string::<String>(raw.to_owned()) {
                IpeResult::Ok(u) => Some(u),
                IpeResult::Err(_) => None,
            }
            .expect("a literal absolute URL");
            let shown = url.ipe_show();
            assert!(
                !shown.to_ascii_lowercase().contains("s3cr3t"),
                "{raw}: {shown}"
            );
            assert_eq!(shown, expected, "{raw}");
            assert_eq!(format!("{url:?}"), format!("Url({expected})"), "{raw}");
        }
    }
}
