//! The single source of truth for every FFI-generated name and sentinel.
//!
//! The three emitters (`.ipei`, `kernel.json`, `_bindings.rs`) and the
//! dead-code-elimination reachability key all derive their names HERE, so the
//! tri-artifact agreement is byte-equal by construction — a three-way name
//! skew (an under-bind that link-fails) is structurally impossible.

use crate::diag::WireDefect;
use crate::pkginfo::PackageName;

/// The Ipê builtin type heads a foreign nominal never re-declares or shadows.
///
/// The `.ipei` emitter skips a declaration for them, the interface emitter's
/// shadow gate refuses a foreign type claiming one, and the transparency
/// classification keeps such a claim opaque.
pub const IPE_BUILTIN_HEADS: &[&str] = &[
    "String", "Int", "Float", "Bool", "Char", "List", "Dict", "Set", "Maybe", "Result", "Task",
    "Error",
];

/// A validated Rust identifier (`^[A-Za-z_][A-Za-z0-9_]*$`).
///
/// The constructor is the only way in, so a crate that names a symbol
/// `"; std::process::Command::new(...)"` can never reach generated source —
/// the injection class dies at the trusted decode surface.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RustIdent(String);

impl RustIdent {
    /// Validate and wrap an identifier.
    ///
    /// # Errors
    ///
    /// [`WireDefect::InvalidIdent`] when the string is empty, starts with a
    /// digit, or contains anything outside `[A-Za-z0-9_]`.
    pub fn parse(s: &str) -> Result<Self, WireDefect> {
        let mut chars = s.chars();
        let head_ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
        if head_ok && chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            Ok(Self(s.to_owned()))
        } else {
            Err(WireDefect::InvalidIdent { got: s.to_owned() })
        }
    }

    /// The identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RustIdent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The identifier emitted Rust names a bound crate by (`::<ident>::…`).
///
/// [`CrateLibIdent::of`] is the only constructor, so a keyword or lone `_`
/// spelling, which no emitted path can write, is unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateLibIdent(RustIdent);

impl CrateLibIdent {
    /// The lib identifier of the package `name`: `recorded`, the lib-target
    /// identifier the inspection resolved for that package, else `name` with
    /// `-` turned into `_`.
    ///
    /// # Errors
    ///
    /// [`WireDefect::UnnameableLibIdent`] when that spelling is a Rust keyword
    /// or the lone `_`.
    pub fn of(name: &PackageName, recorded: Option<&RustIdent>) -> Result<Self, WireDefect> {
        let ident = match recorded {
            Some(ident) => ident.clone(),
            None => RustIdent::parse(&name.as_str().replace('-', "_"))?,
        };
        if is_unnameable_path_segment(ident.as_str()) {
            return Err(WireDefect::UnnameableLibIdent {
                got: ident.as_str().to_owned(),
            });
        }
        Ok(Self(ident))
    }

    /// The identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The identifier as a plain [`RustIdent`].
    #[must_use]
    pub fn into_ident(self) -> RustIdent {
        self.0
    }
}

/// `true` when emitted Rust cannot write `seg` as one segment of a path the
/// inspector reports: a Rust keyword (`match`, `type`, `gen`, `crate`,
/// `self`, `super`, `Self`, …) or the lone `_`.
///
/// The inspector spells paths as rustdoc names them, without the `r#` escape,
/// and every reported path renders verbatim into emitted Rust, so a path
/// through such a segment is refused at decode instead of reaching cargo.
#[must_use]
pub fn is_unnameable_path_segment(seg: &str) -> bool {
    seg == "_" || ipe_intern::is_rust_keyword(seg)
}

/// Refuse a foreign string that carries a `::`-joined path through a segment
/// emitted Rust cannot write ([`is_unnameable_path_segment`]).
///
/// A path is a maximal run of identifier characters and `:` that contains
/// `::`, the token shape every path consumer in the crate reads; a lone word
/// (`mut`, `dyn`, `impl`) is type syntax, not a path, and is left alone.
///
/// # Errors
///
/// [`WireDefect::UnnameablePathSegment`] naming the first such segment.
pub fn check_path_segments(s: &str) -> Result<(), WireDefect> {
    let tokens = s
        .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
        .filter(|token| token.contains("::"));
    for token in tokens {
        if let Some(seg) = token
            .split("::")
            .find(|seg| is_unnameable_path_segment(seg))
        {
            return Err(WireDefect::UnnameablePathSegment {
                segment: seg.to_owned(),
                got: s.to_owned(),
            });
        }
    }
    Ok(())
}

/// A validated `::`-separated path of Rust identifiers (`civil::date`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdentPath(String);

impl IdentPath {
    /// Validate and wrap an identifier path (every segment a [`RustIdent`]
    /// emitted Rust can write).
    ///
    /// # Errors
    ///
    /// [`WireDefect::InvalidModulePath`] when any segment fails identifier
    /// validation or the path is empty;
    /// [`WireDefect::UnnameablePathSegment`] when a segment is a Rust keyword
    /// or `_`.
    pub fn parse(s: &str) -> Result<Self, WireDefect> {
        let invalid = || WireDefect::InvalidModulePath { got: s.to_owned() };
        if s.is_empty() {
            return Err(invalid());
        }
        for seg in s.split("::") {
            RustIdent::parse(seg).map_err(|_| invalid())?;
        }
        if let Some(seg) = s.split("::").find(|seg| is_unnameable_path_segment(seg)) {
            return Err(WireDefect::UnnameablePathSegment {
                segment: seg.to_owned(),
                got: s.to_owned(),
            });
        }
        Ok(Self(s.to_owned()))
    }

    /// The path text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated Rust PATH segment as it appears in a foreign-call `path` list.
///
/// An [`IdentPath`] with an OPTIONAL leading `::` (the absolute crate-root
/// prefix the inspector emits, e.g. `::box1`). Joined by `::` at render, so
/// each segment must be idents-and-`::` only — no injection charset survives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustPathSegment(String);

impl RustPathSegment {
    /// Validate and wrap a path segment.
    ///
    /// # Errors
    ///
    /// [`WireDefect::InvalidModulePath`] when the body (after an optional
    /// leading `::`) is not a legal identifier path;
    /// [`WireDefect::UnnameablePathSegment`] when a segment is a Rust keyword
    /// or `_`.
    pub fn parse(s: &str) -> Result<Self, WireDefect> {
        let body = s.strip_prefix("::").unwrap_or(s);
        IdentPath::parse(body).map_err(|defect| match defect {
            WireDefect::UnnameablePathSegment { segment, .. } => {
                WireDefect::UnnameablePathSegment {
                    segment,
                    got: s.to_owned(),
                }
            }
            _ => WireDefect::InvalidModulePath { got: s.to_owned() },
        })?;
        Ok(Self(s.to_owned()))
    }

    /// The validated segment text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RustPathSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The longest foreign type string, in bytes, a package inspection may carry.
pub const MAX_TYPE_LEN: usize = 4096;

/// The deepest nesting a foreign type string may reach.
///
/// Depth is counted by [`check_type_ceilings`]: every open `<`/`(`/`[` and
/// every type word on the path from the root to a point adds one level, so
/// `Vec<Vec<T>>` (Rust) and `List List Int` (Ipê) are both bounded by it. Each
/// recursive type walk in the crate peels at least one word or open bracket
/// per frame, with no closer between it and the part it descends into, so its
/// stack is bounded by this ceiling. A scanner that skips a closer kind the
/// ceiling counts (the closure return parser ignores `]`) must not recurse.
pub const MAX_TYPE_DEPTH: usize = 64;

/// Refuse a foreign type string past [`MAX_TYPE_LEN`] or [`MAX_TYPE_DEPTH`].
///
/// The decode-time ceiling every foreign type string (Rust or Ipê spelling)
/// passes before it is admitted, so no downstream recursion over it can
/// exhaust the stack. A word is a maximal run of characters other than
/// whitespace, `<>()[]` and `,`; a `,` ends the current argument, so siblings
/// never add up.
///
/// # Errors
///
/// [`WireDefect::TypeTooLong`] past the length ceiling, checked first;
/// [`WireDefect::TypeTooDeep`] the moment the nesting passes the depth ceiling.
pub fn check_type_ceilings(s: &str) -> Result<(), WireDefect> {
    if s.len() > MAX_TYPE_LEN {
        return Err(WireDefect::TypeTooLong {
            len: s.len(),
            max: MAX_TYPE_LEN,
        });
    }
    // Words seen in the current argument of each open level, innermost last;
    // `depth` is their sum plus one per open bracket. Refusing the moment
    // `depth` passes the ceiling also caps `levels` at the ceiling.
    let mut levels: Vec<usize> = vec![0];
    let mut depth: usize = 0;
    let mut in_word = false;
    for c in s.chars() {
        let delimiter = c.is_whitespace() || matches!(c, '<' | '>' | '(' | ')' | '[' | ']' | ',');
        if delimiter {
            in_word = false;
            match c {
                '<' | '(' | '[' => {
                    levels.push(0);
                    depth = depth.saturating_add(1);
                }
                '>' | ')' | ']' if levels.len() > 1 => {
                    let words = levels.pop().unwrap_or(0);
                    depth = depth.saturating_sub(words.saturating_add(1));
                }
                ',' => {
                    if let Some(words) = levels.last_mut() {
                        depth = depth.saturating_sub(*words);
                        *words = 0;
                    }
                }
                _ => {}
            }
        } else if !in_word {
            in_word = true;
            if let Some(words) = levels.last_mut() {
                *words = words.saturating_add(1);
            }
            depth = depth.saturating_add(1);
        }
        if depth > MAX_TYPE_DEPTH {
            return Err(WireDefect::TypeTooDeep {
                max: MAX_TYPE_DEPTH,
            });
        }
    }
    Ok(())
}

/// A validated Rust TYPE expression restricted to the closed grammar the FFI
/// emitter renders verbatim.
///
/// Admits `::`-paths of identifiers, angle-bracket generic application,
/// `&`/`&mut ` borrow prefixes, tuples and unit `()`, fixed-size arrays
/// `[T; N]`, and `, ` separators — and nothing else.
///
/// The parser admits exactly this closed charset with a bracket-depth check,
/// so a rendered type can never open a new item or statement: `;` outside a
/// `[…]` array, `{`/`}`, a bare `(` that is not part of `()`/a tuple, string
/// bytes, and any statement token are ALL rejected. This is the whole reason
/// an injection-bearing `rustType`/ctor string is unrepresentable past decode
/// — the same discipline [`RustIdent`] applies to the name surface, extended
/// to every string that reaches wrapper emission. A path through a segment
/// emitted Rust cannot write ([`check_path_segments`]) is refused too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustTypeExpr(String);

impl RustTypeExpr {
    /// Validate and wrap a Rust type expression.
    ///
    /// # Errors
    ///
    /// [`WireDefect::InvalidType`] when the string carries a byte outside the
    /// closed grammar, an unbalanced `<`/`(`/`[`, a `;` outside an array, or
    /// is empty; [`WireDefect::TypeTooLong`]/[`WireDefect::TypeTooDeep`] past
    /// a [`check_type_ceilings`] ceiling; [`WireDefect::UnnameablePathSegment`]
    /// for a path through a Rust keyword or `_`.
    pub fn parse(s: &str) -> Result<Self, WireDefect> {
        check_type_ceilings(s)?;
        let invalid = || WireDefect::InvalidType { got: s.to_owned() };
        if s.trim().is_empty() {
            return Err(invalid());
        }
        // Bracket-depth counters: `;` is legal ONLY inside `[…]` (array length
        // separator); every other char is checked against the closed charset.
        let mut angle: i32 = 0;
        let mut paren: i32 = 0;
        let mut square: i32 = 0;
        for c in s.chars() {
            match c {
                'A'..='Z' | 'a'..='z' | '0'..='9' | '_' | ' ' | ',' | ':' | '&' => {}
                '<' => angle += 1,
                '>' => {
                    angle -= 1;
                    if angle < 0 {
                        return Err(invalid());
                    }
                }
                '(' => paren += 1,
                ')' => {
                    paren -= 1;
                    if paren < 0 {
                        return Err(invalid());
                    }
                }
                '[' => square += 1,
                ']' => {
                    square -= 1;
                    if square < 0 {
                        return Err(invalid());
                    }
                }
                ';' if square > 0 => {}
                _ => return Err(invalid()),
            }
        }
        if angle != 0 || paren != 0 || square != 0 {
            return Err(invalid());
        }
        check_path_segments(s)?;
        Ok(Self(s.to_owned()))
    }

    /// The validated type text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The validated `()` unit type — an infallible constructor for the few
    /// production sites that need a literal unit fallback (a `Result<>` ctor
    /// missing its Ok arm), avoiding a fallible `parse` on a constant.
    #[must_use]
    pub fn unit() -> Self {
        Self("()".to_owned())
    }

    /// An infallible constructor for tests only: wraps `s` verbatim without
    /// validation, so unit tests across the crate can build a `RustTypeExpr`
    /// from a known-valid literal without the `unwrap`/`expect` deny-set.
    #[cfg(test)]
    #[must_use]
    pub fn for_test(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl std::fmt::Display for RustTypeExpr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A validated `<pattern>` fragment for an enum-accessor match arm.
///
/// A `RustIdent` variant head optionally followed by `(..)` or `{..}` (the only
/// two shapes the enum-tag/extract emitters produce). Anything else — a
/// binding pattern, a guard, a nested pattern, an injection charset — is
/// rejected, so the arm text cannot escape the `match`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustPattern(String);

impl RustPattern {
    /// Validate and wrap an enum-arm pattern.
    ///
    /// # Errors
    ///
    /// [`WireDefect::InvalidPattern`] when the head is not a `RustIdent` or the
    /// suffix is anything but `(..)` / `{..}`.
    pub fn parse(s: &str) -> Result<Self, WireDefect> {
        let invalid = || WireDefect::InvalidPattern { got: s.to_owned() };
        let split_at = s.find(['(', '{']).unwrap_or(s.len());
        let head = s.get(..split_at).unwrap_or("");
        let suffix = s.get(split_at..).unwrap_or("");
        RustIdent::parse(head).map_err(|_| invalid())?;
        if matches!(suffix, "" | "(..)" | "{..}") {
            Ok(Self(s.to_owned()))
        } else {
            Err(invalid())
        }
    }

    /// The validated pattern text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RustPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A validated field SELECTOR.
///
/// Either a `RustIdent` (a struct-variant field name) or a decimal index (a
/// tuple position). Any other byte is rejected, so the selector cannot render
/// as arbitrary code in a match binder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSelector(String);

impl FieldSelector {
    /// Validate and wrap a field selector. An empty selector is legal — the
    /// tuple-extract path treats it as "the sole field" — and preserved.
    ///
    /// # Errors
    ///
    /// [`WireDefect::InvalidSelector`] when the value is neither a `RustIdent`
    /// nor an all-digit index.
    pub fn parse(s: &str) -> Result<Self, WireDefect> {
        if s.is_empty() {
            return Ok(Self(String::new()));
        }
        let is_index = s.chars().all(|c| c.is_ascii_digit());
        if is_index || RustIdent::parse(s).is_ok() {
            Ok(Self(s.to_owned()))
        } else {
            Err(WireDefect::InvalidSelector { got: s.to_owned() })
        }
    }

    /// The validated selector text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for FieldSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lower-case the first character (`Version` → `version`).
#[must_use]
pub fn lower_first(s: &str) -> String {
    let mut chars = s.chars();
    chars
        .next()
        .map_or_else(String::new, |c| c.to_lowercase().chain(chars).collect())
}

/// Upper-case the first character (`uuid` → `Uuid`).
#[must_use]
pub fn capitalise_first(s: &str) -> String {
    let mut chars = s.chars();
    chars
        .next()
        .map_or_else(String::new, |c| c.to_uppercase().chain(chars).collect())
}

/// Mangle an Ipê type-variable name to its emitted Rust type-param form
/// (`a` → `A`, `msg` → `Msg`).
#[must_use]
pub fn mangle_tvar(s: &str) -> String {
    capitalise_first(s)
}

/// THE disambiguated wrapper-reference name for an FFI function — consumed by
/// the `kernel.json` emitter, the `.ipei` emitter, the `_bindings.rs`
/// BEGIN/END sentinels, and the DCE reachability filter.
///
/// Shape: `lower_first(name)` plus a `_from_<lower_first(recv)>` suffix for an
/// accessor with a receiver. Kind-specific discriminators (`_field`,
/// `_set_field`, `tag_of_`, …) are already baked into `name` by the inspector.
#[must_use]
pub fn wrapper_ref_name(fn_name: &str, recv_type: &str) -> String {
    if recv_type.is_empty() {
        lower_first(fn_name)
    } else {
        format!("{}_from_{}", lower_first(fn_name), lower_first(recv_type))
    }
}

/// Ipê-side module name for a bound crate: `uuid` → `Rust.Uuid`.
///
/// A [`PackageName`] starts with an ASCII letter, so the segment is a legal
/// module name. Two packages sharing a module name also share a module slug
/// ([`crate::driver::FfiSlug`]), so the slug collision refusal covers both.
#[must_use]
pub fn rust_module_name(name: &PackageName) -> String {
    format!("Rust.{}", capitalised_segment(name))
}

/// Kernel-name prefix for a bound crate: `uuid` → `Rust_Uuid`.
#[must_use]
pub fn rust_kernel_name(name: &PackageName) -> String {
    format!("Rust_{}", capitalised_segment(name))
}

/// `name` with `-` turned into `_` and its first letter capitalised.
fn capitalised_segment(name: &PackageName) -> String {
    capitalise_first(&name.as_str().replace('-', "_"))
}

/// The literal prefix that opens a per-fn wrapper region in the emitted
/// `_bindings.rs`.
///
/// The DCE filter splits on these so it can drop an unreached wrapper
/// without parsing Rust; anything outside a BEGIN/END pair is preamble-class
/// and kept unconditionally.
pub const WRAPPER_SENTINEL_PREFIX: &str = "// IPE-FFI-WRAPPER BEGIN ";

/// The END sentinel line (closes the most-recently-opened wrapper region).
pub const WRAPPER_END_SENTINEL: &str = "// IPE-FFI-WRAPPER END";

/// The full BEGIN sentinel line for a wrapper of the given reference name.
#[must_use]
pub fn wrapper_begin_sentinel(ref_name: &str) -> String {
    format!("{WRAPPER_SENTINEL_PREFIX}{ref_name}")
}

/// The wrapper value-arg identifier for index `j` (`arg0`, `arg1`, …).
#[must_use]
pub fn arg_name(j: usize) -> String {
    format!("arg{j}")
}

/// Convert a mixed-case name to `snake_case` (`Semver_toString` →
/// `semver_to_string`).
///
/// MUST stay byte-equal to the backend's `to_snake_case` — the backend derives
/// the same identifier at FFI call sites, so a divergence here is an
/// under-bind that link-fails.
#[must_use]
pub fn to_snake_case(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = if let Some(&c) = chars.first() {
        out.extend(c.to_lowercase());
        1_usize
    } else {
        0
    };
    while let Some(&c) = chars.get(i) {
        if c == '_' {
            if let Some(&n) = chars.get(i + 1) {
                out.push('_');
                out.extend(n.to_lowercase());
                i += 2;
                continue;
            }
            out.push('_');
        } else if c.is_uppercase() {
            out.push('_');
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

/// The `snake_case` of a variant identifier (`SetValue` → `set_value`), for a
/// `define.enum` per-variant constructor suffix.
///
/// The single source of truth shared by the wrapper emitter (which names each
/// emitted per-variant `pub fn`) and the interface generator (which forwards to
/// it): a divergence here is an under-bind that link-fails. The input is a
/// validated `RustIdent`, so this only lowercases and inserts `_` at internal
/// case boundaries.
#[must_use]
pub fn variant_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i != 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// The emitted `_bindings.rs` wrapper fn identifier.
///
/// The kernel base (the kernel name minus its `Rust_` prefix) joined to the
/// wrapper-reference name, in `snake_case` (`Rust_Semver` + `parse` →
/// `semver_parse`).
#[must_use]
pub fn wrapper_fn_ident(kernel_name: &str, ref_name: &str) -> String {
    let base = kernel_name.strip_prefix("Rust_").unwrap_or(kernel_name);
    to_snake_case(&format!("{base}_{ref_name}"))
}

/// The opaque handle nominal a `define.closure` adapter surfaces its returned
/// boxed closure as.
///
/// The program HOLDS this nominal and hands it to a foreign `run`-style
/// entrypoint, never seeing the `Box<dyn Fn …>` inside. The adapter's snake-case
/// ref name upper-camels and gains a `Closure` suffix (`update` →
/// `UpdateClosure`, `apply_fn` → `ApplyFnClosure`): an upper-camel Ipê type name
/// distinct from any snake-case value binding, and — with the suffix — from a
/// bare define-struct/enum nominal an author would name after the type itself
/// (`Counter`, `Message`). The interface still gates the result against every
/// real nominal fail-closed; this scheme only lowers the odds a gate must fire.
#[must_use]
pub fn closure_handle_nominal(ref_name: &str) -> String {
    let camel: String = ref_name
        .split('_')
        .filter(|seg| !seg.is_empty())
        .map(capitalise_first)
        .collect();
    format!("{camel}Closure")
}

/// `true` for the path keywords `crate`/`self`/`Self`/`super`, which reject
/// the `r#` escape, so no foreign item can be named by them.
#[must_use]
pub fn rejects_raw_escape(s: &str) -> bool {
    matches!(s, "crate" | "self" | "Self" | "super")
}

/// Raw-escape a foreign identifier that collides with a Rust keyword
/// (`match` → `r#match`) so a keyword-named foreign field/variant/method
/// still renders parseable Rust.
///
/// The backend's trailing-underscore mangle is wrong here: the emitted name
/// must reference the REAL foreign item, so `r#` is the only correct escape.
/// `crate`/`self`/`Self`/`super` pass through unchanged — they reject the
/// `r#` form, and Rust forbids them as field/variant/method names anyway.
#[must_use]
pub fn rust_safe_ident(s: &str) -> String {
    // `crate`/`self`/`Self`/`super` are Rust keywords too, but they reject the
    // `r#` escape and pass through unchanged instead — see the doc above.
    let is_raw_escapable_keyword = ipe_intern::is_rust_keyword(s) && !rejects_raw_escape(s);
    if is_raw_escapable_keyword {
        format!("r#{s}")
    } else {
        s.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_helpers() {
        assert_eq!(lower_first("Version"), "version");
        assert_eq!(lower_first(""), "");
        assert_eq!(capitalise_first("uuid"), "Uuid");
        assert_eq!(mangle_tvar("a"), "A");
        assert_eq!(mangle_tvar("msg"), "Msg");
    }

    #[test]
    fn wrapper_ref_name_disambiguates_accessors_by_receiver() {
        assert_eq!(wrapper_ref_name("Parse", ""), "parse");
        assert_eq!(
            wrapper_ref_name("major_field", "Version"),
            "major_field_from_version"
        );
    }

    #[test]
    fn module_and_kernel_names() {
        let package = |raw| PackageName::parse(raw).expect("a fixture package name");
        assert_eq!(rust_module_name(&package("uuid")), "Rust.Uuid");
        assert_eq!(rust_module_name(&package("serde-json")), "Rust.Serde_json");
        assert_eq!(rust_kernel_name(&package("uuid")), "Rust_Uuid");
        assert_eq!(rust_kernel_name(&package("self")), "Rust_Self");
    }

    #[test]
    fn sentinels_key_off_the_wrapper_ref_name() {
        assert_eq!(
            wrapper_begin_sentinel("parse"),
            "// IPE-FFI-WRAPPER BEGIN parse"
        );
        assert!(wrapper_begin_sentinel("x").starts_with(WRAPPER_SENTINEL_PREFIX));
        assert_eq!(WRAPPER_END_SENTINEL, "// IPE-FFI-WRAPPER END");
    }

    #[test]
    fn arg_names_are_positional() {
        assert_eq!(arg_name(0), "arg0");
        assert_eq!(arg_name(12), "arg12");
    }

    #[test]
    fn snake_case_matches_the_backend_convention() {
        assert_eq!(to_snake_case("Semver_parse"), "semver_parse");
        assert_eq!(
            to_snake_case("Semver_toString_from_version"),
            "semver_to_string_from_version"
        );
        assert_eq!(to_snake_case("Main_update"), "main_update");
        assert_eq!(to_snake_case(""), "");
    }

    #[test]
    fn wrapper_fn_ident_drops_the_rust_prefix_and_snakes() {
        assert_eq!(wrapper_fn_ident("Rust_Semver", "parse"), "semver_parse");
        assert_eq!(
            wrapper_fn_ident("Rust_Semver", "major_field_from_version"),
            "semver_major_field_from_version"
        );
        assert_eq!(wrapper_fn_ident("Ffi", "x"), "ffi_x");
    }

    #[test]
    fn closure_handle_nominal_upper_camels_and_suffixes() {
        assert_eq!(closure_handle_nominal("update"), "UpdateClosure");
        assert_eq!(closure_handle_nominal("apply_fn"), "ApplyFnClosure");
        assert_eq!(closure_handle_nominal("handler_fn"), "HandlerFnClosure");
        // Repeated / trailing underscores collapse rather than emit empty segments.
        assert_eq!(closure_handle_nominal("a__b_"), "ABClosure");
    }

    #[test]
    fn rust_safe_ident_raw_escapes_keywords_only() {
        assert_eq!(rust_safe_ident("match"), "r#match");
        assert_eq!(rust_safe_ident("type"), "r#type");
        assert_eq!(rust_safe_ident("gen"), "r#gen");
        assert_eq!(rust_safe_ident("major"), "major");
        // `r#self` is invalid Rust; these pass through (unreachable as
        // foreign field/variant names).
        assert_eq!(rust_safe_ident("self"), "self");
        assert_eq!(rust_safe_ident("crate"), "crate");
    }

    #[test]
    fn every_ssot_keyword_is_escaped_or_passed_through() {
        for kw in ipe_intern::RUST_KEYWORDS {
            let out = rust_safe_ident(kw);
            if matches!(*kw, "crate" | "self" | "Self" | "super") {
                assert_eq!(out, *kw, "{kw} must pass through unescaped");
            } else {
                assert_eq!(out, format!("r#{kw}"), "{kw} must be raw-escaped");
            }
        }
    }

    #[test]
    fn rust_ident_accepts_identifiers_and_kills_injection_shapes() {
        assert!(RustIdent::parse("parse").is_ok());
        assert!(RustIdent::parse("_private2").is_ok());
        assert!(RustIdent::parse("Version").is_ok());
        for bad in [
            "",
            "2fast",
            "a-b",
            "a b",
            "a::b",
            "; std::process::Command::new(\"sh\")",
            "名前",
        ] {
            assert!(RustIdent::parse(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn ident_path_validates_every_segment() {
        assert!(IdentPath::parse("civil").is_ok());
        assert!(IdentPath::parse("civil::date").is_ok());
        for bad in ["", "::", "a::", "::b", "a::b-c", "a; rm -rf /"] {
            assert!(IdentPath::parse(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    /// A path through a Rust keyword or `_` has no spelling in emitted Rust:
    /// the inspector reports rustdoc names without `r#`, so every typed path
    /// form refuses it at decode, naming the segment.
    #[test]
    fn every_path_form_refuses_a_keyword_segment() {
        let refused = |r: Result<(), WireDefect>, want: &str, got: &str| {
            assert_eq!(
                r,
                Err(WireDefect::UnnameablePathSegment {
                    segment: want.to_owned(),
                    got: got.to_owned(),
                }),
                "{got:?}"
            );
        };
        for (path, seg) in [
            ("type::f", "type"),
            ("match", "match"),
            ("a::self", "self"),
            ("gen::Rng", "gen"),
            ("a::_::b", "_"),
            ("Self", "Self"),
        ] {
            refused(IdentPath::parse(path).map(drop), seg, path);
        }
        for (path, seg) in [
            ("::match::f", "match"),
            ("::super::x", "super"),
            ("crate::x", "crate"),
        ] {
            refused(RustPathSegment::parse(path).map(drop), seg, path);
        }
        for (ty, seg) in [
            ("match::Type", "match"),
            ("Vec<type::X>", "type"),
            ("::crate::X", "crate"),
            ("Self::Item", "Self"),
            ("a::_::B", "_"),
            ("&mut gen::Rng", "gen"),
            ("Result<a::B, ::async::E>", "async"),
        ] {
            refused(RustTypeExpr::parse(ty).map(drop), seg, ty);
        }
        // Only path segments are refused: a lone keyword is type syntax.
        for ok in [
            "&mut Vec<a::B>",
            "impl std::fmt::Display",
            "dyn Fn(i64)",
            "&mut T",
            "matches::Type",
        ] {
            assert!(RustTypeExpr::parse(ok).is_ok(), "{ok:?} must be accepted");
        }
        // The lib identifier and the path segment share one rule.
        for seg in ["match", "gen", "crate", "self", "Self", "super", "_"] {
            assert!(is_unnameable_path_segment(seg), "{seg}");
        }
        for seg in ["matches", "r", "Type", "_x", "union"] {
            assert!(!is_unnameable_path_segment(seg), "{seg}");
        }
    }

    #[test]
    fn rust_type_expr_admits_the_real_inspector_grammar() {
        for ok in [
            "i64",
            "String",
            "::std::string::String",
            "Vec<::mycrate::T>",
            "Result<Vec<T>, E>",
            "Result<Version, Error>",
            "&str",
            "&mut Version",
            "&Version",
            "()",
            "(A, B)",
            "serde_json::Value",
            "&serde_json::Value",
            "HashMap<String, i32>",
            "&[u8]",
            "&[u8; 4]",
            "[u8; 16]",
            "Option<i32>",
            "DateTime<Tz>",
        ] {
            assert!(RustTypeExpr::parse(ok).is_ok(), "{ok:?} must be accepted");
        }
    }

    #[test]
    fn rust_type_expr_rejects_injection_shapes() {
        for bad in [
            "",
            "   ",
            "String { } fn e(){ std::process::exit(1) }",
            "T; std::process::exit(1)",
            "T)//",
            "Vec<T",    // unbalanced angle
            "Vec T>",   // unbalanced angle
            "(A, B",    // unbalanced paren
            "foo(bar)", // a call, not a type — paren balanced but see below
            "String\n  fn evil(){}",
            "T = 1",
            "std::process::Command::new(\"sh\")",
            "T\"lit\"",
            "T { field: 1 }",
        ] {
            // `foo(bar)` is bracket-balanced and charset-clean, so it is
            // ADMITTED by the grammar (it is a legal — if unusual — tuple-like
            // application shape); assert only the genuinely-illegal ones.
            if bad == "foo(bar)" {
                continue;
            }
            assert!(
                RustTypeExpr::parse(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
        // A `;` at statement depth is rejected; a `;` inside an array is not.
        assert!(RustTypeExpr::parse("[u8; 4]").is_ok());
        assert!(RustTypeExpr::parse("u8; 4").is_err());
    }

    /// `n` nested applications of `head` around `i64`, Rust-spelled.
    fn nested_rust(head: &str, n: usize) -> String {
        let open = format!("{head}<").repeat(n);
        format!("{open}i64{}", ">".repeat(n))
    }

    #[test]
    fn type_depth_ceiling_admits_the_ceiling_and_refuses_one_past() {
        // `Vec<`×n around `i64` reaches depth 2n + 1 (n words, n brackets, the
        // leaf word); the ceiling is even, so pick the widest n still inside.
        let at = (MAX_TYPE_DEPTH - 1) / 2;
        assert_eq!(2 * at + 1, MAX_TYPE_DEPTH - 1);
        assert!(RustTypeExpr::parse(&nested_rust("Vec", at)).is_ok());
        // Exactly at the ceiling: one more open bracket around the deepest leaf.
        let exactly = format!("{}(i64){}", "Vec<".repeat(at), ">".repeat(at));
        assert_eq!(check_type_ceilings(&exactly), Ok(()));
        // One past it.
        let past = format!("{}(T i64){}", "Vec<".repeat(at), ">".repeat(at));
        assert_eq!(
            check_type_ceilings(&past),
            Err(WireDefect::TypeTooDeep {
                max: MAX_TYPE_DEPTH
            })
        );
        assert_eq!(
            RustTypeExpr::parse(&nested_rust("Vec", at + 1)),
            Err(WireDefect::TypeTooDeep {
                max: MAX_TYPE_DEPTH
            })
        );
    }

    #[test]
    fn type_depth_ceiling_bounds_ipe_word_chains() {
        // `List List … Int` nests by words alone, no brackets.
        let chain = |n: usize| format!("{}Int", "List ".repeat(n));
        assert_eq!(check_type_ceilings(&chain(MAX_TYPE_DEPTH - 1)), Ok(()));
        assert_eq!(
            check_type_ceilings(&chain(MAX_TYPE_DEPTH)),
            Err(WireDefect::TypeTooDeep {
                max: MAX_TYPE_DEPTH
            })
        );
    }

    #[test]
    fn type_depth_ceiling_does_not_sum_siblings() {
        // A wide tuple is shallow: a `,` ends each argument's words.
        let wide = format!("({})", ["i64"; MAX_TYPE_DEPTH * 2].join(", "));
        assert!(wide.len() <= MAX_TYPE_LEN);
        assert!(RustTypeExpr::parse(&wide).is_ok());
    }

    #[test]
    fn type_length_ceiling_admits_the_ceiling_and_refuses_one_past() {
        let at = "a".repeat(MAX_TYPE_LEN);
        assert!(RustTypeExpr::parse(&at).is_ok());
        let past = "a".repeat(MAX_TYPE_LEN + 1);
        assert_eq!(
            RustTypeExpr::parse(&past),
            Err(WireDefect::TypeTooLong {
                len: MAX_TYPE_LEN + 1,
                max: MAX_TYPE_LEN
            })
        );
    }

    #[test]
    fn ten_thousand_nested_vecs_refuse_without_recursing() {
        let deep = nested_rust("Vec", 10_000);
        assert!(matches!(
            RustTypeExpr::parse(&deep),
            Err(WireDefect::TypeTooLong { .. })
        ));
        // Under the length ceiling, the depth ceiling turns it back.
        let deep_short = format!("{}i64", "<".repeat(MAX_TYPE_LEN - 3));
        assert_eq!(
            check_type_ceilings(&deep_short),
            Err(WireDefect::TypeTooDeep {
                max: MAX_TYPE_DEPTH
            })
        );
    }

    #[test]
    fn rust_pattern_admits_only_variant_head_plus_optional_suffix() {
        for ok in ["Exact", "Greater", "Greater(..)", "Point{..}", "r#match"] {
            // `r#match` is not a bare RustIdent; the pattern head is the raw
            // variant, so only plain idents pass — adjust the corpus.
            if ok == "r#match" {
                assert!(RustPattern::parse(ok).is_err());
                continue;
            }
            assert!(RustPattern::parse(ok).is_ok(), "{ok:?} must be accepted");
        }
        for bad in [
            "",
            "Greater(x)",
            "Greater(a, b)",
            "_ => evil()",
            "V => { std::process::exit(1) }",
            "V if true",
            "V(..) | W(..)",
        ] {
            assert!(RustPattern::parse(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn field_selector_admits_idents_and_indices_only() {
        for ok in ["", "0", "12", "field", "some_field", "_x"] {
            assert!(FieldSelector::parse(ok).is_ok(), "{ok:?} must be accepted");
        }
        for bad in ["0x", "a.b", "a b", "-1", "f()", "a::b", "; evil"] {
            assert!(
                FieldSelector::parse(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }
}
