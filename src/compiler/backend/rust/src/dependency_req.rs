//! One Cargo dependency entry as typed data.
//!
//! When two requesters name one dependency key — a crate the emitted manifest
//! already declares, and the same crate an FFI binding pins — the two entries
//! are parsed once into [`DependencyReq`]s, merged by [`DependencyReq::absorb`],
//! and rendered once, so neither requester's version or feature set is lost.
//!
//! The parser reads the inline-TOML subset the manifest composers write: a
//! bare version string, or an inline table of `version`, `path`, `package`,
//! `features`, `default-features` and `optional`. Any other shape is refused,
//! never guessed at. Every string is rendered back as the literal it was
//! read from, so the merge never builds a TOML string itself.

use std::collections::{BTreeMap, BTreeSet};

/// Nesting ceiling for inline-TOML values: an entry is a table holding an
/// array of strings, so anything deeper is outside the subset.
const MAX_DEPTH: usize = 3;

/// A release version `MAJOR.MINOR.PATCH`, with any pre-release suffix.
#[derive(Clone, Debug)]
struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<String>,
    /// The version as written, build metadata included.
    text: String,
}

impl Version {
    /// Parse `MAJOR.MINOR.PATCH[-PRE][+BUILD]`.
    fn parse(text: &str) -> Option<Self> {
        let release = text.split_once('+').map_or(text, |(release, _)| release);
        let (core, pre) = release
            .split_once('-')
            .map_or((release, None), |(core, pre)| (core, Some(pre.to_owned())));
        if pre.as_deref().is_some_and(str::is_empty) {
            return None;
        }
        let mut parts = core.split('.');
        let major = number(parts.next()?)?;
        let minor = number(parts.next()?)?;
        let patch = number(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
            text: text.to_owned(),
        })
    }

    /// Whether `self` and `other` name one release (build metadata aside).
    fn same_release(&self, other: &Self) -> bool {
        (self.major, self.minor, self.patch, &self.pre)
            == (other.major, other.minor, other.patch, &other.pre)
    }
}

/// A decimal component of a version.
fn number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// A Cargo version requirement, in the two forms the composers write.
#[derive(Clone, Debug)]
enum VersionReq {
    /// `=MAJOR.MINOR.PATCH…`: exactly one version.
    Exact(Version),
    /// `MAJOR[.MINOR[.PATCH]]`, optionally `^`-prefixed: Cargo's default
    /// caret requirement.
    Caret {
        major: u64,
        minor: Option<u64>,
        patch: Option<u64>,
        /// The requirement as written.
        text: String,
    },
}

impl VersionReq {
    /// Parse an exact or caret requirement; any other operator is refused.
    fn parse(text: &str) -> Option<Self> {
        if let Some(exact) = text.strip_prefix('=') {
            return Version::parse(exact.trim()).map(Self::Exact);
        }
        let body = text.strip_prefix('^').unwrap_or(text).trim();
        let mut parts = body.split('.');
        let major = number(parts.next()?)?;
        let mut component = || parts.next().map(|part| number(part).ok_or(())).transpose();
        let minor = component().ok()?;
        let patch = component().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self::Caret {
            major,
            minor,
            patch,
            text: text.to_owned(),
        })
    }

    /// Whether `version` satisfies this requirement under Cargo's rules.
    ///
    /// A pre-release satisfies only an exact requirement naming it: a caret
    /// requirement without a pre-release never matches one.
    fn admits(&self, version: &Version) -> bool {
        match self {
            Self::Exact(pinned) => pinned.same_release(version),
            Self::Caret {
                major,
                minor,
                patch,
                ..
            } => {
                if version.pre.is_some() {
                    return false;
                }
                let lower = (*major, minor.unwrap_or(0), patch.unwrap_or(0));
                if (version.major, version.minor, version.patch) < lower {
                    return false;
                }
                match (*major, *minor, *patch) {
                    (0, None, _) => version.major == 0,
                    (0, Some(0), None) => version.major == 0 && version.minor == 0,
                    (0, Some(0), Some(only)) => {
                        version.major == 0 && version.minor == 0 && version.patch == only
                    }
                    (0, Some(minor), _) => version.major == 0 && version.minor == minor,
                    (major, _, _) => version.major == major,
                }
            }
        }
    }

    /// Whether `self` alone states every version both `self` and `other`
    /// admit: it is exact and `other` admits its pin. When neither narrows
    /// the other, no single entry can state both (two different pins, a pin
    /// outside a caret range, or two caret ranges, whose overlap is not
    /// itself a caret range).
    fn narrows(&self, other: &Self) -> bool {
        matches!(self, Self::Exact(pinned) if other.admits(pinned))
    }

    /// The requirement as a TOML string body.
    fn text(&self) -> String {
        match self {
            Self::Exact(version) => format!("={}", version.text),
            Self::Caret { text, .. } => text.clone(),
        }
    }
}

/// Where a dependency entry's crate comes from.
#[derive(Clone, Debug)]
enum Source {
    /// A registry crate under a version requirement, kept with the TOML
    /// string literal it was read from.
    Registry { req: VersionReq, literal: String },
    /// A local crate, its `path` kept as the TOML string literal written.
    Path(String),
}

impl Source {
    /// The source as it appears in a conflict message.
    fn describe(&self) -> String {
        match self {
            Self::Registry { req, .. } => format!("the registry crate `{}`", req.text()),
            Self::Path(literal) => format!("the local crate at {literal}"),
        }
    }
}

/// One dependency entry: its source, rename, features and flags.
#[derive(Clone, Debug)]
pub struct DependencyReq {
    source: Source,
    /// The renamed package's string literal.
    package: Option<String>,
    /// Each feature name, mapped to the string literal it was read from.
    features: BTreeMap<String, String>,
    default_features: bool,
    optional: bool,
}

impl DependencyReq {
    /// Parse one `key = value` dependency line into its key and entry.
    ///
    /// # Errors
    ///
    /// A short reason when the line is outside the inline-TOML subset.
    pub fn parse_entry(line: &str) -> Result<(&str, Self), String> {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| "no `=` separates a key from a value".to_owned())?;
        let key = key.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!("`{key}` is not a bare dependency key"));
        }
        let mut rest = value;
        let parsed =
            toml_value(&mut rest, 0).ok_or_else(|| "the value is not inline TOML".to_owned())?;
        let rest = rest.trim_start();
        if !(rest.is_empty() || rest.starts_with('#')) {
            return Err(format!("trailing text `{rest}` after the value"));
        }
        Self::from_value(parsed).map(|req| (key, req))
    }

    /// Build an entry from its parsed value.
    fn from_value(value: Toml) -> Result<Self, String> {
        let fields = match value {
            Toml::Str { raw, plain } => {
                let text = plain.ok_or_else(|| "an escaped version string".to_owned())?;
                return Ok(Self {
                    source: Source::Registry {
                        req: version_req(&text)?,
                        literal: raw,
                    },
                    package: None,
                    features: BTreeMap::new(),
                    default_features: true,
                    optional: false,
                });
            }
            Toml::Table(fields) => fields,
            Toml::Bool(_) | Toml::Array(_) => {
                return Err("the value is neither a version nor a table".to_owned());
            }
        };
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut version = None;
        let mut path = None;
        let mut package = None;
        let mut features = BTreeMap::new();
        let mut default_features = true;
        let mut optional = false;
        for (name, field) in fields {
            if !seen.insert(name.clone()) {
                return Err(format!("field `{name}` appears twice"));
            }
            match (name.as_str(), field) {
                (
                    "version",
                    Toml::Str {
                        raw,
                        plain: Some(text),
                    },
                ) => {
                    version = Some((version_req(&text)?, raw));
                }
                ("path", Toml::Str { raw, .. }) => path = Some(raw),
                (
                    "package",
                    Toml::Str {
                        raw,
                        plain: Some(_),
                    },
                ) => package = Some(raw),
                ("features", Toml::Array(items)) => {
                    for item in items {
                        let Toml::Str {
                            raw,
                            plain: Some(feature),
                        } = item
                        else {
                            return Err("a feature is not a plain string".to_owned());
                        };
                        features.insert(feature, raw);
                    }
                }
                ("default-features", Toml::Bool(flag)) => default_features = flag,
                ("optional", Toml::Bool(flag)) => optional = flag,
                (other, _) => {
                    return Err(format!("field `{other}` is unsupported or mistyped"));
                }
            }
        }
        let source = match (version, path) {
            (Some((req, literal)), None) => Source::Registry { req, literal },
            (None, Some(literal)) => Source::Path(literal),
            (Some(_), Some(_)) => return Err("both `version` and `path` are set".to_owned()),
            (None, None) => return Err("neither `version` nor `path` is set".to_owned()),
        };
        Ok(Self {
            source,
            package,
            features,
            default_features,
            optional,
        })
    }

    /// Whether the entry is `optional = true`.
    pub const fn is_optional(&self) -> bool {
        self.optional
    }

    /// Merge a second requester's entry for the same key into this one.
    ///
    /// The versions intersect (an exact pin this entry's requirement admits
    /// replaces it), the features union, and default features stay on when
    /// either requester keeps them, so every requester's code finds what it
    /// built against. The `optional` flag stays this entry's: `[features]`
    /// may name it as `dep:<key>`, which cargo accepts only for an optional
    /// entry, so the caller switches an optional entry on instead.
    ///
    /// # Errors
    ///
    /// A short reason when no one entry can serve both requesters: version
    /// requirements with no common version, two different sources, or two
    /// different package renames.
    pub fn absorb(&self, requester: &Self) -> Result<Self, String> {
        let source = match (&self.source, &requester.source) {
            (Source::Registry { req: own, .. }, Source::Registry { req: theirs, .. }) => {
                if own.narrows(theirs) {
                    self.source.clone()
                } else if theirs.narrows(own) {
                    requester.source.clone()
                } else {
                    return Err(format!(
                        "the requirements `{}` and `{}` share no version one entry can pin",
                        own.text(),
                        theirs.text()
                    ));
                }
            }
            (Source::Path(own), Source::Path(theirs)) if own == theirs => Source::Path(own.clone()),
            (own, theirs) => {
                return Err(format!(
                    "one requester builds {} and the other {}",
                    own.describe(),
                    theirs.describe()
                ));
            }
        };
        if self.package != requester.package {
            return Err("the requesters rename different packages".to_owned());
        }
        Ok(Self {
            source,
            package: self.package.clone(),
            features: self
                .features
                .iter()
                .chain(&requester.features)
                .map(|(name, literal)| (name.clone(), literal.clone()))
                .collect(),
            default_features: self.default_features || requester.default_features,
            optional: self.optional,
        })
    }

    /// Render the entry as one `key = value` line.
    pub fn render(&self, key: &str) -> String {
        let mut fields: Vec<String> = Vec::new();
        if let Some(package) = &self.package {
            fields.push(format!("package = {package}"));
        }
        match &self.source {
            Source::Registry { literal, .. } => fields.push(format!("version = {literal}")),
            Source::Path(literal) => fields.push(format!("path = {literal}")),
        }
        if !self.default_features {
            fields.push("default-features = false".to_owned());
        }
        if !self.features.is_empty() {
            let literals: Vec<&str> = self.features.values().map(String::as_str).collect();
            fields.push(format!("features = [{}]", literals.join(", ")));
        }
        if self.optional {
            fields.push("optional = true".to_owned());
        }
        match (&self.source, fields.len()) {
            (Source::Registry { literal, .. }, 1) => format!("{key} = {literal}"),
            _ => format!("{key} = {{ {} }}", fields.join(", ")),
        }
    }
}

/// A version requirement, or the reason it is outside the two read forms.
fn version_req(text: &str) -> Result<VersionReq, String> {
    VersionReq::parse(text)
        .ok_or_else(|| format!("version requirement `{text}` is neither exact nor caret"))
}

/// One parsed inline-TOML value.
enum Toml {
    /// A basic string: its literal as written, and its body when it holds
    /// no escape.
    Str {
        raw: String,
        plain: Option<String>,
    },
    Bool(bool),
    Array(Vec<Self>),
    Table(Vec<(String, Self)>),
}

/// Parse one inline-TOML value off the front of `rest`.
fn toml_value(rest: &mut &str, depth: usize) -> Option<Toml> {
    if depth > MAX_DEPTH {
        return None;
    }
    *rest = rest.trim_start();
    if rest.starts_with('"') {
        return toml_string(rest);
    }
    if let Some(after) = rest.strip_prefix('[') {
        *rest = after;
        let mut items = Vec::new();
        loop {
            *rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix(']') {
                *rest = after;
                return Some(Toml::Array(items));
            }
            items.push(toml_value(rest, depth + 1)?);
            *rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix(',') {
                *rest = after;
            } else if !rest.starts_with(']') {
                return None;
            }
        }
    }
    if let Some(after) = rest.strip_prefix('{') {
        *rest = after;
        let mut fields = Vec::new();
        loop {
            *rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix('}') {
                *rest = after;
                return Some(Toml::Table(fields));
            }
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .unwrap_or(rest.len());
            let (name, after) = rest.split_at_checked(end)?;
            if name.is_empty() {
                return None;
            }
            *rest = after.trim_start().strip_prefix('=')?;
            let value = toml_value(rest, depth + 1)?;
            fields.push((name.to_owned(), value));
            *rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix(',') {
                *rest = after;
            } else if !rest.starts_with('}') {
                return None;
            }
        }
    }
    for (word, flag) in [("true", true), ("false", false)] {
        if let Some(after) = rest.strip_prefix(word) {
            *rest = after;
            return Some(Toml::Bool(flag));
        }
    }
    None
}

/// Parse one basic string off the front of `rest`.
fn toml_string(rest: &mut &str) -> Option<Toml> {
    let body = rest.strip_prefix('"')?;
    let mut escaped = false;
    let mut plain = true;
    for (at, c) in body.char_indices() {
        match (escaped, c) {
            (_, '\n') => return None,
            (true, _) => escaped = false,
            (false, '\\') => {
                escaped = true;
                plain = false;
            }
            (false, '"') => {
                let (inner, after) = body.split_at_checked(at)?;
                // The literal spans the opening quote, the body and the
                // closing quote: `at + 2` bytes of `rest`.
                let raw = rest.get(..at + 2)?.to_owned();
                *rest = after.strip_prefix('"')?;
                return Some(Toml::Str {
                    raw,
                    plain: plain.then(|| inner.to_owned()),
                });
            }
            (false, _) => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{DependencyReq, Version, VersionReq};

    fn admits(requirement: &str, version: &str) -> bool {
        let requirement = VersionReq::parse(requirement).expect("test requirement parses");
        let version = Version::parse(version).expect("test version parses");
        requirement.admits(&version)
    }

    /// Caret ranges follow Cargo: the left-most non-zero component is fixed,
    /// and the written components are the floor.
    #[test]
    fn caret_requirements_admit_exactly_cargos_range() {
        for (requirement, version) in [
            ("1", "1.0.0"),
            ("1", "1.99.3"),
            ("^1.2", "1.2.0"),
            ("0.10", "0.10.9"),
            ("0.11.26", "0.11.30"),
            ("0", "0.42.1"),
            ("0.0", "0.0.7"),
            ("0.0.3", "0.0.3"),
            ("=0.4.45", "0.4.45"),
            ("=1.0.0-rc.1", "1.0.0-rc.1"),
        ] {
            assert!(
                admits(requirement, version),
                "{requirement} admits {version}"
            );
        }
        for (requirement, version) in [
            ("1", "2.0.0"),
            ("1", "0.9.9"),
            ("1.2", "1.1.9"),
            ("0.10", "0.11.0"),
            ("0.11.26", "0.11.25"),
            ("0", "1.0.0"),
            ("0.0", "0.1.0"),
            ("0.0.3", "0.0.4"),
            ("=0.4.45", "0.4.44"),
            ("1", "1.5.0-beta.1"),
        ] {
            assert!(
                !admits(requirement, version),
                "{requirement} refuses {version}"
            );
        }
    }

    /// Requirement and entry shapes outside the read subset are refused,
    /// never guessed at.
    #[test]
    fn shapes_outside_the_subset_are_refused() {
        for text in ["~1.2", ">=1", "*", "1.2.3.4", "1, <2", "", "=1.2", "x"] {
            assert!(VersionReq::parse(text).is_none(), "{text:?} must not parse");
        }
        for line in [
            r#"a = { git = "https://example.com/a" }"#,
            r#"a = { version = "1", path = "/a" }"#,
            r#"a = { features = ["x"] }"#,
            r#"a = { version = "1", version = "2" }"#,
            r#"a = { version = "1", optional = "yes" }"#,
            r#"a = "1" trailing"#,
            r#"a = { version = "1""#,
            r"a = [[[[[]]]]]",
            r#""a" = "1""#,
            "a",
        ] {
            assert!(
                DependencyReq::parse_entry(line).is_err(),
                "{line:?} must be refused"
            );
        }
    }

    /// Every entry shape the manifest composers write round-trips through
    /// parse and render.
    #[test]
    fn composer_shapes_round_trip() {
        for line in [
            r#"indexmap = "2""#,
            r#"chrono = "=0.4.45""#,
            r#"serde = { version = "1", features = ["derive"] }"#,
            r#"base64 = { version = "0.22", optional = true }"#,
            r#"mimalloc = { version = "0.1", default-features = false, optional = true }"#,
            r#"ipe_runtime = { package = "ipe-runtime-rust", path = "ipe_runtime_dep", default-features = false, features = ["db", "json"] }"#,
            r#"wrapped = { path = "/p/with \"quote\"", features = ["a"] }"#,
        ] {
            let parsed = DependencyReq::parse_entry(line);
            assert!(
                parsed
                    .as_ref()
                    .is_ok_and(|(key, entry)| entry.render(key) == line),
                "{line:?} round-trips: {parsed:?}"
            );
        }
    }

    fn entry(line: &str) -> DependencyReq {
        DependencyReq::parse_entry(line)
            .expect("test entry parses")
            .1
    }

    /// A pin the base requirement admits replaces it, the features union, and
    /// default features turn back on when the requester keeps them.
    #[test]
    fn absorb_keeps_both_requesters_needs() {
        let merged = entry(r#"serde_json = { version = "1", features = ["preserve_order"] }"#)
            .absorb(&entry(
                r#"serde_json = { version = "=1.0.140", features = ["arbitrary_precision"] }"#,
            ))
            .map(|m| m.render("serde_json"));
        assert_eq!(
            merged.as_deref(),
            Ok(
                r#"serde_json = { version = "=1.0.140", features = ["arbitrary_precision", "preserve_order"] }"#
            )
        );
        let merged =
            entry(r#"mimalloc = { version = "0.1", optional = true, default-features = false }"#)
                .absorb(&entry(r#"mimalloc = "=0.1.48""#))
                .map(|m| m.render("mimalloc"));
        assert_eq!(
            merged.as_deref(),
            Ok(r#"mimalloc = { version = "=0.1.48", optional = true }"#)
        );
    }

    /// No one entry serves a pin outside the base range, two pins, a path
    /// against a registry crate, or two renames.
    #[test]
    fn absorb_refuses_what_no_one_entry_can_state() {
        for (base, requester) in [
            (r#"serde_json = "1""#, r#"serde_json = "=0.9.10""#),
            (r#"chrono = "=0.4.45""#, r#"chrono = "=0.4.44""#),
            (r#"a = "1""#, r#"a = "1.2""#),
            (r#"serde = "1""#, r#"serde = { path = "/w/serde" }"#),
            (r#"w = { path = "/w/a" }"#, r#"w = { path = "/w/b" }"#),
            (r#"a = { package = "x", version = "1" }"#, r#"a = "=1.0.0""#),
            (r#"a = "1""#, r#"a = "=1.0.0-rc.1""#),
        ] {
            assert!(
                entry(base).absorb(&entry(requester)).is_err(),
                "{base:?} cannot absorb {requester:?}"
            );
        }
    }
}
