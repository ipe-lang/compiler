//! What the project resolver decided each name occurrence of one module means.
//!
//! A rule that advises on what a name *is* — a stdlib entry function, a
//! parameter's binder — reads it here, never from the name's spelling: an
//! import alias, a shadowing `let` or a user module that reuses a stdlib name
//! would otherwise read as something it is not. [`ResolvedNames::project`] is
//! the one builder, shared by every caller that owns the project resolver (the
//! CLI and the LSP); it copies the resolver's [`NameIndex`] out of its interner
//! so the linter needs neither the database nor its lock.
//!
//! The projection also records the exact text it was taken from. Its spans
//! index that text only, so [`Resolution::names_for`] answers nothing for any
//! other text: a span of one text never selects bytes of another.

use std::collections::BTreeMap;

use ipe_canon::name_index::{DeclHome, NameIndex, Target};
use ipe_diagnostics::Span;
use ipe_intern::{Interner, Symbol};

/// What one name occurrence resolved to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Resolved {
    /// A declaration of a module: the declaring module's path and the name.
    Decl {
        /// The declaring module's dotted path segments.
        module: Vec<String>,
        /// The declared name.
        name: String,
    },
    /// A lexical binder the user wrote, at its own span.
    Local {
        /// The span of the binder the occurrence refers to.
        binder: Span,
    },
}

/// The resolver's answers for one module, by occurrence span.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResolvedNames {
    /// The exact source text the resolved spans index.
    text: String,
    /// Each projected occurrence, in span order.
    by_span: BTreeMap<Span, Resolved>,
}

impl ResolvedNames {
    /// Project the resolver's `names` for the module whose source is `text`.
    ///
    /// A target the linter has no use for (a constructor, a kernel with no
    /// Ipê declaration, a poisoned name, a synthetic binder) is left out, and
    /// so is any entry naming a symbol `interner` cannot resolve.
    #[must_use]
    pub fn project(names: &NameIndex, interner: &Interner, text: &str) -> Self {
        let by_span = names
            .entries()
            .filter_map(|(span, target)| project_target(target, interner).map(|r| (span, r)))
            .collect();
        Self {
            text: text.to_owned(),
            by_span,
        }
    }

    /// What the occurrence at `span` resolved to, if it was projected.
    #[must_use]
    pub fn get(&self, span: Span) -> Option<&Resolved> {
        self.by_span.get(&span)
    }

    /// Every projected occurrence, in span order.
    pub fn entries(&self) -> impl Iterator<Item = (Span, &Resolved)> {
        self.by_span
            .iter()
            .map(|(span, resolved)| (*span, resolved))
    }

    /// A projection over `text` from literal rows, for unit tests.
    #[cfg(test)]
    #[must_use]
    pub fn from_rows(text: &str, rows: impl IntoIterator<Item = (Span, Resolved)>) -> Self {
        Self {
            text: text.to_owned(),
            by_span: rows.into_iter().collect(),
        }
    }
}

/// The span of the `nth` (from zero) occurrence of `word` in `text` that is a
/// whole name, for unit-test fixture rows.
///
/// An occurrence counts only when no identifier character touches either end,
/// so `port` never selects the tail of `import`. `None` when there is no such
/// occurrence: a fixture row naming a missing word fails loudly instead of
/// resolving some other span.
#[cfg(test)]
#[must_use]
pub fn word_span(text: &str, word: &str, nth: usize) -> Option<Span> {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_' || c == '\'';
    let (lo, _) = text
        .match_indices(word)
        .filter(|(at, _)| {
            let before = text.get(..*at).and_then(|s| s.chars().next_back());
            let after = text
                .get(at.saturating_add(word.len())..)
                .and_then(|s| s.chars().next());
            !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
        })
        .nth(nth)?;
    let lo = u32::try_from(lo).ok()?;
    let hi = lo.checked_add(u32::try_from(word.len()).ok()?)?;
    Some(Span::new(lo, hi))
}

#[cfg(test)]
mod tests {
    use super::word_span;
    use ipe_diagnostics::Span;

    #[test]
    fn a_word_span_never_selects_the_inside_of_a_longer_name() {
        let text = "import Ipe.Net\nconnect port = Net.fromInt port\n";
        assert_eq!(word_span(text, "port", 0), Some(Span::new(23, 27)));
        assert_eq!(word_span(text, "port", 1), Some(Span::new(42, 46)));
        assert_eq!(word_span(text, "port", 2), None);
        assert_eq!(word_span(text, "Net.fromInt", 0), Some(Span::new(30, 41)));
        assert_eq!(word_span("ports", "port", 0), None);
    }
}

/// The projection of one resolver target, or `None` when it is left out.
fn project_target(target: &Target, interner: &Interner) -> Option<Resolved> {
    match target {
        Target::TopLevel { home, name }
        | Target::Kernel {
            id: _,
            declared: Some(DeclHome { module: home, name }),
        } => decl(home, *name, interner),
        Target::Local(site) => site.location().map(|binder| Resolved::Local { binder }),
        Target::Kernel {
            id: _,
            declared: None,
        }
        | Target::Ctor { .. }
        | Target::Poisoned => None,
    }
}

/// The declaration `home.name`, or `None` when a symbol does not resolve.
fn decl(home: &[Symbol], name: Symbol, interner: &Interner) -> Option<Resolved> {
    let module = home
        .iter()
        .map(|segment| interner.resolve(*segment).map(str::to_owned))
        .collect::<Option<Vec<String>>>()?;
    let name = interner.resolve(name)?.to_owned();
    Some(Resolved::Decl { module, name })
}

/// Whether a module handed to the linter carries the resolver's answers.
///
/// Every construction site states which case it is: a caller with the project
/// resolver passes [`Resolution::Resolved`]; a caller without one, or a module
/// the resolver refused, passes [`Resolution::Unresolved`]. A rule that needs
/// resolution stays silent on an unresolved module.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Resolution {
    /// The module was resolved through the project resolver.
    Resolved(ResolvedNames),
    /// The module has no resolution.
    Unresolved,
}

impl Resolution {
    /// The resolved names when they were projected from exactly `text`.
    #[must_use]
    pub fn names_for(&self, text: &str) -> Option<&ResolvedNames> {
        match self {
            Self::Resolved(names) if names.text == text => Some(names),
            Self::Resolved(_) | Self::Unresolved => None,
        }
    }
}
