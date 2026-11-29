//! The single source of truth for the stdlib short-name rule, shared by every
//! stage that must turn a dotted stdlib module path into its short query form
//! (`ipe doc`, the LSP, the coverage report, canon's placement classifier, the
//! unifier's `Ipe`-rooted check).

/// The reserved root module segment of every compiled-source stdlib path.
///
/// `Ipe.List`, `Ipe.Task`, … — a user module can never occupy this
/// namespace, so an `Ipe`-rooted path is always the stdlib spelling of a
/// builtin, never a user shadow.
pub const STDLIB_ROOT: &str = "Ipe";

/// The short query name for a dotted stdlib path.
///
/// `"Ipe.List"` → `"List"`; `"Ipe.Html.Attributes"` → `"Html.Attributes"`;
/// `"Main"` → `"Main"` (no root). Segment-bounded: the root must be exactly
/// [`STDLIB_ROOT`] followed by `.`, so `"Ipeline.X"` is left unchanged rather
/// than losing its first four letters to a bare text-prefix strip.
#[must_use]
pub fn stdlib_short_name(dotted: &str) -> &str {
    dotted
        .strip_prefix(STDLIB_ROOT)
        .and_then(|rest| rest.strip_prefix('.'))
        .unwrap_or(dotted)
}

#[cfg(test)]
mod tests {
    use super::{STDLIB_ROOT, stdlib_short_name};

    #[test]
    fn strips_the_stdlib_root_segment() {
        assert_eq!(stdlib_short_name("Ipe.List"), "List");
        assert_eq!(stdlib_short_name("Ipe.Html.Attributes"), "Html.Attributes");
    }

    #[test]
    fn leaves_a_lookalike_prefix_unchanged() {
        // Segment-bounded: `Ipeline` shares `Ipe`'s first three letters but is
        // not the stdlib root, so nothing is stripped.
        assert_eq!(stdlib_short_name("Ipeline.X"), "Ipeline.X");
    }

    #[test]
    fn leaves_an_unrooted_name_unchanged() {
        assert_eq!(stdlib_short_name("List"), "List");
    }

    #[test]
    fn root_constant_matches_the_rule() {
        assert_eq!(stdlib_short_name(&format!("{STDLIB_ROOT}.List")), "List");
    }
}
