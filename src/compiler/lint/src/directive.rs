//! The inline suppression directive, parsed once from one `--` line comment.
//!
//! Grammar of a comment body (the text after its `--`):
//!
//! ```text
//! directive = SP* "ipe-lint:" SP+ "allow" SP+ list (SP+ "--" SP+ reason)? SP*
//! list      = "all" | name ("," SP* name)*
//! reason    = any non-blank text
//! ```
//!
//! A body that does not start with `ipe-lint:` is ordinary prose and no
//! directive. Every other body is either a [`LintDirective`] or one typed
//! [`DirectiveError`]: a refused directive suppresses nothing. Only ` -- `
//! introduces a reason, and no reason word is ever read as a rule name.

use crate::registry;

/// The only verb a directive takes.
const VERB: &str = "allow";
/// The list that suppresses every rule.
const ALL: &str = "all";
/// The only spelling that introduces a reason after the list.
const REASON_MARK: &str = "--";

/// A shipped rule's name, proven by the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleName(&'static str);

impl RuleName {
    /// The rule named `word`, or [`DirectiveError::UnknownRule`] when no rule ships under it.
    ///
    /// # Errors
    /// `UnknownRule` carrying `word` when the registry has no such rule.
    pub fn parse(word: &str) -> Result<Self, DirectiveError> {
        registry::lookup(word)
            .map(|rule| Self(rule.name))
            .ok_or_else(|| DirectiveError::UnknownRule(word.to_owned()))
    }

    /// The rule's registry name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// The rules one directive suppresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Every rule (`allow all`).
    All,
    /// The named rules; non-empty by construction.
    Rules {
        /// The first rule of the list.
        first: RuleName,
        /// The rules after it.
        rest: Vec<RuleName>,
    },
}

impl Scope {
    /// Whether this scope suppresses `rule`.
    #[must_use]
    pub fn covers(&self, rule: &str) -> bool {
        match self {
            Self::All => true,
            Self::Rules { first, rest } => {
                first.as_str() == rule || rest.iter().any(|r| r.as_str() == rule)
            }
        }
    }
}

/// One parsed `-- ipe-lint: allow …` directive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintDirective {
    /// The rules it suppresses.
    pub scope: Scope,
}

/// Why an `ipe-lint:` comment is not a directive; such a comment suppresses nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectiveError {
    /// The verb after `ipe-lint:` is missing or is not `allow`.
    NotAllow,
    /// `allow` names no rule.
    EmptyRuleList,
    /// A listed name is not a shipped rule.
    UnknownRule(String),
    /// Text other than a ` -- ` reason follows the rule list.
    TrailingText(String),
    /// ` -- ` follows the rule list with no reason after it.
    EmptyReason,
}

impl DirectiveError {
    /// The one-line message reported for this refusal.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::NotAllow => {
                "an `ipe-lint:` comment must read `ipe-lint: allow <rule>`; this one is ignored"
                    .to_owned()
            }
            Self::EmptyRuleList => "this suppression names no rule, so it is ignored".to_owned(),
            Self::UnknownRule(name) => {
                format!("`{name}` is not a lint rule; this suppression is ignored")
            }
            Self::TrailingText(_) => "text after the rule list makes this suppression ignored; \
                                      introduce a reason with ` -- `"
                .to_owned(),
            Self::EmptyReason => {
                "`--` after the rule list gives no reason, so this suppression is ignored"
                    .to_owned()
            }
        }
    }

    /// The remedy line reported with [`Self::message`].
    #[must_use]
    pub const fn help(&self) -> &'static str {
        match self {
            Self::NotAllow | Self::EmptyRuleList | Self::TrailingText(_) | Self::EmptyReason => {
                "write `-- ipe-lint: allow <rule>` (or `allow <rule>, <rule>`, or `allow all`), optionally followed by ` -- <reason>`"
            }
            Self::UnknownRule(_) => {
                "check for a typo; run `ipe check lint --help` for the rule list"
            }
        }
    }
}

/// Parse one line-comment body, the text after its `--`.
///
/// `None` when the body does not start with `ipe-lint:`: the comment is prose.
/// That test is [`ipe_parse::lint_directive_body`], the one the doc extractor
/// also asks, so a comment is a directive to both or to neither.
#[must_use]
pub fn parse(comment_body: &str) -> Option<Result<LintDirective, DirectiveError>> {
    let after_keyword = ipe_parse::lint_directive_body(comment_body)?;
    Some(parse_allow(
        after_keyword.trim_end_matches(is_trailing_space),
    ))
}

/// Whether `c` separates the words of a directive.
const fn is_space(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// Whether `c` may end a comment body without being text (a CRLF's `\r` included).
const fn is_trailing_space(c: char) -> bool {
    is_space(c) || c == '\r'
}

/// Split `s` at its first separator: the leading word and the rest from that separator.
fn split_word(s: &str, stop: impl Fn(char) -> bool) -> (&str, &str) {
    s.find(stop).map_or((s, ""), |at| s.split_at(at))
}

/// Parse `SP+ "allow" SP+ list (SP+ "--" SP+ reason)?` (trailing space already removed).
fn parse_allow(rest: &str) -> Result<LintDirective, DirectiveError> {
    let Some(verb_and_list) = rest
        .strip_prefix(is_space)
        .map(|s| s.trim_start_matches(is_space))
    else {
        return Err(DirectiveError::NotAllow);
    };
    let (verb, list) = split_word(verb_and_list, is_space);
    if verb != VERB {
        return Err(DirectiveError::NotAllow);
    }
    let list = list.trim_start_matches(is_space);
    if list.is_empty() {
        return Err(DirectiveError::EmptyRuleList);
    }
    parse_list(list).map(|scope| LintDirective { scope })
}

/// Parse `"all" | name ("," SP* name)*` and any reason, covering all of `list` (non-empty).
fn parse_list(list: &str) -> Result<Scope, DirectiveError> {
    let is_name_end = |c: char| c == ',' || is_space(c);
    let (first_word, mut rest) = split_word(list, is_name_end);
    if first_word == ALL {
        return end_of_list(rest).map(|()| Scope::All);
    }
    let first = RuleName::parse(first_word)?;
    let mut others = Vec::new();
    while let Some(after_comma) = rest.strip_prefix(',') {
        let (word, after_word) = split_word(after_comma.trim_start_matches(is_space), is_name_end);
        if word.is_empty() {
            return Err(DirectiveError::TrailingText(rest.to_owned()));
        }
        others.push(RuleName::parse(word)?);
        rest = after_word;
    }
    end_of_list(rest).map(|()| Scope::Rules {
        first,
        rest: others,
    })
}

/// Accept the text after the list only when it is blank or a ` -- ` reason.
///
/// The reason is checked for presence and otherwise ignored: it documents the
/// suppression for a reader and changes nothing it covers.
fn end_of_list(rest: &str) -> Result<(), DirectiveError> {
    let text = rest.trim_start_matches(is_space);
    if text.is_empty() {
        return Ok(());
    }
    let refused = || DirectiveError::TrailingText(text.to_owned());
    // The list's last word ends at a space or a comma, so a mark not set off
    // by a space (`,--`) is trailing text.
    if !rest.starts_with(is_space) {
        return Err(refused());
    }
    let after_mark = text.strip_prefix(REASON_MARK).ok_or_else(refused)?;
    if after_mark.is_empty() {
        return Err(DirectiveError::EmptyReason);
    }
    if after_mark.starts_with(is_space) {
        Ok(())
    } else {
        Err(refused())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(scope: &Scope) -> Vec<&'static str> {
        match scope {
            Scope::All => vec![ALL],
            Scope::Rules { first, rest } => std::iter::once(first)
                .chain(rest)
                .map(|r| r.as_str())
                .collect(),
        }
    }

    fn parsed(body: &str) -> Option<Result<Vec<&'static str>, DirectiveError>> {
        parse(body).map(|r| r.map(|d| rules(&d.scope)))
    }

    /// Prose comments are no directive at all.
    #[test]
    fn prose_is_not_a_directive() {
        assert_eq!(parsed(" a plain comment"), None);
        assert_eq!(parsed(" see ipe-lint: allow prim-param"), None);
        assert_eq!(parsed("- ipe-lint: allow prim-param"), None);
    }

    /// The accepted forms: one rule, a comma list, and `all`.
    #[test]
    fn accepted_forms_parse() {
        assert_eq!(
            parsed(" ipe-lint: allow prim-param"),
            Some(Ok(vec!["prim-param"]))
        );
        assert_eq!(
            parsed(" ipe-lint: allow prim-param, adjacent-bools\r"),
            Some(Ok(vec!["prim-param", "adjacent-bools"]))
        );
        assert_eq!(
            parsed(" ipe-lint: allow prim-param,adjacent-bools  "),
            Some(Ok(vec!["prim-param", "adjacent-bools"]))
        );
        assert_eq!(parsed(" ipe-lint: allow all"), Some(Ok(vec![ALL])));
    }

    /// A ` -- ` reason is accepted and no word of it widens the scope.
    #[test]
    fn a_marked_reason_keeps_the_listed_rules_only() {
        assert_eq!(
            parsed(" ipe-lint: allow prim-param -- unlike adjacent-bools"),
            Some(Ok(vec!["prim-param"]))
        );
        assert_eq!(
            parsed(" ipe-lint: allow prim-param, adjacent-bools\t--\tall of it\r"),
            Some(Ok(vec!["prim-param", "adjacent-bools"]))
        );
        assert_eq!(parsed(" ipe-lint: allow all -- why"), Some(Ok(vec![ALL])));
    }

    /// ` -- ` with no reason after it refuses the whole directive.
    #[test]
    fn a_reason_mark_without_a_reason_is_refused() {
        for body in [
            " ipe-lint: allow prim-param --",
            " ipe-lint: allow prim-param --   \r",
            " ipe-lint: allow all --",
        ] {
            assert_eq!(
                parsed(body),
                Some(Err(DirectiveError::EmptyReason)),
                "{body:?}"
            );
        }
    }

    /// Any other text after the list refuses the whole directive.
    #[test]
    fn trailing_text_refuses_the_directive() {
        assert_eq!(
            parsed(" ipe-lint: allow prim-param — unlike adjacent-bools"),
            Some(Err(DirectiveError::TrailingText(
                "— unlike adjacent-bools".to_owned()
            )))
        );
        assert_eq!(
            parsed(" ipe-lint: allow prim-param adjacent-bools"),
            Some(Err(DirectiveError::TrailingText(
                "adjacent-bools".to_owned()
            )))
        );
        assert_eq!(
            parsed(" ipe-lint: allow all prim-param"),
            Some(Err(DirectiveError::TrailingText("prim-param".to_owned())))
        );
        assert_eq!(
            parsed(" ipe-lint: allow prim-param,"),
            Some(Err(DirectiveError::TrailingText(",".to_owned())))
        );
        for (body, text) in [
            (" ipe-lint: allow prim-param why", "why"),
            (" ipe-lint: allow prim-param --why", "--why"),
            (" ipe-lint: allow prim-param - why", "- why"),
            (" ipe-lint: allow prim-param – why", "– why"),
            (" ipe-lint: allow prim-param --- why", "--- why"),
        ] {
            assert_eq!(
                parsed(body),
                Some(Err(DirectiveError::TrailingText(text.to_owned()))),
                "{body:?}"
            );
        }
    }

    /// One unknown name refuses the whole list.
    #[test]
    fn an_unknown_name_refuses_the_list() {
        assert_eq!(
            parsed(" ipe-lint: allow prim-param, adjasent-bools"),
            Some(Err(DirectiveError::UnknownRule(
                "adjasent-bools".to_owned()
            )))
        );
    }

    /// A missing or wrong verb, and an empty list, are refusals.
    #[test]
    fn a_malformed_head_is_refused() {
        assert_eq!(parsed(" ipe-lint:"), Some(Err(DirectiveError::NotAllow)));
        assert_eq!(
            parsed(" ipe-lint:allow prim-param"),
            Some(Err(DirectiveError::NotAllow))
        );
        assert_eq!(
            parsed(" ipe-lint: alow prim-param"),
            Some(Err(DirectiveError::NotAllow))
        );
        assert_eq!(
            parsed(" ipe-lint: allow"),
            Some(Err(DirectiveError::EmptyRuleList))
        );
        assert_eq!(
            parsed(" ipe-lint: allow   \r"),
            Some(Err(DirectiveError::EmptyRuleList))
        );
    }

    /// No rule name can be read as list syntax: never `all`, and never holding
    /// a comma, whitespace or `--`.
    #[test]
    fn registry_names_are_directive_tokens() {
        for rule in registry::RULES {
            let name = rule.name;
            assert!(
                !name.is_empty()
                    && name != ALL
                    && !name.contains(',')
                    && !name.contains(char::is_whitespace)
                    && !name.contains("--"),
                "rule name `{name}` collides with the directive grammar"
            );
        }
    }
}
