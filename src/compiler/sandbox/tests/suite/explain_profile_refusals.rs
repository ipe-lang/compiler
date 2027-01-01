//! The `IPE-F4413` explain page covers every reason a capability set cannot be
//! lowered to a run-jail profile, so `ipe doc IPE-F4413` explains the refusal
//! the user was shown.

use ipe_sandbox::run_jail::ProfileError;

/// The section of the explain page that lists the profile refusals.
const SECTION: &str = "## When I cannot work out what the jail should allow";

/// The refusal after `previous`, in one chain over every variant. The match is
/// exhaustive, so a new variant fails to compile until it joins the chain.
const fn next(previous: Option<&ProfileError>) -> Option<ProfileError> {
    match previous {
        None => Some(ProfileError::UnknownDatabaseDriver),
        Some(ProfileError::UnknownDatabaseDriver) => {
            Some(ProfileError::ServedPortOutOfRange { port: 0 })
        }
        Some(ProfileError::ServedPortOutOfRange { .. }) => Some(ProfileError::SeveralListeners),
        Some(ProfileError::SeveralListeners) => None,
    }
}

/// The words the printed refusal and the explain page share for `refusal`.
const fn shared_words(refusal: &ProfileError) -> &'static str {
    match refusal {
        ProfileError::UnknownDatabaseDriver => "database driver could not be resolved",
        ProfileError::ServedPortOutOfRange { .. } => "outside `1..=65535`",
        ProfileError::SeveralListeners => {
            "reaches both a `Web` application host and `Server.listen`"
        }
    }
}

/// `text` with every run of whitespace collapsed, so line wrapping is ignored.
fn unwrapped(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn explain_page_covers_every_profile_refusal() {
    let page = ipe_diagnostics::explain_page(ipe_diagnostics::IPE_F4413).unwrap_or_default();
    let section = page
        .split_once(SECTION)
        .map(|(_, rest)| rest.split_once("\n## ").map_or(rest, |(body, _)| body))
        .map(unwrapped)
        .unwrap_or_default();

    let mut current = next(None);
    while let Some(refusal) = current {
        let words = shared_words(&refusal);
        assert!(
            unwrapped(&refusal.to_string()).contains(words),
            "the printed refusal no longer says `{words}`: {refusal}"
        );
        assert!(
            section.contains(words),
            "IPE-F4413 does not explain `{words}` under `{SECTION}`"
        );
        current = next(Some(&refusal));
    }
}
