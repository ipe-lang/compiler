//! The `Email.send` delivery switch and its per-provider endpoint overrides.

use super::{Doc, EnvEntry, Feature, FlagKey, Lifetime, Subsystem, UrlKey};
use crate::env_grammar::{Class, EnvFlag};

/// The URL a Resend send posts to while [`RESEND_ENDPOINT`] is unset.
pub const RESEND_DEFAULT_URL: &str = "https://api.resend.com/emails";

/// The URL a SendGrid send posts to while [`SENDGRID_ENDPOINT`] is unset.
pub const SENDGRID_DEFAULT_URL: &str = "https://api.sendgrid.com/v3/mail/send";

/// The path an Amazon SES send posts to on its region's host while
/// [`SES_ENDPOINT`] is unset.
pub const SES_DEFAULT_PATH: &str = "/v2/email/outbound-emails";

/// Whether `Email.send` delivers nothing and answers a synthetic id.
pub const DRY_RUN: FlagKey = FlagKey::new(
    "IPE_EMAIL_DRY_RUN",
    EnvFlag::Off,
    Doc {
        class: Class::Tunable,
        feature: Feature::Email,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Email,
        purpose: "`1`, `true` or `on` makes every `Email.send` deliver nothing and \
                  return a synthetic message id, for integration tests and staging \
                  environments; `0`, `false` or `off` delivers. ASCII \
                  case-insensitive; any other value, an empty one included, refuses \
                  startup, and a send while it holds one is refused, naming the \
                  variable. A message a real send refuses (no recipient, an attachment \
                  without a valid MIME type) is refused under a dry run too. Read at \
                  every send.",
    },
);

/// The operator's override of the URL a Resend send posts to.
pub const RESEND_ENDPOINT: UrlKey = UrlKey::new(
    "IPE_EMAIL_ENDPOINT_RESEND",
    "unset (https://api.resend.com/emails)",
    Doc {
        class: Class::SecurityTunable,
        feature: Feature::Email,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Email,
        purpose: "Overrides the URL `Email.send` posts Resend requests to, together \
                  with the provider's API key. Meant for test fixtures; the destination \
                  still passes the outbound-address check (`IPE_HTTP_DENY_PRIVATE`). \
                  Never set in production. A value that is not an absolute `http://` \
                  or `https://` URL naming a host of ASCII letters, digits, `-`, `.` \
                  and `_` or a bracketed IPv6 address, with no userinfo, refuses \
                  startup, and a send while it holds one is refused, naming the \
                  variable and showing the value by its length alone; it never falls \
                  back to the provider's own URL. Read at every send.",
    },
);

/// The operator's override of the URL a SendGrid send posts to.
pub const SENDGRID_ENDPOINT: UrlKey = UrlKey::new(
    "IPE_EMAIL_ENDPOINT_SENDGRID",
    "unset (https://api.sendgrid.com/v3/mail/send)",
    Doc {
        class: Class::SecurityTunable,
        feature: Feature::Email,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Email,
        purpose: "Overrides the URL `Email.send` posts SendGrid requests to, together \
                  with the provider's API key. Meant for test fixtures; the destination \
                  still passes the outbound-address check (`IPE_HTTP_DENY_PRIVATE`). \
                  Never set in production. A value that is not an absolute `http://` \
                  or `https://` URL naming a host of ASCII letters, digits, `-`, `.` \
                  and `_` or a bracketed IPv6 address, with no userinfo, refuses \
                  startup, and a send while it holds one is refused, naming the \
                  variable and showing the value by its length alone; it never falls \
                  back to the provider's own URL. Read at every send.",
    },
);

/// The operator's override of the URL an Amazon SES send posts to.
pub const SES_ENDPOINT: UrlKey = UrlKey::new(
    "IPE_EMAIL_ENDPOINT_SES",
    "unset (https://email.<region>.amazonaws.com/v2/email/outbound-emails)",
    Doc {
        class: Class::SecurityTunable,
        feature: Feature::Email,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Email,
        purpose: "Overrides the URL `Email.send` posts Amazon SES requests to, \
                  together with the request's signed AWS credentials. Meant for test \
                  fixtures; the destination still passes the outbound-address check \
                  (`IPE_HTTP_DENY_PRIVATE`). Never set in production. A value that is \
                  not an absolute `http://` or `https://` URL naming a host of ASCII \
                  letters, digits, `-`, `.` and `_` or a bracketed IPv6 address, with \
                  no userinfo, refuses startup, and a send while it holds one is \
                  refused, naming the variable and showing the value by its length \
                  alone; it never falls back to the provider's own URL. Read at every \
                  send.",
    },
);

/// This subsystem's entries.
pub const ENTRIES: &[EnvEntry] = &[
    DRY_RUN.entry(),
    RESEND_ENDPOINT.entry(),
    SENDGRID_ENDPOINT.entry(),
    SES_ENDPOINT.entry(),
];

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::env_registry::check_entries;

    const ENDPOINTS: [UrlKey; 3] = [RESEND_ENDPOINT, SENDGRID_ENDPOINT, SES_ENDPOINT];

    /// The refusals the registry judges for `name` holding `value`, unset when `None`.
    fn judged(entry: EnvEntry, value: Option<&str>) -> Vec<crate::env_grammar::EnvRefusal> {
        let name = entry.name();
        match value {
            Some(value) => crate::system::locked_set_var(name, value),
            None => crate::system::locked_remove_var(name),
        }
        let refusals = check_entries(&[entry]);
        crate::system::locked_remove_var(name);
        refusals
    }

    /// A set endpoint outside the URL form refuses startup naming the variable;
    /// a URL and unset admit.
    #[test]
    fn endpoint_overrides_refuse_a_malformed_url() {
        for key in ENDPOINTS {
            let entry = key.entry();
            let compiled = entry.feature().is_compiled();
            for refused in [
                "",
                " http://127.0.0.1/",
                "http://127.0.0.1/ ",
                "127.0.0.1:8080",
                "ftp://example.com/",
                "file:///etc/passwd",
                "http://",
                "http:///path",
                "http://:80/",
                "http://user:pw@example.com/",
                "http://example.com\\@evil/",
                "http://exa\nmple.com/",
                "http://example.com:/",
                "http://example.com:0/",
                "http://example.com:65536/",
                "http://example.com:+80/",
                "http://example.com:80:81/",
                "http://[example.com]/",
                "http://[::1]x/",
                "http://example.com/#frag",
                "http://exa%6Dple.com/",
                "http://ex\u{e4}mple.com/",
                "http://\u{ff45}xample.com/",
                "http://example.com;x/",
                "http://[:]/",
                "http://[::1%25eth0]/",
                "http://[fe80::1::2]/",
            ] {
                let refusals = judged(entry, Some(refused));
                if compiled {
                    assert_eq!(refusals.len(), 1, "{refused:?} must refuse: {refusals:?}");
                    assert!(
                        refusals
                            .iter()
                            .all(|r| r.name() == key.name() && r.to_string().contains(key.name())),
                        "{refusals:?}"
                    );
                } else {
                    assert!(refusals.is_empty(), "{refusals:?}");
                }
            }
            for admitted in [
                Some("http://127.0.0.1:8080/v3/mail/send"),
                Some("HTTPS://api.example.com"),
                Some("https://[::1]:443/emails?x=1"),
                Some("http://127.0.0.1:65535"),
                Some("http://mail_sink-1.test:080/x?y=@z\\w"),
                Some("http://[::ffff:127.0.0.1]:1/"),
                None,
            ] {
                assert!(
                    judged(entry, admitted).is_empty(),
                    "{admitted:?} must admit"
                );
            }
        }
    }

    /// A refused override is shown by its length alone: the userinfo the
    /// grammar refuses is a credential, and neither the startup refusal nor
    /// the send's message holds it.
    #[test]
    fn a_refused_endpoint_never_shows_its_value() {
        let credential = "s3cr3t-pw";
        let raw = format!("https://user:{credential}@api.example.com/emails");
        for key in ENDPOINTS {
            let refusal = key
                .parse(Ok(raw.clone()))
                .err()
                .map(|refusal| refusal.to_string())
                .unwrap_or_default();
            assert!(refusal.contains(key.name()), "{refusal}");
            assert!(!refusal.contains(credential), "credential shown: {refusal}");
            assert!(
                refusal.contains(&format!("<redacted, {} bytes>", raw.len())),
                "{refusal}"
            );
        }
    }

    /// A dry-run switch outside the flag spellings refuses startup naming the variable.
    #[test]
    fn dry_run_refuses_a_malformed_switch() {
        let entry = DRY_RUN.entry();
        let compiled = entry.feature().is_compiled();
        for refused in ["", "yes", "2", " 1"] {
            let refusals = judged(entry, Some(refused));
            if compiled {
                assert_eq!(refusals.len(), 1, "{refused:?} must refuse: {refusals:?}");
                assert!(
                    refusals.iter().all(|r| r.name() == DRY_RUN.name()),
                    "{refusals:?}"
                );
            } else {
                assert!(refusals.is_empty(), "{refusals:?}");
            }
        }
        for admitted in [Some("1"), Some("off"), Some("TRUE"), None] {
            assert!(
                judged(entry, admitted).is_empty(),
                "{admitted:?} must admit"
            );
        }
    }

    /// Each override documents its provider's own URL and names the
    /// outbound-address check its destination still passes.
    #[test]
    fn endpoint_docs_state_the_default_and_the_dial_check() {
        let deny = crate::env_registry::security::HTTP_DENY_PRIVATE.name();
        for (key, default) in [
            (RESEND_ENDPOINT, RESEND_DEFAULT_URL),
            (SENDGRID_ENDPOINT, SENDGRID_DEFAULT_URL),
            (SES_ENDPOINT, SES_DEFAULT_PATH),
        ] {
            let entry = key.entry();
            assert!(
                entry.default().to_string().contains(default),
                "{}: {}",
                key.name(),
                entry.default()
            );
            assert!(entry.purpose().contains(deny), "{}", key.name());
        }
    }
}
