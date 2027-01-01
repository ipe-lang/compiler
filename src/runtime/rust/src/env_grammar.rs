//! The accepted forms of operator environment variables and their refusals.
//!
//! A [`Grammar`] names the one form a registered variable accepts. Every parser
//! here refuses a present value outside that form with an [`EnvRefusal`] that
//! names the variable and the form, so a typo never selects a default. The
//! registry ([`crate::env_registry`]) binds each variable name to one grammar.

use crate::system::{Render, ScrubbedDisplay, refusal_text};

/// How a variable's value may be shown and documented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// A runtime knob that changes behaviour or performance.
    Tunable,
    /// A credential: its value never reaches a message or a log line.
    Secret,
    /// A security-boundary switch: loosening it widens the trust boundary.
    SecurityTunable,
    /// Set by an Ipê supervisor on a child process, never by an operator.
    Internal,
}

/// The one form a registered variable accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grammar {
    /// A TCP port a listener may bind: ASCII digits, `1..=65535`.
    Port,
    /// A boolean switch: [`EnvFlag`].
    Flag,
    /// One name of a closed, lowercase set, matched after an ASCII-lowercase fold.
    Choice(&'static [&'static str]),
    /// A decimal ceiling under [`crate::system::EnvCeiling`]'s rules.
    Ceiling(crate::system::EnvCeiling),
    /// A host list under [`crate::inbound_authority::DeclaredNames::parse`]'s rules.
    HostNames,
    /// A credential: any non-empty Unicode text, never shown in a refusal.
    Secret,
    /// An absolute `http` or `https` URL under [`HttpUrl::parse`]'s rules.
    HttpUrl,
    /// A name no longer read; setting it is refused.
    Retired {
        /// The variable that replaced it, if any.
        use_instead: Option<&'static str>,
    },
    /// A form its one reader judges where it reads it, never refused at
    /// startup.
    Reader,
    /// A jail launcher's attested roots, never refused.
    ///
    /// A value [`crate::scratch_core::JailAttestation::parse`] cannot read
    /// attests nothing, so it narrows trust rather than refusing startup.
    JailRoots,
    /// Half of a pair another variable's parser reads, refused alone only when
    /// it is not Unicode.
    ///
    /// Whether a Unicode value is accepted depends on the partner's value, so
    /// only the parser reading both judges it; a non-Unicode one is in no
    /// backend's form, and the program's reader would see it as unset.
    Paired {
        /// The partner variable, whose value selects how this one is read.
        by: &'static str,
        /// The accepted form, as the phrase completing "`NAME` must be …".
        rule: &'static str,
    },
}

impl Grammar {
    /// The accepted form, as the phrase completing "`NAME` must be …".
    #[must_use]
    pub fn expected(&self) -> String {
        match self {
            Self::Port => "a TCP port in 1..=65535".to_owned(),
            Self::Flag => format!("one of {}", EnvFlag::SPELLINGS.join(", ")),
            Self::Choice(names) => format!("one of {}", names.join(", ")),
            Self::Ceiling(ceiling) => format!("a {}", ceiling.unit()),
            Self::HostNames => {
                "a comma-separated list of DNS names or dot-prefixed DNS suffixes".to_owned()
            }
            Self::Secret => "a non-empty value".to_owned(),
            Self::HttpUrl => "an absolute http:// or https:// URL naming a host (ASCII \
                              letters, digits, `-`, `.` and `_`, or a bracketed IPv6 \
                              address) and any port in 1-65535, with no userinfo, fragment, \
                              whitespace or control character"
                .to_owned(),
            Self::Retired { use_instead } => use_instead.map_or_else(
                || "unset (it is no longer read)".to_owned(),
                |name| format!("unset (it is no longer read; use {name})"),
            ),
            Self::JailRoots => format!(
                "a comma-separated list of at most {} decimal dev:ino pairs",
                crate::scratch_core::JAIL_ATTESTATION_MAX_ROOTS
            ),
            Self::Paired { rule, .. } => (*rule).to_owned(),
            Self::Reader => "a value its reader accepts".to_owned(),
        }
    }

    /// Whether a value refused under this grammar can hold a credential, so its
    /// refusal shows it by length alone whatever the variable's class.
    ///
    /// A URL can: the userinfo its grammar refuses, or a token in its query.
    /// So can a pair half: only a credential variable is read in a pair.
    #[must_use]
    pub const fn may_carry_credential(self) -> bool {
        match self {
            Self::Secret | Self::HttpUrl | Self::Paired { .. } | Self::Reader => true,
            Self::Port
            | Self::Flag
            | Self::Choice(_)
            | Self::Ceiling(_)
            | Self::HostNames
            | Self::Retired { .. }
            | Self::JailRoots => false,
        }
    }

    /// Judges a raw lookup of `name` against this grammar.
    ///
    /// # Errors
    ///
    /// The refusal naming `name` when the value is present but not in this form,
    /// or present at all for a retired name.
    pub fn check(
        self,
        name: &'static str,
        class: Class,
        raw: Result<String, std::env::VarError>,
    ) -> Result<(), EnvRefusal> {
        match self {
            Self::Port => judge(name, self, class, raw, ListenPort::parse).map(drop),
            Self::Flag => judge(name, self, class, raw, EnvFlag::parse).map(drop),
            Self::Choice(names) => judge(name, self, class, raw, |v| choose(names, v)).map(drop),
            Self::Ceiling(ceiling) => ceiling.parse(raw).map(drop).map_err(EnvRefusal::Ceiling),
            Self::HostNames => host_names(name, raw).map(drop),
            Self::Secret => judge(name, self, class, raw, |_| Some(())).map(drop),
            Self::HttpUrl => judge(name, self, class, raw, HttpUrl::parse).map(drop),
            Self::Retired { use_instead } => match raw {
                Err(std::env::VarError::NotPresent) => Ok(()),
                Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
                    Err(EnvRefusal::Retired { name, use_instead })
                }
            },
            Self::Paired { .. } => match raw {
                Err(std::env::VarError::NotUnicode(os)) => Err(EnvRefusal::NotUnicode {
                    name,
                    grammar: self,
                    class,
                    shown: Shown::of(class, self, os.as_encoded_bytes()),
                }),
                Ok(_) | Err(std::env::VarError::NotPresent) => Ok(()),
            },
            Self::JailRoots | Self::Reader => Ok(()),
        }
    }
}

/// Judges a raw lookup of `name` with `parse`, the grammar's own parser.
///
/// An unset variable is `Ok(None)`; an empty or non-Unicode value is refused
/// before `parse` sees it.
///
/// # Errors
///
/// The refusal naming `name` and `grammar` when the value is present but empty,
/// not Unicode, or refused by `parse`.
pub fn judge<T>(
    name: &'static str,
    grammar: Grammar,
    class: Class,
    raw: Result<String, std::env::VarError>,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<Option<T>, EnvRefusal> {
    match raw {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(os)) => Err(EnvRefusal::NotUnicode {
            name,
            grammar,
            class,
            shown: Shown::of(class, grammar, os.as_encoded_bytes()),
        }),
        Ok(value) if value.is_empty() => Err(EnvRefusal::Empty {
            name,
            grammar,
            class,
        }),
        Ok(value) => parse(&value)
            .map(Some)
            .ok_or_else(|| EnvRefusal::Malformed {
                name,
                grammar,
                class,
                shown: Shown::of(class, grammar, value.as_bytes()),
            }),
    }
}

/// Judges a raw lookup of the host list `name`; unset is the empty set.
///
/// A refusal names the variable and the refused item's position, never the
/// value.
///
/// # Errors
///
/// [`EnvRefusal::HostNames`] naming `name` when the value is set but is not a
/// host list, a non-Unicode item refused as malformed.
pub fn host_names(
    name: &'static str,
    raw: Result<String, std::env::VarError>,
) -> Result<crate::inbound_authority::DeclaredNames, EnvRefusal> {
    use crate::inbound_authority::{DeclaredNames, HostListRefusal, MAX_DECLARED_NAMES};
    let refused = |refusal| EnvRefusal::HostNames { name, refusal };
    match raw {
        Err(std::env::VarError::NotPresent) => Ok(DeclaredNames::none()),
        Err(std::env::VarError::NotUnicode(os)) => {
            let index = os
                .as_encoded_bytes()
                .split(|b| *b == b',')
                .position(|item| std::str::from_utf8(item).is_err())
                .unwrap_or(0);
            Err(refused(if index < MAX_DECLARED_NAMES {
                HostListRefusal::Malformed { index }
            } else {
                HostListRefusal::TooMany
            }))
        }
        Ok(value) => DeclaredNames::parse(&value).map_err(refused),
    }
}

/// The member of `names` that `raw` spells, after an ASCII-lowercase fold.
#[must_use]
pub fn choose(names: &'static [&'static str], raw: &str) -> Option<&'static str> {
    names
        .iter()
        .copied()
        .find(|name| raw.eq_ignore_ascii_case(name))
}

/// A boolean switch: exactly `1`, `true`, `on` or `0`, `false`, `off`, after an
/// ASCII-lowercase fold.
///
/// Surrounding whitespace is refused, not trimmed, so a quoting slip in a
/// deployment file is reported instead of read as a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvFlag {
    /// `1`, `true` or `on`.
    On,
    /// `0`, `false` or `off`.
    Off,
}

impl EnvFlag {
    /// Every accepted spelling, as a refusal lists them.
    pub const SPELLINGS: [&'static str; 6] = ["1", "true", "on", "0", "false", "off"];

    /// The switch `raw` spells, or `None` for any other text.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let on = ["1", "true", "on"];
        let off = ["0", "false", "off"];
        if on.iter().any(|s| raw.eq_ignore_ascii_case(s)) {
            Some(Self::On)
        } else if off.iter().any(|s| raw.eq_ignore_ascii_case(s)) {
            Some(Self::Off)
        } else {
            None
        }
    }
}

/// A TCP port an HTTP listener may bind: `1..=65535`.
///
/// `0` (an OS-chosen ephemeral port the caller cannot reach) has no
/// representation, so neither an environment value nor a program value can
/// request it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenPort(std::num::NonZeroU16);

impl ListenPort {
    /// The port an environment value spells, or `None` for empty, non-numeric,
    /// signed, padded, `0`, or out-of-range text.
    ///
    /// Only ASCII digits are admitted: `u16`'s `FromStr` alone also accepts a
    /// leading `+`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        raw.parse::<u16>()
            .ok()
            .and_then(std::num::NonZeroU16::new)
            .map(Self)
    }

    /// The port a program's integer names, or `None` outside `1..=65535`.
    #[must_use]
    pub fn from_program(port: i64) -> Option<Self> {
        u16::try_from(port)
            .ok()
            .and_then(std::num::NonZeroU16::new)
            .map(Self)
    }

    /// The port number.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

/// An absolute `http` or `https` URL a request is posted to.
///
/// Built only by [`HttpUrl::parse`]: the scheme (ASCII case-insensitive),
/// `://`, then an authority: a non-empty host of ASCII letters, digits, `-`,
/// `.` and `_`, or a bracketed IPv6 address, then any written port as digits
/// in `1..=65535`; no fragment, whitespace or control character anywhere. The
/// host alphabet leaves the request client's parser no percent-escape, IDNA
/// mapping, userinfo or backslash to reinterpret; it still lowercases the host
/// and reads an all-numeric name (`2130706433`, `0x7f.1`) as an IPv4 address,
/// so no decision rests on this host's text: the SSRF guard judges the address
/// the client parsed. The request client parses it again at use, so this is
/// the first of two gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpUrl(String);

impl HttpUrl {
    /// The URL `raw` spells, or `None` for any text outside the form.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        let rest = ["https://", "http://"].iter().find_map(|scheme| {
            raw.get(..scheme.len())
                .filter(|head| head.eq_ignore_ascii_case(scheme))
                .and_then(|_| raw.get(scheme.len()..))
        })?;
        if rest.contains('#') {
            return None;
        }
        let authority = rest.split(['/', '?']).next()?;
        let port = authority_port(authority)?;
        let port_ok = port.is_none_or(|port| {
            port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 0)
        });
        port_ok.then(|| Self(raw.to_owned()))
    }

    /// The URL's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The URL's text, owned.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

/// `authority`'s written port, `Some(None)` when it writes none, or `None`
/// when its host is neither a bracketed IPv6 address nor a non-empty run of
/// ASCII letters, digits, `-`, `.` and `_`, or text other than `:port`
/// follows the host.
fn authority_port(authority: &str) -> Option<Option<&str>> {
    let after = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (literal, after) = bracketed.split_once(']')?;
            literal.parse::<std::net::Ipv6Addr>().ok()?;
            after
        }
        None => {
            let host_len = authority
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
                .count();
            if host_len == 0 {
                return None;
            }
            authority.get(host_len..)?
        }
    };
    match after.strip_prefix(':') {
        Some(port) => Some(Some(port)),
        None => after.is_empty().then_some(None),
    }
}

/// A refused value as its refusal shows it.
///
/// Built only by [`Shown::of`]: a [`Class::Secret`] value, or one refused
/// under a grammar whose text can carry a credential
/// ([`Grammar::may_carry_credential`]), is shown by length alone, so its text
/// cannot reach a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shown {
    /// The value, truncated and held raw; a refusal's render quotes it.
    Value(crate::system::ShownEnvValue),
    /// A secret's value, shown only by its length.
    Redacted {
        /// The value's length in bytes.
        bytes: usize,
    },
}

impl Shown {
    /// The form `raw`, read from a variable of `class` under `grammar`, takes
    /// in a refusal.
    #[must_use]
    pub fn of(class: Class, grammar: Grammar, raw: &[u8]) -> Self {
        match class {
            Class::Secret => Self::Redacted { bytes: raw.len() },
            Class::Tunable | Class::SecurityTunable | Class::Internal
                if grammar.may_carry_credential() =>
            {
                Self::Redacted { bytes: raw.len() }
            }
            Class::Tunable | Class::SecurityTunable | Class::Internal => {
                Self::Value(crate::system::shown_env_value(raw))
            }
        }
    }

    /// Writes the value quoted in `out`'s mode, or a secret's length alone in
    /// every mode.
    fn render(&self, out: &mut Render) -> std::fmt::Result {
        use std::fmt::Write as _;
        match self {
            Self::Value(value) => {
                value.render(out);
                Ok(())
            }
            Self::Redacted { bytes } => write!(out, "<redacted, {bytes} bytes>"),
        }
    }
}

/// A present environment value its variable's grammar refuses, naming the
/// variable and the accepted form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvRefusal {
    /// The value is not in the variable's form.
    Malformed {
        /// The variable.
        name: &'static str,
        /// The form it accepts.
        grammar: Grammar,
        /// How it is shown.
        class: Class,
        /// The refused value, as shown.
        shown: Shown,
    },
    /// The value is not valid Unicode.
    NotUnicode {
        /// The variable.
        name: &'static str,
        /// The form it accepts.
        grammar: Grammar,
        /// How it is shown.
        class: Class,
        /// The refused bytes, as shown.
        shown: Shown,
    },
    /// The variable is set to the empty string.
    Empty {
        /// The variable.
        name: &'static str,
        /// The form it accepts.
        grammar: Grammar,
        /// How it is shown.
        class: Class,
    },
    /// A ceiling's own refusal.
    Ceiling(crate::system::EnvCeilingRefusal),
    /// A host list's own refusal; it never echoes the value.
    HostNames {
        /// The variable.
        name: &'static str,
        /// Why the list is refused.
        refusal: crate::inbound_authority::HostListRefusal,
    },
    /// A name no longer read is set.
    Retired {
        /// The retired variable.
        name: &'static str,
        /// The variable that replaced it, if any.
        use_instead: Option<&'static str>,
    },
}

impl EnvRefusal {
    /// The refused variable.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Malformed { name, .. }
            | Self::NotUnicode { name, .. }
            | Self::Empty { name, .. }
            | Self::HostNames { name, .. }
            | Self::Retired { name, .. } => name,
            Self::Ceiling(refusal) => refusal.name(),
        }
    }
}

/// The advice closing a refusal of a variable of `class`.
fn class_note(out: &mut Render, class: Class) -> std::fmt::Result {
    use std::fmt::Write as _;
    match class {
        Class::Internal => out.write_str(
            "; it is set by the dev supervisor (`ipe dev watch` or the dev console) or by \
             `ipe release run`, so restart the command that set it",
        ),
        Class::Tunable | Class::Secret | Class::SecurityTunable => Ok(()),
    }
}

impl ScrubbedDisplay for EnvRefusal {
    fn render(&self, out: &mut Render) -> std::fmt::Result {
        use std::fmt::Write as _;
        match self {
            Self::Malformed {
                name,
                grammar,
                class,
                shown,
            } => {
                write!(out, "{name} must be {} (got ", grammar.expected())?;
                shown.render(out)?;
                out.write_char(')')?;
                class_note(out, *class)
            }
            Self::NotUnicode {
                name,
                grammar,
                class,
                shown,
            } => {
                write!(out, "{name} must be {} (got ", grammar.expected())?;
                shown.render(out)?;
                out.write_str(", which is not valid Unicode)")?;
                class_note(out, *class)
            }
            Self::Empty {
                name,
                grammar,
                class,
            } => {
                write!(
                    out,
                    "{name} must be {} (got an empty value)",
                    grammar.expected()
                )?;
                class_note(out, *class)
            }
            Self::Ceiling(refusal) => refusal.render(out),
            Self::HostNames { name, refusal } => write!(out, "{name} {refusal}"),
            Self::Retired { name, use_instead } => match use_instead {
                Some(other) => write!(out, "{name} is no longer read; set {other} instead"),
                None => write!(out, "{name} is no longer read; unset it"),
            },
        }
    }
}

/// The text value: the refused value raw (see [`ScrubbedDisplay`]).
impl std::fmt::Display for EnvRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&refusal_text(self))
    }
}

impl std::error::Error for EnvRefusal {}

impl From<EnvRefusal> for crate::error::IpeError {
    fn from(refusal: EnvRefusal) -> Self {
        Self::invalid_input(refusal_text(&refusal))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::env::VarError;

    const NAME: &str = "IPE_GRAMMAR_PROBE";

    fn port(raw: &str) -> Result<Option<ListenPort>, EnvRefusal> {
        judge(
            NAME,
            Grammar::Port,
            Class::Tunable,
            Ok(raw.to_owned()),
            ListenPort::parse,
        )
    }

    #[test]
    fn port_refuses_every_text_outside_one_to_65535() {
        for raw in [
            " 8080",
            "8080 ",
            "\t8080",
            "+8080",
            "-1",
            "0",
            "65536",
            "99999",
            "8o80",
            "0x1F90",
            "８０８０",
        ] {
            let refusal = port(raw);
            assert!(
                matches!(refusal, Err(EnvRefusal::Malformed { name: NAME, .. })),
                "{raw:?} must be refused: {refusal:?}"
            );
            let Err(refusal) = refusal else { return };
            let text = refusal.to_string();
            assert!(
                text.starts_with(&format!("{NAME} must be a TCP port in 1..=65535 (got \"")),
                "{text}"
            );
        }
        assert!(matches!(
            port(""),
            Err(EnvRefusal::Empty { name: NAME, .. })
        ));
    }

    #[test]
    fn port_accepts_both_bounds() {
        assert_eq!(port("1").ok().flatten().map(ListenPort::get), Some(1));
        assert_eq!(
            port("65535").ok().flatten().map(ListenPort::get),
            Some(65535)
        );
        assert_eq!(
            judge(
                NAME,
                Grammar::Port,
                Class::Tunable,
                Err(VarError::NotPresent),
                ListenPort::parse
            ),
            Ok(None)
        );
    }

    #[test]
    fn program_port_refuses_zero_and_out_of_range() {
        for port in [0, -1, 65_536, 70_000, i64::MAX, i64::MIN] {
            assert_eq!(ListenPort::from_program(port), None, "{port}");
        }
        assert_eq!(ListenPort::from_program(1).map(ListenPort::get), Some(1));
        assert_eq!(
            ListenPort::from_program(65_535).map(ListenPort::get),
            Some(65_535)
        );
    }

    #[test]
    fn flag_refuses_every_spelling_outside_its_six() {
        for raw in ["", " on", "on ", "yes", "no", "2", "enabled", "onn"] {
            assert_eq!(EnvFlag::parse(raw), None, "{raw:?}");
        }
        assert_eq!(EnvFlag::parse("ON"), Some(EnvFlag::On));
        assert_eq!(EnvFlag::parse("True"), Some(EnvFlag::On));
        assert_eq!(EnvFlag::parse("0"), Some(EnvFlag::Off));
    }

    /// Every case fold of the six spellings is accepted to its value, and no
    /// other spelling is.
    #[test]
    fn flag_accepted_set_is_exactly_six_spellings_case_folded() {
        for spelling in EnvFlag::SPELLINGS {
            let expected = if ["1", "true", "on"].contains(&spelling) {
                EnvFlag::On
            } else {
                EnvFlag::Off
            };
            let n = spelling.chars().count();
            for mask in 0u32..(1 << n) {
                let folded: String = spelling
                    .chars()
                    .enumerate()
                    .map(|(i, c)| {
                        if mask & (1 << i) == 0 {
                            c
                        } else {
                            c.to_ascii_uppercase()
                        }
                    })
                    .collect();
                assert_eq!(EnvFlag::parse(&folded), Some(expected), "{folded:?}");
            }
        }
    }

    /// Any string outside the six case-folded spellings is refused.
    #[test]
    fn flag_refuses_any_other_string() {
        let alphabet = [
            '0', '1', '2', 'e', 'f', 'n', 'o', 'r', 't', 'u', 'F', 'O', ' ', 'é',
        ];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..20_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let len = usize::try_from(state >> 61).unwrap_or(0);
            let text: String = (0..len)
                .map(|i| {
                    let pick = usize::try_from((state >> (i * 4)) & 0xF).unwrap_or(0);
                    alphabet.get(pick % alphabet.len()).copied().unwrap_or('x')
                })
                .collect();
            let accepted = EnvFlag::SPELLINGS
                .iter()
                .any(|s| text.eq_ignore_ascii_case(s));
            assert_eq!(EnvFlag::parse(&text).is_some(), accepted, "{text:?}");
        }
    }

    #[test]
    fn choice_refuses_unmatched_padded_and_empty() {
        const NAMES: &[&str] = &["debug", "info"];
        let grammar = Grammar::Choice(NAMES);
        let choice = |raw: &str| {
            judge(NAME, grammar, Class::Tunable, Ok(raw.to_owned()), |v| {
                choose(NAMES, v)
            })
        };
        assert_eq!(choice("INFO"), Ok(Some("info")));
        assert_eq!(choice("debug"), Ok(Some("debug")));
        for raw in ["verbose", " info", "info ", "inf"] {
            let refusal = choice(raw);
            assert!(
                matches!(refusal, Err(EnvRefusal::Malformed { .. })),
                "{raw:?}: {refusal:?}"
            );
            let Err(refusal) = refusal else { return };
            assert!(
                refusal
                    .to_string()
                    .starts_with(&format!("{NAME} must be one of debug, info (got ")),
                "{refusal}"
            );
        }
        assert!(matches!(choice(""), Err(EnvRefusal::Empty { .. })));
    }

    /// A secret's refused value never reaches the message, a line break included.
    #[test]
    fn secret_refusal_shows_only_the_length() {
        let token = "s3cr3t\n[ERROR] forged";
        let refusal = judge(
            NAME,
            Grammar::Port,
            Class::Secret,
            Ok(token.to_owned()),
            ListenPort::parse,
        );
        let Err(refusal) = refusal else {
            assert!(refusal.is_err(), "a token is not a port");
            return;
        };
        let text = refusal.to_string();
        assert!(!text.contains("s3cr3t") && !text.contains('\n'), "{text}");
        assert!(
            text.contains(&format!("<redacted, {} bytes>", token.len())),
            "{text}"
        );
    }

    /// A pair half holds a credential whatever its class, so its refusal shows
    /// it by length alone.
    #[test]
    fn paired_refusal_shows_only_the_length() {
        let paired = Grammar::Paired {
            by: "IPE_GRAMMAR_PARTNER",
            rule: "a connection URL",
        };
        let raw = b"redis://:s3cr3t@cache.invalid";
        for class in [Class::Tunable, Class::SecurityTunable, Class::Internal] {
            assert_eq!(
                Shown::of(class, paired, raw),
                Shown::Redacted { bytes: raw.len() },
                "{class:?}"
            );
        }
    }

    /// A tunable's refused value is escaped onto one line.
    #[test]
    fn tunable_refusal_escapes_the_value() {
        let refusal = port("80\n[ERROR] forged");
        let Err(refusal) = refusal else {
            assert!(refusal.is_err(), "a forged line is not a port");
            return;
        };
        let text = crate::system::ScrubbedLine::of_refusal(&refusal).to_string();
        assert!(!text.contains('\n') && text.contains("\\n"), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_value_is_refused_naming_the_variable() {
        use std::os::unix::ffi::OsStringExt;
        let raw = Err(VarError::NotUnicode(std::ffi::OsString::from_vec(vec![
            b'8', 0xFF,
        ])));
        let refusal = judge(NAME, Grammar::Port, Class::Tunable, raw, ListenPort::parse);
        assert!(
            matches!(refusal, Err(EnvRefusal::NotUnicode { name: NAME, .. })),
            "{refusal:?}"
        );
        let Err(refusal) = refusal else { return };
        let line = crate::system::ScrubbedLine::of_refusal(&refusal).to_string();
        assert!(line.contains("\\xFF"), "{line}");
    }

    #[test]
    fn internal_refusal_names_the_dev_supervisor() {
        let refusal = judge(
            NAME,
            Grammar::Port,
            Class::Internal,
            Ok("x".to_owned()),
            ListenPort::parse,
        );
        let Err(refusal) = refusal else {
            assert!(refusal.is_err(), "`x` is not a port");
            return;
        };
        assert!(refusal.to_string().contains("dev supervisor"), "{refusal}");
    }

    #[test]
    fn retired_name_is_refused_only_when_set() {
        let grammar = Grammar::Retired {
            use_instead: Some("IPE_GRAMMAR_NEW"),
        };
        assert_eq!(
            grammar.check(NAME, Class::Tunable, Err(VarError::NotPresent)),
            Ok(())
        );
        let refusal = grammar.check(NAME, Class::Tunable, Ok("1".to_owned()));
        assert_eq!(
            refusal,
            Err(EnvRefusal::Retired {
                name: NAME,
                use_instead: Some("IPE_GRAMMAR_NEW"),
            })
        );
        let Err(refusal) = refusal else { return };
        assert_eq!(
            refusal.to_string(),
            format!("{NAME} is no longer read; set IPE_GRAMMAR_NEW instead")
        );
    }

    /// A host list refusal names the variable and the item, never the value;
    /// unset is the empty set, and a list of exactly the most names parses.
    #[test]
    fn host_list_refusals_name_the_item_never_the_value() {
        use crate::inbound_authority::{HostListRefusal, MAX_DECLARED_NAMES};
        let check =
            |raw: &str| Grammar::HostNames.check(NAME, Class::SecurityTunable, Ok(raw.to_owned()));
        let list = |n: usize| {
            (0..n)
                .map(|i| format!("hidden{i}.example"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let too_many = list(MAX_DECLARED_NAMES + 1);
        for (raw, refusal) in [
            ("", HostListRefusal::Empty),
            ("hidden.example:80", HostListRefusal::Malformed { index: 0 }),
            ("hidden.example, *", HostListRefusal::Malformed { index: 1 }),
            ("hidden.example,,", HostListRefusal::Malformed { index: 1 }),
            (
                "127.0.0.1, hidden.example",
                HostListRefusal::Malformed { index: 0 },
            ),
            ("hidden.localhost", HostListRefusal::Malformed { index: 0 }),
            (too_many.as_str(), HostListRefusal::TooMany),
        ] {
            let judged = check(raw);
            assert_eq!(
                judged,
                Err(EnvRefusal::HostNames {
                    name: NAME,
                    refusal
                }),
                "{raw:?}"
            );
            let Err(judged) = judged else { return };
            let text = judged.to_string();
            assert!(text.starts_with(&format!("{NAME} ")), "{text}");
            assert!(!text.contains("hidden"), "{text}");
        }
        assert_eq!(check(&list(MAX_DECLARED_NAMES)), Ok(()));
        assert_eq!(check("hidden.example, .sub.example"), Ok(()));
        assert_eq!(
            host_names(NAME, Err(VarError::NotPresent)),
            Ok(crate::inbound_authority::DeclaredNames::none())
        );
        assert_eq!(
            host_names(NAME, Ok("a.example, .b.example".to_owned()))
                .as_ref()
                .map(crate::inbound_authority::DeclaredNames::len),
            Ok(2)
        );
    }

    /// A non-Unicode host list item is refused as malformed by its position,
    /// never echoed.
    #[cfg(unix)]
    #[test]
    fn non_unicode_host_list_item_is_refused_by_position() {
        use crate::inbound_authority::HostListRefusal;
        use std::os::unix::ffi::OsStringExt;
        let raw = Err(VarError::NotUnicode(std::ffi::OsString::from_vec(
            b"ok.example,\xFFhidden".to_vec(),
        )));
        let refusal = host_names(NAME, raw);
        assert_eq!(
            refusal,
            Err(EnvRefusal::HostNames {
                name: NAME,
                refusal: HostListRefusal::Malformed { index: 1 }
            })
        );
        let Err(refusal) = refusal else { return };
        let text = refusal.to_string();
        assert!(
            !text.contains("hidden") && !text.contains("\\xFF"),
            "{text}"
        );
    }
}
