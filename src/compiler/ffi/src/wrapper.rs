//! The `[rust.wrapper]` manifest surface — author-supplied wrapper crates.
//!
//! A wrapper crate is a normal local Cargo crate the package author owns; Ipê
//! binds its inspected public symbols exactly as it binds a crates.io crate.
//! The author never mints a `ForeignCall`: the driver generates the interface
//! from the crate's inspected symbols, so this surface only names WHERE the
//! crate lives (a package-jailed relative path) and WHICH public symbols to
//! bind (validated identifiers).
//!
//! Everything untrusted passes a parse-don't-validate newtype at this boundary:
//! [`WrapperPath`] rejects an absolute path or a `..` escape at decode, each
//! `expose` entry becomes a [`RustIdent`], and each `capabilities` entry is
//! parsed into the closed [`Capability`] vocabulary — a typo'd capability is a
//! LOUD rejection at decode, never a raw string a later reconcile silently fails
//! to compare. The declaration is the author's *claim*; the install-time gate
//! reconciles it against the inferred set and enforces it (see
//! [`crate::capability_scan`]).

use std::collections::BTreeSet;

use ipe_kernels::Capability;

use crate::diag::{Diagnostic, SourceDefect, WireDefect};
use crate::naming::RustIdent;
use crate::pkginfo::WrapperCratePath;

/// The wrapper-crate path a `[rust.wrapper]` table declares.
///
/// The acceptance rule for wrapper crate paths is [`WrapperCratePath`]'s
/// (non-empty, no control character, no `..` segment on either separator), the
/// same rule an installed crate is loaded back under. A declaration adds one
/// requirement: the path is relative to the package root (no leading `/` or
/// `\`, no drive prefix). [`WrapperCratePath::jail`] then proves the directory
/// sits inside the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapperPath(WrapperCratePath);

impl WrapperPath {
    /// Validate and wrap a wrapper-crate path relative to the package root.
    ///
    /// # Errors
    ///
    /// `IPE-F4411` when the path is empty, not package-relative, carries a
    /// `..` segment, or carries a control character.
    pub fn parse(s: &str) -> Result<Self, Diagnostic> {
        let reject = |defect: SourceDefect| Diagnostic::SourceRejected {
            source: s.to_owned(),
            defect,
        };
        let escapes = || reject(SourceDefect::WrapperPathEscapes { got: s.to_owned() });
        if s.is_empty() || is_rooted(s) {
            return Err(escapes());
        }
        match WrapperCratePath::parse(s) {
            Ok(path) => Ok(Self(path)),
            Err(WireDefect::WrapperPathTraversal { .. }) => Err(escapes()),
            Err(_) => Err(reject(SourceDefect::WrapperPathControlChar {
                got: s.to_owned(),
            })),
        }
    }

    /// The validated relative path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The path under the shared rule, ready to jail under the project root.
    #[must_use]
    pub const fn crate_path(&self) -> &WrapperCratePath {
        &self.0
    }
}

/// Whether `s` starts with a path separator or a drive prefix, on any platform.
fn is_rooted(s: &str) -> bool {
    s.starts_with(['/', '\\'])
        || matches!(s.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
}

/// A fully-validated `[rust.wrapper]` declaration.
///
/// A value of this type carries a package-jailed [`WrapperPath`] and a
/// non-empty list of [`RustIdent`] symbols to bind. The `capabilities`
/// declaration is preserved verbatim for a later inference/enforcement gate but
/// is not consulted here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapperManifest {
    path: WrapperPath,
    expose: Vec<RustIdent>,
    /// The author's declared capability set, parsed into the closed
    /// [`Capability`] vocabulary at decode. An unknown name is refused here, so
    /// a value of this type can only carry real capabilities the reconcile gate
    /// can compare — an unenforceable capability can never hide behind a typo.
    capabilities: BTreeSet<Capability>,
}

impl WrapperManifest {
    /// Validate a raw `[rust.wrapper]` decode into the typed surface.
    ///
    /// `expose` and `capabilities` arrive as raw strings the manifest reader
    /// lifted verbatim; the path and every exposed symbol pass their gate here.
    ///
    /// # Errors
    ///
    /// The [`WrapperPath`] gate's `IPE-F4411`, an [`crate::diag::WireDefect`]
    /// for an ill-formed exposed identifier, [`SourceDefect::WrapperExposeEmpty`]
    /// when no symbols are exposed, or [`SourceDefect::WrapperCapabilityUnknown`]
    /// when a declared capability is not in the closed vocabulary.
    pub fn parse(
        path: &str,
        expose: &[String],
        capabilities: &[String],
    ) -> Result<Self, Diagnostic> {
        let path = WrapperPath::parse(path)?;
        if expose.is_empty() {
            return Err(Diagnostic::SourceRejected {
                source: path.as_str().to_owned(),
                defect: SourceDefect::WrapperExposeEmpty,
            });
        }
        let expose = expose
            .iter()
            .map(|s| RustIdent::parse(s))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|defect| Diagnostic::WireMalformed {
                context: format!("[rust.wrapper] path `{}`", path.as_str()),
                defect,
            })?;
        let capabilities =
            crate::capability_scan::parse_declared(capabilities).map_err(|unknown| {
                Diagnostic::SourceRejected {
                    source: path.as_str().to_owned(),
                    defect: SourceDefect::WrapperCapabilityUnknown { got: unknown.0 },
                }
            })?;
        Ok(Self {
            path,
            expose,
            capabilities,
        })
    }

    /// The package-jailed wrapper-crate path.
    #[must_use]
    pub const fn path(&self) -> &WrapperPath {
        &self.path
    }

    /// The validated symbols to bind.
    #[must_use]
    pub fn expose(&self) -> &[RustIdent] {
        &self.expose
    }

    /// The exposed symbols as plain strings — the shape the inspector's
    /// `--expose` argv consumes.
    #[must_use]
    pub fn expose_names(&self) -> Vec<String> {
        self.expose.iter().map(|i| i.as_str().to_owned()).collect()
    }

    /// The author's declared, typed capability set.
    #[must_use]
    pub const fn capabilities(&self) -> &BTreeSet<Capability> {
        &self.capabilities
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relative_path_and_exposed_symbols_parse() {
        let m = WrapperManifest::parse(
            "wrappers",
            &["make_engine".to_owned(), "Engine".to_owned()],
            &[],
        )
        .expect("parses");
        assert_eq!(m.path().as_str(), "wrappers");
        assert_eq!(m.expose_names(), ["make_engine", "Engine"]);
        assert!(m.capabilities().is_empty());
    }

    #[test]
    fn a_nested_relative_path_is_accepted() {
        let m =
            WrapperManifest::parse("crates/my-wrapper", &["f".to_owned()], &[]).expect("parses");
        assert_eq!(m.path().as_str(), "crates/my-wrapper");
    }

    #[test]
    fn declared_capabilities_are_parsed_into_the_closed_vocabulary() {
        let m = WrapperManifest::parse(
            "w",
            &["f".to_owned()],
            &["network".to_owned(), "filesystem".to_owned()],
        )
        .expect("parses");
        assert!(m.capabilities().contains(&Capability::Network));
        assert!(m.capabilities().contains(&Capability::Filesystem));
        assert_eq!(m.capabilities().len(), 2);
    }

    #[test]
    fn an_unknown_declared_capability_is_refused_at_decode() {
        // A typo'd capability must be a LOUD rejection, never a raw string the
        // reconcile then silently fails to compare (a fail-open hole).
        let r = WrapperManifest::parse("w", &["f".to_owned()], &["netwrok".to_owned()]);
        assert!(
            matches!(
                r,
                Err(Diagnostic::SourceRejected {
                    defect: SourceDefect::WrapperCapabilityUnknown { .. },
                    ..
                })
            ),
            "{r:?}"
        );
    }

    #[test]
    fn a_rooted_path_is_refused_at_decode() {
        for rooted in [
            "",
            "/etc/passwd",
            "\\server\\share",
            "\\\\?\\C:\\w",
            "C:\\w",
            "c:w",
        ] {
            let r = WrapperPath::parse(rooted);
            assert!(
                matches!(
                    r,
                    Err(Diagnostic::SourceRejected {
                        defect: SourceDefect::WrapperPathEscapes { .. },
                        ..
                    })
                ),
                "{rooted:?} must be refused"
            );
        }
    }

    /// A `..` segment is refused where a path is declared and where it is
    /// loaded back.
    #[test]
    fn a_dotdot_escape_is_refused_at_both_boundaries() {
        for escape in ["../evil", "wrappers/../../etc", "..", "w\\..\\x"] {
            assert!(WrapperCratePath::parse(escape).is_err(), "{escape:?}");
            let r = WrapperPath::parse(escape);
            assert!(
                matches!(
                    r,
                    Err(Diagnostic::SourceRejected {
                        defect: SourceDefect::WrapperPathEscapes { .. },
                        ..
                    })
                ),
                "{escape:?} must be refused"
            );
        }
    }

    #[test]
    fn a_control_character_is_refused_at_both_boundaries() {
        for bad in ["a\nb", "a\0b", "a\u{85}b"] {
            assert!(WrapperCratePath::parse(bad).is_err(), "{bad:?}");
            let r = WrapperPath::parse(bad);
            assert!(
                matches!(
                    r,
                    Err(Diagnostic::SourceRejected {
                        defect: SourceDefect::WrapperPathControlChar { .. },
                        ..
                    })
                ),
                "{bad:?} must be refused"
            );
        }
    }

    /// A relative path the loader accepts is accepted where it is declared,
    /// unchanged.
    #[test]
    fn a_relative_path_the_loader_accepts_is_accepted_at_declaration() {
        for ok in [
            "wrappers/engine",
            "./vendor/w",
            "my.wrapper/sub.dir",
            "..a/b..",
            "caf\u{e9}/w",
            "c++/w",
            "pkg@1/w",
            "w (copy)",
            "a\"b",
            "a;$(x)",
        ] {
            assert!(WrapperCratePath::parse(ok).is_ok(), "{ok:?}");
            let parsed = WrapperPath::parse(ok).ok();
            assert_eq!(parsed.as_ref().map(WrapperPath::as_str), Some(ok), "{ok:?}");
        }
    }

    #[test]
    fn an_empty_expose_list_is_refused() {
        let r = WrapperManifest::parse("wrappers", &[], &[]);
        assert!(matches!(
            r,
            Err(Diagnostic::SourceRejected {
                defect: SourceDefect::WrapperExposeEmpty,
                ..
            })
        ));
    }

    #[test]
    fn an_ill_formed_exposed_symbol_is_refused() {
        let r = WrapperManifest::parse("wrappers", &["9bad".to_owned()], &[]);
        assert!(matches!(r, Err(Diagnostic::WireMalformed { .. })));
    }
}
