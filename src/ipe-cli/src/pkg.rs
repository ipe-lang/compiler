//! The `ipe add` / `ipe remove` package-authoring commands.
//!
//! These add and remove Ipê packages (not Rust crates — that is `ipe rust`).
//! `ipe add <name>[@<req>]` resolves the package through the index (fetch,
//! hash-verify, lock) and records the requirement in the project's `package.ipe`
//! manifest; `ipe remove <name>` drops it from both. The resolution and the
//! manifest rewrite live in [`crate::resolve`] and
//! [`crate::package_manifest::upsert_index_dependency`].

use std::path::PathBuf;

use crate::CliError;
use crate::text;

/// `ipe add <package>[@<req>]` — add an Ipê package dependency.
///
/// Resolves the requirement through the index (verify-before-trust), records the
/// exact pin in `ipe.lock`, and writes the `dep "<name>" "<req>"` entry into
/// `package.ipe` so a fresh clone re-resolves the same dependency.
///
/// # Errors
/// [`CliError::Usage`] when no package is named or the requirement is
/// malformed; [`CliError::ProjectRefused`] when there is no `package.ipe` here;
/// [`CliError::Resolve`] / [`CliError::HashMismatch`] on a resolution or
/// integrity failure; [`CliError::Io`] on a filesystem failure.
pub fn run_add(rest: &[String]) -> Result<(), CliError> {
    let (name, req) = parse_add_arg(rest)?;
    let project_root = project_root()?;
    crate::resolve::resolve_and_add(&project_root, name, &req, &crate::resolve::index_root()?)
}

/// `ipe remove <package>` — remove an Ipê package dependency from
/// `package.ipe` and prune `ipe.lock` to the remaining closure.
///
/// # Errors
/// [`CliError::Usage`] when no package is named; [`CliError::ProjectRefused`]
/// when there is no `package.ipe` here; [`CliError::Io`] on a filesystem failure.
pub fn run_remove(rest: &[String]) -> Result<(), CliError> {
    let package = package_arg(rest, "remove", "<package>")?;
    crate::package_name::PackageName::parse(package)?;
    let project_root = project_root()?;
    crate::resolve::resolve_and_remove(&project_root, package, &crate::resolve::index_root()?)
}

/// The current directory, confirmed to be an Ipê project holding a `package.ipe`.
///
/// The manifest reader/writer both key off this root.
///
/// # Errors
/// [`CliError::Io`] if the current directory cannot be read;
/// [`CliError::NoManifest`] when there is no `package.ipe` here;
/// [`CliError::ProjectRefused`] with the legacy-toml hint when only a legacy
/// `ipe.toml` is present.
fn project_root() -> Result<PathBuf, CliError> {
    let cwd = std::env::current_dir().map_err(|e| CliError::Io {
        role: crate::PathRole::WorkingDir,
        path: PathBuf::from("."),
        source: e,
    })?;
    if crate::project::manifest_in_dir(&cwd).is_some() {
        return Ok(cwd);
    }
    if crate::project::has_only_legacy_toml(&cwd) {
        return Err(CliError::ProjectRefused(text::msg::legacy_toml_hint()));
    }
    Err(CliError::no_manifest(cwd))
}

/// The argument `ipe add` takes, as its usage line spells it.
const ADD_ARGUMENT: &str = "<package>[@<version>]";

/// Parse `ipe add`'s single argument into a package name and a version
/// requirement. The `name@req` split takes the requirement after the first `@`;
/// with no `@`, the requirement is `*` (the latest published version).
///
/// # Errors
/// [`CliError::Usage`] on the wrong number of arguments or a malformed
/// requirement.
fn parse_add_arg(rest: &[String]) -> Result<(&str, semver::VersionReq), CliError> {
    let arg = package_arg(rest, "add", ADD_ARGUMENT)?;
    let (name, req_str) = arg.split_once('@').map_or((arg, "*"), |(n, r)| (n, r));
    if name.is_empty() {
        return Err(CliError::Usage(text::msg::pkg_usage(&"add", &ADD_ARGUMENT)));
    }
    let req = req_str
        .parse::<semver::VersionReq>()
        .map_err(|e| CliError::Usage(text::msg::pkg_invalid_requirement(&req_str, &e)))?;
    Ok((name, req))
}

/// The single positional package argument shared by `add` and `remove`. Extra
/// positionals or none at all are misuse, and a leading-`-` token is an unknown
/// flag (rejected as such rather than accepted as a package name) so a flag typo
/// cannot masquerade as a dependency name and slip past with an exit-0 "nothing
/// to remove".
///
/// # Errors
/// [`CliError::Usage`] naming the command's usage, or the shared
/// unknown-flag phrasing on a leading-`-` token.
fn package_arg<'a>(rest: &'a [String], command: &str, argument: &str) -> Result<&'a str, CliError> {
    match rest {
        [one] if one.starts_with('-') => Err(crate::cli_args::usage_unknown_flag(command, one)),
        [one] => Ok(one.as_str()),
        _ => Err(CliError::Usage(text::msg::pkg_usage(&command, &argument))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_refuses_a_versioned_name_instead_of_finding_nothing_to_remove() {
        let result = run_remove(&["example@1.0.0".to_owned()]);
        assert!(
            matches!(&result, Err(CliError::Resolve(m)) if m.contains("example@1.0.0")),
            "{result:?}"
        );
    }

    #[test]
    fn remove_usage_offers_no_version() {
        let result = run_remove(&[]);
        assert!(
            matches!(&result, Err(CliError::Usage(m)) if !m.contains("<version>")),
            "{result:?}"
        );
    }
}
