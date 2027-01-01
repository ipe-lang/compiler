//! `ipe diff <old> <new>` — public-API delta + enforced semver.
//!
//! Compares two package versions by their [`crate::api_surface::PublicApi`],
//! classifies each change as breaking or additive (Elm's `elm diff` rules), and
//! derives the required version bump from the delta's [`Magnitude`] and the
//! predecessor's [`ReleaseLine`]. The gate consumes [`check_semver_bump`] to
//! reject a version that under-bumps.
//!
//! | Delta     | `0.y.z` predecessor | `x.y.z` predecessor, `x >= 1` |
//! |-----------|---------------------|-------------------------------|
//! | unchanged | patch               | patch                         |
//! | additive  | patch               | minor                         |
//! | breaking  | minor               | major                         |
//!
//! On the initial `0.y.z` line the major component is reserved, so every class
//! shifts down one component (Cargo's caret semantics: `^0.y` admits only
//! `0.y.*`). The classifier is conservative (Security first): a change it cannot
//! prove compatible is breaking — a false-breaking wastes a version number, a
//! false-compatible ships a silent break.

use std::path::{Path, PathBuf};

use semver::Version;

use crate::CliError;
use crate::api_surface::{DiffError, ModuleApi, PublicApi, extract_tree};
use crate::machine_output::{MachineOutput, MachineStatus};
use crate::project::PackageSnapshot;
use crate::published_version::PublishedVersion;
use crate::source_snapshot::ClosureModules;
use crate::text;

/// Whether a public-API delta breaks existing users.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compatibility {
    /// No change, or a purely additive one — existing users keep compiling.
    Compatible,
    /// A removal, rename, or type change — existing users may break.
    Breaking,
}

/// The size of a public-API delta, ordered from least to most severe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Magnitude {
    /// No public-API change (a re-release still needs a new version).
    Unchanged,
    /// Only additions — existing users keep compiling.
    Additive,
    /// At least one removal, rename, or type change.
    Breaking,
}

impl Magnitude {
    /// Whether a delta of this magnitude breaks existing users.
    #[must_use]
    pub const fn compatibility(self) -> Compatibility {
        match self {
            Self::Unchanged | Self::Additive => Compatibility::Compatible,
            Self::Breaking => Compatibility::Breaking,
        }
    }
}

/// The semver line a predecessor sits on, which fixes the bump each delta needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseLine {
    /// Major `0` (`0.y.z`): the major component is reserved.
    Initial,
    /// Major `>= 1`: a breaking delta requires a major bump.
    Stable,
}

impl ReleaseLine {
    /// The line of `predecessor`, read from its core's major component.
    #[must_use]
    pub const fn of(predecessor: &Predecessor) -> Self {
        if predecessor.core().major == 0 {
            Self::Initial
        } else {
            Self::Stable
        }
    }
}

/// The minimum version-component bump a delta requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequiredBump {
    /// A patch bump (`x.y.Z`).
    Patch,
    /// A minor bump (`x.Y.0`).
    Minor,
    /// A major bump (`X.0.0`).
    Major,
}

/// One classified difference between two public APIs.
///
/// A closed sum over the finite change kinds — the classifier's `match` over it
/// is exhaustive, so a new change kind is a compile error, never a silently
/// mis-classified magnitude.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiChange {
    /// An exported module present in `old` is gone from `new`.
    ModuleRemoved { module: String },
    /// An exported module present in `new` is new.
    ModuleAdded { module: String },
    /// An exported value was removed (a rename surfaces as a removal + an add).
    ValueRemoved { module: String, name: String },
    /// A new exported value.
    ValueAdded { module: String, name: String },
    /// An exported value's type signature changed.
    ValueChanged {
        module: String,
        name: String,
        old: String,
        new: String,
    },
    /// An exported union type was removed.
    UnionRemoved { module: String, name: String },
    /// A new exported union type.
    UnionAdded { module: String, name: String },
    /// An exported union's type-parameter arity changed.
    UnionArityChanged {
        module: String,
        name: String,
        old: usize,
        new: usize,
    },
    /// A constructor was removed from an exported union.
    ConstructorRemoved {
        module: String,
        union: String,
        ctor: String,
    },
    /// A constructor was added to an exported union.
    ConstructorAdded {
        module: String,
        union: String,
        ctor: String,
    },
    /// A constructor's argument types changed.
    ConstructorChanged {
        module: String,
        union: String,
        ctor: String,
    },
}

impl ApiChange {
    /// Classify this change's compatibility (Elm's rules, conservative).
    ///
    /// Additive changes (a new module / value / union) are compatible; every
    /// removal, rename, or type change is breaking. A new constructor to an
    /// exposed union is breaking — importers may write exhaustive `case`
    /// expressions a new variant would break — matching Elm and Ipê's exhaustive
    /// matching.
    #[must_use]
    pub const fn compatibility(&self) -> Compatibility {
        match self {
            Self::ModuleAdded { .. } | Self::ValueAdded { .. } | Self::UnionAdded { .. } => {
                Compatibility::Compatible
            }
            Self::ModuleRemoved { .. }
            | Self::ValueRemoved { .. }
            | Self::ValueChanged { .. }
            | Self::UnionRemoved { .. }
            | Self::UnionArityChanged { .. }
            | Self::ConstructorRemoved { .. }
            | Self::ConstructorAdded { .. }
            | Self::ConstructorChanged { .. } => Compatibility::Breaking,
        }
    }
}

/// The full result of comparing two package versions: the classified changes,
/// the required bump, and whether the proposed new version clears its floor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemverReport {
    /// Every classified change, in a deterministic order.
    pub changes: Vec<ApiChange>,
    /// The overall magnitude (breaking if any change is breaking).
    pub magnitude: Magnitude,
    /// The minimum bump the delta requires.
    pub required: RequiredBump,
    /// The minimum acceptable new version given `old_version` and `required`.
    pub floor: Version,
    /// Whether the proposed new version is at or above the floor.
    pub satisfied: bool,
}

/// Diff `old` against `new`, producing the classified changes in deterministic
/// (module-then-name) order.
#[must_use]
pub fn diff_api(old: &PublicApi, new: &PublicApi) -> Vec<ApiChange> {
    let mut changes = Vec::new();

    for module in old.modules.keys() {
        if !new.modules.contains_key(module) {
            changes.push(ApiChange::ModuleRemoved {
                module: module.join("."),
            });
        }
    }
    for module in new.modules.keys() {
        if !old.modules.contains_key(module) {
            changes.push(ApiChange::ModuleAdded {
                module: module.join("."),
            });
        }
    }

    // Modules present in both: diff their surfaces.
    for (module, old_api) in &old.modules {
        let Some(new_api) = new.modules.get(module) else {
            continue;
        };
        diff_module(&module.join("."), old_api, new_api, &mut changes);
    }

    changes
}

/// Diff one module's values and unions, appending to `changes`.
fn diff_module(module: &str, old: &ModuleApi, new: &ModuleApi, changes: &mut Vec<ApiChange>) {
    for (name, old_sig) in &old.values {
        match new.values.get(name) {
            None => changes.push(ApiChange::ValueRemoved {
                module: module.to_owned(),
                name: name.clone(),
            }),
            Some(new_sig) if new_sig != old_sig => changes.push(ApiChange::ValueChanged {
                module: module.to_owned(),
                name: name.clone(),
                old: old_sig.clone(),
                new: new_sig.clone(),
            }),
            Some(_) => {}
        }
    }
    for name in new.values.keys() {
        if !old.values.contains_key(name) {
            changes.push(ApiChange::ValueAdded {
                module: module.to_owned(),
                name: name.clone(),
            });
        }
    }

    for (name, old_union) in &old.unions {
        match new.unions.get(name) {
            None => changes.push(ApiChange::UnionRemoved {
                module: module.to_owned(),
                name: name.clone(),
            }),
            Some(new_union) => {
                if new_union.params != old_union.params {
                    changes.push(ApiChange::UnionArityChanged {
                        module: module.to_owned(),
                        name: name.clone(),
                        old: old_union.params,
                        new: new_union.params,
                    });
                }
                for (ctor, old_args) in &old_union.ctors {
                    match new_union.ctors.get(ctor) {
                        None => changes.push(ApiChange::ConstructorRemoved {
                            module: module.to_owned(),
                            union: name.clone(),
                            ctor: ctor.clone(),
                        }),
                        Some(new_args) if new_args != old_args => {
                            changes.push(ApiChange::ConstructorChanged {
                                module: module.to_owned(),
                                union: name.clone(),
                                ctor: ctor.clone(),
                            });
                        }
                        Some(_) => {}
                    }
                }
                for ctor in new_union.ctors.keys() {
                    if !old_union.ctors.contains_key(ctor) {
                        changes.push(ApiChange::ConstructorAdded {
                            module: module.to_owned(),
                            union: name.clone(),
                            ctor: ctor.clone(),
                        });
                    }
                }
            }
        }
    }
    for name in new.unions.keys() {
        if !old.unions.contains_key(name) {
            changes.push(ApiChange::UnionAdded {
                module: module.to_owned(),
                name: name.clone(),
            });
        }
    }
}

/// The overall magnitude of a set of changes (the max-severity fold).
///
/// Breaking if any change is breaking, additive if any change exists (every
/// compatible [`ApiChange`] kind is an addition), unchanged for an empty delta.
#[must_use]
pub fn magnitude(changes: &[ApiChange]) -> Magnitude {
    if changes
        .iter()
        .any(|c| c.compatibility() == Compatibility::Breaking)
    {
        Magnitude::Breaking
    } else if changes.is_empty() {
        Magnitude::Unchanged
    } else {
        Magnitude::Additive
    }
}

/// Map a delta's magnitude on a release line to its required bump.
///
/// The whole semver rule as one exhaustive table: the initial `0.y.z` line
/// shifts every class down one component because its major is reserved.
#[must_use]
pub const fn required_bump(line: ReleaseLine, magnitude: Magnitude) -> RequiredBump {
    match (line, magnitude) {
        (ReleaseLine::Initial | ReleaseLine::Stable, Magnitude::Unchanged)
        | (ReleaseLine::Initial, Magnitude::Additive) => RequiredBump::Patch,
        (ReleaseLine::Initial, Magnitude::Breaking)
        | (ReleaseLine::Stable, Magnitude::Additive) => RequiredBump::Minor,
        (ReleaseLine::Stable, Magnitude::Breaking) => RequiredBump::Major,
    }
}

/// The version a floor is measured from, classified once from its [`Version`].
///
/// A prerelease of core `C` precedes the release `C` itself (semver §11), so it
/// admits `C` as a compatible successor; a release `C` does not. Each variant
/// carries the bare core (`major.minor.patch`, no prerelease or build tag).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Predecessor {
    /// A release version — its own core.
    Release(Version),
    /// A prerelease (`C-<pre>`) of the release core `C`.
    PrereleaseOf(Version),
}

impl Predecessor {
    /// Classify `version` by whether it carries a prerelease tag.
    #[must_use]
    pub fn of(version: &Version) -> Self {
        let core = Version::new(version.major, version.minor, version.patch);
        if version.pre.is_empty() {
            Self::Release(core)
        } else {
            Self::PrereleaseOf(core)
        }
    }

    /// The bare `major.minor.patch` core.
    #[must_use]
    pub const fn core(&self) -> &Version {
        match self {
            Self::Release(core) | Self::PrereleaseOf(core) => core,
        }
    }
}

/// No version can clear the floor: the required bump overflows a `u64`
/// version component of the predecessor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorOverflow {
    /// The predecessor the floor was measured from.
    pub predecessor: Predecessor,
    /// The bump whose component overflowed.
    pub required: RequiredBump,
}

impl std::fmt::Display for FloorOverflow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "no version can clear a {} bump over {}: a version component would overflow",
            self.required.as_str(),
            self.predecessor.core()
        )
    }
}

impl std::error::Error for FloorOverflow {}

/// The minimum acceptable new version given the predecessor and the required bump.
///
/// - `Patch` over a release `C`: `C` with `patch + 1` — any strict increase.
/// - `Patch` over a prerelease of `C`: `C` itself — graduating the prerelease.
/// - `Minor` over either: at least `major.(minor + 1).0` — a patch bump, or
///   graduating a prerelease, does not clear it.
/// - `Major` over either: at least `(major + 1).0.0` — a minor bump, or
///   graduating a prerelease, does not clear it.
///
/// # Errors
/// [`FloorOverflow`] when the bumped component would exceed `u64::MAX` — fail
/// closed: no version is accepted rather than a wrapped or saturated floor.
pub fn bump_floor(
    predecessor: &Predecessor,
    required: RequiredBump,
) -> Result<Version, FloorOverflow> {
    let overflow = || FloorOverflow {
        predecessor: predecessor.clone(),
        required,
    };
    match (predecessor, required) {
        (Predecessor::PrereleaseOf(core), RequiredBump::Patch) => Ok(core.clone()),
        (Predecessor::Release(core), RequiredBump::Patch) => core
            .patch
            .checked_add(1)
            .map(|patch| Version::new(core.major, core.minor, patch))
            .ok_or_else(overflow),
        (Predecessor::Release(core) | Predecessor::PrereleaseOf(core), RequiredBump::Minor) => core
            .minor
            .checked_add(1)
            .map(|minor| Version::new(core.major, minor, 0))
            .ok_or_else(overflow),
        (Predecessor::Release(core) | Predecessor::PrereleaseOf(core), RequiredBump::Major) => core
            .major
            .checked_add(1)
            .map(|major| Version::new(major, 0, 0))
            .ok_or_else(overflow),
    }
}

/// Compare two package trees + their versions and produce the full report.
///
/// # Errors
/// [`DiffError`] when either tree cannot be read, does not typecheck, or exposes
/// an open interface, or when the required bump overflows
/// ([`DiffError::FloorOverflow`]).
pub fn check_semver_bump(
    old_tree: &Path,
    new_tree: &Path,
    old_version: &Version,
    new_version: &Version,
) -> Result<SemverReport, DiffError> {
    let old_api = extract_tree(old_tree)?;
    let new_api = extract_tree(new_tree)?;
    report(&old_api, &new_api, old_version, new_version).map_err(DiffError::from)
}

/// Check the bump from the package at `old_tree` to the captured `new_sources`,
/// each compiled against its index closure.
///
/// The new API is extracted from exactly the text a caller judged (a
/// [`crate::project::PackageSnapshot`]'s sources), never from a re-read of
/// `new_root`, which only names the tree in a diagnostic. The old tree is
/// captured once, and `old_closure` reads the dependencies it pins.
///
/// # Errors
/// As [`check_semver_bump`]; [`DiffError::Empty`] when `new_sources` holds no
/// module; the capture and `old_closure` refusals.
pub(crate) fn check_semver_bump_over(
    old_tree: &Path,
    old_closure: impl FnOnce(&PackageSnapshot) -> Result<ClosureModules, CliError>,
    new_root: &Path,
    new_sources: &crate::project::ModuleSources,
    new_closure: &ClosureModules,
    old_version: &Version,
    new_version: &Version,
) -> Result<SemverReport, CliError> {
    if new_sources.is_empty() {
        return Err(DiffError::Empty {
            path: new_root.to_path_buf(),
        }
        .into());
    }
    let old = PackageSnapshot::capture(old_tree)?;
    let closure = old_closure(&old)?;
    let old_api = crate::api_surface::extract_compiled(old.sources(), &closure)?;
    let new_api = crate::api_surface::extract_compiled(new_sources, new_closure)?;
    report(&old_api, &new_api, old_version, new_version)
        .map_err(|overflow| DiffError::from(overflow).into())
}

/// Build the [`SemverReport`] for two already-extracted APIs + versions.
///
/// # Errors
/// [`FloorOverflow`] when the required bump over `old_version` overflows.
pub fn report(
    old_api: &PublicApi,
    new_api: &PublicApi,
    old_version: &Version,
    new_version: &Version,
) -> Result<SemverReport, FloorOverflow> {
    let changes = diff_api(old_api, new_api);
    let magnitude = magnitude(&changes);
    let predecessor = Predecessor::of(old_version);
    let required = required_bump(ReleaseLine::of(&predecessor), magnitude);
    let floor = bump_floor(&predecessor, required)?;
    let satisfied = *new_version >= floor;
    Ok(SemverReport {
        changes,
        magnitude,
        required,
        floor,
        satisfied,
    })
}

impl RequiredBump {
    /// The lowercase name of the bump, for messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
        }
    }
}

impl std::fmt::Display for ApiChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ModuleRemoved { module } => write!(f, "  - removed module {module}"),
            Self::ModuleAdded { module } => write!(f, "  + added module {module}"),
            Self::ValueRemoved { module, name } => write!(f, "  - removed {module}.{name}"),
            Self::ValueAdded { module, name } => write!(f, "  + added {module}.{name}"),
            Self::ValueChanged {
                module,
                name,
                old,
                new,
            } => write!(f, "  ~ changed {module}.{name} : {old}  ->  {new}"),
            Self::UnionRemoved { module, name } => write!(f, "  - removed type {module}.{name}"),
            Self::UnionAdded { module, name } => write!(f, "  + added type {module}.{name}"),
            Self::UnionArityChanged {
                module,
                name,
                old,
                new,
            } => write!(
                f,
                "  ~ changed type parameters of {module}.{name}: {old} -> {new}"
            ),
            Self::ConstructorRemoved {
                module,
                union,
                ctor,
            } => write!(f, "  - removed constructor {module}.{union}.{ctor}"),
            Self::ConstructorAdded {
                module,
                union,
                ctor,
            } => write!(f, "  + added constructor {module}.{union}.{ctor}"),
            Self::ConstructorChanged {
                module,
                union,
                ctor,
            } => write!(f, "  ~ changed constructor {module}.{union}.{ctor}"),
        }
    }
}

/// The wire word for a compatibility, shared by every output form.
const fn compat_word(compatibility: Compatibility) -> &'static str {
    match compatibility {
        Compatibility::Compatible => "compatible",
        Compatibility::Breaking => "breaking",
    }
}

/// The `--json` record of `report`: one `ipe.cli.diff/1` envelope reporting
/// `status`, every string escaped by [`crate::cli_args::json::string`].
fn report_json(report: &SemverReport, status: MachineStatus) -> String {
    use crate::cli_args::json;
    let changes: Vec<String> = report
        .changes
        .iter()
        .map(|c| json::string(c.to_string().trim()))
        .collect();
    let payload = json::object(&[
        (
            "compatibility",
            json::string(compat_word(report.magnitude.compatibility())),
        ),
        ("required", json::string(report.required.as_str())),
        ("floor", json::string(&report.floor.to_string())),
        ("changes", json::array(&changes)),
    ]);
    MachineOutput::report(status, "ipe.cli.diff/1", "diff", payload).render_json()
}

/// Render `report` in the requested [`OutputFormat`] and print it to stdout.
///
/// - Human (default): a guttered report — a heading, one bullet per change, and
///   a sentence naming the required bump.
/// - `--plain`: one flush-left record per line. A `change\t<description>` row per
///   change, then a `bump\t<compat>\t<required>\t<floor>` verdict row, so
///   `grep`/`awk` slice the table.
/// - `--json`: one envelope reporting `status`, its payload
///   `{"compatibility": "…", "required": "…", "floor": "…", "changes": ["…", …]}`.
fn print_report(
    report: &SemverReport,
    format: crate::cli_args::OutputFormat,
    status: MachineStatus,
) {
    use crate::cli_args::OutputFormat::{Human, Json, Plain};
    let compat = compat_word(report.magnitude.compatibility());
    let required = report.required.as_str();
    match format {
        Plain => {
            use std::fmt::Write as _;

            let mut out = String::new();
            for change in &report.changes {
                // The Display form leads with indent + glyph; trim to a
                // flush-left `<+|-|~> <detail>` record for a clean pipe.
                let _ = writeln!(out, "change\t{}", change.to_string().trim());
            }
            let _ = writeln!(out, "bump\t{compat}\t{required}\t{}", report.floor);
            crate::screen::emit_machine(crate::screen::Stream::Stdout, &out);
        }
        Json => {
            crate::screen::emit_machine(
                crate::screen::Stream::Stdout,
                &report_json(report, status),
            );
        }
        Human => {
            use std::fmt::Write as _;

            let mut body = String::new();
            if report.changes.is_empty() {
                body.push_str("No public API changes.\n");
            } else {
                body.push_str("Public API changes:\n");
                for change in &report.changes {
                    let _ = writeln!(body, "{change}");
                }
            }
            let _ = write!(
                body,
                "\nThis is a {compat} change — it requires at least a {required} bump (>= {}).\n",
                report.floor,
            );
            crate::screen::Screen::new(crate::screen::Stream::Stdout)
                .line(crate::screen::Tone::Text, &body)
                .emit();
        }
    }
}

/// `ipe diff <old> <new>` — the report mode — or
/// `ipe diff check <old> <new> <old-version> <new-version>` — the verify mode.
///
/// The bare command prints the classified public-API changes and the required
/// bump, exiting 0 (it is a report). The bare-word `check` mode also verifies the
/// proposed new version clears the required floor, exiting non-zero (a typed
/// [`CliError::SemverRejected`]) when it does not — the gate primitive in CLI
/// form. The former `--check <old-version> <new-version>` flag is a deprecated
/// alias for the `check` mode, kept dispatchable so it does not break existing
/// invocations; it prints a notice pointing at the bare word.
///
/// # Errors
/// [`CliError::Usage`] on argument misuse, [`CliError::Usage`] on a
/// malformed version, [`CliError::Diff`] when a tree cannot be read/typechecked,
/// or [`CliError::SemverRejected`] when the verify mode finds an under-bump.
pub fn run_diff(rest: &[String]) -> Result<(), CliError> {
    run_diff_with(rest, &mut |msg| {
        crate::screen::chatter(crate::screen::Stream::Stderr, crate::screen::Tone::Aux, msg);
    })
}

/// The stderr notice emitted when the deprecated `--check` alias is used.
const CHECK_DEPRECATION_NOTICE: &str =
    "note: `ipe diff --check` is deprecated; use `ipe diff check` instead";

/// [`run_diff`] with the deprecation-notice sink injected, so a test can observe
/// the alias notice without inspecting a process's stderr.
fn run_diff_with(rest: &[String], notice: &mut dyn FnMut(&str)) -> Result<(), CliError> {
    let usage = || CliError::Usage(text::msg::diff_usage());

    // Peel the deprecated `--check <old-version> <new-version>` alias FIRST, so
    // the shared format parse (which rejects any other unknown `-`-leading flag)
    // never sees `diff`'s own alias flag. The two version arguments follow it.
    let mut check: Option<(String, String)> = None;
    let deflagged: Vec<String> = if let Some(pos) = rest.iter().position(|a| a == "--check") {
        notice(CHECK_DEPRECATION_NOTICE);
        let old_v = rest.get(pos + 1).ok_or_else(usage)?.clone();
        let new_v = rest.get(pos + 2).ok_or_else(usage)?.clone();
        check = Some((old_v, new_v));
        rest.iter()
            .enumerate()
            .filter(|(i, _)| *i != pos && *i != pos + 1 && *i != pos + 2)
            .map(|(_, a)| a.clone())
            .collect()
    } else {
        rest.to_vec()
    };

    // Peel the output-format flags, so `--plain` / `--json` compose with the
    // positional paths and the verify-mode arguments.
    let (format, args) = crate::cli_args::split_format(&deflagged, "diff")?;

    let mut positional: Vec<&str> = Vec::new();
    let mut it = args.into_iter();

    // A leading bare `check` selects the verify mode; its two version arguments
    // follow the two package paths.
    let verify_mode = matches!(it.clone().next(), Some("check"));
    if verify_mode {
        it.next();
    }

    for arg in it {
        positional.push(arg);
    }

    // In bare `check` mode the two versions are the trailing positionals, after
    // the two package paths.
    if verify_mode {
        if check.is_some() {
            return Err(usage());
        }
        let [old_path, new_path, old_v, new_v] = positional.as_slice() else {
            return Err(usage());
        };
        check = Some(((*old_v).to_owned(), (*new_v).to_owned()));
        positional = vec![old_path, new_path];
    }
    let [old_path, new_path] = positional.as_slice() else {
        return Err(usage());
    };
    let old_tree = PathBuf::from(old_path);
    let new_tree = PathBuf::from(new_path);

    match check {
        None => {
            // Both trees are read first, so a bad path is refused before any
            // note about it.
            let old_api = extract_tree(&old_tree)?;
            let new_api = extract_tree(&new_tree)?;
            // Report mode: the required bump depends on the predecessor's release
            // line, so it is measured from `<old>`'s declared version. The
            // proposed version is unknown here, so `satisfied` is not reported.
            let predecessor = match ReportBaseline::of(&old_tree)? {
                ReportBaseline::Declared(version) => version,
                ReportBaseline::Unversioned => {
                    notice(&format!(
                        "note: `{}` declares no `version`, so the required bump is measured as \
                         for an unreleased 0.y.z package (from 0.0.0); declare `version` in its \
                         package.ipe for the exact floor",
                        old_tree.display()
                    ));
                    Version::new(0, 0, 0)
                }
            };
            let rep =
                report(&old_api, &new_api, &predecessor, &predecessor).map_err(DiffError::from)?;
            print_report(&rep, format, MachineStatus::Ok);
            Ok(())
        }
        Some((old_v, new_v)) => {
            let old_version = parse_version(&old_v)?;
            let new_version = parse_version(&new_v)?;
            let rep = check_semver_bump(&old_tree, &new_tree, &old_version, &new_version)?;
            print_report(&rep, format, MachineStatus::of(rep.satisfied));
            if rep.satisfied {
                Ok(())
            } else if format == crate::cli_args::OutputFormat::Json {
                // The record is the verdict; nothing more is written.
                Err(CliError::DiagnosticJsonEmitted)
            } else {
                Err(CliError::SemverRejected {
                    required: rep.required.as_str().to_owned(),
                    floor: rep.floor.to_string(),
                    proposed: new_version.to_string(),
                })
            }
        }
    }
}

/// The version report mode measures the required bump from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ReportBaseline {
    /// The `<old>` package's declared `version`.
    Declared(Version),
    /// `<old>` declares no version (no `package.ipe`, or one without `version`).
    ///
    /// Publishing requires a version, so such a tree is unreleased: it sits on
    /// the initial `0.y.z` line, measured from `0.0.0`.
    Unversioned,
}

impl ReportBaseline {
    /// Read the declared version of the package at `old_tree`.
    ///
    /// # Errors
    /// The manifest parse error when `old_tree` holds a malformed `package.ipe`
    /// — fail closed rather than measure from a guessed release line.
    fn of(old_tree: &Path) -> Result<Self, CliError> {
        let manifest_path = if old_tree.is_dir() {
            crate::project::manifest_in_dir(old_tree)
        } else {
            None
        };
        let Some(manifest_path) = manifest_path else {
            return Ok(Self::Unversioned);
        };
        let manifest = crate::project::parse_manifest(&manifest_path)?;
        Ok(manifest.version.map_or(Self::Unversioned, Self::Declared))
    }
}

/// Parse a `check` version argument as a publishable version.
///
/// A malformed value or one carrying build metadata is a usage error: the index
/// would refuse that version at publish, so no bump verdict is issued for it.
fn parse_version(raw: &str) -> Result<Version, CliError> {
    PublishedVersion::parse(raw)
        .map(|version| version.as_semver().clone())
        .map_err(|refusal| CliError::Usage(text::msg::diff_invalid_version(&refusal)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_tree_is_refused_before_any_note() {
        let mut notices = Vec::new();
        let args = ["no-such-old".to_owned(), "no-such-new".to_owned()];
        let result = run_diff_with(&args, &mut |m| notices.push(m.to_owned()));
        assert!(result.is_err());
        assert!(notices.is_empty(), "{notices:?}");
    }

    /// A change whose text holds a combining mark, a control, or a bidi
    /// override still yields a `--json` record that parses back to it.
    #[test]
    fn report_json_is_valid_json_for_any_change_text() {
        let name = "e\u{301}\u{1}\u{202e}\"\\x";
        let report = SemverReport {
            changes: vec![ApiChange::ValueAdded {
                module: "Main".to_owned(),
                name: name.to_owned(),
            }],
            magnitude: Magnitude::Additive,
            required: RequiredBump::Minor,
            floor: Version::new(1, 2, 0),
            satisfied: true,
        };
        let json = report_json(&report, MachineStatus::Ok);
        assert!(!json.contains('\u{202e}'), "U+202E reached the record raw");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        let payload = parsed.get("payload").expect("an enveloped record");
        let field = |key: &str| payload.get(key).and_then(serde_json::Value::as_str);
        assert_eq!(field("compatibility"), Some("compatible"));
        assert_eq!(field("required"), Some("minor"));
        assert_eq!(field("floor"), Some("1.2.0"));
        let change = payload
            .get("changes")
            .and_then(|changes| changes.get(0))
            .and_then(serde_json::Value::as_str)
            .expect("a string change");
        assert!(change.ends_with(name), "change text lost: {change:?}");
    }
}
