//! `ipe clean` — remove a project's build-generated output.
//!
//! Deletes only what `ipe` itself owns — the build output (`out/`, and only
//! while it carries ipe's ownership marker) and the cache subtrees ipe writes in
//! the per-project `.ipe/` namespace — and never user source, `package.ipe`, or
//! anything else a user put in `.ipe/`. The command is fail-closed on three
//! axes: it refuses to run outside an Ipê project (no `package.ipe` at the
//! resolved root), it refuses an `out/` ipe did not create, and every deletion
//! target is lstat'd under the canonicalised project root before a byte is
//! removed, so a symlink or a `..` component can never carry the delete outside
//! the project.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::CliError;
use crate::cli_args::{self, OutputFormat};
use crate::machine_output::MachineOutput;
use crate::screen::{self, Screen, Stream, Tone};
use crate::style;
use crate::target_dir::PROJECT_STAMP_FILE;
use crate::text;

/// A directory `clean` may remove.
///
/// Named relative to the project root, with the proof of ownership it must show
/// first.
struct Generated {
    name: &'static str,
    proof: Proof,
}

/// What proves a [`Generated`] directory is ipe's to delete.
enum Proof {
    /// It carries [`crate::output_dir::OWNERSHIP_MARKER`] and is removed whole.
    ///
    /// `out/` is a common name a user may have chosen for their own files, so
    /// it is removed only when ipe marked it.
    Marker,
    /// It is ipe's namespace, but only the named entries in it are ipe's.
    ///
    /// Those are removed; anything else in it is kept, and the namespace
    /// directory itself goes only once nothing is left in it.
    Namespace(&'static [&'static str]),
}

/// The entries ipe writes in the `.ipe/` namespace: its build caches and the
/// fetched package sources.
const CACHE_NAMESPACE_ENTRIES: &[&str] = &[
    ipe_ffi::driver::CACHE_SUBDIR,
    crate::output_dir::PACKAGES_SUBDIR,
];

/// The deletion allowlist — nothing outside it is ever a candidate.
const GENERATED_DIRS: &[Generated] = &[
    Generated {
        name: crate::output_dir::DEFAULT_OUTPUT_DIR,
        proof: Proof::Marker,
    },
    Generated {
        name: crate::output_dir::CACHE_NAMESPACE_DIR,
        proof: Proof::Namespace(CACHE_NAMESPACE_ENTRIES),
    },
];

/// Parsed `ipe clean` arguments.
pub(crate) struct CleanArgs {
    /// The output format for the removal report.
    pub(crate) format: OutputFormat,
}

/// Parse `ipe clean` arguments: only the shared `--json`/`--plain` format flags;
/// the command takes no positional argument.
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag or any positional argument.
pub(crate) fn parse_clean_args(rest: &[String]) -> Result<CleanArgs, CliError> {
    let mut format: Option<OutputFormat> = None;
    for arg in rest {
        if cli_args::consume_format_flag(&mut format, arg, "clean")? {
            continue;
        }
        if arg.starts_with('-') {
            return Err(crate::cli_args::usage_unknown_flag("clean", arg));
        }
        return Err(crate::cli_args::usage_unexpected_argument("clean", arg));
    }
    Ok(CleanArgs {
        format: format.unwrap_or_default(),
    })
}

/// `ipe clean` — remove the current project's generated build output.
///
/// Takes no positional argument: it operates on the project rooted at the
/// current directory. Prints one line per removed directory and a closing
/// summary.
///
/// `--json` emits one `ipe.cli.clean/2` envelope with payload `{"removed":[…]}`.
/// `--plain` prints one removed path per line, flush-left.
///
/// # Errors
/// [`CliError::Usage`] on any unrecognised argument;
/// [`CliError::NoManifest`] when the current directory is not an Ipê
/// project (no `package.ipe`); [`CliError::Io`] on a
/// filesystem failure while removing a directory.
pub fn run_clean(rest: &[String]) -> Result<(), CliError> {
    let args = parse_clean_args(rest)?;

    let root = project_root()?;
    let removed = clean_root(&root)?;
    print_summary(&removed, args.format);
    Ok(())
}

/// Remove every generated directory under the canonical project `root`, and the
/// per-user build directories its emitted crates were relocated to.
///
/// Returns the removed paths for the summary: a project directory relative to
/// `root`, a relocated build directory in full.
///
/// # Errors
/// As [`relocated_targets_within`], [`remove_generated_dir`] and
/// [`remove_cache_target`].
pub(crate) fn clean_root(root: &Path) -> Result<Vec<String>, CliError> {
    // The relocated directories are keyed by the crate paths, so they are named
    // before `out/` goes.
    let relocated = relocated_targets(root)?;
    let mut removed: Vec<String> = Vec::new();
    for generated in GENERATED_DIRS {
        removed.extend(remove_generated_dir(root, generated)?);
    }
    for target in relocated {
        if remove_cache_target(&target)? {
            // The cache path lies under the user's home: sanitised before any screen.
            let shown = style::TerminalSafe::sanitize(&format!("{}/", target.display()));
            removed.push(shown.as_str().to_owned());
        }
    }
    Ok(removed)
}

/// The emitted crates under `out/` a build may relocate the build directory of.
const RELOCATABLE_CRATES: &[crate::output_dir::OutputArea] = &[
    crate::output_dir::OutputArea::Rust,
    crate::output_dir::OutputArea::App,
    crate::output_dir::OutputArea::ClientShell,
];

/// The most release members `clean` reads under `out/release/`.
///
/// A release writes one member per declared delivery, so a listing past this
/// is refused rather than walked without a ceiling.
pub const MAX_RELEASE_MEMBERS: u32 = 256;

/// How many `release/` levels `clean` reads below `out/`.
///
/// A release member root is itself the output root of any build the release
/// hands it to — a mobile shell's `web client` bundle writes
/// `release/<shell>/release/web-client/` — and such a build is never a bundle,
/// so no member nests deeper.
pub const MAX_RELEASE_NESTING: u32 = 2;

/// The per-user build directories `root`'s emitted crates would be relocated to.
///
/// Empty when no per-user cache base resolves, or when the `$IPE_HOME` pin
/// cannot be read: without knowing every pin, nothing is named for removal.
///
/// # Errors
/// As [`relocated_targets_within`].
fn relocated_targets(root: &Path) -> Result<Vec<PathBuf>, CliError> {
    let Ok(cache_base) = crate::resolve::default_cache_base() else {
        return Ok(Vec::new());
    };
    let Ok(ipe_home_pin) = crate::health::shared_target_pin() else {
        return Ok(Vec::new());
    };
    let env_pin = ipe_env::var_os("CARGO_TARGET_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let pins: Vec<PathBuf> = env_pin.into_iter().chain(ipe_home_pin).collect();
    relocated_targets_within(root, &cache_base, &pins)
}

/// The crate directories under `out/` a build may relocate the build directory
/// of: `out/rust`, `out/app`, and the same two under every release member
/// `out/release/<slug>/`, and under every member nested in a member root
/// (`out/release/<slug>/release/<slug>/`), down to [`MAX_RELEASE_NESTING`].
///
/// # Errors
/// As [`release_members_of`].
fn relocatable_crate_dirs(root: &Path) -> Result<Vec<PathBuf>, CliError> {
    let out = root.join(crate::output_dir::DEFAULT_OUTPUT_DIR);
    let mut bases = vec![out.clone()];
    let mut level = vec![out];
    for _ in 0..MAX_RELEASE_NESTING {
        let mut nested = Vec::new();
        for base in &level {
            nested.extend(release_members_of(base)?);
        }
        bases.extend_from_slice(&nested);
        level = nested;
    }
    Ok(bases
        .iter()
        .flat_map(|base| {
            RELOCATABLE_CRATES
                .iter()
                .map(|area| base.join(area.dir_name()))
        })
        .collect())
}

/// The release member roots `base/release/<slug>/`: each directory entry
/// whose name is a release slug; a link, a file, or any other name is none.
///
/// # Errors
/// [`CliError::DiscoveryLimitReached`] when `base/release/` holds more than
/// [`MAX_RELEASE_MEMBERS`] entries; [`CliError::OutputRefused`] or
/// [`CliError::Io`] when it cannot be held or listed.
fn release_members_of(base: &Path) -> Result<Vec<PathBuf>, CliError> {
    let release = base.join(crate::output_dir::OutputArea::Release.dir_name());
    let Some(held) =
        crate::output_dir::held::HeldDir::open(&release, crate::PathRole::BuildOutput)?
    else {
        return Ok(Vec::new());
    };
    let cap = ipe_fs_open::EntryCap::from_nonzero(
        std::num::NonZeroU32::MIN.saturating_add(MAX_RELEASE_MEMBERS.saturating_sub(1)),
    );
    Ok(held
        .list_names(cap)?
        .into_iter()
        .filter(|(_, kind)| matches!(kind, ipe_fs_open::FileKind::Dir))
        .filter_map(|(name, _)| crate::delivery_set::ReleaseSlug::listed(&name))
        .map(|slug| release.join(slug.as_str()))
        .collect())
}

/// The per-user build directories under `cache_base` keyed by `root`'s emitted
/// crates, leaving out any one a pin in `pins` names.
///
/// A pinned build directory is the user's, so `clean` never names it, even
/// when it sits where a relocation would.
///
/// Each crate is keyed by its path spelled from the canonical root through the
/// names `clean` read, never by where a link planted at a crate path points:
/// such a link names its own path's build directory, never another crate's.
///
/// # Errors
/// [`CliError::Io`] when `root` cannot be canonicalised; as
/// [`relocatable_crate_dirs`].
fn relocated_targets_within(
    root: &Path,
    cache_base: &Path,
    pins: &[PathBuf],
) -> Result<Vec<PathBuf>, CliError> {
    let root = std::fs::canonicalize(root).map_err(|source| CliError::Io {
        role: crate::PathRole::Project,
        path: root.to_path_buf(),
        source,
    })?;
    Ok(relocatable_crate_dirs(&root)?
        .into_iter()
        .map(|crate_dir| {
            let target = crate::target_dir::user_cache_target_as_spelled(cache_base, &crate_dir);
            (crate_dir, target)
        })
        .filter(|(crate_dir, target)| {
            !pins
                .iter()
                .any(|pin| names_same_dir(&crate_dir.join(pin), target))
        })
        .map(|(_, target)| target)
        .collect())
}

/// Whether `pin` and `target` name one directory: spelled alike, or resolving
/// to one path through a link, a case-folding filesystem, or a `..` step.
fn names_same_dir(pin: &Path, target: &Path) -> bool {
    pin == target
        || matches!(
            (std::fs::canonicalize(pin), std::fs::canonicalize(target)),
            (Ok(pin), Ok(target)) if pin == target
        )
}

/// The name of the tag cargo writes into every build directory it creates.
const CACHEDIR_TAG: &str = "CACHEDIR.TAG";

/// The exact bytes cargo writes into [`CACHEDIR_TAG`].
const CARGO_CACHEDIR_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55\n\
# This file is a cache directory tag created by cargo.\n\
# For information about cache directory tags see https://bford.info/cachedir/\n";

/// Remove the relocated build directory `target`, reporting whether it went.
///
/// `false` when it is absent. Its parent is held, the directory is opened
/// through it without following a link, and it must carry, as a regular
/// file, ipe's [`PROJECT_STAMP_FILE`] or cargo's [`CACHEDIR_TAG`]: cargo tags
/// only a directory it creates, so one ipe made first has the stamp alone. A
/// link, a junction, or a directory with neither is refused and left in place.
///
/// # Errors
/// [`CliError::OutputRefused`] for a link or an unproven directory;
/// [`CliError::Io`] on a filesystem failure.
fn remove_cache_target(target: &Path) -> Result<bool, CliError> {
    use crate::output_dir::OutputRefusal;
    use crate::output_dir::held::{EntryKind, HeldDir};
    let (Some(parent), Some(key)) = (target.parent(), target.file_name()) else {
        return Ok(false);
    };
    let Some(cache_root) = HeldDir::open(parent, crate::PathRole::BuildOutput)? else {
        return Ok(false);
    };
    match cache_root.kind_of(&cache_root.entry(key)?)? {
        EntryKind::Symlink => return Err(OutputRefusal::Symlink(target.to_path_buf()).into()),
        EntryKind::Absent | EntryKind::Other => return Ok(false),
        EntryKind::Directory => {}
    }
    let Some(dir) = cache_root.child(key)? else {
        return Ok(false);
    };
    if !dir.holds_contents(std::ffi::OsStr::new(PROJECT_STAMP_FILE), b"")
        && !dir.holds_contents(std::ffi::OsStr::new(CACHEDIR_TAG), CARGO_CACHEDIR_TAG)
    {
        return Err(OutputRefusal::NotIpeOwned(target.to_path_buf()).into());
    }
    cache_root.remove_proven(key, dir)?;
    Ok(true)
}

/// Resolve and validate the project root, the current directory holding a `package.ipe`.
///
/// Returns the canonicalised root so every later containment check compares
/// real, symlink-resolved paths.
///
/// # Errors
/// [`CliError::NoManifest`] when there is no `package.ipe` here (fail-closed: no
/// project, nothing to clean); [`CliError::ProjectRefused`] with the legacy-toml
/// hint when only a legacy `ipe.toml` is present; [`CliError::Io`] when the
/// directory cannot be canonicalised.
fn project_root() -> Result<PathBuf, CliError> {
    let cwd = PathBuf::from(".");
    if crate::project::manifest_in_dir(&cwd).is_none() {
        if crate::project::has_only_legacy_toml(&cwd) {
            return Err(CliError::ProjectRefused(text::msg::legacy_toml_hint()));
        }
        let shown = std::env::current_dir().unwrap_or(cwd);
        return Err(CliError::no_manifest(shown));
    }
    std::fs::canonicalize(&cwd).map_err(|e| CliError::Io {
        role: crate::PathRole::WorkingDir,
        path: cwd,
        source: e,
    })
}

/// Remove one generated directory under `root`, returning what went for the summary.
///
/// Nothing when it is absent or not a directory. Every entry is lstat'd, never
/// followed: a symlinked `out/`/`.ipe/` (or a symlinked entry in `.ipe/`) is
/// refused, its target untouched; an `out/` without ipe's ownership marker is
/// refused untouched; and a removal never follows a symlink met inside the tree.
///
/// Every act goes through held directory handles: the candidate is
/// opened relative to the held root without following a link, the marker is
/// read and the tree emptied through that handle, and the final removal
/// re-proves the name still names it — a level swapped for a link mid-walk is
/// refused, its target untouched.
///
/// # Errors
/// [`CliError::OutputRefused`] for a symlink or an unmarked `out/`;
/// [`CliError::Io`] on a stat or remove failure.
fn remove_generated_dir(root: &Path, generated: &Generated) -> Result<Vec<String>, CliError> {
    use crate::output_dir::OutputRefusal;
    use crate::output_dir::held::{EntryKind, HeldDir, OwnedNow, level_held};
    let name = generated.name;
    let candidate = root.join(name);
    let Some(root_dir) = HeldDir::open_following(root, crate::PathRole::Project)? else {
        return Ok(Vec::new());
    };
    let os_name = std::ffi::OsStr::new(name);
    match root_dir.kind_of(&root_dir.entry(os_name)?)? {
        EntryKind::Symlink => return Err(OutputRefusal::Symlink(candidate).into()),
        EntryKind::Absent | EntryKind::Other => return Ok(Vec::new()),
        EntryKind::Directory => {}
    }
    let Some(dir) = root_dir.child(os_name)? else {
        return Ok(Vec::new());
    };
    level_held(dir.path());
    match generated.proof {
        Proof::Marker => {
            match dir.owned_now()? {
                OwnedNow::Owned => {}
                OwnedNow::Claiming => return Err(OutputRefusal::ClaimInFlight(candidate).into()),
                OwnedNow::Unowned => return Err(OutputRefusal::NotIpeOwned(candidate).into()),
            }
            root_dir.remove_proven(os_name, dir)?;
            Ok(vec![format!("{name}/")])
        }
        Proof::Namespace(entries) => {
            let mut removed = Vec::new();
            for entry in entries {
                let os_entry = std::ffi::OsStr::new(entry);
                match dir.kind_of(&dir.entry(os_entry)?)? {
                    EntryKind::Directory => {
                        dir.remove_entry(os_entry)?;
                        removed.push(format!("{name}/{entry}/"));
                    }
                    EntryKind::Symlink => {
                        return Err(OutputRefusal::Symlink(candidate.join(entry)).into());
                    }
                    EntryKind::Absent | EntryKind::Other => {}
                }
            }
            if root_dir.remove_empty_dir(os_name, dir)? {
                return Ok(vec![format!("{name}/")]);
            }
            Ok(removed)
        }
    }
}

/// Print the removal result in the requested format.
///
/// `--json` emits one `ipe.cli.clean/2` envelope with payload `{"removed":[…]}`.
/// `--plain` prints one removed path per line, flush-left, with no summary.
/// Human (default) prints a decorated frame with a one-line count.
fn print_summary(removed: &[String], format: OutputFormat) {
    use OutputFormat::{Human, Json, Plain};
    match format {
        Json => {
            use crate::cli_args::json;
            let items: Vec<String> = removed.iter().map(|s| json::string(s)).collect();
            let payload = json::object(&[("removed", json::array(&items))]);
            let record = MachineOutput::ok("ipe.cli.clean/2", "clean", payload);
            screen::emit_machine(Stream::Stdout, &record.render_json());
        }
        Plain => {
            let mut lines = String::new();
            for dir in removed {
                lines.push_str(dir);
                lines.push('\n');
            }
            screen::emit_machine(Stream::Stdout, &lines);
        }
        Human => {
            // A completed clean is a success: its glyph and tone come from the
            // style SSOT, not a per-site glyph/colour pairing.
            let glyph = style::outcome_glyph(style::Outcome::Success);
            let mut body = String::new();
            if removed.is_empty() {
                body.push_str("Nothing to clean — no generated output found.\n");
            } else {
                for dir in removed {
                    let _ = writeln!(body, "{glyph} removed {dir}");
                }
                let n = removed.len();
                let noun = if n == 1 { "directory" } else { "directories" };
                let _ = writeln!(body, "\nCleaned {n} generated {noun}.");
            }
            Screen::new(Stream::Stdout)
                .line(Tone::Success, &body)
                .emit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output_dir::test_links::plant_link;

    const OUT: &Generated = &Generated {
        name: "out",
        proof: Proof::Marker,
    };
    const DOT_IPE: &Generated = &Generated {
        name: crate::output_dir::CACHE_NAMESPACE_DIR,
        proof: Proof::Namespace(CACHE_NAMESPACE_ENTRIES),
    };

    /// The allowlist built from the layout constants spells the layout ipe writes.
    #[test]
    fn clean_entries_follow_layout() {
        assert_eq!(CACHE_NAMESPACE_ENTRIES, ["cache", "packages"]);
        let names: Vec<&str> = GENERATED_DIRS.iter().map(|g| g.name).collect();
        assert_eq!(names, ["out", ".ipe"]);
    }

    /// `remove_generated_dir` deletes an ipe-owned output directory and reports it.
    #[test]
    fn removes_a_generated_subdir() {
        let root = ipe_test_temp::temp_root().join(format!("ipe_clean_ok_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("make root");
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");
        crate::output_dir::OwnedDir::claim(&real_root.join("out")).expect("claim out");

        let removed = remove_generated_dir(&real_root, OUT).expect("remove must succeed");
        assert_eq!(removed, ["out/"]);
        assert!(!real_root.join("out").exists(), "out/ must be gone");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// An `out/` ipe did not create — no ownership marker — is refused and kept.
    #[test]
    fn refuses_an_unowned_out_dir() {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe_clean_unowned_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("out")).expect("make out");
        std::fs::write(root.join("out").join("thesis.tex"), "mine").expect("user file");
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");

        let result = remove_generated_dir(&real_root, OUT);
        assert!(
            matches!(result, Err(CliError::OutputRefused(_))),
            "an unmarked out/ must be refused, got: {result:?}"
        );
        assert!(
            real_root.join("out").join("thesis.tex").is_file(),
            "user file kept"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// A marked `out/` whose claim is still in flight is refused and kept.
    #[test]
    fn clean_refuses_a_claim_in_flight() {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe_clean_claiming_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("make root");
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");
        let out = real_root.join("out");
        crate::output_dir::OwnedDir::claim(&out).expect("claim out");
        std::fs::write(out.join("keep.txt"), "kept").expect("output file");
        std::fs::write(out.join(crate::output_dir::CLAIM_FILE), b"").expect("claim in flight");

        let result = remove_generated_dir(&real_root, OUT);
        assert!(
            matches!(
                result,
                Err(CliError::OutputRefused(
                    crate::output_dir::OutputRefusal::ClaimInFlight(_)
                ))
            ),
            "a claim in flight must be refused, got: {result:?}"
        );
        assert!(out.join("keep.txt").is_file(), "the output is kept");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// An absent directory is a no-op, not an error.
    #[test]
    fn absent_dir_is_a_noop() {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe_clean_absent_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("make root");
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");

        let removed = remove_generated_dir(&real_root, DOT_IPE).expect("must succeed");
        assert!(removed.is_empty(), "an absent dir yields no removal");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// A generated name that is a symlink escaping the project root is refused,
    /// and the escape target is left intact — the delete never leaves the root.
    #[test]
    fn refuses_a_symlink_escaping_the_root() {
        let base =
            ipe_test_temp::temp_root().join(format!("ipe_clean_escape_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("project");
        let outside = base.join("precious");
        std::fs::create_dir_all(&root).expect("make root");
        std::fs::create_dir_all(&outside).expect("make outside");
        std::fs::write(outside.join("keep.txt"), b"do not delete").expect("write victim");
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");

        // `out` inside the project is a symlink to the outside directory.
        plant_link(&outside, &root.join("out"));

        let result = remove_generated_dir(&real_root, OUT);
        assert!(
            matches!(result, Err(CliError::OutputRefused(_))),
            "an escaping symlink must be refused, got: {result:?}"
        );
        assert!(
            outside.join("keep.txt").exists(),
            "the escape target must be left untouched"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Planted symlinks in a marked `out/` are removed as links.
    ///
    /// Neither target is followed or touched.
    #[test]
    fn removes_planted_links_without_following_them() {
        let base =
            ipe_test_temp::temp_root().join(format!("ipe_clean_planted_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("project");
        let outside = base.join("precious");
        std::fs::create_dir_all(&root).expect("make root");
        std::fs::create_dir_all(&outside).expect("make outside");
        std::fs::write(outside.join("keep.txt"), b"do not delete").expect("write victim");
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");
        crate::output_dir::OwnedDir::claim(&real_root.join("out")).expect("claim out");
        plant_link(&outside, &real_root.join("out").join("rust"));
        plant_link(
            &outside.join("keep.txt"),
            &real_root.join("out").join("bin"),
        );

        let removed = remove_generated_dir(&real_root, OUT).expect("remove must succeed");
        assert_eq!(removed, ["out/"]);
        assert_eq!(
            std::fs::read(outside.join("keep.txt")).ok().as_deref(),
            Some(&b"do not delete"[..]),
            "link targets survive byte-for-byte"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// The `.ipe/` cache subtrees go, and an emptied namespace goes with them.
    #[test]
    fn removes_the_cache_namespace_when_only_ipe_entries_are_in_it() {
        let root = ipe_test_temp::temp_root().join(format!("ipe_clean_ns_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".ipe/cache/ffi/rust")).expect("make cache");
        std::fs::create_dir_all(root.join(".ipe/packages/dep-1.0.0")).expect("make packages");
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");

        let removed = remove_generated_dir(&real_root, DOT_IPE).expect("must succeed");
        assert_eq!(removed, [".ipe/"]);
        assert!(!real_root.join(".ipe").exists(), ".ipe/ must be gone");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Anything in `.ipe/` that ipe did not write survives, and so does `.ipe/`.
    ///
    /// `.ipe/` carries no ownership marker, so only the cache entries ipe
    /// names are proven its own.
    #[test]
    fn keeps_user_files_in_an_unmarked_cache_namespace() {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe_clean_ns_user_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".ipe/cache")).expect("make cache");
        std::fs::create_dir_all(root.join(".ipe/standalone/src")).expect("make user tree");
        std::fs::write(root.join(".ipe/standalone/src/main.rs"), "fn main() {}").expect("user");
        std::fs::write(root.join(".ipe/notes.txt"), "mine").expect("user note");
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");

        let removed = remove_generated_dir(&real_root, DOT_IPE).expect("must succeed");
        assert_eq!(removed, [".ipe/cache/"]);
        assert!(
            !real_root.join(".ipe/cache").exists(),
            "the cache must be gone"
        );
        assert_eq!(
            std::fs::read_to_string(real_root.join(".ipe/standalone/src/main.rs"))
                .ok()
                .as_deref(),
            Some("fn main() {}"),
            "a user tree in .ipe/ survives"
        );
        assert!(
            real_root.join(".ipe/notes.txt").is_file(),
            "a user file in .ipe/ survives"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// A project root and a per-user cache base under one fresh scratch dir.
    fn relocation_fixture(name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let scratch = ipe_test_temp::temp_root().join(format!("{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(scratch.join("project")).expect("make project");
        std::fs::create_dir_all(scratch.join("cache")).expect("make cache");
        let scratch = std::fs::canonicalize(&scratch).expect("canonicalize scratch");
        let root = scratch.join("project");
        let base = scratch.join("cache");
        (scratch, root, base)
    }

    /// The relocated build directory of `root`'s `out/rust` crate.
    fn relocated(root: &Path, base: &Path) -> PathBuf {
        crate::target_dir::user_cache_target(base, &root.join("out").join("rust"))
    }

    /// A relocated build directory carrying cargo's tag is removed.
    #[test]
    fn removes_a_tagged_relocated_target() {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_ok");
        let target = relocated(&root, &base);
        std::fs::create_dir_all(target.join("debug")).expect("make target");
        std::fs::write(target.join(CACHEDIR_TAG), CARGO_CACHEDIR_TAG).expect("tag");
        let named =
            relocated_targets_within(&root, &base, &[]).expect("names the relocated targets");
        assert!(
            named.contains(&target),
            "{named:?} names {}",
            target.display()
        );
        assert!(
            remove_cache_target(&target).expect("remove"),
            "the tagged target goes"
        );
        assert!(!target.exists(), "the relocated target is gone");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// An untagged directory where a relocation would sit is refused and kept.
    #[test]
    fn refuses_an_untagged_relocated_target() {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_untagged");
        let target = relocated(&root, &base);
        std::fs::create_dir_all(&target).expect("make target");
        std::fs::write(target.join("keep.txt"), b"mine").expect("user file");
        let result = remove_cache_target(&target);
        assert!(
            matches!(result, Err(CliError::OutputRefused(_))),
            "an untagged target must be refused, got: {result:?}"
        );
        assert!(
            target.join("keep.txt").is_file(),
            "the untagged dir survives"
        );
        // A tag that is not cargo's is not the tag.
        std::fs::write(target.join(CACHEDIR_TAG), b"Signature: forged\n").expect("forged tag");
        assert!(
            matches!(
                remove_cache_target(&target),
                Err(CliError::OutputRefused(_))
            ),
            "a forged tag must be refused"
        );
        assert!(
            target.join("keep.txt").is_file(),
            "the forged-tag dir survives"
        );
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// A relocated build directory a claim stamped is removed, tag or no tag.
    #[test]
    fn removes_a_stamped_relocated_target() {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_stamped");
        let target = relocated(&root, &base);
        std::fs::create_dir_all(target.join("debug")).expect("make target");
        std::fs::write(target.join(PROJECT_STAMP_FILE), b"").expect("stamp");
        assert!(
            remove_cache_target(&target).expect("remove"),
            "the stamped target goes"
        );
        assert!(!target.exists(), "the relocated target is gone");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// A relocated target planted as a link is refused, its target untouched.
    #[test]
    fn refuses_a_symlinked_relocated_target() {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_link");
        let target = relocated(&root, &base);
        let outside = scratch.join("precious");
        std::fs::create_dir_all(&outside).expect("make outside");
        std::fs::write(outside.join(CACHEDIR_TAG), CARGO_CACHEDIR_TAG).expect("tag");
        std::fs::write(outside.join("keep.txt"), b"do not delete").expect("victim");
        std::fs::create_dir_all(target.parent().expect("cache root")).expect("make cache root");
        plant_link(&outside, &target);
        let result = remove_cache_target(&target);
        assert!(
            matches!(result, Err(CliError::OutputRefused(_))),
            "a linked target must be refused, got: {result:?}"
        );
        assert!(
            outside.join("keep.txt").is_file(),
            "the link target survives"
        );
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// Every release member's emitted crates are named for their relocated
    /// build directories; an entry that is no member (a file, a name outside
    /// the slug grammar) is not.
    #[test]
    fn clean_names_relocated_targets_of_release_members() {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_members");
        let release = root.join("out").join("release");
        for member in ["web", "web-client", "Not-A-Slug"] {
            std::fs::create_dir_all(release.join(member)).expect("make member");
        }
        std::fs::write(release.join("notes.txt"), b"not a member").expect("file");
        let named = relocated_targets_within(&root, &base, &[]).expect("names the members");
        let of = |member: &str, area: &str| {
            crate::target_dir::user_cache_target(&base, &release.join(member).join(area))
        };
        for member in ["web", "web-client"] {
            for area in RELOCATABLE_CRATES {
                let area = area.dir_name();
                assert!(
                    named.contains(&of(member, area)),
                    "{member}/{area}: {named:?}"
                );
            }
        }
        assert!(named.contains(&relocated(&root, &base)), "{named:?}");
        for stray in ["Not-A-Slug", "notes.txt"] {
            assert!(!named.contains(&of(stray, "rust")), "{stray}: {named:?}");
        }
        // The project root and its two members, each with every relocatable crate.
        assert_eq!(named.len(), 3 * RELOCATABLE_CRATES.len(), "{named:?}");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// A member nested in a member root — a mobile shell's `web client`
    /// bundle under `release/<shell>/release/web-client/` — has its emitted
    /// crates named too; a level past [`MAX_RELEASE_NESTING`] is not read.
    #[test]
    fn clean_names_relocated_targets_of_nested_release_members() {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_nested");
        let shell = root.join("out").join("release").join("web-client-ios");
        let nested = shell.join("release").join("web-client");
        let too_deep = nested.join("release").join("web");
        std::fs::create_dir_all(&too_deep).expect("make nested members");
        let named = relocated_targets_within(&root, &base, &[]).expect("names the members");
        for crate_dir in [shell.join("rust"), nested.join("rust"), nested.join("app")] {
            let target = crate::target_dir::user_cache_target(&base, &crate_dir);
            assert!(
                named.contains(&target),
                "{}: {named:?}",
                crate_dir.display()
            );
        }
        let past = crate::target_dir::user_cache_target(&base, &too_deep.join("rust"));
        assert!(!named.contains(&past), "{named:?}");
        // The project root, the shell and its nested member, each with every
        // relocatable crate.
        assert_eq!(named.len(), 3 * RELOCATABLE_CRATES.len(), "{named:?}");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// A link planted at a member's crate path names that path's own build
    /// directory, never the build directory of the crate the link points at.
    #[cfg(unix)]
    #[test]
    fn clean_keys_a_planted_crate_link_by_its_own_path() -> Result<(), std::io::Error> {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_link");
        let victim = scratch.join("other").join("out").join("rust");
        std::fs::create_dir_all(&victim)?;
        let member = root.join("out").join("release").join("web");
        std::fs::create_dir_all(&member)?;
        std::os::unix::fs::symlink(&victim, member.join("rust"))?;
        let named = relocated_targets_within(&root, &base, &[]).map_err(std::io::Error::other)?;
        let victims = crate::target_dir::user_cache_target(&base, &victim);
        assert!(!named.contains(&victims), "{named:?}");
        let own = crate::target_dir::user_cache_target_as_spelled(&base, &member.join("rust"));
        assert!(named.contains(&own), "{named:?}");
        let _ = std::fs::remove_dir_all(&scratch);
        Ok(())
    }

    /// The root is canonicalised before any crate is keyed, so a root reached
    /// through a link names the build directories a build there keys.
    #[cfg(unix)]
    #[test]
    fn clean_keys_crates_from_the_canonical_root() -> Result<(), std::io::Error> {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_root_link");
        std::fs::create_dir_all(root.join("out").join("rust"))?;
        let via = scratch.join("via");
        std::os::unix::fs::symlink(&root, &via)?;
        let named = relocated_targets_within(&via, &base, &[]).map_err(std::io::Error::other)?;
        let built = crate::target_dir::user_cache_target(&base, &via.join("out").join("rust"));
        assert!(named.contains(&built), "{named:?}");
        let _ = std::fs::remove_dir_all(&scratch);
        Ok(())
    }

    /// A release dir holding one entry past [`MAX_RELEASE_MEMBERS`] is refused
    /// with a typed limit error; one at the ceiling is read.
    #[test]
    fn clean_refuses_a_release_dir_past_its_member_ceiling() {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_ceiling");
        let release = root.join("out").join("release");
        for index in 0..MAX_RELEASE_MEMBERS {
            std::fs::create_dir_all(release.join(format!("m{index}"))).expect("make member");
        }
        let at_ceiling = relocated_targets_within(&root, &base, &[]);
        assert!(at_ceiling.is_ok(), "{at_ceiling:?}");
        std::fs::create_dir_all(release.join("one-past")).expect("make member");
        let past = relocated_targets_within(&root, &base, &[]);
        assert!(
            matches!(past, Err(CliError::DiscoveryLimitReached { .. })),
            "{past:?}"
        );
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// A pin naming the relocated path makes it the user's: never named for removal.
    #[test]
    fn a_pinned_target_is_never_removed() {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_pin");
        let target = relocated(&root, &base);
        std::fs::create_dir_all(&target).expect("make target");
        std::fs::write(target.join(CACHEDIR_TAG), CARGO_CACHEDIR_TAG).expect("tag");
        let named = relocated_targets_within(&root, &base, std::slice::from_ref(&target))
            .expect("names the relocated targets");
        assert!(
            !named.contains(&target),
            "a pinned target is not named: {named:?}"
        );
        assert!(
            target.join(CACHEDIR_TAG).is_file(),
            "the pinned target survives"
        );
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// A pin spelling the relocated path another way is still the user's.
    #[test]
    fn a_pin_spelled_another_way_is_never_removed() {
        let (scratch, root, base) = relocation_fixture("ipe_clean_reloc_pin_alias");
        let target = relocated(&root, &base);
        std::fs::create_dir_all(&target).expect("make target");
        std::fs::write(target.join(CACHEDIR_TAG), CARGO_CACHEDIR_TAG).expect("tag");
        let key = target.file_name().expect("relocation key");
        let pin = base.join("ipe").join("..").join("ipe").join("t").join(key);
        let named = relocated_targets_within(&root, &base, std::slice::from_ref(&pin))
            .expect("names the relocated targets");
        assert!(
            !named.contains(&target),
            "a pin through `..` is not named: {named:?}"
        );
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// A symlinked cache entry is refused, never followed.
    #[test]
    fn refuses_a_symlinked_cache_entry() {
        let base =
            ipe_test_temp::temp_root().join(format!("ipe_clean_ns_link_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("project");
        let outside = base.join("precious");
        std::fs::create_dir_all(root.join(".ipe")).expect("make .ipe");
        std::fs::create_dir_all(&outside).expect("make outside");
        std::fs::write(outside.join("keep.txt"), b"do not delete").expect("write victim");
        plant_link(&outside, &root.join(".ipe").join("cache"));
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");

        let result = remove_generated_dir(&real_root, DOT_IPE);
        assert!(
            matches!(result, Err(CliError::OutputRefused(_))),
            "a symlinked cache entry must be refused, got: {result:?}"
        );
        assert!(
            outside.join("keep.txt").is_file(),
            "the link target survives"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// An `out/` swapped for a link after clean held it is refused, the link's target untouched.
    #[cfg(unix)]
    #[test]
    fn refuses_an_out_dir_swapped_for_a_link_mid_walk() {
        let base =
            ipe_test_temp::temp_root().join(format!("ipe_clean_swap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("project");
        let victim = base.join("precious");
        std::fs::create_dir_all(&root).expect("make root");
        std::fs::create_dir_all(&victim).expect("make victim");
        std::fs::write(victim.join("keep.txt"), "keep").expect("write victim");
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");
        let out = real_root.join("out");
        crate::output_dir::OwnedDir::claim(&out).expect("claim out");
        std::fs::write(out.join("generated.rs"), "gen").expect("generated file");
        let (level, target) = (out.clone(), victim.clone());
        let mut swap = Some(move || {
            std::fs::rename(&level, level.with_extension("aside")).expect("move out aside");
            std::os::unix::fs::symlink(&target, &level).expect("plant link");
        });
        crate::output_dir::held::set_level_hook(Some(Box::new(move |held: &Path| {
            if held == out
                && let Some(swap) = swap.take()
            {
                swap();
            }
        })));
        let result = remove_generated_dir(&real_root, OUT);
        crate::output_dir::held::set_level_hook(None);
        assert!(
            matches!(result, Err(CliError::OutputRefused(_))),
            "a swapped-in link must be refused, got: {result:?}"
        );
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt"))
                .ok()
                .as_deref(),
            Some("keep"),
            "the link target must be left untouched"
        );
        assert!(
            real_root.join("out").is_symlink(),
            "the planted link is not removed"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An `out/` emptied and junctioned in place after clean held it is refused, the target untouched.
    ///
    /// A held level cannot be renamed on this platform, only turned into a
    /// junction once empty.
    #[cfg(windows)]
    #[test]
    fn refuses_an_out_dir_junctioned_in_place_mid_walk() {
        let base =
            ipe_test_temp::temp_root().join(format!("ipe_clean_junction_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("project");
        let victim = base.join("precious");
        std::fs::create_dir_all(&root).expect("make root");
        std::fs::create_dir_all(&victim).expect("make victim");
        std::fs::write(victim.join("keep.txt"), "keep").expect("write victim");
        let real_root = std::fs::canonicalize(&root).expect("canonicalize root");
        let out = real_root.join("out");
        crate::output_dir::OwnedDir::claim(&out).expect("claim out");
        std::fs::write(out.join("generated.rs"), "gen").expect("generated file");
        let (level, target) = (out.clone(), victim.clone());
        let mut swap = Some(move || {
            for entry in std::fs::read_dir(&level).expect("list out") {
                std::fs::remove_file(entry.expect("out entry").path()).expect("empty out");
            }
            crate::output_dir::test_links::junction_in_place(&level, &target);
        });
        crate::output_dir::held::set_level_hook(Some(Box::new(move |held: &Path| {
            if held == out
                && let Some(swap) = swap.take()
            {
                swap();
            }
        })));
        let result = remove_generated_dir(&real_root, OUT);
        crate::output_dir::held::set_level_hook(None);
        assert!(
            result.is_err(),
            "a junctioned out/ must be refused, got: {result:?}"
        );
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt"))
                .ok()
                .as_deref(),
            Some("keep"),
            "the junction target must be left untouched"
        );
        assert_eq!(
            std::fs::read_dir(&victim).expect("read victim").count(),
            1,
            "nothing is removed from the junction target"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
