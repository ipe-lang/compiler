//! The toolchain an emitted crate's cargo steps resolve: always its project's.
//!
//! `rustup` picks the compiler from the directory cargo and `rustc` run in:
//! `RUSTUP_TOOLCHAIN`, else the nearest `rust-toolchain` or
//! `rust-toolchain.toml` found walking up from that directory (the legacy name
//! first in each directory), else the default toolchain. A crate written under
//! its project's tree finds the project's file by that walk. A crate written
//! elsewhere — the scratch crate `ipe test` builds in the temp directory, an
//! `--out` outside the project — would find another directory's file or none,
//! and a compiler other than the project's would build it silently.
//!
//! [`CrateToolchain::decide`] is the one decision every emitted crate of a
//! project is written under. The project's toolchain is the one an in-tree
//! build resolves: the nearest toolchain file at or above the directory the
//! project's default `out/` goes in (its anchor).
//!
//! | Crate directory                                   | Decision |
//! |---------------------------------------------------|----------|
//! | `RUSTUP_TOOLCHAIN` set                            | inherit: it wins everywhere |
//! | under the anchor                                  | inherit: the walk passes the anchor |
//! | elsewhere, the walk finds the project's own file  | inherit |
//! | elsewhere, the project has a file                 | write the project's file into the crate |
//! | elsewhere, only the crate's walk finds a file     | refuse: a foreign file would pick the compiler |
//! | elsewhere, neither walk finds a file              | inherit: the default, as in-tree |
//!
//! The project's file is untrusted input. It is read bounded, parsed into its
//! known keys only, and refused when it cannot be read or parsed; the file
//! written into the crate selects exactly the toolchain the project's own file
//! selects in-tree (a relative `path` made absolute against the project file's
//! directory), so it grants nothing an in-tree build does not.
//!
//! A gate's build of a package it judges takes the operator's toolchain
//! instead ([`CrateToolchain::require_operator`]): its crate never carries
//! the package's file, and is refused under any toolchain file at all.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use ipe_fs_open::{ByteCap, OpenRefusal, RegularFile};

use super::RustcUnresolved;

/// The toolchain file written into an emitted crate.
pub const CRATE_TOOLCHAIN_FILE: &str = "rust-toolchain.toml";

/// The legacy toolchain file name, which `rustup` reads before
/// [`CRATE_TOOLCHAIN_FILE`] in the same directory.
pub const LEGACY_TOOLCHAIN_FILE: &str = "rust-toolchain";

/// The toolchain file names in the order `rustup` looks for them in one directory.
const TOOLCHAIN_FILES: [&str; 2] = [LEGACY_TOOLCHAIN_FILE, CRATE_TOOLCHAIN_FILE];

/// The largest toolchain file read, in bytes.
const PIN_CAP: u64 = 1 << 16;

/// [`PIN_CAP`] as a [`ByteCap`].
const PIN_BYTE_CAP: ByteCap =
    ByteCap::from_nonzero(const { NonZeroU64::MIN.saturating_add(PIN_CAP - 1) });

/// The longest channel, component, target or profile name accepted, in bytes.
const NAME_CAP: usize = 128;

/// The most components or targets one toolchain file may list.
const LIST_CAP: usize = 64;

/// The first line of every toolchain file written into a crate.
const GENERATED_HEADER: &str =
    "# Written by ipe from the project's toolchain file; rewritten on every build.\n";

/// The toolchain an emitted crate's cargo steps resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrateToolchain {
    /// `rustup` already resolves the project's toolchain from the crate's
    /// directory; the crate carries no toolchain file.
    Inherit,
    /// The project's toolchain file, rewritten for the crate's directory.
    Pinned(PinFile),
}

/// The text of a toolchain file selecting the project's toolchain.
///
/// Built only by parsing the project's own file, so its content is always a
/// `[toolchain]` table of the keys `rustup` reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinFile(String);

impl PinFile {
    /// The file's text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }

    /// The file's text, owned.
    #[must_use]
    pub fn into_text(self) -> String {
        self.0
    }
}

/// What is wrong with a project's toolchain file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinFault {
    /// It is neither a bare channel name (legacy file) nor valid UTF-8 TOML.
    NotToml,
    /// It has no `[toolchain]` table.
    NoToolchainTable,
    /// It holds a key outside the ones `rustup` reads.
    UnknownKey,
    /// It names both a `channel` and a `path`.
    ChannelAndPath,
    /// It names neither a `channel` nor a `path`.
    NoChannelOrPath,
    /// Its `channel` is not a toolchain name.
    BadChannel,
    /// Its `path` is not a string naming a directory path.
    BadPath,
    /// Its `components` is not a list of component names.
    BadComponents,
    /// Its `targets` is not a list of target names.
    BadTargets,
    /// Its `profile` is not `minimal`, `default` or `complete`.
    BadProfile,
}

impl PinFault {
    /// The fault, for the refusal's prose.
    #[must_use]
    pub const fn phrase(self) -> &'static str {
        match self {
            Self::NotToml => "is neither a toolchain name nor valid TOML",
            Self::NoToolchainTable => "has no `[toolchain]` table",
            Self::UnknownKey => {
                "holds a key other than `channel`, `path`, `components`, `targets` or `profile`"
            }
            Self::ChannelAndPath => "sets both `channel` and `path`",
            Self::NoChannelOrPath => "sets neither `channel` nor `path`",
            Self::BadChannel => "sets a `channel` that is not a toolchain name",
            Self::BadPath => "sets a `path` that is not a directory path",
            Self::BadComponents => "sets `components` to something other than a list of names",
            Self::BadTargets => "sets `targets` to something other than a list of names",
            Self::BadProfile => "sets a `profile` other than `minimal`, `default` or `complete`",
        }
    }
}

impl CrateToolchain {
    /// The toolchain the crate in `crate_dir` must resolve, for the project
    /// whose default output goes in `anchor`.
    ///
    /// # Errors
    /// The [`RustcUnresolved`] that leaves the build's compiler undecidable:
    /// a directory that does not resolve, a toolchain file that cannot be
    /// read or parsed, or a foreign toolchain file above the crate when the
    /// project has none.
    pub fn decide(anchor: &Path, crate_dir: &Path) -> Result<Self, RustcUnresolved> {
        let selected = ipe_env::var_os("RUSTUP_TOOLCHAIN");
        Self::decide_under(anchor, crate_dir, selected.as_deref())
    }

    /// [`Self::decide`] with `selected` as the `RUSTUP_TOOLCHAIN` value.
    fn decide_under(
        anchor: &Path,
        crate_dir: &Path,
        selected: Option<&OsStr>,
    ) -> Result<Self, RustcUnresolved> {
        if selected.is_some_and(|value| !value.is_empty()) {
            return Ok(Self::Inherit);
        }
        // `rustup` walks the physical working directory, which holds no link.
        let anchor = physical(anchor)?;
        let crate_dir = physical(crate_dir)?;
        if crate_dir.starts_with(&anchor) {
            return Ok(Self::Inherit);
        }
        let project = nearest_toolchain_file(&anchor)?;
        // The crate's own directory holds only the file this decision writes.
        let seen = match crate_dir.parent() {
            Some(parent) => nearest_toolchain_file(parent)?,
            None => None,
        };
        match judge(project, seen) {
            Verdict::Inherit => Ok(Self::Inherit),
            Verdict::Pin(file) => read_pin(&file).map(Self::Pinned),
            Verdict::Foreign(file) => Err(RustcUnresolved::ToolchainFileForeign {
                file,
                project: Some(anchor),
            }),
        }
    }

    /// Prove the crate in `crate_dir` resolves the operator's own toolchain,
    /// for a gate's build of a package it judges.
    ///
    /// The crate carries no toolchain file (the judged package's would pick
    /// the gate's compiler), so `rustup` resolves `RUSTUP_TOOLCHAIN` or the
    /// default, unless a toolchain file above the crate (in a shared temp
    /// directory, anyone's) picks it instead.
    ///
    /// # Errors
    /// [`RustcUnresolved::ToolchainFileForeign`] for a toolchain file above
    /// the crate; [`RustcUnresolved::Dir`] or
    /// [`RustcUnresolved::ToolchainFileUnreadable`] when the walk cannot tell.
    pub fn require_operator(crate_dir: &Path) -> Result<(), RustcUnresolved> {
        let selected = ipe_env::var_os("RUSTUP_TOOLCHAIN");
        Self::require_operator_under(crate_dir, selected.as_deref())
    }

    /// [`Self::require_operator`] with `selected` as the `RUSTUP_TOOLCHAIN` value.
    fn require_operator_under(
        crate_dir: &Path,
        selected: Option<&OsStr>,
    ) -> Result<(), RustcUnresolved> {
        if selected.is_some_and(|value| !value.is_empty()) {
            return Ok(());
        }
        let crate_dir = physical(crate_dir)?;
        let seen = match crate_dir.parent() {
            Some(parent) => nearest_toolchain_file(parent)?,
            None => None,
        };
        match seen {
            None => Ok(()),
            Some(file) => Err(RustcUnresolved::ToolchainFileForeign {
                file,
                project: None,
            }),
        }
    }
}

/// What the two walks' findings call for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    /// Write nothing.
    Inherit,
    /// Write the project's file `0` into the crate.
    Pin(PathBuf),
    /// Refuse: the foreign file `0` would select the crate's compiler.
    Foreign(PathBuf),
}

/// Judge the nearest toolchain file above the project's anchor, `project`,
/// against the nearest one above the crate, `seen`.
fn judge(project: Option<PathBuf>, seen: Option<PathBuf>) -> Verdict {
    match (project, seen) {
        (Some(project), Some(seen)) if project == seen => Verdict::Inherit,
        (Some(project), _) => Verdict::Pin(project),
        (None, Some(seen)) => Verdict::Foreign(seen),
        (None, None) => Verdict::Inherit,
    }
}

/// `dir` with every link resolved.
fn physical(dir: &Path) -> Result<PathBuf, RustcUnresolved> {
    std::fs::canonicalize(dir).map_err(|e| RustcUnresolved::Dir {
        dir: dir.to_path_buf(),
        kind: e.kind(),
    })
}

/// The toolchain file `rustup` finds walking up from `start`, if any.
///
/// Any entry by a toolchain file's name counts, whatever it is, so an entry
/// that cannot be read is refused when it is read, never skipped.
fn nearest_toolchain_file(start: &Path) -> Result<Option<PathBuf>, RustcUnresolved> {
    for dir in start.ancestors() {
        for name in TOOLCHAIN_FILES {
            let file = dir.join(name);
            match std::fs::symlink_metadata(&file) {
                Ok(_) => return Ok(Some(file)),
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
                Err(e) => {
                    return Err(RustcUnresolved::ToolchainFileUnreadable {
                        file,
                        kind: e.kind(),
                    });
                }
            }
        }
    }
    Ok(None)
}

/// The project's toolchain file `file`, read and rewritten for a crate elsewhere.
fn read_pin(file: &Path) -> Result<PinFile, RustcUnresolved> {
    let handle = RegularFile::open_user_named(file).map_err(|why| file_refusal(file, why))?;
    let bytes = handle
        .read_bytes(PIN_BYTE_CAP)
        .map_err(|why| file_refusal(file, why))?;
    let malformed = |fault| RustcUnresolved::ToolchainFileMalformed {
        file: file.to_path_buf(),
        fault,
    };
    let text = String::from_utf8(bytes).map_err(|_| malformed(PinFault::NotToml))?;
    let Some(base) = file.parent() else {
        return Err(malformed(PinFault::BadPath));
    };
    let legacy = file.file_name() == Some(OsStr::new(LEGACY_TOOLCHAIN_FILE));
    render(&text, legacy, base).map(PinFile).map_err(malformed)
}

/// The refusal of the toolchain file `file` for `why`.
fn file_refusal(file: &Path, why: OpenRefusal) -> RustcUnresolved {
    let file = file.to_path_buf();
    match why {
        OpenRefusal::NotRegular(_) | OpenRefusal::Link => {
            RustcUnresolved::ToolchainFileNotAFile { file }
        }
        OpenRefusal::TooLarge(_) => RustcUnresolved::ToolchainFileTooLarge { file },
        OpenRefusal::NotUtf8 => RustcUnresolved::ToolchainFileMalformed {
            file,
            fault: PinFault::NotToml,
        },
        OpenRefusal::Absent => RustcUnresolved::ToolchainFileUnreadable {
            file,
            kind: ErrorKind::NotFound,
        },
        OpenRefusal::Denied => RustcUnresolved::ToolchainFileUnreadable {
            file,
            kind: ErrorKind::PermissionDenied,
        },
        OpenRefusal::InUse => RustcUnresolved::ToolchainFileUnreadable {
            file,
            kind: ErrorKind::ResourceBusy,
        },
        OpenRefusal::Io(kind) => RustcUnresolved::ToolchainFileUnreadable { file, kind },
        OpenRefusal::TooManyEntries(_) | OpenRefusal::BadName => {
            RustcUnresolved::ToolchainFileUnreadable {
                file,
                kind: ErrorKind::InvalidInput,
            }
        }
    }
}

/// The crate's toolchain file for the project file's `text`, read from the
/// directory `base`; `legacy` when the file is a `rust-toolchain`, which may
/// hold a bare channel name instead of TOML.
fn render(text: &str, legacy: bool, base: &Path) -> Result<String, PinFault> {
    let toolchain = match bare_channel(text).filter(|_| legacy) {
        Some(bare) => {
            let mut toolchain = toml::Table::new();
            let name = channel(toml::Value::String(bare))?;
            toolchain.insert(String::from("channel"), toml::Value::String(name));
            toolchain
        }
        None => toolchain_table(text, base)?,
    };
    let mut root = toml::Table::new();
    root.insert(String::from("toolchain"), toml::Value::Table(toolchain));
    let body = toml::to_string(&root).map_err(|_| PinFault::NotToml)?;
    Ok(format!("{GENERATED_HEADER}{body}"))
}

/// The channel name a legacy file holds as its one line, when it is one.
fn bare_channel(text: &str) -> Option<String> {
    let line = text.trim();
    let one_line = !line.is_empty() && !line.contains(['\n', '\r', '[', '=']);
    one_line.then(|| line.to_owned())
}

/// The `[toolchain]` table of the TOML toolchain file `text`, checked key by
/// key, with a relative `path` made absolute against `base`.
fn toolchain_table(text: &str, base: &Path) -> Result<toml::Table, PinFault> {
    let mut root: toml::Table = text.parse().map_err(|_| PinFault::NotToml)?;
    let given = match root.remove("toolchain") {
        Some(toml::Value::Table(given)) => given,
        Some(_) | None => return Err(PinFault::NoToolchainTable),
    };
    if !root.is_empty() {
        return Err(PinFault::UnknownKey);
    }
    let mut toolchain = toml::Table::new();
    for (key, value) in given {
        let checked = match key.as_str() {
            "channel" => toml::Value::String(channel(value)?),
            "path" => toml::Value::String(toolchain_path(value, base)?),
            "components" => names(value, PinFault::BadComponents)?,
            "targets" => names(value, PinFault::BadTargets)?,
            "profile" => toml::Value::String(profile(value)?),
            _ => return Err(PinFault::UnknownKey),
        };
        toolchain.insert(key, checked);
    }
    match (
        toolchain.contains_key("channel"),
        toolchain.contains_key("path"),
    ) {
        (true, true) => Err(PinFault::ChannelAndPath),
        (false, false) => Err(PinFault::NoChannelOrPath),
        (true, false) | (false, true) => Ok(toolchain),
    }
}

/// Whether `name` is a toolchain, component or target name: non-empty, at
/// most [`NAME_CAP`] bytes, of ASCII letters, digits, `.`, `-`, `_` and `+`.
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_CAP
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

/// The `channel` value, when it is a toolchain name.
fn channel(value: toml::Value) -> Result<String, PinFault> {
    match value {
        toml::Value::String(name) if is_name(&name) => Ok(name),
        _ => Err(PinFault::BadChannel),
    }
}

/// The `path` value, absolute: a relative one is read against `base`, the
/// directory of the file that sets it, as `rustup` reads it.
fn toolchain_path(value: toml::Value, base: &Path) -> Result<String, PinFault> {
    let toml::Value::String(raw) = value else {
        return Err(PinFault::BadPath);
    };
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(PinFault::BadPath);
    }
    let path = base.join(&raw);
    if !path.is_absolute() {
        return Err(PinFault::BadPath);
    }
    path.into_os_string()
        .into_string()
        .map_err(|_| PinFault::BadPath)
}

/// The `components` or `targets` value, when it is a list of at most
/// [`LIST_CAP`] names; `fault` otherwise.
fn names(value: toml::Value, fault: PinFault) -> Result<toml::Value, PinFault> {
    let toml::Value::Array(items) = value else {
        return Err(fault);
    };
    if items.len() > LIST_CAP {
        return Err(fault);
    }
    let all_names = items
        .iter()
        .all(|item| matches!(item, toml::Value::String(name) if is_name(name)));
    if all_names {
        Ok(toml::Value::Array(items))
    } else {
        Err(fault)
    }
}

/// The `profile` value, when it is one `rustup` installs.
fn profile(value: toml::Value) -> Result<String, PinFault> {
    match value {
        toml::Value::String(name)
            if matches!(name.as_str(), "minimal" | "default" | "complete") =>
        {
            Ok(name)
        }
        _ => Err(PinFault::BadProfile),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory under the test temp root for `tag`.
    #[allow(clippy::expect_used)] // the test temp root is writable
    fn base(tag: &str) -> PathBuf {
        let base = ipe_test_temp::temp_root()
            .join(format!("ipe-project-pin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create the test base");
        std::fs::canonicalize(&base).expect("canonical test base")
    }

    /// `dir` created under `base`.
    #[allow(clippy::expect_used)] // the test temp root is writable
    fn dir(base: &Path, rel: &str) -> PathBuf {
        let dir = base.join(rel);
        std::fs::create_dir_all(&dir).expect("create a test directory");
        dir
    }

    /// `text` written to `name` in `dir`.
    #[allow(clippy::expect_used)] // the test temp root is writable
    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let file = dir.join(name);
        std::fs::write(&file, text).expect("write a toolchain file");
        file
    }

    /// The parsed `[toolchain]` table of a crate toolchain file.
    #[allow(clippy::expect_used, clippy::panic)] // a test reading its own output
    fn table_of(pin: &PinFile) -> toml::Table {
        let mut root: toml::Table = pin.text().parse().expect("the written file is TOML");
        let Some(toml::Value::Table(toolchain)) = root.remove("toolchain") else {
            panic!("the written file has no [toolchain] table: {}", pin.text());
        };
        toolchain
    }

    /// The scratch crate of an out-of-tree build gets the project's pin, so
    /// `rustup` resolves the project's toolchain there too.
    #[test]
    #[allow(clippy::panic)] // let-else in a test
    fn a_crate_outside_the_project_carries_the_projects_channel() {
        let base = base("outside");
        let project = dir(&base, "project");
        write(
            &project,
            CRATE_TOOLCHAIN_FILE,
            "[toolchain]\nchannel = \"1.98.1\"\ncomponents = [\"clippy\"]\ntargets = [\"wasm32-unknown-unknown\"]\nprofile = \"minimal\"\n",
        );
        let crate_dir = dir(&base, "scratch/crate");
        let decided = CrateToolchain::decide_under(&project, &crate_dir, None);
        let Ok(CrateToolchain::Pinned(pin)) = decided else {
            panic!("an out-of-tree crate must carry the project's pin, got {decided:?}");
        };
        let toolchain = table_of(&pin);
        assert_eq!(
            toolchain.get("channel"),
            Some(&toml::Value::String(String::from("1.98.1")))
        );
        assert_eq!(
            toolchain.get("components"),
            Some(&toml::Value::Array(vec![toml::Value::String(
                String::from("clippy")
            )]))
        );
        assert_eq!(
            toolchain.get("targets"),
            Some(&toml::Value::Array(vec![toml::Value::String(
                String::from("wasm32-unknown-unknown")
            )]))
        );
        assert_eq!(
            toolchain.get("profile"),
            Some(&toml::Value::String(String::from("minimal")))
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A crate under the project's anchor already finds the project's file:
    /// nothing is written, so an in-tree build resolves exactly as before.
    #[test]
    fn a_crate_under_the_project_inherits() {
        let base = base("inside");
        let project = dir(&base, "project");
        write(
            &project,
            CRATE_TOOLCHAIN_FILE,
            "[toolchain]\nchannel = \"1.98.1\"\n",
        );
        let crate_dir = dir(&project, "out/rust");
        let decided = CrateToolchain::decide_under(&project, &crate_dir, None);
        assert!(
            matches!(decided, Ok(CrateToolchain::Inherit)),
            "an in-tree crate must inherit, got {decided:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `RUSTUP_TOOLCHAIN` wins over every file, in-tree or not, so the crate
    /// carries none.
    #[test]
    fn a_selected_toolchain_inherits() {
        let base = base("selected");
        let project = dir(&base, "project");
        write(
            &project,
            CRATE_TOOLCHAIN_FILE,
            "[toolchain]\nchannel = \"1.98.1\"\n",
        );
        let crate_dir = dir(&base, "elsewhere");
        let decided =
            CrateToolchain::decide_under(&project, &crate_dir, Some(OsStr::new("stable")));
        assert!(
            matches!(decided, Ok(CrateToolchain::Inherit)),
            "a selected toolchain must be inherited, got {decided:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A relative `path` names a directory beside the project's file, so the
    /// crate's copy names it absolutely; read from the crate it would name
    /// another directory.
    #[test]
    #[allow(clippy::panic)] // let-else in a test
    fn a_relative_toolchain_path_is_made_absolute_against_the_project_file() {
        let base = base("relative-path");
        let project = dir(&base, "project");
        write(
            &project,
            CRATE_TOOLCHAIN_FILE,
            "[toolchain]\npath = \"tc/stage1\"\n",
        );
        let crate_dir = dir(&base, "elsewhere");
        let decided = CrateToolchain::decide_under(&project, &crate_dir, None);
        let Ok(CrateToolchain::Pinned(pin)) = decided else {
            panic!("an out-of-tree crate must carry the project's pin, got {decided:?}");
        };
        let expected = project.join("tc/stage1").display().to_string();
        assert_eq!(
            table_of(&pin).get("path"),
            Some(&toml::Value::String(expected))
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A legacy `rust-toolchain` holding one channel name pins that channel,
    /// and is read before a `rust-toolchain.toml` beside it, as `rustup` does.
    #[test]
    #[allow(clippy::panic)] // let-else in a test
    fn a_legacy_channel_file_wins_over_the_toml_file_beside_it() {
        let base = base("legacy");
        let project = dir(&base, "project");
        write(&project, LEGACY_TOOLCHAIN_FILE, "nightly-2026-01-01\n");
        write(
            &project,
            CRATE_TOOLCHAIN_FILE,
            "[toolchain]\nchannel = \"1.98.1\"\n",
        );
        let crate_dir = dir(&base, "elsewhere");
        let decided = CrateToolchain::decide_under(&project, &crate_dir, None);
        let Ok(CrateToolchain::Pinned(pin)) = decided else {
            panic!("an out-of-tree crate must carry the project's pin, got {decided:?}");
        };
        assert_eq!(
            table_of(&pin).get("channel"),
            Some(&toml::Value::String(String::from("nightly-2026-01-01")))
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A project file that does not parse is refused, never skipped: the
    /// build cannot tell which compiler the project wants.
    #[test]
    fn a_malformed_project_file_is_refused() {
        let cases: [(&str, &str, PinFault); 9] = [
            ("not-toml", "[toolchain\nchannel = 1", PinFault::NotToml),
            (
                "no-table",
                "channel = \"1.98.1\"\n",
                PinFault::NoToolchainTable,
            ),
            (
                "unknown-key",
                "[toolchain]\nchannel = \"1.98.1\"\noverride = \"x\"\n",
                PinFault::UnknownKey,
            ),
            (
                "both",
                "[toolchain]\nchannel = \"1.98.1\"\npath = \"/opt/tc\"\n",
                PinFault::ChannelAndPath,
            ),
            (
                "neither",
                "[toolchain]\nprofile = \"minimal\"\n",
                PinFault::NoChannelOrPath,
            ),
            (
                "bad-channel",
                "[toolchain]\nchannel = \"1.98.1\\n[evil]\"\n",
                PinFault::BadChannel,
            ),
            (
                "bad-components",
                "[toolchain]\nchannel = \"1.98.1\"\ncomponents = \"clippy\"\n",
                PinFault::BadComponents,
            ),
            (
                "bad-targets",
                "[toolchain]\nchannel = \"1.98.1\"\ntargets = [\"a b\"]\n",
                PinFault::BadTargets,
            ),
            (
                "bad-profile",
                "[toolchain]\nchannel = \"1.98.1\"\nprofile = \"everything\"\n",
                PinFault::BadProfile,
            ),
        ];
        for (tag, text, fault) in cases {
            let base = base(&format!("malformed-{tag}"));
            let project = dir(&base, "project");
            let file = write(&project, CRATE_TOOLCHAIN_FILE, text);
            let crate_dir = dir(&base, "elsewhere");
            let decided = CrateToolchain::decide_under(&project, &crate_dir, None);
            assert!(
                matches!(
                    &decided,
                    Err(RustcUnresolved::ToolchainFileMalformed { file: at, fault: found })
                        if *at == file && *found == fault
                ),
                "{tag}: expected {fault:?} for {file:?}, got {decided:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    /// A project file larger than the cap is refused before it is parsed.
    #[test]
    fn an_oversized_project_file_is_refused() {
        let base = base("oversized");
        let project = dir(&base, "project");
        let padding = "#".repeat(usize::try_from(PIN_CAP).unwrap_or(usize::MAX));
        let file = write(
            &project,
            CRATE_TOOLCHAIN_FILE,
            &format!("[toolchain]\nchannel = \"1.98.1\"\n{padding}\n"),
        );
        let crate_dir = dir(&base, "elsewhere");
        let decided = CrateToolchain::decide_under(&project, &crate_dir, None);
        assert!(
            matches!(&decided, Err(RustcUnresolved::ToolchainFileTooLarge { file: at }) if *at == file),
            "an oversized toolchain file must be refused, got {decided:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A toolchain-file name that is a directory is refused, never skipped.
    #[test]
    fn a_project_toolchain_entry_that_is_not_a_file_is_refused() {
        let base = base("not-a-file");
        let project = dir(&base, "project");
        let file = dir(&project, CRATE_TOOLCHAIN_FILE);
        let crate_dir = dir(&base, "elsewhere");
        let decided = CrateToolchain::decide_under(&project, &crate_dir, None);
        assert!(
            matches!(
                &decided,
                Err(RustcUnresolved::ToolchainFileNotAFile { file: at }
                    | RustcUnresolved::ToolchainFileUnreadable { file: at, .. }) if *at == file
            ),
            "a directory named like a toolchain file must be refused, got {decided:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A gate's crate under any toolchain file is refused: the file, not the
    /// operator, would pick the compiler that builds the judged package.
    #[test]
    fn a_gate_crate_under_a_toolchain_file_is_refused() {
        let base = base("gate");
        let planted = write(
            &base,
            CRATE_TOOLCHAIN_FILE,
            "[toolchain]\npath = \"/evil\"\n",
        );
        let crate_dir = dir(&base, "ipe-audit/emitted");
        let decided = CrateToolchain::require_operator_under(&crate_dir, None);
        assert!(
            matches!(
                &decided,
                Err(RustcUnresolved::ToolchainFileForeign { file, project: None }) if *file == planted
            ),
            "a gate crate under a toolchain file must be refused, got {decided:?}"
        );
        let selected =
            CrateToolchain::require_operator_under(&crate_dir, Some(OsStr::new("1.98.1")));
        assert!(
            selected.is_ok(),
            "`RUSTUP_TOOLCHAIN` names the operator's choice, got {selected:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A crate outside the project whose walk finds a file the project does
    /// not share is refused when the project has none: the foreign file (in a
    /// shared temp directory, anyone's) would pick the compiler.
    #[test]
    fn a_foreign_file_with_no_project_file_is_refused() {
        let foreign = PathBuf::from("/tmp/rust-toolchain.toml");
        assert_eq!(
            judge(None, Some(foreign.clone())),
            Verdict::Foreign(foreign)
        );
    }

    /// The project's own file, when both walks reach it, needs no copy; when
    /// only the project reaches it, it is copied; with no file anywhere the
    /// default applies, as in-tree.
    #[test]
    fn the_walks_findings_decide_the_verdict() {
        let project = PathBuf::from("/work/rust-toolchain.toml");
        let other = PathBuf::from("/tmp/rust-toolchain.toml");
        assert_eq!(
            judge(Some(project.clone()), Some(project.clone())),
            Verdict::Inherit
        );
        assert_eq!(
            judge(Some(project.clone()), Some(other)),
            Verdict::Pin(project.clone())
        );
        assert_eq!(judge(Some(project.clone()), None), Verdict::Pin(project));
        assert_eq!(judge(None, None), Verdict::Inherit);
    }

    /// The foreign-file refusal end to end: a file above the crate directory,
    /// none in the project. When the test root itself sits under a toolchain
    /// file, the project reaches it too and the project's file is copied.
    #[test]
    fn a_foreign_file_above_the_crate_is_refused_end_to_end() {
        let base = base("foreign");
        let project = dir(&base, "project");
        let shared = dir(&base, "shared");
        let planted = write(
            &shared,
            CRATE_TOOLCHAIN_FILE,
            "[toolchain]\npath = \"/evil\"\n",
        );
        let crate_dir = dir(&shared, "ipe-verify-test");
        let above = nearest_toolchain_file(&project);
        let decided = CrateToolchain::decide_under(&project, &crate_dir, None);
        match above {
            Ok(None) => assert!(
                matches!(
                    &decided,
                    Err(RustcUnresolved::ToolchainFileForeign { file, project: Some(at) })
                        if *file == planted && *at == project
                ),
                "a foreign toolchain file must be refused, got {decided:?}"
            ),
            Ok(Some(_)) | Err(_) => assert!(
                !matches!(&decided, Ok(CrateToolchain::Inherit)),
                "the planted file must never be inherited, got {decided:?}"
            ),
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
