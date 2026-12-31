//! The `ipe.lock` lockfile: exact resolved dependencies, pinned for a
//! reproducible build.
//!
//! Each locked dependency records the resolved version, where it came from (the
//! source and its exact revision), and the sha256 of the fetched source tree. A
//! build reads these pins rather than re-resolving through the index, so it is
//! reproducible even when the index is unreachable, and the pinned hash lets a
//! later build re-verify the source it fetches.
//!
//! The lockfile is untrusted input (a hand edit or a hostile checkout can put
//! anything in it), so [`Lockfile::read`] parses every field into its typed form
//! once: the name into a [`PackageName`], the hash into a [`Sha256Hex`], and the
//! `source`/`rev`/`kind` triple into one [`LockedOrigin`] whose variants admit
//! only the pairings the resolver writes. Nothing downstream re-encounters a raw
//! lockfile string.
//!
//! Serialization is deterministic: packages are always written sorted by name,
//! so two runs that resolve the same set produce byte-identical lockfiles (a
//! stable diff, no spurious churn).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use ipe_diagnostics::terminal::DisplayHazard;
use ipe_fs_open::FileId;

use crate::CliError;
use crate::index::{EscapeSource, PinnedRev, RemotePath, RevSite, Sha256Hex, SourceUrl};
use crate::line_grammar::{LineFault, LineKey, LineShape, TextLine};
use crate::output_dir::held::{self, Created, Durability, HeldDir, ReadMiss, Replaced};
use crate::package_name::PackageName;
use crate::published_version::PublishedVersion;

/// The lockfile's filename at a project root.
pub const LOCKFILE_NAME: &str = ipe_watch::scope::LOCK_FILE;

/// Why `ipe.lock` cannot record or admit a dependency.
///
/// Rendered through the message catalog; boxed inside
/// [`CliError::LockRefused`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockRefusal {
    /// A `[[package]]` table lacks a required field.
    MissingField {
        /// The absent field's key.
        field: &'static str,
    },
    /// A package's `kind` is neither `index` nor `escape`.
    UnknownKind {
        /// The package carrying the value.
        package: PackageName,
        /// The unrecognised `kind` value, verbatim.
        kind: String,
    },
    /// An index dependency records the `local` rev only a path dependency carries.
    IndexDepLocalRev {
        /// The index dependency.
        package: PackageName,
    },
    /// A path dependency's `source` cannot be written into a quoted lockfile line.
    UnrecordableLocalSource {
        /// The path dependency.
        package: PackageName,
        /// The refused `source` value, verbatim.
        raw: String,
    },
    /// A path dependency's `source` names a network share or a device.
    RemoteLocalSource {
        /// The path dependency.
        package: PackageName,
        /// What the path names.
        kind: RemotePath,
        /// The refused `source` value, verbatim.
        raw: String,
    },
    /// A path dependency's path holds a Windows device element (`CON`, `nul.txt`).
    DeviceLocalSource {
        /// The path dependency.
        package: PackageName,
        /// The refused path, verbatim.
        raw: String,
    },
    /// A path dependency's manifest path is not valid UTF-8.
    NonUtf8LocalPath {
        /// The path dependency.
        package: PackageName,
        /// The path as the manifest named it.
        path: PathBuf,
    },
    /// A line that is not blank, a comment, the `[[package]]` header, or a field.
    UnrecognisedLine {
        /// Where the line sits.
        line: TextLine,
    },
    /// A field whose key is none of [`LockKey::ALL`].
    UnknownKey {
        /// Where the field sits.
        line: TextLine,
        /// The refused key, verbatim, cut to [`crate::line_grammar::MAX_KEY_ECHO`] characters.
        key: String,
    },
    /// A field before the first `[[package]]` header.
    KeyOutsideRecord {
        /// Where the field sits.
        line: TextLine,
        /// The field's key.
        key: LockKey,
    },
    /// A field whose value is not exactly one double-quoted string.
    MalformedValue {
        /// Where the field sits.
        line: TextLine,
        /// The field's key.
        key: LockKey,
    },
    /// A field a `[[package]]` record already holds.
    DuplicateKey {
        /// Where the repeated field sits.
        line: TextLine,
        /// The repeated key.
        key: LockKey,
    },
    /// A second `[[package]]` record for a name already locked.
    DuplicatePackage {
        /// Where the second record's header sits.
        line: TextLine,
        /// The package locked twice.
        package: PackageName,
    },
    /// A comment holding a control, bidi, or invisible character.
    ///
    /// A viewer draws such a comment as other lines or reordered text while the
    /// reader ignores it, so a shown lockfile could differ from the read one.
    HiddenCharacter {
        /// Where the comment sits.
        line: TextLine,
        /// The first hazardous character and its position in the comment.
        hazard: DisplayHazard,
    },
    /// `ipe.lock` is no longer the file read, or no longer holds the bytes read; nothing was written.
    ChangedSinceRead,
}

/// The header opening one `[[package]]` record.
const PACKAGE_HEADER: &str = "[[package]]";

/// The comment block heading every written lockfile.
const FILE_HEADER: &str = "# ipe.lock — resolved dependencies, pinned for a reproducible build.\n\
                           # Generated by `ipe add`; do not edit by hand.\n";

/// A field key of a `[[package]]` record.
///
/// The one key set the writer renders and the reader admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKey {
    /// `name`: the [`PackageName`].
    Name,
    /// `version`: the [`PublishedVersion`].
    Version,
    /// `source`: the origin's repository or path.
    Source,
    /// `rev`: the pinned commit, or `local`.
    Rev,
    /// `sha256`: the source tree hash.
    Sha256,
    /// `kind`: `index` or `escape`.
    Kind,
}

impl LockKey {
    /// Every key, in the order the writer renders a record.
    pub const ALL: [Self; 6] = [
        Self::Name,
        Self::Version,
        Self::Source,
        Self::Rev,
        Self::Sha256,
        Self::Kind,
    ];

    /// The key as written in `ipe.lock`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Version => "version",
            Self::Source => "source",
            Self::Rev => "rev",
            Self::Sha256 => "sha256",
            Self::Kind => "kind",
        }
    }
}

impl LineKey for LockKey {
    fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.as_str() == raw)
    }
}

impl std::fmt::Display for LockKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The admitted keys, as a refusal lists them.
fn known_keys() -> String {
    LockKey::ALL
        .iter()
        .map(|key| format!("`{key}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

impl std::fmt::Display for LockRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self {
            Self::MissingField { field } => crate::text::lock_missing_field(field),
            Self::UnknownKind { package, kind } => crate::text::lock_unknown_kind(
                package,
                &kind.escape_debug(),
                &crate::text::lock_remedy(),
            ),
            Self::IndexDepLocalRev { package } => {
                crate::text::lock_index_dep_local_rev(package, &crate::text::lock_remedy())
            }
            Self::UnrecordableLocalSource { package, raw } => {
                crate::text::lock_unrecordable_local_source(
                    package,
                    &MAX_LOCAL_SOURCE_LEN,
                    &raw.escape_debug(),
                )
            }
            Self::RemoteLocalSource { package, kind, raw } => {
                crate::text::lock_local_source_remote(
                    package,
                    &raw.escape_debug(),
                    &kind.describe(),
                )
            }
            Self::DeviceLocalSource { package, raw } => {
                crate::text::lock_local_source_device(package, &raw.escape_debug())
            }
            Self::NonUtf8LocalPath { package, path } => crate::text::lock_non_utf8_local_path(
                package,
                &path.to_string_lossy().escape_debug(),
            ),
            Self::UnrecognisedLine { line } => {
                crate::text::lock_unrecognised_line(line, &crate::text::lock_remedy())
            }
            Self::UnknownKey { line, key } => crate::text::lock_unknown_key(
                line,
                &crate::style::TerminalSafe::sanitize(&key.escape_debug().to_string()),
                &known_keys(),
                &crate::text::lock_remedy(),
            ),
            Self::KeyOutsideRecord { line, key } => {
                crate::text::lock_key_outside_record(line, key, &crate::text::lock_remedy())
            }
            Self::MalformedValue { line, key } => {
                crate::text::lock_malformed_value(line, key, &crate::text::lock_remedy())
            }
            Self::DuplicateKey { line, key } => {
                crate::text::lock_duplicate_key(line, key, &crate::text::lock_remedy())
            }
            Self::DuplicatePackage { line, package } => {
                crate::text::lock_duplicate_package(line, package, &crate::text::lock_remedy())
            }
            Self::HiddenCharacter { line, hazard } => crate::text::lock_hidden_character(
                line,
                &hazard.position(),
                &format!("{:04X}", u32::from(hazard.ch())),
                &crate::text::lock_remedy(),
            ),
            Self::ChangedSinceRead => crate::text::msg::lock_changed(),
        })
    }
}

impl From<LockRefusal> for CliError {
    fn from(refusal: LockRefusal) -> Self {
        Self::LockRefused(Box::new(refusal))
    }
}

/// The on-disk `rev` of a local-path dependency, which has no commit to pin.
const LOCAL_REV: &str = "local";

/// The longest recorded local path, in bytes.
pub(crate) const MAX_LOCAL_SOURCE_LEN: usize = 4096;

/// The recorded location of a `{path=}` dependency, as the author wrote it.
///
/// A path dep's integrity rests on its sha256 alone; the path is provenance. It
/// is still written into a quoted, line-oriented lockfile, so the only
/// inhabitants are non-empty, bounded, UTF-8 strings of
/// [`crate::index::is_recordable_path_char`] — a value that could break out of
/// its line or its quotes, or display reordered, cannot be recorded or read
/// back. A path naming a network share or a device
/// ([`crate::index::remote_path`]) has no representation either, so a shared
/// `ipe.lock` never names a location that would contact another host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSource(String);

impl LocalSource {
    /// Parse a recorded local path.
    ///
    /// # Errors
    /// [`CliError::LockRefused`] when `raw` is empty, longer than
    /// [`MAX_LOCAL_SOURCE_LEN`] bytes, holds a character outside
    /// [`crate::index::is_recordable_path_char`], or
    /// names a network share or a device.
    pub fn parse(pkg: &PackageName, raw: &str) -> Result<Self, CliError> {
        let recordable = !raw.is_empty()
            && raw.len() <= MAX_LOCAL_SOURCE_LEN
            && raw.chars().all(crate::index::is_recordable_path_char);
        if !recordable {
            return Err(LockRefusal::UnrecordableLocalSource {
                package: pkg.clone(),
                raw: raw.to_owned(),
            }
            .into());
        }
        if let Some(kind) = crate::index::remote_path(raw) {
            return Err(LockRefusal::RemoteLocalSource {
                package: pkg.clone(),
                kind,
                raw: raw.to_owned(),
            }
            .into());
        }
        Ok(Self(raw.to_owned()))
    }

    /// Does an element of the path open a Windows device (`CON`, `nul.txt`,
    /// `COM1`) under `regime`? Never under [`Regime::Unix`](ipe_path_core::Regime::Unix).
    #[must_use]
    pub fn opens_a_device(&self, regime: ipe_path_core::Regime) -> bool {
        regime.is_windows()
            && ipe_path_core::ElementClass::windows_elements(&self.0)
                .any(|class| class == ipe_path_core::ElementClass::DosDevice)
    }

    /// Record a manifest path, refusing one that is not valid UTF-8.
    ///
    /// # Errors
    /// [`CliError::LockRefused`] when the path is not UTF-8 (a lossy rendering
    /// would record a different path than the one resolved) or fails
    /// [`Self::parse`].
    pub fn from_path(pkg: &PackageName, path: &Path) -> Result<Self, CliError> {
        let raw = path.to_str().ok_or_else(|| LockRefusal::NonUtf8LocalPath {
            package: pkg.clone(),
            path: path.to_path_buf(),
        })?;
        Self::parse(pkg, raw)
    }

    /// The recorded path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where a locked dependency came from, and the revision that pins it.
///
/// Folds the on-disk `source`, `rev`, and `kind` fields into one value so an
/// impossible pairing — an index dep with no commit, a path dep with a SHA, a
/// URL recorded as a local path — has no representation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockedOrigin {
    /// Resolved through the package index at a published, pinned commit.
    Index {
        /// The source repository the index names.
        source: SourceUrl,
        /// The immutable commit the index pins.
        rev: PinnedRev,
    },
    /// A `{git=}` escape, bypassing the index, pinned to its resolved commit.
    ///
    /// Its source is recorded, never fetched, so a local repository it names
    /// is never opened.
    Git {
        /// The repository the author named: a network URL or a local repository.
        source: EscapeSource,
        /// The immutable commit the requested ref resolved to.
        rev: PinnedRev,
    },
    /// A `{path=}` escape: no commit to pin, integrity is the sha256 alone.
    Path {
        /// The path the author named.
        source: LocalSource,
    },
}

impl LockedOrigin {
    /// The pinned commit, when the origin has one.
    #[must_use]
    pub const fn pinned_rev(&self) -> Option<&PinnedRev> {
        match self {
            Self::Index { rev, .. } | Self::Git { rev, .. } => Some(rev),
            Self::Path { .. } => None,
        }
    }

    /// The on-disk `(source, rev, kind)` fields for this origin.
    fn fields(&self) -> (&str, &str, &str) {
        match self {
            Self::Index { source, rev } => (source.as_str(), rev.as_str(), "index"),
            Self::Git { source, rev } => (source.as_str(), rev.as_str(), "escape"),
            Self::Path { source } => (source.as_str(), LOCAL_REV, "escape"),
        }
    }

    /// Parse the on-disk `source`/`rev`/`kind` fields into an origin.
    ///
    /// Only the pairings the resolver writes are admitted. `kind` is optional
    /// for lockfiles written before it existed: absent, it is inferred from
    /// `version` (escape deps always carry `0.0.0`). Present, it is trusted
    /// directly so an index dep published at `0.0.0` stays an index dep.
    fn parse(
        pkg: &PackageName,
        version: &PublishedVersion,
        source: &str,
        rev: &str,
        kind: Option<&str>,
    ) -> Result<Self, CliError> {
        let escape = match kind {
            Some("index") => false,
            Some("escape") => true,
            Some(other) => {
                return Err(LockRefusal::UnknownKind {
                    package: pkg.clone(),
                    kind: other.to_owned(),
                }
                .into());
            }
            None => *version == PublishedVersion::new(0, 0, 0),
        };
        if rev == LOCAL_REV {
            if !escape {
                return Err(LockRefusal::IndexDepLocalRev {
                    package: pkg.clone(),
                }
                .into());
            }
            return LocalSource::parse(pkg, source).map(|source| Self::Path { source });
        }
        // Fail closed: a non-SHA rev (a legacy "HEAD" or branch) is refused.
        let rev = PinnedRev::from_full_sha(pkg, rev, RevSite::Lockfile)?;
        Ok(if escape {
            Self::Git {
                source: EscapeSource::parse(pkg, source)?,
                rev,
            }
        } else {
            Self::Index {
                source: SourceUrl::parse(pkg, source)?,
                rev,
            }
        })
    }
}

/// One locked dependency: its exact version, origin, and content hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockedDep {
    /// The package name (the lockfile's sort key).
    pub name: PackageName,
    /// The exact resolved version, as the index records it (no build metadata).
    pub version: PublishedVersion,
    /// Where the source came from and the revision that pins it.
    pub origin: LockedOrigin,
    /// The sha256 of the fetched source tree, verified on fetch and re-verifiable
    /// on a later build.
    pub sha256: Sha256Hex,
}

/// The parsed `ipe.lock`: the set of locked dependencies, held sorted by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lockfile {
    packages: Vec<LockedDep>,
}

/// What `ipe.lock` held when [`Lockfile::read_judged`] read it, the only ground a rewrite replaces.
#[derive(Debug)]
pub enum JudgedLock {
    /// No entry had the name.
    Absent,
    /// The regular file `id` held exactly `text`.
    Present {
        /// The identity of the handle read.
        id: FileId,
        /// The exact text read.
        text: String,
    },
}

impl Lockfile {
    /// Read the lockfile at `project_root/ipe.lock`.
    ///
    /// A missing lockfile is an empty lockfile (a project with no locked
    /// dependencies yet), not an error. The file is opened beneath
    /// `project_root` without following a symlink or blocking on a FIFO.
    ///
    /// # Errors
    /// [`CliError::Io`] if the file exists but cannot be read;
    /// [`CliError::SourceRefused`] if it is a symlink or not a regular file;
    /// [`CliError::VersionRefused`] if a `version` is malformed or carries build
    /// metadata; [`CliError::LockRefused`] if a line is outside the lockfile
    /// grammar, a key is unknown, repeated, or outside a record, a package is
    /// locked twice, a comment holds a control or invisible character, a field
    /// is missing, a `kind` is unrecognised, or
    /// `source`/`rev`/`kind` pair impossibly;
    /// [`CliError::Resolve`] if a name, source URL, rev, or sha256 is malformed.
    pub fn read(project_root: &Path) -> Result<Self, CliError> {
        let text = match crate::io_bounded::read_named_in(
            crate::PathRole::Project,
            project_root,
            &[LOCKFILE_NAME],
            crate::io_bounded::SMALL_FILE_CAP,
        ) {
            Ok(text) => text,
            Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(e) => return Err(e),
        };
        Self::from_text(&text)
    }

    /// Parse the text of an `ipe.lock` already read, sorted by name.
    ///
    /// # Errors
    /// As [`Lockfile::read`], minus the file-read error.
    pub fn from_text(text: &str) -> Result<Self, CliError> {
        parse(text)
    }

    /// Read the `ipe.lock` of the held project directory `project` for a rewrite, with what it held.
    ///
    /// The file is opened through `project` without following a link and
    /// under [`crate::io_bounded::SMALL_FILE_CAP`]; a missing lockfile is an
    /// empty lockfile judged [`JudgedLock::Absent`].
    ///
    /// # Errors
    /// As [`Lockfile::read`]: a link or a non-regular file at `ipe.lock` is
    /// [`CliError::SourceRefused`].
    pub(crate) fn read_judged(project: &HeldDir) -> Result<(Self, JudgedLock), CliError> {
        let name = project.entry(OsStr::new(LOCKFILE_NAME))?;
        match project.read_file_capped_identified(&name, crate::io_bounded::SMALL_FILE_CAP) {
            Ok((text, id)) => Ok((Self::from_text(&text)?, JudgedLock::Present { id, text })),
            Err(e) if held::read_miss(&e) == ReadMiss::Absent => {
                Ok((Self::default(), JudgedLock::Absent))
            }
            Err(e) => Err(e),
        }
    }

    /// Read the `ipe.lock` of the held project directory `project`.
    ///
    /// The read path of [`Lockfile::read_judged`] without the judgement: opened
    /// through `project` without following a link and under
    /// [`crate::io_bounded::SMALL_FILE_CAP`]; a missing lockfile is an empty one.
    ///
    /// # Errors
    /// As [`Lockfile::read_judged`].
    pub(crate) fn read_held(project: &HeldDir) -> Result<Self, CliError> {
        let name = project.entry(OsStr::new(LOCKFILE_NAME))?;
        match project.read_file_capped(&name, crate::io_bounded::SMALL_FILE_CAP) {
            Ok(text) => Self::from_text(&text),
            Err(e) if held::read_miss(&e) == ReadMiss::Absent => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Write the lockfile over what `judged` says `ipe.lock` held, packages sorted by name.
    ///
    /// Through the held writer: an absent lockfile is created, never replacing
    /// an entry that appeared since; a present one is replaced only while it
    /// still is the judged file holding the judged bytes. A link at `ipe.lock`
    /// is never followed or replaced. An unchanged rendering writes nothing.
    ///
    /// # Errors
    /// [`CliError::LockRefused`] with [`LockRefusal::ChangedSinceRead`] when
    /// `ipe.lock` changed since it was judged, nothing written;
    /// [`CliError::Io`] if the file cannot be written.
    pub(crate) fn write_over(&self, project: &HeldDir, judged: JudgedLock) -> Result<(), CliError> {
        let rendered = self.render();
        let fill = |file: &mut std::fs::File| std::io::Write::write_all(file, rendered.as_bytes());
        let name = OsStr::new(LOCKFILE_NAME);
        let written = match judged {
            JudgedLock::Absent => match project.create_if_absent(name, fill)? {
                Created::Done(durability) => Some(durability),
                Created::Exists => None,
            },
            JudgedLock::Present { text, .. } if text == rendered => Some(Durability::Synced),
            JudgedLock::Present { id, text } => match project.replace_if_unchanged(
                name,
                id,
                &text,
                crate::io_bounded::SMALL_FILE_CAP,
                fill,
            )? {
                Replaced::Done(durability) => Some(durability),
                Replaced::Changed => None,
            },
        };
        let durability = written.ok_or(LockRefusal::ChangedSinceRead)?;
        durability.report(&project.path().join(LOCKFILE_NAME));
        Ok(())
    }

    /// Insert `dep`, replacing any existing entry with the same name.
    pub fn upsert(&mut self, dep: LockedDep) {
        match self.packages.binary_search_by(|p| p.name.cmp(&dep.name)) {
            Ok(at) => {
                if let Some(slot) = self.packages.get_mut(at) {
                    *slot = dep;
                }
            }
            Err(at) => self.packages.insert(at, dep),
        }
    }

    /// Remove the entry named `name`, returning whether one was present.
    pub fn remove(&mut self, name: &str) -> bool {
        match self
            .packages
            .binary_search_by(|p| p.name.as_str().cmp(name))
        {
            Ok(at) => {
                self.packages.remove(at);
                true
            }
            Err(_) => false,
        }
    }

    /// The entry locked under `name`, if any.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&LockedDep> {
        self.packages
            .binary_search_by(|p| p.name.as_str().cmp(name))
            .ok()
            .and_then(|at| self.packages.get(at))
    }

    /// The locked dependencies, sorted by name.
    #[must_use]
    pub fn packages(&self) -> &[LockedDep] {
        &self.packages
    }

    /// Render the lockfile as deterministic TOML, one table per dependency.
    ///
    /// Every field is a typed value whose alphabet excludes `"` and control
    /// characters, so no rendered value can leave its quotes or its line.
    fn render(&self) -> String {
        use std::fmt::Write as _;
        // Rendered from an already-sorted invariant; sort defensively so a
        // hand-constructed `Lockfile` still writes deterministically.
        let mut packages = self.packages.clone();
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = String::from(FILE_HEADER);
        for dep in &packages {
            let (source, rev, kind) = dep.origin.fields();
            let version = dep.version.to_string();
            let _ = write!(out, "\n{PACKAGE_HEADER}\n");
            for key in LockKey::ALL {
                let value = match key {
                    LockKey::Name => dep.name.as_str(),
                    LockKey::Version => version.as_str(),
                    LockKey::Source => source,
                    LockKey::Rev => rev,
                    LockKey::Sha256 => dep.sha256.as_str(),
                    LockKey::Kind => kind,
                };
                let _ = writeln!(out, "{key} = \"{value}\"");
            }
        }
        out
    }
}

/// Classify one line through the shared [`crate::line_grammar`], then require a
/// field's value to be exactly one double-quoted string.
fn classify(line: TextLine, raw: &str) -> Result<LineShape<'_, LockKey>, LockRefusal> {
    match crate::line_grammar::classify(raw, PACKAGE_HEADER) {
        Ok(LineShape::Field(key, value)) => crate::line_grammar::quoted(value)
            .map(|value| LineShape::Field(key, value))
            .ok_or(LockRefusal::MalformedValue { line, key }),
        Ok(shape) => Ok(shape),
        Err(LineFault::Unrecognised) => Err(LockRefusal::UnrecognisedLine { line }),
        Err(LineFault::UnknownKey(key)) => Err(LockRefusal::UnknownKey { line, key }),
        Err(LineFault::HiddenCharacter(hazard)) => {
            Err(LockRefusal::HiddenCharacter { line, hazard })
        }
    }
}

/// Parse `ipe.lock` text into a [`Lockfile`], sorted by name.
///
/// Every line is blank, a comment, the `[[package]]` header, or one
/// `key = "value"` field inside a record; anything else is refused with its
/// line, never skipped. A record holds each key once and the file locks each
/// name once.
fn parse(text: &str) -> Result<Lockfile, CliError> {
    let mut packages: Vec<(TextLine, LockedDep)> = Vec::new();
    let mut current: Option<RawLocked> = None;

    for (index, raw) in text.lines().enumerate() {
        let line = TextLine::at(index);
        match classify(line, raw)? {
            LineShape::Ignorable => {}
            LineShape::Header => {
                if let Some(record) = current.replace(RawLocked::opened_at(line)) {
                    packages.push((record.header, record.into_dep()?));
                }
            }
            LineShape::Field(key, value) => {
                let record = current
                    .as_mut()
                    .ok_or(LockRefusal::KeyOutsideRecord { line, key })?;
                let slot = record.slot(key);
                if slot.is_some() {
                    return Err(LockRefusal::DuplicateKey { line, key }.into());
                }
                *slot = Some(value.to_owned());
            }
        }
    }
    if let Some(record) = current.take() {
        packages.push((record.header, record.into_dep()?));
    }

    // Stable: of two records for one name, the later one in the file follows.
    packages.sort_by(|(_, a), (_, b)| a.name.cmp(&b.name));
    for pair in packages.windows(2) {
        if let [(_, first), (line, second)] = pair
            && first.name == second.name
        {
            return Err(LockRefusal::DuplicatePackage {
                line: *line,
                package: second.name.clone(),
            }
            .into());
        }
    }
    Ok(Lockfile {
        packages: packages.into_iter().map(|(_, dep)| dep).collect(),
    })
}

/// The raw per-`[[package]]` fields collected during the line scan.
struct RawLocked {
    header: TextLine,
    name: Option<String>,
    version: Option<String>,
    source: Option<String>,
    rev: Option<String>,
    sha256: Option<String>,
    kind: Option<String>,
}

impl RawLocked {
    /// An empty record whose header sits at `header`.
    const fn opened_at(header: TextLine) -> Self {
        Self {
            header,
            name: None,
            version: None,
            source: None,
            rev: None,
            sha256: None,
            kind: None,
        }
    }

    /// The field `key` fills.
    const fn slot(&mut self, key: LockKey) -> &mut Option<String> {
        match key {
            LockKey::Name => &mut self.name,
            LockKey::Version => &mut self.version,
            LockKey::Source => &mut self.source,
            LockKey::Rev => &mut self.rev,
            LockKey::Sha256 => &mut self.sha256,
            LockKey::Kind => &mut self.kind,
        }
    }

    /// Turn the collected fields into a typed [`LockedDep`].
    ///
    /// The name is parsed first, into a [`PackageName`], so every later refusal
    /// names a value already proven free of control bytes and path separators.
    /// The `version` is parsed as a [`PublishedVersion`]: a hand-edited `1.0.0+b`
    /// is refused, since no index entry can carry build metadata. The
    /// `source`/`rev`/`kind` triple is parsed by [`LockedOrigin::parse`], and the
    /// hash by [`Sha256Hex::parse`].
    fn into_dep(self) -> Result<LockedDep, CliError> {
        let missing = |field: &'static str| CliError::from(LockRefusal::MissingField { field });
        let name = PackageName::parse(&self.name.ok_or_else(|| missing("name"))?)?;
        let version_str = self.version.ok_or_else(|| missing("version"))?;
        let version = PublishedVersion::parse(&version_str)
            .map_err(|refusal| refusal.for_package(name.as_str()))?;
        let source = self.source.ok_or_else(|| missing("source"))?;
        let rev = self.rev.ok_or_else(|| missing("rev"))?;
        let origin = LockedOrigin::parse(&name, &version, &source, &rev, self.kind.as_deref())?;
        let raw_sha256 = self.sha256.ok_or_else(|| missing("sha256"))?;
        let sha256 = Sha256Hex::parse(&name, &raw_sha256)?;
        Ok(LockedDep {
            name,
            version,
            origin,
            sha256,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        HeldDir, JudgedLock, LOCKFILE_NAME, LocalSource, LockKey, LockRefusal, LockedDep,
        LockedOrigin, Lockfile, MAX_LOCAL_SOURCE_LEN, TextLine,
    };
    use crate::CliError;
    use crate::index::{EscapeSource, PinnedRev, RemotePath, Sha256Hex, SourceUrl};
    use crate::line_grammar::MAX_KEY_ECHO;
    use crate::package_name::PackageName;
    use crate::published_version::{PublishedVersion, VersionRefusal};
    use ipe_path_core::Regime;
    use std::path::{Path, PathBuf};

    /// A valid 40-hex commit SHA used in fixtures.
    const FIXTURE_SHA: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    /// A valid 64-hex content hash used in fixtures.
    const FIXTURE_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn name(raw: &str) -> PackageName {
        PackageName::parse(raw).expect("valid name")
    }

    fn sha256() -> Sha256Hex {
        Sha256Hex::parse(&name("fixture"), FIXTURE_SHA256).expect("valid sha256")
    }

    fn pinned(raw: &str) -> (SourceUrl, PinnedRev) {
        (
            SourceUrl::parse(&name(raw), &format!("https://example.invalid/{raw}"))
                .expect("valid url"),
            PinnedRev::from_full_sha(&name(raw), FIXTURE_SHA, crate::index::RevSite::Lockfile)
                .expect("valid sha"),
        )
    }

    fn dep(raw: &str, version: &str) -> LockedDep {
        let (source, rev) = pinned(raw);
        LockedDep {
            name: name(raw),
            version: PublishedVersion::parse(version).expect("valid version"),
            origin: LockedOrigin::Index { source, rev },
            sha256: sha256(),
        }
    }

    fn escape_dep(raw: &str) -> LockedDep {
        let (source, rev) = pinned(raw);
        LockedDep {
            name: name(raw),
            version: PublishedVersion::new(0, 0, 0),
            origin: LockedOrigin::Git {
                source: EscapeSource::Network(source),
                rev,
            },
            sha256: sha256(),
        }
    }

    fn path_dep(raw: &str) -> LockedDep {
        let pkg = name(raw);
        let source = LocalSource::parse(&pkg, &format!("../local path/{raw}")).expect("valid");
        LockedDep {
            name: pkg,
            version: PublishedVersion::new(0, 0, 0),
            origin: LockedOrigin::Path { source },
            sha256: sha256(),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = ipe_test_temp::temp_root().join(format!(
            "ipe-lockfile-test-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// Hold the project directory `root`.
    fn held(root: &Path) -> HeldDir {
        HeldDir::open_following(root, crate::PathRole::Project)
            .expect("open the project directory")
            .expect("the project directory exists")
    }

    /// Write `lock` over whatever `root/ipe.lock` holds now, through the held writer.
    fn write_fresh(lock: &Lockfile, root: &Path) -> Result<(), CliError> {
        let project = held(root);
        let (_, judged) = Lockfile::read_judged(&project)?;
        lock.write_over(&project, judged)
    }

    /// Read `text` as a project's `ipe.lock`.
    fn read_text(tag: &str, text: &str) -> Result<Lockfile, CliError> {
        let root = temp_dir(tag);
        std::fs::write(root.join("ipe.lock"), text).expect("write");
        let read = Lockfile::read(&root);
        let _ = std::fs::remove_dir_all(&root);
        read
    }

    /// A one-package lockfile with the given raw field values.
    fn one_package(name: &str, version: &str, source: &str, rev: &str, kind: &str) -> String {
        format!(
            "# ipe.lock\n\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n\
             source = \"{source}\"\nrev = \"{rev}\"\nsha256 = \"{FIXTURE_SHA256}\"\n{kind}"
        )
    }

    /// Read a one-package lockfile, returning its only dep.
    fn read_one(tag: &str, text: &str) -> LockedDep {
        let lock = read_text(tag, text).expect("read");
        lock.packages().first().expect("one package").clone()
    }

    #[test]
    fn write_then_read_round_trips() {
        let root = temp_dir("roundtrip");
        let mut lock = Lockfile::default();
        lock.upsert(dep("http-extras", "1.2.0"));
        lock.upsert(dep("json-tools", "0.4.1"));
        lock.upsert(escape_dep("myescape"));
        lock.upsert(path_dep("mylocal"));
        write_fresh(&lock, &root).expect("write");

        let read = Lockfile::read(&root).expect("read");
        assert_eq!(read, lock);
        assert_eq!(read.packages().len(), 4);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn output_is_deterministic_and_sorted() {
        // Insert out of order; both the in-memory order and the rendered text
        // are sorted by name, so a second write is byte-identical.
        let root_a = temp_dir("det-a");
        let root_b = temp_dir("det-b");
        let mut a = Lockfile::default();
        a.upsert(dep("zeta", "1.0.0"));
        a.upsert(dep("alpha", "2.0.0"));
        let mut b = Lockfile::default();
        b.upsert(dep("alpha", "2.0.0"));
        b.upsert(dep("zeta", "1.0.0"));
        write_fresh(&a, &root_a).expect("write a");
        write_fresh(&b, &root_b).expect("write b");
        let text_a = std::fs::read_to_string(root_a.join("ipe.lock")).expect("read a");
        let text_b = std::fs::read_to_string(root_b.join("ipe.lock")).expect("read b");
        assert_eq!(text_a, text_b);
        let alpha_at = text_a.find("alpha").expect("alpha present");
        let zeta_at = text_a.find("zeta").expect("zeta present");
        assert!(alpha_at < zeta_at, "packages must be name-sorted");
        let _ = std::fs::remove_dir_all(&root_a);
        let _ = std::fs::remove_dir_all(&root_b);
    }

    #[test]
    fn upsert_replaces_an_existing_entry() {
        let mut lock = Lockfile::default();
        lock.upsert(dep("http-extras", "1.0.0"));
        lock.upsert(dep("http-extras", "1.2.0"));
        assert_eq!(lock.packages().len(), 1);
        let only = lock.packages().first().expect("one package");
        assert_eq!(
            only.version,
            PublishedVersion::parse("1.2.0").expect("valid")
        );
    }

    #[test]
    fn remove_deletes_and_reports_presence() {
        let mut lock = Lockfile::default();
        lock.upsert(dep("http-extras", "1.0.0"));
        assert!(lock.remove("http-extras"));
        assert!(lock.packages().is_empty());
        assert!(
            !lock.remove("http-extras"),
            "removing an absent dep is false"
        );
    }

    #[test]
    fn a_missing_lockfile_reads_as_empty() {
        let root = temp_dir("absent");
        let lock = Lockfile::read(&root).expect("absent lockfile is empty, not an error");
        assert!(lock.packages().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn path_dep_is_written_with_a_local_rev() {
        let root = temp_dir("path-local-rev");
        let mut lock = Lockfile::default();
        lock.upsert(path_dep("mylocal"));
        write_fresh(&lock, &root).expect("write");
        let text = std::fs::read_to_string(root.join("ipe.lock")).expect("read");
        assert!(text.contains("rev = \"local\"\n"), "{text}");
        assert!(text.contains("kind = \"escape\"\n"), "{text}");
        let _ = std::fs::remove_dir_all(&root);
    }

    fn read_with_version(tag: &str, version: &str) -> Result<Lockfile, CliError> {
        read_text(
            tag,
            &one_package(
                "mylib",
                version,
                "https://example.invalid/mylib",
                FIXTURE_SHA,
                "kind = \"index\"\n",
            ),
        )
    }

    #[test]
    fn build_metadata_version_fails_closed_on_read() {
        // No index entry carries build metadata, so a hand-edited `1.0.0+b`
        // would pin a release the index can never serve.
        let err = read_with_version("build-meta", "1.0.0+b").unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::VersionRefused { package, refusal }
                    if package == "mylib"
                        && matches!(**refusal, VersionRefusal::BuildMetadata { .. })
            ),
            "{err:?}"
        );
    }

    #[test]
    fn malformed_version_fails_closed_on_read() {
        let err = read_with_version("malformed", "1.0").unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::VersionRefused { refusal, .. }
                    if matches!(**refusal, VersionRefusal::Malformed { .. })
            ),
            "{err:?}"
        );
    }

    #[test]
    fn prerelease_version_is_read() {
        let read = read_with_version("prerelease", "1.0.0-rc.1").expect("prerelease is valid");
        let only = read.packages().first().expect("one package");
        assert_eq!(only.version.to_string(), "1.0.0-rc.1");
    }

    #[test]
    fn moving_revs_fail_closed_on_read() {
        for rev in ["HEAD", "main", "deadbeef"] {
            let text = one_package("mylib", "1.0.0", "https://example.invalid/mylib", rev, "");
            let msg = read_text("moving-rev", &text).unwrap_err().to_string();
            assert!(
                msg.contains("immutable commit SHA"),
                "rev {rev:?} must be refused as not a SHA, got: {msg}"
            );
        }
    }

    #[test]
    fn origins_read_back_by_kind() {
        let index = read_one(
            "origin-index",
            &one_package(
                "mypkg",
                "1.2.0",
                "https://example.invalid/mypkg",
                FIXTURE_SHA,
                "kind = \"index\"\n",
            ),
        );
        assert!(matches!(index.origin, LockedOrigin::Index { .. }));
        let git = read_one(
            "origin-git",
            &one_package(
                "myescape",
                "0.0.0",
                "https://example.invalid/myescape",
                FIXTURE_SHA,
                "kind = \"escape\"\n",
            ),
        );
        assert!(matches!(git.origin, LockedOrigin::Git { .. }));
        assert_eq!(
            git.origin.pinned_rev().map(PinnedRev::as_str),
            Some(FIXTURE_SHA)
        );
        let path = read_one(
            "origin-path",
            &one_package(
                "mylocal",
                "0.0.0",
                "../libs/mylocal",
                "local",
                "kind = \"escape\"\n",
            ),
        );
        assert!(matches!(path.origin, LockedOrigin::Path { .. }));
        assert_eq!(path.origin.pinned_rev(), None);
    }

    #[test]
    fn pathological_index_dep_at_0_0_0_is_not_misclassified() {
        // An index dep published at exactly 0.0.0 stays an index dep when the
        // `kind` tag says so.
        let entry = read_one(
            "pathological-index",
            &one_package(
                "weirdpkg",
                "0.0.0",
                "https://example.invalid/weirdpkg",
                FIXTURE_SHA,
                "kind = \"index\"\n",
            ),
        );
        assert!(matches!(entry.origin, LockedOrigin::Index { .. }));
    }

    #[test]
    fn legacy_lockfile_without_kind_infers_from_version() {
        // Without a `kind` line: version 0.0.0 infers an escape, anything else
        // an index dep.
        let escape = read_one(
            "legacy-escape",
            &one_package(
                "oldescape",
                "0.0.0",
                "https://example.invalid/oldescape",
                FIXTURE_SHA,
                "",
            ),
        );
        assert!(matches!(escape.origin, LockedOrigin::Git { .. }));
        let index = read_one(
            "legacy-index",
            &one_package(
                "oldindex",
                "1.2.0",
                "https://example.invalid/oldindex",
                FIXTURE_SHA,
                "",
            ),
        );
        assert!(matches!(index.origin, LockedOrigin::Index { .. }));
        let path = read_one(
            "legacy-path",
            &one_package("oldlocal", "0.0.0", "/abs/oldlocal", "local", ""),
        );
        assert!(matches!(path.origin, LockedOrigin::Path { .. }));
    }

    #[test]
    fn unrecognised_kind_value_fails_closed() {
        let text = one_package(
            "mypkg",
            "1.0.0",
            "https://example.invalid/mypkg",
            FIXTURE_SHA,
            "kind = \"frobnicator\"\n",
        );
        let err = read_text("bad-kind", &text).unwrap_err();
        assert!(
            matches!(&err, CliError::LockRefused(r) if matches!(**r, LockRefusal::UnknownKind { .. })),
            "{err:?}"
        );
        assert_eq!(err.machine_kind(), "lock-refused");
        let msg = err.to_string();
        assert!(
            msg.contains("unrecognised `kind` value \"frobnicator\""),
            "{msg}"
        );
    }

    #[test]
    fn an_index_dep_with_a_local_rev_is_refused() {
        for kind in ["kind = \"index\"\n", ""] {
            let text = one_package("mypkg", "1.0.0", "/abs/mypkg", "local", kind);
            let msg = read_text("index-local", &text).unwrap_err().to_string();
            assert!(msg.contains("index dependency"), "{kind:?}: {msg}");
        }
    }

    #[test]
    fn a_hostile_name_is_refused_on_read() {
        for hostile in ["..", "../../evil", "/abs", "a/b", "Evil", "a\u{1b}[2Jb", ""] {
            let text = one_package(
                hostile,
                "1.0.0",
                "https://example.invalid/x",
                FIXTURE_SHA,
                "",
            );
            let err = read_text("hostile-name", &text).unwrap_err();
            assert!(matches!(err, CliError::Resolve(_)), "{hostile:?}: {err:?}");
            assert!(
                !err.to_string().contains('\u{1b}'),
                "a refusal must not echo a raw control byte: {err:?}"
            );
        }
    }

    #[test]
    fn a_malformed_sha256_is_refused_on_read() {
        let too_short = FIXTURE_SHA256.get(..63).expect("63 chars");
        let upper = FIXTURE_SHA256.to_uppercase();
        let non_hex = "g".repeat(64);
        for bad in ["", "abc", too_short, upper.as_str(), non_hex.as_str()] {
            let text = format!(
                "[[package]]\nname = \"mylib\"\nversion = \"1.0.0\"\n\
                 source = \"https://example.invalid/mylib\"\nrev = \"{FIXTURE_SHA}\"\n\
                 sha256 = \"{bad}\"\n"
            );
            let msg = read_text("bad-sha256", &text).unwrap_err().to_string();
            assert!(msg.contains("sha256"), "{bad:?}: {msg}");
        }
    }

    #[test]
    fn a_missing_sha256_is_refused_on_read() {
        let text = format!(
            "[[package]]\nname = \"mylib\"\nversion = \"1.0.0\"\n\
             source = \"https://example.invalid/mylib\"\nrev = \"{FIXTURE_SHA}\"\n"
        );
        let err = read_text("no-sha256", &text).unwrap_err();
        assert!(
            matches!(&err, CliError::LockRefused(r)
                if **r == LockRefusal::MissingField { field: "sha256" }),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("missing `sha256`"), "{msg}");
    }

    #[test]
    fn an_unsafe_git_source_is_refused_on_read() {
        for bad in [
            "",
            "relative/repo",
            "-uhack",
            "ext::sh -c evil",
            "https://example.invalid/a\"b",
            "https://example.invalid/a\u{7}b",
        ] {
            let text = one_package("mylib", "1.0.0", bad, FIXTURE_SHA, "");
            let msg = read_text("bad-source", &text).unwrap_err().to_string();
            assert!(msg.contains("source"), "{bad:?}: {msg}");
        }
    }

    #[test]
    fn an_unsafe_local_source_is_refused_on_read() {
        let long = "a".repeat(MAX_LOCAL_SOURCE_LEN + 1);
        for bad in ["", "a\u{7}b", "a\tb", long.as_str()] {
            let text = one_package("mylib", "0.0.0", bad, "local", "kind = \"escape\"\n");
            let msg = read_text("bad-local", &text).unwrap_err().to_string();
            assert!(msg.contains("path dependency"), "{msg}");
        }
        // A `"` inside the value never reaches the path parser: the line is
        // not one quoted value.
        let text = one_package("mylib", "0.0.0", "a\"b", "local", "kind = \"escape\"\n");
        let err = Lockfile::from_text(&text).unwrap_err();
        assert!(
            matches!(&err, CliError::LockRefused(r)
                if **r == LockRefusal::MalformedValue { line: TextLine::numbered(6), key: LockKey::Source }),
            "{err:?}"
        );
    }

    /// A lockfile spells a local source only by declaring the origin an escape.
    #[test]
    fn an_index_lock_origin_naming_a_local_source_is_refused() {
        let pkg = name("mypkg");
        let shown = crate::style::TerminalSafe::sanitize(&format!("{:?}", "/abs/mypkg"));
        let expected = crate::text::msg::index_source_url_not_network(&pkg, &shown);
        for (version, kind) in [("1.0.0", "kind = \"index\"\n"), ("1.0.0", "")] {
            let text = one_package("mypkg", version, "/abs/mypkg", FIXTURE_SHA, kind);
            let err = read_text("local-index-origin", &text).unwrap_err();
            assert!(
                matches!(&err, CliError::Resolve(msg) if *msg == expected),
                "{kind:?}: {err:?}"
            );
        }
        let escape = read_one(
            "local-escape-origin",
            &one_package(
                "mypkg",
                "1.0.0",
                "/abs/mypkg",
                FIXTURE_SHA,
                "kind = \"escape\"\n",
            ),
        );
        assert!(
            matches!(
                escape.origin,
                LockedOrigin::Git {
                    source: EscapeSource::Local { .. },
                    ..
                }
            ),
            "{escape:?}"
        );
        let index = read_one(
            "network-index-origin",
            &one_package(
                "mypkg",
                "1.0.0",
                "https://example.invalid/mypkg",
                FIXTURE_SHA,
                "kind = \"index\"\n",
            ),
        );
        assert!(
            matches!(index.origin, LockedOrigin::Index { .. }),
            "{index:?}"
        );
    }

    #[test]
    fn local_source_refuses_a_line_break() {
        // A newline could forge a following lockfile field; it never becomes a
        // recorded path.
        let pkg = name("mylib");
        assert!(LocalSource::parse(&pkg, "dir\"\nsha256 = \"0").is_err());
        assert!(LocalSource::parse(&pkg, "dir\nrev = \"x\"").is_err());
        assert!(LocalSource::parse(&pkg, "../ok dir/lib").is_ok());
    }

    #[test]
    fn local_source_refuses_a_display_hazard() {
        // A recorded path displays as the bytes it names: no bidi override,
        // isolate, zero-width, or other invisible character.
        let pkg = name("mylib");
        for raw in [
            "../lib\u{202e}x",
            "../lib\u{2066}x",
            "../l\u{200b}ib",
            "../lib\u{7f}",
        ] {
            assert!(LocalSource::parse(&pkg, raw).is_err(), "{raw:?}");
        }
        assert!(LocalSource::parse(&pkg, "../biblioth\u{e8}que/lib").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn local_source_refuses_a_non_utf8_path() {
        use std::os::unix::ffi::OsStrExt as _;
        let path = std::path::Path::new(std::ffi::OsStr::from_bytes(b"lib\xff"));
        let err = LocalSource::from_path(&name("mylib"), path).unwrap_err();
        assert!(
            matches!(&err, CliError::LockRefused(r) if matches!(**r, LockRefusal::NonUtf8LocalPath { .. })),
            "{err:?}"
        );
        assert!(err.to_string().contains("not valid UTF-8"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_local_path_refusal_escapes_control_characters() {
        use std::os::unix::ffi::OsStrExt as _;
        // A terminal escape in the refused path must not reach the rendered
        // diagnostic raw, or it would drive the user's terminal.
        let path = std::path::Path::new(std::ffi::OsStr::from_bytes(b"lib\x1b[2J\n\xff"));
        let msg = LocalSource::from_path(&name("mylib"), path)
            .unwrap_err()
            .to_string();
        assert!(!msg.contains('\x1b'), "{msg:?}");
        assert!(!msg.contains("[2J\n"), "{msg:?}");
        assert!(msg.contains("\\u{1b}[2J\\n"), "{msg:?}");
    }

    /// A FIFO planted as `ipe.lock` is refused at once, never waited on for a writer.
    #[cfg(unix)]
    #[test]
    fn a_fifo_ipe_lock_is_refused_not_hung() {
        let root = temp_dir("fifo-lock");
        let made = std::process::Command::new("mkfifo")
            .arg(root.join("ipe.lock"))
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo creates the fixture");
        let (tx, rx) = std::sync::mpsc::channel();
        let reader_root = root.clone();
        std::thread::Builder::new()
            .spawn(move || {
                let _ = tx.send(Lockfile::read(&reader_root));
            })
            .expect("spawn the bounded reader thread");
        let outcome = rx.recv_timeout(std::time::Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(
                outcome,
                Ok(Err(CliError::SourceRefused {
                    reason: crate::io_bounded::SourceRefusal::NotRegularFile,
                    ..
                }))
            ),
            "a FIFO lockfile is refused without blocking: {outcome:?}"
        );
    }

    /// A symlinked `ipe.lock` is refused by name, never read through.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_ipe_lock_is_refused() {
        let root = temp_dir("link-lock");
        let elsewhere = root.join("elsewhere.lock");
        std::fs::write(&elsewhere, "").expect("write target");
        std::os::unix::fs::symlink(&elsewhere, root.join("ipe.lock")).expect("link lockfile");
        let read = Lockfile::read(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(
                read,
                Err(CliError::SourceRefused {
                    reason: crate::io_bounded::SourceRefusal::Symlink,
                    ..
                })
            ),
            "a symlinked lockfile is refused: {read:?}"
        );
    }

    /// The held read admits an absent lock as empty and a written one as written; `get` finds by name.
    #[test]
    fn read_held_reads_the_lock_through_the_held_root() {
        let root = temp_dir("read-held");
        let project = held(&root);
        let empty = Lockfile::read_held(&project);
        let mut lock = Lockfile::default();
        lock.upsert(dep("http-extras", "1.2.0"));
        lock.upsert(dep("aaa-first", "0.1.0"));
        lock.write_over(&project, JudgedLock::Absent)
            .expect("write the lock");
        let read = Lockfile::read_held(&project);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(empty.expect("absent lock"), Lockfile::default());
        let read = read.expect("read the lock");
        assert_eq!(read, lock);
        assert_eq!(
            read.get("http-extras").map(|d| d.version.to_string()),
            Some("1.2.0".to_owned())
        );
        assert!(read.get("http").is_none(), "a prefix is never a match");
    }

    /// The held read refuses a link at `ipe.lock` by name.
    #[cfg(unix)]
    #[test]
    fn read_held_refuses_a_linked_lock() {
        let root = temp_dir("read-held-link");
        let shared = root.join("shared.lock");
        std::fs::write(&shared, "").expect("write the link target");
        std::os::unix::fs::symlink(&shared, root.join(LOCKFILE_NAME)).expect("link ipe.lock");
        let read = Lockfile::read_held(&held(&root));
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(read, Err(CliError::SourceRefused { .. })),
            "a linked lock is refused: {read:?}"
        );
    }

    /// A link at `ipe.lock` is refused by the rewrite's read and never replaced by its write.
    #[cfg(unix)]
    #[test]
    fn link_at_lock_refused() {
        let root = temp_dir("link-at-lock");
        let shared = root.join("shared.lock");
        std::fs::write(&shared, "# shared\n").expect("write the link target");
        let lock_path = root.join(LOCKFILE_NAME);
        std::os::unix::fs::symlink(&shared, &lock_path).expect("link ipe.lock");
        let project = held(&root);
        let read = Lockfile::read_judged(&project).map(|_| ());

        let mut lock = Lockfile::default();
        lock.upsert(dep("http-extras", "1.2.0"));
        let written = lock.write_over(&project, JudgedLock::Absent);

        let still_link = std::fs::symlink_metadata(&lock_path)
            .expect("ipe.lock is still there")
            .file_type()
            .is_symlink();
        let target = std::fs::read_to_string(&shared).expect("read the link target");
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(
                read,
                Err(CliError::SourceRefused {
                    reason: crate::io_bounded::SourceRefusal::Symlink,
                    ..
                })
            ),
            "the rewrite's read refuses a link at ipe.lock: {read:?}"
        );
        assert!(
            matches!(&written, Err(CliError::LockRefused(refusal))
                if **refusal == LockRefusal::ChangedSinceRead),
            "a link at ipe.lock is never replaced: {written:?}"
        );
        assert!(still_link, "ipe.lock is still the link");
        assert_eq!(target, "# shared\n", "the link target is untouched");
    }

    /// A lockfile whose directory sync fails after the rename is written, never reported as a failed write.
    #[test]
    fn unsynced_lock_write_is_written() {
        let root = temp_dir("lock-unsynced");
        let mut lock = Lockfile::default();
        lock.upsert(dep("alpha", "1.0.0"));
        crate::output_dir::held::fail_next_dir_sync(std::io::ErrorKind::StorageFull);
        let written = write_fresh(&lock, &root);
        let read = Lockfile::read(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(written.is_ok(), "the lockfile is in place: {written:?}");
        assert_eq!(read.ok(), Some(lock));
    }

    /// A lockfile edited after it was judged is left as edited, nothing written over it.
    #[test]
    fn lock_changed_since_read_is_refused() {
        let root = temp_dir("lock-changed");
        let mut first = Lockfile::default();
        first.upsert(dep("alpha", "1.0.0"));
        write_fresh(&first, &root).expect("write the first lockfile");
        let project = held(&root);
        let (mut lock, judged) = Lockfile::read_judged(&project).expect("read judged");
        let edited = one_package(
            "beta",
            "2.0.0",
            "https://example.invalid/beta",
            FIXTURE_SHA,
            "kind = \"index\"\n",
        );
        std::fs::write(root.join(LOCKFILE_NAME), &edited).expect("edit ipe.lock meanwhile");
        lock.upsert(dep("gamma", "3.0.0"));
        let written = lock.write_over(&project, judged);
        let after = std::fs::read_to_string(root.join(LOCKFILE_NAME)).expect("read back");
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(&written, Err(CliError::LockRefused(refusal))
                if **refusal == LockRefusal::ChangedSinceRead),
            "a lockfile changed since it was read is refused: {written:?}"
        );
        assert_eq!(after, edited, "the concurrent edit survives");
    }

    /// Parsing text already read yields exactly what reading the file at the path yields.
    #[test]
    fn from_text_equals_read_of_the_same_text() {
        let text = one_package(
            "mylib",
            "1.0.0",
            "https://example.invalid/mylib",
            FIXTURE_SHA,
            "kind = \"index\"\n",
        );
        let read = read_text("from-text-eq", &text).expect("read");
        let parsed = Lockfile::from_text(&text).expect("from_text");
        assert_eq!(read, parsed);
    }

    /// Malformed text is refused by `from_text` as `read` refuses it.
    #[test]
    fn from_text_refuses_a_package_missing_its_fields() {
        let refused = Lockfile::from_text("[[package]]\nname = \"mylib\"\n");
        assert!(matches!(refused, Err(CliError::LockRefused(_))));
    }

    #[test]
    fn a_locked_path_source_naming_a_network_share_is_refused() {
        let pkg = name("mylib");
        for (raw, kind) in [
            ("//h/s", RemotePath::Unc),
            (r"\\h\s", RemotePath::Unc),
            (r"\\?\UNC\h\s", RemotePath::VerbatimUnc),
        ] {
            let expected = LockRefusal::RemoteLocalSource {
                package: pkg.clone(),
                kind,
                raw: raw.to_owned(),
            };
            let err = LocalSource::parse(&pkg, raw).unwrap_err();
            assert!(
                matches!(&err, CliError::LockRefused(r) if **r == expected),
                "{raw:?}: {err:?}"
            );
        }
        assert!(LocalSource::parse(&pkg, "../local path/x").is_ok());

        let escape = one_package("mylib", "0.0.0", "//h/s", "local", "kind = \"escape\"\n");
        let err = Lockfile::from_text(&escape).unwrap_err();
        assert!(
            matches!(&err, CliError::LockRefused(r)
                if matches!(**r, LockRefusal::RemoteLocalSource { kind: RemotePath::Unc, .. })),
            "{err:?}"
        );

        let indexed = one_package("mylib", "1.0.0", "//h/s", FIXTURE_SHA, "");
        let err = Lockfile::from_text(&indexed).unwrap_err();
        let shown = crate::style::TerminalSafe::sanitize(&format!("{:?}", "//h/s"));
        let expected = crate::text::msg::index_source_url_not_network(&pkg, &shown);
        assert!(
            matches!(&err, CliError::Resolve(msg) if *msg == expected),
            "{err:?}"
        );
    }

    #[test]
    fn a_locked_path_source_naming_a_device_opens_one_only_under_windows() {
        let pkg = name("mylib");
        for raw in [r"C:\r\CON", "lib/nul.txt", "COM1"] {
            let source = LocalSource::parse(&pkg, raw).unwrap();
            assert!(source.opens_a_device(Regime::Windows), "{raw:?}");
            assert!(!source.opens_a_device(Regime::Unix), "{raw:?}");
        }
        let control = LocalSource::parse(&pkg, "lib/console").unwrap();
        assert!(!control.opens_a_device(Regime::Windows));
        let shown = LockRefusal::DeviceLocalSource {
            package: pkg,
            raw: "COM1".to_owned(),
        }
        .to_string();
        assert!(shown.contains("names a Windows device"), "{shown}");
    }

    /// The refusal `text` reads as, if it is a lockfile refusal.
    fn refusal_of(text: &str) -> Option<LockRefusal> {
        match Lockfile::from_text(text) {
            Err(CliError::LockRefused(refusal)) => Some(*refusal),
            _ => None,
        }
    }

    /// One complete, writer-shaped index record (seven lines).
    fn record(raw: &str) -> String {
        format!(
            "[[package]]\nname = \"{raw}\"\nversion = \"1.0.0\"\n\
             source = \"https://example.invalid/{raw}\"\nrev = \"{FIXTURE_SHA}\"\n\
             sha256 = \"{FIXTURE_SHA256}\"\nkind = \"index\"\n"
        )
    }

    #[test]
    fn garbage_text_is_refused_not_read_as_empty() {
        assert_eq!(
            refusal_of("not valid ipe.lock"),
            Some(LockRefusal::UnrecognisedLine {
                line: TextLine::numbered(1)
            })
        );
        let trailing = format!("# c\n\n{}garbage\n", record("mylib"));
        assert_eq!(
            refusal_of(&trailing),
            Some(LockRefusal::UnrecognisedLine {
                line: TextLine::numbered(10)
            })
        );
    }

    #[test]
    fn an_unknown_section_is_refused() {
        let after = format!("{}[metadata]\n", record("mylib"));
        assert_eq!(
            refusal_of(&after),
            Some(LockRefusal::UnrecognisedLine {
                line: TextLine::numbered(8)
            })
        );
        for header in [
            "[[ package ]]",
            "[package]",
            "[[package]] # x",
            "[[packages]]",
        ] {
            assert_eq!(
                refusal_of(&format!("{header}\nname = \"mylib\"\n")),
                Some(LockRefusal::UnrecognisedLine {
                    line: TextLine::numbered(1)
                }),
                "{header:?}"
            );
        }
    }

    #[test]
    fn an_unknown_key_is_refused_with_its_line() {
        let mistyped = record("mylib").replace("sha256 =", "sha265 =");
        assert_eq!(
            refusal_of(&mistyped),
            Some(LockRefusal::UnknownKey {
                line: TextLine::numbered(6),
                key: "sha265".to_owned(),
            })
        );
        let long = "k".repeat(MAX_KEY_ECHO * 3);
        let refused = refusal_of(&format!("[[package]]\n{long} = \"x\"\n"));
        assert_eq!(
            refused,
            Some(LockRefusal::UnknownKey {
                line: TextLine::numbered(2),
                key: "k".repeat(MAX_KEY_ECHO),
            })
        );
    }

    #[test]
    fn a_key_outside_a_record_is_refused() {
        let text = format!("name = \"mylib\"\n{}", record("mylib"));
        assert_eq!(
            refusal_of(&text),
            Some(LockRefusal::KeyOutsideRecord {
                line: TextLine::numbered(1),
                key: LockKey::Name,
            })
        );
    }

    #[test]
    fn an_unquoted_or_trailing_value_is_refused() {
        for value in [
            "mylib",
            "\"mylib\" # note",
            "\"mylib",
            "mylib\"",
            "\"\"mylib\"",
            "\"",
            "",
        ] {
            assert_eq!(
                refusal_of(&format!("[[package]]\nname = {value}\n")),
                Some(LockRefusal::MalformedValue {
                    line: TextLine::numbered(2),
                    key: LockKey::Name,
                }),
                "{value:?}"
            );
        }
    }

    #[test]
    fn a_duplicate_key_is_refused() {
        assert_eq!(
            refusal_of("[[package]]\nname = \"a\"\nname = \"b\"\n"),
            Some(LockRefusal::DuplicateKey {
                line: TextLine::numbered(3),
                key: LockKey::Name,
            })
        );
        let repinned = format!("{}sha256 = \"{FIXTURE_SHA256}\"\n", record("mylib"));
        assert_eq!(
            refusal_of(&repinned),
            Some(LockRefusal::DuplicateKey {
                line: TextLine::numbered(8),
                key: LockKey::Sha256,
            })
        );
    }

    #[test]
    fn a_duplicate_package_is_refused() {
        let text = format!("{}\n{}\n{}", record("b"), record("a"), record("b"));
        assert_eq!(
            refusal_of(&text),
            Some(LockRefusal::DuplicatePackage {
                line: TextLine::numbered(17),
                package: name("b"),
            })
        );
        let control = format!("{}\n{}", record("b"), record("a"));
        assert_eq!(
            Lockfile::from_text(&control)
                .expect("distinct")
                .packages()
                .len(),
            2
        );
    }

    #[test]
    fn refusal_text_escapes_an_untrusted_key() {
        let err = Lockfile::from_text("[[package]]\nna\u{1b}[2Jme = \"x\"\n").unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains('\u{1b}'), "{msg:?}");
        assert!(msg.contains("line 2"), "{msg}");
        assert!(
            msg.contains("`sha256`"),
            "the admitted keys are listed: {msg}"
        );
        assert_eq!(err.machine_kind(), "lock-refused");
    }

    #[test]
    fn every_key_the_writer_emits_reads_back() {
        let mut lock = Lockfile::default();
        lock.upsert(dep("http-extras", "1.2.0-rc.1"));
        lock.upsert(escape_dep("myescape"));
        lock.upsert(path_dep("mylocal"));
        let text = lock.render();
        for (index, line) in text.lines().enumerate() {
            assert!(
                super::classify(TextLine::at(index), line).is_ok(),
                "written line {line:?} is outside the grammar"
            );
        }
        for key in LockKey::ALL {
            let written = text
                .lines()
                .filter(|line| line.starts_with(&format!("{key} = \"")))
                .count();
            assert_eq!(
                written,
                lock.packages().len(),
                "every record writes `{key}`"
            );
        }
        assert_eq!(Lockfile::from_text(&text).expect("reads back"), lock);
    }

    #[test]
    fn a_comment_with_a_hidden_character_is_refused() {
        // ESC sequences that erase the line above, a bare CR that overwrites the
        // comment, a bidi override, a line separator, a zero-width space, a BOM.
        for hazard in [
            "\u{1b}[1A\u{1b}[2K",
            "\rsha256 = \"0\"",
            "\u{202E}",
            "\u{2028}",
            "\u{200B}",
            "\u{FEFF}",
            "\t",
        ] {
            let text = format!("{}# note{hazard}end\n", record("mylib"));
            let refused = refusal_of(&text);
            assert!(
                matches!(&refused, Some(LockRefusal::HiddenCharacter { line, hazard: found })
                    if *line == TextLine::numbered(8)
                        && found.position() == 7
                        && hazard.starts_with(found.ch())),
                "{hazard:?}: {refused:?}"
            );
        }
        let plain = format!("{}# note — end\n", record("mylib"));
        assert_eq!(
            Lockfile::from_text(&plain)
                .expect("a plain comment reads")
                .packages()
                .len(),
            1
        );
        let shown = Lockfile::from_text(&format!("# a\u{1b}]0;x\u{7}b\n{}", record("mylib")))
            .unwrap_err()
            .to_string();
        assert!(!shown.contains('\u{1b}'), "{shown:?}");
        assert!(
            shown.contains("line 1") && shown.contains("U+001B"),
            "{shown}"
        );
    }

    #[test]
    fn a_unicode_blank_around_a_line_is_part_of_the_line() {
        for blank in ["\u{2028}", "\u{3000}", "\u{85}", "\u{FEFF}"] {
            let header = format!("{blank}{}", record("mylib"));
            assert_eq!(
                refusal_of(&header),
                Some(LockRefusal::UnrecognisedLine {
                    line: TextLine::numbered(1)
                }),
                "{blank:?}"
            );
            let value =
                record("mylib").replace("kind = \"index\"", &format!("kind = \"index\"{blank}"));
            assert_eq!(
                refusal_of(&value),
                Some(LockRefusal::MalformedValue {
                    line: TextLine::numbered(7),
                    key: LockKey::Kind,
                }),
                "{blank:?}"
            );
        }
    }

    #[test]
    fn crlf_line_endings_and_ascii_blanks_read_as_written() {
        let mut lock = Lockfile::default();
        lock.upsert(dep("http-extras", "1.2.0"));
        lock.upsert(path_dep("mylocal"));
        let crlf = lock.render().replace('\n', "\r\n");
        assert_eq!(Lockfile::from_text(&crlf).expect("CRLF reads"), lock);
        let unterminated = crlf.strip_suffix('\n').expect("written text ends a line");
        assert_eq!(
            Lockfile::from_text(unterminated).expect("a final CR reads"),
            lock
        );
        let spaced = lock
            .render()
            .replace(" = ", " \t=\t ")
            .replace('\n', " \t\n");
        assert_eq!(
            Lockfile::from_text(&spaced).expect("ASCII blanks read"),
            lock
        );
    }

    #[test]
    fn the_remedy_keeps_each_declared_requirement() {
        let shown = Lockfile::from_text("not valid ipe.lock")
            .unwrap_err()
            .to_string();
        assert!(
            shown.contains("`ipe add <package>@<requirement>`")
                && shown.contains("the requirement package.ipe declares"),
            "a bare `ipe add <package>` would widen the manifest requirement to `*`: {shown}"
        );
    }
}
