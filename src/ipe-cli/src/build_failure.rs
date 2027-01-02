//! Why a build of emitted Rust failed, and how to report it when the compiler
//! is at fault.
//!
//! The cause is read once, from cargo's JSON diagnostic records and its own
//! stderr, and carried typed on the error. Only a rustc error located in the
//! sources `ipe` generated is a proven compiler bug, and no diagnostic that
//! quotes the program reaches an environment marker.

use std::path::{Path, PathBuf};

use crate::cargo_step::STDERR_KEEP_CAP;
use crate::host_toolchain::ToolchainGap;
use crate::style::TerminalSafe;
use crate::text;

/// The most rustc error codes a cause keeps.
const MAX_CODES: usize = 5;

/// The crate name of the `ipe` runtime, whose errors are `ipe`'s own.
const RUNTIME_CRATE: &str = "ipe_runtime_rust";

/// The texts an OS or a tool writes when the disk is full.
const DISK_FULL: [&str; 2] = [
    "No space left on device",
    "There is not enough space on the disk",
];

/// The texts an OS writes when it refuses access.
const PERMISSION_DENIED: [&str; 2] = [
    "Permission denied (os error 13)",
    "Access is denied. (os error 5)",
];

/// How cargo opens a report of a dependency it cannot resolve or build.
const DEPENDENCY_FAILURES: [&str; 3] = [
    "error: failed to run custom build command for ",
    "error: failed to select a version for ",
    "error: no matching package",
];

/// A rustc error code: `E` and four digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RustcCode(u16);

impl RustcCode {
    /// The code `text` spells, if it spells exactly one.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let digits = text.strip_prefix('E')?;
        if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok().map(Self)
    }
}

impl std::fmt::Display for RustcCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "E{:04}", self.0)
    }
}

/// How sure `ipe` is that a failed build is its own bug.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Certainty {
    /// `rustc` reported an error in the generated sources.
    Proven,
    /// No known cause explains the failure.
    Probable,
}

/// A fault of the machine the build ran on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineFault {
    /// A signal stopped cargo or a compiler it ran.
    Killed,
    /// A build process ran out of memory.
    OutOfMemory,
    /// A write found the disk full.
    DiskFull,
    /// The OS refused access to a file.
    PermissionDenied,
    /// The standard library of the build target is not installed.
    RustStdMissing,
}

/// A link step that failed because the host linker could not open one of its inputs.
///
/// Read from rustc's ``error: linking with `<linker>` failed`` block: a note
/// line `<linker>: cannot find <file>` names an input file the linker could
/// not open. A missing library (`cannot find -lfoo`) or entry symbol is a
/// different failure and stays unclassified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkFailure {
    /// The linker rustc ran, as display text.
    pub linker: TerminalSafe,
    /// The input file it could not open, as display text.
    pub missing: TerminalSafe,
}

impl LinkFailure {
    /// The first unopenable-input link failure in `stderr`, if any.
    fn parse(stderr: &str) -> Option<Self> {
        crate::host_toolchain::link_block_lines(stderr).find_map(|(linker, line)| {
            unopenable_input(line).map(|missing| Self {
                linker: TerminalSafe::sanitize(linker),
                missing: TerminalSafe::sanitize(missing),
            })
        })
    }
}

/// Why a build of emitted Rust failed.
///
/// The one classification the rendered message, the machine record, and the
/// error's [`crate::screen::Fault`] follow, so they never disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildCause {
    /// The runtime crate lacks a feature the emitted crate enables.
    MissingRuntimeFeature(String),
    /// `cargo` could not reach the crate registry.
    RegistryUnreachable,
    /// `cargo` refused the toolchain as older than a package's `rust-version`.
    ToolchainBelowRustVersion,
    /// The machine could not run the build to its end.
    Machine(MachineFault),
    /// A component of the host C toolchain is missing.
    HostToolchain(ToolchainGap),
    /// The host linker could not open one of its input files.
    HostLinkerCannotOpenInput(LinkFailure),
    /// A third-party crate or a native build step failed.
    Dependency,
    /// The generated Rust is at fault: a bug in `ipe`.
    CompilerBug {
        /// Whether an error in the generated sources proves it.
        certainty: Certainty,
        /// The rustc error codes reported, at most [`MAX_CODES`].
        codes: Vec<RustcCode>,
    },
}

impl BuildCause {
    /// Read the cause of a failed build.
    ///
    /// `exit` is cargo's exit code (`None` when a signal stopped it),
    /// `emitted` the directory of the generated crate when the build compiled
    /// one, `cargo_json_stdout` cargo's JSON records and `stderr` cargo's own
    /// sanitised stderr.
    #[must_use]
    pub fn classify(
        exit: Option<i32>,
        emitted: Option<&Path>,
        cargo_json_stdout: &str,
        stderr: &str,
    ) -> Self {
        let records = Records::read(emitted, cargo_json_stdout);
        if records.located {
            return Self::CompilerBug {
                certainty: Certainty::Proven,
                codes: records.codes,
            };
        }
        if exit.is_none() {
            return Self::Machine(MachineFault::Killed);
        }
        if records.std_missing {
            return Self::Machine(MachineFault::RustStdMissing);
        }
        let evidence = without_quoted_source(&[stderr, &records.unlocated]);
        if let Some(cause) = Self::of_environment(&evidence) {
            return cause;
        }
        let unbuildable_dependency = evidence.lines().any(|line| {
            DEPENDENCY_FAILURES
                .iter()
                .any(|prefix| line.starts_with(prefix))
        });
        if records.third_party || unbuildable_dependency {
            return Self::Dependency;
        }
        Self::CompilerBug {
            certainty: Certainty::Probable,
            codes: records.codes,
        }
    }

    /// The cause outside the program that `evidence` names, if any.
    fn of_environment(evidence: &str) -> Option<Self> {
        missing_runtime_feature(evidence)
            .map(Self::MissingRuntimeFeature)
            .or_else(|| machine_fault(evidence).map(Self::Machine))
            .or_else(|| is_registry_unreachable(evidence).then_some(Self::RegistryUnreachable))
            .or_else(|| is_below_rust_version(evidence).then_some(Self::ToolchainBelowRustVersion))
            .or_else(|| ToolchainGap::classify(evidence).map(Self::HostToolchain))
            .or_else(|| LinkFailure::parse(evidence).map(Self::HostLinkerCannotOpenInput))
    }

    /// Who the failure belongs to: a stale runtime or a compiler bug is `ipe`'s.
    #[must_use]
    pub const fn fault(&self) -> crate::screen::Fault {
        use crate::screen::Fault::{Internal, User};
        match self {
            Self::RegistryUnreachable
            | Self::ToolchainBelowRustVersion
            | Self::Machine(_)
            | Self::HostToolchain(_)
            | Self::HostLinkerCannotOpenInput(_)
            | Self::Dependency => User,
            Self::MissingRuntimeFeature(_) | Self::CompilerBug { .. } => Internal,
        }
    }

    /// The stable name of this cause in a machine record.
    #[must_use]
    pub const fn slug(&self) -> &'static str {
        match self {
            Self::MissingRuntimeFeature(_) => "missing-runtime-feature",
            Self::RegistryUnreachable => "registry-unreachable",
            Self::ToolchainBelowRustVersion => "toolchain-below-rust-version",
            Self::Machine(MachineFault::Killed) => "killed",
            Self::Machine(MachineFault::OutOfMemory) => "out-of-memory",
            Self::Machine(MachineFault::DiskFull) => "disk-full",
            Self::Machine(MachineFault::PermissionDenied) => "permission-denied",
            Self::Machine(MachineFault::RustStdMissing) => "rust-std-missing",
            Self::HostToolchain(_) => "host-toolchain-missing",
            Self::HostLinkerCannotOpenInput(_) => "linker-cannot-open-input",
            Self::Dependency => "dependency-build-failed",
            Self::CompilerBug {
                certainty: Certainty::Proven,
                ..
            } => "compiler-bug",
            Self::CompilerBug {
                certainty: Certainty::Probable,
                ..
            } => "probable-compiler-bug",
        }
    }

    /// The prefilled new-issue link for a compiler bug met while building `what`.
    ///
    /// It carries the `ipe` version, the platform, the build step and the
    /// rustc codes, and no text of the program, its paths or its build output.
    #[must_use]
    pub fn issue_url(&self, what: &'static str) -> Option<String> {
        let Self::CompilerBug { codes, .. } = self else {
            return None;
        };
        let codes = if codes.is_empty() {
            "none".to_owned()
        } else {
            codes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let title = String::from(text::cli_build_bug_issue_title(&what, &codes));
        let body = String::from(text::cli_build_bug_issue_body(
            &env!("CARGO_PKG_VERSION"),
            &std::env::consts::OS,
            &std::env::consts::ARCH,
            &what,
            &codes,
            &self.slug(),
        ));
        Some(crate::style::new_issue_url(&title, &body))
    }
}

/// What cargo's JSON records say about a failed build.
#[derive(Debug, Default)]
struct Records {
    /// An error is located in the generated sources.
    located: bool,
    /// The codes of the errors outside third-party crates.
    codes: Vec<RustcCode>,
    /// `rustc` found no standard library for the target.
    std_missing: bool,
    /// An error belongs to a third-party crate.
    third_party: bool,
    /// The rendered text of the errors with no source location, which quote no
    /// program source.
    unlocated: String,
}

impl Records {
    /// Read `cargo_json_stdout`, the generated crate being at `emitted`.
    fn read(emitted: Option<&Path>, cargo_json_stdout: &str) -> Self {
        let manifests = emitted.map(manifests_of).unwrap_or_default();
        let mut records = Self::default();
        for line in cargo_json_stdout.lines() {
            let Ok(record) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            records.add(&manifests, &record);
        }
        records
    }

    /// Count one record; anything but a compiler error changes nothing.
    fn add(&mut self, manifests: &[PathBuf], record: &serde_json::Value) {
        let str_at = |pointer: &str| record.pointer(pointer).and_then(serde_json::Value::as_str);
        if str_at("/reason") != Some("compiler-message") {
            return;
        }
        let level = str_at("/message/level");
        if matches!(level, Some("warning" | "note" | "help" | "failure-note")) {
            return;
        }
        let code = str_at("/message/code/code").and_then(RustcCode::parse);
        let std_absent = code == Some(RustcCode(463))
            && str_at("/message/message").is_some_and(|message| {
                message.starts_with("can't find crate for `std`")
                    || message.starts_with("can't find crate for `core`")
            });
        if std_absent {
            self.std_missing = true;
            return;
        }
        let ours = str_at("/manifest_path")
            .is_some_and(|path| manifests.iter().any(|manifest| manifest == Path::new(path)));
        let downloaded =
            str_at("/package_id").is_some_and(|id| id.contains("registry+") || id.contains("git+"));
        let foreign = downloaded
            || (!manifests.is_empty() && !ours && str_at("/target/name") != Some(RUNTIME_CRATE));
        let primary = record
            .pointer("/message/spans")
            .and_then(serde_json::Value::as_array)
            .and_then(|spans| {
                spans.iter().find(|span| {
                    span.get("is_primary").and_then(serde_json::Value::as_bool) == Some(true)
                })
            })
            .and_then(|span| span.get("file_name"))
            .and_then(serde_json::Value::as_str);
        self.located |= ours && primary.is_some_and(is_generated);
        let rendered = str_at("/message/rendered").unwrap_or_default();
        if primary.is_none()
            && self.unlocated.len().saturating_add(rendered.len()) <= STDERR_KEEP_CAP
        {
            self.unlocated.push_str(rendered);
        }
        if foreign {
            self.third_party |= level == Some("error");
        } else if let Some(code) = code
            && self.codes.len() < MAX_CODES
            && !self.codes.contains(&code)
        {
            self.codes.push(code);
        }
    }
}

/// The spellings cargo may give the manifest of the crate at `dir`.
fn manifests_of(dir: &Path) -> Vec<PathBuf> {
    [std::path::absolute(dir), std::fs::canonicalize(dir)]
        .into_iter()
        .filter_map(Result::ok)
        .map(|dir| dir.join("Cargo.toml"))
        .collect()
}

/// Whether `file`, relative to the generated crate, holds Rust `ipe` wrote from
/// the program.
///
/// The foreign bindings are left out: they follow a third-party crate's surface.
fn is_generated(file: &str) -> bool {
    let file = Path::new(file);
    file.starts_with("src") && file != Path::new("src/ffi.rs")
}

/// `texts` joined, without the gutter lines `rustc` quotes source on.
fn without_quoted_source(texts: &[&str]) -> String {
    let mut kept = String::new();
    for line in texts.iter().flat_map(|text| text.lines()) {
        let after_number = line
            .trim_start()
            .trim_start_matches(|c: char| c.is_ascii_digit());
        if !after_number.trim_start().starts_with('|') {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

/// The machine fault `evidence` reports, if any.
fn machine_fault(evidence: &str) -> Option<MachineFault> {
    let any_line = |test: fn(&str) -> bool| evidence.lines().any(|line| test(line.trim_start()));
    if any_line(|line| {
        line.starts_with("process didn't exit successfully: ") && line.contains("(signal: ")
    }) {
        Some(MachineFault::Killed)
    } else if any_line(|line| {
        line.starts_with("memory allocation of ")
            || line.starts_with("LLVM ERROR: out of memory")
            || line.contains("Cannot allocate memory (os error 12)")
    }) {
        Some(MachineFault::OutOfMemory)
    } else if DISK_FULL.iter().any(|text| evidence.contains(text)) {
        Some(MachineFault::DiskFull)
    } else if PERMISSION_DENIED.iter().any(|text| evidence.contains(text)) {
        Some(MachineFault::PermissionDenied)
    } else {
        None
    }
}

/// Whether `cargo` refused its toolchain as older than a package's `rust-version`.
///
/// The text of cargo's own check: `error: rustc <found> is not supported by
/// the following package` (or `packages`), each line after it naming a
/// package and the release it `requires`.
fn is_below_rust_version(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        line.trim_start()
            .strip_prefix("error: rustc ")
            .and_then(|rest| rest.split_once(" is not supported by the following package"))
            .is_some()
    })
}

/// The input file a linker note line says could not be opened, if it says so.
fn unopenable_input(note: &str) -> Option<&str> {
    let (_, rest) = note.split_once(": cannot find ")?;
    if rest.starts_with("-l") || rest.starts_with("entry symbol") {
        return None;
    }
    let missing = rest
        .strip_suffix(": No such file or directory")
        .unwrap_or(rest)
        .trim();
    (!missing.is_empty()).then_some(missing)
}

/// Detect whether cargo's stderr signals a network-level registry failure
/// (offline, DNS resolution, or a transient fetch error) rather than a compiler
/// miscompile.
///
/// Only genuinely network-level phrases qualify. Broader phrases like "failed to
/// load source for dependency" or "registry index" are deliberately excluded:
/// they also fire when a local path dependency is missing or a manifest is
/// malformed — not connectivity problems, and reporting them as "check your
/// connection" would misdirect the user. The offline case always surfaces one of
/// the network phrases below as its root cause.
#[must_use]
pub fn is_registry_unreachable(stderr: &str) -> bool {
    stderr.contains("Could not resolve host")
        || stderr.contains("spurious network error")
        || stderr.contains("failed to fetch")
}

/// Extract the runtime feature name from a `cargo` feature-resolution error.
///
/// The form is ``… depends on ipe-runtime-rust with feature `X` but
/// ipe-runtime-rust does not have that feature``, the name quoted in backticks
/// or single quotes. `None` when the stderr is some other failure.
#[must_use]
pub fn missing_runtime_feature(stderr: &str) -> Option<String> {
    if !stderr.contains("does not have that feature") {
        return None;
    }
    // The name sits between `with feature <q>` and the matching close quote,
    // where the quote is a backtick or a single quote.
    let after = stderr.split_once("with feature ")?.1;
    let mut chars = after.chars();
    let close = match chars.next()? {
        '`' => '`',
        '\'' => '\'',
        _ => return None,
    };
    let rest = chars.as_str();
    let name = rest.split_once(close)?.0;
    if name.is_empty() {
        None
    } else {
        Some(name.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{BuildCause, Certainty, LinkFailure, MachineFault, RustcCode};
    use crate::screen::Fault;

    const UNOPENABLE: &str = "error: linking with `x86_64-w64-mingw32-gcc` failed: exit code: 1
  |
  = note: \"x86_64-w64-mingw32-gcc\" \"-m64\" \"C:\\Users\\Jo\u{e3}o\\out\\rust\\target\\debug\\deps\\app.o\"
  = note: C:\\msys64\\mingw64\\bin\\ld.exe: cannot find C:\\Users\\Jo\u{e3}o\\out\\rust\\target\\debug\\deps\\app.o: No such file or directory
          collect2.exe: error: ld returned 1 exit status

error: could not compile `app` (bin \"app\") due to 1 previous error";

    /// The generated crate directory of these builds.
    fn emitted_dir() -> std::path::PathBuf {
        std::path::absolute("emitted-crate").unwrap_or_default()
    }

    /// One compiler error record of the generated crate, in `file` when given.
    fn record(file: Option<&str>, code: &str, rendered: &str) -> String {
        let dir = emitted_dir();
        let spans: Vec<serde_json::Value> = file
            .into_iter()
            .map(|file| serde_json::json!({ "file_name": file, "is_primary": true }))
            .collect();
        serde_json::json!({
            "reason": "compiler-message",
            "manifest_path": dir.join("Cargo.toml"),
            "package_id": "path+file:///emitted-crate#app@0.1.0",
            "target": { "name": "app" },
            "message": {
                "level": "error",
                "code": { "code": code },
                "message": "mismatched",
                "spans": spans,
                "rendered": rendered,
            },
        })
        .to_string()
    }

    fn classify(stdout: &str, stderr: &str) -> BuildCause {
        BuildCause::classify(Some(101), Some(&emitted_dir()), stdout, stderr)
    }

    #[test]
    fn an_error_in_the_generated_sources_is_a_proven_compiler_bug() {
        let cause = classify(&record(Some("src/main.rs"), "E0308", ""), "");
        assert_eq!(
            cause,
            BuildCause::CompilerBug {
                certainty: Certainty::Proven,
                codes: RustcCode::parse("E0308").into_iter().collect(),
            }
        );
        assert_eq!(cause.fault(), Fault::Internal);
    }

    /// Source the program quotes into a diagnostic never picks the cause.
    #[test]
    fn quoted_source_cannot_spoof_an_environment_cause() {
        let quoted = "error[E0308]: mismatched types
 --> src/main.rs:1:1
  |
1 | let s = \"Could not resolve host: No space left on device does not have that feature\";
  |         ^ Permission denied (os error 13)";
        for file in ["src/main.rs", "src/ffi.rs"] {
            let cause = classify(&record(Some(file), "E0308", quoted), "");
            assert_eq!(cause.fault(), Fault::Internal, "{file}: {cause:?}");
        }
        let cause = classify("", quoted);
        assert_eq!(cause.slug(), "probable-compiler-bug", "{cause:?}");
    }

    #[test]
    fn an_unexplained_failure_is_only_probably_a_compiler_bug() {
        let cause = classify("", "error: could not compile `app`");
        assert_eq!(cause.slug(), "probable-compiler-bug");
        assert!(cause.issue_url("the emitted program").is_some());
    }

    #[test]
    fn machine_failures_are_not_the_compilers() {
        let cases = [
            (
                "process didn't exit successfully: `rustc` (signal: 9, SIGKILL: kill)",
                MachineFault::Killed,
            ),
            (
                "memory allocation of 64 bytes failed",
                MachineFault::OutOfMemory,
            ),
            (
                "error: No space left on device (os error 28)",
                MachineFault::DiskFull,
            ),
            (
                "error: Permission denied (os error 13)",
                MachineFault::PermissionDenied,
            ),
        ];
        for (stderr, fault) in cases {
            let cause = classify("", stderr);
            assert_eq!(cause, BuildCause::Machine(fault), "{stderr}");
            assert_eq!(cause.fault(), Fault::User, "{stderr}");
            assert_eq!(cause.issue_url("the app"), None, "{stderr}");
        }
        assert_eq!(
            BuildCause::classify(None, None, "", ""),
            BuildCause::Machine(MachineFault::Killed)
        );
    }

    #[test]
    fn a_missing_target_library_is_not_the_compilers() {
        let stdout = serde_json::json!({
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "code": { "code": "E0463" },
                "message": "can't find crate for `std`",
                "spans": [],
            },
        })
        .to_string();
        assert_eq!(
            classify(&stdout, ""),
            BuildCause::Machine(MachineFault::RustStdMissing)
        );
    }

    #[test]
    fn a_failing_dependency_or_native_build_is_not_the_compilers() {
        let dependency = serde_json::json!({
            "reason": "compiler-message",
            "manifest_path": "/reg/serde/Cargo.toml",
            "package_id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0",
            "target": { "name": "serde" },
            "message": {
                "level": "error",
                "spans": [{ "file_name": "/reg/serde/src/lib.rs", "is_primary": true }],
            },
        })
        .to_string();
        assert_eq!(classify(&dependency, ""), BuildCause::Dependency);
        let native = "error: failed to run custom build command for `ring v0.17.0`";
        assert_eq!(classify("", native), BuildCause::Dependency);
        let unresolved = "error: failed to select a version for `serde`.";
        assert_eq!(classify("", unresolved), BuildCause::Dependency);
    }

    #[test]
    fn the_issue_link_carries_only_safe_facts() {
        let stdout = record(Some("src/main.rs"), "E0425", "secret /home/me/x.rs");
        let stderr = "API_TOKEN=hunter2 /home/me/project";
        let url = classify(&stdout, stderr)
            .issue_url("the emitted program")
            .unwrap_or_default();
        let prefix = format!("{}/new?title=", crate::style::issues_url());
        assert!(url.starts_with(&prefix), "{url}");
        assert!(url.contains("E0425"), "{url}");
        for leaked in ["secret", "hunter2", "home", "main.rs", "API_TOKEN"] {
            assert!(!url.contains(leaked), "{leaked}: {url}");
        }
        let query = url.split_once('?').map_or("", |(_, query)| query);
        assert!(
            query
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~%=&".contains(&b)),
            "{url}"
        );
        assert!(url.len() < 1024, "{}", url.len());
    }

    #[test]
    fn only_a_four_digit_code_is_a_rustc_code() {
        for text in ["E12", "E12345", "X0001", "E00a1", "E+001", "dead_code"] {
            assert_eq!(RustcCode::parse(text), None, "{text}");
        }
    }

    #[test]
    fn unopenable_input_is_classified() {
        let failure = LinkFailure::parse(UNOPENABLE);
        assert!(
            failure
                .as_ref()
                .is_some_and(|f| f.linker.as_str() == "x86_64-w64-mingw32-gcc"
                    && f.missing.as_str().ends_with("app.o")),
            "{failure:?}"
        );
        assert!(matches!(
            classify("", UNOPENABLE),
            BuildCause::HostLinkerCannotOpenInput(_)
        ));
    }

    #[test]
    fn undefined_reference_stays_a_compiler_bug() {
        let stderr = "error: linking with `cc` failed: exit status: 1
  |
  = note: /usr/bin/ld: app.o: in function `main':
          app.rs:(.text+0x1): undefined reference to `missing_symbol'
          collect2: error: ld returned 1 exit status";
        assert_eq!(LinkFailure::parse(stderr), None);
        assert_eq!(classify("", stderr).slug(), "probable-compiler-bug");
    }

    #[test]
    fn cannot_find_dash_l_is_not_input() {
        let stderr = "error: linking with `cc` failed: exit status: 1
  |
  = note: /usr/bin/ld: cannot find -lsqlite3: No such file or directory
  = note: /usr/bin/ld: cannot find entry symbol _start; defaulting to 401000";
        assert_eq!(LinkFailure::parse(stderr), None);
    }

    #[test]
    fn a_cannot_find_outside_the_link_block_is_ignored() {
        let stderr = "error: linking with `cc` failed: exit status: 1

error[E0425]: cannot find value `x` in this scope
 --> src/main.rs:1:1
  = note: cc: cannot find /tmp/app.o";
        assert_eq!(LinkFailure::parse(stderr), None);
    }

    /// Many indented link headers ahead of the one real block are read once
    /// each: a rescan of every later line per header would take minutes here.
    #[test]
    fn the_scan_is_linear_in_the_link_headers() {
        let mut stderr = "  error: linking with `cc` failed\n".repeat(60_000);
        stderr.push_str(UNOPENABLE);
        let started = std::time::Instant::now();
        let failure = LinkFailure::parse(&stderr);
        assert!(
            failure.is_some_and(|f| f.linker.as_str() == "x86_64-w64-mingw32-gcc"),
            "the real block still classifies"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the scan took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn no_link_block_is_no_link_failure() {
        assert_eq!(
            LinkFailure::parse("ld: cannot find /tmp/app.o: No such file or directory"),
            None
        );
    }

    #[test]
    fn a_missing_linker_is_the_users_toolchain_not_a_miscompile() {
        let cause = classify("", "error: linker `cc` not found");
        assert!(matches!(cause, BuildCause::HostToolchain(_)));
        assert_eq!(cause.fault(), Fault::User);
    }
}
