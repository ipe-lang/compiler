//! The host C toolchain a native build needs beside Rust: what can be missing,
//! how `cargo` reports it, and the command that installs it.
//!
//! One typed [`ToolchainGap`] is read from `cargo`'s stderr after a failed
//! build and from the `PATH` before one, and both render through
//! [`ToolchainGap::detail`], so the two never name different remedies.

use std::path::Path;

use ipe_env::registry;
use ipe_sandbox::host_tool::{self, HostTool};

use crate::style::TerminalSafe;
use crate::text;

/// The `os-release` files the distribution family is read from, in order; the
/// first is commonly a link to the second.
const OS_RELEASE_PATHS: [&str; 2] = ["/etc/os-release", "/usr/lib/os-release"];

/// The most `os-release` lines the family is read from.
const OS_RELEASE_LINES: usize = 64;

/// The symbols only glibc defines, which C code compiled against glibc leaves
/// unresolved when it is linked for musl.
const GLIBC_ONLY_SYMBOLS: [&str; 5] = ["open64", "fopen64", "stat64", "lseek64", "mmap64"];

/// A Linux distribution family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxFamily {
    /// Debian and its derivatives.
    Debian,
    /// Fedora, RHEL and their derivatives.
    Fedora,
    /// Arch and its derivatives.
    Arch,
    /// Alpine and its derivatives.
    Alpine,
    /// SUSE and openSUSE.
    Suse,
}

impl LinuxFamily {
    /// Every family with an install command.
    pub const ALL: [Self; 5] = [
        Self::Debian,
        Self::Fedora,
        Self::Arch,
        Self::Alpine,
        Self::Suse,
    ];

    /// The family's name, as `install.sh` spells it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Debian => "debian",
            Self::Fedora => "fedora",
            Self::Arch => "arch",
            Self::Alpine => "alpine",
            Self::Suse => "suse",
        }
    }

    /// The command that installs the C toolchain.
    #[must_use]
    pub const fn c_toolchain_command(self) -> &'static str {
        match self {
            Self::Debian => text::host_toolchain_install_debian(),
            Self::Fedora => text::host_toolchain_install_fedora(),
            Self::Arch => text::host_toolchain_install_arch(),
            Self::Alpine => text::host_toolchain_install_alpine(),
            Self::Suse => text::host_toolchain_install_suse(),
        }
    }

    /// The command that installs `curl`.
    #[must_use]
    pub const fn curl_command(self) -> &'static str {
        match self {
            Self::Debian => text::host_curl_install_debian(),
            Self::Fedora => text::host_curl_install_fedora(),
            Self::Arch => text::host_curl_install_arch(),
            Self::Alpine => text::host_curl_install_alpine(),
            Self::Suse => text::host_curl_install_suse(),
        }
    }

    /// The family one `os-release` word names.
    fn of_word(word: &str) -> Option<Self> {
        match word {
            "debian" | "ubuntu" | "linuxmint" | "pop" | "raspbian" | "elementary" | "zorin"
            | "kali" | "neon" => Some(Self::Debian),
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "ol" | "amzn" => {
                Some(Self::Fedora)
            }
            "arch" | "manjaro" | "endeavouros" | "artix" | "garuda" => Some(Self::Arch),
            "alpine" | "postmarketos" => Some(Self::Alpine),
            "suse" | "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" | "sles" | "sled" => {
                Some(Self::Suse)
            }
            _ => None,
        }
    }

    /// The family of the first word of `ID`, then of `ID_LIKE`, that names one,
    /// read from an `os-release` text as `install.sh` reads it.
    #[must_use]
    pub fn from_os_release(text: &str) -> Option<Self> {
        let mut id = "";
        let mut like = "";
        for line in text.lines().take(OS_RELEASE_LINES) {
            if let Some(value) = line.strip_prefix("ID=") {
                id = value;
            } else if let Some(value) = line.strip_prefix("ID_LIKE=") {
                like = value;
            }
        }
        let is_word = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c);
        [id, like]
            .into_iter()
            .flat_map(|value| value.split(move |c: char| !is_word(c)))
            .find_map(Self::of_word)
    }
}

/// The platform whose install commands a remedy shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPlatform {
    /// Linux, with its distribution family when `os-release` names one.
    Linux(Option<LinuxFamily>),
    /// macOS.
    Macos,
    /// FreeBSD.
    FreeBsd,
    /// Windows.
    Windows,
    /// Any other system.
    Other,
}

impl HostPlatform {
    /// The platform this process runs on.
    #[must_use]
    pub fn current() -> Self {
        match std::env::consts::OS {
            "linux" => Self::Linux(
                OS_RELEASE_PATHS
                    .iter()
                    .find_map(|path| {
                        crate::io_bounded::read_leaf_capped(
                            crate::PathRole::Tool,
                            Path::new(path),
                            crate::io_bounded::SMALL_FILE_READ_CAP,
                        )
                        .ok()
                    })
                    .and_then(|text| LinuxFamily::from_os_release(&text)),
            ),
            "macos" => Self::Macos,
            "freebsd" => Self::FreeBsd,
            "windows" => Self::Windows,
            _ => Self::Other,
        }
    }

    /// The lines that install the C toolchain here: one command, every family's
    /// row for an unnamed Linux, or none where no command is known.
    #[must_use]
    pub fn c_toolchain_commands(self) -> Vec<String> {
        match self {
            Self::Linux(Some(family)) => vec![family.c_toolchain_command().to_owned()],
            Self::Linux(None) => LinuxFamily::ALL
                .iter()
                .map(|f| format!("{}: {}", f.name(), f.c_toolchain_command()))
                .collect(),
            Self::Macos => vec![text::host_toolchain_install_macos().to_owned()],
            Self::FreeBsd => vec![text::host_toolchain_install_freebsd().to_owned()],
            Self::Windows | Self::Other => Vec::new(),
        }
    }

    /// The lines that install `curl` here, shaped as
    /// [`Self::c_toolchain_commands`].
    #[must_use]
    pub fn curl_commands(self) -> Vec<String> {
        match self {
            Self::Linux(Some(family)) => vec![family.curl_command().to_owned()],
            Self::Linux(None) => LinuxFamily::ALL
                .iter()
                .map(|f| format!("{}: {}", f.name(), f.curl_command()))
                .collect(),
            Self::Macos => vec![text::host_curl_install_macos().to_owned()],
            Self::FreeBsd => vec![text::host_curl_install_freebsd().to_owned()],
            Self::Windows | Self::Other => Vec::new(),
        }
    }
}

/// A host C toolchain component a native build needs and cannot use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolchainGap {
    /// The linker `rustc` calls is not installed.
    LinkerMissing {
        /// The linker's name.
        linker: TerminalSafe,
    },
    /// The Xcode Command Line Tools are missing or their path is invalid.
    AppleDeveloperToolsMissing,
    /// The MSVC linker `link.exe` is not installed.
    MsvcBuildToolsMissing,
    /// The linker runs, and the C library's development files are missing.
    LibcDevFilesMissing {
        /// The linker's name.
        linker: TerminalSafe,
        /// The file or library it could not find.
        missing: TerminalSafe,
    },
    /// A build script needs a C compiler that is not installed.
    CCompilerMissing {
        /// The compiler's name.
        tool: TerminalSafe,
    },
    /// C code was compiled against glibc and linked for musl.
    CCompilerTargetsOther {
        /// The glibc-only symbol left unresolved.
        symbol: TerminalSafe,
    },
}

impl ToolchainGap {
    /// The gap `cargo`'s stderr reports, if any.
    ///
    /// Every rule is anchored to the start of the line that carries it, so a
    /// source line `rustc` quotes (which opens with its line number) is never
    /// read as a report.
    #[must_use]
    pub fn classify(stderr: &str) -> Option<Self> {
        stderr
            .lines()
            .find_map(Self::of_report_line)
            .or_else(|| Self::of_link_blocks(stderr))
    }

    /// The gap one report line names.
    fn of_report_line(line: &str) -> Option<Self> {
        if let Some(rest) = line.strip_prefix("error: linker `") {
            let (linker, tail) = rest.split_once('`')?;
            if tail.trim_end() != " not found" {
                return None;
            }
            return Some(if linker == "link.exe" {
                Self::MsvcBuildToolsMissing
            } else {
                Self::LinkerMissing {
                    linker: TerminalSafe::sanitize(linker),
                }
            });
        }
        let trimmed = line.trim_start();
        let note = trimmed.strip_prefix("= ").unwrap_or(trimmed);
        let body = note.strip_prefix("note: ").unwrap_or(note);
        if body
            .starts_with("the msvc targets depend on the msvc linker but `link.exe` was not found")
        {
            return Some(Self::MsvcBuildToolsMissing);
        }
        if body.starts_with("xcrun: error: invalid active developer path") {
            return Some(Self::AppleDeveloperToolsMissing);
        }
        if trimmed.starts_with("error occurred") {
            return missing_cc_tool(trimmed).map(|tool| Self::CCompilerMissing {
                tool: TerminalSafe::sanitize(tool),
            });
        }
        None
    }

    /// The gap a linker's own note lines name.
    fn of_link_blocks(stderr: &str) -> Option<Self> {
        let musl = stderr.contains("-linux-musl");
        link_block_lines(stderr).find_map(|(linker, line)| {
            if let Some(missing) = missing_libc_file(line) {
                return Some(Self::LibcDevFilesMissing {
                    linker: TerminalSafe::sanitize(linker),
                    missing: TerminalSafe::sanitize(missing),
                });
            }
            if musl && let Some(symbol) = glibc_only_symbol(line) {
                return Some(Self::CCompilerTargetsOther {
                    symbol: TerminalSafe::sanitize(symbol),
                });
            }
            None
        })
    }

    /// What is missing and how to install it on `platform`.
    #[must_use]
    pub fn detail(&self, platform: HostPlatform) -> String {
        format!("{}\n{}", self.problem(), self.remedy(platform))
    }

    /// The one-line statement of what is missing.
    #[must_use]
    pub fn problem(&self) -> String {
        match self {
            Self::LinkerMissing { linker } => {
                String::from(text::host_toolchain_linker_missing(linker))
            }
            Self::AppleDeveloperToolsMissing => text::host_toolchain_apple_missing().to_owned(),
            Self::MsvcBuildToolsMissing => text::host_toolchain_msvc_missing().to_owned(),
            Self::LibcDevFilesMissing { linker, missing } => {
                String::from(text::host_toolchain_libc_dev_missing(linker, missing))
            }
            Self::CCompilerMissing { tool } => String::from(text::host_toolchain_cc_missing(tool)),
            Self::CCompilerTargetsOther { symbol } => {
                String::from(text::host_toolchain_glibc_c_code(symbol))
            }
        }
    }

    /// The instruction that clears the gap on `platform`.
    #[must_use]
    pub fn remedy(&self, platform: HostPlatform) -> String {
        match self {
            Self::LinkerMissing { linker } => remedy_for_tool(linker.as_str(), platform),
            Self::AppleDeveloperToolsMissing => install_c_toolchain(HostPlatform::Macos),
            Self::MsvcBuildToolsMissing => text::host_toolchain_msvc_remedy().to_owned(),
            Self::LibcDevFilesMissing { .. } => install_c_toolchain(platform),
            Self::CCompilerMissing { tool } => remedy_for_tool(tool.as_str(), platform),
            Self::CCompilerTargetsOther { .. } => text::host_toolchain_musl_remedy().to_owned(),
        }
    }
}

/// The remedy for a missing compiler or linker named `tool`: the platform's
/// C toolchain provides the system names only, so any other name is installed
/// as itself.
fn remedy_for_tool(tool: &str, platform: HostPlatform) -> String {
    if tool.contains("musl") {
        text::host_toolchain_musl_remedy().to_owned()
    } else if matches!(tool, "cc" | "gcc") {
        install_c_toolchain(platform)
    } else {
        String::from(text::host_toolchain_install_tool(&TerminalSafe::sanitize(
            tool,
        )))
    }
}

/// The instruction that installs a C toolchain on `platform`.
#[must_use]
fn install_c_toolchain(platform: HostPlatform) -> String {
    let commands = platform.c_toolchain_commands();
    if commands.is_empty() {
        return text::host_toolchain_install_generic().to_owned();
    }
    let mut out = text::host_toolchain_install_intro().to_owned();
    for command in commands {
        out.push_str("\n    ");
        out.push_str(&command);
    }
    out
}

/// Each line of every ``error: linking with `<linker>` failed`` block in
/// `stderr`, with that block's linker.
///
/// One pass, so the scan stays linear in the stderr however many blocks it
/// holds. A block is its header line and the empty or indented lines after it;
/// the next header or unindented line ends it.
pub(crate) fn link_block_lines(stderr: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut linker: Option<&str> = None;
    stderr.lines().filter_map(move |line| {
        if let Some(rest) = line.trim_start().strip_prefix("error: linking with `") {
            linker = rest.split_once('`').map(|(name, _)| name);
            return None;
        }
        if !(line.is_empty() || line.starts_with(char::is_whitespace)) {
            linker = None;
            return None;
        }
        linker.map(|name| (name, line))
    })
}

/// The C compiler a `cc` build-script report says it could not find.
fn missing_cc_tool(report: &str) -> Option<&str> {
    if let Some((_, rest)) = report.split_once("ailed to find tool \"") {
        return rest.split_once('"').map(|(tool, _)| tool);
    }
    let (_, rest) = report.split_once("Is `")?;
    let (tool, tail) = rest.split_once('`')?;
    (tail.starts_with(" installed?") || tail.starts_with(" not installed?")).then_some(tool)
}

/// The C runtime file or library a linker note says it cannot find.
///
/// Only a bare name counts: a full path the linker cannot open is a location
/// failure, not a missing package.
fn missing_libc_file(note: &str) -> Option<&str> {
    let (_, rest) = note
        .split_once("cannot find ")
        .or_else(|| note.split_once("unable to find library "))?;
    let name = rest.split([':', ' ']).next()?.trim();
    let startup = !name.contains(['/', '\\'])
        && (matches!(name, "crt1.o" | "Scrt1.o" | "crti.o")
            || (name.starts_with("crtbegin")
                && std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext == "o")));
    (startup || matches!(name, "-lc" | "-lgcc" | "-lgcc_s")).then_some(name)
}

/// The glibc-only symbol a linker note says is undefined.
fn glibc_only_symbol(note: &str) -> Option<&str> {
    let name = note
        .split_once("undefined reference to `")
        .and_then(|(_, rest)| rest.split_once('\''))
        .map(|(name, _)| name)
        .or_else(|| {
            note.split_once("undefined symbol: ")
                .map(|(_, rest)| rest.trim())
        })?;
    let fortified = name.starts_with("__") && name.ends_with("_chk");
    (GLIBC_ONLY_SYMBOLS.contains(&name) || name.starts_with("__isoc23_") || fortified)
        .then_some(name)
}

/// What probing the host for a C toolchain found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// A linker is there to call.
    Satisfied,
    /// A component is missing.
    Gap(ToolchainGap),
    /// The probe cannot tell: a configured linker, or a toolchain found by
    /// means it does not repeat.
    Undetermined,
}

/// The facts a C toolchain probe reads from the host.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // one independent host fact each
pub struct HostFacts<'a> {
    /// The platform.
    pub platform: HostPlatform,
    /// The Rust toolchain's host triple, when `rustc` reports one.
    pub host_triple: Option<&'a str>,
    /// Whether a linker other than the default is configured.
    pub linker_override: bool,
    /// Whether the system `cc` is on `PATH`.
    pub cc_on_path: bool,
    /// Whether `xcode-select -p` names a developer directory; `None` when it
    /// was not asked or did not run.
    pub apple_tools: Option<bool>,
    /// Whether a Visual Studio developer environment is active.
    pub msvc_env: bool,
    /// Whether the Visual Studio installer is present.
    pub vs_installer: bool,
}

/// Judge `facts`. A gap is reported only when nothing configured or found
/// could provide the linker.
#[must_use]
pub fn judge(facts: HostFacts<'_>) -> Verdict {
    if facts.linker_override {
        return Verdict::Undetermined;
    }
    match facts.platform {
        HostPlatform::Linux(_) | HostPlatform::FreeBsd => {
            if facts.cc_on_path {
                Verdict::Satisfied
            } else {
                Verdict::Gap(ToolchainGap::LinkerMissing {
                    linker: TerminalSafe::sanitize("cc"),
                })
            }
        }
        HostPlatform::Macos => match facts.apple_tools {
            Some(true) => Verdict::Satisfied,
            Some(false) => Verdict::Gap(ToolchainGap::AppleDeveloperToolsMissing),
            None => Verdict::Undetermined,
        },
        HostPlatform::Windows => match facts.host_triple {
            Some(host) if host.ends_with("-windows-msvc") => {
                if facts.msvc_env {
                    Verdict::Satisfied
                } else if facts.vs_installer {
                    Verdict::Undetermined
                } else {
                    Verdict::Gap(ToolchainGap::MsvcBuildToolsMissing)
                }
            }
            _ => Verdict::Undetermined,
        },
        HostPlatform::Other => Verdict::Undetermined,
    }
}

/// Probe this host for the C toolchain a native build links with.
#[must_use]
pub fn probe_host() -> Verdict {
    let platform = HostPlatform::current();
    let host_triple = crate::toolchain::ProbeDir::operator()
        .and_then(|dir| crate::toolchain::RustcVersion::active(&dir).ok())
        .map(crate::toolchain::RustcVersion::host);
    let program_files = registry::PROGRAM_FILES_X86.var_os();
    judge(HostFacts {
        platform,
        host_triple,
        linker_override: linker_override(host_triple),
        cc_on_path: crate::health::which_on_path("cc").is_some(),
        apple_tools: (platform == HostPlatform::Macos)
            .then(xcode_select_path)
            .flatten(),
        msvc_env: registry::VC_INSTALL_DIR.var_os().is_some(),
        vs_installer: program_files.is_some_and(|dir| {
            Path::new(&dir)
                .join("Microsoft Visual Studio")
                .join("Installer")
                .join("vswhere.exe")
                .is_file()
        }),
    })
}

/// Whether the environment or the user Cargo config names a linker.
fn linker_override(host_triple: Option<&str>) -> bool {
    let flags_name_linker = [registry::RUSTFLAGS, registry::CARGO_ENCODED_RUSTFLAGS]
        .into_iter()
        .any(|key| {
            key.var_os()
                .is_some_and(|flags| flags.to_string_lossy().contains("linker="))
        });
    let Some(host) = host_triple else {
        return flags_name_linker;
    };
    flags_name_linker
        || registry::cargo_target_linker(host).is_some()
        || crate::health::cargo_config_names_linker(host)
}

/// Whether `xcode-select -p` names a developer directory, or `None` when it
/// could not be run.
fn xcode_select_path() -> Option<bool> {
    let xcode_select = host_tool::resolve(HostTool::XcodeSelect).ok()?;
    let mut query = std::process::Command::new(xcode_select.as_path());
    query.arg("-p");
    crate::remote_ingest::run_local(
        query,
        crate::remote_ingest::TOOL_QUERY_LIMITS,
        crate::remote_ingest::LocalSource::ToolQuery,
    )
    .ok()
    .map(|captured| captured.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEBIAN: HostPlatform = HostPlatform::Linux(Some(LinuxFamily::Debian));

    fn safe(text: &str) -> TerminalSafe {
        TerminalSafe::sanitize(text)
    }

    #[test]
    fn a_missing_linker_is_a_gap_with_the_install_command() {
        let stderr =
            "error: linker `cc` not found\n  |\n  = note: No such file or directory (os error 2)";
        let gap = ToolchainGap::classify(stderr).expect("a gap");
        assert_eq!(gap, ToolchainGap::LinkerMissing { linker: safe("cc") });
        assert!(
            gap.detail(DEBIAN)
                .contains("sudo apt install build-essential")
        );
    }

    #[test]
    fn a_quoted_source_line_or_a_location_failure_is_no_gap() {
        for stderr in [
            "3 |     \"error: linker `cc` not found\"",
            "  error: linker `cc` not found",
            "error: linking with `cc` failed: exit status: 1\n  = note: /usr/bin/ld: cannot find /x/foo.rlib: No such file or directory",
            "error: linking with `cc` failed: exit status: 1\n  = note: /usr/bin/ld: cannot find -lcurl: No such file or directory",
            "error: linking with `cc` failed: exit status: 1\n  = note: undefined reference to `open64'",
            "  = note: /usr/bin/ld: cannot find crt1.o: No such file or directory",
        ] {
            assert_eq!(ToolchainGap::classify(stderr), None, "{stderr}");
        }
    }

    #[test]
    fn each_report_shape_names_its_gap() {
        assert_eq!(
            ToolchainGap::classify("error: linker `link.exe` not found"),
            Some(ToolchainGap::MsvcBuildToolsMissing)
        );
        assert_eq!(
            ToolchainGap::classify(
                "  = note: xcrun: error: invalid active developer path (/Library/Developer/CommandLineTools)"
            ),
            Some(ToolchainGap::AppleDeveloperToolsMissing)
        );
        assert_eq!(
            ToolchainGap::classify(
                "  error occurred in cc-rs: failed to find tool \"cc\": No such file or directory (os error 2)"
            ),
            Some(ToolchainGap::CCompilerMissing { tool: safe("cc") })
        );
        assert_eq!(
            ToolchainGap::classify(
                "error: linking with `cc` failed: exit status: 1\n  = note: /usr/bin/ld: cannot find Scrt1.o: No such file or directory"
            ),
            Some(ToolchainGap::LibcDevFilesMissing {
                linker: safe("cc"),
                missing: safe("Scrt1.o")
            })
        );
        assert_eq!(
            ToolchainGap::classify(
                "error: linking with `cc` failed: exit status: 1\n  = note: \"cc\" \"-L\" \"/r/x86_64-unknown-linux-musl/lib\"\n  = note: a.o: undefined reference to `fopen64'"
            ),
            Some(ToolchainGap::CCompilerTargetsOther {
                symbol: safe("fopen64")
            })
        );
    }

    /// The remedy shown must be able to clear the gap: the platform's C
    /// toolchain does not provide a linker the user configured by name.
    #[test]
    fn a_tool_the_c_toolchain_does_not_provide_is_named_in_the_remedy() {
        let gap = ToolchainGap::LinkerMissing {
            linker: safe("clang"),
        };
        let detail = gap.detail(DEBIAN);
        assert!(detail.contains("Install `clang`"), "{detail}");
        assert!(!detail.contains("apt install"), "{detail}");
    }

    #[test]
    fn os_release_names_the_family_from_id_then_id_like() {
        assert_eq!(
            LinuxFamily::from_os_release("NAME=x\nID=ubuntu\nID_LIKE=debian\n"),
            Some(LinuxFamily::Debian)
        );
        assert_eq!(
            LinuxFamily::from_os_release("ID=nobara\nID_LIKE=\"rhel fedora\"\n"),
            Some(LinuxFamily::Fedora)
        );
        assert_eq!(LinuxFamily::from_os_release("ID=gentoo\n"), None);
        assert_eq!(HostPlatform::Linux(None).c_toolchain_commands().len(), 5);
    }

    #[test]
    fn the_probe_reports_a_gap_only_when_nothing_could_provide_the_linker() {
        let facts = HostFacts {
            platform: DEBIAN,
            host_triple: Some("x86_64-unknown-linux-gnu"),
            linker_override: false,
            cc_on_path: false,
            apple_tools: None,
            msvc_env: false,
            vs_installer: false,
        };
        assert!(matches!(judge(facts), Verdict::Gap(_)));
        assert_eq!(
            judge(HostFacts {
                linker_override: true,
                ..facts
            }),
            Verdict::Undetermined
        );
        let windows = HostFacts {
            platform: HostPlatform::Windows,
            host_triple: Some("x86_64-pc-windows-gnu"),
            ..facts
        };
        assert_eq!(judge(windows), Verdict::Undetermined);
    }

    /// Every command shown here is the one `install.sh` shows for that family.
    #[test]
    fn the_commands_agree_with_install_sh() {
        let script = include_str!("../../../install.sh");
        let families = LinuxFamily::ALL
            .iter()
            .map(|f| (f.name(), f.c_toolchain_command(), f.curl_command()))
            .chain([
                (
                    "macos",
                    text::host_toolchain_install_macos(),
                    text::host_curl_install_macos(),
                ),
                (
                    "freebsd",
                    text::host_toolchain_install_freebsd(),
                    text::host_curl_install_freebsd(),
                ),
            ]);
        for (family, c_toolchain, curl) in families {
            for (kind, command) in [("c-toolchain", c_toolchain), ("curl", curl)] {
                let row = format!("{kind}:{family}) PREREQ_CMD='{command}' ;;");
                assert!(script.contains(&row), "install.sh has no row `{row}`");
            }
        }
    }
}
