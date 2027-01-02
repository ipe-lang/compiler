//! The `.md` message catalog — the single source of the CLI's user-facing messages.
//!
//! `text/messages.md` holds every message as a `## <key>` section whose body is
//! the message; `{name}` marks a value filled in when it is shown. Rust never
//! spells a message: it calls the function declared for the key below, whose
//! parameters are exactly the message's placeholders, so a call site supplies
//! the values the text interpolates and nothing else. Each declaration resolves
//! its text at build time and asserts, in a `const`, that its section exists
//! once with exactly its placeholders, so a drifted catalog fails the build; the
//! catalog tests add that every section has a declaration. Edit the `.md`, never
//! a Rust string.
//!
//! A CLI error carries its text as a [`Message`], which only this module builds
//! (through the functions under [`msg`]), so an error spelled as a Rust literal
//! is a type error. A message with placeholders is returned only as a
//! [`Message`], never as a bare `String`, so every filled text a caller holds
//! has passed both the per-value and the whole-text sanitising. Every
//! placeholder value is sanitised on its own and written inline, so a line
//! break inside it is indented as a continuation and cannot open a line the
//! message never wrote; only a [`TerminalBlock`] places lines at column 0. A
//! placeholder whose value is untrusted — raw user input, fetched content, a
//! child process's output — is also declared `&TerminalSafe`, so the value is
//! sanitised where it is parsed.

use std::borrow::Cow;
use std::fmt::{self, Write as _};
use std::ops::Deref;

/// A user-facing message: a catalog text, or an already-rendered error relayed
/// verbatim.
///
/// Only this module constructs one, so a message cannot be spelled as a Rust
/// literal at a use site. Its text is terminal-safe by construction: a filled
/// or relayed text passes [`TerminalSafe::sanitize`], so no placeholder value
/// (trusted by declaration or not) can carry an escape sequence or a control
/// byte other than `\n` and `\t` into it.
///
/// [`TerminalSafe::sanitize`]: crate::style::TerminalSafe::sanitize
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message(Cow<'static, str>);

impl Message {
    /// A catalog text without placeholders.
    const fn fixed(text: &'static str) -> Self {
        Self(Cow::Borrowed(text))
    }

    /// A filled or relayed text, with escapes and stray control bytes stripped.
    ///
    /// [`fill`] already sanitised each value at its boundary; this whole-text
    /// pass is the second, independent gate.
    fn filled(text: &str) -> Self {
        Self(Cow::Owned(
            crate::style::TerminalSafe::sanitize(text)
                .as_str()
                .to_owned(),
        ))
    }

    /// Relay a typed refusal whose own `Display` is its user-facing text.
    ///
    /// Only a [`Relayable`] type qualifies: a closed set of typed refusals and
    /// diagnostics whose text is built from trusted parts, and whose untrusted
    /// parts (a dependency name, a file label) are [`TerminalSafe`] from the
    /// moment the refusal is built, so an arbitrary string (and the untrusted
    /// bytes it may carry) cannot become a message. The whole-text pass here
    /// is the second, independent gate.
    ///
    /// [`TerminalSafe`]: crate::style::TerminalSafe
    #[must_use]
    pub fn relay(rendered: &impl Relayable) -> Self {
        let mut text = String::new();
        // A `Display` that errs leaves what it wrote so far; relaying it is
        // better than aborting the error path.
        let _ = write!(text, "{rendered}");
        Self::filled(&text)
    }

    /// Join catalog messages into one, one message per line.
    #[must_use]
    pub fn lines(lines: impl IntoIterator<Item = Self>) -> Self {
        let mut joined = String::new();
        for (index, line) in lines.into_iter().enumerate() {
            if index > 0 {
                joined.push('\n');
            }
            joined.push_str(&line.0);
        }
        Self(Cow::Owned(joined))
    }

    /// The message text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Seals [`Relayable`] so only this module can extend its allowlist.
mod sealed {
    /// The sealing supertrait of [`super::Relayable`].
    pub trait Sealed {}
}

/// A typed refusal or diagnostic that [`Message::relay`] may carry verbatim.
///
/// Sealed: the allowlist below is closed, so relaying a raw string (and any
/// untrusted bytes in it) is a type error.
pub trait Relayable: fmt::Display + sealed::Sealed {}

/// Admit each listed type to [`Relayable`].
macro_rules! relayable {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl sealed::Sealed for $ty {}
            impl Relayable for $ty {}
        )+
    };
}

relayable!(
    crate::build_plan::Refusal,
    crate::delivery::DeliveryError,
    crate::pack::mobile::MobileRefusal,
    crate::bundle_www::BundleError,
    crate::pack::desktop::DesktopRefusal,
    crate::driver::ClientDesktopRefusal,
    crate::ffi::WrapperRefusal,
    crate::ffi::StageRefusal,
    crate::wrapper_manifest::ManifestRefusal,
    crate::ffi::BuildScriptsBanner,
    ipe_watch::ScopeError,
    ipe_docs::argv::NonUtf8Argument,
    ipe_lint::ConfigError,
    ipe_sandbox::run_jail::RunJailDefect,
    ipe_sandbox::run_jail::FloorRefusal,
    ipe_ffi::diag::Diagnostic,
    ipe_ffi::diag::WireDefect,
    ipe_backend_rust::FrameListRefused,
);

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Deref for Message {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for Message {
    fn eq(&self, other: &str) -> bool {
        *self.0 == *other
    }
}

impl PartialEq<&str> for Message {
    fn eq(&self, other: &&str) -> bool {
        *self.0 == **other
    }
}

impl PartialEq<String> for Message {
    fn eq(&self, other: &String) -> bool {
        *self.0 == **other
    }
}

impl From<Message> for String {
    fn from(message: Message) -> Self {
        message.0.into_owned()
    }
}

/// The message catalog.
pub const CATALOG: &str = include_str!("../text/messages.md");

/// One catalog section: its key and its body.
type Section = (&'static str, &'static str);

/// How many `## <key>` sections the catalog defines.
const SECTION_COUNT: usize = count_sections(CATALOG);

/// Every catalog section in catalog order, parsed once at build time.
static SECTIONS: [Section; SECTION_COUNT] = index_sections(CATALOG);

/// The text of the catalog's `## <key>` section, checked against its declaration.
///
/// The text is the section's body without its blank edge lines, running to the
/// next `#` or `##` heading. It is empty unless the declaration of `key` with
/// parameters `params` agrees with the catalog: the catalog defines `key`
/// exactly once, with a non-empty body whose placeholders are exactly `params`.
/// Every declared message resolves its text through this in a `const` and
/// asserts the text is non-empty, so the build refuses a renamed or deleted
/// section, a duplicated one, or a renamed placeholder.
#[must_use]
pub const fn checked_section(key: &str, params: &[&str]) -> &'static str {
    checked_section_in(&SECTIONS, key, params)
}

/// [`checked_section`] over the parsed sections `sections`.
const fn checked_section_in(sections: &[Section], key: &str, params: &[&str]) -> &'static str {
    let mut found: Option<&'static str> = None;
    let mut rest = sections;
    while let [(section_key, body), tail @ ..] = rest {
        if bytes_eq(section_key.as_bytes(), key.as_bytes()) {
            if found.is_some() {
                return "";
            }
            found = Some(*body);
        }
        rest = tail;
    }
    if let Some(body) = found
        && !body.is_empty()
        && every_placeholder_is_a_param(body.as_bytes(), params)
        && every_param_is_a_placeholder(body.as_bytes(), params)
    {
        return body;
    }
    ""
}

/// How many `## <key>` headings the catalog text `catalog` carries.
const fn count_sections(catalog: &str) -> usize {
    let mut count: usize = 0;
    let mut rest = catalog.as_bytes();
    while let [byte, tail @ ..] = rest {
        if *byte == b'\n' && strip_prefix(tail, b"## ").is_some() {
            count = count.saturating_add(1);
        }
        rest = tail;
    }
    count
}

/// The `N` sections of the catalog text `catalog`, in order.
///
/// `N` is [`count_sections`] of the same text; evaluated only in a `const`, so a
/// disagreement is a build error, never a runtime one.
#[allow(clippy::indexing_slicing)] // const-evaluated only: an index past `N` fails the build
const fn index_sections<const N: usize>(catalog: &'static str) -> [Section; N] {
    let mut sections: [Section; N] = [("", ""); N];
    let mut filled: usize = 0;
    let mut rest = catalog.as_bytes();
    while let [byte, tail @ ..] = rest {
        if *byte == b'\n'
            && let Some(heading) = strip_prefix(tail, b"## ")
        {
            sections[filled] = section_at(heading);
            filled = filled.saturating_add(1);
        }
        rest = tail;
    }
    sections
}

/// The key and body of the section whose heading text (past `## `) opens `heading`.
///
/// The key is the rest of the heading line; the body runs from the next line to
/// the next `#` or `##` heading, without its blank edge lines.
const fn section_at(heading: &'static [u8]) -> Section {
    let mut key_len: usize = 0;
    let mut rest = heading;
    while let [byte, tail @ ..] = rest {
        if *byte == b'\n' {
            break;
        }
        key_len = key_len.saturating_add(1);
        rest = tail;
    }
    let Some((key, after_key)) = heading.split_at_checked(key_len) else {
        return ("", "");
    };
    let body = trim_newlines(until_heading(after_key));
    match (core::str::from_utf8(key), core::str::from_utf8(body)) {
        (Ok(key), Ok(body)) => (key, body),
        _ => ("", ""),
    }
}

/// `hay` past `prefix`, or `None` when `hay` does not start with `prefix`.
const fn strip_prefix<'a>(mut hay: &'a [u8], mut prefix: &[u8]) -> Option<&'a [u8]> {
    loop {
        match (hay, prefix) {
            (_, []) => return Some(hay),
            ([h, hay_tail @ ..], [p, prefix_tail @ ..]) if *h == *p => {
                hay = hay_tail;
                prefix = prefix_tail;
            }
            _ => return None,
        }
    }
}

/// Whether `a` and `b` hold the same bytes.
pub(crate) const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && strip_prefix(a, b).is_some()
}

/// `body` up to (not including) its first `\n# ` or `\n## ` heading line.
const fn until_heading(body: &[u8]) -> &[u8] {
    let mut len: usize = 0;
    let mut rest = body;
    while let [byte, tail @ ..] = rest {
        if *byte == b'\n'
            && (strip_prefix(tail, b"# ").is_some() || strip_prefix(tail, b"## ").is_some())
        {
            break;
        }
        len = len.saturating_add(1);
        rest = tail;
    }
    let Some((head, _)) = body.split_at_checked(len) else {
        return body;
    };
    head
}

/// `bytes` without its leading and trailing newlines.
const fn trim_newlines(mut bytes: &[u8]) -> &[u8] {
    while let [b'\n', tail @ ..] = bytes {
        bytes = tail;
    }
    while let [init @ .., b'\n'] = bytes {
        bytes = init;
    }
    bytes
}

/// The placeholder name opening `after_brace` (the bytes after a `{`).
///
/// A placeholder name is lowercase letters, digits, and `_`, starting with a
/// letter; empty when the text up to the next `}` is not one.
const fn placeholder_name(after_brace: &[u8]) -> &[u8] {
    let mut len: usize = 0;
    let mut rest = after_brace;
    while let [c, tail @ ..] = rest {
        if *c == b'}' {
            let Some((name, _)) = after_brace.split_at_checked(len) else {
                return b"";
            };
            return name;
        }
        let allowed = c.is_ascii_lowercase() || (len > 0 && (c.is_ascii_digit() || *c == b'_'));
        if !allowed {
            return b"";
        }
        len = len.saturating_add(1);
        rest = tail;
    }
    b""
}

/// Whether every placeholder `body` interpolates is one of `params`.
const fn every_placeholder_is_a_param(body: &[u8], params: &[&str]) -> bool {
    let mut rest = body;
    while let [c, tail @ ..] = rest {
        if *c == b'{' {
            let name = placeholder_name(tail);
            if !name.is_empty() && !names_contain(params, name) {
                return false;
            }
        }
        rest = tail;
    }
    true
}

/// Whether every one of `params` appears in `body` as a `{param}` placeholder.
const fn every_param_is_a_placeholder(body: &[u8], params: &[&str]) -> bool {
    let mut rest = params;
    while let [param, tail @ ..] = rest {
        if !has_placeholder(body, param.as_bytes()) {
            return false;
        }
        rest = tail;
    }
    true
}

/// Whether `names` holds `name`.
const fn names_contain(names: &[&str], name: &[u8]) -> bool {
    let mut rest = names;
    while let [candidate, tail @ ..] = rest {
        if bytes_eq(candidate.as_bytes(), name) {
            return true;
        }
        rest = tail;
    }
    false
}

/// Whether `body` contains `{name}`.
const fn has_placeholder(body: &[u8], name: &[u8]) -> bool {
    let mut rest = body;
    while let [_, tail @ ..] = rest {
        if let Some(after_open) = strip_prefix(rest, b"{")
            && let Some(after_name) = strip_prefix(after_open, name)
            && strip_prefix(after_name, b"}").is_some()
        {
            return true;
        }
        rest = tail;
    }
    false
}

/// A value a catalog placeholder takes, and the role that fixes how it is written.
///
/// Every value is inline except a [`TerminalBlock`]: it is sanitised on its
/// own and each line after its first is indented by the continuation indent,
/// so a line break inside it cannot open a line the message never wrote. Only
/// a [`TerminalBlock`] places lines at column 0, and only its constructor
/// decides where they break.
pub trait Placeholder {
    /// Append the value to `out` in its role's terminal-safe form.
    fn place(&self, out: &mut String);
}

/// Append `value` inline: sanitised, with continuation lines indented.
fn place_inline(value: &(impl fmt::Display + ?Sized), out: &mut String) {
    let mut shown = String::new();
    // A `Display` that errs leaves what it wrote so far; the message is
    // still filled rather than aborted.
    let _ = write!(shown, "{value}");
    let _ = write!(out, "{}", crate::style::TerminalSafe::sanitize(&shown));
}

impl Placeholder for &(dyn fmt::Display + '_) {
    fn place(&self, out: &mut String) {
        place_inline(*self, out);
    }
}

impl Placeholder for &crate::style::TerminalSafe {
    fn place(&self, out: &mut String) {
        place_inline(*self, out);
    }
}

impl Placeholder for &crate::package_name::PackageName {
    fn place(&self, out: &mut String) {
        place_inline(*self, out);
    }
}

impl Placeholder for &Message {
    fn place(&self, out: &mut String) {
        place_inline(*self, out);
    }
}

impl Placeholder for &TerminalBlock {
    fn place(&self, out: &mut String) {
        out.push_str(&self.0);
    }
}

/// Lines a message shows at column 0, such as a list of files.
///
/// Only [`TerminalBlock::lines`] builds one, and it alone puts a line break
/// between the lines it is given. Each line is sanitised and written inline,
/// so a line break carried inside a line's own value is indented as a
/// continuation and cannot start a line of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalBlock(String);

impl TerminalBlock {
    /// One block line per item, each sanitised and kept to its own line.
    #[must_use]
    pub fn lines<I>(lines: I) -> Self
    where
        I: IntoIterator,
        I::Item: fmt::Display,
    {
        let mut out = String::new();
        let mut first = true;
        for line in lines {
            if !first {
                out.push('\n');
            }
            first = false;
            place_inline(&line, &mut out);
        }
        Self(out)
    }
}

/// Fill `template`'s `{name}` placeholders from `args`.
///
/// Each value is written by its [`Placeholder`] role: sanitised on its own,
/// so an escape sequence a value opens (an unterminated OSC, say) ends at the
/// value's boundary and cannot swallow the catalog text after it, and inline
/// unless it is a [`TerminalBlock`]. Brace text that names no argument is kept
/// as written.
#[must_use]
pub fn fill(template: &str, args: &[(&str, &dyn Placeholder)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(rest.get(..open).unwrap_or(""));
        let from_brace = rest.get(open..).unwrap_or("");
        let after = from_brace.get(1..).unwrap_or("");
        let filled = after.find('}').and_then(|close| {
            let name = after.get(..close)?;
            let (_, value) = args.iter().find(|(arg, _)| *arg == name)?;
            Some((close, *value))
        });
        let Some((close, value)) = filled else {
            out.push('{');
            rest = after;
            continue;
        };
        value.place(&mut out);
        rest = after.get(close.saturating_add(1)..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// A message parameter as the `&dyn Placeholder` that [`fill`] takes.
const fn shown(value: &dyn Placeholder) -> &dyn Placeholder {
    value
}

/// The Rust type of a message parameter: `&dyn Display` unless declared.
macro_rules! param_ty {
    () => { &dyn ::std::fmt::Display };
    ($ty:ty) => { $ty };
}

/// Declare one catalog message as a function.
///
/// A message without placeholders is its `&'static str` text; one with
/// placeholders takes one value per placeholder and returns the filled text as
/// a [`Message`], so a filled text exists only in its sanitised form.
/// Either way the text is a `const` resolved by [`checked_section`] at build
/// time, and a `const` assertion that it is non-empty pins the declaration to
/// its section: the build fails when the section is missing, repeated, or
/// empty, or when its placeholders differ from the declared parameters. No
/// lookup runs when the message is shown.
macro_rules! message_fn {
    ($(#[$meta:meta])* $name:ident = $key:literal) => {
        $(#[$meta])*
        #[must_use]
        pub const fn $name() -> &'static str {
            const TEXT: &str = checked_section($key, &[]);
            // IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if this declaration drifts from its `text/messages.md` section, the catalog SEAL [ledger #boundary]
            const _: () = assert!(
                !TEXT.is_empty(),
                concat!("message `", $key, "` disagrees with text/messages.md")
            );
            TEXT
        }
    };
    ($(#[$meta:meta])* $name:ident($($param:ident $(: $pty:ty)?),+) = $key:literal) => {
        $(#[$meta])*
        #[must_use]
        pub fn $name($($param: param_ty!($($pty)?)),+) -> Message {
            const TEXT: &str = checked_section($key, &[$(stringify!($param)),+]);
            // IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if this declaration drifts from its `text/messages.md` section, the catalog SEAL [ledger #boundary]
            const _: () = assert!(
                !TEXT.is_empty(),
                concat!("message `", $key, "` disagrees with text/messages.md")
            );
            Message::filled(&fill(TEXT, &[$((stringify!($param), shown(&$param))),+]))
        }
    };
}

/// Declare one catalog message as a [`Message`] function beside its text function.
macro_rules! message_value_fn {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[must_use]
        pub const fn $name() -> Message {
            Message::fixed(super::$name())
        }
    };
    ($(#[$meta:meta])* $name:ident($($param:ident $(: $pty:ty)?),+)) => {
        $(#[$meta])*
        #[must_use]
        pub fn $name($($param: param_ty!($($pty)?)),+) -> Message {
            super::$name($($param),+)
        }
    };
}

/// Declare the catalog's messages.
///
/// Each gets a text function, its [`Message`] twin under [`msg`], and a
/// [`DECLARED`] entry.
macro_rules! messages {
    ($($(#[$meta:meta])* $name:ident $(($($param:ident $(: $pty:ty)?),+))? = $key:literal;)*) => {
        $(message_fn!($(#[$meta])* $name $(($($param $(: $pty)?),+))? = $key);)*

        /// Every catalog message as a [`Message`], the only way to build one.
        pub mod msg {
            use super::Message;

            $(message_value_fn!($(#[$meta])* $name $(($($param $(: $pty)?),+))?);)*
        }

        /// Every declared message: its catalog key and its placeholders.
        pub const DECLARED: &[(&str, &[&str])] = &[$(($key, &[$($(stringify!($param)),+)?])),*];
    };
}

messages! {
    /// The C toolchain install command on debian.
    host_toolchain_install_debian = "host-toolchain-install-debian";
    /// The `curl` install command on debian.
    host_curl_install_debian = "host-curl-install-debian";
    /// The C toolchain install command on fedora.
    host_toolchain_install_fedora = "host-toolchain-install-fedora";
    /// The `curl` install command on fedora.
    host_curl_install_fedora = "host-curl-install-fedora";
    /// The C toolchain install command on arch.
    host_toolchain_install_arch = "host-toolchain-install-arch";
    /// The `curl` install command on arch.
    host_curl_install_arch = "host-curl-install-arch";
    /// The C toolchain install command on alpine.
    host_toolchain_install_alpine = "host-toolchain-install-alpine";
    /// The `curl` install command on alpine.
    host_curl_install_alpine = "host-curl-install-alpine";
    /// The C toolchain install command on suse.
    host_toolchain_install_suse = "host-toolchain-install-suse";
    /// The `curl` install command on suse.
    host_curl_install_suse = "host-curl-install-suse";
    /// The C toolchain install command on macos.
    host_toolchain_install_macos = "host-toolchain-install-macos";
    /// The `curl` install command on macos.
    host_curl_install_macos = "host-curl-install-macos";
    /// The C toolchain install command on freebsd.
    host_toolchain_install_freebsd = "host-toolchain-install-freebsd";
    /// The `curl` install command on freebsd.
    host_curl_install_freebsd = "host-curl-install-freebsd";
    /// The linker `rustc` calls is not installed.
    host_toolchain_linker_missing(linker: &crate::style::TerminalSafe) = "host-toolchain-linker-missing";
    /// The Xcode Command Line Tools are missing.
    host_toolchain_apple_missing = "host-toolchain-apple-missing";
    /// The MSVC linker is missing.
    host_toolchain_msvc_missing = "host-toolchain-msvc-missing";
    /// The C library development files are missing.
    host_toolchain_libc_dev_missing(linker: &crate::style::TerminalSafe, missing: &crate::style::TerminalSafe) = "host-toolchain-libc-dev-missing";
    /// A build script's C compiler is missing.
    host_toolchain_cc_missing(tool: &crate::style::TerminalSafe) = "host-toolchain-cc-missing";
    /// glibc-compiled C code linked for musl.
    host_toolchain_glibc_c_code(symbol: &crate::style::TerminalSafe) = "host-toolchain-glibc-c-code";
    /// The heading over the C toolchain install commands.
    host_toolchain_install_intro = "host-toolchain-install-intro";
    /// The remedy where no install command is known.
    host_toolchain_install_generic = "host-toolchain-install-generic";
    /// The remedy for a tool the C toolchain does not provide.
    host_toolchain_install_tool(tool: &crate::style::TerminalSafe) = "host-toolchain-install-tool";
    /// The MSVC Build Tools remedy.
    host_toolchain_msvc_remedy = "host-toolchain-msvc-remedy";
    /// The musl C compiler remedy.
    host_toolchain_musl_remedy = "host-toolchain-musl-remedy";
    /// The heading over what a new project still needs to build.
    init_before_first_build = "init-before-first-build";
    /// A command's refusal, behind the `ipe <command>:` prefix.
    command_refusal(command, reason) = "command-refusal";
    /// A command was given a flag it does not recognise.
    unknown_flag(command, flag) = "unknown-flag";
    /// A parent command was given a subcommand it does not recognise.
    unknown_subcommand(command, sub, expected) = "unknown-subcommand";
    /// A command was given a positional it does not take.
    unexpected_argument(command, arg) = "unexpected-argument";
    /// A single-valued flag was given twice.
    flag_repeated(command, flag) = "flag-repeated";
    /// `--plain` and `--json` were both given.
    plain_json_exclusive(command) = "plain-json-exclusive";
    /// A value-taking flag ended the command line.
    flag_needs_value(command, flag) = "flag-needs-value";
    /// A `--target` value outside the vocabulary.
    unsupported_target(target, supported) = "unsupported-target";
    /// `--static` / `--allocator` with a wasm `--target`.
    static_flags_with_wasm(target) = "static-flags-with-wasm";
    /// `--cfree` with a wasm `--target`.
    cfree_with_wasm(target) = "cfree-with-wasm";
    /// `--emit-ir` with `--out`.
    emit_ir_with_out = "emit-ir-with-out";
    /// `--emit-ir` with `--static`.
    emit_ir_with_static = "emit-ir-with-static";
    /// `--emit-ir` with `--target`.
    emit_ir_with_target = "emit-ir-with-target";
    /// `--emit-ir` with `--allocator`.
    emit_ir_with_allocator = "emit-ir-with-allocator";
    /// `--emit-ir` with `--cfree`.
    emit_ir_with_cfree = "emit-ir-with-cfree";
    /// `ipe dev run --target wasm`, which has no native artifact.
    run_wasm_target = "run-wasm-target";
    /// `ipe dev run --target wasi` with a native-only flag.
    run_wasi_native_flags = "run-wasi-native-flags";
    /// `ipe release eject` without `--out`.
    eject_out_required = "eject-out-required";
    /// `ipe release build --target wasi`.
    release_no_wasi = "release-no-wasi";
    /// `ipe release build --embed --bundle`.
    release_embed_bundle_exclusive = "release-embed-bundle-exclusive";
    /// `--port 0`.
    port_zero(command) = "port-zero";
    /// A non-numeric `--port`.
    port_invalid(command, value) = "port-invalid";
    /// `ipe check types --fix` found every backup slot taken.
    fix_backups_full(file, dir, slots) = "fix-backups-full";
    /// One entry `ipe check types --fix` could not fix, among several.
    fix_entry_failed(error) = "fix-entry-failed";
    /// `ipe check types --fix` left more than one entry unfixed.
    fix_entries_failed(count) = "fix-entries-failed";
    /// `ipe lsp` given any arguments.
    lsp_takes_no_arguments = "lsp-takes-no-arguments";
    /// `ipe check lint` given more than one path.
    lint_single_path = "lint-single-path";
    /// `ipe package audit --advisory-db` with `--no-advisory-db`.
    audit_advisory_db_exclusive = "audit-advisory-db-exclusive";
    /// `ipe package audit` given more than one path.
    audit_single_path = "audit-single-path";
    /// `ipe package audit` given a repeated output-format flag.
    audit_format_repeated = "audit-format-repeated";
    /// `ipe doc --type` with `--check-examples` or `--list`.
    doc_type_exclusive = "doc-type-exclusive";
    /// `ipe doc --type` given an unexpected positional.
    doc_type_unexpected_positional = "doc-type-unexpected-positional";
    /// `ipe doc serve --port` without a value.
    doc_serve_port_needs_number = "doc-serve-port-needs-number";
    /// `ipe doc <key>` given more than one key.
    doc_single_key = "doc-single-key";
    /// `ipe doc <key>` given a query as several unquoted words.
    doc_quote_query(query) = "doc-quote-query";
    /// `ipe doc` given more than one path.
    doc_single_path = "doc-single-path";
    /// `ipe add`'s inspector binary is missing.
    ffi_inspector_not_found = "ffi-inspector-not-found";
    /// `ipe add` cannot make a safe scratch directory without an absolute `HOME`.
    ffi_add_home_not_absolute = "ffi-add-home-not-absolute";
    /// `ipe add` has no bubblewrap isolation available.
    ffi_no_bubblewrap = "ffi-no-bubblewrap";
    /// `ipe add`'s inspector payload was empty.
    ffi_add_no_payload = "ffi-add-no-payload";
    /// A confirmation prompt was declined.
    install_aborted = "install-aborted";
    /// Bare `ipe rust`.
    rust_usage = "rust-usage";
    /// `ipe rust add` misuse.
    rust_add_usage = "rust-add-usage";
    /// `ipe rust add`'s confirmation prompt was declined.
    rust_add_aborted = "rust-add-aborted";
    /// `ipe rust remove` misuse.
    rust_remove_usage = "rust-remove-usage";
    /// `ipe rust install` misuse.
    rust_install_usage = "rust-install-usage";
    /// `ipe rust install` found no `rustDependencies` or `wrapper` to install.
    rust_install_no_manifest = "rust-install-no-manifest";
    /// An `ipe.toml` beside `package.ipe` declares a `rust` table.
    rust_ffi_in_ipe_toml(path) = "rust-ffi-in-ipe-toml";
    /// An `ipe.toml` beside `package.ipe` is not valid TOML.
    rust_ffi_ipe_toml_unparseable(path, reason) = "rust-ffi-ipe-toml-unparseable";
    /// `ipe rust add` or `ipe rust remove` ran outside a project with a `package.ipe`.
    rust_ffi_no_manifest = "rust-ffi-no-manifest";
    /// The FFI cache holds a crate `package.ipe` does not declare.
    ffi_cache_crate_undeclared(slug, cache) = "ffi-cache-crate-undeclared";
    /// `ipe add`/`ipe remove` outside a package.
    /// `ipe package publish` given more than one path.
    publish_single_path = "publish-single-path";
    /// `ipe diff` misuse.
    diff_usage = "diff-usage";
    /// `ipe init --shape` without its value.
    init_shape_needs_value = "init-shape-needs-value";
    /// A directory carries a legacy `ipe.toml` but no `package.ipe`.
    legacy_toml_hint = "legacy-toml-hint";
    /// The entry module was not found in the source map (an internal invariant).
    internal_entry_not_in_source_map = "internal-entry-not-in-source-map";
    /// A module in topo order was not found in the source map (an internal invariant).
    internal_module_not_in_source_map = "internal-module-not-in-source-map";
    /// A library package (only `exposedModules`) has no runnable entry.
    library_package_no_entry = "library-package-no-entry";
    /// `ipe check capabilities` named a file that is not one of the project's entries.
    capabilities_not_an_entry(arg, entries) = "capabilities-not-an-entry";
    /// `ipe check capabilities` names the built program a frame list applies to.
    capabilities_frame_program(name, file) = "capabilities-frame-program";
    /// `ipe check capabilities` names an analysed program a frame list does not apply to.
    capabilities_frame_not_applicable(name, file) = "capabilities-frame-not-applicable";
    /// A `--debugger` build under the vendored emit model.
    debugger_needs_runtime_dep = "debugger-needs-runtime-dep";
    /// A packager could not find a `package.ipe` from the given root.
    pkg_not_found_in_dir = "pkg-not-found-in-dir";
    /// Bare `ipe package`.
    package_usage = "package-usage";
    /// `ipe package validate-entry` without its entry-file path.
    package_validate_entry_usage = "package-validate-entry-usage";
    /// `ipe package audit-entry` given more than one path.
    package_audit_entry_single_path = "package-audit-entry-single-path";
    /// `ipe package audit-entry` without its entry-file path.
    package_audit_entry_usage = "package-audit-entry-usage";
    /// Capability inference found no package module to analyse.
    package_capability_inference_no_module = "package-capability-inference-no-module";
    /// `package.ipe` with no `name` field.
    package_manifest_name_required = "package-manifest-name-required";
    /// `package.ipe`'s source root does not exist.
    package_manifest_src_root_missing = "package-manifest-src-root-missing";
    /// `package.ipe` spells `sourceRoot`, which a project root no longer honours.
    package_manifest_source_root_removed = "package-manifest-source-root-removed";
    /// `package.ipe` with no top-level `package` binding.
    package_manifest_no_package_binding = "package-manifest-no-package-binding";
    /// `ipe add`/`ipe remove` found no top-level `package` binding to edit.
    package_manifest_no_package_binding_edit = "package-manifest-no-package-binding-edit";
    /// `ipe add`/`ipe remove` found a non-record `package` value.
    package_manifest_package_not_record = "package-manifest-package-not-record";
    /// A manifest writer found a non-list dependency field.
    package_manifest_deps_not_list(field, verb) = "package-manifest-deps-not-list";
    /// `ipe add` could not locate the `package` record's closing brace.
    package_manifest_deps_brace_not_found = "package-manifest-deps-brace-not-found";
    /// `ipe add` found the `package` record's closing brace out of range.
    package_manifest_deps_brace_out_of_range = "package-manifest-deps-brace-out-of-range";
    /// `ipe add`/`ipe remove` found `package.ipe` changed after reading it.
    package_manifest_changed = "package-manifest-changed";
    /// `ipe check format --stdin` with a path.
    format_stdin_and_path = "format-stdin-and-path";
    /// `ipe check format --stdin` with a data form.
    format_data_form_with_stdin = "format-data-form-with-stdin";
    /// A `check` verb given `--fix` and a data form.
    fix_with_format(command) = "fix-with-format";
    /// A `check` verb given `--yes` without `--fix`.
    yes_needs_fix(command) = "yes-needs-fix";
    /// `ipe check capabilities --fix`.
    capabilities_fix_refused = "capabilities-fix-refused";
    /// `ipe check docs --fix`.
    docs_fix_refused = "docs-fix-refused";
    /// Bare `ipe check`.
    check_needs_subcommand = "check-needs-subcommand";
    /// A bare delivery word that also names a path on disk.
    delivery_word_shadows_path(word) = "delivery-word-shadows-path";
    /// The label over a command group's verb list.
    verbs_label = "verbs-label";
    /// The heading of a help page's argument list.
    help_arguments_label = "help-arguments-label";
    /// The heading of a help page's subcommand list.
    help_subcommands_label = "help-subcommands-label";
    /// The heading of a help page's notes list.
    help_notes_label = "help-notes-label";
    /// The heading of a help page's option list.
    help_options_label = "help-options-label";
    /// The heading of a help page's output-location note.
    help_output_label = "help-output-label";
    /// An allocator name outside the closed set.
    unknown_allocator(allocator) = "unknown-allocator";
    /// A triple that is not a supported static target.
    unknown_static_target(target, supported) = "unknown-static-target";
    /// `--target` without `--static`.
    target_requires_static(target) = "target-requires-static";
    /// A non-default allocator for a dynamic build.
    allocator_requires_static(allocator) = "allocator-requires-static";
    /// The talc allocator, not yet wired.
    talc_requires_arena_design = "talc-requires-arena-design";
    /// A webview app asked to build static.
    webview_static = "webview-static";
    /// The rustup target is not installed.
    target_not_installed(triple) = "target-not-installed";
    /// No musl-capable C compiler for the triple.
    musl_c_compiler_missing(triple, cc_env) = "musl-c-compiler-missing";
    /// `mimalloc` with `--cfree`.
    mimalloc_requires_c(allocator) = "mimalloc-requires-c";
    /// The libc allocator with `--cfree`.
    libc_allocator_requires_c(allocator) = "libc-allocator-requires-c";
    /// `--cfree`, not yet wired.
    cfree_not_yet_wired = "cfree-not-yet-wired";
    /// A malformed boolean request value.
    invalid_bool(source, value) = "invalid-bool";
    /// The CLI positional shape disagrees with `main`'s own shape.
    delivery_shape_mismatch(stated, pinned) = "delivery-shape-mismatch";
    /// The literal token `served` was written.
    delivery_served_not_a_word = "delivery-served-not-a-word";
    /// A runtime word was given for a non-web shape.
    delivery_runtime_on_non_web(shape) = "delivery-runtime-on-non-web";
    /// A host word was given for a non-web shape.
    delivery_host_on_non_web(shape, host) = "delivery-host-on-non-web";
    /// A mobile host was given for the served runtime.
    delivery_served_host_not_mobile(host) = "delivery-served-host-not-mobile";
    /// `--static` was requested for `web desktop` (a webview host).
    delivery_static_not_allowed_webview = "delivery-static-not-allowed-webview";
    /// `--static` was requested for a delivery with no static form.
    delivery_static_not_allowed(delivery) = "delivery-static-not-allowed";
    /// An unknown token appeared where a runtime or host was expected.
    delivery_unknown_token(got, runtime) = "delivery-unknown-token";
    /// A runtime or host token was given more than once.
    delivery_duplicate_token(kind, got) = "delivery-duplicate-token";
    /// A wasm compile target resolved without a `client` delivery.
    delivery_wasm_target_requires_client = "delivery-wasm-target-requires-client";
    /// A WASM triple was requested for the native engine.
    delivery_native_engine_refuses_wasm_triple(triple) = "delivery-native-engine-refuses-wasm-triple";
    /// A `web client` app asked for a non-browser triple.
    delivery_client_requires_browser_triple(triple) = "delivery-client-requires-browser-triple";
    /// A `web client` app asked for the WASI triple.
    delivery_client_refuses_wasi_triple = "delivery-client-refuses-wasi-triple";
    /// A musl static triple was requested for a webview-native delivery.
    delivery_webview_has_no_static_triple(delivery) = "delivery-webview-has-no-static-triple";
    /// A co-located WASI build was asked to carry a `client` delivery.
    delivery_wasi_refuses_client_delivery = "delivery-wasi-refuses-client-delivery";
    /// A retired word whose replacement is the `client` runtime was written.
    delivery_retired_client_word(got) = "delivery-retired-client-word";
    /// A retired word whose replacement is the served default was written.
    delivery_retired_served_word(got) = "delivery-retired-served-word";
    /// The `--target` flag, as a target refusal names its source.
    target_source_flag = "target-source-flag";
    /// The `IPE_TARGET` variable, as a target refusal names its source.
    target_source_env = "target-source-env";
    /// A release was handed a wasm compile target.
    delivery_release_wasm_target(source) = "delivery-release-wasm-target";
    /// An app-bundle delivery was handed a compile target.
    delivery_bundle_host_has_no_target(delivery, host, source) = "delivery-bundle-host-has-no-target";
    /// `ipe dev run` was handed a client app-bundle delivery.
    delivery_client_host_has_no_dev_run(delivery, host) = "delivery-client-host-has-no-dev-run";
    /// `ipe dev watch` was handed a `client` delivery, which has no server to restart.
    delivery_watch_serves_only(delivery) = "delivery-watch-serves-only";
    /// A co-located WASI build was asked for a non-`Direct` shape.
    delivery_wasi_requires_direct_shape(shape) = "delivery-wasi-requires-direct-shape";
    /// A co-located WASI engine was asked for a non-WASI triple.
    delivery_wasi_requires_wasi_triple(triple) = "delivery-wasi-requires-wasi-triple";
    /// A static-build request was refused.
    cli_static_refusal(refusal) = "cli-static-refusal";
    /// Neither `$XDG_CACHE_HOME` nor `$HOME` names an absolute directory.
    cli_cache_home_unknown = "cli-cache-home-unknown";
    /// A directory environment variable is set to a relative path.
    cli_env_dir_not_absolute(var) = "cli-env-dir-not-absolute";
    /// A switch environment variable is set to a value outside its spellings.
    cli_env_switch_not_recognised(var, got: &crate::style::TerminalSafe, admitted) = "cli-env-switch-not-recognised";
    /// The registry URL environment variable is set to a value that is not an `https://` base URL.
    cli_registry_url_not_https(var, reason) = "cli-registry-url-not-https";
    /// A named runtime directory is not a runtime crate root.
    cli_runtime_dir_invalid(path) = "cli-runtime-dir-invalid";
    /// The invalid runtime dir looks like the inner module directory.
    cli_runtime_dir_invalid_inner_hint = "cli-runtime-dir-invalid-inner-hint";
    /// No Ipê data directory could be resolved.
    cli_runtime_home_unknown = "cli-runtime-home-unknown";
    /// Bundling the embedded runtime source into an emitted project failed.
    cli_runtime_materialize_failed(detail) = "cli-runtime-materialize-failed";
    /// The resolved runtime crate declares a different version than the compiler.
    cli_runtime_version_mismatch(path, found, expected) = "cli-runtime-version-mismatch";
    /// A named runtime crate holds an entry the capture refuses.
    cli_runtime_tree_refused(root, entry, reason) = "cli-runtime-tree-refused";
    /// A runtime tree entry is a link.
    cli_runtime_tree_link = "cli-runtime-tree-link";
    /// A runtime tree entry is not a regular file or directory.
    cli_runtime_tree_not_regular = "cli-runtime-tree-not-regular";
    /// A runtime tree file has more than one hard link.
    cli_runtime_tree_hard_linked = "cli-runtime-tree-hard-linked";
    /// A runtime tree entry name or file is not UTF-8.
    cli_runtime_tree_not_utf8 = "cli-runtime-tree-not-utf8";
    /// A runtime tree entry cannot be opened or read.
    cli_runtime_tree_unreadable = "cli-runtime-tree-unreadable";
    /// A runtime tree entry vanished during the capture.
    cli_runtime_tree_absent = "cli-runtime-tree-absent";
    /// A runtime tree nests deeper than its ceiling.
    cli_runtime_tree_too_deep(limit) = "cli-runtime-tree-too-deep";
    /// A runtime tree holds more entries than its ceiling.
    cli_runtime_tree_too_many_entries(limit) = "cli-runtime-tree-too-many-entries";
    /// A runtime tree file is larger than its ceiling.
    cli_runtime_tree_file_too_large(limit) = "cli-runtime-tree-file-too-large";
    /// A runtime tree's files are larger together than their ceiling.
    cli_runtime_tree_too_large(limit) = "cli-runtime-tree-too-large";
    /// A named runtime crate declares no readable version.
    cli_runtime_version_unknown(path) = "cli-runtime-version-unknown";
    /// A release named a runtime crate other than the embedded one.
    cli_release_runtime_override(path) = "cli-release-runtime-override";
    /// The release runtime-override remedy on a surface without `--runtime`.
    cli_release_runtime_remedy_env_only = "cli-release-runtime-remedy-env-only";
    /// The release runtime-override remedy on a surface taking `--runtime`.
    cli_release_runtime_remedy_with_flag = "cli-release-runtime-remedy-with-flag";
    /// The runtime refusal remedy on a surface without `--runtime`.
    cli_runtime_remedy_env_only = "cli-runtime-remedy-env-only";
    /// The runtime refusal remedy on a surface taking `--runtime`.
    cli_runtime_remedy_with_flag = "cli-runtime-remedy-with-flag";
    /// The runtime a linked emit bundles, named in a feature-gap message.
    cli_runtime_embedded_copy = "cli-runtime-embedded-copy";
    /// `cargo` failed because the runtime lacks a feature the emitted project needs.
    cli_emitted_build_feature_missing(what, feature) = "cli-emitted-build-feature-missing";
    /// The runtime root/version context appended to a feature-gap message.
    cli_emitted_build_feature_context(root, version) = "cli-emitted-build-feature-context";
    /// The stale-runtime remediation hint appended to a feature-gap message.
    cli_emitted_build_stale_runtime_hint = "cli-emitted-build-stale-runtime-hint";
    /// `cargo` could not reach the registry while fetching crates.
    cli_cargo_fetch_failed(code, what) = "cli-cargo-fetch-failed";
    /// `cargo` could not reach the registry while fetching crates, with detail.
    cli_cargo_fetch_failed_detail(code, what, trimmed) = "cli-cargo-fetch-failed-detail";
    /// An error in the generated sources: a compiler bug.
    cli_build_bug_proven = "cli-build-bug-proven";
    /// A build failure no known cause explains: probably a compiler bug.
    cli_build_bug_probable = "cli-build-bug-probable";
    /// How to report a compiler bug met while building.
    cli_build_bug_report(url) = "cli-build-bug-report";
    /// How to report a build failure whose output `ipe` could not read.
    cli_build_bug_maybe_generated(url) = "cli-build-bug-maybe-generated";
    /// The explain page of a compiler bug met while building.
    cli_build_bug_explain(code) = "cli-build-bug-explain";
    /// The title a build-failure report link fills in.
    cli_build_bug_issue_title(what, codes) = "cli-build-bug-issue-title";
    /// The body a build-failure report link fills in.
    cli_build_bug_issue_body(version, os, arch, what, codes, cause) = "cli-build-bug-issue-body";
    /// A signal stopped the build.
    cli_build_killed(what) = "cli-build-killed";
    /// The build ran out of memory.
    cli_build_out_of_memory(what) = "cli-build-out-of-memory";
    /// The build found the disk full.
    cli_build_disk_full(what) = "cli-build-disk-full";
    /// The OS refused the build access to a file.
    cli_build_permission_denied(what) = "cli-build-permission-denied";
    /// The standard library of the build target is not installed.
    cli_build_rust_std_missing(what) = "cli-build-rust-std-missing";
    /// A third-party crate or native build step failed.
    cli_build_dependency_failed(what) = "cli-build-dependency-failed";
    /// `cargo` produced no output while failing to compile the emitted project.
    cli_cargo_compile_failed(code, what) = "cli-cargo-compile-failed";
    /// `cargo` failed to compile the emitted project, with detail.
    cli_cargo_compile_failed_detail(code, what, trimmed) = "cli-cargo-compile-failed-detail";
    /// The declared-vs-inferred capability mismatch headline.
    cli_capability_mismatch_header = "cli-capability-mismatch-header";
    /// The used-but-not-declared capability list line.
    cli_capability_mismatch_missing(list) = "cli-capability-mismatch-missing";
    /// The declared-but-not-used capability list line.
    cli_capability_mismatch_extra(list) = "cli-capability-mismatch-extra";
    /// A fetched package's content hash did not match the index's pinned hash.
    cli_hash_mismatch(package, expected, actual) = "cli-hash-mismatch";
    /// `ipe doc <query>` named no documentation entry.
    cli_doc_not_found(query) = "cli-doc-not-found";
    /// `ipe doc <query>` named no module, the query spelled as a module name.
    cli_doc_no_module(query) = "cli-doc-no-module";
    /// `ipe doc lint/<rule>` named a shipped lint rule, which no entry kind
    /// `ipe doc <query>` named a key `count` entries share.
    cli_doc_shared_key(query, count) = "cli-doc-shared-key";
    /// The header over the owners of a shared key.
    cli_doc_shared_header = "cli-doc-shared-header";
    /// The header over a doc-not-found suggestion list.
    cli_doc_suggestions_header = "cli-doc-suggestions-header";
    /// One numbered documentation entry of a doc-not-found list.
    cli_doc_suggestion_line(index, term, summary, kind) = "cli-doc-suggestion-line";
    /// The header over a doc-not-found list when nothing matched closely.
    cli_doc_nearest_header = "cli-doc-nearest-header";
    /// The note under a doc-not-found list the result ceiling cut.
    cli_doc_more_matches = "cli-doc-more-matches";
    /// `ipe explain <CODE>` was given a string that is not a taxonomy code.
    cli_unknown_code(input) = "cli-unknown-code";
    /// The first suggested code for an unknown-code error.
    cli_unknown_code_did_you_mean(first) = "cli-unknown-code-did-you-mean";
    /// The verify mode found the proposed version does not clear the required floor.
    cli_semver_rejected(required, floor, proposed) = "cli-semver-rejected";
    /// `ipe package publish` declined to proceed.
    cli_publish_refused(refusal) = "cli-publish-refused";
    /// A package's version cannot enter the package index.
    cli_version_refused(package, refusal) = "cli-version-refused";
    /// A command group was followed by a token that is not one of its verbs.
    cli_unknown_group_verb(group, attempted) = "cli-unknown-group-verb";
    /// The near-miss suggestion offered for an unknown group verb.
    cli_unknown_group_suggestion(group, sugg) = "cli-unknown-group-suggestion";
    /// A legacy verb name typed without the group it now lives under.
    cli_group_required(attempted) = "cli-group-required";
    /// A command group typed with no subcommand.
    cli_subcommand_required(group) = "cli-subcommand-required";
    /// One grouped form offered for a group-required refusal.
    cli_group_required_form(form) = "cli-group-required-form";
    /// A stage of `ipe check all` failed.
    cli_verify_failed(stage) = "cli-verify-failed";
    /// The project's test runner exited non-zero.
    cli_test_failed_suffix(code) = "cli-test-failed-suffix";
    /// `ipe upgrade` could not find a prebuilt binary for the requested version.
    cli_upgrade_no_prebuilt(glyph, version, platform) = "cli-upgrade-no-prebuilt";
    /// `ipe check health` found a critical prerequisite missing.
    cli_health_critical = "cli-health-critical";
    /// `ipe release eject` was asked to eject a program it cannot make self-contained.
    cli_eject_unsupported(reason) = "cli-eject-unsupported";
    /// `ipe check lint` found one or more findings at or above the gate severity.
    cli_lint_gate_failed = "cli-lint-gate-failed";
    /// A file exceeded the per-surface read ceiling.
    cli_file_too_large(path, max) = "cli-file-too-large";
    /// A remote transfer crossed its declared ingest budget.
    cli_remote_ingest_exceeded(source, limit) = "cli-remote-ingest-exceeded";
    /// A remote transfer ran past its wall-time ceiling.
    cli_remote_ingest_timed_out(source, limit) = "cli-remote-ingest-timed-out";
    /// A package source crossed a transfer or tree ceiling, naming the publisher's fix.
    cli_package_source_exceeded(source, limit) = "cli-package-source-exceeded";
    /// A remote transfer sent data it refuses by its shape.
    cli_remote_ingest_refused(source, shape) = "cli-remote-ingest-refused";
    /// A signal ended a remote transfer.
    cli_transfer_interrupted = "cli-transfer-interrupted";
    /// A local walk or git query crossed its ceiling.
    cli_local_limit_exceeded(source, limit) = "cli-local-limit-exceeded";
    /// A local git query ran past its wall-time ceiling.
    cli_local_timed_out(source, limit) = "cli-local-timed-out";
    /// A `cargo build` ran past its wall and was stopped.
    cli_cargo_build_timed_out(wall) = "cli-cargo-build-timed-out";
    /// A build directory or the toolchain sysroot the host linker cannot open.
    cli_target_dir_unlinkable(what, path: &crate::style::TerminalSafe, linker) = "cli-target-dir-unlinkable";
    /// An unlinkable build directory the embedding caller chose.
    cli_target_dir_from_embedder = "cli-target-dir-from-embedder";
    /// An unlinkable build directory `CARGO_TARGET_DIR` names.
    cli_target_dir_from_env = "cli-target-dir-from-env";
    /// An unlinkable build directory the `$IPE_HOME` config pins.
    cli_target_dir_from_ipe_home = "cli-target-dir-from-ipe-home";
    /// An unlinkable build directory a Cargo config pins.
    cli_target_dir_from_cargo_config = "cli-target-dir-from-cargo-config";
    /// An unlinkable crate-local build directory.
    cli_target_dir_crate_local = "cli-target-dir-crate-local";
    /// An unlinkable per-user build cache directory.
    cli_target_dir_user_cache = "cli-target-dir-user-cache";
    /// An unlinkable shared test build directory in the per-user cache.
    cli_target_dir_scratch_cache = "cli-target-dir-scratch-cache";
    /// Another `ipe` build held a shared build directory past the wall.
    cli_test_target_busy(path: &crate::style::TerminalSafe, wall) = "cli-test-target-busy";
    /// The test runner found does not carry this `ipe test` run's key.
    cli_test_runner_stale(binary: &crate::style::TerminalSafe) = "cli-test-runner-stale";
    /// The system random source could not mint an `ipe test` run's key.
    cli_test_run_key_unavailable(kind) = "cli-test-run-key-unavailable";
    /// The embedded runtime manifest could not be prepared for bundling.
    cli_bundled_manifest(detail) = "cli-bundled-manifest";
    /// An unlinkable toolchain sysroot.
    cli_target_dir_sysroot = "cli-target-dir-sysroot";
    /// A host linker that opens only ASCII paths.
    cli_host_linker_ascii_only = "cli-host-linker-ascii-only";
    /// A host linker that opens any absolute path.
    cli_host_linker_unicode = "cli-host-linker-unicode";
    /// How to fix an unlinkable build directory.
    cli_target_dir_guidance = "cli-target-dir-guidance";
    /// How to fix an unlinkable toolchain sysroot.
    cli_sysroot_guidance = "cli-sysroot-guidance";
    /// The host linker could not open one of its input files.
    cli_link_input_unopenable(linker: &crate::style::TerminalSafe, missing: &crate::style::TerminalSafe) = "cli-link-input-unopenable";
    /// The unopenable linker input's path holds non-ASCII characters.
    cli_link_input_non_ascii = "cli-link-input-non-ascii";
    /// A local walk met an entry it refuses by its shape.
    cli_local_tree_refused(source, shape) = "cli-local-tree-refused";
    /// A finished child's output pipe stayed open past the grace.
    cli_child_pipe_held(stream) = "cli-child-pipe-held";
    /// Reading a child's output pipe failed, so its output is incomplete.
    cli_child_pipe_unread(stream, kind) = "cli-child-pipe-unread";
    /// A child's stderr was cut at its ceiling; the line closes the kept text.
    cli_child_stderr_truncated(limit) = "cli-child-stderr-truncated";
    /// The unsandboxed FFI inspector exited unsuccessfully with a code.
    ffi_inspector_exited(code, stderr: &crate::style::TerminalSafe) = "ffi-inspector-exited";
    /// A signal ended the unsandboxed FFI inspector.
    ffi_inspector_signalled(stderr: &crate::style::TerminalSafe) = "ffi-inspector-signalled";
    /// The unsandboxed FFI inspector's report is not UTF-8.
    ffi_inspector_not_utf8 = "ffi-inspector-not-utf8";
    /// A source path named a FIFO, device, socket or other non-regular file.
    cli_source_not_regular_file(path) = "cli-source-not-regular-file";
    /// A file that is not a source named a FIFO, device, socket or directory.
    cli_file_not_regular(path) = "cli-file-not-regular";
    /// A source file or directory could not be opened for lack of permission.
    cli_source_access_denied(path) = "cli-source-access-denied";
    /// A convention file or walked module path is a symlink the no-follow open refuses.
    cli_source_symlink(path) = "cli-source-symlink";
    /// A manifest path escaped the project directory.
    cli_path_escape(raw, reason) = "cli-path-escape";
    /// A build-output location was refused.
    cli_output_refused(refusal) = "cli-output-refused";
    /// The module-discovery walk hit its depth ceiling or a symlink cycle.
    cli_discovery_limit_reached(detail) = "cli-discovery-limit-reached";
    /// A discovered source file names a Windows reserved device as a module segment.
    cli_device_named_module(path, segment) = "cli-device-named-module";
    /// The project directory holds no `package.ipe`.
    project_no_manifest(dir) = "project-no-manifest";
    /// The directory without `package.ipe` is spelled as a project's `src/` or `tests/`.
    project_no_manifest_source_dir(dir, project) = "project-no-manifest-source-dir";
    /// The project directory has no `src/` directory.
    project_no_src_dir(root) = "project-no-src-dir";
    /// A `programs` entry names a file `src/` does not hold.
    project_entry_missing(entry) = "project-entry-missing";
    /// The project declares no program, has no `src/Main.ipe`, and exposes no module.
    project_no_default_entry(root) = "project-no-default-entry";
    /// A `programs` entry passes through a symbolic link under `src/`.
    project_entry_escapes(entry, path) = "project-entry-escapes";
    /// An `exposedModules` name has no file under `src/`.
    project_exposed_module_missing(module) = "project-exposed-module-missing";
    /// A project file or directory ipe would read is a symbolic link.
    project_symlink_in_source(path) = "project-symlink-in-source";
    /// A file argument lies outside the project's `src/` and `tests/`.
    project_file_outside_root(arg, root) = "project-file-outside-root";
    /// A file argument names no module, and shows no other project to run from.
    project_file_names_no_module(arg) = "project-file-names-no-module";
    /// A build command was given a file where it takes a project directory.
    project_directory_expected(arg, verb, parent) = "project-directory-expected";
    /// A `tests/` module has the module path of a `src/` module.
    project_tests_module_shadowed(test_file, src_file) = "project-tests-module-shadowed";
    /// A locked dependency falls within an advisory's affected range.
    cli_advisory_vulnerable(package, version, severity, id, description, fixed_in) =
        "cli-advisory-vulnerable";
    /// The fixed-in-version line appended to an advisory message.
    cli_advisory_fixed_in(v) = "cli-advisory-fixed-in";
    /// An advisory DB file could not be read.
    cli_advisory_db_unreachable(detail) = "cli-advisory-db-unreachable";
    /// An advisory DB file was present but malformed.
    cli_advisory_db_malformed(path, detail) = "cli-advisory-db-malformed";
    /// `ipe dev run --target wasi` on a binary built without the `wasi_run` feature.
    cli_wasi_run_feature_disabled = "cli-wasi-run-feature-disabled";
    /// The embedded wasmtime engine could not run the emitted WASI module.
    cli_wasi_run_failed(detail) = "cli-wasi-run-failed";
    /// The emitted WASI module ran to completion with a non-zero exit code.
    cli_wasi_run_exited(code) = "cli-wasi-run-exited";
    /// The "unknown command" line shown above the top-level help screen.
    cli_unknown_command_line(attempted) = "cli-unknown-command-line";
    /// The near-miss suggestion offered for an unknown command.
    cli_unknown_command_suggestion(sugg) = "cli-unknown-command-suggestion";
    /// A missing entry source.
    cli_io_not_found_entry(path) = "cli-io-not-found-entry";
    /// A walked module that vanished.
    cli_io_not_found_module(path) = "cli-io-not-found-module";
    /// A missing project file or directory.
    cli_io_not_found_project(path) = "cli-io-not-found-project";
    /// The working directory no longer exists.
    cli_io_not_found_working_dir(path) = "cli-io-not-found-working-dir";
    /// A build output that vanished while being written.
    cli_io_not_found_build_output(path) = "cli-io-not-found-build-output";
    /// A vanished cache entry.
    cli_io_not_found_cache(path) = "cli-io-not-found-cache";
    /// A program that could not be started.
    cli_io_not_found_tool(path) = "cli-io-not-found-tool";
    /// A missing file the user named that is not a source.
    cli_io_not_found_named_input(path) = "cli-io-not-found-named-input";
    /// A standard stream that is not available.
    cli_io_not_found_stream(path) = "cli-io-not-found-stream";
    /// The line under the command list, pointing at the per-command pages.
    help_command_footer = "help-command-footer";
    /// A non-missing-file `Io` error.
    cli_io_other(path, kind) = "cli-io-other";
    /// No private scratch directory could be created under the OS temp root.
    cli_scratch_unavailable(kind) = "cli-scratch-unavailable";
    /// The OS refused to start a thread the command needs.
    cli_thread_refused(role, kind) = "cli-thread-refused";
    /// The thread that runs an `ipe dev watch` session.
    thread_role_watch_session = "thread-role-watch-session";
    /// The thread that coalesces `ipe dev watch` file events.
    thread_role_watch_coalesce = "thread-role-watch-coalesce";
    /// The thread that relays filesystem events to `ipe dev watch`.
    thread_role_watch_fs_relay = "thread-role-watch-fs-relay";
    /// The thread that relays a stop request to `ipe dev watch`.
    thread_role_watch_stop_relay = "thread-role-watch-stop-relay";
    /// The thread that retries an `ipe dev watch` dependency resolve.
    thread_role_watch_resolve_retry = "thread-role-watch-resolve-retry";
    /// The thread that runs an `ipe dev watch` compile.
    thread_role_watch_compile = "thread-role-watch-compile";
    /// The thread that runs a one-shot command's compile.
    thread_role_compile = "thread-role-compile";
    /// The thread that waits on an `ipe dev watch` cargo build.
    thread_role_watch_cargo_waiter = "thread-role-watch-cargo-waiter";
    /// The thread that enforces a WASI run's wall-clock ceiling.
    thread_role_wasi_wall_clock = "thread-role-wasi-wall-clock";
    /// The thread that paints a progress spinner while a slow step runs.
    thread_role_progress_ticker = "thread-role-progress-ticker";
    /// `ipe dev watch` could not start its dependency-resolve retry thread.
    watch_thread_refused(detail) = "watch-thread-refused";
    /// Publish from a dirty working tree.
    publish_dirty_tree(source_root) = "publish-dirty-tree";
    /// Publish of an unpushed HEAD.
    publish_unpushed_head(rev) = "publish-unpushed-head";
    /// Publish of an already published version.
    publish_duplicate_version(name, version) = "publish-duplicate-version";
    /// Publish without a determinable source URL.
    publish_no_source = "publish-no-source";
    /// Publish without a commit-signing key.
    publish_unsigned_commit = "publish-unsigned-commit";
    /// Publish without a resolvable GitHub identity.
    publish_unresolvable_identity = "publish-unresolvable-identity";
    /// Publish refusing a link or wrong-kind entry in the index-fork checkout.
    publish_fork_entry_not_plain(path) = "publish-fork-entry-not-plain";
    /// An `ipe.lock` `[[package]]` table lacks a required field.
    lock_missing_field(field) = "lock-missing-field";
    /// An `ipe.lock` package carries an unrecognised `kind`.
    lock_unknown_kind(package, kind, remedy) = "lock-unknown-kind";
    /// An `ipe.lock` index dependency records a `local` rev.
    lock_index_dep_local_rev(package, remedy) = "lock-index-dep-local-rev";
    /// How to recover from an `ipe.lock` the reader refuses.
    lock_remedy = "lock-remedy";
    /// An `ipe.lock` line outside the lockfile grammar.
    lock_unrecognised_line(line, remedy) = "lock-unrecognised-line";
    /// An `ipe.lock` field with an unknown key.
    lock_unknown_key(line, key: &crate::style::TerminalSafe, known, remedy) = "lock-unknown-key";
    /// An `ipe.lock` field before the first `[[package]]`.
    lock_key_outside_record(line, key, remedy) = "lock-key-outside-record";
    /// An `ipe.lock` field whose value is not one quoted string.
    lock_malformed_value(line, key, remedy) = "lock-malformed-value";
    /// An `ipe.lock` field repeated within one record.
    lock_duplicate_key(line, key, remedy) = "lock-duplicate-key";
    /// An `ipe.lock` package locked by two records.
    lock_duplicate_package(line, package, remedy) = "lock-duplicate-package";
    /// An `ipe.lock` comment holding a control or invisible character.
    lock_hidden_character(line, column, code, remedy) = "lock-hidden-character";
    /// A path dependency's `source` cannot be recorded in `ipe.lock`.
    lock_unrecordable_local_source(package, max, raw) = "lock-unrecordable-local-source";
    /// A path dependency names a network share or device.
    lock_local_source_remote(package, raw, kind) = "lock-local-source-remote";
    /// A path dependency names a Windows device element.
    lock_local_source_device(package, raw) = "lock-local-source-device";
    /// A path dependency's path is not valid UTF-8.
    lock_non_utf8_local_path(package, path) = "lock-non-utf8-local-path";
    /// `ipe.lock` changed after it was read for a rewrite.
    lock_changed = "lock-changed";
    /// `package.ipe` was written but `ipe.lock` was not.
    lock_behind_manifest = "lock-behind-manifest";
    /// A file was written, but syncing its directory after the rename failed.
    write_unsynced(path, kind) = "write-unsynced";
    /// Unused build directories a prune could not remove; the build went on.
    build_dir_prune_skipped(count, path, kind) = "build-dir-prune-skipped";
    /// The build-directory cache root holds too many entries to prune; the build went on.
    build_dir_prune_crowded(root, cap) = "build-dir-prune-crowded";
    /// The build-directory cache root could not be listed for a prune; the build went on.
    build_dir_prune_unlisted(root, kind) = "build-dir-prune-unlisted";
    /// A version string that is not valid semver.
    version_refused_malformed(raw, reason) = "version-refused-malformed";
    /// A version carrying build metadata.
    version_refused_build_metadata(version, build) = "version-refused-build-metadata";
    /// A version not above the greatest published one.
    version_refused_not_above(candidate, greatest) = "version-refused-not-above";
    /// The documentation site's skip-to-content link.
    site_skip_link = "site-skip-link";
    /// The accessible name of the site navigation.
    site_nav_label = "site-nav-label";
    /// The site title, full form.
    site_title_full = "site-title-full";
    /// The site title, short (mobile) form.
    site_title_short = "site-title-short";
    /// The accessible name of the mobile menu toggle.
    site_menu_label = "site-menu-label";
    /// The Guides section.
    site_guides = "site-guides";
    /// The Topics section.
    site_topics = "site-topics";
    /// The Idioms section.
    site_idioms = "site-idioms";
    /// The Constructs section.
    site_constructs = "site-constructs";
    /// The Reference section.
    site_reference = "site-reference";
    /// The Diagnostics section.
    site_diagnostics = "site-diagnostics";
    /// The CLI section.
    site_cli = "site-cli";
    /// The site landing page.
    site_documentation = "site-documentation";
    /// The search box placeholder.
    site_search_placeholder = "site-search-placeholder";
    /// The search box accessible name.
    site_search_label = "site-search-label";
    /// The search results accessible name.
    site_search_results_label = "site-search-results-label";
    /// The search box's notice when the index cannot be fetched.
    site_search_offline = "site-search-offline";
    /// The header link to the project's own modules.
    site_project = "site-project";
    /// The theme toggle accessible name.
    site_theme_toggle_label = "site-theme-toggle-label";
    /// The scroll-to-top button accessible name.
    site_scroll_top_label = "site-scroll-top-label";
    /// The module filter placeholder.
    site_filter_modules = "site-filter-modules";
    /// The module filter accessible name.
    site_filter_modules_label = "site-filter-modules-label";
    /// The project modules group.
    site_project_modules = "site-project-modules";
    /// One dependency package's modules group, naming the package.
    site_dependency_modules(package) = "site-dependency-modules";
    /// The standard library group.
    site_standard_library = "site-standard-library";
    /// The port-layer modules group, listed apart from the public API.
    site_port_layers = "site-port-layers";
    /// A port-layer module page's banner, naming the public module it backs.
    site_port_layer_banner(of) = "site-port-layer-banner";
    /// A module page's types heading.
    site_types = "site-types";
    /// A module page's values heading.
    site_values = "site-values";
    /// An entry with no body.
    site_no_documentation = "site-no-documentation";
    /// The landing page's pointer to the reference when no guide exists (HTML).
    site_reference_fallback = "site-reference-fallback";
    /// The diagnostics page's key to the code letters (HTML).
    site_code_families_intro = "site-code-families-intro";
    /// `ipe check types` found no type errors.
    type_check_ok = "type-check-ok";
    /// `ipe upgrade` found the running version current.
    upgrade_up_to_date(version) = "upgrade-up-to-date";
    /// `ipe upgrade` could not reach the release feed.
    upgrade_feed_unreachable = "upgrade-feed-unreachable";
    /// `ipe upgrade` found a newer release.
    upgrade_available(current, latest) = "upgrade-available";
    /// `ipe upgrade`'s confirmation prompt.
    upgrade_confirm = "upgrade-confirm";
    /// `ipe upgrade` without `--yes` and without a terminal to ask on.
    upgrade_needs_yes = "upgrade-needs-yes";
    /// `ipe upgrade --agents` given a flag of the binary upgrade.
    upgrade_agents_alone(flag) = "upgrade-agents-alone";
    /// `ipe upgrade --agents`'s question before replacing a hand-edited guide.
    upgrade_agents_ask(file) = "upgrade-agents-ask";
    /// `ipe upgrade --agents` found the guide current.
    upgrade_agents_current(file, running) = "upgrade-agents-current";
    /// `ipe upgrade --agents` replaced an older untouched guide.
    upgrade_agents_rewritten(file, from, running) = "upgrade-agents-rewritten";
    /// `ipe upgrade --agents` wrote a missing guide.
    upgrade_agents_created(file, running) = "upgrade-agents-created";
    /// `ipe upgrade --agents` backed up a hand-edited guide and replaced it.
    upgrade_agents_replaced(file, backup, running) = "upgrade-agents-replaced";
    /// `ipe upgrade` installed a new ipe, whose guide each project takes on its own.
    upgrade_agents_each_project(hint, file) = "upgrade-agents-each-project";
    /// `ipe upgrade` found this project's guide stale; `--agents` refreshes it.
    upgrade_guide_refresh(file, phrase, hint) = "upgrade-guide-refresh";
    /// `ipe upgrade` found this project's guide stale; `ipe check health` says how to refresh it.
    upgrade_guide_see_health(file, phrase) = "upgrade-guide-see-health";
    /// `ipe upgrade --agents` outside a project.
    agents_guide_no_manifest(hint) = "agents-guide-no-manifest";
    /// `ipe upgrade --agents` could not open the project directory.
    agents_guide_unheld(file) = "agents-guide-unheld";
    /// `ipe upgrade --agents` left a hand-edited guide unchanged.
    agents_guide_hand_edited(file, reason, term, hint) = "agents-guide-hand-edited";
    /// `ipe upgrade --agents` left a newer ipe's guide unchanged.
    agents_guide_newer(file, written_by, running) = "agents-guide-newer";
    /// `ipe upgrade --agents` could not read the guide.
    agents_guide_unread(file, reason) = "agents-guide-unread";
    /// `ipe upgrade --agents` found the guide changed after judging it.
    agents_guide_changed(file, hint) = "agents-guide-changed";
    /// `ipe upgrade --agents` found every backup slot taken.
    agents_guide_backups_full(file, dir, slots, hint) = "agents-guide-backups-full";
    /// `ipe check health`'s remedy for a missing or older guide.
    health_guide_refresh(hint) = "health-guide-refresh";
    /// `ipe check health`'s remedy for a guide a newer ipe wrote.
    health_guide_upgrade_first(hint) = "health-guide-upgrade-first";
    /// `ipe check health`'s remedy for a hand-edited guide.
    health_guide_hand_edited(term, hint) = "health-guide-hand-edited";
    /// The note under a single self-jailing binary: how to audit it.
    release_embedded = "release-embedded";
    /// The note under a wrapper and app pair: how to run it, and its limit.
    release_bundled = "release-bundled";
    /// The Android build steps: wrapper bootstrap, debug build, install, store build.
    ///
    /// The one rendering every producer (CLI note, README, guide) carries verbatim.
    android_build_steps(gradle, sha, api) = "android-build-steps";
    /// The note under a written Android shell project: unsigned, and how to sign it.
    mobile_android_note = "mobile-android-note";
    /// The note under a written iOS shell project.
    mobile_ios_note = "mobile-ios-note";
    /// The iOS build steps: a new Xcode App project around the shell sources.
    ///
    /// The one rendering every producer (README, guide) carries verbatim.
    ios_build_steps = "ios-build-steps";
    /// One disclosure line under a consent refusal.
    consent_item(item) = "consent-item";
    /// An ungranted web axis and the modules that disclose it.
    web_consent_disclosure(wire, via) = "web-consent-disclosure";
    /// An ungranted web axis no scanned module could be attributed to.
    web_consent_disclosure_unattributed(wire) = "web-consent-disclosure-unattributed";
    /// The remedy closing the ungranted web-capability refusal.
    web_consent_remedy = "web-consent-remedy";
    /// An ungranted native crossing and the modules that cross it.
    native_ffi_crossing(krate, via) = "native-ffi-crossing";
    /// An ungranted native crossing no scanned crate could be attributed to.
    native_ffi_crossing_unattributed = "native-ffi-crossing-unattributed";
    /// The remedy closing the ungranted native-crossing refusal.
    native_ffi_consent_remedy = "native-ffi-consent-remedy";
    /// The headline of the unbacked OS-permission refusal.
    permission_consent_header(platform) = "permission-consent-header";
    /// The remedy closing the unbacked OS-permission refusal.
    permission_consent_remedy = "permission-consent-remedy";
    /// `ipe package audit` found no `package.ipe` in the directory.
    audit_no_manifest(path) = "audit-no-manifest";
    /// `ipe package audit` was given a path that is neither a project nor a manifest.
    audit_not_a_package(path) = "audit-not-a-package";
    /// `ipe package audit` refuses to regenerate FFI bindings under the unsandboxed override.
    audit_refuses_unsandboxed_override = "audit-refuses-unsandboxed-override";
    /// `ipe package audit` refuses to regenerate FFI bindings on a host without a jail.
    audit_requires_a_jail = "audit-requires-a-jail";
    /// An index entry file is not named `packages/<name>.toml`.
    index_entry_path_invalid(path) = "index-entry-path-invalid";
    /// An index entry exceeds the per-entry version ceiling.
    index_entry_too_many_versions(name: &crate::package_name::PackageName, count, max) = "index-entry-too-many-versions";
    /// An index entry adds more than one version at once.
    index_entry_several_new_versions(name: &crate::package_name::PackageName, added) = "index-entry-several-new-versions";
    /// An index entry rewrites a published version.
    index_entry_version_rewritten(name: &crate::package_name::PackageName, version) = "index-entry-version-rewritten";
    /// An index entry drops a published version.
    index_entry_version_dropped(name: &crate::package_name::PackageName, version) = "index-entry-version-dropped";
    /// A reserved package's audit-entry drops a published version without a blessed reset.
    index_entry_version_dropped_reset_refused(name: &crate::package_name::PackageName, version, refusal) =
        "index-entry-version-dropped-reset-refused";
    /// An index entry moves a package's source repository.
    index_entry_source_moved(name: &crate::package_name::PackageName, version, source, expected) = "index-entry-source-moved";
    /// An index entry rewrites a published package's publisher.
    index_entry_publisher_changed(name: &crate::package_name::PackageName, publisher, expected) = "index-entry-publisher-changed";
    /// An index entry's publisher is not the attested pull-request author.
    index_entry_publisher_not_attested(name: &crate::package_name::PackageName, publisher, attested) = "index-entry-publisher-not-attested";
    /// `ipe clean` ran outside a project root.
    /// `ipe diff` was given a version the package index would refuse.
    diff_invalid_version(refusal) = "diff-invalid-version";
    /// `ipe check format` found no `.ipe` files.
    fmt_no_files(root) = "fmt-no-files";
    /// `ipe check format` found unformatted files.
    fmt_unformatted_files(list: &crate::text::TerminalBlock) = "fmt-unformatted-files";
    /// `ipe check format --stdin` found the input unformatted.
    fmt_stdin_unformatted = "fmt-stdin-unformatted";
    /// `ipe check format` was given a missing path.
    fmt_no_such_path(root) = "fmt-no-such-path";
    /// `ipe check format` left files that changed after they were read.
    fmt_changed_while_formatting(list: &crate::text::TerminalBlock) = "fmt-changed-while-formatting";
    /// `ipe check format` would hold more rewrite text than its ceiling.
    fmt_held_bytes_limit(cap, file) = "fmt-held-bytes-limit";
    /// `ipe check format` rewrote one file.
    fmt_formatted(file) = "fmt-formatted";
    /// `ipe check format` reached a directory past its walk's depth ceiling.
    fmt_walk_too_deep(cap, dir) = "fmt-walk-too-deep";
    /// `ipe check format` examined more named paths and entries than its walk's ceiling.
    fmt_walk_too_many_entries(cap, dir) = "fmt-walk-too-many-entries";
    /// `ipe check format` found more files than its walk's ceiling.
    fmt_walk_too_many_files(cap, dir) = "fmt-walk-too-many-files";
    /// `ipe check format` refused a file whose formatted output would pass its cap.
    fmt_output_too_large(file, cap) = "fmt-output-too-large";
    /// `ipe check health --fix` had no terminal to ask on and no `--yes`.
    health_fix_needs_terminal = "health-fix-needs-terminal";
    /// `ipe check health` could not locate the home directory.
    health_home_unknown = "health-home-unknown";
    /// An `ipe check health` install command was empty (an internal invariant).
    health_install_command_empty = "health-install-command-empty";
    /// An `ipe check health` install command could not be launched.
    health_install_launch_failed(program, detail) = "health-install-launch-failed";
    /// An `ipe check health` install command exited non-zero.
    health_install_failed(program) = "health-install-failed";
    /// `ipe check health` refused to overwrite a malformed config.
    health_config_not_toml(path, line) = "health-config-not-toml";
    /// `ipe check health` refused to overwrite a malformed config the parser named no line of.
    health_config_not_toml_unplaced(path) = "health-config-not-toml-unplaced";
    /// `ipe check health`'s edited config did not re-parse.
    health_config_edit_unparsable(path) = "health-config-edit-unparsable";
    /// `ipe check health`'s config changed between its read and the replace.
    health_config_changed(path) = "health-config-changed";
    /// `ipe check health` found every backup slot of a config taken.
    health_config_backups_full(path, dir, slots) = "health-config-backups-full";
    /// Where `ipe check health` kept a replaced config's original.
    health_config_original_kept(path) = "health-config-original-kept";
    /// `ipe check lint --fix` rewrote a module with no project file.
    lint_fix_no_file(module) = "lint-fix-no-file";
    /// `ipe check lint --fix` found a file changed since the lint read it.
    lint_fix_changed(path) = "lint-fix-changed";
    /// `ipe check lint --fix` found every backup slot of a file taken.
    lint_fix_backups_full(path, dir, slots) = "lint-fix-backups-full";
    /// `check lint --fix` withheld a module's fixes because its rewrite does not parse.
    lint_fix_withheld(module, code) = "lint-fix-withheld";
    /// `check lint --fix` found nothing to apply.
    lint_fix_none = "lint-fix-none";
    /// `check lint --fix` applied exactly one fix.
    lint_fix_applied_one = "lint-fix-applied-one";
    /// `check lint --fix` applied several fixes.
    lint_fix_applied(count) = "lint-fix-applied";
    /// A file `check lint --fix` rewrote.
    lint_fix_rewrote(path) = "lint-fix-rewrote";
    /// Where `check lint --fix` kept the rewritten file's original.
    lint_fix_kept(backup) = "lint-fix-kept";
    /// The language server failed.
    lsp_failed(detail) = "lsp-failed";
    /// `ipe dev watch` could not start its filesystem watcher.
    watch_start_failed(detail) = "watch-start-failed";
    /// `ipe dev watch` could not watch a path.
    watch_path_failed(path, detail) = "watch-path-failed";
    /// `ipe dev watch` could not bind its blue-green proxy's port.
    watch_proxy_bind_failed(port, detail) = "watch-proxy-bind-failed";
    /// A `ships` delivery is listed twice.
    ships_repeated(delivery) = "ships-repeated";
    /// A `ships` delivery does not fit the shape of `main`.
    ships_shape_mismatch(delivery, shape) = "ships-shape-mismatch";
    /// A command given no delivery words found several declared deliveries.
    ships_several(command, choices) = "ships-several";
    /// A retired ship builder is written in `ships`.
    ship_retired_builder(got, now) = "ship-retired-builder";
    /// `ipe add` found the package already declared as an escape dependency.
    pkg_add_escape_dependency(name) = "pkg-add-escape-dependency";
    /// `ipe rust add` found the crate already declared by an entry it never rewrites.
    rust_add_author_owned_dependency(name) = "rust-add-author-owned-dependency";
    /// A declared dependency the compiling commands do not compile.
    dependency_not_compiled(kind, name) = "dependency-not-compiled";
    /// A `depPath` library directory that does not exist.
    dependency_missing(name, path) = "dependency-missing";
    /// A `depPath` component that is not a directory.
    dependency_not_a_directory(name, path) = "dependency-not-a-directory";
    /// A `depPath` component, library manifest or `src/` that is a link.
    dependency_link(name, path) = "dependency-link";
    /// A `depPath` climbing above the filesystem root.
    dependency_above_root(name, path) = "dependency-above-root";
    /// A `depPath` library directory or file another user can write.
    dependency_untrusted(name, path, who) = "dependency-untrusted";
    /// A `depPath` library on a host with no owner check.
    dependency_unverifiable(name) = "dependency-unverifiable";
    /// A `depPath` naming the package's own directory.
    dependency_self(name) = "dependency-self";
    /// A `depPath` library overlapping this package's sources or another library's.
    dependency_overlaps(name, path) = "dependency-overlaps";
    /// Two `depPath` declarations naming one library directory.
    dependency_same_root(name, other) = "dependency-same-root";
    /// A `depPath` library directory without `package.ipe`.
    dependency_no_manifest(name, path) = "dependency-no-manifest";
    /// A `depPath` library whose manifest names another package.
    dependency_name_mismatch(name, found) = "dependency-name-mismatch";
    /// A `depPath` package that builds a program, not a library.
    dependency_not_a_library(name) = "dependency-not-a-library";
    /// A `depPath` library that declares dependencies of its own.
    dependency_has_dependencies(name) = "dependency-has-dependencies";
    /// A `depPath` library that declares Rust crates or a wrapper.
    dependency_native(name) = "dependency-native";
    /// A `depPath` library whose manifest names a `sourceRoot`.
    dependency_source_root(name) = "dependency-source-root";
    /// A `depPath` library directory without `src/`.
    dependency_no_src(name, path) = "dependency-no-src";
    /// A dependency module whose path another dependency's file already is.
    dependency_module_collision(name, module, first, second) = "dependency-module-collision";
    /// A dependency module whose path a project file already is.
    dependency_module_owned(name, module, theirs, own) = "dependency-module-owned";
    /// A dependency module in a reserved namespace.
    dependency_module_reserved(name, module, prefix) = "dependency-module-reserved";
    /// A `depPath` directory too deep below the filesystem root to place.
    dependency_ancestry_too_deep(name, path, max) = "dependency-ancestry-too-deep";
    /// An index dependency `ipe.lock` does not pin.
    dependency_not_locked(name) = "dependency-not-locked";
    /// An index dependency `ipe.lock` pins with a git or path origin.
    dependency_lock_kind_mismatch(name) = "dependency-lock-kind-mismatch";
    /// An index dependency whose locked version misses the declared requirement.
    dependency_lock_stale(name, req, locked) = "dependency-lock-stale";
    /// A locked index tree absent from `.ipe/packages` under a non-fetching command.
    dependency_not_fetched(name, version, hint) = "dependency-not-fetched";
    /// A cached index tree that no longer hashes to the lock.
    dependency_tampered(name, version, dir) = "dependency-tampered";
    /// A cached index tree whose manifest names another package or version.
    dependency_identity_mismatch(name, version) = "dependency-identity-mismatch";
    /// A manifest declaring more dependencies than the ceiling.
    dependency_too_many(name, max) = "dependency-too-many";
    /// An index closure past the dependency ceiling.
    dependency_closure_too_large(name, max) = "dependency-closure-too-large";
    /// An index dependency's own edge `ipe.lock` does not pin.
    dependency_edge_not_locked(name, by, via) = "dependency-edge-not-locked";
    /// An index dependency's own edge to a name held by a git or path source.
    dependency_edge_lock_kind_mismatch(name, by, via) = "dependency-edge-lock-kind-mismatch";
    /// An index dependency's own edge whose locked version misses its requirement.
    dependency_edge_lock_stale(name, by, req, locked, via) = "dependency-edge-lock-stale";
    /// An index package declaring a git or path dependency.
    dependency_transitive_unpublishable(name, by) = "dependency-transitive-unpublishable";
    /// Index packages depending on each other in a cycle.
    dependency_cycle(name, path) = "dependency-cycle";
    /// A registry entry whose `deps` differ from the published manifest's.
    dependency_index_deps_mismatch(name, version) = "dependency-index-deps-mismatch";
    /// The head of a version-conflict report.
    solve_conflict = "solve-conflict";
    /// One derivation step of a version-conflict report.
    solve_step(number, because, terms) = "solve-step";
    /// The derivation step that concludes the project cannot be resolved.
    solve_step_final(number, because) = "solve-step-final";
    /// How many earlier derivation steps a conflict report leaves out.
    solve_steps_elided(count) = "solve-steps-elided";
    /// The remedy of a version-conflict report: the project requirements to relax.
    solve_relax(reqs) = "solve-relax";
    /// The project, as a solve report names it.
    solve_project = "solve-project";
    /// A package, as a solve report names it.
    solve_package(name: &crate::package_name::PackageName) = "solve-package";
    /// A package at one version stating a requirement.
    solve_requester(name: &crate::package_name::PackageName, version) = "solve-requester";
    /// The premise that the project is being resolved.
    solve_fact_project = "solve-fact-project";
    /// The premise that a requester requires a package.
    solve_fact_requires(requester: &crate::text::Message, package: &crate::package_name::PackageName, req) = "solve-fact-requires";
    /// The premise that no listed version matches a requirement.
    solve_fact_no_match(requester: &crate::text::Message, package: &crate::package_name::PackageName, req, listed) = "solve-fact-no-match";
    /// A premise that is an earlier step.
    solve_reason_step(number) = "solve-reason-step";
    /// A conclusion term: the subject selected at one of the versions.
    solve_term_selected(subject: &crate::text::Message, versions) = "solve-term-selected";
    /// A conclusion term: the subject selected at none of the versions.
    solve_term_excluded(subject: &crate::text::Message, versions) = "solve-term-excluded";
    /// An empty version list in a solve report.
    solve_versions_none = "solve-versions-none";
    /// A solve that crossed its work ceiling.
    solve_work_exceeded(ceiling, kind, subject: &crate::text::Message) = "solve-work-exceeded";
    /// The step unit of the solver's work ceiling.
    solve_work_steps = "solve-work-steps";
    /// The stored-term unit of the solver's work ceiling.
    solve_work_terms = "solve-work-terms";
    /// The solver broke one of its own invariants.
    solve_internal = "solve-internal";
    /// A registry entry listing more versions than a solve admits.
    solve_candidates_too_many(name: &crate::package_name::PackageName, listed, max) = "solve-candidates-too-many";
    /// A registry entry listing one version twice.
    solve_candidates_duplicate(name: &crate::package_name::PackageName, version) = "solve-candidates-duplicate";
    /// A chosen version its registry entry does not list.
    solve_unlisted_version(name: &crate::package_name::PackageName, version) = "solve-unlisted-version";
    /// A locked version the registry no longer publishes.
    locked_version_not_published(name, version) = "locked-version-not-published";
    /// A registry entry whose source, rev or sha256 differs from the lock.
    lock_disagrees_with_registry(name, version, field) = "lock-disagrees-with-registry";
    /// A locked tree a fetching command could not fetch or verify.
    dependency_fetch_failed(name, version, cause, detail) = "dependency-fetch-failed";
    /// The package cache lock held by another build past the wait.
    package_cache_busy(lock) = "package-cache-busy";
    /// A cache entry that appeared under the final name during a fetch.
    package_cache_raced(name, dir) = "package-cache-raced";
    /// `.ipe` or `.ipe/packages` that is a link or not a directory.
    package_cache_not_a_directory(path) = "package-cache-not-a-directory";
    /// How many locked trees a fetching command fetched.
    packages_fetched(count) = "packages-fetched";
    /// A dependency declared twice in `package.ipe`.
    duplicate_dependency(name) = "duplicate-dependency";
    /// A `depPath` with an empty path.
    dep_path_empty(name) = "dep-path-empty";
    /// A `depPath` past the recorded-path length ceiling.
    dep_path_too_long(name, max) = "dep-path-too-long";
    /// A `depPath` holding a character a lockfile cannot record.
    dep_path_unrecordable(name, path: &crate::style::TerminalSafe) = "dep-path-unrecordable";
    /// A `depPath` naming a network share or a device.
    dep_path_remote(name, path: &crate::style::TerminalSafe) = "dep-path-remote";
    /// A `depPath` holding a backslash.
    dep_path_backslash(name, path: &crate::style::TerminalSafe) = "dep-path-backslash";
    /// An absolute `depPath`.
    dep_path_absolute(name, path: &crate::style::TerminalSafe) = "dep-path-absolute";
    /// A `depPath` starting with a drive.
    dep_path_drive_prefix(name, path: &crate::style::TerminalSafe) = "dep-path-drive-prefix";
    /// A `depPath` with an empty component.
    dep_path_empty_component(name, path: &crate::style::TerminalSafe) = "dep-path-empty-component";
    /// A `depPath` with a `.` component.
    dep_path_dot_component(name, path: &crate::style::TerminalSafe) = "dep-path-dot-component";
    /// A `depPath` with a `..` after a name.
    dep_path_ascent_after_name(name, path: &crate::style::TerminalSafe) = "dep-path-ascent-after-name";
    /// A `depPath` climbing past the ascent ceiling.
    dep_path_too_many_ascents(name, path: &crate::style::TerminalSafe, max) = "dep-path-too-many-ascents";
    /// A `depPath` with a Windows device component.
    dep_path_device(name, path: &crate::style::TerminalSafe) = "dep-path-device";
    /// A `depPath` with a component that is not a plain name.
    dep_path_not_a_name(name, path: &crate::style::TerminalSafe) = "dep-path-not-a-name";
    /// A `depPath` that names no directory.
    dep_path_no_name(name, path: &crate::style::TerminalSafe) = "dep-path-no-name";
    /// A `package.ipe` program entry has an empty path segment.
    manifest_entry_empty_segment(entry) = "manifest-entry-empty-segment";
    /// A `package.ipe` program entry has a `.` or `..` path segment.
    manifest_entry_dot_segment(entry) = "manifest-entry-dot-segment";
    /// A `package.ipe` program entry contains a backslash.
    manifest_entry_backslash(entry) = "manifest-entry-backslash";
    /// A `package.ipe` program entry opens with a drive prefix.
    manifest_entry_drive_prefix(entry) = "manifest-entry-drive-prefix";
    /// A `package.ipe` program entry does not end in `.ipe`.
    manifest_entry_extension(entry) = "manifest-entry-extension";
    /// A `package.ipe` program entry has an invalid module segment.
    manifest_entry_segment_invalid(entry, segment) = "manifest-entry-segment-invalid";
    /// A `package.ipe` program entry names no module.
    manifest_entry_no_module(entry) = "manifest-entry-no-module";
    /// `delivery.browser.basePath` is longer than the mount base limit.
    manifest_base_path_too_long(len, max) = "manifest-base-path-too-long";
    /// `delivery.browser.basePath` does not start with `/`.
    manifest_base_path_no_leading_slash(base) = "manifest-base-path-no-leading-slash";
    /// `delivery.browser.basePath` other than the root ends with `/`.
    manifest_base_path_trailing_slash(base) = "manifest-base-path-trailing-slash";
    /// `delivery.browser.basePath` has an empty segment.
    manifest_base_path_empty_segment(base) = "manifest-base-path-empty-segment";
    /// `delivery.browser.basePath` has a `.` or `..` segment.
    manifest_base_path_dot_segment(base) = "manifest-base-path-dot-segment";
    /// `delivery.browser.basePath` holds a byte outside the unreserved set.
    manifest_base_path_reserved_byte(base, byte) = "manifest-base-path-reserved-byte";
    /// A refused `delivery.mobile.bundleId`: the reason, then the grammar.
    manifest_bundle_id_refused(reason, grammar) = "manifest-bundle-id-refused";
    /// The bundle-id grammar every bundle-id refusal ends with.
    manifest_bundle_id_grammar(example, max) = "manifest-bundle-id-grammar";
    /// `delivery.mobile.bundleId` is empty.
    manifest_bundle_id_empty = "manifest-bundle-id-empty";
    /// `delivery.mobile.bundleId` is past the length ceiling.
    manifest_bundle_id_too_long(len, max) = "manifest-bundle-id-too-long";
    /// `delivery.mobile.bundleId` holds a byte outside the grammar.
    manifest_bundle_id_byte(byte) = "manifest-bundle-id-byte";
    /// `delivery.mobile.bundleId` has an empty label.
    manifest_bundle_id_empty_label = "manifest-bundle-id-empty-label";
    /// A `delivery.mobile.bundleId` label starts with a digit.
    manifest_bundle_id_label_starts_with_digit = "manifest-bundle-id-label-starts-with-digit";
    /// `delivery.mobile.bundleId` has a single label.
    manifest_bundle_id_one_label = "manifest-bundle-id-one-label";
    /// A `delivery.mobile.bundleId` label is a Java reserved word.
    manifest_bundle_id_reserved_word(word) = "manifest-bundle-id-reserved-word";
    /// `delivery.mobile.bundleId` starts with the Java platform's label.
    manifest_bundle_id_java_platform(label) = "manifest-bundle-id-java-platform";
    /// `delivery.mobile.bundleId` is under a prefix Apple reserves.
    manifest_bundle_id_reserved_app_store(prefix, example) = "manifest-bundle-id-reserved-app-store";
    /// `delivery.mobile.bundleId` is under a prefix Google Play refuses.
    manifest_bundle_id_reserved_google_play(prefix, example) =
        "manifest-bundle-id-reserved-google-play";
    /// `delivery.browser.installable = True` with no top-level `icon`.
    manifest_installable_without_icon = "manifest-installable-without-icon";
    /// The body of a lint rule's `ipe doc` page.
    doc_lint_rule_page(summary, severity, fix, rule) = "doc-lint-rule-page";
    /// A lint rule page's line on a machine-applicable fix.
    doc_lint_rule_fixable = "doc-lint-rule-fixable";
    /// A lint rule page's line on why no fix exists.
    doc_lint_rule_not_fixable(reason) = "doc-lint-rule-not-fixable";
    /// A `foreign` declaration refusal: unknown field.
    foreign_decl_unknown_field(got) = "foreign-decl-unknown-field";
    /// A `foreign` declaration refusal: crate required.
    foreign_decl_crate_required = "foreign-decl-crate-required";
    /// A `foreign` declaration refusal: kind required.
    foreign_decl_kind_required = "foreign-decl-kind-required";
    /// A `foreign` declaration refusal: unknown kind.
    foreign_decl_unknown_kind(got) = "foreign-decl-unknown-kind";
    /// A `foreign` declaration refusal: opaque argument required.
    foreign_decl_opaque_argument_required = "foreign-decl-opaque-argument-required";
    /// A `foreign` declaration refusal: opaque one argument.
    foreign_decl_opaque_one_argument = "foreign-decl-opaque-one-argument";
    /// A `foreign` declaration refusal: opaque empty.
    foreign_decl_opaque_empty = "foreign-decl-opaque-empty";
    /// A `foreign` declaration refusal: struct argument required.
    foreign_decl_struct_argument_required = "foreign-decl-struct-argument-required";
    /// A `foreign` declaration refusal: struct empty.
    foreign_decl_struct_empty = "foreign-decl-struct-empty";
    /// A `foreign` declaration refusal: enum argument required.
    foreign_decl_enum_argument_required = "foreign-decl-enum-argument-required";
    /// A `foreign` declaration refusal: enum empty.
    foreign_decl_enum_empty = "foreign-decl-enum-empty";
    /// A `foreign` declaration refusal: closure argument required.
    foreign_decl_closure_argument_required = "foreign-decl-closure-argument-required";
    /// A `foreign` declaration refusal: closure unknown field.
    foreign_decl_closure_unknown_field(got) = "foreign-decl-closure-unknown-field";
    /// A `foreign` declaration refusal: closure args required.
    foreign_decl_closure_args_required = "foreign-decl-closure-args-required";
    /// A `foreign` declaration refusal: closure returns required.
    foreign_decl_closure_returns_required = "foreign-decl-closure-returns-required";
    /// A `foreign` declaration refusal: expected carrier list.
    foreign_decl_expected_carrier_list = "foreign-decl-expected-carrier-list";
    /// A `foreign` declaration refusal: invalid carrier.
    foreign_decl_invalid_carrier(got) = "foreign-decl-invalid-carrier";
    /// A `foreign` declaration refusal: expected carrier.
    foreign_decl_expected_carrier = "foreign-decl-expected-carrier";
    /// A `foreign` declaration refusal: unknown derive.
    foreign_decl_unknown_derive(got) = "foreign-decl-unknown-derive";
    /// A `foreign` declaration refusal: unknown variant ctor.
    foreign_decl_unknown_variant_ctor(got) = "foreign-decl-unknown-variant-ctor";
    /// A `foreign` declaration refusal: variant name required.
    foreign_decl_variant_name_required = "foreign-decl-variant-name-required";
    /// A `foreign` declaration refusal: variant name case.
    foreign_decl_variant_name_case = "foreign-decl-variant-name-case";
    /// A `foreign` declaration refusal: expected record.
    foreign_decl_expected_record = "foreign-decl-expected-record";
    /// A `foreign` declaration refusal: expected ctor.
    foreign_decl_expected_ctor(what) = "foreign-decl-expected-ctor";
    /// A `foreign` declaration refusal: expected string.
    foreign_decl_expected_string = "foreign-decl-expected-string";
    /// A `package.ipe` refusal: read import.
    manifest_read_import(schema) = "manifest-read-import";
    /// A `package.ipe` refusal: read type declaration.
    manifest_read_type_declaration = "manifest-read-type-declaration";
    /// A `package.ipe` refusal: read alias declaration.
    manifest_read_alias_declaration = "manifest-read-alias-declaration";
    /// A `package.ipe` refusal: read package twice.
    manifest_read_package_twice = "manifest-read-package-twice";
    /// A `package.ipe` refusal: read extra binding.
    manifest_read_extra_binding = "manifest-read-extra-binding";
    /// A `package.ipe` refusal: read package is function.
    manifest_read_package_is_function = "manifest-read-package-is-function";
    /// A `package.ipe` refusal: read version invalid.
    manifest_read_version_invalid(raw, error) = "manifest-read-version-invalid";
    /// A `package.ipe` refusal: read unknown package field.
    manifest_read_unknown_package_field(got, expected) = "manifest-read-unknown-package-field";
    /// A `package.ipe` refusal: read push unaccepted.
    manifest_read_push_unaccepted = "manifest-read-push-unaccepted";
    /// A `package.ipe` refusal: read unknown capabilities field.
    manifest_read_unknown_capabilities_field(got, expected) = "manifest-read-unknown-capabilities-field";
    /// A `package.ipe` refusal: read unknown build field.
    manifest_read_unknown_build_field(got, expected) = "manifest-read-unknown-build-field";
    /// A `package.ipe` refusal: read field twice.
    manifest_read_field_twice(field) = "manifest-read-field-twice";
    /// A `package.ipe` refusal: read expected record.
    manifest_read_expected_record = "manifest-read-expected-record";
    /// A `package.ipe` refusal: read expected string.
    manifest_read_expected_string = "manifest-read-expected-string";
    /// A `package.ipe` refusal: read expected bool.
    manifest_read_expected_bool = "manifest-read-expected-bool";
    /// A `package.ipe` refusal: read expected list.
    manifest_read_expected_list = "manifest-read-expected-list";
    /// A `package.ipe` refusal: read expected ctor.
    manifest_read_expected_ctor(what) = "manifest-read-expected-ctor";
    /// A `package.ipe` refusal: read expected ctor app.
    manifest_read_expected_ctor_app(what) = "manifest-read-expected-ctor-app";
    /// A `package.ipe` refusal: read expected bare ctor.
    manifest_read_expected_bare_ctor(what) = "manifest-read-expected-bare-ctor";
    /// A `package.ipe` refusal: read missing argument.
    manifest_read_missing_argument(ctor, index) = "manifest-read-missing-argument";
    /// A `package.ipe` refusal: read unknown database.
    manifest_read_unknown_database(got) = "manifest-read-unknown-database";
    /// A `package.ipe` refusal: read unknown target.
    manifest_read_unknown_target(got) = "manifest-read-unknown-target";
    /// A `package.ipe` refusal: read unknown allocator.
    manifest_read_unknown_allocator(got) = "manifest-read-unknown-allocator";
    /// A `package.ipe` refusal: read dependency requirement.
    manifest_read_dependency_requirement(name, raw, error) = "manifest-read-dependency-requirement";
    /// A `package.ipe` refusal: read unknown dependency builder.
    manifest_read_unknown_dependency_builder(got) = "manifest-read-unknown-dependency-builder";
    /// A `package.ipe` refusal: read unknown rust dependency builder.
    manifest_read_unknown_rust_dependency_builder(got) = "manifest-read-unknown-rust-dependency-builder";
    /// A `package.ipe` refusal: read wrapper rejected.
    manifest_read_wrapper_rejected(refusal) = "manifest-read-wrapper-rejected";
    /// A `package.ipe` refusal: read unknown wrapper spec.
    manifest_read_unknown_wrapper_spec(got) = "manifest-read-unknown-wrapper-spec";
    /// A `package.ipe` refusal: read unknown wrapper field.
    manifest_read_unknown_wrapper_field(got, expected) = "manifest-read-unknown-wrapper-field";
    /// A `package.ipe` refusal: read wrapper path required.
    manifest_read_wrapper_path_required = "manifest-read-wrapper-path-required";
    /// A `package.ipe` refusal: read unknown delivery field.
    manifest_read_unknown_delivery_field(got, expected) = "manifest-read-unknown-delivery-field";
    /// A `package.ipe` refusal: read frame origins in shell.
    manifest_read_frame_origins_in_shell(shell) = "manifest-read-frame-origins-in-shell";
    /// A `package.ipe` refusal: read ships empty.
    manifest_read_ships_empty = "manifest-read-ships-empty";
    /// A `package.ipe` refusal: read ships repeated.
    manifest_read_ships_repeated = "manifest-read-ships-repeated";
    /// A `package.ipe` refusal: read unsupported triple.
    manifest_read_unsupported_triple(raw, supported) = "manifest-read-unsupported-triple";
    /// A `package.ipe` refusal: read unknown ship builder.
    manifest_read_unknown_ship_builder(got, known) = "manifest-read-unknown-ship-builder";
    /// A `package.ipe` refusal: read too many servers.
    manifest_read_too_many_servers(count, max) = "manifest-read-too-many-servers";
    /// A `package.ipe` refusal: read server twice.
    manifest_read_server_twice(raw) = "manifest-read-server-twice";
    /// A `package.ipe` refusal: read servers refused.
    manifest_read_servers_refused(refusal) = "manifest-read-servers-refused";
    /// A `package.ipe` refusal: read too many frame origins.
    manifest_read_too_many_frame_origins(count, max) = "manifest-read-too-many-frame-origins";
    /// A `package.ipe` refusal: read frame origin twice.
    manifest_read_frame_origin_twice(raw) = "manifest-read-frame-origin-twice";
    /// A `package.ipe` refusal: read frame origins refused.
    manifest_read_frame_origins_refused(refusal) = "manifest-read-frame-origins-refused";
    /// A `package.ipe` refusal: read unknown desktop field.
    manifest_read_unknown_desktop_field(got, expected) = "manifest-read-unknown-desktop-field";
    /// A `package.ipe` refusal: read unknown mobile field.
    manifest_read_unknown_mobile_field(got, expected) = "manifest-read-unknown-mobile-field";
    /// A `package.ipe` refusal: read unknown push field.
    manifest_read_unknown_push_field(got, expected) = "manifest-read-unknown-push-field";
    /// A `package.ipe` refusal: read push needs apns.
    manifest_read_push_needs_apns = "manifest-read-push-needs-apns";
    /// A `package.ipe` refusal: read push needs fcm.
    manifest_read_push_needs_fcm = "manifest-read-push-needs-fcm";
    /// A `package.ipe` refusal: read unknown apns.
    manifest_read_unknown_apns(got) = "manifest-read-unknown-apns";
    /// A `package.ipe` refusal: read unknown fcm field.
    manifest_read_unknown_fcm_field(got, expected) = "manifest-read-unknown-fcm-field";
    /// A `package.ipe` refusal: read fcm incomplete.
    manifest_read_fcm_incomplete = "manifest-read-fcm-incomplete";
    /// A `package.ipe` refusal: read fcm refused.
    manifest_read_fcm_refused(field, refusal) = "manifest-read-fcm-refused";
    /// A `package.ipe` refusal: read unknown orientation.
    manifest_read_unknown_orientation(got) = "manifest-read-unknown-orientation";
    /// A `package.ipe` refusal: read unknown browser field.
    manifest_read_unknown_browser_field(got, expected) = "manifest-read-unknown-browser-field";
    /// A `package.ipe` refusal: read int range.
    manifest_read_int_range(field, got) = "manifest-read-int-range";
    /// A `package.ipe` refusal: read int literal.
    manifest_read_int_literal(field) = "manifest-read-int-literal";
    /// A `package.ipe` refusal: read unknown wasm setting.
    manifest_read_unknown_wasm_setting(got) = "manifest-read-unknown-wasm-setting";
    /// A `package.ipe` refusal: read unknown wasm field.
    manifest_read_unknown_wasm_field(got, expected) = "manifest-read-unknown-wasm-field";
    /// A `package.ipe` refusal: read wasm mode required.
    manifest_read_wasm_mode_required = "manifest-read-wasm-mode-required";
    /// A `package.ipe` refusal: read wasm mode renamed.
    manifest_read_wasm_mode_renamed(retired) = "manifest-read-wasm-mode-renamed";
    /// A `package.ipe` refusal: read unknown wasm mode.
    manifest_read_unknown_wasm_mode(got) = "manifest-read-unknown-wasm-mode";
    /// A `package.ipe` refusal: read program name twice.
    manifest_read_program_name_twice(name) = "manifest-read-program-name-twice";
    /// A `package.ipe` refusal: read unknown program field.
    manifest_read_unknown_program_field(got, expected) = "manifest-read-unknown-program-field";
    /// A `package.ipe` refusal: read program name required.
    manifest_read_program_name_required = "manifest-read-program-name-required";
    /// A `package.ipe` refusal: read unknown shape.
    manifest_read_unknown_shape(got) = "manifest-read-unknown-shape";
    /// A `package.ipe` refusal: read invalid module.
    manifest_read_invalid_module(name) = "manifest-read-invalid-module";
    /// A `package.ipe` refusal: read unknown capability name.
    manifest_read_unknown_capability_name(error) = "manifest-read-unknown-capability-name";
    /// A `package.ipe` refusal: read unknown control model.
    manifest_read_unknown_control_model(got) = "manifest-read-unknown-control-model";
    /// A `package.ipe` refusal: read nullary capability.
    manifest_read_nullary_capability(ctor) = "manifest-read-nullary-capability";
    /// A `package.ipe` refusal: read not a capability.
    manifest_read_not_a_capability(ctor) = "manifest-read-not-a-capability";
    /// A `package.ipe` refusal: read js port axis required.
    manifest_read_js_port_axis_required = "manifest-read-js-port-axis-required";
    /// A `package.ipe` refusal: read unknown web capability.
    manifest_read_unknown_web_capability(got, valid) = "manifest-read-unknown-web-capability";
    /// A `package.ipe` refusal: read list of two.
    manifest_read_list_either(first, second) = "manifest-read-list-either";
    /// A `package.ipe` refusal: removed `capabilities.acceptsControl`.
    manifest_read_accepts_control_removed = "manifest-read-accepts-control-removed";
    /// A `package.ipe` refusal: removed program `shape`.
    manifest_read_program_shape_removed = "manifest-read-program-shape-removed";
    /// A `package.ipe` refusal: read list or last.
    manifest_read_list_or_last(rest, last) = "manifest-read-list-or-last";
    /// A `package.ipe` refusal: server entry refused unshown.
    manifest_server_entry_refused_unshown(refusal) = "manifest-server-entry-refused-unshown";
    /// A `package.ipe` refusal: server entry refused.
    manifest_server_entry_refused(raw, refusal) = "manifest-server-entry-refused";
    /// A `package.ipe` refusal: frame entry refused unshown.
    manifest_frame_entry_refused_unshown(refusal) = "manifest-frame-entry-refused-unshown";
    /// A `package.ipe` refusal: frame entry refused.
    manifest_frame_entry_refused(raw, refusal) = "manifest-frame-entry-refused";
    /// A `package.ipe` refusal: public env ill formed.
    manifest_public_env_ill_formed(name) = "manifest-public-env-ill-formed";
    /// A `package.ipe` refusal: public env secret.
    manifest_public_env_secret(name) = "manifest-public-env-secret";
    /// A `package.ipe` refusal: public env temp root.
    manifest_public_env_temp_root(name, roots) = "manifest-public-env-temp-root";
    /// A `package.ipe` refusal: public env home.
    manifest_public_env_home(name, homes) = "manifest-public-env-home";
    /// A `package.ipe` refusal: public env duplicate.
    manifest_public_env_duplicate(name, first) = "manifest-public-env-duplicate";
    /// The installable app's `icon` cannot be read beneath the project root.
    manifest_icon_unreadable(icon, reason) = "manifest-icon-unreadable";
    /// The installable app's `icon` is past the icon size cap.
    manifest_icon_too_large(icon, max) = "manifest-icon-too-large";
    /// The installable app's `icon` does not open with the PNG signature.
    manifest_icon_not_png(icon) = "manifest-icon-not-png";
    /// The installable app's `icon` has a missing or cut-short PNG header.
    manifest_icon_truncated_header(icon) = "manifest-icon-truncated-header";
    /// The installable app's `icon` declares a zero width or height.
    manifest_icon_zero_side(icon) = "manifest-icon-zero-side";
    /// The installable app's `icon` is not square.
    manifest_icon_not_square(icon, width, height) = "manifest-icon-not-square";
    /// The installable app's `icon` is smaller than the minimum side.
    manifest_icon_too_small(icon, side, min) = "manifest-icon-too-small";
    /// A manifest path is not a `package.ipe`.
    manifest_not_package_ipe(path, hint) = "manifest-not-package-ipe";
    /// A package name is not a single path component for a bundle.
    bundle_name_not_a_component(name) = "bundle-name-not-a-component";
    /// The emitted wasm bundle has no top-level `index.html`.
    mobile_bundle_no_index(dir) = "mobile-bundle-no-index";
    /// An entry of the emitted wasm bundle a mobile shell cannot place.
    mobile_bundle_unplaceable(path, reason) = "mobile-bundle-unplaceable";
    /// The emitted wasm bundle nests directories past the walk's depth ceiling.
    mobile_bundle_too_deep(limit, path) = "mobile-bundle-too-deep";
    /// The emitted wasm bundle holds more entries than the walk's ceiling.
    mobile_bundle_too_many(limit) = "mobile-bundle-too-many";
    /// The emitted wasm bundle's assets hold more bytes in all than the bundle's total.
    mobile_bundle_too_large(limit) = "mobile-bundle-too-large";
    /// The emitted wasm bundle was replaced between its collection and its copy.
    mobile_bundle_replaced(path) = "mobile-bundle-replaced";
    /// The bundle's `index.html` does not carry the one policy meta the pin admits.
    mobile_bundle_policy_mismatch(path) = "mobile-bundle-policy-mismatch";
    /// The bundle's `index.html` is larger than the pack reads.
    mobile_bundle_index_too_large(path, cap) = "mobile-bundle-index-too-large";
    /// A served bundle's asset name is outside the bundle path grammar.
    bundle_not_a_bundle_path(path, reason) = "bundle-not-a-bundle-path";
    /// `delivery.servers` names the Android shell's local asset origin.
    mobile_asset_origin_listed(origin) = "mobile-asset-origin-listed";
    /// A filesystem failure while walking the emitted wasm bundle.
    mobile_bundle_io(path, detail) = "mobile-bundle-io";
    /// A bundle entry's name is not UTF-8.
    mobile_asset_not_utf8 = "mobile-asset-not-utf8";
    /// A bundle entry's name is not one plain entry name.
    mobile_asset_bad_name = "mobile-asset-bad-name";
    /// A bundle entry is neither a regular file nor a directory.
    mobile_asset_kind(kind) = "mobile-asset-kind";
    /// A generate-only flag was given to an `ipe doc` subcommand.
    doc_generate_only_flag(sub, flag) = "doc-generate-only-flag";
    /// `--port` was given to an `ipe doc` subcommand other than `serve`.
    doc_port_serve_only(sub) = "doc-port-serve-only";
    /// A lookup-only flag was given to an `ipe doc` subcommand.
    doc_lookup_only_flag(sub, flag) = "doc-lookup-only-flag";
    /// An unknown `ipe doc --write-format` value.
    doc_unknown_write_format(format) = "doc-unknown-write-format";
    /// The standard-library documentation index could not be built.
    doc_stdlib_index_failed(detail) = "doc-stdlib-index-failed";
    /// The documentation bundle could not be built.
    doc_bundle_build_error(detail) = "doc-bundle-build-error";
    /// A docs-directory file is not named as a page.
    doc_overlay_name(path: &crate::style::TerminalSafe) = "doc-overlay-name";
    /// The docs-directory pages together pass the overlay read budget.
    doc_overlay_too_large(limit) = "doc-overlay-too-large";
    /// An `ipe doc <kind>:<key>` query named an unknown kind.
    doc_unknown_kind(prefix) = "doc-unknown-kind";
    /// An `ipe doc` term was empty or only whitespace.
    doc_query_empty = "doc-query-empty";
    /// An `ipe doc` term was longer than the query ceiling.
    doc_query_too_long(max) = "doc-query-too-long";
    /// An `ipe doc` term carried a control character or escape sequence.
    doc_query_control = "doc-query-control";
    /// The prompt asking which listed `ipe doc` entry to open.
    doc_pick_prompt(count) = "doc-pick-prompt";
    /// The answer to the `ipe doc` prompt named no listed entry.
    doc_pick_retry = "doc-pick-retry";
    /// The `ipe doc` prompt ended without opening an entry.
    doc_pick_none = "doc-pick-none";
    /// The progress label shown while a doc lookup reads documentation.
    doc_lookup_pending = "doc-lookup-pending";
    /// An `ipe doc <query>` short name matched more than one stdlib module.
    doc_ambiguous_module(query, candidates: &crate::text::TerminalBlock) = "doc-ambiguous-module";
    /// `ipe doc --type` matched no symbol.
    doc_type_no_match(query) = "doc-type-no-match";
    /// The kernel type table could not be read for `ipe doc`.
    doc_kernel_table_error(detail) = "doc-kernel-table-error";
    /// `ipe doc --type` was given a malformed type expression.
    doc_type_invalid_query(query, detail) = "doc-type-invalid-query";
    /// `ipe doc --type` matched no symbol, with a hint to broaden the query.
    doc_type_no_match_hint(query) = "doc-type-no-match-hint";
    /// An FFI cache entry is not owned by the user or another user can write it.
    ffi_cache_untrusted(path) = "ffi-cache-untrusted";
    /// The FFI cache's ownership cannot be verified on this platform.
    ffi_cache_unverifiable(path) = "ffi-cache-unverifiable";
    /// An FFI cache artifact is a symbolic link.
    ffi_cache_symlink(path) = "ffi-cache-symlink";
    /// An FFI cache directory component is a symbolic link or not a directory.
    ffi_cache_escapes(path) = "ffi-cache-escapes";
    /// An FFI cache artifact is not a regular file.
    ffi_cache_not_regular(path) = "ffi-cache-not-regular";
    /// An FFI cache directory lists more entries than the loader admits.
    ffi_cache_too_many_entries(path, max) = "ffi-cache-too-many-entries";
    /// A project module clashes with an installed FFI crate.
    ffi_module_clash(module, krate) = "ffi-module-clash";
    /// An FFI define type collides with an inspected opaque type.
    ffi_define_opaque_collision(krate, name) = "ffi-define-opaque-collision";
    /// Two installed FFI crates share one module slug.
    ffi_slug_collision(slug, first, second) = "ffi-slug-collision";
    /// Installed FFI crates bind one dependency name to two different sources.
    ffi_dependency_source_conflict(name, first, second) = "ffi-dependency-source-conflict";
    /// Installed FFI crates pin one dependency to two versions.
    ffi_dependency_pin_conflict(name, first, second) = "ffi-dependency-pin-conflict";
    /// Emitted FFI code names a dependency left out of the manifest.
    ffi_dropped_transitive(name, ident, site) = "ffi-dropped-transitive";
    /// Emitted FFI code names a lib identifier two declared packages share.
    ffi_shared_lib_ident(ident, first, second, site) = "ffi-shared-lib-ident";
    /// Emitted FFI code does not lex, so its crate references are unknown.
    ffi_emit_unlexable(site) = "ffi-emit-unlexable";
    /// An FFI binding marks a type transparent without its shape.
    ffi_transparent_without_shape(krate, name, binding) = "ffi-transparent-without-shape";
    /// An FFI crate claims the reserved asserted-call module.
    ffi_reserved_module_claimed(krate, module) = "ffi-reserved-module-claimed";
    /// An FFI wrapper uses the reserved asserted-shim prefix.
    ffi_reserved_wrapper_prefix(krate, wrapper, prefix) = "ffi-reserved-wrapper-prefix";
    /// A wrapper crate the catalog bound by path is no longer the directory below the project root.
    ffi_wrapper_moved(package, path) = "ffi-wrapper-moved";
    /// A project module takes the reserved asserted-call module name.
    ffi_reserved_module_exists(module) = "ffi-reserved-module-exists";
    /// Asserted calls were validated against an empty FFI catalog (an internal invariant).
    ffi_asserted_empty_catalog = "ffi-asserted-empty-catalog";
    /// `ipe add` could not prepare its scratch directory.
    ffi_add_scratch_dir(detail) = "ffi-add-scratch-dir";
    /// `ipe add` would bind a toolchain directory that exposes the cargo home.
    ffi_toolchain_bind_exposes_cargo_home(bind, cargo_home) = "ffi-toolchain-bind-exposes-cargo-home";
    /// `ipe add` found no cargo home to keep out of the jail.
    ffi_cargo_home_unresolved = "ffi-cargo-home-unresolved";
    /// `ipe add` refused a jail path that does not resolve or a home it cannot mask.
    ffi_jail_path_refused(detail) = "ffi-jail-path-refused";
    /// `ipe rust install` could not write the manifest.
    ffi_install_manifest_write_failed(detail) = "ffi-install-manifest-write-failed";
    /// `ipe rust install` could not write a manifest chunk.
    ffi_install_manifest_chunk_write_failed(detail) = "ffi-install-manifest-chunk-write-failed";
    /// FFI regeneration read malformed inspector JSON.
    ffi_regen_invalid_json(detail) = "ffi-regen-invalid-json";
    /// FFI regeneration read inspector output of an unexpected shape.
    ffi_regen_unexpected_shape(output) = "ffi-regen-unexpected-shape";
    /// FFI regeneration read an inspector item with no name.
    ffi_regen_item_unnamed(item) = "ffi-regen-item-unnamed";
    /// The inspector described a crate the project does not declare.
    ffi_inspection_crate_undeclared(name) = "ffi-inspection-crate-undeclared";
    /// The inspector described one crate twice.
    ffi_inspection_crate_repeated(name) = "ffi-inspection-crate-repeated";
    /// The inspector did not describe a declared crate.
    ffi_inspection_crate_missing(name) = "ffi-inspection-crate-missing";
    /// `ipe rust install` read malformed inspector JSON.
    ffi_install_invalid_json(detail) = "ffi-install-invalid-json";
    /// `ipe rust install` read inspector output of an unexpected shape.
    ffi_install_unexpected_shape(output) = "ffi-install-unexpected-shape";
    /// A legacy define table names no crate among several.
    ffi_define_crate_ambiguous(kind, name) = "ffi-define-crate-ambiguous";
    /// The inspection JSON is not an object, with the parse detail.
    ffi_inspection_not_object_detail(detail) = "ffi-inspection-not-object-detail";
    /// The inspection JSON is not an object.
    ffi_inspection_not_object = "ffi-inspection-not-object";
    /// The inspection's `functions` field is not an array.
    ffi_inspection_functions_not_array = "ffi-inspection-functions-not-array";
    /// A foreign `Opaque` names a type the crate does not report.
    ffi_opaque_unknown_type(name, rust_type, krate) = "ffi-opaque-unknown-type";
    /// A foreign `Opaque` names a type the inspector surfaced as a value.
    ffi_opaque_is_transparent(name, rust_type) = "ffi-opaque-is-transparent";
    /// A foreign `Opaque` names a type reported without a Rust path.
    ffi_opaque_without_path(name, rust_type) = "ffi-opaque-without-path";
    /// A foreign `Opaque` is declared twice over different types.
    ffi_opaque_declared_twice(name) = "ffi-opaque-declared-twice";
    /// A refusal at a source location.
    located_refusal(file, line, col, reason) = "located-refusal";
    /// `ipe init` was asked to reshape an existing project.
    init_shape_fixed(existing, stated) = "init-shape-fixed";
    /// `ipe init`'s shape positional and `--shape` disagree.
    init_shape_disagrees(positional, flag) = "init-shape-disagrees";
    /// `ipe init` was given a web runtime for a non-web shape.
    init_runtime_needs_web(runtime, shape) = "init-runtime-needs-web";
    /// `ipe init` was given an unknown shape word.
    init_unknown_shape(word) = "init-unknown-shape";
    /// `ipe init` positionals typed as shape then directory.
    init_swapped_positionals(word, command) = "init-swapped-positionals";
    /// `ipe init` was given an unknown runtime word.
    init_unknown_runtime(word, runtime) = "init-unknown-runtime";
    /// `ipe init`'s shape prompt was answered with an unknown choice.
    init_unknown_shape_choice(word) = "init-unknown-shape-choice";
    /// `ipe init`'s runtime prompt was answered with an unknown choice.
    init_unknown_runtime_choice(word, runtime) = "init-unknown-runtime-choice";
    /// `ipe init` could not derive a project name.
    init_no_project_name(target) = "init-no-project-name";
    /// `ipe init` named the package by a name derived from the directory name.
    init_derived_name(dir: &crate::style::TerminalSafe, name) = "init-derived-name";
    /// `ipe init` named the package by a name derived from a directory name too long to show.
    init_derived_name_unshown(name) = "init-derived-name-unshown";
    /// `ipe init` could derive no package name from the directory name.
    init_no_derivable_name(dir: &crate::style::TerminalSafe, why) = "init-no-derivable-name";
    /// `ipe init` could derive no package name from a directory name too long to show.
    init_no_derivable_name_unshown(why) = "init-no-derivable-name-unshown";
    /// `ipe init`'s question before restoring a missing managed file.
    init_restore_ask(file) = "init-restore-ask";
    /// `ipe init`'s question before replacing an existing managed file.
    init_overwrite_ask(file) = "init-overwrite-ask";
    /// `ipe init` wrote a missing managed file.
    init_restored(file) = "init-restored";
    /// `ipe init` backed up a managed file, then replaced it.
    init_backed_up(file, backup) = "init-backed-up";
    /// `ipe init` kept an existing managed file as asked.
    init_kept_unchanged(file) = "init-kept-unchanged";
    /// `ipe init` kept an existing managed file with no terminal to ask on.
    init_kept_no_tty(file) = "init-kept-no-tty";
    /// `ipe init` kept a managed name it did not read.
    init_kept_unread(file, reason) = "init-kept-unread";
    /// `ipe init` kept a managed file created while it was writing it.
    init_kept_appeared(file) = "init-kept-appeared";
    /// `ipe init` kept a managed file changed while it was replacing it.
    init_kept_changed(file) = "init-kept-changed";
    /// `ipe init` kept a managed file with every backup slot taken.
    init_kept_backups_full(file, dir) = "init-kept-backups-full";
    /// `ipe init` found every managed file in place.
    init_nothing_to_do = "init-nothing-to-do";
    /// `ipe init`'s pointer to the coding-agent authoring guide.
    init_guide_pointer(term) = "init-guide-pointer";
    /// GitHub returned a verification URL off `https://github.com`.
    login_verification_url_refused = "login-verification-url-refused";
    /// The device code expired before approval.
    login_code_expired_before_approval = "login-code-expired-before-approval";
    /// GitHub returned a malformed token.
    login_token_malformed = "login-token-malformed";
    /// The authorization was denied.
    login_denied = "login-denied";
    /// The device code expired.
    login_code_expired = "login-code-expired";
    /// GitHub reported an unrecognised status.
    login_github_reported(status: &crate::style::TerminalSafe) = "login-github-reported";
    /// GitHub's response carried neither a token nor a status.
    login_response_unrecognised = "login-response-unrecognised";
    /// `curl` could not be launched for the OAuth request.
    login_curl_unavailable(detail) = "login-curl-unavailable";
    /// The OAuth request failed while waiting for `curl`.
    login_curl_wait_failed(detail) = "login-curl-wait-failed";
    /// The OAuth request failed.
    login_request_failed(detail: &crate::style::TerminalSafe) = "login-request-failed";
    /// GitHub's response is not JSON.
    login_response_not_json(detail) = "login-response-not-json";
    /// GitHub's response lacks a field.
    login_response_missing(key) = "login-response-missing";
    /// No config directory could be determined for the token.
    login_config_dir_unknown = "login-config-dir-unknown";
    /// A directory or file could not be created for the token.
    login_create_failed(path, detail) = "login-create-failed";
    /// The token file could not be written.
    login_write_failed(path, detail) = "login-write-failed";
    /// The token file could not be moved into place.
    login_move_failed(path, detail) = "login-move-failed";
    /// The token file could not be removed.
    login_remove_failed(path, detail) = "login-remove-failed";
    /// The token cannot be stored owner-only on this platform.
    login_token_store_unsupported = "login-token-store-unsupported";
    /// A token file or its directory is not private to the invoking user.
    login_secret_not_owner_only(path) = "login-secret-not-owner-only";
    /// The token's directory is a symbolic link.
    login_secret_symlinked_dir(path) = "login-secret-symlinked-dir";
    /// A token file's name is held by something other than a regular file.
    login_secret_not_regular_file(path) = "login-secret-not-regular-file";
    /// The per-user cache salt's directory is a symbolic link.
    build_cache_dir_symlinked(path) = "build-cache-dir-symlinked";
    /// The per-user cache salt's directory, or an ancestor, is not private.
    build_cache_dir_untrusted(path) = "build-cache-dir-untrusted";
    /// `ipe login --status`: a well-formed token is stored.
    login_status_logged_in(path) = "login-status-logged-in";
    /// `ipe login --status`: the token file exists but does not parse.
    login_status_corrupt(path) = "login-status-corrupt";
    /// `ipe login --status`: the token file is not private to the invoking user.
    login_status_exposed(path) = "login-status-exposed";
    /// `ipe login --status`: the token's directory is a symbolic link.
    login_status_symlinked_dir(path) = "login-status-symlinked-dir";
    /// `ipe login --status`: the token's directory, or an ancestor, is not private.
    login_status_dir_untrusted(path) = "login-status-dir-untrusted";
    /// `ipe login --status`: no token is stored.
    login_status_not_logged_in = "login-status-not-logged-in";
    /// `ipe login` stored the token.
    login_stored(path) = "login-stored";
    /// `ipe login --logout` found no token to remove.
    login_logout_nothing = "login-logout-nothing";
    /// `ipe login --logout` removed the token.
    login_logout_removed(path) = "login-logout-removed";
    /// The device-flow prompt: what the grant is for, where to go, and the code.
    login_device_prompt(purpose, url, code: &crate::style::TerminalSafe) = "login-device-prompt";
    /// What the publish-token grant is for.
    login_grant_purpose_publish = "login-grant-purpose-publish";
    /// What the one-shot signing-key-registration grant is for.
    login_grant_purpose_signing_key(scope) = "login-grant-purpose-signing-key";
    /// `ipe login --status`: the signing key comes from the environment variable.
    signing_key_status_env(path: &crate::style::TerminalSafe, env) = "signing-key-status-env";
    /// `ipe login --status`: the environment variable names no usable key.
    signing_key_status_env_unusable(env) = "signing-key-status-env-unusable";
    /// `ipe login --status`: the signing key `ipe login` generated.
    signing_key_status_stored(path: &crate::style::TerminalSafe) = "signing-key-status-stored";
    /// `ipe login --status`: the stored signing key is not private to the invoking user.
    signing_key_status_stored_exposed(path: &crate::style::TerminalSafe, settings) = "signing-key-status-stored-exposed";
    /// `ipe login --status`: something other than a usable key file holds the stored key's name.
    signing_key_status_stored_unusable(path: &crate::style::TerminalSafe) = "signing-key-status-stored-unusable";
    /// `ipe login --status`: the stored key's directory is a symbolic link.
    signing_key_status_symlinked_dir(path: &crate::style::TerminalSafe) = "signing-key-status-symlinked-dir";
    /// `ipe login --status`: the stored key's directory, or an ancestor, is not private.
    signing_key_status_dir_untrusted(path: &crate::style::TerminalSafe, settings) = "signing-key-status-dir-untrusted";
    /// `ipe login --status`: no signing key is configured.
    signing_key_status_none = "signing-key-status-none";
    /// Signing-key setup found a usable key already configured.
    signing_key_already_configured(path: &crate::style::TerminalSafe) = "signing-key-already-configured";
    /// Signing-key setup found the environment variable set but unusable.
    signing_key_env_unusable(env) = "signing-key-env-unusable";
    /// The user declined signing-key setup.
    signing_key_declined(env) = "signing-key-declined";
    /// A signing key was generated, registered, and stored.
    signing_key_registered(path: &crate::style::TerminalSafe, settings) = "signing-key-registered";
    /// The consent question before generating and registering a signing key.
    signing_key_consent_question(path: &crate::style::TerminalSafe, scope, revoke_url) = "signing-key-consent-question";
    /// No signing key is configured and no terminal is available to set one up.
    signing_key_hint_no_terminal = "signing-key-hint-no-terminal";
    /// `ipe login --signing-key` without an interactive terminal.
    signing_key_needs_terminal = "signing-key-needs-terminal";
    /// No config directory could be determined for the signing key.
    signing_key_no_config_dir = "signing-key-no-config-dir";
    /// This host cannot keep the signing key's private half owner-only.
    signing_key_store_unsupported(env) = "signing-key-store-unsupported";
    /// A signing-key file or its directory is not private to the invoking user.
    signing_key_not_owner_only(path: &crate::style::TerminalSafe, env) = "signing-key-not-owner-only";
    /// The signing key's directory is a symbolic link.
    signing_key_symlinked_dir(path: &crate::style::TerminalSafe) = "signing-key-symlinked-dir";
    /// The stored key is already registered on GitHub but is not private to the
    /// invoking user; it must be revoked, never silently replaced.
    signing_key_stored_exposed(path: &crate::style::TerminalSafe, settings) = "signing-key-stored-exposed";
    /// A non-key entry occupies a signing-key file name.
    signing_key_occupied(path: &crate::style::TerminalSafe) = "signing-key-occupied";
    /// The config directory cannot hold the hard links key storage relies on.
    signing_key_link_unsupported(dir: &crate::style::TerminalSafe, detail: &crate::style::TerminalSafe, env) = "signing-key-link-unsupported";
    /// The OS random-number generator failed.
    signing_key_generation_failed = "signing-key-generation-failed";
    /// A filesystem step before registration failed.
    signing_key_write_failed(path: &crate::style::TerminalSafe, detail: &crate::style::TerminalSafe) = "signing-key-write-failed";
    /// Registration failed and the local key was removed.
    signing_key_registration_failed(reason: &crate::text::Message) = "signing-key-registration-failed";
    /// The key is registered on GitHub but could not be stored locally.
    signing_key_commit_failed(path: &crate::style::TerminalSafe, detail: &crate::style::TerminalSafe, title, settings) = "signing-key-commit-failed";
    /// The key-registration device-flow authorization failed.
    signing_key_authorization_failed(reason: &crate::style::TerminalSafe) = "signing-key-authorization-failed";
    /// GitHub refused the signing key.
    signing_key_refused(status, message: &crate::style::TerminalSafe) = "signing-key-refused";
    /// The key-registration request got no HTTP answer.
    signing_key_unreachable(reason: &crate::style::TerminalSafe) = "signing-key-unreachable";
    /// `ipe add` was given a malformed version requirement.
    pkg_invalid_requirement(requirement, detail) = "pkg-invalid-requirement";
    /// The usage line of `ipe add` / `ipe remove`.
    pkg_usage(command, argument) = "pkg-usage";
    /// `ipe package publish`'s `--fork` is not a GitHub account.
    publish_fork_not_login(raw, refusal) = "publish-fork-not-login";
    /// `ipe package publish`'s `--index` is not an `owner/name` repository.
    publish_index_not_repo(raw) = "publish-index-not-repo";
    /// `ipe package publish`'s source URL is not a GitHub repository.
    publish_source_not_github(source) = "publish-source-not-github";
    /// `ipe package publish`'s source URL carries a user name or token.
    publish_source_userinfo = "publish-source-userinfo";
    /// The package directory is below its git repository's root.
    publish_not_repository_root(source_root) = "publish-not-repository-root";
    /// HEAD moved while `ipe package publish` ran.
    publish_head_moved = "publish-head-moved";
    /// git could not check out the commit `ipe package publish` pins.
    publish_export_failed(detail) = "publish-export-failed";
    /// `ipe package publish` found no `package.ipe` in the directory.
    publish_no_manifest(path) = "publish-no-manifest";
    /// `ipe package publish` was given a path that is neither a project nor a manifest.
    publish_not_a_package(path) = "publish-not-a-package";
    /// `ipe package publish` found no version in the manifest.
    publish_no_version(name) = "publish-no-version";
    /// `ipe package publish` refused the source URL.
    publish_source_refused(detail) = "publish-source-refused";
    /// `ipe package publish` refused the revision.
    publish_rev_refused(detail) = "publish-rev-refused";
    /// `ipe package publish`'s `--rev` resolved to a non-SHA.
    publish_rev_not_sha(detail) = "publish-rev-not-sha";
    /// `ipe package publish`'s `HEAD` did not resolve to a full SHA.
    publish_head_not_sha(detail) = "publish-head-not-sha";
    /// `ipe package publish --fresh` outside the reserved probe.
    publish_fresh_refused(name) = "publish-fresh-refused";
    /// The emitted `fn main` anchor is absent from the build.
    run_main_anchor_absent = "run-main-anchor-absent";
    /// The emitted source holds more than one `fn main` anchor line.
    run_main_anchor_ambiguous = "run-main-anchor-ambiguous";
    /// An emitted source's prior floor block is not one ipe wrote.
    run_floor_block_malformed = "run-floor-block-malformed";
    /// A jail profile does not parse.
    run_profile_unparsable(code, detail) = "run-profile-unparsable";
    /// A declared program entry outside `Main` is not yet buildable.
    build_entry_not_main(module) = "build-entry-not-main";
    /// `ipe pack` is retired.
    pack_retired = "pack-retired";
    /// `ipe dev build` found no binary after a successful `cargo build`.
    build_binary_missing(path) = "build-binary-missing";
    /// `ipe release` found no binary after a successful `cargo build`.
    release_binary_missing(path) = "release-binary-missing";
    /// `ipe release` found no app binary after a successful `cargo build`.
    release_app_binary_missing(path) = "release-app-binary-missing";
    /// An emitted crate's `Cargo.toml` names no plain `[package] name`.
    emitted_crate_name_unreadable(path) = "emitted-crate-name-unreadable";
    /// A native-bearing release refused the `ipe_wrapper` source it builds.
    cli_wrapper_source_refused(root, reason) = "cli-wrapper-source-refused";
    /// The wrapper source's build-time crate path has no workspace root.
    wrapper_source_no_build_root = "wrapper-source-no-build-root";
    /// The host cannot prove the wrapper source's ownership.
    wrapper_source_unsupported = "wrapper-source-unsupported";
    /// A wrapper source path is absent or not owner-trusted.
    wrapper_source_unproven(path) = "wrapper-source-unproven";
    /// A wrapper source manifest could not be read within the cap.
    wrapper_source_unreadable(path) = "wrapper-source-unreadable";
    /// A wrapper source manifest is not valid TOML.
    wrapper_source_unparsable(path) = "wrapper-source-unparsable";
    /// The wrapper source's root manifest has no `[workspace]` table.
    wrapper_source_not_workspace = "wrapper-source-not-workspace";
    /// The wrapper source's workspace does not list the wrapper member.
    wrapper_source_member_undeclared(member) = "wrapper-source-member-undeclared";
    /// The wrapper source's member manifest names another package.
    wrapper_source_package_mismatch(package) = "wrapper-source-package-mismatch";
    /// `ipe release run` was given a target with no run form.
    cli_no_run_form(target) = "cli-no-run-form";
    /// The `ipe release build` form a no-run-form target builds with.
    cli_no_run_form_hint(form) = "cli-no-run-form-hint";
    /// `ipe release run <dir>` given a directory and build arguments together.
    release_run_artifact_flags(dir) = "release-run-artifact-flags";
    /// `ipe release run <dir>` found a bundle missing one of its three files.
    release_run_bundle_incomplete(dir, missing) = "release-run-bundle-incomplete";
    /// `ipe release run <dir>` found a lone wrapper with no app and profile to verify.
    release_run_wrapper_unverifiable(dir) = "release-run-wrapper-unverifiable";
    /// `wasm-bindgen` failed while bundling a `web client` build.
    wasm_bindgen_failed(code, version) = "wasm-bindgen-failed";
    /// A `web client` bundle was published.
    wasm_bundle_ready(www, size, wasm) = "wasm-bundle-ready";
    /// `ipe dev run` serves a `web client` bundle on loopback.
    bundle_serving(www, url) = "bundle-serving";
    /// `ipe doc --serve` serves the doc preview on loopback.
    doc_serve_serving(url) = "doc-serve-serving";
    /// No browser opened on a served URL.
    serve_open_failed(url) = "serve-open-failed";
    /// The port `IPE_WEB_PORT` pins for a served bundle is already in use.
    serve_port_taken(port, var) = "serve-port-taken";
    /// A wasm build's JSON record named no `.wasm` artifact.
    wasm_artifact_missing(triple, dir) = "wasm-artifact-missing";
    /// A wasm build's JSON record named two `.wasm` artifacts.
    wasm_artifact_ambiguous(triple, dir) = "wasm-artifact-ambiguous";
    /// `ipe dev run --record`/`--replay` on a program with no recordable session.
    session_no_recordable(flag, name) = "session-no-recordable";
    /// `ipe dev run --record`/`--replay` with `--target wasi`.
    session_native_only(flag) = "session-native-only";
    /// `ipe dev run --record`/`--replay` on a program that can link Rust FFI.
    session_ffi_unproven(flag) = "session-ffi-unproven";
    /// `ipe dev run --record` with `--replay`.
    session_flags_exclusive(first, second) = "session-flags-exclusive";
    /// `ipe dev run --replay` with no recorded log or trace in the output root.
    replay_no_default_log(typed, trace) = "replay-no-default-log";
    /// `ipe dev run --replay <log>` naming no regular file.
    replay_log_missing(path) = "replay-log-missing";
    /// A run program exited non-zero.
    program_exited(program, code) = "program-exited";
    /// `cargo metadata` failed.
    cargo_metadata_failed(dir, detail) = "cargo-metadata-failed";
    /// `cargo metadata` emitted malformed JSON.
    cargo_metadata_unparsable(detail) = "cargo-metadata-unparsable";
    /// `cargo metadata` reported no target directory.
    cargo_metadata_no_target_dir = "cargo-metadata-no-target-dir";
    /// An emitted crate's `Cargo.lock` disagrees with the pinned dependency set.
    cli_lock_drift(lock, drift) = "cli-lock-drift";
    /// A lock locks a registry crate the pinned set does not hold.
    lock_drift_unpinned(name, version) = "lock-drift-unpinned";
    /// The project's own requirement moved a pinned crate.
    lock_drift_moved_by_project(name, locked, pinned, project) = "lock-drift-moved-by-project";
    /// A user crate's requirement moved a pinned crate.
    lock_drift_moved_by_crate(name, locked, pinned, requester, version) = "lock-drift-moved-by-crate";
    /// A pinned crate moved, with no requester found in the lock.
    lock_drift_moved_unrequested(name, locked, pinned) = "lock-drift-moved-unrequested";
    /// ipe's own emitted graph moved a pinned crate.
    lock_drift_moved_internal(name, locked, pinned) = "lock-drift-moved-internal";
    /// A crates.io crate locked without a checksum.
    lock_drift_unchecksummed(name, version) = "lock-drift-unchecksummed";
    /// ipe's own emitted graph locked a crates.io crate without a checksum.
    lock_drift_unchecksummed_internal(name, version) = "lock-drift-unchecksummed-internal";
    /// A pinned version locked with another checksum.
    lock_drift_checksum(name, version) = "lock-drift-checksum";
    /// A lock takes a crate from a source other than crates.io.
    lock_drift_foreign_source(name, source) = "lock-drift-foreign-source";
    /// A lock the closed lockfile grammar does not read.
    lock_drift_unparsable(reason) = "lock-drift-unparsable";
    /// The wrapper workspace lock is not the embedded pinned set.
    lock_drift_wrapper_differs = "lock-drift-wrapper-differs";
    /// The pinned set embedded in `ipe` does not parse.
    lock_drift_set_unreadable(reason) = "lock-drift-set-unreadable";
    /// A lock that is not UTF-8.
    lock_parse_not_utf8 = "lock-parse-not-utf8";
    /// A lock that is not TOML.
    lock_parse_not_toml = "lock-parse-not-toml";
    /// A lock of another format version.
    lock_parse_format_version(expected) = "lock-parse-format-version";
    /// A lock key the grammar does not know.
    lock_parse_unknown_key(key) = "lock-parse-unknown-key";
    /// A lock key holding a value of the wrong shape.
    lock_parse_malformed(field) = "lock-parse-malformed";
    /// The pinned set names a source other than crates.io.
    pinned_set_foreign_source(name, source) = "pinned-set-foreign-source";
    /// The pinned set locks a registry crate without a checksum.
    pinned_set_missing_checksum(name, version) = "pinned-set-missing-checksum";
    /// `ipe explain` moved to `ipe doc`.
    explain_moved = "explain-moved";
    /// The retired coverage spelling, answered with the command that checks coverage.
    doc_check_moved = "doc-check-moved";
    /// No app binary after a successful `cargo build`.
    app_binary_missing(path) = "app-binary-missing";
    /// The `ipe` binary could not be located to build wasm.
    wasm_ipe_binary_unknown(detail) = "wasm-ipe-binary-unknown";
    /// The mobile shell's `web client` bundle build failed.
    mobile_wasm_build_failed(code) = "mobile-wasm-build-failed";
    /// A `web client desktop` project accepts push or names push identifiers.
    client_desktop_push = "client-desktop-push";
    /// A `web client desktop` bundle id cannot key the app's storage directory.
    client_desktop_storage_key(id, reason) = "client-desktop-storage-key";
    /// A `web client desktop` project pins a loopback server.
    client_desktop_local_origin(origin) = "client-desktop-local-origin";
    /// `--emit-permissions` failed.
    emit_permissions_failed(verb, detail) = "emit-permissions-failed";
    /// `ipe package validate-entry` was given more than one path.
    package_validate_entry_single_path = "package-validate-entry-single-path";
    /// `ipe package audit-entry` found nothing new to audit.
    audit_entry_nothing_new(name) = "audit-entry-nothing-new";
    /// `ipe upgrade` on a platform without the installer.
    upgrade_unsupported_platform(command) = "upgrade-unsupported-platform";
    /// `ipe upgrade`'s installer could not be launched.
    upgrade_installer_launch_failed(detail) = "upgrade-installer-launch-failed";
    /// `ipe upgrade` could not download the installer.
    upgrade_installer_download_failed(detail) = "upgrade-installer-download-failed";
    /// `ipe upgrade`'s installer could not be waited on.
    upgrade_installer_wait_failed(detail) = "upgrade-installer-wait-failed";
    /// `ipe upgrade`'s installer exited before reading its whole script.
    upgrade_installer_short_feed(detail) = "upgrade-installer-short-feed";
    /// `ipe upgrade`'s installer exited non-zero.
    upgrade_installer_failed = "upgrade-installer-failed";
    /// An output path that is a symbolic link.
    output_symlink(path) = "output-symlink";
    /// An output path that exists and is not a directory.
    output_not_a_directory(path) = "output-not-a-directory";
    /// An output directory holding files but no ownership marker.
    output_not_ipe_owned(path, marker) = "output-not-ipe-owned";
    /// An output that is the project root.
    output_project_root(path) = "output-project-root";
    /// An output that encloses the project.
    output_contains_project(out, project) = "output-contains-project";
    /// An output inside the project's source root.
    output_inside_sources(out, sources) = "output-inside-sources";
    /// A project whose source root cannot be resolved.
    output_unresolved_sources(path) = "output-unresolved-sources";
    /// A user-bound output inside a tree ipe owns.
    output_inside_ipe_owned(out, owner) = "output-inside-ipe-owned";
    /// A user-bound output inside a directory an ipe claim is turning into ipe's.
    output_inside_claim(out, owner, claim) = "output-inside-claim";
    /// An output inside a version-control metadata directory.
    output_inside_vcs(out, dir) = "output-inside-vcs";
    /// An output inside an ipe cache namespace.
    output_inside_cache_namespace(out, namespace) = "output-inside-cache-namespace";
    /// An output with a `..` that does not climb out of a plain existing directory.
    output_parent_traversal(path) = "output-parent-traversal";
    /// An output that names no single absolute place on every platform.
    output_unplaceable(path) = "output-unplaceable";
    /// A relative output walked on from a working directory that names no single absolute place.
    output_unplaceable_cwd(cwd, request) = "output-unplaceable-cwd";
    /// A listed entry whose name no held handle can open.
    output_unnameable_entry(path) = "output-unnameable-entry";
    /// An eject output that is not absent or empty.
    output_not_fresh(path) = "output-not-fresh";
    /// A handed-over tree with no `Cargo.lock`.
    output_handover_unlocked(path) = "output-handover-unlocked";
    /// A handed-over tree holding the build cache.
    output_handover_cache(path, cache) = "output-handover-cache";
    /// A product path with a component other than a plain name.
    output_unsafe_component(path) = "output-unsafe-component";
    /// A walked file that resolves outside the project.
    output_outside_project(path, root) = "output-outside-project";
    /// An owned directory whose path now names a different directory.
    output_replaced(path) = "output-replaced";
    /// A directory tree nested past the walk's depth ceiling.
    output_too_deep(path, limit) = "output-too-deep";
    /// A path on or under a Windows reparse point.
    output_reparse_point(path) = "output-reparse-point";
    /// An entry another program holds open, so ipe cannot remove or replace it.
    output_in_use(path) = "output-in-use";
    /// A file the system refuses to let ipe replace.
    output_replace_denied(path) = "output-replace-denied";
    /// An output directory another ipe process is still claiming past the wait bound.
    output_claim_busy(path, waited, claim) = "output-claim-busy";
    /// An output directory on a filesystem that refused the claim's file lock.
    output_claim_lock_unavailable(path, kind) = "output-claim-lock-unavailable";
    /// An unfinished claim with foreign entries beside its marker.
    output_claim_interrupted(path, marker, claim) = "output-claim-interrupted";
    /// A crashed claim that left a marker ipe cannot read as genuine.
    output_claim_marker_unfinished(path, marker) = "output-claim-marker-unfinished";
    /// An output directory a claim is running on, or a crashed claim left.
    output_claim_in_flight(path) = "output-claim-in-flight";
    /// A GitHub login with nothing before its optional `[bot]` suffix.
    login_empty = "login-empty";
    /// A GitHub login past the length ceiling.
    login_too_long(max) = "login-too-long";
    /// A GitHub login holding a forbidden character.
    login_forbidden_byte = "login-forbidden-byte";
    /// A GitHub login starting or ending with a hyphen.
    login_edge_hyphen = "login-edge-hyphen";
    /// A GitHub login holding consecutive hyphens.
    login_double_hyphen = "login-double-hyphen";
    /// No proven publisher identity was presented.
    blessing_no_proven_identity = "blessing-no-proven-identity";
    /// The proven identity differs from the claimed publisher.
    blessing_identity_mismatch(proven, claimed) = "blessing-identity-mismatch";
    /// The proven identity is not the blessed first-party publisher.
    blessing_not_blessed(proven, blessed) = "blessing-not-blessed";
    /// `ipe package audit-entry --attested-actor` given a non-login.
    attested_actor_not_login(raw, refusal) = "attested-actor-not-login";
    /// `ipe package audit --publisher` given a non-login.
    audit_publisher_not_login(value, refusal) = "audit-publisher-not-login";
    /// `ipe package publish` from a source whose owner is not a login.
    publish_source_owner_not_login(refusal) = "publish-source-owner-not-login";
    /// `ipe package publish --fresh` without a proven blessed publisher.
    publish_fresh_needs_blessing(name, reason) = "publish-fresh-needs-blessing";
    /// A blessing proof that does not cover the claimed publisher.
    publish_fresh_claim_not_covered(claimed) = "publish-fresh-claim-not-covered";
    /// An index `source` that is an injection-shaped or off-alphabet network URL.
    index_source_url_invalid(pkg: &crate::package_name::PackageName, raw: &crate::style::TerminalSafe) = "index-source-url-invalid";
    /// An index `source` URL whose `[user@]host[:port]` is not a plain name.
    index_source_url_authority(pkg: &crate::package_name::PackageName, raw: &crate::style::TerminalSafe) = "index-source-url-authority";
    /// An index `source` URL `git` would split into another host than its own.
    index_source_url_path(pkg: &crate::package_name::PackageName, raw: &crate::style::TerminalSafe) = "index-source-url-path";
    /// An index `source` that is not an `https://` or `ssh://` URL.
    index_source_url_not_network(pkg: &crate::package_name::PackageName, raw: &crate::style::TerminalSafe) = "index-source-url-not-network";
    /// A lockfile escape `source` that is neither a network URL nor an absolute local location.
    lock_escape_source_invalid(pkg: &crate::package_name::PackageName, raw: &crate::style::TerminalSafe) = "lock-escape-source-invalid";
    /// An index `source` that names a network share or device.
    index_source_url_remote(pkg: &crate::package_name::PackageName, kind, raw: &crate::style::TerminalSafe) = "index-source-url-remote";
    /// An index `source` on the plaintext `git://` transport.
    index_source_url_plaintext(pkg: &crate::package_name::PackageName, raw: &crate::style::TerminalSafe) = "index-source-url-plaintext";
    /// An index `rev` shaped like an injection.
    index_rev_injection(pkg: &crate::package_name::PackageName, raw: &crate::style::TerminalSafe) = "index-rev-injection";
    /// A recorded `rev` that is not a full commit SHA.
    index_rev_not_immutable(pkg: &crate::package_name::PackageName, raw: &crate::style::TerminalSafe, remedy) = "index-rev-not-immutable";
    /// How to recover from a checkout whose commit is not a SHA-1.
    index_rev_remedy_sha1 = "index-rev-remedy-sha1";
    /// A requested rev that is hex-shaped but mixed-case.
    index_rev_mixed_case_hex(pkg: &crate::package_name::PackageName, raw: &crate::style::TerminalSafe) = "index-rev-mixed-case-hex";
    /// An index `sha256` that is not a content hash.
    index_sha256_invalid(pkg: &crate::package_name::PackageName, raw: &crate::style::TerminalSafe) = "index-sha256-invalid";
    /// An index entry that exists but cannot be read.
    index_entry_unreadable(name: &crate::package_name::PackageName, detail) = "index-entry-unreadable";
    /// `ipe add` of a package the index does not list.
    add_package_not_in_index(name: &crate::package_name::PackageName) = "add-package-not-in-index";
    /// `ipe add` could not read an index entry.
    add_index_entry_unreadable(name: &crate::package_name::PackageName, kind) = "add-index-entry-unreadable";
    /// `ipe add` got no readable registry answer and has no local index checkout.
    add_registry_unreachable(name: &crate::package_name::PackageName, registry, var) = "add-registry-unreachable";
    /// A package's published versions are unknown: no registry answer, no checkout.
    registry_entry_unreachable(name: &crate::package_name::PackageName, registry, var) = "registry-entry-unreachable";
    /// A package's published versions are unknown: the registry is disabled, no checkout.
    registry_entry_no_source(name: &crate::package_name::PackageName, url_var, var) = "registry-entry-no-source";
    /// No published version satisfies the requirement.
    index_no_version_satisfies(name: &crate::package_name::PackageName, req, available) = "index-no-version-satisfies";
    /// The available-versions list of an entry with none.
    index_no_version_available = "index-no-version-available";
    /// An index entry `publisher` that is not a login.
    index_publisher_not_login(name: &crate::package_name::PackageName, refusal) = "index-publisher-not-login";
    /// An index entry without `publisher`.
    index_entry_missing_publisher(name: &crate::package_name::PackageName) = "index-entry-missing-publisher";
    /// An index entry without `[[version]]`.
    index_entry_no_versions(name: &crate::package_name::PackageName) = "index-entry-no-versions";
    /// A malformed registry JSON mirror.
    registry_json_malformed(name: &crate::package_name::PackageName, detail: &crate::style::TerminalSafe) = "registry-json-malformed";
    /// An index entry capability that is not known.
    index_capability_unknown(name: &crate::package_name::PackageName, detail: &crate::style::TerminalSafe) =
        "index-capability-unknown";
    /// A `[[version]]` entry missing a field.
    index_version_missing_field(name: &crate::package_name::PackageName, field) = "index-version-missing-field";
    /// An index entry `deps` item that is not a name and a requirement.
    index_dep_malformed(name: &crate::package_name::PackageName, item: &crate::style::TerminalSafe) =
        "index-dep-malformed";
    /// An index entry `deps` list naming one dependency twice.
    index_dep_repeated(name: &crate::package_name::PackageName, dep: &crate::package_name::PackageName) =
        "index-dep-repeated";
    /// An index entry `deps` list past the dependency ceiling.
    index_deps_too_many(name: &crate::package_name::PackageName, max) = "index-deps-too-many";
    /// How to recover from an index entry the reader refuses.
    index_entry_remedy = "index-entry-remedy";
    /// An index entry line outside the entry grammar.
    index_entry_unrecognised_line(entry: &crate::package_name::PackageName, line, remedy) =
        "index-entry-unrecognised-line";
    /// An index entry field with an unknown key.
    index_entry_unknown_key(entry: &crate::package_name::PackageName, line, key: &crate::style::TerminalSafe, known, remedy) =
        "index-entry-unknown-key";
    /// An index entry header field inside a version table.
    index_entry_key_needs_header(entry: &crate::package_name::PackageName, line, key, remedy) =
        "index-entry-key-needs-header";
    /// An index entry version field outside a version table.
    index_entry_key_needs_version(entry: &crate::package_name::PackageName, line, key, remedy) =
        "index-entry-key-needs-version";
    /// An index entry field whose value does not have its key's shape.
    index_entry_malformed_value(entry: &crate::package_name::PackageName, line, key, shape, remedy) =
        "index-entry-malformed-value";
    /// The shape of a one-string index entry value.
    index_entry_shape_quoted = "index-entry-shape-quoted";
    /// The shape of an index entry `capabilities` value.
    index_entry_shape_list = "index-entry-shape-list";
    /// The shape of an index entry `signature` value.
    index_entry_shape_signature = "index-entry-shape-signature";
    /// The shape of an index entry `deps` value.
    index_entry_shape_deps = "index-entry-shape-deps";
    /// An index entry field repeated within one table.
    index_entry_duplicate_key(entry: &crate::package_name::PackageName, line, key, remedy) =
        "index-entry-duplicate-key";
    /// An index entry listing one version twice.
    index_entry_duplicate_version(entry: &crate::package_name::PackageName, line, version, remedy) =
        "index-entry-duplicate-version";
    /// An index entry whose `name` is another package.
    index_entry_name_mismatch(entry: &crate::package_name::PackageName, line, remedy) =
        "index-entry-name-mismatch";
    /// An index entry comment holding a control or invisible character.
    index_entry_hidden_character(entry: &crate::package_name::PackageName, line, column, code, remedy) =
        "index-entry-hidden-character";
    /// `ipe package publish --rev` naming no commit.
    publish_rev_unresolved(refspec: &crate::style::TerminalSafe, rev: &crate::style::TerminalSafe) =
        "publish-rev-unresolved";
    /// A scratch-filesystem failure during publish.
    publish_scratch_io(detail) = "publish-scratch-io";
    /// Cloning the author's index fork failed.
    publish_clone_failed(fork_url, git: &crate::style::TerminalSafe) = "publish-clone-failed";
    /// Pushing to the author's index fork failed.
    publish_push_failed(branch, fork_url, url, git: &crate::style::TerminalSafe) =
        "publish-push-failed";
    /// `ipe package publish` outside a git repository.
    publish_not_git_repo(path) = "publish-not-git-repo";
    /// `ipe package publish` could not run `git`.
    publish_git_unavailable(detail) = "publish-git-unavailable";
    /// A GitHub API call's `-w '%{http_code}'` text was empty.
    publish_http_status_empty(op) = "publish-http-status-empty";
    /// A GitHub API call's status text was not exactly 3 ASCII digits.
    publish_http_status_not_digits(op) = "publish-http-status-not-digits";
    /// A GitHub API call reported curl's "no response" status (`000`).
    publish_http_status_no_response(op) = "publish-http-status-no-response";
    /// A GitHub API call's 3-digit status fell outside 100..=599.
    publish_http_status_out_of_range(op, value) = "publish-http-status-out-of-range";
    /// `curl` exited nonzero before a GitHub API call got a response.
    publish_http_transport_failed(op, detail: &crate::style::TerminalSafe) =
        "publish-http-transport-failed";
    /// A GitHub API response body could not be read back from the scratch file.
    publish_http_body_io(op) = "publish-http-body-io";
    /// A registry trust identity field that is not a token.
    trust_token_invalid(label, raw: &crate::style::TerminalSafe) = "trust-token-invalid";
    /// A malformed signature bundle.
    signature_bundle_malformed(pkg, detail: &crate::style::TerminalSafe) =
        "signature-bundle-malformed";
    /// An unsigned version under a policy requiring signatures.
    signature_required_absent(pkg) = "signature-required-absent";
    /// A publisher signature that does not verify.
    signature_untrusted(pkg, detail: &crate::style::TerminalSafe) = "signature-untrusted";
    /// A malformed registry trust config.
    trust_config_malformed(detail: &crate::style::TerminalSafe) = "trust-config-malformed";
    /// Dependency resolution could not run `git`.
    resolve_git_unavailable(name, detail) = "resolve-git-unavailable";
    /// A `git` step of dependency resolution failed.
    resolve_git_failed(name, args: &crate::style::TerminalSafe, stderr: &crate::style::TerminalSafe) =
        "resolve-git-failed";
    /// A fetch that checked out a commit other than the one requested.
    resolve_fetched_commit_mismatch(pkg: &crate::package_name::PackageName, requested, served) =
        "resolve-fetched-commit-mismatch";
    /// An `ipe login` failure.
    login_error(message: &crate::text::Message) = "login-error";
    /// A package name that is not a safe path component.
    package_name_invalid(raw: &crate::style::TerminalSafe, why) = "package-name-invalid";
    /// Why a package name is invalid: it is empty.
    package_name_empty = "package-name-empty";
    /// Why a package name is invalid: it is too long.
    package_name_too_long(max) = "package-name-too-long";
    /// Why a package name is invalid: its first character.
    package_name_bad_start = "package-name-bad-start";
    /// Why a package name is invalid: a doubled `-`.
    package_name_doubled_dash = "package-name-doubled-dash";
    /// Why a package name is invalid: a disallowed character.
    package_name_bad_char = "package-name-bad-char";
    /// Why a package name is invalid: a trailing `-`.
    package_name_trailing_dash = "package-name-trailing-dash";
    /// A manifest name field whose value is outside the name grammar.
    manifest_name_refused(field, raw: &crate::style::TerminalSafe, why) = "manifest-name-refused";
    /// A manifest name field whose value is refused and too long to show.
    manifest_name_refused_unshown(field, why) = "manifest-name-refused-unshown";
    /// Why a program name is invalid: it is empty.
    program_name_empty = "program-name-empty";
    /// Why a program name is invalid: it is too long.
    program_name_too_long(max) = "program-name-too-long";
    /// Why a program name is invalid: its first character.
    program_name_bad_start = "program-name-bad-start";
    /// Why a program name is invalid: a doubled `-`.
    program_name_doubled_dash = "program-name-doubled-dash";
    /// Why a program name is invalid: a disallowed character.
    program_name_bad_char = "program-name-bad-char";
    /// Why a program name is invalid: a trailing `-`.
    program_name_trailing_dash = "program-name-trailing-dash";
}

/// The headline for a doc miss, by what the query is spelled as.
///
/// One renderer for every `ipe doc` miss site, so a module-shaped query and
/// any other query can never drift onto two differently-maintained phrasings
/// of the same "nothing here" fact.
#[must_use]
pub fn doc_miss_headline(miss: &crate::doc_search::DocMiss) -> Message {
    match miss.shape {
        crate::doc_search::MissShape::Module => cli_doc_no_module(&miss.query),
        crate::doc_search::MissShape::Entry => cli_doc_not_found(&miss.query),
        crate::doc_search::MissShape::Shared => cli_doc_shared_key(&miss.query, &miss.hits.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Untrusted placeholders reach the rendered refusal with every escape
    /// sequence and control byte stripped, and the surrounding text pinned.
    #[test]
    #[allow(clippy::expect_used)] // the fixture name is a literal registry name
    fn untrusted_placeholders_render_terminal_safe() {
        let pkg = crate::package_name::PackageName::parse("pkg").expect("fixture name parses");
        let hostile =
            crate::style::TerminalSafe::sanitize("x\u{1b}[31my\u{7}z\u{9b}\u{1b}]0;t\u{7}");
        let table: [(Message, &str); 8] = [
            (
                index_rev_not_immutable(&pkg, &hostile, &"fix it"),
                "package `pkg`: recorded `rev` is not an immutable commit SHA (expected 40 lowercase hex chars), got: xyz — fix it",
            ),
            (
                signature_bundle_malformed(&pkg, &hostile),
                "package `pkg`: signature bundle is malformed (xyz)",
            ),
            (
                trust_config_malformed(&hostile),
                "registry trust config is malformed (xyz)",
            ),
            (
                trust_token_invalid(&"publisher", &hostile),
                "registry trust: `publisher` must be a non-empty token with no whitespace or control characters, got: xyz",
            ),
            (
                add_package_not_in_index(&pkg),
                "add: package `pkg` is not in the index — check the name, or run `ipe rust add` for a Rust crate",
            ),
            (
                index_no_version_satisfies(&pkg, &"^1", &hostile),
                "package `pkg`: no published version satisfies `^1` (available: xyz)",
            ),
            (
                index_source_url_invalid(&pkg, &hostile),
                "package `pkg`: `source` must be an https:// or ssh:// URL with no option-shaped or transport-helper text, got: xyz",
            ),
            (
                registry_json_malformed(&pkg, &hostile),
                "package `pkg`: registry JSON is malformed (xyz)",
            ),
        ];
        for (rendered, expected) in &table {
            assert_eq!(rendered, expected);
            assert!(
                !rendered
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t'),
                "control byte survived in {rendered:?}"
            );
        }
    }

    /// A default-typed placeholder is sanitised too: a `Message` never carries
    /// an escape sequence or a stray control byte, whatever filled it.
    #[test]
    fn every_filled_message_is_terminal_safe() {
        let hostile = "a\u{1b}[2Jb\rc\u{7f}d\u{9b}e";
        let message = msg::publish_no_version(&hostile);
        assert_eq!(
            message,
            "ipe package publish: `abcde` declares no `version = \"…\"` — publish records the version being published, so the manifest must name one."
        );
        let joined = Message::lines([message, msg::publish_no_version(&"x\ny")]);
        assert!(
            !joined
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "control byte survived in {joined:?}"
        );
    }

    /// An escape a value leaves open ends at the value: an unterminated OSC
    /// cannot swallow the trusted catalog text that follows it.
    #[test]
    fn an_unterminated_escape_in_a_value_keeps_the_catalog_tail() {
        let message = msg::publish_no_version(&"x\u{1b}]");
        assert_eq!(
            message,
            "ipe package publish: `x` declares no `version = \"…\"` — publish records the version being published, so the manifest must name one."
        );
        // The catalog text after `{why}` opens with a space and a dash, neither
        // a CSI final byte, so a whole-text-only pass would swallow them.
        let raw = crate::style::TerminalSafe::sanitize("raw");
        let csi = msg::package_name_invalid(&raw, &"y\u{1b}[");
        assert_eq!(
            csi,
            "`raw` is not a valid package name: y — a name is joined into a filesystem path, so it must be a single portable path component (matching `[a-z0-9]([a-z0-9]|-[a-z0-9])*`)"
        );
    }

    /// A relayed refusal is sanitised: its own `Display` cannot smuggle an
    /// escape sequence into the message.
    #[test]
    fn a_relayed_refusal_is_terminal_safe() {
        let relayed = Message::relay(&ipe_lint::ConfigError::Rejected(
            "bad\u{1b}]0;title\u{7}key\u{1b}[31m".to_owned(),
        ));
        assert!(
            !relayed
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "control byte survived in {relayed:?}"
        );
        assert!(relayed.contains("badkey"), "{relayed:?}");
    }

    /// The catalog itself holds no control byte besides the line break.
    #[test]
    fn the_catalog_is_free_of_control_bytes() {
        assert!(!CATALOG.chars().any(|c| c.is_control() && c != '\n'));
    }

    /// The catalog's `.md` prose cannot call [`crate::style::REPO_URL`] — it is
    /// static text, not Rust — so the literal `cargo install --git …` example it
    /// carries is instead pinned against that SSOT constant here: a drift
    /// between the two fails this test rather than silently linking a stale repo.
    #[test]
    fn the_catalog_install_url_matches_the_repo_url_ssot() {
        assert!(
            CATALOG.contains(crate::style::REPO_URL),
            "messages.md must spell the `cargo install --git` example with {}",
            crate::style::REPO_URL
        );
    }

    /// Every `## <key>` the catalog defines.
    fn catalog_keys() -> Vec<&'static str> {
        CATALOG
            .lines()
            .filter_map(|line| line.trim_end().strip_prefix("## "))
            .collect()
    }

    #[test]
    fn every_declared_message_agrees_with_its_section() {
        for (key, params) in DECLARED {
            assert!(!checked_section(key, params).is_empty(), "`{key}` drifted");
        }
    }

    #[test]
    fn every_section_is_declared_exactly_once() {
        let keys = catalog_keys();
        assert!(!keys.is_empty(), "the catalog defines no section");
        for key in &keys {
            assert!(
                DECLARED.iter().any(|(declared, _)| declared == key),
                "`{key}` has no declaration"
            );
        }
        for (i, (key, _)) in DECLARED.iter().enumerate() {
            assert!(
                !DECLARED
                    .iter()
                    .skip(i.saturating_add(1))
                    .any(|(k, _)| k == key),
                "`{key}` is declared twice"
            );
        }
    }

    #[test]
    fn a_section_body_stops_at_the_next_heading() {
        assert_eq!(
            checked_section("emit-ir-with-out", &[]),
            "--emit-ir does not compose with --out"
        );
        assert_eq!(checked_section("verbs-label", &[]), "Verbs:");
        assert_eq!(emit_ir_with_out(), "--emit-ir does not compose with --out");
    }

    /// A small catalog for driving the agreement check's refusals.
    const FIXTURE: &str = "# fixture\n\n## plain\n\nNo values here.\n\n## one\n\nHello {name}, {name}.\n\n## twice\n\nA\n\n## twice\n\nB\n\n## blank\n\n\n# end\n";

    /// The sections of [`FIXTURE`].
    const FIXTURE_SECTIONS: [Section; count_sections(FIXTURE)] = index_sections(FIXTURE);

    #[test]
    fn the_agreement_check_resolves_a_matching_declaration() {
        assert_eq!(
            checked_section_in(&FIXTURE_SECTIONS, "plain", &[]),
            "No values here."
        );
        assert_eq!(
            checked_section_in(&FIXTURE_SECTIONS, "one", &["name"]),
            "Hello {name}, {name}."
        );
    }

    #[test]
    fn the_agreement_check_refuses_every_drift() {
        // A missing section.
        assert_eq!(checked_section_in(&FIXTURE_SECTIONS, "absent", &[]), "");
        assert_eq!(checked_section("no-such-message", &[]), "");
        // A key that is only a prefix of a section's key.
        assert_eq!(checked_section_in(&FIXTURE_SECTIONS, "on", &["name"]), "");
        // A section defined twice.
        assert_eq!(checked_section_in(&FIXTURE_SECTIONS, "twice", &[]), "");
        // A section with no text.
        assert_eq!(checked_section_in(&FIXTURE_SECTIONS, "blank", &[]), "");
        // A placeholder the declaration does not take.
        assert_eq!(checked_section_in(&FIXTURE_SECTIONS, "one", &[]), "");
        // A declared parameter the text never shows.
        assert_eq!(
            checked_section_in(&FIXTURE_SECTIONS, "one", &["name", "extra"]),
            ""
        );
        assert_eq!(
            checked_section_in(&FIXTURE_SECTIONS, "plain", &["name"]),
            ""
        );
        // A renamed placeholder.
        assert_eq!(checked_section_in(&FIXTURE_SECTIONS, "one", &["nom"]), "");
    }

    #[test]
    fn only_well_formed_names_are_placeholders() {
        assert_eq!(placeholder_name(b"a_2} rest"), b"a_2");
        assert_eq!(placeholder_name(b"Nope}"), b"");
        assert_eq!(placeholder_name(b"2a}"), b"");
        assert_eq!(placeholder_name(b"}"), b"");
        assert_eq!(placeholder_name(b"a b}"), b"");
        assert_eq!(placeholder_name(b"unclosed"), b"");
        assert!(every_placeholder_is_a_param(b"{Nope} {} {", &[]));
    }

    /// A line break inside an inline value is indented, never a line of its own.
    #[test]
    fn an_inline_value_cannot_open_an_output_line() {
        let forged = "x\nerror: forged\u{1b}[2K";
        let filled = command_refusal(&"dev build", &forged);
        assert_eq!(filled, "ipe dev build: x\n    error: forged");
        assert!(
            !filled.lines().any(|l| l.starts_with("error:")),
            "{filled:?}"
        );
        let safe = crate::style::TerminalSafe::sanitize(forged);
        let filled = trust_config_malformed(&safe);
        assert!(
            !filled.lines().any(|l| l.starts_with("error:")),
            "{filled:?}"
        );
        let message = msg::command_refusal(&"build", &forged);
        let relayed = command_refusal(&"run", &message);
        assert!(
            !relayed.lines().any(|l| l.starts_with("error:")),
            "{relayed:?}"
        );
    }

    /// A block places its own lines at column 0 and indents a break inside one.
    #[test]
    fn a_block_line_cannot_open_an_output_line() {
        let block = TerminalBlock::lines(["  a.ipe", "  b.ipe\nerror: forged\u{1b}]0;t\u{7}"]);
        let filled = fmt_unformatted_files(&block);
        assert!(
            filled.ends_with(":\n  a.ipe\n  b.ipe\n    error: forged"),
            "{filled:?}"
        );
        assert!(
            !filled.lines().any(|l| l.starts_with("error:")),
            "{filled:?}"
        );
        assert!(!filled.contains('\u{1b}'), "{filled:?}");
        let near = TerminalBlock::lines(["  fn:map", "  fn:x\rerror: forged"]);
        let filled = doc_ambiguous_module(&"fn", &near);
        assert!(
            filled.ends_with("stdlib module\n  fn:map\n  fn:xerror: forged"),
            "{filled:?}"
        );
    }

    /// A text function with placeholders hands back a sanitised [`Message`], never a raw string.
    #[test]
    fn a_filled_text_function_returns_a_terminal_safe_message() {
        let hostile = "out\u{1b}]0;title\u{7}\n\u{1b}[2Kerror: forged\u{9b}31m";
        let message: Message = output_symlink(&hostile);
        assert!(!message.contains('\u{1b}'), "{message:?}");
        assert!(!message.contains('\u{7}'), "{message:?}");
        assert!(!message.contains('\u{9b}'), "{message:?}");
        assert!(
            !message.lines().any(|l| l.starts_with("error:")),
            "{message:?}"
        );
        assert_eq!(message, msg::output_symlink(&hostile));
    }

    #[test]
    fn fill_replaces_named_placeholders_and_keeps_other_braces() {
        let one: &dyn fmt::Display = &1;
        let two: &dyn fmt::Display = &"two";
        let args: [(&str, &dyn Placeholder); 2] = [("x", &one), ("y", &two)];
        assert_eq!(fill("a {x} b {y} {z} {", &args), "a 1 b two {z} {");
        assert_eq!(
            unknown_flag(&"dev build", &"--nope"),
            "ipe dev build: unknown flag `--nope`"
        );
    }

    /// Calls whose message argument must come from the catalog.
    const MESSAGE_SINKS: &[&str] = &[
        "CliError::Usage(",
        "Self::Usage(",
        "CliError::Resolve(",
        "Self::Resolve(",
        "Message::relay(",
        "usage(",
        "login_error(",
    ];

    /// Whether `byte` can continue a Rust identifier.
    const fn is_ident_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    /// The end (exclusive) of the string literal whose opening `"` is at `open`.
    fn string_end(bytes: &[u8], open: usize) -> usize {
        let mut i = open.saturating_add(1);
        while let Some(&c) = bytes.get(i) {
            match c {
                b'\\' => i = i.saturating_add(2),
                b'"' => return i.saturating_add(1),
                _ => i = i.saturating_add(1),
            }
        }
        bytes.len()
    }

    /// The end (exclusive) of the raw string literal starting with the `r` at
    /// `at`, or `None` when no raw string starts there.
    fn raw_string_end(bytes: &[u8], at: usize) -> Option<usize> {
        let hashes = bytes
            .get(at.saturating_add(1)..)?
            .iter()
            .take_while(|&&c| c == b'#')
            .count();
        let open = at.saturating_add(1).saturating_add(hashes);
        if bytes.get(open) != Some(&b'"') {
            return None;
        }
        let mut closing = vec![b'"'];
        closing.extend(std::iter::repeat_n(b'#', hashes));
        let body = bytes.get(open.saturating_add(1)..)?;
        let end = body
            .windows(closing.len())
            .position(|w| w == closing.as_slice())
            .map_or(bytes.len(), |pos| {
                open.saturating_add(1)
                    .saturating_add(pos)
                    .saturating_add(closing.len())
            });
        Some(end)
    }

    /// The end (exclusive) of the character literal whose `'` is at `open`, or
    /// `None` when the `'` starts a lifetime.
    fn char_end(src: &str, open: usize) -> Option<usize> {
        let bytes = src.as_bytes();
        let after = open.saturating_add(1);
        if bytes.get(after) == Some(&b'\\') {
            let close = bytes
                .get(after.saturating_add(2)..)?
                .iter()
                .position(|&c| c == b'\'')?;
            return Some(after.saturating_add(3).saturating_add(close));
        }
        let width = src.get(after..)?.chars().next()?.len_utf8();
        let close = after.saturating_add(width);
        if bytes.get(close) == Some(&b'\'') {
            Some(close.saturating_add(1))
        } else {
            None
        }
    }

    /// `src` with comments blanked and literal contents blanked (delimiters
    /// kept), byte for byte, so offsets line up with `src`.
    fn mask(src: &str) -> Vec<u8> {
        let bytes = src.as_bytes();
        let mut out = bytes.to_vec();
        let mut blank = |from: usize, to: usize| {
            for byte in out.iter_mut().take(to).skip(from) {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
        };
        let mut i = 0;
        while let Some(&c) = bytes.get(i) {
            let next = bytes.get(i.saturating_add(1)).copied();
            let prev_is_ident = i
                .checked_sub(1)
                .and_then(|p| bytes.get(p))
                .is_some_and(|&p| is_ident_byte(p));
            if c == b'/' && next == Some(b'/') {
                let end = bytes
                    .get(i..)
                    .and_then(|rest| rest.iter().position(|&b| b == b'\n'))
                    .map_or(bytes.len(), |pos| i.saturating_add(pos));
                blank(i, end);
                i = end;
            } else if c == b'/' && next == Some(b'*') {
                let end = bytes
                    .get(i.saturating_add(2)..)
                    .and_then(|rest| rest.windows(2).position(|w| w == b"*/"))
                    .map_or(bytes.len(), |pos| i.saturating_add(pos).saturating_add(4));
                blank(i, end);
                i = end;
            } else if c == b'"' {
                let end = string_end(bytes, i);
                blank(i.saturating_add(1), end.saturating_sub(1));
                i = end;
            } else if c == b'r'
                && !prev_is_ident
                && let Some(end) = raw_string_end(bytes, i)
            {
                blank(i.saturating_add(1), end);
                i = end;
            } else if c == b'\''
                && let Some(end) = char_end(src, i)
            {
                blank(i.saturating_add(1), end.saturating_sub(1));
                i = end;
            } else {
                i = i.saturating_add(1);
            }
        }
        out
    }

    /// The end (exclusive) of the item that starts at `from` in the masked
    /// source: the `;` or the closing `}` that ends it at bracket depth zero.
    fn item_end(masked: &[u8], from: usize) -> usize {
        let mut depth: usize = 0;
        let mut i = from;
        while let Some(&c) = masked.get(i) {
            i = i.saturating_add(1);
            match c {
                b'{' | b'(' | b'[' => depth = depth.saturating_add(1),
                b')' | b']' => depth = depth.saturating_sub(1),
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return i;
                    }
                }
                b';' if depth == 0 => return i,
                _ => {}
            }
        }
        masked.len()
    }

    /// `src` with every `#[cfg(test)]` item blanked: the production source.
    ///
    /// Only the attributed item goes; production code after it stays.
    fn production_source(src: &str) -> String {
        const TEST_ONLY: &[u8] = b"#[cfg(test)]";
        let masked = mask(src);
        let mut out = src.as_bytes().to_vec();
        let mut from = 0;
        while let Some(at) = masked
            .get(from..)
            .and_then(|rest| rest.windows(TEST_ONLY.len()).position(|w| w == TEST_ONLY))
            .map(|pos| from.saturating_add(pos))
        {
            let end = item_end(&masked, at.saturating_add(TEST_ONLY.len()));
            for byte in out.iter_mut().take(end).skip(at) {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
            from = end.max(at.saturating_add(1));
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Whether the format string `content` (a literal's text) spells anything
    /// beyond `{…}` placeholders and whitespace.
    fn has_fixed_text(content: &str) -> bool {
        let mut chars = content.chars();
        while let Some(c) = chars.next() {
            match c {
                '{' => {
                    if chars.clone().next() == Some('{') {
                        return true;
                    }
                    for inner in chars.by_ref() {
                        if inner == '}' {
                            break;
                        }
                    }
                }
                '\\' => {
                    chars.next();
                }
                c if c.is_whitespace() => {}
                _ => return true,
            }
        }
        false
    }

    /// Whether the argument starting at `at` in `src` spells its message as a
    /// literal: a string literal (however converted), `String::from("…")`, or a
    /// `format!` whose format string carries fixed text.
    fn is_literal_message(src: &str, at: usize) -> bool {
        let rest = src.get(at..).unwrap_or("").trim_start();
        let rest = rest.strip_prefix('&').unwrap_or(rest).trim_start();
        if rest.starts_with('"') || rest.starts_with("r\"") || rest.starts_with("r#") {
            return true;
        }
        if let Some(inner) = rest.strip_prefix("String::from(") {
            return inner.trim_start().starts_with('"');
        }
        let Some(inner) = rest.strip_prefix("format!(") else {
            return false;
        };
        let inner = inner.trim_start();
        if inner.starts_with("r\"") || inner.starts_with("r#") {
            return true;
        }
        let Some(body) = inner.strip_prefix('"') else {
            return false;
        };
        let content_end = string_end(inner.as_bytes(), 0).saturating_sub(2);
        has_fixed_text(body.get(..content_end).unwrap_or(body))
    }

    /// Every sink call in `src` whose message is a literal, as byte offsets.
    fn literal_message_calls(src: &str) -> Vec<usize> {
        let production = production_source(src);
        let masked = mask(&production);
        let mut found = Vec::new();
        for sink in MESSAGE_SINKS {
            let mut from = 0;
            while let Some(at) = masked
                .get(from..)
                .and_then(|rest| rest.windows(sink.len()).position(|w| w == sink.as_bytes()))
                .map(|pos| from.saturating_add(pos))
            {
                let after = at.saturating_add(sink.len());
                let standalone = at
                    .checked_sub(1)
                    .and_then(|p| masked.get(p))
                    .is_none_or(|&p| !is_ident_byte(p));
                if standalone && is_literal_message(&production, after) {
                    found.push(at);
                }
                from = after;
            }
        }
        found.sort_unstable();
        found
    }

    /// No production code spells a user-facing message as a Rust literal.
    ///
    /// Every message sink (`CliError::Usage`, `CliError::Resolve`, and the
    /// helpers that wrap them) takes its text from a `text::` function, so the
    /// rendered text and its catalog entry cannot drift. `#[cfg(test)]` items and
    /// confirmed out-of-line test modules ([`panic_scan::is_verified_test_path`])
    /// are exempt: a test fixture is not user-facing text.
    #[test]
    fn no_literal_cli_error_usage_outside_the_catalog() {
        let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let files = panic_scan::rust_sources(&src_root, panic_scan::Want::RustFiles)
            .expect("the crate's source tree is listed whole");
        assert!(!files.is_empty(), "no sources under {}", src_root.display());
        let mut offenders = Vec::new();
        for path in files {
            let is_test_module = path
                .strip_prefix(&src_root)
                .is_ok_and(|rel| panic_scan::is_verified_test_path(&src_root, rel));
            if is_test_module {
                continue;
            }
            let src = std::fs::read_to_string(&path).expect("source is readable");
            for at in literal_message_calls(&src) {
                let line = src
                    .get(..at)
                    .map_or(0, |before| before.matches('\n').count())
                    .saturating_add(1);
                offenders.push(format!("{}:{line}", path.display()));
            }
        }
        assert!(
            offenders.is_empty(),
            "a message spelled as a literal — declare it in text/messages.md and \
             call its text:: fn instead: {offenders:#?}"
        );
    }

    #[test]
    fn the_detector_finds_every_literal_message_shape() {
        let offenders = [
            r#"Err(CliError::Usage("x"))"#,
            r#"Err(CliError::Usage(
                "split across lines"))"#,
            r#"CliError::Usage(format!("bad {x}"))"#,
            r#"CliError::Usage(format!("{}: {}", a, b))"#,
            r#"CliError::Usage(format!("{{literal braces}}"))"#,
            r#"CliError::Usage("x".to_owned())"#,
            r#"CliError::Usage(String::from("x"))"#,
            r#"CliError::Usage(format!(r"raw {x}"))"#,
            r#"Self::Usage("x".into())"#,
            r#"package_manifest::usage("x")"#,
            r#"Message::relay(&format!("no {x} here"))"#,
            r#"CliError::Resolve(format!("package `{name}`: {e}"))"#,
            r#"Self::Resolve("x".into())"#,
            r#"login_error(&format!("failed: {e}"))"#,
            "fn f() {}\n#[cfg(test)]\nfn t() {}\nfn g() { CliError::Usage(\"late\") }",
            "#[cfg(test)]\nuse x;\nfn g() { CliError::Usage(\"after a test-only use\") }",
        ];
        for src in offenders {
            assert_eq!(literal_message_calls(src).len(), 1, "missed: {src}");
        }
    }

    #[test]
    fn the_detector_passes_catalog_calls_comments_strings_and_tests() {
        let clean = [
            "CliError::Usage(text::msg::lint_single_path())",
            r#"CliError::Usage(format!("{e}"))"#,
            r#"CliError::Usage(format!("{}\n{}", a, b))"#,
            "CliError::Usage(text::msg::command_refusal(&a, &b))",
            "CliError::Usage(crate::text::Message::relay(&err))",
            "CliError::Resolve(text::msg::index_entry_no_versions(&name))",
            "CliError::Resolve(crate::text::Message::relay(&banner))",
            "// CliError::Usage(\"in a comment\")",
            "/* CliError::Usage(\"in a block comment\") */",
            r#"let s = "CliError::Usage(\"in a string\")";"#,
            r##"let s = r#"CliError::Usage("in a raw string")"#;"##,
            "let c = '{'; let d = '\\''; fn f<'a>(x: &'a str) {}",
            "#[cfg(test)]\nmod tests { fn t() { CliError::Usage(\"fixture\"); } }",
            "fn cli_usage(x: &str) {} fn f() { cli_usage(\"x\") }",
            "fn usage(message: &'static str) -> CliError { CliError::Usage(message) }",
        ];
        for src in clean {
            assert!(literal_message_calls(src).is_empty(), "flagged: {src}");
        }
    }

    /// The index-route refusal names only the network remedy; the escape route keeps its local grammar.
    #[test]
    #[allow(clippy::expect_used)] // the fixture name is a literal registry name
    fn the_index_route_refusal_text_names_its_remedy() {
        let pkg = crate::package_name::PackageName::parse("pkg").expect("fixture name parses");
        let raw = crate::style::TerminalSafe::sanitize("/srv/repo");
        let not_network = msg::index_source_url_not_network(&pkg, &raw);
        for remedy in ["https://", "ssh://"] {
            assert!(not_network.as_str().contains(remedy), "{not_network:?}");
        }
        assert!(
            not_network.as_str().contains("is never an index source"),
            "{not_network:?}"
        );
        let invalid = msg::index_source_url_invalid(&pkg, &raw);
        assert!(!invalid.as_str().contains("file://"), "{invalid:?}");
        assert!(
            !invalid.as_str().contains("bare absolute path"),
            "{invalid:?}"
        );
        let escape = msg::lock_escape_source_invalid(&pkg, &raw);
        assert!(escape.as_str().contains("file://"), "{escape:?}");
    }
}
