//! Typed command-line argument parsing — the single validation boundary for
//! every subcommand's optional flags (parse, don't validate).
//!
//! Each subcommand parses its raw `&[String]` tail into a typed value in which
//! an invalid combination CANNOT be constructed: mutually-exclusive options are
//! an enum rather than two independent booleans, an option that requires another
//! is a variant that carries it, and a value option that may appear at most once
//! is rejected loudly on a second occurrence rather than silently last-writing.
//!
//! The parse returns `Ok(TypedArgs)` or a precise [`CliError::Usage`] /
//! [`CliError::Usage`] naming exactly what is wrong — never a panic, never a
//! silently-ignored flag. The build verbs and the `check` verbs consume the
//! typed value, and no run re-checks a combination.

use std::path::PathBuf;

use crate::build_plan::{AllocatorChoice, StaticRequestLayer};
use crate::delivery::{DeliveryError, DeliveryTokens, Shape, TargetSource, TargetTriple};
use crate::project_root::NonEmpty;
use crate::verb::{CheckVerb, Verb};
use crate::{CliError, text};
pub use ipe_backend_rust::static_build::StaticTriple;

/// The delivery positionals a `build` / `run` / `watch` tail may carry after the
/// optional entry path: an optional leading `[shape]` cross-check word and the
/// `[runtime] [host] [target]` tail.
///
/// Constructed by [`take_delivery_positionals`], which splits a run of
/// positional tokens into the (optional) leading shape word and the rest,
/// parsing the rest into typed [`DeliveryTokens`] at this boundary — an
/// out-of-grammar token is a [`DeliveryError`] here, never a silent drop. No
/// words at all is its own state, [`Self::Unstated`]: the command then builds
/// what `package.ipe` declares, never a shape default argv implies.
#[derive(Debug, Default, PartialEq, Eq)]
pub enum DeliveryArgs {
    /// No delivery word was written.
    #[default]
    Unstated,
    /// At least one delivery word was written.
    Stated {
        /// The leading `[shape]` cross-check word, when one was written.
        /// Validated against the compiler-pinned shape at resolution.
        stated_shape: Option<Shape>,
        /// The parsed `[runtime] [host] [target]` tail.
        tokens: DeliveryTokens,
    },
}

impl DeliveryArgs {
    /// The leading `[shape]` word, when one was written.
    #[must_use]
    pub const fn stated_shape(&self) -> Option<Shape> {
        match self {
            Self::Unstated => None,
            Self::Stated { stated_shape, .. } => *stated_shape,
        }
    }

    /// The parsed `[runtime] [host]` tail, when any delivery word was written.
    #[must_use]
    pub const fn tokens(&self) -> Option<&DeliveryTokens> {
        match self {
            Self::Unstated => None,
            Self::Stated { tokens, .. } => Some(tokens),
        }
    }
}

/// Split a run of positional tokens into the delivery positionals: an optional
/// leading `[shape]` word, then the `[runtime] [host] [target]` tail.
///
/// A leading token that is a shape word (`web`/`tui`/`cli`/`worker`/`script`) is
/// the cross-check shape; any other leading token belongs to the tail (a
/// runtime/host/target), so a bare `ipe dev build client` and a bare `ipe dev build web`
/// both parse. `server` is NOT a shape word — a server is a `script` — so a
/// leading `server` reads as an entry path, never a shape. The tail is parsed
/// by [`DeliveryTokens::parse`].
///
/// # Errors
/// [`DeliveryError`] surfaced as a [`CliError::Usage`] when a tail token is
/// neither `client`, a host, nor a plausible target (e.g. the `served` word).
fn take_delivery_positionals(
    positionals: &[String],
    command: &str,
) -> Result<DeliveryArgs, CliError> {
    if positionals.is_empty() {
        return Ok(DeliveryArgs::Unstated);
    }
    let (stated_shape, tail) = match positionals.split_first() {
        Some((first, rest)) if Shape::from_word(first).is_some() => (Shape::from_word(first), rest),
        _ => (None, positionals),
    };
    let tokens = DeliveryTokens::parse(tail).map_err(|e| delivery_usage(command, &e))?;
    Ok(DeliveryArgs::Stated {
        stated_shape,
        tokens,
    })
}

/// Render a [`DeliveryError`] as a `ipe <command>:` usage error — the delivery
/// refusals are pedagogical lessons, carried verbatim behind the command prefix.
#[must_use]
pub fn delivery_usage(command: &str, err: &DeliveryError) -> CliError {
    CliError::Usage(text::msg::command_refusal(&command, err))
}

/// The one phrasing for "a command was given a flag it does not recognise".
///
/// Every misuse site routes through here so the wording, the `` `backtick` ``
/// quoting of the offending token, and the `ipe <command>:` prefix have a single
/// source — a flag typo reads the same regardless of which command caught it.
/// Always backticks (never `Debug`/`{:?}` straight quotes), always the prefix.
#[must_use]
pub fn usage_unknown_flag(command: &str, flag: &str) -> CliError {
    CliError::Usage(text::msg::unknown_flag(&command, &flag))
}

/// The one phrasing for "a parent command was given a subcommand it does not
/// recognise", naming the accepted set so the fix is obvious.
#[must_use]
pub fn usage_unknown_subcommand(command: &str, sub: &str, expected: &str) -> CliError {
    CliError::Usage(text::msg::unknown_subcommand(&command, &sub, &expected))
}

/// The one phrasing for "a command that takes no positional was given one, or a
/// single-positional command was given a second".
#[must_use]
pub fn usage_unexpected_argument(command: &str, arg: &str) -> CliError {
    CliError::Usage(text::msg::unexpected_argument(&command, &arg))
}

/// How a data-producing command renders its result.
///
/// The default is the human-friendly form; `--plain` and `--json` are the two
/// machine forms, and they are mutually exclusive — a request for both is a usage
/// error rather than a silent last-wins, so a caller never gets a format it did
/// not ask for.
///
/// Only the commands that emit machine-consumable data accept these flags; the
/// exact set is the help SSOT's per-command flag list (`help::COMMANDS`), not a
/// list restated here — a command advertises `--plain`/`--json` there and parses
/// them through this type. Commands whose output is an action rather than data
/// (`run` / `build` / `init` / `watch`) and `--help` do not take them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    /// The default: human-friendly, guttered, coloured on a terminal.
    #[default]
    Human,
    /// `--plain` — unstyled, flush-left, one record per line (pipe-friendly).
    Plain,
    /// `--json` — a stable documented schema (machine-parseable).
    Json,
}

/// Compact single-line JSON building — the SSOT for every machine `--json`
/// verdict.
///
/// The verdicts are byte-uniform: no space after a comma or colon, one escaping
/// rule for strings. A command builds its verdict from these and never
/// hand-writes JSON punctuation.
pub mod json {
    /// Encode a string as a JSON string literal.
    ///
    /// The body comes from the display escaper
    /// [`ipe_diagnostics::json::string_body`]: `"`, `\`, and every terminal
    /// hazard (controls, bidi and other format characters) are escaped.
    #[must_use]
    pub fn string(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        ipe_diagnostics::json::string_body_into(s, &mut out);
        out.push('"');
        out
    }

    /// A compact JSON array of already-encoded values — `[a,b,c]`, no spaces.
    #[must_use]
    pub fn array(values: &[String]) -> String {
        format!("[{}]", values.join(","))
    }

    /// A compact JSON array of strings — each element is [`string`]-encoded.
    #[must_use]
    pub fn string_array(items: &[&str]) -> String {
        let encoded: Vec<String> = items.iter().map(|s| string(s)).collect();
        array(&encoded)
    }

    /// A compact JSON object from `(key, already-encoded-value)` pairs —
    /// `{"k":v,...}`, no spaces.
    ///
    /// Each key is [`string`]-encoded; each value is a caller-supplied JSON
    /// fragment ([`string`] for text, a bare `true`/number literal, or a nested
    /// [`array`]/[`object`]).
    #[must_use]
    pub fn object(fields: &[(&str, String)]) -> String {
        let body: Vec<String> = fields
            .iter()
            .map(|(k, v)| format!("{}:{v}", string(k)))
            .collect();
        format!("{{{}}}", body.join(","))
    }
}

/// Extract the output format from a raw argument tail in a FIRST, infallible
/// pass — before any fallible parse runs — so a parse error can still be
/// rendered in the format the caller asked for.
///
/// This scan never fails: it ignores every token that is not a format flag
/// (including the unknown flag or malformed argument that will make the real
/// parse fail), because its sole job is to learn the disclosure surface before
/// the fallible parse decides the outcome. `--json` wins over `--plain` when
/// both appear (both are machine surfaces; the real parse still rejects the
/// combination, and routing that conflict through a machine envelope keeps the
/// machine stream clean rather than leaking a human banner). Absent any format
/// flag the default is [`OutputFormat::Human`].
///
/// This is the SSOT the machine-mode command bodies (`build` / `run` /
/// `check types`) use to resolve their format up front; it must agree with the
/// per-command parsers' own [`consume_format_flag`] result on any tail those
/// parsers accept, so a successful parse and this peek never disagree about the
/// chosen format.
#[must_use]
pub fn peek_output_format(rest: &[String]) -> OutputFormat {
    let mut saw_plain = false;
    for arg in rest {
        match arg.as_str() {
            "--json" => return OutputFormat::Json,
            "--plain" => saw_plain = true,
            _ => {}
        }
    }
    if saw_plain {
        OutputFormat::Plain
    } else {
        OutputFormat::Human
    }
}

/// Recognise `--plain` / `--json` in `flag`, folding the choice into `slot`.
/// Returns `Ok(true)` when `flag` was an output-format flag (consumed),
/// `Ok(false)` when it is some other token the caller must handle.
///
/// The two forms are mutually exclusive: a second, different format flag — or a
/// repeat that would re-assert the same one — is rejected here so `--plain
/// --json` can never resolve to a single silent winner.
///
/// Exposed as `pub(crate)` so command modules with bespoke argument parsers
/// (those that cannot use [`split_format`] directly) can consume format flags
/// without duplicating the mutual-exclusion logic.
///
/// # Errors
/// [`CliError::Usage`] when a format flag is given after a different one,
/// naming `command` so the message points at the misused command.
pub(crate) fn consume_format_flag(
    slot: &mut Option<OutputFormat>,
    flag: &str,
    command: &str,
) -> Result<bool, CliError> {
    let requested = match flag {
        "--plain" => OutputFormat::Plain,
        "--json" => OutputFormat::Json,
        _ => return Ok(false),
    };
    match slot {
        None => {
            *slot = Some(requested);
            Ok(true)
        }
        Some(existing) if *existing == requested => {
            Err(CliError::Usage(text::msg::flag_repeated(&command, &flag)))
        }
        Some(_) => Err(CliError::Usage(text::msg::plain_json_exclusive(&command))),
    }
}

/// Parse the shared output-format flags out of a command's argument tail.
///
/// Returns the chosen [`OutputFormat`] (defaulting to [`OutputFormat::Human`])
/// and the positional tokens with the format flags removed.
///
/// A token that is neither a recognised format flag nor a positional — any other
/// `-`-leading token — is an unknown flag, rejected here so it can never be
/// silently swallowed into the positional list and exit 0. This mirrors
/// [`single_positional`]'s rejection of `-`-leading tokens.
///
/// # Errors
/// [`CliError::Usage`] on `--plain --json` together, a repeated format flag,
/// or an unrecognised `-`-leading flag.
pub fn split_format<'a>(
    rest: &'a [String],
    command: &str,
) -> Result<(OutputFormat, Vec<&'a str>), CliError> {
    let mut format: Option<OutputFormat> = None;
    let mut positional: Vec<&'a str> = Vec::new();
    for arg in rest {
        if consume_format_flag(&mut format, arg, command)? {
            continue;
        }
        if arg.starts_with('-') {
            return Err(usage_unknown_flag(command, arg));
        }
        positional.push(arg);
    }
    Ok((format.unwrap_or_default(), positional))
}

/// Parse a command whose only argument is an optional single positional path.
///
/// At most one non-flag token, no options. Returns the positional when present,
/// `None` when the tail is empty (the caller supplies its own default).
///
/// # Errors
/// [`CliError::Usage`] on any flag (this command takes none) or a second
/// positional — never a silently-ignored token.
pub fn single_positional<'a>(
    rest: &'a [String],
    command: &str,
) -> Result<Option<&'a str>, CliError> {
    let mut positional: Option<&'a str> = None;
    for arg in rest {
        if arg.starts_with('-') {
            return Err(usage_unknown_flag(command, arg));
        }
        if positional.is_some() {
            return Err(usage_unexpected_argument(command, arg));
        }
        positional = Some(arg);
    }
    Ok(positional)
}

/// The machine-flag form of [`single_positional`]: an optional single positional
/// path plus the shared `--plain` / `--json` format flags.
///
/// Returns the positional (or `None`) and the chosen [`OutputFormat`].
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag, a second positional, or
/// `--plain --json` together.
pub fn single_positional_with_format<'a>(
    rest: &'a [String],
    command: &str,
) -> Result<(Option<&'a str>, OutputFormat), CliError> {
    let (format, positional) = split_format(rest, command)?;
    match positional.split_first() {
        None => Ok((None, format)),
        Some((one, [])) => Ok((Some(*one), format)),
        Some((_, [extra, ..])) => Err(usage_unexpected_argument(command, extra)),
    }
}

/// Set a value option that may appear at most once, rejecting a duplicate with a
/// specific message rather than silently overwriting the earlier value.
///
/// # Errors
/// [`CliError::Usage`] when `slot` already holds a value.
fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str, command: &str) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::Usage(text::msg::flag_repeated(&command, &flag)));
    }
    *slot = Some(value);
    Ok(())
}

/// Select `ipe dev run`'s session mode, refusing a second `--record` / `--replay`.
fn set_session(slot: &mut SessionMode, mode: SessionMode) -> Result<(), CliError> {
    const LABEL: &str = Verb::DEV_RUN.name();
    if let Some(first) = slot.flag() {
        let second = mode.flag().unwrap_or(first);
        return Err(CliError::Usage(if first == second {
            text::msg::flag_repeated(&LABEL, &first)
        } else {
            text::msg::session_flags_exclusive(&first, &second)
        }));
    }
    *slot = mode;
    Ok(())
}

/// Pull the value that follows a value-taking flag, or fail with a message
/// naming the flag whose argument is missing (rather than the generic synopsis).
///
/// # Errors
/// [`CliError::Usage`] when the iterator is exhausted.
fn take_value(
    it: &mut std::iter::Peekable<std::slice::Iter<'_, String>>,
    flag: &str,
    command: &str,
) -> Result<String, CliError> {
    it.next()
        .cloned()
        .ok_or_else(|| CliError::Usage(text::msg::flag_needs_value(&command, &flag)))
}

/// Take the leading positional entry, if any: the first token, but ONLY when it
/// is not a flag. A leading `--flag` (e.g. `ipe dev build --emit-ir`) leaves the
/// entry unset — so the flag is parsed as a flag rather than silently swallowed
/// as a bogus entry path — and the caller falls back to its project-aware
/// default. Advances `it` past the entry only when one is taken.
fn take_leading_entry(
    it: &mut std::iter::Peekable<std::slice::Iter<'_, String>>,
) -> Option<String> {
    match it.peek() {
        Some(first) if !first.starts_with('-') => it.next().cloned(),
        _ => None,
    }
}

/// `true` when `token` is a delivery word — a shape (`web`/`tui`/…), a word
/// the runtime reader judges (`client`, the never-written `served`, a retired
/// runtime word), or a host (`desktop`/`ios`/`android`).
/// Used to tell a leading project-directory positional from a leading delivery
/// word so `ipe dev build web` (a delivery) and `ipe dev build app` (a directory)
/// both parse. A target triple is deliberately excluded: a leading bare triple with
/// no preceding shape word is meaningless, so it stays a directory candidate
/// and the delivery parse rejects it in tail position if it slips through.
pub(crate) fn is_delivery_word(token: &str) -> bool {
    Shape::from_word(token).is_some()
        || !matches!(crate::delivery::parse_runtime_word(token), Ok(None))
        || crate::delivery::Host::from_word(token).is_some()
}

/// The disambiguation note for a leading delivery word that also names a path on
/// disk, or `None` when nothing shadows. `exists` reports whether `word` names an
/// existing filesystem entry; kept as a parameter so the decision is unit-testable
/// without touching the real filesystem.
fn shadowing_note(word: &str, exists: impl FnOnce(&str) -> bool) -> Option<String> {
    if is_delivery_word(word) && exists(word) {
        Some(text::delivery_word_shadows_path(&word).into())
    } else {
        None
    }
}

/// Take the leading positional entry only when it is a genuine entry path — not
/// a delivery word. `ipe dev build web desktop` leaves the entry unset (the project
/// default) and hands `web desktop` to the delivery parse; `ipe dev build
/// src/Main.ipe web` consumes the path, then hands `web` to delivery.
///
/// When a skipped leading delivery word also names a path on disk it prints a
/// one-line note pointing at the `./word` form, so the shadowed path is
/// discoverable rather than silently overridden by the delivery reading.
fn take_leading_entry_path(
    it: &mut std::iter::Peekable<std::slice::Iter<'_, String>>,
) -> Option<String> {
    match it.peek() {
        Some(first) if !first.starts_with('-') && !is_delivery_word(first) => it.next().cloned(),
        Some(first) => {
            if let Some(note) = shadowing_note(first, |w| std::path::Path::new(w).exists()) {
                crate::screen::chatter(
                    crate::screen::Stream::Stderr,
                    crate::screen::Tone::Aux,
                    &note,
                );
            }
            None
        }
        None => None,
    }
}

/// Collect the trailing positional run — every remaining non-flag token — for
/// the delivery grammar. Stops at the first flag; a flag interleaved after a
/// positional is still the caller's to parse (the caller loops on the same
/// iterator). Returns the collected words in order.
fn take_delivery_words(it: &mut std::iter::Peekable<std::slice::Iter<'_, String>>) -> Vec<String> {
    let mut words = Vec::new();
    while let Some(next) = it.peek() {
        if next.starts_with('-') {
            break;
        }
        words.push((*next).clone());
        it.next();
    }
    words
}

/// The static-request flags shared by `build` and `run`, parsed into a typed
/// layer. Each value flag is rejected on a second occurrence; the boolean flags
/// are idempotent (a repeat is harmless and stays accepted).
///
/// `--target` is parsed into the closed [`TargetTriple`] set and `--allocator`
/// into the closed [`AllocatorChoice`] at this boundary, so an out-of-set value
/// can never reach resolution.
#[derive(Default)]
struct StaticFlags {
    static_flag: bool,
    target: Option<TargetTriple>,
    allocator: Option<AllocatorChoice>,
    c_free: bool,
}

/// Parse a raw `--target` value into the shared [`TargetTriple`] set.
///
/// `build`, `run`, and `release` share this one vocabulary (parse, don't
/// validate): the browser bundle, the portable WASI module, or a supported
/// musl-static triple. An out-of-set value is refused here, with the same
/// message for every command; what a command cannot do with an in-set target
/// (`run` has no process to execute for `wasm`, `release` produces no `wasi`
/// module) is that command's own typed refusal.
///
/// # Errors
/// [`CliError::Usage`] naming every supported value when `raw` is outside
/// the vocabulary.
pub fn parse_target(raw: &str) -> Result<TargetTriple, CliError> {
    TargetTriple::from_flag(raw).ok_or_else(|| {
        CliError::Usage(text::msg::unsupported_target(
            &raw,
            &StaticTriple::SUPPORTED.join(", "),
        ))
    })
}

/// The WASM flavour an optional `--target` selects ([`WasmKind::None`] for a
/// native triple or no target).
#[must_use]
pub const fn wasm_kind_of(target: Option<TargetTriple>) -> WasmKind {
    match target {
        Some(TargetTriple::BrowserWasm) => WasmKind::Client,
        Some(TargetTriple::Wasm32Wasip1) => WasmKind::Wasi,
        Some(TargetTriple::Native(_)) | None => WasmKind::None,
    }
}

impl StaticFlags {
    /// Consume `flag` as a static-request flag, pulling its value from `it` where
    /// it takes one. Returns `Ok(false)` when `flag` is not a static-request flag
    /// (so the caller can try its own flags next).
    ///
    /// # Errors
    /// [`CliError::Usage`] on a missing value, a duplicate value flag, or an
    /// allocator name outside the closed set.
    fn consume(
        &mut self,
        flag: &str,
        it: &mut std::iter::Peekable<std::slice::Iter<'_, String>>,
        command: &str,
    ) -> Result<bool, CliError> {
        match flag {
            "--static" => self.static_flag = true,
            "--target" => {
                let target = parse_target(&take_value(it, "--target", command)?)?;
                set_once(&mut self.target, target, "--target", command)?;
            }
            "--allocator" => {
                let raw = take_value(it, "--allocator", command)?;
                let choice = AllocatorChoice::parse(&raw)
                    .map_err(|refusal| CliError::Usage(crate::text::Message::relay(&refusal)))?;
                set_once(&mut self.allocator, choice, "--allocator", command)?;
            }
            "--cfree" => self.c_free = true,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The CLI precedence layer these flags express.
    fn layer(self) -> StaticRequestLayer {
        StaticRequestLayer {
            static_build: self.static_flag.then_some(true),
            // Only a native triple enters static resolution; a WASM target is
            // its own axis, routed before this layer is built.
            target: match self.target {
                Some(TargetTriple::Native(triple)) => Some(triple.as_str().to_owned()),
                Some(TargetTriple::BrowserWasm | TargetTriple::Wasm32Wasip1) | None => None,
            },
            allocator: self.allocator,
            c_free: self.c_free.then_some(true),
        }
    }
}

/// A WebAssembly compilation target selected on the CLI.
///
/// `--target wasm` and `--target wasi` are two distinct pseudo-triples (not
/// static-link triples), captured as their own axis so the native static flags
/// cannot also apply. The two WASM flavours are kept cleanly separate at the
/// parse boundary
/// (parse, don't validate): `Client` is the sandboxed browser bundle
/// (`wasm32-unknown-unknown`, `web client`); `Wasi` is the co-located portable
/// WASI target (`wasm32-wasip1`) for a `Direct`/`Script` program. `None` is the
/// ordinary native build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmKind {
    /// No WASM target: an ordinary native build.
    None,
    /// `--target wasm` — the sandboxed browser client bundle.
    Client,
    /// `--target wasi` — the co-located portable `wasm32-wasip1` module.
    Wasi,
}

impl WasmKind {
    /// Whether this is a WASM target at all (either flavour) — the axis that
    /// does not compose with the native static-link flags.
    #[must_use]
    pub const fn is_wasm(self) -> bool {
        matches!(self, Self::Client | Self::Wasi)
    }

    /// The `--target` word that selects this flavour, for a pedagogical message.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Client => "wasm",
            Self::Wasi => "wasi",
        }
    }
}

/// The compilation surface `ipe dev build` produces — dump the lowered IR, or emit
/// a native/wasm project.
///
/// Making this an enum is what forbids `--emit-ir --out X` / `--emit-ir
/// --static` / `--emit-ir --target wasm`: the IR-dump variant carries no emit
/// fields at all, so an emit flag combined with `--emit-ir` has nowhere to land
/// and is rejected at parse time rather than silently ignored by an early
/// return.
#[derive(Debug, PartialEq, Eq)]
pub enum BuildMode {
    /// `--emit-ir` — pretty-print the lowered IR to stdout and stop before
    /// codegen. Composes with nothing but `--fix` (a pre-pass over the source).
    EmitIr,
    /// The ordinary path — emit a Cargo project. Carries the emit-affecting
    /// options that `--emit-ir` cannot take.
    Emit {
        /// `--out <dir>` — where to write the emitted project.
        out: Option<String>,
        /// `--target` as parsed: a WASM target (a distinct compilation axis,
        /// so `--static` / `--allocator` cannot also apply) or a native
        /// triple. The compile target is derived from it and the delivery.
        target: Option<TargetTriple>,
        /// The native static-request layer (`--static` / `--target <triple>` /
        /// `--allocator`). Empty under a WASM target.
        static_layer: StaticRequestLayer,
    },
}

/// Fully-parsed `ipe dev build` arguments.
#[derive(Debug)]
pub struct BuildArgs {
    /// The positional entry (`None` → project-aware default).
    pub entry: Option<String>,
    /// The delivery positionals (`[shape] [runtime] [host]`) that follow the
    /// entry — the shape cross-check and the web runtime/host selection.
    pub delivery: DeliveryArgs,
    /// `--runtime <dir>` — build against the Ipê runtime crate at `<dir>` (same as `IPE_RUNTIME_DIR`).
    pub runtime: Option<String>,
    /// `--fix` — apply machine-applicable fixes before building.
    pub fix: bool,
    /// `--debugger` — compile the development-only time-travelling debugger into
    /// the emitted runtime loop. Absent from `ipe release` so the debugger can
    /// never ship in a production artifact. Orthogonal to the `Debug.*`
    /// source-construct gate.
    pub debugger: bool,
    /// The emit surface (IR dump vs project emit).
    pub mode: BuildMode,
    /// `--json` — emit each diagnostic as a stable JSON object instead of the
    /// human-readable, decorated layout.
    pub format: OutputFormat,
    /// `-q` / `--quiet` — suppress progress chatter; only warnings and errors.
    pub quiet: bool,
}

/// Parse `ipe dev build`'s argument tail.
///
/// Rejects, at this single boundary: `--emit-ir` combined with any
/// emit-affecting flag (`--out` / `--static` / `--target` / `--allocator` /
/// `--cfree`); `--target wasm` combined with `--static` / `--allocator` /
/// `--cfree` (native-only flags); a duplicate value flag; a target or allocator
/// outside its closed set; and an unknown flag.
///
/// # Errors
/// [`CliError::Usage`] / [`CliError::Usage`] naming the exact problem.
#[allow(clippy::too_many_lines)] // one linear flag loop + the emit-compose rejection gate
pub fn parse_build(rest: &[String]) -> Result<BuildArgs, CliError> {
    const LABEL: &str = Verb::DEV_BUILD.name();
    let mut it = rest.iter().peekable();
    let entry = take_leading_entry_path(&mut it);
    let delivery = take_delivery_positionals(&take_delivery_words(&mut it), LABEL)?;

    let mut out: Option<String> = None;
    let mut runtime: Option<String> = None;
    let mut emit_ir = false;
    let mut fix = false;
    let mut debugger = false;
    let mut quiet = false;
    let mut static_flags = StaticFlags::default();
    let mut format: Option<OutputFormat> = None;
    while let Some(flag) = it.next() {
        if static_flags.consume(flag, &mut it, LABEL)? {
            continue;
        }
        if consume_format_flag(&mut format, flag, LABEL)? {
            continue;
        }
        match flag.as_str() {
            "--out" => set_once(
                &mut out,
                take_value(&mut it, "--out", LABEL)?,
                "--out",
                LABEL,
            )?,
            "--runtime" => set_once(
                &mut runtime,
                take_value(&mut it, "--runtime", LABEL)?,
                "--runtime",
                LABEL,
            )?,
            "--emit-ir" => emit_ir = true,
            "--fix" => fix = true,
            "--debugger" => debugger = true,
            "-q" | "--quiet" => quiet = true,
            other => {
                return Err(usage_unknown_flag(LABEL, other));
            }
        }
    }

    // `--target wasm`/`--target wasi` is a compilation-target axis, not a
    // static-link triple; it never enters static-request resolution and does not
    // compose with the native static flags.
    let wasm = wasm_kind_of(static_flags.target);
    if wasm.is_wasm() && (static_flags.static_flag || static_flags.allocator.is_some()) {
        return Err(CliError::Usage(text::msg::static_flags_with_wasm(
            &wasm.word(),
        )));
    }
    if wasm.is_wasm() && static_flags.c_free {
        return Err(CliError::Usage(text::msg::cfree_with_wasm(&wasm.word())));
    }

    let mode = if emit_ir {
        // `--emit-ir` stops before codegen, so every emit-affecting flag is
        // meaningless with it. Reject rather than silently ignore (the old early
        // return dropped them without a word).
        if out.is_some() {
            return Err(CliError::Usage(text::msg::emit_ir_with_out()));
        }
        if static_flags.static_flag {
            return Err(CliError::Usage(text::msg::emit_ir_with_static()));
        }
        if static_flags.target.is_some() {
            return Err(CliError::Usage(text::msg::emit_ir_with_target()));
        }
        if static_flags.allocator.is_some() {
            return Err(CliError::Usage(text::msg::emit_ir_with_allocator()));
        }
        if static_flags.c_free {
            return Err(CliError::Usage(text::msg::emit_ir_with_cfree()));
        }
        BuildMode::EmitIr
    } else if wasm.is_wasm() {
        // Clear the pseudo-triple so it never enters static resolution.
        BuildMode::Emit {
            out,
            target: static_flags.target,
            static_layer: StaticRequestLayer::default(),
        }
    } else {
        BuildMode::Emit {
            out,
            target: static_flags.target,
            static_layer: static_flags.layer(),
        }
    };

    Ok(BuildArgs {
        entry,
        delivery,
        runtime,
        fix,
        debugger,
        mode,
        format: format.unwrap_or_default(),
        quiet,
    })
}

/// What `ipe dev run` does with a cli/worker app's TEA session.
///
/// One value, so a run that both records and replays is unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SessionMode {
    /// Run live; record nothing.
    #[default]
    Live,
    /// `--record` — run live and write the session into the output root.
    Record,
    /// `--replay [<log>]` — re-fold a recorded log, or show a recorded trace,
    /// instead of running live.
    ///
    /// `None` reads the typed log `--record` last wrote into the output root,
    /// else the trace beside it.
    Replay(Option<String>),
}

impl SessionMode {
    /// `true` for an ordinary live run that neither records nor replays.
    #[must_use]
    pub const fn is_live(&self) -> bool {
        matches!(self, Self::Live)
    }

    /// The flag that selected this mode, for messages; `None` when live.
    #[must_use]
    pub const fn flag(&self) -> Option<&'static str> {
        match self {
            Self::Live => None,
            Self::Record => Some("--record"),
            Self::Replay(_) => Some("--replay"),
        }
    }
}

/// Fully-parsed `ipe dev run` arguments.
pub struct RunArgs {
    /// The positional entry (`None` → project-aware default).
    pub entry: Option<String>,
    /// The delivery positionals (`[shape] [runtime] [host]`) that follow the
    /// entry.
    pub delivery: DeliveryArgs,
    /// `--out <dir>`.
    pub out: Option<String>,
    /// `--runtime <dir>` — build against the Ipê runtime crate at `<dir>` (same as `IPE_RUNTIME_DIR`).
    pub runtime: Option<String>,
    /// The native static-request layer.
    pub static_layer: StaticRequestLayer,
    /// `--target` as parsed. The browser bundle (`--target wasm`) has no
    /// executable form under `ipe dev run` and is refused at parse; `wasi`
    /// routes `ipe dev run` to the embedded-wasmtime execution path; a native
    /// triple or none is the ordinary native run.
    pub target: Option<TargetTriple>,
    /// `--debugger` — compile the development-only time-travelling debugger into
    /// the emitted runtime loop. Absent from `ipe release` so the debugger can
    /// never ship in a production artifact.
    pub debugger: bool,
    /// `--record` / `--replay [<log>]` — record a cli/worker app's TEA session,
    /// or re-fold a recorded one.
    ///
    /// Either forces `debugger` on. `--record` has the runtime dump the bounded,
    /// plain trace (one `"<msg> => <model>"` line per step) and the typed log
    /// into the output root on exit; `--replay` has it fold the typed log with
    /// every `Cmd` discarded and print each step, or shows a plain trace
    /// sanitised without building.
    pub session: SessionMode,
    /// Arguments after `--`, forwarded verbatim to the compiled binary.
    pub bin_args: Vec<String>,
    /// `--json` — emit each diagnostic as a stable JSON object instead of the
    /// human-readable, decorated layout.
    pub format: OutputFormat,
    /// `-q` / `--quiet` — suppress progress chatter; only warnings and errors.
    pub quiet: bool,
}

/// Parse `ipe dev run`'s argument tail.
///
/// Splits on the first `--`: everything before is `ipe`-owned, everything after
/// is forwarded to the emitted binary untouched. `ipe dev run` builds and executes a
/// process: a native binary, or — under `--target wasi` — the emitted
/// `wasm32-wasip1` module in an embedded wasmtime engine. `--target wasm` (the
/// browser bundle, which has no executable form) is rejected here rather than
/// flowing into static resolution and surfacing as a confusing "target requires
/// --static" refusal.
///
/// # Errors
/// [`CliError::Usage`] / [`CliError::Usage`] naming the exact problem.
pub fn parse_run(rest: &[String]) -> Result<RunArgs, CliError> {
    const LABEL: &str = Verb::DEV_RUN.name();
    let dash_dash = rest.iter().position(|a| a == "--");
    // `pos` is a valid index; `pos + 1 <= rest.len()` (a trailing `--` gives an
    // empty tail), so both splits are in bounds without an indexing panic.
    let (ipe_args, bin_args): (&[String], Vec<String>) = dash_dash.map_or_else(
        || (rest, Vec::new()),
        |pos| {
            let (before, after_incl) = rest.split_at(pos);
            (before, after_incl.get(1..).unwrap_or(&[]).to_vec())
        },
    );

    let mut it = ipe_args.iter().peekable();
    let entry = take_leading_entry_path(&mut it);
    let delivery = take_delivery_positionals(&take_delivery_words(&mut it), LABEL)?;

    let mut out: Option<String> = None;
    let mut runtime: Option<String> = None;
    let mut debugger = false;
    let mut session = SessionMode::Live;
    let mut quiet = false;
    let mut static_flags = StaticFlags::default();
    let mut format: Option<OutputFormat> = None;
    while let Some(flag) = it.next() {
        if static_flags.consume(flag, &mut it, LABEL)? {
            continue;
        }
        if consume_format_flag(&mut format, flag, LABEL)? {
            continue;
        }
        match flag.as_str() {
            "--out" => set_once(
                &mut out,
                take_value(&mut it, "--out", LABEL)?,
                "--out",
                LABEL,
            )?,
            "--runtime" => set_once(
                &mut runtime,
                take_value(&mut it, "--runtime", LABEL)?,
                "--runtime",
                LABEL,
            )?,
            "--debugger" => debugger = true,
            "--record" => set_session(&mut session, SessionMode::Record)?,
            "--replay" => {
                // Every positional precedes the flags, so a non-flag token
                // right after `--replay` can only be its log path.
                let log = it.next_if(|next| !next.starts_with('-')).cloned();
                set_session(&mut session, SessionMode::Replay(log))?;
            }
            "-q" | "--quiet" => quiet = true,
            other => {
                return Err(usage_unknown_flag(LABEL, other));
            }
        }
    }

    // `--target wasm`/`--target wasi` is a compilation-target axis, not a
    // static-link triple; classify it before `static_flags.layer()` consumes
    // the flags. `--target wasi` runs the emitted module under embedded
    // wasmtime, so it composes with none of the native static-link flags — the
    // same non-composition `ipe dev build` enforces (they lower to a native triple
    // that a wasm target has no use for).
    let wasm = wasm_kind_of(static_flags.target);
    match wasm {
        WasmKind::Client => {
            return Err(CliError::Usage(text::msg::run_wasm_target()));
        }
        WasmKind::Wasi => {
            if static_flags.static_flag || static_flags.allocator.is_some() || static_flags.c_free {
                return Err(CliError::Usage(text::msg::run_wasi_native_flags()));
            }
        }
        WasmKind::None => {}
    }

    // A wasm target's `--target` word is a pseudo-triple, not a static-link
    // triple; clear the static-request layer so it never enters static
    // resolution (which would refuse `--target wasi` as a native triple missing
    // `--static`) — mirroring `parse_build`'s wasm arm. The wasm flavour is
    // carried on `target` and routed by the compile target downstream.
    let target = static_flags.target;
    let static_layer = if wasm.is_wasm() {
        StaticRequestLayer::default()
    } else {
        static_flags.layer()
    };

    Ok(RunArgs {
        entry,
        delivery,
        out,
        runtime,
        static_layer,
        target,
        debugger,
        session,
        bin_args,
        format: format.unwrap_or_default(),
        quiet,
    })
}

/// Fully-parsed `ipe release eject` arguments.
pub struct EjectArgs {
    /// The positional entry (`None` → project-aware default).
    pub entry: Option<String>,
    /// `--out <dir>` — where to write the self-contained project (required).
    pub out: String,
    /// `--runtime <dir>` — the Ipê runtime crate at `<dir>` (same as
    /// `IPE_RUNTIME_DIR`); a release refuses one other than the embedded runtime.
    pub runtime: Option<String>,
}

/// Parse `ipe release eject`'s argument tail.
///
/// `--out <dir>` is required: eject writes a whole standalone project, so there
/// is no sensible in-place default the way a throwaway `ipe dev build` artifact has —
/// the destination must be named. Each value flag is rejected on a second
/// occurrence.
///
/// # Errors
/// [`CliError::Usage`] / [`CliError::Usage`] naming the exact problem,
/// including a missing `--out`.
pub fn parse_eject(rest: &[String]) -> Result<EjectArgs, CliError> {
    const LABEL: &str = Verb::RELEASE_EJECT.name();
    let mut it = rest.iter().peekable();
    let entry = take_leading_entry(&mut it);

    let mut out: Option<String> = None;
    let mut runtime: Option<String> = None;
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--out" => set_once(
                &mut out,
                take_value(&mut it, "--out", LABEL)?,
                "--out",
                LABEL,
            )?,
            "--runtime" => set_once(
                &mut runtime,
                take_value(&mut it, "--runtime", LABEL)?,
                "--runtime",
                LABEL,
            )?,
            other => {
                return Err(usage_unknown_flag(LABEL, other));
            }
        }
    }

    let out = out.ok_or_else(|| CliError::Usage(text::msg::eject_out_required()))?;

    Ok(EjectArgs {
        entry,
        out,
        runtime,
    })
}

/// The native triple a release `--target` names, or `None` for the default.
///
/// A release derives its browser bundle from the `web client` delivery, so the
/// browser target is refused here rather than read as a destination, and a
/// release never produces a WASI module.
///
/// # Errors
///
/// [`CliError::Usage`] carrying [`DeliveryError::ReleaseWasmTarget`] for the
/// browser target, or the `release-no-wasi` refusal for WASI.
pub fn release_target_from_flag(
    target: Option<TargetTriple>,
    command: &str,
) -> Result<Option<StaticTriple>, CliError> {
    match target {
        None => Ok(None),
        Some(TargetTriple::Native(triple)) => Ok(Some(triple)),
        Some(TargetTriple::BrowserWasm) => Err(delivery_usage(
            command,
            &DeliveryError::ReleaseWasmTarget {
                source: TargetSource::Flag,
            },
        )),
        Some(TargetTriple::Wasm32Wasip1) => Err(CliError::Usage(text::msg::release_no_wasi())),
    }
}

/// How `ipe release` packages a native-bearing artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReleaseMode {
    /// Default: fuse app binary and profile into the wrapper for a single
    /// self-jailing binary — the only way to run it applies the sandbox.
    #[default]
    Embed,
    /// `--bundle`: the multi-file opt-out — wrapper, app, and profile as
    /// siblings in a directory. An operator can run the app binary directly,
    /// bypassing the sandbox; prefer `Embed` for production.
    Bundle,
}

/// Fully-parsed `ipe release` arguments.
#[derive(Debug)]
pub struct ReleaseArgs {
    /// The positional entry (`None` → project-aware default).
    pub entry: Option<String>,
    /// The delivery positionals (`[shape] [runtime] [host]`) that follow the
    /// entry — the shape cross-check and the web runtime/host selection. A
    /// `desktop`/`ios`/`android` host produces a production distributable bundle.
    pub delivery: DeliveryArgs,
    /// `--out <dir>` — where to write the artifact (optional; defaults to
    /// `release/`).
    pub out: Option<String>,
    /// `--runtime <dir>` — build against the Ipê runtime crate at `<dir>` (same as `IPE_RUNTIME_DIR`).
    pub runtime: Option<String>,
    /// `--target <triple>` — a musl-static native triple, or `None` for the
    /// default. The type holds no wasm target: the browser bundle is derived
    /// from the `web client` delivery.
    pub target: Option<StaticTriple>,
    /// How to package a native-bearing artifact (embed mode by default; unused
    /// for pure-native and wasm targets).
    pub mode: ReleaseMode,
    /// `--emit-permissions <ios|macos|android>` — read-only inspection: print the
    /// OS-permission declarations the app's accepted web capabilities derive on
    /// the given platform, and build nothing. The raw platform word, validated at
    /// execution against the closed `ios|macos|android` set.
    pub emit_permissions: Option<String>,
    /// `--plain` / `--json` — the layout of a refusal the build reports.
    pub format: OutputFormat,
}

/// Parse `ipe release build`'s argument tail.
///
/// `--out` is optional. `--target` accepts a musl-static triple; the browser
/// bundle is the `web client` delivery, never a target. `--static` is accepted,
/// as a release always links statically. Each value flag is rejected on a
/// second occurrence.
///
/// # Errors
///
/// [`CliError::Usage`] / [`CliError::Usage`] naming the exact problem.
pub fn parse_release_build(rest: &[String]) -> Result<ReleaseArgs, CliError> {
    const LABEL: &str = Verb::RELEASE_BUILD.name();
    let mut it = rest.iter().peekable();
    let entry = take_leading_entry_path(&mut it);
    let delivery = take_delivery_positionals(&take_delivery_words(&mut it), LABEL)?;

    let mut out: Option<String> = None;
    let mut runtime: Option<String> = None;
    let mut target: Option<TargetTriple> = None;
    let mut format: Option<OutputFormat> = None;
    let mut emit_permissions: Option<String> = None;
    let mut saw_embed = false;
    let mut saw_bundle = false;

    while let Some(flag) = it.next() {
        if consume_format_flag(&mut format, flag, LABEL)? {
            continue;
        }
        match flag.as_str() {
            "--out" => set_once(
                &mut out,
                take_value(&mut it, "--out", LABEL)?,
                "--out",
                LABEL,
            )?,
            "--runtime" => set_once(
                &mut runtime,
                take_value(&mut it, "--runtime", LABEL)?,
                "--runtime",
                LABEL,
            )?,
            "--target" => {
                let parsed = parse_target(&take_value(&mut it, "--target", LABEL)?)?;
                set_once(&mut target, parsed, "--target", LABEL)?;
            }
            "--emit-permissions" => set_once(
                &mut emit_permissions,
                take_value(&mut it, "--emit-permissions", LABEL)?,
                "--emit-permissions",
                LABEL,
            )?,
            "--embed" => saw_embed = true,
            "--bundle" => saw_bundle = true,
            // A release always links statically; the flag restates it.
            "--static" => {}
            other => {
                return Err(usage_unknown_flag(LABEL, other));
            }
        }
    }

    if saw_embed && saw_bundle {
        return Err(CliError::Usage(text::msg::release_embed_bundle_exclusive()));
    }

    let mode = if saw_bundle {
        ReleaseMode::Bundle
    } else {
        ReleaseMode::Embed
    };

    let target = release_target_from_flag(target, LABEL)?;

    Ok(ReleaseArgs {
        entry,
        delivery,
        out,
        runtime,
        target,
        mode,
        emit_permissions,
        format: format.unwrap_or_default(),
    })
}

/// A release target that produces an artifact with no form `ipe release run`
/// can execute: a browser bundle or a distributable host bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoRunTarget {
    /// `web client`: the self-contained browser client.
    Client,
    /// `web desktop`: a per-OS desktop bundle.
    Desktop,
    /// `web client ios`: an iOS project.
    Ios,
    /// `web client android`: an Android project.
    Android,
}

impl NoRunTarget {
    /// The target with no run form a delivery host selects, or `None` for the
    /// served/default host.
    #[must_use]
    pub const fn from_host(host: crate::delivery::Host) -> Option<Self> {
        match host {
            crate::delivery::Host::Default => None,
            crate::delivery::Host::Desktop => Some(Self::Desktop),
            crate::delivery::Host::Ios => Some(Self::Ios),
            crate::delivery::Host::Android => Some(Self::Android),
        }
    }

    /// The word naming the target in the refusal.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Client => "web client",
            Self::Desktop => "desktop",
            Self::Ios => "ios",
            Self::Android => "android",
        }
    }

    /// The `ipe release build` arguments that produce this target's artifact.
    #[must_use]
    pub const fn build_form(self) -> &'static str {
        match self {
            Self::Client => "web client",
            Self::Desktop => "web desktop",
            Self::Ios => "web client ios",
            Self::Android => "web client android",
        }
    }
}

/// Fully-parsed `ipe release run` arguments.
#[derive(Debug)]
pub struct ReleaseRunArgs {
    /// The release build the run executes: embed mode, no inspection flag.
    pub build: ReleaseArgs,
    /// Whether any build-selecting argument (`--out`, `--runtime`, `--target`,
    /// a delivery word) was written; a prebuilt artifact directory takes none.
    pub build_flags: bool,
    /// Arguments after `--`, forwarded verbatim to the program.
    pub app_args: Vec<String>,
}

/// Parse `ipe release run`'s argument tail.
///
/// Accepts `[<path>] [--out <dir>] [--runtime <dir>] [--target <triple>]
/// [-- <args>...]`. A target with no run form — `web client`, a desktop or
/// mobile host — is refused here with [`CliError::NoRunForm`], before any
/// build; a wasm `--target` is refused as on `release build`.
///
/// # Errors
///
/// [`CliError::NoRunForm`] for a target with no run form; [`CliError::Usage`]
/// naming any other misuse.
pub fn parse_release_run(rest: &[String]) -> Result<ReleaseRunArgs, CliError> {
    const LABEL: &str = Verb::RELEASE_RUN.name();
    let (ipe_args, app_args): (&[String], Vec<String>) =
        rest.iter().position(|a| a == "--").map_or_else(
            || (rest, Vec::new()),
            |pos| {
                let (before, after_incl) = rest.split_at(pos);
                (before, after_incl.get(1..).unwrap_or(&[]).to_vec())
            },
        );

    let mut it = ipe_args.iter().peekable();
    let entry = take_leading_entry_path(&mut it);
    let words = take_delivery_words(&mut it);
    let delivery = take_delivery_positionals(&words, LABEL)?;

    let mut out: Option<String> = None;
    let mut runtime: Option<String> = None;
    let mut target: Option<TargetTriple> = None;
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--out" => set_once(
                &mut out,
                take_value(&mut it, "--out", LABEL)?,
                "--out",
                LABEL,
            )?,
            "--runtime" => set_once(
                &mut runtime,
                take_value(&mut it, "--runtime", LABEL)?,
                "--runtime",
                LABEL,
            )?,
            "--target" => {
                let parsed = parse_target(&take_value(&mut it, "--target", LABEL)?)?;
                set_once(&mut target, parsed, "--target", LABEL)?;
            }
            other => {
                return Err(usage_unknown_flag(LABEL, other));
            }
        }
    }

    let build_flags = !words.is_empty() || out.is_some() || runtime.is_some() || target.is_some();
    let target = release_target_from_flag(target, LABEL)?;
    if let Some(no_run) = delivery
        .tokens()
        .and_then(|t| NoRunTarget::from_host(t.host))
    {
        return Err(CliError::NoRunForm { target: no_run });
    }
    if delivery.tokens().and_then(|t| t.runtime) == Some(crate::delivery::Runtime::Client) {
        return Err(CliError::NoRunForm {
            target: NoRunTarget::Client,
        });
    }

    Ok(ReleaseRunArgs {
        build: ReleaseArgs {
            entry,
            delivery,
            out,
            runtime,
            target,
            mode: ReleaseMode::Embed,
            emit_permissions: None,
            format: OutputFormat::Human,
        },
        build_flags,
        app_args,
    })
}

/// Fully-parsed `ipe dev watch` arguments.
pub struct WatchArgs {
    /// The positional entry (`None` → project-aware default).
    pub entry: Option<String>,
    /// The delivery positionals (`[shape] [runtime] [host]`) that follow the
    /// entry.
    pub delivery: DeliveryArgs,
    /// `--out <dir>`.
    pub out: Option<String>,
    /// `--runtime <dir>` — build against the Ipê runtime crate at `<dir>` (same as `IPE_RUNTIME_DIR`).
    pub runtime: Option<String>,
    /// `--port <n>` — the parsed, in-range port (default 8000).
    pub port: u16,
    /// `-q` / `--quiet` — suppress progress chatter; only warnings and errors.
    pub quiet: bool,
    /// `--reset-state` — force every returning session to a fresh `init` on
    /// the next rebuild, bypassing the additive-splice checkpoint. Dev escape
    /// hatch; off by default.
    pub reset_state: bool,
    /// `--debugger` — compile the development-only time-travelling debugger into
    /// the rebuilt runtime loop, exposing the in-app debugger overlay. Off by
    /// default (the recorder adds runtime weight); the same opt-in `ipe dev run` and
    /// `ipe dev build` offer.
    pub debugger: bool,
}

/// Parse `ipe dev watch`'s argument tail. `--port` is parsed into a `u16` at this
/// boundary, and each value flag is rejected on a second occurrence.
///
/// # Errors
/// [`CliError::Usage`] / [`CliError::Usage`] naming the exact problem.
pub fn parse_watch(rest: &[String]) -> Result<WatchArgs, CliError> {
    const LABEL: &str = Verb::DEV_WATCH.name();
    let mut it = rest.iter().peekable();
    let entry = take_leading_entry_path(&mut it);
    let delivery = take_delivery_positionals(&take_delivery_words(&mut it), LABEL)?;

    let mut out: Option<String> = None;
    let mut runtime: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut quiet = false;
    let mut reset_state = false;
    let mut debugger = false;
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--out" => set_once(
                &mut out,
                take_value(&mut it, "--out", LABEL)?,
                "--out",
                LABEL,
            )?,
            "--runtime" => set_once(
                &mut runtime,
                take_value(&mut it, "--runtime", LABEL)?,
                "--runtime",
                LABEL,
            )?,
            "--port" => {
                let raw = take_value(&mut it, "--port", LABEL)?;
                set_once(&mut port, parse_port(&raw, LABEL)?, "--port", LABEL)?;
            }
            "-q" | "--quiet" => quiet = true,
            "--reset-state" => reset_state = true,
            "--debugger" => debugger = true,
            other => {
                return Err(usage_unknown_flag(LABEL, other));
            }
        }
    }

    Ok(WatchArgs {
        entry,
        delivery,
        out,
        runtime,
        port: port.unwrap_or(8000),
        quiet,
        reset_state,
        debugger,
    })
}

/// Parse a `--port` value into a real TCP port for `command`.
///
/// Port 0 is rejected: it asks the OS for an ephemeral port, but a served
/// process threads the literal value into URLs and readiness probes, so a
/// accepted 0 would yield unreachable `localhost:0` targets. The teaching
/// message names the command and points at the fix.
///
/// # Errors
/// [`CliError::Usage`] on a non-numeric value or on `0`.
pub fn parse_port(value: &str, command: &str) -> Result<u16, CliError> {
    match value.parse::<u16>() {
        Ok(0) => Err(CliError::Usage(text::msg::port_zero(&command))),
        Ok(port) => Ok(port),
        Err(_) => Err(CliError::Usage(text::msg::port_invalid(&command, &value))),
    }
}

/// Whether a `check` verb only reads, or applies its fixes first.
///
/// A data form reports without mutating, so a fixing run carries no format:
/// `--fix` with `--plain` / `--json` has no representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckMode {
    /// Read and report; write nothing in the user's tree.
    Report(OutputFormat),
    /// `--fix`: apply the fixes, then report in the human form.
    Fix,
}

impl CheckMode {
    /// The mode the `--fix` flag and the requested data form select.
    ///
    /// # Errors
    /// [`CliError::Usage`] when both were given.
    pub fn from_flags(
        fix: bool,
        format: Option<OutputFormat>,
        command: &str,
    ) -> Result<Self, CliError> {
        match (fix, format) {
            (true, Some(_)) => Err(CliError::Usage(text::msg::fix_with_format(&command))),
            (true, None) => Ok(Self::Fix),
            (false, format) => Ok(Self::Report(format.unwrap_or_default())),
        }
    }
}

/// What an `ipe check` verb that asks for consent does: `--yes` exists only on a
/// fixing run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentMode {
    /// Read and report; write nothing in the user's tree.
    Report(OutputFormat),
    /// `--fix`: apply the fixes.
    Fix {
        /// `--yes`/`-y` — apply every fix without prompting.
        assume_yes: bool,
    },
}

impl ConsentMode {
    /// The mode `--fix`, `--yes`, and the requested data form select.
    ///
    /// # Errors
    /// [`CliError::Usage`] when `--fix` met a data form, or `--yes` came
    /// without `--fix`.
    fn from_flags(
        fix: bool,
        assume_yes: bool,
        format: Option<OutputFormat>,
        command: &str,
    ) -> Result<Self, CliError> {
        match CheckMode::from_flags(fix, format, command)? {
            CheckMode::Fix => Ok(Self::Fix { assume_yes }),
            CheckMode::Report(_) if assume_yes => {
                Err(CliError::Usage(text::msg::yes_needs_fix(&command)))
            }
            CheckMode::Report(format) => Ok(Self::Report(format)),
        }
    }
}

/// Fully-parsed `ipe check types` arguments.
pub struct CheckTypesArgs {
    /// The positional entry (`None` → project-aware default).
    pub entry: Option<String>,
    /// Report, or apply the compiler's fixes first.
    pub mode: ConsentMode,
}

/// Parse `ipe check types`' argument tail: an optional single positional path,
/// `--fix` with its `--yes`/`-y`, and the shared `--plain` / `--json` forms.
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag, a second positional argument,
/// `--fix` with a data form, or `--yes` without `--fix`.
pub fn parse_check_types(rest: &[String]) -> Result<CheckTypesArgs, CliError> {
    let command = CheckVerb::Types.name();
    let mut entry: Option<String> = None;
    let mut format: Option<OutputFormat> = None;
    let mut fix = false;
    let mut assume_yes = false;
    for arg in rest {
        if consume_format_flag(&mut format, arg, command)? {
            continue;
        }
        match arg.as_str() {
            "--fix" => fix = true,
            "--yes" | "-y" => assume_yes = true,
            flag if flag.starts_with('-') => {
                return Err(usage_unknown_flag(command, flag));
            }
            positional => set_once(&mut entry, positional.to_owned(), "<path>", command)?,
        }
    }
    let mode = ConsentMode::from_flags(fix, assume_yes, format, command)?;
    Ok(CheckTypesArgs { entry, mode })
}

/// Parse `ipe check health`'s argument tail: the shared `--plain` / `--json`
/// forms, or `--fix` with its `--yes`/`-y`. Takes no positional argument.
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag, a positional argument, `--fix` with a
/// data form, or `--yes` without `--fix`.
pub fn parse_health(rest: &[String]) -> Result<ConsentMode, CliError> {
    let command = CheckVerb::Health.name();
    let mut format: Option<OutputFormat> = None;
    let mut fix = false;
    let mut assume_yes = false;
    for arg in rest {
        if consume_format_flag(&mut format, arg, command)? {
            continue;
        }
        match arg.as_str() {
            "--fix" => fix = true,
            "--yes" | "-y" => assume_yes = true,
            flag if flag.starts_with('-') => {
                return Err(usage_unknown_flag(command, flag));
            }
            other => {
                return Err(usage_unexpected_argument(command, other));
            }
        }
    }
    ConsentMode::from_flags(fix, assume_yes, format, command)
}

/// Fully-parsed `ipe check format` mode: where the source comes from, and
/// whether it is rewritten.
///
/// Constructed by [`parse_check_format`], which rejects invalid combinations at
/// the boundary (parse, don't validate).
#[derive(Debug)]
pub enum FormatArgs {
    /// Report the unformatted `.ipe` files each of `paths` names; write
    /// nothing.
    ///
    /// A file path names that file; a directory path names every `.ipe` under
    /// it. `None` means the current directory `.`.
    Report {
        paths: Option<NonEmpty<PathBuf>>,
        format: OutputFormat,
    },
    /// Rewrite the unformatted files each of `paths` names.
    Fix { paths: Option<NonEmpty<PathBuf>> },
    /// Read stdin and show what formatting would change.
    StdinReport,
    /// Read stdin and write the formatted text to stdout.
    StdinFix,
}

/// Parse `ipe check format`'s argument tail into a [`FormatArgs`].
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag, `--stdin` with a path or a data form,
/// or `--fix` with a data form.
pub fn parse_check_format(rest: &[String]) -> Result<FormatArgs, CliError> {
    let command = CheckVerb::Format.name();
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut fix = false;
    let mut stdin = false;
    let mut format: Option<OutputFormat> = None;
    for arg in rest {
        if consume_format_flag(&mut format, arg, command)? {
            continue;
        }
        match arg.as_str() {
            "--fix" => fix = true,
            "--stdin" => stdin = true,
            flag if flag.starts_with('-') => {
                return Err(usage_unknown_flag(command, flag));
            }
            positional => paths.push(PathBuf::from(positional)),
        }
    }
    let paths = NonEmpty::from_vec(paths);
    if stdin && paths.is_some() {
        return Err(CliError::Usage(text::msg::format_stdin_and_path()));
    }
    if stdin && format.is_some() {
        return Err(CliError::Usage(text::msg::format_data_form_with_stdin()));
    }
    Ok(
        match (CheckMode::from_flags(fix, format, command)?, stdin) {
            (CheckMode::Report(format), false) => FormatArgs::Report { paths, format },
            (CheckMode::Fix, false) => FormatArgs::Fix { paths },
            (CheckMode::Report(_), true) => FormatArgs::StdinReport,
            (CheckMode::Fix, true) => FormatArgs::StdinFix,
        },
    )
}

/// Fully-parsed `ipe check capabilities` arguments.
pub struct CapabilitiesArgs {
    /// The positional entry (`None` → project-aware default).
    pub entry: Option<String>,
    /// `--json` / `--plain` — machine output format (default: human).
    pub format: OutputFormat,
}

/// Parse `ipe check capabilities`' argument tail: an optional single positional
/// path plus the shared `--plain` / `--json` forms.
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag, a second positional argument, or
/// `--fix`: a capability is a grant a person writes, never an applied fix.
pub fn parse_capabilities(rest: &[String]) -> Result<CapabilitiesArgs, CliError> {
    let command = CheckVerb::Capabilities.name();
    if rest.iter().any(|arg| arg == "--fix") {
        return Err(CliError::Usage(text::msg::capabilities_fix_refused()));
    }
    let (entry, format) = single_positional_with_format(rest, command)?;
    Ok(CapabilitiesArgs {
        entry: entry.map(str::to_owned),
        format,
    })
}

/// Parse `ipe check docs`' argument tail: an optional single project directory.
///
/// # Errors
/// [`CliError::Usage`] on any flag, a second positional argument, or `--fix`: a
/// doc comment is written by a person.
pub fn parse_check_docs(rest: &[String]) -> Result<Option<&str>, CliError> {
    if rest.iter().any(|arg| arg == "--fix") {
        return Err(CliError::Usage(text::msg::docs_fix_refused()));
    }
    single_positional(rest, CheckVerb::Docs.name())
}

/// Fully-parsed `ipe check all` arguments.
pub struct CheckAllArgs {
    /// The positional project path (`None` → the current directory's project).
    pub path: Option<String>,
    /// Report, or apply every fix first.
    pub mode: CheckMode,
}

/// Parse `ipe check all`'s argument tail: an optional single positional path,
/// `--fix`, and `--json`.
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag, a second positional argument, or
/// `--fix` with `--json`.
pub fn parse_check_all(rest: &[String]) -> Result<CheckAllArgs, CliError> {
    let command = CheckVerb::All.name();
    let mut path: Option<String> = None;
    let mut json: Option<OutputFormat> = None;
    let mut fix = false;
    for arg in rest {
        match arg.as_str() {
            "--fix" => fix = true,
            "--json" => {
                consume_format_flag(&mut json, arg, command)?;
            }
            flag if flag.starts_with('-') => {
                return Err(usage_unknown_flag(command, flag));
            }
            positional => set_once(&mut path, positional.to_owned(), "<path>", command)?,
        }
    }
    let mode = CheckMode::from_flags(fix, json, command)?;
    Ok(CheckAllArgs { path, mode })
}

#[cfg(test)]
#[allow(clippy::panic)] // a wrong enum variant in a unit test IS the failure
mod tests {
    use super::*;

    // ---- build --------------------------------------------------------------

    #[test]
    fn build_empty_is_emit_defaults() {
        let a = parse_build(&[]).expect("empty build");
        assert!(a.entry.is_none());
        assert!(!a.fix);
        match a.mode {
            BuildMode::Emit {
                out,
                target,
                static_layer,
            } => {
                assert!(out.is_none());
                assert_eq!(target, None);
                assert_eq!(static_layer, StaticRequestLayer::default());
            }
            BuildMode::EmitIr => panic!("default build must emit a project"),
        }
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    // ---- delivery positionals ----------------------------------------------

    #[test]
    fn build_leading_shape_word_is_delivery_not_entry() {
        // `ipe dev build web` is a delivery shape cross-check, not an entry file.
        let a = parse_build(&s(&["web"])).expect("web");
        assert!(a.entry.is_none());
        assert_eq!(a.delivery.stated_shape(), Some(Shape::Web));
    }

    #[test]
    fn build_entry_path_then_delivery() {
        let a = parse_build(&s(&["src/Main.ipe", "web", "desktop"])).expect("entry+delivery");
        assert_eq!(a.entry.as_deref(), Some("src/Main.ipe"));
        assert_eq!(a.delivery.stated_shape(), Some(Shape::Web));
        assert_eq!(
            a.delivery.tokens().map(|t| t.host),
            Some(crate::delivery::Host::Desktop)
        );
    }

    #[test]
    fn build_web_client_host_parses() {
        let a = parse_build(&s(&["web", "client", "ios"])).expect("web client ios");
        assert_eq!(a.delivery.stated_shape(), Some(Shape::Web));
        assert_eq!(
            a.delivery.tokens().and_then(|t| t.runtime),
            Some(crate::delivery::Runtime::Client)
        );
        assert_eq!(
            a.delivery.tokens().map(|t| t.host),
            Some(crate::delivery::Host::Ios)
        );
    }

    #[test]
    fn build_served_word_is_a_pedagogical_refusal() {
        let refused = parse_build(&s(&["web", "served"]));
        assert!(
            matches!(&refused, Err(CliError::Usage(m)) if m.contains("served")),
            "`served` must be refused as a word: {refused:?}"
        );
    }

    #[test]
    fn build_no_delivery_positionals_is_empty() {
        let a = parse_build(&[]).expect("empty");
        assert_eq!(a.delivery, DeliveryArgs::Unstated);
    }

    #[test]
    fn run_and_watch_take_delivery_positionals() {
        let r = parse_run(&s(&["web", "desktop"])).expect("run web desktop");
        assert_eq!(r.delivery.stated_shape(), Some(Shape::Web));
        assert_eq!(
            r.delivery.tokens().map(|t| t.host),
            Some(crate::delivery::Host::Desktop)
        );
        let w = parse_watch(&s(&["tui"])).expect("watch tui");
        assert_eq!(w.delivery.stated_shape(), Some(Shape::Tui));
    }

    #[test]
    fn run_delivery_before_dash_dash_only() {
        // Positionals after `--` are the binary's, never delivery words.
        let r = parse_run(&s(&["web", "--", "spa"])).expect("run");
        assert_eq!(r.delivery.stated_shape(), Some(Shape::Web));
        assert_eq!(r.bin_args, s(&["spa"]));
    }

    #[test]
    fn build_entry_and_flags() {
        let a =
            parse_build(&s(&["Main.ipe", "--out", "o", "--runtime", "r", "--fix"])).expect("valid");
        assert_eq!(a.entry.as_deref(), Some("Main.ipe"));
        assert_eq!(a.runtime.as_deref(), Some("r"));
        assert!(a.fix);
        match a.mode {
            BuildMode::Emit { out, .. } => assert_eq!(out.as_deref(), Some("o")),
            BuildMode::EmitIr => panic!(),
        }
    }

    #[test]
    fn build_emit_ir_rejects_out() {
        assert!(matches!(
            parse_build(&s(&["--emit-ir", "--out", "o"])),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn build_emit_ir_rejects_static_and_target_and_allocator() {
        assert!(parse_build(&s(&["--emit-ir", "--static"])).is_err());
        assert!(parse_build(&s(&["--emit-ir", "--target", "wasm"])).is_err());
        assert!(parse_build(&s(&["--emit-ir", "--allocator", "dlmalloc"])).is_err());
    }

    #[test]
    fn build_emit_ir_alone_and_with_fix_ok() {
        assert!(matches!(
            parse_build(&s(&["--emit-ir"])).expect("emit-ir").mode,
            BuildMode::EmitIr
        ));
        let a = parse_build(&s(&["Main.ipe", "--emit-ir", "--fix"])).expect("emit-ir + fix");
        assert!(a.fix);
        assert!(matches!(a.mode, BuildMode::EmitIr));
    }

    #[test]
    fn build_wasm_rejects_native_static_flags() {
        assert!(parse_build(&s(&["--target", "wasm", "--static"])).is_err());
        assert!(parse_build(&s(&["--target", "wasm", "--allocator", "dlmalloc"])).is_err());
    }

    #[test]
    fn build_wasi_rejects_native_static_flags() {
        // `--target wasi` is a WASM axis too: the native static-link flags do
        // not compose with it, symmetric with `--target wasm`.
        assert!(parse_build(&s(&["--target", "wasi", "--static"])).is_err());
        assert!(parse_build(&s(&["--target", "wasi", "--allocator", "dlmalloc"])).is_err());
        assert!(parse_build(&s(&["--target", "wasi", "--cfree"])).is_err());
    }

    #[test]
    fn build_wasm_alone_ok() {
        match parse_build(&s(&["--target", "wasm"])).expect("wasm").mode {
            BuildMode::Emit {
                target,
                static_layer,
                ..
            } => {
                assert_eq!(target, Some(TargetTriple::BrowserWasm));
                // The pseudo-triple must be cleared so it never reaches resolution.
                assert_eq!(static_layer, StaticRequestLayer::default());
            }
            BuildMode::EmitIr => panic!(),
        }
    }

    #[test]
    fn build_wasi_alone_ok() {
        // `--target wasi` selects the co-located WASI flavour, cleared from the
        // static-request layer just like `--target wasm`.
        match parse_build(&s(&["--target", "wasi"])).expect("wasi").mode {
            BuildMode::Emit {
                target,
                static_layer,
                ..
            } => {
                assert_eq!(target, Some(TargetTriple::Wasm32Wasip1));
                assert_eq!(static_layer, StaticRequestLayer::default());
            }
            BuildMode::EmitIr => panic!(),
        }
    }

    #[test]
    fn build_static_native_ok() {
        match parse_build(&s(&["--static", "--target", "x86_64-unknown-linux-musl"]))
            .expect("static")
            .mode
        {
            BuildMode::Emit {
                target,
                static_layer,
                ..
            } => {
                assert_eq!(
                    target,
                    Some(TargetTriple::Native(StaticTriple::X8664LinuxMusl))
                );
                assert_eq!(static_layer.static_build, Some(true));
                assert_eq!(
                    static_layer.target.as_deref(),
                    Some("x86_64-unknown-linux-musl")
                );
            }
            BuildMode::EmitIr => panic!(),
        }
    }

    #[test]
    fn build_duplicate_out_rejected() {
        assert!(matches!(
            parse_build(&s(&["--out", "a", "--out", "b"])),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn build_duplicate_target_rejected() {
        assert!(parse_build(&s(&["--target", "a", "--target", "b"])).is_err());
    }

    #[test]
    fn build_unknown_allocator_rejected() {
        assert!(matches!(
            parse_build(&s(&["--static", "--allocator", "jemalloc"])),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn build_missing_value_rejected() {
        assert!(parse_build(&s(&["--out"])).is_err());
        assert!(parse_build(&s(&["Main.ipe", "--target"])).is_err());
    }

    #[test]
    fn build_unknown_flag_rejected() {
        assert!(matches!(
            parse_build(&s(&["--bogus"])),
            Err(CliError::Usage(_))
        ));
    }

    // ---- run ----------------------------------------------------------------

    #[test]
    fn run_empty_defaults() {
        let a = parse_run(&[]).expect("empty run");
        assert!(a.entry.is_none());
        assert!(a.bin_args.is_empty());
        assert_eq!(a.static_layer, StaticRequestLayer::default());
    }

    #[test]
    fn run_dash_dash_forwards_verbatim() {
        let a = parse_run(&s(&["Main.ipe", "--out", "o", "--", "--flag", "x"])).expect("dash");
        assert_eq!(a.entry.as_deref(), Some("Main.ipe"));
        assert_eq!(a.out.as_deref(), Some("o"));
        assert_eq!(a.bin_args, s(&["--flag", "x"]));
    }

    #[test]
    fn run_trailing_dash_dash_is_empty_forward() {
        let a = parse_run(&s(&["Main.ipe", "--"])).expect("trailing");
        assert!(a.bin_args.is_empty());
    }

    /// `--allow-slow-allocator` is not a flag: an explicit
    /// `--allocator system` is the choice itself.
    #[test]
    fn allow_slow_allocator_is_an_unknown_flag() {
        type Parser = fn(&[String]) -> Result<(), CliError>;
        let parsers: [Parser; 2] = [|a| parse_build(a).map(|_| ()), |a| parse_run(a).map(|_| ())];
        for parse in parsers {
            let err = parse(&s(&["--allow-slow-allocator"]));
            assert!(
                matches!(&err, Err(e) if e.to_string().contains("unknown flag")),
                "{err:?}"
            );
            assert!(parse(&s(&["--static", "--allocator", "system"])).is_ok());
        }
    }

    /// `build`, `run`, and `release` share one `--target` vocabulary.
    ///
    /// An in-set value parses for all three, and an out-of-set value is refused
    /// by all three with the same message. The only per-command refusals are
    /// semantic — `run` has no process to execute for `wasm`, `release` builds
    /// its browser bundle from the `web client` delivery rather than a `wasm`
    /// target, and `release` produces no `wasi` module — and each names why.
    #[test]
    fn build_run_and_release_share_the_target_vocabulary() {
        let in_set = [
            "wasm",
            "wasi",
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
        ];
        for value in in_set {
            assert!(parse_target(value).is_ok(), "{value}");
            assert!(
                parse_build(&s(&["--target", value])).is_ok(),
                "build {value}"
            );
            let run = parse_run(&s(&["--target", value]));
            let release = parse_release_build(&s(&["--target", value]));
            match value {
                "wasm" => assert!(
                    matches!(&run, Err(e) if e.to_string().contains("no native artifact")),
                    "run wasm is a semantic refusal"
                ),
                _ => assert!(run.is_ok(), "run {value}"),
            }
            match value {
                "wasm" => assert!(
                    matches!(&release, Err(e) if e.to_string().contains("ipe release build web client")),
                    "release wasm is a semantic refusal naming the delivery: {release:?}"
                ),
                "wasi" => assert!(
                    matches!(&release, Err(e) if e.to_string().contains("does not produce a WASI module")),
                    "release wasi is a semantic refusal"
                ),
                _ => assert!(release.is_ok(), "release {value}"),
            }
        }
        for value in ["x86_64-apple-darwin", "bogus", "WASM", ""] {
            let expected = parse_target(value).map(|_| ()).map_err(|e| e.to_string());
            assert!(expected.is_err(), "{value} is out of set");
            for got in [
                parse_build(&s(&["--target", value])).map(|_| ()),
                parse_run(&s(&["--target", value])).map(|_| ()),
                parse_release_build(&s(&["--target", value])).map(|_| ()),
            ] {
                assert_eq!(got.map_err(|e| e.to_string()), expected, "{value}");
            }
        }
    }

    #[test]
    fn run_wasm_target_rejected() {
        let refused = parse_run(&s(&["--target", "wasm"])).map(|_| ());
        assert!(
            matches!(&refused, Err(CliError::Usage(message))
                if message.as_str().contains("`ipe dev run web client`")),
            "the refusal advises the run that serves the browser bundle: {refused:?}"
        );
    }

    #[test]
    fn run_wasi_target_is_accepted_and_captured() {
        // `ipe dev run --target wasi` now EXECUTES the emitted `wasm32-wasip1` module
        // under embedded wasmtime, so the flag is accepted at parse and captured
        // as the WASI compilation target (routed to the wasmtime path downstream).
        let a = parse_run(&s(&["--target", "wasi"])).expect("wasi accepted");
        assert_eq!(a.target, Some(TargetTriple::Wasm32Wasip1));
    }

    #[test]
    fn run_wasi_does_not_compose_with_static_flags() {
        // `--target wasi` is a wasm axis; the native static-link flags do not
        // apply to it — the same non-composition `ipe dev build --target wasi` enforces.
        assert!(parse_run(&s(&["--target", "wasi", "--static"])).is_err());
        assert!(parse_run(&s(&["--target", "wasi", "--allocator", "dlmalloc"])).is_err());
        assert!(parse_run(&s(&["--target", "wasi", "--cfree"])).is_err());
    }

    #[test]
    fn run_forwarded_args_are_not_parsed() {
        // A `--out` AFTER `--` is the binary's, never ipe's.
        let a = parse_run(&s(&["Main.ipe", "--", "--out", "x", "--target", "wasm"])).expect("fwd");
        assert!(a.out.is_none());
        assert_eq!(a.bin_args, s(&["--out", "x", "--target", "wasm"]));
    }

    #[test]
    fn run_duplicate_out_rejected() {
        assert!(parse_run(&s(&["--out", "a", "--out", "b"])).is_err());
    }

    #[test]
    fn run_unknown_flag_rejected() {
        assert!(parse_run(&s(&["Main.ipe", "--bogus"])).is_err());
    }

    // ---- watch --------------------------------------------------------------

    #[test]
    fn watch_defaults_port_8000() {
        let a = parse_watch(&[]).expect("empty watch");
        assert_eq!(a.port, 8000);
    }

    #[test]
    fn watch_parses_port() {
        let a = parse_watch(&s(&["Main.ipe", "--port", "9090"])).expect("port");
        assert_eq!(a.port, 9090);
        assert_eq!(a.entry.as_deref(), Some("Main.ipe"));
    }

    #[test]
    fn watch_invalid_port_rejected() {
        assert!(parse_watch(&s(&["--port", "notanumber"])).is_err());
        assert!(parse_watch(&s(&["--port", "99999"])).is_err());
    }

    #[test]
    fn watch_rejects_port_zero() {
        // Port 0 is an ephemeral-port request, but watch threads the literal
        // value into URLs and readiness probes, so it is refused like doc serve.
        assert!(parse_watch(&s(&["--port", "0"])).is_err());
    }

    #[test]
    fn watch_duplicate_port_rejected() {
        assert!(parse_watch(&s(&["--port", "1", "--port", "2"])).is_err());
    }

    #[test]
    fn watch_rejects_build_flags() {
        // `--static` belongs to build/run, never watch.
        assert!(parse_watch(&s(&["--static"])).is_err());
    }

    #[test]
    fn watch_debugger_flag_off_by_default_and_parses() {
        assert!(!parse_watch(&[]).expect("empty watch").debugger);
        let a = parse_watch(&s(&["Main.ipe", "--debugger"])).expect("debugger");
        assert!(a.debugger);
    }

    // ---- check types --------------------------------------------------------

    #[test]
    fn check_types_reports_unless_fix_is_given() {
        let a = parse_check_types(&[]).expect("empty");
        assert!(a.entry.is_none());
        assert_eq!(a.mode, ConsentMode::Report(OutputFormat::Human));
        let a = parse_check_types(&s(&["Main.ipe", "--fix"])).expect("fix");
        assert_eq!(a.entry.as_deref(), Some("Main.ipe"));
        assert_eq!(a.mode, ConsentMode::Fix { assume_yes: false });
        let a = parse_check_types(&s(&["-y", "--fix"])).expect("fix -y");
        assert_eq!(a.mode, ConsentMode::Fix { assume_yes: true });
    }

    #[test]
    fn check_types_refuses_yes_without_fix_and_fix_with_a_data_form() {
        let command = CheckVerb::Types.name();
        for args in [&["--yes"][..], &["-y", "--json"][..]] {
            let res = parse_check_types(&s(args));
            assert!(
                matches!(&res, Err(CliError::Usage(m)) if *m == text::msg::yes_needs_fix(&command)),
                "{args:?}: {:?}",
                res.err()
            );
        }
        for args in [&["--fix", "--json"][..], &["--plain", "--fix"][..]] {
            let res = parse_check_types(&s(args));
            assert!(
                matches!(&res, Err(CliError::Usage(m)) if *m == text::msg::fix_with_format(&command)),
                "{args:?}: {:?}",
                res.err()
            );
        }
    }

    #[test]
    fn check_types_refuses_a_second_path_and_an_unknown_flag() {
        assert!(parse_check_types(&s(&["a.ipe", "b.ipe"])).is_err());
        assert!(parse_check_types(&s(&["Main.ipe", "--bogus"])).is_err());
        // A single-dash token is a flag, never bound as the path.
        assert!(matches!(
            parse_check_types(&s(&["-z"])),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn shadowing_note_only_fires_for_an_existing_delivery_word() {
        assert!(shadowing_note("web", |_| true).is_some());
        assert!(shadowing_note("web", |_| false).is_none());
        // A non-delivery leading token never yields a note (it is a real entry).
        assert!(shadowing_note("src", |_| true).is_none());
    }

    // ---- check format -------------------------------------------------------

    #[test]
    fn check_format_reads_unless_fix_is_given() {
        assert!(matches!(
            parse_check_format(&[]),
            Ok(FormatArgs::Report {
                paths: None,
                format: OutputFormat::Human
            })
        ));
        assert!(matches!(
            parse_check_format(&s(&["--fix"])),
            Ok(FormatArgs::Fix { paths: None })
        ));
        assert!(matches!(
            parse_check_format(&s(&["--stdin"])),
            Ok(FormatArgs::StdinReport)
        ));
        assert!(matches!(
            parse_check_format(&s(&["--stdin", "--fix"])),
            Ok(FormatArgs::StdinFix)
        ));
    }

    /// Several paths are kept in the order given, with `--fix` anywhere.
    #[test]
    fn check_format_keeps_several_paths() {
        let m = parse_check_format(&s(&["a.ipe", "--fix", "src", "a.ipe"])).expect("paths");
        assert!(matches!(m, FormatArgs::Fix { paths: Some(p) }
            if p.iter().eq([&PathBuf::from("a.ipe"), &PathBuf::from("src"), &PathBuf::from("a.ipe")])));
    }

    /// `--stdin` with any path, first or last among several, is refused.
    #[test]
    fn check_format_refuses_stdin_with_a_path() {
        let refusal = text::msg::format_stdin_and_path();
        for args in [
            &["--stdin", "src"][..],
            &["a.ipe", "b.ipe", "--stdin"][..],
            &["--fix", "a.ipe", "--stdin", "src"][..],
        ] {
            let res = parse_check_format(&s(args));
            assert!(
                matches!(&res, Err(CliError::Usage(m)) if *m == refusal),
                "{args:?}: {:?}",
                res.err()
            );
        }
    }

    #[test]
    fn check_format_refuses_a_data_form_with_stdin_or_fix() {
        let res = parse_check_format(&s(&["--stdin", "--json"]));
        assert!(
            matches!(&res, Err(CliError::Usage(m)) if *m == text::msg::format_data_form_with_stdin()),
            "{:?}",
            res.err()
        );
        for args in [&["--fix", "--json"][..], &["--plain", "--fix"][..]] {
            let res = parse_check_format(&s(args));
            assert!(
                matches!(&res, Err(CliError::Usage(m))
                    if *m == text::msg::fix_with_format(&CheckVerb::Format.name())),
                "{args:?}: {:?}",
                res.err()
            );
        }
        assert!(parse_check_format(&s(&["--plain", "--json"])).is_err());
    }

    /// `--check` is not a flag of `check format`: reading is the default.
    #[test]
    fn check_format_refuses_unknown_flags() {
        for flag in ["--bogus", "--check"] {
            let res = parse_check_format(&s(&[flag]));
            assert!(
                matches!(&res, Err(CliError::Usage(m))
                    if *m == format!("ipe check format: unknown flag `{flag}`")),
                "{flag}: {:?}",
                res.err()
            );
        }
    }

    // ---- check health -------------------------------------------------------

    #[test]
    fn health_empty_only_reports() {
        assert_eq!(
            parse_health(&[]).expect("empty health"),
            ConsentMode::Report(OutputFormat::Human)
        );
    }

    #[test]
    fn health_fix_takes_yes_and_short_yes() {
        assert_eq!(
            parse_health(&s(&["--fix"])).expect("fix"),
            ConsentMode::Fix { assume_yes: false }
        );
        for yes in ["--yes", "-y"] {
            assert_eq!(
                parse_health(&s(&["--fix", yes])).expect("fix yes"),
                ConsentMode::Fix { assume_yes: true }
            );
        }
    }

    #[test]
    fn health_plain_and_json_recognised() {
        assert_eq!(
            parse_health(&s(&["--plain"])).expect("plain"),
            ConsentMode::Report(OutputFormat::Plain)
        );
        assert_eq!(
            parse_health(&s(&["--json"])).expect("json"),
            ConsentMode::Report(OutputFormat::Json)
        );
    }

    #[test]
    fn health_refuses_yes_without_fix_and_fix_with_a_data_form() {
        let command = CheckVerb::Health.name();
        for args in [&["--yes"][..], &["--yes", "--plain"][..]] {
            let res = parse_health(&s(args));
            assert!(
                matches!(&res, Err(CliError::Usage(m)) if *m == text::msg::yes_needs_fix(&command)),
                "{args:?}: {res:?}"
            );
        }
        let res = parse_health(&s(&["--fix", "--json", "-y"]));
        assert!(
            matches!(&res, Err(CliError::Usage(m)) if *m == text::msg::fix_with_format(&command)),
            "{res:?}"
        );
    }

    #[test]
    fn health_positional_and_unknown_flag_rejected() {
        assert!(parse_health(&s(&["somefile"])).is_err());
        assert!(parse_health(&s(&["--bogus"])).is_err());
    }

    // ---- check capabilities / docs / all ------------------------------------

    #[test]
    fn check_capabilities_refuses_fix_and_a_second_path() {
        let res = parse_capabilities(&s(&["--fix"]));
        assert!(
            matches!(&res, Err(CliError::Usage(m)) if *m == text::msg::capabilities_fix_refused()),
            "{:?}",
            res.err()
        );
        let res = parse_capabilities(&s(&["a", "b"]));
        assert!(
            matches!(&res, Err(CliError::Usage(m))
                if *m == "ipe check capabilities: unexpected argument `b`"),
            "{:?}",
            res.err()
        );
    }

    #[test]
    fn check_docs_refuses_fix_and_has_no_data_form() {
        assert_eq!(parse_check_docs(&[]).expect("empty"), None);
        let args = s(&["--fix"]);
        let res = parse_check_docs(&args);
        assert!(
            matches!(&res, Err(CliError::Usage(m)) if *m == text::msg::docs_fix_refused()),
            "{res:?}"
        );
        assert!(parse_check_docs(&s(&["--json"])).is_err());
    }

    #[test]
    fn check_all_refuses_fix_with_json() {
        let res = parse_check_all(&s(&["--fix", "--json"]));
        assert!(
            matches!(&res, Err(CliError::Usage(m))
                if *m == text::msg::fix_with_format(&CheckVerb::All.name())),
            "{:?}",
            res.err()
        );
        assert!(parse_check_all(&s(&["--plain"])).is_err());
        assert!(parse_check_all(&s(&["a", "b"])).is_err());
    }

    // ---- misuse discipline (unknown flags) ----------------------------------

    #[test]
    fn split_format_rejects_unknown_leading_dash_flag() {
        // A `-`-leading token that is not a format flag is an unknown flag, never
        // swallowed into the positional list.
        let err = split_format(&s(&["--nope"]), "diff").expect_err("must reject");
        assert!(matches!(err, CliError::Usage(m) if m == "ipe diff: unknown flag `--nope`"));
    }

    #[test]
    fn split_format_keeps_plain_positionals() {
        let a = s(&["file.ipe"]);
        let (_fmt, pos) = split_format(&a, "diff").expect("positional ok");
        assert_eq!(pos, vec!["file.ipe"]);
    }

    #[test]
    fn single_positional_with_format_parses_path_and_json() {
        let a = s(&["proj", "--json"]);
        let (path, fmt) = single_positional_with_format(&a, "test").expect("ok");
        assert_eq!(path, Some("proj"));
        assert_eq!(fmt, OutputFormat::Json);
    }

    #[test]
    fn single_positional_with_format_rejects_unknown_flag_and_extra() {
        assert!(single_positional_with_format(&s(&["--nope"]), "test").is_err());
        assert!(single_positional_with_format(&s(&["a", "b"]), "test").is_err());
        assert!(single_positional_with_format(&s(&["--plain", "--json"]), "test").is_err());
    }

    #[test]
    fn misuse_helpers_have_one_phrasing() {
        // Always backticked, always the `ipe <command>:` prefix.
        assert_eq!(
            usage_unknown_flag(Verb::DEV_BUILD.name(), "--nope").to_string(),
            "ipe dev build: unknown flag `--nope`"
        );
        assert_eq!(
            usage_unknown_subcommand("rust", "bogus", "add, remove, or install").to_string(),
            "ipe rust: unknown subcommand `bogus` (expected add, remove, or install)"
        );
        assert_eq!(
            usage_unexpected_argument("clean", "x").to_string(),
            "ipe clean: unexpected argument `x`"
        );
    }

    // ---- compact JSON SSOT --------------------------------------------------

    #[test]
    fn json_helpers_are_compact_and_escaped() {
        assert_eq!(json::string("a\"b\\c"), "\"a\\\"b\\\\c\"");
        // No space after a comma — byte-uniform with capabilities/version.
        assert_eq!(json::string_array(&["A", "B"]), "[\"A\",\"B\"]");
        assert_eq!(
            json::object(&[("k", json::string("v")), ("n", "true".to_owned())]),
            "{\"k\":\"v\",\"n\":true}"
        );
        // The doc-list array shape is compact — no comma-space.
        assert!(!json::string_array(&["Main", "Ipe.List"]).contains(", "));
    }

    /// A C1 control or a bidi override reaches a `--json` record escaped, never raw.
    #[test]
    fn json_string_escapes_terminal_hazards() {
        assert_eq!(json::string("\u{9b}"), "\"\\u009b\"");
        assert_eq!(json::string("a\u{202e}b"), "\"a\\u202eb\"");
    }

    // ---- output format ------------------------------------------------------

    #[test]
    fn format_defaults_to_human_and_keeps_positionals() {
        let args = s(&["a", "b"]);
        let (fmt, pos) = split_format(&args, "diff").expect("no flags");
        assert_eq!(fmt, OutputFormat::Human);
        assert_eq!(pos, vec!["a", "b"]);
    }

    #[test]
    fn format_plain_and_json_are_recognised() {
        let plain = s(&["x", "--plain"]);
        let (fmt, pos) = split_format(&plain, "diff").expect("plain");
        assert_eq!(fmt, OutputFormat::Plain);
        assert_eq!(pos, vec!["x"]);
        let json = s(&["--json", "x"]);
        let (fmt, _) = split_format(&json, "diff").expect("json");
        assert_eq!(fmt, OutputFormat::Json);
    }

    #[test]
    fn format_rejects_both_flags_together() {
        assert!(matches!(
            split_format(&s(&["--plain", "--json"]), "version"),
            Err(CliError::Usage(_))
        ));
        assert!(split_format(&s(&["--json", "--plain"]), "version").is_err());
    }

    #[test]
    fn format_rejects_a_repeated_flag() {
        assert!(split_format(&s(&["--plain", "--plain"]), "diff").is_err());
    }

    // ---- release ------------------------------------------------------------

    #[test]
    fn release_defaults_to_embed_mode() {
        let a = parse_release_build(&[]).expect("empty release");
        assert_eq!(a.mode, ReleaseMode::Embed);
        assert_eq!(a.format, OutputFormat::Human);
    }

    #[test]
    fn release_embed_flag_is_default_mode() {
        let a = parse_release_build(&s(&["--embed"])).expect("--embed");
        assert_eq!(a.mode, ReleaseMode::Embed);
    }

    #[test]
    fn release_bundle_flag_selects_bundle_mode() {
        let a = parse_release_build(&s(&["--bundle"])).expect("--bundle");
        assert_eq!(a.mode, ReleaseMode::Bundle);
    }

    #[test]
    fn release_embed_and_bundle_together_rejected() {
        assert!(matches!(
            parse_release_build(&s(&["--embed", "--bundle"])),
            Err(CliError::Usage(_))
        ));
        assert!(parse_release_build(&s(&["--bundle", "--embed"])).is_err());
    }

    /// `--capabilities` / `--show-profile` are unknown flags of `release
    /// build`: `ipe check capabilities` is the one inspection form.
    #[test]
    fn release_build_capabilities_flags_are_unknown() {
        for flag in ["--capabilities", "--show-profile"] {
            let err = parse_release_build(&s(&[flag]));
            assert!(
                matches!(&err, Err(CliError::Usage(m))
                    if *m == format!("ipe release build: unknown flag `{flag}`")),
                "{flag}: {err:?}"
            );
        }
    }

    #[test]
    fn release_takes_output_format() {
        let a = parse_release_build(&s(&["--json"])).expect("--json");
        assert_eq!(a.format, OutputFormat::Json);
    }

    /// `--static` is accepted on a native release, which is already static.
    #[test]
    fn release_static_composes_with_native_only() {
        let a = parse_release_build(&s(&["--static"])).expect("--static");
        assert_eq!(a.target, None);
        assert!(
            parse_release_build(&s(&["--static", "--target", "aarch64-unknown-linux-musl"]))
                .is_ok()
        );
    }

    /// `--emit-permissions` belongs to `release build` only.
    #[test]
    fn dev_build_emit_permissions_is_unknown_flag() {
        let err = parse_build(&s(&["--emit-permissions", "ios"]));
        assert!(
            matches!(&err, Err(CliError::Usage(m))
                if m == "ipe dev build: unknown flag `--emit-permissions`"),
            "{err:?}"
        );
        let a = parse_release_build(&s(&["--emit-permissions", "ios"])).expect("release build");
        assert_eq!(a.emit_permissions.as_deref(), Some("ios"));
    }

    /// The dev verbs take no consent, so they take no consent flag either.
    #[test]
    fn dev_accept_risks_flag_is_refused() {
        let build = parse_build(&s(&["--accept-risks"]));
        assert!(
            matches!(&build, Err(CliError::Usage(m))
                if m == "ipe dev build: unknown flag `--accept-risks`"),
            "{build:?}"
        );
        let run = parse_run(&s(&["--accept-risks"]));
        assert!(
            matches!(&run, Err(CliError::Usage(m))
                if m == "ipe dev run: unknown flag `--accept-risks`"),
            "dev run must refuse the consent flag"
        );
        let watch = parse_watch(&s(&["--accept-risks"]));
        assert!(
            matches!(&watch, Err(CliError::Usage(_))),
            "dev watch must refuse the consent flag"
        );
    }

    #[test]
    fn release_plain_and_json_together_rejected() {
        assert!(parse_release_build(&s(&["--plain", "--json"])).is_err());
    }

    /// The text a release wasm-target refusal from the flag prints.
    fn release_wasm_flag_refusal(command: &str) -> String {
        text::msg::command_refusal(
            &command,
            &DeliveryError::ReleaseWasmTarget {
                source: TargetSource::Flag,
            },
        )
        .to_string()
    }

    #[test]
    fn release_build_refuses_wasm_flag() {
        let expected = release_wasm_flag_refusal(Verb::RELEASE_BUILD.name());
        assert!(
            expected.contains("ipe release build web client"),
            "{expected}"
        );
        for argv in [
            &["web", "client", "--target", "wasm"][..],
            &["--target", "wasm"][..],
            &["--static", "--target", "wasm"][..],
        ] {
            let refused = parse_release_build(&s(argv));
            assert!(
                matches!(&refused, Err(CliError::Usage(m)) if *m == expected),
                "{argv:?}: {refused:?}"
            );
        }
        let triple = parse_release_build(&s(&["--target", "wasm32-unknown-unknown"]));
        assert!(
            matches!(&triple, Err(CliError::Usage(m)) if m.to_string().contains("unsupported target")),
            "{triple:?}"
        );
    }

    #[test]
    fn release_run_refuses_wasm_flag() {
        let expected = release_wasm_flag_refusal(Verb::RELEASE_RUN.name());
        let refused = parse_release_run(&s(&["--target", "wasm"]));
        assert!(
            matches!(&refused, Err(CliError::Usage(m)) if *m == expected),
            "{refused:?}"
        );
    }

    #[test]
    fn release_target_none_defaults_to_native_x86_64() {
        let a = parse_release_build(&[]).expect("empty release");
        assert_eq!(a.target, None);
        assert_eq!(StaticTriple::default(), StaticTriple::X8664LinuxMusl);
    }

    #[test]
    fn release_target_valid_triple_accepted() {
        let a = parse_release_build(&s(&["--target", "aarch64-unknown-linux-musl"]))
            .expect("--target aarch64");
        assert_eq!(a.target, Some(StaticTriple::Aarch64LinuxMusl));
    }

    #[test]
    fn release_target_invalid_triple_rejected() {
        let err = parse_release_build(&s(&["--target", "wasm32-unknown-bogus"]));
        assert!(err.is_err());
        let msg = format!("{}", err.unwrap_err());
        assert!(msg.contains("unsupported target"), "got: {msg}");
    }

    #[test]
    fn release_unknown_flag_rejected() {
        assert!(parse_release_build(&s(&["--optimize"])).is_err());
        assert!(parse_release_build(&s(&["--bogus"])).is_err());
    }

    #[test]
    fn release_out_default_is_none() {
        // No `--out` → `args.out` is None; `run_release` maps None to "release/".
        let a = parse_release_build(&[]).expect("empty release");
        assert!(a.out.is_none());
    }

    #[test]
    fn release_out_flag_accepted() {
        let a = parse_release_build(&s(&["--out", "dist"])).expect("--out dist");
        assert_eq!(a.out.as_deref(), Some("dist"));
    }

    #[test]
    fn release_out_flag_accepts_absolute_path() {
        let a = parse_release_build(&s(&["--out", "/tmp/my-release"])).expect("--out /tmp/…");
        assert_eq!(a.out.as_deref(), Some("/tmp/my-release"));
    }

    #[test]
    fn release_out_flag_missing_value_rejected() {
        assert!(parse_release_build(&s(&["--out"])).is_err());
    }

    #[test]
    fn release_out_flag_combined_with_target() {
        let a = parse_release_build(&s(&[
            "--out",
            "dist",
            "--target",
            "aarch64-unknown-linux-musl",
        ]))
        .expect("--out + target");
        assert_eq!(a.out.as_deref(), Some("dist"));
        assert_eq!(a.target, Some(StaticTriple::Aarch64LinuxMusl));
    }
}
