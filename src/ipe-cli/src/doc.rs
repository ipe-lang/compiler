//! `ipe doc` — API documentation generation.
//!
//! Generates reference documentation for an Ipê package from its own source: the
//! public API a consumer sees, each entry carrying its checker-inferred type
//! signature, its doc-comment, and a stable source location.
//!
//! ## Output layout
//!
//! Each rendering writes into its own subfolder of the output base (`doc/` by
//! default, overridden with `--out DIR`):
//!
//! - `<base>/json/docs.json` — the machine-readable source of truth.
//! - `<base>/markdown/<Module>.md` and `<base>/markdown/index.md` — Markdown views.
//! - `<base>/html/index.html`, `<base>/html/<Module>.html`, `<base>/html/style.css`
//!   — the self-contained HTML site.
//!
//! Cross-links within each format are relative to that format's subfolder. The
//! logical anchor scheme (`Module#Name`) is format-neutral and identical across
//! all three renderings.
//!
//! ## Stdlib documentation without a project
//!
//! The command succeeds in any directory. When no project source is reachable at
//! `PATH`, it falls back to stdlib-only documentation rather than erroring. Running
//! `ipe doc --write-format html` in an empty directory writes the full stdlib
//! reference to `doc/html/`.
//!
//! ## Module index hierarchy
//!
//! The module listing in HTML and Markdown is a namespace tree — `Ipe.Db.Codec`
//! nests under `Ipe.Db`, not in a flat alphabetical list. A prefix that has no
//! module at its exact dotted path renders as a non-link section header.
//!
//! ## Command surface
//!
//! The command surface is a closed [`DocMode`] parsed at the CLI boundary, so an
//! invalid flag combination is unrepresentable downstream (parse, don't validate;
//! make-invalid-states-unrepresentable):
//!
//! * `ipe doc [PATH] [--out DIR] [--write-format markdown|json|html|all]` — generate
//!   renderings under `<out>/{json,markdown,html}/`. Works without a project.
//!   Includes all stdlib modules (both compiled-source and kernel-backed) alongside
//!   any project modules found at `PATH`.
//! * `ipe doc list [--plain|--json]` — list all stdlib modules (and project and dependency modules),
//!   one per line. Default: guttered human output; `--plain`: bare names; `--json`:
//!   one `ipe.cli.doc-list/1` envelope with payload `{"modules":[…]}`, plus
//!   `"dependencyModules":[{"module":…,"package":…}]` when the project has any. The former
//!   `--list` flag is a deprecated alias that still works and prints a notice
//!   pointing at `list`.
//! * `ipe doc <MODULE> [--plain|--json]` — dump one module's exposed types, values, and
//!   functions with their type signatures (e.g. `ipe doc Ipe.List`). Default: human;
//!   `--plain`: flush-left; `--json`: one `ipe.cli.doc-module/1` envelope.
//! * `ipe doc serve [PATH] [--port N]` — build the HTML site and preview it
//!   read-only on `http://127.0.0.1:<port>` (loopback only; the port defaults to
//!   an auto-selected free one).
//! * `ipe doc check [PATH]` — a coverage gate that writes nothing and exits
//!   non-zero when an exposed binding lacks a doc-comment. Stdlib modules are exempt.
//! * `ipe doc --check-examples` — judge every code block the standard library's
//!   doc pages serve, from `{-| … -}` and `-- |` doc comments alike: an ` ```ipe `
//!   fence or an indented block must type-check, an ` ```ipe ipe:error <CODE> `
//!   fence must be refused with `CODE`. A block that carries `-->` result
//!   annotations is also built and run to a clean exit (when `IPE_E2E=1` is
//!   set); its `-->` claims are not yet compared. Exits non-zero when the run
//!   disagrees with the `doc_examples_rot.txt` ledger.
//!
//! The machine-readable [`docs.json`](DocsJson) is the source of truth — one
//! record per exposed module, with the module's doc-comment and its exposed
//! unions and values (name + type + comment + resolved cross-references). Both
//! the Markdown and the self-contained HTML site are pure views over that same
//! in-memory model. The schema is versioned ([`DOCS_JSON_VERSION`]) so a
//! downstream consumer can rely on it.
//!
//! ## Cross-references
//!
//! Every type name in a rendered signature that resolves — via the
//! canonicaliser's already-computed [`TyDoc`] identity, never a text guess — to a
//! type documented in this package becomes a link to that entry's stable anchor
//! (`Module#Name`, identical across json / Markdown / HTML). A built-in with no
//! in-package definition (e.g. `Int`) renders as plain text.
//!
//! ## Two provenances, joined by name
//!
//! Type signatures come from the type checker — this module reuses
//! [`crate::api_surface::extract_tree`], the same projection `ipe diff` uses, so
//! a documented type is exactly the checked type and is never re-parsed. Ipê's
//! lexer discards every comment before the AST exists, so the `{-| … -}` and
//! `-- |` doc-comments are recovered at the driver boundary by the shared
//! extractor ([`scan_doc_comments`] over [`ipe_docs::stdlib_docs`]) and joined to
//! the checked surface by binding name.
//! Neither pass runs the emit tier — `ipe doc` needs types, not code.
//!
//! ## Stdlib coverage
//!
//! Two kinds of stdlib module exist:
//!
//! * **Compiled-source** (`ipe_stdlib::COMPILED_STD_MODULES`): modules with embedded Ipê
//!   source (e.g. `Ipe.Css`, `Ipe.Test`). These are type-checked as embedded stdlib
//!   (so they may declare the reserved `Ipe.*` namespace a user module may not); their
//!   doc-comments are scanned from the embedded source.
//! * **Kernel-qualifier** (`ipe_canon::STDLIB_MODULE_QUALIFIERS`): modules backed by the
//!   kernel registry (e.g. `Ipe.Http`, `Ipe.Tea.Tui.Sub`). A page lists the members
//!   the resolver installs for an import of the module; type signatures come from
//!   [`ipe_types::KernelSchemeTable`], comments from `ipe_stdlib::KERNEL_DOC_SOURCES`
//!   and the kernel veneers in `ipe_stdlib::MODULES`.
//!
//! `ipe doc check` exempts stdlib modules from the coverage gate — signatures are
//! sufficient; prose is optional for compiler-internal stdlib.
//!
//! Still out of scope (tracked separately): inter-*package* linking (needs the
//! package index), full-text search, and remote hosting. `serve` is a local
//! read-only preview of the static site, never a publish path.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ipe_diagnostics::TyDoc;
use ipe_docs::{CommandInfo, Index, html};
use ipe_env::doc_example_shard::{self as example_shard, Shard as ExampleShard};
use ipe_intern::Interner;
use ipe_types::{Ty, VarNamer, ty_to_doc};

use crate::CliError;
use crate::api_surface::{
    DiffError, DocTree, ModuleApi, ModulePath, PublicApi, UnionApi, WalkedTree,
};
use crate::cli_args::OutputFormat;
use crate::doc_bundle::{
    BundleError, BundleSource, DocBundle, DocEntry, DocKind, DocsOverlay, is_qualified,
};
use crate::doc_index::{DocIndex, Resolved as MemberHit, Row, module_suffixes};
use crate::doc_pick::Pick;
use crate::doc_search::{Closeness, DocMiss, DocQuery, MAX_QUERY_CHARS, QueryRefusal, Ranked};
use crate::doc_signature::{ShownSignature, WrittenSignatures};
use crate::doc_term::{ServedName, SyntaxToken, TermShape, is_module_name};
use crate::machine_output::MachineOutput;
use crate::progress::{Indicator, Mode};
use crate::project_root::{ProjectRoot, RootArg};
use crate::text;

/// The `docs.json` schema version. Bumped only on an incompatible shape change,
/// so a consumer can refuse a document it does not understand rather than
/// mis-reading it.
pub const DOCS_JSON_VERSION: u32 = 2;

/// Which renderings `ipe doc` writes — a closed set, so an unknown `--write-format`
/// value is rejected at the CLI boundary rather than carried downstream.
///
/// `docs.json` (the machine-readable source of truth) is always written; a
/// [`WriteFormat`] selects which human-facing view(s) are written beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteFormat {
    /// `docs.json` only — the machine-readable source of truth.
    Json,
    /// `docs.json` + per-module Markdown.
    Markdown,
    /// `docs.json` + the self-contained HTML site.
    Html,
    /// `docs.json` + Markdown + HTML (the default).
    All,
}

impl WriteFormat {
    /// Whether this format writes the per-module Markdown.
    const fn wants_markdown(self) -> bool {
        matches!(self, Self::Markdown | Self::All)
    }

    /// Whether this format writes the self-contained HTML site.
    const fn wants_html(self) -> bool {
        matches!(self, Self::Html | Self::All)
    }
}

/// What `ipe doc` was asked to do — a closed set.
///
/// No code past the parser can hold an invalid mix
/// (make-invalid-states-unrepresentable). `Generate` carries only its own flags
/// (`--out`, `--write-format`); `Serve` carries only `--port`; `Check` carries
/// none; `List` and `Query` carry only `--plain`/`--json` — so mixing flags
/// across subcommands has no representation to construct.
#[derive(Debug, PartialEq, Eq)]
pub enum DocMode {
    /// Write `docs.json` and the selected renderings to `out`.
    Generate {
        /// The package to document — a directory or a single `.ipe` file.
        path: PathBuf,
        /// Where the rendered documentation is written.
        out: PathBuf,
        /// Which human-facing renderings are written beside `docs.json`.
        write_format: WriteFormat,
    },
    /// Build the HTML site and serve it read-only on loopback.
    Serve {
        /// The package to document — a directory or a single `.ipe` file.
        path: PathBuf,
        /// The loopback port to bind. `None` auto-selects a free one (bind
        /// `127.0.0.1:0`, let the OS assign); `Some(n)` pins it and errors if it
        /// is taken.
        port: Option<u16>,
    },
    /// Verify every exposed binding is documented; write nothing.
    Check {
        /// The package to check (only project modules, never stdlib).
        path: PathBuf,
    },
    /// List all stdlib + project module names.
    List {
        /// Where the project modules listed alongside stdlib come from.
        target: ListTarget,
        /// How to render the list.
        format: OutputFormat,
    },
    /// Print one module's exposed types and values with their type signatures.
    Query {
        /// The dotted module name to look up (e.g. `Ipe.List`), parsed once.
        module: DocQuery,
        /// How to render the result.
        format: OutputFormat,
    },
    /// Type-check every fenced ` ```ipe ` block in every `{-| … -}` doc-string
    /// across the standard library. When `IPE_E2E=1` is set, blocks with `-->`
    /// result annotations are also built and run to a clean exit.
    /// Exits non-zero when any block fails its expectation.
    CheckExamples,
    /// Look up any entity by key via the `ipe_docs` index.
    ///
    /// Accepts symbols (`List.map`), modules (`List`), diagnostic codes
    /// (`IPE-L0107`), language constructs (`case`), and CLI commands (`version`).
    Lookup {
        /// The documentation key to resolve, parsed once.
        key: LookupTerm,
        /// How to render the result.
        format: OutputFormat,
    },
    /// Search the stdlib API by type signature (Elm/Hoogle-style).
    ///
    /// Parses `query` as an Ipê type expression, alpha-normalizes it, and
    /// returns ranked symbol matches. An unparseable query is a typed error.
    TypeSearch {
        /// The type-expression query string, e.g. `List a -> (a -> b) -> List b`.
        query: String,
        /// How to render the results.
        format: OutputFormat,
    },
}

/// An `ipe doc` lookup term, parsed once at the argument boundary.
#[derive(Debug, PartialEq, Eq)]
pub enum LookupTerm {
    /// A bare term, tried against the index, project members, and every kind.
    Bare(DocQuery),
    /// A `kind:key` term, resolved within that kind alone.
    Qualified {
        /// The whole term, as a miss names it.
        term: DocQuery,
        /// The key part, proven a query too.
        key: DocQuery,
    },
}

/// Where `ipe doc list` reads the project modules it lists beside the stdlib.
#[derive(Debug, PartialEq, Eq)]
pub enum ListTarget {
    /// No path given: the current directory's package, when it is one.
    Cwd,
    /// The package or source tree the path names.
    Named(PathBuf),
}

/// The default output directory when `--out` is omitted, mirroring Elm's `doc/`.
const DEFAULT_OUT: &str = "doc";

/// The default package path when a positional is omitted — the current project.
const DEFAULT_PATH: &str = ".";

/// The `ipe doc` subcommand a leading token selects. The bare form (no leading
/// subcommand) is `generate`.
enum Sub {
    Generate,
    Serve,
    Check,
    List,
    Query(DocQuery),
    CheckExamples,
    Lookup(LookupTerm),
}

/// Accumulated flag values while parsing `ipe doc`'s argument tail.
#[derive(Default)]
struct ParsedFlags {
    path: Option<String>,
    out: Option<String>,
    write_format: Option<WriteFormat>,
    port: Option<u16>,
    output_format: Option<OutputFormat>,
}

/// Parse `ipe doc`'s argument tail into a [`DocMode`].
///
/// The bare form is `generate`; a leading bare word — `serve`, `check`, or
/// `list` — selects that mode, and a leading non-flag positional that looks like
/// a dotted module name (starts with an uppercase letter) selects `query`. The
/// legacy `--list` flag is a deprecated alias for the `list` mode, kept
/// dispatchable so it does not break existing invocations. Each mode accepts
/// ONLY its own flags, so a flag meaningless for the chosen mode is rejected
/// here rather than carried into an unrepresentable [`DocMode`].
///
/// # Errors
/// [`CliError::Usage`] naming the exact problem.
pub fn parse_doc(rest: &[String]) -> Result<DocMode, CliError> {
    parse_doc_with(rest, &mut |msg| {
        crate::screen::chatter(crate::screen::Stream::Stderr, crate::screen::Tone::Aux, msg);
    })
}

/// The stderr notice emitted when the deprecated `--list` alias is used.
const LIST_DEPRECATION_NOTICE: &str =
    "note: `ipe doc --list` is deprecated; use `ipe doc list` instead";

/// [`parse_doc`] with the deprecation-notice sink injected, so a test can
/// observe the alias notice without inspecting a process's stderr.
#[allow(clippy::too_many_lines)]
fn parse_doc_with(rest: &[String], notice: &mut dyn FnMut(&str)) -> Result<DocMode, CliError> {
    let mut it = rest.iter().peekable();

    // `--check-examples` selects the doc-test gate; detected before other flags.
    let has_check_examples = rest.iter().any(|s| s == "--check-examples");

    // `--type <query>` selects the type-signature search mode. Detected early
    // because the query value can contain spaces and special characters that
    // would otherwise confuse the positional-argument scanner.
    let type_query: Option<String> = rest
        .windows(2)
        .find_map(|pair| match pair {
            [flag, val] if flag == "--type" => Some(val.clone()),
            _ => None,
        })
        .or_else(|| {
            // Also accept `--type=<query>` (single token).
            rest.iter()
                .find_map(|s| s.strip_prefix("--type=").map(str::to_owned))
        });

    // The deprecated `--list` flag still selects the `list` mode. It is a
    // flag-style alias for the bare `list` word, detected before the positional
    // scan so it works in any position.
    let has_list_flag = rest.iter().any(|s| s == "--list");
    if has_list_flag {
        notice(LIST_DEPRECATION_NOTICE);
    }

    // `--type` is mutually exclusive with all other subcommands.
    if let Some(query) = type_query {
        if has_check_examples || has_list_flag {
            return Err(CliError::Usage(text::msg::doc_type_exclusive()));
        }
        // Consume remaining flags for TypeSearch (only --plain/--json allowed).
        let mut output_format: Option<OutputFormat> = None;
        for tok in rest {
            match tok.as_str() {
                "--type" => {}
                t if t.starts_with("--type=") => {}
                "--plain" => {
                    if output_format.is_some() {
                        return Err(CliError::Usage(text::msg::plain_json_exclusive(&"doc")));
                    }
                    output_format = Some(OutputFormat::Plain);
                }
                "--json" => {
                    if output_format.is_some() {
                        return Err(CliError::Usage(text::msg::plain_json_exclusive(&"doc")));
                    }
                    output_format = Some(OutputFormat::Json);
                }
                // Skip the query value token (it follows --type).
                _ if rest
                    .windows(2)
                    .any(|p| matches!(p, [f, v] if f == "--type" && v == tok)) => {}
                flag if flag.starts_with('-') => {
                    return Err(CliError::Usage(text::msg::unknown_flag(
                        &"doc --type",
                        &flag,
                    )));
                }
                _ => {
                    return Err(CliError::Usage(text::msg::doc_type_unexpected_positional()));
                }
            }
        }
        return Ok(DocMode::TypeSearch {
            query,
            format: output_format.unwrap_or_default(),
        });
    }

    let sub = if has_check_examples {
        Sub::CheckExamples
    } else if has_list_flag {
        // Consume any `--list` flag found; the rest are positional/format flags.
        Sub::List
    } else {
        match it.peek().map(|s| s.as_str()) {
            Some("serve") => {
                it.next();
                Sub::Serve
            }
            Some("check") => {
                it.next();
                Sub::Check
            }
            Some("list") => {
                it.next();
                Sub::List
            }
            // A blank positional names nothing; refused rather than read as a
            // project path or a match-everything term.
            Some(first) if first.trim().is_empty() => {
                return Err(query_refused(QueryRefusal::Empty));
            }
            // Any other positional is a term, routed on its trimmed text; a
            // project path is left unconsumed for `parse_doc_flags`. The `-`
            // operator is a term too, never a flag.
            Some(first)
                if !first.starts_with('-') || TermShape::of(first.trim(), false).is_symbolic() =>
            {
                let generate_flags = rest.iter().any(|a| a == "--out" || a == "--write-format");
                let sub = route_term(first, generate_flags)?;
                if !matches!(sub, Sub::Generate) {
                    it.next();
                }
                sub
            }
            _ => Sub::Generate,
        }
    };

    let mut flags = ParsedFlags::default();
    parse_doc_flags(&mut it, &sub, &mut flags)?;

    let path = PathBuf::from(flags.path.as_deref().unwrap_or(DEFAULT_PATH));
    let format = flags.output_format.unwrap_or_default();
    Ok(match sub {
        Sub::Generate => DocMode::Generate {
            path,
            out: PathBuf::from(flags.out.as_deref().unwrap_or(DEFAULT_OUT)),
            write_format: flags.write_format.unwrap_or(WriteFormat::All),
        },
        Sub::Serve => DocMode::Serve {
            path,
            port: flags.port,
        },
        Sub::Check => DocMode::Check { path },
        Sub::List => DocMode::List {
            target: flags.path.as_deref().map_or(ListTarget::Cwd, |named| {
                ListTarget::Named(PathBuf::from(named))
            }),
            format,
        },
        Sub::Query(module) => DocMode::Query { module, format },
        Sub::CheckExamples => DocMode::CheckExamples,
        Sub::Lookup(key) => DocMode::Lookup { key, format },
    })
}

/// The subcommand a positional term names, routed by its [`TermShape`].
///
/// The shape is decided by the trimmed spelling alone, never by what exists
/// on disk, so one term routes one way in every directory. A lookup or module
/// term is parsed here, once, so edge whitespace can never route a term one
/// way and look it up another. `generate_flags` is whether `--out` or
/// `--write-format` appears. A [`Sub::Generate`] leaves the raw positional for
/// the flag scan.
///
/// # Errors
/// [`CliError::Usage`] naming the [`QueryRefusal`] of a lookup or module term.
fn route_term(raw: &str, generate_flags: bool) -> Result<Sub, CliError> {
    match TermShape::of(raw.trim(), generate_flags) {
        TermShape::Operator | TermShape::Qualified | TermShape::Member | TermShape::Word => {
            parsed_term(raw).map(Sub::Lookup)
        }
        TermShape::LintRule(rule) => lint_rule_term(rule).map(Sub::Lookup),
        TermShape::Token(token) => token_term(token).map(Sub::Lookup),
        TermShape::Module => DocQuery::parse(raw).map(Sub::Query).map_err(query_refused),
        TermShape::Path => Ok(Sub::Generate),
    }
}

/// The lookup a syntax token opens: its construct's page.
///
/// # Errors
/// [`CliError::Usage`] naming the [`QueryRefusal`]; unreachable for a table
/// row, whose stem is a plain construct name.
fn token_term(token: SyntaxToken) -> Result<LookupTerm, CliError> {
    let kind = DocKind::Construct.prefix();
    parsed_term(&format!("{kind}:{}", token.construct))
}

/// The lookup a finding's `lint/<rule>` label opens: the rule's page.
///
/// # Errors
/// [`CliError::Usage`] naming the [`QueryRefusal`]; unreachable for a shipped
/// rule, whose name is a plain key.
fn lint_rule_term(rule: &str) -> Result<LookupTerm, CliError> {
    let kind = DocKind::Lint.prefix();
    parsed_term(&format!("{kind}:{rule}"))
}

/// A lookup term parsed into its [`LookupTerm`], the key part of a `kind:key`
/// term proven a [`DocQuery`] too.
///
/// # Errors
/// [`CliError::Usage`] naming the [`QueryRefusal`].
fn parsed_term(raw: &str) -> Result<LookupTerm, CliError> {
    let term = DocQuery::parse(raw).map_err(query_refused)?;
    match crate::doc_bundle::split_qualified(term.text()) {
        Some((_, key)) if is_qualified(term.text()) => {
            let key = DocQuery::parse(key).map_err(query_refused)?;
            Ok(LookupTerm::Qualified { term, key })
        }
        Some(_) | None => Ok(LookupTerm::Bare(term)),
    }
}

/// The usage error for a refused `ipe doc` term.
fn query_refused(refusal: QueryRefusal) -> CliError {
    CliError::Usage(match refusal {
        QueryRefusal::Empty => text::msg::doc_query_empty(),
        QueryRefusal::TooLong => text::msg::doc_query_too_long(&MAX_QUERY_CHARS),
        QueryRefusal::ControlChar => text::msg::doc_query_control(),
    })
}

/// Parse the flag portion of `ipe doc`'s argument tail into [`ParsedFlags`].
///
/// Called from [`parse_doc`] after the leading subcommand token has been
/// consumed. Rejects any flag that does not belong to `sub`.
///
/// # Errors
/// [`CliError::Usage`] for an unknown or misplaced flag.
fn parse_doc_flags(
    it: &mut std::iter::Peekable<std::slice::Iter<'_, String>>,
    sub: &Sub,
    flags: &mut ParsedFlags,
) -> Result<(), CliError> {
    while let Some(arg) = it.next() {
        match arg.as_str() {
            // Skip flags already handled by the caller.
            "--list" | "--check-examples" => {}
            "--out" | "--write-format" if !matches!(sub, Sub::Generate) => {
                return Err(CliError::Usage(text::msg::doc_generate_only_flag(
                    &sub_name(sub, arg),
                    &arg,
                )));
            }
            "--port" if !matches!(sub, Sub::Serve) => {
                return Err(CliError::Usage(text::msg::doc_port_serve_only(&sub_name(
                    sub, arg,
                ))));
            }
            "--plain" | "--json" if !matches!(sub, Sub::List | Sub::Query(_) | Sub::Lookup(_)) => {
                return Err(CliError::Usage(text::msg::doc_lookup_only_flag(
                    &sub_name(sub, arg),
                    &arg,
                )));
            }
            "--out" => {
                let value = it.next().cloned().ok_or_else(|| {
                    CliError::Usage(text::msg::flag_needs_value(&"doc", &"--out"))
                })?;
                if flags.out.is_some() {
                    return Err(CliError::Usage(text::msg::flag_repeated(&"doc", &"--out")));
                }
                flags.out = Some(value);
            }
            "--write-format" => {
                let value = it.next().ok_or_else(|| {
                    CliError::Usage(text::msg::flag_needs_value(&"doc", &"--write-format"))
                })?;
                if flags.write_format.is_some() {
                    return Err(CliError::Usage(text::msg::flag_repeated(
                        &"doc",
                        &"--write-format",
                    )));
                }
                flags.write_format = Some(parse_write_format(value)?);
            }
            "--port" => {
                let value = it
                    .next()
                    .ok_or(CliError::Usage(text::msg::doc_serve_port_needs_number()))?;
                if flags.port.is_some() {
                    return Err(CliError::Usage(text::msg::flag_repeated(
                        &"doc serve",
                        &"--port",
                    )));
                }
                flags.port = Some(parse_port(value)?);
            }
            "--plain" => {
                if flags.output_format.is_some() {
                    return Err(CliError::Usage(text::msg::plain_json_exclusive(&"doc")));
                }
                flags.output_format = Some(OutputFormat::Plain);
            }
            "--json" => {
                if flags.output_format.is_some() {
                    return Err(CliError::Usage(text::msg::plain_json_exclusive(&"doc")));
                }
                flags.output_format = Some(OutputFormat::Json);
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::Usage(text::msg::unknown_flag(&"doc", &flag)));
            }
            positional => {
                if let Some(term) = sub_term(sub) {
                    return Err(extra_word_refusal(term, positional, it));
                }
                if flags.path.is_some() {
                    return Err(CliError::Usage(text::msg::doc_single_path()));
                }
                flags.path = Some(positional.to_owned());
            }
        }
    }
    Ok(())
}

/// The term a lookup or module query was given; `None` for any other
/// subcommand.
const fn sub_term(sub: &Sub) -> Option<&DocQuery> {
    match sub {
        Sub::Query(term)
        | Sub::Lookup(LookupTerm::Bare(term) | LookupTerm::Qualified { term, .. }) => Some(term),
        Sub::Generate | Sub::Serve | Sub::Check | Sub::List | Sub::CheckExamples => None,
    }
}

/// The refusal of a positional `word` after the query `term`.
///
/// The words up to the first flag are the query the user meant: they are
/// refused with the fix, the whole query quoted. A path-shaped word keeps the
/// single-key refusal, since quoting would not make it part of the query.
///
/// The fix is offered only when the quoted query routes, through
/// [`route_term`] itself, to a lookup: a joined query that routes another way
/// (an operator or `kind:key` beside a word, whose `/` or `:` makes the whole
/// a path) keeps the single-key refusal, so the echoed command never names a
/// route the user did not ask for. The fix is offered only when a shell and
/// the whole argument parser read it back unchanged ([`quote_fix_reparses`]).
/// The joined query is parsed before it is echoed, so a hazardous word is
/// refused, never printed.
fn extra_word_refusal<'r>(
    term: &DocQuery,
    word: &str,
    rest: impl Iterator<Item = &'r String>,
) -> CliError {
    let mut words = vec![term.text(), word];
    for next in rest.take_while(|next| !next.starts_with('-')) {
        words.push(next);
    }
    let names_a_path = words
        .iter()
        .skip(1)
        .any(|next| matches!(TermShape::of(next.trim(), false), TermShape::Path));
    let quoted = match route_term(&words.join(" "), false) {
        Ok(Sub::Lookup(LookupTerm::Bare(query) | LookupTerm::Qualified { term: query, .. })) => {
            Some(query)
        }
        Ok(
            Sub::Query(_)
            | Sub::Generate
            | Sub::Serve
            | Sub::Check
            | Sub::List
            | Sub::CheckExamples,
        ) => None,
        Err(refusal) => return refusal,
    };
    CliError::Usage(
        quoted
            .filter(|query| !names_a_path && quote_fix_reparses(query.text()))
            .map_or_else(text::msg::doc_single_key, |query| {
                text::msg::doc_quote_query(&query.text())
            }),
    )
}

/// The characters a shell does not take literally inside `"…"`: POSIX and
/// PowerShell expansion and escapes, history expansion, `cmd` variables, and
/// the typographic quotes PowerShell reads as `"`.
const DOUBLE_QUOTE_ACTIVE: [char; 9] = [
    '"', '$', '`', '\\', '!', '%', '\u{201c}', '\u{201d}', '\u{201e}',
];

/// Whether the fix `ipe doc "<query>"` is read back as the lookup of `query`:
/// a shell hands `query` over as one argument unchanged, and [`parse_doc_with`]
/// itself, flag gate and mode words included, routes that argument to the
/// lookup of the same text.
fn quote_fix_reparses(query: &str) -> bool {
    if query.contains(DOUBLE_QUOTE_ACTIVE) {
        return false;
    }
    match parse_doc_with(&[query.to_owned()], &mut |_| {}) {
        Ok(DocMode::Lookup {
            key: LookupTerm::Bare(term) | LookupTerm::Qualified { term, .. },
            ..
        }) => term.text() == query,
        Ok(
            DocMode::Generate { .. }
            | DocMode::Serve { .. }
            | DocMode::Check { .. }
            | DocMode::List { .. }
            | DocMode::Query { .. }
            | DocMode::CheckExamples
            | DocMode::TypeSearch { .. },
        )
        | Err(_) => false,
    }
}

/// The word a refusal of `flag` names the command by.
///
/// A bare `ipe doc` runs a default action the user never typed, so it is named
/// by the flag that was typed.
const fn sub_name<'a>(sub: &Sub, flag: &'a str) -> &'a str {
    match sub {
        Sub::Generate => flag,
        Sub::Serve => "serve",
        Sub::Check => "check",
        Sub::List => "list",
        Sub::Query(_) => "<module>",
        Sub::CheckExamples => "--check-examples",
        Sub::Lookup(_) => "<key>",
    }
}

/// Parse a `--write-format` value into a [`WriteFormat`], rejecting an unknown spelling.
fn parse_write_format(value: &str) -> Result<WriteFormat, CliError> {
    match value {
        "json" => Ok(WriteFormat::Json),
        "markdown" => Ok(WriteFormat::Markdown),
        "html" => Ok(WriteFormat::Html),
        "all" => Ok(WriteFormat::All),
        other => Err(CliError::Usage(text::msg::doc_unknown_write_format(&other))),
    }
}

/// Parse a `--port` value into a `u16`, rejecting a non-numeric or out-of-range
/// value (and `0`, which would silently auto-select — omit `--port` for that).
fn parse_port(value: &str) -> Result<u16, CliError> {
    match value.parse::<u16>() {
        Ok(0) => Err(CliError::Usage(text::msg::port_zero(&"doc serve"))),
        Ok(p) => Ok(p),
        Err(_) => Err(CliError::Usage(text::msg::port_invalid(
            &"doc serve",
            &value,
        ))),
    }
}

// Construct pages for `ipe doc <key>` (CLI path) are sourced from the
// compile-time embedded corpus in `doc_bundle::EMBEDDED_CONSTRUCTS` — the same
// `include_dir!` static that feeds `DocBundle::build`. A new
// `docs/constructs/<name>.md` file is automatically available everywhere; no
// hand-maintained table is required.

/// Build the `ipe_docs` index, wiring in the CLI command registry.
///
/// Diagnostics are indexed from the compile-time embedded explain pages (same
/// source as `ipe explain`) — no filesystem lookup required. Language constructs
/// are indexed from the same compile-time embedded corpus (`EMBEDDED_CONSTRUCTS`
/// in `doc_bundle`) that feeds `DocBundle::build`, so `ipe doc <key>` and the
/// HTML site are always in sync. Commands are injected from `help.rs`'s
/// `COMMANDS` registry.
pub(crate) fn build_index() -> Result<Index, CliError> {
    use ipe_docs::IndexBuilder;
    let mut builder = IndexBuilder::new();

    builder
        .add_stdlib()
        .map_err(|e| CliError::Usage(text::msg::doc_stdlib_index_failed(&e)))?;
    // The compiled-source stdlib modules (`Ipe.Time`, …) carry members too, so
    // `ipe doc Ipe.Time.unixMillis` resolves like `ipe doc List.map`.
    builder
        .add_compiled_stdlib()
        .map_err(|e| CliError::Usage(text::msg::doc_stdlib_index_failed(&e)))?;

    // Diagnostics: indexed from the compile-time embedded explain pages.
    for code in ipe_diagnostics::ALL_CODES {
        let text = ipe_diagnostics::explain_page(*code)
            .unwrap_or("")
            .to_owned();
        builder.insert(
            code.as_str().to_owned(),
            ipe_docs::Entry {
                kind: ipe_docs::EntryKind::Diagnostic,
                source_key: code.as_str().to_owned(),
                text,
            },
        );
    }

    // Constructs: sourced from the same embedded corpus as DocBundle::build so
    // `ipe doc <key>` and the HTML site never drift.
    for entry in construct_index_entries(&crate::doc_bundle::EMBEDDED_CONSTRUCTS)? {
        builder.insert(
            entry.key.clone(),
            ipe_docs::Entry {
                kind: ipe_docs::EntryKind::Construct,
                source_key: entry.key,
                text: entry.body.as_str().to_owned(),
            },
        );
    }

    // Commands: sourced from the COMMANDS registry so the index never drifts.
    let commands: Vec<CommandInfo> = crate::help::documented_command_keys()
        .into_iter()
        .filter_map(|name| {
            crate::help::command_doc_markdown(name).map(|help| CommandInfo { name, help })
        })
        .collect();
    builder.add_commands(&commands);

    // Environment variables: sourced from the ENV_VARS registry (single SSOT).
    builder.add_env_vars();

    // Operators: one entry per parser `BinOp`, added last so a key another
    // source holds is refused rather than replaced.
    builder
        .add_operators()
        .map_err(|e| CliError::Usage(text::msg::doc_stdlib_index_failed(&e)))?;

    Ok(builder.finish())
}

/// The construct pages of the embedded corpus `dir`, front-matter stripped, in key order.
///
/// # Errors
///
/// The bundle error of a page `dir` cannot hold: a page is refused, never skipped.
fn construct_index_entries(dir: &include_dir::Dir<'_>) -> Result<Vec<DocEntry>, CliError> {
    let mut maps = BTreeMap::new();
    crate::doc_bundle::ingest_embedded_dir(dir, DocKind::Construct, &mut maps)
        .map_err(bundle_build_error)?;
    Ok(maps
        .remove(&DocKind::Construct)
        .into_iter()
        .flat_map(BTreeMap::into_values)
        .collect())
}

/// Build the unified [`DocBundle`] from all documentation sources.
///
/// Modules and symbols from the stdlib, diagnostic codes from the embedded
/// explain pages, CLI commands from `help.rs`, and the four directory-convention
/// kinds (constructs, idioms, topics, guides) are all indexed together.
///
/// The four directory-convention kinds are always populated from the compile-time
/// embedded corpus (`docs/{constructs,idioms,topics,guide}/` baked into the
/// binary), so `ipe doc serve` and `ipe doc --write-format html` render those
/// sections correctly regardless of the working directory. A
/// [`DocsOverlay::Project`] adds each page of the project's own `docs/` whose
/// key the embedded corpus does not hold (a new page previewed before it is
/// committed); [`DocsOverlay::Embedded`] adds nothing.
fn build_doc_bundle(overlay: &DocsOverlay) -> Result<DocBundle, CliError> {
    build_doc_bundle_over(&build_index()?, overlay)
}

/// [`build_doc_bundle`] over an already built `idx`, so a lookup that holds the
/// index builds it once.
///
/// # Errors
///
/// The bundle error of a source the bundle refuses.
pub(crate) fn build_doc_bundle_over(
    idx: &Index,
    overlay: &DocsOverlay,
) -> Result<DocBundle, CliError> {
    // Modules: one entry per stdlib module name.
    let module_sources: Vec<BundleSource> = stdlib_module_names()
        .into_iter()
        .map(|name| BundleSource::titled(name.clone(), name))
        .collect();

    // Symbols: sourced from the ipe_docs index (already built from parsed
    // stdlib source). The index files each symbol under several spellings; the
    // bundle carries ONE entry per symbol, keyed by the index's canonical
    // `source_key` (the key a lookup of any spelling reports), with the other
    // spellings as aliases that open it but are never listed.
    // The index is the one `build_index` lookups resolve against, so a listed
    // key and a resolved key come from the same producer.
    let mut headings = std::collections::BTreeMap::new();
    let symbol_sources: Vec<BundleSource> = {
        let mut by_canonical: std::collections::BTreeMap<&str, (&str, Vec<String>)> =
            std::collections::BTreeMap::new();
        for key in idx.keys() {
            if let Some(entry) = idx.resolve(key)
                && matches!(entry.kind, ipe_docs::EntryKind::Symbol)
            {
                let slot = by_canonical
                    .entry(entry.source_key.as_str())
                    .or_insert_with(|| (entry.text.as_str(), Vec::new()));
                if key != entry.source_key {
                    slot.1.push(key.to_owned());
                }
            }
        }
        // Every exposed member, documented or not, is an entry: a member the
        // content index does not already file under its qualified key joins
        // under that key, so a miss ranks it too. A built-in type or
        // constructor joins with its rendered page; its key is canonical, so
        // it stops being an alias of another symbol.
        let (members, kernel) = build_doc_index()?;
        let mut declared = DeclaredMembers::default();
        let builtins = BuiltinDocs::load()?;
        let mut rows: Vec<BundleSource> = Vec::new();
        let mut owned: BTreeSet<String> = BTreeSet::new();
        for row in members.rows() {
            let qualified = row.qualified();
            let filed = idx.resolve(&qualified);
            match row {
                Row::Member { module, name } => {
                    if filed.is_none() {
                        let body = declared.body(module, name, &kernel);
                        rows.push(BundleSource::with_body(qualified.clone(), qualified, body));
                    }
                }
                Row::Builtin(_) | Row::Ctor { .. } => {
                    let canonical = filed.is_some_and(|entry| {
                        matches!(entry.kind, ipe_docs::EntryKind::Symbol)
                            && entry.source_key == qualified
                    });
                    let page = builtins.page(row);
                    let heading = crate::style::TerminalLine::sanitize(&page.heading);
                    headings.insert(qualified.clone(), heading);
                    if !canonical {
                        owned.insert(qualified.clone());
                        rows.push(BundleSource::with_body(
                            qualified.clone(),
                            qualified,
                            page.body,
                        ));
                    }
                }
            }
        }
        let mut sources: Vec<BundleSource> = by_canonical
            .into_iter()
            .map(|(canonical, (body, mut aliases))| {
                aliases.retain(|alias| !owned.contains(alias));
                aliases.sort_unstable();
                BundleSource::with_body(canonical, canonical, body).with_aliases(aliases)
            })
            .collect();
        sources.append(&mut rows);
        sources
    };

    // Diagnostics: from the embedded explain pages. The title is the page's
    // human heading (never the code repeated), so a list reads
    // `IPE-Xnnnn  <title>` rather than the code twice.
    let diagnostic_sources: Vec<BundleSource> = ipe_diagnostics::ALL_CODES
        .iter()
        .map(|code| {
            let body = ipe_diagnostics::explain_page(*code)
                .unwrap_or("")
                .to_owned();
            let title = explain_title(&body).unwrap_or_else(|| code.as_str().to_owned());
            BundleSource::with_body(code.as_str().to_owned(), title, body)
        })
        .collect();

    // CLI commands: from the COMMANDS registry. The summary is the title (so a
    // list reads `<command>  <summary>` in an aligned table); the body is the
    // command's full help rendered as Markdown from the same registry, so the
    // HTML command page mirrors `ipe <command> --help`.
    let cli_sources: Vec<BundleSource> = crate::help::documented_command_keys()
        .into_iter()
        .filter_map(|name| {
            let summary = crate::help::command_summary(name)?;
            let body = crate::help::command_doc_markdown(name)?;
            Some(BundleSource::with_body(
                name.to_owned(),
                summary.to_owned(),
                body,
            ))
        })
        .collect();

    DocBundle::build(
        overlay,
        &module_sources,
        &symbol_sources,
        &diagnostic_sources,
        &cli_sources,
    )
    .map(|bundle| bundle.with_symbol_headings(headings))
    .map_err(bundle_build_error)
}

/// The bundle bodies of the members the content index does not file, each
/// compiled module's source read once.
#[derive(Default)]
struct DeclaredMembers {
    modules: BTreeMap<&'static str, std::collections::HashMap<String, String>>,
}

impl DeclaredMembers {
    /// A member's doc comment, or its declaration in code ticks when it has
    /// none, so no listed symbol has an empty summary.
    fn body(
        &mut self,
        module: &ipe_stdlib::StdlibModule,
        name: &str,
        kernel: &BTreeMap<String, ModuleDoc>,
    ) -> String {
        let declaration = match module.role {
            ipe_stdlib::Role::Kernel { .. } => {
                let Some(doc) = kernel.get(module.dotted) else {
                    return String::new();
                };
                let shown = shown_member(doc, name);
                if !shown.comment.trim().is_empty() {
                    return shown.comment.to_owned();
                }
                if doc.values.iter().any(|v| v.name == name) {
                    Some(format!("{name} : {}", shown.signature))
                } else {
                    (!shown.signature.is_empty()).then_some(shown.signature)
                }
            }
            ipe_stdlib::Role::Compiled { source, .. }
            | ipe_stdlib::Role::CompiledVeneer { source, .. }
            | ipe_stdlib::Role::DocOnly { source } => self
                .modules
                .entry(module.dotted)
                .or_insert_with(|| ipe_docs::stdlib_docs::declarations(source))
                .get(name)
                .cloned(),
            ipe_stdlib::Role::Retired => None,
        };
        declaration.map_or_else(String::new, |text| {
            format!(
                "`{}`",
                text.split_whitespace().collect::<Vec<_>>().join(" ")
            )
        })
    }
}

/// The CLI error for a bundle that did not build.
///
/// A refused overlay read keeps its own typed error; an overlay refusal is its
/// catalog message, never wrapped a second time.
fn bundle_build_error(error: BundleError) -> CliError {
    match error {
        BundleError::OverlayRead(source) => *source,
        BundleError::OverlayName { path } => CliError::Usage(text::msg::doc_overlay_name(
            &crate::style::TerminalSafe::sanitize(&path.display().to_string()),
        )),
        BundleError::OverlayTooLarge { limit } => {
            CliError::Usage(text::msg::doc_overlay_too_large(&limit))
        }
        other => CliError::Usage(text::msg::doc_bundle_build_error(&other)),
    }
}

/// The entry a lookup term opens: an index entry or a bundle entry.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Hit<'a> {
    /// An exact key of the content index (a code, symbol, module, command, operator).
    Indexed(&'a ipe_docs::Entry),
    /// A bundle entry (a `kind:key` term, or a unique exact key of any kind).
    Bundled(&'a crate::doc_bundle::DocEntry),
}

/// Why a lookup term opens no entry.
#[derive(Debug)]
pub(crate) enum TermMiss {
    /// A `kind:key` term the bundle refuses: an unknown kind or key.
    Qualified(BundleError),
    /// A bare term no index key and no unique bundle key matches.
    Bare,
}

/// The entry `term` opens in the embedded docs, or why it opens none.
///
/// A `kind:key` term resolves within that kind alone; a bare term tries the
/// content index, then a unique exact key of any bundle kind, then a page
/// alias. A project
/// module member is not part of the embedded docs: the bare lookup tries it
/// between the two steps, from the working directory.
pub(crate) fn resolve_term<'a>(
    bundle: &'a DocBundle,
    index: &'a Index,
    term: &LookupTerm,
) -> Result<Hit<'a>, TermMiss> {
    match term {
        LookupTerm::Qualified { term, .. } => bundle
            .resolve_qualified(term.text())
            .map(Hit::Bundled)
            .map_err(TermMiss::Qualified),
        LookupTerm::Bare(query) => index.resolve(query.text()).map_or_else(
            || {
                crate::doc_search::unique_exact(bundle.all_entries(), query)
                    .or_else(|| bundle.page_alias(query.text()))
                    .map(Hit::Bundled)
                    .ok_or(TermMiss::Bare)
            },
            |entry| Ok(Hit::Indexed(entry)),
        ),
    }
}

/// Render the entry a lookup term opened.
fn render_hit(hit: Hit<'_>, format: OutputFormat) {
    match hit {
        Hit::Bundled(entry) => render_bundle_entry(entry, format),
        Hit::Indexed(entry) => {
            use crate::screen::{Stream, emit_machine};
            match format {
                OutputFormat::Plain => {
                    emit_machine(Stream::Stdout, render_doc_entry_plain(entry).as_str());
                }
                OutputFormat::Json => {
                    emit_doc_record("ipe.cli.doc-entry/1", &render_doc_entry_json(entry));
                }
                OutputFormat::Human => show_doc_page(
                    &crate::style::TerminalLine::sanitize(&entry.source_key),
                    Some(entry_kind_label(&entry.kind)),
                    &entry.text,
                ),
            }
        }
    }
}

/// `ipe doc kind:key` -- exact scoped bundle lookup.
///
/// Resolves a `kind:key` qualified reference against the unified bundle and
/// renders the matched entry. On a miss, lists the entries of that kind that
/// rank closest to the key, each as the exact term that opens it.
fn run_bundle_lookup(
    term: &DocQuery,
    key: &DocQuery,
    format: OutputFormat,
) -> Result<(), CliError> {
    let index = build_index()?;
    let bundle = build_doc_bundle_over(&index, &DocsOverlay::Embedded)?;
    let lookup = LookupTerm::Qualified {
        term: term.clone(),
        key: key.clone(),
    };

    match resolve_term(&bundle, &index, &lookup) {
        Ok(Hit::Bundled(entry)) if matches!(entry.kind, DocKind::Symbol) => {
            render_symbol_entry(entry, format)
        }
        Ok(hit) => {
            render_hit(hit, format);
            Ok(())
        }
        Err(TermMiss::Qualified(BundleError::UnknownKind(prefix))) => {
            Err(CliError::Usage(text::msg::doc_unknown_kind(&prefix)))
        }
        Err(TermMiss::Qualified(BundleError::UnknownKey { kind, .. })) => {
            let ranked = crate::doc_search::rank(
                bundle.entries_for_kind(kind),
                bundle.aliases_for_kind(kind),
                key,
            );
            Err(miss_error(term.text(), &ranked, format))
        }
        Err(TermMiss::Qualified(e)) => Err(CliError::Usage(text::msg::command_refusal(&"doc", &e))),
        Err(TermMiss::Bare) => Err(doc_miss(term, &bundle, format)),
    }
}

/// Open a symbol entry as its member page, which leads with its signature; a
/// symbol no member row documents (an operator) shows its bundle entry.
///
/// # Errors
/// [`CliError`] when the member's module cannot be documented.
fn render_symbol_entry(
    entry: &crate::doc_bundle::DocEntry,
    format: OutputFormat,
) -> Result<(), CliError> {
    let (members, mut kernel) = build_doc_index()?;
    match members.resolve(&entry.key) {
        Some(MemberHit::One(Row::Member { module, name })) => {
            let doc = row_module_doc(module, &mut kernel)?;
            if doc.exposes(name) {
                render_member(&doc, name, format);
            } else {
                render_bundle_entry(entry, format);
            }
        }
        Some(MemberHit::One(row)) => return render_row(row, &mut kernel, format),
        Some(MemberHit::Ambiguous(_)) | None => render_bundle_entry(entry, format),
    }
    Ok(())
}

/// `ipe doc <bare>` -- exact lookup, then a ranked miss list across all kinds.
///
/// First tries the existing `ipe_docs` index for exact matches (diagnostic
/// codes, symbol keys, module names), then a project module member, then a
/// unique exact bundle key. Only when all of those miss does the bundle
/// ranking run, so a precise hit never has a list put in front of it.
fn run_doc_lookup_with_fuzzy(
    query: &DocQuery,
    scope: &ProjectScope,
    format: OutputFormat,
) -> Result<(), CliError> {
    let key = query.text();
    // An exact index key of a kind other than a stdlib member (a code, a
    // construct, a command, an operator) opens first; then a member of a
    // project module the key names; then a stdlib member, documented or not,
    // from the one `DocIndex`. The bundle is built only past all three.
    let index = build_index()?;
    if let Some(entry) = index.resolve(key)
        && !matches!(entry.kind, ipe_docs::EntryKind::Symbol)
    {
        render_hit(Hit::Indexed(entry), format);
        return Ok(());
    }
    // A project module shadows a stdlib module of the same short name, so a
    // project module that exposes the member answers before a stdlib suffix
    // key names another module's member.
    if let Some((module, member)) = project_member(key, scope)? {
        render_member(module, member, format);
        return Ok(());
    }
    let (members, mut kernel) = build_doc_index()?;
    match members.resolve(key) {
        Some(MemberHit::One(row)) => return render_row(row, &mut kernel, format),
        Some(MemberHit::Ambiguous(rows)) => {
            // A key two rows share opens neither.
            return Err(shared_key_error(key, &rows, &index, format)?);
        }
        None => {}
    }
    if let Some(entry) = index.resolve(key) {
        render_hit(Hit::Indexed(entry), format);
        return Ok(());
    }

    // A member of a module the index does not carry (a project module).
    match resolve_member(key, scope)? {
        MemberResolution::Found(module, member) => {
            render_member(&module, &member, format);
            return Ok(());
        }
        MemberResolution::Ambiguous(candidates) => {
            return Err(ambiguous_module_error(key, &candidates, format));
        }
        MemberResolution::Miss => {}
    }

    // No exact match: a unique exact key of a kind the index does not carry (a
    // topic, guide, or idiom) opens directly; anything else is a miss that
    // lists the closest entries of every kind.
    let bundle = build_doc_bundle_over(&index, &DocsOverlay::Embedded)?;
    let lookup = LookupTerm::Bare(query.clone());
    resolve_term(&bundle, &index, &lookup).map_or_else(
        |_| Err(doc_miss(query, &bundle, format)),
        |hit| {
            render_hit(hit, format);
            Ok(())
        },
    )
}

/// The error for a query that named no entry: [`CliError::DocNotFound`] with the entries of any
/// kind that rank closest to it.
///
/// A query that is the exact key of several entries is ambiguity
/// ([`shared_miss`]), never a name no entry has.
///
/// Under a machine format it is written as the machine error envelope instead of the human frame.
fn doc_miss(query: &DocQuery, bundle: &DocBundle, format: OutputFormat) -> CliError {
    if let Some(owners) = crate::doc_search::shared_exact(bundle.all_entries(), query) {
        return shared_miss(query.text(), owners, format);
    }
    miss_error(
        query.text(),
        &crate::doc_search::rank(bundle.all_entries(), bundle.all_aliases(), query),
        format,
    )
}

/// The [`CliError::DocNotFound`] for `shown`, listing `ranked`.
///
/// Under a machine format it is written as the machine error envelope instead of the human frame.
fn miss_error(shown: &str, ranked: &Ranked<'_>, format: OutputFormat) -> CliError {
    report_miss(new_miss(shown, ranked), format)
}

/// The miss for `shown` listing `ranked`, each entry as its [`rerun_term`].
fn new_miss(shown: &str, ranked: &Ranked<'_>) -> DocMiss {
    let modules = stdlib_module_names();
    DocMiss::new(shown, ranked, |entry| rerun_term(entry, &modules))
}

/// The [`CliError::DocNotFound`] carrying `miss`.
///
/// Under a machine format it is written as the machine error envelope instead of the human frame.
fn report_miss(miss: DocMiss, format: OutputFormat) -> CliError {
    let err = CliError::DocNotFound { miss };
    match format {
        OutputFormat::Human => err,
        OutputFormat::Plain | OutputFormat::Json => {
            crate::driver::emit_machine_error(format, "doc", &err)
        }
    }
}

/// The `ipe doc` argument that opens `entry` exactly.
///
/// A stdlib module in a reserved namespace, named by a key that resolves to it
/// alone, and a symbol whose key the bare-word router sends to the symbol
/// index, are listed bare (`Ipe.List`, `Ipe.List.map`); every other entry is
/// listed `kind:key`, which the bundle resolves exactly whatever the key holds.
/// No project module sits in a reserved namespace, so no project module can
/// take a bare module term over from the entry it was listed for.
fn rerun_term(entry: &DocEntry, stdlib_modules: &[String]) -> String {
    let bare = match entry.kind {
        DocKind::Module => {
            is_module_name(&entry.key)
                && in_reserved_namespace(&entry.key)
                && matches!(
                    resolve_stdlib_candidate(&entry.key, stdlib_modules),
                    StdlibCandidate::One(only) if only == entry.key
                )
        }
        DocKind::Symbol => matches!(TermShape::of(&entry.key, false), TermShape::Member),
        DocKind::Diagnostic
        | DocKind::Construct
        | DocKind::Idiom
        | DocKind::Topic
        | DocKind::Guide
        | DocKind::Cli
        | DocKind::Lint => false,
    };
    if bare {
        entry.key.clone()
    } else {
        format!("{}:{}", entry.kind.prefix(), entry.key)
    }
}

/// Whether a dotted module name lives in a namespace only the stdlib may
/// claim, so no project module can carry it.
fn in_reserved_namespace(module_name: &str) -> bool {
    ipe_kernels::is_reserved_module_path(&module_name.split('.').collect::<Vec<_>>())
}

/// The project module `key`'s module part names, and the member, when that
/// module exposes it. A name no discovered project module carries misses
/// without a type-check.
///
/// # Errors
/// [`CliError`] when the current directory's package cannot be read or typed.
fn project_member<'s, 'k>(
    key: &'k str,
    scope: &'s ProjectScope,
) -> Result<Option<(&'s ModuleDoc, &'k str)>, CliError> {
    let Some((module_name, member)) = key.rsplit_once('.') else {
        return Ok(None);
    };
    Ok(scope
        .module(module_name)?
        .filter(|module| {
            module.values.iter().any(|v| v.name == member)
                || module.unions.iter().any(|u| u.name == member)
        })
        .map(|module| (module, member)))
}

/// One `Module.member` resolution's outcome.
#[derive(Debug)]
pub(crate) enum MemberResolution {
    /// The owning module and the member's name.
    Found(ModuleDoc, String),
    /// The module part's short name matched more than one dotted stdlib
    /// module; every match, sorted.
    Ambiguous(Vec<String>),
    /// No module of that name exposes the member.
    Miss,
}

/// The error for a query whose short name matches more than one stdlib
/// module: a typed miss listing every candidate, never a silent pick of the
/// first.
///
/// Under a machine format it is written as the machine error envelope instead of the human frame.
fn ambiguous_module_error(query: &str, candidates: &[String], format: OutputFormat) -> CliError {
    let block = text::TerminalBlock::lines(candidates.iter().map(|c| format!("  {c}")));
    let err = CliError::Usage(text::msg::doc_ambiguous_module(&query, &block));
    match format {
        OutputFormat::Human => err,
        OutputFormat::Plain | OutputFormat::Json => {
            crate::driver::emit_machine_error(format, "doc", &err)
        }
    }
}

/// The member [`DocIndex`] over every documented stdlib module, and the kernel
/// module docs it was read from, so a hit in a kernel module is rendered
/// without a second build.
///
/// # Errors
/// [`CliError`] when the kernel type table cannot be built or a registered
/// source does not parse.
fn build_doc_index() -> Result<(DocIndex, BTreeMap<String, ModuleDoc>), CliError> {
    let kernel = build_kernel_module_docs()?;
    let index = DocIndex::build(|dotted| {
        kernel.get(dotted).map_or_else(Vec::new, |doc| {
            doc.values
                .iter()
                .map(|v| v.name.clone())
                .chain(doc.unions.iter().map(|u| u.name.clone()))
                .collect()
        })
    })
    .map_err(|e| match e {
        crate::doc_index::DocIndexError::Parse { module, diagnostic } => {
            CliError::from(DiffError::Typecheck {
                module: module.split('.').map(str::to_owned).collect(),
                diag: diagnostic,
            })
        }
        crate::doc_index::DocIndexError::Builtins(diagnostic) => builtin_table_error(*diagnostic),
    })?;
    Ok((index, kernel))
}

/// The error for a key two or more rows share: a miss listing exactly the
/// owners, each as the qualified term that opens it.
///
/// # Errors
/// [`CliError`] when the doc bundle cannot be built.
fn shared_key_error(
    key: &str,
    rows: &[&Row],
    index: &Index,
    format: OutputFormat,
) -> Result<CliError, CliError> {
    let bundle = build_doc_bundle_over(index, &DocsOverlay::Embedded)?;
    let entries: Vec<&DocEntry> = rows
        .iter()
        .filter_map(|row| {
            bundle
                .resolve_qualified(&format!("symbol:{}", row.qualified()))
                .ok()
        })
        .collect();
    Ok(shared_miss(key, entries, format))
}

/// The miss for `shown` as a key its `owners` share: nothing is missing, and
/// exactly the owners are listed, uncapped.
fn shared_miss(shown: &str, owners: Vec<&DocEntry>, format: OutputFormat) -> CliError {
    let closeness = if owners.is_empty() {
        Closeness::Nothing
    } else {
        Closeness::Match
    };
    let ranked = Ranked {
        entries: owners,
        closeness,
        truncated: false,
    };
    let mut miss = new_miss(shown, &ranked);
    if !miss.hits.is_empty() {
        miss.shape = crate::doc_search::MissShape::Shared;
    }
    report_miss(miss, format)
}

/// Render the one row a key named: a module member through its module's doc,
/// a built-in type or constructor through [`BuiltinDocs`].
///
/// # Errors
/// [`CliError`] when the member's module cannot be documented or the built-in
/// tables cannot be read.
fn render_row(
    row: &Row,
    kernel: &mut BTreeMap<String, ModuleDoc>,
    format: OutputFormat,
) -> Result<(), CliError> {
    match row {
        Row::Member { module, name } => {
            let doc = row_module_doc(module, kernel)?;
            render_member(&doc, name, format);
        }
        Row::Builtin(_) | Row::Ctor { .. } => {
            let page = BuiltinDocs::load()?.page(row);
            let shown = ShownMember {
                key: page.key,
                signature: page.signature,
                heading: page.heading,
                comment: &page.body,
            };
            render_shown(&shown, &page.module, &page.name, format);
        }
    }
    Ok(())
}

/// The documented `module`.
///
/// Only the hit's own module is type-checked; a kernel module is taken from
/// the `kernel` docs already built.
///
/// # Errors
/// [`CliError`] when the module cannot be documented.
fn row_module_doc(
    module: &ipe_stdlib::StdlibModule,
    kernel: &mut BTreeMap<String, ModuleDoc>,
) -> Result<ModuleDoc, CliError> {
    let dotted = module.dotted;
    let segments: Vec<String> = dotted.split('.').map(str::to_owned).collect();
    Ok(match module.role {
        ipe_stdlib::Role::Kernel { .. } => kernel
            .remove(dotted)
            .unwrap_or_else(|| empty_stdlib_module_doc(dotted)),
        ipe_stdlib::Role::Compiled { source, .. }
        | ipe_stdlib::Role::CompiledVeneer { source, .. } => {
            build_compiled_std_module_doc(&segments, source)?
        }
        ipe_stdlib::Role::DocOnly { source } => build_source_only_module_doc(&segments, source)?,
        ipe_stdlib::Role::Retired => empty_stdlib_module_doc(dotted),
    })
}

/// Resolve `Module.member` to the module's doc and the member's name.
///
/// Matches (`Ipe.Time.unixMillis`, `Main.helper`) when the module exists and
/// exposes a value or type of that name.
///
/// # Errors
/// [`CliError`] when the current directory's package cannot be read or typed,
/// or the matched stdlib module cannot be documented.
pub(crate) fn resolve_member(
    key: &str,
    scope: &ProjectScope,
) -> Result<MemberResolution, CliError> {
    let Some((module_name, member)) = key.rsplit_once('.') else {
        return Ok(MemberResolution::Miss);
    };
    Ok(match find_module_doc(module_name, scope)? {
        ModuleLookup::Found(module) => {
            if module.exposes(member) {
                MemberResolution::Found(module, member.to_owned())
            } else {
                MemberResolution::Miss
            }
        }
        ModuleLookup::Ambiguous(candidates) => MemberResolution::Ambiguous(candidates),
        ModuleLookup::Miss => MemberResolution::Miss,
    })
}

/// One module-name resolution's outcome, across project and stdlib.
enum ModuleLookup {
    Found(ModuleDoc),
    /// The stdlib short name matched more than one dotted module; every
    /// match, sorted.
    Ambiguous(Vec<String>),
    Miss,
}

/// Find a module's doc by name: a project module first (it shadows the
/// standard library), then the standard library.
///
/// # Errors
/// [`CliError`] when the current directory's package cannot be read or typed,
/// or the matched stdlib module cannot be documented.
fn find_module_doc(module_name: &str, scope: &ProjectScope) -> Result<ModuleLookup, CliError> {
    if let Some(module) = scope.module(module_name)? {
        return Ok(ModuleLookup::Found(module.clone()));
    }
    Ok(match query_single_stdlib_module(module_name)? {
        StdlibModuleLookup::Found(module) => ModuleLookup::Found(module),
        StdlibModuleLookup::Ambiguous(candidates) => ModuleLookup::Ambiguous(candidates),
        StdlibModuleLookup::Miss => ModuleLookup::Miss,
    })
}

/// Render one member of `module` per `format`: the signature line first, then
/// its doc comment.
///
/// Every format carries the value's one [`ValueDoc::signature`]: human and
/// plain lead with `Module.member : Type`, and `--json` is the one
/// [`member_json`] shape.
fn render_member(module: &ModuleDoc, member: &str, format: OutputFormat) {
    let shown = shown_member(module, member);
    render_shown(&shown, &module.name, member, format);
}

/// Render one shown entry per `format`, `module` and `member` naming it in
/// `--json`.
fn render_shown(shown: &ShownMember<'_>, module: &str, member: &str, format: OutputFormat) {
    use crate::screen::{Stream, emit_machine};
    match format {
        OutputFormat::Plain => emit_machine(Stream::Stdout, member_plain(shown).as_str()),
        OutputFormat::Json => emit_doc_record(
            "ipe.cli.doc-member/1",
            &member_json(&shown.key, module, member, &shown.signature, shown.comment),
        ),
        OutputFormat::Human => show_doc_page(
            &crate::style::TerminalLine::sanitize(&shown.heading),
            None,
            shown.comment,
        ),
    }
}

/// One member as every format shows it: its key, signature, heading line and doc comment.
struct ShownMember<'a> {
    /// `Module.member`.
    key: String,
    /// The signature the member is shown with.
    signature: String,
    /// The first line a human or plain rendering opens with.
    heading: String,
    /// The member's doc comment, empty when it has none.
    comment: &'a str,
}

/// The plain rendering of a member: its heading as one terminal-inert line (a module name comes
/// from a file name), then its doc comment, sanitised.
fn member_plain(shown: &ShownMember<'_>) -> crate::style::TerminalSafe {
    let mut out = crate::style::TerminalLine::sanitize(&shown.heading)
        .as_str()
        .to_owned();
    out.push('\n');
    if !shown.comment.is_empty() {
        out.push_str(shown.comment);
        out.push('\n');
    }
    crate::style::TerminalSafe::sanitize(&out)
}

/// What [`render_member`] shows for `member` of `module`.
fn shown_member<'a>(module: &'a ModuleDoc, member: &str) -> ShownMember<'a> {
    let key = format!("{}.{member}", module.name);
    let value = module.values.iter().find(|v| v.name == member);
    let union = module.unions.iter().find(|u| u.name == member);
    let (signature, heading, comment) = match (value, union) {
        (Some(v), _) => {
            let signature = v.signature.text();
            let heading = format!("{key} : {signature}");
            (signature, heading, v.comment.as_str())
        }
        (None, Some(u)) => (
            u.declaration(),
            u.qualified_declaration(&key),
            u.comment.as_str(),
        ),
        (None, None) => (String::new(), key.clone(), ""),
    };
    ShownMember {
        key,
        signature,
        heading,
        comment,
    }
}

/// Write one doc page to stdout: `markdown` laid out by [`crate::doc_terminal::render`] under a
/// `title` line, at the width of the terminal stdout writes to.
fn show_doc_page(title: &crate::style::TerminalLine, tag: Option<&str>, markdown: &str) {
    use crate::screen::{Screen, Stream};
    let mut screen = Screen::new(Stream::Stdout);
    let page = doc_page(title, tag, markdown, screen.doc_width(), screen.palette());
    screen.doc(&page).emit();
}

/// One doc page: `markdown` parsed (a doc comment's indented example read as code) and laid out
/// under `title` at `width`.
fn doc_page(
    title: &crate::style::TerminalLine,
    tag: Option<&str>,
    markdown: &str,
    width: crate::doc_terminal::Width,
    palette: &crate::style::Palette,
) -> crate::doc_terminal::DocText {
    let normalised = crate::doc_fence::fence_indented_code(markdown);
    let blocks = ipe_docs::markdown::parse::parse_blocks(&normalised);
    crate::doc_terminal::render(title, tag, &blocks, width, palette)
}

/// The one `--json` shape of a member entry, whichever route found it:
/// `{kind, key, module, name, signature, contract, examples, see_also}`.
///
/// `comment` splits into `contract`, its prose, and `examples`, one
/// `{input, expected, error}` per claim of its code blocks: `expected` is null
/// for code that claims no result, `error` is the code a refused example names.
fn member_json(key: &str, module: &str, name: &str, signature: &str, comment: &str) -> String {
    use crate::doc_fence::Kind;
    let (contract, blocks) = crate::doc_fence::split_code(comment);
    let nullable = |text: Option<&str>| text.map_or_else(|| "null".to_owned(), json_string);
    let examples: Vec<String> = blocks
        .iter()
        .flat_map(|block| {
            let error = match block.kind {
                Kind::Error(code) => Some(code.as_str()),
                Kind::Check
                | Kind::Skip(_)
                | Kind::Unlabelled
                | Kind::Indented
                | Kind::Excerpt(_) => None,
            };
            crate::doc_fence::claims(&block.body)
                .into_iter()
                .map(move |claim| {
                    format!(
                        "{{\"input\":{},\"expected\":{},\"error\":{}}}",
                        json_string(&claim.input),
                        nullable(claim.expected.as_deref()),
                        nullable(error),
                    )
                })
        })
        .collect();
    format!(
        "{{\"kind\":\"symbol\",\"key\":{},\"module\":{},\"name\":{},\"signature\":{},\"contract\":{},\"examples\":[{}],\"see_also\":[]}}",
        json_string(key),
        json_string(module),
        json_string(name),
        json_string(signature),
        json_string(&contract),
        examples.join(","),
    )
}

/// The [`CliError`] for a built-in table the compiler cannot derive.
fn builtin_table_error(diag: ipe_diagnostics::Diagnostic) -> CliError {
    CliError::from(DiffError::Typecheck {
        module: vec![ipe_stdlib::builtin_doc_module("").to_owned()],
        diag: Box::new(diag),
    })
}

/// One built-in union's source-visible constructors as `ipe doc` shows them.
struct BuiltinUnion {
    /// The type parameters, ` a` for `Maybe a`.
    params: String,
    /// The constructors, in declaration order.
    ctors: Vec<BuiltinCtor>,
}

/// One built-in constructor as `ipe doc` shows it.
struct BuiltinCtor {
    /// The constructor's name.
    name: &'static str,
    /// Each payload type, parenthesised as a constructor argument.
    args: Vec<String>,
    /// The constructor as a function, `Int -> SqlValue`.
    signature: String,
}

/// A built-in type or constructor as every format shows it.
struct BuiltinPage {
    /// The qualified key.
    key: String,
    /// The home module, empty for the types every module sees.
    module: String,
    /// The type's or constructor's name.
    name: String,
    /// The signature `--json` carries.
    signature: String,
    /// The first line a human or plain rendering opens with.
    heading: String,
    /// The prose, then the constructor list of a union.
    body: String,
}

/// The documentation of every built-in type and constructor.
///
/// The prose is [`ipe_stdlib::BUILTIN_TYPE_DOCS`]; the constructors and their
/// payloads are the compiler's own table over
/// [`ipe_canon::builtins::BUILTIN_UNIONS`], never retyped here.
struct BuiltinDocs {
    /// Qualified key to prose.
    prose: BTreeMap<String, String>,
    /// Union type name to its constructors.
    unions: BTreeMap<&'static str, BuiltinUnion>,
}

impl BuiltinDocs {
    /// Read the prose sources and render the constructor table.
    ///
    /// # Errors
    /// [`CliError`] when the compiler's constructor table cannot be derived.
    fn load() -> Result<Self, CliError> {
        let mut prose = BTreeMap::new();
        for doc in ipe_stdlib::BUILTIN_TYPE_DOCS {
            for (name, text) in scan_doc_comments(doc.source).bindings {
                let key = if doc.home.is_empty() {
                    name
                } else {
                    format!("{}.{name}", doc.home)
                };
                prose.insert(key, text);
            }
        }
        Ok(Self {
            prose,
            unions: builtin_union_docs()?,
        })
    }

    /// The prose of the built-in type keyed `qualified`, empty when it has none.
    fn prose(&self, qualified: &str) -> &str {
        self.prose.get(qualified).map_or("", String::as_str)
    }

    /// The constructors of built-in `row`, when it is a union source can build.
    fn union_of(&self, row: &ipe_kernels::BuiltinRow) -> Option<&BuiltinUnion> {
        if row.home() != ipe_kernels::KernelHome::Builtin {
            return None;
        }
        self.unions
            .get(row.name())
            .filter(|union| !union.ctors.is_empty())
    }

    /// The page of a built-in type or constructor row; a member row's page is
    /// its module's, so it has none here.
    fn page(&self, row: &Row) -> BuiltinPage {
        match row {
            Row::Member { module, name } => BuiltinPage {
                key: row.qualified(),
                module: module.dotted.to_owned(),
                name: name.clone(),
                signature: String::new(),
                heading: row.qualified(),
                body: String::new(),
            },
            Row::Builtin(builtin) => self.type_page(builtin),
            Row::Ctor { union, ctor } => self.ctor_page(union, ctor),
        }
    }

    /// The page of built-in type `row`: its declaration, then its prose and,
    /// for a union, its constructors.
    fn type_page(&self, row: &ipe_kernels::BuiltinRow) -> BuiltinPage {
        let key = crate::doc_index::builtin_qualified(row);
        let module = match row.home() {
            ipe_kernels::KernelHome::Builtin => String::new(),
            ipe_kernels::KernelHome::Module(home) => home.to_owned(),
        };
        let mut body = self.prose(&key).to_owned();
        let Some(union) = self.union_of(row) else {
            let params = match row.params() {
                ipe_kernels::TypeParams::Exact(n) => union_params(usize::from(n)),
                ipe_kernels::TypeParams::OptionalMessage => " msg".to_owned(),
                ipe_kernels::TypeParams::InferredCarrier => union_params(1),
            };
            return BuiltinPage {
                heading: format!("type {key}{params}"),
                signature: format!("type {}{params}", row.name()),
                key,
                module,
                name: row.name().to_owned(),
                body,
            };
        };
        let ctor = |c: &BuiltinCtor| {
            std::iter::once(c.name.to_owned())
                .chain(c.args.iter().cloned())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let ctors: Vec<String> = union.ctors.iter().map(ctor).collect();
        if !body.is_empty() {
            body.push_str("\n\n");
        }
        let _ = write!(
            body,
            "```\ntype {}{}\n    = {}\n```",
            row.name(),
            union.params,
            ctors.join("\n    | ")
        );
        let params = &union.params;
        let signature = format!("type {}{params} = {}", row.name(), ctors.join(" | "));
        BuiltinPage {
            heading: format!("type {key}{params}"),
            key,
            module,
            name: row.name().to_owned(),
            signature,
            body,
        }
    }

    /// The page of constructor `ctor` of built-in union `union`: its signature
    /// as a function, then its union's prose.
    fn ctor_page(&self, union: &str, ctor: &str) -> BuiltinPage {
        let key = format!("{union}.{ctor}");
        let signature = self
            .unions
            .get(union)
            .and_then(|u| u.ctors.iter().find(|c| c.name == ctor))
            .map_or_else(String::new, |c| c.signature.clone());
        BuiltinPage {
            heading: format!("{key} : {signature}"),
            key,
            module: String::new(),
            name: ctor.to_owned(),
            signature,
            body: self.prose(union).to_owned(),
        }
    }
}

/// Every built-in union's source-visible constructors, rendered from the
/// compiler's constructor table, one variable namer per union so its
/// parameters read alike across its constructors.
///
/// # Errors
/// [`CliError`] when the compiler's constructor table cannot be derived.
fn builtin_union_docs() -> Result<BTreeMap<&'static str, BuiltinUnion>, CliError> {
    let mut interner = Interner::new();
    let table = ipe_types::Builtins::new(&mut interner)
        .and_then(|builtins| builtins.ctor_schemes(&mut interner))
        .map_err(builtin_table_error)?;
    let mut unions = BTreeMap::new();
    for union in ipe_canon::builtins::BUILTIN_UNIONS {
        let mut namer = VarNamer::new();
        let mut params: Option<String> = None;
        let mut ctors = Vec::new();
        for (ctor, _, _) in union.ctors {
            let Some((_, scheme)) = table.schemes.iter().find(|((_, u, c), _)| {
                interner.resolve(*u) == Some(union.type_name) && interner.resolve(*c) == Some(*ctor)
            }) else {
                continue;
            };
            if params.is_none() {
                let result = ty_to_doc(&scheme.result, &interner, &mut namer)
                    .map_err(builtin_table_error)?;
                let mut shown = String::new();
                if let TyDoc::Con { args, .. } = &result {
                    for arg in args {
                        shown.push(' ');
                        shown.push_str(&arg_signature(arg));
                    }
                }
                params = Some(shown);
            }
            let mut args = Vec::new();
            for arg in &scheme.arg_tys {
                let doc = ty_to_doc(arg, &interner, &mut namer).map_err(builtin_table_error)?;
                args.push(arg_signature(&doc));
            }
            let function = scheme
                .arg_tys
                .iter()
                .rev()
                .fold(scheme.result.clone(), |result, arg| {
                    Ty::Fun(Box::new(arg.clone()), Box::new(result))
                });
            let doc = ty_to_doc(&function, &interner, &mut namer).map_err(builtin_table_error)?;
            ctors.push(BuiltinCtor {
                name: ctor,
                args,
                signature: plain_signature(&doc),
            });
        }
        let doc = BuiltinUnion {
            params: params.unwrap_or_default(),
            ctors,
        };
        // Pages are keyed by the bare type name: a repeat would let one
        // union's constructors answer for another's.
        if unions.insert(union.type_name, doc).is_some() {
            return Err(builtin_table_error(
                ipe_diagnostics::Diagnostic::CompilerBug {
                    where_: "doc.builtin_union_docs",
                    detail: format!("built-in union `{}` is listed twice", union.type_name),
                },
            ));
        }
    }
    Ok(unions)
}

/// `ipe doc --type "<type expr>"` — search the stdlib API by type signature.
///
/// Builds the full stdlib docs, normalizes each symbol's checked type, and
/// scores it against the parsed + normalized query. Results are printed ranked
/// (lower score = better), up to 20 hits.
///
/// Fail-closed: an unparseable query exits non-zero with a descriptive message.
fn run_type_search(
    query: &str,
    scope: &ProjectScope,
    format: OutputFormat,
) -> Result<(), CliError> {
    use crate::doc_type_search::{
        TypeSearchError, render_type_matches_human, render_type_matches_json, type_search,
    };

    let project = scope.all()?.to_vec();
    let stdlib = crate::progress::while_pending(
        scope.indicator,
        text::doc_lookup_pending(),
        build_stdlib_docs,
    )?;
    let modules = project_then_stdlib(project, stdlib);
    let hits = type_search(&modules, query, 20).map_err(TypeSearchError::into_cli_error)?;

    let stdout = std::io::stdout();
    match format {
        OutputFormat::Plain | OutputFormat::Human => {
            let text = render_type_matches_human(&hits);
            if text.is_empty() {
                return Err(CliError::Usage(text::msg::doc_type_no_match(&query)));
            }
            if matches!(format, OutputFormat::Human) {
                let p = crate::style::Palette::for_stream(&stdout);
                let header = format!(
                    "{}Type-signature matches for `{}`{}\n\n",
                    p.bold,
                    crate::style::TerminalLine::sanitize(query),
                    p.reset
                );
                crate::screen::Screen::new(crate::screen::Stream::Stdout)
                    .styled(&format!("{header}{text}"))
                    .emit();
            } else {
                crate::screen::emit_machine(crate::screen::Stream::Stdout, &text);
            }
        }
        OutputFormat::Json => {
            let matches = render_type_matches_json(&hits);
            let payload = crate::cli_args::json::object(&[("matches", matches)]);
            emit_doc_record("ipe.cli.doc-matches/1", &payload);
        }
    }
    Ok(())
}

/// Write one `ipe doc --json` record to stdout: `payload`, a JSON object, in the
/// shared envelope under `schema`.
fn emit_doc_record(schema: &str, payload: &str) {
    let record = MachineOutput::ok(schema, "doc", on_one_line(payload));
    crate::screen::emit_machine(crate::screen::Stream::Stdout, &record.render_json());
}

/// `json` on one line. Every JSON string escapes its line breaks, so a break and
/// the indentation beside it are only layout.
fn on_one_line(json: &str) -> String {
    json.lines().map(str::trim).collect()
}

/// Render a [`crate::doc_bundle::DocEntry`] per the requested output format.
fn render_bundle_entry(entry: &crate::doc_bundle::DocEntry, format: OutputFormat) {
    use crate::screen::{Stream, emit_machine};
    match format {
        OutputFormat::Plain => {
            let mut out = entry.body.as_str().to_owned();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            emit_machine(Stream::Stdout, &out);
        }
        OutputFormat::Json => {
            let out = entry_json(
                entry.kind.prefix(),
                &entry.key,
                entry.title.as_str(),
                entry.body.as_str(),
            );
            emit_doc_record("ipe.cli.doc-entry/1", &out);
        }
        OutputFormat::Human => show_doc_page(
            &crate::style::TerminalLine::sanitize(&entry.key),
            Some(entry.kind.prefix()),
            entry.body.as_str(),
        ),
    }
}

/// Plain (terse) rendering of a documentation entry: its Markdown text, sanitised.
fn render_doc_entry_plain(entry: &ipe_docs::Entry) -> crate::style::TerminalSafe {
    let mut out = entry.text.clone();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    crate::style::TerminalSafe::sanitize(&out)
}

/// The one `--json` shape of a non-member entry, whichever route found it:
/// `{kind, key, title, body}`, newline-terminated. A member entry is
/// [`member_json`].
fn entry_json(kind: &str, key: &str, title: &str, body: &str) -> String {
    format!(
        "{{\"kind\":{},\"key\":{},\"title\":{},\"body\":{}}}\n",
        json_string(kind),
        json_string(key),
        json_string(title),
        json_string(body),
    )
}

/// JSON rendering of a content-index entry, in the [`entry_json`] shape. The
/// title is the explain page's heading for a code and the command summary for
/// a command, as the bundle titles them; any other entry is titled by its key.
fn render_doc_entry_json(entry: &ipe_docs::Entry) -> String {
    let kind = match entry.kind {
        ipe_docs::EntryKind::Symbol => "symbol",
        ipe_docs::EntryKind::Module => "module",
        ipe_docs::EntryKind::Diagnostic => "diagnostic",
        ipe_docs::EntryKind::Construct => "construct",
        ipe_docs::EntryKind::Command => "command",
        ipe_docs::EntryKind::EnvVar => "env-var",
    };
    let title = match entry.kind {
        ipe_docs::EntryKind::Diagnostic => explain_title(&entry.text),
        ipe_docs::EntryKind::Command => {
            crate::help::command_summary(&entry.source_key).map(str::to_owned)
        }
        ipe_docs::EntryKind::Symbol
        | ipe_docs::EntryKind::Module
        | ipe_docs::EntryKind::Construct
        | ipe_docs::EntryKind::EnvVar => None,
    }
    .unwrap_or_else(|| entry.source_key.clone());
    entry_json(kind, &entry.source_key, &title, &entry.text)
}

/// The label a human page tags a content-index entry's kind with.
const fn entry_kind_label(kind: &ipe_docs::EntryKind) -> &'static str {
    match kind {
        ipe_docs::EntryKind::Symbol => "symbol",
        ipe_docs::EntryKind::Module => "module",
        ipe_docs::EntryKind::Diagnostic => "diagnostic",
        ipe_docs::EntryKind::Construct => "construct",
        ipe_docs::EntryKind::Command => "command",
        ipe_docs::EntryKind::EnvVar => "env-var",
    }
}

/// Run `ipe doc` for the parsed [`DocMode`].
///
/// # Errors
/// [`CliError::Usage`] for a misuse the parser could not have caught, [`CliError`]
/// wrapping a [`crate::api_surface::DiffError`] when the package cannot be typed,
/// [`CliError::Io`] on a write failure, and [`CliError::Usage`] carrying the
/// coverage report when `check` finds an undocumented binding.
pub fn run_doc(rest: &[String]) -> Result<(), CliError> {
    let mode = parse_doc(rest)?;
    let indicator = reads_project_as(&mode).map_or(Indicator::Silent, |format| {
        Indicator::decide(format, Mode::for_stream(&std::io::stderr()))
    });
    let scope = ProjectScope::at_cwd(indicator);
    let human = matches!(
        mode,
        DocMode::Lookup {
            format: OutputFormat::Human,
            ..
        } | DocMode::Query {
            format: OutputFormat::Human,
            ..
        }
    );
    let format = output_format(&mode);
    let outcome = match dispatch(mode, &scope) {
        Err(CliError::DocNotFound { miss })
            if human && !miss.hits.is_empty() && crate::unsafe_ack::is_interactive() =>
        {
            open_picked(miss, &scope)
        }
        outcome => outcome,
    };
    in_machine_form(format, outcome)
}

/// The output format a mode renders in; `None` for a mode with no format.
const fn output_format(mode: &DocMode) -> Option<OutputFormat> {
    match mode {
        DocMode::List { format, .. }
        | DocMode::Query { format, .. }
        | DocMode::TypeSearch { format, .. }
        | DocMode::Lookup { format, .. } => Some(*format),
        DocMode::Generate { .. }
        | DocMode::Serve { .. }
        | DocMode::Check { .. }
        | DocMode::CheckExamples => None,
    }
}

/// `outcome` with any refusal not yet written put in the machine error
/// envelope under `--json`/`--plain`, so no refusal of a machine-format
/// command reaches the human frame.
fn in_machine_form(
    format: Option<OutputFormat>,
    outcome: Result<(), CliError>,
) -> Result<(), CliError> {
    match (format, outcome) {
        (_, Ok(())) => Ok(()),
        (_, Err(CliError::DiagnosticJsonEmitted)) => Err(CliError::DiagnosticJsonEmitted),
        (None | Some(OutputFormat::Human), Err(err)) => Err(err),
        (Some(format @ (OutputFormat::Plain | OutputFormat::Json)), Err(err)) => {
            Err(crate::driver::emit_machine_error(format, "doc", &err))
        }
    }
}

/// The output format of a mode that may read the current directory's package.
///
/// `None` for a mode that names its own path or reads no project, so it never
/// consults a [`ProjectScope`].
const fn reads_project_as(mode: &DocMode) -> Option<OutputFormat> {
    match mode {
        DocMode::List { format, .. }
        | DocMode::Query { format, .. }
        | DocMode::TypeSearch { format, .. }
        | DocMode::Lookup {
            key: LookupTerm::Bare(_),
            format,
        } => Some(*format),
        DocMode::Generate { .. }
        | DocMode::Serve { .. }
        | DocMode::Check { .. }
        | DocMode::CheckExamples
        | DocMode::Lookup {
            key: LookupTerm::Qualified { .. },
            ..
        } => None,
    }
}

/// Show a human miss list on a terminal and open the entry the person picks.
///
/// The list and the prompt go to stderr, the answer is read from stdin
/// through [`crate::doc_pick::pick`]; the picked term is dispatched once, never
/// re-prompted, so a pick cannot loop.
///
/// # Errors
/// [`CliError::Usage`] when the prompt ends without a pick, else whatever the
/// picked entry's lookup returns.
fn open_picked(miss: DocMiss, scope: &ProjectScope) -> Result<(), CliError> {
    let terms: Vec<String> = miss
        .hits
        .iter()
        .map(|hit| hit.term.as_str().to_owned())
        .collect();
    crate::screen::report_error(&CliError::DocNotFound { miss });
    let picked = crate::doc_pick::pick(
        &mut std::io::stdin().lock(),
        &mut crate::progress::Door::Stderr,
        terms.len(),
    );
    let chosen = match picked {
        Pick::Chosen(at) => terms.get(at),
        Pick::Cancelled | Pick::Exhausted => None,
    };
    match chosen {
        Some(term) => dispatch(parse_doc(std::slice::from_ref(term))?, scope),
        None => Err(CliError::Usage(text::msg::doc_pick_none())),
    }
}

/// Run one parsed [`DocMode`], reading the current directory's package only
/// through `scope`.
fn dispatch(mode: DocMode, scope: &ProjectScope) -> Result<(), CliError> {
    match mode {
        DocMode::Generate {
            path,
            out,
            write_format,
        } => generate(&path, &out, write_format),
        DocMode::Serve { path, port } => serve(&path, port),
        DocMode::Check { path } => check(&path),
        DocMode::List { target, format } => list_modules(&target, scope, format),
        DocMode::Query { module, format } => query_module(&module, scope, format),
        DocMode::CheckExamples => check_examples(),
        DocMode::Lookup {
            key: LookupTerm::Qualified { term, key },
            format,
        } => run_bundle_lookup(&term, &key, format),
        DocMode::Lookup {
            key: LookupTerm::Bare(query),
            format,
        } => run_doc_lookup_with_fuzzy(&query, scope, format),
        DocMode::TypeSearch { query, format } => run_type_search(&query, scope, format),
    }
}

/// The complete documentation of one package — the in-memory model every
/// rendering (JSON, Markdown) is a pure view over.
#[derive(Debug, PartialEq, Eq)]
pub struct DocsJson {
    /// The schema version this document was produced under.
    pub version: u32,
    /// One record per exposed module, in module-path order.
    pub modules: Vec<ModuleDoc>,
    /// The package's compiler-derived control model + capability set — the SAME
    /// disclosure `ipe audit` surfaces, reused here so a reader sees what a
    /// dependency actually does before adopting it. `None` for a stdlib-only
    /// render outside any project (no package to disclose).
    pub disclosure: Option<PackageDisclosure>,
}

/// The package's compiler-derived control model and capability set, as disclosed
/// to a documentation reader.
///
/// A pure view over the audit's own [`crate::audit::Disclosure`] — the control
/// model is the word `ipe audit` discloses (a closed control model or `"library"`
/// for a package with no runnable entry), and the capabilities are the same
/// inferred whole-tree union. `ipe doc` never re-derives either; it reads the one
/// disclosure the audit does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageDisclosure {
    /// The disclosed control-model word (`tea` / `server` / `direct` / `library`).
    pub control_model: String,
    /// The disclosed capability axes' canonical words, in the audit's order.
    pub capabilities: Vec<String>,
}

/// Which group a documented module belongs to.
///
/// The doc listing presents `Local` modules first, under their own labelled
/// section, so a reader sees their own API before its dependencies and the
/// standard library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleKind {
    /// A module from the package being documented.
    Local,
    /// A module of a locked dependency the project may import, with the owning
    /// package's name.
    Dependency(String),
    /// A bundled standard-library module.
    Stdlib,
}

/// The stable machine tag a `docs.json` consumer reads to group a module.
const fn module_kind_tag(kind: &ModuleKind) -> &'static str {
    match kind {
        ModuleKind::Local => "local",
        ModuleKind::Dependency(_) => "dependency",
        ModuleKind::Stdlib => "stdlib",
    }
}

/// One exposed module's documentation: its doc-comment plus its exposed unions
/// and values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDoc {
    /// The dotted module name (`Ipe.String`).
    pub name: String,
    /// Whether this is a project, dependency, or bundled stdlib module.
    pub kind: ModuleKind,
    /// The module's own header doc-comment, empty when it has none.
    pub comment: String,
    /// Exposed union types, in name order.
    pub unions: Vec<UnionDoc>,
    /// Exposed values, in name order.
    pub values: Vec<ValueDoc>,
}

impl ModuleDoc {
    /// Whether the module documents a value or union type named `member`.
    fn exposes(&self, member: &str) -> bool {
        self.values.iter().any(|v| v.name == member) || self.unions.iter().any(|u| u.name == member)
    }
}

/// One exposed value's documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueDoc {
    /// The value name.
    pub name: String,
    /// Its type signature.
    pub signature: ValueSignature,
    /// Its doc-comment, empty when it has none.
    pub comment: String,
}

/// Where a documented value's signature comes from.
///
/// A value either has a checked type, from which every rendering (text and
/// cross-reference links alike) is derived, or only the annotation its source
/// spells. The two never share one field, so a value with no checked type can
/// never render a placeholder type in place of its annotation. A checked value
/// whose module has a source shows the annotation admitted against the checked
/// type ([`annotate_signatures`]) on every surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueSignature {
    /// The checker-inferred, α-canonicalised type, whose type-constructor nodes
    /// carry the canonicaliser's resolved module + name. Links are computed from
    /// this, never from text, so a link is a real resolved identity.
    Resolved(TyDoc),
    /// A checked type read beside its source: `shown` is what renders,
    /// `checked` is what the type search matches.
    Annotated {
        /// The checker-inferred type.
        checked: TyDoc,
        /// The annotation admitted against `checked`, or `checked` itself.
        shown: ShownSignature,
    },
    /// The annotation as written in source, whitespace-folded: an unschemed
    /// kernel alias or a documentation-only veneer member, neither of which has
    /// a checked type. It renders verbatim and carries no links.
    Written(String),
}

impl ValueSignature {
    /// The signature's flat, link-free text.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::Resolved(ty) => plain_signature(ty),
            Self::Annotated { shown, .. } => shown.text(),
            Self::Written(annotation) => annotation.clone(),
        }
    }

    /// The signature as a piece sequence, linking every resolved in-package type.
    fn pieces(&self, index: &AnchorIndex) -> Vec<SigPiece> {
        match self {
            Self::Resolved(ty) => signature_pieces(ty, index),
            Self::Annotated { shown, .. } => signature_pieces(shown.ty(), index),
            Self::Written(annotation) => vec![SigPiece::Text(annotation.clone())],
        }
    }

    /// The checked type, when there is one.
    pub(crate) const fn resolved(&self) -> Option<&TyDoc> {
        match self {
            Self::Resolved(ty) | Self::Annotated { checked: ty, .. } => Some(ty),
            Self::Written(_) => None,
        }
    }
}

/// One exposed type's documentation: a union, an opaque type, a `type alias`,
/// or a built-in type a kernel module exports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnionDoc {
    /// The type name.
    pub name: String,
    /// Its type-parameter arity (`Maybe a` → 1).
    pub params: usize,
    /// What the type is.
    pub shape: TypeShape,
    /// The type's doc-comment, empty when it has none.
    pub comment: String,
}

/// What an exposed type is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeShape {
    /// A `type` declaration: its exposed constructors in declaration order,
    /// none for an opaque type.
    Union(Vec<CtorDoc>),
    /// A declaration shown whole: a `type alias`, or a built-in type a kernel
    /// module exports.
    Declared(String),
}

impl UnionDoc {
    /// The constructors, empty for a type shown by its declaration.
    #[must_use]
    pub fn ctors(&self) -> &[CtorDoc] {
        match &self.shape {
            TypeShape::Union(ctors) => ctors,
            TypeShape::Declared(_) => &[],
        }
    }

    /// The declaration every surface shows for this type.
    #[must_use]
    pub fn declaration(&self) -> String {
        match &self.shape {
            TypeShape::Union(_) => format!("type {}{}", self.name, union_params(self.params)),
            TypeShape::Declared(declaration) => declaration.clone(),
        }
    }

    /// The declaration with the type named by `key`, its qualified name.
    fn qualified_declaration(&self, key: &str) -> String {
        match &self.shape {
            TypeShape::Union(_) => format!("type {key}{}", union_params(self.params)),
            TypeShape::Declared(declaration) => declaration.replacen(&self.name, key, 1),
        }
    }
}

/// One constructor's rendered shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtorDoc {
    /// The constructor name.
    pub name: String,
    /// Its argument signatures, in declaration order.
    pub args: Vec<String>,
    /// Its arguments' resolved type documents, in declaration order (parallel to
    /// [`Self::args`]), for cross-reference linking.
    pub arg_types: Vec<TyDoc>,
}

/// A binding whose doc-comment is missing, reported by [`check`].
#[derive(Debug, PartialEq, Eq)]
struct Undocumented {
    module: String,
    /// The binding name (a value, or a union type name).
    name: String,
}

/// Build the in-memory [`DocsJson`] for the package at `path`, including both
/// project modules and all stdlib modules (compiled-source + kernel-backed).
///
/// Project and dependency modules go through one [`DocTree`] read.
/// Compiled-source stdlib modules go through the same type-checker path.
/// Kernel-qualifier stdlib modules use [`ipe_types::KernelSchemeTable`]
/// for signatures.
///
/// Modules are listed in name order: project and dependency modules, then stdlib.
/// The API and the doc comments come from ONE read, whose root is returned as
/// the [`DocInputs::Tree`] the build read.
fn build_docs(path: &Path) -> Result<(DocsJson, DocInputs), CliError> {
    let tree = DocTree::read(path).map_err(CliError::from)?;
    let project_modules = project_module_docs(&tree)?;
    let modules = project_then_stdlib(project_modules, build_stdlib_docs()?);

    let docs = DocsJson {
        version: DOCS_JSON_VERSION,
        modules,
        disclosure: package_disclosure(path)?,
    };
    Ok((docs, DocInputs::Tree(tree.documented.root)))
}

/// The documented project and dependency modules of a read tree, type-checked once.
///
/// # Errors
/// The [`DiffError`] of a tree that does not type-check.
fn project_module_docs(tree: &DocTree) -> Result<Vec<ModuleDoc>, CliError> {
    let api: PublicApi = tree.extract().map_err(CliError::from)?;
    let sources = &tree.documented.modules;
    api.modules
        .iter()
        .map(|(module_path, module_api)| -> Result<ModuleDoc, CliError> {
            let source = sources.get(module_path).map(|(_, src)| src.as_str());
            let comments = source.map(scan_doc_comments).unwrap_or_default();
            let (kind, comments) = match tree.owners.get(module_path) {
                Some(package) => (
                    ModuleKind::Dependency(package.clone()),
                    comments.without_hazards(),
                ),
                None => (ModuleKind::Local, comments),
            };
            let mut doc = module_doc(module_path, module_api, &comments, kind);
            if let Some(source) = source {
                annotate_signatures(&mut doc, source)
                    .and_then(|()| {
                        add_source_types(&mut doc, source, &comments, SourceTypes::Aliases)
                    })
                    .map_err(|diag| DiffError::Typecheck {
                        module: module_path.clone(),
                        diag: Box::new(diag),
                    })?;
            }
            Ok(doc)
        })
        .collect()
}

/// Give each checked value of `module` the signature its annotation in
/// `source` shows ([`crate::doc_signature`]).
///
/// The one place a written annotation reaches the documentation, so every
/// surface reads the same signature for a member.
///
/// # Errors
/// The parse diagnostic when `source` does not parse.
fn annotate_signatures(
    module: &mut ModuleDoc,
    source: &str,
) -> Result<(), ipe_diagnostics::Diagnostic> {
    let written = WrittenSignatures::parse(source)?;
    for value in &mut module.values {
        let Some(checked) = value.signature.resolved().cloned() else {
            continue;
        };
        let shown = written.shown_for(&value.name, &checked);
        value.signature = ValueSignature::Annotated { checked, shown };
    }
    Ok(())
}

/// Which declarations [`add_source_types`] reads from a module's source.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceTypes {
    /// Type aliases only; the unions come from the type-checked API.
    Aliases,
    /// Aliases and unions, for a module that is never type-checked.
    All,
}

/// Add to `module` the types `source` declares and exposes, each as written.
///
/// A union exposed without all its constructors shows its head alone.
///
/// # Errors
/// The parse diagnostic when `source` does not parse, and
/// [`ipe_diagnostics::Diagnostic::CompilerBug`] for an exposed type whose span
/// does not slice `source`.
fn add_source_types(
    module: &mut ModuleDoc,
    source: &str,
    comments: &DocComments,
    which: SourceTypes,
) -> Result<(), ipe_diagnostics::Diagnostic> {
    let mut interner = Interner::new();
    let parsed = ipe_parse::parse_module(source, &mut interner)?;
    let privacy = |name: ipe_intern::Symbol| match &parsed.exposing.value {
        ipe_syntax::Exposing::All => Some(&ipe_syntax::Privacy::Public),
        ipe_syntax::Exposing::List(items) => items.iter().find_map(|item| match &item.value {
            ipe_syntax::Exposed::Type(symbol, privacy) if *symbol == name => Some(privacy),
            _ => None,
        }),
    };
    let bug = || ipe_diagnostics::Diagnostic::CompilerBug {
        where_: "doc.source_type",
        detail: "an exposed type does not slice its own source".to_owned(),
    };
    let declaration = |lo: u32| {
        usize::try_from(lo)
            .ok()
            .and_then(|lo| ipe_docs::stdlib_docs::declaration_block(source, lo))
    };
    for alias in &parsed.aliases {
        let symbol = alias.value.name.value;
        if privacy(symbol).is_none() {
            continue;
        }
        let (Some(name), Some(text)) = (interner.resolve(symbol), declaration(alias.span.lo))
        else {
            return Err(bug());
        };
        module.unions.push(UnionDoc {
            name: name.to_owned(),
            params: alias.value.vars.len(),
            shape: TypeShape::Declared(text),
            comment: comments.get(name).unwrap_or_default(),
        });
    }
    if which == SourceTypes::All {
        for union in &parsed.unions {
            let symbol = union.value.name.value;
            let Some(privacy) = privacy(symbol) else {
                continue;
            };
            let Some(name) = interner.resolve(symbol) else {
                return Err(bug());
            };
            let text = if matches!(privacy, ipe_syntax::Privacy::Public) {
                declaration(union.value.type_kw.lo).ok_or_else(bug)?
            } else {
                union
                    .value
                    .vars
                    .iter()
                    .filter_map(|var| interner.resolve(var.value))
                    .fold(format!("type {name}"), |head, var| format!("{head} {var}"))
            };
            module.unions.push(UnionDoc {
                name: name.to_owned(),
                params: union.value.vars.len(),
                shape: TypeShape::Declared(text),
                comment: comments.get(name).unwrap_or_default(),
            });
        }
    }
    module.unions.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(())
}

/// Project modules first, then the stdlib modules no project module shadows,
/// each group in name order.
fn project_then_stdlib(mut project: Vec<ModuleDoc>, mut stdlib: Vec<ModuleDoc>) -> Vec<ModuleDoc> {
    project.sort_by(|a, b| a.name.cmp(&b.name));
    stdlib.sort_by(|a, b| a.name.cmp(&b.name));
    {
        let project_names: BTreeSet<&str> = project.iter().map(|m| m.name.as_str()).collect();
        stdlib.retain(|m| !project_names.contains(m.name.as_str()));
    }
    project.extend(stdlib);
    project
}

/// The package's compiler-derived disclosure (control model + capability set),
/// reusing the SAME [`crate::audit::disclose_package`] the `ipe audit` gate reads
/// — never a second derivation that could disagree with the audit's answer.
///
/// `Ok(None)` only when the project directory carries no `package.ipe`: a bare
/// source tree has no manifest to infer a whole-tree capability set from, so there
/// is genuinely no package to disclose — the honest absence, not a permissive
/// default. Whenever a manifest IS present, the disclosure is derived and any
/// failure propagates, fail-closed exactly as the audit does (a runnable entry
/// whose source cannot be read or parsed is a hard rejection, never `None`).
///
/// # Errors
/// Any [`crate::audit::disclose_package`] failure when a manifest is present —
/// an unreadable/unparseable entry, or a capability-inference error.
fn package_disclosure(path: &Path) -> Result<Option<PackageDisclosure>, CliError> {
    // Distinguish a genuinely manifest-less tree (no package to disclose) from a
    // manifest-bearing package whose disclosure must be derived fail-closed. Only
    // the former is a silent `None`; a present-but-failing manifest propagates.
    if !path.is_dir() || crate::project::manifest_in_dir(path).is_none() {
        return Ok(None);
    }
    let disclosure = crate::audit::disclose_package(path)?;
    Ok(Some(PackageDisclosure {
        control_model: disclosure.control_model_word().to_owned(),
        capabilities: disclosure
            .capabilities()
            .iter()
            .map(|c| c.as_str().to_owned())
            .collect(),
    }))
}

/// Build the in-memory [`DocsJson`] for the package at `path`, project modules only.
///
/// Used by `check` — stdlib modules are exempt from the coverage gate.
fn build_project_docs(path: &Path) -> Result<DocsJson, CliError> {
    let tree = DocTree::read(path).map_err(CliError::from)?;
    let mut modules = project_module_docs(&tree)?;
    // A dependency's coverage is its own package's gate.
    modules.retain(|m| m.kind == ModuleKind::Local);
    // The coverage gate (`ipe doc --check`) reasons over documentation coverage
    // only; the package disclosure is a `generate`/`query` surface, not part of
    // the coverage contract.
    Ok(DocsJson {
        version: DOCS_JSON_VERSION,
        modules,
        disclosure: None,
    })
}

/// Every documented stdlib module name, one per [`ipe_stdlib::STDLIB`] row
/// that is not retired, sorted alphabetically.
fn stdlib_module_names() -> Vec<String> {
    let names: BTreeSet<String> = ipe_stdlib::STDLIB
        .iter()
        .filter(|m| m.is_documented())
        .map(|m| m.dotted.to_owned())
        .collect();
    names.into_iter().collect()
}

/// A compiled-source stdlib module's presentation tier, by dotted name.
///
/// `Some(of)` when `dotted` is a port-layer module (`StdTier::PortLayer`),
/// naming the public module it backs. `None` for a public compiled-source
/// module, a kernel-qualifier module, or a doc-only reserved module — the tier
/// is read from the row's typed field, never from the name's spelling.
fn stdlib_port_layer_of(dotted: &str) -> Option<&'static str> {
    ipe_stdlib::COMPILED_STD_MODULES.iter().find_map(|m| {
        if m.dotted != dotted {
            return None;
        }
        match m.tier {
            ipe_stdlib::StdTier::Public => None,
            ipe_stdlib::StdTier::PortLayer { of } => Some(of),
        }
    })
}

/// Build [`ModuleDoc`]s for every stdlib module.
///
/// Compiled-source modules are type-checked using the same pipeline as project
/// modules (injecting each individually as a minimal package). Kernel-qualifier
/// modules list the resolver's members with their
/// [`ipe_types::KernelSchemeTable`] signatures ([`build_kernel_module_docs`]).
///
/// # Errors
/// [`CliError`] when a shipped compiled-source module cannot be documented or
/// the kernel type table cannot be built: a stdlib page is never silently empty.
fn build_stdlib_docs() -> Result<Vec<ModuleDoc>, CliError> {
    let mut modules: BTreeMap<String, ModuleDoc> = BTreeMap::new();

    // ── Compiled-source stdlib modules ────────────────────────────────────────
    // Each compiled-source module is type-checked as embedded stdlib (so it may
    // declare the reserved `Ipe.*` namespace); signatures and unions come from the
    // type checker, doc-comments from the embedded source. A module that cannot
    // be documented refuses the whole build rather than shipping an empty page.
    // A retired module has no page.
    for csm in ipe_stdlib::COMPILED_STD_MODULES {
        if is_retired_stdlib_module(csm.dotted) {
            continue;
        }
        let segments: Vec<String> = csm.dotted.split('.').map(str::to_owned).collect();
        modules.insert(
            csm.dotted.to_owned(),
            build_compiled_std_module_doc(&segments, csm.source)?,
        );
    }

    // ── Documentation-only reserved qualifiers ────────────────────────────────
    // `Ipe.Ffi.Kernel` / `Ipe.Ffi.Rust` are compiler-recognised FFI qualifiers,
    // not importable modules; their embedded source carries doc-comments and
    // signatures for discoverability only. They are documented from the raw
    // source so a body-less signature surfaces its doc + signature line without
    // depending on a type-check the veneer intentionally does not satisfy.
    for dom in ipe_stdlib::DOC_ONLY_MODULES {
        let segments: Vec<String> = dom.dotted.split('.').map(str::to_owned).collect();
        modules.insert(
            dom.dotted.to_owned(),
            build_source_only_module_doc(&segments, dom.source)?,
        );
    }

    // ── Kernel-qualifier stdlib modules ───────────────────────────────────────
    // Members come from the resolver's export table, signatures from the kernel
    // type-scheme table.
    for (name, doc) in build_kernel_module_docs()? {
        modules.entry(name).or_insert(doc);
    }

    // ── SSOT reconciliation ───────────────────────────────────────────────────
    // `stdlib_module_names` is the single source of truth for which stdlib modules
    // exist — the same set `--list` advertises. Guarantee a queryable ModuleDoc
    // for every one of those names, so a listed-but-unqueryable module (a `--list`
    // entry that 404s on `ipe doc <name>`) is unrepresentable.
    for name in stdlib_module_names() {
        modules
            .entry(name.clone())
            .or_insert_with(|| empty_stdlib_module_doc(&name));
    }

    Ok(modules.into_values().collect())
}

/// One stdlib module-name query's outcome, against a candidate set.
///
/// A query matches zero, one, or more than one dotted name under the
/// short/full-name rule — never silently the first of several.
#[derive(Debug)]
enum StdlibCandidate {
    None,
    One(String),
    Ambiguous(Vec<String>),
}

/// Resolve `query` against `candidates` under the stdlib short/full-name rule
/// ([`ipe_docs::stdlib_module_matches`]).
///
/// The single place a stdlib module *name* query is turned into zero, one, or
/// more than one dotted match — every caller (member lookup, direct module
/// query) goes through this, so a key form that resolves for one never
/// silently misses, or silently picks among several, for another.
fn resolve_stdlib_candidate(query: &str, candidates: &[String]) -> StdlibCandidate {
    let matches: Vec<String> = candidates
        .iter()
        .filter(|dotted| ipe_docs::stdlib_module_matches(query, dotted))
        .cloned()
        .collect();
    match matches.as_slice() {
        [] => StdlibCandidate::None,
        [one] => StdlibCandidate::One(one.clone()),
        _ => StdlibCandidate::Ambiguous(matches),
    }
}

/// One `ipe doc <Module>` stdlib lookup's outcome.
enum StdlibModuleLookup {
    Found(ModuleDoc),
    /// `module_name`'s short name matched more than one dotted module; every
    /// match, sorted.
    Ambiguous(Vec<String>),
    Miss,
}

/// Resolve and build the [`ModuleDoc`] for a single stdlib module by name,
/// type-checking only that module rather than the whole compiled-source set.
///
/// `module_name` is resolved to a dotted name via [`resolve_stdlib_candidate`]
/// (the short/full-name rule applied over every stdlib module,
/// [`stdlib_module_names`]) first; a unique match then goes through the same
/// three-way bucket as [`build_stdlib_docs`], stopping at the first match so
/// `ipe doc <Module>` costs one type-check instead of ~130:
///
/// 1. A compiled-source module (`COMPILED_STD_MODULES`) — build only that one
///    (the single expensive per-module type-check), matching what the full pass
///    would have produced for this name.
/// 2. A kernel-qualifier module — the kernel type table is a single shared db, so
///    the full kernel-doc pass already costs one check; take this name's entry.
/// 3. A listed-but-otherwise-undocumentable name — the signature-less fallback,
///    preserving the `--list` == queryable SSOT invariant.
///
/// # Errors
/// [`CliError`] when the matched module cannot be documented (see
/// [`build_compiled_std_module_doc`]) or the kernel type table cannot be built.
fn query_single_stdlib_module(module_name: &str) -> Result<StdlibModuleLookup, CliError> {
    let names = stdlib_module_names();
    let dotted = match resolve_stdlib_candidate(module_name, &names) {
        StdlibCandidate::None => return Ok(StdlibModuleLookup::Miss),
        StdlibCandidate::Ambiguous(candidates) => {
            return Ok(StdlibModuleLookup::Ambiguous(candidates));
        }
        StdlibCandidate::One(dotted) => dotted,
    };

    // 1. Compiled-source: type-check only the matching module.
    for csm in ipe_stdlib::COMPILED_STD_MODULES {
        if csm.dotted == dotted {
            let segments: Vec<String> = csm.dotted.split('.').map(str::to_owned).collect();
            return Ok(StdlibModuleLookup::Found(build_compiled_std_module_doc(
                &segments, csm.source,
            )?));
        }
    }

    // A documentation-only module is read from its source alone.
    for m in ipe_stdlib::DOC_ONLY_MODULES {
        if m.dotted == dotted {
            let segments: Vec<String> = m.dotted.split('.').map(str::to_owned).collect();
            return Ok(StdlibModuleLookup::Found(build_source_only_module_doc(
                &segments, m.source,
            )?));
        }
    }

    // 2. Kernel-qualifier: the type table is one shared db; take this entry.
    if let Some(doc) = build_kernel_module_docs()?.remove(&dotted) {
        return Ok(StdlibModuleLookup::Found(doc));
    }

    // 3. Listed-name SSOT fallback: a queryable, signature-less entry. `dotted`
    // came from `stdlib_module_names()` itself, so this is always reachable.
    Ok(StdlibModuleLookup::Found(empty_stdlib_module_doc(&dotted)))
}

/// A signature-less [`ModuleDoc`] carrying only the module name — the last-resort
/// entry for a listed stdlib module the richer paths could not document, so a
/// `--list` name is never unqueryable.
fn empty_stdlib_module_doc(name: &str) -> ModuleDoc {
    ModuleDoc {
        name: name.to_owned(),
        kind: ModuleKind::Stdlib,
        comment: String::new(),
        unions: Vec::new(),
        values: Vec::new(),
    }
}

/// Add the members the compiler derives in `doc`'s module, keeping name order.
fn add_derived_members(doc: &mut ModuleDoc) {
    let derived = ipe_kernels::DERIVED_MEMBERS
        .iter()
        .filter(|member| member.module == doc.name)
        .map(|member| ValueDoc {
            name: member.name.to_owned(),
            signature: ValueSignature::Written(member.signature.to_owned()),
            comment: member.doc.to_owned(),
        });
    doc.values.extend(derived);
    doc.values.sort_by(|a, b| a.name.cmp(&b.name));
}

/// Build a [`ModuleDoc`] for one compiled-source stdlib module.
///
/// Type-checks the embedded source as embedded stdlib (via
/// [`crate::api_surface::extract_stdlib_module`], which grants the reserved-`Ipe.*`
/// declaration a project's injected closure already grants it) to recover full
/// signatures and unions, joining them to the doc-comments scanned from the
/// source.
///
/// An exported alias of an unschemed kernel has no checked signature (every
/// use is refused with IPE-L0108); it is documented with its source annotation,
/// whose resolved-type field is the [`TyDoc::Unit`] placeholder.
///
/// # Errors
/// [`DiffError`] when the module does not type-check, projects no interface,
/// or exports an unschemed kernel alias without an annotation: a shipped stdlib
/// module that cannot be documented is refused, never shown as an empty page.
fn build_compiled_std_module_doc(
    segments: &[String],
    source: &str,
) -> Result<ModuleDoc, DiffError> {
    use crate::api_surface::extract_stdlib_module;

    let comments = scan_doc_comments(source);
    let api = extract_stdlib_module(segments, source)?;
    let segments_vec: Vec<String> = segments.to_vec();
    let Some(module_api) = api.modules.get(segments) else {
        return Err(DiffError::OpenInterface {
            module: segments_vec,
        });
    };
    let mut doc = module_doc(&segments_vec, module_api, &comments, ModuleKind::Stdlib);
    annotate_signatures(&mut doc, source)
        .and_then(|()| add_source_types(&mut doc, source, &comments, SourceTypes::Aliases))
        .map_err(|diag| DiffError::Typecheck {
            module: segments_vec.clone(),
            diag: Box::new(diag),
        })?;
    if module_api.unbacked_kernel_aliases.is_empty() {
        add_derived_members(&mut doc);
        return Ok(doc);
    }
    let annotations = value_annotations(source).map_err(|diag| DiffError::Typecheck {
        module: segments_vec.clone(),
        diag: Box::new(diag),
    })?;
    for name in &module_api.unbacked_kernel_aliases {
        let Some(signature) = annotations.get(name).cloned() else {
            return Err(DiffError::Typecheck {
                module: segments_vec,
                diag: Box::new(ipe_diagnostics::Diagnostic::CompilerBug {
                    where_: "doc.unbacked_kernel_alias",
                    detail: format!("unschemed kernel alias `{name}` has no annotation"),
                }),
            });
        };
        doc.values.push(ValueDoc {
            name: name.clone(),
            signature: ValueSignature::Written(signature),
            comment: comments.get(name).unwrap_or_default(),
        });
    }
    add_derived_members(&mut doc);
    Ok(doc)
}

/// Each annotated value of `source` → its annotation's type text, whitespace
/// runs folded to one space (an annotation may span lines).
///
/// # Errors
/// The parse diagnostic when `source` does not parse.
fn value_annotations(
    source: &str,
) -> Result<BTreeMap<String, String>, ipe_diagnostics::Diagnostic> {
    let mut interner = Interner::new();
    let parsed = ipe_parse::parse_module(source, &mut interner)?;
    let mut annotations = BTreeMap::new();
    for value in &parsed.values {
        let Some(annotation) = &value.value.type_annotation else {
            continue;
        };
        let (Some(name), Some(text)) = (
            interner.resolve(value.value.name.value),
            usize::try_from(annotation.span.lo)
                .ok()
                .zip(usize::try_from(annotation.span.hi).ok())
                .and_then(|(lo, hi)| source.get(lo..hi)),
        ) else {
            continue;
        };
        annotations.insert(
            name.to_owned(),
            text.split_whitespace().collect::<Vec<_>>().join(" "),
        );
    }
    Ok(annotations)
}

/// Build a [`ModuleDoc`] for a documentation-only module (the `Ipe.Ffi`
/// qualifiers, the `Ipe.Package` manifest schema) from its embedded source.
///
/// These modules are never compiled as importable modules, so there is no
/// type-checked API to read. The module-header doc and each exposed value's
/// signature line + doc-comment are relayed from the source via
/// [`ipe_docs::stdlib_docs::extract_module_doc`], and each exposed type is shown
/// as declared.
///
/// # Errors
/// [`DiffError::Typecheck`] when a source that declares types does not parse.
fn build_source_only_module_doc(segments: &[String], source: &str) -> Result<ModuleDoc, DiffError> {
    let extracted = ipe_docs::stdlib_docs::extract_module_doc(&segments.join("."), source);
    let declares_types = extracted
        .exports
        .iter()
        .any(|e| e.signature.is_none() && e.name.starts_with(char::is_uppercase));
    let values = extracted
        .exports
        .into_iter()
        .filter_map(|e| {
            let signature = e.signature?;
            Some(ValueDoc {
                name: e.name,
                signature: ValueSignature::Written(signature),
                comment: e.doc.unwrap_or_default(),
            })
        })
        .collect();
    let mut doc = ModuleDoc {
        name: segments.join("."),
        kind: ModuleKind::Stdlib,
        comment: extracted.module_doc.unwrap_or_default(),
        unions: Vec::new(),
        values,
    };
    if declares_types {
        add_source_types(
            &mut doc,
            source,
            &scan_doc_comments(source),
            SourceTypes::All,
        )
        .map_err(|diag| DiffError::Typecheck {
            module: segments.to_vec(),
            diag: Box::new(diag),
        })?;
    }
    Ok(doc)
}

/// Whether a stdlib module path is retired from the doc site: its
/// [`ipe_stdlib::STDLIB`] row is [`ipe_stdlib::Role::Retired`].
///
/// The compiler still resolves a retired module's imports, but no doc page or
/// module listing exposes it.
fn is_retired_stdlib_module(dotted: &str) -> bool {
    ipe_stdlib::STDLIB
        .iter()
        .any(|m| m.dotted == dotted && matches!(m.role, ipe_stdlib::Role::Retired))
}

/// The builtin row a kernel type scheme names `Error` by, found at compile time.
const fn builtin_error_row(
    rows: &'static [ipe_kernels::BuiltinRow],
) -> Option<&'static ipe_kernels::BuiltinRow> {
    match rows.split_first() {
        Some((row, rest)) => {
            if matches!(row.tag(), Some(ipe_kernels::BuiltinTag::Error)) {
                Some(row)
            } else {
                builtin_error_row(rest)
            }
        }
        None => None,
    }
}

/// The `Error` row of [`ipe_kernels::BUILTIN_TYPES`]; the assertion below makes
/// its absence a build error, so [`restore_task_error_channel`] never meets `None`.
const BUILTIN_ERROR_ROW: Option<&ipe_kernels::BuiltinRow> =
    builtin_error_row(ipe_kernels::BUILTIN_TYPES);
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if `BUILTIN_TYPES` loses its `Error` row [ledger #boundary]
const _: () = assert!(
    BUILTIN_ERROR_ROW.is_some(),
    "BUILTIN_TYPES must carry the row tagged BuiltinTag::Error"
);

/// The `(module, name)` a [`TyDoc::Con`] carries for builtin `row`.
fn builtin_head(row: &ipe_kernels::BuiltinRow) -> (Box<str>, Box<str>) {
    let module = match row.home() {
        ipe_kernels::KernelHome::Builtin => "",
        ipe_kernels::KernelHome::Module(path) => path,
    };
    (module.into(), row.name().into())
}

/// Whether the head `(module, name)` is the builtin `Task` row.
///
/// Keyed on the row's [`ipe_kernels::BuiltinTag`], never on the spelling: a user
/// type named `Task` in its own module is a different row (or none) and is left
/// alone.
fn is_builtin_task(module: &str, name: &str) -> bool {
    let segments: Vec<&str> = if module.is_empty() {
        Vec::new()
    } else {
        module.split('.').collect()
    };
    ipe_kernels::BuiltinType::of_head(&segments, name).and_then(|builtin| builtin.row().tag())
        == Some(ipe_kernels::BuiltinTag::Task)
}

/// Restore the two-argument `Task Error a` form a user writes in an annotation,
/// wherever the builtin `Task` appears, including nested inside another type.
///
/// The checker holds `Task` as unary: `Builder::normalize_annotation_ty`
/// (`src/compiler/types`) validates a written `Task Error a` and reduces it to
/// `Task a`, and every kernel scheme names `Task` with one argument. The error
/// channel is always the builtin `Error`, so it is implicit in every `Ty` that
/// reaches [`ty_to_doc`] and no un-reduced type exists to read instead. A
/// one-argument builtin `Task` therefore always means `Task Error a`, and
/// re-inserting the `Error` head is exact, never a guess. Both heads are read
/// from their [`ipe_kernels::BUILTIN_TYPES`] rows by tag.
fn restore_task_error_channel(ty: TyDoc) -> TyDoc {
    match ty {
        TyDoc::Con { module, name, args } => {
            let mut args: Vec<TyDoc> = Vec::from(args)
                .into_iter()
                .map(restore_task_error_channel)
                .collect();
            if args.len() == 1
                && is_builtin_task(&module, &name)
                && let Some(error_row) = BUILTIN_ERROR_ROW
            {
                let (error_module, error_name) = builtin_head(error_row);
                args.insert(
                    0,
                    TyDoc::Con {
                        module: error_module,
                        name: error_name,
                        args: Box::from([]),
                    },
                );
            }
            TyDoc::Con {
                module,
                name,
                args: args.into_boxed_slice(),
            }
        }
        TyDoc::Fun(a, b) => TyDoc::Fun(
            Box::new(restore_task_error_channel(*a)),
            Box::new(restore_task_error_channel(*b)),
        ),
        TyDoc::Tuple(elems) => TyDoc::Tuple(
            Vec::from(elems)
                .into_iter()
                .map(restore_task_error_channel)
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        ),
        TyDoc::Record(fields) => TyDoc::Record(
            Vec::from(fields)
                .into_iter()
                .map(|(field_name, field_ty)| (field_name, restore_task_error_channel(field_ty)))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        ),
        other @ (TyDoc::Unit | TyDoc::Var(_)) => other,
    }
}

/// Render one pooled kernel member's [`ValueDoc`] from its kernel's scheme.
///
/// # Errors
/// [`CliError::Usage`] when `ty` fails to render through [`ty_to_doc`] (e.g. a
/// `Ty::Con` naming a [`ipe_intern::Symbol`] `interner` never interned): the
/// failure propagates rather than silently dropping the member, so a render
/// failure never shrinks the page by one row.
fn kernel_value_doc(
    name: &str,
    ty: &Ty,
    interner: &Interner,
    comment: String,
) -> Result<ValueDoc, CliError> {
    let mut namer = VarNamer::new();
    let ty_doc = ty_to_doc(ty, interner, &mut namer).map_err(|d| kernel_doc_error(&d))?;
    Ok(ValueDoc {
        name: name.to_owned(),
        signature: ValueSignature::Resolved(restore_task_error_channel(ty_doc)),
        comment,
    })
}

/// The refusal a kernel page that cannot be built raises.
fn kernel_doc_error(diag: &ipe_diagnostics::Diagnostic) -> CliError {
    CliError::Usage(text::msg::doc_kernel_table_error(
        &ipe_diagnostics::plain_message(diag, ""),
    ))
}

/// The refusal for a kernel pool entry no import could install.
fn kernel_pool_bug(module: &str, detail: &str) -> CliError {
    kernel_doc_error(&ipe_diagnostics::Diagnostic::CompilerBug {
        where_: "doc.kernel_module_pool",
        detail: format!("`{module}`: {detail}"),
    })
}

/// The prose `ipe doc` shows on kernel module pages, keyed by kernel qualifier.
///
/// Read from [`ipe_stdlib::KERNEL_DOC_SOURCES`] and the kernel veneers in
/// [`ipe_stdlib::MODULES`]. Prose only annotates a member the import pool
/// already lists; it never adds one.
struct KernelProse {
    by_qualifier: BTreeMap<&'static str, DocComments>,
}

impl KernelProse {
    /// Scan every kernel prose source once.
    fn load() -> Self {
        let mut by_qualifier: BTreeMap<&'static str, DocComments> = BTreeMap::new();
        for source in ipe_stdlib::KERNEL_DOC_SOURCES {
            by_qualifier.insert(source.qualifier, scan_doc_comments(source.source));
        }
        for veneer in ipe_stdlib::MODULES {
            let segments: Vec<&str> = veneer.name.split('.').collect();
            if let Some(qualifier) = ipe_canon::stdlib_canonical_qualifier(&segments) {
                by_qualifier
                    .entry(qualifier)
                    .or_insert_with(|| scan_doc_comments(veneer.source));
            }
        }
        Self { by_qualifier }
    }

    /// The comment `qualifier`'s source gives `name`, if any.
    fn binding(&self, qualifier: &str, name: &str) -> Option<&String> {
        self.by_qualifier
            .get(qualifier)
            .and_then(|doc| doc.bindings.get(name))
    }

    /// The comment for the member `name` of the page whose canonical is `page`.
    ///
    /// The page's own source wins; otherwise the source of the kernel backing
    /// the member, so a member a shape module re-exports carries its family's
    /// comment.
    fn member(&self, page: &str, name: &str, kernel: ipe_kernels::StdlibDecl) -> String {
        self.binding(page, name)
            .or_else(|| self.binding(kernel.qualifier, kernel.name))
            .cloned()
            .unwrap_or_default()
    }

    /// The module comment for the page whose canonical is `page`.
    ///
    /// A shape-scoped `Cmd` / `Sub` page without its own header takes its
    /// family's.
    fn module(&self, page: &str) -> String {
        let own = self
            .by_qualifier
            .get(page)
            .map(|doc| doc.module.as_str())
            .filter(|text| !text.is_empty());
        let family = || {
            ipe_canon::cmd_sub_module(page)
                .and_then(|(_, family)| self.by_qualifier.get(family.qualifier()))
                .map(|doc| doc.module.as_str())
        };
        own.or_else(family).unwrap_or_default().to_owned()
    }
}

/// Build [`ModuleDoc`]s for every kernel-qualifier stdlib module.
///
/// A page lists exactly the members `import <Module>` installs: the canonical
/// resolver's kernel member pool ([`ipe_canon::Env::kernel_module`] /
/// [`ipe_canon::Env::kernel_module_members`]) for each
/// [`ipe_canon::STDLIB_MODULE_QUALIFIERS`] path [`is_retired_stdlib_module`]
/// does not retire. Aliases, cross-qualifier members and every shape's
/// `Cmd`/`Sub` copies come from the same pool imports read, and a member
/// relocated to an `Unsafe` module or kept private is absent from it, so no
/// hand list decides a page. A listed path keeps its page even when no member
/// is callable, so every `ipe doc --list` line resolves.
///
/// Each member's type is its kernel's row of the [`ipe_types::KernelSchemeTable`]
/// (the table inference reads); its comment comes from [`KernelProse`]. A
/// member with no callable scheme ([`ipe_types::KernelScheme::Unschemed`] or
/// [`ipe_canon::VarHome::ReservedKernel`]) is refused at every use with
/// `IPE-L0108`, so it is not documented.
///
/// # Errors
/// [`CliError::Usage`] when the resolver environment or kernel type table
/// cannot be built, a member fails to render, or the pool holds an entry an
/// import cannot install (a non-kernel home, a kernel outside the table, an
/// uninterned name).
fn build_kernel_module_docs() -> Result<BTreeMap<String, ModuleDoc>, CliError> {
    let mut interner = Interner::new();
    let env =
        ipe_canon::Env::initial(Vec::new(), &mut interner).map_err(|d| kernel_doc_error(&d))?;
    let table = ipe_types::kernel_type_table(&mut interner).map_err(|d| kernel_doc_error(&d))?;
    let prose = KernelProse::load();
    let builtins = BuiltinDocs::load()?;

    let mut docs: BTreeMap<String, ModuleDoc> = BTreeMap::new();
    for (segments, canonical) in ipe_canon::STDLIB_MODULE_QUALIFIERS {
        let dotted = segments.join(".");
        if is_retired_stdlib_module(&dotted) {
            continue;
        }
        let path = segments
            .iter()
            .map(|segment| interner.intern(segment))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|d| kernel_doc_error(&d))?;
        let Some(module) = env
            .kernel_module(&path, &mut interner)
            .map_err(|d| kernel_doc_error(&d))?
        else {
            continue;
        };
        let (members, _ctors) = env.kernel_module_members(module);
        let mut values = Vec::with_capacity(members.len());
        for (member, home) in &members {
            let Some(name) = interner.resolve(*member) else {
                return Err(kernel_pool_bug(&dotted, "a member name is not interned"));
            };
            match home {
                ipe_canon::VarHome::Kernel(kernel, _, _) => match table.scheme(*kernel) {
                    Some(ipe_types::KernelScheme::Schemed(ty)) => {
                        let comment = prose.member(canonical, name, kernel.decl());
                        values.push(kernel_value_doc(name, ty, &interner, comment)?);
                    }
                    // Refused at every use (IPE-L0108): nothing callable to document.
                    Some(ipe_types::KernelScheme::Unschemed) => {}
                    None => {
                        return Err(kernel_pool_bug(
                            &dotted,
                            &format!("member `{name}` names a kernel outside the scheme table"),
                        ));
                    }
                },
                // Reachable but unbacked: refused at every use (IPE-L0108).
                ipe_canon::VarHome::ReservedKernel { .. } => {}
                ipe_canon::VarHome::Local | ipe_canon::VarHome::TopLevel(_) => {
                    return Err(kernel_pool_bug(
                        &dotted,
                        &format!("member `{name}` has a non-kernel home"),
                    ));
                }
            }
        }
        values.sort_by(|a, b| a.name.cmp(&b.name));
        // The types the same import installs, in name order.
        let mut unions = Vec::new();
        for (name, export) in env.kernel_types.get(&module).into_iter().flatten() {
            let written = prose.binding(canonical, name).cloned();
            unions.push(kernel_type_doc(
                name, export, written, &builtins, &interner,
            )?);
        }
        let mut doc = ModuleDoc {
            name: dotted.clone(),
            kind: ModuleKind::Stdlib,
            comment: prose.module(canonical),
            unions,
            values,
        };
        if let Some(veneer) = kernel_veneer(&dotted) {
            annotate_signatures(&mut doc, veneer).map_err(|diag| DiffError::Typecheck {
                module: dotted.split('.').map(str::to_owned).collect(),
                diag: Box::new(diag),
            })?;
        }
        docs.insert(dotted, doc);
    }
    Ok(docs)
}

/// The [`UnionDoc`] of one type a kernel module exports.
///
/// `written` is the comment the module's own source gives the type; a built-in
/// without one takes its [`ipe_stdlib::BUILTIN_TYPE_DOCS`] prose.
///
/// # Errors
/// [`CliError::Usage`] when an alias body fails to render.
fn kernel_type_doc(
    name: &str,
    export: &ipe_canon::KernelTypeExport,
    written: Option<String>,
    builtins: &BuiltinDocs,
    interner: &Interner,
) -> Result<UnionDoc, CliError> {
    Ok(match export {
        ipe_canon::KernelTypeExport::Builtin(builtin) => {
            let row = builtin.row();
            UnionDoc {
                name: name.to_owned(),
                params: row.params().in_schemes(),
                shape: TypeShape::Declared(builtins.type_page(row).signature),
                comment: written.unwrap_or_else(|| {
                    builtins
                        .prose(&crate::doc_index::builtin_qualified(row))
                        .to_owned()
                }),
            }
        }
        ipe_canon::KernelTypeExport::Alias(alias) => {
            let body = crate::api_surface::type_signature(&alias.body, interner)
                .map_err(|d| kernel_doc_error(&d))?;
            UnionDoc {
                name: name.to_owned(),
                params: alias.param_slots.len(),
                shape: TypeShape::Declared(format!(
                    "type alias {name}{} = {body}",
                    union_params(alias.param_slots.len())
                )),
                comment: written.unwrap_or_default(),
            }
        }
    })
}

/// The source carrying a kernel qualifier's written annotations, if any.
fn kernel_veneer(dotted: &str) -> Option<&'static str> {
    ipe_stdlib::STDLIB
        .iter()
        .find(|m| m.dotted == dotted)
        .and_then(|m| match m.role {
            ipe_stdlib::Role::Kernel { veneer } => veneer,
            ipe_stdlib::Role::Compiled { .. }
            | ipe_stdlib::Role::CompiledVeneer { .. }
            | ipe_stdlib::Role::DocOnly { .. }
            | ipe_stdlib::Role::Retired => None,
        })
}

/// List all stdlib + project modules, rendered per `format`.
///
/// `--list` output:
/// * Human (default): guttered module names with a header.
/// * `--plain`: one bare module name per line, no framing.
/// * `--json`: one `ipe.cli.doc-list/1` envelope with payload
///   `{"modules":["Ipe.List","Ipe.String",…]}`, plus `dependencyModules` naming
///   each dependency module's owning package.
///
/// # Errors
/// The refusal of a package or named tree that cannot be read.
#[allow(clippy::too_many_lines)] // one declarative arm per listing target and format
fn list_modules(
    target: &ListTarget,
    scope: &ProjectScope,
    format: OutputFormat,
) -> Result<(), CliError> {
    use crate::screen::{Screen, Stream, emit_machine};
    use crate::style::GUTTER;

    let ProjectNames {
        names: project_names,
        owners,
    } = list_project_names(target, scope)?;

    // Collect stdlib names.
    let stdlib: Vec<String> = stdlib_module_names();

    // A project module shadows a stdlib module of the same name.
    let project_set: BTreeSet<&str> = project_names.iter().map(String::as_str).collect();
    let stdlib_names: Vec<String> = stdlib
        .into_iter()
        .filter(|n| !project_set.contains(n.as_str()))
        .collect();

    // Present the user's own modules first, then its dependencies', then the
    // standard library.
    let (own_names, dependency_names): (Vec<&String>, Vec<&String>) = project_names
        .iter()
        .partition(|name| !owners.contains_key(name.as_str()));
    let ordered: Vec<&String> = own_names
        .iter()
        .chain(&dependency_names)
        .copied()
        .chain(stdlib_names.iter())
        .collect();

    match format {
        OutputFormat::Plain => {
            // One queryable module name per line (project first, then stdlib).
            // Kept flat — every line must resolve on `ipe doc <name>`; the
            // namespace hierarchy is presented in the human listing, the
            // Markdown index, and the HTML nav (which can show pure-prefix
            // headers a plain, machine-readable list must not).
            emit_machine(Stream::Stdout, &module_list_plain(&ordered));
        }
        OutputFormat::Json => {
            let names: Vec<&str> = ordered.iter().map(|n| n.as_str()).collect();
            let mut fields = vec![("modules", crate::cli_args::json::string_array(&names))];
            if !owners.is_empty() {
                fields.push(("dependencyModules", dependency_modules_json(&owners)));
            }
            let out = crate::cli_args::json::object(&fields);
            emit_doc_record("ipe.cli.doc-list/1", &out);
        }
        OutputFormat::Human => {
            // A project module name comes from a file name: each is shown as one inert line
            // before the tree splits it, so none plants an escape or a line of its own.
            let inert = |name: &String| {
                crate::style::TerminalLine::sanitize(name)
                    .as_str()
                    .to_owned()
            };
            let project_names: Vec<String> = own_names.iter().map(|name| inert(name)).collect();
            let mut body = String::new();
            let _ = writeln!(
                body,
                "{GUTTER}{} ({}):\n",
                crate::text::site_project_modules(),
                project_names.len()
            );
            if project_names.is_empty() {
                let _ = writeln!(body, "{GUTTER}  (none)\n");
            } else {
                let proj_refs: Vec<&str> = project_names.iter().map(String::as_str).collect();
                let tree = build_namespace_tree(&proj_refs);
                let mut tree_out = String::new();
                render_plain_tree(&tree, 0, &mut tree_out);
                for line in tree_out.lines() {
                    let _ = writeln!(body, "{GUTTER}  {line}");
                }
                body.push('\n');
            }
            for (package, modules) in modules_by_package(&owners) {
                let _ = writeln!(
                    body,
                    "{GUTTER}{} ({}):\n",
                    text::site_dependency_modules(&crate::style::TerminalLine::sanitize(package)),
                    modules.len()
                );
                let modules: Vec<String> = modules
                    .iter()
                    .map(|name| {
                        crate::style::TerminalLine::sanitize(name)
                            .as_str()
                            .to_owned()
                    })
                    .collect();
                let refs: Vec<&str> = modules.iter().map(String::as_str).collect();
                let tree = build_namespace_tree(&refs);
                let mut tree_out = String::new();
                render_plain_tree(&tree, 0, &mut tree_out);
                for line in tree_out.lines() {
                    let _ = writeln!(body, "{GUTTER}  {line}");
                }
                body.push('\n');
            }
            // Port-layer modules (`*.Internals`) are public but low-level;
            // list them apart from the public API so a reader is not misled
            // into importing one by default. The split reads the row's typed
            // `StdTier`, never the name's spelling.
            let (port_layer_names, public_stdlib_names): (Vec<&String>, Vec<&String>) =
                stdlib_names
                    .iter()
                    .partition(|n: &&String| stdlib_port_layer_of(n.as_str()).is_some());

            let _ = writeln!(
                body,
                "{GUTTER}{} ({}):\n",
                crate::text::site_standard_library(),
                public_stdlib_names.len()
            );
            let stdlib_refs: Vec<&str> = public_stdlib_names.iter().map(|n| n.as_str()).collect();
            let tree = build_namespace_tree(&stdlib_refs);
            let mut tree_out = String::new();
            render_plain_tree(&tree, 0, &mut tree_out);
            for line in tree_out.lines() {
                let _ = writeln!(body, "{GUTTER}  {line}");
            }

            let index = build_index()?;
            let bundle = build_doc_bundle_over(&index, &DocsOverlay::Embedded)?;
            let learn = learn_section(&bundle);

            if !port_layer_names.is_empty() {
                body.push('\n');
                let _ = writeln!(
                    body,
                    "{GUTTER}{} ({}):\n",
                    crate::text::site_port_layers(),
                    port_layer_names.len()
                );
                let port_refs: Vec<&str> = port_layer_names.iter().map(|n| n.as_str()).collect();
                let tree = build_namespace_tree(&port_refs);
                let mut tree_out = String::new();
                render_plain_tree(&tree, 0, &mut tree_out);
                for line in tree_out.lines() {
                    let _ = writeln!(body, "{GUTTER}  {line}");
                }
            }
            body.push('\n');
            body.push_str(&learn);
            // Module names come from project source: sanitise before framing.
            Screen::new(Stream::Stdout)
                .guttered(crate::style::TerminalSafe::sanitize(&body).as_str())
                .emit();
        }
    }
    Ok(())
}

/// The page kinds written to be read, in the order a newcomer reads them, each
/// with its label and site section.
const fn curated_sections() -> [(DocKind, &'static str, NavSection); 4] {
    use crate::text;
    [
        (DocKind::Guide, text::site_guides(), NavSection::Guide),
        (DocKind::Topic, text::site_topics(), NavSection::Topic),
        (DocKind::Idiom, text::site_idioms(), NavSection::Idiom),
        (
            DocKind::Construct,
            text::site_constructs(),
            NavSection::Construct,
        ),
    ]
}

/// The widest line of page names the human listing wraps to.
const LEARN_LINE_CHARS: usize = 72;

/// The curated pages of `bundle`, for the human `ipe doc list`: each kind's
/// names, wrapped, under the term that opens one of them.
fn learn_section(bundle: &DocBundle) -> String {
    use crate::style::GUTTER;

    let mut out = String::new();
    for (kind, label, _) in curated_sections() {
        let keys: Vec<&str> = bundle
            .entries_for_kind(kind)
            .map(|entry| entry.key.as_str())
            .collect();
        if keys.is_empty() {
            continue;
        }
        let _ = writeln!(
            out,
            "{GUTTER}{label} ({}), open one with `ipe doc {}:<name>`:\n",
            keys.len(),
            kind.prefix()
        );
        let mut line = String::new();
        for key in keys {
            if !line.is_empty() && line.len() + 2 + key.len() > LEARN_LINE_CHARS {
                let _ = writeln!(out, "{GUTTER}  {line}");
                line.clear();
            }
            if !line.is_empty() {
                line.push_str("  ");
            }
            line.push_str(key);
        }
        let _ = writeln!(out, "{GUTTER}  {line}\n");
    }
    out
}

/// The `--plain` module listing: one name per line, each a terminal-inert single line, since a
/// project module name comes from a file name.
fn module_list_plain(names: &[&String]) -> String {
    let mut out = String::new();
    for name in names {
        let _ = writeln!(out, "{}", crate::style::TerminalLine::sanitize(name));
    }
    out
}

/// The module names `list` shows ahead of the standard library.
struct ProjectNames {
    /// Every project and dependency module name, sorted.
    names: Vec<String>,
    /// The owning package of each dependency module name.
    owners: BTreeMap<String, String>,
}

/// The project and dependency module names `list` shows for `target`.
///
/// # Errors
/// The refusal of a package or named tree that cannot be read.
fn list_project_names(target: &ListTarget, scope: &ProjectScope) -> Result<ProjectNames, CliError> {
    Ok(match target {
        ListTarget::Cwd => ProjectNames {
            names: scope.names()?,
            owners: scope.owners()?,
        },
        ListTarget::Named(path) => {
            let tree = DocTree::read(path)?;
            ProjectNames {
                names: module_names(&tree.documented),
                owners: dotted_owners(&tree),
            }
        }
    })
}

/// The dependency owners of `tree`, keyed by dotted module name.
fn dotted_owners(tree: &DocTree) -> BTreeMap<String, String> {
    tree.owners
        .iter()
        .map(|(module, package)| (module.join("."), package.clone()))
        .collect()
}

/// The dependency module names of `owners`, grouped by owning package.
fn modules_by_package(owners: &BTreeMap<String, String>) -> BTreeMap<&str, Vec<&str>> {
    let mut packages: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (module, package) in owners {
        packages
            .entry(package.as_str())
            .or_default()
            .push(module.as_str());
    }
    packages
}

/// The `dependencyModules` array of the machine listing: each module with its
/// owning package.
fn dependency_modules_json(owners: &BTreeMap<String, String>) -> String {
    let entries: Vec<String> = owners
        .iter()
        .map(|(module, package)| {
            crate::cli_args::json::object(&[
                ("module", crate::cli_args::json::string(module)),
                ("package", crate::cli_args::json::string(package)),
            ])
        })
        .collect();
    crate::cli_args::json::array(&entries)
}

/// The dotted names of every module a walk discovered, sorted.
fn module_names(walked: &WalkedTree) -> Vec<String> {
    let mut names: Vec<String> = walked.modules.keys().map(|p| p.join(".")).collect();
    names.sort();
    names
}

/// The current directory's package as one `ipe doc` command may consult it.
///
/// Built once per command and read lazily: nothing is resolved until a
/// non-reserved name is asked, a package's `src/` is walked at most once, and
/// the walked package is type-checked at most once and only for a discovered
/// module name. A directory with no `package.ipe` holds no project module and
/// is never walked. Every other refusal is returned to the asker; only a
/// settled outcome is kept, so the error type needs no `Clone`, and a later
/// ask meets the same refusal again.
pub(crate) struct ProjectScope {
    /// The directory resolved: the current one in production.
    dir: PathBuf,
    /// Whether reads under this scope show a terminal spinner.
    indicator: Indicator,
    /// The settled resolution, set on the first non-reserved ask.
    resolved: OnceCell<Resolved>,
    /// How many reads each step ran, for the at-most-once proofs.
    #[cfg(test)]
    calls: ScopeCalls,
}

/// A settled [`ProjectScope`] resolution.
enum Resolved {
    /// The directory holds no `package.ipe`: no project module exists, nothing was walked.
    NoPackage,
    /// A package: its source snapshot's documented modules and their documentation, typed lazily.
    Package {
        /// The package's `src/` and dependency modules as read.
        tree: DocTree,
        /// The documented modules, set by the first type-check that succeeds.
        typed: OnceCell<Vec<ModuleDoc>>,
    },
}

/// The read counts of one [`ProjectScope`].
#[cfg(test)]
#[derive(Default)]
struct ScopeCalls {
    /// Walks of a resolved package's `src/`.
    discovers: std::cell::Cell<usize>,
    /// Type-checks of a walked package.
    type_checks: std::cell::Cell<usize>,
}

impl ProjectScope {
    /// The scope of the current directory; reads nothing yet.
    pub(crate) fn at_cwd(indicator: Indicator) -> Self {
        Self::at(Path::new(DEFAULT_PATH), indicator)
    }

    /// The scope of `dir`; reads nothing yet.
    pub(crate) fn at(dir: &Path, indicator: Indicator) -> Self {
        Self {
            dir: dir.to_path_buf(),
            indicator,
            resolved: OnceCell::new(),
            #[cfg(test)]
            calls: ScopeCalls::default(),
        }
    }

    /// The documented project module named `name`, if the package has one.
    ///
    /// A reserved-namespace name is never a project module, so it resolves
    /// nothing. A name no discovered module carries misses without a
    /// type-check.
    ///
    /// # Errors
    /// A package that cannot be resolved, read, or type-checked.
    pub(crate) fn module(&self, name: &str) -> Result<Option<&ModuleDoc>, CliError> {
        if in_reserved_namespace(name) {
            return Ok(None);
        }
        let Resolved::Package { tree, typed } = self.resolved()? else {
            return Ok(None);
        };
        if !tree
            .documented
            .modules
            .keys()
            .any(|path| path.join(".") == name)
        {
            return Ok(None);
        }
        Ok(self.typed(tree, typed)?.iter().find(|m| m.name == name))
    }

    /// Every documented project module; none outside a package.
    ///
    /// # Errors
    /// A package that cannot be resolved, read, or type-checked.
    pub(crate) fn all(&self) -> Result<&[ModuleDoc], CliError> {
        match self.resolved()? {
            Resolved::NoPackage => Ok(&[]),
            Resolved::Package { tree, typed } => self.typed(tree, typed),
        }
    }

    /// Every discovered project module name, sorted, without a type-check.
    ///
    /// # Errors
    /// A package that cannot be resolved or read.
    pub(crate) fn names(&self) -> Result<Vec<String>, CliError> {
        Ok(match self.resolved()? {
            Resolved::NoPackage => Vec::new(),
            Resolved::Package { tree, .. } => module_names(&tree.documented),
        })
    }

    /// The owning package of each discovered dependency module name.
    ///
    /// # Errors
    /// A package that cannot be resolved or read.
    pub(crate) fn owners(&self) -> Result<BTreeMap<String, String>, CliError> {
        Ok(match self.resolved()? {
            Resolved::NoPackage => BTreeMap::new(),
            Resolved::Package { tree, .. } => dotted_owners(tree),
        })
    }

    /// The settled resolution, resolving the directory on first use.
    fn resolved(&self) -> Result<&Resolved, CliError> {
        if let Some(resolved) = self.resolved.get() {
            return Ok(resolved);
        }
        let resolved = self.resolve()?;
        Ok(self.resolved.get_or_init(|| resolved))
    }

    /// Resolve the directory by the project SSOT and read a package's sources.
    ///
    /// Only [`CliError::NoManifest`] means "not a package"; any other refusal
    /// is a package the user meant, reported.
    fn resolve(&self) -> Result<Resolved, CliError> {
        let root = match ProjectRoot::resolve(RootArg::at(&self.dir)) {
            Ok(root) => root,
            Err(CliError::NoManifest { .. }) => return Ok(Resolved::NoPackage),
            Err(refused) => return Err(refused),
        };
        #[cfg(test)]
        bump(&self.calls.discovers);
        let tree =
            crate::progress::while_pending(self.indicator, text::doc_lookup_pending(), || {
                DocTree::of_project(&root)
            })?;
        Ok(Resolved::Package {
            tree,
            typed: OnceCell::new(),
        })
    }

    /// The package's documented modules, type-checking `tree` on first use.
    fn typed<'a>(
        &self,
        tree: &DocTree,
        typed: &'a OnceCell<Vec<ModuleDoc>>,
    ) -> Result<&'a [ModuleDoc], CliError> {
        if let Some(docs) = typed.get() {
            return Ok(docs);
        }
        #[cfg(test)]
        bump(&self.calls.type_checks);
        let docs =
            crate::progress::while_pending(self.indicator, text::doc_lookup_pending(), || {
                project_module_docs(tree)
            })?;
        Ok(typed.get_or_init(|| docs))
    }
}

/// Count one more read.
#[cfg(test)]
fn bump(count: &std::cell::Cell<usize>) {
    count.set(count.get().saturating_add(1));
}

/// Write a single [`ModuleDoc`] to stdout as one doc page.
fn render_module_human(module: &ModuleDoc, index: &AnchorIndex) {
    use crate::screen::{Screen, Stream};
    let mut screen = Screen::new(Stream::Stdout);
    let page = module_page(module, index, screen.doc_width(), screen.palette());
    screen.doc(&page).emit();
}

/// One module's page, laid out by [`crate::doc_terminal::render`]: the module's doc comment,
/// then each exposed type and value as a code line over its own doc comment.
///
/// Every doc comment is read as Markdown, the same as a member's page, so none reaches the
/// terminal as raw source.
fn module_page(
    module: &ModuleDoc,
    index: &AnchorIndex,
    width: crate::doc_terminal::Width,
    palette: &crate::style::Palette,
) -> crate::doc_terminal::DocText {
    use ipe_docs::markdown::Block;
    use ipe_docs::markdown::parse::parse_blocks;

    let comment = |md: &str| parse_blocks(&crate::doc_fence::fence_indented_code(md));
    let mut blocks: Vec<Block> = Vec::new();
    if let Some(of) = stdlib_port_layer_of(&module.name) {
        blocks.push(Block::Para(
            crate::text::site_port_layer_banner(&of).to_string(),
        ));
    }
    blocks.extend(comment(&module.comment));
    for union in &module.unions {
        blocks.push(Block::Code(union.declaration()));
        blocks.extend(comment(&union.comment));
    }
    for value in &module.values {
        let mut signature = String::new();
        for piece in value.signature.pieces(index) {
            match piece {
                SigPiece::Text(text) | SigPiece::Link { text, .. } => signature.push_str(&text),
            }
        }
        blocks.push(Block::Code(format!("{} : {signature}", value.name)));
        blocks.extend(comment(&value.comment));
    }
    crate::doc_terminal::render(
        &crate::style::TerminalLine::sanitize(&module.name),
        None,
        &blocks,
        width,
        palette,
    )
}

/// What an `ipe doc <Module>` query opens.
#[derive(Debug)]
pub(crate) enum ModuleQuery {
    /// A project or stdlib module.
    Module(ModuleDoc),
    /// One member of a module: `Module.member`.
    Member(ModuleDoc, String),
    /// The short name matched more than one dotted module; every match, sorted.
    Ambiguous(Vec<String>),
    /// No module and no member.
    Miss,
}

/// Resolve an `ipe doc <Module>` query against `scope` and the stdlib.
///
/// The project wins over the stdlib on a name collision. A name that is no
/// module tries a `Module.member` resolution.
///
/// # Errors
///
/// The refusal of a package that cannot be read or typed, or the error of a
/// stdlib module that fails to extract.
pub(crate) fn resolve_module_query(
    module_name: &str,
    scope: &ProjectScope,
) -> Result<ModuleQuery, CliError> {
    // The stdlib side is resolved lazily so a single-name query type-checks
    // one module, not every compiled-source module.
    if let Some(module) = scope.module(module_name)? {
        return Ok(ModuleQuery::Module(module.clone()));
    }
    Ok(match query_single_stdlib_module(module_name)? {
        StdlibModuleLookup::Found(module) => ModuleQuery::Module(module),
        StdlibModuleLookup::Ambiguous(candidates) => ModuleQuery::Ambiguous(candidates),
        StdlibModuleLookup::Miss => match resolve_member(module_name, scope)? {
            MemberResolution::Found(owner, member) => ModuleQuery::Member(owner, member),
            MemberResolution::Ambiguous(candidates) => ModuleQuery::Ambiguous(candidates),
            MemberResolution::Miss => resolve_module_alias(module_name)?,
        },
    })
}

/// Resolve a partial module path past its short name (`Input` for
/// `Ipe.Ui.Input`), by [`module_suffixes`].
///
/// Consulted only past every exact reading: a full or short module name, a
/// member, and a type or constructor of the same spelling each keep the term.
/// A path more than one module ends with opens none and lists them all.
///
/// # Errors
/// [`CliError`] when the member index or the matched module cannot be built.
fn resolve_module_alias(term: &str) -> Result<ModuleQuery, CliError> {
    let aliased: Vec<String> = stdlib_module_names()
        .into_iter()
        .filter(|dotted| module_suffixes(dotted).any(|suffix| suffix == term))
        .collect();
    if aliased.is_empty() || build_doc_index()?.0.resolve(term).is_some() {
        return Ok(ModuleQuery::Miss);
    }
    let [dotted] = aliased.as_slice() else {
        return Ok(ModuleQuery::Ambiguous(aliased));
    };
    Ok(match query_single_stdlib_module(dotted)? {
        StdlibModuleLookup::Found(module) => ModuleQuery::Module(module),
        StdlibModuleLookup::Ambiguous(candidates) => ModuleQuery::Ambiguous(candidates),
        StdlibModuleLookup::Miss => ModuleQuery::Miss,
    })
}

/// Query one module's API and render it per `format`.
///
/// Resolves `term` as [`resolve_module_query`] does, against the stdlib and the
/// working directory's package. Errors with a typed message on an unknown
/// module.
fn query_module(
    term: &DocQuery,
    scope: &ProjectScope,
    format: OutputFormat,
) -> Result<(), CliError> {
    let module_name = term.text();
    match resolve_module_query(module_name, scope)? {
        ModuleQuery::Module(module) => {
            render_query_module(&module, format);
            Ok(())
        }
        ModuleQuery::Member(owner, member) => {
            // A built-in type a module re-exports opens as the built-in it
            // is, never as an empty member page of the re-exporting module.
            if names_builtin(&member) {
                let (members, mut kernel) = build_doc_index()?;
                if let Some(MemberHit::One(row)) = members.resolve(module_name)
                    && !matches!(row, Row::Member { .. })
                {
                    return render_row(row, &mut kernel, format);
                }
            }
            render_member(&owner, &member, format);
            Ok(())
        }
        ModuleQuery::Ambiguous(candidates) => {
            Err(ambiguous_module_error(module_name, &candidates, format))
        }
        ModuleQuery::Miss => {
            // A capitalised term no module answers may still name a built-in
            // type or constructor (`SqlValue`, `SqlInt`, `Tea.WebApp`).
            let (members, mut kernel) = build_doc_index()?;
            match members.resolve(module_name) {
                Some(MemberHit::One(row)) => render_row(row, &mut kernel, format),
                Some(MemberHit::Ambiguous(rows)) => {
                    let index = build_index()?;
                    Err(shared_key_error(module_name, &rows, &index, format)?)
                }
                None => {
                    let bundle = build_doc_bundle(&DocsOverlay::Embedded)?;
                    Err(doc_miss(term, &bundle, format))
                }
            }
        }
    }
}

/// Whether `name` is a built-in type's or a built-in constructor's name, so
/// a member lookup under it may answer with a built-in row.
fn names_builtin(name: &str) -> bool {
    ipe_kernels::BUILTIN_TYPES
        .iter()
        .any(|row| row.name() == name)
        || ipe_canon::builtins::BUILTIN_UNIONS
            .iter()
            .any(|union| union.ctors.iter().any(|(ctor, _, _)| *ctor == name))
}

/// A module's `--plain` listing, flush-left, one entry per line: `type Name a` for a type and
/// `name : signature` for a value. Names and signatures come from project source, so each line
/// is terminal-inert and none can break into a second.
fn module_plain(module: &ModuleDoc) -> String {
    use crate::style::TerminalLine;
    let mut out = String::new();
    for union in &module.unions {
        let line = union.declaration();
        let _ = writeln!(out, "{}", TerminalLine::sanitize(&line));
    }
    for value in &module.values {
        let line = format!("{} : {}", value.name, value.signature.text());
        let _ = writeln!(out, "{}", TerminalLine::sanitize(&line));
    }
    out
}

/// Render a resolved module's API per `format`.
fn render_query_module(module: &ModuleDoc, format: OutputFormat) {
    // Build a single-module DocsJson for the anchor index (cross-reference
    // resolution within this module's own types).
    let docs = DocsJson {
        version: DOCS_JSON_VERSION,
        modules: vec![module.clone()],
        disclosure: None,
    };
    let index = AnchorIndex::build(&docs);

    match format {
        OutputFormat::Plain => {
            crate::screen::emit_machine(crate::screen::Stream::Stdout, &module_plain(module));
        }
        OutputFormat::Json => {
            let mut out = String::new();
            render_module_json(&mut out, module, &index);
            emit_doc_record("ipe.cli.doc-module/1", &out);
        }
        OutputFormat::Human => {
            render_module_human(module, &index);
        }
    }
}

/// Assemble one [`ModuleDoc`] from its checked API surface and its scanned
/// doc-comments.
fn module_doc(
    module_path: &ModulePath,
    api: &ModuleApi,
    comments: &DocComments,
    kind: ModuleKind,
) -> ModuleDoc {
    let unions = api
        .unions
        .iter()
        .map(|(name, union)| union_doc(name, union, comments))
        .collect();
    // Read the resolved types, never `api.values`' pre-rendered strings: the
    // checker's `Ty` has already lost `Task`'s error channel by the time it
    // reaches `TyDoc` (see `restore_task_error_channel`), so a string rendered
    // upstream of that restoration is stale. Every rendering derives from the
    // one restored type.
    let values = api
        .value_types
        .iter()
        .map(|(name, ty)| ValueDoc {
            name: name.clone(),
            signature: ValueSignature::Resolved(restore_task_error_channel(ty.clone())),
            comment: comments.get(name).unwrap_or_default(),
        })
        .collect();
    ModuleDoc {
        name: module_path.join("."),
        kind,
        comment: comments.module.clone(),
        unions,
        values,
    }
}

/// Assemble one [`UnionDoc`] from its checked shape and its scanned comment.
fn union_doc(name: &str, union: &UnionApi, comments: &DocComments) -> UnionDoc {
    let ctors = union
        .ctors
        .iter()
        .map(|(ctor_name, args)| CtorDoc {
            name: ctor_name.clone(),
            args: args.clone(),
            arg_types: union.ctor_types.get(ctor_name).cloned().unwrap_or_default(),
        })
        .collect();
    UnionDoc {
        name: name.to_owned(),
        params: union.params,
        shape: TypeShape::Union(ctors),
        comment: comments.get(name).unwrap_or_default(),
    }
}

/// The doc-comments scanned out of one module's source: the module header's own
/// comment and a per-binding-name map.
#[derive(Debug, Default, PartialEq, Eq)]
struct DocComments {
    /// The doc-comment directly above the `module` header, empty when absent.
    module: String,
    /// Exported name → its doc-comment (`{-| … -}` or `-- |`). A name is a
    /// top-level value or a type; its comment sits directly above it.
    bindings: BTreeMap<String, String>,
}

impl DocComments {
    /// The doc-comment for `name`, or an empty string when it has none.
    fn get(&self, name: &str) -> Option<String> {
        self.bindings.get(name).cloned()
    }

    /// These comments with every terminal hazard removed: the form untrusted
    /// (dependency) prose takes before any renderer reads it.
    fn without_hazards(self) -> Self {
        let inert = |text: String| {
            crate::style::TerminalSafe::sanitize(&text)
                .as_str()
                .to_owned()
        };
        Self {
            module: inert(self.module),
            bindings: self
                .bindings
                .into_iter()
                .map(|(name, text)| (name, inert(text)))
                .collect(),
        }
    }
}

/// Read one module's doc-comments through the shared extractor
/// ([`ipe_docs::stdlib_docs::extract_module_doc`]), the one reader of both the
/// `{-| … -}` and the `-- |` forms, so `ipe doc` and the generated reference
/// show the same prose for the same declaration.
///
/// A doc-comment attaches to the declaration directly below it (no blank line
/// between); the module header's comment sits directly above `module`.
fn scan_doc_comments(src: &str) -> DocComments {
    let doc = ipe_docs::stdlib_docs::extract_module_doc("", src);
    DocComments {
        module: doc.module_doc.unwrap_or_default(),
        bindings: doc
            .exports
            .into_iter()
            .filter_map(|export| export.doc.map(|text| (export.name, text)))
            .collect(),
    }
}

/// The set of type constructors this package documents, so a reference in a
/// signature can be resolved to an in-package definition (and only then linked).
///
/// A `(module, type-name)` pair is present exactly when that module exposes that
/// union type. A `TyDoc::Con` whose resolved `(module, name)` is absent — a
/// built-in like `Int`, or a type from another package — is left as plain text,
/// never a dangling link.
struct AnchorIndex {
    types: BTreeSet<(String, String)>,
}

impl AnchorIndex {
    /// Build the index from every module's exposed union types.
    fn build(docs: &DocsJson) -> Self {
        let mut types = BTreeSet::new();
        for module in &docs.modules {
            for union in &module.unions {
                types.insert((module.name.clone(), union.name.clone()));
            }
        }
        Self { types }
    }

    /// The link target for a type constructor resolved to `(module, name)`, or
    /// `None` when it is not documented in this package.
    fn type_ref(&self, module: &str, name: &str) -> Option<TypeRef> {
        if self.types.contains(&(module.to_owned(), name.to_owned())) {
            Some(TypeRef {
                module: module.to_owned(),
                name: name.to_owned(),
            })
        } else {
            None
        }
    }
}

/// A resolved, in-package type reference — the address a cross-reference links
/// to. The anchor is `Module#Name`, identical across json, Markdown, and HTML.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TypeRef {
    module: String,
    name: String,
}

impl TypeRef {
    /// The stable logical anchor `Module#Name`, shared by every rendering — the
    /// address a `docs.json` consumer records.
    fn anchor(&self) -> String {
        format!("{}#{}", self.module, self.name)
    }

    /// The physical link to this entry within a rendered site of extension `ext`
    /// (`html` or `md`): `Module-stem.ext#Name`. Deterministic from the logical
    /// anchor, so json / Markdown / HTML all point at the one entry.
    fn href(&self, ext: &str) -> String {
        format!("{}.{ext}#{}", module_stem(&self.module), self.name)
    }
}

/// The stem of a module's page filename (`Ipe.String` → `Ipe-String`), shared by
/// its `.md` and `.html` pages so an anchor address is the same in both.
fn module_stem(module: &str) -> String {
    module.replace('.', "-")
}

/// The one canonical href for a bundle entry, relative to a page whose distance
/// from the site root is `base` (`""` at the root, `"../"` one level deep).
///
/// This is the single source of truth every link builder shares — the search
/// script, the index pages, and page emission — so a link and the file it points
/// at are computed identically and can never drift (issue #1874, item 9):
///
/// - A **module** page lives at the root as `<Module-stem>.html`.
/// - A **symbol** no module page anchors lives at [`symbol_page_key`]; one a
///   module page does anchor is linked through [`symbol_href`].
/// - Every other kind lives at `<kind>/<key>.html`.
fn entry_href(kind: crate::doc_bundle::DocKind, key: &str, base: &str) -> String {
    use crate::doc_bundle::DocKind;
    match kind {
        DocKind::Module => format!("{base}{}.html", module_stem(key)),
        DocKind::Symbol => format!("{base}{}", symbol_page_key(key)),
        _ => format!("{base}{}/{key}.html", kind.prefix()),
    }
}

/// The root-relative href of every symbol a bundled module's page anchors, by
/// its `Module.name` key.
fn module_anchor_hrefs(docs: &DocsJson) -> BTreeMap<String, String> {
    docs.modules
        .iter()
        .filter(|module| module.kind != ModuleKind::Local)
        .flat_map(|module| {
            let stem = module_stem(&module.name);
            module
                .unions
                .iter()
                .map(|u| &u.name)
                .chain(module.values.iter().map(|v| &v.name))
                .map(move |name| {
                    (
                        format!("{}.{name}", module.name),
                        format!("{stem}.html#{name}"),
                    )
                })
        })
        .collect()
}

/// Where the site documents symbol `key`, relative to the site root: its anchor
/// on a module page, else a page of its own (a built-in type, a constructor, an
/// operator).
fn symbol_href(key: &str, anchored: &BTreeMap<String, String>) -> String {
    anchored
        .get(key)
        .cloned()
        .unwrap_or_else(|| symbol_page_key(key))
}

/// The site-map key of a symbol's own page.
///
/// The slug is filename-safe and distinct for distinct keys, also on a file
/// system that folds case: an uppercase letter is written as `-` and its
/// lowercase form, and a key holding any other character than an identifier's
/// (an operator) is written as `--` and its bytes in hex.
fn symbol_page_key(key: &str) -> String {
    let plain = !key.starts_with('.')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    let mut slug = String::new();
    if plain {
        for c in key.chars() {
            if c.is_ascii_uppercase() {
                slug.push('-');
            }
            slug.push(c.to_ascii_lowercase());
        }
    } else {
        slug.push_str("--");
        for byte in key.bytes() {
            let _ = write!(slug, "{byte:02x}");
        }
    }
    format!("symbol/{slug}.html")
}

/// The site-map key (never base-relative) for a bundle entry's generated file —
/// the flat path the serve loop and the on-disk writer store it under. Modules
/// render from the docs model and a symbol's page depends on the module pages
/// ([`render_symbol_pages`]), so this returns `None` for both.
fn entry_page_key(kind: crate::doc_bundle::DocKind, key: &str) -> Option<String> {
    use crate::doc_bundle::DocKind;
    match kind {
        DocKind::Module | DocKind::Symbol => None,
        _ => Some(format!("{}/{key}.html", kind.prefix())),
    }
}

/// One piece of a rendered signature: either plain text, or an in-package type
/// reference to link. A [`TyDoc`] renders to a flat sequence of these, so a
/// renderer emits links (HTML `<a>`, Markdown `[…](…)`) without re-parsing the
/// string.
enum SigPiece {
    /// Literal text (punctuation, arrows, variables, built-in type names).
    Text(String),
    /// An in-package type name that links to its definition.
    Link { text: String, target: TypeRef },
}

/// Render a value's signature [`TyDoc`] into a flat piece sequence, linking every
/// type constructor that resolves to an in-package definition.
fn signature_pieces(ty: &TyDoc, index: &AnchorIndex) -> Vec<SigPiece> {
    let mut pieces = Vec::new();
    let heads = HeadStyle::of(ty);
    push_ty(ty, Some(index), &heads, Prec::Top, &mut pieces);
    pieces
}

/// How one signature spells its type-constructor heads.
///
/// A head renders bare (`Path`, `Timestamp`), the form a user writes in an
/// annotation, unless two distinct `(module, name)` heads in the same signature
/// share that bare name: then every module-homed head of that name renders
/// qualified (`Ipe.Http.Options`), so `A.Thing -> B.Thing` never reads as one
/// type.
struct HeadStyle {
    /// Bare names more than one distinct head in the signature carries.
    ambiguous: BTreeSet<Box<str>>,
}

impl HeadStyle {
    fn of(ty: &TyDoc) -> Self {
        let mut homes: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        collect_heads(ty, &mut homes);
        Self {
            ambiguous: homes
                .into_iter()
                .filter(|(_, modules)| modules.len() > 1)
                .map(|(name, _)| name.into())
                .collect(),
        }
    }

    /// The displayed text for the head `(module, name)`.
    fn head(&self, module: &str, name: &str) -> String {
        if module.is_empty() || !self.ambiguous.contains(name) {
            name.to_owned()
        } else {
            format!("{module}.{name}")
        }
    }
}

/// Every type-constructor head in `ty`, grouped by bare name → its modules.
fn collect_heads<'a>(ty: &'a TyDoc, homes: &mut BTreeMap<&'a str, BTreeSet<&'a str>>) {
    match ty {
        TyDoc::Unit | TyDoc::Var(_) => {}
        TyDoc::Con { module, name, args } => {
            homes.entry(name).or_default().insert(module);
            for arg in args {
                collect_heads(arg, homes);
            }
        }
        TyDoc::Fun(a, b) => {
            collect_heads(a, homes);
            collect_heads(b, homes);
        }
        TyDoc::Tuple(elems) => {
            for elem in elems {
                collect_heads(elem, homes);
            }
        }
        TyDoc::Record(fields) => {
            for (_, field_ty) in fields {
                collect_heads(field_ty, homes);
            }
        }
    }
}

/// Render a signature [`TyDoc`] into flat text with no cross-reference links —
/// the form [`ValueDoc::signature`] stores, read directly by `OutputFormat::Plain`
/// and the `docs.json` `"signature"` field.
///
/// Shares [`push_ty`]'s walk with the linked Markdown/HTML rendering (single
/// source of truth for the displayed text): a [`SigPiece::Text`] and a
/// [`SigPiece::Link`] always carry identical display text, only one wrapped in
/// link markup, so the flat string and the linked rendering can never drift
/// apart the way two independently-written renderers could.
pub(crate) fn plain_signature(ty: &TyDoc) -> String {
    plain_at(ty, Prec::Top)
}

/// The link-free rendering of `ty` as a constructor argument: an application
/// or an arrow parenthesised, `(List a)`.
fn arg_signature(ty: &TyDoc) -> String {
    plain_at(ty, Prec::Arg)
}

/// The link-free rendering of `ty` at precedence `prec`.
fn plain_at(ty: &TyDoc, prec: Prec) -> String {
    let mut pieces = Vec::new();
    let heads = HeadStyle::of(ty);
    push_ty(ty, None, &heads, prec, &mut pieces);
    let mut out = String::new();
    for piece in &pieces {
        match piece {
            SigPiece::Text(t) => out.push_str(t),
            SigPiece::Link { text, .. } => out.push_str(text),
        }
    }
    out
}

/// Precedence context for parenthesising, mirroring [`render_ty`]'s own rules so
/// the linked rendering reads identically to the flat string.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Prec {
    /// Top level — no parentheses added.
    Top,
    /// Left of an arrow — a nested arrow is parenthesised.
    FunLhs,
    /// A constructor argument — a nested application or arrow is parenthesised.
    Arg,
}

/// Append literal text to the piece sequence, coalescing with a trailing text
/// piece so links stay whole tokens.
fn push_text(pieces: &mut Vec<SigPiece>, text: &str) {
    if let Some(SigPiece::Text(last)) = pieces.last_mut() {
        last.push_str(text);
    } else {
        pieces.push(SigPiece::Text(text.to_owned()));
    }
}

/// Walk a [`TyDoc`] at the given precedence, emitting text and link pieces.
///
/// `index` is `None` for [`plain_signature`]'s link-free rendering — every
/// `TyDoc::Con` then falls through to its `None` arm below, so the two call
/// sites differ only in whether a resolved reference becomes a [`SigPiece::Link`]
/// or stays [`SigPiece::Text`], never in the text itself.
///
/// A constructor's head renders as `heads` spells it ([`HeadStyle::head`]):
/// bare, the one style a user writes in an annotation whether the `Ty::Con`'s
/// `module` field is empty (`Path`) or not (`Timestamp`, `ByteSize`), and
/// qualified only where the signature holds two distinct heads of one name.
/// Link resolution is unaffected: [`AnchorIndex::type_ref`] keys off the real
/// `(module, name)` pair, never the displayed text.
fn push_ty(
    ty: &TyDoc,
    index: Option<&AnchorIndex>,
    heads: &HeadStyle,
    prec: Prec,
    pieces: &mut Vec<SigPiece>,
) {
    match ty {
        TyDoc::Unit => push_text(pieces, "()"),
        TyDoc::Var(v) => push_text(pieces, v),
        TyDoc::Con { module, name, args } => {
            let parens = prec == Prec::Arg && !args.is_empty();
            if parens {
                push_text(pieces, "(");
            }
            let head = heads.head(module, name);
            match index.and_then(|idx| idx.type_ref(module, name)) {
                Some(target) => pieces.push(SigPiece::Link { text: head, target }),
                None => push_text(pieces, &head),
            }
            for arg in args {
                push_text(pieces, " ");
                push_ty(arg, index, heads, Prec::Arg, pieces);
            }
            if parens {
                push_text(pieces, ")");
            }
        }
        TyDoc::Fun(a, b) => {
            let parens = prec != Prec::Top;
            if parens {
                push_text(pieces, "(");
            }
            push_ty(a, index, heads, Prec::FunLhs, pieces);
            push_text(pieces, " -> ");
            push_ty(b, index, heads, Prec::Top, pieces);
            if parens {
                push_text(pieces, ")");
            }
        }
        TyDoc::Tuple(elems) => {
            push_text(pieces, "(");
            for (i, e) in elems.iter().enumerate() {
                if i > 0 {
                    push_text(pieces, ", ");
                }
                push_ty(e, index, heads, Prec::Top, pieces);
            }
            push_text(pieces, ")");
        }
        TyDoc::Record(fields) => {
            if fields.is_empty() {
                push_text(pieces, "{}");
                return;
            }
            push_text(pieces, "{ ");
            for (i, (fname, fty)) in fields.iter().enumerate() {
                if i > 0 {
                    push_text(pieces, ", ");
                }
                push_text(pieces, &format!("{fname} : "));
                push_ty(fty, index, heads, Prec::Top, pieces);
            }
            push_text(pieces, " }");
        }
    }
}

/// The distinct in-package type references a signature resolves to, in
/// first-seen order — the structured cross-references `docs.json` records.
fn signature_references(ty: &TyDoc, index: &AnchorIndex) -> Vec<TypeRef> {
    let mut refs = Vec::new();
    for piece in signature_pieces(ty, index) {
        if let SigPiece::Link { target, .. } = piece
            && !refs.contains(&target)
        {
            refs.push(target);
        }
    }
    refs
}

/// The renderings for one `ipe doc` generate call, split by format subdirectory.
///
/// Returns three maps keyed by bare filename (no subfolder prefix):
/// - `json_files`: the `docs.json` source of truth
/// - `markdown_files`: per-module `.md` pages + the Markdown index
/// - `html_files`: the self-contained HTML site (`index.html`, per-module
///   pages, `style.css`, per-kind index pages)
///
/// The caller writes each map into its matching `<base>/json/`,
/// `<base>/markdown/`, or `<base>/html/` subfolder. Cross-links within each
/// format are relative to that subfolder (e.g. HTML `<a href="Ipe-List.html">`
/// resolves within `html/`; Markdown `[…](Ipe-List.md)` within `markdown/`).
/// The `docs.json` cross-reference anchors are format-neutral logical
/// addresses, identical across all three renderings.
/// Resolve a page-relative href against the directory its page lives in,
/// dropping any `#fragment`, to the flat site-map key it must hit. `..` walks
/// up, `.`/empty segments are ignored.
fn resolve_site_href(page_key: &str, href: &str) -> String {
    let target = href.split('#').next().unwrap_or(href);
    let dir = page_key.rsplit_once('/').map_or("", |(d, _)| d);
    let mut parts: Vec<&str> = Vec::new();
    if !dir.is_empty() {
        parts.extend(dir.split('/'));
    }
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// The `id`s each generated page defines, keyed by the page's site path.
type SiteAnchors<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

fn site_anchors(site: &BTreeMap<String, String>) -> SiteAnchors<'_> {
    site.iter()
        .map(|(key, html)| (key.as_str(), element_ids(html)))
        .collect()
}

/// Every `id="…"` value in `html`. Page text is escaped, so a literal quote
/// after `id=` only ever opens an attribute.
fn element_ids(html: &str) -> BTreeSet<&str> {
    html.split(" id=\"")
        .skip(1)
        .filter_map(|rest| rest.split_once('"').map(|(id, _)| id))
        .collect()
}

/// What the site does with one link.
#[derive(Debug, PartialEq, Eq)]
enum LinkFate {
    Keep,
    /// Point at this href instead.
    Rewrite(String),
    /// The fragment names no element on its page. `page_href` is that page,
    /// when the href named one.
    MissingAnchor {
        page_href: Option<String>,
    },
    /// The site generates no such page.
    MissingPage,
}

fn link_fate(page_key: &str, href: &str, anchors: &SiteAnchors<'_>) -> LinkFate {
    if href.is_empty()
        || ["http://", "https://", "mailto:"]
            .iter()
            .any(|scheme| href.starts_with(scheme))
    {
        return LinkFate::Keep;
    }
    let (path, fragment) = match href.split_once('#') {
        Some((path, fragment)) => (path, Some(fragment)),
        None => (href, None),
    };
    let has_anchor = |page: &str| {
        fragment.is_none_or(|f| {
            f.is_empty()
                || anchors.get(page).is_some_and(|ids| {
                    // The href may carry the name raw where the id is escaped.
                    ids.contains(f) || ids.contains(html::escape(f).as_str())
                })
        })
    };
    if path.is_empty() {
        return if has_anchor(page_key) {
            LinkFate::Keep
        } else {
            LinkFate::MissingAnchor { page_href: None }
        };
    }
    let target = resolve_site_href(page_key, path);
    if target.is_empty() {
        return LinkFate::Keep;
    }
    if anchors.contains_key(target.as_str()) {
        return if has_anchor(&target) {
            LinkFate::Keep
        } else {
            LinkFate::MissingAnchor {
                page_href: Some(path.to_owned()),
            }
        };
    }
    let Some(page_href) = curated_page_href(page_key, path, anchors) else {
        return LinkFate::MissingPage;
    };
    if !has_anchor(&resolve_site_href(page_key, &page_href)) {
        return LinkFate::MissingAnchor {
            page_href: Some(page_href),
        };
    }
    LinkFate::Rewrite(match fragment {
        Some(fragment) => format!("{page_href}#{fragment}"),
        None => page_href,
    })
}

/// The generated page a Markdown source link means: `x.md` is the page
/// `x.html`, a `docs/<dir>/x.md` source is the page of that directory's kind,
/// and a bare key is the curated entry of that name.
fn curated_page_href(page_key: &str, path: &str, anchors: &SiteAnchors<'_>) -> Option<String> {
    use crate::doc_bundle::{DocKind, OVERLAY_KINDS};
    let up = if page_key.contains('/') { "../" } else { "" };
    if let Some(stem) = path.strip_suffix(".md") {
        let page_href = format!("{stem}.html");
        let target = resolve_site_href(page_key, &page_href);
        if anchors.contains_key(target.as_str()) {
            return Some(page_href);
        }
        // A curated source lives in `docs/<dir>/` and is served under its
        // kind's prefix.
        let (dir, file) = target.split_once('/')?;
        let (_, kind) = OVERLAY_KINDS.iter().find(|(name, _)| *name == dir)?;
        let page = format!("{}/{file}", kind.prefix());
        return anchors
            .contains_key(page.as_str())
            .then(|| format!("{up}{page}"));
    }
    if path.contains(['/', '.']) {
        return None;
    }
    [
        DocKind::Guide,
        DocKind::Topic,
        DocKind::Idiom,
        DocKind::Construct,
    ]
    .into_iter()
    .map(|kind| format!("{}/{path}.html", kind.prefix()))
    .find(|page| anchors.contains_key(page.as_str()))
    .map(|page| format!("{up}{page}"))
}

/// Make every `<a href="…">` and `<img src="…">` on a page one the site can
/// honour.
///
/// Curated Markdown bodies cross-reference source paths (`../adr/*.md`, example
/// sources, bare construct slugs). A link to a page's source is pointed at the
/// page; a link to nothing the site generates becomes a
/// `<span class="dead-link">`; a link to a missing anchor keeps its page and
/// drops the fragment. An image the site does not ship becomes its alt text.
fn neutralize_dead_links(html: &str, page_key: &str, anchors: &SiteAnchors<'_>) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(pos) = rest.find("<a href=\"") {
        let (before, from_anchor) = rest.split_at(pos);
        let attr_start = pos + "<a href=\"".len();
        // A malformed anchor ends the scan; the remainder is emitted verbatim.
        let Some(quote_end) = rest.get(attr_start..).and_then(|r| r.find('"')) else {
            break;
        };
        let href = rest.get(attr_start..attr_start + quote_end).unwrap_or("");
        let Some(close_tag) = from_anchor.find('>') else {
            break;
        };
        let Some(end_anchor) = from_anchor.find("</a>") else {
            break;
        };
        let element = from_anchor.get(..end_anchor + "</a>".len()).unwrap_or("");
        let inner = from_anchor
            .get(close_tag + 1..end_anchor)
            .unwrap_or_default();
        out.push_str(before);

        let new_href = match link_fate(page_key, href, anchors) {
            LinkFate::Keep => Some(href.to_owned()),
            LinkFate::Rewrite(new_href) => Some(new_href),
            LinkFate::MissingAnchor { page_href } => page_href,
            LinkFate::MissingPage => None,
        };
        match new_href {
            Some(new_href) if new_href == href => out.push_str(element),
            Some(new_href) => {
                let after_href = element
                    .get("<a href=\"".len() + quote_end..)
                    .unwrap_or_default();
                let _ = write!(out, "<a href=\"{new_href}{after_href}");
            }
            None => {
                let _ = write!(out, "<span class=\"dead-link\">{inner}</span>");
            }
        }
        rest = from_anchor.get(end_anchor + "</a>".len()..).unwrap_or("");
    }
    out.push_str(rest);
    neutralize_dead_images(&out, page_key, anchors)
}

/// Replace each `<img>` whose source is a relative path the site does not ship
/// with its alt text, so example markup never fetches a missing file.
fn neutralize_dead_images(html: &str, page_key: &str, anchors: &SiteAnchors<'_>) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some((before, from_img)) = rest.find("<img src=\"").map(|pos| rest.split_at(pos)) {
        let Some((src, after_src)) = from_img
            .get("<img src=\"".len()..)
            .and_then(|r| r.split_once('"'))
        else {
            break;
        };
        let Some((attrs, after)) = after_src.split_once('>') else {
            break;
        };
        out.push_str(before);
        let shipped = ["data:", "http://", "https://"]
            .iter()
            .any(|scheme| src.starts_with(scheme))
            || anchors.contains_key(resolve_site_href(page_key, src).as_str());
        if shipped {
            let _ = write!(out, "<img src=\"{src}\"{attrs}>");
        } else {
            let alt = attrs
                .split_once("alt=\"")
                .and_then(|(_, r)| r.split_once('"'))
                .map_or("", |(alt, _)| alt);
            let _ = write!(out, "<span class=\"dead-link\">{alt}</span>");
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Rewrite dead relative links across every HTML page in a site map in place.
fn neutralize_site_dead_links(site: &mut BTreeMap<String, String>) {
    let snapshot = site.clone();
    let anchors = site_anchors(&snapshot);
    for (key, html) in site.iter_mut() {
        if std::path::Path::new(key)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("html"))
        {
            *html = neutralize_dead_links(html, key, &anchors);
        }
    }
}

fn render_site_split(
    docs: &DocsJson,
    bundle: &crate::doc_bundle::DocBundle,
    write_format: WriteFormat,
) -> (
    BTreeMap<String, String>,
    BTreeMap<String, String>,
    BTreeMap<String, String>,
) {
    let index = AnchorIndex::build(docs);
    let mut json_files = BTreeMap::new();
    let mut markdown_files = BTreeMap::new();
    let mut html_files = BTreeMap::new();

    json_files.insert("docs.json".to_owned(), render_json(docs));

    if write_format.wants_markdown() {
        markdown_files.insert("index.md".to_owned(), render_markdown_index(docs));
        for module in &docs.modules {
            markdown_files.insert(
                format!("{}.md", module_stem(&module.name)),
                render_markdown(module, &index),
            );
        }
    }

    if write_format.wants_html() {
        let chrome = page_chrome(docs, "");
        html_files.insert(SEARCH_INDEX_FILE.to_owned(), site_index_json(docs, bundle));
        html_files.insert(
            "index.html".to_owned(),
            render_html_index(docs, bundle, &chrome),
        );
        html_files.insert("style.css".to_owned(), STYLE_CSS.to_owned());
        for module in &docs.modules {
            html_files.insert(
                format!("{}.html", module_stem(&module.name)),
                render_html_module(module, &index, &chrome),
            );
        }
        // Per-kind index pages: module/index.html, diagnostic/index.html,
        // cli/index.html, and one page per curated kind.
        let ref_search = page_chrome(docs, "../");
        html_files.insert(
            "module/index.html".to_owned(),
            render_reference_index(docs, &ref_search),
        );
        html_files.insert(
            "diagnostic/index.html".to_owned(),
            render_diagnostic_index(bundle, &ref_search),
        );
        html_files.insert(
            "cli/index.html".to_owned(),
            render_cli_index(bundle, &ref_search),
        );
        for (path, content) in render_curated_kind_indexes(bundle, &ref_search) {
            html_files.insert(path, content);
        }
        for (path, content) in render_entry_pages(bundle, &ref_search) {
            html_files.insert(path, content);
        }
        for (path, content) in render_symbol_pages(docs, bundle, &ref_search) {
            html_files.insert(path, content);
        }
        neutralize_site_dead_links(&mut html_files);
    }

    (json_files, markdown_files, html_files)
}

/// Build the flat file map for the HTTP serve loop (HTML only, no disk writes).
fn render_site_for_serve(
    docs: &DocsJson,
    bundle: &crate::doc_bundle::DocBundle,
) -> BTreeMap<String, String> {
    let index = AnchorIndex::build(docs);
    let chrome = page_chrome(docs, "");
    let ref_search = page_chrome(docs, "../");
    let mut files = BTreeMap::new();
    files.insert(SEARCH_INDEX_FILE.to_owned(), site_index_json(docs, bundle));
    files.insert(
        "index.html".to_owned(),
        render_html_index(docs, bundle, &chrome),
    );
    files.insert("style.css".to_owned(), STYLE_CSS.to_owned());
    for module in &docs.modules {
        files.insert(
            format!("{}.html", module_stem(&module.name)),
            render_html_module(module, &index, &chrome),
        );
    }
    files.insert(
        "module/index.html".to_owned(),
        render_reference_index(docs, &ref_search),
    );
    files.insert(
        "diagnostic/index.html".to_owned(),
        render_diagnostic_index(bundle, &ref_search),
    );
    files.insert(
        "cli/index.html".to_owned(),
        render_cli_index(bundle, &ref_search),
    );
    for (path, content) in render_curated_kind_indexes(bundle, &ref_search) {
        files.insert(path, content);
    }
    // Per-entry pages: the targets every diagnostic / CLI / curated link points
    // at. Without these the links 404 (issue #1874, item 9).
    for (path, content) in render_entry_pages(bundle, &ref_search) {
        files.insert(path, content);
    }
    for (path, content) in render_symbol_pages(docs, bundle, &ref_search) {
        files.insert(path, content);
    }
    neutralize_site_dead_links(&mut files);
    files
}

/// The chrome of a site page whose distance from the site root is `href_base`
/// (`""` for root-level pages, `"../"` for pages one level deep).
fn page_chrome(docs: &DocsJson, href_base: &'static str) -> PageChrome {
    PageChrome {
        search_script: build_search_script(href_base),
        project: docs.modules.iter().any(|m| m.kind == ModuleKind::Local),
    }
}

/// What every page of one site depth shares around its body.
#[derive(Default)]
struct PageChrome {
    /// The search script element, the same text on every page.
    search_script: String,
    /// Whether the site documents project modules.
    project: bool,
}

/// The site's one search index, as a file beside the root pages.
const SEARCH_INDEX_FILE: &str = "search-index.json";

/// The search index of the site: project modules and their entries first, then
/// every bundle entry that has a generated page. Each `href` is relative to the
/// site root.
fn site_index_json(docs: &DocsJson, bundle: &crate::doc_bundle::DocBundle) -> String {
    use crate::doc_bundle::DocKind;
    use std::collections::HashSet;
    let mut entries: Vec<SearchEntry> = Vec::new();
    for module in docs.modules.iter().filter(|m| m.kind != ModuleKind::Stdlib) {
        entries.push(SearchEntry {
            kind: DocKind::Module.prefix(),
            key: module.name.clone(),
            title: module.name.clone(),
            href: entry_href(DocKind::Module, &module.name, ""),
        });
        let stem = module_stem(&module.name);
        let names = module
            .unions
            .iter()
            .map(|u| &u.name)
            .chain(module.values.iter().map(|v| &v.name));
        for name in names {
            entries.push(SearchEntry {
                kind: DocKind::Symbol.prefix(),
                key: format!("{}.{name}", module.name),
                title: name.clone(),
                href: format!("{stem}.html#{name}"),
            });
        }
    }

    // The stems of the bundled modules that have a generated page. A bundle
    // module row is listed only when it resolves to one of these, so a result
    // never lands on a missing page or on a project module's page. Every symbol
    // row has a home: a module page's anchor or its own page.
    let anchored = module_anchor_hrefs(docs);
    let module_stems: HashSet<String> = docs
        .modules
        .iter()
        .filter(|m| m.kind == ModuleKind::Stdlib)
        .map(|m| module_stem(&m.name))
        .collect();
    for e in bundle.all_entries() {
        let href = match e.kind {
            DocKind::Module if !module_stems.contains(&module_stem(&e.key)) => continue,
            DocKind::Symbol => symbol_href(&e.key, &anchored),
            _ => entry_href(e.kind, &e.key, ""),
        };
        entries.push(SearchEntry {
            kind: e.kind.prefix(),
            key: e.key.clone(),
            title: e.title.as_str().to_owned(),
            href,
        });
    }
    search_index_json(&entries)
}

/// The JSON array of `entries`.
fn search_index_json(entries: &[SearchEntry]) -> String {
    use crate::cli_args::json;
    let rows: Vec<String> = entries
        .iter()
        .map(|e| {
            format!(
                "{{\"kind\":{},\"key\":{},\"title\":{},\"href\":{}}}",
                json::string(e.kind),
                json::string(&e.key),
                json::string(&e.title),
                json::string(&e.href),
            )
        })
        .collect();
    format!("[{}]", rows.join(","))
}

/// One searchable entry of the site index: its kind label, key, title, and its
/// href relative to the site root.
struct SearchEntry {
    kind: &'static str,
    key: String,
    title: String,
    href: String,
}

/// Generate `docs.json` and the selected renderings for the package at `path`,
/// writing them under `out/{json,markdown,html}/` subfolders.
///
/// Attempts full project + stdlib documentation. When no project source is
/// reachable at `path` (an empty directory, no `.ipe` modules), falls back to
/// stdlib-only so the command succeeds in any directory, including an empty
/// scratch dir. A project that exists but fails to build surfaces its error
/// rather than collapsing to a stdlib-only site.
///
/// # Errors
/// [`CliError::Io`] on a write failure, plus any real project build error from
/// [`build_docs_or_stdlib`].
fn generate(path: &Path, out: &Path, write_format: WriteFormat) -> Result<(), CliError> {
    crate::style::print_command_header();
    let (docs, inputs) = build_docs_or_stdlib(path)?;
    check_module_pages(&docs)?;
    let bundle = build_doc_bundle(&DocsOverlay::for_project(path)?)?;

    let (json_files, markdown_files, html_files) = render_site_split(&docs, &bundle, write_format);

    // The site overwrites same-named files, so it is written only into a
    // directory ipe owns and proven disjoint from the documented package —
    // never over a user's own `doc/`, the package itself, or the tree it read.
    let site = claim_site(path, &inputs, out)?;
    write_format_dir(&site, "json", &json_files)?;
    if write_format.wants_markdown() {
        write_format_dir(&site, "markdown", &markdown_files)?;
    }
    if write_format.wants_html() {
        write_format_dir(&site, "html", &html_files)?;
    }

    // Disclose the package's compiler-derived control model + capability set — the
    // same signal `ipe audit` surfaces, so a reader sees what the package does.
    if let Some(disclosure) = &docs.disclosure {
        let caps = if disclosure.capabilities.is_empty() {
            "none".to_owned()
        } else {
            disclosure.capabilities.join(", ")
        };
        crate::screen::status(
            crate::screen::Stream::Stdout,
            crate::style::Outcome::Success,
            &crate::style::TerminalSafe::sanitize(&format!(
                "control model: {}; capabilities: {caps}",
                disclosure.control_model,
            )),
        );
    }

    crate::screen::status(
        crate::screen::Stream::Stdout,
        crate::style::Outcome::Success,
        &crate::style::TerminalSafe::sanitize(&format!(
            "documented {} module{} to {}",
            docs.modules.len(),
            if docs.modules.len() == 1 { "" } else { "s" },
            out.display()
        )),
    );
    show_reading_hint();
    Ok(())
}

/// Where a reader starts once the site is written: the lookups that read the
/// documentation from the terminal.
const READING_HINT: &[&str] = &[
    "Read the documentation from the terminal:",
    "  ipe doc guide:getting-started   the first guide",
    "  ipe doc <word>                  a name, or the closest pages to a word",
    "  ipe doc Ipe.List                one module's page",
    "  ipe doc list                    every guide and module",
];

/// Print [`READING_HINT`] on stdout.
fn show_reading_hint() {
    let mut screen = crate::screen::Screen::new(crate::screen::Stream::Stdout);
    for line in READING_HINT {
        screen.line(crate::screen::Tone::Aux, line);
    }
    screen.emit();
}

/// Refuse a module whose name is not a module path, before any page of it is
/// named: a page's file name and href come from that name.
///
/// # Errors
/// [`CliError::OutputRefused`] naming the module.
fn check_module_pages(docs: &DocsJson) -> Result<(), CliError> {
    docs.modules
        .iter()
        .find(|m| !is_module_name(&m.name))
        .map_or_else(
            || Ok(()),
            |module| {
                Err(CliError::OutputRefused(
                    crate::output_dir::OutputRefusal::UnsafeComponent(PathBuf::from(&module.name)),
                ))
            },
        )
}

/// Claim `out` as the site directory for the package at `path`.
///
/// `out` is proven disjoint from the package root, its manifest sources, and
/// the module tree `inputs` names before it is claimed; a package directory
/// without a manifest is its own root.
///
/// # Errors
/// [`CliError::OutputRefused`] when `out` is the package, holds it, overlaps
/// a source tree, or is not ipe's; a manifest parse error.
fn claim_site(
    path: &Path,
    inputs: &DocInputs,
    out: &Path,
) -> Result<crate::output_dir::OwnedDir, CliError> {
    use crate::output_dir::{OutputRoot, ProjectPaths};
    let project = match crate::project::manifest_in_dir(path) {
        Some(manifest) => ProjectPaths::from_manifest(&crate::project::parse_manifest(&manifest)?),
        None => ProjectPaths::of_file(path),
    };
    let project = match inputs {
        DocInputs::Tree(tree) => project.with_sources(tree),
        DocInputs::StdlibOnly => project,
    };
    OutputRoot::at(out, &project)?.claim()
}

/// The project inputs a documentation build read.
#[derive(Debug)]
enum DocInputs {
    /// The module tree walked ([`crate::api_surface::WalkedTree::root`]): a file,
    /// `src/`, or a flat directory.
    Tree(PathBuf),
    /// No project module was read; the site documents the stdlib alone.
    StdlibOnly,
}

/// Write every file in `files` into `<site>/<subdir>/`.
///
/// Each file is an [`crate::output_dir::OwnedPath`], so a symlink planted
/// anywhere in the owned site is refused rather than written through.
///
/// # Errors
/// [`CliError::OutputRefused`] for a symlink or non-plain name on the way;
/// [`CliError::Io`] on any filesystem failure.
fn write_format_dir(
    site: &crate::output_dir::OwnedDir,
    subdir: &str,
    files: &BTreeMap<String, String>,
) -> Result<(), CliError> {
    site.path_to(subdir)?.ensure_dir()?;
    for (name, contents) in files {
        site.path_to(Path::new(subdir).join(name))?
            .write(contents.as_bytes())?;
    }
    Ok(())
}

/// Build project + stdlib docs, falling back to stdlib-only ONLY when no project
/// is reachable at `path`.
///
/// The fallback is reserved for [`DiffError::Empty`] — a directory carrying no
/// `.ipe` modules, where stdlib-only is the correct and complete answer. Every
/// other build failure (an unreadable module, a typecheck error, an open
/// interface) is a real project error the user must see, so it is propagated
/// rather than masked behind a plausible stdlib-only site that silently omits
/// every project module.
///
/// # Errors
/// Any non-empty [`build_docs`] failure: [`CliError::DiscoveryLimitReached`]
/// for a real symlink cycle or a tree deeper than the discovery depth
/// ceiling; [`CliError::Diff`] wrapping [`crate::api_surface::DiffError::Io`]
/// for an unreadable module or source directory; [`CliError::Diff`] wrapping
/// [`crate::api_surface::DiffError::Typecheck`] for a typecheck failure; or
/// [`CliError::Diff`] wrapping [`crate::api_surface::DiffError::OpenInterface`]
/// for an open interface.
fn build_docs_or_stdlib(path: &Path) -> Result<(DocsJson, DocInputs), CliError> {
    build_docs(path).or_else(|err| match err {
        CliError::Diff(crate::api_surface::DiffError::Empty { .. }) => {
            Ok((build_stdlib_only_docs()?, DocInputs::StdlibOnly))
        }
        other => Err(other),
    })
}

/// Build a stdlib-only [`DocsJson`] without accessing any project on disk.
///
/// Used when `ipe doc --write-format <fmt>` is invoked outside a project
/// directory. The project extraction pipeline (`extract_tree`/`read_tree`) is
/// not called; only stdlib modules are enumerated.
///
/// # Errors
/// [`CliError`] when a stdlib module cannot be documented
/// ([`build_stdlib_docs`]).
fn build_stdlib_only_docs() -> Result<DocsJson, CliError> {
    let mut stdlib = build_stdlib_docs()?;
    stdlib.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(DocsJson {
        version: DOCS_JSON_VERSION,
        modules: stdlib,
        // No project on disk to disclose — a stdlib-only render carries no
        // package control model or capability set.
        disclosure: None,
    })
}

/// Verify every exposed binding in the package at `path` carries a doc-comment.
///
/// Writes nothing; exits non-zero (a [`CliError::DocCoverage`] carrying the
/// report) when any exposed value or union type lacks a doc-comment.
/// Stdlib modules are exempt — their signatures are the contract, doc-comments
/// are optional.
///
/// # Errors
/// As [`build_project_docs`], plus [`CliError::DocCoverage`] listing every
/// undocumented binding when coverage is incomplete.
fn check(path: &Path) -> Result<(), CliError> {
    let docs = build_project_docs(path)?;

    let mut gaps: Vec<Undocumented> = Vec::new();
    let mut exposed = 0usize;
    for module in &docs.modules {
        for value in &module.values {
            exposed += 1;
            if value.comment.is_empty() {
                gaps.push(Undocumented {
                    module: module.name.clone(),
                    name: value.name.clone(),
                });
            }
        }
        for union in &module.unions {
            exposed += 1;
            if union.comment.is_empty() {
                gaps.push(Undocumented {
                    module: module.name.clone(),
                    name: union.name.clone(),
                });
            }
        }
    }

    if gaps.is_empty() {
        crate::screen::Screen::new(crate::screen::Stream::Stdout)
            .line(
                crate::screen::Tone::Text,
                &format!("all {exposed} exposed binding(s) are documented"),
            )
            .emit();
        return Ok(());
    }

    Err(CliError::DocCoverage(coverage_report(&gaps, exposed)))
}

/// The `--check` coverage report: one terminal-inert `Module.name` line per gap, since a module
/// name comes from a file name.
fn coverage_report(gaps: &[Undocumented], exposed: usize) -> crate::style::TerminalSafe {
    let mut report = format!(
        "{} of {} exposed binding(s) lack a doc-comment:\n",
        gaps.len(),
        exposed
    );
    for gap in gaps {
        let key = crate::style::TerminalLine::sanitize(&format!("{}.{}", gap.module, gap.name));
        let _ = writeln!(report, "  {key}");
    }
    report.push_str(
        "add a `{-| … -}` doc-comment above each, or hide it from the module's exposing list",
    );
    crate::style::TerminalSafe::sanitize(&report)
}

/// The stdlib doc-comment blocks known to miss their verdict, one
/// `Module:line` key per line; the ledger only shrinks.
const DOC_EXAMPLES_ROT: &str = include_str!("doc_examples_rot.txt");

/// The stdlib doc-comment blocks that meet their compile verdict but whose
/// runnable program is known not to build and exit cleanly, one `Module:line`
/// key per line; the ledger only shrinks. Judged only when the run tier runs.
const DOC_EXAMPLES_RUN_ROT: &str = include_str!("doc_examples_run_rot.txt");

/// Which tier of the doc-example gate judged a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExampleTier {
    /// The block was compiled against its verdict.
    Compile,
    /// The block's runnable program was built and run (`IPE_E2E=1`).
    Run,
}

impl ExampleTier {
    /// The ledger file this tier's known failures live in.
    const fn ledger_file(self) -> &'static str {
        match self {
            Self::Compile => "doc_examples_rot.txt",
            Self::Run => "doc_examples_run_rot.txt",
        }
    }
}

/// What a compiled doc-comment block asks of the type-checker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExampleExpect {
    /// The block must type-check.
    Accepted,
    /// The block must be refused with this code.
    Refused(ipe_diagnostics::Code),
}

/// How the gate judges one served doc-comment block.
#[derive(Debug, PartialEq, Eq)]
enum ExampleVerdict {
    /// Compile the block as an example of its module.
    Compile {
        /// What the compile must yield.
        expect: ExampleExpect,
        /// The block body, fence markers and indent marker stripped.
        body: String,
        /// The trimmed right-hand side of each `-->` line, in order.
        expected_results: Vec<String>,
    },
    /// The block can meet no verdict as written; the text says why.
    Mismatch(String),
}

impl ExampleVerdict {
    /// Whether the run tier builds and runs the block: an accepted block
    /// with `-->` claims.
    const fn is_runnable(&self) -> bool {
        matches!(
            self,
            Self::Compile {
                expect: ExampleExpect::Accepted,
                expected_results,
                ..
            } if !expected_results.is_empty()
        )
    }
}

/// One code block a stdlib doc page serves, awaiting its verdict.
#[derive(Debug, PartialEq, Eq)]
struct DocExample {
    /// `Module:line`, the block's first source line: the ledger key.
    key: String,
    /// How the block is judged.
    verdict: ExampleVerdict,
}

/// Every code block `ipe doc` serves from `src`'s doc comments, each with its
/// verdict.
///
/// The comments come from the one extractor `ipe doc` renders from
/// ([`ipe_docs::stdlib_docs::served_doc_texts`]), both the `{-| … -}` and the
/// `-- |` form, and their blocks from [`crate::doc_fence::scan`], whose
/// indented blocks are exactly the ones [`crate::doc_fence::fence_indented_code`]
/// renders as code. An `ipe` fence or an indented block is compiled; an
/// `ipe ipe:skip <reason>` fence is not; a malformed fence, a bare fence, and
/// an excerpt (the installed stdlib cannot reach a repository file) are
/// mismatches.
fn doc_examples(module_name: &str, src: &str) -> Vec<DocExample> {
    use crate::doc_fence::{Block, Kind, Page, scan};

    let compile = |expect: ExampleExpect, body: String| {
        let expected_results = crate::doc_fence::claims(&body)
            .into_iter()
            .filter_map(|claim| claim.expected)
            .collect();
        Some(ExampleVerdict::Compile {
            expect,
            body,
            expected_results,
        })
    };
    let mut examples = Vec::new();
    for (_, doc) in ipe_docs::stdlib_docs::served_doc_texts(src) {
        for item in scan(&doc.body, Page::Doc) {
            let (line, verdict) = match item {
                Err(refusal) => (
                    refusal.line,
                    Some(ExampleVerdict::Mismatch(format!(
                        "fence refused: {:?}",
                        refusal.error
                    ))),
                ),
                Ok(Block { line, kind, body }) => (
                    line,
                    match kind {
                        Kind::Check | Kind::Indented => compile(ExampleExpect::Accepted, body),
                        Kind::Error(code) => compile(ExampleExpect::Refused(code), body),
                        Kind::Skip(_) => None,
                        Kind::Unlabelled => Some(ExampleVerdict::Mismatch(
                            "a bare fence with no info string is never checked; tag it `ipe` \
                             or `ipe ipe:skip <reason>`"
                                .to_owned(),
                        )),
                        Kind::Excerpt(_) => Some(ExampleVerdict::Mismatch(
                            "an `ipe:excerpt` names a repository file the installed stdlib \
                             cannot reach; write the example as an `ipe` fence"
                                .to_owned(),
                        )),
                    },
                ),
            };
            if let Some(verdict) = verdict {
                let source_line = doc.line.saturating_add(line.saturating_sub(1));
                examples.push(DocExample {
                    key: format!("{module_name}:{source_line}"),
                    verdict,
                });
            }
        }
    }
    examples
}

/// The dotted module path an `import` line names, if the line is one.
///
/// `import Ipe.Duration as Duration exposing (Duration)` yields `Ipe.Duration`.
/// A line that is not a top-level import returns `None`.
fn import_line_module(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("import ")?;
    Some(rest.split_whitespace().next().unwrap_or(rest))
}

/// The top-level `import …` lines of a module source, verbatim.
///
/// A doc-string example is scoped exactly as the documenting module is: it sees
/// that module's own imports (aliases included), so a qualified name the module
/// imports — `Duration.millis` under `import Ipe.Duration as Duration` — resolves
/// in the example without the example having to restate the import.
fn extract_module_imports(src: &str) -> Vec<String> {
    src.lines()
        .filter(|line| line.starts_with("import "))
        .map(str::to_owned)
        .collect()
}

/// What one top-level unit of a doc-example body is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkKind {
    /// An `import` line with its indented continuation: hoisted into the
    /// synthesized module's import section.
    Import,
    /// A declaration — `type`, `type alias`, a signature, a definition —
    /// emitted verbatim at top level.
    Decl,
    /// An expression, bound to a fresh `docCheckN` so the type-checker reaches
    /// it without a `main` entry point.
    Expr,
}

/// One top-level unit of a doc-example body, its lines exactly as written.
///
/// Lines keep their own indentation, so the layout-sensitive grammar of a
/// multi-line `type alias`, a `case … of`, a `let` with signatures, or a
/// pipeline parses in the synthesized module exactly as it reads in the doc.
#[derive(Debug, PartialEq, Eq)]
struct ExampleChunk<'a> {
    /// What the unit is.
    kind: ChunkKind,
    /// Its lines, indentation kept; a blank line inside it is empty.
    lines: Vec<&'a str>,
    /// Brackets its lines opened minus brackets they closed.
    depth: isize,
}

impl<'a> ExampleChunk<'a> {
    /// A unit of `kind` opened by `line`.
    fn new(kind: ChunkKind, line: &'a str) -> Self {
        Self {
            kind,
            lines: vec![line],
            depth: scan_code(line).depth,
        }
    }

    /// Append `line` to the unit.
    fn push(&mut self, line: &'a str) {
        self.depth = self.depth.saturating_add(scan_code(line).depth);
        self.lines.push(line);
    }
}

/// Words that open an expression or a construct, never a top-level binding.
const EXAMPLE_KEYWORDS: &[&str] = &[
    "let", "in", "case", "of", "if", "then", "else", "type", "module", "import", "as", "exposing",
    "port", "where",
];

/// Whether `line` opens a top-level signature (`name : T`) or definition
/// (`name pats = …`): a lowercase non-keyword name, then a lone `:` or a lone
/// `=` outside every bracket and string.
fn is_decl_head(line: &str) -> bool {
    let ident_len = line
        .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '\''))
        .unwrap_or(line.len());
    let (ident, rest) = line.split_at_checked(ident_len).unwrap_or((line, ""));
    if !ident.starts_with(char::is_lowercase) || EXAMPLE_KEYWORDS.contains(&ident) {
        return false;
    }
    let rest = rest.trim_start();
    if rest.starts_with(':') {
        return !rest.starts_with("::");
    }
    scan_code(rest).lone_equals
}

/// What one line of example code holds outside its strings and its trailing
/// `--` comment.
struct CodeScan {
    /// Brackets opened minus brackets closed.
    depth: isize,
    /// Whether a binding `=` — not `==`, `/=`, `<=`, `>=`, `=>` — stands
    /// outside every bracket the line opened.
    lone_equals: bool,
}

/// Scan one line of example code: its bracket balance, and whether it holds a
/// binding `=` at its own top level.
fn scan_code(text: &str) -> CodeScan {
    let mut scan = CodeScan {
        depth: 0,
        lone_equals: false,
    };
    let mut in_string = false;
    let mut escaped = false;
    let mut prev = ' ';
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let next = chars.peek().copied().unwrap_or(' ');
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else {
            match c {
                '"' => in_string = true,
                '-' if next == '-' => break,
                '(' | '[' | '{' => scan.depth = scan.depth.saturating_add(1),
                ')' | ']' | '}' => scan.depth = scan.depth.saturating_sub(1),
                '=' if scan.depth <= 0
                    && !"=<>/!:+-*|&^%.".contains(prev)
                    && !"=>".contains(next) =>
                {
                    scan.lone_equals = true;
                }
                _ => {}
            }
        }
        prev = c;
    }
    scan
}

/// What a column-0 code line opens.
fn chunk_kind_of(line: &str) -> ChunkKind {
    if line.starts_with("import ") {
        ChunkKind::Import
    } else if line == "type" || line.starts_with("type ") || is_decl_head(line) {
        ChunkKind::Decl
    } else {
        ChunkKind::Expr
    }
}

/// Keywords after which an expression is not finished.
const EXPRESSION_OPENERS: &[&str] = &["let", "in", "of", "then", "else", "if", "case"];

/// Keywords that can only continue an expression, never open one.
const EXPRESSION_CONTINUERS: &[&str] = &["in", "of", "then", "else"];

/// Whether a column-0 expression line continues the expression above it
/// rather than opening a new one. A module reads a column-0 line as part of
/// the line above only when that line left the expression open: a bracket the
/// chunk opened is still unclosed, the line above ends on an operator or a
/// keyword that awaits more, or this line opens with an operator, a closing
/// bracket, or a keyword that only continues (`in`, `of`, `then`, `else`).
fn continues_expression(chunk: &ExampleChunk<'_>, line: &str) -> bool {
    let operator = |c: char| "|+-*/<>=&:.^%!,".contains(c);
    let first_word = line.split_whitespace().next().unwrap_or("");
    let last = chunk.lines.last().map_or("", |l| l.trim_end());
    let last_word = last.split_whitespace().next_back().unwrap_or("");
    chunk.depth > 0
        || line.starts_with(operator)
        || line.starts_with([')', ']', '}'])
        || EXPRESSION_CONTINUERS.contains(&first_word)
        || last.ends_with(operator)
        || last.ends_with(['(', '[', '{'])
        || last.ends_with("->")
        || EXPRESSION_OPENERS.contains(&last_word)
}

/// Split a doc-example body into its top-level units, each line kept as
/// written.
///
/// A column-0 line opens a unit, as it does in a module: an `import`, a
/// declaration, or an expression (consecutive column-0 expression lines stay
/// one expression). Indented lines, and blank lines followed by an indented
/// line, continue the unit above. An expression also ends at a `-->` result
/// (inline or standalone, its indented continuation dropped) and at a
/// column-0 `--` comment, the `-- ==` annotation of an order-unspecified
/// result; a column-0 comment elsewhere is dropped.
fn example_chunks(body: &str) -> Vec<ExampleChunk<'_>> {
    let lines: Vec<&str> = body.lines().map(str::trim_end).collect();
    let indented = |line: &str| line.starts_with([' ', '\t']);
    // For each line: whether the next non-blank line after it is indented.
    let mut next_is_indented = vec![false; lines.len()];
    let mut seen_indented = false;
    for (slot, &line) in next_is_indented.iter_mut().zip(&lines).rev() {
        *slot = seen_indented;
        if !line.trim().is_empty() {
            seen_indented = indented(line);
        }
    }
    let mut chunks: Vec<ExampleChunk<'_>> = Vec::new();
    let mut open: Option<ExampleChunk<'_>> = None;
    let mut in_result = false;
    for (&line, &continues) in lines.iter().zip(&next_is_indented) {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            match open.as_mut() {
                Some(chunk) if continues => chunk.push(""),
                _ => chunks.extend(open.take()),
            }
            continue;
        }
        if trimmed.starts_with("-->") {
            if open.as_ref().is_some_and(|c| c.kind == ChunkKind::Expr) {
                chunks.extend(open.take());
                in_result = true;
            } else if let Some(chunk) = open.as_mut() {
                chunk.push(line);
            }
            continue;
        }
        if in_result && indented(line) {
            continue;
        }
        in_result = false;
        let col0 = !indented(line);
        if trimmed.starts_with("--") {
            if col0 {
                if open.as_ref().is_some_and(|c| c.kind == ChunkKind::Expr) {
                    chunks.extend(open.take());
                }
            } else if let Some(chunk) = open.as_mut() {
                chunk.push(line);
            }
            continue;
        }
        let inline_result = line.find("-->");
        let code = inline_result
            .and_then(|at| line.get(..at))
            .map_or(line, str::trim_end);
        let chunk = if col0 {
            let kind = chunk_kind_of(code);
            match open.take() {
                Some(mut chunk)
                    if kind == ChunkKind::Expr
                        && chunk.kind == ChunkKind::Expr
                        && continues_expression(&chunk, code) =>
                {
                    chunk.push(code);
                    chunk
                }
                previous => {
                    chunks.extend(previous);
                    ExampleChunk::new(kind, code)
                }
            }
        } else {
            match open.take() {
                Some(mut chunk) => {
                    // A `-->` inside a declaration is a comment there; only an
                    // expression's result annotation is cut away.
                    chunk.push(if chunk.kind == ChunkKind::Expr {
                        code
                    } else {
                        line
                    });
                    chunk
                }
                None => ExampleChunk::new(ChunkKind::Expr, code),
            }
        };
        if inline_result.is_some() && chunk.kind == ChunkKind::Expr {
            chunks.push(chunk);
            in_result = true;
        } else {
            open = Some(chunk);
        }
    }
    chunks.extend(open);
    chunks
}

/// The alias an `import` line gives its module, if it names one.
fn import_alias(import: &str) -> Option<&str> {
    let mut words = import.split_whitespace();
    words.find(|w| *w == "as")?;
    words.next()
}

/// Synthesize a minimal compilable module wrapping `body`.
///
/// If `body` already starts with `module ` it is returned as-is; it is checked
/// as its project's `Main` module, so its header must name `Main`. Otherwise
/// the body is split into its top-level units by [`example_chunks`], each kept
/// with its lines exactly as written:
///
/// - every `import` the example writes is hoisted into the import section,
///   wherever in the body it sits;
/// - the module the doc-string belongs to (`source_module`, e.g. `Ipe.Maybe`)
///   is imported `exposing (..)` so its unqualified names resolve — under the
///   example's own alias when the example imports it too;
/// - that module's own imports (`module_imports`, e.g.
///   `import Ipe.Duration as Duration`) are injected, so a qualified name of
///   the documenting module resolves exactly as it does inside that module,
///   unless the example imports the same module itself;
/// - a declaration is emitted verbatim at top level;
/// - an expression is bound to a fresh `docCheckN`, its lines indented under
///   the binding, so the type-checker infers its type without a `main`.
///
/// No module is imported twice: a duplicate import is itself a type error.
///
/// With [`ExampleEntry::Runnable`] the module also gets the `main` a build
/// needs (see [`push_example_main`]); with [`ExampleEntry::None`] it has none,
/// as `ipe type-check` needs none.
fn synthesize_module(
    body: &str,
    source_module: &str,
    module_imports: &[String],
    entry: ExampleEntry,
) -> String {
    if body.trim_start().starts_with("module ") {
        return body.to_owned();
    }

    let chunks = example_chunks(body);
    let example_imports: Vec<String> = chunks
        .iter()
        .filter(|c| c.kind == ChunkKind::Import)
        .map(|c| c.lines.join("\n"))
        .collect();

    let mut out = String::from("module Main exposing (..)\n\n");
    let mut imported: Vec<&str> = Vec::new();

    // The documenting module: its unqualified names are in scope in the
    // example, under the example's own alias when it imports the module.
    if !source_module.is_empty() {
        let own = example_imports
            .iter()
            .find(|i| import_line_module(i) == Some(source_module));
        let short = source_module
            .split('.')
            .next_back()
            .unwrap_or(source_module);
        match own.map(|i| import_alias(i)) {
            Some(Some(alias)) => {
                let _ = writeln!(out, "import {source_module} as {alias} exposing (..)");
            }
            Some(None) => {
                let _ = writeln!(out, "import {source_module} exposing (..)");
            }
            None => {
                let _ = writeln!(out, "import {source_module} as {short} exposing (..)");
            }
        }
        imported.push(source_module);
    }

    // Every import the example writes, as written, then the documenting
    // module's own imports, so the example resolves the qualified names that
    // module has in scope (aliases and `exposing` included).
    for import in example_imports.iter().chain(module_imports) {
        if let Some(module) = import_line_module(import)
            && !imported.contains(&module)
        {
            out.push_str(import);
            out.push('\n');
            imported.push(module);
        }
    }

    // A fixed set of common imports for a qualified prefix the example uses
    // that neither it nor the documenting module imports (e.g. a `Ipe.Maybe`
    // example that reaches for `List.map`).
    for (prefix, import) in &[
        ("Maybe.", "import Ipe.Maybe as Maybe exposing (Maybe(..))"),
        ("List.", "import Ipe.List as List"),
        ("String.", "import Ipe.String as String"),
        ("Dict.", "import Ipe.Dict as Dict"),
        ("Set.", "import Ipe.Set as Set"),
        (
            "Result.",
            "import Ipe.Result as Result exposing (Result(..))",
        ),
        ("Task.", "import Ipe.Task as Task"),
        ("Io.", "import Ipe.Io as Io"),
        ("Debug.", "import Ipe.Debug as Debug"),
        ("Char.", "import Ipe.Char as Char"),
        ("Tuple.", "import Ipe.Tuple as Tuple"),
    ] {
        let Some(module_for_prefix) = import_line_module(import) else {
            continue;
        };
        if body.contains(prefix) && !imported.contains(&module_for_prefix) {
            out.push_str(import);
            out.push('\n');
            imported.push(module_for_prefix);
        }
    }
    if entry == ExampleEntry::Runnable && !imported.contains(&"Ipe.Task") {
        out.push_str("import Ipe.Task as Task\n");
    }

    let mut check_idx = 0usize;
    for chunk in &chunks {
        match chunk.kind {
            ChunkKind::Import => {}
            ChunkKind::Decl => {
                out.push('\n');
                for line in &chunk.lines {
                    out.push_str(line);
                    out.push('\n');
                }
            }
            ChunkKind::Expr => {
                check_idx = check_idx.saturating_add(1);
                out.push('\n');
                let _ = writeln!(out, "docCheck{check_idx} =");
                for line in &chunk.lines {
                    if !line.is_empty() {
                        out.push_str("    ");
                        out.push_str(line);
                    }
                    out.push('\n');
                }
            }
        }
    }
    if entry == ExampleEntry::Runnable {
        push_example_main(&mut out, &chunks, check_idx);
    }
    out
}

/// Whether a synthesized example module carries a program entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ExampleEntry {
    /// No `main`: the module is only type-checked.
    None,
    /// A `main` that evaluates every `docCheckN`, so a build emits each one.
    Runnable,
}

/// Append the `main` of a runnable example: a `Task Error ()` that evaluates
/// `docCheck1` … `docCheck{checks}` in order, so the emitted program holds
/// every checked expression. An example that writes its own `main` keeps it.
///
/// The `Task` alias is the one the module's imports already give `Ipe.Task`.
fn push_example_main(out: &mut String, chunks: &[ExampleChunk<'_>], checks: usize) {
    let writes_main = chunks.iter().any(|c| {
        c.kind == ChunkKind::Decl
            && c.lines.first().is_some_and(|l| {
                l.strip_prefix("main")
                    .is_some_and(|rest| rest.starts_with([' ', ':', '=']))
            })
    });
    if writes_main {
        return;
    }
    let task = out
        .lines()
        .find(|l| import_line_module(l) == Some("Ipe.Task"))
        .map_or("Ipe.Task", |l| import_alias(l).unwrap_or("Ipe.Task"))
        .to_owned();
    out.push_str("\nmain : Task Error ()\nmain =\n");
    if checks == 0 {
        let _ = writeln!(out, "    {task}.succeed ()");
        return;
    }
    let _ = writeln!(out, "    {task}.succeed docCheck1");
    for idx in 2..=checks {
        let _ = writeln!(
            out,
            "        |> {task}.andThen (\\_ -> {task}.succeed docCheck{idx})"
        );
    }
    let _ = writeln!(out, "        |> {task}.map (\\_ -> ())");
}

/// Build and run the runnable example project `root` to a clean exit.
///
/// Runs the current binary as `ipe dev run <root>` from the project's own
/// directory, held to [`crate::remote_ingest::SELF_RUN_LIMITS`]. `None` when
/// the program builds and exits zero; otherwise the text naming why. The
/// `-->` result claims are not compared here: a claim's right-hand side is
/// not yet a parsed value.
fn run_example(root: &crate::project_root::ProjectRoot, label: &str) -> Option<String> {
    // Locate this binary (we re-invoke ourselves as `ipe dev run`).
    let ipe_bin = match std::env::current_exe() {
        Ok(bin) => bin,
        Err(e) => return Some(format!("{label}: could not locate ipe binary: {e}")),
    };

    let mut cmd = crate::coverage::probe::dev_run_project(&ipe_bin, root);
    // Forward the warm shared target into the `ipe dev run` child's CARGO_TARGET_DIR.
    // CI's e2e/seal jobs export ONLY IPE_ORACLE_SHARED_TARGET, which production
    // `ipe dev run` never reads; without this translation the child cold-builds the
    // whole runtime tree per example. Absent it (a bare local run) the child
    // inherits the ambient env unchanged.
    //
    // THE SEAL: sharing ONE warm target is sound because each example is its own
    // project, whose emitted crate is named by its manifest and its own private
    // directory, so no example's app crate is ever reused for another's.
    //
    // An unset shared target leaves the child's environment as inherited, so an
    // ambient `CARGO_TARGET_DIR` reaches it unchanged; a blank or relative one
    // is refused rather than read as "no shared target".
    match ipe_env::oracle_target::from_env() {
        Ok(Some(target)) => {
            cmd.env("CARGO_TARGET_DIR", target.into_path_buf());
        }
        Ok(None) => {}
        Err(e) => {
            return Some(format!(
                "{label}: {}: {e}",
                ipe_env::oracle_target::SHARED_VAR
            ));
        }
    }
    match crate::remote_ingest::run_local(
        cmd,
        crate::remote_ingest::SELF_RUN_LIMITS,
        crate::remote_ingest::LocalSource::SelfRun,
    ) {
        Ok(out) if out.status.success() => None,
        Ok(out) => Some(format!(
            "{label}: ipe dev run exited non-zero\n       {}",
            out.stderr.to_terminal()
        )),
        Err(e) => Some(format!("{label}: ipe dev run failed: {e}")),
    }
}

/// The outcome of judging every stdlib doc-comment block.
struct ExampleRun {
    /// Blocks judged.
    total: usize,
    /// The key of every block another slice of the gate judges: a ledger
    /// line naming one is that slice's to reconcile.
    elsewhere: BTreeSet<String>,
    /// Whether the run tier ran (`IPE_E2E=1`).
    ran: bool,
    /// `(key, why)` for each block that missed its compile verdict.
    failures: Vec<(String, String)>,
    /// `(key, why)` for each block whose runnable program did not build and
    /// exit cleanly.
    run_failures: Vec<(String, String)>,
}

/// Every stdlib module's dotted name and source, each module once.
fn stdlib_example_sources() -> BTreeMap<&'static str, &'static str> {
    crate::stdlib::MODULES
        .iter()
        .map(|m| (m.name, m.source))
        .chain(
            crate::stdlib::COMPILED_STD_MODULES
                .iter()
                .map(|m| (m.dotted, m.source)),
        )
        .collect()
}

/// The tier and mismatch text for one compiled block, or `None` when it meets
/// `expect` (and, when `run` is set, its runnable program exits cleanly).
fn judge_example_compile(
    module_name: &str,
    src: &str,
    key: &str,
    expect: ExampleExpect,
    body: &str,
    expected_results: &[String],
    run: bool,
) -> Result<Option<(ExampleTier, String)>, CliError> {
    let module_src = synthesize_module(
        body,
        module_name,
        &extract_module_imports(src),
        ExampleEntry::None,
    );
    // The example is the `Main` module of its own scratch project, so no file
    // outside it is a module of the check; removed on drop.
    let scratch = crate::project_root::ProjectRoot::scratch(&module_src)?;
    let outcome =
        crate::driver::typecheck_stage_target(&crate::project_root::AnalysisTarget::Project {
            root: scratch.root(),
            whole: crate::project_root::WholeProject::Programs,
        });
    Ok(match (expect, outcome) {
        (ExampleExpect::Accepted, Ok(())) => {
            // Tier 2: with `IPE_E2E=1`, an annotated example is built with
            // the `main` a program needs and run to a clean exit, so a block
            // `ipe` accepts that `cargo` cannot build is red.
            if run && !expected_results.is_empty() {
                let runnable = synthesize_module(
                    body,
                    module_name,
                    &extract_module_imports(src),
                    ExampleEntry::Runnable,
                );
                let project = crate::project_root::ProjectRoot::scratch(&runnable)?;
                run_example(project.root(), key).map(|why| (ExampleTier::Run, why))
            } else {
                None
            }
        }
        (ExampleExpect::Accepted, Err(err)) => Some((
            ExampleTier::Compile,
            format!("does not type-check\n     {err}"),
        )),
        (ExampleExpect::Refused(want), Ok(())) => Some((
            ExampleTier::Compile,
            format!(
                "expected a refusal with {}; the example type-checks",
                want.as_str()
            ),
        )),
        (ExampleExpect::Refused(want), Err(CliError::Pipeline { diag, .. }))
            if diag.code() == want =>
        {
            None
        }
        (ExampleExpect::Refused(want), Err(err)) => Some((
            ExampleTier::Compile,
            format!("expected a refusal with {}; got\n     {err}", want.as_str()),
        )),
    })
}

/// Judge every code block of `shard` every stdlib doc page serves; with
/// `IPE_E2E=1` the run tier runs too.
fn run_stdlib_examples(shard: ExampleShard) -> Result<ExampleRun, CliError> {
    let mut run = ExampleRun {
        total: 0,
        elsewhere: BTreeSet::new(),
        ran: ipe_env::registry::E2E.var_os().is_some_and(|v| v == "1"),
        failures: Vec::new(),
        run_failures: Vec::new(),
    };
    let mut deal = ExampleDeal::default();
    for (module_name, src) in stdlib_example_sources() {
        for example in doc_examples(module_name, src) {
            if !shard.owns(deal.ordinal(&example.verdict)) {
                run.elsewhere.insert(example.key);
                continue;
            }
            run.total += 1;
            let miss = match &example.verdict {
                ExampleVerdict::Mismatch(why) => Some((ExampleTier::Compile, why.clone())),
                ExampleVerdict::Compile {
                    expect,
                    body,
                    expected_results,
                } => judge_example_compile(
                    module_name,
                    src,
                    &example.key,
                    *expect,
                    body,
                    expected_results,
                    run.ran,
                )?,
            };
            match miss {
                Some((ExampleTier::Compile, why)) => run.failures.push((example.key, why)),
                Some((ExampleTier::Run, why)) => run.run_failures.push((example.key, why)),
                None => crate::screen::chatter(
                    crate::screen::Stream::Stderr,
                    crate::screen::Tone::Success,
                    &format!("ok   {}", example.key),
                ),
            }
        }
    }
    Ok(run)
}

/// Deals blocks to slices round-robin, the runnable blocks (the costly ones)
/// and the rest each counted on their own, so every slice gets an even share
/// of the run tier.
#[derive(Default)]
struct ExampleDeal {
    /// Runnable blocks dealt so far.
    runnable: usize,
    /// Other blocks dealt so far.
    other: usize,
}

impl ExampleDeal {
    /// The ordinal of the next block with `verdict` within its class.
    const fn ordinal(&mut self, verdict: &ExampleVerdict) -> usize {
        let seen = if verdict.is_runnable() {
            &mut self.runnable
        } else {
            &mut self.other
        };
        let ordinal = *seen;
        *seen = seen.saturating_add(1);
        ordinal
    }
}

/// The ledger's `Module:line` keys, comments and blank lines dropped.
fn rot_ledger(text: &str) -> BTreeSet<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// Every reason `failures` is red against `ledger`, the ledger of `tier`: a
/// failure the ledger does not list, and a listed key that no longer fails.
fn reconcile_rot(
    failures: &[(String, String)],
    ledger: &BTreeSet<&str>,
    tier: ExampleTier,
) -> Vec<String> {
    let failing: BTreeSet<&str> = failures.iter().map(|(key, _)| key.as_str()).collect();
    failures
        .iter()
        .filter(|(key, _)| !ledger.contains(key.as_str()))
        .map(|(key, why)| format!("{key}: {why}"))
        .chain(
            ledger
                .iter()
                .filter(|key| !failing.contains(*key))
                .map(|key| {
                    format!(
                        "{key}: no longer fails; remove it from {}",
                        tier.ledger_file()
                    )
                }),
        )
        .collect()
}

/// Every reason `run` disagrees with the ledgers. The run ledger is judged
/// only when the run tier ran: a run that never built a program proves no
/// listed block now passes.
///
/// A ledger line naming a block another slice judges is that slice's; every
/// other line, one naming no block included, is this run's.
fn ledger_problems(run: &ExampleRun, compile_rot: &str, run_rot: &str) -> Vec<String> {
    let ours = |text| -> BTreeSet<&str> {
        rot_ledger(text)
            .into_iter()
            .filter(|key| !run.elsewhere.contains(*key))
            .collect()
    };
    let mut problems = reconcile_rot(&run.failures, &ours(compile_rot), ExampleTier::Compile);
    if run.ran {
        problems.extend(reconcile_rot(
            &run.run_failures,
            &ours(run_rot),
            ExampleTier::Run,
        ));
    }
    problems
}

/// Doc-test gate: judge every code block every stdlib doc page serves.
///
/// Each block comes from [`doc_examples`]: an `ipe` fence or an indented
/// block in a `{-| … -}` or `-- |` doc comment must type-check, an
/// `ipe ipe:error <CODE>` fence must be refused with `CODE`. A failure the
/// [`DOC_EXAMPLES_ROT`] ledger lists is known; an unlisted failure, or a
/// listed block that now passes, fails the gate. With `IPE_E2E=1`, a block
/// with `-->` annotations is also built and run to a clean exit, judged the
/// same way against [`DOC_EXAMPLES_RUN_ROT`].
///
/// # Errors
/// [`CliError::DocExamplesFailed`] when the run disagrees with a ledger.
fn check_examples() -> Result<(), CliError> {
    let shard = example_shard::from_env().map_err(|refused| CliError::EnvSwitchNotRecognised {
        var: example_shard::SHARD_VAR,
        got: crate::style::TerminalSafe::sanitize(&refused.raw().to_string_lossy()),
        admitted: example_shard::SPELLINGS.to_vec(),
    })?;
    let run = run_stdlib_examples(shard)?;
    let problems = ledger_problems(&run, DOC_EXAMPLES_ROT, DOC_EXAMPLES_RUN_ROT);
    let compile_rot = rot_ledger(DOC_EXAMPLES_ROT);
    let run_rot = rot_ledger(DOC_EXAMPLES_RUN_ROT);
    let known = run
        .failures
        .iter()
        .filter(|(key, _)| compile_rot.contains(key.as_str()))
        .chain(
            run.run_failures
                .iter()
                .filter(|(key, _)| run.ran && run_rot.contains(key.as_str())),
        )
        .count();
    let missed = run.failures.len().saturating_add(run.run_failures.len());

    crate::screen::Screen::new(crate::screen::Stream::Stderr)
        .blank()
        .line(
            crate::screen::Tone::Text,
            &format!(
                "doc-example gate{}: {} of {} block(s) meet their verdict, {known} known to fail",
                shard.spelling().map_or_else(String::new, |n| format!(
                    " (slice {n} of {})",
                    example_shard::SPELLINGS.len()
                )),
                run.total.saturating_sub(missed),
                run.total
            ),
        )
        .emit_chatter();

    if problems.is_empty() {
        crate::screen::Screen::new(crate::screen::Stream::Stdout)
            .line(
                crate::screen::Tone::Text,
                &format!(
                    "all {} doc-comment block(s) agree with the ledger",
                    run.total
                ),
            )
            .emit();
        Ok(())
    } else {
        let mut report = format!(
            "{} doc-comment block(s) disagree with the ledger:\n",
            problems.len()
        );
        for msg in &problems {
            let _ = writeln!(report, "  FAIL: {msg}");
        }
        let _ = write!(
            report,
            "fix the compiler or the example; a ledger only shrinks"
        );
        Err(CliError::DocExamplesFailed(
            crate::style::TerminalSafe::sanitize(&report),
        ))
    }
}

/// Render [`DocsJson`] as JSON.
///
/// A small hand-written serializer (the driver has no `serde` dependency) that
/// emits the versioned, stable schema: `{ "version", "modules": [ … ] }`. The
/// key order is fixed and the whole document is a deterministic function of the
/// model, so a consumer diffing two runs sees only real API changes.
fn render_json(docs: &DocsJson) -> String {
    let index = AnchorIndex::build(docs);
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"version\": {},", docs.version);
    out.push_str("  \"modules\": [\n");
    for (i, module) in docs.modules.iter().enumerate() {
        render_module_json(&mut out, module, &index);
        out.push_str(if i + 1 < docs.modules.len() {
            ",\n"
        } else {
            "\n"
        });
    }
    out.push_str("  ]");
    if let Some(disclosure) = &docs.disclosure {
        out.push_str(",\n");
        render_disclosure_json(&mut out, disclosure);
    } else {
        out.push('\n');
    }
    out.push_str("}\n");
    out
}

/// Render the package disclosure object — the SAME control-model word and
/// capability vocabulary the `ipe audit` verdict emits, so a consumer reads one
/// disclosure across both surfaces.
fn render_disclosure_json(out: &mut String, disclosure: &PackageDisclosure) {
    out.push_str("  \"disclosure\": {\n");
    let _ = writeln!(
        out,
        "    \"controlModel\": {},",
        json_string(&disclosure.control_model)
    );
    let caps = disclosure
        .capabilities
        .iter()
        .map(|c| json_string(c))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "    \"capabilities\": [{caps}]");
    out.push_str("  }\n");
}

/// Render one module object into the JSON buffer at a fixed two-space indent.
#[allow(clippy::too_many_lines)] // one flat writer, one block per JSON member
fn render_module_json(out: &mut String, module: &ModuleDoc, index: &AnchorIndex) {
    out.push_str("    {\n");
    let _ = writeln!(out, "      \"name\": {},", json_string(&module.name));
    let _ = writeln!(
        out,
        "      \"kind\": {},",
        json_string(module_kind_tag(&module.kind))
    );
    if let ModuleKind::Dependency(package) = &module.kind {
        let _ = writeln!(out, "      \"package\": {},", json_string(package));
    }
    let _ = writeln!(out, "      \"comment\": {},", json_string(&module.comment));

    out.push_str("      \"unions\": [");
    for (i, union) in module.unions.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        out.push_str("        {\n");
        let _ = writeln!(out, "          \"name\": {},", json_string(&union.name));
        let _ = writeln!(out, "          \"params\": {},", union.params);
        if let TypeShape::Declared(declaration) = &union.shape {
            let _ = writeln!(
                out,
                "          \"declaration\": {},",
                json_string(declaration)
            );
        }
        let _ = writeln!(
            out,
            "          \"comment\": {},",
            json_string(&union.comment)
        );
        out.push_str("          \"constructors\": [");
        for (j, ctor) in union.ctors().iter().enumerate() {
            out.push_str(if j == 0 { "\n" } else { ",\n" });
            out.push_str("            {\n");
            let _ = writeln!(out, "              \"name\": {},", json_string(&ctor.name));
            let args = ctor
                .args
                .iter()
                .map(|a| json_string(a))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "              \"args\": [{args}]");
            out.push_str("            }");
        }
        out.push_str(if union.ctors().is_empty() {
            "]\n"
        } else {
            "\n          ]\n"
        });
        out.push_str("        }");
    }
    out.push_str(if module.unions.is_empty() {
        "],\n"
    } else {
        "\n      ],\n"
    });

    out.push_str("      \"values\": [");
    for (i, value) in module.values.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        out.push_str("        {\n");
        let _ = writeln!(out, "          \"name\": {},", json_string(&value.name));
        let _ = writeln!(
            out,
            "          \"signature\": {},",
            json_string(&value.signature.text())
        );
        let _ = writeln!(
            out,
            "          \"comment\": {},",
            json_string(&value.comment)
        );
        // The in-package cross-references this signature resolves to — the
        // structured form a `docs.json` consumer resolves, with the anchor
        // shared by the Markdown and HTML renderings.
        let refs = value
            .signature
            .resolved()
            .map(|ty| signature_references(ty, index))
            .unwrap_or_default();
        out.push_str("          \"references\": [");
        for (k, r) in refs.iter().enumerate() {
            out.push_str(if k == 0 { "\n" } else { ",\n" });
            out.push_str("            {\n");
            let _ = writeln!(out, "              \"module\": {},", json_string(&r.module));
            let _ = writeln!(out, "              \"name\": {},", json_string(&r.name));
            let _ = writeln!(
                out,
                "              \"anchor\": {}",
                json_string(&r.anchor())
            );
            out.push_str("            }");
        }
        out.push_str(if refs.is_empty() {
            "]\n"
        } else {
            "\n          ]\n"
        });
        out.push_str("        }");
    }
    out.push_str(if module.values.is_empty() {
        "]\n"
    } else {
        "\n      ]\n"
    });
    out.push_str("    }");
}

/// Encode a string as a JSON string literal via the CLI's one JSON-string SSOT
/// ([`crate::cli_args::json::string`]) so the multi-line `docs.json` and the
/// compact `--json` verdicts escape identically.
fn json_string(s: &str) -> String {
    crate::cli_args::json::string(s)
}

/// The type-parameter suffix a union type displays (`Maybe` at arity 1 → ` a`).
fn union_params(params: usize) -> String {
    if params == 0 {
        return String::new();
    }
    let names: Vec<String> = (0..params)
        .map(|i| ipe_types::letters(u32::try_from(i).unwrap_or(u32::MAX)).to_string())
        .collect();
    format!(" {}", names.join(" "))
}

/// Render a signature's pieces as Markdown: an in-package type is a
/// `[Type](page#anchor)` link, everything else is inline `` `code` ``.
fn markdown_signature(pieces: &[SigPiece]) -> String {
    let mut out = String::new();
    for piece in pieces {
        match piece {
            SigPiece::Text(t) => {
                let _ = write!(out, "`{t}`");
            }
            SigPiece::Link { text, target } => {
                let _ = write!(out, "[`{text}`]({})", target.href("md"));
            }
        }
    }
    out
}

/// A doc comment as the Markdown page of a module of `kind` carries it.
///
/// A dependency's comment is untrusted: it is shown as fenced text, so no
/// Markdown viewer reads HTML or a link out of it.
fn markdown_comment(kind: &ModuleKind, comment: &str) -> String {
    match kind {
        ModuleKind::Local | ModuleKind::Stdlib => comment.to_owned(),
        ModuleKind::Dependency(_) => {
            // The fence outlasts every backtick run, so no line of the comment closes it.
            let longest = comment.split(|c| c != '`').map(str::len).max().unwrap_or(0);
            let fence = "`".repeat(longest.saturating_add(1).max(3));
            format!("{fence}text\n{comment}\n{fence}")
        }
    }
}

/// Render one module's documentation as Markdown — a pure view over its
/// [`ModuleDoc`], with in-package type references linked via `index`.
fn render_markdown(module: &ModuleDoc, index: &AnchorIndex) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {}\n", module.name);
    if !module.comment.is_empty() {
        let _ = writeln!(out, "{}\n", markdown_comment(&module.kind, &module.comment));
    }

    if !module.unions.is_empty() {
        out.push_str("## Types\n\n");
        for union in &module.unions {
            let _ = writeln!(out, "### `{}{}`\n", union.name, union_params(union.params));
            if let TypeShape::Declared(declaration) = &union.shape {
                let _ = writeln!(out, "`{declaration}`\n");
            }
            if !union.comment.is_empty() {
                let _ = writeln!(out, "{}\n", markdown_comment(&module.kind, &union.comment));
            }
            for ctor in union.ctors() {
                if ctor.args.is_empty() {
                    let _ = writeln!(out, "- `{}`", ctor.name);
                } else {
                    let mut line = format!("`{} `", ctor.name);
                    for arg in &ctor.arg_types {
                        line.push_str(&markdown_signature(&signature_pieces(arg, index)));
                        line.push(' ');
                    }
                    let _ = writeln!(out, "- {}", line.trim_end());
                }
            }
            out.push('\n');
        }
    }

    if !module.values.is_empty() {
        out.push_str("## Values\n\n");
        for value in &module.values {
            let sig = markdown_signature(&value.signature.pieces(index));
            let _ = writeln!(out, "### `{}`\n", value.name);
            let _ = writeln!(out, "`{} :` {}\n", value.name, sig);
            if !value.comment.is_empty() {
                let _ = writeln!(out, "{}\n", markdown_comment(&module.kind, &value.comment));
            }
        }
    }
    out
}

// ===========================================================================
// Namespace hierarchy — shared by Markdown index, HTML nav, and plain list.
// ===========================================================================

/// A node in the namespace tree built from dotted module names.
///
/// Each node represents one segment (e.g. `Db` within `Ipe.Db`). A node is a
/// *module* when a [`ModuleDoc`] exists at its exact dotted path; it is a
/// *namespace header* when it has children but no module of its own at that
/// exact path. Children are kept in sorted order so every level renders
/// alphabetically.
struct NamespaceNode {
    /// The dotted path to this node (e.g. `Ipe.Db`).
    full_name: String,
    /// Whether a [`ModuleDoc`] exists at this exact path.
    is_module: bool,
    /// Child nodes, sorted alphabetically by their trailing segment.
    children: Vec<Self>,
}

/// Build a namespace tree from a flat, sorted slice of module names.
///
/// Returns the root children (the top-level segments). A pure prefix node
/// that has children but no module of its own at its exact path is marked
/// `is_module = false` and renders as a non-link header.
fn build_namespace_tree(names: &[&str]) -> Vec<NamespaceNode> {
    let mut roots: Vec<NamespaceNode> = Vec::new();
    for name in names {
        insert_into_tree(&mut roots, &name.split('.').collect::<Vec<_>>(), 0);
    }
    roots
}

/// Recursively insert a dotted module name into the tree at `depth`.
fn insert_into_tree(nodes: &mut Vec<NamespaceNode>, segments: &[&str], depth: usize) {
    if depth >= segments.len() {
        return;
    }
    let Some(prefix_segs) = segments.get(..=depth) else {
        return;
    };
    let prefix = prefix_segs.join(".");

    if let Some(node) = nodes.iter_mut().find(|n| n.full_name == prefix) {
        if depth + 1 == segments.len() {
            node.is_module = true;
        } else {
            insert_into_tree(&mut node.children, segments, depth + 1);
        }
    } else {
        let is_module = depth + 1 == segments.len();
        let mut node = NamespaceNode {
            full_name: prefix,
            is_module,
            children: Vec::new(),
        };
        if !is_module {
            insert_into_tree(&mut node.children, segments, depth + 1);
        }
        nodes.push(node);
        nodes.sort_by(|a, b| a.full_name.cmp(&b.full_name));
    }
}

/// Render a namespace tree as indented Markdown lines.
///
/// Modules are links to their `.md` page; pure prefix headers are bold text
/// with no link. Each namespace depth is indented by exactly 2 spaces.
fn render_markdown_tree(nodes: &[NamespaceNode], depth: usize, out: &mut String) {
    let indent = "  ".repeat(depth);
    for node in nodes {
        if node.is_module {
            let stem = module_stem(&node.full_name);
            let _ = writeln!(out, "{indent}- [{name}]({stem}.md)", name = node.full_name);
        } else {
            let _ = writeln!(out, "{indent}- **{}**", node.full_name);
        }
        render_markdown_tree(&node.children, depth + 1, out);
    }
}

/// Each dependency package the docs hold, in name order.
fn dependency_packages(docs: &DocsJson) -> BTreeSet<&str> {
    docs.modules
        .iter()
        .filter_map(|m| match &m.kind {
            ModuleKind::Dependency(package) => Some(package.as_str()),
            ModuleKind::Local | ModuleKind::Stdlib => None,
        })
        .collect()
}

/// Render the Markdown index page for the whole doc set.
///
/// Presents project modules under their section first, then the stdlib, each
/// section as its own namespace tree. When only stdlib modules are present the
/// project section is omitted.
fn render_markdown_index(docs: &DocsJson) -> String {
    let mut out = String::from("# API documentation\n\n");

    let project_names: Vec<&str> = docs
        .modules
        .iter()
        .filter(|m| m.kind == ModuleKind::Local)
        .map(|m| m.name.as_str())
        .collect();

    let stdlib_names: Vec<&str> = docs
        .modules
        .iter()
        .filter(|m| m.kind == ModuleKind::Stdlib)
        .map(|m| m.name.as_str())
        .collect();

    if !project_names.is_empty() {
        let _ = writeln!(out, "## {}\n", crate::text::site_project_modules());
        let tree = build_namespace_tree(&project_names);
        render_markdown_tree(&tree, 0, &mut out);
        out.push('\n');
    }

    for package in dependency_packages(docs) {
        let names: Vec<&str> = docs
            .modules
            .iter()
            .filter(|m| matches!(&m.kind, ModuleKind::Dependency(owner) if owner == package))
            .map(|m| m.name.as_str())
            .collect();
        let _ = writeln!(out, "## {}\n", text::site_dependency_modules(&package));
        let tree = build_namespace_tree(&names);
        render_markdown_tree(&tree, 0, &mut out);
        out.push('\n');
    }

    if !stdlib_names.is_empty() {
        let _ = writeln!(out, "## {}\n", crate::text::site_standard_library());
        let tree = build_namespace_tree(&stdlib_names);
        render_markdown_tree(&tree, 0, &mut out);
    }

    out
}

/// Render a namespace tree into a string with 2-space indent per depth.
///
/// Module nodes emit their full dotted name; pure prefix header nodes emit
/// their full dotted name followed by `/` to indicate they are a namespace
/// without a module at that exact path.
fn render_plain_tree(nodes: &[NamespaceNode], depth: usize, out: &mut String) {
    let indent = "  ".repeat(depth);
    for node in nodes {
        if node.is_module {
            let _ = writeln!(out, "{indent}{}", node.full_name);
        } else {
            let _ = writeln!(out, "{indent}{}/", node.full_name);
        }
        render_plain_tree(&node.children, depth + 1, out);
    }
}

// ===========================================================================
// HTML site — a self-contained static rendering over the same `DocsJson` model.
// ===========================================================================

/// The bundled stylesheet the HTML site links, written once beside the pages so
/// the site is self-contained and opens over `file://` with no network fetch.
const STYLE_CSS: &str = "\
/* Palette: dark by default, following the system preference; the light set
   applies under a light system preference or an explicit [data-theme]. */
:root {
  color-scheme: light dark;
  --bg: #1e232b;
  --surface: #262c36;
  --fg: #e6e9ee;
  --fg-body: #cdd3db;
  --muted: #9aa2ad;
  --accent: #f2e29a;
  --accent-strong: #f7ecb0;
  --border: #3a4150;
  --inline-bg: #2c333f;
  --code-kw: #d6a2ff; --code-ty: #8fd3e8; --code-tv: #b8c0cc; --code-fn: #9ec1ff;
  --code-kn: #7fd0ff; --code-ct: #ffbe7a; --code-va: #d7dbe0; --code-mo: #b7a6ff;
  --code-op: #cdd3db; --code-st: #9be3a6; --code-nm: #ffb28a; --code-cm: #8b93a0;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #ffffff; --surface: #f4f5f7; --fg: #1c2128; --fg-body: #2f3641;
    --muted: #616873; --accent: #8a6d00; --accent-strong: #6f5700;
    --border: #d7dbe0; --inline-bg: #eceef1;
    --code-kw: #7c3aed; --code-ty: #0e7490; --code-tv: #6b7280; --code-fn: #1d4ed8;
    --code-kn: #0369a1; --code-ct: #b45309; --code-va: #374151; --code-mo: #4338ca;
    --code-op: #374151; --code-st: #166534; --code-nm: #9a3412; --code-cm: #6b7280;
  }
}
:root[data-theme=light] {
  --bg: #ffffff; --surface: #f4f5f7; --fg: #1c2128; --fg-body: #2f3641;
  --muted: #616873; --accent: #8a6d00; --accent-strong: #6f5700;
  --border: #d7dbe0; --inline-bg: #eceef1;
  --code-kw: #7c3aed; --code-ty: #0e7490; --code-tv: #6b7280; --code-fn: #1d4ed8;
  --code-kn: #0369a1; --code-ct: #b45309; --code-va: #374151; --code-mo: #4338ca;
  --code-op: #374151; --code-st: #166534; --code-nm: #9a3412; --code-cm: #6b7280;
}
:root[data-theme=dark] {
  --bg: #1e232b; --surface: #262c36; --fg: #e6e9ee; --fg-body: #cdd3db;
  --muted: #9aa2ad; --accent: #f2e29a; --accent-strong: #f7ecb0;
  --border: #3a4150; --inline-bg: #2c333f;
  --code-kw: #d6a2ff; --code-ty: #8fd3e8; --code-tv: #b8c0cc; --code-fn: #9ec1ff;
  --code-kn: #7fd0ff; --code-ct: #ffbe7a; --code-va: #d7dbe0; --code-mo: #b7a6ff;
  --code-op: #cdd3db; --code-st: #9be3a6; --code-nm: #ffb28a; --code-cm: #8b93a0;
}
*, *::before, *::after { box-sizing: border-box; }
body {
  font: 16px/1.6 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  margin: 0; padding: 0; max-width: none;
  background: var(--bg); color: var(--fg);
}
.page-body { max-width: 60rem; margin-inline: auto; padding: 1.5rem 2rem; }
h1 { font-size: 1.6rem; color: var(--accent); }
h2 { font-size: 1.2rem; margin-top: 2rem; color: var(--accent); }
h3 { font-size: 1.05rem; margin-top: 1.5rem; color: var(--accent); }
h4, h5, h6 { font-size: 1rem; margin-top: 1.2rem; color: var(--fg); }
table.doc-table {
  border-collapse: collapse; margin: 1rem 0; width: 100%;
  font-size: 0.9rem;
}
table.doc-table th, table.doc-table td {
  border: 1px solid var(--border); padding: 0.4rem 0.7rem; text-align: left;
  vertical-align: top;
}
table.doc-table th { background: var(--surface); color: var(--fg); }
.dead-link { color: inherit; }
a { color: var(--accent); text-decoration: none; }
a:hover, a:focus { color: var(--accent-strong); text-decoration: underline; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.skip-link {
  position: absolute; left: -999px; top: 0; z-index: 200;
  background: var(--surface); color: var(--fg); padding: 0.5rem 0.9rem;
  border: 1px solid var(--border); border-radius: 0 0 6px 0;
}
.skip-link:focus { left: 0; }
nav.site-header {
  background: var(--surface); border-bottom: 1px solid var(--border);
  padding: 0.6rem 1.5rem; display: flex; align-items: center; gap: 1.2rem;
  flex-wrap: wrap; position: sticky; top: 0; z-index: 10;
}
nav.site-header .site-title {
  font-weight: 700; color: var(--accent-strong); font-size: 1rem;
  text-decoration: none; margin-right: 0.4rem;
}
nav.site-header .site-title .title-short { display: none; }
.nav-links { display: contents; }
nav.site-header a { color: var(--fg); font-size: 0.9rem; }
nav.site-header a:hover, nav.site-header a:focus { color: var(--accent-strong); }
nav.site-header a.active { color: var(--accent); font-weight: 600; }
nav.site-header .sep {
  color: var(--border); font-size: 1.2rem; line-height: 1;
  user-select: none;
}
nav.site-header .search-wrap { margin-left: auto; position: relative; }
nav.site-header input.nav-search {
  width: 14rem; padding: 0.25rem 0.6rem; font-size: 0.9rem;
  background: var(--bg); color: var(--fg);
  border: 1px solid var(--border); border-radius: 4px;
}
nav.site-header input.nav-search:focus { outline: 2px solid var(--accent); }
.theme-toggle, .nav-toggle {
  background: var(--bg); color: var(--fg); border: 1px solid var(--border);
  border-radius: 4px; padding: 0.2rem 0.5rem; font-size: 1rem; cursor: pointer;
  line-height: 1.2;
}
.theme-toggle:hover, .nav-toggle:hover { color: var(--accent-strong); }
.theme-toggle .theme-icon-light { display: none; }
:root[data-theme=light] .theme-toggle .theme-icon-light { display: inline; }
:root[data-theme=light] .theme-toggle .theme-icon-dark { display: none; }
@media (prefers-color-scheme: light) {
  :root:not([data-theme]) .theme-toggle .theme-icon-light { display: inline; }
  :root:not([data-theme]) .theme-toggle .theme-icon-dark { display: none; }
}
.nav-toggle { display: none; }
.nav-toggle .nav-toggle-close { display: none; }
.search-results {
  position: absolute; top: calc(100% + 4px); right: 0; width: 20rem;
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 6px; list-style: none; margin: 0; padding: 0.25rem 0;
  z-index: 100; display: none; max-height: 18rem; overflow-y: auto;
}
.search-results li a {
  display: block; padding: 0.3rem 0.8rem; font-size: 0.85rem;
  color: var(--fg);
}
.search-results li a:hover, .search-results li.active a {
  background: var(--bg); color: var(--accent-strong);
}
.search-results li a .sr-kind { color: var(--muted); font-size: 0.75rem; margin-left: 0.4rem; }
nav.crumb { margin-bottom: 1.5rem; font-size: 0.9rem; }
input.filter {
  width: 100%; box-sizing: border-box; margin: 0.5rem 0 1.5rem;
  padding: 0.5rem 0.7rem; font-size: 1rem;
  background: var(--surface); color: var(--fg);
  border: 1px solid var(--border); border-radius: 6px;
}
input.filter:focus { outline: 2px solid var(--accent); outline-offset: 1px; }
section.group { margin-top: 1.5rem; }
ul.modules {
  list-style: none; padding: 0; margin: 0.5rem 0 0;
  columns: 3 14rem; column-gap: 2rem;
}
/* Root modules breathe; a parent and its children read as one tight block
   (issue #1874, item 15). */
ul.modules > li { margin: 0.55rem 0; break-inside: avoid; }
ul.modules ul { padding-left: 1.1rem; margin-top: 0.1rem; }
ul.modules ul li { margin: 0.12rem 0; }
section.entry { border-top: 1px solid var(--border); padding-top: 0.5rem; margin-top: 1.5rem; }
section.entry h3 { margin: 0 0 0.3rem; font-size: 1.05rem; color: var(--accent); }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
/* Inline code / symbols sit in a rounded-border rectangle for emphasis
   (issue #1874, item 11). */
p.comment code, li code, .entry-code code, code.inline {
  background: var(--inline-bg); border: 1px solid var(--border);
  border-radius: 4px; padding: 0.05em 0.35em; font-size: 0.88em;
}
pre.sig {
  background: var(--surface); padding: 0.4rem 0.6rem;
  border-radius: 4px; overflow-x: auto; border: 1px solid var(--border);
}
/* Readable body prose (issue #1874, item 11) — not the low-contrast muted grey. */
p.comment { margin: 0.5rem 0 0; color: var(--fg-body); }
ul.doc-list { margin: 0.5rem 0 0; padding-left: 1.4rem; color: var(--fg-body); }
ul.doc-list li { margin: 0.2rem 0; }
pre.doc-code {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 4px; padding: 0.6rem 0.8rem; overflow-x: auto;
  margin: 0.6rem 0 0; color: var(--fg);
}
pre.doc-code code { background: none; padding: 0; border: 0; }
/* Non-clickable namespace headers: dimmed grey, NOT italic (issue #1874, item 14). */
span.ns-header { color: var(--muted); font-style: normal; }
section.kind-group { margin-bottom: 2.5rem; }
section.kind-group h2 { margin-bottom: 0.6rem; }
ul.curated-entries {
  list-style: none; padding: 0; margin: 0;
}
ul.curated-entries li { margin: 0.6rem 0; }
ul.curated-entries .entry-title { font-weight: 600; }
ul.curated-entries .entry-summary { color: var(--muted); font-size: 0.9rem; margin-left: 0.5rem; }
ul.index-entries {
  list-style: none; padding: 0; margin: 0.4rem 0;
}
ul.index-entries li { margin: 0.4rem 0; }
ul.index-entries .entry-key { color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; margin-left: 0.5rem; }
/* Aligned two-column table for the Diagnostics and CLI lists (items 5 and 7):
   the code/command in a fixed first column, the title in the next. */
ul.index-table li {
  display: grid; grid-template-columns: minmax(10rem, max-content) 1fr;
  gap: 0.75rem; align-items: baseline;
}
ul.index-table .entry-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--accent);
}
ul.index-table .entry-title { color: var(--fg-body); font-weight: 400; }
p.entry-code { margin: 0.2rem 0 1rem; color: var(--muted); }
/* Syntax-highlight token classes, shared with the docs highlighter. */
.doc-code .kw, .sig .kw { color: var(--code-kw); font-weight: 600; }
.doc-code .ty, .sig .ty { color: var(--code-ty); }
.doc-code .tv, .sig .tv { color: var(--code-tv); }
.doc-code .fn, .sig .fn { color: var(--code-fn); }
.doc-code .kn, .sig .kn { color: var(--code-kn); font-weight: 500; }
.doc-code .ct, .sig .ct { color: var(--code-ct); }
.doc-code .va, .sig .va { color: var(--code-va); }
.doc-code .mo, .sig .mo { color: var(--code-mo); }
.doc-code .op, .sig .op { color: var(--code-op); }
.doc-code .st, .sig .st { color: var(--code-st); }
.doc-code .nm, .sig .nm { color: var(--code-nm); }
.doc-code .cm, .sig .cm { color: var(--code-cm); font-style: italic; }
/* Floating round scroll-to-top button (issue #1874, item 17). */
.scroll-top {
  position: fixed; bottom: 1.5rem; right: 1.5rem; width: 2.75rem; height: 2.75rem;
  border-radius: 50%; border: 1px solid var(--border); background: var(--surface);
  color: var(--accent); font-size: 1.2rem; cursor: pointer; display: none;
  align-items: center; justify-content: center; z-index: 50;
  box-shadow: 0 2px 8px rgba(0,0,0,0.25);
}
.scroll-top.visible { display: flex; }
.scroll-top:hover { color: var(--accent-strong); }
@media (max-width: 48rem) {
  ul.modules { columns: 1; }
  nav.site-header { gap: 0.6rem; }
  nav.site-header .site-title .title-full { display: none; }
  nav.site-header .site-title .title-short { display: inline; }
  .nav-toggle { display: inline-block; margin-left: auto; order: 3; }
  nav.site-header .search-wrap { margin-left: 0; }
  .nav-links {
    display: none; order: 4; flex-basis: 100%;
    flex-direction: column; align-items: flex-start; gap: 0.6rem;
    margin-top: 0.6rem; padding-top: 0.6rem; border-top: 1px solid var(--border);
  }
  .nav-links.open { display: flex; }
  .nav-links .sep { display: none; }
  .nav-links .search-wrap { width: 100%; }
  .nav-links input.nav-search { width: 100%; }
  .search-results { width: 100%; }
  .nav-toggle[aria-expanded=true] .nav-toggle-open { display: none; }
  .nav-toggle[aria-expanded=true] .nav-toggle-close { display: inline; }
  ul.index-table li { grid-template-columns: 1fr; gap: 0.1rem; }
}
@media (prefers-reduced-motion: reduce) { html { scroll-behavior: auto; } }
";

/// The inline filter script bundled into the module-list index page.
///
/// Hides any module list item whose lowercased `data-name` does not contain
/// the (lowercased) query, and collapses a section that ends up with no
/// visible module. No external dependency.
const FILTER_SCRIPT_BODY: &str = "\n\
(function () {
  var box = document.getElementById('filter');
  if (!box) return;
  var items = Array.prototype.slice.call(document.querySelectorAll('li.module'));
  var groups = Array.prototype.slice.call(document.querySelectorAll('section.group'));
  box.addEventListener('input', function () {
    var q = box.value.trim().toLowerCase();
    items.forEach(function (li) {
      var name = li.getAttribute('data-name') || '';
      li.hidden = q !== '' && name.indexOf(q) === -1;
    });
    groups.forEach(function (sec) {
      var any = sec.querySelectorAll('li.module:not([hidden])').length > 0;
      sec.hidden = !any;
    });
  });
})();
";

/// The inline search script embedded in every HTML page.
///
/// Fetches the site's one index ([`SEARCH_INDEX_FILE`]) from the same origin
/// and does client-side substring filtering against key and title. Selecting a
/// result navigates to that entry's page, always by a relative URL. When the
/// index cannot be fetched (a written site opened from `file://`) the box says
/// search needs the preview server; the header links work without it.
const SEARCH_SCRIPT_BODY: &str = "\n\
(function () {
  function getter(proto, name) {
    var d = Object.getOwnPropertyDescriptor(proto, name);
    return d && d.get ? d.get : function () { return null; };
  }
  var cur = getter(Document.prototype, 'currentScript').call(document);
  if (!cur) return;
  var attr = Element.prototype.getAttribute;
  var base = attr.call(cur, 'data-base') === '../' ? '../' : './';
  var offline = attr.call(cur, 'data-offline') || '';
  var box = document.getElementById('nav-search');
  var list = document.getElementById('search-results');
  if (!box || !list) return;
  var INDEX = null;
  var failed = false;
  var active = -1;
  function esc(s) {
    return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }
  function setExpanded(on) { box.setAttribute('aria-expanded', on ? 'true' : 'false'); }
  function show(entries) {
    list.innerHTML = '';
    active = -1;
    entries.slice(0, 12).forEach(function (e) {
      var li = document.createElement('li');
      li.setAttribute('role', 'option');
      var a = document.createElement('a');
      a.href = base + e.href;
      a.setAttribute('tabindex', '-1');
      a.innerHTML = '<span class=\"sr-title\">' + esc(e.title) + '</span>'
        + '<span class=\"sr-kind\">' + esc(e.kind) + '</span>';
      li.appendChild(a);
      list.appendChild(li);
    });
    var any = entries.length > 0;
    list.style.display = any ? 'block' : 'none';
    setExpanded(any);
  }
  // An exact name beats a prefix, and curated pages lead their tier.
  function rank(q) {
    var ql = q.toLowerCase();
    var scored = INDEX.map(function (e) {
      var k = e.key.toLowerCase(), t = e.title.toLowerCase();
      var s = 0;
      if (k === ql || t === ql) s = 1000;
      else if (k.slice(k.lastIndexOf('.') + 1) === ql) s = 900;
      else if (k.indexOf(ql) === 0) s = 800;
      else if (t.indexOf(ql) === 0) s = 600;
      else if (k.indexOf(ql) !== -1) s = 400;
      else if (t.indexOf(ql) !== -1) s = 200;
      if (s > 0 && (e.kind === 'guide' || e.kind === 'topic')) s += 50;
      return { e: e, s: s };
    }).filter(function (x) { return x.s > 0; });
    scored.sort(function (a, b) { return b.s - a.s || a.e.key.length - b.e.key.length; });
    return scored.map(function (x) { return x.e; });
  }
  function highlight(items) {
    for (var i = 0; i < items.length; i++) {
      items[i].setAttribute('aria-selected', i === active ? 'true' : 'false');
      items[i].className = i === active ? 'active' : '';
    }
  }
  function notice() {
    list.innerHTML = '';
    active = -1;
    var li = document.createElement('li');
    li.textContent = offline;
    list.appendChild(li);
    list.style.display = 'block';
    setExpanded(true);
  }
  function update() {
    var q = box.value.trim();
    if (q.length < 1) { list.style.display = 'none'; setExpanded(false); return; }
    if (failed) notice();
    else if (INDEX) show(rank(q));
  }
  box.addEventListener('input', update);
  fetch(base + 'search-index.json', { credentials: 'same-origin' })
    .then(function (r) {
      if (!r.ok) throw new Error('index');
      return r.json();
    })
    .then(function (data) {
      if (!Array.isArray(data)) throw new Error('index');
      INDEX = data;
      update();
    })
    .catch(function () { failed = true; update(); });
  box.addEventListener('keydown', function (ev) {
    var items = list.querySelectorAll('li');
    if (!items.length) return;
    if (ev.key === 'ArrowDown') { ev.preventDefault(); active = Math.min(active + 1, items.length - 1); highlight(items); }
    else if (ev.key === 'ArrowUp') { ev.preventDefault(); active = Math.max(active - 1, 0); highlight(items); }
    else if (ev.key === 'Enter' && active >= 0) {
      var a = items[active].querySelector('a');
      if (a) { ev.preventDefault(); window.location.href = a.href; }
    } else if (ev.key === 'Escape') { list.style.display = 'none'; setExpanded(false); }
  });
  document.addEventListener('click', function (ev) {
    if (!box.contains(ev.target) && !list.contains(ev.target)) {
      list.style.display = 'none';
      setExpanded(false);
    }
  });
})();
";

/// Which section of the navigation is currently active.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NavSection {
    Home,
    Guide,
    Topic,
    Idiom,
    Construct,
    Reference,
    Diagnostic,
    Cli,
}

/// Render the persistent site header.
///
/// `base` is the relative path prefix needed to reach the site root from the
/// current page (empty string `""` for root-level pages, `"../"` for pages
/// one directory deep). The active section is highlighted.
fn render_header(active: NavSection, base: &str, chrome: &PageChrome) -> String {
    use crate::text;

    let link = |section: NavSection, href: &str, label: &str| -> String {
        let cls = if active == section {
            " class=\"active\""
        } else {
            ""
        };
        format!("<a href=\"{base}{href}\"{cls}>{}</a>", html::escape(label))
    };
    let mut h = format!(
        "<a class=\"skip-link\" href=\"#content\">{}</a>\n\
         <nav class=\"site-header\" aria-label=\"{}\">\n",
        html::escape(text::site_skip_link()),
        html::escape(text::site_nav_label()),
    );
    // The full title on desktop; the mobile CSS swaps in the short form via a
    // second span — never a bare \"Ipê docs\" (issue #1874, item 20).
    let _ = writeln!(
        h,
        "<a class=\"site-title\" href=\"{base}index.html\">\
         <span class=\"title-full\">{}</span>\
         <span class=\"title-short\">{}</span></a>",
        html::escape(text::site_title_full()),
        html::escape(text::site_title_short()),
    );
    let _ = writeln!(
        h,
        "<button class=\"nav-toggle\" id=\"nav-toggle\" type=\"button\" \
         aria-label=\"{}\" aria-expanded=\"false\" aria-controls=\"nav-links\">\
         <span class=\"nav-toggle-open\">\u{2630}</span>\
         <span class=\"nav-toggle-close\">\u{2715}</span></button>",
        html::escape(text::site_menu_label()),
    );
    h.push_str("<div class=\"nav-links\" id=\"nav-links\">\n");
    for (section, href, label) in [
        (NavSection::Guide, "guide/index.html", text::site_guides()),
        (NavSection::Topic, "topic/index.html", text::site_topics()),
        (NavSection::Idiom, "idiom/index.html", text::site_idioms()),
        (
            NavSection::Construct,
            "construct/index.html",
            text::site_constructs(),
        ),
    ] {
        h.push_str(&link(section, href, label));
        h.push('\n');
    }
    h.push_str("<span class=\"sep\" aria-hidden=\"true\">\u{2502}</span>\n");
    h.push_str(&link(
        NavSection::Reference,
        "module/index.html",
        text::site_reference(),
    ));
    h.push('\n');
    if chrome.project {
        // Never marked active: the reference page it opens is already marked.
        let _ = writeln!(
            h,
            "<a href=\"{base}module/index.html#project\">{}</a>",
            html::escape(text::site_project())
        );
    }
    h.push_str(&link(
        NavSection::Diagnostic,
        "diagnostic/index.html",
        text::site_diagnostics(),
    ));
    h.push('\n');
    h.push_str(&link(NavSection::Cli, "cli/index.html", text::site_cli()));
    h.push('\n');
    let _ = writeln!(
        h,
        "<span class=\"search-wrap\" role=\"search\">\
         <input type=\"search\" id=\"nav-search\" class=\"nav-search\" \
         placeholder=\"{}\" aria-label=\"{}\" \
         role=\"combobox\" aria-expanded=\"false\" aria-controls=\"search-results\" \
         aria-autocomplete=\"list\" autocomplete=\"off\">\
         <ul class=\"search-results\" id=\"search-results\" role=\"listbox\" \
         aria-label=\"{}\"></ul>\
         </span>",
        html::escape(text::site_search_placeholder()),
        html::escape(text::site_search_label()),
        html::escape(text::site_search_results_label()),
    );
    let _ = writeln!(
        h,
        "<button class=\"theme-toggle\" id=\"theme-toggle\" type=\"button\" \
         aria-label=\"{}\" aria-pressed=\"false\">\
         <span class=\"theme-icon-dark\" aria-hidden=\"true\">\u{263e}</span>\
         <span class=\"theme-icon-light\" aria-hidden=\"true\">\u{2600}</span></button>",
        html::escape(text::site_theme_toggle_label()),
    );
    h.push_str("</div>\n");
    h.push_str("</nav>\n");
    h.push_str(&chrome.search_script);
    h.push_str(&inline_script(NAV_UX_SCRIPT_BODY));
    h
}

/// The inline script powering the theme toggle, the mobile hamburger and the
/// floating scroll-to-top button. Static — no user content reaches it.
const NAV_UX_SCRIPT_BODY: &str = "\n\
(function () {
  var root = document.documentElement;
  // Theme: stored choice wins, else the system preference (the default).
  var stored = null;
  try { stored = localStorage.getItem('ipe-theme'); } catch (e) {}
  function apply(theme) {
    if (theme === 'light' || theme === 'dark') { root.setAttribute('data-theme', theme); }
    else { root.removeAttribute('data-theme'); }
    var btn = document.getElementById('theme-toggle');
    if (btn) {
      var dark = theme === 'dark' ||
        (theme !== 'light' && window.matchMedia &&
         window.matchMedia('(prefers-color-scheme: dark)').matches);
      btn.setAttribute('aria-pressed', dark ? 'true' : 'false');
    }
  }
  apply(stored);
  var toggle = document.getElementById('theme-toggle');
  if (toggle) {
    toggle.addEventListener('click', function () {
      var cur = root.getAttribute('data-theme');
      var sysDark = window.matchMedia &&
        window.matchMedia('(prefers-color-scheme: dark)').matches;
      var isDark = cur ? cur === 'dark' : sysDark;
      var next = isDark ? 'light' : 'dark';
      try { localStorage.setItem('ipe-theme', next); } catch (e) {}
      apply(next);
    });
  }
  // Mobile menu.
  var navToggle = document.getElementById('nav-toggle');
  var navLinks = document.getElementById('nav-links');
  if (navToggle && navLinks) {
    navToggle.addEventListener('click', function () {
      var open = navLinks.classList.toggle('open');
      navToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }
  // Scroll-to-top.
  var top = document.getElementById('scroll-top');
  if (top) {
    window.addEventListener('scroll', function () {
      top.classList.toggle('visible', window.scrollY > 300);
    }, { passive: true });
    top.addEventListener('click', function () {
      var reduce = window.matchMedia &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      window.scrollTo({ top: 0, behavior: reduce ? 'auto' : 'smooth' });
    });
  }
})();
";

/// Every script a preview page can carry, as the exact text the policy hashes.
const PREVIEW_SCRIPTS: [&str; 3] = [FILTER_SCRIPT_BODY, SEARCH_SCRIPT_BODY, NAV_UX_SCRIPT_BODY];

/// The `frame-ancestors` directive: header-only, so the `<meta>` copy drops it.
const FRAME_ANCESTORS_DIRECTIVE: &str = "; frame-ancestors 'none'";

/// One script element around `body`, the text the policy hashes.
fn inline_script(body: &str) -> String {
    format!("<script>{body}</script>\n")
}

/// The `'sha256-…'` source admitting one inline script by its exact text.
fn script_hash(text: &str) -> String {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(text.as_bytes()))
    )
}

/// The hash sources of [`PREVIEW_SCRIPTS`], computed once.
fn script_hashes() -> &'static [String; 3] {
    static HASHES: OnceLock<[String; 3]> = OnceLock::new();
    HASHES.get_or_init(|| PREVIEW_SCRIPTS.map(script_hash))
}

/// The security headers every preview response leaves under.
///
/// The one policy covers the whole site: a page's scripts are the hashed
/// constants and the search index is a same-origin file, so no page needs a
/// policy of its own.
struct PreviewHeaders {
    csp: String,
}

impl PreviewHeaders {
    /// The headers every preview response carries: the policy, and no framing.
    fn site_headers(&self) -> crate::loopback_http::SiteHeaders<'_> {
        crate::loopback_http::SiteHeaders {
            csp: &self.csp,
            framing: crate::loopback_http::Framing::Deny,
        }
    }

    /// The policy as a written page's `<meta http-equiv>` carries it.
    fn meta_csp(&self) -> String {
        self.csp
            .strip_suffix(FRAME_ANCESTORS_DIRECTIVE)
            .unwrap_or(&self.csp)
            .to_owned()
    }
}

/// The preview's headers, built once from the script hashes.
fn preview_headers() -> &'static PreviewHeaders {
    static HEADERS: OnceLock<PreviewHeaders> = OnceLock::new();
    HEADERS.get_or_init(|| PreviewHeaders {
        csp: format!(
            "default-src 'none'; script-src {}; connect-src 'self'; style-src 'self'; \
             img-src 'self' data:; \
             font-src 'self'; base-uri 'none'; form-action 'none'{FRAME_ANCESTORS_DIRECTIVE}",
            script_hashes().join(" ")
        ),
    })
}

/// Parse a leading `[label](url)` link. Returns the label text, the URL, and
/// the byte length consumed, or `None` when the slice does not open a
/// well-formed link. Nested brackets in the label and parens in the URL are
/// not supported (rendered literally) — a deliberately small, safe subset.
fn parse_link(s: &str) -> Option<(String, String, usize)> {
    let after_open = s.strip_prefix('[')?;
    let close = after_open.find(']')?;
    let label = after_open.get(..close)?;
    let after_label = after_open.get(close + 1..)?;
    let after_paren = after_label.strip_prefix('(')?;
    let close_paren = after_paren.find(')')?;
    let url = after_paren.get(..close_paren)?;
    // Reject a scheme that could execute script through the one doc-path
    // href-safety SSOT (`ipe_docs::markdown::SafeHref`); a link the SSOT refuses
    // is left literal rather than unwrapped (`?` early-returns on refusal).
    ipe_docs::markdown::SafeHref::parse(url)?;
    let consumed = 1 + close + 1 + 1 + close_paren + 1;
    Some((label.to_owned(), url.to_owned(), consumed))
}

/// Render a doc-comment / Markdown body to HTML through the one doc-side
/// Markdown path: the `Ipe.Markdown` port's parser and escape-by-default walker
/// (`ipe_docs::markdown`). Headings are shifted so a body heading nests under
/// the page chrome, prose carries the `comment` class, and fenced code is
/// Ipê-highlighted. Unrecognised or malformed markup renders as safe escaped
/// text — never a panic, never injected markup.
fn render_comment_html(comment: &str) -> String {
    use ipe_docs::markdown::{parse::parse_blocks, walker};

    // Section headings inside a page body start at h3 so they nest under the
    // page's own h1/h2 chrome (the walker clamps at h6).
    let normalised = crate::doc_fence::fence_indented_code(comment);
    let highlight = |body: &str| highlight_ipe_snippet(body);
    let opts = walker::WalkOptions {
        heading_offset: 2,
        code_renderer: Some(&highlight),
        para_class: Some("comment"),
        heading_ids: None,
    };
    walker::blocks_to_html(&parse_blocks(&normalised), &opts)
}

/// Syntax-highlight an Ipê snippet into `<code>…</code>` inner HTML.
///
/// The snippet is fed through the shared `ipe_docs` highlighter (the real lexer,
/// no hand-rolled tokenizer); when it does not parse as a module — most excerpts
/// do not — the highlighter falls back to escaped text. Deterministic and
/// escape-safe: no snippet content can inject markup.
fn highlight_ipe_snippet(source: &str) -> String {
    ipe_docs::render::highlight_snippet(source)
}

/// Render a signature's pieces as HTML: an in-package type is an `<a href>` to
/// its anchor, everything else is escaped text.
fn html_signature(pieces: &[SigPiece]) -> String {
    let mut out = String::new();
    for piece in pieces {
        match piece {
            SigPiece::Text(t) => out.push_str(&html::escape(t)),
            SigPiece::Link { text, target } => {
                let _ = write!(
                    out,
                    "<a href=\"{}\">{}</a>",
                    html::escape(&target.href("html")),
                    html::escape(text)
                );
            }
        }
    }
    out
}

/// Wrap a page body in the shared HTML shell (doctype, `<head>` linking the
/// bundled stylesheet, `<body>`).
///
/// `css_href` is the relative path to `style.css` from the page's location.
/// `header` is the rendered persistent nav header (already HTML, inserted
/// before the body wrapper). When absent, a bare `<body>` is emitted (used
/// only by legacy callers that do not yet carry a header).
fn html_page(title: &str, css_href: &str, header: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"{}\">\n\
         <title>{}</title>\n<link rel=\"icon\" href=\"data:,\">\n\
         <link rel=\"stylesheet\" href=\"{css_href}\">\n</head>\n\
         <body>\n{header}<main id=\"content\" class=\"page-body\">\n{body}</main>\n\
         <button id=\"scroll-top\" class=\"scroll-top\" type=\"button\" \
         aria-label=\"{}\">\u{2191}</button>\n</body>\n</html>\n",
        preview_headers().meta_csp(),
        html::escape(title),
        html::escape(crate::text::site_scroll_top_label()),
    )
}

/// The constant search script, told its page's way to the site root and the
/// notice it shows when the index cannot be fetched. Both travel as
/// attributes, so the script text the policy hashes is the same on every page.
fn build_search_script(href_base: &'static str) -> String {
    format!(
        "<script data-base=\"{href_base}\" data-offline=\"{}\">{SEARCH_SCRIPT_BODY}</script>\n",
        html::escape(crate::text::site_search_offline()),
    )
}

/// Sort curated entries: entries with an explicit `order:` first (ascending),
/// then alphabetically by title for the remainder.
fn sort_curated_entries(entries: &mut Vec<&crate::doc_bundle::DocEntry>) {
    entries.sort_by(|a, b| match (a.order, b.order) {
        (Some(oa), Some(ob)) => oa.cmp(&ob).then_with(|| a.title.cmp(&b.title)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.title.cmp(&b.title),
    });
}

/// Extract a human title from a Markdown body: the text of its first ATX
/// heading (`# …`), with any leading diagnostic code and backtick markers
/// stripped. Returns `None` when the body has no heading — the caller then falls
/// back to the entry key.
fn explain_title(body: &str) -> Option<String> {
    for line in body.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix('#') else {
            if t.is_empty() {
                continue;
            }
            // A body that opens with prose (no heading) has no title to lift.
            return None;
        };
        let heading = rest.trim_start_matches('#').trim();
        // Drop a leading `IPE-Xnnnn` code token plus its separator so the title is
        // the description, not the code the list already prints alongside it.
        let heading = strip_leading_code(heading);
        let plain: String = heading.chars().filter(|&c| c != '`').collect();
        let plain = plain.trim().to_owned();
        if plain.is_empty() {
            return None;
        }
        return Some(plain);
    }
    None
}

/// Strip a leading `IPE-Xnnnn` diagnostic code and its trailing separator
/// (`:`, `—`, `-`, or whitespace) from a heading, so `IPE-E0001 — Foo` becomes
/// `Foo`. A heading without such a prefix is returned unchanged.
fn strip_leading_code(heading: &str) -> &str {
    let Some(rest) = heading.strip_prefix("IPE-") else {
        return heading;
    };
    // The code token is `IPE-` followed by non-space, non-separator characters.
    let code_len = rest
        .find(|c: char| c.is_whitespace() || c == ':' || c == '—')
        .unwrap_or(rest.len());
    let after = rest[code_len..].trim_start_matches([' ', '\t', ':', '—', '-']);
    if after.is_empty() {
        heading
    } else {
        after.trim()
    }
}

/// Extract a one-line summary from a Markdown body -- the first non-blank,
/// non-heading prose sentence (stripped of backtick markers). Returns an empty
/// string when no suitable sentence is found.
fn first_sentence(body: &str) -> String {
    for line in body.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("---") {
            continue;
        }
        // A plain-text summary: unwrap `[text](url)` links to their text and drop
        // backtick/emphasis markers so no Markdown syntax leaks into the escaped
        // summary.
        let unlinked = strip_markdown_links(t);
        let plain: String = unlinked
            .chars()
            .filter(|&c| !matches!(c, '`' | '*' | '_'))
            .take(120)
            .collect();
        return plain;
    }
    String::new()
}

/// Replace every `[text](url)` with just `text`, leaving other text untouched.
/// A malformed pair is left verbatim.
fn strip_markdown_links(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('[') {
        out.push_str(rest.get(..open).unwrap_or(""));
        let after = rest.get(open..).unwrap_or("");
        if let Some((label, _url, consumed)) = parse_link(after) {
            out.push_str(&label);
            rest = after.get(consumed..).unwrap_or("");
        } else {
            out.push('[');
            rest = after.get(1..).unwrap_or("");
        }
    }
    out.push_str(rest);
    out
}

/// Render the Reference (module) index page.
///
/// Lists all module entries; each links to its module page. Modules are
/// presented in the same hierarchical namespace tree used on the old landing.
fn render_reference_index(docs: &DocsJson, chrome: &PageChrome) -> String {
    let header = render_header(NavSection::Reference, "../", chrome);
    let title = crate::text::site_reference();
    let mut body = format!(
        "<h1>{}</h1>\n\
         <input type=\"search\" id=\"filter\" class=\"filter\" \
         placeholder=\"{}\" aria-label=\"{}\" \
         autocomplete=\"off\">\n",
        html::escape(title),
        html::escape(crate::text::site_filter_modules()),
        html::escape(crate::text::site_filter_modules_label()),
    );

    render_html_module_section_relative(
        &mut body,
        docs,
        &ModuleKind::Local,
        crate::text::site_project_modules(),
    );
    for package in dependency_packages(docs) {
        render_html_module_section_relative(
            &mut body,
            docs,
            &ModuleKind::Dependency(package.to_owned()),
            &text::site_dependency_modules(&package).to_string(),
        );
    }
    render_html_module_section_relative(
        &mut body,
        docs,
        &ModuleKind::Stdlib,
        crate::text::site_standard_library(),
    );

    body.push_str(&inline_script(FILTER_SCRIPT_BODY));
    html_page(title, "../style.css", &header, &body)
}

/// Render one module section for the reference index.
///
/// Like `render_html_module_section` but links resolve relative to
/// `module/index.html` (one level down), so paths are `../{stem}.html`.
fn render_html_module_section_relative(
    body: &mut String,
    docs: &DocsJson,
    kind: &ModuleKind,
    label: &str,
) {
    let names: Vec<&str> = docs
        .modules
        .iter()
        .filter(|m| m.kind == *kind)
        .map(|m| m.name.as_str())
        .collect();
    if names.is_empty() {
        return;
    }
    let _ = writeln!(
        body,
        "<section class=\"group\"{}><h2>{}</h2>",
        if *kind == ModuleKind::Local {
            " id=\"project\""
        } else {
            ""
        },
        html::escape(label)
    );
    let tree = build_namespace_tree(&names);
    render_html_tree_relative(&tree, body);
    body.push_str("</section>\n");
}

/// Render a namespace tree with links relative to a subdirectory page.
///
/// Module links use `../{stem}.html` (one level up from `module/index.html`).
fn render_html_tree_relative(nodes: &[NamespaceNode], out: &mut String) {
    out.push_str("<ul class=\"modules\">\n");
    for node in nodes {
        out.push_str("<li class=\"module\"");
        let _ = write!(
            out,
            " data-name=\"{}\"",
            html::escape(&node.full_name.to_lowercase())
        );
        out.push('>');
        if node.is_module {
            let stem = module_stem(&node.full_name);
            let _ = write!(
                out,
                "<a href=\"../{}.html\">{}</a>",
                html::escape(&stem),
                html::escape(&node.full_name)
            );
        } else {
            let _ = write!(
                out,
                "<span class=\"ns-header\">{}</span>",
                html::escape(&node.full_name)
            );
        }
        if !node.children.is_empty() {
            out.push('\n');
            render_html_tree_relative(&node.children, out);
        }
        out.push_str("</li>\n");
    }
    out.push_str("</ul>\n");
}

/// Render the Diagnostics index page.
///
/// Lists all `Diagnostic` entries (`IPE-Xnnnn — title`), each linking to its
/// page.
fn render_diagnostic_index(bundle: &crate::doc_bundle::DocBundle, chrome: &PageChrome) -> String {
    let header = render_header(NavSection::Diagnostic, "../", chrome);
    let title = crate::text::site_diagnostics();
    let mut body = format!("<h1>{}</h1>\n", html::escape(title));
    body.push_str(&render_code_families());
    body.push_str("<ul class=\"index-entries index-table\">\n");
    let mut entries: Vec<&crate::doc_bundle::DocEntry> = bundle
        .entries_for_kind(crate::doc_bundle::DocKind::Diagnostic)
        .collect();
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    for entry in entries {
        let href = entry_href(entry.kind, &entry.key, "../");
        // `<code>` (accent) then the human title — never the code twice
        // (issue #1874, item 5).
        let _ = writeln!(
            body,
            "<li><a class=\"entry-code\" href=\"{}\">{}</a>\
             <a class=\"entry-title\" href=\"{}\">{}</a></li>",
            html::escape(&href),
            html::escape(&entry.key),
            html::escape(&href),
            html::escape(entry.title.as_str()),
        );
    }
    body.push_str("</ul>\n");
    html_page(title, "../style.css", &header, &body)
}

/// The Diagnostics page's key to the code letters.
///
/// Says what each `IPE-<letter>` family covers, read from the diagnostics
/// family table ([`ipe_diagnostics::FAMILIES`]) so a new family appears here by
/// construction.
fn render_code_families() -> String {
    let mut out = format!(
        "<p class=\"code-families-intro\">{}</p>\n<dl class=\"code-families\">\n",
        crate::text::site_code_families_intro(),
    );
    for row in ipe_diagnostics::FAMILIES {
        let _ = writeln!(
            out,
            "<dt><code>{}</code></dt><dd>{}</dd>",
            row.letter,
            html::escape(row.summary),
        );
    }
    out.push_str("</dl>\n");
    out
}

/// Render the CLI index page.
///
/// Lists all `Cli` entries (subcommand — summary), each linking to its page.
fn render_cli_index(bundle: &crate::doc_bundle::DocBundle, chrome: &PageChrome) -> String {
    let header = render_header(NavSection::Cli, "../", chrome);
    let title = crate::text::site_cli();
    let mut body = format!("<h1>{}</h1>\n", html::escape(title));
    // A two-column aligned table: command in one column, summary in the next, so
    // every summary starts at the same indentation (issue #1874, item 7).
    body.push_str("<ul class=\"index-entries index-table\">\n");
    let mut entries: Vec<&crate::doc_bundle::DocEntry> = bundle
        .entries_for_kind(crate::doc_bundle::DocKind::Cli)
        .collect();
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    for entry in entries {
        let href = entry_href(entry.kind, &entry.key, "../");
        let summary = if entry.title.is_empty() {
            first_sentence(entry.body.as_str())
        } else {
            entry.title.as_str().to_owned()
        };
        let _ = write!(
            body,
            "<li><a class=\"entry-code\" href=\"{}\">{}</a>",
            html::escape(&href),
            html::escape(&entry.key),
        );
        if !summary.is_empty() {
            let _ = write!(
                body,
                "<span class=\"entry-title\">{}</span>",
                html::escape(&summary),
            );
        }
        body.push_str("</li>\n");
    }
    body.push_str("</ul>\n");
    html_page(title, "../style.css", &header, &body)
}

/// Render per-kind index pages for curated kinds (Guide, Topic, Idiom, Construct).
///
/// Each page lists its entries with title and summary. Returns a map of
/// `{kind}/index.html` → HTML content.
fn render_curated_kind_indexes(
    bundle: &crate::doc_bundle::DocBundle,
    chrome: &PageChrome,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (kind, label, nav) in curated_sections() {
        let header = render_header(nav, "../", chrome);
        let mut body = format!("<h1>{}</h1>\n", html::escape(label));
        let mut entries: Vec<&crate::doc_bundle::DocEntry> =
            bundle.entries_for_kind(kind).collect();
        sort_curated_entries(&mut entries);
        body.push_str("<ul class=\"curated-entries\">\n");
        for entry in entries {
            let href = entry_href(kind, &entry.key, "../");
            let summary = first_sentence(entry.body.as_str());
            let _ = write!(
                body,
                "<li><a href=\"{}\" class=\"entry-title\">{}</a>",
                html::escape(&href),
                html::escape(entry.title.as_str())
            );
            if !summary.is_empty() {
                let _ = write!(
                    body,
                    "<span class=\"entry-summary\">{}</span>",
                    html::escape(&summary)
                );
            }
            body.push_str("</li>\n");
        }
        body.push_str("</ul>\n");
        let page = html_page(label, "../style.css", &header, &body);
        out.insert(format!("{}/index.html", kind.prefix()), page);
    }
    out
}

/// The navigation section a bundle kind belongs to, for header highlighting.
const fn nav_section_for(kind: crate::doc_bundle::DocKind) -> NavSection {
    use crate::doc_bundle::DocKind;
    match kind {
        DocKind::Guide => NavSection::Guide,
        DocKind::Topic => NavSection::Topic,
        DocKind::Idiom => NavSection::Idiom,
        DocKind::Construct => NavSection::Construct,
        DocKind::Diagnostic | DocKind::Lint => NavSection::Diagnostic,
        DocKind::Cli => NavSection::Cli,
        DocKind::Module | DocKind::Symbol => NavSection::Reference,
    }
}

/// The element ids every page's header and shell take, which no heading may reuse.
const SHELL_IDS: [&str; 8] = [
    "content",
    "filter",
    "nav-links",
    "nav-search",
    "nav-toggle",
    "scroll-top",
    "search-results",
    "theme-toggle",
];

/// Render a full page for a single non-module bundle entry (a diagnostic, a CLI
/// command, or a curated guide/topic/idiom/construct).
///
/// The body is the entry's Markdown, rendered through the shared block renderer
/// so lists, code, and inline spans display consistently with module pages. The
/// page lives one directory deep (`<kind>/<key>.html`), so links resolve with a
/// `"../"` base.
fn render_entry_page(
    kind: crate::doc_bundle::DocKind,
    entry: &crate::doc_bundle::DocEntry,
    chrome: &PageChrome,
) -> String {
    let header = render_header(nav_section_for(kind), "../", chrome);
    let mut body = String::new();
    let _ = writeln!(body, "<h1>{}</h1>", html::escape(entry.title.as_str()));
    if entry.key != entry.title.as_str() {
        let _ = writeln!(
            body,
            "<p class=\"entry-code\"><code>{}</code></p>",
            html::escape(&entry.key)
        );
    }
    push_entry_body(&mut body, entry);
    html_page(entry.title.as_str(), "../style.css", &header, &body)
}

/// Append an entry's Markdown body as HTML, or the no-documentation line.
fn push_entry_body(body: &mut String, entry: &crate::doc_bundle::DocEntry) {
    if entry.body.as_str().is_empty() {
        let _ = writeln!(
            body,
            "<p class=\"comment\">{}</p>",
            html::escape(crate::text::site_no_documentation())
        );
    } else {
        // Entry bodies are sourced from Markdown files (explain pages, construct
        // docs, command help) — rendered through the one doc-side Markdown path
        // (`ipe_docs::markdown` port + escape-by-default walker) so headings, code
        // fences, tables, and links all work consistently. Fenced code is routed
        // through the shared token-classifier highlighter (no second lexer).
        body.push_str(&ipe_docs::render::markdown_to_html(
            entry.body.as_str(),
            &SHELL_IDS,
        ));
    }
}

/// Emit the own page of every symbol no module page anchors (a built-in type, a
/// constructor, an operator): its declaration line, when it has one, then the
/// same body `ipe doc` shows for it.
fn render_symbol_pages(
    docs: &DocsJson,
    bundle: &crate::doc_bundle::DocBundle,
    chrome: &PageChrome,
) -> BTreeMap<String, String> {
    use crate::doc_bundle::DocKind;
    let anchored = module_anchor_hrefs(docs);
    bundle
        .entries_for_kind(DocKind::Symbol)
        .filter(|entry| !anchored.contains_key(&entry.key))
        .map(|entry| {
            let header = render_header(nav_section_for(DocKind::Symbol), "../", chrome);
            let mut body = String::new();
            let _ = writeln!(body, "<h1>{}</h1>", html::escape(entry.title.as_str()));
            if let Some(heading) = bundle.symbol_heading(&entry.key) {
                let _ = writeln!(
                    body,
                    "<pre class=\"sig\">{}</pre>",
                    html::escape(heading.as_str())
                );
            }
            push_entry_body(&mut body, entry);
            let page = html_page(entry.title.as_str(), "../style.css", &header, &body);
            (symbol_page_key(&entry.key), page)
        })
        .collect()
}

/// Emit a `<kind>/<key>.html` page for every non-module bundle entry, keyed by
/// its flat site-map path. These are the per-entry targets every diagnostic /
/// CLI / curated link points at; generating them here is what makes those links
/// resolve (issue #1874, item 9).
fn render_entry_pages(
    bundle: &crate::doc_bundle::DocBundle,
    chrome: &PageChrome,
) -> BTreeMap<String, String> {
    use crate::doc_bundle::DocKind;
    let mut out = BTreeMap::new();
    let kinds = [
        DocKind::Diagnostic,
        DocKind::Cli,
        DocKind::Guide,
        DocKind::Topic,
        DocKind::Idiom,
        DocKind::Construct,
        DocKind::Lint,
    ];
    for kind in kinds {
        for entry in bundle.entries_for_kind(kind) {
            if let Some(path) = entry_page_key(kind, &entry.key) {
                out.insert(path, render_entry_page(kind, entry, chrome));
            }
        }
    }
    out
}

/// Render the teach-first landing page.
///
/// Lists curated kinds in teach order: Guides → Topics → Idioms → Constructs.
/// Each kind section lists its entries ordered by front-matter `order:` then
/// alphabetically by title. Generated kinds (Reference, Diagnostics, CLI) are
/// reachable in one click from the header.
fn render_html_index(
    _docs: &DocsJson,
    bundle: &crate::doc_bundle::DocBundle,
    chrome: &PageChrome,
) -> String {
    let header = render_header(NavSection::Home, "", chrome);
    let title = crate::text::site_documentation();
    let heading = format!("<h1>{}</h1>\n", html::escape(title));
    let mut body = heading.clone();

    let curated = [
        (
            crate::doc_bundle::DocKind::Guide,
            crate::text::site_guides(),
        ),
        (
            crate::doc_bundle::DocKind::Topic,
            crate::text::site_topics(),
        ),
        (
            crate::doc_bundle::DocKind::Idiom,
            crate::text::site_idioms(),
        ),
        (
            crate::doc_bundle::DocKind::Construct,
            crate::text::site_constructs(),
        ),
    ];

    for (kind, label) in curated {
        let mut entries: Vec<&crate::doc_bundle::DocEntry> =
            bundle.entries_for_kind(kind).collect();
        if entries.is_empty() {
            continue;
        }
        sort_curated_entries(&mut entries);
        let _ = writeln!(body, "<section class=\"kind-group\">");
        let _ = writeln!(body, "<h2>{}</h2>", html::escape(label));
        body.push_str("<ul class=\"curated-entries\">\n");
        for entry in entries {
            let href = entry_href(kind, &entry.key, "");
            let summary = first_sentence(entry.body.as_str());
            let _ = write!(
                body,
                "<li><a href=\"{}\" class=\"entry-title\">{}</a>",
                html::escape(&href),
                html::escape(entry.title.as_str())
            );
            if !summary.is_empty() {
                let _ = write!(
                    body,
                    "<span class=\"entry-summary\">{}</span>",
                    html::escape(&summary)
                );
            }
            body.push_str("</li>\n");
        }
        body.push_str("</ul>\n</section>\n");
    }

    if body == heading {
        // No curated entries yet -- show the module index as a fallback.
        let _ = writeln!(body, "<p>{}</p>", crate::text::site_reference_fallback());
    }

    html_page(title, "style.css", &header, &body)
}

/// Render one module's page — its doc-comment, its exposed types and values,
/// each entry carrying a stable `id` anchor and its cross-linked signature.
fn render_html_module(module: &ModuleDoc, index: &AnchorIndex, chrome: &PageChrome) -> String {
    let header = render_header(NavSection::Reference, "", chrome);
    let mut body = String::from("<nav class=\"crumb\"><a href=\"module/index.html\">&larr; ");
    body.push_str(&html::escape(crate::text::site_reference()));
    body.push_str("</a></nav>\n");
    let _ = writeln!(body, "<h1>{}</h1>", html::escape(&module.name));
    if !module.comment.is_empty() {
        body.push_str(&render_comment_html(&module.comment));
    }

    if !module.unions.is_empty() {
        let _ = writeln!(body, "<h2>{}</h2>", html::escape(crate::text::site_types()));
        for union in &module.unions {
            let _ = writeln!(
                body,
                "<section class=\"entry\" id=\"{}\">\n<h3><code>{}{}</code></h3>",
                html::escape(&union.name),
                html::escape(&union.name),
                html::escape(&union_params(union.params))
            );
            if let TypeShape::Declared(declaration) = &union.shape {
                let _ = writeln!(
                    body,
                    "<pre class=\"sig\">{}</pre>",
                    html::escape(declaration)
                );
            }
            if !union.comment.is_empty() {
                body.push_str(&render_comment_html(&union.comment));
            }
            for ctor in union.ctors() {
                body.push_str("<pre class=\"sig\">");
                body.push_str(&html::escape(&ctor.name));
                for arg in &ctor.arg_types {
                    body.push(' ');
                    body.push_str(&html_signature(&signature_pieces(arg, index)));
                }
                body.push_str("</pre>\n");
            }
            body.push_str("</section>\n");
        }
    }

    if !module.values.is_empty() {
        let _ = writeln!(
            body,
            "<h2>{}</h2>",
            html::escape(crate::text::site_values())
        );
        for value in &module.values {
            let sig = html_signature(&value.signature.pieces(index));
            let _ = writeln!(
                body,
                "<section class=\"entry\" id=\"{}\">\n<h3><code>{}</code></h3>\n\
                 <pre class=\"sig\">{} : {sig}</pre>",
                html::escape(&value.name),
                html::escape(&value.name),
                html::escape(&value.name)
            );
            if !value.comment.is_empty() {
                body.push_str(&render_comment_html(&value.comment));
            }
            body.push_str("</section>\n");
        }
    }

    html_page(&module.name, "style.css", &header, &body)
}

// ===========================================================================
// serve — a read-only, loopback-only preview of the built HTML site.
// ===========================================================================

/// Build the HTML site for the package at `path` and serve it read-only on
/// loopback, blocking until interrupted.
///
/// The site is built once in memory (never written to disk — to keep files, run
/// `ipe doc`), then served from a single-threaded blocking HTTP/1.1 loop over
/// `std::net::TcpListener`. It binds `127.0.0.1` only; `port` `None` lets the OS
/// assign a free port (bind `:0`), `Some(n)` pins one and errors if it is taken.
///
/// The default browser is opened on the served URL; a headless caller sets
/// `IPE_DOC_NO_OPEN` to skip that (the URL is printed either way).
///
/// # Errors
/// [`CliError::Io`] if the loopback port cannot be bound (a pinned port already
/// in use), plus any error from [`build_docs`].
fn serve(path: &Path, port: Option<u16>) -> Result<(), CliError> {
    crate::style::print_command_header();
    let (docs, _) = build_docs_or_stdlib(path)?;
    let bundle = build_doc_bundle(&DocsOverlay::for_project(path)?)?;
    let site = render_site_for_serve(&docs, &bundle);

    let port = port.unwrap_or(0);
    let listener = crate::loopback_http::bind_loopback(port).map_err(|e| {
        let addr = std::net::SocketAddrV4::new(crate::loopback_http::LOOPBACK, port).to_string();
        crate::CliError::io(crate::PathRole::NamedInput, Path::new(&addr), e)
    })?;
    // A headless caller (CI, a test, a remote shell) opts out of the browser pop
    // with `IPE_DOC_NO_OPEN`; the URL is printed either way, so the preview
    // stays reachable.
    let opener = ipe_env::registry::DOC_NO_OPEN
        .var_os()
        .is_none()
        .then_some(crate::browser::open_url);
    crate::loopback_http::announce(
        &listener,
        "/",
        |url| text::msg::doc_serve_serving(&url.as_str()),
        opener,
    )?;

    crate::loopback_http::serve_site(
        &listener,
        &DocSite {
            pages: &site,
            headers: preview_headers(),
        },
        crate::loopback_http::IO_BUDGET,
    );
    Ok(())
}

/// The doc preview as a loopback [`Site`](crate::loopback_http::Site): the
/// built pages, by file name, under the preview's policy.
struct DocSite<'s> {
    pages: &'s BTreeMap<String, String>,
    headers: &'s PreviewHeaders,
}

impl crate::loopback_http::Site for DocSite<'_> {
    fn headers(&self) -> crate::loopback_http::SiteHeaders<'_> {
        self.headers.site_headers()
    }

    /// The built file `path` names (`/` is `index.html`), whatever the method,
    /// or a `404` when it is no [`ServedName`] or names no built file.
    ///
    /// A refused name and an absent one get the same reply, byte for byte.
    fn respond(
        &self,
        _method: crate::loopback_http::Method,
        path: &str,
    ) -> crate::loopback_http::Reply<'_> {
        use crate::loopback_http::{Reply, Status};
        ServedName::parse(path)
            .and_then(|name| {
                self.pages
                    .get(name.as_str())
                    .map(|body| (content_type(name.as_str()), body))
            })
            .map_or(
                Reply {
                    status: Status::NotFound,
                    content_type: "text/plain; charset=utf-8",
                    body: b"not found\n",
                },
                |(content_type, body)| Reply {
                    status: Status::Ok,
                    content_type,
                    body: body.as_bytes(),
                },
            )
    }
}

/// The content type for a built file, by extension.
fn content_type(name: &str) -> &'static str {
    match Path::new(name).extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        _ => "text/plain; charset=utf-8",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::loopback_http::{
        IO_BUDGET as DOC_SERVE_IO_BUDGET, REFUSED_HOST_BODY as DOC_SERVE_REFUSED_HOST_BODY,
        REQUEST_HEAD_CAP as DOC_SERVE_REQUEST_HEAD_CAP, Status,
    };

    /// The human listing names every curated page under its kind's term.
    #[test]
    fn the_learn_block_names_every_curated_page() {
        let index = build_index().expect("the content index builds");
        let bundle =
            build_doc_bundle_over(&index, &DocsOverlay::Embedded).expect("the doc bundle builds");
        let section = learn_section(&bundle);
        let listed: BTreeSet<&str> = section.split_whitespace().collect();
        for (kind, _, _) in curated_sections() {
            let term = format!("ipe doc {}:<name>", kind.prefix());
            assert!(section.contains(&term), "no `{term}` header:\n{section}");
            for entry in bundle.entries_for_kind(kind) {
                assert!(
                    listed.contains(entry.key.as_str()),
                    "{}:{} is not listed",
                    kind.prefix(),
                    entry.key
                );
            }
        }
        assert!(listed.contains("getting-started"), "{section}");
    }

    /// The doc site over `pages` under the preview's headers.
    fn doc_site(pages: &BTreeMap<String, String>) -> DocSite<'_> {
        DocSite {
            pages,
            headers: preview_headers(),
        }
    }

    /// Serve the doc site over `pages` on `listener` through the loopback core,
    /// one connection at a time: a stalled peer then holds the only slot, so
    /// only the budget's deadline frees the server for the next request.
    fn serve_site(
        listener: &std::net::TcpListener,
        pages: &BTreeMap<String, String>,
        budget: std::time::Duration,
    ) {
        crate::loopback_http::serve_site_with(
            listener,
            &doc_site(pages),
            budget,
            std::num::NonZeroUsize::MIN,
        );
    }

    /// Serve one request on `conn` from the doc site over `pages`.
    fn serve_one(
        conn: &std::net::TcpStream,
        pages: &BTreeMap<String, String>,
        budget: std::time::Duration,
    ) {
        crate::loopback_http::serve_one(conn, &doc_site(pages), budget);
    }

    /// The whole response the doc server writes to a `GET` answered with `status`.
    fn http_response(
        headers: &PreviewHeaders,
        status: Status,
        content_type: &'static str,
        body: &str,
    ) -> String {
        let mut out = Vec::new();
        crate::loopback_http::write_reply(
            &mut out,
            headers.site_headers(),
            crate::loopback_http::Method::Get,
            &crate::loopback_http::Reply {
                status,
                content_type,
                body: body.as_bytes(),
            },
        )
        .expect("a Vec takes every write");
        String::from_utf8(out).expect("a UTF-8 response")
    }

    /// Every name a documented stdlib module exposes, read from the checked
    /// module docs (`extract_stdlib_module` for a compiled module, the kernel
    /// scheme table for a kernel one), is a row the `DocIndex` opens under its
    /// qualified key: no exposed member is a miss. A compiled module's page
    /// also lists its private unions; the `exposing` clause, not the page,
    /// says which names are exposed.
    #[test]
    #[allow(clippy::panic)] // a module that cannot be documented IS the failure
    fn every_exposed_name_has_a_row() {
        use crate::doc_index::{Exposure, exposed_names};
        let (members, kernel) = build_doc_index().expect("the member index builds");
        let mut checked = 0_usize;
        let mut private = 0_usize;
        let mut missing: Vec<String> = Vec::new();
        for module in ipe_stdlib::STDLIB {
            let names: Vec<String> = match module.role {
                ipe_stdlib::Role::Compiled { source, .. }
                | ipe_stdlib::Role::CompiledVeneer { source, .. } => {
                    let segments: Vec<String> =
                        module.dotted.split('.').map(str::to_owned).collect();
                    let doc = build_compiled_std_module_doc(&segments, source)
                        .unwrap_or_else(|e| panic!("{} documents: {e:?}", module.dotted));
                    let exposed = exposed_names(module.dotted, source, Exposure::Every)
                        .unwrap_or_else(|e| panic!("{} parses: {e:?}", module.dotted));
                    doc.values
                        .into_iter()
                        .map(|v| v.name)
                        .chain(doc.unions.into_iter().map(|u| u.name))
                        .filter(|name| {
                            let kept = exposed.contains(name);
                            if !kept {
                                private += 1;
                            }
                            kept
                        })
                        .collect()
                }
                ipe_stdlib::Role::Kernel { .. } => {
                    kernel.get(module.dotted).map_or_else(Vec::new, |doc| {
                        doc.values
                            .iter()
                            .map(|v| v.name.clone())
                            .chain(doc.unions.iter().map(|u| u.name.clone()))
                            .collect()
                    })
                }
                ipe_stdlib::Role::DocOnly { .. } | ipe_stdlib::Role::Retired => Vec::new(),
            };
            for name in names {
                let qualified = format!("{}.{name}", module.dotted);
                // A re-exported built-in type answers as the built-in row.
                if !matches!(
                    members.resolve(&qualified),
                    Some(MemberHit::One(row)) if row.qualified() == qualified
                        || matches!(row, Row::Builtin(b) if b.name() == name)
                ) {
                    missing.push(qualified);
                }
                checked += 1;
            }
        }
        assert!(missing.is_empty(), "exposed but with no row: {missing:?}");
        assert!(checked > 100, "the walk is non-vacuous: {checked} names");
        assert!(
            private > 0,
            "no page lists a private union any more: drop the exposing filter ({private})"
        );
    }

    /// The prose keys of `docs` (home, source) no documented built-in row of
    /// `members` owns.
    fn builtin_prose_orphans(members: &DocIndex, docs: &[(&str, &str)]) -> Vec<String> {
        let documented: BTreeSet<String> = members
            .rows()
            .iter()
            .filter_map(|row| match row {
                Row::Builtin(b) => Some(crate::doc_index::builtin_qualified(b)),
                _ => None,
            })
            .collect();
        let mut orphans = Vec::new();
        for (home, source) in docs {
            for name in scan_doc_comments(source).bindings.into_keys() {
                let key = if home.is_empty() {
                    name
                } else {
                    format!("{home}.{name}")
                };
                if !documented.contains(&key) {
                    orphans.push(key);
                }
            }
        }
        orphans
    }

    /// The documented built-in rows of `members` `prose` says nothing about.
    fn builtin_rows_without_prose(members: &DocIndex, prose: &BuiltinDocs) -> Vec<String> {
        members
            .rows()
            .iter()
            .filter_map(|row| match row {
                Row::Builtin(b) => Some(crate::doc_index::builtin_qualified(b)),
                _ => None,
            })
            .filter(|key| prose.prose(key).trim().is_empty())
            .collect()
    }

    /// Every built-in type is exactly one of: a documented row with prose, an
    /// [`INTERNAL_BUILTINS`](crate::doc_index::INTERNAL_BUILTINS) entry, or a
    /// member of a module that declares it. None is dropped by a filter.
    #[test]
    fn every_builtin_row_is_documented_or_internal() {
        let (members, _kernel) = build_doc_index().expect("the member index builds");
        let prose = BuiltinDocs::load().expect("the built-in tables load");
        let mut wrong: Vec<String> = Vec::new();
        for row in ipe_kernels::BUILTIN_TYPES {
            let key = crate::doc_index::builtin_qualified(row);
            let internal = crate::doc_index::INTERNAL_BUILTINS
                .iter()
                .any(|(name, _)| *name == key);
            let declared = members.declared().iter().any(|(b, _)| *b == row);
            let documented = members
                .rows()
                .iter()
                .any(|r| matches!(r, Row::Builtin(b) if *b == row));
            let kinds = usize::from(internal) + usize::from(declared) + usize::from(documented);
            if kinds != 1 {
                wrong.push(format!(
                    "{key}: internal={internal} declared={declared} documented={documented}"
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "built-in rows not in exactly one class: {wrong:?}"
        );
        let missing = builtin_rows_without_prose(&members, &prose);
        assert!(
            missing.is_empty(),
            "documented built-in types with no prose: {missing:?}"
        );
        let docs: Vec<(&str, &str)> = ipe_stdlib::BUILTIN_TYPE_DOCS
            .iter()
            .map(|doc| (doc.home, doc.source))
            .collect();
        let orphans = builtin_prose_orphans(&members, &docs);
        assert!(
            orphans.is_empty(),
            "built-in prose no documented row owns: {orphans:?}"
        );
    }

    /// Prose for a name no built-in row carries is reported, never ignored.
    #[test]
    fn builtin_prose_for_an_unknown_type_is_an_orphan() {
        let (members, _kernel) = build_doc_index().expect("the member index builds");
        let source = "module Builtins exposing (NotABuiltin)\n\n\n-- | Nothing.\ntype NotABuiltin\n    = NotABuiltin\n";
        assert_eq!(
            builtin_prose_orphans(&members, &[("", source)]),
            vec!["NotABuiltin".to_owned()]
        );
    }

    /// A documented built-in row with no prose is reported, never skipped.
    #[test]
    fn a_builtin_row_without_prose_is_reported() {
        let (members, _kernel) = build_doc_index().expect("the member index builds");
        let empty = BuiltinDocs {
            prose: BTreeMap::new(),
            unions: BTreeMap::new(),
        };
        assert!(
            builtin_rows_without_prose(&members, &empty)
                .iter()
                .any(|key| key == "SqlValue"),
            "an empty prose table must leave `SqlValue` undocumented"
        );
    }

    /// A built-in union's page lists exactly its source-visible constructors,
    /// in the compiler table's declaration order.
    #[test]
    fn a_builtin_union_page_lists_its_visible_constructors_in_order() {
        let docs = BuiltinDocs::load().expect("the built-in tables load");
        let visible = crate::doc_index::visible_ctors().expect("the constructor table builds");
        for union in ipe_canon::builtins::BUILTIN_UNIONS {
            let expected: Vec<&str> = union
                .ctors
                .iter()
                .map(|(ctor, _, _)| *ctor)
                .filter(|ctor| visible.contains(&(union.type_name, *ctor)))
                .collect();
            let shown: Vec<&str> = docs
                .unions
                .get(union.type_name)
                .map(|u| u.ctors.iter().map(|c| c.name).collect())
                .unwrap_or_default();
            assert_eq!(shown, expected, "`{}` constructors", union.type_name);
        }
        let sql = ipe_kernels::BUILTIN_TYPES
            .iter()
            .find(|r| r.name() == "SqlValue" && r.home() == ipe_kernels::KernelHome::Builtin)
            .expect("`SqlValue` is a built-in type");
        let page = docs.type_page(sql);
        assert!(
            page.body.contains("type SqlValue\n    = SqlString ")
                && page.body.contains("\n    | SqlInt "),
            "{}",
            page.body
        );
        assert!(
            page.signature.starts_with("type SqlValue = "),
            "{}",
            page.signature
        );
    }

    /// Every listed symbol has a body to summarise: a documented one its
    /// prose, an undocumented member its declaration.
    #[test]
    fn every_symbol_entry_has_a_summary() {
        let bundle = build_doc_bundle(&repo_overlay()).expect("the doc bundle builds");
        let empty: Vec<&str> = bundle
            .entries_for_kind(crate::doc_bundle::DocKind::Symbol)
            .filter(|entry| entry.body.as_str().trim().is_empty())
            .map(|entry| entry.key.as_str())
            .collect();
        assert_eq!(empty, Vec::<&str>::new());
    }

    /// A member the compiler derives at its call site has a row, a content
    /// entry and a place on its module's page, each carrying its prose.
    #[test]
    fn every_derived_member_is_documented() {
        let (members, mut kernel) = build_doc_index().expect("the member index builds");
        let index = build_index().expect("the content index builds");
        for derived in ipe_kernels::DERIVED_MEMBERS {
            let qualified = format!("{}.{}", derived.module, derived.name);
            assert!(
                matches!(
                    members.resolve(&qualified),
                    Some(MemberHit::One(row)) if row.qualified() == qualified
                ),
                "{qualified} has no row"
            );
            assert_eq!(
                index.resolve(&qualified).map(|entry| entry.text.as_str()),
                Some(derived.doc)
            );
            let module = ipe_stdlib::STDLIB
                .iter()
                .find(|m| m.dotted == derived.module)
                .expect("a derived member's module is registered");
            let page = row_module_doc(module, &mut kernel).expect("the module documents");
            let shown = shown_member(&page, derived.name);
            assert_eq!(shown.signature, derived.signature);
            assert_eq!(shown.comment, derived.doc);
        }
    }

    /// The stdlib entries known to show no prose, one qualified key per line;
    /// the ledger only shrinks.
    const DOC_PROSE_PENDING: &str = include_str!("doc_prose_pending.txt");

    /// The qualified key of every row in `rows` whose `ipe doc` page shows no
    /// prose: a member's doc comment, a built-in type's prose, a constructor's
    /// union's prose.
    fn entries_without_prose(
        rows: &[&Row],
        kernel: &mut BTreeMap<String, ModuleDoc>,
        builtins: &BuiltinDocs,
    ) -> Result<BTreeSet<String>, CliError> {
        let mut modules: BTreeMap<&str, ModuleDoc> = BTreeMap::new();
        let mut missing = BTreeSet::new();
        for row in rows {
            let empty = match row {
                Row::Member { module, name } => {
                    let doc = match modules.entry(module.dotted) {
                        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(row_module_doc(module, kernel)?)
                        }
                    };
                    shown_member(doc, name).comment.trim().is_empty()
                }
                Row::Builtin(builtin) => builtins
                    .prose(&crate::doc_index::builtin_qualified(builtin))
                    .trim()
                    .is_empty(),
                Row::Ctor { union, .. } => builtins.prose(union).trim().is_empty(),
            };
            if empty {
                missing.insert(row.qualified());
            }
        }
        Ok(missing)
    }

    /// Every reason `missing` is red against `pending`: an entry with no prose
    /// the ledger does not list, and a listed entry that has prose.
    fn reconcile_prose(missing: &BTreeSet<String>, pending: &BTreeSet<&str>) -> Vec<String> {
        missing
            .iter()
            .filter(|key| !pending.contains(key.as_str()))
            .map(|key| format!("{key}: add a doc comment"))
            .chain(
                pending
                    .iter()
                    .filter(|key| !missing.contains(**key))
                    .map(|key| {
                        format!("{key}: has prose; delete its line from doc_prose_pending.txt")
                    }),
            )
            .collect()
    }

    /// Every entry `ipe doc` serves shows prose, or is listed in
    /// `doc_prose_pending.txt`; a listed entry that gained prose is red too.
    #[test]
    fn every_stdlib_entry_has_prose() {
        let (members, mut kernel) = build_doc_index().expect("the member index builds");
        let builtins = BuiltinDocs::load().expect("the built-in tables load");
        let rows: Vec<&Row> = members.rows().iter().collect();
        let missing =
            entries_without_prose(&rows, &mut kernel, &builtins).expect("every module documents");
        let listed = DOC_PROSE_PENDING
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .count();
        let pending = rot_ledger(DOC_PROSE_PENDING);
        assert_eq!(pending.len(), listed, "a ledger key is listed twice");
        let red = reconcile_prose(&missing, &pending);
        assert!(red.is_empty(), "{}", red.join("\n"));
    }

    /// An entry with no prose the ledger does not list is red.
    #[test]
    fn an_unlisted_entry_without_prose_is_red() {
        let builtins = BuiltinDocs::load().expect("the built-in tables load");
        let row = Row::Ctor {
            union: "NotABuiltinUnion",
            ctor: "NotACtor",
        };
        let missing = entries_without_prose(&[&row], &mut BTreeMap::new(), &builtins)
            .expect("a constructor row needs no module");
        assert_eq!(
            reconcile_prose(&missing, &BTreeSet::new()),
            vec!["NotABuiltinUnion.NotACtor: add a doc comment".to_owned()]
        );
    }

    /// A listed entry that has prose is red: the ledger only shrinks.
    #[test]
    fn a_listed_entry_with_prose_is_red() {
        let (members, mut kernel) = build_doc_index().expect("the member index builds");
        let builtins = BuiltinDocs::load().expect("the built-in tables load");
        let row = members
            .rows()
            .iter()
            .find(|r| r.qualified() == "SqlValue")
            .expect("`SqlValue` has a row");
        let missing =
            entries_without_prose(&[row], &mut kernel, &builtins).expect("a built-in row loads");
        assert_eq!(
            reconcile_prose(&missing, &BTreeSet::from(["SqlValue"])),
            vec!["SqlValue: has prose; delete its line from doc_prose_pending.txt".to_owned()]
        );
    }

    /// Regenerates `doc_prose_pending.txt` from the current stdlib: its comment
    /// header, then every entry with no prose, sorted.
    #[test]
    #[ignore = "writes doc_prose_pending.txt; run by hand after a stdlib doc edit"]
    fn dump_doc_prose_pending() -> Result<(), &'static str> {
        let (members, mut kernel) = build_doc_index().map_err(|_| "the index did not build")?;
        let builtins = BuiltinDocs::load().map_err(|_| "the built-in tables did not load")?;
        let rows: Vec<&Row> = members.rows().iter().collect();
        let missing = entries_without_prose(&rows, &mut kernel, &builtins)
            .map_err(|_| "a module could not be documented")?;
        let header = DOC_PROSE_PENDING.lines().take_while(|l| l.starts_with('#'));
        let mut out = String::new();
        for line in header.chain(missing.iter().map(String::as_str)) {
            out.push_str(line);
            out.push('\n');
        }
        std::fs::write(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("src/doc_prose_pending.txt"),
            out,
        )
        .map_err(|_| "could not write doc_prose_pending.txt")
    }

    /// The content index's member arm is reached only after [`DocIndex`]
    /// misses, so every member key it holds must be one [`DocIndex`] answers:
    /// a key only the content index knows would render without its signature.
    /// Operators are the content index's own symbol keys.
    #[test]
    fn every_content_index_member_key_is_a_doc_index_key() {
        let (members, _kernel) = build_doc_index().expect("the member index builds");
        let index = build_index().expect("the content index builds");
        let mut compared = 0_usize;
        let mut unanswered: Vec<&str> = index
            .keys()
            .filter(|key| {
                index
                    .resolve(key)
                    .is_some_and(|entry| entry.kind == ipe_docs::EntryKind::Symbol)
                    && key.chars().next().is_some_and(char::is_alphabetic)
            })
            .inspect(|_| compared += 1)
            .filter(|key| members.resolve(key).is_none())
            .collect();
        unanswered.sort_unstable();
        assert!(compared > 100, "the walk is non-vacuous: {compared} keys");
        assert!(
            unanswered.is_empty(),
            "member keys only the content index answers: {unanswered:?}"
        );
    }

    /// A kernel module's page lists the types it exports, each as declared and
    /// with its prose.
    #[test]
    fn kernel_module_docs_list_their_exported_types() {
        let docs = build_kernel_module_docs().expect("the kernel docs build");
        for (module, name, declaration) in [
            ("Ipe.Crypto", "Aad", "type Aad"),
            ("Ipe.Crypto", "Ciphertext", "type Ciphertext"),
            ("Ipe.Crypto", "Digest", "type Digest"),
            ("Ipe.Crypto", "Key", "type Key"),
            ("Ipe.Crypto", "Mac", "type Mac"),
            ("Ipe.Crypto", "PublicKey", "type PublicKey"),
            ("Ipe.Crypto", "Signature", "type Signature"),
            ("Ipe.Json.Decode", "Decoder", "type Decoder a"),
            ("Ipe.Json.Encode", "Value", "type Value"),
        ] {
            let doc = docs.get(module).expect(module);
            let shown = shown_member(doc, name);
            assert_eq!(shown.signature, declaration, "{module}.{name}");
            assert!(!shown.comment.trim().is_empty(), "{module}.{name}");
        }
        let http = docs.get("Ipe.Http").expect("Ipe.Http");
        let response = shown_member(http, "HttpResponse").signature;
        assert!(
            response.starts_with("type alias HttpResponse = {"),
            "{response}"
        );
    }

    /// Every type a kernel module's written veneer declares and exposes is on
    /// that module's page.
    #[test]
    fn every_veneer_type_is_on_its_kernel_page() {
        let docs = build_kernel_module_docs().expect("the kernel docs build");
        let mut checked = 0_usize;
        let mut absent: Vec<String> = Vec::new();
        for row in ipe_stdlib::STDLIB {
            let ipe_stdlib::Role::Kernel {
                veneer: Some(source),
            } = row.role
            else {
                continue;
            };
            let mut declared = empty_stdlib_module_doc(row.dotted);
            add_source_types(
                &mut declared,
                source,
                &scan_doc_comments(source),
                SourceTypes::All,
            )
            .expect("a veneer parses");
            for union in &declared.unions {
                checked += 1;
                let shown = docs
                    .get(row.dotted)
                    .is_some_and(|doc| doc.unions.iter().any(|u| u.name == union.name));
                if !shown {
                    absent.push(format!("{}.{}", row.dotted, union.name));
                }
            }
        }
        assert!(checked > 3, "the walk is non-vacuous: {checked} types");
        assert!(absent.is_empty(), "types missing from a page: {absent:?}");
    }

    /// A type alias and a documentation-only module's union open with their
    /// declaration, never an empty signature.
    #[test]
    fn a_type_entry_shows_its_declaration() {
        let task = ipe_stdlib::COMPILED_STD_MODULES
            .iter()
            .find(|m| m.dotted == "Ipe.Task")
            .expect("Ipe.Task is compiled");
        let segments: Vec<String> = task.dotted.split('.').map(str::to_owned).collect();
        let doc = build_compiled_std_module_doc(&segments, task.source).expect("Ipe.Task");
        let retry = shown_member(&doc, "RetryPolicy");
        assert!(
            retry
                .signature
                .starts_with("type alias RetryPolicy e = { maxAttempts : Int"),
            "{}",
            retry.signature
        );
        assert!(!retry.comment.trim().is_empty());

        let package = ipe_stdlib::DOC_ONLY_MODULES
            .iter()
            .find(|m| m.dotted == "Ipe.Package")
            .expect("Ipe.Package is documentation-only");
        let segments: Vec<String> = package.dotted.split('.').map(str::to_owned).collect();
        let doc = build_source_only_module_doc(&segments, package.source).expect("Ipe.Package");
        let target = shown_member(&doc, "Target");
        assert_eq!(target.signature, "type Target = HostTarget | Cross String");
        assert!(!target.comment.trim().is_empty());
    }

    #[test]
    fn build_kernel_module_docs_is_non_vacuous_over_the_live_registry() {
        let docs = build_kernel_module_docs().expect(
            "the live kernel registry must join against its scheme table and every qualifier \
             must resolve to a known module",
        );
        assert!(
            !docs.is_empty(),
            "kernel-qualifier stdlib modules must not vanish"
        );
    }

    #[test]
    fn kernel_docs_render_no_page_for_a_module_that_does_not_exist() {
        let docs = build_kernel_module_docs().expect("the live kernel docs must build");
        let real: BTreeSet<String> = ipe_stdlib::COMPILED_STD_MODULES
            .iter()
            .map(|m| m.dotted.to_owned())
            .chain(
                ipe_canon::STDLIB_MODULE_QUALIFIERS
                    .iter()
                    .map(|(segs, _)| segs.join(".")),
            )
            .collect();
        let invented: Vec<&String> = docs.keys().filter(|path| !real.contains(*path)).collect();
        assert!(
            invented.is_empty(),
            "kernel docs must only page real stdlib modules, found {invented:?}",
        );
    }

    #[test]
    fn a_render_failure_refuses_the_kernel_not_a_shorter_page() {
        // `bad_ty` names a module/value `Symbol` minted in `foreign_interner`, a
        // DIFFERENT interner from the one `kernel_value_doc` is given here, so
        // `ty_to_doc`'s `resolve_module` must fail to back it with a string.
        // `kernel_value_doc` must propagate that as a typed `Err`, never
        // silently drop the kernel and shrink the page by one row.
        let mut foreign_interner = Interner::new();
        let foreign_module = foreign_interner
            .intern("Foreign")
            .expect("interning a fresh string must not fail");
        let foreign_name = foreign_interner
            .intern("phantom")
            .expect("interning a fresh string must not fail");
        let bad_ty = Ty::Con {
            module: vec![foreign_module],
            name: foreign_name,
            args: Vec::new(),
        };

        // Never interned `foreign_module`/`foreign_name` — any symbol id this
        // interner is asked to resolve has no backing string.
        let empty_interner = Interner::new();

        let control = kernel_value_doc("member", &Ty::Unit, &empty_interner, String::new());
        assert!(
            control.is_ok(),
            "control: a renderable type must page: {control:?}",
        );
        let result = kernel_value_doc("member", &bad_ty, &empty_interner, String::new());
        assert!(
            matches!(result, Err(CliError::Usage(_))),
            "a type that fails to render must surface as a typed CliError, not a silently \
             skipped row: {result:?}",
        );
    }

    // ── Task's error channel + one consistent `TyDoc::Con` naming ──────

    /// A one-arg builtin `Task a` (the checker's internal reduction of
    /// `Task Error a`) must come back out as the full two-arg `Task Error a` —
    /// never the uncompilable one-arg form a user cannot write in an annotation.
    #[test]
    #[allow(clippy::panic)] // a wrong enum variant in a unit test IS the failure
    fn restore_task_error_channel_reinserts_the_dropped_error_type() {
        let one_arg_task = TyDoc::Con {
            module: "".into(),
            name: "Task".into(),
            args: Box::from([TyDoc::Con {
                module: "".into(),
                name: "String".into(),
                args: Box::from([]),
            }]),
        };
        let restored = restore_task_error_channel(one_arg_task);
        let TyDoc::Con { module, name, args } = &restored else {
            panic!("Task must stay a Con: {restored:?}");
        };
        assert!(module.is_empty());
        assert_eq!(&**name, "Task");
        assert_eq!(args.len(), 2, "Task must carry {{Error, a}}: {restored:?}");
        let error_arg = args.first().expect("just asserted len == 2");
        assert_eq!(
            error_arg,
            &TyDoc::Con {
                module: "".into(),
                name: "Error".into(),
                args: Box::from([]),
            }
        );
        assert_eq!(plain_signature(&restored), "Task Error String");
    }

    /// The restoration must reach a `Task a` nested inside a function arrow —
    /// not only a bare top-level `Task`, since a kernel's real signature is
    /// almost always `… -> Task a`.
    #[test]
    fn restore_task_error_channel_recurses_through_a_function_type() {
        let con = |name: &str| TyDoc::Con {
            module: "".into(),
            name: name.into(),
            args: Box::from([]),
        };
        let fun = TyDoc::Fun(
            Box::new(con("String")),
            Box::new(TyDoc::Con {
                module: "".into(),
                name: "Task".into(),
                args: Box::from([con("Int")]),
            }),
        );
        let restored = restore_task_error_channel(fun);
        assert_eq!(plain_signature(&restored), "String -> Task Error Int");
    }

    /// A 2+-arg `Task` (already carrying its error type) must pass through
    /// unchanged — the restoration only fires for the checker's collapsed
    /// one-arg form, never doubling an already-present error channel.
    #[test]
    fn restore_task_error_channel_leaves_an_already_two_arg_task_alone() {
        let already_two_arg = TyDoc::Con {
            module: "".into(),
            name: "Task".into(),
            args: Box::from([
                TyDoc::Con {
                    module: "".into(),
                    name: "Error".into(),
                    args: Box::from([]),
                },
                TyDoc::Con {
                    module: "".into(),
                    name: "Int".into(),
                    args: Box::from([]),
                },
            ]),
        };
        let restored = restore_task_error_channel(already_two_arg.clone());
        assert_eq!(restored, already_two_arg);
        assert_eq!(plain_signature(&restored), "Task Error Int");
    }

    /// A `TyDoc::Con`'s head always renders as its bare name — never
    /// `module.name` — regardless of whether the checker's `module` field is
    /// empty (`Path`) or non-empty (`Timestamp`, `ByteSize`): one consistent
    /// naming style, matching what a user actually writes in an annotation.
    #[test]
    fn push_ty_renders_every_con_head_bare_regardless_of_module() {
        let empty_module = TyDoc::Con {
            module: "".into(),
            name: "Path".into(),
            args: Box::from([]),
        };
        let non_empty_module = TyDoc::Con {
            module: "Ipe.Time.Timestamp".into(),
            name: "Timestamp".into(),
            args: Box::from([]),
        };
        assert_eq!(plain_signature(&empty_module), "Path");
        assert_eq!(plain_signature(&non_empty_module), "Timestamp");
    }

    /// Every kernel-doc `Task` signature in the live registry must carry
    /// exactly its two type arguments (`Error`, `a`) — never the collapsed
    /// one-arg internal form — so the fix holds across the whole table, not
    /// only the constructed example above.
    #[test]
    fn live_kernel_docs_never_show_a_one_arg_task() {
        fn task_arities(ty: &TyDoc, out: &mut Vec<usize>) {
            match ty {
                TyDoc::Con { module, name, args } => {
                    if module.is_empty() && &**name == "Task" {
                        out.push(args.len());
                    }
                    for arg in args {
                        task_arities(arg, out);
                    }
                }
                TyDoc::Fun(a, b) => {
                    task_arities(a, out);
                    task_arities(b, out);
                }
                TyDoc::Tuple(elems) => {
                    for e in elems {
                        task_arities(e, out);
                    }
                }
                TyDoc::Record(fields) => {
                    for (_, fty) in fields {
                        task_arities(fty, out);
                    }
                }
                TyDoc::Unit | TyDoc::Var(_) => {}
            }
        }
        let docs = build_kernel_module_docs().expect("the live kernel docs must build");
        let mut arities = Vec::new();
        let mut seen_any_task = false;
        for module in docs.values() {
            for value in &module.values {
                if let Some(ty) = value.signature.resolved() {
                    task_arities(ty, &mut arities);
                }
            }
        }
        for arity in &arities {
            seen_any_task = true;
            assert_eq!(
                *arity, 2,
                "every Task in the live kernel docs must carry {{Error, a}}, found arity {arity}"
            );
        }
        assert!(
            seen_any_task,
            "the live registry must have at least one Task-shaped kernel to exercise this"
        );
    }

    /// A type named `Task` that is not the builtin row (a user's `Foo.Task`)
    /// keeps its own arity: the restoration keys on the builtin row, never on
    /// the spelling.
    #[test]
    fn restore_task_error_channel_leaves_a_user_task_alone() {
        let user_task = TyDoc::Con {
            module: "Foo".into(),
            name: "Task".into(),
            args: Box::from([TyDoc::Var("a".into())]),
        };
        assert_eq!(restore_task_error_channel(user_task.clone()), user_task);
    }

    /// Two distinct heads sharing a bare name in one signature render qualified,
    /// so the text never claims they are one type; a lone head stays bare.
    #[test]
    fn same_named_distinct_heads_render_qualified() {
        let con = |module: &str, name: &str| TyDoc::Con {
            module: module.into(),
            name: name.into(),
            args: Box::from([]),
        };
        let clash = TyDoc::Fun(
            Box::new(con("Ipe.Http", "Options")),
            Box::new(TyDoc::Fun(
                Box::new(con("Ipe.Db", "Options")),
                Box::new(con("Ipe.Time.Timestamp", "Timestamp")),
            )),
        );
        assert_eq!(
            plain_signature(&clash),
            "Ipe.Http.Options -> Ipe.Db.Options -> Timestamp"
        );
        let builtin_and_user =
            TyDoc::Fun(Box::new(con("", "Error")), Box::new(con("App", "Error")));
        assert_eq!(plain_signature(&builtin_and_user), "Error -> App.Error");
    }

    /// A value documented by its written annotation renders that annotation in
    /// every format, never a placeholder type.
    #[test]
    fn a_written_signature_renders_its_annotation_not_a_placeholder() {
        let module = ModuleDoc {
            name: "Ipe.X".to_owned(),
            kind: ModuleKind::Stdlib,
            comment: String::new(),
            unions: Vec::new(),
            values: vec![ValueDoc {
                name: "veneer".to_owned(),
                signature: ValueSignature::Written("String -> Bool".to_owned()),
                comment: String::new(),
            }],
        };
        let docs = one_module_docs(module.clone());
        let index = AnchorIndex::build(&docs);
        let md = render_markdown(&module, &index);
        assert!(md.contains("`veneer :` `String -> Bool`"), "{md}");
        assert!(!md.contains("`veneer :` `()`"), "{md}");
        let json = render_json(&docs);
        assert!(json.contains("\"signature\": \"String -> Bool\""), "{json}");
        let value = module.values.first().expect("one value");
        assert_eq!(value.signature.text(), "String -> Bool");
        assert!(value.signature.resolved().is_none());
    }

    /// The kernel pages read the import pool: a member relocated to an `Unsafe`
    /// module or kept private never appears, whatever its name.
    #[test]
    #[allow(clippy::panic)] // a missing page, named, IS the failure
    fn kernel_pages_omit_members_no_import_installs() {
        let docs = build_kernel_module_docs().expect("the live kernel docs must build");
        let names = |path: &str| -> BTreeSet<String> {
            docs.get(path)
                .unwrap_or_else(|| panic!("{path} must have a kernel-doc page"))
                .values
                .iter()
                .map(|v| v.name.clone())
                .collect()
        };
        let db = names("Ipe.Db");
        for hidden in [
            "unsafeExecRaw",
            "unsafeQuery",
            "unsafeGetString",
            "unsafeGetInt",
            "unsafeGetBool",
            "unsafeGetField",
            "insertFieldsChecked",
            "updateWhereChecked",
        ] {
            assert!(
                !db.contains(hidden),
                "Ipe.Db must not list `{hidden}`: {db:?}"
            );
        }
        assert!(db.contains("updateWhere"), "control: {db:?}");
        let secret = names("Ipe.Secret");
        assert!(
            !secret.contains("reveal"),
            "Ipe.Secret must not list `reveal`: {secret:?}"
        );
        let sql = names("Ipe.Db.Sql");
        assert!(
            !sql.contains("unsafeFragment"),
            "Ipe.Db.Sql must not list `unsafeFragment`: {sql:?}"
        );
        assert!(sql.contains("column"), "control: {sql:?}");
    }

    /// A page lists the spellings an import installs, aliases included.
    #[test]
    fn kernel_pages_list_installed_aliases() {
        let docs = build_kernel_module_docs().expect("the live kernel docs must build");
        let crypto = docs.get("Ipe.Crypto").expect("Ipe.Crypto must have a page");
        assert!(
            crypto.values.iter().any(|v| v.name == "hmacSha256"),
            "Ipe.Crypto must list its `hmacSha256` alias"
        );
    }

    /// Every real TEA shape's `Cmd`/`Sub` page lists the generic shared
    /// members, a shape-owned `Sub` member stays on its shape, and the retired
    /// `Ipe.Tea.Terminal` namespace gets no page.
    #[test]
    #[allow(clippy::panic)] // a missing page, named, IS the failure
    fn live_tea_shape_pages_list_their_members() {
        let docs = build_kernel_module_docs().expect("the live kernel docs must build");
        let names = |path: &str| -> BTreeSet<String> {
            docs.get(path)
                .unwrap_or_else(|| panic!("{path} must have a kernel-doc page"))
                .values
                .iter()
                .map(|v| v.name.clone())
                .collect()
        };
        for shape in ["Web", "Tui", "Cli", "Worker"] {
            let cmd = names(&format!("Ipe.Tea.{shape}.Cmd"));
            for member in ["none", "batch", "perform", "map"] {
                assert!(
                    cmd.contains(member),
                    "{shape}.Cmd must list `{member}`: {cmd:?}"
                );
            }
            let sub = names(&format!("Ipe.Tea.{shape}.Sub"));
            for member in ["none", "batch"] {
                assert!(
                    sub.contains(member),
                    "{shape}.Sub must list `{member}`: {sub:?}"
                );
            }
        }
        let tui_sub = names("Ipe.Tea.Tui.Sub");
        for member in ["onKey", "every", "map"] {
            assert!(
                tui_sub.contains(member),
                "Tui.Sub must list `{member}`: {tui_sub:?}"
            );
        }
        assert!(names("Ipe.Tea.Cli.Sub").contains("onLine"));
        assert!(!names("Ipe.Tea.Web.Sub").contains("onKey"));
        assert!(
            docs.keys()
                .all(|path| !path.starts_with("Ipe.Tea.Terminal")),
            "no retired Terminal page: {:?}",
            docs.keys().collect::<Vec<_>>()
        );
    }

    /// `Ipe.Tea.Web.PubSub`'s cross-qualifier members list on its own page.
    #[test]
    fn web_pubsub_page_lists_its_cross_qualifier_members() {
        let docs = build_kernel_module_docs().expect("the live kernel docs must build");
        let pubsub = docs
            .get("Ipe.Tea.Web.PubSub")
            .expect("Ipe.Tea.Web.PubSub must have a kernel-doc page");
        let pubsub_names: BTreeSet<&str> = pubsub.values.iter().map(|v| v.name.as_str()).collect();
        for member in ["publish", "publishNoEcho", "subscribeTopic"] {
            assert!(
                pubsub_names.contains(member),
                "Ipe.Tea.Web.PubSub must list `{member}`: {pubsub_names:?}"
            );
        }
    }

    /// The members the resolver installs for an import of `path`, keeping the
    /// kernels a well-typed program can call.
    fn resolver_callable_members(path: &[&str]) -> BTreeSet<String> {
        let mut interner = Interner::new();
        let table = ipe_types::kernel_type_table(&mut interner).expect("the kernel table builds");
        let env =
            ipe_canon::Env::initial(Vec::new(), &mut interner).expect("the initial env builds");
        let segments: Vec<ipe_intern::Symbol> = path
            .iter()
            .map(|s| {
                interner
                    .intern(s)
                    .expect("interning a fresh string must not fail")
            })
            .collect();
        let Some(module) = env
            .kernel_module(&segments, &mut interner)
            .expect("kernel module lookup must not fail")
        else {
            return BTreeSet::new();
        };
        let (members, _ctors) = env.kernel_module_members(module);
        members
            .iter()
            .filter(|(_, home)| match home {
                ipe_canon::VarHome::Kernel(kernel, _, _) => matches!(
                    table.scheme(*kernel),
                    Some(ipe_types::KernelScheme::Schemed(_))
                ),
                ipe_canon::VarHome::ReservedKernel { .. }
                | ipe_canon::VarHome::Local
                | ipe_canon::VarHome::TopLevel(_) => false,
            })
            .filter_map(|(name, _)| interner.resolve(*name).map(str::to_owned))
            .collect()
    }

    /// Parity: every kernel page lists exactly the callable members the
    /// resolver exports for that module path.
    #[test]
    fn kernel_pages_list_exactly_the_resolver_exports() {
        let docs = build_kernel_module_docs().expect("the live kernel docs must build");
        for (path, _) in ipe_canon::STDLIB_MODULE_QUALIFIERS {
            let dotted = path.join(".");
            if is_retired_stdlib_module(&dotted) {
                assert!(
                    !docs.contains_key(&dotted),
                    "retired {dotted} must not page"
                );
                continue;
            }
            let expected = resolver_callable_members(path);
            let listed: BTreeSet<String> = docs
                .get(&dotted)
                .map(|page| page.values.iter().map(|v| v.name.clone()).collect())
                .unwrap_or_default();
            assert_eq!(listed, expected, "page {dotted} drifts from the resolver");
        }
    }

    /// Every member and module of the shape-scoped `Cmd` / `Sub` pages carries prose.
    #[test]
    #[allow(clippy::panic)] // a missing page, named, IS the failure
    fn shape_scoped_cmd_and_sub_pages_carry_prose() {
        let docs = build_kernel_module_docs().expect("the live kernel docs must build");
        for page in [
            "Ipe.Tea.Tui.Cmd",
            "Ipe.Tea.Tui.Sub",
            "Ipe.Tea.Cli.Cmd",
            "Ipe.Tea.Cli.Sub",
            "Ipe.Tea.Web.Cmd",
            "Ipe.Tea.Web.Sub",
        ] {
            let doc = docs
                .get(page)
                .unwrap_or_else(|| panic!("{page} must have a kernel-doc page"));
            assert!(!doc.comment.is_empty(), "{page} has no module comment");
            for value in &doc.values {
                assert!(
                    !value.comment.is_empty(),
                    "{page}.{} has no comment",
                    value.name
                );
            }
        }
    }

    /// Every `JsonEnc` member's `ipe doc` page carries non-empty prose.
    #[test]
    #[allow(clippy::panic)] // a missing page or member, named, IS the failure
    fn json_encode_members_carry_prose() {
        let docs = build_kernel_module_docs().expect("the live kernel docs must build");
        let page = "Ipe.Json.Encode";
        let doc = docs
            .get(page)
            .unwrap_or_else(|| panic!("{page} must have a kernel-doc page"));
        assert!(!doc.comment.is_empty(), "{page} has no module comment");
        let expected: BTreeSet<&str> = [
            "string",
            "int",
            "float",
            "bool",
            "null",
            "list",
            "object",
            "encode",
            "canonical",
        ]
        .into_iter()
        .collect();
        let listed: BTreeSet<&str> = doc.values.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(listed, expected, "{page} member set drifted");
        for value in &doc.values {
            assert!(
                !value.comment.is_empty(),
                "{page}.{} has no comment",
                value.name
            );
        }
    }

    /// The bindings of a kernel prose source naming no registry kernel.
    fn orphan_kernel_prose(qualifier: &str, source: &str) -> Vec<String> {
        scan_doc_comments(source)
            .bindings
            .keys()
            .filter(|name| {
                !ipe_kernels::StdlibKernel::ALL.iter().any(|k| {
                    let decl = k.decl();
                    decl.qualifier == qualifier && decl.name == name.as_str()
                })
            })
            .cloned()
            .collect()
    }

    /// Kernel prose only annotates real kernels: a binding naming no registry
    /// kernel would be prose for a member no page can list.
    #[test]
    fn kernel_prose_names_only_registry_kernels() {
        for source in ipe_stdlib::KERNEL_DOC_SOURCES {
            let orphans = orphan_kernel_prose(source.qualifier, source.source);
            assert!(
                orphans.is_empty(),
                "{} prose names no kernel: {orphans:?}",
                source.qualifier
            );
        }
    }

    /// Refusal: prose for a name the registry lacks is flagged.
    #[test]
    fn orphan_kernel_prose_flags_a_bogus_binding() {
        let source = "module Sub exposing (bogus)\n\n\n-- | Nothing.\nbogus =\n    0\n";
        assert_eq!(orphan_kernel_prose("Sub", source), vec!["bogus".to_owned()]);
        let real = "module Sub exposing (none)\n\n\n-- | Nothing.\nnone =\n    0\n";
        assert!(orphan_kernel_prose("Sub", real).is_empty());
    }

    #[test]
    fn a_construct_page_the_corpus_cannot_hold_refuses_the_index() {
        use include_dir::{Dir, DirEntry, File};

        let good = [DirEntry::File(File::new(
            "constructs/case-of.md",
            b"# Case\n",
        ))];
        let entries = construct_index_entries(&Dir::new("constructs", &good)).unwrap();
        assert_eq!(entries.len(), 1, "a valid page is indexed");

        let bad = [
            DirEntry::File(File::new("constructs/case-of.md", b"# Case\n")),
            DirEntry::File(File::new("constructs/Bad Name.md", b"# Bad\n")),
        ];
        assert!(
            construct_index_entries(&Dir::new("constructs", &bad)).is_err(),
            "a refused page fails the index, never shrinks it"
        );
    }

    /// The overlay a site build at the repository root reads.
    fn repo_overlay() -> DocsOverlay {
        DocsOverlay::for_project(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))).unwrap()
    }

    fn refusal_text(rest: &[&str]) -> String {
        let parsed = parse_doc(&s(rest));
        assert!(
            matches!(parsed, Err(CliError::Usage(_))),
            "{rest:?} must be a usage refusal, got {parsed:?}"
        );
        parsed.err().map(|err| err.to_string()).unwrap_or_default()
    }

    #[test]
    fn a_blank_term_is_refused_not_read_as_a_path() {
        let empty = query_refused(QueryRefusal::Empty).to_string();
        for blank in ["", " ", "\u{a0}\u{a0}"] {
            assert_eq!(refusal_text(&[blank]), empty, "{blank:?}");
            assert_eq!(refusal_text(&[blank, "--json"]), empty, "{blank:?}");
        }
        assert_eq!(refusal_text(&["topic:"]), empty, "an empty key part");
        assert_eq!(refusal_text(&["topic:   "]), empty, "a blank key part");
    }

    #[test]
    fn a_hazardous_or_over_long_term_is_refused_by_its_kind() {
        let control = query_refused(QueryRefusal::ControlChar).to_string();
        for raw in [
            "map\u{1b}[2J",
            "Ipe.List.map\u{7}",
            "topic:x\u{202e}",
            "map\tx",
        ] {
            assert_eq!(refusal_text(&[raw]), control, "{raw:?}");
        }
        let too_long = query_refused(QueryRefusal::TooLong).to_string();
        let over = "a".repeat(MAX_QUERY_CHARS.saturating_add(1));
        assert_eq!(refusal_text(&[over.as_str()]), too_long);
        let longest = "a".repeat(MAX_QUERY_CHARS);
        assert!(matches!(
            parse_doc(&s(&[longest.as_str()])),
            Ok(DocMode::Lookup { .. })
        ));
    }

    fn doc_query(raw: &str) -> DocQuery {
        let parsed = DocQuery::parse(raw);
        assert!(parsed.is_ok(), "{raw:?} must parse: {parsed:?}");
        parsed.unwrap_or_else(|_| doc_query("x"))
    }

    fn bare(raw: &str, format: OutputFormat) -> DocMode {
        DocMode::Lookup {
            key: LookupTerm::Bare(doc_query(raw)),
            format,
        }
    }

    fn qualified(term: &str, key: &str, format: OutputFormat) -> DocMode {
        DocMode::Lookup {
            key: LookupTerm::Qualified {
                term: doc_query(term),
                key: doc_query(key),
            },
            format,
        }
    }

    #[test]
    fn a_term_is_trimmed_before_lookup() {
        assert_eq!(
            parse_doc(&s(&["  select "])).ok(),
            Some(bare("select", OutputFormat::Human))
        );
    }

    /// A term routes on its trimmed text, so edge whitespace never turns a
    /// module, a code, a symbol, or a `kind:key` term into a project path.
    #[test]
    fn edge_whitespace_never_changes_the_route() {
        let module = |name: &str| DocMode::Query {
            module: doc_query(name),
            format: OutputFormat::Human,
        };
        let cases = [
            ("Ipe.List ", module("Ipe.List")),
            (" Ipe.List", module("Ipe.List")),
            ("\u{a0}Ipe.List\u{a0}", module("Ipe.List")),
            (" topic:x", qualified("topic:x", "x", OutputFormat::Human)),
            ("topic:x ", qualified("topic:x", "x", OutputFormat::Human)),
            (" IPE-E0001", bare("IPE-E0001", OutputFormat::Human)),
            ("Ipe.List.map ", bare("Ipe.List.map", OutputFormat::Human)),
        ];
        for (raw, want) in cases {
            assert_eq!(parse_doc(&s(&[raw])).ok(), Some(want), "{raw:?}");
        }
        for path in [" d:\\pkg", "src/x ", " nokind:x", "Foo/bar "] {
            assert!(
                matches!(parse_doc(&s(&[path])), Ok(DocMode::Generate { .. })),
                "{path:?} stays a project path"
            );
        }
    }

    #[test]
    fn a_qualified_term_is_a_lookup_whatever_its_key_holds() {
        for (term, key) in [
            ("topic:pipelines", "pipelines"),
            ("symbol:Ipe.Basics.//", "Ipe.Basics.//"),
            ("cli:build", "build"),
        ] {
            assert_eq!(
                parse_doc(&s(&[term, "--plain"])).ok(),
                Some(qualified(term, key, OutputFormat::Plain)),
                "{term:?}"
            );
        }
        for flags in [["--out", "site"], ["--write-format", "json"]] {
            let mut rest = vec!["topic:x"];
            rest.extend(flags);
            assert!(
                matches!(parse_doc(&s(&rest)), Ok(DocMode::Generate { .. })),
                "{flags:?} keeps the positional a project path"
            );
        }
        for path in ["d:\\pkg", "D:\\pkg", "src/x", "nokind:x"] {
            assert!(
                matches!(parse_doc(&s(&[path])), Ok(DocMode::Generate { .. })),
                "{path:?} stays a project path"
            );
        }
    }

    #[test]
    fn a_rerun_term_is_bare_only_where_the_bare_router_finds_the_entry() {
        let entry = |kind, key: &str| DocEntry {
            kind,
            key: key.to_owned(),
            title: crate::style::TerminalLine::sanitize(key),
            body: crate::style::TerminalSafe::sanitize(""),
            order: None,
        };
        let modules = [
            "Ipe.List".to_owned(),
            "Ipe.Http.Json".to_owned(),
            "Ipe.Json".to_owned(),
        ];
        let cases = [
            (entry(DocKind::Module, "Ipe.List"), "Ipe.List"),
            (entry(DocKind::Module, "Ipe.Json"), "Ipe.Json"),
            (entry(DocKind::Module, "Ipe.Http.Json"), "Ipe.Http.Json"),
            (entry(DocKind::Symbol, "Ipe.List.map"), "Ipe.List.map"),
            (
                entry(DocKind::Symbol, "Ipe.Maybe.Maybe"),
                "symbol:Ipe.Maybe.Maybe",
            ),
            (
                entry(DocKind::Symbol, "Ipe.Basics.//"),
                "symbol:Ipe.Basics.//",
            ),
            (entry(DocKind::Topic, "pipelines"), "topic:pipelines"),
            (
                entry(DocKind::Diagnostic, "IPE-E0001"),
                "diagnostic:IPE-E0001",
            ),
            (entry(DocKind::Cli, "build"), "cli:build"),
        ];
        for (e, want) in &cases {
            assert_eq!(rerun_term(e, &modules), *want, "{}", e.key);
        }
        // A module outside every reserved namespace could be a project
        // module's name too, so it is listed by kind even when it resolves.
        let open = ["List".to_owned()];
        assert_eq!(
            rerun_term(&entry(DocKind::Module, "List"), &open),
            "module:List"
        );
    }

    /// Every entry of the real bundle, listed as its rerun term, parses back
    /// to a lookup that opens that same entry — the machine re-run contract.
    #[test]
    fn every_listed_term_opens_its_entry_when_passed_back() {
        let bundle = build_doc_bundle(&repo_overlay()).expect("the doc bundle builds");
        let index = build_index().expect("the doc index builds");
        let (members, _kernel) = build_doc_index().expect("the member index builds");
        let modules = stdlib_module_names();
        let mut checked = 0_usize;
        let mut listed = std::collections::BTreeSet::new();
        for entry in bundle.all_entries() {
            let term = rerun_term(entry, &modules);
            assert!(
                listed.insert(term.clone()),
                "{term:?} is listed for two entries; a term opens exactly one"
            );
            let parsed = parse_doc(&s(&[term.as_str(), "--json"]));
            assert!(parsed.is_ok(), "{term:?} parsed to {parsed:?}");
            let Ok(mode) = parsed else {
                return;
            };
            match mode {
                DocMode::Lookup {
                    key: LookupTerm::Qualified { term: got, .. },
                    ..
                } => {
                    assert_eq!(got.text(), term, "a listed term carries no edge whitespace");
                    let resolved = bundle.resolve_qualified(got.text()).ok();
                    assert_eq!(resolved, Some(entry), "{term:?}");
                }
                DocMode::Lookup {
                    key: LookupTerm::Bare(got),
                    ..
                } => {
                    assert_eq!(got.text(), term, "a listed term carries no edge whitespace");
                    assert_eq!(entry.kind, DocKind::Symbol, "{term:?}");
                    // A bare member term opens through the `DocIndex` ahead of
                    // the content index, as `run_doc_lookup_with_fuzzy` routes it.
                    let opened = match members.resolve(got.text()) {
                        Some(MemberHit::One(row)) => Some(row.qualified()),
                        Some(MemberHit::Ambiguous(_)) => None,
                        None => index
                            .resolve(got.text())
                            .filter(|e| matches!(e.kind, ipe_docs::EntryKind::Symbol))
                            .map(|e| e.source_key.clone()),
                    };
                    assert_eq!(
                        opened.as_deref(),
                        Some(entry.key.as_str()),
                        "{term:?} must open the very entry it was listed for"
                    );
                }
                DocMode::Query { module, .. } => {
                    assert_eq!(
                        module.text(),
                        term,
                        "a listed term carries no edge whitespace"
                    );
                    assert_eq!(entry.kind, DocKind::Module, "{term:?}");
                    assert!(
                        in_reserved_namespace(module.text()),
                        "{term:?} is bare only where no project module can shadow it"
                    );
                    assert!(
                        matches!(
                            resolve_stdlib_candidate(module.text(), &modules),
                            StdlibCandidate::One(only) if only == entry.key
                        ),
                        "{term:?} must name exactly its module"
                    );
                }
                other => assert!(
                    matches!(other, DocMode::Lookup { .. }),
                    "{term:?} parsed to {other:?}, not a lookup"
                ),
            }
            checked = checked.saturating_add(1);
        }
        assert!(checked > 0, "the bundle holds entries to walk");
        assert_eq!(
            checked,
            bundle.all_entries().count(),
            "every entry is walked; none skipped"
        );
    }

    /// Every spelling the index files a stdlib symbol under opens, as
    /// `symbol:<spelling>`, the one bundle entry keyed by the index's canonical
    /// `source_key`, never a second entry for the same symbol.
    #[test]
    fn every_symbol_spelling_opens_its_one_canonical_entry() {
        let bundle = build_doc_bundle(&repo_overlay()).expect("the doc bundle builds");
        let index = build_index().expect("the doc index builds");
        let (members, _kernel) = build_doc_index().expect("the member index builds");
        let mut spellings = 0_usize;
        for key in index.keys() {
            let Some(found) = index.resolve(key) else {
                continue;
            };
            if !matches!(found.kind, ipe_docs::EntryKind::Symbol) {
                continue;
            }
            // A spelling that is a built-in row's own key is that row's
            // entry: the canonical key wins over an alias of another symbol.
            let builtin_owned = matches!(
                members.resolve(key),
                Some(MemberHit::One(row))
                    if !matches!(row, Row::Member { .. }) && row.qualified() == key
            );
            let want = if builtin_owned {
                key
            } else {
                found.source_key.as_str()
            };
            let opened = bundle.resolve_qualified(&format!("symbol:{key}")).ok();
            assert_eq!(
                opened.map(|e| e.key.as_str()),
                Some(want),
                "`symbol:{key}` opens the canonical entry"
            );
            spellings = spellings.saturating_add(1);
        }
        let entries = bundle.entries_for_kind(DocKind::Symbol).count();
        assert!(entries > 0, "the bundle holds symbols");
        assert!(
            spellings > entries,
            "aliases fold into fewer entries: {spellings} spellings, {entries} entries"
        );
        // A symbol entry is keyed by its canonical key in the content index, or
        // is a row the `DocIndex` files under that very qualified key.
        let unkeyed: Vec<&str> = bundle
            .entries_for_kind(DocKind::Symbol)
            .filter(|e| {
                index.resolve(&e.key).is_none_or(|i| i.source_key != e.key)
                    && !matches!(
                        members.resolve(&e.key),
                        Some(MemberHit::One(row)) if row.qualified() == e.key
                    )
            })
            .map(|e| e.key.as_str())
            .collect();
        assert!(
            unkeyed.is_empty(),
            "every symbol entry is keyed by its own canonical key: {unkeyed:?}"
        );
    }

    #[test]
    fn a_miss_lists_only_rerun_terms_under_every_format() {
        let bundle = build_doc_bundle(&repo_overlay()).expect("the doc bundle builds");
        let query = DocQuery::parse("pipelin").expect("a valid query");
        let ranked = crate::doc_search::rank(bundle.all_entries(), bundle.all_aliases(), &query);
        let err = miss_error("pipelin", &ranked, OutputFormat::Human);
        assert!(
            matches!(err, CliError::DocNotFound { .. }),
            "a human miss stays the typed error: {err:?}"
        );
        let CliError::DocNotFound { miss } = err else {
            return;
        };
        assert!(!miss.hits.is_empty());
        let modules = stdlib_module_names();
        for (hit, entry) in miss.hits.iter().zip(&ranked.entries) {
            assert_eq!(hit.term.as_str(), rerun_term(entry, &modules));
        }
        assert!(matches!(
            miss_error("pipelin", &ranked, OutputFormat::Plain),
            CliError::DiagnosticJsonEmitted
        ));
    }

    /// A key two entries of different kinds share is ambiguity listing both,
    /// never a name no entry has.
    #[test]
    fn a_key_shared_across_kinds_is_ambiguous_not_missing() {
        use crate::doc_bundle::{DocBundle, DocKind};
        let mut bundle = DocBundle::empty();
        for kind in [DocKind::Guide, DocKind::Topic] {
            bundle
                .insert(kind, "twin".to_owned(), "Twin".to_owned(), "")
                .expect("distinct kinds");
        }
        let query = DocQuery::parse("twin").expect("a valid query");
        let err = doc_miss(&query, &bundle, OutputFormat::Human);
        assert!(
            matches!(err, CliError::DocNotFound { .. }),
            "the typed doc miss: {err:?}"
        );
        let CliError::DocNotFound { miss } = err else {
            return;
        };
        assert_eq!(miss.shape, crate::doc_search::MissShape::Shared);
        assert_eq!(miss.hits.len(), 2);
    }

    /// Every shipped rule's two spellings open its own page, in every build of
    /// the bundle: a finding's `lint/<rule>` label never misses.
    #[test]
    fn every_lint_rule_label_opens_its_page() {
        let index = build_index().expect("the doc index builds");
        let bundle = build_doc_bundle(&repo_overlay()).expect("the doc bundle builds");
        for rule in ipe_lint::RULES {
            for raw in [format!("lint/{}", rule.name), format!("lint:{}", rule.name)] {
                let routed = route_term(&raw, false);
                assert!(
                    matches!(
                        &routed,
                        Ok(Sub::Lookup(lookup)) if matches!(
                            resolve_term(&bundle, &index, lookup),
                            Ok(Hit::Bundled(entry))
                                if entry.kind == DocKind::Lint && entry.key == rule.name
                        )
                    ),
                    "{raw} opens the rule's page"
                );
            }
        }
    }

    /// A typo in a member or a qualifier ranks the intended stdlib symbol among
    /// the closest entries of the real bundle.
    #[test]
    fn a_member_or_qualifier_typo_ranks_the_intended_symbol() {
        let bundle = build_doc_bundle(&repo_overlay()).expect("the doc bundle builds");
        let ranked = |raw: &str| {
            let query = DocQuery::parse(raw).expect("a valid query");
            crate::doc_search::rank(bundle.all_entries(), bundle.all_aliases(), &query)
        };
        let keys =
            |r: &Ranked<'_>| -> Vec<String> { r.entries.iter().map(|e| e.key.clone()).collect() };

        for raw in ["List.mapp", "Ipe.Lsit.map"] {
            let r = ranked(raw);
            assert_eq!(r.closeness, crate::doc_search::Closeness::Match, "{raw:?}");
            assert_eq!(
                keys(&r).first().map(String::as_str),
                Some("Ipe.List.map"),
                "{raw:?} ranks `Ipe.List.map` first: {:?}",
                keys(&r)
            );
        }

        let r = ranked("mapp");
        assert!(
            keys(&r).iter().any(|k| k == "Ipe.List.map"),
            "a member typo lists `Ipe.List.map`: {:?}",
            keys(&r)
        );

        let r = ranked("lsit");
        let listed = keys(&r);
        assert!(
            listed.iter().take(2).any(|k| k == "Ipe.List"),
            "a transposed module name lists `Ipe.List` among the first two: {listed:?}"
        );
    }

    /// A title holding markup is data in the index file, and the script
    /// escapes it before it reaches the result list.
    #[test]
    fn a_search_title_holding_markup_stays_data() {
        let title = "<img src=x onerror=alert(1)></script>\"\\";
        let json = search_index_json(&[SearchEntry {
            kind: "symbol",
            key: "Main.x".to_owned(),
            title: title.to_owned(),
            href: "Main.html#x".to_owned(),
        }]);
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        let decoded = parsed
            .get(0)
            .and_then(|entry| entry.get("title"))
            .and_then(serde_json::Value::as_str);
        assert_eq!(decoded, Some(title));
        assert!(SEARCH_SCRIPT_BODY.contains("esc(e.title)"));
        assert!(SEARCH_SCRIPT_BODY.contains("li.textContent = offline"));
    }

    /// The Diagnostics page explains every code letter, from the family table.
    #[test]
    fn diagnostics_page_explains_every_code_family() {
        let page = render_diagnostic_index(&DocBundle::empty(), &PageChrome::default());
        for row in ipe_diagnostics::FAMILIES {
            assert!(
                page.contains(&format!("<dt><code>{}</code></dt>", row.letter)),
                "family {} missing:\n{page}",
                row.letter
            );
            assert!(page.contains(&html::escape(row.summary)), "{page}");
        }
    }

    /// A member key routes to the lookup, whatever the case of the module path.
    #[test]
    fn a_member_key_is_a_symbol_key() {
        use crate::doc_term::is_symbol_key;
        assert!(is_symbol_key("Ipe.Time.unixMillis"));
        assert!(is_symbol_key("List.map"));
        assert!(!is_symbol_key("Ipe.List"));
        assert!(!is_symbol_key("List"));
        assert!(matches!(
            parse_doc(&s(&["Ipe.Time.unixMillis"])),
            Ok(DocMode::Lookup { .. })
        ));
    }

    #[test]
    fn module_name_grammar_refuses_host_path_spellings() {
        assert!(is_module_name("Ipe.List"));
        assert!(is_module_name("List"));
        assert!(!is_module_name("D:\\pkg"));
        assert!(!is_module_name("Users/alice/pkg"));
        assert!(!is_module_name("\\\\?\\D:\\pkg"));
        assert!(!is_module_name(""));
        assert!(!is_module_name("Ipe."));
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn parse_bare_is_generate_with_defaults() {
        let m = parse_doc(&[]).expect("empty doc");
        assert_eq!(
            m,
            DocMode::Generate {
                path: PathBuf::from("."),
                out: PathBuf::from("doc"),
                write_format: WriteFormat::All,
            }
        );
    }

    #[test]
    fn parse_generate_takes_path_and_out() {
        let m = parse_doc(&s(&["pkg", "--out", "site"])).expect("generate");
        assert_eq!(
            m,
            DocMode::Generate {
                path: PathBuf::from("pkg"),
                out: PathBuf::from("site"),
                write_format: WriteFormat::All,
            }
        );
    }

    #[test]
    fn parse_write_format_selects_a_single_rendering() {
        let m = parse_doc(&s(&["--write-format", "html"])).expect("write-format html");
        assert_eq!(
            m,
            DocMode::Generate {
                path: PathBuf::from("."),
                out: PathBuf::from("doc"),
                write_format: WriteFormat::Html,
            }
        );
    }

    #[test]
    fn parse_rejects_unknown_write_format() {
        assert!(matches!(
            parse_doc(&s(&["--write-format", "pdf"])),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn parse_list_flag_returns_list_mode() {
        let m = parse_doc(&s(&["--list"])).expect("list");
        assert!(matches!(m, DocMode::List { .. }));
    }

    #[test]
    fn parse_list_flag_with_plain() {
        let m = parse_doc(&s(&["--list", "--plain"])).expect("list plain");
        assert!(matches!(
            m,
            DocMode::List {
                format: OutputFormat::Plain,
                ..
            }
        ));
    }

    #[test]
    fn parse_list_flag_with_json() {
        let m = parse_doc(&s(&["--list", "--json"])).expect("list json");
        assert!(matches!(
            m,
            DocMode::List {
                format: OutputFormat::Json,
                ..
            }
        ));
    }

    #[test]
    fn parse_bare_list_word_returns_list_mode() {
        let m = parse_doc(&s(&["list"])).expect("list");
        assert!(matches!(m, DocMode::List { .. }));
    }

    #[test]
    fn parse_bare_list_word_with_plain_and_json() {
        let plain = parse_doc(&s(&["list", "--plain"])).expect("list plain");
        assert!(matches!(
            plain,
            DocMode::List {
                format: OutputFormat::Plain,
                ..
            }
        ));
        let json = parse_doc(&s(&["list", "--json"])).expect("list json");
        assert!(matches!(
            json,
            DocMode::List {
                format: OutputFormat::Json,
                ..
            }
        ));
    }

    #[test]
    fn deprecated_list_flag_still_dispatches_and_warns() {
        // The `--list` alias must keep selecting `list` (never-break-users) while
        // emitting a one-time notice steering the caller to the bare word.
        let mut notices: Vec<String> = Vec::new();
        let m = parse_doc_with(&s(&["--list", "--plain"]), &mut |msg| {
            notices.push(msg.to_owned());
        })
        .expect("deprecated --list");
        assert!(matches!(
            m,
            DocMode::List {
                format: OutputFormat::Plain,
                ..
            }
        ));
        assert_eq!(
            notices.len(),
            1,
            "exactly one deprecation notice: {notices:?}"
        );
        let note = notices.first().map(String::as_str).unwrap_or_default();
        assert!(
            note.contains("--list") && note.contains("deprecated") && note.contains("doc list"),
            "the notice names the deprecated flag and its replacement: {note}"
        );
    }

    #[test]
    fn bare_list_word_emits_no_deprecation_notice() {
        let mut notices: Vec<String> = Vec::new();
        let _ = parse_doc_with(&s(&["list"]), &mut |msg| notices.push(msg.to_owned()))
            .expect("bare list");
        assert!(
            notices.is_empty(),
            "bare `list` is not deprecated: {notices:?}"
        );
    }

    #[test]
    fn parse_module_query_returns_query_mode() {
        let m = parse_doc(&s(&["Ipe.List"])).expect("query Ipe.List");
        assert_eq!(
            m,
            DocMode::Query {
                module: doc_query("Ipe.List"),
                format: OutputFormat::Human,
            }
        );
    }

    #[test]
    fn parse_module_query_with_plain() {
        let m = parse_doc(&s(&["Ipe.String", "--plain"])).expect("query plain");
        assert_eq!(
            m,
            DocMode::Query {
                module: doc_query("Ipe.String"),
                format: OutputFormat::Plain,
            }
        );
    }

    #[test]
    fn parse_module_query_with_json() {
        let m = parse_doc(&s(&["Ipe.Http", "--json"])).expect("query json");
        assert_eq!(
            m,
            DocMode::Query {
                module: doc_query("Ipe.Http"),
                format: OutputFormat::Json,
            }
        );
    }

    #[test]
    fn a_module_name_is_still_a_query() {
        // The grammar tightening must not regress a legitimate module query.
        let m = parse_doc(&s(&["Ipe.List"])).expect("module name positional");
        assert_eq!(
            m,
            DocMode::Query {
                module: doc_query("Ipe.List"),
                format: OutputFormat::Human,
            }
        );
    }

    #[test]
    fn a_drive_path_positional_selects_generate() {
        // Without the grammar check, the uppercase drive letter alone used to
        // route this to `Sub::Query("D:\\pkg")`.
        let m = parse_doc(&s(&["D:\\pkg"])).expect("drive path positional");
        assert_eq!(
            m,
            DocMode::Generate {
                path: PathBuf::from("D:\\pkg"),
                out: PathBuf::from("doc"),
                write_format: WriteFormat::All,
            }
        );
    }

    #[test]
    fn a_separator_path_is_never_a_module_query() {
        let m = parse_doc(&s(&["Users/alice/pkg"])).expect("separator path positional");
        assert!(
            !matches!(m, DocMode::Query { .. }),
            "a separator positional must never be a module query: {m:?}"
        );
        assert_eq!(
            m,
            DocMode::Generate {
                path: PathBuf::from("Users/alice/pkg"),
                out: PathBuf::from("doc"),
                write_format: WriteFormat::All,
            }
        );
    }

    #[test]
    fn host_path_syntax_detection_covers_separators_and_drive_colon() {
        for path in ["src/x", "d:\\pkg", "D:\\pkg", "D:\\my-pkg"] {
            assert_eq!(TermShape::of(path, false), TermShape::Path, "{path:?}");
        }
        assert_ne!(TermShape::of("list", false), TermShape::Path);
        assert_ne!(TermShape::of("Ipe.List", false), TermShape::Path);
    }

    #[test]
    fn a_lowercase_drive_path_is_never_a_lookup_key() {
        // A lowercase drive letter must not read as a content-index lookup
        // key either — host-path syntax rules out `Sub::Lookup` whatever the
        // case, the same way it rules out `Sub::Query` for uppercase paths.
        let m = parse_doc(&s(&["d:\\pkg"])).expect("lowercase drive path positional");
        assert!(
            !matches!(m, DocMode::Lookup { .. }),
            "a drive-colon positional must never be a lookup key: {m:?}"
        );
        assert_eq!(
            m,
            DocMode::Generate {
                path: PathBuf::from("d:\\pkg"),
                out: PathBuf::from("doc"),
                write_format: WriteFormat::All,
            }
        );
    }

    #[test]
    fn a_lowercase_separator_path_is_never_a_lookup_key() {
        let m = parse_doc(&s(&["src/x"])).expect("lowercase separator path positional");
        assert!(
            !matches!(m, DocMode::Lookup { .. }),
            "a separator positional must never be a lookup key: {m:?}"
        );
        assert_eq!(
            m,
            DocMode::Generate {
                path: PathBuf::from("src/x"),
                out: PathBuf::from("doc"),
                write_format: WriteFormat::All,
            }
        );
    }

    /// Every binary operator's text is a lookup term, never a host path or a
    /// flag, and opens the operator's own entry.
    #[test]
    fn every_operator_routes_to_its_entry() {
        let index = build_index().expect("the doc index builds");
        for op in ipe_syntax::BinOp::ALL {
            let text = op.text();
            assert_eq!(
                parse_doc(&s(&[text])).ok(),
                Some(bare(text, OutputFormat::Human)),
                "`ipe doc {text}` must be a lookup"
            );
            let entry = index.resolve(text);
            assert!(
                entry.is_some_and(|e| {
                    matches!(e.kind, ipe_docs::EntryKind::Symbol) && e.source_key == text
                }),
                "`{text}` must open its operator entry: {entry:?}"
            );
        }
    }

    /// A path spelled like an operator stays a path once `./`-prefixed.
    #[test]
    fn a_dot_prefixed_operator_spelling_is_a_path() {
        assert_eq!(
            parse_doc(&s(&["./"])).ok(),
            Some(DocMode::Generate {
                path: PathBuf::from("./"),
                out: PathBuf::from("doc"),
                write_format: WriteFormat::All,
            })
        );
        assert_eq!(
            parse_doc(&s(&["./-"])).ok(),
            Some(DocMode::Generate {
                path: PathBuf::from("./-"),
                out: PathBuf::from("doc"),
                write_format: WriteFormat::All,
            })
        );
    }

    /// An operator is a lookup even beside a generate-only flag, so the flag
    /// is refused rather than the operator read as a project path.
    #[test]
    fn an_operator_with_a_generate_flag_is_refused() {
        let refused = text::msg::doc_generate_only_flag(&"<key>", &"--out");
        for op in ["//", "-"] {
            let got = parse_doc(&s(&[op, "--out", "site"]));
            assert!(
                matches!(&got, Err(CliError::Usage(msg)) if *msg == refused),
                "`ipe doc {op} --out site` must refuse `--out`: {got:?}"
            );
        }
    }

    #[test]
    fn parse_serve_auto_selects_port() {
        let m = parse_doc(&s(&["serve", "pkg"])).expect("serve");
        assert_eq!(
            m,
            DocMode::Serve {
                path: PathBuf::from("pkg"),
                port: None,
            }
        );
    }

    #[test]
    fn parse_serve_pins_a_port() {
        let m = parse_doc(&s(&["serve", "--port", "8080"])).expect("serve port");
        assert_eq!(
            m,
            DocMode::Serve {
                path: PathBuf::from("."),
                port: Some(8080),
            }
        );
    }

    #[test]
    fn serve_rejects_generate_flags() {
        // `--write-format`/`--out` are meaningless when serving HTML —
        // unrepresentable in `DocMode::Serve`, so rejected at the boundary.
        assert!(parse_doc(&s(&["serve", "--write-format", "json"])).is_err());
        assert!(parse_doc(&s(&["serve", "--out", "x"])).is_err());
    }

    #[test]
    fn generate_rejects_port_flag() {
        // `--port` has no meaning without a server; unrepresentable in Generate.
        assert!(parse_doc(&s(&["--port", "8080"])).is_err());
    }

    #[test]
    fn serve_rejects_malformed_port() {
        assert!(parse_doc(&s(&["serve", "--port", "nope"])).is_err());
        assert!(parse_doc(&s(&["serve", "--port", "0"])).is_err());
    }

    #[test]
    fn parse_check_takes_path() {
        let m = parse_doc(&s(&["check", "pkg"])).expect("check");
        assert_eq!(
            m,
            DocMode::Check {
                path: PathBuf::from("pkg"),
            }
        );
    }

    #[test]
    fn parse_check_defaults_path_to_cwd() {
        let m = parse_doc(&s(&["check"])).expect("check default");
        assert_eq!(
            m,
            DocMode::Check {
                path: PathBuf::from(".")
            }
        );
    }

    #[test]
    fn check_rejects_out_flag() {
        // `--out` is meaningless under check — and unrepresentable in `DocMode`,
        // so it is rejected at the boundary, not silently ignored.
        assert!(matches!(
            parse_doc(&s(&["check", "--out", "x"])),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn generate_rejects_duplicate_out() {
        assert!(parse_doc(&s(&["--out", "a", "--out", "b"])).is_err());
    }

    #[test]
    fn generate_rejects_missing_out_value() {
        assert!(parse_doc(&s(&["--out"])).is_err());
    }

    #[test]
    fn rejects_unknown_flag() {
        assert!(matches!(
            parse_doc(&s(&["--bogus"])),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn rejects_second_positional() {
        assert!(parse_doc(&s(&["a", "b"])).is_err());
    }

    /// Every value a compiled-source stdlib module exposes reaches the `ipe doc`
    /// surface with its checker signature and the doc-comment the shared
    /// extractor reads — a kernel alias included, and either comment form.
    #[test]
    fn compiled_stdlib_values_carry_signature_and_shared_comment() {
        let mut gaps = Vec::new();
        for module in ipe_stdlib::COMPILED_STD_MODULES {
            let segments: Vec<String> = module.dotted.split('.').map(str::to_owned).collect();
            let doc = match build_compiled_std_module_doc(&segments, module.source) {
                Ok(doc) => doc,
                Err(e) => {
                    gaps.push(format!("{}: not documented: {e}", module.dotted));
                    continue;
                }
            };
            let shared = ipe_docs::stdlib_docs::extract_module_doc(module.dotted, module.source);
            for export in &shared.exports {
                if !export.name.starts_with(|c: char| c.is_ascii_lowercase()) {
                    continue;
                }
                let Some(value) = doc.values.iter().find(|v| v.name == export.name) else {
                    gaps.push(format!("{}.{}: missing", module.dotted, export.name));
                    continue;
                };
                if value.signature.text().is_empty() {
                    gaps.push(format!("{}.{}: no signature", module.dotted, export.name));
                }
                if value.comment != export.doc.as_deref().unwrap_or_default() {
                    gaps.push(format!(
                        "{}.{}: comment differs",
                        module.dotted, export.name
                    ));
                }
            }
        }
        assert!(
            gaps.is_empty(),
            "stdlib values off the doc surface:\n{}",
            gaps.join("\n")
        );
    }

    /// Refusal: a compiled-source module that does not type-check is refused,
    /// never documented as an empty page.
    #[test]
    fn compiled_stdlib_module_that_fails_extraction_is_refused() {
        let segments: Vec<String> = ["Ipe", "Broken"].map(str::to_owned).to_vec();
        let source = "module Ipe.Broken exposing (x)\n\n\nx : Int\nx =\n    \"text\"\n";
        assert!(matches!(
            build_compiled_std_module_doc(&segments, source),
            Err(DiffError::Typecheck { .. })
        ));
    }

    /// Refusal: an exported alias of an unschemed kernel with no annotation has
    /// no signature to document, so the module is refused rather than shown
    /// without it.
    #[test]
    fn unannotated_unschemed_kernel_alias_is_refused() {
        let segments: Vec<String> = ["Ipe", "Remote"].map(str::to_owned).to_vec();
        let source = "module Ipe.Remote exposing (call)\n\nimport Ipe.Ffi.Kernel as Kernel\n\n\ncall =\n    Kernel.kernel \"Remote_call\"\n";
        let refused = build_compiled_std_module_doc(&segments, source);
        assert!(
            matches!(
                &refused,
                Err(DiffError::Typecheck { diag, .. })
                    if matches!(**diag, ipe_diagnostics::Diagnostic::CompilerBug {
                        where_: "doc.unbacked_kernel_alias",
                        ..
                    })
            ),
            "{refused:?}"
        );
    }

    /// An unschemed kernel alias is documented with its source annotation,
    /// folded to one line, and its doc comment.
    #[test]
    fn unschemed_kernel_alias_documents_its_annotation() {
        let module = ipe_stdlib::COMPILED_STD_MODULES
            .iter()
            .find(|m| m.dotted == "Ipe.Remote")
            .expect("Ipe.Remote is a compiled-source module");
        let segments: Vec<String> = module.dotted.split('.').map(str::to_owned).collect();
        let doc = build_compiled_std_module_doc(&segments, module.source).expect("documented");
        let authed = doc
            .values
            .iter()
            .find(|v| v.name == "authed")
            .expect("authed is documented");
        assert_eq!(
            authed.signature,
            ValueSignature::Written(
                "RemoteAuth -> (Principal -> req -> Task Error resp) -> Remote req resp".to_owned()
            )
        );
        assert!(
            authed.comment.starts_with("`authed key handler`"),
            "{}",
            authed.comment
        );
        let names: Vec<&str> = doc.values.iter().map(|v| v.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted, "values stay in name order");
    }

    #[test]
    fn scans_block_doc_comments() {
        let src = "module M exposing (foo)\n\n{-| The foo value.\n\n```ipe\nfoo --> 1\n```\n-}\nfoo : Int\nfoo = 1\n";
        let comments = scan_doc_comments(src);
        assert_eq!(
            comments.get("foo").as_deref(),
            Some("The foo value.\n\n```ipe\nfoo --> 1\n```")
        );
    }

    #[test]
    fn scans_module_and_binding_comments() {
        let src = "-- | The module.\nmodule M exposing (foo)\n\n\
                   -- | The foo value.\n-- more foo.\nfoo : Int\nfoo = 1\n";
        let comments = scan_doc_comments(src);
        assert_eq!(comments.module, "The module.");
        assert_eq!(
            comments.get("foo").as_deref(),
            Some("The foo value.\nmore foo.")
        );
    }

    #[test]
    fn scans_type_and_alias_names() {
        let union = scan_doc_comments("-- | A color.\ntype Color = Red | Blue\n");
        assert_eq!(union.get("Color").as_deref(), Some("A color."));
        let alias = scan_doc_comments("-- | A name.\ntype alias Name = String\n");
        assert_eq!(alias.get("Name").as_deref(), Some("A name."));
    }

    #[test]
    fn undocumented_binding_has_empty_comment() {
        let comments = scan_doc_comments("module M exposing (foo)\nfoo : Int\nfoo = 1\n");
        assert!(comments.get("foo").is_none());
        assert!(comments.module.is_empty());
    }

    #[test]
    fn json_escapes_control_and_quote() {
        assert_eq!(json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }

    #[test]
    fn doc_entry_json_escapes_control_bytes_and_parses() {
        // A diagnostic/symbol `text` is a multi-line body carrying raw `\n` and
        // C0 control bytes; the `ipe doc <key> --json` surface must escape them so
        // the output round-trips through a strict JSON parser (RFC 8259) rather
        // than leaking a raw U+000A that a serde/`jq` consumer rejects.
        let text = "line one\nline two\u{1}tail";
        let entry = ipe_docs::Entry {
            kind: ipe_docs::EntryKind::Diagnostic,
            source_key: "IPE-L0107".to_owned(),
            text: text.to_owned(),
        };
        let rendered = render_doc_entry_json(&entry);
        // No raw control byte survives on the wire: the only newline is the
        // trailing record separator this renderer appends.
        assert_eq!(rendered.matches('\n').count(), 1);
        assert!(rendered.ends_with('\n'));
        assert!(!rendered.trim_end_matches('\n').contains('\n'));
        let value: serde_json::Value =
            serde_json::from_str(&rendered).expect("--json output must be valid JSON");
        assert_eq!(
            value.get("kind").and_then(serde_json::Value::as_str),
            Some("diagnostic")
        );
        assert_eq!(
            value.get("key").and_then(serde_json::Value::as_str),
            Some("IPE-L0107")
        );
        assert_eq!(
            value.get("body").and_then(serde_json::Value::as_str),
            Some(text)
        );
        let mut fields: Vec<&str> = value
            .as_object()
            .map(|o| o.keys().map(String::as_str).collect())
            .unwrap_or_default();
        fields.sort_unstable();
        assert_eq!(
            fields,
            ["body", "key", "kind", "title"],
            "the one non-member shape"
        );
    }

    /// A resolved type-constructor `TyDoc`, e.g. `con("M", "Color", [])`.
    fn con(module: &str, name: &str, args: Vec<TyDoc>) -> TyDoc {
        TyDoc::Con {
            module: module.into(),
            name: name.into(),
            args: args.into_boxed_slice(),
        }
    }

    /// A one-module package documenting a `Color` type and a `paint` value whose
    /// signature mentions both the in-package `Color` and the built-in `Int`.
    fn color_module() -> ModuleDoc {
        ModuleDoc {
            name: "M".to_owned(),
            kind: ModuleKind::Local,
            comment: "A module.".to_owned(),
            unions: vec![UnionDoc {
                name: "Color".to_owned(),
                params: 0,
                shape: TypeShape::Union(vec![CtorDoc {
                    name: "Red".to_owned(),
                    args: vec![],
                    arg_types: vec![],
                }]),
                comment: "A color.".to_owned(),
            }],
            values: vec![ValueDoc {
                name: "paint".to_owned(),
                // `M.Color` is in-package (links); `Int` is a built-in (plain).
                signature: ValueSignature::Resolved(TyDoc::Fun(
                    Box::new(con("M", "Color", vec![])),
                    Box::new(con("", "Int", vec![])),
                )),
                comment: "The paint.".to_owned(),
            }],
        }
    }

    fn one_module_docs(module: ModuleDoc) -> DocsJson {
        DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![module],
            disclosure: None,
        }
    }

    #[test]
    fn markdown_renders_module_values_and_types() {
        let module = color_module();
        let docs = one_module_docs(color_module());
        let index = AnchorIndex::build(&docs);
        let md = render_markdown(&module, &index);
        assert!(md.contains("# M"));
        assert!(md.contains("A module."));
        assert!(md.contains("### `Color`"));
        assert!(md.contains("- `Red`"));
        assert!(md.contains("### `paint`"));
        assert!(md.contains("The paint."));
    }

    #[test]
    fn cross_reference_links_in_package_type_and_not_a_builtin() {
        let module = color_module();
        let docs = one_module_docs(color_module());
        let index = AnchorIndex::build(&docs);
        let value = module.values.first().expect("one value");
        let pieces = value.signature.pieces(&index);

        // `M.Color` resolves in-package → a link to its anchor.
        let linked: Vec<&TypeRef> = pieces
            .iter()
            .filter_map(|p| match p {
                SigPiece::Link { target, .. } => Some(target),
                SigPiece::Text(_) => None,
            })
            .collect();
        assert_eq!(linked.len(), 1, "exactly the in-package type links");
        let only = linked.first().expect("one linked type");
        assert_eq!(only.anchor(), "M#Color");
        assert_eq!(only.href("html"), "M.html#Color");

        // The whole rendered text still reads as the signature, `Int` inline.
        // The link text is the bare type name — the same one consistent style
        // a user writes in an annotation, never module-qualified (see
        // `push_ty`'s doc comment).
        let html = html_signature(&pieces);
        assert!(
            html.contains("<a href=\"M.html#Color\">Color</a>"),
            "{html}"
        );
        assert!(
            html.contains("-&gt; Int"),
            "the builtin stays plain: {html}"
        );
        assert!(
            !html.contains(">Int</a>"),
            "no link is emitted for a builtin"
        );
    }

    #[test]
    fn json_records_the_cross_reference() {
        let docs = one_module_docs(color_module());
        let json = render_json(&docs);
        assert!(json.contains("\"anchor\": \"M#Color\""), "{json}");
        // The built-in `Int` produces no reference entry.
        assert!(!json.contains("\"name\": \"Int\""), "{json}");
    }

    #[test]
    fn html_index_and_module_pages_are_self_contained() {
        let module = color_module();
        let docs = one_module_docs(color_module());
        let index = AnchorIndex::build(&docs);
        let bundle = crate::doc_bundle::DocBundle::empty();
        let chrome = page_chrome(&docs, "");

        let idx = render_html_index(&docs, &bundle, &chrome);
        assert!(idx.contains("<!DOCTYPE html>"));
        assert!(idx.contains("href=\"style.css\""), "links the bundled CSS");
        // The header is present on the landing page with all nav links.
        assert!(
            idx.contains("module/index.html"),
            "reference link present: {idx}"
        );
        assert!(
            idx.contains("nav-search"),
            "the nav search box is present: {idx}"
        );

        let page = render_html_module(&module, &index, &chrome);
        assert!(
            page.contains("id=\"Color\""),
            "the type has a stable anchor"
        );
        assert!(
            page.contains("id=\"paint\""),
            "the value has a stable anchor"
        );
        // The link text is the bare type name, consistent with every other
        // `Con` head — never module-qualified.
        assert!(
            page.contains("<a href=\"M.html#Color\">Color</a>"),
            "the in-package type links: {page}"
        );
        // Module page carries the persistent header.
        assert!(
            page.contains("module/index.html"),
            "module page has reference link: {page}"
        );
    }

    /// A minimal stdlib-kind module for ordering/labelling tests.
    fn stdlib_module(name: &str) -> ModuleDoc {
        ModuleDoc {
            name: name.to_owned(),
            kind: ModuleKind::Stdlib,
            comment: String::new(),
            unions: Vec::new(),
            values: Vec::new(),
        }
    }

    /// A minimal local-kind module for ordering/labelling tests.
    fn local_module(name: &str) -> ModuleDoc {
        ModuleDoc {
            name: name.to_owned(),
            kind: ModuleKind::Local,
            comment: String::new(),
            unions: Vec::new(),
            values: Vec::new(),
        }
    }

    #[test]
    fn reference_index_groups_local_before_stdlib_with_section_labels() {
        // Feed both kinds; the reference index presents them in their section order.
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![local_module("App"), stdlib_module("Ipe.List")],
            disclosure: None,
        };
        let chrome = page_chrome(&docs, "../");
        let idx = render_reference_index(&docs, &chrome);

        // Both section labels render.
        assert!(
            idx.contains(crate::text::site_project_modules()),
            "project label: {idx}"
        );
        assert!(
            idx.contains(crate::text::site_standard_library()),
            "stdlib label: {idx}"
        );
        // The project section precedes the standard-library section.
        let p = idx
            .find(crate::text::site_project_modules())
            .expect("project label present");
        let s = idx
            .find(crate::text::site_standard_library())
            .expect("stdlib label present");
        assert!(p < s, "project section comes first: {idx}");
        // The reference index lists the module with a link to its page.
        assert!(idx.contains("App.html"), "App module linked: {idx}");
    }

    /// A module name or a curated key holding a quote cannot close the `href`
    /// attribute on the reference index, a curated kind index, or the landing.
    #[test]
    fn index_hrefs_escape_key_quotes() {
        let docs = one_module_docs(local_module("A\"B"));
        let mut bundle = crate::doc_bundle::DocBundle::empty();
        bundle
            .insert(
                crate::doc_bundle::DocKind::Guide,
                "g\"k".to_owned(),
                "Guide".to_owned(),
                "",
            )
            .expect("insert");
        let search = page_chrome(&docs, "../");

        let reference = render_reference_index(&docs, &search);
        assert!(
            reference.contains("href=\"../A&quot;B.html\""),
            "reference index href: {reference}"
        );

        let curated = render_curated_kind_indexes(&bundle, &search);
        let guides = curated.get("guide/index.html").expect("guide index");
        assert!(
            guides.contains("href=\"../guide/g&quot;k.html\""),
            "guide index href: {guides}"
        );

        let landing = render_html_index(&docs, &bundle, &search);
        assert!(
            landing.contains("href=\"guide/g&quot;k.html\""),
            "landing href: {landing}"
        );
    }

    #[test]
    fn html_style_is_soft_dark_with_accent_and_multicolumn_module_list() {
        // The accent custom property is defined once in :root.
        assert!(STYLE_CSS.contains("--accent:"), "accent var: {STYLE_CSS}");
        // The module index lays out in responsive multi-column form.
        assert!(
            STYLE_CSS.contains("columns:"),
            "multi-column module list: {STYLE_CSS}"
        );
        // A soft dark background, not pure black.
        assert!(
            STYLE_CSS.contains("--bg:") && !STYLE_CSS.contains("--bg: #000"),
            "soft (non-pure-black) background: {STYLE_CSS}"
        );
        // It collapses to one column on a narrow viewport.
        assert!(
            STYLE_CSS.contains("columns: 1"),
            "collapses to one column when narrow: {STYLE_CSS}"
        );
    }

    #[test]
    fn json_records_the_module_kind() {
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![local_module("App"), stdlib_module("Ipe.List")],
            disclosure: None,
        };
        let json = render_json(&docs);
        assert!(json.contains("\"kind\": \"local\""), "{json}");
        assert!(json.contains("\"kind\": \"stdlib\""), "{json}");
        // Local precedes stdlib in the serialized order.
        let l = json.find("\"kind\": \"local\"").expect("local kind");
        let s = json.find("\"kind\": \"stdlib\"").expect("stdlib kind");
        assert!(l < s, "the model is serialized local-first: {json}");
    }

    #[test]
    fn json_render_with_disclosure_emits_the_audit_vocabulary() {
        // The `ipe doc` JSON surfaces the SAME control-model word + capability
        // vocabulary `ipe audit` discloses. A `direct` entry that reaches the
        // network discloses exactly that.
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![local_module("App")],
            disclosure: Some(PackageDisclosure {
                control_model: "direct".to_owned(),
                capabilities: vec!["network".to_owned(), "filesystem".to_owned()],
            }),
        };
        let json = render_json(&docs);
        assert!(
            json.contains("\"disclosure\": {"),
            "the disclosure object is present: {json}"
        );
        assert!(
            json.contains("\"controlModel\": \"direct\""),
            "the control model uses the audit's word: {json}"
        );
        assert!(
            json.contains("\"capabilities\": [\"network\", \"filesystem\"]"),
            "the capability axes are the audit's words in order: {json}"
        );
    }

    #[test]
    fn json_render_without_disclosure_omits_the_object() {
        // A stdlib-only render (no project) discloses nothing — the object is
        // absent, never a permissive placeholder.
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![stdlib_module("Ipe.List")],
            disclosure: None,
        };
        let json = render_json(&docs);
        assert!(
            !json.contains("\"disclosure\""),
            "no project ⇒ no disclosure object: {json}"
        );
    }

    #[test]
    fn html_escapes_markup_in_names_and_comments() {
        assert_eq!(html::escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&#39;");
    }

    #[test]
    fn render_comment_indented_block_preserves_relative_indentation() {
        let comment = "    line_a\n        line_b";
        let html = render_comment_html(comment);
        assert!(html.contains("<pre class=\"doc-code\"><code>"), "{html}");
        assert!(html.contains("line_a\n    line_b"), "{html}");
    }

    #[test]
    fn render_comment_inline_backtick_becomes_code_element() {
        let comment = "Call `foo` here.";
        let html = render_comment_html(comment);
        assert!(html.contains("<code>foo</code>"), "{html}");
        assert!(html.contains("<p class=\"comment\">"), "{html}");
    }

    #[test]
    fn render_comment_fenced_block_renders_in_pre_without_delimiters() {
        let comment = "Example:\n```ipe\nfoo =\n    bar\n```\nEnd.";
        let html = render_comment_html(comment);
        assert!(html.contains("<pre class=\"doc-code\"><code>"), "{html}");
        assert!(html.contains("foo =\n    bar"), "{html}");
        assert!(!html.contains("```"), "{html}");
        assert!(html.contains("End."), "{html}");
    }

    #[test]
    fn render_comment_atx_heading_becomes_nested_heading() {
        let html = render_comment_html("# Top\n\n## Sub\n\nbody");
        // A page-body heading nests under the page's own h1/h2 chrome, so `#`
        // becomes `<h3>` and `##` becomes `<h4>`; never a literal `#`.
        assert!(html.contains("<h3>Top</h3>"), "{html}");
        assert!(html.contains("<h4>Sub</h4>"), "{html}");
        assert!(!html.contains("# "), "no raw ATX marker survives: {html}");
    }

    #[test]
    fn render_comment_link_becomes_anchor() {
        let html = render_comment_html("See [the docs](guide.html) now.");
        assert!(
            html.contains("<a href=\"guide.html\">the docs</a>"),
            "{html}"
        );
        assert!(!html.contains("]("), "no raw link markup survives: {html}");
    }

    #[test]
    fn render_comment_emphasis_becomes_strong_and_em() {
        // `**`/`*` are the only emphasis markers the `Ipe.Markdown` parse SSOT
        // recognises; `_` is literal text (rendered verbatim, never `<em>`).
        let html = render_comment_html("A **bold** and an *italic* and an _under_.");
        assert!(html.contains("<strong>bold</strong>"), "{html}");
        assert!(html.contains("<em>italic</em>"), "{html}");
        assert!(
            !html.contains("<em>under</em>"),
            "underscore is not emphasis: {html}"
        );
        assert!(html.contains("_under_"), "underscore stays literal: {html}");
    }

    #[test]
    fn render_comment_table_becomes_html_table() {
        let html = render_comment_html("| A | B |\n|---|---|\n| 1 | 2 |");
        assert!(html.contains("<table class=\"doc-table\">"), "{html}");
        assert!(html.contains("<th>A</th>"), "{html}");
        assert!(html.contains("<td>1</td>"), "{html}");
        // The `|---|` separator row is consumed, never emitted as a data row.
        assert!(!html.contains("---"), "separator row dropped: {html}");
    }

    #[test]
    fn render_comment_rejects_javascript_link_scheme() {
        // A `javascript:` target must not become an executable link; it stays
        // literal text (fail-closed).
        let html = render_comment_html("[x](javascript:alert(1))");
        assert!(
            !html.contains("href=\"javascript:"),
            "javascript scheme must not become an anchor: {html}"
        );
    }

    #[test]
    fn render_comment_malformed_link_is_never_a_live_anchor() {
        // The fail-closed guarantee that matters: a malformed `[x](y …` (no
        // closing paren) never becomes a live anchor, and every byte stays
        // HTML-escaped — no markup can be injected. Under the `Ipe.Markdown`
        // parse SSOT an unclosed `*`/`` ` `` degrades gracefully by consuming to
        // end (inert emphasis/code), which is harmless; the security property is
        // the absence of any `href`, not the absence of formatting tags.
        let html = render_comment_html("a * b and [x](y and `z");
        assert!(
            !html.contains("<a "),
            "malformed link is not an anchor: {html}"
        );
        assert!(!html.contains("href="), "no href emitted at all: {html}");
        assert!(!html.contains("<script"), "no injected markup: {html}");
    }

    #[test]
    fn render_comment_indented_multiline_example_stays_one_code_block() {
        // A stdlib-style four-space-indented example (blank lines between its
        // lines) is normalised to a single fenced block before the SSOT parser
        // runs, so it renders as one `<pre>` code block, not run-together prose.
        let comment = "Intro line:\n\n    foo : Int\n    foo =\n        1\n\nOutro.";
        let html = render_comment_html(comment);
        assert!(
            html.contains("<pre class=\"doc-code\">"),
            "indented example must render as a code block: {html}"
        );
        assert!(html.contains("foo : Int"), "code body preserved: {html}");
        assert!(html.contains("Outro."), "trailing prose preserved: {html}");
        // The four-space markers are stripped, never emitted as literal indent.
        assert!(!html.contains("    foo : Int"), "marker stripped: {html}");
    }

    #[test]
    fn fence_indented_code_does_not_fire_inside_a_list() {
        // A four-space continuation under a bullet is list content, not a code
        // block: the normaliser must leave it for the SSOT list parser.
        let out =
            crate::doc_fence::fence_indented_code("- item one\n    still the item\n- item two");
        assert!(
            !out.contains("```"),
            "list continuation must not become a fence: {out:?}"
        );
    }

    #[test]
    fn fence_indented_code_leaves_author_fences_untouched() {
        // Content already inside an author ```` ``` ```` fence is copied verbatim,
        // even when a line happens to be four-space indented.
        let src = "```\n    indented in fence\n```";
        assert_eq!(
            crate::doc_fence::fence_indented_code(src),
            "```\n    indented in fence\n```\n"
        );
    }

    /// The single block [`doc_examples`] finds in `src`, documented as `Ipe.Demo`.
    fn only_example(src: &str) -> Result<DocExample, &'static str> {
        let mut examples = doc_examples("Ipe.Demo", src);
        if examples.len() != 1 {
            return Err("expected exactly one doc example");
        }
        examples.pop().ok_or("expected exactly one doc example")
    }

    /// A `-- |` doc comment is served like a `{-| … -}` one, so its examples
    /// are judged too, keyed by their source line.
    #[test]
    fn a_dash_pipe_comment_example_is_judged() -> Result<(), &'static str> {
        let src = "\
module Ipe.Demo exposing (foo)

-- | Adds one.
--
-- ```ipe
-- foo 1 --> 2
-- ```
foo : Int -> Int
foo n = n + 1
";
        assert_eq!(
            only_example(src)?,
            DocExample {
                key: "Ipe.Demo:5".to_owned(),
                verdict: ExampleVerdict::Compile {
                    expect: ExampleExpect::Accepted,
                    body: "foo 1 --> 2".to_owned(),
                    expected_results: vec!["2".to_owned()],
                },
            }
        );
        Ok(())
    }

    /// A four-space block the page renders as code is judged as code.
    #[test]
    fn an_indented_doc_comment_block_is_judged() -> Result<(), &'static str> {
        let src = "\
module Ipe.Demo exposing (foo)

{-| Adds one.

    foo 1
-}
foo : Int -> Int
foo n = n + 1
";
        assert_eq!(
            only_example(src)?,
            DocExample {
                key: "Ipe.Demo:5".to_owned(),
                verdict: ExampleVerdict::Compile {
                    expect: ExampleExpect::Accepted,
                    body: "foo 1".to_owned(),
                    expected_results: Vec::new(),
                },
            }
        );
        Ok(())
    }

    /// A `{-|` inside a string literal opens no doc comment; only the comment
    /// the page serves contributes an example.
    #[test]
    fn a_brace_inside_a_string_is_not_a_doc_comment() -> Result<(), &'static str> {
        let src = "\
module Ipe.Demo exposing (foo)

banner : String
banner =
    \"\"\"
    {-|
    ```ipe
    notCode
    ```
    -}
    \"\"\"

{-| Adds one.

```ipe
foo 1
```
-}
foo : Int -> Int
foo n = n + 1
";
        let example = only_example(src)?;
        assert_eq!(example.key, "Ipe.Demo:15");
        assert!(
            matches!(&example.verdict, ExampleVerdict::Compile { body, .. } if body == "foo 1"),
            "{example:?}"
        );
        Ok(())
    }

    /// A list item's wrapped line keeps its continuation open, so a deeper
    /// line under it is list text: neither fenced nor judged.
    #[test]
    fn a_list_items_wrapped_lines_keep_its_continuation_open() -> Result<(), &'static str> {
        let list = "- item one\n  wrapped\n    deeper\n";
        let fenced = crate::doc_fence::fence_indented_code(list);
        if fenced.contains("```") {
            return Err("a list continuation became a code fence");
        }
        let src = "\
module Ipe.Demo exposing (foo)

{-| Adds one.

- item one
  wrapped
    deeper
-}
foo : Int -> Int
foo n = n + 1
";
        assert_eq!(doc_examples("Ipe.Demo", src), Vec::new());
        Ok(())
    }

    /// Every code block a doc page renders is a block the checker judges:
    /// the renderer's `<pre>` count equals the scan's block count.
    #[test]
    fn every_rendered_doc_code_block_is_judged() {
        let comment = "\
Intro.

```ipe
foo 1
```

    bar 2

- item
    continued

```ipe ipe:skip needs a server
serve app
```
";
        let rendered = render_comment_html(comment)
            .matches("<pre class=\"doc-code\">")
            .count();
        let scanned = crate::doc_fence::scan(comment, crate::doc_fence::Page::Doc).len();
        assert_eq!((rendered, scanned), (3, 3));
    }

    /// An unlisted failure and a listed key that now passes are both red; a
    /// listed failure is not.
    #[test]
    fn the_rot_ledger_reconciles_both_ways() {
        let failures = vec![
            ("Ipe.A:3".to_owned(), "does not type-check".to_owned()),
            ("Ipe.A:9".to_owned(), "does not type-check".to_owned()),
        ];
        let ledger = rot_ledger("# header\n\nIpe.A:3\nIpe.B:4\n");
        assert_eq!(
            reconcile_rot(&failures, &ledger, ExampleTier::Compile),
            vec![
                "Ipe.A:9: does not type-check".to_owned(),
                "Ipe.B:4: no longer fails; remove it from doc_examples_rot.txt".to_owned(),
            ]
        );
    }

    /// A run-tier failure is judged against the run ledger, never the
    /// compile ledger; without the run tier the run ledger is not judged, so
    /// its listed keys are not reported as passing.
    #[test]
    fn the_run_ledger_is_judged_only_when_the_run_tier_ran() {
        let mut run = ExampleRun {
            total: 2,
            elsewhere: BTreeSet::new(),
            ran: true,
            failures: vec![],
            run_failures: vec![("Ipe.A:3".to_owned(), "exited non-zero".to_owned())],
        };
        let compile_rot = "# header\n";
        assert_eq!(
            ledger_problems(&run, compile_rot, "# header\n"),
            vec!["Ipe.A:3: exited non-zero".to_owned()]
        );
        assert_eq!(
            ledger_problems(&run, "Ipe.A:3\n", "# header\n"),
            vec![
                "Ipe.A:3: no longer fails; remove it from doc_examples_rot.txt".to_owned(),
                "Ipe.A:3: exited non-zero".to_owned(),
            ],
            "the compile ledger does not excuse a run failure"
        );
        assert!(ledger_problems(&run, compile_rot, "Ipe.A:3\n").is_empty());
        run.run_failures.clear();
        assert_eq!(
            ledger_problems(&run, compile_rot, "Ipe.A:3\n"),
            vec!["Ipe.A:3: no longer fails; remove it from doc_examples_run_rot.txt".to_owned()]
        );
        run.ran = false;
        assert!(ledger_problems(&run, compile_rot, "Ipe.A:3\n").is_empty());
    }

    /// The slices partition the stdlib's blocks: each block is judged by
    /// exactly one slice, and the runnable blocks are dealt evenly.
    #[test]
    fn the_example_slices_partition_every_block() -> Result<(), String> {
        let blocks: Vec<DocExample> = stdlib_example_sources()
            .into_iter()
            .flat_map(|(module, src)| doc_examples(module, src))
            .collect();
        let slices: Vec<ExampleShard> = ExampleShard::slices().collect();
        let mut runnable_per_slice = vec![0usize; slices.len()];
        let mut deal = ExampleDeal::default();
        for block in &blocks {
            let ordinal = deal.ordinal(&block.verdict);
            if !ExampleShard::Whole.owns(ordinal) {
                return Err(format!("{} is outside the whole gate", block.key));
            }
            let owners: Vec<usize> = (0..slices.len())
                .filter(|&i| slices.get(i).is_some_and(|slice| slice.owns(ordinal)))
                .collect();
            let [owner] = owners.as_slice() else {
                return Err(format!("{} is judged by slices {owners:?}", block.key));
            };
            if block.verdict.is_runnable() {
                let count = runnable_per_slice
                    .get_mut(*owner)
                    .ok_or("a slice index is out of range")?;
                *count += 1;
            }
        }
        let most = runnable_per_slice.iter().max().copied().unwrap_or_default();
        let least = runnable_per_slice.iter().min().copied().unwrap_or_default();
        if most.saturating_sub(least) > 1 {
            return Err(format!("uneven run-tier deal {runnable_per_slice:?}"));
        }
        Ok(())
    }

    /// A slice reconciles only its own ledger lines: a line naming a block
    /// another slice judges is not reported, while a failure, and a line
    /// naming no block at all, still are.
    #[test]
    fn a_slice_judges_only_its_own_ledger_lines() {
        let run = ExampleRun {
            total: 1,
            elsewhere: BTreeSet::from(["Ipe.B:4".to_owned()]),
            ran: true,
            failures: vec![],
            run_failures: vec![("Ipe.C:5".to_owned(), "exited non-zero".to_owned())],
        };
        assert!(ledger_problems(&run, "Ipe.B:4\n", "Ipe.B:4\nIpe.C:5\n").is_empty());
        assert_eq!(
            ledger_problems(&run, "", "Ipe.Gone:9\nIpe.C:5\n"),
            vec!["Ipe.Gone:9: no longer fails; remove it from doc_examples_run_rot.txt".to_owned()],
            "a line naming no block is every slice's"
        );
        assert_eq!(
            ledger_problems(&run, "", "Ipe.B:4\n"),
            vec!["Ipe.C:5: exited non-zero".to_owned()],
            "another slice's line never excuses this slice's failure"
        );
    }

    /// The `doc-examples-run` CI matrix lists exactly
    /// [`example_shard::SPELLINGS`], so every slice runs and no job is refused.
    #[test]
    fn the_ci_matrix_runs_every_example_slice() -> Result<(), String> {
        let workflow = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/ci.yml");
        let text = std::fs::read_to_string(&workflow).map_err(|e| e.to_string())?;
        let job = text
            .split("\n  doc-examples-run:\n")
            .nth(1)
            .ok_or("ci.yml has no doc-examples-run job")?;
        let job = job.split("\n  # ").next().unwrap_or(job);
        let shards: Vec<&str> = job
            .lines()
            .filter_map(|l| l.trim().strip_prefix("shard: ["))
            .filter_map(|l| l.strip_suffix(']'))
            .flat_map(|l| l.split(", "))
            .collect();
        if shards != example_shard::SPELLINGS {
            return Err(format!(
                "doc-examples-run matrix {shards:?}, expected {:?}",
                example_shard::SPELLINGS
            ));
        }
        if !job.contains(&format!(
            "{}: ${{{{ matrix.shard }}}}",
            example_shard::SHARD_VAR
        )) {
            return Err("doc-examples-run does not hand its shard to the gate".to_owned());
        }
        Ok(())
    }

    /// Every key of `ledger` names a stdlib module and a source line, once.
    fn ledger_keys_name_stdlib_lines(ledger: &str) -> Result<(), &'static str> {
        let sources = stdlib_example_sources();
        let keys: Vec<&str> = ledger
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        for key in &keys {
            let (module, line) = key.rsplit_once(':').ok_or("a key lacks `:`")?;
            let src = sources.get(module).ok_or("a key names no stdlib module")?;
            let line: usize = line.parse().map_err(|_| "a key's line is not a number")?;
            if line == 0 || line > src.lines().count() {
                return Err("a key's line is outside its module");
            }
        }
        if rot_ledger(ledger).len() != keys.len() {
            return Err("a ledger key is listed twice");
        }
        Ok(())
    }

    /// Every compile-ledger key names a stdlib module and a source line, once.
    #[test]
    fn the_rot_ledger_keys_name_stdlib_lines() -> Result<(), &'static str> {
        ledger_keys_name_stdlib_lines(DOC_EXAMPLES_ROT)
    }

    /// Every run-ledger key names a stdlib module and a source line, once.
    #[test]
    fn the_run_rot_ledger_keys_name_stdlib_lines() -> Result<(), &'static str> {
        ledger_keys_name_stdlib_lines(DOC_EXAMPLES_RUN_ROT)
    }

    /// `header` then every key of `failures`, sorted, written to `file`.
    fn dump_ledger(
        header: &str,
        failures: &[(String, String)],
        file: &str,
    ) -> Result<(), &'static str> {
        let header = header.lines().take_while(|l| l.starts_with('#'));
        let keys: BTreeSet<&str> = failures.iter().map(|(key, _)| key.as_str()).collect();
        let mut out = String::new();
        for line in header.chain(keys) {
            out.push_str(line);
            out.push('\n');
        }
        std::fs::write(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(file),
            out,
        )
        .map_err(|_| "could not write the ledger")
    }

    /// Regenerates `doc_examples_rot.txt` from the current stdlib: its comment
    /// header, then every block missing its compile verdict, sorted.
    #[test]
    #[ignore = "writes doc_examples_rot.txt; run by hand after a stdlib doc edit"]
    fn dump_doc_examples_rot() -> Result<(), &'static str> {
        let run = run_stdlib_examples(ExampleShard::Whole)
            .map_err(|_| "a doc example could not be judged")?;
        dump_ledger(
            DOC_EXAMPLES_ROT,
            &run.failures,
            ExampleTier::Compile.ledger_file(),
        )
    }

    /// Regenerates `doc_examples_run_rot.txt`: its comment header, then every
    /// block whose runnable program did not build and exit cleanly, sorted.
    /// Refuses to run without `IPE_E2E=1`, which would empty the ledger.
    #[test]
    #[ignore = "writes doc_examples_run_rot.txt; run by hand with IPE_E2E=1"]
    fn dump_doc_examples_run_rot() -> Result<(), &'static str> {
        let run = run_stdlib_examples(ExampleShard::Whole)
            .map_err(|_| "a doc example could not be judged")?;
        if !run.ran {
            return Err("the run tier needs IPE_E2E=1");
        }
        dump_ledger(
            DOC_EXAMPLES_RUN_ROT,
            &run.run_failures,
            ExampleTier::Run.ledger_file(),
        )
    }

    /// The HTML command page renders the same command metadata as
    /// `ipe <command>`'s help: the two are projected from the one `COMMANDS`
    /// table in `help.rs`, so a page can never advertise a flag or argument the
    /// terminal help omits.
    #[test]
    fn html_command_page_mirrors_command_help_ssot() {
        let verb = crate::verb::Verb::DEV_BUILD;
        let command = verb.help_key();
        let markdown = crate::help::command_doc_markdown(command).expect("dev build has help");
        let entry = crate::doc_bundle::DocEntry {
            kind: crate::doc_bundle::DocKind::Cli,
            key: command.to_owned(),
            title: crate::style::TerminalLine::sanitize(
                crate::help::command_summary(command).unwrap(),
            ),
            body: crate::style::TerminalSafe::sanitize(&markdown),
            order: None,
        };
        let html = render_entry_page(
            crate::doc_bundle::DocKind::Cli,
            &entry,
            &PageChrome::default(),
        );

        // Every option flag and its description from the SSOT appears on the page.
        let mut seen = false;
        for spec in crate::help::all_command_specs() {
            if spec.name != verb.name() {
                continue;
            }
            seen = true;
            for opt in &spec.options {
                assert!(
                    html.contains(&html::escape(opt.flag)),
                    "HTML command page omits flag {} from the help SSOT",
                    opt.flag
                );
            }
        }
        assert!(seen, "no command spec is named {verb}");
        // The synopsis and the Arguments/Options headings are present.
        assert!(html.contains("ipe dev build"), "synopsis present: {html}");
        assert!(html.contains("Arguments"), "arguments section present");
        assert!(html.contains("Options"), "options section present");
        // No raw Markdown leaks through the renderer.
        assert!(!html.contains("## "), "no raw ATX heading survives");
    }

    /// `ipe doc serve` and `ipe doc --write-format html` are two views over one
    /// site model: the HTML each surface produces is byte-identical, so a fix to
    /// the engine fixes both at once.
    #[test]
    fn serve_html_matches_write_format_html_byte_for_byte() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle builds");
        let (_json, _md, split_html) = render_site_split(&docs, &bundle, WriteFormat::Html);
        let serve_html = render_site_for_serve(&docs, &bundle);
        assert_eq!(
            split_html, serve_html,
            "serve and write-format html must produce an identical site map"
        );
    }

    /// Every file of the served site is reachable: its key is a served name
    /// that parses back to itself.
    #[test]
    fn every_site_file_is_a_served_name() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle builds");
        for key in render_site_for_serve(&docs, &bundle).keys() {
            let request = format!("/{key}");
            assert_eq!(
                ServedName::parse(&request).as_ref().map(ServedName::as_str),
                Some(key.as_str()),
                "{key:?} is not reachable through the serve loop"
            );
        }
    }

    #[test]
    fn served_name_refusal_answers_like_an_absent_name() {
        let mut pages = BTreeMap::new();
        pages.insert("index.html".to_owned(), "home".to_owned());
        pages.insert("x".to_owned(), "x".to_owned());
        pages.insert("a/b".to_owned(), "ab".to_owned());
        let site = doc_site(&pages);
        let reply = |path: &str| {
            let r =
                crate::loopback_http::Site::respond(&site, crate::loopback_http::Method::Get, path);
            (r.status, r.content_type, r.body.to_vec())
        };
        let absent = reply("/absent.html");
        assert_eq!(absent.0, Status::NotFound);
        for refused in [
            "/../x",
            "/%2e%2e/x",
            "/a//b",
            "/a\\b",
            "/\0",
            "/a%00",
            "//x",
        ] {
            assert_eq!(reply(refused), absent, "{refused:?}");
        }
        assert_eq!(reply("/").2, b"home".to_vec());
        assert_eq!(reply("/a/b").2, b"ab".to_vec());
    }

    #[test]
    fn http_response_has_length_and_close() {
        let r = http_response(
            preview_headers(),
            Status::Ok,
            "text/html; charset=utf-8",
            "hi",
        );
        assert!(r.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(r.contains("Content-Length: 2\r\n"));
        assert!(r.contains("Connection: close\r\n"));
        assert!(r.ends_with("\r\n\r\nhi"));
    }

    /// The text of every script element on `page`.
    fn inline_script_texts(page: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut rest = page;
        while let Some((_, after_open)) = rest.split_once("<script") {
            let Some((_, after_tag)) = after_open.split_once('>') else {
                break;
            };
            let Some((text, after_close)) = after_tag.split_once("</script>") else {
                break;
            };
            out.push(text);
            rest = after_close;
        }
        out
    }

    /// The `script-src` sources of a policy.
    fn csp_script_sources(csp: &str) -> BTreeSet<String> {
        csp.split("; ")
            .find_map(|directive| directive.strip_prefix("script-src "))
            .map(|sources| sources.split(' ').map(str::to_owned).collect())
            .unwrap_or_default()
    }

    /// Whether every script `page` carries is one the policy names.
    fn policy_covers(page: &str) -> bool {
        let named = csp_script_sources(&preview_headers().csp);
        inline_script_texts(page)
            .iter()
            .all(|text| named.contains(&script_hash(text)))
    }

    #[test]
    fn every_preview_response_carries_the_security_headers() {
        let headers = preview_headers();
        let responses = [
            http_response(headers, Status::Ok, content_type("index.html"), "<p>hi</p>"),
            http_response(headers, Status::Ok, content_type("style.css"), "body{}"),
            http_response(headers, Status::Ok, content_type("x.js"), "1"),
            http_response(headers, Status::Ok, content_type("M.md"), "# M"),
            http_response(headers, Status::Ok, content_type("notes.txt"), "plain"),
            http_response(
                headers,
                Status::NotFound,
                "text/plain; charset=utf-8",
                "not found\n",
            ),
        ];
        let expected = [
            format!("Content-Security-Policy: {}\r\n", headers.csp),
            "X-Content-Type-Options: nosniff\r\n".to_owned(),
            "Referrer-Policy: no-referrer\r\n".to_owned(),
            "Cross-Origin-Resource-Policy: same-origin\r\n".to_owned(),
            "X-Frame-Options: DENY\r\n".to_owned(),
        ];
        for response in &responses {
            let (head, _) = response.split_once("\r\n\r\n").expect("head and body");
            for header in &expected {
                assert_eq!(
                    head.matches(header.as_str()).count(),
                    1,
                    "{header:?} exactly once in {head:?}"
                );
            }
        }
        assert!(
            headers
                .csp
                .starts_with("default-src 'none'; script-src 'sha256-"),
            "the policy admits scripts by hash only: {}",
            headers.csp
        );
        assert!(
            csp_script_sources(&headers.csp)
                .iter()
                .all(|source| source.starts_with("'sha256-")),
            "every script source is a hash: {}",
            headers.csp
        );
    }

    #[test]
    fn the_policy_names_exactly_the_scripts_a_page_carries() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle builds");
        let site = render_site_for_serve(&docs, &bundle);
        let named = csp_script_sources(&preview_headers().csp);
        assert_eq!(named.len(), PREVIEW_SCRIPTS.len(), "one hash per script");

        let mut carried = BTreeSet::new();
        let mut pages = 0;
        for (name, page) in &site {
            if !Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("html"))
            {
                continue;
            }
            pages += 1;
            let texts = inline_script_texts(page);
            assert!(
                texts.len() >= 2,
                "{name} carries the search and nav scripts"
            );
            assert!(
                policy_covers(page),
                "{name} carries only policy-named scripts"
            );
            carried.extend(texts.iter().map(|text| script_hash(text)));
        }
        assert!(pages > 1, "the site has pages");
        assert_eq!(
            carried, named,
            "the policy names exactly the carried scripts"
        );

        let index = site.get("index.html").expect("the index page");
        assert!(policy_covers(index), "the index page passes the check");
        let tampered = format!("{index}<script>1</script>");
        assert!(
            !policy_covers(&tampered),
            "a script the policy does not name fails the check"
        );
    }

    /// The search index is one file: no page carries index data inline, and
    /// every page's search script is the same constant text.
    #[test]
    fn no_page_inlines_the_index() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle builds");
        let site = render_site_for_serve(&docs, &bundle);
        assert!(site.contains_key(SEARCH_INDEX_FILE), "the one index file");
        for (name, page) in &site {
            if name == SEARCH_INDEX_FILE {
                continue;
            }
            assert!(!page.contains("ipe-doc-index"), "{name} inlines an index");
            assert!(
                !page.contains("type=\"application/json\""),
                "{name} carries inline data"
            );
        }
        assert!(
            SEARCH_SCRIPT_BODY.contains(&format!("'{SEARCH_INDEX_FILE}'")),
            "the script fetches the file the site writes"
        );
        let search = build_search_script("../");
        assert_eq!(inline_script_texts(&search), [SEARCH_SCRIPT_BODY]);
        assert!(policy_covers(&search), "the policy names the search script");
        assert!(search.contains("data-base=\"../\""), "{search}");
    }

    /// Project modules and their entries are searchable, each landing on its
    /// own page anchor, and the header links to them.
    #[test]
    fn the_index_and_header_carry_project_symbols() {
        let docs = one_module_docs(color_module());
        let bundle = crate::doc_bundle::DocBundle::empty();
        let parsed: serde_json::Value =
            serde_json::from_str(&site_index_json(&docs, &bundle)).expect("valid JSON");
        let rows: Vec<(&str, &str)> = parsed
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|row| Some((row.get("key")?.as_str()?, row.get("href")?.as_str()?)))
            .collect();
        for row in [
            ("M", "M.html"),
            ("M.Color", "M.html#Color"),
            ("M.paint", "M.html#paint"),
        ] {
            assert!(rows.contains(&row), "{row:?} in {rows:?}");
        }

        let chrome = page_chrome(&docs, "");
        let landing = render_html_index(&docs, &bundle, &chrome);
        assert!(
            landing.contains("href=\"module/index.html#project\""),
            "{landing}"
        );
        let reference = render_reference_index(&docs, &chrome);
        assert!(reference.contains("id=\"project\""), "{reference}");
    }

    /// A module name that is not a module path names no page: it is refused
    /// before the site directory is touched.
    #[test]
    fn a_module_name_holding_a_separator_is_refused() {
        for name in ["../escape", "A/B", "A\\B", "A..B", ""] {
            let mut module = color_module();
            module.name = name.to_owned();
            assert!(
                matches!(
                    check_module_pages(&one_module_docs(module)),
                    Err(CliError::OutputRefused(
                        crate::output_dir::OutputRefusal::UnsafeComponent(_)
                    ))
                ),
                "{name:?}"
            );
        }
        assert!(check_module_pages(&one_module_docs(color_module())).is_ok());
    }

    /// The policy admits a fetch from the preview's own origin and no other.
    #[test]
    fn the_policy_connects_to_self_only() {
        let csp = &preview_headers().csp;
        let connect: Vec<&str> = csp
            .split("; ")
            .filter(|directive| directive.starts_with("connect-src"))
            .collect();
        assert_eq!(connect, ["connect-src 'self'"], "{csp}");
    }

    #[test]
    fn meta_csp_equals_the_header_csp_without_frame_ancestors() {
        let headers = preview_headers();
        let meta = headers.meta_csp();
        assert!(!meta.contains("frame-ancestors"), "header-only: {meta}");
        assert_eq!(format!("{meta}{FRAME_ANCESTORS_DIRECTIVE}"), headers.csp);
        let page = html_page("t", "style.css", "", "<p>b</p>");
        assert!(
            page.contains(&format!(
                "<meta http-equiv=\"Content-Security-Policy\" content=\"{meta}\">\n"
            )),
            "the written page carries the policy: {page}"
        );
    }

    // ── Per-format subfolder layout ────────────────────────────────────────

    #[test]
    fn render_site_split_writes_three_separate_maps() {
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![local_module("App"), stdlib_module("Ipe.List")],
            disclosure: None,
        };
        let bundle = crate::doc_bundle::DocBundle::empty();
        let (json, markdown, html) = render_site_split(&docs, &bundle, WriteFormat::All);
        assert!(json.contains_key("docs.json"), "json map has docs.json");
        assert!(
            markdown.contains_key("index.md"),
            "markdown map has index.md"
        );
        assert!(
            markdown.contains_key("App.md"),
            "markdown map has module page"
        );
        assert!(
            markdown.contains_key("Ipe-List.md"),
            "markdown map has stdlib page"
        );
        assert!(html.contains_key("index.html"), "html map has index.html");
        assert!(html.contains_key("style.css"), "html map has stylesheet");
        assert!(html.contains_key("App.html"), "html map has module page");
        // Per-kind index pages are included in the html map.
        assert!(
            html.contains_key("module/index.html"),
            "html map has reference index: {html:?}"
        );
        assert!(
            html.contains_key("diagnostic/index.html"),
            "html map has diagnostics index: {html:?}"
        );
        assert!(
            html.contains_key("cli/index.html"),
            "html map has cli index: {html:?}"
        );
    }

    #[test]
    fn render_site_split_json_only_omits_markdown_and_html() {
        let docs = one_module_docs(local_module("App"));
        let bundle = crate::doc_bundle::DocBundle::empty();
        let (json, markdown, html) = render_site_split(&docs, &bundle, WriteFormat::Json);
        assert!(json.contains_key("docs.json"));
        assert!(markdown.is_empty(), "no markdown for Json format");
        assert!(html.is_empty(), "no html for Json format");
    }

    #[test]
    fn render_site_split_markdown_only_omits_html() {
        let docs = one_module_docs(local_module("App"));
        let bundle = crate::doc_bundle::DocBundle::empty();
        let (json, markdown, html) = render_site_split(&docs, &bundle, WriteFormat::Markdown);
        assert!(json.contains_key("docs.json"));
        assert!(!markdown.is_empty());
        assert!(html.is_empty());
    }

    #[test]
    fn write_format_dir_creates_subfolder_and_writes_files() {
        use std::fs;
        let tmp = ipe_test_temp::temp_root().join(format!("ipe-doc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let mut files = BTreeMap::new();
        files.insert("docs.json".to_owned(), "{\"v\":1}".to_owned());
        let site = crate::output_dir::OwnedDir::claim(&tmp).expect("claim site");
        write_format_dir(&site, "json", &files).expect("write_format_dir");
        let written = tmp.join("json").join("docs.json");
        assert!(written.exists(), "docs.json written under json/");
        let _ = fs::remove_dir_all(&tmp);
    }

    /// A doc site planted with a symlinked directory or file is refused.
    ///
    /// The link targets survive byte-for-byte.
    #[cfg(unix)]
    #[test]
    fn write_format_dir_refuses_planted_symlinks() {
        use std::fs;
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-doc-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let victim = tmp.join("victim");
        fs::create_dir_all(&victim).expect("victim dir");
        fs::write(victim.join("docs.json"), "keep").expect("victim file");
        let site = crate::output_dir::OwnedDir::claim(&tmp.join("site")).expect("claim site");
        std::os::unix::fs::symlink(&victim, tmp.join("site").join("json")).expect("dir link");
        fs::create_dir_all(tmp.join("site").join("html")).expect("html dir");
        std::os::unix::fs::symlink(victim.join("docs.json"), tmp.join("site/html/index.html"))
            .expect("file link");

        let mut files = BTreeMap::new();
        files.insert("docs.json".to_owned(), "evil".to_owned());
        let dir_link = write_format_dir(&site, "json", &files);
        assert!(
            matches!(dir_link, Err(CliError::OutputRefused(_))),
            "a symlinked json/ must be refused, got {dir_link:?}"
        );
        let mut html = BTreeMap::new();
        html.insert("index.html".to_owned(), "evil".to_owned());
        let file_link = write_format_dir(&site, "html", &html);
        assert!(
            matches!(file_link, Err(CliError::OutputRefused(_))),
            "a symlinked page must be refused, got {file_link:?}"
        );
        assert_eq!(
            fs::read_to_string(victim.join("docs.json")).ok().as_deref(),
            Some("keep")
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    /// The inputs a successful project documentation build reports for `path`.
    fn tree(path: &Path) -> DocInputs {
        DocInputs::Tree(
            crate::api_surface::read_tree(path)
                .expect("read module tree")
                .root,
        )
    }

    /// A site inside the module tree a documentation build read is refused.
    ///
    /// A manifest-less flat package is its own tree, so any site inside it is
    /// turned away; the same site beside a `src/` tree is claimed.
    #[test]
    fn claim_site_refuses_an_out_inside_the_read_module_tree() {
        use std::fs;
        let tmp = ipe_test_temp::temp_root().join(format!("ipe-doc-tree-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let flat = tmp.join("flat");
        fs::create_dir_all(&flat).expect("flat dir");
        fs::write(flat.join("Main.ipe"), "module Main exposing (..)\n").expect("module");

        let inputs = tree(&flat);
        assert!(
            matches!(&inputs, DocInputs::Tree(t) if t == &flat),
            "a flat package's tree is the package itself, got {inputs:?}"
        );
        let inside = claim_site(&flat, &inputs, &flat.join("doc"));
        assert!(
            matches!(
                inside,
                Err(CliError::OutputRefused(
                    crate::output_dir::OutputRefusal::InsideSources { .. }
                ))
            ),
            "a site inside the read module tree must be refused, got {inside:?}"
        );
        let hint = inside
            .as_ref()
            .err()
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            hint.contains("--out <dir>"),
            "the refusal names the way out, got {hint:?}"
        );
        assert!(!flat.join("doc").exists(), "nothing created on refusal");
        let nested = claim_site(&flat, &inputs, &flat.join("sub").join("doc"));
        assert!(
            matches!(nested, Err(CliError::OutputRefused(_))),
            "a deeper site inside the tree is refused too, got {nested:?}"
        );

        let pkg = tmp.join("pkg");
        fs::create_dir_all(pkg.join("src")).expect("src dir");
        fs::write(
            pkg.join("src").join("Main.ipe"),
            "module Main exposing (..)\n",
        )
        .expect("module");
        let beside = claim_site(&pkg, &tree(&pkg), &pkg.join("doc"));
        assert!(
            beside.is_ok(),
            "a site beside `src/` is claimed, got {beside:?}"
        );
        let in_src = claim_site(&pkg, &tree(&pkg), &pkg.join("src").join("doc"));
        assert!(
            matches!(in_src, Err(CliError::OutputRefused(_))),
            "a site inside `src/` is refused, got {in_src:?}"
        );
        assert_eq!(
            fs::read_to_string(flat.join("Main.ipe")).ok().as_deref(),
            Some("module Main exposing (..)\n")
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    /// A doc site overlapping the documented package is refused before any write.
    ///
    /// The package directory, a directory holding it, and a lone entry's own
    /// directory are each turned away; a site inside the package is claimed.
    #[test]
    fn claim_site_refuses_an_out_overlapping_the_package() {
        use std::fs;
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-doc-overlap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let pkg = tmp.join("pkg");
        fs::create_dir_all(pkg.join("src")).expect("src dir");
        fs::write(
            pkg.join("src").join("Main.ipe"),
            "module Main exposing (..)\n",
        )
        .expect("module");
        fs::write(pkg.join("keep.txt"), "keep").expect("user file");

        for out in [pkg.clone(), tmp.clone()] {
            let site = claim_site(&pkg, &tree(&pkg), &out);
            assert!(
                matches!(site, Err(CliError::OutputRefused(_))),
                "an out holding the package must be refused, got {site:?}"
            );
        }
        let lone = tmp.join("lone");
        fs::create_dir_all(&lone).expect("lone dir");
        let inside = claim_site(&lone.join("Main.ipe"), &DocInputs::StdlibOnly, &lone);
        assert!(
            matches!(inside, Err(CliError::OutputRefused(_))),
            "the entry's own directory must be refused, got {inside:?}"
        );
        assert_eq!(
            fs::read_to_string(pkg.join("keep.txt")).ok().as_deref(),
            Some("keep")
        );
        assert!(
            claim_site(&pkg, &tree(&pkg), &pkg.join("doc")).is_ok(),
            "a site inside the package is claimed"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    /// The output claim of an input with no manifest of its own reads no
    /// `package.ipe` above it: an unparsable one in the parent changes nothing.
    #[test]
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn claim_site_never_reads_a_parent_manifest() {
        use std::fs;
        let tmp = ipe_test_temp::temp_root().join(format!("ipe-doc-parent-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let inner = tmp.join("inner");
        fs::create_dir_all(&inner).expect("inner dir");
        fs::write(
            tmp.join(crate::package_manifest::PACKAGE_IPE),
            "not a manifest (",
        )
        .expect("unparsable parent manifest");

        let site = claim_site(&inner, &DocInputs::StdlibOnly, &tmp.join("site"));
        assert!(
            site.is_ok(),
            "the parent manifest must be ignored: {site:?}"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    // ── Stdlib docs without a project ─────────────────────────────────────

    #[test]
    fn build_stdlib_only_docs_contains_known_modules() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let names: Vec<&str> = docs.modules.iter().map(|m| m.name.as_str()).collect();
        assert!(names.contains(&"Ipe.List"), "Ipe.List in stdlib: {names:?}");
        assert!(
            names.contains(&"Ipe.String"),
            "Ipe.String in stdlib: {names:?}"
        );
        assert!(!docs.modules.is_empty(), "at least one module");
    }

    #[test]
    fn build_stdlib_only_docs_all_modules_are_stdlib_kind() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        for m in &docs.modules {
            assert_eq!(
                m.kind,
                ModuleKind::Stdlib,
                "{} should be Stdlib kind",
                m.name
            );
        }
    }

    // ── Fallback is reserved for an empty tree, never a broken project ────────

    #[test]
    fn build_docs_or_stdlib_falls_back_on_empty_dir() {
        use std::fs;
        let tmp = ipe_test_temp::temp_root().join(format!("ipe-doc-empty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create empty dir");

        let (docs, inputs) =
            build_docs_or_stdlib(&tmp).expect("empty dir falls back to stdlib-only");
        assert!(
            matches!(inputs, DocInputs::StdlibOnly),
            "no project tree was read"
        );
        assert!(
            docs.modules.iter().all(|m| m.kind == ModuleKind::Stdlib),
            "empty-dir fallback yields stdlib-only modules"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn build_docs_or_stdlib_propagates_a_broken_project() {
        use std::fs;
        let tmp = ipe_test_temp::temp_root().join(format!("ipe-doc-broken-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create project dir");
        // A syntactically broken module: a real project that must NOT collapse to
        // a plausible stdlib-only site.
        fs::write(tmp.join("Main.ipe"), "module Main exposing (..)\n\nx =\n")
            .expect("write broken module");

        let result = build_docs_or_stdlib(&tmp);
        assert!(
            result.is_err(),
            "a broken project surfaces its build error rather than falling back"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    /// An unreadable `src/` is a real I/O refusal, not a symlink cycle and not
    /// an empty-tree fallback — `ipe doc` must relay it as such.
    #[cfg(unix)]
    #[test]
    fn build_docs_or_stdlib_propagates_io_error_for_unreadable_src() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-doc-unreadable-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("src");
        fs::create_dir_all(&src).expect("create src/");

        fs::set_permissions(&src, fs::Permissions::from_mode(0o000))
            .expect("chmod src/ unreadable");

        let result = build_docs_or_stdlib(&tmp);

        // Restore before any cleanup/assert: remove_dir_all must descend into src/.
        fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).expect("restore perms");

        let Err(err) = result else {
            // Running privileged (e.g. root), a 0o000 mode never actually blocks
            // the read — there is no refusal to observe on this run.
            let _ = fs::remove_dir_all(&tmp);
            return;
        };
        assert!(
            matches!(
                &err,
                CliError::SourceRefused {
                    path,
                    reason: crate::io_bounded::SourceRefusal::AccessDenied,
                    ..
                } if path == &src
            ),
            "an unreadable src/ must surface as the typed access-denied refusal naming it, got {err:?}"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    // ── Hierarchical namespace tree ────────────────────────────────────────

    #[test]
    fn namespace_tree_nests_children_under_shared_prefix() {
        let names = ["Ipe.Db", "Ipe.Db.Codec", "Ipe.Db.Store", "Ipe.List"];
        let tree = build_namespace_tree(&names);
        // Top level: Ipe (namespace only, has children)
        assert_eq!(tree.len(), 1, "one top-level node: Ipe");
        let ipe = tree.first().expect("one top-level Ipe node");
        assert_eq!(ipe.full_name, "Ipe");
        assert!(!ipe.is_module, "Ipe itself is not a module here");
        // Children of Ipe: Db, List
        let child_names: Vec<&str> = ipe.children.iter().map(|n| n.full_name.as_str()).collect();
        assert!(
            child_names.contains(&"Ipe.Db"),
            "Ipe.Db is a child: {child_names:?}"
        );
        assert!(
            child_names.contains(&"Ipe.List"),
            "Ipe.List is a child: {child_names:?}"
        );
        // Ipe.Db has children Codec and Store
        let db = ipe
            .children
            .iter()
            .find(|n| n.full_name == "Ipe.Db")
            .expect("Ipe.Db node");
        assert!(db.is_module, "Ipe.Db is itself a module");
        let db_children: Vec<&str> = db.children.iter().map(|n| n.full_name.as_str()).collect();
        assert!(
            db_children.contains(&"Ipe.Db.Codec"),
            "Codec nested: {db_children:?}"
        );
        assert!(
            db_children.contains(&"Ipe.Db.Store"),
            "Store nested: {db_children:?}"
        );
    }

    #[test]
    fn markdown_index_indents_submodule_two_spaces_under_parent() {
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![
                stdlib_module("Ipe.Db"),
                stdlib_module("Ipe.Db.Codec"),
                stdlib_module("Ipe.Db.Store"),
                stdlib_module("Ipe.List"),
            ],
            disclosure: None,
        };
        let idx = render_markdown_index(&docs);
        // Ipe.Db.Codec must appear indented under Ipe.Db — two extra spaces.
        // In the tree: Ipe (depth 0) -> Ipe.Db (depth 1) -> Ipe.Db.Codec (depth 2)
        // render_markdown_tree uses depth relative to its call site (0 for roots).
        // Root = Ipe at depth 0 → "- **Ipe**"
        // Ipe.Db at depth 1 → "  - [Ipe.Db](...)"
        // Ipe.Db.Codec at depth 2 → "    - [Ipe.Db.Codec](...)"
        let codec_line = idx
            .lines()
            .find(|l| l.contains("Ipe.Db.Codec"))
            .expect("Ipe.Db.Codec in index");
        let db_line = idx
            .lines()
            .find(|l| {
                l.contains("Ipe.Db)")
                    || (l.contains("Ipe.Db") && !l.contains("Codec") && !l.contains("Store"))
            })
            .expect("Ipe.Db in index");
        // codec_line must have more leading spaces than db_line
        let codec_indent = codec_line.len() - codec_line.trim_start().len();
        let db_indent = db_line.len() - db_line.trim_start().len();
        assert!(
            codec_indent > db_indent,
            "Ipe.Db.Codec is indented more than Ipe.Db: db={db_indent} codec={codec_indent}\n{idx}"
        );
        // The difference should be exactly 2 (one extra depth level)
        assert_eq!(
            codec_indent - db_indent,
            2,
            "exactly 2 extra spaces per depth: {idx}"
        );
    }

    #[test]
    fn reference_index_nests_submodules_in_child_ul() {
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![
                stdlib_module("Ipe.Db"),
                stdlib_module("Ipe.Db.Codec"),
                stdlib_module("Ipe.List"),
            ],
            disclosure: None,
        };
        let chrome = page_chrome(&docs, "../");
        let idx = render_reference_index(&docs, &chrome);
        // Ipe.Db.Codec must appear inside a nested <ul> inside Ipe's <li>
        // The simplest proxy: Ipe.Db.Codec's <a> appears after Ipe.Db's <a>,
        // and there must be a nested <ul> between them.
        let db_pos = idx.find("Ipe-Db.html").expect("Ipe.Db link");
        let codec_pos = idx.find("Ipe-Db-Codec.html").expect("Ipe.Db.Codec link");
        assert!(codec_pos > db_pos, "Codec comes after Db in markup");
        // A <ul> must appear between Db and Codec (nesting).
        let between = &idx[db_pos..codec_pos];
        assert!(
            between.contains("<ul"),
            "nested <ul> between Db and Codec: {between}"
        );
    }

    #[test]
    fn pure_prefix_namespace_renders_as_non_link_header_in_html() {
        // "Ipe" has no module of its own; only Ipe.List and Ipe.String exist.
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![stdlib_module("Ipe.List"), stdlib_module("Ipe.String")],
            disclosure: None,
        };
        let chrome = page_chrome(&docs, "../");
        let idx = render_reference_index(&docs, &chrome);
        // "Ipe" should appear as a span.ns-header, not a link.
        assert!(
            idx.contains("class=\"ns-header\">Ipe<"),
            "Ipe prefix is a non-link header: {idx}"
        );
        assert!(
            !idx.contains("href=\"Ipe.html\""),
            "no link for pure prefix node: {idx}"
        );
    }

    #[test]
    fn markdown_index_renders_pure_prefix_as_bold_non_link() {
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![stdlib_module("Ipe.List"), stdlib_module("Ipe.String")],
            disclosure: None,
        };
        let idx = render_markdown_index(&docs);
        // "Ipe" prefix has no module → bold non-link header.
        assert!(idx.contains("**Ipe**"), "pure prefix is bold: {idx}");
        assert!(!idx.contains("[Ipe]"), "pure prefix is not linked: {idx}");
    }

    // ── Slice-2: HTML site navigation ─────────────────────────────────────

    /// Build a minimal bundle with one entry per generated kind plus curated.
    fn nav_test_bundle() -> crate::doc_bundle::DocBundle {
        use crate::doc_bundle::{BundleSource, DocBundle};
        let modules = vec![BundleSource::titled("Ipe.List", "Ipe.List")];
        let symbols = vec![];
        let diagnostics = vec![BundleSource::with_body(
            "IPE-L0107",
            "IPE-L0107",
            "No functions in record fields.",
        )];
        let cli = vec![BundleSource::with_body(
            "build",
            "build",
            "Compile the project.",
        )];
        // No overlay; the embedded corpus still populates the four curated
        // kinds (construct, idiom, topic, guide).
        DocBundle::build(
            &DocsOverlay::Embedded,
            &modules,
            &symbols,
            &diagnostics,
            &cli,
        )
        .expect("nav_test_bundle")
    }

    #[test]
    fn header_appears_on_landing_module_and_guide_pages() {
        let docs = one_module_docs(local_module("App"));
        let bundle = nav_test_bundle();
        let search = page_chrome(&docs, "");
        let ref_search = page_chrome(&docs, "../");

        // Landing page.
        let landing = render_html_index(&docs, &bundle, &search);
        assert!(
            landing.contains("module/index.html"),
            "landing header has reference link: {landing}"
        );
        assert!(
            landing.contains("diagnostic/index.html"),
            "landing header has diagnostics link: {landing}"
        );
        assert!(
            landing.contains("cli/index.html"),
            "landing header has cli link: {landing}"
        );

        // Module page.
        let anchor = AnchorIndex::build(&docs);
        let module_page =
            render_html_module(docs.modules.first().expect("one module"), &anchor, &search);
        assert!(
            module_page.contains("module/index.html"),
            "module page header has reference link: {module_page}"
        );
        assert!(
            module_page.contains("diagnostic/index.html"),
            "module page header has diagnostics link: {module_page}"
        );

        // Reference index page (one level down, uses ../).
        let ref_page = render_reference_index(&docs, &ref_search);
        assert!(
            ref_page.contains("../module/index.html")
                || ref_page.contains("../diagnostic/index.html"),
            "reference index header present: {ref_page}"
        );
    }

    #[test]
    fn landing_page_lists_curated_kinds_in_teach_order() {
        // The landing page places Guides before Topics, Topics before Idioms, etc.
        // With an empty bundle the landing renders a fallback paragraph.
        // We need entries in curated kinds to verify order.
        use crate::doc_bundle::DocBundle;
        let docs = one_module_docs(local_module("App"));
        let bundle = {
            let mut b = DocBundle::empty();
            b.insert(
                crate::doc_bundle::DocKind::Guide,
                "getting-started".to_owned(),
                "Getting Started".to_owned(),
                "Begin here.",
            )
            .unwrap();
            b.insert(
                crate::doc_bundle::DocKind::Topic,
                "types".to_owned(),
                "Types".to_owned(),
                "Type system overview.",
            )
            .unwrap();
            b
        };
        let search = page_chrome(&docs, "");
        let landing = render_html_index(&docs, &bundle, &search);

        // "Guides" section heading must precede "Topics" section heading.
        let guide_pos = landing.find("Guides").expect("Guides section");
        let topic_pos = landing.find("Topics").expect("Topics section");
        assert!(
            guide_pos < topic_pos,
            "Guides precedes Topics in teach order: {landing}"
        );
    }

    #[test]
    fn landing_respects_front_matter_order_within_kind() {
        // sort_curated_entries puts order=0 before order=1, and both before unordered.
        let first = crate::doc_bundle::DocEntry {
            kind: crate::doc_bundle::DocKind::Guide,
            key: "first".to_owned(),
            title: crate::style::TerminalLine::sanitize("First Guide"),
            body: crate::style::TerminalSafe::sanitize(""),
            order: Some(0),
        };
        let second = crate::doc_bundle::DocEntry {
            kind: crate::doc_bundle::DocKind::Guide,
            key: "second".to_owned(),
            title: crate::style::TerminalLine::sanitize("Second Guide"),
            body: crate::style::TerminalSafe::sanitize(""),
            order: Some(1),
        };
        let unordered = crate::doc_bundle::DocEntry {
            kind: crate::doc_bundle::DocKind::Guide,
            key: "zz-alpha".to_owned(),
            title: crate::style::TerminalLine::sanitize("Alpha"),
            body: crate::style::TerminalSafe::sanitize(""),
            order: None,
        };
        let mut to_sort = vec![&second, &unordered, &first];
        sort_curated_entries(&mut to_sort);
        assert_eq!(
            to_sort.first().map(|e| e.key.as_str()),
            Some("first"),
            "order:0 comes first"
        );
        assert_eq!(
            to_sort.get(1).map(|e| e.key.as_str()),
            Some("second"),
            "order:1 comes second"
        );
        assert_eq!(
            to_sort.last().map(|e| e.key.as_str()),
            Some("zz-alpha"),
            "unordered entry last"
        );
    }

    #[test]
    fn reference_index_is_one_click_from_header() {
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![stdlib_module("Ipe.List")],
            disclosure: None,
        };
        let ref_search = page_chrome(&docs, "../");
        let ref_page = render_reference_index(&docs, &ref_search);

        // The reference page lists the known module with a link.
        assert!(
            ref_page.contains("Ipe.List"),
            "Ipe.List appears in reference index: {ref_page}"
        );
        assert!(
            ref_page.contains("Ipe-List.html"),
            "reference index links to module page: {ref_page}"
        );
    }

    #[test]
    fn diagnostic_index_lists_known_code() {
        let bundle = nav_test_bundle();
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: Vec::new(),
            disclosure: None,
        };
        let ref_search = page_chrome(&docs, "../");
        let page = render_diagnostic_index(&bundle, &ref_search);

        assert!(
            page.contains("IPE-L0107"),
            "known diagnostic appears in index: {page}"
        );
        assert!(
            page.contains("<!DOCTYPE html>"),
            "diagnostics index is a valid HTML page: {page}"
        );
    }

    #[test]
    fn cli_index_lists_known_subcommand() {
        let bundle = nav_test_bundle();
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: Vec::new(),
            disclosure: None,
        };
        let ref_search = page_chrome(&docs, "../");
        let page = render_cli_index(&bundle, &ref_search);

        assert!(
            page.contains("build"),
            "known cli command appears in index: {page}"
        );
        assert!(
            page.contains("<!DOCTYPE html>"),
            "cli index is a valid HTML page: {page}"
        );
    }

    #[test]
    fn search_index_is_valid_json_with_multiple_kinds() {
        let bundle = nav_test_bundle();
        // `nav_test_bundle` carries an `Ipe.List` module; the docs must list it so
        // its search entry survives the has-a-page filter.
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![stdlib_module("Ipe.List")],
            disclosure: None,
        };
        let parsed: serde_json::Value =
            serde_json::from_str(&site_index_json(&docs, &bundle)).expect("valid JSON");
        let kinds: BTreeSet<&str> = parsed
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|row| row.get("kind").and_then(serde_json::Value::as_str))
            .collect();
        for kind in ["module", "diagnostic", "cli"] {
            assert!(kinds.contains(kind), "{kind} in {kinds:?}");
        }
    }

    /// Extract every relative `href="…"` from an HTML page, dropping absolute
    /// URLs, in-page fragments, and mailto/anchor-only links — the set a link
    /// checker must resolve against the generated file map.
    fn extract_relative_hrefs(html: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = html;
        while let Some(pos) = rest.find("href=\"") {
            rest = &rest[pos + 6..];
            let Some(end) = rest.find('"') else { break };
            let raw = &rest[..end];
            rest = &rest[end + 1..];
            // Skip absolute schemes and pure fragments.
            if raw.is_empty()
                || raw.starts_with('#')
                || raw.starts_with("http://")
                || raw.starts_with("https://")
                || raw.starts_with("mailto:")
                // The empty inline favicon names no file.
                || raw == "data:,"
            {
                continue;
            }
            out.push(raw.to_owned());
        }
        out
    }

    /// Resolve a page-relative href against the directory the page lives in,
    /// dropping any `#fragment`, to the flat site-map key it must hit.
    ///
    /// `page_key` is the map key of the page the href appears on (e.g.
    /// `diagnostic/IPE-E0001.html`); its parent directory is the base.
    fn resolve_href(page_key: &str, href: &str) -> String {
        let target = href.split('#').next().unwrap_or(href);
        let dir = page_key.rsplit_once('/').map_or("", |(d, _)| d);
        let mut parts: Vec<&str> = Vec::new();
        if !dir.is_empty() {
            parts.extend(dir.split('/'));
        }
        for seg in target.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        parts.join("/")
    }

    /// The link-integrity regression gate (issue #1874, item 9): every relative
    /// href on every generated page must resolve to a generated file. This is
    /// what would have caught the pervasive dead links, and prevents a
    /// href-scheme / output-path drift from recurring.
    #[test]
    fn every_generated_href_resolves_to_a_generated_file() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle");
        let site = render_site_for_serve(&docs, &bundle);

        let mut missing: Vec<String> = Vec::new();
        for (page_key, html) in &site {
            if !std::path::Path::new(page_key)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("html"))
            {
                continue;
            }
            for href in extract_relative_hrefs(html) {
                let resolved = resolve_href(page_key, &href);
                if resolved.is_empty() || site.contains_key(&resolved) {
                    continue;
                }
                missing.push(format!("{page_key} -> {href} (resolved {resolved})"));
            }
        }
        // The search index's hrefs are relative to the site root.
        let index = site.get(SEARCH_INDEX_FILE).expect("the search index");
        let rows: serde_json::Value = serde_json::from_str(index).expect("valid JSON");
        let hrefs: Vec<&str> = rows
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|row| row.get("href").and_then(serde_json::Value::as_str))
            .collect();
        assert!(!hrefs.is_empty(), "the index lists entries");
        for href in hrefs {
            let file = href.split('#').next().unwrap_or(href);
            if !site.contains_key(file) {
                missing.push(format!("{SEARCH_INDEX_FILE} -> {href}"));
            }
        }
        assert!(
            missing.is_empty(),
            "every generated href must resolve to a generated file; {} dead link(s):\n{}",
            missing.len(),
            missing.join("\n"),
        );
    }

    /// Every `#fragment` a curated page links to names a heading on its target.
    #[test]
    fn every_curated_anchor_names_a_heading() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle");
        let pages = render_entry_pages(&bundle, &page_chrome(&docs, "../"));
        let anchors = site_anchors(&pages);
        let mut missing = Vec::new();
        for (page_key, html) in &pages {
            let hrefs = html
                .split("<a href=\"")
                .skip(1)
                .filter_map(|rest| rest.split_once('"').map(|(href, _)| href));
            for href in hrefs {
                if matches!(
                    link_fate(page_key, href, &anchors),
                    LinkFate::MissingAnchor { .. }
                ) {
                    missing.push(format!("{page_key} -> {href}"));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "dangling anchors:\n{}",
            missing.join("\n")
        );
    }

    /// Every link on a curated page reaches a generated page or an absolute URL.
    #[test]
    fn no_curated_page_has_a_dead_link() {
        use crate::doc_bundle::OVERLAY_KINDS;
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle");
        let site = render_site_for_serve(&docs, &bundle);

        let mut dead = Vec::new();
        for (dir, kind) in OVERLAY_KINDS {
            assert!(
                bundle.entries_for_kind(kind).next().is_some(),
                "docs/{dir} has pages"
            );
            for entry in bundle.entries_for_kind(kind) {
                let key = entry_page_key(kind, &entry.key).expect("a curated page");
                let html = site.get(&key).expect("the page is generated");
                for rest in html.split("<span class=\"dead-link\">").skip(1) {
                    let text = rest.split("</span>").next().unwrap_or(rest);
                    dead.push(format!("{key}: {text}"));
                }
            }
        }
        assert!(dead.is_empty(), "dead links:\n{}", dead.join("\n"));
    }

    #[test]
    fn a_link_the_site_cannot_honour_is_rewritten_or_dropped() {
        let site: BTreeMap<String, String> = [
            ("guide/a.html", "<h2 id=\"top\">Top</h2>"),
            ("guide/b.html", "<h2 id=\"here\">Here</h2>"),
            ("topic/effects.html", ""),
            ("idiom/do.html", ""),
        ]
        .into_iter()
        .map(|(key, html)| (key.to_owned(), html.to_owned()))
        .collect();
        let anchors = site_anchors(&site);
        let fate = |href: &str| link_fate("guide/a.html", href, &anchors);
        assert_eq!(fate("#top"), LinkFate::Keep);
        assert_eq!(fate("b.html#here"), LinkFate::Keep);
        assert_eq!(
            fate("b.md#here"),
            LinkFate::Rewrite("b.html#here".to_owned())
        );
        assert_eq!(
            fate("effects"),
            LinkFate::Rewrite("../topic/effects.html".to_owned())
        );
        // A link written against the source tree reaches the served page.
        assert_eq!(
            fate("../idioms/do.md"),
            LinkFate::Rewrite("../idiom/do.html".to_owned())
        );
        assert_eq!(
            fate("../topics/effects.md"),
            LinkFate::Rewrite("../topic/effects.html".to_owned())
        );
        assert_eq!(fate("../idioms/nothing.md"), LinkFate::MissingPage);
        assert_eq!(fate("../examples/do.md"), LinkFate::MissingPage);
        assert_eq!(fate("#gone"), LinkFate::MissingAnchor { page_href: None });
        assert_eq!(
            fate("b.md#gone"),
            LinkFate::MissingAnchor {
                page_href: Some("b.html".to_owned())
            }
        );
        assert_eq!(fate("../reference/x.md"), LinkFate::MissingPage);
        assert_eq!(fate("nothing"), LinkFate::MissingPage);

        let page = "<a href=\"b.md\">B</a> <a href=\"#gone\">G</a> \
                    <img src=\"url\" alt=\"alt\">";
        assert_eq!(
            neutralize_dead_links(page, "guide/a.html", &anchors),
            "<a href=\"b.html\">B</a> <span class=\"dead-link\">G</span> \
             <span class=\"dead-link\">alt</span>"
        );
    }

    /// Built-in types, constructors, and operators are listed in the search
    /// index and land on a page or an anchor carrying their documentation; no
    /// symbol entry of the bundle is left out.
    #[test]
    fn every_symbol_entry_is_searchable_and_lands_on_its_documentation() {
        use crate::doc_bundle::DocKind;
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle");
        let site = render_site_for_serve(&docs, &bundle);
        let index = site.get(SEARCH_INDEX_FILE).expect("the search index");
        let rows: serde_json::Value = serde_json::from_str(index).expect("valid JSON");
        let listed: BTreeMap<&str, &str> = rows
            .as_array()
            .expect("an array")
            .iter()
            .filter(|row| {
                row.get("kind").and_then(serde_json::Value::as_str)
                    == Some(DocKind::Symbol.prefix())
            })
            .filter_map(|row| Some((row.get("key")?.as_str()?, row.get("href")?.as_str()?)))
            .collect();

        let anchors = site_anchors(&site);
        for entry in bundle.entries_for_kind(DocKind::Symbol) {
            let href = listed
                .get(entry.key.as_str())
                .copied()
                .unwrap_or("unlisted");
            let (file, fragment) = href
                .split_once('#')
                .map_or((href, None), |(file, fragment)| (file, Some(fragment)));
            assert!(site.contains_key(file), "{}: {href}", entry.key);
            if let Some(fragment) = fragment {
                let escaped = html::escape(fragment);
                assert!(
                    anchors
                        .get(file)
                        .is_some_and(|ids| ids.contains(escaped.as_str())),
                    "{}: {href}",
                    entry.key
                );
            }
        }

        for (key, shown) in [("Int", "type Int"), ("Maybe.Just", "Maybe.Just : ")] {
            let page = listed.get(key).and_then(|href| site.get(*href));
            assert!(
                page.is_some_and(|page| page.contains(&html::escape(shown))),
                "{key}: {page:?}"
            );
        }
        for op in ["//", "|.", "<|"] {
            assert_eq!(
                listed.get(op).copied(),
                Some(symbol_page_key(op).as_str()),
                "{op}"
            );
        }
    }

    /// A symbol's page name is one plain file name, and two keys never share
    /// one, also when a file system folds case.
    #[test]
    fn symbol_page_names_are_plain_and_distinct() {
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle");
        let mut keys: Vec<String> = bundle
            .entries_for_kind(crate::doc_bundle::DocKind::Symbol)
            .map(|entry| entry.key.clone())
            .collect();
        for hostile in ["..", "../x", "a/b", "a\\b", "A", "a", "-a", "--2f"] {
            keys.push(hostile.to_owned());
        }
        keys.sort_unstable();
        keys.dedup();
        let mut names = BTreeSet::new();
        for key in &keys {
            let page = symbol_page_key(key);
            assert!(
                page.strip_prefix("symbol/").is_some_and(|file| {
                    !file.starts_with('.')
                        && file.chars().all(|c| {
                            c.is_ascii_lowercase()
                                || c.is_ascii_digit()
                                || matches!(c, '-' | '_' | '.')
                        })
                }),
                "{key}: {page}"
            );
            assert!(names.insert(page.clone()), "{key} shares {page}");
        }
    }

    /// Every diagnostic and CLI entry has a generated per-entry page at exactly
    /// the path its links point to (the fix for items 6, 8, and the curated
    /// 404s under item 9).
    #[test]
    fn per_entry_pages_exist_for_every_linked_kind() {
        use crate::doc_bundle::DocKind;
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle");
        let site = render_site_for_serve(&docs, &bundle);

        for kind in [DocKind::Diagnostic, DocKind::Cli, DocKind::Lint] {
            let mut count = 0usize;
            for entry in bundle.entries_for_kind(kind) {
                let key = entry_page_key(kind, &entry.key).expect("kind has per-entry pages");
                assert!(
                    site.contains_key(&key),
                    "{kind} entry `{}` must have a generated page at {key}",
                    entry.key
                );
                count += 1;
            }
            assert!(count > 0, "{kind} must contribute at least one entry");
        }
    }

    #[test]
    fn extract_module_imports_reads_top_level_import_lines() {
        let src = "\
module Ipe.Task exposing (..)

import Ipe.Ffi.Kernel as Kernel
import Ipe.Duration as Duration exposing (Duration)

withBaseMs = something
";
        assert_eq!(
            extract_module_imports(src),
            s(&[
                "import Ipe.Ffi.Kernel as Kernel",
                "import Ipe.Duration as Duration exposing (Duration)",
            ])
        );
    }

    #[test]
    fn import_line_module_reads_the_dotted_path() {
        assert_eq!(
            import_line_module("import Ipe.Duration as Duration exposing (Duration)"),
            Some("Ipe.Duration")
        );
        assert_eq!(
            import_line_module("import Ipe.Ffi.Kernel as Kernel"),
            Some("Ipe.Ffi.Kernel")
        );
        assert_eq!(import_line_module("withBaseMs = something"), None);
    }

    #[test]
    fn synthesize_injects_a_qualified_name_the_module_imports() {
        // An example that names `Duration.millis` — a qualified import of the
        // documenting module, NOT one of its exports — must have that import
        // injected so it resolves exactly as it does inside the module.
        let imports = s(&["import Ipe.Duration as Duration exposing (Duration)"]);
        let out = synthesize_module(
            "withBaseMs (Duration.millis 250) policy",
            "Ipe.Task",
            &imports,
            ExampleEntry::None,
        );
        assert!(
            out.contains("import Ipe.Duration as Duration exposing (Duration)"),
            "expected the module's own Duration import to be injected:\n{out}"
        );
        assert!(
            out.contains("import Ipe.Task as Task exposing (..)"),
            "expected the documenting module to be imported:\n{out}"
        );
    }

    #[test]
    fn synthesize_does_not_import_a_module_twice() {
        // The documenting module's import list and the common-prefix fallback
        // must not both emit an import for the same module.
        let imports = s(&["import Ipe.List as List"]);
        let out = synthesize_module("List.map f xs", "Ipe.Maybe", &imports, ExampleEntry::None);
        assert_eq!(
            out.matches("import Ipe.List").count(),
            1,
            "Ipe.List must be imported exactly once:\n{out}"
        );
    }

    /// A runnable example has the `main` a build needs, evaluating every
    /// checked expression; a type-checked one has none.
    #[test]
    fn a_runnable_example_has_a_main_reaching_every_check() {
        let body = "List.length [ 1 ]\n\nList.isEmpty []";
        let checked = synthesize_module(body, "Ipe.List", &[], ExampleEntry::None);
        assert!(!checked.contains("\nmain"), "{checked}");
        let runnable = synthesize_module(body, "Ipe.List", &[], ExampleEntry::Runnable);
        assert_eq!(runnable.matches("import Ipe.Task").count(), 1, "{runnable}");
        assert!(
            runnable.ends_with(
                "\nmain : Task Error ()\nmain =\n    Task.succeed docCheck1\n        \
                 |> Task.andThen (\\_ -> Task.succeed docCheck2)\n        \
                 |> Task.map (\\_ -> ())\n"
            ),
            "{runnable}"
        );
    }

    /// The runnable `main` uses the alias the module already gives `Ipe.Task`,
    /// and an example that writes its own `main` keeps it.
    #[test]
    fn a_runnable_example_reuses_the_task_alias_and_an_own_main() {
        let aliased = synthesize_module("succeed 1", "Ipe.Task", &[], ExampleEntry::Runnable);
        assert!(
            aliased.contains("    Task.succeed docCheck1\n"),
            "{aliased}"
        );
        assert_eq!(aliased.matches("import Ipe.Task").count(), 1, "{aliased}");
        let own = synthesize_module(
            "main =\n    Io.println \"hi\"",
            "Ipe.Io",
            &[],
            ExampleEntry::Runnable,
        );
        assert_eq!(own.matches("\nmain =").count(), 1, "{own}");
        assert!(!own.contains("main : Task Error ()"), "{own}");
    }

    /// Type-check `body` as a doc example of `module_name`: `None` when it is
    /// accepted, else why not.
    fn example_verdict(module_name: &str, body: &str) -> Option<String> {
        let expected: Vec<String> = Vec::new();
        judge_example_compile(
            module_name,
            "",
            "Test:1",
            ExampleExpect::Accepted,
            body,
            &expected,
            false,
        )
        .expect("the example is judged")
        .map(|(_, why)| why)
    }

    #[test]
    fn example_keeps_a_multi_line_type_alias() {
        let body = "\
type alias User =
    { id : String, age : Int }

alice : User
alice =
    { id = \"a\", age = 3 }

alice.age --> 3";
        assert_eq!(example_verdict("Ipe.List", body), None);
    }

    #[test]
    fn example_keeps_a_function_signature() {
        let body = "\
double : Int -> Int
double n =
    n * 2

double 21 --> 42";
        assert_eq!(example_verdict("Ipe.List", body), None);
    }

    #[test]
    fn example_keeps_a_multi_branch_case() {
        let body = "\
type Shape
    = Circle Float
    | Square Float

area : Shape -> Float
area shape =
    case shape of
        Circle r ->
            3.0 * r * r

        Square s ->
            s * s

area (Square 2.0) --> 4.0";
        assert_eq!(example_verdict("Ipe.List", body), None);
    }

    #[test]
    fn example_hoists_an_import_written_between_sub_examples() {
        let body = "\
List.length [ 1, 2 ] --> 2

import Ipe.Decimal as Decimal

Decimal.toString (Decimal.fromInt 7) --> \"7\"";
        assert_eq!(example_verdict("Ipe.List", body), None);
    }

    #[test]
    fn example_importing_its_own_module_keeps_one_import() {
        let body = "\
import Ipe.Dict as Dict

scores : Dict String Int
scores =
    Dict.fromList [ ( \"alice\", 90 ) ]

Dict.get \"alice\" scores --> Just 90";
        assert_eq!(example_verdict("Ipe.Dict", body), None);
    }

    #[test]
    fn example_that_is_ill_typed_is_still_refused() {
        assert!(example_verdict("Ipe.List", "1 + \"one\" --> 2").is_some());
        let body = "\
total : Int
total =
    \"not an int\"";
        assert!(example_verdict("Ipe.List", body).is_some());
    }

    #[test]
    fn example_chunks_split_declarations_from_expressions() {
        let kinds = |body: &str| {
            example_chunks(body)
                .iter()
                .map(|c| c.kind)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            kinds("x == y\nf (\\r -> { r | a = 1 })\ncount = 3\nsize : Int"),
            vec![
                ChunkKind::Expr,
                ChunkKind::Expr,
                ChunkKind::Decl,
                ChunkKind::Decl
            ]
        );
        assert_eq!(
            kinds("valid \"a\" == True\nvalid \"a.\" == False\nf (g\nx) [\n1 ]\n|> h"),
            vec![ChunkKind::Expr, ChunkKind::Expr, ChunkKind::Expr]
        );
        assert_eq!(
            kinds("xs\n    |> List.map f --> [ 2 ]\nys --> []"),
            vec![ChunkKind::Expr, ChunkKind::Expr]
        );
        assert_eq!(
            kinds("let\n    d = 1\nin\nd + 1 --> 2"),
            vec![ChunkKind::Expr]
        );
        assert_eq!(
            kinds("unique [ 3, 1, 3 ]\n-- == [ 3, 1 ]\n\ncase x of\n    A -> 1\n\n    B -> 2"),
            vec![ChunkKind::Expr, ChunkKind::Expr]
        );
        assert_eq!(
            kinds("import Ipe.Set as Set\n    exposing (Set)\nx :: xs"),
            vec![ChunkKind::Import, ChunkKind::Expr]
        );
    }

    /// Run the real doc serve loop over a one-page site on an ephemeral loopback
    /// port under the production I/O budget; the server thread lives until the
    /// test process ends.
    fn doc_serve_fixture() -> std::net::SocketAddr {
        doc_serve_fixture_with(BTreeMap::new(), DOC_SERVE_IO_BUDGET)
    }

    /// Run the real doc serve loop over `extra` pages plus the one-page site,
    /// under `budget`, on an ephemeral loopback port.
    fn doc_serve_fixture_with(
        extra: BTreeMap<String, String>,
        budget: std::time::Duration,
    ) -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        std::thread::Builder::new()
            .spawn(move || {
                let mut site = extra;
                site.insert("index.html".to_owned(), "<h1>hi</h1>".to_owned());
                serve_site(&listener, &site, budget);
            })
            .expect("spawn doc server");
        addr
    }

    /// Whether a well-formed admitted request on a fresh connection to `addr`
    /// is served within `wait`, the loop being free to accept it.
    fn doc_serve_answers_within(addr: std::net::SocketAddr, wait: std::time::Duration) -> bool {
        use std::io::{Read, Write};

        let mut client = std::net::TcpStream::connect(addr).expect("connect");
        client.set_read_timeout(Some(wait)).expect("read timeout");
        let head = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port());
        client.write_all(head.as_bytes()).expect("write request");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        let mut resp = String::new();
        client.read_to_string(&mut resp).is_ok() && resp.starts_with("HTTP/1.1 200 OK\r\n")
    }

    #[test]
    fn doc_serve_bounds_a_dripped_head_by_wall_clock() {
        use std::io::Write;
        use std::time::{Duration, Instant};

        let addr = doc_serve_fixture_with(BTreeMap::new(), Duration::from_millis(500));
        let port = addr.port();
        // A peer drips its head a byte at a time, every byte well inside the
        // budget, for longer than the budget: each read alone is quick, so only
        // a deadline on the whole head frees the one-at-a-time loop.
        let (connected, ready) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .spawn(move || {
                let mut slow = std::net::TcpStream::connect(addr).expect("connect");
                let _ = slow.write_all(
                    format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Drip: ").as_bytes(),
                );
                let _ = connected.send(());
                let started = Instant::now();
                while started.elapsed() < Duration::from_secs(6) && slow.write_all(b"a").is_ok() {
                    std::thread::sleep(Duration::from_millis(50));
                }
            })
            .expect("spawn dripping peer");
        ready.recv().expect("dripping peer connected");
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            doc_serve_answers_within(addr, Duration::from_secs(4)),
            "a dripped head must be abandoned at the budget, freeing the loop"
        );
    }

    #[test]
    fn doc_serve_bounds_an_unread_response_by_wall_clock() {
        use std::io::Write;
        use std::time::Duration;

        let mut extra = BTreeMap::new();
        extra.insert("big.html".to_owned(), "x".repeat(32 << 20));
        let addr = doc_serve_fixture_with(extra, Duration::from_millis(500));
        let port = addr.port();
        // A peer asks for a page far larger than the socket buffers and never
        // reads it: only a deadline on the write frees the one-at-a-time loop.
        let (connected, ready) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .spawn(move || {
                let mut stalled = std::net::TcpStream::connect(addr).expect("connect");
                let _ = stalled.write_all(
                    format!("GET /big.html HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
                );
                let _ = connected.send(());
                std::thread::sleep(Duration::from_secs(6));
            })
            .expect("spawn stalled peer");
        ready.recv().expect("stalled peer connected");
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            doc_serve_answers_within(addr, Duration::from_secs(4)),
            "an unread response must be abandoned at the budget, freeing the loop"
        );
    }

    /// Send `head` on a fresh connection to `addr` and read the whole response.
    fn doc_serve_exchange(addr: std::net::SocketAddr, head: &str) -> String {
        use std::io::{Read, Write};

        let mut client = std::net::TcpStream::connect(addr).expect("connect");
        client.write_all(head.as_bytes()).expect("write request");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read response");
        resp
    }

    /// Whether `resp` is the fixed host refusal: `421`, its JSON body, no page.
    fn is_host_refusal(resp: &str) -> bool {
        resp.starts_with("HTTP/1.1 421 Misdirected Request\r\n")
            && resp.ends_with(DOC_SERVE_REFUSED_HOST_BODY)
            && resp.contains("Cache-Control: no-store\r\n")
            && !resp.contains("<h1>hi</h1>")
    }

    #[test]
    fn doc_serve_admits_ip_literals_and_loopback_names() {
        let addr = doc_serve_fixture();
        let port = addr.port();
        for host in [
            format!("127.0.0.1:{port}"),
            "127.0.0.1".to_owned(),
            format!("localhost:{port}"),
            format!("LOCALHOST:{port}"),
            format!("docs.localhost:{port}"),
            format!("[::1]:{port}"),
        ] {
            let resp = doc_serve_exchange(addr, &format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"));
            assert!(
                resp.starts_with("HTTP/1.1 200 OK\r\n") && resp.contains("<h1>hi</h1>"),
                "Host `{host}` must be served: {resp}"
            );
        }
        let bare_lf =
            doc_serve_exchange(addr, &format!("GET / HTTP/1.1\nhOsT: 127.0.0.1:{port}\n\n"));
        assert!(
            bare_lf.starts_with("HTTP/1.1 200 OK\r\n") && bare_lf.contains("<h1>hi</h1>"),
            "bare-LF lines and any-case `Host` name must be served: {bare_lf}"
        );
        let missing = doc_serve_exchange(
            addr,
            &format!("GET /no-such.html HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(
            missing.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "an admitted host reaches the site map: {missing}"
        );
    }

    #[test]
    fn doc_serve_refuses_a_rebound_name_with_421() {
        let addr = doc_serve_fixture();
        let port = addr.port();
        for (path, host) in [
            ("/", format!("evil.example:{port}")),
            ("/", "evil.example".to_owned()),
            ("/", format!("localhost.evil.example:{port}")),
            ("/", format!("evillocalhost:{port}")),
            ("/no-such.html", format!("evil.example:{port}")),
        ] {
            let resp = doc_serve_exchange(
                addr,
                &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            );
            assert!(
                is_host_refusal(&resp),
                "GET {path} with Host `{host}` must be refused with 421 before the site map: {resp}"
            );
        }
    }

    #[test]
    fn doc_serve_refuses_a_malformed_authority_with_421() {
        let addr = doc_serve_fixture();
        let port = addr.port();
        for host in [
            format!("user@127.0.0.1:{port}"),
            "127.0.0.1:0".to_owned(),
            "127.0.0.1:65536".to_owned(),
            "127.0.0.1:".to_owned(),
            "::1".to_owned(),
            "localhost.".to_owned(),
            "127.1".to_owned(),
            "127.0.0.1\0".to_owned(),
            format!("127.0.0.1:{port}\r"),
            String::new(),
        ] {
            let resp = doc_serve_exchange(addr, &format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"));
            assert!(
                is_host_refusal(&resp),
                "Host `{host}` must be refused with 421: {resp}"
            );
        }
    }

    #[test]
    fn doc_serve_refuses_absent_duplicate_and_disagreeing_hosts_with_421() {
        let addr = doc_serve_fixture();
        let port = addr.port();
        let admitted = format!("127.0.0.1:{port}");
        for head in [
            "GET / HTTP/1.1\r\n\r\n".to_owned(),
            "GET / HTTP/1.0\r\n\r\n".to_owned(),
            format!("GET / HTTP/1.1\r\nHost: {admitted}\r\nHost: {admitted}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: {admitted}\r\nhost: evil.example\r\n\r\n"),
            format!("GET http://evil.example/ HTTP/1.1\r\nHost: {admitted}\r\n\r\n"),
            format!("GET http://{admitted}/ HTTP/1.1\r\nHost: evil.example\r\n\r\n"),
            "GET http://evil.example/ HTTP/1.1\r\n\r\n".to_owned(),
            format!("GET index.html HTTP/1.1\r\nHost: {admitted}\r\n\r\n"),
        ] {
            let resp = doc_serve_exchange(addr, &head);
            assert!(
                is_host_refusal(&resp),
                "{head:?} must be refused with 421: {resp}"
            );
        }
        // Control: the same absolute form with an agreeing Host is served, so the
        // refusals above are the authority judgement, not the target form.
        let agreeing = doc_serve_exchange(
            addr,
            &format!("GET http://{admitted}/ HTTP/1.1\r\nHost: {admitted}\r\n\r\n"),
        );
        assert!(
            agreeing.starts_with("HTTP/1.1 200 OK\r\n") && agreeing.contains("<h1>hi</h1>"),
            "an agreeing absolute-form request must be served: {agreeing}"
        );
    }

    #[test]
    fn doc_serve_refuses_a_folded_or_malformed_header_with_400() {
        let addr = doc_serve_fixture();
        let port = addr.port();
        for head in [
            format!("GET / HTTP/1.1\r\nHost: evil.example\r\n 127.0.0.1:{port}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost : 127.0.0.1:{port}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nno colon here\r\n\r\n"),
            format!("GET\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHo\0st: 127.0.0.1:{port}\r\n\r\n"),
        ] {
            let resp = doc_serve_exchange(addr, &head);
            assert!(
                resp.starts_with("HTTP/1.1 400 Bad Request\r\n") && !resp.contains("<h1>hi</h1>"),
                "{head:?} must be refused with 400: {resp}"
            );
        }
    }

    #[test]
    fn doc_serve_refuses_a_head_past_the_cap_with_431() {
        let addr = doc_serve_fixture();
        let port = addr.port();
        let line = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Fill: ");
        let filler = "a".repeat(DOC_SERVE_REQUEST_HEAD_CAP - line.len());
        // Exactly the cap, every line short, no blank line: the head never ends
        // inside the cap, so it is refused rather than served from a cut head.
        let resp = doc_serve_exchange(addr, &format!("{line}{filler}"));
        assert!(
            resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "a head that fills the cap must be refused with 431: {resp}"
        );
        // Control: the same head ended one line short of the cap is served.
        let ended = format!("{line}{}\r\n\r\n", "a".repeat(filler.len() - 4));
        assert!(
            ended.len() <= DOC_SERVE_REQUEST_HEAD_CAP,
            "control fits the cap"
        );
        let served = doc_serve_exchange(addr, &ended);
        assert!(
            served.starts_with("HTTP/1.1 200 OK\r\n"),
            "a head ended inside the cap must be served: {served}"
        );
    }

    #[test]
    fn doc_serve_does_not_hang_on_a_headerless_flood() {
        // A client that streams bytes without ever sending a newline must not
        // grow the server's buffer without bound nor pin the connection: the
        // capped read gives up past the cap and the request-line read timeout
        // bounds the wait, so `serve_one` returns and the test completes.
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("addr");

        let handle = std::thread::Builder::new()
            .spawn(move || {
                let site: BTreeMap<String, String> = BTreeMap::new();
                let (conn, _) = listener.accept().expect("accept");
                let started = Instant::now();
                serve_one(&conn, &site, DOC_SERVE_IO_BUDGET);
                started.elapsed()
            })
            .expect("spawn test thread");

        let mut client = TcpStream::connect(addr).expect("connect");
        // Send well past the request-line cap with no newline. Ignore write
        // errors: the server closing early (cap hit) is exactly the bounded
        // behaviour under test.
        let chunk = vec![b'a'; 64 * 1024];
        for _ in 0..64 {
            if client.write_all(&chunk).is_err() {
                break;
            }
        }
        drop(client);
        let elapsed = handle.join().expect("server thread");
        // The head budget is 10s; a bounded server returns well within it. A
        // regression that reverted to an unbounded `read_line` would block until
        // the client closed (here) or forever (a real slow-loris).
        assert!(
            elapsed < DOC_SERVE_IO_BUDGET * 3,
            "serve_one must return promptly, took {elapsed:?}"
        );
    }

    #[test]
    fn doc_serve_rejects_an_over_long_request_line_with_431() {
        // A request line that fills the cap without a terminating newline is
        // fail-closed: the server answers `431` and never acts on the truncated
        // line, so an over-long line can neither be served nor grow the buffer
        // past the cap.
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("addr");

        let handle = std::thread::Builder::new()
            .spawn(move || {
                let mut site: BTreeMap<String, String> = BTreeMap::new();
                site.insert("index.html".to_owned(), "<h1>hi</h1>".to_owned());
                let (conn, _) = listener.accept().expect("accept");
                serve_one(&conn, &site, DOC_SERVE_IO_BUDGET);
            })
            .expect("spawn test thread");

        let mut client = TcpStream::connect(addr).expect("connect");
        // Exactly the cap in bytes, no newline: the server's capped read consumes
        // every byte sent (so the close is a clean FIN, not an RST that would
        // discard the response) yet still sees no line terminator, which is the
        // over-long condition. Send-then-shutdown so the read below sees the full
        // `431` before the server closes.
        let over_long = vec![b'a'; DOC_SERVE_REQUEST_HEAD_CAP];
        client.write_all(&over_long).expect("write over-long line");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read response");
        handle.join().expect("server thread");

        assert!(
            resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
            "over-long line must be rejected with 431, got: {resp}"
        );
        assert!(
            !resp.contains("<h1>hi</h1>"),
            "an over-long line must not be served a body: {resp}"
        );
    }

    // ── Defect-1: command-page SSOT equivalence ───────────────────────────────

    /// Every `ipe` subcommand's summary text (from the `COMMANDS` SSOT in
    /// `help.rs`) must appear verbatim in the HTML rendered for that command's
    /// doc-site page.  A drift between `ipe <cmd> --help` and the HTML site is
    /// unrepresentable: both draw from `command_doc_markdown`.
    #[test]
    fn command_page_html_mirrors_help_ssot() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle");
        let site = render_site_for_serve(&docs, &bundle);

        for name in crate::help::documented_command_keys() {
            let Some(md) = crate::help::command_doc_markdown(name) else {
                continue;
            };
            // The command's page lives at `cli/<name>.html`.
            let page_key = format!("cli/{name}.html");
            let Some(html) = site.get(&page_key) else {
                // No page generated for this command (hidden or not yet in bundle).
                continue;
            };
            // The first line of the Markdown is the command summary; it must appear
            // in the rendered HTML.
            let first_line = md.lines().next().unwrap_or("").trim();
            if !first_line.is_empty() {
                assert!(
                    html.contains(&html::escape(first_line)),
                    "command `{name}`: summary from help SSOT must appear in HTML page; \
                     expected `{first_line}` in {page_key}"
                );
            }
        }
    }

    // ── Defect-2: Tea.Terminal absent from reference tree ─────────────────────

    /// The `Ipe.Tea.Terminal` namespace is superseded by `Ipe.Color`; the
    /// generated site must not emit any page referencing it.
    #[test]
    fn tea_terminal_namespace_absent_from_site() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle");
        let site = render_site_for_serve(&docs, &bundle);

        for path in site.keys() {
            assert!(
                !path.contains("Tea.Terminal") && !path.contains("Tea-Terminal"),
                "deprecated Tea.Terminal namespace must not appear as a site path; \
                 found: {path}"
            );
        }
    }

    // ── Defect-5: serve == write-format html ─────────────────────────────────

    /// `render_site_for_serve` and the HTML output of `render_site_split` must
    /// produce byte-identical file maps for the same inputs.  This is the
    /// regression gate that ensures `ipe doc serve` and `ipe doc --write-format
    /// html` always show the same content.
    #[test]
    fn serve_html_equals_write_format_html() {
        let docs = build_stdlib_only_docs().expect("the stdlib docs build");
        let bundle = build_doc_bundle(&repo_overlay()).expect("bundle");

        let serve = render_site_for_serve(&docs, &bundle);
        let (_, _, write_html) = render_site_split(&docs, &bundle, WriteFormat::Html);

        // Both maps must have the same keys.
        let mut serve_keys: Vec<&str> = serve.keys().map(String::as_str).collect();
        let mut write_keys: Vec<&str> = write_html.keys().map(String::as_str).collect();
        serve_keys.sort_unstable();
        write_keys.sort_unstable();
        assert_eq!(
            serve_keys, write_keys,
            "serve and write-format html must generate the same file set"
        );

        // Every file must be byte-identical.
        for key in &serve_keys {
            let s = serve.get(*key).map_or("", String::as_str);
            let w = write_html.get(*key).map_or("", String::as_str);
            assert_eq!(
                s, w,
                "serve and write-format html must produce identical content for `{key}`"
            );
        }
    }

    // ── #3198: one rule resolves module and member doc keys ──────────────────

    /// A short name shared by two dotted candidates is a typed `Ambiguous` miss
    /// naming every candidate — never a silent pick of the first. No such
    /// collision exists in real stdlib data today, so the collision is
    /// constructed: a bare `List` alongside `Ipe.List` both carry the short
    /// name `List`.
    #[test]
    fn resolve_stdlib_candidate_reports_ambiguous_short_names() {
        let candidates = vec!["Ipe.List".to_owned(), "List".to_owned()];

        assert!(matches!(
            resolve_stdlib_candidate("List", &candidates),
            StdlibCandidate::Ambiguous(ref cs) if cs.len() == 2
        ));
        // The full dotted form is never ambiguous, even when its short form is.
        assert!(matches!(
            resolve_stdlib_candidate("Ipe.List", &candidates),
            StdlibCandidate::One(ref d) if d == "Ipe.List"
        ));
        assert!(matches!(
            resolve_stdlib_candidate("Nope", &candidates),
            StdlibCandidate::None
        ));
    }

    /// The class-closing property, exhaustively: every stdlib module
    /// `stdlib_module_names` advertises resolves under both its full and short
    /// form — the same table `ipe doc --list` and every module lookup share.
    #[test]
    fn every_stdlib_module_resolves_by_full_and_short_name() {
        let names = stdlib_module_names();
        assert!(!names.is_empty(), "the stdlib module table is non-empty");
        for dotted in &names {
            assert!(
                matches!(
                    &resolve_stdlib_candidate(dotted, &names),
                    StdlibCandidate::One(d) if d == dotted
                ),
                "full name `{dotted}` must resolve to itself"
            );

            let short = ipe_docs::stdlib_short_name(dotted);
            let resolved = resolve_stdlib_candidate(short, &names);
            let matches_dotted = match &resolved {
                StdlibCandidate::One(d) => d == dotted,
                StdlibCandidate::Ambiguous(cs) => cs.contains(dotted),
                StdlibCandidate::None => false,
            };
            assert!(
                matches_dotted,
                "short name `{short}` (from `{dotted}`) must resolve to `{dotted}`, got {resolved:?}"
            );
        }
    }

    /// An unknown module-shaped key misses cleanly, at no type-check cost (the
    /// candidate table rules it out before any module is built).
    #[test]
    fn find_module_doc_misses_an_unknown_module() {
        let dir = scope_dir("unknown-module");
        let scope = ProjectScope::at(&dir, Indicator::Silent);
        assert!(matches!(
            find_module_doc("NotAModule", &scope),
            Ok(ModuleLookup::Miss)
        ));
        assert!(matches!(
            find_module_doc("Ipe.Nope", &scope),
            Ok(ModuleLookup::Miss)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── The project scope: resolved lazily, walked and typed at most once ────

    /// A fresh empty directory for one scope test.
    fn scope_dir(tag: &str) -> PathBuf {
        let dir =
            ipe_test_temp::temp_root().join(format!("ipe-doc-scope-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the scope dir");
        dir
    }

    /// A package at a fresh directory: a manifest, `src/Main.ipe`, and
    /// `src/Shapes.ipe`.
    fn scope_package(tag: &str) -> PathBuf {
        let dir = scope_dir(tag);
        std::fs::write(
            dir.join("package.ipe"),
            format!(
                "module Package exposing (package)\n\n\npackage =\n    {{ name = \"scope-{tag}\" }}\n"
            ),
        )
        .expect("write the manifest");
        std::fs::create_dir_all(dir.join("src")).expect("create src");
        std::fs::write(
            dir.join("src").join("Main.ipe"),
            "module Main exposing (main)\n\nimport Ipe.Io\n\nmain = Io.println \"hi\"\n",
        )
        .expect("write Main");
        std::fs::write(
            dir.join("src").join("Shapes.ipe"),
            "module Shapes exposing (area)\n\n-- | The area.\narea : Int -> Int\narea n = n * n\n",
        )
        .expect("write Shapes");
        dir
    }

    #[test]
    fn a_scope_outside_a_package_discovers_nothing() {
        let dir = scope_dir("outside");
        std::fs::write(
            dir.join("Loose.ipe"),
            "module Loose exposing (x)\n\nx = 1\n",
        )
        .expect("write a loose module");
        let scope = ProjectScope::at(&dir, Indicator::Silent);
        assert!(matches!(scope.module("Loose"), Ok(None)));
        assert!(matches!(scope.all(), Ok([])));
        assert!(matches!(scope.names().as_deref(), Ok([])));
        assert!(matches!(scope.resolved.get(), Some(Resolved::NoPackage)));
        assert_eq!(scope.calls.discovers.get(), 0);
        assert_eq!(scope.calls.type_checks.get(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_manifest_that_does_not_resolve_is_reported_not_read_as_no_package() {
        let dir = scope_dir("no-src");
        std::fs::write(
            dir.join("package.ipe"),
            "module Package exposing (package)\n\n\npackage =\n    { name = \"no-src\" }\n",
        )
        .expect("write the manifest");
        let scope = ProjectScope::at(&dir, Indicator::Silent);
        assert!(
            scope.module("Shapes").is_err(),
            "a refused package is reported"
        );
        assert!(scope.names().is_err(), "a refused package is reported");
        assert!(scope.resolved.get().is_none(), "a refusal is never settled");
        assert_eq!(scope.calls.discovers.get(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reserved_member_lookup_never_resolves_the_project() {
        let dir = scope_dir("reserved");
        let scope = ProjectScope::at(&dir, Indicator::Silent);
        for name in ["Ipe.Nope", "Ipe", "Rust.Nope"] {
            assert!(matches!(scope.module(name), Ok(None)), "{name}");
        }
        assert!(matches!(
            resolve_member("Ipe.Nope.member", &scope),
            Ok(MemberResolution::Miss)
        ));
        assert!(matches!(
            resolve_module_query("Ipe.Nope", &scope),
            Ok(ModuleQuery::Miss)
        ));
        assert!(
            scope.resolved.get().is_none(),
            "the directory was never resolved"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_package_miss_never_type_checks() {
        let dir = scope_package("miss");
        let scope = ProjectScope::at(&dir, Indicator::Silent);
        assert!(matches!(scope.module("Nowhere"), Ok(None)));
        assert!(matches!(scope.module("Shapes.Nope"), Ok(None)));
        let names = scope.names().unwrap_or_default();
        assert_eq!(names, ["Main", "Shapes"]);
        assert_eq!(scope.calls.discovers.get(), 1);
        assert_eq!(scope.calls.type_checks.get(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_project_module_hit_type_checks_once() {
        let dir = scope_package("hit");
        let scope = ProjectScope::at(&dir, Indicator::Silent);
        let first = scope.module("Shapes");
        assert!(
            matches!(&first, Ok(Some(module)) if module.name == "Shapes"),
            "{:?}",
            first.as_ref().err()
        );
        assert!(matches!(scope.module("Main"), Ok(Some(_))));
        assert!(scope.all().is_ok_and(|all| all.len() == 2));
        assert_eq!(scope.calls.discovers.get(), 1);
        assert_eq!(scope.calls.type_checks.get(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lookup naming the coding-agent guide loosely lists it among the closest entries.
    #[test]
    fn lookup_misses_list_guide_agents() {
        let bundle = build_doc_bundle(&repo_overlay()).expect("the doc bundle builds");
        for raw in ["agent", "guide:agent", "AGENTS.md", "authoring"] {
            // Ranked as the lookup routes it: a `kind:key` miss ranks its key
            // over that kind's entries, a bare miss over every entry.
            let ranked = if let Err(crate::doc_bundle::BundleError::UnknownKey { kind, key }) =
                bundle.resolve_qualified(raw)
            {
                let key = DocQuery::parse(&key).expect("a valid key");
                crate::doc_search::rank(
                    bundle.entries_for_kind(kind),
                    bundle.aliases_for_kind(kind),
                    &key,
                )
            } else {
                let query = DocQuery::parse(raw).expect("a valid query");
                crate::doc_search::rank(bundle.all_entries(), bundle.all_aliases(), &query)
            };
            let err = miss_error(raw, &ranked, OutputFormat::Human);
            assert!(
                matches!(err, CliError::DocNotFound { .. }),
                "{raw:?} is a miss: {err:?}"
            );
            let CliError::DocNotFound { miss } = err else {
                return;
            };
            let terms: Vec<&str> = miss.hits.iter().map(|hit| hit.term.as_str()).collect();
            assert!(
                terms.contains(&crate::agents_guide::GUIDE_TERM),
                "{raw:?} lists {}: {terms:?}",
                crate::agents_guide::GUIDE_TERM
            );
        }
    }

    /// A bare `agents` names exactly the guide, so it opens without a list.
    #[test]
    fn bare_agents_opens_guide() {
        let bundle = build_doc_bundle(&repo_overlay()).expect("the doc bundle builds");
        let query = DocQuery::parse("agents").expect("a valid query");
        let only = crate::doc_search::unique_exact(bundle.all_entries(), &query);
        assert!(
            only.is_some_and(
                |entry| entry.kind == DocKind::Guide && entry.key == crate::agents_guide::GUIDE_KEY
            ),
            "`agents` opens the guide, got {only:?}"
        );
    }

    /// Every page alias opens its page, bare and as `kind:alias`.
    #[test]
    fn every_page_alias_opens_its_page() {
        let index = build_index().expect("the content index builds");
        let bundle =
            build_doc_bundle_over(&index, &DocsOverlay::Embedded).expect("the doc bundle builds");
        for (kind, alias, key) in crate::doc_bundle::PAGE_ALIASES {
            for written in [alias.to_owned(), alias.to_uppercase()] {
                let query = DocQuery::parse(&written).expect("a valid query");
                let hit = resolve_term(&bundle, &index, &LookupTerm::Bare(query));
                assert!(
                    matches!(&hit, Ok(Hit::Bundled(entry)) if entry.kind == kind && entry.key == key),
                    "`{written}` does not open {key}"
                );
            }
            let qualified = bundle.resolve_qualified(&format!("{}:{alias}", kind.prefix()));
            assert_eq!(qualified.map(|entry| entry.key.as_str()).ok(), Some(key));
        }
    }

    /// A project under a fresh directory depending on the `depPath` library
    /// `s-lib`, whose exposed module `SLib` is `slib`.
    fn project_over_library(tag: &str, slib: &str) -> std::path::PathBuf {
        let base = ipe_test_temp::temp_root()
            .join(format!("ipe-doc-dependency-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let write = |file: &str, text: &str| {
            let path = base.join(file);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("create the parent");
            std::fs::write(path, text).expect("write the fixture");
        };
        write(
            "project/package.ipe",
            "module Package exposing (package)\n\n\npackage =\n    { name = \"app\", dependencies = [ depPath \"s-lib\" \"../s-lib\" ] }\n",
        );
        write(
            "project/src/Main.ipe",
            "module Main exposing (answer)\n\nimport SLib\n\n\nanswer : Int\nanswer =\n    SLib.value\n",
        );
        write(
            "s-lib/package.ipe",
            "module Package exposing (package)\n\n\npackage =\n    { name = \"s-lib\", exposedModules = [ \"SLib\" ] }\n",
        );
        write("s-lib/src/SLib.ipe", slib);
        base
    }

    /// A dependency's doc text is untrusted: no renderer receives its hidden
    /// characters, and neither page format reads markup or a link out of it.
    #[test]
    fn a_dependency_doc_comment_is_inert_in_every_rendering() {
        let base = project_over_library(
            "inert",
            "module SLib exposing (value)\n\n\n-- | <script>alert(1)</script> ``` [go](javascript:alert(2)) a\u{200B}b\u{E0041}c\nvalue : Int\nvalue =\n    1\n",
        );
        let tree = DocTree::read(&base.join("project")).expect("read the project");
        let modules = project_module_docs(&tree).expect("document the project");
        let _ = std::fs::remove_dir_all(&base);

        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules,
            disclosure: None,
        };
        let module = docs
            .modules
            .iter()
            .find(|m| m.name == "SLib")
            .expect("the dependency module is documented");
        assert_eq!(module.kind, ModuleKind::Dependency("s-lib".to_owned()));
        let comment = &module.values.first().expect("one value").comment;
        assert!(comment.contains("abc"), "{comment:?}");

        let index = AnchorIndex::build(&docs);
        let html = render_html_module(module, &index, &page_chrome(&docs, ""));
        assert!(!html.contains("<script>alert(1)"), "{html}");
        assert!(html.contains(&ipe_docs::html::escape("<script>")), "{html}");
        assert!(!html.contains("href=\"javascript:"), "{html}");

        let markdown = render_markdown(module, &index);
        assert!(
            markdown.contains("````text\n<script>"),
            "the comment stands inside a fence it cannot close:\n{markdown}"
        );

        let mut json = String::new();
        render_module_json(&mut json, module, &index);
        assert!(json.contains("\"package\": \"s-lib\""), "{json}");

        for rendered in [html, markdown, json] {
            assert!(!rendered.contains(['\u{200B}', '\u{E0041}']), "{rendered}");
        }
    }

    /// The coverage gate reasons over the project's own modules only.
    #[test]
    fn a_dependency_module_is_outside_the_coverage_gate() {
        let base = project_over_library(
            "coverage",
            "module SLib exposing (value)\n\n\nvalue : Int\nvalue =\n    1\n",
        );
        let docs = build_project_docs(&base.join("project"));
        let _ = std::fs::remove_dir_all(&base);
        let docs = docs.expect("document the project");
        assert!(docs.modules.iter().all(|m| m.name != "SLib"));
        assert!(docs.modules.iter().any(|m| m.name == "Main"));
    }
}

#[cfg(test)]
mod terminal_tests {
    use super::*;
    use crate::doc_terminal::Width;
    use crate::style::{Palette, TerminalLine};

    /// Every hazard a hostile page plants: OSC 52, OSC 8, CSI, a C1 CSI, a bidi override, a bare
    /// carriage return.
    const HOSTILE: &str = "pre \u{1b}]52;c;Zm9v\u{7} \u{1b}]8;;http://x\u{1b}\\link\u{1b}]8;;\u{1b}\\ \
                           \u{1b}[2J \u{9b}31m \u{202e}rtl \rover";

    /// Whether `text` holds a byte or character a terminal would act on.
    fn has_hazard(text: &str) -> bool {
        text.chars()
            .any(|c| c != '\n' && ipe_diagnostics::terminal::is_display_hazard(c))
    }

    /// `text` with the colour palette's own escapes removed.
    fn unpainted(text: &str) -> String {
        let p = &Palette::COLOR;
        [
            p.yellow,
            p.dim,
            p.green,
            p.light_red,
            p.orange,
            p.white,
            p.bold,
            p.reset,
        ]
        .iter()
        .fold(text.to_owned(), |acc, escape| acc.replace(escape, ""))
    }

    /// `markdown` laid out under every palette and width, palette escapes removed.
    fn pages(markdown: &str) -> Vec<String> {
        let title = TerminalLine::sanitize("t");
        [&Palette::PLAIN, &Palette::COLOR]
            .into_iter()
            .flat_map(|palette| {
                [Width::NO_WRAP, Width::DEFAULT].map(|width| {
                    unpainted(doc_page(&title, Some("guide"), markdown, width, palette).as_str())
                })
            })
            .collect()
    }

    #[test]
    fn hostile_body_rendered_inert() {
        let entry = ipe_docs::Entry {
            kind: ipe_docs::EntryKind::Construct,
            source_key: "case".to_owned(),
            text: format!("# {HOSTILE}\n\n{HOSTILE}\n\n```\n{HOSTILE}\n```\n\n- {HOSTILE}\n"),
        };
        let plain = render_doc_entry_plain(&entry);
        assert!(!has_hazard(plain.as_str()), "{:?}", plain.as_str());
        assert!(plain.as_str().contains("pre"));
        for page in pages(&entry.text) {
            assert!(!has_hazard(&page), "{page:?}");
            assert!(
                !page.contains("52;c") && !page.contains("http://x"),
                "{page:?}"
            );
            assert!(page.contains("rtl"));
        }
    }

    #[test]
    fn hostile_doc_comment_after_lexer_inert() {
        let module = ModuleDoc {
            name: "Evil".to_owned(),
            kind: ModuleKind::Local,
            comment: String::new(),
            unions: Vec::new(),
            values: vec![ValueDoc {
                name: "f".to_owned(),
                signature: ValueSignature::Written("Int".to_owned()),
                comment: format!("Doc {HOSTILE}"),
            }],
        };
        let shown = shown_member(&module, "f");
        let plain = member_plain(&shown);
        assert!(!has_hazard(plain.as_str()), "{:?}", plain.as_str());
        assert!(plain.as_str().starts_with("Evil.f : Int\nDoc pre"));
        for page in pages(shown.comment) {
            assert!(!has_hazard(&page), "{page:?}");
        }
    }

    /// A module whose name, type, value, signature and doc comments all carry `HOSTILE`, and
    /// whose type comment fences an example under an info string.
    fn hostile_module() -> ModuleDoc {
        ModuleDoc {
            name: format!("Evil{HOSTILE}\nfake"),
            kind: ModuleKind::Local,
            comment: format!("Module **doc** {HOSTILE}"),
            unions: vec![UnionDoc {
                name: format!("T{HOSTILE}\nfake"),
                params: 1,
                shape: TypeShape::Union(Vec::new()),
                comment: format!("Type doc.\n\n```fence-info-word\nexample {HOSTILE}\n```\n"),
            }],
            values: vec![ValueDoc {
                name: format!("f{HOSTILE}\nfake"),
                signature: ValueSignature::Written(format!("Int{HOSTILE}\nfake")),
                comment: format!("Value doc {HOSTILE}"),
            }],
        }
    }

    /// A module page reads every doc comment as Markdown through the one renderer: no hazard
    /// survives, emphasis markers and a fence's info string are not printed raw.
    #[test]
    fn module_page_renders_doc_comments_inert() {
        let module = hostile_module();
        let docs = DocsJson {
            version: DOCS_JSON_VERSION,
            modules: vec![module.clone()],
            disclosure: None,
        };
        let index = AnchorIndex::build(&docs);
        for palette in [&Palette::PLAIN, &Palette::COLOR] {
            for width in [Width::NO_WRAP, Width::DEFAULT] {
                let page = unpainted(module_page(&module, &index, width, palette).as_str());
                assert!(!has_hazard(&page), "{page:?}");
                assert!(
                    !page.contains("52;c") && !page.contains("http://x"),
                    "{page:?}"
                );
                assert!(!page.contains("**"), "emphasis printed raw: {page:?}");
                assert!(
                    !page.contains("fence-info-word"),
                    "fence info printed: {page:?}"
                );
                assert!(page.contains("Value doc pre"), "{page:?}");
            }
        }
    }

    /// A member's `--plain` heading is one inert line, whatever its module's name holds.
    #[test]
    fn member_plain_heading_is_one_inert_line() {
        let module = hostile_module();
        let member = module
            .values
            .first()
            .map(|v| v.name.clone())
            .unwrap_or_default();
        let shown = shown_member(&module, &member);
        let plain = member_plain(&shown);
        assert!(!has_hazard(plain.as_str()), "{:?}", plain.as_str());
        let heading = plain.as_str().lines().next().unwrap_or_default();
        assert!(
            heading.starts_with("Evil") && heading.contains(" : Int"),
            "{:?}",
            plain.as_str()
        );
        assert!(
            plain
                .as_str()
                .lines()
                .nth(1)
                .is_some_and(|l| l.starts_with("Value doc")),
            "{:?}",
            plain.as_str()
        );
    }

    /// The `--check` coverage report is one inert line per gap, whatever a module name holds.
    #[test]
    fn coverage_report_is_one_inert_line_per_gap() {
        let gaps = [
            Undocumented {
                module: format!("Evil{HOSTILE}\nfake"),
                name: "f".to_owned(),
            },
            Undocumented {
                module: "Ok".to_owned(),
                name: "g".to_owned(),
            },
        ];
        let report = coverage_report(&gaps, 2);
        assert!(!has_hazard(report.as_str()), "{:?}", report.as_str());
        assert_eq!(report.as_str().lines().count(), 4, "{:?}", report.as_str());
    }

    /// The module `--plain` listing is one inert line per entry, whatever a name or a signature
    /// holds.
    #[test]
    fn module_plain_is_one_inert_line_per_entry() {
        let module = hostile_module();
        let out = module_plain(&module);
        assert_eq!(out.lines().count(), 2, "{out:?}");
        assert!(!has_hazard(&out), "{out:?}");
        assert!(out.starts_with("type T"), "{out:?}");
    }

    /// The `--plain` module list is one inert line per module, whatever a file name holds.
    #[test]
    fn module_list_plain_is_one_inert_line_per_name() {
        let hostile = format!("Evil{HOSTILE}\nfake");
        let names = [hostile, "Ipe.List".to_owned()];
        let out = module_list_plain(&names.iter().collect::<Vec<&String>>());
        assert_eq!(out.lines().count(), 2, "{out:?}");
        assert!(!has_hazard(&out), "{out:?}");
    }

    #[test]
    fn indented_doc_comment_example_is_code() {
        let page = doc_page(
            &TerminalLine::sanitize("t"),
            None,
            "Use it:\n\n    f 1\n",
            Width::NO_WRAP,
            &Palette::PLAIN,
        );
        assert_eq!(page.as_str(), "t\n\nUse it:\n\n  f 1\n");
    }
}
