#![forbid(unsafe_code)]
//! Refuses every tracked mention of a verb form the CLI no longer accepts.
//!
//! Two rules share this file. The verb rule below covers the build verbs. The
//! retired-spelling rule covers every name in
//! [`ipe::help::RETIRED_SPELLINGS`], the project checks grouped under
//! `ipe check`: it reads every tracked file except the PROSE set, the generated
//! changelog and this scan, and refuses the binary followed by a retired name,
//! the same name as a quoted argument beside the binary or first in an argument
//! list of the CLI crates, the name carrying one of its flags, its old JSON
//! schema name, and the unmistakable names alone in backticks. A bare `fmt`,
//! `lint` or `verify` is cargo, Rust or CI vocabulary and is not matched.
//!
//! The build, run, and watch verbs live under `dev`, and the shipping verbs
//! under `release`; the bare forms are refused at parse time. A doc, script,
//! template, or comment that still spells a bare form teaches a command that
//! fails, so this scan walks the tracked tree (`git ls-files`, minus the
//! trees that carry a reader-facing spelling) and fails on each line that
//! names the `ipe` binary followed by a bare `build`, `run`, `exec`, `watch`,
//! or `eject`, or by `release` and anything but one of its verbs. The six
//! grouped build verbs take a project directory, never a file, so one of them
//! followed by an argument naming an `.ipe` file is refused too; the
//! `ipe check` subcommands still take a module file.
//!
//! The verb rule reads only the trees it lists. A tracked tree it neither lists nor
//! sets aside is refused, so a new tree cannot slip past unscanned; the files
//! it sets aside are history or licensing text that no build or test reads,
//! the PROSE set (read from `e2e_support::prose`) first among them, since a
//! PROSE-only change skips this check.
//!
//! The binary is every spelling a command line opens with: `ipe`, `ipe.exe`,
//! a quoted one, and a shell variable naming it (`$IPE`, `"$ipe_bin"`,
//! `${IPEC_BIN}`), separated from the verb by any run of blanks. A backticked
//! `` `ipe` `` is also the binary's name in prose ("an `ipe` build"), so it
//! counts as a command only when an argument follows the verb.
//!
//! Exemptions name a file exactly, and a companion test fails once an exempt
//! file stops matching, so an exemption cannot outlive its reason. The
//! transcript goldens snapshot stdout only and a refusal prints to stderr, so
//! no refusal transcript spells a refused form and none is exempt.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use e2e_support::prose::ProseSet;
use ipe::CliError;
use ipe::help::RETIRED_SPELLINGS;
use ipe::io_bounded::{SOURCE_READ_CAP, read_leaf_capped};

/// Files allowed to spell a refused form: this scan, whose fixtures must.
const EXEMPT: &[&str] = &["src/ipe-cli/tests/verb_prose_ratchet.rs"];

/// The generated release history, which the retired-spelling rule sets aside.
const CHANGELOG: &str = "CHANGELOG.md";

/// Lines matching the retired-spelling rule that name no command, as exact
/// `(file, trimmed line)` pairs.
const FALSE_POSITIVES: &[(&str, &str)] = &[
    // A crate name paired with the compiler surface it covers.
    (
        "src/ipe-cli/src/coverage/compiler_surface.rs",
        "(\"ipe_lint\", \"lint\"),",
    ),
    // Test binary names paired with their crate, not command lines.
    (
        "tools/e2e-support/tests/suite/test_binaries.rs",
        "(\"ipe\", \"capabilities\", Reason::Unconsolidated),",
    ),
    (
        "tools/e2e-support/tests/suite/test_binaries.rs",
        "(\"ipe\", \"fmt\", Reason::Unconsolidated),",
    ),
    (
        "tools/e2e-support/tests/suite/test_binaries.rs",
        "(\"ipe\", \"lint\", Reason::Unconsolidated),",
    ),
];

/// The crate trees whose argument lists spell argv without naming the binary.
const CLI_CRATES: &[&str] = &["src/ipe-cli/", "src/lsp/", "src/ipe-docs/"];

/// The flags a retired name was written with.
const RETIRED_FLAGS: &[&str] = &["--fix", "--check", "--stdin", "--yes", "--json", "--plain"];

/// Top-level trees whose every tracked file is scanned.
const SCANNED_TREES: &[&str] = &[
    "src", "tests", "examples", "tools", ".github", "editors", "packages", ".config", ".cargo",
];

/// Subtrees of the documentation tree that are scanned.
const SCANNED_DOCS: &[&str] = &["guide", "reference", "idioms", "topics", "constructs"];

/// Subtrees of the documentation tree that are set aside: decision records,
/// images, and the divergence note.
const SET_ASIDE_DOCS: &[&str] = &["adr", "assets", "divergences-from-elm.md"];

/// The documentation tree.
const DOCS_TREE: &str = "docs";

/// Root files that are scanned; every other root file is configuration,
/// licensing text, or the generated changelog.
const SCANNED_ROOT_FILES: &[&str] = &["README.md", "AGENTS.md", "PRINCIPLES.md", "install.sh"];

/// The PROSE set, read once from the workspace inventory.
static PROSE: LazyLock<Result<ProseSet, String>> = LazyLock::new(|| ProseSet::read(&workspace()));

/// What the scan does with one tracked path.
#[derive(Debug, PartialEq, Eq)]
enum Scope {
    Scanned,
    SetAside,
    Unclassified,
}

/// The scan's decision for the workspace-relative `rel`; a PROSE path is set
/// aside before any table is consulted.
fn scope_of(rel: &str) -> Scope {
    if PROSE.as_ref().is_ok_and(|prose| prose.covers(rel)) {
        return Scope::SetAside;
    }
    let mut parts = rel.split('/');
    let (Some(top), second) = (parts.next(), parts.next()) else {
        return Scope::Unclassified;
    };
    match second {
        None => {
            if SCANNED_ROOT_FILES.contains(&top) {
                Scope::Scanned
            } else {
                Scope::SetAside
            }
        }
        Some(sub) if top == DOCS_TREE => {
            if SCANNED_DOCS.contains(&sub) {
                Scope::Scanned
            } else if SET_ASIDE_DOCS.contains(&sub) {
                Scope::SetAside
            } else {
                Scope::Unclassified
            }
        }
        Some(_) if SCANNED_TREES.contains(&top) => Scope::Scanned,
        Some(_) => Scope::Unclassified,
    }
}

/// Verbs refused when they follow `ipe` directly.
const BARE_VERBS: &[&str] = &["build", "run", "exec", "watch", "eject"];

/// The words that may follow `ipe release`.
const RELEASE_MEMBERS: &[&str] = &["build", "run", "eject", "--help"];

/// The grouped verbs that take a project directory, never a file, by group.
const DIRECTORY_VERBS: &[(&str, &[&str])] = &[
    ("dev", &["build", "run", "watch"]),
    ("release", &["build", "run", "eject"]),
];

/// Ceiling on the number of tracked files the scan reads.
const MAX_FILES: usize = 20_000;

/// Whether `c` is a regex word character.
fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// One spelling of the `ipe` binary in a line.
struct Invocation {
    /// Byte offset where the spelling starts.
    start: usize,
    /// Byte offset just past the spelling.
    end: usize,
    /// Whether the spelling is a backticked `` `ipe` ``, a command only when
    /// an argument follows its verb.
    ticked: bool,
}

/// Every spelling of the `ipe` binary in `line`.
fn invocations(line: &str) -> Vec<Invocation> {
    line.char_indices()
        .filter_map(|(at, c)| match c {
            '$' => variable_end(line, at + c.len_utf8()).map(|end| Invocation {
                start: at,
                end,
                ticked: false,
            }),
            'i' => binary(line, at),
            _ => None,
        })
        .collect()
}

/// The end of a shell variable naming the binary whose name starts at `from`.
///
/// The name is braced or bare, and one of its `_`-separated parts opens with
/// `ipe` in any case (`IPE`, `ipe_bin`, `IPEC_BIN`); a closing quote is part
/// of the spelling.
fn variable_end(line: &str, from: usize) -> Option<usize> {
    let rest = line.get(from..)?;
    let (braced, body) = rest
        .strip_prefix('{')
        .map_or((false, rest), |body| (true, body));
    let len = body.find(|c: char| !is_word(c)).unwrap_or(body.len());
    let name = body.get(..len)?;
    let after = body.get(len..)?;
    let after = if braced {
        after.strip_prefix('}')?
    } else {
        after
    };
    let names_ipe = name.split('_').any(|part| {
        part.get(..3)
            .is_some_and(|head| head.eq_ignore_ascii_case("ipe"))
    });
    names_ipe.then(|| {
        let after = after.strip_prefix(['"', '\'', '`']).unwrap_or(after);
        line.len() - after.len()
    })
}

/// The `ipe` or `ipe.exe` word starting at `at`, with its closing quote.
fn binary(line: &str, at: usize) -> Option<Invocation> {
    let starts_word = line
        .get(..at)?
        .chars()
        .next_back()
        .is_none_or(|c| !is_word(c));
    let rest = line.get(at..)?.strip_prefix("ipe")?;
    if !starts_word {
        return None;
    }
    let rest = rest.strip_prefix(".exe").unwrap_or(rest);
    let (ticked, rest) = rest.strip_prefix('`').map_or_else(
        || (false, rest.strip_prefix(['"', '\'']).unwrap_or(rest)),
        |rest| (true, rest),
    );
    Some(Invocation {
        start: at,
        end: line.len() - rest.len(),
        ticked,
    })
}

/// `text` without its leading blanks, `None` when it has none.
fn after_blanks(text: &str) -> Option<&str> {
    let rest = text.trim_start_matches([' ', '\t']);
    (rest.len() < text.len()).then_some(rest)
}

/// Whether `line` is refused by either rule.
fn refused(line: &str) -> bool {
    refused_verb(line) || retired(line)
}

/// Whether `line` names a refused verb form.
fn refused_verb(line: &str) -> bool {
    invocations(line).iter().any(|inv| {
        let Some(rest) = line.get(inv.end..).and_then(after_blanks) else {
            return false;
        };
        (!inv.ticked || argued(rest))
            && (bare_verb(rest) || foreign_release_word(rest) || file_argued_build_verb(rest))
    })
}

/// Whether `rest` is a grouped build verb whose first argument names an `.ipe` file.
///
/// The argument is the next blank-separated word, without a closing quote,
/// backtick or trailing punctuation.
fn file_argued_build_verb(rest: &str) -> bool {
    DIRECTORY_VERBS.iter().any(|(group, verbs)| {
        let Some(tail) = rest.strip_prefix(group).and_then(after_blanks) else {
            return false;
        };
        verbs.iter().any(|verb| {
            tail.strip_prefix(verb)
                .and_then(after_blanks)
                .is_some_and(|args| {
                    let token = args.split_whitespace().next().unwrap_or_default();
                    let token = token.trim_end_matches(['`', '"', '\'', ',', '.', ';', ':', ')']);
                    Path::new(token)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("ipe"))
                })
        })
    })
}

/// Whether the word opening `rest` is followed by an argument: the end of the
/// line, a flag, a path, a placeholder, a variable, or a quoted word.
fn argued(rest: &str) -> bool {
    argued_tail(rest.trim_start_matches(|c: char| c.is_ascii_alphabetic()))
}

/// Whether `tail`, the text after a verb, opens with an argument or is empty.
fn argued_tail(tail: &str) -> bool {
    let Some(next) = after_blanks(tail) else {
        return tail.is_empty();
    };
    let token = next.split_whitespace().next().unwrap_or_default();
    token.is_empty()
        || token.starts_with(['-', '.', '/', '<', '[', '$', '"', '\''])
        || token.contains('/')
        || Path::new(token)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("ipe"))
}

/// Whether `rest` opens with a whole bare verb.
fn bare_verb(rest: &str) -> bool {
    BARE_VERBS.iter().any(|verb| {
        rest.strip_prefix(verb)
            .is_some_and(|tail| tail.chars().next().is_none_or(|c| !is_word(c)))
    })
}

/// Whether `rest` is `release` and blanks followed by a word not its verb.
///
/// A capitalized word past a run of two or more blanks is the description
/// column of a command listing, not an argument: every verb is lowercase.
fn foreign_release_word(rest: &str) -> bool {
    let Some(gap) = rest.strip_prefix("release") else {
        return false;
    };
    let Some(tail) = after_blanks(gap) else {
        return false;
    };
    let blanks = gap.len().saturating_sub(tail.len());
    if blanks >= 2 && tail.starts_with(|c: char| c.is_ascii_uppercase()) {
        return false;
    }
    let end = tail
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or(tail.len());
    let word = tail.get(..end).unwrap_or_default();
    !RELEASE_MEMBERS.contains(&word)
}

/// `tail` when it continues no word and no hyphenated name.
fn ended(tail: &str) -> Option<&str> {
    tail.chars()
        .next()
        .is_none_or(|c| !is_word(c) && c != '-')
        .then_some(tail)
}

/// The retired names that are a single word.
fn retired_words() -> impl Iterator<Item = &'static str> {
    RETIRED_SPELLINGS
        .iter()
        .map(|(old, _)| *old)
        .filter(|old| !old.contains(' '))
}

/// Whether `line` names a retired spelling in any form one line can show.
fn retired(line: &str) -> bool {
    retired_invocation(line)
        || retired_beside_binary(line)
        || retired_with_flag(line)
        || retired_schema(line)
        || retired_ticked(line)
}

/// Whether the binary is followed by a retired name, past an optional `dev`.
fn retired_invocation(line: &str) -> bool {
    invocations(line).iter().any(|inv| {
        let dotted = line
            .get(..inv.start)
            .is_some_and(|head| head.ends_with('.'));
        let Some(rest) = line.get(inv.end..).and_then(after_blanks) else {
            return false;
        };
        let rest = rest
            .strip_prefix("dev")
            .and_then(after_blanks)
            .unwrap_or(rest);
        !dotted
            && RETIRED_SPELLINGS.iter().any(|(old, _)| {
                rest.strip_prefix(old)
                    .and_then(ended)
                    .is_some_and(|tail| !inv.ticked || argued_tail(tail))
            })
    })
}

/// Whether a name holding `ipe` is followed by a comma and a quoted retired
/// name, as an argument list in any language spells it.
fn retired_beside_binary(line: &str) -> bool {
    line.match_indices("ipe").any(|(at, found)| {
        let rest = line.get(at + found.len()..).unwrap_or_default();
        let rest = rest.trim_start_matches(is_word);
        let rest = rest.strip_prefix(['"', '\'', ']']).unwrap_or(rest);
        rest.trim_start()
            .strip_prefix(',')
            .and_then(|next| next.trim_start().strip_prefix(['"', '\'']))
            .is_some_and(|quoted| {
                retired_words().any(|word| {
                    quoted
                        .strip_prefix(word)
                        .is_some_and(|tail| tail.starts_with(['"', '\'']))
                })
            })
    })
}

/// Whether a retired name carries one of its flags without `check` or `cargo`
/// before it.
fn retired_with_flag(line: &str) -> bool {
    retired_words().any(|word| {
        line.match_indices(word).any(|(at, _)| {
            let head = line.get(..at).unwrap_or_default();
            let flagged = line
                .get(at + word.len()..)
                .and_then(after_blanks)
                .is_some_and(|tail| {
                    RETIRED_FLAGS
                        .iter()
                        .any(|flag| tail.strip_prefix(flag).and_then(ended).is_some())
                });
            flagged
                && !head.ends_with(|c: char| is_word(c) || matches!(c, '-' | '/' | '.' | '$'))
                && !head.ends_with("check ")
                && !after_cargo(head)
        })
    })
}

/// Whether `head` ends with `cargo`, or `cargo +toolchain`, and blanks.
fn after_cargo(head: &str) -> bool {
    let blanks = [' ', '\t'];
    let trimmed = head.trim_end_matches(blanks);
    if trimmed.len() == head.len() {
        return false;
    }
    let cargo = |text: &str| {
        text.strip_suffix("cargo")
            .is_some_and(|before| !before.ends_with(|c: char| is_word(c) || c == '-'))
    };
    cargo(trimmed)
        || trimmed.rsplit_once(blanks).is_some_and(|(before, last)| {
            last.starts_with('+') && cargo(before.trim_end_matches(blanks))
        })
}

/// Whether `line` names the JSON schema of a retired name.
fn retired_schema(line: &str) -> bool {
    retired_words().any(|word| line.contains(&format!("ipe.cli.{word}/")))
}

/// Whether a retired name that is no ordinary word opens a backticked span.
fn retired_ticked(line: &str) -> bool {
    RETIRED_SPELLINGS
        .iter()
        .filter(|(old, _)| old.contains(['-', ' ']))
        .any(|(old, _)| {
            line.match_indices(&format!("`{old}"))
                .any(|(at, found)| line.get(at + found.len()..).and_then(ended).is_some())
        })
}

/// The line numbers where an argument list of a CLI crate opens with a retired
/// name, read over the whole text so a list split across lines counts.
fn retired_argv(text: &str) -> Vec<usize> {
    let line_of = |at: usize| text.get(..at).map_or(0, |head| head.matches('\n').count()) + 1;
    let mut lines: Vec<usize> = retired_words()
        .flat_map(|word| {
            text.match_indices(&format!("\"{word}\""))
                .filter(|(at, _)| {
                    let head = text.get(..*at).unwrap_or_default().trim_end();
                    head.ends_with('[') || head.ends_with(".arg(")
                })
                .map(|(at, _)| line_of(at))
                .collect::<Vec<_>>()
        })
        .collect();
    for (old, _) in RETIRED_SPELLINGS {
        let Some((group, verb)) = old.split_once(' ') else {
            continue;
        };
        let second = format!("\"{verb}\"");
        lines.extend(
            text.match_indices(&format!("\"{group}\""))
                .filter(|(at, found)| {
                    text.get(at + found.len()..)
                        .and_then(|tail| tail.trim_start().strip_prefix(','))
                        .is_some_and(|tail| tail.trim_start().starts_with(&second))
                })
                .map(|(at, _)| line_of(at)),
        );
    }
    lines.sort_unstable();
    lines
}

/// The `(line number, trimmed line)` of each retired spelling in `text`, the
/// content of the tracked file `rel`.
fn retired_lines<'a>(rel: &str, text: &'a str) -> Vec<(usize, &'a str)> {
    let argv = if rel.ends_with(".rs") && CLI_CRATES.iter().any(|tree| rel.starts_with(tree)) {
        retired_argv(text)
    } else {
        Vec::new()
    };
    text.lines()
        .enumerate()
        .map(|(n, line)| (n + 1, line))
        .filter(|(n, line)| retired(line) || argv.contains(n))
        .map(|(n, line)| (n, line.trim()))
        .collect()
}

/// Whether the retired-spelling rule reads the tracked path `rel`.
fn reads_for_retired(rel: &str) -> bool {
    rel != CHANGELOG
        && !EXEMPT.contains(&rel)
        && !PROSE.as_ref().is_ok_and(|prose| prose.covers(rel))
}

/// The workspace root.
fn workspace() -> PathBuf {
    e2e_support::manifest_dir!().join("../..")
}

/// Every tracked workspace-relative path.
fn listed() -> Vec<String> {
    assert!(
        PROSE.is_ok(),
        "the PROSE inventory must parse: {:?}",
        *PROSE
    );
    let listed = std::process::Command::new("git")
        .arg("-C")
        .arg(workspace())
        .args(["ls-files", "-z"])
        .output();
    assert!(
        matches!(&listed, Ok(out) if out.status.success()),
        "git ls-files must list the workspace checkout: {listed:?}"
    );
    let Ok(listed) = listed else {
        return Vec::new();
    };
    let listed = String::from_utf8(listed.stdout);
    assert!(
        listed.is_ok(),
        "git ls-files listed a non-UTF-8 path: {listed:?}"
    );
    let Ok(listed) = listed else {
        return Vec::new();
    };
    let all: Vec<String> = listed
        .split('\0')
        .filter(|rel| !rel.is_empty())
        .map(str::to_owned)
        .collect();
    assert!(
        all.len() <= MAX_FILES,
        "the tracked tree holds {} files, past the scan ceiling {MAX_FILES}",
        all.len()
    );
    all
}

/// Every tracked workspace-relative path the verb rule covers.
fn tracked() -> Vec<String> {
    let all = listed();
    let unclassified: Vec<&String> = all
        .iter()
        .filter(|rel| scope_of(rel) == Scope::Unclassified)
        .collect();
    assert!(
        unclassified.is_empty(),
        "these tracked paths sit in a tree the verb scan neither scans nor sets \
         aside; classify the tree in `scope_of`'s tables: {unclassified:?}"
    );
    all.into_iter()
        .filter(|rel| scope_of(rel) == Scope::Scanned)
        .collect()
}

/// The text of `path`, `None` for a file that is not UTF-8.
fn text_of(path: &Path) -> Option<String> {
    let read = read_leaf_capped(ipe::PathRole::Module, path, SOURCE_READ_CAP);
    let binary = matches!(
        &read,
        Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
    );
    assert!(
        read.is_ok() || binary,
        "{} must be readable within the source cap: {read:?}",
        path.display()
    );
    read.ok()
}

/// The `file:line` of each refused form in `text`.
fn hits(rel: &str, text: &str) -> Vec<String> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| refused_verb(line))
        .map(|(n, line)| format!("{rel}:{}: {}", n + 1, line.trim()))
        .collect()
}

#[test]
fn tracked_tree_names_no_refused_verb_form() {
    let root = workspace();
    let found: Vec<String> = tracked()
        .iter()
        .filter(|rel| !EXEMPT.contains(&rel.as_str()))
        .filter_map(|rel| text_of(&root.join(rel)).map(|text| hits(rel, &text)))
        .flatten()
        .collect();
    assert!(
        found.is_empty(),
        "these lines name a verb form the CLI refuses; spell the grouped form \
         (`ipe dev build`, `ipe release run`, ...):\n{}",
        found.join("\n")
    );
}

#[test]
fn tracked_tree_names_no_retired_spelling() {
    let root = workspace();
    let mut read = 0_usize;
    let mut found = Vec::new();
    for rel in listed().iter().filter(|rel| reads_for_retired(rel)) {
        let Some(text) = text_of(&root.join(rel)) else {
            continue;
        };
        read += 1;
        found.extend(
            retired_lines(rel, &text)
                .into_iter()
                .filter(|(_, line)| !FALSE_POSITIVES.contains(&(rel.as_str(), *line)))
                .map(|(n, line)| format!("{rel}:{n}: {line}")),
        );
    }
    assert!(read > 0, "the retired-spelling rule read no file");
    assert!(
        found.is_empty(),
        "these lines spell a retired command; write the `ipe check` form:\n{}",
        found.join("\n")
    );
}

#[test]
fn every_false_positive_still_matches() {
    let root = workspace();
    for (rel, line) in FALSE_POSITIVES {
        let text = text_of(&root.join(rel)).unwrap_or_default();
        assert!(
            retired_lines(rel, &text).iter().any(|(_, hit)| hit == line),
            "{rel} no longer holds the false positive {line:?}; drop its entry"
        );
    }
}

#[test]
fn a_retired_name_after_the_binary_is_reported() {
    for line in [
        "ipe type-check src/Main.ipe",
        "ipe dev lint src/Helper.ipe",
        "ipe fmt src/Main.ipe",
        "run `ipe verify`",
        "ipe.exe fix",
        "\"$ipe_bin\" capabilities",
        "${IPE} health",
        "ipe doc check .",
        "`ipe` lint src/Main.ipe",
    ] {
        assert!(retired_invocation(line), "{line:?} must be reported");
    }
    for line in [
        "ipe fixture",
        "ipe lint-free",
        "gitignore.ipe fmt",
        "the `ipe` fmt step",
        "ipe check format",
    ] {
        assert!(!retired_invocation(line), "{line:?} must not be reported");
    }
}

#[test]
fn a_retired_name_beside_the_binary_in_an_argument_list_is_reported() {
    for line in [
        "[ipe_bin, \"fmt\", d]",
        "run(ipe, 'health')",
        "subprocess.run([env[ipe], \"lint\"])",
    ] {
        assert!(retired_beside_binary(line), "{line:?} must be reported");
    }
    assert!(!retired_beside_binary("[ipe_bin, \"check\", \"format\"]"));
}

#[test]
fn a_retired_name_opening_a_cli_argument_list_is_reported() {
    let text = "run(&[\"type-check\"]);\ncmd.arg(\"verify\");\nrun(&[\n    \"lint\",\n]);\nrun(&[\"doc\", \"check\"]);";
    assert_eq!(retired_argv(text), vec![1, 2, 4, 6]);
    assert_eq!(
        retired_lines("src/ipe-cli/tests/x.rs", "run(&[\"fmt\"]);"),
        vec![(1, "run(&[\"fmt\"]);")]
    );
    assert!(retired_lines("src/compiler/x.rs", "run(&[\"fmt\"]);").is_empty());
    assert!(retired_argv("run(&[\"check\", \"lint\"]);").is_empty());
}

#[test]
fn a_retired_name_with_its_flag_is_reported() {
    for line in ["run fmt --check first", "`lint --fix`", "health --json"] {
        assert!(retired_with_flag(line), "{line:?} must be reported");
    }
    for line in [
        "cargo fmt --check",
        "cargo +nightly fmt --check",
        "ipe check lint --fix",
        "types --fix --yes",
        "scripts/lint --json",
    ] {
        assert!(!retired_with_flag(line), "{line:?} must not be reported");
    }
}

#[test]
fn a_retired_schema_name_is_reported() {
    assert!(retired_schema("\"schema\":\"ipe.cli.fmt/1\""));
    assert!(!retired_schema("\"schema\":\"ipe.cli.check-format/1\""));
}

#[test]
fn a_retired_name_in_backticks_is_reported() {
    for line in ["the `type-check` errors", "the `doc check` gate"] {
        assert!(retired_ticked(line), "{line:?} must be reported");
    }
    for line in [
        "the `lint` job",
        "a `type-checker`",
        "the `check docs` gate",
    ] {
        assert!(!retired_ticked(line), "{line:?} must not be reported");
    }
}

#[test]
fn the_retired_rule_sets_aside_only_prose_the_changelog_and_this_scan() {
    assert!(reads_for_retired("Cargo.toml"));
    assert!(reads_for_retired("newtree/file.md"));
    assert!(!reads_for_retired(CHANGELOG));
    assert!(!reads_for_retired("CONTRIBUTING.md"));
    assert!(!reads_for_retired(
        "src/ipe-cli/tests/verb_prose_ratchet.rs"
    ));
}

#[test]
fn every_exempt_file_still_matches() {
    let root = workspace();
    let tracked = tracked();
    for rel in EXEMPT {
        assert!(
            tracked.iter().any(|t| t == rel),
            "exempt file {rel} is not tracked"
        );
        let text = text_of(&root.join(rel));
        assert!(
            text.is_some_and(|text| !hits(rel, &text).is_empty()),
            "exempt file {rel} no longer names a refused form; drop its exemption"
        );
    }
}

#[test]
fn a_tree_outside_every_table_is_unclassified() {
    for rel in [
        "newtree/file.md",
        "docs/newdocs/page.md",
        "docs/page.md",
        ".hidden/x",
    ] {
        assert_eq!(scope_of(rel), Scope::Unclassified, "{rel}");
    }
}

#[test]
fn each_table_routes_its_paths() {
    assert_eq!(scope_of("src/ipe-cli/src/main.rs"), Scope::Scanned);
    assert_eq!(scope_of("docs/guide/file.md"), Scope::Scanned);
    assert_eq!(scope_of("README.md"), Scope::Scanned);
    assert_eq!(
        scope_of(&format!("{DOCS_TREE}/adr/0007-x.md")),
        Scope::SetAside
    );
    assert_eq!(
        scope_of(&format!("{DOCS_TREE}/assets/logo.svg")),
        Scope::SetAside
    );
    assert_eq!(scope_of("Cargo.toml"), Scope::SetAside);
}

#[test]
#[allow(clippy::panic)] // a PROSE inventory that fails to parse fails the test, never skips it
fn every_prose_shape_is_set_aside() {
    let prose = match PROSE.as_ref() {
        Ok(prose) => prose,
        Err(err) => panic!("the PROSE inventory must parse: {err:?}"),
    };
    for entry in prose.entries() {
        let rel = if entry.ends_with('/') {
            format!("{entry}x.md")
        } else {
            entry.clone()
        };
        assert_eq!(scope_of(&rel), Scope::SetAside, "{rel}");
    }
}

#[test]
fn a_bare_verb_in_prose_is_reported() {
    assert_eq!(
        hits("fixture.md", "ok\nrun `ipe build` now"),
        vec!["fixture.md:2: run `ipe build` now".to_owned()]
    );
    for line in [
        "ipe run src/Main.ipe",
        "ipe exec dist/app",
        "ipe watch",
        "ipe eject out/",
        "`ipe release src/Main.ipe`",
        "ipe release --emit-permissions",
        "ipe release ",
        "ipe.exe build",
        "C:\\bin\\ipe.exe run app",
        "\"$ipe_bin\" run src/Main.ipe",
        "$IPE build",
        "${IPE_BIN} watch",
        "\"$IPEC_BIN\" build src/Main.ipe --out out/rust",
        "ipe  build",
        "ipe\trun",
        "\"ipe\" eject out/",
        "`ipe` build src/Main.ipe",
        "`ipe` run Main.ipe",
        "`ipe` build --target wasm",
        "`ipe` exec",
        "$IPE release  src/Main.ipe",
        "ipe release  publish",
        "ipe release The artifact",
        "ipe dev run src/Main.ipe",
        "ipe release build src/Main.ipe",
    ] {
        assert!(refused(line), "{line:?} must be reported");
    }
}

/// A grouped build verb given a module file or a `package.ipe` is reported, each of the six.
#[test]
fn a_build_verb_given_a_file_is_reported() {
    assert_eq!(
        hits("fixture.md", "ok\nipe dev build src/Main.ipe"),
        vec!["fixture.md:2: ipe dev build src/Main.ipe".to_owned()]
    );
    for line in [
        "ipe dev build package.ipe",
        "ipe dev watch Main.ipe --port 8000",
        "run `ipe release eject src/Main.ipe` once",
        "ipe release run src/Main.ipe.",
        "\"$IPE\" dev build \"$dir/package.ipe\" --out out",
        "${IPEC_BIN} release build tests/golden/x/src/Main.ipe",
        "ipe.exe dev  run  SRC/MAIN.IPE",
    ] {
        assert!(refused(line), "{line:?} must be reported");
    }
}

#[test]
fn a_grouped_verb_is_not_reported() {
    for line in [
        "run `ipe dev build` now",
        "ipe dev run",
        "ipe dev build . --out out",
        "ipe release build examples/app",
        "ipe check types src/Main.ipe",
        "ipe check lint",
        "ipe check format --fix",
        "cargo fmt --check",
        "ipe dev build --target wasm",
        "ipe dev build web client",
        "ipe release run dist/app",
        "ipe release eject out/",
        "ipe release --help",
        "recipe builds",
        "pipe run",
        "ipe builder",
        "ipe release",
        "ipe.exe dev build",
        "\"$ipe_bin\" dev run .",
        "$IPE release build",
        "${IPEC_BIN} release run dist/app",
        "ipe  dev  build",
        "ipe release  build",
        "    ipe release  The production artifact — build, run, or eject it.",
        "$RECIPE build",
        "$PIPELINE run",
        "$CARGO build",
        "ipe.example run",
        "a missing entry fails at `ipe` build time",
        "One `ipe` run of the parity serializer",
        "the `ipe` build-tools compile once",
        "one `ipe` build: the producer",
    ] {
        assert!(!refused(line), "{line:?} must not be reported");
    }
}
