#![forbid(unsafe_code)]
//! Raw-source extraction of stdlib documentation.
//!
//! Two documentation-comment conventions coexist in the embedded `.ipe`
//! stdlib sources:
//!
//! - The block form `{-| … -}` immediately above a declaration. The parser
//!   attaches this to the declaration's `doc` field, so it is available from
//!   the AST.
//! - The line form `-- | …` (with `--` continuation lines) immediately above a
//!   declaration. The parser treats these as ordinary comments and discards
//!   them, so they never reach the AST.
//!
//! Most stdlib modules use the line form, so an AST-only view sees no
//! documented symbols for them. This module recovers both the module-level
//! header comment and each declaration's `-- |` doc block straight from the
//! raw source text, keyed by the declaration name, so the documentation
//! surfaces regardless of which comment style a module happens to use.
//!
//! Both forms are read from a declaration's leading block
//! ([`ipe_parse::LeadingBlock`]): the contiguous comment lines right above it,
//! the same block whose lint directives suppress findings there. A directive
//! line in the block never detaches the doc and is never part of its body.
//!
//! The extractor never authors prose: it only relays comment text and the
//! `name : Type` signature line exactly as they appear in the source.

use ipe_diagnostics::Span;
use ipe_parse::LeadingBlocks;
use ipe_stdlib::{Role, STDLIB, StdTier};

/// A single documented export of a stdlib module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportDoc {
    /// The export's name within the module (e.g. `sha256`).
    pub name: String,
    /// The `name : Type` signature line as written in the source, when the
    /// declaration carries a type annotation; `None` for a declaration with no
    /// annotation (rare in the stdlib).
    pub signature: Option<String>,
    /// The declaration's documentation body, gathered from either a `{-| … -}`
    /// block or a `-- |` line block. `None` when the declaration is
    /// undocumented.
    pub doc: Option<String>,
}

/// A stdlib module's documentation, extracted from its raw source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleDoc {
    /// The dotted module name, e.g. `Ipe.Http`.
    pub dotted: String,
    /// The short module name with the `Ipe.` prefix stripped, e.g. `Http`.
    pub short: String,
    /// The module-level header documentation (the leading comment block above
    /// the `module` keyword), or `None` when the module has no header comment.
    pub module_doc: Option<String>,
    /// Every top-level declaration the module defines, in source order.
    pub exports: Vec<ExportDoc>,
    /// This module's presentation tier (public API, or a low-level port
    /// layer). Carried straight from the `COMPILED_STD_MODULES` row that
    /// named it — [`extract_module_doc`] alone has no row to read, so it
    /// defaults to [`StdTier::Public`]; [`all_module_docs`] overwrites that
    /// default with the row's own tier for every compiled-source module.
    pub tier: StdTier,
}

/// Extract documentation for every registered stdlib module that carries a
/// source, one per [`STDLIB`] row, sorted by short module name.
#[must_use]
pub fn all_module_docs() -> Vec<ModuleDoc> {
    let mut out: Vec<ModuleDoc> = STDLIB
        .iter()
        .filter(|row| row.is_documented())
        .filter_map(|row| {
            let mut doc = extract_module_doc(row.dotted, row.source()?);
            // The tier is this row's own typed field, never re-derived from
            // `dotted`'s spelling.
            if let Role::Compiled { tier, .. } | Role::CompiledVeneer { tier, .. } = row.role {
                doc.tier = tier;
            }
            Some(doc)
        })
        .collect();
    out.sort_by(|a, b| a.short.cmp(&b.short));
    out
}

/// Partition reference-index modules into the public API and the low-level
/// port layers, by each module's `tier` field alone — never by matching
/// `.Internals` against its name.
///
/// Returns `(public, port_layers)`.
#[must_use]
pub fn group_by_tier(modules: &[ModuleDoc]) -> (Vec<&ModuleDoc>, Vec<&ModuleDoc>) {
    modules
        .iter()
        .partition(|m| matches!(m.tier, StdTier::Public))
}

/// Extract documentation for one module from its dotted name and raw source.
///
/// The returned [`ModuleDoc::tier`] defaults to [`StdTier::Public`] — this
/// function has no `COMPILED_STD_MODULES` row to read a real tier from.
/// [`all_module_docs`] overwrites the default with the row's own tier for
/// every compiled-source module.
#[must_use]
pub fn extract_module_doc(dotted: &str, source: &str) -> ModuleDoc {
    let short = ipe_intern::stdlib_short_name(dotted).to_owned();
    let scanned = Scanned::of(source);
    let module_doc = extract_module_header(&scanned).map(|doc| doc.body);
    let derived = ipe_kernels::DERIVED_MEMBERS
        .iter()
        .filter(|member| member.module == dotted)
        .map(|member| ExportDoc {
            name: member.name.to_owned(),
            signature: Some(format!("{} : {}", member.name, member.signature)),
            doc: Some(member.doc.to_owned()),
        });
    let exports = extract_exports(&scanned)
        .into_iter()
        .map(|export| ExportDoc {
            name: export.name,
            signature: export.signature,
            doc: export.doc.map(|doc| doc.body),
        })
        .chain(derived)
        .collect();
    ModuleDoc {
        dotted: dotted.to_owned(),
        short,
        module_doc,
        exports,
        tier: StdTier::Public,
    }
}

/// A documentation body together with the source line its first line sits on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocText {
    /// The 1-based source line of the body's first line; every later body
    /// line sits on the next source line, so body line `k` is source line
    /// `line + k - 1`.
    pub line: usize,
    /// The documentation body, exactly as [`extract_module_doc`] serves it.
    pub body: String,
}

/// Whose documentation a [`DocText`] is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocOwner {
    /// The module header's own comment.
    Module,
    /// The comment above the named export.
    Export(String),
}

/// Every documentation body [`extract_module_doc`] serves for `source`.
///
/// The module header comes first, then each export in `exposing` order, each
/// with the source line it starts on.
#[must_use]
pub fn served_doc_texts(source: &str) -> Vec<(DocOwner, DocText)> {
    let scanned = Scanned::of(source);
    extract_module_header(&scanned)
        .map(|doc| (DocOwner::Module, doc))
        .into_iter()
        .chain(
            extract_exports(&scanned)
                .into_iter()
                .filter_map(|export| export.doc.map(|doc| (DocOwner::Export(export.name), doc))),
        )
        .collect()
}

/// One module source, read once through the lexer.
struct Scanned<'s> {
    /// The source as written.
    source: &'s str,
    /// The source with every comment and literal blanked ([`code_only`]): a
    /// head, the `module` line and the `exposing` list are found here, so text
    /// inside a comment or a string is never read as code.
    code: String,
    /// The source's leading blocks; `None` when it does not lex.
    blocks: Option<LeadingBlocks>,
}

impl<'s> Scanned<'s> {
    fn of(source: &'s str) -> Self {
        Self {
            source,
            code: code_only(source),
            blocks: ipe_parse::try_leading_blocks(source),
        }
    }
}

/// The declaration starting at byte `start` of `source`, on one line.
///
/// The declaration is its first line and every following line that is blank or
/// indented, with comments dropped and each whitespace run one space. String
/// and char literals are dropped too, so this reads type declarations, which
/// hold none. `None` when `start` is past `source` or no code follows it.
#[must_use]
pub fn declaration_block(source: &str, start: usize) -> Option<String> {
    block_at(&code_only(source), start)
}

/// Every top-level declaration `source` heads, by name, each on one line as
/// [`declaration_block`] reads it: a value's annotation, or a type's whole
/// declaration.
#[must_use]
pub fn declarations(source: &str) -> std::collections::HashMap<String, String> {
    let code = code_only(source);
    let mut found = std::collections::HashMap::new();
    let mut offset = 0;
    for line in code.split_inclusive('\n') {
        if let Some((name, _)) = declaration_head(line.trim_end_matches(['\n', '\r']))
            && !found.contains_key(&name)
            && let Some(block) = block_at(&code, offset)
        {
            found.insert(name, block);
        }
        offset += line.len();
    }
    found
}

/// [`declaration_block`] over text already reduced by [`code_only`].
fn block_at(code: &str, start: usize) -> Option<String> {
    let block: String = code
        .get(start..)?
        .split_inclusive('\n')
        .enumerate()
        .take_while(|(index, line)| *index == 0 || line.starts_with(char::is_whitespace))
        .map(|(_, line)| line)
        .collect();
    let folded = block.split_whitespace().collect::<Vec<_>>().join(" ");
    (!folded.is_empty()).then_some(folded)
}

/// `source` with every byte the lexer reads as a comment, a string or a char
/// literal replaced by a space, line ends kept.
///
/// The result has `source`'s byte length, and every char boundary of `source`
/// is one of the result, so a byte offset found in it indexes `source` too.
/// The regions are the lexer's own ([`ipe_parse::lexical_regions`]), so a
/// `--` inside a string or a `{- ( -}` inside a list is never code
/// (BUG-CLASSES 8ck). A region whose bounds do not slice `source` is
/// blanked, never copied.
fn code_only(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut at = 0usize;
    for region in ipe_parse::lexical_regions(source) {
        let hi = (region.span.hi as usize).min(source.len());
        if hi <= at {
            continue;
        }
        let lo = (region.span.lo as usize).clamp(at, hi);
        let gap = source.get(at..lo);
        let text = source.get(lo..hi);
        match (gap, text, region.context) {
            (Some(gap), Some(text), ipe_parse::PositionContext::Code) => {
                out.push_str(gap);
                out.push_str(text);
            }
            (Some(gap), Some(text), _) => {
                out.push_str(gap);
                blank_into(&mut out, text);
            }
            _ => out.extend(std::iter::repeat_n(' ', hi - at)),
        }
        at = hi;
    }
    match source.get(at..) {
        Some(rest) => blank_into(&mut out, rest),
        None => out.extend(std::iter::repeat_n(' ', source.len().saturating_sub(at))),
    }
    out
}

/// Append `text` to `out` as spaces of the same byte width, line ends kept.
fn blank_into(out: &mut String, text: &str) {
    for c in text.chars() {
        if c == '\n' {
            out.push('\n');
        } else {
            out.extend(std::iter::repeat_n(' ', c.len_utf8()));
        }
    }
}

/// One export's head and its documentation with its source line.
struct SourcedExport {
    name: String,
    signature: Option<String>,
    doc: Option<DocText>,
}

/// Parse the names listed in the module's `exposing ( … )` clause, in source
/// order. Type exports keep just the bare type name (a trailing `(..)` or
/// `(A, B)` constructor spec is dropped). Returns `None` for an `exposing (..)`
/// clause (export-everything) so the caller lists every declaration instead.
fn parse_exposing(code: &str) -> Option<Vec<String>> {
    // `code` is the source with comments and literals blanked, so the
    // `module` line, the `exposing` keyword and every paren below are code:
    // a section comment interleaved in a multi-line list, a header comment
    // whose prose says "module", and a `(` inside a comment are all spaces.
    let (_, module_kw) = module_line(code)?;
    let exposing_kw = code.get(module_kw..)?.find("exposing")? + module_kw;
    let open = code.get(exposing_kw..)?.find('(')? + exposing_kw;
    // Match the closing paren of the exposing clause (it may span lines).
    let mut depth = 0usize;
    let mut close = None;
    for (i, c) in code.get(open..)?.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let inner = code.get(open + 1..close)?;
    if inner.trim() == ".." {
        return None;
    }

    // Split on top-level commas only (a `Type(A, B)` constructor spec has its
    // own nested parens).
    let mut names: Vec<String> = Vec::new();
    let mut depth = 0usize;
    let mut token = String::new();
    for c in inner.chars() {
        match c {
            '(' => {
                depth += 1;
                token.push(c);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                token.push(c);
            }
            ',' if depth == 0 => {
                push_exposed_name(&mut names, &token);
                token.clear();
            }
            _ => token.push(c),
        }
    }
    push_exposed_name(&mut names, &token);
    Some(names)
}

/// The 0-based line and the byte offset of the `module` declaration: the
/// first line of `code` whose first word is the keyword `module`.
///
/// `code` is [`code_only`] text, so a comment or a string spelling `module`
/// is blank there and never matches.
fn module_line(code: &str) -> Option<(usize, usize)> {
    let mut offset = 0usize;
    for (idx, line) in code.split_inclusive('\n').enumerate() {
        let opens = line
            .trim_start()
            .strip_prefix("module")
            .is_some_and(|rest| rest.starts_with(char::is_whitespace));
        if opens {
            return Some((idx, offset));
        }
        offset = offset.saturating_add(line.len());
    }
    None
}

/// Push the bare exported name from one `exposing` token (dropping any
/// `(..)` / `(A, B)` constructor spec), when the token is non-empty.
fn push_exposed_name(names: &mut Vec<String>, token: &str) {
    let t = token.trim();
    if t.is_empty() {
        return;
    }
    let bare = t.split('(').next().unwrap_or(t).trim();
    if !bare.is_empty() {
        names.push(bare.to_owned());
    }
}

/// Extract the module-level header comment: the leading block of the line
/// holding the `module` keyword.
///
/// Both the `-- |`/`--` line form and the `{-| … -}` block form are accepted.
fn extract_module_header(scanned: &Scanned<'_>) -> Option<DocText> {
    let (module_idx, _) = module_line(&scanned.code)?;
    leading_doc(
        scanned.source,
        scanned.blocks.as_ref()?,
        module_idx,
        LineDocRule::Header,
    )
}

/// Extract the module's exported declarations, in `exposing` order.
///
/// A value export is recognised by a `name : Type` signature line (or, absent
/// that, a `name = …` binding) at column 0; a type export by a `type Name` /
/// `type alias Name` declaration at column 0. Each export carries its
/// signature line (values only) and its documentation body, gathered from the
/// `{-| … -}` or `-- |` comment in the declaration's leading block. A source
/// that does not lex (no leading blocks) attaches no doc to any export.
///
/// When the module declares an explicit `exposing ( … )` list, only the listed
/// names are emitted, in list order. A module with `exposing (..)` (none do at
/// present) falls back to every declaration in source order.
fn extract_exports(scanned: &Scanned<'_>) -> Vec<SourcedExport> {
    // Collect every top-level declaration head, keyed by name, first
    // occurrence wins (a `name : T` signature precedes its `name = …` body).
    let mut decls: std::collections::HashMap<String, SourcedExport> =
        std::collections::HashMap::new();
    let mut source_order: Vec<String> = Vec::new();

    // Heads are found in the code-only text, so a doc comment's example code
    // or a multi-line string's content at column 0 is blank there and never
    // a head; the signature is the line as written.
    for (idx, (code, raw)) in scanned
        .code
        .split('\n')
        .zip(scanned.source.split('\n'))
        .enumerate()
    {
        let Some((name, signature)) = declaration_head(code.strip_suffix('\r').unwrap_or(code))
        else {
            continue;
        };
        if decls.contains_key(&name) {
            continue;
        }
        let signature = signature.map(|_| raw.trim_end().to_owned());
        let doc = scanned
            .blocks
            .as_ref()
            .and_then(|b| leading_doc(scanned.source, b, idx, LineDocRule::Declaration));
        source_order.push(name.clone());
        decls.insert(
            name.clone(),
            SourcedExport {
                name,
                signature,
                doc,
            },
        );
    }

    // An explicit `exposing ( … )` list drives both membership and order; a
    // module with `exposing (..)` falls back to declaration source order.
    let order = parse_exposing(&scanned.code).unwrap_or(source_order);
    order
        .into_iter()
        .filter_map(|name| decls.remove(&name))
        .collect()
}

/// If `line` begins a top-level declaration at column 0, return its exported
/// name and, for a value signature line, that full `name : Type` signature.
///
/// Recognises `name : Type` (a value signature), `name arg… = …` / `name = …`
/// (a value binding), and `type Name …` / `type alias Name …` (a type
/// declaration). Indented lines are never declaration heads.
fn declaration_head(line: &str) -> Option<(String, Option<String>)> {
    // Column 0 only: a leading space means a continuation / body line.
    if line.starts_with(char::is_whitespace) {
        return None;
    }

    // `type Name …` / `type alias Name …` — the exported name is the type name.
    if let Some(rest) = line.strip_prefix("type ") {
        let rest = rest.strip_prefix("alias ").unwrap_or(rest).trim_start();
        let name = rest
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        if name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            // A type declaration has no `name : Type` value signature.
            return Some((name.to_owned(), None));
        }
        return None;
    }

    // Value declarations begin with a lowercase identifier at column 0.
    let first = line.chars().next()?;
    if !first.is_ascii_lowercase() {
        return None;
    }

    let ident_end = line
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_'))
        .map_or(line.len(), |(i, _)| i);
    let name = &line[..ident_end];
    // A reserved word at column 0 never heads a value declaration; any other
    // name (`port`, `where`) is an ordinary value, per the lexer's own table.
    if name.is_empty() || ipe_parse::is_keyword(name) {
        return None;
    }
    let rest = line[ident_end..].trim_start();

    if rest.starts_with(':') {
        // `name : Type` — a signature line. Keep the whole line as the
        // signature text.
        return Some((name.to_owned(), Some(line.trim_end().to_owned())));
    }
    if rest == "="
        || rest.starts_with("= ")
        || rest.starts_with(|c: char| c.is_ascii_alphanumeric())
    {
        // `name = …` or `name arg … = …` — a binding with no separate
        // signature line.
        return Some((name.to_owned(), None));
    }
    None
}

/// Which `--` comment lines of a leading block may form a line-form doc.
#[derive(Clone, Copy)]
enum LineDocRule {
    /// The module header: every comment line of the block.
    Header,
    /// A declaration: the block's lines from the first one below its last
    /// section rule that opens with `-- |`; lines above are ordinary comments.
    Declaration,
}

/// The documentation body in the leading block of 0-based source line `line`.
///
/// The block's `{-| … -}` doc comment wins. Absent one, the line-form body is
/// the run of comment lines `rule` admits, with any `ipe-lint:` directive
/// lines above it skipped and the run ending at the first directive line
/// below its start, so the body's lines stay consecutive source lines.
fn leading_doc(
    source: &str,
    blocks: &LeadingBlocks,
    line: usize,
    rule: LineDocRule,
) -> Option<DocText> {
    let block = blocks.above(line);
    if let Some(doc) = block.doc {
        return doc_comment_text(source, blocks, doc);
    }
    let comments: Vec<(usize, &str)> = block
        .line_comments
        .iter()
        .map(|span| {
            let text = source.get(span.lo as usize..span.hi as usize).unwrap_or("");
            (blocks.line_of(span.lo), text.trim_end())
        })
        .collect();
    let admitted = match rule {
        LineDocRule::Header => comments.as_slice(),
        LineDocRule::Declaration => {
            let below_rule = comments
                .iter()
                .rposition(|(_, text)| is_section_rule(text))
                .map_or(0, |at| at + 1);
            let below = comments.get(below_rule..).unwrap_or(&[]);
            let opens = below
                .iter()
                .position(|(_, text)| text.starts_with("-- |"))?;
            below.get(opens..).unwrap_or(&[])
        }
    };
    let from = admitted.iter().position(|(_, text)| !is_directive(text))?;
    let body = admitted.get(from..).unwrap_or(&[]);
    let to = body
        .iter()
        .position(|(_, text)| is_directive(text))
        .unwrap_or(body.len());
    gather_line_doc(body.get(..to).unwrap_or(&[]))
}

/// Whether a `--` comment's text is an `ipe-lint:` directive, not prose.
fn is_directive(comment: &str) -> bool {
    comment
        .strip_prefix("--")
        .and_then(ipe_parse::lint_directive_body)
        .is_some()
}

/// The body of the `{-| … -}` doc comment at `doc`, delimiters stripped.
fn doc_comment_text(source: &str, blocks: &LeadingBlocks, doc: Span) -> Option<DocText> {
    const OPENER: &str = "{-|";
    let text = source.get(doc.lo as usize..doc.hi as usize)?;
    let inner = text.strip_prefix(OPENER)?.strip_suffix("-}")?;
    let body = inner.trim();
    if body.is_empty() {
        return None;
    }
    let body_at = OPENER.len() + (inner.len() - inner.trim_start().len());
    let newlines_before = text
        .get(..body_at)
        .map_or(0, |head| head.matches('\n').count());
    Some(DocText {
        line: blocks.line_of(doc.lo) + newlines_before + 1,
        body: body.to_owned(),
    })
}

/// Join a run of `-- |` / `--` comment lines into a documentation body.
///
/// Each entry is a comment's 0-based source line and its text; the lines are
/// consecutive. The leading comment markers are stripped and relative
/// structure is preserved.
fn gather_line_doc(block: &[(usize, &str)]) -> Option<DocText> {
    let mut body_lines: Vec<(usize, String)> = Vec::new();
    for &(line, text) in block {
        let t = text.trim_start();
        let stripped = if let Some(rest) = t.strip_prefix("-- |") {
            rest
        } else if let Some(rest) = t.strip_prefix("--") {
            rest
        } else {
            continue;
        };
        // Drop exactly one leading space (the conventional `-- text` gap).
        let stripped = stripped.strip_prefix(' ').unwrap_or(stripped);
        body_lines.push((line + 1, stripped.trim_end().to_owned()));
    }
    // Trim leading/trailing blank lines.
    let kept_from = body_lines.iter().position(|(_, text)| !text.is_empty())?;
    let kept_to = body_lines
        .iter()
        .rposition(|(_, text)| !text.is_empty())
        .map_or(kept_from, |last| last + 1);
    let kept = body_lines.get(kept_from..kept_to)?;
    let line = kept.first()?.0;
    let joined = kept
        .iter()
        .map(|(_, text)| text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if joined.trim().is_empty() {
        None
    } else {
        Some(DocText { line, body: joined })
    }
}

/// A `-- ── … ──` (or `-- ---`) section-rule comment: a visual divider, not
/// documentation.
fn is_section_rule(trimmed: &str) -> bool {
    let after = trimmed.trim_start_matches('-').trim_start();
    // A run of box-drawing or dash rule characters after the `--` marker.
    !after.is_empty()
        && after
            .chars()
            .all(|c| c == '─' || c == '-' || c == '=' || c.is_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Non-keyword names such as `port`/`where` are documented values;
    /// every lexer keyword at column 0 is never a declaration head.
    #[test]
    fn declaration_head_uses_the_lexer_keyword_table() {
        for name in ["port", "where", "alias"] {
            let line = format!("{name} : Int");
            assert_eq!(
                declaration_head(&line).map(|(n, _)| n).as_deref(),
                Some(name),
                "{name:?} must head a value declaration"
            );
        }
        for kw in ipe_parse::KEYWORDS {
            let line = format!("{kw} : Int");
            assert!(declaration_head(&line).is_none(), "{kw:?} headed a decl");
        }
    }

    #[test]
    fn line_doc_and_signature_extracted() {
        let src = "\
module Ipe.Demo exposing (foo)

-- | Adds one to `n`.
foo : Int -> Int
foo n = n + 1
";
        let m = extract_module_doc("Ipe.Demo", src);
        assert_eq!(m.short, "Demo");
        let foo = m
            .exports
            .iter()
            .find(|e| e.name == "foo")
            .expect("foo export");
        assert_eq!(foo.signature.as_deref(), Some("foo : Int -> Int"));
        assert_eq!(foo.doc.as_deref(), Some("Adds one to `n`."));
    }

    /// Each served body names the source line its first line sits on, for
    /// both comment forms and the module header.
    #[test]
    fn served_doc_texts_give_each_bodys_first_source_line() {
        let src = "\
-- | The demo module.
module Ipe.Demo exposing (foo, bar)

{-|
  Adds one.

      foo 1
-}
foo : Int -> Int
foo n = n + 1

-- |
-- Doubles.
bar : Int -> Int
bar n = n * 2
";
        let got: Vec<(DocOwner, usize, String)> = served_doc_texts(src)
            .into_iter()
            .map(|(owner, doc)| (owner, doc.line, doc.body))
            .collect();
        assert_eq!(
            got,
            vec![
                (DocOwner::Module, 1, "The demo module.".to_owned()),
                (
                    DocOwner::Export("foo".to_owned()),
                    5,
                    "Adds one.\n\n      foo 1".to_owned()
                ),
                (
                    DocOwner::Export("bar".to_owned()),
                    13,
                    "Doubles.".to_owned()
                ),
            ]
        );
        let module = extract_module_doc("Ipe.Demo", src);
        let served: Vec<Option<String>> = module.exports.into_iter().map(|e| e.doc).collect();
        assert_eq!(
            served,
            vec![
                Some("Adds one.\n\n      foo 1".to_owned()),
                Some("Doubles.".to_owned())
            ]
        );
    }

    #[test]
    fn block_doc_example_not_mistaken_for_declaration() {
        // The `{-| … -}` doc block contains example code that starts at
        // column 0 with the function name; that must not shadow the real
        // signature line below it.
        let src = "\
module Ipe.Demo exposing (withDefault)

{-| `withDefault fallback result` — the value, or `fallback`.

```ipe
withDefault 0 (Ok 42) --> 42
withDefault 0 (Err e) --> 0
```
-}
withDefault : a -> Result b a -> a
withDefault = Kernel.kernel \"Result_withDefault\"
";
        let m = extract_module_doc("Ipe.Demo", src);
        let wd = m
            .exports
            .iter()
            .find(|e| e.name == "withDefault")
            .expect("withDefault export");
        assert_eq!(
            wd.signature.as_deref(),
            Some("withDefault : a -> Result b a -> a"),
            "the real signature must win over the doc-block example line"
        );
        assert!(
            wd.doc.as_deref().is_some_and(|d| d.contains("fallback")),
            "the block doc must be captured"
        );
    }

    #[test]
    fn exposing_list_with_interleaved_comments() {
        // Section comments interleaved in a multi-line exposing list must not
        // be absorbed into export names or unbalance the paren counter.
        let src = "\
module Ipe.Demo exposing
    ( config
    -- Event constructors (Pii etc.)
    , trackEvent
    , erase
    )

config : Int
config = 0

trackEvent : Int -> Int
trackEvent n = n

erase : Int -> Int
erase n = n
";
        let names = parse_exposing(&code_only(src)).expect("explicit exposing list");
        assert_eq!(names, vec!["config", "trackEvent", "erase"]);
        let m = extract_module_doc("Ipe.Demo", src);
        for want in ["config", "trackEvent", "erase"] {
            assert!(
                m.exports.iter().any(|e| e.name == want),
                "export {want} must survive the interleaved comment"
            );
        }
    }

    #[test]
    fn block_doc_extracted() {
        let src = "\
module Ipe.Demo exposing (foo)

{-| Adds one. -}
foo : Int -> Int
foo n = n + 1
";
        let m = extract_module_doc("Ipe.Demo", src);
        let foo = m.exports.iter().find(|e| e.name == "foo").unwrap();
        assert_eq!(foo.doc.as_deref(), Some("Adds one."));
    }

    #[test]
    fn multiline_line_doc_joined() {
        let src = "\
module Ipe.Demo exposing (foo)

-- | First line.
-- Second line.
foo : Int -> Int
foo n = n
";
        let m = extract_module_doc("Ipe.Demo", src);
        let foo = m.exports.iter().find(|e| e.name == "foo").unwrap();
        assert_eq!(foo.doc.as_deref(), Some("First line.\nSecond line."));
    }

    /// Ordinary comment lines, a titled section header included, may sit above
    /// a declaration's `-- |` doc; they are not part of it.
    #[test]
    fn a_line_doc_opens_at_its_marker_below_ordinary_comments() {
        let src = "\
module Ipe.Demo exposing (foo, bar)

-- ── Titled section ──
-- Notes for whoever edits this section.
-- | Adds one.
-- Wraps on overflow.
foo : Int -> Int
foo n = n + 1

-- Only an ordinary comment.
bar : Int
bar = 1
";
        let m = extract_module_doc("Ipe.Demo", src);
        let doc_of = |name: &str| {
            m.exports
                .iter()
                .find(|e| e.name == name)
                .and_then(|e| e.doc.clone())
        };
        assert_eq!(
            doc_of("foo").as_deref(),
            Some("Adds one.\nWraps on overflow.")
        );
        assert_eq!(doc_of("bar"), None);
    }

    #[test]
    fn section_rule_breaks_doc_run() {
        let src = "\
module Ipe.Demo exposing (foo)

-- ── Section ────
foo : Int -> Int
foo n = n
";
        let m = extract_module_doc("Ipe.Demo", src);
        let foo = m.exports.iter().find(|e| e.name == "foo").unwrap();
        assert_eq!(foo.doc, None, "a section rule is not documentation");
    }

    #[test]
    fn undocumented_export_still_listed_with_signature() {
        let src = "\
module Ipe.Demo exposing (foo)

foo : Int -> Int
foo n = n
";
        let m = extract_module_doc("Ipe.Demo", src);
        let foo = m.exports.iter().find(|e| e.name == "foo").unwrap();
        assert_eq!(foo.doc, None);
        assert_eq!(foo.signature.as_deref(), Some("foo : Int -> Int"));
    }

    #[test]
    fn module_header_extracted() {
        let src = "\
-- | Ipe.Demo — a demo module.
-- More detail here.
module Ipe.Demo exposing (foo)

foo : Int -> Int
foo n = n
";
        let m = extract_module_doc("Ipe.Demo", src);
        assert_eq!(
            m.module_doc.as_deref(),
            Some("Ipe.Demo — a demo module.\nMore detail here.")
        );
    }

    #[test]
    fn signature_line_not_double_counted_as_binding() {
        let src = "\
module Ipe.Demo exposing (foo)

foo : Int -> Int
foo n = n
";
        let m = extract_module_doc("Ipe.Demo", src);
        let count = m.exports.iter().filter(|e| e.name == "foo").count();
        assert_eq!(count, 1, "signature + binding is one export, not two");
    }

    #[test]
    fn only_exposed_names_are_listed() {
        let src = "\
module Ipe.Demo exposing (public)

-- | Public API.
public : Int -> Int
public n = helper n

-- | Internal helper, not exposed.
helper : Int -> Int
helper n = n
";
        let m = extract_module_doc("Ipe.Demo", src);
        let names: Vec<&str> = m.exports.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["public"], "only exposed names appear");
    }

    #[test]
    fn exposed_names_keep_exposing_order() {
        let src = "\
module Ipe.Demo exposing (beta, alpha)

alpha : Int
alpha = 1

beta : Int
beta = 2
";
        let m = extract_module_doc("Ipe.Demo", src);
        let names: Vec<&str> = m.exports.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["beta", "alpha"], "order follows exposing list");
    }

    #[test]
    fn exposed_types_are_listed() {
        let src = "\
module Ipe.Demo exposing (Shade(..), Config, make)

-- | A colour shade.
type Shade = Light | Dark

-- | Configuration record.
type alias Config = { size : Int }

-- | Build a default config.
make : Config
make = { size = 1 }
";
        let m = extract_module_doc("Ipe.Demo", src);
        let names: Vec<&str> = m.exports.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["Shade", "Config", "make"]);
        let shade = m.exports.iter().find(|e| e.name == "Shade").unwrap();
        assert_eq!(shade.doc.as_deref(), Some("A colour shade."));
        assert_eq!(
            shade.signature, None,
            "a type export has no value signature"
        );
    }

    /// A member the compiler derives is an export of its module's page, though
    /// no source declares it, and of no other module.
    #[test]
    fn a_derived_member_is_an_export_of_its_module() {
        let source = "module Ipe.Codec exposing (x)\n\n\nx : Int\nx =\n    1\n";
        let names = |dotted: &str| -> Vec<String> {
            extract_module_doc(dotted, source)
                .exports
                .into_iter()
                .map(|export| export.name)
                .collect()
        };
        assert_eq!(names("Ipe.Codec"), ["x", "auto"]);
        assert_eq!(names("Ipe.Demo"), ["x"]);
    }

    #[test]
    fn all_real_modules_extract_nonempty() {
        let docs = all_module_docs();
        assert!(docs.len() >= 70, "expected the full stdlib module set");
        // Http uses the `-- |` line style; it must now surface exports.
        let http = docs
            .iter()
            .find(|m| m.short == "Http")
            .expect("Http module present");
        assert!(
            http.exports.iter().any(|e| e.doc.is_some()),
            "Http must surface at least one documented export"
        );
        assert!(
            http.exports.iter().any(|e| e.name == "get"),
            "Http must list its `get` export"
        );

        // A module whose header comment contains the word "module" and an
        // `exposing` example must still parse the real `module … exposing`
        // clause, not the prose occurrence.
        let result = docs
            .iter()
            .find(|m| m.short == "Result")
            .expect("Result module present");
        assert!(
            result.exports.iter().any(|e| e.name == "withDefault"),
            "Result must list `withDefault` (header-prose `module`/`exposing` must not mislead the parser)"
        );
    }

    /// The reference index partitions every compiled-source module into the
    /// public group and the port-layer group by its typed `tier` alone: a
    /// `.Internals` module always lands in the port-layer group, and nothing
    /// outside `COMPILED_STD_MODULES`'s port-layer rows ever does.
    #[test]
    fn reference_index_groups_by_tier() {
        let modules = all_module_docs();
        let (public, port_layers) = group_by_tier(&modules);

        assert!(!port_layers.is_empty(), "no port-layer module found");
        for m in &port_layers {
            assert!(
                matches!(m.tier, StdTier::PortLayer { .. }),
                "{} grouped as a port layer but is not tiered PortLayer",
                m.dotted
            );
            assert!(
                m.dotted.ends_with(".Internals"),
                "{} grouped as a port layer but is not spelled `.Internals`",
                m.dotted
            );
        }
        for m in &public {
            assert!(
                matches!(m.tier, StdTier::Public),
                "{} grouped as public but is not tiered Public",
                m.dotted
            );
        }
        assert_eq!(
            public.len() + port_layers.len(),
            modules.len(),
            "every module must land in exactly one group"
        );
    }

    #[test]
    fn header_prose_module_word_does_not_mislead_exposing() {
        let src = "\
-- | This module re-exports things.
-- `import Ipe.Demo exposing (thing)` works.
module Ipe.Demo exposing (thing)

thing : Int
thing = 1
";
        let names: Vec<String> = parse_exposing(&code_only(src)).expect("explicit exposing list");
        assert_eq!(names, vec!["thing".to_owned()]);
    }

    /// The doc served for `foo` when `block` sits right above its signature.
    fn foo_doc_under(block: &str) -> Option<String> {
        let src =
            format!("module Ipe.Demo exposing (foo)\n\n{block}\nfoo : Int -> Int\nfoo n = n\n");
        extract_module_doc("Ipe.Demo", &src)
            .exports
            .into_iter()
            .find(|e| e.name == "foo")
            .and_then(|e| e.doc)
    }

    /// A lint directive between the doc and the signature keeps the doc
    /// attached, in both comment forms and with the directive on either side.
    #[test]
    fn doc_survives_a_directive_between_it_and_the_signature() {
        let directive = "-- ipe-lint: allow prim-param";
        for block in [
            format!("{{-| Adds one. -}}\n{directive}"),
            format!("{directive}\n{{-| Adds one. -}}"),
            format!("-- | Adds one.\n{directive}"),
            format!("{directive}\n-- | Adds one."),
        ] {
            assert_eq!(
                foo_doc_under(&block).as_deref(),
                Some("Adds one."),
                "block {block:?}"
            );
        }
    }

    /// A blank line between the doc and the signature detaches the doc.
    #[test]
    fn a_blank_line_detaches_the_doc() {
        assert_eq!(foo_doc_under("{-| Adds one. -}\n"), None);
        assert_eq!(foo_doc_under("-- | Adds one.\n"), None);
    }

    /// A directive line inside a `-- |` run is never part of the body.
    #[test]
    fn a_directive_is_not_doc_body() {
        let doc = foo_doc_under("-- | Adds one.\n-- ipe-lint: allow prim-param");
        assert_eq!(doc.as_deref(), Some("Adds one."));
        assert_eq!(foo_doc_under("-- ipe-lint: allow prim-param"), None);
    }

    /// Doc markers inside a string literal are code, not a doc comment.
    #[test]
    fn a_doc_marker_in_a_string_is_not_a_doc() {
        assert_eq!(foo_doc_under("marker = \"{-| Adds one. -}\""), None);
    }

    /// Only the doc comment nearest the declaration is its doc: a second one
    /// ends the block.
    #[test]
    fn a_second_doc_comment_is_not_attached_past_the_first() {
        let doc = foo_doc_under("{-| Old. -}\n{-| Adds one. -}");
        assert_eq!(doc.as_deref(), Some("Adds one."));
    }

    /// A source that does not lex serves no doc rather than a guessed one.
    #[test]
    fn an_unlexable_source_serves_no_doc() {
        let src = "module Ipe.Demo exposing (foo)\n\n{-| Adds one. -}\nfoo : Int -> Int\nfoo n = \"open\n";
        let m = extract_module_doc("Ipe.Demo", src);
        assert!(m.exports.iter().all(|e| e.doc.is_none()));
    }

    /// The export names of `src`, in the order `ipe doc` lists them.
    fn export_names(src: &str) -> Vec<String> {
        extract_module_doc("Ipe.Demo", src)
            .exports
            .into_iter()
            .map(|e| e.name)
            .collect()
    }

    /// A comment inside the `exposing` list is never code: neither a `(` in
    /// a block comment nor a `--` inside one unbalances the list, so the
    /// private `hidden` is never listed.
    #[test]
    fn a_comment_inside_the_exposing_list_is_not_code() {
        for list in ["(a {- (old -}, b)", "(a {- -- -}, b)", "(a, {-| ( -} b)"] {
            let src = format!(
                "module Ipe.Demo exposing {list}\n\na : Int\na = 1\n\nb : Int\nb = 2\n\nhidden : Int\nhidden = 3\n"
            );
            assert_eq!(export_names(&src), ["a", "b"], "list {list:?}");
        }
    }

    /// A `module` line inside a block comment is not the module declaration.
    #[test]
    fn a_module_line_in_a_comment_is_not_the_header() {
        let src = "{-\nmodule Fake exposing (x)\n-}\n-- | The real module.\nmodule Ipe.Demo exposing (a)\n\na : Int\na = 1\n\nx : Int\nx = 2\n";
        assert_eq!(export_names(src), ["a"]);
        assert_eq!(
            extract_module_doc("Ipe.Demo", src).module_doc.as_deref(),
            Some("The real module.")
        );
    }

    /// A column-0 line inside a multi-line string is not a declaration head.
    #[test]
    fn a_string_line_at_column_zero_is_not_a_head() {
        let src = "module Ipe.Demo exposing (a, b)\n\na : String\na = \"\"\"\nb : Int\n\"\"\"\n\nb : Bool\nb = True\n";
        let m = extract_module_doc("Ipe.Demo", src);
        let b = m.exports.iter().find(|e| e.name == "b");
        assert_eq!(
            b.and_then(|e| e.signature.as_deref()),
            Some("b : Bool"),
            "the string's content shadowed the real signature"
        );
    }

    /// The code-only text keeps the source's byte length and line ends.
    #[test]
    fn code_only_keeps_offsets_and_line_ends() {
        for src in [
            "a = \"é -- ü\" -- ç\n{- ñ\n -} b = 'x'\n",
            "a = \"open\n",
            "{- open\n",
            "s = \"\"\"x {{ y }} z\"\"\"\n",
        ] {
            let code = code_only(src);
            assert_eq!(code.len(), src.len(), "{src:?}");
            assert_eq!(
                code.matches('\n').count(),
                src.matches('\n').count(),
                "{src:?}"
            );
            for (at, _) in src.char_indices() {
                assert!(code.is_char_boundary(at), "{src:?} at {at}");
            }
        }
        assert_eq!(
            code_only("a = \"x\" -- c\n"),
            format!("a ={}\n", " ".repeat(9))
        );
    }

    /// A declaration block is the declaration's own code: its comments dropped,
    /// ended by the next top-level line, `None` where no code starts.
    #[test]
    fn a_declaration_block_stops_at_the_next_declaration() {
        let src = "type T\n    = A -- one\n\n    | B Int\n\n\n-- | Next.\nx : Int\n";
        assert_eq!(
            declaration_block(src, 0).as_deref(),
            Some("type T = A | B Int")
        );
        assert_eq!(declaration_block(src, src.len()), None);
        assert_eq!(declaration_block(src, src.len() + 1), None);
    }

    /// Each head maps to its annotation or whole type declaration; a commented
    /// head is not one.
    #[test]
    fn declarations_are_read_by_name() {
        let src = "{-\nghost : Int\n-}\ntype T\n    = A\n\n\nx : Int\nx =\n    1\n";
        let found = declarations(src);
        assert_eq!(found.get("T").map(String::as_str), Some("type T = A"));
        assert_eq!(found.get("x").map(String::as_str), Some("x : Int"));
        assert_eq!(found.get("ghost"), None);
    }
}
