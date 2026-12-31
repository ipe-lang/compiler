//! README mirrors: a block authored once in a docs page, copied into `README.md`.
//!
//! A docs page marks the block it owns:
//!
//! ```text
//! <!-- region:NAME -->
//! ...
//! <!-- endregion -->
//! ```
//!
//! and `README.md` names it where the copy goes:
//!
//! ```text
//! <!-- mirror:docs/guide/page.md#NAME -->
//! <!-- endmirror -->
//! ```
//!
//! [`fill`] replaces the lines of every slot with the lines of its region,
//! rewriting relative links from the page's directory to the repository root.
//! `gen-readme` writes the result and the `readme_mirror` test compares it, both
//! through this function. Anything it cannot copy faithfully is a
//! [`MirrorError`].

use std::fmt;
use std::path::Path;

/// The file the slots live in, relative to the repository root.
pub const README: &str = "README.md";

/// The longest region, in bytes, a slot accepts.
pub const MAX_REGION_BYTES: usize = 4096;

const COMMENT_OPEN: &str = "<!--";
const COMMENT_CLOSE: &str = "-->";

/// The region a `README.md` slot copies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    /// The source page, relative to the repository root.
    pub page: String,
    /// The region's name in that page.
    pub region: String,
}

/// Why a mirror could not be filled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MirrorError {
    /// A slot names a path that is not a Markdown page under `docs/`.
    OutsideDocs {
        /// The path as written.
        path: String,
    },
    /// A file could not be read.
    Unreadable {
        /// The file.
        file: String,
        /// The read error.
        reason: String,
    },
    /// A slot names a region its page does not mark.
    UnknownRegion {
        /// The source page.
        page: String,
        /// The missing region.
        region: String,
    },
    /// A page marks one region name twice.
    DuplicateRegion {
        /// The source page.
        page: String,
        /// The repeated name.
        region: String,
    },
    /// An opening marker has no closing marker.
    Unterminated {
        /// The file.
        file: String,
        /// The opening marker's line.
        line: usize,
    },
    /// An opening marker sits inside another block.
    Nested {
        /// The file.
        file: String,
        /// The inner marker's line.
        line: usize,
    },
    /// A closing marker closes nothing.
    StrayEnd {
        /// The file.
        file: String,
        /// The marker's line.
        line: usize,
    },
    /// A marker is misspelt, shares its line, or sits in the wrong file.
    BadMarker {
        /// The file.
        file: String,
        /// The marker's line.
        line: usize,
    },
    /// A region holds a marker inside a code fence, which the copy in
    /// `README.md` would read as one.
    MarkerInRegion {
        /// The source page.
        page: String,
        /// The region.
        region: String,
    },
    /// A region holds a heading: `README.md` owns its headings.
    HeadingInRegion {
        /// The source page.
        page: String,
        /// The region.
        region: String,
    },
    /// A region has no text.
    EmptyRegion {
        /// The source page.
        page: String,
        /// The region.
        region: String,
    },
    /// A region is longer than [`MAX_REGION_BYTES`].
    RegionTooLarge {
        /// The source page.
        page: String,
        /// The region.
        region: String,
        /// Its length.
        bytes: usize,
    },
    /// A region holds a link form the copy cannot rewrite.
    UnsupportedLink {
        /// The source page.
        page: String,
        /// The offending line, trimmed.
        text: String,
    },
    /// A relative link leaves the repository.
    LinkEscapesRepo {
        /// The source page.
        page: String,
        /// The link target.
        target: String,
    },
}

impl fmt::Display for MirrorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutsideDocs { path } => {
                write!(f, "`{path}` is not a Markdown page under `docs/`")
            }
            Self::Unreadable { file, reason } => write!(f, "cannot read `{file}`: {reason}"),
            Self::UnknownRegion { page, region } => {
                write!(f, "`{page}` marks no region `{region}`")
            }
            Self::DuplicateRegion { page, region } => {
                write!(f, "`{page}` marks region `{region}` twice")
            }
            Self::Unterminated { file, line } => {
                write!(f, "`{file}` line {line}: the marker is never closed")
            }
            Self::Nested { file, line } => {
                write!(f, "`{file}` line {line}: a marker inside another block")
            }
            Self::StrayEnd { file, line } => {
                write!(
                    f,
                    "`{file}` line {line}: a closing marker with no opening one"
                )
            }
            Self::BadMarker { file, line } => {
                write!(f, "`{file}` line {line}: not a marker this file takes")
            }
            Self::MarkerInRegion { page, region } => {
                write!(
                    f,
                    "`{page}` region `{region}` shows a marker in a code fence"
                )
            }
            Self::HeadingInRegion { page, region } => {
                write!(f, "`{page}` region `{region}` holds a heading")
            }
            Self::EmptyRegion { page, region } => write!(f, "`{page}` region `{region}` is empty"),
            Self::RegionTooLarge {
                page,
                region,
                bytes,
            } => write!(
                f,
                "`{page}` region `{region}` is {bytes} bytes; the ceiling is {MAX_REGION_BYTES}"
            ),
            Self::UnsupportedLink { page, text } => write!(
                f,
                "`{page}`: a mirrored block takes inline `[text](target)` links only: {text}"
            ),
            Self::LinkEscapesRepo { page, target } => {
                write!(f, "`{page}`: link `{target}` leaves the repository")
            }
        }
    }
}

impl std::error::Error for MirrorError {}

/// An open code fence.
#[derive(Clone, Copy)]
struct Fence {
    mark: char,
    len: usize,
}

/// Follows code fences line by line.
#[derive(Default)]
struct Fences {
    open: Option<Fence>,
}

impl Fences {
    /// Whether `line` is code: a fence delimiter or a line between two.
    fn is_code(&mut self, line: &str) -> bool {
        let text = line.trim();
        let mark = text.chars().next().filter(|c| matches!(c, '`' | '~'));
        let len = mark.map_or(0, |m| text.chars().take_while(|c| *c == m).count());
        if let Some(fence) = self.open {
            if mark == Some(fence.mark) && len >= fence.len && text.chars().count() == len {
                self.open = None;
            }
            return true;
        }
        self.open = mark.filter(|_| len >= 3).map(|mark| Fence { mark, len });
        self.open.is_some()
    }
}

/// `text` without its lines that are one whole HTML comment; code is copied.
///
/// A page's region markers are such lines, so a reader of the page never sees
/// them.
#[must_use]
pub fn without_comment_lines(text: &str) -> String {
    let mut fences = Fences::default();
    text.split_inclusive('\n')
        .filter(|line| fences.is_code(line) || !is_comment_line(line))
        .collect()
}

/// Whether `line` is one HTML comment and nothing else.
fn is_comment_line(line: &str) -> bool {
    !line.starts_with("    ")
        && line
            .trim()
            .strip_prefix(COMMENT_OPEN)
            .and_then(|rest| rest.strip_suffix(COMMENT_CLOSE))
            .is_some_and(|body| !body.contains(COMMENT_CLOSE))
}

/// A recognised marker line.
enum Marker<'a> {
    Region(&'a str),
    EndRegion,
    Mirror(&'a str),
    EndMirror,
}

/// The marker on `line`: `Ok(None)` for ordinary text, `Err(())` for a line that
/// spells a marker wrongly.
fn marker(line: &str) -> Result<Option<Marker<'_>>, ()> {
    const WORDS: [&str; 4] = ["region:", "endregion", "mirror:", "endmirror"];
    let mentions = line
        .match_indices(COMMENT_OPEN)
        .filter_map(|(at, open)| line.get(at + open.len()..))
        .any(|rest| WORDS.iter().any(|w| rest.trim_start().starts_with(w)));
    if !mentions {
        return Ok(None);
    }
    let body = line
        .trim()
        .strip_prefix(COMMENT_OPEN)
        .and_then(|rest| rest.strip_suffix(COMMENT_CLOSE))
        .map(str::trim)
        .ok_or(())?;
    if body == "endregion" {
        Ok(Some(Marker::EndRegion))
    } else if body == "endmirror" {
        Ok(Some(Marker::EndMirror))
    } else if let Some(name) = body.strip_prefix("region:").filter(|n| is_name(n)) {
        Ok(Some(Marker::Region(name)))
    } else if let Some(target) = body.strip_prefix("mirror:") {
        Ok(Some(Marker::Mirror(target)))
    } else {
        Err(())
    }
}

/// A region name: lowercase ASCII letters, digits and `-`.
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Parse a slot target `docs/…/page.md#name`.
fn slot(target: &str, line: usize) -> Result<Slot, MirrorError> {
    let bad = || MirrorError::BadMarker {
        file: README.to_owned(),
        line,
    };
    let (page, region) = target.split_once('#').ok_or_else(bad)?;
    if !is_name(region) {
        return Err(bad());
    }
    let under_docs = page.starts_with("docs/")
        && Path::new(page).extension().is_some_and(|ext| ext == "md")
        && !page.contains('\\')
        && page.split('/').all(|part| !matches!(part, "" | "." | ".."));
    if !under_docs {
        return Err(MirrorError::OutsideDocs {
            path: page.to_owned(),
        });
    }
    Ok(Slot {
        page: page.to_owned(),
        region: region.to_owned(),
    })
}

/// A marked block of a page, its marker lines excluded.
struct Region<'a> {
    name: &'a str,
    lines: Vec<&'a str>,
}

/// Every region `text`, the page `page`, marks.
fn regions<'a>(page: &str, text: &'a str) -> Result<Vec<Region<'a>>, MirrorError> {
    let mut fences = Fences::default();
    let mut done: Vec<Region<'a>> = Vec::new();
    let mut open: Option<(Region<'a>, usize)> = None;
    for (index, line) in text.split('\n').enumerate() {
        let number = index + 1;
        let found = if fences.is_code(line) {
            None
        } else {
            marker(line).map_err(|()| MirrorError::BadMarker {
                file: page.to_owned(),
                line: number,
            })?
        };
        match found {
            Some(Marker::Region(name)) => {
                if open.is_some() {
                    return Err(MirrorError::Nested {
                        file: page.to_owned(),
                        line: number,
                    });
                }
                if done.iter().any(|r| r.name == name) {
                    return Err(MirrorError::DuplicateRegion {
                        page: page.to_owned(),
                        region: name.to_owned(),
                    });
                }
                open = Some((
                    Region {
                        name,
                        lines: Vec::new(),
                    },
                    number,
                ));
            }
            Some(Marker::EndRegion) => {
                let (region, _) = open.take().ok_or_else(|| MirrorError::StrayEnd {
                    file: page.to_owned(),
                    line: number,
                })?;
                done.push(region);
            }
            Some(Marker::Mirror(_) | Marker::EndMirror) => {
                return Err(MirrorError::BadMarker {
                    file: page.to_owned(),
                    line: number,
                });
            }
            None => {
                if let Some((region, _)) = open.as_mut() {
                    region.lines.push(line);
                }
            }
        }
    }
    if let Some((_, line)) = open {
        return Err(MirrorError::Unterminated {
            file: page.to_owned(),
            line,
        });
    }
    Ok(done)
}

/// Whether `text`, outside a code fence, opens a heading (`# …`) or underlines
/// the line `previous` into one.
fn is_heading(text: &str, previous: &str) -> bool {
    let hashes = text.chars().take_while(|c| *c == '#').count();
    let atx = (1..=6).contains(&hashes) && text.chars().nth(hashes).is_none_or(char::is_whitespace);
    let setext = !previous.trim().is_empty()
        && !text.is_empty()
        && (text.chars().all(|c| c == '=') || text.chars().all(|c| c == '-'));
    atx || setext
}

/// `target`, written in `page`, as `README.md` at the repository root spells it.
fn rebase(page: &str, target: &str) -> Result<String, MirrorError> {
    if target.contains("://") || target.starts_with("mailto:") {
        return Ok(target.to_owned());
    }
    if target.starts_with('#') {
        return Ok(format!("{page}{target}"));
    }
    let escapes = || MirrorError::LinkEscapesRepo {
        page: page.to_owned(),
        target: target.to_owned(),
    };
    if target.starts_with('/') {
        return Err(escapes());
    }
    let (path, fragment) = target
        .find('#')
        .map_or((target, ""), |at| target.split_at(at));
    let mut parts: Vec<&str> = page.split('/').collect();
    parts.pop();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop().ok_or_else(escapes)?;
            }
            name => parts.push(name),
        }
    }
    Ok(format!("{}{fragment}", parts.join("/")))
}

/// `line` of `page` with every inline link rebased; code spans are copied.
fn rebase_links(page: &str, line: &str) -> Result<String, MirrorError> {
    let unsupported = || MirrorError::UnsupportedLink {
        page: page.to_owned(),
        text: line.trim().to_owned(),
    };
    if line.trim_start().starts_with('[') && line.contains("]:") {
        return Err(unsupported());
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find(['`', ']', '<']) {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        if from.starts_with('`') {
            let ticks = from.len() - from.trim_start_matches('`').len();
            let span = closing_ticks(from, ticks).unwrap_or(ticks);
            let (code, after) = from.split_at(span);
            out.push_str(code);
            rest = after;
        } else if let Some(link) = from.strip_prefix("](") {
            let end = link
                .find(|c: char| c == ')' || c.is_whitespace())
                .ok_or_else(unsupported)?;
            let (target, after) = link.split_at(end);
            if target.is_empty() || target.contains(['(', '<']) {
                return Err(unsupported());
            }
            out.push_str("](");
            out.push_str(&rebase(page, target)?);
            rest = after;
        } else if from.starts_with("][") || from.starts_with("<a ") || from.starts_with("<img ") {
            return Err(unsupported());
        } else {
            let (one, after) = from.split_at(1);
            out.push_str(one);
            rest = after;
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// The length of the code span `from` opens with `ticks` backticks: up to and
/// including the next run of exactly `ticks`.
fn closing_ticks(from: &str, ticks: usize) -> Option<usize> {
    let mut at = ticks;
    loop {
        let tail = from.get(at..)?;
        let found = tail.find('`')?;
        let run_start = at + found;
        let run = from.get(run_start..)?;
        let len = run.len() - run.trim_start_matches('`').len();
        if len == ticks {
            return Some(run_start + len);
        }
        at = run_start + len;
    }
}

/// The lines `slot` copies out of its page's `text`, links rebased.
fn copy(slot: &Slot, text: &str) -> Result<Vec<String>, MirrorError> {
    let region = regions(&slot.page, text)?
        .into_iter()
        .find(|r| r.name == slot.region)
        .ok_or_else(|| MirrorError::UnknownRegion {
            page: slot.page.clone(),
            region: slot.region.clone(),
        })?;
    if region.lines.iter().all(|l| l.trim().is_empty()) {
        return Err(MirrorError::EmptyRegion {
            page: slot.page.clone(),
            region: slot.region.clone(),
        });
    }
    let bytes: usize = region.lines.iter().map(|l| l.len() + 1).sum();
    if bytes > MAX_REGION_BYTES {
        return Err(MirrorError::RegionTooLarge {
            page: slot.page.clone(),
            region: slot.region.clone(),
            bytes,
        });
    }
    let mut fences = Fences::default();
    let mut previous = "";
    let mut out = Vec::with_capacity(region.lines.len());
    for line in region.lines {
        if fences.is_code(line) {
            if !matches!(marker(line), Ok(None)) {
                return Err(MirrorError::MarkerInRegion {
                    page: slot.page.clone(),
                    region: slot.region.clone(),
                });
            }
            out.push(line.to_owned());
        } else if is_heading(line.trim(), previous) {
            return Err(MirrorError::HeadingInRegion {
                page: slot.page.clone(),
                region: slot.region.clone(),
            });
        } else {
            out.push(rebase_links(&slot.page, line)?);
        }
        previous = line;
    }
    Ok(out)
}

/// `readme` with every slot refilled, and the slots it holds in order.
///
/// `load` returns the text of a page named relative to the repository root.
///
/// # Errors
///
/// A [`MirrorError`] for a malformed marker, a slot outside `docs/`, or a region
/// that cannot be copied faithfully.
pub fn fill(
    readme: &str,
    mut load: impl FnMut(&str) -> Result<String, String>,
) -> Result<(String, Vec<Slot>), MirrorError> {
    let mut fences = Fences::default();
    let mut slots = Vec::new();
    let mut open: Option<usize> = None;
    let mut out: Vec<String> = Vec::new();
    for (index, line) in readme.split('\n').enumerate() {
        let number = index + 1;
        let bad = || MirrorError::BadMarker {
            file: README.to_owned(),
            line: number,
        };
        // A slot's lines are replaced, so its text never opens a fence.
        let found = if open.is_none() && fences.is_code(line) {
            None
        } else {
            marker(line).map_err(|()| bad())?
        };
        match found {
            Some(Marker::Mirror(target)) => {
                if open.is_some() {
                    return Err(MirrorError::Nested {
                        file: README.to_owned(),
                        line: number,
                    });
                }
                let slot = slot(target, number)?;
                let text = load(&slot.page).map_err(|reason| MirrorError::Unreadable {
                    file: slot.page.clone(),
                    reason,
                })?;
                out.push(line.to_owned());
                out.extend(copy(&slot, &text)?);
                slots.push(slot);
                open = Some(number);
            }
            Some(Marker::EndMirror) => {
                open.take().ok_or_else(|| MirrorError::StrayEnd {
                    file: README.to_owned(),
                    line: number,
                })?;
                out.push(line.to_owned());
            }
            Some(Marker::Region(_) | Marker::EndRegion) => return Err(bad()),
            None => {
                if open.is_none() {
                    out.push(line.to_owned());
                }
            }
        }
    }
    if let Some(line) = open {
        return Err(MirrorError::Unterminated {
            file: README.to_owned(),
            line,
        });
    }
    Ok((out.join("\n"), slots))
}

/// `README.md` under `repo_root` as it is, as its sources fill it, and its slots.
///
/// # Errors
///
/// As [`fill`], plus [`MirrorError::Unreadable`] for `README.md` itself.
pub fn fill_readme(repo_root: &Path) -> Result<(String, String, Vec<Slot>), MirrorError> {
    let read =
        |file: &str| std::fs::read_to_string(repo_root.join(file)).map_err(|e| e.to_string());
    let current = read(README).map_err(|reason| MirrorError::Unreadable {
        file: README.to_owned(),
        reason,
    })?;
    let (filled, slots) = fill(&current, read)?;
    Ok((current, filled, slots))
}
