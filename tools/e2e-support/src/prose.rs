//! The PROSE set, read from its one definition in `.github/ci/tree_walkers.py`.
//!
//! A tree walk that reads the whole tracked set from a check a PROSE-only
//! change may skip must set the PROSE paths aside, or that change could turn
//! the skipped check red. The walker takes the set from here, so it cannot
//! drift from the classifier's own list (`change_class.guard()` asserts the
//! inventory's `ALL_PROSE` equals it).

use std::path::Path;

/// The inventory file, relative to the workspace root.
pub const INVENTORY: &str = ".github/ci/tree_walkers.py";

/// The name the PROSE tuple is bound to in [`INVENTORY`].
const NAME: &str = "ALL_PROSE";

/// The assignment that opens the PROSE tuple in [`INVENTORY`].
const OPENER: &str = "ALL_PROSE = (";

/// Ceiling on the PROSE entries the parse accepts.
const MAX_ENTRIES: usize = 64;

/// The PROSE set: exact files and `/`-terminated directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProseSet(Vec<String>);

impl ProseSet {
    /// Read the set from the inventory under the workspace `root`.
    ///
    /// # Errors
    /// The inventory is unreadable, holds no `ALL_PROSE` tuple, or the tuple
    /// is empty or malformed.
    pub fn read(root: &Path) -> Result<Self, String> {
        let path = root.join(INVENTORY);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("{} is unreadable: {e}", path.display()))?;
        Self::parse(&text)
    }

    /// Parse the `ALL_PROSE` tuple out of the inventory `text`.
    ///
    /// # Errors
    /// No tuple, a second top-level binding of the name (Python honours the
    /// last, so the set read here could differ from the classifier's), an
    /// unterminated tuple, an empty one, or an entry that is not a plain
    /// double-quoted relative path.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut bindings = text.lines().filter(|line| {
            line.strip_prefix(NAME)
                .is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
        });
        let (Some(line), None) = (bindings.next(), bindings.next()) else {
            return Err(format!(
                "{INVENTORY} must bind `{NAME}` on exactly one top-level line"
            ));
        };
        let body = line.strip_prefix(OPENER).ok_or_else(|| {
            format!("{INVENTORY}: the `{NAME}` line does not open with `{OPENER}`")
        })?;
        let body = body
            .split_once(')')
            .map(|(inside, _)| inside)
            .ok_or_else(|| format!("{INVENTORY}: `{OPENER}` is not closed on its line"))?;
        let mut entries = Vec::new();
        for item in body
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            let entry = item
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .filter(|entry| {
                    !entry.is_empty()
                        && !entry.starts_with('/')
                        && !entry.contains(['"', '\\'])
                        && !entry.split('/').any(|seg| seg == "..")
                })
                .ok_or_else(|| format!("{INVENTORY}: PROSE entry {item} is not a quoted path"))?;
            entries.push(entry.to_owned());
        }
        if entries.is_empty() || entries.len() > MAX_ENTRIES {
            return Err(format!(
                "{INVENTORY}: `ALL_PROSE` holds {} entries, outside 1..={MAX_ENTRIES}",
                entries.len()
            ));
        }
        Ok(Self(entries))
    }

    /// Whether the workspace-relative `rel` is a PROSE path.
    #[must_use]
    pub fn covers(&self, rel: &str) -> bool {
        self.0.iter().any(|entry| {
            if entry.ends_with('/') {
                rel.starts_with(entry.as_str())
            } else {
                rel == entry
            }
        })
    }

    /// The entries, in inventory order.
    #[must_use]
    pub fn entries(&self) -> &[String] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::ProseSet;

    #[test]
    fn parses_files_and_dirs_and_covers_by_prefix() {
        let set = ProseSet::parse("x = 1\nALL_PROSE = (\"A.md\", \"d/e/\")\n");
        assert_eq!(set, Ok(ProseSet(vec!["A.md".into(), "d/e/".into()])));
        let Ok(set) = set else { return };
        assert!(set.covers("A.md"));
        assert!(set.covers("d/e/x.png"));
        assert!(!set.covers("d/ex.md"));
        assert!(!set.covers("B/A.md"));
        let other_names = "ALL_PROSE_X = 1\n    ALL_PROSE = 2\nALL_PROSE = (\"A.md\",)\n";
        assert_eq!(
            ProseSet::parse(other_names),
            Ok(ProseSet(vec!["A.md".into()]))
        );
    }

    #[test]
    fn a_missing_empty_or_malformed_tuple_is_refused() {
        for text in [
            "",
            "ALL_PROSE = ()\n",
            "ALL_PROSE = (\"A.md\",\n",
            "ALL_PROSE = (A,)\n",
            "ALL_PROSE = (\"../x\",)\n",
            "ALL_PROSE = (\"/x\",)\n",
            "ALL_PROSE = (\"A.md\",)\nALL_PROSE = (\"B.md\",)\n",
            "ALL_PROSE = (\"A.md\",)\nALL_PROSE += (\"B.md\",)\n",
            "ALL_PROSE: tuple[str, ...] = (\"A.md\",)\n",
            "ALL_PROSE = tuple(X)\n",
        ] {
            assert!(ProseSet::parse(text).is_err(), "{text:?} must be refused");
        }
    }
}
