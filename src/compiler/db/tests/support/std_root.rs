//! The source root an emit test builds: user files plus the compiled-source
//! stdlib they import, so a fixture can name a runnable `main`.

use ipe_db::{IpeDatabase, ModuleOrigin, SourceFile, SourceRoot};

/// The root over `files` plus the transitive closure of compiled-source
/// stdlib modules (e.g. `Ipe.Io`, `Ipe.Task`) the user files import.
///
/// Each injected file carries [`ModuleOrigin::EmbeddedStdlib`] so canon
/// accepts the `Ipe.*` namespace without an IPE-N0025 rejection.
pub fn root_with_std(db: &IpeDatabase, files: &[(&[&str], SourceFile)]) -> SourceRoot {
    use std::collections::{BTreeMap, VecDeque};

    let mut file_map: BTreeMap<Vec<String>, SourceFile> = files
        .iter()
        .map(|(path, f)| (path.iter().map(|s| (*s).to_owned()).collect(), *f))
        .collect();

    // Seed worklist from every compiled-source import across the user files.
    let mut work: VecDeque<Vec<String>> = VecDeque::new();
    for sf in file_map.values() {
        for imp in ipe_db::extract_imports_from_source(sf.text(db)) {
            if ipe_stdlib::is_compiled_source_segments(&imp) {
                work.push_back(imp);
            }
        }
    }

    // BFS: inject each compiled-source module once, then enqueue its own
    // compiled-source imports (kernel imports inside an embedded module are
    // skipped — they stay qualifier-resolved).
    while let Some(path) = work.pop_front() {
        if file_map.contains_key(&path) {
            continue;
        }
        let Some(source) = ipe_stdlib::compiled_std_source_segments(&path) else {
            continue;
        };
        let sf = SourceFile::new(
            db,
            path.clone(),
            source.to_owned(),
            ModuleOrigin::EmbeddedStdlib,
        );
        file_map.insert(path.clone(), sf);

        for imp in ipe_db::extract_imports_from_source(source) {
            if ipe_stdlib::is_compiled_source_segments(&imp) && !file_map.contains_key(&imp) {
                work.push_back(imp);
            }
        }
    }

    SourceRoot::new(db, file_map)
}
