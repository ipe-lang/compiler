//! The vendored-closure scan ([`scan_module`]) and the reader behind the
//! runtime's source scans find the same declarations and includes in a file.

use super::{CliError, ModuleScan, RuntimeSource, scan_module};

#[allow(dead_code)] // the runtime's source scans use the rest
#[path = "../../../../runtime/rust/tests/support/cfg_scan.rs"]
mod cfg_scan;
#[allow(dead_code)] // the runtime's source scans use the rest
#[path = "../../../../runtime/rust/tests/support/test_modules.rs"]
mod test_modules;

/// One out-of-line declaration: enclosing inline modules, name, `#[path]`.
type Decl = (Vec<String>, String, Option<String>);

/// What one reader finds in a file, each list sorted.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    production: Vec<Decl>,
    includes: Vec<String>,
}

fn sorted<T: Ord>(mut items: Vec<T>) -> Vec<T> {
    items.sort();
    items
}

fn by_scan(scan: &ModuleScan) -> Found {
    Found {
        production: scan_decls(scan, false),
        includes: sorted(scan.includes.clone()),
    }
}

fn scan_decls(scan: &ModuleScan, test_only: bool) -> Vec<Decl> {
    sorted(
        scan.decls
            .iter()
            .filter(|decl| decl.test_only == test_only)
            .map(|decl| {
                (
                    decl.inline.clone(),
                    decl.name.clone(),
                    decl.path_attr.clone(),
                )
            })
            .collect(),
    )
}

fn reader_decls(read: &test_modules::FileDecls, test: bool) -> Vec<Decl> {
    sorted(
        read.mods
            .iter()
            .filter(|decl| decl.test == test)
            .map(|decl| (decl.inline.clone(), decl.name.clone(), decl.path.clone()))
            .collect(),
    )
}

fn by_reader(read: &test_modules::FileDecls) -> Found {
    Found {
        production: reader_decls(read, false),
        includes: sorted(read.includes.clone()),
    }
}

/// Assert both readers agree on `text`, whose scan is `scan`.
///
/// The reader records no declaration nested in a test-only inline module, so
/// its test-only declarations are a subset of the scan's.
fn assert_agreement(name: &str, text: &str, scan: &ModuleScan) {
    let parsed = syn::parse_file(text);
    assert!(parsed.is_ok(), "{name} parses");
    let Ok(file) = parsed else {
        return;
    };
    let read = test_modules::file_decls(&file);
    assert_eq!(by_reader(&read), by_scan(scan), "{name}");
    let scanned_test = scan_decls(scan, true);
    for decl in reader_decls(&read, true) {
        assert!(
            scanned_test.contains(&decl),
            "{name}: {decl:?} is test-only to the reader alone"
        );
    }
}

/// Over the whole embedded runtime the two readers agree; the scan refuses no
/// file a production build loads.
#[test]
fn both_readers_agree_on_every_runtime_file() -> Result<(), CliError> {
    let tree = RuntimeSource::Embedded.module_tree()?;
    let sources: Vec<(String, String)> = tree
        .files()
        .iter()
        .filter(|(rel, _)| rel.extension().is_some_and(|ext| ext == "rs"))
        .map(|(rel, text)| {
            let parts: Vec<String> = rel
                .iter()
                .map(|part| part.to_string_lossy().into_owned())
                .collect();
            (parts.join("/"), text.clone())
        })
        .collect();
    assert!(
        !sources.is_empty(),
        "the embedded runtime holds Rust sources"
    );
    let test_only = test_modules::test_only_files(&sources);
    for (name, text) in &sources {
        match scan_module(text) {
            Ok(scan) => assert_agreement(name, text, &scan),
            Err(why) => assert!(test_only.contains(name), "{name}: {why}"),
        }
    }
    Ok(())
}

/// Raw identifiers, `include_bytes!` and includes inside macro input read the
/// same in both.
#[test]
fn both_readers_agree_on_hostile_spellings() {
    const TEXT: &str = r##"
pub mod r#async;
mod r#type {
    mod r#match;
}
#[cfg(test)]
mod r#checks;
#[path = "other.rs"]
mod renamed;
const A: &[u8] = include_bytes!("a.bin");
fn f() { let b = vec![include_str!("b.txt"), concat!(include_str!("c.txt"), "x")]; }
// mod in_comment;
const S: &str = "mod in_string; include_str!(no)";
"##;
    let scan = scan_module(TEXT);
    assert!(scan.is_ok(), "{scan:?}");
    let Ok(scan) = scan else {
        return;
    };
    assert_eq!(
        by_scan(&scan),
        Found {
            production: vec![
                (Vec::new(), "async".to_owned(), None),
                (
                    Vec::new(),
                    "renamed".to_owned(),
                    Some("other.rs".to_owned())
                ),
                (vec!["type".to_owned()], "match".to_owned(), None),
            ],
            includes: vec!["a.bin".to_owned(), "b.txt".to_owned(), "c.txt".to_owned()],
        }
    );
    assert_eq!(
        scan_decls(&scan, true),
        vec![(Vec::new(), "checks".to_owned(), None)]
    );
    assert_agreement("hostile", TEXT, &scan);
}
