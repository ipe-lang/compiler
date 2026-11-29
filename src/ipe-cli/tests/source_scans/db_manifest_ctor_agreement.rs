//! The runtime's manifest fix names a `build.database` constructor the manifest reads.
//!
//! An engine-mismatch refusal tells the user to set
//! `build = { database = <ctor> }`, spelling `<ctor>` through the runtime's
//! `DbEngine::manifest_ctor`. The `ipe` crate builds the runtime without its
//! `db` feature, so it cannot call that function; this scan reads its arms
//! from source and asserts they are exactly the constructors
//! `package_manifest::read_database` accepts, each building the driver of the
//! same name. A drift would advise a fix the manifest refuses.

/// The runtime source holding `DbEngine::manifest_ctor`.
const RUNTIME_DB_RS: &str = include_str!("../../../runtime/rust/src/db.rs");

/// The manifest reader holding `read_database`.
const PACKAGE_MANIFEST_RS: &str = include_str!("../../src/package_manifest.rs");

/// The head of the runtime function the scan reads.
const MANIFEST_CTOR_HEAD: &str = "pub const fn manifest_ctor(self) -> &'static str {";

/// The head of the manifest reader the scan reads.
const READ_DATABASE_HEAD: &str = "fn read_database(";

/// Why a source does not yield an arm list the scan can trust.
#[derive(Debug, PartialEq, Eq)]
enum ScanRefusal {
    /// The function head is absent, or present more than once.
    HeadCount(usize),
    /// A `=>` line inside the match has a shape the scan does not model.
    Arm(String),
    /// The match holds no arm the scan reads.
    NoArms,
}

/// The lines of the one function opened by `head`, up to its closing brace
/// at the head's own indent.
fn body_lines<'a>(src: &'a str, head: &str) -> Result<Vec<&'a str>, ScanRefusal> {
    let count = src.matches(head).count();
    let Some((_, after)) = src.split_once(head).filter(|_| count == 1) else {
        return Err(ScanRefusal::HeadCount(count));
    };
    let indent = src
        .lines()
        .find(|line| line.contains(head))
        .map_or(0, |line| line.len().saturating_sub(line.trim_start().len()));
    let close = format!("{}}}", " ".repeat(indent));
    Ok(after.lines().take_while(|line| *line != close).collect())
}

/// `(variant, ctor)` for each `Self::<variant> => "<ctor>",` arm of `manifest_ctor`.
fn manifest_ctor_arms(src: &str) -> Result<Vec<(String, String)>, ScanRefusal> {
    let mut arms = Vec::new();
    for line in body_lines(src, MANIFEST_CTOR_HEAD)? {
        let line = line.trim();
        if !line.contains("=>") {
            continue;
        }
        let arm = line
            .strip_prefix("Self::")
            .and_then(|rest| rest.strip_suffix("\","))
            .and_then(|rest| rest.split_once(" => \""))
            .filter(|(variant, ctor)| is_ident(variant) && is_ident(ctor));
        let Some((variant, ctor)) = arm else {
            return Err(ScanRefusal::Arm(line.to_owned()));
        };
        arms.push((variant.to_owned(), ctor.to_owned()));
    }
    if arms.is_empty() {
        return Err(ScanRefusal::NoArms);
    }
    Ok(arms)
}

/// `(driver, ctor)` for each `"<ctor>" => Ok(ipe_backend_rust::DbDriver::<driver>),`
/// arm of `read_database`, up to its catch-all refusal arm.
fn read_database_arms(src: &str) -> Result<Vec<(String, String)>, ScanRefusal> {
    let mut arms = Vec::new();
    for line in body_lines(src, READ_DATABASE_HEAD)? {
        let line = line.trim();
        if line.starts_with("other =>") {
            break;
        }
        if !line.contains("=>") {
            continue;
        }
        let arm = line
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix("),"))
            .and_then(|rest| rest.split_once("\" => Ok(ipe_backend_rust::DbDriver::"))
            .filter(|(ctor, driver)| is_ident(ctor) && is_ident(driver));
        let Some((ctor, driver)) = arm else {
            return Err(ScanRefusal::Arm(line.to_owned()));
        };
        arms.push((driver.to_owned(), ctor.to_owned()));
    }
    if arms.is_empty() {
        return Err(ScanRefusal::NoArms);
    }
    Ok(arms)
}

/// Whether `text` is a plain Rust identifier the scan compares by name.
fn is_ident(text: &str) -> bool {
    text.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Each `DbEngine` spells its manifest fix with a constructor `read_database`
/// accepts, and that constructor builds the `DbDriver` of the same name.
#[test]
fn manifest_ctor_is_a_read_database_constructor() {
    let runtime = manifest_ctor_arms(RUNTIME_DB_RS);
    let manifest = read_database_arms(PACKAGE_MANIFEST_RS);
    assert!(runtime.is_ok(), "{runtime:?}");
    assert!(manifest.is_ok(), "{manifest:?}");
    let sorted = |arms: Result<Vec<(String, String)>, ScanRefusal>| {
        let mut arms = arms.unwrap_or_default();
        arms.sort();
        arms
    };
    assert_eq!(sorted(runtime), sorted(manifest));
}

/// Prove the refusal: a drifted constructor, an arm of an unread shape and a
/// missing function each fail the scan.
#[test]
fn manifest_ctor_scan_refuses_drift() {
    let runtime = |arms: &str| {
        format!("    {MANIFEST_CTOR_HEAD}\n        match self {{\n{arms}        }}\n    }}\n")
    };
    let drifted = runtime(
        "            Self::Sqlite => \"Sqlite\",\n            Self::Postgres => \"PostgreSQL\",\n",
    );
    let mut found = manifest_ctor_arms(&drifted).unwrap_or_default();
    found.sort();
    let mut read = read_database_arms(PACKAGE_MANIFEST_RS).unwrap_or_default();
    read.sort();
    assert!(!found.is_empty(), "the drifted source still scans");
    assert_ne!(found, read);
    assert_eq!(
        manifest_ctor_arms(&runtime(
            "            Self::Sqlite | Self::Postgres => \"Sqlite\",\n"
        )),
        Err(ScanRefusal::Arm(
            "Self::Sqlite | Self::Postgres => \"Sqlite\",".to_owned()
        ))
    );
    assert_eq!(manifest_ctor_arms(&runtime("")), Err(ScanRefusal::NoArms));
    assert_eq!(manifest_ctor_arms(""), Err(ScanRefusal::HeadCount(0)));
}
