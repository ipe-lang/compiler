//! A wrapper crate's `Cargo.toml`, parsed once into what the capability scan
//! rests on: the external dependency names and the source files the manifest
//! tells cargo to compile.
//!
//! Every file cargo compiles for the wrapper must be a file the scan read, so a
//! manifest form that names source the scan cannot prove it read is refused on
//! every target.

use std::collections::BTreeSet;
use std::path::PathBuf;

use ipe_diagnostics::terminal::TerminalSafe;

/// The build script cargo runs when `package.build` does not name another.
pub(crate) const DEFAULT_BUILD_SCRIPT: &str = "build.rs";

/// Top-level manifest keys whose effect on the compiled source cannot be proven.
const UNPROVABLE_KEYS: &[&str] = &["project", "cargo-features", "patch", "replace"];

/// The arrays of targets: the manifest key, and the labels of its `path` and `name`.
const TARGET_ARRAYS: &[(&str, &str, &str)] = &[
    ("bin", "bin.path", "bin.name"),
    ("example", "example.path", "example.name"),
    ("test", "test.path", "test.name"),
    ("bench", "bench.path", "bench.name"),
];

/// Why a manifest-named source path is not a source file of the wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathFault {
    /// Holds a `\` or `:`, which name different files on different hosts.
    NotPortable,
    /// Is absolute.
    Absolute,
    /// Holds a `..` component.
    Parent,
    /// Names no file.
    Empty,
    /// Lies under the wrapper's `target/` build output.
    UnderTarget,
    /// Does not name a `.rs` file.
    NotRust,
}

impl PathFault {
    /// The clause completing "`<field>` = `<value>` …".
    const fn clause(self) -> &'static str {
        match self {
            Self::NotPortable => "holds a `\\` or `:`; spell it as a relative path with `/`",
            Self::Absolute => "is absolute; it must be relative to the wrapper",
            Self::Parent => "leaves its directory with `..`",
            Self::Empty => "names no file",
            Self::UnderTarget => "lies under the build output directory `target/`",
            Self::NotRust => "does not name a `.rs` file",
        }
    }
}

/// Why a wrapper crate's manifest cannot be admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ManifestRefusal {
    /// The wrapper has no `Cargo.toml`.
    Missing,
    /// The manifest is not a TOML document.
    Unparseable,
    /// A key whose effect on the compiled source cannot be proven.
    Unprovable {
        /// The key.
        key: &'static str,
    },
    /// A key holding a value of the wrong kind.
    Shape {
        /// The key.
        field: &'static str,
    },
    /// A source path that is not a file of the wrapper.
    SourcePath {
        /// The key naming the path.
        field: &'static str,
        /// The path as written.
        value: TerminalSafe,
        /// What is wrong with it.
        fault: PathFault,
    },
    /// A target name cargo would turn into a path leaving its directory.
    TargetName {
        /// The key.
        field: &'static str,
        /// The name as written.
        value: TerminalSafe,
    },
    /// A dependency whose source is on the local filesystem.
    LocalDependency {
        /// The dependency name.
        name: TerminalSafe,
    },
    /// A dependency whose source is named by a workspace manifest.
    InheritedDependency {
        /// The dependency name.
        name: TerminalSafe,
    },
    /// A named source file the scan did not read.
    NotRead {
        /// The key naming the path.
        field: &'static str,
        /// The path.
        path: TerminalSafe,
    },
}

impl std::fmt::Display for ManifestRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "ipe rust install: the wrapper crate cannot be admitted — the capability scan must \
             read every file cargo compiles for it."
        )?;
        match self {
            Self::Missing => f.write_str("  - the wrapper has no `Cargo.toml`"),
            Self::Unparseable => f.write_str("  - its `Cargo.toml` is not valid TOML"),
            Self::Unprovable { key } => write!(
                f,
                "  - `Cargo.toml` uses `{key}`, whose effect on the compiled source cannot be \
                 checked; remove it"
            ),
            Self::Shape { field } => write!(
                f,
                "  - `Cargo.toml` `{field}` holds a value of the wrong kind"
            ),
            Self::SourcePath {
                field,
                value,
                fault,
            } => write!(
                f,
                "  - `Cargo.toml` `{field}` = `{value}` {}",
                fault.clause()
            ),
            Self::TargetName { field, value } => write!(
                f,
                "  - `Cargo.toml` `{field}` = `{value}` is not a plain file name"
            ),
            Self::LocalDependency { name } => write!(
                f,
                "  - dependency `{name}` is read from the local filesystem, outside the scan; \
                 move its code into the wrapper"
            ),
            Self::InheritedDependency { name } => write!(
                f,
                "  - dependency `{name}` is inherited from a workspace, so its source is not \
                 named here; declare its version in the wrapper's `Cargo.toml`"
            ),
            Self::NotRead { field, path } => write!(
                f,
                "  - `Cargo.toml` `{field}` names `{path}`, which is not a source file in the \
                 wrapper"
            ),
        }
    }
}

/// A manifest-named source file: relative, without `..`, outside the top-level
/// `target/`, and ending `.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CrateSourcePath {
    /// The path relative to the wrapper.
    relative: PathBuf,
    /// Whether the file sits directly in the wrapper directory.
    at_top: bool,
}

impl CrateSourcePath {
    fn parse(text: &str) -> Result<Self, PathFault> {
        if text.contains(['\\', ':']) {
            return Err(PathFault::NotPortable);
        }
        if text.starts_with('/') {
            return Err(PathFault::Absolute);
        }
        let parts: Vec<&str> = text
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect();
        if parts.contains(&"..") {
            return Err(PathFault::Parent);
        }
        let (Some(first), Some(last)) = (parts.first(), parts.last()) else {
            return Err(PathFault::Empty);
        };
        if first.eq_ignore_ascii_case("target") {
            return Err(PathFault::UnderTarget);
        }
        if !crate::ffi::is_rust_source(std::ffi::OsStr::new(last)) {
            return Err(PathFault::NotRust);
        }
        Ok(Self {
            relative: parts.iter().collect(),
            at_top: parts.len() == 1,
        })
    }
}

/// The wrapper crate's parsed manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WrapperManifest {
    /// Every shipped dependency name, sorted.
    dependencies: Vec<String>,
    /// Every source file the manifest names, with the key naming it.
    sources: Vec<(&'static str, CrateSourcePath)>,
    /// Whether cargo runs [`DEFAULT_BUILD_SCRIPT`] if it exists.
    implicit_build: bool,
}

impl WrapperManifest {
    /// Parse the manifest text.
    ///
    /// # Errors
    /// The [`ManifestRefusal`] of the first form that names source the scan
    /// cannot prove it reads.
    pub(crate) fn parse(text: &str) -> Result<Self, ManifestRefusal> {
        let doc: toml::Table = toml::from_str(text).map_err(|_| ManifestRefusal::Unparseable)?;
        if let Some(&key) = UNPROVABLE_KEYS.iter().find(|key| doc.contains_key(**key)) {
            return Err(ManifestRefusal::Unprovable { key });
        }
        let mut sources = Vec::new();
        let mut implicit_build = true;
        if let Some(package) = doc.get("package") {
            let package = package
                .as_table()
                .ok_or(ManifestRefusal::Shape { field: "package" })?;
            if package.contains_key("metabuild") {
                return Err(ManifestRefusal::Unprovable {
                    key: "package.metabuild",
                });
            }
            match package.get("build") {
                None => {}
                Some(toml::Value::Boolean(run)) => {
                    implicit_build = false;
                    if *run {
                        sources.push(source(
                            "package.build",
                            &toml::Value::String(DEFAULT_BUILD_SCRIPT.to_owned()),
                        )?);
                    }
                }
                Some(script) => {
                    implicit_build = false;
                    sources.push(source("package.build", script)?);
                }
            }
        }
        if let Some(lib) = doc.get("lib") {
            let lib = lib
                .as_table()
                .ok_or(ManifestRefusal::Shape { field: "lib" })?;
            if let Some(path) = lib.get("path") {
                sources.push(source("lib.path", path)?);
            }
        }
        for &(key, path_field, name_field) in TARGET_ARRAYS {
            let Some(targets) = doc.get(key) else {
                continue;
            };
            let targets = targets
                .as_array()
                .ok_or(ManifestRefusal::Shape { field: key })?;
            for target in targets {
                let target = target
                    .as_table()
                    .ok_or(ManifestRefusal::Shape { field: key })?;
                match target.get("path") {
                    Some(path) => sources.push(source(path_field, path)?),
                    None => plain_target_name(name_field, target.get("name"))?,
                }
            }
        }
        let mut dependencies = BTreeSet::new();
        collect_dependencies(&doc, &mut dependencies)?;
        Ok(Self {
            dependencies: dependencies.into_iter().collect(),
            sources,
            implicit_build,
        })
    }

    /// Every shipped dependency name. `dev-dependencies` never ship.
    pub(crate) fn dependencies(&self) -> &[String] {
        &self.dependencies
    }

    /// Whether cargo compiles a crate root sitting directly in the wrapper
    /// directory, from which a `mod target;` reaches into `target/`.
    /// `has_default_build_script` says whether [`DEFAULT_BUILD_SCRIPT`] exists.
    pub(crate) fn compiles_from_top(&self, has_default_build_script: bool) -> bool {
        (self.implicit_build && has_default_build_script)
            || self.sources.iter().any(|(_, path)| path.at_top)
    }

    /// Require every manifest-named source to be among the files `read`,
    /// each relative to the wrapper.
    ///
    /// # Errors
    /// [`ManifestRefusal::NotRead`] for the first named file not read.
    pub(crate) fn require_read(&self, read: &BTreeSet<PathBuf>) -> Result<(), ManifestRefusal> {
        match self
            .sources
            .iter()
            .find(|(_, path)| !read.contains(&path.relative))
        {
            None => Ok(()),
            Some(&(field, ref path)) => Err(ManifestRefusal::NotRead {
                field,
                path: TerminalSafe::sanitize(&path.relative.display().to_string()),
            }),
        }
    }
}

/// The source file `value` names under the key `field`.
fn source(
    field: &'static str,
    value: &toml::Value,
) -> Result<(&'static str, CrateSourcePath), ManifestRefusal> {
    let text = value.as_str().ok_or(ManifestRefusal::Shape { field })?;
    CrateSourcePath::parse(text)
        .map(|path| (field, path))
        .map_err(|fault| ManifestRefusal::SourcePath {
            field,
            value: TerminalSafe::sanitize(text),
            fault,
        })
}

/// Require the name of a target without a `path`, from which cargo infers one,
/// to be a plain file name.
fn plain_target_name(
    field: &'static str,
    name: Option<&toml::Value>,
) -> Result<(), ManifestRefusal> {
    let name = name
        .and_then(toml::Value::as_str)
        .ok_or(ManifestRefusal::Shape { field })?;
    if name.contains(['/', '\\', ':']) || matches!(name, "" | "." | "..") {
        return Err(ManifestRefusal::TargetName {
            field,
            value: TerminalSafe::sanitize(name),
        });
    }
    Ok(())
}

/// Insert the name of every dependency declared in any shipped dependency table,
/// at any depth (`[target.*]`, `[workspace]`), refusing one whose source is not
/// fetched from a registry or remote repository.
fn collect_dependencies(
    table: &toml::Table,
    out: &mut BTreeSet<String>,
) -> Result<(), ManifestRefusal> {
    for (key, value) in table {
        let Some(sub) = value.as_table() else {
            continue;
        };
        match key.as_str() {
            "dependencies" | "build-dependencies" | "build_dependencies" => {
                for (name, spec) in sub {
                    fetched_dependency(name, spec)?;
                    out.insert(name.clone());
                }
            }
            "dev-dependencies" | "dev_dependencies" => {}
            _ => collect_dependencies(sub, out)?,
        }
    }
    Ok(())
}

/// Refuse a dependency spec that reads source from this machine.
fn fetched_dependency(name: &str, spec: &toml::Value) -> Result<(), ManifestRefusal> {
    let Some(spec) = spec.as_table() else {
        return Ok(());
    };
    if spec.contains_key("workspace") {
        return Err(ManifestRefusal::InheritedDependency {
            name: TerminalSafe::sanitize(name),
        });
    }
    let local_git = spec
        .get("git")
        .and_then(toml::Value::as_str)
        .and_then(|url| url.get(..5))
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("file:"));
    if local_git || spec.contains_key("path") || spec.contains_key("registry-index") {
        return Err(ManifestRefusal::LocalDependency {
            name: TerminalSafe::sanitize(name),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "[package]\nname = \"w\"\nversion = \"0.1.0\"\n";

    fn refusal(body: &str) -> Option<ManifestRefusal> {
        WrapperManifest::parse(&format!("{HEADER}{body}")).err()
    }

    fn dependencies(text: &str) -> Option<Vec<String>> {
        WrapperManifest::parse(text)
            .ok()
            .map(|manifest| manifest.dependencies().to_vec())
    }

    fn path_fault(body: &str) -> Option<PathFault> {
        match refusal(body) {
            Some(ManifestRefusal::SourcePath { fault, .. }) => Some(fault),
            _ => None,
        }
    }

    #[test]
    fn every_dependency_table_form_is_collected() {
        let text = "\
[package]
name = \"w\"

[dependencies]
serde = \"1\"

[build-dependencies]
cc = \"1\"

[build_dependencies]
pkg-config = \"1\"

[target.'cfg(unix)'.dependencies]
reqwest = \"0.12\"

[target.x86_64-unknown-linux-gnu.dependencies]
libc_dep = \"0.2\"

[workspace.dependencies]
tokio = \"1\"

[dependencies.hyper]
version = \"1\"
";
        let deps = dependencies(text).unwrap_or_default();
        for expected in [
            "serde",
            "cc",
            "pkg-config",
            "reqwest",
            "libc_dep",
            "tokio",
            "hyper",
        ] {
            assert!(
                deps.iter().any(|d| d == expected),
                "dep `{expected}` must be caught: {deps:?}"
            );
        }
    }

    #[test]
    fn unusual_but_valid_toml_is_collected() {
        for (text, expected) in [
            (
                "[dependencies] # a comment\nreqwest = \"0.12\"\n",
                "reqwest",
            ),
            (
                "[target.'cfg(unix)']\ndependencies = { reqwest = \"0.12\" }\n",
                "reqwest",
            ),
            ("[workspace]\ndependencies = { tokio = \"1\" }\n", "tokio"),
        ] {
            assert_eq!(
                dependencies(text),
                Some(vec![expected.to_owned()]),
                "{text}"
            );
        }
    }

    #[test]
    fn dev_dependencies_are_not_collected() {
        for text in [
            "[dev-dependencies]\nproptest = \"1\"\n",
            "[target.'cfg(unix)'.dev-dependencies]\nproptest = \"1\"\n",
            HEADER,
        ] {
            assert_eq!(dependencies(text), Some(Vec::new()), "{text}");
        }
    }

    #[test]
    fn an_unparseable_manifest_is_refused() {
        for text in [
            "[dependencies\nreqwest = \"0.12\"",
            "[lib\npath = \"../x.rs\"",
        ] {
            assert_eq!(
                WrapperManifest::parse(text).err(),
                Some(ManifestRefusal::Unparseable),
                "{text}"
            );
        }
    }

    #[test]
    fn a_source_path_that_is_not_a_wrapper_file_is_refused_in_every_form() {
        for (body, fault) in [
            ("[lib]\npath = \"../x.rs\"\n", PathFault::Parent),
            (
                "lib = { path = \"src/../../x.rs\" }\n[x]\n",
                PathFault::Parent,
            ),
            ("[lib]\npath = \"/tmp/x.rs\"\n", PathFault::Absolute),
            ("[lib]\npath = 'src\\..\\x.rs'\n", PathFault::NotPortable),
            ("[lib]\npath = \"C:x.rs\"\n", PathFault::NotPortable),
            ("[lib]\npath = \"./target/x.rs\"\n", PathFault::UnderTarget),
            ("[lib]\npath = \"Target/x.rs\"\n", PathFault::UnderTarget),
            ("[lib]\npath = \"src/x.txt\"\n", PathFault::NotRust),
            ("[lib]\npath = \".\"\n", PathFault::Empty),
            (
                "[[bin]]\nname = \"b\"\npath = \"target/x.rs\"\n",
                PathFault::UnderTarget,
            ),
            (
                "[[example]]\nname = \"e\"\npath = \"../e.rs\"\n",
                PathFault::Parent,
            ),
            (
                "[[test]]\nname = \"t\"\npath = \"../t.rs\"\n",
                PathFault::Parent,
            ),
            (
                "[[bench]]\nname = \"b\"\npath = \"../b.rs\"\n",
                PathFault::Parent,
            ),
        ] {
            // `lib = {…}` must precede `[package]` to stay a top-level key.
            let refused = if body.starts_with("lib =") {
                match WrapperManifest::parse(&format!("{body}{HEADER}")).err() {
                    Some(ManifestRefusal::SourcePath { fault, .. }) => Some(fault),
                    _ => None,
                }
            } else {
                path_fault(body)
            };
            assert_eq!(refused, Some(fault), "{body}");
        }
    }

    #[test]
    fn an_absolute_or_escaping_build_script_is_refused() {
        for (script, fault) in [
            ("/tmp/b.rs", PathFault::Absolute),
            ("../b.rs", PathFault::Parent),
        ] {
            let text = format!("[package]\nname = \"w\"\nbuild = \"{script}\"\n");
            let refused = WrapperManifest::parse(&text).err();
            assert!(
                matches!(
                    refused,
                    Some(ManifestRefusal::SourcePath { fault: found, .. }) if found == fault
                ),
                "{script}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_manifest_form_the_scan_cannot_prove_is_refused() {
        for text in [
            "[project]\nname = \"w\"\nbuild = \"../b.rs\"\n",
            "cargo-features = [\"path-bases\"]\n",
            "[patch.crates-io]\nserde = { path = \"../serde\" }\n",
            "[replace]\n\"serde:1.0.0\" = { path = \"../serde\" }\n",
            "[package]\nname = \"w\"\nmetabuild = [\"x\"]\n",
        ] {
            let refused = WrapperManifest::parse(text).err();
            assert!(
                matches!(refused, Some(ManifestRefusal::Unprovable { .. })),
                "{text}: {refused:?}"
            );
        }
        for text in [
            "[package]\nname = \"w\"\nbuild = [\"a.rs\", \"../b.rs\"]\n",
            "[package]\nname = \"w\"\n[lib]\npath = 3\n",
            "[[lib]]\npath = \"src/lib.rs\"\n",
        ] {
            let refused = WrapperManifest::parse(text).err();
            assert!(
                matches!(refused, Some(ManifestRefusal::Shape { .. })),
                "{text}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_target_name_leaving_its_directory_is_refused() {
        for name in ["../../x", "a/b", ".."] {
            let refused = refusal(&format!("[[bin]]\nname = \"{name}\"\n"));
            assert!(
                matches!(refused, Some(ManifestRefusal::TargetName { .. })),
                "{name}: {refused:?}"
            );
        }
        assert_eq!(refusal("[[bin]]\nname = \"tool\"\n"), None);
    }

    #[test]
    fn a_local_or_inherited_dependency_is_refused() {
        for body in [
            "[dependencies]\nx = { path = \"../x\" }\n",
            "[dependencies.x]\npath = \"x\"\n",
            "[build-dependencies]\nx = { path = \"../x\" }\n",
            "[target.'cfg(unix)'.dependencies]\nx = { path = \"../x\" }\n",
            "[dependencies]\nx = { git = \"FILE:///tmp/x\" }\n",
        ] {
            let refused = refusal(body);
            assert!(
                matches!(refused, Some(ManifestRefusal::LocalDependency { .. })),
                "{body}: {refused:?}"
            );
        }
        for body in [
            "[dependencies]\nx.workspace = true\n",
            "[dependencies]\nx = { workspace = true }\n",
        ] {
            let refused = refusal(body);
            assert!(
                matches!(refused, Some(ManifestRefusal::InheritedDependency { .. })),
                "{body}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_crate_root_in_the_wrapper_directory_is_reported() {
        let top = |body: &str, has_build: bool| {
            WrapperManifest::parse(&format!("{HEADER}{body}"))
                .ok()
                .map(|manifest| manifest.compiles_from_top(has_build))
        };
        assert_eq!(top("", false), Some(false));
        assert_eq!(top("", true), Some(true));
        assert_eq!(top("build = false\n", true), Some(false));
        assert_eq!(top("build = true\n", false), Some(true));
        assert_eq!(top("[lib]\npath = \"./lib.rs\"\n", false), Some(true));
        assert_eq!(top("[lib]\npath = \"src/lib.rs\"\n", false), Some(false));
    }

    #[test]
    fn a_named_source_the_scan_did_not_read_is_refused() {
        let manifest = WrapperManifest::parse(&format!("{HEADER}[lib]\npath = \"src/a.rs\"\n"));
        let read = BTreeSet::from([PathBuf::from("src").join("a.rs")]);
        let other = BTreeSet::from([PathBuf::from("src").join("b.rs")]);
        assert!(
            manifest
                .as_ref()
                .is_ok_and(|m| m.require_read(&read).is_ok())
        );
        assert!(
            manifest.as_ref().is_ok_and(|m| matches!(
                m.require_read(&other),
                Err(ManifestRefusal::NotRead { .. })
            ))
        );
    }
}
