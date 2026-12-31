//! The advisory waivers of the gate's policy, each scoped to the crate it
//! excuses.
//!
//! The workspace's `deny.toml` ignores an advisory because the runtime's own
//! tree carries the crate and no fixed release exists. That justification says
//! nothing about a package's own choice of the same crate, so a waiver applies
//! only while no crate the package declares reaches the waived one.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// One advisory the gate ignores, and the crate whose runtime use it excuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Waiver {
    /// The `RustSec` advisory id, as `deny.toml` spells it.
    pub(super) id: &'static str,
    /// The crate the advisory is about.
    pub(super) krate: &'static str,
}

/// Every advisory the gate's embedded policy ignores; a test holds the ids
/// equal to the policy's ignore list.
pub(super) const RUNTIME_WAIVERS: &[Waiver] = &[
    Waiver {
        id: "RUSTSEC-2023-0071",
        krate: "rsa",
    },
    Waiver {
        id: "RUSTSEC-2026-0459",
        krate: "libsqlite3-sys",
    },
    Waiver {
        id: "RUSTSEC-2026-0543",
        krate: "chrono",
    },
    Waiver {
        id: "RUSTSEC-2024-0429",
        krate: "glib",
    },
    Waiver {
        id: "RUSTSEC-2024-0370",
        krate: "proc-macro-error",
    },
];

/// The crates the package's own declared dependencies reach, by crate name.
///
/// Holds nothing for a package that declares no crate: every waived crate in
/// its graph is then the runtime's own.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct PackageReach(BTreeSet<String>);

/// The spelling a crate name is compared by: `-` and `_` name the same crate.
fn normalized(name: &str) -> String {
    name.replace('-', "_")
}

impl PackageReach {
    /// The crates reached over normal and build edges from every crate of
    /// `declared` in the `cargo metadata` output `metadata`, each included.
    ///
    /// # Errors
    /// What of the output is not the graph `cargo metadata` prints.
    pub(super) fn from_metadata(
        metadata: &[u8],
        declared: &BTreeSet<String>,
    ) -> Result<Self, String> {
        let graph = Graph::parse(metadata)?;
        let declared: BTreeSet<String> = declared.iter().map(|name| normalized(name)).collect();
        let mut pending: Vec<&str> = graph
            .names
            .iter()
            .filter(|(_, name)| declared.contains(&normalized(name)))
            .map(|(id, _)| id.as_str())
            .collect();
        let mut visited: BTreeSet<&str> = pending.iter().copied().collect();
        while let Some(id) = pending.pop() {
            for next in graph.edges.get(id).into_iter().flatten() {
                if visited.insert(next.as_str()) {
                    pending.push(next.as_str());
                }
            }
        }
        visited
            .into_iter()
            .map(|id| {
                graph
                    .names
                    .get(id)
                    .map(|name| normalized(name))
                    .ok_or_else(|| format!("the graph names no package for `{id}`"))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// The waivers this reach voids: each one whose crate the package reaches.
    pub(super) fn voided(&self) -> impl Iterator<Item = &'static Waiver> {
        RUNTIME_WAIVERS
            .iter()
            .filter(|waiver| self.0.contains(&normalized(waiver.krate)))
    }

    /// Whether the advisory `id` is waived for a graph with this reach.
    pub(super) fn voids(&self, id: &str) -> bool {
        self.voided().any(|waiver| waiver.id == id)
    }
}

/// The resolved dependency graph: package names by id, and each id's normal
/// and build dependencies.
struct Graph {
    names: BTreeMap<String, String>,
    edges: BTreeMap<String, Vec<String>>,
}

impl Graph {
    fn parse(metadata: &[u8]) -> Result<Self, String> {
        let root: Value = serde_json::from_slice(metadata).map_err(|e| e.to_string())?;
        let mut names = BTreeMap::new();
        for package in array(&root, "packages")? {
            names.insert(string(package, "id")?, string(package, "name")?);
        }
        let resolve = root
            .get("resolve")
            .ok_or_else(|| "it holds no `resolve`".to_owned())?;
        let mut edges = BTreeMap::new();
        for node in array(resolve, "nodes")? {
            let mut deps = Vec::new();
            for dep in array(node, "deps")? {
                if reaches_the_build(dep)? {
                    deps.push(string(dep, "pkg")?);
                }
            }
            edges.insert(string(node, "id")?, deps);
        }
        Ok(Self { names, edges })
    }
}

/// Whether `dep` is a normal or build dependency: a dependency of no listed
/// kind counts, and an unknown kind is refused.
fn reaches_the_build(dep: &Value) -> Result<bool, String> {
    let kinds = array(dep, "dep_kinds")?;
    let mut reaches = kinds.is_empty();
    for kind in kinds {
        match kind.get("kind") {
            Some(Value::Null) => reaches = true,
            Some(Value::String(named)) if named == "build" => reaches = true,
            Some(Value::String(named)) if named == "dev" => {}
            _ => return Err("it holds a dependency of an unknown kind".to_owned()),
        }
    }
    Ok(reaches)
}

fn array<'v>(value: &'v Value, key: &str) -> Result<&'v Vec<Value>, String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("it holds no `{key}` list"))
}

fn string(value: &Value, key: &str) -> Result<String, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("it holds no `{key}` string"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};

    use super::{PackageReach, RUNTIME_WAIVERS};
    use crate::audit::{GATE_DENY_POLICY, emitted_deny_policy};

    /// `cargo metadata` output for the emitted crate `app`, with one node per
    /// `(name, dependencies)` pair; each dependency is a normal one.
    fn metadata(nodes: &[(&str, &[&str])]) -> Vec<u8> {
        let packages: Vec<Value> = nodes
            .iter()
            .map(|(name, _)| json!({ "id": name, "name": name }))
            .collect();
        let resolved: Vec<Value> = nodes
            .iter()
            .map(|(name, deps)| {
                let deps: Vec<Value> = deps
                    .iter()
                    .map(|dep| json!({ "pkg": dep, "dep_kinds": [{ "kind": null }] }))
                    .collect();
                json!({ "id": name, "deps": deps })
            })
            .collect();
        json!({ "packages": packages, "resolve": { "nodes": resolved } })
            .to_string()
            .into_bytes()
    }

    fn declared(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn reach(nodes: &[(&str, &[&str])], names: &[&str]) -> Option<PackageReach> {
        PackageReach::from_metadata(&metadata(nodes), &declared(names)).ok()
    }

    /// The ids the emitted policy still ignores under `reach`.
    fn ignored(reach: &PackageReach) -> Vec<String> {
        emitted_deny_policy(GATE_DENY_POLICY, reach)
            .ok()
            .and_then(|text| text.parse::<toml_edit::DocumentMut>().ok())
            .and_then(|doc| {
                doc.get("advisories")
                    .and_then(|table| table.get("ignore"))
                    .and_then(toml_edit::Item::as_array)
                    .map(|ids| {
                        ids.iter()
                            .filter_map(toml_edit::Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
            })
            .unwrap_or_default()
    }

    #[test]
    fn a_direct_rsa_dependency_drops_the_rsa_waiver() {
        let found = reach(&[("app", &["rsa"]), ("rsa", &[])], &["rsa"]).expect("a readable graph");
        let kept = ignored(&found);
        assert!(!kept.iter().any(|id| id == "RUSTSEC-2023-0071"), "{kept:?}");
        assert!(kept.iter().any(|id| id == "RUSTSEC-2026-0543"), "{kept:?}");
    }

    #[test]
    fn chrono_reached_through_a_package_dependency_drops_its_waiver() {
        let found = reach(
            &[
                ("app", &["my-dep", "ipe-runtime"]),
                ("my-dep", &["middle"]),
                ("middle", &["chrono"]),
                ("chrono", &[]),
                ("ipe-runtime", &["chrono"]),
            ],
            &["my_dep"],
        )
        .expect("a readable graph");
        assert!(found.voids("RUSTSEC-2026-0543"), "{found:?}");
        assert!(!found.voids("RUSTSEC-2023-0071"), "{found:?}");
    }

    #[test]
    fn a_waiver_reached_only_through_the_runtime_is_kept() {
        let found = reach(
            &[
                ("app", &["itoa", "ipe-runtime"]),
                ("itoa", &[]),
                ("ipe-runtime", &["chrono", "rsa"]),
                ("chrono", &[]),
                ("rsa", &[]),
            ],
            &["itoa"],
        )
        .expect("a readable graph");
        assert_eq!(found.voided().count(), 0, "{found:?}");
        assert_eq!(ignored(&found).len(), RUNTIME_WAIVERS.len());
    }

    #[test]
    fn the_waiver_table_equals_the_embedded_ignore_list() {
        let ignores: BTreeSet<String> = ignored(&PackageReach::default()).into_iter().collect();
        let waived: BTreeSet<String> = RUNTIME_WAIVERS
            .iter()
            .map(|waiver| waiver.id.to_owned())
            .collect();
        assert_eq!(
            ignores, waived,
            "every ignore in deny.toml names the crate it excuses, and no waiver is stale"
        );
    }

    #[test]
    fn unreadable_metadata_is_refused() {
        let unknown_kind = json!({
            "packages": [{ "id": "a", "name": "a" }],
            "resolve": { "nodes": [
                { "id": "a", "deps": [{ "pkg": "a", "dep_kinds": [{ "kind": "host" }] }] }
            ] }
        })
        .to_string();
        for text in [
            "",
            "{}",
            r#"{"packages":[]}"#,
            r#"{"packages":[],"resolve":null}"#,
            unknown_kind.as_str(),
        ] {
            assert!(
                PackageReach::from_metadata(text.as_bytes(), &declared(&["a"])).is_err(),
                "{text:?} is no dependency graph"
            );
        }
    }

    #[test]
    fn the_emitted_policy_denies_a_yanked_crate() {
        let emitted = emitted_deny_policy(GATE_DENY_POLICY, &PackageReach::default())
            .ok()
            .and_then(|text| text.parse::<toml_edit::DocumentMut>().ok())
            .and_then(|doc| {
                doc.get("advisories")
                    .and_then(|table| table.get("yanked"))
                    .and_then(toml_edit::Item::as_str)
                    .map(str::to_owned)
            });
        assert_eq!(emitted.as_deref(), Some("deny"));
    }
}
