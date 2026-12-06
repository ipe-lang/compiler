#![forbid(unsafe_code)]
//! Set guard for the exclusive `isolated/.lock` the shard allocator places
//! as one serial unit (`.github/ci/e2e_shard.py` `ISOLATED_TESTS`).
//!
//! Walks every `cargo metadata` test target of every workspace package (any
//! package's test may call `e2e_support::target::isolated`, so none is exempt
//! by where it lives) and, per target, builds one call graph over every file
//! its module graph reaches. A `BuildTarget::Isolated(..)` tuple-variant call
//! or a `target::isolated(..)` call (`syn::Expr::Call`, never a
//! `syn::Pat::TupleStruct` destructuring, which this scan's expression-only
//! visitor never descends into) marks its enclosing `fn` as a lock-taker; the
//! fixed-point closure over calls within the target (a path call by its last
//! segment, a method call by its name: an over-approximation that can only
//! flag more tests, never fewer) then carries that mark to every `#[test]` fn
//! that reaches it, directly or through any chain of same-file or
//! sibling-file helpers — never just the construction's own one-hop caller.
//!
//! The discovered `(binary, qualified test)` set must equal `ISOLATED_TESTS`
//! (plus the `"isolated-"`-named `OneTest` row) read live from
//! `.github/ci/e2e_shard.py`'s own source — the one table, never a second
//! hand-kept list — except a binary [`HEAVY_BINARIES`] already serializes
//! whole, or [`Reason::DedicatedJob`] already runs in its own job outside the
//! `e2e` nextest archive this scan's own binary (`e2e-support::suite`) also
//! ships in: both are read from their own SSOT, never duplicated here either.
//! A newly tabled row that no longer constructs, or a construction no row
//! covers, is refused — the table can only track the code, never drift from
//! it in either direction.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use syn::visit::Visit;

use crate::common;
use crate::test_binaries::{Reason, TEST_BINARIES};

/// Every double-quoted string literal on `line`.
fn quoted(line: &str) -> Vec<&str> {
    line.split('"').skip(1).step_by(2).collect()
}

/// `HEAVY_BINARIES`'s tuple body, read from `e2e_shard.py`'s own source: a
/// binary it names already runs `in_flight` 1 whole, so an isolated-lock test
/// inside it needs no row of its own.
fn heavy_binaries(py: &str) -> BTreeSet<String> {
    py.split_once("HEAVY_BINARIES = (")
        .and_then(|(_, rest)| rest.split_once("\n)"))
        .map(|(tuple, _)| tuple.lines().flat_map(quoted).map(str::to_owned).collect())
        .unwrap_or_default()
}

/// `ISOLATED_TESTS`'s `(binary, test)` rows, read from `e2e_shard.py`'s own
/// source.
fn isolated_tests_table(py: &str) -> BTreeSet<(String, String)> {
    py.split_once("ISOLATED_TESTS: tuple[tuple[str, str], ...] = (")
        .and_then(|(_, rest)| rest.split_once("\n)"))
        .map(|(tuple, _)| {
            tuple
                .lines()
                .filter_map(|line| match quoted(line).as_slice() {
                    [a, b] => Some(((*a).to_owned(), (*b).to_owned())),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The lone-shard `OneTest("isolated-…", binary, test)` row (`init_scaffold_builds`),
/// read the same way: it never stacks behind the filter group, so it carries
/// its own exemption from that group's filter text but the same table-row
/// obligation.
fn isolated_one_tests(py: &str) -> BTreeSet<(String, String)> {
    py.lines()
        .filter(|line| line.contains("OneTest(\"isolated"))
        .filter_map(|line| match quoted(line).as_slice() {
            [_, a, b] => Some(((*a).to_owned(), (*b).to_owned())),
            _ => None,
        })
        .collect()
}

/// Whether `expr` is a path whose trailing segments are `tail`.
fn path_ends(expr: &syn::Expr, tail: &[&str]) -> bool {
    let syn::Expr::Path(p) = expr else {
        return false;
    };
    let segs: Vec<String> = p
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    segs.len() >= tail.len()
        && segs
            .iter()
            .rev()
            .zip(tail.iter().rev())
            .all(|(seg, want)| seg == want)
}

/// One target's call graph: every fn's same-name callees, which fns directly
/// construct `BuildTarget::Isolated(..)`, and every `#[test]` fn with its
/// file's module-qualified name.
#[derive(Default)]
struct CallGraph {
    current_prefix: String,
    stack: Vec<String>,
    /// bare fn name -> its qualified test id, for every `#[test]` fn seen.
    tests: BTreeMap<String, String>,
    /// bare fn names that directly construct `BuildTarget::Isolated(..)`.
    constructs: BTreeSet<String>,
    /// bare fn name -> the bare names of same-target fns it calls directly.
    calls: BTreeMap<String, BTreeSet<String>>,
}

impl CallGraph {
    /// Visit one file under module prefix `prefix` (empty for a target root).
    fn scan(&mut self, prefix: &str, file: &syn::File) {
        prefix.clone_into(&mut self.current_prefix);
        self.visit_file(file);
    }

    /// The `#[test]` fns, across every file this graph has scanned, that
    /// reach a construction directly or through any chain of calls.
    fn reaching_tests(&self) -> BTreeSet<String> {
        let mut reach = self.constructs.clone();
        loop {
            let mut added = false;
            for (f, callees) in &self.calls {
                if !reach.contains(f) && callees.iter().any(|c| reach.contains(c)) {
                    reach.insert(f.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        self.tests
            .iter()
            .filter(|(bare, _)| reach.contains(*bare))
            .map(|(_, qualified)| qualified.clone())
            .collect()
    }
}

impl<'ast> Visit<'ast> for CallGraph {
    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        let name = f.sig.ident.to_string();
        if f.attrs
            .iter()
            .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"))
        {
            let qualified = if self.current_prefix.is_empty() {
                name.clone()
            } else {
                format!("{}::{name}", self.current_prefix)
            };
            self.tests.insert(name.clone(), qualified);
        }
        self.stack.push(name);
        syn::visit::visit_item_fn(self, f);
        self.stack.pop();
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        self.stack.push(f.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, f);
        self.stack.pop();
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Some(caller) = self.stack.last().cloned() {
            if path_ends(&call.func, &["BuildTarget", "Isolated"])
                || path_ends(&call.func, &["target", "isolated"])
            {
                self.constructs.insert(caller.clone());
            }
            if let syn::Expr::Path(p) = call.func.as_ref()
                && let Some(seg) = p.path.segments.last()
            {
                self.calls
                    .entry(caller)
                    .or_default()
                    .insert(seg.ident.to_string());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if let Some(caller) = self.stack.last().cloned() {
            self.calls
                .entry(caller)
                .or_default()
                .insert(call.method.to_string());
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

/// The module-qualified `#[test]` fns, across `texts` (each `(module
/// prefix, source)`), that transitively construct `BuildTarget::Isolated(..)`.
///
/// A source this cannot parse fails the call, never silently drops a file.
#[allow(clippy::expect_used)] // an unparsable scanned source fails the scan: the designed outcome
fn scan_texts(texts: &[(&str, &str)]) -> BTreeSet<String> {
    let mut graph = CallGraph::default();
    for (prefix, src) in texts {
        let msg = format!("isolated-scan source under {prefix:?} must parse");
        let file = syn::parse_file(src).expect(&msg);
        graph.scan(prefix, &file);
    }
    graph.reaching_tests()
}

/// `file`'s module prefix within `target`: empty at the target root, else
/// the file's stem. Every file this scan's two packages' targets currently
/// reach sits at exactly this one level (a root plus its direct `mod name;`
/// siblings), so this is exact for them; a future deeper module would mislabel
/// rather than miss — the coverage check below still refuses the mismatch
/// loud, as an apparently untabled test, rather than passing it silently.
fn module_prefix(target: &common::TestTarget, file: &Path) -> String {
    if file == target.root.as_path() {
        String::new()
    } else {
        file.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned()
    }
}

#[test]
fn a_direct_construction_in_a_test_fn_is_detected() {
    let src = "#[test] fn t() { let _x = BuildTarget::Isolated(y); }";
    assert_eq!(scan_texts(&[("", src)]), BTreeSet::from(["t".to_owned()]));
}

#[test]
fn a_construction_reached_through_two_helper_hops_is_detected() {
    let src = "#[test] fn t() { helper_a(); }\n\
               fn helper_a() { helper_b(); }\n\
               fn helper_b() { let _x = BuildTarget::Isolated(y); }\n";
    assert_eq!(scan_texts(&[("", src)]), BTreeSet::from(["t".to_owned()]));
}

#[test]
fn a_pattern_match_destructuring_isolated_is_not_a_construction() {
    let src = "#[test] fn t() { match b { BuildTarget::Isolated(tree) => tree, _ => x }; }";
    assert!(scan_texts(&[("", src)]).is_empty());
}

#[test]
fn an_unreached_helper_leaves_its_test_untouched() {
    let src = "#[test] fn t() { g(); }\n\
               fn g() {}\n\
               fn unreached() { let _x = BuildTarget::Isolated(y); }\n";
    assert!(scan_texts(&[("", src)]).is_empty());
}

#[test]
fn a_target_isolated_call_without_the_wrapper_is_detected() {
    let src = "#[test] fn t() { let _held = e2e_support::target::isolated(r); }";
    assert_eq!(scan_texts(&[("", src)]), BTreeSet::from(["t".to_owned()]));
}

#[test]
fn a_construction_reached_through_a_module_path_call_is_detected() {
    let root = "#[test] fn t() { support::helper(); }";
    let sibling = "pub fn helper() { let _x = BuildTarget::Isolated(y); }";
    assert_eq!(
        scan_texts(&[("", root), ("support", sibling)]),
        BTreeSet::from(["t".to_owned()])
    );
}

#[test]
fn a_construction_reached_through_a_method_call_is_detected() {
    let src = "#[test] fn t() { Fixture::new().build(); }\n\
               struct Fixture;\n\
               impl Fixture { fn build(&self) { let _x = BuildTarget::Isolated(y); } }\n";
    assert_eq!(scan_texts(&[("", src)]), BTreeSet::from(["t".to_owned()]));
}

#[test]
fn a_module_qualified_test_carries_its_file_prefix() {
    let src = "#[test] fn t() { BuildTarget::Isolated(y); }";
    assert_eq!(
        scan_texts(&[("mymod", src)]),
        BTreeSet::from(["mymod::t".to_owned()])
    );
}

#[test]
fn a_construction_reached_through_a_sibling_file_helper_is_detected() {
    let root = "#[test] fn t() { helper(); }";
    let sibling = "fn helper() { let _x = BuildTarget::Isolated(y); }";
    assert_eq!(
        scan_texts(&[("", root), ("sibling", sibling)]),
        BTreeSet::from(["t".to_owned()])
    );
}

/// Every `BuildTarget::Isolated(..)`/`target::isolated(..)` call in any
/// workspace package's test targets is a row of `e2e_shard.py`'s `ISOLATED_TESTS`
/// (or its `init_scaffold_builds` `OneTest`), unless its binary already runs
/// serialized whole as a [`HEAVY_BINARIES`] member or a [`Reason::DedicatedJob`]
/// target; every such row still constructs. `e2e-support::suite` (this scan's
/// own binary) is a plain `Reason::AreaHarness` member of the same `e2e`
/// nextest archive the allocator's `Filter`/`Rest` groups partition — not a
/// job of its own — so a row this scan proves live is proven to actually run.
#[allow(clippy::expect_used)] // an unreadable workspace file fails the scan: the designed outcome
#[test]
fn every_isolated_target_construction_is_tabled() {
    let (workspace, targets) = common::test_targets();
    let py = std::fs::read_to_string(workspace.root.join(".github/ci/e2e_shard.py"))
        .expect("read .github/ci/e2e_shard.py");
    let heavy = heavy_binaries(&py);
    assert!(
        !heavy.is_empty(),
        "e2e_shard.py no longer reads as HEAVY_BINARIES expects"
    );
    let mut expected = isolated_tests_table(&py);
    assert!(
        !expected.is_empty(),
        "e2e_shard.py no longer reads as ISOLATED_TESTS expects"
    );
    expected.extend(isolated_one_tests(&py));
    let dedicated: BTreeSet<&str> = TEST_BINARIES
        .iter()
        .filter(|&&(_, _, reason)| reason == Reason::DedicatedJob)
        .map(|&(_, name, _)| name)
        .collect();

    let mut discovered: BTreeSet<(String, String)> = BTreeSet::new();
    for target in &targets {
        let texts: Vec<(String, String)> = target
            .files
            .iter()
            .map(|file| {
                let prefix = module_prefix(target, file);
                let msg = format!("read {}", file.display());
                let text = std::fs::read_to_string(workspace.root.join(file)).expect(&msg);
                (prefix, text)
            })
            .collect();
        let borrowed: Vec<(&str, &str)> = texts
            .iter()
            .map(|(prefix, text)| (prefix.as_str(), text.as_str()))
            .collect();
        for test in scan_texts(&borrowed) {
            discovered.insert((target.name.clone(), test));
        }
    }

    let untabled: Vec<String> = discovered
        .iter()
        .filter(|(binary, test)| {
            !heavy.contains(binary)
                && !dedicated.contains(binary.as_str())
                && !expected.contains(&(binary.clone(), test.clone()))
        })
        .map(|(b, t)| format!("{b} {t}"))
        .collect();
    assert!(
        untabled.is_empty(),
        "constructs BuildTarget::Isolated with no ISOLATED_TESTS row (nor a HEAVY_BINARIES or \
         DedicatedJob binary); add a row to e2e_shard.py's ISOLATED_TESTS:\n{}",
        untabled.join("\n")
    );

    let stale: Vec<String> = expected
        .iter()
        .filter(|pair| !discovered.contains(*pair))
        .map(|(b, t)| format!("{b} {t}"))
        .collect();
    assert!(
        stale.is_empty(),
        "e2e_shard.py ISOLATED_TESTS row(s) that no longer construct BuildTarget::Isolated; \
         remove them:\n{}",
        stale.join("\n")
    );
}
