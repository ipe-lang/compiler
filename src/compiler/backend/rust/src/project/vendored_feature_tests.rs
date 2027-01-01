//! Every cfg name an emitted crate's sources test is one its manifest declares.
//!
//! rustc evaluates a `feature = "x"` predicate naming an undeclared feature to
//! false, with only an `unexpected_cfgs` warning, so a gate naming a feature the
//! vendored `Cargo.toml` never declares compiles its code out of every vendored
//! build without a word. The scan lexes each vendored source (the runtime tree
//! the driver copies into `src/ipe_runtime/`, the trimmed native and wasm
//! `ipe_runtime/mod.rs` texts, the stub `config.rs` template, and the
//! `RUNTIME_MOD_RS_*` appends) and
//! refuses any feature name the BASE vendored manifest leaves undeclared. The
//! augmenters never declare a name, only promote or upgrade one the base
//! declares inert, so the base table is the declared set of every augmenter
//! combination. Custom cfg names (`ipe_asan`) are held to the manifest's
//! `check-cfg` list, itself held equal to the runtime build script's. The
//! emitted `main.rs` text tests only features every native app manifest
//! declares. The converse holds too: every feature an app manifest declares is
//! read by some compiled gate, so none is selected for nothing.

#![cfg(test)]

use super::{
    CARGO_DEP_TOML, CARGO_TOML, CARGO_WASM_DEP_TOML, GOLDEN as MAIN_RS, RUNTIME_CONFIG_RS,
    RUNTIME_CRATE_ROOT_ATTRS, RUNTIME_MOD_RS, WASM_CARGO_TOML, WASM_RUNTIME_MOD_RS,
    async_runtime_cargo_toml, compression_cargo_toml, config_cargo_toml, crypto_cargo_toml,
    crypto_core_heavy_cargo_toml, csv_cargo_toml, db_cargo_toml, dev_posture_cargo_toml,
    email_cargo_toml, http_client_cargo_toml, jwt_cargo_toml, locale_cargo_toml,
    promote_default_feature, secret_cargo_toml, server_cargo_toml, tui_cargo_toml, url_cargo_toml,
    vendored_tokio_for, wasm_vendored_cargo_toml, web_cargo_toml, websocket_cargo_toml,
    webview_cargo_toml,
};
use crate::crate_specs::tokio_base_features;
use crate::runtime_features::{RuntimeFeature, RuntimeFeatureSet};
use ipe_diagnostics::{DResult, Diagnostic};
use ipe_ir::Target;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[path = "../../tests/support/rust_lex.rs"]
mod rust_lex;

use rust_lex::{Tok, gate_features, lex, test_only_item_end};

/// Runtime source files the driver copies but no vendored module tree declares.
///
/// Each entry names the file (relative to the runtime `src/`) and why rustc never
/// compiles it in a vendored build. The stale-entry check refuses an entry whose
/// file is gone, is declared by the vendored module tree, or no longer names an
/// undeclared feature.
const EXCLUDED: &[(&str, &str)] = &[(
    "clippy_paths_resolve.rs",
    "declared only by the runtime crate's own `mod.rs` under `cfg(test)`; the \
     trimmed vendored `mod.rs` never declares it",
)];

/// Runtime files the emitter overwrites in EVERY vendored emit, so their
/// runtime copies never reach a vendored build (the template replaces them).
///
/// `config.rs` is absent on purpose: a sqlite db emit vendors the runtime copy
/// verbatim, so it is scanned like any other file.
const REPLACED: &[&str] = &["mod.rs"];

/// The backend source, lexed for its `RUNTIME_MOD_RS_*` append constants.
const PROJECT_RS: &str = include_str!("../project.rs");

/// The runtime crate's `src/` directory, the tree the driver vendors.
fn runtime_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../runtime/rust/src")
}

/// Every `feature = "name"` inside a `cfg` / `cfg_attr` attribute or a `cfg!`
/// macro, with the line it sits on. Items gated by `#[cfg(test)]` are skipped.
fn cfg_features(src: &str) -> Vec<(usize, String)> {
    gate_features(src, false)
}

/// The feature names a manifest's `[features]` table declares.
fn declared_features(manifest: &str) -> BTreeSet<String> {
    manifest
        .lines()
        .skip_while(|l| l.trim() != "[features]")
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with('['))
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('=').map(|(name, _)| name.trim().to_owned()))
        .collect()
}

/// The string contents of every `const RUNTIME_MOD_RS*` item in `project.rs`.
fn mod_rs_appends() -> Vec<(String, String)> {
    let toks = lex(PROJECT_RS);
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some((_, tok)) = toks.get(i) {
        if let (Tok::Ident(kw), Some((_, Tok::Ident(name)))) = (tok, toks.get(i + 1))
            && kw == "const"
            && name.starts_with("RUNTIME_MOD_RS")
        {
            let mut body = String::new();
            let mut j = i + 2;
            while let Some((_, t)) = toks.get(j) {
                match t {
                    Tok::Punct(';') => break,
                    Tok::Str(s) => body.push_str(s),
                    _ => {}
                }
                j += 1;
            }
            out.push((name.clone(), body));
            i = j;
        }
        i += 1;
    }
    out
}

/// Every `.rs` file under `root`, as paths relative to it, or a failed test.
///
/// The walk lists the tree whole: an unreadable directory, entry, or entry type
/// fails the test, and a symlinked directory is refused rather than followed, so
/// the scan never certifies a tree it could not read.
fn rust_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|error| format!("{}: {error}", dir.display()))
            .expect("the runtime tree is listed whole");
        for entry in entries {
            let entry = entry
                .map_err(|error| format!("{}: {error}", dir.display()))
                .expect("the runtime tree is listed whole");
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|error| format!("{}: {error}", path.display()))
                .expect("every runtime tree entry has a readable type");
            if file_type.is_dir() {
                stack.push(path);
                continue;
            }
            if file_type.is_symlink() {
                let target = std::fs::metadata(&path)
                    .map_err(|error| format!("{}: {error}", path.display()))
                    .expect("every runtime tree symlink resolves");
                assert!(
                    !target.is_dir(),
                    "{}: symlinked directory under the runtime tree; the scan does not follow it",
                    path.display()
                );
            }
            if path.extension().is_some_and(|e| e == "rs") {
                let rel = path
                    .strip_prefix(root)
                    .expect("a walked file lies under its root");
                out.push(rel.to_path_buf());
            }
        }
    }
    out.sort();
    out
}

/// The features every vendored emit declares: the base template's own table.
///
/// No augmenter declares a name (see `augmenters_declare_no_feature`), so this
/// is the declared set of every augmenter combination, and a gate the base
/// leaves undeclared warns in the emits that skip its augmenter.
fn vendored_declared() -> BTreeSet<String> {
    declared_features(CARGO_TOML)
}

/// The vendored runtime tree, the native and wasm `mod.rs` texts and every
/// append name only declared features; the exclusion list carries no stale
/// entry. The vendored wasm manifest knows exactly this declared set
/// (`wasm_vendored_manifest_knows_exactly_the_vendored_universe`), so the scan
/// covers both (manifest, module set) pairs.
#[test]
fn vendored_cfg_features_are_declared() {
    let declared = vendored_declared();
    let root = runtime_src();
    let files = rust_files(&root);
    assert!(
        files.len() > 50,
        "the runtime tree at {} must be scanned, found {} files",
        root.display(),
        files.len()
    );

    let mut drift = Vec::new();
    let mut scanned = 0usize;
    for rel in &files {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if REPLACED.contains(&rel_s.as_str()) || EXCLUDED.iter().any(|(f, _)| *f == rel_s) {
            continue;
        }
        let src = std::fs::read_to_string(root.join(rel)).expect("runtime source must read");
        for (line, name) in cfg_features(&src) {
            scanned += 1;
            if !declared.contains(&name) {
                drift.push(format!("{rel_s}:{line}: feature {name:?}"));
            }
        }
    }
    for (template, text) in [
        ("templates/ipe_runtime/mod.rs", RUNTIME_MOD_RS),
        ("project.rs WASM_RUNTIME_MOD_RS", WASM_RUNTIME_MOD_RS),
        ("templates/ipe_runtime/config.rs", RUNTIME_CONFIG_RS),
    ] {
        for (line, name) in cfg_features(text) {
            scanned += 1;
            if !declared.contains(&name) {
                drift.push(format!("{template}:{line}: feature {name:?}"));
            }
        }
    }
    let appends = mod_rs_appends();
    assert!(
        appends
            .iter()
            .any(|(n, _)| n == "RUNTIME_MOD_RS_WEB_APPEND"),
        "the append scan must find the RUNTIME_MOD_RS_* constants: {:?}",
        appends.iter().map(|(n, _)| n).collect::<Vec<_>>()
    );
    for (const_name, body) in &appends {
        for (_, name) in cfg_features(body) {
            scanned += 1;
            if !declared.contains(&name) {
                drift.push(format!("project.rs {const_name}: feature {name:?}"));
            }
        }
    }
    assert!(
        scanned > 100,
        "the scan must read the gates, read {scanned}"
    );
    assert!(
        drift.is_empty(),
        "vendored sources name features the base vendored Cargo.toml never declares, \
         so rustc warns on their gates in every emit that skips the promoting \
         augmenter; declare each inert in templates/Cargo.toml (its augmenter only \
         promotes it) or restate the gate:\n{}",
        drift.join("\n")
    );
}

/// Every exclusion still names a file the vendored module tree never declares
/// and that names an undeclared feature; every replacement is still emitted.
#[test]
fn exclusion_and_replacement_lists_are_current() {
    let declared = vendored_declared();
    let root = runtime_src();
    let appends = mod_rs_appends();
    for (file, why) in EXCLUDED {
        let path = root.join(file);
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            !src.is_empty(),
            "stale exclusion: {file} ({why}) is not in the runtime tree"
        );
        let module = file.trim_end_matches(".rs");
        let names_module = |text: &str| {
            let toks = lex(text);
            toks.windows(2).any(|w| {
                matches!(
                    (w.first(), w.get(1)),
                    (Some((_, Tok::Ident(m))), Some((_, Tok::Ident(n)))) if m == "mod" && n == module
                )
            })
        };
        assert!(
            !names_module(RUNTIME_MOD_RS) && !appends.iter().any(|(_, body)| names_module(body)),
            "stale exclusion: the vendored module tree declares {file}, so it must be scanned"
        );
        assert!(
            cfg_features(&src)
                .iter()
                .any(|(_, name)| !declared.contains(name)),
            "stale exclusion: {file} names only declared features, so it needs no exclusion"
        );
    }
    for file in REPLACED {
        assert!(
            root.join(file).is_file(),
            "stale replacement entry: runtime {file} is gone"
        );
        let emitted = format!("src/ipe_runtime/{file}");
        assert!(
            lex(PROJECT_RS)
                .iter()
                .any(|(_, t)| matches!(t, Tok::Str(s) if *s == emitted)),
            "stale replacement entry: the backend no longer emits {emitted}"
        );
    }
}

/// The scan reads gates in every `cfg` form and nothing in comments, strings,
/// or char literals.
#[test]
fn cfg_scan_reads_gates_and_skips_prose() {
    let src = r##"
        // #[cfg(feature = "line_comment")]
        /// #[cfg(feature = "doc_comment")]
        /* outer /* #[cfg(feature = "nested")] */ still comment */
        const S: &str = "#[cfg(feature = \"in_string\")]";
        const R: &str = r#"#[cfg(feature = "in_raw")]"#;
        const Q: char = '"';
        const E: [char; 2] = ['\'','"'];
        #[cfg(feature = "after_escaped_quote")]
        fn c() {}
        fn lt<'a>(x: &'a str) -> &'a str { x }
        #[cfg(all(feature = "attr", not(feature = "negated")))]
        fn a() {}
        #[cfg_attr(feature = "attr_pred", allow(dead_code))]
        fn b() { if cfg!(feature = "mac") {} }
        #![cfg(feature = "inner")]
        fn cfg(feature: u8) {}
    "##;
    let names: Vec<String> = cfg_features(src).into_iter().map(|(_, n)| n).collect();
    assert_eq!(
        names,
        [
            "after_escaped_quote",
            "attr",
            "negated",
            "attr_pred",
            "mac",
            "inner"
        ],
        "only real gates are read"
    );
}

/// The appended `mod.rs` text is decoded through its escapes and continuations,
/// so a gate inside an append constant is read like one in a file.
#[test]
fn cfg_scan_reads_escaped_append_strings() {
    let decoded = lex(
        "const X: &str = \"#[cfg(feature = \\\"web\\\")]\\npub mod a;\\n\\\n     #[cfg(feature = \\\"tui\\\")]\\npub mod b;\\n\";",
    );
    let body = decoded
        .iter()
        .find_map(|(_, t)| match t {
            Tok::Str(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();
    let names: Vec<String> = cfg_features(&body).into_iter().map(|(_, n)| n).collect();
    assert_eq!(names, ["web", "tui"]);
}

/// A gate naming an undeclared feature is reported, which is what makes the
/// class check go red.
#[test]
fn undeclared_feature_is_drift() {
    let declared = declared_features("[features]\ndefault = [\"json\"]\njson = []\n\n[deps]\n");
    assert_eq!(
        declared,
        BTreeSet::from(["default".to_owned(), "json".to_owned()])
    );
    let gates =
        cfg_features("#[cfg(all(feature = \"json\", feature = \"http_client\"))]\nfn f() {}");
    let undeclared: Vec<&str> = gates
        .iter()
        .filter(|(_, n)| !declared.contains(n))
        .map(|(_, n)| n.as_str())
        .collect();
    assert_eq!(undeclared, ["http_client"]);
}

/// A `#[cfg(test)]` item, body or bodiless, is never read, while a gate before
/// or after it, and a `cfg(not(test))` item, still are.
#[test]
fn cfg_scan_skips_test_only_items() {
    let src = r#"
        #[cfg(feature = "before")]
        fn a() {}
        #[cfg(test)]
        mod tests {
            #[cfg(feature = "in_test_mod")]
            #[test]
            fn t() { if true { let _ = 1; } }
        }
        #[cfg(test)]
        mod external;
        #[cfg(not(test))]
        #[cfg(feature = "not_test")]
        fn b() {}
        #[cfg(all(test, feature = "mixed"))]
        fn c() {}
        #[cfg(feature = "after")]
        fn d() {}
    "#;
    let names: Vec<String> = cfg_features(src).into_iter().map(|(_, n)| n).collect();
    assert_eq!(names, ["before", "not_test", "mixed", "after"]);
}

/// Every feature a vendored build reads in a `cfg`: the scanned runtime tree,
/// the `mod.rs` / `config.rs` / `main.rs` templates, and every string the
/// backend source emits outside its `#[cfg(test)]` items, manifests aside.
///
/// The vendored sources' own `#[cfg(test)]` items count: a test build of the
/// emitted crate compiles them, and rustc's check-cfg reads their gates.
fn vendored_reads() -> BTreeSet<String> {
    let root = runtime_src();
    let mut reads = BTreeSet::new();
    for rel in rust_files(&root) {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if REPLACED.contains(&rel_s.as_str()) || EXCLUDED.iter().any(|(f, _)| *f == rel_s) {
            continue;
        }
        let src = std::fs::read_to_string(root.join(rel)).expect("runtime source must read");
        reads.extend(gate_features(&src, true).into_iter().map(|(_, n)| n));
    }
    for text in [RUNTIME_MOD_RS, RUNTIME_CONFIG_RS, MAIN_RS] {
        reads.extend(gate_features(text, true).into_iter().map(|(_, n)| n));
    }
    reads.extend(emitted_rust_reads(
        &emitted_strings(PROJECT_RS),
        super::EMITTED_MANIFESTS,
    ));
    reads
}

/// The features the Rust text among `strings` reads in a `cfg`.
///
/// A string equal to one of `manifests` is TOML, never compiled: a `cfg` its
/// comments quote is prose, so it revives no declaration.
fn emitted_rust_reads(strings: &[String], manifests: &[&[u8]]) -> BTreeSet<String> {
    strings
        .iter()
        .filter(|body| !manifests.contains(&body.as_bytes()))
        .flat_map(|body| gate_features(body, true).into_iter().map(|(_, n)| n))
        .collect()
}

/// A manifest literal's comment quoting a `cfg` reads nothing; the same text
/// in Rust reads its feature.
#[test]
fn manifest_literal_comments_are_no_reads() {
    let manifest = "[features]\n# the `#[cfg(feature = \"inert\")]` gate\ninert = []\n";
    let rust = "#[cfg(feature = \"live\")]\npub mod live;\n".to_owned();
    let strings = [manifest.to_owned(), rust];
    assert_eq!(
        emitted_rust_reads(&strings, &[manifest.as_bytes()]),
        BTreeSet::from(["live".to_owned()])
    );
    assert!(
        emitted_rust_reads(&strings, &[]).contains("inert"),
        "precondition: the lexer reads a quoted `cfg` as a gate"
    );
}

/// The contents of every string literal in `src` outside a `#[cfg(test)]` item.
fn emitted_strings(src: &str) -> Vec<String> {
    let toks = lex(src);
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some((_, tok)) = toks.get(i) {
        if let Some(end) = test_only_item_end(&toks, i) {
            i = end + 1;
            continue;
        }
        if let Tok::Str(s) = tok {
            out.push(s.clone());
        }
        i += 1;
    }
    out
}

/// The features `manifest` declares that no read in `reads` names.
///
/// `default` is exempt: it is the crate's baseline, never a gate.
fn unread_features(manifest: &str, reads: &BTreeSet<String>) -> Vec<String> {
    declared_features(manifest)
        .into_iter()
        .filter(|name| name != "default" && !reads.contains(name))
        .collect()
}

/// Every feature an emitted app manifest declares is read by a `cfg` the build
/// compiles, so selecting it always changes what compiles.
#[test]
fn app_manifest_features_are_read() {
    let reads = vendored_reads();
    assert!(
        reads.contains("secret") && reads.contains("alloc_mimalloc"),
        "precondition: the read scan sees runtime and `main.rs` gates: {reads:?}"
    );
    let async_base = async_runtime_cargo_toml(CARGO_TOML, &tokio_base_features())
        .expect("async base must build");
    let mut manifests: Vec<(String, String)> = [
        ("templates/Cargo.toml", CARGO_TOML.to_owned()),
        (
            "server augmenter",
            server_cargo_toml(&async_base).expect("server manifest must build"),
        ),
        (
            "jwt augmenter",
            jwt_cargo_toml(CARGO_TOML).expect("jwt manifest must build"),
        ),
        (
            "locale augmenter",
            locale_cargo_toml(CARGO_TOML).expect("locale manifest must build"),
        ),
        ("templates/Cargo.dep.toml", CARGO_DEP_TOML.to_owned()),
        (
            "templates/Cargo.wasm-dep.toml",
            CARGO_WASM_DEP_TOML.to_owned(),
        ),
    ]
    .into_iter()
    .map(|(name, manifest)| (name.to_owned(), manifest))
    .collect();
    manifests.extend(
        wasm_vendored_manifests()
            .into_iter()
            .map(|(shape, _, manifest)| (format!("vendored wasm ({shape})"), manifest)),
    );
    let mut dead = Vec::new();
    for (name, manifest) in &manifests {
        assert!(
            declared_features(manifest).contains("default"),
            "precondition: {name} declares a `[features]` table"
        );
        for feature in unread_features(manifest, &reads) {
            dead.push(format!("{name}: feature {feature:?}"));
        }
    }
    assert!(
        dead.is_empty(),
        "app manifests declare features no compiled `cfg` reads, so selecting one \
         changes nothing; drop the declaration or gate the code it claims:\n{}",
        dead.join("\n")
    );
}

/// A declared feature no gate reads is reported, and a read revives it.
#[test]
fn unread_declared_feature_is_refused() {
    const MANIFEST: &str =
        "[features]\ndefault = [\"time-core\"]\ntime-core = []\ntime = []\n\n[dependencies]\n";
    let reads: BTreeSet<String> = cfg_features("#[cfg(feature = \"time-core\")]\npub mod time;\n")
        .into_iter()
        .map(|(_, n)| n)
        .collect();
    assert_eq!(unread_features(MANIFEST, &reads), ["time"]);
    let mut revived = reads;
    revived.insert("time".to_owned());
    assert!(unread_features(MANIFEST, &revived).is_empty());
}

/// A reactor flag that disagrees with the tokio projection is a compiler bug.
///
/// Reactor on with no tokio-enabling feature, or reactor off with a feature
/// needing tokio beyond the base set, refuses at `ipe` time; the agreeing
/// shapes resolve to the projected set or to no line.
#[test]
fn vendored_tokio_disagreement_is_a_compiler_bug() {
    fn set(members: &[RuntimeFeature]) -> RuntimeFeatureSet {
        members.iter().copied().collect()
    }
    fn bug<T>(r: &DResult<T>) -> bool {
        matches!(r, Err(Diagnostic::CompilerBug { .. }))
    }
    let reactor_without_tokio = vendored_tokio_for(Target::Native, true, &set(&[]));
    assert!(
        bug(&reactor_without_tokio),
        "a reactor program with no tokio feature must refuse: {reactor_without_tokio:?}"
    );
    let server_without_reactor =
        vendored_tokio_for(Target::Native, false, &set(&[RuntimeFeature::Server]));
    assert!(
        bug(&server_without_reactor),
        "a tokio surface without the reactor must refuse: {server_without_reactor:?}"
    );
    assert!(matches!(
        vendored_tokio_for(Target::Native, false, &set(&[RuntimeFeature::Compression])),
        Ok(None)
    ));
    assert!(matches!(
        vendored_tokio_for(Target::Native, false, &set(&[])),
        Ok(None)
    ));
    let async_only = vendored_tokio_for(Target::Native, true, &set(&[RuntimeFeature::Async]));
    assert!(
        matches!(async_only, Ok(Some(ref tokio)) if *tokio == tokio_base_features()),
        "an async-only program declares the base set: {async_only:?}"
    );
}

/// A wasip1 vendored emit declares no tokio line, reactor or not.
///
/// The wasip1 reactor spine is the std-only `block_on`: a program reaching
/// `File`, `Time.sleep` or `Task` on wasip1 sets the reactor flag with an empty
/// tokio projection, and must emit, not refuse. A wasip1 feature set that
/// enables tokio, and the browser target, refuse at `ipe` time.
#[test]
fn wasip1_vendored_tokio_is_never_declared() {
    fn set(members: &[RuntimeFeature]) -> RuntimeFeatureSet {
        members.iter().copied().collect()
    }
    for reactor in [true, false] {
        let resolved = vendored_tokio_for(Target::WasmWasi, reactor, &set(&[]));
        assert!(
            matches!(resolved, Ok(None)),
            "a wasip1 program (reactor {reactor}) declares no tokio line: {resolved:?}"
        );
        let server = vendored_tokio_for(Target::WasmWasi, reactor, &set(&[RuntimeFeature::Server]));
        assert!(
            matches!(server, Err(Diagnostic::CompilerBug { .. })),
            "a wasip1 feature set enabling tokio must refuse: {server:?}"
        );
        let browser = vendored_tokio_for(Target::WasmClient, reactor, &set(&[]));
        assert!(
            matches!(browser, Err(Diagnostic::CompilerBug { .. })),
            "the browser target never resolves a vendored tokio line: {browser:?}"
        );
    }
}

/// The db augmenter for the sqlite driver, as a one-argument augmenter.
fn sqlite_db_cargo_toml(base: &str) -> DResult<String> {
    db_cargo_toml(base, crate::DbDriver::Sqlite)
}

/// One vendored manifest augmenter, named for its failure messages.
type Augmenter = (&'static str, fn(&str) -> DResult<String>);

/// Every vendored `Cargo.toml` augmenter in its emit order (`ffi_cargo_toml`,
/// which only splices dependency lines, needs an emit context and is absent).
const AUGMENTERS: &[Augmenter] = &[
    ("db", sqlite_db_cargo_toml),
    ("server", server_cargo_toml),
    ("web", web_cargo_toml),
    ("tui", tui_cargo_toml),
    ("webview", webview_cargo_toml),
    ("websocket", websocket_cargo_toml),
    ("email", email_cargo_toml),
    ("locale", locale_cargo_toml),
    ("http_client", http_client_cargo_toml),
    ("url", url_cargo_toml),
    ("config", config_cargo_toml),
    ("compression", compression_cargo_toml),
    ("csv", csv_cargo_toml),
    ("crypto", crypto_cargo_toml),
    ("jwt", jwt_cargo_toml),
    ("crypto_core_heavy", crypto_core_heavy_cargo_toml),
    ("secret", secret_cargo_toml),
    ("dev_posture", dev_posture_cargo_toml),
];

/// The feature names `augmented` declares that `base` does not.
fn augmenter_introduced(base: &str, augmented: &str) -> Vec<String> {
    let before = declared_features(base);
    declared_features(augmented)
        .into_iter()
        .filter(|name| !before.contains(name))
        .collect()
}

/// The names a manifest's `default = [...]` line lists.
fn default_features(manifest: &str) -> Vec<String> {
    manifest
        .lines()
        .find_map(|l| l.strip_prefix("default = ["))
        .and_then(|rest| rest.split_once(']'))
        .map(|(list, _)| {
            list.split(',')
                .map(|n| n.trim().trim_matches('"').to_owned())
                .filter(|n| !n.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Words that name how the compiler builds a manifest, not what the manifest
/// does for the project that owns it.
const COMPILER_JARGON: &[&str] = &[
    "_cargo_toml",
    "::",
    "augment",
    "anchor",
    "vendored",
    "surgery",
    "escape hatch",
    "golden",
    "emit",
    "load-bearing",
];

/// The comment lines of `manifest` that speak compiler internals: a jargon
/// word, or a `#` followed by a digit (a ticket number).
fn internal_comments(manifest: &str) -> Vec<String> {
    manifest
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix('#'))
        .filter(|comment| {
            let lower = comment.to_lowercase();
            COMPILER_JARGON.iter().any(|word| lower.contains(word))
                || lower.match_indices('#').any(|(at, _)| {
                    lower
                        .get(at + 1..)
                        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
                })
        })
        .map(str::to_owned)
        .collect()
}

/// A native vendored manifest is the project's own once ejected, so its
/// comments, on the base and after every augmenter in emit order, speak to its
/// owner and name no compiler internal.
#[test]
fn owner_manifest_comments_name_no_compiler_internals() {
    let async_base = async_runtime_cargo_toml(CARGO_TOML, &tokio_base_features())
        .expect("async base must build");
    let mut manifests = vec![("base".to_owned(), CARGO_TOML.to_owned())];
    let mut composed = async_base.clone();
    for (name, augment) in AUGMENTERS {
        manifests.push((
            (*name).to_owned(),
            augment(&async_base).expect("augments the async base"),
        ));
        composed = augment(&composed).expect("augments the composed manifest");
    }
    manifests.push(("composed".to_owned(), composed));
    let drift: Vec<String> = manifests
        .iter()
        .flat_map(|(name, manifest)| {
            internal_comments(manifest)
                .into_iter()
                .map(move |comment| format!("{name}: #{comment}"))
        })
        .collect();
    assert!(
        drift.is_empty(),
        "an ejected manifest's comments must speak to its owner, not about the compiler:\n{}",
        drift.join("\n")
    );
}

/// A comment naming an augmenter, an anchor, or a ticket is refused, and a
/// plain comment or a TOML value holding the words is not.
#[test]
fn internal_manifest_comment_is_refused() {
    let planted = format!("{CARGO_TOML}# Rewritten by `webview_cargo_toml`.\n");
    assert_eq!(internal_comments(&planted).len(), 1, "{planted}");
    assert_eq!(internal_comments("# keep this line (see #3958)\n").len(), 1);
    assert_eq!(internal_comments("  # an ANCHOR line\n").len(), 1);
    assert!(internal_comments("# The page renderer.\nx = \"vendored::emit\"\n").is_empty());
}

/// No augmenter declares a feature, alone or composed in emit order, and every
/// name an augmented `default` lists is declared.
///
/// The base manifest is therefore the declared set of every augmenter
/// combination, which is what lets `vendored_cfg_features_are_declared` judge
/// the base alone.
#[test]
fn augmenters_declare_no_feature() {
    let async_base = async_runtime_cargo_toml(CARGO_TOML, &tokio_base_features())
        .expect("async base must build");
    assert!(
        augmenter_introduced(CARGO_TOML, &async_base).is_empty(),
        "the tokio restore declares no feature"
    );
    let mut drift = Vec::new();
    let mut composed = async_base.clone();
    for (name, augment) in AUGMENTERS {
        let alone = augment(&async_base);
        assert!(alone.is_ok(), "{name} augments the async base: {alone:?}");
        let Ok(alone) = alone else { return };
        for feature in augmenter_introduced(&async_base, &alone) {
            drift.push(format!("{name} (alone): declares {feature:?}"));
        }
        let next = augment(&composed);
        assert!(next.is_ok(), "{name} composes in emit order: {next:?}");
        let Ok(next) = next else { return };
        for feature in augmenter_introduced(&composed, &next) {
            drift.push(format!("{name} (composed): declares {feature:?}"));
        }
        composed = next;
    }
    let declared = declared_features(&composed);
    for feature in default_features(&composed) {
        if !declared.contains(&feature) {
            drift.push(format!("composed default lists undeclared {feature:?}"));
        }
    }
    assert!(
        default_features(&composed).len() > 10,
        "precondition: the composition promotes the augmenters' features: {composed}"
    );
    assert!(
        drift.is_empty(),
        "an augmenter declares a feature the base manifest does not, so the emits \
         that skip it test that gate as an unknown name; declare it inert in \
         templates/Cargo.toml and only promote it:\n{}",
        drift.join("\n")
    );
}

/// An augmenter that declares a name is reported, and promoting a name the base
/// does not declare refuses at `ipe` time.
#[test]
fn augmenter_declaring_a_feature_is_refused() {
    const BASE: &str = "[features]\ndefault = []\njson = []\n\n[dependencies]\n";
    let declaring = BASE.replacen("json = []\n", "json = []\nserver = []\n", 1);
    assert_eq!(augmenter_introduced(BASE, &declaring), ["server"]);
    assert!(augmenter_introduced(BASE, BASE).is_empty());
    let undeclared = promote_default_feature(BASE, "server", "test");
    assert!(
        matches!(undeclared, Err(Diagnostic::CompilerBug { .. })),
        "promoting an undeclared feature must refuse: {undeclared:?}"
    );
    let promoted = promote_default_feature(&declaring, "server", "test");
    assert!(
        matches!(&promoted, Ok(m) if default_features(m) == ["server"]),
        "promoting a declared feature lists it in default: {promoted:?}"
    );
    let without = CARGO_TOML.replacen("\nserver = [\"dep:futures-util\"]\n", "\n", 1);
    assert_ne!(
        without, CARGO_TOML,
        "precondition: the base declares server"
    );
    assert!(
        matches!(
            server_cargo_toml(&without),
            Err(Diagnostic::CompilerBug { .. })
        ),
        "the server augmenter refuses a base that does not declare server"
    );
    let without = CARGO_TOML.replacen("\nlocale = []\n", "\n", 1);
    assert_ne!(
        without, CARGO_TOML,
        "precondition: the base declares locale"
    );
    assert!(
        matches!(
            locale_cargo_toml(&without),
            Err(Diagnostic::CompilerBug { .. })
        ),
        "the locale augmenter refuses a base that does not declare locale"
    );
}

/// The base manifest declares the augmenter-promoted gates inert and off.
///
/// A non-server, non-jwt, non-locale emit tests each as a known name without
/// switching its code on.
#[test]
fn base_manifest_declares_gates_inert() {
    let declared = declared_features(CARGO_TOML);
    // Inert: the entry turns on no other feature. `server` turns on only the
    // optional crate its sources name.
    for (gate, line) in [
        ("server", r#"server = ["dep:futures-util"]"#),
        ("jwt", "jwt = []"),
        ("db", "db = []"),
        ("locale", "locale = []"),
    ] {
        assert!(
            declared.contains(gate),
            "templates/Cargo.toml must declare {gate:?}"
        );
        assert!(
            CARGO_TOML.lines().any(|l| l == line),
            "templates/Cargo.toml must declare {gate:?} inert as `{line}`"
        );
    }
    assert_eq!(default_features(CARGO_TOML), ["json"]);
    assert!(
        check_cfg_names(CARGO_TOML).is_empty(),
        "templates/Cargo.toml declares no custom cfg: the vendored build script does"
    );
    let jwt = jwt_cargo_toml(CARGO_TOML).expect("jwt manifest must build");
    assert!(
        !default_features(&jwt).contains(&"server".to_owned()),
        "a jwt emit leaves server off"
    );
    let locale = locale_cargo_toml(CARGO_TOML).expect("locale manifest must build");
    assert!(
        locale
            .lines()
            .any(|l| l == r#"locale = ["dep:icu_casemap", "dep:icu_locale_core"]"#)
            && !locale.lines().any(|l| l == "locale = []")
            && default_features(&locale).contains(&"locale".to_owned()),
        "the locale augmenter upgrades the inert entry and promotes it: {locale}"
    );
}

/// The cfg option names rustc knows without a `check-cfg` declaration.
const WELL_KNOWN_CFGS: &[&str] = &[
    "clippy",
    "debug_assertions",
    "doc",
    "doctest",
    "feature",
    "fmt_debug",
    "miri",
    "overflow_checks",
    "panic",
    "proc_macro",
    "relocation_model",
    "rustfmt",
    "sanitize",
    "sanitizer_cfi_generalize_pointers",
    "sanitizer_cfi_normalize_integers",
    "target_abi",
    "target_arch",
    "target_endian",
    "target_env",
    "target_family",
    "target_feature",
    "target_has_atomic",
    "target_has_atomic_equal_alignment",
    "target_has_atomic_load_store",
    "target_os",
    "target_pointer_width",
    "target_thread_local",
    "target_vendor",
    "test",
    "ub_checks",
    "unix",
    "windows",
];

/// Every cfg option name a `cfg` / `cfg_attr` predicate or a `cfg!` macro in
/// `src` tests, `feature` included, with its line.
///
/// A `cfg_attr` contributes only its predicate, never the attributes it
/// applies. A `cfg` whose body holds a `macro_rules!` metavariable (`$cfg`) is a
/// template, not a predicate, and is skipped. `#[cfg(test)]` items are read: a
/// test build of the emitted crate compiles them.
fn cfg_names(src: &str) -> Vec<(usize, String)> {
    let toks = lex(src);
    let mut found = Vec::new();
    let mut i = 0usize;
    while let Some((_, tok)) = toks.get(i) {
        let is_cfg = matches!(tok, Tok::Ident(w) if w == "cfg" || w == "cfg_attr");
        let in_attr = i
            .checked_sub(1)
            .is_some_and(|prev| matches!(toks.get(prev), Some((_, Tok::Punct('[')))));
        let as_macro = matches!(toks.get(i + 1), Some((_, Tok::Punct('!'))));
        let open = if as_macro { i + 2 } else { i + 1 };
        if is_cfg && (in_attr || as_macro) && matches!(toks.get(open), Some((_, Tok::Punct('(')))) {
            let close = matching_paren(&toks, open);
            let body = toks.get(open + 1..close).unwrap_or(&[]);
            if !body.iter().any(|(_, t)| matches!(t, Tok::Punct('$'))) {
                predicate_names(body, &mut found);
            }
            i = close;
        }
        i += 1;
    }
    found
}

/// The index of the `)` closing the `(` at `open`, or the token count when the
/// source ends first.
fn matching_paren(toks: &[(usize, Tok)], open: usize) -> usize {
    let mut depth = 0usize;
    for (k, (_, tok)) in toks.iter().enumerate().skip(open) {
        match tok {
            Tok::Punct('(') => depth += 1,
            Tok::Punct(')') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return k;
                }
            }
            _ => {}
        }
    }
    toks.len()
}

/// The option names of the first predicate in `body`: every identifier that is
/// not an `all` / `any` / `not` combinator, up to the first top-level comma.
fn predicate_names(body: &[(usize, Tok)], found: &mut Vec<(usize, String)>) {
    let mut depth = 0usize;
    for (k, (line, tok)) in body.iter().enumerate() {
        match tok {
            Tok::Punct('(') => depth += 1,
            Tok::Punct(')') => depth = depth.saturating_sub(1),
            Tok::Punct(',') if depth == 0 => return,
            Tok::Ident(name) => {
                let combinator = matches!(body.get(k + 1), Some((_, Tok::Punct('('))));
                if !combinator {
                    found.push((*line, name.clone()));
                }
            }
            _ => {}
        }
    }
}

/// The custom cfg names a manifest's `[lints.rust] unexpected_cfgs` entry
/// declares through `check-cfg`.
///
/// Each `cfg(name)` or `cfg(name, values(..))` entry contributes its name.
/// `feature` is cargo's own and is left out, so the entry naming the features a
/// crate leaves off is no custom cfg.
fn check_cfg_names(manifest: &str) -> BTreeSet<String> {
    manifest
        .lines()
        .filter(|l| l.trim_start().starts_with("unexpected_cfgs"))
        .flat_map(|l| l.split("cfg(").skip(1))
        .filter_map(check_cfg_entry_name)
        .filter(|name| name != "feature")
        .collect()
}

/// The custom cfg names the runtime crate's build script declares.
fn runtime_build_check_cfg_names() -> BTreeSet<String> {
    let path = runtime_src().join("../build.rs");
    let build_rs = std::fs::read_to_string(&path)
        .map_err(|error| format!("{}: {error}", path.display()))
        .expect("the runtime build script reads");
    build_rs
        .lines()
        .filter(|l| l.contains("rustc-check-cfg="))
        .flat_map(|l| l.split("cfg(").skip(1))
        .filter_map(|rest| rest.split_once(')').map(|(name, _)| name.trim().to_owned()))
        .collect()
}

/// The names in `found` that are neither well-known nor in `declared`.
fn undeclared_custom_cfgs(
    found: &[(usize, String)],
    declared: &BTreeSet<String>,
) -> Vec<(usize, String)> {
    found
        .iter()
        .filter(|(_, n)| !WELL_KNOWN_CFGS.contains(&n.as_str()) && !declared.contains(n))
        .cloned()
        .collect()
}

/// Every custom cfg name a vendored source tests is declared by the runtime
/// build script a vendored emit carries, and no vendored manifest declares a
/// custom cfg beside it.
#[test]
fn vendored_custom_cfgs_are_declared() {
    let from_build = runtime_build_check_cfg_names();
    assert!(
        from_build.contains("ipe_asan"),
        "precondition: the runtime build script declares `ipe_asan`: {from_build:?}"
    );
    let rendered_wasm = wasm_vendored_manifests()
        .into_iter()
        .map(|(shape, _, manifest)| (format!("vendored wasm ({shape})"), manifest));
    for (name, manifest) in [
        ("templates/Cargo.toml".to_owned(), CARGO_TOML.to_owned()),
        ("WASM_CARGO_TOML".to_owned(), WASM_CARGO_TOML.to_owned()),
    ]
    .into_iter()
    .chain(rendered_wasm)
    {
        assert!(
            check_cfg_names(&manifest).is_empty(),
            "{name}: the vendored build script is the one custom-cfg declarer, \
             yet the manifest declares {:?}",
            check_cfg_names(&manifest)
        );
    }
    let declared = from_build;
    let root = runtime_src();
    let mut drift = Vec::new();
    let mut custom = 0usize;
    for rel in rust_files(&root) {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if REPLACED.contains(&rel_s.as_str()) || EXCLUDED.iter().any(|(f, _)| *f == rel_s) {
            continue;
        }
        let src = std::fs::read_to_string(root.join(rel)).expect("runtime source must read");
        let found = cfg_names(&src);
        custom += found.iter().filter(|(_, n)| declared.contains(n)).count();
        for (line, name) in undeclared_custom_cfgs(&found, &declared) {
            drift.push(format!("{rel_s}:{line}: cfg {name:?}"));
        }
    }
    for (template, text) in [
        ("templates/ipe_runtime/mod.rs", RUNTIME_MOD_RS),
        ("templates/ipe_runtime/config.rs", RUNTIME_CONFIG_RS),
        ("templates/main.rs", MAIN_RS),
    ] {
        for (line, name) in undeclared_custom_cfgs(&cfg_names(text), &declared) {
            drift.push(format!("{template}:{line}: cfg {name:?}"));
        }
    }
    for body in emitted_strings(PROJECT_RS) {
        for (_, name) in undeclared_custom_cfgs(&cfg_names(&body), &declared) {
            drift.push(format!("project.rs emitted string: cfg {name:?}"));
        }
    }
    assert!(
        custom > 0,
        "precondition: the scan reads the runtime's `ipe_asan` gates"
    );
    assert!(
        drift.is_empty(),
        "vendored sources test cfg names the vendored build script never declares; \
         add each to the runtime build script's check-cfg:\n{}",
        drift.join("\n")
    );
}

/// The crate-root attributes a vendored emit places in `src/main.rs` are
/// exactly the runtime `mod.rs` inner `cfg_attr` lines whose predicate names a
/// cfg the runtime build script declares.
#[test]
fn vendored_crate_root_attrs_are_the_runtime_root_cfg_attrs() {
    let from_build = runtime_build_check_cfg_names();
    let path = runtime_src().join("mod.rs");
    let mod_rs = std::fs::read_to_string(&path)
        .map_err(|error| format!("{}: {error}", path.display()))
        .expect("the runtime crate root reads");
    let runtime: BTreeSet<&str> = mod_rs
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.strip_prefix("#![cfg_attr(")
                .and_then(|rest| rest.split_once(','))
                .is_some_and(|(predicate, _)| {
                    predicate
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .any(|word| from_build.contains(word))
                })
        })
        .collect();
    assert!(
        !runtime.is_empty(),
        "precondition: the runtime crate root consumes a build-script cfg"
    );
    let vendored: BTreeSet<&str> = RUNTIME_CRATE_ROOT_ATTRS.iter().copied().collect();
    assert_eq!(
        vendored, runtime,
        "RUNTIME_CRATE_ROOT_ATTRS must equal the runtime crate root's build-script-cfg attributes"
    );
}

/// The cfg-name scan reads predicates only, skips macro templates, and an
/// undeclared custom name is reported.
#[test]
fn custom_cfg_scan_reads_predicates() {
    let src = r#"
        #[cfg_attr(ipe_asan, sanitize(address = "off"), inline(never))]
        #[cfg_attr(not(ipe_asan), inline)]
        fn f() { if cfg!(unix) {} }
        #[cfg(all(target_os = "linux", feature = "web", not(custom_flag)))]
        fn g() {}
        macro_rules! m { ($(#[cfg($cfg:meta)])? $v:ident) => { $(#[cfg($cfg)])? fn $v() {} }; }
        // #[cfg(in_comment)]
    "#;
    let names: Vec<String> = cfg_names(src).into_iter().map(|(_, n)| n).collect();
    assert_eq!(
        names,
        [
            "ipe_asan",
            "ipe_asan",
            "unix",
            "target_os",
            "feature",
            "custom_flag"
        ]
    );
    let declared = check_cfg_names(
        "[lints.rust]\nunexpected_cfgs = { level = \"warn\", check-cfg = [\"cfg(ipe_asan)\"] }\n",
    );
    assert_eq!(declared, BTreeSet::from(["ipe_asan".to_owned()]));
    let undeclared: Vec<String> = undeclared_custom_cfgs(&cfg_names(src), &declared)
        .into_iter()
        .map(|(_, n)| n)
        .collect();
    assert_eq!(undeclared, ["custom_flag"]);
    let none = undeclared_custom_cfgs(&cfg_names(src), &BTreeSet::new());
    assert!(
        none.iter().any(|(_, n)| n == "ipe_asan"),
        "a manifest without the check-cfg leaves `ipe_asan` undeclared"
    );
}

/// The string literals of `project.rs` that reach the emitted app crate's own
/// sources (`main.rs` and its split modules), outside `#[cfg(test)]` items.
///
/// The vendored `ipe_runtime/mod.rs` texts (`RUNTIME_MOD_RS*`,
/// `WASM_RUNTIME_MOD_RS`), the manifest texts (`*CARGO_TOML`) and the vendored
/// crate-root attributes (`RUNTIME_CRATE_ROOT_ATTRS`, placed only beside the
/// vendored build script that declares their cfgs) are excluded: the first are
/// read by the vendored scan, the second are not Rust, and the last is held by
/// `vendored_crate_root_attrs_are_the_runtime_root_cfg_attrs`.
fn app_crate_strings(src: &str) -> Vec<String> {
    let toks = lex(src);
    let mut out = Vec::new();
    let mut current_const: Option<&str> = None;
    let mut i = 0usize;
    while let Some((_, tok)) = toks.get(i) {
        if let Some(end) = test_only_item_end(&toks, i) {
            i = end + 1;
            continue;
        }
        match tok {
            Tok::Ident(kw) if kw == "const" => {
                if let (Some((_, Tok::Ident(name))), Some((_, Tok::Punct(':')))) =
                    (toks.get(i + 1), toks.get(i + 2))
                {
                    current_const = Some(name.as_str());
                }
            }
            Tok::Punct(';') => current_const = None,
            Tok::Str(s) => {
                let excluded = current_const.is_some_and(|name| {
                    name.starts_with("RUNTIME_MOD_RS")
                        || name.starts_with("WASM_RUNTIME_MOD_RS")
                        || name.ends_with("CARGO_TOML")
                        || name == "RUNTIME_CRATE_ROOT_ATTRS"
                });
                if !excluded {
                    out.push(s.clone());
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Every feature the emitted `main.rs` text tests is declared by both native
/// app manifests.
///
/// The dependency-model app crate declares only its allocator features, so a
/// runtime feature gate in emitted app code (such as `db` over the db-backed
/// auth wrappers) is an unknown name there and compiles its code out; the
/// emitter selects such code at emit time instead.
#[test]
fn app_crate_gates_are_declared() {
    let declared: BTreeSet<String> = declared_features(CARGO_TOML)
        .intersection(&declared_features(CARGO_DEP_TOML))
        .cloned()
        .collect();
    assert!(
        declared.contains("alloc_dlmalloc") && declared.contains("alloc_mimalloc"),
        "precondition: both native manifests declare the allocator features: {declared:?}"
    );
    let strings = app_crate_strings(PROJECT_RS);
    assert!(
        strings.iter().any(|s| s.contains("fn auth_hash_password")),
        "precondition: the scan reads the emitted wrapper texts"
    );
    let mut drift = Vec::new();
    let mut scanned = 0usize;
    let texts = std::iter::once(("templates/main.rs", MAIN_RS.to_owned())).chain(
        strings
            .into_iter()
            .map(|s| ("project.rs emitted string", s)),
    );
    for (origin, text) in texts {
        for (line, name) in gate_features(&text, true) {
            scanned += 1;
            if !declared.contains(&name) {
                drift.push(format!("{origin}:{line}: feature {name:?}"));
            }
        }
        for (line, name) in undeclared_custom_cfgs(&cfg_names(&text), &BTreeSet::new()) {
            drift.push(format!("{origin}:{line}: cfg {name:?}"));
        }
    }
    assert!(
        scanned >= 2,
        "precondition: the scan reads `main.rs`'s allocator gates"
    );
    assert!(
        drift.is_empty(),
        "emitted app code tests a name a native app manifest does not declare; \
         select the code at emit time instead of gating it:\n{}",
        drift.join("\n")
    );
}

/// A runtime feature gate in an emitted app text is reported, and a manifest
/// const's text is not read as app code.
#[test]
fn app_crate_feature_gate_is_refused() {
    let src = concat!(
        "const W: &str = \"#[cfg(feature = \\\"db\\\")]\\npub fn w() {}\\n\";\n",
        "const X_CARGO_TOML: &str = \"#[cfg(feature = \\\"web\\\")]\";\n",
        "const RUNTIME_MOD_RS_Y: &str = \"#[cfg(feature = \\\"tui\\\")]\";\n",
    );
    let strings = app_crate_strings(src);
    assert_eq!(strings.len(), 1, "only the app text is read: {strings:?}");
    let gates: Vec<String> = strings
        .iter()
        .flat_map(|s| gate_features(s, true))
        .map(|(_, n)| n)
        .collect();
    assert_eq!(gates, ["db"]);
    assert!(
        !declared_features(CARGO_DEP_TOML).contains("db"),
        "the dependency-model app crate declares no `db` feature"
    );
}

/// The db-backed Auth wrappers are emitted exactly when the program uses both
/// Auth and Db; Auth alone emits only the Db-free wrappers.
#[test]
fn auth_wrappers_follow_auth_and_db() {
    let text = |auth, db| super::auth_wrapper_texts(auth, db).concat();
    let db_backed = ["fn auth_register(", "fn auth_login(", "fn auth_set_role("];
    assert!(text(false, true).is_empty());
    assert!(text(false, false).is_empty());
    let auth_only = text(true, false);
    assert!(auth_only.contains("fn auth_hash_password("));
    for name in db_backed {
        assert!(!auth_only.contains(name), "{name} emitted without Db");
    }
    let auth_db = text(true, true);
    assert!(auth_db.contains("fn auth_hash_password("));
    for name in db_backed {
        assert!(auth_db.contains(name), "{name} missing with Auth and Db");
    }
}

/// Every emitted Auth password wrapper takes a `Secret` and hands it to the
/// runtime unrevealed; no wrapper accepts a `String` password.
#[test]
fn auth_password_wrappers_take_a_secret() {
    let text = super::auth_wrapper_texts(true, true).concat();
    for head in [
        "fn auth_hash_password(pw: ipe_runtime::secret::Secret)",
        "fn auth_hash_password_bcrypt(pw: ipe_runtime::secret::Secret, ",
        "fn auth_verify_password(pw: ipe_runtime::secret::Secret, ",
        "fn auth_check_password(pw: ipe_runtime::secret::Secret)",
        "fn auth_register(conn: Db, email: String, password: ipe_runtime::secret::Secret)",
        "fn auth_login(conn: Db, email: String, password: ipe_runtime::secret::Secret)",
    ] {
        assert!(text.contains(head), "missing wrapper signature: {head}");
    }
    for refused in ["pw: String", "password: String", "secret_reveal(pw"] {
        assert!(!text.contains(refused), "a wrapper contains {refused}");
    }
}

/// The dependency names `manifest`'s cross-platform `[dependencies]` table
/// declares, and those its `[target.…]` tables declare as `(cfg, name)`, read
/// by a TOML parser.
type DependencyTables = (BTreeSet<String>, BTreeSet<(String, String)>);

fn dependency_tables(manifest: &str) -> Result<DependencyTables, String> {
    let parsed: toml::Table = manifest.parse().map_err(|e| format!("not TOML: {e}"))?;
    let keys = |deps: Option<&toml::Value>| -> BTreeSet<String> {
        deps.and_then(toml::Value::as_table)
            .map(|t| t.keys().cloned().collect())
            .unwrap_or_default()
    };
    let main = keys(parsed.get("dependencies"));
    let target = parsed
        .get("target")
        .and_then(toml::Value::as_table)
        .map(|targets| {
            targets
                .iter()
                .flat_map(|(cfg, t)| {
                    keys(t.get("dependencies"))
                        .into_iter()
                        .map(|dep| (cfg.clone(), dep))
                })
                .collect()
        })
        .unwrap_or_default();
    Ok((main, target))
}

/// Every dependency an augmenter adds lands in the cross-platform
/// `[dependencies]` table, alone and composed in emit order, so no target's
/// build loses a crate its vendored sources name — unless the runtime manifest
/// declares that dependency under that same `[target.…]` key, the only cfg
/// under which the vendored sources name it; and every composition is valid
/// TOML (no duplicate key).
#[test]
fn augmenter_dependencies_land_in_the_main_table() {
    let async_base = async_runtime_cargo_toml(CARGO_TOML, &tokio_base_features())
        .expect("async base must build");
    let base_tables = dependency_tables(&async_base);
    assert!(
        matches!(&base_tables, Ok((main, target)) if !main.is_empty() && !target.is_empty()),
        "precondition: the base carries both a main and a target-only dependency \
         table: {base_tables:?}"
    );
    let runtime_tables = dependency_tables(RUNTIME_CARGO_TOML);
    assert!(
        matches!(&runtime_tables, Ok((_, target)) if !target.is_empty()),
        "precondition: the runtime manifest carries a target-only dependency: {runtime_tables:?}"
    );
    let runtime_target = runtime_tables.map(|(_, target)| target).unwrap_or_default();
    let mut drift = Vec::new();
    let mut check = |name: &str, mode: &str, before: &str, after: &str| match (
        dependency_tables(before),
        dependency_tables(after),
    ) {
        (Ok((main_before, target_before)), Ok((main_after, target_after))) => {
            for dep in target_after
                .difference(&target_before)
                .filter(|dep| !runtime_target.contains(*dep))
            {
                drift.push(format!("{name} ({mode}): {dep:?} landed in a target table"));
            }
            for dep in main_before.difference(&main_after) {
                drift.push(format!("{name} ({mode}): {dep:?} left [dependencies]"));
            }
        }
        (before, after) => drift.push(format!("{name} ({mode}): {before:?} -> {after:?}")),
    };
    let mut composed = async_base.clone();
    for (name, augment) in AUGMENTERS {
        let alone = augment(&async_base);
        assert!(alone.is_ok(), "{name} augments the async base: {alone:?}");
        let Ok(alone) = alone else { return };
        check(name, "alone", &async_base, &alone);
        let next = augment(&composed);
        assert!(next.is_ok(), "{name} composes in emit order: {next:?}");
        let Ok(next) = next else { return };
        check(name, "composed", &composed, &next);
        composed = next;
    }
    let ffi = super::append_dependencies(&composed, "ffi_probe = \"=1.0.0\"\n", "test");
    assert!(ffi.is_ok(), "the ffi splice composes last: {ffi:?}");
    let Ok(ffi) = ffi else { return };
    check("ffi", "composed", &composed, &ffi);
    let grown = dependency_tables(&ffi).map(|(main, _)| main.len());
    let floor = base_tables.map(|(main, _)| main.len() + 20);
    assert!(
        matches!((&grown, &floor), (Ok(g), Ok(f)) if g >= f),
        "precondition: the composition adds the augmenters' dependencies: {grown:?} vs {floor:?}"
    );
    assert!(
        drift.is_empty(),
        "an augmenter splices a dependency outside the cross-platform \
         [dependencies] table:\n{}",
        drift.join("\n")
    );
}

/// The dependency splice reads its insertion point from the `[dependencies]`
/// table, whatever section follows, and refuses a manifest without exactly one.
#[test]
fn dependency_splice_targets_the_main_table() {
    const MANIFEST: &str = "[dependencies]\na = \"1\"\n\n# unix only\n\
                            [target.'cfg(unix)'.dependencies]\nb = \"1\"\n\n[profile.dev]\n";
    let out = super::append_dependencies(MANIFEST, "c = \"1\"\n\n", "test");
    assert!(
        matches!(&out, Ok(m) if m.starts_with("[dependencies]\na = \"1\"\nc = \"1\"\n\n# unix only\n")),
        "the line joins [dependencies] after its last entry: {out:?}"
    );
    let tables = out
        .as_deref()
        .map_err(|e| format!("{e:?}"))
        .and_then(dependency_tables);
    assert!(
        matches!(&tables, Ok((main, target)) if main.contains("c") && !target.iter().any(|(_, dep)| dep == "c")),
        "{tables:?}"
    );
    let no_newline = super::append_dependencies("[dependencies]\na = \"1\"", "c = \"1\"", "test");
    assert!(
        matches!(&no_newline, Ok(m) if m == "[dependencies]\na = \"1\"\nc = \"1\"\n"),
        "{no_newline:?}"
    );
    let nothing = super::append_dependencies(MANIFEST, "\n", "test");
    assert!(matches!(&nothing, Ok(m) if m == MANIFEST), "{nothing:?}");
    for drifted in [
        "[profile.dev]\n".to_owned(),
        format!("{MANIFEST}[dependencies]\nd = \"1\"\n"),
        "  [dependencies]\na = \"1\"\n".to_owned(),
    ] {
        let refused = super::append_dependencies(&drifted, "c = \"1\"\n", "test");
        assert!(
            matches!(refused, Err(Diagnostic::CompilerBug { .. })),
            "a manifest without exactly one [dependencies] header refuses: {refused:?}"
        );
    }
}

/// The runtime crate's manifest, whose feature edges a vendored augmenter mirrors.
const RUNTIME_CARGO_TOML: &str = include_str!("../../../../../runtime/rust/Cargo.toml");

/// One augmenter whose promoted surface must enable what the same runtime
/// feature enables: the runtime feature, the augmenter, and each feature or
/// optional dependency the vendored build reaches another way or never names,
/// with why.
type MirroredSurface = (
    &'static str,
    fn(&str) -> DResult<String>,
    &'static [(&'static str, &'static str)],
);

/// Every augmenter that stands for one runtime crate feature.
const MIRRORED: &[MirroredSurface] = &[(
    "webview",
    webview_cargo_toml,
    &[
        (
            "encoding",
            "the webview augmenter leaves `encoding` to the runtime projection, \
             which promotes it with the `encoding` / `bundle_route` module append",
        ),
        (
            "serde_urlencoded",
            "only the runtime crate's clippy-ban path probe names it, and no \
             vendored source does (`exempted_dependencies_are_named_by_no_vendored_source`)",
        ),
    ],
)];

/// A manifest's `[features]` table: each feature and the names it lists.
fn feature_edges(manifest: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let table = manifest
        .parse::<toml::Table>()
        .map_err(|e| format!("the manifest parses: {e}"))?;
    let features = table
        .get("features")
        .and_then(toml::Value::as_table)
        .ok_or("the manifest has a [features] table")?;
    features
        .iter()
        .map(|(name, list)| {
            let list = list
                .as_array()
                .ok_or_else(|| format!("feature {name:?} lists names"))?;
            let names = list
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("feature {name:?} lists only strings"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((name.clone(), names))
        })
        .collect()
}

/// The features `seeds` enable under `edges`, closed over the table.
///
/// A `dep:` entry enables no feature; `name/feature` enables `name`, and
/// `name?/feature` enables nothing of its own.
fn feature_closure<'a>(
    edges: &BTreeMap<String, Vec<String>>,
    seeds: impl IntoIterator<Item = &'a str>,
) -> BTreeSet<String> {
    closure(edges, seeds, &[]).features
}

/// What a feature selection turns on: features and optional dependencies.
struct Closure {
    features: BTreeSet<String>,
    deps: BTreeSet<String>,
}

/// The features and dependencies `seeds` enable under `edges`, closed over
/// the table; a feature named in `leaves` is on but its own edges are not
/// followed.
///
/// `dep:name` enables the dependency `name`; a bare name the table does not
/// declare is the implicit feature of the optional dependency `name`, so it
/// enables that dependency; `name/feature` enables `name` (dependency and, when
/// declared, feature) and `name?/feature` enables nothing of its own.
fn closure<'a>(
    edges: &BTreeMap<String, Vec<String>>,
    seeds: impl IntoIterator<Item = &'a str>,
    leaves: &[&str],
) -> Closure {
    let mut features = BTreeSet::new();
    let mut deps = BTreeSet::new();
    let mut todo: Vec<String> = seeds.into_iter().map(str::to_owned).collect();
    while let Some(name) = todo.pop() {
        if !features.insert(name.clone()) {
            continue;
        }
        if !edges.contains_key(&name) {
            deps.insert(name.clone());
        }
        if leaves.contains(&name.as_str()) {
            continue;
        }
        for entry in edges.get(&name).into_iter().flatten() {
            if let Some(dep) = entry.strip_prefix("dep:") {
                deps.insert(dep.to_owned());
                continue;
            }
            let enabled = match entry.split_once('/') {
                Some((dep, _)) if dep.ends_with('?') => continue,
                Some((dep, _)) => {
                    deps.insert(dep.to_owned());
                    dep
                }
                None => entry.as_str(),
            };
            todo.push(enabled.to_owned());
        }
    }
    Closure { features, deps }
}

/// The optional dependencies a manifest declares, in `[dependencies]` and in
/// every `[target.*.dependencies]` table.
fn optional_deps(manifest: &str) -> Result<BTreeSet<String>, String> {
    let table = manifest
        .parse::<toml::Table>()
        .map_err(|e| format!("the manifest parses: {e}"))?;
    let targets = table
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|targets| targets.values())
        .filter_map(|target| target.get("dependencies"));
    Ok(table
        .get("dependencies")
        .into_iter()
        .chain(targets)
        .filter_map(toml::Value::as_table)
        .flat_map(|deps| deps.iter())
        .filter(|(_, spec)| spec.get("optional").and_then(toml::Value::as_bool) == Some(true))
        .map(|(name, _)| name.clone())
        .collect())
}

/// Every feature name a vendored source gates on.
fn vendored_gated_features() -> BTreeSet<String> {
    let root = runtime_src();
    let mut gated = BTreeSet::new();
    for rel in rust_files(&root) {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if REPLACED.contains(&rel_s.as_str()) || EXCLUDED.iter().any(|(f, _)| *f == rel_s) {
            continue;
        }
        let src = std::fs::read_to_string(root.join(&rel)).expect("runtime source must read");
        gated.extend(cfg_features(&src).into_iter().map(|(_, name)| name));
    }
    for text in [RUNTIME_MOD_RS, RUNTIME_CONFIG_RS] {
        gated.extend(cfg_features(text).into_iter().map(|(_, name)| name));
    }
    for (_, body) in mod_rs_appends() {
        gated.extend(cfg_features(&body).into_iter().map(|(_, name)| name));
    }
    gated
}

/// How `vendored` (an augmented manifest grown from `base`) departs from the
/// runtime manifest `runtime` for `feature`.
///
/// Reports each feature a vendored source gates on that the runtime
/// selection enables and the augmented default leaves off (unless `exempt`
/// names it), and each feature the augmenter switches on that the runtime
/// selection does not. The same holds for the optional dependencies the
/// vendored manifest declares: each one the runtime selection turns on (other
/// than through an exempt feature) is on in the vendored build unless `exempt`
/// names it, and each one the augmenter turns on the runtime selection turns on.
fn mirror_drift(
    feature: &str,
    runtime: &str,
    base: &str,
    vendored: &str,
    exempt: &[(&str, &str)],
    gated: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let runtime_on = feature_closure(&feature_edges(runtime)?, [feature]);
    let vendored_edges = feature_edges(vendored)?;
    let base_default = default_features(base);
    let vendored_default = default_features(vendored);
    let before = feature_closure(
        &feature_edges(base)?,
        base_default.iter().map(String::as_str),
    );
    let after = feature_closure(&vendored_edges, vendored_default.iter().map(String::as_str));
    let runtime_edges = feature_edges(runtime)?;
    let exempt_names: Vec<&str> = exempt.iter().map(|(name, _)| *name).collect();
    let runtime_deps = closure(&runtime_edges, [feature], &exempt_names).deps;
    let runtime_all_deps = closure(&runtime_edges, [feature], &[]).deps;
    let before_deps = closure(
        &feature_edges(base)?,
        base_default.iter().map(String::as_str),
        &[],
    )
    .deps;
    let after_deps = closure(
        &vendored_edges,
        vendored_default.iter().map(String::as_str),
        &[],
    )
    .deps;
    let optional = optional_deps(vendored)?;
    let mut drift = Vec::new();
    for name in runtime_on.intersection(gated) {
        if !after.contains(name) && !exempt.iter().any(|(e, _)| e == name) {
            drift.push(format!(
                "{feature}: the runtime enables {name:?}, the vendored build leaves it off"
            ));
        }
    }
    for name in after.difference(&before) {
        if !runtime_on.contains(name) {
            drift.push(format!(
                "{feature}: the vendored build enables {name:?}, the runtime does not"
            ));
        }
    }
    for (name, _) in exempt {
        let vendored_on = after.contains(*name) || after_deps.contains(*name);
        let runtime_has = runtime_on.contains(*name) || runtime_all_deps.contains(*name);
        if vendored_on || !runtime_has {
            drift.push(format!("{feature}: stale exemption {name:?}"));
        }
    }
    for name in runtime_deps.intersection(&optional) {
        if !after_deps.contains(name) && !exempt.iter().any(|(e, _)| e == name) {
            drift.push(format!(
                "{feature}: the runtime turns on dependency {name:?}, the vendored build leaves it off"
            ));
        }
    }
    for name in after_deps.difference(&before_deps) {
        if optional.contains(name) && !runtime_all_deps.contains(name) {
            drift.push(format!(
                "{feature}: the vendored build turns on dependency {name:?}, the runtime does not"
            ));
        }
    }
    Ok(drift)
}

/// A vendored surface enables the features its runtime crate feature enables.
///
/// The augmenter's promoted default, closed over the vendored `[features]`
/// table, holds every feature a vendored source gates on that the runtime
/// crate's own selection of that feature enables, and adds none it does not:
/// a vendored build compiles the same gated code a crate-dependency build
/// does.
#[test]
fn webview_edges_mirror_the_runtime_manifest() {
    let gated = vendored_gated_features();
    assert!(
        gated.contains("webview-shell") && gated.contains("browser-open"),
        "precondition: the vendored sources gate on the webview shell: {gated:?}"
    );
    let async_base = async_runtime_cargo_toml(CARGO_TOML, &tokio_base_features())
        .expect("async base must build");
    let mut drift = Vec::new();
    for (feature, augment, exempt) in MIRRORED {
        let vendored = augment(&async_base).expect("the augmenter builds on the async base");
        drift.extend(
            mirror_drift(
                feature,
                RUNTIME_CARGO_TOML,
                &async_base,
                &vendored,
                exempt,
                &gated,
            )
            .expect("both manifests parse"),
        );
    }
    assert!(
        drift.is_empty(),
        "a vendored surface enables other gated features than the runtime crate \
         feature it stands for; mirror the runtime edges in templates/Cargo.toml \
         and its augmenter:\n{}",
        drift.join("\n")
    );
}

/// An exempted optional dependency is one no vendored source names: a vendored
/// module that starts naming it needs the edge, not the exemption.
#[test]
fn exempted_dependencies_are_named_by_no_vendored_source() {
    let optional = optional_deps(RUNTIME_CARGO_TOML).expect("the runtime manifest parses");
    let root = runtime_src();
    let mut sources: Vec<(String, String)> = rust_files(&root)
        .into_iter()
        .map(|rel| (rel.to_string_lossy().replace('\\', "/"), rel))
        .filter(|(rel_s, _)| {
            !REPLACED.contains(&rel_s.as_str()) && !EXCLUDED.iter().any(|(f, _)| f == rel_s)
        })
        .map(|(rel_s, rel)| {
            let src = std::fs::read_to_string(root.join(rel)).expect("runtime source must read");
            (rel_s, src)
        })
        .collect();
    sources.push(("RUNTIME_MOD_RS".to_owned(), RUNTIME_MOD_RS.to_owned()));
    sources.push(("RUNTIME_CONFIG_RS".to_owned(), RUNTIME_CONFIG_RS.to_owned()));
    sources.extend(mod_rs_appends());
    for (feature, _, exempt) in MIRRORED {
        for (name, _) in exempt.iter().filter(|(name, _)| optional.contains(*name)) {
            let ident = name.replace('-', "_");
            let naming: Vec<&str> = sources
                .iter()
                .filter(|(_, src)| src.contains(&ident))
                .map(|(rel, _)| rel.as_str())
                .collect();
            assert!(
                naming.is_empty(),
                "{feature}: exempt dependency {name:?} is named by {naming:?}"
            );
        }
    }
}

/// An exempt dependency is left off without drift; an exemption the vendored
/// build turns on, or the runtime never does, is drift.
#[test]
fn a_stale_dependency_exemption_is_refused() {
    const RUNTIME: &str = "[features]\na = [\"dep:x\"]\n";
    const BASE: &str = "[features]\ndefault = []\na = []\n";
    const DEPS: &str = "[dependencies]\nx = { version = \"1\", optional = true }\n\
                        y = { version = \"1\", optional = true }\n";
    let gated: BTreeSet<String> = ["a"].map(str::to_owned).into();
    let check = |edges: &str, exempt: &[(&str, &str)]| {
        let vendored = format!("[features]\ndefault = [\"a\"]\na = [{edges}]\n{DEPS}");
        mirror_drift("a", RUNTIME, BASE, &vendored, exempt, &gated).expect("fixtures parse")
    };
    assert_eq!(check("", &[("x", "")]), Vec::<String>::new());
    assert_eq!(
        check("\"dep:x\"", &[("x", "")]),
        ["a: stale exemption \"x\""],
        "the vendored build turns it on"
    );
    assert_eq!(
        check("\"dep:x\"", &[("y", "")]),
        ["a: stale exemption \"y\""],
        "the runtime never turns it on"
    );
}

/// A vendored manifest that drops or adds an edge is drift, and the webview
/// surgery rewrites the declaration lines, never prose quoting them.
#[test]
fn feature_edge_drift_is_refused() {
    const RUNTIME: &str =
        "[features]\na = [\"b\", \"dep:x\"]\nb = [\"c\", \"t/sub\"]\nc = []\nt = []\n";
    const BASE: &str = "[features]\ndefault = []\na = []\nb = [\"c\"]\nc = []\nd = []\nt = []\n";
    let gated: BTreeSet<String> = ["a", "b", "c", "d", "t"].map(str::to_owned).into();
    let check = |vendored: &str, exempt: &[(&str, &str)]| {
        mirror_drift("a", RUNTIME, BASE, vendored, exempt, &gated).expect("fixtures parse")
    };
    let mirrored =
        "[features]\ndefault = [\"a\"]\na = [\"b\", \"t\"]\nb = [\"c\"]\nc = []\nd = []\nt = []\n";
    assert_eq!(check(mirrored, &[]), Vec::<String>::new());
    let dropped = mirrored.replacen("a = [\"b\", \"t\"]", "a = [\"t\"]", 1);
    assert_eq!(check(&dropped, &[]).len(), 2, "{:?}", check(&dropped, &[]));
    let added = mirrored.replacen("a = [\"b\", \"t\"]", "a = [\"b\", \"t\", \"d\"]", 1);
    assert_eq!(check(&added, &[]).len(), 1, "{:?}", check(&added, &[]));
    assert_eq!(
        check(mirrored, &[("c", "")]).len(),
        1,
        "a stale exemption is drift"
    );

    let with_dep = format!(
        "{}\n[dependencies]\nx = {{ version = \"1\", optional = true }}\n\
         y = {{ version = \"1\", optional = true }}\n",
        mirrored.replacen("a = [\"b\", \"t\"]", "a = [\"b\", \"t\", \"dep:x\"]", 1)
    );
    assert_eq!(check(&with_dep, &[]), Vec::<String>::new(), "{with_dep}");
    let dropped_dep = with_dep.replacen(", \"dep:x\"]", "]", 1);
    assert_eq!(
        check(&dropped_dep, &[]),
        ["a: the runtime turns on dependency \"x\", the vendored build leaves it off"],
        "a dropped `dep:` edge is drift"
    );
    let added_dep = with_dep.replacen("\"dep:x\"]", "\"dep:x\", \"dep:y\"]", 1);
    assert_eq!(
        check(&added_dep, &[]),
        ["a: the vendored build turns on dependency \"y\", the runtime does not"],
        "an added `dep:` edge is drift"
    );
    let target_dep = format!(
        "{mirrored}\n[target.'cfg(unix)'.dependencies]\nx = {{ version = \"1\", optional = true }}\n"
    );
    assert_eq!(
        check(&target_dep, &[]).len(),
        1,
        "a target-table optional dependency the runtime turns on is mirrored too"
    );
    let via_exempt = closure(
        &feature_edges("[features]\na = [\"e\"]\ne = [\"dep:z\", \"w\"]\n").expect("parses"),
        ["a"],
        &["e"],
    );
    assert!(
        via_exempt.features.contains("e") && via_exempt.deps.is_empty(),
        "an exempt feature's own dependency edges are not followed"
    );
    let implicit = closure(
        &feature_edges("[features]\na = [\"w\", \"v/f\", \"u?/f\"]\n").expect("parses"),
        ["a"],
        &[],
    );
    assert_eq!(
        implicit.deps,
        BTreeSet::from(["v", "w"].map(str::to_owned)),
        "a bare undeclared name and `v/f` turn on their dependency; `u?/f` does not"
    );

    let vendored = webview_cargo_toml(CARGO_TOML).expect("the webview manifest builds");
    let lines: Vec<&str> = vendored.lines().collect();
    assert!(
        lines.contains(&r#"webview = ["webview-shell", "web-core"]"#),
        "{vendored}"
    );
    assert!(
        lines.contains(&r#"webview-shell = ["dep:wry", "dep:tao", "dep:gtk", "browser-open"]"#),
        "{vendored}"
    );
    let table = vendored
        .split_once("\n[target.'cfg(target_os = \"linux\")'.dependencies]\n")
        .map(|(_, table)| table);
    assert_eq!(
        table,
        Some("gtk = { version = \"0.18\", optional = true }\n"),
        "gtk is a Linux-only optional dependency, as the runtime crate declares it: {vendored}"
    );
    assert!(!lines.contains(&"webview = []"), "{vendored}");
    for drifted in [
        CARGO_TOML.replacen("\nwebview = []\n", "\n", 1),
        CARGO_TOML.replacen("\nwebview = []\n", "\nwebview = []\nwebview = []\n", 1),
        CARGO_TOML.replacen("\nwebview-shell = [\"browser-open\"]\n", "\n", 1),
        format!("{CARGO_TOML}\n[target.'cfg(target_os = \"linux\")'.dependencies]\n"),
    ] {
        assert_ne!(drifted, CARGO_TOML, "precondition: the fixture drifts");
        let refused = webview_cargo_toml(&drifted);
        assert!(
            matches!(refused, Err(Diagnostic::CompilerBug { .. })),
            "a manifest without exactly one anchor line refuses: {refused:?}"
        );
    }
}

// ── the vendored wasm manifest is a projection of the runtime registry ─────

/// The vendored feature universe: every feature the base vendored manifest
/// declares, `default` aside.
fn vendored_universe() -> BTreeSet<String> {
    let mut universe = vendored_declared();
    universe.remove("default");
    universe
}

/// One vendored wasm emit's manifest per build intent and `Env.public` use,
/// each labelled with its shape.
#[allow(clippy::expect_used)] // a bare wasm fixture builds and assembles
fn wasm_vendored_manifests() -> Vec<(String, crate::BuildIntent, String)> {
    let interner = ipe_intern::Interner::new();
    let program = ipe_ir::Program {
        modules: vec![],
        imports_unsafe_submodule: false,
        imported_web_capabilities: BTreeSet::new(),
        effect_demands: Vec::new(),
    };
    let mut manifests = Vec::new();
    for intent in [crate::BuildIntent::Release, crate::BuildIntent::Development] {
        for env_public in [false, true] {
            let settings = crate::EmitSettings {
                target: Target::WasmClient,
                intent,
                ..crate::EmitSettings::unconfigured()
            };
            let mut ctx = crate::EmitCtx::build(&interner, &program, settings)
                .expect("a bare wasm emit context builds");
            ctx.uses_env_public = env_public;
            let project = super::assemble_project_files(&ctx, super::bare_crate_root())
                .expect("a bare vendored wasm emit assembles");
            manifests.push((
                format!("{intent:?}, Env.public {env_public}"),
                intent,
                project.cargo_toml,
            ));
        }
    }
    manifests
}

/// The cfg name a `check-cfg` entry's body (the text after `cfg(`) declares.
fn check_cfg_entry_name(body: &str) -> Option<String> {
    let end = body.find([',', ')'])?;
    body.get(..end).map(|name| name.trim().to_owned())
}

/// The feature names a manifest makes known to rustc: its `[features]` keys
/// (`default` aside) and every value of its `cfg(feature, values(..))`
/// check-cfg entries.
///
/// A check-cfg entry naming `feature` in any other shape is an error, never
/// skipped, so a respelled entry cannot hide its names.
fn known_features(manifest: &str) -> Result<BTreeSet<String>, String> {
    let mut known: BTreeSet<String> = feature_edges(manifest)?
        .into_keys()
        .filter(|name| name != "default")
        .collect();
    let doc = manifest
        .parse::<toml::Table>()
        .map_err(|e| format!("the manifest parses: {e}"))?;
    let entries = doc
        .get("lints")
        .and_then(|lints| lints.get("rust"))
        .and_then(|rust| rust.get("unexpected_cfgs"))
        .and_then(|cfgs| cfgs.get("check-cfg"))
        .and_then(toml::Value::as_array)
        .ok_or("the manifest has a `[lints.rust]` check-cfg list")?;
    for entry in entries {
        let entry = entry.as_str().ok_or("a check-cfg entry is a string")?;
        let body = entry
            .strip_prefix("cfg(")
            .ok_or_else(|| format!("check-cfg entry {entry:?} opens with `cfg(`"))?;
        if check_cfg_entry_name(body).as_deref() != Some("feature") {
            continue;
        }
        let values = body
            .strip_prefix("feature, values(")
            .and_then(|rest| rest.strip_suffix("))"))
            .ok_or_else(|| format!("feature check-cfg entry {entry:?} lists `values(..)`"))?;
        for value in values.split(',') {
            let name = value
                .trim()
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .ok_or_else(|| format!("check-cfg value {value:?} is one quoted name"))?;
            known.insert(name.to_owned());
        }
    }
    Ok(known)
}

/// How the names `manifest` makes known to rustc depart from `universe`.
fn known_drift(manifest: &str, universe: &BTreeSet<String>) -> Result<Vec<String>, String> {
    let known = known_features(manifest)?;
    let unknown = universe
        .difference(&known)
        .map(|name| format!("unknown {name:?}"));
    let foreign = known
        .difference(universe)
        .map(|name| format!("outside the universe {name:?}"));
    Ok(unknown.chain(foreign).collect())
}

/// Every vendored wasm emit makes known to rustc exactly the vendored universe,
/// so no runtime gate the wasm sources carry names an unexpected cfg.
#[test]
fn wasm_vendored_manifest_knows_exactly_the_vendored_universe() {
    let universe = vendored_universe();
    assert!(
        universe.contains("server") && universe.contains("wasm-client"),
        "precondition: the vendored universe holds the native and browser names: {universe:?}"
    );
    let manifests = wasm_vendored_manifests();
    assert_eq!(
        manifests.len(),
        4,
        "both intents, with and without Env.public"
    );
    let mut drift = Vec::new();
    for (shape, _, manifest) in &manifests {
        match known_drift(manifest, &universe) {
            Ok(lines) => drift.extend(lines.into_iter().map(|line| format!("{shape}: {line}"))),
            Err(error) => drift.push(format!("{shape}: {error}")),
        }
    }
    assert!(
        drift.is_empty(),
        "the vendored wasm manifest must know exactly the vendored universe:\n{}",
        drift.join("\n")
    );

    let Some((_, _, manifest)) = manifests.first() else {
        return;
    };
    let dropped = manifest.replacen("\"server\"", "\"tokio\"", 1);
    assert_ne!(
        &dropped, manifest,
        "precondition: `server` is a check-cfg value"
    );
    assert_eq!(
        known_drift(&dropped, &universe),
        Ok(vec!["unknown \"server\"".to_owned()]),
        "a name dropped from the check-cfg list is reported"
    );
    let added = manifest.replacen("values(", "values(\"not-a-runtime-feature\", ", 1);
    assert_ne!(
        &added, manifest,
        "precondition: the manifest lists check-cfg values"
    );
    assert_eq!(
        known_drift(&added, &universe),
        Ok(vec![
            "outside the universe \"not-a-runtime-feature\"".to_owned()
        ]),
        "a name outside the universe is reported"
    );
    let respelled = manifest.replacen("cfg(feature, values(", "cfg(feature,values(", 1);
    assert_ne!(
        &respelled, manifest,
        "precondition: the manifest has a feature entry"
    );
    assert!(
        known_drift(&respelled, &universe).is_err(),
        "a feature check-cfg entry in another shape is refused, never skipped"
    );
}

/// The feature names a manifest's `default` turns on, closed over its table.
fn on_features(manifest: &str) -> Result<BTreeSet<String>, String> {
    let edges = feature_edges(manifest)?;
    let default = edges
        .get("default")
        .ok_or("the manifest declares `default`")?;
    Ok(feature_closure(&edges, default.iter().map(String::as_str)))
}

/// How a vendored wasm manifest's on-set departs from the runtime crate's own
/// `wasm-client` selection (with `dev-posture` on a development emit), limited
/// to the vendored universe.
fn on_drift(
    manifest: &str,
    intent: crate::BuildIntent,
    universe: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let roots: &[&str] = match intent {
        crate::BuildIntent::Release => &["wasm-client"],
        crate::BuildIntent::Development => &["wasm-client", "dev-posture"],
    };
    let expected: BTreeSet<String> =
        feature_closure(&feature_edges(RUNTIME_CARGO_TOML)?, roots.iter().copied())
            .into_iter()
            .filter(|name| universe.contains(name))
            .collect();
    let on = on_features(manifest)?;
    let off = expected
        .difference(&on)
        .map(|name| format!("the runtime turns on {name:?}, the manifest leaves it off"));
    let extra = on
        .difference(&expected)
        .map(|name| format!("the manifest turns on {name:?}, the runtime does not"));
    Ok(off.chain(extra).collect())
}

/// Every vendored wasm emit turns on exactly the runtime crate's wasm closure
/// within the vendored universe, so no gate the browser runtime compiles is
/// left off.
#[test]
fn wasm_vendored_on_set_is_the_runtime_wasm_closure() {
    let universe = vendored_universe();
    let manifests = wasm_vendored_manifests();
    let mut drift = Vec::new();
    for (shape, intent, manifest) in &manifests {
        match on_drift(manifest, *intent, &universe) {
            Ok(lines) => drift.extend(lines.into_iter().map(|line| format!("{shape}: {line}"))),
            Err(error) => drift.push(format!("{shape}: {error}")),
        }
    }
    assert!(
        drift.is_empty(),
        "the vendored wasm manifest's on-set must be the runtime's wasm closure:\n{}",
        drift.join("\n")
    );

    let Some((_, intent, manifest)) = manifests.first() else {
        return;
    };
    let dropped = manifest.replacen("\"regex\", ", "", 1);
    assert_ne!(&dropped, manifest, "precondition: `regex` is in `default`");
    assert_eq!(
        on_drift(&dropped, *intent, &universe),
        Ok(vec![
            "the runtime turns on \"regex\", the manifest leaves it off".to_owned()
        ]),
        "a projected name dropped from `default` is reported"
    );
}

/// The renderer refuses a projection the universe does not declare, a name
/// outside cargo's feature grammar, and a template whose anchors drifted.
#[test]
fn wasm_vendored_render_refuses_an_undeclared_projection() {
    const WHERE: &str = "ipe_backend_rust::project::wasm_vendored_cargo_toml";
    const CHECK_CFG_ANCHOR: &str = r#"unexpected_cfgs = { level = "warn", check-cfg = [] }"#;
    let wasm: RuntimeFeatureSet = std::iter::once(RuntimeFeature::WasmClient).collect();
    let refused = |result: &DResult<String>| matches!(result, Err(Diagnostic::CompilerBug { where_, .. }) if *where_ == WHERE);
    let rendered = wasm_vendored_cargo_toml(WASM_CARGO_TOML, CARGO_TOML, &wasm);
    assert!(
        rendered.is_ok(),
        "the shipped templates render: {rendered:?}"
    );

    let no_regex = CARGO_TOML.replacen("\nregex = []\n", "\n", 1);
    assert_ne!(
        no_regex, CARGO_TOML,
        "precondition: the universe declares `regex`"
    );
    let bad_name = CARGO_TOML.replacen("\nregex = []\n", "\nregex = []\n\"a\\\"b\" = []\n", 1);
    let no_anchor = WASM_CARGO_TOML.replacen(CHECK_CFG_ANCHOR, "", 1);
    assert_ne!(
        no_anchor, WASM_CARGO_TOML,
        "precondition: the template has its anchor"
    );
    let two_anchors = WASM_CARGO_TOML.replacen(
        CHECK_CFG_ANCHOR,
        &format!("{CHECK_CFG_ANCHOR}\n{CHECK_CFG_ANCHOR}"),
        1,
    );
    let hand_feature =
        WASM_CARGO_TOML.replacen("\ndefault = []\n", "\ndefault = []\nserver = []\n", 1);
    assert_ne!(
        hand_feature, WASM_CARGO_TOML,
        "precondition: the template has its features anchor"
    );
    for (case, template, universe) in [
        (
            "a projected name the universe lacks",
            WASM_CARGO_TOML,
            no_regex.as_str(),
        ),
        (
            "a universe name outside the grammar",
            WASM_CARGO_TOML,
            bad_name.as_str(),
        ),
        ("no check-cfg anchor", no_anchor.as_str(), CARGO_TOML),
        ("two check-cfg anchors", two_anchors.as_str(), CARGO_TOML),
        (
            "a hand-declared template feature",
            hand_feature.as_str(),
            CARGO_TOML,
        ),
    ] {
        let result = wasm_vendored_cargo_toml(template, universe, &wasm);
        assert!(refused(&result), "{case} must be refused: {result:?}");
    }
}

/// A check-cfg entry contributes its cfg name, and `feature` entries are no
/// custom cfg.
#[test]
fn check_cfg_names_reads_each_entry_name() {
    let manifest = "[lints.rust]\nunexpected_cfgs = { level = \"warn\", check-cfg = \
                    [\"cfg(ipe_asan)\", 'cfg(feature, values(\"db\", \"server\"))', \
                    'cfg(other, values(\"x\"))'] }\n";
    assert_eq!(
        check_cfg_names(manifest),
        BTreeSet::from(["ipe_asan".to_owned(), "other".to_owned()])
    );
}
