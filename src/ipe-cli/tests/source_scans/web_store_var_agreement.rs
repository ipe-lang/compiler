//! The session-store variables a runtime refusal names are ones the emitted
//! entry reads.
//!
//! A session-store refusal tells the operator to set `IPE_WEB_STORE` or
//! `IPE_WEB_STORE_PATH`, each spelled in `store.rs` through a runtime
//! constant that reads its name off an `Ipe.Web` registry key, while the
//! backend emits the env read that supplies it, its name read off a registry
//! key too. This scan reads both sources and asserts each runtime constant
//! names a key the emitted entry reads. A drift anywhere in that chain would
//! name a fix no program honours.

/// The runtime source holding the store refusal's variable constants.
const RUNTIME_STORE_RS: &str = include_str!("../../../runtime/rust/src/web/store.rs");

/// The backend source emitting the web entry's store env reads.
const EMIT_WEB_RS: &str = include_str!("../../../compiler/backend/rust/src/emit_web.rs");

/// The runtime constants the scan reads, by name.
const STORE_CONSTS: [&str; 2] = ["STORE_VAR", "STORE_PATH_VAR"];

/// The registry key the one `const <name>: &str =
/// crate::env_registry::web::<KEY>.name();` in `src` reads.
fn const_registry_key<'a>(src: &'a str, name: &str) -> Option<&'a str> {
    let head = format!("const {name}: &str = crate::env_registry::web::");
    let mut found = src
        .lines()
        .filter_map(|line| line.trim().strip_prefix(head.as_str()))
        .filter_map(|rest| rest.strip_suffix(".name();"));
    let key = found.next()?;
    found.next().is_none().then_some(key)
}

/// The emitted store-argument text: the body of `emit_web.rs`'s
/// `web_store_args` fn.
fn web_store_args(emit: &str) -> Option<&str> {
    let (_, rest) = emit.split_once("fn web_store_args() -> String {\n")?;
    let (body, _) = rest.split_once("\n}\n")?;
    Some(body)
}

/// Whether the emitted entry reads the variable of registry key `key`
/// through the runtime's overlay-first accessor: the format argument bound to
/// the key's name fills a `system_getenv_or` name.
fn emitted_reads(emit: &str, key: &str) -> bool {
    let binding = format!(" = ipe_runtime_rust::env_registry::web::{key}.name(),");
    web_store_args(emit).is_some_and(|args| {
        args.contains("system_getenv_or(")
            && args
                .lines()
                .filter_map(|line| line.trim().strip_suffix(binding.as_str()))
                .any(|arg| {
                    args.contains(&format!("::std::string::String::from(\\\"{{{arg}}}\\\")"))
                })
    })
}

/// Each store variable a runtime refusal names is read by the emitted web entry.
#[test]
fn store_refusal_vars_are_emitted_reads() {
    for name in STORE_CONSTS {
        let key = const_registry_key(RUNTIME_STORE_RS, name);
        assert!(
            key.is_some_and(|key| emitted_reads(EMIT_WEB_RS, key)),
            "{name} names {key:?}, not a registry key the emitted web entry reads"
        );
    }
}

/// Prove the refusal: a key the entry does not read, a missing constant, a
/// doubled constant, and an entry that binds the key without reading it each
/// fail the scan.
#[test]
fn store_var_scan_refuses_drift() {
    assert!(!emitted_reads(EMIT_WEB_RS, "WEB_SESSIONS"));
    assert_eq!(const_registry_key("", "STORE_VAR"), None);
    let doubled = "const STORE_VAR: &str = crate::env_registry::web::WEB_STORE.name();\n\
                   const STORE_VAR: &str = crate::env_registry::web::WEB_STORE.name();\n";
    assert_eq!(const_registry_key(doubled, "STORE_VAR"), None);
    let unread = "fn web_store_args() -> String {\n    format!(\n        \"ipe_runtime::system::system_getenv_or(x)\",\n        store = ipe_runtime_rust::env_registry::web::WEB_STORE.name(),\n    )\n}\n";
    assert!(!emitted_reads(unread, "WEB_STORE"));
}
