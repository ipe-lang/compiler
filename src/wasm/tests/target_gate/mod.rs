//! The in-browser compiler admits the program for the target its output is
//! built for.
//!
//! The playground's emitted crate is staged by its server and built by the
//! jail-runner with a plain host `cargo build`, then run as the host binary.
//! So the front end compiles for `Native`: target admission judges the
//! program for the host it runs on, never for a browser bundle it never
//! becomes.

/// The jail-runner's build and run harness, whose `cargo build` names the
/// target the emitted crate is built for.
const JAIL_RUNNER_MAIN: &str =
    include_str!("../../../../examples/wasm/language-playground/jail-runner/src/main.rs");
/// The jail-runner's path helpers, which name where the built binary lands.
const JAIL_RUNNER_RUN_JAILED: &str =
    include_str!("../../../../examples/wasm/language-playground/jail-runner/src/run_jailed.rs");

/// `source` with every run of whitespace collapsed to one space.
fn squashed(source: &str) -> String {
    source.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The body of the one `fn <name>` in `source`, up to the next top-level `}`.
fn fn_body<'s>(source: &'s str, name: &str) -> Option<&'s str> {
    let head = format!("fn {name}");
    let mut starts = source.match_indices(&head).filter(|(at, _)| {
        source
            .get(at + head.len()..)
            .and_then(|rest| rest.chars().next())
            .is_some_and(|next| next == '(' || next == '<')
    });
    let (start, _) = starts.next()?;
    if starts.next().is_some() {
        return None;
    }
    let rest = source.get(start..)?;
    rest.find("\n}\n").and_then(|end| rest.get(..end))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn the_jail_builds_the_emitted_crate_for_the_host() {
    let build = fn_body(JAIL_RUNNER_MAIN, "cargo_build_cmd").map(squashed);
    assert!(
        build.is_some(),
        "the jail-runner's `cargo_build_cmd` was not found"
    );
    let build = build.unwrap_or_default();
    assert!(
        build.contains(".arg(\"build\")"),
        "`cargo_build_cmd` runs `cargo build`: {build}"
    );
    assert!(
        !build.contains(".arg(\"--target\")"),
        "the jail builds for the host; a cross target means the playground's \
         compile target must follow it: {build}"
    );
    let binary = fn_body(JAIL_RUNNER_RUN_JAILED, "app_binary_path").map(squashed);
    assert!(
        binary.is_some_and(|body| body.contains(".join(\"crate-target\") .join(\"debug\")")),
        "the jail runs the host-layout binary `crate-target/debug/ipe-app`"
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn the_playground_emits_the_host_program_the_jail_runs() {
    let outcome = ipe_wasm::compile(
        "module Main exposing (main)\n\nimport Ipe.Io as Io\n\nmain : Task Error ()\nmain =\n    Io.println \"hello\"\n",
    );
    assert!(
        outcome.ok,
        "a printing program compiles: {}",
        outcome.diagnostics
    );
    let main_rs = outcome
        .emitted_rust
        .split_once("==== src/main.rs ====")
        .map(|(_, rest)| rest);
    assert!(
        main_rs.is_some_and(|text| text.contains("fn main()")),
        "the emitted crate is a host binary with a `fn main`:\n{}",
        outcome.emitted_rust
    );
    let manifest = outcome
        .emitted_rust
        .split_once("==== Cargo.toml ====")
        .map(|(_, rest)| rest);
    assert!(
        manifest.is_some_and(|text| !text.contains("wasm-bindgen")),
        "the emitted manifest is not a browser bundle's:\n{}",
        outcome.emitted_rust
    );
}

/// A kernel the browser target denies but the host provides is admitted:
/// the program is judged for the host it runs on.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn the_playground_admits_a_kernel_the_host_provides() {
    let outcome = ipe_wasm::compile(
        "module Main exposing (main)\n\n\
         import Ipe.Bytes as Bytes\n\
         import Ipe.Crypto as Crypto\n\
         import Ipe.Io as Io\n\n\
         main : Task Error ()\n\
         main =\n\
         \x20   Io.println (Crypto.digestToHex (Crypto.sha1 (Bytes.fromString \"x\")))\n",
    );
    assert!(outcome.ok, "{}", outcome.diagnostics);
}
