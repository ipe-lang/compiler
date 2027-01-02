//! A test child cleared of ambient target directories is deaf to a
//! `build.target-dir` in a cargo config file.

use std::path::PathBuf;
use std::process::Command;

use e2e_support::target::{cargo_program, clear_target_dir_env};

/// A fresh crate whose own cargo config pins the build elsewhere.
#[allow(clippy::expect_used)] // unwritable test scratch is an environment failure, not a case under test
fn config_pinned_crate() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ambient-target-{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    std::fs::create_dir_all(dir.join("src")).expect("create the crate");
    std::fs::create_dir_all(dir.join(".cargo")).expect("create the config dir");
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"ambient_target\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("write the manifest");
    std::fs::write(dir.join("src").join("lib.rs"), "").expect("write the crate root");
    std::fs::write(
        dir.join(".cargo").join("config.toml"),
        "[build]\ntarget-dir = \"pinned-elsewhere\"\n",
    )
    .expect("write the config");
    dir
}

#[test]
#[allow(clippy::expect_used)] // a failed `cargo metadata` is the failure under test
fn a_config_target_dir_never_reaches_a_cleared_child() {
    let dir = config_pinned_crate();
    let mut cmd = Command::new(cargo_program());
    cmd.args([
        "metadata",
        "--format-version",
        "1",
        "--no-deps",
        "--offline",
    ])
    .current_dir(&dir);
    clear_target_dir_env(&mut cmd);
    let out = cmd.output().expect("run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).expect("metadata is JSON");
    let reported = meta
        .get("target_directory")
        .and_then(serde_json::Value::as_str)
        .map(PathBuf::from)
        .expect("metadata names a target directory");
    assert_eq!(reported.file_name(), Some(std::ffi::OsStr::new("target")));
    assert_eq!(
        reported
            .parent()
            .and_then(|p| std::fs::canonicalize(p).ok()),
        std::fs::canonicalize(&dir).ok(),
        "the build stays in the crate's own directory, got {}",
        reported.display()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
