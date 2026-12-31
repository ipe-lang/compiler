//! Generator for the mirrored blocks of `README.md`.
//!
//! Refills every `<!-- mirror:PAGE#NAME -->` slot from the region of that name
//! in the docs page, through [`ipe_docs::mirror`]. Text outside the slots is
//! authored by hand and left as it is.
//!
//! # Usage
//!
//! ```text
//! cargo run -p ipe_docs --bin gen-readme -- --repo-root <path>
//! ```
//!
//! By default `--repo-root` is the workspace root located by walking upward
//! from `CARGO_MANIFEST_DIR`.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ipe_docs::mirror::{README, fill_readme};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("gen-readme: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let repo_root = find_repo_root()?;
    let (current, filled, _) = fill_readme(&repo_root).map_err(|e| e.to_string())?;
    if current == filled {
        return Ok(());
    }
    let path = repo_root.join(README);
    std::fs::write(&path, filled).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn find_repo_root() -> Result<PathBuf, String> {
    let mut args = ipe_docs::argv::host_args()
        .map_err(|e| e.to_string())?
        .into_iter();
    while let Some(arg) = args.next() {
        if arg == "--repo-root" {
            let path = args
                .next()
                .ok_or_else(|| "--repo-root requires a path argument".to_owned())?;
            return Ok(PathBuf::from(path));
        }
    }
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    find_workspace_root(Path::new(manifest_dir))
}

fn find_workspace_root(start: &Path) -> Result<PathBuf, String> {
    let mut current = start;
    loop {
        let candidate = current.join("Cargo.toml");
        if candidate.exists() {
            let content = std::fs::read_to_string(&candidate)
                .map_err(|e| format!("cannot read {}: {e}", candidate.display()))?;
            if content.contains("[workspace]") {
                return Ok(current.to_owned());
            }
        }
        match current.parent() {
            Some(parent) => current = parent,
            None => return Err("workspace root not found — pass --repo-root".to_owned()),
        }
    }
}
