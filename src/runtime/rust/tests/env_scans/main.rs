//! Environment-read scans over the runtime source: each module parses every
//! `.rs` file under `src/` with `syn` and pins where one family of variables
//! may be read or parsed.
//!
//! - [`ceiling_declaration`]: a numeric variable is parsed by the ceiling its
//!   registry entry declares, never by one built beside the reader.
//! - [`no_color_reader`]: `NO_COLOR` has exactly one reader.
//! - [`web_base`]: a web app's base path is read at one site, and no web module
//!   writes the environment.
//! - [`wasm_base`]: the browser client mounts under the base its entry parsed,
//!   never under the root.
#![cfg(not(target_arch = "wasm32"))]

#[path = "../support/cfg_scan.rs"]
mod cfg_scan;

#[path = "../support/source_tree.rs"]
mod source_tree;

mod ceiling_declaration;
mod no_color_reader;
mod wasm_base;
mod web_base;
