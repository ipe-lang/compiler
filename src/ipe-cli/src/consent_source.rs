//! The module a consent gate scans, with the package that owns it.
//!
//! Every consent screen (`.Unsafe` imports, browser web capabilities, native
//! crossings) attributes what it discloses to a package. The owner travels with
//! the module's text from the held source snapshot, so no screen is built from
//! text whose package is unknown.

use std::fmt;

/// The package a consent-scanned module belongs to.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Owner {
    /// The project's own `src/`.
    Project,
    /// The dependency declared under this name.
    Dependency(ipe_db::DepPackage),
}

impl fmt::Display for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Project => f.write_str("this project"),
            Self::Dependency(package) => write!(f, "package {}", package.name()),
        }
    }
}

/// A module a consent gate scans: its dotted path and its owner.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct ScannedModule {
    /// The dotted module path.
    pub module: String,
    /// The package holding the module.
    pub owner: Owner,
}

impl fmt::Display for ScannedModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (from {})", self.module, self.owner)
    }
}
