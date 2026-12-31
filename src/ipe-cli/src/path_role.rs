//! What a path in a filesystem error was for, so the error's remedy matches it.

/// Declare [`PathRole`] and its [`PathRole::ALL`] list from one variant list,
/// so a role cannot exist without being listed.
macro_rules! path_roles {
    ($($(#[$doc:meta])* $role:ident,)+) => {
        /// The role a path played when an operation on it failed.
        ///
        /// Every constructor of a path error names one; there is no default and
        /// no catch-all, and a role is never read off the path's spelling.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum PathRole {
            $($(#[$doc])* $role,)+
        }

        impl PathRole {
            /// Every role, in declaration order.
            pub const ALL: [Self; [$(PathRole::$role),+].len()] = [$(PathRole::$role),+];
        }
    };
}

path_roles! {
    /// The `.ipe` entry the user named, or the default entry.
    Entry,
    /// A `.ipe` module a project or import walk found.
    Module,
    /// The project root, `package.ipe`, `ipe.lock`, `src/`, `ffi/` or `.ipe-backup/`.
    Project,
    /// The current directory.
    WorkingDir,
    /// A file or directory ipe writes for a command: the out directory, the
    /// emitted crate, a target directory or a staged tree.
    BuildOutput,
    /// An ipe-owned rebuildable cache: the FFI, owner-trust, advisory or
    /// registry cache.
    Cache,
    /// An external program ipe runs.
    Tool,
    /// A file the user named that is not the entry: a trace, key, icon or profile.
    NamedInput,
    /// `<stdin>` or `<stdout>`.
    Stream,
}

#[cfg(test)]
mod tests {
    use super::PathRole;

    #[test]
    fn all_lists_each_role_once() {
        for (index, role) in PathRole::ALL.iter().enumerate() {
            let first = PathRole::ALL.iter().position(|other| other == role);
            assert_eq!(first, Some(index), "{role:?} is listed twice");
        }
    }
}
