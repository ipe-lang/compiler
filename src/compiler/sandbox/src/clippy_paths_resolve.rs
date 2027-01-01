//! Names every path this crate's own code could call that `clippy.toml` bans
//! as a thread or process start, so rustc resolves each path and clippy's
//! `unfulfilled_lint_expectations` proves the ban still fires. The thread
//! spawns are root bans; the raw process starts are this crate's own, and the
//! `clippy_config` test asserts the config and this file name the same set.

const _STD_THREAD_SPAWN: () = {
    #[expect(clippy::disallowed_methods)]
    let _ = ::std::thread::spawn::<fn(), ()>;
    #[expect(clippy::disallowed_methods)]
    let _ = ::std::thread::Scope::spawn::<fn(), ()>;
};

const _STD_COMMAND: () = {
    #[expect(clippy::disallowed_methods)]
    let _ = ::std::process::Command::spawn;
    #[expect(clippy::disallowed_methods)]
    let _ = ::std::process::Command::status;
    #[expect(clippy::disallowed_methods)]
    let _ = ::std::process::Command::output;
};

#[cfg(unix)]
const _STD_COMMAND_EXT: () = {
    type Hook = fn() -> ::std::io::Result<()>;
    #[expect(clippy::disallowed_methods)]
    let _ = <::std::process::Command as ::std::os::unix::process::CommandExt>::exec;
    #[expect(clippy::disallowed_methods)]
    let _ = <::std::process::Command as ::std::os::unix::process::CommandExt>::pre_exec::<Hook>;
};
