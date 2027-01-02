//! The run jail's supervising end.
//!
//! The launcher that created a run's scratch directory outlives the jailed
//! child, so it is the one place the directory can be removed once nothing
//! runs in it any more. While the child runs, the stop signals that would have
//! reached it had it replaced this process are relayed to it; once it is
//! reaped the scratch is dropped and this process ends as the child ended.
//!
//! A signal relayed to the child is sent only while its pid is provably the
//! child's: the child is waited for without being reaped, the relay is stopped,
//! and only then is the child reaped, so a recycled pid is never signalled.

use std::ffi::c_int;
use std::process::{Child, ExitStatus};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ipe_runtime_rust::system::SignalSet;
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions};
use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
use signal_hook::iterator::{Handle, Signals};

use super::RunJailDefect;

/// The stop signals relayed to the jailed child, in registration order.
pub const RELAYED: [c_int; 4] = [SIGHUP, SIGINT, SIGQUIT, SIGTERM];

/// The most interrupted waits retried before the child is reaped directly.
const WAIT_RETRY_CEILING: u32 = 1 << 16;

/// The signals the supervisor registers, given the set this process inherited
/// as ignored.
///
/// A signal inherited as ignored is never registered: a handler would reset it
/// to the default action in the child, which under a replacing exec kept
/// ignoring it (`nohup`, a non-interactive `&`). With the ignored set unknown
/// only `SIGTERM` is registered, so a termination request still reaches the
/// jail and every other signal keeps the disposition the child inherits.
pub fn relayed(ignored: Option<SignalSet>) -> Vec<c_int> {
    ignored.map_or_else(
        || vec![SIGTERM],
        |ignored| {
            RELAYED
                .into_iter()
                .filter(|signal| !ignored.contains(*signal))
                .collect()
        },
    )
}

/// The signals this process inherited as ignored.
#[cfg(target_os = "linux")]
fn inherited_ignored() -> Option<SignalSet> {
    use ipe_runtime_rust::system::{StatusMask, read_self_status, status_mask};
    read_self_status().and_then(|status| status_mask(&status, StatusMask::Ignored))
}

/// The signals this process inherited as ignored: unread off Linux.
#[cfg(not(target_os = "linux"))]
const fn inherited_ignored() -> Option<SignalSet> {
    None
}

/// Where a relayed signal goes.
#[derive(Debug)]
enum Target {
    /// The child has not started: the signals that arrived, each held once.
    Starting(Vec<c_int>),
    /// The child runs under this pid.
    Running(Pid),
    /// The child has exited: nothing is relayed any more.
    Exited,
}

impl Target {
    /// Relay `signal` to the child, or hold it until the child starts.
    fn relay(&mut self, signal: c_int) {
        match self {
            Self::Starting(held) => {
                if !held.contains(&signal) {
                    held.push(signal);
                }
            }
            Self::Running(pid) => send(*pid, signal),
            Self::Exited => {}
        }
    }

    /// Relay to `pid` from now on, first delivering every held signal.
    fn start(&mut self, pid: Pid) {
        if let Self::Starting(held) = std::mem::replace(self, Self::Running(pid)) {
            for signal in held {
                send(pid, signal);
            }
        }
    }
}

/// Send `signal` to `pid`; a child already gone is not an error.
fn send(pid: Pid, signal: c_int) {
    if let Some(signal) = Signal::from_named_raw(signal) {
        let _ = rustix::process::kill_process(pid, signal);
    }
}

/// The target, whatever a panicking holder left it as.
fn lock(target: &Mutex<Target>) -> MutexGuard<'_, Target> {
    target.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The installed stop-signal relay of one supervised jail.
pub struct Relay {
    target: Arc<Mutex<Target>>,
    handle: Handle,
    thread: std::thread::JoinHandle<()>,
}

impl Relay {
    /// Register the relayed signals and start the relay thread, before the
    /// child exists, so no signal arriving while it starts is lost.
    ///
    /// # Errors
    ///
    /// [`RunJailDefect::Spawn`] when the signals cannot be registered or the
    /// thread cannot start; no child has been started.
    pub(crate) fn install() -> Result<Self, RunJailDefect> {
        let wanted = relayed(inherited_ignored());
        let mut signals = Signals::new(&wanted).map_err(|e| RunJailDefect::Spawn {
            detail: format!("could not register the jail's stop-signal relay: {e}"),
        })?;
        let handle = signals.handle();
        let target = Arc::new(Mutex::new(Target::Starting(Vec::new())));
        let shared = Arc::clone(&target);
        let spawned = std::thread::Builder::new()
            .name("ipe-jail-relay".to_owned())
            .spawn(move || {
                for signal in signals.forever() {
                    lock(&shared).relay(signal);
                }
            });
        match spawned {
            Ok(thread) => Ok(Self {
                target,
                handle,
                thread,
            }),
            Err(e) => {
                handle.close();
                Err(RunJailDefect::Spawn {
                    detail: format!("could not start the jail's stop-signal relay: {e}"),
                })
            }
        }
    }

    /// Stop the relay without a child to relay to.
    pub(crate) fn stop(self) {
        *lock(&self.target) = Target::Exited;
        self.handle.close();
        let _ = self.thread.join();
    }

    /// Relay to `child` until it exits, stop the relay, then reap it.
    ///
    /// # Errors
    ///
    /// The error of reaping the child.
    pub(crate) fn until_reaped(self, mut child: Child) -> std::io::Result<ExitStatus> {
        let pid = Pid::from_child(&child);
        lock(&self.target).start(pid);
        // A failed wait leaves only the reap below, which waits on its own;
        // the relay is stopped first either way, so no signal can reach a pid
        // the child no longer holds.
        let _ = wait_exited_off_thread(pid);
        self.stop();
        child.wait()
    }
}

/// [`wait_exited`] on a waiter thread, this thread blocked joining it.
///
/// A stop signal handed to this thread while it is blocked in the C library's
/// `pthread_join` runs the handler at once; the
/// raw `waitid` system call is invisible to a runtime that defers signal
/// handlers to its next library call (the thread sanitizer), and `SA_RESTART`
/// restarts it, so waiting there would hold the signal back from the relay
/// while the child runs on. When no waiter thread starts or it ends without an
/// outcome, the wait runs here.
fn wait_exited_off_thread(pid: Pid) -> Result<(), rustix::io::Errno> {
    std::thread::Builder::new()
        .name("ipe-jail-wait".to_owned())
        .spawn(move || wait_exited(pid))
        .ok()
        .and_then(|waiter| waiter.join().ok())
        .unwrap_or_else(|| wait_exited(pid))
}

/// Wait for `pid` to exit without reaping it, so the pid stays the child's.
fn wait_exited(pid: Pid) -> Result<(), rustix::io::Errno> {
    let mut outcome = Err(rustix::io::Errno::INTR);
    for _ in 0..WAIT_RETRY_CEILING {
        outcome = rustix::process::waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .map(drop);
        if outcome != Err(rustix::io::Errno::INTR) {
            break;
        }
    }
    outcome
}

/// The exit code a shell reads for `status`: the child's own code, or
/// `128 + n` for a child ended by signal `n`.
pub fn exit_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt as _;
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128_i32.saturating_add(signal)))
        .unwrap_or(1)
}

/// End this process as the jailed child ended: by the same signal when one
/// ended it, else with its exit code.
pub fn end_as(status: ExitStatus) -> ! {
    use std::os::unix::process::ExitStatusExt as _;
    if let Some(signal) = status.signal() {
        // A signal whose default action ends the process ends it here; any
        // other falls through to the conventional exit code.
        let _ = signal_hook::low_level::emulate_default_handler(signal);
    }
    // IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — jail process control: the launcher that outlived the jailed child to remove its scratch ends with the child's status, as a replacing exec would have [ledger #boundary]
    std::process::exit(exit_code(status))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The set holding exactly `signals`.
    fn set(signals: &[c_int]) -> SignalSet {
        SignalSet(signals.iter().fold(0, |mask, signal| {
            let bit = u32::try_from(*signal - 1).expect("a signal number");
            mask | (1u64 << bit)
        }))
    }

    #[test]
    fn a_signal_inherited_as_ignored_is_never_registered() {
        assert_eq!(relayed(Some(set(&[SIGHUP]))), [SIGINT, SIGQUIT, SIGTERM]);
        assert_eq!(relayed(Some(set(&[SIGINT, SIGQUIT]))), [SIGHUP, SIGTERM]);
        assert!(relayed(Some(set(&RELAYED))).is_empty());
        assert_eq!(relayed(Some(set(&[]))), RELAYED);
    }

    #[test]
    fn unknown_dispositions_register_only_the_termination_request() {
        assert_eq!(relayed(None), [SIGTERM]);
    }

    #[test]
    fn a_signal_held_before_the_child_starts_is_held_once() {
        let mut target = Target::Starting(Vec::new());
        for signal in [SIGINT, SIGINT, SIGTERM, SIGINT] {
            target.relay(signal);
        }
        assert!(
            matches!(&target, Target::Starting(held) if held == &[SIGINT, SIGTERM]),
            "{target:?}"
        );
    }

    #[test]
    fn an_exited_child_is_never_signalled() {
        let mut target = Target::Exited;
        target.relay(SIGTERM);
        assert!(matches!(target, Target::Exited));
    }

    #[test]
    fn the_exit_code_is_the_childs_or_128_plus_its_signal() {
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(exit_code(ExitStatus::from_raw(7 << 8)), 7);
        assert_eq!(exit_code(ExitStatus::from_raw(0)), 0);
        assert_eq!(exit_code(ExitStatus::from_raw(SIGTERM)), 128 + SIGTERM);
        assert_eq!(exit_code(ExitStatus::from_raw(SIGINT)), 128 + SIGINT);
    }

    /// A supervised run ended in a child test process, since the run ends the
    /// process that supervises it. Each child half prints the paths it made,
    /// one `NAME=path` line each, before the run starts.
    #[cfg(target_os = "linux")]
    mod ends {
        use std::ffi::OsString;
        use std::io::{BufRead as _, Write as _};
        use std::os::unix::process::ExitStatusExt as _;
        use std::path::{Path, PathBuf};
        use std::process::{Command, ExitStatus, Stdio};
        use std::time::{Duration, Instant};

        use crate::run_jail::{JailArgv, JailLaunch};
        use crate::scratch::ScratchDir;

        /// The file planted outside the scratch, behind a link inside it.
        const KEPT: &str = "kept";

        /// How long a child half may take before it is killed as hung.
        const WALL: Duration = Duration::from_secs(20);

        /// A child half's process, its printed paths, and how it ended.
        struct Ended {
            status: ExitStatus,
            paths: Vec<(String, PathBuf)>,
            stdout: String,
        }

        impl Ended {
            /// The path the child half printed as `name`.
            #[allow(clippy::panic)] // a missing line is the test's failure
            fn path(&self, name: &str) -> &Path {
                match self.paths.iter().find(|(n, _)| n == name) {
                    Some((_, path)) => path,
                    None => panic!("the child printed no {name}: {}", self.stdout),
                }
            }
        }

        /// Run the ignored child half `name`, calling `armed` with the id of its
        /// supervising thread once it prints `READY`, and wait for it to end.
        /// A signal sent to that id is handed to that thread, as the launcher's
        /// own thread receives it, not to the test harness's first thread.
        #[allow(clippy::panic)] // a hung child half is the test's failure
        #[allow(clippy::disallowed_methods)] // the test binary re-runs itself as the child half
        fn run_child(
            name: &str,
            armed: impl FnOnce(rustix::process::Pid) + Send + 'static,
        ) -> Ended {
            let exe = std::env::current_exe().expect("this test binary");
            let test = format!("run_jail::supervise::tests::ends::{name}");
            let mut child = Command::new(exe)
                .args([
                    "--exact",
                    test.as_str(),
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("the child half runs");
            let stdout = child.stdout.take().expect("piped stdout");
            let reader = std::thread::Builder::new()
                .spawn(move || {
                    let mut armed = Some(armed);
                    let mut supervisor = None;
                    let mut seen = String::new();
                    for line in std::io::BufReader::new(stdout).lines() {
                        let Ok(line) = line else { break };
                        if let Some(tid) = line.strip_prefix("SUPERVISOR=") {
                            supervisor = tid.parse().ok().and_then(rustix::process::Pid::from_raw);
                        }
                        if line.trim() == "READY"
                            && let Some(tid) = supervisor
                            && let Some(armed) = armed.take()
                        {
                            armed(tid);
                        }
                        seen.push_str(&line);
                        seen.push('\n');
                    }
                    seen
                })
                .expect("the reader thread starts");
            let deadline = Instant::now() + WALL;
            let status = loop {
                match child.try_wait().expect("poll the child half") {
                    Some(status) => break status,
                    None if Instant::now() >= deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!("the child half {name} hung");
                    }
                    None => std::thread::sleep(Duration::from_millis(20)),
                }
            };
            let stdout = reader.join().expect("the reader thread");
            let paths = stdout
                .lines()
                .filter_map(|line| line.split_once('='))
                .filter(|(name, _)| name.chars().all(|c| c.is_ascii_uppercase()))
                .map(|(name, path)| (name.to_owned(), PathBuf::from(path)))
                .collect();
            Ended {
                status,
                paths,
                stdout,
            }
        }

        /// Make the run's scratch, plant a link in it to a directory outside
        /// holding [`KEPT`], print both paths, then run `script` supervised.
        #[allow(clippy::panic)] // reaching the end is the failure: the run returned
        fn supervise(script: &str) {
            let scratch = ScratchDir::new("ipe-supervise").expect("scratch dir");
            // Never removed by this process, which the run ends: the parent
            // half removes it once it has checked it.
            let outside = ScratchDir::new("ipe-supervise-outside")
                .expect("outside dir")
                .into_path();
            std::fs::write(outside.join(KEPT), b"kept").expect("plant the kept file");
            std::os::unix::fs::symlink(&outside, scratch.path().join("link"))
                .expect("plant the link");
            std::fs::write(scratch.path().join("left"), b"left").expect("a file in the scratch");
            let mut out = std::io::stdout().lock();
            // libtest leaves `test <name> ... ` unterminated on this stream; the
            // first `NAME=path` line must start its own line.
            writeln!(out).expect("print");
            writeln!(out, "SCRATCH={}", scratch.path().display()).expect("print");
            writeln!(out, "OUTSIDE={}", outside.display()).expect("print");
            let thread = std::fs::read_link("/proc/thread-self").expect("this thread");
            let tid = thread.file_name().expect("a thread id");
            writeln!(out, "SUPERVISOR={}", tid.display()).expect("print");
            out.flush().expect("flush");
            drop(out);
            let argv = ["/bin/sh", "-c", script].map(OsString::from).to_vec();
            let launch = JailLaunch::fd_free(&JailArgv::fd_free(argv)).expect("a launch");
            let defect = launch.run_to_end(scratch);
            panic!("the supervised run returned: {defect:?}");
        }

        /// The scratch is gone, and the link inside it was removed, never
        /// followed: the directory it named keeps its contents.
        fn assert_cleaned(ended: &Ended) {
            let scratch = ended.path("SCRATCH");
            let outside = ended.path("OUTSIDE");
            let kept = outside.join(KEPT).exists();
            let _ = std::fs::remove_dir_all(outside);
            assert!(
                !scratch.exists(),
                "the run left its scratch behind: {}",
                scratch.display()
            );
            assert!(kept, "removing the scratch followed its link out of it");
        }

        #[test]
        fn a_finished_run_removes_its_scratch_and_keeps_the_exit_code() {
            let ended = run_child("exit_child", |_| {});
            assert_eq!(ended.status.code(), Some(7), "{}", ended.stdout);
            assert_cleaned(&ended);
        }

        #[test]
        #[ignore = "child half of a_finished_run_removes_its_scratch_and_keeps_the_exit_code"]
        fn exit_child() {
            supervise("exit 7");
        }

        #[test]
        fn a_run_ended_by_a_signal_removes_its_scratch_and_ends_by_that_signal() {
            let ended = run_child("signalled_child", |_| {});
            assert_eq!(
                ended.status.signal(),
                Some(signal_hook::consts::SIGTERM),
                "{:?}: {}",
                ended.status,
                ended.stdout
            );
            assert_cleaned(&ended);
        }

        #[test]
        #[ignore = "child half of a_run_ended_by_a_signal_removes_its_scratch_and_ends_by_that_signal"]
        fn signalled_child() {
            supervise("kill -TERM $$");
        }

        #[test]
        fn a_stop_request_reaches_the_app_and_its_scratch_is_still_removed() {
            let ended = run_child("relayed_child", |supervisor| {
                rustix::process::kill_process(supervisor, rustix::process::Signal::TERM)
                    .expect("signal the supervisor");
            });
            assert_eq!(
                ended.status.code(),
                Some(9),
                "{:?}: {}",
                ended.status,
                ended.stdout
            );
            assert_cleaned(&ended);
        }

        #[test]
        #[ignore = "child half of a_stop_request_reaches_the_app_and_its_scratch_is_still_removed"]
        fn relayed_child() {
            supervise("trap 'exit 9' TERM; echo READY; while :; do sleep 0.05; done");
        }
    }
}
