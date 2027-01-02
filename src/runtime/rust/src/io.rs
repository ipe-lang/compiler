// Ipe.Io — line-oriented stdio. All effectful, so IpeTask-returning.
use super::{
    FromIpeError, FromLimitExceeded, IoFailure, IpeError, IpeResult, IpeTask, LimitRefusal, ok_res,
};

use std::io::{BufRead, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

/// The longest stdin line a read admits, in bytes, newline excluded.
pub(crate) const LINE_CAP_BYTES: u64 = 1024 * 1024;

/// The most bytes a refused over-long line's rest is discarded through to reach its newline.
const DRAIN_CAP_BYTES: u64 = 64 * 1024 * 1024;

/// The byte ceilings of one bounded line read.
#[derive(Clone, Copy, Debug)]
struct ReadCaps {
    /// The longest line admitted, newline excluded.
    line: u64,
    /// The bytes past `line + 2` discarded while looking for the refused line's newline.
    drain: u64,
}

const STDIN_CAPS: ReadCaps = ReadCaps {
    line: LINE_CAP_BYTES,
    drain: DRAIN_CAP_BYTES,
};

/// Set once a stdin read stops inside a line, so no later read starts mid-line.
static STDIN_DESYNCED: AtomicBool = AtomicBool::new(false);

/// How a bounded line read ended; a `Line`'s bytes are in the caller's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LineEnd {
    /// A whole line, its newline and one `\r` before it stripped.
    Line,
    /// End of input before any byte.
    Eof,
}

/// Why a line read was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineRefusal {
    /// The line ran past `cap` bytes; it was discarded, never split.
    TooLong { cap: u64 },
    /// An earlier read stopped inside a line, so the next byte is not a line start.
    Desynced,
    /// The line's bytes are not UTF-8.
    NotUtf8,
    /// The read failed with this OS error kind.
    Io(std::io::ErrorKind),
    /// Echo could not be turned off, so nothing was read.
    #[cfg(feature = "secret")]
    EchoUnavailable,
    /// The user dismissed the terminal app's prompt.
    #[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
    Cancelled,
    /// The terminal app that owns stdin ended before it answered.
    #[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
    OwnerGone,
}

impl LineRefusal {
    /// The refusal in a generic error sink, each variant under its own kind.
    fn into_error<E: FromLimitExceeded + FromIpeError>(self, operation: &str) -> E {
        match self {
            Self::TooLong { cap } => LimitRefusal::new(format!(
                "the stdin line is longer than the {cap}-byte line cap; the line was discarded"
            ))
            .context(operation)
            .into_error(),
            Self::Desynced => LimitRefusal::new(
                "stdin is closed to reads: an earlier read stopped inside a line, \
                 so the next byte is not the start of a line",
            )
            .context(operation)
            .into_error(),
            Self::NotUtf8 => E::from_ipe_error(IpeError::invalid_input(format!(
                "{operation}: the stdin line is not valid UTF-8"
            ))),
            Self::Io(kind) => E::from_ipe_error(IpeError::from_io_kind(
                kind,
                format!("{operation}: reading stdin failed: {kind}"),
            )),
            #[cfg(feature = "secret")]
            Self::EchoUnavailable => E::from_ipe_error(IpeError::unavailable(format!(
                "{operation}: terminal echo could not be turned off; nothing was read"
            ))),
            #[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
            Self::Cancelled => E::from_ipe_error(IpeError::from_io_kind(
                std::io::ErrorKind::Interrupted,
                format!("{operation}: the read was cancelled"),
            )),
            #[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
            Self::OwnerGone => E::from_ipe_error(IpeError::unavailable(format!(
                "{operation}: the terminal app ended before a line was read"
            ))),
        }
    }
}

/// Whether an earlier read left stdin inside a line.
#[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
pub(crate) fn stdin_desynced() -> bool {
    STDIN_DESYNCED.load(Ordering::Acquire)
}

/// A prompt safe to write to a terminal: each control or format character is a space.
#[cfg(feature = "secret")]
pub(crate) struct Prompt(String);

#[cfg(feature = "secret")]
impl Prompt {
    pub(crate) fn new(raw: &str) -> Self {
        Self(
            raw.chars()
                .map(|c| {
                    if crate::system::is_log_hazard(c) {
                        ' '
                    } else {
                        c
                    }
                })
                .collect(),
        )
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A line asked of the terminal app that owns stdin.
///
/// The line answers the request alone: no `onLine` or `onKey` handler sees it.
#[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
pub(crate) enum LineRequest {
    /// `Io.readLine`: the next line, echoed as typed.
    Shown(tokio::sync::oneshot::Sender<Result<String, LineRefusal>>),
    /// `Io.readSecret`: a line typed with nothing shown.
    #[cfg(feature = "secret")]
    Hidden {
        prompt: Prompt,
        reply: tokio::sync::oneshot::Sender<Result<crate::secret::Secret, LineRefusal>>,
    },
}

#[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
impl LineRequest {
    /// Answers a request no line can reach: empty at end of input, else the refusal.
    pub(crate) fn answer_ended(self, end: Result<(), LineRefusal>) {
        // A send fails only when the asking task is gone, and then nothing waits.
        match self {
            Self::Shown(reply) => {
                let _ = reply.send(end.map(|()| String::new()));
            }
            #[cfg(feature = "secret")]
            Self::Hidden { reply, .. } => {
                let _ = reply.send(end.map(|()| crate::secret::secret_from_string(String::new())));
            }
        }
    }
}

/// How the one owner of stdin takes a request.
#[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
type StdinSink = Box<dyn Fn(LineRequest) + Send + Sync>;

/// The terminal app that owns stdin, once one has started; no other code reads it.
#[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
static STDIN_OWNER: std::sync::OnceLock<StdinSink> = std::sync::OnceLock::new();

/// Makes `sink` the owner of stdin for the rest of the process.
///
/// A sink that cannot serve a request drops it, and the asking read refuses.
///
/// # Errors
/// An `Unavailable` error when stdin already has an owner.
#[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
pub(crate) fn claim_stdin(
    sink: impl Fn(LineRequest) + Send + Sync + 'static,
) -> Result<(), IpeError> {
    STDIN_OWNER.set(Box::new(sink)).map_err(|_| {
        IpeError::unavailable("another terminal app already reads standard input".to_owned())
    })
}

/// A finished read as the task's result.
fn read_result<T, E: FromLimitExceeded + FromIpeError>(
    read: Result<T, LineRefusal>,
    operation: &str,
) -> IpeResult<E, T> {
    match read {
        Ok(value) => ok_res(value),
        Err(refusal) => IpeResult::Err(refusal.into_error(operation)),
    }
}

/// Reads one line from `reader` into `buf` (empty on entry), refusing a line past `caps.line`.
///
/// A refused over-long line is discarded through its newline, at most
/// `caps.drain` bytes past the cap, so the next read starts at the next line.
/// When the discard budget runs out, or the read fails after consuming part of
/// a line, `desynced` is set and this and every later read refuses: an unread
/// remainder is never handed out as a line.
fn read_line_into<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    caps: ReadCaps,
    desynced: &AtomicBool,
) -> Result<LineEnd, LineRefusal> {
    if desynced.load(Ordering::Acquire) {
        return Err(LineRefusal::Desynced);
    }
    // Room for the line and its `\r\n`, so a CRLF line at the cap is admitted.
    let read = reader
        .by_ref()
        .take(caps.line.saturating_add(2))
        .read_until(b'\n', buf);
    let count = match read {
        Ok(count) => count,
        Err(e) => {
            if !buf.is_empty() {
                desynced.store(true, Ordering::Release);
            }
            return Err(LineRefusal::Io(e.kind()));
        }
    };
    if count == 0 {
        return Ok(LineEnd::Eof);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        if (buf.len() as u64) <= caps.line {
            return Ok(LineEnd::Line);
        }
        return Err(LineRefusal::TooLong { cap: caps.line });
    }
    if (buf.len() as u64) <= caps.line {
        return Ok(LineEnd::Line);
    }
    match drain_line(reader, caps.drain) {
        Ok(Drained::Boundary) => {}
        Ok(Drained::Exhausted) | Err(_) => desynced.store(true, Ordering::Release),
    }
    Err(LineRefusal::TooLong { cap: caps.line })
}

/// Where a discard of a refused line's rest stopped.
enum Drained {
    /// The newline (consumed) or the end of input: the next byte starts a line.
    Boundary,
    /// The budget ran out before a newline.
    Exhausted,
}

/// Discards bytes through the next newline, at most `budget` of them.
fn drain_line<R: BufRead>(reader: &mut R, budget: u64) -> std::io::Result<Drained> {
    let mut left = budget;
    loop {
        if left == 0 {
            return Ok(Drained::Exhausted);
        }
        let chunk = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            return Ok(Drained::Boundary);
        }
        let window = usize::try_from(left).map_or(chunk.len(), |left| left.min(chunk.len()));
        if let Some(at) = chunk.iter().take(window).position(|&b| b == b'\n') {
            reader.consume(at.saturating_add(1));
            return Ok(Drained::Boundary);
        }
        reader.consume(window);
        left = left.saturating_sub(window as u64);
    }
}

/// Reads one text line; end of input is the empty string.
fn read_text_line<R: BufRead>(
    reader: &mut R,
    caps: ReadCaps,
    desynced: &AtomicBool,
) -> Result<String, LineRefusal> {
    let mut buf = Vec::new();
    match read_line_into(reader, &mut buf, caps, desynced)? {
        LineEnd::Eof => Ok(String::new()),
        LineEnd::Line => String::from_utf8(buf).map_err(|_| LineRefusal::NotUtf8),
    }
}

/// `Io.readLine : () -> Task Error String`. Reads one line from stdin with the
/// trailing newline (and one `\r` before it) stripped. EOF yields an empty
/// string (Ok), matching the "no more input" convention rather than erroring.
///
/// Every stdin line read goes through [`read_line_into`] over the process-wide
/// buffered `StdinLock`, so bytes past one line stay for the next read. A line
/// over 1 MiB is refused as `LimitExceeded` and discarded through its newline,
/// never returned truncated with its tail left as the next answer. While a
/// terminal app runs, it owns stdin and reads the line for the caller; no
/// `onLine` handler sees that line.
#[must_use]
pub fn io_read_line<E: Send + FromLimitExceeded + FromIpeError + 'static>(
    _: (),
) -> IpeTask<E, String> {
    Box::pin(async move {
        #[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
        if let Some(owner) = STDIN_OWNER.get() {
            let (reply, answer) = tokio::sync::oneshot::channel();
            owner(LineRequest::Shown(reply));
            let read = answer.await.unwrap_or(Err(LineRefusal::OwnerGone));
            return read_result(read, "Io.readLine");
        }
        let mut stdin = std::io::stdin().lock();
        read_result(
            read_text_line(&mut stdin, STDIN_CAPS, &STDIN_DESYNCED),
            "Io.readLine",
        )
    })
}

/// Reads one line and seals it into a `Secret`, wiping every buffer that held its bytes.
///
/// The buffer is allocated at its final size, so the read never reallocates
/// and leaves a stale copy behind.
#[cfg(feature = "secret")]
fn read_secret_line<R: BufRead>(
    reader: &mut R,
    caps: ReadCaps,
    desynced: &AtomicBool,
) -> Result<crate::secret::Secret, LineRefusal> {
    use zeroize::Zeroize;
    let capacity = usize::try_from(caps.line.saturating_add(2)).unwrap_or(0);
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(capacity));
    match read_line_into(reader, &mut buf, caps, desynced)? {
        LineEnd::Eof => Ok(crate::secret::secret_from_string(String::new())),
        LineEnd::Line => match String::from_utf8(std::mem::take(&mut *buf)) {
            Ok(line) => Ok(crate::secret::secret_from_string(line)),
            Err(e) => {
                e.into_bytes().zeroize();
                Err(LineRefusal::NotUtf8)
            }
        },
    }
}

/// Terminal echo turned off on `fd`; dropping it restores the prior attributes.
#[cfg(all(unix, feature = "secret"))]
struct EchoGuard<F: std::os::fd::AsFd, A> {
    fd: F,
    prior: rustix::termios::Termios,
    /// The exit-path restore, retired after the attributes are back.
    _armed: A,
}

#[cfg(all(unix, feature = "secret"))]
impl<F: std::os::fd::AsFd, A> Drop for EchoGuard<F, A> {
    fn drop(&mut self) {
        // A failed restore cannot surface from `drop`, and no safer state
        // exists than the attributes captured before the change.
        let _ = rustix::termios::tcsetattr(
            &self.fd,
            rustix::termios::OptionalActions::Flush,
            &self.prior,
        );
    }
}

/// Turns echo off on `fd`.
///
/// `Ok(None)` when `fd` is no terminal, so nothing echoes. On a terminal every
/// failure refuses: nothing may be read while echo could be on. `arm` runs
/// before echo changes, so no exit leaves the terminal silent.
#[cfg(all(unix, feature = "secret"))]
fn hide_echo<F: std::os::fd::AsFd, A>(
    fd: F,
    set: impl FnOnce(std::os::fd::BorrowedFd<'_>, &rustix::termios::Termios) -> rustix::io::Result<()>,
    arm: impl FnOnce(std::os::fd::BorrowedFd<'_>, &rustix::termios::Termios) -> Result<A, LineRefusal>,
) -> Result<Option<EchoGuard<F, A>>, LineRefusal> {
    use rustix::termios::LocalModes;
    use std::os::fd::AsFd as _;
    if !rustix::termios::isatty(&fd) {
        return Ok(None);
    }
    let prior = rustix::termios::tcgetattr(&fd).map_err(|_| LineRefusal::EchoUnavailable)?;
    let armed = arm(fd.as_fd(), &prior)?;
    let guard = EchoGuard {
        fd,
        prior,
        _armed: armed,
    };
    let mut hidden = guard.prior.clone();
    hidden
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ECHONL);
    set(guard.fd.as_fd(), &hidden).map_err(|_| LineRefusal::EchoUnavailable)?;
    // `tcsetattr` succeeds when any one change took, so the flag is read back.
    let now = rustix::termios::tcgetattr(&guard.fd).map_err(|_| LineRefusal::EchoUnavailable)?;
    if now.local_modes.contains(LocalModes::ECHO) {
        return Err(LineRefusal::EchoUnavailable);
    }
    Ok(Some(guard))
}

/// The attributes a stop signal's exit restores while a hidden read runs.
#[cfg(all(unix, feature = "secret", feature = "tokio"))]
static HIDDEN_ECHO: std::sync::Mutex<Option<(std::os::fd::OwnedFd, rustix::termios::Termios)>> =
    std::sync::Mutex::new(None);

/// The pre-exit stage of a hidden read.
#[cfg(all(unix, feature = "secret", feature = "tokio"))]
fn restore_hidden_echo(_out: &mut std::io::StdoutLock<'static>) {
    let held = HIDDEN_ECHO
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some((fd, prior)) = held {
        let _ = rustix::termios::tcsetattr(&fd, rustix::termios::OptionalActions::Flush, &prior);
    }
}

/// The exit stage armed for one hidden read; dropping it retires the stage.
#[cfg(all(unix, feature = "secret", feature = "tokio"))]
struct EchoRestore(Option<crate::system::pre_exit::StageTicket<'static>>);

#[cfg(all(unix, feature = "secret", feature = "tokio"))]
impl Drop for EchoRestore {
    fn drop(&mut self) {
        if let Some(ticket) = self.0.take() {
            ticket.retire();
        }
    }
}

/// Makes a stop signal during a hidden read restore `prior` before it exits.
#[cfg(all(unix, feature = "secret", feature = "tokio"))]
fn arm_echo_restore(
    fd: std::os::fd::BorrowedFd<'_>,
    prior: &rustix::termios::Termios,
) -> Result<EchoRestore, LineRefusal> {
    use crate::system::pre_exit::{Registration, register};
    crate::system::exit_signals::install().map_err(|_| LineRefusal::EchoUnavailable)?;
    let fd = fd
        .try_clone_to_owned()
        .map_err(|_| LineRefusal::EchoUnavailable)?;
    *HIDDEN_ECHO
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((fd, prior.clone()));
    let ticket = register(Registration::TerminalRestore(restore_hidden_echo))
        .map_err(|_| LineRefusal::EchoUnavailable)?;
    Ok(EchoRestore(Some(ticket)))
}

#[cfg(all(unix, feature = "secret", not(feature = "tokio")))]
type EchoRestore = std::convert::Infallible;

/// Without the stop-signal relay a signal would leave echo off, so a terminal
/// read refuses.
#[cfg(all(unix, feature = "secret", not(feature = "tokio")))]
fn arm_echo_restore(
    _fd: std::os::fd::BorrowedFd<'_>,
    _prior: &rustix::termios::Termios,
) -> Result<EchoRestore, LineRefusal> {
    Err(LineRefusal::EchoUnavailable)
}

/// Turns echo off on stdin, as [`hide_echo`] does.
#[cfg(all(unix, feature = "secret"))]
fn hide_stdin_echo() -> Result<Option<EchoGuard<std::io::Stdin, EchoRestore>>, LineRefusal> {
    hide_echo(
        std::io::stdin(),
        |fd, attrs| rustix::termios::tcsetattr(fd, rustix::termios::OptionalActions::Flush, attrs),
        arm_echo_restore,
    )
}

/// This target has no echo switch, so a terminal read refuses.
#[cfg(all(not(unix), feature = "secret"))]
fn hide_stdin_echo() -> Result<Option<()>, LineRefusal> {
    use std::io::IsTerminal;
    without_echo_switch(std::io::stdin().is_terminal())
}

/// Where echo cannot be turned off, only a non-terminal is read.
#[cfg(all(feature = "secret", any(not(unix), test)))]
fn without_echo_switch(is_terminal: bool) -> Result<Option<()>, LineRefusal> {
    if is_terminal {
        return Err(LineRefusal::EchoUnavailable);
    }
    Ok(None)
}

/// Reads one line with echo off and seals it, writing `prompt` to `out` first.
///
/// `hide` refuses before anything is read when it cannot turn echo off;
/// `Ok(None)` means there is no terminal. The second value is whether this read
/// wrote the newline that ends the prompt line.
#[cfg(feature = "secret")]
fn read_hidden<R: BufRead, W: Write, G>(
    reader: &mut R,
    out: &mut W,
    hide: impl FnOnce() -> Result<Option<G>, LineRefusal>,
    prompt: &Prompt,
    caps: ReadCaps,
    desynced: &AtomicBool,
) -> (Result<crate::secret::Secret, LineRefusal>, bool) {
    let guard = match hide() {
        Ok(guard) => guard,
        Err(refusal) => return (Err(refusal), false),
    };
    let _ = out.write_all(prompt.as_str().as_bytes());
    let _ = out.flush();
    let secret = read_secret_line(reader, caps, desynced);
    // The user's Enter was not echoed; a non-terminal stays byte-clean.
    let ended_line = guard.is_some();
    if ended_line {
        let _ = out.write_all(b"\n");
        let _ = out.flush();
    }
    drop(guard);
    (secret, ended_line)
}

/// [`read_hidden`] over `reader`, which holds the process's stdin.
#[cfg(feature = "secret")]
pub(crate) fn read_hidden_stdin<R: BufRead>(
    reader: &mut R,
    prompt: &Prompt,
) -> (Result<crate::secret::Secret, LineRefusal>, bool) {
    read_hidden(
        reader,
        &mut std::io::stdout(),
        hide_stdin_echo,
        prompt,
        STDIN_CAPS,
        &STDIN_DESYNCED,
    )
}

/// `Io.readSecret : String -> Task Error Secret`. Reads one line with nothing
/// shown as it is typed, the trailing newline stripped, and seals it into a
/// [`crate::secret::Secret`], never a bare `String`.
///
/// On a terminal, echo is off for the read and restored on return, on unwind,
/// and on a stop signal; a terminal whose echo cannot be turned off refuses
/// with `Unavailable` before anything is read, as does every terminal on a
/// target with no echo switch. Piped or redirected stdin has no echo and is
/// read as a plain line. Control and format characters in `prompt` are written
/// as spaces. Bounded by the same caps as `readLine`.
///
/// While a terminal app runs, it owns stdin and reads the line for the caller:
/// `Tui.tea` shows only the prompt, `Cli.tea` reads the next line, and no
/// `onKey` or `onLine` handler sees it.
#[cfg(feature = "secret")]
#[must_use]
pub fn io_read_secret<E: Send + FromLimitExceeded + FromIpeError + 'static>(
    prompt: String,
) -> IpeTask<E, crate::secret::Secret> {
    Box::pin(async move {
        let prompt = Prompt::new(&prompt);
        #[cfg(all(feature = "tui", not(target_arch = "wasm32")))]
        if let Some(owner) = STDIN_OWNER.get() {
            let (reply, answer) = tokio::sync::oneshot::channel();
            owner(LineRequest::Hidden { prompt, reply });
            let read = answer.await.unwrap_or(Err(LineRefusal::OwnerGone));
            return read_result(read, "Io.readSecret");
        }
        let mut stdin = std::io::stdin().lock();
        read_result(read_hidden_stdin(&mut stdin, &prompt).0, "Io.readSecret")
    })
}

/// `Io.writeStdout : String -> Task Error ()`. Writes verbatim (no newline).
#[must_use]
pub fn io_write_stdout<E: Send + FromIpeError + 'static>(s: String) -> IpeTask<E, ()> {
    Box::pin(async move {
        let r = (|| {
            let mut out = std::io::stdout();
            out.write_all(s.as_bytes())?;
            out.flush()
        })();
        match r {
            Ok(()) => ok_res(()),
            Err(e) => IpeResult::Err(IoFailure::without_path("write to stdout", &e).into_error()),
        }
    })
}

/// `Io.writeStderr : String -> Task Error ()`. Writes verbatim (no newline).
#[must_use]
pub fn io_write_stderr<E: Send + FromIpeError + 'static>(s: String) -> IpeTask<E, ()> {
    Box::pin(async move {
        let r = (|| {
            let mut err = std::io::stderr();
            err.write_all(s.as_bytes())?;
            err.flush()
        })();
        match r {
            Ok(()) => ok_res(()),
            Err(e) => IpeResult::Err(IoFailure::without_path("write to stderr", &e).into_error()),
        }
    })
}

/// `Io.println : String -> Task Error ()`. Writes the message followed by a
/// single `\n` to stdout, then flushes.
#[must_use]
pub fn io_println<E: Send + FromIpeError + 'static>(msg: String) -> IpeTask<E, ()> {
    Box::pin(async move {
        let r = (|| {
            let mut out = std::io::stdout();
            out.write_all(msg.as_bytes())?;
            out.write_all(b"\n")?;
            out.flush()
        })();
        match r {
            Ok(()) => ok_res(()),
            Err(e) => IpeResult::Err(IoFailure::without_path("write to stdout", &e).into_error()),
        }
    })
}

/// `Io.eprintln : String -> Task Error ()`. Writes the message followed by a
/// single `\n` to stderr, then flushes.
#[must_use]
pub fn io_eprintln<E: Send + FromIpeError + 'static>(msg: String) -> IpeTask<E, ()> {
    Box::pin(async move {
        let r = (|| {
            let mut err = std::io::stderr();
            err.write_all(msg.as_bytes())?;
            err.write_all(b"\n")?;
            err.flush()
        })();
        match r {
            Ok(()) => ok_res(()),
            Err(e) => IpeResult::Err(IoFailure::without_path("write to stderr", &e).into_error()),
        }
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod line_reader_tests {
    use super::{
        LINE_CAP_BYTES, LineEnd, LineRefusal, ReadCaps, STDIN_CAPS, read_line_into, read_text_line,
    };
    use crate::{IpeError, IpeErrorKind};
    use std::io::{BufReader, Cursor, Read};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Caps small enough to drive every branch with short inputs.
    const SMALL: ReadCaps = ReadCaps { line: 4, drain: 8 };

    /// A reader whose every read fails.
    struct Failing;

    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("device gone"))
        }
    }

    fn cursor(bytes: &[u8]) -> Cursor<Vec<u8>> {
        Cursor::new(bytes.to_vec())
    }

    fn kind_of(refusal: LineRefusal) -> IpeErrorKind {
        let IpeError::Error(kind, _) = refusal.into_error::<IpeError>("Io.readLine");
        kind
    }

    #[test]
    fn two_lines_both_read() {
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"a\nb\n");
        assert_eq!(
            read_text_line(&mut input, STDIN_CAPS, &latch),
            Ok("a".to_owned())
        );
        assert_eq!(
            read_text_line(&mut input, STDIN_CAPS, &latch),
            Ok("b".to_owned())
        );
        let mut buf = Vec::new();
        assert_eq!(
            read_line_into(&mut input, &mut buf, STDIN_CAPS, &latch),
            Ok(LineEnd::Eof)
        );
    }

    #[test]
    fn overlong_line_refused_and_next_answer_intact() {
        let latch = AtomicBool::new(false);
        let mut bytes = vec![b'y'; LINE_CAP_BYTES as usize + 1];
        bytes.extend_from_slice(b"\nn\n");
        let mut input = Cursor::new(bytes);
        assert_eq!(
            read_text_line(&mut input, STDIN_CAPS, &latch),
            Err(LineRefusal::TooLong {
                cap: LINE_CAP_BYTES
            })
        );
        assert_eq!(
            read_text_line(&mut input, STDIN_CAPS, &latch),
            Ok("n".to_owned())
        );
        assert!(
            !latch.load(Ordering::Acquire),
            "a drained line keeps stdin in sync"
        );
    }

    #[test]
    fn line_at_cap_admitted() {
        let latch = AtomicBool::new(false);
        let mut bytes = vec![b'y'; LINE_CAP_BYTES as usize];
        bytes.push(b'\n');
        let mut input = Cursor::new(bytes);
        let line = read_text_line(&mut input, STDIN_CAPS, &latch);
        assert_eq!(line.map(|l| l.len()), Ok(LINE_CAP_BYTES as usize));
    }

    #[test]
    fn final_line_at_cap_without_newline_admitted() {
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"yyyy");
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Ok("yyyy".to_owned())
        );
    }

    #[test]
    fn final_line_past_cap_without_newline_refused() {
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"yyyyy");
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Err(LineRefusal::TooLong { cap: 4 })
        );
        assert_eq!(read_text_line(&mut input, SMALL, &latch), Ok(String::new()));
    }

    #[test]
    fn drain_at_budget_reaches_the_next_line() {
        // 6 bytes fill the read window; the rest, newline included, is exactly the 8-byte budget.
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"yyyyyyzzzzzzz\nn\n");
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Err(LineRefusal::TooLong { cap: 4 })
        );
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Ok("n".to_owned())
        );
    }

    #[test]
    fn drain_budget_exhausted_latches() {
        // One byte more than `drain_at_budget_reaches_the_next_line`: the newline is past the budget.
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"yyyyyyzzzzzzzz\nn\n");
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Err(LineRefusal::TooLong { cap: 4 })
        );
        assert!(latch.load(Ordering::Acquire), "an undrained line latches");
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Err(LineRefusal::Desynced)
        );
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Err(LineRefusal::Desynced),
            "the latch holds for every later read"
        );
    }

    #[test]
    fn crlf_stripped_once() {
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"a\r\nb\r\r\n");
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Ok("a".to_owned())
        );
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Ok("b\r".to_owned())
        );
    }

    #[test]
    fn crlf_line_at_cap_admitted() {
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"yyyy\r\nn\n");
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Ok("yyyy".to_owned())
        );
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Ok("n".to_owned())
        );
    }

    #[test]
    fn crlf_line_past_cap_refused() {
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"yyyyy\r\nn\n");
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Err(LineRefusal::TooLong { cap: 4 })
        );
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Ok("n".to_owned())
        );
        assert!(
            !latch.load(Ordering::Acquire),
            "a drained line keeps stdin in sync"
        );
    }

    #[test]
    fn final_line_without_newline() {
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"a\ntail");
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Ok("a".to_owned())
        );
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Ok("tail".to_owned())
        );
        let mut buf = Vec::new();
        assert_eq!(
            read_line_into(&mut input, &mut buf, SMALL, &latch),
            Ok(LineEnd::Eof)
        );
    }

    #[test]
    fn invalid_utf8_refused() {
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"\xff\nok\n");
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Err(LineRefusal::NotUtf8)
        );
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Ok("ok".to_owned())
        );
    }

    #[test]
    fn io_error_inside_a_line_latches() {
        let latch = AtomicBool::new(false);
        let mut input = BufReader::new(cursor(b"ab").chain(Failing));
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Err(LineRefusal::Io(std::io::ErrorKind::Other))
        );
        assert!(
            latch.load(Ordering::Acquire),
            "a read stopped mid-line latches"
        );
        let mut fresh = cursor(b"n\n");
        assert_eq!(
            read_text_line(&mut fresh, SMALL, &latch),
            Err(LineRefusal::Desynced)
        );
    }

    #[test]
    fn io_error_before_any_byte_does_not_latch() {
        let latch = AtomicBool::new(false);
        let mut input = BufReader::new(Failing);
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Err(LineRefusal::Io(std::io::ErrorKind::Other))
        );
        let mut fresh = cursor(b"n\n");
        assert_eq!(
            read_text_line(&mut fresh, SMALL, &latch),
            Ok("n".to_owned())
        );
    }

    #[test]
    fn io_error_while_draining_latches() {
        let latch = AtomicBool::new(false);
        let mut input = BufReader::new(cursor(b"yyyyyy").chain(Failing));
        assert_eq!(
            read_text_line(&mut input, SMALL, &latch),
            Err(LineRefusal::TooLong { cap: 4 })
        );
        assert!(
            latch.load(Ordering::Acquire),
            "an interrupted drain latches"
        );
    }

    #[test]
    fn refusals_keep_their_kind() {
        assert_eq!(
            kind_of(LineRefusal::TooLong { cap: 4 }),
            IpeErrorKind::LimitExceeded
        );
        assert_eq!(kind_of(LineRefusal::Desynced), IpeErrorKind::LimitExceeded);
        assert_eq!(kind_of(LineRefusal::NotUtf8), IpeErrorKind::InvalidInput);
        assert_eq!(
            kind_of(LineRefusal::Io(std::io::ErrorKind::BrokenPipe)),
            IpeErrorKind::Io
        );
    }

    #[cfg(feature = "secret")]
    #[test]
    fn secret_overlong_refused() {
        use super::read_secret_line;
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"yyyyy\nn\n");
        let refused = read_secret_line(&mut input, SMALL, &latch);
        assert!(
            matches!(refused, Err(LineRefusal::TooLong { cap: 4 })),
            "an over-long secret is refused, never truncated"
        );
        let next = read_secret_line(&mut input, SMALL, &latch);
        assert!(next.is_ok(), "the next line is read whole");
        let Ok(secret) = next else { return };
        assert_eq!(crate::secret::secret_reveal(secret), "n");
    }

    #[cfg(feature = "secret")]
    #[test]
    fn secret_invalid_utf8_refused() {
        use super::read_secret_line;
        let latch = AtomicBool::new(false);
        let mut input = cursor(b"\xff\n");
        assert!(matches!(
            read_secret_line(&mut input, SMALL, &latch),
            Err(LineRefusal::NotUtf8)
        ));
    }
}

// The echo guard exists only when the `secret` feature is on (it is used solely
// by `io_read_secret`, which returns a `secret`-gated `Secret`), so its tests
// are gated the same way.
#[cfg(all(test, unix, feature = "secret"))]
mod echo_guard_tests {
    use super::{EchoGuard, LineRefusal, Prompt, STDIN_CAPS, hide_echo, read_hidden};
    use std::io::Cursor;
    use std::os::fd::{BorrowedFd, OwnedFd};
    use std::sync::atomic::AtomicBool;

    /// The production terminal write.
    fn set(fd: BorrowedFd<'_>, attrs: &rustix::termios::Termios) -> rustix::io::Result<()> {
        rustix::termios::tcsetattr(fd, rustix::termios::OptionalActions::Flush, attrs)
    }

    /// No exit stage: these tests never signal the process.
    fn no_arm(_: BorrowedFd<'_>, _: &rustix::termios::Termios) -> Result<(), LineRefusal> {
        Ok(())
    }

    /// Read the current `ECHO` bit of a tty fd.
    fn echo_on(fd: &OwnedFd) -> bool {
        rustix::termios::tcgetattr(fd)
            .is_ok_and(|t| t.local_modes.contains(rustix::termios::LocalModes::ECHO))
    }

    /// A real pty pair; both ends close when dropped.
    struct Pty {
        _master: OwnedFd,
        replica: OwnedFd,
    }

    fn open_pty() -> Option<Pty> {
        use rustix::pty::OpenptFlags;
        let master = rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).ok()?;
        rustix::pty::grantpt(&master).ok()?;
        rustix::pty::unlockpt(&master).ok()?;
        let name = rustix::pty::ptsname(&master, Vec::new()).ok()?;
        let replica = rustix::fs::open(
            name.as_c_str(),
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY,
            rustix::fs::Mode::empty(),
        )
        .ok()?;
        Some(Pty {
            _master: master,
            replica,
        })
    }

    /// A pty whose replica has `ECHO` on.
    fn echoing_pty() -> Option<Pty> {
        let pty = open_pty()?;
        let mut attrs = rustix::termios::tcgetattr(&pty.replica).ok()?;
        attrs.local_modes.insert(rustix::termios::LocalModes::ECHO);
        set(std::os::fd::AsFd::as_fd(&pty.replica), &attrs).ok()?;
        echo_on(&pty.replica).then_some(pty)
    }

    // On a real tty, echo is off for the guard's lifetime and restored the
    // moment the guard is dropped.
    #[test]
    fn hides_then_restores_echo_on_a_tty() {
        let pty = echoing_pty();
        assert!(pty.is_some(), "pty allocation failed");
        let Some(pty) = pty else { return };
        {
            let guard = hide_echo(&pty.replica, set, no_arm);
            assert!(matches!(guard, Ok(Some(_))), "a tty yields an echo guard");
            assert!(!echo_on(&pty.replica), "ECHO is off while the guard lives");
        }
        assert!(echo_on(&pty.replica), "ECHO is restored on drop");
    }

    // A pipe has no echo state, so no guard and no refusal.
    #[test]
    fn non_tty_yields_no_guard() {
        let fds = rustix::pipe::pipe();
        assert!(fds.is_ok(), "pipe failed");
        let Ok((read_fd, _write_fd)) = fds else {
            return;
        };
        assert!(matches!(hide_echo(&read_fd, set, no_arm), Ok(None)));
    }

    // A terminal whose echo cannot be turned off refuses before the prompt is
    // written and before a byte is read, whether the write fails or does not take.
    #[test]
    fn a_tty_that_cannot_hide_echo_is_never_read() {
        type Set = fn(BorrowedFd<'_>, &rustix::termios::Termios) -> rustix::io::Result<()>;
        let failing: Set = |_, _| Err(rustix::io::Errno::IO);
        let ignored: Set = |_, _| Ok(());
        for broken in [failing, ignored] {
            let pty = echoing_pty();
            assert!(pty.is_some(), "pty allocation failed");
            let Some(pty) = pty else { return };
            let mut input = Cursor::new(b"typed\n".to_vec());
            let mut out = Vec::new();
            let (read, ended_line) = read_hidden(
                &mut input,
                &mut out,
                || hide_echo(&pty.replica, broken, no_arm),
                &Prompt::new("Password: "),
                STDIN_CAPS,
                &AtomicBool::new(false),
            );
            assert_eq!(read.err(), Some(LineRefusal::EchoUnavailable));
            assert!(!ended_line);
            assert_eq!(input.position(), 0, "nothing is read");
            assert!(out.is_empty(), "no prompt asks for input that is refused");
            assert!(echo_on(&pty.replica), "the terminal is left as found");
        }
    }

    // Piped input has no echo: the line is read and no newline is added.
    #[test]
    fn a_non_terminal_secret_is_read_as_a_plain_line() {
        let mut input = Cursor::new(b"piped\n".to_vec());
        let mut out = Vec::new();
        let (read, ended_line) = read_hidden(
            &mut input,
            &mut out,
            || Ok(None::<()>),
            &Prompt::new("Password: "),
            STDIN_CAPS,
            &AtomicBool::new(false),
        );
        assert_eq!(
            read.ok().map(crate::secret::secret_reveal),
            Some("piped".to_owned())
        );
        assert!(!ended_line);
        assert_eq!(out, b"Password: ");
    }

    // A prompt carrying terminal control sequences reaches the terminal inert.
    #[test]
    fn a_prompt_cannot_drive_the_terminal() {
        let mut input = Cursor::new(b"v\n".to_vec());
        let mut out = Vec::new();
        let _ = read_hidden(
            &mut input,
            &mut out,
            || Ok(None::<()>),
            &Prompt::new("\x1b]0;x\x07Password\r\u{202e}: "),
            STDIN_CAPS,
            &AtomicBool::new(false),
        );
        assert_eq!(out, b" ]0;x Password  : ");
    }
}

#[cfg(all(test, not(target_arch = "wasm32"), feature = "secret"))]
mod no_echo_switch_tests {
    use super::{LineRefusal, without_echo_switch};

    #[test]
    fn a_terminal_with_no_echo_switch_is_never_read() {
        assert_eq!(without_echo_switch(true), Err(LineRefusal::EchoUnavailable));
        assert_eq!(without_echo_switch(false), Ok(None));
    }
}
