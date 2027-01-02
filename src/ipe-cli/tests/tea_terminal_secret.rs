//! `Io.readSecret` and `Io.readLine` inside a running `Cli.tea` or `Tui.tea`,
//! driven over a real pseudo-terminal.
//!
//! The app owns stdin, so a line asked for from a `Cmd` answers that request
//! alone: no `onLine` or `onKey` handler sees it, a secret is never echoed,
//! and a stop signal leaves the terminal echoing.
//!
//! Gated on `IPE_E2E=1`. Run:
//!
//! ```text
//! IPE_E2E=1 cargo nextest run -p ipe --test tea_terminal_secret
//! ```

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// The longest wait for one screen state or for the app to exit.
const DEADLINE: Duration = Duration::from_secs(30);

/// The most transcript bytes a run keeps.
const TRANSCRIPT_CEILING: usize = 1024 * 1024;

/// Long enough for a task that has written its marker to issue its request.
const REQUEST_SETTLE: Duration = Duration::from_millis(500);

const SECRET: &str = "hunter2-sentinel";

const CLI_APP: &str = r#"module Main exposing (main)

import Ipe.Io as Io
import Ipe.Secret as Secret exposing (Secret)
import Ipe.String as String
import Ipe.System as System
import Ipe.Task as Task
import Ipe.Tea.Cli exposing (tea)
import Ipe.Tea.Cli.Cmd as Cmd
import Ipe.Tea.Cli.Sub as Sub
import Ipe.Ui.Cli as Ui
import Ipe.Ui.Cli exposing (Lines)


type Msg
    = GotSecret (Result Error Secret)
    | GotAsked (Result Error String)
    | Typed String
    | NoOp


type alias Model =
    { secret : String, asked : String, heard : String }


init : () -> ( Model, Cmd Msg )
init _unit =
    ( { secret = "-", asked = "-", heard = "" }
    , Task.attempt GotSecret (Io.readSecret "Password: ")
    )


update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        GotSecret (Ok secret) ->
            ( { model | secret = Secret.use secret (\plain -> String.fromInt (String.length plain)) }
            , Task.attempt GotAsked (Task.andThen (\_ -> Io.readLine ()) (Io.println "name?"))
            )

        GotSecret (Err _) ->
            ( { model | secret = "refused" }, Cmd.none )

        GotAsked (Ok name) ->
            ( { model | asked = name }, Cmd.none )

        GotAsked (Err _) ->
            ( { model | asked = "refused" }, Cmd.none )

        Typed line ->
            if line == "quit" then
                ( model, Cmd.perform (System.exit 0) (\_ -> NoOp) )

            else
                ( { model | heard = model.heard ++ line ++ "," }, Cmd.none )

        NoOp ->
            ( model, Cmd.none )


view : Model -> Lines Msg
view model =
    Ui.text ("[secret=" ++ model.secret ++ " asked=" ++ model.asked ++ " heard=" ++ model.heard ++ "]")


subscriptions : Model -> Sub Msg
subscriptions _model =
    Sub.onLine Typed


main =
    tea
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        }
"#;

const TUI_APP: &str = r#"module Main exposing (main)

import Ipe.Io as Io
import Ipe.Secret as Secret exposing (Secret)
import Ipe.String as String
import Ipe.System as System
import Ipe.Task as Task
import Ipe.Tea.Tui exposing (tea)
import Ipe.Tea.Tui.Cmd as Cmd
import Ipe.Tea.Tui.Sub as Sub
import Ipe.Ui.Tui as Ui
import Ipe.Ui.Tui exposing (Screen)


type Msg
    = GotSecret (Result Error Secret)
    | Pressed String
    | NoOp


type alias Model =
    { status : String, keys : String }


init : () -> ( Model, Cmd Msg )
init _unit =
    ( { status = "waiting", keys = "" }
    , Task.attempt GotSecret (Io.readSecret "Password: ")
    )


update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        GotSecret (Ok secret) ->
            ( { model | status = "got" ++ Secret.use secret (\plain -> String.fromInt (String.length plain)) }
            , Task.attempt GotSecret (Io.readSecret "Again: ")
            )

        GotSecret (Err _) ->
            ( { model | status = "cancelled" }, Cmd.none )

        Pressed key ->
            if key == "q" then
                ( model, Cmd.perform (System.exit 0) (\_ -> NoOp) )

            else
                ( { model | keys = model.keys ++ key }, Cmd.none )

        NoOp ->
            ( model, Cmd.none )


view : Model -> Screen Msg
view model =
    Ui.column []
        [ Ui.el [] (Ui.text ("[" ++ model.status ++ " keys=" ++ model.keys ++ "]")) ]


type alias KeyEvent =
    { kind : String
    , value : String
    }


subscriptions : Model -> Sub Msg
subscriptions _model =
    Sub.onKey onKey


onKey : KeyEvent -> Msg
onKey key =
    Pressed key.value


main =
    tea
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        }
"#;

/// Compile `source` and build the emitted project.
fn build(name: &str, source: &str) -> Result<e2e_support::SharedBuild, BoxError> {
    let fixture = ipe::RootFixture::main(source)
        .map_err(|e| -> BoxError { format!("{name}: cannot write the fixture: {e}").into() })?;
    let out = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("tea_terminal_secret_{name}"));
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    ipe::build_fixture(&fixture, &out, &runtime)
        .map_err(|e| -> BoxError { format!("{name}: ipe dev build failed: {e}").into() })?;
    e2e_support::build_rust_binary(name, &out)
        .map_err(|e| -> BoxError { format!("{name}: cargo build failed: {e}").into() })
}

/// `text` without its terminal control sequences.
fn without_escapes(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        if chars.next() == Some('[') {
            for param in chars.by_ref() {
                if ('\x40'..='\x7e').contains(&param) {
                    break;
                }
            }
        }
    }
    out
}

/// An app running on its own 80x24 pseudo-terminal.
struct Terminal {
    master: std::fs::File,
    slave: OwnedFd,
    transcript: Arc<Mutex<Vec<u8>>>,
    child: Child,
}

impl Terminal {
    fn spawn(exe: &Path) -> Result<Self, BoxError> {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
        grantpt(&master)?;
        unlockpt(&master)?;
        let name = ptsname(&master, Vec::new())?;
        let slave = rustix::fs::open(
            name.as_c_str(),
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY,
            rustix::fs::Mode::empty(),
        )?;
        rustix::termios::tcsetwinsize(
            &slave,
            rustix::termios::Winsize {
                ws_row: 24,
                ws_col: 80,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )?;

        let master = std::fs::File::from(master);
        let mut reader = master.try_clone()?;
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&transcript);
        std::thread::Builder::new()
            .name("pty-transcript".to_owned())
            .spawn(move || {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = reader.read(&mut chunk) {
                    let Some(read) = chunk.get(..n).filter(|r| !r.is_empty()) else {
                        break;
                    };
                    let mut held = sink.lock().unwrap_or_else(PoisonError::into_inner);
                    if held.len().saturating_add(read.len()) > TRANSCRIPT_CEILING {
                        break;
                    }
                    held.extend_from_slice(read);
                }
            })?;

        let child = Command::new(exe)
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave.try_clone()?))
            .spawn()?;

        Ok(Self {
            master,
            slave,
            transcript,
            child,
        })
    }

    /// Everything the terminal has shown, control sequences removed.
    fn screen(&self) -> String {
        let bytes = self
            .transcript
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        without_escapes(&String::from_utf8_lossy(&bytes))
    }

    fn wait_for(&self, needle: &str) -> Result<(), BoxError> {
        let started = Instant::now();
        while started.elapsed() < DEADLINE {
            if self.screen().contains(needle) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(format!("never showed {needle:?}; screen: {:?}", self.screen()).into())
    }

    fn type_bytes(&mut self, bytes: &[u8]) -> Result<(), BoxError> {
        self.master.write_all(bytes)?;
        self.master.flush()?;
        Ok(())
    }

    fn echoing(&self) -> Result<bool, BoxError> {
        let attrs = rustix::termios::tcgetattr(&self.slave)?;
        Ok(attrs
            .local_modes
            .contains(rustix::termios::LocalModes::ECHO))
    }

    fn wait_exit(&mut self) -> Result<ExitStatus, BoxError> {
        let started = Instant::now();
        while started.elapsed() < DEADLINE {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(format!("the app never exited; screen: {:?}", self.screen()).into())
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // Both fail only when the child is already gone.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_cli_app_reads_a_secret_and_a_line_apart_from_on_line() -> Result<(), BoxError> {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return Ok(());
    }
    let exe = build("terminal_secret_cli", CLI_APP)?;
    let mut term = Terminal::spawn(&exe)?;

    term.wait_for("Password: ")?;
    assert!(!term.echoing()?, "echo is off while the secret is typed");
    term.type_bytes(format!("{SECRET}\n").as_bytes())?;

    term.wait_for("name?")?;
    std::thread::sleep(REQUEST_SETTLE);
    term.type_bytes(b"Ada\n")?;
    term.wait_for("asked=Ada")?;

    term.type_bytes(b"other\n")?;
    // The requested line is not in `heard`: only the unasked one reached `onLine`.
    term.wait_for("[secret=16 asked=Ada heard=other,]")?;

    term.type_bytes(b"quit\n")?;
    let status = term.wait_exit()?;
    assert!(status.success(), "the app quits cleanly: {status}");
    assert!(term.echoing()?, "the terminal is left echoing");
    assert!(
        !term.screen().contains(SECRET),
        "the secret is never shown: {:?}",
        term.screen()
    );
    Ok(())
}

#[test]
fn an_interrupt_during_a_hidden_read_leaves_the_terminal_echoing() -> Result<(), BoxError> {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return Ok(());
    }
    let exe = build("terminal_secret_sigint", CLI_APP)?;
    let mut term = Terminal::spawn(&exe)?;

    term.wait_for("Password: ")?;
    assert!(!term.echoing()?, "echo is off while the secret is typed");
    term.type_bytes(b"hunter2")?;
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&term.child),
        rustix::process::Signal::INT,
    )?;

    let status = term.wait_exit()?;
    assert!(!status.success(), "an interrupted read does not succeed");
    assert!(term.echoing()?, "echo is restored before the exit");
    assert!(
        !term.screen().contains("hunter2"),
        "the partial secret is never shown: {:?}",
        term.screen()
    );
    Ok(())
}

#[test]
fn a_tui_request_takes_the_keys_from_on_key() -> Result<(), BoxError> {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return Ok(());
    }
    let exe = build("terminal_secret_tui", TUI_APP)?;
    let mut term = Terminal::spawn(&exe)?;

    term.wait_for("Password: ")?;
    term.type_bytes(format!("{SECRET}\r").as_bytes())?;
    term.wait_for("[got16 keys=]")?;

    // Escape cancels the second request with a typed error, and neither the
    // typed byte nor the Escape reaches `onKey`.
    term.wait_for("Again: ")?;
    term.type_bytes(b"x")?;
    std::thread::sleep(REQUEST_SETTLE);
    term.type_bytes(b"\x1b")?;
    term.wait_for("[cancelled keys=]")?;

    // With no request waiting, keys are the app's again.
    term.type_bytes(b"z")?;
    term.wait_for("[cancelled keys=z]")?;
    term.type_bytes(b"q")?;
    let status = term.wait_exit()?;
    assert!(status.success(), "the app quits cleanly: {status}");
    assert!(
        !term.screen().contains(SECRET),
        "the secret is never shown: {:?}",
        term.screen()
    );
    Ok(())
}
