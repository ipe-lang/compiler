//! A Postgres-database project, built and run against a live Postgres server.
//!
//! The fixture's `package.ipe` states `build = { database = Postgres }`; the
//! program reaches the server through `Db.connect`, which reads
//! `DATABASE_URL`. It proves two things on the real engine:
//!
//! - an all-`TEXT` `Ipe.Db.Store` creates its table, inserts a row, and reads
//!   the row back;
//! - the auth schema creates: `Auth.register` then `Auth.login` agree on the
//!   user's id.
//!
//! The server comes from `IPE_TEST_PG_URL`. The `store-postgres` CI job starts
//! one as a service container and asserts the variable is set before this test
//! runs; every other job lacks the server, so the test returns there (its
//! `ENV_SKIPS` row in `tools/e2e-support/tests/suite/skip_scan.rs`). The URL
//! needs a fresh database: the fixture's table and user are created once.
//!
//! The URL is never formatted into a message, and the program's output is
//! checked for it, and for its password, before any assertion prints that
//! output.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Shared error type for the test helpers.
type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// The variable naming the live server this test runs against.
const PG_URL: &str = "IPE_TEST_PG_URL";

/// How long the built program may run before it counts as hung.
const RUN_DEADLINE: Duration = Duration::from_secs(120);

/// The Postgres-database package manifest.
const PACKAGE_IPE: &str = "\
module Package exposing (package)

import Ipe.Package exposing (..)


package : Package
package =
    { name = \"store-postgres-live\", build = { database = Postgres } }
";

/// The program: one output line per proof, `label:<result>` or
/// `label:FAIL:<error>`.
const MAIN_IPE: &str = r#"module Main exposing (main)

import Ipe.Auth as Auth
import Ipe.Codec as Codec
import Ipe.Db as Db exposing (Db)
import Ipe.Db.Store as Store exposing (Store)
import Ipe.Error as Error exposing (Error)
import Ipe.Io as Io
import Ipe.List as List
import Ipe.Result as Result exposing (Result(..))
import Ipe.String as String
import Ipe.Task as Task exposing (Task)


type alias Note =
    { slug : String
    , body : String
    }


blankNote : Note
blankNote =
    { slug = "", body = "" }


notesStore : Result Error (Store Note)
notesStore =
    Store.fromCodec "live_notes" (Codec.auto blankNote)
        |> Result.map (\d -> Store.public (Store.primaryKey .slug d))


report : String -> Task Error String -> Task Error ()
report label task =
    Task.andThen Io.println
        (Task.onError
            (\e -> Task.succeed (String.concat [ label, ":FAIL:", Error.message e ]))
            (Task.map (\s -> String.concat [ label, ":", s ]) task)
        )


showNote : Note -> String
showNote note =
    String.concat [ note.slug, "=", note.body ]


storeRoundTrip : Db -> Task Error String
storeRoundTrip conn =
    case notesStore of
        Err e ->
            Task.fail e

        Ok store ->
            Task.andThen
                (\_ ->
                    Task.andThen
                        (\_ -> Task.map (\notes -> String.join "," (List.map showNote notes)) (Store.all conn store))
                        (Store.insert conn store { slug = "first", body = "hello postgres" })
                )
                (Store.create conn store)


authRoundTrip : Db -> Task Error String
authRoundTrip conn =
    Task.andThen
        (\registered ->
            Task.map
                (\loggedIn ->
                    if registered == loggedIn then
                        "same-id"

                    else
                        String.concat [ "FAIL:register-id:", String.fromInt registered, ":login-id:", String.fromInt loggedIn ]
                )
                (Auth.login conn "live@example.invalid" "a long live-test passphrase 42")
        )
        (Auth.register conn "live@example.invalid" "a long live-test passphrase 42")


main : Task Error ()
main =
    Task.andThen
        (\conn -> Task.andThen (\_ -> report "auth" (authRoundTrip conn)) (report "store" (storeRoundTrip conn)))
        (Db.connect ())
"#;

/// The output a correct run prints.
const EXPECTED: &[&str] = &["store:first=hello postgres", "auth:same-id"];

/// Write the fixture project under a fresh directory and return its root.
///
/// # Errors
///
/// Returns an error when a fixture file cannot be written.
fn write_project() -> Result<PathBuf, BoxError> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("store_postgres_live_project");
    e2e_support::scratch::fresh(&dir);
    let src = dir.join("src");
    std::fs::create_dir_all(&src)
        .map_err(|e| -> BoxError { format!("create src/: {e}").into() })?;
    std::fs::write(src.join("Main.ipe"), MAIN_IPE)
        .map_err(|e| -> BoxError { format!("write Main.ipe: {e}").into() })?;
    std::fs::write(dir.join("package.ipe"), PACKAGE_IPE)
        .map_err(|e| -> BoxError { format!("write package.ipe: {e}").into() })?;
    Ok(dir)
}

/// Compile the fixture as `ipe dev build` does, build the emitted project, and
/// return the binary.
///
/// # Errors
///
/// Returns an error on any pipeline or Cargo build failure.
fn compile_and_build(project: &Path) -> Result<e2e_support::SharedBuild, BoxError> {
    let out_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("store_postgres_live_emitted");
    e2e_support::scratch::fresh(&out_dir);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let options = ipe::BuildOptions {
        intent: ipe_backend_rust::BuildIntent::Development,
        ..ipe::BuildOptions::from_env()
            .map_err(|e| -> BoxError { format!("emit options refused: {e}").into() })?
    };
    ipe::build_project_with_options(&project.join("package.ipe"), &out_dir, &runtime, &options)
        .map_err(|e| -> BoxError { format!("ipe dev build failed: {e}").into() })?;
    e2e_support::build_rust_binary("store_postgres_live", &out_dir)
        .map_err(|e| -> BoxError { format!("cargo build failed: {e}").into() })
}

/// The program's exit status, stdout and stderr.
struct Run {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

/// Run `exe` in `cwd` against `database_url` to its exit; a program still
/// running after [`RUN_DEADLINE`] is killed and reported as an error.
///
/// # Errors
///
/// Returns an error if the binary cannot be spawned, waited on, or read, or
/// does not exit in time.
fn run_to_exit(exe: &Path, cwd: &Path, database_url: &str) -> Result<Run, BoxError> {
    let mut child = Command::new(exe)
        .current_dir(cwd)
        .env("DATABASE_URL", database_url)
        .env("IPE_HTTP_BIND", "127.0.0.1")
        .env("IPE_CONSOLE_EMBED", "off")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| -> BoxError { format!("cannot spawn: {e}").into() })?;
    let deadline = Instant::now() + RUN_DEADLINE;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| -> BoxError { format!("cannot wait: {e}").into() })?
        {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("the program kept running past its deadline".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stdout = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_string(&mut stdout)
            .map_err(|e| -> BoxError { format!("cannot read stdout: {e}").into() })?;
    }
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_string(&mut stderr)
            .map_err(|e| -> BoxError { format!("cannot read stderr: {e}").into() })?;
    }
    Ok(Run {
        status,
        stdout,
        stderr,
    })
}

/// The password inside a `scheme://user:password@host…` URL, when it names one.
fn url_password(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (credentials, _) = authority.rsplit_once('@')?;
    let (_, password) = credentials.split_once(':')?;
    (!password.is_empty()).then_some(password)
}

/// A TEXT-keyed store and the auth schema both round-trip on a live Postgres.
///
/// # Errors
///
/// Propagates any pipeline, build, or spawn error as a test error.
#[test]
fn text_store_and_auth_schema_round_trip_on_live_postgres() -> Result<(), BoxError> {
    let Ok(url) = ipe_env::var(PG_URL) else {
        return Ok(());
    };
    let project = write_project()?;
    let exe = compile_and_build(&project)?;
    let run = run_to_exit(&exe, &project, &url)?;
    let output = format!("{}\n{}", run.stdout, run.stderr);
    assert!(
        !output.contains(url.as_str()),
        "the program's output echoes the {PG_URL} value"
    );
    assert!(
        url_password(&url).is_none_or(|password| !output.contains(password)),
        "the program's output echoes the {PG_URL} password"
    );
    assert!(
        run.status.success(),
        "the program must exit 0, got {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        run.status,
        run.stdout,
        run.stderr
    );
    let lines: Vec<&str> = run.stdout.lines().collect();
    assert_eq!(lines, EXPECTED, "--- stderr ---\n{}", run.stderr);
    Ok(())
}

/// The password parser finds a URL's password and nothing else.
#[test]
fn url_password_reads_only_the_password() {
    assert_eq!(
        url_password("postgres://u:p%40ss@h:5432/db"),
        Some("p%40ss")
    );
    assert_eq!(url_password("postgres://u:pw@h/db?x=@y"), Some("pw"));
    assert_eq!(url_password("postgres://h/db?u=a:b@c"), None);
    assert_eq!(url_password("postgres://u@127.0.0.1:5432/db"), None);
    assert_eq!(url_password("postgres://u:@h/db"), None);
    assert_eq!(url_password("not a url"), None);
}
