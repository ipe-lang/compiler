//! A Postgres-database project, built and run against a live Postgres server.
//!
//! The fixture's `package.ipe` states `build = { database = Postgres }`; the
//! program reaches the server through `Db.connect`, which reads
//! `DATABASE_URL`. It proves two things on the real engine:
//!
//! - an all-`TEXT` `Ipe.Db.Store` creates its table, inserts a row through
//!   `Store.insertReturning`, and reads the row back (`Store.insert` needs a
//!   serial key, which a `TEXT`-key store lacks);
//! - the auth schema creates: `Auth.register` then `Auth.login` agree on the
//!   user's id. This line is the live proof for the residuals spec's slice
//!   R5a (one generated-key path): it stays red until the Postgres register
//!   reads its key from a `RETURNING` row instead of a stub.
//!
//! The server comes from `IPE_TEST_PG_URL`. The `store-postgres` CI job starts
//! one as a service container and asserts the variable is set before this test
//! runs; every other job lacks the server, so the test returns there (its
//! `ENV_SKIPS` row in `tools/e2e-support/tests/suite/skip_scan.rs`). The URL
//! needs a fresh database: the fixture's table and user are created once.
//!
//! The URL is never formatted into a message, and the program's output is
//! checked for it, and for its password and userinfo in raw and
//! percent-decoded form, before any assertion prints that output.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// Shared error type for the test helpers.
type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// The variable naming the live server this test runs against.
const PG_URL: &str = "IPE_TEST_PG_URL";

/// The ceilings the built program runs under: two minutes in all, and no
/// more output than a runaway program could write.
const RUN_BOUNDS: e2e_support::BoundedRun = e2e_support::BoundedRun {
    max_total: Duration::from_mins(2),
    idle_window: Duration::from_mins(2),
    out_cap: 4 * 1024 * 1024,
};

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
                        (Store.insertReturning conn store { slug = "first", body = "hello postgres" })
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

/// Run `exe` in `cwd` against `database_url` to its exit under [`RUN_BOUNDS`].
///
/// # Errors
///
/// Returns an error if the binary cannot be run or trips a ceiling.
fn run_program(
    exe: &Path,
    cwd: &Path,
    database_url: &str,
) -> Result<e2e_support::BoundedOutput, BoxError> {
    let mut cmd = Command::new(exe);
    cmd.current_dir(cwd)
        .env("DATABASE_URL", database_url)
        .env("IPE_HTTP_BIND", "127.0.0.1")
        .env("IPE_CONSOLE_EMBED", "off")
        .stdin(Stdio::null());
    e2e_support::run_bounded(cmd, RUN_BOUNDS)
        .map_err(|e| -> BoxError { format!("the program {e}").into() })
}

/// The userinfo (`user:password`) inside a `scheme://userinfo@host…` URL.
fn url_userinfo(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (userinfo, _) = authority.rsplit_once('@')?;
    Some(userinfo)
}

/// The password inside a `scheme://user:password@host…` URL, when it names one.
fn url_password(url: &str) -> Option<&str> {
    let (_, password) = url_userinfo(url)?.split_once(':')?;
    (!password.is_empty()).then_some(password)
}

/// The value of one ASCII hex digit.
fn hex_value(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// `text` with every `%XX` escape decoded; a `%` not followed by two hex
/// digits stays as written.
fn percent_decode(text: &str) -> String {
    let mut decoded = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let mut ahead = bytes.clone();
            if let (Some(high), Some(low)) = (
                ahead.next().and_then(hex_value),
                ahead.next().and_then(hex_value),
            ) {
                decoded.push((high << 4) | low);
                bytes = ahead;
                continue;
            }
        }
        decoded.push(byte);
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// Every form of the URL's secret a leak could take.
///
/// When the URL names a password: that password raw and percent-decoded, and
/// the decoded `user:password` userinfo. A URL without one has no secret form.
fn secret_forms(url: &str) -> Vec<String> {
    let (Some(userinfo), Some(password)) = (url_userinfo(url), url_password(url)) else {
        return Vec::new();
    };
    vec![
        password.to_owned(),
        percent_decode(password),
        percent_decode(userinfo),
    ]
}

/// Whether `output` carries any form of the URL's secret.
fn leaks_secret(url: &str, output: &str) -> bool {
    secret_forms(url)
        .iter()
        .any(|form| !form.is_empty() && output.contains(form.as_str()))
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
    let ran = run_program(&exe, &project, &url)?;
    let stdout = String::from_utf8_lossy(&ran.stdout);
    let stderr = String::from_utf8_lossy(&ran.stderr);
    let output = format!("{stdout}\n{stderr}");
    assert!(
        !output.contains(url.as_str()),
        "the program's output echoes the {PG_URL} value"
    );
    assert!(
        !leaks_secret(&url, &output),
        "the program's output echoes the {PG_URL} password or userinfo"
    );
    assert!(
        ran.status.success(),
        "the program must exit 0, got {}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        ran.status,
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, EXPECTED, "--- stderr ---\n{stderr}");
    Ok(())
}

/// The password parser finds a URL's password and nothing else, and the leak
/// check catches it raw and percent-decoded.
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

    // A percent-encoded password is caught in its decoded form too.
    let url = "postgres://user:p%40ss%2Fw0rd@h:5432/db";
    assert!(leaks_secret(url, "auth failed for p@ss/w0rd"));
    assert!(leaks_secret(url, "auth failed for user:p@ss/w0rd"));
    assert!(leaks_secret(url, "auth failed for p%40ss%2Fw0rd"));
    assert!(!leaks_secret(url, "auth failed for user"));
    assert!(!leaks_secret("postgres://h/db", "anything at all"));
    assert!(!leaks_secret(
        "postgres://u@h/db",
        "a user-only URL has no secret"
    ));
    assert_eq!(percent_decode("a%2"), "a%2");
    assert_eq!(percent_decode("%zz%41"), "%zzA");
}
