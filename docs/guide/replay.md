# Record and replay

An app built on [The Elm Architecture](the-elm-architecture.md) (TEA) is
`update` applied to one message after another. So the messages are enough to
rebuild a run: record a session once, then replay it as often as you like, with
no typing and no effects.

## The mental model

- **Recording writes two files.** `ipe dev run --record` writes
  `out/session.ipelog`, a plain trace with one `<msg> => <model>` line per step,
  and `out/session.ipemsgs`, the messages in a form that can be replayed. Both
  are written when the program ends, also when it ends in a panic. If it ended
  inside `update`, the trace's last line names that message; the replayable file
  holds only finished steps.
- **Replay only calls `update`.** `ipe dev run --replay` starts from `init` and
  folds the recorded messages. No input is read, no `Cmd` runs and no
  subscription starts, so no network or database effect happens again. The same
  program and log print the same output.
- **Change the code, keep the log.** Replay runs the program as it is now. Fix a
  bug in `update` and replay the session that showed it. A log recorded against a
  different `Msg` type is refused whole, never partly applied.
- **Some messages cannot be replayed.** A `Msg` that carries a `Secret`, or
  another value with no encoding, gets a trace only. `--replay` then prints the
  trace, marked as a trace, and re-runs nothing.
- **A log is untrusted input.** It is size-capped, a damaged one is refused, and
  control characters are removed from every printed line. Read a log someone
  sent you with `--replay`, not `cat`.
- **The history is bounded.** A long session keeps the latest 512 steps. Replay
  then starts from the recorded model, and is refused if the `Model` cannot be
  encoded.

Recording works for `Cli.tea` and `Worker.tea` apps, run natively, without Rust
FFI. For a web app, `--debugger` adds a time-travel overlay instead.

## A worked example: a counter

The example under
[`examples/shapes/terminal/simple-counter`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/terminal/simple-counter/src/Main.ipe)
reads one command per line. It needs nothing extra to be recorded: its whole
behavior is this `update`.

```ipe ipe:excerpt examples/shapes/terminal/simple-counter/src/Main.ipe
update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        Increment ->
            ( { model | count = model.count + 1 }, Cmd.none )

        Decrement ->
            ( { model | count = model.count - 1 }, Cmd.none )

        Reset ->
            ( { count = 0 }, Cmd.none )

        Quit ->
            ( model, Cmd.perform (System.exit 0) (\_ -> NoOp) )

        NoOp ->
            ( model, Cmd.none )
```

In the example's directory, record a session, then replay it:

```sh
printf '+\n+\n-\nq\n' | ipe dev run --record
ipe dev run --replay
```

The replay prints the starting model, one line for each of `Increment`,
`Increment`, `Decrement` and `Quit` with the model after it, and the final model.
`Quit` asks to exit with a `Cmd`, which replay does not run.

To share a bug, send `out/session.ipemsgs`. The other person runs it against the
same project:

```sh
ipe dev run --replay bug.ipemsgs
```

## The why

`update` is a pure function and every effect is a `Cmd` value it returns, so the
messages hold everything that happened from the outside. Replay can drop the
commands and still compute the same models. The log is checked against the
program's types before anything is applied, and refused when it does not fit:
[parse, don't validate][principles].

## References

- `ipe dev run --help` for the flags.
- [The Elm Architecture](the-elm-architecture.md): `init`, `update`, `Cmd` and
  `Sub`.
- [Tracing](trace.md): `Debug.log` for looking inside one step.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md
