Compile a program as a development build and run the resulting binary.

```
ipe dev run [<dir>] [<shape>] [<runtime>] [<host>]
```

## Arguments

- `[<dir>]` — a project directory (default: the current directory)
- `[<shape>]` — derived from `main` and, if written, only cross-checked
- `[<runtime>]` — web only: `web` = served (the unnamed default), `web client` = self-contained browser client
- `[<host>]` — web only: desktop, ios or android

## Notes

- With no delivery args, `dev run` runs the one delivery declared in `ships` in package.ipe (the served default when `ships` is absent); when `ships` declares several, it refuses and lists the command for each.
- A `web client` delivery has no binary to run: `dev run` publishes its bundle to out/www/ and serves it, read-only, on 127.0.0.1 — on the port `IPE_WEB_PORT` names, else a free one — then prints the URL and opens it in a browser; Ctrl-C stops it.
- Before reading sources, fetches every `dep` tree `ipe.lock` pins that `.ipe/packages` lacks, after checking that the registry still publishes the locked source, rev and sha256; a cached tree that no longer matches the lock is refused, never refetched.

## Options

- @--out
- @--runtime
- @--static
- @--target
- @--allocator
- @--cfree
- `[--debugger]` — compile the in-app time-travelling debugger overlay into the run app
- `[--record]` — cli/worker apps: record the TEA session to out/session.ipelog (one plain `<msg> => <model>` line per step and, when the process ended inside `update`, a last line naming the message that was running) and, when its Msg is encodable, a replayable out/session.ipemsgs
- `[--replay [<log>]]` — cli/worker apps: re-fold a recorded session (default: out/session.ipemsgs) from init with no Cmd fired, printing each step and the final model; changed update logic is accepted, and a log is refused only for a different Msg type, or a different Model type when it starts from a recorded model. A plain trace (.ipelog, the default when no typed log was recorded, e.g. a Msg carrying a Secret) is shown instead, labelled, with every control character stripped and nothing re-run
- @--quiet
- @--json
- `[-- <args>...]` — forward <args> to the compiled program
