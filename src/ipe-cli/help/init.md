Scaffold a new Ipê project.

```
ipe init [<directory>] [<shape>] [<runtime>]
```

## Arguments

- `[<directory>]` — where to scaffold (`.` or omitted → the current directory)
- `[<shape>]` — script | tui | cli | server | web | worker (default web) — picks the template
- `[<runtime>]` — web only: `client` for the self-contained client; omit it for served (the default, never written) — seeds the declared delivery set (`ships`) and the delivery the next steps build

## Notes

- Host and target are delivery choices, chosen later at build/release.
- A web app runs served or client. Served (the default) runs `update` on your server and streams the page to the browser, so the program may use `Ipe.Db`, files, and secrets. Client compiles the app to WebAssembly that runs in the browser: it reaches a backend over HTTP, and native effects such as `Ipe.Db` are refused. `ipe doc guide:delivery` compares them.
- On a TTY an omitted positional is prompted; a re-run reconciles (creates only missing files) and refuses a shape that conflicts with the existing `main`.

## Options

- `[--shape <shape>]` — select the shape without a positional (script|tui|cli|server|web|worker)
- `[--force]` — overwrite a non-empty target directory
- `[--lib]` — scaffold a library package (exposedModules) instead of an application
