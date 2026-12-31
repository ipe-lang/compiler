Add a published package to package.ipe and pin it in ipe.lock.

```
ipe add <package>
```

## Arguments

- `<package>` — the package name, optionally with a version requirement such as `name@^1.2` (default: any version)

## Notes

- resolves the package and everything it depends on, fetches each at its pinned revision, verifies its content hash, then writes `package.ipe` and `ipe.lock`
- prints the capabilities each added package reaches; `ipe release` asks your `package.ipe` to grant `Unsafe`, `JsPort` and `NativeFfi` ones
- running it again for a dependency you already have replaces its requirement; the locked version stays while the new requirement allows it, so to move to a newer one give a requirement that excludes it, or `ipe remove` the package and add it again
- the package index is the public registry at `ipe-lang/registry`
- a library in a local directory is declared by hand with `depPath`; see `ipe doc guide:getting-started-packages`
