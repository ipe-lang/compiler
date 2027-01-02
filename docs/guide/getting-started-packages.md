# Getting started with packages

A package is a directory with a `package.ipe` manifest, so every Ipê project is
already one. A **library** is a package written to be used by others: instead of
a program to run, it names the modules it offers. You can write, check, test and
publish a library, add a published one with `ipe add`, and build against a
local one with `depPath`. A library that declares dependencies of its own cannot
be published yet.

## The mental model

- **A library has modules, not an entry.** `exposedModules` in `package.ipe`
  lists what other projects may import. You type-check and test a library; there
  is nothing to build, so `ipe dev build` refuses it.
- **Two lists, two questions.** A module's `exposing (…)` says which names leave
  the module. `exposedModules` says which modules leave the package.
- **A dependency is compiled or refused, never skipped.** `ipe add` records a
  package and pins it, and the compiling commands build against the pinned tree.
  A `depGit` line is not compiled yet, so those commands stop and name it.
- **The app grants what its libraries reach for.** `ipe release` refuses an
  escape hatch, a browser port or native code until your own `package.ipe`
  accepts it, whichever package uses it.

## A worked example: a greeting library

Create a library:

```sh
ipe init --lib mypackage
cd mypackage
```

The manifest has a name, a version and the list of public modules:

```ipe ipe:skip a package.ipe manifest; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
module Package exposing (package)

import Ipe.Package exposing (..)


package : Package
package =
    { name = "mypackage"
    , version = "0.1.0"
    , exposedModules = [ "Mypackage" ]
    }
```

`src/Mypackage.ipe` is the one public module:

```ipe
module Mypackage exposing (greeting)

import Ipe.String as String


{-| The library's public greeting. -}
greeting : String -> String
greeting name =
    String.append "Hello from mypackage, " name
```

Check it from the project directory:

```sh
ipe check types
ipe test
```

`ipe test` runs `tests/Main.ipe`; `ipe init --lib` does not write one. Add it:

```ipe ipe:skip it imports the library above
module Main exposing (main)

import Ipe.Test as Test exposing (Test)
import Mypackage


suite : Test
suite =
    Test.test "the greeting names the caller"
        (\_ -> Test.equal "Hello from mypackage, Ada" (Mypackage.greeting "Ada"))


main =
    Test.runMain [ suite ]
```

See [Testing](test.md) for suites, assertions and properties.

To add a module, put it under `src/` and list it in `exposedModules`. A module
you leave off the list stays private to the package.

When the library is ready, [Publishing a package](publishing.md) takes it to the
public index.

### Using someone else's library

The public index lists its packages under `packages/` in `ipe-lang/registry`.
Read a package's license, then add it by name, optionally with a version
requirement:

```sh
ipe add mypackage@^0.1
```

`ipe add` writes a `dep` line into `package.ipe`, pins the exact revision and
content hash in `ipe.lock`, and prints the capabilities it reaches. Read the
library's API from your project directory, then `import` one of its exposed
modules:

```sh
ipe doc list         # every module, each dependency's under its package
ipe doc Mypackage    # one module's signatures
```

`ipe doc` fetches nothing: in a fresh clone, run `ipe check types` first.

[Update or remove a dependency](publishing.md#update-or-remove-a-dependency) says
how to move to a newer version; `ipe remove mypackage` drops the package.
[Consume a package](publishing.md#consume-a-package) says what `ipe release`
asks you to grant, and [The package manifest](package.md) which commands fetch a
missing tree.

A library in a directory beside your project needs no index. Declare it with
`depPath`:

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
dependencies = [ depPath "mypackage" "../mypackage" ]
```

## The why

A build that silently ignored a declared dependency would fail later on a
missing module, or worse, resolve the name to something else. Ipê refuses a
dependency it cannot compile up front and names it: absent proof that the input
is handled, the safe branch is the only one ([principles]).

The explicit `exposedModules` list follows the same rule. Nothing becomes public
by being in the source directory.

## References

- [The `package.ipe` manifest](package.md): every field.
- [Publishing a package](publishing.md): login, signing, audit and publish.
- `ipe doc Ipe.Package`: the manifest types.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md
