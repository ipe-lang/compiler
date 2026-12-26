# Getting started with packages

A package is a directory with a `package.ipe` manifest, so every Ipê project is
already one. A **library** is a package written to be used by others: instead of
a program to run, it names the modules it offers. You can write, check, test and
publish a library today, and build a project against one declared with `dep` or
`depPath`.

## The mental model

- **A library has modules, not an entry.** `exposedModules` in `package.ipe`
  lists what other projects may import. You type-check and test a library; there
  is nothing to build, so `ipe dev build` refuses it.
- **Two lists, two questions.** A module's `exposing (…)` says which names leave
  the module. `exposedModules` says which modules leave the package.
- **A dependency is compiled or refused, never skipped.** `ipe add` records a
  package and pins it, and the compiling commands build against the pinned tree.
  A `depGit` line is not compiled yet, so those commands stop and name it.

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
ipe type-check
ipe test
```

`ipe test` runs `tests/Main.ipe`; without that file it reports that there are no
tests. See [Testing](test.md) to write one.

To add a module, put it under `src/` and list it in `exposedModules`. A module
you leave off the list stays private to the package.

When the library is ready, [Publishing a package](publishing.md) takes it to the
public index.

### Using someone else's library

Run `ipe add`, followed by the package name, then import one of the library's
exposed modules. For a library in a directory beside your project, declare it
with `depPath`. Read its license first. `ipe remove`, followed by the package
name, takes the dependency out again. [The package manifest](package.md) says
which commands fetch a missing tree.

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
