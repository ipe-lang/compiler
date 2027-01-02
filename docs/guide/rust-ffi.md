# Calling Rust

An Ipê project can call a Rust crate, from crates.io or a local one. You do not
write the bindings: `ipe` inspects the crate and generates a typed Ipê module for
it. Foreign code is opaque to the compiler, so using it is a decision you take
twice: when you add the crate and when you ship the app.

## The mental model

- **Bindings are generated.** `ipe rust add` records the crate in `package.ipe`
  and writes a `Rust.<Crate>` module under `.ipe/`. Import it like any module.
  `ipe doc` does not cover `Rust.*`, so read the generated file: the command
  prints its path.
- **Not everything binds.** A shape that cannot be bound soundly, such as most
  generic functions, is left out and listed with its reason in the coverage
  report next to the generated module.
- **Failure is a value.** A synchronous call returns `Result Error _`, and a
  panic inside the crate arrives as `Err`.
- **A foreign value is used once.** A handle to a Rust type is that Rust value
  and may not be copyable. A call that changes it returns it again, and a call
  that reads it returns `( value, handle )`. Using an old handle is refused
  (`IPE-L0130`).
- **Adding a crate runs its code on your machine.** The command asks first and
  inspects the crate inside a sandbox. A crate with a build script is refused
  unless you pass `--allow-build-scripts`.
- **Shipping needs a grant.** `ipe release` refuses an app that reaches Rust
  unless the app's own `package.ipe` declares `NativeFfi`. A dependency cannot
  grant it for you. `ipe dev` checks no capabilities, so run code you do not
  trust only through `ipe release`.

There are four ways in:

| You want | Use |
|---|---|
| A crate's API | `ipe rust add`, then `import Rust.<Crate>` |
| One function or constant, with a signature you state | `Rust.fn`, `Rust.const` |
| A Rust type or closure handle shaped by you | `foreign` |
| Your own Rust code | a wrapper crate |

## Before you start

The crate is added to a project with a `package.ipe`. Inspecting it needs
bubblewrap (`bwrap`), `timeout` and `prlimit`; without them the command refuses.
Setting `IPE_FFI_ALLOW_UNSANDBOXED=1` overrides that and runs the crate's build
code with your full permissions.

```sh
ipe rust add bevy_ecs@0.19.0 --allow-build-scripts
ipe rust install   # after a fresh clone: .ipe/ is not committed
ipe rust remove bevy_ecs   # drop the crate again
```

`ipe rust --help` lists the arguments.

## A worked example: a headless ECS tick

[`examples/ffi/bevy-game`](https://github.com/ipe-lang/compiler/tree/main/examples/ffi/bevy-game)
drives the ECS core of the Bevy game engine with no hand-written Rust. The
manifest pins the crate:

```ipe ipe:excerpt examples/ffi/bevy-game/package.ipe
package : Package
package =
    { name = "bevy-game"
    , version = "0.1.0"
    , rustDependencies = [ rustDep "bevy_ecs" "=0.19.0" ]
    , capabilities = { declares = [ NativeFfi ] }
    }
```

The program imports the generated module:

```ipe ipe:excerpt examples/ffi/bevy-game/src/Main.ipe
import Rust.Bevy_ecs as Ecs
```

A Bevy `World` cannot be copied, so each step takes it and hands it on:

```ipe ipe:excerpt examples/ffi/bevy-game/src/Main.ipe
step : String -> (Ecs.WorldWorld -> Result Error Ecs.WorldWorld) -> Ecs.WorldWorld -> Task Error Ecs.WorldWorld
step label op world =
    op world
        |> Task.fromResult
        |> Task.andThen
            (\next ->
                Io.println ("[world] " ++ label)
                    |> Task.map (\_ -> next)
            )
```

Reading from the world gives the value and the world back:

```ipe ipe:excerpt examples/ffi/bevy-game/src/Main.ipe
        |> Task.andThen (\w -> Ecs.entity_count_from_worldWorld w |> Task.fromResult)
        |> Task.andThen
            (\( count, world ) ->
                Ecs.change_tick_from_worldWorld world
                    |> Result.map (\( _, _ ) -> count)
                    |> Task.fromResult
            )
```

In the example's directory, `ipe rust install --allow-build-scripts` generates
the bindings and `ipe dev run` builds and runs it: it logs each maintenance step
and ends with the entity count.

## Asserting one call

When you need one function, state its signature. The definition is the crate and
the path, under a full annotation:

```ipe ipe:skip needs an installed crate; tm stands for yours
import Ipe.Ffi.Rust as Rust


shifted : Int -> Result Error Int
shifted =
    Rust.fn "tm" "shift"
```

- The crate must already be added.
- The result is always `Result Error t`.
- The types are exact: `Int` is `i64`, `Float` is `f64`, then `Bool`, `Char`,
  `String`, `Bytes` (`Vec<u8>`) and the crate's own opaque types. `()` stands for
  no argument. Nothing is widened or clamped.
- When the inspector saw the function, a wrong signature is refused
  (`IPE-F4414`). When it did not, the Rust compiler checks it and the build
  fails.
- `Rust.const` reads a constant of a plain scalar type the inspector saw.

An asserted call also discloses the `FfiRaw` capability.

## Declaring types for Rust

`foreign` declares a struct, an enum or a closure handle that Ipê holds and Rust
defines. [`examples/ffi/iced-counter`](https://github.com/ipe-lang/compiler/tree/main/examples/ffi/iced-counter)
declares the pieces of an `iced` counter:

```ipe ipe:excerpt examples/ffi/iced-counter/src/Ffi/Iced.ipe
foreign Counter =
    { crate = "iced"
    , kind = Struct { value = Int }
    , derives = [ Default, Clone ]
    }


foreign Message =
    { crate = "iced"
    , kind = Enum [ Variant "Increment" [], Variant "Decrement" [] ]
    , derives = [ Clone, Debug ]
    }


foreign counterUpdate =
    { crate = "iced"
    , kind = Closure { args = [ Int ], returns = Int }
    }
```

`ipe rust add` and `ipe rust install` read these declarations from `src/`. The
example stops at the declarations: it does not open a window. Give a closure a
`Result` return when the caller must survive a runtime limit hit inside it.

## A wrapper crate

For your own Rust, put a crate inside the project and name it in `package.ipe`,
then run `ipe rust install`:

```ipe ipe:skip a package.ipe field, not a module
    , wrapper = Wrapper { path = "native/mylib", expose = [ "shift" ], capabilities = [] }
```

`path` is relative and stays inside the project. `expose` names the functions to
bind, and `capabilities` states what the code reaches, such as `[ Network ]`.
`ipe` scans the source and refuses the wrapper when:

- the scan cannot read all of it: `include!`, `#[path]`, an attribute built by a
  macro, or a file that does not lex;
- it reaches a capability the sandbox on your platform cannot confine;
- the platform's sandbox is partial and the crate uses native FFI or depends on
  other crates.

## Shipping

Declare the crossing in the app's `package.ipe`:

```ipe ipe:skip a package.ipe field, not a module
    , capabilities = { declares = [ NativeFfi ], accepts = [] }
```

`ipe check capabilities` lists everything the program reaches. An app that reaches Rust
is released inside a sandbox wrapper that `ipe` builds from the compiler's source
tree, so releasing it needs an `ipe` built from a source checkout.

## The why

Rust code can do anything, so the boundary is explicit and [fails
closed][principles]. Signatures come from inspecting the crate rather than from
your memory of it, a shape that cannot be bound soundly is left out rather than
approximated, and nothing foreign ships without the app's own consent.

## References

- `ipe doc Ipe.Ffi.Rust` for `fn` and `const`; `ipe doc Ipe.Package` for
  `rustDependencies`, `wrapper` and `capabilities`.
- `ipe doc IPE-F4414` for refused asserted calls; `ipe doc IPE-L0130` for reused
  handles.
- [The package manifest](package.md) and
  [publishing and consuming packages](publishing.md).

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md
