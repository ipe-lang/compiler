---
kind: syntax
title: "let: local bindings"
summary: "Bind a name to an intermediate value inside an expression. Bindings are immutable."
aliases: ["let-in", "local-binding"]
see_also: ["case", "lambda", "do"]
---

# `let` — local bindings

A `let` expression gives a name to an intermediate result so you can use it
without repeating the computation. Every binding in Ipê is immutable — once
bound, the name always refers to the same value.

## Basic form

```ipe ipe:skip a syntax shape with placeholder names, not valid Ipê
let
    name = expression
in
anotherExpression
```

The `in` part is the body of the `let` — the expression where `name` is in
scope.

## Single binding

```ipe
greeting : String
greeting =
    let
        prefix = "Hello, "
    in
    prefix ++ "world!"
```

## Multiple bindings

Bindings stack inside one `let` block. Each one may refer to earlier bindings
in the same block:

```ipe
hypotenuse : Float -> Float -> Float
hypotenuse a b =
    let
        aSquared = a * a
        bSquared = b * b
        sumOfSquares = aSquared + bSquared
    in
    sqrt sumOfSquares
```

## A name is bound once

A `let` may not bind a name that is already in scope: one bound above it in the
same block or an outer `let`, a function argument, or a `case` branch name
(IPE-N0054). A binding also sees only the bindings above it (IPE-N0055). Give
each value its own name:

```ipe ipe:error IPE-N0054
next : Int
next =
    let
        x = 1
        x = x + 1
    in
    x
```

## Function bindings

A binding can itself have parameters, making it a local function:

```ipe
import Ipe.Io as Io
import Ipe.String as String

main : Task Error ()
main =
    let
        double n = n + n
        triple n = n + n + n
    in
    Io.println (String.fromInt (double 5 + triple 3))
```

## `let _ = task` is not allowed

Binding a `Task` to `_` would discard its effect outside the effect discipline.
A bare `_` is not even a legal whole-pattern for a `let` binding, so the
compiler rejects it outright (IPE-P0064). Thread effects sequentially with
`Task.andThen` or use a `do` block instead:

```ipe ipe:error IPE-P0064
import Ipe.Io as Io
import Ipe.Task as Task

main : Task Error ()
main =
    let
        _ = Io.println "oops"
    in
    Io.println "done"
```

```ipe
import Ipe.Io as Io
import Ipe.Task as Task

main : Task Error ()
main =
    Io.println "step one"
        |> Task.andThen (\_ -> Io.println "done")
```

See [`effects`](effects) for the full picture.

## Scope

A `let` binding is only in scope inside the `in` body. It is not accessible
outside the enclosing expression.

## Glossary

- **binding** — a name given to a value via `=`.
- **immutable** — the value a name is bound to cannot be changed.
- **scope** — the region of code where a name is visible.
