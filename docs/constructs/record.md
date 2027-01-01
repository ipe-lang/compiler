---
kind: syntax
title: "record: named field collections"
summary: "Group related values under named fields. Records are immutable; update syntax creates a new record."
aliases: ["record-literal", "struct"]
see_also: ["type-alias", "record-update", "type"]
---

# `record` — named field collections

A record groups several values under named fields. Every field has a fixed name
and type. Records are immutable — updating a field produces a new record; the
original is unchanged.

## Record literal

```ipe
type alias Person =
    { name : String
    , age : Int
    }

alice : Person
alice =
    { name = "Alice", age = 30 }
```

## Accessing fields

Use `.fieldName` to read a field:

```ipe
type alias Person =
    { name : String
    , age : Int
    }

greet : Person -> String
greet person =
    "Hello, " ++ person.name
```

`.name` is also a standalone accessor function of type `{ a | name : b } -> b`:

```ipe
import Ipe.List as List

type alias Person =
    { name : String
    , age : Int
    }

names : List Person -> List String
names people =
    List.map .name people
```

## Record update

To produce a new record with one or more fields changed, use `{ old | field = newValue }`:

```ipe
type alias Person =
    { name : String
    , age : Int
    }

birthday : Person -> Person
birthday person =
    { person | age = person.age + 1 }
```

This does not modify `person` — it creates a new record with `age` incremented.

## Pattern matching in function arguments

Destructure a record directly in a function parameter:

```ipe
import Ipe.String as String

greetFull : { name : String, age : Int } -> String
greetFull { name, age } =
    name ++ " is " ++ String.fromInt age ++ " years old"
```

## Functions in record fields

A record may hold a function only while the compiler can prove the record stays
local to the code that builds it. Returning it, storing it elsewhere or passing
it through a generic function is refused at build time (IPE-L0107; `ipe doc
IPE-L0107` gives the exact rules). To vary behaviour across a program, use a
union type and `case`. See [`state`](state) for the reasoning.

## Glossary

- **field** — a named slot in a record, accessed with `.fieldName`.
- **record update** — `{ r | f = v }` syntax; creates a new record, never mutates.
- **accessor** — `.fieldName` used as a function to extract a field.
