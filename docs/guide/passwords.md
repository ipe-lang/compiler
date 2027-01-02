# Passwords

`Ipe.Auth` turns a password into a stored hash and checks it later. The one idea
that makes it click: a password is a `Secret` from the moment it enters the
program, and every rule about it is enforced behind that type, so your code
never handles the plaintext or picks hashing parameters.

## The mental model

- **A password is a `Secret`, not a `String`.** Seal it with `Secret.fromString`
  where you read it (or read it sealed with `Io.readSecret`). Passing a `String`
  to `Auth.login` does not type-check.
- **The policy applies when a password is set.** 15 to 1024 characters, not on
  the built-in list of common passwords (letter case ignored), and no
  digit or symbol rules. `register`, `hashPassword`, `hashPasswordBcrypt` and
  `checkPassword` enforce it. `login` and `verifyPassword` do not: an older,
  shorter password still signs in.
- **Hashing is a task.** `hashPassword` and `hashPasswordBcrypt` give a
  `Task Error String`, not a `Result`, because each run draws a fresh salt:
  chain it with `Task.andThen` or a `do` block, or run it with `Cmd.perform` in
  an app.
- **The stored string names its scheme.** New hashes are Argon2id (19 MiB, 2
  passes, 1 lane). bcrypt hashes still verify.
- **Characters, not encodings.** Argon2id works on the Unicode NFC form, so an
  `é` typed as one code point or as two is the same password. bcrypt works on
  the bytes as typed.
- **Hashing is rationed.** A process runs at most four current-strength
  derivations at once. A further call fails at once with an `Unavailable` error
  instead of queueing.
- **`login` gives one answer.** An unknown email, a wrong password and an
  unusable row are all "invalid credentials", after the same hashing work (see
  [Existing bcrypt hashes](#existing-bcrypt-hashes) for the one exception).

## A worked example: hash and verify

[`examples/shapes/script/password-hashing`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/script/password-hashing/src/Main.ipe)
needs no database. The password is sealed as it is read:

```ipe ipe:excerpt examples/shapes/script/password-hashing/src/Main.ipe
sealed : String -> String -> Task Error Secret.Secret
sealed name fallback =
    System.getenvOr name fallback
        |> Task.map (\raw -> Secret.fromString raw)
```

`checkPassword` applies the policy without hashing, which suits a form that
should refuse a password early:

```ipe ipe:excerpt examples/shapes/script/password-hashing/src/Main.ipe
policy : Secret.Secret -> String
policy candidate =
    case Auth.checkPassword candidate of
        Ok _ ->
            "accepted"

        Err _ ->
            "refused"
```

`hashPassword` gives the string to store. It is a task, because every run draws
a fresh salt. `verifyPassword` reads the scheme and parameters from the string,
so one call serves both kinds of hash:

```ipe ipe:excerpt examples/shapes/script/password-hashing/src/Main.ipe
main =
    do
        password <- sealed "DEMO_PASSWORD" "quiet-violet-harbor-lantern"
        shortPassword <- sealed "DEMO_SHORT_PASSWORD" "tulip42"
        wrongPassword <- sealed "DEMO_WRONG_PASSWORD" "quiet-violet-harbor-lanterns"
        current <- Auth.hashPassword password
        legacy <- Auth.hashPasswordBcrypt password 12
        Io.println ("policy, short password: " ++ policy shortPassword)
        Io.println ("policy, long password: " ++ policy password)
        Io.println ("argon2id, right password: " ++ verdict password current)
        Io.println ("argon2id, wrong password: " ++ verdict wrongPassword current)
        Io.println ("bcrypt, right password: " ++ verdict password legacy)
```

Running it (`ipe dev run`):

```text
policy, short password: refused
policy, long password: accepted
argon2id, right password: match
argon2id, wrong password: no match
bcrypt, right password: match
```

## Accounts in a database

`register` and `login` keep accounts in a `users` table that they create and
own. Both return the user id.

```ipe
import Ipe.Auth as Auth
import Ipe.Db as Db
import Ipe.Error exposing (Error)
import Ipe.Secret as Secret
import Ipe.Task as Task exposing (Task)


signUp : String -> Secret.Secret -> Task Error Int
signUp email password =
    do
        db <- Db.connect ()
        Auth.register db email password


signIn : String -> Secret.Secret -> Task Error Int
signIn email password =
    do
        db <- Db.connect ()
        Auth.login db email password
```

The email is trimmed and lowercased, so `Ada@Example.com` and `ada@example.com`
are one account. `register` refuses an email that is already registered.

## Existing bcrypt hashes

**Moving to Ipê.** Store the bcrypt strings in the `password_hash` column.
`login` checks a bcrypt row against the password as typed and, on success,
replaces the row with an Argon2id hash. Nobody has to reset a password, with
these limits:

- bcrypt reads 72 bytes. A longer password never matches a bcrypt hash; it is
  refused, never cut short.
- A bcrypt cost above 15 is refused.
- A row at cost 13 to 15 makes that account's login slower than the others until
  its first successful login rewrites it.

**Sharing a database with a system that reads only bcrypt.** Keep your own table
and use `hashPasswordBcrypt` with `verifyPassword`. `register` and `login` write
Argon2id, so leave their `users` table to them. `hashPasswordBcrypt` takes a
cost, held within 10 to 15, and refuses a password over 72 bytes.

**Argon2id hashes from elsewhere.** `verifyPassword` accepts them up to 64 MiB of
memory, 8 passes and 4 lanes, with memory times passes at most 155648 KiB.
`login` admits only the parameters it writes itself, so a user imported with
other Argon2id parameters cannot sign in through it.

## Errors

| When | Message | Kind |
|---|---|---|
| Setting a password under 15 characters | `password must be at least 15 characters` | invalid input |
| Setting a password over 1024 characters | `password must be at most 1024 characters` | invalid input |
| Setting a common password | `password is on the list of common passwords` | invalid input |
| Over 72 bytes, with bcrypt | `a bcrypt password must be at most 72 bytes` | invalid input |
| `verifyPassword` on a string that is no accepted hash | `auth.verifyPassword: ...` | invalid input |
| Every hashing slot taken | `password hashing is at capacity` | unavailable |

No message contains the password. An `Unavailable` result says nothing about the
password, so ask the user to try again.

## Development builds

The debugger overlay (`--debugger`) keeps a history of messages. A `Secret`
carried by a message stays in memory for as long as that history does. Use real
credentials only in builds without it.

## The why

The `Secret` argument makes a logged or serialised password unrepresentable, and
the stored string is [parsed into bounded parameters][principles] before any
hashing runs, so a tampered row cannot ask for unlimited memory. A ceiling that
refuses, rather than a queue that grows, keeps a flood of logins from exhausting
the server. The policy asks for length and rejects known passwords, which stops
guessing better than composition rules do. The choice of algorithm and
parameters belongs to the library: you get the safe ones without asking.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md

## References

- **Per-symbol reference:** `ipe doc Ipe.Auth` — `register`, `login`,
  `hashPassword`, `verifyPassword`, `checkPassword`, `hashPasswordBcrypt`, and
  the token and role functions.
- **Sibling guides:** [Standard I/O](io.md) — reading a password sealed.
  [Cryptography](crypto.md) — hashes, MACs and typed keys (not for passwords).
  [The secret-reveal hatch](secret-unsafe.md) — what un-sealing a `Secret` costs.
