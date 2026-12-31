# Forms

`Ipe.Ui.Form` declares a form once: the names of its fields, the rules they must
pass and the record they build. That one value draws the inputs and checks the
submit, so the two cannot disagree.

## The mental model

- **A field is a value.** `Form.text "email"` is a `Field String`: it carries the
  name the input is sent under. You pass the same value to `Form.fields` to read
  it and to `Form.input` to draw it.
- **A rule parses.** `Form.check` adds a rule that returns `Ok` with the accepted
  value or `Err` with a message. The rule may change the type, so a `Field
  String` can become a field of your own type, and your `update` receives that
  type.
- **A submit is a `Result`.** `Form.onSubmit` delivers `Result Form.State record`.
  `Ok` holds the record, with every rule passed. `Err` holds the state: what was
  typed and what was wrong. Keep the state in the model and give it back to the
  inputs, which show each problem under its field. `Form.blank` is the empty
  state.
- **The check runs in your program.** Every declared field is required, each is
  limited to 1024 code points, all problems are reported together, and a
  submitted name the form did not declare refuses the whole form. So give the
  submit button no `name`. The attributes written into the page are hints for the
  browser, never the check.
- **A password is a different type.** `Form.secretField` yields a `Secret`. The
  state never holds it and `Form.secretInput` never writes it back into the page.
  Use `Form.password` to log in, which only asks for a value within the length
  limit. Use `Form.newPassword` to sign up: at least 15 code points unless you
  add a stricter rule, with a strength meter in the browser.
- **The form is a top-level value.** It holds functions, so it does not go in the
  model.
- **The compiler reads `Form.fields`.** Its record is written in the call, or
  bound by a `let` of the same definition. A record that arrives as a parameter,
  an import or a record update is refused (`IPE-N0056`).
- **Text and passwords only.** For a checkbox or a set of choices, handle the
  submit with `Ui.onSubmit`, which decodes the form into a record or a
  `Dict String String`. It cannot decode a `Secret` (`IPE-L0167`).

## A worked example: form-login

The example under
[`examples/shapes/web/form-login`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/web/form-login/src/Main.ipe)
is a login page. The record type and the form that builds it sit side by side:

```ipe ipe:excerpt examples/shapes/web/form-login/src/Main.ipe
type alias Login =
    { email : String, password : Secret }


requireAt : String -> Result String String
requireAt address =
    if String.contains "@" address then
        Ok address

    else
        Err "Enter an email address."


emailField : Form.Field String
emailField =
    Form.text "email"
        |> Form.check requireAt


passwordField : Form.SecretField
passwordField =
    Form.password "password"


loginForm : Form.Form Login
loginForm =
    Form.fields
        { email = Form.field emailField
        , password = Form.secretField passwordField
        }
```

The model keeps the form's state, and the message carries the `Result`:

```ipe ipe:excerpt examples/shapes/web/form-login/src/Main.ipe
type alias Model =
    { form : Form.State
    , notice : String
    }


type Msg
    = SignIn (Result Form.State Login)
    | NoOp
```

`update` handles both outcomes. A refused submit stores the state; an accepted
one clears it:

```ipe ipe:excerpt examples/shapes/web/form-login/src/Main.ipe
        SignIn (Err state) ->
            ( { model | form = state, notice = "Sign in." }, Cmd.none )

        SignIn (Ok login) ->
            ( { model | form = Form.blank, notice = "Hello, " ++ login.email }, Cmd.none )
```

The view names the same form and the same fields:

```ipe ipe:excerpt examples/shapes/web/form-login/src/Main.ipe
view : Model -> Element Msg
view model =
    Ui.column []
        [ Ui.text model.notice
        , Ui.form
            [ Form.onSubmit loginForm SignIn ]
            [ Form.input model.form emailField "Email"
            , Form.secretInput model.form passwordField "Password"
            , Ui.input [ Ui.htmlAttribute "type" "submit" ]
            ]
        ]
```

Run `ipe dev run` in the example's directory and open the address it prints.
Submit an address without `@` and the message from `requireAt` appears under the
email field. Submit a valid address and a password and the page greets the
address. The example checks no credentials: a real app verifies the password
where this one only greets.

## The why

The form follows [parse, don't validate][principles]: `update` never sees raw
strings that someone must remember to check, only the record or the list of
problems. One definition for drawing and checking makes a renamed input that
nothing reads impossible. The separate password type keeps a secret out of the
model, the page and the logs by construction. Everything not declared is
refused, so a hand-made request cannot add a field.

## References

- `ipe doc Ipe.Ui.Form` for every function and rule.
- `ipe doc IPE-N0056` for `Form.fields`; `ipe doc IPE-L0167` for what
  `Ui.onSubmit` can decode.
- [Passwords](passwords.md): hashing and verifying the `Secret` you receive.
- [CRUD web app](web-crud.md): forms handled with `Ui.onSubmit`.
- [Building UIs](ui.md) and [The Elm Architecture](the-elm-architecture.md).

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md
