# A web form over a database table

A page that creates, lists, edits and deletes records: a `Web` app for the
interface and `Ipe.Db.Store` for the table, in one `Main.ipe` with no SQL.

## The mental model

Four ideas.

- **The record is the table.** `Codec.auto` derives a codec from a record value,
  and `Store.fromCodec` derives the columns from that codec. `primaryKey` names
  the key, `serial` lets the database number new rows, and the draft must then
  be classified: `public` (anyone who reaches the app) or `secured` (guarded by
  a policy). An unclassified draft cannot be queried.
- **Database calls are tasks.** `update` performs nothing. It returns a `Cmd`
  that runs the task, and the result comes back as a `Msg`. After every write the
  app asks for the list again, so the page shows what the table holds.
- **Form text is untrusted.** Submitting the form sends a record whose fields are
  the inputs' `Ui.name`s. One function turns that record into a `Contact` or into
  a message for the user; nothing else builds a row from form text.
- **The table exists before the first request.** `main` creates it, then starts
  the server that mounts the app.

## A worked example: a contact list

The complete program is
[`examples/shapes/web/contacts-crud`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/web/contacts-crud/src/Main.ipe).
Create a web project:

```sh
ipe init contacts web
cd contacts
```

Replace everything in `src/Main.ipe` with the blocks below, in order. Then run
it:

```sh
ipe dev run
```

Open <http://localhost:8000>. The server listens on this machine only.

The first use of the database prints a warning: with no `DATABASE_URL` and no
`Db.url` setting, the rows go to `ipe.db` in the current directory. To choose the
file yourself:

```sh
DATABASE_URL='sqlite://contacts.db?mode=rwc' ipe dev run
```

### Imports

```ipe ipe:excerpt examples/shapes/web/contacts-crud/src/Main.ipe
module Main exposing (main)

-- | contacts-crud — a web form that creates, lists, edits and deletes the rows
-- of a typed `Ipe.Db.Store` table. The worked example of the web CRUD guide.

import Ipe.Codec as Codec exposing (Codec)
import Ipe.Db as Db exposing (Db)
import Ipe.Db.Store as Store exposing (Store)
import Ipe.Error as Error exposing (Error)
import Ipe.List as List
import Ipe.Log as Log
import Ipe.Maybe as Maybe
import Ipe.Result as Result exposing (Result(..))
import Ipe.Server.Http as Server
import Ipe.String as String
import Ipe.Task as Task exposing (Task)
import Ipe.Tea.Web as Web
import Ipe.Tea.Web.Cmd as Cmd
import Ipe.Tea.Web.Sub as Sub
import Ipe.Ui as Ui
import Ipe.Ui.Input as Input
```

### The table

`Store.fromCodec` checks the table name and every field name as SQL identifiers,
so it returns a `Result`.

```ipe ipe:excerpt examples/shapes/web/contacts-crud/src/Main.ipe
-- One row of the table. The field names are the column names.
type alias Contact =
    { id : Int
    , name : String
    , email : String
    }


blankContact : Contact
blankContact =
    { id = 0, name = "", email = "" }


contactCodec : Codec Contact
contactCodec =
    Codec.auto blankContact


-- The table. `serial` lets the database number new rows; `public` lets everyone
-- who can reach the app read and write them.
contacts : Result Error (Store Contact)
contacts =
    case Store.fromCodec "contacts" contactCodec of
        Err error ->
            Err error

        Ok draft ->
            draft
                |> Store.primaryKey .id
                |> Store.serial .id
                |> Store.public
                |> Ok
```

### Create, read, update, delete

`insert` returns the new row's id and leaves the `serial` column to the
database. `update` and `delete` find the row by primary key and return how many
rows they touched. Every value reaches the database as a bound parameter.

```ipe ipe:excerpt examples/shapes/web/contacts-crud/src/Main.ipe
-- ── Database operations ────────────────────────────────────────────

-- Each operation builds the table value, then connects. `Db.connect` reuses one
-- connection pool, so calling it per operation is cheap.
listContacts : Task Error (List Contact)
listContacts =
    do
        store <- Task.fromResult contacts
        db <- Db.connect ()
        Store.query store
            |> Store.orderAsc "name"
            |> Store.toList db


-- A new contact is inserted; an edited one is updated by its `id`.
saveContact : Maybe Int -> Contact -> Task Error Int
saveContact editing contact =
    do
        store <- Task.fromResult contacts
        db <- Db.connect ()
        case editing of
            Nothing ->
                Store.insert db store contact

            Just _ ->
                Store.update db store contact


deleteContact : Int -> Task Error Int
deleteContact contactId =
    do
        store <- Task.fromResult contacts
        db <- Db.connect ()
        Store.delete db store (SqlInt contactId)
```

### The state and the events

`editing` is what separates adding from editing: `Nothing` inserts, `Just id`
updates that row. `ContactForm` is the shape the form submits.

```ipe ipe:excerpt examples/shapes/web/contacts-crud/src/Main.ipe
-- ── Model ──────────────────────────────────────────────────────────

-- What the browser submits: one field per named input.
type alias ContactForm =
    { name : String
    , email : String
    }


emptyForm : ContactForm
emptyForm =
    { name = "", email = "" }


type alias Model =
    { rows : List Contact
    , form : ContactForm
    , editing : Maybe Int
    , problem : String
    }


type Msg
    = Loaded (Result Error (List Contact))
    | NameChanged String
    | EmailChanged String
    | Submitted ContactForm
    | Saved (Result Error Int)
    | Edit Contact
    | Cancel
    | Delete Int
    | Deleted Int (Result Error Int)
    | Ignored
```

### Parsing the form

```ipe ipe:excerpt examples/shapes/web/contacts-crud/src/Main.ipe
-- The one place form text becomes a `Contact`. The browser's own checks can be
-- bypassed, so the server checks again here.
parseContact : Int -> ContactForm -> Result String Contact
parseContact contactId form =
    let
        name =
            String.trim form.name

        email =
            String.trim form.email
    in
    if String.isEmpty name then
        Err "Enter a name."

    else if not (String.contains "@" email) then
        Err "Enter an email address."

    else
        Ok { id = contactId, name = name, email = email }
```

### Update

A `Saved (Ok 0)` means the update matched no row: someone deleted the contact
while it was being edited.

```ipe ipe:excerpt examples/shapes/web/contacts-crud/src/Main.ipe
-- ── Update ─────────────────────────────────────────────────────────


reload : Cmd.Cmd Msg
reload =
    Cmd.perform listContacts Loaded


init : WebReq -> ( Model, Cmd.Cmd Msg )
init _req =
    ( { rows = [], form = emptyForm, editing = Nothing, problem = "" }
    , reload
    )


-- The page shows a fixed sentence; the error itself goes to the server log.
failed : String -> Error -> Model -> ( Model, Cmd.Cmd Msg )
failed problem error model =
    ( { model | problem = problem }
    , Cmd.perform (Log.error (Error.toString error)) (\_ -> Ignored)
    )


update : Msg -> Model -> ( Model, Cmd.Cmd Msg )
update msg model =
    case msg of
        Loaded (Ok rows) ->
            ( { model | rows = rows }, Cmd.none )

        Loaded (Err error) ->
            failed "The list could not be loaded." error model

        NameChanged name ->
            let
                form =
                    model.form
            in
            ( { model | form = { form | name = name } }, Cmd.none )

        EmailChanged email ->
            let
                form =
                    model.form
            in
            ( { model | form = { form | email = email } }, Cmd.none )

        Submitted form ->
            case parseContact (Maybe.withDefault 0 model.editing) form of
                Err problem ->
                    ( { model | form = form, problem = problem }, Cmd.none )

                Ok contact ->
                    ( { model | form = form, problem = "" }
                    , Cmd.perform (saveContact model.editing contact) Saved
                    )

        Saved (Ok 0) ->
            ( { model | editing = Nothing, problem = "That contact no longer exists." }
            , reload
            )

        Saved (Ok _) ->
            ( { model | form = emptyForm, editing = Nothing, problem = "" }, reload )

        Saved (Err error) ->
            failed "The contact was not saved." error model

        Edit contact ->
            ( { model
                | form = { name = contact.name, email = contact.email }
                , editing = Just contact.id
                , problem = ""
              }
            , Cmd.none
            )

        Cancel ->
            ( { model | form = emptyForm, editing = Nothing, problem = "" }, Cmd.none )

        Delete contactId ->
            ( model, Cmd.perform (deleteContact contactId) (Deleted contactId) )

        Deleted contactId (Ok _) ->
            if model.editing == Just contactId then
                ( { model | form = emptyForm, editing = Nothing, problem = "" }, reload )

            else
                ( { model | problem = "" }, reload )

        Deleted _ (Err error) ->
            failed "The contact was not deleted." error model

        Ignored ->
            ( model, Cmd.none )


subscriptions : Model -> Sub.Sub Msg
subscriptions _model =
    Sub.none
```

### View

`Ui.form` with `Ui.onSubmit Submitted` collects the named inputs into the
`ContactForm` record. The form holds one submit control, so the Enter key works.
Every `Ui.button` inside a form submits it too, which is why Cancel sits outside.

```ipe ipe:excerpt examples/shapes/web/contacts-crud/src/Main.ipe
-- ── View ───────────────────────────────────────────────────────────


formView : Model -> Element Msg
formView model =
    Ui.form
        [ Ui.onSubmit Submitted ]
        [ Ui.column
            [ Ui.spacing 8 ]
            [ Input.text
                [ Ui.name "name" ]
                { label = Input.labelAbove [] (Ui.text "Name")
                , text = model.form.name
                , onChange = NameChanged
                , placeholder = Nothing
                }
            , Input.email
                [ Ui.name "email" ]
                { label = Input.labelAbove [] (Ui.text "Email")
                , text = model.form.email
                , onChange = EmailChanged
                , placeholder = Nothing
                }
            , Ui.input
                [ Ui.htmlAttribute "type" "submit"
                , Ui.htmlAttribute "value"
                    (if model.editing == Nothing then
                        "Add"

                     else
                        "Save"
                    )
                ]
            ]
        ]


-- Kept outside the form: a button inside a form also submits it.
cancelView : Maybe Int -> Element Msg
cancelView editing =
    if editing == Nothing then
        Ui.none

    else
        Ui.button [] { onPress = Just Cancel, label = Ui.text "Cancel" }


contactRow : Contact -> Element Msg
contactRow contact =
    Ui.row
        [ Ui.spacing 12 ]
        [ Ui.text contact.name
        , Ui.text contact.email
        , Ui.button
            [ Ui.ariaLabel ("Edit " ++ contact.name) ]
            { onPress = Just (Edit contact), label = Ui.text "Edit" }
        , Ui.button
            [ Ui.ariaLabel ("Delete " ++ contact.name) ]
            { onPress = Just (Delete contact.id), label = Ui.text "Delete" }
        ]


view : Model -> Element Msg
view model =
    Ui.column
        [ Ui.spacing 16, Ui.padding 24 ]
        [ Ui.el [ Ui.describe (Ui.descHeading 1) ] (Ui.text "Contacts")
        , Ui.el [ Ui.ariaLive Ui.LivePolite ] (Ui.text model.problem)
        , formView model
        , cancelView model.editing
        , Ui.column [ Ui.spacing 8 ] (List.map contactRow model.rows)
        ]
```

### Program

```ipe ipe:excerpt examples/shapes/web/contacts-crud/src/Main.ipe
-- ── Program ────────────────────────────────────────────────────────


app : Web.WebApp
app =
    Web.embed
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        , routes = []
        , notFound = Ignored
        }


-- The table is created once, before the first request is accepted.
main : Task Error ()
main =
    do
        store <- Task.fromResult contacts
        db <- Db.connect ()
        _ <- Store.create db store
        Server.listen 8000 [ Server.mountApp "/" app ]
```

## Before you build on it

- **The page is open to whoever reaches it.** With `Store.public`, every visitor
  can read, change and delete every row. Per-user rows need a `secured` store and
  a signed-in `Principal`; a served `Web` app receives no `Principal`, so secured
  rows are reached through authenticated server routes (see [Store](db-store.md)).
  Do not expose this app to a network as it stands.
- **Changing `Contact` needs a migration.** `Store.create` creates the table once
  and records the statement it ran. After you add or change a field, startup
  fails with a checksum mismatch. While trying things out, delete the database
  file; for data you keep, ship the change as a new `Db.migrate` entry.
- **A focused field keeps its text.** The server never overwrites the field the
  cursor is in, so after submitting with Enter that field is not cleared. Pressing
  the Add button clears both.
- **Other open tabs do not refresh.** A tab reloads the list after its own writes
  only. [Pub/sub](pubsub.md) broadcasts changes between sessions.

## The why

The columns, the row decoder and the row encoder come from one codec, so they
cannot drift apart: a [single source of truth][principles]. A store has to be
declared `public` or `secured` before any read or write accepts it, so open
access is a line someone wrote, not a default. Form text is [parsed once][principles]
into a `Contact`, on the server, whatever the browser checked. A failed database
call shows a fixed sentence and sends the detail to the server log, so the page
leaks nothing about the database.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md

## References

- **Per-symbol reference:** `ipe doc Ipe.Db.Store` (tables, queries, writes),
  `ipe doc Ipe.Db` (connections and migrations), `ipe doc Ipe.Codec`,
  `ipe doc Ipe.Tea.Web`, `ipe doc Ipe.Ui` and `ipe doc Ipe.Ui.Input`.
- **Sibling guides:** [Store](db-store.md) (secured stores and queries),
  [Database codecs](db-codec.md), [Connection descriptors](dsn.md),
  [The Elm Architecture](the-elm-architecture.md), [Interface elements](ui.md).
- **Idioms:** [`do` notation](../idioms/do-notation.md),
  [The Elm Architecture](../idioms/tea.md),
  [Parse, don't validate](../idioms/parse-dont-validate.md).
