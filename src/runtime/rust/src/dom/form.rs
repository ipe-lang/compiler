//! Form-data decoding for `Event::OnForm`.
//!
//! The browser posts a form submit as a `{name: value, …}` object; the event
//! handler turns it into a `FormData` (`HashMap<String, String>`). `decode_form`
//! narrows that into the typed Ipê record `T` the `onSubmit` handler expects.
//!
//! The decoder reads HTML form semantics, not a generic string map:
//!
//! * a `Bool` field is a checkbox: present with `"on"` (the value a checkbox
//!   with no `value` attribute posts) or `"true"` is `True`, `"false"` is
//!   `False`, and absent is `False` (an unchecked box posts nothing);
//! * a `Maybe` field is an optional input: absent or empty is `Nothing`, any
//!   other value is `Just` of that value parsed as the inner type;
//! * a field of a custom type whose constructors carry no payload (a
//!   `<select>`) reads its value as a constructor name, and any other name
//!   refuses the form;
//! * every other field is required: absent refuses the whole form, so no value
//!   is ever invented for it, and the refusal names the field.
//!
//! The compiler admits only form records whose fields this decoder can build
//! (`String`, `Int`, `Float`, `Bool`, `Char`, a payload-free custom type, or a
//! `Maybe` of one; IPE-L0167),
//! so these rules are the whole contract.

use serde::de::{DeserializeSeed, Deserializer, IntoDeserializer, MapAccess, Visitor};

use crate::html::FormData;

/// Why a browser `FormData` payload did not decode into the target record.
///
/// No variant holds a submitted value: a form value can be a password, so the
/// serde message that would quote it is dropped where it is raised
/// ([`serde::de::Error::custom`]) and no match arm can render it into a log
/// line or a message. A field name is program text, never input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormDecodeError {
    /// The form has no value for this required field of the record.
    Missing(&'static str),
    /// A value does not parse as its field's type (a non-numeric `Int`, a
    /// checkbox value other than `on`/`true`/`false`), or the target is not a
    /// form record.
    Decode,
}

/// A foreign error is not `Copy`, so this stops the build if a variant wraps
/// one again.
const _: () = {
    const fn holds_no_foreign_error<T: Copy>() {}
    holds_no_foreign_error::<FormDecodeError>();
};

/// A fixed phrase per variant; `Missing` names the field, never a value.
impl core::fmt::Display for FormDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Missing(field) => write!(f, "form has no `{field}` field"),
            Self::Decode => f.write_str("form does not fit the record"),
        }
    }
}

impl std::error::Error for FormDecodeError {}

impl serde::de::Error for FormDecodeError {
    fn custom<T: core::fmt::Display>(_message: T) -> Self {
        Self::Decode
    }

    fn missing_field(field: &'static str) -> Self {
        Self::Missing(field)
    }
}

/// Decode a browser `FormData` payload into a typed Ipê record `T`.
///
/// Fields are matched by their Ipê name (the HTML `name=` attribute); a name
/// the record does not declare (a submit button's own name) is ignored. See
/// the module docs for the per-type rules.
///
/// # Errors
///
/// [`FormDecodeError::Missing`] when a required field is absent;
/// [`FormDecodeError::Decode`] when a value does not parse as its field's type.
/// Either way the `OnForm` closure dispatches no Msg.
pub fn decode_form<T: serde::de::DeserializeOwned>(fd: FormData) -> Result<T, FormDecodeError> {
    T::deserialize(Form(fd))
}

/// `decode_form` + a warn on failure. The `OnForm` closure is synchronous and
/// returns `Option<M>`, so a decode failure must surface here (not via the
/// async logger) — it logs a `[ipe.live]` warn line naming the missing field
/// when one is (the emitter scrubs control characters) and returns `None` so
/// the live loop dispatches no Msg. The codegen-emitted `onSubmit` closure
/// calls this.
#[must_use]
pub fn decode_form_or_warn<T: serde::de::DeserializeOwned>(fd: FormData) -> Option<T> {
    match decode_form::<T>(fd) {
        Ok(t) => Some(t),
        Err(e) => {
            crate::system::emit_runtime_log(
                "live",
                &format!("form decode failed, dispatching no Msg: {e}"),
            );
            None
        }
    }
}

/// The whole submitted form: a record (by its declared fields), the unit
/// handler argument, or an open `Json` value (every pair, sorted by name so
/// the result does not depend on the map's iteration order).
struct Form(FormData);

impl<'de> Deserializer<'de> for Form {
    type Error = FormDecodeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
        let mut pairs: Vec<(String, String)> = self.0.into_iter().collect();
        pairs.sort_unstable();
        visitor.visit_map(Pairs {
            pairs: pairs.into_iter(),
            value: None,
        })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, FormDecodeError> {
        visitor.visit_map(Fields {
            form: self.0,
            fields: fields.iter(),
            current: None,
        })
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, FormDecodeError> {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option newtype_struct seq tuple tuple_struct map enum
        identifier ignored_any
    }
}

/// A record's fields, in declaration order. Every declared field is offered
/// as a key, present or not, so absence is decided by the field's own type
/// ([`Field`]) rather than by serde's missing-field fallback.
struct Fields {
    form: FormData,
    fields: core::slice::Iter<'static, &'static str>,
    current: Option<&'static str>,
}

impl<'de> MapAccess<'de> for Fields {
    type Error = FormDecodeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, FormDecodeError> {
        let Some(&name) = self.fields.next() else {
            return Ok(None);
        };
        self.current = Some(name);
        seed.deserialize(name.into_deserializer()).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, FormDecodeError> {
        let name = self.current.take().ok_or(FormDecodeError::Decode)?;
        seed.deserialize(Field {
            name,
            value: self.form.remove(name),
        })
    }
}

/// Every submitted pair, for an open `Json` target.
struct Pairs {
    pairs: std::vec::IntoIter<(String, String)>,
    value: Option<String>,
}

impl<'de> MapAccess<'de> for Pairs {
    type Error = FormDecodeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, FormDecodeError> {
        let Some((name, value)) = self.pairs.next() else {
            return Ok(None);
        };
        self.value = Some(value);
        seed.deserialize(name.into_deserializer()).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, FormDecodeError> {
        let value = self.value.take().ok_or(FormDecodeError::Decode)?;
        seed.deserialize(Text(value))
    }
}

/// One declared field of the record and its submitted value, if any.
struct Field {
    name: &'static str,
    value: Option<String>,
}

impl Field {
    /// The value of a required field; absent refuses the form.
    fn required(self) -> Result<Text, FormDecodeError> {
        self.value
            .map(Text)
            .ok_or(FormDecodeError::Missing(self.name))
    }

    /// An optional field: absent or empty is `Nothing`, anything else `Just`.
    fn optional<'de, V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
        match self.value.filter(|value| !value.is_empty()) {
            None => visitor.visit_none(),
            Some(value) => visitor.visit_some(Text(value)),
        }
    }
}

/// Forward each listed method to the required field's [`Text`].
macro_rules! required_field {
    ($($method:ident)*) => {
        $(fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
            Deserializer::$method(self.required()?, visitor)
        })*
    };
}

impl<'de> Deserializer<'de> for Field {
    type Error = FormDecodeError;

    // `IpeMaybe` deserializes through `deserialize_any`, so `any` is the
    // optional-field path: a `Maybe` field's value reaches the inner type
    // directly, never `IpeMaybe`'s bare-string reading, so a submitted
    // `"Nothing"` stays `Just "Nothing"` and `"42"` reaches a `Maybe Int`.
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
        self.optional(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
        self.optional(visitor)
    }

    // A checkbox: unchecked posts nothing, so absence is `False`.
    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
        match self.value {
            None => visitor.visit_bool(false),
            Some(value) => Text(value).deserialize_bool(visitor),
        }
    }

    required_field! {
        deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64 deserialize_i128
        deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64 deserialize_u128
        deserialize_f32 deserialize_f64 deserialize_char deserialize_str deserialize_string
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, FormDecodeError> {
        self.required()?.deserialize_enum(name, variants, visitor)
    }

    serde::forward_to_deserialize_any! {
        bytes byte_buf unit unit_struct newtype_struct seq tuple tuple_struct map
        struct identifier ignored_any
    }
}

/// One submitted value, parsed as the type that asks for it.
struct Text(String);

/// Parse the value into each listed numeric type; a value that does not parse
/// refuses the form without echoing it.
macro_rules! parse_text {
    ($($method:ident => $ty:ty, $visit:ident;)*) => {
        $(fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
            let parsed: $ty = self.0.parse().map_err(|_| FormDecodeError::Decode)?;
            Visitor::$visit(visitor, parsed)
        })*
    };
}

impl<'de> Deserializer<'de> for Text {
    type Error = FormDecodeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
        visitor.visit_string(self.0)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
        match self.0.as_str() {
            "on" | "true" => visitor.visit_bool(true),
            "false" => visitor.visit_bool(false),
            _ => Err(FormDecodeError::Decode),
        }
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
        let mut chars = self.0.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => visitor.visit_char(c),
            _ => Err(FormDecodeError::Decode),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, FormDecodeError> {
        visitor.visit_some(self)
    }

    // A payload-free constructor, named by the value; an unknown name or a
    // constructor with a payload refuses the form.
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, FormDecodeError> {
        visitor.visit_enum(serde::de::value::StringDeserializer::<FormDecodeError>::new(self.0))
    }

    parse_text! {
        deserialize_i8 => i8, visit_i8;
        deserialize_i16 => i16, visit_i16;
        deserialize_i32 => i32, visit_i32;
        deserialize_i64 => i64, visit_i64;
        deserialize_i128 => i128, visit_i128;
        deserialize_u8 => u8, visit_u8;
        deserialize_u16 => u16, visit_u16;
        deserialize_u32 => u32, visit_u32;
        deserialize_u64 => u64, visit_u64;
        deserialize_u128 => u128, visit_u128;
        deserialize_f32 => f32, visit_f32;
        deserialize_f64 => f64, visit_f64;
    }

    serde::forward_to_deserialize_any! {
        str string bytes byte_buf unit unit_struct newtype_struct seq tuple
        tuple_struct map struct identifier ignored_any
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;
    use crate::core::IpeMaybe;

    // Every form-target struct below mirrors the emitted record exactly: a
    // plain `serde::Deserialize` derive, no `Default`, no `#[serde(default)]`.

    fn form(pairs: &[(&str, &str)]) -> FormData {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[derive(serde::Deserialize, PartialEq, Debug)]
    struct Creds {
        email: String,
        password: String,
    }

    #[test]
    fn decode_form_or_warn_some_and_none() {
        let r: Option<Creds> = decode_form_or_warn(form(&[("email", "a@b.c"), ("password", "pw")]));
        assert_eq!(
            r,
            Some(Creds {
                email: "a@b.c".into(),
                password: "pw".into()
            })
        );
        let r2: Option<Creds> = decode_form_or_warn(form(&[("email", "a@b.c")]));
        assert_eq!(r2, None);
    }

    #[derive(serde::Deserialize, PartialEq, Debug)]
    struct Signup {
        name: String,
        agree: bool,
    }

    /// A checkbox with no `value` attribute posts `"on"` when checked.
    #[test]
    fn a_checked_checkbox_decodes_to_true() {
        let r: Result<Signup, FormDecodeError> =
            decode_form(form(&[("name", "ana"), ("agree", "on")]));
        assert_eq!(
            r,
            Ok(Signup {
                name: "ana".into(),
                agree: true
            })
        );
    }

    /// An unchecked checkbox posts nothing; the submit still dispatches.
    #[test]
    fn an_unchecked_checkbox_decodes_to_false() {
        let r: Result<Signup, FormDecodeError> = decode_form(form(&[("name", "ana")]));
        assert_eq!(
            r,
            Ok(Signup {
                name: "ana".into(),
                agree: false
            })
        );
    }

    #[test]
    fn a_bool_field_reads_true_and_false_and_refuses_anything_else() {
        let yes: Result<Signup, FormDecodeError> =
            decode_form(form(&[("name", "a"), ("agree", "true")]));
        assert!(matches!(yes, Ok(Signup { agree: true, .. })), "{yes:?}");
        let no: Result<Signup, FormDecodeError> =
            decode_form(form(&[("name", "a"), ("agree", "false")]));
        assert!(matches!(no, Ok(Signup { agree: false, .. })), "{no:?}");
        let odd: Result<Signup, FormDecodeError> =
            decode_form(form(&[("name", "a"), ("agree", "yes")]));
        assert_eq!(odd, Err(FormDecodeError::Decode));
    }

    /// A required field the form lacks refuses the form and names the field:
    /// no value is invented for it.
    #[test]
    fn a_missing_required_field_is_refused_by_name() {
        let r: Result<Creds, FormDecodeError> = decode_form(form(&[("email", "a@b.c")]));
        assert_eq!(r, Err(FormDecodeError::Missing("password")));
        assert_eq!(
            r.err().map(|e| e.to_string()),
            Some("form has no `password` field".to_owned())
        );
        let unknown_only: Result<Signup, FormDecodeError> =
            decode_form(form(&[("ace-mirror", "1+1")]));
        assert_eq!(unknown_only, Err(FormDecodeError::Missing("name")));
    }

    /// A name the record does not declare (a submit button's own name) is
    /// ignored.
    #[test]
    fn an_undeclared_name_is_ignored() {
        let r: Result<Creds, FormDecodeError> = decode_form(form(&[
            ("email", "a@b.c"),
            ("password", "pw"),
            ("submit", "Sign in"),
        ]));
        assert!(r.is_ok(), "{r:?}");
    }

    #[derive(serde::Deserialize, PartialEq, Debug)]
    struct Order {
        item: String,
        qty: i64,
        express: bool,
        price: f64,
        grade: char,
    }

    #[test]
    fn decode_form_coerces_numeric_bool_and_char_fields() {
        let r: Result<Order, FormDecodeError> = decode_form(form(&[
            ("item", "widget"),
            ("qty", "42"),
            ("express", "on"),
            ("price", "9.99"),
            ("grade", "A"),
        ]));
        assert_eq!(
            r,
            Ok(Order {
                item: "widget".into(),
                qty: 42,
                express: true,
                price: 9.99,
                grade: 'A',
            })
        );
    }

    #[test]
    fn a_malformed_number_or_char_is_refused() {
        let base = [
            ("item", "w"),
            ("express", "on"),
            ("price", "1"),
            ("grade", "A"),
        ];
        let mut bad_qty = form(&base);
        bad_qty.insert("qty".to_owned(), "abc".to_owned());
        let r: Result<Order, FormDecodeError> = decode_form(bad_qty);
        assert_eq!(r, Err(FormDecodeError::Decode));
        // A blank required number is a value that does not parse, not a zero.
        let mut blank_qty = form(&base);
        blank_qty.insert("qty".to_owned(), String::new());
        let r2: Result<Order, FormDecodeError> = decode_form(blank_qty);
        assert_eq!(r2, Err(FormDecodeError::Decode));
        let mut long_grade = form(&base);
        long_grade.insert("qty".to_owned(), "1".to_owned());
        long_grade.insert("grade".to_owned(), "AB".to_owned());
        let r3: Result<Order, FormDecodeError> = decode_form(long_grade);
        assert_eq!(r3, Err(FormDecodeError::Decode));
    }

    #[derive(serde::Deserialize, PartialEq, Debug)]
    struct Profile {
        email: String,
        note: IpeMaybe<String>,
        age: IpeMaybe<i64>,
    }

    #[test]
    fn an_absent_or_empty_optional_field_is_nothing() {
        let absent: Result<Profile, FormDecodeError> = decode_form(form(&[("email", "a@b.c")]));
        assert_eq!(
            absent,
            Ok(Profile {
                email: "a@b.c".into(),
                note: IpeMaybe::Nothing,
                age: IpeMaybe::Nothing,
            })
        );
        let empty: Result<Profile, FormDecodeError> =
            decode_form(form(&[("email", "a@b.c"), ("note", ""), ("age", "")]));
        assert_eq!(
            empty,
            Ok(Profile {
                email: "a@b.c".into(),
                note: IpeMaybe::Nothing,
                age: IpeMaybe::Nothing,
            })
        );
    }

    /// A present optional value is `Just` of the value parsed as the inner
    /// type: a `Maybe Int` takes `"42"`, and the text `"Nothing"` is a string
    /// like any other.
    #[test]
    fn a_present_optional_field_is_just_its_typed_value() {
        let r: Result<Profile, FormDecodeError> = decode_form(form(&[
            ("email", "a@b.c"),
            ("note", "Nothing"),
            ("age", "42"),
        ]));
        assert_eq!(
            r,
            Ok(Profile {
                email: "a@b.c".into(),
                note: IpeMaybe::Just("Nothing".to_owned()),
                age: IpeMaybe::Just(42),
            })
        );
        let bad: Result<Profile, FormDecodeError> =
            decode_form(form(&[("email", "a"), ("age", "x")]));
        assert_eq!(bad, Err(FormDecodeError::Decode));
    }

    // A payload-free custom type, as emitted (plain derive, Ipê ctor names).
    #[derive(serde::Deserialize, PartialEq, Debug)]
    enum Tier {
        Free,
        Pro,
    }

    #[derive(serde::Deserialize, PartialEq, Debug)]
    struct Subscription {
        email: String,
        tier: Tier,
        backup: IpeMaybe<Tier>,
    }

    /// A `<select>` bound to a payload-free custom type reads its value as a
    /// constructor name; an unknown name refuses the form, an absent one is
    /// refused by name, and a `Maybe` of the type is `Nothing` when empty.
    #[test]
    fn a_select_decodes_to_a_payload_free_custom_type() {
        let r: Result<Subscription, FormDecodeError> = decode_form(form(&[
            ("email", "a@b.c"),
            ("tier", "Pro"),
            ("backup", "Free"),
        ]));
        assert_eq!(
            r,
            Ok(Subscription {
                email: "a@b.c".into(),
                tier: Tier::Pro,
                backup: IpeMaybe::Just(Tier::Free),
            })
        );
        let empty: Result<Subscription, FormDecodeError> = decode_form(form(&[
            ("email", "a@b.c"),
            ("tier", "Free"),
            ("backup", ""),
        ]));
        assert_eq!(
            empty,
            Ok(Subscription {
                email: "a@b.c".into(),
                tier: Tier::Free,
                backup: IpeMaybe::Nothing,
            })
        );
        let unknown: Result<Subscription, FormDecodeError> =
            decode_form(form(&[("email", "a@b.c"), ("tier", "Gold")]));
        assert_eq!(unknown, Err(FormDecodeError::Decode));
        let missing: Result<Subscription, FormDecodeError> =
            decode_form(form(&[("email", "a@b.c")]));
        assert_eq!(missing, Err(FormDecodeError::Missing("tier")));
    }

    #[derive(serde::Deserialize, PartialEq, Debug)]
    struct RunPayload {
        code: String,
        count: i64,
    }

    #[test]
    fn a_refused_form_value_is_not_echoed() {
        const SENTINEL: &str = "SENTINEL-form-value";
        let r: Result<RunPayload, FormDecodeError> =
            decode_form(form(&[("code", "ok"), ("count", SENTINEL)]));
        assert!(
            matches!(&r, Err(e @ FormDecodeError::Decode) if e.to_string() == "form does not fit the record"),
            "{r:?}"
        );
        assert!(
            matches!(&r, Err(e) if !format!("{e:?}").contains(SENTINEL)),
            "{r:?}"
        );
        let r2: Result<Signup, FormDecodeError> =
            decode_form(form(&[("name", "a"), ("agree", SENTINEL)]));
        assert!(
            matches!(&r2, Err(e) if !e.to_string().contains(SENTINEL)),
            "{r2:?}"
        );
    }

    /// The unit handler argument takes any form.
    #[test]
    fn a_unit_target_accepts_any_form() {
        let r: Result<(), FormDecodeError> = decode_form(form(&[("anything", "x")]));
        assert_eq!(r, Ok(()));
    }

    /// An open `Json` target (a wildcard handler argument) takes every pair as
    /// a string, whatever the map's iteration order.
    #[test]
    fn an_open_json_target_takes_every_pair() {
        use crate::json::JsonVal;
        let r: Result<JsonVal, FormDecodeError> = decode_form(form(&[("b", "2"), ("a", "1")]));
        let pairs: Option<Vec<(String, JsonVal)>> = match &r {
            Ok(JsonVal::Object(map)) => {
                Some(map.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            }
            _ => None,
        };
        assert_eq!(
            pairs,
            Some(vec![
                ("a".to_owned(), JsonVal::String("1".to_owned())),
                ("b".to_owned(), JsonVal::String("2".to_owned())),
            ])
        );
    }

    #[test]
    fn ipe_maybe_default_is_nothing() {
        // The manual `Default` impl yields `Nothing`, and it is UNBOUNDED in
        // `T` — a `IpeMaybe<NonDefault>` field still has a default.
        struct NonDefault;
        assert!(IpeMaybe::<String>::default().is_nothing());
        let _unbounded: IpeMaybe<NonDefault> = IpeMaybe::default();
    }

    // Session-store round-trip: serialize IpeMaybe → JSON → deserialize must
    // preserve the value. This guards the custom `IpeMaybe` Deserialize.
    #[test]
    fn ipe_maybe_session_store_round_trip() {
        let just_val: IpeMaybe<String> = IpeMaybe::Just("stored".to_string());
        let nothing_val: IpeMaybe<String> = IpeMaybe::Nothing;

        let just_json = serde_json::to_string(&just_val).expect("serialize Just");
        let nothing_json = serde_json::to_string(&nothing_val).expect("serialize Nothing");

        let just_rt: IpeMaybe<String> =
            serde_json::from_str(&just_json).expect("deserialize Just round-trip");
        let nothing_rt: IpeMaybe<String> =
            serde_json::from_str(&nothing_json).expect("deserialize Nothing round-trip");

        assert_eq!(just_rt, IpeMaybe::Just("stored".to_string()));
        assert_eq!(nothing_rt, IpeMaybe::Nothing);
    }
}
