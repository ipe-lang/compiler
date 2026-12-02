//! JSON text into a [`JsonVal`] or a typed value, through the one reader that
//! refuses an object naming a key twice.
//!
//! `serde_json`'s own readers keep the last of two equal keys (a map, a
//! `serde_json::Value`, a flattened struct), so two readers of the same bytes
//! can disagree on a field. Every runtime JSON parse goes through here instead;
//! the `strict_json_decode` source scan in the `ipe` crate pins that.

use serde::de::{DeserializeOwned, DeserializeSeed};

use crate::json_val::{JsonVal, TreeParse, TreeParseError, TreeRefusal};

/// Why JSON text did not become a value.
#[derive(Debug)]
pub enum JsonTextError {
    /// The tree reader refused: a repeated key or a nest past the backstop.
    Tree {
        /// What it refused.
        refusal: TreeRefusal,
        /// The 1-based line and column the parser had reached, when known.
        at: Option<(usize, usize)>,
    },
    /// The text is not one JSON value.
    Text(SerdeFailure),
    /// The JSON value does not have the target type's shape.
    Shape(SerdeFailure),
}

/// A `serde_json` failure, sealed: it reads out only as
/// [`JsonTextError::render`]'s fixed text, its end-of-input kind, or (through
/// `Debug`) its category — never the input it refused, which a `serde_json`
/// data error quotes in its own `Display` and `Debug`.
pub struct SerdeFailure(serde_json::Error);

impl SerdeFailure {
    /// Whether the text ended before one JSON value was complete.
    #[must_use]
    pub fn is_eof(&self) -> bool {
        self.0.is_eof()
    }
}

impl std::fmt::Debug for SerdeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SerdeFailure")
            .field(&self.0.classify())
            .finish()
    }
}

impl JsonTextError {
    /// The tree refusal, when the tree reader refused.
    #[must_use]
    pub const fn tree_refusal(&self) -> Option<TreeRefusal> {
        match self {
            Self::Tree { refusal, .. } => Some(*refusal),
            Self::Text(_) | Self::Shape(_) => None,
        }
    }

    /// The failure as fixed text plus a position, never the input.
    #[must_use]
    pub fn render(&self) -> String {
        use crate::json::{JsonSource, json_failure_text};
        match self {
            Self::Tree {
                refusal,
                at: Some((line, column)),
            } => format!(
                "json parse: {} at line {line} column {column}",
                refusal.text()
            ),
            Self::Tree { refusal, at: None } => format!("json parse: {}", refusal.text()),
            Self::Text(SerdeFailure(error)) => json_failure_text(error, JsonSource::Text),
            Self::Shape(SerdeFailure(error)) => json_failure_text(error, JsonSource::Value),
        }
    }
}

/// The JSON value `text` holds.
///
/// # Errors
///
/// A [`JsonTextError`] when `text` is not one JSON value or the tree reader
/// refuses it.
pub fn parse_str(text: &str) -> Result<JsonVal, JsonTextError> {
    parse(serde_json::Deserializer::from_str(text))
}

/// The JSON value `bytes` hold.
///
/// # Errors
///
/// As [`parse_str`]; bytes that are not UTF-8 are [`JsonTextError::Text`].
pub fn parse_slice(bytes: &[u8]) -> Result<JsonVal, JsonTextError> {
    parse(serde_json::Deserializer::from_slice(bytes))
}

/// The `T` that `text` holds.
///
/// # Errors
///
/// As [`parse_str`], or [`JsonTextError::Shape`] when the value is not a `T`.
pub fn from_str<T: DeserializeOwned>(text: &str) -> Result<T, JsonTextError> {
    from_tree(&parse_str(text)?)
}

/// The `T` that `bytes` hold.
///
/// # Errors
///
/// As [`from_str`].
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, JsonTextError> {
    from_tree(&parse_slice(bytes)?)
}

fn parse<'de, R: serde_json::de::Read<'de>>(
    mut deserializer: serde_json::Deserializer<R>,
) -> Result<JsonVal, JsonTextError> {
    let parse = TreeParse::new();
    let result = parse
        .seed()
        .deserialize(&mut deserializer)
        .and_then(|value| deserializer.end().map(|()| value));
    parse.settle(result).map_err(|error| match error {
        TreeParseError::Tree { refusal, cause } => JsonTextError::Tree {
            refusal,
            at: cause.map(|cause| (cause.line(), cause.column())),
        },
        TreeParseError::Format(error) => JsonTextError::Text(SerdeFailure(error)),
    })
}

fn from_tree<T: DeserializeOwned>(tree: &JsonVal) -> Result<T, JsonTextError> {
    // A parsed tree is within the backstop, so `to_serde` refuses nothing here;
    // the arm keeps the conversion total.
    let value = tree.to_serde().map_err(|_| JsonTextError::Tree {
        refusal: TreeRefusal::NestingBackstop,
        at: None,
    })?;
    serde_json::from_value(value).map_err(|error| JsonTextError::Shape(SerdeFailure(error)))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn repeated_key_is_refused_with_its_position() {
        let error = parse_str("{\"a\":1,\n\"a\":2}").err();
        assert!(matches!(
            error,
            Some(JsonTextError::Tree {
                refusal: TreeRefusal::DuplicateKey,
                at: Some((2, _)),
            })
        ));
    }

    #[test]
    fn repeated_key_is_refused_into_a_lenient_target() {
        // `serde_json::Value` and `HashMap` keep the last key when parsed alone.
        let value = from_str::<serde_json::Value>("{\"a\":1,\"a\":2}");
        assert!(value.is_err_and(|e| e.tree_refusal() == Some(TreeRefusal::DuplicateKey)));
        let map =
            from_slice::<std::collections::HashMap<String, i64>>(b"{\"k\":{},\"a\":1,\"a\":2}");
        assert!(map.is_err());
        let nested = from_str::<serde_json::Value>("[{\"x\":{\"b\":1,\"b\":1}}]");
        assert!(nested.is_err_and(|e| e.tree_refusal() == Some(TreeRefusal::DuplicateKey)));
    }

    #[test]
    fn refusal_text_never_echoes_the_key() {
        let rendered = parse_str("{\"sekrit\":1,\"sekrit\":2}")
            .err()
            .map(|e| e.render());
        assert_eq!(
            rendered.as_deref(),
            Some("json parse: duplicate object key at line 1 column 23")
        );
    }

    #[test]
    fn trailing_text_is_refused() {
        assert!(matches!(parse_str("{} {}"), Err(JsonTextError::Text(_))));
        assert!(matches!(parse_slice(b"\xff"), Err(JsonTextError::Text(_))));
    }

    #[test]
    fn distinct_keys_and_shapes_decode() {
        let value = from_str::<std::collections::BTreeMap<String, i64>>("{\"a\":1,\"b\":2}");
        assert_eq!(value.ok().map(|m| m.len()), Some(2));
        let shape = from_str::<Vec<i64>>("{\"a\":1}");
        assert!(matches!(shape, Err(JsonTextError::Shape(_))));
    }

    /// A `serde_json` data error quotes the value it refused; neither the
    /// error's `Debug` nor its rendered text may carry it.
    #[test]
    fn a_shape_failure_never_echoes_the_refused_value() {
        let error = from_str::<Vec<i64>>("[\"SENTINEL-SECRET\"]").err();
        assert!(matches!(error, Some(JsonTextError::Shape(_))), "{error:?}");
        let debug = format!("{error:?}");
        let rendered = error.map(|e| e.render()).unwrap_or_default();
        assert!(!debug.contains("SENTINEL"), "{debug}");
        assert!(!rendered.contains("SENTINEL"), "{rendered}");
    }
}
