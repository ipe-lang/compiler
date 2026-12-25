//! Node keep: which live node a children swap keeps in place of the parsed one.
//!
//! A `Patch.html` swap replaces an element's children with freshly parsed
//! markup. A live child whose identity the new markup repeats — the same
//! non-empty `ipe-id` and the same HTML tag, below a parent that was itself
//! kept or is the swap's target — stays the same DOM node: its attributes are
//! written to the new ones in place and its children are swapped by this same
//! rule. A kept node never leaves the document unless the new order moves it,
//! so a field's typed value, selection and input-method composition survive.
//!
//! A form field (an `input`, `textarea` or `select`) follows one ownership
//! rule ([`owner`]): the user owns its value while the user's edit of it is
//! unanswered — no render that saw the edit has come yet — or while its new
//! markup leaves it uncontrolled: no [`CONTROLLED_ATTR`] marker, no authority
//! attribute, no `textarea` text, no `option[selected]`. Otherwise the view
//! owns it, and focus alone holds nothing. The render sink writes the marker
//! on every field whose view names an authority attribute, true or false, so
//! a view-owned field whose value is off or empty still reads as controlled.
//!
//! A field is kept while it holds focus or the user owns its value
//! ([`keep`]). A kept field the user owns keeps its authority attributes and
//! its `textarea` text; a kept field the view owns keeps its node, focus and
//! caret, and takes the view's value. A field neither focused nor the user's
//! is rebuilt from the new markup. `client.js` runs this same rule in its
//! swap (`usersValue` is [`owner`]; `!isFocused && !usersValue` rebuilds),
//! over the same tables, and decides whether an edit is answered from what
//! the server has answered (`__ipeIsDirty`); `tests/event_answer_single_table.rs`
//! pins both to this module.

/// A form field whose value the user edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// An `input`.
    Input,
    /// A `textarea`, whose text is its value.
    Textarea,
    /// A `select`, whose `option[selected]` is its value.
    Select,
}

impl Field {
    /// Every field, in [`FIELD_TAGS`] order.
    pub const ALL: [Self; 3] = [Self::Input, Self::Textarea, Self::Select];

    /// The field's lowercase tag name.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Textarea => "textarea",
            Self::Select => "select",
        }
    }

    /// The field an element `tag` names, ASCII case folded; `None` for any
    /// other element.
    #[must_use]
    pub fn parse(tag: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|field| field.tag().eq_ignore_ascii_case(tag))
    }
}

/// The form fields' lowercase tag names, as `client.js` lists them.
pub const FIELD_TAGS: [&str; 3] = [
    Field::Input.tag(),
    Field::Textarea.tag(),
    Field::Select.tag(),
];

/// The attributes that carry a field's value, which a kept field keeps.
pub const AUTHORITY_ATTRS: [&str; 3] = ["value", "checked", "selected"];

/// The reserved marker the render sink writes on a field whose view owns its
/// value.
///
/// It is written whenever the view names an authority attribute, whatever that
/// attribute's value: an unticked box carries the marker and no `checked`.
pub const CONTROLLED_ATTR: &str = "ipe-controlled";

/// The elements a swap always rebuilds: a frame keeps the sandbox its document
/// loaded under whatever its attribute now says, and a template's children
/// live in its inert content, out of the walk.
pub const REBUILT_TAGS: [&str; 5] = ["iframe", "embed", "object", "frame", "template"];

/// Whether `name` is one of [`AUTHORITY_ATTRS`].
#[must_use]
pub fn is_authority_attr(name: &str) -> bool {
    AUTHORITY_ATTRS
        .iter()
        .any(|attr| attr.eq_ignore_ascii_case(name))
}

/// Whether a field's new markup carries [`CONTROLLED_ATTR`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    /// The markup carries the marker: the view owns the value.
    Present,
    /// The markup carries no marker.
    Absent,
}

/// What the new markup says about a field's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// The markup sets the value: the [`CONTROLLED_ATTR`] marker, an authority
    /// attribute, `textarea` text, or an `option[selected]` below a `select`.
    Controlled,
    /// The markup sets none, so the user's state is the value.
    Uncontrolled,
}

impl Control {
    /// The control of a `field` whose new markup carries `marker`.
    ///
    /// The markup also holds an authority attribute when `authority`,
    /// non-empty text when `text`, and an `option[selected]` when
    /// `selected_option`.
    #[must_use]
    pub const fn of(
        field: Field,
        marker: Marker,
        authority: bool,
        text: bool,
        selected_option: bool,
    ) -> Self {
        let controlled = matches!(marker, Marker::Present)
            || authority
            || match field {
                Field::Input => false,
                Field::Textarea => text,
                Field::Select => selected_option,
            };
        if controlled {
            Self::Controlled
        } else {
            Self::Uncontrolled
        }
    }
}

/// Whether the user's edit of a field is still unanswered: no render that saw
/// the edit has come yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edit {
    /// The user edited the field and no render has answered the edit.
    Unanswered,
    /// No edit of the user's waits for an answer.
    Answered,
}

/// Who owns a field's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// The browser: the user's value stands.
    User,
    /// The program: the view's value is written.
    View,
}

/// The owner of a field's value: the user while `edit` is unanswered or the
/// markup leaves the value uncontrolled, the view otherwise.
#[must_use]
pub const fn owner(edit: Edit, control: Control) -> Owner {
    match (edit, control) {
        (Edit::Unanswered, _) | (_, Control::Uncontrolled) => Owner::User,
        (Edit::Answered, Control::Controlled) => Owner::View,
    }
}

/// How a swap treats a live child whose `ipe-id` and tag the new markup repeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    /// Build the new node from the markup; the live one leaves.
    Rebuild,
    /// Keep the live node; write every attribute and swap its children.
    Node,
    /// Keep the live field. Owned by [`Owner::User`], write every attribute but
    /// its authority ones and keep a `textarea`'s text; owned by
    /// [`Owner::View`], write every attribute and the view's value.
    Field(Field, Owner),
}

/// The keep for a live HTML element `tag` the new markup repeats, given
/// whether it holds focus, whether the user's edit of it is answered, and
/// what the markup says about its value (the last two read only for a field).
#[must_use]
pub fn keep(
    tag: &str,
    focused: bool,
    edit: impl FnOnce() -> Edit,
    control: impl FnOnce(Field) -> Control,
) -> Keep {
    if REBUILT_TAGS.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
        return Keep::Rebuild;
    }
    let Some(field) = Field::parse(tag) else {
        return Keep::Node;
    };
    match (owner(edit(), control(field)), focused) {
        (Owner::User, _) => Keep::Field(field, Owner::User),
        (Owner::View, true) => Keep::Field(field, Owner::View),
        (Owner::View, false) => Keep::Rebuild,
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::{
        Control, Edit, FIELD_TAGS, Field, Keep, Marker, Owner, is_authority_attr, keep, owner,
    };

    const fn answered() -> Edit {
        Edit::Answered
    }

    const fn unanswered() -> Edit {
        Edit::Unanswered
    }

    #[test]
    fn a_plain_element_is_kept() {
        assert_eq!(
            keep("div", false, answered, |_| Control::Controlled),
            Keep::Node
        );
        assert_eq!(
            keep("BUTTON", true, unanswered, |_| Control::Controlled),
            Keep::Node
        );
    }

    #[test]
    fn a_frame_or_template_is_rebuilt() {
        for tag in ["iframe", "IFRAME", "embed", "object", "frame", "template"] {
            assert_eq!(
                keep(tag, true, unanswered, |_| Control::Uncontrolled),
                Keep::Rebuild
            );
        }
    }

    /// The user owns a value only while the edit is unanswered or the view
    /// leaves it uncontrolled; focus alone holds nothing.
    #[test]
    fn the_user_owns_a_value_only_while_the_edit_is_unanswered_or_uncontrolled() {
        assert_eq!(owner(Edit::Unanswered, Control::Controlled), Owner::User);
        assert_eq!(owner(Edit::Unanswered, Control::Uncontrolled), Owner::User);
        assert_eq!(owner(Edit::Answered, Control::Uncontrolled), Owner::User);
        assert_eq!(owner(Edit::Answered, Control::Controlled), Owner::View);
    }

    /// A focused controlled field whose edit is answered keeps its node and
    /// caret but takes the view's value: the render after a submit reaches the
    /// field the user submitted from.
    #[test]
    fn a_focused_answered_controlled_field_takes_the_views_value() {
        for field in Field::ALL {
            assert_eq!(
                keep(field.tag(), true, answered, |_| Control::Controlled),
                Keep::Field(field, Owner::View)
            );
        }
    }

    #[test]
    fn a_focused_unanswered_controlled_field_keeps_the_users_value() {
        assert_eq!(
            keep("INPUT", true, unanswered, |_| Control::Controlled),
            Keep::Field(Field::Input, Owner::User)
        );
    }

    #[test]
    fn an_unfocused_answered_controlled_field_is_rebuilt() {
        for tag in FIELD_TAGS {
            assert_eq!(
                keep(tag, false, answered, |_| Control::Controlled),
                Keep::Rebuild
            );
        }
    }

    #[test]
    fn an_unfocused_unanswered_controlled_field_keeps_the_users_value() {
        assert_eq!(
            keep("select", false, unanswered, |_| Control::Controlled),
            Keep::Field(Field::Select, Owner::User)
        );
    }

    #[test]
    fn an_unfocused_uncontrolled_field_is_kept() {
        assert_eq!(
            keep("textarea", false, answered, |_| Control::Uncontrolled),
            Keep::Field(Field::Textarea, Owner::User)
        );
    }

    #[test]
    fn control_reads_each_fields_own_markup() {
        let of = |field, authority, text, selected| {
            Control::of(field, Marker::Absent, authority, text, selected)
        };
        assert_eq!(of(Field::Input, true, false, false), Control::Controlled);
        assert_eq!(of(Field::Input, false, true, true), Control::Uncontrolled);
        assert_eq!(of(Field::Textarea, false, true, false), Control::Controlled);
        assert_eq!(of(Field::Select, false, false, true), Control::Controlled);
        assert_eq!(of(Field::Select, false, true, false), Control::Uncontrolled);
    }

    /// A marked field whose view value is off or empty is still the view's.
    #[test]
    fn the_marker_alone_makes_a_field_controlled() {
        for field in Field::ALL {
            assert_eq!(
                Control::of(field, Marker::Present, false, false, false),
                Control::Controlled
            );
            assert_eq!(
                Control::of(field, Marker::Absent, false, false, false),
                Control::Uncontrolled
            );
        }
    }

    #[test]
    fn an_unfocused_marked_field_is_rebuilt() {
        for tag in FIELD_TAGS {
            let kept = keep(tag, false, answered, |field| {
                Control::of(field, Marker::Present, false, false, false)
            });
            assert_eq!(kept, Keep::Rebuild);
        }
    }

    #[test]
    fn a_focused_marked_field_takes_the_views_value() {
        let kept = keep("input", true, answered, |field| {
            Control::of(field, Marker::Present, false, false, false)
        });
        assert_eq!(kept, Keep::Field(Field::Input, Owner::View));
    }

    #[test]
    fn field_tags_round_trip() {
        for field in Field::ALL {
            assert_eq!(Field::parse(field.tag()), Some(field));
        }
        assert_eq!(Field::parse("button"), None);
    }

    #[test]
    fn authority_names_fold_ascii_case() {
        assert!(is_authority_attr("VALUE"));
        assert!(!is_authority_attr("name"));
    }
}
