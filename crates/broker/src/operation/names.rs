//! The names of the actions of a provider, for an agent that asks ahead with a wrong one.

use serde::de::{self, DeserializeOwned, Deserializer, IntoDeserializer as _, Visitor, value};

/// Reads nothing, and keeps the names that a derived type would take.
struct Names(&'static [&'static str]);

impl<'de> Deserializer<'de> for &mut Names {
    type Error = value::Error;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(de::Error::custom("only names are read"))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0 = variants;
        self.deserialize_any(visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map struct identifier
        ignored_any
    }
}

/// Each `Action` that an agent can ask for by its name alone, with what `resource` says that it
/// takes. One without an answer is left out.
pub(super) fn list<Action: DeserializeOwned>(
    resource: fn(&Action) -> Option<&'static str>,
) -> String {
    let mut names = Names(&[]);
    // It always fails, once it has the names.
    let _ = Action::deserialize(&mut names);
    let known = names.0.iter().filter_map(|name| {
        let read: value::StrDeserializer<'_, value::Error> = name.into_deserializer();
        // One that takes more than its name is not among them.
        let action = Action::deserialize(read).ok()?;
        Some(format!("{name}{}", resource(&action)?))
    });
    known.collect::<Vec<_>>().join(", ")
}
