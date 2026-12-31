//! Validate AWS session policies before they can be displayed or used.
//! A policy may contain operator data. Never include its input in an error.
use crate::{ParseError, is_hidden_char};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use std::fmt;

const VERSION: &str = "2012-10-17";
const MAX_INPUT: usize = 10_240;
const MAX_CANONICAL: usize = 1_800;

fn invalid() -> ParseError {
    ParseError::new("AWS session policy", "invalid or ambiguous policy document")
}

/// Validated, compact JSON for the supported IAM session policy grammar.
#[derive(Clone, PartialEq, Eq)]
pub struct PolicyDocument {
    canonical: String,
    sensitive: bool,
}

impl PolicyDocument {
    /// Validate a policy and normalize singleton statements and unordered lists.
    /// AWS remains authoritative for service-specific conditions and actions.
    ///
    /// # Errors
    /// Rejects unknown fields, duplicate keys, hidden text, oversized or malformed documents.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        if text.len() > MAX_INPUT {
            return Err(ParseError::new(
                "AWS session policy",
                "input exceeds 10240 bytes",
            ));
        }
        let Checked(Value::Object(mut root)) = serde_json::from_str(text).map_err(|_| invalid())?
        else {
            return Err(invalid());
        };
        if root.len() != 2 || root.get("Version").and_then(Value::as_str) != Some(VERSION) {
            return Err(invalid());
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut sensitive = false;
        for statement in many(root.get_mut("Statement").ok_or_else(invalid)?)? {
            let fields = statement.as_object_mut().ok_or_else(invalid)?;
            validate_statement(fields)?;
            if let Some(id) = fields.get("Sid").and_then(Value::as_str)
                && !ids.insert(id)
            {
                return Err(invalid());
            }
            if fields.get("Effect").and_then(Value::as_str) == Some("Allow") {
                sensitive |= fields
                    .get("Action")
                    .and_then(Value::as_array)
                    .is_none_or(|actions| {
                        actions
                            .iter()
                            .any(|a| a.as_str().is_none_or(action_is_sensitive))
                    });
            }
        }
        let canonical = Value::Object(root).to_string();
        if canonical.chars().count() > MAX_CANONICAL {
            return Err(ParseError::new(
                "AWS session policy",
                "canonical policy exceeds 1800 characters",
            ));
        }
        Ok(Self {
            canonical,
            sensitive,
        })
    }

    /// Only explicitly reviewed actions may take the ordinary approval path.
    #[must_use]
    pub fn is_sensitive(&self) -> bool {
        self.sensitive
    }

    /// Canonical form used for the STS policy parameter.
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.canonical
    }

    /// Fingerprint of the exact normalized document.
    #[must_use]
    pub fn digest(&self) -> String {
        hex::encode(Sha256::digest(self.canonical.as_bytes()))
    }
}

fn many(value: &mut Value) -> Result<&mut Vec<Value>, ParseError> {
    if !value.is_array() {
        *value = Value::Array(vec![value.take()]);
    }
    value
        .as_array_mut()
        .filter(|v| !v.is_empty())
        .ok_or_else(invalid)
}

fn strings(value: &mut Value) -> Result<(), ParseError> {
    let values = many(value)?;
    if values.iter().any(|v| !v.is_string()) {
        return Err(invalid());
    }
    values.sort_unstable_by(|a, b| a.as_str().cmp(&b.as_str()));
    values.dedup();
    Ok(())
}

fn conditions(value: &mut Value) -> Result<(), ParseError> {
    let operators = value
        .as_object_mut()
        .filter(|m| !m.is_empty())
        .ok_or_else(invalid)?;
    for keys in operators.values_mut() {
        let keys = keys
            .as_object_mut()
            .filter(|m| !m.is_empty())
            .ok_or_else(invalid)?;
        for value in keys.values_mut() {
            let values = many(value)?;
            if values.iter().any(|v| v.is_object() || v.is_array()) {
                return Err(invalid());
            }
            values.sort_by_cached_key(Value::to_string);
        }
    }
    Ok(())
}

/// Unknown operations and wildcard patterns always require sensitive approval.
#[must_use]
pub fn action_is_sensitive(action: &str) -> bool {
    !matches!(action, "sts:GetCallerIdentity" | "ec2:DescribeInstances")
}

/// Check an IAM service action or a policy wildcard pattern.
#[must_use]
pub fn valid_action(action: &str) -> bool {
    action == "*"
        || action.split_once(':').is_some_and(|(service, operation)| {
            !service.is_empty()
                && !operation.is_empty()
                && service
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && operation
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'*' | b'?'))
        })
}

fn validate_statement(fields: &mut Map<String, Value>) -> Result<(), ParseError> {
    if !matches!(
        fields.get("Effect").and_then(Value::as_str),
        Some("Allow" | "Deny")
    ) || fields.contains_key("Action") == fields.contains_key("NotAction")
        || fields.contains_key("Resource") == fields.contains_key("NotResource")
    {
        return Err(invalid());
    }
    for (name, value) in fields {
        match name.as_str() {
            "Effect" => (),
            "Sid"
                if value
                    .as_str()
                    .is_some_and(|s| s.bytes().all(|b| b.is_ascii_alphanumeric())) => {}
            "Action" | "NotAction" => {
                strings(value)?;
                if !many(value)?
                    .iter()
                    .all(|v| v.as_str().is_some_and(valid_action))
                {
                    return Err(invalid());
                }
            }
            "Resource" | "NotResource" => strings(value)?,
            "Condition" => conditions(value)?,
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

// Deserializing directly into Value silently keeps the last duplicate key.
// Refuse null and fractional numbers too, so normalization cannot round a limit.
struct Checked(Value);

impl<'de> Deserialize<'de> for Checked {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(CheckedVisitor)
    }
}

struct CheckedVisitor;
fn text_ok(s: &str) -> bool {
    !s.is_empty()
        && !s
            .chars()
            .any(|c| c.is_control() || is_hidden_char(c) || u32::from(c) > 255)
}

impl<'de> Visitor<'de> for CheckedVisitor {
    type Value = Checked;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an IAM policy value")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Checked, E> {
        if !text_ok(v) {
            return Err(E::custom("invalid policy text"));
        }
        Ok(Checked(v.into()))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Checked, E> {
        Ok(Checked(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Checked, E> {
        Ok(Checked(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Checked, E> {
        Ok(Checked(v.into()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Checked, A::Error> {
        let mut values = Vec::new();
        while let Some(Checked(value)) = seq.next_element()? {
            values.push(value);
        }
        Ok(Checked(Value::Array(values)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Checked, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if !text_ok(&key) || values.contains_key(&key) {
                return Err(de::Error::custom("invalid policy key"));
            }
            let Checked(value) = map.next_value()?;
            values.insert(key, value);
        }
        Ok(Checked(Value::Object(values)))
    }
}
