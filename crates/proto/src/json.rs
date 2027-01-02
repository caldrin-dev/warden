//! Text as JSON, for what writes the JSON around it by hand. As [`Create::to_json`] does, each of
//! these builds it with what this crate is optimized for.
//!
//! [`Create::to_json`]: crate::launch::Create::to_json

use serde_json::{Result, to_string};

/// The JSON string of `text`.
///
/// # Errors
/// Refuse unencodable text.
pub fn text(text: &str) -> Result<String> {
    to_string(text)
}

/// The JSON string of `text`, or `null`.
///
/// # Errors
/// Refuse unencodable text.
pub fn optional(text: Option<&str>) -> Result<String> {
    to_string(&text)
}

/// The JSON array of `texts`.
///
/// # Errors
/// Refuse unencodable text.
pub fn texts(texts: &[&str]) -> Result<String> {
    to_string(texts)
}
