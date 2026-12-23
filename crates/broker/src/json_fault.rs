//! What may be said about a JSON error on stored data.

use serde_json::error::Category;

/// What kind of error it was and where. This leaves out the parser's text, which can
/// quote what is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonFault {
    /// What kind of error it was.
    pub kind: Category,
    /// The line, counted from 1; 0 for none.
    pub line: usize,
    /// The column, counted from 1; 0 for none.
    pub column: usize,
}

impl From<&serde_json::Error> for JsonFault {
    fn from(e: &serde_json::Error) -> Self {
        Self {
            kind: e.classify(),
            line: e.line(),
            column: e.column(),
        }
    }
}

impl std::fmt::Display for JsonFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { kind, line, column } = self;
        write!(f, "{kind:?} error at line {line}, column {column}")
    }
}
