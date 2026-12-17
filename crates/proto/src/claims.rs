//! Where a request says it comes from: the agent session (`origin`) and the
//! working directory (`dir`). Both are the CLI's claims, stored, audited and
//! shown to a delegate approver; neither is an identity.

use crate::{ParseError, check_new_free_text};

/// Longest accepted origin, in bytes.
pub const MAX_ORIGIN_BYTES: usize = 128;

/// Longest accepted directory, in bytes.
pub const MAX_DIR_BYTES: usize = 1024;

/// Checks an origin an agent sends: 1 to [`MAX_ORIGIN_BYTES`] bytes of
/// `[A-Za-z0-9:._-]`, such as `claude:<session id>`.
///
/// # Errors
///
/// What is wrong, without quoting the value.
pub fn check_origin(origin: &str) -> Result<(), ParseError> {
    if origin.is_empty() || origin.len() > MAX_ORIGIN_BYTES {
        return Err(ParseError::new("origin", "must be 1 to 128 bytes"));
    }
    if !origin
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ":._-".contains(c))
    {
        return Err(ParseError::new(
            "origin",
            "may hold only letters, digits and : . _ -",
        ));
    }
    Ok(())
}

/// Checks a directory an agent sends: an absolute path of at most
/// [`MAX_DIR_BYTES`] bytes, one line, with no control or invisible character.
///
/// # Errors
///
/// What is wrong, without quoting the value.
pub fn check_dir(dir: &str) -> Result<(), ParseError> {
    if !dir.starts_with('/') {
        return Err(ParseError::new("dir", "must be an absolute path"));
    }
    if dir.len() > MAX_DIR_BYTES {
        return Err(ParseError::new("dir", "must be at most 1024 bytes"));
    }
    check_new_free_text("dir", dir)
}

#[cfg(test)]
mod tests {
    use super::{check_dir, check_origin};

    #[test]
    fn origins() {
        for ok in ["claude:0f3a-11", "codex:abc.def_1", "x"] {
            assert!(check_origin(ok).is_ok(), "{ok}");
        }
        let long = "a".repeat(129);
        for bad in ["", "has space", "slash/no", "é", long.as_str()] {
            assert!(check_origin(bad).is_err(), "{bad}");
        }
        assert!(check_origin(&"a".repeat(128)).is_ok());
    }

    #[test]
    fn dirs() {
        for ok in ["/", "/Users/dev/project", "/tmp/with space"] {
            assert!(check_dir(ok).is_ok(), "{ok}");
        }
        let long = format!("/{}", "a".repeat(1024));
        for bad in [
            "relative/path",
            "",
            "/a\nb",
            "/a\u{7}",
            "/a\u{202e}b",
            "/a\u{200b}",
            "/a\u{2028}",
            long.as_str(),
        ] {
            assert!(check_dir(bad).is_err(), "{bad:?}");
        }
        assert!(check_dir(&format!("/{}", "a".repeat(1023))).is_ok());
    }
}
