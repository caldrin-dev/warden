//! How a server can read a path of Tailscale's API, whatever its spelling. The launcher and the
//! broker both decide by this where a credential may go, so they must not differ.

/// The parts of `path` with its escapes decoded, without the empty ones, `.` and `..`. An escaped
/// slash separates parts too. `None` if it goes above the root.
#[must_use]
pub fn parts(path: &str) -> Option<Vec<Vec<u8>>> {
    let mut parts = Vec::new();
    for part in decoded(path).split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop()?;
            }
            part => parts.push(part.to_vec()),
        }
    }
    Some(parts)
}

/// Whether `path`, without its query, is where a client logs in with a credential of its own, or
/// anything else below `/api/v2/oauth`.
#[must_use]
pub fn is_login(path: &str) -> bool {
    parts(path).is_some_and(|parts| starts_with(&parts, &["api", "v2", "oauth"]))
}

/// Whether `path`, without its query, is where an OAuth client gets a token for its secret.
#[must_use]
pub fn is_token(path: &str) -> bool {
    const TOKEN: [&str; 4] = ["api", "v2", "oauth", "token"];
    parts(path).is_some_and(|parts| parts.len() == TOKEN.len() && starts_with(&parts, &TOKEN))
}

/// In any case: nothing says that the server tells them apart.
fn starts_with(parts: &[Vec<u8>], start: &[&str]) -> bool {
    parts.len() >= start.len()
        && parts
            .iter()
            .zip(start)
            .all(|(part, name)| part.eq_ignore_ascii_case(name.as_bytes()))
}

/// The bytes that the escapes of `path` stand for. What is no escape stays as it is.
fn decoded(path: &str) -> Vec<u8> {
    let digit = |b: Option<&u8>| char::from(*b?).to_digit(16);
    let mut left = path.as_bytes();
    let mut decoded = Vec::with_capacity(left.len());
    while let Some((first, rest)) = left.split_first() {
        let escaped = digit(rest.first())
            .zip(digit(rest.get(1)))
            .and_then(|(high, low)| u8::try_from(high * 16 + low).ok())
            .filter(|_| *first == b'%');
        decoded.push(escaped.unwrap_or(*first));
        left = if escaped.is_some() {
            rest.get(2..).unwrap_or_default()
        } else {
            rest
        };
    }
    decoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_path_is_known_in_any_spelling() {
        for path in [
            "/api/v2/oauth/token",
            "/api/v2/oauth/token/",
            "/api/v2/oauth/%74oken",
            "/api/v2/oauth%2ftoken",
            "/api/v2//oauth/token",
            "/api/v2/oauth/./token",
            "/api/v2/tailnet/-/../../oauth/token",
            "/api/v2/OAuth/TOKEN",
        ] {
            assert!(is_token(path), "{path}");
            assert!(is_login(path), "{path}");
        }
    }

    #[test]
    fn another_login_is_no_token_path() {
        for path in [
            "/api/v2/oauth",
            "/api/v2/oauth/token-exchange",
            "/api/v2/oauth/token/x",
            "/api/v2/oauth/token;x",
            // Decoded once, this is no `token`.
            "/api/v2/oauth/%2574oken",
        ] {
            assert!(!is_token(path), "{path}");
            assert!(is_login(path), "{path}");
        }
    }

    #[test]
    fn no_other_path_is_a_login() {
        for path in [
            "/api/v2/tailnet/-/oauth/token",
            "/api/v2/tailnet/-/oauth-apps",
            "/api/v2/oauth-apps",
            "/api/v2/oauth/../device/n1",
            "/api/v2/device/oauth",
            "/api/v1/oauth/token",
            "/oauth/token",
            "/../api/v2/oauth/token",
            "/api/v2/oauth%",
        ] {
            assert!(!is_login(path), "{path}");
            assert!(!is_token(path), "{path}");
        }
    }
}
