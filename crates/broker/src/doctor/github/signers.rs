//! Whether an allowed-signers file lists a key: the format of `ssh-keygen -Y verify -f`
//! (`ALLOWED SIGNERS` in `ssh-keygen(1)`), as far as doctor needs it.

use ssh_key::PublicKey;

/// What a signers file says about a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Listing {
    /// It lists the key for every namespace asked for.
    Listed,
    /// It lists the key, but not for every one of them.
    OtherNamespaces,
    /// It does not list the key.
    Absent,
    /// It lists the key with a limit doctor does not judge.
    Limited,
}

/// How one line limits its key.
enum Scope {
    /// Any namespace.
    Any,
    /// These namespaces.
    Only(Vec<String>),
    /// An option doctor does not judge: a validity period, a pattern, a new one.
    Unknown,
}

/// What `text` says about `key`, for signatures in each of `namespaces`. A line that
/// cannot be read lists nothing.
pub(super) fn listing(text: &str, key: &PublicKey, namespaces: &[&str]) -> Listing {
    let scopes: Vec<Scope> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| scope_of(line, key))
        .collect();
    let covered = |wanted: &str| {
        scopes.iter().any(|scope| match scope {
            Scope::Any => true,
            Scope::Only(names) => names.iter().any(|name| name == wanted),
            Scope::Unknown => false,
        })
    };
    if scopes.is_empty() {
        Listing::Absent
    } else if namespaces.iter().all(|wanted| covered(wanted)) {
        Listing::Listed
    } else if scopes.iter().any(|scope| matches!(scope, Scope::Unknown)) {
        Listing::Limited
    } else {
        Listing::OtherNamespaces
    }
}

/// `text` split where `at` says, except between double quotes.
fn split_unquoted(text: &str, at: impl Fn(char) -> bool) -> Vec<&str> {
    let mut quoted = false;
    text.split(|c: char| {
        if c == '"' {
            quoted = !quoted;
        }
        !quoted && at(c)
    })
    .filter(|part| !part.is_empty())
    .collect()
}

/// How `line` limits `key`, or `None` if the line is not for it.
fn scope_of(line: &str, key: &PublicKey) -> Option<Scope> {
    let fields = split_unquoted(line, char::is_whitespace);
    // The principals, then maybe the options, then the key's type and its base64.
    let is_key = |kind: &str, blob: &str| {
        PublicKey::from_openssh(&format!("{kind} {blob}"))
            .is_ok_and(|listed| listed.key_data() == key.key_data())
    };
    let options = match fields.as_slice() {
        [_, kind, blob, ..] if is_key(kind, blob) => return Some(Scope::Any),
        [_, options, kind, blob, ..] if is_key(kind, blob) => *options,
        _ => return None,
    };
    let mut scope = Scope::Any;
    for option in split_unquoted(options, |c| c == ',') {
        let (name, value) = option.split_once('=').unwrap_or((option, ""));
        // The key signs certificates here, and no signature of its own is accepted.
        if name.eq_ignore_ascii_case("cert-authority") {
            return None;
        }
        let names: Vec<String> = value
            .trim_matches('"')
            .split(',')
            .map(|name| name.trim().to_owned())
            .collect();
        let plain = names.iter().all(|name| !name.contains(['*', '?', '!']));
        if name.eq_ignore_ascii_case("namespaces") && plain && matches!(scope, Scope::Any) {
            scope = Scope::Only(names);
        } else {
            return Some(Scope::Unknown);
        }
    }
    Some(scope)
}

#[cfg(test)]
mod tests {
    use ssh_key::{Algorithm, PublicKey};

    use super::{Listing, listing};
    use crate::test_keys::random_key;

    fn key() -> PublicKey {
        let mut key = random_key(Algorithm::Ed25519).public_key().clone();
        key.set_comment("");
        key
    }

    fn line(options: &str, key: &PublicKey) -> String {
        format!(
            "release-bot {options} {} a comment\n",
            key.to_openssh().unwrap().trim()
        )
    }

    #[test]
    fn a_key_is_listed_only_for_the_namespaces_its_line_allows() {
        let (ours, other) = (key(), key());
        let cases = [
            (line("", &ours), Listing::Listed),
            (
                line("namespaces=\"git,example-release\"", &ours),
                Listing::Listed,
            ),
            (
                format!(
                    "# keys\n\n{}{}",
                    line("namespaces=\"git\"", &ours),
                    line("namespaces=\"example-release\"", &ours)
                ),
                Listing::Listed,
            ),
            (line("namespaces=\"git\"", &ours), Listing::OtherNamespaces),
            (line("namespaces=\"file\"", &ours), Listing::OtherNamespaces),
            (line("namespaces=\"*\"", &ours), Listing::Limited),
            (line("valid-before=\"20200101\"", &ours), Listing::Limited),
            (line("cert-authority", &ours), Listing::Absent),
            (line("", &other), Listing::Absent),
            (format!("# {}", line("", &ours)), Listing::Absent),
            (String::new(), Listing::Absent),
            ("not a signers file \" at all".to_owned(), Listing::Absent),
        ];
        for (text, expected) in cases {
            assert_eq!(
                listing(&text, &ours, &["git", "example-release"]),
                expected,
                "{text}"
            );
        }
    }

    #[test]
    fn quoted_principals_and_options_with_spaces_are_read() {
        let ours = key();
        let text = format!(
            "\"release bot,other\" namespaces=\"git, example-release\" {}",
            ours.to_openssh().unwrap()
        );
        assert_eq!(
            listing(&text, &ours, &["git", "example-release"]),
            Listing::Listed
        );
    }
}
