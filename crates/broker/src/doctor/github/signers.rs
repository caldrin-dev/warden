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
    /// An option doctor does not judge: a validity period, a pattern, a new one, or one
    /// written in a way for which `ssh-keygen` may refuse the whole line.
    Unknown,
}

/// What `ssh-keygen` takes for space between fields. Other Unicode spaces are not.
const SPACES: [char; 2] = [' ', '\t'];

/// What `text` says about `key`, for signatures in each of `namespaces`. A line that
/// cannot be read lists nothing.
pub(super) fn listing(text: &str, key: &PublicKey, namespaces: &[&str]) -> Listing {
    let scopes: Vec<Scope> = text
        .lines()
        .map(|line| line.trim_matches(SPACES))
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

/// `text` split at each of `at`, except between double quotes. Parts may be empty.
fn split_unquoted<'a>(text: &'a str, at: &[char]) -> Vec<&'a str> {
    let mut quoted = false;
    text.split(|c: char| {
        if c == '"' {
            quoted = !quoted;
        }
        !quoted && at.contains(&c)
    })
    .collect()
}

/// The namespaces in the `value` of a `namespaces` option, exactly as written, as
/// `ssh-keygen` compares them. `None` unless they are plain names in one pair of quotes.
fn plain_names(value: &str) -> Option<Vec<String>> {
    let list = value.strip_prefix('"')?.strip_suffix('"')?;
    let names: Vec<String> = list.split(',').map(str::to_owned).collect();
    let plain = |name: &String| !name.is_empty() && !name.contains(['"', '\\', '*', '?', '!']);
    names.iter().all(plain).then_some(names)
}

/// How `line` limits `key`, or `None` if the line is not for it.
fn scope_of(line: &str, key: &PublicKey) -> Option<Scope> {
    let mut fields = split_unquoted(line, &SPACES);
    fields.retain(|field| !field.is_empty());
    // The principals, then maybe the options, then the key's type and its base64.
    let is_key = |kind: &str, blob: &str| {
        PublicKey::from_openssh(&format!("{kind} {blob}"))
            .is_ok_and(|listed| listed.key_data() == key.key_data())
    };
    let (principals, options) = match fields.as_slice() {
        [principals, kind, blob, ..] if is_key(kind, blob) => (*principals, None),
        [principals, options, kind, blob, ..] if is_key(kind, blob) => {
            (*principals, Some(*options))
        }
        _ => return None,
    };
    // `ssh-keygen` reads what follows a closing quote as options, and refuses the line.
    let quoted_whole = principals
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .is_some_and(|names| !names.contains('"'));
    if principals.contains('"') && !quoted_whole {
        return Some(Scope::Unknown);
    }
    let Some(options) = options else {
        return Some(Scope::Any);
    };
    let mut scope = Scope::Any;
    for option in split_unquoted(options, &[',']) {
        let (name, value) = option.split_once('=').unwrap_or((option, ""));
        // The key signs certificates here, and no signature of its own is accepted.
        if name.eq_ignore_ascii_case("cert-authority") {
            return None;
        }
        // A second `namespaces` makes `ssh-keygen` refuse the line.
        let first = matches!(scope, Scope::Any);
        match plain_names(value) {
            Some(names) if first && name.eq_ignore_ascii_case("namespaces") => {
                scope = Scope::Only(names);
            }
            _ => return Some(Scope::Unknown),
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

    // What `ssh-keygen -Y verify` of OpenSSH 10.6 does with each of these lines.
    #[test]
    fn a_line_ssh_keygen_refuses_is_never_a_pass() {
        let ours = key();
        let cases = [
            // The space is part of the second name.
            (
                "namespaces=\"git, example-release\"",
                Listing::OtherNamespaces,
            ),
            ("namespaces=git", Listing::Limited),
            ("namespaces=\"git\",", Listing::Limited),
            ("namespaces=\"git,example-release\",", Listing::Limited),
            (
                "namespaces=\"git\",,namespaces=\"example-release\"",
                Listing::Limited,
            ),
            (
                "namespaces=\"git\",namespaces=\"git,example-release\"",
                Listing::Limited,
            ),
            ("namespaces=\"git,example-release\"x", Listing::Limited),
            ("namespaces=\"\"git,example-release\"\"", Listing::Limited),
            ("namespaces=\"git,example-release,x\\\"", Listing::Limited),
            ("namespaces='git,example-release'", Listing::Limited),
            ("namespaces", Listing::Limited),
            ("namespaces=\"git,example-release", Listing::Absent),
            ("namespaces = \"git,example-release\"", Listing::Absent),
        ];
        for (options, expected) in cases {
            assert_eq!(
                listing(&line(options, &ours), &ours, &["git", "example-release"]),
                expected,
                "{options}"
            );
        }
        for options in ["namespaces=git", "namespaces=\"git\","] {
            assert_eq!(
                listing(&line(options, &ours), &ours, &["git"]),
                Listing::Limited,
                "{options}"
            );
        }
        for options in ["", "namespaces=\"git\""] {
            let text = line(options, &ours).replacen("release-bot", "\"release-bot\",other", 1);
            assert_eq!(listing(&text, &ours, &["git"]), Listing::Limited, "{text}");
        }
        let odd_space = line("", &ours).replacen("  ", "\u{a0}", 1);
        assert_eq!(listing(&odd_space, &ours, &["git"]), Listing::Absent);
    }

    #[test]
    fn a_line_ssh_keygen_accepts_is_read_the_same_way() {
        let ours = key();
        let good = line("namespaces=\"git,example-release\"", &ours);
        let accepted = [
            good.replacen("release-bot", "\"release bot,other\"", 1),
            good.replace(' ', "\t"),
            good.replace('\n', "\r\n"),
            good.replacen("namespaces", "NAMESPACES", 1),
            format!("not a signers line \" at all\n{good}"),
            format!("{}{good}", line("valid-before=\"20200101\"", &ours)),
        ];
        for text in accepted {
            assert_eq!(
                listing(&text, &ours, &["git", "example-release"]),
                Listing::Listed,
                "{text}"
            );
        }
    }
}
