//! Ordering the tags that hold a version by semantic versioning, to find the tag before
//! one. Only tags of the same form are compared: the same text before the version, and as
//! many numbers in it. So `cli/v1.1.0` comes before `cli/v1.2.0`, and neither `v1.1.0` nor
//! the moving tag `cli/v1` does. A tag without a version, such as `nightly`, has none
//! before it.

use std::cmp::Ordering;

use warden_broker_proto::release::ReleaseTag;

/// The highest tag in `tags` of the form of `tag` that is below it by semver
/// precedence, if any.
pub(super) fn previous<'a>(tag: &ReleaseTag, tags: &'a [ReleaseTag]) -> Option<&'a ReleaseTag> {
    let version = Version::of(tag)?;
    tags.iter()
        .filter_map(|other| Some((other, Version::of(other)?)))
        .filter(|(_, other)| {
            other.prefix == version.prefix && other.numbers.len() == version.numbers.len()
        })
        .filter(|(_, other)| other.compare(&version) == Ordering::Less)
        .max_by(|(_, a), (_, b)| a.compare(b))
        .map(|(other, _)| other)
}

/// A tag that holds a version.
struct Version<'a> {
    /// What comes before the version, such as `v`, `cli/v` or `@example/cli@`.
    prefix: &'a str,
    /// The numbers of the version, in digits.
    numbers: Vec<&'a str>,
    /// The pre-release part.
    pre: Option<&'a str>,
}

impl<'a> Version<'a> {
    /// The version `tag` holds: from the first digit after its last `/` or `@`, numbers
    /// with dots between, then maybe `-` and a pre-release.
    fn of(tag: &'a ReleaseTag) -> Option<Self> {
        let tag = tag.as_str();
        let name = tag.rfind(['/', '@']).map_or(0, |at| at + 1);
        let (before, last) = tag.split_at_checked(name)?;
        let digit = last.find(|c: char| c.is_ascii_digit())?;
        let (prefix, version) = tag.split_at_checked(before.len() + digit)?;
        let (core, pre) = match version.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (version, None),
        };
        let numbers: Vec<&str> = core.split('.').collect();
        numbers
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            .then_some(Self {
                prefix,
                numbers,
                pre,
            })
    }

    /// Semver precedence of two versions with as many numbers.
    fn compare(&self, other: &Self) -> Ordering {
        self.numbers
            .iter()
            .zip(&other.numbers)
            .map(|(x, y)| numeric(x, y))
            .find(|order| order.is_ne())
            .unwrap_or_else(|| match (self.pre, other.pre) {
                (None, None) => Ordering::Equal,
                // A release is above its own pre-releases.
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(x), Some(y)) => prerelease(x, y),
            })
    }
}

/// Compare two digit strings without parsing them, so no length overflows.
fn numeric(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn prerelease(a: &str, b: &str) -> Ordering {
    let digits = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
    let mut left = a.split('.');
    let mut right = b.split('.');
    loop {
        match (left.next(), right.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let order = match (digits(x), digits(y)) {
                    (true, true) => numeric(x, y),
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    (false, false) => x.cmp(y),
                };
                if order.is_ne() {
                    return order;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::previous;
    use warden_broker_proto::release::ReleaseTag;

    fn tags(names: &[&str]) -> Vec<ReleaseTag> {
        names
            .iter()
            .map(|n| ReleaseTag::try_from((*n).to_owned()).unwrap())
            .collect()
    }

    fn before(tag: &str, others: &[&str]) -> Option<String> {
        let tag = ReleaseTag::try_from(tag.to_owned()).unwrap();
        previous(&tag, &tags(others)).map(ToString::to_string)
    }

    #[test]
    fn picks_the_highest_below() {
        assert_eq!(
            before("v1.2.3", &["v1.0.0", "v1.2.2", "v1.3.0", "v1.2.3"]),
            Some("v1.2.2".to_owned())
        );
        assert_eq!(before("v1.2.3", &["v1.3.0"]), None);
        assert_eq!(before("v1.2.3", &[]), None);
    }

    #[test]
    fn compares_numbers_not_text() {
        assert_eq!(
            before("v1.10.0", &["v1.9.0", "v1.2.0"]),
            Some("v1.9.0".to_owned())
        );
        assert_eq!(
            before("v10.0.0", &["v9.99.99", "v2.0.0"]),
            Some("v9.99.99".to_owned())
        );
    }

    #[test]
    fn a_release_is_above_its_prereleases() {
        assert_eq!(
            before("v1.0.0", &["v1.0.0-rc.1", "v0.9.0"]),
            Some("v1.0.0-rc.1".to_owned())
        );
        assert_eq!(
            before("v1.0.0-rc.2", &["v1.0.0-rc.1", "v1.0.0-beta.11", "v1.0.0"]),
            Some("v1.0.0-rc.1".to_owned())
        );
        assert_eq!(
            before("v1.0.0-rc.10", &["v1.0.0-rc.9", "v1.0.0-rc.2"]),
            Some("v1.0.0-rc.9".to_owned())
        );
    }

    #[test]
    fn compares_only_tags_of_the_same_form() {
        let tags = [
            "v1.1.0",
            "v1",
            "v1.2",
            "1.1.9",
            "cli/v1.0.0",
            "cli/v1",
            "web/v1.1.0",
            "@example/cli2@1.1.0",
            "2026.11.30",
            "nightly",
            "v1.1.5+build",
        ];
        for (tag, expected) in [
            ("v1.2.0", Some("v1.1.0")),
            ("cli/v1.2.0", Some("cli/v1.0.0")),
            ("@example/cli2@1.2.0", Some("@example/cli2@1.1.0")),
            ("2026.12.1", Some("2026.11.30")),
            ("api/v1.2.0", None),
            ("nightly", None),
            ("release", None),
        ] {
            assert_eq!(before(tag, &tags), expected.map(str::to_owned), "{tag}");
        }
    }
}
