//! A tailnet that warden can make calls to. It holds no secret: warden signs a pass for the
//! parent identity instead.

use reqwest::{Client, Url};
use warden_broker_proto::is_hidden_char;
use zeroize::Zeroizing;

use super::{PolicyError, digest_parts};
use crate::github_http;

/// Where Tailscale's API is, unless the item says otherwise.
const ORIGIN: &str = "https://api.tailscale.com";
/// The longest description, in bytes.
const MAX_DESCRIPTION: usize = 256;

/// The fields of the item, by label.
pub(super) const FIELDS: &[&str] = &["tailnet", "parent", "origin", "description"];

/// A validated tailnet.
#[derive(Debug, Clone)]
pub struct TailscaleTarget {
    /// The tailnet's name or ID, which paths name and the owner sees.
    pub tailnet: String,
    /// The client ID of the parent identity, whose scopes and tags are the most that warden
    /// can give a call.
    pub parent: String,
    /// Where the API is.
    pub origin: Url,
    /// HTTPS only, with no proxy, redirect or retry.
    pub client: Client,
    /// What an approval and a rule are bound to: the item, the origin, the tailnet and the
    /// parent.
    pub destination: String,
}

impl TailscaleTarget {
    /// The target of the item `id`, titled `name`. `ca_pem` holds the only CAs to trust, for a
    /// server that stands in for Tailscale; `None` trusts those of the system.
    ///
    /// # Errors
    /// [`PolicyError::Invalid`] naming the field that cannot be used, or
    /// [`PolicyError::Unavailable`] if no TLS client can be made.
    pub fn new(
        name: &str,
        id: &str,
        tailnet: &str,
        parent: &str,
        origin: &str,
        ca_pem: Option<&[u8]>,
    ) -> Result<Self, PolicyError> {
        if !is_tailnet(tailnet) {
            return Err(invalid(
                name,
                "tailnet",
                "must be the name or ID of a tailnet: letters, digits, dots and hyphens",
            ));
        }
        if !is_identity_id(parent) {
            return Err(invalid(
                name,
                "parent",
                "must be the client ID of a federated identity: letters, digits and hyphens",
            ));
        }
        let url = Url::parse(origin)
            .ok()
            .filter(|url| url.scheme() == "https" && url.origin().ascii_serialization() == origin)
            .ok_or_else(|| {
                let reason = "must be a canonical https origin, without a path or a slash at the \
                              end";
                invalid(name, "origin", reason)
            })?;
        let client = github_http::client(ca_pem)
            .map_err(|_| PolicyError::Unavailable("no TLS client could be made".to_owned()))?;
        Ok(Self {
            tailnet: tailnet.to_owned(),
            parent: parent.to_owned(),
            origin: url,
            client,
            destination: digest_parts(["tailscale-v1", id, origin, tailnet, parent]),
        })
    }

    /// The target of the item `id`, titled `name`. `field` gives a field by its label, if the
    /// item has it.
    pub(super) fn parse(
        name: &str,
        id: &str,
        mut field: impl FnMut(&str) -> Result<Option<Zeroizing<String>>, PolicyError>,
    ) -> Result<Self, PolicyError> {
        let mut required = |label: &str| {
            field(label)?
                .ok_or_else(|| invalid(name, label, "missing"))
                .map(|value| value.to_string())
        };
        let (tailnet, parent) = (required("tailnet")?, required("parent")?);
        if let Some(text) = field("description")?
            && (text.len() > MAX_DESCRIPTION || text.chars().any(is_hidden_char))
        {
            let reason = "must be one line of at most 256 bytes, without hidden characters";
            return Err(invalid(name, "description", reason));
        }
        let origin = field("origin")?;
        let origin = origin.as_ref().map_or(ORIGIN, |text| text.as_str());
        Self::new(name, id, &tailnet, &parent, origin, None)
    }
}

fn invalid(item: &str, field: &str, reason: &str) -> PolicyError {
    PolicyError::Invalid {
        item: item.to_owned(),
        field: field.to_owned(),
        reason: reason.to_owned(),
    }
}

/// Whether `text` can be the client ID of an identity. It is then safe in a path and a form.
pub(crate) fn is_identity_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Whether `text` can be a tailnet. It is then one segment of a path: a URL drops one of dots
/// alone.
fn is_tailnet(text: &str) -> bool {
    (1..=253).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        && text.bytes().any(|byte| byte != b'.')
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::TailscaleTarget;
    use crate::policy::PolicyError;

    const PARENT: &str = "TexampleCNTRL-k1CNTRL";

    fn parse(id: &str, fields: &[(&str, &str)]) -> Result<TailscaleTarget, PolicyError> {
        TailscaleTarget::parse("tailnet-01", id, |label| {
            let found = fields.iter().find(|(name, _)| *name == label);
            Ok(found.map(|(_, value)| Zeroizing::new((*value).to_owned())))
        })
    }

    #[test]
    fn a_target_without_an_origin_is_tailscales() {
        let fields = [("tailnet", "example.ts.net"), ("parent", PARENT)];
        let target = parse("item", &fields).unwrap();
        assert_eq!(target.origin.as_str(), "https://api.tailscale.com/");
        assert_eq!(target.tailnet, "example.ts.net");
        assert_eq!(target.parent, PARENT);
    }

    #[test]
    fn the_destination_changes_with_each_part_and_not_with_the_description() {
        let destination = |id: &str, tailnet: &str, parent: &str, more: &[(&str, &str)]| {
            let fields = [&[("tailnet", tailnet), ("parent", parent)], more].concat();
            parse(id, &fields).unwrap().destination
        };
        let base = destination("item", "example.ts.net", PARENT, &[]);
        let described = [("description", "the lab")];
        assert_eq!(
            destination("item", "example.ts.net", PARENT, &described),
            base
        );
        for other in [
            destination("other", "example.ts.net", PARENT, &[]),
            destination("item", "other.ts.net", PARENT, &[]),
            destination("item", "example.ts.net", "k2CNTRL", &[]),
            destination(
                "item",
                "example.ts.net",
                PARENT,
                &[("origin", "https://api.example.org")],
            ),
        ] {
            assert_ne!(other, base);
        }
    }

    #[test]
    fn a_field_that_cannot_be_used_is_named() {
        let long = "a".repeat(257);
        for (field, value) in [
            ("tailnet", ""),
            ("tailnet", ".."),
            ("tailnet", "example/keys"),
            ("tailnet", "example?all"),
            ("tailnet", "example%2e"),
            ("tailnet", long.as_str()),
            ("parent", ""),
            ("parent", "k1&jwt=x"),
            ("parent", "../k1"),
            ("parent", long.as_str()),
            ("origin", "http://api.example.org"),
            ("origin", "https://api.example.org/"),
            ("origin", "https://user@api.example.org"),
            ("origin", "https://API.example.org"),
            ("origin", ""),
            ("description", "two\nlines"),
            ("description", long.as_str()),
        ] {
            let mut fields = vec![(field, value)];
            for (label, good) in [("tailnet", "example.ts.net"), ("parent", PARENT)] {
                if label != field {
                    fields.push((label, good));
                }
            }
            let error = parse("item", &fields).unwrap_err();
            assert!(
                matches!(&error, PolicyError::Invalid { field: named, .. } if named == field),
                "{field} {value:?}: {error}"
            );
        }
        let missing = parse("item", &[("tailnet", "example.ts.net")]).unwrap_err();
        assert!(missing.to_string().contains("parent"), "{missing}");
    }
}
