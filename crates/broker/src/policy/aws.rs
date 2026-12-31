//! An AWS role that warden can log in to. It holds no AWS secret: warden signs a pass for the
//! target with its own issuer, and AWS exchanges that for a short-lived credential.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use reqwest::Client;
use warden_broker_proto::aws::RoleArn;
use warden_broker_proto::aws_policy::PolicyDocument;
use warden_broker_proto::{TargetName, Window, is_hidden_char};
use zeroize::Zeroizing;

use super::{Listing, PolicyError, digest_parts};
use crate::github_http;
use crate::issuer::Issuer;

/// The most regions that a target can have.
const MAX_REGIONS: usize = 16;
/// The most operations that `whole_role` can list.
const MAX_WHOLE_ROLE: usize = 64;

/// The fields of the item, by label.
pub(super) const FIELDS: &[&str] = &[
    "role_arn",
    "regions",
    "whole_role",
    "service",
    "return_body",
    "max_window",
    "policy",
    "custom",
    "sensitive",
    "list",
    "description",
];

/// Makes the target of a valid item, for the issuer that signs and the client that calls.
pub(crate) type Make = Box<dyn FnOnce(Arc<Issuer>, Client) -> AwsTarget + Send>;

/// A validated AWS role, with the issuer that signs warden in to it. Both come from one read, so
/// a pass is signed by the issuer that [`Self::destination`] names.
#[derive(Clone)]
pub struct AwsTarget {
    /// The operator's name for it, which the subject of its passes has.
    pub name: TargetName,
    /// The role to log in to.
    pub role: RoleArn,
    /// The regions that calls may go to: 1 to 16, of which the first is the default.
    pub regions: Vec<String>,
    /// The operations, as `service:Operation`, that are sent without a session policy.
    pub whole_role: Vec<String>,
    /// What an approval is bound to: the item, the issuer's URL, the role, the regions and
    /// `whole_role`, in any order. It does not cover a field that only a native controller reads.
    pub destination: String,
    /// The issuer that signs its passes.
    pub issuer: Arc<Issuer>,
    /// HTTPS only, with no proxy, redirect or retry. The targets of one backend share it.
    pub client: Client,
    /// For a native controller: the service that it may call, by its endpoint prefix, which is
    /// also its signing name.
    pub service: Option<String>,
    /// For a native controller: whether it gets the service's answer.
    pub return_body: bool,
    /// For a native controller: the longest window.
    pub max_window: Window,
    /// For a native controller: a preset session policy.
    pub policy: Option<PolicyDocument>,
    /// For a native controller: whether it may ask for its own actions.
    pub custom: bool,
    /// Whether the operator marked it as sensitive.
    operator_sensitive: bool,
    /// How much of it a listing shows.
    pub listing: Listing,
    /// One line about it.
    pub description: Option<String>,
}

impl fmt::Debug for AwsTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsTarget")
            .field("name", &self.name)
            .field("role", &self.role)
            .field("regions", &self.regions)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl AwsTarget {
    /// Read the target `name` of the item `id`. `field` gives a field by its label, if the item
    /// has it. What it returns makes the target, once there is an issuer to sign for it.
    ///
    /// # Errors
    /// What `field` gives, or [`PolicyError::Invalid`] naming the field that cannot be used.
    pub(crate) fn parse(
        name: &TargetName,
        id: &str,
        mut field: impl FnMut(&str) -> Result<Option<Zeroizing<String>>, PolicyError>,
    ) -> Result<Make, PolicyError> {
        let invalid = |field: &str, reason: &str| PolicyError::Invalid {
            item: name.to_string(),
            field: field.to_owned(),
            reason: reason.to_owned(),
        };
        let bad = |label: &str| invalid(label, "invalid value");
        let mut required = |label: &str| {
            field(label)?
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| invalid(label, "missing or blank"))
        };
        let role: RoleArn = required("role_arn")?.parse().map_err(|_| bad("role_arn"))?;
        let regions = regions(&required("regions")?).ok_or_else(|| {
            invalid(
                "regions",
                "must be 1 to 16 different regions such as eu-west-1, with one space between them",
            )
        })?;
        let max_window =
            Window::aws_max(&required("max_window")?).map_err(|_| bad("max_window"))?;
        let whole_role = match field("whole_role")? {
            None => Vec::new(),
            Some(text) => operations(&text).ok_or_else(|| {
                invalid(
                    "whole_role",
                    "must be 1 to 64 different operations such as sts:GetCallerIdentity, one on \
                     each line",
                )
            })?,
        };
        let policy = field("policy")?
            .map(|text| PolicyDocument::parse(&text))
            .transpose()
            .map_err(|_| bad("policy"))?;
        let custom = field("custom")?.is_some_and(|text| text.trim() == "allow");
        let operator_sensitive = match field("sensitive")?.as_deref().map(|text| text.trim()) {
            None | Some("no") => false,
            Some("yes") => true,
            _ => return Err(bad("sensitive")),
        };
        let listing = Listing::parse(field("list")?.as_deref().map(String::as_str));
        if listing == Listing::Invalid {
            return Err(bad("list"));
        }
        let description = field("description")?.map(|text| text.to_string());
        if description.as_ref().is_some_and(|text| {
            text.len() > 500 || text.chars().any(|c| c.is_control() || is_hidden_char(c))
        }) {
            return Err(bad("description"));
        }
        let service = field("service")?.map(|text| text.to_string());
        if service
            .as_deref()
            .is_some_and(|service| !is_service(service) || !custom || policy.is_some())
        {
            return Err(bad("service"));
        }
        let return_body = match field("return_body")?.as_deref().map(String::as_str) {
            None | Some("no") => false,
            Some("yes") if service.is_some() => true,
            _ => return Err(bad("return_body")),
        };
        let (name, id) = (name.clone(), id.to_owned());
        let mut sorted = whole_role.clone();
        sorted.sort_unstable();
        Ok(Box::new(move |issuer, client| {
            let bound_to = [
                "aws-v2",
                &id,
                issuer.url(),
                role.as_str(),
                &regions.join(" "),
                &sorted.join(" "),
            ];
            Self {
                destination: digest_parts(bound_to),
                name,
                role,
                regions,
                whole_role,
                issuer,
                client,
                service,
                return_body,
                max_window,
                policy,
                custom,
                operator_sensitive,
                listing,
                description,
            }
        }))
    }

    /// An unrestricted role or any unclassified grant requires sensitive approval.
    #[must_use]
    pub fn is_sensitive(&self) -> bool {
        self.operator_sensitive
            || self
                .policy
                .as_ref()
                .is_none_or(PolicyDocument::is_sensitive)
    }

    /// What an operation of a native controller is bound to: [`Self::destination`], and the
    /// fields that only such an operation reads.
    #[must_use]
    pub fn controller_destination(&self) -> String {
        digest_parts([
            "aws-controller-v2",
            self.destination.as_str(),
            self.name.as_str(),
            self.service.as_deref().unwrap_or(""),
            if self.return_body {
                "response"
            } else {
                "receipt"
            },
            &self.max_window.to_string(),
            self.policy.as_ref().map_or("", PolicyDocument::canonical),
            if self.custom { "custom" } else { "preset" },
            if self.is_sensitive() {
                "sensitive"
            } else {
                "normal"
            },
        ])
    }
}

/// A client for AWS: HTTPS only, with no proxy, redirect or retry.
pub(super) fn client() -> Result<Client, PolicyError> {
    github_http::client(None)
        .map_err(|_| PolicyError::Unavailable("no TLS client could be made".to_owned()))
}

/// The regions that `text` names, with one space between them.
fn regions(text: &str) -> Option<Vec<String>> {
    let found: Vec<_> = text.split(' ').collect();
    (found.len() <= MAX_REGIONS && found.iter().all(|region| is_region(region)))
        .then(|| distinct(&found))?
}

/// Whether `text` is a region's name: `^[a-z]{2}(-[a-z]+)+-\d$`, outside the partitions of China
/// and of the US government, whose hosts and accounts are others. It is then one label of a host.
fn is_region(text: &str) -> bool {
    let is_word = |word: &&str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase());
    let parts: Vec<_> = text.split('-').collect();
    let [area, words @ .., number] = parts.as_slice() else {
        return false;
    };
    text.len() <= 32
        && area.len() == 2
        && is_word(area)
        && *area != "cn"
        && !words.is_empty()
        && words.iter().all(is_word)
        && !words
            .first()
            .is_some_and(|word| *word == "gov" || word.starts_with("iso"))
        && matches!(number.as_bytes(), [digit] if digit.is_ascii_digit())
}

/// The operations that `text` lists: `^[a-z0-9-]+:[A-Za-z0-9]+$`, one on each line. A field of
/// one line can have spaces between them instead.
fn operations(text: &str) -> Option<Vec<String>> {
    let found: Vec<_> = text.split_ascii_whitespace().collect();
    let is_operation = |text: &&str| {
        text.split_once(':').is_some_and(|(service, operation)| {
            !service.is_empty()
                && service
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !operation.is_empty()
                && operation.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    };
    ((1..=MAX_WHOLE_ROLE).contains(&found.len()) && found.iter().all(is_operation))
        .then(|| distinct(&found))?
}

/// `texts`, unless two are the same in any case, as IAM reads the name of an action.
fn distinct(texts: &[&str]) -> Option<Vec<String>> {
    let lower: BTreeSet<_> = texts.iter().map(|text| text.to_ascii_lowercase()).collect();
    (lower.len() == texts.len()).then(|| texts.iter().map(|text| (*text).to_owned()).collect())
}

/// Whether `text` can be the prefix of a service's regional host. It is then one label of it.
fn is_service(text: &str) -> bool {
    (1..=63).contains(&text.len())
        && !text.starts_with('-')
        && !text.ends_with('-')
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests;
