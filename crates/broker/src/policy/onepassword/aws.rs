//! AWS issuer and role policy from separate, explicitly tagged Connect items.
use super::{
    ItemSummary, OnePasswordConnect, PolicyError, TargetName, invalid, titled_among, with_tag,
};
use crate::policy::{Listing, SecretValue, digest_parts};
use warden_broker_proto::{Window, aws::RoleArn, aws_policy::PolicyDocument, is_hidden_char};

pub(super) const KEY: &str = "warden:aws";
pub(super) const ROLE_FIELDS: &[&str] = &[
    "role_arn",
    "service",
    "return_body",
    "max_window",
    "policy",
    "custom",
    "sensitive",
    "list",
    "description",
];
pub(super) const TARGET: &str = "warden:aws-target";

/// Long-lived source credentials for a dedicated STS-only principal.
/// Both key components are wiped on drop and excluded from diagnostics.
pub struct AwsKey {
    #[cfg(feature = "testkit")]
    pub(crate) fixture: Option<(String, String)>,
    /// IAM user access key ID.
    pub access_key_id: SecretValue,
    /// IAM user signing secret.
    pub secret_access_key: SecretValue,
    /// Regional STS endpoint selector.
    pub region: String,
    /// Item modification time in Unix seconds when reported by Connect.
    pub updated_at: Option<i64>,
}

/// Operator ceiling for an AWS role. A target never contains source credentials.
pub struct AwsTarget {
    /// Configured regional service prefix and `SigV4` signing name.
    pub service: Option<String>,
    /// The operator explicitly permits passing service results to callers.
    pub return_body: bool,
    /// Stable operator label.
    pub name: TargetName,
    /// Exact role to assume.
    pub role: RoleArn,
    /// Longest operator-approved window.
    pub max_window: Window,
    /// Optional narrowing policy. Absence leaves the role's permissions intact.
    pub policy: Option<PolicyDocument>,
    /// Whether the operator permits custom policies.
    pub custom: bool,
    /// Whether short-window restrictions apply.
    operator_sensitive: bool,
    /// Operator visibility preference.
    pub listing: Listing,
    /// Optional single-line explanation.
    pub description: Option<String>,
}

impl AwsKey {
    pub(crate) fn destination(&self, target: &AwsTarget) -> String {
        digest_parts([
            "aws-controller-v1",
            self.region.as_str(),
            self.access_key_id.expose(),
            self.secret_access_key.expose(),
            &target.destination_digest(),
        ])
    }
}

impl AwsTarget {
    /// An unrestricted role or any unclassified grant requires sensitive approval.
    #[must_use]
    pub fn is_sensitive(&self) -> bool {
        self.operator_sensitive
            || self
                .policy
                .as_ref()
                .is_none_or(PolicyDocument::is_sensitive)
    }

    /// Bind the authorization to all fields that affect AWS privileges.
    #[must_use]
    pub fn destination_digest(&self) -> String {
        digest_parts([
            "aws-v1",
            self.service.as_deref().unwrap_or(""),
            if self.return_body {
                "response"
            } else {
                "receipt"
            },
            self.name.as_str(),
            self.role.as_str(),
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

fn commercial(region: &str) -> bool {
    let Some((prefix, n)) = region.rsplit_once('-') else {
        return false;
    };
    let Some((area, rest)) = prefix.split_once('-') else {
        return false;
    };
    region.len() <= 32
        && n.len() == 1
        && n.bytes().all(|b| b.is_ascii_digit())
        && area.len() == 2
        && area != "cn"
        && area.bytes().all(|b| b.is_ascii_lowercase())
        && rest
            .split('-')
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase()))
        && !rest.starts_with("gov-")
        && !rest.starts_with("iso")
}

impl OnePasswordConnect {
    pub(super) async fn read_aws_key(
        &self,
        items: &[ItemSummary],
    ) -> Result<Option<AwsKey>, PolicyError> {
        let sources = with_tag(items, KEY)?;
        let source = match sources.as_slice() {
            [] => return Ok(None),
            [one] => one,
            _ => return Err(invalid("AWS", "issuer", "more than one source credential")),
        };
        let mut item = self.provider_item(KEY, &source.title, &source.id).await?;
        let id = item.required("access_key_id")?;
        if id.len() != 20
            || !id.starts_with("AKIA")
            || !id
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return Err(invalid(
                "AWS",
                "access_key_id",
                "expected an IAM user key ID",
            ));
        }
        let secret = item.required("secret_access_key")?;
        if secret.len() != 40
            || !secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+'))
        {
            return Err(invalid("AWS", "secret_access_key", "invalid signing key"));
        }
        let region = item.required("region")?.to_string();
        if !commercial(&region) {
            return Err(invalid("AWS", "region", "invalid commercial AWS region"));
        }
        let updated_at = item
            .updated
            .and_then(|t| t.parse::<jiff::Timestamp>().ok())
            .map(jiff::Timestamp::as_second);
        Ok(Some(AwsKey {
            #[cfg(feature = "testkit")]
            fixture: self.aws_fixture.as_deref().cloned(),
            access_key_id: SecretValue::new(id),
            secret_access_key: SecretValue::new(secret),
            region,
            updated_at,
        }))
    }

    pub(super) async fn read_aws_target(
        &self,
        name: &TargetName,
    ) -> Result<AwsTarget, PolicyError> {
        let summary = titled_among(
            &self.summaries().await?,
            TARGET,
            name.as_str(),
            "an AWS target",
        )?
        .ok_or_else(|| PolicyError::NotFound(name.to_string()))?;
        self.read_aws_item(name, &summary.id).await
    }

    pub(super) async fn read_aws_item(
        &self,
        name: &TargetName,
        id: &str,
    ) -> Result<AwsTarget, PolicyError> {
        let mut item = self.provider_item(TARGET, name.as_str(), id).await?;
        item.check_labels(ROLE_FIELDS)?;
        let bad = |label| invalid(name.as_str(), label, "invalid value");
        let role = item
            .required("role_arn")?
            .parse()
            .map_err(|_| bad("role_arn"))?;
        let max_window =
            Window::aws_max(&item.required("max_window")?).map_err(|_| bad("max_window"))?;
        let policy = item
            .optional("policy")?
            .map(|v| PolicyDocument::parse(&v))
            .transpose()
            .map_err(|_| bad("policy"))?;
        let custom = item
            .optional("custom")?
            .is_some_and(|v| v.trim() == "allow");
        let sensitive = match item.optional("sensitive")?.as_deref().map(|v| v.trim()) {
            None | Some("no") => false,
            Some("yes") => true,
            _ => return Err(bad("sensitive")),
        };
        let listing = Listing::parse(item.optional("list")?.as_deref().map(String::as_str));
        if listing == Listing::Invalid {
            return Err(bad("list"));
        }
        let description = item.optional("description")?.map(|v| v.to_string());
        if description.as_ref().is_some_and(|v| {
            v.len() > 500 || v.chars().any(|c| c.is_control() || is_hidden_char(c))
        }) {
            return Err(bad("description"));
        }
        let service = item.optional("service")?.map(|v| v.to_string());
        if service.as_deref().is_some_and(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || !custom
                || policy.is_some()
        }) {
            return Err(bad("service"));
        }
        let return_body = match item.optional("return_body")?.as_deref().map(String::as_str) {
            None | Some("no") => false,
            Some("yes") if service.is_some() => true,
            _ => return Err(bad("return_body")),
        };
        Ok(AwsTarget {
            return_body,
            service,
            name: name.clone(),
            role,
            max_window,
            policy,
            custom,
            operator_sensitive: sensitive,
            listing,
            description,
        })
    }
}
