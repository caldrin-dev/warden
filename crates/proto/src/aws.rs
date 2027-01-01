//! Commercial AWS IAM role identifiers, operator-selected grant limits and the
//! catalog of services and operations.
use crate::{ParseError, Window};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

pub mod catalog;
#[cfg(test)]
mod tests;
pub mod tool;

/// The domain of every host that a launch to AWS can call.
pub const DOMAIN: &str = "amazonaws.com";

/// The origin of every launch to AWS, by which the broker and the launcher know one. Nothing is
/// sent there: each call names its own host under [`DOMAIN`].
pub const ORIGIN: &str = "https://amazonaws.com";

/// The header in which the launcher says the region that the tool signed for. Like
/// [`SCOPE_SERVICE`], it is only for the broker's classifier and must never be forwarded.
pub const SCOPE_REGION: &str = "x-warden-aws-region";
/// The header in which the launcher says the service that the tool signed for.
pub const SCOPE_SERVICE: &str = "x-warden-aws-service";

/// The calls to AWS that an agent asks for ahead, as the action `aws` of an
/// [`OperationPermission`](crate::permissions::OperationPermission). They have only names: the
/// broker finds out what limits the credential of such a call and what it can do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskedCalls {
    /// The service, as IAM names it or by the start of its hosts.
    pub service: String,
    /// The operation by its name at AWS. For a call without one that warden does not know, the
    /// method, the path and the names of the fields of its query.
    pub operation: String,
    /// The start of the hosts of the service, if its name means several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}

/// An IAM role in the commercial AWS partition.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RoleArn(String);

impl FromStr for RoleArn {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid =
            || ParseError::new("AWS role", "expected an IAM role ARN in the aws partition");
        let (account, path) = value
            .strip_prefix("arn:aws:iam::")
            .and_then(|s| s.split_once(":role/"))
            .ok_or_else(invalid)?;
        let name = path.rsplit('/').next().ok_or_else(invalid)?;
        if account.len() != 12
            || !account.bytes().all(|b| b.is_ascii_digit())
            || path.len() - name.len() > 511
            || path.split('/').any(str::is_empty)
            || !path.bytes().all(|b| b.is_ascii_graphic())
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
        {
            return Err(invalid());
        }
        Ok(Self(value.to_owned()))
    }
}

impl RoleArn {
    /// Exact configured IAM role, including the path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The ID of the account that the role is in.
    #[must_use]
    pub fn account(&self) -> &str {
        self.0.split(':').nth(4).unwrap_or_default()
    }

    /// The role's name, without its path.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or_default()
    }
}

impl Window {
    /// Parse the operator's maximum AWS grant duration.
    ///
    /// # Errors
    /// Rejects unsupported windows, including a one-shot use.
    pub fn aws_max(value: &str) -> Result<Self, ParseError> {
        match value {
            "15m" => Ok(Self::M15),
            "30m" => Ok(Self::M30),
            "1h" => Ok(Self::H1),
            "4h" => Ok(Self::H4),
            "1d" => Ok(Self::D1),
            "7d" => Ok(Self::D7),
            "30d" => Ok(Self::D30),
            _ => Err(ParseError::new(
                "AWS window",
                "expected 15m, 30m, 1h, 4h, 1d, 7d or 30d",
            )),
        }
    }
}
