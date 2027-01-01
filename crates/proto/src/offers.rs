//! Wire types of what the broker offers an agent: the targets, secrets and
//! GitHub, signing and release capabilities it may ask for. They carry names
//! and limits only, never a credential, a host key or a secret value.
//!
//! Unknown fields are ignored on purpose, and every enum has an `Unknown`
//! variant for a value it does not know, so an older client still reads the
//! answer of a newer broker. The broker never sends `Unknown`.

use serde::{Deserialize, Serialize};

use crate::github_permissions::GrantedPermissions;
use crate::release::RepoName;
use crate::{SecretName, TargetName, UnixUser, Window};

/// Everything the broker offers this agent, as `GET /v1/offers` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offers {
    /// Shared maximum grant window, when the broker supports a single range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_window_max: Option<Window>,
    /// SSH targets listed as `full` or `name`.
    pub ssh_targets: Vec<SshTargetOffer>,
    /// API secrets listed as `full` or `name`.
    pub api_secrets: Vec<ApiSecretOffer>,
    /// Whether GitHub tokens can be asked for.
    pub github: GithubOffer,
    /// Whether commit signing can be asked for.
    pub commit_signing: Availability,
    /// Whether releases can be asked for.
    pub releases: Availability,
    /// The tailnets that warden can make calls to. A broker without one leaves this out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tailscale: Vec<TailscaleOffer>,
    /// Catalog-bound Cloudflare accounts, independent of issuer health.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cloudflare: Vec<CloudflareOffer>,
    /// The AWS roles that warden can make calls with. A broker without one leaves this out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws: Vec<AwsOffer>,
    /// The names of the AWS targets that this agent is enrolled to launch at, also of those that
    /// are not listed: a launch chooses its target by them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_launches: Vec<TargetName>,
    /// The parts that could not be read; the rest of the answer is complete.
    pub unavailable: Vec<OfferPart>,
}

impl Offers {
    /// The request path, relative to the broker's base URL.
    #[must_use]
    pub const fn path() -> &'static str {
        "v1/offers"
    }
}

/// One SSH target. `destination` is `None` for a target listed as `name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshTargetOffer {
    /// The target's name.
    pub name: TargetName,
    /// The users an agent may ask for.
    pub users: Vec<UnixUser>,
    /// Legacy target maximum. Superseded by [`Offers::grant_window_max`] when set.
    pub max_window: Window,
    /// How the broker gives access.
    pub mode: SshModeName,
    /// Where the target is, when the listing shows it.
    pub destination: Option<Destination>,
}

/// How the broker gives access to a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshModeName {
    /// A short-lived SSH certificate.
    Cert,
    /// The broker relays the connection.
    Relay,
    /// A value this version does not know, from a newer broker.
    #[serde(other)]
    Unknown,
}

/// The host and port of a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    /// The host name or address.
    pub host: String,
    /// The port.
    pub port: u16,
}

/// One API secret. `origin` is `None` for a secret listed as `name`. The
/// secret value is never part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiSecretOffer {
    /// The secret's name.
    pub name: SecretName,
    /// The upstream origin, when the listing shows it.
    pub origin: Option<String>,
    /// The HTTP methods that can be asked for, or only
    /// [`ANY_METHOD`](crate::ANY_METHOD).
    pub methods: Vec<String>,
    /// The path prefix the secret allows.
    pub path_prefix: String,
    /// Limits nothing: earlier CLIs require it. See [`Offers::grant_window_max`].
    pub max_window: Window,
}

/// Whether GitHub tokens can be asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubOffer {
    /// Whether a GitHub App is configured.
    pub configured: bool,
    /// Legacy GitHub maximum. Superseded by [`Offers::grant_window_max`] when set.
    pub max_window: Option<Window>,
    /// The permissions a grant holds unless the request names more, when configured
    /// and readable. Read leniently, so that a name a newer broker knows does not
    /// fail an older CLI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_permissions: Option<GrantedPermissions>,
    /// The permissions an agent may ask for beyond the default, when the owner
    /// listed any and they are readable. Sensitive ones are marked by
    /// [`is_sensitive`](crate::github_permissions::is_sensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_permissions: Option<GrantedPermissions>,
    /// Whether the owner set no limit: an agent may then ask for any permission that the
    /// GitHub App's installation holds, and `extra_permissions` is absent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any_extra_permission: bool,
}

/// One tailnet, with the most that a call to it can be given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleOffer {
    /// The target's name.
    pub name: TargetName,
    /// The tailnet's name or ID.
    pub tailnet: String,
    /// The scopes that a call can be given. Empty while `read_at` is `None`.
    pub scopes: Vec<String>,
    /// The tags that a call can be given. Empty while `read_at` is `None`.
    pub tags: Vec<String>,
    /// When the broker last read the scopes and tags at Tailscale, Unix seconds. `None` if it
    /// has not yet: they are then unknown.
    pub read_at: Option<i64>,
}

impl TailscaleOffer {
    /// How often a broker reads the scopes and tags, in seconds. Much older ones are those of a
    /// broker that cannot read them any more.
    pub const REFRESH_SECS: i64 = 600;
}

/// Whether a capability exists on this broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Availability {
    /// True when the capability can be asked for.
    pub available: bool,
}

/// Public identifiers for selecting a Cloudflare target and checking a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareOffer {
    pub name: TargetName,
    pub account: String,
}

/// One AWS role. `destination` is `None` for a target listed as `name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsOffer {
    /// The target's name, which a tool gives as its profile.
    pub name: TargetName,
    /// Where its calls go, when the listing shows it.
    pub destination: Option<AwsDestination>,
}

/// Where the calls of an AWS target go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsDestination {
    /// The number of the account.
    pub account: String,
    /// The role's name.
    pub role: String,
    /// The regions that a call may go to. The first is the default.
    pub regions: Vec<String>,
}

/// A part of [`Offers`] that can fail to be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfferPart {
    /// `ssh_targets`.
    SshTargets,
    /// `api_secrets`.
    ApiSecrets,
    /// `github`.
    Github,
    /// `commit_signing`.
    CommitSigning,
    /// `releases`.
    Releases,
    /// `tailscale`.
    Tailscale,
    /// `cloudflare`.
    Cloudflare,
    /// `aws`.
    Aws,
    /// A value this version does not know, from a newer broker.
    #[serde(other)]
    Unknown,
}

/// What the broker offers for one repository, as
/// `GET /v1/offers/repository/{owner}/{name}` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryOffer {
    /// Account-specific policy, only for a covered repository with explicit owner routing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_permissions: Option<Box<GithubOffer>>,
    /// The repository asked about.
    pub repository: RepoName,
    /// Whether the agent App covers it.
    pub github_token: GithubTokenStatus,
    /// Whether commit signing is available (machine-wide, repeated here).
    pub commit_signing: bool,
    /// Whether the repository can be released.
    pub release: ReleaseStatus,
}

/// What the broker says, with `429`, when an agent has asked about as many
/// repositories as it may for now. Repositories asked about in the last few
/// minutes are still answered.
pub const REPOSITORY_QUESTIONS_LIMIT: &str = "this agent has asked about too many repositories; \
                                              try again within an hour";

impl RepositoryOffer {
    /// The request path for `repo`, relative to the broker's base URL. Both
    /// parts are validated by [`RepoName`], so nothing needs encoding.
    #[must_use]
    pub fn path(repo: &RepoName) -> String {
        format!("v1/offers/repository/{repo}")
    }
}

/// Whether the agent App covers a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GithubTokenStatus {
    /// The App covers the repository.
    Covered,
    /// The App does not cover it.
    NotCovered,
    /// No GitHub App is configured.
    NotConfigured,
    /// The broker could not tell.
    Unavailable,
    /// A value this version does not know, from a newer broker.
    #[serde(other)]
    Unknown,
}

/// Whether a repository can be released.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseStatus {
    /// A release signing key names it and a release App exists.
    Ready,
    /// No release signing key names it.
    NoKey,
    /// No release App is configured.
    NoReleaseApp,
    /// The broker could not tell.
    Unavailable,
    /// A value this version does not know, from a newer broker.
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test that reads past the end must fail"
)]
mod tests {
    use super::*;

    const OFFERS: &str = r#"{
        "ssh_targets": [
            { "name": "web-01", "users": ["deploy"], "max_window": "1h",
              "mode": "cert", "destination": { "host": "web-01.example.internal", "port": 22 } },
            { "name": "switch-01", "users": ["admin"], "max_window": "30m",
              "mode": "relay", "destination": null }
        ],
        "api_secrets": [
            { "name": "home-api", "origin": "https://home-api.example.internal",
              "methods": ["GET"], "path_prefix": "/api/", "max_window": "1h" }
        ],
        "github": { "configured": true, "max_window": "30d" },
        "commit_signing": { "available": true },
        "releases": { "available": true },
        "unavailable": ["api_secrets"]
    }"#;

    const REPOSITORY: &str = r#"{
        "repository": "example-org/example-repo",
        "github_token": "covered",
        "commit_signing": true,
        "release": "ready"
    }"#;

    #[test]
    fn offers_round_trip() {
        let offers: Offers = serde_json::from_str(OFFERS).unwrap();
        assert_eq!(offers.ssh_targets.len(), 2);
        assert_eq!(offers.ssh_targets[0].mode, SshModeName::Cert);
        assert_eq!(offers.ssh_targets[0].max_window, Window::H1);
        assert_eq!(offers.ssh_targets[1].destination, None);
        assert_eq!(offers.github.max_window, Some(Window::D30));
        assert_eq!(offers.unavailable, [OfferPart::ApiSecrets]);
        let expected: serde_json::Value = serde_json::from_str(OFFERS).unwrap();
        assert_eq!(serde_json::to_value(&offers).unwrap(), expected);
    }

    #[test]
    fn repository_offer_round_trip() {
        let offer: RepositoryOffer = serde_json::from_str(REPOSITORY).unwrap();
        assert_eq!(offer.github_token, GithubTokenStatus::Covered);
        assert_eq!(offer.release, ReleaseStatus::Ready);
        let expected: serde_json::Value = serde_json::from_str(REPOSITORY).unwrap();
        assert_eq!(serde_json::to_value(&offer).unwrap(), expected);
    }

    #[test]
    fn enum_spellings() {
        fn spell<T: Serialize>(value: &T) -> String {
            serde_json::to_string(value).unwrap()
        }
        assert_eq!(spell(&GithubTokenStatus::NotCovered), r#""not_covered""#);
        assert_eq!(spell(&ReleaseStatus::NoReleaseApp), r#""no_release_app""#);
        assert_eq!(spell(&OfferPart::ApiSecrets), r#""api_secrets""#);
        assert_eq!(spell(&SshModeName::Relay), r#""relay""#);
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let with_extra = REPOSITORY.replace('{', r#"{ "newer": 1,"#);
        let offer: RepositoryOffer = serde_json::from_str(&with_extra).unwrap();
        assert!(offer.commit_signing);
        let with_extra = OFFERS.replacen('{', r#"{ "newer": {"x": 1},"#, 1).replace(
            r#""configured": true,"#,
            r#""configured": true, "newer": 2,"#,
        );
        serde_json::from_str::<Offers>(&with_extra).unwrap();
    }

    #[test]
    fn unknown_values_are_read() {
        let newer = OFFERS
            .replace(r#""mode": "relay""#, r#""mode": "tunnel""#)
            .replace(
                r#""unavailable": ["api_secrets"]"#,
                r#""unavailable": ["api_secrets", "webhooks"]"#,
            );
        let offers: Offers = serde_json::from_str(&newer).unwrap();
        assert_eq!(offers.ssh_targets[1].mode, SshModeName::Unknown);
        assert_eq!(
            offers.unavailable,
            [OfferPart::ApiSecrets, OfferPart::Unknown]
        );
        let newer = REPOSITORY
            .replace(r#""covered""#, r#""suspended""#)
            .replace(r#""ready""#, r#""frozen""#);
        let offer: RepositoryOffer = serde_json::from_str(&newer).unwrap();
        assert_eq!(offer.github_token, GithubTokenStatus::Unknown);
        assert_eq!(offer.release, ReleaseStatus::Unknown);
    }

    #[test]
    fn paths() {
        assert_eq!(Offers::path(), "v1/offers");
        let repo = RepoName::try_from("example-org/example-repo".to_owned()).unwrap();
        assert_eq!(
            RepositoryOffer::path(&repo),
            "v1/offers/repository/example-org/example-repo"
        );
    }
}
