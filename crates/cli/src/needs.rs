//! The permissions that an agent names on the command line, in the same words for `warden
//! request` and `warden check`, and the file that lists several.

use anyhow::{Result, bail, ensure};
use clap::Args;
use clap::builder::{NonEmptyStringValueParser, TypedValueParser};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::OnceCell;
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::offers::{OfferPart, Offers};
use warden_broker_proto::permissions::{Need, Needs};
use warden_broker_proto::release::{CommitId, ReleaseCount, ReleaseTag, RepoName};
use warden_broker_proto::{Access, GithubTokenAccess, SecretName, TargetName, UnixUser, Window};

use crate::cli::parse_permissions;
use crate::request::default_window;
use crate::{EXIT_ERROR, EXIT_USAGE, Exit, client, http, list};

mod aws;
mod calls;
mod cloudflare;
mod nomad;
mod tailscale;
pub(crate) use cloudflare::CloudflareNeed;

pub(crate) use aws::AwsNeed;
pub(crate) use calls::{Launches, command as calls_command};
pub(crate) use nomad::NomadNeed;
pub(crate) use tailscale::TailscaleNeed;

/// A request that no agent makes and that the broker lists to none.
pub(crate) const APP_CALL: &str = "one call of a trusted app";

/// An account on a target.
#[derive(Debug, Args)]
pub(crate) struct SshNeed {
    /// Target name.
    pub target: TargetName,
    /// Unix account to log in as.
    #[arg(long)]
    pub user: UnixUser,
    /// Requested duration, 1m to 365d (for example 2h30m).
    #[arg(long = "for", default_value = "15m")]
    pub window: Window,
}

/// Calls with an API secret.
#[derive(Debug, Args)]
pub(crate) struct ApiNeed {
    /// Secret name.
    pub secret: SecretName,
    /// Methods to allow, comma separated; the broker refuses any the secret does
    /// not allow (default: the read-only ones of those it lists, or GET for a
    /// secret that lists none).
    #[arg(long, value_delimiter = ',', value_parser = method_parser())]
    pub methods: Option<Vec<String>>,
    /// Limit the grant to this path prefix (default: the secret's).
    #[arg(long)]
    pub path: Option<String>,
    /// Requested duration, 1m to 365d (for example 2h30m).
    #[arg(long = "for", default_value = "15m")]
    pub window: Window,
}

/// Commit signing.
#[derive(Debug, Args)]
pub(crate) struct SigningNeed {
    /// Requested duration, 1m to 365d (for example 2h30m).
    #[arg(long = "for", default_value = "30d")]
    pub window: Window,
}

/// GitHub tokens for some repositories.
#[derive(Debug, Args)]
pub(crate) struct GithubNeed {
    /// The repositories, `owner/name`: at least one, at most 10.
    #[arg(required = true)]
    pub repositories: Vec<RepoName>,
    /// Requested duration, 1m to 365d (default 30d, or 15m with sensitive extras).
    #[arg(long = "for")]
    pub window: Option<Window>,
    /// Permissions to ask for beyond the owner's default, as `name:level`
    /// joined with commas, such as `checks:read,actions:read`: any that the GitHub
    /// App holds, unless the owner set a limit, which `warden list` shows. The
    /// owner sees them marked on the approval page. Once approved, every session
    /// of this agent has them.
    #[arg(long, value_parser = parse_permissions)]
    pub extra_permissions: Option<PermissionSet>,
}

/// A release of one tag at one commit, or the next releases of a repository.
#[derive(Debug, Args)]
pub(crate) struct ReleaseNeed {
    /// The repository, `owner/name`.
    pub repository: RepoName,
    /// The tag to release, such as v1.2.3, 2026.12.1 or cli/v1.2.0.
    #[arg(required_unless_present = "next", conflicts_with = "next")]
    pub tag: Option<ReleaseTag>,
    /// The commit the tag points at: 40 lowercase hex characters. The owner is
    /// warned when it is not on the repository's default branch.
    #[arg(long, required_unless_present = "next", conflicts_with = "next")]
    pub commit: Option<CommitId>,
    /// Ask ahead for the next releases, from 1 to 20, before there is a tag or a commit. Needs
    /// --for.
    #[arg(long, value_name = "N", requires = "window")]
    pub next: Option<ReleaseCount>,
    /// Requested duration, 1m to 365d (default 1d for one release).
    #[arg(long = "for")]
    pub window: Option<Window>,
}

/// The broker takes methods in upper case.
fn method_parser() -> impl TypedValueParser<Value = String> {
    NonEmptyStringValueParser::new().map(|method| method.trim().to_ascii_uppercase())
}

// Each gives the access it names, and for how long.

impl SshNeed {
    pub(crate) fn asked(self, public_key: String) -> (Access, Window) {
        let access = Access::Ssh {
            target: self.target,
            user: self.user,
            public_key,
        };
        (access, self.window)
    }
}

impl ApiNeed {
    pub(crate) fn asked(self) -> (Access, Window) {
        let access = Access::Api {
            secret: self.secret,
            methods: self.methods,
            path_prefix: self.path,
        };
        (access, self.window)
    }
}

impl SigningNeed {
    pub(crate) const fn asked(&self) -> (Access, Window) {
        (Access::CommitSigning {}, self.window)
    }
}

impl GithubNeed {
    /// The default time depends on the permissions.
    ///
    /// # Errors
    /// A usage error if there are too many repositories, or one twice.
    pub(crate) fn asked(self) -> Result<(Access, Window)> {
        let window = self
            .window
            .unwrap_or_else(|| default_window(self.extra_permissions.as_ref()));
        let access = GithubTokenAccess::new(self.repositories, None, self.extra_permissions)
            .map_err(|e| usage(&e))?;
        Ok((Access::GithubToken(access), window))
    }
}

impl ReleaseNeed {
    /// # Errors
    /// A usage error if it neither names one release nor counts the next ones.
    pub(crate) fn asked(self) -> Result<(Access, Window)> {
        let repository = self.repository;
        match (self.tag, self.commit, self.next, self.window) {
            (Some(tag), Some(commit), None, window) => {
                let access = Access::Release {
                    repository,
                    tag,
                    commit,
                };
                Ok((access, window.unwrap_or(Window::D1)))
            }
            (None, None, Some(count), Some(window)) => {
                Ok((Access::ReleasePermission { repository, count }, window))
            }
            _ => Err(usage(
                &"give a tag and --commit, or --next with --for, not a mix",
            )),
        }
    }
}

/// `access` in a few words. They can quote a file, so they are not yet safe to print.
pub(crate) fn describe(access: &Access) -> String {
    match access {
        Access::Ssh { target, user, .. } => format!("ssh {user}@{target}"),
        Access::Api {
            secret,
            methods,
            path_prefix,
        } => {
            let mut what = format!("api {secret}");
            if let Some(methods) = methods {
                what.push(' ');
                what.push_str(&methods.join(","));
            }
            if let Some(path) = path_prefix {
                what.push_str(" under ");
                what.push_str(path);
            }
            what
        }
        Access::CommitSigning {} => "commit signing".to_owned(),
        Access::GithubToken(github) => github.summary(),
        Access::Release {
            repository, tag, ..
        } => format!("release {repository} {tag}"),
        Access::Operation(_) => "one call through warden launch".to_owned(),
        Access::Call(_) => APP_CALL.to_owned(),
        Access::ReleasePermission { repository, count } => count.next_of(repository),
        Access::Permission(permission) => calls::describe(permission),
        Access::TrustedApp(asked) => asked.summary(),
    }
}

/// The needs that `file` lists, or standard input for `-`: a JSON array of what
/// `POST /v1/permissions/check` takes. SSH access may leave out its `public_key`: `key_for`
/// then gives one for the target and the user. A permission for calls of `warden launch` may
/// leave out where they come from and go to, which is then what `here` says, and the `offers` of the
/// broker.
///
/// # Errors
/// If the file cannot be read, or `key_for`, `here` or `offers` fails; a usage error if it is no
/// list of 1 to 20 needs.
pub(crate) async fn from_file(
    file: &str,
    mut key_for: impl AsyncFnMut(&TargetName, &UnixUser) -> Result<String>,
    here: impl Fn() -> Result<Launches>,
    offers: impl AsyncFn() -> Result<Offers>,
) -> Result<Needs> {
    /// What finds the key.
    #[derive(Deserialize)]
    struct Account {
        target: TargetName,
        user: UnixUser,
    }

    let text = http::read_body(None, Some(file))?.unwrap_or_default();
    let mut needs: Vec<Value> = serde_json::from_slice(&text).map_err(|e| usage(&e))?;
    // The broker is asked once for all of them.
    let offered = OnceCell::new();
    for need in &mut needs {
        let Some(access) = need.get_mut("access").and_then(Value::as_object_mut) else {
            continue;
        };
        let kind = access.get("kind").and_then(Value::as_str);
        if kind == Some("permission") {
            let offers = async || offered.get_or_try_init(|| offers()).await;
            calls::fill_in(access, &here, offers).await?;
            continue;
        }
        if kind != Some("ssh") || access.contains_key("public_key") {
            continue;
        }
        let account =
            Account::deserialize(&Value::Object(access.clone())).map_err(|e| usage(&e))?;
        let key = key_for(&account.target, &account.user).await?;
        access.insert("public_key".to_owned(), Value::String(key));
    }
    serde_json::from_value(Value::Array(needs)).map_err(|e| usage(&e))
}

/// The one need of `access` for `window`.
///
/// # Errors
/// A usage error if no request could ask for it.
pub(crate) fn one(access: Access, window: Window) -> Result<Needs> {
    let secs = u32::try_from(window.secs()).map_err(|e| usage(&e))?;
    Needs::try_from(vec![Need { access, secs }]).map_err(|e| usage(&e))
}

/// What the broker offers this agent.
///
/// # Errors
/// If the broker cannot be asked, or cannot say it.
pub(crate) async fn offered() -> Result<Offers> {
    let (_, client) = client()?;
    let Some(body) = client.offers().await? else {
        bail!(Exit::new(EXIT_ERROR, list::too_old_message()));
    };
    Ok(client::read_offer(&body)?)
}

/// That the broker could read the `part` of its `offers`, which is its `what`.
fn readable(offers: &Offers, part: OfferPart, what: &str) -> Result<()> {
    ensure!(
        !offers.unavailable.contains(&part),
        Exit::new(
            EXIT_ERROR,
            format!(
                "the broker cannot read its {what} now. `warden-server doctor` tells the owner why"
            )
        )
    );
    Ok(())
}

/// The text can quote the file, so it is made safe to print.
fn usage(e: &impl std::fmt::Display) -> anyhow::Error {
    let message = format!("cannot tell which permissions are needed: {e}");
    Exit::new(EXIT_USAGE, sanitize(&message)).into()
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io::Write as _;

    use serde_json::json;

    use super::*;

    async fn read(list: &Value) -> Result<Needs> {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        write!(file, "{list}").unwrap();
        let key_for =
            async |target: &TargetName, user: &UnixUser| Ok(format!("key of {user}@{target}"));
        let asked = Cell::new(false);
        let offers = async || {
            assert!(!asked.replace(true), "the broker was asked twice");
            Ok(offers())
        };
        let file = file.path().to_str().unwrap();
        from_file(file, key_for, calls::tests::here, offers).await
    }

    /// Those of a broker with one tailnet and one AWS target.
    pub(super) fn offers() -> Offers {
        serde_json::from_value(json!({
            "ssh_targets": [], "api_secrets": [], "github": {"configured": false},
            "commit_signing": {"available": false}, "releases": {"available": false},
            "tailscale": [{"name": "tailnet-01", "tailnet": "example.ts.net", "scopes": [],
                "tags": [], "read_at": null}],
            "unavailable": [],
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn a_file_can_leave_out_the_role_and_the_region_of_calls_to_aws() {
        let calls = json!({"kind": "permission", "target": "build",
            "action": {"aws": {"service": "ec2", "operation": "DescribeInstances"}}});
        let needs = read(&json!([{"access": calls, "secs": 60}])).await.unwrap();
        let needs = serde_json::to_value(needs).unwrap();
        assert_eq!(needs[0]["access"]["provider"], json!({"aws": {}}));
        let mut elsewhere = calls.clone();
        elsewhere["provider"] = json!({"aws": {"region": "eu-central-1"}});
        let needs = read(&json!([{"access": elsewhere, "secs": 60}])).await;
        let needs = serde_json::to_value(needs.unwrap()).unwrap();
        assert_eq!(needs[0]["access"]["provider"], elsewhere["provider"]);

        // A checkout can be enrolled for several, so the file says which.
        let mut unnamed = calls;
        unnamed.as_object_mut().unwrap().remove("target");
        let refused = read(&json!([{"access": unnamed, "secs": 60}])).await;
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("name its target"), "{refused}");
    }

    #[test]
    fn a_release_is_named_or_counted() {
        #[derive(clap::Parser)]
        struct Line {
            #[command(flatten)]
            need: ReleaseNeed,
        }

        const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
        let parse = |args: &[&str]| {
            let line = [&["release"], args].concat();
            <Line as clap::Parser>::try_parse_from(line).map(|line| line.need)
        };
        let named = Access::Release {
            repository: "o/r".parse().unwrap(),
            tag: "v1.2.3".parse().unwrap(),
            commit: COMMIT.parse().unwrap(),
        };
        let counted = Access::ReleasePermission {
            repository: "o/r".parse().unwrap(),
            count: "2".parse().unwrap(),
        };
        let cases: [(&[&str], &Access, Window); 3] = [
            (&["o/r", "v1.2.3", "--commit", COMMIT], &named, Window::D1),
            (
                &["o/r", "v1.2.3", "--commit", COMMIT, "--for", "2h"],
                &named,
                "2h".parse().unwrap(),
            ),
            (&["o/r", "--next", "2", "--for", "7d"], &counted, Window::D7),
        ];
        for (args, access, window) in cases {
            let asked = parse(args).unwrap().asked().unwrap();
            assert_eq!((&asked.0, asked.1), (access, window), "{args:?}");
        }

        for args in [
            &["o/r"][..],
            &["o/r", "v1.2.3"],
            &["o/r", "--commit", COMMIT],
            &["o/r", "--next", "2"],
            &["o/r", "v1.2.3", "--next", "2", "--for", "7d"],
            &["o/r", "--commit", COMMIT, "--next", "2", "--for", "7d"],
            &["o/r", "--next", "0", "--for", "7d"],
            &["o/r", "--next", "21", "--for", "7d"],
            &["o/r", "--next", "abc", "--for", "7d"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }

        // A mix that the parser let through is still no release.
        let mixed = ReleaseNeed {
            repository: "o/r".parse().unwrap(),
            tag: Some("v1.2.3".parse().unwrap()),
            commit: None,
            next: Some("2".parse().unwrap()),
            window: Some(Window::D7),
        };
        let error = mixed.asked().unwrap_err();
        assert_eq!(error.downcast_ref::<Exit>().unwrap().code, EXIT_USAGE);
    }

    #[tokio::test]
    async fn a_file_can_leave_out_which_tailnet_the_calls_go_to() {
        let short = json!({"kind": "permission", "action": {"tailscale": "list_devices"}});
        let mut named = short.clone();
        named["target"] = json!("tailnet-01");
        let needs = json!([{"access": short, "secs": 60}, {"access": named, "secs": 60}]);
        let needs = serde_json::to_value(read(&needs).await.unwrap()).unwrap();
        for at in [0, 1] {
            let access = &needs[at]["access"];
            assert_eq!(access["target"], "tailnet-01", "{access}");
            assert_eq!(access["repository"], "example/service", "{access}");
            let provider = json!({"tailscale": {"tailnet": "example.ts.net"}});
            assert_eq!(access["provider"], provider);
        }
        named["target"] = json!("cluster");
        let refused = read(&json!([{"access": named, "secs": 60}])).await;
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("cluster is no tailnet"), "{refused}");
    }

    #[tokio::test]
    async fn a_file_can_leave_out_where_the_calls_of_a_launch_go() {
        let short = json!({"kind": "permission", "action": {"nomad": "list_jobs"}});
        let mut full = short.clone();
        full["provider"] = json!({"nomad": {"namespace": "build", "region": "west"}});
        full["target"] = json!("other");
        // In any case, as on the command line.
        full["repository"] = json!("Example/Service");
        let needs = json!([{"access": short, "secs": 60}, {"access": full, "secs": 60}]);
        let needs = serde_json::to_value(read(&needs).await.unwrap()).unwrap();
        for (at, target, namespace) in [(0, "cluster", "default"), (1, "other", "build")] {
            let access = &needs[at]["access"];
            assert_eq!(access["target"], target, "{access}");
            assert_eq!(access["repository"], "example/service", "{access}");
            assert_eq!(access["provider"]["nomad"]["namespace"], namespace);
        }
    }

    #[tokio::test]
    async fn a_file_lists_needs_and_can_leave_out_the_ssh_key() {
        let ssh = |key: Option<&str>| {
            let mut access = json!({"kind": "ssh", "target": "build-01", "user": "deploy"});
            if let Some(key) = key {
                access["public_key"] = json!(key);
            }
            json!({"access": access, "secs": 3600})
        };
        let signing = json!({"access": {"kind": "commit_signing"}, "secs": 60});
        let needs = read(&json!([ssh(None), ssh(Some("own key")), signing]))
            .await
            .unwrap();
        let expected = json!([
            ssh(Some("key of deploy@build-01")),
            ssh(Some("own key")),
            signing
        ]);
        assert_eq!(serde_json::to_value(&needs).unwrap(), expected);
    }

    #[tokio::test]
    async fn a_field_that_a_permission_does_not_have_is_named() {
        let access = json!({"kind": "api", "secret": "home-api", "path": "/admin/"});
        let error = read(&json!([{"access": access, "secs": 60}])).await;
        let error = error.unwrap_err();
        let exit = error.downcast_ref::<Exit>().unwrap();
        assert_eq!(exit.code, EXIT_USAGE);
        assert!(exit.message.contains("`path`"), "{}", exit.message);
    }

    #[tokio::test]
    async fn a_file_that_lists_no_needs_is_a_usage_error() {
        let signing = |secs: i64| json!({"access": {"kind": "commit_signing"}, "secs": secs});
        for list in [
            json!([]),
            json!(signing(60)),
            json!([signing(61)]),
            json!(vec![signing(60); 21]),
            json!([{"access": {"kind": "ssh", "target": "build-01"}, "secs": 60}]),
            json!([{"access": {"kind": "\u{1b}[31m"}, "secs": 60}]),
            json!(["ssh"]),
        ] {
            let error = read(&list).await.unwrap_err();
            let exit = error.downcast_ref::<Exit>().unwrap();
            assert_eq!(exit.code, EXIT_USAGE, "{list}");
            assert!(!exit.message.contains('\u{1b}'), "{list}");
        }
    }
}
