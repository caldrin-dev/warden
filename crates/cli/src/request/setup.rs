//! What this machine does for a permission: before the owner is asked for it, and once a
//! grant of it is approved. It is the same whether it was asked for alone or with others.

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use ssh_key::PrivateKey;
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::{
    Access, ApiGrant, CreateRequest, GrantAccess, GrantView, SecretName, is_read_only,
    modifying_methods, under_prefix,
};

use super::leftover::{unrecorded, used_or_revoked};
use super::{github, new_ssh_key};
use crate::client::Client;
use crate::config::Config;
use crate::install::install_grant;
use crate::{agent, http, release, unix_now};

/// The key to ask for `access` with, if it takes one: made here for this request alone, and
/// put in `access`.
pub(super) fn own_key(access: &mut Access) -> Result<Option<PrivateKey>> {
    let Access::Ssh { public_key, .. } = access else {
        return Ok(None);
    };
    let (key, public) = new_ssh_key()?;
    *public_key = public;
    Ok(Some(key))
}

/// Check that a grant of `access` could be used here, before the owner is asked for it: a
/// problem found after the approval would waste it.
///
/// # Errors
/// If it could not.
pub(super) async fn prepare(config: &Config, access: &Access) -> Result<()> {
    match access {
        Access::Ssh { .. } => {
            agent::prepare().context("cannot hold an SSH grant here, so the owner was not asked")
        }
        Access::Api { .. } => {
            http::prepare().context("cannot record an API grant here, so the owner was not asked")
        }
        Access::GithubToken(asked) => github::prepare(config, asked).await,
        Access::CommitSigning {}
        | Access::Release { .. }
        | Access::Operation(_)
        | Access::Call(_)
        | Access::Permission(_)
        | Access::ReleasePermission { .. }
        | Access::TrustedApp(_) => Ok(()),
    }
}

/// What a request for `access` is for, to complete "a request …" in messages.
pub(super) fn subject(access: &Access) -> String {
    match access {
        Access::Ssh { target, .. } => format!("for {target}"),
        Access::Api { secret, .. } => format!("for api secret {secret}"),
        Access::CommitSigning {} => "for commit signing".to_owned(),
        Access::GithubToken(_) => github::SUBJECT.to_owned(),
        Access::Release { .. } => "for a release".to_owned(),
        Access::ReleasePermission { .. } => "for releases ahead".to_owned(),
        Access::Operation(_) | Access::Call(_) => "for a call".to_owned(),
        Access::Permission(permission) => format!("for a {}", permission.kind()),
        Access::TrustedApp(asked) => format!("to {}", asked.summary()),
    }
}

/// Make `grant`, approved for `req`, ready to use here. `key` is the one from [`own_key`],
/// and `created_here` says whether the request of this command created the grant. Returns what
/// else there is to say about it, safe to print.
///
/// # Errors
/// If the grant is not what was asked for or cannot be used here, with what became of it.
pub(super) async fn set_up(
    config: &Config,
    client: &Client,
    req: &CreateRequest,
    key: Option<&PrivateKey>,
    grant: &GrantView,
    created_here: bool,
) -> Result<Option<String>> {
    let session = req.session.as_ref();
    match &req.access {
        Access::Ssh { target, user, .. } => {
            let installed = match key {
                Some(key) => install_grant(target, user, key, grant).await,
                None => Err(anyhow!("the key of this request is not here")),
            };
            // The broker gives an SSH or relay grant for the key in the request, which only
            // this process holds: nobody else can be using it, whoever it says created it.
            let created_here =
                created_here || matches!(grant.access, GrantAccess::Ssh(_) | GrantAccess::Relay(_));
            used_or_revoked(client, session, grant, created_here, installed).await?;
            Ok(None)
        }
        Access::Api {
            secret,
            methods,
            path_prefix,
        } => {
            let checked =
                check_api_grant(grant, secret, methods.as_deref(), path_prefix.as_deref());
            let api = used_or_revoked(client, session, grant, created_here, checked).await?;
            let record = http::ApiRecord::new(grant.grant_id.clone(), api, grant.not_after);
            http::save(&record).map_err(|e| unrecorded(&grant.grant_id, session, &e))?;
            Ok(Some(api_scope(api)))
        }
        Access::CommitSigning {} => {
            let checked = match &grant.access {
                GrantAccess::CommitSigning(signing) => Ok(signing),
                _ => Err(anyhow!(
                    "the broker returned another kind of grant for a commit signing request"
                )),
            };
            let signing = used_or_revoked(client, session, grant, created_here, checked).await?;
            Ok(Some(signing_line(&signing.key_fingerprint)))
        }
        Access::GithubToken(asked) => {
            github::set_up(config, client, req, asked, grant, created_here).await
        }
        Access::Release { .. } => {
            let checked = release::approved_steps(grant);
            let steps = used_or_revoked(client, session, grant, created_here, checked).await?;
            Ok(Some(release::steps_line(steps)))
        }
        Access::Operation(_) | Access::Call(_) | Access::Permission(_) => {
            bail!("this command cannot use a grant for `warden launch`")
        }
        Access::ReleasePermission { .. } => {
            bail!("this command cannot use a grant for releases asked for ahead")
        }
        Access::TrustedApp(_) => bail!("trusting an app gives no grant for a command to use"),
    }
}

/// The API grant in `grant`, if it is a live one for `secret` no wider than the
/// `methods` and `path` asked for.
///
/// # Errors
/// If it is not one.
fn check_api_grant<'a>(
    grant: &'a GrantView,
    secret: &SecretName,
    methods: Option<&[String]>,
    path: Option<&str>,
) -> Result<&'a ApiGrant> {
    let GrantAccess::Api(api) = &grant.access else {
        bail!("the broker returned a non-api grant for an api request");
    };
    ensure!(
        api.secret == *secret,
        "the grant is for secret {}, not {secret}",
        api.secret
    );
    ensure!(
        grant.not_after > unix_now(),
        "the grant has already ended by this machine's clock"
    );
    if let Err(problem) = check_scope_not_wider(api, methods, path) {
        bail!(
            "the broker granted a wider scope than requested ({problem}); upgrade the broker \
             to 0.4 or later"
        );
    }
    Ok(api)
}

/// What is said once commit signing is approved. The fingerprint comes from the
/// broker as a plain string, so the line is made safe to print.
pub(super) fn signing_line(key_fingerprint: &str) -> String {
    sanitize(&format!(
        "commits are signed with key {key_fingerprint} until then. Set git up with `warden \
         setup git` if it is not yet set up."
    ))
}

/// Whether `api` is inside what was asked for. A broker older than 0.4
/// ignores `--methods` and `--path` and grants the whole item, so the CLI
/// must not record such a grant as if it were narrow. Without `methods` the
/// request means read-only; without `path` any prefix the broker picks is
/// its own to choose.
///
/// # Errors
/// What is wider, for the message.
pub(super) fn check_scope_not_wider(
    api: &ApiGrant,
    methods: Option<&[String]>,
    path: Option<&str>,
) -> Result<(), String> {
    let extra: Vec<&str> = match methods {
        Some(requested) => api
            .methods
            .iter()
            .map(String::as_str)
            .filter(|m| !requested.iter().any(|r| r == m))
            .collect(),
        None if is_read_only(&api.methods) => Vec::new(),
        None => modifying_methods(&api.methods),
    };
    if !extra.is_empty() {
        return Err(format!("methods {}", extra.join(", ")));
    }
    if let Some(wanted) = path
        && !under_prefix(&api.path_prefix, wanted)
    {
        return Err(format!("path {} is not under {wanted}", api.path_prefix));
    }
    Ok(())
}

/// The scope of `api` for the owner-facing line after approval: whether it
/// can modify anything, the methods and where it applies. These come from the
/// broker as plain strings, so the line is made safe to print.
pub(crate) fn api_scope(api: &ApiGrant) -> String {
    let access = if is_read_only(&api.methods) {
        "read-only".to_owned()
    } else {
        format!("can modify: {}", modifying_methods(&api.methods).join(", "))
    };
    sanitize(&format!(
        "scope: {access}; methods {}; {}{}",
        api.methods.join(", "),
        api.origin,
        api.path_prefix
    ))
}
