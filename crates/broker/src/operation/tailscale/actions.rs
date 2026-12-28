//! Which permission a call to Tailscale needs, told from its method, path, query and body.
//! Whatever Tailscale does not document, or could be read in two ways, is
//! [`Action::Unclassified`]: a rule for a known action must never match a call that does
//! something else.

use http::Method;
use warden_broker_proto::tailscale::is_login;

use self::words::OWN_CREDENTIAL;
use super::{Refusal, Request};
use crate::operation::permission::{self, Permission};

mod keys;
mod named;
mod routes;
mod scopes;
mod words;
pub use scopes::{Needs, Tags};

/// The parts of the path that lists and creates keys, around the tailnet.
const KEYS_OF_TAILNET: [&str; 2] = ["tailnet", "keys"];

/// What a call does. An action whose resource is a device, a user, a key, a webhook or a service
/// names it by its ID. One that creates a key names all that the key can do, in one line.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    ListDevices,
    ReadDevice,
    RenameDevice,
    AuthorizeDevice,
    ExpireDeviceKey,
    SetDeviceRoutes,
    SetDeviceTags,
    SetDeviceIp,
    SetDevicePosture,
    DeleteDevice,
    ReadDns,
    ChangeDns,
    ReadPolicy,
    PreviewPolicy,
    ValidatePolicy,
    ReplacePolicy,
    ListKeys,
    ReadKey,
    CreateAuthKey,
    DeleteKey,
    ListDeviceInvites,
    InviteDevice,
    ListUserInvites,
    InviteUser,
    CreateOauthClient,
    CreateFederatedIdentity,
    ChangeCredential,
    /// [`Self::ChangeCredential`] of the parent identity of the target.
    ChangeOwnLogin,
    /// [`Self::DeleteKey`] of the parent identity of the target.
    DeleteOwnLogin,
    ListUsers,
    ReadUser,
    ChangeUserRole,
    SuspendUser,
    RestoreUser,
    ApproveUser,
    DeleteUser,
    ReadWebhooks,
    CreateWebhook,
    ChangeWebhook,
    DeleteWebhook,
    ReadLogStreaming,
    ChangeLogStreaming,
    ReadLogs,
    ReadNetworkLogs,
    ReadPostureIntegrations,
    ChangePostureIntegrations,
    ReadSettings,
    ChangeSettings,
    ReadContacts,
    ChangeContacts,
    ReadServices,
    ChangeService,
    DeleteService,
    /// Any call to Tailscale's own login, below `/api/v2/oauth`. The tool logs in with a
    /// credential of its own, so warden adds none.
    LogIn,
    /// Any other call, by exactly its method and its path without the query.
    Unclassified {
        method: String,
        path: String,
    },
}

impl Action {
    pub(in crate::operation) fn unclassified(&self) -> Option<(&str, &str)> {
        match self {
            Self::Unclassified { method, path } => Some((method, path)),
            _ => None,
        }
    }

    /// Whether its body says what the key can do.
    const fn creates_key(&self) -> bool {
        matches!(
            self,
            Self::CreateAuthKey | Self::CreateOauthClient | Self::CreateFederatedIdentity
        )
    }

    /// See [`crate::operation::permission::Action::quotes_body`].
    pub(in crate::operation) const fn quotes_body(&self) -> bool {
        self.creates_key() || matches!(self, Self::ChangeCredential | Self::ChangeOwnLogin)
    }

    /// The same action on the identity that is warden's own login to the tailnet, if that is
    /// another one: whoever can do this to any other key must not do it to that one.
    pub(super) const fn on_own_login(&self) -> Option<Self> {
        match self {
            Self::ChangeCredential => Some(Self::ChangeOwnLogin),
            Self::DeleteKey => Some(Self::DeleteOwnLogin),
            _ => None,
        }
    }

    fn on(self, resource: Option<&str>) -> Permission {
        Permission {
            action: permission::Action::Tailscale(self),
            resource: resource.map(str::to_owned),
        }
    }
}

/// What a call does, and what its token needs.
pub(super) struct Found {
    pub(super) permission: Permission,
    pub(super) needs: Needs,
    /// What the body asks of a key, or what else there is to know of the call, or nothing.
    pub(super) effects: String,
    pub(super) disclosure: &'static str,
}

/// What `request` does. Its tailnet is known to be the one of the target.
///
/// # Errors
/// Refuse a call that Tailscale surely refuses, as it names no tag.
pub(super) fn find(request: Request<'_>) -> Result<Found, Refusal> {
    let path = request.path_and_query.path();
    // Before all else: a path that reads as a login, decoded once and with its dot segments
    // resolved, gets no token of warden's. Other spellings, such as `x%2f..%2f..` after `oauth`,
    // `%256fauth` or `oauth;a`, are unknown calls: the owner is warned, and they get one.
    if is_login(path) {
        return Ok(Found {
            disclosure: Action::LogIn.disclosure(),
            permission: Action::LogIn.on(None),
            needs: Needs::Nothing,
            effects: OWN_CREDENTIAL.to_owned(),
        });
    }
    let known = routes::parts(path)
        .and_then(|parts| created_key(request, &parts).or_else(|| on_path(request, &parts)));
    let Some(found) = known else {
        let action = Action::Unclassified {
            method: request.method.as_str().to_owned(),
            path: path.to_owned(),
        };
        return Ok(Found {
            disclosure: action.disclosure(),
            permission: action.on(None),
            needs: Needs::Ceiling,
            effects: String::new(),
        });
    };
    if found.needs.lacks_a_tag() {
        return Err(Refusal::Untagged);
    }
    Ok(found)
}

/// A call whose path says what it does, and for a changed credential also its body.
fn on_path(request: Request<'_>, parts: &[&str]) -> Option<Found> {
    let known = routes::known(request, parts)?;
    let disclosure = known.action.disclosure();
    let (needs, effects) = if known.action == Action::ChangeCredential {
        let asked = keys::changed(request.body)?;
        (Needs::named(asked.scopes, asked.tags), asked.effects)
    } else {
        let tags = known.action.tags(known.scopes);
        let effects = known.action.adds(known.scopes, &tags).to_owned();
        let scopes = known.scopes.to_vec();
        (Needs::Known { scopes, tags }, effects)
    };
    Some(Found {
        disclosure,
        effects,
        needs,
        permission: known.action.on(known.resource),
    })
}

/// A call that creates a key, whose body says what it does.
fn created_key(request: Request<'_>, parts: &[&str]) -> Option<Found> {
    let [tailnets, _, keys] = parts else {
        return None;
    };
    if request.method != Method::POST
        || [*tailnets, *keys] != KEYS_OF_TAILNET
        || request.path_and_query.query().is_some()
    {
        return None;
    }
    let key = keys::created(request.body)?;
    Some(Found {
        disclosure: key.action.disclosure(),
        needs: Needs::named(key.asked.scopes, key.asked.tags),
        permission: key.action.on(Some(&key.line)),
        effects: key.asked.effects,
    })
}

#[cfg(test)]
pub(crate) mod tests;
