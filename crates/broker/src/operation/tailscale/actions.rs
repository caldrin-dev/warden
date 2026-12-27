//! Which permission a call to Tailscale needs, told from its method, path, query and body.
//! Whatever Tailscale does not document, or could be read in two ways, is
//! [`Action::Unclassified`]: a rule for a known action must never match a call that does
//! something else.

use http::Method;

use super::Request;
use crate::operation::permission::{self, Permission};

mod keys;
mod named;
mod routes;
mod scopes;
mod words;
use scopes::ALL_TAGS;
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
    CreateApiToken,
    ChangeCredential,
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
            Self::CreateAuthKey
                | Self::CreateOauthClient
                | Self::CreateFederatedIdentity
                | Self::CreateApiToken
        )
    }

    /// Whether the answer carries a new secret, which the session then has.
    pub(super) const fn returns_secret(&self) -> bool {
        self.creates_key() || matches!(self, Self::CreateWebhook)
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
    /// What the body asks of a new key, or that the token has every tag, or nothing.
    pub(super) effects: String,
    pub(super) returns_secret: bool,
}

/// What `request` does. Its tailnet is known to be the one of the target.
pub(super) fn find(request: Request<'_>) -> Found {
    let path = request.path_and_query.path();
    let known = routes::parts(path)
        .and_then(|parts| created_key(request, &parts).or_else(|| on_path(request, &parts)));
    known.unwrap_or_else(|| {
        let action = Action::Unclassified {
            method: request.method.as_str().to_owned(),
            path: path.to_owned(),
        };
        Found {
            returns_secret: action.returns_secret(),
            permission: action.on(None),
            needs: Needs::Ceiling,
            effects: String::new(),
        }
    })
}

/// A call whose path says what it does.
fn on_path(request: Request<'_>, parts: &[&str]) -> Option<Found> {
    let known = routes::known(request, parts)?;
    let tags = known.action.tags(known.scopes);
    let effects = if tags == Tags::Ceiling { ALL_TAGS } else { "" };
    Some(Found {
        returns_secret: known.action.returns_secret(),
        effects: effects.to_owned(),
        needs: Needs::Known {
            scopes: known.scopes.to_vec(),
            tags,
        },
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
    let key = keys::read(request.body)?;
    Some(Found {
        returns_secret: key.action.returns_secret(),
        needs: Needs::Known {
            scopes: vec![key.scope],
            tags: key.device_tags.map_or(Tags::None, Tags::Named),
        },
        permission: key.action.on(Some(&key.line)),
        effects: key.effects,
    })
}

#[cfg(test)]
pub(crate) mod tests;
