//! What warden says of each action: the only source for every page, the notification and the
//! audit log.

use super::keys::powers_in;
use super::scopes::STREAMING_ANYWHERE;
use super::{Action, Tags};
use crate::operation::permission::Words;

/// What the owner is told of a call with [`Tags::Ceiling`].
pub(super) const ALL_TAGS: &str = "Sent with every tag that warden can give in this tailnet.";

/// The same of an action, when its path decides.
const CAN_HAVE_ALL_TAGS: &str = "Can be sent with every tag that warden can give in this tailnet.";

/// What the owner is told of [`STREAMING_ANYWHERE`].
const MORE_FOR_LOGS: &str = "To set where logs go, the token also holds the scopes device_invites \
     and policy_file, which can invite people to a device and replace the policy file. Tailscale \
     asks for both if logs go to a private endpoint, and warden cannot tell whether they do.";

const MAY_BE_REFUSED: &str = "Tailscale may refuse this: it takes invites from a person’s own \
     token only, and warden’s is not one.";

/// What the owner is told of [`Action::LogIn`], as the call does not say it.
pub(super) const OWN_CREDENTIAL: &str = "Warden sends no token of its own with this, and cannot \
     tell what the credential allows.";

/// `call` for one call, and `rule` around the device, the user, the key or whatever else a rule
/// names.
const fn words(call: &'static str, rule: (&'static str, &'static str)) -> Words {
    Words {
        call,
        job: None,
        rule,
    }
}

/// Words that hold for one call and for any number of them.
const fn both(said: &'static str) -> Words {
    words(said, (said, ""))
}

impl Action {
    /// See [`crate::operation::permission::Action::words`].
    pub(in crate::operation) const fn words(&self) -> Words {
        match self {
            Self::ListDevices => both("list the devices"),
            Self::ReadDevice => words("read a device", ("read device", "")),
            Self::RenameDevice => words("rename a device", ("give device", "any name")),
            Self::AuthorizeDevice => words(
                "let a device into the network, or shut it out",
                ("let device", "into the network, or shut it out"),
            ),
            Self::ExpireDeviceKey => words(
                "end the sign-in of a device",
                ("end the sign-in of device", ""),
            ),
            Self::SetDeviceRoutes => words(
                "set which traffic goes through a device",
                ("send any traffic through device", ""),
            ),
            Self::SetDeviceTags => words("set the tags of a device", ("give device", "any tags")),
            Self::SetDeviceIp => words(
                "set the address of a device",
                ("give device", "any address"),
            ),
            Self::SetDevicePosture => words(
                "set or delete a posture attribute of a device",
                ("set or delete any posture attribute of device", ""),
            ),
            Self::DeleteDevice => words(
                "remove a device from the network",
                ("remove device", "from the network"),
            ),
            Self::ReadDns => both("read the DNS settings"),
            Self::ChangeDns => words(
                "change the DNS settings",
                ("change the DNS settings in any way", ""),
            ),
            Self::ReadPolicy => both("read the policy file"),
            Self::PreviewPolicy => both("preview which rules of a policy file match"),
            Self::ValidatePolicy => both("check a policy file without saving it"),
            Self::ReplacePolicy => words(
                "replace the policy file",
                ("replace the policy file with any other", ""),
            ),
            Self::ListKeys => both("list the keys, without their secrets"),
            Self::ReadKey => words(
                "read a key, without its secret",
                ("read key", "without its secret"),
            ),
            Self::CreateAuthKey => words(
                "create an auth key",
                ("create any number of auth keys with", ""),
            ),
            Self::DeleteKey => words("delete a key", ("delete key", "")),
            Self::ListDeviceInvites => words(
                "list the invites of a device",
                ("list the invites of any device", ""),
            ),
            Self::InviteDevice => words(
                "invite people to use a device",
                ("invite anyone to use device", ""),
            ),
            Self::ListUserInvites => both("list the invites of people"),
            Self::InviteUser => words(
                "invite people to the network",
                ("invite anyone to the network, with any role", ""),
            ),
            Self::CreateOauthClient => words(
                "create an OAuth client",
                ("create any number of OAuth clients with", ""),
            ),
            Self::CreateFederatedIdentity => words(
                "create a federated identity",
                ("create any number of federated identities with", ""),
            ),
            Self::ChangeCredential => words(
                "change an OAuth client or a federated identity",
                ("change credential", "in any way"),
            ),
            Self::ChangeOwnLogin => words(
                "change warden’s own login to this tailnet",
                (
                    "change credential",
                    "in any way, which is warden’s own login to this tailnet",
                ),
            ),
            Self::DeleteOwnLogin => words(
                "delete warden’s own login to this tailnet",
                ("delete key", "which is warden’s own login to this tailnet"),
            ),
            _ => self.other_words(),
        }
    }

    /// The words of the actions on people, on where data goes, on settings and on services.
    const fn other_words(&self) -> Words {
        match self {
            Self::ListUsers => both("list the users"),
            Self::ReadUser => words("read a user", ("read user", "")),
            Self::ChangeUserRole => words("change the role of a user", ("give user", "any role")),
            Self::SuspendUser => words("suspend a user", ("suspend user", "")),
            Self::RestoreUser => words("restore a suspended user", ("restore suspended user", "")),
            Self::ApproveUser => words(
                "let a waiting user into the network",
                ("let waiting user", "into the network"),
            ),
            Self::DeleteUser => words("delete a user", ("delete user", "")),
            Self::ReadWebhooks => both("read the webhooks"),
            Self::CreateWebhook => words("create a webhook", ("create any webhook", "")),
            Self::ChangeWebhook => words(
                "change a webhook or send it a test event",
                ("change webhook", "in any way or send it a test event"),
            ),
            Self::DeleteWebhook => words("delete a webhook", ("delete webhook", "")),
            Self::ReadLogStreaming => both("read where logs are sent"),
            Self::ChangeLogStreaming => words(
                "change where logs are sent",
                ("send logs anywhere, or stop sending them", ""),
            ),
            Self::ReadLogs => both("read the log of configuration changes"),
            Self::ReadNetworkLogs => both("read the log of network traffic"),
            Self::ReadPostureIntegrations => both("read the posture integrations"),
            Self::ChangePostureIntegrations => words(
                "create, change or delete a posture integration",
                ("create, change or delete any posture integration", ""),
            ),
            Self::ReadSettings => both("read the settings of the tailnet"),
            Self::ChangeSettings => words(
                "change the settings of the tailnet",
                ("change any setting of the tailnet", ""),
            ),
            Self::ReadContacts => both("read the contacts of the tailnet"),
            Self::ChangeContacts => words(
                "change a contact of the tailnet, or send its verification again",
                (
                    "change any contact of the tailnet, or send its verification again",
                    "",
                ),
            ),
            Self::ReadServices => both("read the services and the devices behind them"),
            Self::ChangeService => words(
                "create or change a service, or set which devices serve it",
                (
                    "create or change service",
                    "in any way, and set which devices serve it",
                ),
            ),
            Self::DeleteService => words("delete a service", ("delete service", "")),
            Self::LogIn => words(
                "use Tailscale’s login with a credential of its own, not warden’s",
                (
                    "use Tailscale’s login with any credential of its own, not warden’s",
                    "",
                ),
            ),
            _ => words(
                "send a call that warden does not know",
                ("send", "with any query and content"),
            ),
        }
    }

    /// See [`crate::operation::permission::Action::warnings`].
    pub(in crate::operation) const fn danger(&self) -> Option<&'static str> {
        Some(match self {
            Self::ListDevices
            | Self::ReadDevice
            | Self::ReadDns
            | Self::ReadPolicy
            | Self::PreviewPolicy
            | Self::ValidatePolicy
            | Self::ListKeys
            | Self::ReadKey
            | Self::ListDeviceInvites
            | Self::ListUserInvites
            | Self::ListUsers
            | Self::ReadUser
            | Self::ReadWebhooks
            | Self::ReadLogStreaming
            | Self::ReadLogs
            | Self::ReadNetworkLogs
            | Self::ReadPostureIntegrations
            | Self::ReadSettings
            | Self::ReadContacts
            | Self::ReadServices => return None,
            Self::RenameDevice => "Whatever reaches this device by its old name stops working.",
            Self::AuthorizeDevice => "Can let this device into the network, or cut it off.",
            Self::ExpireDeviceKey => "Cuts this device off until someone signs it in again.",
            Self::SetDeviceRoutes => "Can send the traffic of other devices through this one.",
            Self::SetDeviceTags => "Tags decide what this device may reach, and who may reach it.",
            Self::SetDeviceIp => "Breaks the connections of this device and changes its address.",
            Self::SetDevicePosture => "Posture attributes can decide what this device may reach.",
            Self::DeleteDevice => "Cuts this device off. It has to join the network again.",
            Self::ChangeDns => "Can send the lookups of every device elsewhere.",
            Self::ReplacePolicy => {
                "Decides who can reach what in the whole network, and who owns which tag."
            }
            Self::CreateAuthKey => {
                "Lets new devices join the network. The session receives the key."
            }
            Self::DeleteKey => "Ends this key for good, and the access of whatever uses it.",
            Self::InviteDevice => {
                "Lets people from outside use this device. The session receives the invite links."
            }
            Self::InviteUser => {
                "Lets new people join the network, also as admins. The session receives the \
                 invite links."
            }
            Self::CreateOauthClient => {
                "Creates access that lives outside warden and that warden cannot end. The \
                 session receives its secret."
            }
            Self::CreateFederatedIdentity => {
                "Creates access that lives outside warden and that warden cannot end, for \
                 whoever its issuer vouches for."
            }
            Self::ChangeCredential => {
                "Can widen access that lives outside warden and that warden cannot end."
            }
            Self::ChangeOwnLogin => {
                "Changes what warden itself may do in this tailnet, and who else can do it. It \
                 can also shut warden out, which then can delete no identity that it made."
            }
            Self::DeleteOwnLogin => {
                "Shuts warden out of this tailnet until you set it up again. Warden can then \
                 send no call there, and delete no identity that it made."
            }
            _ => self.other_danger(),
        })
    }

    /// The danger of the actions that [`Self::other_words`] has, and that change something.
    const fn other_danger(&self) -> &'static str {
        match self {
            Self::ChangeUserRole => "Can make this user an admin, or take that away.",
            Self::SuspendUser => "Cuts this user and their devices off.",
            Self::RestoreUser => "Gives this user and their devices access again.",
            Self::ApproveUser => "Lets this person into the network.",
            Self::DeleteUser => "Deletes this user and their devices for good.",
            Self::CreateWebhook => {
                "Can send events of the network elsewhere. The session receives the webhook’s \
                 secret."
            }
            Self::ChangeWebhook => "Can send events of the network elsewhere, or stop them.",
            Self::DeleteWebhook => "Stops the events that this webhook sends.",
            Self::ChangeLogStreaming => "Can send the logs elsewhere, or stop them.",
            Self::ChangePostureIntegrations => {
                "Can send data on devices elsewhere, or change what decides their access."
            }
            Self::ChangeSettings => "Can turn off checks, such as the approval of new devices.",
            Self::ChangeContacts => "Can send security notices to someone else.",
            Self::ChangeService => "Can send the traffic of this service to other devices.",
            Self::DeleteService => "Whatever uses this service stops working.",
            Self::LogIn => {
                "The session can receive a real token, which works outside warden. Warden does not \
                 limit it and cannot end it."
            }
            _ => {
                "Unknown to warden: sent with all that warden can give in this tailnet, except \
                 the scopes that reach federated identities. Can change anything there and return \
                 secrets. Can create access that warden cannot end, such as an OAuth client."
            }
        }
    }

    /// What there is to know of a call that does this and whose token has `scopes` and `tags`,
    /// besides what its body asks for. Empty if nothing.
    pub(super) fn adds(&self, scopes: &[&str], tags: &Tags) -> &'static str {
        match self {
            _ if *tags == Tags::Ceiling => ALL_TAGS,
            _ if scopes == STREAMING_ANYWHERE => MORE_FOR_LOGS,
            Self::InviteDevice | Self::InviteUser => MAY_BE_REFUSED,
            _ => "",
        }
    }

    /// See [`crate::operation::permission::Action::more`].
    pub(in crate::operation) fn more(&self, resource: Option<&str>) -> Option<String> {
        let said = match self {
            Self::ListDevices
            | Self::ReadDevice
            | Self::RenameDevice
            | Self::AuthorizeDevice
            | Self::ExpireDeviceKey
            | Self::SetDeviceRoutes
            | Self::SetDeviceTags
            | Self::SetDeviceIp
            | Self::SetDevicePosture
            | Self::DeleteDevice
            | Self::DeleteKey
            | Self::DeleteOwnLogin => ALL_TAGS,
            // Only a call on the devices of a service has them.
            Self::ReadServices | Self::ChangeService => CAN_HAVE_ALL_TAGS,
            Self::ChangeLogStreaming => MORE_FOR_LOGS,
            Self::InviteDevice | Self::InviteUser => MAY_BE_REFUSED,
            Self::LogIn => OWN_CREDENTIAL,
            _ => return resource.filter(|_| self.creates_key()).and_then(powers_in),
        };
        Some(said.to_owned())
    }

    /// What the session gets back, with each new secret that the answer can carry. A federated
    /// identity has none, and warden cannot tell for a call that it does not know.
    pub(super) const fn disclosure(&self) -> &'static str {
        match self {
            Self::CreateAuthKey | Self::CreateOauthClient => {
                "HTTP status and the whole answer of Tailscale, with the new key."
            }
            Self::CreateWebhook => {
                "HTTP status and the whole answer of Tailscale, with the webhook’s secret."
            }
            Self::InviteDevice | Self::InviteUser => {
                "HTTP status and the whole answer of Tailscale, with the invite links."
            }
            Self::LogIn => {
                "HTTP status and the whole answer of Tailscale, which can hold a real token."
            }
            Self::Unclassified { .. } => {
                "HTTP status and the whole answer of Tailscale, which can hold a new secret."
            }
            _ => "HTTP status and the whole answer of Tailscale.",
        }
    }

    /// See [`crate::operation::permission::Action::note`].
    pub(in crate::operation) const fn note(&self) -> Option<&'static str> {
        Some(match self {
            Self::ReadPolicy => "Shows who can reach what in the whole network.",
            Self::ReadLogs => "Shows who changed what in the network.",
            Self::ReadNetworkLogs => "Shows which devices talked to each other, and when.",
            Self::ListDeviceInvites => {
                "The answer has the invite links. Whoever has one can use the device."
            }
            Self::ListUserInvites => {
                "The answer has the invite links. Whoever has one can join the network."
            }
            _ => return None,
        })
    }
}
