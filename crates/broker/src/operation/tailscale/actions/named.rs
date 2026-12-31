//! Whether an agent named a permission as a call to Tailscale could need it. A rule for any other
//! would match no call, while its page says that the agent can do something.

use http::Method;
use warden_broker_proto::operation::{Provider, Request, Transport};

use super::{Action, KEYS_OF_TAILNET, keys};
use crate::operation::names;
use crate::operation::permission::Permission;
use crate::operation::tailscale::{ROOT, Refusal, UNTAGGED, classify};

impl Action {
    /// Each action that an agent can ask for by its name alone, with what its resource is.
    pub(in crate::operation) fn names() -> String {
        names::list(|action: &Self| {
            (!action.needs_the_call()).then(|| action.resource().unwrap_or_default())
        })
    }

    /// Whether the owner decides on this only with the call itself in sight: one on warden's own
    /// login, whose identity the agent does not know, and one with a credential of the tool.
    const fn needs_the_call(&self) -> bool {
        matches!(
            self,
            Self::ChangeOwnLogin | Self::DeleteOwnLogin | Self::LogIn
        )
    }

    /// How an agent is told to name what this action is done to, if it names something.
    fn resource(&self) -> Option<&'static str> {
        if self.creates_key() {
            Some(" LINE")
        } else {
            self.names_on_path()
        }
    }

    /// Whether [`classify`] can give this action with `resource` for a call at `provider`, told
    /// by classifying one.
    ///
    /// # Errors
    /// Why no call can need it, for the agent.
    pub(in crate::operation) fn check(
        &self,
        resource: Option<&str>,
        provider: &Provider,
    ) -> Result<(), &'static str> {
        let Provider::Tailscale { tailnet } = provider else {
            return Err("this action is one of Tailscale, and the provider is another");
        };
        if self.needs_the_call() {
            return Err(
                "this action cannot be asked for ahead: make the call, and the owner decides",
            );
        }
        let missing = match self.resource() {
            None if resource.is_some() => return Err("this action takes no resource"),
            None => {
                return match self.unclassified() {
                    Some((method, path)) if !self.is_left_unknown(method, path, tailnet) => Err(
                        "an unclassified action takes a method and a path below /api/v2/, without \
                         a query, of a call that no other action covers",
                    ),
                    _ => Ok(()),
                };
            }
            Some(" LINE") => {
                "name what the key can do as its resource, as in \
                 tags=tag:ci;reusable=no;ephemeral=yes;preauthorized=no;seconds=3600"
            }
            Some(_) => "name the one thing that this action is done to as its resource, by its ID",
        };
        let (method, target, body) = resource.and_then(|name| self.call(name)).ok_or(missing)?;
        match classified(&method, &target, &body, tailnet) {
            Ok(permission) if permission == self.clone().on(resource) => Ok(()),
            Err(Refusal::Untagged) => Err(UNTAGGED),
            _ => Err(missing),
        }
    }

    /// The method, the target and the body of a call that does this to `resource`.
    fn call(&self, resource: &str) -> Option<(Method, String, String)> {
        if self.creates_key() {
            let body = keys::body_for(self, resource)?;
            let [tailnets, keys] = KEYS_OF_TAILNET;
            return Some((Method::POST, format!("{ROOT}{tailnets}/-/{keys}"), body));
        }
        let (method, path) = self.call_on(resource)?;
        let body = if *self == Self::ChangeCredential {
            keys::SOME_CHANGE
        } else {
            ""
        };
        Some((method, path, body.to_owned()))
    }

    /// Whether some call with exactly `method` and `path` is this unclassified action. It can be
    /// the query or the body that makes a call to a known path one that warden does not know.
    fn is_left_unknown(&self, method: &str, path: &str, tailnet: &str) -> bool {
        let Ok(method) = Method::from_bytes(method.as_bytes()) else {
            return false;
        };
        let with_query = format!("{path}?warden=1");
        path.bytes().all(|b| b.is_ascii_graphic())
            && [(path, ""), (path, "[]"), (&with_query, "")]
                .iter()
                .any(|(target, body)| {
                    classified(&method, target, body, tailnet) == Ok(self.clone().on(None))
                })
    }
}

/// The permission that a call to `target` in `tailnet` needs, told as for a call that an agent
/// makes.
fn classified(
    method: &Method,
    target: &str,
    body: &str,
    tailnet: &str,
) -> Result<Permission, Refusal> {
    let request = Request {
        transport: Transport::Http,
        method,
        host: None,
        path_and_query: &target.parse().map_err(|_| Refusal::Call)?,
        headers: &[],
        body: body.as_bytes(),
    };
    request.validate().map_err(|_| Refusal::Call)?;
    classify(request, tailnet).map(|found| found.permission)
}
