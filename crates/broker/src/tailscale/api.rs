//! The calls that warden makes to Tailscale for itself: tokens for its identities, and the
//! identities. None is repeated: a caller that wants another try makes it.
//!
//! Tokens and passes are secrets. No error or log line holds anything that Tailscale said,
//! except a status, and the name of a scope or tag that warden itself had sent.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method};
use reqwest::{RequestBuilder, Url};
use serde::Deserialize;
use serde_json::json;
use warden_broker_proto::Id;
use zeroize::Zeroizing;

use super::Ceiling;
use crate::github_http;
use crate::issuer::Issuer;
use crate::policy::{TailscaleTarget, is_identity_id};
use crate::proxy::{Needles, redact};
use crate::requests::Clock;

/// How long each call may take, its answer included.
const TIMEOUT: Duration = Duration::from_secs(10);
/// The largest answer read.
const MAX_BYTES: usize = 256 * 1024;
/// The longest token accepted. A real one is under 100 bytes.
const MAX_TOKEN: usize = 4096;

/// The subject of the pass for a parent identity.
const PARENT_SUBJECT: &str = "warden:tailscale:parent";
/// What the subject of each child starts with, before the ID of its request.
const CHILD_SUBJECT: &str = "warden:tailscale:call:";

/// A Tailscale access token. Never printed, wiped on drop.
pub struct Token(Zeroizing<String>);

impl Token {
    /// The header that carries it.
    fn header(&self) -> Option<HeaderValue> {
        let text = Zeroizing::new(format!("Bearer {}", *self.0));
        let mut value = HeaderValue::from_str(&text).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// A step that Tailscale refused, with its status, or that failed before a usable answer. The
/// text is the scope or tag that Tailscale would not give, if it named one that was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub Option<u16>, pub Option<String>);

/// There was no answer, or none that warden can use.
const NO_ANSWER: Refusal = Refusal(None, None);

/// The identity to make for one approved call.
#[derive(Debug, Clone, Copy)]
pub struct Child<'a> {
    /// The approved request.
    pub request: &'a Id,
    /// Exactly the scopes that the call needs.
    pub scopes: &'a [String],
    /// Exactly the tags that the call needs.
    pub tags: &'a [String],
}

/// A child identity that exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its ID, which is also its client ID.
    pub id: String,
    /// Its subject, which names its request.
    pub subject: String,
    /// When it was made, Unix seconds.
    pub created: i64,
}

/// Tailscale's API for the identities of one tailnet.
pub struct Api<'a> {
    target: &'a TailscaleTarget,
    issuer: &'a Issuer,
    clock: &'a dyn Clock,
}

impl fmt::Debug for Api<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Api")
            .field("target", self.target)
            .field("issuer", self.issuer)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Exchanged<'a> {
    access_token: &'a str,
}

#[derive(Deserialize)]
struct Made {
    id: String,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(default)]
    scopes: BTreeSet<String>,
    #[serde(default)]
    tags: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Keys {
    keys: Vec<Key>,
}

#[derive(Deserialize)]
struct Key {
    id: String,
    #[serde(rename = "keyType")]
    kind: Option<String>,
    subject: Option<String>,
    created: Option<String>,
}

#[derive(Deserialize)]
struct Said {
    message: String,
}

/// An answer: its status and its body, without the secret that the call carried.
struct Answer(u16, Zeroizing<Vec<u8>>);

impl Answer {
    /// The body of a success.
    fn accepted(self, step: &'static str) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        match self.0 {
            200..=299 => Ok(self.1),
            status => Err(refused(step, status, None)),
        }
    }
}

fn refused(step: &'static str, status: u16, named: Option<String>) -> Refusal {
    tracing::warn!(step, status, "Tailscale refused a call of warden's own");
    Refusal(Some(status), named)
}

/// The answer cannot be used. The cause goes to the log without any of its text.
fn unusable(step: &'static str) -> Refusal {
    tracing::warn!(step, "Tailscale gave an answer that warden cannot use");
    NO_ANSWER
}

/// `body` read as a `T`. Never repeats the error, which can quote the body.
fn read_as<'b, T: Deserialize<'b>>(step: &'static str, body: &'b [u8]) -> Result<T, Refusal> {
    serde_json::from_slice(body).map_err(|_| unusable(step))
}

/// Whether `text` can be a scope or a tag. The marker of a redacted secret cannot.
fn is_right(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
}

/// The scope or tag of `child` that `body` names between brackets, as Tailscale does.
fn named(body: &[u8], child: &Child<'_>) -> Option<String> {
    let said: Said = serde_json::from_slice(body).ok()?;
    let (_, rest) = said.message.split_once('[')?;
    let (list, _) = rest.split_once(']')?;
    let names: Vec<&str> = list.split([' ', ',']).collect();
    let mut asked = child.scopes.iter().chain(child.tags);
    asked.find(|asked| names.contains(&asked.as_str())).cloned()
}

impl<'a> Api<'a> {
    /// Calls for `target`, with the passes of `issuer` at the time of `clock`.
    #[must_use]
    pub fn new(target: &'a TailscaleTarget, issuer: &'a Issuer, clock: &'a dyn Clock) -> Self {
        Self {
            target,
            issuer,
            clock,
        }
    }

    /// Exchange a new pass for a token of the identity `client_id`, which trusts `subject`.
    ///
    /// # Errors
    /// The [`Refusal`].
    pub async fn token(&self, client_id: &str, subject: &str) -> Result<Token, Refusal> {
        const STEP: &str = "token exchange";
        if !is_identity_id(client_id) {
            return Err(NO_ANSWER);
        }
        // The audience that Tailscale gives an identity made without one.
        let audience = format!("api.tailscale.com/{client_id}");
        let pass = self
            .issuer
            .pass(subject, &audience, self.clock.now())
            .map_err(|_| NO_ANSWER)?;
        // Neither value has a character that a form escapes.
        let form = Zeroizing::new(format!("client_id={client_id}&jwt={}", *pass));
        let request = self
            .request(Method::POST, &["oauth", "token-exchange"])?
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form.as_bytes().to_vec());
        let body = send(STEP, request, &pass).await?.accepted(STEP)?;
        let token = read_as::<Exchanged<'_>>(STEP, &body)?.access_token;
        let usable = (1..=MAX_TOKEN).contains(&token.len())
            && token.bytes().all(|byte| byte.is_ascii_graphic());
        if !usable {
            return Err(unusable(STEP));
        }
        Ok(Token(Zeroizing::new(token.to_owned())))
    }

    /// A token of the parent identity.
    ///
    /// # Errors
    /// The [`Refusal`].
    pub async fn parent(&self) -> Result<Token, Refusal> {
        self.token(&self.target.parent, PARENT_SUBJECT).await
    }

    /// Make the identity `child`. Its ID, which is also its client ID. Its subject is
    /// `warden:tailscale:call:<request ID>`.
    ///
    /// # Errors
    /// The [`Refusal`], which names the scope or tag that the parent may not give.
    pub async fn create(&self, parent: &Token, child: &Child<'_>) -> Result<String, Refusal> {
        const STEP: &str = "making an identity";
        let identity = json!({
            "keyType": "federated",
            "description": format!("warden-{}", child.request),
            "scopes": child.scopes,
            "tags": child.tags,
            "issuer": self.issuer.url(),
            "subject": format!("{CHILD_SUBJECT}{}", child.request),
        });
        let request = self.keys(Method::POST, parent, None)?.json(&identity);
        let answer = send(STEP, request, &parent.0).await?;
        if matches!(answer.0, 400 | 403) {
            return Err(refused(STEP, answer.0, named(&answer.1, child)));
        }
        let id = read_as::<Made>(STEP, &answer.accepted(STEP)?)?.id;
        if is_identity_id(&id) {
            Ok(id)
        } else {
            Err(unusable(STEP))
        }
    }

    /// Delete the identity `id`, which ends its tokens. One that is gone already is a success.
    ///
    /// # Errors
    /// The [`Refusal`].
    pub async fn delete(&self, parent: &Token, id: &str) -> Result<(), Refusal> {
        const STEP: &str = "deleting an identity";
        let request = self.keys(Method::DELETE, parent, Some(id))?;
        let answer = send(STEP, request, &parent.0).await?;
        if answer.0 == 404 {
            return Ok(());
        }
        answer.accepted(STEP).map(drop)
    }

    /// The scopes and tags of the identity `id`.
    ///
    /// # Errors
    /// The [`Refusal`].
    pub async fn read(&self, parent: &Token, id: &str) -> Result<Ceiling, Refusal> {
        const STEP: &str = "reading an identity";
        let request = self.keys(Method::GET, parent, Some(id))?;
        let body = send(STEP, request, &parent.0).await?.accepted(STEP)?;
        let Entry { scopes, tags } = read_as(STEP, &body)?;
        if !scopes.iter().chain(&tags).all(|text| is_right(text)) {
            return Err(unusable(STEP));
        }
        Ok(Ceiling {
            scopes,
            tags,
            read_at: self.clock.now(),
        })
    }

    /// The identities that warden made for calls and that still exist.
    ///
    /// # Errors
    /// The [`Refusal`]. A federated identity without a subject, or a child without a usable ID
    /// or time, refuses the list: leaving it out would hide it.
    pub async fn children(&self, parent: &Token) -> Result<Vec<Listed>, Refusal> {
        const STEP: &str = "listing the identities";
        let request = self.keys(Method::GET, parent, None)?;
        let body = send(STEP, request, &parent.0).await?.accepted(STEP)?;
        let mut children = Vec::new();
        for key in read_as::<Keys>(STEP, &body)?.keys {
            let Some(subject) = key.subject.filter(|subject| !subject.is_empty()) else {
                if key.kind.is_none_or(|kind| kind == "federated") {
                    return Err(unusable(STEP));
                }
                continue;
            };
            if !subject.starts_with(CHILD_SUBJECT) {
                continue;
            }
            let created = key
                .created
                .and_then(|time| time.parse::<jiff::Timestamp>().ok())
                .filter(|_| is_identity_id(&key.id))
                .ok_or_else(|| unusable(STEP))?;
            children.push(Listed {
                id: key.id,
                subject,
                created: created.as_second(),
            });
        }
        Ok(children)
    }

    /// A call about the identities of the tailnet, or about `id`.
    fn keys(
        &self,
        method: Method,
        token: &Token,
        id: Option<&str>,
    ) -> Result<RequestBuilder, Refusal> {
        let mut path = vec!["tailnet", self.target.tailnet.as_str(), "keys"];
        if let Some(id) = id {
            if !is_identity_id(id) {
                return Err(NO_ANSWER);
            }
            path.push(id);
        }
        let bearer = token.header().ok_or(NO_ANSWER)?;
        Ok(self.request(method, &path)?.header(AUTHORIZATION, bearer))
    }

    fn request(&self, method: Method, path: &[&str]) -> Result<RequestBuilder, Refusal> {
        let mut url: Url = self.target.origin.clone();
        url.path_segments_mut()
            .map_err(|()| NO_ANSWER)?
            .clear()
            .extend(["api", "v2"])
            .extend(path);
        let request = self.target.client.request(method, url);
        Ok(request.timeout(TIMEOUT).header(ACCEPT_ENCODING, "identity"))
    }
}

/// Send `request`, which carries `secret`. The answer has it removed. A refusal whose body
/// cannot be read is still an answer, with an empty body.
async fn send(
    step: &'static str,
    request: RequestBuilder,
    secret: &str,
) -> Result<Answer, Refusal> {
    let failed = |cause: &str| {
        tracing::warn!(step, cause, "a call of warden's own to Tailscale failed");
        NO_ANSWER
    };
    let response = request.send().await.map_err(|e| {
        failed(if e.is_timeout() {
            "no answer in time"
        } else {
            "no connection"
        })
    })?;
    let status = response.status();
    let body = match github_http::read_answer(response, MAX_BYTES).await {
        Ok(body) => body,
        Err(_) if !status.is_success() => Zeroizing::default(),
        Err(_) => return Err(failed("the answer is cut, encoded or over 256 KiB")),
    };
    let (body, _) = redact(&body, &Needles::new(secret, ""));
    Ok(Answer(status.as_u16(), Zeroizing::new(body)))
}
