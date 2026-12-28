//! The calls that warden makes to Tailscale for itself: tokens for its identities, and the
//! identities. None is repeated: a caller that wants another try makes it.
//!
//! Tokens and passes are secrets. No error or log line holds anything that Tailscale said,
//! except a status, and the name of a scope or tag that warden itself had sent.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Method};
use reqwest::{RequestBuilder, Url};
use serde::Deserialize;
use serde_json::{Value, json};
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
    pub(crate) fn header(&self) -> Option<HeaderValue> {
        let text = Zeroizing::new(format!("Bearer {}", *self.0));
        let mut value = HeaderValue::from_str(&text).ok()?;
        value.set_sensitive(true);
        Some(value)
    }

    /// Whether `text` holds it, as it is, in another case or in another encoding.
    pub(crate) fn is_in(&self, text: &[u8]) -> bool {
        redact(text, &Needles::new(&self.0, "")).1 != 0
            || text
                .windows(self.0.len())
                .any(|part| part.eq_ignore_ascii_case(self.0.as_bytes()))
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// A step that Tailscale refused, or that failed before a usable answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refusal {
    /// Tailscale's status, if it refused.
    pub status: Option<u16>,
    /// The scope or tag that Tailscale would not give, if it named one that was asked.
    pub missing: Option<String>,
    /// For how many seconds Tailscale asks to be left alone, if it does.
    pub retry_after: Option<i64>,
}

impl Refusal {
    /// The refusal with `status` that says nothing else.
    #[must_use]
    pub const fn of(status: u16) -> Self {
        Self {
            status: Some(status),
            ..NO_ANSWER
        }
    }

    /// Whether it says that nothing was done. An error of Tailscale's own does not say how far
    /// it got, nor does 408, for a call that took too long.
    pub(crate) const fn is_clear(&self) -> bool {
        matches!(self.status, Some(400..=407 | 409..=499))
    }
}

/// There was no answer, or none that warden can use.
pub(super) const NO_ANSWER: Refusal = Refusal {
    status: None,
    missing: None,
    retry_after: None,
};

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

impl Child<'_> {
    /// The subject that it trusts.
    fn subject(&self) -> String {
        format!("{CHILD_SUBJECT}{}", self.request)
    }
}

/// A child identity that exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its ID, which is also its client ID.
    pub id: String,
    /// The request it was made for.
    pub request: Id,
    /// When it was made, Unix seconds.
    pub created: i64,
}

/// The child identities that exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    /// Those that this warden made.
    pub children: Vec<Listed>,
    /// How many more there may be: entries that warden cannot read, and that can be its own.
    pub skipped: usize,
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

/// What an identity holds. How Tailscale says that it has no tag was not seen, so a missing
/// member, null and an empty list all mean that.
#[derive(Deserialize)]
struct Entry {
    scopes: BTreeSet<String>,
    tags: Option<BTreeSet<String>>,
    subject: Option<String>,
    #[serde(flatten)]
    end: End,
}

impl Entry {
    /// Whether this is what was asked for `child`. The subject counts only if it is said: with
    /// another one, the pass for the child does not work.
    fn is(&self, child: &Child<'_>) -> bool {
        let asked = |texts: &[String]| texts.iter().cloned().collect::<BTreeSet<_>>();
        let subject = self.subject.as_ref();
        self.scopes == asked(child.scopes)
            && self.tags.clone().unwrap_or_default() == asked(child.tags)
            && subject.is_none_or(|subject| *subject == child.subject())
    }
}

/// Whether an identity was deleted or has expired. Tailscale still answers a read of it.
#[derive(Deserialize)]
struct End {
    invalid: Option<bool>,
    revoked: Option<String>,
}

impl End {
    fn is_over(&self) -> bool {
        self.invalid == Some(true) || self.revoked.is_some()
    }
}

#[derive(Deserialize)]
struct Keys {
    keys: Vec<Value>,
}

#[derive(Deserialize)]
struct Key {
    id: String,
    #[serde(rename = "keyType")]
    kind: Option<String>,
    issuer: Option<String>,
    subject: Option<String>,
    created: Option<String>,
    #[serde(flatten)]
    end: End,
}

/// What an entry of the list is to warden.
enum Found {
    Child(Listed),
    /// It is over, or not of this warden.
    Other,
    /// It can be a child of this warden, but does not say enough.
    Unreadable,
}

impl Key {
    /// What this is to the warden whose issuer is `issuer`.
    fn found(self, issuer: &str) -> Found {
        let said = |text: Option<String>| text.filter(|text| !text.is_empty());
        let (theirs, subject) = (said(self.issuer), said(self.subject));
        let is_other = self.end.is_over()
            || self.kind.is_some_and(|kind| kind != "federated")
            || theirs.as_ref().is_some_and(|theirs| theirs != issuer)
            || subject
                .as_ref()
                .is_some_and(|subject| !subject.starts_with(CHILD_SUBJECT));
        if is_other {
            return Found::Other;
        }
        let request = subject.as_deref().and_then(|subject| {
            let id = subject.strip_prefix(CHILD_SUBJECT)?;
            Id::try_from(id.to_owned()).ok()
        });
        let created = self
            .created
            .and_then(|time| time.parse::<jiff::Timestamp>().ok());
        match (request, created) {
            (Some(request), Some(created)) if theirs.is_some() && is_identity_id(&self.id) => {
                Found::Child(Listed {
                    id: self.id,
                    request,
                    created: created.as_second(),
                })
            }
            _ => Found::Unreadable,
        }
    }
}

#[derive(Deserialize)]
struct Said {
    message: String,
}

struct Answer {
    status: u16,
    /// Without the secret that the call carried.
    body: Zeroizing<Vec<u8>>,
    /// The header `retry-after`.
    retry_after: Option<HeaderValue>,
}

impl Api<'_> {
    /// The body of `answer`, if that is a success.
    fn accepted(&self, step: &'static str, answer: Answer) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        match answer.status {
            200..=299 => Ok(answer.body),
            _ => Err(self.refused(step, &answer, None)),
        }
    }

    fn refused(&self, step: &'static str, answer: &Answer, missing: Option<String>) -> Refusal {
        let status = answer.status;
        tracing::warn!(step, status, "Tailscale refused a call of warden's own");
        let retry_after = answer.retry_after.as_ref();
        Refusal {
            status: Some(status),
            missing,
            retry_after: retry_after.and_then(|value| seconds(value, self.clock.now())),
        }
    }
}

/// How many seconds after `now` the header `retry-after` names, as a number or as a date.
fn seconds(value: &HeaderValue, now: i64) -> Option<i64> {
    let text = value.to_str().ok()?.trim();
    text.parse().ok().or_else(|| {
        let date = jiff::fmt::rfc2822::parse(text).ok()?;
        Some(date.timestamp().as_second().saturating_sub(now))
    })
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
        let body = self.accepted(STEP, send(STEP, request, &pass).await?)?;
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

    /// A token of `child`, whose ID is `id`.
    ///
    /// # Errors
    /// The [`Refusal`].
    pub async fn child(&self, id: &str, child: &Child<'_>) -> Result<Token, Refusal> {
        self.token(id, &child.subject()).await
    }

    /// Make the identity `child`. Its ID, which is also its client ID. Its subject is
    /// `warden:tailscale:call:<request ID>`. One that Tailscale made otherwise than asked is
    /// deleted again, and refused.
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
            "subject": child.subject(),
        });
        let request = self.keys(Method::POST, parent, None)?.json(&identity);
        let answer = send(STEP, request, &parent.0).await?;
        if matches!(answer.status, 400 | 403) {
            return Err(self.refused(STEP, &answer, named(&answer.body, child)));
        }
        let made: Value = read_as(STEP, &self.accepted(STEP, answer)?)?;
        let id = made["id"].as_str().filter(|id| is_identity_id(id));
        let id = id.ok_or_else(|| unusable(STEP))?;
        if Entry::deserialize(&made).is_ok_and(|entry| entry.is(child)) {
            return Ok(id.to_owned());
        }
        tracing::error!(
            request = %child.request,
            "Tailscale made an identity that is not the one asked for; warden deletes it"
        );
        if self.delete(parent, id).await.is_err() {
            // The caller and the sweep look for it by its subject, which it may not have.
            tracing::error!(
                request = %child.request,
                child = id,
                "the identity that is not the one asked for could not be deleted: delete it at \
                 Tailscale if it stays"
            );
        }
        Err(NO_ANSWER)
    }

    /// Delete the identity `id`, which ends its tokens. One that is gone already is a success.
    ///
    /// # Errors
    /// The [`Refusal`].
    pub async fn delete(&self, parent: &Token, id: &str) -> Result<(), Refusal> {
        const STEP: &str = "deleting an identity";
        let request = self.keys(Method::DELETE, parent, Some(id))?;
        let answer = send(STEP, request, &parent.0).await?;
        if answer.status == 404 {
            return Ok(());
        }
        self.accepted(STEP, answer).map(drop)
    }

    /// The scopes and tags of the identity `id`.
    ///
    /// # Errors
    /// The [`Refusal`]. So is an answer without a scope, which no identity is, and that of an
    /// identity that was deleted or has expired.
    pub async fn read(&self, parent: &Token, id: &str) -> Result<Ceiling, Refusal> {
        const STEP: &str = "reading an identity";
        let request = self.keys(Method::GET, parent, Some(id))?;
        let body = self.accepted(STEP, send(STEP, request, &parent.0).await?)?;
        let entry: Entry = read_as(STEP, &body)?;
        if entry.end.is_over() {
            tracing::warn!("the identity that warden reads was deleted or has expired");
            return Err(NO_ANSWER);
        }
        let (scopes, tags) = (entry.scopes, entry.tags.unwrap_or_default());
        if scopes.is_empty() || !scopes.iter().chain(&tags).all(|text| is_right(text)) {
            return Err(unusable(STEP));
        }
        Ok(Ceiling {
            scopes,
            tags,
            read_at: self.clock.now(),
        })
    }

    /// The identities that this warden made for calls and that still exist: those that trust its
    /// issuer for the subject of a call. An entry that warden cannot read hides no other one,
    /// and is counted.
    ///
    /// # Errors
    /// The [`Refusal`].
    pub async fn children(&self, parent: &Token) -> Result<Listing, Refusal> {
        const STEP: &str = "listing the identities";
        let request = self.keys(Method::GET, parent, None)?;
        let body = self.accepted(STEP, send(STEP, request, &parent.0).await?)?;
        let mut listing = Listing {
            children: Vec::new(),
            skipped: 0,
        };
        for key in read_as::<Keys>(STEP, &body)?.keys {
            match Key::deserialize(key)
                .map_or(Found::Unreadable, |key| key.found(self.issuer.url()))
            {
                Found::Child(child) => listing.children.push(child),
                Found::Other => {}
                Found::Unreadable => listing.skipped += 1,
            }
        }
        if listing.skipped > 0 {
            tracing::warn!(
                skipped = listing.skipped,
                "Tailscale lists identities that warden cannot read and that can be its own"
            );
        }
        Ok(listing)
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
    let retry_after = response.headers().get(RETRY_AFTER).cloned();
    let body = match github_http::read_answer(response, MAX_BYTES).await {
        Ok(body) => body,
        Err(_) if !status.is_success() => Zeroizing::default(),
        Err(_) => return Err(failed("the answer is cut, encoded or over 256 KiB")),
    };
    let (body, _) = redact(&body, &Needles::new(secret, ""));
    Ok(Answer {
        status: status.as_u16(),
        body: Zeroizing::new(body),
        retry_after,
    })
}
