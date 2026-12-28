//! What the fake holds, and how it answers a call.

use std::sync::Arc;

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use axum::http::header;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use super::super::ManualClock;
use super::super::upstream::{Gate, Received};
use super::scopes::{holds, is_known, needed};
use super::{Identity, TAILNET, TOKEN_PREFIX, audience};
use crate::requests::Clock as _;

/// How long a token lasts, whatever is asked, in seconds.
const TOKEN_SECS: i64 = 3600;
/// How long an auth key lasts if its maker does not say, in seconds.
const AUTH_KEY_SECS: i64 = 90 * 24 * 3600;
/// The longest description, in characters.
const MAX_DESCRIPTION: usize = 50;

/// What a call is refused with.
type Refused = (u16, String);

fn refused<T>(status: u16, message: &str) -> Result<T, Refused> {
    Err((status, message.to_owned()))
}

/// The kinds of keys, each with its own scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Auth,
    Client,
    Federated,
}

impl Kind {
    const ALL: [Self; 3] = [Self::Auth, Self::Client, Self::Federated];

    const fn name(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Client => "client",
            Self::Federated => "federated",
        }
    }

    const fn scope(self) -> &'static str {
        match self {
            Self::Auth => "auth_keys",
            Self::Client => "oauth_keys",
            Self::Federated => "federated_keys",
        }
    }

    fn read_scope(self) -> String {
        format!("{}:read", self.scope())
    }
}

/// A key that is no federated identity, or one that was deleted: what a read of it answers.
struct Entry {
    kind: Kind,
    json: Value,
}

struct Issued {
    token: String,
    identity: String,
    expires: i64,
}

/// What a test chose for the next call to a path.
enum Script {
    /// This status and these headers, before anything is done.
    Fail(u16, Vec<(String, String)>),
    /// These headers and this body, in place of those of a success.
    Say(Vec<(String, String)>, String),
}

/// An answer: its status, its headers and its body.
pub(super) struct Answer(
    pub(super) u16,
    pub(super) Vec<(String, String)>,
    pub(super) Value,
);

pub(super) struct Inner {
    clock: Arc<ManualClock>,
    /// The published keys that passes are verified with.
    keys: Value,
    pub(super) identities: Vec<Identity>,
    /// The auth keys and OAuth clients there are now.
    others: Vec<Entry>,
    deleted: Vec<Entry>,
    tokens: Vec<Issued>,
    made: u32,
    pub(super) calls: Vec<Received>,
    scripted: Vec<(String, Script)>,
    held: Vec<(String, Gate)>,
}

/// Take the first of `chosen` that is for `path`: one whose own path ends it, or is in it if it
/// ends with a slash.
fn take<T>(chosen: &mut Vec<(String, T)>, path: &str) -> Option<T> {
    let at = chosen.iter().position(|(wanted, _)| {
        path.ends_with(wanted) || (wanted.ends_with('/') && path.contains(wanted))
    })?;
    Some(chosen.remove(at).1)
}

fn pairs(headers: &[(&str, &str)]) -> Vec<(String, String)> {
    let headers = headers.iter();
    headers
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn path_of(call: &Received) -> &str {
    let path = call.path_and_query.split('?').next();
    path.unwrap_or_default()
}

/// The texts of the list `member` of `asked`. None if one is not a text.
fn texts(asked: &Value, member: &str) -> Option<Vec<String>> {
    match &asked[member] {
        Value::Null => Some(Vec::new()),
        list => list
            .as_array()?
            .iter()
            .map(|text| text.as_str().map(str::to_owned))
            .collect(),
    }
}

fn check_tags(maker: &Identity, tags: &[String]) -> Result<(), Refused> {
    match tags.iter().find(|tag| !maker.tags.contains(tag)) {
        None => Ok(()),
        Some(tag) => refused(
            400,
            &format!("requested tags [{tag}] are invalid or not permitted"),
        ),
    }
}

impl Inner {
    pub(super) fn new(keys: Value, clock: Arc<ManualClock>) -> Self {
        Self {
            clock,
            keys,
            identities: Vec::new(),
            // One that somebody made before, and that has no subject.
            others: vec![Entry {
                kind: Kind::Auth,
                json: json!({"id": "kauthCNTRL", "keyType": "auth",
                    "created": "2026-01-01T00:00:00Z"}),
            }],
            deleted: Vec::new(),
            tokens: Vec::new(),
            made: 0,
            calls: Vec::new(),
            scripted: Vec::new(),
            held: Vec::new(),
        }
    }

    pub(super) fn fail_next(&mut self, path: &str, status: u16, headers: &[(&str, &str)]) {
        let failure = Script::Fail(status, pairs(headers));
        self.scripted.push((path.to_owned(), failure));
    }

    pub(super) fn answer_next(&mut self, path: &str, headers: &[(&str, &str)], body: &Value) {
        let answer = Script::Say(pairs(headers), body.to_string());
        self.scripted.push((path.to_owned(), answer));
    }

    pub(super) fn hold_next(&mut self, path: &str) -> Gate {
        let gate = Gate::new();
        self.held.push((path.to_owned(), gate.clone()));
        gate
    }

    /// The gate that holds the answer to `call`, if a test holds it.
    pub(super) fn gate(&mut self, call: &Received) -> Option<Gate> {
        take(&mut self.held, path_of(call))
    }

    fn id(&mut self) -> String {
        self.made += 1;
        format!("TexampleCNTRL-k{}CNTRL", self.made)
    }

    fn time(&self, after: i64) -> String {
        let time = jiff::Timestamp::from_second(self.clock.now() + after);
        time.expect("a time in range").to_string()
    }

    pub(super) fn add(
        &mut self,
        issuer: &str,
        subject: &str,
        description: &str,
        scopes: Vec<String>,
        tags: Vec<String>,
    ) -> String {
        let id = self.id();
        self.identities.push(Identity {
            id: id.clone(),
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            description: description.to_owned(),
            scopes,
            tags,
            created: self.clock.now(),
        });
        id
    }

    /// The claims of `pass`, if a published key signed it and it is valid now.
    fn claims(&self, pass: &str) -> Option<Value> {
        let decode = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
        let (signed, signature) = pass.rsplit_once('.')?;
        let (head, claims) = signed.split_once('.')?;
        let head: Value = serde_json::from_slice(&decode(head)?).ok()?;
        let keys = self.keys["keys"].as_array()?;
        let key = keys.iter().find(|key| key["kid"] == head["kid"])?;
        RsaPublicKeyComponents {
            n: decode(key["n"].as_str()?)?,
            e: decode(key["e"].as_str()?)?,
        }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            signed.as_bytes(),
            &decode(signature)?,
        )
        .ok()?;
        let claims: Value = serde_json::from_slice(&decode(claims)?).ok()?;
        let now = self.clock.now();
        let valid = claims["nbf"].as_i64()? <= now && now < claims["exp"].as_i64()?;
        (head["alg"] == "RS256" && valid).then_some(claims)
    }

    fn exchange(&mut self, body: &[u8]) -> Result<Value, Refused> {
        let field = |wanted: &str| {
            url::form_urlencoded::parse(body)
                .find(|(name, _)| name == wanted)
                .map_or_default(|(_, value)| value.into_owned())
        };
        let id = field("client_id");
        let claims = self.claims(&field("jwt"));
        let trusted = self.identities.iter().find(|identity| {
            claims.as_ref().is_some_and(|claims| {
                identity.id == id
                    && claims["iss"] == identity.issuer.as_str()
                    && claims["sub"] == identity.subject.as_str()
                    && claims["aud"] == audience(&id).as_str()
            })
        });
        let Some(identity) = trusted else {
            return refused(401, "invalid token");
        };
        let token = format!("{TOKEN_PREFIX}{}", random());
        let scope = identity.scopes.join(" ");
        self.tokens.push(Issued {
            token: token.clone(),
            identity: id,
            expires: self.clock.now() + TOKEN_SECS,
        });
        Ok(json!({
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": TOKEN_SECS,
            "scope": scope,
        }))
    }

    /// The ID of the identity that `token` was given to.
    pub(super) fn holder(&self, token: &str) -> Option<&str> {
        let issued = self.tokens.iter().find(|issued| issued.token == token);
        issued.map(|issued| issued.identity.as_str())
    }

    /// The identity whose live token `token` is.
    fn caller(&self, token: &str) -> Result<Identity, Refused> {
        let now = self.clock.now();
        let issued = self
            .tokens
            .iter()
            .find(|issued| issued.token == token && now < issued.expires);
        issued
            .and_then(|issued| self.identities.iter().find(|i| i.id == issued.identity))
            .cloned()
            .ok_or_else(|| (401, "API token invalid".to_owned()))
    }

    fn create(&mut self, maker: &Identity, body: &[u8]) -> Result<Value, Refused> {
        let Ok(asked) = serde_json::from_slice::<Value>(body) else {
            return refused(400, "invalid body");
        };
        let kind = match &asked["keyType"] {
            Value::Null => Some(Kind::Auth),
            name => Kind::ALL.into_iter().find(|kind| *name == kind.name()),
        };
        let Some(kind) = kind else {
            return refused(400, "invalid key type");
        };
        permit(maker, kind.scope())?;
        let description = asked["description"].as_str().unwrap_or_default();
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == ' ';
        if !description.chars().all(plain) || description.len() > MAX_DESCRIPTION {
            return refused(400, "invalid description");
        }
        match kind {
            Kind::Auth => self.auth_key(maker, &asked, description),
            Kind::Client | Kind::Federated => self.credential(maker, kind, &asked, description),
        }
    }

    fn auth_key(
        &mut self,
        maker: &Identity,
        asked: &Value,
        description: &str,
    ) -> Result<Value, Refused> {
        let devices = &asked["capabilities"]["devices"];
        let Some(tags) = texts(&devices["create"], "tags").filter(|_| devices.is_object()) else {
            return refused(400, "invalid capabilities");
        };
        // No person owns the key, so its tags have to.
        if tags.is_empty() {
            return refused(400, "an auth key of the tailnet must have tags");
        }
        check_tags(maker, &tags)?;
        let secs = asked["expirySeconds"].as_i64().unwrap_or(AUTH_KEY_SECS);
        let made = json!({
            "id": self.id(),
            "keyType": Kind::Auth.name(),
            "created": self.time(0),
            "expires": self.time(secs),
            "expirySeconds": secs,
            "description": description,
            "capabilities": asked["capabilities"],
        });
        Ok(self.keep(Kind::Auth, made, "tskey-auth-"))
    }

    /// Keep `made`, and answer it with its secret, which no later answer has.
    fn keep(&mut self, kind: Kind, made: Value, prefix: &str) -> Value {
        let mut answer = made.clone();
        answer["key"] = json!(format!("{prefix}{}", random()));
        self.others.push(Entry { kind, json: made });
        answer
    }

    /// An OAuth client or a federated identity.
    fn credential(
        &mut self,
        maker: &Identity,
        kind: Kind,
        asked: &Value,
        description: &str,
    ) -> Result<Value, Refused> {
        let (Some(scopes), Some(tags)) = (texts(asked, "scopes"), texts(asked, "tags")) else {
            return refused(400, "invalid scopes or tags");
        };
        if scopes.is_empty() || !scopes.iter().all(|scope| is_known(scope)) {
            return refused(400, "invalid scopes");
        }
        if let Some(scope) = scopes.iter().find(|scope| !holds(&maker.scopes, scope)) {
            return refused(403, &format!("actor cannot set scopes: [{scope}]"));
        }
        check_tags(maker, &tags)?;
        let needs_tag = |scope: &String| scope == "auth_keys" || scope == "devices:core";
        if tags.is_empty() && scopes.iter().any(needs_tag) {
            return refused(400, "tags are required for these scopes");
        }
        if kind == Kind::Client {
            let made = json!({
                "id": self.id(),
                "keyType": kind.name(),
                "created": self.time(0),
                "description": description,
                "scopes": scopes,
                "tags": tags,
            });
            return Ok(self.keep(kind, made, "tskey-client-"));
        }
        let text = |member: &str| asked[member].as_str().unwrap_or_default();
        let (issuer, subject) = (text("issuer"), text("subject"));
        if !issuer.starts_with("https://") || subject.is_empty() {
            return refused(400, "invalid issuer or subject");
        }
        let id = self.add(issuer, subject, description, scopes, tags);
        self.find(&id).map(|(_, json)| json)
    }

    /// The kind of the key `id` and what a read of it answers. A deleted one is still answered.
    fn find(&self, id: &str) -> Result<(Kind, Value), Refused> {
        if let Some(identity) = self.identities.iter().find(|i| i.id == id) {
            return Ok((Kind::Federated, identity.json()));
        }
        let mut entries = self.others.iter().chain(&self.deleted);
        match entries.find(|entry| entry.json["id"] == id) {
            Some(entry) => Ok((entry.kind, entry.json.clone())),
            None => refused(404, "not found"),
        }
    }

    fn delete(&mut self, id: &str) -> Result<Value, Refused> {
        let (kind, mut json) = self.find(id)?;
        if json["invalid"] == true {
            return refused(404, "not found");
        }
        self.identities.retain(|identity| identity.id != id);
        self.others.retain(|entry| entry.json["id"] != id);
        json["invalid"] = json!(true);
        json["revoked"] = json!(self.time(0));
        self.deleted.push(Entry { kind, json });
        Ok(json!({}))
    }

    /// The answer to a call about the keys, or about the key `id`.
    fn answer_keys(
        &mut self,
        caller: &Identity,
        call: &Received,
        id: Option<&str>,
    ) -> Result<Value, Refused> {
        let reads = call.method == "GET";
        let Some(id) = id else {
            return match call.method.as_str() {
                "POST" => self.create(caller, &call.body),
                "GET" => self.list(caller),
                _ => refused(405, "method not allowed"),
            };
        };
        if !reads && call.method != "DELETE" {
            return refused(405, "method not allowed");
        }
        let (kind, json) = self.find(id)?;
        if reads {
            permit(caller, &kind.read_scope())?;
            return Ok(json);
        }
        permit(caller, kind.scope())?;
        self.delete(id)
    }

    /// The keys there are now, of the kinds that `caller` may read.
    fn list(&self, caller: &Identity) -> Result<Value, Refused> {
        let mut read = Kind::ALL.to_vec();
        read.retain(|kind| holds(&caller.scopes, &kind.read_scope()));
        if read.is_empty() {
            return refused(403, NO_PERMISSION);
        }
        let identities = self.identities.iter();
        let identities = identities.map(|identity| (Kind::Federated, identity.json()));
        let others = self.others.iter();
        let others = others.map(|entry| (entry.kind, entry.json.clone()));
        let listed = identities.chain(others);
        let listed = listed.filter(|(kind, _)| read.contains(kind));
        let keys: Vec<Value> = listed.map(|(_, json)| json).collect();
        Ok(json!({"keys": keys}))
    }

    /// The answer to `call`, which is done when this returns.
    pub(super) fn answer(&mut self, call: &Received) -> Answer {
        let path = path_of(call);
        let bearer = call.headers.get(header::AUTHORIZATION);
        let bearer = bearer.and_then(|v| v.to_str().ok()).unwrap_or_default();
        let token = bearer.strip_prefix("Bearer ").unwrap_or_default();
        let say =
            |status: u16, message: String| Answer(status, Vec::new(), json!({"message": message}));
        let script = take(&mut self.scripted, path);
        if let Some(Script::Fail(status, headers)) = script {
            let body = String::from_utf8_lossy(&call.body);
            let message = format!("refused [{bearer}] {body}");
            return Answer(status, headers, json!({"message": message}));
        }
        match (self.done(call, path, token), script) {
            (Err((status, message)), _) => say(status, message),
            (Ok(body), Some(Script::Say(mut headers, chosen))) => {
                let id = body["id"].as_str().unwrap_or_default();
                let chosen = chosen.replace("<token>", token).replace("<id>", id);
                for (_, value) in &mut headers {
                    *value = value.replace("<token>", token);
                }
                Answer(200, headers, serde_json::from_str(&chosen).expect("JSON"))
            }
            (Ok(body), _) => Answer(200, Vec::new(), body),
        }
    }

    fn done(&mut self, call: &Received, path: &str, token: &str) -> Result<Value, Refused> {
        if path == "/api/v2/oauth/token-exchange" {
            return self.exchange(&call.body);
        }
        let caller = self.caller(token)?;
        let in_tailnet = path.strip_prefix("/api/v2/tailnet/");
        if let Some((tailnet, rest)) = in_tailnet.and_then(|path| path.split_once('/')) {
            if tailnet != TAILNET && tailnet != "-" {
                return refused(404, "tailnet not found");
            }
            match rest.split_once('/') {
                None if rest == "keys" => return self.answer_keys(&caller, call, None),
                Some(("keys", id)) => return self.answer_keys(&caller, call, Some(id)),
                _ => {}
            }
        }
        permit(&caller, needed(&call.method, path))?;
        Ok(json!({}))
    }
}

const NO_PERMISSION: &str = "calling actor does not have enough permissions";

fn permit(caller: &Identity, scope: &str) -> Result<(), Refused> {
    if holds(&caller.scopes, scope) {
        Ok(())
    } else {
        refused(403, NO_PERMISSION)
    }
}

/// The part of a secret that is random.
fn random() -> String {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).expect("random bytes");
    hex::encode(bytes)
}
