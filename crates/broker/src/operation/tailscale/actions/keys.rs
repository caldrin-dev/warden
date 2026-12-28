//! What a call that creates a key, or changes one that is a credential, asks for. Its body alone
//! says that, so it is read strictly: a field that is unknown, there twice, of another type or of
//! another kind of key leaves the call unknown to warden. So does a list too long to be read on a
//! phone.

use std::fmt::{self, Write as _};

use serde::de::value::MapAccessDeserializer;
use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value, json};

use super::Action;
use super::scopes::{LISTED, powers};

/// Most scopes that a body can give, and most tags.
const MOST: usize = 20;

/// Most claims that a body can ask for.
const MOST_CLAIMS: usize = 10;

/// What a body asks for, as the owner is told of it, and what that takes.
pub(super) struct Asked {
    /// All of it in words. They quote the body.
    pub(super) effects: String,
    /// The scopes of the token, sorted. Tailscale lets it give no scope or tag that it has not.
    pub(super) scopes: Vec<&'static str>,
    /// The tags of the token, sorted: those that the body names.
    pub(super) tags: Vec<String>,
}

/// A new key.
pub(super) struct Key {
    pub(super) action: Action,
    /// All that the key can do and whom it is for, in one line without spaces that is the same
    /// for the same key. A rule matches it whole.
    pub(super) line: String,
    pub(super) asked: Asked,
}

/// An object with exactly the fields of `T`. Without this, a list of their values would be read
/// as one too.
struct Object<T>(T);

impl<'de, T: DeserializeOwned> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Fields<T>(std::marker::PhantomData<T>);
        impl<'de, T: DeserializeOwned> Visitor<'de> for Fields<T> {
            type Value = T;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }
        d.deserialize_map(Fields(std::marker::PhantomData))
            .map(Self)
    }
}

/// The claims that a sign-in token must have, sorted by name.
struct Claims(Vec<(String, String)>);

impl<'de> Deserialize<'de> for Claims {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Rules;
        impl<'de> Visitor<'de> for Rules {
            type Value = Vec<(String, String)>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of a few strings")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut rules: Self::Value = Vec::new();
                while let Some((name, pattern)) = map.next_entry::<String, String>()? {
                    if rules.iter().any(|(known, _)| *known == name) {
                        return Err(de::Error::custom("a claim is there twice"));
                    }
                    if rules.len() == MOST_CLAIMS {
                        return Err(de::Error::custom("too many claims"));
                    }
                    rules.push((name, pattern));
                }
                rules.sort_unstable();
                Ok(rules)
            }
        }
        d.deserialize_map(Rules).map(Self)
    }
}

/// The kinds that Tailscale documents a way to create.
#[derive(Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Auth,
    Client,
    Federated,
}

/// The body, with every field that Tailscale documents but `nodeAttributes`. The line of a key
/// has no part for those, so a rule for the line would cover them without saying so.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Body {
    key_type: Option<Kind>,
    description: Option<String>,
    capabilities: Option<Object<Capabilities>>,
    expiry_seconds: Option<u64>,
    scopes: Option<Vec<String>>,
    tags: Option<Vec<String>>,
    issuer: Option<String>,
    subject: Option<String>,
    audience: Option<String>,
    custom_claim_rules: Option<Claims>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Capabilities {
    devices: Object<Devices>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Devices {
    create: Option<Object<Create>>,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    reusable: Option<bool>,
    ephemeral: Option<bool>,
    preauthorized: Option<bool>,
    tags: Option<Vec<String>>,
}

/// The new key that `body` asks for, or `None` if warden cannot tell all that it can do. It can be
/// one without the tag that Tailscale asks for.
pub(super) fn created(body: &[u8]) -> Option<Key> {
    let body = Body::read(body)?;
    let mut key = match body.key_type.unwrap_or(Kind::Auth) {
        Kind::Auth => auth(&body)?,
        Kind::Client => {
            let client = Credential::client(&body)?;
            Key {
                action: Action::CreateOauthClient,
                line: client.line(),
                asked: client.asked("An OAuth client.", false),
            }
        }
        Kind::Federated => {
            let identity = Credential::federated(&body)?;
            Key {
                action: Action::CreateFederatedIdentity,
                line: identity.line(),
                asked: identity.asked("A federated identity.", false),
            }
        }
    };
    body.describe(&mut key.asked);
    Some(key)
}

/// What `body` makes of a credential, or `None` if warden cannot tell.
pub(super) fn changed(body: &[u8]) -> Option<Asked> {
    let body = Body::read(body)?;
    let mut asked = match body.key_type? {
        Kind::Auth => return None,
        Kind::Client => Credential::client(&body)?.asked("It becomes an OAuth client.", true),
        Kind::Federated => {
            // Tailscale refuses a change without it.
            body.audience.as_ref()?;
            Credential::federated(&body)?.asked("It becomes a federated identity.", true)
        }
    };
    body.describe(&mut asked);
    Some(asked)
}

impl Body {
    fn read(body: &[u8]) -> Option<Self> {
        let Object(body) = serde_json::from_slice::<Object<Self>>(body).ok()?;
        let said = body.description.as_deref().unwrap_or_default();
        let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b' ');
        (said.len() <= 50 && said.bytes().all(plain)).then_some(body)
    }

    /// Ends `asked` with the description, which is the agent's text.
    fn describe(&self, asked: &mut Asked) {
        if let Some(said) = self.description.as_deref().filter(|said| !said.is_empty()) {
            let _ = write!(asked.effects, " Description: {said}.");
        }
    }

    const fn has_scopes_or_tags(&self) -> bool {
        self.scopes.is_some() || self.tags.is_some()
    }

    const fn has_identity(&self) -> bool {
        self.issuer.is_some()
            || self.subject.is_some()
            || self.audience.is_some()
            || self.custom_claim_rules.is_some()
    }
}

fn auth(body: &Body) -> Option<Key> {
    if body.has_scopes_or_tags() || body.has_identity() {
        return None;
    }
    let Object(capabilities) = body.capabilities.as_ref()?;
    let none = Create::default();
    let create = capabilities.devices.0.create.as_ref();
    let create = create.map_or(&none, |Object(create)| create);
    let tags = tags(create.tags.as_deref().unwrap_or_default())?;
    // Without a flag, Tailscale takes it as false.
    let flags = [
        ("reusable", create.reusable.unwrap_or(false)),
        ("ephemeral", create.ephemeral.unwrap_or(false)),
        ("preauthorized", create.preauthorized.unwrap_or(false)),
    ];
    let mut line: Vec<String> = list("tags", &tags).into_iter().collect();
    line.extend(flags.map(|(name, on)| format!("{name}={}", if on { "yes" } else { "no" })));
    let [reusable, ephemeral, preauthorized] = flags.map(|(_, on)| on);
    let lifetime = match body.expiry_seconds {
        // It could mean at once, or the usual time.
        Some(0) => return None,
        Some(seconds) => {
            line.push(format!("seconds={seconds}"));
            format!("It ends after {seconds} seconds.")
        }
        None => "It ends after the time that Tailscale sets, 90 days.".to_owned(),
    };
    let adds = format!("An auth key that adds devices with {}.", tags.join(", "));
    let effects = [
        adds.as_str(),
        if reusable {
            "It works any number of times."
        } else {
            "It works once."
        },
        if ephemeral {
            "Its devices are removed when they go offline."
        } else {
            "Its devices stay."
        },
        if preauthorized {
            "They need no approval."
        } else {
            "They need approval if the tailnet asks for it."
        },
        &lifetime,
    ];
    Some(Key {
        action: Action::CreateAuthKey,
        line: line.join(";"),
        asked: Asked {
            effects: effects.join(" "),
            scopes: vec!["auth_keys"],
            tags,
        },
    })
}

/// An OAuth client or a federated identity, as a body describes it.
struct Credential<'a> {
    /// The scope to make or change one.
    own: &'static str,
    identity: Option<Identity<'a>>,
    /// Sorted.
    scopes: Vec<&'static str>,
    /// Sorted, or `None` if the body does not say.
    tags: Option<Vec<String>>,
}

/// Whom a federated identity is for. All of it is the agent's text.
struct Identity<'a> {
    issuer: &'a str,
    subject: &'a str,
    audience: Option<&'a str>,
    /// Sorted by name, or `None` if the body does not say.
    claims: Option<&'a [(String, String)]>,
}

impl<'a> Credential<'a> {
    fn client(body: &'a Body) -> Option<Self> {
        if body.has_identity() {
            return None;
        }
        Self::with("oauth_keys", None, body)
    }

    fn federated(body: &'a Body) -> Option<Self> {
        let claims = body.custom_claim_rules.as_ref();
        let claims = claims.map(|Claims(rules)| rules.as_slice());
        for (name, pattern) in claims.unwrap_or_default() {
            shown(name)?;
            shown(pattern)?;
        }
        let audience = match body.audience.as_deref() {
            Some(audience) => Some(shown(audience)?),
            None => None,
        };
        let identity = Identity {
            issuer: shown(body.issuer.as_deref()?)?,
            subject: shown(body.subject.as_deref()?)?,
            audience,
            claims,
        };
        Self::with("federated_keys", Some(identity), body)
    }

    fn with(own: &'static str, identity: Option<Identity<'a>>, body: &Body) -> Option<Self> {
        if body.capabilities.is_some() || body.expiry_seconds.is_some() {
            return None;
        }
        let scopes = scopes(body.scopes.as_deref()?)?;
        let tags = match &body.tags {
            Some(named) => Some(tags(named)?),
            None => None,
        };
        (!scopes.is_empty()).then_some(Self {
            own,
            identity,
            scopes,
            tags,
        })
    }

    fn line(&self) -> String {
        let mut line = Vec::new();
        if let Some(of) = &self.identity {
            line.push(format!("issuer={}", escaped(of.issuer)));
            line.push(format!("subject={}", escaped(of.subject)));
            let audience = of.audience.map(escaped);
            line.extend(audience.map(|audience| format!("audience={audience}")));
            let claims = of.claims.unwrap_or_default().iter();
            let claims: Vec<String> = claims
                .map(|(name, pattern)| format!("{}={}", escaped(name), escaped(pattern)))
                .collect();
            line.extend(list("claims", &claims));
        }
        line.extend(list("scopes", &self.scopes));
        line.extend(list("tags", self.tags.as_deref().unwrap_or_default()));
        line.join(";")
    }

    /// The credential in words that start with `kind`, and what its maker needs. `changes` is
    /// whether there is one already: Tailscale does not say what becomes of a part of it that the
    /// body leaves out.
    fn asked(self, kind: &str, changes: bool) -> Asked {
        let mut said = vec![kind.to_owned()];
        if let Some(of) = &self.identity {
            said.push(format!("Issuer {}.", of.issuer));
            said.push(format!("Subject {}.", of.subject));
            said.extend(of.audience.map(|audience| format!("Audience {audience}.")));
            let claims = of.claims.unwrap_or_default().iter();
            said.extend(claims.map(|(name, pattern)| format!("Claim {name} is {pattern}.")));
            if changes && of.claims.is_none_or(<[_]>::is_empty) {
                let unsaid = "The call names no claim, so it checks none or keeps its own.";
                said.push(unsaid.to_owned());
            }
        }
        let scopes = self.scopes.join(", ");
        said.push(match self.tags.as_deref() {
            None if changes => format!(
                "It has the scopes {scopes}. The call names no tag, so it has none or keeps its \
                 own."
            ),
            None | Some([]) => format!("It has the scopes {scopes} and no tag."),
            Some(tags) => format!(
                "It has the scopes {scopes} and the tags {}.",
                tags.join(", ")
            ),
        });
        said.extend(powers(self.scopes.iter().copied()));
        said.push("It does not end by itself.".to_owned());
        said.push("The token of this call holds these scopes and tags too.".to_owned());
        let mut needed = self.scopes;
        needed.push(self.own);
        needed.sort_unstable();
        needed.dedup();
        Asked {
            effects: said.join(" "),
            scopes: needed,
            tags: self.tags.unwrap_or_default(),
        }
    }
}

/// The part of the line for `values`, if there are any.
fn list(name: &str, values: &[impl AsRef<str>]) -> Option<String> {
    let said: Vec<&str> = values.iter().map(AsRef::as_ref).collect();
    (!said.is_empty()).then(|| format!("{name}={}", said.join(",")))
}

/// `names` sorted, each once. `None` if there are too many or one that Tailscale does not publish.
fn scopes(names: &[String]) -> Option<Vec<&'static str>> {
    let known = |name: &String| LISTED.iter().copied().find(|scope| scope == name);
    let mut scopes = few(names)?.iter().map(known).collect::<Option<Vec<_>>>()?;
    scopes.sort_unstable();
    scopes.dedup();
    Some(scopes)
}

/// `names` sorted, each once. `None` if there are too many or one that is no tag.
fn tags(names: &[String]) -> Option<Vec<String>> {
    let mut tags = few(names)?.to_vec();
    tags.sort_unstable();
    tags.dedup();
    tags.iter().all(|name| tag(name)).then_some(tags)
}

fn few(names: &[String]) -> Option<&[String]> {
    (names.len() <= MOST).then_some(names)
}

fn tag(name: &str) -> bool {
    name.strip_prefix("tag:").is_some_and(|name| {
        (1..=64).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// `text` of the agent as the owner reads it. `None` if it does not show as it is.
fn shown(text: &str) -> Option<&str> {
    ((1..=512).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic())).then_some(text)
}

/// What separates the parts of a line, and how a text in it has the same characters.
const ESCAPES: [(&str, &str); 4] = [("%", "%25"), (";", "%3B"), (",", "%2C"), ("=", "%3D")];

/// `text` as a line has it, so that no text can look like another part.
fn escaped(text: &str) -> String {
    let mut line = text.to_owned();
    for (plain, escape) in ESCAPES {
        line = line.replace(plain, escape);
    }
    line
}

/// The text that a line has as `line`.
fn unescaped(line: &str) -> String {
    let mut text = line.to_owned();
    for (plain, escape) in ESCAPES.into_iter().rev() {
        text = text.replace(escape, plain);
    }
    text
}

/// What the credential of `line` can do by those of its scopes whose name says too little, or
/// nothing.
pub(super) fn powers_in(line: &str) -> Option<String> {
    let mut parts = line.split(';');
    let scopes = parts.find_map(|part| part.strip_prefix("scopes="))?;
    let powers = powers(scopes.split(','));
    (!powers.is_empty()).then(|| powers.join(" "))
}

/// The body of some change of a credential.
pub(super) const SOME_CHANGE: &str = r#"{"keyType":"client","scopes":["dns"]}"#;

/// The body of a call that does `action` with the key of `line`, for an agent that asks ahead. It
/// is only a try: [`created`] tells whether the line is one that a call has.
pub(super) fn body_for(action: &Action, line: &str) -> Option<String> {
    let mut parts = Map::new();
    for part in line.split(';') {
        let (name, value) = part.split_once('=')?;
        let (name, read) = match name {
            "scopes" | "tags" => (name, json!(value.split(',').collect::<Vec<_>>())),
            "reusable" | "ephemeral" | "preauthorized" => (name, json!(value == "yes")),
            "seconds" => (name, json!(value.parse::<u64>().ok()?)),
            "issuer" | "subject" | "audience" => (name, json!(unescaped(value))),
            "claims" => {
                let claims = value.split(',').map(|claim| {
                    let (name, pattern) = claim.split_once('=')?;
                    Some((unescaped(name), json!(unescaped(pattern))))
                });
                let claims = claims.collect::<Option<Map<_, _>>>()?;
                ("customClaimRules", Value::Object(claims))
            }
            _ => return None,
        };
        parts.insert(name.to_owned(), read);
    }
    let seconds = parts.remove("seconds");
    let (kind, mut body) = match action {
        Action::CreateAuthKey => (
            "auth",
            Map::from_iter([(
                "capabilities".to_owned(),
                json!({"devices": {"create": parts}}),
            )]),
        ),
        Action::CreateOauthClient => ("client", parts),
        Action::CreateFederatedIdentity => ("federated", parts),
        _ => return None,
    };
    body.insert("keyType".to_owned(), json!(kind));
    body.extend(seconds.map(|seconds| ("expirySeconds".to_owned(), seconds)));
    Some(Value::Object(body).to_string())
}
