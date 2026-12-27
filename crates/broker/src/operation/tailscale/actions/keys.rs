//! What a call that creates a key asks for. Its body alone says that, so it is read strictly: a
//! field that is unknown, there twice, of another type or of another kind of key leaves the call
//! unknown to warden.

use std::fmt::{self, Write as _};

use serde::de::value::MapAccessDeserializer;
use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value, json};

use super::Action;

/// A key as the owner is told of it.
pub(super) struct Key {
    pub(super) action: Action,
    /// All that the key can do, in one line without spaces that is the same for the same key. A
    /// rule matches it whole.
    pub(super) line: String,
    /// The same in words, with what is not in `line`: they quote the body.
    pub(super) effects: String,
    pub(super) scope: &'static str,
    /// The tags of the devices that an auth key adds, sorted.
    pub(super) device_tags: Option<Vec<String>>,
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

/// The claims that a sign-in token must have, in the order of the body.
#[derive(Default)]
struct Claims(Vec<(String, String)>);

impl<'de> Deserialize<'de> for Claims {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Rules;
        impl<'de> Visitor<'de> for Rules {
            type Value = Vec<(String, String)>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of strings")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut rules: Self::Value = Vec::new();
                while let Some((name, pattern)) = map.next_entry::<String, String>()? {
                    if rules.iter().any(|(known, _)| *known == name) {
                        return Err(de::Error::custom("a claim is there twice"));
                    }
                    rules.push((name, pattern));
                }
                Ok(rules)
            }
        }
        d.deserialize_map(Rules).map(Self)
    }
}

#[derive(Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Auth,
    Client,
    Federated,
    Api,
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

/// The key that `body` asks for, or `None` if warden cannot tell all that it can do.
pub(super) fn read(body: &[u8]) -> Option<Key> {
    let Object(body) = serde_json::from_slice::<Object<Body>>(body).ok()?;
    let said = body.description.as_deref().unwrap_or_default();
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b' ');
    if said.len() > 50 || !said.bytes().all(plain) {
        return None;
    }
    let mut key = match body.key_type.unwrap_or(Kind::Auth) {
        Kind::Auth => auth(&body),
        Kind::Client => client(&body),
        Kind::Federated => federated(&body),
        Kind::Api => api(&body),
    }?;
    if !said.is_empty() {
        let _ = write!(key.effects, " Description: {said}.");
    }
    Some(key)
}

impl Body {
    const fn has_scopes_or_tags(&self) -> bool {
        self.scopes.is_some() || self.tags.is_some()
    }

    const fn has_identity(&self) -> bool {
        self.issuer.is_some()
            || self.subject.is_some()
            || self.audience.is_some()
            || self.custom_claim_rules.is_some()
    }

    /// The scopes and the tags, each sorted. `None` without a scope.
    fn granted(&self) -> Option<(Vec<String>, Vec<String>)> {
        let scopes = sorted(self.scopes.as_deref().unwrap_or_default(), scope)?;
        let tags = sorted(self.tags.as_deref().unwrap_or_default(), tag)?;
        (!scopes.is_empty()).then_some((scopes, tags))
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
    let tags = sorted(create.tags.as_deref().unwrap_or_default(), tag)?;
    // Without a flag, Tailscale takes it as false.
    let flags = [
        ("reusable", create.reusable.unwrap_or(false)),
        ("ephemeral", create.ephemeral.unwrap_or(false)),
        ("preauthorized", create.preauthorized.unwrap_or(false)),
    ];
    let mut line = list("tags", &tags);
    line.extend(flags.map(|(name, on)| format!("{name}={}", if on { "yes" } else { "no" })));
    let [reusable, ephemeral, preauthorized] = flags.map(|(_, on)| on);
    let effects = [
        format!("An auth key that adds devices {}.", with_tags(&tags)),
        if reusable {
            "It works any number of times."
        } else {
            "It works once."
        }
        .to_owned(),
        if ephemeral {
            "Its devices are removed when they go offline."
        } else {
            "Its devices stay."
        }
        .to_owned(),
        if preauthorized {
            "They need no approval."
        } else {
            "They need approval if the tailnet asks for it."
        }
        .to_owned(),
        lifetime(body, &mut line)?,
    ];
    Some(Key {
        action: Action::CreateAuthKey,
        line: line.join(";"),
        effects: effects.join(" "),
        scope: "auth_keys",
        device_tags: Some(tags),
    })
}

fn client(body: &Body) -> Option<Key> {
    if body.capabilities.is_some() || body.expiry_seconds.is_some() || body.has_identity() {
        return None;
    }
    let (scopes, tags) = body.granted()?;
    Some(Key {
        action: Action::CreateOauthClient,
        line: [list("scopes", &scopes), list("tags", &tags)]
            .concat()
            .join(";"),
        effects: format!(
            "An OAuth client with {}. It does not end by itself.",
            granting(&scopes, &tags)
        ),
        scope: "oauth_keys",
        device_tags: None,
    })
}

fn federated(body: &Body) -> Option<Key> {
    if body.capabilities.is_some() || body.expiry_seconds.is_some() {
        return None;
    }
    let (scopes, tags) = body.granted()?;
    let (issuer, subject) = (body.issuer.as_deref()?, body.subject.as_deref()?);
    let mut effects = format!(
        "A federated identity with {}. It does not end by itself. Issuer {}. Subject {}.",
        granting(&scopes, &tags),
        shown(issuer)?,
        shown(subject)?
    );
    if let Some(audience) = body.audience.as_deref() {
        let _ = write!(effects, " Audience {}.", shown(audience)?);
    }
    for (name, pattern) in body
        .custom_claim_rules
        .iter()
        .flat_map(|Claims(rules)| rules)
    {
        let _ = write!(effects, " Claim {} is {}.", shown(name)?, shown(pattern)?);
    }
    Some(Key {
        action: Action::CreateFederatedIdentity,
        line: [list("scopes", &scopes), list("tags", &tags)]
            .concat()
            .join(";"),
        effects,
        scope: "federated_keys",
        device_tags: None,
    })
}

/// Tailscale lists tokens among its keys and does not document how to make one. A call that asks
/// for one is named as what it would make.
fn api(body: &Body) -> Option<Key> {
    if body.capabilities.is_some() || body.has_identity() {
        return None;
    }
    let (scopes, tags) = body.granted()?;
    let mut line = [list("scopes", &scopes), list("tags", &tags)].concat();
    let lifetime = lifetime(body, &mut line)?;
    Some(Key {
        action: Action::CreateApiToken,
        line: line.join(";"),
        effects: format!("An API token with {}. {lifetime}", granting(&scopes, &tags)),
        scope: "api_access_tokens",
        device_tags: None,
    })
}

/// How long the key lives, in words, and in `line` if the body says so.
fn lifetime(body: &Body, line: &mut Vec<String>) -> Option<String> {
    Some(match body.expiry_seconds {
        // It could mean at once, or the usual time.
        Some(0) => return None,
        Some(seconds) => {
            line.push(format!("seconds={seconds}"));
            format!("It ends after {seconds} seconds.")
        }
        None => "It ends after the time that Tailscale sets, 90 days.".to_owned(),
    })
}

/// The part of the line for `values`, if there are any.
fn list(name: &str, values: &[String]) -> Vec<String> {
    let said = (!values.is_empty()).then(|| format!("{name}={}", values.join(",")));
    said.into_iter().collect()
}

/// `values` sorted, each once. `None` if one of them has another form than `valid` takes.
fn sorted(values: &[String], valid: fn(&str) -> bool) -> Option<Vec<String>> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    (sorted.len() <= 100 && sorted.iter().all(|value| valid(value))).then_some(sorted)
}

fn scope(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || matches!(b, b'_' | b':'))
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

fn with_tags(tags: &[String]) -> String {
    if tags.is_empty() {
        "without a tag".to_owned()
    } else {
        format!("with {}", tags.join(", "))
    }
}

fn granting(scopes: &[String], tags: &[String]) -> String {
    let scopes = scopes.join(", ");
    if tags.is_empty() {
        format!("the scopes {scopes} and no tag")
    } else {
        format!("the scopes {scopes} and the tags {}", tags.join(", "))
    }
}

/// The body of a call that does `action` with the key of `line`, for an agent that asks ahead. It
/// is only a try: [`read`] tells whether the line is one that a call has.
pub(super) fn body_for(action: &Action, line: &str) -> Option<String> {
    let mut parts = Map::new();
    for part in line.split(';') {
        let (name, value) = part.split_once('=')?;
        let read = match (name, value) {
            ("scopes" | "tags", _) => json!(value.split(',').collect::<Vec<_>>()),
            ("reusable" | "ephemeral" | "preauthorized", _) => json!(value == "yes"),
            ("seconds", _) => json!(value.parse::<u64>().ok()?),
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
        Action::CreateFederatedIdentity => {
            parts.insert("issuer".to_owned(), json!("https://issuer.example.org"));
            parts.insert("subject".to_owned(), json!("a"));
            ("federated", parts)
        }
        Action::CreateApiToken => ("api", parts),
        _ => return None,
    };
    body.insert("keyType".to_owned(), json!(kind));
    body.extend(seconds.map(|seconds| ("expirySeconds".to_owned(), seconds)));
    Some(Value::Object(body).to_string())
}
