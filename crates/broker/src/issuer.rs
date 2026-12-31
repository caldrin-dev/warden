//! warden's own signing identity: an OIDC issuer whose two public files the owner
//! publishes, and the passes that it signs.
//!
//! Whoever holds the key can pose as warden to every service that trusts the issuer. The
//! key is only ever used through `aws-lc-rs`, and never printed. A pass is a secret for as
//! long as it lives.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use aws_lc_rs::rsa::{KeyPair, PublicKey};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls_pki_types::SubjectPublicKeyInfoDer;
use rustls_pki_types::pem::PemObject as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::policy::{MIN_MODULUS_BYTES, PolicyError, parse_rsa_key, rsa_key_digest};

pub mod files;

/// How long a pass lives, in seconds.
const PASS_SECS: i64 = 60;
/// The claims of every pass.
const OWN_CLAIMS: [&str; 7] = ["iss", "sub", "aud", "iat", "nbf", "exp", "jti"];
/// Where a verifier looks for the two files, under the issuer's URL.
const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
const JWKS_PATH: &str = "/.well-known/jwks.json";

/// Item fields, by label.
pub(crate) const URL_FIELD: &str = "issuer";
pub(crate) const KEY_FIELD: &str = "jwt_key";

/// An RSA public key as a JSON Web Key gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
    /// The key's ID: its RFC 7638 thumbprint.
    pub kid: String,
    /// The modulus, in base64url.
    pub n: String,
    /// The exponent, in base64url.
    pub e: String,
}

impl Jwk {
    /// The key with modulus `n` and exponent `e`, both big-endian without leading zeros.
    fn new(n: &[u8], e: &[u8]) -> Self {
        let (n, e) = (URL_SAFE_NO_PAD.encode(n), URL_SAFE_NO_PAD.encode(e));
        // The members and their order are those of RFC 7638, without white space.
        let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
        Self {
            kid: URL_SAFE_NO_PAD.encode(Sha256::digest(canonical)),
            n,
            e,
        }
    }

    /// `None` if the key is not one of at least 2048 bits.
    fn of(key: &PublicKey) -> Option<Self> {
        let (n, e) = components(key.as_ref())?;
        (n.len() >= MIN_MODULUS_BYTES).then(|| Self::new(n, e))
    }
}

/// A key of the file of keys, as warden writes it.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListedKey {
    kty: String,
    alg: String,
    #[serde(rename = "use")]
    usage: String,
    kid: String,
    n: String,
    e: String,
}

impl ListedKey {
    pub(crate) fn of(key: &Jwk) -> Self {
        Self {
            kty: "RSA".to_owned(),
            alg: "RS256".to_owned(),
            usage: "sig".to_owned(),
            kid: key.kid.clone(),
            n: key.n.clone(),
            e: key.e.clone(),
        }
    }
}

/// The file of keys, as warden writes it.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeysFile {
    pub(crate) keys: Vec<ListedKey>,
}

/// The discovery file, as warden writes it.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DiscoveryFile {
    issuer: String,
    jwks_uri: String,
    id_token_signing_alg_values_supported: Vec<String>,
    response_types_supported: Vec<String>,
    subject_types_supported: Vec<String>,
}

impl DiscoveryFile {
    /// That of the issuer `name`.
    pub(crate) fn of(name: &str) -> Self {
        Self {
            issuer: name.to_owned(),
            jwks_uri: format!("{name}{JWKS_PATH}"),
            id_token_signing_alg_values_supported: vec!["RS256".to_owned()],
            response_types_supported: vec!["id_token".to_owned()],
            subject_types_supported: vec!["public".to_owned()],
        }
    }
}

/// The modulus and exponent of an `RSAPublicKey` (RFC 8017) in DER, without leading zeros.
fn components(der: &[u8]) -> Option<(&[u8], &[u8])> {
    const SEQUENCE: u8 = 0x30;
    let (body, rest) = der_value(der, SEQUENCE)?;
    let (n, body) = positive(body)?;
    let (e, body) = positive(body)?;
    (rest.is_empty() && body.is_empty()).then_some((n, e))
}

/// The positive INTEGER at the start of `input`, and what follows it.
fn positive(input: &[u8]) -> Option<(&[u8], &[u8])> {
    const INTEGER: u8 = 0x02;
    let (value, rest) = der_value(input, INTEGER)?;
    let value = value.strip_prefix(&[0]).unwrap_or(value);
    value
        .first()
        .is_some_and(|byte| *byte != 0)
        .then_some((value, rest))
}

/// The content of the DER value with `tag` at the start of `input`, and what follows it.
fn der_value(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&[found, first], rest) = input.split_first_chunk::<2>()?;
    if found != tag {
        return None;
    }
    if first < 0x80 {
        return rest.split_at_checked(usize::from(first));
    }
    let (len, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
    let len = len.iter().try_fold(0_usize, |len, byte| {
        len.checked_mul(256)?.checked_add(usize::from(*byte))
    })?;
    rest.split_at_checked(len)
}

/// What the published files must say, for doctor. Holds nothing secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The issuer, as the `iss` claim gives it.
    pub issuer: String,
    /// Where the discovery file must be.
    pub discovery: Url,
    /// Where the file of the keys must be.
    pub jwks: Url,
    /// The key that signs.
    pub key: Jwk,
}

/// The issuer: its URL and RSA private key. The key is never printed.
///
/// Zeroization is best effort, as for [`crate::policy::GithubAppKey`].
pub struct Issuer {
    url: Url,
    /// What the `iss` claim says: the URL without the slash that [`Url`] gives an empty path.
    name: String,
    key: Arc<KeyPair>,
    jwk: Jwk,
    digest: [u8; 32],
}

impl Issuer {
    /// Read the issuer of the item `id`. `field` gives a field by its label: `issuer`, the
    /// URL, and `jwt_key`, an unencrypted RSA private key of at least 2048 bits in PEM.
    ///
    /// # Errors
    /// What `field` gives, or [`PolicyError::Invalid`] with a fixed reason. It never quotes
    /// the key.
    pub fn parse(
        id: &str,
        mut field: impl FnMut(&str) -> Result<Zeroizing<String>, PolicyError>,
    ) -> Result<Self, PolicyError> {
        let invalid = |field: &str, reason: &str| PolicyError::Invalid {
            item: id.to_owned(),
            field: field.to_owned(),
            reason: reason.to_owned(),
        };
        let name = field(URL_FIELD)?.to_string();
        let url = issuer_url(&name).ok_or_else(|| {
            invalid(
                URL_FIELD,
                "must be a canonical https URL with a host, without a user, a query, a \
                 fragment or a slash at the end",
            )
        })?;
        let key = parse_rsa_key(&field(KEY_FIELD)?).map_err(|reason| invalid(KEY_FIELD, reason))?;
        let unusable = || invalid(KEY_FIELD, "the public half of the key cannot be read");
        Ok(Self {
            jwk: Jwk::of(key.public_key()).ok_or_else(unusable)?,
            digest: rsa_key_digest(&key).ok_or_else(unusable)?,
            url,
            name,
            key,
        })
    }

    /// The issuer's URL, as the `iss` claim says it: without a slash at the end.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.name
    }

    /// SHA-256 of the signer's `SubjectPublicKeyInfo` in DER, to tell whether another item
    /// has the same key.
    #[must_use]
    pub const fn key_digest(&self) -> [u8; 32] {
        self.digest
    }

    /// A pass: a JWT that says for 60 seconds from `now` that its bearer is `subject`, to
    /// `audience` alone. It is a secret.
    ///
    /// # Errors
    /// [`PolicyError::Unavailable`] if the library gives no random bytes or cannot sign.
    pub fn pass(
        &self,
        subject: &str,
        audience: &str,
        now: i64,
    ) -> Result<Zeroizing<String>, PolicyError> {
        self.pass_with(subject, audience, now, &Map::new())
    }

    /// [`Self::pass`], with `claims` too.
    ///
    /// # Errors
    /// As [`Self::pass`], and [`PolicyError::Invalid`] if `claims` has one that every pass has.
    pub fn pass_with(
        &self,
        subject: &str,
        audience: &str,
        now: i64,
        claims: &Map<String, Value>,
    ) -> Result<Zeroizing<String>, PolicyError> {
        if let Some(own) = OWN_CLAIMS.iter().find(|name| claims.contains_key(**name)) {
            return Err(PolicyError::Invalid {
                item: "pass".to_owned(),
                field: (*own).to_owned(),
                reason: "is a claim that warden sets itself".to_owned(),
            });
        }
        let failed = || PolicyError::Unavailable("the issuer's key could not sign".to_owned());
        let random = SystemRandom::new();
        let mut id = [0_u8; 16];
        random.fill(&mut id).map_err(|_| failed())?;
        let header = json!({"alg": "RS256", "typ": "JWT", "kid": self.jwk.kid}).to_string();
        let own = [
            json!(self.name),
            json!(subject),
            json!(audience),
            json!(now),
            json!(now),
            json!(now.saturating_add(PASS_SECS)),
            json!(hex::encode(id)),
        ];
        let mut claims = claims.clone();
        claims.extend(OWN_CLAIMS.map(str::to_owned).into_iter().zip(own));
        let claims = Value::Object(claims).to_string();
        let mut signature = Zeroizing::new(vec![0_u8; self.key.public_modulus_len()]);
        // Room for all of it, so that no copy is left behind when it grows. Base64 makes 4
        // bytes of 3.
        let bytes = header.len() + claims.len() + signature.len();
        let mut pass = Zeroizing::new(String::with_capacity(bytes.div_ceil(3) * 4 + 16));
        URL_SAFE_NO_PAD.encode_string(header, &mut pass);
        pass.push('.');
        URL_SAFE_NO_PAD.encode_string(claims, &mut pass);
        self.key
            .sign(&RSA_PKCS1_SHA256, &random, pass.as_bytes(), &mut signature)
            .map_err(|_| failed())?;
        pass.push('.');
        URL_SAFE_NO_PAD.encode_string(&*signature, &mut pass);
        Ok(pass)
    }

    /// The file of the keys, which verifiers check a pass with. `also` is the PEM of a second
    /// public key to list, so that a new key can be published before it signs.
    ///
    /// # Errors
    /// [`PolicyError::Invalid`] if `also` is not another RSA public key of at least 2048
    /// bits. It never quotes it.
    pub fn jwks(&self, also: Option<&[u8]>) -> Result<String, PolicyError> {
        let mut keys = vec![ListedKey::of(&self.jwk)];
        if let Some(pem) = also {
            let refused = |reason: &str| PolicyError::Invalid {
                item: "second public key".to_owned(),
                field: "PEM".to_owned(),
                reason: reason.to_owned(),
            };
            let second = public_key(pem).map_err(refused)?;
            if second == self.jwk {
                return Err(refused("is the key that the issuer signs with already"));
            }
            keys.push(ListedKey::of(&second));
        }
        Ok(json!(KeysFile { keys }).to_string())
    }

    /// The discovery file, which says where the file of the keys is.
    #[must_use]
    pub fn discovery(&self) -> String {
        json!(DiscoveryFile::of(&self.name)).to_string()
    }

    /// What the published files must say.
    #[must_use]
    pub fn published(&self) -> Published {
        let at = |path: &str| {
            let mut url = self.url.clone();
            url.set_path(&format!("{}{path}", self.url.path().trim_end_matches('/')));
            url
        };
        Published {
            issuer: self.name.clone(),
            discovery: at(DISCOVERY_PATH),
            jwks: at(JWKS_PATH),
            key: self.jwk.clone(),
        }
    }
}

impl fmt::Debug for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issuer")
            .field("url", &self.name)
            .field("kid", &self.jwk.kid)
            .finish_non_exhaustive()
    }
}

/// `text` as a URL, if it can be an issuer. It must be written as [`Url`] writes it, because
/// a verifier compares the `iss` claim byte by byte.
fn issuer_url(text: &str) -> Option<Url> {
    let url = Url::parse(text).ok()?;
    let canonical = match url.path() {
        "/" => url.as_str().strip_suffix('/')?,
        _ => url.as_str(),
    };
    (url.scheme() == "https"
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && !text.ends_with('/')
        && canonical == text)
        .then_some(url)
}

/// The RSA public key that `pem` holds, as `openssl rsa -pubout` writes it.
fn public_key(pem: &[u8]) -> Result<Jwk, &'static str> {
    const PRIVATE: &[u8] = b"PRIVATE KEY";
    const BEGIN: &[u8] = b"-----BEGIN";
    if pem.windows(PRIVATE.len()).any(|text| text == PRIVATE) {
        return Err("is a private key: give its public half");
    }
    let blocks = pem.windows(BEGIN.len()).filter(|text| *text == BEGIN);
    if blocks.count() > 1 {
        return Err("must hold one public key alone");
    }
    SubjectPublicKeyInfoDer::from_pem_slice(pem)
        .ok()
        .and_then(|der| PublicKey::from_der(&der).ok())
        .and_then(|key| Jwk::of(&key))
        .ok_or("must be an RSA public key of at least 2048 bits (BEGIN PUBLIC KEY)")
}

#[cfg(test)]
mod tests;
