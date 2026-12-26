//! API secret policy: where and how a secret may be sent, the scope a request
//! resolves to inside it, and the method, path and header validators they use.

use std::collections::BTreeSet;
use std::fmt;

use http::{HeaderName, Method};
use url::Origin;
use warden_broker_proto::{
    ANY_METHOD, ApiGrant, READ_ONLY_METHODS, SecretName, Window, under_prefix,
};
use zeroize::Zeroizing;

use super::{Listing, digest_parts};

/// Most methods one request may name.
const MAX_REQUESTED_METHODS: usize = 8;

/// Longest method name one request may name, in bytes: it is shown to the owner.
const MAX_METHOD_BYTES: usize = 32;

/// Longest path prefix one request may ask for, in bytes.
const MAX_REQUESTED_PATH_PREFIX: usize = 512;

/// The methods warden knows. Any other name is the agent's own text.
const KNOWN_METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// Whether `method` is one of [`KNOWN_METHODS`].
pub(crate) fn is_known_method(method: &str) -> bool {
    KNOWN_METHODS.contains(&method)
}

/// `methods` as the owner reads them: the ones warden knows first, then the others,
/// quoted and called unknown, so that a name an agent made up cannot pass for warden's
/// own words. None is left out.
pub(crate) fn methods_label<S: AsRef<str>>(methods: &[S]) -> String {
    let (mut parts, unknown): (Vec<String>, Vec<String>) = (
        methods
            .iter()
            .map(AsRef::as_ref)
            .filter(|m| is_known_method(m))
            .map(str::to_owned)
            .collect(),
        methods
            .iter()
            .map(AsRef::as_ref)
            .filter(|m| !is_known_method(m))
            .map(|m| format!("\"{m}\""))
            .collect(),
    );
    if !unknown.is_empty() {
        let noun = if unknown.len() == 1 {
            "method"
        } else {
            "methods"
        };
        parts.push(format!("unknown {noun} {}", unknown.join(", ")));
    }
    parts.join(", ")
}

/// One uppercase method token (`GET`, `PATCH`, `M-SEARCH`, ...).
pub(crate) fn parse_method(token: &str) -> Option<Method> {
    // Uppercase ASCII letters and `-` are always a valid method token.
    Some(token)
        .filter(|t| t.starts_with(|c: char| c.is_ascii_uppercase()))
        .filter(|t| t.bytes().all(|b| b.is_ascii_uppercase() || b == b'-'))
        .and_then(|t| Method::from_bytes(t.as_bytes()).ok())
}

/// Percent-encodings refused in a path, lowercase: `.`, `/`, `\` and `;`
/// (which servers may decode into dot segments, separators or parameters)
/// and `%` (which a server decoding twice would turn into any of them).
const ENCODED_SEPARATORS: [&str; 5] = ["%2e", "%2f", "%5c", "%3b", "%25"];

/// Whether every `%` in `path` starts an escape of two hex digits, none of them
/// is an ASCII control character, and the path with its escapes decoded once is
/// UTF-8. A lenient server may read a lone `%` together with what decoding the
/// next escape yields, may drop a control character or stop at it (which turns
/// `..%00` or `.%09.` into `..`), and may read invalid UTF-8 (overlong forms
/// above all) as `.` or `/`. IIS-style `%u` escapes are not two hex digits, so
/// they fail too.
fn well_formed_escapes(path: &str) -> bool {
    let hex = |byte: Option<u8>| byte.and_then(|b| char::from(b).to_digit(16));
    let mut bytes = path.bytes();
    let mut decoded = Vec::with_capacity(path.len());
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            decoded.push(byte);
            continue;
        }
        let (Some(high), Some(low)) = (hex(bytes.next()), hex(bytes.next())) else {
            return false;
        };
        let Ok(value) = u8::try_from(high * 16 + low) else {
            return false;
        };
        if value.is_ascii_control() {
            return false;
        }
        decoded.push(value);
    }
    std::str::from_utf8(&decoded).is_ok()
}

/// The one validator for paths the broker compares: an item's or a request's
/// path prefix, and the path of a call. An absolute path without query,
/// fragment, empty or dot segments, `;` parameters, encoded separators,
/// malformed, control or non-UTF-8 escapes, or characters that need quoting.
pub(crate) fn check_path_prefix(prefix: &str) -> Result<(), &'static str> {
    if !prefix.starts_with('/') {
        return Err("must start with /");
    }
    if !prefix
        .chars()
        .all(|c| c.is_ascii_graphic() && !matches!(c, '?' | '#' | '\\'))
    {
        return Err("must be printable ASCII without spaces, ?, # or \\");
    }
    if prefix.contains(';') {
        return Err("must not contain ;");
    }
    let lower = prefix.to_ascii_lowercase();
    if ENCODED_SEPARATORS.iter().any(|enc| lower.contains(enc)) {
        return Err("must not contain encoded separators");
    }
    if !well_formed_escapes(prefix) {
        return Err("must hold only %XX escapes that decode to UTF-8 without control characters");
    }
    // The leading "/" yields one empty first segment; a trailing "/" one
    // empty last segment. Any other empty segment is a "//".
    let segments: Vec<&str> = prefix.split('/').skip(1).collect();
    let (last, inner) = segments.split_last().unwrap_or((&"", &[]));
    if inner.iter().any(|s| s.is_empty()) {
        return Err("must not contain //");
    }
    if inner.iter().chain([last]).any(|s| matches!(*s, "." | "..")) {
        return Err("must not contain . or .. segments");
    }
    Ok(())
}

/// How the secret is written into the header: a fixed prefix and suffix
/// around the secret, parsed from a template holding exactly one
/// `{{secret}}`. Holds no secret itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueFormat {
    prefix: String,
    suffix: String,
    // An upstream login is bound to its target, credentials and output contract.
    provider: Option<String>,
}

impl ValueFormat {
    /// The placeholder the template must contain exactly once.
    pub const PLACEHOLDER: &'static str = "{{secret}}";

    /// Parse a template such as `Bearer {{secret}}`.
    ///
    /// # Errors
    /// A reason if the placeholder is absent or repeated, or if the text
    /// around it is not printable ASCII (it must be valid in a header value).
    pub fn parse(template: &str) -> Result<Self, &'static str> {
        let Some((prefix, suffix)) = template.split_once(Self::PLACEHOLDER) else {
            return Err("must contain {{secret}} exactly once");
        };
        if suffix.contains(Self::PLACEHOLDER) {
            return Err("must contain {{secret}} exactly once");
        }
        if !prefix.chars().chain(suffix.chars()).all(is_header_text) {
            return Err("text around {{secret}} must be printable ASCII");
        }
        Ok(Self {
            prefix: prefix.to_owned(),
            suffix: suffix.to_owned(),
            provider: None,
        })
    }

    pub(super) fn provider(binding: String) -> Self {
        Self {
            prefix: String::new(),
            suffix: String::new(),
            provider: Some(binding),
        }
    }

    /// Text before the secret.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Text after the secret.
    #[must_use]
    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    /// The template, with [`Self::PLACEHOLDER`] where the secret goes.
    pub(crate) fn template(&self) -> String {
        format!("{}{}{}", self.prefix, Self::PLACEHOLDER, self.suffix)
    }

    /// The header value for `secret`, in memory that is wiped on drop. The
    /// buffer is sized up front so no partial copy is left behind by a
    /// reallocation.
    #[must_use]
    pub fn render(&self, secret: &str) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(
            self.prefix.len() + secret.len() + self.suffix.len(),
        ));
        out.push_str(&self.prefix);
        out.push_str(secret);
        out.push_str(&self.suffix);
        out
    }
}

impl Default for ValueFormat {
    /// `Bearer {{secret}}`.
    fn default() -> Self {
        Self {
            prefix: "Bearer ".to_owned(),
            suffix: String::new(),
            provider: None,
        }
    }
}

/// Printable ASCII, space included: safe inside an HTTP header value.
pub(crate) fn is_header_text(c: char) -> bool {
    (' '..='~').contains(&c)
}

/// Headers that frame or route a request, which must never carry the secret
/// (nor be set by an agent): `Host`, `Content-Length`, `Transfer-Encoding`,
/// `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade` and `Proxy-*`,
/// with any character but a letter or a digit read as `-`.
#[must_use]
pub fn is_reserved_header(name: &HeaderName) -> bool {
    let name = folded_header_name(name.as_str());
    matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
    ) || name.starts_with("proxy-")
}

/// A header name as servers that build variables from headers read it: lower
/// case, with every character but letters and digits as `-`. CGI, WSGI, Rack
/// and PHP read `X_Forwarded_Host`, and some `X.Forwarded.Host`, as
/// `X-Forwarded-Host`, so names are compared in this form.
pub(crate) fn folded_header_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

/// The methods an API secret lets an agent ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowedMethods {
    /// The item sets no `methods`: any method except `CONNECT` and `TRACE`, for the
    /// owner to decide.
    Any,
    /// The owner's limit: these, in policy order, without duplicates.
    Listed(Vec<Method>),
}

impl AllowedMethods {
    /// Whether a grant may hold `method` and a call may use it. `CONNECT` and `TRACE`
    /// never: warden cannot see the calls inside the one, and the other echoes the
    /// request, secret header included.
    #[must_use]
    pub fn allows(&self, method: &Method) -> bool {
        !matches!(*method, Method::CONNECT | Method::TRACE)
            && match self {
                Self::Any => true,
                Self::Listed(methods) => methods.contains(method),
            }
    }

    /// What a request that names no methods gets: the read-only ones the item lists,
    /// and `GET` for an item that lists none. Anything more is asked for by name.
    fn unnamed(&self) -> Vec<Method> {
        match self {
            Self::Any => vec![Method::GET],
            Self::Listed(methods) => methods
                .iter()
                .filter(|m| READ_ONLY_METHODS.contains(&m.as_str()))
                .cloned()
                .collect(),
        }
    }

    /// The names [`ApiSecretPolicy::destination_digest`] covers. [`Self::Any`] counts as
    /// `GET`, as it did when an item without the field allowed only that, so the grants
    /// and rules of such an item stay. The digest then does not tell the two apart, so
    /// every use of a grant also checks its methods with [`Self::allows`].
    fn digest_names(&self) -> Vec<&str> {
        match self {
            Self::Any => vec![Method::GET.as_str()],
            Self::Listed(methods) => {
                let mut names: Vec<&str> = methods.iter().map(Method::as_str).collect();
                names.sort_unstable();
                names.dedup();
                names
            }
        }
    }

    /// What an offer says can be asked for: [`ANY_METHOD`], or the listed methods that
    /// can be.
    #[must_use]
    pub fn offered(&self) -> Vec<String> {
        match self {
            Self::Any => vec![ANY_METHOD.to_owned()],
            Self::Listed(methods) => methods
                .iter()
                .filter(|m| self.allows(m))
                .map(|m| m.as_str().to_owned())
                .collect(),
        }
    }
}

/// An API secret as defined by its 1Password item: where the broker may send
/// it and how. The secret value itself is not part of it; see
/// [`SecretBackend::api_secret_with_value`](super::SecretBackend::api_secret_with_value).
#[derive(Debug, Clone)]
pub struct ApiSecretPolicy {
    /// Secret name (the item title).
    pub name: SecretName,
    /// The only origin calls may go to: a tuple origin with scheme `https`.
    pub origin: Origin,
    /// Header that carries the secret.
    pub header: HeaderName,
    /// How the secret is written into the header.
    pub format: ValueFormat,
    /// The methods that can be asked for.
    pub methods: AllowedMethods,
    /// Allowed path prefix, starting with `/`.
    pub path_prefix: String,
    /// PEM CA certificate(s) to trust instead of the system roots.
    pub ca_pem: Option<String>,
    /// The longest access to a provider API; `None` for an API secret.
    pub provider_max: Option<Window>,
    /// Whether `warden list` shows this secret. Never part of the digest.
    pub listing: Listing,
}

impl ApiSecretPolicy {
    pub(crate) fn is_provider(&self) -> bool {
        self.format.provider.is_some()
    }

    /// Lowercase hex SHA-256 over where and how the secret is sent: origin,
    /// path prefix, header, value format, pinned CA and the set of methods
    /// (sorted, so order does not matter). The secret value and the window
    /// are not part of it. Every part is length-prefixed.
    #[must_use]
    pub fn destination_digest(&self) -> String {
        let origin = self.origin.ascii_serialization();
        let methods = self.methods.digest_names();
        let count = methods.len().to_string();
        let (ca_flag, ca_text) = match &self.ca_pem {
            Some(pem) => ("ca", pem.as_str()),
            None => ("no-ca", ""),
        };
        digest_parts(
            [
                origin.as_str(),
                self.path_prefix.as_str(),
                self.header.as_str(),
                self.format.prefix(),
                self.format.suffix(),
                ca_flag,
                ca_text,
                count.as_str(),
            ]
            .into_iter()
            .chain(methods)
            .chain(self.format.provider.as_deref()),
        )
    }

    /// Lowercase hex SHA-256 over [`Self::destination_digest`] and what the owner keeps
    /// and leaves out of a request, for the approval of that part of it. Every part is
    /// length-prefixed, and each list has its length before it.
    #[must_use]
    pub fn part_digest(&self, kept: &ApiScope, left_out: &[String]) -> String {
        let destination = self.destination_digest();
        let granted = kept.method_names();
        let counts = [granted.len().to_string(), left_out.len().to_string()];
        digest_parts(
            [
                "api part",
                destination.as_str(),
                kept.path_prefix.as_str(),
                counts[0].as_str(),
            ]
            .into_iter()
            .chain(granted.iter().map(String::as_str))
            .chain([counts[1].as_str()])
            .chain(left_out.iter().map(String::as_str)),
        )
    }

    /// The scope an API request asks for, resolved against this policy.
    ///
    /// Without `methods` it is the reading ones [`AllowedMethods`] gives by
    /// default; with them, exactly those, each of which the policy must allow. Without
    /// `path_prefix` it is the policy's prefix; with one, it must be under
    /// the policy's. `CONNECT` and `TRACE` are never in a scope.
    ///
    /// # Errors
    /// A message for the agent when the request names nothing valid inside
    /// the policy. It never holds the secret value.
    pub fn scope(
        &self,
        methods: Option<&[String]>,
        path_prefix: Option<&str>,
    ) -> Result<ApiScope, String> {
        if self.is_provider() {
            if self.path_prefix == super::nomad::API_PREFIX {
                if path_prefix.and_then(super::NomadTarget::route).is_none() {
                    return Err("specify Nomad policies or roles and a /v1/ API path".into());
                }
            } else if path_prefix.is_some_and(|path| path != self.path_prefix) {
                return Err("this operation requires the exact path".into());
            }
        }
        let name = &self.name;
        let mut chosen: Vec<Method> = match methods {
            None => self.methods.unnamed(),
            Some(list) => self.requested_methods(list)?,
        };
        chosen.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        chosen.dedup();
        if chosen.is_empty() {
            return Err(format!(
                "secret {name} allows no read-only method; ask for methods explicitly"
            ));
        }
        let path_prefix = match path_prefix {
            None => self.path_prefix.clone(),
            Some(wanted) => {
                if wanted.len() > MAX_REQUESTED_PATH_PREFIX {
                    return Err(format!(
                        "secret {name}: path prefix is too long (at most {MAX_REQUESTED_PATH_PREFIX} bytes)"
                    ));
                }
                check_path_prefix(wanted)
                    .map_err(|reason| format!("secret {name}: path prefix {reason}"))?;
                if !under_prefix(wanted, &self.path_prefix) {
                    return Err(format!(
                        "secret {name}: path prefix must be under {}",
                        self.path_prefix
                    ));
                }
                wanted.to_owned()
            }
        };
        Ok(ApiScope {
            methods: chosen,
            path_prefix,
        })
    }

    /// Parse and check an explicit method list against this policy.
    fn requested_methods(&self, list: &[String]) -> Result<Vec<Method>, String> {
        let name = &self.name;
        if list.is_empty() || list.len() > MAX_REQUESTED_METHODS {
            return Err(format!(
                "secret {name}: methods must list 1 to {MAX_REQUESTED_METHODS} methods"
            ));
        }
        let mut parsed: Vec<Method> = Vec::with_capacity(list.len());
        for token in list {
            let method = parse_method(token)
                .filter(|_| token.len() <= MAX_METHOD_BYTES)
                .ok_or_else(|| {
                    format!("secret {name}: methods must be uppercase method names, such as GET")
                })?;
            if parsed.contains(&method) {
                return Err(format!("secret {name}: methods must not repeat {method}"));
            }
            parsed.push(method);
        }
        for method in &parsed {
            if *method == Method::CONNECT {
                return Err(format!(
                    "secret {name}: CONNECT is never allowed, as warden cannot see the calls inside it"
                ));
            }
            if *method == Method::TRACE {
                return Err(format!(
                    "secret {name}: TRACE is never allowed, as it echoes the secret back"
                ));
            }
            if !self.methods.allows(method) {
                return Err(format!("secret {name} does not allow {method}"));
            }
        }
        Ok(parsed)
    }

    /// This policy narrowed to `scope`: same destination, fewer methods and a
    /// deeper path prefix. Checking a call against it enforces the scope with
    /// every rule the policy already has.
    #[must_use]
    pub fn narrowed(&self, scope: &ApiScope) -> Self {
        Self {
            methods: AllowedMethods::Listed(scope.methods.clone()),
            path_prefix: scope.path_prefix.clone(),
            ..self.clone()
        }
    }

    /// The grant details an approval at `scope` hands to the agent: the
    /// scope's methods in sorted order (the order
    /// [`Self::destination_digest`] uses) and prefix, plus this policy's own
    /// destination digest (not the narrowed one), so a later edit of the item
    /// is still detected.
    #[must_use]
    pub fn grant_for(&self, scope: &ApiScope) -> ApiGrant {
        let mut methods: Vec<String> = scope
            .methods
            .iter()
            .map(|m| m.as_str().to_owned())
            .collect();
        methods.sort_unstable();
        methods.dedup();
        ApiGrant {
            secret: self.name.clone(),
            origin: self.origin.ascii_serialization(),
            methods,
            path_prefix: scope.path_prefix.clone(),
            header: self.header.as_str().to_owned(),
            digest: self.destination_digest(),
        }
    }
}

/// What an API request asks for, resolved inside its policy: see
/// [`ApiSecretPolicy::scope`]. Only that and `TryFrom<&ApiGrant>` build one,
/// so a scope that came from a request is always inside its item's policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiScope {
    /// Methods the grant allows, sorted, without duplicates.
    methods: Vec<Method>,
    /// Path prefix the grant is limited to, starting with `/`.
    path_prefix: String,
}

impl ApiScope {
    /// Methods the grant allows, sorted, without duplicates.
    #[must_use]
    pub fn methods(&self) -> &[Method] {
        &self.methods
    }

    /// Path prefix the grant is limited to, starting with `/`.
    #[must_use]
    pub fn path_prefix(&self) -> &str {
        &self.path_prefix
    }

    /// The names of [`Self::methods`], in the same order.
    #[must_use]
    pub fn method_names(&self) -> Vec<String> {
        self.methods.iter().map(|m| m.as_str().to_owned()).collect()
    }

    /// This scope with those of its methods that are in `names`; `None` when none is. A
    /// name it does not hold adds nothing.
    #[must_use]
    pub fn only(&self, names: &BTreeSet<&str>) -> Option<Self> {
        let methods: Vec<Method> = self
            .methods
            .iter()
            .filter(|m| names.contains(m.as_str()))
            .cloned()
            .collect();
        (!methods.is_empty()).then(|| Self {
            methods,
            path_prefix: self.path_prefix.clone(),
        })
    }

    /// Whether the scope is non-empty and holds only `GET` and `HEAD`. An
    /// empty scope is not read-only: the label fails closed.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        warden_broker_proto::is_read_only(&self.method_names())
    }

    /// What the owner is warned the scope can do: the methods other than
    /// `GET` and `HEAD`, in the scope's order, or `unverified scope` for an
    /// empty scope. Empty exactly when the scope is read-only.
    #[must_use]
    pub fn modifying_methods(&self) -> Vec<String> {
        warden_broker_proto::modifying_methods(&self.method_names())
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// The words of the warning of a scope that is not read-only: its
    /// [`Self::modifying_methods`], the ones warden knows first and any other called
    /// unknown. `None` when it is read-only.
    #[must_use]
    pub fn modify_warning(&self) -> Option<String> {
        if self.methods.is_empty() {
            // Not a method name, so it is not labelled as one.
            return Some(self.modifying_methods().concat());
        }
        let modifying = self.modifying_methods();
        (!modifying.is_empty()).then(|| methods_label(&modifying))
    }

    /// How the owner is told what an API request is for: `api <secret>
    /// (read-only)` or `api <secret> (CAN MODIFY: POST, PUT)`. The
    /// notification, the audit summary and the approval page share it.
    #[must_use]
    pub fn subject(&self, secret: impl fmt::Display) -> String {
        match self.modify_warning() {
            None => format!("api {secret} (read-only)"),
            Some(warning) => format!("api {secret} (CAN MODIFY: {warning})"),
        }
    }
}

impl TryFrom<&ApiGrant> for ApiScope {
    type Error = String;

    /// The scope a stored grant limits calls to.
    ///
    /// # Errors
    /// A message when a method in the grant is not a valid method name; the
    /// broker only stores valid ones, so this means the record is damaged.
    fn try_from(grant: &ApiGrant) -> Result<Self, Self::Error> {
        let mut methods = grant
            .methods
            .iter()
            .map(|m| parse_method(m).ok_or_else(|| format!("grant method {m:?} is not valid")))
            .collect::<Result<Vec<_>, _>>()?;
        methods.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        methods.dedup();
        Ok(Self {
            methods,
            path_prefix: grant.path_prefix.clone(),
        })
    }
}

#[cfg(test)]
mod tests;
