//! A call of a service that the broker has a credential for: what of it can be asked for, and what
//! its bytes make. The rules for what may be sent are those of [`proxy::check`], as for every caller.

use warden_broker_proto::SecretName;
use warden_broker_proto::launch::call::{Call, Shown};

use super::MAX_BODY;
use crate::AppState;
use crate::launcher::enrolment;
use crate::policy::{ApiSecretPolicy, PolicyError};
use crate::proxy::Refusal;
use crate::upstream::api;
use crate::upstream::failure::Failure;

/// The policy of `service`, if there is one that a launcher can call. One that stands for the API of
/// a provider is none: the credential for it is made for each call of its own kind.
///
/// # Errors
/// Those of the backend.
pub(super) async fn policy(
    state: &AppState,
    service: &SecretName,
) -> Result<Option<ApiSecretPolicy>, PolicyError> {
    match state.backend.api_secret(service).await {
        Ok(policy) => Ok(Some(policy).filter(|it| !it.is_provider() && it.name == *service)),
        Err(PolicyError::NotFound(_) | PolicyError::UnknownSecret(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether bytes can make a call to `path` with this `body`, as far as that can be told without the
/// policy of its service.
pub(super) fn is_possible(path: &str, body: &Shown) -> bool {
    let has_size = if body.bytes == 0 {
        *body == Shown::of(b"")
    } else {
        usize::try_from(body.bytes).is_ok_and(|bytes| bytes <= MAX_BODY)
    };
    has_size && enrolment::path(path)
}

/// Refuse a call that would not be sent once it is approved: its method, its path, its query and its
/// headers, with a `body` of which at most `most` bytes are sent.
///
/// # Errors
/// The first rule of the `policy` that it breaks.
pub(super) fn check_taken(
    policy: &ApiSecretPolicy,
    (method, path, query, headers): (&str, &str, &str, &[(String, String)]),
    body: &Shown,
    most: usize,
) -> Result<(), Refusal> {
    let query = (!query.is_empty()).then(|| query.to_owned());
    let without_body = api::Call::new(query, headers.to_vec());
    api::prepare(policy, method, path, without_body, most)?;
    if usize::try_from(body.bytes).is_ok_and(|bytes| bytes <= most) {
        Ok(())
    } else {
        Err(Refusal::Body(format!("exceeds {most} bytes")))
    }
}

/// The call that `bytes` make of `service` by `method` at `path`, which the bytes do not name, and
/// what a person is shown of it. An empty query is none.
///
/// # Errors
/// [`Failure::Invalid`] if they make no call that can be shown.
pub(super) fn read(
    (service, method, path): (&SecretName, &str, &str),
    bytes: &[u8],
) -> Result<(api::Call, Call), Failure> {
    // serde reads the fields from a list too, by their place.
    if bytes.trim_ascii_start().first() != Some(&b'{') {
        return Err(Failure::Invalid);
    }
    let call = api::Call::read(bytes)?.without_empty_query();
    let body = call.body().ok_or(Failure::Invalid)?;
    let shown = Call::Api {
        service: service.clone(),
        method: method.to_owned(),
        path: path.to_owned(),
        query: call.query().to_owned(),
        headers: call.headers().to_vec(),
        body: Shown::of(&body),
    };
    shown.check().map_err(|_| Failure::Invalid)?;
    Ok((call, shown))
}
