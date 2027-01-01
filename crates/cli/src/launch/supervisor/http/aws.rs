//! A call that the stock AWS CLI signed, without its signature: the broker makes one of its own.
//! What the signature says of the region and the service is all that is kept of it, and an upload
//! that is framed for a signature is taken out of its frames. The broker checks all of it again.

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::{
    Request,
    body::Incoming,
    header::{HeaderMap, HeaderName},
};
use warden_broker_proto::aws::{
    SCOPE_REGION, SCOPE_SERVICE,
    tool::{signed_for, unframed},
};
use warden_broker_proto::launch::{self, Transport};

use super::{Destination, Rules, kept, target};
use crate::launch::broker::{MAX, canonical};

#[cfg(test)]
mod tests;

/// The most that the frames of an upload add to it.
const FRAMES: usize = 64 * 1024;

const HASH: &str = "x-amz-content-sha256";
const LENGTH: &str = "x-amz-decoded-content-length";
const TRAILER: &str = "x-amz-trailer";
const ENCODING: &str = "content-encoding";
/// The encoding of a framed upload.
const FRAMED: &str = "aws-chunked";
/// What [`HASH`] says of an upload in frames that are not signed. The only framing that is read:
/// with any other, a signature of the tool would be in the body.
const UNSIGNED: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
/// What starts the name of a checksum, which is the only thing that follows an upload.
const CHECKSUM: &str = "x-amz-checksum-";

/// What `req`, made to `to`, asks of the broker.
pub(super) async fn capture(
    req: Request<Incoming>,
    to: Destination<'_>,
    rules: &Rules,
) -> Result<launch::Request> {
    let path_and_query = target(&req, to.expected)?.to_owned();
    let mut headers = unsigned(req.headers(), req.uri().query(), rules)?;
    let method = req.method().to_string();
    let limit = MAX + FRAMES;
    let body = Limited::new(req.into_body(), limit).collect().await;
    let body = body.map_err(|why| {
        if why.is::<LengthLimitError>() {
            too_large()
        } else {
            anyhow::anyhow!("invalid client body")
        }
    })?;
    ensure!(body.trailers().is_none(), "unexpected trailers");
    let body = whole(body.to_bytes().to_vec(), &mut headers)?;
    ensure!(body.len() <= MAX, too_large());
    canonical(launch::Request {
        transport: Transport::Http,
        method,
        host: to.host.map(str::to_owned),
        path_and_query,
        headers: headers
            .into_iter()
            .map(|(name, value)| (name, STANDARD.encode(value)))
            .collect(),
        body_b64: STANDARD.encode(body),
    })
}

fn too_large() -> anyhow::Error {
    anyhow::anyhow!(
        "warden sends at most 1 MiB to AWS in one call, and this one has more: send less in each"
    )
}

/// The one value of the header `name`, if there is one.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let value = values.next();
    ensure!(values.next().is_none(), "more than one {name} header");
    Ok(value.map(|value| value.to_str()).transpose()?)
}

type Headers = Vec<(String, String)>;

/// `headers` without the signature, and with the region and the service that it was for.
///
/// # Errors
/// If there is none, if `query` has a part of one, or if a header is one that warden adds.
fn unsigned(headers: &HeaderMap, query: Option<&str>, rules: &Rules) -> Result<Headers> {
    let presigned = url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .any(|(name, _)| name.trim().to_ascii_lowercase().starts_with("x-amz-"));
    ensure!(
        !presigned,
        "a call to AWS that is signed in its query is not taken: warden signs the call itself. \
         Have the AWS CLI make the call, without a presigned URL"
    );
    let is_of_warden = |name: &HeaderName| {
        let name = name.as_str();
        name.strip_prefix("x-")
            .unwrap_or(name)
            .starts_with("warden-")
    };
    ensure!(!headers.keys().any(is_of_warden), "reserved header");
    let signature = single(headers, "authorization")?.context(
        "a call to AWS without a signature does not say its region and service: have the AWS CLI \
         make the call, without --no-sign-request",
    )?;
    let scope = signed_for(signature).map_err(anyhow::Error::msg)?;
    let mut rest: Headers = kept(headers, false, rules)?
        .into_iter()
        .filter(|(name, _)| !matches!(name.as_str(), "x-amz-date" | "x-amz-security-token"))
        .map(|(name, value)| Ok((name, String::from_utf8(STANDARD.decode(value)?)?)))
        .collect::<Result<_>>()?;
    rest.push((SCOPE_REGION.to_owned(), scope.region.to_owned()));
    rest.push((SCOPE_SERVICE.to_owned(), scope.service.to_owned()));
    Ok(rest)
}

/// Take the one value of `name` out of `headers`.
fn take(headers: &mut Headers, name: &str) -> Result<Option<String>> {
    let mut found = headers.extract_if(.., |(one, _)| one == name);
    let value = found.next().map(|(_, value)| value);
    ensure!(found.next().is_none(), "more than one {name} header");
    Ok(value)
}

/// The upload in `body` without the frames that `headers` say it has. They then describe what is
/// left, with the checksum that followed it.
///
/// # Errors
/// If it is framed in another way, or is not what the headers say.
fn whole(body: Vec<u8>, headers: &mut Headers) -> Result<Vec<u8>> {
    let hash = take(headers, HASH)?;
    let length = take(headers, LENGTH)?;
    let trailer = take(headers, TRAILER)?;
    let is_framed = |headers: &Headers| {
        let encodings = headers.iter().filter(|(name, _)| name == ENCODING);
        encodings
            .flat_map(|(_, value)| value.split(','))
            .any(|one| one.trim().eq_ignore_ascii_case(FRAMED))
    };
    let is_signed_in_parts = hash
        .as_deref()
        .is_some_and(|hash| hash.starts_with("STREAMING-"));
    if !is_signed_in_parts && length.is_none() && trailer.is_none() && !is_framed(headers) {
        return Ok(body);
    }
    ensure!(
        hash.as_deref() == Some(UNSIGNED) && is_framed(headers),
        "warden does not read the way in which this upload is framed for its signature: make it \
         with the AWS CLI, which warden sets up for this"
    );
    let found = unframed(&body).map_err(anyhow::Error::msg)?;
    let length: usize = length
        .context("missing length of the upload")?
        .parse()
        .context("invalid length of the upload")?;
    ensure!(
        found.body.len() == length,
        "the upload is not as long as its headers say"
    );
    let mut declared: Vec<&str> = trailer
        .iter()
        .flat_map(|names| names.split(','))
        .map(str::trim)
        .collect();
    declared.sort_unstable();
    let mut followed: Vec<&str> = found.trailers.iter().map(|(name, _)| *name).collect();
    followed.sort_unstable();
    ensure!(
        declared == followed
            && followed.iter().all(|name| {
                name.starts_with(CHECKSUM) && !headers.iter().any(|(known, _)| known == name)
            }),
        "what follows the upload is not what its headers say"
    );
    for (name, value) in &found.trailers {
        headers.push(((*name).to_owned(), (*value).to_owned()));
    }
    // What else it is encoded with stays, such as gzip.
    for (name, value) in headers.iter_mut() {
        if name == ENCODING {
            let others: Vec<&str> = value
                .split(',')
                .map(str::trim)
                .filter(|one| !one.eq_ignore_ascii_case(FRAMED))
                .collect();
            *value = others.join(", ");
        }
    }
    headers.retain(|(name, value)| name != ENCODING || !value.is_empty());
    Ok(found.body)
}
