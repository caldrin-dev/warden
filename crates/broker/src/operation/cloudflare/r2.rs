//! The local path prefix distinguishes path-style S3 from client/v4.
//! Only the account from the catalog determines the upstream host.
use crate::upstream::aws;
use aws_credential_types::Credentials;
use sha2::{Digest as _, Sha256};
use warden_broker_proto::operation::Request;
use zeroize::Zeroizing;

const ROOT: &str = "/r2-s3/";
pub(crate) fn permission<'a>(method: &str, path: &'a str) -> Option<(&'a str, &'static str)> {
    let key = path.strip_prefix(ROOT)?;
    let bucket = key.split('/').next()?;
    let valid = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !(3..=63).contains(&bucket.len())
        || !bucket.bytes().all(|b| valid(b) || b == b'-')
        || !valid(bucket.as_bytes()[0])
        || !valid(bucket.as_bytes()[bucket.len() - 1])
        || key.split('/').any(|piece| matches!(piece, "." | ".."))
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
    {
        return None;
    }
    let group = match method {
        "GET" | "HEAD" => "Workers R2 Storage Bucket Item Read",
        "POST" | "PUT" | "DELETE"
            if key
                .split_once('/')
                .is_some_and(|(_, object)| !object.is_empty()) =>
        {
            "Workers R2 Storage Bucket Item Write"
        }
        _ => return None,
    };
    Some((bucket, group))
}

pub(super) fn destination(request: Request<'_>, account: &str) -> Option<url::Url> {
    let path = request.path_and_query.as_str().strip_prefix("/r2-s3")?;
    let origin = format!("https://{account}.r2.cloudflarestorage.com");
    let url = super::address(&origin, path).ok()?;
    if url
        .query_pairs()
        .any(|(key, _)| key.to_ascii_lowercase().starts_with("x-amz-"))
    {
        return None;
    }
    Some(url)
}

pub(super) fn sign(
    call: reqwest::Request,
    id: &str,
    value: &str,
    now: i64,
    hash: Option<String>,
) -> Option<reqwest::Request> {
    let secret = Zeroizing::new(hex::encode(Sha256::digest(value.as_bytes())));
    let credentials = Credentials::new(id, secret.as_str(), None, None, "Cloudflare R2");
    aws::signed_payload(call, "auto", "s3", credentials, now, hash).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_bucket_object_operations_get_s3_authority() {
        for (method, path) in [
            ("PUT", "/r2-s3/bucket"),
            ("DELETE", "/r2-s3/bucket/"),
            ("GET", "/r2-s3/bucket/../other"),
            ("GET", "/r2-s3/bucket%2Fother/key"),
            ("GET", "/r2-s3/-bad/object"),
            ("GET", "/r2-s3/"),
        ] {
            assert_eq!(permission(method, path), None);
        }
        assert_eq!(
            permission("PUT", "/r2-s3/example/path/file"),
            Some(("example", "Workers R2 Storage Bucket Item Write"))
        );
        assert_eq!(
            permission("GET", "/r2-s3/example/"),
            Some(("example", "Workers R2 Storage Bucket Item Read"))
        );
    }
}
