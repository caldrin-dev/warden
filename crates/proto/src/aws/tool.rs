//! What the stock AWS CLI writes around a call: the scope of its signature, and the frames that it
//! puts an upload in. Both come from the session's tool, so what cannot be read for sure is refused.

/// The longest `Authorization` that is read, in bytes.
const MAX_AUTHORIZATION: usize = 8192;
/// The longest name of a region or of a service, in bytes.
const MAX_NAME: usize = 64;
/// The most hexadecimal digits of the size of a chunk.
const MAX_SIZE: usize = 8;
/// The longest line around the chunks, in bytes.
const MAX_LINE: usize = 1024;
/// The most trailers after the last chunk.
const MAX_TRAILERS: usize = 8;

/// What a request is signed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedFor<'a> {
    /// The region.
    pub region: &'a str,
    /// The name of the service in a signature, such as `ec2`.
    pub service: &'a str,
}

/// The region and the service in the credential scope of `authorization`, the value of the header
/// of a request that is signed with version 4 of AWS's signatures. The signature is not checked.
///
/// # Errors
/// If it is any other value. The words never quote it.
pub fn signed_for(authorization: &str) -> Result<SignedFor<'_>, &'static str> {
    const OTHER: &str = "its Authorization header is no AWS signature of version 4";
    let fields = authorization
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .filter(|_| authorization.len() <= MAX_AUTHORIZATION)
        .ok_or(OTHER)?;
    let (mut credential, mut headers, mut signature) = (None, None, None);
    for field in fields.split(',') {
        let (name, value) = field.trim_matches(' ').split_once('=').ok_or(OTHER)?;
        let slot = match name {
            "Credential" => &mut credential,
            "SignedHeaders" => &mut headers,
            "Signature" => &mut signature,
            _ => return Err(OTHER),
        };
        if value.is_empty() || slot.replace(value).is_some() {
            return Err(OTHER);
        }
    }
    let (Some(credential), Some(_), Some(_)) = (credential, headers, signature) else {
        return Err(OTHER);
    };
    let mut parts = credential.split('/');
    let [id, date, region, service, end] = [(); 5].map(|()| parts.next().unwrap_or_default());
    let is_name = |text: &str| {
        (1..=MAX_NAME).contains(&text.len())
            && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let is_date = date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit());
    if id.is_empty()
        || !is_date
        || !is_name(region)
        || !is_name(service)
        || end != "aws4_request"
        || parts.next().is_some()
    {
        return Err("the scope of its signature does not name one region and one service");
    }
    Ok(SignedFor { region, service })
}

/// An upload without its frames.
#[derive(Debug, PartialEq, Eq)]
pub struct Unframed<'a> {
    /// What the tool uploads.
    pub body: Vec<u8>,
    /// The names, in lower case, and the values of what follows it, such as a checksum.
    pub trailers: Vec<(&'a str, &'a str)>,
}

/// The upload in `framed`, a body with the content encoding `aws-chunked` whose chunks are not
/// signed: chunks of `<size in hexadecimal>\r\n<bytes>\r\n`, one of size 0 without bytes, trailers
/// of `<name>:<value>\r\n` and an empty line.
///
/// # Errors
/// If it has any other form.
pub fn unframed(framed: &[u8]) -> Result<Unframed<'_>, &'static str> {
    const OTHER: &str = "its aws-chunked body does not have the form that warden reads";
    let (mut rest, mut body) = (framed, Vec::new());
    loop {
        let (digits, after) = line(rest).ok_or(OTHER)?;
        let is_size =
            (1..=MAX_SIZE).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit());
        let size = usize::from_str_radix(digits, 16).ok();
        let size = size.filter(|_| is_size).ok_or(OTHER)?;
        rest = after;
        if size == 0 {
            break;
        }
        let (chunk, after) = rest.split_at_checked(size).ok_or(OTHER)?;
        body.extend_from_slice(chunk);
        rest = after.strip_prefix(b"\r\n").ok_or(OTHER)?;
    }
    let mut trailers: Vec<(&str, &str)> = Vec::new();
    loop {
        let (trailer, after) = line(rest).ok_or(OTHER)?;
        rest = after;
        if trailer.is_empty() {
            break;
        }
        let (name, value) = trailer.split_once(':').ok_or(OTHER)?;
        let is_name = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let is_new = trailers.iter().all(|(known, _)| *known != name);
        let is_value = !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic());
        if !is_name || !is_new || !is_value || trailers.len() >= MAX_TRAILERS {
            return Err(OTHER);
        }
        trailers.push((name, value));
    }
    if !rest.is_empty() {
        return Err(OTHER);
    }
    Ok(Unframed { body, trailers })
}

/// The first line of `bytes`, which `\r\n` ends and which is short, and what follows it.
fn line(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let start = bytes.get(..bytes.len().min(MAX_LINE))?;
    let end = start.windows(2).position(|pair| pair == b"\r\n")?;
    let (line, rest) = bytes.split_at_checked(end)?;
    Some((std::str::from_utf8(line).ok()?, rest.strip_prefix(b"\r\n")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REST: &str = "SignedHeaders=host;x-amz-date, Signature=848a25f160dd";

    #[test]
    fn a_signature_names_one_region_and_one_service() {
        let signed = |scope: &str| format!("AWS4-HMAC-SHA256 Credential={scope}, {REST}");
        let good = signed("warden-placeholder/20261230/eu-west-1/ec2/aws4_request");
        let found = SignedFor {
            region: "eu-west-1",
            service: "ec2",
        };
        assert_eq!(signed_for(&good), Ok(found));
        for other in [
            String::new(),
            "Bearer token".to_owned(),
            // The scope of this one has no region.
            good.replace("AWS4-HMAC-SHA256", "AWS4-ECDSA-P256-SHA256"),
            good.replace("Signature=", "Signed="),
            good.replace(", Signature=848a25f160dd", ""),
            format!("{good}, Credential=a/20261230/us-east-1/iam/aws4_request"),
            format!("{good}, More=x"),
            format!("{good}{}", "0".repeat(MAX_AUTHORIZATION)),
            signed("a/20261230/eu-west-1/aws4_request"),
            signed("a/b/20261230/eu-west-1/ec2/aws4_request"),
            signed("/20261230/eu-west-1/ec2/aws4_request"),
            signed("a/2026123/eu-west-1/ec2/aws4_request"),
            signed("a/20261230//ec2/aws4_request"),
            signed("a/20261230/eu west/ec2/aws4_request"),
            signed("a/20261230/eu-west-1/ec2/aws4_request/more"),
            signed("a/20261230/eu-west-1/ec2/other"),
        ] {
            assert!(signed_for(&other).is_err(), "{other}");
        }
    }

    #[test]
    fn only_whole_frames_are_undone() {
        let framed =
            b"5\r\nhello\r\nA\r\n, \r\nwarden\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n";
        let found = unframed(framed).unwrap();
        assert_eq!(found.body, b"hello, \r\nwarden");
        assert_eq!(found.trailers, [("x-amz-checksum-crc32", "NhCmhg==")]);
        assert_eq!(unframed(b"0\r\n\r\n").unwrap().body, b"");
        for end in 0..framed.len() {
            let cut = framed.get(..end).unwrap();
            assert!(unframed(cut).is_err(), "{end}");
        }
        for other in [
            &b"5\r\nhello\r\n0\r\n\r\nmore"[..],
            b"4\r\nhello\r\n0\r\n\r\n",
            b"+5\r\nhello\r\n0\r\n\r\n",
            b"0x5\r\nhello\r\n0\r\n\r\n",
            b"000000005\r\nhello\r\n0\r\n\r\n",
            b"ffffffff\r\nhello\r\n0\r\n\r\n",
            b"5;chunk-signature=0\r\nhello\r\n0\r\n\r\n",
            b"5\nhello\n0\n\n",
            b"0\r\nno-value\r\n\r\n",
            b"0\r\na:\r\n\r\n",
            b"0\r\nA:1\r\n\r\n",
            b"0\r\na:1\r\na:2\r\n\r\n",
        ] {
            let shown = String::from_utf8_lossy(other);
            assert!(unframed(other).is_err(), "{shown}");
        }
    }
}
