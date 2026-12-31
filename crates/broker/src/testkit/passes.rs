//! How the fake services check a pass of warden's issuer.

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

/// The claims of `pass`, if a key of the published file `keys` signed it and it is valid at
/// `now`.
pub(super) fn claims(keys: &Value, pass: &str, now: i64) -> Option<Value> {
    let decode = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
    let (signed, signature) = pass.rsplit_once('.')?;
    let (head, claims) = signed.split_once('.')?;
    let head: Value = serde_json::from_slice(&decode(head)?).ok()?;
    let keys = keys["keys"].as_array()?;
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
    let valid = claims["nbf"].as_i64()? <= now && now < claims["exp"].as_i64()?;
    (head["alg"] == "RS256" && valid).then_some(claims)
}
