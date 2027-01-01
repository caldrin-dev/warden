//! What differs in a launch between the providers: what the tool finds in its environment, and
//! what becomes of its credentials and of the answers that it gets. The rest is the same for both.

use std::ffi::OsString;
use std::path::Path;

/// The key that a tool for Tailscale is given, because it does not start without one. It opens
/// nothing: the launcher takes it out of each call, and the broker sends a token of its own.
pub(super) const PLACEHOLDER: &str = "tskey-api-warden-placeholder";

/// CLI calls go directly to the same TLS listener that curl reaches by CONNECT.
pub(super) fn cloudflare(account: &str, port: u16, trust: &Path) -> Vec<(&'static str, OsString)> {
    let mut env = shared(port, trust);
    env.extend([
        ("NO_PROXY", "127.0.0.1".into()),
        ("no_proxy", "127.0.0.1".into()),
        ("CLOUDFLARE_ACCOUNT_ID", account.into()),
        (
            "AWS_ENDPOINT_URL_S3",
            format!("https://127.0.0.1:{port}/r2-s3").into(),
        ),
        ("AWS_CA_BUNDLE", trust.into()),
        ("AWS_DEFAULT_REGION", "auto".into()),
        ("AWS_EC2_METADATA_DISABLED", "true".into()),
        ("AWS_ACCESS_KEY_ID", "warden-placeholder".into()),
        ("AWS_SECRET_ACCESS_KEY", "warden-placeholder".into()),
        (
            "CLOUDFLARE_API_BASE_URL",
            format!("https://127.0.0.1:{port}/client/v4").into(),
        ),
        ("CLOUDFLARE_API_TOKEN", "warden-placeholder".into()),
        ("NODE_EXTRA_CA_CERTS", trust.into()),
        ("DO_NOT_TRACK", "1".into()),
        ("WRANGLER_WRITE_LOGS", "false".into()),
        ("HOME", "/dev/null".into()),
        ("CI", "true".into()),
    ]);
    env
}

/// What the tool of every launch has in its environment. `port` is where the launcher listens and
/// `trust` the certificate to trust there.
pub(super) fn shared(port: u16, trust: &Path) -> Vec<(&'static str, OsString)> {
    let proxy = format!("http://127.0.0.1:{port}");
    vec![
        ("CURL_CA_BUNDLE", trust.into()),
        ("SSL_CERT_FILE", trust.into()),
        ("REQUESTS_CA_BUNDLE", trust.into()),
        ("HTTP_PROXY", proxy.clone().into()),
        ("HTTPS_PROXY", proxy.clone().into()),
        ("http_proxy", proxy.clone().into()),
        ("https_proxy", proxy.into()),
    ]
}

/// The environment of the tool, and all of it: that of the launcher is not passed on. The calls go
/// to `tailnet`, or to a Nomad cluster without one.
pub(super) fn environment(
    tailnet: Option<&str>,
    port: u16,
    trust: &Path,
) -> Vec<(&'static str, OsString)> {
    let mut environment = shared(port, trust);
    if let Some(tailnet) = tailnet {
        // Tools and scripts read one pair or the other.
        environment.extend([
            ("TAILSCALE_API_KEY", PLACEHOLDER.into()),
            ("TAILSCALE_TAILNET", tailnet.into()),
            ("TS_API_KEY", PLACEHOLDER.into()),
            ("TS_TAILNET", tailnet.into()),
        ]);
    } else {
        environment.extend([
            ("NOMAD_ADDR", format!("https://127.0.0.1:{port}").into()),
            ("NOMAD_CACERT", trust.into()),
            // Avoid a separate agent/self request for UI links.
            ("NOMAD_CLI_SHOW_HINTS", "false".into()),
        ]);
    }
    environment
}

/// What the launcher does with a call of the tool, and with the answer.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Rules {
    /// Whether the tool has the placeholder for a credential. The launcher then takes the one of
    /// a call out of it, and itself gives the placeholder to a tool that asks for a token for the
    /// secret of an OAuth client. A call with a credential is refused otherwise.
    pub(super) auth: Auth,
    /// Whether a tool may offer any compression, if it also takes none, as no answer has one. A
    /// tool that offers another than gzip, or gives a weight, is refused otherwise.
    pub(super) any_compression: bool,
    /// The headers of an answer that the tool gets. One with any other is withheld.
    pub(super) returned: &'static [&'static str],
    /// Whether the broker leaves out of an answer what may be secret.
    pub(super) withholds: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Auth {
    None,
    Tailscale,
    Cloudflare,
    Aws,
}

impl Auth {
    /// Whether a tool may upload in chunks, or ask first whether to go on. Hyper answers and
    /// decodes both, so neither describes the call that the broker gets.
    pub(super) const fn takes_uploads(self) -> bool {
        matches!(self, Self::Cloudflare | Self::Aws)
    }
}

const NOMAD: Rules = Rules {
    auth: Auth::None,
    any_compression: false,
    returned: &[
        "content-type",
        "x-nomad-index",
        "x-nomad-knownleader",
        "x-nomad-lastcontact",
        "x-nomad-nexttoken",
        "retry-after",
    ],
    withholds: true,
};

pub(super) const CLOUDFLARE: Rules = Rules {
    auth: Auth::Cloudflare,
    any_compression: true,
    returned: &["content-type", "etag", "retry-after"],
    withholds: false,
};

/// Those that start with `x-amz` are returned too, and the length of the answer to a HEAD.
pub(super) const AWS: Rules = Rules {
    auth: Auth::Aws,
    any_compression: true,
    returned: &[
        "accept-ranges",
        "cache-control",
        "content-disposition",
        "content-encoding",
        "content-range",
        "content-type",
        "etag",
        "expires",
        "last-modified",
        "location",
        "retry-after",
    ],
    withholds: false,
};

const TAILSCALE: Rules = Rules {
    auth: Auth::Tailscale,
    any_compression: true,
    returned: &["content-type", "etag", "retry-after"],
    withholds: false,
};

impl Rules {
    /// Those for calls to `tailnet`, or to a Nomad cluster without one.
    pub(super) const fn of(tailnet: Option<&str>) -> &'static Self {
        match tailnet {
            Some(_) => &TAILSCALE,
            None => &NOMAD,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    const SHARED: [(&str, &str); 7] = [
        ("CURL_CA_BUNDLE", "/ca.pem"),
        ("HTTPS_PROXY", "http://127.0.0.1:9000"),
        ("HTTP_PROXY", "http://127.0.0.1:9000"),
        ("REQUESTS_CA_BUNDLE", "/ca.pem"),
        ("SSL_CERT_FILE", "/ca.pem"),
        ("http_proxy", "http://127.0.0.1:9000"),
        ("https_proxy", "http://127.0.0.1:9000"),
    ];

    /// Checks that a launch to `tailnet` has the variables `own` besides the shared ones, each
    /// once, and no other.
    fn check(tailnet: Option<&str>, own: &[(&str, &str)]) {
        let all = environment(tailnet, 9000, Path::new("/ca.pem"));
        assert_eq!(all.len(), SHARED.len() + own.len());
        let set: BTreeMap<&str, &str> = all
            .iter()
            .map(|(name, value)| (*name, value.to_str().unwrap()))
            .collect();
        let expected: BTreeMap<&str, &str> = SHARED.iter().chain(own).copied().collect();
        assert_eq!(set, expected);
    }

    #[test]
    fn a_nomad_launch_is_unchanged() {
        let own = [
            ("NOMAD_ADDR", "https://127.0.0.1:9000"),
            ("NOMAD_CACERT", "/ca.pem"),
            ("NOMAD_CLI_SHOW_HINTS", "false"),
        ];
        check(None, &own);
    }

    #[test]
    fn a_tailscale_launch_sets_the_placeholder_and_no_nomad_variable() {
        let own = [
            ("TAILSCALE_API_KEY", "tskey-api-warden-placeholder"),
            ("TAILSCALE_TAILNET", "example.ts.net"),
            ("TS_API_KEY", "tskey-api-warden-placeholder"),
            ("TS_TAILNET", "example.ts.net"),
        ];
        check(Some("example.ts.net"), &own);
    }
}
