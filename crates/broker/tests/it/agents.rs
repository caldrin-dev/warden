use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _};
use warden_broker::agents::{self, AgentError, AgentPublicKey, AuthKind, PublicKeyError};
use warden_broker::audit::{self, AuditLog};
use warden_broker::config::{BackendSettings, Config, ConfigError};
use warden_broker::store;
use warden_broker_proto::AgentName;

mod notify;

async fn pool(dir: &tempfile::TempDir) -> PgPool {
    store::open(&dir.path().join("warden.db")).await.unwrap()
}

fn name(s: &str) -> AgentName {
    s.parse().unwrap()
}

fn env(var: &str) -> Option<String> {
    let value = match var {
        "WARDEN_DEPLOYMENT" => "warden:40ad20029e94984d193159667b296d8a",

        "WARDEN_PUBLIC_URL" => "https://warden.example.ts.net",
        "WARDEN_OWNER_LOGIN" => "owner@example.com",
        "WARDEN_OP_CONNECT_URL" => "http://connect:8080",
        "WARDEN_OP_CONNECT_TOKEN" => "connect-secret-token",
        "WARDEN_NOTIFY" => "homeassistant",
        "WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL" => "http://ha.local/api/webhook/secret-hook-id",
        _ => return None,
    };
    Some(value.to_owned())
}

#[tokio::test]
async fn add_returns_wdn_key_and_stores_only_hash() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir).await;
    let key = agents::add(&pool, &name("bot")).await.unwrap();
    let text = key.expose().to_owned();
    assert!(text.starts_with("wdn_"));
    assert_eq!(text.len(), 4 + 43);

    let stored: String = sqlx::query("SELECT key_hash FROM agents WHERE name = 'bot'")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("key_hash");
    assert_eq!(stored, hex::encode(Sha256::digest(text.as_bytes())));

    // Inspect every persisted field.
    let record: String =
        sqlx::query_scalar("SELECT row_to_json(a)::text FROM agents a WHERE name='bot'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!record.contains(&text));
    pool.close().await;
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!bytes.windows(text.len()).any(|w| w == text.as_bytes()));
    }
    assert!(!format!("{key:?}").contains(&text));
}

#[tokio::test]
async fn authenticate_ok_unknown_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir).await;
    let key = agents::add(&pool, &name("bot")).await.unwrap();
    assert_eq!(
        agents::authenticate(&pool, key.expose()).await.unwrap().0,
        name("bot")
    );
    assert!(matches!(
        agents::authenticate(&pool, "wdn_nope").await,
        Err(AgentError::Unknown)
    ));
    agents::revoke(&pool, &name("bot"), 1_000).await.unwrap();
    assert!(matches!(
        agents::authenticate(&pool, key.expose()).await,
        Err(AgentError::Revoked)
    ));
    let listed = agents::list(&pool).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].revoked_at, Some(1_000));
    assert!(matches!(
        agents::revoke(&pool, &name("ghost"), 1).await,
        Err(AgentError::Unknown)
    ));
}

#[tokio::test]
async fn add_duplicate_name_fails() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir).await;
    agents::add(&pool, &name("bot")).await.unwrap();
    assert!(matches!(
        agents::add(&pool, &name("bot")).await,
        Err(AgentError::AlreadyExists)
    ));
    agents::revoke(&pool, &name("bot"), 5).await.unwrap();
    assert!(matches!(
        agents::add(&pool, &name("bot")).await,
        Err(AgentError::AlreadyExists)
    ));
}

#[test]
fn config_from_env_names_missing_variable() {
    let err = Config::from_lookup(|v| env(v).filter(|_| v != "WARDEN_OWNER_LOGIN")).unwrap_err();
    assert!(err.to_string().contains("WARDEN_OWNER_LOGIN"), "{err}");
}

#[test]
fn config_rejects_http_public_url() {
    let err = Config::from_lookup(|v| {
        if v == "WARDEN_PUBLIC_URL" {
            Some("http://warden.example.ts.net".to_owned())
        } else {
            env(v)
        }
    })
    .unwrap_err();
    assert!(err.to_string().contains("WARDEN_PUBLIC_URL"), "{err}");
}

#[test]
fn public_url_must_be_a_bare_https_origin_with_a_domain() {
    use warden_broker::config::parse_public_url;
    assert!(parse_public_url("https://warden.example.ts.net").is_ok());
    assert!(parse_public_url("https://warden.example.ts.net:8443/").is_ok());
    for bad in [
        "http://warden.example.ts.net",
        "https://192.0.2.1",
        "https://warden.example.ts.net/warden",
        "https://warden.example.ts.net/?x=1",
        "https://warden.example.ts.net/#frag",
        "https://user:pw@warden.example.ts.net",
        "not a url",
    ] {
        let err = parse_public_url(bad).unwrap_err();
        assert!(
            err.to_string().contains("WARDEN_PUBLIC_URL"),
            "{bad}: {err}"
        );
    }
}

#[test]
fn config_defaults_requires_notifier_and_redacts_secrets() {
    let cfg = Config::from_lookup(env).unwrap();
    assert_eq!(cfg.api_listen.to_string(), "127.0.0.1:8080");
    assert_eq!(cfg.approval_listen.to_string(), "127.0.0.1:8081");
    let BackendSettings::OnePassword(connect) = &cfg.backend else {
        panic!("a missing WARDEN_SECRET_BACKEND must mean 1Password");
    };
    assert_eq!(connect.vault, "Warden");
    let shown = format!("{cfg:?}");
    assert!(!shown.contains("connect-secret-token"));
    assert!(!shown.contains("secret-hook-id"));

    let err = Config::from_lookup(|v| env(v).filter(|_| v != "WARDEN_NOTIFY")).unwrap_err();
    assert_eq!(err, ConfigError::NoChannels);
}

#[test]
fn config_proxy_response_limit_defaults_and_bounds() {
    let cfg = Config::from_lookup(env).unwrap();
    assert_eq!(cfg.proxy.max_response_bytes, 1_048_576);
    assert_eq!(cfg.proxy.max_request_bytes, 1_048_576);
    assert_eq!(cfg.proxy.timeout.as_secs(), 30);
    assert_eq!(cfg.proxy.connect_timeout.as_secs(), 10);

    let with = |value: &'static str| {
        move |v: &str| {
            if v == "WARDEN_PROXY_MAX_RESPONSE_BYTES" {
                Some(value.to_owned())
            } else {
                env(v)
            }
        }
    };
    let cfg = Config::from_lookup(with("4096")).unwrap();
    assert_eq!(cfg.proxy.max_response_bytes, 4096);
    for bad in ["0", "-1", "1MiB", "67108865"] {
        let err = Config::from_lookup(with(bad)).unwrap_err();
        assert!(
            err.to_string().contains("WARDEN_PROXY_MAX_RESPONSE_BYTES"),
            "{bad}: {err}"
        );
    }
}

#[test]
fn config_proxy_call_limits_defaults_and_bounds() {
    let cfg = Config::from_lookup(env).unwrap();
    assert_eq!(cfg.proxy.max_calls_per_agent, 4);
    assert_eq!(cfg.proxy.max_calls, 16);

    let with = |pairs: &[(&'static str, &'static str)]| {
        let pairs = pairs.to_vec();
        move |v: &str| {
            pairs
                .iter()
                .find(|(name, _)| *name == v)
                .map_or_else(|| env(v), |(_, value)| Some((*value).to_owned()))
        }
    };
    let cfg = Config::from_lookup(with(&[
        ("WARDEN_PROXY_MAX_CALLS_PER_AGENT", "64"),
        ("WARDEN_PROXY_MAX_CALLS", "256"),
    ]))
    .unwrap();
    assert_eq!(cfg.proxy.max_calls_per_agent, 64);
    assert_eq!(cfg.proxy.max_calls, 256);
    let cfg = Config::from_lookup(with(&[
        ("WARDEN_PROXY_MAX_CALLS_PER_AGENT", "16"),
        ("WARDEN_PROXY_MAX_CALLS", "16"),
    ]))
    .unwrap();
    assert_eq!(cfg.proxy.max_calls_per_agent, 16);

    for (var, bad) in [
        ("WARDEN_PROXY_MAX_CALLS_PER_AGENT", "0"),
        ("WARDEN_PROXY_MAX_CALLS_PER_AGENT", "65"),
        ("WARDEN_PROXY_MAX_CALLS_PER_AGENT", "-1"),
        ("WARDEN_PROXY_MAX_CALLS_PER_AGENT", "four"),
        ("WARDEN_PROXY_MAX_CALLS", "0"),
        ("WARDEN_PROXY_MAX_CALLS", "257"),
        ("WARDEN_PROXY_MAX_CALLS", "many"),
    ] {
        let err = Config::from_lookup(with(&[(var, bad)])).unwrap_err();
        assert!(err.to_string().contains(var), "{var}={bad}: {err}");
    }

    // The per-agent limit may not exceed the overall one, whether it is set
    // or comes from the default.
    for pairs in [
        &[
            ("WARDEN_PROXY_MAX_CALLS_PER_AGENT", "8"),
            ("WARDEN_PROXY_MAX_CALLS", "4"),
        ][..],
        &[("WARDEN_PROXY_MAX_CALLS", "3")][..],
        &[("WARDEN_PROXY_MAX_CALLS_PER_AGENT", "32")][..],
    ] {
        let err = Config::from_lookup(with(pairs)).unwrap_err();
        assert!(
            err.to_string().contains("WARDEN_PROXY_MAX_CALLS_PER_AGENT"),
            "{pairs:?}: {err}"
        );
    }
}

#[test]
fn config_relay_defaults_and_public_address() {
    let cfg = Config::from_lookup(env).unwrap();
    assert_eq!(cfg.relay.listen.to_string(), "127.0.0.1:2222");
    assert_eq!(cfg.relay.host_key_file, None);
    assert!(cfg.relay.public_addr.is_none());

    let with = |var: &'static str, value: &'static str| {
        move |v: &str| match v {
            _ if v == var => Some(value.to_owned()),
            "WARDEN_RELAY_HOST_KEY_FILE" => Some("/run/secrets/relay".to_owned()),
            _ => env(v),
        }
    };
    for missing in [None, Some(""), Some(" ")] {
        let err = Config::from_lookup(|v| match v {
            "WARDEN_RELAY_PUBLIC_ADDR" => Some("warden.example.ts.net:2222".to_owned()),
            "WARDEN_RELAY_HOST_KEY_FILE" => missing.map(str::to_owned),
            _ => env(v),
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("WARDEN_RELAY_HOST_KEY_FILE"), "{err}");
        assert!(err.contains("warden-server relay-key"), "{err}");
    }
    let cfg = Config::from_lookup(with(
        "WARDEN_RELAY_PUBLIC_ADDR",
        "warden.example.ts.net:2222",
    ))
    .unwrap();
    let addr = cfg.relay.public_addr.unwrap();
    assert_eq!(addr.host, "warden.example.ts.net");
    assert_eq!(addr.port, 2222);
    let cfg = Config::from_lookup(with("WARDEN_RELAY_PUBLIC_ADDR", "[2001:db8::1]:22")).unwrap();
    let addr = cfg.relay.public_addr.unwrap();
    assert_eq!((addr.host.as_str(), addr.port), ("2001:db8::1", 22));

    let cfg = Config::from_lookup(with("WARDEN_RELAY_LISTEN", "0.0.0.0:2200")).unwrap();
    assert_eq!(cfg.relay.listen.to_string(), "0.0.0.0:2200");
    let cfg = Config::from_lookup(with("WARDEN_RELAY_HOST_KEY_FILE", "/keys/relay")).unwrap();
    let file = cfg.relay.host_key_file.unwrap();
    assert_eq!(file, std::path::Path::new("/keys/relay"));

    for bad in [
        "warden.example.ts.net",
        "warden.example.ts.net:0",
        "warden.example.ts.net:65536",
        "warden example:22",
        ":22",
        "2001:db8::1:22",
        "-warden:22",
    ] {
        let err = Config::from_lookup(with("WARDEN_RELAY_PUBLIC_ADDR", bad)).unwrap_err();
        assert!(
            err.to_string().contains("WARDEN_RELAY_PUBLIC_ADDR"),
            "{bad}: {err}"
        );
    }
    let err = Config::from_lookup(with("WARDEN_RELAY_LISTEN", "nope")).unwrap_err();
    assert!(err.to_string().contains("WARDEN_RELAY_LISTEN"), "{err}");
}

#[test]
fn config_relay_max_sessions() {
    let with = |value: &'static str| {
        move |v: &str| {
            if v == "WARDEN_RELAY_MAX_SESSIONS" {
                Some(value.to_owned())
            } else {
                env(v)
            }
        }
    };
    assert_eq!(Config::from_lookup(env).unwrap().relay.max_sessions, 16);
    assert_eq!(
        Config::from_lookup(with("4")).unwrap().relay.max_sessions,
        4
    );
    assert_eq!(
        Config::from_lookup(with("1024"))
            .unwrap()
            .relay
            .max_sessions,
        1024
    );
    for bad in ["0", "1025", "-1", "many", "1.5"] {
        let err = Config::from_lookup(with(bad)).unwrap_err();
        assert!(
            err.to_string().contains("WARDEN_RELAY_MAX_SESSIONS"),
            "{bad}: {err}"
        );
    }
}

#[tokio::test]
async fn add_audited_records_agent_added() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir).await;

    let audit = AuditLog::open(&pool).await.unwrap();
    let key = agents::add_audited(&pool, &audit, &name("bot"))
        .await
        .unwrap();
    assert_eq!(
        agents::authenticate(&pool, key.expose()).await.unwrap().0,
        name("bot")
    );
    let text = warden_broker::testkit::audit_text(&pool).await;
    assert!(
        text.contains(r#""event":{"type":"agent_added","agent":"bot"}"#),
        "{text}"
    );
    assert_eq!(audit::verify(&pool).await.unwrap().seq, 1);
}

#[tokio::test]
async fn add_audited_makes_no_agent_when_audit_fails() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir).await;

    let audit = AuditLog::open(&pool).await.unwrap();

    warden_broker::testkit::break_audit_log(&pool).await;

    let err = agents::add_audited(&pool, &audit, &name("bot"))
        .await
        .unwrap_err();
    assert!(matches!(err, AgentError::Audit(_)), "{err:?}");
    let listed = agents::list(&pool).await.unwrap();
    assert_eq!(listed, []);
}

const ED25519: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh0zJ+xlPfFH6uwtZmJ2O9GrkMxjqMwPQTsBVmbbBrE bot@host";
const ED25519_FINGERPRINT: &str = "SHA256:rLfP/9fNazMeV7ZhIokovGEA7KjM7wpAGTEPeWPAtME";
const OTHER_ED25519: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMHnkyhgsKk3ldGSfVxKY0tmgR0BFdMwwXaZyuXq6Tha other";
const P256: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCWJQpSZmFxJPPeU/PDoB2NnjgwLS2wmaVYl88TcOy3gOC1ULAl9rciGR37TQzJLoct+uVn+U86IoyUnjODSRrU= bot@host";
const P384: &str = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJIBXLctzYt9bmZlMumBipjA4vHiyyHO3nzzd23kZbPXxSvhyPEOmOu5QNqWE20d1FTeOp4A7Qd+j6+0XEEByQpwrwRdzR57rXWdtzURc0kdZt0Lqb7+C8kM/AIZ688HvQ== bot@host";
const P521: &str = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBABbhRF855hMO1x818VFqhC0Z6gHrHv97GMhcxJxXJodBXzqYd2OkCp7zML6rBp0oEcVDPkmW35yWVuEkWOBnBAZzAH2HqQJICPI0FxAZBqRaJ+sHajItnsaSuplYUm89LzNZnJsAz7OOxzWqWzq/MQIn6gZc0iYP9c+PVH21TOEDt8l6A== bot@host";
const RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC+O4k9FKR0OYtXYz3ve1qNb7DFQlUBGPEdUSx0KfcsMl3nS//z1jcA55Fc5mjegXuiM1kPhczoEZ0H30EAUdhkpy/fHianJgEHsM+VfhsVeYSB+M3pvje2fgrBhn1qr9uere1HYdUtT/zoQ/7z1QHGHWzu0VaoN0kqvr4Kr4gzsGIduGzSLOvtRgPxbpBpo52Czu+d0As3GDasYdZD+DVUVTP8c1Kq+OrKZ+PpSKDqpDDg5DRmqI6VTOqmA+QdlkuBpnEfHkI7I5AuQcAlqDG70o2wDDm793//85mnb/Dm7Xx699i/AL/hXoPgR1EDTDizUe6C6LpPZ6wEXo75UPsz bot@host";
// The type and blob of a security key and of certificates are only inspected
// for their type, so any blob stands in for the key material.
const SK_ED25519: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOh0zJ+xlPfFH6uwtZmJ2O9GrkMxjqMwPQTsBVmbbBrEAAAAC3NzaDp3YXJkZW4= bot@host";
const SK_ECDSA: &str = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20= bot@host";
const ED25519_CERT: &str =
    "ssh-ed25519-cert-v01@openssh.com AAAAC3NzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t bot@host";
const P256_CERT: &str = "ecdsa-sha2-nistp256-cert-v01@openssh.com AAAAKGVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20= bot@host";

fn parse(line: &str) -> Result<AgentPublicKey, PublicKeyError> {
    AgentPublicKey::parse(line)
}

#[test]
fn key_parsing_normalises_and_fingerprints() {
    let key = parse(ED25519).unwrap();
    assert_eq!(key.openssh(), ED25519.strip_suffix(" bot@host").unwrap());
    assert_eq!(key.fingerprint(), ED25519_FINGERPRINT);
    // Surrounding whitespace and a missing comment give the same key.
    assert_eq!(parse(&format!("  {ED25519}\n")).unwrap(), key);
    assert_eq!(parse(key.openssh()).unwrap(), key);
    let p256 = parse(P256).unwrap();
    assert!(p256.openssh().starts_with("ecdsa-sha2-nistp256 AAAA"));
    assert!(!p256.openssh().contains("bot@host"));
    assert!(p256.fingerprint().starts_with("SHA256:"));
}

/// Enrollment refuses the second encoding of a P-256 key, which would have
/// its own fingerprint and so could be registered to a second agent.
#[test]
fn add_key_agent_refuses_a_compressed_p256_point() {
    // `P256` with its point in compressed form.
    let compressed = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAAAhAyWJQpSZmFxJPPeU/PDoB2NnjgwLS2wmaVYl88TcOy3g bot@host";
    let refused = parse(compressed).unwrap_err();
    assert_eq!(refused, PublicKeyError::CompressedPoint);
    assert!(refused.to_string().contains("uncompressed"), "{refused}");
}

#[test]
fn add_key_agent_refuses_disallowed_types() {
    for (line, expected) in [
        (SK_ED25519, PublicKeyError::SecurityKey),
        (SK_ECDSA, PublicKeyError::SecurityKey),
        (ED25519_CERT, PublicKeyError::Certificate),
        (P256_CERT, PublicKeyError::Certificate),
        (RSA, PublicKeyError::Unsupported("ssh-rsa".into())),
        (
            P384,
            PublicKeyError::Unsupported("ecdsa-sha2-nistp384".into()),
        ),
        (
            P521,
            PublicKeyError::Unsupported("ecdsa-sha2-nistp521".into()),
        ),
        (
            "ssh-dss AAAAB3NzaC1kc3M= bot@host",
            PublicKeyError::Unsupported("ssh-dss".into()),
        ),
        ("", PublicKeyError::Malformed),
        ("not a key", PublicKeyError::Malformed),
        ("ssh-ed25519 AAAA", PublicKeyError::Malformed),
        ("ssh-ed25519", PublicKeyError::Malformed),
        // Two lines are not one key.
        (
            &format!("{ED25519}\n{OTHER_ED25519}"),
            PublicKeyError::Malformed,
        ),
        // The algorithm name must match the blob.
        (
            &P256.replacen("ecdsa-sha2-nistp256", "ssh-ed25519", 1),
            PublicKeyError::Malformed,
        ),
    ] {
        assert_eq!(parse(line).unwrap_err(), expected, "{line}");
    }
}

#[test]
fn published_test_keys_are_refused() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../proto/tests/fixtures/signing-v1.json"
    ))
    .unwrap();
    let ed25519 = fixture["public_key"].as_str().unwrap();
    let p256 = fixture["ecdsa_p256"]["public_key"].as_str().unwrap();
    for line in [ed25519, p256] {
        let err = parse(line).unwrap_err();
        assert_eq!(err, PublicKeyError::PublishedTestKey);
        assert_eq!(
            err.to_string(),
            "this is the published test key from the protocol document; generate your own"
        );
        // Also without the comment.
        let bare = line.rsplitn(2, ' ').last().unwrap();
        let bare = bare.split(' ').take(2).collect::<Vec<_>>().join(" ");
        assert_eq!(parse(&bare).unwrap_err(), PublicKeyError::PublishedTestKey);
    }
}

#[tokio::test]
async fn add_key_agent_stores_the_key_and_audits_it() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir).await;

    let audit = AuditLog::open(&pool).await.unwrap();
    let key = parse(ED25519).unwrap();
    agents::add_key_audited(&pool, &audit, &name("bot"), &key)
        .await
        .unwrap();

    let row = sqlx::query(
        "SELECT auth_kind, key_hash, public_key, key_fingerprint FROM agents WHERE name = 'bot'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.get::<String, _>("auth_kind"), "ssh-key");
    assert_eq!(row.get::<Option<String>, _>("key_hash"), None);
    assert_eq!(row.get::<String, _>("public_key"), key.openssh());
    assert_eq!(row.get::<String, _>("key_fingerprint"), ED25519_FINGERPRINT);

    let listed = agents::list(&pool).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].auth, AuthKind::SshKey);
    assert_eq!(listed[0].fingerprint.as_deref(), Some(ED25519_FINGERPRINT));

    let text = warden_broker::testkit::audit_text(&pool).await;
    assert!(
        text.contains(r#""event":{"type":"agent_added","agent":"bot"}"#),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            r#""event":{{"type":"agent_key_set","agent":"bot","fingerprint":"{ED25519_FINGERPRINT}"}}"#
        )),
        "{text}"
    );
    assert!(!text.contains(key.openssh()));
    assert_eq!(audit::verify(&pool).await.unwrap().seq, 2);
}

#[tokio::test]
async fn add_key_agent_refuses_a_taken_name_or_key() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir).await;
    let audit = AuditLog::open(&pool).await.unwrap();
    let key = parse(ED25519).unwrap();
    agents::add_key_audited(&pool, &audit, &name("bot"), &key)
        .await
        .unwrap();
    assert!(matches!(
        agents::add_key_audited(&pool, &audit, &name("bot"), &parse(OTHER_ED25519).unwrap()).await,
        Err(AgentError::AlreadyExists)
    ));
    assert!(matches!(
        agents::add_key_audited(&pool, &audit, &name("other"), &key).await,
        Err(AgentError::KeyInUse(_))
    ));
    assert!(matches!(
        agents::set_key_audited(&pool, &audit, &name("bot"), &key, 5).await,
        Ok(None)
    ));
    agents::add(&pool, &name("bearer")).await.unwrap();
    assert!(matches!(
        agents::set_key_audited(&pool, &audit, &name("bearer"), &key, 5).await,
        Err(AgentError::KeyInUse(_))
    ));
    // Nothing was added or changed by the refusals.
    let listed = agents::list(&pool).await.unwrap();
    assert_eq!(listed.len(), 2);
    let bearer = listed.iter().find(|a| a.name == name("bearer")).unwrap();
    assert_eq!(bearer.auth, AuthKind::Bearer);
}

#[tokio::test]
async fn set_key_disables_bearer() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir).await;

    let audit = AuditLog::open(&pool).await.unwrap();
    let bearer = agents::add(&pool, &name("bot")).await.unwrap();
    assert_eq!(
        agents::authenticate(&pool, bearer.expose())
            .await
            .unwrap()
            .0,
        name("bot")
    );
    assert_eq!(agents::list(&pool).await.unwrap()[0].auth, AuthKind::Bearer);

    let key = parse(P256).unwrap();
    agents::set_key_audited(&pool, &audit, &name("bot"), &key, 5)
        .await
        .unwrap();

    assert!(matches!(
        agents::authenticate(&pool, bearer.expose()).await,
        Err(AgentError::Unknown)
    ));
    let stored: Option<String> =
        sqlx::query_scalar("SELECT key_hash FROM agents WHERE name = 'bot'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, None);
    let listed = agents::list(&pool).await.unwrap();
    assert_eq!(listed[0].auth, AuthKind::SshKey);
    assert_eq!(listed[0].fingerprint.as_deref(), Some(key.fingerprint()));
    let text = warden_broker::testkit::audit_text(&pool).await;
    assert!(
        text.contains(r#""type":"agent_key_set","agent":"bot""#),
        "{text}"
    );

    // Unknown and revoked agents cannot be switched; a refused change leaves
    // no audit entry.
    assert!(matches!(
        agents::set_key_audited(&pool, &audit, &name("ghost"), &key, 5).await,
        Err(AgentError::Unknown)
    ));
    agents::revoke(&pool, &name("bot"), 5).await.unwrap();
    assert!(matches!(
        agents::set_key_audited(
            &pool,
            &audit,
            &name("bot"),
            &parse(OTHER_ED25519).unwrap(),
            5
        )
        .await,
        Err(AgentError::Revoked)
    ));
    assert_eq!(audit::verify(&pool).await.unwrap().seq, 1);
}

/// A commit that the database did not confirm may have been made. The other errors come
/// from before the commit, or are the database's own refusal.
#[test]
fn a_failed_change_is_called_unmade_only_when_that_is_known() {
    use audit::AuditError;
    use warden_broker::delegate::DelegateError;

    let unknown = || [AuditError::CommitUnknown];
    // The last two only ever come from before a commit is sent.
    let known = || {
        [
            AuditError::LockTimeout,
            AuditError::Clock,
            AuditError::Late,
            AuditError::Database(sqlx::Error::WorkerCrashed),
        ]
    };
    let agent = |error| AgentError::Audit(error).to_string();
    let delegate = |error| DelegateError::Unaudited(error).to_string();
    for (said, list) in [
        (unknown().map(agent), "`warden-server agent list`"),
        (unknown().map(delegate), "`warden-server delegate list`"),
    ] {
        for said in said {
            assert!(said.contains("may have been made"), "{said}");
            assert!(said.contains(list), "{said}");
            assert!(!said.contains("not made"), "{said}");
        }
    }
    for said in [known().map(agent), known().map(delegate)].concat() {
        assert!(said.contains("the change was not made"), "{said}");
    }
}

#[tokio::test]
async fn set_key_is_not_made_when_the_audit_fails() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir).await;

    let audit = AuditLog::open(&pool).await.unwrap();
    let bearer = agents::add(&pool, &name("bot")).await.unwrap();

    warden_broker::testkit::break_audit_log(&pool).await;

    let key = parse(ED25519).unwrap();
    assert!(matches!(
        agents::set_key_audited(&pool, &audit, &name("bot"), &key, 5).await,
        Err(AgentError::Audit(_))
    ));
    assert!(matches!(
        agents::add_key_audited(&pool, &audit, &name("new"), &key).await,
        Err(AgentError::Audit(_))
    ));

    // Nor beside a writer that holds the database.
    warden_broker::testkit::repair_audit_log(&pool).await;
    let writing = warden_broker::testkit::hold_write_lock(&pool).await;
    let soon = warden_broker::testkit::give_up_on_the_lock_soon();
    for late in [
        agents::set_key_audited(&pool, &audit, &name("bot"), &key, 5)
            .await
            .map(drop),
        agents::add_key_audited(&pool, &audit, &name("new"), &key).await,
    ] {
        assert!(
            matches!(late, Err(AgentError::Audit(audit::AuditError::LockTimeout))),
            "{late:?}"
        );
    }
    writing.rollback().await.unwrap();
    drop(soon);

    // The bearer key still works and no agent was created.
    assert_eq!(
        agents::authenticate(&pool, bearer.expose())
            .await
            .unwrap()
            .0,
        name("bot")
    );
    assert_eq!(agents::list(&pool).await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_reused_key_names_its_owner_even_when_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir).await;
    let audit = AuditLog::open(&pool).await.unwrap();
    let key = parse(ED25519).unwrap();
    agents::add_key_audited(&pool, &audit, &name("old"), &key)
        .await
        .unwrap();
    agents::revoke(&pool, &name("old"), 5).await.unwrap();
    let err = agents::add_key_audited(&pool, &audit, &name("new"), &key)
        .await
        .unwrap_err();
    assert!(matches!(&err, AgentError::KeyInUse(owner) if *owner == name("old")));
    assert_eq!(
        err.to_string(),
        "this key is already registered to agent old (revoked agents keep their key)"
    );
}

#[test]
fn unsupported_type_message_names_the_algorithm() {
    let err = parse("ssh-dss AAAAB3NzaC1kc3M= x").unwrap_err();
    assert_eq!(
        err.to_string(),
        "unsupported key type ssh-dss; use ssh-ed25519 or ecdsa-sha2-nistp256"
    );
}
