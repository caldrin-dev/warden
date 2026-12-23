//! The notification channels the configuration accepts and refuses.

use warden_broker::config::Config;
use warden_broker::notify::{ChannelKind, ChannelSettings};

use super::env;

/// `env` with `overrides` applied on top; an empty value unsets the variable.
fn env_with(overrides: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let overrides: Vec<(String, String)> = overrides
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |v| match overrides.iter().find(|(k, _)| k == v) {
        Some((_, value)) => Some(value.clone()).filter(|x| !x.is_empty()),
        None => env(v),
    }
}

const HA_URL: &str = "WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL";
const NTFY_URL: &str = "WARDEN_NOTIFY_NTFY_URL";
const NTFY_TOKEN: &str = "WARDEN_NOTIFY_NTFY_TOKEN";

fn kinds(cfg: &Config) -> Vec<ChannelKind> {
    cfg.notify.iter().map(ChannelSettings::kind).collect()
}

#[test]
fn notify_channels_keep_the_configured_priority_order() {
    let both = |list| {
        Config::from_lookup(env_with(&[
            ("WARDEN_NOTIFY", list),
            (NTFY_URL, "https://ntfy.example.com/warden"),
            (NTFY_TOKEN, "tk_ntfy-secret"),
        ]))
        .unwrap()
    };
    assert_eq!(
        kinds(&both("homeassistant, ntfy")),
        [ChannelKind::HomeAssistant, ChannelKind::Ntfy]
    );
    let cfg = both("ntfy,homeassistant");
    assert_eq!(kinds(&cfg), [ChannelKind::Ntfy, ChannelKind::HomeAssistant]);
    let shown = format!("{cfg:?}");
    // Fixed messages: on failure, printing `shown` would expose what leaked.
    assert!(
        !shown.contains("tk_ntfy-secret"),
        "Debug output of the config contains the ntfy token"
    );
    assert!(
        !shown.contains("secret-hook-id"),
        "Debug output of the config contains the webhook id"
    );
    assert!(
        !shown.contains("ntfy.example.com"),
        "Debug output of the config contains the ntfy topic URL"
    );
}

#[test]
fn notify_single_channel_works_alone() {
    let cfg = Config::from_lookup(env_with(&[
        ("WARDEN_NOTIFY", "ntfy"),
        (NTFY_URL, "https://ntfy.example.com/warden"),
        (HA_URL, ""),
    ]))
    .unwrap();
    let channels: Vec<&ChannelSettings> = cfg.notify.iter().collect();
    let [ChannelSettings::Ntfy { url, token }] = channels.as_slice() else {
        panic!(
            "expected only ntfy, got {} channels or another kind",
            channels.len()
        );
    };
    assert_eq!(url.expose_url().as_str(), "https://ntfy.example.com/warden");
    assert!(token.is_none());
}

#[test]
fn notify_refuses_bad_channel_lists_with_clear_messages() {
    let cases: [(&[(&str, &str)], &str); 11] = [
        (&[("WARDEN_NOTIFY", "")], "WARDEN_NOTIFY"),
        (&[("WARDEN_NOTIFY", "pagerduty")], "pagerduty"),
        (
            &[("WARDEN_NOTIFY", "https://ha.example.com/hook/abc")],
            "an unknown channel name",
        ),
        (&[("WARDEN_NOTIFY", "ntfy,ntfy")], "twice"),
        (
            &[("WARDEN_NOTIFY", "HomeAssistant")],
            "channel names are lowercase: homeassistant, ntfy",
        ),
        (
            &[("WARDEN_NOTIFY", "homeassistant,NTFY")],
            "channel names are lowercase: homeassistant, ntfy",
        ),
        (&[("WARDEN_NOTIFY", "homeassistant,,ntfy")], "empty"),
        (&[("WARDEN_NOTIFY", "homeassistant"), (HA_URL, "")], HA_URL),
        (&[(HA_URL, "not a url")], HA_URL),
        (
            &[("WARDEN_NOTIFY", "ntfy"), (NTFY_URL, ""), (HA_URL, "")],
            NTFY_URL,
        ),
        (
            &[(NTFY_TOKEN, "tk_ntfy-secret")],
            "not listed in WARDEN_NOTIFY",
        ),
    ];
    for (overrides, needle) in cases {
        let err = Config::from_lookup(env_with(overrides)).unwrap_err();
        let shown = err.to_string();
        assert!(shown.contains(needle), "{overrides:?}: {shown}");
        assert!(!shown.contains("tk_ntfy-secret"), "{shown}");
        assert!(!shown.contains("ha.example.com"), "{shown}");
    }
}

#[test]
fn notify_refuses_removed_variables_naming_the_replacement() {
    for (old, replacement) in [
        ("WARDEN_HA_WEBHOOK_URL", HA_URL),
        ("WARDEN_NTFY_URL", NTFY_URL),
        ("WARDEN_NTFY_TOKEN", NTFY_TOKEN),
    ] {
        let err =
            Config::from_lookup(env_with(&[(old, "https://ha.example.com/hook")])).unwrap_err();
        let shown = err.to_string();
        assert!(
            shown.contains(old) && shown.contains(replacement),
            "{shown}"
        );
        assert!(!shown.contains("ha.example.com"), "{shown}");
    }
}
