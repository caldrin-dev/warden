//! Tests of `WARDEN_MODE`, and of the settings of each mode.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;
use std::path::Path;

use super::{SECRET, lookup};
use crate::config::standalone::{mode_if, refuse_unless_text};
use crate::config::warnings::{server_settings, unknown_settings};
use crate::config::{Config, ConfigError, Mode, Standalone};
use crate::standalone::NotOffered;

/// A full hosted environment, without `removed`.
fn hosted_without(removed: &str) -> Result<Config, ConfigError> {
    let full = lookup(&[("WARDEN_OP_CONNECT_TOKEN", SECRET)]);
    Config::from_lookup(|var| (var != removed).then(|| full(var)).flatten())
}

#[test]
fn each_missing_hosted_setting_is_refused_as_before() {
    assert!(hosted_without("").is_ok());
    for name in [
        "WARDEN_DEPLOYMENT",
        "WARDEN_PUBLIC_URL",
        "WARDEN_OWNER_LOGIN",
        "WARDEN_OP_CONNECT_URL",
        "WARDEN_OP_CONNECT_TOKEN",
    ] {
        assert_eq!(
            hosted_without(name).unwrap_err(),
            ConfigError::Missing(name),
            "{name}"
        );
    }
    assert_eq!(
        hosted_without("WARDEN_NOTIFY").unwrap_err(),
        ConfigError::NoChannels
    );
    assert_eq!(
        Config::from_lookup(|_| None).unwrap_err(),
        ConfigError::Missing("WARDEN_PUBLIC_URL")
    );
}

const SOCKET: &str = "/run/warden/control.sock";

/// The settings of the mode, with `changed` in place of its own.
fn standalone(changed: &[(&str, &str)]) -> Result<Standalone, ConfigError> {
    let own = [
        ("WARDEN_MODE", "standalone"),
        ("WARDEN_STATE_DIR", "/var/lib/warden"),
        ("WARDEN_CONTROL_SOCKET", SOCKET),
        ("WARDEN_DATABASE_UID", "70"),
        ("PGHOST", "/run/db"),
    ];
    Standalone::from_lookup(|var| {
        changed
            .iter()
            .chain(&own)
            .find(|(name, _)| *name == var)
            .map(|(_, value)| (*value).to_owned())
    })
}

/// The variable that `refused` says has an unusable value.
fn invalid<T: std::fmt::Debug>(refused: Result<T, ConfigError>) -> &'static str {
    match refused {
        Err(ConfigError::Invalid { var, .. }) => var,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_mode_needs_its_settings_and_a_socket_directory() {
    let settings = standalone(&[]).unwrap();
    assert_eq!(settings.control_socket, Path::new(SOCKET));
    assert_eq!(settings.database_uid, 70);
    for name in ["WARDEN_CONTROL_SOCKET", "WARDEN_DATABASE_UID", "PGHOST"] {
        for blank in ["", " "] {
            assert_eq!(
                standalone(&[(name, blank)]).unwrap_err(),
                ConfigError::Missing(name)
            );
        }
    }
    let long = format!("/{}", "s".repeat(103));
    for (name, bad) in [
        ("PGHOST", "db.example"),
        ("PGHOST", "run/db"),
        ("PGHOST", "/run/../db"),
        ("WARDEN_CONTROL_SOCKET", "control.sock"),
        ("WARDEN_CONTROL_SOCKET", "/run/../control.sock"),
        ("WARDEN_CONTROL_SOCKET", "/"),
        ("WARDEN_CONTROL_SOCKET", &long),
        ("WARDEN_DATABASE_UID", "postgres"),
        ("WARDEN_DATABASE_UID", "-1"),
        ("WARDEN_DATABASE_UID", "4294967296"),
    ] {
        assert_eq!(invalid(standalone(&[(name, bad)])), name, "{bad}");
    }
    assert!(standalone(&[("WARDEN_CONTROL_SOCKET", &long[..103])]).is_ok());
}

#[test]
fn the_state_directory_is_a_setting_of_the_mode() {
    let name = "WARDEN_STATE_DIR";
    assert_eq!(
        standalone(&[]).unwrap().state_dir,
        Path::new("/var/lib/warden")
    );
    for blank in ["", " "] {
        assert_eq!(
            standalone(&[(name, blank)]).unwrap_err(),
            ConfigError::Missing(name)
        );
    }
    for bad in ["warden", "./warden", "/var/../warden"] {
        assert_eq!(invalid(standalone(&[(name, bad)])), name, "{bad}");
        assert_eq!(invalid(hosted(&[(name, bad)])), name, "{bad}");
    }
}

/// What a connection to the database would refuse each time ends the start instead.
#[test]
fn a_setting_that_never_connects_is_refused() {
    for name in ["PGHOSTADDR", "PGSERVICE"] {
        for value in ["192.0.2.1", "", " "] {
            assert_eq!(invalid(standalone(&[(name, value)])), name, "{value:?}");
        }
    }
    assert_eq!(
        invalid(standalone(&[("PGHOST", "/run/a,/run/b")])),
        "PGHOST"
    );
}

/// A program that reads the settings of the mode without having asked for it gets none.
#[test]
fn the_settings_of_the_mode_are_read_in_the_mode_only() {
    assert_eq!(invalid(standalone(&[("WARDEN_MODE", "")])), "WARDEN_MODE");
}

#[test]
fn every_other_setting_is_refused_in_the_mode() {
    let names: Vec<_> = server_settings().collect();
    for known in [
        "WARDEN_DEPLOYMENT",
        "WARDEN_PUBLIC_URL",
        "WARDEN_OWNER_LOGIN",
        "WARDEN_API_LISTEN",
        "WARDEN_SECRET_BACKEND",
        "WARDEN_RELAY_MAX_SESSIONS",
        "WARDEN_OP_CONNECT_TOKEN",
        "WARDEN_OP_CONNECT_TOKEN_FILE",
        "WARDEN_NOTIFY",
        "WARDEN_NOTIFY_NTFY_TOKEN",
        "WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL_FILE",
    ] {
        assert!(names.contains(&known), "{known}");
    }
    for name in names {
        let refused = standalone(&[(name, "a-value-of-it")]).unwrap_err();
        let said = refused.to_string();
        assert!(said.contains("WARDEN_MODE is standalone"), "{said}");
        assert!(!said.contains("a-value-of-it"), "{said}");
        assert_eq!(invalid::<()>(Err(refused)), name);
        assert!(standalone(&[(name, " ")]).is_ok(), "{name}");
    }
    assert!(standalone(&[("WARDEN_AGENT", "a"), ("WARDEN_URL", "b")]).is_ok());
}

fn hosted(extra: &[(&str, &str)]) -> Result<Config, ConfigError> {
    let mut all = vec![("WARDEN_OP_CONNECT_TOKEN", SECRET)];
    all.extend_from_slice(extra);
    Config::from_lookup(lookup(&all))
}

#[test]
fn standalone_settings_without_the_mode_are_refused() {
    for (name, value) in [
        ("WARDEN_STATE_DIR", "/var/lib/warden"),
        ("WARDEN_CONTROL_SOCKET", SOCKET),
        ("WARDEN_DATABASE_UID", "70"),
    ] {
        assert_eq!(invalid(hosted(&[(name, value)])), name);
        assert!(hosted(&[(name, "")]).is_ok(), "{name}");
    }
    for bad in ["Standalone", "hosted", "1"] {
        assert_eq!(invalid(hosted(&[("WARDEN_MODE", bad)])), "WARDEN_MODE");
        assert_eq!(invalid(standalone(&[("WARDEN_MODE", bad)])), "WARDEN_MODE");
    }
    assert!(hosted(&[("WARDEN_MODE", " ")]).is_ok());
}

#[test]
fn a_setting_of_the_mode_that_is_not_text_is_refused() {
    let only = |name: &'static str, value: &'static [u8]| {
        refuse_unless_text(move |var| (var == name).then(|| OsString::from_vec(value.to_vec())))
    };
    for name in [
        "WARDEN_MODE",
        "WARDEN_STATE_DIR",
        "WARDEN_CONTROL_SOCKET",
        "WARDEN_DATABASE_UID",
    ] {
        assert_eq!(invalid(only(name, b"/run/\xff")), name);
        assert_eq!(only(name, "/run/é".as_bytes()), Ok(()), "{name}");
    }
    // How any other setting is read does not change.
    assert_eq!(only("WARDEN_PUBLIC_URL", b"\xff"), Ok(()));
}

#[test]
fn hosted_settings_are_never_read_in_the_mode() {
    assert_eq!(
        invalid(hosted(&[("WARDEN_MODE", "standalone")])),
        "WARDEN_MODE"
    );
}

/// A release says that it does not have the mode, and never runs as the hosted service instead.
#[test]
fn a_release_refuses_to_be_asked_for_the_mode() {
    let asked = |value: &str, offered| mode_if(offered, &|_| Some(value.to_owned()));
    let refused = asked("standalone", Err(NotOffered)).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("this version does not have the standalone mode yet"),
        "{refused}"
    );
    assert_eq!(asked("standalone", Ok(())).unwrap(), Mode::Standalone);
    assert_eq!(asked("", Err(NotOffered)).unwrap(), Mode::Hosted);
}

/// The names of the mode are known, so none gets the warning of a misspelled one.
#[test]
fn the_names_of_the_mode_are_known() {
    let names = [
        "WARDEN_MODE",
        "WARDEN_STATE_DIR",
        "WARDEN_CONTROL_SOCKET",
        "WARDEN_DATABASE_UID",
    ];
    assert_eq!(unknown_settings(names.into_iter().map(Into::into)), []);
}
