//! The list of approver devices.

use std::slice;

use maud::Html;

use super::super::devices::page;
use super::release_fixtures::KEY;
use super::trusted_app_page::{LONGEST, UNBREAKABLE};
use super::{NOW, id};
use crate::approver::DeviceInfo;
use crate::requests::{DeviceRule, FAR_FUTURE};

/// The fingerprint of another receipt key than the broker's, [`KEY`].
const OTHER_KEY: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

fn phone(n: u8, label: &str, app: &str) -> DeviceInfo {
    DeviceInfo {
        id: id(n),
        label: label.to_owned(),
        app: app.parse().unwrap(),
        key_sha256: "3f9a".repeat(16),
        receipt_key: KEY.to_owned(),
        created_at: NOW - 86_400,
        removed_at: None,
    }
}

fn removed() -> DeviceInfo {
    DeviceInfo {
        removed_at: Some(NOW - 60),
        ..phone(3, "Old phone", "desk-app")
    }
}

/// One that learned a receipt key that the broker has no more.
fn outdated() -> DeviceInfo {
    DeviceInfo {
        receipt_key: OTHER_KEY.to_owned(),
        ..phone(4, "Test phone", "desk-app")
    }
}

/// What `phone` saved: a rule in the words of `rule_in_words`, one with no end and one that
/// cannot be read.
fn rules(phone: &DeviceInfo) -> [DeviceRule; 3] {
    [
        "build-agent can deploy any version of job demo in namespace default on scheduler, until \
         2027-01-22 08:00:00 UTC",
        "build-agent can restart job demo in namespace default on scheduler, with no end date",
        "build-agent has a rule that cannot be read",
    ]
    .map(|words| saved(phone, words))
}

fn saved(phone: &DeviceInfo, words: &str) -> DeviceRule {
    DeviceRule {
        device: phone.id.clone(),
        words: words.to_owned(),
    }
}

/// A phone with the longest names, and a rule of an agent and a job with the longest names.
fn longest_with_rule() -> Html {
    let phone = phone(8, &"Testphone".repeat(7), UNBREAKABLE);
    let words = format!(
        "{} can deploy any version of job {} in namespace {} on scheduler, with no end date",
        "a".repeat(64),
        "j".repeat(128),
        "n".repeat(64)
    );
    let rule = saved(&phone, &words);
    page(&[phone], &[rule], Some(KEY), NOW)
}

/// The list in each state, for the screenshots.
pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let on = |devices: &[DeviceInfo]| page(devices, &[], Some(KEY), NOW);
    let live = phone(1, "Test phone", "desk-app");
    let longest = "Test phone with the longest label that an app can give to it, 64";
    let unbreakable = "Testphone".repeat(7);
    let left = [removed()];
    vec![
        (
            "devices-rules",
            page(slice::from_ref(&live), &rules(&live), Some(KEY), NOW),
        ),
        (
            "devices-removed-rules",
            page(&left, &rules(&left[0])[..1], Some(KEY), NOW),
        ),
        ("devices-rules-unbreakable", longest_with_rule()),
        ("devices-empty", on(&[])),
        ("devices-off", page(&[], &[], None, NOW)),
        ("devices-live-and-removed", on(&[live.clone(), removed()])),
        ("devices-live", on(&[live])),
        ("devices-removed", on(&[removed()])),
        ("devices-other-receipt-key", on(&[outdated()])),
        ("devices-long", on(&[phone(5, longest, LONGEST)])),
        (
            "devices-unbreakable",
            on(&[phone(6, &unbreakable, UNBREAKABLE)]),
        ),
        (
            "devices-clock-wrong",
            page(&[outdated(), removed()], &[], Some(KEY), FAR_FUTURE),
        ),
    ]
}

#[test]
fn only_a_phone_that_is_not_removed_can_be_removed() {
    let html = page(&[phone(1, "Test phone", "desk-app")], &[], Some(KEY), NOW).into_string();
    let path = format!(r#"data-stop-rule="/devices/{}/remove""#, id(1));
    assert_eq!(html.matches(&path).count(), 1, "{html}");
    assert!(!html.contains("It cannot approve."), "{html}");

    let html = page(&[removed()], &[], Some(KEY), NOW).into_string();
    assert!(!html.contains("data-stop-rule"), "{html}");
    assert!(html.contains("never trusts this key again"), "{html}");
}

/// Removing a phone does not stop what it saved, so the owner is told before and after.
#[test]
fn the_rules_that_a_phone_saved_are_listed_with_the_way_to_stop_them() {
    let phones = [phone(1, "Test phone", "desk-app"), removed()];
    let some = rules(&phones[0]);
    let html = page(&phones, &some, Some(KEY), NOW).into_string();
    let (live, gone) = html.split_once("Old phone").unwrap();
    assert!(live.contains("It saved 3 rules"), "{live}");
    assert!(live.contains("does not stop them."), "{live}");
    assert!(live.contains("The rules that it saved go on."), "{live}");
    for rule in &some {
        assert_eq!(live.matches(&rule.words).count(), 1, "{live}");
    }
    assert_eq!(live.matches(r#"href="/grants#saved""#).count(), 1, "{live}");
    assert!(!gone.contains("saved"), "{gone}");

    let html = page(&phones, &rules(&phones[1])[..1], Some(KEY), NOW).into_string();
    let (live, gone) = html.split_once("Old phone").unwrap();
    assert!(!live.contains("saved"), "{live}");
    assert!(gone.contains("It saved 1 rule that still"), "{gone}");
    assert!(gone.contains("did not stop it."), "{gone}");
    assert!(gone.contains(r#"href="/grants#saved""#), "{gone}");
}

/// A phone can be removed when none can be enrolled.
#[test]
fn a_wrong_clock_or_no_receipt_key_leaves_only_removing() {
    let live = [phone(1, "Test phone", "desk-app")];
    let html = page(&live, &[], Some(KEY), NOW).into_string();
    assert!(html.contains(r#"id="device-code""#), "{html}");
    for (receipt, now, why) in [
        (Some(KEY), FAR_FUTURE, "The server's clock is wrong"),
        (None, NOW, "Approver devices are off."),
    ] {
        let html = page(&live, &[], receipt, now).into_string();
        assert!(!html.contains(r#"id="device-code""#), "{html}");
        assert!(html.contains("data-stop-rule"), "{html}");
        assert!(html.contains(why), "{html}");
    }
}

#[test]
fn a_phone_that_learned_another_receipt_key_is_said_to_be_unable_to_approve() {
    let html = page(&[outdated()], &[], Some(KEY), NOW).into_string();
    assert!(html.contains("It cannot approve."), "{html}");
    let html = page(&[outdated()], &[], Some(OTHER_KEY), NOW).into_string();
    assert!(!html.contains("It cannot approve."), "{html}");
}

/// The script finds a dialog by the value of its button.
#[test]
fn each_button_has_a_dialog_of_its_own_that_names_the_phone() {
    let phones = [
        phone(1, "Test phone", "desk-app"),
        phone(2, "Side phone", "side-app"),
    ];
    let html = page(&phones, &[], Some(KEY), NOW).into_string();
    for phone in &phones {
        let button = format!(r#"data-remove-rule="{}""#, phone.id);
        let dialog = format!(r#"<dialog class="rule-confirm" data-rule="{}""#, phone.id);
        assert_eq!(html.matches(&button).count(), 1, "{html}");
        assert_eq!(html.matches(&dialog).count(), 1, "{html}");
        let asked = format!("Remove <bdi>{}</bdi>?", phone.label);
        assert!(html.contains(&asked), "{html}");
    }
}
