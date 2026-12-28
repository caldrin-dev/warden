//! The list of approver devices, which leads from Access: typing the code of a new one, what each
//! is, and what removes it. The page never shows a code, so that none is confirmed without
//! reading it on the phone.

use maud::{Html, html};

use super::server_clock::{self, timestamp};
use super::{Nav, icon, key_icon, layout};
use crate::approver::DeviceInfo;
use crate::requests::is_unusable;

/// The page at `now`. `receipt` is the fingerprint of the broker's receipt key, without which
/// approver devices are off.
pub(in crate::approval) fn page(devices: &[DeviceInfo], receipt: Option<&str>, now: i64) -> Html {
    let content = html! {
        main.wide {
            h1 { "Approver devices" }
            (server_clock::warning(now, "You can still remove phones."))
            a.text-link href="/grants" { "Back to Access" }
            @if receipt.is_none() {
                p.detail {
                    "Approver devices are off. To turn them on, set "
                    code { "WARDEN_RECEIPT_KEY_FILE" } " on the server."
                }
            } @else if !is_unusable(now) { (enrollment()) }
            @if devices.is_empty() {
                p.detail { "No phone is enrolled." }
            }
            @for device in devices { (card(device, receipt)) }
            p.result #result role="status" {}
        }
    };
    layout("Approver devices", Some(Nav::Grants), true, &content)
}

/// The field for the code, and the dialog that asks for the passkey once the code is known.
fn enrollment() -> Html {
    html! {
        section.card.rule-card #enroll-device {
            h2 { "Enroll a phone" }
            p { "Start in the app on your phone. Then type the code that the phone shows." }
            div.field {
                label.label for="device-code" { "Code on the phone" }
                input.input #device-code type="text" autocomplete="off"
                    autocapitalize="characters" spellcheck="false" maxlength="16";
            }
            div.btns { button.btn.approve #find-device type="button" { "Continue" } }
            p.result #enroll-result role="status" {}
            dialog.rule-confirm #confirm-device aria-labelledby="confirm-device-title" {
                h2 #confirm-device-title { "Enroll this phone as an approver device?" }
                p { "The app " strong { bdi #device-app {} } " calls it " strong { bdi #device-label {} } "." }
                p { "The code matched, so no app changed the phone's key on the way." }
                p {
                    "Confirming on the same phone catches a wrong or malicious app, not a phone \
                     whose system is compromised. If it may be, do not enroll it."
                }
                button.btn.approve #enroll-with-passkey type="button" {
                    (icon(20, "2.2", &key_icon())) " Enroll with passkey"
                }
                form method="dialog" { button.btn.ghost { "Cancel" } }
                p.result role="status" {}
            }
        }
    }
}

fn card(device: &DeviceInfo, receipt: Option<&str>) -> Html {
    let title = format!("remove-{}", device.id);
    html! {
        section.card.rule-card {
            @if device.removed_at.is_some() { span.chip { "Removed" } }
            h2 { bdi { (device.label) } }
            p.detail { "The app " bdi { (device.app) } " calls it that." }
            p.detail { "Key " code { (device.key_sha256) } }
            p { "Enrolled " (timestamp(device.created_at)) }
            @if let Some(removed_at) = device.removed_at {
                p.detail {
                    "Removed " (timestamp(removed_at)) ". warden never trusts this key again."
                }
            } @else {
                @if receipt.is_some_and(|receipt| receipt != device.receipt_key) {
                    p {
                        strong { "It cannot approve." }
                        " warden's receipt key changed since, so warden accepts nothing that this \
                         phone signs. Remove it, then enroll the phone again."
                    }
                }
                div.btns {
                    button.btn.deny type="button" data-remove-rule=(device.id) { "Remove phone" }
                }
                dialog.rule-confirm data-rule=(device.id) aria-labelledby=(title) {
                    h2 id=(title) { "Remove " bdi { (device.label) } "?" }
                    p {
                        "warden will no longer accept anything this phone signs, and never trusts \
                         this key again. To come back, the phone needs a new key and your passkey."
                    }
                    button.btn.deny type="button"
                        data-stop-rule=(format!("/devices/{}/remove", device.id)) { "Remove phone" }
                    form method="dialog" { button.btn.ghost { "Cancel" } }
                    p.result role="status" {}
                }
            }
        }
    }
}
