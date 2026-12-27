//! The passkey enrollment page.

use maud::{Html, html};

use super::{Nav, icon, key_icon, layout};

/// The passkey enrollment form.
#[must_use]
pub fn enroll() -> Html {
    let content = html! {
        main.enroll {
            h1 { "Enroll a passkey" }
            p.lead {
                "Enter the enrollment code from your terminal. On a server, "
                code { "warden-server enroll" } " prints one."
            }
            section.card {
                div.field {
                    label.label for="code" { "Enrollment code" }
                    input.input #code type="text" autocomplete="one-time-code"
                        autocapitalize="characters" spellcheck="false" maxlength="32";
                }
                div.field {
                    label.label for="label" { "Name for this passkey" }
                    input.input #label type="text" autocomplete="off" maxlength="64"
                        placeholder="My phone";
                }
                button.btn.approve #enroll type="button" { (icon(20, "2.2", &key_icon())) " Create passkey" }
            }
            p.result #result role="status" {}
        }
    };
    layout("Enroll a passkey", Some(Nav::Enroll), true, &content)
}
