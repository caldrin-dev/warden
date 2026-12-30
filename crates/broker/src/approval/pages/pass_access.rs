//! The card on the Access page of an approval that covers the next same call of a session, and what
//! ends it.

use maud::{Html, html};

use super::operation_access::end;
use super::{app_call, fingerprint_forms};
use crate::launcher::words::{END_PASS, ENDING_PASS, PASS_COVERS_NOTHING, extent, kept, pass_lets};
use crate::requests::OpenPass;

/// What `pass` is good for, in the words that the page and its refresh share.
pub(in crate::approval) fn pass_words(pass: &OpenPass) -> String {
    if pass.stands {
        pass_lets(&pass.access)
    } else {
        PASS_COVERS_NOTHING.to_owned()
    }
}

/// The card of `pass`. What ends it asks first, as what removes a rule does.
pub(super) fn card(pass: &OpenPass, now: i64) -> Html {
    let (id, access) = (&pass.request, &pass.access);
    let (who, named, asks) = (
        format!("agent-{id}"),
        format!("request-{id}"),
        format!("end-{id}"),
    );
    html! {
        section.card.grant {
            div.meta {
                span.chip { (extent(access)) }
                (end(pass.ends_at, now))
            }
            div.field.tight {
                span.who #(who) { bdi { (pass.agent) } " → " bdi { (access.repository) } }
                (app_call::warning(access, None))
                (app_call::access(access))
                (app_call::session(&pass.goal))
            }
            div.live-area data-request=(id) data-kind="pass" { p.detail { (pass_words(pass)) } }
            div.grant-actions {
                details.disclosure {
                    summary { "Details" }
                    (kept(access))
                    div { "Fingerprint " (fingerprint_forms(&pass.fingerprint)) }
                    span #(named) { "Request " code { (id) } }
                }
                button.btn.deny type="button" data-remove-rule=(id)
                    aria-describedby=(format!("{who} {named}")) { "End approval" }
            }
            dialog.rule-confirm data-rule=(id) aria-labelledby=(asks) {
                h2 #(asks) { (END_PASS) }
                (app_call::access(access))
                p { (ENDING_PASS) }
                button.btn.deny type="button" data-stop-rule=(format!("/requests/{id}/revoke")) { "End approval" }
                form method="dialog" { button.btn.ghost { "Cancel" } }
                p.result role="status" {}
            }
        }
    }
}
