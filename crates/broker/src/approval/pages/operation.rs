//! Read-only review data, separate from agent grants and automatic rules.
use crate::operation::Status;
use maud::{Html, html};
use warden_broker_proto::{
    AgentName, Goal,
    operation::{Operation, Provider},
};

pub(in crate::approval) struct View<'a> {
    pub deployment_log: Option<&'a warden_broker_proto::launch::Log>,
    pub agent: &'a AgentName,
    pub goal: &'a Goal,
    pub origin: &'a str,
    pub op: &'a Operation,
    pub effects: &'a str,
    pub disclosure: &'a str,
    pub line: &'a str,
    pub details: &'a str,
}

pub(in crate::approval) fn render(view: &View<'_>, status: Status, now: i64) -> Html {
    let scope = view.op.scope();
    let Provider::Nomad { region, namespace } = &scope.provider;
    let pending = status == Status::Pending;
    let remaining = (scope.dispatch_before - now).max(0);
    let content = html! {
        main.split #approval data-operation="once" data-target=(view.op.digest()) {
            div.col {
                span.expiry {
                    @match status {
                        Status::Pending => {
                            "Request "
                            span #countdown data-remaining=(remaining) { "expires in " (remaining) " seconds" }
                        }
                        Status::Approved => { "Approved once" }
                        Status::Expired => { "Expired" }
                        Status::Cancelled => { "Cancelled" }
                        Status::Denied => { "Denied" }
                        Status::Revoked => { "Revoked" }
                        Status::Completed if scope.deployment.is_some() && remaining>0 => { "Plan complete. Deployment window open." }
                        Status::Completed => { "Completed" }
                        Status::Uncertain => { "Sent or in progress. Outcome unknown." }
                    }
                }
                @if let Some(log) = view.deployment_log {
                    div.field.tight {
                        strong { "Logs may contain secrets. " }
                        div {
                            "One " bdi { (log.stream) } " log for task " bdi { (log.task) }
                            ", up to 1 MiB. Only the first allocation in a returned evaluation list is eligible. It may lack this task."
                        }
                    }
                }
                h1 {
                    @if pending {"Allow "} @else {"Request from "}
                    em { bdi { (view.agent) } }
                    @if pending {" to use "} @else {" for "}
                    em { bdi { (scope.target) } }
                    @if pending && scope.deployment.is_some() {" for one deployment?"}
                    @else if pending {" once?"}
                }
                div.field.tight {
                    code { bdi { (view.line) } }
                    div { (view.effects) }
                    div.detail { "Returns " (view.disclosure) }
                }
                div.field.reason {
                    span { "Reason from " bdi { (view.agent) } }
                    bdi.said { (view.goal) }
                }
            }
            div.col {
                div.field {
                    code { (view.origin) }
                    div.detail { "Region " bdi { (region) } " · "
                        @if namespace == "*" { "All namespaces" } @else { "Namespace " bdi { (namespace) } }
                    }
                    div.detail { "Repo " code { (scope.repository) } }
                }
                details.disclosure {
                    summary { "Request and identity" }
                    div.field {
                        span { "Headers and body (escaped bytes)" }
                        code.request-bytes { bdi { (view.details) } }
                        span { "Project" } code { (scope.project) }
                        span { "Session" } code { (scope.session) }
                        span { "Generation" } code { (scope.generation) }
                        span { "Operation digest" } code { (view.op.digest()) }
                    }
                }
                div.actions {
                    @if pending {
                        input #grant-window type="hidden" value="once";
                        div.btns {
                            button.btn.deny #deny type="button" {"Deny"}
                            button.btn.approve #approve type="button" aria-label="Approve once with passkey" {"Approve once"}
                        }
                    } @else if matches!(status, Status::Uncertain | Status::Approved) || (status==Status::Completed && scope.deployment.is_some() && remaining>0) {
                        p {"Revoking stops further access. Changes already sent can still take effect."}
                        button.btn.deny #stop-operation type="button" {"Revoke"}
                    }
                    p.result #result role="status" {}
                }
            }
        }
    };
    super::layout("Review operation", None, true, &content)
}
