//! Review a single request or explicitly save a bounded decision.
use crate::operation::Status;
use maud::{Html, html};
use warden_broker_proto::{
    AgentName, Goal,
    operation::{Operation, Provider},
};

pub(in crate::approval) struct View<'a> {
    pub rule: Option<&'a str>,
    pub open: bool,
    pub deployment_log: Option<&'a warden_broker_proto::launch::Log>,
    pub automatic: Option<bool>,
    pub agent: &'a AgentName,
    pub device_wide: bool,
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
                    @if view.device_wide { "Device-wide · " }
                    @match status {
                        Status::Pending => {
                            "Request "
                            span #countdown data-remaining=(remaining) { "expires in " (remaining) " seconds" }
                        }
                        Status::Approved if view.rule.is_some() => { "Approved with a saved rule" }
                        Status::Approved => { "Approved once" }
                        Status::Expired => { "Expired" }
                        Status::Cancelled => { "Cancelled" }
                        Status::Denied => { "Denied" }
                        Status::Revoked => { "Revoked" }
                        Status::Completed if scope.deployment.is_some() => { "Plan complete. "
                            @if view.open && remaining>0 {"Deployment window open."} @else {"Deployment window closed."}
                        }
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
                (caller(view))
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
                @if let Some(rule)=view.rule {
                    div.field {
                        strong {"A saved rule covers this request."}
                        p {"Revoking this operation leaves the rule in place for future matches."}
                        a.text-link href=(format!("/grants#proxy-{rule}")) {"Review or remove the rule in Access"}
                    }
                }
                @if pending { (automatic(view)) }
                div.actions {
                    @if pending {
                        input #grant-window type="hidden" value="once";
                        div.btns {
                            button.btn.deny #deny type="button" {"Deny"}
                            button.btn.approve #approve type="button" aria-label="Approve once with passkey" {"Approve once"}
                        }
                    } @else if view.open && (matches!(status, Status::Uncertain | Status::Approved) || (status==Status::Completed && scope.deployment.is_some() && remaining>0)) {
                        p {"Changes already sent can still take effect."}
                        button.btn.deny #stop-operation type="button" {"Revoke this operation"}
                    }
                    p.result #result role="status" {}
                }
            }
        }
    };
    super::layout("Review operation", None, true, &content)
}

fn caller(view: &View<'_>) -> Html {
    html! {
        @if view.device_wide {
            div.field.tight {
                strong { "Any process on this device can request access and use matching saved rules." }
                div.detail { "The caller supplies the project and repository labels." }
            }
        }
        div.field.reason {
            span { "Reason from " bdi { (view.agent) } }
            bdi.said { (view.goal) }
        }
    }
}

fn automatic(view: &View<'_>) -> Html {
    let scope = view.op.scope();
    html! {
        @if let Some(variable) = view.automatic {
            details.disclosure {
                summary { "Approve automatically next time" }
                div.field {
                    p {
                        "Approve now and repeat the same Nomad request, effects and output across sessions for this "
                        @if view.device_wide { "whole device" } @else { "agent key" }
                        ", project, repository and target. Future reasons may differ."
                    }
                    div.rule-form {
                        label { "For " select #rule-duration {
                            option value="900" {"15 minutes"}
                            option value="3600" {"1 hour"}
                            option value="86400" {"24 hours"}
                        }}
                        label { "Additional uses " select #rule-uses {
                            @for count in [1,5,20,100] {option value=(count) {(count)}}
                        }}
                    }
                    @if variable {
                        label { input type="checkbox" #rule-advance;
                            @if scope.deployment.is_some() {
                                " Allow a different positive modify index verified by each new plan. This can overwrite later changes with this exact job."
                            } @else {
                                " Allow other polling indexes and waits of 1–300 seconds."
                            }
                        }
                    }
                    p.detail { "Review or revoke the rule in Access. Each attempt counts, even if it fails." }
                    button.btn.approve #save-proxy-rule type="button" {"Approve and save rule"}
                }
            }
        }
    }
}

pub(in crate::approval) fn saved(rows: &[crate::operation::rules::Listing], now: i64) -> Html {
    html! {
        @for (id,label,ends,uses) in rows {
            section.card.rule-card id=(format!("proxy-{id}")) data-proxy-rule=(id) {
                h2 {"Automatic proxy access"}
                div.field {
                    @for line in label.lines() {
                        p { bdi {(line)} }
                    }
                }
                p data-rule-balance="" {(uses) " additional uses left"
                    @if *ends>now { " · expires in " (ends.saturating_sub(now).saturating_add(59)/60) " minutes" }
                }
                p.detail {"Removal stops unused approvals and remaining deployment steps. Sent changes can still take effect."}
                button.btn.deny type="button" data-stop-rule=(format!("/proxy-rules/{id}/delete")) {"Remove and revoke"}
            }
        }
    }
}
