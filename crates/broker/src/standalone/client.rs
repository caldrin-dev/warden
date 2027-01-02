//! `warden-server standalone status`: asks the service on its control socket what it reports. It
//! reads the answer as JSON, as any front end does, so it also works on one of another version.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Error, Result, anyhow, bail, ensure};
use reqwest::redirect::Policy;
use serde_json::Value;
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::{is_hidden_char, output};

use super::socket::check_path;
use crate::limit::Limit;

/// How long the service may take to answer, in milliseconds.
static ANSWER_MS: Limit = Limit::new(3000);

/// Largest answer read. The service's is less than a tenth of it.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// Prints the status of the service on `socket`: for people, or the JSON of its answer. Gives the
/// code to exit with: 0 if the service runs and its audit log takes entries, and otherwise 1.
///
/// # Errors
/// Nothing answers there, or not as warden does. Or the status cannot be written.
pub async fn status(socket: &Path, json: bool) -> Result<u8> {
    if let Err(why) = check_path(socket) {
        bail!("WARDEN_CONTROL_SOCKET {why}");
    }
    let answer = ask(socket).await?;
    let status: Value = serde_json::from_str(&answer).map_err(|_| {
        anyhow!("what answers on the control socket is not warden: it sent no JSON")
    })?;
    let text = if json {
        escape(&answer)
    } else {
        describe(&status)
    };
    output::result(format_args!("{}", text.trim_end())).context("writing the status")?;
    Ok(u8::from(!is_ready(&status)))
}

/// The body of the service's answer.
async fn ask(socket: &Path) -> Result<String> {
    let client = reqwest::Client::builder()
        .unix_socket(socket)
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_millis(ANSWER_MS.get()))
        .build()
        .context("building the HTTP client")?;
    // The client connects to the socket whatever the host is. This is the usual one for a Unix
    // socket, and it is true: without the socket the request would still stay on this computer.
    let mut answer = client
        .get("http://localhost/v1/status")
        .send()
        .await
        .map_err(silent)?;
    ensure!(
        answer.status().is_success(),
        "warden does not give its status: it answers with {}",
        answer.status().as_u16()
    );
    let mut body = Vec::new();
    while let Some(chunk) = answer.chunk().await.map_err(silent)? {
        body.extend_from_slice(&chunk);
        ensure!(
            body.len() <= MAX_ANSWER_BYTES,
            "what answers on the control socket is not warden: it sent too much"
        );
    }
    String::from_utf8(body)
        .map_err(|_| anyhow!("what answers on the control socket is not warden: it sent no text"))
}

/// What to say after `error`. Its URL is left out, as it says nothing of the socket.
fn silent(error: reqwest::Error) -> Error {
    let says = if error.is_timeout() {
        "warden did not answer on its control socket in time. It may be busy: ask again, and if \
         that does not help, look at the service's log"
    } else {
        "warden does not answer on its control socket. Either it does not run, or this user may \
         not use the socket"
    };
    Error::new(error.without_url()).context(says)
}

fn is_ready(status: &Value) -> bool {
    status["service"]["state"] == "running" && status["audit_log_takes_entries"] == true
}

/// `json` with each character that could act on a terminal written as JSON writes it, so that it
/// is still the same JSON. Outside of a text it has none but those that end a line or indent it.
fn escape(json: &str) -> String {
    let mut escaped = String::with_capacity(json.len());
    for c in json.chars() {
        if matches!(c, '\n' | '\r' | '\t') || !is_hidden_char(c) {
            escaped.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(escaped, "\\u{unit:04x}");
            }
        }
    }
    escaped
}

/// `status` in words. A code that this version does not know is shown as it is.
fn describe(status: &Value) -> String {
    let text = |value: &Value| sanitize(value.as_str().unwrap_or("unknown"));
    let service = &status["service"];
    let mut said = format!(
        "warden {}: {}",
        text(&status["version"]),
        text(&service["state"])
    );
    if service["reason"].is_string() {
        let _ = write!(
            said,
            " ({})\n{}",
            text(&service["reason"]),
            text(&service["says"])
        );
    }
    if service["state"] != "running" {
        return said;
    }
    said.push_str(if status["audit_log_takes_entries"] == true {
        "\naudit log: takes entries"
    } else {
        "\naudit log: takes no entries, so warden gives no access. The service's log says why"
    });
    let setup = &status["setup"];
    if !setup.is_object() {
        said.push_str("\nsetup: not known, as it cannot be read now");
        return said;
    }
    let _ = write!(said, "\nsetup: {}", text(&setup["state"]));
    let next = &setup["next"];
    if next.is_object() {
        let (step, needs) = (text(&next["step"]), text(&next["needs"]));
        let _ = write!(said, "\nnext: {step}");
        if let Some(what) = step_in_words(&step) {
            let _ = write!(said, ", {what}");
        }
        let _ = write!(
            said,
            ". It needs {}",
            needs_in_words(&needs).unwrap_or(&needs)
        );
    }
    said
}

fn step_in_words(step: &str) -> Option<&'static str> {
    Some(match step {
        "link_phone" => "to link the first phone",
        "recover_or_start_over" => {
            "as no phone is linked any more: recover warden, or start it over, which forgets \
             everything but the audit log"
        }
        "link_secret_store" => "to link the store of your secrets",
        "add_agent" => "to add an agent",
        "first_request" => "to approve the first request of an agent",
        _ => return None,
    })
}

fn needs_in_words(needs: &str) -> Option<&'static str> {
    Some(match needs {
        "administrator" => "the administrator of this computer",
        "recovery_key_or_administrator" => {
            "the recovery key, or the administrator of this computer to start over"
        }
        "phone" => "a linked phone",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use serde_json::{Value, json};

    use super::{ANSWER_MS, ask, describe, escape, is_ready};

    /// It runs, and this user may use the socket.
    #[tokio::test]
    async fn a_service_that_does_not_answer_in_time_is_not_said_to_be_away() {
        let _soon = ANSWER_MS.lower(50);
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("control.sock");
        let _never_answers = UnixListener::bind(&socket).unwrap();
        let error = ask(&socket).await.unwrap_err();
        let said = format!("{error:#}");
        assert!(said.contains("did not answer"), "{said}");
        assert!(said.contains("in time"), "{said}");
        for untrue in ["does not run", "may not use", "http"] {
            assert!(!said.contains(untrue), "{untrue}: {said}");
        }
    }

    #[test]
    fn what_could_act_on_a_terminal_is_escaped_and_the_json_stays_the_same() {
        let plain = "{\n\t\"says\": \"why? \u{e9}\"\r\n}";
        assert_eq!(escape(plain), plain);
        let acting = "{\"says\":\"\u{9b}2J \u{202e} \u{7f} \u{e0001}\"}";
        let escaped = escape(acting);
        assert_eq!(escaped, r#"{"says":"\u009b2J \u202e \u007f \udb40\udc01"}"#);
        let [before, after] =
            [acting, &escaped].map(|text| serde_json::from_str::<Value>(text).unwrap());
        assert_eq!(before, after);
    }

    #[test]
    fn only_a_service_that_says_all_of_it_is_ready() {
        let ready = json!({"service": {"state": "running"}, "audit_log_takes_entries": true});
        assert!(is_ready(&ready));
        for other in [
            json!({}),
            json!([]),
            json!({"service": {"state": "running"}}),
            json!({"service": {"state": "running"}, "audit_log_takes_entries": "true"}),
            json!({"service": "running", "audit_log_takes_entries": true}),
            json!({"service": {"state": "waiting"}, "audit_log_takes_entries": true}),
        ] {
            assert!(!is_ready(&other), "{other}");
            // Nor does it panic for what another program sends.
            describe(&other);
        }
    }

    #[test]
    fn a_code_of_a_later_version_is_shown_as_it_is() {
        let said = describe(&json!({
            "service": {"state": "running"},
            "setup": {"state": "later", "next": {"step": "new_step", "needs": "new_thing"}},
        }));
        assert!(
            said.contains("setup: later\nnext: new_step. It needs new_thing"),
            "{said}"
        );
    }
}
