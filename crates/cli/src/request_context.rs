//! What `warden request` can say about where a request comes from: the session's
//! label and a link. Both are the agent's claim, for the owner to read.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::Args;
use warden_broker_proto::{
    AgentName, CreateRequest, Fingerprint, SessionLabel, SessionLink, check_dir, check_origin,
    fingerprint,
};

/// Sets the label for every request made from this environment. An empty value
/// counts as unset, so a setup can export whatever it has.
pub const SESSION_ENV: &str = "WARDEN_SESSION";

/// The options, as given on the command line.
#[derive(Debug, Clone, Default, Args)]
pub struct RequestContext {
    /// This session's name, shown to the owner as stated by the agent, not as
    /// verified: one line, at most 64 characters. Default: `WARDEN_SESSION`.
    #[arg(long, value_name = "LABEL")]
    pub session: Option<SessionLabel>,
    /// A page about this work, shown to the owner as stated by the agent:
    /// https, no query or fragment, to a host the broker's owner has listed. Any
    /// other host refuses the request.
    // Parsed afterwards, not by clap, whose error would quote the value, which
    // could hold a credential.
    #[arg(long, value_name = "URL")]
    pub link: Option<String>,
}

impl RequestContext {
    /// The label and link to send, the label from `env` (the value of
    /// [`SESSION_ENV`]) if the option did not give one.
    ///
    /// # Errors
    /// What is wrong with them, without quoting the value.
    pub fn resolve(
        self,
        env: Option<OsString>,
    ) -> Result<(Option<SessionLabel>, Option<SessionLink>), String> {
        let session = match self.session {
            Some(session) => Some(session),
            None => session_from_env(env)?,
        };
        let link = self
            .link
            .map(|link| SessionLink::try_from(link).map_err(|e| format!("--link: {e}")))
            .transpose()?;
        Ok((session, link))
    }
}

fn session_from_env(env: Option<OsString>) -> Result<Option<SessionLabel>, String> {
    let Some(value) = env else {
        return Ok(None);
    };
    let value = value
        .into_string()
        .map_err(|_| format!("{SESSION_ENV}: not valid UTF-8"))?;
    if value.trim().is_empty() {
        return Ok(None);
    }
    SessionLabel::try_from(value)
        .map(Some)
        .map_err(|e| format!("{SESSION_ENV}: {e}"))
}

/// How the request a broker answered with compares to the one this CLI made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answered {
    /// The same request.
    Same,
    /// The same request without its label and link: the owner sees it so.
    WithoutContext,
    /// Another request.
    Other,
}

/// Sets the origin every request from this environment states. Default: the
/// Claude Code session (`claude:$CLAUDE_CODE_SESSION_ID`), else the Codex thread
/// (`codex:$CODEX_THREAD_ID`).
pub const ORIGIN_ENV: &str = "WARDEN_ORIGIN";

/// The origin to state, from `var` (an environment lookup): [`ORIGIN_ENV`] when
/// set and not empty, else the agent session the CLI runs in, if any.
///
/// # Errors
/// An [`ORIGIN_ENV`] that is not a valid origin, without quoting it. A session
/// ID that would make an invalid origin is left out instead: the agent did not
/// choose it.
pub fn origin(var: impl Fn(&str) -> Option<OsString>) -> Result<Option<String>, String> {
    let set = |name: &str| {
        var(name)
            .and_then(|v| v.into_string().ok())
            .filter(|v| !v.trim().is_empty())
    };
    if let Some(value) = var(ORIGIN_ENV).filter(|v| !v.is_empty()) {
        let value = value
            .into_string()
            .map_err(|_| format!("{ORIGIN_ENV}: not valid UTF-8"))?;
        check_origin(&value).map_err(|e| format!("{ORIGIN_ENV}: {e}"))?;
        return Ok(Some(value));
    }
    let derived = [
        ("claude", "CLAUDE_CODE_SESSION_ID"),
        ("codex", "CODEX_THREAD_ID"),
    ]
    .into_iter()
    .find_map(|(tool, name)| set(name).map(|id| format!("{tool}:{id}")));
    Ok(derived.filter(|o| check_origin(o).is_ok()))
}

/// The directory to state: `cwd` when it is a valid one, else none.
#[must_use]
pub fn dir(cwd: Option<PathBuf>) -> Option<String> {
    cwd.and_then(|p| p.into_os_string().into_string().ok())
        .filter(|d| check_dir(d).is_ok())
}

/// Compare `answered`, the fingerprint a broker answered with, to `req`. A broker
/// that does not know labels and links hashes the request without them; one that
/// does not know origins and directories hashes it without those, which only a
/// delegate approver reads, so the request is still the same.
#[must_use]
pub fn compare(answered: &Fingerprint, agent: &AgentName, req: &CreateRequest) -> Answered {
    let unclaimed = CreateRequest {
        origin: None,
        dir: None,
        ..req.clone()
    };
    if *answered == fingerprint(agent, req) || *answered == fingerprint(agent, &unclaimed) {
        return Answered::Same;
    }
    let bare = CreateRequest {
        session: None,
        link: None,
        ..unclaimed
    };
    if *answered == fingerprint(agent, &bare) {
        Answered::WithoutContext
    } else {
        Answered::Other
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;

    use warden_broker_proto::{Access, AgentName, CreateRequest, Goal, Window, fingerprint};

    use super::{Answered, RequestContext, compare};

    fn context(session: Option<&str>, link: Option<&str>) -> RequestContext {
        RequestContext {
            session: session.map(|s| s.parse().unwrap()),
            link: link.map(ToOwned::to_owned),
        }
    }

    fn env(value: &str) -> OsString {
        OsString::from(value)
    }

    #[test]
    fn the_option_wins_over_the_environment() {
        let (session, _) = context(Some("flag"), None)
            .resolve(Some(env("from-env")))
            .unwrap();
        assert_eq!(session.unwrap().as_str(), "flag");
    }

    #[test]
    fn the_environment_fills_in_and_blank_counts_as_unset() {
        let (session, link) = context(None, None)
            .resolve(Some(env(" from-env ")))
            .unwrap();
        assert_eq!(session.unwrap().as_str(), "from-env");
        assert!(link.is_none());
        for blank in [None, Some(env("")), Some(env("   "))] {
            let (session, _) = context(None, None).resolve(blank).unwrap();
            assert!(session.is_none());
        }
    }

    #[test]
    fn a_bad_environment_value_is_refused_by_name() {
        let long = "x".repeat(65);
        for bad in [env(&long), env("a\nb"), env("a\u{202E}b")] {
            let message = context(None, None).resolve(Some(bad)).unwrap_err();
            assert!(message.starts_with("WARDEN_SESSION: "), "{message}");
        }
        let not_utf8 = OsString::from_vec(vec![0xff]);
        assert!(context(None, None).resolve(Some(not_utf8)).is_err());
        // The option's value makes the variable's irrelevant.
        assert!(
            context(Some("flag"), None)
                .resolve(Some(env(&long)))
                .is_ok()
        );
    }

    #[test]
    fn a_bad_link_is_refused_without_quoting_it() {
        for bad in [
            "http://example.com/hunter2",
            "https://user:hunter2@example.com/",
            "https://example.com/?hunter2",
        ] {
            let message = context(None, Some(bad)).resolve(None).unwrap_err();
            assert!(message.starts_with("--link: "), "{message}");
            assert!(!message.contains("hunter2"), "{message}");
        }
    }

    #[test]
    fn an_answer_is_this_request_this_request_without_context_or_another() {
        let agent: AgentName = "bot".parse().unwrap();
        let bare = CreateRequest {
            goal: "read the repos".parse::<Goal>().unwrap(),
            access: Access::Api {
                secret: "github".parse().unwrap(),
                methods: None,
                path_prefix: None,
            },
            window: Window::M15,
            session: None,
            link: None,
            origin: None,
            dir: None,
        };
        let labelled = CreateRequest {
            session: Some("one".parse().unwrap()),
            ..bare.clone()
        };
        let other_session = CreateRequest {
            session: Some("two".parse().unwrap()),
            ..bare.clone()
        };
        let other_goal = CreateRequest {
            goal: "something else".parse().unwrap(),
            ..bare.clone()
        };
        let of = |req: &CreateRequest| fingerprint(&agent, req);
        assert_eq!(compare(&of(&labelled), &agent, &labelled), Answered::Same);
        assert_eq!(compare(&of(&bare), &agent, &bare), Answered::Same);
        assert_eq!(
            compare(&of(&bare), &agent, &labelled),
            Answered::WithoutContext
        );
        assert_eq!(
            compare(&of(&other_session), &agent, &labelled),
            Answered::Other
        );
        assert_eq!(
            compare(&of(&other_goal), &agent, &labelled),
            Answered::Other
        );
        assert_eq!(compare(&of(&other_goal), &agent, &bare), Answered::Other);
        // A plain request does not take a labelled one for its own.
        assert_eq!(compare(&of(&labelled), &agent, &bare), Answered::Other);
        // A broker that does not know origins and directories answers the same
        // request; one that knows neither those nor labels answers it without context.
        let claimed = CreateRequest {
            origin: Some("claude:abc".to_owned()),
            dir: Some("/work/repo".to_owned()),
            ..labelled.clone()
        };
        assert_eq!(compare(&of(&claimed), &agent, &claimed), Answered::Same);
        assert_eq!(compare(&of(&labelled), &agent, &claimed), Answered::Same);
        assert_eq!(
            compare(&of(&bare), &agent, &claimed),
            Answered::WithoutContext
        );
    }

    /// The origin stated in an environment holding just `pairs`.
    fn origin_in(pairs: &[(&str, &str)]) -> Result<Option<String>, String> {
        super::origin(|name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| OsString::from(v))
        })
    }

    #[test]
    fn the_origin_comes_from_the_first_variable_set() {
        let all = [
            ("WARDEN_ORIGIN", "ci:job-1"),
            ("CLAUDE_CODE_SESSION_ID", "c-1"),
            ("CODEX_THREAD_ID", "x-1"),
        ];
        let first = |pairs| origin_in(pairs).unwrap().unwrap();
        assert_eq!(first(&all), "ci:job-1");
        assert_eq!(first(&all[1..]), "claude:c-1");
        assert_eq!(first(&all[2..]), "codex:x-1");
        assert_eq!(origin_in(&[]).unwrap(), None);
        // A blank value counts as unset.
        assert_eq!(
            first(&[("WARDEN_ORIGIN", ""), ("CODEX_THREAD_ID", "x-1")]),
            "codex:x-1"
        );
    }

    #[test]
    fn a_bad_origin_is_refused_or_left_out() {
        let message = origin_in(&[("WARDEN_ORIGIN", "has space")]).unwrap_err();
        assert!(message.starts_with("WARDEN_ORIGIN: "), "{message}");
        assert!(!message.contains("has space"), "{message}");
        // A session ID the agent did not choose is left out, not refused.
        assert_eq!(
            origin_in(&[("CLAUDE_CODE_SESSION_ID", "a b")]).unwrap(),
            None
        );
    }

    #[test]
    fn the_directory_is_stated_only_when_valid() {
        use std::path::PathBuf;
        assert_eq!(
            super::dir(Some(PathBuf::from("/work/repo"))).as_deref(),
            Some("/work/repo")
        );
        assert_eq!(super::dir(Some(PathBuf::from("/a\nb"))), None);
        assert_eq!(super::dir(None), None);
    }

    #[test]
    fn a_good_link_is_normalized() {
        let (_, link) = context(None, Some("https://Git.Example.com"))
            .resolve(None)
            .unwrap();
        assert_eq!(link.unwrap().as_str(), "https://git.example.com/");
    }
}
