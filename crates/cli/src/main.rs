//! `warden` command-line client: request approval for access, then use it.

mod agent;
mod check;
mod cli;
mod client;
mod commands;
mod config;
mod doctor;
mod exe_path;
#[cfg(test)]
mod fake_git;
mod git_credential;
mod git_settings;
mod git_signing;
mod github_repo;
mod github_token;
mod guidance;
mod hook;
mod http;
mod install;
mod interruption;
#[cfg(any(target_os = "macos", test))]
mod keychain;
#[cfg(target_os = "macos")]
mod launch;
#[cfg(target_os = "macos")]
mod launch_links;
mod list;
mod login;
mod needs;
mod pause;
mod pin;
mod prime;
mod recover;
mod release;
mod request;
mod request_context;
mod revoke;
mod setup_claude;
mod setup_git;
mod setup_github;
mod sign;
mod ssh;
mod ssh_agent;
mod ssh_config;

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, ensure};
use clap::Parser;
use warden_broker_proto::Id;
use warden_broker_proto::doctor::EXIT_NOTHING_FAILED;
use warden_broker_proto::output::{self, Stream, eprintln, print};

use crate::cli::{Cli, Cmd, GithubCmd, HookCmd, ReleaseCmd, RequestKind, SetupWhat};
use crate::client::Client;
use crate::commands::{HttpCall, run_http, run_setup_git, run_ssh, status};
use crate::config::Config;
use crate::login::{KeyLogin, login, login_with_key};
use crate::needs::{Launches, offered};
use crate::request::{SetArgs, cancel, request_app, request_one, request_permission, request_set};

/// Exit code: any other failure.
const EXIT_ERROR: u8 = 1;
/// Exit code: a request was denied.
const EXIT_DENIED: u8 = 2;
/// Exit code: a request expired before a decision.
const EXIT_EXPIRED: u8 = 3;
/// Exit code: the grant was revoked.
const EXIT_REVOKED: u8 = 4;
/// Exit code: `warden ssh` or `warden ssh-config` found no active grant for the
/// target (for `ssh-config --min-remaining`, none that lasts long enough); or no
/// GitHub token grant could be had for git or gh.
const EXIT_NO_GRANT: u8 = 5;
/// Exit code: a request was cancelled (by the agent, from another terminal)
/// while this command waited for it.
const EXIT_CANCELLED: u8 = 6;
/// Exit code: the broker stopped a `warden http` call that was out, and cannot
/// say whether the grant holds. The upstream may have acted on the call.
const EXIT_CALL_STOPPED: u8 = 8;
/// Exit code: `warden http --fail` got an upstream status of 400 or more
/// (curl's code for the same condition).
const EXIT_HTTP_FAIL: u8 = 22;
/// Exit code: the command line did not parse (`EX_USAGE`). Not clap's default
/// of 2, which here means denied: the two call for opposite reactions.
const EXIT_USAGE: u8 = 64;
/// Exit code: interrupted with Ctrl-C (128 plus SIGINT, as shells report it).
const EXIT_INTERRUPTED: u8 = 130;

/// Failure with a specific exit code and message.
#[derive(Debug)]
struct Exit {
    code: u8,
    message: String,
}

impl Exit {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Exit {}

/// Print `message` as a line on stderr.
fn tell(message: &str) {
    eprintln!("{message}");
}

/// Print `report`, which says what was done under `grant`, on stdout.
///
/// # Errors
/// If it cannot be written for another reason than a reader that left. The error
/// has the report, so that an agent does not repeat the work or ask the owner again.
fn tell_done(report: &str, grant: &Id) -> Result<()> {
    output::report(format_args!("{report}"))
        .map_err(|e| anyhow!(guidance::done_but_not_written(report, grant, &e)))
}

fn main() -> ExitCode {
    #[cfg(target_os = "macos")]
    if let Some(status) = launch::early_entry() {
        return status;
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("warden: cannot start: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let code = runtime.block_on(start());
    // Dropping the runtime would wait for a thread that is still blocked, as on a
    // Keychain prompt, a lock or a name lookup, though nothing needs its result.
    runtime.shutdown_background();
    code
}

async fn start() -> ExitCode {
    // Called by git as its signing program, with `ssh-keygen`'s arguments.
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if git_signing::is_program_call(&args) {
        return git_signing::run(&args).await;
    }
    // Called by git as its credential helper for GitHub.
    if git_credential::is_program_call(&args) {
        return git_credential::run(&args).await;
    }
    // Called by a session as the tool that it runs through `warden launch`.
    #[cfg(target_os = "macos")]
    if let Some(tool) = launch_links::tool(std::env::args_os().next().as_deref()) {
        return match launch_links::launch(&tool, args) {
            Ok(launch) => finish(run(launch).await),
            Err(e) => finish(Err(e)),
        };
    }
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => return parse_failure_exit(&e),
    };
    if runs_housekeeping(&cli.command) {
        cleanup_state(unix_now());
    }
    finish(run(cli.command).await)
}

/// The exit code of a command that ended with `result`, whose error is printed.
fn finish(result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::from(output::exit_code(0)),
        Err(e) => {
            let code = e
                .downcast_ref::<Exit>()
                .map_or(EXIT_ERROR, |exit| exit.code);
            eprintln!("warden: {e:#}");
            ExitCode::from(code)
        }
    }
}

/// Prints what the parser has to say and gives the exit code: 0 for the help
/// and version output it reports as errors, and otherwise [`EXIT_USAGE`].
fn parse_failure_exit(e: &clap::Error) -> ExitCode {
    if e.use_stderr() {
        Stream::Stderr.check(e.print());
        ExitCode::from(EXIT_USAGE)
    } else {
        Stream::Stdout.check(e.print());
        ExitCode::from(output::exit_code(0))
    }
}

/// Whether the housekeeping runs before `cmd`. Check, doctor, list and prime change
/// nothing, so not even the housekeeping runs before them, and a hook runs on
/// every shell command, so it has to stay fast.
const fn runs_housekeeping(cmd: &Cmd) -> bool {
    #[cfg(target_os = "macos")]
    if matches!(
        cmd,
        Cmd::Launch(_)
            | Cmd::Request {
                kind: Some(RequestKind::Launch { .. }),
                ..
            }
    ) {
        return false;
    }
    !matches!(
        cmd,
        Cmd::Doctor { .. }
            | Cmd::Check(_)
            | Cmd::List { .. }
            | Cmd::Prime { .. }
            | Cmd::Hook { .. }
    )
}

/// Best-effort housekeeping before every command: stop the agents of ended
/// grants, delete their records and abandoned temporary files. Failures
/// never stop the command; they are reported in one warning.
fn cleanup_state(now: i64) {
    let failures: Vec<String> = [
        agent::cleanup_expired(now),
        // A warning nobody can read does not stop the cleaning.
        http::cleanup_expired(now, &mut Stream::Stderr),
    ]
    .into_iter()
    .filter_map(Result::err)
    .map(|e| format!("{e:#}"))
    .collect();
    if !failures.is_empty() {
        eprintln!("warden: warning: {}", failures.join("; "));
    }
}

async fn run(cmd: Cmd) -> Result<()> {
    match cmd {
        #[cfg(target_os = "macos")]
        Cmd::Launch(options) => launch::run(options, None).await,
        Cmd::Login {
            server,
            agent,
            server_key,
            device: true,
            ..
        } => login::device(server, agent, server_key).await,
        Cmd::Login {
            server,
            agent,
            server_key,
            ssh_key: None,
            ..
        } => login(server, agent, server_key),
        Cmd::Login {
            server,
            agent,
            server_key,
            device: false,
            ssh_key: Some(ssh_key),
            ssh_agent_socket,
            audience,
        } => {
            let login = KeyLogin {
                server,
                agent,
                public_key: ssh_key,
                agent_socket: ssh_agent_socket,
                audience,
                server_key,
            };
            login_with_key(login).await
        }
        Cmd::Request { set, kind } => run_request(set, kind).await,
        Cmd::Check(check) => check::run(check).await,
        Cmd::Setup { what } => run_setup(what).await,
        Cmd::Github { what } => run_github(what).await,
        Cmd::Http {
            secret,
            method,
            url,
            headers,
            data,
            data_file,
            include,
            fail,
        } => {
            let call = HttpCall {
                secret,
                method,
                url,
                headers,
                data,
                data_file,
            };
            run_http(call, include, fail).await
        }
        Cmd::Ssh { target, command } => run_ssh(&target, &command),
        Cmd::SshConfig(request) => ssh_config::run(&request),
        #[cfg(target_os = "macos")]
        Cmd::Doctor { proxy: true, .. } => {
            launch::check().await?;
            print!("local proxy check passed for direct and tunneled sandboxed HTTPS\n");
            Ok(())
        }
        Cmd::Doctor { strict, .. } => {
            let report = doctor::examine(&doctor::Live::default()).await;
            print!("{}", report.render(strict));
            let code = report.exit_code(strict);
            ensure!(
                code == EXIT_NOTHING_FAILED,
                Exit::new(code, "doctor: see the report above")
            );
            Ok(())
        }
        Cmd::Release { what } => run_release(what).await,
        Cmd::List { json, repo } => list::run(json, repo).await,
        // It needs no configuration, and exits 0 whatever happens.
        Cmd::Prime { brief } => {
            prime::run(brief).await;
            Ok(())
        }
        Cmd::Hook { what } => {
            run_hook(what).await;
            Ok(())
        }
        Cmd::Status => status().await,
        Cmd::Revoke {
            grant,
            session,
            other_session,
        } => revoke::revoke(&grant, session, other_session).await,
    }
}

/// `warden setup`: points a program of this machine at warden.
async fn run_setup(what: SetupWhat) -> Result<()> {
    use crate::git_settings::{At, Scope};
    match what {
        SetupWhat::Git { local, undo } => match (local, undo) {
            (true, true) => setup_git::undo(At::here(Scope::Global)),
            (false, true) => setup_git::undo(At::here(Scope::Global)),
            (_, false) => run_setup_git(local).await,
        },
        SetupWhat::Github { local, undo } => match (local, undo) {
            (true, true) => setup_github::settings::undo(At::here(Scope::Local)),
            (false, true) => setup_github::undo(),
            (true, false) => setup_github::local::run(),
            (false, false) => setup_github::run(),
        },
        SetupWhat::Claude { dry_run, github } => setup_claude::run(dry_run, github),
        #[cfg(target_os = "macos")]
        SetupWhat::LaunchLinks { folder } => launch_links::run(&folder),
    }
}

/// `warden github token`: prints a token for the repository the flags or `gh`'s
/// arguments name.
async fn run_github(what: GithubCmd) -> Result<()> {
    match what {
        GithubCmd::ReadToken {
            repo,
            repo_id,
            issues,
        } => github_token::print_read_token(repo, repo_id, issues).await,
        GithubCmd::Token {
            repo,
            permissions,
            fresh,
            gh_args,
            args,
        } => {
            let repository = github_token::repository_for(repo, gh_args, &args)?;
            github_token::print_token(&repository, permissions, fresh).await
        }
    }
}

/// Both hook commands exit 0 whatever happens: a broken hook must not stop the
/// agent.
async fn run_hook(what: HookCmd) {
    match what {
        HookCmd::Check => hook::check::run(),
        HookCmd::SessionStart => hook::session_start::run().await,
    }
}

async fn run_release(what: ReleaseCmd) -> Result<()> {
    match what {
        ReleaseCmd::Tag { repository, tag } => release::run_tag(repository, tag).await,
        ReleaseCmd::SignManifest {
            repository,
            tag,
            file,
        } => release::run_sign_manifest(repository, tag, &file).await,
        ReleaseCmd::Publish { repository, tag } => release::run_publish(repository, tag).await,
    }
}

/// `warden request`: one `kind`, or else the list of `set`. The parser takes no mix of them.
async fn run_request(set: SetArgs, kind: Option<RequestKind>) -> Result<()> {
    let Some(kind) = kind else {
        return request_set(set).await;
    };
    match kind {
        #[cfg(target_os = "macos")]
        RequestKind::Launch { operation, options } => launch::run(options, Some(operation)).await,
        RequestKind::Ssh {
            need,
            goal,
            context,
        } => request_one(need.asked(String::new()), goal, context).await,
        RequestKind::Api {
            need,
            goal,
            context,
        } => request_one(need.asked(), goal, context).await,
        RequestKind::Signing {
            need,
            goal,
            context,
        } => request_one(need.asked(), goal, context).await,
        RequestKind::Github {
            need,
            goal,
            context,
        } => request_one(need.asked()?, goal, context).await,
        RequestKind::Release {
            need,
            goal,
            context,
        } => {
            let asked = need.asked()?;
            if asked.0.asks_ahead() {
                request_permission(asked, goal, context).await
            } else {
                request_one(asked, goal, context).await
            }
        }
        RequestKind::Nomad {
            need,
            goal,
            context,
        } => request_permission(need.asked(Launches::here)?, goal, context).await,
        RequestKind::Aws {
            need,
            goal,
            context,
        } => request_permission(need.asked(Launches::here)?, goal, context).await,
        RequestKind::Cloudflare {
            need,
            goal,
            context,
        } => request_permission(need.asked()?, goal, context).await,
        RequestKind::Tailscale {
            need,
            goal,
            context,
        } => {
            let asked = need.asked(Launches::here, offered).await?;
            request_permission(asked, goal, context).await
        }
        RequestKind::App { need, context } => request_app(need, context).await,
        RequestKind::Cancel { id } => cancel(&id).await,
        RequestKind::Collect { grant } => recover::collect(&grant).await,
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn local_time(unix: i64) -> String {
    jiff::Timestamp::from_second(unix).map_or_else(
        |_| format!("@{unix}"),
        |t| {
            t.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d %H:%M:%S %Z")
                .to_string()
        },
    )
}

fn client() -> Result<(Config, Client)> {
    let config = config::load()?;
    let client = Client::for_config(&config)?;
    Ok((config, client))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use warden_broker_proto::doctor::{EXIT_COULD_NOT_CHECK, EXIT_FAILED, EXIT_NOTHING_FAILED};
    use warden_broker_proto::{GrantAccess, GrantView, Id, RequestStatus, SshGrant};

    use super::{
        EXIT_CALL_STOPPED, EXIT_CANCELLED, EXIT_DENIED, EXIT_ERROR, EXIT_EXPIRED, EXIT_HTTP_FAIL,
        EXIT_INTERRUPTED, EXIT_NO_GRANT, EXIT_REVOKED, EXIT_USAGE,
    };
    use crate::request::terminal_exit_code;

    /// Each code means one thing, so an agent can act on it. A failed
    /// `warden doctor` check is the one overlap: it is an error like any other.
    #[test]
    fn exit_codes_are_distinct() {
        let codes = [
            EXIT_NOTHING_FAILED,
            EXIT_ERROR,
            EXIT_DENIED,
            EXIT_EXPIRED,
            EXIT_REVOKED,
            EXIT_NO_GRANT,
            EXIT_CANCELLED,
            EXIT_COULD_NOT_CHECK,
            EXIT_CALL_STOPPED,
            EXIT_HTTP_FAIL,
            EXIT_USAGE,
            EXIT_INTERRUPTED,
        ];
        assert_eq!(BTreeSet::from(codes).len(), codes.len(), "{codes:?}");
        assert_eq!(EXIT_FAILED, EXIT_ERROR);
    }

    #[test]
    fn exit_code_mapping() {
        let grant = GrantView {
            grant_id: Id::random(),
            not_before: 0,
            not_after: 1,
            withheld: None,
            access: GrantAccess::Ssh(SshGrant {
                certificate: String::new(),
                host: "h".to_owned(),
                port: 22,
                user: "u".parse().unwrap(),
                host_keys: Vec::new(),
            }),
        };
        assert_eq!(terminal_exit_code(&RequestStatus::Pending), None);
        assert_eq!(terminal_exit_code(&RequestStatus::Approved(grant)), Some(0));
        assert_eq!(terminal_exit_code(&RequestStatus::Denied), Some(2));
        assert_eq!(terminal_exit_code(&RequestStatus::Expired), Some(3));
        assert_eq!(terminal_exit_code(&RequestStatus::Cancelled), Some(6));
        assert_eq!(terminal_exit_code(&RequestStatus::Revoked), Some(4));
        assert_eq!(
            terminal_exit_code(&RequestStatus::Error {
                message: "x".to_owned()
            }),
            Some(1)
        );
        assert_eq!(EXIT_NO_GRANT, 5);
    }

    /// The commands that say they change nothing skip the housekeeping too.
    #[test]
    fn read_only_commands_skip_housekeeping() {
        use clap::Parser as _;

        use crate::cli::Cli;

        for (args, runs) in [
            (&["warden", "doctor"][..], false),
            (&["warden", "prime"], false),
            (&["warden", "prime", "--brief"], false),
            (&["warden", "list"], false),
            (&["warden", "list", "--json"], false),
            (&["warden", "check", "signing"], false),
            (&["warden", "status"], true),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(super::runs_housekeeping(&cli.command), runs, "{args:?}");
        }
    }
}
