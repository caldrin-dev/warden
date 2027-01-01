//! The command line: what `warden` accepts, as clap parses it.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use url::Url;
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::release::{ReleaseTag, RepoName};
use warden_broker_proto::signing::Audience;
use warden_broker_proto::{AgentName, Goal, Id, SecretName, SessionLabel, TargetName};

use crate::needs::{
    ApiNeed, AwsNeed, CloudflareNeed, GithubNeed, NomadNeed, ReleaseNeed, SigningNeed, SshNeed,
    TailscaleNeed,
};
use crate::pin::ServerKey;
use crate::request::{AppNeed, SetArgs};
use crate::request_context::RequestContext;
use crate::{http, ssh_config};

/// Ask the owner for short-lived access, then use it.
#[derive(Debug, Parser)]
#[command(name = "warden", version, about)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Cmd,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Cmd {
    /// Run one enrolled tool in a local sandbox. Request approval on first use.
    #[cfg(target_os = "macos")]
    Launch(crate::launch::Options),
    /// Set up this machine as an agent. With --ssh-key: pin the broker's
    /// audience, check that the ssh-agent holds the key and that the broker
    /// accepts a signed call, and remember all of it (nothing secret).
    /// Without: store the agent's bearer key (read from stdin) in the
    /// Keychain.
    Login {
        /// Broker agent API URL (https, or http on loopback); with --ssh-key,
        /// the root of the origin, with no path.
        #[arg(long)]
        server: Url,
        /// Agent name.
        #[arg(long)]
        agent: AgentName,
        /// Accept exactly this key of the server, 64 lowercase hex characters:
        /// the SHA-256 of its public key, as the owner gave it. Needs https. A
        /// later login to the same server keeps it.
        #[arg(long, value_name = "HEX")]
        server_key: Option<ServerKey>,
        /// Use this device's Tailscale Serve capability. No local agent key.
        #[arg(long, conflicts_with = "ssh_key")]
        device: bool,
        /// Sign requests with this key: the path of its public key (.pub),
        /// enrolled on the broker with `warden-server agent add <name>
        /// --public-key`. The private key stays in the ssh-agent.
        #[arg(long, value_name = "PATH")]
        ssh_key: Option<PathBuf>,
        /// The ssh-agent socket holding the key (default: `SSH_AUTH_SOCK`
        /// whenever warden runs).
        #[arg(long, value_name = "PATH", requires = "ssh_key")]
        ssh_agent_socket: Option<PathBuf>,
        /// The broker's audience as the owner gave it; the login fails if
        /// the broker reports another. Needed to pin a new audience over a
        /// different one pinned earlier.
        #[arg(long, requires = "ssh_key")]
        audience: Option<Audience>,
    },
    /// Ask the owner for access and wait for the decision.
    ///
    /// Waits as long as the broker keeps the request pending: up to 30 minutes by
    /// default, set by the server. Killing the command ends the request about two
    /// minutes later, if nothing else waits for it.
    ///
    /// With --file, asks for all the permissions in a list that you do not have yet. The owner
    /// is notified once and decides them on one page. Exits 0 only if all of the list is then
    /// allowed, and 5 if some of it is not.
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Request {
        #[command(flatten)]
        set: SetArgs,
        #[command(subcommand)]
        kind: Option<RequestKind>,
    },
    /// See which permissions you have now, before you start a long task: one, in the words of
    /// `warden request`, or a list from a file. Asks no one and changes nothing. Exits 0 only
    /// if all of it is allowed for the time you give, and 5 if not.
    Check(crate::check::Check),
    /// Run ssh to a target through its active grant that stays valid longest.
    Ssh {
        /// Target name.
        target: TargetName,
        /// Remote command, after `--`.
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Print an `ssh_config` Host block for the grant `warden ssh` would use,
    /// for tools that run ssh themselves (`ssh -F <file> <target>`). Make it
    /// right before connecting: it holds this grant's agent socket, which
    /// changes with every grant.
    SshConfig(ssh_config::Request),
    /// Call an HTTPS API through the broker, which adds the secret.
    Http {
        /// Secret name.
        secret: SecretName,
        /// HTTP method.
        method: String,
        /// Absolute https URL.
        url: String,
        /// Request header, `Name: value`; repeatable.
        #[arg(short = 'H', long = "header", value_parser = http::parse_header)]
        headers: Vec<(String, String)>,
        /// Request body.
        #[arg(short = 'd', long = "data", conflicts_with = "data_file")]
        data: Option<String>,
        /// Read the request body from a file, or from standard input for `-`.
        #[arg(long)]
        data_file: Option<String>,
        /// Print the status line and response headers to stderr.
        #[arg(short = 'i', long)]
        include: bool,
        /// Exit 22 when the status is 400 or more (the body is still written).
        #[arg(long)]
        fail: bool,
    },
    /// Check this machine's setup without changing anything: server reachable,
    /// audience pinned, key available, agent accepted. Exits 1 when a check
    /// failed, otherwise 0, listing what could not be checked and how to check
    /// it by hand.
    Doctor {
        /// Test a local sandboxed HTTP client in isolation, without contacting the broker.
        #[cfg(target_os = "macos")]
        #[arg(long, conflicts_with = "strict")]
        proxy: bool,
        /// Exit 7 when nothing failed but some check could not run.
        #[arg(long)]
        strict: bool,
    },
    /// Set something up to work through warden.
    Setup {
        #[command(subcommand)]
        what: SetupWhat,
    },
    /// Use GitHub through warden.
    Github {
        #[command(subcommand)]
        what: GithubCmd,
    },
    /// Take the steps of a release the owner approved with `warden request
    /// release`: the broker creates the signed tag, signs the manifest of the
    /// release's files and publishes the draft, each once.
    Release {
        #[command(subcommand)]
        what: ReleaseCmd,
    },
    /// Show what this agent may ask the broker for. Asks no one and changes
    /// nothing.
    List {
        /// Print the broker's answer as JSON.
        #[arg(long)]
        json: bool,
        /// Ask about this repository (`owner/name`) instead of the checkout's.
        #[arg(long)]
        repo: Option<String>,
    },
    /// Print instructions for an agent: when and how to ask warden for access,
    /// with what this broker offers.
    Prime {
        /// Print the short form, for a session-start hook: what warden covers
        /// here, and the rules in a few lines. Does not ask about the checkout's
        /// repository.
        #[arg(long)]
        brief: bool,
    },
    /// Run by an agent's hooks, never by hand.
    Hook {
        #[command(subcommand)]
        what: HookCmd,
    },
    /// Show local grants, and the broker's view of this agent's grants and
    /// pending requests.
    Status,
    /// Revoke a grant on the broker and stop its local agent. Refuses a grant
    /// that another session of this agent asked for, since every session uses
    /// the same grants.
    Revoke {
        /// Grant identifier.
        grant: Id,
        /// This session's name, as given to `warden request`. Default:
        /// `WARDEN_SESSION`.
        #[arg(long, value_name = "LABEL")]
        session: Option<SessionLabel>,
        /// Revoke the grant whichever session asked for it. It ends for every
        /// session of this agent.
        #[arg(long, conflicts_with = "session")]
        other_session: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReleaseCmd {
    /// Have the broker sign the tag and create it at the approved commit. Prints
    /// the tag and the id of the tag object.
    Tag {
        /// The repository, `owner/name`.
        repository: RepoName,
        /// The tag, as approved.
        tag: ReleaseTag,
    },
    /// Have the broker sign the manifest of the release's files and attach it,
    /// with its signature, to the draft release. Prints the manifest's name, its
    /// signature's name and the manifest's SHA-256. The manifest is a file of
    /// lines `<sha256>  <name>`, at most 64 KiB; its base name is the name the
    /// owner approved.
    SignManifest {
        /// The repository, `owner/name`.
        repository: RepoName,
        /// The tag, as approved.
        tag: ReleaseTag,
        /// The manifest file.
        file: PathBuf,
    },
    /// Have the broker publish the draft release. Prints the tag.
    Publish {
        /// The repository, `owner/name`.
        repository: RepoName,
        /// The tag, as approved.
        tag: ReleaseTag,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum GithubCmd {
    /// Read pull requests and checks under a matching automatic rule.
    /// Never prompts, uses development grants or stores a token on disk.
    ReadToken {
        /// Repository name, owner/repo.
        #[arg(long)]
        repo: RepoName,
        /// Approved numeric repository ID.
        #[arg(long)]
        repo_id: std::num::NonZeroU64,
        /// Match the profile that also reads issues.
        #[arg(long)]
        issues: bool,
    },
    /// Print a GitHub token on stdout, and nothing else: the cached one while it
    /// has 5 minutes left, otherwise a new one from the broker. Device logins
    /// ask the broker to reuse tokens in memory and never cache them on disk. Without an active
    /// grant, it asks the owner for one (30 days) and waits; it exits 5 if the
    /// owner does not approve. The `gh` wrapper of `warden setup github` runs it.
    ///
    /// The token is for one repository: --repo, else `GH_REPO`, else the `origin`
    /// remote of the current directory. When none of them names a repository on
    /// github.com, it prints nothing and exits 1.
    Token {
        /// The repository the token is for, `owner/name`.
        #[arg(long, conflicts_with = "gh_args")]
        repo: Option<RepoName>,
        /// Give the token only these permissions, as `name:level` joined with
        /// commas, such as `checks:read`: they must be within the grant's set, and
        /// the token is cached apart from the plain one. Without it, the token has
        /// everything the grant holds, the extras the owner approved too.
        #[arg(long, value_parser = parse_permissions)]
        permissions: Option<PermissionSet>,
        /// Mint a new token instead of serving the cached one, and cache it in its
        /// place.
        #[arg(long)]
        fresh: bool,
        /// What follows `--` are `gh`'s own arguments: the repository is read from
        /// their `-R`/`--repo`, as the `gh` wrapper passes them.
        #[arg(long)]
        gh_args: bool,
        /// `gh`'s arguments, with --gh-args.
        #[arg(last = true, requires = "gh_args")]
        args: Vec<OsString>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum HookCmd {
    /// Read a Claude Code `PreToolUse` event on standard input and print the
    /// hook's answer when the shell command goes around warden. Makes no
    /// network call, and exits 0 whatever happens.
    Check,
    /// Print what `warden prime --brief` prints and, after it, the owner's rules
    /// file (`agent-rules.md` next to the configuration), for a Claude Code
    /// `SessionStart` hook. Saves the offers the broker answered for `hook
    /// check`, and exits 0 whatever happens.
    SessionStart,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SetupWhat {
    /// Have git sign every commit through the broker, which holds the key:
    /// this program becomes `gpg.ssh.program`. A commit then fails, saying why,
    /// whenever this agent has no active grant or the broker cannot be reached.
    Git {
        /// Change this repository's configuration, not the global one.
        #[arg(long)]
        local: bool,
        /// Remove what this command wrote to the global configuration, or with --local
        /// to this repository's, and put back what it replaced. Leaves what was changed
        /// since and, if you set a signer of your own there since, gpg.format and
        /// commit.gpgsign. Names the files included from there that choose a signer, but
        /// does not go by them. What warden 0.27 or older replaced was not recorded: it
        /// says so. Needs no grant.
        #[arg(long)]
        undo: bool,
    },
    /// Have git and gh use GitHub tokens from warden: this program becomes git's
    /// credential helper for GitHub over HTTPS, the only one git consults for it,
    /// and ~/.local/bin/gh a wrapper that runs the real gh with a token. Changes
    /// git's global configuration; never replaces a ~/.local/bin/gh it did not write.
    Github {
        /// Change this repository's configuration only: not the global one, and no gh
        /// wrapper.
        #[arg(long)]
        local: bool,
        /// Remove what this command wrote to the global configuration and the gh
        /// wrapper, or with --local what it wrote to this repository's configuration.
        /// Leaves what was changed since. What warden 0.27 or older replaced was not
        /// recorded: it says so.
        #[arg(long)]
        undo: bool,
    },
    /// Install the warden plugin for Claude Code, pinned to this version's release
    /// tag, by running `claude plugin`. Run it again after upgrading warden. A
    /// plugin that follows a local folder, such as Homebrew's, is left as it is.
    Claude {
        /// Look at where the plugin comes from now and print the commands that would
        /// run, without running them.
        #[arg(long)]
        dry_run: bool,
        /// Also replace a plugin that follows a local folder, or that comes from a
        /// kind of source warden does not know, with the release tag on GitHub.
        #[arg(long)]
        github: bool,
    },
    /// Have the enrolled tools of this checkout start through `warden launch`: puts a
    /// link to this program in a folder for each, under the tool's name. A session
    /// that has the folder first in its PATH and a goal in `WARDEN_GOAL` then types
    /// plain `aws ...`. Leaves alone what is not such a link, and says so.
    #[cfg(target_os = "macos")]
    LaunchLinks {
        /// The folder, which exists.
        folder: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RequestKind {
    /// Approve one exact operation before launching the enrolled tool.
    #[cfg(target_os = "macos")]
    Launch {
        /// File containing the exact JSON request, with no credentials.
        #[arg(long)]
        operation: PathBuf,
        #[command(flatten)]
        options: crate::launch::Options,
    },
    /// SSH access as a user on a target: a certificate, or for a relay
    /// target a session through the broker's relay.
    Ssh {
        #[command(flatten)]
        need: SshNeed,
        /// What the access is for, shown to the owner.
        #[arg(long)]
        goal: Goal,
        #[command(flatten)]
        context: RequestContext,
    },
    /// Brokered HTTPS calls that use a stored API secret.
    Api {
        #[command(flatten)]
        need: ApiNeed,
        /// What the access is for, shown to the owner.
        #[arg(long)]
        goal: Goal,
        #[command(flatten)]
        context: RequestContext,
    },
    /// Commit signing by the broker's key without a prompt per commit. A signature means warden signed the commit for this
    /// agent, not that anyone reviewed the change.
    Signing {
        #[command(flatten)]
        need: SigningNeed,
        /// What the access is for, shown to the owner.
        #[arg(long)]
        goal: Goal,
        #[command(flatten)]
        context: RequestContext,
    },
    /// GitHub tokens for git and gh, for the repositories named and with the
    /// permissions the owner approved (by default contents, pull requests and
    /// issues), minted by the broker for an hour at a time. git and gh also ask for
    /// this by themselves, for the
    /// repository they work on, once set up with `warden setup github`.
    Github {
        #[command(flatten)]
        need: GithubNeed,
        /// What the access is for, shown to the owner.
        #[arg(long)]
        goal: Goal,
        #[command(flatten)]
        context: RequestContext,
    },
    /// A release made by the broker: the owner approves one tag at one commit of
    /// one repository on their phone, or with --next the next releases of it until
    /// an end date. The broker holds the signing key and the GitHub App; the agent
    /// never sees either.
    Release {
        #[command(flatten)]
        need: ReleaseNeed,
        /// What the access is for, shown to the owner.
        #[arg(long)]
        goal: Goal,
        #[command(flatten)]
        context: RequestContext,
    },
    /// Calls to Nomad that `warden launch` will make, asked for before it makes one, so that it
    /// does not stop to wait for the owner. An approval covers any number of calls that do this
    /// one thing, until it ends. Run it in the root of the checkout that is enrolled for
    /// `warden launch`, or name the target, the project and the repository.
    Nomad {
        #[command(flatten)]
        need: NomadNeed,
        /// What the access is for, shown to the owner.
        #[arg(long)]
        goal: Goal,
        #[command(flatten)]
        context: RequestContext,
    },
    /// Calls to AWS that `warden launch` will make, asked for before it makes one, so that it does
    /// not stop to wait for the owner. An approval covers any number of calls of one operation in
    /// one region, whatever they send, until it ends. Run it in the root of the checkout that is
    /// enrolled for `warden launch`, or name the project and the repository.
    Aws {
        #[command(flatten)]
        need: AwsNeed,
        /// What the access is for, shown to the owner.
        #[arg(long)]
        goal: Goal,
        #[command(flatten)]
        context: RequestContext,
    },
    /// Approve a Cloudflare method and path for any query and body during the window.
    Cloudflare {
        #[command(flatten)]
        need: CloudflareNeed,
        /// What the access is for, shown to the owner.
        #[arg(long)]
        goal: Goal,
        #[command(flatten)]
        context: RequestContext,
    },
    /// Calls to Tailscale that `warden launch` will make, asked for before it makes one, so that
    /// it does not stop to wait for the owner. An approval covers any number of calls that do
    /// this one thing, until it ends. Run it in the root of the checkout that is enrolled for
    /// `warden launch`, or name the target, the project and the repository.
    Tailscale {
        #[command(flatten)]
        need: TailscaleNeed,
        /// What the access is for, shown to the owner.
        #[arg(long)]
        goal: Goal,
        #[command(flatten)]
        context: RequestContext,
    },
    /// Trust in an app, by the app's own key and for one role: a launcher, or a screen that
    /// shows the waiting requests. The app signs a message first, which --print-message prints.
    /// Only the owner's passkey approves it, and it gives this agent nothing.
    App {
        #[command(flatten)]
        need: AppNeed,
        #[command(flatten)]
        context: RequestContext,
    },
    /// Withdraw one of this agent's pending requests, or all that wait of a set,
    /// so the approval link stops working.
    Cancel {
        /// Request identifier, as printed while `warden request` waits or
        /// listed by `warden status`, or the set identifier that
        /// `warden request --file` prints.
        id: Id,
    },
    /// Start using an api grant the owner approved after the `warden request`
    /// that asked for it was gone. An SSH grant cannot be collected, as its key
    /// was lost with that run.
    Collect {
        /// Grant identifier, as listed by `warden status`.
        grant: Id,
    },
}

/// Read the value of `--extra-permissions` or `--permissions`.
pub(crate) fn parse_permissions(text: &str) -> Result<PermissionSet, String> {
    PermissionSet::parse(text).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::{Cli, Cmd, GithubCmd};

    #[test]
    fn token_command_takes_repo_and_gh_args() {
        let cli = Cli::try_parse_from([
            "warden",
            "github",
            "token",
            "--gh-args",
            "--",
            "pr",
            "view",
            "-R",
            "o/r",
        ])
        .unwrap();
        let Cmd::Github {
            what:
                GithubCmd::Token {
                    repo,
                    permissions,
                    fresh,
                    gh_args,
                    args,
                },
        } = cli.command
        else {
            panic!("not the token command");
        };
        assert_eq!(repo, None);
        assert_eq!(permissions, None);
        assert!(!fresh);
        assert!(gh_args);
        assert_eq!(args, ["pr", "view", "-R", "o/r"]);

        let cli = Cli::try_parse_from(["warden", "github", "token", "--repo", "o/r"]).unwrap();
        let Cmd::Github {
            what: GithubCmd::Token { repo, gh_args, .. },
        } = cli.command
        else {
            panic!("not the token command");
        };
        assert_eq!(repo.unwrap().as_str(), "o/r");
        assert!(!gh_args);

        let cli = Cli::try_parse_from([
            "warden",
            "github",
            "token",
            "--repo",
            "o/r",
            "--permissions",
            "checks:read",
            "--fresh",
        ])
        .unwrap();
        let Cmd::Github {
            what: GithubCmd::Token {
                permissions, fresh, ..
            },
        } = cli.command
        else {
            panic!("not the token command");
        };
        assert_eq!(
            permissions.unwrap().to_string(),
            "checks:read,metadata:read"
        );
        assert!(fresh);
    }

    #[test]
    fn token_command_refuses_what_does_not_fit() {
        for args in [
            &["warden", "github", "token", "--repo", "bad"][..],
            &["warden", "github", "token", "--", "pr", "view"],
            &["warden", "github", "token", "--repo", "o/r", "--gh-args"],
            &[
                "warden",
                "github",
                "token",
                "--permissions",
                "bad-name:read",
            ],
            &[
                "warden",
                "github",
                "token",
                "--permissions",
                "checks:manage",
            ],
        ] {
            assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
        }
        assert!(
            Cli::try_parse_from([
                "warden",
                "github",
                "token",
                "--permissions",
                "new_thing:read,organization_projects:admin"
            ])
            .is_ok()
        );
    }
}
