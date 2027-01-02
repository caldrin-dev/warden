//! An agent enrolled for launches, in its checkout, against a real broker.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    sync::Arc,
};

use ssh_key::PrivateKey;
use tokio::process::{Child, Command};
use url::Url;
use warden_broker::testkit::{CapturingNotifier, TestBroker, wait::within_hang};
use warden_broker_proto::Window;

use super::{
    SignedCli,
    relay::{self, Forward},
};

/// What `warden check` exits with if no permission covers what was asked.
pub(super) const EXIT_NO_GRANT: i32 = 5;
pub(super) const EXIT_USAGE: i32 = 64;

pub(super) struct Agent {
    name: String,
    pub(super) broker: Arc<TestBroker>,
    pub(super) cli: SignedCli,
    pub(super) checkout: PathBuf,
    /// The broker as the launcher reaches it, and its agent API without TLS.
    relay: Forward,
    api: Url,
    /// Where the calls go, by a name, as the launcher takes no address.
    pub(super) named: Forward,
}

impl Agent {
    /// The agent whose key is `key`, which `broker` has enrolled for launches to `named`.
    pub(super) async fn new(broker: TestBroker, key: &PrivateKey, named: Forward) -> Self {
        Self::called("build-agent", Arc::new(broker), key, named).await
    }

    /// [`Self::new`], for the agent `name` of a broker that has others.
    pub(super) async fn called(
        name: &str,
        broker: Arc<TestBroker>,
        key: &PrivateKey,
        named: Forward,
    ) -> Self {
        let cli = SignedCli::new(key);
        let (checkout, relay, api) = relay::serve(&broker, &cli, None).await;
        let config = cli.config().replace("'build-agent'", &format!("'{name}'"));
        fs::write(cli.config_path(), config).unwrap();
        Self {
            name: name.to_owned(),
            broker,
            cli,
            checkout,
            relay,
            api,
            named,
        }
    }

    pub(super) async fn end(self) {
        self.relay.end().await;
        self.named.end().await;
    }

    /// Have the CLI reach the broker with or without TLS: the launcher requires it and has the
    /// broker's own certificate, while other commands take only one that the system trusts.
    fn reach(&self, with_tls: bool) {
        let api = self.api.as_str();
        let [from, to] = if with_tls {
            [api, &self.relay.origin]
        } else {
            [&*self.relay.origin, api]
        };
        let config = self.cli.config();
        // Commands may be reading it, if they reach the broker the same way.
        if config.contains(from) {
            fs::write(self.cli.config_path(), config.replace(from, to)).unwrap();
        }
    }

    pub(super) fn start(&self, args: &[&str]) -> Child {
        self.reach(args[0] == "launch");
        Self::spawn(relay::command(&self.cli, &self.checkout).args(args))
    }

    /// Start the launcher as the tool `link`, in a session whose variables are also `session`.
    pub(super) fn start_as(&self, link: &Path, args: &[&str], session: &[(&str, &str)]) -> Child {
        self.reach(true);
        let mut command = relay::command_as(link, &self.cli, &self.checkout);
        Self::spawn(command.args(args).envs(session.iter().copied()))
    }

    fn spawn(command: &mut Command) -> Child {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// What `args` printed, which exits with `code`.
    pub(super) async fn run(&self, args: &[&str], code: i32) -> (String, String) {
        ended(self.start(args), code).await
    }

    /// The token of its next request that rang.
    pub(super) async fn rung(&self) -> String {
        CapturingNotifier::token(&self.broker.capture.next_of(&self.name).await)
    }

    pub(super) async fn approve(&self, token: &str, window: Window) {
        let approved = self.broker.approve(token, window).await;
        assert!(approved.status.is_success(), "{}", approved.body);
    }
}

/// What `child` printed, which exits with `code`.
pub(super) async fn ended(child: Child, code: i32) -> (String, String) {
    let ended = within_hang("the command to end", child.wait_with_output()).await;
    let Output {
        status,
        stdout,
        stderr,
    } = ended.unwrap();
    let [stdout, stderr] = [stdout, stderr].map(|text| String::from_utf8(text).unwrap());
    assert_eq!(status.code(), Some(code), "{stdout}{stderr}");
    (stdout, stderr)
}
