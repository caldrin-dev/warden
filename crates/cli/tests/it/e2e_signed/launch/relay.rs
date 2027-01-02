//! A real in-process broker behind HTTPS on `localhost`, as the launcher requires it.

use std::{
    fs, io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

use tokio::{
    net::{TcpListener, TcpStream},
    process::Command,
    sync::oneshot,
    task::JoinSet,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer},
};
use url::Url;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::AgentName;

use super::{SignedCli, profile};

/// Passes each connection to `localhost` on to one address.
pub(super) struct Forward {
    stop: oneshot::Sender<()>,
    listener: tokio::task::JoinHandle<()>,
    /// `https://localhost:<port>`.
    pub(super) origin: String,
}

impl Forward {
    /// Pass connections on to `to`, once `tls` took off their encryption if there is one.
    pub(super) async fn start(to: SocketAddr, tls: Option<TlsAcceptor>) -> Self {
        let [v4, v6] = loopbacks().await;
        let origin = format!("https://localhost:{}", v4.local_addr().unwrap().port());
        let (stop, mut done) = oneshot::channel();
        let listener = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let incoming = tokio::select! {
                    _ = &mut done => break,
                    incoming = v4.accept() => incoming,
                    incoming = v6.accept() => incoming,
                    _ = connections.join_next(), if !connections.is_empty() => continue,
                };
                let (mut socket, _) = incoming.unwrap();
                let tls = tls.clone();
                connections.spawn(async move {
                    let mut far = TcpStream::connect(to).await?;
                    if let Some(tls) = tls {
                        let mut io = tls.accept(socket).await?;
                        tokio::io::copy_bidirectional(&mut io, &mut far).await
                    } else {
                        tokio::io::copy_bidirectional(&mut socket, &mut far).await
                    }
                });
            }
            connections.shutdown().await;
        });
        Self {
            stop,
            listener,
            origin,
        }
    }

    pub(super) async fn end(self) {
        drop(self.stop);
        self.listener.await.unwrap();
    }
}

/// Both addresses of `localhost` on one port, so that neither is another process's.
async fn loopbacks() -> [TcpListener; 2] {
    loop {
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = v4.local_addr().unwrap().port();
        match TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
            Ok(v6) => return [v4, v6],
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::AddrInUse, "{e}"),
        }
    }
}

/// Serve `broker` to the launcher of `cli`, and enroll a checkout for it. Returns the checkout,
/// what the launcher reaches, and the broker's agent API without TLS.
pub(super) async fn serve(
    broker: &TestBroker,
    cli: &SignedCli,
    device: Option<&AgentName>,
) -> (PathBuf, Forward, Url) {
    let urls = match device {
        Some(agent) => broker.spawn_for_device(agent).await,
        None => broker.spawn_behind_serve().await,
    };
    let internal = urls.api.socket_addrs(|| None).unwrap()[0];
    // Exercise the macOS resolver in the real launcher before it spawns the tool.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let relay = Forward::start(internal, Some(TlsAcceptor::from(Arc::new(config)))).await;
    let origin = &relay.origin;
    let checkout = profile(cli, origin, cert.cert.pem().as_bytes());
    let actual = match device {
        Some(agent) => format!("server = '{origin}'\nagent = '{agent}'\ndevice = true\n"),
        None => cli.config().replace(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            broker.state().audience.as_str(),
        ),
    };
    fs::write(cli.config_path(), actual).unwrap();
    (checkout, relay, urls.api)
}

/// `warden` in `checkout`, killed with its handle.
pub(super) fn command(cli: &SignedCli, checkout: &Path) -> Command {
    command_as(Path::new(cli.command().get_program()), cli, checkout)
}

/// [`command`], started by the name `program`.
pub(super) fn command_as(program: &Path, cli: &SignedCli, checkout: &Path) -> Command {
    // The in-process test broker may open inherited OS descriptors
    // during DNS resolution. Give the CLI only standard descriptors.
    const ONLY_STANDARD: &str = r#"
        for fd in /dev/fd/*; do
            fd=${fd##*/}
            if [ "$fd" -gt 2 ]; then eval "exec $fd>&-"; fi
        done
        exec "$@""#;
    let template = cli.command();
    let mut command = Command::new("/bin/sh");
    for (key, value) in template.get_envs() {
        if let Some(value) = value {
            command.env(key, value);
        } else {
            command.env_remove(key);
        }
    }
    command
        .args(["-c", ONLY_STANDARD, "sh"])
        .arg(program)
        .args(template.get_args())
        .current_dir(checkout)
        .kill_on_drop(true);
    command
}
