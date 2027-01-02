//! Real macOS sandbox, curl, authenticated TLS and both WebSocket handshakes.
use super::{CREDENTIAL, HANG, Scenario, SignedCli, approval, assert_caller, now, profile};
use crate::common::all_at_once;
use futures_util::{SinkExt as _, StreamExt as _};
use http_body_util::{BodyExt as _, Full};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use ssh_key::Algorithm;
use std::{
    convert::Infallible,
    process::{Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    net::TcpStream,
    process::Command,
    sync::{Barrier, Notify},
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor,
    client::TlsStream,
    rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, handshake::derive_accept_key, protocol::Role},
};
use warden_broker_proto::{
    launch::{Create, Execute, Register, Transport},
    operation,
};

const LOG: &str = "/v1/client/fs/logs/alloc?type=stdout";
const EXEC: &str = "/v1/client/allocation/alloc/exec?command=ls";
const EXIT: &str = r#"{"exited":true,"result":{"exit_code":0}}"#;

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Parallel,
    Interrupted,
    /// The tool stops reading a log, and stays.
    Left,
    Lost,
    TooLarge,
    Excess,
    WrongHead,
    Exec,
    Interactive,
    MissingEnd,
    Blocked,
    Spoofed,
}

struct Server {
    case: Case,
    device: bool,
    registration: Mutex<Option<Register>>,
    active: AtomicUsize,
    proposed: AtomicUsize,
    closed: AtomicUsize,
    parallel: Barrier,
    ready: Notify,
    stopped: Notify,
}

impl Server {
    async fn handle(
        self: Arc<Self>,
        mut req: Request<Incoming>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let path = req.uri().path().to_owned();
        if self.device && path == "/v1/info" {
            assert!(!req.headers().contains_key("warden-signature"));
            let info = json!({"protocols":[],"audience":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"});
            return Ok(Response::new(Full::new(info.to_string().into())));
        }
        assert_caller(&path, req.headers(), self.device);
        if let Some(hash) = path.strip_prefix("/v1/launch/stream/") {
            assert_eq!(req.method(), hyper::Method::GET);
            let key = derive_accept_key(req.headers()["sec-websocket-key"].as_bytes());
            let upgraded = hyper::upgrade::on(&mut req);
            let hash = hash.to_owned();
            tokio::spawn(async move {
                self.run(upgraded.await.unwrap(), hash).await;
            });
            return Ok(Response::builder()
                .status(101)
                .header("upgrade", "websocket")
                .header("connection", "Upgrade")
                .header("sec-websocket-accept", key)
                .body(Full::new(Bytes::new()))
                .unwrap());
        }
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let answer = match path.as_str() {
            "/v1/launch/register" => {
                self.registration
                    .lock()
                    .unwrap()
                    .replace(serde_json::from_slice(&body).unwrap());
                json!({"origin":"https://cluster.invalid","end_before":now()+300,"credential":CREDENTIAL.as_str()})
            }
            "/v1/launch/create" => {
                self.proposed.fetch_add(1, Ordering::SeqCst);
                let create: Create = serde_json::from_slice(&body).unwrap();
                let transport = match create.request.transport {
                    Transport::Http => operation::Transport::Http,
                    Transport::WebSocket => operation::Transport::WebSocket,
                };
                let reg = self.registration.lock().unwrap().clone().unwrap();
                let value = approval(
                    reg,
                    now() + 200,
                    Scenario::OnDemand,
                    &create.request.path_and_query,
                    transport,
                );
                json!({"operation_b64":value,"status":"approved"})
            }
            "/v1/launch/close" => {
                self.closed.fetch_add(1, Ordering::SeqCst);
                return Ok(Response::builder()
                    .status(204)
                    .body(Full::new(Bytes::new()))
                    .unwrap());
            }
            _ => panic!("unexpected broker route"),
        };
        Ok(Response::new(Full::new(answer.to_string().into())))
    }

    async fn run(&self, io: hyper::upgrade::Upgraded, hash: String) {
        let mut ws = WebSocketStream::from_raw_socket(TokioIo::new(io), Role::Server, None).await;
        let Message::Text(first) = ws.next().await.unwrap().unwrap() else {
            panic!()
        };
        assert_eq!(hash, hex::encode(Sha256::digest(first.as_bytes())));
        let execute: Execute = serde_json::from_str(&first).unwrap();
        let target = &execute.request.path_and_query;
        let status = match self.case {
            Case::Exec | Case::MissingEnd | Case::Blocked => {
                assert_eq!(target, EXEC);
                101
            }
            Case::Interactive => {
                assert_eq!(target, &format!("{EXEC}&stdin=true"));
                101
            }
            _ => {
                assert!(target.starts_with(LOG));
                200
            }
        };
        self.active.fetch_add(1, Ordering::SeqCst);
        if self.case == Case::Parallel {
            self.parallel.wait().await;
        }
        if self.case == Case::WrongHead {
            ws.send(Message::text(r#"{"kind":"end"}"#)).await.unwrap();
            return;
        }
        ws.send(Message::text(
            json!({"kind":"head","status":status,"headers":[]}).to_string(),
        ))
        .await
        .unwrap();
        match self.case {
            Case::Interrupted | Case::Left => {
                self.ready.notify_one();
                assert!(!matches!(ws.next().await, Some(Ok(Message::Binary(_)))));
                self.stopped.notify_one();
                return;
            }
            Case::Lost => return,
            Case::TooLarge => {
                ws.send(Message::binary(vec![0; 65537])).await.unwrap();
                return;
            }
            Case::Excess => {
                for _ in 0..17 {
                    if ws.send(Message::binary(vec![1; 65536])).await.is_err() {
                        break;
                    }
                }
                return;
            }
            Case::Blocked => {
                let bytes = json!({"stdout":{"data":"YWFh".repeat(16360)}}).to_string();
                for _ in 0..16 {
                    ws.send(Message::binary(bytes.as_bytes().to_vec()))
                        .await
                        .unwrap();
                }
                ws.close(None).await.unwrap();
                self.stopped.notify_one();
                return;
            }
            Case::Interactive | Case::MissingEnd | Case::Exec => {
                if self.case == Case::Interactive {
                    let frame = ws.next().await.unwrap().unwrap();
                    assert_eq!(
                        frame,
                        Message::binary(br#"{"stdin":{"data":"YWJj"}}"#.to_vec())
                    );
                    assert_eq!(
                        ws.next().await.unwrap().unwrap(),
                        Message::binary(br#"{"stdin":{"close":true}}"#.to_vec())
                    );
                }
                ws.send(Message::binary(EXIT.as_bytes().to_vec()))
                    .await
                    .unwrap();
                if self.case == Case::MissingEnd {
                    return;
                }
                // Wait for a complete round trip before releasing End.
                ws.send(Message::Ping(Bytes::new())).await.unwrap();
                assert!(matches!(ws.next().await, Some(Ok(Message::Pong(_)))));
            }
            Case::Parallel => ws.send(Message::binary(b"log".to_vec())).await.unwrap(),
            Case::WrongHead | Case::Spoofed => unreachable!(),
        }
        ws.send(Message::text(r#"{"kind":"end"}"#)).await.unwrap();
    }
}

async fn fixture(
    case: Case,
    device: bool,
) -> (
    Arc<Server>,
    tokio::task::JoinHandle<()>,
    SignedCli,
    std::path::PathBuf,
) {
    let state = Arc::new(Server {
        case,
        device,
        registration: Mutex::default(),
        active: AtomicUsize::default(),
        proposed: AtomicUsize::default(),
        closed: AtomicUsize::default(),
        parallel: Barrier::new(2),
        ready: Notify::new(),
        stopped: Notify::new(),
    });
    let shared = state.clone();
    let (serve, cli, dir) = server(move |req| shared.clone().handle(req)).await;
    (state, serve, cli, dir)
}

/// A launcher's environment, enrolled for a broker that answers as `handle` does.
pub(super) async fn server<F, Fut>(
    handle: F,
) -> (tokio::task::JoinHandle<()>, SignedCli, std::path::PathBuf)
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send + 'static,
{
    let (serve, origin, ca) = serve(handle).await;
    let cli = SignedCli::new(&warden_broker::test_keys::random_key(Algorithm::Ed25519));
    let dir = profile(&cli, &origin, ca.as_bytes());
    (serve, cli, dir)
}

/// Answer HTTPS requests with `handle`. Returns the task that does, its origin and its CA.
pub(super) async fn serve<F, Fut>(handle: F) -> (tokio::task::JoinHandle<()>, String, String)
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send + 'static,
{
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let serve = tokio::spawn(async move {
        loop {
            let socket = listener.accept().await.unwrap().0;
            let tls = acceptor.clone();
            let app = handle.clone();
            tokio::spawn(async move {
                let io = tls.accept(socket).await.unwrap();
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(io), service_fn(app))
                    .with_upgrades()
                    .await;
            });
        }
    });
    (serve, origin, cert.cert.pem())
}

fn command(cli: &SignedCli, dir: &std::path::Path, case: Case) -> Command {
    let mut cmd = Command::from(cli.command());
    cmd.current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .args(["launch", "--goal", "stream"]);
    if case == Case::Interactive {
        cmd.arg("--stdin").stdin(Stdio::piped());
    }
    if matches!(
        case,
        Case::Interactive | Case::MissingEnd | Case::Blocked | Case::Left
    ) {
        use std::io::Write as _;
        let mut enrollment = std::fs::OpenOptions::new()
            .append(true)
            .open(cli.config_path().with_file_name("launch.toml"))
            .unwrap();
        writeln!(
            enrollment,
            "client = '{}'",
            std::env::current_exe()
                .unwrap()
                .canonicalize()
                .unwrap()
                .display()
        )
        .unwrap();
        cmd.args([
            "--",
            "client",
            "exec_recreates_the_handshake_and_binds_the_input_choice",
            "--nocapture",
            match case {
                Case::Interactive => "input-fixture",
                Case::Blocked => "blocked-fixture",
                Case::Left => "left-fixture",
                _ => "missing-fixture",
            },
        ]);
    } else {
        cmd.args(["--", "curl", "-q", "-fsS", "-H", "User-Agent:"]);
        if matches!(case, Case::Exec | Case::Spoofed) {
            cmd.args([
                "-H",
                "Connection: Upgrade",
                "-H",
                "Upgrade: websocket",
                "-H",
                "Sec-WebSocket-Version: 13",
                "-H",
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            ])
            .arg(format!(
                "https://cluster.invalid{EXEC}{}",
                if case == Case::Spoofed {
                    "&st%64in=true"
                } else {
                    ""
                }
            ));
        } else {
            if case == Case::Parallel {
                cmd.args(["--parallel", "--parallel-immediate", "--http1.1"])
                    .arg(format!("https://cluster.invalid{LOG}&follow=true"));
            }
            cmd.arg(format!("https://cluster.invalid{LOG}"));
        }
    }
    cmd
}

async fn exercise(case: Case) -> Output {
    exercise_login(case, false).await
}

async fn exercise_login(case: Case, device: bool) -> Output {
    let (state, serve, cli, dir) = fixture(case, device).await;
    let mut cmd = command(&cli, &dir, case);
    if device {
        let config = std::fs::read_to_string(cli.config_path()).unwrap();
        let (login, _) = config.split_once("[ssh_key]").unwrap();
        std::fs::write(cli.config_path(), format!("{login}device = true\n")).unwrap();
        cmd.env_remove("SSH_AUTH_SOCK");
    }
    let mut child = cmd.spawn().unwrap();
    if case == Case::Interactive {
        use tokio::io::AsyncWriteExt as _;
        child.stdin.take().unwrap().write_all(b"abc").await.unwrap();
    }
    if case == Case::Blocked {
        timeout(HANG, state.stopped.notified()).await.unwrap();
    }
    if case == Case::Interrupted {
        use rustix::process::{Pid, Signal, kill_process};
        timeout(HANG, state.ready.notified()).await.unwrap();
        kill_process(
            Pid::from_raw(child.id().unwrap().try_into().unwrap()).unwrap(),
            Signal::TERM,
        )
        .unwrap();
        timeout(HANG, state.stopped.notified()).await.unwrap();
    }
    let output = timeout(
        if case == Case::Blocked {
            std::time::Duration::from_secs(8)
        } else {
            HANG
        },
        child.wait_with_output(),
    )
    .await
    .unwrap()
    .unwrap();
    serve.abort();
    assert_eq!(state.closed.load(Ordering::SeqCst), 1, "{output:?}");
    assert_eq!(
        state.proposed.load(Ordering::SeqCst),
        state.active.load(Ordering::SeqCst),
        "{output:?}"
    );
    assert_eq!(
        state.active.load(Ordering::SeqCst),
        match case {
            Case::Parallel => 2,
            Case::Spoofed => 0,
            _ => 1,
        },
        "{output:?}"
    );
    output
}

#[tokio::test]
async fn simultaneous_log_streams_each_require_their_own_signed_use() {
    let result = exercise(Case::Parallel).await;
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"loglog");
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_recreates_the_handshake_and_binds_the_input_choice() {
    if let Some(mode) = std::env::args().find(|s| s.ends_with("-fixture")) {
        client(&mode).await;
        return;
    }
    let cases = [
        (Case::Interactive, false),
        (Case::MissingEnd, false),
        (Case::Exec, false),
        (Case::Exec, true),
        (Case::Spoofed, false),
        (Case::Blocked, false),
    ];
    all_at_once(cases, |(case, device)| async move {
        let result = exercise_login(case, device).await;
        let said = String::from_utf8_lossy(&result.stdout);
        let errors = String::from_utf8_lossy(&result.stderr);
        let is_answered = matches!(case, Case::Interactive | Case::Exec);
        assert_eq!(result.status.success(), is_answered, "{result:?}");
        match case {
            Case::Interactive => assert!(said.contains("got exit")),
            Case::MissingEnd => {
                assert!(!said.contains("got exit"));
                assert!(errors.contains("uncertain"));
            }
            Case::Exec => assert!(result.stdout[2..].starts_with(EXIT.as_bytes())),
            Case::Blocked => assert!(errors.contains("uncertain")),
            _ => {}
        }
    })
    .await;
}

/// Connect a tool to its launcher, with a small buffer for what it receives if `is_narrow`.
/// Returns the address too, which its requests name.
pub(super) async fn connect(is_narrow: bool) -> (TlsStream<TcpStream>, String) {
    let origin = std::env::var("NOMAD_ADDR").unwrap();
    let addr = origin.strip_prefix("https://").unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    if is_narrow {
        rustix::net::sockopt::set_socket_recv_buffer_size(&tcp, 4096).unwrap();
    }
    let tls = encrypted(tcp, "127.0.0.1", "NOMAD_CACERT").await;
    (tls, addr.to_owned())
}

/// Have `connection` encrypted, as a tool that calls `host` and trusts what the variable `trusted`
/// names.
pub(super) async fn encrypted(
    connection: TcpStream,
    host: &str,
    trusted: &str,
) -> TlsStream<TcpStream> {
    use tokio_rustls::{
        TlsConnector,
        rustls::{
            ClientConfig, RootCertStore,
            pki_types::{CertificateDer, ServerName, pem::PemObject},
        },
    };
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(std::env::var(trusted).unwrap()).unwrap())
        .unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let host = ServerName::try_from(host.to_owned()).unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    connector.connect(host, connection).await.unwrap()
}

async fn client(mode: &str) {
    let (mut tls, addr) = connect(mode == "blocked-fixture").await;
    if mode == "left-fixture" {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let call = format!("GET {LOG} HTTP/1.1\r\nHost: {addr}\r\nAccept: */*\r\n\r\n");
        tls.write_all(call.as_bytes()).await.unwrap();
        // The head of the answer: the stream is open.
        assert_ne!(tls.read(&mut [0; 1024]).await.unwrap(), 0);
        drop(tls);
        return std::future::pending().await;
    }
    let (mut ws, _) = tokio_tungstenite::client_async(format!("wss://{addr}{EXEC}"), tls)
        .await
        .unwrap();
    if mode == "blocked-fixture" {
        std::future::pending::<()>().await;
    }
    if mode == "input-fixture" {
        use std::io::Read as _;
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"abc");
        ws.send(Message::text(r#"{"stdin":{"data":"YWJj"}}"#))
            .await
            .unwrap();
        ws.send(Message::text(r#"{"stdin":{"close":true}}"#))
            .await
            .unwrap();
    }
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text(EXIT));
    println!("got exit");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancellation_and_invalid_streams_never_complete_or_retry() {
    all_at_once(
        [
            Case::Lost,
            Case::TooLarge,
            Case::WrongHead,
            Case::Interrupted,
            Case::Left,
            Case::Excess,
        ],
        |case| async move {
            let result = exercise(case).await;
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("uncertain"));
            assert!(result.stdout.len() <= 1_048_576);
        },
    )
    .await;
}
