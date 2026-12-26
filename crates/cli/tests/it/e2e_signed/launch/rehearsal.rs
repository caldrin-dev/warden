//! Opt-in: stock clients and an isolated disposable Nomad server.
use super::{SignedCli, profile};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::{collections::HashMap, fs, path::Path, process::Stdio, sync::Arc};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    process::{ChildStdin, ChildStdout, Command},
    sync::oneshot,
    task::JoinSet,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer},
};
use warden_broker::testkit::TestBroker;
use warden_broker_proto::AgentName;
use zeroize::Zeroizing;

type Fields = HashMap<String, Zeroizing<String>>;

struct Relay {
    stop: oneshot::Sender<()>,
    listener: tokio::task::JoinHandle<()>,
}

async fn serve(
    broker: &TestBroker,
    cli: &SignedCli,
    device: Option<&AgentName>,
) -> (std::path::PathBuf, Relay) {
    let urls = match device {
        Some(agent) => broker.spawn_for_device(agent).await,
        None => broker.spawn_behind_serve().await,
    };
    let internal = urls.api.socket_addrs(|| None).unwrap()[0];
    // Exercise the macOS resolver in the real launcher before it spawns Nomad.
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let checkout = profile(cli, &origin, cert.cert.pem().as_bytes());
    let config = cli.config_path();
    let actual = match device {
        Some(agent) => format!("server = '{origin}'\nagent = '{agent}'\ndevice = true\n"),
        None => fs::read_to_string(&config).unwrap().replace(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            broker.state().audience.as_str(),
        ),
    };
    fs::write(&config, actual).unwrap();
    let tools = config.parent().unwrap().join("launch.toml");
    let nomad = Path::new(&std::env::var("NOMAD_DARWIN").unwrap())
        .canonicalize()
        .unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(&nomad).unwrap())),
        "8057925419ac6e948c6a2ac432dd1af4612b4d7ca0de4d0a5191a307ced1f0d4"
    );
    let actual = fs::read_to_string(&tools).unwrap() + &format!("nomad = '{}'\n", nomad.display());
    fs::write(tools, actual).unwrap();
    let (stop, mut done) = oneshot::channel();
    let listener = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _=&mut done=>break,
                incoming=listener.accept()=>{
                    let (socket,_)=incoming.unwrap();
                    let tls=acceptor.clone();
                    connections.spawn(async move {
                        let mut io=tls.accept(socket).await?;
                        let mut api=TcpStream::connect(internal).await?;
                        tokio::io::copy_bidirectional(&mut io,&mut api).await
                    });
                }
                _=connections.join_next(),if !connections.is_empty()=>{}
            }
        }
        connections.shutdown().await;
    });
    (checkout, Relay { stop, listener })
}

#[tokio::test]
#[ignore = "requires the pinned Nomad binaries, uv and Docker on macOS arm64"]
async fn real_nomad_approval_and_delivery() {
    disposable(Rehearsal::Delivery).await;
}

#[tokio::test]
#[ignore = "requires the pinned Nomad binaries, uv and Docker on macOS arm64"]
async fn real_nomad_approval_with_device_login() {
    disposable(Rehearsal::Device).await;
}

#[tokio::test]
#[ignore = "requires the pinned Nomad binaries, uv and Docker on macOS arm64"]
async fn real_nomad_approval_and_exec() {
    disposable(Rehearsal::Exec).await;
}

enum Rehearsal {
    Delivery,
    Device,
    Exec,
}

async fn disposable(case: Rehearsal) {
    let mut fixture = Command::new("uv")
        .args([
            "run",
            "../../scripts/test-nomad-management.py",
            "--launcher",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = fixture.stdin.take().unwrap();
    let mut output = fixture.stdout.take().unwrap();
    let run = tokio::spawn(async move {
        let fields = read_fields(&mut output).await;
        rehearse(fields, case, input, output).await;
    })
    .await;
    let exit = fixture.wait().await.unwrap();
    run.unwrap();
    assert!(exit.success());
}

async fn read_fields(output: &mut ChildStdout) -> Fields {
    let size = usize::try_from(output.read_u32().await.unwrap()).unwrap();
    assert!((1..=65536).contains(&size));
    let mut bytes = Zeroizing::new(vec![0; size]);
    output.read_exact(&mut bytes).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

struct Launch {
    broker: TestBroker,
    device: bool,
    cli: SignedCli,
    checkout: std::path::PathBuf,
    auth: warden_broker::testkit::SoftAuthenticator,
}

impl Launch {
    fn command(&self) -> Command {
        self.launch_command(false)
    }

    fn launch_command(&self, upfront: bool) -> Command {
        // The in-process test broker may open inherited OS descriptors
        // during DNS resolution. Give the CLI only standard descriptors.
        let template = self.cli.command();
        let mut command = Command::new("python3");
        for (key, value) in template.get_envs() {
            if let Some(value) = value {
                command.env(key, value);
            } else {
                command.env_remove(key);
            }
        }
        command.args(["-I","-c","import os,sys; os.closerange(3,os.sysconf('SC_OPEN_MAX')); os.execv(sys.argv[1],sys.argv[1:])"])
            .arg(template.get_program()).args(template.get_args())
            .current_dir(&self.checkout).kill_on_drop(true);
        if self.device {
            command.env_remove("SSH_AUTH_SOCK");
        }
        if upfront {
            command.arg("request");
        }
        command.args(["launch", "--goal", "Check deployment in disposable cluster"]);
        command
    }

    async fn interrupt(&mut self, endpoint: &str) {
        use rustix::process::{Pid, Signal, kill_process};
        let child = self
            .command()
            .args(["--", "curl", "-q", "-fsS", endpoint])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let bell = self.broker.capture.next().await;
        let url = bell.url.path();
        let page = self.broker.get(url).await;
        let target = digest(&page.body);
        let started = self
            .broker
            .post_json(&format!("{url}/begin"), &json!({"target":target}))
            .await;
        assert_eq!(started.status, 200);
        kill_process(
            Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap()).unwrap(),
            Signal::INT,
        )
        .unwrap();
        let result = child.wait_with_output().await.unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(matches!(result.stdout.as_slice(), []));
        let (ceremony, credential) = TestBroker::sign(&mut self.auth, &started);
        assert_eq!(
            self.broker
                .post_json(
                    &format!("{url}/finish"),
                    &json!({"ceremony":ceremony,"credential":credential})
                )
                .await
                .status,
            409
        );
    }

    async fn decide(&mut self, url: &str, expected: &str, deny: bool) {
        let page = self.broker.get(url).await;
        assert!(page.body.contains(expected), "{expected}");
        if deny {
            assert_eq!(
                self.broker
                    .post_json(&format!("{url}/deny"), &json!({}))
                    .await
                    .status,
                200
            );
            return;
        }
        let digest = digest(&page.body);
        let started = self
            .broker
            .post_json(&format!("{url}/begin"), &json!({"target":digest}))
            .await;
        let (ceremony, credential) = TestBroker::sign(&mut self.auth, &started);
        let finished = self
            .broker
            .post_json(
                &format!("{url}/finish"),
                &json!({"ceremony":ceremony,"credential":credential}),
            )
            .await;
        assert_eq!(finished.status, 200);
    }

    async fn upfront(&mut self, jobs: &str) {
        fs::write(self.checkout.join("jobs.json"),
            r#"{"transport":"http","method":"GET","path_and_query":"/v1/jobs","headers":[],"body_b64":""}"#).unwrap();
        let args = [
            "--operation",
            "jobs.json",
            "--",
            "curl",
            "-q",
            "-fsS",
            "-H",
            "Accept:",
            "-H",
            "User-Agent:",
            jobs,
        ];
        let output = self.check(&args, &[JOBS], false).await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            json!([])
        );
    }

    async fn saved_rule(&mut self, jobs: &str) {
        let args = ["--", "curl", "-q", "-fsS", jobs];
        let child = self
            .command()
            .args(args)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let bell = self.broker.capture.next().await;
        let url = bell.url.path();
        let page = self.broker.get(url).await;
        assert!(page.body.contains(JOBS));
        let mut choice =
            json!({"target":digest(&page.body), "duration":900, "uses":5, "advance":false});
        let started = self
            .broker
            .post_json(&format!("{url}/automatic/begin"), &choice)
            .await;
        let (ceremony, credential) = TestBroker::sign(&mut self.auth, &started);
        choice["ceremony"] = json!(ceremony);
        choice["credential"] = json!(credential);
        assert_eq!(
            self.broker
                .post_json(&format!("{url}/automatic/finish"), &choice)
                .await
                .status,
            200
        );
        let first = child.wait_with_output().await.unwrap();
        assert!(first.status.success());
        let returned = serde_json::from_slice::<serde_json::Value>(&first.stdout).unwrap();
        assert!(returned.as_array().is_some_and(Vec::is_empty));
        let repeated = self.check(&args, &[], false).await;
        assert!(repeated.stdout.iter().eq(&first.stdout));
        // Keep several uses available. Only the changed request target
        // should explain why the next launch needs an owner decision.
        self.check(
            &[
                "--",
                "curl",
                "-q",
                "-fsS",
                &format!("{jobs}?prefix=changed"),
            ],
            &["GET /v1/jobs?prefix=changed"],
            true,
        )
        .await;
        let listing = self.broker.get("/grants/live").await.json();
        assert_eq!(listing["proxy_rules"][0]["remaining"], 4);
    }

    async fn check(
        &mut self,
        args: &[&str],
        expected: &[&str],
        deny: bool,
    ) -> std::process::Output {
        let mut command = self.launch_command(args.first() == Some(&"--operation"));
        command.args(args);
        let run = command.output();
        tokio::pin!(run);
        let mut decisions = 0;
        let result = loop {
            tokio::select! {
                out=&mut run => break out.unwrap(),
                bell=self.broker.capture.next()=>{
                    self.decide(bell.url.path(),expected[decisions],deny).await;
                    decisions+=1;
                }
            }
        };
        let operation = args.get(1).copied().unwrap_or("launch");
        assert_eq!(decisions, expected.len(), "{operation} {}", result.status);
        if deny {
            assert!(!result.status.success());
            assert!(matches!(result.stdout.as_slice(), []));
        } else {
            assert!(result.status.success(), "{operation} {}", result.status);
        }
        result
    }

    async fn get(&mut self, url: &str, expected: &str) -> serde_json::Value {
        let out = self
            .check(&["--", "curl", "-q", "-fsS", url], &[expected], false)
            .await;
        serde_json::from_slice(&out.stdout).unwrap()
    }
}

fn digest(page: &str) -> &str {
    page.split_once("data-target=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
}

const PLAN: &str = "PUT /v1/job/demo/plan";
const STOP: [&str; 3] = ["GET /v1/jobs?", "GET /v1/job/demo?", "DELETE /v1/job/demo?"];
const JOBS: &str = "GET /v1/jobs";

async fn rehearse(fields: Fields, case: Rehearsal, input: ChildStdin, output: ChildStdout) {
    let origin = fields["origin"].as_str().to_owned();
    let broker = TestBroker::new().await;
    broker.clock.follow_system();
    let (cli, device) = match case {
        Rehearsal::Device => (
            // The shared fixture's signer is neither enrolled nor exposed to this CLI.
            SignedCli::new(&warden_broker::test_keys::random_key(
                ssh_key::Algorithm::Ed25519,
            )),
            Some(broker.enroll_nomad_device(fields).await),
        ),
        Rehearsal::Delivery | Rehearsal::Exec => (
            SignedCli::new(&broker.enroll_nomad_launcher(fields).await),
            None,
        ),
    };
    let auth = broker.enroll_soft_passkey().await;
    let (checkout, relay) = serve(&broker, &cli, device.as_ref()).await;
    let session = Launch {
        broker,
        device: device.is_some(),
        cli,
        checkout,
        auth,
    };
    let run = tokio::spawn(exercise(
        session,
        origin,
        matches!(case, Rehearsal::Exec),
        input,
        output,
    ))
    .await;
    drop(relay.stop);
    relay.listener.await.unwrap();
    run.unwrap();
}

async fn exercise(
    mut session: Launch,
    origin: String,
    exec: bool,
    mut input: ChildStdin,
    mut output: ChildStdout,
) {
    let jobs = format!("{origin}/v1/jobs");
    let mut job: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../../scripts/nomad-test-job.json"
    ))
    .unwrap();
    if exec {
        job["Job"]["TaskGroups"][0]["Tasks"][0]["Config"] =
            json!({"command":"/bin/sleep","args":["120"]});
    }
    fs::write(
        session.checkout.join("job.json"),
        serde_json::to_vec(&job).unwrap(),
    )
    .unwrap();
    let mut deploy = vec!["--input", "job.json", "--deploy-index", "0"];
    if exec {
        deploy.extend(["--", "nomad"]);
        session.check(&deploy, &[PLAN], false).await;
        input.write_all(b"R").await.unwrap();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(25), output.read_u8())
                .await
                .unwrap()
                .unwrap(),
            b'R'
        );
        let list = session
            .get(&format!("{origin}/v1/allocations"), "GET /v1/allocations")
            .await;
        let id = list[0]["ID"].as_str().unwrap();
        assert!(matches!(list[0]["ClientStatus"].as_str(), Some("running")));
        let out = session
            .check(
                &[
                    "--",
                    "nomad",
                    "alloc",
                    "exec",
                    "-i=false",
                    "-t=false",
                    "-task",
                    "app",
                    id,
                    "/bin/sh",
                    "-c",
                    "echo fixture-out; echo fixture-err >&2",
                ],
                &[
                    "GET /v1/allocations?",
                    "GET /v1/allocation/",
                    "GET /v1/node/",
                    "GET /v1/client/allocation/",
                ],
                false,
            )
            .await;
        assert!(String::from_utf8_lossy(&out.stdout).contains("fixture-out"));
        assert!(String::from_utf8_lossy(&out.stderr).contains("fixture-err"));
        session
            .check(
                &["--", "nomad", "job", "stop", "-purge", "-detach", "demo"],
                &STOP,
                false,
            )
            .await;
    } else {
        let out = session
            .check(&["--", "nomad", "status"], &[JOBS], false)
            .await;
        assert!(String::from_utf8_lossy(&out.stdout).contains("No running jobs"));
        if session.device {
            session.upfront(&jobs).await;
        }
        session.interrupt(&jobs).await;
        session
            .check(&["--", "curl", "-q", "-fsS", &jobs], &[JOBS], true)
            .await;
        deploy.extend(["--logs", "app", "--cleanup", "--", "nomad"]);
        let out = session.check(&deploy, &[PLAN, STOP[2]], false).await;
        assert!(String::from_utf8_lossy(&out.stdout).contains("warden-fixture-ok"));
    }
    assert!(
        session
            .get(&jobs, JOBS)
            .await
            .as_array()
            .is_some_and(Vec::is_empty)
    );
    if !exec {
        session.saved_rule(&jobs).await;
    }
}
