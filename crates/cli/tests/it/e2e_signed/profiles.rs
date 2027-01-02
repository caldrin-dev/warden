//! warden-rrq.19: two clients sharing one home must retain independent grants.
use std::thread;

use super::{Algorithm, SignedCli, TestBroker, Window, now, text};

#[tokio::test(flavor = "multi_thread")]
async fn parallel_signing_profiles_do_not_share_or_revoke_one_anothers_grants() {
    let broker = TestBroker::without_relay().await;
    broker.clock.set(now());
    let urls = broker.spawn().await;
    let a = SignedCli::new(
        &broker
            .add_signing_agent("builder", Algorithm::Ed25519)
            .await,
    );
    let b = SignedCli::new(&broker.add_signing_agent("tester", Algorithm::Ed25519).await);
    // Each side runs at the same time as the other where neither waits for it.
    let run = &|cli: &SignedCli, profile: &str, args: &[&str]| {
        a.command()
            .env("WARDEN_PROFILE", profile)
            .env("SSH_AUTH_SOCK", &cli.agent.socket)
            .args(args)
            .output()
            .unwrap()
    };
    let login = &|cli: &SignedCli, profile: &str, name: &str| {
        run(
            cli,
            profile,
            &[
                "login",
                "--server",
                urls.api.as_str(),
                "--agent",
                name,
                "--ssh-key",
                cli.public_key.to_str().unwrap(),
            ],
        )
    };
    thread::scope(|threads| {
        for (name, cli) in [("builder", &a), ("tester", &b)] {
            threads.spawn(move || {
                let out = login(cli, name, name);
                assert!(out.status.success(), "{}", text(&out.stderr));
            });
        }
    });
    assert!(!a.config_path().exists());
    thread::scope(|threads| {
        threads.spawn(|| assert!(!login(&a, "tester", "builder").status.success()));
        for bad in ["", "../builder", "missing"] {
            let a = &a;
            threads.spawn(move || assert!(!run(a, bad, &["status"]).status.success(), "{bad}"));
        }
    });
    check_local_api_grants(&broker, &a, &b).await;
    let [first, second] = approve_both(&broker, &a, &b, &["signing"]).await;
    assert_ne!(first, second);
    let dir = a.root.path();
    std::fs::write(
        dir.join("broker.pub"),
        broker
            .backend
            .commit_signing_public_key()
            .to_openssh()
            .unwrap(),
    )
    .unwrap();
    let sign = &|cli: &SignedCli, name: &str, file: &str| {
        std::fs::write(dir.join(file),"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor a <a@example.com> 1 +0000\ncommitter a <a@example.com> 1 +0000\n\nm\n").unwrap();
        run(
            cli,
            name,
            &["-Y", "sign", "-n", "git", "-f", "broker.pub", file],
        )
    };
    thread::scope(|threads| {
        for (cli, name, own, other) in [
            (&a, "builder", &first, &second),
            (&b, "tester", &second, &first),
        ] {
            threads.spawn(move || {
                let status = run(cli, name, &["status"]);
                assert!(status.status.success(), "{}", text(&status.stderr));
                assert!(text(&status.stdout).contains(own));
                assert!(!text(&status.stdout).contains(other));
                let signed = sign(cli, name, name);
                assert!(signed.status.success(), "{}", text(&signed.stderr));
                assert!(dir.join(format!("{name}.sig")).exists());
            });
        }
    });
    assert!(!run(&a, "tester", &["status"]).status.success());
    assert!(!run(&a, "builder", &["revoke", &second]).status.success());
    assert!(run(&a, "builder", &["revoke", &first]).status.success());
    assert!(!sign(&a, "builder", "after-a").status.success());
    assert!(sign(&b, "tester", "after-b").status.success());
    let remaining = run(&b, "tester", &["status"]);
    assert!(text(&remaining.stdout).contains(&second));
}

async fn approve_both(
    broker: &TestBroker,
    a: &SignedCli,
    b: &SignedCli,
    args: &[&str],
) -> [String; 2] {
    use super::{CapturingNotifier, Stdio};
    let mut children = [("builder", a), ("tester", b)].map(|(name, cli)| {
        a.command()
            .env("WARDEN_PROFILE", name)
            .env("SSH_AUTH_SOCK", &cli.agent.socket)
            .arg("request")
            .args(args)
            .args(["--for", "15m", "--goal", "build"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    });
    for _ in &mut children {
        let token = CapturingNotifier::token(&broker.capture.next().await);
        let approved = broker.approve(&token, Window::M15).await;
        assert!(approved.status.is_success(), "{}", approved.body);
    }
    tokio::task::spawn_blocking(move || {
        children.map(|child| {
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "{}", text(&out.stderr));
            text(&out.stdout)
                .strip_prefix("approved: grant ")
                .unwrap()
                .split_once(' ')
                .unwrap()
                .0
                .to_owned()
        })
    })
    .await
    .unwrap()
}

async fn check_local_api_grants(broker: &TestBroker, a: &SignedCli, b: &SignedCli) {
    use super::{HttpsUpstream, SECRET, SECRET_NAME};
    let upstream = HttpsUpstream::start().await;
    broker
        .backend
        .set_api_secret(upstream.policy(SECRET_NAME), SECRET);
    let ids = approve_both(broker, a, b, &["api", SECRET_NAME, "--methods", "GET"]).await;
    for (idx, (name, cli)) in [("builder", a), ("tester", b)].into_iter().enumerate() {
        let status = a
            .command()
            .env("WARDEN_PROFILE", name)
            .env("SSH_AUTH_SOCK", &cli.agent.socket)
            .arg("status")
            .output()
            .unwrap();
        let output = text(&status.stdout);
        let local = output.split_once("broker grants:").unwrap().0;
        assert!(local.contains(&ids[idx]));
        assert!(!output.contains(&ids[1 - idx]));
    }
}
