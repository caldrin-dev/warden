//! Lab.
use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};

use warden_broker::relay::RelayLimits;
use warden_broker::test_wait::{LAB_FAULT, LAB_R, LAB_S};
use warden_broker::testkit::TestBroker;
use warden_broker::testkit::sshd::{Sshd, SshdLogin};

use super::*;

const GCM: &str = "aes256-gcm@openssh.com";

async fn transfers(buf: (u32, u32), size: usize, fault: bool) {
    LAB_S.store(buf.0, SeqCst);
    LAB_R.store(buf.1, SeqCst);
    LAB_FAULT.store(fault, SeqCst);
    let limits = RelayLimits {
        max_unauthenticated_per_ip: 10,
        stall_timeout: Duration::from_secs(2),
        wedge_timeout: Duration::from_secs(2),
        buffers: small_buffers(),
        ..RelayLimits::default()
    };
    let start = |login: &SshdLogin| Sshd::start_with_cipher(login, GCM);
    let s = key_target_started(TestBroker::new().await, &limits, start).await;
    let agents = [
        approved_agent(&s.broker, "bot").await,
        approved_agent(&s.broker, "other").await,
    ];
    let mut random = vec![0_u8; size];
    getrandom::fill(&mut random).unwrap();
    let began = Instant::now();
    let mut all = Vec::new();
    for i in 0..8 {
        let ssh = OpenSsh::new(&s.broker, s.relay, &agents[i % 2].key);
        let payload = random.clone();
        all.push(tokio::spawn(async move {
            let cipher: &[&str] = if i == 0 { &[] } else { &["-c", GCM] };
            let out = ssh.run_as(TARGET, cipher, &["cat"], &payload).await;
            out.stdout == payload
        }));
    }
    let mut whole = 0;
    for one in all {
        whole += usize::from(one.await.unwrap());
    }
    eprintln!("@@L buf {buf:?} KiB {} fault {fault}: {whole} of 8 whole in {:?}", size >> 10, began.elapsed());
}

#[tokio::test(flavor = "multi_thread")]
async fn lab_fault() {
    for size in [3840, 4096, 4352, 4608, 5120] {
        for buf in [(0, 0), (65536, 65536)] {
            transfers(buf, size << 10, false).await;
        }
    }
    for round in 0..12 {
        for size in [3840, 4096, 4352, 4608, 5120] {
            for buf in [(0, 0), (65536, 65536)] {
                if buf.0 > 0 || round < 6 { transfers(buf, size << 10, true).await; }
            }
        }
    }
}
