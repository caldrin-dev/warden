//! A database without 0028, which lets the launch of an agent have a credential.

use sha2::{Digest as _, Sha256};
use warden_broker_proto::Id;

use super::app_launches::refused_by;
use super::{
    AGENT_CREDENTIALS, BrokerLease, GIVING, NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_CHILDREN,
    UNDO_DEVICES, with_database,
};

const UNDO_AGENT_CREDENTIALS: &str = concat!(
    undo_agent_credentials!(),
    "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 18; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 18)"
);

#[test]
fn without_0028_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_AGENT_CREDENTIALS]);
    for args in GIVING {
        server.names(args, "0028_agent_launch_credentials.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    server.succeeds(&["approver-device", "list"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(AGENT_CREDENTIALS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0028_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(AGENT_CREDENTIALS, "already applied");
    for (undo, left) in [(UNDO_DEVICES, 7), (UNDO_CHILDREN, 6)] {
        let earlier = Server::new(&[undo]);
        earlier.refuses(AGENT_CREDENTIALS, "lacks migration 0027");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_AGENT_CREDENTIALS]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(AGENT_CREDENTIALS, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, AGENT_CREDENTIALS, "put the state schema");
    }
    assert_eq!(server.count(version), 18);
    let added = "SELECT count(*) FROM pg_attribute WHERE attname = 'key_fingerprint'
                 AND NOT attisdropped AND attrelid = 'proxy_launches'::regclass";
    assert_eq!(server.count(added), 0);
}

/// A database that 0028 is applied to and one made with it have the same.
#[test]
fn applying_0028_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_AGENT_CREDENTIALS]);
    assert_ne!(earlier.schema(), new);
    earlier.change(AGENT_CREDENTIALS);
    assert_eq!(earlier.schema(), new);
    let line = "proxy_launches key_fingerprint text YES";
    assert!(new.iter().any(|has| has.starts_with(line)), "{new:#?}");
}

/// Launches of the protocols 1 and 2 are kept, and only one of protocol 3 has a credential and the
/// key that it goes with, always both.
#[test]
fn a_launch_of_an_agent_has_a_credential_from_protocol_3_on() {
    let earlier = "INSERT INTO proxy_launches (agent, generation, session_id, project, repository,
                       target, goal, revision, origin, started, end_before, protocol)
                   SELECT 'bot', 'g' || p, 's', 'p', 'example/service', 'cluster', 'goal', 1,
                       'https://cluster.example', 1, 2, p FROM generate_series(1, 2) p";
    let server = Server::new(&[UNDO_AGENT_CREDENTIALS, earlier, AGENT_CREDENTIALS]);
    assert_eq!(server.count("SELECT count(*) FROM proxy_launches"), 2);
    with_database(&server.db(), async |pool| {
        for protocol in 1..=3_i64 {
            for (has_digest, has_print) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let digest = has_digest.then(|| hex::encode(Sha256::digest(Id::random().as_str())));
                let stored = sqlx::query(
                    "INSERT INTO proxy_launches (agent, generation, session_id, project,
                         repository, target, goal, revision, origin, started, end_before, protocol,
                         credential_hash, key_fingerprint)
                     VALUES ('bot', $1, 's', 'p', 'example/service', 'cluster', 'goal', 1,
                         'https://cluster.example', 1, 2, $2, $3, $4)",
                )
                .bind(Id::random().as_str())
                .bind(protocol)
                .bind(digest)
                .bind(has_print.then_some("SHA256:one"))
                .execute(pool)
                .await;
                let is_whole = (has_digest, has_print) == (protocol == 3, protocol == 3);
                let by = (!is_whole).then(|| "proxy_launches_kind".to_owned());
                assert_eq!(
                    refused_by(stored),
                    by,
                    "{protocol} {has_digest} {has_print}"
                );
            }
        }
    });
}
