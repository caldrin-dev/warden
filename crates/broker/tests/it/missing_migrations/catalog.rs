//! 0013, which changes the policy catalog alone.

use sqlx::ConnectOptions as _;
use warden_broker::store::{self, fixture};

use crate::common::own_database::OwnDatabase;

/// 0024 replaces the constraint that 0013 made. What reads the database meanwhile finds the one or
/// the other, and never that 0013 is missing.
#[tokio::test]
async fn a_catalog_that_0024_changes_meanwhile_does_not_lack_0013() {
    let database = OwnDatabase::new().await;
    database
        .change(include_str!("../../../postgres/0002_catalog.sql"))
        .await;
    fixture::connect_with(database.options(None));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warden.db");
    // The look for a missing migration waits in the middle, where it reads the version.
    sqlx::raw_sql(
        "CREATE FUNCTION let_through() RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN \
             IF current_query() LIKE '%entries_kind_check%' THEN \
                 PERFORM pg_advisory_xact_lock(24); \
             END IF; \
             RETURN true; END $$; \
         ALTER TABLE broker_identity RENAME TO identity; \
         CREATE VIEW broker_identity AS SELECT * FROM identity WHERE let_through()",
    )
    .execute(&store::open(&path).await.unwrap())
    .await
    .unwrap();
    let mut holder = database.options(None).connect().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(24)")
        .execute(&mut holder)
        .await
        .unwrap();

    let changes = async {
        database.until_one_waits_for(&mut holder).await;
        for sql in [
            include_str!("../../../postgres/0024_cloudflare_catalog.sql"),
            "SELECT pg_advisory_unlock(24)",
        ] {
            sqlx::raw_sql(sql).execute(&mut holder).await.unwrap();
        }
    };
    let deployment = fixture::deployment(&path);
    let (opened, ()) = tokio::join!(store::open_migrated(&deployment), changes);
    opened.unwrap();
}

/// Every deployment of a database shares its policy catalog, so this has a database of its own.
#[tokio::test(flavor = "multi_thread")]
async fn without_0013_a_catalog_of_0_38_0_is_named_until_it_is_applied() {
    const KINDS: &str = include_str!("../../../postgres/0013_federation_kinds.sql");
    let database = OwnDatabase::new().await;
    let made = database.run(&[], &["init-database"]);
    assert!(made.status.success(), "{made:?}");
    let setting = String::from_utf8(made.stdout).unwrap();
    let settings = [
        setting.trim_end().split_once('=').unwrap(),
        ("WARDEN_PUBLIC_URL", "https://warden.example.ts.net"),
    ];
    let run = |args: &[&str]| {
        let output = database.run(&settings, args);
        let said = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        (output.status.success(), said)
    };
    // Without a catalog, as with the local backend, nothing is missing.
    let (done, said) = run(&["agent", "add", "first"]);
    assert!(done, "{said}");

    database
        .change(include_str!("../../../postgres/0002_catalog.sql"))
        .await;
    for args in [&["agent", "add", "second"][..], &["enroll"]] {
        let (done, said) = run(args);
        assert!(!done, "{said}");
        assert!(said.contains("0013_federation_kinds.sql"), "{said}");
        assert!(said.contains("Upgrading from 0.38.0"), "{said}");
    }
    let (done, said) = run(&["agent", "list"]);
    assert!(done && said.contains("first"), "{said}");
    assert!(!said.contains("second"), "{said}");

    // Again changes nothing.
    database.change(KINDS).await;
    database.change(KINDS).await;
    let (done, said) = run(&["agent", "add", "second"]);
    assert!(done, "{said}");
    let insert = async |kind: &str| {
        sqlx::query("INSERT INTO warden_catalog.entries VALUES (md5($1), 'vault', $1, $1, '{}')")
            .bind(kind)
            .execute(&database.pool)
            .await
    };
    for kind in ["warden:ssh-target", "warden:issuer", "warden:tailscale"] {
        insert(kind).await.unwrap();
    }
    let refused = insert("warden:other").await.unwrap_err().to_string();
    assert!(refused.contains("entries_kind_check"), "{refused}");
}
