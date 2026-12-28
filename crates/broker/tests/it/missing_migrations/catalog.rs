//! 0013, which changes the policy catalog alone.

use super::OwnDatabase;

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
