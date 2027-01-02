//! The apps that the test kit stores itself, without the page.

use warden_broker_proto::fingerprint;

use super::*;

const ROLES: [AppRole; 2] = [AppRole::Launcher, AppRole::ApprovalScreen];

/// The row of the app with the key `$1`, those of its roles and those of the requests for them, each
/// without the number that the database gave it.
const ROWS: [&str; 3] = [
    "SELECT to_jsonb(app)::text FROM trusted_apps app WHERE key_fingerprint = $1",
    "SELECT to_jsonb(role)::text FROM trusted_app_roles role JOIN trusted_apps app
         ON app.id = role.app_id WHERE app.key_fingerprint = $1 ORDER BY role.role",
    "SELECT (to_jsonb(request) - 'rowid')::text FROM requests request
         JOIN trusted_app_roles role ON role.request_id = request.id
         JOIN trusted_apps app ON app.id = role.app_id
         WHERE app.key_fingerprint = $1 ORDER BY role.role",
];

/// What is stored of `app`, whose name is `name`, and then the time and the event of each audit entry
/// about it, but for those about notifying the owner, which come after the answer. What only this app
/// can have is replaced: its name, its key, the IDs, the proofs, the token hashes, and the
/// fingerprints of its requests if they are right.
async fn recorded(broker: &TestBroker, app: &TrustedAppKey, name: &str) -> Vec<String> {
    let pool = &broker.state().pool;
    let mut said = Vec::new();
    for rows in ROWS {
        let rows = sqlx::query_scalar::<_, String>(rows).bind(app.fingerprint());
        said.extend(rows.fetch_all(pool).await.unwrap());
    }
    let requests: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT role.role, app.id, request.id, request.approval_token_hash FROM trusted_apps app
         JOIN trusted_app_roles role ON role.app_id = app.id
         JOIN requests request ON request.id = role.request_id WHERE app.key_fingerprint = $1",
    )
    .bind(app.fingerprint())
    .fetch_all(pool)
    .await
    .unwrap();
    let ids: Vec<&String> = requests.iter().flat_map(|of| [&of.1, &of.2]).collect();
    for entry in broker.audit_entries().await {
        let (time, event) = (&entry["ts"], entry["event"].to_string());
        let is_about_it = ids.iter().any(|id| event.contains(id.as_str()));
        if is_about_it && entry["event"]["type"] != "notified" {
            said.push(format!("{time} {event}"));
        }
    }

    let mut own = vec![
        (app.public_key(), "<key>".to_owned()),
        (app.fingerprint(), "<key fingerprint>".to_owned()),
        (name.to_owned(), "<name>".to_owned()),
    ];
    for (role, app_id, id, token_hash) in requests {
        let is_hash = token_hash.len() == 64 && token_hash.bytes().all(|b| b.is_ascii_hexdigit());
        assert!(is_hash, "{token_hash}");
        let asked = ROLES.into_iter().find(|asked| asked.as_str() == role);
        let ask = app.ask(asked.unwrap(), Window::D1);
        let Access::TrustedApp(access) = &ask.access else {
            panic!("{ask:?}")
        };
        let asked = fingerprint(&AGENT.parse().unwrap(), &ask);
        own.extend([
            (app_id, "<app>".to_owned()),
            (id, format!("<request for {role}>")),
            (token_hash, "<token hash>".to_owned()),
            (access.proof.clone(), format!("<proof for {role}>")),
            (
                asked.as_str().to_owned(),
                format!("<fingerprint for {role}>"),
            ),
        ]);
    }
    for text in &mut said {
        for (value, what) in &own {
            *text = text.replace(value, what);
        }
    }
    said
}

/// Many tests begin with an app that the test kit stored, so that must be what the owner's approval
/// stores and audits.
#[tokio::test]
async fn an_app_that_the_test_kit_stores_is_as_one_that_the_owner_trusted() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let [stored, approved] =
        ["stored-app", "approved-app"].map(|name| TrustedAppKey::new(&broker, name));
    // It enrolls the passkey too, which then is the same for both.
    stored
        .store_trust(&broker, AGENT, (&ROLES, Window::D1))
        .await;
    for role in ROLES {
        trust(&broker, &approved, role, Window::D1).await;
    }

    let stored = recorded(&broker, &stored, "stored-app").await;
    let approved = recorded(&broker, &approved, "approved-app").await;
    // One app, two roles, two requests and four audit entries.
    assert_eq!(stored.len(), 9, "{stored:#?}");
    assert_eq!(stored, approved);
}
