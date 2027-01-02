//! The broker logged in as its own role, which may do what the documents grant it and no more. The
//! other tests log in as an administrator, so they do not see a grant that the documents lack.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgPool};
use warden_broker::store;
use warden_broker::testkit::{
    CapturingNotifier, SoftDevice, TestBroker, TestLaunch, TestLauncher, github_app_key,
    github_payload, grant, service_role,
};
use warden_broker_proto::launch::call::Decided;
use warden_broker_proto::{AppRole, Id, Window};

use crate::common::logs::Logs;
use crate::common::own_database::OwnDatabase;
use crate::missing_migrations::without_broker_wait;
use crate::tailscale::calls::{Calls, SCOPES, devices};

const UPGRADING: &str = include_str!("../../../../docs/upgrading.md");

const CATALOG: &str = include_str!("../../postgres/0002_catalog.sql");

/// What `docs/postgres.md` of 0.38.0 granted. That release is out, so this never changes.
const GRANTS_OF_0_38: &str = "GRANT USAGE ON SCHEMA warden TO run_warden;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA warden TO run_warden;
REVOKE UPDATE, DELETE, TRUNCATE, TRIGGER ON warden.audit_entries FROM run_warden;
REVOKE DELETE ON warden.proxy_operations FROM run_warden;
REVOKE UPDATE, DELETE ON warden.proxy_closed FROM run_warden;
REVOKE INSERT, UPDATE, DELETE ON warden.proxy_launcher_policy FROM run_warden;
REVOKE DELETE, UPDATE ON warden.proxy_launches FROM run_warden;
GRANT UPDATE (end_before, confirmed_before) ON warden.proxy_launches TO run_warden;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA warden TO run_warden;
REVOKE USAGE ON SEQUENCE warden.proxy_launcher_policy_revision_seq FROM run_warden;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA warden TO run_warden;
REVOKE INSERT, UPDATE, DELETE ON warden.broker_identity FROM run_warden;
GRANT USAGE ON SCHEMA warden_catalog TO run_warden;
GRANT SELECT ON warden_catalog.entries, warden_catalog.bindings TO run_warden;";

/// What the upgrade steps in the release 0.39.0 granted, which lacked a column.
const UPGRADE_OF_0_39: &str = "GRANT SELECT, INSERT, UPDATE ON warden.trusted_apps, \
    warden.trusted_app_roles, warden.tailscale_children, warden.approver_devices TO run_warden;";

/// The migrations from 0.38.0 on, in the order of the upgrade steps.
const MIGRATIONS: [(&str, &str); 18] = [
    (
        "0012_operation_not_sent.sql",
        include_str!("../../postgres/0012_operation_not_sent.sql"),
    ),
    (
        "0013_federation_kinds.sql",
        include_str!("../../postgres/0013_federation_kinds.sql"),
    ),
    (
        "0014_approvers.sql",
        include_str!("../../postgres/0014_approvers.sql"),
    ),
    (
        "0015_tailscale_children.sql",
        include_str!("../../postgres/0015_tailscale_children.sql"),
    ),
    (
        "0016_approver_devices.sql",
        include_str!("../../postgres/0016_approver_devices.sql"),
    ),
    (
        "0017_approvals_by_device.sql",
        include_str!("../../postgres/0017_approvals_by_device.sql"),
    ),
    (
        "0018_launcher_enrolment.sql",
        include_str!("../../postgres/0018_launcher_enrolment.sql"),
    ),
    (
        "0019_app_launches.sql",
        include_str!("../../postgres/0019_app_launches.sql"),
    ),
    (
        "0020_launch_calls.sql",
        include_str!("../../postgres/0020_launch_calls.sql"),
    ),
    (
        "0021_launch_call_uses.sql",
        include_str!("../../postgres/0021_launch_call_uses.sql"),
    ),
    (
        "0022_launcher_rules.sql",
        include_str!("../../postgres/0022_launcher_rules.sql"),
    ),
    (
        "0023_cloudflare_tokens.sql",
        include_str!("../../postgres/0023_cloudflare_tokens.sql"),
    ),
    (
        "0024_cloudflare_catalog.sql",
        include_str!("../../postgres/0024_cloudflare_catalog.sql"),
    ),
    (
        "0025_left_calls.sql",
        include_str!("../../postgres/0025_left_calls.sql"),
    ),
    (
        "0026_launch_asks.sql",
        include_str!("../../postgres/0026_launch_asks.sql"),
    ),
    (
        "0027_dedupe_key_index.sql",
        include_str!("../../postgres/0027_dedupe_key_index.sql"),
    ),
    (
        "0028_agent_launch_credentials.sql",
        include_str!("../../postgres/0028_agent_launch_credentials.sql"),
    ),
    (
        "0029_request_limits.sql",
        include_str!("../../postgres/0029_request_limits.sql"),
    ),
];

/// How long a launch lives without a renewal, in seconds.
const LEASE: i64 = 900;

/// How a database came to be, and its service role to its grants.
#[derive(Debug, Clone, Copy)]
enum Made {
    /// By `init-database`, with the grants of `docs/postgres.md`.
    New,
    /// By 0.38.0, with the upgrade steps of `docs/upgrading.md` applied.
    Upgraded,
    /// By 0.38.0, with the upgrade steps as 0.39.0 had them, and then what `docs/upgrading.md` says
    /// to run on such a database.
    Repaired,
}

/// The shell commands of `docs/upgrading.md`, one for each block.
fn commands(document: &str) -> impl Iterator<Item = &str> {
    let blocks = document.split("```").skip(1).step_by(2);
    blocks.filter_map(|block| block.strip_prefix("sh\n"))
}

/// The grants that `command` gives with `-c`, as `docs/postgres.md` writes them.
fn grants_in(command: &str) -> Vec<String> {
    let command = command.replace("\\\"$runtime\\\"", "run_warden");
    let statements = command.split("-c \"").skip(1);
    statements
        .map(|rest| rest.split_once('"').expect("the end of a statement").0)
        .filter(|statement| statement.starts_with("GRANT "))
        .map(|statement| format!("{};", statement.replace("$schema.", "warden.")))
        .collect()
}

/// The command that applies the migrations in the upgrade steps from `version`.
fn steps_from(version: &str) -> &'static str {
    let heading = format!("## Upgrading from {version}\n");
    let (_, steps) = UPGRADING.split_once(&heading).expect(version);
    commands(steps)
        .find(|command| !files_in(command).is_empty())
        .expect("a command that applies a migration")
}

/// The commands that apply 0019 in the upgrade steps.
fn upgrades() -> Vec<&'static str> {
    commands(UPGRADING)
        .filter(|command| command.contains("-f 0019_app_launches.sql"))
        .collect()
}

/// Run `sql` as an administrator.
async fn run(operator: &PgPool, sql: String) {
    sqlx::raw_sql(AssertSqlSafe(sql))
        .execute(operator)
        .await
        .unwrap();
}

/// Apply the migrations to a database of 0.38.0, whose service roles are `roles`, as the upgrade
/// does.
async fn upgrade(operator: &PgPool, roles: &[String]) {
    for role in roles {
        grant(operator, role, GRANTS_OF_0_38).await;
    }
    let migrations = MIGRATIONS.map(|(file, sql)| match file {
        "0013_federation_kinds.sql" | "0024_cloudflare_catalog.sql" => {
            assert!(sql.contains("warden_catalog"));
            sql.to_owned()
        }
        _ => without_broker_wait(sql),
    });
    run(
        operator,
        format!("BEGIN; {} COMMIT;", migrations.join("\n")),
    )
    .await;
}

/// What `docs/upgrading.md` says to run on a database that has the grants of the release 0.39.0.
fn repair() -> Vec<String> {
    let (_, section) = UPGRADING
        .split_once("### If you already run 0.39.0\n")
        .expect("the repair");
    let command = commands(section).next().expect("its command");
    grants_in(command)
}

/// An empty database with a policy catalog as 0.38.0 had it, and a directory for a broker's files.
/// The upgrade changes the catalog, which the deployments of a database share. This process uses
/// that database from then on.
async fn own_database() -> (tempfile::TempDir, OwnDatabase) {
    let own = OwnDatabase::new().await;
    own.change(CATALOG).await;
    store::fixture::connect_with(own.options(None));
    (tempfile::tempdir().unwrap(), own)
}

/// A database that 0.38.0 made and that is upgraded once, with a service role for each of `ways`
/// to give the grants.
async fn of_0_38<const N: usize>(ways: [Made; N]) -> (tempfile::TempDir, PgPool, [String; N]) {
    let (dir, own) = own_database().await;
    let path = dir.path().join("warden.db");
    let made = store::fixture::initialize_before(&path, MIGRATIONS[0].0).await;
    let operator = made.unwrap();
    let mut roles = ways.map(|_| String::new());
    for role in &mut roles {
        *role = own.service_role().await.to_string();
    }
    upgrade(&operator, &roles).await;
    for (made, role) in ways.iter().zip(&roles) {
        made.grant_the_rest(&operator, role).await;
    }
    (dir, operator, roles)
}

impl Made {
    /// Such a database, in a directory for the broker's files, and its service role. This process
    /// uses it from then on.
    async fn database(self) -> (tempfile::TempDir, PgPool, String) {
        let (dir, operator, [role]) = match self {
            Self::New => {
                let (dir, own) = own_database().await;
                let made = store::fixture::initialize(&dir.path().join("warden.db")).await;
                let operator = made.unwrap();
                let role = service_role(&operator).await;
                drop(own);
                (dir, operator, [role])
            }
            Self::Upgraded | Self::Repaired => of_0_38([self]).await,
        };
        (dir, operator, role)
    }

    /// Give `role` what it lacks once the migrations of the upgrade are applied.
    async fn grant_the_rest(self, operator: &PgPool, role: &str) {
        match self {
            Self::New => {}
            // Unqualified in the command, which sets the search path. So does the pool.
            Self::Upgraded => {
                let grants = upgrade_grants().join(" ");
                run(operator, grants.replace("run_warden", role)).await;
            }
            Self::Repaired => {
                grant(operator, role, UPGRADE_OF_0_39).await;
                grant(operator, role, &repair().join(" ")).await;
                grant(operator, role, &later_grants().join(" ")).await;
            }
        }
    }

    /// A broker on such a database. One request at a time asks it, so it has as few sessions as
    /// serve that.
    async fn broker(self) -> TestBroker {
        TestBroker::with_sessions(2, self.broker_with_those_sessions()).await
    }

    async fn broker_with_those_sessions(self) -> TestBroker {
        let (dir, operator, role) = self.database().await;
        let broker = TestBroker::as_role(dir, operator, &role).await;
        let login: (String, bool) = sqlx::query_as(
            "SELECT current_user::text, usesuper FROM pg_user WHERE usename = current_user",
        )
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
        assert_eq!(login, (role, false));
        broker
    }
}

/// All that `role` may do in the state schema.
async fn privileges(operator: &PgPool, role: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT concat_ws(' ', p, 'on', c.relname) FROM pg_class c,
             unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','TRIGGER']) p
         WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'v')
             AND has_table_privilege($1::name, c.oid, p)
         UNION ALL
         SELECT concat_ws(' ', p, 'on', c.relname, a.attname) FROM pg_class c
             JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped,
             unnest(ARRAY['SELECT','INSERT','UPDATE']) p
         WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'v')
             AND has_column_privilege($1::name, c.oid, a.attnum, p)
         UNION ALL
         SELECT 'USAGE on ' || c.relname FROM pg_class c
         WHERE c.relnamespace = current_schema()::regnamespace
             AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege($1::name, c.oid, 'USAGE') END
         UNION ALL
         SELECT 'EXECUTE on ' || f.proname FROM pg_proc f
         WHERE f.pronamespace = current_schema()::regnamespace
             AND has_function_privilege($1::name, f.oid, 'EXECUTE')
         ORDER BY 1",
    )
    .bind(role)
    .fetch_all(operator)
    .await
    .unwrap()
}

/// Every way to a database of this release gives the service role the same.
#[tokio::test]
async fn an_upgraded_database_has_the_grants_of_a_new_one() {
    let (_dir, operator, role) = Made::New.database().await;
    let new = privileges(&operator, &role).await;
    // The upgrade is the same for both. They differ in what each role is granted after it.
    let (_dir, operator, roles) = of_0_38([Made::Upgraded, Made::Repaired]).await;
    let [upgraded, repaired] = &roles;
    let upgraded = privileges(&operator, upgraded).await;
    let repaired = privileges(&operator, repaired).await;
    assert_eq!(upgraded, new);
    assert_eq!(repaired, new);
    let limits = new.iter().filter(|may| may.contains(" on request_limits"));
    assert!(new.iter().any(|may| may == "SELECT on request_limits"));
    for privilege in limits {
        assert!(privilege.starts_with("SELECT "), "{privilege}");
    }
    // Only what the broker writes of a launch.
    let launch = new.iter().filter(|may| {
        may.starts_with("UPDATE on proxy_launches") || may.starts_with("DELETE on proxy_launches")
    });
    let columns = ["confirmed_before", "end_before", "is_open"];
    let columns = columns.map(|column| format!("UPDATE on proxy_launches {column}"));
    assert_eq!(launch.cloned().collect::<Vec<_>>(), columns);
}

/// The files that `command` applies with `-f`.
fn files_in(command: &str) -> Vec<&str> {
    let words: Vec<&str> = command.split_whitespace().collect();
    let files = words.windows(2).filter(|pair| pair[0] == "-f");
    files.map(|pair| pair[1]).collect()
}

/// The steps from each earlier version apply the same migrations and give the same grants. Those
/// from 0.38.0 are for 0.39.0, and go on with the ones from there, then from 0.41.0, from 0.44.0 and
/// from 0.45.0 and 0.46.0.
fn upgrade_grants() -> Vec<String> {
    let mut grants = grants_in(steps_from("0.38.0"));
    grants.extend(later_grants());
    grants
}

/// What the steps after those for 0.41.0 give.
fn later_grants() -> Vec<String> {
    ["0.41.0", "0.44.0", "0.45.0", "0.46.0"]
        .map(steps_from)
        .map(grants_in)
        .concat()
}

#[test]
fn every_upgrade_gives_the_same_grants() {
    let upgrades = upgrades();
    assert_eq!(upgrades.len(), 3, "{upgrades:#?}");

    let (from_0_38, from_0_39) = (steps_from("0.38.0"), steps_from("0.39.0"));

    let expected = MIGRATIONS.map(|(name, _)| name);
    for command in upgrades {
        let mut files = files_in(command);
        let mut grants = grants_in(command);
        if command == from_0_38 {
            grants.extend(later_grants());
            files.extend(files_in(from_0_39));
            files.extend(files_in(steps_from("0.41.0")));
            files.extend(files_in(steps_from("0.44.0")));
            files.extend(files_in(steps_from("0.45.0")));
            files.extend(files_in(steps_from("0.46.0")));
        }
        assert!(files.ends_with(&expected), "{command}");
        assert_eq!(grants, upgrade_grants(), "{command}");
        assert!(!grants_in(command).is_empty(), "{command}");
    }
    // The documents of 0.39.0 lacked one, so its steps give that again.
    assert_eq!(grants_in(from_0_39), repair());
}

/// What the apps may ask for.
fn enrolment() -> Value {
    json!([{"project": "33333333333333333333333333333333",
        "repository": "example/service", "permission": {"kind": "commit"}}])
}

/// How the launch of an app ends.
#[derive(Debug, Clone, Copy)]
enum End {
    Closed,
    Lapsed,
    RoleRemoved,
    AppRemoved,
}

/// End `launch` of `launcher`, and print what the broker says.
async fn end(broker: &TestBroker, launcher: &TestLauncher<'_>, launch: &TestLaunch, how: End) {
    let app = launcher.id().await;
    let said = match how {
        End::Closed => {
            let body = json!({"generation": launch.generation});
            launch.post(broker, "/v1/launch/close", &body).await.body
        }
        End::Lapsed => {
            broker.clock.advance(1);
            let ended = broker.state().requests.sweep_launches().await;
            format!("{ended:?}")
        }
        End::RoleRemoved => {
            let path = format!("/apps/{app}/roles/launcher/remove");
            broker.post_json(&path, &json!({})).await.body
        }
        End::AppRemoved => {
            let path = format!("/apps/{app}/remove");
            broker.post_json(&path, &json!({})).await.body
        }
    };
    println!("{how:?}: {said}");
}

/// Whether `launch` is over, its waiting request `asked` cancelled and its approved call `sent`
/// stopped.
async fn is_ended(broker: &TestBroker, launch: &TestLaunch, asked: &Id, sent: &Id) -> bool {
    let (is_closed, is_cancelled, is_stopped): (bool, bool, bool) = sqlx::query_as(
        "SELECT (SELECT NOT l.is_open AND EXISTS (SELECT 1 FROM proxy_closed c
                     WHERE (c.principal, c.generation) = (l.principal, l.generation))
                 FROM proxy_launches l WHERE generation = $1),
             (SELECT status = 'cancelled' FROM requests WHERE id = $2),
             (SELECT stopped FROM proxy_operations WHERE request_id = $3)",
    )
    .bind(launch.generation.as_str())
    .bind(asked.as_str())
    .bind(sent.as_str())
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    is_closed && is_cancelled && is_stopped
}

/// Register launches of trusted apps, renew them and end them in every way, each with a call that
/// waits and one that is approved.
async fn launches_of_apps(broker: &TestBroker, logs: &Logs) {
    let mut left = Vec::new();
    let may_ask = enrolment();
    for (name, how) in [
        ("closes-app", End::Closed),
        ("lapses-app", End::Lapsed),
        ("no-role-app", End::RoleRemoved),
        ("removed-app", End::AppRemoved),
    ] {
        // The owner trusts one app on the page. The rows of the others are the same.
        let launcher = if matches!(how, End::Closed) {
            TestLauncher::new(broker, name, &may_ask).await
        } else {
            TestLauncher::stored(broker, name, &may_ask).await
        };
        let launch = launcher.register(&Id::random()).await;
        broker.clock.advance(300);
        let renewed = launch.post(broker, "/v1/launch/renew", &json!({})).await;
        assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
        assert_ne!(renewed.json()["end_before"], launch.end_before);

        if matches!(how, End::Lapsed) {
            // The last second of the lease, so that neither call is over before the launch is.
            broker.clock.advance(LEASE - 1);
        }
        let path = "/repos/example/service/pulls";
        let ask = || launcher.ask_call(&launch, "POST", path, "pull_requests:write");
        let (waits, sent) = (ask().await.unwrap(), ask().await.unwrap());
        launcher.approve_call(&sent).await;

        end(broker, &launcher, &launch, how).await;
        if !is_ended(broker, &launch, &waits.request, &sent.request).await {
            left.push(how);
        }
    }
    let denied = logs.line_with("permission denied");
    assert!(left.is_empty(), "not ended: {left:?}: {denied:?}");
}

/// Have the owner approve a call of an app, and spend the approval.
async fn a_use_of_a_call(broker: &TestBroker) {
    broker.backend.set_github_app(Some(github_app_key().0));
    let may_ask = json!([{"project": "33333333333333333333333333333333",
        "repository": "example/service", "repository_id": 1001,
        "permission": {"kind": "github", "right": "issues:write"}}]);
    let launcher = TestLauncher::stored(broker, "calls-app", &may_ask).await;
    let launch = launcher.register(&Id::random()).await;
    let body = json!({"title": "a new one"}).to_string();
    let payload = github_payload("POST", "/repos/example/service/issues", "", &body);
    let asked = launch.asking(broker, &payload).await;
    let answer = launch
        .post(broker, "/v1/launch/create", &json!(asked))
        .await;
    let Ok(Decided::Waiting { operation, .. }) = serde_json::from_value(answer.json()) else {
        panic!("it does not wait: {}", answer.body);
    };
    let link = CapturingNotifier::token(&broker.capture.next().await);
    let approved = broker.approve(&link, Window::M15).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

    let handed = launcher
        .hand_over(&launch, &operation, &asked.call, &payload)
        .await;
    drop(handed.spend(broker).await.unwrap());
    let used: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM proxy_operations WHERE phase = 'consumed' AND budget = 'github'",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(used, 1);
}

/// Enroll a phone through an approval screen, and remove it.
async fn a_phone(broker: &TestBroker) {
    let screen = TestLauncher::stored(broker, "screen-app", &enrolment()).await;
    let (_, id) = SoftDevice::enrol(broker, &screen.app).await;
    let removed = broker
        .post_json(&format!("/devices/{id}/remove"), &json!({}))
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    let removed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM approver_devices WHERE removed_at IS NOT NULL")
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    assert_eq!(removed, 1);
}

/// Send an approved call to Tailscale, for which the broker makes an identity and deletes it.
async fn a_call_to_tailscale(broker: TestBroker) {
    // The notifications of what came before.
    let calls = Calls::unread_on(broker.restart().await, SCOPES).await;
    calls.read_ceiling().await;
    let answer = calls.run(&devices()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    calls.settled().await;
    calls.childless().await;
    calls.rows("child_id IS NOT NULL", 1).await;
}

/// Write to all that came with 0.39.0 as the service role of a database that was `made` so.
async fn everything_works(made: Made) {
    let logs = Logs::capture();
    let broker = made.broker().await;
    launches_of_apps(&broker, &logs).await;
    a_use_of_a_call(&broker).await;
    a_phone(&broker).await;
    // Boxed, so that the test stays small on the stack.
    Box::pin(a_call_to_tailscale(broker)).await;
    // What happens in the background fails without an answer that says so.
    assert_eq!(logs.line_with("permission denied"), None);
}

#[tokio::test]
async fn the_documented_grants_are_enough_on_a_new_database() {
    everything_works(Made::New).await;
}

#[tokio::test]
async fn the_documented_grants_are_enough_on_an_upgraded_database() {
    everything_works(Made::Upgraded).await;
}

#[tokio::test]
async fn the_documented_repair_is_enough_on_a_database_of_0_39_0() {
    everything_works(Made::Repaired).await;
}

/// The approval that gives the role again ends the launches that are still open, which here nothing
/// else has ended.
#[tokio::test]
async fn a_role_that_ran_out_is_given_again_to_an_app_that_had_a_launch() {
    let logs = Logs::capture();
    let broker = Made::Repaired.broker().await;
    let launcher = TestLauncher::new(&broker, "again-app", &enrolment()).await;
    let launch = launcher.register(&Id::random()).await;
    // As long as the role was given for, and no sweep ran meanwhile.
    broker.clock.advance(86_400);
    broker.add_agent("asks-again").await;
    let ask = launcher.app.ask(AppRole::Launcher, Window::D1);
    let (_, link) = broker.create_request("asks-again", ask).await;
    let approved = broker.approve(&link, Window::D1).await;
    let denied = logs.line_with("permission denied");
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "{}: {denied:?}",
        approved.body
    );
    let is_open: bool =
        sqlx::query_scalar("SELECT is_open FROM proxy_launches WHERE generation = $1")
            .bind(launch.generation.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    assert!(!is_open);
}

/// What the schema owner writes stays out of the broker's reach.
#[tokio::test]
async fn the_broker_cannot_change_what_a_launcher_may_ask_for() {
    let broker = Made::New.broker().await;
    let refused: Result<Value, sqlx::Error> =
        sqlx::query_scalar("DELETE FROM proxy_launcher_policy RETURNING to_jsonb(1)")
            .fetch_one(&broker.state().pool)
            .await;
    let refused = refused.unwrap_err().to_string();
    assert!(refused.contains("permission denied"), "{refused}");
}
