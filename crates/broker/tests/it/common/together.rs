//! Checks that a change that gives access and its audit entries exist together or not at
//! all: whichever of its entries the log refuses, or if the database refuses the commit.

use sqlx::{AssertSqlSafe, PgPool};
use warden_broker::testkit::{TestBroker, TestResponse};

/// One change that gives access.
#[derive(Clone, Copy)]
pub(crate) struct Flow<'a> {
    pub(crate) name: &'a str,
    /// The statements, and their table, that the database refuses when it commits them.
    pub(crate) commit: (&'a str, &'a str),
    /// What it changes: tables, or queries in parentheses.
    pub(crate) stored: &'a [&'a str],
    /// A part of the text of each of its entries, in their order, that no other entry has.
    pub(crate) entries: &'a [&'a str],
}

/// Any change of a row.
pub(crate) const ANY: &str = "INSERT OR UPDATE OR DELETE";

/// Whether `answer` says that the change was made. A refusal must hold an error and
/// nothing else.
pub(crate) fn told(answer: &TestResponse) -> Result<(), String> {
    if answer.status.is_success() {
        return Ok(());
    }
    if let Ok(body) = serde_json::from_str::<serde_json::Value>(&answer.body) {
        let fields: Vec<&String> = body.as_object().unwrap().keys().collect();
        assert_eq!(fields, ["error"], "{}", answer.body);
    }
    Err(format!("{}: {}", answer.status, answer.body))
}

/// What a flow stored, and which of its entries there are, written or waiting: the place
/// of each in [`Flow::entries`].
async fn found(pool: &PgPool, flow: &Flow<'_>) -> (Vec<Vec<String>>, Vec<usize>) {
    let mut rows = Vec::new();
    for stored in flow.stored {
        let all = format!("SELECT t::text FROM {stored} t ORDER BY 1");
        rows.push(
            sqlx::query_scalar(AssertSqlSafe(all))
                .fetch_all(pool)
                .await
                .unwrap(),
        );
    }
    let mut entries: Vec<String> =
        sqlx::query_scalar("SELECT line FROM audit_entries ORDER BY seq")
            .fetch_all(pool)
            .await
            .unwrap();
    let waiting: Vec<String> = sqlx::query_scalar("SELECT event FROM unwritten_audit ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap();
    entries.extend(waiting);
    let places = entries
        .iter()
        .filter_map(|entry| flow.entries.iter().position(|part| entry.contains(part)))
        .collect();
    (rows, places)
}

async fn run(pool: &PgPool, sql: String) {
    sqlx::raw_sql(AssertSqlSafe(sql))
        .execute(pool)
        .await
        .unwrap();
}

/// Make the change that `prepare` prepares with each of its entries refused in turn, then
/// with its commit refused, and then with nothing refused. A change says whether its
/// caller was told that it was made. Returns what went wrong.
pub(crate) async fn check<F: Future<Output = Result<(), String>>>(
    broker: &TestBroker,
    flow: Flow<'_>,
    mut prepare: impl AsyncFnMut() -> F,
) -> Vec<String> {
    let mut wrong = Vec::new();
    for refused in refusals(&flow) {
        let change = prepare().await;
        wrong.extend(attempt(broker, &flow, refused, change).await);
    }
    wrong
}

/// What the database refuses in one attempt.
#[derive(Clone, Copy)]
pub(crate) enum Refused<'a> {
    /// The entry with this in its text.
    Entry(&'a str),
    Commit,
    Nothing,
}

/// The attempts that [`check`] makes, in its order.
pub(crate) fn refusals<'a>(flow: &Flow<'a>) -> Vec<Refused<'a>> {
    let entries = flow.entries.iter().map(|entry| Refused::Entry(entry));
    entries.chain([Refused::Commit, Refused::Nothing]).collect()
}

/// Make `change` while the database refuses `refused`. Returns what went wrong.
pub(crate) async fn attempt(
    broker: &TestBroker,
    flow: &Flow<'_>,
    refused: Refused<'_>,
    change: impl Future<Output = Result<(), String>>,
) -> Vec<String> {
    let pool = &broker.state().pool;
    let (statements, table) = flow.commit;
    let (what, trigger) = match refused {
        Refused::Entry(entry) => (
            format!("{}, {entry} refused", flow.name),
            Some((
                "audit_entries",
                format!(
                    "CREATE TRIGGER refuse_it BEFORE INSERT ON audit_entries FOR EACH ROW \
                     WHEN (strpos(NEW.line, '{entry}') > 0) EXECUTE FUNCTION test_refuse()"
                ),
            )),
        ),
        Refused::Commit => (
            format!("{}, commit refused", flow.name),
            Some((
                table,
                format!(
                    "CREATE CONSTRAINT TRIGGER refuse_it AFTER {statements} ON {table} \
                     DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_refuse()"
                ),
            )),
        ),
        Refused::Nothing => (flow.name.to_owned(), None),
    };
    let mut wrong = Vec::new();
    let before = found(pool, flow).await;
    let made = if let Some((on, trigger)) = trigger {
        run(pool, trigger).await;
        let made = change.await;
        run(pool, format!("DROP TRIGGER refuse_it ON {on}")).await;
        if made.is_ok() {
            wrong.push(format!("{what}: the caller was told that it was made"));
        }
        false
    } else {
        if let Err(why) = change.await {
            wrong.push(format!("{what}: refused: {why}"));
        }
        true
    };
    let after = found(pool, flow).await;
    let is_right = if made {
        let mut entries = before.1.clone();
        entries.extend(0..flow.entries.len());
        after.1 == entries && before.0.iter().zip(&after.0).all(|(old, new)| old != new)
    } else {
        after == before
    };
    if !is_right {
        wrong.push(format!("{what}: {before:?} became {after:?}"));
    }
    warden_broker::audit::verify(pool).await.unwrap();
    wrong
}
