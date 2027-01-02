//! Checks that a change that gives access and its audit entries exist together or not at
//! all: whichever of its entries the log refuses, or if the database refuses the commit.

use std::fmt::Write as _;

use sqlx::{AssertSqlSafe, PgPool, Row as _};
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
    // One statement, as each attempt asks twice.
    let mut all = String::from(
        "SELECT ARRAY(SELECT line FROM audit_entries ORDER BY seq) \
             || ARRAY(SELECT event FROM unwritten_audit ORDER BY id)",
    );
    for stored in flow.stored {
        write!(all, ", ARRAY(SELECT t::text FROM {stored} t ORDER BY 1)").unwrap();
    }
    let all = sqlx::query(AssertSqlSafe(all))
        .fetch_one(pool)
        .await
        .unwrap();
    let entries: Vec<String> = all.get(0);
    let rows = (1..=flow.stored.len()).map(|n| all.get(n)).collect();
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

/// Have the database refuse from now on what `refused_now` says: an entry of the log that has the
/// part of a text, or a commit of these `statements` on `table`. The triggers stay, as making and
/// dropping them for each attempt takes most of its time.
async fn can_refuse(pool: &PgPool, (statements, table): (&str, &str)) {
    run(
        pool,
        format!(
            "DO $make$ BEGIN
             IF to_regclass('refused_now') IS NULL THEN
                 CREATE TABLE refused_now (place TEXT NOT NULL, part TEXT NOT NULL);
                 CREATE FUNCTION refuse_now() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                     IF EXISTS (SELECT 1 FROM refused_now WHERE place = TG_TABLE_NAME
                         AND (part = '' OR strpos(to_jsonb(NEW) ->> 'line', part) > 0)) THEN
                         RAISE EXCEPTION 'storage unavailable';
                     END IF;
                     RETURN NEW;
                 END $$;
                 CREATE TRIGGER refuse_now BEFORE INSERT ON audit_entries
                     FOR EACH ROW EXECUTE FUNCTION refuse_now();
             END IF;
             IF NOT EXISTS (SELECT 1 FROM pg_trigger
                 WHERE tgrelid = '{table}'::regclass AND tgname = 'refuse_commit') THEN
                 CREATE CONSTRAINT TRIGGER refuse_commit AFTER {statements} ON {table}
                     DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_now();
             END IF;
             END $make$"
        ),
    )
    .await;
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
    let (what, place, part) = match refused {
        Refused::Entry(entry) => (
            format!("{}, {entry} refused", flow.name),
            "audit_entries",
            entry,
        ),
        Refused::Commit => (format!("{}, commit refused", flow.name), flow.commit.1, ""),
        Refused::Nothing => (flow.name.to_owned(), "", ""),
    };
    let mut wrong = Vec::new();
    let before = found(pool, flow).await;
    let made = if matches!(refused, Refused::Entry(_) | Refused::Commit) {
        can_refuse(pool, flow.commit).await;
        sqlx::query("INSERT INTO refused_now VALUES ($1, $2)")
            .bind(place)
            .bind(part)
            .execute(pool)
            .await
            .unwrap();
        let made = change.await;
        run(pool, "DELETE FROM refused_now".to_owned()).await;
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
