//! Several scenes of one test that begin with the same broker, prepared once.

use std::sync::Arc;

use sqlx::PgPool;
use tempfile::TempDir;

use super::{Files, Limits, Passkey, PolicySources, TestBroker};
use crate::requests::Clock as _;
use crate::store;
use crate::testkit::ManualClock;
use crate::testkit::backend::KeptItems;

/// Each broker that this gives finds in every table of its schema the rows that the prepared one had,
/// whatever the scenes before did with them. In memory it has nothing, as after a restart: no begun
/// ceremony, no open stream, no call that waits and no doorbell. Of the fake backend, the GitHub App,
/// the services and the key that signs commits are as they were too.
///
/// The rest is as the last scene left it: the numbers that the database gives go on, and a trigger,
/// a constraint or a function that a scene made or dropped stays so. A scene undoes what it changed
/// of these.
pub struct TestScenes {
    /// Of the last broker. What that still does in the background cannot reach the database once
    /// this is closed.
    live: LivePool,
    began: i64,
    clock: Arc<ManualClock>,
    sources: PolicySources,
    items: KeptItems,
    limits: Limits,
    relay: Option<String>,
    /// The own passkey of the prepared broker. `None` if it had none: each scene then enrolls its own.
    passkey: Option<Passkey>,
    db_path: std::path::PathBuf,
    /// Deletes the files when dropped.
    _dir: Option<TempDir>,
}

/// The connections of the broker that runs, also once a scene restarted it.
pub(super) type LivePool = Arc<std::sync::Mutex<PgPool>>;

/// Copies each table that holds something to a schema next to that of the broker. A table without a
/// page never held anything, and most have none.
const KEEP: &str = "DO $$
    DECLARE
        kept text := quote_ident(current_schema() || '_kept');
        name text;
        holds boolean;
    BEGIN
        EXECUTE 'CREATE SCHEMA ' || kept;
        FOR name IN SELECT quote_ident(relname) FROM pg_class
            WHERE relnamespace = quote_ident(current_schema())::regnamespace AND relkind = 'r'
                AND pg_relation_size(oid) > 0
        LOOP
            EXECUTE 'SELECT EXISTS (SELECT 1 FROM ' || name || ')' INTO holds;
            IF holds THEN
                EXECUTE 'CREATE UNLOGGED TABLE ' || kept || '.' || name || ' AS TABLE ' || name;
            END IF;
        END LOOP;
    END $$";

/// Puts back what [`KEEP`] copied, and nothing else. Triggers and references are for what a broker
/// writes, and these rows went through them as they were written first.
const PUT_BACK: &str = "DO $$
    DECLARE
        name text;
        original regclass;
        copy regclass;
        columns text;
    BEGIN
        SET LOCAL session_replication_role = replica;
        FOR name, original, copy IN SELECT relname, oid::regclass,
                to_regclass(format('%I.%I', current_schema() || '_kept', relname))
            FROM pg_class
            WHERE relnamespace = quote_ident(current_schema())::regnamespace AND relkind = 'r'
        LOOP
            IF pg_relation_size(original) > 0 THEN
                EXECUTE format('DELETE FROM %I', name);
            END IF;
            IF copy IS NOT NULL THEN
                SELECT string_agg(quote_ident(attname), ',') INTO columns FROM pg_attribute
                    WHERE attrelid = original AND attnum > 0 AND NOT attisdropped
                        AND attgenerated = '';
                EXECUTE format('INSERT INTO %I (%s) OVERRIDING SYSTEM VALUE SELECT %s FROM %s',
                    name, columns, columns, copy);
            END IF;
        END LOOP;
    END $$";

impl TestBroker {
    /// Stop this broker and begin each scene with what it stored.
    ///
    /// # Panics
    /// If the database cannot be copied, or the broker logs in as a role of its own, which may not.
    pub async fn into_scenes(mut self) -> TestScenes {
        assert!(self.operator.is_none(), "the broker has a role of its own");
        self.finish_background().await;
        let is_enrolled = self.default_passkey.lock().await.is_some();
        sqlx::raw_sql(KEEP)
            .execute(&self.state.pool)
            .await
            .expect("copy what the broker stored");
        TestScenes {
            live: self.live.clone(),
            began: self.clock.now(),
            clock: self.clock.clone(),
            sources: PolicySources {
                fake: self.backend.clone(),
                asked: self.policy_source.clone(),
            },
            items: self.backend.kept_items(),
            limits: self.limits.clone(),
            relay: self.relay.clone(),
            passkey: is_enrolled.then(|| self.default_passkey.clone()),
            db_path: self.db_path.clone(),
            _dir: self.dir.take(),
        }
    }

    /// Wait for what the broker does in the background, such as ringing.
    async fn finish_background(&self) {
        let deadline = tokio::time::Instant::now() + crate::test_wait::HANG;
        self.state.requests.finish_at_shutdown(deadline).await;
    }
}

impl TestScenes {
    /// The broker of the next scene. That of the last one must be dropped by then. Its database
    /// sessions go on, as new ones but for the statements that they prepared.
    ///
    /// # Panics
    /// If the database cannot be put back, or any part of the setup fails.
    pub async fn next(&mut self) -> TestBroker {
        let _t = crate::testkit::timed("SCENE");
        let before = self.live.lock().expect("pool lock poisoned").clone();
        store::warm::keep(&before, &store::fixture::deployment(&self.db_path));
        before.close().await;
        let t = crate::testkit::timed("SCENE_OPEN");
        let pool = store::open(&self.db_path).await.expect("open database");
        drop(t);
        let t = crate::testkit::timed("SCENE_PUT_BACK");
        sqlx::raw_sql(PUT_BACK)
            .execute(&pool)
            .await
            .expect("put back what was stored");
        drop(t);
        self.clock.set(self.began);
        self.sources.fake.put_back(self.items.clone());
        let files = Files {
            dir: None,
            pool,
            db_path: self.db_path.clone(),
            operator: None,
            live: Some(self.live.clone()),
        };
        // Boxed, as for a restart.
        let mut broker = Box::pin(TestBroker::build(
            files,
            self.clock.clone(),
            PolicySources {
                fake: self.sources.fake.clone(),
                asked: self.sources.asked.clone(),
            },
            self.limits.clone(),
            self.relay.clone(),
        ))
        .await;
        if let Some(passkey) = &self.passkey {
            broker.default_passkey = passkey.clone();
        }
        broker
    }
}
