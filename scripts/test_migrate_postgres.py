"""Run with PGHOST set to an isolated PostgreSQL Unix socket directory."""

import hashlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import migrate_postgres as migration
import psycopg


class Migration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "source.db"
        self.path.touch(mode=0o600)
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        self.source = db
        db.execute(
            "CREATE TABLE _sqlx_migrations(version INTEGER, checksum BLOB, success INTEGER)"
        )
        for step in sorted((migration.BROKER / "migrations").glob("*.sql")):
            db.executescript(step.read_text())
            db.execute(
                "INSERT INTO _sqlx_migrations VALUES(?,?,1)",
                (int(step.name[:4]), hashlib.sha384(step.read_bytes()).digest()),
            )
        db.executescript("""
            INSERT INTO passkeys VALUES ('key','label','{}',1,4294967295);
            INSERT INTO unwritten_audit(id,event,took_effect_at) VALUES (42,'{}',1);
            DELETE FROM unwritten_audit;
            INSERT INTO agents(name,key_hash,created_at) VALUES('reader','device:reader',1);
            INSERT INTO agents(name,auth_kind,public_key,key_fingerprint,created_at)
            VALUES ('builder','ssh-key','public','original',1);
            INSERT INTO requests(rowid,id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,created_at,expires_at)
            VALUES (17,'r','builder','f','d','{"access":{"kind":"release","repository":"Org/Repo"}}','h','approved',1,2);
            INSERT INTO automatic_rules(id,agent,repository,extras,revision,state,generation)
            VALUES('a','builder','Org/Repo','[]',1,'enabled',1);
        """)
        self.pg = psycopg.connect(sslmode="verify-full")
        self.addCleanup(self.pg.close)

    def test_dry_run_and_restored_behaviour(self):
        self.assertEqual(migration.run(self.path, False)[0]["requests"], 1)
        self.assertIsNone(
            self.pg.execute("SELECT to_regnamespace('warden')").fetchone()[0]
        )
        migration.stage(self.source, self.pg)
        query = self.pg.execute
        self.assertEqual(
            query("SELECT counter FROM passkeys").fetchone(), (4294967295,)
        )
        self.assertEqual(query("SELECT count(*) FROM audit_entries").fetchone(), (0,))
        # No client can be waiting for a request of the old broker.
        self.assertEqual(
            query("SELECT rowid,listened FROM requests").fetchone(), (17, False)
        )
        self.assertEqual(
            query("SELECT repository FROM history_repositories").fetchall(),
            [("Org/Repo",)],
        )
        query("UPDATE agents SET key_fingerprint='replaced' WHERE name='builder'")
        self.assertEqual(
            query("SELECT state FROM automatic_rules").fetchone(), ("needs_review",)
        )
        self.assertEqual(query("SELECT id FROM unwritten_audit").fetchone(), (43,))
        with self.assertRaises(psycopg.errors.UniqueViolation), self.pg.transaction():
            query("""INSERT INTO automatic_rules(id,agent,repository,extras,revision,state,generation)
                     VALUES('b','builder','org/repo','[]',1,'enabled',1)""")
        with self.assertRaises(psycopg.errors.RaiseException), self.pg.transaction():
            query("UPDATE agents SET key_hash='other' WHERE name='reader'")
        with self.assertRaises(psycopg.errors.DuplicateSchema), self.pg.transaction():
            migration.stage(self.source, self.pg)

    def test_the_copied_requests_get_what_ended_them(self):
        self.source.executescript("""
            INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,created_at,expires_at,decided_at)
            VALUES ('denied','builder','f','d1','{"access":{"kind":"ssh"}}','h1','denied',1,3,2),
                   ('expired','builder','f','d2','{"access":{"kind":"ssh"}}','h2','expired',1,3,3);
        """)
        self.assertEqual(migration.stage(self.source, self.pg)["requests"], 3)
        self.assertEqual(
            self.pg.execute("SELECT id,ended_by FROM requests ORDER BY id").fetchall(),
            [("denied", "owner"), ("expired", "no answer"), ("r", None)],
        )

    def test_a_waiting_audit_entry_is_copied_without_its_claim(self):
        self.source.execute(
            "INSERT INTO unwritten_audit(id,event,took_effect_at,claim,claimed_at)"
            " VALUES(50,'{}',7,'writer',8)"
        )
        self.source.execute(
            "INSERT INTO audit_head(id,seq,hash) VALUES(1,3,?)", ("a" * 64,)
        )
        self.assertEqual(migration.stage(self.source, self.pg)["unwritten_audit"], 1)
        query = self.pg.execute
        # `counted` is NULL, which has the broker keep the entry whatever else waits.
        self.assertEqual(
            query("SELECT * FROM unwritten_audit").fetchall(), [(50, "{}", 7, None)]
        )
        # The last entry recorded has no log until it is imported.
        cutover = migration.BROKER / "postgres" / "0009_audit_cutover.sql"
        with (
            self.assertRaisesRegex(psycopg.errors.RaiseException, "audit import"),
            self.pg.transaction(),
        ):
            query(cutover.read_text())

    def test_refuses_unknown_schema_and_damaged_history(self):
        for statement in ("CREATE TABLE unexpected(x)", "DELETE FROM _sqlx_migrations"):
            with self.subTest(statement=statement):
                self.source.execute("SAVEPOINT change")
                self.source.execute(statement)
                with self.assertRaises(migration.Refusal):
                    migration.stage(self.source, self.pg)
                self.source.execute("ROLLBACK TO change")

    def test_existing_authority_blocks_activation(self):
        audience = self.path.with_name("audience")
        audience.write_text("a" * 32 + "\n")
        migration.stage(self.source, self.pg)
        with self.assertRaises(migration.Refusal):
            migration.bind_deployment(self.pg, audience, "local")
        self.pg.execute("UPDATE automatic_rules SET state='needs_review'")
        with self.assertRaises(migration.Refusal):
            migration.bind_deployment(self.pg, audience, "stale")
        migration.bind_deployment(self.pg, audience, "local")
        self.assertEqual(
            self.pg.execute("SELECT audience,catalog FROM broker_identity").fetchone(),
            ("a" * 32, "local"),
        )

    def test_a_committed_copy_returns_its_deployment_and_keeps_the_audience(self):
        audience = self.path.with_name("audience")
        audience.write_text("a" * 32 + "\n")
        self.source.execute("UPDATE automatic_rules SET state='needs_review'")
        self.source.commit()
        self.addCleanup(self.pg.rollback)
        self.addCleanup(
            lambda: (
                self.pg.execute("DROP SCHEMA IF EXISTS warden CASCADE"),
                self.pg.commit(),
            )
        )
        counts, deployment = migration.run(self.path, True, audience, "local")
        self.assertEqual(counts["requests"], 1)
        self.assertEqual(
            self.pg.execute(
                "SELECT version,deployment,audience,catalog FROM warden.broker_identity"
            ).fetchall(),
            # The version that no release up to 0.35.0 looks for.
            [(2, deployment, "a" * 32, "local")],
        )
        for version, refused in (
            (1, psycopg.errors.CheckViolation),
            (2, psycopg.errors.UniqueViolation),
        ):
            with self.assertRaises(refused), self.pg.transaction():
                self.pg.execute(
                    "INSERT INTO warden.broker_identity(version,deployment) VALUES(%s,%s)",
                    (version, "0" * 32),
                )

    def test_the_command_prints_the_setting_of_a_committed_copy_only(self):
        audience = self.path.with_name("audience")
        audience.write_text("a" * 32 + "\n")
        self.source.execute("UPDATE automatic_rules SET state='needs_review'")
        self.source.commit()
        self.addCleanup(
            lambda: (
                self.pg.execute("DROP SCHEMA IF EXISTS warden CASCADE"),
                self.pg.commit(),
            )
        )

        def printed(*args):
            result = subprocess.run(
                [sys.executable, migration.__file__, self.path, *args],
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.splitlines()

        self.assertRegex("\n".join(printed()), r"\Averified and rolled back [^\n]*\Z")
        lines = printed("--commit", "--audience", audience, "--revision", "local")
        deployment = self.pg.execute(
            "SELECT deployment FROM warden.broker_identity"
        ).fetchone()[0]
        self.pg.rollback()
        # As the server reads it: the schema, then the id that the schema holds.
        self.assertEqual(lines[1:], [f"WARDEN_DEPLOYMENT=warden:{deployment}"])

    def test_failed_copy_leaves_no_schema(self):
        self.source.execute("INSERT INTO passkeys VALUES('bad','x',?,1,0)", ("a\0b",))
        self.source.commit()
        with self.assertRaises((psycopg.Error, ValueError)):
            migration.run(self.path, True)
        self.assertIsNone(
            self.pg.execute("SELECT to_regnamespace('warden')").fetchone()[0]
        )


if __name__ == "__main__":
    unittest.main()
