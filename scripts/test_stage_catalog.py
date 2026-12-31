"""Exercise the built server with synthetic Connect data and an isolated PostgreSQL socket."""

import json
import os
import subprocess
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import migrate_postgres
import psycopg
from psycopg import sql

VALUE = "synthetic-credential-value"
NOTE = "synthetic-note-not-policy"


def nomad_item():
    root = Path(__file__).resolve().parents[1] / "crates/broker"
    key = root / "src/testkit/github_app/throwaway-test-only-rsa2048-pkcs8.pem"
    ca = root / "tests/fixtures/throwaway-test-only-ca.pem"
    identity = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "-",
            "-days",
            "1",
            "-subj",
            "/CN=broker.example",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    public = {
        "origin": "https://scheduler.example.org:4646",
        "mode": "api",
        "auth_method": "native",
        "audience": "scheduler",
        "ca_pem": ca.read_text(),
        "return_body": "yes",
    }
    fields = [
        {"id": label, "label": label, "type": "STRING", "value": value}
        for label, value in public.items()
    ]
    for field_id, label, value in [
        ("client", "identity_pem", identity),
        ("signer", "jwt_key", key.read_text()),
    ]:
        fields.append(
            {"id": field_id, "label": label, "type": "CONCEALED", "value": value}
        )
    return {
        "id": "item2",
        "title": "scheduler",
        "tags": ["warden:nomad"],
        "version": 1,
        "vault": {"id": "vault1"},
        "fields": fields,
    }


class Connect(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        summary = {"id": "item1", "title": "example", "tags": ["warden:api-secret"]}
        item = {
            **summary,
            "vault": {"id": "vault1"},
            "version": 3,
            "urls": [{"href": "https://api.example.com"}],
            "fields": [
                {
                    "id": "field1",
                    "type": "CONCEALED",
                    "label": "credential",
                    "value": VALUE,
                },
                {
                    "id": "notesPlain",
                    "type": "STRING",
                    "label": "notesPlain",
                    "value": NOTE,
                },
                {"id": "field2", "type": "STRING", "label": "methods", "value": "POST"},
            ],
        }
        if self.server.mode == "bad_type":
            item["fields"][0]["type"] = "STRING"
        if self.server.mode in ("clean", "replaced", "drift"):
            item = {
                "id": "item1",
                "vault": {"id": "vault1"},
                "fields": [
                    {
                        "id": "field3" if self.server.mode == "replaced" else "field1",
                        "type": "CONCEALED",
                        "value": "rotated-synthetic-value",
                    }
                ],
            }
        data = {
            "/v1/vaults": [{"id": "vault1", "name": "Warden"}],
            "/v1/vaults/vault1/items": [
                summary,
                {"id": "item2", "title": "scheduler", "tags": ["warden:nomad"]},
                {
                    "id": "old",
                    "title": "old",
                    "tags": ["warden:github-app"],
                    "state": "ARCHIVED",
                },
                {
                    "id": "gone",
                    "title": "gone",
                    "tags": ["warden:github-release-app"],
                    "state": "DELETED",
                },
            ],
            "/v1/vaults/vault1/items/item1": item,
            "/v1/vaults/vault1/items/item2": self.server.nomad,
            "/v1/vaults/vault1/items/item3": getattr(self.server, "management", None),
        }.get(urlsplit(self.path).path)
        if self.server.mode == "drift" and data is self.server.management:
            data["version"] += 1
        self.send_response(200 if data else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())


class Catalog(unittest.TestCase):
    def test_stage(self):
        with HTTPServer(("127.0.0.1", 0), Connect) as server:
            server.nomad = nomad_item()
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                self.exercise(server)
            finally:
                server.shutdown()
                thread.join()

    def exercise(self, server):
        port = server.server_port
        database = "warden_test_" + uuid.uuid4().hex
        self.assertTrue(os.path.isabs(os.environ["PGHOST"]))
        admin = psycopg.connect(autocommit=True)
        self.addCleanup(admin.close)
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
        self.addCleanup(
            admin.execute, sql.SQL("DROP DATABASE {}").format(sql.Identifier(database))
        )
        env = {
            "PGHOST": os.environ["PGHOST"],
            "PGDATABASE": database,
            "PGPORT": str(admin.info.port),
            "PGUSER": admin.info.user,
            "WARDEN_OP_CONNECT_URL": f"http://127.0.0.1:{port}",
            "WARDEN_OP_CONNECT_TOKEN": "synthetic-connect",
            # A build for tests does not wait for an earlier broker to end.
            "TESTKIT_SETTLE_SOONER": "1",
        }
        with psycopg.connect(dbname=database, autocommit=True) as pg:
            self.assertIsNone(
                pg.execute("SELECT to_regnamespace('warden_catalog')").fetchone()[0]
            )

            def invoke(*args):
                result = subprocess.run(
                    [os.environ["WARDEN_TEST_SERVER"], "stage-catalog", *args],
                    env=env,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                for marker in (VALUE, NOTE):
                    self.assertNotIn(marker, result.stdout + result.stderr)
                return result

            server.mode = "bad_type"
            self.assertNotEqual(invoke().returncode, 0)
            server.mode = "original"
            for args in [[], ["--commit"]]:
                result = invoke(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                if not args:
                    self.assertIsNone(
                        pg.execute(
                            "SELECT to_regnamespace('warden_catalog')"
                        ).fetchone()[0]
                    )
            self.assertEqual(
                pg.execute(
                    "SELECT * FROM warden_catalog.entries ORDER BY item_id"
                ).fetchall(),
                [
                    (
                        "item1",
                        "vault1",
                        "warden:api-secret",
                        "example",
                        {"origin": "https://api.example.com", "methods": "POST"},
                    ),
                    (
                        "item2",
                        "vault1",
                        "warden:nomad",
                        "scheduler",
                        {
                            "origin": "https://scheduler.example.org:4646",
                            "mode": "api",
                            "auth_method": "native",
                            "audience": "scheduler",
                            "return_body": "yes",
                            "ca_pem": (
                                Path(__file__).resolve().parents[1]
                                / "crates/broker/tests/fixtures/throwaway-test-only-ca.pem"
                            ).read_text(),
                        },
                    ),
                ],
            )
            self.assertEqual(
                pg.execute(
                    "SELECT * FROM warden_catalog.bindings ORDER BY item_id, slot"
                ).fetchall(),
                [
                    ("item1", "credential", "field1", "CONCEALED"),
                    ("item2", "identity_pem", "client", "CONCEALED"),
                    ("item2", "jwt_key", "signer", "CONCEALED"),
                ],
            )
            revision = result.stdout.split()[-1]
            with pg.transaction():
                self.assertEqual(migrate_postgres.catalog_digest(pg), revision)
            server.mode = "clean"
            folder = tempfile.TemporaryDirectory()
            self.addCleanup(folder.cleanup)
            file = Path(folder.name) / "catalog.json"
            self.assertEqual(
                invoke("--verify", revision, "--export", file).returncode, 0
            )
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(NOTE, file.read_text())
            self.assertNotIn(VALUE, file.read_text())
            self.assertNotEqual(
                invoke("--verify", revision, "--export", file).returncode, 0
            )
            proposal = json.loads(file.read_text())
            policy = proposal["entries"]["item1"]["policy"]
            policy["credential"] = VALUE
            file.write_text(json.dumps(proposal))
            self.assertNotEqual(invoke("--from", file).returncode, 0)
            del policy["credential"]
            policy["methods"] = "GET"
            file.write_text(json.dumps(proposal))

            pg.execute("CREATE SCHEMA warden; SET search_path=warden,pg_catalog")
            steps = Path(__file__).resolve().parents[1] / "crates/broker/postgres"
            pg.execute((steps / "0001_state.sql").read_text())
            for step in sorted(steps.glob("000[3-7]_*.sql")):
                pg.execute(step.read_text())
            pg.execute(
                "INSERT INTO broker_identity VALUES (1,%s,%s,%s)",
                ("b" * 32, "a" * 32, revision),
            )
            args = ("--from", file, "--replace", revision)
            # A change needs the deployment, and once it is named every mode checks it.
            self.assertNotEqual(invoke(*args).returncode, 0)
            env["WARDEN_DEPLOYMENT"] = "warden:" + "c" * 32
            for mode in [("--verify", revision), ("--from", file), args]:
                refused = invoke(*mode)
                self.assertNotEqual(refused.returncode, 0, mode)
                self.assertIn("belongs to another deployment", refused.stderr)
            env["WARDEN_DEPLOYMENT"] = "warden:" + "b" * 32
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            file.write_text(
                file.read_text().replace('"methods":', '"methods":"POST","methods":')
            )
            self.assertNotEqual(invoke(*args).returncode, 0)
            file.write_text(json.dumps(proposal))
            pg.execute("SELECT pg_advisory_lock(hashtextextended(current_schema(),1))")
            self.assertNotEqual(invoke(*args, "--commit").returncode, 0)
            pg.execute("SELECT pg_advisory_unlock_all()")

            pg.execute(
                "INSERT INTO agents(name,key_hash,created_at) VALUES('agent','h',1)"
            )
            pg.execute(
                "INSERT INTO automatic_rules(id,agent,repository,extras,revision,state,generation) VALUES('id','agent','Org/Repo','[]',1,'enabled',1)"
            )
            self.assertNotEqual(invoke(*args, "--commit").returncode, 0)
            pg.execute("UPDATE automatic_rules SET state='needs_review'")
            dry = invoke(*args)
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            changed = invoke(*args, "--commit")
            self.assertEqual(changed.returncode, 0, changed.stderr)
            self.assertNotEqual(invoke(*args, "--commit").returncode, 0)
            self.assertNotEqual(invoke("--verify", revision).returncode, 0)
            revision = changed.stdout.split()[-1]
            self.assertEqual(revision, dry.stdout.split()[-1])
            self.assertEqual(
                pg.execute("SELECT catalog FROM broker_identity").fetchone()[0],
                revision,
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            server.mode = "replaced"
            self.assertNotEqual(invoke("--verify", revision).returncode, 0)
            server.mode = "clean"
            # Until here the state was as 0.35.0 leaves it, and now it is upgraded.
            pg.execute((steps / "0008_audit_entries.sql").read_text())
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0009_audit_cutover.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(2,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0010_one_approval_path.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(3,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0011_request_sets.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(4,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0012_operation_not_sent.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(5,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            # `stage-catalog` applied this one with 0002, so it changes nothing.
            kinds = """SELECT pg_get_constraintdef(oid) FROM pg_constraint
                WHERE conname = 'entries_kind_check'"""
            staged = pg.execute(kinds).fetchone()[0]
            self.assertIn("'warden:issuer'", staged)
            pg.execute((steps / "0013_federation_kinds.sql").read_text())
            self.assertEqual(pg.execute(kinds).fetchone()[0], staged)
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0014_approvers.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(6,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0015_tailscale_children.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(7,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0016_approver_devices.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(8,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0017_approvals_by_device.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(9,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0018_launcher_enrolment.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(10,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0019_app_launches.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(11,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0020_launch_calls.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(12,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0021_launch_call_uses.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(13,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0022_launcher_rules.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(14,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0023_cloudflare_tokens.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(15,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0024_cloudflare_catalog.sql").read_text())
            pg.execute((steps / "0025_left_calls.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(16,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0026_launch_asks.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(17,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0027_dedupe_key_index.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(18,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0028_agent_launch_credentials.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(19,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            pg.execute((steps / "0029_request_limits.sql").read_text())
            self.assertEqual(
                pg.execute("SELECT version FROM broker_identity").fetchall(), [(20,)]
            )
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            revision = self.extend(server, pg, env, invoke, revision, file, proposal)
            pg.execute(
                """UPDATE warden_catalog.entries SET policy = policy || '{"methods":"POST"}'::jsonb"""
            )
            self.assertNotEqual(invoke("--verify", revision).returncode, 0)

    def extend(self, server, pg, env, invoke, revision, file, proposal):
        # warden-2s62: one isolated management identity, no authority churn.

        env.update(WARDEN_CATALOG_REVISION=revision)
        pg.execute("UPDATE automatic_rules SET state='enabled'")
        pg.execute("""INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,created_at,expires_at)
            VALUES('request','agent','f','d','{}','t','approved',1,4102444800)""")
        pg.execute("""INSERT INTO grants(id,request_id,agent,window_secs,not_before,not_after,view)
            VALUES('grant','request','agent',3600,1,4102444800,'{}')""")
        args = ("--from", file, "--extend", revision)

        def state():
            return (
                pg.execute("SELECT * FROM broker_identity").fetchall(),
                pg.execute(
                    "SELECT * FROM warden_catalog.changes ORDER BY id"
                ).fetchall(),
            )

        original = state()
        server.management = nomad_item()
        server.management["id"] = "item3"
        client, signer = server.management["fields"][-2:]
        client["id"], signer["id"] = "tls3", "jwt3"
        policy = dict(proposal["entries"]["item2"]["policy"])
        del policy["return_body"]
        policy.update(mode="management", auth_method="manager", audience="management")
        entry = proposal["entries"]["item3"] = {
            "vault": "vault1",
            "kind": "warden:nomad",
            "name": "manager",
            "policy": policy,
            "slots": {
                "identity_pem": ["tls3", "CONCEALED"],
                "jwt_key": ["jwt3", "CONCEALED"],
            },
        }
        file.write_text(json.dumps(proposal))
        # The test fixture initially shares the client target's signing key.
        self.assertNotEqual(invoke(*args, "--commit").returncode, 0)
        signer["value"] = subprocess.run(
            [
                "openssl",
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ],
            text=True,
            capture_output=True,
            check=True,
        ).stdout
        for obj, key, value in [
            (entry, "name", "example"),
            (entry, "vault", "other"),
            (policy, "mode", "api"),
            (policy, "auth_method", "native"),
            (policy, "audience", "scheduler"),
            (entry["slots"], "jwt_key", ["tls3", "CONCEALED"]),
            (proposal["entries"]["item1"]["policy"], "methods", "POST"),
        ]:
            old = obj[key]
            obj[key] = value
            file.write_text(json.dumps(proposal))
            self.assertNotEqual(invoke(*args, "--commit").returncode, 0, key)
            obj[key] = old
        # Both altered bindings resolve to valid credentials in Connect.
        for field, slot, field_id in [
            (signer, entry["slots"]["jwt_key"], "signer"),
            (
                server.nomad["fields"][-1],
                proposal["entries"]["item2"]["slots"]["jwt_key"],
                "newid",
            ),
        ]:
            original_id = field["id"]
            field["id"] = slot[0] = field_id
            file.write_text(json.dumps(proposal))
            self.assertNotEqual(invoke(*args, "--commit").returncode, 0, field_id)
            field["id"] = slot[0] = original_id
        file.write_text(json.dumps(proposal))
        env["WARDEN_CATALOG_REVISION"] = "f" * 64
        self.assertNotEqual(invoke(*args, "--commit").returncode, 0)
        env["WARDEN_CATALOG_REVISION"] = revision

        env["WARDEN_DEPLOYMENT"] = "warden:" + "c" * 32
        self.assertNotEqual(invoke(*args, "--commit").returncode, 0)
        env["WARDEN_DEPLOYMENT"] = "warden:" + "b" * 32
        server.mode = "drift"
        self.assertNotEqual(invoke(*args, "--commit").returncode, 0)
        self.assertEqual(state(), original)
        server.mode = "clean"
        pg.execute("SELECT pg_advisory_lock(hashtextextended(current_schema(),1))")
        self.assertNotEqual(invoke(*args, "--commit").returncode, 0)
        pg.execute("SELECT pg_advisory_unlock_all()")
        dry = invoke(*args)
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertEqual(state(), original)
        self.assertEqual(invoke("--verify", revision).returncode, 0)
        with ThreadPoolExecutor(max_workers=2) as workers:
            attempts = [workers.submit(invoke, *args, "--commit") for _ in range(2)]
            results = [attempt.result() for attempt in attempts]
        winners = [result for result in results if result.returncode == 0]
        self.assertEqual(len(winners), 1, [result.stderr for result in results])
        changed = winners[0]
        current = changed.stdout.split()[-1]
        self.assertEqual(current, dry.stdout.split()[-1])
        self.assertNotEqual(invoke(*args, "--commit").returncode, 0)
        self.assertEqual(invoke("--verify", current).returncode, 0)
        self.assertEqual(
            pg.execute("SELECT catalog FROM broker_identity").fetchone(), (current,)
        )
        self.assertEqual(
            pg.execute(
                "SELECT previous,revision,changed,actor FROM warden_catalog.changes ORDER BY id DESC LIMIT 1"
            ).fetchone(),
            (revision, current, ["item3"], pg.info.user),
        )
        self.assertEqual(
            pg.execute("SELECT id,state FROM automatic_rules").fetchall(),
            [("id", "enabled")],
        )
        self.assertEqual(
            pg.execute("SELECT id,revoked_at,not_after FROM grants").fetchall(),
            [("grant", None, 4102444800)],
        )
        return current


if __name__ == "__main__":
    unittest.main()
