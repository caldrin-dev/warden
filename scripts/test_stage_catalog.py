"""Exercise the built server with synthetic Connect data and an isolated PostgreSQL socket."""

import json
import os
import subprocess
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

import psycopg
from psycopg import sql

VALUE = "synthetic-credential-value"
NOTE = "synthetic-note-not-policy"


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
        if self.server.mode in ("clean", "replaced"):
            item = {
                "id": "item1",
                "vault": {"id": "vault1"},
                "fields": [
                    {
                        "id": "field1" if self.server.mode == "clean" else "field3",
                        "type": "CONCEALED",
                        "value": "rotated-synthetic-value",
                    }
                ],
            }
        data = {
            "/v1/vaults": [{"id": "vault1", "name": "Warden"}],
            "/v1/vaults/vault1/items": [
                summary,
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
        }.get(urlsplit(self.path).path)
        self.send_response(200 if data else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())


class Catalog(unittest.TestCase):
    def test_stage(self):
        with HTTPServer(("127.0.0.1", 0), Connect) as server:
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
            "WARDEN_DB_PATH": "/unused",
            "WARDEN_AUDIT_PATH": "/unused",
            "WARDEN_OWNER_LOGIN": "owner@example.com",
            "WARDEN_PUBLIC_URL": "https://warden.example.com",
            "WARDEN_OP_CONNECT_URL": f"http://127.0.0.1:{port}",
            "WARDEN_OP_CONNECT_TOKEN": "synthetic-connect",
            "WARDEN_NOTIFY": "ntfy",
            "WARDEN_NOTIFY_NTFY_URL": "https://ntfy.example.com/topic",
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
                pg.execute("SELECT * FROM warden_catalog.entries").fetchall(),
                [
                    (
                        "item1",
                        "vault1",
                        "warden:api-secret",
                        "example",
                        {"origin": "https://api.example.com", "methods": "POST"},
                    )
                ],
            )
            self.assertEqual(
                pg.execute("SELECT * FROM warden_catalog.bindings").fetchall(),
                [("item1", "credential", "field1", "CONCEALED")],
            )
            revision = result.stdout.split()[-1]
            server.mode = "clean"
            self.assertEqual(invoke("--verify", revision).returncode, 0)
            server.mode = "replaced"
            self.assertNotEqual(invoke("--verify", revision).returncode, 0)
            server.mode = "clean"
            pg.execute(
                """UPDATE warden_catalog.entries SET policy = policy || '{"methods":"GET"}'::jsonb"""
            )
            self.assertNotEqual(invoke("--verify", revision).returncode, 0)


if __name__ == "__main__":
    unittest.main()
