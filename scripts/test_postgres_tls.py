"""Exercise managed PostgreSQL transport using a disposable loopback-only server."""

import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

import psycopg
import test_migrate_postgres
import migrate_postgres


class ManagedPostgres(unittest.TestCase):
    def test_verified_server(self):
        binary = Path(os.environ["WARDEN_TEST_SERVER"]).resolve()
        pg = Path(subprocess.check_output(["pg_config", "--bindir"], text=True).strip())
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = str(probe.getsockname()[1])
        env = dict(
            PATH=os.environ["PATH"],
            LC_ALL="C",
            PGUSER="warden_test",
            PGDATABASE="postgres",
            PGPORT=port,
            PGHOST="localhost",
            PGSSLMODE="disable",
            PGSSLROOTCERT=str(root / "ca.pem"),
            PGSSLCERT=str(root / "test.pem"),
            PGSSLKEY=str(root / "test.key"),
        )

        def run(*args):
            subprocess.run(
                args, cwd=root, env=env, check=True, capture_output=True, timeout=40
            )

        # Disposable certificates. Only the test client may log in over TCP.
        run(
            "openssl",
            "req",
            "-new",
            "-x509",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-subj",
            "/CN=test-ca",
            "-days",
            "1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        )
        run(
            "openssl",
            "req",
            "-new",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-subj",
            "/CN=warden_test",
            "-keyout",
            "test.key",
            "-out",
            "test.csr",
        )
        (root / "extensions").write_text("subjectAltName=DNS:localhost\n")
        run(
            "openssl",
            "x509",
            "-req",
            "-in",
            "test.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-extfile",
            "extensions",
            "-days",
            "1",
            "-out",
            "test.pem",
        )
        (root / "test.key").chmod(0o600)
        run(
            pg / "initdb",
            "-D",
            "data",
            "-U",
            "warden_test",
            "--no-locale",
            "-E",
            "UTF8",
            "--auth-local=trust",
            "--auth-host=reject",
        )
        (root / "data/pg_hba.conf").write_text(
            "local all all trust\nhostssl all warden_test 127.0.0.1/32 cert\n"
        )
        options = (
            f"-k {root} -h 127.0.0.1 -p {port} -c ssl=on "
            f"-c ssl_cert_file={root}/test.pem -c ssl_key_file={root}/test.key "
            f"-c ssl_ca_file={root}/ca.pem"
        )
        try:
            run(pg / "pg_ctl", "-D", "data", "-l", "log", "-o", options, "-w", "start")
        except subprocess.CalledProcessError:
            self.fail((root / "log").read_text()[-500:])
        self.addCleanup(run, pg / "pg_ctl", "-D", "data", "-m", "fast", "-w", "stop")

        def initialize(**overrides):
            return subprocess.run(
                [binary, "init-database"],
                env=env | overrides,
                capture_output=True,
                timeout=40,
            )

        empty = root / "empty"
        empty.touch()
        for changes in (
            {"PGHOST": "127.0.0.1"},
            {"PGSSLROOTCERT": str(empty)},
            {"PGHOSTADDR": "127.0.0.1"},
            {"PGSSLROOTCERT": ""},
        ):
            with self.subTest(changes=changes):
                refused = initialize(**changes)
                self.assertNotEqual(refused.returncode, 0)
                self.assertEqual(refused.stdout, b"")

        result = initialize()
        self.assertEqual(result.returncode, 0, result.stderr)
        name, _, setting = result.stdout.decode().strip().partition("=")
        self.assertEqual(name, "WARDEN_DEPLOYMENT")
        env[name] = setting
        run(binary, "agent", "list")
        from unittest.mock import patch

        with patch.dict(os.environ, env, clear=True):
            os.environ["PGSSLMODE"] = "verify-full"
            case = test_migrate_postgres.Migration()
            self.addCleanup(case.doCleanups)
            case.setUp()
            os.environ["PGSSLMODE"] = "disable"
            self.assertEqual(migrate_postgres.run(case.path, False)[0]["requests"], 1)
            os.environ["PGHOST"] = "127.0.0.1"
            with self.assertRaises(psycopg.OperationalError):
                migrate_postgres.run(case.path, False)


if __name__ == "__main__":
    unittest.main()
