# /// script
# requires-python = ">=3.12"
# dependencies = ["psycopg[binary]==3.3.11"]
# ///
"""Stage a stopped broker's v22 SQLite snapshot in an unused PostgreSQL schema.

uv run scripts/migrate_postgres.py SNAPSHOT [--commit]
Use a private libpq service or local socket. Never put passwords in arguments.
The default performs the complete copy and verification and rolls it back.
"""

import argparse
import hashlib
import os
import secrets
import sqlite3
import sys
from contextlib import closing
from itertools import zip_longest
from pathlib import Path

import psycopg
from psycopg import sql

BROKER = Path(__file__).resolve().parents[1] / "crates" / "broker"
BASELINE = BROKER / "postgres" / "0001_state.sql"
ORDERED = {"requests", "grants", "automatic_checks"}
IDENTITIES = {
    **dict.fromkeys(ORDERED, "rowid"),
    "unwritten_audit": "id",
    "request_limit_history": "id",
}


class Refusal(Exception):
    """Safe diagnostics only."""


def check_source(source):
    if source.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise Refusal("SQLite integrity check failed")
    if source.execute("PRAGMA foreign_key_check").fetchone():
        raise Refusal("SQLite foreign key check failed")
    migrations = sorted((BROKER / "migrations").glob("*.sql"))
    expected = [
        (int(p.name.split("_")[0]), hashlib.sha384(p.read_bytes()).digest(), 1)
        for p in migrations
    ]
    actual = source.execute(
        "SELECT version,checksum,success FROM _sqlx_migrations ORDER BY version"
    ).fetchall()
    if actual != expected or expected[-1][0] != 22:
        raise Refusal("expected a fully migrated Warden v22 snapshot")
    schema = """SELECT type,name,tbl_name,sql FROM sqlite_schema
                WHERE tbl_name NOT IN ('_sqlx_migrations','sqlite_sequence')
                AND substr(name,1,7) <> 'sqlite_' ORDER BY type,name"""
    with closing(sqlite3.connect(":memory:")) as reference:
        for migration in migrations:
            reference.executescript(migration.read_text())
        if source.execute(schema).fetchall() != reference.execute(schema).fetchall():
            raise Refusal("unexpected SQLite schema")
        return [
            r[0]
            for r in reference.execute(
                "SELECT name FROM sqlite_schema WHERE type='table' "
                "AND name <> 'sqlite_sequence' ORDER BY rowid"
            )
        ]


def copy_table(source, target, table):
    # Names come from the bundled reference schema, never an unverified source.
    columns = [r[1] for r in source.execute(f'PRAGMA table_info("{table}")')]
    if table in ORDERED:
        columns.insert(0, "rowid")
    fields = ", ".join(f'"{name}"' for name in columns)
    relation = f'"{table}"'
    query = f"SELECT {fields} FROM {relation}"
    count = 0
    with (
        target.cursor() as cursor,
        cursor.copy(f"COPY {relation} ({fields}) FROM STDIN") as stream,
    ):
        for row in source.execute(query):
            stream.write_row(row)
            count += 1
    if table in IDENTITIES:
        key = IDENTITIES[table]
        maximum = source.execute(f"SELECT max({key}) FROM {relation}").fetchone()[0]
        if table == "unwritten_audit":
            saved = source.execute(
                "SELECT seq FROM sqlite_sequence WHERE name='unwritten_audit'"
            ).fetchall()
            if len(saved) > 1:
                raise Refusal("ambiguous audit sequence")
            if saved:
                maximum = max(maximum or 0, saved[0][0])
        target.execute(
            sql.SQL("ALTER TABLE {} ALTER COLUMN {} RESTART WITH {}").format(
                sql.Identifier(table),
                sql.Identifier(key),
                sql.Literal(max(0, maximum or 0) + 1),
            )
        )
    # Force byte ordering on both sides, including legacy NOCASE fields.
    types = {r[1]: r[2] for r in source.execute(f'PRAGMA table_info("{table}")')}

    def ordered(collation):
        terms = []
        for name in columns:
            suffix = f' COLLATE "{collation}"' if types.get(name) == "TEXT" else ""
            terms.append(f'"{name}"{suffix} NULLS FIRST')
        return query + " ORDER BY " + ", ".join(terms)

    with target.cursor(name="verify_rows") as rows:
        rows.execute(ordered("C"))
        for original, imported in zip_longest(source.execute(ordered("BINARY")), rows):
            if original != imported:
                raise Refusal(f"verification failed for {table}")
    return count


def stage(source, target):
    tables = check_source(source)
    target.execute("CREATE SCHEMA warden")
    target.execute("SET LOCAL search_path = warden, pg_catalog")
    target.execute(BASELINE.read_text())
    target.execute("ALTER TABLE requests DISABLE TRIGGER history_repository_on_request")
    counts = {name: copy_table(source, target, name) for name in tables}
    target.execute("ALTER TABLE requests ENABLE TRIGGER history_repository_on_request")
    return counts


def run(path, commit, marker=None):
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise Refusal("expected a private snapshot file")
    with closing(
        sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    ) as source:
        source.execute("PRAGMA trusted_schema=OFF")
        source.execute("PRAGMA query_only=ON")
        source.execute("BEGIN")
        with (
            psycopg.connect(sslmode="verify-full", autocommit=True) as target,
            target.transaction(force_rollback=not commit),
        ):
            counts = stage(source, target)
            if commit:
                if marker is None:
                    raise Refusal("a new deployment marker path is required")
                deployment = secrets.token_hex(16)
                target.execute("INSERT INTO broker_identity (version,deployment) VALUES(1,%s)", (deployment,))
                descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "w") as output:
                    output.write(f"warden:{deployment}\n")
                    output.flush()
                    os.fsync(output.fileno())
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--commit", action="store_true")
    parser.add_argument("--marker", type=Path)
    args = parser.parse_args()
    try:
        result = run(args.snapshot, args.commit, args.marker)
    except Refusal as error:
        sys.exit(str(error))
    except (
        sqlite3.Error,
        psycopg.Error,
        OSError,
        ValueError,
        OverflowError,
        TypeError,
    ):
        # Driver diagnostics can contain complete rows and authentication verifiers.
        sys.exit("migration failed. Inspect destination state before retrying")
    disposition = "staged" if args.commit else "verified and rolled back"
    print(f"{disposition} {sum(result.values())} rows in {len(result)} tables")
