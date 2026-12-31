# /// script
# requires-python = ">=3.12"
# dependencies = ["psycopg[binary]==3.3.11"]
# ///
"""Stage a stopped broker's v22 SQLite snapshot in an unused PostgreSQL schema.

uv run scripts/migrate_postgres.py SNAPSHOT [--commit]
Use verified TLS or a private local socket. Never put passwords in arguments.
The default performs the complete copy and verification and rolls it back.
"""

import argparse
import hashlib
import json
import os
import re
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

# Which writer had claimed a waiting audit entry. The broker is stopped, so none has.
DROPPED = {("unwritten_audit", "claim"), ("unwritten_audit", "claimed_at")}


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
    columns = [
        r[1]
        for r in source.execute(f'PRAGMA table_info("{table}")')
        if (table, r[1]) not in DROPPED
    ]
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
    target.execute((BROKER / "postgres" / "0003_operations.sql").read_text())
    target.execute((BROKER / "postgres" / "0004_launches.sql").read_text())
    target.execute((BROKER / "postgres" / "0005_review_limits.sql").read_text())
    target.execute((BROKER / "postgres" / "0006_workflows.sql").read_text())
    target.execute((BROKER / "postgres" / "0007_proxy_rules.sql").read_text())
    target.execute((BROKER / "postgres" / "0008_audit_entries.sql").read_text())
    # Before the copy, as both are empty here. The copy brings the last entry recorded and
    # no entries, which the broker refuses until `warden-server audit import` adds them.
    target.execute((BROKER / "postgres" / "0009_audit_cutover.sql").read_text())
    target.execute("ALTER TABLE requests DISABLE TRIGGER history_repository_on_request")
    counts = {name: copy_table(source, target, name) for name in tables}
    target.execute("ALTER TABLE requests ENABLE TRIGGER history_repository_on_request")
    # After the copy, as it fills in what ended each request, which the source does not have.
    target.execute((BROKER / "postgres" / "0010_one_approval_path.sql").read_text())
    target.execute((BROKER / "postgres" / "0011_request_sets.sql").read_text())
    target.execute((BROKER / "postgres" / "0012_operation_not_sent.sql").read_text())
    # For a catalog that an earlier version staged. It changes nothing in any other.
    target.execute((BROKER / "postgres" / "0013_federation_kinds.sql").read_text())
    target.execute((BROKER / "postgres" / "0014_approvers.sql").read_text())
    target.execute((BROKER / "postgres" / "0015_tailscale_children.sql").read_text())
    target.execute((BROKER / "postgres" / "0016_approver_devices.sql").read_text())
    target.execute((BROKER / "postgres" / "0017_approvals_by_device.sql").read_text())
    target.execute((BROKER / "postgres" / "0018_launcher_enrolment.sql").read_text())
    target.execute((BROKER / "postgres" / "0019_app_launches.sql").read_text())
    target.execute((BROKER / "postgres" / "0020_launch_calls.sql").read_text())
    target.execute((BROKER / "postgres" / "0021_launch_call_uses.sql").read_text())
    target.execute((BROKER / "postgres" / "0022_launcher_rules.sql").read_text())
    target.execute((BROKER / "postgres" / "0023_cloudflare_tokens.sql").read_text())
    # As 0013: it changes only a catalog that an earlier version staged.
    target.execute((BROKER / "postgres" / "0024_cloudflare_catalog.sql").read_text())
    target.execute((BROKER / "postgres" / "0025_left_calls.sql").read_text())
    target.execute((BROKER / "postgres" / "0026_launch_asks.sql").read_text())
    target.execute((BROKER / "postgres" / "0027_dedupe_key_index.sql").read_text())
    target.execute(
        (BROKER / "postgres" / "0028_agent_launch_credentials.sql").read_text()
    )
    target.execute((BROKER / "postgres" / "0029_request_limits.sql").read_text())
    target.execute("ANALYZE requests, automatic_checks, grants")
    return counts


def catalog_digest(target):
    target.execute(
        "LOCK TABLE warden_catalog.entries, warden_catalog.bindings IN SHARE MODE"
    )
    rows = target.execute(
        "SELECT item_id,vault_id,name,kind,policy FROM warden_catalog.entries ORDER BY item_id"
    )
    # Rust hashes the fields in declaration order and each BTreeMap in key order.
    entries = {
        key: {
            "vault": vault,
            "name": name,
            "kind": kind,
            "policy": dict(sorted(policy.items())),
            "slots": {},
        }
        for key, vault, name, kind, policy in rows
    }
    if not entries:
        raise Refusal("missing catalog")
    for key, slot, field, kind in target.execute(
        "SELECT item_id,slot,field_id,field_type FROM warden_catalog.bindings ORDER BY item_id,slot"
    ):
        entries[key]["slots"][slot] = [field, kind]
    encoded = json.dumps(entries, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def bind_deployment(target, audience_path, revision):
    if (
        audience_path is None
        or audience_path.is_symlink()
        or not audience_path.is_file()
        or audience_path.stat().st_size > 64
    ):
        raise Refusal("existing broker audience required")
    audience = audience_path.read_bytes().removesuffix(b"\n")
    if not re.fullmatch(rb"[a-f0-9]{32}", audience):
        raise Refusal("invalid broker audience")
    if revision != "local":
        if not re.fullmatch(r"[a-f0-9]{64}", revision or ""):
            raise Refusal("approved catalog revision required")
        if catalog_digest(target) != revision:
            raise Refusal("unapproved catalog revision")
    # Do not silently carry a grant over to a different credential or destination.
    # Historical rows remain unchanged, including audit and revocation evidence.
    if target.execute("""
        SELECT EXISTS (SELECT FROM grants WHERE revoked_at IS NULL AND
            not_after > extract(epoch FROM transaction_timestamp()))
        OR EXISTS (SELECT FROM requests WHERE status='pending')
        OR EXISTS (SELECT FROM automatic_rules WHERE state='enabled')
        OR EXISTS (SELECT FROM native_requests WHERE state IN ('pending','approved'))
        OR EXISTS (SELECT FROM device_reads d JOIN agents a ON a.name=d.agent
            WHERE a.revoked_at IS NULL)
    """).fetchone()[0]:
        raise Refusal("retire outstanding approvals and device reads before cutover")
    deployment = secrets.token_hex(16)
    target.execute(
        "INSERT INTO broker_identity (version,deployment,audience,catalog) VALUES(20,%s,%s,%s)",
        (deployment, audience.decode("ascii"), revision),
    )
    return deployment


def run(path, commit, audience=None, revision=None):
    host = os.environ.get("PGHOST", "")
    if (
        not host
        or "," in host
        or "PGHOSTADDR" in os.environ
        or "PGSERVICE" in os.environ
    ):
        raise Refusal("set one explicit PGHOST without PGHOSTADDR or PGSERVICE")
    if not os.path.isabs(host) and (
        "/" in host
        or host.startswith("@")
        or not os.path.isabs(os.environ.get("PGSSLROOTCERT", ""))
    ):
        raise Refusal("network PostgreSQL requires a host and absolute PGSSLROOTCERT")
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise Refusal("expected a private snapshot file")
    with closing(
        sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    ) as source:
        source.execute("PRAGMA trusted_schema=OFF")
        source.execute("PRAGMA query_only=ON")
        source.execute("BEGIN")
        with (
            psycopg.connect(
                sslmode="verify-full", gssencmode="disable", autocommit=True
            ) as target,
            target.transaction(force_rollback=not commit),
        ):
            deployment = None
            counts = stage(source, target)
            if commit:
                deployment = bind_deployment(target, audience, revision)
    return counts, deployment


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--commit", action="store_true")
    parser.add_argument("--audience", type=Path)
    parser.add_argument(
        "--revision",
        help="approved catalog digest, or local for file-backed installations",
    )
    args = parser.parse_args()
    try:
        result, deployment = run(
            args.snapshot, args.commit, args.audience, args.revision
        )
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
    if deployment:
        print(f"WARDEN_DEPLOYMENT=warden:{deployment}")
