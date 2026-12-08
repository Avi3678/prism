"""Snare Data: Supabase's own database checks (splinter), run read-only against a customer's database."""
from __future__ import annotations

from pathlib import Path

from snare_scanner.findings import Finding, Proof, fingerprint

SPLINTER_COMMIT = "cd238c833d279c22863d46d7692d6d1d4ec39f6b"
SPLINTER_SQL = Path(__file__).parent / "vendor" / "splinter" / "splinter.sql"
LEVEL_SEVERITY = {"ERROR": "high", "WARN": "medium", "INFO": "low"}


class DataCheckError(Exception):
    """A Data run failure whose message is safe to store and show (never contains the connection string)."""


def lint_to_finding(row: dict) -> Finding:
    meta = row.get("metadata") or {}
    where = ".".join(str(meta[k]) for k in ("schema", "name") if meta.get(k))
    security = "SECURITY" in (row.get("categories") or [])
    return Finding(
        fingerprint=fingerprint("database", row["cache_key"]),
        lane="security" if security else "load",
        kind="database",
        title=f"{row['title']}: {where}" if where else row["title"],
        impact=row.get("description", ""),
        severity=LEVEL_SEVERITY.get(row.get("level", ""), "low"),
        proven=False,  # a lint rule's result: Snare ran the lint query, it did not try to read or change the data
        proof_level=None,
        proofs=[Proof(kind="database_lint", summary=row.get("detail", ""), detail={"lint": row["name"], "facing": row.get("facing")})],
        locations=[],
        fix=f"See how to fix it: {row.get('remediation', '')}",
    )


ALLOWED_KEYS = {"host", "port", "user", "password", "dbname", "sslmode"}


def safe_conninfo(dsn: str, resolve=None) -> str:
    """The customer's connection string reduced to host, port, user, password and database, pinned to one public IP with TLS.
    Blocks libpq overrides (host=, hostaddr=, unix sockets) and names that resolve to private addresses."""
    import ipaddress
    import socket

    from psycopg.conninfo import conninfo_to_dict, make_conninfo
    resolve = resolve or socket.getaddrinfo
    try:
        parts = conninfo_to_dict(dsn)
    except Exception:
        raise DataCheckError("The database address is not allowed.") from None
    host = str(parts.get("host") or "")
    if set(parts) - ALLOWED_KEYS or not host or host.startswith("/") or "," in host or "hostaddr" in parts:
        raise DataCheckError("The database address is not allowed.")
    port = int(parts.get("port") or 5432)
    try:
        addrs = {a[4][0] for a in resolve(host, port, type=socket.SOCK_STREAM)}
    except Exception:
        raise DataCheckError("Could not connect to the database with the read-only login.") from None
    if not addrs or not all(ipaddress.ip_address(a).is_global for a in addrs):
        raise DataCheckError("The database address is not allowed.")
    keep = {k: parts[k] for k in ("user", "password", "dbname") if parts.get(k)}
    return make_conninfo(host=host, hostaddr=sorted(addrs)[0], port=str(port), sslmode="require", **keep)


def run_splinter(dsn: str, connect=None, resolve=None) -> list[dict]:
    if connect is None:
        import psycopg
        connect = psycopg.connect
    sql = SPLINTER_SQL.read_text("utf-8")
    pinned = safe_conninfo(dsn, resolve=resolve)
    try:
        conn = connect(pinned, connect_timeout=10, autocommit=True)  # explicit begin below
    except Exception:
        raise DataCheckError("Could not connect to the database with the read-only login.") from None
    try:
        with conn:
            conn.execute("begin")
            conn.execute("set transaction read only")
            conn.execute("set local statement_timeout = '30s'")
            with conn.cursor() as cur:
                cur.execute(sql)
                rows: list[dict] = []
                while True:
                    if cur.description:
                        cols = [d[0] for d in cur.description]
                        rows = [dict(zip(cols, r)) for r in cur.fetchall()]
                    if not cur.nextset():
                        break
            conn.execute("rollback")
        return rows
    except DataCheckError:
        raise
    except Exception:
        raise DataCheckError("The database check did not finish.") from None
