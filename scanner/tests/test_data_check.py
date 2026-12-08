from pathlib import Path

import pytest

from snare_scanner import data_check
from snare_scanner.data_check import DataCheckError, lint_to_finding, run_splinter

VENDOR = Path(data_check.__file__).parent / "vendor" / "splinter"

ROW = {
    "name": "rls_disabled_in_public", "title": "RLS Disabled in Public", "level": "ERROR", "facing": "EXTERNAL",
    "categories": ["SECURITY"], "description": "Detects tables without RLS", "detail": "Table `public.invoices` is public, but RLS has not been enabled.",
    "remediation": "https://supabase.com/docs/guides/database/database-linter?lint=0013_rls_disabled_in_public",
    "metadata": {"schema": "public", "name": "invoices", "type": "table"}, "cache_key": "rls_disabled_in_public_public_invoices",
}


def test_splinter_is_vendored_unmodified_with_its_licence():
    sql = (VENDOR / "splinter.sql").read_text()
    assert sql.startswith("set local search_path = '';") and "union all" in sql
    assert "PostgreSQL" in (VENDOR / "LICENSE").read_text()
    assert data_check.SPLINTER_COMMIT in (VENDOR / "SOURCE.md").read_text()


def test_lints_become_findings_with_splinters_own_words():
    f = lint_to_finding(ROW)
    assert f.lane == "security" and f.severity == "high" and f.kind == "database" and not f.proven and f.proof_level is None
    assert f.title == "RLS Disabled in Public: public.invoices"
    assert f.proofs[0].kind == "database_lint" and "invoices" in f.proofs[0].summary
    assert ROW["remediation"] in f.fix
    assert f.fingerprint == lint_to_finding(dict(ROW)).fingerprint
    perf = lint_to_finding({**ROW, "name": "unindexed_foreign_keys", "level": "INFO", "categories": ["PERFORMANCE"], "cache_key": "k2"})
    assert perf.lane == "load" and perf.severity == "low"


class FakeCursor:
    def __init__(self, sets):
        self.sets, self.i, self.description = sets, 0, None

    def execute(self, sql):
        self.executed = sql
        self._load()

    def _load(self):
        cols, rows = self.sets[self.i]
        self.description = [(c,) for c in cols] if cols else None
        self.rows = rows

    def nextset(self):
        if self.i + 1 >= len(self.sets):
            return None
        self.i += 1
        self._load()
        return True

    def fetchall(self):
        return self.rows

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeConn:
    def __init__(self, sets):
        self.cur, self.settings = FakeCursor(sets), []

    def cursor(self):
        return self.cur

    def execute(self, sql):
        self.settings.append(sql)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_run_splinter_reads_the_last_result_set_in_a_read_only_transaction():
    cols = list(ROW.keys())
    conn = FakeConn([(None, []), (None, []), (cols, [tuple(ROW.values())])])
    rows = run_splinter("postgresql://u:pw@db.example.com/x", connect=lambda dsn, **kw: conn, resolve=lambda h, p, **kw: [(2, 1, 6, "", ("34.120.1.2", p))])
    assert rows == [ROW]
    assert "set transaction read only" in " ".join(conn.settings).lower()
    assert "statement_timeout" in " ".join(conn.settings)


def test_connection_errors_never_reveal_the_connection_string():
    def boom(dsn, **kw):
        raise RuntimeError(f"could not connect to {dsn}")

    with pytest.raises(DataCheckError) as e:
        run_splinter("postgresql://u:topsecret@db.example.com/x", connect=boom, resolve=lambda h, p, **kw: [(2, 1, 6, "", ("34.120.1.2", p))])
    assert "topsecret" not in str(e.value) and "db.example.com" not in str(e.value)


def test_the_connection_is_pinned_to_a_public_address_with_tls():
    from snare_scanner.data_check import safe_conninfo
    public = lambda host, port, **kw: [(2, 1, 6, "", ("34.120.1.2", 5432))]
    info = safe_conninfo("postgresql://ro:pw@db.example.com:5432/postgres", resolve=public)
    assert "hostaddr=34.120.1.2" in info and "sslmode=require" in info and "host=db.example.com" in info
    private = lambda host, port, **kw: [(2, 1, 6, "", ("10.0.0.5", 5432))]
    for dsn, res in [("postgresql://ro:pw@db.example.com/postgres", private),
                     ("postgresql://ro:pw@db.example.com/postgres?host=/var/run/postgresql", public),
                     ("postgresql://ro:pw@db.example.com/postgres?hostaddr=10.0.0.5", public),
                     ("postgresql://ro:pw@/postgres", public)]:
        with pytest.raises(DataCheckError) as e:
            safe_conninfo(dsn, resolve=res)
        assert "pw" not in str(e.value)
