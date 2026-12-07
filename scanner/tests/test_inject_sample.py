"""The inject lane against the invoices sample app over real HTTP (127.0.0.1 only): the injectable-looking routes, and their FIXED mode."""
import pytest

from prism_scanner.lanes.probes import inject
from prism_scanner.lanes.scope import Caps
from sample_server import sample_app


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(inject.time, "sleep", lambda s: None)


def titles(url, tmp_path):
    res = inject.lane(url, {"X-Prism-Test": "true"}, Caps(), [], tmp_path / "w")
    return res, sorted(f.title for f in res.findings)


def test_the_vulnerable_sample_reflects_input_and_shows_a_sql_error_for_a_quote(monkeypatch, tmp_path):
    with sample_app(monkeypatch) as url:
        res, found = titles(url, tmp_path)
    assert found == ["A quote in ?id= on /orders breaks the database query (SQL injection risk)",
                     "Input comes back unescaped in the page (reflected XSS risk): ?q= on /search"]
    assert res.state == "ran" and {f.severity for f in res.findings} == {"medium"}  # localhost: the SQL error is medium


def test_the_fixed_sample_escapes_the_echo_and_answers_a_quote_without_an_error(monkeypatch, tmp_path):
    with sample_app(monkeypatch, FIXED="1") as url:
        res, found = titles(url, tmp_path)
    assert found == [] and res.state == "ran"
    assert any(s == "PASS" and t.startswith("reflected input: 2 parameters tried") for s, t in res.checks)
