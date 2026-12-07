import json
import os

from prism_scanner.engines.access import regular_use
from prism_scanner.lanes import baseline

BASE = "http://localhost:3000"
URL = BASE + "/"


def row(path, status, body=""):
    return {"url": BASE + path, "status": status, "body": body if isinstance(body, str) else json.dumps(body)}


def test_a_refusal_that_was_there_when_recorded_is_not_a_break():
    plan = [BASE + "/invoices/4822", BASE + "/invoices/4821"]
    ru = regular_use(plan, [row("/invoices/4822", 403), row("/invoices/4821", 200, {"total": 1})],
                     [row("/invoices/4822", 403), row("/invoices/4821", 200, {"total": 2})])
    assert ru == {"state": "ok", "checked": 1, "total": 1, "broken": [], "refused_before": 1}
    assert regular_use(plan[:1], [row("/invoices/4822", 302)], [row("/invoices/4822", 403)])["refused_before"] == 1


def test_a_page_that_opened_when_recorded_and_is_refused_now_still_breaks_with_the_right_words():
    ru = regular_use([BASE + "/admin/users"], [row("/admin/users", 200)], [row("/admin/users", 403)], who="the admin account (ADMIN)")
    assert ru["state"] == "broken" and ru["broken"][0]["why"] == "refused the admin account (ADMIN)"
    gone = regular_use([BASE + "/x/1"], [], [row("/x/1", 0)], who="the member account (MEMBER)")
    assert "Prism could not replay as the member account (MEMBER)" in gone["reason"]


def test_a_saved_shape_stands_in_for_the_recorded_body():
    before = [{"url": BASE + "/api/invoices/4821", "status": 200, "shape": [".invoice", ".invoice.total"]}]
    lost = regular_use([BASE + "/api/invoices/4821"], before, [row("/api/invoices/4821", 200, {"invoice": None})])
    assert lost["state"] == "broken" and lost["broken"][0]["why"] == "lost its data"
    kept = regular_use([BASE + "/api/invoices/4821"], before, [row("/api/invoices/4821", 200, {"invoice": {"total": 5, "note": "x"}})])
    assert kept["state"] == "ok"


def test_the_store_keeps_status_and_shape_only_and_round_trips(tmp_path):
    (tmp_path / ".prism").mkdir()
    rows = [row("/api/invoices/4821", 200, {"email": "ana.billing@example.test", "total": 1250}), row("/invoices", 200, "<p>ana.billing@example.test</p>"),
            row("/gone", 0)]
    assert baseline.save(tmp_path, URL, "A", "ana@example.test", rows, set(), [])
    files = list((tmp_path / ".prism" / "baseline").glob("*.json"))
    assert len(files) == 1 and "ana.billing" not in files[0].read_text() and "1250" not in files[0].read_text()
    loaded = {r["url"]: r for r in baseline.load(tmp_path, URL, "A", "ana@example.test")}
    assert loaded[BASE + "/api/invoices/4821"] == {"url": BASE + "/api/invoices/4821", "status": 200, "shape": [".email", ".total"]}
    assert loaded[BASE + "/invoices"]["shape"] == ["#text"] and BASE + "/gone" not in loaded
    assert baseline.load(tmp_path, URL, "ADMIN", "ana@example.test") == []  # another account, another file
    assert baseline.key(URL, "A", "x") != baseline.key("http://localhost:3001/", "A", "x")


def test_a_broken_page_keeps_its_old_baseline_entry(tmp_path):
    (tmp_path / ".prism").mkdir()
    baseline.save(tmp_path, URL, "ADMIN", "ada@example.test", [row("/admin/users", 200), row("/export", 200)], set(), [])
    previous = baseline.load(tmp_path, URL, "ADMIN", "ada@example.test")
    baseline.save(tmp_path, URL, "ADMIN", "ada@example.test", [row("/admin/users", 403), row("/export", 404)], {"/admin/users"}, previous)
    now = {r["url"]: r["status"] for r in baseline.load(tmp_path, URL, "ADMIN", "ada@example.test")}
    assert now == {BASE + "/admin/users": 200, BASE + "/export": 404}  # the break stays a break next run; a page not broken takes its new answer


def test_a_linked_folder_or_a_bad_file_is_never_trusted(tmp_path):
    (tmp_path / ".prism").mkdir()
    folder = tmp_path / ".prism" / "baseline"
    folder.mkdir()
    (folder / f"{baseline.key(URL, 'A', 'u')}.json").write_text('{"version": 1, "pages": {"http://x/": {"status": "200", "shape": []}}}')
    assert baseline.load(tmp_path, URL, "A", "u") == []
    if os.name != "nt":
        other = tmp_path / "elsewhere"
        other.mkdir()
        folder.rename(tmp_path / "old")
        folder.symlink_to(other)
        assert baseline.save(tmp_path, URL, "A", "u", [row("/a/1", 200)], set(), []) is False and list(other.iterdir()) == []
