"""The buyer-facing one-page report: plain verdict, proven issues, suspects and who reported them, the route matrix, locks, what was not
checked, run details. Static: no script, no network; print-friendly."""
import json

from test_html_report import XSS, data, finding, history

from prism_scanner import gate_info, html_report
from prism_scanner.html_report import render

MATRIX = {"routes": [
    {"method": "GET", "path": "/api/health", "source": "code", "roles": {"signed_out": "allowed", "A": "allowed", "admin": "allowed"}, "finding": None},
    {"method": "GET", "path": "/api/invoices/:id", "source": "openapi", "roles": {"signed_out": "denied", "A": "allowed", "B": "allowed", "admin": "allowed"}, "finding": "f-3c9e1a2"},
    {"method": "POST", "path": "/api/admin/users", "source": "code", "roles": {"signed_out": "denied", "A": "denied", "member": "allowed", "admin": "allowed"}, "finding": None},
    {"method": "GET", "path": "/api/export", "source": "crawl", "roles": {"signed_out": "allowed", "A": "allowed"}, "finding": None},
    {"method": "GET", "path": "/pricing", "source": "code", "roles": {"signed_out": "allowed", "A": "not_checked"}, "finding": None}],
    "public": ["/api/health", "/pricing*"], "public_changed": ["/api/export"]}
SUSPECTS = [{"id": "s-1a2b3c4", "where": "src/routes/posts.ts:42", "who": "reported by Semgrep OSS", "reason": "xss.direct-response-write: user input in a response.",
             "label": "reported by Semgrep OSS, not proven"},
            {"id": "s-9f8e7d6", "where": "POST /api/posts at src/posts.ts:12", "who": "any signed-in user", "reason": "No ownership check.", "label": "suspected by the agent, not proven"}]
LOCKS = {"count": 2, "names": ["invoice-read-by-other-account", "post-publish-needs-owner"]}


def full(**kw):
    d = data(matrix=MATRIX, **kw)
    d["lanes"].append({"name": "suspects", "line": "attackers_blocked", "kind": "scanner", "state": "not_checked", "label": "NOT CHECKED", "tool": None, "version": None,
                       "reason": "2 flaws", "note": None, "findings": 0, "more": 0, "dropped": 0, "checks": [], "suspects": SUSPECTS})
    d["lanes"][0].update(version="8.30.0")
    return d


def section(h, name):
    start = h.index(f"<h2>{name}</h2>")
    nxt = h.find("<h2>", start + 5)
    return h[start:nxt if nxt > 0 else len(h)]


def test_the_page_opens_with_a_plain_verdict_and_counts():
    h = render(full(), history(("HOLD", ["f-3c9e1a2"], "PASS")), locks=LOCKS)
    s = section(h, "Summary")
    assert "Do not ship this change yet. Prism proved 1 issue" in s and ">HOLD<" in s
    assert "<strong>2</strong> suspects not proven" in s and "<strong>2</strong> locks in security-tests/" in s and "<strong>2</strong> of 5 routes" in s
    clear = render(data(verdict={"overall": "CLEAR", "exitCode": 0, "lines": []}, findings=[]), [])
    assert "not proof that the app is secure" in section(clear, "Summary")
    inc = render(data(verdict={"overall": "INCOMPLETE", "exitCode": 3, "lines": []}, findings=[]), [])
    assert "not a clean result" in section(inc, "Summary")


def test_proven_issues_show_masked_evidence_and_suspects_show_who_reported_them():
    h = render(full(), [], locks=LOCKS)
    assert ">PROVEN<" in section(h, "Findings") and "What came back (masked)" in section(h, "Findings")
    s = section(h, "Suspects, not proven")
    assert "reported by Semgrep OSS, not proven" in s and "src/routes/posts.ts:42" in s and "suspected by the agent, not proven" in s and "s-1a2b3c4" in s
    assert "Suspects, not proven" not in render(data(), [])


def test_the_matrix_highlights_rows_where_a_lower_role_was_allowed_and_lists_public_changed():
    h = render(full(), [], locks=LOCKS)
    m = section(h, "Who can reach what")
    rows = m.split("<tr")[2:]
    flagged = [r for r in rows if 'class="flag"' in r]
    assert len(flagged) == 2 and any("/api/invoices/:id" in r for r in flagged) and any("/api/export" in r for r in flagged)
    assert not any("/api/health" in r or "/pricing" in r for r in flagged)  # public by design, not flagged
    assert "LOWER ROLE ALLOWED" in m and "f-3c9e1a2" in m and "not checked" in m
    assert "Public by design, added in this change" in m and "<code>/api/export</code>" in m
    assert "The public-by-design list changed in this change." in section(h, "Summary")
    assert m.index("/api/export") < m.index("/api/health")  # flagged rows come first
    head = m[m.index("<tr>"):m.index("</tr>")]
    assert "signed out" in head and "member" in head and ">B<" in head
    assert "Who can reach what" not in render(data(), [])


def test_the_matrix_is_cleaned_not_trusted():
    bad = {"routes": [{"path": XSS, "method": "get", "roles": {"admin": "allowed", "root": "allowed", "A": "maybe"}, "finding": XSS}, "x", {"path": 5}, {"method": "GET"}],
           "public": ["/a", 7], "public_changed": XSS}
    h = render(data(matrix=bad), [])
    assert "<b>x</b>" not in h and "<img" not in h and "root" not in section(h, "Who can reach what")
    assert gate_info.matrix(data(matrix="nope")) is None and gate_info.matrix(data(matrix={"routes": "x"})) is None
    many = {"routes": [{"method": "GET", "path": f"/r{i}", "roles": {}, "finding": None} for i in range(400)]}
    assert len(gate_info.matrix(data(matrix=many))["routes"]) == gate_info.MAX_ROUTES and gate_info.matrix(data(matrix=many))["extra"] == 100


def test_locks_are_listed_with_count_and_names_and_missing_locks_are_said():
    h = render(full(), [], locks=LOCKS)
    s = section(h, "Locks")
    assert "2 locks in security-tests/" in s and "invoice-read-by-other-account" in s and "post-publish-needs-owner" in s
    assert "No locks in security-tests/ yet" in section(render(full(), [], locks={"count": 0, "names": []}), "Locks")
    assert "<h2>Locks</h2>" not in render(full(), [])


def test_locks_are_read_from_the_folder(tmp_path):
    assert gate_info.read_locks(tmp_path) == {"count": 0, "names": []}
    d = tmp_path / "security-tests"
    d.mkdir()
    (d / "b-write.e2e.ts").write_text("// lock")
    (d / "a-read.e2e.ts").write_text("// lock")
    (d / "notes.md").write_text("x")
    (d / ".hidden.e2e.ts").write_text("x")
    (d / "sub.e2e.ts").mkdir()
    (d / "link.e2e.ts").symlink_to(d / "a-read.e2e.ts")
    assert gate_info.read_locks(tmp_path) == {"count": 2, "names": ["a-read", "b-write"]}


def test_run_details_name_the_date_commit_tools_and_versions():
    h = render(full(), history(("HOLD", ["f-3c9e1a2"], "PASS")), locks=LOCKS)
    s = section(h, "Run details")
    assert "2026-12-01T10:01:00Z" in s and "a1b2c31" in s and "gitleaks 8.30.0" in s and "gitleaks" in s and "prism 0.1" in s
    assert "not recorded" in section(render(data(), []), "Run details")


def test_it_is_print_friendly_and_still_static():
    h = render(full(), [], locks=LOCKS)
    assert "@media print" in h and "@page" in h and "break-inside:avoid" in h and ".appendix{break-before:page}" in h
    assert "<script" not in h.lower() and "<link" not in h and "<img" not in h and "url(" not in h and "https://" not in h and "<iframe" not in h
    assert "default-src 'none'" in h


def test_a_generated_report_from_a_fixture_with_a_matrix_and_locks_opens_the_built_in_way(tmp_path):
    (tmp_path / ".prism" / "report").mkdir(parents=True)
    (tmp_path / ".prism/report/report.json").write_text(json.dumps(full()))
    lock = tmp_path / "security-tests"
    lock.mkdir()
    for n in LOCKS["names"]:
        (lock / f"{n}.e2e.ts").write_text("// lock")
    seen = []
    msg, code = html_report.generate(tmp_path, [], opener=seen.append)
    page = (tmp_path / ".prism/report/index.html").read_text()
    assert code == 0 and seen and seen[0].startswith("file://") and "invoice-read-by-other-account" in page
    assert "LOWER ROLE ALLOWED" in page and "Public by design, added in this change" in page and "reported by Semgrep OSS, not proven" in page
