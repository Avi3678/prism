import os

import pytest

from snare_scanner.findings import Finding, Location, Proof
from snare_scanner.lanes.shape import (ID, LaneFinding, contained, cut, finding_id, from_row, from_tool, hide, origin, row_lane,
                                       same_origin)


def leak():
    return Finding(fingerprint="fp-leak", lane="security", kind="access", title="Another account's data is readable by account B: /api/invoices/4821",
                   impact="", severity="critical", proven=True, proof_level="live",
                   proofs=[Proof(kind="live_request", summary="GET /api/invoices/4821 as account B returned A's data (2 value(s))",
                                 detail={"excerpt": '{"email": "ana.billing@example.test", "note": "pw-aaaaaa"}', "status": 200})],
                   locations=[], fix="Check that the signed-in user owns the record before returning it from /api/invoices/4821.")


def breaks():
    return Finding(fingerprint="fp-ru", lane="security", kind="access", title="Breaks regular use: account A's own /api/invoices/4821 no longer loads",
                   impact="", severity="high", proven=True, proof_level="live",
                   proofs=[Proof(kind="live_request", summary="GET /api/invoices/4821 as account A in a fresh signed-in session returned 403",
                                 detail={"before": 200, "after": 403, "path": "/api/invoices/4821"})],
                   locations=[], fix="Let the signed-in owner read their own record.")


def works_fail():
    return Finding(fingerprint="fp-works", lane="basics", kind="works", title="Regular use broken: A user can save a draft", impact="",
                   severity="high", proven=True, proof_level="live",
                   proofs=[Proof(kind="live_request", summary="Account A could not complete this journey. Failing step: click Save")],
                   locations=[], fix="Run the journey by hand.")


def secret():
    return Finding(fingerprint="fp-secret", lane="basics", kind="secret", title="Possible secret (stripe-access-token) in lib/pay.ts", impact="",
                   severity="critical", proven=True, proof_level="code",
                   proofs=[Proof(kind="committed_secret", summary="Rule stripe-access-token matched at lib/pay.ts:12.")],
                   locations=[Location(file="lib/pay.ts", line=12)], fix="Rotate it.")


class R:  # stands in for local_report.Row
    def __init__(self, path, kind="access", crawl=None):
        self.path, self.kind, self.crawl = path, kind, crawl


def test_ids_are_stable_short_and_differ_by_lane():
    a, b = finding_id("access", "fp"), finding_id("crawl", "fp")
    assert ID.fullmatch(a) and a == finding_id("access", "fp") and a != b


def test_a_replayed_leak_maps_to_the_one_shape_with_masked_evidence():
    f = from_row("access", "attacks/private-data.md", "access", leak(), ["pw-aaaaaa"])
    assert isinstance(f, LaneFinding)
    assert (f.lane, f.line, f.confirmed, f.severity) == ("access", "attackers_blocked", "replayed", "critical")
    assert f.target == "GET /api/invoices/4821 as account B" and f.attack_file == "attacks/private-data.md"
    assert "ana.****" in f.evidence and "pw-aaaaaa" not in f.evidence and "billing@" not in f.evidence
    assert f.rerun == f"snare rerun {f.id}"
    assert set(f.to_dict()) == {"id", "lane", "line", "severity", "title", "target", "evidence", "confirmed", "fix", "fingerprint", "attack_file", "attacker", "rerun"}


def test_regular_use_and_journey_findings_feed_the_regular_use_line():
    ru = from_row("crawl", "Pages reached by following links (no model)", "access", breaks(), [])
    assert ru.line == "regular_use" and ru.confirmed == "replayed" and ru.target == "GET /api/invoices/4821 as account A" and ru.attack_file is None
    j = from_row("works", "attacks/flow.md", "works", works_fail(), [])
    assert j.line == "regular_use" and j.confirmed == "tool-reported" and j.target == "journey attacks/flow.md"


def test_row_lane_names_the_lane_a_row_finding_came_from():
    assert row_lane(R("attacks/a.md"), leak()) == "access"
    assert row_lane(R("Pages reached", crawl={}), leak()) == "crawl"
    assert row_lane(R("attacks/flow.md", kind="works"), works_fail()) == "works"
    abuse = leak().model_copy(update={"kind": "abuse"})
    assert row_lane(R("attacks/ai-bill.md"), abuse) == "abuse"


def test_a_scanner_finding_is_always_tool_reported_even_when_the_tool_calls_it_proven():
    f = from_tool("secrets", "attackers_blocked", secret(), [])
    assert f.confirmed == "tool-reported" and f.target == "lib/pay.ts:12" and f.attack_file is None
    pkg = secret().model_copy(update={"locations": [Location(file="package-lock.json", package="lodash", version="4.17.15")]})
    assert from_tool("deps", "attackers_blocked", pkg, []).target == "lodash 4.17.15 (package-lock.json)"
    assert from_tool("web", "attackers_blocked", secret(), [], target="GET /.git/config").target == "GET /.git/config"


def test_hide_masks_longest_first_and_ignores_empty_values():
    assert hide("key sk-ant-test-long and sk-ant", ["sk-ant", "sk-ant-test-long", ""]) == "key **** and ****"


def test_contained_keeps_only_files_inside_the_repository(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.ts").write_text("x")
    outside = tmp_path / "outside.txt"
    outside.write_text("x")
    assert contained(repo, "src/a.ts") == "src/a.ts"
    assert contained(repo, str(repo / "src" / "a.ts")) == "src/a.ts"
    assert contained(repo, "src/not-yet.ts") == "src/not-yet.ts"
    for bad in ("/etc/passwd", "../outside.txt", str(outside), ".snare/local.env", "node_modules/x/i.js", ".git/config", "", None, "a\x00b"):
        assert contained(repo, bad) is None, bad
    if os.name != "nt":
        (repo / "link").symlink_to(tmp_path)
        assert contained(repo, "link/outside.txt") is None


def test_origins_compare_with_default_ports():
    assert origin("http://LocalHost:80/x") == "http://localhost:80" == origin("http://localhost")
    assert same_origin("https://app.example.com/a", "https://app.example.com:443/b")
    assert not same_origin("http://localhost:3000", "http://localhost:3001")
    assert not same_origin("http://localhost:3000", "not a url")


def test_cut_keeps_the_most_severe_and_counts_the_rest():
    fs = [from_tool("web", "attackers_blocked", secret().model_copy(update={"severity": s, "fingerprint": s}), []) for s in ("low", "critical", "medium")]
    kept, more = cut(fs, 2)
    assert [f.severity for f in kept] == ["critical", "medium"] and more == 1
    with pytest.raises(ValueError):
        cut(fs, 0)
