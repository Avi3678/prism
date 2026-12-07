"""One count of proven findings: the line above the verdict, the closing sentence and summary.md never disagree."""
import re

import pytest

from prism_scanner import teach
from prism_scanner.lanes.shape import LaneFinding, LaneResult
from prism_scanner.lanes.verdict import collect
from prism_scanner.local_report import Row, render, summary

NONE_SAID = re.compile(r"no proven|no findings|none found", re.I)


def finding(severity="low", confirmed="observed", lane="surface", n=0):
    return LaneFinding(f"f-000000{n}", lane, "attackers_blocked", severity, f"Missing security header {n}", "GET /", "", confirmed, "fix", f"fp{n}")


def probe(name="surface", findings=(), state="ran", kind="probe"):
    return LaneResult(name, "attackers_blocked", state, reason=None if state == "ran" else "did not finish", findings=list(findings), kind=kind,
                      tool="prism")


CRAWL = Row("Pages", "s", "needs_look", reason="did not finish", crawl={})


@pytest.mark.parametrize("rows,lanes", [
    ([], [probe(findings=[finding(n=1), finding(n=2)])]),
    ([], [probe("abuse", [finding(lane="abuse", n=1)])]),
    ([], [probe("chat_leak", [finding(lane="chat_leak", n=1)])]),
    ([], [probe(findings=[finding(n=1)]), probe("secrets", kind="scanner")]),
    ([], [probe(findings=[finding(n=1)], state="not_checked")]),
    ([CRAWL], [probe(findings=[finding(n=1)])]),
    ([Row("attacks/a.md", "s", "needs_look", reason="could not sign in")], [probe(findings=[finding(n=1)])]),
])
def test_a_run_with_a_proven_finding_never_says_there_is_none(rows, lanes):
    text = summary(rows, [], None, lanes)
    count = sum(1 for f in collect(rows, lanes, []) if teach.proof(f) == "proven")
    assert count and f"{count} proven finding" in text and not NONE_SAID.search(text), text
    shown = render("http://localhost:3000", rows, [], lanes=lanes)
    assert not re.search("no proven", shown, re.I)


def test_reported_and_unconfirmed_findings_are_not_counted_as_proven():
    lanes = [probe("secrets", [finding(confirmed="tool-reported", severity="medium", lane="secrets", n=1)], kind="scanner")]
    text = summary([], [], None, lanes)
    assert "No proven findings" in text
    assert "proven finding" not in summary([], [], None, [probe(findings=[finding(confirmed="unconfirmed", n=1)])]).replace("No proven", "")


def test_with_nothing_found_the_wording_is_what_it_was():
    assert summary([], [], None, [probe("secrets", kind="scanner")]).startswith("No proven findings. Only scanners ran")
    assert summary([], [], None, [probe("abuse")]).startswith("No findings from the abuse lane.")


def test_a_hold_counts_every_proven_finding_the_headline_counts():
    from test_local_report import leak
    rows = [Row("attacks/a.md", "s", "fail", findings=[leak()])]
    lanes = [probe(findings=[finding(n=1), finding(n=2)])]
    assert summary(rows, [], None, lanes).startswith("3 proven findings.")
    assert teach.headline(collect(rows, lanes, [])).startswith("3 proven")
