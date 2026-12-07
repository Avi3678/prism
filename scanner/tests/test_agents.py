import json
from pathlib import Path

from prism_scanner.agents import detect, model_from_trailer
from prism_scanner.pr import Commit, PrFacts

CASES = json.loads((Path(__file__).parent / "fixtures" / "agent_prs.json").read_text())


def facts(c: dict) -> PrFacts:
    return PrFacts(changed_files=[], commits=[Commit(**x) for x in c["commits"]], author=c.get("author", ""), body=c.get("body", ""),
                   head_ref=c["head_ref"], trace_records=c.get("trace", []), base_files={})


def test_detection_is_at_least_90_percent_accurate_on_the_labelled_set():
    wrong = [(c["head_ref"], c["expect"], detect(facts(c)).agent) for c in CASES if detect(facts(c)).agent != c["expect"]]
    assert (len(CASES) - len(wrong)) / len(CASES) >= 0.9, wrong


def test_trace_records_win_and_carry_the_model():
    d = detect(facts({"head_ref": "cursor/x", "trace": [{"agent": "claude-code", "model": "claude-sonnet-5-5"}], "commits": []}))
    assert (d.agent, d.model, d.detected_by) == ("claude-code", "claude-sonnet-5-5", "agent-trace")


def test_trailers_give_agent_and_model():
    d = detect(facts({"head_ref": "f", "commits": [{"name": "A", "email": "a@x", "message": "x\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"}]}))
    assert (d.agent, d.model, d.detected_by) == ("claude-code", "claude-opus-5-5", "trailer")
    assert model_from_trailer("Claude <noreply@anthropic.com>") is None


def test_dependency_bots_and_people_are_human():
    assert detect(facts({"head_ref": "dependabot/x", "author": "dependabot[bot]", "commits": []})).agent == "human"
    assert detect(facts({"head_ref": "feature/x", "commits": [{"name": "H", "email": "h@x", "message": "m"}]})).detected_by is None
