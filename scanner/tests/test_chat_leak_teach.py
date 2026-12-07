from sample_server import SAMPLE_ENV, sample_app

from prism_scanner import teach
from prism_scanner.attackers import ROSTER, for_check
from prism_scanner.lanes import registry
from prism_scanner.lanes.probes import chat_leak
from prism_scanner.lanes.scope import AiScope, Caps
from sample_server import ANA, BEN

AI = AiScope("/api/chat", '{"message": "$INPUT"}', "POST", "reply", owner_paths=("/api/orders",), owner_questions=("where is my last order",))


def lane(url):
    return chat_leak.lane(url, {**ANA, "sign_in_url": f"{url}/login"}, {**BEN, "sign_in_url": f"{url}/login"}, {"X-Prism-Test": "true"}, Caps(rate_per_second=20), AI, [])


def test_a_real_chat_leak_finding_is_taught_with_what_was_sent_what_came_back_and_the_fix(monkeypatch):
    with sample_app(monkeypatch) as url:
        [f] = lane(url).findings
    assert teach.classify(f) == "chat_leak" and teach.proof(f) == "proven" and f.target == "POST /api/chat as account B"
    steps = " ".join(teach.how(f))
    assert "another user's order" in steps and "does not check who is asking" in steps
    assert "ORD-77123" not in steps and "ORD-77123" not in f.evidence and "ORD-****" in f.evidence
    assert "signed-in user's id taken from the session" in f.fix


def test_the_owner_control_finding_is_the_owner_locked_out_class(monkeypatch):
    with sample_app(monkeypatch, FIXED="1") as url:
        res = lane(url)
    assert res.findings == [] and res.regular_use["state"] == "ok"
    from prism_scanner.lanes.shape import LaneFinding
    broken = LaneFinding("f-1", "chat_leak", "regular_use", "high", "Breaks regular use: account A's question \"x\" got no answer with its own data",
                         "POST /api/chat as account A", "", "observed", "fix", "fp", attacker="prompt-extractor")
    assert teach.classify(broken) == "owner_locked_out"


def test_both_new_attacker_rows_exist_and_are_found_by_their_check_lines():
    assert ROSTER["prompt-extractor"] == "prompt extractor" and ROSTER["input-prober"] == "input prober"
    assert for_check("chat: account B sent 12 prompts") == "prompt-extractor" and for_check("owner questions: x") == "prompt-extractor"
    assert for_check("reflected input: 3 parameters") == "input-prober"
    assert {"chat_leak", "inject"} <= set(registry.names()) and registry.registry_problems() == []
