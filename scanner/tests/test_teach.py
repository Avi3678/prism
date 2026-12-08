from snare_scanner import teach
from snare_scanner.lanes.shape import LaneFinding


def F(lane, title, confirmed="replayed", target="GET /api/invoices/4821 as account B", attacker=None):
    return LaneFinding("f-0000001", lane, "attackers_blocked", "high", title, target, "{\"total\": \"****\"}", confirmed, "Check the owner.", "fp", attacker=attacker)


def test_classes():
    assert teach.classify(F("crawl", "Another account's data is readable by account B: /api/invoices/4821")) == "idor"
    assert teach.classify(F("access", "Another account's data is readable while signed out: /x")) == "signed_out_read"
    assert teach.classify(F("surface", "Exposed file anyone can download: /.env", "observed")) == "exposed_file"
    assert teach.classify(F("web", "Some nuclei template", "tool-reported")) == "tool_reported"


def test_every_probe_title_has_its_class():
    cases = {
        "Breaks regular use: account A's own /x no longer loads": "owner_locked_out",
        "Sign-in has no limit on wrong attempts": "no_signin_limit",
        "Sign-in tells an attacker which addresses have an account": "account_enumeration",
        "No limit on POST /api/chat": "no_route_limit",
        "Possible secret (stripe-access-token) in a page anyone can load": "secret_in_page",
        "Open redirect: /login sends visitors to any site": "open_redirect",
        "Any website can read your pages with the visitor's cookies": "cors_credentials",
        "Missing security header: Content-Security-Policy": "missing_header",
        "Input comes back unescaped in the page (reflected XSS risk): ?q= on /search": "reflected_input",
        "A quote in ?id= on /orders breaks the database query (SQL injection risk)": "sql_error",
    }
    for title, cls in cases.items():
        assert teach.classify(F("abuse", title, "observed")) == cls, title


def test_lanes_without_a_title_pattern():
    assert teach.classify(F("chat_leak", "Account B made the chat return account A's data", "observed")) == "chat_leak"
    assert teach.classify(F("secrets", "Possible secret (aws) in lib/pay.ts", "tool-reported")) == "committed_secret"
    assert teach.classify(F("deps", "lodash 4.17.0 has a known flaw", "tool-reported")) == "vulnerable_dependency"
    assert teach.classify(F("config", "Container runs as root", "tool-reported")) == "config"
    assert teach.classify(F("ai_feature", "Prompt leak: the system prompt was repeated", "tool-reported")) == "canary_leak"
    assert teach.classify(F("ai_feature", "Instructions were overridden", "tool-reported")) == "prompt_injection"


def test_how_fills_the_path_and_never_holds_the_evidence():
    steps = teach.how(F("crawl", "Another account's data is readable by account B: /api/invoices/4821"))
    assert 3 <= len(steps) <= 5 and any("/api/invoices/4821" in s for s in steps)
    assert all("****" not in s for s in steps)


def test_every_class_has_steps_and_no_em_dash():
    for cls, steps in teach.TEMPLATES.items():
        assert 1 <= len(steps) <= 5, cls
        assert all("—" not in s and "sandbox" not in s.lower() for s in steps), cls


def test_the_fallback_says_snare_did_not_run_it():
    steps = teach.how(F("web", "Some nuclei template", "tool-reported"))
    assert len(steps) == 1 and "Snare did not run it" in steps[0]
    assert "stops at the error" in " ".join(teach.TEMPLATES["sql_error"]) or "stops at the error" in teach.TEMPLATES["sql_error"][-1]


def test_a_braced_target_does_not_break_the_template():
    assert teach.how(F("crawl", "Another account's data is readable by account B: /x", target="GET /x/{id} as account B"))


def test_proof_label():
    assert teach.proof(F("crawl", "x", "replayed")) == "proven" and teach.proof(F("surface", "x", "observed")) == "proven"
    assert teach.proof(F("web", "x", "tool-reported")) == "reported"
