import json

from prism_scanner import attackers
from prism_scanner.engines.access import find_leaks, find_list_leaks
from prism_scanner.lanes.shape import from_row

URL = "https://app.example.com/api/invoices/4821"
BODY = json.dumps({"email": "ana@client.com", "plan": "Pro plan monthly"})
CHECK = {"id": "c1", "sentence": "A free user cannot open another account's invoice"}
ROW = lambda s: [{"url": URL, "status": s, "body": BODY}]


def test_names_are_accepted_with_spaces_dashes_or_the_short_forms():
    assert attackers.normalise("Another Customer") == "another-customer"
    assert attackers.normalise("signed-out-visitor") == "signed-out-visitor"
    assert attackers.normalise("account B") == "another-customer"
    assert attackers.normalise("signed out") == "signed-out-visitor"
    assert attackers.normalise("member reaching admin") is None  # not built: never accepted


def test_abuse_check_lines_map_to_their_attacker_by_prefix():
    assert attackers.for_check("sign-in limit: refused after 6 wrong sign-ins (429).") == "credential-stuffer"
    assert attackers.for_check("account enumeration: a wrong password for account A's address got another answer") == "account-prober"
    assert attackers.for_check("POST /api/chat: 31 requests as account A were all served, none refused.") == "flooder"


def test_every_leak_names_who_read_it():
    a = ROW(200)
    leaks = find_leaks(a, ROW(200), ROW(200), CHECK)
    who = {f.proofs[0].detail["as"] for f in leaks}
    assert who == {"another-customer", "signed-out-visitor"}
    lists = find_list_leaks(a, ROW(200), [], CHECK, [URL], {URL})
    assert lists and lists[0].proofs[0].detail["as"] == "another-customer"


def test_a_lane_finding_carries_the_attacker():
    f = find_leaks(ROW(200), ROW(200), [], CHECK)[0]
    assert from_row("access", "attacks/x.md", "access", f, []).attacker == "another-customer"


def test_rollup_counts_only_what_prism_proved():
    from prism_scanner.lanes.shape import LaneFinding, LaneResult
    from prism_scanner.local_report import Row
    tool = LaneFinding("f-1111111", "api", "attackers_blocked", "high", "t", "GET /x", "", "tool-reported", "", "fp", attacker="api-fuzzer")
    lanes = [LaneResult("api", "attackers_blocked", "ran", tool="Schemathesis", findings=[tool]),
             LaneResult("abuse", "attackers_blocked", "ran", tool="prism", kind="probe",
                        checks=[("PASS", "sign-in limit: refused after 6 wrong sign-ins (429)."), ("NOT CHECKED", "account enumeration: the limit fired first.")])]
    row = Row("attacks/a.md", "s", "pass", attackers=["signed-out-visitor"])
    out = {a["id"]: a for a in attackers.rollup([row], lanes, [tool])}
    assert out["api-fuzzer"]["outcome"] == "reported" and out["api-fuzzer"]["findings"] == ["f-1111111"]
    assert out["credential-stuffer"]["outcome"] == "blocked" and out["account-prober"]["outcome"] == "not_checked"
    assert out["signed-out-visitor"]["tried"] and not out["another-customer"]["tried"] and out["ai-attacker"]["outcome"] == "not_checked"


def test_surface_check_lines_belong_to_the_signed_out_visitor():
    for text in ("pages: read 3 pages", "security headers: / is missing X", "exposed files: none of 6", "secrets in pages: gitleaks found nothing",
                 "open redirects: 1 tried", "cors: a foreign Origin was not allowed", "debug pages and source maps: not checked"):
        assert attackers.for_check(text) == "signed-out-visitor"


def test_a_low_surface_finding_such_as_a_missing_header_is_not_a_visitor_getting_through():
    from prism_scanner.lanes.shape import LaneFinding, LaneResult
    low = LaneFinding("f-2222222", "surface", "attackers_blocked", "low", "Missing security header: Referrer-Policy", "GET /", "", "observed", "", "fp", attacker="signed-out-visitor")
    high = LaneFinding("f-3333333", "surface", "attackers_blocked", "high", "Exposed file anyone can download: /.env", "GET /.env", "", "observed", "", "fp2", attacker="signed-out-visitor")
    lane = lambda fs: [LaneResult("surface", "attackers_blocked", "ran", tool="prism", kind="probe", findings=fs, checks=[("FAIL", "security headers: / is missing Referrer-Policy (low)")])]
    assert {a["id"]: a for a in attackers.rollup([], lane([low]), [low])}["signed-out-visitor"]["outcome"] == "reported"
    assert {a["id"]: a for a in attackers.rollup([], lane([low, high]), [low, high])}["signed-out-visitor"]["outcome"] == "got_through"
