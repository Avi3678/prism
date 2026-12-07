from prism_scanner.autonomy import Settings, decide, level
from prism_scanner.reach_map import Reach, RouteRef

NONE = Reach(files=[], routes=[], tables=[], apis=[])
PAY = Reach(files=[], routes=[RouteRef(path="/api/checkout", file="src/app/api/checkout/route.ts", kind="api")], tables=[], apis=["stripe"])
ON = Settings(on=True, max_level=2, never_paths=[], reviewers=["octo"])


def h(*verdicts, caught=0, fixed=0):
    return [{"verdict": v, "loop_caught": caught, "loop_fixed": fixed} for v in verdicts]


def test_levels_follow_the_clean_streak_and_fix_rate():
    assert level(h(*["pass"] * 9)) == 0
    assert level(h(*["pass"] * 10)) == 1
    assert level(h(*["pass"] * 25)) == 2
    assert level(h(*["pass"] * 25, caught=1, fixed=0)) == 1  # fix rate below 90%
    assert level(h("attention", *["pass"] * 30)) == 0  # newest first: one slip resets the streak


def test_off_means_no_decision():
    assert decide(Settings(), 2, "pass", ["README.md"], NONE) is None


def test_text_only_changes_merge_at_level_1():
    d = decide(ON, 1, "pass", ["README.md", "src/app/globals.css"], NONE)
    assert d.action == "merge" and "level 1" in d.reason


def test_code_needs_level_2_and_a_low_risk_change():
    assert decide(ON, 1, "pass", ["src/lib/format.ts"], NONE).action == "person"
    d = decide(ON, 2, "pass", ["src/lib/format.ts"], NONE)
    assert d.action == "merge" and "low-risk" in d.reason


def test_the_never_list_always_goes_to_a_person():
    d = decide(ON, 2, "pass", ["src/app/api/checkout/route.ts"], PAY)
    assert d.action == "person" and "payments" in d.reason
    assert decide(ON, 2, "pass", ["supabase/migrations/009.sql"], NONE).action == "person"
    assert decide(ON, 2, "pass", [".env.example"], NONE).action == "person"


def test_failed_checks_paths_and_the_cap_go_to_a_person():
    assert decide(ON, 2, "attention", ["src/lib/format.ts"], NONE).action == "person"
    assert decide(Settings(on=True, max_level=2, never_paths=["src/lib/"]), 2, "pass", ["src/lib/format.ts"], NONE).action == "person"
    assert decide(Settings(on=True, max_level=1), 2, "pass", ["src/lib/format.ts"], NONE).action == "person"
