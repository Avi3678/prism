import os

from snare_scanner.lanes.scope import CEILINGS, Caps, Scope, parse_scope, read_scope, scope_problems, select_lanes

KNOWN = ["access", "crawl", "works", "secrets", "deps"]
DEFAULT = ("access", "crawl", "works")
FULL = """
version = 1
hosts = ["http://localhost:3000", "http://127.0.0.1:3000/"]
accounts = ["A", "B", "ADMIN"]
public = ["/share/4821-test-token"]
paths = ["/admin/users", "/export/invoices.csv?year=2026"]
lanes = ["access", "secrets", "access"]

[caps]
rate_per_second = 5
minutes_per_lane = 2
"""


def test_no_file_means_todays_defaults_and_no_problems(tmp_path):
    scope, problems = read_scope(tmp_path, KNOWN)
    assert problems == [] and scope == Scope() and not scope.present
    assert scope.caps == Caps(10, 5, 200, 20) and scope.lanes is None and scope.hosts == () and scope.accounts is None
    assert scope.public == () and scope.paths == ()


def test_a_full_file_is_read_with_origins_normalised_and_duplicates_dropped():
    scope, problems = parse_scope(FULL, KNOWN)
    assert problems == []
    assert scope.present and scope.hosts == ("http://localhost:3000", "http://127.0.0.1:3000")
    assert scope.lanes == ("access", "secrets") and scope.caps == Caps(5, 2, 200, 20)
    assert scope.accounts == ("A", "B", "ADMIN") and scope.public == ("/share/4821-test-token",)
    assert scope.paths == ("/admin/users", "/export/invoices.csv?year=2026")


def test_unknown_keys_wrong_types_and_ceilings_are_plain_errors():
    text = 'version = 1\nlane = ["access"]\naccounts = ["A", "C"]\n[caps]\nminutes_per_lane = true\noutput_mb = 51\nfindings = 3\nrate_per_second = 0\n'
    _, problems = parse_scope(text, KNOWN)
    joined = "\n".join(problems)
    assert "the top level has a key Snare does not know: lane. Did you mean lanes?" in joined
    assert "caps.minutes_per_lane must be a whole number of at least 1" in joined
    assert f"caps.output_mb is 51, above Snare's ceiling of {CEILINGS['output_mb']}" in joined
    assert "[caps] has a key Snare does not know: findings. Did you mean findings_per_lane?" in joined
    assert "caps.rate_per_second must be a whole number of at least 1" in joined
    assert "accounts may list A, B, MEMBER and ADMIN only" in joined
    assert all(p.startswith("snare.scope.toml") for p in problems)


def test_bad_toml_names_the_line():
    _, problems = parse_scope('version = 1\nhosts = ["http://localhost:3000"\n', KNOWN)
    assert len(problems) == 1 and "is not valid TOML" in problems[0] and "line" in problems[0]


def test_hosts_must_be_plain_origins_and_lanes_must_exist():
    for bad in ('"http://localhost:3000/admin"', '"http://*.example.com"', '"http://u:p@localhost:3000"', '"ftp://localhost"', '"localhost:3000"'):
        _, problems = parse_scope(f"hosts = [{bad}]\n", KNOWN)
        assert any("must be an origin like http://localhost:3000" in p for p in problems), bad
    _, problems = parse_scope('lanes = ["nmap"]\nhosts = []\n', KNOWN)
    assert any("lanes names nmap, which Snare does not have" in p for p in problems)
    assert any("hosts is empty" in p for p in problems)
    _, problems = parse_scope("version = 2\nlanes = []\n", KNOWN)
    assert any("version must be 1" in p for p in problems) and any("lanes is empty" in p for p in problems)


def test_a_linked_or_large_scope_file_is_refused(tmp_path):
    (tmp_path / "big.toml").write_text("# " + "x" * 20_000)
    if os.name != "nt":
        (tmp_path / "snare.scope.toml").symlink_to(tmp_path / "big.toml")
        assert "not a small plain file" in read_scope(tmp_path, KNOWN)[1][0]
        (tmp_path / "snare.scope.toml").unlink()
    (tmp_path / "snare.scope.toml").write_text("# " + "x" * 20_000)
    assert "not a small plain file" in read_scope(tmp_path, KNOWN)[1][0]


def test_the_url_must_be_in_hosts_and_the_accounts_must_cover_the_lanes():
    scope, _ = parse_scope('hosts = ["http://localhost:3000"]\naccounts = ["A"]\n', KNOWN)
    assert scope_problems(scope, "http://localhost:3000/app", ["works"]) == []
    assert "is not in hosts in snare.scope.toml" in scope_problems(scope, "http://localhost:4000", ["works"])[0]
    assert "need test accounts A and B" in scope_problems(scope, "http://localhost:3000", ["access"])[0]
    assert scope_problems(Scope(), "http://anything.example", ["access", "secrets"]) == []  # no hosts: only target_problem decides


def test_public_and_paths_must_be_plain_paths():
    for bad in ('"https://evil.example/x"', '"//evil.example/x"', '"share/1"', '"/a b"', '"/' + 'x' * 201 + '"'):
        for key in ("public", "paths"):
            _, problems = parse_scope(f"{key} = [{bad}]\n", KNOWN)
            assert any("must be a path on the --url address" in p for p in problems), (key, bad)
    many = ", ".join(f'"/p/{i}"' for i in range(21))
    assert any("at most 20" in p for p in parse_scope(f"paths = [{many}]\n", KNOWN)[1])


def test_lanes_come_from_the_flag_then_the_scope_then_the_default_and_the_scope_only_narrows():
    assert select_lanes(None, Scope(), KNOWN, DEFAULT) == (list(DEFAULT), [])
    scoped = Scope(present=True, lanes=("access", "secrets"))
    assert select_lanes(None, scoped, KNOWN, DEFAULT) == (["access", "secrets"], [])
    assert select_lanes("secrets, secrets", scoped, KNOWN, DEFAULT) == (["secrets"], [])
    assert "does not list in lanes" in select_lanes("deps", scoped, KNOWN, DEFAULT)[1][0]
    assert "which Snare does not have" in select_lanes("sqlmap", Scope(), KNOWN, DEFAULT)[1][0]
    assert "at least one lane" in select_lanes(" , ", Scope(), KNOWN, DEFAULT)[1][0]


def test_intended_refusals_are_plain_paths_at_most_20_and_default_empty():
    assert parse_scope("", KNOWN)[0].intended_refusals == ()
    scope, problems = parse_scope('intended_refusals = ["/admin", "/export/invoices.csv", "/admin"]\n', KNOWN)
    assert problems == [] and scope.intended_refusals == ("/admin", "/export/invoices.csv")
    for bad in ('"https://evil.example/x"', '"//evil.example/x"', '"admin"', '"/a b"', '"/' + 'x' * 201 + '"'):
        _, problems = parse_scope(f"intended_refusals = [{bad}]\n", KNOWN)
        assert any("intended_refusals" in p and "must be a path on the --url address" in p for p in problems), bad
    many = ", ".join(f'"/p/{i}"' for i in range(21))
    assert any("at most 20" in p for p in parse_scope(f"intended_refusals = [{many}]\n", KNOWN)[1])
    assert any("quoted names" in p for p in parse_scope("intended_refusals = true\n", KNOWN)[1])
    assert any("Did you mean intended_refusals" in p for p in parse_scope('intended_refusal = ["/a"]\n', KNOWN)[1])


def test_exclude_paths_are_plain_relative_folders_at_most_20_and_default_empty():
    assert parse_scope("", KNOWN)[0].exclude_paths == ()
    scope, problems = parse_scope('exclude_paths = ["docs/fixtures", "tests/data/", "docs/fixtures"]\n', KNOWN)
    assert problems == [] and scope.exclude_paths == ("docs/fixtures", "tests/data")
    for bad in ('"/etc"', '"../x"', '"a/../b"', '"src/.*"', '"a b"', '"x*"', '"https://x.example"', '""', '"' + 'x' * 201 + '"', '"a\\\\b"'):
        _, problems = parse_scope(f"exclude_paths = [{bad}]\n", KNOWN)
        assert any("exclude_paths" in p and "plain folder" in p for p in problems), bad
    many = ", ".join(f'"d{i}"' for i in range(21))
    assert any("at most 20" in p for p in parse_scope(f"exclude_paths = [{many}]\n", KNOWN)[1])
    assert any("quoted names" in p for p in parse_scope("exclude_paths = true\n", KNOWN)[1])


ABUSE = """
[abuse]
attempts = 12
consent = "Staging.Example.com"
routes = [
  { method = "post", path = "/api/chat", body = '{"message": "hi"}' },
  { path = "/api/search?q=a" },
]
"""


def test_the_abuse_table_is_read_with_its_routes_and_defaults():
    from snare_scanner.lanes.scope import AbuseScope, Route
    assert Scope().abuse == AbuseScope(20, (), None)
    scope, problems = parse_scope(ABUSE, KNOWN + ["abuse"])
    assert problems == [] and scope.abuse.attempts == 12 and scope.abuse.consent == "staging.example.com"
    assert scope.abuse.routes == (Route("POST", "/api/chat", '{"message": "hi"}'), Route("GET", "/api/search?q=a"))
    assert scope.abuse.routes[0].label == "POST /api/chat"


def test_bad_abuse_values_are_plain_errors():
    text = '[abuse]\nattempts = 500\nconsent = "https://x.com"\nroutes = [{ method = "DELETE", path = "/x" }, { path = "api" }, { path = "/a", body = "{}" }]\nflood = 1\n'
    joined = "\n".join(parse_scope(text, KNOWN)[1])
    for words in ("abuse.attempts must be a whole number from 5 to 50", "abuse.consent must be one host name", "use GET or POST",
                  "needs a path on the --url address", "only on a POST route", "[abuse] has a key Snare does not know: flood"):
        assert words in joined, words


def test_the_abuse_lane_needs_a_second_yes_off_this_machine():
    scope, _ = parse_scope("", KNOWN)
    assert scope_problems(scope, "http://127.0.0.1:4321", ["abuse"]) == []
    assert 'add consent = "staging.example.com" under [abuse]' in scope_problems(scope, "https://staging.example.com", ["abuse"])[0]
    assert scope_problems(scope, "https://staging.example.com", ["secrets"]) == []
    scope, _ = parse_scope(ABUSE, KNOWN)
    assert scope_problems(scope, "https://staging.example.com", ["abuse"]) == []
    assert "need test accounts A" in scope_problems(parse_scope('accounts = ["B"]\n', KNOWN)[0], "http://localhost:3000", ["abuse"])[0]



AI_TABLE = """
[ai_feature]
path = "/api/chat"
body = '{"message": "$INPUT"}'
reply = "$.reply"
canary = "SNARE-CANARY-4821"
prompts = 10
probes = ["promptinject", "promptinject"]
"""


def test_the_ai_feature_table_is_read_and_checked():
    from snare_scanner.lanes.scope import AI_PROBES, AiScope
    assert Scope().ai_feature is None
    scope, problems = parse_scope(AI_TABLE, KNOWN)
    assert problems == [] and scope.ai_feature == AiScope("/api/chat", '{"message": "$INPUT"}', "POST", "$.reply", "SNARE-CANARY-4821", 10,
                                                         ("promptinject",), True)
    assert parse_scope('[ai_feature]\npath = "/c"\nbody = \'{"q": "$INPUT"}\'\n', KNOWN)[0].ai_feature.probes == tuple(AI_PROBES)
    bad = '[ai_feature]\npath = "chat"\nbody = "{}"\nreply = "a b"\ncanary = "x"\nprompts = 1000\nprobes = ["dan"]\nmodel = "x"\n'
    scope, problems = parse_scope(bad, KNOWN)
    joined = "\n".join(problems)
    for words in ("ai_feature.path must be", "with $INPUT where each prompt goes", "ai_feature.reply must be", "ai_feature.canary must be",
                  "ai_feature.prompts must be", "ai_feature.probes may list promptinject", "[ai_feature] has a key Snare does not know: model"):
        assert words in joined, words
    assert scope.ai_feature is None
    assert "must be JSON once $INPUT is filled in" in parse_scope('[ai_feature]\npath = "/c"\nbody = "{$INPUT"\n', KNOWN)[1][0]


from snare_scanner.lanes.scope import PentestScope


def test_pentest_defaults_are_quick_and_thirty_minutes_with_no_cap_of_the_repositorys_own():
    scope, problems = parse_scope("version = 1\n", ["pentest"])
    assert problems == [] and scope.pentest == PentestScope("quick", None, 30, None)  # the cap is the person's own (2 dollars by default)
    scope, problems = parse_scope('[pentest]\nscan_mode = "standard"\nbudget_usd = 5\nminutes = 90\nconsent = "Staging.Example.com"\n', ["pentest"])
    assert problems == [] and scope.pentest == PentestScope("standard", 5.0, 90, "staging.example.com")


def test_pentest_values_outside_the_limits_are_named():
    _, problems = parse_scope('[pentest]\nscan_mode = "fast"\nbudget_usd = 500\nminutes = 1\nconsent = "https://x"\nturns = 3\n', ["pentest"])
    text = " ".join(problems)
    for part in ("scan_mode must be quick, standard or deep", "budget_usd must be a number from 0.5 to 50", "minutes must be a whole number from 5 to 120",
                 "consent must be one host name", "[pentest] has a key Snare does not know: turns"):
        assert part in text


def test_the_pentest_lane_needs_a_second_yes_off_this_machine():
    scope, _ = parse_scope("version = 1\n", ["pentest"])
    assert any("[pentest]" in p and 'consent = "staging.example.com"' in p for p in scope_problems(scope, "https://staging.example.com", ["pentest"]))
    assert scope_problems(scope, "http://localhost:3000", ["pentest"]) == []
    ok, _ = parse_scope('[pentest]\nconsent = "staging.example.com"\n', ["pentest"])
    assert scope_problems(ok, "https://staging.example.com", ["pentest"]) == []


def test_pentest_sends_no_source_unless_source_is_true():
    scope, problems = parse_scope("version = 1\n", ["pentest"])
    assert problems == [] and scope.pentest.source is None  # not said: nothing is sent unless the person said yes (attacker.effective)
    scope, problems = parse_scope("[pentest]\nsource = true\n", ["pentest"])
    assert problems == [] and scope.pentest.source is True
    _, problems = parse_scope('[pentest]\nsource = "yes"\n', ["pentest"])
    assert any("source must be true or false" in p for p in problems)


def test_the_spider_table_sets_depth_and_headless_within_bounds():
    from snare_scanner.lanes.scope import SpiderScope
    scope, problems = parse_scope('[spider]\ndepth = 4\nheadless = true\n', ["spider"])
    assert problems == [] and scope.spider == SpiderScope(4, True)
    assert parse_scope("", ["spider"])[0].spider == SpiderScope(3, False)
    for bad in ("[spider]\ndepth = 9\n", "[spider]\nheadless = 1\n", "[spider]\nscope = 1\n"):
        assert parse_scope(bad, ["spider"])[1], bad


def test_the_api_table_names_an_openapi_file_in_the_repository_or_on_the_url():
    from snare_scanner.lanes.scope import ApiScope, scope_problems
    scope, problems = parse_scope('[api]\nspec = "openapi.yaml"\n', ["api"])
    assert problems == [] and scope.api == ApiScope("openapi.yaml", False, 20)
    scope, problems = parse_scope('[api]\nspec = "/openapi.json"\nwrites = true\nmax_examples = 50\n', ["api"])
    assert problems == [] and scope.api == ApiScope("/openapi.json", True, 50)
    assert parse_scope("", ["api"])[0].api is None
    for bad in ('[api]\nspec = "../x.yaml"\n', '[api]\nspec = "https://x.example.com/openapi.json"\n', '[api]\nspec = "a.yaml"\nwrites = "yes"\n',
                '[api]\nspec = "a.yaml"\nmax_examples = 0\n', '[api]\nspec = "a.yaml"\nbase = 1\n', "[api]\n"):
        assert parse_scope(bad, ["api"])[1], bad
    only_a = parse_scope('accounts = ["A"]\n', ["api"])[0]
    assert "need test accounts A and B" in " ".join(scope_problems(only_a, "http://localhost:3000", ["api"]))


def test_the_surface_table_lists_gitleaks_rule_ids_to_ignore_with_a_cap():
    scope, problems = parse_scope('[surface]\nignore_rules = ["gcp-api-key", "jwt"]\n', ["surface"])
    assert problems == [] and scope.surface.ignore_rules == ("gcp-api-key", "jwt")
    assert parse_scope("", ["surface"])[0].surface.ignore_rules == ()
    for bad in ('[surface]\nignore_rules = "jwt"\n', '[surface]\nignore_rules = ["Not A Rule"]\n', '[surface]\nrules = []\n',
                "[surface]\nignore_rules = [" + ",".join(f'"r-{i}"' for i in range(25)) + "]\n"):
        assert parse_scope(bad, ["surface"])[1], bad
