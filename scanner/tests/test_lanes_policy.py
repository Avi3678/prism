from pathlib import Path

from snare_scanner.lanes.policy import BUDGETS_NOTE, DEFAULT_FAIL_ON, Policy, parse_policy, read_policy

NAMES = ["access", "crawl", "works", "secrets", "deps", "auth", "abuse", "ai_feature", "api", "load", "ux"]
SPEC = """
version = 1
required = ["attackers_blocked", "regular_use"]

[attackers_blocked]
fail_on = ["access", "auth", "abuse", "ai_feature", "secrets"]
severity_at_least = "critical"
crawl_counts = false

[regular_use]
journeys = "all"

[load]
users = 50
p95_ms = 800
error_rate_max = 0.01

[experience]
a11y_critical = 0
lcp_ms = 2500
console_errors = 0
broken_links = 0

[mode]
pr = "block"
schedule = "alert"
post_deploy = "alert"
"""


def test_no_file_means_auto_required_and_the_default_fail_on_that_includes_secrets():
    # Founder ruling 2 (2026-11-19): a committed live key must never sit under a clean verdict, so secrets is in the default.
    policy, problems = read_policy(Path("/nonexistent-snare-test"), NAMES)
    assert problems == [] and policy == Policy() and policy.required is None
    assert policy.fail_on == DEFAULT_FAIL_ON == ("access", "auth", "abuse", "ai_feature", "secrets", "pentest", "api", "surface", "inject", "chat_leak", "race", "matrix") and policy.severity_at_least == "high"
    assert policy.crawl_counts is True


def test_the_specs_example_reads_as_written():
    policy, problems = parse_policy(SPEC, NAMES)
    assert problems == []
    assert policy.present and policy.required == ("attackers_blocked", "regular_use")
    assert policy.fail_on[-1] == "secrets" and policy.severity_at_least == "critical" and policy.crawl_counts is False
    assert policy.old_budgets  # [load] and [experience] are accepted and ignored
    assert policy.mode == {"pr": "block", "schedule": "alert", "post_deploy": "alert"}


def test_old_load_and_experience_keys_are_accepted_ignored_and_never_an_error():
    policy, problems = parse_policy('required = ["attackers_blocked", "load", "experience"]\n[load]\nusers = "fifty"\n[experience]\nlcp_ms = true\n', NAMES)
    assert problems == [] and policy.old_budgets and policy.required == ("attackers_blocked",)
    only_old, problems = parse_policy('required = ["load", "experience"]\n', NAMES)
    assert problems == [] and only_old.required is None and only_old.old_budgets  # nothing left to require means auto
    clean, _ = parse_policy('required = ["attackers_blocked", "regular_use", "held"]\n', NAMES)
    assert not clean.old_budgets and clean.required == ("attackers_blocked", "regular_use", "held")
    assert BUDGETS_NOTE.startswith("snare.policy.toml: budgets are no longer used") and "\n" not in BUDGETS_NOTE


def test_auto_is_the_only_string_required_takes():
    assert parse_policy('required = "auto"\n', NAMES)[0].required is None
    assert "required must be" in parse_policy('required = "all"\n', NAMES)[1][0]
    assert "required must be" in parse_policy('required = ["speed"]\n', NAMES)[1][0]
    assert "required must be" in parse_policy("required = []\n", NAMES)[1][0]


def test_policy_unknown_keys_and_bad_values_are_plain_errors():
    text = ('[attackers_blocked]\nfail_on = ["nmap"]\nseverity_at_least = "severe"\nfail = 1\n'
            '[regular_use]\njourneys = "some"\n[mode]\npr = "warn"\n[speed]\nx = 1\n')
    joined = "\n".join(parse_policy(text, NAMES)[1])
    assert "fail_on names nmap, which is not a lane" in joined
    assert "severity_at_least must be one of low, medium, high, critical" in joined
    assert "[attackers_blocked] has a key Snare does not know: fail. Did you mean fail_on?" in joined
    assert 'journeys = "all" is the only value' in joined
    assert "mode.pr must be block or alert" in joined
    assert "the top level has a key Snare does not know: speed" in joined


def test_bad_toml_and_a_bool_where_a_number_belongs_are_refused():
    assert "is not valid TOML" in parse_policy("[load\n", NAMES)[1][0]
    assert parse_policy("[experience]\nlcp_ms = true\n", NAMES)[1] == []
    assert "crawl_counts must be true or false" in parse_policy('[attackers_blocked]\ncrawl_counts = "yes"\n', NAMES)[1][0]
