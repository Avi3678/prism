from pathlib import Path

from snare_scanner.lanes import registry
from snare_scanner.lanes.policy import Policy, parse_policy
from snare_scanner.lanes.scope import Caps, parse_scope, select_lanes

STARTERS = Path(__file__).resolve().parents[2] / "plugin" / "cli" / "starters"


def test_the_starter_files_parse_and_mean_the_defaults():
    scope, problems = parse_scope((STARTERS / "snare.scope.toml").read_text(), registry.names())
    assert problems == [] and select_lanes(None, scope, registry.names(), registry.DEFAULT) == (list(registry.DEFAULT), []) and scope.caps == Caps() and scope.accounts is None and scope.hosts == ()
    assert scope.intended_refusals == () and scope.public == () and scope.paths == () and scope.offline is False
    policy, problems = parse_policy((STARTERS / "snare.policy.toml").read_text(), [*registry.names(), *registry.FUTURE])
    assert problems == [] and policy.required is None and policy.fail_on == Policy().fail_on and policy.crawl_counts
    assert "api" in policy.fail_on and "pentest" in policy.fail_on
    assert "secrets" in policy.fail_on  # founder ruling 2: a committed live key must never sit under a clean verdict


def test_the_starter_scope_says_lanes_must_be_listed_to_be_used_and_names_the_pentest_lane():
    text = (STARTERS / "snare.scope.toml").read_text()
    assert "--lanes can only pick lanes listed here" in text
    assert "#   pentest" in text and "# [pentest]" in text
    assert "#   api " in text and "# [api]" in text and "writes = true" in text


def _without_lanes_line(text: str) -> str:
    return "\n".join(l for l in text.split("\n") if not l.startswith("lanes = ") and not l.startswith("# lanes = "))


def test_a_scope_file_without_a_lanes_key_runs_the_same_default_lanes_as_the_starter_always_did():
    """Founder ruling: the starter's lanes line made `--lanes secrets` fail after snare init. Taking the key away must not change what runs without --lanes."""
    known = registry.names()
    original = 'lanes = ["access", "crawl", "works"]'
    with_key, p1 = parse_scope(original + "\nversion = 1\n", known)
    without_key, p2 = parse_scope("version = 1\n", known)
    assert p1 == [] and p2 == [] and without_key.lanes is None
    # the exploits lane is new in the default; a lanes list written before it still narrows to what it lists, and the run says the files were left out
    assert select_lanes(None, with_key, known, registry.DEFAULT) == (["access", "crawl", "works"], [])
    assert select_lanes(None, without_key, known, registry.DEFAULT) == (list(registry.DEFAULT), [])
    # and the shipped starter, whatever it says now, selects the same default and lets --lanes pick a scanner
    starter, problems = parse_scope((STARTERS / "snare.scope.toml").read_text(), known)
    assert problems == [] and select_lanes(None, starter, known, registry.DEFAULT) == (list(registry.DEFAULT), [])
    assert select_lanes("secrets", starter, known, registry.DEFAULT) == (["secrets"], [])
    # everything else in the file is unchanged by dropping the key
    stripped, _ = parse_scope(_without_lanes_line((STARTERS / "snare.scope.toml").read_text()), known)
    assert stripped == starter
