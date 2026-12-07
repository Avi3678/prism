import re
from pathlib import Path

from prism_scanner.lanes import registry
from prism_scanner.lanes.manifest import LINES, Manifest, problems

SRC = Path(__file__).resolve().parents[1] / "src" / "prism_scanner"


def test_the_replay_lanes_are_registered_and_the_default_is_todays_local_command():
    ms = registry.manifests()
    assert registry.DEFAULT == ("access", "crawl", "works", "exploits")  # exploits is left out of a run when exploits/ is empty
    for name in ("access", "crawl", "works"):
        assert ms[name].kind == "replay" and ms[name].tool == "prism" and ms[name].licence == "Apache-2.0"
    assert ms["exploits"].kind == "probe" and ms["exploits"].tool == "prism"
    assert ms["crawl"].keyless and not ms["access"].keyless and not ms["works"].keyless
    assert ms["crawl"].group == "access" and ms["access"].group == "access"
    assert ms["works"].line == "regular_use" and ms["access"].line == "attackers_blocked"
    assert registry.groups()["crawl"] == "access"
    assert set(registry.FUTURE).isdisjoint(ms)


def test_every_registered_lane_has_a_valid_manifest_and_order_decides_the_listing():
    assert registry.registry_problems() == []
    orders = [m.order for m in registry.manifests().values()]
    assert orders == sorted(orders)


def test_a_bad_manifest_is_named_in_plain_words():
    bad = Manifest("Web Scan", "plugin", "prism", "", keyless=True, max_rate=500, needs_host_consent=False, touches="lan", line="speed")
    text = " ".join(problems(bad))
    for words in ("lower case", "kind", "touches", "verdict line", "licence", "max_rate", "install hint", "own replay"):
        assert words in text, words
    assert LINES == ("attackers_blocked", "regular_use")


def test_registering_lanes_changes_nothing_in_the_hosted_path():
    for name in ("attack.py", "runner.py", "jobs.py", "basics.py", "fast_check.py", "findings.py"):
        assert "prism_scanner.lanes" not in (SRC / name).read_text("utf-8"), name


def test_lane_text_has_no_dashes():
    for path in (SRC / "lanes").rglob("*.py"):
        assert not re.search("[–—]", path.read_text("utf-8")), path


def test_abuse_is_a_keyless_probe_lane_that_is_off_by_default():
    m = registry.manifests()["abuse"]
    assert (m.kind, m.tool, m.keyless, m.touches, m.line, m.max_rate, m.needs_host_consent) == ("probe", "prism", True, "url", "attackers_blocked", 20, True)
    assert "abuse" not in registry.DEFAULT and "abuse" not in registry.FUTURE
    assert callable(registry.probe("abuse").run) and registry.probe("secrets") is None
    assert "a probe is Prism's own code" in " ".join(problems(Manifest("p", "probe", "garak", "MIT", keyless=True, max_rate=None,
                                                                         needs_host_consent=False, touches="url", line="attackers_blocked")))
