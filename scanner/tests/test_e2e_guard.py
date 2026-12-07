import json
import re
from pathlib import Path

from prism_scanner.engines import e2e, origin_guard

ROOT = Path(__file__).resolve().parents[2]
TEXT = (".py", ".mjs", ".js", ".ts", ".json", ".sh", ".toml", ".md", ".mdc", ".yml")


def test_every_generated_route_matches_every_url_whatever_the_glob_rules():
    # @e2e-dev/web 0.17.0 reads string patterns as Playwright globs (#2217). A RegExp matches every URL in every version, so the handler
    # that aborts requests to other hosts always runs.
    src, rule = Path(e2e.__file__).read_text(), Path(origin_guard.__file__).read_text()
    assert "browser.route('**/*'" not in src + rule
    assert rule.count("browser.route(/.*/,") == 1 and src.count("browser.route(/.*/,") == 1  # the signed-in runs share one; the signed-out look has its own


def test_no_generated_code_hands_a_request_back_to_the_browser_to_follow():
    # route.continue and route.fallback let the browser follow a redirect without asking again.
    for module in (e2e, origin_guard):
        code = Path(module.__file__).read_text()
        assert "route.continue(" not in code and "route.fallback(" not in code


# The after-change playbook (early) tells the person's OWN agent to use e2e's page tools, and doctor prints the command that registers
# e2e's MCP for them, and prism setup prints it (extras.mjs). These files name it and nothing else does; Prism's code never starts it. The skill must forbid run_code.
PLAYBOOK_FILES = {"plugin/cli/skills/prism-after-change/SKILL.md", "plugin/cli/doctor.mjs", "plugin/cli/doctor.test.mjs",
                  "plugin/cli/skills.test.mjs", "plugin/cli/README.md",
                  "plugin/cli/extras.mjs", "plugin/cli/extras.test.mjs"}  # the last two only PRINT the command for the person to run (prism setup)


def test_the_playbook_forbids_e2e_run_code():
    skill = (ROOT / "plugin/cli/skills/prism-after-change/SKILL.md").read_text()
    assert re.search(r"Never use its run_code tool", skill)


def test_prism_never_starts_or_passes_on_e2e_mcp():
    # e2e 0.25.0's MCP run_code runs any JavaScript with a test file's authority (#1998). Prism must never start it or hand it to a model.
    hits = []
    for base in ("plugin", "scanner/src", "runner"):
        for p in (ROOT / base).rglob("*"):
            if "node_modules" in p.parts or not p.is_file() or p.suffix not in TEXT or p.name == "package-lock.json":
                continue
            if re.search(r"""e2e\b["',\s]+mcp\b|run_code""", p.read_text("utf-8", errors="ignore")) and p.relative_to(ROOT).as_posix() not in PLAYBOOK_FILES:
                hits.append(p.relative_to(ROOT).as_posix())
    assert hits == []


def test_the_browser_engine_is_pinned_to_e2e_0_25_0():
    deps = json.loads((ROOT / "runner" / "e2e" / "package.json").read_text())["dependencies"]
    assert deps["e2e"] == "0.25.0" and deps["@e2e-dev/web"] == "0.17.0"
