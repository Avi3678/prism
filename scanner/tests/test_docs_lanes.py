"""docs/self-host.md lists every lane Snare has. plugin/cli/guide-pages.test.mjs keeps the guide's copies of these tables word for word."""
import re
from pathlib import Path

from snare_scanner import exploit_files

from snare_scanner.lanes import registry

DOC = Path(__file__).resolve().parents[2] / "docs" / "self-host.md"


def table_after(heading: str) -> str:
    lines = DOC.read_text().split("\n")
    start = lines.index(heading)
    first = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("|"))
    rows = []
    for line in lines[first:]:
        if not line.startswith("|"):
            break
        rows.append(line)
    return "\n".join(rows)


def test_every_lane_has_a_row_in_the_lanes_table():
    table = table_after("## Lanes")
    for name in registry.names():
        assert f"| `{name}` |" in table, f"docs/self-host.md ## Lanes has no row for {name}"


def test_every_opt_in_scanner_lane_has_a_status_in_the_limits_table():
    table = table_after("## Limits")
    assert "| The pentest lane (Snare's pentesting engine, opt-in) |" in table


ROOT = DOC.parents[1]


def _section(text: str, heading: str) -> str:
    assert f"\n{heading}\n" in text, heading
    return text.split(f"\n{heading}\n", 1)[1].split("\n## ", 1)[0]


def test_saved_exploits_are_documented_with_the_three_states_the_ci_example_and_the_limits():
    part = _section(DOC.read_text(), "## Saved exploits: an attack that worked, kept as a test")
    for words in ("exploits/<name>.json", "| WORKS |", "| blocked again |", "| NOT CHECKED |", "snare exploit save", "fetch-depth: 0", "shallow",
                  "GET", "not built", "is not detected", "examples/github-actions/snare-exploits.yml", "SNARE_EXPLOIT_VAR_"):
        assert words in part, words
    for banned in (r"\bsafe\b", r"\bprevents?\b", r"sandbox", r"enterprise[- ]ready", r"covers everything", "[–—]"):
        assert not re.search(banned, part, re.I), banned


def test_the_documented_example_file_is_one_snare_reads():
    part = _section(DOC.read_text(), "## Saved exploits: an attack that worked, kept as a test")
    example = part.split("```json\n", 1)[1].split("```", 1)[0]
    got = exploit_files.parse("exploits/invoice-read-by-another-account.json", example)
    assert isinstance(got, exploit_files.Exploit), got


def test_the_readme_and_the_changelog_name_committed_exploits():
    assert "| Committed exploits |" in (ROOT / "README.md").read_text()
    # The lines under Unreleased and the release being prepared (0.2.0 until it is tagged and the next changes start a new Unreleased).
    unreleased = (ROOT / "CHANGELOG.md").read_text().split("## Unreleased", 1)[1].split("\n## 0.1.0", 1)[0]
    for words in ("exploits/", "snare exploit save", "snare-exploits.yml", "no browser engine"):
        assert words in unreleased, words


def test_the_docs_do_not_say_the_older_examples_skip_forks_or_let_an_unchecked_exploit_pass():
    host = _section(DOC.read_text(), "## Pull requests on GitHub")
    guide = (ROOT / "plugin" / "cli" / "guide" / "ci.md").read_text()
    for text in (host, guide):
        assert "forks are skipped" not in text and "skips pull requests from forks" not in text
        for words in ("on this branch or on the base branch", "only when every saved exploit was blocked again"):
            assert words in text, words
