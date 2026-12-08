import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from snare_scanner.local_report import REPORT_DIR

FILE = Path(__file__).resolve().parents[2] / "examples" / "github-actions" / "snare-attack.yml"


def test_the_example_workflow_is_safe_to_copy():
    text = FILE.read_text()
    assert not re.search(r"^\s*pull_request_target\s*:", text, re.M)  # mentioned only in a comment, never as a trigger
    assert re.search(r"^on:\s*\n\s+pull_request:\s*$", text, re.M)
    for line in re.findall(r"uses:\s*(\S+)", text):
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", line), line  # every action pinned by commit
    assert "security-events: write" in text and "contents: read" in text
    assert f"{REPORT_DIR}/findings.sarif" in text and f"{REPORT_DIR}/summary.md" in text and "GITHUB_STEP_SUMMARY" in text


COMMENT_FILE = FILE.with_name("snare-pr-comment.yml")


def test_the_pr_comment_workflow_is_safe_to_copy_and_updates_one_comment():
    from snare_scanner import pr_comment
    text = COMMENT_FILE.read_text()
    assert not re.search(r"^\s*pull_request_target\s*:", text, re.M)
    assert re.search(r"^on:\s*\n\s+pull_request:\s*$", text, re.M)
    for line in re.findall(r"uses:\s*(\S+)", text):
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", line), line
    assert "--format pr-comment" in text and "pull-requests: write" in text and "contents: read" in text
    assert pr_comment.MARKER in text and 'github-actions[bot]' in text  # finds its own comment by the marker and the bot that wrote it
    assert "-X PATCH" in text and "-X POST" in text
    # expressions only in env: and with: values, never inside a shell script (script injection)
    for block in re.findall(r"run: \|\n((?:\s{10,}.*\n)+)", text):
        assert "${{" not in block, block


EXPLOITS_FILE = FILE.with_name("snare-exploits.yml")


def _no_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _safe_to_copy(text: str) -> None:
    code = _no_comments(text)
    assert "pull_request_target" not in code
    uses = re.findall(r"uses:\s*(\S+)", code)
    assert uses
    for line in uses:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", line), line
    assert "persist-credentials: false" in code and "contents: read" in code and "write" not in code.split("jobs:")[0]
    for block in re.findall(r"run: \|\n((?:(?:\s{10,}.*)?\n)+)", code):
        assert "${{" not in block, block  # expressions reach a script only through env, never pasted into it


def test_the_exploits_workflow_is_safe_to_copy_and_needs_no_model_and_no_browser():
    text = EXPLOITS_FILE.read_text()
    _safe_to_copy(text)
    code = _no_comments(text)
    assert re.search(r"^on:\s*\n\s+pull_request:\s*$", code, re.M)
    for word in ("SNARE_MODEL", "API_KEY", "playwright", "chromium", "runner/e2e"):
        assert word.lower() not in code.lower(), word
    assert "fetch-depth: 0" in code and "--lanes exploits" in code and '--changed-since "origin/$BASE_REF"' in code
    secrets = re.findall(r"^\s+(\w+): \$\{\{ secrets\.(\w+) \}\}", code, re.M)
    assert [a for a, _ in secrets] == ["SNARE_A_USERNAME", "SNARE_A_PASSWORD", "SNARE_B_USERNAME", "SNARE_B_PASSWORD"]
    assert code.count("secrets.") == 4 and all(a == b for a, b in secrets)


def test_the_exploits_workflow_is_never_skipped_and_only_exit_0_passes():
    code = _no_comments(EXPLOITS_FILE.read_text())
    assert not re.search(r"^ {4}if:", code, re.M)  # a skipped job counts as passed, forks included
    assert "continue-on-error" not in code
    last = code.split("Pass only when every saved exploit was blocked again", 1)[1]
    assert re.findall(r"exit \S+", last) == ["exit 0;", "exit 1"] and 'if [ "$CODE" = "0" ]' in last
    assert last.rstrip().endswith("exit 1")


def test_the_deep_scan_workflow_is_only_ever_started_by_hand():
    text = FILE.with_name("snare-deep-scan.yml").read_text()
    _safe_to_copy(text)
    code = _no_comments(text)
    assert re.search(r"^on:\s*\n\s+workflow_dispatch:\s*\n\s*\npermissions:", code, re.M)
    assert "pull_request" not in code and "schedule:" not in code and "push:" not in code
    assert "NEVER RUN FOR REAL" in text and "budget_usd" in text
    # the deep scan installs itself on demand, pinned by Snare, and its install pulls the sandbox image: never a package from an index, never a name
    assert "snare scan --deep --install --yes" in code and "docker pull" not in code and "snare-drill.yml" in text
    assert not FILE.with_name("snare-ai-attacker.yml").exists()
    assert "vendor/" not in code and "deep_scan" not in text.lower() and "SNARE_DEEP_SCAN_DIR" not in text


OLDER = ("snare-attack.yml", "snare-pr-comment.yml")
DETECT = "Look for saved exploits, here and on the base branch"
GATE = "Pass the saved exploits only when each one was replayed and blocked again"
NOT_FORK = "steps.saved.outputs.fork != 'true'"
HAS = "steps.saved.outputs.exploits == 'true'"


def _steps(name: str) -> dict:
    """name -> {"if": text or None, "run": script or None}, in the order the file has them."""
    code = _no_comments(FILE.with_name(name).read_text()) + "\n"
    out = {}
    for block in re.split(r"^ {6}- name: ", code, flags=re.M)[1:]:
        title = block.split("\n", 1)[0].split(" #", 1)[0].strip()
        cond = re.search(r"^ {8}if: (.+)$", block, re.M)
        script = re.search(r"^ {8}run: \|\n((?:(?: {10}.*)?\n)+)", block, re.M)
        out[title] = {"if": cond[1] if cond else None, "run": "\n".join(l[10:] for l in script[1].splitlines()) + "\n" if script else None}
    return out


@pytest.mark.parametrize("name", OLDER)
def test_the_older_examples_are_never_skipped_whole_and_see_the_full_history(name):
    text = FILE.with_name(name).read_text()
    code = _no_comments(text)
    assert not re.search(r"^ {4}if:", code, re.M)  # a skipped job counts as passed
    assert "fetch-depth: 0" in code and "persist-credentials: false" in code and "continue-on-error" not in code
    assert "pull_request_target" not in code
    for line in re.findall(r"uses:\s*(\S+)", code):
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", line), line
    for block in re.findall(r"run: \|\n((?:(?:\s{10,}.*)?\n)+)", code):
        assert "${{" not in block, block


@pytest.mark.parametrize("name", OLDER)
def test_on_a_fork_only_the_exploit_replay_runs_and_only_when_there_are_exploits(name):
    steps = _steps(name)
    names = list(steps)
    assert names.index(DETECT) == 1 and names[-1] == GATE  # right after the checkout, and last: nothing after it can undo its answer
    assert steps[GATE]["if"] == f"always() && {HAS}"
    for title in ("Set up Node", "Set up uv", "Get Snare and its browser engine", "Start the app"):
        assert steps[title]["if"] == f"{NOT_FORK} || {HAS}", title
    for title in names[names.index("Start the app") + 1:-1]:  # Snare's own run and what it publishes: never on a fork, as before
        assert NOT_FORK in (steps[title]["if"] or ""), title
    assert steps[DETECT]["run"] == _steps(OLDER[0])[DETECT]["run"] and steps[GATE]["run"] == _steps(OLDER[0])[GATE]["run"]
    want = next(l.strip() for l in EXPLOITS_FILE.read_text().splitlines() if l.strip().startswith("snare attack "))
    assert want in steps[GATE]["run"]  # the same replay as the exploits workflow


def _bash(script: str, cwd: Path, env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(["/bin/bash", "-e", "-c", script], cwd=cwd, env=env, capture_output=True, text=True, timeout=60)


def _git(repo, *args):
    subprocess.run([shutil.which("git"), "-c", "user.email=t@example.test", "-c", "user.name=t", "-c", "commit.gpgsign=false", *args],
                   cwd=repo, check=True, capture_output=True)


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
@pytest.mark.parametrize("on_base,on_head,found", [([], [], "false"), (["a.json"], ["a.json"], "true"), ([], ["a.json"], "true"),
                                                   (["a.json"], [], "true"), (["README.md", "old/b.json"], ["README.md"], "false"),
                                                   ([], ["A.JSON"], "true")])
def test_the_detect_step_counts_exploits_on_either_side(tmp_path, on_base, on_head, found):
    def put(files):
        shutil.rmtree(tmp_path / "exploits", ignore_errors=True)
        for f in files:
            path = tmp_path / "exploits" / f
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}")
        _git(tmp_path, "add", "-A")
        _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "x")

    (tmp_path / "app.txt").write_text("app")
    _git(tmp_path, "init", "-q", "-b", "main")
    put(on_base)
    _git(tmp_path, "update-ref", "refs/remotes/origin/main", "HEAD")
    put(on_head)
    for fork in ("true", "false"):
        output = tmp_path.parent / f"{tmp_path.name}-{fork}"
        done = _bash(_steps(OLDER[0])[DETECT]["run"], tmp_path, {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "BASE_REF": "main",
                                                              "FROM_FORK": fork, "GITHUB_OUTPUT": str(output)})
        assert done.returncode == 0, done.stderr
        assert output.read_text().split() == [f"exploits={found}", f"fork={fork}"]
    bad = _bash(_steps(OLDER[0])[DETECT]["run"], tmp_path, {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "BASE_REF": "no-such-branch",
                                                         "FROM_FORK": "false", "GITHUB_OUTPUT": str(tmp_path / "o")})
    assert bad.returncode != 0  # a base Snare cannot read fails the job; it is never read as "no exploits"


@pytest.mark.parametrize("name", [*OLDER, "snare-exploits.yml"])
@pytest.mark.parametrize("code", [0, 1, 2, 3, 130])
def test_only_exit_0_from_the_exploit_replay_passes(tmp_path, name, code):
    """The workflow's own script, with a stand-in for snare that exits with each code."""
    stub = tmp_path / "bin" / "snare"
    stub.parent.mkdir()
    stub.write_text(f"#!/bin/sh\necho 'comment text'\nexit {code}\n")
    stub.chmod(0o755)
    env = {"PATH": f"{stub.parent}:{os.environ['PATH']}", "HOME": str(tmp_path), "RUNNER_TEMP": str(tmp_path), "BASE_REF": "main",
           "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"), "GITHUB_OUTPUT": str(tmp_path / "output")}
    steps = _steps(name)
    if name in OLDER:
        done = _bash(steps[GATE]["run"], tmp_path, {**env, "FROM_FORK": "false"})
        assert "comment text" in (tmp_path / "summary").read_text()
    else:
        assert _bash(steps["Replay the saved exploits"]["run"], tmp_path, env).returncode == 0
        got = (tmp_path / "output").read_text().strip().split("=")[1]
        done = _bash(steps["Pass only when every saved exploit was blocked again"]["run"], tmp_path, {**env, "CODE": got, "FROM_FORK": "false"})
    assert (done.returncode == 0) == (code == 0), done.stdout + done.stderr


# ---- snare-pr.yml: the pull request gate (locks, keyless checks, suspects, code scanning, one comment) ----

GATE_FILE = FILE.with_name("snare-pr.yml")
LOCKS_STEP = "Run the locks"
GATE_STEP = "Apply the gate on the verdict, the locks and the suspects"
FOUND = "Look for locks, here and on the base branch"


def test_the_gate_workflow_is_safe_to_copy_and_least_privilege():
    text = GATE_FILE.read_text()
    code = _no_comments(text)
    assert "\t" not in text
    assert not re.search(r"^\s*pull_request_target\s*:", code, re.M) and re.search(r"^on:\s*\n\s+pull_request:\s*$", code, re.M)
    uses = re.findall(r"uses:\s*(\S+)", code)
    assert len(uses) == 5  # checkout, node, uv, the code scanning upload and the report artifact the fix workflow reads
    for line in uses:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", line), line
    perms = code.split("permissions:", 1)[1].split("concurrency:", 1)[0]
    assert re.findall(r"^\s+([\w-]+): (\w+)", perms, re.M) == [("contents", "read"), ("pull-requests", "write"), ("security-events", "write")]
    assert "persist-credentials: false" in code and "continue-on-error" not in code
    for block in re.findall(r"run: \|\n((?:(?:\s{10,}.*)?\n)+)", code):
        assert "${{" not in block, block  # expressions reach a script only through env, never pasted into it
    assert not re.search(r"^ {4}if:", code, re.M)  # a skipped job counts as passed, forks included
    assert code.count("secrets.") == 4 and not re.search(r"(?i)api_key|SNARE_MODEL:", code)


def test_the_gate_workflow_turns_e2e_telemetry_off_in_the_job_env():
    code = _no_comments(GATE_FILE.read_text())
    env = code.split("    env:\n", 1)[1].split("    steps:", 1)[0]
    assert re.search(r'^\s+E2E_TELEMETRY_DISABLED: "1"', env, re.M) and re.search(r'^\s+DO_NOT_TRACK: "1"', env, re.M)
    assert "--no-install e2e run --config security-tests/e2e.config.ts" in code  # the locks run with the e2e that Snare's own copy installed, nothing fetched


def test_the_gate_workflow_says_plainly_what_it_needs_and_marks_the_block_to_change():
    text = GATE_FILE.read_text()
    assert "LOCKS NEED A RUNNING TEST COPY OF YOUR APP" in text and "TEST database" in text and "Never point it at production" in text
    assert "--- your block starts here ---" in text and "--- your block ends here ---" in text
    assert re.search(r"- name: Start the app and its test database # CHANGE", text)
    assert "SUSPECTS_GATE" in text and "SNARE_SARIF_DIR" in text and "GitHub Advanced Security" in text


def test_the_gate_workflow_has_every_step_in_order_and_the_gate_is_last():
    names = list(_steps("snare-pr.yml"))
    want = [FOUND, "Set up Node", "Set up uv", "Get Snare and its browser engine", "Start the app and its test database",
            "Run Snare's keyless checks and write the comment", LOCKS_STEP, "Send the findings to code scanning", "Keep the report for the optional fix workflow (snare-fix.yml)",
            "Create or update the one Snare comment", GATE_STEP]
    assert names[1:] == want and names[0] == "Check out the app"
    text = _no_comments(GATE_FILE.read_text())
    assert "--format pr-comment" in text and "--max-model-calls 0" in text and "--yes" in text and ".snare/report/findings.sarif" in text
    from snare_scanner import pr_comment
    assert pr_comment.MARKER in text and "github-actions[bot]" in text and "-X PATCH" in text and "-X POST" in text
    assert _steps("snare-pr.yml")[GATE_STEP]["if"] == "always()"


def test_on_a_fork_only_the_locks_run_and_nothing_needs_a_write_token():
    steps = _steps("snare-pr.yml")
    NOT_F, LOCKS = "steps.found.outputs.fork != 'true'", "steps.found.outputs.locks == 'true'"
    for title in ("Set up Node", "Set up uv", "Get Snare and its browser engine", "Start the app and its test database"):
        assert steps[title]["if"] == f"{NOT_F} || {LOCKS}", title
    assert steps["Run Snare's keyless checks and write the comment"]["if"] == NOT_F
    assert steps[LOCKS_STEP]["if"] == f"always() && {LOCKS}"
    assert NOT_F in steps["Send the findings to code scanning"]["if"] and NOT_F in steps["Create or update the one Snare comment"]["if"]


def test_the_locks_step_records_the_exit_code_of_e2e_whatever_it_is(tmp_path):
    bin_dir = tmp_path / "snare" / "runner" / "e2e" / "node_modules" / ".bin"
    bin_dir.mkdir(parents=True)
    npx = tmp_path / "npxbin" / "npx"
    npx.parent.mkdir()
    npx.write_text('#!/bin/sh\necho "$@" > "$STUB_LOG"\necho "PATH=$PATH" >> "$STUB_LOG"\nexit "${STUB_EXIT:-0}"\n')
    npx.chmod(0o755)
    for code in ("0", "1", "7"):
        env = {"PATH": f"{npx.parent}:{os.environ['PATH']}", "HOME": str(tmp_path), "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / f"out{code}"),
               "STUB_LOG": str(tmp_path / "log"), "STUB_EXIT": code}
        done = _bash(_steps("snare-pr.yml")[LOCKS_STEP]["run"], tmp_path, env)
        assert done.returncode == 0 and (tmp_path / f"out{code}").read_text().strip() == f"code={code}"
        log = (tmp_path / "log").read_text()
        assert log.startswith("--no-install e2e run --config security-tests/e2e.config.ts") and str(bin_dir) in log


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
@pytest.mark.parametrize("on_base,on_head,found", [([], [], "false"), (["a.e2e.ts"], ["a.e2e.ts"], "true"), ([], ["a.e2e.ts"], "true"),
                                                   (["a.e2e.ts"], [], "true"), (["notes.md", "sub/b.e2e.ts"], ["notes.md"], "false"), ([], ["A.E2E.TS"], "true")])
def test_the_gate_finds_locks_on_either_side_so_deleting_them_all_still_fails(tmp_path, on_base, on_head, found):
    def put(files):
        shutil.rmtree(tmp_path / "security-tests", ignore_errors=True)
        for f in files:
            path = tmp_path / "security-tests" / f
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("// lock")
        _git(tmp_path, "add", "-A")
        _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "x")

    (tmp_path / "app.txt").write_text("app")
    _git(tmp_path, "init", "-q", "-b", "main")
    put(on_base)
    _git(tmp_path, "update-ref", "refs/remotes/origin/main", "HEAD")
    put(on_head)
    output = tmp_path.parent / f"{tmp_path.name}-found"
    done = _bash(_steps("snare-pr.yml")[FOUND]["run"], tmp_path, {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "BASE_REF": "main", "FROM_FORK": "false", "GITHUB_OUTPUT": str(output)})
    assert done.returncode == 0, done.stderr
    assert output.read_text().split() == [f"locks={found}", "fork=false"]
    bad = _bash(_steps("snare-pr.yml")[FOUND]["run"], tmp_path, {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "BASE_REF": "nope", "FROM_FORK": "false", "GITHUB_OUTPUT": str(tmp_path / "o")})
    assert bad.returncode != 0  # a base Snare cannot read fails the job; it is never read as "no locks"


def _gate(tmp_path, *, fork="false", locks_found="false", locks_code="", code="0", gate="fail", suspects=False):
    report = tmp_path / ".snare" / "report"
    shutil.rmtree(tmp_path / ".snare", ignore_errors=True)
    report.mkdir(parents=True)
    (report / "report.json").write_text('{\n  "lanes": [\n    {\n      "name": "' + ("suspects" if suspects else "secrets") + '",\n      "state": "not_checked"\n    }\n  ]\n}')
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "FROM_FORK": fork, "LOCKS_FOUND": locks_found, "LOCKS_CODE": locks_code, "CODE": code, "SUSPECTS_GATE": gate}
    return _bash(_steps("snare-pr.yml")[GATE_STEP]["run"], tmp_path, env)


@pytest.mark.parametrize("code,passes", [("0", True), ("1", False), ("2", False), ("", False), ("130", False)])
def test_the_gate_passes_only_on_a_snare_exit_of_0_or_an_incomplete_with_no_suspect(tmp_path, code, passes):
    assert (_gate(tmp_path, code=code).returncode == 0) == passes


def test_an_incomplete_with_an_open_suspect_fails_unless_the_gate_is_set_to_warn(tmp_path):
    assert _gate(tmp_path, code="3", suspects=True).returncode == 1
    assert _gate(tmp_path, code="3", suspects=True, gate="warn").returncode == 0
    ok = _gate(tmp_path, code="3", suspects=False)
    assert ok.returncode == 0 and "::warning::" in ok.stdout  # another INCOMPLETE (a tool is missing) only warns


@pytest.mark.parametrize("locks_code,passes", [("0", True), ("1", False), ("2", False), ("", False)])
def test_a_lock_that_fails_or_cannot_run_fails_the_job(tmp_path, locks_code, passes):
    done = _gate(tmp_path, locks_found="true", locks_code=locks_code)
    assert (done.returncode == 0) == passes, done.stdout
    if not passes:
        assert "::error::A lock failed or could not run" in done.stdout


def test_a_lock_failure_is_not_hidden_by_a_clear_verdict_and_a_fork_still_fails_on_its_locks(tmp_path):
    assert _gate(tmp_path, code="0", locks_found="true", locks_code="1").returncode == 1
    fork = _gate(tmp_path, fork="true", code="", locks_found="true", locks_code="1")
    assert fork.returncode == 1 and "fork" in fork.stdout
    assert _gate(tmp_path, fork="true", code="", locks_found="false").returncode == 0  # nothing to run on a fork: Snare's own run is left out
    assert _gate(tmp_path, fork="true", code="", locks_found="true", locks_code="0").returncode == 0
