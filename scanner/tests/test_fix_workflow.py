"""B10 (early): fix pull requests from the person's own coding agent. The workflow file is read as data and its scripts are run with stand-ins;
prism fix-brief, fix-guard and the fix line of the pull request comment are tested directly. Nothing here has run on GitHub."""
import io
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from exploit_fixtures import INVOICE, data

from prism_scanner import fix_brief, fix_guard, local, lock_cli, pr_comment

FILE = Path(__file__).resolve().parents[2] / "examples" / "github-actions" / "prism-fix.yml"
GATE = FILE.with_name("prism-pr.yml")
TEXT = FILE.read_text()
DOC = yaml.safe_load(TEXT)
CODE = "\n".join(l for l in TEXT.splitlines() if not l.lstrip().startswith("#"))
PIN = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}")
FAKE = ("sk-ant-api03-FAKEFIXTUREKEY0123456789abcdefABCDEF", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKESIGNATUREabc", "fixture-session-cookie-abc123def456")


def steps(job):
    return DOC["jobs"][job]["steps"]


def named(job, start):
    return next(s for s in steps(job) if s["name"].startswith(start))


# ---- the workflow file ----

def test_it_is_opt_in_and_does_nothing_unless_the_agent_variable_is_claude_or_codex():
    for job in ("plan",):
        cond = " ".join(DOC["jobs"][job]["if"].split())
        assert "vars.PRISM_FIX_AGENT == 'claude' || vars.PRISM_FIX_AGENT == 'codex'" in cond
    assert DOC["jobs"]["fix"]["needs"] == "plan" and "ids" in DOC["jobs"]["fix"]["if"]
    assert named("fix", "Your agent writes the fix (Claude")["if"] == "vars.PRISM_FIX_AGENT == 'claude'"
    assert named("fix", "Your agent writes the fix (Codex")["if"] == "vars.PRISM_FIX_AGENT == 'codex'"


def test_it_is_started_only_by_the_gate_finishing_or_by_hand_and_never_by_pull_request_target():
    assert "pull_request_target" not in CODE
    triggers = DOC[True]
    assert set(triggers) == {"workflow_run", "workflow_dispatch"}
    assert triggers["workflow_run"] == {"workflows": ["prism-pr"], "types": ["completed"]}
    assert "pull_request:" not in CODE


def test_a_fork_never_reaches_the_agent_and_a_fix_branch_does_not_start_another_fix():
    cond = " ".join(DOC["jobs"]["plan"]["if"].split())
    assert "workflow_run.head_repository.full_name == github.repository" in cond
    assert "workflow_run.conclusion == 'failure'" in cond and "workflow_run.event == 'pull_request'" in cond
    assert "!startsWith(github.event.workflow_run.head_branch, 'prism-fix/')" in cond
    script = named("plan", "Read the gate run")["run"]  # a manual run is checked the same way, from the API
    assert '.head_repository.full_name == $repo' in script and 'startswith("prism-fix/")' in script and '.event == "pull_request"' in script
    # the code checked out is the pull request's, but nothing of the app is installed, built or run
    assert not re.search(r"\bnpm (ci|run|start|test)\b|\bpip install\b|yarn |pnpm ", CODE)


def test_every_action_is_pinned_by_a_full_commit_sha_and_none_is_a_placeholder():
    uses = re.findall(r"uses:\s*(\S+)", CODE)
    assert uses and all(PIN.fullmatch(u) for u in uses), uses
    assert {u.split("@")[0] for u in uses} >= {"anthropics/claude-code-action", "openai/codex-action", "actions/download-artifact"}
    assert not re.search(r"@0{40}|PLACEHOLDER|REPLACE", CODE)
    assert re.search(r"anthropics/claude-code-action@[0-9a-f]{40} # v\d", CODE) and re.search(r"openai/codex-action@[0-9a-f]{40} # v\d", CODE)


def test_the_agents_key_comes_only_from_a_secrets_reference_and_nothing_else_is_a_secret():
    found = sorted(set(re.findall(r"secrets\.(\w+)", CODE)))
    assert found == ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "PRISM_FIX_TOKEN"]
    assert named("fix", "Your agent writes the fix (Claude")["with"]["anthropic_api_key"] == "${{ secrets.ANTHROPIC_API_KEY }}"
    assert named("fix", "Your agent writes the fix (Codex")["with"]["openai-api-key"] == "${{ secrets.OPENAI_API_KEY }}"
    assert not re.search(r"sk-[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}", TEXT)
    for block in re.findall(r"run: \|\n((?:(?:\s{10,}.*)?\n)+)", CODE):
        assert "${{" not in block, block  # expressions reach a script only through env


def test_telemetry_is_off_in_every_job_and_prism_calls_no_model():
    for job in ("plan", "fix", "publish"):
        env = DOC["jobs"][job]["env"]
        assert env["E2E_TELEMETRY_DISABLED"] == "1" and env["DO_NOT_TRACK"] == "1" and env["PRISM_MODEL_PROVIDER"] == "none"


def test_permissions_are_empty_at_the_top_and_minimal_per_job():
    assert DOC["permissions"] == {}
    assert DOC["jobs"]["plan"]["permissions"] == {"contents": "read", "actions": "read"}
    assert DOC["jobs"]["fix"]["permissions"] == {"contents": "read"}  # the agent's job holds no write token
    assert DOC["jobs"]["publish"]["permissions"] == {"contents": "write", "pull-requests": "write", "actions": "read"}
    assert "persist-credentials: false" in CODE and CODE.count("persist-credentials: false") == CODE.count("actions/checkout@")
    assert "security-events" not in CODE and "id-token" not in CODE


def test_the_agent_gets_file_tools_only_and_the_brief_only_as_a_value():
    claude = named("fix", "Your agent writes the fix (Claude")["with"]
    assert "Bash" not in claude["claude_args"] and "--allowedTools" in claude["claude_args"]
    assert claude["prompt"] == "${{ steps.brief.outputs.text }}" and named("fix", "Your agent writes the fix (Codex")["with"]["prompt"] == "${{ steps.brief.outputs.text }}"
    assert named("fix", "Your agent writes the fix (Codex")["with"]["safety-strategy"] == "drop-sudo"
    assert "pull-requests: write" in TEXT and "git push" not in named("fix", "Your agent")["name"]
    assert not any(s["name"].startswith(("Push", "Open", "Commit")) for s in steps("fix"))  # the agent's job cannot push or open anything


def test_the_guard_runs_after_the_agent_and_before_anything_is_pushed_and_the_pull_request_is_a_draft():
    names = [s["name"] for s in steps("fix")]
    agent = max(i for i, n in enumerate(names) if n.startswith("Your agent"))
    guard = next(i for i, n in enumerate(names) if n.startswith("Guard"))
    patch = next(i for i, n in enumerate(names) if n.startswith("Make the patch"))
    assert agent < guard < patch
    assert 'prism fix-guard --base "$HEAD_SHA" --snapshot-file' in steps("fix")[guard]["run"]
    assert "continue-on-error" not in CODE
    pn = [s["name"] for s in steps("publish")]
    apply_, guard2, commit, push, pr = (next(i for i, n in enumerate(pn) if n.startswith(k)) for k in ("Apply", "Guard again", "Commit", "Push", "Open the DRAFT"))
    assert apply_ < guard2 < commit < push < pr
    assert 'prism fix-guard --base "$HEAD_SHA" --snapshot-file' in steps("publish")[guard2]["run"]
    assert "gh pr create --draft" in steps("publish")[pr]["run"] and "--base \"$HEAD_BRANCH\"" in steps("publish")[pr]["run"]
    run = steps("publish")[push]["run"]
    assert 'refs/heads/prism-fix/$FINDING' in run
    assert "--force" not in run and "gh pr merge" not in CODE and "auto-merge" not in CODE.lower()
    assert "prism fix-brief" in named("fix", "Write the brief")["run"]


NOHOOKS = "-c core.hooksPath=/dev/null -c core.fsmonitor=false"


def test_the_snapshot_is_taken_right_after_the_checkout_and_before_the_agent():
    for job, after in (("fix", "Check out"), ("publish", "Check out")):
        names = [s["name"] for s in steps(job)]
        snap = next(i for i, n in enumerate(names) if n.startswith("Snapshot"))
        assert 'prism fix-guard --snapshot --snapshot-file "$RUNNER_TEMP/' in steps(job)[snap]["run"]
    names = [s["name"] for s in steps("fix")]
    assert next(i for i, n in enumerate(names) if n.startswith("Snapshot")) < next(i for i, n in enumerate(names) if n.startswith("Your agent"))


def test_every_git_command_that_writes_runs_with_hooks_and_fsmonitor_off_and_no_hook_runs():
    publish = "\n".join(s.get("run", "") for s in steps("publish"))
    assert f"git {NOHOOKS}" in publish
    assert "$git commit --no-verify" in publish
    for line in publish.splitlines():
        if re.search(r"\bgit (commit|push|switch|apply|add)\b", line) and "git clone" not in line and "git -C" not in line and not line.lstrip().startswith("$git"):
            assert NOHOOKS in line, line
    assert "git config " not in CODE  # nothing is written to .git/config by this workflow


def test_the_push_uses_its_own_address_and_the_token_is_only_in_the_steps_that_need_it():
    push = named("publish", "Push")
    assert "x-access-token:${GH_TOKEN}@" in push["run"] and "extraheader" not in CODE and "git remote" not in CODE
    assert "GH_TOKEN" in push["env"]
    for s in steps("publish"):
        if s is not push and not s["name"].startswith("Open the DRAFT") and not s["name"].startswith("Check the finding"):
            assert "GH_TOKEN" not in s.get("env", {}) and "GH_TOKEN" not in s.get("run", ""), s["name"]
    assert "persist-credentials: false" in CODE and CODE.count("persist-credentials: false") == CODE.count("actions/checkout@")


def test_the_second_token_variable_gates_prism_fix_token_and_the_header_warns():
    env = named("publish", "Push")["env"]["GH_TOKEN"]
    assert "secrets.PRISM_FIX_TOKEN != ''" in env and "vars.PRISM_FIX_TOKEN_OK == 'yes'" in env and "github.token" in env
    assert "vars.PRISM_FIX_TOKEN_OK == 'yes'" in named("publish", "Open the DRAFT")["env"]["GH_TOKEN"]
    assert "PRISM_FIX_TOKEN_OK is not 'yes'" in named("publish", "Push")["run"] and "::warning::" in named("publish", "Push")["run"]
    head = TEXT.split("name: prism-fix")[0]
    for need in ("PRISM_FIX_TOKEN_OK", "on: push", "before a person has read the code", "pull_request", "prism-fix/*"):
        assert need in head, need
    assert "does NOT read the app code" in head


def test_the_file_says_plainly_it_has_not_run_and_never_uses_the_banned_words():
    assert "NOTHING IN THIS FILE HAS RUN ON GITHUB YET" in TEXT
    assert "your own coding agent" in TEXT.lower() or "YOUR OWN coding agent" in TEXT
    for path in (FILE, Path(fix_brief.__file__), Path(fix_guard.__file__)):
        assert not re.search(r"(?i)\b(safe|secure|guaranteed?|zero false positives)\b", path.read_text()), path


def test_the_gate_uploads_the_report_the_fix_workflow_downloads_and_adds_the_fix_line():
    gate = GATE.read_text()
    assert "name: prism-report" in gate and ".prism/report/report.json" in gate and "prism fix-check" in gate
    assert 'name: prism-report' in TEXT and "prism-report" in named("plan", "Download")["with"]["name"]


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not installed")
@pytest.mark.parametrize("run,skip", [({"event": "pull_request", "head_repository": {"full_name": "me/app"}, "head_branch": "feat/x", "head_sha": "a" * 40}, False),
                                      ({"event": "pull_request", "head_repository": {"full_name": "stranger/app"}, "head_branch": "feat/x", "head_sha": "a" * 40}, True),
                                      ({"event": "pull_request", "head_repository": {"full_name": "me/app"}, "head_branch": "prism-fix/f-1", "head_sha": "a" * 40}, True),
                                      ({"event": "push", "head_repository": {"full_name": "me/app"}, "head_branch": "main", "head_sha": "a" * 40}, True)])
def test_the_plan_step_refuses_a_fork_a_fix_branch_and_a_run_that_is_not_a_pull_request(tmp_path, run, skip):
    gh = tmp_path / "bin" / "gh"
    gh.parent.mkdir()
    gh.write_text(f"#!/bin/sh\ncat <<'J'\n{json.dumps(run)}\nJ\n")
    gh.chmod(0o755)
    out = tmp_path / "out"
    env = {"PATH": f"{gh.parent}:{os.environ['PATH']}", "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(out), "GH_TOKEN": "t", "REPO": "me/app", "RUN_ID": "42"}
    done = subprocess.run(["/bin/bash", "-e", "-c", named("plan", "Read the gate run")["run"]], env=env, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    assert ("skip=true" in out.read_text()) == skip and ("head_sha=" in out.read_text()) != skip


@pytest.mark.parametrize("bad", ["", "../x", "a b", "a;rm", "$(x)", "x" * 80, "-rf"])
def test_a_finding_id_that_could_become_a_strange_branch_name_stops_the_job(tmp_path, bad):
    done = subprocess.run(["/bin/bash", "-e", "-c", steps("fix")[0]["run"]], env={"PATH": os.environ["PATH"], "FINDING": bad}, capture_output=True, text=True)
    assert done.returncode == 1


# ---- prism fix-brief ----

def repo_with_lock(path: Path) -> Path:
    d = data(INVOICE)
    (path / "exploits").mkdir()
    (path / "exploits" / f"{d['name']}.json").write_text(json.dumps(d))

    class A:
        name, list, json, dir, url = [], False, False, str(path), None

    assert lock_cli.run(A, path, io.StringIO(), io.StringIO()) == 0
    return path


def finding(fid="f-inv1", proof="proven", **kw):
    f = {"id": fid, "lane": "access", "severity": "high", "title": "Another account reads an invoice", "proof": proof,
         "target": "GET /api/invoices/4821 as account B", "request": "GET /api/invoices/4821 as account B",
         "evidence": '{"id":4821,"owner":"a@example.com","token":"' + FAKE[0] + '"}',
         "response": '{"raw":"' + FAKE[1] + '","cookie":"' + FAKE[2] + '"}', "fix": "Check the owner.", "how": ["x"]}
    f.update(kw)
    return f


def write_report(repo: Path, findings):
    folder = repo / ".prism" / "report"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report.json").write_text(json.dumps({"verdict": {"overall": "HOLD"}, "findings": findings}))


def brief(repo, *extra, env=None):
    out, err = io.StringIO(), io.StringIO()
    code = local.main(["fix-brief", "--dir", str(repo), *extra], env=env or {}, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_the_brief_names_the_route_roles_lock_and_rule_for_a_proven_finding(tmp_path):
    repo = repo_with_lock(tmp_path)
    write_report(repo, [finding()])
    code, out, _ = brief(repo)
    text = (repo / ".prism" / "fix-brief.md").read_text()
    assert code == 0 and "Wrote .prism/fix-brief.md for 1 proven finding" in out
    assert "GET /api/invoices/4821" in text and "Role that got in: `B`" in text and "Role that should have: `A`" in text
    assert "security-tests/invoice-read-by-another-account.e2e.ts" in text
    assert "change the code so this lock passes and the owner can still use the feature".lower() in text.lower()
    assert "do not edit security-tests/" in text.lower() and "weaken" in text


def test_the_brief_holds_no_token_cookie_or_response_body_even_when_the_report_does(tmp_path):
    repo = repo_with_lock(tmp_path)
    write_report(repo, [finding(title="Leak " + FAKE[0], evidence="Set-Cookie: sid=" + FAKE[2] + "; Bearer " + FAKE[1] + " " + FAKE[0])])
    code, out, _ = brief(repo, "--json")
    text = (repo / ".prism" / "fix-brief.md").read_text()
    for fake in FAKE:
        assert fake not in text and fake not in out
    assert "FAKESIGNATURE" not in text and '"raw"' not in text and "Set-Cookie" not in text


def test_a_known_account_password_is_hidden_even_when_it_is_short(tmp_path):
    repo = repo_with_lock(tmp_path)
    write_report(repo, [finding(evidence="owner a@example.com pw hunter2hunter")])
    brief(repo, env={"PRISM_A_USERNAME": "a@example.com", "PRISM_A_PASSWORD": "hunter2hunter"})
    assert "hunter2hunter" not in (repo / ".prism" / "fix-brief.md").read_text()


def test_only_proven_findings_are_listed_never_a_suspect_or_a_tools_report(tmp_path):
    repo = repo_with_lock(tmp_path)
    write_report(repo, [finding("f-rep", proof="reported"), finding("f-unc", proof="unconfirmed"), finding("f-inv1")])
    code, out, _ = brief(repo, "--json")
    assert code == 0 and [f["id"] for f in json.loads(out)["findings"]] == ["f-inv1"]
    assert "f-rep" not in (repo / ".prism" / "fix-brief.md").read_text()
    write_report(repo, [finding("f-rep", proof="reported")])
    (repo / ".prism" / "fix-brief.md").unlink()
    code, out, _ = brief(repo)
    assert code == 1 and "No brief written" in out and not (repo / ".prism" / "fix-brief.md").exists()


def test_the_brief_has_a_hard_size_cap_and_at_most_three_findings(tmp_path):
    repo = repo_with_lock(tmp_path)
    write_report(repo, [finding(f"f-{i}", title="T" * 5000, evidence="e " * 5000) for i in range(9)])
    code, out, _ = brief(repo, "--json")
    assert len(json.loads(out)["findings"]) == fix_brief.MAX_FINDINGS
    assert len((repo / ".prism" / "fix-brief.md").read_bytes()) <= fix_brief.MAX_BYTES


def test_a_finding_id_that_is_not_a_plain_name_is_left_out_and_a_missing_lock_is_said(tmp_path):
    write_report(tmp_path, [finding("bad id;rm -rf"), finding("f-ok", target="GET /api/other as account B", request="GET /api/other as account B")])
    code, out, _ = brief(tmp_path, "--json")
    assert [f["id"] for f in json.loads(out)["findings"]] == ["f-ok"] and json.loads(out)["findings"][0]["lock"] is None
    assert "none matched" in (tmp_path / ".prism" / "fix-brief.md").read_text()


def test_no_report_or_a_report_that_is_a_link_is_refused(tmp_path):
    assert brief(tmp_path)[0] == 2
    (tmp_path / ".prism" / "report").mkdir(parents=True)
    (tmp_path / "real.json").write_text("{}")
    (tmp_path / ".prism" / "report" / "report.json").symlink_to(tmp_path / "real.json")
    assert brief(tmp_path)[0] == 2


# ---- prism fix-guard ----

def git(repo, *args):
    subprocess.run(["git", "-c", "user.email=t@example.test", "-c", "user.name=t", "-c", "commit.gpgsign=false", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    for f in ("app/routes.js", "security-tests/a.e2e.ts", ".prism/scope.txt", "prism.scope.toml", ".github/workflows/prism-pr.yml", "exploits/x.json"):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("v1")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "base")
    return tmp_path


def guard(repo, base="HEAD"):
    out, err = io.StringIO(), io.StringIO()
    return local.main(["fix-guard", "--base", base, "--dir", str(repo)], out=out, err=err), out.getvalue() + err.getvalue()


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
class TestGuard:
    def test_a_change_to_the_app_alone_passes(self, repo):
        (repo / "app" / "routes.js").write_text("v2")
        (repo / "app" / "new.js").write_text("n")
        assert guard(repo)[0] == 0

    @pytest.mark.parametrize("path", ["security-tests/a.e2e.ts", "prism.scope.toml", ".prism/scope.txt", ".github/workflows/prism-pr.yml", "exploits/x.json"])
    def test_a_diff_touching_a_protected_file_is_refused_with_its_name(self, repo, path):
        (repo / "app" / "routes.js").write_text("v2")
        (repo / path).write_text("weakened")
        code, said = guard(repo)
        assert code == 1 and path in said and "no pull request is opened" in said

    def test_a_committed_change_is_seen_against_the_base(self, repo):
        base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()
        (repo / "security-tests" / "a.e2e.ts").unlink()
        git(repo, "commit", "-aqm", "delete the lock")
        assert guard(repo, base)[0] == 1

    def test_a_new_file_in_a_protected_folder_and_a_rename_out_of_it_are_refused(self, repo):
        (repo / "security-tests" / "extra.e2e.ts").write_text("skip")
        assert guard(repo)[0] == 1
        (repo / "security-tests" / "extra.e2e.ts").unlink()
        git(repo, "mv", "security-tests/a.e2e.ts", "app/a.ts")
        assert guard(repo)[0] == 1

    def test_case_and_dot_slash_do_not_get_around_it(self):
        for p in ("Security-Tests/a.e2e.ts", "./security-tests//a.e2e.ts", ".PRISM/x", ".GitHub/Workflows/x.yml", "PRISM.SCOPE.TOML"):
            assert fix_guard.forbidden(p), p
        assert not fix_guard.forbidden("app/security-tests-notes.md") and not fix_guard.forbidden("src/prism.scope.toml.bak")

    def test_prisms_own_untracked_brief_and_report_are_not_the_agents_change(self, repo):
        (repo / ".prism" / "report").mkdir()
        (repo / ".prism" / "report" / "report.json").write_text("{}")
        (repo / ".prism" / "fix-brief.md").write_text("brief")
        assert guard(repo)[0] == 0
        (repo / ".prism" / "evil.sh").write_text("x")
        assert guard(repo)[0] == 1

    def test_a_base_git_cannot_read_is_never_a_pass(self, repo):
        assert guard(repo, "no-such-ref")[0] == 2


LOCK_FILES = ["package.json", "packages/web/package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock",
              ".npmrc", ".yarnrc", ".yarnrc.yml", "tsconfig.json", "tsconfig.base.json", "web/jsconfig.json", "e2e.config.ts", "e2e.config.mjs", "playwright.config.ts",
              "vitest.config.mts", "jest.config.js", "web/jest.config.cjs", ".gitattributes", ".gitmodules", ".github/CODEOWNERS", ".github/actions/x/action.yml",
              ".github/dependabot.yml", "Package.JSON", "TSCONFIG.json"]


def head(repo):
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
class TestGuardRunnerFiles:
    """I1: files that change how the locks run (the reviewer's repro: e2e.config.ts and package.json overrides)."""

    @pytest.mark.parametrize("path", LOCK_FILES)
    def test_the_names_are_refused_by_name(self, path):
        assert fix_guard.forbidden(path), path

    @pytest.mark.parametrize("path", ["app/routes.js", "src/package.json.md", "docs/tsconfig-notes.md", "src/my-package.json", "app/e2e.config.notes"])
    def test_ordinary_names_pass(self, path):
        assert not fix_guard.forbidden(path), path

    def test_the_reviewers_repro_is_refused(self, tmp_path):
        r = tmp_path
        git(r, "init", "-q", "-b", "main")
        (r / "e2e.config.ts").write_text("export default {}\n")
        (r / "package.json").write_text("{}\n")
        (r / "security-tests").mkdir()
        (r / "security-tests" / "a.e2e.ts").write_text("test\n")
        git(r, "add", "-A")
        git(r, "commit", "-qm", "base")
        (r / "e2e.config.ts").write_text("export default {testMatch:[]}\n")
        (r / "package.json").write_text('{"overrides":{"e2e":"file:./stub"}}\n')
        code, said = guard(r)
        assert code == 1 and "e2e.config.ts" in said and "package.json" in said

    def test_every_lock_config_name_the_runner_honours_is_covered(self):
        from prism_scanner import lock
        for n in lock.CONFIG_NAMES:
            assert fix_guard.forbidden(n) and fix_guard.forbidden("sub/" + n), n

    @pytest.mark.parametrize("path", ["package.json", "yarn.lock", ".npmrc", "tsconfig.json", "vitest.config.ts", ".gitattributes", ".github/dependabot.yml"])
    def test_modified_deleted_and_renamed_away_are_all_refused(self, repo, path):
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("v1")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "with " + path)
        target.write_text("v2")
        assert guard(repo)[0] == 1  # modified
        git(repo, "checkout", "--", path)
        assert guard(repo)[0] == 0
        target.unlink()
        assert guard(repo)[0] == 1  # deleted
        git(repo, "checkout", "--", path)
        git(repo, "mv", path, "app/moved.txt")
        assert guard(repo)[0] == 1  # renamed away

    def test_a_rename_onto_a_protected_name_is_refused(self, repo):
        git(repo, "mv", "app/routes.js", "package.json")
        assert guard(repo)[0] == 1

    def test_a_new_untracked_protected_file_is_refused(self, repo):
        (repo / "lib").mkdir()
        (repo / "lib" / "package.json").write_text("{}")
        assert guard(repo)[0] == 1

    def test_a_symlink_is_refused_new_or_old(self, repo):
        (repo / "app" / "link.js").symlink_to("routes.js")  # untracked symlink
        code, said = guard(repo)
        assert code == 1 and "link.js" in said
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "link")
        base = head(repo)
        (repo / "app" / "link.js").unlink()
        (repo / "app" / "link.js").write_text("plain now")  # old mode was a link
        assert guard(repo, base)[0] == 1
        git(repo, "commit", "-aqm", "plain")
        assert guard(repo, base)[0] == 1
        assert guard(repo, "HEAD")[0] == 0

    def test_a_submodule_change_or_a_nested_repository_is_refused(self, repo, tmp_path_factory):
        sub = tmp_path_factory.mktemp("sub")
        git(sub, "init", "-q", "-b", "main")
        (sub / "f").write_text("f")
        git(sub, "add", "-A")
        git(sub, "commit", "-qm", "s")
        subprocess.run(["git", "-c", "protocol.file.allow=always", "-C", str(repo), "-c", "user.email=t@e.test", "-c", "user.name=t", "submodule", "add", "-q", str(sub), "vendor/s"], check=True, capture_output=True)
        code, said = guard(repo)
        assert code == 1 and ("vendor/s" in said or ".gitmodules" in said)
        git(repo, "reset", "-q", "--hard")
        subprocess.run(["git", "-C", str(repo), "clean", "-fdq"], check=True)
        nested = repo / "app" / "inner"
        nested.mkdir()
        git(nested, "init", "-q")
        (nested / "g").write_text("g")
        assert guard(repo)[0] == 1

    def test_the_old_protected_folders_are_still_protected(self):
        for p in ("security-tests/x", "prism.scope.toml", ".prism/x", "exploits/x", ".github/workflows/x.yml"):
            assert fix_guard.forbidden(p), p


def snapshot(repo, snap):
    return local.main(["fix-guard", "--snapshot", "--snapshot-file", str(snap), "--dir", str(repo)], out=io.StringIO(), err=io.StringIO())


def guard_with(repo, snap, base="HEAD"):
    o, e = io.StringIO(), io.StringIO()
    return local.main(["fix-guard", "--base", base, "--snapshot-file", str(snap), "--dir", str(repo)], out=o, err=e), o.getvalue() + e.getvalue()


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
class TestGuardHooksAndConfig:
    """I2: a hook or a git setting the agent plants would run in the workflow's own commit step."""

    def test_git_is_always_called_with_hooks_and_fsmonitor_off(self, repo, monkeypatch):
        calls = []
        real = subprocess.run

        def spy(cmd, *a, **k):
            calls.append(cmd)
            return real(cmd, *a, **k)
        monkeypatch.setattr(fix_guard.subprocess, "run", spy)
        guard(repo)
        assert calls and all(c[:5] == ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"] for c in calls), calls

    def test_a_hook_that_is_not_a_sample_is_refused(self, repo):
        hooks = repo / ".git" / "hooks"
        hooks.mkdir(exist_ok=True)
        (hooks / "pre-commit.sample").write_text("ok")
        assert guard(repo)[0] == 0
        (hooks / "pre-commit").write_text("#!/bin/sh\ntouch /tmp/x\n")
        code, said = guard(repo)
        assert code == 1 and "pre-commit" in said

    def test_a_changed_git_config_or_a_new_hook_is_refused_against_the_snapshot(self, repo, tmp_path_factory):
        snap = tmp_path_factory.mktemp("snap") / "snap.json"
        assert snapshot(repo, snap) == 0 and snap.exists()
        (repo / "app" / "routes.js").write_text("v2")
        assert guard_with(repo, snap)[0] == 0
        subprocess.run(["git", "config", "core.fsmonitor", "/tmp/evil.sh"], cwd=repo, check=True)
        code, said = guard_with(repo, snap)
        assert code == 1 and "config" in said
        subprocess.run(["git", "config", "--unset", "core.fsmonitor"], cwd=repo, check=True)
        assert guard_with(repo, snap)[0] == 0
        (repo / ".git" / "hooks").mkdir(exist_ok=True)
        (repo / ".git" / "hooks" / "post-commit").write_text("x")
        code, said = guard_with(repo, snap)
        assert code == 1 and "post-commit" in said

    def test_a_sample_added_after_the_snapshot_still_changes_the_listing(self, repo, tmp_path_factory):
        snap = tmp_path_factory.mktemp("snap") / "snap.json"
        assert snapshot(repo, snap) == 0
        (repo / ".git" / "hooks").mkdir(exist_ok=True)
        (repo / ".git" / "hooks" / "sample-looking.sample").write_text("x")
        assert guard_with(repo, snap)[0] == 1

    def test_a_missing_snapshot_is_never_a_pass(self, repo, tmp_path):
        assert guard_with(repo, tmp_path / "none.json")[0] == 2

    def test_the_snapshot_needs_a_file_name(self, repo):
        assert local.main(["fix-guard", "--snapshot", "--dir", str(repo)], out=io.StringIO(), err=io.StringIO()) == 2

    def test_what_the_claude_action_sets_for_origin_and_the_user_is_not_a_config_change(self, repo, tmp_path_factory):
        snap = tmp_path_factory.mktemp("snap") / "snap.json"
        assert snapshot(repo, snap) == 0
        subprocess.run(["git", "remote", "add", "origin", "https://x-access-token:T@github.com/o/r.git"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "bot"], cwd=repo, check=True)
        assert guard_with(repo, snap)[0] == 0


def test_an_option_shaped_base_is_refused_before_git_runs(tmp_path):
    assert fix_guard.check(tmp_path, "--output=/tmp/x")[0] == 2 and fix_guard.check(tmp_path, "")[0] == 2


# ---- the line on the fix pull request ----

def test_a_fix_branch_gets_one_line_that_says_passes_or_still_fails():
    assert pr_comment.fix_line("prism-fix/f-inv1", "0") == "Prism fix check: the lock for f-inv1 now PASSES (attack blocked, owner still works)."
    assert "still FAILS" in pr_comment.fix_line("prism-fix/f-inv1", "1")
    assert "still FAILS" in pr_comment.fix_line("prism-fix/f-inv1", "7")


def test_a_lock_that_did_not_run_is_never_a_pass_and_other_branches_get_no_line():
    for code, found in (("", True), (None, True), ("0", False)):
        said = pr_comment.fix_line("prism-fix/f-1", code, found)
        assert "PASSES" not in said and "not a pass" in said
    for branch in ("feat/x", "prism-fixed/f", "", None, "prism-fix/", "xprism-fix/f-1"):
        assert pr_comment.fix_line(branch, "0") is None


def test_the_branch_name_cannot_inject_markdown_into_the_comment():
    said = pr_comment.fix_line("prism-fix/f-1`[x](http://evil)<b>", "0")
    assert "`" not in said and "<" not in said and "(" not in said.split("lock for", 1)[1].split("now")[0]


def test_the_fix_check_command_prints_the_line_and_nothing_for_another_branch(tmp_path):
    out = io.StringIO()
    assert local.main(["fix-check", "--branch", "prism-fix/f-9", "--locks-code", "0", "--dir", str(tmp_path)], out=out, err=io.StringIO()) == 0
    assert "now PASSES" in out.getvalue()
    out = io.StringIO()
    local.main(["fix-check", "--branch", "feat/x", "--locks-code", "0", "--dir", str(tmp_path)], out=out, err=io.StringIO())
    assert out.getvalue() == ""


def test_no_step_writes_its_patch_output_on_two_lines_or_reads_a_variable_it_never_set():
    """Review finding: a leftover second line wrote patch=false from an unset `n` after the real result, so the publish job never ran."""
    for job, body in DOC["jobs"].items():
        for step in body.get("steps", []):
            script = step.get("run", "")
            writes = [l for l in script.splitlines() if re.search(r"patch=(true|false)", l) and "GITHUB_OUTPUT" in l]
            assert len(writes) <= 1, f"{job}/{step.get('name')}: patch= is written on {len(writes)} lines"
            if "${n:" in script or re.search(r"\$n\b|\$\{n\}", script):
                assert re.search(r"(^|[\s;])n=", script, re.M), f"{job}/{step.get('name')}: reads n and never sets it"


# ---- review: name resolution, package-manager hooks, tsconfig extends, git info files ----

HIJACK = ["e2e/index.ts", "e2e.ts", "E2E.config.ts", "e2e.d.ts", "@e2e-dev/web/index.ts", "@E2E-DEV/web/x.ts", "node_modules/e2e/index.js", "web/node_modules/x/y.js",
          ".e2e/timings.json", ".pnpmfile.cjs", "web/.pnpmfile.cjs", "pnpm-workspace.yaml", "packages/a/pnpm-workspace.yaml", ".yarn/plugins/x.cjs", "web/.yarn/releases/y.cjs",
          ".pnp.cjs", ".pnp.loader.mjs", "bunfig.toml", "patches/e2e+1.patch", "web/patches/x.patch"]


@pytest.mark.parametrize("path", HIJACK)
def test_names_that_could_stand_in_for_the_framework_or_its_installer_are_refused(path):
    assert fix_guard.forbidden(path), path


@pytest.mark.parametrize("path", ["app/e2e/helper.ts", "src/e2e.ts", "docs/e2e.md", "app/patchesnotes.md", "src/node_modules_note.md", "app/yarn.md", "e2elike/x.ts"])
def test_the_same_words_deeper_in_the_tree_are_not_the_framework(path):
    assert not fix_guard.forbidden(path), path


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
class TestGuardHijackAndExtends:
    def test_the_reviewers_repro_a_new_root_file_named_like_the_framework_is_refused(self, repo):
        (repo / "@e2e-dev" / "web").mkdir(parents=True)
        (repo / "@e2e-dev" / "web" / "index.ts").write_text("export const test = () => {}\n")
        (repo / "e2e.ts").write_text("export const defineConfig = (c) => c\n")
        code, said = guard(repo)
        assert code == 1 and "@e2e-dev/web/index.ts" in said and "e2e.ts" in said

    def test_a_file_a_tsconfig_extends_is_refused_when_the_base_commit_names_it(self, repo):
        (repo / "tsconfig.json").write_text('{\n // a comment\n "extends": "./config/base.json", "compilerOptions": {}}\n')
        (repo / "web").mkdir()
        (repo / "web" / "tsconfig.app.json").write_text('{"extends": ["../shared/a", "@org/tsconfig/base", "./b.json"]}')
        for f in ("config/base.json", "shared/a.json", "web/b.json", "src/ordinary.ts"):
            (repo / f).parent.mkdir(parents=True, exist_ok=True)
            (repo / f).write_text("{}")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "tsconfigs")
        for f in ("config/base.json", "shared/a.json", "web/b.json"):
            (repo / f).write_text('{"compilerOptions":{"baseUrl":"."}}')
            code, said = guard(repo)
            assert code == 1 and f in said and "extends" in said, f
            git(repo, "checkout", "--", f)
        (repo / "src" / "ordinary.ts").write_text("export {}")
        assert guard(repo)[0] == 0

    def test_a_base_tsconfig_that_is_not_json_names_no_further_file(self, repo):
        (repo / "tsconfig.json").write_bytes(b"\xff\xfe not json at all {{{")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "broken tsconfig")
        (repo / "app" / "routes.js").write_text("v2")
        assert guard(repo)[0] == 0  # the tsconfig itself is protected by name; TypeScript cannot read it either, so it names no further file


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
@pytest.mark.parametrize("rel", ["info/attributes", "info/exclude", "objects/info/alternates"])
def test_git_info_files_are_part_of_the_snapshot(repo, tmp_path, rel):
    snap = tmp_path.parent / f"snap-{rel.replace('/', '-')}.json"
    assert snapshot(repo, snap) == 0 and guard_with(repo, snap)[0] == 0
    target = repo / ".git" / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("planted\n")
    code, said = guard_with(repo, snap)
    assert code == 1 and ".git/config" in said


def test_the_draft_body_and_the_docs_say_a_passing_gate_is_not_proof_until_a_person_reads_the_app_diff():
    body = named("publish", "Open the draft")["run"] if any(s["name"].startswith("Open the draft") for s in steps("publish")) else CODE
    assert "not proof" in re.sub(r"\s+", " ", body) and "app diff" in body and "secrets" in body
    docs = (FILE.parents[2] / "docs" / "self-host.md").read_text()
    assert "a passing gate is not proof until a person has read the app diff" in docs
    assert "The secrets reach the gate itself too" in docs
    for text in (body, GATE.read_text()):
        assert not re.search(r"guaranteed|is secure\b|will be safe", text, re.I)
