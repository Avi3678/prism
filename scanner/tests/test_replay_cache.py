import json
import time
from pathlib import Path

from e2e_fakes import make_report

from snare_scanner.attack import AttackEngines, cache_counts, execute_attack
from snare_scanner.engines import e2e
from snare_scanner.runs import JobSecrets, MemoryRunStore, PostgresRunStore, RunJob, RunOutcome

REPORT = json.loads((Path(__file__).parent / "fixtures" / "e2e_report.json").read_text())
ACCOUNTS = {"A": {"sign_in_url": "https://app.example.com/login", "username": "a", "password": "pw-aaaaaa"},
            "B": {"sign_in_url": "https://app.example.com/login", "username": "b", "password": "pw-bbbbbb"}}
QUIET = [{"index": 0, "api": "agent.act", "label": "open the invoice", "status": "passed", "startedAt": "2026-11-12T10:00:00.000Z", "durationMs": 5,
          "events": [{"kind": "engine", "name": "tap", "detail": "tap link"}]}]
CHECK = {"id": "c1", "sentence": "A user cannot open another account's invoice", "kind": "access", "users": None}


def with_cache(mode: str, model: bool = False) -> list[dict]:
    events = [{"kind": "model", "name": "executor"}] if model else QUIET[0]["events"]
    return [{**QUIET[0], "events": events, "cache": {"mode": mode, "replayedActions": 1, "totalActions": 1}}]


def test_the_cache_outcome_is_what_the_engine_reports_for_each_step():
    assert e2e.cache_outcome(make_report(steps=with_cache("self-finalized")), had_cache=True) == "replayed"
    assert e2e.cache_outcome(make_report(steps=with_cache("agent-concluded", model=True)), had_cache=True) == "handed_off"
    assert e2e.cache_outcome(make_report(steps=with_cache("missed", model=True)), had_cache=True) == "missed"  # the engine's word wins over what Snare handed it
    assert e2e.cache_outcome(make_report(steps=with_cache("self-finalized") + with_cache("missed")), had_cache=True) == "missed"
    assert e2e.cache_outcome(make_report(steps=with_cache("self-finalized") + with_cache("agent-concluded")), had_cache=True) == "handed_off"


def test_a_report_without_the_cache_field_falls_back_to_model_calls():
    assert e2e.cache_outcome(REPORT, had_cache=False) == "missed"
    assert e2e.cache_outcome(REPORT, had_cache=True) == "handed_off"  # the fixture's step holds one model event
    assert e2e.cache_outcome(make_report(steps=QUIET), had_cache=True) == "replayed"
    assert e2e.cache_outcome({}, had_cache=True) == "missed"
    assert e2e.cache_outcome(make_report(steps=[]), had_cache=True) == "missed"


def test_the_project_keeps_one_cache_identity_across_runs_and_previews(tmp_path):
    e2e.write_project(tmp_path / "one", "https://app.example.com", ACCOUNTS, "openrouter", CHECK, {}, identity="snare-t1")
    e2e.write_project(tmp_path / "two", "https://pr-42.preview.example.com", ACCOUNTS, "openrouter", CHECK, {}, identity="snare-t1")
    for name in ("one", "two"):
        config = (tmp_path / name / "e2e.config.ts").read_text()
        assert "  projectId: 'snare',\n" in config and 'identity: "snare-t1" }' in config
    e2e.write_project(tmp_path / "three", "https://app.example.com", ACCOUNTS, "openrouter", CHECK, {})
    plain = (tmp_path / "three" / "e2e.config.ts").read_text()
    assert "  projectId: 'snare',\n" in plain and "identity" not in plain


def engines(report):
    def record(check, d: Path, env):
        (d / "requests.jsonl").write_text(json.dumps({"method": "GET", "url": "https://app.example.com/api/invoices/4821", "headers": {}, "postData": None}) + "\n")
        return report

    def replay(d: Path, env):
        row = lambda s: [{"url": "https://app.example.com/api/invoices/4821", "status": s, "body": "{}"}]
        (d / "replay-A.json").write_text(json.dumps(row(200)))
        (d / "replay-B.json").write_text(json.dumps(row(403)))
        (d / "replay-anon.json").write_text(json.dumps(row(401)))

    return AttackEngines(nuclei=lambda url, wd: [], record=record, replay=replay, pentest=lambda *a: [])


def run(tmp_path, report, recordings):
    job = RunJob(run_id="r1", workspace_id="w1", kind="attack", target_id="t1", target_url="https://app.example.com", mode="quick",
                 checks=[{"id": "c1", "sentence": "A user cannot open another account's invoice", "kind": "access", "users": None, "content_hash": "h1", "source": "file"}],
                 recordings=recordings, caps={}, callback_url="u", secrets_url="s", expires_at=int(time.time()) + 60)
    return execute_attack(job, JobSecrets(accounts=ACCOUNTS), tmp_path, engines(report))


def test_an_unchanged_check_replays_and_the_summary_says_so(tmp_path):
    out = run(tmp_path, make_report(steps=QUIET), {"c1": {"files": {"k.json": "{}"}}})
    check = next(r for r in out.results if r["engine"] == "e2e")
    assert check["detail"]["cache"] == "replayed"
    assert out.summary["cache"] == {"replayed": 1, "handed_off": 0, "missed": 0}
    assert out.recordings["c1"]["content_hash"] == "h1"  # the recording is saved against the content it was made for
    assert 'identity: "snare-t1" }' in (tmp_path / "check-c1" / "e2e.config.ts").read_text()


def test_a_first_run_is_a_miss_and_a_changed_app_is_a_hand_off(tmp_path):
    assert run(tmp_path / "a", make_report(steps=QUIET), {}).summary["cache"] == {"replayed": 0, "handed_off": 0, "missed": 1}
    assert run(tmp_path / "b", REPORT, {"c1": {"files": {"k.json": "{}"}}}).summary["cache"] == {"replayed": 0, "handed_off": 1, "missed": 0}
    assert cache_counts([{"detail": {}}, {"detail": {"cache": "other"}}, {}]) == {"replayed": 0, "handed_off": 0, "missed": 0}


def test_a_recording_is_handed_out_only_while_its_hash_matches():
    s = MemoryRunStore()
    s.targets["t1"] = {"id": "t1", "url": "https://app.example.com", "repository_id": "repo1"}
    s.checks = [{"id": "file-same", "sentence": "s", "kind": "access", "users": None, "source": "file", "repository_id": "repo1", "content_hash": "h1"},
                {"id": "file-edited", "sentence": "s", "kind": "access", "users": None, "source": "file", "repository_id": "repo1", "content_hash": "h2"},
                {"id": "other-repo", "sentence": "s", "kind": "access", "users": None, "source": "file", "repository_id": "repo2", "content_hash": "h3"},
                {"id": "written-here", "sentence": "s", "kind": "access", "users": None}]
    s.recordings = {("file-same", "t1"): {"files": {"a.json": "{}"}, "content_hash": "h1"},
                    ("file-edited", "t1"): {"files": {"b.json": "{}"}, "content_hash": "old"},
                    ("other-repo", "t1"): {"files": {"c.json": "{}"}, "content_hash": "h3"},
                    ("written-here", "t1"): {"files": {"d.json": "{}"}}}
    inputs = s.job_inputs({"id": "r1", "kind": "attack", "target_id": "t1", "caps": {}})
    assert [c["id"] for c in inputs["checks"]] == ["file-same", "file-edited", "written-here"]
    assert sorted(inputs["recordings"]) == ["file-same", "written-here"]
    s.targets["t1"]["repository_id"] = None  # an app that is not linked to a repository runs every check of the workspace
    assert [c["id"] for c in s.job_inputs({"id": "r1", "kind": "attack", "target_id": "t1", "caps": {}})["checks"]] == ["file-same", "file-edited", "other-repo", "written-here"]


class FakeConn:
    def __init__(self, alive=()):
        self.calls, self.alive = [], list(alive)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        flat = " ".join(sql.split())
        self.calls.append((flat, params))
        one = {"id": "t1", "url": "https://app.example.com", "repository_id": "repo1"} if "from targets" in flat else {"caps": {}, "url_override": None}
        many = [{"id": i} for i in self.alive] if flat.startswith("select id from checks where id = any") else []

        class R:
            def fetchone(self):
                return one

            def fetchall(self):
                return many
        return R()


def test_postgres_scopes_file_checks_to_the_target_repository_and_matches_hashes():
    st, conn = object.__new__(PostgresRunStore), FakeConn()
    st._connect = lambda: conn
    inputs = st.job_inputs({"id": "r1", "workspace_id": "w1", "kind": "attack", "target_id": "t1"})
    sql = " | ".join(c[0] for c in conn.calls)
    assert "(source = 'manual' or %s::uuid is null or repository_id = %s::uuid)" in sql and conn.calls[1][1] == ["w1", "repo1", "repo1"]
    assert "r.content_hash is not distinct from k.content_hash" in sql
    assert inputs["target_url"] == "https://app.example.com" and inputs["checks"] == [] and inputs["recordings"] == {}


def outcome():
    return RunOutcome(status="done", findings=[], machine_seconds=1, error=None, summary={},
                      results=[{"engine": "e2e", "outcome": "pass", "title": "t", "check_id": "c1", "detail": {}},
                               {"engine": "e2e", "outcome": "pass", "title": "gone", "check_id": "c2", "detail": {}}],
                      recordings={"c1": {"files": {}, "routes": ["/a"], "content_hash": "h1"}, "c2": {"files": {}, "routes": [], "content_hash": "h2"}})


def test_postgres_saves_the_hash_and_survives_a_check_removed_mid_run():
    st, c = object.__new__(PostgresRunStore), FakeConn(alive=["c1"])
    st._save(c, {"id": "r1", "workspace_id": "w1", "database_id": None, "target_id": "t1"}, outcome())
    assert c.calls[0] == ("select id from checks where id = any(%s::uuid[]) for share", [["c1", "c2"]])
    results = [p for s, p in c.calls if s.startswith("insert into test_results")]
    assert [p[2] for p in results] == ["c1", None]  # the result of the removed check is kept, without its link
    recs = [(s, p) for s, p in c.calls if s.startswith("insert into check_recordings")]
    assert len(recs) == 1 and recs[0][1][1] == "c1" and recs[0][1][-1] == "h1" and "content_hash = excluded.content_hash" in recs[0][0]
