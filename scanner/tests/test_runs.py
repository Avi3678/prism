import json
import time

import pytest

from snare_scanner import runner
from snare_scanner.data_check import DataCheckError
from snare_scanner.findings import Finding, Proof
from snare_scanner.runs import JobSecrets, MemoryRunStore, RunJob, RunOutcome, dispatch_once, sweep_stale
from snare_scanner.signing import verify


def finding(fp):
    return Finding(fingerprint=fp, lane="security", kind="database", title=f"t {fp}", impact="i", severity="high", proven=True,
                   proof_level="live", proofs=[Proof(kind="database_lint", summary="s")], locations=[], fix="")


def store_with_run(status="queued"):
    s = MemoryRunStore()
    s.runs["r1"] = {"id": "r1", "workspace_id": "w1", "kind": "data", "database_id": "d1", "target_id": None, "status": status}
    s.databases["d1"] = {"id": "d1", "secret_id": "sec1", "host": "db.example.com"}
    s.secrets["sec1"] = "postgresql://ro:pw@db.example.com/x"
    s.queue.append((7, "r1"))
    return s


async def test_a_queued_run_is_launched_with_a_signed_job_carrying_its_secret():
    s, launched = store_with_run(), []

    async def launch(envelope):
        launched.append(json.loads(envelope))
        return "m-1"

    assert await dispatch_once(s, launch, "k", "https://scanner/runs", max_running=3, enabled=True) == 1
    env = launched[0]
    assert verify(env["job"], env["signature"], "k")
    job = RunJob.model_validate_json(env["job"])
    assert "postgresql://" not in env["job"] and job.secrets_url == "https://scanner/runs/r1/secrets" and job.callback_url == "https://scanner/runs/r1/result"
    assert s.runs["r1"]["status"] == "running" and s.runs["r1"]["machine_id"] == "m-1"
    assert s.acked == []  # acknowledged only when the result arrives


async def test_redelivered_messages_for_runs_already_started_are_skipped():
    s = store_with_run(status="running")

    async def launch(envelope):
        raise AssertionError("must not launch twice")

    assert await dispatch_once(s, launch, "k", "u", max_running=3, enabled=True) == 0
    assert s.acked == [7]


async def test_the_kill_switch_and_the_concurrency_cap_stop_new_runs():
    s = store_with_run()

    async def launch(envelope):
        raise AssertionError("must not launch")

    assert await dispatch_once(s, launch, "k", "u", max_running=3, enabled=False) == 0
    s.runs["other"] = {"id": "other", "status": "running"}
    assert await dispatch_once(s, launch, "k", "u", max_running=1, enabled=True) == 0
    assert s.queue == [(7, "r1")]


async def test_a_launch_failure_fails_the_run_and_acknowledges_it():
    s = store_with_run()

    async def launch(envelope):
        raise RuntimeError("fly said no")

    assert await dispatch_once(s, launch, "k", "u", max_running=3, enabled=True) == 0
    assert s.runs["r1"]["status"] == "failed" and s.runs["r1"]["error"] == "The test machine could not start."
    assert s.acked == [7]


def test_runs_that_never_call_back_are_failed_after_thirty_minutes():
    s = store_with_run(status="running")
    s.runs["r1"]["started_at_s"] = time.time() - 1801
    s.runs["r1"]["msg_id"] = 7
    assert sweep_stale(s) == 1
    assert s.runs["r1"]["status"] == "failed" and s.acked == [7]


def test_saving_an_outcome_tracks_fixed_and_back_findings_per_database():
    s = store_with_run(status="running")
    run = s.runs["r1"]
    s.save_outcome(run, RunOutcome(status="done", findings=[finding("a"), finding("b")], results=[], machine_seconds=3, error=None, summary={}))
    assert {fp: f["status"] for fp, f in s.db_findings["d1"].items()} == {"a": "new", "b": "new"}
    s.save_outcome(run, RunOutcome(status="done", findings=[finding("a")], results=[], machine_seconds=3, error=None, summary={}))
    assert s.db_findings["d1"]["b"]["status"] == "fixed"
    s.save_outcome(run, RunOutcome(status="done", findings=[finding("a"), finding("b")], results=[], machine_seconds=3, error=None, summary={}))
    assert s.db_findings["d1"]["b"]["status"] == "back"


def test_the_runner_executes_a_data_job_and_reports_findings(monkeypatch):
    row = {"name": "rls_disabled_in_public", "title": "RLS Disabled in Public", "level": "ERROR", "facing": "EXTERNAL",
           "categories": ["SECURITY"], "description": "d", "detail": "x", "remediation": "https://r", "metadata": {}, "cache_key": "k"}
    monkeypatch.setattr(runner, "run_splinter", lambda dsn: [row])
    job = RunJob(run_id="r1", workspace_id="w1", kind="data", database_id="d1", target_id=None, callback_url="u", expires_at=int(time.time()) + 60)
    out = runner.execute(job, JobSecrets(dsn="postgresql://ro:pw@h.example.com/x"))
    assert out.status == "done" and len(out.findings) == 1 and out.results[0]["engine"] == "splinter" and out.results[0]["outcome"] == "fail"


def test_a_failed_data_check_reports_a_safe_message(monkeypatch):
    def boom(dsn):
        raise DataCheckError("Could not connect to the database with the read-only login.")

    monkeypatch.setattr(runner, "run_splinter", boom)
    job = RunJob(run_id="r1", workspace_id="w1", kind="data", database_id="d1", target_id=None, callback_url="u", expires_at=int(time.time()) + 60)
    out = runner.execute(job, JobSecrets(dsn="postgresql://ro:pw@h.example.com/x"))
    assert out.status == "failed" and "pw" not in (out.error or "")


def test_the_result_callback_is_signed_and_stores_the_outcome():
    from fastapi.testclient import TestClient

    from snare_scanner.api import create_app
    from snare_scanner.signing import sign
    from snare_scanner.store import MemoryStore

    async def clone(j, d):
        return "x"

    s = store_with_run(status="running")
    s.runs["r1"]["msg_id"] = 7
    c = TestClient(create_app(MemoryStore(), "k", clone, run_store=s))
    body = RunOutcome(status="done", findings=[finding("a")], results=[], machine_seconds=4, error=None, summary={"lints": 1}).model_dump_json()
    envelope = json.dumps({"run_id": "r1", "expires_at": int(time.time()) + 60, "outcome": json.loads(body)})
    assert c.post("/runs/r1/result", json={"outcome": envelope, "signature": "bad"}).status_code == 401
    from snare_scanner.runs import callback_key
    assert c.post("/runs/r1/result", json={"outcome": envelope, "signature": sign(envelope, "k")}).status_code == 401
    assert c.post("/runs/r1/result", json={"outcome": envelope, "signature": sign(envelope, callback_key("k", "r1"))}).status_code == 200
    assert s.runs["r1"]["status"] == "done" and s.acked == [7] and "a" in s.db_findings["d1"]
    assert c.post("/runs/r2/result", json={"outcome": envelope, "signature": sign(envelope, callback_key("k", "r2"))}).status_code == 400


async def test_the_run_is_marked_running_before_the_machine_starts():
    s = store_with_run()

    async def launch(envelope):
        assert s.runs["r1"]["status"] == "running"  # a crash after launch can never start a second machine
        return "m-2"

    assert await dispatch_once(s, launch, "k", "u", max_running=3, enabled=True) == 1


def test_a_duplicate_callback_does_not_store_the_outcome_twice():
    from snare_scanner.runs import complete
    s = store_with_run(status="running")
    s.runs["r1"]["msg_id"] = 7
    out = RunOutcome(status="done", findings=[finding("a")], results=[{"engine": "splinter", "outcome": "fail", "title": "t"}],
                     machine_seconds=1, error=None, summary={})
    assert complete(s, "r1", out) is True
    assert complete(s, "r1", out) is False
    assert len(s.results["r1"]) == 1 and s.acked == [7]


def test_callbacks_are_signed_with_a_per_run_key_not_the_master_secret():
    from snare_scanner.runs import callback_key
    assert callback_key("k", "r1") != callback_key("k", "r2") and callback_key("k", "r1") != "k"


def test_postgres_saves_the_check_id_with_each_result():
    from snare_scanner.runs import PostgresRunStore

    class C:
        def __init__(self):
            self.calls = []

        def execute(self, sql, params=None):
            self.calls.append((sql, params))

            class R:
                def fetchall(self):
                    return [{"id": "c1"}]
            return R()

    st, c = object.__new__(PostgresRunStore), C()
    out = RunOutcome(status="done", findings=[], results=[{"engine": "e2e", "outcome": "pass", "title": "t", "check_id": "c1", "detail": {}}],
                     machine_seconds=1, error=None, summary={})
    st._save(c, {"id": "r1", "workspace_id": "w1", "database_id": None, "target_id": None}, out)
    sql, params = next(call for call in c.calls if "insert into test_results" in call[0])
    assert "check_id" in sql and "c1" in params


def test_postgres_updates_the_proven_flag_when_a_finding_is_saved_again():
    # A row stored as proven must not stay proven once the same finding arrives as only reported.
    from snare_scanner.runs import PostgresRunStore

    class C:
        def __init__(self):
            self.calls = []

        def execute(self, sql, params=None):
            self.calls.append((sql, params))

            class R:
                def fetchall(self):
                    return []
            return R()

    st, c = object.__new__(PostgresRunStore), C()
    out = RunOutcome(status="done", findings=[finding("a")], results=[], machine_seconds=1, error=None, summary={})
    st._save(c, {"id": "r1", "workspace_id": "w1", "database_id": None, "target_id": "t1"}, out)
    sql = next(s for s, _ in c.calls if "insert into findings" in s)
    update = sql.split("do update set", 1)[1]
    assert "proven = excluded.proven" in update and "proof_level = excluded.proof_level" in update
