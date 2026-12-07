from e2e_fakes import make_report
import json
import time
from pathlib import Path

from prism_scanner.engines import e2e
from prism_scanner.load import LoadEngines, execute_load
from prism_scanner.runs import JobSecrets, RunJob

ACCOUNTS = {"A": {"sign_in_url": "https://auth.example.com/login", "username": "a@test.dev", "password": "pw-aaaaaa"}}
SECRETS = JobSecrets(accounts=ACCOUNTS, model_provider="openrouter", model_key="sk-or-x")
CHECK = {"id": "c9", "sentence": "Checkout still works with 40 people at once", "kind": "load", "users": 40}


def job():
    return RunJob(run_id="r1", workspace_id="w1", kind="load", target_id="t1", target_url="https://app.example.com", checks=[CHECK],
                  caps={"users": 40, "minutes": 3}, callback_url="u", secrets_url="s", expires_at=int(time.time()) + 60)


def engines(calls, k6_result=None, record_ok=True):
    def record(check, d: Path, env):
        calls.append(("record", env.get("PRISM_A_PASSWORD")))
        rows = [{"method": "POST", "url": "https://auth.example.com/token", "headers": {}, "postData": '{"password":"pw-aaaaaa"}'},
                {"method": "GET", "url": "https://app.example.com/api/cart", "headers": {}, "postData": None}]
        (d / "requests.jsonl").write_text("\n".join(json.dumps(x) for x in rows) + "\n")
        (d / ".e2e" / "cache").mkdir(parents=True, exist_ok=True)
        (d / ".e2e" / "cache" / "k.json").write_text("{}")
        return make_report("passed" if record_ok else "failed")

    def k6(requests, hosts, users, minutes, wd, app_host=None):
        calls.append(("k6", [r["url"] for r in requests], sorted(hosts), users, minutes))
        if k6_result is None:
            raise RuntimeError("The load test did not run.")
        return k6_result

    return LoadEngines(record=record, k6=k6)


def test_a_load_run_replays_the_flow_signed_out_and_reports_the_result(tmp_path):
    calls = []
    out = execute_load(job(), SECRETS, tmp_path, engines(calls, {"verdict": "breaks", "max_users": 18, "p95_ms": 6100, "p50_ms": 1900,
                                                                  "error_rate": 0.12, "requests": 1400, "rps": 30.1}))
    assert calls[0] == ("record", "pw-aaaaaa")
    assert calls[1][1] == ["https://app.example.com/api/cart"] and calls[1][2] == ["app.example.com"] and calls[1][3:] == (40, 3)  # the sign-in service is sent nothing
    assert out.status == "done" and out.closable_kinds == ["load"]
    assert out.findings and out.findings[0].lane == "load" and "18" in out.findings[0].title
    assert out.results[0]["engine"] == "k6" and out.results[0]["outcome"] == "fail"
    assert out.recordings["c9"]["files"] == {"k.json": "{}"}
    assert "pw-aaaaaa" not in out.model_dump_json()


def test_a_flow_that_cannot_be_replayed_is_needs_a_look_and_closes_nothing(tmp_path):
    calls = []
    out = execute_load(job(), SECRETS, tmp_path, engines(calls, record_ok=False))
    assert [c[0] for c in calls] == ["record"]
    assert out.results[0]["outcome"] == "needs_look" and out.closable_kinds == []


def test_a_k6_failure_is_needs_a_look(tmp_path):
    out = execute_load(job(), SECRETS, tmp_path, engines([], k6_result=None))
    assert out.results[0]["outcome"] == "needs_look" and out.results[0]["title"] == "The load test did not run."


def test_the_signed_out_project_signs_in_inside_the_test_and_allows_no_other_sign_in_host(tmp_path):
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "openrouter", CHECK, {}, signed_out_start=True)
    text = (tmp_path / "tests" / "check.e2e.ts").read_text()
    assert "{ session: 'A' }" not in text and "credentials.user('A')" in text and "auth.example.com" not in text
    assert "pw-aaaaaa" not in text
