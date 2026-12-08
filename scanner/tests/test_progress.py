import hashlib
import json
import time

from fastapi.testclient import TestClient

from snare_scanner.api import create_app
from snare_scanner.runs import MemoryRunStore, callback_key
from snare_scanner.signing import sign
from snare_scanner.store import MemoryStore


def app_and_store(uploads):
    s = MemoryRunStore()
    s.runs["r1"] = {"id": "r1", "workspace_id": "w1", "kind": "attack", "target_id": "t1", "status": "running"}

    async def clone(j, d):
        return "x"

    return TestClient(create_app(MemoryStore(), "k", clone, run_store=s, upload=lambda path, data: uploads.append((path, data)))), s


def signed(text):
    body = json.dumps({"run_id": "r1", "expires_at": int(time.time()) + 60, "text": text})
    return {"request": body, "signature": sign(body, callback_key("k", "r1"))}


def test_progress_is_appended_and_answers_whether_to_stop():
    c, s = app_and_store([])
    assert c.post("/runs/r1/progress", json=signed("Signed in as account A")).json() == {"stop": False}
    assert s.runs["r1"]["progress"][-1]["text"] == "Signed in as account A"
    s.runs["r1"]["stop_requested"] = True
    assert c.post("/runs/r1/progress", json=signed("Tried it as account B")).json() == {"stop": True}
    bad = signed("x")
    bad["signature"] = sign(bad["request"], "k")
    assert c.post("/runs/r1/progress", json=bad).status_code == 401


def test_progress_text_is_masked_and_capped():
    c, s = app_and_store([])
    c.post("/runs/r1/progress", json=signed("Opened the page for ana@client.com " + "x" * 500))
    t = s.runs["r1"]["progress"][-1]["text"]
    assert "ana@client.com" not in t and len(t) <= 200


def test_videos_are_uploaded_under_the_workspace_with_a_signed_digest():
    uploads = []
    c, s = app_and_store(uploads)
    data = b"\x1aE\xdf\xa3webm"
    sig = sign(f"r1:c1:{hashlib.sha256(data).hexdigest()}", callback_key("k", "r1"))
    r = c.post("/runs/r1/media?key=c1", content=data, headers={"content-type": "video/webm", "x-snare-signature": sig})
    assert r.status_code == 200 and uploads == [("w1/r1/c1.webm", data)] and s.runs["r1"]["media"] == {"c1": "w1/r1/c1.webm"}
    assert c.post("/runs/r1/media?key=c1", content=b"other", headers={"content-type": "video/webm", "x-snare-signature": sig}).status_code == 401
    assert c.post("/runs/r1/media?key=../x", content=data, headers={"content-type": "video/webm", "x-snare-signature": sig}).status_code == 400


def test_a_stop_ends_an_attack_between_steps_and_closes_nothing(tmp_path):
    from test_attack_run import SECRETS, fake_engines, job

    from snare_scanner.attack import execute_attack

    class StopAfterNuclei:
        def __init__(self):
            self.seen = []

        def progress(self, text):
            self.seen.append(text)
            return len(self.seen) > 1

        def video(self, key, path):
            pass

    calls = []
    out = execute_attack(job([{"id": "c1", "sentence": "x cannot y", "kind": "access", "users": None}]), SECRETS, tmp_path, fake_engines(calls), StopAfterNuclei())
    assert [c[0] for c in calls] == ["nuclei"]
    assert out.results[-1]["outcome"] == "stopped" and out.closable_kinds == []


def test_access_checks_explain_each_replay_as_a_step(tmp_path):
    from test_attack_run import SECRETS, fake_engines, job

    from snare_scanner.attack import execute_attack

    out = execute_attack(job([{"id": "c1", "sentence": "x cannot y", "kind": "access", "users": None}]), SECRETS, tmp_path, fake_engines([]))
    steps = next(r for r in out.results if r["engine"] == "e2e")["detail"]["steps"]
    labels = [s["label"] for s in steps]
    assert "Opened /api/invoices/4821 as account A" in labels
    assert "Tried it as account B: got A's data (200)" in labels and "Tried it signed out: refused (401)" in labels
