import json

from snare_scanner.runs import MemoryRunStore, dispatch_once


def store(check_exists=True):
    s = MemoryRunStore()
    s.runs["r1"] = {"id": "r1", "workspace_id": "w1", "kind": "load", "target_id": "t1", "database_id": None, "check_id": "c9",
                    "status": "queued", "caps": {"users": 40, "minutes": 3}}
    s.targets["t1"] = {"id": "t1", "url": "https://app.example.com"}
    s.checks = [{"id": "c1", "sentence": "x", "kind": "access", "users": None}]
    if check_exists:
        s.checks.append({"id": "c9", "sentence": "Checkout holds 40 people at once", "kind": "load", "users": 40})
    s.recordings[("c9", "t1")] = {"files": {"k.json": "{}"}, "routes": ["/checkout"]}
    s.queue.append((1, "r1"))
    return s


async def test_a_load_job_carries_only_its_own_check_its_recording_and_caps():
    s, seen = store(), []

    async def launch(env):
        seen.append(json.loads(json.loads(env)["job"]))
        return "m"

    assert await dispatch_once(s, launch, "k", "https://scanner/runs", 3, True) == 1
    job = seen[0]
    assert [c["id"] for c in job["checks"]] == ["c9"] and job["caps"] == {"users": 40, "minutes": 3}
    assert job["recordings"] == {"c9": {"files": {"k.json": "{}"}, "routes": ["/checkout"]}}


async def test_a_load_run_whose_check_was_removed_fails_plainly():
    s = store(check_exists=False)

    async def launch(env):
        raise AssertionError("must not launch")

    assert await dispatch_once(s, launch, "k", "u", 3, True) == 0
    assert s.runs["r1"]["error"] == "The check was removed."
