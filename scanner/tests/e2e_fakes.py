"""The real e2e 0.23.0 report shape, for tests that fake e2e runs."""


def make_report(check_status: str = "passed", setup_status: str = "passed", steps: list | None = None, title: str = "check") -> dict:
    attempt = lambda status, s: {"index": 0, "status": status, "startedAt": "2026-11-12T10:00:00.000Z", "steps": s or [], "artifacts": []}
    return {"schemaVersion": "1", "run": {"status": check_status, "results": [
        {"kind": "setup", "titlePath": ["authenticate A"], "status": setup_status, "attempts": [attempt(setup_status, [])]},
        {"kind": "test", "titlePath": [title], "status": check_status if setup_status == "passed" else "skipped", "attempts": [attempt(check_status, steps)]},
    ]}}
