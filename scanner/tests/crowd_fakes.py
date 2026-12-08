"""Fakes for snare crowd tests: a clock that only moves when the code sleeps, a k6 that writes a points file instead of running, the
invoices sample app served in this process, and a writer for k6 --out json lines. No test here needs k6 installed."""
from __future__ import annotations

import gzip
import importlib.util
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "examples" / "invoices-app" / "server.py"


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0):
        self.t = start

    def now(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += max(0.0, seconds)


def stamp(t: float) -> str:
    """The time format k6 writes: RFC 3339 with nanoseconds."""
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "123Z"


def point(metric: str, t: float, value: float, **tags) -> dict:
    return {"type": "Point", "metric": metric, "data": {"time": stamp(t), "value": value, "tags": tags}}


def write_points(path: Path, rows: list[dict], extra_lines: tuple[str, ...] = ()) -> None:
    text = json.dumps({"type": "Metric", "metric": "http_req_duration", "data": {"type": "trend", "contains": "time"}}) + "\n"
    text += "".join(json.dumps(r) + "\n" for r in rows) + "".join(extra_lines)
    if path.name.endswith(".gz"):
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            fh.write(text)
    else:
        path.write_text(text)


def steady_points(t0: float, seconds: int, users: int, slow_from: float | None = None, slow_ms: float = 900.0, base_ms: float = 500.0,
                  failing_slot: str | None = None) -> list[dict]:
    """One request per user per second, base_ms each (slow_ms from slow_from on), and one finished walk per user at the end."""
    rows = []
    for s in range(seconds):
        t = t0 + s + 0.5
        for u in range(1, users + 1):
            ms = slow_ms if slow_from is not None and t >= slow_from else base_ms
            rows.append(point("http_req_duration", t, ms, actor="regular", slot=str(u), name="x"))
            rows.append(point("http_req_failed", t, 0, actor="regular", slot=str(u)))
    for u in range(1, users + 1):
        failed = failing_slot == str(u)
        rows.append(point("snare_journey_failed" if failed else "snare_journey_done", t0 + seconds, 1, actor="regular", slot=str(u)))
        rows.append(point("snare_journey_ms", t0 + seconds, base_ms, actor="regular", slot=str(u)))
    return rows


class FakeProc:
    """Stands in for a running k6: done when the fake clock passes `ends_at`, or when stopped."""

    def __init__(self, clock: FakeClock, ends_at: float, code: int = 0):
        self.clock, self.ends_at, self.code = clock, ends_at, code
        self.stopped = False

    def poll(self):
        return self.code if self.stopped or self.clock.now() >= self.ends_at else None

    def wait(self, timeout: float):
        if self.clock.now() + timeout < self.ends_at:
            self.clock.sleep(timeout)
            return None
        self.clock.t = max(self.clock.t, self.ends_at)
        return self.code

    def stop(self, grace: float = 5.0):
        self.stopped = True


class FakeK6:
    """deps.start_k6 for tests: records what it was given and writes points made by `points(t0)` into the run's folder."""

    def __init__(self, clock: FakeClock, points=None, ends_after: float | None = None, code: int = 0):
        self.clock, self.points, self.ends_after, self.code = clock, points, ends_after, code
        self.calls: list[dict] = []
        self.proc: FakeProc | None = None

    def __call__(self, argv, cwd, env):
        cwd = Path(cwd)
        self.calls.append({"argv": argv, "cwd": cwd, "env": env, "config": json.loads((cwd / "k6.json").read_text()),
                           "plan": json.loads((cwd / "crowd-plan.json").read_text()), "mode": (cwd / "crowd-plan.json").stat().st_mode & 0o777})
        t0 = self.clock.now()
        if self.points is not None:
            write_points(cwd / "points.json.gz", self.points(t0))
        total = self.ends_after if self.ends_after is not None else self.calls[-1]["config"]["scenarios"]["regular"]["stages"]
        if isinstance(total, list):
            total = sum(int(s["duration"].rstrip("s")) for s in total)
        self.proc = FakeProc(self.clock, t0 + total, self.code)
        return self.proc


def load_sample():
    spec = importlib.util.spec_from_file_location("snare_invoices_sample", SAMPLE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Sample:
    """The invoices sample app (one deliberate access bug) on 127.0.0.1 with a free port, for as long as the with block lasts."""

    def __init__(self, env: dict | None = None, monkeypatch=None):
        self.mod = load_sample()
        if monkeypatch is not None:
            for k in ("FIXED", "OVERBLOCK"):
                monkeypatch.delenv(k, raising=False)
            for k, v in (env or {}).items():
                monkeypatch.setenv(k, v)

    def __enter__(self):
        self.server = self.mod.make_server(0)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


ANA = {"username": "ana@example.test", "password": "ana-test-password"}
BEN = {"username": "ben@example.test", "password": "ben-test-password"}


def accounts(url: str) -> dict:
    return {"A": {**ANA, "sign_in_url": f"{url}/login"}, "B": {**BEN, "sign_in_url": f"{url}/login"}}


def pages(url: str) -> list[dict]:
    """What a crawl of the sample saves for account A."""
    return [{"url": f"{url}/", "status": 200}, {"url": f"{url}/invoices", "status": 200}, {"url": f"{url}/invoices/4821", "status": 200},
            {"url": f"{url}/api/invoices/4821", "status": 200}]
