"""k6's --out json file for prism crowd: one JSON object per line, Metric lines and Point lines (data.time, data.value, data.tags), gzipped
when the name ends in .gz. Read as a stream, never whole, up to a byte limit. Only samples tagged actor=regular count: the sign-in page and
anything else are left out. Split by the hostile user's window: before it, during it, and the whole run."""
from __future__ import annotations

import gzip
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

FRACTION = re.compile(r"(\.\d{1,6})\d*")


@dataclass(frozen=True)
class Window:
    start: float  # seconds since the epoch
    end: float


@dataclass
class Stats:
    durations: list[float] = field(default_factory=list)
    failed: int = 0

    @property
    def requests(self) -> int:
        return len(self.durations)

    @property
    def p95_ms(self) -> int:
        return p95(self.durations)

    @property
    def error_rate(self) -> float:
        return round(self.failed / self.requests, 4) if self.requests else 0.0


@dataclass
class Summary:
    before: Stats = field(default_factory=Stats)
    during: Stats = field(default_factory=Stats)
    all: Stats = field(default_factory=Stats)
    users: dict[str, dict] = field(default_factory=dict)  # slot -> {"done": n, "failed": n, "journey_ms": [...]}
    truncated: bool = False
    lines: int = 0


def p95(values: list[float]) -> int:
    """Nearest rank: the smallest value at or above 95% of the samples. 0 for no samples."""
    if not values:
        return 0
    ordered = sorted(values)
    return int(round(ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]))


def parse_time(text) -> float | None:
    if not isinstance(text, str):
        return None
    try:
        return datetime.fromisoformat(FRACTION.sub(r"\1", text.replace("Z", "+00:00"))).timestamp()
    except (TypeError, ValueError):
        return None


def read_points(path: Path, max_bytes: int):
    """Yields each Point as {"metric", "time", "value", "tags"}, then one last {"truncated": bool}: True when the byte limit was reached
    or the file could not be read to the end. A bad or cut-off line is skipped."""
    opener = gzip.open if path.name.endswith(".gz") else open
    seen = 0
    truncated = False
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                seen += len(line)
                if seen > max_bytes:
                    truncated = True
                    break
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(obj, dict) or obj.get("type") != "Point" or not isinstance(obj.get("data"), dict):
                    continue
                d = obj["data"]
                t = parse_time(d.get("time"))
                if t is None or not isinstance(d.get("value"), (int, float)):
                    continue
                yield {"metric": str(obj.get("metric", "")), "time": t, "value": float(d["value"]), "tags": d.get("tags") or {}}
    except (OSError, EOFError):
        truncated = True
    yield {"truncated": truncated}


def summarize(path: Path, window: Window | None, max_bytes: int) -> Summary:
    s = Summary()
    for p in read_points(path, max_bytes):
        if "truncated" in p:
            s.truncated = p["truncated"]
            break
        s.lines += 1
        tags = p["tags"]
        if tags.get("actor") != "regular":
            continue
        metric, t, v = p["metric"], p["time"], p["value"]
        bucket = None if window is None else s.before if t < window.start else s.during if t <= window.end else None
        if metric == "http_req_duration":
            s.all.durations.append(v)
            if bucket is not None:
                bucket.durations.append(v)
        elif metric == "http_req_failed" and v >= 1:
            s.all.failed += 1
            if bucket is not None:
                bucket.failed += 1
        elif metric in ("prism_journey_done", "prism_journey_failed", "prism_journey_ms"):
            slot = str(tags.get("slot") or "?")
            u = s.users.setdefault(slot, {"done": 0, "failed": 0, "journey_ms": []})
            if metric == "prism_journey_done":
                u["done"] += int(v)
            elif metric == "prism_journey_failed":
                u["failed"] += int(v)
            else:
                u["journey_ms"].append(v)
    return s
