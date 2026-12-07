"""k6 on this machine for prism crowd: the unmodified k6 binary (AGPL-3.0), a separate program the person installs. Prism never downloads,
bundles or changes it. This file finds it, refuses a config above the crowd's caps, starts it with no secret in its environment, and stops
it (the kill switch) on Ctrl+C, on a timeout or when the run ends early."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Callable, Mapping

from prism_scanner import crowd

K6_MISSING = ("k6 is not installed, so the crowd did not start. Install the unmodified k6 binary yourself (on a Mac: brew install k6; "
              "other systems: https://grafana.com/docs/k6/latest/set-up/install-k6/) and run the command again. Prism never downloads it.")
POINTS = "points.json.gz"
KEEP_ENV = ("PATH", "HOME", "TMPDIR", "SYSTEMROOT")


class CapError(ValueError):
    pass


def find_k6(which: Callable[[str], str | None] = shutil.which) -> str | None:
    return which("k6")


def _seconds(duration: str) -> int:
    if not isinstance(duration, str) or not duration.endswith("s") or not duration[:-1].isdigit():
        raise CapError(f"Prism writes k6 durations in whole seconds, like 40s, not {duration!r}.")
    return int(duration[:-1])


def assert_within_caps(config: dict) -> None:
    """The second lock on the crowd's caps (crowd.plan_problems is the first): every scenario ramps, stays at or under the regular users a
    crowd may have, and the whole run fits in the longest crowd. Raises CapError, so k6 never starts above a cap."""
    scenarios = config.get("scenarios")
    if not isinstance(scenarios, dict) or not scenarios:
        raise CapError("The k6 config has no scenarios.")
    for name, s in scenarios.items():
        if s.get("executor") != "ramping-vus":
            raise CapError(f"The k6 scenario {name} must use ramping-vus.")
        stages = s.get("stages") or []
        top = max([int(st.get("target", 0)) for st in stages] + [int(s.get("startVUs", 0))])
        if top > crowd.MAX_USERS - 1:
            raise CapError(f"The k6 scenario {name} asks for {top} users, above the crowd's {crowd.MAX_USERS - 1} regular users.")
        if sum(_seconds(st.get("duration", "")) for st in stages) > crowd.MAX_MINUTES * 60:
            raise CapError(f"The k6 scenario {name} runs longer than {crowd.MAX_MINUTES} minutes.")


def k6_argv(k6: str, workdir: Path) -> list[str]:
    return [k6, "run", "--config", str(workdir / "k6.json"), "--no-usage-report", "--quiet", "--out", f"json={workdir / POINTS}",
            str(workdir / "crowd.js")]


def k6_env(base: Mapping[str, str]) -> dict[str, str]:
    """Only what a program needs to start. Never a password, a model key or PRISM_HEADER: the sessions k6 uses are in crowd-plan.json."""
    out = {k: base[k] for k in KEEP_ENV if base.get(k)}
    out["K6_NO_USAGE_REPORT"] = "true"
    return out


class K6Process:
    """A running k6. stop() is the kill switch: terminate, then kill if it has not ended after `grace` seconds."""

    def __init__(self, proc):
        self.proc = proc
        self.stopped = False

    def poll(self) -> int | None:
        return self.proc.poll()

    def wait(self, timeout: float) -> int | None:
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def stop(self, grace: float = 5.0) -> None:
        if self.proc.poll() is not None:
            return
        self.stopped = True
        self.proc.terminate()
        try:
            self.proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=grace)


def start(argv: list[str], cwd: Path, env: dict[str, str], popen=subprocess.Popen) -> K6Process:
    return K6Process(popen(argv, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
