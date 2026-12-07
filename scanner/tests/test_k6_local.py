import os
import shutil
import subprocess
from pathlib import Path

import pytest

from prism_scanner.engines import k6_local

NO_K6 = "k6 is not on PATH: install the unmodified k6 binary (on a Mac: brew install k6) to run this test"


def config(target=19, durations=("40s", "70s", "10s"), executor="ramping-vus"):
    stages = [{"duration": d, "target": target if i < 2 else 0} for i, d in enumerate(durations)]
    return {"scenarios": {"regular": {"executor": executor, "exec": "regular", "startVUs": 0, "stages": stages}}}


def test_k6_is_found_on_path_or_reported_missing_with_the_install_line():
    assert k6_local.find_k6(lambda name: "/opt/bin/k6" if name == "k6" else None) == "/opt/bin/k6"
    assert k6_local.find_k6(lambda name: None) is None
    assert "brew install k6" in k6_local.K6_MISSING and "never downloads" in k6_local.K6_MISSING


def test_a_config_above_any_crowd_cap_is_refused_before_k6_starts():
    k6_local.assert_within_caps(config())
    k6_local.assert_within_caps(config(durations=("100s", "190s", "10s")))
    for bad, words in ((config(target=20), "above the crowd's 19"), (config(durations=("100s", "191s", "10s")), "longer than 5 minutes"),
                       (config(executor="constant-arrival-rate"), "ramping-vus"), (config(durations=("1m", "1s", "1s")), "whole seconds"),
                       ({"scenarios": {}}, "no scenarios")):
        with pytest.raises(k6_local.CapError, match=words):
            k6_local.assert_within_caps(bad)


def test_k6_gets_the_points_file_and_an_environment_without_secrets(tmp_path):
    argv = k6_local.k6_argv("/opt/bin/k6", tmp_path)
    assert argv == ["/opt/bin/k6", "run", "--config", str(tmp_path / "k6.json"), "--no-usage-report", "--quiet",
                    "--out", f"json={tmp_path / 'points.json.gz'}", str(tmp_path / "crowd.js")]
    env = k6_local.k6_env({"PATH": "/usr/bin", "HOME": "/home/x", "PRISM_A_PASSWORD": "pw-aaaaaa", "ANTHROPIC_API_KEY": "sk-ant-x",
                           "PRISM_HEADER": "X-Bypass: secret-value"})
    assert env == {"PATH": "/usr/bin", "HOME": "/home/x", "K6_NO_USAGE_REPORT": "true"}


class Proc:
    def __init__(self, ends=True):
        self.ends, self.calls = ends, []
        self.code = None

    def poll(self):
        return self.code

    def wait(self, timeout):
        self.calls.append(("wait", timeout))
        if self.code is None and not self.ends:
            raise subprocess.TimeoutExpired("k6", timeout)
        self.code = -15 if self.code is None else self.code
        return self.code

    def terminate(self):
        self.calls.append(("terminate",))
        self.ends = True

    def kill(self):
        self.calls.append(("kill",))
        self.ends = True


def test_the_kill_switch_terminates_then_kills_and_never_touches_an_ended_k6():
    p = k6_local.K6Process(Proc(ends=True))
    p.stop()
    assert p.stopped and p.proc.calls[0] == ("terminate",)
    stubborn = Proc(ends=False)
    stubborn.terminate = lambda: stubborn.calls.append(("terminate",))  # ignores the polite stop
    q = k6_local.K6Process(stubborn)
    q.stop(grace=0.1)
    assert [c[0] for c in stubborn.calls] == ["terminate", "wait", "kill", "wait"]
    done = Proc()
    done.code = 0
    r = k6_local.K6Process(done)
    r.stop()
    assert not r.stopped and done.calls == []


def test_start_passes_the_folder_and_the_environment_and_attaches_no_terminal(tmp_path):
    seen = {}

    def popen(argv, **kw):
        seen.update(argv=argv, **kw)
        return Proc()

    k6_local.start(["k6", "run"], tmp_path, {"PATH": "/usr/bin"}, popen=popen)
    assert seen["cwd"] == str(tmp_path) and seen["env"] == {"PATH": "/usr/bin"}
    assert seen["stdin"] == seen["stdout"] == seen["stderr"] == subprocess.DEVNULL


@pytest.mark.skipif(shutil.which("k6") is None, reason=NO_K6)
def test_real_k6_starts_and_stops_on_the_kill_switch(tmp_path):
    (tmp_path / "idle.js").write_text("import { sleep } from 'k6';\nexport const options = { vus: 1, duration: '60s' };\n"
                                      "export default function () { sleep(1); }\n")
    p = k6_local.start([shutil.which("k6"), "run", "--no-usage-report", "--quiet", str(tmp_path / "idle.js")], tmp_path,
                       k6_local.k6_env({"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path)}))
    assert p.wait(timeout=2) is None
    p.stop()
    assert p.stopped and p.poll() is not None
