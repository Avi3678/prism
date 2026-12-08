"""A stand-in for `snare-deep-scan -n` in tests: it writes what the engine writes (deep_scan_runs/<generated name>/run.json, and
vulnerabilities.json only when there is a report) into the work folder and returns a ToolRun. The real engine is never run by the suite."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from snare_scanner.lanes.tool import ToolRun


def save_config(argv, env):
    """What the engine's persist_current() does once its model check passes: it writes the model settings it finds in the environment,
    LLM_API_KEY among them, into the --config file (or ~/.snare-deep-scan/cli-config.json), through a .json.tmp file beside it."""
    if "--config" not in argv:
        return None
    target = Path(argv[argv.index("--config") + 1])
    saved = {"env": {k: env[k] for k in ("DEEP_SCAN_LLM", "LLM_API_KEY", "LLM_API_BASE") if k in env}}
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(json.dumps(saved))
    tmp.replace(target)
    return target


def fake_engine(vulns=None, status="completed", code=None, write=True, calls=None, evidence=None):
    """evidence: {report id: a document or text}, written as the patched reporting tool writes snare-evidence/<id>.json."""
    def runner(inv, workdir, timeout_s, max_bytes, which):
        if calls is not None:
            calls.append((inv, timeout_s))
        out = workdir / "stdout.out"
        out.write_text("Engine finished\n")
        if write:
            run = workdir / "deep_scan_runs" / "localhost-3000_1a2b"
            run.mkdir(parents=True)
            (run / "run.json").write_text(json.dumps({"run_name": run.name, "status": status}))
            if vulns:
                (run / "vulnerabilities.json").write_text(json.dumps(vulns))
            for report_id, document in (evidence or {}).items():
                (run / "snare-evidence").mkdir(exist_ok=True)
                (run / "snare-evidence" / f"{report_id}.json").write_text(document if isinstance(document, str) else json.dumps(document))
        return ToolRun((2 if vulns else 0) if code is None else code, out)
    return {"runner": runner, "which": lambda n: f"/usr/bin/{n}", "probe": lambda b, a: "1.7.1"}


def report(title="IDOR in invoice API", endpoint="/api/invoices/4821", severity="high", cwe="CWE-639", target="http://localhost:3000", **more):
    return {"id": "vuln-0001", "title": title, "severity": severity, "timestamp": "2026-11-27 10:00:00 UTC", "target": target, "endpoint": endpoint,
            "method": "GET", "cwe": cwe, "impact": "Invoices leak across accounts.", "poc_description": "GET as user 2 with ana.billing@example.test",
            "remediation_steps": "Check that the invoice belongs to the signed-in user.", **more}


FENCE_IP, GATE_PORT = "172.20.0.2", 55001


class FakeDocker:
    """The CALL stand-in: it answers what Docker (and the check of the installed attacker) would for a fence that holds. Nothing is run.
    answers: {a step: a CompletedProcess's (code, stdout) or an exception to raise}; the other settings change what the fence looks like."""

    def __init__(self, image=0, version="28.3.2", network=None, gate_ip=FENCE_IP, checks=None, probe_code=None, refused=(), inbound=True,
                 running=True, forward="0", published=f"127.0.0.1:{GATE_PORT}", logs=None, module="snare-fence 1", answers=None):
        self.image, self.version, self.network, self.gate_ip, self.checks, self.probe_code = image, version, network or {}, gate_ip, checks or {}, probe_code
        self.refused, self.inbound, self.running, self.forward, self.published, self.logs, self.module = list(refused), inbound, running, forward, published, logs, module
        self.answers = answers or {}
        self.calls, self.kwargs, self.net = [], [], None

    @staticmethod
    def step(argv):
        if argv[0].endswith("uv"):
            return "module"
        if argv[1] == "network":
            return f"network {argv[2]}"
        if argv[1] == "run":
            return "gate" if "-d" in argv else "check"
        return "image inspect" if argv[1] == "image" else argv[1]

    def steps(self):
        return [self.step(a) for a in self.calls]

    def first(self, step):
        return next(a for a in self.calls if self.step(a) == step)

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        self.kwargs.append(kw)
        step = self.step(argv)
        given = self.answers.get(step)
        if isinstance(given, list):
            given = given.pop(0) if given else None
        if isinstance(given, BaseException):
            raise given
        code, out = given if given is not None else self._normal(step, argv)
        return subprocess.CompletedProcess(argv, code, out, "")

    def _normal(self, step, argv):
        from snare_scanner import fence_proxy

        if step == "image inspect":
            return self.image, ""
        if step == "module":
            return 0, self.module + "\n"
        if step == "version":
            return 0, self.version + "\n"
        if step == "network create":
            self.net = argv[-1]
            return 0, "abc\n"
        if step == "network inspect":
            found = {"Name": argv[-1], "Driver": "bridge", "Internal": True, "EnableIPv6": False, "Containers": {},
                     "Options": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
                     "IPAM": {"Config": [{"Subnet": "172.20.0.0/16", "Gateway": "172.20.0.1"}]}, **self.network}
            return 0, json.dumps([found])
        if step == "check":
            checks = {**{name: True for name in fence_proxy.CHECKS}, **self.checks}
            ok = all(checks.values())
            return (0 if ok else 1) if self.probe_code is None else self.probe_code, json.dumps({"snare_fence_check": 1, "checks": checks, "ok": ok}) + "\n"
        if step == "logs":
            if self.logs is not None:
                return 0, self.logs
            events = [{"event": "ready", "connect": "192.168.65.254"}, {"event": "refused", "reason": "a Host header that is not the app's", "to": fence_proxy.OTHER_HOST},
                      *[{"event": "refused", "reason": reason, "to": to} for reason, to in self.refused], *([{"event": "inbound"}] if self.inbound else [])]
            return 0, "".join(json.dumps(e) + "\n" for e in events)
        if step == "inspect":
            networks = {"bridge": {"IPAddress": "172.17.0.2"}, self.net: {"IPAddress": self.gate_ip}}
            return 0, json.dumps([{"State": {"Running": self.running}, "NetworkSettings": {"Networks": networks}}])
        if step == "exec":
            return 0, self.forward + "\n"
        if step == "port":
            return 0, self.published + "\n"
        return 0, ""
