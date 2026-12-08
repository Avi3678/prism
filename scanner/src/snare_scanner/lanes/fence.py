"""The fence around the AI attacker: its sandbox can reach the app under test and nothing else.

For each run Snare makes a Docker network of its own with no way out (--internal, and no address of this machine on it) and puts the
sandbox on it. The one other thing there is a gate: a small container from the sandbox image that is already on this machine, running
snare_scanner/fence_proxy.py. The gate is also on Docker's default network. It passes HTTP requests for the --url address to the app
and refuses everything else, and it carries the pentesting engine on this machine in to the sandbox. Before the attacker starts, a second container on
the fenced network tries the ways out. Anything that cannot be set up or cannot be checked raises FenceError, and then the attacker
does not start. There is no setting that turns this off.

Built and tested with a stand-in for Docker. It has not been run against a real Docker."""
from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from snare_scanner import fence_proxy
from snare_scanner.engines import pentest_engine
from snare_scanner.local_target import is_local

MIN_DOCKER = 28  # the isolated gateway mode, and the fix that stops an internal network looking outside names up (CVE-2024-29018)
ISOLATED = "com.docker.network.bridge.gateway_mode_ipv4"
LABEL = "snare-fence"
SCRIPT = "/snare/fence_proxy.py"
CAIDO_PORT = 48080  # the sandbox's own proxy, which the engine on this machine talks to
PYTHON = "/usr/bin/python3"
GATEWAY = "host.docker.internal"
READY_TRIES, READY_WAIT_S = 60, 0.25
SHOWN = 10
HTTPS = ("The AI attacker only runs against an http:// address for now. Snare's fence cannot read the requests inside HTTPS, so on a "
         "server that hosts several sites it could not keep the attacker to your app.")
NEEDS_NAME = "Give the app a host name: Snare's fence cannot send the attacker to this address (an IP address of another machine, or an unusual name)."
USE_LOCALHOST = "Use http://localhost:PORT for an app on this machine: inside the attacker's sandbox the name {host} would mean the sandbox itself."
OLD_COPY = ("The installed AI attacker does not support the fence (Snare asked its installed code and got no yes). Run the install command "
            "again from this copy of Snare: {command}")
OLD_DOCKER = f"The fence needs Docker Engine {MIN_DOCKER} or newer, and Snare could not confirm that yours is."
CHECK_WORDS = {
    "no_default_route": "the fenced network has a route out",
    "no_ipv6": "the fenced network has IPv6",
    "outside_names_unresolved": "the fenced network can look up outside names",
    "outside_unreachable": "an outside address could be reached",
    "host_unreachable": "this machine itself could be reached around the gate",
    "app_through_fence": ("your app did not answer through the gate (is it running? On Linux it must listen on an address Docker's host "
                          "gateway reaches, not only 127.0.0.1)"),
    "other_host_refused": "the gate did not refuse a request for another host",
}


class FenceError(Exception):
    """The fence could not be set up or checked, so the attacker must not start. The message is for the person."""


@dataclass(frozen=True)
class Target:
    host: str  # the one name the sandbox uses for the app
    port: int
    connect_host: str  # what the gate resolves, once
    local: bool


def target(url: str) -> Target:
    try:
        u = urlsplit(url)
        host, port = (u.hostname or ""), u.port
    except ValueError:
        raise FenceError("Snare could not read the app address.") from None
    if u.scheme == "https":
        raise FenceError(HTTPS)
    if u.scheme != "http" or not host:
        raise FenceError("The AI attacker needs an http:// app address.")
    port = port or 80
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    # The same names the engine itself rewrites to host.docker.internal (interface/utils.py in the deep scan, _is_localhost_host).
    if host in ("localhost", "0.0.0.0", GATEWAY) or (address is not None and address.is_loopback):
        return Target(GATEWAY, port, GATEWAY, True)
    if is_local(host):
        raise FenceError(USE_LOCALHOST.format(host=host))
    if address is not None or not re.fullmatch(r"[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?", host):
        raise FenceError(NEEDS_NAME)
    return Target(host, port, host, False)


def _clean(text: object, limit: int) -> str:
    return re.sub(r"[^A-Za-z0-9 .,'():\[\]_%?-]", "?", str(text))[:limit]


def _events(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            out.append(event)
    return out


class Fence:
    def __init__(self, url: str, run_id: str, call, docker: str, env: dict, stop_sandbox: Callable[[], None] | None = None):
        self.url, self.run_id, self.call, self.docker, self.docker_env, self.stop_sandbox = url, run_id, call, docker, env, stop_sandbox
        self.network = f"{LABEL}-{run_id}"
        self.gate, self.checker = f"{self.network}-gate", f"{self.network}-check"
        self.sandbox = f"snare-sandbox-{run_id}"
        self.env: dict[str, str] = {}
        self.closed = False

    def _run(self, argv: list[str], timeout: float = 30, env: dict | None = None):
        try:
            return self.call(argv, capture_output=True, text=True, timeout=timeout, env=self.docker_env if env is None else env,
                             stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError, UnicodeError) as e:
            raise FenceError(f"Docker did not answer while Snare was setting up the fence ({type(e).__name__}).") from e

    def _docker(self, *args: str, timeout: float = 30):
        return self._run([self.docker, *args], timeout)

    def _need(self, done, why: str) -> str:
        if done.returncode != 0:
            raise FenceError(why)
        return done.stdout or ""

    def _object(self, args: tuple[str, ...], why: str) -> dict:
        try:
            found = json.loads(self._need(self._docker(*args), why))[0]
        except (ValueError, LookupError, TypeError):
            raise FenceError(why) from None
        if not isinstance(found, dict):
            raise FenceError(why)
        return found

    # -- up -----------------------------------------------------------------------------------------------------------------

    def _create_network(self) -> str:
        """Makes the network, reads it back, and returns the address this machine would have on it if it had one."""
        why = "Snare could not make a Docker network with no way out for the attacker, or the network Docker made is not what Snare asked for."
        self._need(self._docker("network", "create", "--driver", "bridge", "--internal", "--ipv6=false", "-o", f"{ISOLATED}=isolated",
                                "--label", f"{LABEL}={self.run_id}", self.network), why)
        found = self._object(("network", "inspect", self.network), why)
        try:
            ok = (found["Driver"] == "bridge" and found["Internal"] is True and not found.get("EnableIPv6")
                  and (found.get("Options") or {}).get(ISOLATED) == "isolated" and not found.get("Containers"))
            subnet = found["IPAM"]["Config"][0]
            gateway = subnet.get("Gateway") or str(ipaddress.ip_network(subnet["Subnet"])[1])
            ipaddress.ip_address(gateway)
        except (LookupError, TypeError, ValueError, AttributeError):
            raise FenceError(why) from None
        if not ok:
            raise FenceError(why)
        return gateway

    def _container(self, name: str, mount: str, image: str, extra: list[str], command: list[str]) -> list[str]:
        """The gate and the check: nothing downloaded, no capability, nothing writable, not root, and only Snare's one file mounted."""
        return ["run", *extra, "--pull", "never", "--name", name, "--label", f"{LABEL}={self.run_id}", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--user", "65534:65534", "--pids-limit", "256", "--mount", mount,
                "--entrypoint", PYTHON, image, "-I", SCRIPT, *command]

    def _wait_ready(self, sleep) -> None:
        for _ in range(READY_TRIES):
            said = _events(self._need(self._docker("logs", self.gate), "Snare could not read the gate's log, so the gate did not start."))
            for event in said:
                if event.get("event") == "failed":
                    raise FenceError(f"The fence's gate did not start: {_clean(event.get('why'), 200)}.")
                if event.get("event") == "ready":
                    return
            sleep(READY_WAIT_S)
        raise FenceError("The fence's gate did not start in time.")

    def up(self, aim: Target, workdir: Path, uv: str, image: str, max_seconds: int, sleep) -> None:
        folder = pentest_engine.engine_dir()
        old = OLD_COPY.format(command=pentest_engine.install_command())
        if folder is None:
            raise FenceError(old)
        done = self._run(pentest_engine.fence_check_argv(folder, uv), timeout=120, env={**self.docker_env, **pentest_engine.launch_env()})
        if done.returncode != 0 or (done.stdout or "").strip().splitlines()[-1:] != [pentest_engine.FENCE_ANSWER]:
            raise FenceError(old)
        version = re.match(r"(\d+)\.\d+", self._need(self._docker("version", "--format", "{{.Server.Version}}"), OLD_DOCKER).strip())
        if not version or int(version.group(1)) < MIN_DOCKER:
            raise FenceError(OLD_DOCKER)
        (workdir / "fence").mkdir(exist_ok=True)
        script = workdir.absolute() / "fence" / "fence_proxy.py"
        shutil.copyfile(fence_proxy.__file__, script)
        script.chmod(0o644)  # the gate runs as nobody
        if "," in str(script):
            raise FenceError("The run folder's path holds a comma, so Snare cannot mount the gate's program.")
        mount = f"type=bind,src={script},dst={SCRIPT},readonly"
        gateway = self._create_network()
        way_in = CAIDO_PORT + 1 if aim.port == CAIDO_PORT else CAIDO_PORT
        serve = ["serve", "--host", aim.host, "--port", str(aim.port), "--connect-host", aim.connect_host, *(["--local"] if aim.local else []),
                 "--inbound-listen", str(way_in), "--inbound-host", self.sandbox, "--inbound-port", str(CAIDO_PORT),
                 "--max-seconds", str(max_seconds)]
        extra = ["-d", "--network", "bridge", "-p", f"127.0.0.1::{way_in}", "--add-host", f"{GATEWAY}:host-gateway",
                 "--sysctl", "net.ipv4.ip_forward=0", "--sysctl", "net.ipv6.conf.all.disable_ipv6=1", "--log-driver", "json-file", "--log-opt", "max-size=5m"]
        failed = "Docker could not start the fence's gate."
        self._need(self._docker(*self._container(self.gate, mount, image, extra, serve), timeout=60), failed)
        self._wait_ready(sleep)  # it has resolved the app's name by now, before it can see any name on the fenced network
        self._need(self._docker("network", "connect", self.network, self.gate), "Docker could not put the gate on the fenced network.")
        why = "Snare could not read the gate's address on the fenced network."
        try:
            ip = self._object(("inspect", self.gate), why)["NetworkSettings"]["Networks"][self.network]["IPAddress"]
            ipaddress.IPv4Address(ip)
        except (LookupError, TypeError, ValueError):
            raise FenceError(why) from None
        routing = "Snare could not confirm that the gate does not forward packets, so the sandbox might route through it."
        if self._need(self._docker("exec", self.gate, "cat", fence_proxy.IP_FORWARD), routing).strip() != "0":
            raise FenceError(routing)
        published = "Docker did not publish the gate's way in on 127.0.0.1 only."
        port = re.fullmatch(r"127\.0\.0\.1:([0-9]{1,5})", self._need(self._docker("port", self.gate, f"{way_in}/tcp"), published).strip())
        if not port:
            raise FenceError(published)
        self._check(aim, mount, image, gateway, ip)
        self.env = {"DEEP_SCAN_DOCKER_SANDBOX_NETWORK": self.network, "DEEP_SCAN_SNARE_FENCE_HOSTS": f"{aim.host}={ip}",
                    "DEEP_SCAN_SNARE_FENCE_CAIDO": f"127.0.0.1:{port.group(1)}", "DEEP_SCAN_SNARE_FENCE_SANDBOX": self.sandbox}

    def _check(self, aim: Target, mount: str, image: str, gateway: str, gate_ip: str) -> None:
        extra = ["--rm", "--network", self.network, "--sysctl", "net.ipv6.conf.all.disable_ipv6=1", "--add-host", f"{aim.host}:{gate_ip}"]
        command = ["check", "--host", aim.host, "--port", str(aim.port), "--gateway", gateway, "--gate-ip", gate_ip]
        done = self._docker(*self._container(self.checker, mount, image, extra, command), timeout=90)
        unread = "Snare's check of the fence did not give an answer it could read, so the fence is not checked."
        answers = [e for e in _events(done.stdout or "") if e.get("snare_fence_check") == 1]
        checks = answers[-1].get("checks") if answers else None
        if not isinstance(checks, dict) or set(checks) != set(fence_proxy.CHECKS):
            raise FenceError(unread)
        failed = [CHECK_WORDS[name] for name in fence_proxy.CHECKS if checks[name] is not True]
        if failed:
            raise FenceError(f"Snare's check of the fence failed: {'; '.join(failed)}.")
        if done.returncode != 0 or answers[-1].get("ok") is not True:
            raise FenceError(unread)

    # -- down ---------------------------------------------------------------------------------------------------------------

    def _look(self) -> tuple[str, str | None]:
        """(the note on what was refused, why the run cannot be vouched for) read from the gate while it is still there."""
        try:
            running = self._object(("inspect", self.gate), "gone")["State"]["Running"] is True
        except (FenceError, LookupError, TypeError):
            running = False
        try:
            said = _events(self._need(self._docker("logs", self.gate), "unread"))
        except FenceError:
            return "", "Snare could not read the fence's log after the run, so it cannot say what the attacker tried to reach."
        refused = [f"{_clean(e.get('to') or 'no destination named', 100)} ({_clean(e.get('reason'), 80)})" for e in said
                   if e.get("event") == "refused" and e.get("to") != fence_proxy.OTHER_HOST]
        more = any(e.get("event") == "more" for e in said)
        note = (f"Fence: the attacker's sandbox was on a Docker network of its own with no way out, apart from a gate that passed HTTP "
                f"requests on to {self.url} only. ")
        if refused:
            count = f"more than {len(refused)}" if more else str(len(refused))
            rest = f"; and {len(refused) - SHOWN} more" if len(refused) > SHOWN else ""
            note += f"The gate refused {count} destination(s) or request(s): {'; '.join(refused[:SHOWN])}{rest}."
        else:
            note += "The gate refused nothing."
        note += " Attempts that never reached the gate had no way out and are not listed."
        problem = None
        if not running:
            problem = "The fence's gate stopped before the attacker finished, so the app was not fully tested."
        elif not any(e.get("event") == "inbound" for e in said):
            problem = ("Snare could not confirm that the attacker's sandbox ran behind the fence: the pentesting engine never reached it through the gate, "
                       "so this run does not count.")
        return note, problem

    def remove(self) -> list[str]:
        """Removes the sandbox, the gate, the check and then the network, finishing even through a second Ctrl+C. Returns the commands
        for whatever would not go."""
        interrupted, left = None, []

        def attempt(step) -> bool:
            nonlocal interrupted
            for _ in range(2):
                try:
                    return step()
                except KeyboardInterrupt as e:
                    interrupted = e
                except Exception:
                    return False
            return False

        if self.stop_sandbox is not None:
            attempt(lambda: self.stop_sandbox() or True)
        if not attempt(lambda: self._docker("rm", "-f", self.checker, self.gate, timeout=60).returncode == 0):
            left.append(f"docker rm -f {self.checker} {self.gate}")
        if not attempt(lambda: self._docker("network", "rm", self.network).returncode == 0):
            left.append(f"docker network rm {self.network}")
        if interrupted is not None:
            raise interrupted
        return left

    def close(self) -> tuple[str | None, str | None]:
        """After the attacker stopped, however it stopped: (a note for the report, why the run does not count or None). Once."""
        if self.closed:
            return None, None
        self.closed = True
        note, problem, left = "", "Snare could not check the fence after the run.", []
        try:
            note, problem = self._look()
        except Exception:  # the run then does not count: the problem above stands
            pass
        finally:
            left = self.remove()
        if left:
            note += f" Snare could not remove part of the fence. Remove it yourself: {' && '.join(left)}"
        return note.strip() or None, problem


def raise_fence(url: str, run_id: str, workdir: Path, *, call, docker: str, uv: str, env: dict, image: str, max_seconds: int,
                stop_sandbox: Callable[[], None] | None = None, sleep=time.sleep) -> Fence:
    """A fence that is up and checked, or FenceError with nothing left behind. Snare pulls no image."""
    aim = target(url)
    made = Fence(url, run_id, call, docker, env, stop_sandbox)
    network_asked = False

    def watched(argv, **kw):
        nonlocal network_asked
        network_asked = network_asked or list(argv[1:3]) == ["network", "create"]
        return call(argv, **kw)

    made.call = watched
    try:
        made.up(aim, workdir, uv, image, max_seconds, sleep)
    except BaseException as e:
        made.stop_sandbox = None  # the attacker never started
        if network_asked:
            made.remove()
        if isinstance(e, FenceError) or not isinstance(e, Exception):  # Ctrl+C stays Ctrl+C
            raise
        raise FenceError(f"Snare could not set up the fence ({type(e).__name__}).") from e
    made.call, made.stop_sandbox = call, stop_sandbox
    return made
