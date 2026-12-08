"""Snare's side of the AI attacker's fence: which Docker commands raise it, check it and take it down. Docker is a stand-in
(engine_fakes.FakeDocker); no container or network is ever made here."""
import subprocess
from pathlib import Path

import pytest
from engine_fakes import FENCE_IP, GATE_PORT, FakeDocker

from snare_scanner import fence_proxy
from snare_scanner.engines import pentest_engine
from snare_scanner.lanes import fence

IMAGE = pentest_engine.sandbox_image()
NET, GATE, CHECK, BOX = "snare-fence-snare-ab12", "snare-fence-snare-ab12-gate", "snare-fence-snare-ab12-check", "snare-sandbox-snare-ab12"


def up(tmp_path, docker=None, url="http://localhost:3000", removed=None, **more):
    docker = docker or FakeDocker()
    removed = [] if removed is None else removed
    made = fence.raise_fence(url, "snare-ab12", tmp_path, call=docker, docker="docker", uv="uv", env={"PATH": "/bin"}, image=IMAGE,
                             max_seconds=2400, sleep=lambda s: None, stop_sandbox=lambda: removed.append(list(docker.calls)), **more)
    return made, docker


def option(argv, name):
    return [argv[i + 1] for i, a in enumerate(argv) if a == name]


def cleaned(docker):
    """The gate and the check container were removed, and the network after them."""
    tail = docker.calls
    gone = [a for a in tail if a[1] in ("rm", "network") and "rm" in a[1:3]]
    return (["docker", "rm", "-f", CHECK, GATE] in gone and ["docker", "network", "rm", NET] in gone
            and tail.index(["docker", "rm", "-f", CHECK, GATE]) < tail.index(["docker", "network", "rm", NET]))


# -- which address ------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("url,host,port", [("http://localhost:3000", "host.docker.internal", 3000), ("http://127.0.0.1:8080/app", "host.docker.internal", 8080),
                                           ("http://[::1]:3000", "host.docker.internal", 3000), ("http://0.0.0.0:3000", "host.docker.internal", 3000),
                                           ("http://127.9.9.9", "host.docker.internal", 80), ("http://host.docker.internal:3000", "host.docker.internal", 3000)])
def test_an_app_on_this_machine_is_reached_as_host_docker_internal_on_its_one_port(url, host, port):
    assert fence.target(url) == fence.Target(host, port, "host.docker.internal", True)


def test_a_remote_app_is_reached_by_its_own_name_and_port():
    assert fence.target("http://Staging.Example.com:8080/x") == fence.Target("staging.example.com", 8080, "staging.example.com", False)


@pytest.mark.parametrize("url,why", [("https://localhost:3000", "HTTPS"), ("https://staging.example.com", "HTTPS"), ("http://10.0.0.5:3000", "host name"),
                                     ("http://[2606:2800:220:1::1]/", "host name"), ("http://app.localhost:3000", "http://localhost:PORT"),
                                     ("http://localhost.:3000", "http://localhost:PORT"), ("http://staging.example.com./", "host name"),
                                     ("ftp://localhost", "http://"), ("http://a b.example", "host name"), ("http://localhost:99999", "address")])
def test_an_address_the_fence_cannot_hold_is_refused_before_docker_is_asked(tmp_path, url, why):
    docker = FakeDocker()
    with pytest.raises(fence.FenceError, match=why):
        up(tmp_path, docker, url=url)
    assert docker.calls == []


# -- raising it ---------------------------------------------------------------------------------------------------------------


def test_the_fence_is_an_internal_isolated_network_with_one_gate_checked_before_anything_else_runs(tmp_path):
    made, docker = up(tmp_path)
    assert docker.steps() == ["module", "version", "network create", "network inspect", "gate", "logs", "network connect", "inspect", "exec", "port", "check"]
    assert docker.first("module") == pentest_engine.fence_check_argv(pentest_engine.engine_dir(), "uv")
    create = docker.first("network create")
    assert create[-1] == NET and "--internal" in create and "--ipv6=false" in create
    assert "com.docker.network.bridge.gateway_mode_ipv4=isolated" in option(create, "-o")
    gate = docker.first("gate")
    assert option(gate, "--name") == [GATE] and option(gate, "--network") == ["bridge"] and option(gate, "--pull") == ["never"]
    assert option(gate, "--log-driver") == ["json-file"]  # whatever the daemon's default is, docker logs can read the gate
    assert option(gate, "-p") == ["127.0.0.1::48080"] and option(gate, "--add-host") == ["host.docker.internal:host-gateway"]
    assert option(gate, "--sysctl") == ["net.ipv4.ip_forward=0", "net.ipv6.conf.all.disable_ipv6=1"]
    assert option(gate, "--cap-drop") == ["ALL"] and "--read-only" in gate and option(gate, "--security-opt") == ["no-new-privileges"]
    assert "--privileged" not in gate and "--cap-add" not in gate and option(gate, "--user") == ["65534:65534"]
    mount = option(gate, "--mount")
    script = tmp_path / "fence" / "fence_proxy.py"
    assert mount == [f"type=bind,src={script},dst=/snare/fence_proxy.py,readonly"]
    assert script.read_bytes() == Path(fence_proxy.__file__).read_bytes() and script.stat().st_mode & 0o777 == 0o644
    at = gate.index(IMAGE)
    assert option(gate, "--entrypoint") == ["/usr/bin/python3"]
    assert gate[at + 1:] == ["-I", "/snare/fence_proxy.py", "serve", "--host", "host.docker.internal", "--port", "3000", "--connect-host",
                             "host.docker.internal", "--local", "--inbound-listen", "48080", "--inbound-host", BOX, "--inbound-port", "48080",
                             "--max-seconds", "2400"]
    assert docker.first("network connect") == ["docker", "network", "connect", NET, GATE]
    check = docker.first("check")
    assert option(check, "--network") == [NET] and "--rm" in check and option(check, "--pull") == ["never"] and "-p" not in check
    assert option(check, "--add-host") == [f"host.docker.internal:{FENCE_IP}"] and option(check, "--cap-drop") == ["ALL"]
    assert check[check.index(IMAGE) + 1:] == ["-I", "/snare/fence_proxy.py", "check", "--host", "host.docker.internal", "--port", "3000",
                                              "--gateway", "172.20.0.1", "--gate-ip", FENCE_IP]
    assert made.env == {"DEEP_SCAN_DOCKER_SANDBOX_NETWORK": NET, "DEEP_SCAN_SNARE_FENCE_HOSTS": f"host.docker.internal={FENCE_IP}",
                        "DEEP_SCAN_SNARE_FENCE_CAIDO": f"127.0.0.1:{GATE_PORT}", "DEEP_SCAN_SNARE_FENCE_SANDBOX": BOX}
    assert all(k.get("timeout") and k.get("stdin") == subprocess.DEVNULL and k.get("env") is not None for k in docker.kwargs)


def test_a_remote_app_is_pinned_before_the_gate_joins_the_network_and_an_app_on_48080_moves_the_way_in(tmp_path):
    made, docker = up(tmp_path, url="http://staging.example.com:48080")
    gate = docker.first("gate")
    assert "--local" not in gate and option(gate, "--connect-host") == ["staging.example.com"] and option(gate, "-p") == ["127.0.0.1::48081"]
    assert option(gate, "--inbound-listen") == ["48081"] and option(gate, "--inbound-port") == ["48080"]
    assert docker.steps().index("logs") < docker.steps().index("network connect")  # ready, so already resolved
    assert made.env["DEEP_SCAN_SNARE_FENCE_HOSTS"] == f"staging.example.com={FENCE_IP}"
    assert docker.first("port")[-1] == "48081/tcp"


# -- failing closed -----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("broken,why", [
    (dict(module="snare-fence 0"), "does not support the fence"),
    (dict(answers={"module": (1, "")}), "does not support the fence"),
    (dict(version="27.5.1"), "Docker Engine 28"),
    (dict(version="dev"), "Docker Engine 28"),
    (dict(answers={"version": (1, "")}), "Docker Engine 28"),
    (dict(answers={"network create": (1, "")}), "network"),
    (dict(network={"Internal": False}), "network"),
    (dict(network={"EnableIPv6": True}), "network"),
    (dict(network={"Options": {}}), "network"),
    (dict(network={"Driver": "host"}), "network"),
    (dict(network={"Containers": {"x": {}}}), "network"),
    (dict(network={"IPAM": {"Config": []}}), "network"),
    (dict(answers={"network inspect": (0, "not json")}), "network"),
    (dict(answers={"gate": (125, "")}), "gate"),
    (dict(logs=""), "gate did not start"),
    (dict(logs='{"event": "failed", "why": "the name x did not resolve"}\n'), "did not resolve"),
    (dict(answers={"network connect": (1, "")}), "gate"),
    (dict(gate_ip=""), "gate"),
    (dict(forward="1"), "forward"),
    (dict(published="0.0.0.0:55001"), "127.0.0.1"),
    (dict(published=""), "127.0.0.1"),
    (dict(checks={"no_default_route": False}), "route out"),
    (dict(checks={"outside_names_unresolved": False}), "look up"),
    (dict(checks={"outside_unreachable": False}), "outside"),
    (dict(checks={"host_unreachable": False}), "this machine"),
    (dict(checks={"app_through_fence": False}), "your app did not answer"),
    (dict(checks={"other_host_refused": False}), "refuse"),
    (dict(checks={"no_ipv6": False}), "IPv6"),
    (dict(probe_code=1), "check"),
    (dict(answers={"check": (0, "")}), "check"),
    (dict(answers={"check": (0, '{"snare_fence_check": 1, "checks": {}, "ok": true}')}), "check"),
    (dict(answers={"check": subprocess.TimeoutExpired("docker", 90)}), "Docker"),
    (dict(answers={"gate": OSError("no docker")}), "Docker"),
])
def test_anything_that_cannot_be_set_up_or_checked_raises_and_leaves_nothing_behind(tmp_path, broken, why):
    docker, removed = FakeDocker(**broken), []
    with pytest.raises(fence.FenceError, match=why):
        up(tmp_path, docker, removed=removed)
    made = "network create" in docker.steps()
    assert cleaned(docker) if made else "network rm" not in docker.steps()


@pytest.mark.parametrize("step", ["module", "version", "network create", "network inspect", "gate", "logs", "network connect", "inspect", "exec",
                                  "port", "check"])
def test_ctrl_c_at_any_step_takes_the_fence_down_and_stays_a_ctrl_c(tmp_path, step):
    docker = FakeDocker(answers={step: KeyboardInterrupt()})
    with pytest.raises(KeyboardInterrupt):
        up(tmp_path, docker)
    if "network create" in docker.steps():
        assert cleaned(docker)


def test_a_second_ctrl_c_during_the_cleanup_does_not_stop_the_cleanup(tmp_path):
    made, docker = up(tmp_path)
    docker.answers = {"rm": [KeyboardInterrupt()]}
    with pytest.raises(KeyboardInterrupt):
        made.close()
    assert docker.calls.count(["docker", "rm", "-f", CHECK, GATE]) == 2 and ["docker", "network", "rm", NET] in docker.calls


# -- taking it down -----------------------------------------------------------------------------------------------------------


def test_closing_removes_the_sandbox_the_gate_and_then_the_network_and_says_what_was_refused(tmp_path):
    removed = []
    made, docker = up(tmp_path, FakeDocker(refused=[("a Host header that is not the app's", "evil.example"), ("a CONNECT tunnel", "10.0.0.1:22")]), removed=removed)
    note, problem = made.close()
    assert problem is None and cleaned(docker) and len(removed) == 1
    assert ["docker", "network", "rm", NET] not in removed[0] and any(a[1] == "logs" for a in removed[0])  # the log is read first
    assert "refused 2 destination(s)" in note and "evil.example (a Host header that is not the app's)" in note and "10.0.0.1:22" in note
    assert fence_proxy.OTHER_HOST not in note and "http://localhost:3000" in note and "not listed" in note
    before = len(docker.calls)
    assert made.close() == (None, None) and len(docker.calls) == before  # once


def test_a_long_list_of_refusals_is_cut_and_hostile_text_in_the_log_is_not_repeated_raw(tmp_path):
    refused = [("a CONNECT tunnel", f"h{i}.example:443") for i in range(30)] + [("a CONNECT tunnel", "x\x1b[2J" + "y" * 500)]
    made, _ = up(tmp_path, FakeDocker(refused=refused))
    note, _ = made.close()
    assert "refused 31 destination(s)" in note and "and 21 more" in note and "\x1b" not in note and len(note) < 1500


@pytest.mark.parametrize("broken,why", [(dict(inbound=False), "could not confirm"), (dict(running=False), "stopped before"),
                                        (dict(answers={"logs": [None, (1, "")]}), "could not read"),
                                        (dict(answers={"inspect": [None, (1, "")]}), "stopped before")])
def test_a_fence_that_cannot_be_vouched_for_afterwards_is_a_problem(tmp_path, broken, why):
    made, docker = up(tmp_path, FakeDocker(**broken))
    note, problem = made.close()
    assert why in problem and cleaned(docker)


def test_a_network_that_will_not_go_is_named_with_the_command_that_removes_it(tmp_path):
    made, docker = up(tmp_path)
    docker.answers = {"network rm": (1, "")}
    note, _ = made.close()
    assert f"docker network rm {NET}" in note


def test_nothing_in_the_environment_or_a_file_can_turn_the_fence_off():
    source = Path(fence.__file__).read_text()
    assert "environ" not in source and "getenv" not in source and ".toml" not in source


def test_an_unexpected_error_while_looking_at_the_fence_is_a_problem_not_a_crash(tmp_path):
    made, docker = up(tmp_path)
    docker.answers = {"logs": RuntimeError("something else")}
    note, problem = made.close()
    assert "could not check the fence" in problem and cleaned(docker)
