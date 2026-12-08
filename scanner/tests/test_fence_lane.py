"""The fence in the pentest lane and in a whole run: the attacker starts only behind a fence that is up and checked, the run says why
when it does not, and it is never CLEAR. Docker, the engine and every model are stand-ins."""
import pytest
from engine_fakes import FENCE_IP, GATE_PORT, FakeDocker, fake_engine, report
from test_attacker_run import ATTACK, ON, run
from test_lane_pentest import ctx

from snare_scanner.lanes.probes import surface
from snare_scanner.lanes.scanners import pentest
from snare_scanner.lanes.shape import LaneResult
from snare_scanner.lanes.tool import ToolRun, base_env, run_lane


def docker_is(monkeypatch, **broken):
    docker = FakeDocker(**broken)
    monkeypatch.setattr(pentest, "CALL", docker)
    return docker


def removed(docker):
    return "network rm" in docker.steps()


def test_engine_is_started_on_the_fenced_network_and_reached_through_the_gate(tmp_path, monkeypatch):
    docker = docker_is(monkeypatch)
    calls, during = [], []
    inner = fake_engine(calls=calls)

    def runner(inv, *rest):
        during.append(list(docker.steps()))
        return inner["runner"](inv, *rest)

    r = run_lane(pentest, ctx(tmp_path), **{**inner, "runner": runner})
    sent = base_env(calls[0][0].env, calls[0][0].pass_env)
    run_id = sent["DEEP_SCAN_RUN_ID"]
    assert sent["DEEP_SCAN_DOCKER_SANDBOX_NETWORK"] == f"snare-fence-{run_id}" and sent["DEEP_SCAN_SNARE_FENCE_SANDBOX"] == f"snare-sandbox-{run_id}"
    assert sent["DEEP_SCAN_SNARE_FENCE_HOSTS"] == f"host.docker.internal={FENCE_IP}" and sent["DEEP_SCAN_SNARE_FENCE_CAIDO"] == f"127.0.0.1:{GATE_PORT}"
    assert during[0][-1] == "check" and "network rm" not in during[0] and removed(docker)  # up and checked before, gone after
    assert r.state == "ran" and not r.must_run and "The gate refused nothing" in r.note and "no source code" in r.note


def test_the_users_own_docker_network_setting_cannot_move_the_sandbox_out(tmp_path, monkeypatch):
    docker_is(monkeypatch)
    for name in ("DEEP_SCAN_DOCKER_SANDBOX_NETWORK", "DEEP_SCAN_SNARE_FENCE_HOSTS", "DEEP_SCAN_SNARE_FENCE_CAIDO", "DEEP_SCAN_SNARE_FENCE_SANDBOX"):
        monkeypatch.setenv(name, "bridge")
    calls = []
    run_lane(pentest, ctx(tmp_path), **fake_engine(calls=calls))
    sent = base_env(calls[0][0].env, calls[0][0].pass_env)
    assert "bridge" not in [v for k, v in sent.items() if k.startswith("DEEP_SCAN_")]


@pytest.mark.parametrize("broken,why", [(dict(version="27.0.0"), "Docker Engine 28"), (dict(module="nope"), "does not support the fence"),
                                        (dict(checks={"host_unreachable": False}), "this machine itself"),
                                        (dict(answers={"network create": (1, "")}), "network")])
def test_with_no_checked_fence_engine_is_never_started(tmp_path, monkeypatch, broken, why):
    docker_is(monkeypatch, **broken)
    calls = []
    r = run_lane(pentest, ctx(tmp_path), **fake_engine(calls=calls))
    assert calls == [] and r.state == "not_checked" and r.must_run
    assert "did not start the AI attacker" in r.reason and why in r.reason


def test_an_https_address_does_not_start_the_attacker(tmp_path, monkeypatch):
    docker = docker_is(monkeypatch)
    calls = []
    r = run_lane(pentest, ctx(tmp_path, url="https://localhost:3000"), **fake_engine(calls=calls))
    assert calls == [] and r.state == "not_checked" and r.must_run and "HTTPS" in r.reason and "network create" not in docker.steps()


@pytest.mark.parametrize("ending", ["finished", "crashed", "timed_out", "over_cap", "interrupted", "could_not_start", "unreadable"])
def test_the_fence_comes_down_however_the_attacker_ends(tmp_path, monkeypatch, ending):
    docker = docker_is(monkeypatch, refused=[("a CONNECT tunnel", "evil.example:443")])
    inner = fake_engine()

    def runner(inv, workdir, *rest):
        if ending == "crashed":
            return ToolRun(1, None, stderr="Traceback")
        if ending == "timed_out":
            return ToolRun(None, None, timed_out=True)
        if ending == "over_cap":
            return ToolRun(None, None, over_cap=True)
        if ending == "interrupted":
            raise KeyboardInterrupt
        if ending == "could_not_start":
            raise OSError("exec format error")
        done = inner["runner"](inv, workdir, *rest)
        if ending == "unreadable":
            next((workdir / "deep_scan_runs").iterdir()).joinpath("run.json").write_text("not json")
        return done

    r = None
    try:
        r = run_lane(pentest, ctx(tmp_path), **{**inner, "runner": runner})
    except (KeyboardInterrupt, OSError):
        assert ending in ("interrupted", "could_not_start")
    assert removed(docker) and docker.steps().count("network rm") == 1
    assert any(a[1:3] == ["ps", "-aq"] for a in docker.calls)  # the sandbox is looked for and removed before the network
    if r is not None:
        assert "evil.example:443" in r.note  # what was refused is in the report however the run ended
        assert r.state == ("ran" if ending == "finished" else "not_checked")


@pytest.mark.parametrize("broken,why", [(dict(inbound=False), "could not confirm"), (dict(running=False), "stopped before")])
def test_a_finished_run_the_fence_cannot_be_vouched_for_is_not_checked_and_keeps_its_findings(tmp_path, monkeypatch, broken, why):
    docker_is(monkeypatch, **broken)
    r = run_lane(pentest, ctx(tmp_path), **fake_engine([report()]))
    assert r.state == "not_checked" and r.must_run and why in r.reason and len(r.findings) == 1


@pytest.fixture
def quiet_surface(monkeypatch):
    monkeypatch.setattr(surface, "lane", lambda *a, **k: LaneResult("surface", "attackers_blocked", "ran", tool="snare", kind="probe"))


@pytest.mark.parametrize("env,argv", [(ON, ATTACK), ({**ON, "SNARE_ATTACKER": "off", "SNARE_MODEL_PROVIDER": "anthropic"},
                                                     [*ATTACK, "--lanes", "access,pentest"])])
def test_a_run_whose_fence_failed_says_so_and_is_never_clear_whatever_the_policy_says(tmp_path, monkeypatch, quiet_surface, env, argv):
    docker_is(monkeypatch, checks={"outside_unreachable": False})
    code, out, _, started = run(argv, tmp_path, env=env, files={"snare.policy.toml": 'required = ["regular_use"]\n'})
    assert started == [] and code == 3 and "INCOMPLETE" in out and "could not fence it in" in out and "outside address" in out


def test_a_whole_run_shows_what_the_gate_refused(tmp_path, monkeypatch, quiet_surface):
    docker_is(monkeypatch, refused=[("a Host header that is not the app's", "attacker.example")])
    code, out, _, started = run([*ATTACK, "--verbose"], tmp_path, env=ON)
    assert len(started) == 1 and code == 0 and "refused 1 destination(s)" in out and "attacker.example" in out
