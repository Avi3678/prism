"""Prism's change to the vendored attacker so its sandbox can sit inside the fence (vendor/strix/PRISM-CHANGES.md, P4). The real
file runs here, with small stand-ins for the agent SDK and the Docker SDK it imports. No container is made."""
import asyncio
import importlib.util
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

from prism_scanner.engines import strix

SOURCE = Path(__file__).resolve().parents[2] / "vendor" / "strix" / "strix" / "runtime" / "docker_client.py"
ON = {"STRIX_DOCKER_SANDBOX_NETWORK": "prism-fence-x", "STRIX_PRISM_FENCE_HOSTS": "host.docker.internal=172.20.0.2",
      "STRIX_PRISM_FENCE_CAIDO": "127.0.0.1:55001", "STRIX_PRISM_FENCE_SANDBOX": "prism-sandbox-x"}
NAMES = ("STRIX_DOCKER_SANDBOX_NETWORK", "STRIX_PRISM_FENCE_HOSTS", "STRIX_PRISM_FENCE_CAIDO", "STRIX_PRISM_FENCE_SANDBOX")


class Base:
    def image_exists(self, image):
        return True

    async def create(self, **kwargs):
        return SimpleNamespace(_inner=sys.modules["agents.sandbox.sandboxes.docker"].DockerSandboxSession())


@pytest.fixture
def client(monkeypatch):
    def module(name, **things):
        made = types.ModuleType(name)
        made.__dict__.update(things)
        monkeypatch.setitem(sys.modules, name, made)
        return made

    class Endpoint(SimpleNamespace):
        pass

    for name in ("agents", "agents.sandbox", "agents.sandbox.sandboxes", "agents.sandbox.session", "docker", "docker.models", "requests"):
        module(name)
    module("agents.sandbox.errors", ExposedPortUnavailableError=type("Unavailable", (Exception,), {"__init__": lambda self, **k: None}))
    module("agents.sandbox.manifest", Manifest=object)
    module("agents.sandbox.sandboxes.docker", DockerSandboxClient=Base, DockerSandboxSession=type("Session", (), {}),
           _build_docker_volume_mounts=None, _docker_port_key=lambda p: f"{p}/tcp", _manifest_requires_fuse=None, _manifest_requires_sys_admin=None)
    module("agents.sandbox.session.sandbox_session", SandboxSession=object)
    module("agents.sandbox.types", ExposedPortEndpoint=Endpoint)
    sys.modules["docker"].errors = module("docker.errors", APIError=type("APIError", (Exception,), {}), NotFound=type("NotFound", (Exception,), {}))
    module("docker.models.containers", Container=object)
    module("docker.types", LogConfig=type("LogConfig", (dict,), {"types": SimpleNamespace(JSON="json-file"), "__init__": lambda self, **k: None}), Mount=dict)
    module("docker.utils", parse_repository_tag=lambda i: (i, None))
    module("requests.exceptions", RequestException=OSError)
    for name in (*NAMES, "STRIX_DOCKER_SANDBOX_DEVICES", "STRIX_RUN_ID"):
        monkeypatch.delenv(name, raising=False)
    spec = importlib.util.spec_from_file_location("prism_vendored_docker_client", SOURCE)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def make(client):
    made = []
    c = client.StrixDockerSandboxClient()
    c.docker_client = SimpleNamespace(containers=SimpleNamespace(create=lambda **kw: made.append(kw) or SimpleNamespace(short_id="abc")))
    asyncio.run(c._create_container("img", exposed_ports=(48080,)))
    return made[0]


def test_the_vendored_code_gives_the_answer_prism_asks_for(client):
    assert f"prism-fence {client.PRISM_FENCE}" == strix.FENCE_ANSWER


def test_without_a_fence_the_sandbox_is_made_as_upstream_makes_it(client):
    kw = make(client)
    assert kw["extra_hosts"] == {"host.docker.internal": "host-gateway"} and kw["ports"] == {"48080/tcp": ("127.0.0.1", None)}
    assert "network" not in kw and "name" not in kw and "sysctls" not in kw


def test_inside_the_fence_the_apps_name_means_the_gate_and_this_machine_has_no_name(client, monkeypatch):
    for name, value in ON.items():
        monkeypatch.setenv(name, value)
    kw = make(client)
    assert kw["network"] == "prism-fence-x" and "ports" not in kw
    assert kw["extra_hosts"] == {"host.docker.internal": "172.20.0.2"}  # not host-gateway
    assert kw["name"] == "prism-sandbox-x" and kw["sysctls"] == {"net.ipv6.conf.all.disable_ipv6": "1"}


def test_a_remote_apps_name_means_the_gate_and_no_host_gateway_is_added(client, monkeypatch):
    for name, value in {**ON, "STRIX_PRISM_FENCE_HOSTS": "staging.example.com=172.20.0.2"}.items():
        monkeypatch.setenv(name, value)
    assert make(client)["extra_hosts"] == {"staging.example.com": "172.20.0.2"}


@pytest.mark.parametrize("change", [*[{name: None} for name in NAMES], {"STRIX_PRISM_FENCE_CAIDO": "10.0.0.1:80"},
                                    {"STRIX_PRISM_FENCE_CAIDO": "127.0.0.1:x"}, {"STRIX_PRISM_FENCE_HOSTS": "host.docker.internal=host-gateway"},
                                    {"STRIX_PRISM_FENCE_HOSTS": "nonsense"}])
def test_half_a_fence_makes_no_sandbox_at_all(client, monkeypatch, change):
    for name, value in {**ON, **change}.items():
        if value is not None:
            monkeypatch.setenv(name, value)
    with pytest.raises(RuntimeError, match="fence"):
        make(client)


def test_strix_on_this_machine_reaches_the_sandbox_through_the_gate(client, monkeypatch):
    for name, value in ON.items():
        monkeypatch.setenv(name, value)
    session = asyncio.run(client.StrixDockerSandboxClient().create())
    assert isinstance(session._inner, client.StrixDockerSandboxSession)
    found = asyncio.run(session._inner._resolve_exposed_port(48080))
    assert (found.host, found.port, found.tls) == ("127.0.0.1", 55001, False)
