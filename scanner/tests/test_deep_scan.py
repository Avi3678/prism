"""The deep scan's locate / pin / install on demand. No network, no uv, no Docker: the download and uv are fakes."""
import hashlib
import io
import tarfile
import urllib.request
from argparse import Namespace
from pathlib import Path

import pytest

from snare_scanner import deep_scan, local
from snare_scanner.deep_scan import cli, install
from snare_scanner.engines import pentest_engine


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("the network was used")
    monkeypatch.setattr(urllib.request, "urlopen", refuse)


def make_archive(path: Path, entries: dict, extra=None):
    with tarfile.open(path, "w:gz") as tar:
        for name, text in entries.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in extra or []:
            tar.addfile(info)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pin_for(archive: Path, sha: str):
    return {"repo": "Avi3678/snare-deep-scan", "commit": "a" * 40, "archive_url": "https://example.test/deep.tar.gz", "archive_sha256": sha,
            "archive_bytes": 5_000_000, "image": "img", "image_digest": ""}


def fake_fetch_of(archive: Path):
    return lambda url, dest: dest.write_bytes(archive.read_bytes())


def fake_uv(code=0, answer=pentest_engine.FENCE_ANSWER, calls=None):
    def uv(argv, env):
        if calls is not None:
            calls.append((argv, dict(env)))
        return (code, answer + "\n") if "python" in argv else (code, "")
    return uv


GOOD = {"top/pyproject.toml": "[project]\nname='x'\n", "top/deep_scan/a.py": "x=1\n"}


def test_variable_wins_and_a_wrong_one_is_not_replaced(tmp_path):
    (tmp_path / "pyproject.toml").write_text("[project]\n")
    assert deep_scan.engine_dir({"SNARE_DEEP_SCAN_DIR": str(tmp_path)}, {}) == tmp_path
    assert deep_scan.engine_dir({"SNARE_DEEP_SCAN_DIR": str(tmp_path / "no")}, {"commit": "a" * 40}) is None
    assert deep_scan.VARIABLES == ("SNARE_DEEP_SCAN_DIR",)  # one variable, no older alias


def test_cache_layout_and_none_when_empty(tmp_path):
    env = {"SNARE_HOME": str(tmp_path)}
    pin = {"commit": "b" * 40}
    assert deep_scan.engine_dir(env, pin) is None
    src = tmp_path / "snare-security" / "deep-scan" / ("b" * 12) / "src"
    src.mkdir(parents=True)
    (src / "pyproject.toml").write_text("[project]\n")
    assert deep_scan.engine_dir(env, pin) == src
    assert deep_scan.engine_dir(env, {"commit": ""}) is None


def test_empty_pin_says_not_published_with_exit_3(tmp_path, capsys):
    out, err = io.StringIO(), io.StringIO()
    code = local.main(["deep-scan", "--url", "http://localhost:1", "--dir", str(tmp_path)], env={"SNARE_HOME": str(tmp_path / "h")}, out=out, err=err,
                      deep_scan={"pin": deep_scan.load_pin()})
    assert code == 3 and "The deep scan is not published yet." in err.getvalue()


def test_plan_lines(tmp_path):
    lines = install.plan(pin_for(tmp_path, "x"))
    assert "https://example.test/deep.tar.gz" in lines[0] and "a" * 40 in lines[1] and "5.0 MB" in lines[2]
    assert lines[3].startswith("then: the pentesting engine's sandbox image (several GB)")
    assert "snare-deep-scan" not in " ".join(lines).lower()


def test_install_puts_the_folder_in_place(tmp_path):
    archive = tmp_path / "a.tgz"
    sha = make_archive(archive, GOOD)
    calls = []
    src = install.run(pin_for(archive, sha), fetch=fake_fetch_of(archive), uv=fake_uv(calls=calls), dest_root=tmp_path / "dest", env={"UV_NO_EDITABLE": "1"})
    assert src == tmp_path / "dest" / ("a" * 12) / "src" and (src / "deep_scan" / "a.py").is_file()
    sync_argv, sync_env = calls[0]
    assert sync_argv[:5] == ["uv", "sync", "--frozen", "--no-dev", "--project"] and "UV_NO_EDITABLE" not in sync_env
    assert sync_env["UV_PROJECT_ENVIRONMENT"] == str(tmp_path / "dest" / ("a" * 12) / "venv")


def test_wrong_sha_is_refused_and_nothing_is_left(tmp_path):
    archive = tmp_path / "a.tgz"
    make_archive(archive, GOOD)
    with pytest.raises(install.InstallError, match="SHA-256"):
        install.run(pin_for(archive, "0" * 64), fetch=fake_fetch_of(archive), uv=fake_uv(), dest_root=tmp_path / "dest")
    assert not (tmp_path / "dest" / ("a" * 12)).exists()


def link(name, kind, target=""):
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = target
    return info


@pytest.mark.parametrize("entries,extra", [
    ({"top/pyproject.toml": "x", "../x": "y"}, None),
    ({"top/pyproject.toml": "x", "/abs/x": "y"}, None),
    ({"top/pyproject.toml": "x"}, [link("top/l", tarfile.SYMTYPE, "/etc/passwd")]),
    ({"top/pyproject.toml": "x"}, [link("top/h", tarfile.LNKTYPE, "top/pyproject.toml")]),
    ({"top/pyproject.toml": "x"}, [link("top/dev", tarfile.CHRTYPE)]),
])
def test_unsafe_archives_are_refused(tmp_path, entries, extra):
    archive = tmp_path / "a.tgz"
    sha = make_archive(archive, entries, extra)
    with pytest.raises(install.InstallError):
        install.run(pin_for(archive, sha), fetch=fake_fetch_of(archive), uv=fake_uv(), dest_root=tmp_path / "dest")
    assert not (tmp_path / "dest" / ("a" * 12)).exists() and not (tmp_path / "x").exists()


def test_failed_uv_or_fence_check_removes_the_folder(tmp_path):
    archive = tmp_path / "a.tgz"
    sha = make_archive(archive, GOOD)
    for uv in (fake_uv(code=1), fake_uv(answer="snare-fence 0")):
        with pytest.raises(install.InstallError):
            install.run(pin_for(archive, sha), fetch=fake_fetch_of(archive), uv=uv, dest_root=tmp_path / "dest")
        assert not (tmp_path / "dest" / ("a" * 12)).exists()


def run_cli(tmp_path, argv, **deps):
    deps.setdefault("docker", lambda argv, env: 0)  # never the real Docker: by default the image is already here
    out, err = io.StringIO(), io.StringIO()
    archive = tmp_path / "a.tgz"
    sha = make_archive(archive, GOOD)
    code = local.main(["deep-scan", "--dir", str(tmp_path), *argv], env={"SNARE_HOME": str(tmp_path / "h")}, out=out, err=err,
                      deep_scan={"pin": pin_for(archive, sha), "fetch": fake_fetch_of(archive), "uv": fake_uv(), **deps})
    return code, out.getvalue(), err.getvalue()


def test_not_installed_without_install_prints_the_plan_and_exit_3(tmp_path):
    code, out, _ = run_cli(tmp_path, ["--url", "http://localhost:1"])
    assert code == 3 and "Run snare scan --deep --install to install it (it asks first)." in out and "5.0 MB" in out
    assert not (tmp_path / "h").exists()


def test_install_without_terminal_needs_yes(tmp_path):
    code, _, err = run_cli(tmp_path, ["--url", "http://localhost:1", "--install"], isatty=lambda: False)
    assert code == 3 and "--yes" in err and not (tmp_path / "h").exists()


def test_install_asks_and_a_no_installs_nothing(tmp_path):
    code, _, err = run_cli(tmp_path, ["--url", "http://localhost:1", "--install"], isatty=lambda: True, ask=lambda q: "n")
    assert code == 3 and not (tmp_path / "h").exists()


def test_install_yes_then_runs_the_check_lane(tmp_path):
    seen = []
    code, out, _ = run_cli(tmp_path, ["--url", "http://localhost:1", "--install", "--yes"], runner=lambda argv: seen.append(argv) or 2)
    assert code == 2 and seen[0][:2] == ["check", "--deep"] and "--url" in seen[0]
    assert (tmp_path / "h" / "snare-security" / "deep-scan" / ("a" * 12) / "src" / "pyproject.toml").is_file()


def fake_docker(have_image=False, running=True, pull_code=0, calls=None):
    def docker(argv, env):
        if calls is not None:
            calls.append(argv)
        if argv[:2] == ["image", "inspect"]:
            return 0 if have_image else 1
        if argv == ["info"]:
            return 0 if running else 1
        if argv[0] == "pull":
            return pull_code
        return 1
    return docker


def test_a_fresh_install_pulls_the_sandbox_image_under_the_same_yes(tmp_path):
    calls = []
    code, out, _ = run_cli(tmp_path, ["--url", "http://localhost:1", "--install", "--yes"], runner=lambda argv: 0, docker=fake_docker(calls=calls))
    assert code == 0 and ["pull", "img"] in calls and "sandbox image" in out and "img" not in out.replace("http", "")


def test_installed_engine_asks_before_pulling_and_a_no_pulls_nothing(tmp_path):
    run_cli(tmp_path, ["--url", "http://localhost:1", "--install", "--yes"], runner=lambda argv: 0, docker=fake_docker(have_image=True))
    calls = []
    code, _, err = run_cli(tmp_path, ["--url", "http://localhost:1", "--install"], runner=lambda argv: 0, docker=fake_docker(calls=calls),
                           isatty=lambda: True, ask=lambda q: "n")
    assert code == 3 and "Not pulled." in err and not any(c[0] == "pull" for c in calls)
    code, _, err = run_cli(tmp_path, ["--url", "http://localhost:1", "--install"], runner=lambda argv: 0, docker=fake_docker(), isatty=lambda: False)
    assert code == 3 and "--yes" in err


def test_docker_off_says_so_and_does_not_pull(tmp_path):
    calls = []
    code, _, err = run_cli(tmp_path, ["--url", "http://localhost:1", "--install", "--yes"], runner=lambda argv: 0,
                           docker=fake_docker(running=False, calls=calls))
    assert code == 1 and "Docker is not running" in err and not any(c[0] == "pull" for c in calls)
    assert "snare-deep-scan" not in err.lower()


def test_without_install_the_image_is_never_pulled(tmp_path):
    run_cli(tmp_path, ["--url", "http://localhost:1", "--install", "--yes"], runner=lambda argv: 0, docker=fake_docker(have_image=True))
    calls = []
    code, _, _ = run_cli(tmp_path, ["--url", "http://localhost:1"], runner=lambda argv: 0, docker=fake_docker(calls=calls))
    assert code == 0 and calls == []
