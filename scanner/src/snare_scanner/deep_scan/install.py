"""The on-demand install of the deep scan: shown first, run only after a yes. The archive must match the pinned SHA-256 before it is
opened, is unpacked by hand (no absolute path, no .., no link, no device), and any failure removes what was made. Nothing here reaches
the network by itself: `fetch` is handed in (fetch_https is the real one)."""
from __future__ import annotations

import hashlib
import os
import shutil
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Callable, Mapping

from snare_scanner.deep_scan import install_root

ERASE = ("UV_NO_EDITABLE", "UV_PROJECT_ENVIRONMENT")  # only an editable install builds without a Go toolchain


class InstallError(Exception):
    pass


def plan(pin: dict) -> list[str]:
    mb = (pin.get("archive_bytes") or 0) / 1_000_000
    return [f"source: {pin.get('archive_url')}", f"commit: {pin.get('commit')}", f"download size: {mb:.1f} MB",
            "then: the pentesting engine's sandbox image (several GB), pulled by Docker right after the install"]


def fetch_https(url: str, dest: Path) -> None:
    if not url.startswith("https://"):
        raise InstallError("the deep scan is only fetched over https")
    with urllib.request.urlopen(url, timeout=120) as response, open(dest, "wb") as handle:  # noqa: S310 (https only, checked above)
        shutil.copyfileobj(response, handle)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def safe_unpack(archive: Path, dest: Path) -> None:
    """Regular files and folders only, the archive's one top folder stripped, nothing outside dest."""
    root = dest.resolve()
    with tarfile.open(archive) as tar:
        members = tar.getmembers()
        for m in members:
            parts = Path(m.name).parts
            if m.name.startswith(("/", "\\")) or ".." in parts or (parts and ":" in parts[0]):
                raise InstallError(f"the archive holds an unsafe path: {m.name}")
            if not (m.isfile() or m.isdir()):
                if m.name.endswith("pax_global_header") or m.type == tarfile.XHDTYPE or m.type == tarfile.XGLTYPE:
                    continue
                raise InstallError(f"the archive holds a link or special file: {m.name}")
        for m in members:
            parts = Path(m.name).parts[1:]
            if not parts or not (m.isfile() or m.isdir()):
                continue
            target = (root / Path(*parts)).resolve()
            if root != target and root not in target.parents:
                raise InstallError(f"the archive holds an unsafe path: {m.name}")
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(m)
            with open(target, "wb") as out:
                shutil.copyfileobj(source, out)
            os.chmod(target, 0o755 if m.mode & 0o111 else 0o644)


def run(pin: dict, *, fetch: Callable[[str, Path], None], uv: Callable[[list[str], Mapping[str, str]], tuple[int, str]],
        dest_root: Path | None = None, env: Mapping[str, str] | None = None) -> Path:
    """Returns the installed folder (<dest_root>/<commit[:12]>/src). `uv(argv, env)` returns (exit code, stdout)."""
    from snare_scanner.engines import pentest_engine
    env = os.environ if env is None else env
    base = (dest_root or install_root(env)) / pin["commit"][:12]
    src = base / "src"
    if base.exists():
        shutil.rmtree(base)
    try:
        base.mkdir(parents=True)
        with tempfile.TemporaryDirectory(prefix="snare-deep-scan-") as tmp:
            archive = Path(tmp) / "deep-scan.tar.gz"
            fetch(pin["archive_url"], archive)
            if _sha256(archive) != pin["archive_sha256"]:
                raise InstallError("the download does not match the pinned SHA-256, so it was not opened")
            src.mkdir()
            safe_unpack(archive, src)
        if not (src / "pyproject.toml").is_file():
            raise InstallError("the download is not the deep scan (no pyproject.toml)")
        uv_env = {k: v for k, v in env.items() if k not in ERASE}
        uv_env["UV_PROJECT_ENVIRONMENT"] = str(base / "venv")
        code, _ = uv(["uv", "sync", "--frozen", "--no-dev", "--project", str(src)], uv_env)
        if code != 0:
            raise InstallError("uv could not install the deep scan's locked packages")
        code, said = uv(pentest_engine.fence_check_argv(src), uv_env)
        if code != 0 or (said or "").strip().splitlines()[-1:] != [pentest_engine.FENCE_ANSWER]:
            raise InstallError("the installed deep scan did not pass the fence check")
    except BaseException:
        shutil.rmtree(base, ignore_errors=True)
        raise
    return src
