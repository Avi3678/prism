"""Snare's deep scan: the pentesting engine, kept in its own repository and installed on demand (snare scan --deep), pinned by commit and
SHA-256 in pin.json. Nothing here downloads anything by itself: deep_scan.install does, after the person's yes."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Mapping

PACKAGE = "snare-security"  # the npm package's name, which names Snare's per-user folder
PIN_FILE = Path(__file__).with_name("pin.json")
VARIABLES = ("SNARE_DEEP_SCAN_DIR",)
# The one fix line for a missing sandbox image. The deep scan names its own image: user-facing text never shows it.
PULL_IMAGE = "snare scan --deep --install (with Docker running, it pulls the pentesting engine's sandbox image after your yes)"


def load_pin() -> dict:
    return json.loads(PIN_FILE.read_text("utf-8"))


def published(pin: dict) -> bool:
    return all(pin.get(k) for k in ("repo", "commit", "archive_url", "archive_sha256")) and bool(pin.get("archive_bytes"))


def cache_base(env: Mapping[str, str] | None = None, platform: str = sys.platform, home: Path | None = None) -> Path:
    """Snare's per-user folder (the same base as plugin/cli/home.mjs)."""
    env = os.environ if env is None else env
    base = env.get("SNARE_HOME") or env.get("XDG_CACHE_HOME")
    if not base:
        home = home or Path.home()
        base = (home / "Library" / "Caches" if platform == "darwin" else
                Path(env.get("LOCALAPPDATA") or home / "AppData" / "Local") if platform == "win32" else home / ".cache")
    return Path(base).absolute() / PACKAGE


def install_root(env: Mapping[str, str] | None = None) -> Path:
    return cache_base(env) / "deep-scan"


def engine_dir(env: Mapping[str, str] | None = None, pin: dict | None = None) -> Path | None:
    """The installed deep scan: the folder named by SNARE_DEEP_SCAN_DIR, from the shell only and never from a
    repository's files, else the one the pinned commit installed into Snare's per-user folder. None when there is none to run. A variable
    that points nowhere is not silently replaced by another copy."""
    env = os.environ if env is None else env
    given = next((env[v] for v in VARIABLES if env.get(v)), None)
    if given:
        folder = Path(given).resolve()
    else:
        commit = (pin if pin is not None else load_pin()).get("commit") or ""
        if not commit:
            return None
        folder = install_root(env) / commit[:12] / "src"
    return folder if (folder / "pyproject.toml").is_file() else None
