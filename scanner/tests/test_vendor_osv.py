"""The OSV-Scanner exceptions for the copied lockfiles in vendor/strix. Each one names a single advisory, and the package and locked
version it was reviewed for, so an advisory published later is reported and an entry left over after an upgrade fails here."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
VENDOR = REPO / "vendor" / "strix"
ADVISORY = re.compile(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|GO-\d{4}-\d+|CVE-\d{4}-\d+")


def uv_lock(path: Path) -> set[tuple[str, str]]:
    return {(p["name"], p["version"]) for p in tomllib.loads(path.read_text("utf-8"))["package"]}


def go_mod(path: Path) -> set[tuple[str, str]]:
    return set(re.findall(r"^(?:require)?\s+(\S+) v(\S+)", path.read_text("utf-8"), re.M))


def npm_lock(path: Path) -> set[tuple[str, str]]:
    packages = json.loads(path.read_text("utf-8"))["packages"]
    return {(name.rsplit("node_modules/", 1)[1], p["version"]) for name, p in packages.items() if "node_modules/" in name}


FOLDERS = {"": ("uv.lock", uv_lock), "strix/interface/tui": ("go.mod", go_mod),
           "strix/interface/viewer/frontend": ("package-lock.json", npm_lock)}


def entries(folder: str) -> list[dict]:
    return tomllib.loads((VENDOR / folder / "osv-scanner.toml").read_text("utf-8")).get("IgnoredVulns", [])


def test_there_is_no_other_osv_config_in_the_copy():
    found = {str(p.parent.relative_to(VENDOR)).replace(".", "", 1) for p in VENDOR.rglob("osv-scanner.toml")}
    assert found == set(FOLDERS)


@pytest.mark.parametrize("folder", FOLDERS)
def test_nothing_hides_a_whole_package_or_every_advisory(folder):
    config = tomllib.loads((VENDOR / folder / "osv-scanner.toml").read_text("utf-8"))
    assert set(config) <= {"IgnoredVulns"}  # no PackageOverrides: even a named one hides that package's future advisories


@pytest.mark.parametrize("folder", FOLDERS)
def test_each_exception_names_one_advisory_and_a_locked_package_and_version(folder):
    name, read = FOLDERS[folder]
    locked = read(VENDOR / folder / name)
    ids = [e.get("id", "") for e in entries(folder)]
    assert ids and len(ids) == len(set(ids))
    for entry in entries(folder):
        assert set(entry) <= {"id", "reason", "ignoreUntil"}, entry
        assert ADVISORY.fullmatch(entry["id"]), entry["id"]
        said = re.match(r"(\S+) (\S+): \S", entry.get("reason", ""))
        assert said and (said[1], said[2]) in locked, f"{entry['id']}: the reason must start with 'package version: ' as {name} locks it"


def test_the_dependency_review_covers_every_package_whose_advisories_are_hidden_for_the_python_lock():
    review = (REPO / "docs" / "dependency-review.md").read_text("utf-8")
    for package, version in {tuple(e["reason"].split(":")[0].split()) for e in entries("")}:
        assert re.search(rf"^\| {re.escape(package)} \| {re.escape(version)} \|", review, re.M), f"{package} {version} has no row"
