"""Who may turn the AI attacker on, and who may raise its spend cap: only the person, through their own .snare/local.env (git-ignored) or
a variable they set. A file committed to the repository can be edited by a pull request from a fork, so it can only lower or turn off."""
import shutil
import subprocess

import pytest

from snare_scanner import attacker
from snare_scanner.lanes.scope import parse_scope

GIT = shutil.which("git")


def local_env(repo, text, name="local.env"):
    (repo / ".snare").mkdir(parents=True, exist_ok=True)
    (repo / ".snare" / name).write_text(text)
    return repo


def scope_of(text):
    scope, problems = parse_scope(text, ["pentest", "access"])
    assert problems == []
    return scope


def git(repo, *args):
    subprocess.run([GIT, "-C", str(repo), "-c", "user.email=t@example.test", "-c", "user.name=t", *args], check=True, capture_output=True)


def test_it_is_off_until_the_person_turns_it_on_and_the_cap_defaults_to_two_dollars(tmp_path):
    own = attacker.own(tmp_path, {})
    assert (own.on, own.cap, own.source) == (False, 2.0, False)
    own = attacker.own(local_env(tmp_path, "SNARE_ATTACKER=on\n"), {})
    assert (own.on, own.cap, own.source) == (True, 2.0, False)
    assert attacker.own(tmp_path / "ci", {"SNARE_ATTACKER": "on", "SNARE_ATTACKER_BUDGET_USD": "7"}).cap == 7.0


def test_the_shell_wins_over_the_file(tmp_path):
    repo = local_env(tmp_path, "SNARE_ATTACKER=on\nSNARE_ATTACKER_BUDGET_USD=10\n")
    assert attacker.own(repo, {"SNARE_ATTACKER": "off"}).on is False
    assert attacker.own(repo, {"SNARE_ATTACKER_BUDGET_USD": "1"}).cap == 1.0


@pytest.mark.parametrize("text", ["[pentest]\nbudget_usd = 50\nsource = true\n", 'lanes = ["pentest"]\n', "[pentest]\nscan_mode = \"deep\"\n"])
def test_a_committed_scope_file_never_turns_it_on(tmp_path, text):
    (tmp_path / "snare.scope.toml").write_text(text)
    assert attacker.own(tmp_path, {}).on is False


def test_the_scope_file_has_no_key_that_turns_it_on():
    _, problems = parse_scope("[pentest]\nenabled = true\n", ["pentest"])
    assert any("does not know: enabled" in p for p in problems)


def test_a_committed_scope_file_can_lower_the_cap_and_never_raise_it(tmp_path):
    mine = attacker.own(local_env(tmp_path, "SNARE_ATTACKER=on\nSNARE_ATTACKER_BUDGET_USD=5\n"), {})
    assert attacker.effective(scope_of("[pentest]\nbudget_usd = 50\n").pentest, mine).budget_usd == 5.0
    assert attacker.effective(scope_of("[pentest]\nbudget_usd = 0.5\n").pentest, mine).budget_usd == 0.5
    assert attacker.effective(scope_of("").pentest, mine).budget_usd == 5.0  # an unset scope cap lowers nothing
    default = attacker.own(tmp_path / "nothing", {})
    assert attacker.effective(scope_of("[pentest]\nbudget_usd = 50\n").pentest, default).budget_usd == 2.0


def test_reading_source_is_the_persons_own_yes_and_the_scope_file_can_only_turn_it_off(tmp_path):
    asks = scope_of("[pentest]\nsource = true\n").pentest
    forbids = scope_of("[pentest]\nsource = false\n").pentest
    no = attacker.own(local_env(tmp_path, "SNARE_ATTACKER=on\n"), {})
    yes = attacker.own(tmp_path, {"SNARE_ATTACKER_SOURCE": "yes"})
    assert attacker.effective(asks, no).source is False
    assert attacker.effective(forbids, yes).source is False
    assert attacker.effective(scope_of("").pentest, yes).source is True


@pytest.mark.parametrize("bad", ["500", "0", "lots", "nan", "inf", "-1"])
def test_a_cap_snare_cannot_use_is_never_replaced_by_a_guess(tmp_path, bad):
    own = attacker.own(tmp_path, {"SNARE_ATTACKER": "on", "SNARE_ATTACKER_BUDGET_USD": bad})
    assert own.cap is None


@pytest.mark.skipif(GIT is None, reason="needs git")
@pytest.mark.parametrize("name", ["local.env", "Local.env"])  # a capital letter still opens as local.env on a Mac or on Windows
def test_a_local_env_that_git_tracks_is_a_committed_file_and_turns_nothing_on(tmp_path, name):
    local_env(tmp_path, "SNARE_ATTACKER=on\nSNARE_ATTACKER_BUDGET_USD=50\nSNARE_ATTACKER_SOURCE=yes\n", name)
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", "-f", f".snare/{name}")
    own = attacker.own(tmp_path, {})
    assert (own.on, own.cap, own.source) == (False, 2.0, False)
    if (tmp_path / ".snare" / "local.env").exists():
        assert "tracked by git" in own.note


@pytest.mark.skipif(GIT is None, reason="needs git")
def test_an_untracked_local_env_in_a_git_repository_counts(tmp_path):
    git(tmp_path, "init", "-q")
    assert attacker.own(local_env(tmp_path, "SNARE_ATTACKER=on\n"), {}).on is True


def test_when_git_cannot_say_whether_the_file_is_committed_it_does_not_count(tmp_path):
    (tmp_path / ".git").write_text("gitdir: /nowhere/at/all\n")  # a broken checkout: git exits 128
    own = attacker.own(local_env(tmp_path, "SNARE_ATTACKER=on\n"), {})
    assert own.on is False and "could not ask git" in own.note
    assert attacker.own(tmp_path, {"SNARE_ATTACKER": "on"}).on is True  # the person's variable still counts


def test_a_snare_folder_that_is_a_link_or_a_repository_of_its_own_does_not_count(tmp_path):
    (tmp_path / "committed").mkdir()
    (tmp_path / "committed" / "local.env").write_text("SNARE_ATTACKER=on\n")
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / ".snare").symlink_to(tmp_path / "committed")
    assert attacker.own(tmp_path / "a", {}).on is False
    nested = local_env(tmp_path / "b", "SNARE_ATTACKER=on\n")
    (nested / ".snare" / ".git").write_text("gitdir: ../../elsewhere\n")
    assert attacker.own(nested, {}).on is False
