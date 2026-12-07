import os
import io
import json
import shutil

import pytest

from crowd_fakes import ANA, BEN, FakeClock, FakeK6, Sample, steady_points
from prism_scanner.crowd_run import CrowdDeps
from prism_scanner.lanes import baseline
from prism_scanner.local import main

NO_K6 = "k6 is not on PATH: install the unmodified k6 binary (on a Mac: brew install k6) to run this test"


def env_for():
    return {"PRISM_A_USERNAME": ANA["username"], "PRISM_A_PASSWORD": ANA["password"], "PRISM_B_USERNAME": BEN["username"],
            "PRISM_B_PASSWORD": BEN["password"]}


def saved_repo(tmp_path, url):
    """A repository where a crawl of the sample already saved account A's pages."""
    (tmp_path / ".prism").mkdir()
    (tmp_path / ".prism" / ".gitignore").write_text("*\n")
    body = json.dumps({"id": 4821, "customer": "Ana Lopez", "email": "ana.billing@example.test", "amount_cents": 129000})
    rows = [{"url": f"{url}/", "status": 200, "body": "x"}, {"url": f"{url}/invoices", "status": 200, "body": "x"},
            {"url": f"{url}/invoices/4821", "status": 200, "body": "x"}, {"url": f"{url}/api/invoices/4821", "status": 200, "body": body}]
    assert baseline.save(tmp_path, url, "A", ANA["username"], rows, set(), [])
    return tmp_path


def crowd(repo, url, *extra, deps=None, env=None):
    out, err = io.StringIO(), io.StringIO()
    code = main(["crowd", "--dir", str(repo), "--url", url, "--users", "4", "--minutes", "1", "--seed", "0000beef", *extra],
                env=env if env is not None else env_for(), out=out, err=err, crowd_deps=deps, reach=lambda u, h: None)
    return code, out.getvalue(), err.getvalue()


def fake(points=lambda t0: steady_points(t0, 60, 3)):
    clock = FakeClock()
    return CrowdDeps(start_k6=FakeK6(clock, points=points), which=lambda n: "/opt/bin/k6", now=clock.now, sleep=clock.sleep)


def test_the_sample_bug_is_a_hold_with_the_hostile_leak_and_the_crowd_intact(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        code, out, err = crowd(saved_repo(tmp_path, app.url), app.url, deps=fake())
    assert code == 1, out + err
    assert f"Prism crowd on {app.url}: a swarm of attackers against your running app" in out
    assert f"Crowd of 4 on {app.url}, seed 0000beef (prism crowd --url {app.url} --users 4 --minutes 1 --seed 0000beef replays this plan)" in out
    assert "  Hostile user   user 1 of 4 (timing only until a pool of test accounts exists), joined at 0:22, walked 1 page as a regular, then: replay as account B, replay signed out" in out
    assert "  ATTACK         SUCCEEDED    replay as account B: read 1 record of account A's (f-" in out
    assert "                 BLOCKED      replay signed out: 2 records tried, nothing of account A's came back" in out
    assert "  USERS          3 of 3 completed account A's walk (4 pages); 0 slow; 0 failed" in out
    assert "  Attackers blocked              FAIL         Another account's data is readable by account B: /api/invoices/4821 (replayed; replay the crowd: prism crowd" in out
    assert "  The fix did not break your app PASS         Alone after the crowd, account A's pages still load (4 of 4); 3 of 3 background users completed" in out
    assert "  The app held while attacked    PASS         p95 500 ms while the hostile user ran, 500 ms before (+0%); errors 0.0% before, 0.0% during." in out
    assert "Holds under load" not in out and "Experience budgets" not in out and "experience" not in out.lower()
    assert out.rstrip().endswith("Exit code 1.") and "Rerun: prism rerun" not in out
    for secret in (ANA["password"], BEN["password"], "session="):
        assert secret not in out + err
    assert not (tmp_path / ".prism" / "runs").exists()  # a crowd writes no run log: prism rerun still means the last prism attack


def test_with_the_fix_the_crowd_is_clear(tmp_path, monkeypatch):
    with Sample({"FIXED": "1"}, monkeypatch=monkeypatch) as app:
        code, out, _ = crowd(saved_repo(tmp_path, app.url), app.url, deps=fake())
    assert code == 0, out
    assert "  Attackers blocked              PASS         The hostile user tried 2 records of account A's as account B and signed out while the crowd ran; nothing leaked." in out
    assert "Clear means no findings on what Prism could reach." in out


def test_the_overblocking_fix_breaks_regular_use_even_alone(tmp_path, monkeypatch):
    with Sample({"OVERBLOCK": "1"}, monkeypatch=monkeypatch) as app:
        code, out, _ = crowd(saved_repo(tmp_path, app.url), app.url, deps=fake())
    assert code == 1
    assert "  The fix did not break your app FAIL         Account A's page /api/invoices/4821 refused account A even with no crowd (200 before, 403 now)." in out


def test_a_slow_app_while_attacked_fails_the_held_line(tmp_path, monkeypatch):
    with Sample({"FIXED": "1"}, monkeypatch=monkeypatch) as app:
        code, out, _ = crowd(saved_repo(tmp_path, app.url), app.url, deps=fake(lambda t0: steady_points(t0, 60, 3, base_ms=6000.0)))
    assert code == 1 and "  The app held while attacked    FAIL         p95 6000 ms while the hostile user ran" in out


def test_collateral_shows_how_much_the_crowd_slowed_while_the_hostile_user_ran(tmp_path, monkeypatch):
    with Sample({"FIXED": "1"}, monkeypatch=monkeypatch) as app:
        code, out, _ = crowd(saved_repo(tmp_path, app.url), app.url, deps=fake(lambda t0: steady_points(t0, 60, 3, slow_from=t0 + 22)))
    assert code == 0
    assert "  COLLATERAL     p95 900 ms while the hostile user ran, 500 ms before (+80%); errors 0.0% before, 0.0% during" in out


def test_no_points_from_k6_is_incomplete_never_clear(tmp_path, monkeypatch):
    with Sample({"FIXED": "1"}, monkeypatch=monkeypatch) as app:
        code, out, _ = crowd(saved_repo(tmp_path, app.url), app.url, deps=fake(points=None))
    assert code == 3 and "  The app held while attacked    NOT CHECKED  k6 wrote no results, so nothing was measured." in out


def test_a_k6_that_stops_itself_on_a_failing_app_makes_held_not_checked_with_the_reason(tmp_path, monkeypatch):
    with Sample({"FIXED": "1"}, monkeypatch=monkeypatch) as app:
        clock = FakeClock()
        d = CrowdDeps(start_k6=FakeK6(clock, points=lambda t0: steady_points(t0, 10, 3), ends_after=10, code=99), which=lambda n: "/opt/bin/k6",
                      now=clock.now, sleep=clock.sleep)
        code, out, _ = crowd(saved_repo(tmp_path, app.url), app.url, deps=d)
    assert code == 3
    assert "  The app held while attacked    NOT CHECKED  k6 stopped the crowd itself (exit code 99) because the app was failing badly" in out
    assert "PASS         3 simulated" not in out


def test_missing_saved_pages_missing_k6_and_missing_url_stop_with_exit_code_2(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        code, _, err = crowd(tmp_path, app.url, deps=fake())
        assert code == 2 and "No pages of account A are saved" in err and "Run prism attack --url" in err
        clock = FakeClock()
        none = CrowdDeps(start_k6=FakeK6(clock), which=lambda n: None, now=clock.now, sleep=clock.sleep)
        code, _, err = crowd(saved_repo(tmp_path, app.url), app.url, deps=none)
        assert code == 2 and "k6 is not installed" in err and "brew install k6" in err
    out, err = io.StringIO(), io.StringIO()
    assert main(["crowd", "--dir", str(tmp_path)], env={}, out=out, err=err) == 2 and "--url is needed" in err.getvalue()


@pytest.mark.skipif(shutil.which("k6") is None, reason=NO_K6)
def test_real_k6_crowd_against_the_sample_finds_the_leak(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        code, out, err = crowd(saved_repo(tmp_path, app.url), app.url, env={**env_for(), "PATH": os.environ.get("PATH", "")})
    # Real k6 2.4.0, a 1-minute crowd on a busy Mac: the hostile user's replay is timing-dependent (seen both ways in two runs of this test),
    # so only what is stable is asserted: k6 started with Prism's flags, ran to the end, the regular users finished, and the verdict is honest.
    assert code in (1, 3), out + err
    assert "SUCCEEDED    replay as account B" in out or "NOT REACHED  replay as account B" in out
    assert "completed account A's walk (4 pages); 0 slow; 0 failed" in out
    held = [l for l in out.splitlines() if "The app held while attacked" in l]
    assert (not held) or "PASS" in held[0] or "NOT CHECKED" in held[0]


def test_an_old_policy_with_load_budgets_is_ignored_with_one_plain_line(tmp_path, monkeypatch):
    with Sample({"FIXED": "1"}, monkeypatch=monkeypatch) as app:
        repo = saved_repo(tmp_path, app.url)
        (repo / "prism.policy.toml").write_text("[load]\np95_ms = 100\nerror_rate_max = 0.0\n")
        code, out, err = crowd(repo, app.url, deps=fake())
    assert code == 0, out + err  # the 100 ms budget is not applied
    assert err.count("budgets are no longer used") == 1 and "The app held while attacked    PASS" in out
