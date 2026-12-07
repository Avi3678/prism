import pytest

from crowd_fakes import FakeClock, FakeK6, Sample, accounts, pages, steady_points
from prism_scanner import crowd
from prism_scanner.crowd_run import CrowdDeps, run_crowd, split_pages


def deps(clock, k6, which=lambda name: "/opt/bin/k6"):
    return CrowdDeps(start_k6=k6, which=which, now=clock.now, sleep=clock.sleep)


def go(app, clock, k6, plan=None, **kw):
    plan = plan or crowd.make_plan("7f3a9c01", 4, 1)
    return plan, run_crowd(plan, app.url, pages(app.url), accounts(app.url), {"X-Prism-Test": "true"}, kw.pop("workdir"),
                           deps(clock, k6, **kw), env={"PATH": "/usr/bin", "PRISM_A_PASSWORD": "ana-test-password"}, rate=10,
                           p95_ms=5000, error_rate_max=0.05)


def test_records_with_an_id_are_attacked_and_the_rest_are_cover():
    assert split_pages(pages("http://h:1"), "http://h:1") == (["http://h:1/invoices/4821", "http://h:1/api/invoices/4821"],
                                                            ["http://h:1/", "http://h:1/invoices"])


def test_no_k6_means_nothing_is_sent(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        clock = FakeClock()
        k6 = FakeK6(clock)
        _, run = go(app, clock, k6, workdir=tmp_path, which=lambda name: None)
    assert "k6 is not installed" in run.problems[0] and k6.calls == []


def test_the_hostile_user_runs_inside_the_steady_part_while_k6_runs(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        clock = FakeClock()
        k6 = FakeK6(clock, points=lambda t0: steady_points(t0, 60, 3))
        plan, run = go(app, clock, k6, workdir=tmp_path)
    call = k6.calls[0]
    assert run.problems == [] and len(call["plan"]["sessions"]) == plan.regulars == 3 and call["mode"] == 0o600
    assert "ana-test-password" not in " ".join(call["argv"]) + str(call["env"]) + str(call["plan"])
    assert call["env"] == {"PATH": "/usr/bin", "K6_NO_USAGE_REPORT": "true"}
    start = k6.proc.ends_at - plan.total_s
    assert start + plan.join_at <= run.window.start <= run.window.end <= start + plan.hold_end - 5 + 0.1  # at most one rate gap late
    assert run.rounds > 1 and run.window.end >= start + plan.hold_end - 6  # it keeps reading, within the rate cap, until near the end
    assert [r["status"] for r in run.hostile["replay-b"][:2]] == [200, 200]  # B reads ana's invoice: the sample's bug
    assert [r["status"] for r in run.hostile["replay-signed-out"][:2]] == [302, 401]
    assert len(run.solo_rows) == 4 and all(r["status"] == 200 for r in run.solo_rows)
    assert run.k6_code == 0 and not run.k6_stopped and not run.k6_ended_early and run.points.name == "points.json.gz"
    assert run.secrets and all(len(s) >= 8 for s in run.secrets)


def test_a_k6_that_ends_early_is_noted_and_the_hostile_user_still_runs(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        clock = FakeClock()
        k6 = FakeK6(clock, points=lambda t0: [], ends_after=5, code=99)
        _, run = go(app, clock, k6, workdir=tmp_path)
    assert run.k6_ended_early and run.k6_code == 99 and run.hostile["replay-b"]


def test_a_k6_that_never_ends_is_stopped_by_the_kill_switch(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        clock = FakeClock()
        k6 = FakeK6(clock, points=lambda t0: [], ends_after=10_000)
        _, run = go(app, clock, k6, workdir=tmp_path)
    assert run.k6_stopped and k6.proc.stopped and run.k6_code is None


def test_ctrl_c_stops_k6_before_the_stop_reaches_the_person(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        clock = FakeClock()
        k6 = FakeK6(clock, points=lambda t0: [])
        plan = crowd.make_plan("7f3a9c01", 4, 1)
        ticks = []

        def sleep(s):
            ticks.append(s)
            if len(ticks) > 8:
                raise KeyboardInterrupt
            clock.sleep(s)

        d = CrowdDeps(start_k6=k6, which=lambda n: "k6", now=clock.now, sleep=sleep)
        with pytest.raises(KeyboardInterrupt):
            run_crowd(plan, app.url, pages(app.url), accounts(app.url), {}, tmp_path, d, env={}, rate=10, p95_ms=5000, error_rate_max=0.05)
    assert k6.proc.stopped


def test_a_failed_sign_in_starts_no_k6(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        clock = FakeClock()
        k6 = FakeK6(clock)
        bad = accounts(app.url)
        bad["B"]["password"] = "wrong-password"
        run = run_crowd(crowd.make_plan("7f3a9c01", 4, 1), app.url, pages(app.url), bad, {}, tmp_path, deps(clock, k6), env={}, rate=10,
                        p95_ms=5000, error_rate_max=0.05)
    assert "could not sign in as account B" in run.problems[0] and k6.calls == []
