import io

from snare_scanner import crowd
from snare_scanner.local import main

DRY_7F3A = """Snare crowd: a swarm of attackers against your running app (dry run: nothing was sent and k6 was not started)
Crowd of 20 on your app, seed 7f3a9c01 (the same --seed gives the same plan)
  Regular users  19, each walking account A's pages from the last crawl
  Hostile user   user 5 of 20 (timing only until a pool of test accounts exists), joins at 1:04, walks 1 page as a regular, then: replay signed out, replay as account B
  Timing         ramp up 0:40, steady 1:10, wind down 0:10
  Plan digest    6d1df4d8d10b
Replay this plan: snare crowd --users 20 --minutes 2 --seed 7f3a9c01
Ready. Run it with --url <address of your running app> and without --dry-run. A real run needs k6 on PATH."""


def test_one_seed_always_gives_the_same_plan_and_the_values_are_pinned():
    a, b = crowd.make_plan("7f3a9c01", 20, 2), crowd.make_plan("7f3a9c01", 20, 2)
    assert a == b and a.digest == b.digest == "6d1df4d8d10b"
    assert (a.hostile_slot, a.join_at, a.cover_steps, a.behaviours) == (5, 64, 1, ("replay-signed-out", "replay-b"))
    assert (a.ramp_s, a.hold_s, a.down_s, a.regulars, a.hold_end, a.total_s) == (40, 70, 10, 19, 110, 120)


def test_another_seed_gives_another_plan():
    other = crowd.make_plan("7f3a9c02", 20, 2)
    assert other.digest == "a3f6a39b0912" and (other.hostile_slot, other.join_at) == (8, 75)


def test_the_hostile_user_always_joins_inside_the_steady_part():
    for i in range(300):
        p = crowd.make_plan(f"{i:08x}", 2 + i % 19, 1 + i % 5)
        assert p.ramp_s <= p.join_at <= p.ramp_s + p.hold_s // 2 < p.hold_end
        assert 1 <= p.hostile_slot <= p.users and sorted(p.behaviours) == sorted(crowd.BEHAVIOURS)


def test_caps_and_seed_shape_are_checked_before_any_plan():
    assert crowd.plan_problems(20, 2, "7f3a9c01", False) == []
    assert "between 2 and 20" in crowd.plan_problems(21, 2, None, False)[0]
    assert "between 2 and 20" in crowd.plan_problems(1, 2, None, False)[0]
    assert "at most 5 users" in crowd.plan_problems(6, 2, None, True)[0]
    assert crowd.plan_problems(5, 2, None, True) == []
    assert "--minutes must be between 1 and 5" in crowd.plan_problems(10, 6, None, False)[0]
    assert "--seed must be" in crowd.plan_problems(10, 2, "XYZ", False)[0]
    assert len(crowd.new_seed()) == 8 and crowd.SEED.fullmatch(crowd.new_seed())


def test_the_dry_run_text_is_exact_and_has_no_dashes_or_pictographs():
    text = crowd.render_dry_run(crowd.make_plan("7f3a9c01", 20, 2), "")
    assert text == DRY_7F3A
    assert "\u2014" not in text and "\u2013" not in text


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = main(["crowd", *argv], env={}, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_snare_crowd_dry_run_prints_the_plan_and_the_same_seed_prints_it_again(tmp_path):
    first = run("--dir", str(tmp_path), "--users", "20", "--dry-run", "--seed", "7f3a9c01")
    again = run("--dir", str(tmp_path), "--users", "20", "--dry-run", "--seed", "7F3A9C01")
    assert first == again == (0, DRY_7F3A + "\n", "")
    code, out, _ = run("--dir", str(tmp_path), "--users", "20", "--dry-run")
    assert code == 0 and "Crowd of 20 on your app, seed " in out
    assert list(tmp_path.iterdir()) == []  # a dry run writes nothing, not even .snare


def test_refused_inputs_stop_with_exit_code_2_and_send_nothing(tmp_path):
    assert run("--dir", str(tmp_path), "--users", "40", "--dry-run")[0] == 2
    code, _, err = run("--dir", str(tmp_path), "--url", "https://example.com", "--dry-run")
    assert code == 2 and "is not on this machine" in err
    code, _, err = run("--dir", str(tmp_path), "--url", "https://example.com", "--allow-remote", "--users", "6", "--dry-run")
    assert code == 2 and "not available in staging mode yet" in err  # a remote address is refused even with the flag
