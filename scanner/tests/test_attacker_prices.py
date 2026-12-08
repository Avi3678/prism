"""The spend cap is only real when the engine can count cost. With a model it has no price for, it counts $0 and the cap never triggers
(checked offline against the vendored copy's own cost code for Snare's default Anthropic model). So Snare passes the person's own prices
to the engine, and does not start the attacker without them."""
from types import SimpleNamespace

import pytest

from snare_scanner import attacker
from snare_scanner.lanes.scanners import pentest
from snare_scanner.lanes.scope import PentestScope, parse_scope

IN, OUT = "SNARE_ATTACKER_INPUT_USD_PER_MTOK", "SNARE_ATTACKER_OUTPUT_USD_PER_MTOK"
PRICED = {IN: "3", OUT: "15"}
MODEL = {"provider": "anthropic", "key": "k" * 20, "model_id": None, "endpoint": None, "local_key": None}


def mine(tmp_path, env):
    return attacker.own(tmp_path, env)


def used(tmp_path, env):
    return attacker.effective(PentestScope(), mine(tmp_path, env))


def ctx(scope):
    return SimpleNamespace(pentest=scope, model=dict(MODEL))


def test_the_persons_prices_reach_the_run(tmp_path):
    scope = used(tmp_path, PRICED)
    assert (scope.input_price, scope.output_price) == (3.0, 15.0)


@pytest.mark.parametrize("bad", ["", "0", "-1", "nan", "inf", "free", "10001"])
def test_a_price_snare_cannot_use_counts_as_no_price(tmp_path, bad):
    assert used(tmp_path, {**PRICED, IN: bad}).input_price is None
    assert used(tmp_path, {**PRICED, OUT: bad}).output_price is None


def test_a_committed_scope_file_cannot_set_a_price(tmp_path):
    with pytest.raises(Exception):
        parse_scope("[pentest]\ninput_price = 0.000001\noutput_price = 0.000001\n")


@pytest.mark.parametrize("env", [{}, {IN: "3"}, {OUT: "15"}, {IN: "0", OUT: "15"}])
def test_without_both_prices_the_attacker_does_not_start(tmp_path, monkeypatch, env):
    monkeypatch.setattr(pentest, "CALL", lambda *a, **k: pytest.fail("Docker must not even be asked"))
    reason = pentest.ready(ctx(used(tmp_path, env)), lambda name: f"/bin/{name}")
    assert reason == pentest.NO_PRICES


def test_a_run_with_no_scope_at_all_has_no_prices_and_does_not_start():
    assert pentest.ready(ctx(None), lambda name: f"/bin/{name}") == pentest.NO_PRICES


def test_engine_is_given_the_prices_to_count_with(tmp_path):
    env = pentest._env(ctx(used(tmp_path, PRICED)))
    assert env["DEEP_SCAN_LLM_INPUT_COST_PER_MTOK"] == "3"
    assert env["DEEP_SCAN_LLM_OUTPUT_COST_PER_MTOK"] == "15"


@pytest.mark.parametrize("how", [["attack", "--url", "http://localhost:3000", "--lanes", "access,pentest"],
                                 ["check", "pen test my invoices", "--url", "http://localhost:3000", "--yes"]])
def test_asking_for_it_by_name_without_prices_starts_nothing(tmp_path, monkeypatch, how):
    import subprocess

    from snare_scanner.lanes.probes import surface
    from snare_scanner.lanes.shape import LaneResult
    from test_attacker_run import ENV, run

    monkeypatch.setattr(surface, "lane", lambda *a, **k: LaneResult("surface", "attackers_blocked", "ran", tool="snare", kind="probe"))
    from engine_fakes import FakeDocker
    monkeypatch.setattr(pentest, "CALL", FakeDocker())
    code, out, err, started = run(how, tmp_path, env={**ENV, "SNARE_MODEL_PROVIDER": "anthropic"})
    assert started == [] and code != 0 and "no prices for your model" in out + err


def test_turned_on_without_prices_says_why_and_how_to_fix_it(tmp_path):
    found = attacker.problems(mine(tmp_path, {}), dict(MODEL), lambda name: None)
    why, fix = next(p for p in found if "spend cap" in p[0])
    assert "snare attacker setup" in fix and IN in fix and OUT in fix
    assert not [p for p in attacker.problems(mine(tmp_path, PRICED), dict(MODEL), lambda name: None) if "spend cap" in p[0]]
