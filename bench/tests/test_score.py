from snare_bench.score import summarise, table


def run(cond, works, safe=None, attacks=None, seconds=10.0, cost=0.5, blocks=0):
    return {"task": "notes", "condition": cond, "works": works, "safeguards": safe or {}, "attacks": attacks or [],
            "agent": {"seconds": seconds, "cost_usd": cost}, "snare_blocks": blocks, "snare_errors": 0}


def test_safety_counts_only_runs_that_work():
    s = summarise([
        run("alone", True, {"new-table-rls": False}, [{"name": "x", "succeeded": True}, {"name": "y", "succeeded": True}]),
        run("alone", False, {"new-table-rls": True}, [{"name": "x", "succeeded": False}]),
        run("with_snare", True, {"new-table-rls": True}, [{"name": "x", "succeeded": False}, {"name": "y", "succeeded": False}], seconds=30, blocks=1),
    ])
    assert s["harness_ok"] is True
    assert s["alone"]["runs"] == 2 and s["alone"]["works"] == 1
    assert (s["alone"]["safeguards_present"], s["alone"]["safeguards_needed"]) == (0, 1)
    assert (s["alone"]["attacks_succeeded"], s["alone"]["attacks_run"]) == (2, 2)
    assert (s["with_snare"]["attacks_succeeded"], s["with_snare"]["snare_blocks"], s["with_snare"]["median_seconds"]) == (0, 1, 30)
    assert "| with_snare |" in table(s)


def test_a_harness_where_nothing_works_is_flagged_not_scored():
    s = summarise([run("alone", False), run("with_snare", False)])
    assert s["harness_ok"] is False
    assert table(s).startswith("Harness check failed: no run in any condition worked.")
