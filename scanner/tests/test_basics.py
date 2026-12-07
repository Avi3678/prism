from prism_scanner.basics import overall_status


def test_overall_status():
    ok, nr, bad = {"status": "ok"}, {"status": "not_run"}, {"status": "failed"}
    assert overall_status({"a": ok, "b": ok}) == "done"
    assert overall_status({"a": ok, "b": nr}) == "partial"
    assert overall_status({"a": bad, "b": nr}) == "failed"
