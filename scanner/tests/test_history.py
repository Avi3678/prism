import json

from prism_scanner import history as h

SECRET = "pw-hunter22"


def line(overall, ids, regular="PASS", *, digest="d", branch="feat/x", lanes=None, at="2026-12-01T10:00:00Z"):
    return {"v": 1, "at": at, "plan": "7c1e9a04", "request_digest": digest, "branch": branch, "commit": "a1b2c3d", "overall": overall,
            "lines": [{"key": "regular_use", "state": regular}], "findings": ids, "calls": 0, "seconds": 10.0, "lanes": lanes or {}}


def test_two_rounds_converge_when_the_second_has_none_of_the_first_ids_and_regular_use_passes():
    rows = [line("HOLD", ["f-3c9e1a2"]), line("CLEAR", [])]
    assert len(h.rounds(rows)) == 2 and h.converged(rows) and h.stop_reason(rows) is None


def test_one_round_is_never_converged():
    assert not h.converged([line("CLEAR", [])])


def test_a_broken_regular_use_or_an_incomplete_round_does_not_converge():
    assert not h.converged([line("HOLD", ["f-3c9e1a2"]), line("HOLD", [], "FAIL")])
    assert not h.converged([line("HOLD", ["f-3c9e1a2"]), line("INCOMPLETE", [], "NOT CHECKED")])


def test_a_new_finding_in_the_last_round_does_not_converge():
    assert not h.converged([line("HOLD", ["f-3c9e1a2"]), line("HOLD", ["f-aaaaaaa"])])


def test_the_same_id_after_three_rounds_stops_the_loop():
    rows = [line("HOLD", ["f-3c9e1a2"])] * 3
    assert h.stop_reason(rows) == "f-3c9e1a2 still reproduces after 3 fixes: a person needs to look."
    assert not h.converged(rows)


def test_two_rounds_with_the_same_id_is_not_yet_a_stop():
    assert h.stop_reason([line("HOLD", ["f-3c9e1a2"])] * 2) is None


def test_rounds_only_count_the_same_request_and_branch():
    rows = [line("HOLD", ["f-3c9e1a2"], digest="other"), line("HOLD", ["f-3c9e1a2"], branch="main"), line("HOLD", ["f-3c9e1a2"])]
    assert len(h.rounds(rows)) == 1


def test_last_seconds_is_the_last_rounds_lane_map():
    rows = [line("HOLD", ["f-3c9e1a2"], lanes={"surface": 11.8}), line("CLEAR", [], lanes={"surface": 9.5, "crawl": 80.0})]
    assert h.last_seconds(rows) == {"surface": 9.5, "crawl": 80.0}
    assert h.last_seconds([]) == {}


def test_append_writes_one_json_line_and_read_returns_it(tmp_path):
    (tmp_path / ".prism").mkdir()
    assert h.append(tmp_path, line("HOLD", ["f-3c9e1a2"]), [])
    rows = h.read(tmp_path)
    assert len(rows) == 1 and rows[0]["findings"] == ["f-3c9e1a2"]
    assert (tmp_path / ".prism/runs/history.jsonl").read_text().count("\n") == 1


def test_history_never_holds_a_password(tmp_path):
    (tmp_path / ".prism").mkdir()
    bad = line("HOLD", [])
    bad["lines"][0]["state"] = f"leaked {SECRET}"
    assert not h.append(tmp_path, bad, [SECRET])
    assert not (tmp_path / ".prism/runs/history.jsonl").exists()


def test_at_most_500_lines_are_kept_newest_last(tmp_path):
    (tmp_path / ".prism").mkdir()
    for i in range(505):
        h.append(tmp_path, {**line("HOLD", []), "calls": i}, [])
    rows = h.read(tmp_path)
    assert len(rows) == 500 and rows[0]["calls"] == 5 and rows[-1]["calls"] == 504


def test_a_symlinked_history_or_folder_is_not_written(tmp_path):
    (tmp_path / ".prism" / "runs").mkdir(parents=True)
    target = tmp_path / "elsewhere.jsonl"
    (tmp_path / ".prism/runs/history.jsonl").symlink_to(target)
    assert not h.append(tmp_path, line("HOLD", []), []) and not target.exists()


def test_read_skips_bad_lines(tmp_path):
    (tmp_path / ".prism/runs").mkdir(parents=True)
    (tmp_path / ".prism/runs/history.jsonl").write_text(json.dumps(line("HOLD", [])) + "\nnot json\n[1]\n")
    assert len(h.read(tmp_path)) == 1


def test_the_digest_is_twelve_hex_of_the_trimmed_lowercased_request():
    assert h.digest("Check login ") == h.digest("check login") and len(h.digest("x")) == 12 and h.digest("") == h.digest("  ")


def test_entry_has_no_evidence_or_bodies_only_ids_states_and_numbers():
    e = h.entry(plan="7c1e9a04", request="check login", branch="feat/x", commit="a1b2c3d", overall="HOLD",
                lines=[{"key": "regular_use", "state": "PASS", "label": "Regular use", "reason": "body text here"}], findings=["f-3c9e1a2"], calls=2,
                seconds=119.54, lanes={"surface": 11.84}, at="2026-12-01T10:00:00Z")
    assert set(e) == {"v", "at", "plan", "request_digest", "branch", "commit", "overall", "lines", "findings", "calls", "seconds", "lanes"}
    assert e["lines"] == [{"key": "regular_use", "state": "PASS"}] and e["seconds"] == 119.5 and e["lanes"] == {"surface": 11.8}
    assert "check login" not in json.dumps(e)
