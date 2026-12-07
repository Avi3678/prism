import json

from crowd_fakes import point, stamp, steady_points, write_points
from prism_scanner.engines import k6_points
from prism_scanner.engines.k6_points import Window

T0 = 1_800_000_000.0


def test_k6_times_with_nanoseconds_and_offsets_are_read():
    assert abs(k6_points.parse_time(stamp(T0 + 1.25)) - (T0 + 1.25)) < 1e-5
    assert k6_points.parse_time("2027-01-15T09:00:00.5+01:00") == k6_points.parse_time("2027-01-15T08:00:00.5Z")
    assert k6_points.parse_time("not a time") is None and k6_points.parse_time(None) is None


def test_p95_is_the_nearest_rank():
    assert k6_points.p95([]) == 0
    assert k6_points.p95(list(range(1, 101))) == 95
    assert k6_points.p95([10.0, 20.0]) == 20


def test_points_split_before_and_during_the_hostile_window_and_only_regular_samples_count(tmp_path):
    rows = steady_points(T0, 60, 4, slow_from=T0 + 30)  # 500 ms before second 30, 900 ms from it
    rows += [point("http_req_duration", T0 + 10, 99999, actor="other"), point("http_req_duration", T0 + 10, 88888)]
    rows += [point("http_req_failed", T0 + 40, 1, actor="regular", slot="2")]
    write_points(tmp_path / "p.json.gz", rows)
    s = k6_points.summarize(tmp_path / "p.json.gz", Window(T0 + 30, T0 + 50), 10_000_000)
    assert (s.before.requests, s.during.requests, s.all.requests) == (120, 80, 240)
    assert (s.before.p95_ms, s.during.p95_ms) == (500, 900)
    assert s.during.failed == 1 and s.before.failed == 0 and s.all.error_rate == round(1 / 240, 4)
    assert s.users["1"] == {"done": 1, "failed": 0, "journey_ms": [500.0]} and len(s.users) == 4 and not s.truncated


def test_bad_lines_a_cut_off_last_line_and_metric_lines_are_skipped(tmp_path):
    rows = [point("http_req_duration", T0, 100, actor="regular", slot="1")]
    write_points(tmp_path / "p.json", rows, extra_lines=("not json\n", json.dumps({"type": "Point", "data": "x"}) + "\n", '{"type": "Point", "metric": "http_req_d'))
    s = k6_points.summarize(tmp_path / "p.json", None, 10_000_000)
    assert s.all.requests == 1 and s.before.requests == 0 and not s.truncated


def test_the_byte_limit_stops_reading_and_says_so(tmp_path):
    write_points(tmp_path / "p.json.gz", steady_points(T0, 30, 4))
    s = k6_points.summarize(tmp_path / "p.json.gz", None, 2_000)
    assert s.truncated and s.all.requests < 240
    assert k6_points.summarize(tmp_path / "missing.json.gz", None, 1000).truncated
