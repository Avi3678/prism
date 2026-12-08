import io
import re

from sample_server import ANA, SAMPLE_ENV, sample_app

from snare_scanner.local import main, run_local

SCOPE = """
[caps]
rate_per_second = 20

[abuse]
attempts = 15
routes = [{ method = "POST", path = "/api/chat", body = '{"message": "What is due?"}' }]
"""


def run(repo, url, env=SAMPLE_ENV, **options):
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, url, env=env, out=out, err=err, lanes="abuse", **options)
    return code, out.getvalue(), err.getvalue()


def test_the_sample_with_no_limits_is_a_hold_with_two_observed_findings_and_no_browser(tmp_path, monkeypatch):
    (tmp_path / "snare.scope.toml").write_text(SCOPE)
    with sample_app(monkeypatch) as url:
        code, out, err = run(tmp_path, url)
    assert code == 1 and re.search(r"Attackers blocked\s+FAIL\s+No limit on POST /api/chat \(observed, snare rerun f-[0-9a-f]{7}\)\. And 1 more finding\.", out)
    assert "FAIL        lane abuse (Snare's own requests, no model)" in out
    assert "      PASS: account enumeration: " in out and "      FAIL: sign-in limit: 15 wrong sign-ins were all answered" in out
    assert "2 observed findings: Snare sent the requests itself and saw the answers." in out and out.rstrip().endswith("Exit code 1.")
    assert "Running the abuse lane (Snare's own requests, no model)" in err
    assert ANA["password"] not in out + err and (tmp_path / ".snare" / "runs" / "latest.json").exists()


def test_with_limits_on_the_lane_passes_but_alone_the_verdict_stays_incomplete(tmp_path, monkeypatch):
    (tmp_path / "snare.scope.toml").write_text(SCOPE)
    with sample_app(monkeypatch, LIMIT="1") as url:
        code, out, _ = run(tmp_path, url)
    assert code == 3 and "PASS        lane abuse (Snare's own requests, no model)" in out
    assert "      PASS: POST /api/chat: refused after 10 requests as account A (answered 429 with Retry-After)." in out
    assert re.search(r"Attackers blocked\s+NOT CHECKED\s+The abuse lane finished, but no access check ran", out)
    assert "Only scanners ran" not in out and "No findings from the abuse lane. It checks sign-in and route limits only" in out


def test_a_fixed_limit_is_shown_by_rerunning_the_one_finding(tmp_path, monkeypatch):
    (tmp_path / "snare.scope.toml").write_text(SCOPE)
    with sample_app(monkeypatch) as url:
        _, out, _ = run(tmp_path, url)
        fid = re.search(r"Finding \(high, observed\): Sign-in has no limit on wrong attempts[\s\S]*?Id: (f-[0-9a-f]{7})", out).group(1)
    with sample_app(monkeypatch, LIMIT="1") as url:
        out, err = io.StringIO(), io.StringIO()
        code = main(["rerun", fid, "--dir", str(tmp_path), "--url", url], env=SAMPLE_ENV, out=out, err=err)
    assert code == 0 and out.getvalue() == f"{fid} no longer reproduces on {url}. Exit code 0.\n"


def test_the_abuse_lane_needs_only_account_a_and_says_so(tmp_path, monkeypatch):
    with sample_app(monkeypatch) as url:
        code, _, err = run(tmp_path, url, env={})
        assert code == 2 and "Set SNARE_A_USERNAME and SNARE_A_PASSWORD for test account A." in err
        assert "SNARE_B_" not in err and "Choose a model" not in err and "browser" not in err


def test_the_dry_run_sends_nothing_and_says_how_many_requests_at_most(tmp_path):
    (tmp_path / "snare.scope.toml").write_text(SCOPE)
    sent = []
    code, out, _ = run(tmp_path, "http://127.0.0.1:9", dry_run=True, reach=lambda u, h: sent.append(u))
    assert code == 0 and sent == [] and "lane abuse" in out
    assert "sends up to 15 wrong sign-ins with made-up addresses, then up to 15 requests to each of POST /api/chat as account A" in out
    assert "at most 20 a second; each check stops at the first refusal" in out


def test_off_this_machine_the_lane_needs_allow_remote_and_consent_in_the_scope_file(tmp_path):
    sent = []
    code, _, err = run(tmp_path, "https://staging.example.com", reach=lambda u, h: sent.append(u))
    assert code == 2 and "is not on this machine" in err and sent == []
    code, _, err = run(tmp_path, "https://staging.example.com", allow_remote=True, reach=lambda u, h: sent.append(u))
    assert code == 2 and "not available in staging mode yet" in err and sent == []  # a remote address is refused even with the flag


def test_ctrl_c_stops_the_lane_at_once_with_exit_130_and_no_report(tmp_path):
    import httpx

    def handler(request):
        if request.method == "POST" and b"snare-wrong" in request.content:
            raise KeyboardInterrupt  # the person pressed Ctrl+C during the wrong sign-ins
        if request.method == "GET":
            return httpx.Response(200, text='<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"></form>')
        return httpx.Response(302, headers={"Set-Cookie": "session=abcdefghijkl; Path=/", "Location": "/"})

    out, err = io.StringIO(), io.StringIO()
    code = main(["attack", "--dir", str(tmp_path), "--url", "http://127.0.0.1:9", "--lanes", "abuse"], env=SAMPLE_ENV, out=out, err=err,
                reach=lambda u, h: None, tools={"client_factory": lambda: httpx.Client(transport=httpx.MockTransport(handler))})
    assert code == 130 and out.getvalue() == "" and "Stopped." in err.getvalue()
    assert not (tmp_path / ".snare" / "runs" / "latest.json").exists()
