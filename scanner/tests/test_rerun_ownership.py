"""snare rerun on a finding Snare proved: it may say fixed only when it can show again that the record is account A's AND the others were
really refused. Anything else is NOT CHECKED (exit 3), never "no longer reproduces"."""
import io

import pytest
from crowd_fakes import Sample
from test_replay_access import save_pages
from test_rerun import SAMPLE_ENV, api_finding, pentest_finding

from snare_scanner import local_cache
from snare_scanner.lanes import runlog
from snare_scanner.lanes.shape import LaneFinding, finding_id
from snare_scanner.local import main


def exploit_finding(record="4821"):
    """An AI attacker finding Snare proved from its captured request: rerun sends that request again."""
    fp = "c" * 32
    candidate = {"class": "access-read", "method": "GET", "path": f"/api/invoices/{record}", "as": "B", "replay_with": "exploit"}
    return LaneFinding(finding_id("pentest", fp), "pentest", "attackers_blocked", "critical", "Account B reads account A's record",
                       f"GET /api/invoices/{record}", "", "observed", "", fp, candidate=candidate)


def about(record):
    f = pentest_finding()
    return LaneFinding(f.id, f.lane, f.line, f.severity, f.title, f"GET /api/invoices/{record}", "", "observed", "", f.fingerprint)


MAKERS = [pentest_finding, api_finding, exploit_finding]


def again(tmp_path, monkeypatch, finding, *, then=None, saved=True, env=None, other_address=False, before=None):
    """The finding was proved on the sample at one address; the rerun reaches the app as `then` describes it."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    local_cache.prepare(repo)
    with Sample(env={}, monkeypatch=monkeypatch) as first:
        assert runlog.save(repo, first.url, [finding], [])
        if saved:
            save_pages(repo, first.url)
        port = first.server.server_address[1]
    sample = Sample(env=then or {}, monkeypatch=monkeypatch)
    if before:
        before(sample.mod)
    if not other_address:
        make = sample.mod.make_server
        sample.mod.make_server = lambda _port: make(port)
    with sample as app:
        out, err = io.StringIO(), io.StringIO()
        url = ["--url", app.url] if other_address else []
        code = main(["rerun", finding.id, "--dir", str(repo), *url], env=env or SAMPLE_ENV, out=out, err=err)
    return code, out.getvalue() + err.getvalue()


def not_checked(code, said):
    assert code == 3 and "could not be checked again" in said and "no longer reproduces" not in said, said


@pytest.mark.parametrize("make", MAKERS)
def test_a_real_proven_leak_still_reproduces_and_its_fix_reads_as_fixed(tmp_path, monkeypatch, make):
    code, said = again(tmp_path / "open", monkeypatch, make())
    assert code == 1 and "still reproduces" in said, said
    code, said = again(tmp_path / "fixed", monkeypatch, make(), then={"FIXED": "1"})
    assert code == 0 and "no longer reproduces" in said, said


@pytest.mark.parametrize("make", MAKERS)
def test_the_fix_still_reads_as_fixed_at_another_address_of_the_same_app(tmp_path, monkeypatch, make):
    code, said = again(tmp_path, monkeypatch, make(), then={"FIXED": "1"}, other_address=True)
    assert code == 0 and "no longer reproduces" in said, said


@pytest.mark.parametrize("make", MAKERS)
@pytest.mark.parametrize("fixed", ["0", "1"])
def test_with_no_saved_pages_nothing_is_called_fixed_or_leaking(tmp_path, monkeypatch, make, fixed):
    code, said = again(tmp_path, monkeypatch, make(), then={"FIXED": fixed}, saved=False)
    not_checked(code, said)
    assert "could not show this record belongs to account A" in said


@pytest.mark.parametrize("make", MAKERS)
@pytest.mark.parametrize("fixed", ["0", "1"])
def test_a_record_that_is_gone_is_not_checked_and_no_other_record_stands_in(tmp_path, monkeypatch, make, fixed):
    def reseed(mod):  # account A's invoice has a new number now
        old = mod.INVOICES.pop(4821)
        mod.INVOICES[9001] = {**old, "id": 9001}

    code, said = again(tmp_path, monkeypatch, make(), then={"FIXED": fixed}, before=reseed)
    not_checked(code, said)


@pytest.mark.parametrize("make", [lambda: about(7310), lambda: exploit_finding("7310")])
@pytest.mark.parametrize("fixed", ["0", "1"])
def test_an_older_false_proof_about_account_b_s_own_record_is_neither_leaking_nor_fixed(tmp_path, monkeypatch, make, fixed):
    code, said = again(tmp_path, monkeypatch, make(), then={"FIXED": fixed})
    not_checked(code, said)
    assert "still reproduces" not in said


@pytest.mark.parametrize("make", MAKERS)
def test_a_fix_that_locks_out_the_owner_or_a_failed_sign_in_is_not_checked(tmp_path, monkeypatch, make):
    not_checked(*again(tmp_path / "over", monkeypatch, make(), then={"OVERBLOCK": "1"}))
    wrong = {**SAMPLE_ENV, "SNARE_B_PASSWORD": "not-bens-password"}
    code, said = again(tmp_path / "signin", monkeypatch, make(), then={"FIXED": "1"}, env=wrong)
    not_checked(code, said)
    assert "not-bens-password" not in said


@pytest.mark.parametrize("make", MAKERS)
def test_a_rate_limit_or_server_error_on_the_attack_is_not_a_fix(tmp_path, monkeypatch, make):
    for status in (429, 500):
        def refuse_b(mod, status=status):
            real = mod.Handler.do_GET

            def do_get(self):
                if self.path.startswith("/api/invoices/") and self.user() != "ana":
                    return self.send(status, "{}", "application/json")
                return real(self)

            mod.Handler.do_GET = do_get

        not_checked(*again(tmp_path / str(status), monkeypatch, make(), before=refuse_b))
