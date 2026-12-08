"""snare lock (early): proofs become ordinary e2e test files. What the files hold, what is never written, and what is never overwritten."""
import io
import json
import os
import re
from pathlib import Path

import pytest
from exploit_fixtures import INVOICE, data

from snare_scanner import lock, lock_cli

WRITE = {"kind": "write", "as": "signed_out", "method": "POST", "path": "/api/posts", "json": {"title": "{marker}"},
         "read_back": {"as": "admin", "path": "/api/posts"}}
FAKE_PASSWORDS = ("fixture-pass-ana", "fixture-pass-ben", "fixture-pass-root")  # made up; appear only in the fixture app and these checks


def invoice_exploit(repo: Path, **changes):
    d = data(INVOICE, **changes)
    (repo / "exploits").mkdir(exist_ok=True)
    (repo / "exploits" / f"{d['name']}.json").write_text(json.dumps(d))
    return d["name"]


def write_proof(repo: Path, name="visitor-can-publish", candidate=WRITE):
    folder = repo / ".snare" / "proofs"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_text(json.dumps({"snare_write_proof": 1, "name": name, "title": "t", "suspect": None, "candidate": candidate,
                                                      "proof": {"saved_at": "2026-12-03", "summary": "x"}}))
    return name


def run(repo, *argv):
    class Args:
        pass

    a = Args()
    a.name, a.list, a.json, a.dir, a.url = [x for x in argv if not x.startswith("--")], "--list" in argv, "--json" in argv, str(repo), None
    out = io.StringIO()
    code = lock_cli.run(a, repo, out, io.StringIO())
    return code, out.getvalue()


def test_a_read_and_a_write_become_two_lock_files_plus_support_and_config(tmp_path):
    invoice_exploit(tmp_path)
    write_proof(tmp_path)
    report = lock.compile_all(tmp_path)
    assert sorted(report.written) == ["security-tests/e2e.config.ts", "security-tests/invoice-read-by-another-account.e2e.ts", "security-tests/support/snare-lock.ts",
                                      "security-tests/tsconfig.json", "security-tests/visitor-can-publish.e2e.ts"]
    assert not (tmp_path / "e2e.config.ts").exists()  # the config lives in security-tests/, never at the root
    text = (tmp_path / "security-tests" / "invoice-read-by-another-account.e2e.ts").read_text()
    assert text.startswith("// snare-lock v1 source=exploits/invoice-read-by-another-account.json sha256=")
    assert "lock.read(" in text and '"link": "/invoices/{invoice}"' in text and '"list": "/invoices"' in text
    assert "4821" not in text  # the record is looked up from A's list page at run time, never a fixed id
    w = (tmp_path / "security-tests" / "visitor-can-publish.e2e.ts").read_text()
    assert "lock.write(" in w and '"{marker}"' in w and '"weaker": "signed_out"' in w and '"authorised": "admin"' in w


def test_every_generated_file_is_made_of_plain_checks_with_no_model_and_no_secret(tmp_path):
    invoice_exploit(tmp_path)
    write_proof(tmp_path)
    lock.compile_all(tmp_path)
    for p in list((tmp_path / "security-tests").rglob("*.ts")):
        body = p.read_text()
        assert not any(s in body for s in FAKE_PASSWORDS), p
        assert not re.search(r"\bagent\b\s*[.:]|agent\.(act|assert|extract)|from 'ai'|openrouter|anthropic|process\.env\.(?:ANTHROPIC|OPENROUTER|OPENAI)", body, re.I), p
        assert not re.search(r"password\s*[:=]\s*['\"][^'\"]{4,}['\"]", body), p  # a literal password; the config reads the environment
        assert "document.cookie" not in body and not re.search(r"cookie\s*[:=]\s*['\"][^'\"]+=", body), p


def test_the_config_keeps_the_telemetry_promise_and_the_loopback_rule(tmp_path):
    invoice_exploit(tmp_path)
    lock.compile_all(tmp_path)
    config = (tmp_path / "security-tests" / "e2e.config.ts").read_text()
    assert "process.env.E2E_TELEMETRY_DISABLED ??= '1'" in config and "process.env.DO_NOT_TRACK ??= '1'" in config
    assert config.index("E2E_TELEMETRY_DISABLED") < config.index("defineConfig({")
    assert "SNARE_LOCK_ALLOW_REMOTE" in config and "KEYS" in config
    assert "SNARE_LOCK_ALLOW_REMOTE" not in config.split("const KEYS")[1].split("]);")[0]  # a file can never set the remote switch
    assert "tests: ['*.e2e.ts']" in config and "new URL('../'" in config


def test_the_support_file_refuses_a_remote_address_and_a_path_that_leaves_the_app():
    support = lock.support_text()
    assert "SNARE_LOCK_ALLOW_REMOTE !== 'yes'" in support and "startsWith('//')" in support and "redirect: 'manual'" in support
    assert "SNARE_REQUEST_WRITES" in support and "snare-marker-" in support and "randomBytes(4)" in support  # fresh markers each run


def test_a_lock_checks_the_attack_and_the_control(tmp_path):
    support = lock.support_text()
    for need in ("BLOCK FAILED", "CONTROL FAILED", "NOT CHECKED", "after the attack"):
        assert need in support


def test_the_file_is_kept_when_the_person_edited_it_and_refreshed_when_they_did_not(tmp_path):
    invoice_exploit(tmp_path)
    lock.compile_all(tmp_path)
    path = tmp_path / "security-tests" / "invoice-read-by-another-account.e2e.ts"
    again = lock.compile_all(tmp_path)
    assert "security-tests/invoice-read-by-another-account.e2e.ts" in again.unchanged and not again.written
    original = path.read_text()
    path.write_text(original + "\n// my note\n")
    kept = lock.compile_all(tmp_path)
    assert kept.edited == ["security-tests/invoice-read-by-another-account.e2e.ts"]
    assert path.read_text().endswith("// my note\n")
    code, text = run(tmp_path)
    assert code == 1 and "you edited it" in text
    # a file with no header at all is never overwritten either
    path.write_text("test('mine', () => {});\n")
    assert lock.compile_all(tmp_path).edited == ["security-tests/invoice-read-by-another-account.e2e.ts"]
    assert path.read_text() == "test('mine', () => {});\n"


def test_a_changed_proof_updates_a_lock_nobody_edited(tmp_path):
    name = invoice_exploit(tmp_path)
    lock.compile_all(tmp_path)
    invoice_exploit(tmp_path, steps=[*INVOICE["steps"][:2]], works_if={"kind": "owner-values", "control": "own", "min": 2})
    report = lock.compile_all(tmp_path)
    assert report.updated == [f"security-tests/{name}.e2e.ts"]
    assert '"min": 2' in (tmp_path / "security-tests" / f"{name}.e2e.ts").read_text()


def test_an_existing_root_e2e_config_is_never_touched_and_the_locks_use_their_own(tmp_path):
    invoice_exploit(tmp_path)
    (tmp_path / "e2e.config.ts").write_text("export default {};\n")
    report = lock.compile_all(tmp_path)
    assert (tmp_path / "e2e.config.ts").read_text() == "export default {};\n"
    assert "security-tests/e2e.config.ts" in report.written


def test_the_lock_folder_has_its_own_tsconfig_with_no_extends_no_baseurl_no_paths(tmp_path):
    """Review finding: e2e resolves bare names through the nearest tsconfig's paths/baseUrl before node_modules, so a root tsconfig with
    baseUrl "." let a new root file named like '@e2e-dev/web' replace the framework. The locks get a tsconfig of their own to stop that."""
    invoice_exploit(tmp_path)
    (tmp_path / "tsconfig.json").write_text('{"compilerOptions":{"baseUrl":"."}}')
    lock.compile_all(tmp_path)
    cfg = json.loads((tmp_path / "security-tests" / "tsconfig.json").read_text())
    assert "extends" not in cfg and not {"baseUrl", "paths"} & set(cfg.get("compilerOptions", {}))
    assert (tmp_path / "tsconfig.json").read_text() == '{"compilerOptions":{"baseUrl":"."}}'


def test_a_tsconfig_in_the_lock_folder_that_maps_names_is_put_back(tmp_path):
    invoice_exploit(tmp_path)
    lock.compile_all(tmp_path)
    path = tmp_path / "security-tests" / "tsconfig.json"
    good = path.read_text()
    path.write_text('{"extends":"../tsconfig.json","compilerOptions":{"baseUrl":"..","paths":{"e2e":["x"]}}}')
    report = lock.compile_all(tmp_path)
    assert path.read_text() == good and "security-tests/tsconfig.json" in report.updated


def test_one_lock_by_name_and_an_unknown_name_is_said(tmp_path):
    invoice_exploit(tmp_path)
    write_proof(tmp_path)
    report = lock.compile_all(tmp_path, ["visitor-can-publish"])
    assert "security-tests/visitor-can-publish.e2e.ts" in report.written and "security-tests/invoice-read-by-another-account.e2e.ts" not in report.written
    missing = lock.compile_all(tmp_path, ["nope"])
    assert missing.problems and "No proof is named nope" in missing.problems[0]


def test_a_proof_that_cannot_be_locked_says_why_and_writes_nothing_for_it(tmp_path):
    bad = data(INVOICE, name="no-list-page", vars={"invoice": {"pinned": "4821"}})
    (tmp_path / "exploits").mkdir()
    (tmp_path / "exploits" / "no-list-page.json").write_text(json.dumps(bad))
    sql = {"snare_exploit": 1, "name": "sql-orders", "title": "sql", "class": "sql-error", "found_by": "inject", "vars": {},
           "steps": [{"id": "own", "as": "signed-out", "method": "GET", "path": "/orders?id=7", "role": "control"},
                     {"id": "other", "as": "signed-out", "method": "GET", "path": "/orders?id=7{quote}", "role": "attack"}],
           "works_if": {"kind": "sql-error"}}
    (tmp_path / "exploits" / "sql-orders.json").write_text(json.dumps(sql))
    report = lock.compile_all(tmp_path)
    assert {n for n, _ in report.skipped} == {"exploits/no-list-page.json", "exploits/sql-orders.json"}
    reasons = dict(report.skipped)
    assert "not made into a test file yet" in reasons["exploits/sql-orders.json"]
    assert not (tmp_path / "security-tests").exists()
    assert run(tmp_path)[0] == 1


def test_a_refused_write_proof_is_not_locked(tmp_path):
    write_proof(tmp_path, candidate={**WRITE, "as": "admin", "read_back": {"as": "A", "path": "/api/posts"}})  # admin is not weaker than A
    report = lock.compile_all(tmp_path)
    assert report.skipped and "refused" in report.skipped[0][1]


def test_list_shows_each_state_and_writes_nothing(tmp_path):
    invoice_exploit(tmp_path)
    write_proof(tmp_path)
    assert {r["status"] for r in lock.list_locks(tmp_path)} == {"missing"}
    code, text = run(tmp_path, "--list")
    assert code == 0 and "missing" in text and not (tmp_path / "security-tests").exists()
    lock.compile_all(tmp_path)
    assert {r["status"] for r in lock.list_locks(tmp_path)} == {"current"}
    p = tmp_path / "security-tests" / "visitor-can-publish.e2e.ts"
    p.write_text(p.read_text() + "// x\n")
    (tmp_path / "security-tests" / "old.e2e.ts").write_text(lock.wrap("test('x', () => {});\n", None))
    rows = {r["lock"]: r["status"] for r in lock.list_locks(tmp_path)}
    assert rows["security-tests/visitor-can-publish.e2e.ts"] == "edited by you" and rows["security-tests/old.e2e.ts"] == "no proof file for it"


def test_a_read_and_a_write_with_one_name_get_two_files(tmp_path):
    invoice_exploit(tmp_path)
    write_proof(tmp_path, name="invoice-read-by-another-account")
    names = sorted(s.file for s in lock.sources(tmp_path)[0])
    assert names == ["invoice-read-by-another-account", "invoice-read-by-another-account-write"]


def test_nothing_is_written_through_a_link(tmp_path):
    invoice_exploit(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(elsewhere, tmp_path / "security-tests")
    report = lock.compile_all(tmp_path)
    assert report.problems and not list(elsewhere.iterdir())


def test_no_proofs_is_said_plainly(tmp_path):
    code, text = run(tmp_path)
    assert code == 0 and "No proofs yet" in text


def test_the_json_answer_has_the_lists_a_tool_needs(tmp_path):
    invoice_exploit(tmp_path)
    code, text = run(tmp_path, "--json")
    out = json.loads(text)
    assert code == 0 and out["written"] and set(out) == {"written", "updated", "unchanged", "edited", "skipped", "problems", "notes"}


# -- a proven race becomes a lock -------------------------------------------------------------------------------------------------------

RACE_RULE = {"name": "coupon-once", "as": "A", "concurrency": 10, "request": {"method": "POST", "path": "/api/coupons/redeem", "json": {"code": "SAVE10"}},
             "expect": {"max_success": 1}, "read_back": {"method": "GET", "path": "/api/me/credits", "json_path": "$.credits", "max_increase": 10, "as": "A"}}


def race_proof(repo: Path, rule=RACE_RULE, name="coupon-once"):
    folder = repo / ".snare" / "race-proofs"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_text(json.dumps({"snare_race_proof": 1, "name": name, "rule": rule, "proof": {"saved_at": "2026-12-04", "summary": "x"}}))
    return name


def test_a_proven_race_becomes_a_lock_that_fires_the_same_burst(tmp_path):
    race_proof(tmp_path)
    report = lock.compile_all(tmp_path)
    assert "security-tests/coupon-once.e2e.ts" in report.written
    text = (tmp_path / "security-tests" / "coupon-once.e2e.ts").read_text()
    assert text.startswith("// snare-lock v1 source=.snare/race-proofs/coupon-once.json sha256=") and "lock.race(" in text
    assert '"concurrency": 10' in text and '"maxSuccess": 1' in text and '"/api/coupons/redeem"' in text and '"jsonPath": "$.credits"' in text
    support = lock.support_text()
    assert "async function race(" in support and "export const lock = { read, write, race }" in support
    assert "SNARE_REQUEST_WRITES" in support and "spec.concurrency > 20" in support
    for need in ("BLOCK FAILED", "CONTROL FAILED", "NOT CHECKED"):
        assert need in support


def test_the_race_lock_holds_no_secret_and_no_model(tmp_path):
    race_proof(tmp_path)
    lock.compile_all(tmp_path)
    body = (tmp_path / "security-tests" / "coupon-once.e2e.ts").read_text()
    assert not any(s in body for s in FAKE_PASSWORDS) and not re.search(r"password\s*[:=]\s*['\"][^'\"]{4,}['\"]", body)
    assert not re.search(r"\bagent\b\s*[.:]|openrouter|anthropic", body, re.I)


def test_a_race_proof_whose_rule_is_now_refused_is_skipped_with_the_reason(tmp_path):
    race_proof(tmp_path, {**RACE_RULE, "concurrency": 21})
    report = lock.compile_all(tmp_path)
    assert not report.written and report.skipped and "at most 20" in report.skipped[0][1]
    rows = lock.list_locks(tmp_path)
    assert rows[0]["kind"] == "race" and rows[0]["status"] == "cannot be made"


def test_a_race_and_a_write_of_the_same_name_do_not_share_a_file(tmp_path):
    write_proof(tmp_path, name="coupon-once")
    race_proof(tmp_path)
    report = lock.compile_all(tmp_path)
    assert sorted(f for f in report.written if f.endswith(".e2e.ts")) == ["security-tests/coupon-once-race.e2e.ts", "security-tests/coupon-once.e2e.ts"]
