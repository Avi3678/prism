import subprocess
from pathlib import Path

from prism_scanner.engines import nuclei
from prism_scanner.engines.common import mask_value

FIX = (Path(__file__).parent / "fixtures" / "nuclei.jsonl").read_text()


def test_the_command_is_rate_limited_marked_and_skips_info():
    cmd = nuclei.command("https://app.example.com", "/tmp/out.jsonl")
    assert cmd[0] == "nuclei" and "-u" in cmd and "https://app.example.com" in cmd
    for flag in ["-jsonl", "-silent", "-disable-update-check"]:
        assert flag in cmd
    assert cmd[cmd.index("-severity") + 1] == "low,medium,high,critical"
    assert cmd[cmd.index("-rl") + 1] == "20"
    assert cmd[cmd.index("-H") + 1] == "X-Prism-Test: true"


def test_matches_become_live_findings_with_masked_proof():
    fs = nuclei.parse(FIX)
    assert [f.severity for f in fs] == ["medium", "critical"]
    env = fs[1]
    assert env.lane == "security" and not env.proven and env.proof_level is None and env.proofs[0].kind == "live_request"
    assert "https://app.example.com/.env" in env.proofs[0].summary
    blob = env.model_dump_json() + fs[0].model_dump_json()
    assert "sk_live_51Habcdefghijklmnop" not in blob and "ghp_abcdefghijklmnop" not in blob


def test_mask_value():
    assert mask_value("sk_live_51Habcdef") == "sk_l****"
    assert mask_value("abc") == "****"


def test_a_nuclei_failure_is_reported_plainly(tmp_path):
    def boom(cmd, **kw):
        raise subprocess.CalledProcessError(2, cmd)

    try:
        nuclei.run("https://app.example.com", tmp_path, run_cmd=boom)
        raise AssertionError("must raise")
    except RuntimeError as e:
        assert str(e) == "The known-issue scan did not finish."
