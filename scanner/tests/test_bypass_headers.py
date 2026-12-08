from snare_scanner.engines import common, e2e, k6, nuclei


def teardown_function():
    common.set_extra_headers({})


def test_without_a_bypass_only_the_test_header_is_sent():
    assert common.test_headers() == {"X-Snare-Test": "true"}


def test_a_vercel_bypass_reaches_every_engine(tmp_path):
    common.set_extra_headers({"x-vercel-protection-bypass": "s3cret", "x-vercel-set-bypass-cookie": "true"})
    cmd = nuclei.command("https://app.example.com", "/tmp/o")
    assert "x-vercel-protection-bypass: s3cret" in cmd and "X-Snare-Test: true" in cmd
    har = k6.to_har([{"method": "GET", "url": "https://app.example.com/", "headers": {}}])
    names = {h["name"] for h in har["log"]["entries"][0]["request"]["headers"]}
    assert {"x-vercel-protection-bypass", "X-Snare-Test"} <= names
    e2e.write_project(tmp_path, "https://app.example.com", {}, "openrouter", {"id": "c1", "sentence": "x", "kind": "access"}, {})
    spec = "".join(p.read_text() for p in (tmp_path / "tests").glob("*"))
    assert "x-vercel-protection-bypass" in spec


def test_headers_cannot_inject_new_lines():
    common.set_extra_headers({"x-vercel-protection-bypass": "a\r\nX-Evil: 1"})
    assert common.test_headers() == {"X-Snare-Test": "true"}


def test_an_attack_run_sends_the_targets_bypass(tmp_path):
    from snare_scanner.attack import AttackEngines, execute_attack
    from snare_scanner.runs import JobSecrets, RunJob
    seen = {}

    def nuclei_run(url, workdir):
        seen["headers"] = common.test_headers()
        return []

    engines = AttackEngines(nuclei=nuclei_run, record=lambda *a: {}, replay=lambda *a: None, pentest=lambda *a: [])
    job = RunJob(run_id="r", workspace_id="w", kind="attack", target_url="https://p.example.com", callback_url="https://x", expires_at=9999999999)
    execute_attack(job, JobSecrets(headers={"x-vercel-protection-bypass": "abc"}), tmp_path, engines)
    assert seen["headers"]["x-vercel-protection-bypass"] == "abc"
