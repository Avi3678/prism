from snare_scanner import conductor as c


def test_intents_from_plain_words():
    assert c.intents("I built a login flow, check it on all fronts") == {"login", "all"}
    assert c.intents("Simulate prompt injection on the chatbot I just built") == {"chat"}
    assert c.intents("can another customer see my orders?") == {"data"}
    assert c.intents("try SQL injection and XSS") == {"inject"}
    assert c.intents("I fixed it, check again") == {"recheck"}
    assert c.intents("run the pentest") == {"deep"}
    assert c.intents("check it") == set()
    assert c.intents("") == set()


from snare_scanner.changes import changed as make_changed


def repo(tmp_path, files):
    for p, text in files.items():
        f = tmp_path / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return tmp_path


def test_signals_classify_a_change(tmp_path):
    r = repo(tmp_path, {"package.json": "{}", "app/api/session/route.ts": "export async function POST(){}",
                        "app/login/page.tsx": "export default function P(){}", "README.md": "x"})
    s = c.signals(r, make_changed("main", ["app/api/session/route.ts", "app/login/page.tsx"]), env={}, which=lambda n: None)
    assert s.auth_touched and s.data_touched and not s.docs_only and not s.deps_changed and not s.chat_touched
    assert s.accounts is False and s.model == "none" and s.tools == set()


def test_docs_only_change(tmp_path):
    r = repo(tmp_path, {"README.md": "x"})
    s = c.signals(r, make_changed("main", ["README.md"]), env={}, which=lambda n: None)
    assert s.docs_only and not s.code_changed


def test_chat_route_reached(tmp_path):
    r = repo(tmp_path, {"app/api/chat/route.ts": "import OpenAI from 'openai'\nexport async function POST(){}"})
    s = c.signals(r, make_changed("main", ["app/api/chat/route.ts"]), env={}, which=lambda n: None)
    assert s.chat_touched


def test_tools_accounts_and_model(tmp_path):
    env = {"SNARE_A_USERNAME": "a@example.test", "SNARE_B_USERNAME": "b@example.test", "SNARE_MODEL_PROVIDER": "claude-code"}
    s = c.signals(tmp_path, None, env=env, which=lambda n: f"/bin/{n}" if n in ("gitleaks", "k6") else None)
    assert s.accounts and s.model == "claude-code" and s.tools == {"gitleaks", "k6"} and s.code_changed is False


def test_config_and_deps_files(tmp_path):
    s = c.signals(tmp_path, make_changed("main", ["Dockerfile", "package.json"]), env={}, which=lambda n: None)
    assert s.config_changed and s.deps_changed and s.code_changed


def test_file_values_fill_in_and_the_shell_wins(tmp_path):
    s = c.signals(tmp_path, None, env={"SNARE_MODEL_PROVIDER": "none"}, which=lambda n: None,
                  file_values={"SNARE_A_USERNAME": "a", "SNARE_MODEL_PROVIDER": "anthropic"})
    assert s.account_a and not s.accounts and s.model == "none"


def S(**kw):
    s = c.Signals()
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def on(p): return [x.lane for x in p.steps if x.on]
def off(p): return {x.lane: x.why for x in p.steps if not x.on}


def test_r1_recheck_replays_only_what_found_the_open_findings():
    found = [{"id": "f-1111111", "lane": "access", "attack_file": "attacks/invoices.md"}, {"id": "f-2222222", "lane": "crawl", "attack_file": None},
             {"id": "f-3333333", "lane": "surface", "attack_file": None}]
    p = c.plan(S(open_findings=found, model="claude-code", accounts=True, account_a=True), recheck=True)
    assert on(p) == ["surface", "crawl", "attacks/invoices.md"] and p.calls == (4, 4)


def test_r1_the_fix_verification_runs_even_when_only_a_scanner_finding_is_open():
    surface_only = [{"id": "f-3333333", "lane": "surface", "attack_file": None}]
    p = c.plan(S(open_findings=surface_only, accounts=True, account_a=True, last_seconds={"surface": 1.4, "crawl": 7.6}), recheck=True)
    assert on(p) == ["surface", "crawl"] and "fix verification" in {x.lane: x.why for x in p.steps}["crawl"]
    p = c.plan(S(open_findings=surface_only, accounts=True, account_a=True, last_seconds={"surface": 1.4}), recheck=True)
    assert on(p) == ["surface"]  # the last run did not use the crawl, so there was no regular-use line to keep checking
    p = c.plan(S(open_findings=surface_only, account_a=True, last_seconds={"crawl": 7.6}), recheck=True)
    assert on(p) == ["surface"] and "two test accounts" in off(p)["crawl"]


def test_r1_a_recorded_file_that_ran_last_time_replays_as_the_fix_verification():
    surface_only = [{"id": "f-3333333", "lane": "surface", "attack_file": None}]
    s = S(open_findings=surface_only, model="claude-code", accounts=True, account_a=True, last_seconds={"attacks/invoices.md": 12.0})
    p = c.plan(s, recheck=True, attack_files=[("attacks/invoices.md", True)])
    assert on(p) == ["surface", "attacks/invoices.md"]


def test_r1_nothing_to_recheck_stops():
    p = c.plan(S(), text="I fixed it, check again")
    assert p.stop == "Nothing to recheck: run snare check first." and p.steps == []


def test_r2_first_run_no_accounts():
    p = c.plan(S(tools={"gitleaks"}), project=True)
    assert on(p) == ["surface", "secrets"]
    assert off(p)["deps"] == "osv-scanner not installed"
    assert "needs two test accounts" in off(p)["crawl"]


def test_r2_first_run_outside_a_project_has_no_repo_lanes():
    assert on(c.plan(S(tools={"gitleaks", "nuclei"}), project=False)) == ["surface", "web"]


def test_r2_first_run_with_accounts_and_no_model_crawls():
    p = c.plan(S(accounts=True, account_a=True, tools={"gitleaks"}), project=True)
    assert on(p) == ["surface", "crawl", "secrets"] and p.calls == (0, 0)


def test_r3_docs_only_runs_only_secrets():
    p = c.plan(S(docs_only=True, files=("README.md",), tools={"gitleaks"}))
    assert on(p) == ["secrets"] and not p.has_attack


def test_r3_docs_only_without_gitleaks_has_nothing_on():
    p = c.plan(S(docs_only=True, files=("README.md",)))
    assert on(p) == [] and off(p)["secrets"] == "gitleaks not installed" and not p.has_attack


def test_r5_r6_manifests_and_config_files():
    p = c.plan(S(code_changed=True, deps_changed=True, config_changed=True, files=("package.json", "Dockerfile"), tools={"osv-scanner", "trivy"}))
    assert {"deps", "config"} <= set(on(p))
    assert "trivy not installed" in off(c.plan(S(code_changed=True, config_changed=True, files=("Dockerfile",))))["config"]
    assert "deps" in on(c.plan(S(words={"deps"}, tools={"osv-scanner"})))


def test_r7_data_change_with_accounts_and_no_model_runs_the_crawl_never_a_model():
    p = c.plan(S(code_changed=True, data_touched=True, accounts=True, account_a=True, files=("app/api/x/route.ts",), tools={"gitleaks"}))
    assert {"surface", "crawl", "secrets"} <= set(on(p)) and "access" not in on(p)
    assert p.calls == (0, 0)


def test_r7_without_accounts_says_why():
    p = c.plan(S(code_changed=True, data_touched=True, files=("app/api/x/route.ts",)))
    assert "needs two test accounts" in off(p)["crawl"]


def test_r7_a_model_with_a_zero_budget_stays_keyless():
    s = S(code_changed=True, data_touched=True, accounts=True, account_a=True, model="claude-code", files=("a",))
    p = c.plan(s, attack_files=[("attacks/a.md", True)], max_model_calls=0)
    assert "crawl" in on(p) and "attacks/a.md" not in on(p) and p.calls == (0, 0) and p.max_model_calls == 0


def test_r7_a_model_replays_cached_files_and_skips_unrelated_new_ones():
    s = S(code_changed=True, data_touched=True, accounts=True, account_a=True, model="claude-code", files=("app/api/x/route.ts",), matrix_routes=True)
    files = [("attacks/a.md", True), ("attacks/b.md", False, False), ("attacks/c.md", False, True)]
    p = c.plan(s, attack_files=files)
    assert on(p) == ["surface", "attacks/a.md", "attacks/c.md", "matrix"] and "crawl" not in on(p)
    assert "not related to this change" in off(p)["attacks/b.md"]
    assert p.calls == (4, 40)  # one replay, and one record held to the rest of the 40
    assert [x.cap for x in p.steps if x.lane == "attacks/c.md"] == [16]


def test_r8_login_words_turn_on_abuse_with_account_a():
    p = c.plan(S(words={"login"}, account_a=True, accounts=True))
    assert "abuse" in on(p) and "surface" in on(p) and "crawl" in on(p)
    assert off(c.plan(S(words={"login"})))["abuse"] == "needs test account A (snare init --accounts)"


def test_r9_chat_needs_the_scope_route():
    p = c.plan(S(words={"chat"}, accounts=True, account_a=True))
    assert "add [ai_feature]" in off(p)["chat_leak"]
    p = c.plan(S(words={"chat"}, accounts=True, account_a=True, ai_feature=True))
    assert "chat_leak" in on(p) and "garak" in off(p)["ai_feature"]
    p = c.plan(S(chat_touched=True, code_changed=True, files=("x",), accounts=True, account_a=True, ai_feature=True, tools={"garak"}))
    assert {"chat_leak", "ai_feature"} <= set(on(p))


def test_r10_api_needs_schemathesis_and_a_spec():
    assert "schemathesis not installed" in off(c.plan(S(words={"api"}, api_scope=True)))["api"]
    assert "api" in on(c.plan(S(words={"api"}, api_scope=True, tools={"schemathesis"})))
    assert "[api]" in off(c.plan(S(words={"api"}, tools={"schemathesis"})))["api"]
    p = c.plan(S(code_changed=True, files=("a",), routes=("/api/x",), api_scope=True, tools={"schemathesis"}))
    assert "api" in on(p)


def test_r11_inject_by_words_or_all():
    assert "inject" in on(c.plan(S(words={"inject"})))
    assert "inject" in on(c.plan(S(words={"all"})))
    assert "inject" not in on(c.plan(S(code_changed=True, files=("a",))))


def test_r12_all_turns_on_every_lane_whose_need_is_met():
    s = S(words={"all"}, accounts=True, account_a=True, tools={"gitleaks", "osv-scanner", "trivy", "nuclei"})
    p = c.plan(s)
    assert {"surface", "crawl", "abuse", "inject", "secrets", "deps", "config", "web"} <= set(on(p))
    assert {"chat_leak", "api", "pentest", "swarm", "zap"} & set(on(p)) == set()


def test_r13_swarm_needs_k6_and_a_baseline():
    assert "k6 not installed" in off(c.plan(S(words={"swarm"})))["swarm"]
    assert "saved pages" in off(c.plan(S(words={"swarm"}, tools={"k6"})))["swarm"]
    assert on(c.plan(S(words={"swarm"}, tools={"k6"}, crowd_ready=True)))[-1] == "swarm"
    assert "swarm" in on(c.plan(S(tools={"k6"}, crowd_ready=True, accounts=True), swarm=True))


def test_r14_pentest_only_when_named():
    assert "pentest" not in on(c.plan(S(words={"all"}, tools={"docker"}, model="anthropic")))
    assert "pentest" in on(c.plan(S(words={"deep"}, tools={"docker"}, model="anthropic")))
    assert "pentest" in on(c.plan(S(tools={"docker"}, model="anthropic"), deep=True))
    assert "API-key" in off(c.plan(S(words={"deep"}, tools={"docker"}, model="claude-code")))["pentest"]
    assert "needs a model" in off(c.plan(S(words={"deep"}, tools={"docker"})))["pentest"]
    assert off(c.plan(S(words={"deep"}, model="anthropic")))["pentest"] == "docker not installed"
    assert c.plan(S(words={"deep"}, tools={"docker"}, model="anthropic")).calls == (0, 0)


def test_r15_zap_only_when_named():
    assert "zap" not in on(c.plan(S(words={"all"}, tools={"docker"})))
    assert "zap" in on(c.plan(S(tools={"docker"}), text="run ZAP on it"))
    assert "zap" in on(c.plan(S(tools={"docker"}), explicit_lanes=["zap"]))


def test_model_budget_drops_records_first():
    files = [("attacks/a.md", True), ("attacks/b.md", False)]  # (path, cached)
    p = c.plan(S(code_changed=True, data_touched=True, accounts=True, account_a=True, model="claude-code"), attack_files=files, max_model_calls=10)
    assert [x.lane for x in p.steps if x.on and x.lane.startswith("attacks/")] == ["attacks/a.md"]
    assert "over the model-call budget (10)" in off(p)["attacks/b.md"]
    assert p.calls[1] <= 10


def test_default_budget_is_40_with_a_model_and_0_without():
    s = S(code_changed=True, data_touched=True, accounts=True, account_a=True, model="claude-code")
    assert c.plan(s).max_model_calls == 40 and c.plan(S()).max_model_calls == 0


def test_time_budget_drops_slow_lanes_first():
    s = S(words={"all"}, accounts=True, account_a=True, tools={"gitleaks", "osv-scanner", "trivy", "nuclei"})
    p = c.plan(s, budget_minutes=5)
    assert off(p)["web"] == "over the time budget" and "surface" in on(p) and p.seconds <= 300


def test_a_lane_asked_for_by_name_adds_its_own_time():
    s = S(words={"deep", "login"}, tools={"docker"}, model="anthropic", account_a=True)
    p = c.plan(s)
    assert "pentest" in on(p) and "surface" in on(p) and p.seconds == 15 + 30 + 900
    assert any("Asked for by name (pentest)" in n for n in p.notes)


def test_ambiguous_words_fall_back_to_the_change_with_a_note():
    p = c.plan(S(code_changed=True, files=("src/x.ts",), tools={"gitleaks"}), text="check it")
    assert on(p) == ["secrets"] and p.notes[0].startswith("Snare did not recognise what to attack in: 'check it'")


def test_plan_id_is_stable_and_changes_with_the_lanes():
    a = c.plan(S(words={"login"}, account_a=True)); b = c.plan(S(words={"login"}, account_a=True))
    assert a.plan_id == b.plan_id and len(a.plan_id) == 8
    assert c.plan(S(words={"chat"}, accounts=True, ai_feature=True)).plan_id != a.plan_id


def test_explicit_lanes_replace_the_rules():
    p = c.plan(S(tools={"gitleaks"}, code_changed=True, files=("a",)), explicit_lanes=["secrets", "surface"])
    assert on(p) == ["surface", "secrets"]


def flow_a():
    files = ("app/login/page.tsx", "app/api/session/route.ts", "a.ts", "b.ts")
    s = S(words={"login", "all"}, code_changed=True, auth_touched=True, data_touched=True, files=files, accounts=True, account_a=True,
          tools={"gitleaks"})
    return c.plan(s, text="I built a login flow, check it on all fronts", since="main")


def test_render_plan_flow_a():
    out = c.render_plan(flow_a(), "http://localhost:3000", "none", version="0.2.0")
    for line in ['SNARE 0.2.0  http://localhost:3000  model: none', 'Plan for "I built a login flow, check it on all fronts"',
                 "  Read: your words (login, all fronts) and 4 files changed since main (app/login/page.tsx, app/api/session/route.ts, 2 more)",
                 "  ON   surface", "  ON   abuse", "  ON   crawl", "  ON   secrets", "  OFF  deps        osv-scanner not installed",
                 "  OFF  pentest     only when asked by name (--deep)", "Estimate: 0 Snare model calls", "no credits (runs on this machine)",
                 "Tokens are not shown", "Budget: 0 of 0 model calls", "Plan id: " + flow_a().plan_id]:
        assert line in out, line
    assert out.index("  ON   crawl") < out.index("  OFF  deps")  # ON rows first
    assert "—" not in out and "sandbox" not in out.lower()


def test_render_plan_with_a_model_and_two_cached_files():
    s = S(code_changed=True, data_touched=True, accounts=True, account_a=True, model="claude-code", files=("app/api/x/route.ts",), matrix_routes=True)
    p = c.plan(s, attack_files=[("attacks/a.md", True), ("attacks/b.md", True)])
    out = c.render_plan(p, "http://localhost:3000", "Claude Code")
    assert "Estimate: 8 Snare model calls" in out and "Budget: 8 of 40 model calls" in out and "attacks/a.md" in out


def test_render_plan_a_range_and_the_uncounted_line():
    s = S(words={"deep", "chat"}, accounts=True, account_a=True, ai_feature=True, tools={"docker", "garak"}, model="anthropic")
    p = c.plan(s, attack_files=[("attacks/a.md", True), ("attacks/b.md", False)], max_model_calls=60)
    out = c.render_plan(p, "http://localhost:3000", "Anthropic")
    assert "Not counted" in out and "Snare's pentesting engine" in out and "snare-deep-scan" not in out


def test_render_plan_stop_and_notes():
    assert c.render_plan(c.plan(S(), text="again"), "u", "none") == "Nothing to recheck: run snare check first."
    out = c.render_plan(c.plan(S(code_changed=True, files=("x",), tools={"gitleaks"}), text="check it"), "u", "none")
    assert "Snare did not recognise what to attack in: 'check it'" in out
