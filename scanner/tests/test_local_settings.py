from snare_scanner.local_settings import read_env_file, read_settings

URL = "http://localhost:3000"
ENV = {"SNARE_A_USERNAME": "ana@example.test", "SNARE_A_PASSWORD": "pw-aaaaaa", "SNARE_B_USERNAME": "ben@example.test",
       "SNARE_B_PASSWORD": "pw-bbbbbb", "ANTHROPIC_API_KEY": "sk-ant-test"}


def test_full_settings_make_two_accounts_and_pick_the_provider_from_the_key():
    s, problems = read_settings(ENV, URL)
    assert problems == []
    assert s.accounts["A"] == {"username": "ana@example.test", "password": "pw-aaaaaa", "sign_in_url": "http://localhost:3000/login"}
    assert s.model_provider == "anthropic" and s.model_key == "sk-ant-test"
    assert set(s.secrets()) == {"pw-aaaaaa", "pw-bbbbbb", "sk-ant-test"}


def test_openrouter_a_custom_sign_in_page_and_a_header():
    env = {**ENV, "ANTHROPIC_API_KEY": "", "OPENROUTER_API_KEY": "sk-or-test", "SNARE_SIGN_IN_URL": "/sign-in",
           "SNARE_HEADER": "x-vercel-protection-bypass: abc123"}
    s, problems = read_settings(env, URL + "/")
    assert problems == [] and s.model_provider == "openrouter" and s.model_key == "sk-or-test"
    assert s.accounts["B"]["sign_in_url"] == "http://localhost:3000/sign-in"
    assert s.headers == {"x-vercel-protection-bypass": "abc123"} and "abc123" in s.secrets()


def test_each_missing_value_is_named_once_and_no_value_is_echoed():
    _, problems = read_settings({"SNARE_A_USERNAME": "ana", "SNARE_A_PASSWORD": "pw-aaaaaa", "SNARE_HEADER": "nocolon"}, URL)
    text = " ".join(problems)
    assert len(problems) == 3
    assert "SNARE_B_USERNAME and SNARE_B_PASSWORD" in text and "ANTHROPIC_API_KEY or OPENROUTER_API_KEY" in text and "SNARE_HEADER" in text
    assert "SNARE_A_" not in text and "pw-aaaaaa" not in text and "nocolon" not in text
    assert read_settings({**ENV, "SNARE_MODEL_PROVIDER": "other"}, URL)[1][0].startswith("SNARE_MODEL_PROVIDER must be one of")
    assert read_settings({**ENV, "SNARE_MODEL_PROVIDER": "openrouter"}, URL)[1] == ["Set OPENROUTER_API_KEY."]
    assert "SNARE_SIGN_IN_URL" in read_settings({**ENV, "SNARE_SIGN_IN_URL": "javascript:alert(1)"}, URL)[1][0]


def test_the_env_file_reads_only_snare_keys(tmp_path):
    (tmp_path / ".snare").mkdir()
    (tmp_path / ".snare" / "local.env").write_text(
        '# test accounts\nexport SNARE_A_USERNAME=ana@example.test\nSNARE_A_PASSWORD="pw aaa"\nPATH=/somewhere\nnot a line\n')
    values, notes = read_env_file(tmp_path)
    assert values == {"SNARE_A_USERNAME": "ana@example.test", "SNARE_A_PASSWORD": "pw aaa"}
    assert len(notes) == 2 and "PATH" in notes[0] and "line 5" in notes[1] and "/somewhere" not in " ".join(notes)
    assert read_env_file(tmp_path / "missing") == ({}, [])


def test_an_env_file_that_is_a_link_is_not_read(tmp_path):
    (tmp_path / ".snare").mkdir()
    real = tmp_path / "real.env"
    real.write_text("SNARE_A_USERNAME=x\n")
    (tmp_path / ".snare" / "local.env").symlink_to(real)
    values, notes = read_env_file(tmp_path)
    assert values == {} and "not read" in notes[0]


def test_a_password_shorter_than_8_characters_is_refused_by_name_without_echoing_it():
    s, problems = read_settings({**ENV, "SNARE_A_PASSWORD": "attacks"}, URL)
    assert problems == ["SNARE_A_PASSWORD must be at least 8 characters, so Snare can hide it safely in its output. Use a longer test password."]
    assert "attacks" not in " ".join(problems)
    assert read_settings({**ENV, "SNARE_B_PASSWORD": "attacks1"}, URL)[1] == []


def test_a_trailing_comment_outside_quotes_is_dropped_but_one_inside_quotes_or_without_a_space_is_kept(tmp_path):
    (tmp_path / ".snare").mkdir()
    (tmp_path / ".snare" / "local.env").write_text(
        'SNARE_A_USERNAME="ana@example.test" # test account\n'
        "SNARE_A_PASSWORD=pw-aaaaaa # note\n"
        'SNARE_B_USERNAME="ben # not a comment"\n'
        "SNARE_B_PASSWORD=pw#bbbbbb\n"
        "SNARE_SIGN_IN_URL='/sign-in'   # path\n")
    values, notes = read_env_file(tmp_path)
    assert notes == []
    assert values == {"SNARE_A_USERNAME": "ana@example.test", "SNARE_A_PASSWORD": "pw-aaaaaa", "SNARE_B_USERNAME": "ben # not a comment",
                      "SNARE_B_PASSWORD": "pw#bbbbbb", "SNARE_SIGN_IN_URL": "/sign-in"}



import json

from snare_scanner.local_settings import SHELL_ONLY, stored_logins

ACCOUNTS_ONLY = {k: v for k, v in ENV.items() if k.startswith("SNARE_")}


def test_a_subscription_needs_no_key_and_keeps_its_model_id():
    s, problems = read_settings({**ACCOUNTS_ONLY, "SNARE_MODEL_PROVIDER": "chatgpt", "SNARE_MODEL": "gpt-6-luna-fast"}, URL)
    assert problems == [] and s.model_provider == "chatgpt" and s.model_key is None and s.model_id == "gpt-6-luna-fast"


def test_a_local_model_needs_an_endpoint_on_this_machine_or_https_and_an_id():
    env = {**ACCOUNTS_ONLY, "SNARE_MODEL_PROVIDER": "local"}
    problems = read_settings(env, URL)[1]
    assert any("SNARE_MODEL_ENDPOINT" in p for p in problems) and any("SNARE_MODEL " in p or "SNARE_MODEL to" in p for p in problems)
    s, problems = read_settings({**env, "SNARE_MODEL_ENDPOINT": "http://127.0.0.1:11434/v1", "SNARE_MODEL": "qwen3:8b",
                                 "SNARE_LOCAL_API_KEY": "sk-local-test"}, URL)
    assert problems == [] and s.model_endpoint == "http://127.0.0.1:11434/v1" and "sk-local-test" in s.secrets()
    assert "https" in " ".join(read_settings({**env, "SNARE_MODEL_ENDPOINT": "http://10.1.2.3/v1", "SNARE_MODEL": "m"}, URL)[1])


def test_unknown_providers_bad_model_ids_and_no_model_are_named():
    assert read_settings({**ENV, "SNARE_MODEL_PROVIDER": "other"}, URL)[1] == [
        "SNARE_MODEL_PROVIDER must be one of chatgpt, copilot, opencode-console, grok, claude-code, codex, anthropic, openrouter, local or none."]
    assert "SNARE_MODEL may hold" in read_settings({**ENV, "SNARE_MODEL": "x'); y('"}, URL)[1][0]
    text = " ".join(read_settings(ACCOUNTS_ONLY, URL)[1])
    assert "run snare init" in text and "ANTHROPIC_API_KEY or OPENROUTER_API_KEY" in text
    s, problems = read_settings({**ACCOUNTS_ONLY, "SNARE_MODEL_PROVIDER": "none"}, URL)
    assert problems == [] and s.model_provider == "none"


def test_oauth_tokens_and_the_opencode_key_are_masked_and_shell_only_values_are_kept_apart():
    creds = json.dumps({"openai": {"access": "tok-access-1234567", "refresh": "tok-refresh-7654321", "expires": 1}})
    s, _ = read_settings({**ACCOUNTS_ONLY, "SNARE_MODEL_PROVIDER": "opencode-console", "OPENCODE_API_KEY": "snarefake012345",
                          "E2E_OAUTH_CREDENTIALS": creds, "XDG_CONFIG_HOME": "/tmp/xdg"}, URL)
    hidden = s.secrets()
    assert {"tok-access-1234567", "tok-refresh-7654321", "snarefake012345"} <= set(hidden) and "/tmp/xdg" not in hidden
    assert s.model_env["XDG_CONFIG_HOME"] == "/tmp/xdg" and set(SHELL_ONLY) == {"E2E_OAUTH_CREDENTIALS", "XDG_CONFIG_HOME"}


def test_the_env_file_cannot_set_shell_only_values(tmp_path):
    (tmp_path / ".snare").mkdir()
    (tmp_path / ".snare" / "local.env").write_text("E2E_OAUTH_CREDENTIALS={}\nSNARE_MODEL_PROVIDER=chatgpt\nSNARE_MODEL=gpt-6-luna\n")
    values, notes = read_env_file(tmp_path)
    assert values == {"SNARE_MODEL_PROVIDER": "chatgpt", "SNARE_MODEL": "gpt-6-luna"} and "E2E_OAUTH_CREDENTIALS" in notes[0]


def test_stored_logins_reads_only_the_provider_names(tmp_path):
    (tmp_path / "e2e").mkdir()
    (tmp_path / "e2e" / "oauth.json").write_text(json.dumps({"openai": {"access": "a" * 20}, "spacexai": {"access": "b" * 20}}))
    assert stored_logins({"XDG_CONFIG_HOME": str(tmp_path)}) == {"openai", "spacexai"}
    assert stored_logins({"HOME": str(tmp_path / "nobody")}) == set()
    assert stored_logins({"E2E_OAUTH_CREDENTIALS": json.dumps({"github-copilot": {"access": "c" * 20}})}) == {"github-copilot"}
    assert stored_logins({"E2E_OAUTH_CREDENTIALS": "not json"}) == set()


def test_the_saved_app_address_is_not_an_ignored_key(tmp_path):
    # snare init --url and snare try --keep write SNARE_APP_URL; the command reads it before the engine starts, so the engine says nothing.
    (tmp_path / ".snare").mkdir()
    (tmp_path / ".snare" / "local.env").write_text("SNARE_A_USERNAME=ana@example.test\nSNARE_APP_URL=http://127.0.0.1:3000\n")
    values, notes = read_env_file(tmp_path)
    assert values == {"SNARE_A_USERNAME": "ana@example.test"}
    assert notes == []
