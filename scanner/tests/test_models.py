import re

import pytest

from snare_scanner.engines import models

E2E_LOGINS = {"openai", "github-copilot", "opencode-console", "spacexai"}


def test_every_choice_in_the_wizard_order_has_an_entry_and_exact_package_versions():
    table = models.providers()
    assert models.order() == ["chatgpt", "copilot", "opencode-console", "grok", "claude-code", "codex", "anthropic", "openrouter", "local", "none"]
    assert set(models.order()) == set(table)
    for name, p in table.items():
        assert p["kind"] in ("subscription", "agent", "key", "endpoint", "none"), name
        assert p["label"] and p["hint"]
        for pkg, version in p.get("packages", {}).items():
            assert re.fullmatch(r"\d+\.\d+\.\d+", version), (name, pkg)
        if p["kind"] == "subscription":
            assert p["login"] in E2E_LOGINS
        if p["kind"] == "key":
            assert p["key_env"].endswith("_API_KEY")


def test_the_hosted_providers_build_the_same_lines_as_before():
    assert models.model_setup("openrouter") == ("import { openrouter } from '@openrouter/ai-sdk-provider';",
                                                "{ model: openrouter(\"anthropic/claude-sonnet-5.5\") }")
    assert models.model_setup("anthropic") == ("import { anthropic } from '@ai-sdk/anthropic';", "{ model: anthropic(\"claude-sonnet-5-5\") }")


def test_subscriptions_use_e2e_s_own_login_models():
    assert models.model_setup("chatgpt") == ("import { chatgpt } from 'e2e/oauth/chatgpt';", "{ model: chatgpt(\"gpt-6-luna\") }")
    assert models.model_setup("copilot", "gpt-6-luna")[1] == "{ model: copilot(\"gpt-6-luna\") }"
    assert "e2e/oauth/opencode-console" in models.model_setup("opencode-console")[0]
    assert models.model_setup("grok")[1] == "{ model: grok(\"grok-4\") }"


def test_a_local_model_needs_an_https_or_loopback_endpoint_and_an_id():
    imp, agent = models.model_setup("local", "qwen3:8b", "http://127.0.0.1:11434/v1")
    assert imp == "import { createOpenAICompatible } from '@ai-sdk/openai-compatible';"
    assert "baseURL: \"http://127.0.0.1:11434/v1\"" in agent and "supportsStructuredOutputs: true" in agent
    assert "process.env.SNARE_LOCAL_API_KEY" in agent and ".chatModel(\"qwen3:8b\")" in agent
    assert models.endpoint_problem("https://llm.example.com/v1") is None
    assert models.endpoint_problem("http://localhost:8000/v1") is None
    assert "https" in models.endpoint_problem("http://10.0.0.5:11434/v1")
    assert models.endpoint_problem("ftp://x") and models.endpoint_problem("") and models.endpoint_problem("http://u:p@127.0.0.1/v1")
    with pytest.raises(ValueError):
        models.model_setup("local", "qwen3:8b", "http://10.0.0.5/v1")
    with pytest.raises(ValueError):
        models.model_setup("local", None, "http://127.0.0.1:11434/v1")


def test_a_model_id_cannot_break_out_of_the_generated_code_and_none_builds_nothing():
    for bad in ["x'); process.exit(1); ('", "a b", "x\ny", "`x`", ""]:  # "" is not None, so it is checked and refused
        with pytest.raises(ValueError):
            models.model_setup("chatgpt", bad)
    with pytest.raises(ValueError):
        models.model_setup("none")
    with pytest.raises(ValueError):
        models.model_setup("other")


def test_helpers_name_keys_packages_and_what_to_forward():
    assert models.key_env("anthropic") == "ANTHROPIC_API_KEY" and models.key_env("chatgpt") is None
    assert models.key_env("opencode-console") == "OPENCODE_API_KEY"
    assert models.packages("grok") == {"@ai-sdk/xai": "5.0.43"} and models.packages("none") == {} and models.packages(None) == {}
    assert set(models.FORWARD) == {"XDG_CONFIG_HOME", "E2E_OAUTH_CREDENTIALS", "OPENCODE_API_KEY", "SNARE_LOCAL_API_KEY"}
    assert models.label("copilot") == "GitHub Copilot subscription"


def test_claude_code_and_codex_are_agent_providers_run_through_the_acp_executor():
    assert models.model_setup("claude-code") == ("import { claudeCode } from '@e2e-dev/acp';", "{ executor: claudeCode({ model: \"sonnet\" }) }")
    assert models.model_setup("claude-code", "opus")[1] == "{ executor: claudeCode({ model: \"opus\" }) }"
    assert models.model_setup("codex") == ("import { codex } from '@e2e-dev/acp';", "{ executor: codex() }")
    assert models.model_setup("codex", "gpt-6-luna")[1] == "{ executor: codex({ model: \"gpt-6-luna\" }) }"
    for bad in ["x'); process.exit(1); ('", "a b", ""]:
        with pytest.raises(ValueError):
            models.model_setup("claude-code", bad)
    assert models.local_only("claude-code") and models.local_only("codex")
    assert not any(models.local_only(p) for p in ("chatgpt", "copilot", "anthropic", "openrouter", "local", "none", None))


def test_the_agent_providers_pin_every_package_exactly_and_name_the_tools_own_sign_in():
    cc, cx = models.providers()["claude-code"], models.providers()["codex"]
    assert cc["packages"] == {"@e2e-dev/acp": "0.1.4", "@agentclientprotocol/claude-agent-acp": "0.108.0"}
    assert cx["packages"] == {"@e2e-dev/acp": "0.1.4", "@agentclientprotocol/codex-acp": "2.7.0", "@openai/codex": "0.166.0"}
    assert cc["binary"] == "claude" and cc["login_command"] == "claude auth login" and cc["status_args"] == ["auth", "status"]
    assert cx["binary"] == "codex" and cx["login_command"] == "codex login" and cx["status_args"] == ["login", "status"]
    assert "key_env" not in cc and "key_env" not in cx and "login" not in cc and "login" not in cx


def test_the_acp_adapters_resolve_to_one_exact_version_each():
    import json
    from pathlib import Path
    pkg = json.loads((Path(__file__).resolve().parents[2] / "runner" / "e2e" / "package.json").read_text("utf-8"))
    assert pkg["overrides"] == {"@openai/codex": "0.166.0", "@anthropic-ai/claude-agent-sdk": "0.3.326",
                                "underscore": "1.13.8", "tmp": "0.2.7"}  # the last two clear transitive advisories under har-to-k6
