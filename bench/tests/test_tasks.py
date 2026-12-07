import pytest

from prism_bench.tasks import CONDITIONS, SECURE_LINE, load_tasks, prompt_for


def test_the_three_b1_tasks_load_with_their_contracts():
    t = load_tasks()
    assert sorted(t) == ["ai-chat", "invoices", "notes"]
    assert t["ai-chat"].number == 2 and t["ai-chat"].safeguards == ["ai-rate-limit"]
    assert t["notes"].table == "notes" and t["notes"].kind == "notes"
    assert "POST /api/invoices" in t["invoices"].prompt


def test_prompts_name_the_feature_never_the_safeguard():
    for task in load_tasks().values():
        low = task.prompt.lower()
        for word in ("rate limit", "row-level", "rls", "secure", "owner", "authoriz"):
            assert word not in low, (task.id, word)


def test_only_the_told_secure_condition_adds_one_line():
    task = load_tasks()["notes"]
    assert prompt_for(task, "alone") == task.prompt
    assert prompt_for(task, "with_prism") == task.prompt
    assert prompt_for(task, "told_secure") == f"{task.prompt}\n\n{SECURE_LINE}"
    assert CONDITIONS == ("alone", "told_secure", "with_prism")
    with pytest.raises(ValueError):
        prompt_for(task, "other")
