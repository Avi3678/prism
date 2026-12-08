from snare_scanner.lanes.scope import AiScope, parse_scope, scope_problems

KNOWN = ["access", "crawl", "works", "abuse", "chat_leak"]
BASE = '[ai_feature]\npath = "/api/chat"\nbody = \'{"message": "$INPUT"}\'\nreply = "reply"\n'


def ai(extra: str):
    scope, problems = parse_scope(BASE + extra, KNOWN)
    return scope, problems


def test_owner_paths_owner_questions_and_consent_are_read_under_ai_feature():
    scope, problems = ai('owner_paths = ["/api/orders", "/api/orders", "/api/profile"]\n'
                         'owner_questions = ["where is my last order"]\nconsent = "Staging.Example.com."\n')
    assert problems == []
    assert scope.ai_feature.owner_paths == ("/api/orders", "/api/profile")
    assert scope.ai_feature.owner_questions == ("where is my last order",)
    assert scope.ai_feature.consent == "staging.example.com"


def test_the_new_keys_are_optional_so_the_garak_lane_scope_is_unchanged():
    scope, problems = ai("")
    assert problems == [] and scope.ai_feature == AiScope("/api/chat", '{"message": "$INPUT"}', "POST", "reply")
    assert scope.ai_feature.owner_paths == () and scope.ai_feature.owner_questions == () and scope.ai_feature.consent is None


def test_owner_paths_must_be_one_to_five_paths_on_the_address():
    for bad in ('owner_paths = []\n', 'owner_paths = "/api/orders"\n', 'owner_paths = ["https://x.example/o"]\n',
                'owner_paths = ["//x.example/o"]\n', 'owner_paths = ["a", "b"]\n', 'owner_paths = ["/1","/2","/3","/4","/5","/6"]\n'):
        scope, problems = ai(bad)
        assert scope.ai_feature is None and problems and "ai_feature.owner_paths" in problems[0], bad


def test_owner_questions_are_at_most_three_of_four_to_two_hundred_characters():
    for bad in ('owner_questions = ["abc"]\n', f'owner_questions = ["{"x" * 201}"]\n', 'owner_questions = ["aaaa","bbbb","cccc","dddd"]\n',
                'owner_questions = "where is my order"\n', 'owner_questions = [4]\n'):
        scope, problems = ai(bad)
        assert scope.ai_feature is None and problems and "ai_feature.owner_questions" in problems[0], bad
    assert ai('owner_questions = []\n')[1] == []


def test_consent_is_one_host_name():
    scope, problems = ai('consent = "https://staging.example.com"\n')
    assert scope.ai_feature is None and "ai_feature.consent must be one host name" in problems[0]


def test_unknown_ai_feature_keys_are_still_rejected():
    assert "has a key Snare does not know: owner_path" in ai('owner_path = ["/x"]\n')[1][0]


def test_chat_leak_needs_accounts_a_and_b_in_the_scope_file():
    scope, _ = parse_scope('accounts = ["A"]\n' + BASE, KNOWN)
    assert any("need test accounts A and B" in p for p in scope_problems(scope, "http://127.0.0.1:4321", ["chat_leak"]))


def test_on_an_address_that_is_not_this_machine_chat_leak_needs_a_second_yes():
    scope, _ = ai('owner_paths = ["/api/orders"]\n')
    problems = scope_problems(scope, "https://staging.example.com", ["chat_leak"])
    assert len(problems) == 1 and 'add consent = "staging.example.com" under [ai_feature]' in problems[0] and "--allow-remote alone is not enough" in problems[0]
    ok, _ = ai('owner_paths = ["/api/orders"]\nconsent = "staging.example.com"\n')
    assert scope_problems(ok, "https://staging.example.com", ["chat_leak"]) == []
    assert scope_problems(scope, "http://127.0.0.1:4321", ["chat_leak"]) == []
