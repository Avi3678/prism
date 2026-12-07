from prism_scanner.attack import retarget_accounts
from prism_scanner.runs import MemoryRunStore


def test_test_accounts_sign_in_on_the_pull_request_preview():
    accounts = {"A": {"sign_in_url": "https://myapp-git-main-acme.vercel.app/login", "username": "a", "password": "p"},
                "B": {"sign_in_url": "https://auth.example.com/login", "username": "b", "password": "q"}}
    out = retarget_accounts(accounts, "https://myapp-git-main-acme.vercel.app", "https://myapp-git-feat-acme.vercel.app")
    assert out["A"]["sign_in_url"] == "https://myapp-git-feat-acme.vercel.app/login"
    assert out["B"]["sign_in_url"] == "https://auth.example.com/login"  # a separate sign-in host is left alone
    assert accounts["A"]["sign_in_url"].startswith("https://myapp-git-main")  # the saved accounts are not changed


def test_without_an_override_accounts_are_unchanged():
    accounts = {"A": {"sign_in_url": "https://x.dev/login"}}
    assert retarget_accounts(accounts, "https://x.dev", "https://x.dev") == accounts


def test_an_automatic_run_attacks_the_preview_it_was_queued_for():
    store = MemoryRunStore()
    store.targets["t1"] = {"id": "t1", "url": "https://myapp-git-main-acme.vercel.app"}
    run = {"id": "r1", "kind": "attack", "target_id": "t1", "url_override": "https://myapp-git-feat-acme.vercel.app", "caps": {}}
    inputs = store.job_inputs(run)
    assert inputs["target_url"] == "https://myapp-git-feat-acme.vercel.app"
    assert inputs["base_url"] == "https://myapp-git-main-acme.vercel.app"
