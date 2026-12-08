import pytest

from snare_scanner.local_target import target_problem


@pytest.mark.parametrize("url", ["http://localhost:3000", "http://127.0.0.1:8080/app", "http://[::1]:3000", "http://shop.localhost:3000",
                                 "https://LOCALHOST", "http://127.0.0.2:4321"])
def test_this_machine_may_be_attacked(url):
    assert target_problem(url, allow_remote=False) is None


@pytest.mark.parametrize("url", ["https://example.com", "http://192.168.1.20:3000", "http://10.0.0.5", "http://0.0.0.0:3000",
                                 "https://localhost.example.com", "https://my-app-git-feature.vercel.app"])
def test_anything_else_is_refused_without_the_flag(url):
    msg = target_problem(url, allow_remote=False)
    assert msg and "--allow-remote" in msg and "did not send it anything" in msg
    assert "not available in staging mode yet" in target_problem(url, allow_remote=True)  # a remote address is refused even with the flag


@pytest.mark.parametrize("url", ["localhost:3000", "ftp://localhost", "http://", "javascript:alert(1)", "file:///etc/passwd",
                                 "http://localhost:99999", ""])
def test_things_that_are_not_web_addresses_are_refused(url):
    assert "not a web address" in (target_problem(url, allow_remote=True) or "")


def test_an_address_with_a_password_in_it_is_refused_without_echoing_it():
    msg = target_problem("http://admin:hunter22@localhost:3000", allow_remote=True)
    assert msg and "user name and password" in msg and "hunter22" not in msg
