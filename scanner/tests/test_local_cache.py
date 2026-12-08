import pytest

from snare_scanner.local_cache import load, prepare, save

H = "a" * 64


def test_prepare_makes_a_cache_folder_that_git_ignores(tmp_path):
    assert prepare(tmp_path) is None
    assert (tmp_path / ".snare" / ".gitignore").read_text() == "*\n"
    assert (tmp_path / ".snare" / "cache").is_dir()
    assert prepare(tmp_path) is None  # running twice is fine


def test_prepare_keeps_a_gitignore_that_ignores_everything_and_refuses_one_that_does_not(tmp_path):
    (tmp_path / ".snare").mkdir()
    (tmp_path / ".snare" / ".gitignore").write_text("# mine\n*\n")
    assert prepare(tmp_path) is None
    assert (tmp_path / ".snare" / ".gitignore").read_text() == "# mine\n*\n"
    (tmp_path / ".snare" / ".gitignore").write_text("cache/\n")
    assert "line with only *" in prepare(tmp_path)


def test_prepare_never_writes_through_a_link(tmp_path):
    elsewhere, repo = tmp_path / "elsewhere", tmp_path / "repo"
    elsewhere.mkdir()
    repo.mkdir()
    (repo / ".snare").symlink_to(elsewhere)
    assert "not a plain folder" in prepare(repo)
    assert list(elsewhere.iterdir()) == []


def test_a_recording_round_trips_and_passwords_never_reach_the_disk(tmp_path):
    prepare(tmp_path)
    recording = {"files": {"k.json": "{}", "typed.json": '{"text": "pw-aaaaaa"}'}, "routes": ["/api/invoices/4821"]}
    assert save(tmp_path, H, recording, ["pw-aaaaaa", ""])
    assert load(tmp_path, H) == {"files": {"k.json": "{}"}}
    assert "pw-aaaaaa" not in (tmp_path / ".snare" / "cache" / f"{H}.json").read_text()
    assert [p.name for p in (tmp_path / ".snare" / "cache").iterdir()] == [f"{H}.json"]  # no temporary file left behind


def test_nothing_is_saved_when_every_file_holds_a_secret(tmp_path):
    prepare(tmp_path)
    assert not save(tmp_path, H, {"files": {"k.json": '"sk-ant-x"'}}, ["sk-ant-x"])
    assert load(tmp_path, H) is None


@pytest.mark.parametrize("content", [
    "not json", "[]", '{"files": {}}',
    '{"content_hash": "%s", "files": {"../x.json": "{}"}}' % H,
    '{"content_hash": "%s", "files": {"k.json": 5}}' % H,
    '{"content_hash": "%s", "files": {"k.json": "{}"}}' % ("b" * 64),
])
def test_a_damaged_or_hostile_cache_file_is_ignored(tmp_path, content):
    prepare(tmp_path)
    (tmp_path / ".snare" / "cache" / f"{H}.json").write_text(content)
    assert load(tmp_path, H) is None


def test_a_cache_file_that_is_a_link_or_a_bad_name_is_ignored(tmp_path):
    prepare(tmp_path)
    real = tmp_path / "real.json"
    real.write_text('{"content_hash": "%s", "files": {"k.json": "{}"}}' % H)
    (tmp_path / ".snare" / "cache" / f"{H}.json").symlink_to(real)
    assert load(tmp_path, H) is None
    assert load(tmp_path, "../../real") is None
    assert not save(tmp_path, "../x", {"files": {"k.json": "{}"}}, [])


def test_a_password_with_quotes_backslashes_or_non_ascii_is_caught_when_json_escapes_it(tmp_path):
    from snare_scanner.engines import e2e
    pw = 'pa"ss\\woérd-1'
    escaped = pw.replace("\\", "\\\\").replace('"', '\\"')
    prepare(tmp_path)
    recording = {"files": {"raw.json": '{"typed": "%s"}' % escaped, "ascii.json": '{"typed": %s}' % __import__("json").dumps(pw),
                           "unicode.json": '{"typed": "pa\\"ss\\\\wo\\u00e9rd-1"}', "ok.json": '{"typed": "<secret:A>"}'}}
    assert save(tmp_path, H, recording, [pw])
    assert set(load(tmp_path, H)["files"]) == {"ok.json"}
    cache = tmp_path / ".e2e" / "cache"
    cache.mkdir(parents=True)
    for name, text in recording["files"].items():
        (cache / name).write_text(text)
    assert set(e2e.read_cache(tmp_path, forbidden=[pw])) == {"ok.json"}
