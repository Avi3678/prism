from pathlib import Path

from prism_scanner import attack_files
from prism_scanner.attack_files import AttackFile, AttackFileError, classify, content_hash, load_dir, parse

SENTENCE = "A signed-in user cannot open another account's invoices"


def test_the_simplest_file_is_one_sentence():
    got = parse("attacks/invoices.md", SENTENCE + "\n")
    assert isinstance(got, AttackFile)
    assert (got.path, got.sentence, got.kind, got.users) == ("attacks/invoices.md", SENTENCE, "access", None)
    assert got.content_hash == content_hash(SENTENCE, "access", None) and len(got.content_hash) == 64


def test_notes_headings_and_wrapped_lines_are_allowed():
    text = "# Invoices stay private\n\nA signed-in user cannot open\n  another account's invoices\n\n# a note for the team\nkind: access\n"
    got = parse("attacks/invoices.md", text)
    assert isinstance(got, AttackFile) and got.sentence == SENTENCE


def test_an_option_line_right_under_the_sentence_is_not_swallowed():
    got = parse("attacks/bill.md", "The assistant page must hold up\nKind: Abuse\n")
    assert isinstance(got, AttackFile) and got.sentence == "The assistant page must hold up" and got.kind == "abuse"


def test_kinds_are_guessed_the_same_way_as_in_the_workspace():
    assert classify("A free user cannot open another account's invoice") == ("access", None)
    assert classify("Checkout still works with 200 people at once") == ("load", 200)
    assert classify("Search holds 50 users at the same time") == ("load", 50)
    assert classify("Signing up cannot be used to burn through AI credits") == ("abuse", None)
    assert classify("Only admins can delete a project") == ("access", None)
    assert classify("One person cannot get the free plan twice with email aliases or a throwaway address") == ("abuse", None)
    assert classify("A payment event sent twice, or unsigned, grants credit only once") == ("abuse", None)


def test_load_attacks_take_their_number_from_the_sentence_or_a_users_line():
    a = parse("attacks/checkout.md", "Checkout still works with 25 people at once")
    b = parse("attacks/checkout.md", "Checkout keeps working under pressure\nkind: load\nusers: 40")
    assert isinstance(a, AttackFile) and (a.kind, a.users) == ("load", 25)
    assert isinstance(b, AttackFile) and (b.kind, b.users) == ("load", 40)


def test_every_mistake_gets_one_plain_message():
    cases = {
        "": "no attack yet",
        "# only a note\n": "no attack yet",
        "short": "too short",
        "x" * 201: "201 characters long",
        SENTENCE + "\n\nA second sentence here": "Line 3 is not understood",
        "kind: access\n" + SENTENCE: "before any",
        SENTENCE + "\nkind: sql": "must be access, abuse, load or works",
        SENTENCE + "\nkind: access\nkind: abuse": "repeats 'kind:'",
        SENTENCE + "\nusers: 5": "only works with 'kind: load'",
        "Checkout keeps working\nkind: load": "needs a number of people",
        "Checkout keeps working\nkind: load\nusers: 0": "whole number from 1 to 10000",
        SENTENCE + "\x00": "not plain text",
    }
    for text, want in cases.items():
        got = parse("attacks/x.md", text)
        assert isinstance(got, AttackFileError) and want in got.message, (text, got)
        assert got.path == "attacks/x.md"
        assert "—" not in got.message and "–" not in got.message


def test_the_hash_follows_the_meaning_not_the_notes():
    a = parse("attacks/x.md", SENTENCE)
    b = parse("attacks/x.md", "# why this matters\n\n" + SENTENCE + "   \n\n# more notes\n")
    c = parse("attacks/x.md", SENTENCE + " at all")
    d = parse("attacks/x.md", SENTENCE + "\nkind: abuse")
    assert a.content_hash == b.content_hash
    assert len({a.content_hash, c.content_hash, d.content_hash}) == 3


def test_a_folder_is_read_safely(tmp_path: Path):
    root = tmp_path / "attacks"
    root.mkdir()
    (root / "invoices.md").write_text(SENTENCE)
    (root / "README.md").write_text("About this folder")
    (root / ".gitkeep").write_text("")
    (root / "notes.txt").write_text("ignored")
    (root / "Bad Name.md").write_text(SENTENCE)
    (root / "empty.md").write_text("")
    (root / "big.md").write_text("x" * 2_001)
    (root / "link.md").symlink_to("/etc/hosts")
    (root / "nested").mkdir()
    (root / "nested" / "deep.md").write_text(SENTENCE)
    attacks, errors = load_dir(tmp_path)
    assert [a.path for a in attacks] == ["attacks/invoices.md"]
    by = {e.path: e.message for e in errors}
    assert set(by) == {"attacks/Bad Name.md", "attacks/empty.md", "attacks/big.md", "attacks/link.md"}
    assert "Rename" in by["attacks/Bad Name.md"] and "larger than 2000 bytes" in by["attacks/big.md"] and "not a regular file" in by["attacks/link.md"]


def test_a_missing_or_linked_folder_reads_as_empty(tmp_path: Path):
    assert load_dir(tmp_path) == ([], [])
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "a.md").write_text(SENTENCE)
    (tmp_path / "attacks").symlink_to(tmp_path / "elsewhere")
    assert load_dir(tmp_path) == ([], [])


def test_only_the_first_fifty_files_are_read(tmp_path: Path):
    root = tmp_path / "attacks"
    root.mkdir()
    for i in range(52):
        (root / f"a{i:02d}.md").write_text(f"{SENTENCE} number {i}")
    attacks, errors = load_dir(tmp_path)
    assert len(attacks) == 50 and [e.path for e in errors] == ["attacks"] and "first 50" in errors[0].message


def test_sync_never_raises():
    class Broken:
        def sync_attacks(self, *a):
            raise RuntimeError("database is down")

    class Job:
        workspace_id, repository_id = "w1", "r1"

    assert attack_files.sync(Path("/nonexistent"), Job(), Broken()) is None


def test_problems_lists_file_mistakes_and_never_raises(tmp_path: Path):
    root = tmp_path / "attacks"
    root.mkdir()
    (root / "invoices.md").write_text(SENTENCE)
    (root / "broken.md").write_text(SENTENCE + "\nkind: sql")
    assert attack_files.problems(tmp_path) == [{"path": "attacks/broken.md", "message": "'kind:' must be access, abuse, load or works."}]
    assert attack_files.problems(Path("/nonexistent")) == []
    assert attack_files.problems(None) == []


def test_the_starter_files_from_prism_init_all_parse():
    starters = Path(__file__).resolve().parents[2] / "plugin" / "cli" / "starters"
    attacks, errors = load_dir(starters)
    assert errors == [] and [(a.path, a.kind) for a in attacks] == [("attacks/private-data.md", "access")]  # the README of examples is never read


def test_a_works_attack_is_a_plain_journey_chosen_only_by_its_kind_line_and_never_guessed():
    got = parse("attacks/invoice-flow.md", "A signed-in user can create an invoice and see it in their list\nkind: works\n")
    assert isinstance(got, AttackFile) and (got.kind, got.users) == ("works", None)
    assert classify("A signed-in user can create an invoice and see it in their list") == ("access", None)  # a sentence alone is never guessed as works
    other = parse("attacks/invoice-flow.md", "A signed-in user can create an invoice and see it in their list\nkind: access\n")
    assert isinstance(other, AttackFile) and other.content_hash != got.content_hash  # a different kind is a different recording
    bad = parse("attacks/invoice-flow.md", "A signed-in user can create an invoice and see it in their list\nkind: works\nusers: 5")
    assert isinstance(bad, AttackFileError) and "only works with 'kind: load'" in bad.message


def test_hosted_sync_leaves_works_files_out_and_says_why():
    class Store:
        def sync_attacks(self, workspace_id, repository_id, attacks, errors):
            self.got = (attacks, errors)
            return {}

    import tempfile
    with tempfile.TemporaryDirectory() as d:
        root = Path(d) / "attacks"
        root.mkdir()
        (root / "invoices.md").write_text(SENTENCE)
        (root / "flow.md").write_text("A signed-in user can create an invoice and see it in their list\nkind: works\n")

        class Job:
            workspace_id, repository_id = "w1", "r1"

        store = Store()
        attack_files.sync(Path(d), Job(), store)
    attacks, errors = store.got
    assert [a["path"] for a in attacks] == ["attacks/invoices.md"]
    assert errors == [{"path": "attacks/flow.md", "message": "Regular-use journeys (kind: works) run only from the local command for now (early access), so Prism's hosted runs skip this file."}]


FM = "A signed-in user cannot open another account's invoices\n"


def test_front_matter_attackers_and_tags():
    f = parse("attacks/x.md", "---\nattackers: another customer, signed-out-visitor\ntags: billing, Invoices\n---\n" + FM)
    assert f.attackers == ["another-customer", "signed-out-visitor"] and f.tags == ["billing", "invoices"] and f.kind == "access"


def test_front_matter_does_not_change_the_hash():
    plain = parse("attacks/x.md", FM)
    fm = parse("attacks/x.md", "---\ntags: billing\nattackers: signed out\n---\n" + FM)
    assert plain.content_hash == fm.content_hash and plain.attackers == [] and plain.tags == []


def test_unknown_key_and_wrong_attacker_are_plain_errors():
    assert "not understood" in parse("attacks/x.md", "---\ncolour: red\n---\n" + FM).message
    assert "Line 2" in parse("attacks/x.md", "---\ncolour: red\n---\n" + FM).message
    assert "credential-stuffer runs in the abuse lane: add --lanes abuse" in parse("attacks/x.md", "---\nattackers: credential stuffer\n---\n" + FM).message
    assert "not an attacker Prism has" in parse("attacks/x.md", "---\nattackers: member reaching admin\n---\n" + FM).message


def test_front_matter_must_close_and_tags_must_be_plain():
    assert "no closing ---" in parse("attacks/x.md", "---\ntags: a\n" + FM).message
    assert "Tag" in parse("attacks/x.md", "---\ntags: Bad Tag!\n---\n" + FM).message
    assert "at most 10" in parse("attacks/x.md", "---\ntags: " + ",".join(f"t{i}" for i in range(11)) + "\n---\n" + FM).message


def test_front_matter_kind_and_users_merge_with_the_old_trailing_lines():
    got = parse("attacks/x.md", "---\nkind: load\nusers: 25\n---\nThe checkout holds 25 people at once\n")
    assert got.kind == "load" and got.users == 25
    assert "repeats" in parse("attacks/x.md", "---\nkind: abuse\n---\nThe assistant page must hold up\nkind: abuse\n").message


def test_old_trailing_kind_still_works():
    assert parse("attacks/x.md", "The AI assistant cannot be used to run up the AI bill\nkind: abuse\n").kind == "abuse"


def test_the_hosted_sync_saves_neither_attackers_nor_tags(tmp_path):
    (tmp_path / "attacks").mkdir()
    (tmp_path / "attacks" / "x.md").write_text("---\ntags: billing\nattackers: signed out\n---\n" + FM)
    saved = []

    class Store:
        def sync_attacks(self, w, r, attacks, errors):
            saved.extend(attacks)
            return {}

    class Job:
        workspace_id, repository_id = "w", "r"

    attack_files.sync(tmp_path, Job(), Store())
    assert saved and "attackers" not in saved[0] and "tags" not in saved[0]
