"""The main repository carries no vendored attacker: it lives in deep-scan/ (the content of its own repository) and is installed on demand."""
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "scanner" / "src"


def test_there_is_no_vendor_folder_at_the_root():
    assert not (REPO / "vendor").exists()


def test_nothing_in_the_engine_source_names_a_vendor_path():
    hits = [str(p) for p in SRC.rglob("*.py") if "vendor/" in p.read_text("utf-8", errors="ignore") and p.parent.name != "splinter"]
    assert hits == []
