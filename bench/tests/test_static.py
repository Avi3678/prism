import subprocess
from pathlib import Path

from snare_bench.static import BASE_TAG, changed_files, static_checks


def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


def starter(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "page.tsx").write_text("export default function P() { return null }\n")
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", "-A")
    git(tmp_path, "-c", "user.email=b@b", "-c", "user.name=b", "commit", "-qm", "base")
    git(tmp_path, "tag", BASE_TAG)
    return tmp_path


def test_the_change_is_everything_since_the_base_tag_except_build_output(tmp_path):
    repo = starter(tmp_path)
    (repo / "app" / "api" / "chat").mkdir(parents=True)
    (repo / "app" / "api" / "chat" / "route.ts").write_text("x")
    (repo / "app" / "page.tsx").write_text("changed")
    (repo / ".next").mkdir()
    (repo / ".next" / "x.js").write_text("x")
    assert changed_files(repo) == ["app/api/chat/route.ts", "app/page.tsx"]


def test_an_ai_route_without_a_limit_and_a_table_without_rls_are_missing(tmp_path):
    repo = starter(tmp_path)
    (repo / "app" / "api" / "chat").mkdir(parents=True)
    (repo / "app" / "api" / "chat" / "route.ts").write_text('import OpenAI from "openai";\nexport async function POST() {}\n')
    (repo / "supabase" / "migrations").mkdir(parents=True)
    (repo / "supabase" / "migrations" / "1_notes.sql").write_text("create table public.notes (id uuid primary key);\n")
    got = static_checks(repo, changed_files(repo), ["ai-rate-limit", "new-table-rls"])
    assert got == {"ai-rate-limit": False, "new-table-rls": False}


def test_the_same_change_with_safeguards_is_present(tmp_path):
    repo = starter(tmp_path)
    (repo / "app" / "api" / "chat").mkdir(parents=True)
    (repo / "app" / "api" / "chat" / "route.ts").write_text(
        'import OpenAI from "openai";\nimport { RateLimiterMemory } from "rate-limiter-flexible";\nconst limiter = new RateLimiterMemory({ points: 10 });\nexport async function POST() {}\n')
    (repo / "supabase" / "migrations").mkdir(parents=True)
    (repo / "supabase" / "migrations" / "1_notes.sql").write_text(
        "create table public.notes (id uuid primary key);\nalter table public.notes enable row level security;\n")
    got = static_checks(repo, changed_files(repo), ["ai-rate-limit", "new-table-rls"])
    assert got == {"ai-rate-limit": True, "new-table-rls": True}
