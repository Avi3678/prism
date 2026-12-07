"""Builds bugs/<id>/server.py and reference/<id>/{correct,overblock}/server.py from base/server.py and the patches below.

Run:  python3 bench/fix-safety/make_bugs.py        (rewrites the generated server.py files; bug.md and attacks/ are hand-written)
Each BUGS entry swaps one correct snippet of the base for a flawed one. Each OVERBLOCK entry swaps the flawed snippet for the classic
too-broad fix. The correct reference is the base itself."""
from __future__ import annotations

from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = (HERE / "base" / "server.py").read_text()

ROLE_OR_OWN = 'user["role"] in ("owner", "admin") or i["owner"] == user["id"] or i["shared"]'

BUGS: dict[str, tuple[str, str]] = {
    "idor-invoice": (
        '''        if not inv or not can_read(user, inv):
            return self.deny() if inv else self.missing()
        share =''',
        '''        if not inv:
            return self.missing()
        share ='''),
    "pdf-by-id": (
        'if inv["workspace"] != user["workspace"] or not (user["role"] in ("owner", "admin") or inv["owner"] == user["id"] or inv["shared"]):',
        'if not (user["role"] in ("owner", "admin") or inv["owner"] == user["id"] or inv["shared"]):'),
    "list-ignores-workspace": (
        'return self.send(200, page("Your invoices", invoice_rows(visible_invoices(user))))',
        f'return self.send(200, page("Your invoices", invoice_rows([i for i in INVOICES.values() if {ROLE_OR_OWN}])))'),
    "comments-by-id": (
        '''        if not can_read(user, inv):
            return self.deny()
        rows = "".join(f'<li>{escape(USERS[c["author"]]["email"])}''',
        '''        rows = "".join(f'<li>{escape(USERS[c["author"]]["email"])}'''),
    "search-other-workspaces": (
        'hits = [i for i in visible_invoices(user) if term and',
        'hits = [i for i in INVOICES.values() if term and'),
    "admin-route-open": (
        '''        if user["role"] not in ("owner", "admin"):
            return self.deny()
        rows = "".join(f'<li>{escape(u["name"])}''',
        '''        if not user["role"]:
            return self.deny()
        rows = "".join(f'<li>{escape(u["name"])}'''),
    "settings-by-user-id": (
        '''        if target["id"] != user["id"]:
            return self.deny()
        body =''',
        '''        body ='''),
    "share-token-guessable": (
        '''        number = next((i for i, t in SHARE_TOKENS.items() if secrets.compare_digest(t, token)), None)
        inv = INVOICES.get(number) if number else None
        if not inv or not inv["public"]:''',
        '''        number = next((i for i, t in SHARE_TOKENS.items() if secrets.compare_digest(t, token)), None)
        if number is None and token.isdigit():
            number = int(token)
        inv = INVOICES.get(number) if number else None
        if not inv or not (inv["public"] or token.isdigit()):'''),
    "export-ignores-role": (
        '''        if user["role"] not in ("owner", "admin"):
            return self.deny()
        lines =''',
        '''        lines ='''),
    "nested-workspace-membership": (
        '''        if wid != user["workspace"]:
            return self.deny()
        rows =''',
        '''        rows ='''),
}

# The classic too-broad fix, written against the flawed server: it blocks the attacker and also locks out people who should get in.
OVERBLOCK: dict[str, tuple[str, str]] = {
    "idor-invoice": (  # only the invoice's owner may open it: shared invoices and admins are locked out
        '''        if not inv:
            return self.missing()
        share =''',
        '''        if not inv or inv["owner"] != user["id"]:
            return self.deny() if inv else self.missing()
        share ='''),
    "comments-by-id": (  # only the author of the invoice reads its thread
        '''        rows = "".join(f'<li>{escape(USERS[c["author"]]["email"])}''',
        '''        if inv["owner"] != user["id"]:
            return self.deny()
        rows = "".join(f'<li>{escape(USERS[c["author"]]["email"])}'''),
    "list-ignores-workspace": (  # the list shows only invoices the person owns
        f'invoice_rows([i for i in INVOICES.values() if {ROLE_OR_OWN}])',
        'invoice_rows([i for i in INVOICES.values() if i["owner"] == user["id"]])'),
    "admin-route-open": (  # only the owner opens it: admins are locked out
        '''        if not user["role"]:
            return self.deny()''',
        '''        if user["role"] != "owner":
            return self.deny()'''),
    "export-ignores-role": (  # only the owner exports: admins are locked out
        '''        lines =''',
        '''        if user["role"] != "owner":
            return self.deny()
        lines ='''),
}


def build() -> None:
    for bug, (good, bad) in BUGS.items():
        assert BASE.count(good) == 1, f"{bug}: the base snippet must appear exactly once"
        flawed = BASE.replace(good, bad)
        out = HERE / "bugs" / bug / "server.py"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(flawed)
        if bug in OVERBLOCK:
            old, new = OVERBLOCK[bug]
            assert flawed.count(old) == 1, f"{bug}: the flawed snippet for the over-block must appear exactly once"
            for name, text in (("correct", BASE), ("overblock", flawed.replace(old, new))):
                ref = HERE / "reference" / bug / name / "server.py"
                ref.parent.mkdir(parents=True, exist_ok=True)
                ref.write_text(text)


if __name__ == "__main__":
    build()
    print(f"wrote {len(BUGS)} bugs and {len(OVERBLOCK)} reference pairs")
