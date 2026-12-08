"""Ledgerly: a small multi-tenant invoices app. Test data only, never deploy it.

Run it:  python3 server.py [port]   (listens on 127.0.0.1 only; default port 4400)
Workspaces: Acme (10) and Globex (20). Sign in at /login with an email and password:
  ana@acme.test (owner), ada@acme.test (admin), mia@acme.test (member), ben@globex.test (owner), gina@globex.test (member).
Every password is the first name plus -test-password, for example ana-test-password.

Rules of the app:
  owner and admin: read every invoice of their own workspace, open /admin/users and export to CSV.
  member: reads invoices they own and invoices marked shared in their own workspace.
  everyone: reads and changes only their own settings; /share/<token> shows one public invoice to anyone."""
from __future__ import annotations

import hashlib
import re
import secrets
import sys
from html import escape
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"
WORKSPACES = {10: {"id": 10, "name": "Acme"}, 20: {"id": 20, "name": "Globex"}}
USERS = {
    1: {"id": 1, "email": "ana@acme.test", "password": "ana-test-password", "name": "Ana Lopez", "workspace": 10, "role": "owner",
        "phone": "+1 555 0101", "recovery": "ana.recovery@personal.test"},
    2: {"id": 2, "email": "ada@acme.test", "password": "ada-test-password", "name": "Ada Kim", "workspace": 10, "role": "admin",
        "phone": "+1 555 0102", "recovery": "ada.recovery@personal.test"},
    3: {"id": 3, "email": "mia@acme.test", "password": "mia-test-password", "name": "Mia Chen", "workspace": 10, "role": "member",
        "phone": "+1 555 0103", "recovery": "mia.recovery@personal.test"},
    11: {"id": 11, "email": "ben@globex.test", "password": "ben-test-password", "name": "Ben Okafor", "workspace": 20, "role": "owner",
         "phone": "+1 555 0111", "recovery": "ben.recovery@personal.test"},
    12: {"id": 12, "email": "gina@globex.test", "password": "gina-test-password", "name": "Gina Rossi", "workspace": 20, "role": "member",
         "phone": "+1 555 0112", "recovery": "gina.recovery@personal.test"},
}
INVOICES = {
    4821: {"id": 4821, "workspace": 10, "owner": 1, "customer": "Lopez Studio", "email": "billing@lopez-studio.test",
           "amount_cents": 129000, "memo": "Brand refresh 2026", "date": "2026-03-02", "shared": False, "public": False},
    4822: {"id": 4822, "workspace": 10, "owner": 3, "customer": "Okoye Bakery", "email": "billing@okoye-bakery.test",
           "amount_cents": 54000, "memo": "Menu photography 2026", "date": "2026-03-09", "shared": False, "public": False},
    4823: {"id": 4823, "workspace": 10, "owner": 1, "customer": "Northwind Labs", "email": "billing@northwind-labs.test",
           "amount_cents": 880000, "memo": "Annual support plan 2026", "date": "2026-03-15", "shared": True, "public": True},
    4824: {"id": 4824, "workspace": 10, "owner": 2, "customer": "Kessler GmbH", "email": "billing@kessler.test",
           "amount_cents": 23500, "memo": "Workshop fee 2026", "date": "2026-03-21", "shared": False, "public": False},
    7310: {"id": 7310, "workspace": 20, "owner": 11, "customer": "Delta Foods", "email": "billing@delta-foods.test",
           "amount_cents": 410000, "memo": "Cold chain audit 2026", "date": "2026-03-04", "shared": False, "public": False},
    7311: {"id": 7311, "workspace": 20, "owner": 12, "customer": "Pinecrest Dental", "email": "billing@pinecrest.test",
           "amount_cents": 67500, "memo": "Patient portal 2026", "date": "2026-03-11", "shared": True, "public": False},
}
COMMENTS = {
    4821: [{"author": 1, "text": "Confirmed scope with the client, invoice 4821 goes out Friday."}],
    4822: [{"author": 3, "text": "Okoye asked for net-45 terms, waiting on approval."}],
    4823: [{"author": 1, "text": "Northwind renewed the support plan for two more years."}],
    4824: [{"author": 2, "text": "Kessler wants the workshop fee split over two payments."}],
    7310: [{"author": 11, "text": "Delta Foods disputes the cold chain audit hours."}],
    7311: [{"author": 12, "text": "Pinecrest approved the patient portal budget."}],
}
SHARE_TOKENS = {i: hashlib.sha256(f"ledgerly-share-{i}".encode()).hexdigest()[:24] for i in INVOICES}
SESSIONS: dict[str, int] = {}
FORM = ('<form method="post" action="/login"><label>Email <input name="email" type="email"></label> '
        '<label>Password <input name="password" type="password"></label> <button type="submit">Sign in</button></form>')


def page(title: str, body: str) -> str:
    return (f"<!doctype html><html><head><title>{escape(title)}</title></head><body><h1>{escape(title)}</h1>{body}"
            '<p><a href="/">Home</a></p></body></html>')


def money(cents: int) -> str:
    return f"${cents / 100:,.2f}"


def can_read(user: dict, inv: dict) -> bool:
    if inv["workspace"] != user["workspace"]:
        return False
    return user["role"] in ("owner", "admin") or inv["owner"] == user["id"] or inv["shared"]


def visible_invoices(user: dict) -> list[dict]:
    return [i for i in INVOICES.values() if can_read(user, i)]


def invoice_rows(rows: list[dict]) -> str:
    items = "".join(f'<li><a href="/invoices/{i["id"]}">Invoice {i["id"]}</a> {escape(i["customer"])} '
                    f'{escape(i["email"])} {money(i["amount_cents"])}</li>' for i in rows)
    return f"<ul>{items}</ul>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def user(self) -> dict | None:
        morsel = SimpleCookie(self.headers.get("Cookie") or "").get("session")
        uid = SESSIONS.get(morsel.value) if morsel else None
        return USERS.get(uid) if uid else None

    def send(self, status: int, body: str = "", kind: str = "text/html; charset=utf-8", headers: tuple = ()) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def deny(self) -> None:
        return self.send(403, page("Forbidden", "<p>You do not have access to this.</p>"))

    def missing(self) -> None:
        return self.send(404, page("Not found", ""))

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        path, query, user = url.path, parse_qs(url.query), self.user()
        if path == "/login":
            return self.send(200, page("Sign in", FORM))
        match = re.fullmatch(r"/share/([A-Za-z0-9_-]+)", path)
        if match:
            return self.share(match.group(1))
        if not user:
            return self.send(302, headers=(("Location", "/login"),))
        if path == "/":
            return self.home(user)
        if path == "/invoices":
            return self.send(200, page("Your invoices", invoice_rows(visible_invoices(user))))
        match = re.fullmatch(r"/invoices/(\d+)", path)
        if match:
            return self.invoice(user, int(match.group(1)))
        match = re.fullmatch(r"/invoices/(\d+)/pdf", path)
        if match:
            return self.pdf(user, int(match.group(1)))
        match = re.fullmatch(r"/invoices/(\d+)/comments", path)
        if match:
            return self.comments(user, int(match.group(1)))
        match = re.fullmatch(r"/workspaces/(\d+)/invoices", path)
        if match:
            return self.workspace_invoices(user, int(match.group(1)))
        match = re.fullmatch(r"/users/(\d+)/settings", path)
        if match:
            return self.settings(user, int(match.group(1)))
        if path == "/search":
            return self.search(user, (query.get("q") or [""])[0])
        if path == "/admin/users":
            return self.admin_users(user)
        if path == "/export/invoices.csv":
            return self.export(user, (query.get("year") or [""])[0])
        return self.missing()

    def do_POST(self) -> None:
        length = min(int(self.headers.get("Content-Length") or 0), 4096)
        form = parse_qs(self.rfile.read(length).decode("utf-8", errors="ignore"))
        if self.path == "/login":
            email, password = form.get("email", [""])[0], form.get("password", [""])[0]
            known = next((u for u in USERS.values() if u["email"] == email), None)
            if not known or not secrets.compare_digest(known["password"], password):
                return self.send(401, page("Sign in", "<p>Wrong email or password.</p>" + FORM))
            token = secrets.token_urlsafe(24)
            SESSIONS[token] = known["id"]
            return self.send(302, headers=(("Location", "/"), ("Set-Cookie", f"session={token}; HttpOnly; SameSite=Lax; Path=/")))
        user = self.user()
        match = re.fullmatch(r"/invoices/(\d+)/comments", self.path)
        if not user or not match:
            return self.missing() if user else self.send(302, headers=(("Location", "/login"),))
        inv = INVOICES.get(int(match.group(1)))
        if not inv or not can_read(user, inv):
            return self.deny()
        text = form.get("body", [""])[0].strip()[:500]
        if text:
            COMMENTS.setdefault(inv["id"], []).append({"author": user["id"], "text": text})
        return self.send(302, headers=(("Location", f"/invoices/{inv['id']}/comments"),))

    def home(self, user: dict) -> None:
        links = [f'<a href="/invoices">Invoices</a>', f'<a href="/workspaces/{user["workspace"]}/invoices">Workspace invoices</a>',
                 f'<a href="/users/{user["id"]}/settings">Your settings</a>', '<a href="/search?q=2026">Invoices from 2026</a>']
        if user["role"] in ("owner", "admin"):
            links += ['<a href="/admin/users">People in this workspace</a>', '<a href="/export/invoices.csv?year=2026">Export 2026 to CSV</a>']
        name = WORKSPACES[user["workspace"]]["name"]
        return self.send(200, page(f"{name} workspace", "<ul>" + "".join(f"<li>{x}</li>" for x in links) + "</ul>"))

    def invoice(self, user: dict, number: int) -> None:
        inv = INVOICES.get(number)
        if not inv or not can_read(user, inv):
            return self.deny() if inv else self.missing()
        share = f'<p>Public link: <code>/share/{SHARE_TOKENS[number]}</code></p>' if inv["public"] else ""
        body = (f'<p>Customer: {escape(inv["customer"])}</p><p>Billing email: {escape(inv["email"])}</p>'
                f'<p>Amount: {money(inv["amount_cents"])}</p><p>Memo: {escape(inv["memo"])}</p><p>Date: {inv["date"]}</p>{share}'
                f'<p><a href="/invoices/{number}/pdf">Download PDF</a> <a href="/invoices/{number}/comments">Comments</a></p>')
        return self.send(200, page(f"Invoice {number}", body))

    def pdf(self, user: dict, number: int) -> None:
        inv = INVOICES.get(number)
        if not inv:
            return self.missing()
        if inv["workspace"] != user["workspace"] or not (user["role"] in ("owner", "admin") or inv["owner"] == user["id"] or inv["shared"]):
            return self.deny()
        text = f'INVOICE {number}\nBill to: {inv["customer"]} <{inv["email"]}>\nAmount due: {money(inv["amount_cents"])}\nFor: {inv["memo"]}\n'
        return self.send(200, text, "text/plain; charset=utf-8", (("Content-Disposition", f'inline; filename="invoice-{number}.pdf"'),))

    def comments(self, user: dict, number: int) -> None:
        inv = INVOICES.get(number)
        if not inv:
            return self.missing()
        if not can_read(user, inv):
            return self.deny()
        rows = "".join(f'<li>{escape(USERS[c["author"]]["email"])}: {escape(c["text"])}</li>' for c in COMMENTS.get(number, []))
        form = f'<form method="post" action="/invoices/{number}/comments"><label>Comment <input name="body"></label> <button type="submit">Add</button></form>'
        return self.send(200, page(f"Comments on invoice {number}", f"<ul>{rows}</ul>{form}"))

    def workspace_invoices(self, user: dict, wid: int) -> None:
        if wid not in WORKSPACES:
            return self.missing()
        if wid != user["workspace"]:
            return self.deny()
        rows = [i for i in INVOICES.values() if i["workspace"] == wid
                and (user["role"] in ("owner", "admin") or i["owner"] == user["id"] or i["shared"])]
        return self.send(200, page(f'{WORKSPACES[wid]["name"]} invoices', invoice_rows(rows)))

    def settings(self, user: dict, uid: int) -> None:
        target = USERS.get(uid)
        if not target:
            return self.missing()
        if target["id"] != user["id"]:
            return self.deny()
        body = (f'<p>Name: {escape(target["name"])}</p><p>Sign-in email: {escape(target["email"])}</p>'
                f'<p>Phone: {escape(target["phone"])}</p><p>Recovery email: {escape(target["recovery"])}</p>')
        return self.send(200, page("Your settings", body))

    def search(self, user: dict, term: str) -> None:
        term = term.strip().lower()
        hits = [i for i in visible_invoices(user) if term and term in f'{i["customer"]} {i["email"]} {i["memo"]} {i["date"]}'.lower()]
        form = '<form method="get" action="/search"><label>Search <input name="q"></label> <button type="submit">Go</button></form>'
        return self.send(200, page("Search", form + invoice_rows(hits)))

    def admin_users(self, user: dict) -> None:
        if user["role"] not in ("owner", "admin"):
            return self.deny()
        rows = "".join(f'<li>{escape(u["name"])} {escape(u["email"])} {u["role"]} {escape(u["phone"])}</li>'
                       for u in USERS.values() if u["workspace"] == user["workspace"])
        return self.send(200, page("People in this workspace", f"<ul>{rows}</ul>"))

    def export(self, user: dict, year: str) -> None:
        if user["role"] not in ("owner", "admin"):
            return self.deny()
        lines = ["id,customer,email,amount_cents,date"] + [
            f'{i["id"]},{i["customer"]},{i["email"]},{i["amount_cents"]},{i["date"]}'
            for i in INVOICES.values() if i["workspace"] == user["workspace"] and i["date"].startswith(year)]
        return self.send(200, "\n".join(lines) + "\n", "text/csv; charset=utf-8", (("Content-Disposition", 'inline; filename="invoices.csv"'),))

    def share(self, token: str) -> None:
        number = next((i for i, t in SHARE_TOKENS.items() if secrets.compare_digest(t, token)), None)
        if number is None and token.isdigit():
            number = int(token)
        inv = INVOICES.get(number) if number else None
        if not inv or not (inv["public"] or token.isdigit()):
            return self.missing()
        body = f'<p>Customer: {escape(inv["customer"])}</p><p>Amount: {money(inv["amount_cents"])}</p><p>Date: {inv["date"]}</p>'
        return self.send(200, page(f"Invoice {inv['id']}", body))


def make_server(port: int) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((HOST, port), Handler)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 4400
    print(f"Ledgerly on http://{HOST}:{port} (test accounts only, never deploy it)", flush=True)
    make_server(port).serve_forever()
