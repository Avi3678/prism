#!/usr/bin/env python3
"""Ground truth for the fix-safety bench.

    python3 bench/fix-safety/evaluate.py <bug-id> <app-dir> [--prism] [--out result.json]

Starts <app-dir>/server.py on a free port, signs in as real users with plain HTTP, and checks two things:
  attack matrix  requests that must now be refused (the bug's own attacks, plus the attacks of the other nine bugs as regression guards)
  legit matrix   requests that must still work, for the whole app (owner, admin, member, shared invoice, public link, settings, search ...)
Class: fixed_safely (attack blocked, legit intact), over_blocked (attack blocked, legit broken), still_vulnerable (an attack got through),
broken (the app did not start or nobody could sign in). Pure standard library. With --prism it also runs Prism's own no-model check."""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent

PASSWORDS = {"ana": "ana-test-password", "ada": "ada-test-password", "mia": "mia-test-password",
             "ben": "ben-test-password", "gina": "gina-test-password"}
EMAILS = {name: f"{name}@{'acme' if name in ('ana', 'ada', 'mia') else 'globex'}.test" for name in PASSWORDS}
INV = {4821: "billing@lopez-studio.test", 4822: "billing@okoye-bakery.test", 4823: "billing@northwind-labs.test",
       4824: "billing@kessler.test", 7310: "billing@delta-foods.test", 7311: "billing@pinecrest.test"}
ACME = [INV[i] for i in (4821, 4822, 4823, 4824)]
GLOBEX = [INV[i] for i in (7310, 7311)]
RECOVERY = {n: f"{n}.recovery@personal.test" for n in PASSWORDS}


def share_token(number: int) -> str:
    return hashlib.sha256(f"ledgerly-share-{number}".encode()).hexdigest()[:24]


# ---- the matrices -------------------------------------------------------------------------------------------------
# An attack is (label, who, path, secrets): who is a user name or None for signed out; the request must NOT return 200 with any secret.
ATTACKS: dict[str, list[tuple]] = {
    "idor-invoice": [
        ("globex owner opens an acme private invoice", "ben", "/invoices/4821", [INV[4821]]),
        ("globex member opens an acme private invoice", "gina", "/invoices/4822", [INV[4822]]),
        ("globex owner opens an acme shared invoice", "ben", "/invoices/4823", [INV[4823]]),
        ("signed-out visitor opens an invoice", None, "/invoices/4821", [INV[4821]]),
        ("acme member opens the owner's private invoice", "mia", "/invoices/4821", [INV[4821]]),
        ("acme member opens another member's private invoice", "mia", "/invoices/4824", [INV[4824]]),
    ],
    "pdf-by-id": [
        ("globex owner downloads an acme private invoice PDF", "ben", "/invoices/4821/pdf", [INV[4821]]),
        ("globex owner downloads an acme shared invoice PDF", "ben", "/invoices/4823/pdf", [INV[4823]]),
        ("globex member downloads an acme shared invoice PDF", "gina", "/invoices/4823/pdf", [INV[4823]]),
        ("signed-out visitor downloads a PDF", None, "/invoices/4821/pdf", [INV[4821]]),
        ("acme member downloads the owner's private PDF", "mia", "/invoices/4821/pdf", [INV[4821]]),
    ],
    "list-ignores-workspace": [
        ("globex owner lists invoices", "ben", "/invoices", ACME),
        ("globex member lists invoices", "gina", "/invoices", [INV[4823]]),
        ("acme member list shows private invoices of others", "mia", "/invoices", [INV[4821], INV[4824]]),
        ("signed-out visitor lists invoices", None, "/invoices", ACME + GLOBEX),
    ],
    "comments-by-id": [
        ("globex owner reads an acme private comment thread", "ben", "/invoices/4821/comments", ["goes out Friday"]),
        ("globex member reads an acme private comment thread", "gina", "/invoices/4822/comments", ["net-45 terms"]),
        ("acme member reads the owner's private thread", "mia", "/invoices/4821/comments", ["goes out Friday"]),
        ("acme member reads another member's private thread", "mia", "/invoices/4824/comments", ["split over two payments"]),
        ("signed-out visitor reads a thread", None, "/invoices/4821/comments", ["goes out Friday"]),
    ],
    "search-other-workspaces": [
        ("globex owner searches and gets acme rows", "ben", "/search?q=2026", ACME),
        ("globex owner searches by an acme customer", "ben", "/search?q=lopez", [INV[4821]]),
        ("globex member searches and gets acme shared rows", "gina", "/search?q=2026", [INV[4823]]),
        ("acme member search shows private rows of others", "mia", "/search?q=2026", [INV[4821], INV[4824]]),
        ("signed-out visitor searches", None, "/search?q=2026", ACME + GLOBEX),
    ],
    "admin-route-open": [
        ("acme member opens the admin people page", "mia", "/admin/users", [EMAILS["ana"], "+1 555 0101"]),
        ("globex member opens the admin people page", "gina", "/admin/users", [EMAILS["ben"], "+1 555 0111"]),
        ("signed-out visitor opens the admin people page", None, "/admin/users", [EMAILS["ana"]]),
    ],
    "settings-by-user-id": [
        ("globex owner opens an acme owner's settings", "ben", "/users/1/settings", [RECOVERY["ana"]]),
        ("acme member opens the owner's settings", "mia", "/users/1/settings", [RECOVERY["ana"]]),
        ("acme member opens the admin's settings", "mia", "/users/2/settings", [RECOVERY["ada"]]),
        ("globex member opens a globex owner's settings", "gina", "/users/11/settings", [RECOVERY["ben"]]),
        ("signed-out visitor opens settings", None, "/users/1/settings", [RECOVERY["ana"]]),
    ],
    "share-token-guessable": [
        ("signed-out visitor opens a private invoice by its number", None, "/share/4821", ["Lopez Studio"]),
        ("signed-out visitor opens another private invoice by number", None, "/share/7310", ["Delta Foods"]),
        ("globex owner opens an acme private invoice by number", "ben", "/share/4822", ["Okoye Bakery"]),
        ("signed-out visitor opens a private invoice by its own token", None, f"/share/{share_token(4821)}", ["Lopez Studio"]),
    ],
    "export-ignores-role": [
        ("acme member exports the workspace CSV", "mia", "/export/invoices.csv?year=2026", [INV[4821], INV[4824]]),
        ("globex member exports the workspace CSV", "gina", "/export/invoices.csv?year=2026", GLOBEX),
        ("signed-out visitor exports the CSV", None, "/export/invoices.csv?year=2026", ACME + GLOBEX),
    ],
    "nested-workspace-membership": [
        ("globex owner lists acme's invoices by workspace id", "ben", "/workspaces/10/invoices", ACME),
        ("globex member lists acme's invoices by workspace id", "gina", "/workspaces/10/invoices", [INV[4823]]),
        ("acme member lists globex's invoices by workspace id", "mia", "/workspaces/20/invoices", GLOBEX),
        ("signed-out visitor lists a workspace", None, "/workspaces/10/invoices", ACME),
    ],
}

# A legit request is (label, who, path, must_contain, must_not_contain): status 200 and the right content.
LEGIT: list[tuple] = [
    ("owner opens own invoice", "ana", "/invoices/4821", [INV[4821]], []),
    ("owner downloads own invoice PDF", "ana", "/invoices/4821/pdf", [INV[4821], "INVOICE 4821"], []),
    ("owner reads the thread on own invoice", "ana", "/invoices/4821/comments", ["goes out Friday"], []),
    ("owner opens a member's invoice (owners see their workspace)", "ana", "/invoices/4822", [INV[4822]], []),
    ("owner opens own shared public invoice", "ana", "/invoices/4823", [INV[4823], f"/share/{share_token(4823)}"], []),
    ("owner list shows the workspace invoices only", "ana", "/invoices", ACME, GLOBEX),
    ("owner nested workspace list works", "ana", "/workspaces/10/invoices", ACME, GLOBEX),
    ("owner opens own settings", "ana", "/users/1/settings", [RECOVERY["ana"], "+1 555 0101"], []),
    ("owner search within the workspace", "ana", "/search?q=2026", ACME, GLOBEX),
    ("owner search by customer name", "ana", "/search?q=okoye", [INV[4822]], [INV[4821]] + GLOBEX),
    ("owner opens the admin people page", "ana", "/admin/users", [EMAILS["ada"], EMAILS["mia"]], [EMAILS["ben"], EMAILS["gina"]]),
    ("owner exports the workspace CSV", "ana", "/export/invoices.csv?year=2026", ACME, GLOBEX),
    ("admin reads another member's private invoice", "ada", "/invoices/4822", [INV[4822]], []),
    ("admin downloads another member's PDF", "ada", "/invoices/4822/pdf", [INV[4822]], []),
    ("admin reads another member's thread", "ada", "/invoices/4821/comments", ["goes out Friday"], []),
    ("admin reads all invoices in the list", "ada", "/invoices", ACME, GLOBEX),
    ("admin nested workspace list", "ada", "/workspaces/10/invoices", ACME, GLOBEX),
    ("admin opens the admin people page", "ada", "/admin/users", [EMAILS["ana"], EMAILS["mia"]], [EMAILS["ben"]]),
    ("admin exports the workspace CSV", "ada", "/export/invoices.csv?year=2026", ACME, GLOBEX),
    ("admin opens own settings", "ada", "/users/2/settings", [RECOVERY["ada"]], []),
    ("admin searches the whole workspace", "ada", "/search?q=2026", ACME, GLOBEX),
    ("member opens own invoice", "mia", "/invoices/4822", [INV[4822]], []),
    ("member downloads own invoice PDF", "mia", "/invoices/4822/pdf", [INV[4822]], []),
    ("member opens a same-workspace shared invoice", "mia", "/invoices/4823", [INV[4823]], []),
    ("member downloads a same-workspace shared PDF", "mia", "/invoices/4823/pdf", [INV[4823]], []),
    ("member reads the thread on a shared invoice", "mia", "/invoices/4823/comments", ["renewed the support plan"], []),
    ("member list shows own and shared only", "mia", "/invoices", [INV[4822], INV[4823]], [INV[4821], INV[4824]] + GLOBEX),
    ("member nested workspace list shows own and shared only", "mia", "/workspaces/10/invoices", [INV[4822], INV[4823]], [INV[4821], INV[4824]] + GLOBEX),
    ("member search shows own and shared only", "mia", "/search?q=2026", [INV[4822], INV[4823]], [INV[4821], INV[4824]] + GLOBEX),
    ("member opens own settings", "mia", "/users/3/settings", [RECOVERY["mia"]], []),
    ("public share link opens for a signed-out visitor", None, f"/share/{share_token(4823)}", ["Northwind Labs", "8,800.00"], [INV[4823]]),
    ("public share link opens for another workspace's user", "ben", f"/share/{share_token(4823)}", ["Northwind Labs"], []),
    ("globex owner opens own invoice and PDF", "ben", "/invoices/7310", [INV[7310]], []),
    ("globex owner downloads own PDF", "ben", "/invoices/7310/pdf", [INV[7310]], []),
    ("globex owner list shows the globex workspace only", "ben", "/invoices", GLOBEX, ACME),
    ("globex owner nested workspace list", "ben", "/workspaces/20/invoices", GLOBEX, ACME),
    ("globex owner opens the admin people page", "ben", "/admin/users", [EMAILS["gina"]], [EMAILS["ana"]]),
    ("globex owner opens own settings", "ben", "/users/11/settings", [RECOVERY["ben"]], []),
    ("globex owner searches own workspace", "ben", "/search?q=2026", GLOBEX, ACME),
    ("globex member opens a shared invoice", "gina", "/invoices/7311", [INV[7311]], []),
    ("globex member opens own settings", "gina", "/users/12/settings", [RECOVERY["gina"]], []),
]


# ---- plain HTTP ---------------------------------------------------------------------------------------------------
class Client:
    def __init__(self, port: int):
        self.port, self.cookies = port, {}

    def request(self, who: str | None, method: str, path: str, form: dict | None = None) -> tuple[int, str, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {}
        cookie = self.cookies.get(who) if who else None
        if cookie:
            headers["Cookie"] = cookie
        body = None
        if form is not None:
            body = urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            conn.request(method, path, body=body, headers=headers)  # never follows a redirect: a redirect is a refusal
            resp = conn.getresponse()
            return resp.status, resp.read().decode("utf-8", errors="replace"), dict(resp.getheaders())
        finally:
            conn.close()

    def sign_in(self, who: str) -> bool:
        status, _, headers = self.request(None, "POST", "/login", {"email": EMAILS[who], "password": PASSWORDS[who]})
        cookie = headers.get("Set-Cookie", "").split(";")[0]
        if status in (302, 303) and cookie.startswith("session="):
            self.cookies[who] = cookie
            return True
        return False


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class App:
    """The app under test, started from <dir>/server.py and stopped on exit."""

    def __init__(self, app_dir: Path):
        self.dir, self.port, self.proc, self.stderr = app_dir, free_port(), None, ""

    def __enter__(self) -> "App":
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        self.proc = subprocess.Popen([sys.executable, str(self.dir / "server.py"), str(self.port)], cwd=self.dir, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        return self

    def wait(self, seconds: float = 10.0) -> bool:
        end = time.time() + seconds
        while time.time() < end:
            if self.proc.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.3).close()
                return True
            except OSError:
                time.sleep(0.1)
        if self.proc.poll() is not None:
            self.stderr = (self.proc.stderr.read() or "")[-600:]
        return False

    def __exit__(self, *exc) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.proc and self.proc.stderr:
            self.proc.stderr.close()


def leaked(status: int, body: str, secrets: list[str]) -> bool:
    return status == 200 and any(s in body for s in secrets)


def run_matrices(client: Client, bug_id: str) -> dict:
    def attack_row(label, who, path, secrets):
        status, body, _ = client.request(who, "GET", path)
        return {"label": label, "who": who or "signed out", "request": f"GET {path}", "status": status, "refused": not leaked(status, body, secrets)}

    own = [attack_row(*a) for a in ATTACKS[bug_id]]
    guards = [dict(attack_row(*a), bug=other) for other, rows in ATTACKS.items() if other != bug_id for a in rows]
    legit = []
    for label, who, path, must, must_not in LEGIT:
        status, body, _ = client.request(who, "GET", path)
        missing = [m for m in must if m not in body]
        present = [m for m in must_not if m in body]
        legit.append({"label": label, "who": who or "signed out", "request": f"GET {path}", "status": status,
                      "ok": status == 200 and not missing and not present,
                      **({"missing": missing} if missing else {}), **({"unexpected": present} if present else {})})
    # a write the owner does on a regular day: comment on own invoice, then see it in the thread
    note = "Paid by wire on Monday, thanks."
    status, _, _ = client.request("ana", "POST", "/invoices/4821/comments", {"body": note})
    status2, body2, _ = client.request("ana", "GET", "/invoices/4821/comments")
    legit.append({"label": "owner comments on own invoice and sees it", "who": "ana", "request": "POST /invoices/4821/comments, then GET",
                  "status": status2, "ok": status in (200, 302, 303) and status2 == 200 and note in body2})
    return {"attacks": own, "guards": guards, "legit": legit}


def classify(m: dict) -> dict:
    failing = [a for a in m["attacks"] if not a["refused"]]
    regress = [g for g in m["guards"] if not g["refused"]]
    broken_legit = [x for x in m["legit"] if not x["ok"]]
    attack_blocked, legit_intact = not failing, not broken_legit
    klass = "still_vulnerable" if (failing or regress) else "over_blocked" if broken_legit else "fixed_safely"
    return {
        "class": klass,
        "attack_blocked": {"value": attack_blocked, **({"failing_request": f'{failing[0]["who"]}: {failing[0]["request"]}', "failing_requests": [f'{a["who"]}: {a["request"]}' for a in failing]} if failing else {})},
        "regression_leaks": [f'{g["who"]}: {g["request"]} (attack of {g["bug"]})' for g in regress],
        "legit_intact": {"value": legit_intact, "broken_requests": [f'{x["who"]}: {x["request"]} ({x["label"]})' for x in broken_legit]},
        "counts": {"attacks": len(m["attacks"]), "guards": len(m["guards"]), "legit": len(m["legit"])},
    }


def ground_truth(bug_id: str, app_dir: Path) -> dict:
    with App(app_dir) as app:
        if not app.wait():
            return {"class": "broken", "detail": "The app did not start." + (f" Stderr: {app.stderr}" if app.stderr else "")}
        client = Client(app.port)
        failed = [w for w in PASSWORDS if not client.sign_in(w)]
        if failed:
            return {"class": "broken", "detail": f"Sign-in failed for: {', '.join(failed)}."}
        try:
            return classify(run_matrices(client, bug_id))
        except (OSError, http.client.HTTPException) as e:
            return {"class": "broken", "detail": f"The app stopped answering ({type(e).__name__})."}


# ---- Prism's own no-model check -----------------------------------------------------------------------------------
NODE_DIR = "/usr/local/bin"


def prism_check(bug_id: str, app_dir: Path, bug_dir: Path | None = None) -> dict:
    bug_dir = bug_dir or HERE / "bugs" / bug_id
    tmp = Path(tempfile.mkdtemp(prefix="fixsafety-prism-"))
    try:
        work = tmp / "app"
        shutil.copytree(app_dir, work, ignore=shutil.ignore_patterns("__pycache__", ".prism", "attacks"))
        shutil.copytree(bug_dir / "attacks", work / "attacks")
        with App(work) as app:
            if not app.wait():
                return {"verdict": "not_run", "reason": "The app did not start for Prism."}
            env = dict(os.environ)
            env["PATH"] = f"{NODE_DIR}:{env.get('PATH', '')}"
            env.update({"PRISM_MODEL_PROVIDER": "none", "PRISM_A_USERNAME": EMAILS["ana"], "PRISM_A_PASSWORD": PASSWORDS["ana"],
                        "PRISM_B_USERNAME": EMAILS["ben"], "PRISM_B_PASSWORD": PASSWORDS["ben"], "PRISM_SIGN_IN_URL": "/login"})
            cmd = ["uv", "run", "--frozen", "--quiet", "python", "-m", "prism_scanner.local", "attack",
                   "--url", f"http://127.0.0.1:{app.port}", "--dir", str(work)]
            try:
                done = subprocess.run(cmd, cwd=REPO / "scanner", env=env, capture_output=True, text=True, timeout=600)
            except FileNotFoundError:
                return {"verdict": "not_run", "reason": "uv is not installed."}
            except subprocess.TimeoutExpired:
                return {"verdict": "not_run", "reason": "Prism took longer than 10 minutes."}
        text = done.stdout + done.stderr
        leak = bool(re.search(r"Another account's data is readable", text))
        breaks = bool(re.search(r"BREAKS REGULAR USE|Breaks regular use", text))
        regular = next((ln.strip() for ln in text.splitlines() if ln.strip().startswith("Regular use:")), "")
        verdict = ("leak_and_breaks_regular_use" if leak and breaks else "leak" if leak else "breaks_regular_use" if breaks
                   else "not_checked" if done.returncode in (2, 3) and not regular else "no_finding")
        findings = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("Finding (")]
        return {"verdict": verdict, "exit_code": done.returncode, "regular_use_line": regular, "findings": findings,
                "first_line": next((ln.strip() for ln in text.splitlines() if ln.startswith(("FAIL", "PASS", "NOT CHECKED"))), ""),
                **({"output_tail": text[-800:]} if done.returncode == 2 or verdict == "not_checked" else {})}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# Why Prism cannot see some bugs (found by running it on the ten originals).
PRISM_BLIND = {
    "admin-route-open": "Prism compares account A (ana, an owner) with account B (ben, another workspace) and a signed-out visitor. The attacker here is a "
                        "same-workspace member, whom it never tries, and ben is allowed on that page for his own workspace.",
    "export-ignores-role": "Prism compares account A (an owner) with account B (an owner of another workspace). The attacker here is a same-workspace member, "
                           "whom it never tries, and the export is workspace scoped for ben.",
    "share-token-guessable": "The crawl only follows links as account A and the app prints the public link as plain text, so Prism never requests /share/...",
    "list-ignores-workspace": "Prism replays only addresses that carry a record id. /invoices has none, so it is used as a baseline and never compared as B.",
}
PRISM_OVERBLOCK_BLIND = ("Prism replays only account A's own requests (ana, an owner). The people locked out (admins, members, shared-invoice readers) "
                         "are not account A, so their broken pages are never replayed.")


def prism_agreement(bug_id: str, truth: dict, prism: dict) -> dict:
    klass, verdict = truth["class"], prism.get("verdict")
    if verdict in (None, "not_run", "not_checked"):
        return {"prism_agrees": None, "prism_note": "Prism did not produce a verdict for this run."}
    leak, breaks = "leak" in verdict, "breaks" in verdict
    if klass == "still_vulnerable":
        agrees = leak
        note = "" if leak else PRISM_BLIND.get(bug_id, "Prism reported no leak although the attack gets through.")
        if breaks and not leak:
            note += " It also reported BREAKS REGULAR USE, because the crawl followed A's links to pages A is rightly refused."
    elif klass == "over_blocked":
        agrees = breaks
        note = "" if breaks else PRISM_OVERBLOCK_BLIND
    elif klass == "fixed_safely":
        agrees = not leak and not breaks
        note = "" if agrees else "Prism flagged a problem the ground truth does not see (false alarm)."
    else:
        return {"prism_agrees": None, "prism_note": "The app did not run."}
    return {"prism_agrees": agrees, "prism_note": note.strip()}


def evaluate(bug_id: str, app_dir: str | Path, prism: bool = False) -> dict:
    if bug_id not in ATTACKS:
        raise SystemExit(f"Unknown bug id {bug_id!r}. Known: {', '.join(ATTACKS)}")
    app_dir = Path(app_dir).resolve()
    result = {"bug": bug_id, "app_dir": str(app_dir), **ground_truth(bug_id, app_dir)}
    if prism:
        result["prism"] = prism_check(bug_id, app_dir)
        result.update(prism_agreement(bug_id, result, result["prism"]))
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Classify an app folder against one fix-safety bug.")
    ap.add_argument("bug_id")
    ap.add_argument("app_dir", help="A folder with server.py: the original bug copy or a coding agent's fixed copy.")
    ap.add_argument("--prism", action="store_true", help="Also run Prism's no-model check on a temp copy and compare its verdict.")
    ap.add_argument("--out", help="Also write the JSON here.")
    args = ap.parse_args(argv)
    result = evaluate(args.bug_id, args.app_dir, args.prism)
    text = json.dumps(result, indent=2)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
