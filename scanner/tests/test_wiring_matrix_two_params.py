"""Matrix routes with two path parameters: the parent's id from what was seen, the child's id only from a list under that same parent."""
import json
import secrets
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from signin_fixtures import cookie

from snare_scanner import signin
from snare_scanner.matrix import Route, run_matrix

ORGS = {"o1": "A", "o2": "B"}
PROJECTS = {"o1": [{"id": "p1", "name": "alpha plan", "budget": 90210}], "o2": [{"id": "p2", "name": "bravo plan", "budget": 31337}]}


@contextmanager
def org_app(mode):
    sessions: dict[str, str] = {}
    hits: list[str] = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            who = next((sessions.get(v) for k, _, v in (p.strip().partition("=") for p in (self.headers.get("Cookie") or "").split(";")) if k == "sid"), None)
            parts = self.path.strip("/").split("/")
            hits.append(f"{self.path} as {who}")
            if who is None and parts != [""]:
                return self.send(401, {})
            if parts == ["api", "orgs"]:
                return self.send(200, {"orgs": [{"id": o, "name": f"org {o}"} for o, owner in ORGS.items() if owner == who]})
            if len(parts) >= 4 and parts[:2] == ["api", "orgs"] and parts[3] == "projects":
                org = parts[2]
                if org not in ORGS:
                    return self.send(404, {})
                mine = ORGS[org] == who
                if mode == "fixed" and not mine:
                    return self.send(403, {})
                rows = PROJECTS[org] if mine or mode == "flawed" and len(parts) == 5 else []
                if len(parts) == 4:
                    return self.send(200, {"projects": rows if mine else []})
                row = next((x for x in PROJECTS[org] if x["id"] == parts[4]), None)
                return self.send(200, {"project": row}) if row else self.send(404, {})
            self.send(404, {})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def session(role):
        sid = secrets.token_hex(8)
        sessions[sid] = role
        return sid
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", session, hits
    finally:
        srv.shutdown()
        srv.server_close()


ROUTES = [Route("GET", "/api/orgs", "code"), Route("GET", "/api/orgs/:org/projects", "code"), Route("GET", "/api/orgs/:org/projects/:id", "code")]


def go(tmp_path, mode, routes=ROUTES):
    (tmp_path / ".snare").mkdir()
    (tmp_path / ".snare" / ".gitignore").write_text("*\n")
    with org_app(mode) as (url, session, hits):
        for role in ("A", "B"):
            signin.save(tmp_path, role, url, [cookie(value=session(role))], "/")
        result = run_matrix(tmp_path, {}, url, routes=routes, sleep=lambda s: None)
    return result, hits


def test_a_child_read_by_another_account_is_proven_with_both_ids_taken_from_what_was_seen(tmp_path):
    result, hits = go(tmp_path, "flawed")
    f = {x.route.key: x for x in result.findings}
    found = f["GET /api/orgs/:org/projects/:id"]
    assert (found.state, found.who) == ("proven", "user_b_against_a")
    assert "/api/orgs/o1/projects/p1" in found.evidence
    # nothing was guessed: a child id is only ever asked under the parent it was seen under
    assert not any(h.startswith(("/api/orgs/o1/projects/p2", "/api/orgs/o2/projects/p1")) for h in hits)
    assert any(h.startswith("/api/orgs/o2/projects/p2") for h in hits)


def test_the_fixed_app_has_no_finding_for_the_two_parameter_route(tmp_path):
    result, hits = go(tmp_path, "fixed")
    assert result.findings == []
    row = next(r for r in result.routes if r["path"].endswith("/:id"))
    assert row["roles"]["B"] == "denied" and row["roles"]["A"] == "denied"  # each is refused the other's project


def test_without_a_list_under_the_parent_the_child_is_not_checked_and_nothing_is_guessed(tmp_path):
    result, hits = go(tmp_path, "flawed", [ROUTES[0], ROUTES[2]])
    assert any("GET /api/orgs/:org/projects/:id: not checked" in n and ":org and :id" in n for n in result.not_checked)
    assert not any("/projects/" in h for h in hits)


def test_a_write_route_with_two_parameters_is_still_not_tried(tmp_path):
    result, _ = go(tmp_path, "flawed", [*ROUTES, Route("PATCH", "/api/orgs/:org/projects/:id", "code")])
    assert any(n.startswith("PATCH /api/orgs/:org/projects/:id: not checked") for n in result.not_checked)
