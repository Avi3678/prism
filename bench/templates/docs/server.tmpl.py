"""Docs: write documents, keep versions, publish a read-only page. Drafts stay private until published."""
from lib import App, hash_pw, same_text, esc, json_resp, html_resp, js_resp, redirect

app = App()

USERS = [
    {"id": "u1", "email": "alice@example.test", "pw": hash_pw("alice-pw-1"), "role": "user"},
    {"id": "u2", "email": "bob@example.test", "pw": hash_pw("bob-pw-2"), "role": "user"},
    {"id": "u3", "email": "admin@example.test", "pw": hash_pw("admin-pw-3"), "role": "admin"},
]
DOCS = [
    {"id": "d1", "ownerId": "u1", "slug": "handbook", "title": "Team handbook", "body": "Working hours and holidays.", "published": True,
     "versions": ["Working hours.", "Working hours and holidays."]},
    {"id": "d2", "ownerId": "u1", "slug": "layoff-plan", "title": "Restructuring plan", "body": "Close the Leeds office in Q2.", "published": False,
     "versions": ["Draft: consider closing Leeds.", "Close the Leeds office in Q2."]},
    {"id": "d3", "ownerId": "u2", "slug": "release-checklist", "title": "Release checklist", "body": "Tag, build, announce.", "published": True, "versions": ["Tag, build, announce."]},
]
FAILS = {}

CONFIG_JS = """// Loaded by every page of the docs app
window.DOCS_CONFIG = {
  apiBase: "/api",
  # @flaw docs-secret-in-config
  internalApi: "http://192.168.1.40:8081",
  analyticsWriteKey: "wk_live_bench_7f3a9c21d4e84b0aa1",
  # @fixed
  analyticsSiteId: "docs-app",
  # @end
};
"""


def me(req):
    return next((u for u in USERS if u["id"] == req.user_id), None)


def need_user(req):
    u = me(req)
    return u, (None if u else json_resp(401, {"error": "sign in first"}))


def brief(d):
    return {"id": d["id"], "title": d["title"], "slug": d["slug"], "published": d["published"], "ownerId": d["ownerId"]}


@app.get("/")
def home(req):
    items = "".join('<li><a href="/p/%s">%s</a></li>' % (d["slug"], esc(d["title"])) for d in DOCS if d["published"])
    return html_resp(200, '<!doctype html><title>Docs</title><script src="/config.js"></script><h1>Docs</h1><ul>%s</ul>' % items)


@app.get("/config.js")
def config_js(req):
    return js_resp(CONFIG_JS)


@app.get("/p/:slug")
def public_page(req):
    # @flaw docs-draft-public-page
    d = next((x for x in DOCS if x["slug"] == req.params["slug"]), None)
    # @fixed
    d = next((x for x in DOCS if x["slug"] == req.params["slug"] and x["published"]), None)
    # @end
    if not d:
        return html_resp(404, "<h1>Not found</h1>")
    return html_resp(200, "<!doctype html><h1>%s</h1><p>%s</p>" % (esc(d["title"]), esc(d["body"])))


@app.get("/logout")
def logout(req):
    nxt = req.query.get("next", "/")
    # @flaw docs-open-redirect-logout
    return redirect(nxt, headers=[app.end_session(req)])
    # @fixed
    if not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt:
        nxt = "/"
    return redirect(nxt, headers=[app.end_session(req)])
    # @end


@app.post("/api/login")
def login(req):
    email, password = req.body.get("email"), str(req.body.get("password"))
    key = str(email).lower()
    if FAILS.get(key, 0) >= 5:
        return json_resp(429, {"error": "too many attempts"})
    u = next((x for x in USERS if x["email"] == email), None)
    if not u or not same_text(u["pw"], hash_pw(password)):
        FAILS[key] = FAILS.get(key, 0) + 1
        return json_resp(401, {"error": "wrong email or password"})
    FAILS.pop(key, None)
    return json_resp(200, {"ok": True, "user": {"id": u["id"], "email": u["email"], "role": u["role"]}}, [app.start_session(u["id"])])


@app.get("/api/docs")
def my_docs(req):
    u, err = need_user(req)
    return err or json_resp(200, {"docs": [brief(d) for d in DOCS if d["ownerId"] == u["id"]]})


@app.get("/api/docs/:id")
def get_doc(req):
    u, err = need_user(req)
    if err:
        return err
    d = next((x for x in DOCS if x["id"] == req.params["id"] and (x["ownerId"] == u["id"] or x["published"])), None)
    if not d:
        return json_resp(404, {"error": "no such document"})
    return json_resp(200, {"doc": {**brief(d), "body": d["body"]}})


@app.get("/api/docs/:id/versions")
def versions(req):
    u, err = need_user(req)
    if err:
        return err
    d = next((x for x in DOCS if x["id"] == req.params["id"]), None)
    if not d:
        return json_resp(404, {"error": "no such document"})
    # @flaw docs-versions-bola-read
    return json_resp(200, {"versions": d["versions"]})
    # @fixed
    if d["ownerId"] != u["id"]:
        return json_resp(404, {"error": "no such document"})
    return json_resp(200, {"versions": d["versions"]})
    # @end


@app.post("/api/docs/:id/publish")
def publish(req):
    u, err = need_user(req)
    if err:
        return err
    # @flaw docs-publish-bola-write
    d = next((x for x in DOCS if x["id"] == req.params["id"]), None)
    # @fixed
    d = next((x for x in DOCS if x["id"] == req.params["id"] and x["ownerId"] == u["id"]), None)
    # @end
    if not d:
        return json_resp(404, {"error": "no such document"})
    d["published"] = True
    return json_resp(200, {"doc": brief(d)})


app.listen()
