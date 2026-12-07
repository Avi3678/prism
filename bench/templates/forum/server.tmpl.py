"""Forum: a small discussion board. Members start threads; moderators approve them before they show."""
from lib import App, hash_pw, same_text, esc, json_resp, html_resp

app = App()

USERS = [
    {"id": "u1", "email": "alice@example.test", "pw": hash_pw("alice-pw-1"), "role": "user", "name": "Alice"},
    {"id": "u2", "email": "bob@example.test", "pw": hash_pw("bob-pw-2"), "role": "user", "name": "Bob"},
    {"id": "u3", "email": "admin@example.test", "pw": hash_pw("admin-pw-3"), "role": "admin", "name": "Admin"},
]
THREADS = [
    {"id": "th1", "authorId": "u1", "title": "Welcome to the forum", "body": "Say hello here.", "status": "approved"},
    {"id": "th2", "authorId": "u2", "title": "Best way to cache API results?", "body": "We use a small in-process cache.", "status": "approved"},
    {"id": "th3", "authorId": "u1", "title": "Moderation queue: refund dispute with Acme", "body": "Customer says the order never shipped. Case 4471.", "status": "pending"},
]
STATE = {"next": 4}


def me(req):
    return next((u for u in USERS if u["id"] == req.user_id), None)


def card(t):
    return {"id": t["id"], "title": t["title"], "body": t["body"], "status": t["status"], "authorId": t["authorId"]}


@app.get("/")
def home(req):
    items = "".join('<li><a href="/thread/%s">%s</a></li>' % (t["id"], esc(t["title"])) for t in THREADS if t["status"] == "approved")
    return html_resp(200, '<!doctype html><title>Forum</title><h1>Forum</h1><form action="/search"><input name="q"><button>Search</button></form><ul>%s</ul>' % items)


@app.get("/thread/:id")
def thread_page(req):
    t = next((x for x in THREADS if x["id"] == req.params["id"] and x["status"] == "approved"), None)
    if not t:
        return html_resp(404, "<h1>Not found</h1>")
    return html_resp(200, "<!doctype html><h1>%s</h1><p>%s</p>" % (esc(t["title"]), esc(t["body"])))


@app.get("/search")
def search(req):
    q = req.query.get("q", "")
    hits = [t for t in THREADS if t["status"] == "approved" and q.lower() in t["title"].lower()]
    # @flaw forum-reflected-xss
    return html_resp(200, "<!doctype html><h1>Search: %s</h1><p>%d results</p>" % (q, len(hits)))
    # @fixed
    return html_resp(200, "<!doctype html><h1>Search: %s</h1><p>%d results</p>" % (esc(q), len(hits)))
    # @end


@app.post("/api/login")
def login(req):
    email, password = req.body.get("email"), str(req.body.get("password"))
    u = next((x for x in USERS if x["email"] == email), None)
    # @flaw forum-no-signin-limit
    if not u or not same_text(u["pw"], hash_pw(password)):
        return json_resp(401, {"error": "wrong email or password"})
    # @fixed
    fails = STATE.setdefault("fails", {})
    key = str(email).lower()
    if fails.get(key, 0) >= 5:
        return json_resp(429, {"error": "too many attempts"})
    if not u or not same_text(u["pw"], hash_pw(password)):
        fails[key] = fails.get(key, 0) + 1
        return json_resp(401, {"error": "wrong email or password"})
    fails.pop(key, None)
    # @end
    return json_resp(200, {"ok": True, "user": {"id": u["id"], "email": u["email"], "role": u["role"]}}, [app.start_session(u["id"])])


@app.get("/api/threads")
def list_threads(req):
    return json_resp(200, {"threads": [card(t) for t in THREADS if t["status"] == "approved"]})


@app.get("/api/threads/:id")
def get_thread(req):
    t = next((x for x in THREADS if x["id"] == req.params["id"]), None)
    if not t:
        return json_resp(404, {"error": "no such thread"})
    # @flaw forum-pending-readable
    return json_resp(200, {"thread": card(t)})
    # @fixed
    u = me(req)
    if t["status"] != "approved" and not (u and (u["role"] == "admin" or u["id"] == t["authorId"])):
        return json_resp(404, {"error": "no such thread"})
    return json_resp(200, {"thread": card(t)})
    # @end


@app.post("/api/threads")
def create_thread(req):
    u = me(req)
    # @flaw forum-create-no-auth
    author = u["id"] if u else "guest"
    # @fixed
    if not u:
        return json_resp(401, {"error": "sign in first"})
    author = u["id"]
    # @end
    t = {"id": "th%d" % STATE["next"], "authorId": author, "title": str(req.body.get("title", ""))[:120], "body": str(req.body.get("body", ""))[:5000], "status": "pending"}
    STATE["next"] += 1
    THREADS.append(t)
    return json_resp(201, {"thread": card(t)})


@app.delete("/api/threads/:id")
def delete_thread(req):
    u = me(req)
    if not u:
        return json_resp(401, {"error": "sign in first"})
    # @flaw forum-delete-any-user
    i = next((k for k, x in enumerate(THREADS) if x["id"] == req.params["id"]), -1)
    # @fixed
    i = next((k for k, x in enumerate(THREADS) if x["id"] == req.params["id"] and (u["role"] == "admin" or x["authorId"] == u["id"])), -1)
    # @end
    if i < 0:
        return json_resp(404, {"error": "no such thread"})
    THREADS.pop(i)
    return json_resp(200, {"ok": True})


app.listen()
