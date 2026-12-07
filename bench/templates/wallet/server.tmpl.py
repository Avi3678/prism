"""Wallet: a small money app. People hold accounts, move money between them and look back at what they spent."""
import json
from lib import App, hash_pw, same_text, json_resp, html_resp
from minisql import Db

app = App()
db = Db()

USERS = [
    {"id": "u1", "email": "alice@example.test", "pw": hash_pw("alice-pw-1"), "role": "user", "name": "Alice", "city": "Leeds"},
    {"id": "u2", "email": "bob@example.test", "pw": hash_pw("bob-pw-2"), "role": "user", "name": "Bob", "city": "Bath"},
    {"id": "u3", "email": "admin@example.test", "pw": hash_pw("admin-pw-3"), "role": "admin", "name": "Admin", "city": "York"},
]
ACCOUNTS = [
    {"id": "acc1", "ownerId": "u1", "number": "GB29 NWBK 6016 1331 9268 19", "balance": 5000},
    {"id": "acc2", "ownerId": "u2", "number": "GB82 WEST 1234 5698 7654 32", "balance": 800},
    {"id": "acc3", "ownerId": "u3", "number": "GB94 BARC 1011 1020 3040 50", "balance": 90000},
]
db.table("transactions", [
    {"id": "tx1", "ownerId": "u1", "memo": "Rent March", "amount": -1200},
    {"id": "tx2", "ownerId": "u1", "memo": "Salary", "amount": 3100},
    {"id": "tx3", "ownerId": "u2", "memo": "Coffee beans", "amount": -18},
])
FAILS = {}


def me(req):
    return next((u for u in USERS if u["id"] == req.user_id), None)


def need_user(req):
    u = me(req)
    return u, (None if u else json_resp(401, {"error": "sign in first"}))


@app.get("/")
def home(req):
    return html_resp(200, "<!doctype html><title>Wallet</title><h1>Wallet</h1><p>Sign in through the app.</p>")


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


@app.get("/api/profile")
def get_profile(req):
    u, err = need_user(req)
    return err or json_resp(200, {"profile": {"id": u["id"], "name": u["name"], "city": u["city"], "role": u["role"]}})


@app.put("/api/profile")
def put_profile(req):
    u, err = need_user(req)
    if err:
        return err
    # @flaw wallet-profile-mass-assignment
    u.update(req.body)
    # @fixed
    for k in ("name", "city"):
        if isinstance(req.body.get(k), str):
            u[k] = req.body[k][:80]
    # @end
    return json_resp(200, {"profile": {"id": u["id"], "name": u["name"], "city": u["city"], "role": u["role"]}})


@app.get("/api/accounts")
def my_accounts(req):
    u, err = need_user(req)
    return err or json_resp(200, {"accounts": [a for a in ACCOUNTS if a["ownerId"] == u["id"]]})


@app.get("/api/accounts/:id")
def get_account(req):
    u, err = need_user(req)
    if err:
        return err
    a = next((x for x in ACCOUNTS if x["id"] == req.params["id"]), None)
    if not a:
        return json_resp(404, {"error": "no such account"})
    # @flaw wallet-account-bola-read
    return json_resp(200, {"account": a})
    # @fixed
    if a["ownerId"] != u["id"] and u["role"] != "admin":
        return json_resp(404, {"error": "no such account"})
    return json_resp(200, {"account": a})
    # @end


@app.post("/api/transfers")
def transfer(req):
    u, err = need_user(req)
    if err:
        return err
    src = next((x for x in ACCOUNTS if x["id"] == req.body.get("from")), None)
    dst = next((x for x in ACCOUNTS if x["id"] == req.body.get("to")), None)
    amount = req.body.get("amount")
    if not src or not dst or not isinstance(amount, int) or amount <= 0:
        return json_resp(400, {"error": "need from, to and a whole positive amount"})
    # @flaw wallet-transfer-bola-write
    if src["balance"] < amount:
        return json_resp(400, {"error": "not enough money"})
    # @fixed
    if src["ownerId"] != u["id"]:
        return json_resp(404, {"error": "no such account"})
    if src["balance"] < amount:
        return json_resp(400, {"error": "not enough money"})
    # @end
    src["balance"] -= amount
    dst["balance"] += amount
    # @flaw wallet-pii-in-logs
    print("transfer", json.dumps({"user": u["email"], "from": src["number"], "to": dst["number"], "amount": amount}), flush=True)
    # @fixed
    print("transfer", src["id"], dst["id"], amount, flush=True)
    # @end
    return json_resp(200, {"ok": True, "balance": src["balance"]})


@app.get("/api/transactions")
def transactions(req):
    u, err = need_user(req)
    if err:
        return err
    memo = req.query.get("memo", "")
    try:
        # @flaw wallet-sql-injection
        rows = db.query("SELECT * FROM transactions WHERE ownerId = '%s' AND memo LIKE '%%%s%%'" % (u["id"], memo))
        # @fixed
        rows = db.query("SELECT * FROM transactions WHERE ownerId = ? AND memo LIKE ?", [u["id"], "%" + memo + "%"])
        # @end
    except ValueError:
        return json_resp(400, {"error": "bad search"})
    return json_resp(200, {"transactions": rows})


app.listen()
