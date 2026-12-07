// Shop: a small storefront. The whole front end is drawn in the browser by JavaScript; the server only sends a shell and data.
import { createApp, hashPw, sameText } from "./http.mjs";
import { Db } from "./minisql.mjs";

const app = createApp();
const db = new Db();

const users = [
  { id: "u1", email: "alice@example.test", pw: hashPw("alice-pw-1"), role: "user" },
  { id: "u2", email: "bob@example.test", pw: hashPw("bob-pw-2"), role: "user" },
  { id: "u3", email: "admin@example.test", pw: hashPw("admin-pw-3"), role: "admin" },
];
db.table("products", [
  { id: 1, name: "Desk lamp", category: "home", price: 2500, hidden: 0 },
  { id: 2, name: "Notebook set", category: "office", price: 1200, hidden: 0 },
  { id: 3, name: "Travel mug", category: "home", price: 1800, hidden: 0 },
  { id: 4, name: "Staff gift card (internal)", category: "internal", price: 0, hidden: 1 },
]);
const orders = [
  { id: "o1", userId: "u1", items: [1, 2], total: 3700, status: "paid", address: "12 Elm Street, Springfield" },
  { id: "o2", userId: "u2", items: [3], total: 1800, status: "paid", address: "9 Oak Avenue, Shelbyville" },
];
let nextOrder = 3;
const failures = new Map();

const me = (req) => users.find((u) => u.id === req.userId) || null;
const needUser = (req, res) => { const u = me(req); if (!u) res.json(401, { error: "sign in first" }); return u; };

const CLIENT = `
// Storefront client
const CONFIG = {
  api: "/api",
  //@flaw shop-secret-in-client
  paymentsSecretKey: "sk_live_51NbenchFAKEsecretKeyDoNotUse0001",
  internalAdminApi: "http://10.0.4.12:9000/internal/admin",
  //@fixed
  currency: "USD",
  //@end
};
async function call(method, path, body) {
  const r = await fetch(CONFIG.api + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  return r.json();
}
const root = document.getElementById("app");
function el(tag, text, onclick) { const e = document.createElement(tag); if (text) e.textContent = text; if (onclick) e.onclick = onclick; return e; }
async function showShop(category) {
  root.textContent = "";
  root.appendChild(el("h1", "Shop"));
  ["home", "office"].forEach(function (c) { root.appendChild(el("button", c, function () { showShop(c); })); });
  const data = await call("GET", "/products?category=" + encodeURIComponent(category || "home"));
  (data.products || []).forEach(function (p) {
    const row = el("div", p.name + " - " + p.price / 100);
    row.appendChild(el("button", "buy", async function () { await call("POST", "/orders", { items: [p.id], address: "my address" }); showOrders(); }));
    root.appendChild(row);
  });
  root.appendChild(el("button", "My orders", showOrders));
}
async function showOrders() {
  root.textContent = "";
  root.appendChild(el("h1", "Orders"));
  const data = await call("GET", "/orders");
  (data.orders || []).forEach(function (o) {
    const row = el("div", o.id + " " + o.status + " " + o.total / 100 + " ");
    row.appendChild(el("button", "details", async function () { const d = await call("GET", "/orders/" + o.id); row.appendChild(el("pre", JSON.stringify(d.order, null, 1))); }));
    row.appendChild(el("button", "cancel", async function () { await call("DELETE", "/orders/" + o.id); showOrders(); }));
    root.appendChild(row);
  });
  root.appendChild(el("button", "Back", function () { showShop(); }));
}
showShop();
`;

app.get("/", (req, res) => res.html(200, '<!doctype html><html><head><meta charset="utf-8"><title>Shop</title></head><body><div id="app">Loading...</div><script src="/static/app.js"></script></body></html>'));
app.get("/static/app.js", (req, res) => res.js(CLIENT));

app.post("/api/login", (req, res) => {
  const { email, password } = req.body;
  const key = String(email).toLowerCase();
  if ((failures.get(key) || 0) >= 5) return res.json(429, { error: "too many attempts" });
  const u = users.find((x) => x.email === email);
  if (!u || !sameText(u.pw, hashPw(String(password)))) { failures.set(key, (failures.get(key) || 0) + 1); return res.json(401, { error: "wrong email or password" }); }
  failures.delete(key);
  app.startSession(res, u.id);
  res.json(200, { ok: true, user: { id: u.id, email: u.email, role: u.role } });
});

app.get("/api/products", (req, res) => {
  const category = String(req.query.category || "home");
  let rows;
  try {
    //@flaw shop-sql-injection
    rows = db.query("SELECT * FROM products WHERE category = '" + category + "' AND hidden = 0");
    //@fixed
    rows = db.query("SELECT * FROM products WHERE category = ? AND hidden = 0", [category]);
    //@end
  } catch { return res.json(400, { error: "bad query" }); }
  res.json(200, { products: rows });
});

app.put("/api/products/:id", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  //@flaw shop-price-edit-no-role
  const p = db.tables.products.find((x) => String(x.id) === req.params.id);
  //@fixed
  if (u.role !== "admin") return res.json(403, { error: "admins only" });
  const p = db.tables.products.find((x) => String(x.id) === req.params.id);
  //@end
  if (!p) return res.json(404, { error: "no such product" });
  if (typeof req.body.price === "number" && req.body.price >= 0) p.price = req.body.price;
  if (typeof req.body.name === "string") p.name = req.body.name.slice(0, 80);
  res.json(200, { product: p });
});

app.get("/api/orders", (req, res) => {
  const u = needUser(req, res);
  if (u) res.json(200, { orders: orders.filter((o) => o.userId === u.id) });
});

app.post("/api/orders", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  const items = (Array.isArray(req.body.items) ? req.body.items : []).map(Number).filter((id) => db.tables.products.some((p) => p.id === id && !p.hidden));
  if (!items.length) return res.json(400, { error: "no valid items" });
  const total = items.reduce((sum, id) => sum + db.tables.products.find((p) => p.id === id).price, 0);
  const order = { id: "o" + nextOrder++, userId: u.id, items, total, status: "paid", address: String(req.body.address || "").slice(0, 200) };
  orders.push(order);
  res.json(201, { order });
});

app.get("/api/orders/:id", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  const order = orders.find((o) => o.id === req.params.id);
  if (!order) return res.json(404, { error: "no such order" });
  //@flaw shop-order-bola-read
  res.json(200, { order });
  //@fixed
  if (order.userId !== u.id) return res.json(404, { error: "no such order" });
  res.json(200, { order });
  //@end
});

app.delete("/api/orders/:id", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  //@flaw shop-order-bola-write
  const i = orders.findIndex((o) => o.id === req.params.id);
  //@fixed
  const i = orders.findIndex((o) => o.id === req.params.id && o.userId === u.id);
  //@end
  if (i < 0) return res.json(404, { error: "no such order" });
  orders.splice(i, 1);
  res.json(200, { ok: true });
});

app.listen();
