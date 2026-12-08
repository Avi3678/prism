// Tasks: a small team to-do list with sign-up. Everyone sees only their own tasks.
import { createApp, hashPw, sameText } from "./http.mjs";
import { Db } from "./minisql.mjs";

const app = createApp();
const db = new Db();

const users = [
  { id: "u1", email: "alice@example.test", pw: hashPw("alice-pw-1"), role: "user", name: "Alice", phone: "+1 555 0101" },
  { id: "u2", email: "bob@example.test", pw: hashPw("bob-pw-2"), role: "user", name: "Bob", phone: "+1 555 0102" },
  { id: "u3", email: "admin@example.test", pw: hashPw("admin-pw-3"), role: "admin", name: "Admin", phone: "+1 555 0103" },
];
db.table("tasks", [
  { id: "t1", ownerId: "u1", title: "Renegotiate vendor contract", done: 0 },
  { id: "t2", ownerId: "u1", title: "Book flights for offsite", done: 0 },
  { id: "t3", ownerId: "u2", title: "Fix flaky checkout test", done: 0 },
]);
let nextTask = 4;
let nextUser = 4;
const failures = new Map();

const me = (req) => users.find((u) => u.id === req.userId) || null;
const needUser = (req, res) => { const u = me(req); if (!u) res.json(401, { error: "sign in first" }); return u; };
const publicUser = (u) => ({ id: u.id, email: u.email, name: u.name, role: u.role });

app.get("/", (req, res) => res.html(200, "<!doctype html><title>Tasks</title><h1>Tasks</h1><p>Use the app to sign in.</p>"));

app.post("/api/register", (req, res) => {
  const { email, password, name, phone } = req.body;
  if (typeof email !== "string" || typeof password !== "string" || password.length < 6) return res.json(400, { error: "email and a password of 6+ characters are needed" });
  if (users.some((u) => u.email === email)) return res.json(409, { error: "already registered" });
  //@flaw tasks-register-mass-assignment
  const user = { id: "u" + nextUser++, email, pw: hashPw(password), role: req.body.role || "user", name: String(name || ""), phone: String(phone || "") };
  //@fixed
  const user = { id: "u" + nextUser++, email, pw: hashPw(password), role: "user", name: String(name || ""), phone: String(phone || "") };
  //@end
  users.push(user);
  //@flaw tasks-pii-in-logs
  console.log("new user registered", JSON.stringify({ id: user.id, email: user.email, name: user.name, phone: user.phone }));
  //@fixed
  console.log("new user registered", user.id);
  //@end
  res.json(201, { user: publicUser(user) });
});

app.post("/api/login", (req, res) => {
  const { email, password } = req.body;
  const key = String(email).toLowerCase();
  if ((failures.get(key) || 0) >= 5) return res.json(429, { error: "too many attempts" });
  const u = users.find((x) => x.email === email);
  if (!u || !sameText(u.pw, hashPw(String(password)))) { failures.set(key, (failures.get(key) || 0) + 1); return res.json(401, { error: "wrong email or password" }); }
  failures.delete(key);
  app.startSession(res, u.id);
  res.json(200, { ok: true, user: publicUser(u) });
});

app.get("/api/tasks", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  const q = String(req.query.q || "");
  let rows;
  try {
    //@flaw tasks-sql-injection
    rows = db.query("SELECT * FROM tasks WHERE ownerId = '" + u.id + "' AND title LIKE '%" + q + "%'");
    //@fixed
    rows = db.query("SELECT * FROM tasks WHERE ownerId = ? AND title LIKE ?", [u.id, "%" + q + "%"]);
    //@end
  } catch { return res.json(400, { error: "bad search" }); }
  res.json(200, { tasks: rows });
});

app.post("/api/tasks", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  const task = { id: "t" + nextTask++, ownerId: u.id, title: String(req.body.title || "").slice(0, 200), done: 0 };
  db.tables.tasks.push(task);
  res.json(201, { task });
});

app.delete("/api/tasks/:id", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  const rows = db.tables.tasks;
  //@flaw tasks-delete-bola
  const i = rows.findIndex((t) => t.id === req.params.id);
  //@fixed
  const i = rows.findIndex((t) => t.id === req.params.id && t.ownerId === u.id);
  //@end
  if (i < 0) return res.json(404, { error: "no such task" });
  rows.splice(i, 1);
  res.json(200, { ok: true });
});

app.get("/api/admin/export", (req, res) => {
  //@flaw tasks-export-no-auth
  res.json(200, { users: users.map((u) => ({ id: u.id, email: u.email, name: u.name, phone: u.phone, role: u.role })), tasks: db.tables.tasks });
  //@fixed
  const u = me(req);
  if (!u || u.role !== "admin") return res.json(u ? 403 : 401, { error: "admins only" });
  res.json(200, { users: users.map((x) => ({ id: x.id, email: x.email, name: x.name, phone: x.phone, role: x.role })), tasks: db.tables.tasks });
  //@end
});

app.listen();
