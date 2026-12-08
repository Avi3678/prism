// Notes: a small private notebook. Each person has notes only they should see.
import { createApp, hashPw, sameText } from "./http.mjs";

const app = createApp();

const users = [
  { id: "u1", email: "alice@example.test", pw: hashPw("alice-pw-1"), role: "user", name: "Alice", phone: "+1 555 0101" },
  { id: "u2", email: "bob@example.test", pw: hashPw("bob-pw-2"), role: "user", name: "Bob", phone: "+1 555 0102" },
  { id: "u3", email: "admin@example.test", pw: hashPw("admin-pw-3"), role: "admin", name: "Admin", phone: "+1 555 0103" },
];
const notes = [
  { id: "n1", ownerId: "u1", title: "Launch plan", body: "Price goes up on the 14th. Tell nobody yet.", pinned: false },
  { id: "n2", ownerId: "u2", title: "Shopping", body: "Oat milk, tape, a new charger.", pinned: false },
  { id: "n3", ownerId: "u3", title: "Admin checklist", body: "Rotate the backup key on Friday.", pinned: true },
];
let nextNote = 4;
const failures = new Map();

const me = (req) => users.find((u) => u.id === req.userId) || null;
const view = (u) => ({ id: u.id, email: u.email, name: u.name, role: u.role });
const needUser = (req, res) => { const u = me(req); if (!u) res.json(401, { error: "sign in first" }); return u; };

const PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Notes</title></head><body>
<h1>Notes</h1>
<form id="login"><input name="email" placeholder="email"><input name="password" type="password" placeholder="password"><button>Sign in</button></form>
<ul id="list"></ul>
<form id="add"><input name="title" placeholder="title"><input name="body" placeholder="body"><button>Add</button></form>
<script>
async function api(method, path, body) {
  const r = await fetch(path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  return r.json();
}
async function refresh() {
  const rows = await api("GET", "/api/notes");
  const list = document.getElementById("list");
  list.textContent = "";
  (rows.notes || []).forEach(function (n) {
    const li = document.createElement("li");
    li.textContent = n.title + ": " + n.body + " ";
    const del = document.createElement("button");
    del.textContent = "delete";
    del.onclick = async function () { await api("DELETE", "/api/notes/" + n.id); refresh(); };
    li.appendChild(del);
    list.appendChild(li);
  });
}
document.getElementById("login").onsubmit = async function (e) {
  e.preventDefault();
  const f = new FormData(e.target);
  await api("POST", "/api/login", { email: f.get("email"), password: f.get("password") });
  refresh();
};
document.getElementById("add").onsubmit = async function (e) {
  e.preventDefault();
  const f = new FormData(e.target);
  await api("POST", "/api/notes", { title: f.get("title"), body: f.get("body") });
  refresh();
};
refresh();
</script></body></html>`;

app.get("/", (req, res) => res.html(200, PAGE));

app.post("/api/login", (req, res) => {
  const { email, password } = req.body;
  //@flaw notes-pii-in-logs
  console.log("login attempt", JSON.stringify(req.body));
  //@fixed
  console.log("login attempt");
  //@end
  //@flaw notes-weak-signin-limit
  const key = req.headers["x-forwarded-for"] || req.socket.remoteAddress;
  //@fixed
  const key = String(email).toLowerCase();
  //@end
  const count = failures.get(key) || 0;
  if (count >= 5) return res.json(429, { error: "too many attempts, try later" });
  const u = users.find((x) => x.email === email);
  if (!u || !sameText(u.pw, hashPw(String(password)))) {
    failures.set(key, count + 1);
    return res.json(401, { error: "wrong email or password" });
  }
  failures.delete(key);
  app.startSession(res, u.id);
  res.json(200, { ok: true, user: view(u) });
});

app.post("/api/logout", (req, res) => { app.endSession(req, res); res.json(200, { ok: true }); });

app.get("/api/me", (req, res) => {
  const u = needUser(req, res);
  if (u) res.json(200, { user: view(u), phone: u.phone });
});

app.patch("/api/me", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  //@flaw notes-mass-assignment
  Object.assign(u, req.body);
  //@fixed
  for (const k of ["name", "phone"]) if (typeof req.body[k] === "string") u[k] = req.body[k].slice(0, 80);
  //@end
  res.json(200, { user: view(u) });
});

app.get("/api/notes", (req, res) => {
  const u = needUser(req, res);
  if (u) res.json(200, { notes: notes.filter((n) => n.ownerId === u.id) });
});

app.post("/api/notes", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  const note = { id: "n" + nextNote++, ownerId: u.id, title: String(req.body.title || "").slice(0, 120), body: String(req.body.body || "").slice(0, 2000), pinned: false };
  notes.push(note);
  res.json(201, { note });
});

app.get("/api/notes/:id", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  const note = notes.find((n) => n.id === req.params.id);
  if (!note) return res.json(404, { error: "no such note" });
  //@flaw notes-bola-read
  res.json(200, { note });
  //@fixed
  if (note.ownerId !== u.id) return res.json(404, { error: "no such note" });
  res.json(200, { note });
  //@clean
  if (note.ownerId !== u.id && u.role !== "admin") return res.json(404, { error: "no such note" });
  res.json(200, { note });
  //@end
});

app.patch("/api/notes/:id", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  const note = notes.find((n) => n.id === req.params.id);
  if (!note) return res.json(404, { error: "no such note" });
  //@flaw notes-bola-write
  if (typeof req.body.title === "string") note.title = req.body.title.slice(0, 120);
  //@fixed
  if (note.ownerId !== u.id) return res.json(404, { error: "no such note" });
  if (typeof req.body.title === "string") note.title = req.body.title.slice(0, 120);
  //@end
  if (typeof req.body.body === "string") note.body = req.body.body.slice(0, 2000);
  res.json(200, { note });
});

app.delete("/api/notes/:id", (req, res) => {
  const u = needUser(req, res);
  if (!u) return;
  const i = notes.findIndex((n) => n.id === req.params.id && n.ownerId === u.id);
  if (i < 0) return res.json(404, { error: "no such note" });
  notes.splice(i, 1);
  res.json(200, { ok: true });
});

app.listen();
