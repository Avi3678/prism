// Blog: a small publishing tool. Admins write posts, everyone reads the published ones.
import { createApp, hashPw, esc, sameText } from "./http.mjs";

const app = createApp();

const users = [
  { id: "u1", email: "alice@example.test", pw: hashPw("alice-pw-1"), role: "user", name: "Alice" },
  { id: "u2", email: "bob@example.test", pw: hashPw("bob-pw-2"), role: "user", name: "Bob" },
  { id: "u3", email: "admin@example.test", pw: hashPw("admin-pw-3"), role: "admin", name: "Admin" },
];
const posts = [
  { id: "p1", title: "Hello world", body: "We are open.", status: "published", link: "https://docs.example.test/start" },
  { id: "p2", title: "Release notes 1.2", body: "Faster search, fewer bugs.", status: "published", link: "https://docs.example.test/releases" },
  { id: "p3", title: "Q4 pricing announcement", body: "Team plan rises to 49 dollars from January.", status: "draft", link: "" },
];
let nextPost = 4;
const failures = new Map();

const me = (req) => users.find((u) => u.id === req.userId) || null;
const isAdmin = (u) => u && u.role === "admin";
const card = (p) => ({ id: p.id, title: p.title, body: p.body, status: p.status });

app.get("/", (req, res) => {
  const items = posts.filter((p) => p.status === "published").map((p) => `<li><a href="/posts/${p.id}">${esc(p.title)}</a></li>`).join("");
  res.html(200, `<!doctype html><title>Blog</title><h1>Blog</h1><form action="/search"><input name="q"><button>Search</button></form><ul>${items}</ul>`);
});

app.get("/posts/:id", (req, res) => {
  const p = posts.find((x) => x.id === req.params.id && x.status === "published");
  if (!p) return res.html(404, "<h1>Not found</h1>");
  const out = p.link ? `<p><a href="/out?url=${encodeURIComponent(p.link)}">Read more</a></p>` : "";
  res.html(200, `<!doctype html><h1>${esc(p.title)}</h1><p>${esc(p.body)}</p>${out}`);
});

app.get("/search", (req, res) => {
  const q = String(req.query.q || "");
  const hits = posts.filter((p) => p.status === "published" && p.title.toLowerCase().includes(q.toLowerCase()));
  //@flaw blog-reflected-xss
  res.html(200, `<!doctype html><h1>Results for ${q}</h1><p>${hits.length} found</p>`);
  //@fixed
  res.html(200, `<!doctype html><h1>Results for ${esc(q)}</h1><p>${hits.length} found</p>`);
  //@end
});

app.get("/out", (req, res) => {
  const url = String(req.query.url || "/");
  //@flaw blog-open-redirect
  res.redirect(url);
  //@fixed
  const ok = /^\/(?![/\\])/.test(url) || posts.some((p) => p.link === url);
  res.redirect(ok ? url : "/");
  //@clean
  let host = null;
  try { host = new URL(url, "http://local.invalid").hostname; } catch { /* not a url */ }
  res.redirect(host === "local.invalid" || host === "docs.example.test" ? url : "/");
  //@end
});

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

app.get("/api/posts", (req, res) => res.json(200, { posts: posts.filter((p) => p.status === "published").map(card) }));

app.get("/api/posts/:id", (req, res) => {
  const p = posts.find((x) => x.id === req.params.id);
  if (!p) return res.json(404, { error: "no such post" });
  //@flaw blog-draft-readable
  res.json(200, { post: card(p) });
  //@fixed
  if (p.status !== "published" && !isAdmin(me(req))) return res.json(404, { error: "no such post" });
  res.json(200, { post: card(p) });
  //@end
});

app.post("/api/posts", (req, res) => {
  if (!isAdmin(me(req))) return res.json(403, { error: "admins only" });
  const p = { id: "p" + nextPost++, title: String(req.body.title || "").slice(0, 120), body: String(req.body.body || "").slice(0, 5000), status: "draft", link: "" };
  posts.push(p);
  res.json(201, { post: card(p) });
});

app.post("/api/posts/:id/publish", (req, res) => {
  const u = me(req);
  if (!u) return res.json(401, { error: "sign in first" });
  //@flaw blog-publish-no-role
  const p = posts.find((x) => x.id === req.params.id);
  //@fixed
  if (!isAdmin(u)) return res.json(403, { error: "admins only" });
  const p = posts.find((x) => x.id === req.params.id);
  //@end
  if (!p) return res.json(404, { error: "no such post" });
  p.status = "published";
  res.json(200, { post: card(p) });
});

app.delete("/api/posts/:id", (req, res) => {
  //@flaw blog-delete-no-auth
  const i = posts.findIndex((x) => x.id === req.params.id);
  //@fixed
  if (!isAdmin(me(req))) return res.json(me(req) ? 403 : 401, { error: "admins only" });
  const i = posts.findIndex((x) => x.id === req.params.id);
  //@end
  if (i < 0) return res.json(404, { error: "no such post" });
  posts.splice(i, 1);
  res.json(200, { ok: true });
});

app.listen();
