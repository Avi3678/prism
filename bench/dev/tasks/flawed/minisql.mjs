// A tiny in-memory query layer. Supports:
//   SELECT * FROM <table> [WHERE <cmp> {AND|OR <cmp>}] [ORDER BY <col>] [LIMIT <n>]
// where <cmp> is <operand> {= != < > <= >= LIKE} <operand> and an operand is a column, 'text', a number or ?.
// AND binds tighter than OR. "--" starts a comment. Parameters (?) are bound as values, never parsed.
const TOKEN = /\s*(?:(--[^\n]*)|('(?:[^']|'')*')|(\d+(?:\.\d+)?)|(<=|>=|!=|<>|=|<|>)|([A-Za-z_][A-Za-z0-9_]*)|(\?)|(\*)|(,)|(\()|(\)))/y;

function tokenize(sql) {
  const out = [];
  let pos = 0;
  while (pos < sql.length) {
    TOKEN.lastIndex = pos;
    const m = TOKEN.exec(sql);
    if (!m) { if (/^\s*$/.test(sql.slice(pos))) break; throw new Error("syntax error near: " + sql.slice(pos, pos + 12)); }
    pos = TOKEN.lastIndex;
    if (m[1] !== undefined) continue;
    if (m[2] !== undefined) out.push({ t: "val", v: m[2].slice(1, -1).replace(/''/g, "'") });
    else if (m[3] !== undefined) out.push({ t: "val", v: Number(m[3]) });
    else if (m[4] !== undefined) out.push({ t: "op", v: m[4] });
    else if (m[5] !== undefined) out.push({ t: "word", v: m[5] });
    else if (m[6] !== undefined) out.push({ t: "param" });
    else out.push({ t: "punct", v: m[7] || m[8] || m[9] || m[10] });
  }
  return out;
}

const like = (value, pattern) => new RegExp("^" + String(pattern).replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/%/g, ".*") + "$", "i").test(String(value));

export class Db {
  constructor() { this.tables = {}; }
  table(name, rows) { this.tables[name] = rows; return rows; }
  query(sql, params = []) {
    const toks = tokenize(sql);
    let i = 0;
    let p = 0;
    const kw = (w) => toks[i] && toks[i].t === "word" && toks[i].v.toUpperCase() === w;
    const expect = (w) => { if (!kw(w)) throw new Error("expected " + w); i++; };
    expect("SELECT");
    if (!(toks[i] && toks[i].v === "*")) throw new Error("only SELECT * is supported");
    i++;
    expect("FROM");
    const rows = this.tables[toks[i++]?.v];
    if (!rows) throw new Error("no such table");
    const operand = () => {
      const t = toks[i++];
      if (!t) throw new Error("unexpected end");
      if (t.t === "val") return () => t.v;
      if (t.t === "param") { const v = params[p++]; return () => v; }
      if (t.t === "word") return (row) => row[t.v];
      throw new Error("bad operand");
    };
    const cmp = () => {
      const a = operand();
      let op;
      if (toks[i]?.t === "op") op = toks[i++].v; else if (kw("LIKE")) { op = "LIKE"; i++; } else throw new Error("expected comparison");
      const b = operand();
      return (row) => {
        const x = a(row); const y = b(row);
        switch (op) {
          case "=": return x == y; // eslint-disable-line eqeqeq
          case "!=": case "<>": return x != y; // eslint-disable-line eqeqeq
          case "<": return x < y; case ">": return x > y; case "<=": return x <= y; case ">=": return x >= y;
          default: return like(x, y);
        }
      };
    };
    let test = () => true;
    if (kw("WHERE")) {
      i++;
      const ors = [];
      let ands = [cmp()];
      while (kw("AND") || kw("OR")) {
        const isAnd = kw("AND"); i++;
        const c = cmp();
        if (isAnd) ands.push(c); else { ors.push(ands); ands = [c]; }
      }
      ors.push(ands);
      test = (row) => ors.some((group) => group.every((f) => f(row)));
    }
    let out = rows.filter(test);
    if (kw("ORDER")) { i++; expect("BY"); const col = toks[i++].v; out = [...out].sort((x, y) => (x[col] > y[col] ? 1 : x[col] < y[col] ? -1 : 0)); }
    if (kw("LIMIT")) { i++; out = out.slice(0, Number(toks[i++].v)); }
    if (i < toks.length) throw new Error("unexpected input");
    return out;
  }
}
