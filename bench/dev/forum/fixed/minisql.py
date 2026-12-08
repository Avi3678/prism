"""A tiny in-memory query layer. Supports:
  SELECT * FROM <table> [WHERE <cmp> {AND|OR <cmp>}] [ORDER BY <col>] [LIMIT <n>]
where <cmp> is <operand> {= != < > <= >= LIKE} <operand> and an operand is a column, 'text', a number or ?.
AND binds tighter than OR. "--" starts a comment. Parameters (?) are bound as values, never parsed."""
import re

TOKEN = re.compile(r"\s*(?:(--[^\n]*)|('(?:[^']|'')*')|(\d+(?:\.\d+)?)|(<=|>=|!=|<>|=|<|>)|([A-Za-z_][A-Za-z0-9_]*)|(\?)|(\*)|(,)|(\()|(\)))")


def tokenize(sql):
    out, pos = [], 0
    while pos < len(sql):
        m = TOKEN.match(sql, pos)
        if not m:
            if sql[pos:].strip() == "":
                break
            raise ValueError("syntax error near: " + sql[pos:pos + 12])
        pos = m.end()
        g = m.groups()
        if g[0] is not None:
            continue
        if g[1] is not None:
            out.append(("val", g[1][1:-1].replace("''", "'")))
        elif g[2] is not None:
            out.append(("val", float(g[2]) if "." in g[2] else int(g[2])))
        elif g[3] is not None:
            out.append(("op", g[3]))
        elif g[4] is not None:
            out.append(("word", g[4]))
        elif g[5] is not None:
            out.append(("param", None))
        else:
            out.append(("punct", g[6] or g[7] or g[8] or g[9]))
    return out


def _like(value, pattern):
    rx = "^" + re.escape(str(pattern)).replace("%", ".*") + "$"
    return re.match(rx, str(value), re.I | re.S) is not None


class Db:
    def __init__(self):
        self.tables = {}

    def table(self, name, rows):
        self.tables[name] = rows
        return rows

    def query(self, sql, params=()):
        toks = tokenize(sql)
        st = {"i": 0, "p": 0}

        def peek():
            return toks[st["i"]] if st["i"] < len(toks) else (None, None)

        def kw(w):
            t, v = peek()
            return t == "word" and v.upper() == w

        def expect(w):
            if not kw(w):
                raise ValueError("expected " + w)
            st["i"] += 1

        def nxt():
            if st["i"] >= len(toks):
                raise ValueError("unexpected end")
            t = toks[st["i"]]
            st["i"] += 1
            return t

        expect("SELECT")
        if nxt()[1] != "*":
            raise ValueError("only SELECT * is supported")
        expect("FROM")
        rows = self.tables.get(nxt()[1])
        if rows is None:
            raise ValueError("no such table")

        def operand():
            t, v = nxt()
            if t == "val":
                return lambda row: v
            if t == "param":
                val = params[st["p"]]
                st["p"] += 1
                return lambda row: val
            if t == "word":
                return lambda row: row.get(v)
            raise ValueError("bad operand")

        def cmp():
            a = operand()
            t, v = peek()
            if t == "op":
                st["i"] += 1
                op = v
            elif kw("LIKE"):
                st["i"] += 1
                op = "LIKE"
            else:
                raise ValueError("expected comparison")
            b = operand()

            def run(row):
                x, y = a(row), b(row)
                if op == "=":
                    return x == y or str(x) == str(y)
                if op in ("!=", "<>"):
                    return not (x == y or str(x) == str(y))
                if op == "LIKE":
                    return _like(x, y)
                try:
                    return {"<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op]
                except TypeError:
                    return False
            return run

        test = lambda row: True
        if kw("WHERE"):
            st["i"] += 1
            ors, ands = [], [cmp()]
            while kw("AND") or kw("OR"):
                is_and = kw("AND")
                st["i"] += 1
                c = cmp()
                if is_and:
                    ands.append(c)
                else:
                    ors.append(ands)
                    ands = [c]
            ors.append(ands)
            test = lambda row: any(all(f(row) for f in g) for g in ors)
        out = [r for r in rows if test(r)]
        if kw("ORDER"):
            st["i"] += 1
            expect("BY")
            col = nxt()[1]
            out = sorted(out, key=lambda r: str(r.get(col)))
        if kw("LIMIT"):
            st["i"] += 1
            out = out[: int(nxt()[1])]
        if st["i"] < len(toks):
            raise ValueError("unexpected input")
        return out
