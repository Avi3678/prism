"""Live test runs: the queue, the dispatcher that starts a runner per run, and where outcomes are stored."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Awaitable, Callable, Literal, Protocol

from pydantic import BaseModel

from prism_scanner.findings import Finding
from prism_scanner.lifecycle import Previous, transitions
from prism_scanner.signing import sign

JOB_TTL_S = 300
CALLBACK_TTL_S = 70 * 60
STALE_AFTER_S = 1800
VISIBILITY_S = 900


class RunJob(BaseModel):
    run_id: str
    workspace_id: str
    kind: str
    database_id: str | None = None
    target_id: str | None = None
    target_url: str | None = None
    base_url: str | None = None  # the target's saved address, when an automatic run attacks a pull request's preview instead
    mode: str = "quick"
    checks: list[dict] = []
    recordings: dict[str, dict] = {}
    caps: dict = {}
    callback_url: str
    secrets_url: str = ""
    expires_at: int


class JobSecrets(BaseModel):
    dsn: str | None = None
    accounts: dict[str, dict] = {}
    model_provider: str | None = None
    model_key: str | None = None
    headers: dict[str, str] = {}  # sent by every engine, like a Vercel protection bypass
    model_id: str | None = None  # the local command only; the hosted product uses each provider's default
    model_endpoint: str | None = None
    model_env: dict[str, str] = {}  # e2e login and key variables, engines.models.FORWARD only


class RunOutcome(BaseModel):
    status: Literal["done", "failed"]
    findings: list[Finding]
    results: list[dict]
    machine_seconds: int
    error: str | None
    summary: dict
    recordings: dict[str, dict] = {}
    closable_kinds: list[str] | None = None  # None: every earlier finding of this owner may be closed


Launch = Callable[[str], Awaitable[str]]


def callback_key(secret: str, run_id: str) -> str:
    """The only key a runner gets: it can sign this one run's outcome and nothing else (never the master secret)."""
    return sign(f"cb:{run_id}", secret)


class RunStore(Protocol):
    def claim(self) -> tuple[int, dict] | None: ...
    def ack(self, msg_id: int) -> None: ...
    def set_run(self, run_id: str, **fields) -> None: ...
    def running_count(self) -> int: ...
    def stale_running(self, older_than_s: int) -> list[str]: ...
    def secret(self, secret_id: str) -> str | None: ...
    def database(self, database_id: str) -> dict | None: ...
    def run(self, run_id: str) -> dict | None: ...
    def save_outcome(self, run: dict, outcome: RunOutcome) -> None: ...
    def mark_starting(self, run_id: str, msg_id: int) -> bool: ...
    def job_inputs(self, run: dict) -> dict: ...
    def add_progress(self, run_id: str, text: str) -> bool: ...
    def set_media(self, run_id: str, key: str, path: str) -> None: ...
    def take_secrets(self, run_id: str) -> "JobSecrets | None": ...
    def finish(self, run_id: str, outcome: RunOutcome) -> tuple[bool, int | None]: ...


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def dispatch_once(store: RunStore, launch: Launch, secret: str, callback_url: str, max_running: int, enabled: bool) -> int:
    """Start at most one queued run. Returns 1 when a runner was launched."""
    if not enabled or store.running_count() >= max_running:
        return 0
    claimed = store.claim()
    if not claimed:
        return 0
    msg_id, run = claimed
    if run.get("status") != "queued":
        store.ack(msg_id)  # redelivered after the visibility timeout, or cancelled: never start a second runner
        return 0
    inputs = store.job_inputs(run)
    if inputs.get("error"):
        store.set_run(run["id"], status="failed", error=inputs["error"], finished_at=_now())
        store.ack(msg_id)
        return 0
    base = callback_url.rstrip("/")
    job = RunJob(run_id=run["id"], workspace_id=run["workspace_id"], kind=run["kind"], database_id=run.get("database_id"),
                 target_id=run.get("target_id"), target_url=inputs.get("target_url"), base_url=inputs.get("base_url"), mode=run.get("mode") or "quick",
                 checks=inputs.get("checks", []), recordings=inputs.get("recordings", {}), caps=inputs.get("caps", {}),
                 callback_url=f"{base}/{run['id']}/result", secrets_url=f"{base}/{run['id']}/secrets",
                 expires_at=int(time.time()) + JOB_TTL_S)
    text = job.model_dump_json()
    envelope = json.dumps({"job": text, "signature": sign(text, secret)})
    # Mark it running first, so a crash after the machine starts can never lead to a second machine.
    if not store.mark_starting(run["id"], msg_id):
        store.ack(msg_id)
        return 0
    try:
        machine_id = await launch(envelope)
    except Exception:
        store.set_run(run["id"], status="failed", error="The test machine could not start.", finished_at=_now())
        store.ack(msg_id)
        return 0
    store.set_run(run["id"], machine_id=machine_id)
    return 1


def fetch_secrets(store: RunStore, run_id: str) -> JobSecrets | None:
    """Hands a running run its secrets exactly once; any later request gets nothing."""
    run = store.run(run_id)
    if not run or run.get("status") != "running":
        return None
    return store.take_secrets(run_id)


def sweep_stale(store: RunStore, older_than_s: int = STALE_AFTER_S) -> int:
    ids = store.stale_running(older_than_s)
    for run_id in ids:
        run = store.run(run_id) or {}
        store.set_run(run_id, status="failed", error="The test machine stopped without reporting back.", finished_at=_now())
        if run.get("msg_id") is not None:
            store.ack(run["msg_id"])
    return len(ids)


def complete(store: RunStore, run_id: str, outcome: RunOutcome) -> bool:
    """Store a runner's outcome exactly once: the claim, the results and the status change happen together."""
    done, msg_id = store.finish(run_id, outcome)
    if done and msg_id is not None:
        store.ack(msg_id)
    return done


class MemoryRunStore:
    def __init__(self) -> None:
        self.runs: dict[str, dict] = {}
        self.databases: dict[str, dict] = {}
        self.secrets: dict[str, str] = {}
        self.queue: list[tuple[int, str]] = []
        self.acked: list[int] = []
        self.results: dict[str, list[dict]] = {}
        self.db_findings: dict[str, dict[str, dict]] = {}
        self.targets: dict[str, dict] = {}
        self.job_secrets: dict[str, JobSecrets] = {}
        self.checks: list[dict] = []
        self.recordings: dict[tuple[str, str], dict] = {}
        self.target_findings: dict[str, dict[str, dict]] = {}

    def claim(self):
        if not self.queue:
            return None
        msg_id, run_id = self.queue.pop(0)
        return msg_id, self.runs[run_id]

    def ack(self, msg_id):
        self.acked.append(msg_id)

    def set_run(self, run_id, **fields):
        if "started_at" in fields:
            fields["started_at_s"] = time.time()
        self.runs.setdefault(run_id, {"id": run_id}).update(fields)

    def running_count(self):
        return sum(1 for r in self.runs.values() if r.get("status") == "running")

    def stale_running(self, older_than_s):
        cut = time.time() - older_than_s
        return [r["id"] for r in self.runs.values() if r.get("status") == "running" and r.get("started_at_s", time.time()) < cut]

    def secret(self, secret_id):
        return self.secrets.get(secret_id)

    def database(self, database_id):
        return self.databases.get(database_id)

    def run(self, run_id):
        return self.runs.get(run_id)

    def job_inputs(self, run):
        if run.get("database_id"):
            db = self.databases.get(run["database_id"])
            secret = self.secrets.get(db["secret_id"]) if db else None
            if not secret:
                return {"error": "The database login could not be read. Add the database again."}
            self.job_secrets.setdefault(run["id"], JobSecrets(dsn=secret))
            return {}
        t = self.targets.get(run.get("target_id") or "")
        if not t:
            return {"error": "The target was removed."}
        # A recording is used only while it matches the check's current content hash (an edited attack file records again).
        hashes = {c["id"]: c.get("content_hash") for c in self.checks}
        recs = {cid: r for (cid, tid), r in self.recordings.items() if tid == t["id"] and cid in hashes and r.get("content_hash") == hashes[cid]}
        if run.get("kind") == "load":
            chk = next((c for c in self.checks if c["id"] == run.get("check_id")), None)
            if not chk:
                return {"error": "The check was removed."}
            return {"target_url": t["url"], "checks": [chk], "recordings": {k: v for k, v in recs.items() if k == chk["id"]}, "caps": run.get("caps", {})}
        # Checks written in the workspace run everywhere. An app linked to a repository skips the attack files of other repositories.
        repo = t.get("repository_id")
        mine = [c for c in self.checks if c.get("source", "manual") == "manual" or not repo or c.get("repository_id") == repo]
        return {"target_url": run.get("url_override") or t["url"], "base_url": t["url"], "checks": mine,
                "recordings": {k: v for k, v in recs.items() if k in {c["id"] for c in mine}}, "caps": run.get("caps", {})}

    def take_secrets(self, run_id):
        return self.job_secrets.pop(run_id, None)

    def add_progress(self, run_id, text):
        run = self.runs.get(run_id)
        if not run or run.get("status") != "running":
            return True
        run.setdefault("progress", []).append({"at": time.time(), "text": text})
        run["progress"] = run["progress"][-200:]
        return bool(run.get("stop_requested"))

    def set_media(self, run_id, key, path):
        self.runs.setdefault(run_id, {}).setdefault("media", {})[key] = path

    def old_media(self, days):
        return []

    def mark_starting(self, run_id, msg_id):
        run = self.runs.get(run_id)
        if not run or run.get("status") != "queued":
            return False
        self.set_run(run_id, status="running", started_at=_now(), msg_id=msg_id)
        return True

    def finish(self, run_id, outcome):
        run = self.runs.get(run_id)
        if not run or run.get("status") != "running":
            return False, None
        self.save_outcome(run, outcome)
        self.set_run(run_id, status=outcome.status, error=outcome.error, finished_at=_now(), machine_seconds=outcome.machine_seconds,
                     summary=outcome.summary)
        return True, run.get("msg_id")

    def save_outcome(self, run, outcome):
        self.results[run["id"]] = outcome.results
        if run.get("database_id"):
            current = self.db_findings.setdefault(run["database_id"], {})
            prev = [Previous(fp, f["status"]) for fp, f in current.items()]
            statuses = transitions(prev, {f.fingerprint for f in outcome.findings})
            for f in outcome.findings:
                current[f.fingerprint] = {"finding": f, "status": statuses.get(f.fingerprint, current.get(f.fingerprint, {}).get("status", "new"))}
            for fp, st in statuses.items():
                if st == "fixed" and fp in current:
                    current[fp]["status"] = "fixed"
        if run.get("target_id"):
            current = self.target_findings.setdefault(run["target_id"], {})
            prev = [Previous(fp, f["status"]) for fp, f in current.items()]
            statuses = transitions(prev, {f.fingerprint for f in outcome.findings})
            for f in outcome.findings:
                current[f.fingerprint] = {"finding": f, "status": statuses.get(f.fingerprint, current.get(f.fingerprint, {}).get("status", "new"))}
            for fp, st in statuses.items():
                closable = outcome.closable_kinds is None or current.get(fp, {}).get("finding") is None or current[fp]["finding"].kind in outcome.closable_kinds
                if st == "fixed" and fp in current and closable:
                    current[fp]["status"] = "fixed"
            for cid, rec in outcome.recordings.items():
                self.recordings[(cid, run["target_id"])] = rec


RUN_FIELDS = {"status", "machine_id", "started_at", "finished_at", "machine_seconds", "summary", "error", "msg_id", "progress", "media"}


class PostgresRunStore:
    """Runs in the scanner with DATABASE_URL (the postgres role), so it can read pgmq and Vault directly."""

    def __init__(self, dsn: str) -> None:
        import psycopg
        from psycopg.rows import dict_row
        self._connect = lambda: psycopg.connect(dsn, autocommit=True, row_factory=dict_row)
        self._msg: dict[str, int] = {}

    def claim(self):
        with self._connect() as c:
            msg = c.execute("select msg_id, message from pgmq.read('test_runs', %s, 1)", [VISIBILITY_S]).fetchone()
            if not msg:
                return None
            run = c.execute("select * from test_runs where id = %s", [msg["message"]["run_id"]]).fetchone()
        if not run:
            self.ack(msg["msg_id"])
            return None
        run = {**run, "id": str(run["id"]), "workspace_id": str(run["workspace_id"]),
               "database_id": str(run["database_id"]) if run.get("database_id") else None,
               "target_id": str(run["target_id"]) if run.get("target_id") else None,
               "check_id": str(run["check_id"]) if run.get("check_id") else None}
        return msg["msg_id"], run

    def ack(self, msg_id):
        with self._connect() as c:
            c.execute("select pgmq.delete('test_runs', %s::bigint)", [msg_id])

    def set_run(self, run_id, **fields):
        unknown = set(fields) - RUN_FIELDS
        if unknown:
            raise ValueError(f"unknown run fields: {sorted(unknown)}")
        if "msg_id" in fields:
            self._msg[run_id] = fields.pop("msg_id")
            fields["summary"] = {**fields.get("summary", {}), "msg_id": self._msg[run_id]}
        if "summary" in fields:
            fields["summary"] = json.dumps(fields["summary"])
        if not fields:
            return
        cols = ", ".join(f"{k} = %s" for k in fields)
        with self._connect() as c:
            c.execute(f"update test_runs set {cols} where id = %s", [*fields.values(), run_id])

    def running_count(self):
        with self._connect() as c:
            return c.execute("select count(*) as n from test_runs where status = 'running'").fetchone()["n"]

    def stale_running(self, older_than_s):
        with self._connect() as c:
            rows = c.execute("select id from test_runs where status = 'running' and started_at < now() - make_interval(secs => %s)",
                             [older_than_s]).fetchall()
        return [str(r["id"]) for r in rows]

    def secret(self, secret_id):
        with self._connect() as c:
            row = c.execute("select decrypted_secret from vault.decrypted_secrets where id = %s", [secret_id]).fetchone()
        return row["decrypted_secret"] if row else None

    def database(self, database_id):
        with self._connect() as c:
            row = c.execute("select id, secret_id, host from databases where id = %s", [database_id]).fetchone()
        return {**row, "secret_id": str(row["secret_id"])} if row else None

    def run(self, run_id):
        with self._connect() as c:
            row = c.execute("select * from test_runs where id = %s", [run_id]).fetchone()
        if not row:
            return None
        msg_id = (row.get("summary") or {}).get("msg_id")
        return {**row, "id": str(row["id"]), "workspace_id": str(row["workspace_id"]), "msg_id": msg_id,
                "database_id": str(row["database_id"]) if row.get("database_id") else None}

    def job_inputs(self, run):
        with self._connect() as c:
            if run.get("database_id"):
                return {} if c.execute("select 1 from databases where id = %s", [run["database_id"]]).fetchone() else {"error": "The database was removed."}
            t = c.execute("select id, url, repository_id from targets where id = %s", [run["target_id"]]).fetchone()
            if not t:
                return {"error": "The target was removed."}
            if run.get("kind") == "load":
                row = c.execute("""select r.caps, k.id, k.sentence, k.kind, k.users, k.content_hash, k.source
                                   from test_runs r left join checks k on k.id = r.check_id where r.id = %s""", [run["id"]]).fetchone()
                if not row or not row["id"]:
                    return {"error": "The check was removed."}
                rec = c.execute("""select actions from check_recordings where check_id = %s and target_id = %s and status = 'ok'
                                   and content_hash is not distinct from %s""", [row["id"], t["id"], row["content_hash"]]).fetchone()
                chk = {"id": str(row["id"]), "sentence": row["sentence"], "kind": row["kind"], "users": row["users"],
                       "content_hash": row["content_hash"], "source": row["source"]}
                return {"target_url": t["url"], "caps": row["caps"] or {}, "checks": [chk], "recordings": {chk["id"]: rec["actions"]} if rec else {}}
            # Checks written in the workspace run everywhere. An app linked to a repository skips the attack files of other repositories.
            checks = c.execute("""select id, sentence, kind, users, content_hash, source from checks
                                  where workspace_id = %s and kind in ('access', 'abuse')
                                    and (source = 'manual' or %s::uuid is null or repository_id = %s::uuid)
                                  order by created_at limit 10""", [run["workspace_id"], t["repository_id"], t["repository_id"]]).fetchall()
            # A recording is used only while it matches the check's current content hash (an edited attack file records again).
            recs = c.execute("""select r.check_id, r.actions from check_recordings r join checks k on k.id = r.check_id
                                where r.target_id = %s and r.status = 'ok' and r.content_hash is not distinct from k.content_hash""", [t["id"]]).fetchall()
            row = c.execute("select caps, url_override from test_runs where id = %s", [run["id"]]).fetchone()
            caps = row["caps"]
        return {"target_url": row["url_override"] or t["url"], "base_url": t["url"], "caps": caps or {},
                "checks": [{"id": str(x["id"]), "sentence": x["sentence"], "kind": x["kind"], "users": x["users"],
                            "content_hash": x["content_hash"], "source": x["source"]} for x in checks],
                "recordings": {str(r["check_id"]): r["actions"] for r in recs}}

    def take_secrets(self, run_id):
        with self._connect() as c:
            with c.transaction():
                run = c.execute("""update test_runs set secrets_fetched_at = now()
                                   where id = %s and status = 'running' and secrets_fetched_at is null returning *""", [run_id]).fetchone()
                if not run:
                    return None
                read = lambda sid: (c.execute("select decrypted_secret from vault.decrypted_secrets where id = %s", [sid]).fetchone() or {}).get("decrypted_secret")
                if run.get("database_id"):
                    db = c.execute("select secret_id from databases where id = %s", [run["database_id"]]).fetchone()
                    return JobSecrets(dsn=read(db["secret_id"]) if db else None)
                accounts = {}
                for a in c.execute("select label, sign_in_url, secret_id from target_accounts where target_id = %s", [run["target_id"]]).fetchall():
                    creds = json.loads(read(a["secret_id"]) or "{}")
                    accounts[a["label"]] = {"sign_in_url": a["sign_in_url"], "username": creds.get("username"), "password": creds.get("password")}
                key = c.execute("select provider, secret_id from workspace_secrets where workspace_id = %s and kind = 'model_key'",
                                [run["workspace_id"]]).fetchone()
                t = c.execute("select bypass_secret_id from targets where id = %s", [run["target_id"]]).fetchone()
                bypass = read(t["bypass_secret_id"]) if t and t.get("bypass_secret_id") else None
                headers = {"x-vercel-protection-bypass": bypass, "x-vercel-set-bypass-cookie": "true"} if bypass else {}
                return JobSecrets(accounts=accounts, model_provider=key["provider"] if key else None, model_key=read(key["secret_id"]) if key else None,
                                  headers=headers)

    def add_progress(self, run_id, text):
        with self._connect() as c:
            row = c.execute("""update test_runs set progress = (progress || jsonb_build_array(jsonb_build_object('at', now(), 'text', %s::text)))
                               where id = %s and status = 'running' returning stop_requested_at""", [text, run_id]).fetchone()
            if row:
                c.execute("""update test_runs set progress = (select coalesce(jsonb_agg(e), '[]'::jsonb) from
                               (select e from jsonb_array_elements(progress) e offset greatest(jsonb_array_length(progress) - 200, 0)) s) where id = %s""", [run_id])
        return row is None or row["stop_requested_at"] is not None

    def set_media(self, run_id, key, path):
        with self._connect() as c:
            c.execute("update test_runs set media = media || jsonb_build_object(%s::text, %s::text) where id = %s", [key, path, run_id])

    def old_media(self, days):
        with self._connect() as c:
            # RETURNING sees the new row, so read the old media in a CTE first.
            rows = c.execute("""with old as (select id, media from test_runs where media <> '{}'::jsonb and finished_at < now() - make_interval(days => %s) for update)
                                update test_runs t set media = '{}'::jsonb from old where t.id = old.id
                                returning (select coalesce(array_agg(v), '{}') from jsonb_each_text(old.media) as m(k, v)) as paths""", [days]).fetchall()
        return [p for r in rows for p in (r["paths"] or [])]

    def mark_starting(self, run_id, msg_id):
        with self._connect() as c:
            row = c.execute("""update test_runs set status = 'running', started_at = now(),
                                 summary = summary || jsonb_build_object('msg_id', %s::bigint)
                               where id = %s and status = 'queued' returning id""", [msg_id, run_id]).fetchone()
        return row is not None

    def finish(self, run_id, outcome):
        with self._connect() as c:
            with c.transaction():
                row = c.execute("select * from test_runs where id = %s and status = 'running' for update", [run_id]).fetchone()
                if not row:
                    return False, None
                msg_id = (row.get("summary") or {}).get("msg_id")
                run = {"id": str(row["id"]), "workspace_id": str(row["workspace_id"]),
                       "database_id": str(row["database_id"]) if row.get("database_id") else None,
                       "target_id": str(row["target_id"]) if row.get("target_id") else None}
                self._save(c, run, outcome)
                c.execute("""update test_runs set status = %s, error = %s, finished_at = now(), machine_seconds = %s, summary = %s
                             where id = %s""", [outcome.status, outcome.error, outcome.machine_seconds, json.dumps(outcome.summary), run_id])
        return True, msg_id

    def save_outcome(self, run, outcome):
        with self._connect() as c:
            with c.transaction():
                self._save(c, run, outcome)

    def _save(self, c, run, outcome):
        # An attack file can be removed while its run is still going. Results and recordings of a check that is gone must not fail the save.
        ids = sorted({str(r["check_id"]) for r in outcome.results if r.get("check_id")} | set(outcome.recordings))
        alive = {str(r["id"]) for r in c.execute("select id from checks where id = any(%s::uuid[]) for share", [ids]).fetchall()} if ids else set()
        for r in outcome.results:
            check_id = r.get("check_id") if r.get("check_id") in alive else None
            c.execute("insert into test_results (run_id, workspace_id, check_id, engine, outcome, title, detail) values (%s,%s,%s,%s,%s,%s,%s)",
                      [run["id"], run["workspace_id"], check_id, r["engine"], r["outcome"], r["title"], json.dumps(r.get("detail", {}))])
        for column in ("database_id", "target_id"):
            owner = run.get(column)
            if not owner:
                continue
            prev = c.execute(f"select fingerprint, status, kind from findings where {column} = %s", [owner]).fetchall()
            kinds = {p["fingerprint"]: p["kind"] for p in prev}
            statuses = transitions([Previous(p["fingerprint"], p["status"]) for p in prev], {f.fingerprint for f in outcome.findings})
            for f in outcome.findings:
                c.execute(
                    f"""insert into findings (workspace_id, {column}, run_id, fingerprint, lane, kind, title, impact, severity, proven,
                         proof_level, proofs, locations, fix, status)
                       values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                       on conflict ({column}, fingerprint) where {column} is not null do update set
                         title = excluded.title, impact = excluded.impact, severity = excluded.severity, proven = excluded.proven,
                         proof_level = excluded.proof_level, proofs = excluded.proofs,
                         fix = excluded.fix, run_id = excluded.run_id, status = coalesce(%s, findings.status), updated_at = now()""",
                    [run["workspace_id"], owner, run["id"], f.fingerprint, f.lane, f.kind, f.title, f.impact, f.severity, f.proven,
                     f.proof_level, json.dumps([p.model_dump() for p in f.proofs]), "[]", f.fix, statuses.get(f.fingerprint, "new"),
                     statuses.get(f.fingerprint)])
            for fp, st in statuses.items():
                if st == "fixed" and (outcome.closable_kinds is None or kinds.get(fp) in outcome.closable_kinds):
                    c.execute(f"update findings set status = 'fixed', updated_at = now() where {column} = %s and fingerprint = %s", [owner, fp])
            if column == "database_id":
                c.execute("update databases set last_checked_at = now() where id = %s", [owner])
        if run.get("target_id"):
            for cid, rec in outcome.recordings.items():
                if cid not in alive:
                    continue
                c.execute("""insert into check_recordings (workspace_id, check_id, target_id, actions, routes, status, recorded_at, content_hash)
                             values (%s,%s,%s,%s,%s,'ok',now(),%s)
                             on conflict (check_id, target_id) do update set actions = excluded.actions, routes = excluded.routes,
                               status = 'ok', recorded_at = now(), content_hash = excluded.content_hash""",
                          [run["workspace_id"], cid, run["target_id"], json.dumps(rec), rec.get("routes", []), rec.get("content_hash")])
