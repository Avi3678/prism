from __future__ import annotations

import json
from typing import Protocol

from snare_scanner.findings import Finding
from snare_scanner.lifecycle import Previous


class Store(Protocol):
    def set_scan(self, scan_id: str, **fields) -> None: ...
    def previous(self, repository_id: str) -> list[Previous]: ...
    def upsert_findings(self, job, findings: list[Finding], statuses: dict[str, str], tags: dict | None = None) -> None: ...
    def set_session(self, session_id: str, **fields) -> None: ...
    def baseline(self, repository_id: str) -> set[str]: ...
    def add_session_findings(self, session_id: str, workspace_id: str, findings: list[Finding]) -> None: ...
    def agent_tags(self, repository_id: str, fingerprints: set[str]) -> dict[str, tuple[str, str | None, str]]: ...
    def loop_events(self, workspace_id: str, refs: list[str]) -> list[dict]: ...
    def autonomy_settings(self, repository_id: str): ...
    def agent_history(self, repository_id: str, agent: str, exclude: str | None) -> list[dict]: ...
    def audit(self, workspace_id: str, action: str, target: str, detail: dict) -> None: ...
    def sync_attacks(self, workspace_id: str, repository_id: str, attacks: list[dict], errors: list[dict]) -> dict: ...


SESSION_FIELDS = {"agent", "model", "detected_by", "task", "files", "reach", "rule_results", "status", "verdict", "summary", "error", "finished_at", "live_plan", "loop_rounds", "loop_caught", "loop_fixed"}
JSON_FIELDS = {"files", "reach", "rule_results"}


def _check_session_fields(fields: dict) -> None:
    unknown = set(fields) - SESSION_FIELDS
    if unknown:
        raise ValueError(f"unknown session fields: {sorted(unknown)}")


class MemoryStore:
    def __init__(self, previous: dict[str, list[Previous]] | None = None) -> None:
        self.scans: dict[str, dict] = {}
        self._previous = previous or {}
        self.findings: list[Finding] = []
        self.statuses: dict[str, str] = {}
        self.sessions: dict[str, dict] = {}
        self.session_findings: dict[str, list[Finding]] = {}
        self.tags: dict = {}
        self.applied_tags: dict = {}
        self.loop: list[dict] = []
        self.autonomy: dict = {}
        self.history: dict = {}
        self.audit_log: list[dict] = []
        self.file_checks: dict[str, dict[str, dict]] = {}
        self.attack_errors: dict[str, list[dict]] = {}
        self.stale_recordings: list[str] = []

    def set_scan(self, scan_id: str, **fields) -> None:
        self.scans.setdefault(scan_id, {}).update(fields)

    def previous(self, repository_id: str) -> list[Previous]:
        return self._previous.get(repository_id, [])

    def upsert_findings(self, job, findings, statuses, tags=None) -> None:
        self.findings = findings
        self.statuses = statuses
        self.applied_tags = tags or {}

    def set_session(self, session_id: str, **fields) -> None:
        _check_session_fields(fields)
        self.sessions.setdefault(session_id, {}).update(fields)

    def baseline(self, repository_id: str) -> set[str]:
        return {p.fingerprint for p in self._previous.get(repository_id, []) if p.status != "fixed"}

    def add_session_findings(self, session_id: str, workspace_id: str, findings: list[Finding]) -> None:
        self.session_findings[session_id] = list(findings)

    def agent_tags(self, repository_id: str, fingerprints: set[str]) -> dict:
        return {fp: t for fp, t in self.tags.items() if fp in fingerprints}

    def loop_events(self, workspace_id: str, refs: list[str]) -> list[dict]:
        return [e for e in self.loop if e["session_ref"] in refs]

    def autonomy_settings(self, repository_id: str):
        from snare_scanner.autonomy import Settings
        return self.autonomy.get(repository_id, Settings())

    def agent_history(self, repository_id: str, agent: str, exclude: str | None) -> list[dict]:
        return list(self.history.get((repository_id, agent), []))

    def audit(self, workspace_id: str, action: str, target: str, detail: dict) -> None:
        self.audit_log.append({"workspace_id": workspace_id, "action": action, "target": target, "detail": detail})

    def sync_attacks(self, workspace_id: str, repository_id: str, attacks: list[dict], errors: list[dict]) -> dict:
        current = self.file_checks.setdefault(repository_id, {})
        counts = {"added": 0, "changed": 0, "removed": 0, "unchanged": 0}
        for a in attacks:
            old = current.get(a["path"])
            if old is None:
                current[a["path"]] = {**a, "id": f"file:{repository_id}:{a['path']}", "workspace_id": workspace_id}
                counts["added"] += 1
            elif old["content_hash"] == a["content_hash"]:
                counts["unchanged"] += 1
            else:
                old.update(a)
                self.stale_recordings.append(old["id"])
                counts["changed"] += 1
        # A file that could not be read keeps its last good check; only a file that is gone removes its check.
        keep = {a["path"] for a in attacks} | {e["path"] for e in errors}
        for path in [p for p in current if p not in keep]:
            del current[path]
            counts["removed"] += 1
        self.attack_errors[repository_id] = errors
        return counts


SCAN_FIELDS = {"status", "engines", "commit_sha", "error", "finished_at"}


class PostgresStore:
    def __init__(self, dsn: str) -> None:
        import psycopg
        self._connect = lambda: psycopg.connect(dsn, autocommit=True)

    def set_scan(self, scan_id: str, **fields) -> None:
        unknown = set(fields) - SCAN_FIELDS
        if unknown:
            raise ValueError(f"unknown scan fields: {sorted(unknown)}")
        if "engines" in fields:
            fields["engines"] = json.dumps(fields["engines"])
        cols = ", ".join(f"{k} = %s" for k in fields)
        with self._connect() as c:
            c.execute(f"update scans set {cols} where id = %s", [*fields.values(), scan_id])

    def previous(self, repository_id: str) -> list[Previous]:
        with self._connect() as c:
            rows = c.execute("select fingerprint, status from findings where repository_id = %s", [repository_id]).fetchall()
        return [Previous(fp, st) for fp, st in rows]

    def set_session(self, session_id: str, **fields) -> None:
        _check_session_fields(fields)
        for k in JSON_FIELDS & set(fields):
            fields[k] = json.dumps(fields[k])
        cols = ", ".join(f"{k} = %s" for k in fields)
        with self._connect() as c:
            c.execute(f"update agent_sessions set {cols} where id = %s", [*fields.values(), session_id])

    def baseline(self, repository_id: str) -> set[str]:
        with self._connect() as c:
            rows = c.execute("select fingerprint from findings where repository_id = %s and status <> 'fixed'", [repository_id]).fetchall()
        return {r[0] for r in rows}

    def add_session_findings(self, session_id: str, workspace_id: str, findings: list[Finding]) -> None:
        with self._connect() as c:
            for f in findings:
                c.execute("""insert into session_findings (session_id, workspace_id, fingerprint, severity, title, data)
                             values (%s,%s,%s,%s,%s,%s) on conflict (session_id, fingerprint) do nothing""",
                          [session_id, workspace_id, f.fingerprint, f.severity, f.title, f.model_dump_json()])

    def autonomy_settings(self, repository_id: str):
        from snare_scanner.autonomy import Settings
        with self._connect() as c:
            r = c.execute("""select autonomy_on, autonomy_max_level, autonomy_never_paths, autonomy_reviewers from repositories where id = %s""",
                          [repository_id]).fetchone()
        if not r:
            return Settings()
        return Settings(on=bool(r[0]), max_level=int(r[1] or 0), never_paths=list(r[2] or []), reviewers=list(r[3] or []))

    def agent_history(self, repository_id: str, agent: str, exclude: str | None) -> list[dict]:
        with self._connect() as c:
            rows = c.execute("""select verdict, loop_caught, loop_fixed from agent_sessions
                                where repository_id = %s and agent = %s and status = 'done' and id is distinct from %s
                                order by created_at desc limit 100""", [repository_id, agent, exclude]).fetchall()
        return [{"verdict": r[0], "loop_caught": r[1], "loop_fixed": r[2]} for r in rows]

    def audit(self, workspace_id: str, action: str, target: str, detail: dict) -> None:
        with self._connect() as c:
            c.execute("insert into audit_events (workspace_id, actor, action, target, detail) values (%s, 'snare', %s, %s, %s)",
                      [workspace_id, action, target, json.dumps(detail)])

    def sync_attacks(self, workspace_id: str, repository_id: str, attacks: list[dict], errors: list[dict]) -> dict:
        counts = {"added": 0, "changed": 0, "removed": 0, "unchanged": 0}
        with self._connect() as c:
            with c.transaction():
                # One sync per repository at a time, so two pushes cannot interleave.
                c.execute("select pg_advisory_xact_lock(hashtext(%s))", [f"attacks:{repository_id}"])
                rows = c.execute("select id, source_path, content_hash from checks where repository_id = %s and source = 'file'", [repository_id]).fetchall()
                current = {path: (check_id, digest) for check_id, path, digest in rows}
                for a in attacks:
                    old = current.get(a["path"])
                    if old is None:
                        c.execute("""insert into checks (workspace_id, repository_id, sentence, kind, users, source, source_path, content_hash)
                                     values (%s,%s,%s,%s,%s,'file',%s,%s)
                                     on conflict (repository_id, source_path) where source = 'file' do nothing""",
                                  [workspace_id, repository_id, a["sentence"], a["kind"], a["users"], a["path"], a["content_hash"]])
                        counts["added"] += 1
                    elif old[1] == a["content_hash"]:
                        counts["unchanged"] += 1
                    else:
                        c.execute("update checks set sentence = %s, kind = %s, users = %s, content_hash = %s where id = %s",
                                  [a["sentence"], a["kind"], a["users"], a["content_hash"], old[0]])
                        c.execute("update check_recordings set status = 'stale' where check_id = %s", [old[0]])
                        counts["changed"] += 1
                # A file that could not be read keeps its last good check; only a file that is gone removes its check.
                keep = {a["path"] for a in attacks} | {e["path"] for e in errors}
                gone = [check_id for path, (check_id, _) in current.items() if path not in keep]
                if gone:
                    c.execute("delete from checks where id = any(%s)", [gone])
                counts["removed"] = len(gone)
                c.execute("update repositories set attack_errors = %s, attacks_synced_at = now() where id = %s", [json.dumps(errors), repository_id])
        return counts

    def loop_events(self, workspace_id: str, refs: list[str]) -> list[dict]:
        if not refs:
            return []
        with self._connect() as c:
            rows = c.execute("""select session_ref, round, outcome, findings from loop_events
                                where workspace_id = %s and session_ref = any(%s) order by session_ref, round, created_at""", [workspace_id, refs]).fetchall()
        return [{"session_ref": r[0], "round": r[1], "outcome": r[2], "findings": r[3] or []} for r in rows]

    def agent_tags(self, repository_id: str, fingerprints: set[str]) -> dict:
        if not fingerprints:
            return {}
        with self._connect() as c:
            rows = c.execute("""select distinct on (sf.fingerprint) sf.fingerprint, s.agent, s.model, s.id
                                from session_findings sf join agent_sessions s on s.id = sf.session_id
                                where s.repository_id = %s and s.merged and s.agent not in ('human', 'unknown') and sf.fingerprint = any(%s)
                                order by sf.fingerprint, s.created_at""", [repository_id, list(fingerprints)]).fetchall()
        return {fp: (agent, model, str(sid)) for fp, agent, model, sid in rows}

    def upsert_findings(self, job, findings, statuses, tags=None) -> None:
        tags = tags or {}
        with self._connect() as c:
            for f in findings:
                agent, model, sid = tags.get(f.fingerprint, (None, None, None))
                c.execute(
                    """insert into findings (workspace_id, repository_id, fingerprint, lane, kind, title, impact, severity, proven,
                         proof_level, proofs, locations, fix, status, first_seen_scan, last_seen_scan, agent, model, agent_session_id)
                       values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                       on conflict (repository_id, fingerprint) do update set
                         title = excluded.title, impact = excluded.impact, severity = excluded.severity, proven = excluded.proven,
                         proof_level = excluded.proof_level, proofs = excluded.proofs, locations = excluded.locations, fix = excluded.fix,
                         status = coalesce(%s, findings.status), last_seen_scan = excluded.last_seen_scan, updated_at = now(),
                         agent = coalesce(findings.agent, excluded.agent), model = coalesce(findings.model, excluded.model),
                         agent_session_id = coalesce(findings.agent_session_id, excluded.agent_session_id)""",
                    [job.workspace_id, job.repository_id, f.fingerprint, f.lane, f.kind, f.title, f.impact, f.severity, f.proven,
                     f.proof_level, json.dumps([p.model_dump() for p in f.proofs]), json.dumps([l.model_dump() for l in f.locations]),
                     f.fix, statuses.get(f.fingerprint, "new"), job.scan_id, job.scan_id, agent, model, sid, statuses.get(f.fingerprint)])
            for fp, st in statuses.items():
                if st == "fixed":
                    c.execute("update findings set status = 'fixed', updated_at = now() where repository_id = %s and fingerprint = %s",
                              [job.repository_id, fp])
