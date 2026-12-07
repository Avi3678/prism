from __future__ import annotations

import re
import time

import httpx
import jwt


def app_jwt(app_id: str, private_key: str, now: int | None = None) -> str:
    t = int(now if now is not None else time.time())
    return jwt.encode({"iat": t - 60, "exp": t + 540, "iss": app_id}, private_key, algorithm="RS256")


def installation_token(app_id: str, private_key: str, installation_id: int, permissions: dict | None = None) -> str:
    r = httpx.post(f"https://api.github.com/app/installations/{installation_id}/access_tokens",
                   headers={"Authorization": f"Bearer {app_jwt(app_id, private_key)}", "Accept": "application/vnd.github+json"},
                   json={"permissions": permissions or {"contents": "read"}}, timeout=20)
    r.raise_for_status()
    return r.json()["token"]


def post_card(token: str, full_name: str, pr_number: int, head_sha: str, verdict: str, summary: str, markdown: str,
              comment: bool = True) -> None:
    from prism_scanner.card import MARKER, check_conclusion
    h = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    base = f"https://api.github.com/repos/{full_name}"
    httpx.post(f"{base}/check-runs", headers=h, timeout=20, json={
        "name": "Prism", "head_sha": head_sha, "status": "completed", "conclusion": check_conclusion(verdict),
        "output": {"title": summary[:120], "summary": markdown[:60000]}}).raise_for_status()
    if not comment:
        return
    comments = httpx.get(f"{base}/issues/{pr_number}/comments?per_page=100", headers=h, timeout=20)
    comments.raise_for_status()
    mine = next((c for c in comments.json() if MARKER in (c.get("body") or "")), None)
    if mine:
        httpx.patch(f"{base}/issues/comments/{mine['id']}", headers=h, json={"body": markdown}, timeout=20).raise_for_status()
    else:
        httpx.post(f"{base}/issues/{pr_number}/comments", headers=h, json={"body": markdown}, timeout=20).raise_for_status()


def owner_ok(account: dict, user_id: int, is_member: bool) -> bool:
    """A personal installation belongs only to that user; an organization's to its members."""
    if account.get("type") == "User":
        return account.get("id") == user_id
    return account.get("type") == "Organization" and is_member


def verify_installation_owner(app_id: str, private_key: str, installation_id: int, user_id: int, login: str) -> tuple[bool, str]:
    """Whether the signed-in GitHub user may link this installation, checked with GitHub (never trusted from the browser)."""
    r = httpx.get(f"https://api.github.com/app/installations/{installation_id}",
                  headers={"Authorization": f"Bearer {app_jwt(app_id, private_key)}", "Accept": "application/vnd.github+json"}, timeout=20)
    if r.status_code == 404:
        return False, ""
    r.raise_for_status()
    account = r.json().get("account") or {}
    is_member = False
    if account.get("type") == "Organization" and login:
        token = installation_token(app_id, private_key, installation_id, {"members": "read"})
        m = httpx.get(f"https://api.github.com/orgs/{account['login']}/members/{login}",
                      headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}, timeout=20)
        is_member = m.status_code == 204
    return owner_ok(account, user_id, is_member), str(account.get("login", ""))


def enable_auto_merge(token: str, full_name: str, pr_number: int, client=httpx) -> str | None:
    """Switches on GitHub's own auto-merge. GitHub merges only once every required check passes; Prism never merges. Returns an error, or None."""
    h = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    pr = client.get(f"https://api.github.com/repos/{full_name}/pulls/{pr_number}", headers=h, timeout=20)
    pr.raise_for_status()
    q = "mutation($id: ID!) { enablePullRequestAutoMerge(input: {pullRequestId: $id, mergeMethod: SQUASH}) { clientMutationId } }"
    r = client.post("https://api.github.com/graphql", headers=h, json={"query": q, "variables": {"id": pr.json()["node_id"]}}, timeout=20)
    r.raise_for_status()
    errors = r.json().get("errors") or []
    if not errors:
        return None
    return "; ".join(str(e.get("message", "")) for e in errors)[:300] or "GitHub refused to switch on auto-merge."


def request_reviewers(token: str, full_name: str, pr_number: int, reviewers: list[str], client=httpx) -> None:
    names = [r for r in reviewers if re.fullmatch(r"[A-Za-z0-9-]{1,39}", r)][:10]
    if not names:
        return
    h = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    client.post(f"https://api.github.com/repos/{full_name}/pulls/{pr_number}/requested_reviewers", headers=h, json={"reviewers": names}, timeout=20).raise_for_status()
