"""Which addresses the local command may attack: this machine only, unless the person says they own the app."""
from __future__ import annotations

import ipaddress
from pathlib import Path
from urllib.parse import urlparse

REMOTE_FLAG = "--allow-remote"
STAGING_REFUSAL = "not available in staging mode yet: it does not go through the pinned client"
NOT_AN_ADDRESS = "That is not a web address Prism can attack. Use one like http://localhost:3000."


def is_local(host: str) -> bool:
    host = host.lower().rstrip(".")
    # Note: a name ending in .localhost is trusted as this machine by RFC 6761, but a resolver can still point it elsewhere.
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def target_problem(url: str, allow_remote: bool, repo: Path | None = None) -> str | None:
    """None when the address may be attacked, otherwise the plain reason it may not. Never echoes a password.
    An address off this machine is refused in EVERY command that uses this check (attack, check, rerun, recheck, crowd, exploit, signin, and every lane
    and the browser inside them), even with --allow-remote and a staging consent: none of them goes through the request tool's pinned, logged client.
    Only prism request, prism matrix and locks may reach a staging host."""
    try:
        u = urlparse(url)
        host = u.hostname or ""
        u.port  # a port that is out of range raises ValueError
    except ValueError:
        return NOT_AN_ADDRESS
    if u.scheme not in ("http", "https") or not host:
        return NOT_AN_ADDRESS
    if u.username or u.password:
        return "Leave the user name and password out of the address. Prism signs in with the test accounts you set."
    if not is_local(host) and not allow_remote:
        return (f"{host} is not on this machine, so Prism did not send it anything. Prism attacks only localhost unless you add "
                f"{REMOTE_FLAG}, which says you own the app at {host} or have written permission to test it.")
    if allow_remote and not is_local(host):
        return (f"NOT CHECKED: {host} is a remote address, and {STAGING_REFUSAL}. Prism did not send it anything. "
                "Against a staging copy only prism request send | prove | replay, prism matrix and locks run, because they go through the pinned, logged client "
                "(see prism staging allow and docs/self-host.md).")
    return None
