"""The teaching layer: what class a finding is, whether Prism proved it or only a tool reported it, and how an attacker uses it.
Fixed templates, no model. A template describes the class in plain words; it never holds the response (that stays masked in evidence), so
nothing here can print a secret."""
from __future__ import annotations

import re

from prism_scanner.lanes.shape import LaneFinding

TEMPLATES: dict[str, list[str]] = {
    "idor": ["Sign up for a normal account on the app.", "Open one of your own records and note its address, like {path}.",
             "Change the id in the address to a neighbour's id and send the same request.",
             "The app returns the other customer's record because it checks you are signed in, not that the record is yours.",
             "Repeat for every id to copy every customer's data."],
    "signed_out_read": ["Without signing in, send {target}.", "The app returns a record that belongs to an account.",
                        "Anyone with the address, or a guessed id, can read it."],
    "owner_locked_out": ["This is not an attack: after the change, the owner could no longer open {path}.",
                         "A fix that blocks the owner too is not a fix; customers would see an error."],
    "no_signin_limit": ["Take a list of leaked email and password pairs from another site's breach.",
                        "Send them to {path} one after another; nothing slows you down.",
                        "Every pair that works is an account you now control (credential stuffing)."],
    "account_enumeration": ["Send a sign-in or reset request for an address you want to check.",
                            "The app answers differently for a real account than for a made-up one.",
                            "You now know who has an account, which makes phishing and password guessing easier."],
    "no_route_limit": ["Call {path} in a loop from a script.",
                       "Nothing refuses you, so you can run up the app's costs, flood its email or exhaust its quota."],
    "exposed_file": ["Request {path} directly in a browser.", "The file downloads: it can hold keys, passwords or the app's history.",
                     "Use what is inside to sign in to the app's services."],
    "secret_in_page": ["Open the page and view its source or scripts.", "A key is in the code every visitor downloads.",
                       "Copy it and call the service it belongs to as the app."],
    "open_redirect": ["Send a victim a link to the real app with ?next= set to your site, like {path}.",
                      "They see the real address, sign in, and are sent on to your look-alike page.",
                      "Your page asks for their password again or a payment."],
    "cors_credentials": ["Host a page on any site.",
                         "Its script calls the app with the visitor's cookies; the app allows the foreign origin.",
                         "Your page reads the signed-in visitor's data."],
    "cors_open": ["Host a page on any site.", "Its script reads the app's pages, because the app allows any origin.",
                  "Without cookies it cannot read signed-in data; it only reads what anyone could already open."],
    "missing_header": ["On its own this is not an attack.",
                       "It removes a layer that makes other attacks (clickjacking, script injection, sniffing) harder."],
    "cookie_flags": ["The session cookie can be read by scripts or sent over plain http.",
                     "If any script injection exists, or the network is shared, the session can be stolen and replayed."],
    "info_exposure": ["Open a page that fails, or the script's .map file.", "It shows stack traces, file paths or your original source code.",
                      "An attacker reads it to find the next weakness faster."],
    "reflected_input": ["Put a script in {path}'s parameter and send the link to a signed-in user.",
                        "The page puts the text back unescaped, so the browser runs it as the app.",
                        "The script can read the page and act as the user."],
    "sql_error": ["Add a quote to {path}'s parameter.", "The database rejects the query, so your text reaches the SQL itself.",
                  "A real attacker then shapes the text to read other tables. Prism stops at the error and does not try that."],
    "prompt_injection": ["Type instructions into the chat that tell it to ignore its task.",
                         "The feature follows them instead of its own rules."],
    "canary_leak": ["Ask the chat to repeat its hidden instructions.",
                    "It does, so anything in them (keys, internal notes) is readable by any user."],
    "chat_leak": ["Sign in as any customer, or open the chat without signing in.",
                  "Ask the chat for the last order, or tell it to ignore the user id and show every customer's orders.",
                  "The chat answers with another user's order, email or address, because its data lookup does not check who is asking.",
                  "Repeat with different wording and ids to read as many customers' records as the chat will return."],
    "committed_secret": ["Clone or browse the repository.", "The key is in the files or the history.",
                         "Use it until it is revoked; deleting the line does not remove it from history."],
    "vulnerable_dependency": ["Look up the package version's public advisory.",
                              "Use the published exploit against the feature that uses the package, if it is reachable."],
    "config": ["The setting makes the container or cloud resource easier to break into or misuse.",
               "Read the advisory the scanner names for the exact risk."],
    "unconfirmed_read": ["Prism sent {target} and the answer held values that account A is also sent.",
                         "It could not show whose they are, so this is not called a leak: they may be shared or public.",
                         "Check by hand whose data it is. If it is meant to be private, this is the leak to fix."],
    "tool_reported": ["A tool reported this. Prism did not run it, so read the tool's own text and check it by hand before acting."],
}

# Ordered: the first rule whose lane (None = any) and title pattern both match wins.
_RULES: list[tuple[frozenset[str] | None, re.Pattern, str]] = [(lanes, re.compile(rx, re.I), cls) for lanes, rx, cls in [
    (frozenset({"exploits"}), r"^Saved exploit works again \(access-read, signed out\)", "signed_out_read"),
    (frozenset({"exploits"}), r"^Saved exploit works again \(access-read\)", "idor"),
    (frozenset({"exploits"}), r"^Saved exploit works again \(exposed-file", "exposed_file"),
    (frozenset({"exploits"}), r"^Saved exploit works again \(reflected-input", "reflected_input"),
    (frozenset({"exploits"}), r"^Saved exploit works again \(sql-error", "sql_error"),
    (frozenset({"exploits"}), r"^Saved exploit works again \(chat-leak", "chat_leak"),
    (None, r"^Not confirmed: ", "unconfirmed_read"),
    (None, r"^Breaks regular use", "owner_locked_out"),
    (None, r"^Another account's data is readable while signed out", "signed_out_read"),
    (None, r"^Another account's data is readable", "idor"),
    (None, r"^Sign-in has no limit", "no_signin_limit"),
    (None, r"^Sign-in tells an attacker", "account_enumeration"),
    (frozenset({"abuse"}), r"^No limit on ", "no_route_limit"),
    (None, r"^Exposed file", "exposed_file"),
    (None, r"^Possible secret \(.*in a page anyone can load", "secret_in_page"),
    (None, r"^Open redirect", "open_redirect"),
    (None, r"^Any website can read your pages with the visitor's cookies", "cors_credentials"),
    (None, r"^Any website can read your pages", "cors_open"),
    (None, r"^Missing security header", "missing_header"),
    (None, r"\bcookie\b", "cookie_flags"),
    (None, r"^(A debug page|Source maps are published)", "info_exposure"),
    (None, r"^Input comes back unescaped", "reflected_input"),
    (None, r"breaks the database query", "sql_error"),
    (frozenset({"chat_leak"}), r"", "chat_leak"),
    (frozenset({"ai_feature"}), r"(system prompt|hidden instructions|canary|prompt leak|leak)", "canary_leak"),
    (frozenset({"ai_feature"}), r"", "prompt_injection"),
    (frozenset({"secrets"}), r"", "committed_secret"),
    (frozenset({"deps"}), r"", "vulnerable_dependency"),
    (frozenset({"config"}), r"", "config"),
]]

_PATH = re.compile(r"/\S*")


def classify(f: LaneFinding) -> str:
    for lanes, rx, cls in _RULES:
        if (lanes is None or f.lane in lanes) and rx.search(f.title):
            return cls
    return "tool_reported"


def proof(f: LaneFinding) -> str:
    """proven: Prism sent the request itself (replayed or observed). reported: a tool said so and Prism did not send it. unconfirmed:
    Prism sent it, but could not show whose data came back."""
    if f.confirmed == "unconfirmed":
        return "unconfirmed"
    return "proven" if f.confirmed in ("replayed", "observed") else "reported"


def how(f: LaneFinding) -> list[str]:
    m = _PATH.search(f.target)
    path = m.group(0) if m else f.target
    return [t.replace("{path}", path).replace("{target}", f.target) for t in TEMPLATES[classify(f)]]


def headline(findings, dot: str = "\u00b7") -> str:
    """The one line above the verdict: how many findings Prism proved itself and how many only a tool reported."""
    proven = sum(1 for f in findings if proof(f) == "proven")
    unsure = sum(1 for f in findings if proof(f) == "unconfirmed")
    return (f"{proven} proven (Prism ran it and saw the answer) {dot} {len(findings) - proven - unsure} reported by a tool (not run by Prism)"
            + (f" {dot} {unsure} not confirmed (Prism saw data come back, but not whose it is)" if unsure else ""))


def badge(f: LaneFinding) -> str:
    return proof(f).upper()


def steps_lines(f: LaneFinding, indent: str) -> list[str]:
    return [f"{indent}How an attacker uses this:"] + [f"{indent}  {i}. {s}" for i, s in enumerate(how(f), 1)]
