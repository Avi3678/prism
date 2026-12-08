"""The approval gate (--approve): a person sees each request an AI attacker causes Snare to send, and answers y (send), n (skip), e (edit the
path), a (send this and every later one) or q (stop the run). An item is {method, path, as, why}.

What it gates: the requests Snare itself would send because the AI attacker found something (the replays of what a model recorded, and the
replays of what the AI attacker lane reported). What it does NOT gate: the AI attacker lane's own requests inside its container, and a model
agent's own browser steps while it records. It composes with the model-call budget: a skipped request spends no model call."""
from __future__ import annotations

import re
from typing import Callable, TextIO
from urllib.parse import urljoin

from snare_scanner.engines.e2e import CRAWL_SKIP
from snare_scanner.lanes.scope import path_ok
from snare_scanner.lanes.shape import same_origin

STOPPED = "Stopped at your request; nothing after this was sent."
SKIPPED = "skipped by you"
NO_TERMINAL = "--approve needs a person at a terminal."
NOTHING = "Nothing to approve: no AI attacker in this plan."
LIMITS = ("Approval covers the requests Snare sends because the AI attacker found something. It does not cover the AI attacker lane's own requests "
          "inside its container, or a model agent's own browser steps while it records. A skipped request spends no model call.")
SKIP = re.compile(CRAWL_SKIP, re.I)


def terminal_ask(err: TextIO) -> Callable[[str], str]:
    """Asks on a terminal: the question goes to err (stdout may be a pull request comment), the answer is one line of input."""
    def ask(question: str) -> str:
        print(question, end="", file=err, flush=True)
        return input()
    return ask


class StopRun(Exception):
    """The person answered q (or closed the input): the run ends INCOMPLETE and nothing after this is sent."""


def edit_problem(url: str, path: str) -> str | None:
    """Why this path may not be sent, or None. A path on the --url address only, never an action that logs out, deletes or pays."""
    path = path or ""
    if not path_ok(path) or not same_origin(urljoin(url, path), url):
        return "it is not a path on this address (start with /, no host, no spaces)"
    if SKIP.search(path):
        return "it looks like an action (log out, delete, pay), which Snare never sends"
    return None


def resolve(url: str, item: dict) -> str | None:
    """The absolute address to send for an approved item, with the origin and the path rules asserted again; None means it is not sent."""
    path = str(item.get("path") or "")
    if not path_ok(path) or not same_origin(urljoin(url, path), url):
        return None
    return urljoin(url, path)


class Approver:
    """Asks the person. ask(question) -> answer text (input() on a terminal); anything that cannot be asked counts as q."""

    def __init__(self, url: str, ask: Callable[[str], str], out: TextIO):
        self.url, self.ask, self.out = url, ask, out
        self.all = False

    def _say(self, text: str) -> None:
        print(text, file=self.out, flush=True)

    def _answer(self, question: str) -> str:
        try:
            return self.ask(question).strip().lower()
        except (EOFError, KeyboardInterrupt):
            raise StopRun() from None

    def start(self, question: str) -> bool:
        """The start of an AI attacker lane, with its budget in the question. Only y starts it."""
        return self._answer(question) in ("y", "yes")

    def review(self, items: list[dict]) -> list[dict | None]:
        """One answer per item: the item (maybe with an edited path), or None when it is skipped."""
        got: list[dict | None] = []
        for n, item in enumerate(items, 1):
            item = dict(item)
            if self.all:
                got.append(item)
                continue
            while True:
                self._say(f"\nRequest {n} of {len(items)}\n  {item['method']} {urljoin(self.url, item['path'])} as {item['as']}\n"
                          f"  payload: {item.get('payload') or 'none (a plain read)'}\n  why: {item['why']}")
                a = self._answer("  Send it? [y] send  [n] skip  [e] edit the path, then send  [a] send all remaining  [q] stop: ")
                if a in ("y", "yes"):
                    got.append(item)
                elif a in ("n", "no"):
                    got.append(None)
                elif a in ("a", "all"):
                    self.all = True
                    got.append(item)
                elif a in ("q", "quit"):
                    raise StopRun()
                elif a in ("e", "edit"):
                    new = self.ask_path(item)
                    if new is None:
                        continue
                    item["path"] = new
                    got.append(item)
                else:
                    self._say("  Answer y, n, e, a or q.")
                    continue
                break
        return got

    def ask_path(self, item: dict) -> str | None:
        """The edited path once it passes the rules; a refused one is said and asked again. An empty answer keeps the original."""
        while True:
            try:
                new = self.ask("  New path (same address only, Enter keeps the old one): ").strip()
            except (EOFError, KeyboardInterrupt):
                raise StopRun() from None
            if not new:
                return None
            problem = edit_problem(self.url, new)
            if problem is None:
                return new
            self._say(f"  Refused: {problem}.")
