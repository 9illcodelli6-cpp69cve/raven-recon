"""Manual: asks the operator through the client's own dialog (MCP elicitation). Everything but a clear yes is a no.

The client's permission prompt for a tool is not enough: it can be set to "always allow" and does not show what
RAVEN is about to send. Without elicitation nobody can be asked, and nothing is sent.
"""
from __future__ import annotations

import threading
from typing import Callable

TIMEOUT = 300.0
MAX_CARD = 12_000                       # a card that had to be cut could hide what is approved
YES, NO, STOP = "yes", "no", "stop"


class TooLong(ValueError):
    """More than one card can show."""


class Approver:
    def __init__(self):
        self.request: Callable = lambda *a: None         # protocol.Server.request
        self.capabilities: Callable[[], dict] = dict      # the client's, as it announced them

    def can_ask(self) -> bool:
        """An empty ``elicitation`` object means form mode."""
        have = self.capabilities().get("elicitation")
        return isinstance(have, dict) and (not have or isinstance(have.get("form"), dict))

    def ask(self, card: str, cancelled: threading.Event, hunt: bool = False) -> str:
        """``card`` is shown in full or not at all. Closing the dialog of a hunt ends the hunt: no further dialogs."""
        if len(card) > MAX_CARD:
            raise TooLong("too much to show on one approval: give fewer or shorter URLs, or a smaller body")
        if not self.can_ask():
            return NO
        choices = [NO, YES] + ([STOP] if hunt else [])
        answer = self.request("elicitation/create", {         # no "mode": older clients do not know it, form is the default
            "message": card,
            "requestedSchema": {"type": "object", "required": ["decision"], "properties": {"decision": {
                "type": "string", "title": "Send it?", "enum": choices,
                "description": "yes sends exactly what is shown" + (", stop ends the hunt" if hunt else "")}}}}, TIMEOUT, cancelled)
        answer = answer or {}
        content = answer.get("content")
        decision = content.get("decision") if answer.get("action") == "accept" and isinstance(content, dict) else None
        if decision in choices:
            return decision
        return STOP if hunt and answer.get("action") != "decline" else NO
