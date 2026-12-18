"""Coverage ledger for a manual review pass: what was examined, what is still open.

Purpose
    A hunter working an authorised programme reviews an attack surface class by
    class. This module keeps the bookkeeping for that pass as plain data: a
    plan (the matrix of surface items against the review classes that apply to
    them), one current record per examined cell, and a bounded history. From
    that it derives coverage figures, a ranked list of what is still open, a
    checklist of neutral review questions and a ``ready_to_conclude`` flag that
    stays ``False`` while important cells are open. The point is that "nothing
    found" is only written down after a methodical pass.

    The module stores nothing. Callers pass a ledger in (a :class:`Ledger`, the
    dict of :meth:`Ledger.to_dict` or the JSON text of :func:`to_json`) and get
    a new ledger back; saving it is the caller's job. Nothing here opens a
    socket, reads the clock, writes a file or sends a request. A timestamp
    exists only when the caller passes ``when``.

    The catalogue holds review headings and questions. It holds no test input,
    no request recipes and no instructions; a question says what a person
    could look at by hand.

Model
    * A *surface item* has a kind (:data:`SURFACE_KINDS`), a label and tags.
    * A *review class* applies to some kinds. A *cell* is one applicable
      (item, class) pair; every cell starts as ``todo``.
    * Items labelled ``in_scope: false`` are kept and listed but get no cells
      and take no records.
    * A class the programme excludes is not dropped: its cells read
      ``excluded-by-program`` and leave the coverage denominator.
    * "Tested" means ``tested-nothing-found``, ``candidate`` or ``reported``.
      Coverage is tested cells over applicable cells, where applicable leaves
      out ``not-applicable`` and ``excluded-by-program``.
    * Priority of a cell is the class weight (1-5) times the highest tag
      factor of the item (:data:`TAG_WEIGHTS`, default 1). A cell is high
      priority when the class weight is 5 or the product reaches
      :data:`HIGH_PRIORITY`.

Limits (read before relying on a result)
    * A status is the hunter's own statement. The module cannot check that a
      review took place or how thorough it was; it only refuses an empty
      ``tested-nothing-found`` or ``not-applicable`` claim.
    * ``ready_to_conclude`` is a bookkeeping gate, not an assurance about the
      target. It is ``False`` while a high-priority cell is ``todo``,
      ``in-progress`` or ``blocked``, while a ``candidate`` is open, while a
      planned item has no tested class, and when the plan is empty or was cut
      by a cap.
    * Programme exclusions match a class by id, title or a listed alias after
      lower-casing; a phrase that matches nothing is reported in
      ``plan_notes`` and excludes nothing. Exclusions work per class, not per
      item.
    * Text is cleaned on the way in: control and bidi characters are removed,
      length is capped and credential-shaped content is masked. The masking is
      pattern based and errs on the side of hiding (a long identifier or a
      value after a word such as ``token:`` may be masked); it does not
      recognise a secret with no recognisable shape. Do not paste secrets into
      notes.
    * Markdown escaping stops untrusted text from opening links, tables, HTML
      or code in common renderers; it is not guaranteed for every renderer.
    * Caps: :data:`MAX_ITEMS` items, :data:`MAX_CLASSES` classes,
      :data:`MAX_CELLS` cells, :data:`MAX_RECORDS` history records and
      :data:`MAX_JSON_CHARS` characters of JSON. :func:`build_plan` and
      :func:`merge` cut and set a ``truncated`` flag; :func:`from_json` rejects
      text over a cap. When the history is full the oldest records leave it;
      the current record of each cell is kept separately and is not affected.
    * :func:`merge` keeps, per cell, the record with the latest ``when``. A
      record without ``when`` counts as oldest. A tie goes to the status that
      keeps the cell most visible (see :data:`_TIE_RANK`), then to text order.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime, timezone
from functools import cached_property
from typing import Any

from raven.analyzers.base import Signal, clip, redact, sort_signals

__all__ = [
    "ALLOWED_TRANSITIONS",
    "CATALOGUE",
    "FORMAT_NAME",
    "FORMAT_VERSION",
    "HIGH_PRIORITY",
    "LIMITS",
    "MAX_CELLS",
    "MAX_CLASSES",
    "MAX_ITEMS",
    "MAX_JSON_CHARS",
    "MAX_RECORDS",
    "OPEN_STATUSES",
    "STATUSES",
    "SURFACE_KINDS",
    "TAG_WEIGHTS",
    "TESTED_STATUSES",
    "Cell",
    "CoverageSummary",
    "Ledger",
    "NextStep",
    "NextSteps",
    "Progress",
    "Record",
    "ReviewClass",
    "SurfaceItem",
    "build_plan",
    "cells",
    "from_json",
    "ledger_from_dict",
    "merge",
    "next_steps",
    "progress_by_day",
    "record",
    "render_matrix_markdown",
    "render_progress_markdown",
    "render_summary_markdown",
    "summarize",
    "to_json",
    "to_signals",
]

FORMAT_NAME = "raven.hunt-coverage"
FORMAT_VERSION = 1

MAX_ITEMS = 5_000
MAX_CLASSES = 100
MAX_CELLS = 200_000
MAX_RECORDS = 20_000
MAX_JSON_CHARS = 5_000_000

MAX_LABEL_CHARS = 200
MAX_NOTE_CHARS = 500
MAX_REF_CHARS = 200
MAX_TAGS = 20
MAX_EXCLUSIONS = 200
MAX_PLAN_NOTES = 20
MAX_SUMMARY_ROWS = 200
MAX_BLOCKERS = 50
MAX_STEPS = 200
MAX_SIGNALS = 50
MAX_MARKDOWN_CHARS = 200_000
# A "nothing found" or "not applicable" claim needs at least this many letters or digits.
MIN_NOTE_ALNUM = 8

SURFACE_KINDS = (
    "endpoint", "auth-flow", "graphql", "websocket", "upload",
    "js-bundle", "host", "mobile-app", "contract", "repository",
)
_KIND_ORDER = {kind: pos for pos, kind in enumerate(SURFACE_KINDS)}

STATUSES = (
    "todo", "in-progress", "tested-nothing-found", "candidate",
    "reported", "blocked", "not-applicable", "excluded-by-program",
)
TESTED_STATUSES = ("tested-nothing-found", "candidate", "reported")
OPEN_STATUSES = ("in-progress", "todo", "blocked")
_OPEN_RANK = {status: pos for pos, status in enumerate(OPEN_STATUSES)}
_NOTE_REQUIRED = ("tested-nothing-found", "not-applicable", "excluded-by-program")

# Light on purpose: only a filed report cannot fall back to "todo".
ALLOWED_TRANSITIONS: dict[str, frozenset] = {
    status: frozenset(STATUSES) - ({"todo"} if status == "reported" else set())
    for status in STATUSES
}

# Merge tie-break: on equal ``when`` the status that keeps a cell visible wins.
_TIE_RANK = {
    "todo": 0, "excluded-by-program": 1, "not-applicable": 2, "tested-nothing-found": 3,
    "blocked": 4, "in-progress": 5, "candidate": 6, "reported": 7,
}

TAG_WEIGHTS = {
    "admin": 3, "auth": 3, "payment": 3, "pii": 3,
    "billing": 2, "export": 2, "internal": 2, "object-id": 2, "upload": 2, "write": 2,
}
HIGH_PRIORITY = 10

_STATUS_CODES = {
    "todo": "T", "in-progress": "P", "tested-nothing-found": "N", "candidate": "C",
    "reported": "R", "blocked": "B", "not-applicable": "NA", "excluded-by-program": "X",
}

LIMITS = (
    "A status is the hunter's own statement; the ledger cannot check that a review took place.",
    "Coverage counts cells marked tested over applicable cells; it says nothing about depth.",
    "ready_to_conclude is a bookkeeping gate, not an assurance about the target.",
    "Programme exclusions apply per review class and only on an exact id, title or alias match.",
    "Credential masking is pattern based; a secret with no recognisable shape is not masked.",
)

_ITEM_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:\-]{0,63}")
_CLASS_ID_RE = re.compile(r"[a-z0-9][a-z0-9.\-]{0,47}")
_TAG_RE = re.compile(r"[a-z0-9][a-z0-9_.:\-]{0,23}")


# --------------------------------------------------------------------------- data types

@dataclass(frozen=True)
class ReviewClass:
    """One review heading with a neutral question and the surface kinds it applies to."""

    id: str
    title: str
    question: str
    applies_to: tuple
    weight: int = 3
    aliases: tuple = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "question": self.question,
            "applies_to": list(self.applies_to),
            "weight": self.weight,
            "aliases": list(self.aliases),
        }


@dataclass(frozen=True)
class SurfaceItem:
    """One part of the attack surface the hunter listed (an endpoint, a flow, a contract ...)."""

    id: str
    kind: str
    label: str
    tags: tuple = ()
    in_scope: bool | None = None
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "tags": list(self.tags),
            "in_scope": self.in_scope,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class Record:
    """What the hunter recorded for one cell. ``when`` is UTC ISO 8601 or empty."""

    item_id: str
    class_id: str
    status: str
    note: str = ""
    evidence_ref: str = ""
    when: str = ""

    def to_dict(self) -> dict:
        return {
            "item_id": self.item_id,
            "class_id": self.class_id,
            "status": self.status,
            "note": self.note,
            "evidence_ref": self.evidence_ref,
            "when": self.when,
        }


@dataclass(frozen=True)
class Cell:
    """One applicable (item, class) pair with its current status."""

    item_id: str
    kind: str
    label: str
    class_id: str
    class_title: str
    status: str
    priority: int
    high_priority: bool
    note: str = ""
    evidence_ref: str = ""
    when: str = ""

    def to_dict(self) -> dict:
        return {
            "item_id": self.item_id,
            "kind": self.kind,
            "label": self.label,
            "class_id": self.class_id,
            "class_title": self.class_title,
            "status": self.status,
            "priority": self.priority,
            "high_priority": self.high_priority,
            "note": self.note,
            "evidence_ref": self.evidence_ref,
            "when": self.when,
        }


@dataclass(frozen=True)
class Ledger:
    """The plan plus what was recorded. Build one with :func:`build_plan` or :func:`from_json`.

    ``state`` holds the current record of each cell that has one; ``records`` is
    the bounded history in the order the records were made. ``truncated`` names
    the caps that were hit (``items``, ``classes``, ``cells``, ``records``).
    """

    items: tuple = ()
    classes: tuple = ()
    exclusions: tuple = ()
    state: tuple = ()
    records: tuple = ()
    truncated: tuple = ()
    plan_notes: tuple = ()
    version: int = FORMAT_VERSION

    @cached_property
    def _index(self) -> _Index:
        return _Index(self)

    @cached_property
    def _stats(self) -> _Stats:
        return _Stats(self)

    def to_dict(self) -> dict:
        return {
            "format": FORMAT_NAME,
            "version": self.version,
            "items": [item.to_dict() for item in self.items],
            "classes": [cls.to_dict() for cls in self.classes],
            "exclusions": list(self.exclusions),
            "state": [rec.to_dict() for rec in self.state],
            "records": [rec.to_dict() for rec in self.records],
            "truncated": {name: name in self.truncated for name in _TRUNCATION_NAMES},
            "plan_notes": list(self.plan_notes),
        }


_TRUNCATION_NAMES = ("items", "classes", "cells", "records")


@dataclass(frozen=True)
class CoverageSummary:
    """Coverage figures derived from a ledger. See the module docstring for the definitions."""

    measured: str
    totals: dict
    by_kind: tuple
    by_class: tuple
    untested: tuple
    untested_total: int
    items_without_tested: tuple
    items_without_tested_total: int
    classes_never_tested: tuple
    out_of_scope_items: int
    ready_to_conclude: bool
    blockers: tuple
    blockers_total: int
    truncated: dict
    plan_notes: tuple
    limits: tuple = LIMITS

    def to_dict(self) -> dict:
        return {
            "measured": self.measured,
            "totals": dict(self.totals),
            "by_kind": [dict(row) for row in self.by_kind],
            "by_class": [dict(row) for row in self.by_class],
            "untested": [dict(row) for row in self.untested],
            "untested_total": self.untested_total,
            "items_without_tested": [dict(row) for row in self.items_without_tested],
            "items_without_tested_total": self.items_without_tested_total,
            "classes_never_tested": list(self.classes_never_tested),
            "out_of_scope_items": self.out_of_scope_items,
            "ready_to_conclude": self.ready_to_conclude,
            "blockers": [dict(row) for row in self.blockers],
            "blockers_total": self.blockers_total,
            "truncated": dict(self.truncated),
            "plan_notes": list(self.plan_notes),
            "limits": list(self.limits),
        }


@dataclass(frozen=True)
class NextStep:
    """One open cell to look at next, with the review question of its class."""

    item_id: str
    kind: str
    label: str
    class_id: str
    class_title: str
    question: str
    status: str
    priority: int
    high_priority: bool

    def to_dict(self) -> dict:
        return {
            "item_id": self.item_id,
            "kind": self.kind,
            "label": self.label,
            "class_id": self.class_id,
            "class_title": self.class_title,
            "question": self.question,
            "status": self.status,
            "priority": self.priority,
            "high_priority": self.high_priority,
        }


@dataclass(frozen=True)
class NextSteps:
    """Result of :func:`next_steps`. Iterating yields the :class:`NextStep` objects."""

    measured: str
    steps: tuple
    open_total: int
    blocked_total: int
    truncated: bool
    limits: tuple = LIMITS

    def __iter__(self):
        return iter(self.steps)

    def __len__(self) -> int:
        return len(self.steps)

    def to_dict(self) -> dict:
        return {
            "measured": self.measured,
            "steps": [step.to_dict() for step in self.steps],
            "open_total": self.open_total,
            "blocked_total": self.blocked_total,
            "truncated": self.truncated,
            "limits": list(self.limits),
        }


@dataclass(frozen=True)
class Progress:
    """Records per UTC day, from the history records that carry ``when``."""

    measured: str
    days: tuple
    undated: int
    history_truncated: bool
    limits: tuple = (
        "Only records still in the bounded history and carrying a timestamp are counted.",
        "Days are UTC calendar days of the caller-supplied timestamps.",
    )

    def to_dict(self) -> dict:
        return {
            "measured": self.measured,
            "days": [dict(day) for day in self.days],
            "undated": self.undated,
            "history_truncated": self.history_truncated,
            "limits": list(self.limits),
        }


# --------------------------------------------------------------------------- catalogue

def _rc(cid: str, title: str, question: str, applies_to: tuple, weight: int, aliases: tuple = ()) -> ReviewClass:
    return ReviewClass(cid, title, question, applies_to, weight, aliases)


_E, _A, _G, _W, _U = "endpoint", "auth-flow", "graphql", "websocket", "upload"
_J, _H, _M, _C, _R = "js-bundle", "host", "mobile-app", "contract", "repository"

_CATALOGUE_RAW: tuple = tuple(sorted((
    _rc("access-control-object", "Access control per object (IDOR/BOLA)",
        "Does each object reference handled here resolve only for an identity entitled to that object?",
        (_E, _G, _W, _U, _M), 5, ("idor", "bola", "object level authorisation", "object level authorization")),
    _rc("access-control-function", "Function-level authorisation",
        "Is every action offered here limited to the roles the product documents for it?",
        (_E, _G, _W, _M), 5, ("function level authorisation", "function level authorization", "bfla")),
    _rc("object-property-exposure", "Object property exposure",
        "Do the responses carry only the properties the calling role is meant to see?",
        (_E, _G, _W), 4, ("excessive data exposure",)),
    _rc("mass-assignment", "Mass assignment",
        "Are the properties a client may set limited to the documented ones?",
        (_E, _G), 4),
    _rc("auth-login", "Authentication: login",
        "Does the login step respond in the same way to every kind of failed sign-in, with uniform wording?",
        (_A,), 4, ("login",)),
    _rc("auth-reset", "Authentication: reset and recovery",
        "Is a reset or recovery request bound to the account that asked for it, single use and time limited?",
        (_A,), 5, ("password reset", "account recovery")),
    _rc("auth-mfa", "Authentication: multi-factor steps",
        "Is the second factor required on every path that reaches an authenticated session?",
        (_A,), 4, ("mfa", "2fa", "two factor authentication")),
    _rc("auth-session", "Authentication: session handling",
        "Are session identifiers rotated at sign-in, given the expected cookie attributes and expired as documented?",
        (_A, _M), 4, ("session handling", "session management", "session expiry", "session timeout")),
    _rc("auth-logout", "Authentication: logout",
        "Does signing out end the session on the server as well as in the client?",
        (_A,), 2, ("logout",)),
    _rc("oauth-oidc-sso", "OAuth, OIDC and SSO",
        "Are redirect targets, state and audience values checked on every step of the delegated sign-in flow?",
        (_A,), 4, ("oauth", "oidc", "sso", "single sign on")),
    _rc("jwt-handling", "JWT handling",
        "Are signature, algorithm, audience and expiry verified on the server for every token accepted?",
        (_A,), 4, ("jwt",)),
    _rc("xss-reflected", "Input reflection and output encoding: reflected",
        "Is request input that returns in the response encoded for the context it lands in?",
        (_E,), 3, ("reflected xss",)),
    _rc("xss-stored", "Input reflection and output encoding: stored",
        "Is stored user content encoded for its output context wherever it is displayed later?",
        (_E, _U), 4, ("stored xss",)),
    _rc("xss-dom", "Input reflection and output encoding: DOM",
        "Does script in this bundle hand page-controlled data to a document or code sink without encoding?",
        (_J,), 3, ("dom xss", "dom based xss")),
    _rc("injection-sql", "Server-side injection review: SQL",
        "Review heading: is request input kept separate from SQL statements on this item?",
        (_E, _G), 4, ("sql injection", "sqli")),
    _rc("injection-nosql", "Server-side injection review: NoSQL",
        "Review heading: are query objects built from typed values rather than raw request structures?",
        (_E, _G), 3, ("nosql injection",)),
    _rc("injection-command", "Server-side injection review: command",
        "Review heading: does any request value reach a process invocation on the server side?",
        (_E, _U), 4, ("command injection",)),
    _rc("injection-template", "Server-side injection review: template",
        "Review heading: is request input ever evaluated as part of a server-side template?",
        (_E,), 4, ("template injection", "ssti")),
    _rc("ssrf-parameters", "SSRF-prone parameters",
        "Does any parameter make the server fetch a location chosen by the client, and how is that location restricted?",
        (_E, _G, _U), 4, ("ssrf",)),
    _rc("open-redirect", "Open redirect",
        "Are redirect destinations limited to an expected list?",
        (_E, _A), 2, ("open redirects", "unvalidated redirects")),
    _rc("file-upload", "File upload",
        "Are type, size, name and storage location of uploaded files decided by the server?",
        (_U,), 4),
    _rc("file-download-path", "File download and path handling",
        "Is the file served chosen from a server-side mapping rather than from a client-supplied path?",
        (_E, _U), 4, ("path traversal", "file download")),
    _rc("csrf-state-change", "CSRF and state-changing GETs",
        "Do state-changing requests need an unpredictable request token or an equivalent, and does any GET change state?",
        (_E, _A), 3, ("csrf", "cross site request forgery")),
    _rc("cors", "CORS",
        "Which origins may read responses with credentials, and is that list fixed?",
        (_E, _H), 2, ("cors misconfiguration",)),
    _rc("caching", "Caching and cache keys",
        "Are personalised responses kept out of shared caches, and does the cache key hold every input that changes the response?",
        (_E, _H), 3, ("web cache", "cache keys")),
    _rc("rate-limits", "Rate limits on sensitive actions",
        "Are sensitive actions limited per account and per client as documented?",
        (_E, _A, _G), 2,
        ("rate limiting", "rate limit", "missing rate limiting", "missing rate limits", "lack of rate limiting")),
    _rc("business-logic", "Business logic",
        "Do price, quantity, workflow order, coupons and limits hold when steps arrive in an unexpected order or with unexpected values?",
        (_E, _G), 4),
    _rc("race-atomicity", "Race-prone actions (review for atomicity)",
        "Review for atomicity: are the check and the update of a limited resource done as one operation?",
        (_E, _G), 3, ("race conditions", "race condition")),
    _rc("graphql-introspection", "GraphQL: introspection",
        "Is the schema exposure (introspection, suggestions) what the programme expects for this environment?",
        (_G,), 2, ("introspection",)),
    _rc("graphql-batching", "GraphQL: batching",
        "How are batched and aliased operations counted against the documented limits?",
        (_G,), 2, ("batching",)),
    _rc("graphql-field-authz", "GraphQL: field-level authorisation",
        "Is authorisation applied per field and per resolver, not only per operation?",
        (_G,), 5),
    _rc("websocket-authz", "WebSocket authorisation",
        "Is the identity checked at the handshake and again for each subscription or message type?",
        (_W,), 4),
    _rc("api-versions-shadow", "API versions and shadow endpoints",
        "Do older API versions and undocumented routes apply the same controls as the current ones?",
        (_H, _J), 3, ("shadow endpoints", "api versions")),
    _rc("info-errors-debug", "Information disclosure: errors and debug output",
        "Do error and debug responses reveal internals such as stack traces, paths, versions or queries?",
        (_E, _H), 2, ("verbose errors", "stack traces", "error messages", "version disclosure", "banner disclosure")),
    _rc("info-source-maps", "Information disclosure: source maps",
        "Are source maps or unminified sources published, and what do they reveal?",
        (_J,), 2, ("source maps",)),
    _rc("info-secrets-js", "Information disclosure: secrets in JS",
        "Does the bundle carry keys, tokens or internal addresses, and what is each one for?",
        (_J,), 3, ("secrets in js", "hardcoded secrets")),
    _rc("security-headers", "Response security headers",
        "Which response security headers are present, and does the programme count absent ones?",
        (_H,), 1, ("missing headers", "missing security headers", "security headers", "missing http security headers")),
    _rc("subdomain-dns-hygiene", "Subdomain and DNS hygiene",
        "Do the DNS records for this host point at resources the organisation still controls?",
        (_H,), 2, ("dns", "dns hygiene", "subdomain hygiene")),
    _rc("mobile-deep-links", "Mobile app: deep links",
        "Which deep links and app links does the app accept, and what does each handler do with its parameters?",
        (_M,), 3, ("deep links",)),
    _rc("mobile-exported-components", "Mobile app: exported components",
        "Which components are exported, and does each one check its caller?",
        (_M,), 3, ("exported components",)),
    _rc("mobile-storage", "Mobile app: storage",
        "What does the app keep on the device, and is sensitive data held in protected storage?",
        (_M,), 3, ("local storage", "insecure storage")),
    _rc("contract-access-control", "Smart contract: access control",
        "Is every privileged function restricted to the intended role, and how are roles granted and revoked?",
        (_C,), 5),
    _rc("contract-reentrancy", "Smart contract: reentrancy review",
        "Reentrancy review: are state updates completed before external calls on every path?",
        (_C,), 5, ("reentrancy",)),
    _rc("contract-arithmetic", "Smart contract: arithmetic and rounding",
        "Do arithmetic and rounding favour the protocol in every direction, including at boundary values?",
        (_C,), 4, ("rounding", "arithmetic")),
    _rc("contract-oracle", "Smart contract: oracle and price inputs",
        "Where do prices and other external inputs come from, and how are stale or out-of-range values handled?",
        (_C,), 4, ("oracle", "price inputs")),
    _rc("contract-upgradeability", "Smart contract: upgradeability and storage layout",
        "Is the upgrade path restricted, and does the storage layout stay compatible across versions?",
        (_C,), 4, ("upgradeability", "storage layout")),
    _rc("contract-signatures", "Smart contract: signature handling and replay",
        "Do signed messages bind chain, contract, nonce and deadline so that a signature is usable once?",
        (_C,), 4, ("signature replay", "signatures")),
    _rc("contract-initialisers", "Smart contract: initialisers",
        "Can each initialiser run only once, and is the implementation contract initialised?",
        (_C,), 4, ("initializers", "initialisers")),
    _rc("dependency-config", "Dependency configuration",
        "Are dependencies pinned and resolved from the intended registries?",
        (_R,), 2, ("dependencies", "outdated dependencies")),
    _rc("ci-config", "CI configuration",
        "Which workflow triggers run with secrets or write permissions, and what input do they accept?",
        (_R,), 3, ("ci", "ci configuration")),
), key=lambda cls: cls.id))


# Labels that carry an object reference: a template part, a numeric or UUID segment, an id parameter.
_OBJECT_REF_RE = re.compile(
    r"\{[^{}/\s]{1,40}\}|/:[A-Za-z_][A-Za-z0-9_]{0,40}|<[A-Za-z_][A-Za-z0-9_]{0,40}>"
    r"|/[0-9]{1,20}(?=/|\?|$)|/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
    r"|[?&][A-Za-z0-9_]{0,30}(?:id|uuid|guid)="
)


# --------------------------------------------------------------------------- text cleaning

_STRONG_KEY = (
    r"passw(?:or)?d|passwd|passphrase|pwd|secret|api[_\-.]?key|access[_\-.]?key|private[_\-.]?key"
)
_SOFT_KEY = r"token|session|sessid|jwt|signature|credential"
_STRONG_RE = re.compile(_STRONG_KEY, re.IGNORECASE)
_KV_RE = re.compile(
    r"((?:" + _STRONG_KEY + "|" + _SOFT_KEY + r")[A-Za-z0-9_\-.]{0,40})"
    r"([\"']?\s{0,2}[=:]\s{0,2})"
    # A quoted value must end at a delimiter; otherwise the quote is treated as unterminated.
    r"(\"[^\"]{1,512}\"(?=[\s,;&}\])]|$)|'[^']{1,512}'(?=[\s,;&}\])]|$)|[\"']?[^\s&;,\"']{1,512})",
    re.IGNORECASE,
)
_KEYISH_RE = re.compile(
    r"[A-Za-z0-9_\-.]{0,40}(?:" + _STRONG_KEY + "|" + _SOFT_KEY + r")[A-Za-z0-9_\-.]{0,40}", re.IGNORECASE
)
_SEP_RE = re.compile(r"[\"']?\s{0,2}[=:]")
_AUTH_RE = re.compile(
    r"((?:proxy-)?authorization[\"']?\s{0,2}[:=]\s{0,2}[\"']?)"
    r"((?:bearer|basic|digest|token|negotiate)\s{1,3})?"
    r"([^\s,;\"']{1,2048})",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(bearer\s{1,3})([A-Za-z0-9._~+/=\-]{8,2048})", re.IGNORECASE)
_COOKIE_RE = re.compile(r"((?:set-)?cookie[\"']?\s{0,2}[:=]\s{0,2})([^\r\n]{1,4096})", re.IGNORECASE)
_PAIR_RE = re.compile(r"([^=;\s]{1,128}=)([^;\s]{1,4096})")
_USERINFO_RE = re.compile(r"(://[^/\s:@]{1,128}:)([^/\s@]{1,256})(@)")
# Built from pieces so that the source never holds a credential-shaped literal.
_KNOWN_RE = re.compile(
    r"(?:(?:sk|pk|rk)_" r"(?:live|test)_[A-Za-z0-9_]{8,200}"
    r"|A[KS]" r"IA[0-9A-Z]{16}"
    r"|gh[pousr]" r"_[A-Za-z0-9]{20,255}"
    r"|github" r"_pat_[A-Za-z0-9_]{20,255}"
    r"|xox" r"[abposr]-[A-Za-z0-9\-]{10,255}"
    r"|AI" r"za[0-9A-Za-z_\-]{30,45})"
)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{6,2048}\.[A-Za-z0-9_\-]{4,4096}(?:\.[A-Za-z0-9_\-]{0,1024})?")
_RUN_RE = re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{20,4096}(?![A-Za-z0-9_\-])")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# Output of an earlier masking pass; recognised so that cleaning twice changes nothing.
_MASKED_RE = re.compile(r"\*{1,8}|[^\s]{0,4}…\[redacted(?: [0-9]{1,7} chars\])?")
_PEM_BEGIN = "-----BEGIN "
_PEM_WORD = "PRIVATE KEY"
_PEM_GONE = "[private key removed]"
_CUT_TAIL = "_-+=.~%"


def _fit(value: str) -> str:
    """Mask ``value`` with :func:`redact`, never returning something longer than the input."""
    if _MASKED_RE.fullmatch(value):
        return value
    masked = redact(value)
    return masked if len(masked) <= len(value) else "*" * min(len(value), 8)


def _tokenish(value: str) -> bool:
    return len(value) >= 16 or (len(value) >= 8 and any(ch.isdigit() for ch in value))


def _kv_sub(match: re.Match) -> str:
    key, sep, value = match.group(1), match.group(2), match.group(3)
    quote, inner = "", value
    opening = ""
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        quote, inner = value[0], value[1:-1]
    elif value[0] in "\"'":
        opening, inner = value[0], value[1:]
    # After a soft word and a colon, prose is common ("session: rotation reviewed").
    if not _STRONG_RE.search(key) and ":" in sep and not _tokenish(inner):
        return match.group(0)
    return key + sep + opening + quote + _fit(inner) + quote


def _auth_sub(match: re.Match) -> str:
    return match.group(1) + (match.group(2) or "") + _fit(match.group(3))


def _bearer_sub(match: re.Match) -> str:
    return match.group(1) + _fit(match.group(2)) if _tokenish(match.group(2)) else match.group(0)


def _cookie_sub(match: re.Match) -> str:
    return match.group(1) + _PAIR_RE.sub(lambda pair: pair.group(1) + _fit(pair.group(2)), match.group(2))


def _run_sub(match: re.Match) -> str:
    # Long identifiers only: mixed-case with digits from 20 characters, digit-heavy or hex from 32.
    # A UUID is left alone because it is the usual shape of an object reference in a label.
    run = match.group(0)
    if _UUID_RE.fullmatch(run):
        return run
    digits = sum(ch.isdigit() for ch in run)
    mixed = digits >= 3 and any(ch.islower() for ch in run) and any(ch.isupper() for ch in run)
    if mixed or (len(run) >= 32 and (digits >= 8 or (digits and _HEX_RE.fullmatch(run)))):
        return _fit(run)
    return run


def _mask_pairs(text: str) -> str:
    """Apply the key/value rule; a "value" that is itself a key is examined as a key instead."""
    out, pos = [], 0
    for _ in range(len(text) + 1):
        match = _KV_RE.search(text, pos)
        if match is None:
            break
        inner = match.group(3).strip("\"'")
        is_key = _KEYISH_RE.fullmatch(inner.rstrip(":=")) is not None
        if is_key and (inner[-1:] in (":", "=") or _SEP_RE.match(text, match.end())):
            out.append(text[pos:match.start(3)])
            pos = match.start(3)
            continue
        out.append(text[pos:match.start()])
        out.append(_kv_sub(match))
        pos = match.end()
    out.append(text[pos:])
    return "".join(out)


def _strip_pem(text: str) -> str:
    for _ in range(8):
        start = text.find(_PEM_BEGIN)
        while start != -1 and _PEM_WORD not in text[start:start + 60]:
            start = text.find(_PEM_BEGIN, start + 1)
        if start == -1:
            break
        end_marker = text.find("-----END ", start)
        end = len(text)
        if end_marker != -1:
            close = text.find("-----", end_marker + 9)
            end = close + 5 if close != -1 else len(text)
        text = text[:start] + _PEM_GONE + text[end:]
    return text


def _mask(text: str) -> str:
    """Mask credential-shaped parts of an already bounded, single-line text."""
    if _PEM_WORD in text:
        text = _strip_pem(text)
    text = _AUTH_RE.sub(_auth_sub, text)
    text = _COOKIE_RE.sub(_cookie_sub, text)
    text = _BEARER_RE.sub(_bearer_sub, text)
    text = _mask_pairs(text)
    text = _USERINFO_RE.sub(lambda m: m.group(1) + _fit(m.group(2)) + m.group(3), text)
    text = _KNOWN_RE.sub(lambda m: _fit(m.group(0)), text)
    text = _JWT_RE.sub(lambda m: _fit(m.group(0)), text)
    return _RUN_RE.sub(_run_sub, text)


def _clean(value: Any, limit: int, what: str = "text") -> str:
    """Printable single line of at most ``limit`` characters with credentials masked.

    The cut happens before masking and drops the word it lands in, so that a
    secret straddling the limit cannot leave an unmasked prefix behind.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a string")
    text = clip(value, limit * 4)
    if len(text) > limit:
        head = text[: limit - 1]
        end = len(head)
        while end > 0 and (head[end - 1].isalnum() or head[end - 1] in _CUT_TAIL):
            end -= 1
        text = head[:end].rstrip() + "…"
    # Masking one part can expose another (unbalanced quotes); repeat until nothing changes so
    # that cleaning an already cleaned text is a no-op. Each pass only ever hides more.
    for _ in range(6):
        masked = _mask(text)
        if masked == text:
            break
        text = masked
    return text


def _alnum(text: str) -> int:
    return sum(ch.isalnum() for ch in text)


def _phrase(text: str) -> str:
    """Lower-case words only, for matching an exclusion phrase against class names."""
    lowered = text[:200].lower()
    return " ".join("".join(ch if ch.isalnum() else " " for ch in lowered).split())


_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|#!()~])")


def _md(text: str) -> str:
    out = _MD_SPECIAL.sub(r"\\\1", text)
    return out.replace("://", ":\\//").replace("www.", "www\\.")


def _when(value: Any) -> str:
    """Normalise a caller-supplied timestamp to ``YYYY-MM-DDTHH:MM:SSZ`` (UTC), or ``""``."""
    if value is None or value == "":
        return ""
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, date):
        moment = datetime(value.year, value.month, value.day)
    elif isinstance(value, str):
        text = value[:64].strip()
        if not text or len(value) > 64:
            raise ValueError("when must be an ISO 8601 date or date-time")
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            raise ValueError("when must be an ISO 8601 date or date-time") from None
    else:
        raise ValueError("when must be an ISO 8601 string, a date or a datetime")
    try:
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        else:
            moment = moment.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        raise ValueError("when is out of range") from None
    if not 1970 <= moment.year <= 2999:
        raise ValueError("when is out of range")
    return moment.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- coercion

_ITEM_KEYS = frozenset(("id", "kind", "label", "tags", "in_scope", "notes"))
_CLASS_KEYS = frozenset(("id", "title", "question", "applies_to", "weight", "aliases"))
_RECORD_KEYS = frozenset(("item_id", "class_id", "status", "note", "evidence_ref", "when"))
_LEDGER_KEYS = frozenset((
    "format", "version", "items", "classes", "exclusions", "state", "records", "truncated", "plan_notes",
))


def _check_keys(data: Mapping, allowed: frozenset, what: str) -> None:
    for key in data:
        if not isinstance(key, str) or key not in allowed:
            raise ValueError(f"{what} has an unknown field")


def _sequence(value: Any, what: str) -> list | tuple:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{what} must be a list")
    return value


def _auto_id(kind: str, label: str) -> str:
    digest = hashlib.sha256(f"{kind}\x00{label}".encode("utf-8", "replace")).hexdigest()
    return f"{kind}-{digest[:12]}"


def _tags(value: Any) -> tuple:
    if value is None:
        return ()
    out = set()
    for raw in _sequence(value, "tags")[: MAX_TAGS * 4]:
        if not isinstance(raw, str):
            raise ValueError("tags must be strings")
        tag = "-".join(raw[:80].lower().split())
        if not _TAG_RE.fullmatch(tag):
            raise ValueError("a tag must be 1-24 characters of a-z, 0-9, '_', '.', ':' or '-'")
        out.add(tag)
    return tuple(sorted(out)[:MAX_TAGS])


def _item(obj: Any, strict: bool) -> SurfaceItem:
    if isinstance(obj, SurfaceItem):
        obj = obj.to_dict()
    if not isinstance(obj, Mapping):
        raise ValueError("a surface item must be an object")
    if strict:
        _check_keys(obj, _ITEM_KEYS, "surface item")
    kind = obj.get("kind")
    if not isinstance(kind, str) or kind not in _KIND_ORDER:
        raise ValueError("surface item kind must be one of " + ", ".join(SURFACE_KINDS))
    label = _clean(obj.get("label"), MAX_LABEL_CHARS, "label")
    if not label:
        raise ValueError("a surface item needs a label")
    in_scope = obj.get("in_scope")
    if in_scope is not None and not isinstance(in_scope, bool):
        raise ValueError("in_scope must be true, false or absent")
    raw_id = obj.get("id")
    if raw_id is None and not strict:
        item_id = _auto_id(kind, label)
    else:
        if not isinstance(raw_id, str) or len(raw_id) > 64 or not _ITEM_ID_RE.fullmatch(raw_id):
            raise ValueError("item id must be 1-64 characters of letters, digits, '.', '_', ':' or '-'")
        if _mask(raw_id) != raw_id:
            raise ValueError("item id looks like a credential; choose a plain identifier")
        item_id = raw_id
    return SurfaceItem(
        id=item_id, kind=kind, label=label, tags=_tags(obj.get("tags")),
        in_scope=in_scope, notes=_clean(obj.get("notes"), MAX_NOTE_CHARS, "notes"),
    )


def _item_sort_key(item: SurfaceItem) -> tuple:
    return (_KIND_ORDER[item.kind], item.label.casefold(), item.label, item.id)


def _class(obj: Any, strict: bool) -> ReviewClass:
    if isinstance(obj, str) and not strict:
        found = _CATALOGUE_BY_ID.get(obj) if len(obj) <= 48 else None
        if found is None:
            raise ValueError("unknown review class id")
        return found
    if isinstance(obj, ReviewClass):
        obj = obj.to_dict()
    if not isinstance(obj, Mapping):
        raise ValueError("a review class must be an object or a catalogue id")
    if strict:
        _check_keys(obj, _CLASS_KEYS, "review class")
    cid = obj.get("id")
    if not isinstance(cid, str) or not _CLASS_ID_RE.fullmatch(cid):
        raise ValueError("class id must be 1-48 characters of a-z, 0-9, '.' or '-'")
    title = _clean(obj.get("title"), 120, "class title")
    question = _clean(obj.get("question"), 300, "class question")
    if not title or not question:
        raise ValueError("a review class needs a title and a question")
    kinds = set()
    for kind in _sequence(obj.get("applies_to"), "applies_to")[: len(SURFACE_KINDS) * 4]:
        if not isinstance(kind, str) or kind not in _KIND_ORDER:
            raise ValueError("applies_to must name surface kinds")
        kinds.add(kind)
    if not kinds:
        raise ValueError("applies_to must name at least one surface kind")
    weight = obj.get("weight", 3)
    if isinstance(weight, bool) or not isinstance(weight, int) or not 1 <= weight <= 5:
        raise ValueError("class weight must be an integer from 1 to 5")
    aliases = set()
    for alias in _sequence(obj.get("aliases") or (), "aliases")[:48]:
        if not isinstance(alias, str):
            raise ValueError("aliases must be strings")
        phrase = _phrase(_clean(alias, 60, "alias"))
        if phrase:
            aliases.add(phrase)
    return ReviewClass(
        id=cid, title=title, question=question,
        applies_to=tuple(sorted(kinds, key=_KIND_ORDER.__getitem__)),
        weight=weight, aliases=tuple(sorted(aliases)[:12]),
    )


# The built-in classes pass through the same validation as caller-supplied ones, so a ledger
# that carries them reads back unchanged.
CATALOGUE: tuple = tuple(_class(cls.to_dict(), strict=True) for cls in _CATALOGUE_RAW)
_CATALOGUE_BY_ID = {cls.id: cls for cls in CATALOGUE}


def _record_from(obj: Any) -> Record:
    if isinstance(obj, Record):
        obj = obj.to_dict()
    if not isinstance(obj, Mapping):
        raise ValueError("a record must be an object")
    _check_keys(obj, _RECORD_KEYS, "record")
    item_id, class_id, status = obj.get("item_id"), obj.get("class_id"), obj.get("status")
    if not isinstance(item_id, str) or not isinstance(class_id, str):
        raise ValueError("a record needs item_id and class_id")
    if not isinstance(status, str) or status not in ALLOWED_TRANSITIONS:
        raise ValueError("unknown status in record")
    when = obj.get("when")
    if when is not None and not isinstance(when, str):
        raise ValueError("when must be an ISO 8601 string")
    rec = Record(
        item_id=item_id, class_id=class_id, status=status,
        note=_clean(obj.get("note"), MAX_NOTE_CHARS, "note"),
        evidence_ref=_clean(obj.get("evidence_ref"), MAX_REF_CHARS, "evidence_ref"),
        when=_when(when),
    )
    _check_claim(rec.status, rec.note, rec.evidence_ref)
    return rec


def _check_claim(status: str, note: str, evidence_ref: str) -> None:
    if status in _NOTE_REQUIRED and _alnum(note) < MIN_NOTE_ALNUM:
        raise ValueError(f"status {status} needs a note that says what was looked at")
    if status == "reported" and not (note or evidence_ref):
        raise ValueError("status reported needs a note or an evidence reference")


def _coerce_ledger(obj: Any) -> Ledger:
    if isinstance(obj, Ledger):
        return obj
    if isinstance(obj, (str, bytes, bytearray)):
        return from_json(obj)
    if isinstance(obj, Mapping):
        return ledger_from_dict(obj)
    raise ValueError("ledger must be a Ledger, a dict or JSON text")


# --------------------------------------------------------------------------- derived views

class _Index:
    """Lookup tables and the cell grant per item, computed once per ledger."""

    __slots__ = ("items", "classes", "by_kind", "granted", "cut", "total", "excluded", "state")

    def __init__(self, ledger: Ledger) -> None:
        self.items = {item.id: item for item in ledger.items}
        self.classes = {cls.id: cls for cls in ledger.classes}
        self.by_kind = {
            kind: tuple(cls for cls in ledger.classes if kind in cls.applies_to) for kind in SURFACE_KINDS
        }
        self.granted: dict[str, int] = {}
        total, cut = 0, False
        for item in ledger.items:
            count = 0 if item.in_scope is False else len(self.by_kind[item.kind])
            if count > MAX_CELLS - total:
                count, cut = MAX_CELLS - total, True
            self.granted[item.id] = count
            total += count
        self.cut, self.total = cut, total
        self.excluded = frozenset(ledger.exclusions)
        self.state = {(rec.item_id, rec.class_id): rec for rec in ledger.state}

    def has_cell(self, item_id: str, class_id: str) -> bool:
        item = self.items.get(item_id)
        if item is None:
            return False
        row = self.by_kind[item.kind][: self.granted[item_id]]
        return any(cls.id == class_id for cls in row)

    def row(self, item: SurfaceItem) -> tuple:
        return self.by_kind[item.kind][: self.granted[item.id]]

    def status(self, item_id: str, class_id: str) -> str:
        if class_id in self.excluded:
            return "excluded-by-program"
        rec = self.state.get((item_id, class_id))
        return rec.status if rec is not None else "todo"


def _priority(item: SurfaceItem, cls: ReviewClass) -> int:
    factor = max((TAG_WEIGHTS.get(tag, 1) for tag in item.tags), default=1)
    return cls.weight * factor


def _is_high(cls: ReviewClass, priority: int) -> bool:
    return cls.weight >= 5 or priority >= HIGH_PRIORITY


def _has_object_ref(item: SurfaceItem) -> bool:
    return "object-id" in item.tags or _OBJECT_REF_RE.search(item.label) is not None


class _Stats:
    """One pass over the matrix; shared by the summary, the checklist and the signals."""

    __slots__ = (
        "by_status", "applicable", "tested", "kind_rows", "class_rows", "open_cells",
        "candidates", "blocked", "items_zero", "classes_never", "out_of_scope", "object_gap",
    )

    def __init__(self, ledger: Ledger) -> None:
        index = ledger._index
        by_status = dict.fromkeys(STATUSES, 0)
        kinds: dict[str, list] = {}
        classes = {cls.id: [0, 0, 0] for cls in ledger.classes}
        open_cells, candidates, items_zero, out_of_scope, object_gap = [], [], [], [], []
        blocked = 0
        state, excluded = index.state, index.excluded
        for pos, item in enumerate(ledger.items):
            if item.in_scope is False:
                out_of_scope.append(item)
                continue
            kind_row = kinds.setdefault(item.kind, [0, 0, 0, 0])
            kind_row[0] += 1
            item_applicable = item_tested = 0
            for cls in index.row(item):
                if cls.id in excluded:
                    status = "excluded-by-program"
                else:
                    rec = state.get((item.id, cls.id))
                    status = rec.status if rec is not None else "todo"
                by_status[status] += 1
                class_row = classes[cls.id]
                kind_row[1] += 1
                class_row[0] += 1
                if status in ("excluded-by-program", "not-applicable"):
                    continue
                item_applicable += 1
                class_row[1] += 1
                if status in TESTED_STATUSES:
                    item_tested += 1
                    class_row[2] += 1
                    if status == "candidate":
                        candidates.append((item, cls))
                    continue
                priority = _priority(item, cls)
                open_cells.append((-priority, _OPEN_RANK[status], pos, cls.id, item, cls, status))
                if status == "blocked":
                    blocked += 1
                if cls.id == "access-control-object" and item.kind == "endpoint" and _has_object_ref(item):
                    object_gap.append(item)
            kind_row[2] += item_applicable
            kind_row[3] += item_tested
            if item_applicable and not item_tested:
                items_zero.append(item)
        open_cells.sort(key=lambda row: row[:4])
        self.by_status = by_status
        self.applicable = sum(row[1] for row in classes.values())
        self.tested = sum(row[2] for row in classes.values())
        self.kind_rows = kinds
        self.class_rows = classes
        self.open_cells = open_cells
        self.candidates = candidates
        self.blocked = blocked
        self.items_zero = items_zero
        self.classes_never = [cls for cls in ledger.classes if classes[cls.id][1] and not classes[cls.id][2]]
        self.out_of_scope = out_of_scope
        self.object_gap = object_gap


def _percent(tested: int, applicable: int) -> float:
    return round(100.0 * tested / applicable, 1) if applicable else 0.0


def _assemble(items, classes, exclusions, state, records, truncated, plan_notes) -> Ledger:
    """Put a ledger into canonical order and drop state that has no cell in the plan."""
    items = tuple(sorted(items, key=_item_sort_key))
    classes = tuple(sorted(classes, key=lambda cls: cls.id))
    class_ids = {cls.id for cls in classes}
    flags = set(truncated)
    notes = list(plan_notes)
    draft = Ledger(items=items, classes=classes)
    index = draft._index
    if index.cut:
        flags.add("cells")
    kept_state = {}
    for rec in state:
        if index.has_cell(rec.item_id, rec.class_id):
            kept_state[(rec.item_id, rec.class_id)] = rec
    if len(kept_state) < len(state):
        notes.append(f"{len(state) - len(kept_state)} current records had no cell in the plan and were left out")
    kept_records = [rec for rec in records if index.has_cell(rec.item_id, rec.class_id)]
    if len(kept_records) > MAX_RECORDS:
        kept_records = kept_records[-MAX_RECORDS:]
        flags.add("records")
    return Ledger(
        items=items,
        classes=classes,
        exclusions=tuple(sorted(cid for cid in set(exclusions) if cid in class_ids)),
        state=tuple(kept_state[key] for key in sorted(kept_state)),
        records=tuple(kept_records),
        truncated=tuple(name for name in _TRUNCATION_NAMES if name in flags),
        plan_notes=tuple(sorted(set(notes))[:MAX_PLAN_NOTES]),
    )


# --------------------------------------------------------------------------- public API

def build_plan(surface_items: Any, classes: Any = None, program_exclusions: Any = None) -> Ledger:
    """Create a ledger whose cells are every applicable (item, class) pair, all ``todo``.

    ``surface_items`` is a list of dicts (``kind``, ``label`` and optionally
    ``id``, ``tags``, ``in_scope``, ``notes``) or :class:`SurfaceItem` objects.
    An item without ``id`` gets a stable key derived from kind and label; a
    repeated id is counted in ``plan_notes`` and the first one is kept.
    ``classes`` is ``None`` for the built-in catalogue, or a list of catalogue
    ids, dicts or :class:`ReviewClass` objects. ``program_exclusions`` is a list
    of class ids or phrases; matching classes read ``excluded-by-program``.
    """
    flags = set()
    notes = []
    if classes is None:
        class_list = list(CATALOGUE)
    else:
        raw_classes = _sequence(classes, "classes")
        if len(raw_classes) > MAX_CLASSES:
            raw_classes = raw_classes[:MAX_CLASSES]
            flags.add("classes")
        class_list = [_class(obj, strict=False) for obj in raw_classes]
        if len({cls.id for cls in class_list}) != len(class_list):
            raise ValueError("review class ids must be unique")
        if not class_list:
            raise ValueError("classes must not be empty")

    seen: dict[str, SurfaceItem] = {}
    duplicates = 0
    raw_items = _sequence(surface_items, "surface_items")
    for pos, obj in enumerate(raw_items):
        if len(seen) >= MAX_ITEMS or pos >= MAX_ITEMS * 4:
            flags.add("items")
            break
        item = _item(obj, strict=False)
        if item.id in seen:
            duplicates += 1
        else:
            seen[item.id] = item
    if duplicates:
        notes.append(f"{duplicates} surface items repeated an id and were left out")
    unlabelled = sum(1 for item in seen.values() if item.in_scope is None)
    if unlabelled:
        notes.append(f"{unlabelled} surface items carry no in_scope label")

    excluded = set()
    if program_exclusions is not None:
        raw_terms = _sequence(program_exclusions, "program_exclusions")
        if len(raw_terms) > MAX_EXCLUSIONS:
            raw_terms = raw_terms[:MAX_EXCLUSIONS]
            notes.append(f"only the first {MAX_EXCLUSIONS} programme exclusions were read")
        for term in raw_terms:
            if not isinstance(term, str):
                raise ValueError("program_exclusions must be strings")
            shown = _clean(term, 80, "exclusion")
            phrase = _phrase(shown)
            hits = [
                cls.id for cls in class_list
                if shown.strip().lower() == cls.id
                or (phrase and (phrase == _phrase(cls.id) or phrase == _phrase(cls.title) or phrase in cls.aliases))
            ]
            if hits:
                excluded.update(hits)
            elif shown:
                notes.append(f"programme exclusion matched no review class and excludes nothing: {shown}")
    return _assemble(seen.values(), class_list, excluded, (), (), flags, notes)


def _resolve_item(ledger: Ledger, item: Any) -> SurfaceItem:
    index = ledger._index
    if isinstance(item, SurfaceItem):
        item = item.id
    elif isinstance(item, Mapping):
        if isinstance(item.get("id"), str):
            item = item["id"]
        elif isinstance(item.get("kind"), str) and isinstance(item.get("label"), str):
            item = _auto_id(item["kind"][:40], _clean(item["label"], MAX_LABEL_CHARS, "label"))
        else:
            raise ValueError("item must carry an id, or a kind and a label")
    if not isinstance(item, str) or len(item) > MAX_LABEL_CHARS * 16:
        raise ValueError("item must be an item id, a label, a dict or a SurfaceItem")
    found = index.items.get(item)
    if found is not None:
        return found
    label = _clean(item, MAX_LABEL_CHARS, "label")
    matches = [candidate for candidate in ledger.items if candidate.label == label]
    if len(matches) == 1:
        return matches[0]
    if matches:
        raise ValueError("label matches more than one surface item; use the item id")
    raise ValueError("unknown surface item")


def record(
    ledger: Any, item: Any, class_id: str, status: str,
    note: str = "", evidence_ref: str = "", when: Any = None,
) -> Ledger:
    """Return a new ledger with one more record for the cell (``item``, ``class_id``).

    ``item`` is an item id, an exact label, a dict or a :class:`SurfaceItem`.
    ``tested-nothing-found``, ``not-applicable`` and ``excluded-by-program``
    need a note of at least :data:`MIN_NOTE_ALNUM` letters or digits;
    ``reported`` needs a note or an evidence reference. A cell of a class the
    programme excludes, or of an item labelled out of scope, takes no record.
    The clock is never read: ``when`` is stored only when the caller passes it.
    """
    led = _coerce_ledger(ledger)
    index = led._index
    target = _resolve_item(led, item)
    if not isinstance(class_id, str) or class_id not in index.classes:
        raise ValueError("unknown review class")
    if not isinstance(status, str) or status not in ALLOWED_TRANSITIONS:
        raise ValueError("status must be one of " + ", ".join(STATUSES))
    if target.in_scope is False:
        raise ValueError("item is labelled out of scope and takes no records")
    cls = index.classes[class_id]
    if target.kind not in cls.applies_to:
        raise ValueError("this review class does not apply to that kind of item")
    if not index.has_cell(target.id, class_id):
        raise ValueError("cell is outside the planned matrix (cell cap reached)")
    if class_id in index.excluded and status != "excluded-by-program":
        raise ValueError("this review class is excluded by the programme in this plan")
    clean_note = _clean(note, MAX_NOTE_CHARS, "note")
    clean_ref = _clean(evidence_ref, MAX_REF_CHARS, "evidence_ref")
    _check_claim(status, clean_note, clean_ref)
    current = index.status(target.id, class_id)
    if status not in ALLOWED_TRANSITIONS[current]:
        raise ValueError(f"a cell cannot go from {current} to {status}")
    rec = Record(target.id, class_id, status, clean_note, clean_ref, _when(when))
    state = dict(index.state)
    state[(target.id, class_id)] = rec
    records = led.records + (rec,)
    flags = set(led.truncated)
    if len(records) > MAX_RECORDS:
        records = records[-MAX_RECORDS:]
        flags.add("records")
    return Ledger(
        items=led.items, classes=led.classes, exclusions=led.exclusions,
        state=tuple(state[key] for key in sorted(state)), records=records,
        truncated=tuple(name for name in _TRUNCATION_NAMES if name in flags),
        plan_notes=led.plan_notes,
    )


def cells(ledger: Any) -> list[Cell]:
    """Every cell of the plan with its current status, in item then class order."""
    led = _coerce_ledger(ledger)
    index = led._index
    out = []
    for item in led.items:
        for cls in index.row(item):
            status = index.status(item.id, cls.id)
            rec = index.state.get((item.id, cls.id))
            priority = _priority(item, cls)
            out.append(Cell(
                item_id=item.id, kind=item.kind, label=item.label, class_id=cls.id, class_title=cls.title,
                status=status, priority=priority, high_priority=_is_high(cls, priority),
                note=rec.note if rec else "", evidence_ref=rec.evidence_ref if rec else "",
                when=rec.when if rec else "",
            ))
    return out


def _blocker(reason: str, item: SurfaceItem | None = None, cls: ReviewClass | None = None,
             status: str = "", priority: int = 0) -> dict:
    return {
        "reason": reason,
        "item_id": item.id if item else "",
        "label": item.label if item else "",
        "class_id": cls.id if cls else "",
        "status": status,
        "priority": priority,
    }


def summarize(ledger: Any) -> CoverageSummary:
    """Coverage per kind, per class and overall, what is open, and whether the pass may close."""
    led = _coerce_ledger(ledger)
    stats = led._stats
    index = led._index

    by_kind = tuple(
        {
            "kind": kind, "items": row[0], "cells": row[1], "applicable": row[2],
            "tested": row[3], "percent": _percent(row[3], row[2]),
        }
        for kind, row in sorted(stats.kind_rows.items(), key=lambda pair: _KIND_ORDER[pair[0]])
    )
    by_class = tuple(
        {
            "class_id": cls.id, "title": cls.title, "cells": row[0], "applicable": row[1],
            "tested": row[2], "percent": _percent(row[2], row[1]),
            "excluded_by_program": cls.id in index.excluded,
        }
        for cls in led.classes
        for row in (stats.class_rows[cls.id],)
        if row[0]
    )
    untested = tuple(
        {
            "item_id": item.id, "kind": item.kind, "label": item.label, "class_id": cls.id,
            "class_title": cls.title, "status": status, "priority": -neg,
            "high_priority": _is_high(cls, -neg),
        }
        for neg, _rank, _pos, _cid, item, cls, status in stats.open_cells[:MAX_SUMMARY_ROWS]
    )

    blockers = []
    if not stats.applicable:
        blockers.append(_blocker("plan-has-no-applicable-cells"))
    if "cells" in led.truncated or "items" in led.truncated:
        blockers.append(_blocker("plan-was-cut-by-a-cap"))
    for neg, _rank, _pos, _cid, item, cls, status in stats.open_cells:
        if _is_high(cls, -neg):
            blockers.append(_blocker(f"high-priority-{status}", item, cls, status, -neg))
    for item, cls in stats.candidates:
        blockers.append(_blocker("candidate-open", item, cls, "candidate", _priority(item, cls)))
    for item in stats.items_zero:
        blockers.append(_blocker("item-has-no-tested-class", item))

    totals = {
        "items": len(led.items) - len(stats.out_of_scope),
        "classes": len(led.classes),
        "cells": index.total,
        "applicable": stats.applicable,
        "tested": stats.tested,
        "percent": _percent(stats.tested, stats.applicable),
        "by_status": dict(stats.by_status),
    }
    truncated = {name: name in led.truncated for name in _TRUNCATION_NAMES}
    truncated["untested"] = len(stats.open_cells) > MAX_SUMMARY_ROWS
    truncated["items_without_tested"] = len(stats.items_zero) > MAX_SUMMARY_ROWS
    truncated["blockers"] = len(blockers) > MAX_BLOCKERS
    return CoverageSummary(
        measured=(
            "Cells the hunter marked tested (tested-nothing-found, candidate, reported) over applicable "
            "cells (all cells except not-applicable and excluded-by-program), from the ledger's own records."
        ),
        totals=totals,
        by_kind=by_kind,
        by_class=by_class,
        untested=untested,
        untested_total=len(stats.open_cells),
        items_without_tested=tuple(
            {"item_id": item.id, "kind": item.kind, "label": item.label}
            for item in stats.items_zero[:MAX_SUMMARY_ROWS]
        ),
        items_without_tested_total=len(stats.items_zero),
        classes_never_tested=tuple(cls.id for cls in stats.classes_never),
        out_of_scope_items=len(stats.out_of_scope),
        ready_to_conclude=not blockers,
        blockers=tuple(blockers[:MAX_BLOCKERS]),
        blockers_total=len(blockers),
        truncated=truncated,
        plan_notes=led.plan_notes,
    )


def next_steps(ledger: Any, limit: int = 10) -> NextSteps:
    """The open cells to look at next, highest priority first, each with its review question.

    Cells already ``in-progress`` come before ``todo`` cells of the same
    priority. ``blocked`` cells are counted but not listed.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_STEPS:
        raise ValueError(f"limit must be an integer from 1 to {MAX_STEPS}")
    led = _coerce_ledger(ledger)
    stats = led._stats
    steps = []
    workable = 0
    for neg, _rank, _pos, _cid, item, cls, status in stats.open_cells:
        if status == "blocked":
            continue
        workable += 1
        if len(steps) < limit:
            steps.append(NextStep(
                item_id=item.id, kind=item.kind, label=item.label, class_id=cls.id, class_title=cls.title,
                question=cls.question, status=status, priority=-neg, high_priority=_is_high(cls, -neg),
            ))
    return NextSteps(
        measured="Open cells (in-progress, todo) ranked by class weight times the item's highest tag factor.",
        steps=tuple(steps),
        open_total=workable,
        blocked_total=stats.blocked,
        truncated=workable > len(steps),
    )


def _merge_item(left: SurfaceItem, right: SurfaceItem) -> SurfaceItem:
    if left.kind != right.kind:
        raise ValueError("the ledgers disagree on the kind of a surface item")
    if False in (left.in_scope, right.in_scope):
        in_scope: bool | None = False
    elif True in (left.in_scope, right.in_scope):
        in_scope = True
    else:
        in_scope = None
    return SurfaceItem(
        id=left.id, kind=left.kind, label=min(left.label, right.label),
        tags=tuple(sorted(set(left.tags) | set(right.tags))[:MAX_TAGS]),
        in_scope=in_scope, notes=max(left.notes, right.notes),
    )


def _state_key(rec: Record) -> tuple:
    return (rec.when, _TIE_RANK[rec.status], rec.note, rec.evidence_ref)


def _history_key(rec: Record) -> tuple:
    return (rec.when, rec.item_id, rec.class_id, _TIE_RANK[rec.status], rec.note, rec.evidence_ref)


def merge(ledger_a: Any, ledger_b: Any) -> Ledger:
    """Combine two ledgers of the same engagement; the result does not depend on argument order.

    Items and classes are united by id (an item labelled out of scope in either
    ledger stays out of scope; differing class definitions are an error). Per
    cell the record with the latest ``when`` wins, a record without ``when``
    counting as oldest; ties are resolved as the module docstring describes.
    Histories are united without duplicates and ordered by ``when``.
    """
    left, right = _coerce_ledger(ledger_a), _coerce_ledger(ledger_b)
    flags = set(left.truncated) | set(right.truncated)

    items = {item.id: item for item in left.items}
    for item in right.items:
        items[item.id] = _merge_item(items[item.id], item) if item.id in items else item
    item_list = sorted(items.values(), key=_item_sort_key)
    if len(item_list) > MAX_ITEMS:
        item_list = item_list[:MAX_ITEMS]
        flags.add("items")

    classes = {cls.id: cls for cls in left.classes}
    for cls in right.classes:
        if classes.setdefault(cls.id, cls) != cls:
            raise ValueError("the ledgers define a review class differently")
    class_list = sorted(classes.values(), key=lambda cls: cls.id)
    if len(class_list) > MAX_CLASSES:
        class_list = class_list[:MAX_CLASSES]
        flags.add("classes")

    state: dict[tuple, Record] = {}
    for rec in left.state + right.state:
        key = (rec.item_id, rec.class_id)
        if key not in state or _state_key(rec) > _state_key(state[key]):
            state[key] = rec
    history = sorted(set(left.records) | set(right.records), key=_history_key)
    return _assemble(
        item_list, class_list, set(left.exclusions) | set(right.exclusions),
        tuple(state.values()), history, flags, left.plan_notes + right.plan_notes,
    )


def ledger_from_dict(data: Any) -> Ledger:
    """Validate the dict form of a ledger strictly and return a :class:`Ledger`.

    Unknown fields, unknown ids, a wrong format or version, a count over a cap
    and a ``tested-nothing-found`` record without a note are all ``ValueError``.
    Text fields are cleaned and masked again, so a ledger written elsewhere
    cannot carry a credential-shaped value through.
    """
    if not isinstance(data, Mapping):
        raise ValueError("ledger must be an object")
    _check_keys(data, _LEDGER_KEYS, "ledger")
    if data.get("format") != FORMAT_NAME:
        raise ValueError("not a hunt-coverage ledger")
    version = data.get("version")
    if isinstance(version, bool) or version != FORMAT_VERSION:
        raise ValueError("unsupported ledger version")

    raw_items = _sequence(data.get("items"), "items")
    raw_classes = _sequence(data.get("classes"), "classes")
    raw_state = _sequence(data.get("state", ()), "state")
    raw_records = _sequence(data.get("records", ()), "records")
    if len(raw_items) > MAX_ITEMS:
        raise ValueError("too many surface items")
    if len(raw_classes) > MAX_CLASSES:
        raise ValueError("too many review classes")
    if len(raw_state) > MAX_CELLS:
        raise ValueError("too many current records")
    if len(raw_records) > MAX_RECORDS:
        raise ValueError("too many history records")

    items = [_item(obj, strict=True) for obj in raw_items]
    if len({item.id for item in items}) != len(items):
        raise ValueError("surface item ids must be unique")
    classes = [_class(obj, strict=True) for obj in raw_classes]
    if len({cls.id for cls in classes}) != len(classes):
        raise ValueError("review class ids must be unique")
    class_ids = {cls.id for cls in classes}

    exclusions = _sequence(data.get("exclusions", ()), "exclusions")
    if len(exclusions) > MAX_CLASSES or any(not isinstance(cid, str) or cid not in class_ids for cid in exclusions):
        raise ValueError("exclusions must be ids of classes in the ledger")

    truncated = data.get("truncated", {})
    if not isinstance(truncated, Mapping):
        raise ValueError("truncated must be an object")
    for name, flag in truncated.items():
        if name not in _TRUNCATION_NAMES or not isinstance(flag, bool):
            raise ValueError("truncated has an unknown flag")
    raw_notes = _sequence(data.get("plan_notes", ()), "plan_notes")
    if len(raw_notes) > MAX_PLAN_NOTES:
        raise ValueError("too many plan notes")
    plan_notes = [_clean(note, 300, "plan note") for note in raw_notes]

    probe = Ledger(
        items=tuple(sorted(items, key=_item_sort_key)), classes=tuple(sorted(classes, key=lambda c: c.id)),
    )
    index = probe._index
    state = [_record_from(obj) for obj in raw_state]
    records = [_record_from(obj) for obj in raw_records]
    for rec in state + records:
        if not index.has_cell(rec.item_id, rec.class_id):
            raise ValueError("a record names a cell that is not in the plan")
    if len({(rec.item_id, rec.class_id) for rec in state}) != len(state):
        raise ValueError("state holds more than one record for a cell")
    return _assemble(
        items, classes, exclusions, state, records,
        [name for name, flag in truncated.items() if flag], [note for note in plan_notes if note],
    )


def _reject_constant(_name: str) -> Any:
    raise ValueError("non-finite numbers are not allowed")


def _unique_pairs(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate field in JSON object")
    return out


def from_json(text: Any) -> Ledger:
    """Parse the JSON text of :func:`to_json`; any malformed or oversized input is ``ValueError``."""
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_JSON_CHARS:
            raise ValueError("ledger JSON is larger than the cap")
        text = bytes(text).decode("utf-8", "replace")
    if not isinstance(text, str):
        raise ValueError("ledger JSON must be text")
    if len(text) > MAX_JSON_CHARS:
        raise ValueError("ledger JSON is larger than the cap")
    try:
        data = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_unique_pairs)
    except RecursionError:
        raise ValueError("ledger JSON is nested too deeply") from None
    except ValueError as exc:
        if isinstance(exc, json.JSONDecodeError):
            raise ValueError("ledger JSON is not valid JSON") from None
        raise ValueError(f"ledger JSON rejected: {clip(exc, 80)}") from None
    return ledger_from_dict(data)


def to_json(ledger: Any, indent: int | None = None) -> str:
    """Canonical JSON text of the ledger (sorted keys, ASCII only).

    If the text would exceed :data:`MAX_JSON_CHARS` the history is left out and
    the ``records`` flag is set; if it is still too large a ``ValueError`` is
    raised. The current record of every cell is always kept.
    """
    if indent is not None and (isinstance(indent, bool) or not isinstance(indent, int) or not 0 <= indent <= 8):
        raise ValueError("indent must be None or an integer from 0 to 8")
    led = _coerce_ledger(ledger)
    separators = (",", ":") if indent is None else (",", ": ")

    def dump(target: Ledger) -> str:
        return json.dumps(target.to_dict(), sort_keys=True, ensure_ascii=True, indent=indent, separators=separators)

    text = dump(led)
    if len(text) > MAX_JSON_CHARS and led.records:
        flags = set(led.truncated) | {"records"}
        led = Ledger(
            items=led.items, classes=led.classes, exclusions=led.exclusions, state=led.state, records=(),
            truncated=tuple(name for name in _TRUNCATION_NAMES if name in flags), plan_notes=led.plan_notes,
        )
        text = dump(led)
    if len(text) > MAX_JSON_CHARS:
        raise ValueError("ledger is larger than the JSON cap")
    return text


def progress_by_day(ledger: Any) -> Progress:
    """Count the history records per UTC day; records without ``when`` are counted as undated."""
    led = _coerce_ledger(ledger)
    days: dict[str, dict] = {}
    undated = 0
    for rec in led.records:
        if not rec.when:
            undated += 1
            continue
        day = days.setdefault(rec.when[:10], {"records": 0, "by_status": {}, "cells": set()})
        day["records"] += 1
        day["by_status"][rec.status] = day["by_status"].get(rec.status, 0) + 1
        day["cells"].add((rec.item_id, rec.class_id))
    rows = tuple(
        {
            "date": name,
            "records": day["records"],
            "cells": len(day["cells"]),
            "tested": sum(day["by_status"].get(status, 0) for status in TESTED_STATUSES),
            "by_status": {status: day["by_status"][status] for status in STATUSES if status in day["by_status"]},
        }
        for name, day in sorted(days.items())
    )
    return Progress(
        measured="History records per UTC day, grouped by the status each record set.",
        days=rows, undated=undated, history_truncated="records" in led.truncated,
    )


# --------------------------------------------------------------------------- Markdown

def _bounded_int(value: Any, name: str, top: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= top:
        raise ValueError(f"{name} must be an integer from 1 to {top}")
    return value


def _join(lines: list) -> str:
    out, size = [], 0
    for line in lines:
        size += len(line) + 1
        if size > MAX_MARKDOWN_CHARS:
            out.append("_Output cut at the size cap._")
            break
        out.append(line)
    return "\n".join(out) + "\n"


def render_matrix_markdown(ledger: Any, max_rows: int = 100, max_columns: int = 30) -> str:
    """Markdown tables, one per surface kind: items down, review classes across, status codes inside."""
    max_rows = _bounded_int(max_rows, "max_rows", 500)
    max_columns = _bounded_int(max_columns, "max_columns", MAX_CLASSES)
    led = _coerce_ledger(ledger)
    index = led._index
    legend = ", ".join(f"{code} = {status}" for status, code in _STATUS_CODES.items())
    lines = ["# Coverage matrix", "", f"Legend: {legend}, - = no cell.", ""]
    by_kind: dict[str, list] = {}
    for item in led.items:
        by_kind.setdefault(item.kind, []).append(item)
    left = max_rows
    hidden_rows = 0
    for kind in SURFACE_KINDS:
        group = by_kind.get(kind)
        if not group:
            continue
        if left <= 0:
            hidden_rows += len(group)
            continue
        columns = index.by_kind[kind]
        shown_columns = columns[:max_columns]
        lines.append(f"## {kind} ({_count(len(group), 'item')})")
        lines.append("")
        lines.append("| Item | " + " | ".join(cls.id for cls in shown_columns) + " |")
        lines.append("|---|" + "---|" * len(shown_columns))
        for item in group[:left]:
            granted = {cls.id for cls in index.row(item)}
            codes = [
                _STATUS_CODES[index.status(item.id, cls.id)] if cls.id in granted else "-"
                for cls in shown_columns
            ]
            suffix = " (out of scope)" if item.in_scope is False else ""
            lines.append(f"| {_md(item.label)}{suffix} | " + " | ".join(codes) + " |")
        hidden_rows += max(len(group) - left, 0)
        left -= min(len(group), left)
        lines.append("")
        if len(columns) > len(shown_columns):
            lines.append(f"_{len(columns) - len(shown_columns)} more classes not shown for this kind._")
            lines.append("")
    if hidden_rows:
        lines.append(f"_{hidden_rows} more items not shown._")
    if not led.items:
        lines.append("_The plan holds no surface items._")
    return _join(lines)


def render_summary_markdown(ledger: Any, max_rows: int = 20) -> str:
    """Markdown summary: coverage tables, what blocks closing the pass, and the open cells to rank first.

    Accepts a ledger or a :class:`CoverageSummary`.
    """
    max_rows = _bounded_int(max_rows, "max_rows", MAX_SUMMARY_ROWS)
    summary = ledger if isinstance(ledger, CoverageSummary) else summarize(ledger)
    totals = summary.totals
    lines = [
        "# Coverage summary",
        "",
        f"- Tested cells: {totals['tested']} of {totals['applicable']} applicable ({totals['percent']}%)",
        f"- Surface items planned: {totals['items']} (labelled out of scope: {summary.out_of_scope_items})",
        f"- Ready to conclude: {'yes' if summary.ready_to_conclude else 'no'}",
        "",
        "## By surface kind",
        "",
        "| Kind | Items | Applicable | Tested | Percent |",
        "|---|---|---|---|---|",
    ]
    for row in summary.by_kind:
        lines.append(f"| {row['kind']} | {row['items']} | {row['applicable']} | {row['tested']} | {row['percent']} |")
    lines += ["", "## By review class", "", "| Class | Applicable | Tested | Percent |", "|---|---|---|---|"]
    for row in summary.by_class:
        mark = " (excluded by programme)" if row["excluded_by_program"] else ""
        lines.append(f"| {_md(row['title'])}{mark} | {row['applicable']} | {row['tested']} | {row['percent']} |")
    lines += ["", f"## What blocks closing the pass ({summary.blockers_total})", ""]
    for row in summary.blockers[:max_rows]:
        where = f": {_md(row['label'])}" if row["label"] else ""
        cls = f" / {row['class_id']}" if row["class_id"] else ""
        lines.append(f"- {row['reason']}{where}{cls}")
    if summary.blockers_total > min(max_rows, len(summary.blockers)):
        lines.append(f"- _{summary.blockers_total - min(max_rows, len(summary.blockers))} more not shown._")
    if not summary.blockers:
        lines.append("- Nothing recorded as open.")
    lines += ["", f"## Open cells by priority ({summary.untested_total})", ""]
    for row in summary.untested[:max_rows]:
        lines.append(f"- [{row['priority']}] {_md(row['label'])} / {_md(row['class_title'])} ({row['status']})")
    if summary.untested_total > min(max_rows, len(summary.untested)):
        lines.append(f"- _{summary.untested_total - min(max_rows, len(summary.untested))} more not shown._")
    if summary.classes_never_tested:
        lines += ["", "## Classes with no tested cell", ""]
        lines.append(", ".join(summary.classes_never_tested))
    if summary.plan_notes:
        lines += ["", "## Plan notes", ""]
        lines += [f"- {_md(note)}" for note in summary.plan_notes]
    lines += ["", "## Limits", ""]
    lines += [f"- {limit}" for limit in summary.limits]
    return _join(lines)


def render_progress_markdown(ledger: Any, max_days: int = 30, max_rows_per_day: int = 50) -> str:
    """Markdown list of the dated history records, newest day first."""
    max_days = _bounded_int(max_days, "max_days", 366)
    max_rows_per_day = _bounded_int(max_rows_per_day, "max_rows_per_day", 500)
    led = _coerce_ledger(ledger)
    index = led._index
    by_day: dict[str, list] = {}
    undated = 0
    for rec in led.records:
        if rec.when:
            by_day.setdefault(rec.when[:10], []).append(rec)
        else:
            undated += 1
    lines = ["# Progress by day", ""]
    names = sorted(by_day, reverse=True)
    for name in names[:max_days]:
        day = by_day[name]
        lines += [f"## {name} ({_count(len(day), 'record')})", ""]
        for rec in day[:max_rows_per_day]:
            item, cls = index.items[rec.item_id], index.classes[rec.class_id]
            note = f": {_md(rec.note)}" if rec.note else ""
            lines.append(f"- {rec.when[11:16]} {_md(item.label)} / {_md(cls.title)} -> {rec.status}{note}")
        if len(day) > max_rows_per_day:
            lines.append(f"- _{len(day) - max_rows_per_day} more not shown._")
        lines.append("")
    if len(names) > max_days:
        lines.append(f"_{len(names) - max_days} earlier days not shown._")
    if undated:
        lines.append(f"_{undated} records carry no timestamp._")
    if not led.records:
        lines.append("_No records yet._")
    return _join(lines)


# --------------------------------------------------------------------------- signals

def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _signal(kind: str, title: str, location: str, detail: dict, evidence: str = "") -> Signal:
    return Signal(
        analyzer="hunt_coverage", kind=f"hunt-coverage.{kind}", title=title, severity="info",
        confidence=0.9, evidence=evidence, location=location, detail=detail,
    )


def to_signals(ledger: Any) -> list[Signal]:
    """Info-level signals for coverage gaps in the ledger. They describe the records, not the target."""
    led = _coerce_ledger(ledger)
    stats = led._stats
    signals = []

    def sample(items: list) -> list:
        return [item.id for item in items[:10]]

    if stats.object_gap:
        gap = stats.object_gap
        signals.append(_signal(
            "access-control-gap",
            f"No access-control review recorded for {_count(len(gap), 'endpoint')} with object identifiers",
            "class:access-control-object",
            {"count": len(gap), "sample_item_ids": sample(gap)},
            gap[0].label,
        ))
    high_open = [row for row in stats.open_cells if _is_high(row[5], -row[0])]
    if high_open:
        signals.append(_signal(
            "high-priority-open",
            f"{_count(len(high_open), 'high-priority cell')} still open (todo, in-progress or blocked)",
            "ledger",
            {"count": len(high_open),
             "sample": [{"item_id": row[4].id, "class_id": row[5].id} for row in high_open[:10]]},
        ))
    if stats.candidates:
        signals.append(_signal(
            "candidates-open",
            f"{_count(len(stats.candidates), 'review candidate')} recorded and not yet resolved",
            "ledger",
            {"count": len(stats.candidates),
             "sample": [{"item_id": item.id, "class_id": cls.id} for item, cls in stats.candidates[:10]]},
        ))
    if stats.items_zero:
        signals.append(_signal(
            "items-without-review",
            f"{_count(len(stats.items_zero), 'surface item')} with no tested review class",
            "ledger",
            {"count": len(stats.items_zero), "sample_item_ids": sample(stats.items_zero)},
        ))
    if stats.blocked:
        signals.append(_signal(
            "blocked-cells", f"{_count(stats.blocked, 'cell')} recorded as blocked", "ledger",
            {"count": stats.blocked},
        ))
    if stats.out_of_scope:
        signals.append(_signal(
            "out-of-scope-items",
            f"{_count(len(stats.out_of_scope), 'surface item')} labelled out of scope and not planned",
            "ledger",
            {"count": len(stats.out_of_scope), "sample_item_ids": sample(stats.out_of_scope)},
        ))
    if led.truncated:
        signals.append(_signal(
            "plan-truncated", "The ledger was cut by a size cap: " + ", ".join(led.truncated), "ledger",
            {"truncated": list(led.truncated)},
        ))
    never = sorted(stats.classes_never, key=lambda cls: (-cls.weight, cls.id))
    for cls in never[:20]:
        applicable = stats.class_rows[cls.id][1]
        signals.append(_signal(
            "class-not-reviewed",
            f"No tested cell recorded for '{cls.title}' on any of {_count(applicable, 'applicable item')}",
            f"class:{cls.id}",
            {"class_id": cls.id, "applicable": applicable, "weight": cls.weight},
        ))
    return sort_signals(signals)[:MAX_SIGNALS]
