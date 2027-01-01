"""The contract of a RAVEN skill: front matter a program can act on, body sections a model follows.

A skill is ``raven/skills/<name>/SKILL.md``. Besides ``name`` and ``description`` the front matter of a
library skill has machine-readable lines, each on ONE line:

``pack``    the group it belongs to (one of :data:`PACKS`)
``mode``    ``auto``     the autopilot may run its ``checks`` / ``tools`` by itself when ``when`` matches
            ``guided``   needs judgement, a second account or a write: an agent or the operator follows it
            ``offline``  works on files you already hold (source, APK, contract, saved traffic)
``when``    the facts that make it relevant. Comma = or, plus = and: ``has:jwt, has:api+param:token``
``cwe``     comma-separated CWE ids (optional for recon, workflow and reporting skills)
``checks``  ids of the active engine's checks it uses
``tools``   names of the active engine's tools it uses
``ops``     ids of offline toolkit operations it uses

``validate`` names every problem of one skill; the test suite runs it on the whole library, so a skill
cannot name a check, tool or operation that does not exist.
"""
from __future__ import annotations

import re
from functools import lru_cache
from fnmatch import fnmatchcase
from typing import Dict, Iterable, List

PACKS = {
    "core": "RAVEN's general playbooks",
    "recon": "assets, technology, hidden content, archives, JavaScript",
    "injection": "server-side injection and parsing",
    "client": "browser-side weaknesses",
    "identity": "login, session, token, OAuth, SAML, MFA",
    "access-logic": "authorization, tenancy, business logic, races",
    "api": "REST, GraphQL, gRPC, WebSocket, webhooks",
    "server": "SSRF, caches, proxies, uploads, files, configuration",
    "stack": "framework- and product-specific testing",
    "cloud-supply": "cloud, containers, CI/CD, secrets, dependencies",
    "mobile-desktop": "Android, iOS, desktop applications",
    "web3": "smart contracts, bridges, consensus and wallets",
    "ai-llm": "LLM features, agents, MCP servers, retrieval",
    "code-report": "source review, triage, evidence, reports",
}
MODES = ("auto", "guided", "offline")
SECTIONS = ("Purpose", "Boundaries", "Workflow", "Evidence to keep", "When to stop", "Common mistakes")
MAX_DESCRIPTION = 260
MIN_WORDS, MAX_WORDS = 260, 1100

# Facts without a value. Everything here is set by raven.autopilot.surface or given by the operator.
HAS = frozenset("""
params json form login cookie session two-accounts jwt api graphql grpc websocket upload oauth saml xml js
sourcemap openapi cors cdn cache redirect forbidden error admin wildcard-scope llm mcp email-flow payment
webhook pdf image search download archive-urls waf html spa http2 tls subdomains
""".split())
FILE_KINDS = frozenset("""
source solidity vyper rust go python php javascript typescript java kotlin csharp ruby swift c cpp apk ipa
electron docker kubernetes terraform ci lockfile har pcap openapi graphql-schema policy report diff wasm move
""".split())
PREFIXES = ("tech", "param", "path", "header", "ctype")
_TERM = re.compile(r"(?:always|has:[a-z0-9-]+|file:[a-z0-9-]+|(?:tech|param|path|header|ctype):[a-z0-9_.*/?\[\]+-]{1,60})")
_CWE = re.compile(r"CWE-\d{1,4}")
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{1,40}")


def split(value: str) -> List[str]:
    return [v.strip() for v in str(value or "").split(",") if v.strip()]


@lru_cache(maxsize=4096)
def parse_when(value: str) -> List[List[str]]:
    """``"a+b, c"`` -> ``[["a", "b"], ["c"]]``. Raises ``ValueError`` on an unknown fact."""
    groups = []
    for alternative in split(value.lower()):
        # "+" inside a ctype value ("application/ld+json") would be ambiguous, so it is not supported there.
        terms = [t.strip() for t in alternative.split("+")]
        for term in terms:
            if not _TERM.fullmatch(term):
                raise ValueError(f"unknown condition {term!r}")
            kind, _, word = term.partition(":")
            if kind == "has" and word not in HAS:
                raise ValueError(f"unknown fact {term!r}")
            if kind == "file" and word not in FILE_KINDS:
                raise ValueError(f"unknown file kind {term!r}")
        groups.append(terms)
    return groups


def matches(when: str, facts: Iterable[str]) -> List[str]:
    """The terms that made ``when`` true for ``facts`` (empty = it does not apply).

    A fact is a string such as ``has:jwt``, ``tech:next.js`` or ``param:redirect_uri``; a condition may
    use ``*`` and ``?`` in its value."""
    facts = set(facts)
    for group in parse_when(when):
        why = []
        for term in group:
            if term == "always":
                hit = term
            elif any(c in term for c in "*?["):
                hit = next((f for f in sorted(facts) if fnmatchcase(f, term)), None)
            else:
                hit = term if term in facts else None
            if hit is None:
                break
            why.append(hit)
        else:
            return why
    return []


def section_titles(body: str) -> List[str]:
    return [m.strip() for m in re.findall(r"^## +(.+?)\s*$", body, re.M)]


def validate(skill: Dict[str, str], checks: Dict[str, str], tools: Iterable[str], ops: Iterable[str]) -> List[str]:
    """Problems of one parsed skill. ``checks`` maps check id to risk class."""
    out: List[str] = []
    if not _NAME.fullmatch(skill.get("name", "")):
        out.append("name: lower-case words joined by hyphens, at most 41 characters")
    text = skill.get("description", "")
    if not 40 <= len(text) <= MAX_DESCRIPTION:
        out.append(f"description: 40 to {MAX_DESCRIPTION} characters, this is {len(text)}")
    if skill.get("pack") not in PACKS:
        out.append(f"pack: unknown {skill.get('pack')!r}")
    mode = skill.get("mode")
    if mode not in MODES:
        out.append(f"mode: one of {', '.join(MODES)}")
    try:
        groups = parse_when(skill.get("when", ""))
        if not groups:
            out.append("when: at least one condition")
        if mode == "offline" and not any(t.startswith("file:") or t == "always" for g in groups for t in g):
            out.append("when: an offline skill names the files it reads (file:...)")
    except ValueError as exc:
        out.append(f"when: {exc}")
    for cwe in split(skill.get("cwe", "")):
        if not _CWE.fullmatch(cwe):
            out.append(f"cwe: {cwe!r}")
    used = split(skill.get("checks", ""))
    for field, known, values in (("checks", checks, used), ("tools", set(tools), split(skill.get("tools", ""))),
                                 ("ops", set(ops), split(skill.get("ops", "")))):
        for value in values:
            if value not in known:
                out.append(f"{field}: {value!r} does not exist")
    if mode == "auto":
        if not used and not split(skill.get("tools", "")):
            out.append("mode auto: needs at least one check or tool")
        if used and all(checks.get(c, "safe") == "state_changing" for c in used):
            out.append("mode auto: state-changing checks are never automatic, use guided")
    body = skill.get("body", "")
    titles = section_titles(body)
    for wanted in SECTIONS:
        if not any(t.lower().startswith(wanted.lower()) for t in titles):
            out.append(f"body: section '## {wanted}' is missing")
    if not body.lstrip().startswith("# "):
        out.append("body: starts with a '# Title' line")
    words = len(body.split())
    if not MIN_WORDS <= words <= MAX_WORDS:
        out.append(f"body: {MIN_WORDS} to {MAX_WORDS} words, this is {words}")
    return out


def shingles(body: str, size: int = 5) -> set:
    words = re.findall(r"[a-z0-9_]+", body.lower())
    return {hash(tuple(words[i:i + size])) for i in range(max(0, len(words) - size + 1))}


def overlap(a: set, b: set) -> float:
    """Share of the smaller skill's word runs that the other one also has."""
    return len(a & b) / max(1, min(len(a), len(b)))
