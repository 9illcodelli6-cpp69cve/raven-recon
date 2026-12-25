"""Detection-only catalogue of client-side-template-injection (CSTI) review markers.

A hunter doing an authorised review often has a pile of captured material — the
rendered HTML documents they already recorded against an in-scope target. One
cheap question worth answering first is: *does a captured page run a client-side
template framework (AngularJS, Angular, Vue) and does it carry the delimiter
shapes or raw-HTML bindings where attacker-influenced content could reach that
client template?* Those are the places to read the front-end code by hand, so
this module points a reviewer straight at them.

It answers that from HTML the operator **already captured**. It recognises the
recognisable framework markers and client delimiter shapes — by shape only — and
tags where each one sits (an attribute name or a clipped snippet):

* ``csti_surface.angular-interpolation`` — the HTML carries an AngularJS context
  (``ng-app`` / ``ng-controller`` / ``data-ng-*`` and the like) together with a
  double-brace ``{{ }}`` interpolation shape (a CSTI / sandbox-escape review
  priority).
* ``csti_surface.vue-template`` — a Vue context (``v-html`` / ``v-bind`` /
  ``:attr`` / ``@event`` / ``v-*``) together with a ``{{ }}`` interpolation shape,
  i.e. a template where captured content could reach the view.
* ``csti_surface.client-template-marker`` — other client template delimiters (a
  ``[[ ]]`` pair, or a ``${ }`` pair sitting inside an HTML attribute value) seen
  in a client-framework context.
* ``csti_surface.unescaped-binding`` — a directive that renders raw, unescaped
  HTML (``v-html``, ``ng-bind-html``, Angular ``[innerHTML]``).

What it does NOT do
-------------------
**Signals are review priorities, never verdicts.** A framework marker or a
delimiter shape is not a finding and not proof that any attacker input is
evaluated in the browser; a human confirms that by reading the client code and
replaying the capture by hand. This module is CLIENT-side only and is kept
distinct from ``ssti_surface`` (server-side rendering of captured request inputs)
and ``dom_sinks`` (JavaScript source/sink review); it reads HTML markup, not
request inputs and not bundle text.

The module is offline and pure (standard library + ``raven`` only): it opens no
socket, reads no file, runs nothing, and executes no JavaScript. It **evaluates
nothing** and **invents no payload**: every string shown in ``evidence`` is the
researcher's OWN captured HTML, clipped and redacted, never a crafted injection
string the module built. All input is bounded; anything past a cap is dropped and
recorded with a ``csti_surface.input-truncated`` signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedDocument",
    "KINDS",
    "MAX_DOCUMENTS",
    "MAX_HTML_CHARS",
    "MAX_HITS_SCANNED",
    "MAX_MARKERS",
    "MAX_SIGNALS",
    "UNESCAPED_BINDINGS",
    "analyze_csti_surface",
]

ANALYZER = "csti_surface"

KINDS = (
    "csti_surface.unescaped-binding",
    "csti_surface.angular-interpolation",
    "csti_surface.vue-template",
    "csti_surface.client-template-marker",
    "csti_surface.input-truncated",
    "csti_surface.input-ignored",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 2_000
MAX_HTML_CHARS = 2_000_000
MAX_SIGNALS = 500
MAX_MARKERS = 50            # framework markers recorded per document
MAX_HITS_SCANNED = 10_000   # delimiter-shape matches counted per document
MAX_INNER_CHARS = 300       # characters of content a delimiter shape may span
MAX_SHAPE_SCAN_CHARS = 262_144  # region of HTML scanned for delimiter shapes
EVIDENCE_CHARS = 160
WINDOW_CHARS = 160          # snippet window taken around a binding directive


# --------------------------------------------------------- shape recognisers
# Each pattern RECOGNISES the shape of the researcher's captured text with a
# bounded stop-lookahead so a match is linear and never spans past the first
# closing delimiter. They build nothing and evaluate nothing.

def _shape(open_re: str, close_re: str) -> "re.Pattern[str]":
    # Possessive ``{0,N}+`` consumes the bounded inner span without backtracking,
    # so a start position that has no closing delimiter fails in one pass — the
    # match stays linear even on a long run of opening characters.
    return re.compile(open_re + "(?:(?!" + close_re + ").){0,%d}+" % MAX_INNER_CHARS
                      + close_re, re.DOTALL)


_DOUBLE_BRACE = _shape(r"\{\{", r"\}\}")      # {{ }}
_DOUBLE_BRACKET = _shape(r"\[\[", r"\]\]")    # [[ ]]
_DOLLAR_BRACE = _shape(r"\$\{", r"\}")        # ${ }

# AngularJS / Angular attribute or class marker: ng-app, ng:controller,
# data-ng-bind, x-ng-model, ng-bind-html, ng-version, the ng-scope class, etc.
_ANGULAR_MARKER = re.compile(r"(?i)(?<![\w-])((?:data-|x-)?ng[-:][a-z][\w:-]*)")

# Angular (2+) structural / property markers: *ngIf, *ngFor, [(ngModel)],
# [innerHTML], (click), ng-reflect-*.
_ANGULAR2_MARKER = re.compile(
    r"(?i)(?<![\w-])(\*ng[a-z]\w*|\[\(?ng[a-z]\w*\)?\]|\(ng[a-z]\w*\))")

# Vue directive marker: v-html, v-bind, v-if, v-for, v-model, v-on, v-text, ...
_VUE_DIRECTIVE = re.compile(r"(?i)(?<![\w-])(v-[a-z][\w-]*)")

# Vue binding/event shorthand sitting at an attribute position (space, then
# ``:name=`` or ``@name=`` with a quoted value). Namespaced XML (xmlns:xlink=)
# is not preceded by whitespace, so it is not matched.
_VUE_SHORTHAND = re.compile(r"""(?i)(?<=\s)([:@][a-z][\w.-]*)\s*=\s*["']""")

# Directives that render raw, unescaped HTML in the browser.
UNESCAPED_BINDINGS: tuple[tuple[str, str, "re.Pattern[str]"], ...] = (
    ("v-html", "Vue", re.compile(r"(?i)(?<![\w-])v-html\s*=")),
    ("ng-bind-html", "AngularJS",
     re.compile(r"(?i)(?<![\w-])ng-bind-html(?:-unsafe)?\s*=")),
    ("[innerHTML]", "Angular", re.compile(r"(?i)(?<![\w-])\[innerHTML\]\s*=")),
)


# --------------------------------------------------------------- credentials
_SECRET_VALUE_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_", "github_" + "pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "-----" + "BEGIN",
)
_SECRET_QUERY_KEY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|"
    r"apikey|secret|session(?:id)?|sig|signature|password|passwd|pwd|auth|"
    r"jwt|key)=[^&#\s\"']+"
)
# Standalone credential-shaped tokens (JWT, provider key prefixes) that could sit
# in a captured attribute value. Recognised by shape only, then masked.
_SECRET_TOKEN = re.compile(
    r"(?i)\b(?:eyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]{6,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}"
    r"|gh[posu]_[A-Za-z0-9]{8,}"
    r"|AKIA[A-Z0-9]{8,}|ASIA[A-Z0-9]{8,}"
    r"|AIza[A-Za-z0-9_-]{8,}"
    r"|xox[baps]-[A-Za-z0-9-]{8,})\b"
)


def _looks_credential_value(value: str) -> bool:
    text = value.strip()
    if text.startswith("eyJ") and text.count(".") >= 2 and len(text) >= 20:
        return True
    if text.startswith(_SECRET_VALUE_PREFIXES):
        return True
    return text[:8].lower().startswith(("bearer ", "basic ", "digest "))


def _mask_userinfo(text: str) -> str:
    head, sep, rest = text.partition("://")
    if not sep:
        return text
    end = len(rest)
    for mark in "/?#\"' ":
        pos = rest.find(mark)
        if pos != -1:
            end = min(end, pos)
    authority = rest[:end]
    if "@" not in authority:
        return text
    userinfo, _, hostpart = authority.rpartition("@")
    return f"{head}://{redact(userinfo, 0)}@{hostpart}{rest[end:]}"


def _redact(text: str) -> str:
    """Mask any credential-shaped substring in a captured HTML snippet."""
    v = text.strip()
    if _looks_credential_value(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        v,
    )
    v = _SECRET_TOKEN.sub(lambda m: redact(m.group(0), 0), v)
    return v


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured HTML document reduced to what the CSTI-surface map reads.

    ``url`` may be an absolute URL or a path (used only to label where a marker
    was seen). ``html`` is the captured response markup (text or bytes).
    ``content_type`` is the recorded content type, kept for context only.
    Nothing here is sent, fetched or executed.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


# --------------------------------------------------------------- collection

def _doc_html(value: Any) -> tuple[str, bool]:
    """Return (bounded text, truncated?) for a captured HTML body."""
    if value is None:
        return "", False
    if isinstance(value, (bytes, bytearray)):
        full = len(value)
        text = bytes(value[:MAX_HTML_CHARS]).decode("utf-8", "replace")
        return text, full > MAX_HTML_CHARS
    text = str(value)
    return text[:MAX_HTML_CHARS], len(text) > MAX_HTML_CHARS


def _target(url: Any, content_type: Any) -> str:
    if url is None:
        base = ""
    else:
        base = str(url)[:MAX_HTML_CHARS].strip()
    if not base:
        ct = str(content_type).strip() if content_type else ""
        return clip(ct, 120) if ct else "(no url)"
    try:
        parts = urlsplit(base)
        host = parts.hostname or ""
        port = parts.port
        scheme = parts.scheme.lower()
    except ValueError:
        parts, host, port, scheme = None, "", None, ""
    if parts is not None and scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{parts.path or '/'}", 200)
    path = base.split("?", 1)[0].split("#", 1)[0]
    return clip(path or "/", 200) or "/"


def _markers(text: str, *patterns: "re.Pattern[str]") -> list[str]:
    """Distinct framework markers found in the HTML (order-preserving, bounded)."""
    out: list[str] = []
    seen: set[str] = set()
    for pattern in patterns:
        for match in pattern.finditer(text):
            token = match.group(1).lower()
            if token in seen:
                continue
            seen.add(token)
            out.append(token)
            if len(out) >= MAX_MARKERS:
                return out
    return out


def _count_shapes(text: str, pattern: "re.Pattern[str]") -> tuple[str, int]:
    """(first matched snippet, bounded count) for a delimiter shape in the HTML."""
    first = ""
    count = 0
    for match in pattern.finditer(text[:MAX_SHAPE_SCAN_CHARS]):
        if not first:
            first = match.group(0)
        count += 1
        if count >= MAX_HITS_SCANNED:
            break
    return first, count


def _inside_attribute(text: str, start: int) -> bool:
    """Heuristic: is ``text[start]`` inside an HTML attribute value?"""
    prefix = text[max(0, start - 200):start]
    seg = prefix[prefix.rfind(">") + 1:]
    return '="' in seg or "='" in seg


def _count_dollar_in_attr(text: str) -> tuple[str, int]:
    first = ""
    count = 0
    for match in _DOLLAR_BRACE.finditer(text[:MAX_SHAPE_SCAN_CHARS]):
        if not _inside_attribute(text, match.start()):
            continue
        if not first:
            first = match.group(0)
        count += 1
        if count >= MAX_HITS_SCANNED:
            break
    return first, count


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether any attacker-influenced value actually reaches this client template, "
    "and whether the framework renders it rather than escaping it in the browser; "
    "this signal is a review priority only."
)
_NEXT_INTERPOLATION = (
    "Read the front-end code by hand to see which values feed this template "
    "context, then replay your own captured request and judge in the browser "
    "whether the content is rendered or escaped; the snippet shown is your own "
    "captured markup, not a verdict."
)
_NEXT_BINDING = (
    "Read the front-end code for the source bound to this directive by hand; a "
    "directive that renders raw markup is a place to review how captured content "
    "reaches it, not an established finding."
)
_NEXT_MARKER = (
    "Confirm which framework renders this page and whether its delimiters are "
    "active, then review which inputs feed the template by reading the code; the "
    "marker shown is a context hint, not a verdict."
)

_REFERENCES = (
    "https://cwe.mitre.org/data/definitions/79.html",
    "https://portswigger.net/research/xss-without-html-client-side-template-injection-with-angularjs",
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting",
)


def _snippet(text: str) -> str:
    return clip(_redact(text), EVIDENCE_CHARS)


def _signal_interpolation(kind: str, framework: str, markers: list[str],
                          snippet: str, count: int, target: str) -> Signal:
    where = ("AngularJS" if kind.endswith("angular-interpolation") else "Vue")
    observed = [
        f"The captured HTML carries a {framework} context "
        f"(marker(s): {', '.join(markers[:10])}).",
        f"A double-brace interpolation shape appears in the markup "
        f"({count} occurrence(s) counted).",
    ]
    inferred = [
        f"If captured content reaches this {where} template, the interpolation is "
        "a place to review for client-side template injection; this is a place to "
        "look, not an established finding.",
    ]
    detail = {
        "framework": framework,
        "markers": markers[:10],
        "shape": "{{ }}",
        "occurrences": count,
        "where": "html",
        "target": target,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_INTERPOLATION],
    }
    title = clip(
        f"CSTI review candidate: {framework} context uses double-brace "
        "interpolation", 200)
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title,
        severity="low", confidence=0.5,
        evidence=_snippet(snippet),
        location=clip(f"{target} interpolation", 300),
        detail=detail, references=_REFERENCES)


def _signal_marker(delimiter_label: str, word_label: str, markers: list[str],
                   snippet: str, count: int, target: str) -> Signal:
    observed = [
        f"The captured HTML carries a client-framework context "
        f"(marker(s): {', '.join(markers[:10])}).",
        f"A {word_label} client template delimiter appears in the markup "
        f"({count} occurrence(s) counted).",
    ]
    inferred = [
        "If captured content reaches a client template using this delimiter, it is "
        "a place to review for client-side template injection; this is a place to "
        "look, not an established finding.",
    ]
    detail = {
        "delimiter": delimiter_label,
        "markers": markers[:10],
        "occurrences": count,
        "where": "html",
        "target": target,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_MARKER],
    }
    title = clip(
        f"CSTI review candidate: {word_label} client template delimiter in a "
        "framework context", 200)
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.client-template-marker", title=title,
        severity="low", confidence=0.45,
        evidence=_snippet(snippet),
        location=clip(f"{target} {delimiter_label}", 300),
        detail=detail, references=_REFERENCES)


def _signal_binding(label: str, framework: str, snippet: str, count: int,
                    target: str) -> Signal:
    observed = [
        f"The captured HTML uses the {framework} directive '{label}', which "
        f"renders raw unescaped HTML in the browser ({count} occurrence(s) "
        "counted).",
    ]
    inferred = [
        "If captured content reaches the source bound to this directive, it is "
        "rendered without HTML escaping; this is a place to review by hand, not "
        "an established finding.",
    ]
    detail = {
        "framework": framework,
        "directive": label,
        "occurrences": count,
        "where": "attribute",
        "target": target,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_BINDING],
    }
    title = clip(
        f"CSTI review candidate: {framework} binding '{label}' renders unescaped "
        "HTML", 200)
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.unescaped-binding", title=title,
        severity="medium", confidence=0.55,
        evidence=_snippet(snippet),
        location=clip(f"{target} {label}", 300),
        detail=detail, references=_REFERENCES)


def _coerce(item: Any) -> CapturedDocument | None:
    if isinstance(item, CapturedDocument):
        return item
    if isinstance(item, Mapping):
        get = item.get
        return CapturedDocument(
            url=get("url"),
            html=get("html", get("body")),
            content_type=get("content_type", get("contentType")))
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedDocument(html=item)
    return None


def analyze_csti_surface(
    documents: "CapturedDocument | Iterable[CapturedDocument] | None",
) -> list[Signal]:
    """Map the client-side-template-injection review surface of captured HTML.

    Accepts one :class:`CapturedDocument` (or a ``dict``/``str``/``bytes`` coerced
    into one) or an iterable of them. Returns a deterministic, review-priority
    sorted list of :class:`Signal`: framework contexts paired with interpolation
    shapes, other client delimiter shapes in a framework context, and directives
    that render raw HTML. Nothing is executed and no payload is ever produced. Bad
    input is never fatal — uncoercible items are counted and reported, not raised.
    """
    if documents is None:
        return []
    if isinstance(documents, (CapturedDocument, str, bytes, bytearray, Mapping)):
        documents = [documents]
    try:
        iterator = iter(documents)
    except TypeError:
        iterator = iter([documents])

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    ignored = 0
    truncated = 0
    capped = False

    def add(sig: Signal, key: tuple) -> bool:
        if key in seen:
            return True
        seen.add(key)
        if len(signals) >= MAX_SIGNALS:
            return False
        signals.append(sig)
        return True

    for index, item in enumerate(iterator):
        if index >= MAX_DOCUMENTS:
            dropped += 1
            continue
        doc = _coerce(item)
        if doc is None:
            ignored += 1
            continue
        html, was_truncated = _doc_html(doc.html)
        if was_truncated:
            truncated += 1
        if not html:
            continue
        target = _target(doc.url, doc.content_type)

        angular = _markers(html, _ANGULAR_MARKER, _ANGULAR2_MARKER)
        vue = _markers(html, _VUE_DIRECTIVE, _VUE_SHORTHAND)
        has_ctx = bool(angular or vue)

        # --- raw-HTML binding directives (each implies its own framework) ---
        for label, framework, pattern in UNESCAPED_BINDINGS:
            match = pattern.search(html)
            if not match:
                continue
            count = sum(1 for _ in pattern.finditer(html[:MAX_HTML_CHARS]))
            snippet = html[match.start():match.start() + WINDOW_CHARS]
            key = ("binding", target, label)
            if not add(_signal_binding(label, framework, snippet, count, target),
                       key):
                capped = True
                break
        if capped:
            break

        # --- interpolation shapes paired with a framework context ---
        brace_snippet, brace_count = _count_shapes(html, _DOUBLE_BRACE)
        if brace_count:
            if angular:
                key = ("angular", target)
                if not add(_signal_interpolation(
                        f"{ANALYZER}.angular-interpolation", "AngularJS", angular,
                        brace_snippet, brace_count, target), key):
                    capped = True
                    break
            if vue:
                key = ("vue", target)
                if not add(_signal_interpolation(
                        f"{ANALYZER}.vue-template", "Vue", vue,
                        brace_snippet, brace_count, target), key):
                    capped = True
                    break

        # --- other client delimiter shapes in a framework context ---
        if has_ctx:
            markers = angular + vue
            bracket_snippet, bracket_count = _count_shapes(html, _DOUBLE_BRACKET)
            if bracket_count:
                key = ("marker", target, "[[ ]]")
                if not add(_signal_marker("[[ ]]", "square-bracket", markers,
                                          bracket_snippet, bracket_count, target),
                           key):
                    capped = True
                    break
            dollar_snippet, dollar_count = _count_dollar_in_attr(html)
            if dollar_count:
                key = ("marker", target, "${ }")
                if not add(_signal_marker("${ }", "dollar-brace", markers,
                                          dollar_snippet, dollar_count, target),
                           key):
                    capped = True
                    break

    if dropped or ignored or truncated or capped:
        reasons = []
        kind = f"{ANALYZER}.input-truncated"
        if dropped:
            reasons.append(f"{dropped} document(s) beyond the first {MAX_DOCUMENTS} were ignored")
        if truncated:
            reasons.append(f"{truncated} document(s) longer than {MAX_HTML_CHARS} chars were clipped")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        if ignored:
            reasons.append(f"{ignored} item(s) could not be read as a document")
        if ignored and not (dropped or truncated or capped):
            kind = f"{ANALYZER}.input-ignored"
        signals.append(Signal(
            analyzer=ANALYZER, kind=kind,
            title="CSTI surface map is incomplete: some input was not read",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_documents": dropped, "ignored_items": ignored,
                    "truncated_documents": truncated,
                    "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
