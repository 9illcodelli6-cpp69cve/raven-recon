"""Web App Manifest (PWA) posture review from a captured response.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads a PWA Web App
Manifest (``manifest.json`` / ``.webmanifest``) that a researcher has ALREADY
captured from an authorized target and points a human at the manifest shapes
worth a closer look. It never claims a manifest is misconfigured, hijackable or
exploitable, only that the captured data leaves the question open "to be
confirmed".

Scope
-----
Offline and pure. The function parses the response body as JSON with the
standard library only and, when the response looks like a web app manifest
(``Content-Type: application/manifest+json``, a URL ending ``.webmanifest`` /
``manifest.json``, or a JSON object carrying manifest-ish keys), reports
review-worthy shapes ONLY:

* ``webmanifest.start-url-off-origin`` (low) — ``start_url`` resolves to an
  origin other than the manifest's own origin.
* ``webmanifest.scope-off-origin`` (low) — ``scope`` resolves to an origin other
  than the manifest's own origin.
* ``webmanifest.scope-broad`` (info) — ``scope`` resolves to the site root
  (``/``), a broad navigation scope (note only).
* ``webmanifest.related-application`` (info) — a ``related_applications`` entry
  points to an off-origin / third-party URL, or carries an app ``id`` worth a
  look (note only).
* ``webmanifest.icon-insecure`` (info) — an icon ``src`` resolves off-origin, or
  to ``http://`` while the manifest itself is ``https`` (mixed content).
* ``webmanifest.share-target-off-origin`` (low) — a ``share_target`` ``action``
  resolves to an off-origin URL.
* ``webmanifest.input-truncated`` — a cap was reached; some input was dropped.

A malformed body, or a JSON object that is not actually a manifest, yields no
signals and never crashes.

Limits
------
* Detection-only. Everything in ``evidence`` is derived from the researcher's
  OWN captured manifest; no payload, redirect or crafted string is ever
  produced. Origins are compared with ``urllib.parse`` string parsing only.
* ``severity`` / ``confidence`` rank review effort, not exploitability. A flagged
  field is a place to look, not a proven flaw; "to be confirmed" throughout.
* A registrable-suffix check (eTLD+1) is out of scope: comparison is a plain
  scheme/host/port origin match, so a same-site subdomain reads as off-origin.
* All input is bounded (responses, body bytes, list entries); anything past a
  cap is dropped and recorded with a ``webmanifest.input-truncated`` signal.
"""
from __future__ import annotations

import json
import re  # noqa: F401  (kept for parity with sibling analyzers' import surface)
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urljoin, urlsplit

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    Signal,
    bound,
    clip,
    redact,  # noqa: F401  (available for evidence masking, parity with siblings)
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "CapturedResponse",
    "KINDS",
    "MAX_INPUT_CHARS",
    "MAX_RESPONSES",
    "MAX_LIST_ITEMS",
    "analyze_webmanifest",
]

ANALYZER = "webmanifest"

#: Every ``webmanifest.*`` kind this analyzer can emit.
KINDS = (
    "webmanifest.start-url-off-origin",
    "webmanifest.scope-off-origin",
    "webmanifest.scope-broad",
    "webmanifest.related-application",
    "webmanifest.icon-insecure",
    "webmanifest.share-target-off-origin",
    "webmanifest.input-truncated",
)

# ------------------------------------------------------------------ input caps
MAX_RESPONSES = 2_000
MAX_LIST_ITEMS = 64           # icons / related_applications entries scanned each
MAX_URL_CHARS = 4096
EVIDENCE_CHARS = 160

# ------------------------------------------------------------------ references
_MDN = "https://developer.mozilla.org/en-US/docs/Web/Manifest"
_MDN_SCOPE = "https://developer.mozilla.org/en-US/docs/Web/Manifest/scope"
_MDN_START = "https://developer.mozilla.org/en-US/docs/Web/Manifest/start_url"
_MDN_RELATED = (
    "https://developer.mozilla.org/en-US/docs/Web/Manifest/related_applications"
)
_MDN_MIXED = (
    "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"
)
_W3C = "https://www.w3.org/TR/appmanifest/"
_REFS = (_MDN, _W3C)

# Content types that mark a response as a web app manifest.
_MANIFEST_CT = frozenset({"application/manifest+json"})

# URL suffixes that mark a response as a web app manifest.
_MANIFEST_SUFFIXES = (".webmanifest", "/manifest.json", "manifest.json")

# Keys that, on their own or together, mark a JSON object as a manifest.
_MARKER_SINGLE = ("start_url", "display", "scope", "share_target", "related_applications")

_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}

_NOTE = (
    "Review priority only; this is a place to look, not a confirmed finding. "
    "Confirm the manifest's effect in a browser before treating it as one."
)


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    ``url`` supplies the origin the manifest's URLs are resolved against and
    labels the signal; ``status`` is kept for context; ``headers`` is a mapping
    or an iterable of ``(name, value)`` pairs (its ``Content-Type`` helps detect
    a manifest); ``body`` is the captured response body as text, bytes, or
    already-parsed JSON (mapping / list). All fields are optional so a partial
    capture can still be analysed. Nothing here is sent anywhere.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()
    body: Any = None


# --------------------------------------------------------------- coercion

def _coerce(item: Any) -> CapturedResponse | None:
    """Best-effort coercion of one input item into a :class:`CapturedResponse`."""
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, Mapping):
        spec: dict[str, Any] = {}
        for key, value in item.items():
            name = key.lower() if isinstance(key, str) else key
            if name in ("url", "status", "headers", "body"):
                spec[name] = value
        if spec:
            return CapturedResponse(**spec)
        # A bare JSON object the researcher pasted as the body.
        return CapturedResponse(body=item)
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedResponse(body=item)
    return None


def _as_items(responses: Any) -> tuple[list[Any], bool]:
    if responses is None:
        return [], False
    if isinstance(responses, (CapturedResponse, Mapping, str, bytes, bytearray)):
        return [responses], False
    try:
        iterator = iter(responses)
    except TypeError:
        return [responses], False
    items: list[Any] = []
    truncated = False
    for count, item in enumerate(iterator):
        if count >= MAX_RESPONSES:
            truncated = True
            break
        items.append(item)
    return items, truncated


def _body_obj(body: Any) -> tuple[Any, bool]:
    """Return ``(parsed object or None, body_truncated)`` for a captured body."""
    if body is None:
        return None, False
    if isinstance(body, Mapping):
        return body, False
    if isinstance(body, (list, tuple)):
        return list(body), False
    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        trunc = len(raw) > MAX_INPUT_CHARS
        text = raw[:MAX_INPUT_CHARS].decode("utf-8", "replace")
    elif isinstance(body, str):
        trunc = len(body) > MAX_INPUT_CHARS
        text = body[:MAX_INPUT_CHARS]
    else:
        return None, False
    text = text.strip()
    if not text:
        return None, trunc
    try:
        return json.loads(text), trunc
    except (ValueError, RecursionError):
        return None, trunc


# --------------------------------------------------------------- detection

def _content_type(headers: Any) -> str:
    """The first ``Content-Type`` media type found, lower-cased ('' if none)."""
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    elif headers is None or isinstance(headers, (str, bytes, bytearray, int, float, bool)):
        return ""
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            return ""
    for count, entry in enumerate(pairs):
        if count >= 20_000:
            break
        if isinstance(entry, (str, bytes, bytearray)):
            continue
        try:
            name, value = entry
        except (TypeError, ValueError):
            continue
        if isinstance(name, (bytes, bytearray)):
            name = bytes(name[:256]).decode("latin-1")
        if not isinstance(name, str) or name.strip().lower() != "content-type":
            continue
        if isinstance(value, (list, tuple)):
            value = value[0] if value else ""
        media = bound(value, 512).split(";", 1)[0].strip().lower()
        return media
    return ""


def _url_text(url: Any) -> str:
    if isinstance(url, (bytes, bytearray)):
        url = bound(url, MAX_URL_CHARS)
    if not isinstance(url, str):
        return ""
    return url.strip()


def _url_is_manifest(url: str) -> bool:
    if not url:
        return False
    path = urlsplit(url).path.lower() if "://" in url or url.startswith("/") else url.lower()
    low = path.split("?", 1)[0].split("#", 1)[0]
    return low.endswith(".webmanifest") or low.endswith("manifest.json")


def _looks_like_manifest(obj: Any, via_ct: bool, via_suffix: bool) -> bool:
    """A JSON object is treated as a manifest by content-type, URL, or its keys."""
    if not isinstance(obj, Mapping):
        return False
    if via_ct or via_suffix:
        return True
    if "name" in obj and ("icons" in obj or "start_url" in obj or "display" in obj):
        return True
    return any(k in obj for k in _MARKER_SINGLE) and (
        "name" in obj or "short_name" in obj or "icons" in obj or "start_url" in obj
    )


# --------------------------------------------------------------- origins

def _origin(url: str) -> tuple[str, str, int | None] | None:
    """Return ``(scheme, host, port)`` for ``url`` or ``None`` when unresolvable."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    try:
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if not scheme or not host:
        return None
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = _DEFAULT_PORTS.get(scheme)
    return (scheme, host, port)


def _resolve(base: str, child: str) -> str:
    try:
        return urljoin(base, child)
    except ValueError:
        return ""


def _child_origin(base: str, child: Any) -> tuple[str, str, int | None] | None:
    """Resolve ``child`` against ``base`` and return its origin (or ``None``)."""
    if not isinstance(child, str) or not child.strip():
        return None
    return _origin(_resolve(base, child.strip()))


# --------------------------------------------------------------- signal builder

def _sig(kind: str, title: str, severity: str, confidence: float, *,
         location: str, evidence: str, detail: dict, refs: tuple = _REFS) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title, severity=severity,
        confidence=confidence, evidence=clip(evidence, EVIDENCE_CHARS),
        location=clip(location, 300), detail=detail, references=refs,
    )


# --------------------------------------------------------------- per-manifest

def _analyze_one(obj: Mapping, base: str, origin: tuple | None, loc: str
                 ) -> tuple[list[Signal], bool]:
    out: list[Signal] = []
    truncated = False

    # 1. start_url resolves off-origin.
    if origin is not None:
        su_origin = _child_origin(base, obj.get("start_url"))
        if su_origin is not None and su_origin != origin:
            out.append(_sig(
                "webmanifest.start-url-off-origin",
                "Web app manifest start_url resolves to a different origin (to be confirmed)",
                "low", 0.6, location=f"{loc} start_url",
                evidence=f"start_url={clip(str(obj.get('start_url')), 100)}",
                detail={"manifest_origin": _origin_str(origin),
                        "start_url_origin": _origin_str(su_origin),
                        "note": "start_url normally stays on the manifest's own origin; "
                                "an off-origin start_url is worth reviewing. " + _NOTE},
                refs=(_MDN_START, _W3C)))

    # 2 & 3. scope off-origin, or broad (root).
    scope = obj.get("scope")
    if isinstance(scope, str) and scope.strip():
        sc_resolved = _resolve(base, scope.strip()) if base else scope.strip()
        sc_origin = _origin(sc_resolved)
        if origin is not None and sc_origin is not None and sc_origin != origin:
            out.append(_sig(
                "webmanifest.scope-off-origin",
                "Web app manifest scope resolves to a different origin (to be confirmed)",
                "low", 0.6, location=f"{loc} scope",
                evidence=f"scope={clip(scope, 100)}",
                detail={"manifest_origin": _origin_str(origin),
                        "scope_origin": _origin_str(sc_origin),
                        "note": "scope normally stays on the manifest's own origin; "
                                "an off-origin scope is worth reviewing. " + _NOTE},
                refs=(_MDN_SCOPE, _W3C)))
        else:
            try:
                sc_path = urlsplit(sc_resolved).path
            except ValueError:
                sc_path = ""
            if sc_path in ("", "/"):
                out.append(_sig(
                    "webmanifest.scope-broad",
                    "Web app manifest scope covers the site root (note)",
                    "info", 0.4, location=f"{loc} scope",
                    evidence=f"scope={clip(scope, 100)}",
                    detail={"manifest_origin": _origin_str(origin),
                            "scope": clip(scope, 120),
                            "note": "a root scope ('/') puts the whole origin under the "
                                    "app's navigation scope. " + _NOTE},
                    refs=(_MDN_SCOPE, _W3C)))

    # 4. related_applications entries pointing off-origin, or carrying an app id.
    related = obj.get("related_applications")
    if isinstance(related, (list, tuple)):
        if len(related) > MAX_LIST_ITEMS:
            truncated = True
        for idx, entry in enumerate(related[:MAX_LIST_ITEMS]):
            if not isinstance(entry, Mapping):
                continue
            url_val = entry.get("url")
            app_id = entry.get("id")
            platform = entry.get("platform")
            reason = None
            if origin is not None:
                ro = _child_origin(base, url_val)
                if ro is not None and ro != origin:
                    reason = "off-origin url"
            if reason is None and isinstance(app_id, str) and app_id.strip():
                reason = "app id"
            if reason is None:
                continue
            out.append(_sig(
                "webmanifest.related-application",
                "Web app manifest related_applications entry references a third party (note)",
                "info", 0.4, location=f"{loc} related_applications[{idx}]",
                evidence=clip(
                    "; ".join(filter(None, [
                        f"platform={clip(str(platform), 40)}" if platform is not None else "",
                        f"url={clip(str(url_val), 80)}" if url_val is not None else "",
                        f"id={clip(str(app_id), 60)}" if app_id is not None else "",
                    ])), EVIDENCE_CHARS),
                detail={"manifest_origin": _origin_str(origin),
                        "reason": reason,
                        "platform": clip(str(platform), 60) if platform is not None else None,
                        "note": "a related application points to a native app or a third-party "
                                "URL; confirm it is the expected app. " + _NOTE},
                refs=(_MDN_RELATED, _W3C)))

    # 5. icons resolving off-origin or http:// on an https manifest.
    icons = obj.get("icons")
    if isinstance(icons, (list, tuple)):
        if len(icons) > MAX_LIST_ITEMS:
            truncated = True
        if origin is not None:
            for idx, icon in enumerate(icons[:MAX_LIST_ITEMS]):
                if not isinstance(icon, Mapping):
                    continue
                src = icon.get("src")
                io = _child_origin(base, src)
                if io is None or io == origin:
                    continue
                mixed = (io[1] == origin[1] and io[0] == "http" and origin[0] == "https")
                reason = "mixed-content (http on https host)" if mixed else "off-origin host"
                out.append(_sig(
                    "webmanifest.icon-insecure",
                    "Web app manifest icon src is off-origin or served over http (note)",
                    "info", 0.45, location=f"{loc} icons[{idx}].src",
                    evidence=f"src={clip(str(src), 120)}",
                    detail={"manifest_origin": _origin_str(origin),
                            "icon_origin": _origin_str(io),
                            "reason": reason,
                            "note": "an icon loaded off-origin or over http is worth confirming "
                                    "against the expected asset host. " + _NOTE},
                    refs=(_MDN_MIXED, _MDN)))

    # 6. share_target action posting off-origin.
    share = obj.get("share_target")
    if isinstance(share, Mapping) and origin is not None:
        action = share.get("action")
        ao = _child_origin(base, action)
        if ao is not None and ao != origin:
            method = share.get("method")
            out.append(_sig(
                "webmanifest.share-target-off-origin",
                "Web app manifest share_target action resolves off-origin (to be confirmed)",
                "low", 0.6, location=f"{loc} share_target.action",
                evidence=f"action={clip(str(action), 100)}"
                         + (f" method={clip(str(method), 20)}" if method is not None else ""),
                detail={"manifest_origin": _origin_str(origin),
                        "action_origin": _origin_str(ao),
                        "method": clip(str(method), 20) if method is not None else None,
                        "note": "a share_target action normally stays on the manifest's own "
                                "origin; shared content going off-origin is worth reviewing. "
                                + _NOTE},
                refs=(_MDN, _W3C)))

    return out, truncated


def _origin_str(origin: tuple | None) -> str | None:
    if origin is None:
        return None
    scheme, host, port = origin
    if port is None or port == _DEFAULT_PORTS.get(scheme):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


# --------------------------------------------------------------- entry point

def analyze_webmanifest(responses: Any) -> list[Signal]:
    """Review the PWA Web App Manifest posture of one or more captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec or a
    bare manifest object), a JSON string / bytes, or an iterable of those. Each
    body is parsed as JSON with the standard library; a malformed body or a JSON
    object that is not a manifest produces no signals. The function never raises
    on bad input and returns a deterministic, review-priority-sorted list of
    :class:`Signal`. Evidence is the researcher's own captured manifest, clipped;
    nothing is sent anywhere.
    """
    items, truncated = _as_items(responses)
    signals: list[Signal] = []

    for index, item in enumerate(items):
        resp = _coerce(item)
        if resp is None:
            continue
        try:
            obj, body_trunc = _body_obj(resp.body)
            truncated = truncated or body_trunc
            url = _url_text(resp.url)
            via_ct = _content_type(resp.headers) in _MANIFEST_CT
            via_suffix = _url_is_manifest(url)
            if not _looks_like_manifest(obj, via_ct, via_suffix):
                continue
            origin = _origin(url) if url else None
            loc = clip(url, 160) if url else f"response[{index}]"
            produced, item_trunc = _analyze_one(obj, url, origin, loc)
            signals.extend(produced)
            truncated = truncated or item_trunc
        except Exception:
            continue

    if truncated:
        signals.append(Signal(
            analyzer=ANALYZER, kind="webmanifest.input-truncated",
            title="Web app manifest review is incomplete: an input bound was reached",
            severity="info", confidence=0.9, location="input",
            detail={"max_responses": MAX_RESPONSES,
                    "max_list_items": MAX_LIST_ITEMS,
                    "max_input_chars": MAX_INPUT_CHARS},
            references=_REFS))

    return sort_signals(signals)
