"""Turn files the operator has (HAR, OpenAPI, Postman, Burp, curl, URL lists) into requests."""
from __future__ import annotations

import json
from typing import Any

from .http import Req

FORMATS = ("auto", "urls", "har", "openapi", "postman", "burp", "curl")
_HOP = {"host", "content-length", "connection", "transfer-encoding", "accept-encoding"}


def _from_imported(result: Any) -> list:
    out = []
    for r in result.requests:
        headers = [(k, v) for k, v in (r.headers or {}).items() if k.lower() not in _HOP and not k.startswith(":")]
        out.append(Req(r.url, r.method, tuple(headers), r.body or ""))
    return out


def detect(text: str) -> str:
    head = text.lstrip()[:4000]
    if head[:1] in "{[":
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            return "urls"
        if isinstance(doc, dict):
            if "openapi" in doc or "swagger" in doc:
                return "openapi"
            if isinstance(doc.get("log"), dict) and "entries" in doc["log"]:
                return "har"
            if "info" in doc and "item" in doc:
                return "postman"
    if head.startswith("<?xml") and "burpVersion" in head or "<items" in head[:600]:
        return "burp"
    if head.startswith(("openapi:", "swagger:")) or "\nopenapi:" in head or "\nswagger:" in head:
        return "openapi"
    if head.startswith("curl "):
        return "curl"
    return "urls"


def parse(text: str, fmt: str = "auto", base_url: str = "") -> list:
    """Requests found in ``text``. Raises ``ValueError`` on an unreadable file."""
    try:
        return _parse(text, fmt, base_url)
    except ValueError:
        raise
    except Exception as exc:             # the file may be hostile: parsers raise more than ValueError
        raise ValueError(f"the file could not be read ({type(exc).__name__})") from None


def _parse(text: str, fmt: str, base_url: str) -> list:
    fmt = detect(text) if fmt == "auto" else fmt
    if fmt == "har":
        from ..importers.har import import_har
        return _from_imported(import_har(text))
    if fmt == "openapi":
        from ..importers.openapi import import_openapi
        return _from_imported(import_openapi(text, base_url=base_url) if base_url else import_openapi(text))
    if fmt == "postman":
        from ..importers.postman import import_postman
        return _from_imported(import_postman(text))
    if fmt == "burp":
        from ..importers.burp_xml import import_burp_items
        return _from_imported(import_burp_items(text))
    if fmt == "curl":
        from ..reqlab.curl import parse_curl
        r = parse_curl(text)
        headers = r.headers.items() if hasattr(r.headers, "items") else r.headers
        return [Req(r.url, r.method, tuple((k, v) for k, v in headers if k.lower() not in _HOP), r.body or "")]
    if fmt == "urls":
        return [Req(ln.strip()) for ln in text.splitlines() if ln.strip().startswith(("http://", "https://"))]
    raise ValueError(f"unknown format: {fmt}")
