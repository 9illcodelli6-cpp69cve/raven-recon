"""Masking of secret values in local error messages, logs and diagnostics (H09).

Two layers:

* ``register_secret(value)`` — exact values this process knows are secret (the page
  token, trusted-session values, a saved API key). Every occurrence is masked.
* pattern rules for common credential shapes (Anthropic/OpenAI-style keys, bearer
  tokens, Authorization / Cookie / X-RAVEN-* headers, ``password=`` style pairs,
  AWS access key ids, JWTs, PEM private keys, the tokens of the large code hosts,
  chat, payment and cloud services, ``user:password@`` in a URL).

The masked text keeps its shape (``[REDACTED]`` in place of the value) so the user
still sees a useful error code and message. Nothing here stores request or response
bodies; it only rewrites text that was already going to be shown or printed.
"""
from __future__ import annotations

import re
import threading
from typing import Any

MASK = "[REDACTED]"
_MIN_SECRET_LEN = 8
_MAX_KNOWN = 64

_known_lock = threading.Lock()
_known: list = []

# Formats that say by their own prefix what they are. Publishable keys (Stripe ``pk_``) are no secret and stay.
TOKENS = tuple(re.compile(r"(?<![A-Za-z0-9])(?:" + rx + ")") for rx in (
    r"A(?:KIA|SIA)[0-9A-Z]{16}(?![0-9A-Za-z])",
    r"gh[pousr]_[A-Za-z0-9]{36,255}", r"github_pat_[A-Za-z0-9_]{22,255}",
    r"gl(?:pat|ptt|dt|rt|cbt|soat|ft|oas)-[A-Za-z0-9_\-]{20,255}",
    r"xox[abeprs]-\d[A-Za-z0-9\-]{9,500}", r"xapp-\d-[A-Za-z0-9\-]{20,500}",
    r"AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])", r"GOCSPX-[0-9A-Za-z_\-]{28}", r"ya29\.[0-9A-Za-z_\-]{20,2000}",
    r"[sr]k_(?:live|test)_[0-9A-Za-z]{16,255}", r"whsec_[A-Za-z0-9+/=]{24,255}",
    r"npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])", r"pypi-AgE[A-Za-z0-9_\-]{50,1000}",
    r"SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}", r"hf_[A-Za-z0-9]{34}(?![A-Za-z0-9])", r"do[opr]_v1_[a-f0-9]{64}",
    r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}", r"\d{8,10}:AA[0-9A-Za-z_\-]{33}(?![0-9A-Za-z_\-])",
))

_PATTERNS = [
    # Stops at the next BEGIN: otherwise many openings without an END take quadratic time.
    (re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----(?:(?!-----BEGIN ).)*?-----END [A-Z ]{0,40}PRIVATE KEY-----",
                re.S), MASK),
    (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{16,}"), MASK),
    *((rx, MASK) for rx in TOKENS),
    (re.compile(r"(?i)(?<![a-z0-9+.\-])([a-z][a-z0-9+.\-]{1,15}://[^\s/:@?#\"'<>]{0,200}:)[^\s/@?#\"'<>]{1,500}@"), r"\1" + MASK + "@"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), MASK),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}"), r"\1 " + MASK),
    # Credential headers: mask the optional auth scheme's token and the value
    # itself, but keep whatever follows on the same line (e.g. an error code).
    (re.compile(r"(?i)\b(authorization|proxy-authorization|x-api-key|x-raven-token|"
                r"x-raven-trusted-session)(\s*[:=]\s*)"
                r"(?:(bearer|basic|digest|token|negotiate)\s+)?[^\s,;}\"']+"),
     lambda m: m.group(1) + m.group(2) + ((m.group(3) + " ") if m.group(3) else "") + MASK),
    (re.compile(r"(?im)\b(cookie|set-cookie)(\s*[:=]\s*)[^\r\n,}\"']+"),
     r"\1\2" + MASK),
    (re.compile(r"(?i)([\"']?\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
                r"refresh[_-]?token|client[_-]?secret|auth[_-]?token|session[_-]?token)\b[\"']?\s*[:=]\s*[\"']?)"
                r"([^\s\"'&,;}]{4,})"), r"\1" + MASK),
]


def register_secret(value: Any) -> None:
    """Remember an exact secret value so it is always masked."""
    if not isinstance(value, str) or len(value) < _MIN_SECRET_LEN:
        return
    with _known_lock:
        if value in _known:
            return
        _known.append(value)
        if len(_known) > _MAX_KNOWN:
            del _known[0]


def forget_secret(value: Any) -> None:
    with _known_lock:
        try:
            _known.remove(value)
        except ValueError:
            pass


def redact(text: Any) -> str:
    """Return ``text`` (coerced to str) with secret values masked. Never raises."""
    try:
        out = text if isinstance(text, str) else str(text)
    except Exception:
        return MASK
    with _known_lock:
        known = sorted(_known, key=len, reverse=True)
    for value in known:
        if value in out:
            out = out.replace(value, MASK)
    for rx, repl in _PATTERNS:
        out = rx.sub(repl, out)
    return out


def redact_obj(obj: Any, _depth: int = 0) -> Any:
    """Mask secrets inside str values of nested dict/list structures (bounded)."""
    if _depth > 8:
        return obj
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v, _depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return type(obj)(redact_obj(v, _depth + 1) for v in obj)
    return obj
