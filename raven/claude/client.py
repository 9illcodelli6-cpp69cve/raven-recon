"""The one place RAVEN calls the Anthropic Messages API.

* Model: Claude Opus 5.5 (``claude-opus-5-5``). Thinking is always on for this model; depth
  is set with ``output_config.effort`` (agent ``high``, chat ``medium``).
* Server-side refusal fallback (``fallbacks: "default"``): when the safety classifiers
  decline a turn, the API re-runs it on a fallback model inside the same call. A final
  ``stop_reason == "refusal"`` means the whole chain declined — RAVEN shows that honestly.
* Automatic prompt caching (top-level ``cache_control``) — the agent re-sends a long,
  stable prefix every turn. ``long_cache`` keeps it one hour instead of five minutes: writes cost
  2x instead of 1.25x input, but one missed cache costs 25x a hit, and an operator who
  approves each step is often away for more than five minutes.
* Cost is estimated from ``usage`` at list prices, each attempt at the price of the model that ran it.
  Every call goes through the cost record of ``ledger`` when the client carries one.
* ``create_retrying`` repeats a call after a transient error. It replaces the SDK's own retries
  for the agent: those cannot be stopped by Emergency Stop, are not shown and not counted.
"""
from __future__ import annotations

import json
import os
import random
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, NamedTuple, Optional

from . import MODEL
from .keystore import KeyStore, hint

FALLBACK_BETA = "server-side-fallback-2026-07-01"
ATTEMPTS = 5                    # of one call, the first included
MAX_WAIT = 180.0                # a longer retry-after is the operator's to sit out: the run stops and can be resumed


class Price(NamedTuple):
    """USD per million tokens (list prices)."""
    input: float
    output: float
    read: float
    write: float                # kept five minutes
    write_1h: float


PRICES = {MODEL: Price(4.00, 20.00, 0.20, 5.00, 8.00)}
FALLBACK_PRICE = Price(5.00, 25.00, 0.50, 6.25, 10.00)          # Opus 5 / 4.8; also for a model not listed here


class ClaudeUnavailable(RuntimeError):
    """No usable credentials / SDK."""


def _tokens(u: Any, name: str) -> int:
    return int(getattr(u, name, 0) or 0)


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read: int = 0
    cache_write: int = 0
    cache_write_1h: int = 0         # part of cache_write
    requests: int = 0
    usd: float = 0.0
    unconfirmed_usd: float = 0.0    # worst case of calls whose end is unknown

    def add(self, u: Any, model: str = MODEL, long_cache: bool = False) -> None:
        """Count one answer. A missing split of cache writes counts as the dearer kind that was asked for."""
        if u is None:
            return
        attempts = list(getattr(u, "iterations", None) or [])
        top = self._cost(u, model, long_cache)
        # Top-level usage covers only the attempt that answered; one that was declined half way is billed too.
        self.usd += max(top, sum(self._cost(i, getattr(i, "model", None) or model, long_cache) for i in attempts))
        for part in attempts or [u]:
            self.input_tokens += _tokens(part, "input_tokens")
            self.output_tokens += _tokens(part, "output_tokens")
            self.cache_read += _tokens(part, "cache_read_input_tokens")
            self.cache_write += _tokens(part, "cache_creation_input_tokens")
            self.cache_write_1h += self._one_hour(part, long_cache)
        self.requests += 1

    @staticmethod
    def _one_hour(u: Any, long_cache: bool) -> int:
        written = _tokens(u, "cache_creation_input_tokens")
        split = getattr(getattr(u, "cache_creation", None), "ephemeral_1h_input_tokens", None)
        return min(written, int(split)) if split is not None else written if long_cache else 0

    @classmethod
    def _cost(cls, u: Any, model: str, long_cache: bool) -> float:
        p, hour = PRICES.get(model, FALLBACK_PRICE), cls._one_hour(u, long_cache)
        return (_tokens(u, "input_tokens") * p.input + _tokens(u, "output_tokens") * p.output
                + _tokens(u, "cache_read_input_tokens") * p.read + hour * p.write_1h
                + (_tokens(u, "cache_creation_input_tokens") - hour) * p.write) / 1e6

    @property
    def cost_usd(self) -> float:
        return round(self.usd + self.unconfirmed_usd, 4)

    def as_dict(self) -> Dict[str, Any]:
        return {"input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
                "cache_read_tokens": self.cache_read, "cache_write_tokens": self.cache_write,
                "cache_write_1h_tokens": self.cache_write_1h, "requests": self.requests, "cost_usd": self.cost_usd,
                "unconfirmed_usd": round(self.unconfirmed_usd, 4)}


def credential_source(store: KeyStore) -> Optional[str]:
    """'saved' (RAVEN's encrypted key), 'environment' (ANTHROPIC_API_KEY / AUTH_TOKEN), or None."""
    if store.configured():
        return "saved"
    if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"):
        return "environment"
    return None


def make_client(store: KeyStore):
    try:
        import anthropic
    except ImportError as exc:  # pragma: no cover - dependency is in requirements
        raise ClaudeUnavailable("The 'anthropic' Python package is not installed.") from exc
    from .ledger import CostLedger
    key = store.load()
    if not key and credential_source(store) != "environment":
        raise ClaudeUnavailable("No Anthropic API key configured — add one in Settings → Claude.")
    client = anthropic.Anthropic(**({"api_key": key} if key else {}), max_retries=2, timeout=600.0)
    client.raven_ledger = CostLedger(store.dir.parent)
    return client


def worst_case_usd(kw: Dict[str, Any], long_cache: bool = False) -> float:
    """Upper estimate of one call: nothing cached, all of ``max_tokens`` used (3 characters per token, dearest model)."""
    chars = len(json.dumps([kw.get("system"), kw.get("messages"), kw.get("tools")], default=str))
    p = FALLBACK_PRICE
    return (chars / 3 * (p.write_1h if long_cache else p.write) + kw["max_tokens"] * p.output) / 1e6


def create(client, *, system: Any, messages: List[dict], tools: Optional[List[dict]] = None,
           max_tokens: int = 16000, effort: str = "high", long_cache: bool = False, kind: str = "chat", run_id: str = ""):
    cache = {"type": "ephemeral", "ttl": "1h"} if long_cache else {"type": "ephemeral"}
    kw: Dict[str, Any] = dict(
        model=MODEL, max_tokens=max_tokens, system=system, messages=messages,
        output_config={"effort": effort},
        cache_control=cache,
        betas=[FALLBACK_BETA], fallbacks="default",
    )
    if tools:
        kw["tools"] = tools
    ledger = getattr(client, "raven_ledger", None)
    worst = worst_case_usd(kw, long_cache)
    ticket = ledger.reserve(kind, run_id, worst) if ledger else None      # raises when the daily limit is reached
    try:
        resp = client.beta.messages.create(**kw)
    except BaseException as exc:
        unknown = end_unknown(exc)
        if unknown:
            exc.raven_unconfirmed_usd = worst      # for the budget of the run
        if ledger:
            ledger.settle(ticket, None if unknown else 0.0)
        raise
    if ledger:
        u = Usage()
        u.add(getattr(resp, "usage", None), getattr(resp, "model", None) or MODEL, long_cache)
        ledger.settle(ticket, u.usd, u.input_tokens + u.cache_read + u.cache_write, u.output_tokens)
    return resp


def _connection_error(exc: BaseException) -> bool:
    try:
        import anthropic
    except ImportError:
        return False
    return isinstance(exc, anthropic.APIConnectionError)          # a timeout is one too


def end_unknown(exc: BaseException) -> bool:
    """Whether the API may have worked on (and billed) this call although no answer came."""
    if isinstance(exc, (KeyboardInterrupt, SystemExit)) or getattr(exc, "status_code", None) == 504:
        return True
    return _connection_error(exc) and type(exc.__cause__).__name__ not in (
        "ConnectError", "ConnectTimeout", "PoolTimeout", "ProxyError", "UnsupportedProtocol")      # never got there


def retry_wait(exc: BaseException, attempt: int) -> Optional[float]:
    """Seconds to wait before sending the same call again (``attempt`` counts from 0), None when that cannot help."""
    status = getattr(exc, "status_code", None)
    headers = getattr(getattr(exc, "response", None), "headers", None) or {}
    if status is None:
        if not _connection_error(exc):
            return None
    else:
        body = getattr(exc, "body", None)
        error = body.get("error") if isinstance(body, dict) else None
        details = error.get("details") if isinstance(error, dict) else None
        if isinstance(details, dict) and details.get("error_code") == "enforced_spend_limit_reached":
            return None
        if str(headers.get("x-should-retry", "")).lower() == "false" or not (status in (408, 409, 429) or status >= 500):
            return None
    wait = min(60.0, 2.0 * 2 ** attempt) * random.uniform(0.75, 1.25)
    try:
        asked = float(headers.get("retry-after") or 0)
    except ValueError:
        asked = 0.0
    return None if asked > MAX_WAIT else max(wait, asked)


def without_sdk_retries(client):
    """The same client for a caller that retries by itself."""
    if not hasattr(client, "with_options"):
        return client
    out = client.with_options(max_retries=0)
    out.raven_ledger = getattr(client, "raven_ledger", None)
    return out


def create_retrying(client, *, sleep: Callable[[float], bool], failed: Callable[[BaseException, Optional[float]], None], **kw):
    """``create`` with up to ``ATTEMPTS`` tries. ``failed(error, wait)`` hears of every error; wait None = given up.
    ``sleep(seconds)`` returns False when the run was stopped meanwhile: then the error is raised."""
    for attempt in range(ATTEMPTS):
        try:
            return create(client, **kw)
        except Exception as exc:
            wait = retry_wait(exc, attempt) if attempt < ATTEMPTS - 1 else None
            failed(exc, wait)
            if wait is None or not sleep(wait):
                raise


def refusal_info(resp) -> Optional[Dict[str, Optional[str]]]:
    if getattr(resp, "stop_reason", None) != "refusal":
        return None
    d = getattr(resp, "stop_details", None)
    return {"category": getattr(d, "category", None), "explanation": getattr(d, "explanation", None)}


def served_by(resp) -> Optional[str]:
    """The model that actually answered when a fallback took over (else None)."""
    attempts = getattr(getattr(resp, "usage", None), "iterations", None) or []
    if any(getattr(i, "type", None) == "fallback_message" for i in attempts):      # also without a block
        return getattr(resp, "model", None)
    for b in getattr(resp, "content", None) or []:
        if getattr(b, "type", None) == "fallback":
            to = getattr(b, "to", None)
            return getattr(to, "model", None)
    return None


def text_of(resp) -> str:
    return "\n".join(b.text for b in (getattr(resp, "content", None) or [])
                     if getattr(b, "type", None) == "text" and getattr(b, "text", None)).strip()


def friendly_error(exc: BaseException) -> str:
    """Typed error chain → a message the operator can act on (never includes the key)."""
    if isinstance(exc, ClaudeUnavailable):
        return str(exc)
    try:
        import anthropic
    except ImportError:
        return f"{type(exc).__name__}: {exc}"
    rid = getattr(getattr(exc, "response", None), "headers", {}) or {}
    rid = rid.get("request-id") if hasattr(rid, "get") else None
    suffix = f" (request id {rid})" if rid else ""
    if isinstance(exc, anthropic.AuthenticationError):
        return "The Anthropic API key was rejected (401) — check or replace it in Settings → Claude."
    if isinstance(exc, anthropic.PermissionDeniedError):
        return "This API key is not allowed to use this model or feature (403)." + suffix
    if isinstance(exc, anthropic.NotFoundError):
        return f"Model {MODEL} is not available to this account (404)." + suffix
    if isinstance(exc, anthropic.RateLimitError):
        ra = exc.response.headers.get("retry-after") if getattr(exc, "response", None) is not None else None
        return f"Rate limited by the Anthropic API (429){f', retry after {ra}s' if ra else ''}." + suffix
    if isinstance(exc, anthropic.BadRequestError):
        return f"The API rejected the request (400): {getattr(exc, 'message', exc)}" + suffix
    if isinstance(exc, anthropic.APITimeoutError):
        return "The Anthropic API timed out."
    if isinstance(exc, anthropic.APIStatusError):
        return f"Anthropic API error {exc.status_code}: {getattr(exc, 'message', '')}" + suffix
    if isinstance(exc, anthropic.APIConnectionError):
        return "Could not reach the Anthropic API — check the internet connection."
    return f"{type(exc).__name__}: {exc}"


def test_connection(store: KeyStore) -> Dict[str, Any]:
    """One tiny request to prove the key + model work. Never returns the key."""
    try:
        client = make_client(store)
        resp = create(client, system="Reply with the single word OK.",
                      messages=[{"role": "user", "content": "ping"}], max_tokens=64, effort="low", kind="test")
        u = Usage()
        u.add(getattr(resp, "usage", None))
        return {"ok": True, "model": getattr(resp, "model", MODEL), "stop_reason": resp.stop_reason,
                "reply": text_of(resp)[:40], "request_id": getattr(resp, "_request_id", None),
                "cost_usd": u.cost_usd}
    except ClaudeUnavailable as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": friendly_error(exc)}


def status(store: KeyStore) -> Dict[str, Any]:
    src = credential_source(store)
    try:
        import anthropic  # noqa: F401
        sdk = True
    except ImportError:
        sdk = False
    return {"configured": src is not None, "source": src,
            "key_hint": hint(store.load()) if src == "saved" else None,
            # H04: say plainly where the key lives (never the key itself).
            "storage": store.storage() if src == "saved" else None,
            "secure_store": store.secure_store_status(),
            "model": MODEL, "sdk_installed": sdk}
