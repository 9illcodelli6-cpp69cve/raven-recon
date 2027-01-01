"""Compares the findings of a run with the answer key."""
from __future__ import annotations

import json, re
from urllib.parse import unquote, urlsplit

from .tool import same_place

# Check id of raven -> kinds of the answer keys. First match wins. "" = advice or hygiene: neither a hit nor a false alarm.
KINDS = [("xss.dom", "dom-xss"), ("browser.dom", "dom-xss"), ("xss.", "xss"), ("browser.reflected", "xss"), ("csti.", "xss"), ("stored.xss", "stored-xss"), ("stored.template", "ssti"), ("sqli.", "sqli"), ("ssti.", "ssti"), ("evali.", "ssti"), ("cmdi.", "cmdi"), ("lfi.", "lfi"),
         ("ssrf.", "ssrf"), ("redirect.", "redirect"), ("crlf.", "crlf"), ("xxe.", "xxe"), ("nosqli.", "nosqli"), ("cors.", "cors"), ("host.", "host-header"), ("cache.", "cache"), ("jwt.", "jwt"), ("csrf.", "csrf"), ("graphql.csrf", "csrf"), ("graphql.get_mutation", "csrf"), ("oauth.", "oauth"),
         ("authz.bola", "idor"), ("authz.bfla", "bfla"), ("authz.unauthenticated", "missing-auth"), ("api.auth_not_enforced", "missing-auth"), ("graphql.unauth_data", "missing-auth"), ("graphql.field_read", "idor"), ("graphql.introspection", "introspection"), ("graphql.field_suggestions", "introspection"),
         ("graphql.batching", "alias-batching"), ("graphql.alias", "alias-batching"), ("graphql.", ""), ("race.", "race"), ("massassign.", "mass-assignment"), ("params.identity_override", "idor"), ("params.", "hidden-param"), ("access.", "access-bypass"), ("apiver.", "old-version"),
         ("exposure.secret", "secret"), ("js.secret", "secret"), ("exposure.", "exposed-file"), ("upload.", "upload"), ("api.", ""), ("jsrecon.sourcemap", "source-map"), ("jsonp.", "jsonp"), ("reset.", "token-leak")]
TEXT_PLACE = {"stored-xss", "secret", "source-map", "access-bypass", "upload", "race"}          # these tools name the place in their evidence
# A passive signal counts as a hint only when it speaks of the weakness, not when it merely sits on the same page.
HINTS = {"secrets.": ("secret", "token-leak", "missing-auth", "exposed-file"), "error_leak.": ("sqli", "info-leak"), "api_schema.sensitive": ("excessive-data", "token-leak", "missing-auth"), "html_forms.csrf": ("csrf",), "cors.": ("cors",), "pii": ("excessive-data", "missing-auth", "bfla"),
         "logic.client-price": ("business-logic",), "logic.amount": ("business-logic",), "logic.code-attempts": ("no-rate-limit", "alias-batching"), "logic.object-id": ("idor",)}
LEVELS = ("info", "low", "medium", "high", "critical")


def kind_of(check: str) -> str:
    return next((k for prefix, k in KINDS if check.startswith(prefix)), check.split(".")[0])


def mark_of(spot) -> str:
    """All GraphQL fields share one address, so the field name has to appear in the finding."""
    query = (spot.json or {}).get("query", "") if spot.json else ""
    m = re.search(r"\{\s*(\w+)", query); return m[1] if m and not m[1].startswith("__") else ""


def names(w, kind: str) -> bool:
    """Does this kind describe the weakness correctly? An ordinary user who sees too much is IDOR to one tool and BFLA to another."""
    return kind in (w.kind, *w.also) or kind == "idor" and w.kind == "idor-write" or kind == "bfla" and w.kind == "idor"


def same_spot(finding: dict, spot, text: str) -> bool:
    path = unquote(urlsplit(finding.get("url") or "").path); method = (finding.get("method") or (finding.get("request") or {}).get("method") or "GET").upper()
    if not same_place(spot.path, path) or method != spot.method and method in ("GET", "POST", "PUT", "PATCH"): return False
    return not (m := mark_of(spot)) or m in text


def at(finding: dict, spot, text: str) -> bool:
    if same_spot(finding, spot, text): return True
    if kind_of(finding["check_id"]) not in TEXT_PLACE: return False
    return bool(re.search(re.sub(r"\\\{#?\w+\\\}", r"[^/\\s\"']+", re.escape(spot.path)) + r"(?![\w./-]*\w)", text))


def judge(findings: list[dict], signals: list[dict], key, safe, settled=()) -> dict:
    """found / wrong class / signal only / missed per weakness, and everything that was reported on a sound page.
    `settled`: (check, place, why) of reports that were looked at by hand and are true although the key calls the page sound."""
    texts = [json.dumps(f) for f in findings]; kinds = [kind_of(f["check_id"]) for f in findings]
    hits = {w.id: [n for n, f in enumerate(findings) if names(w, kinds[n]) and at(f, w.bad, texts[n])] for w in key}
    used = {n for h in hits.values() for n in h}; out = {}
    for w in key:
        other = [n for n, f in enumerate(findings) if n not in used and kinds[n] and same_spot(f, w.bad, texts[n])]
        quiet = [s["kind"] for s in signals if any(s["kind"].startswith(k) and w.kind in v for k, v in HINTS.items()) and LEVELS.index(s.get("severity") or "info") >= 1
                 and any(same_place(w.bad.path, urlsplit(str(u)).path) for u in s.get("urls") or [s.get("url") or s.get("location") or ""])]
        out[w.id] = {"verdict": "found" if hits[w.id] else "wrong class" if other else "signal" if quiet else "missed", "by": sorted({findings[n]["check_id"] for n in hits[w.id]}), "other": sorted({findings[n]["check_id"] for n in other}), "signals": sorted(set(quiet))}
    used |= {n for n, f in enumerate(findings) if any(same_spot(f, w.bad, texts[n]) for w in key)}
    false, extra = [], []
    for n, f in enumerate(findings):
        if n in used or not kind_of(f["check_id"]): continue
        row = {k: f.get(k) for k in ("check_id", "severity", "confidence", "method", "url", "param")} | {"evidence": str(f.get("evidence"))[:300]}
        reason = next((why for check, place, why in settled if f["check_id"].startswith(check) and re.search(place, f.get("url") or "")), None)
        if reason: extra.append(row | {"why": reason}); continue
        row["place"] = "sister page" if any(w.good and at(f, w.good, texts[n]) for w in key) else "safe page" if any(at(f, s, texts[n]) for s in safe) else "unlisted page"
        false.append(row)
    return {"weaknesses": out, "false": false, "true_extras": extra}
