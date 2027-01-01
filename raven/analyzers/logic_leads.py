"""Requests whose flaw, if there is one, lies in the rules of the business: what to try by hand, and where.

A scanner cannot know that a transfer of -5 is wrong, that a price belongs to the shop and not to the browser, or which of two
accounts a parcel belongs to. The *shape* of a request does say where such a question is worth asking. This module reads requests (and
their answers) that were captured anyway and names those places. It sends nothing, and every signal is a **lead, not a finding**: a sound
endpoint has the same shape.

* ``logic.client-price``    a request that changes something carries a price, a total or a discount of its own.
* ``logic.amount``          an amount or a quantity in a request that moves money or goods: negative, zero, fractions, very large.
* ``logic.code-attempts``   a short one-time code or PIN is checked, and nothing in the answers seen so far speaks of a limit. The evidence
  is what the scan sent for other reasons; no code is ever guessed for it.
* ``logic.object-id``       an address names an object by a countable number, and the answer holds personal data.

Limits: names are English (and common abbreviations), values are looked at for their form only and never quoted. That a limit
exists may also show as a slower answer, a CAPTCHA in the page or a mail to the user; none of that is seen here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlsplit

from .base import Signal, clip

ANALYZER = "logic_leads"
MAX_FIELDS = 200
MIN_ANSWERS = 5                     # that many answers without a word about a limit are worth a line

_WRITES = ("POST", "PUT", "PATCH")
_PRICE = frozenset("price prices total subtotal grandtotal discount unitprice fee fees tax vat cost rate surcharge".split())
_AMOUNT = frozenset("amount amounts cents qty quantity quantities units points credits coins stake tip sum balance".split())
_MONEY_PATH = re.compile(r"transfer|pay|donat|withdraw|order|cart|basket|checkout|redeem|refund|invoice|wallet|purchase|buy|tip\b|credit|balance|shop|"
                         r"booking|deposit|top-?up|payout|points", re.I)
_CODE = frozenset("otp pin totp mfa passcode onetimecode smscode verificationcode".split())
_CODE_PATH = re.compile(r"(?:^|[/_-])(?:otp|pin|totp|2fa|mfa|passcode|verify|verification|confirm|check-?(?:pin|code|otp))(?:[/_.?-]|$)", re.I)
_CODE_CALL = re.compile(r"(?:check|verify|confirm|validate|submit)\w{0,20}(?:otp|pin|code|totp)\b", re.I)
_SHORT = re.compile(r"[A-Za-z0-9]{1,10}")
_NUMBER = re.compile(r"-?\d{1,12}(?:[.,]\d{1,4})?")
_COUNTABLE = re.compile(r"\d{2,12}")
_ID_NAME = re.compile(r"(?:^|[_\-.])(?:id|nr|no|num|number|user|account|customer|order|invoice)$|[a-z](?:Id|Nr|No|Number)$", re.I)
_YEAR = re.compile(r"(?:19|20)\d\d")
_LIMIT_HEADER = re.compile(r"rate-?limit|retry-after|attempts?-(?:left|remaining)", re.I)
_LIMIT_TEXT = re.compile(r"too many|attempts? (?:left|remaining)|(?:left|remaining) attempts|locked|try again (?:in|later)|captcha|\"(?:attempts|remaining|retries)\w*\"", re.I)
_REFS = {"client-price": "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/",
         "amount": "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/",
         "code-attempts": "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/",
         "object-id": "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"}


@dataclass(frozen=True)
class Seen:
    """One request and what is known of its answers. ``fields``: ``(kind, name, value)``, kind as in an insertion point
    (``path``, ``query``, ``form``, ``json`` ...). ``answers`` counts all answers this endpoint gave so far."""

    method: str
    url: str
    fields: tuple = ()
    query: str = ""                 # the text of a GraphQL operation
    status: int = 0                 # 0: not sent
    headers: tuple = ()             # names of the response headers
    body: str = ""
    answers: int = 0
    signed_in: bool = False


def words(name: str) -> set:
    """``unitPrice``, ``unit_price`` -> {unit, price, unitprice}"""
    parts = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", name[-60:])]
    return {*parts, "".join(parts)}


def _lead(kind: str, title: str, severity: str, evidence: str, location: str, try_by_hand: list, **detail) -> Signal:
    return Signal(ANALYZER, f"logic.{kind}", title, severity, 0.4, evidence, location,
                  {"lead": True, "try_by_hand": try_by_hand, **detail}, (_REFS[kind],))


def _last(name: str) -> str:
    """``order.items[0].price`` -> ``price``"""
    return ([w for w in re.split(r"[.\[\]/]+", name) if w and not w.isdigit()] or [""])[-1]


def limited(headers: Iterable[str], body: str, status: int = 0) -> bool:
    """Whether an answer speaks of a limit on attempts."""
    return status in (423, 429) or any(map(_LIMIT_HEADER.search, headers)) or bool(_LIMIT_TEXT.search(body[:20_000]))


def _prices(seen: Seen, fields: list) -> Iterable[Signal]:
    numbers = [(name, words(_last(name))) for _, name, value in fields if _NUMBER.fullmatch(value.strip())]
    prices = [n for n, w in numbers if w & _PRICE]
    if prices:
        yield _lead("client-price", "The price comes from the browser", "medium",
                    f"{seen.method} {clip(urlsplit(seen.url).path, 100)} sends {', '.join(prices[:5])}. Whether the server uses it or its own price shows only "
                    "in the order.", ", ".join(prices[:5]),
                    ["send a lower price with your own test order and read the total the server confirms, before anything is paid",
                     "leave the field out, send 0 and a negative number"], fields=prices[:20])
    amounts = [n for n, w in numbers if w & _AMOUNT and n not in prices]
    if amounts and _MONEY_PATH.search(urlsplit(seen.url).path + " " + seen.query[:300]):
        yield _lead("amount", "An amount that could be negative, zero or broken into parts", "low",
                    f"{seen.method} {clip(urlsplit(seen.url).path, 100)} takes {', '.join(amounts[:5])}.", ", ".join(amounts[:5]),
                    ["between two accounts of your own: a negative amount, 0, 0.001 and a very large number",
                     "the same request twice at the same time (the race tool)"], fields=amounts[:20])


def _codes(seen: Seen, fields: list) -> Iterable[Signal]:
    path = urlsplit(seen.url).path
    called = _CODE_CALL.search(seen.query[:2000])
    for _, name, value in fields:
        named = words(_last(name))
        if not (named & _CODE or (named & {"code", "token"} and _CODE_PATH.search(path)) or called) or not _SHORT.fullmatch(value.strip()):
            continue
        if limited(seen.headers, seen.body, seen.status):
            return
        enough = seen.answers >= MIN_ANSWERS
        known = f"{seen.answers} answers during this scan, none of them refused for their number, no header or text about a limit" if enough \
            else f"{seen.answers or 'no'} answers in this scan, too few to say anything about a limit"
        yield _lead("code-attempts", "A short code is checked: is the number of attempts limited?", "medium" if enough else "low",
                    f"{seen.method} {clip(path, 100)} checks {name}: {known}.", name,
                    ["ask the programme whether guessing your own code is allowed; then try wrong codes for your own account until you are stopped",
                     "if you are stopped: does a new code, another session or another address start the count again?",
                     *(["several checks in one GraphQL request (aliases)"] if seen.query else [])], answers=seen.answers)
        return


def _objects(seen: Seen, fields: list) -> Iterable[Signal]:
    if seen.method != "GET" or not 200 <= seen.status < 300 or not seen.signed_in:
        return
    ids = [(kind, name) for kind, name, value in fields if _COUNTABLE.fullmatch(value) and not _YEAR.fullmatch(value)
           and (kind == "path" or _ID_NAME.search(_last(name)))]
    if not ids:
        return
    from .pii_scan import scan_pii
    types = sorted({m.pii_type for m in scan_pii(seen.body[:200_000]).matches} & {"email", "phone", "iban", "postal_address", "date_of_birth"})
    if types:
        yield _lead("object-id", "Objects with personal data are addressed by a number that can be counted", "low",
                    f"GET {clip(urlsplit(seen.url).path, 100)} names its object by a number; the answer holds data like: {', '.join(types)}.", "address",
                    ["replay it as a second account of your own (authz tool, --identity), then ask for an object of that account",
                     "with one account only: do the numbers between your own ones belong to others? Do not open them, ask for a second account"],
                    data=types, inputs=[f"{k}:{n}" for k, n in ids][:5])


def leads(seen: Seen) -> list:
    """The leads of one request, strongest first."""
    fields = [(str(k), str(n), str(v)) for k, n, v in seen.fields[:MAX_FIELDS]]
    writes = seen.method in _WRITES
    out = [*(_prices(seen, fields) if writes else ()), *(_codes(seen, fields) if writes else ()), *_objects(seen, fields)]
    return sorted(out, key=lambda s: -s.rank)
