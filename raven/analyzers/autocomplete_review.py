"""Passive autocomplete / sensitive-field hygiene review from captured HTML.

This analyzer reads HTML the researcher has ALREADY captured against an
authorized, in-scope target (a saved page, one string of markup) and looks at a
single, narrow lens: the *browser-autocomplete hygiene* of fields that take a
secret the browser could cache or autofill — passwords, payment-card numbers,
card expiry, card security codes (CVV/CVC/CSC), national-id / SSN fields, and
one-time codes. It points a reviewer at the controls whose ``autocomplete``
posture is worth a look, so that browser-cached or autofilled sensitive data can
be confirmed by hand.

It parses only — with the standard-library HTML tokeniser — and never fetches,
renders, resolves or executes anything.
**Signals are review priorities, never verdicts.**
The analyzer only flags the researcher's own captured markup; it does not decide
that a page is wrong, and everything shown in ``evidence`` is a reconstructed
tag carrying only the field's identifying attributes (tag, type, name, id,
autocomplete) — never a captured value, and never a crafted string the module
invented.

This is NOT a form extractor: it does not rebuild the form schema, enumerate
every control, or resolve actions (``html_forms`` already does that). It reads
only the autocomplete / sensitive-field-hygiene attributes of individual
controls.

What is reported
----------------
* ``autocomplete_review.cc-field-autocomplete-on`` — a payment-card field (card
  number, expiry or security code, by ``autocomplete`` token or name/id hint)
  that does not disable autocomplete (no ``autocomplete="off"``), so the browser
  may autofill or cache card data (a place to review, not an established
  finding).
* ``autocomplete_review.sensitive-field-autocomplete-on`` — another sensitive
  field (a password with an autocomplete value that is neither ``off`` nor
  ``new-password``, an SSN / national-id field, or a one-time-code field with an
  improper token) that does not disable autocomplete.
* ``autocomplete_review.password-field-no-autocomplete`` (info) — a password
  field that sets no ``autocomplete`` attribute at all (the browser's default
  applies).
* ``autocomplete_review.input-truncated`` — a cap was hit, or an input item was
  not a usable document.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a browser actually caches or autofills a field,
  and note that modern browsers frequently ignore ``autocomplete="off"`` on
  login fields while password managers rely on autofill — these are review
  prompts, not defects.
* Field classification is a small built-in name/token heuristic; it is not
  exhaustive and may miss a sensitive field named in an unusual way.
* Parsing is tokenisation, not tree construction: anything a script injects is
  invisible, and the standard tokeniser's recovery differs between Python patch
  levels. Malformed markup never raises; it is parsed as far as it reads.
* No captured value ever reaches ``evidence`` or ``detail``; only a field's
  identifying attributes do.
* Input is bounded (documents, bytes per document, fields per document,
  signals); anything past a cap is dropped and recorded with an
  ``autocomplete_review.input-truncated`` signal, as is any item that is not a
  usable document.
"""
from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Iterable

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    Signal,
    bound,
    clip,
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "CapturedDocument",
    "KINDS",
    "MAX_DOCUMENTS",
    "MAX_FIELDS_PER_DOC",
    "MAX_HTML_CHARS",
    "MAX_SIGNALS",
    "analyze_autocomplete_review",
]

ANALYZER = "autocomplete_review"

KINDS = (
    "autocomplete_review.cc-field-autocomplete-on",
    "autocomplete_review.sensitive-field-autocomplete-on",
    "autocomplete_review.password-field-no-autocomplete",
    "autocomplete_review.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 500
MAX_HTML_CHARS = MAX_INPUT_CHARS
MAX_FIELDS_PER_DOC = 5_000
MAX_SIGNALS = 1_000
MAX_ATTRS_PER_TAG = 100
MAX_NAME_CHARS = 120
MAX_AC_CHARS = 120
EVIDENCE_CHARS = 200

# References --------------------------------------------------------------------------
_REF_AC = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/autocomplete",)
_REF_AUTH = (
    "https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/autocomplete",
    "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
)

# --------------------------------------------------------- which inputs to read
# Input ``type`` values that never take a typed secret, so are not examined.
_SKIP_INPUT_TYPES = frozenset({
    "hidden", "submit", "reset", "button", "image", "checkbox", "radio",
    "file", "range", "color",
})

# ------------------------------------------------- autocomplete token semantics
# ``off`` disables browser autofill/caching for any field. The category-specific
# tokens below mean "the author opted into the correct, non-leaky behaviour".
_AC_DISABLE = "off"
_AC_OK_PASSWORD = frozenset({"off", "new-password"})
_AC_OK_OTP = frozenset({"off", "one-time-code"})

# --------------------------------------------------------- field-name heuristics
# Whole-word (camelCase / snake / kebab aware) matches, plus a few glued
# substrings. Deliberately tight to keep noise down.
_PW_WORDS = frozenset({"password", "passwd", "pwd", "pass", "passphrase", "pin"})
_PW_SUBSTR = ("passw", "passphrase")

_CC_NUMBER_WORDS = frozenset({"pan"})
_CC_NUMBER_SUBSTR = ("cardnumber", "creditcard", "ccnumber", "ccnum", "cardno", "debitcard")

_CVV_WORDS = frozenset({"cvv", "cvc", "csc", "cvn", "cvv2", "cid", "cvc2"})
_CVV_SUBSTR = ("cardsecuritycode", "cardverification")

_CC_EXP_SUBSTR = ("cardexp", "ccexp", "cardexpir", "expirationdate", "expiry", "expdate")
_CARD_CONTEXT = ("card", "cc")

_SSN_WORDS = frozenset({"ssn"})
_SSN_SUBSTR = (
    "socialsecurity", "nationalid", "nationalinsurance", "taxid", "taxpayerid",
    "sinnumber",
)

_OTP_WORDS = frozenset({"otp", "totp", "mfa", "twofa", "2fa"})
_OTP_SUBSTR = (
    "onetimecode", "onetimepassword", "verificationcode", "verifycode",
    "authcode", "smscode", "otpcode", "mfacode",
)


def _name_words(text: str) -> list[str]:
    """Lower-case word tokens of a name (camelCase and separators split)."""
    words: list[str] = []
    cur = ""
    for ch in str(text)[:MAX_NAME_CHARS]:
        if ch.isalnum():
            if cur and ch.isupper() and not cur[-1].isupper():
                words.append(cur)
                cur = ch
            else:
                cur += ch
        elif cur:
            words.append(cur)
            cur = ""
    if cur:
        words.append(cur)
    return [w.lower() for w in words]


# ----------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured HTML document reduced to what the autocomplete lens reads.

    ``url`` is the address the document was served from (used only as a label;
    it is never fetched). ``html`` is the captured markup (``str`` or
    ``bytes``). ``content_type`` is the recorded type, used only to skip a saved
    response that is plainly not HTML. Nothing here is sent anywhere.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Field:
    tag: str                 # input | textarea | select
    itype: str               # input type, lower-cased ("" for textarea/select)
    name: str
    id: str
    autocomplete: str | None  # None = attribute absent; str = present (lower-cased)
    line: int


# --------------------------------------------------------------------- collector

class _Collector(HTMLParser):
    """Tokenise one document and collect its sensitive-field candidates."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.fields: list[_Field] = []
        self.capped = False

    def handle_startendtag(self, tag: str, attrs: list) -> None:
        self.handle_starttag(tag, attrs)

    def handle_starttag(self, tag: str, attrs: list) -> None:
        tag = (tag or "").lower()
        if tag not in ("input", "textarea", "select"):
            return
        if len(self.fields) >= MAX_FIELDS_PER_DOC:
            self.capped = True
            return
        amap: dict[str, str | None] = {}
        for name, value in attrs[:MAX_ATTRS_PER_TAG]:
            key = (name or "").lower()
            if key not in amap:          # first occurrence wins, like a browser
                amap[key] = value
        itype = ""
        if tag == "input":
            itype = (amap.get("type") or "").strip().lower()[:40]
            if itype in _SKIP_INPUT_TYPES:
                return
        if "autocomplete" in amap:
            raw_ac = amap.get("autocomplete")
            autocomplete = ("" if raw_ac is None else str(raw_ac)).strip().lower()[:MAX_AC_CHARS]
        else:
            autocomplete = None
        self.fields.append(_Field(
            tag=tag, itype=itype,
            name=(amap.get("name") or "").strip()[:MAX_NAME_CHARS],
            id=(amap.get("id") or "").strip()[:MAX_NAME_CHARS],
            autocomplete=autocomplete, line=self.getpos()[0]))


def _collect(html: Any) -> tuple[list[_Field], bool]:
    text = bound(html, MAX_HTML_CHARS)
    collector = _Collector()
    try:
        collector.feed(text)
        collector.close()
    except Exception:                    # noqa: BLE001 - tokeniser never aborts the scan
        pass
    return collector.fields, collector.capped


# ------------------------------------------------------------- classification

def _classify(fld: _Field) -> tuple[str, str, str] | None:
    """Return ``(category, subtype, method)`` for a sensitive field, else None.

    ``category`` is one of payment-card | ssn | otp | password. ``method`` is
    how it was recognised: autocomplete | name | type.
    """
    ac_tokens = set(fld.autocomplete.split()) if fld.autocomplete else set()
    words = _name_words(fld.name) + _name_words(fld.id)
    wordset = set(words)
    glued = "".join(words)

    # --- payment card: number, security code, expiry (checked before password,
    #     so a masked <input type=password name=cvv> reads as a card field) ---
    if "cc-number" in ac_tokens:
        return ("payment-card", "number", "autocomplete")
    if "cc-csc" in ac_tokens:
        return ("payment-card", "security-code", "autocomplete")
    if any(t.startswith("cc-exp") for t in ac_tokens):
        return ("payment-card", "expiry", "autocomplete")
    if (wordset & _CC_NUMBER_WORDS) or any(s in glued for s in _CC_NUMBER_SUBSTR):
        return ("payment-card", "number", "name")
    if (wordset & _CVV_WORDS) or any(s in glued for s in _CVV_SUBSTR):
        return ("payment-card", "security-code", "name")
    if any(s in glued for s in _CC_EXP_SUBSTR) or (
            "exp" in wordset and any(c in glued for c in _CARD_CONTEXT)):
        return ("payment-card", "expiry", "name")

    # --- national id / SSN ---
    if (wordset & _SSN_WORDS) or any(s in glued for s in _SSN_SUBSTR):
        return ("ssn", "", "name")

    # --- one-time code ---
    if "one-time-code" in ac_tokens:
        return ("otp", "", "autocomplete")
    if (wordset & _OTP_WORDS) or any(s in glued for s in _OTP_SUBSTR):
        return ("otp", "", "name")

    # --- password ---
    if fld.itype == "password":
        return ("password", "", "type")
    if "current-password" in ac_tokens or "new-password" in ac_tokens:
        return ("password", "", "autocomplete")
    if (wordset & _PW_WORDS) or any(s in glued for s in _PW_SUBSTR):
        return ("password", "", "name")
    return None


# ------------------------------------------------------------------- decision

@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    references: tuple


_METHOD_CONF = {"autocomplete": 0.65, "name": 0.55, "type": 0.5}


def _decide(category: str, method: str, ac: str | None) -> _Decision | None:
    """One hygiene decision for a classified sensitive field, or None (clean)."""
    ac_tokens = set(ac.split()) if ac else set()
    present = ac is not None

    if category == "payment-card":
        if _AC_DISABLE in ac_tokens:
            return None
        conf = 0.65 if method == "autocomplete" else 0.55
        return _Decision("cc-field-autocomplete-on", "medium", conf, _REF_AC)

    if category == "ssn":
        if _AC_DISABLE in ac_tokens:
            return None
        return _Decision("sensitive-field-autocomplete-on", "medium", 0.55, _REF_AC)

    if category == "otp":
        if ac_tokens & _AC_OK_OTP or not present:
            # No attribute, ``off`` or ``one-time-code`` is the hygienic posture;
            # an absent attribute on an ephemeral code is not worth a prompt.
            return None
        return _Decision("sensitive-field-autocomplete-on", "low", 0.4, _REF_AC)

    if category == "password":
        if ac_tokens & _AC_OK_PASSWORD:
            return None
        if ac is None:
            return _Decision("password-field-no-autocomplete", "info", 0.5, _REF_AUTH)
        conf = 0.5 if method == "autocomplete" else 0.45
        return _Decision("sensitive-field-autocomplete-on", "low", conf, _REF_AUTH)

    return None


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the browser actually autofills or caches this field, and whether "
    "doing so exposes anything sensitive; this signal is a review priority only."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether the browser offers to store or autofill this field "
    "and whether that is acceptable for the page's threat model; the markup "
    "shown is your own capture, not a verdict. Note that browsers often ignore "
    "autocomplete=off on login fields and that password managers rely on "
    "autofill."
)

_CATEGORY_WORD = {
    "payment-card": "payment card",
    "ssn": "national-id / SSN",
    "otp": "one-time code",
    "password": "password",
}
_SUBTYPE_WORD = {
    "number": "card number",
    "security-code": "card security code",
    "expiry": "card expiry",
}


def _evidence(fld: _Field) -> str:
    bits = [f"<{fld.tag}"]
    if fld.itype:
        bits.append(f' type="{clip(fld.itype, 40)}"')
    if fld.name:
        bits.append(f' name="{clip(fld.name, 80)}"')
    if fld.id and fld.id != fld.name:
        bits.append(f' id="{clip(fld.id, 80)}"')
    ac = "(absent)" if fld.autocomplete is None else f'"{clip(fld.autocomplete, 80)}"'
    bits.append(f" autocomplete={ac}>")
    return clip("".join(bits), EVIDENCE_CHARS)


def _location(doc_label: str, fld: _Field) -> str:
    ident = fld.name or fld.id or (fld.itype and f"type={fld.itype}") or "(unnamed)"
    return clip(f"{doc_label} <{fld.tag} {clip(ident, 80)}> line {fld.line}", 300)


def _title(dec: _Decision, category: str, subtype: str) -> str:
    if dec.kind == "password-field-no-autocomplete":
        return "Autocomplete review: password field sets no autocomplete attribute"
    word = _CATEGORY_WORD.get(category, category)
    if category == "payment-card" and subtype in _SUBTYPE_WORD:
        word = _SUBTYPE_WORD[subtype]
    if dec.kind == "cc-field-autocomplete-on":
        return f"Autocomplete review: {word} field does not disable browser autocomplete"
    return f"Autocomplete review: sensitive {word} field does not disable browser autocomplete"


def _make_signal(doc_label: str, content_type: str, fld: _Field, category: str,
                 subtype: str, method: str, dec: _Decision) -> Signal:
    ac_state = "absent" if fld.autocomplete is None else (fld.autocomplete or "(empty)")
    observed = [
        f"A <{fld.tag}> control was recognised as a {_CATEGORY_WORD.get(category, category)}"
        + (f" ({_SUBTYPE_WORD[subtype]})" if subtype in _SUBTYPE_WORD else "")
        + f" field, by its {method}.",
        f"Its autocomplete attribute is {ac_state}.",
    ]
    if dec.kind == "password-field-no-autocomplete":
        inferred = ("A password field with no autocomplete attribute leaves the "
                    "browser default in effect; a place to review, not a finding.")
    elif dec.kind == "cc-field-autocomplete-on":
        inferred = ("A payment-card field that does not set autocomplete=off is a "
                    "place to review whether the browser may autofill or cache "
                    "card data; this is not an established finding.")
    else:
        inferred = ("A sensitive field that does not disable autocomplete is a "
                    "place to review whether the browser may store or autofill "
                    "it; this is not an established finding.")
    detail = {
        "tag": fld.tag,
        "input_type": clip(fld.itype, 40),
        "field_name": clip(fld.name, 120),
        "field_id": clip(fld.id, 120),
        "category": category,
        "subtype": subtype,
        "detected_by": method,
        "autocomplete": "absent" if fld.autocomplete is None else clip(fld.autocomplete, 120),
        "document_url": doc_label,
        "content_type": clip(content_type, 120),
        "line": fld.line,
        "observed": observed,
        "inferred": [inferred],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_CONFIRM],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{dec.kind}",
        title=clip(_title(dec, category, subtype), 200),
        severity=dec.severity,
        confidence=dec.confidence,
        evidence=_evidence(fld),
        location=_location(doc_label, fld),
        detail=detail,
        references=dec.references,
    )


# ------------------------------------------------------------- input coercion

def _as_document(item: Any) -> CapturedDocument | None:
    """Coerce one input item to a CapturedDocument, or None when it is unusable."""
    if isinstance(item, CapturedDocument):
        return item
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedDocument(url=None, html=item, content_type=None)
    if isinstance(item, dict):
        return CapturedDocument(
            url=item.get("url"),
            html=item.get("html"),
            content_type=item.get("content_type"),
        )
    return None


def _is_html(content_type: Any) -> bool:
    if content_type is None:
        return True
    text = str(content_type).strip().lower()
    if not text:
        return True
    return "html" in text or "xml" in text or text.startswith("text/")


def _doc_label(url: str | None) -> str:
    if url is None:
        return "(no url)"
    text = str(url)[:MAX_HTML_CHARS].strip()
    return clip(text, 200) if text else "(no url)"


def analyze_autocomplete_review(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | bytes | dict | None",
) -> list[Signal]:
    """Review autocomplete / sensitive-field hygiene of captured HTML. Sends nothing.

    Accepts one :class:`CapturedDocument` (or raw markup / a mapping) or an
    iterable of them. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`, one per sensitive field whose autocomplete posture is worth
    a review. Evidence carries only a field's identifying attributes, never a
    captured value, and no payload is ever produced. Bad input never raises:
    unusable items are counted and reported with an ``input-truncated`` signal.
    """
    if documents is None:
        return []
    if isinstance(documents, (CapturedDocument, str, bytes, bytearray, dict)):
        items: Iterable[Any] = [documents]
    else:
        try:
            items = list(documents)
        except TypeError:
            items = [documents]

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped_docs = 0
    ignored = 0
    skipped_non_html = 0
    capped = False

    for index, item in enumerate(items):
        if index >= MAX_DOCUMENTS:
            dropped_docs += 1
            continue
        doc = _as_document(item)
        if doc is None:
            ignored += 1
            continue
        if not _is_html(doc.content_type):
            skipped_non_html += 1
            continue

        doc_label = _doc_label(doc.url)
        content_type = "" if doc.content_type is None else str(doc.content_type)
        fields, doc_capped = _collect(doc.html)
        if doc_capped:
            capped = True

        for fld in fields:
            classified = _classify(fld)
            if classified is None:
                continue
            category, subtype, method = classified
            dec = _decide(category, method, fld.autocomplete)
            if dec is None:
                continue
            key = (dec.kind, index, fld.tag, fld.name, fld.id, fld.line, category, subtype)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_signal(doc_label, content_type, fld, category,
                                         subtype, method, dec))
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break

    if dropped_docs or ignored or capped or skipped_non_html:
        reasons: list[str] = []
        if dropped_docs:
            reasons.append(
                f"{dropped_docs} document(s) beyond the first {MAX_DOCUMENTS} were ignored")
        if ignored:
            reasons.append(f"{ignored} input item(s) were not usable documents and were ignored")
        if skipped_non_html:
            reasons.append(f"{skipped_non_html} document(s) were skipped as a non-HTML content type")
        if capped:
            reasons.append(
                f"a per-document field cap ({MAX_FIELDS_PER_DOC}) or the signal cap "
                f"({MAX_SIGNALS}) was reached")
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.input-truncated",
            title="Autocomplete review is incomplete: input was bounded",
            severity="info",
            confidence=1.0,
            evidence="; ".join(reasons),
            location="input",
            detail={
                "dropped_documents": dropped_docs,
                "ignored_items": ignored,
                "skipped_non_html": skipped_non_html,
                "cap_reached": capped,
            }))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
