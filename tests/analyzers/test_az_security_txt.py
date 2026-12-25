"""RFC 9116 security.txt review: field inventory, hygiene, redaction, caps.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer reports what the researcher captured (fields present, required fields
missing, an Expires date compared only against a supplied as_of, an insecure
Contact, signature presence) without inventing anything, that it stays quiet /
neutral on clean input, bounds hostile input, never reads the system clock, and
never leaks a credential-shaped value.
"""
import ast
import json
from datetime import datetime, timezone

import pytest

from raven.analyzers import security_txt
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.security_txt import (
    ANALYZER,
    KINDS,
    MAX_BODY_CHARS,
    MAX_DOCUMENTS,
    MAX_FIELD_VALUES,
    MAX_SIGNALS,
    CapturedResource,
    analyze_security_txt,
)

URL = "https://app.example.com/.well-known/security.txt"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 12
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24


def res(body=None, **kw):
    return CapturedResource(body=body, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings(key)
            yield from strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings(item)


GOOD = (
    "Contact: mailto:security@example.com\n"
    "Contact: https://example.com/report\n"
    "Expires: 2030-12-31T23:59:59Z\n"
    "Encryption: https://example.com/pgp-key.txt\n"
    "Policy: https://example.com/security-policy\n"
    "Acknowledgments: https://example.com/hall-of-fame\n"
    "Preferred-Languages: en, he, ar\n"
    "Canonical: https://app.example.com/.well-known/security.txt\n"
    "Hiring: https://example.com/jobs\n"
)


# ----------------------------------------------------------------- found

def test_found_summarises_fields_present():
    sig = by_kind(analyze_security_txt(res(GOOD, url=URL)), "found")
    assert sig.severity == "info" and sig.confidence == pytest.approx(1.0)
    labels = sig.detail["fields_present"]
    for label in ("Contact", "Expires", "Encryption", "Policy", "Acknowledgments",
                  "Preferred-Languages", "Canonical", "Hiring"):
        assert label in labels
    assert sig.detail["contact_count"] == 2 and sig.detail["expires_present"] is True


def test_found_location_is_the_captured_url():
    sig = by_kind(analyze_security_txt(res(GOOD, url=URL)), "found")
    assert "app.example.com" in sig.location


def test_clean_complete_file_raises_no_hygiene_warnings():
    k = kinds(analyze_security_txt(res(GOOD, as_of="2026-01-01")))
    for bad in ("missing-contact", "missing-expires", "expired", "insecure-contact"):
        assert f"{ANALYZER}.{bad}" not in k


# ----------------------------------------------------------------- contact

def test_missing_contact_is_reported():
    body = "Expires: 2030-01-01T00:00:00Z\nPolicy: https://example.com/p\n"
    sig = by_kind(analyze_security_txt(res(body, url=URL)), "missing-contact")
    assert sig.severity == "low"
    assert "required by rfc 9116" in sig.detail["note"].lower()


def test_insecure_http_contact_is_flagged():
    body = "Contact: http://example.com/report\nExpires: 2030-01-01T00:00:00Z\n"
    sig = by_kind(analyze_security_txt(res(body, url=URL)), "insecure-contact")
    assert sig.severity == "low"
    assert "http://example.com/report" in sig.evidence


@pytest.mark.parametrize("contact", [
    "mailto:security@example.com",
    "https://example.com/report",
    "tel:+1-201-555-0123",
])
def test_secure_contact_schemes_are_not_flagged(contact):
    body = f"Contact: {contact}\nExpires: 2030-01-01T00:00:00Z\n"
    assert f"{ANALYZER}.insecure-contact" not in kinds(analyze_security_txt(res(body)))


# ----------------------------------------------------------------- expires

def test_missing_expires_is_reported():
    body = "Contact: mailto:a@example.com\n"
    sig = by_kind(analyze_security_txt(res(body, url=URL)), "missing-expires")
    assert sig.severity == "low"


def test_expired_only_when_as_of_supplied_and_past():
    body = "Contact: mailto:a@example.com\nExpires: 2020-01-01T00:00:00Z\n"
    sig = by_kind(analyze_security_txt(res(body, url=URL, as_of="2026-12-25")), "expired")
    assert sig.severity == "low"
    assert sig.detail["as_of"].startswith("2026-12-25")
    assert sig.detail["days_before_as_of"] > 0


@pytest.mark.parametrize("as_of", [
    datetime(2026, 12, 25, tzinfo=timezone.utc),
    datetime(2026, 12, 25),          # naive -> treated as UTC
    "2026-12-25T00:00:00Z",
    1766620800,                      # POSIX seconds, 2025-12-25 (well before 2030)
])
def test_as_of_accepts_datetime_string_and_timestamp(as_of):
    # Expires in 2030 is NOT before any of these as_of dates -> no "expired".
    body = "Contact: mailto:a@example.com\nExpires: 2030-01-01T00:00:00Z\n"
    k = kinds(analyze_security_txt(res(body, as_of=as_of)))
    assert f"{ANALYZER}.expired" not in k
    assert f"{ANALYZER}.expires-unverified" not in k  # we could compare, date is fine


def test_future_expires_with_as_of_is_not_expired():
    body = "Contact: mailto:a@example.com\nExpires: 2030-01-01T00:00:00Z\n"
    k = kinds(analyze_security_txt(res(body, as_of="2026-01-01")))
    assert f"{ANALYZER}.expired" not in k


def test_expires_without_as_of_is_only_reported_never_judged():
    body = "Contact: mailto:a@example.com\nExpires: 2020-01-01T00:00:00Z\n"
    sig = by_kind(analyze_security_txt(res(body, url=URL)), "expires-unverified")
    assert sig.severity == "info"
    assert "2020-01-01" in sig.evidence
    assert f"{ANALYZER}.expired" not in kinds(analyze_security_txt(res(body)))


def test_unparseable_expires_is_reported_unverified_even_with_as_of():
    body = "Contact: mailto:a@example.com\nExpires: whenever\n"
    sig = by_kind(analyze_security_txt(res(body, as_of="2026-01-01")), "expires-unverified")
    assert "date-time" in sig.detail["reason"]
    assert f"{ANALYZER}.expired" not in kinds(analyze_security_txt(res(body, as_of="2026-01-01")))


@pytest.mark.parametrize("junk_as_of", ["not-a-date", True, object(), [1, 2]])
def test_junk_as_of_never_judges_and_never_crashes(junk_as_of):
    body = "Contact: mailto:a@example.com\nExpires: 2020-01-01T00:00:00Z\n"
    signals = analyze_security_txt(res(body, as_of=junk_as_of))
    assert f"{ANALYZER}.expired" not in kinds(signals)
    assert f"{ANALYZER}.expires-unverified" in kinds(signals)


# ----------------------------------------------------------------- signature

def test_unsigned_file_is_noted():
    sig = by_kind(analyze_security_txt(res(GOOD)), "not-signed")
    assert sig.severity == "info"


def test_pgp_signed_file_is_detected_and_fields_still_parsed():
    body = (
        "-----BEGIN PGP " + "SIGNED MESSAGE-----\n"
        "Hash: SHA256\n"
        "\n"
        "Contact: mailto:security@example.com\n"
        "Expires: 2030-01-01T00:00:00Z\n"
        "-----BEGIN PGP " + "SIGNATURE-----\n"
        "abc\n"
        "-----END PGP " + "SIGNATURE-----\n"
    )
    signals = analyze_security_txt(res(body, url=URL))
    assert by_kind(signals, "signed").detail["note"]
    assert by_kind(signals, "found").detail["contact_count"] == 1
    assert f"{ANALYZER}.not-signed" not in kinds(signals)


def test_dash_escaped_lines_in_signed_body_are_unescaped():
    body = (
        "-----BEGIN PGP " + "SIGNED MESSAGE-----\n\n"
        "- Contact: mailto:security@example.com\n"
        "Expires: 2030-01-01T00:00:00Z\n"
    )
    assert by_kind(analyze_security_txt(res(body)), "found").detail["contact_count"] == 1


# ----------------------------------------------------------------- not a security.txt

def test_html_soft_404_is_reported_as_not_text():
    sig = by_kind(analyze_security_txt(res("<!doctype html><html><body>Not found</body></html>",
                                           url=URL)), "not-text")
    assert sig.detail["looks_like_html"] is True
    # It is not treated as a security.txt, so no missing-field noise.
    for bad in ("missing-contact", "missing-expires", "found"):
        assert f"{ANALYZER}.{bad}" not in kinds(analyze_security_txt(res("<html></html>")))


def test_empty_body_is_not_text():
    assert kinds(analyze_security_txt(res(""))) == [f"{ANALYZER}.not-text"]
    assert kinds(analyze_security_txt(res("   \n\n"))) == [f"{ANALYZER}.not-text"]


def test_garbage_lines_are_counted_malformed():
    body = "Contact: mailto:a@example.com\nExpires: 2030-01-01T00:00:00Z\nthis is not a field\n"
    sig = by_kind(analyze_security_txt(res(body)), "malformed-lines")
    assert sig.detail["count"] == 1


# ----------------------------------------------------------------- parsing details

def test_field_names_are_case_insensitive_and_comments_skipped():
    body = "# a comment\nCONTACT: mailto:a@example.com\nexpires: 2030-01-01T00:00:00Z\n"
    sig = by_kind(analyze_security_txt(res(body)), "found")
    assert sig.detail["contact_count"] == 1 and sig.detail["expires_present"]


def test_preferred_languages_split_and_unknown_fields_are_extra():
    body = ("Contact: mailto:a@example.com\nExpires: 2030-01-01T00:00:00Z\n"
            "Preferred-Languages: en, he\nX-Custom: whatever\n")
    sig = by_kind(analyze_security_txt(res(body)), "found")
    assert "Preferred-Languages" in sig.detail["fields_present"]
    assert any("x-custom" in e for e in sig.detail["extra_fields"])


# ----------------------------------------------------------------- redaction

def test_userinfo_in_a_contact_url_is_redacted():
    body = f"Contact: https://user:{SECRET}@example.com/report\nExpires: 2030-01-01T00:00:00Z\n"
    signals = analyze_security_txt(res(body, url=URL))
    assert SECRET not in dump(signals)


@pytest.mark.parametrize("token", [FAKE_JWT, FAKE_KEY])
def test_token_shaped_field_values_are_redacted(token):
    body = f"Contact: mailto:a@example.com\nExpires: 2030-01-01T00:00:00Z\nEncryption: {token}\n"
    signals = analyze_security_txt(res(body, url=URL))
    assert token not in dump(signals)


def test_secret_in_captured_url_never_reaches_location():
    url = f"https://admin:{SECRET}@app.example.com/.well-known/security.txt"
    signals = analyze_security_txt(res(GOOD, url=url))
    assert SECRET not in dump(signals)
    assert all("admin:" + SECRET not in s.location for s in signals)


def test_evidence_is_clipped_and_single_line():
    body = "Contact: mailto:" + "a" * 5000 + "@example.com\nExpires: 2030-01-01T00:00:00Z\n"
    signals = analyze_security_txt(res(body))
    for sig in signals:
        assert len(sig.evidence) <= 200 and "\n" not in sig.evidence


# ----------------------------------------------------------------- input handling

def test_accepts_single_resource_body_string_mapping_and_iterable():
    one = res(GOOD, url=URL)
    assert kinds(analyze_security_txt(one)) == kinds(analyze_security_txt([one]))
    # A bare body string is coerced.
    assert f"{ANALYZER}.found" in kinds(analyze_security_txt(GOOD))
    # A mapping is coerced.
    assert f"{ANALYZER}.found" in kinds(analyze_security_txt(
        {"url": URL, "body": GOOD, "as_of": "2026-01-01"}))
    # An iterator works.
    assert kinds(analyze_security_txt(iter((one,)))) == kinds(analyze_security_txt([one]))


def test_none_and_empty_list_give_no_signals():
    assert analyze_security_txt(None) == []
    assert analyze_security_txt([]) == []


def test_bytes_body_is_decoded():
    sig = by_kind(analyze_security_txt(res(GOOD.encode("utf-8"), url=URL)), "found")
    assert sig.detail["contact_count"] == 2


@pytest.mark.parametrize("junk", [42, object(), None, [1, 2, 3]])
def test_unreadable_items_are_counted_ignored(junk):
    signals = analyze_security_txt([res(GOOD), junk])
    assert f"{ANALYZER}.found" in kinds(signals)
    if junk is not None:
        sig = by_kind(signals, "input-ignored")
        assert sig.detail["ignored_items"] >= 1


def test_bad_top_level_input_never_raises():
    for bad in (42, object(), 3.14):
        out = analyze_security_txt(bad)
        assert isinstance(out, list)
        json.loads(dump(out))


# ----------------------------------------------------------------- determinism

def _mixed():
    return [
        res("Contact: mailto:a@example.com\nExpires: 2020-01-01T00:00:00Z\n",
            url="https://a.example/.well-known/security.txt", as_of="2026-01-01"),
        res("Expires: 2030-01-01T00:00:00Z\n", url="https://b.example/.well-known/security.txt"),
        res(GOOD, url="https://c.example/.well-known/security.txt"),
        res("<html></html>", url="https://d.example/.well-known/security.txt"),
    ]


def test_output_is_sorted_by_review_priority():
    signals = analyze_security_txt(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_security_txt(_mixed()))
    assert forward == dump(analyze_security_txt(_mixed()))
    assert forward == dump(analyze_security_txt(list(reversed(_mixed()))))


def test_identical_documents_are_deduplicated():
    one = analyze_security_txt([res(GOOD, url=URL)])
    many = analyze_security_txt([res(GOOD, url=URL)] * 4)
    assert kinds(one) == kinds(many)


# ----------------------------------------------------------------- caps

def test_document_cap_is_reported():
    docs = [res(GOOD, url=f"https://h{i}.example/.well-known/security.txt")
            for i in range(MAX_DOCUMENTS + 5)]
    sig = by_kind(analyze_security_txt(docs), "input-truncated")
    assert sig.detail["dropped_documents"] == 5


def test_oversized_body_does_not_blow_up():
    body = "Contact: mailto:a@example.com\nExpires: 2030-01-01T00:00:00Z\n" + "# pad\n" * 200_000
    signals = analyze_security_txt(res(body[: MAX_BODY_CHARS * 3], url=URL))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)


def test_field_value_cap_bounds_the_record():
    body = "Expires: 2030-01-01T00:00:00Z\n" + "".join(
        f"Contact: mailto:a{i}@example.com\n" for i in range(MAX_FIELD_VALUES + 50))
    sig = by_kind(analyze_security_txt(res(body)), "found")
    assert sig.detail["contact_count"] <= MAX_FIELD_VALUES


# ----------------------------------------------------------------- hostile content

@pytest.mark.parametrize("body", [
    "Contact: mailto:a@example.com\x00\nExpires: 2030-01-01T00:00:00Z",
    "Contact:\r\nExpires:\r\n",
    "\u202eContact: mailto:a@example.com",
    "Contact: " + "x" * 9000,
    "Expires: 2030-13-45T99:99:99Z\nContact: mailto:a@example.com\n",
])
def test_hostile_bodies_never_crash_and_stay_printable(body):
    signals = analyze_security_txt(res(body, url=URL, as_of="2026-01-01"))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ----------------------------------------------------------------- neutral wording

def test_no_output_claims_a_verdict():
    text = dump(analyze_security_txt(_mixed())).lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed vuln"):
        assert word not in text


def test_titles_are_neutral():
    for sig in analyze_security_txt(_mixed()):
        low = sig.title.lower()
        assert "vulnerable" not in low and "exploitable" not in low


# ----------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (security_txt.__doc__ or "")


def test_analyze_returns_the_expected_kind():
    assert analyze_security_txt(res(GOOD))  # happy path is non-empty
    assert analyze_security_txt([]) == []   # clean (empty) input -> no signals


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_security_txt(_mixed())))
    produced |= set(kinds(analyze_security_txt(
        "Contact: http://x/e\nExpires: 2020-01-01T00:00:00Z\nbad line\n")))
    produced |= set(kinds(analyze_security_txt([res(GOOD)] + [42])))
    produced.add(f"{ANALYZER}.input-truncated")
    assert produced <= set(KINDS)


def test_module_is_offline_and_standard_library_only():
    with open(security_txt.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "dataclasses", "datetime", "typing",
                        "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "json", "urllib"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.", "urlopen"):
        assert forbidden not in source


def test_signals_carry_rfc_reference():
    for sig in analyze_security_txt(res(GOOD)):
        assert any("rfc9116" in ref for ref in sig.references)
