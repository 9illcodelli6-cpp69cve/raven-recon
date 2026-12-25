"""Unicode-spoofing / normalization surface: mixed-script, confusables, punycode,
NFKC collisions and invisible/combining characters over captured identifiers.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured tokens (hostnames, usernames,
e-mails, path segments, field values) without inventing a spoofed string, that
it stays quiet on clean ASCII input, bounds hostile input, renders invisible
characters as U+XXXX (never raw) and never leaks a credential.
"""
import ast
import json
import time

import pytest

from raven.analyzers import unicode_normalization
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.unicode_normalization import (
    ANALYZER,
    KINDS,
    MAX_FIELDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    MAX_TOKEN_CHARS,
    CapturedRequest,
    analyze_unicode_normalization,
)

BASE = "https://app.example.com"
# Characters assembled by code point so this source embeds no ambiguous literal.
CYR_A = chr(0x0430)   # Cyrillic a, confusable with ASCII "a"
CYR_E = chr(0x0435)   # Cyrillic e
CYR_O = chr(0x043E)   # Cyrillic o
CYR_P = chr(0x0440)   # Cyrillic p
CYR_C = chr(0x0441)   # Cyrillic c
ZWSP = chr(0x200B)    # zero-width space
RLO = chr(0x202E)     # right-to-left override (bidi control)
COMB_ACUTE = chr(0x0301)  # combining acute accent
FULLWIDTH_ADMIN = "".join(chr(cp) for cp in (0xFF21, 0xFF24, 0xFF2D, 0xFF29, 0xFF2E))  # ＡＤＭＩＮ
SHARP_S = chr(0x00DF)  # ß, special casefold -> "ss"

# Fake secrets assembled from pieces so no credential-shaped literal exists here.
FAKE_KEY = "sk_" + "live_" + "a" * 24
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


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


def _mixed():
    return [
        req("https://ex" + CYR_A + "mple.com/login"),          # mixed + confusable host
        req(f"{BASE}/u?name=" + CYR_A + CYR_E + CYR_O),         # confusable, single script
        req("https://xn--80ak6aa92e.com/"),                    # punycode host
        req(f"{BASE}/x?tier=" + FULLWIDTH_ADMIN),              # NFKC collision
        req(f"{BASE}/p?v=ad" + ZWSP + "min"),                  # invisible
        req(f"{BASE}/clean?page=2"),                            # clean
    ]


# --------------------------------------------------------------- mixed-script

def test_latin_cyrillic_host_is_mixed_script():
    sig = by_kind(analyze_unicode_normalization(req("https://ex" + CYR_A + "mple.com/login")),
                  "mixed-script")
    assert sig.severity == "medium"
    assert sig.detail["scripts"] == ["cyrillic", "latin"]
    assert sig.detail["source"] == "url-host"


def test_single_script_confusable_is_not_mixed_script():
    signals = analyze_unicode_normalization(req(f"{BASE}/u?name=" + CYR_A + CYR_E + CYR_O))
    assert "unicode_normalization.mixed-script" not in kinds(signals)
    assert "unicode_normalization.confusable-homoglyph" in kinds(signals)


# ----------------------------------------------------------- confusable chars

def test_confusable_reports_codepoint_and_ascii_lookalike():
    sig = by_kind(analyze_unicode_normalization(req(f"{BASE}/u?name=" + CYR_A + CYR_E + CYR_O)),
                  "confusable-homoglyph")
    mapping = sig.detail["confusable_with"]
    assert mapping["U+0430"] == "a" and mapping["U+0435"] == "e" and mapping["U+043E"] == "o"


# --------------------------------------------------------------- idn-punycode

def test_punycode_host_flagged():
    sig = by_kind(analyze_unicode_normalization(req("https://xn--80ak6aa92e.com/")),
                  "idn-punycode")
    assert sig.detail["punycode_labels"] == ["xn--80ak6aa92e"]
    assert sig.severity == "low"


def test_pure_ascii_non_punycode_host_is_quiet():
    assert analyze_unicode_normalization(req("https://example.com/path?a=1")) == []


# ---------------------------------------------------- normalization-collision

def test_fullwidth_value_is_a_normalization_collision():
    sig = by_kind(analyze_unicode_normalization(req(f"{BASE}/x?tier=" + FULLWIDTH_ADMIN)),
                  "normalization-collision")
    assert sig.detail["normalized"] == "ADMIN"


def test_special_casefold_is_a_collision():
    sig = by_kind(analyze_unicode_normalization(req(f"{BASE}/u?name=stra" + SHARP_S + "e")),
                  "normalization-collision")
    assert "ss" in sig.detail["normalized"]


# ---------------------------------------------------- combining / invisible

def test_zero_width_character_reported_as_codepoint_not_raw():
    sig = by_kind(analyze_unicode_normalization(req(f"{BASE}/p?v=ad" + ZWSP + "min")),
                  "combining-or-invisible")
    assert "U+200B" in sig.detail["code_points"]
    assert ZWSP not in sig.evidence and "<U+200B>" in sig.evidence


def test_bidi_control_reported():
    sig = by_kind(analyze_unicode_normalization(req(f"{BASE}/p?v=file" + RLO + "gpj.exe")),
                  "combining-or-invisible")
    assert "U+202E" in sig.detail["code_points"]


def test_combining_mark_reported():
    sig = by_kind(analyze_unicode_normalization(req(f"{BASE}/u?name=admin" + COMB_ACUTE)),
                  "combining-or-invisible")
    assert "U+0301" in sig.detail["code_points"]


# ----------------------------------------------------------- source coverage

def test_json_body_value_is_scanned():
    body = {"username": "jo" + CYR_P + "n"}
    sig = by_kind(analyze_unicode_normalization(
        req(f"{BASE}/api", method="POST", body=body, content_type="application/json")),
        "mixed-script")
    assert sig.detail["source"] == "json"


def test_form_body_value_is_scanned():
    sig = by_kind(analyze_unicode_normalization(
        req(f"{BASE}/api", method="POST", body="email=jo" + CYR_P + "n@x.com",
            content_type="application/x-www-form-urlencoded")),
        "mixed-script")
    assert sig.detail["source"] == "form"


def test_path_segment_is_scanned():
    sig = by_kind(analyze_unicode_normalization(req(f"{BASE}/users/jo" + CYR_P + "n/edit")),
                  "mixed-script")
    assert sig.detail["source"] == "path"


def test_referer_header_host_is_scanned():
    sig = by_kind(analyze_unicode_normalization(
        req(f"{BASE}/x", headers={"Referer": "https://ex" + CYR_A + "mple.com/"})),
        "confusable-homoglyph")
    assert sig.detail["source"] == "header"


def test_non_ascii_field_name_is_scanned():
    sig = by_kind(analyze_unicode_normalization(req(f"{BASE}/x?" + CYR_O + "rder=1")),
                  "confusable-homoglyph")
    assert sig.detail["source"].endswith("-name")


# ----------------------------------------------------------- clean / neutral

def test_clean_ascii_input_is_silent():
    assert analyze_unicode_normalization(req(f"{BASE}/search?q=hello+world&page=3")) == []
    assert analyze_unicode_normalization(
        req(f"{BASE}/api", method="POST", body={"name": "Alice", "role": "admin"},
            content_type="application/json")) == []


def test_titles_and_contract_are_neutral():
    for sig in analyze_unicode_normalization(_mixed()):
        assert sig.analyzer == ANALYZER and sig.kind in KINDS
        if sig.kind != f"{ANALYZER}.input-truncated":
            assert "review candidate" in sig.title.lower()
    text = dump(analyze_unicode_normalization(_mixed())).lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed", "malicious"):
        assert word not in text


def test_detail_carries_explanation_keys():
    for sig in analyze_unicode_normalization(_mixed()):
        if sig.kind == f"{ANALYZER}.input-truncated":
            continue
        for key in ("observed", "inferred", "not_established", "next_steps", "token"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_emit_no_crafted_spoof_string():
    for sig in analyze_unicode_normalization(_mixed()):
        joined = " ".join(sig.detail.get("next_steps", []))
        assert "http://" not in joined and "https://" not in joined


def test_references_present():
    sig = analyze_unicode_normalization(req("https://ex" + CYR_A + "mple.com/"))[0]
    assert any("unicode.org" in r for r in sig.references)


# -------------------------------------------------------- types / junk input

@pytest.mark.parametrize("bad", [42, object(), 3.14, True])
def test_non_request_scalars_are_ignored_not_raised(bad):
    signals = analyze_unicode_normalization(bad)
    assert isinstance(signals, list)
    if signals:
        assert signals[0].kind == f"{ANALYZER}.input-truncated"
        assert signals[0].detail["ignored_items"] >= 1


def test_dict_is_coerced_to_a_request():
    signals = analyze_unicode_normalization({"url": "https://ex" + CYR_A + "mple.com/"})
    assert "unicode_normalization.mixed-script" in kinds(signals)


def test_bare_string_url_is_coerced():
    signals = analyze_unicode_normalization("https://xn--80ak6aa92e.com/")
    assert "unicode_normalization.idn-punycode" in kinds(signals)


def test_list_with_junk_items_reports_ignored():
    signals = analyze_unicode_normalization([req("https://ex" + CYR_A + "mple.com/"), 42, None])
    assert "unicode_normalization.mixed-script" in kinds(signals)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["ignored_items"] >= 1


def test_none_and_empty_are_empty():
    assert analyze_unicode_normalization(None) == []
    assert analyze_unicode_normalization([]) == []
    assert analyze_unicode_normalization(req()) == []
    assert analyze_unicode_normalization(req(url="")) == []


def test_single_request_and_list_agree():
    one = analyze_unicode_normalization(req("https://ex" + CYR_A + "mple.com/"))
    many = analyze_unicode_normalization([req("https://ex" + CYR_A + "mple.com/")])
    assert dump(one) == dump(many)


# ------------------------------------------------------------- determinism

def test_order_independent_and_deterministic():
    data = _mixed()
    a = analyze_unicode_normalization(list(data))
    b = analyze_unicode_normalization(list(reversed(data)))
    assert dump(a) == dump(b)
    assert dump(a) == dump(sort_signals(list(a)))


def test_duplicate_tokens_dedupe():
    one = analyze_unicode_normalization(req("https://ex" + CYR_A + "mple.com/"))
    twice = analyze_unicode_normalization([req("https://ex" + CYR_A + "mple.com/")] * 5)
    assert dump(one) == dump(twice)


# --------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    trunc = by_kind(analyze_unicode_normalization(many), "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req("https://ex" + CYR_A + f"mple{i}.io/") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_unicode_normalization(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "unicode_normalization.input-truncated" in kinds(signals)


def test_token_count_cap_per_request_is_reported():
    body = {f"f{i}": CYR_A + CYR_E for i in range(MAX_FIELDS + 20)}
    signals = analyze_unicode_normalization(
        req(f"{BASE}/api", method="POST", body=body, content_type="application/json"))
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["token_caps_hit"] >= 1


def test_huge_ascii_body_is_quick_and_quiet():
    body = "&".join(f"p{i}=value{i}" for i in range(50_000))
    signals = analyze_unicode_normalization(
        req(f"{BASE}/x", method="POST", body=body,
            content_type="application/x-www-form-urlencoded"))
    assert all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = CYR_A * MAX_TOKEN_CHARS * 2
    hostile = req("https://app.example.com/" + "p" * 500_000 + "?url=" + blob,
                  headers=[(f"x-{i}", "v") for i in range(5_000)],
                  body="x=" + "<" * 500_000, content_type="application/x-www-form-urlencoded")
    start = time.perf_counter()
    signals = analyze_unicode_normalization(
        [hostile] + [req(f"{BASE}/q?u=pub{i}") for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    CYR_A + "\x00b", ZWSP + RLO + CYR_A, "http://[::1", CYR_A * 5000,
    "\u0661\u0662", chr(0xFEFF) + "admin", "example" + chr(0x3002) + "com",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    from urllib.parse import quote
    signals = analyze_unicode_normalization(req(f"{BASE}/x?v=" + quote(value, safe="")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_no_invisible_character_ever_appears_raw_in_output():
    signals = analyze_unicode_normalization([
        req(f"{BASE}/p?v=ad" + ZWSP + "min" + RLO),
        req(f"{BASE}/u?n=admin" + COMB_ACUTE + chr(0xFEFF)),
    ])
    for sig in signals:
        for text in strings(sig.to_dict()):
            for cp in (0x200B, 0x202E, 0x0301, 0xFEFF):
                assert chr(cp) not in text


# -------------------------------------------------------------- redaction

def test_credential_shaped_value_is_never_emitted():
    signals = analyze_unicode_normalization(req(f"{BASE}/cb?token=" + FAKE_KEY + CYR_A))
    assert FAKE_KEY not in dump(signals)


def test_sensitive_named_field_is_skipped():
    signals = analyze_unicode_normalization(req(f"{BASE}/login?password=p" + CYR_A + "ss"))
    assert signals == [] or all(
        s.detail.get("field") != "password" for s in signals if s.kind in KINDS)


def test_jwt_shaped_value_is_skipped():
    signals = analyze_unicode_normalization(
        req(f"{BASE}/api", body={"session": FAKE_JWT + CYR_A},
            content_type="application/json"))
    assert FAKE_JWT not in dump(signals)


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (unicode_normalization.__doc__ or "")


def test_module_is_offline_and_standard_library_only():
    with open(unicode_normalization.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "unicodedata", "dataclasses",
                        "typing", "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.", "urlopen"):
        assert forbidden not in source
    assert set(unicode_normalization.__all__) <= set(dir(unicode_normalization))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_unicode_normalization(_mixed())))
    produced.add("unicode_normalization.input-truncated")
    assert produced <= set(KINDS)
    assert "unicode_normalization.mixed-script" in produced


def test_to_dict_is_json_serializable_and_bounded():
    for sig in analyze_unicode_normalization(_mixed()):
        assert len(sig.location) <= 300
        assert len(sig.evidence) <= 300
    json.loads(dump(analyze_unicode_normalization(_mixed())))
