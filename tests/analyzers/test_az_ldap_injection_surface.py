"""LDAP-injection surface map: directory-named fields and metacharacter values.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs that read like a directory /
search field, or that already carry an LDAP filter metacharacter in the captured
data, WITHOUT contacting a directory, parsing a filter engine, inventing a filter
string or emitting a payload. They also check it stays quiet on clean input,
bounds hostile input, and never leaks a credential.

The metacharacter-carrying values used as fixtures below are stand-ins for data a
researcher ALREADY captured against an authorized target; they are inputs to the
detector, not attack strings to send anywhere.
"""
import ast
import json
import time

import pytest

from raven.analyzers import ldap_injection_surface
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.ldap_injection_surface import (
    ANALYZER,
    DIRECTORY_FIELDS,
    KINDS,
    MAX_FIELDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    CapturedRequest,
    analyze_ldap_injection_surface,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 12
TOKEN = "QUERYTOKEN" + "1234567890"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24

# Metacharacter shapes, assembled from pieces, as captured-data fixtures only.
STAR = "*"
PAREN_TOKEN = "a" + ")" + "(" + "b"          # a close-then-open parenthesis shape
WILD_CLOSE = "x" + STAR + ")"                # a wildcard beside a parenthesis
NUL_VALUE = "a" + "\x00" + "b"
BACKSLASH_VALUE = "a" + "\\" + "b"
PARENS_ONLY = "(" + "hi" + ")"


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


# --------------------------------------------------------- directory-named field

def test_username_query_param_is_directory_named():
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/login?username=admin")),
                  "directory-named-field")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.4)
    assert sig.detail["source"] == "query" and sig.detail["field"] == "username"
    assert sig.detail["directory_named"] is True
    assert "username" in sig.detail["directory_keywords"]
    assert sig.detail["ldap_markers"] == []


@pytest.mark.parametrize("name", ["user", "username", "uid", "cn", "dn", "ou",
                                  "sn", "mail", "givenname", "memberof", "group",
                                  "search", "filter", "q"])
def test_brief_core_directory_names_are_flagged(name):
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/s?{name}=value")),
                  "directory-named-field")
    assert name in sig.detail["directory_keywords"]


@pytest.mark.parametrize("name", ["givenName", "memberOf", "sAMAccountName",
                                  "user_id", "search-base", "objectClass"])
def test_camel_and_separated_directory_names_match(name):
    signals = analyze_ldap_injection_surface(req(f"{BASE}/s?{name}=value"))
    assert signals and signals[0].kind == "ldap_injection_surface.directory-named-field"


def test_directory_named_json_field_is_flagged():
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/dir", method="POST",
                  body={"cn": "John Doe"}, content_type="application/json")),
                  "directory-named-field")
    assert sig.detail["source"] == "json" and sig.detail["field"] == "cn"


def test_nested_directory_named_json_path():
    body = {"query": {"profile": {"mail": "person@example.com"}}}
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/dir", method="POST",
                  body=body, content_type="application/json")), "directory-named-field")
    assert sig.detail["field"] == "query.profile.mail"
    assert "mail" in sig.detail["directory_keywords"]


# --------------------------------------------------------- metacharacter value

def test_wildcard_value_in_directory_field_is_metacharacter_value():
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/s?uid=" + STAR)),
                  "ldap-metacharacter-value")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["directory_named"] is True
    assert "wildcard" in sig.detail["ldap_markers"]


def test_wildcard_value_in_plain_field_is_low_without_directory_bump():
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/x?comment=hi" + STAR)),
                  "ldap-metacharacter-value")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["directory_named"] is False


def test_filter_token_shape_is_medium():
    from urllib.parse import quote
    sig = by_kind(analyze_ldap_injection_surface(
        req(f"{BASE}/s?user=" + quote(PAREN_TOKEN, safe=""))), "ldap-metacharacter-value")
    assert sig.severity == "medium"
    assert sig.detail["directory_named"] is True
    assert sig.confidence == pytest.approx(0.7)
    assert "filter-token" in sig.detail["ldap_markers"]


def test_wildcard_beside_paren_is_a_filter_token():
    from urllib.parse import quote
    sig = by_kind(analyze_ldap_injection_surface(
        req(f"{BASE}/s?q=" + quote(WILD_CLOSE, safe=""))), "ldap-metacharacter-value")
    assert sig.severity == "medium" and "filter-token" in sig.detail["ldap_markers"]


def test_nul_byte_value_is_medium():
    from urllib.parse import quote
    sig = by_kind(analyze_ldap_injection_surface(
        req(f"{BASE}/x?note=" + quote(NUL_VALUE, safe=""))), "ldap-metacharacter-value")
    assert sig.severity == "medium" and "nul" in sig.detail["ldap_markers"]


def test_backslash_value_is_low_metacharacter():
    from urllib.parse import quote
    sig = by_kind(analyze_ldap_injection_surface(
        req(f"{BASE}/x?note=" + quote(BACKSLASH_VALUE, safe=""))),
        "ldap-metacharacter-value")
    assert sig.severity == "low" and "backslash" in sig.detail["ldap_markers"]


def test_parens_only_in_directory_field_is_metacharacter_value():
    from urllib.parse import quote
    sig = by_kind(analyze_ldap_injection_surface(
        req(f"{BASE}/s?cn=" + quote(PARENS_ONLY, safe=""))), "ldap-metacharacter-value")
    assert sig.severity == "low"
    assert "open-paren" in sig.detail["ldap_markers"]
    assert "close-paren" in sig.detail["ldap_markers"]


def test_parens_only_in_plain_field_makes_no_signal():
    from urllib.parse import quote
    # Balanced parentheses in a non-directory field are too common to flag.
    assert analyze_ldap_injection_surface(
        req(f"{BASE}/x?label=" + quote(PARENS_ONLY, safe=""))) == []


def test_metacharacter_value_in_json_field():
    from urllib.parse import quote  # noqa: F401  (imported for symmetry)
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/dir", method="POST",
                  body={"filter": PAREN_TOKEN}, content_type="application/json")),
                  "ldap-metacharacter-value")
    assert sig.detail["source"] == "json" and sig.detail["field"] == "filter"
    assert "filter-token" in sig.detail["ldap_markers"]


def test_slash_alone_never_triggers():
    # A slash is a DN component separator but appears in every URL; on its own it
    # is not a signal.
    assert analyze_ldap_injection_surface(req(f"{BASE}/x?path=a/b/c")) == []


def test_metacharacter_wins_over_directory_name():
    sig = analyze_ldap_injection_surface(req(f"{BASE}/s?uid=" + STAR))[0]
    assert sig.kind == "ldap_injection_surface.ldap-metacharacter-value"


# --------------------------------------------------------------- form bodies

def test_form_body_directory_field_is_read():
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/login", method="POST",
                  body="username=admin&password=secretpw",
                  content_type="application/x-www-form-urlencoded")),
                  "directory-named-field")
    assert sig.detail["source"] == "form" and sig.detail["field"] == "username"


def test_form_values_are_url_decoded_for_metacharacters():
    from urllib.parse import quote
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/login", method="POST",
                  body="uid=" + quote(STAR, safe=""),
                  content_type="application/x-www-form-urlencoded")),
                  "ldap-metacharacter-value")
    assert "wildcard" in sig.detail["ldap_markers"]


def test_multipart_body_is_not_parsed():
    assert analyze_ldap_injection_surface(req(f"{BASE}/u", method="POST",
            body="--x\r\nContent-Disposition: form-data; name=\"uid\"\r\n\r\n1",
            content_type="multipart/form-data; boundary=x")) == []


def test_sniffed_json_body_without_content_type():
    body = '{"username": "admin"}'
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/login", method="POST",
                  body=body)), "directory-named-field")
    assert sig.detail["field"] == "username"


def test_already_parsed_json_list_body():
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/dir", method="POST",
                  body=[{"cn": "a"}])), "directory-named-field")
    assert sig.detail["source"] == "json"


# --------------------------------------------------------- clean / no-op input

@pytest.mark.parametrize("url", [
    f"{BASE}/list?page=2&sort=asc&color=red",
    f"{BASE}/products/42?size=large&qty=3",
    f"{BASE}/report?year=2026&format=pdf",
])
def test_clean_requests_make_no_signal(url):
    assert analyze_ldap_injection_surface(req(url)) == []


def test_clean_json_body_makes_no_signal():
    assert analyze_ldap_injection_surface(req(f"{BASE}/u", method="POST",
            body={"title": "bob", "age": 30, "tags": ["a", "b"]},
            content_type="application/json")) == []


def test_directory_substring_does_not_false_match_inside_words():
    # "quantity" contains no whole-word directory name; "q" must not match it.
    assert analyze_ldap_injection_surface(req(f"{BASE}/x?quantity=5&discount=1")) == []


def test_request_without_url_or_body_is_empty():
    assert analyze_ldap_injection_surface(req()) == []
    assert analyze_ldap_injection_surface(req(url="")) == []


# ---------------------------------------------------------------- contract

def test_title_and_contract_are_neutral():
    sig = analyze_ldap_injection_surface(req(f"{BASE}/s?uid=" + STAR))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump([sig]).lower()


def test_every_signal_has_the_detail_convention():
    signals = analyze_ldap_injection_surface(_mixed())
    assert signals
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail and sig.detail[key]
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_references_point_at_ldap_guidance():
    sig = analyze_ldap_injection_surface(req(f"{BASE}/s?uid=" + STAR))[0]
    assert any("LDAP" in r or "rfc4515" in r for r in sig.references)


def test_next_steps_do_not_emit_a_filter_string_to_try():
    sig = by_kind(analyze_ldap_injection_surface(req(f"{BASE}/s?user=" + STAR)),
                  "ldap-metacharacter-value")
    joined = " ".join(sig.detail["next_steps"] + sig.detail["not_established"])
    for ch in ("(", ")", "*", "\\"):
        assert ch not in joined


def test_no_signal_output_claims_a_verdict():
    text = dump(analyze_ldap_injection_surface(_mixed())).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text


# ----------------------------------------------------------- credential safety

@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY])
def test_credential_shaped_values_are_redacted_in_evidence(value):
    # A directory field whose captured value is credential-shaped is still
    # flagged, but the value never appears in the output.
    signals = analyze_ldap_injection_surface(req(f"{BASE}/s?uid=" + value))
    assert signals and value not in dump(signals)


def test_long_opaque_token_value_is_masked():
    signals = analyze_ldap_injection_surface(req(f"{BASE}/s?uid=" + SECRET))
    assert signals and SECRET not in dump(signals)


def test_userinfo_in_value_is_masked():
    from urllib.parse import quote
    url = f"{BASE}/s?mail=" + quote(f"https://user:{SECRET}@host.example/", safe="")
    signals = analyze_ldap_injection_surface(req(url))
    assert signals and SECRET not in dump(signals)


def test_token_query_param_inside_value_is_redacted():
    from urllib.parse import quote
    url = f"{BASE}/s?search=" + quote(f"cb?access_token={TOKEN}", safe="")
    signals = analyze_ldap_injection_surface(req(url))
    assert signals and TOKEN not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    sig = analyze_ldap_injection_surface(req(f"{BASE}/s?uid=" + "a" * 500 + STAR))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence


# ------------------------------------------------------ ordering / determinism

def _mixed():
    from urllib.parse import quote
    return [
        req(f"{BASE}/s?user=" + quote(PAREN_TOKEN, safe="")),   # medium metachar
        req(f"{BASE}/login?username=admin"),                    # info directory
        req(f"{BASE}/x?comment=hi" + STAR),                     # low metachar
        req(f"{BASE}/dir", method="POST", body={"cn": "John"},
            content_type="application/json"),                   # info directory
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_ldap_injection_surface(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "ldap_injection_surface.ldap-metacharacter-value"
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_ldap_injection_surface(_mixed()))
    assert forward == dump(analyze_ldap_injection_surface(_mixed()))
    assert forward == dump(analyze_ldap_injection_surface(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    one = analyze_ldap_injection_surface([req(f"{BASE}/login?username=admin")])
    many = analyze_ldap_injection_surface([req(f"{BASE}/login?username=admin")] * 5)
    assert kinds(one) == kinds(many) == ["ldap_injection_surface.directory-named-field"]


def test_distinct_fields_on_the_same_endpoint_each_get_a_signal():
    signals = analyze_ldap_injection_surface([
        req(f"{BASE}/s?uid=admin"),
        req(f"{BASE}/s?cn=root"),
    ])
    assert len(signals) == 2
    assert set(kinds(signals)) == {"ldap_injection_surface.directory-named-field"}


def test_inputs_are_not_mutated():
    body = {"cn": "John", "nested": {"mail": "a@b.c"}}
    url = f"{BASE}/login?username=admin"
    snapshot = json.dumps(body, sort_keys=True)
    analyze_ldap_injection_surface(req(url, method="POST", body=body,
                                       content_type="application/json"))
    assert json.dumps(body, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/login?username=admin")
    assert kinds(analyze_ldap_injection_surface(one)) \
        == kinds(analyze_ldap_injection_surface([one])) \
        == kinds(analyze_ldap_injection_surface(iter((one,))))
    assert analyze_ldap_injection_surface(None) == []
    assert analyze_ldap_injection_surface([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42,
                                 [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_ldap_injection_surface(bad)


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x?uid=admin",
    "/relative/path?username=admin", "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_ldap_injection_surface(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query():
    sig = by_kind(analyze_ldap_injection_surface(req("/relative/path?username=admin")),
                  "directory-named-field")
    assert sig.detail["field"] == "username"


def test_malformed_json_body_does_not_crash():
    signals = analyze_ldap_injection_surface(req(f"{BASE}/w", method="POST",
              body='{"username": ', content_type="application/json"))
    assert isinstance(signals, list)
    json.loads(dump(signals))


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_ldap_injection_surface(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/s?field{i}=" + STAR) for i in range(MAX_SIGNALS + 50)]
    signals = analyze_ldap_injection_surface(many)
    assert len(signals) <= MAX_SIGNALS + 1  # +1 for the input-truncated signal
    assert "ldap_injection_surface.input-truncated" in kinds(signals)


def test_many_fields_in_one_body_are_bounded():
    body = {f"uid{i}": STAR for i in range(MAX_FIELDS + 200)}
    signals = analyze_ldap_injection_surface(req(f"{BASE}/w", method="POST", body=body,
                                                 content_type="application/json"))
    assert all(isinstance(s, Signal) for s in signals)
    produced = [s for s in signals if s.kind != "ldap_injection_surface.input-truncated"]
    assert len(produced) <= MAX_FIELDS


def test_deeply_nested_json_does_not_recurse_forever():
    node = {"cn": "x"}
    for _ in range(5000):
        node = {"a": node}
    signals = analyze_ldap_injection_surface(req(f"{BASE}/w", method="POST", body=node,
                                                 content_type="application/json"))
    assert isinstance(signals, list)


def test_huge_form_body_is_quick():
    body = "&".join(f"uid{i}=" + STAR for i in range(50_000))
    start = time.perf_counter()
    signals = analyze_ldap_injection_surface(req(f"{BASE}/w", method="POST", body=body,
                                                 content_type="application/x-www-form-urlencoded"))
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(signals) <= MAX_FIELDS + 1
    json.loads(dump(signals))


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "x\r\nInjected: 1", "a\x00b", "\u202eevil", "x" * 5000, "例え",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    from urllib.parse import quote
    signals = analyze_ldap_injection_surface(req(f"{BASE}/s?uid=" + quote(value, safe="")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_binary_body_is_handled():
    signals = analyze_ldap_injection_surface(req(f"{BASE}/w", method="POST",
              body=b"\x00\x01\x02 uid=" + STAR.encode(),
              content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in \
        (ldap_injection_surface.__doc__ or "")


def test_directory_field_set_is_lowercase():
    for name in DIRECTORY_FIELDS:
        assert name == name.lower() and name.isascii()


def test_module_is_offline_and_standard_library_only():
    with open(ldap_injection_surface.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "dataclasses", "typing",
                        "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "xml.etree", "xml.dom", "xml.sax"):
        assert forbidden not in source
    assert set(ldap_injection_surface.__all__) <= set(dir(ldap_injection_surface))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_ldap_injection_surface(_mixed())))
    produced.add("ldap_injection_surface.input-truncated")
    assert produced <= set(KINDS)
    assert len(set(KINDS)) == len(KINDS)


def test_runs_on_a_small_sample():
    sample = [
        req(f"{BASE}/login?username=admin"),
        req(f"{BASE}/s?uid=" + STAR),
    ]
    signals = analyze_ldap_injection_surface(sample)
    assert len(signals) == 2
    assert all(s.analyzer == ANALYZER for s in signals)
