"""CSRF-defence review: state-changing requests lacking a visible anti-CSRF token.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured state-changing requests (no visible
token, read in the light of SameSite and ambient cookies) without forging a
token or a cross-site form, stays quiet when a token is present or the request
is safe, bounds hostile input, and never leaks a secret.
"""
import ast
import json
import time

import pytest

from raven.analyzers import csrf_review
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.csrf_review import (
    ANALYZER,
    CSRF_TOKEN_NAMES,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    STATE_CHANGING_METHODS,
    CapturedRequest,
    analyze_csrf_review,
)

BASE = "https://app.example.com"
NO_TOKEN = "csrf_review.no-anti-csrf-token"

# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 12
TOKEN = "AntiCsrf" + "TokenValue" + "1234567890"
COOKIE = "SameS3cret" + "CookieValue" + "0" * 10


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


def one(signals):
    assert len(signals) == 1, kinds(signals)
    return signals[0]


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


def sc(samesite=None, name="sessionid"):
    """Build a Set-Cookie value for a session cookie, with or without SameSite."""
    base = f"{name}={SECRET}; Path=/; HttpOnly; Secure"
    return base + (f"; SameSite={samesite}" if samesite else "")


# ----------------------------------------------------------- state-changing

@pytest.mark.parametrize("method", sorted(STATE_CHANGING_METHODS))
def test_unsafe_methods_without_a_token_are_flagged(method):
    sig = one(analyze_csrf_review(req(f"{BASE}/account", method=method,
              headers={"Cookie": "sessionid=" + SECRET})))
    assert sig.kind == NO_TOKEN
    assert sig.detail["method"] == method
    assert sig.detail["state_change"] == "method"


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "TRACE", "CONNECT"])
def test_safe_methods_on_a_plain_path_make_no_signal(method):
    assert analyze_csrf_review(req(f"{BASE}/users/5", method=method,
            headers={"Cookie": "sessionid=" + SECRET})) == []


@pytest.mark.parametrize("path, verb", [
    ("/account/delete", "delete"),
    ("/account/deleteUser", "delete"),
    ("/users/5/remove", "remove"),
    ("/session/logout", "logout"),
    ("/billing/transfer", "transfer"),
    ("/post/42/publish", "publish"),
    ("/flag_enable", "enable"),
    ("/api/subscription/cancel", "cancel"),
])
def test_get_to_an_action_verb_path_is_state_changing(path, verb):
    sig = one(analyze_csrf_review(req(f"{BASE}{path}?id=5", method="GET",
              headers={"Cookie": "sessionid=" + SECRET}, set_cookie=sc("Lax"))))
    assert sig.kind == NO_TOKEN
    assert sig.detail["state_change"] == "get-action-verb-path"
    assert sig.detail["action_verb"] == verb


@pytest.mark.parametrize("path", ["/users/5/edit", "/posts/new", "/account/settings",
                                  "/dashboard", "/search", "/items/list"])
def test_get_to_a_display_or_fetch_path_is_not_state_changing(path):
    assert analyze_csrf_review(req(f"{BASE}{path}", method="GET",
            headers={"Cookie": "sessionid=" + SECRET})) == []


def test_method_case_is_normalised():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="post",
              headers={"Cookie": "sid=" + SECRET})))
    assert sig.detail["method"] == "POST"


def test_request_without_url_still_reads_the_method():
    sig = one(analyze_csrf_review(req(method="DELETE", headers={"Cookie": "sid=" + SECRET})))
    assert sig.detail["target"] == "(no url)" and sig.detail["method"] == "DELETE"


# ------------------------------------------------------------- token present

def test_token_in_form_body_is_a_visible_defence():
    assert analyze_csrf_review(req(f"{BASE}/x", method="POST",
            headers={"Cookie": "sid=" + SECRET},
            body="_token=" + TOKEN + "&email=a@b.com",
            content_type="application/x-www-form-urlencoded")) == []


def test_token_in_query_is_a_visible_defence():
    assert analyze_csrf_review(req(f"{BASE}/x?csrf=" + TOKEN, method="POST",
            headers={"Cookie": "sid=" + SECRET})) == []


def test_token_in_header_is_a_visible_defence():
    assert analyze_csrf_review(req(f"{BASE}/x", method="POST", headers={
            "Cookie": "sid=" + SECRET, "X-CSRF-Token": TOKEN})) == []


def test_token_in_json_body_is_a_visible_defence():
    body = {"email": "a@b.com", "meta": {"authenticity_token": TOKEN}}
    assert analyze_csrf_review(req(f"{BASE}/x", method="POST", body=body,
            content_type="application/json",
            headers={"Cookie": "sid=" + SECRET})) == []


def test_token_in_multipart_body_is_detected_by_name():
    body = ('--b\r\nContent-Disposition: form-data; name="_token"\r\n\r\n' + TOKEN
            + '\r\n--b\r\nContent-Disposition: form-data; name="file"; filename="a.txt"'
            "\r\n\r\nhi\r\n--b--\r\n")
    assert analyze_csrf_review(req(f"{BASE}/u", method="POST", body=body,
            content_type="multipart/form-data; boundary=b",
            headers={"Cookie": "sid=" + SECRET})) == []


@pytest.mark.parametrize("name", [
    "csrf", "xsrf", "_token", "authenticity_token", "csrf_token", "csrfmiddlewaretoken",
    "X-XSRF-TOKEN", "__RequestVerificationToken", "requestVerificationToken",
    "anti-csrf-token", "antiForgeryToken",
])
def test_anti_csrf_token_names_are_recognised(name):
    assert analyze_csrf_review(req(f"{BASE}/x?" + name + "=" + TOKEN, method="POST",
            headers={"Cookie": "sid=" + SECRET})) == []


@pytest.mark.parametrize("name", ["token", "access_token", "id_token", "refresh_token",
                                  "api_key", "state", "nonce"])
def test_non_csrf_token_names_are_not_mistaken_for_a_defence(name):
    # A bare "token" / "access_token" is not an anti-CSRF token, so the request
    # still counts as lacking a visible CSRF defence.
    sig = one(analyze_csrf_review(req(f"{BASE}/x?" + name + "=" + TOKEN, method="POST",
              headers={"Cookie": "sid=" + SECRET})))
    assert sig.kind == NO_TOKEN


# ------------------------------------------------------------- SameSite posture

def test_samesite_none_with_cookies_is_high():
    sig = one(analyze_csrf_review(req(f"{BASE}/pay", method="POST",
              headers={"Cookie": "sessionid=" + SECRET}, set_cookie=sc("None"))))
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["samesite"] == "none"


def test_samesite_strict_is_low():
    sig = one(analyze_csrf_review(req(f"{BASE}/pay", method="POST",
              headers={"Cookie": "sessionid=" + SECRET}, set_cookie=sc("Strict"))))
    assert sig.severity == "low"
    assert any("not sent cross-site at all" in l for l in sig.detail["inferred"])


def test_samesite_lax_on_unsafe_method_is_low():
    sig = one(analyze_csrf_review(req(f"{BASE}/pay", method="POST",
              headers={"Cookie": "sessionid=" + SECRET}, set_cookie=sc("Lax"))))
    assert sig.severity == "low"
    assert any("not sent on a cross-site POST" in l for l in sig.detail["inferred"])


def test_samesite_lax_on_get_action_is_medium():
    sig = one(analyze_csrf_review(req(f"{BASE}/account/delete?id=1", method="GET",
              headers={"Cookie": "sessionid=" + SECRET}, set_cookie=sc("Lax"))))
    assert sig.severity == "medium"
    assert any("top-level GET navigation" in l for l in sig.detail["inferred"])


def test_samesite_unset_is_medium_with_cookies():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST",
              headers={"Cookie": "sessionid=" + SECRET}, set_cookie=sc(None))))
    assert sig.severity == "medium" and sig.detail["samesite"] == "unset"


def test_samesite_not_observed_without_set_cookie_is_medium():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST",
              headers={"Cookie": "sessionid=" + SECRET})))
    assert sig.severity == "medium" and sig.detail["samesite"] == "not-observed"
    assert any("to be confirmed" in l for l in sig.detail["not_established"])


@pytest.mark.parametrize("raw, value", [
    ("sessionid=x; SameSite=none", "none"),
    ("sessionid=x; SameSite=STRICT", "strict"),
    ("sessionid=x; samesite=Lax", "lax"),
    ("sessionid=x; SameSite=bogus", "unset"),
])
def test_samesite_attribute_is_case_insensitive(raw, value):
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST",
              headers={"Cookie": "sessionid=1"}, set_cookie=raw)))
    assert sig.detail["samesite"] == value


def test_session_cookie_is_picked_out_of_several_set_cookies():
    cookies = ["cc=1; SameSite=Lax", "theme=dark", sc("None", name="JSESSIONID")]
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST",
              headers={"Cookie": "JSESSIONID=1"}, set_cookie=cookies)))
    assert sig.detail["samesite"] == "none"
    assert "JSESSIONID" in sig.detail["session_cookie"]


def test_set_cookie_without_a_session_cookie_is_not_observed():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST",
              headers={"Cookie": "sessionid=1"}, set_cookie="theme=dark; SameSite=Lax")))
    assert sig.detail["samesite"] == "not-observed"


# ------------------------------------------------------------- auth mode

def test_cookie_authenticated_request_is_relevant():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST",
              headers={"Cookie": "sessionid=" + SECRET})))
    assert sig.detail["auth_mode"] == "cookie" and sig.detail["ambient_cookies"] is True


def test_authorization_only_request_is_informational():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST",
              headers={"Authorization": "Bearer " + SECRET})))
    assert sig.severity == "info" and sig.detail["auth_mode"] == "token"
    assert any("CSRF may not apply" in l for l in sig.detail["inferred"])


def test_request_with_no_credentials_is_unknown_auth_and_low():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST")))
    assert sig.detail["auth_mode"] == "unknown" and sig.severity == "low"


def test_unknown_auth_with_samesite_none_is_medium():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST", set_cookie=sc("None"))))
    assert sig.severity == "medium" and sig.detail["auth_mode"] == "unknown"


# ------------------------------------------------------- extra defence context

def test_double_submit_cookie_without_echo_is_still_a_candidate():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST", headers={
              "Cookie": "sessionid=" + SECRET + "; XSRF-TOKEN=" + COOKIE})))
    assert sig.kind == NO_TOKEN and sig.detail["csrf_cookie_present"] is True
    assert COOKIE not in dump([sig])


def test_x_requested_with_header_is_noted_not_counted_as_a_token():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST", headers={
              "Cookie": "sessionid=" + SECRET, "X-Requested-With": "XMLHttpRequest"})))
    assert sig.detail["custom_header_present"] is True


@pytest.mark.parametrize("hname", ["Origin", "Referer", "Referrer"])
def test_origin_and_referer_presence_is_recorded(hname):
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST", headers={
              "Cookie": "sessionid=1", hname: "https://app.example.com/a"})))
    if hname == "Origin":
        assert sig.detail["origin_header_present"] is True
    else:
        assert sig.detail["referer_header_present"] is True


def test_origin_and_referer_absent_by_default():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST", headers={"Cookie": "sid=1"})))
    assert sig.detail["origin_header_present"] is False
    assert sig.detail["referer_header_present"] is False


# ------------------------------------------------------------- input sources

def test_raw_header_block_is_accepted():
    block = ("POST /account HTTP/1.1\r\nHost: app.example.com\r\n"
             "Cookie: sessionid=" + SECRET + "\r\nContent-Type: application/json\r\n\r\n")
    sig = one(analyze_csrf_review(req(f"{BASE}/account", method="POST", headers=block)))
    assert sig.detail["auth_mode"] == "cookie"


def test_header_pair_list_is_accepted():
    pairs = [("Cookie", "sessionid=" + SECRET), ("X-CSRF-Token", TOKEN)]
    assert analyze_csrf_review(req(f"{BASE}/x", method="POST", headers=pairs)) == []


def test_content_type_from_headers_is_used_for_body_parsing():
    body = '{"authenticity_token": "' + TOKEN + '"}'
    assert analyze_csrf_review(req(f"{BASE}/x", method="POST", body=body,
            headers={"Cookie": "sid=1", "Content-Type": "application/json"})) == []


def test_sniffed_json_body_without_content_type():
    body = '{"email": "a@b.com"}'
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST", body=body,
              headers={"Cookie": "sid=1"})))
    assert sig.kind == NO_TOKEN


# ------------------------------------------------------------- redaction

def test_secrets_never_reach_a_signal():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST", headers={
              "Cookie": "sessionid=" + SECRET, "Authorization": "Bearer " + SECRET},
              body="password=" + SECRET + "&email=a@b.com",
              content_type="application/x-www-form-urlencoded",
              set_cookie=sc("None"))))
    text = dump([sig])
    assert SECRET not in text


def test_token_name_is_shown_but_no_value_is():
    # When a token IS present no signal is produced, so no value can leak.
    assert analyze_csrf_review(req(f"{BASE}/x", method="POST",
            headers={"Cookie": "sid=1", "X-CSRF-Token": TOKEN})) == []
    # The checked token NAMES are documented in the signal detail.
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST", headers={"Cookie": "sid=1"})))
    joined = " ".join(sig.detail["observed"])
    for name in CSRF_TOKEN_NAMES:
        assert name in joined


def test_evidence_is_clipped_and_single_line():
    sig = one(analyze_csrf_review(req(f"{BASE}/" + "a" * 500, method="POST",
              headers={"Cookie": "sessionid=" + SECRET})))
    assert len(sig.evidence) <= 180 and "\n" not in sig.evidence


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        req(f"{BASE}/pay", method="POST", headers={"Cookie": "sessionid=" + SECRET},
            set_cookie=sc("None")),                                     # high
        req(f"{BASE}/x", method="PUT", headers={"Cookie": "sessionid=1"},
            set_cookie=sc(None)),                                       # medium
        req(f"{BASE}/x", method="POST", headers={"Cookie": "sessionid=1"},
            set_cookie=sc("Strict")),                                   # low
        req(f"{BASE}/api/thing", method="POST",
            headers={"Authorization": "Bearer " + SECRET}),            # info
        req(f"{BASE}/account/logout", method="GET",
            headers={"Cookie": "sessionid=1"}, set_cookie=sc("Lax")),  # medium
        req(f"{BASE}/safe/view", method="GET", headers={"Cookie": "sid=1"}),  # none
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_csrf_review(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "high"
    assert all(s.kind == NO_TOKEN for s in signals)
    assert len(signals) == 5


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_csrf_review(_mixed()))
    assert forward == dump(analyze_csrf_review(_mixed()))
    assert forward == dump(analyze_csrf_review(list(reversed(_mixed()))))


def test_identical_requests_are_deduplicated():
    r = req(f"{BASE}/x", method="POST", headers={"Cookie": "sessionid=1"}, set_cookie=sc("None"))
    assert kinds(analyze_csrf_review([r])) == kinds(analyze_csrf_review([r] * 6)) == [NO_TOKEN]


def test_distinct_endpoints_each_get_a_signal():
    signals = analyze_csrf_review([
        req(f"{BASE}/a", method="POST", headers={"Cookie": "sid=1"}),
        req(f"{BASE}/b", method="POST", headers={"Cookie": "sid=1"}),
    ])
    assert len(signals) == 2 and set(kinds(signals)) == {NO_TOKEN}


def test_inputs_are_not_mutated():
    headers = {"Cookie": "sessionid=" + SECRET}
    body = {"email": "a@b.com"}
    snapshot = json.dumps([headers, body], sort_keys=True)
    analyze_csrf_review(req(f"{BASE}/x", method="POST", headers=headers, body=body,
                           content_type="application/json"))
    assert json.dumps([headers, body], sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    r = req(f"{BASE}/x", method="POST", headers={"Cookie": "sid=1"})
    assert kinds(analyze_csrf_review(r)) == kinds(analyze_csrf_review([r])) \
        == kinds(analyze_csrf_review(iter((r,))))
    assert analyze_csrf_review(None) == [] and analyze_csrf_review([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_csrf_review(bad)


def test_empty_request_is_safe():
    assert analyze_csrf_review(req()) == []
    assert analyze_csrf_review(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/delete", "/relative/logout",
    "https://" + "a" * 20000 + "/delete",
])
def test_odd_urls_never_crash(url):
    signals = analyze_csrf_review(req(url, method="GET", headers={"Cookie": "sid=1"}))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_action_verb_is_read():
    sig = one(analyze_csrf_review(req("/account/delete?id=5", method="GET",
              headers={"Cookie": "sessionid=1"})))
    assert sig.detail["action_verb"] == "delete"


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    # Safe requests so the request cap, not the signal cap, trips.
    many = [req(f"{BASE}/view/{i}", method="GET") for i in range(MAX_REQUESTS + 3)]
    trunc = by_kind(analyze_csrf_review(many), "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/x/{i}", method="POST", headers={"Cookie": "sid=1"})
            for i in range(MAX_SIGNALS + 50)]
    signals = analyze_csrf_review(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "csrf_review.input-truncated" in kinds(signals)


def test_huge_body_and_many_headers_do_not_blow_up():
    body = "&".join(f"p{i}=v{i}" for i in range(50_000))
    signals = analyze_csrf_review(req(f"{BASE}/x", method="POST", body=body,
              content_type="application/x-www-form-urlencoded",
              headers=[(f"x-{i}", "v") for i in range(5_000)]))
    assert isinstance(signals, list) and all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    hostile = req("https://app.example.com/account/" + "a" * 500_000 + "/delete",
                  method="POST", headers=[(f"x-{i}", "v") for i in range(5_000)],
                  body="x=" + "<" * 500_000, content_type="application/x-www-form-urlencoded")
    start = time.perf_counter()
    signals = analyze_csrf_review([hostile] + [
        req(f"{BASE}/q/{i}", method="POST", headers={"Cookie": "sid=1"}) for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "a\r\nX-Injected: 1", "a\x00b", "\u202eevil", "x" * 5000, "例え",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    signals = analyze_csrf_review(req(f"{BASE}/x", method="POST", headers={
        "Cookie": "sessionid=" + value}, set_cookie="sessionid=" + value + "; SameSite=" + value))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# --------------------------------------------------------- neutral contract

def test_no_signal_output_claims_a_verdict():
    signals = analyze_csrf_review(_mixed())
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed vuln", "0wn"):
        assert word not in text
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_title_and_kind_are_neutral():
    sig = one(analyze_csrf_review(req(f"{BASE}/x", method="POST", headers={"Cookie": "sid=1"})))
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload"):
        assert word not in sig.title.lower()


def test_next_steps_never_emit_a_token_or_a_cross_site_form():
    sig = one(analyze_csrf_review(req(f"{BASE}/pay", method="POST",
              headers={"Cookie": "sessionid=1"}, set_cookie=sc("None"))))
    joined = " ".join(sig.detail["next_steps"]).lower()
    for forbidden in ("<form", "<html", "http://", "https://", "document.", "fetch("):
        assert forbidden not in joined


# ------------------------------------------------------------ module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never vulnerability verdicts" in (csrf_review.__doc__ or "")


def test_module_is_offline_and_standard_library_only():
    with open(csrf_review.__file__, encoding="utf-8") as handle:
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
                   "ctypes", "ipaddress"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.", "urlopen"):
        assert forbidden not in source


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_csrf_review(_mixed())))
    produced.add("csrf_review.input-truncated")
    assert produced <= set(KINDS)


def test_signal_contract_fields_present():
    for sig in analyze_csrf_review(_mixed()):
        assert sig.analyzer == ANALYZER and sig.kind.startswith(ANALYZER + ".")
        assert 0.0 <= sig.confidence <= 1.0 and sig.severity in ("info", "low", "medium", "high")
        assert len(sig.evidence) <= 300 and sig.references
        assert sig.detail["observed"] and sig.detail["token_locations_checked"]
