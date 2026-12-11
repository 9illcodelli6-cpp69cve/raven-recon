"""Set-Cookie parser and cookie attribute review: parsing rules, signals, redaction."""
import base64
import json
import time
from datetime import datetime, timezone

import pytest

from raven.analyzers.base import Signal
from raven.analyzers.cookies import (
    COOKIE_CLASSES,
    Cookie,
    analyze_cookies,
    classify_cookie_name,
    parse_cookie_header,
    parse_set_cookie,
    shannon_entropy,
)

HTTPS = "https://app.example.com/login"
STRONG = "f3a9c1e07b5d42868a1ce94d07b6f2a35c8e1d90"      # 40 hex characters
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _b64(raw: bytes, url: bool = False) -> str:
    data = base64.urlsafe_b64encode(raw) if url else base64.b64encode(raw)
    return data.decode("ascii").rstrip("=") if url else data.decode("ascii")


def _jwt(header: dict, payload: dict, signature: str = "c2lnbmF0dXJlLWJ5dGVzLWhlcmU") -> str:
    parts = [_b64(json.dumps(part, separators=(",", ":")).encode(), url=True)
             for part in (header, payload)]
    return ".".join(parts + [signature])


JWT = _jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1234567890", "admin": True})


def _kinds(signals):
    return [s.kind for s in signals]


def _one(signals, kind):
    found = [s for s in signals if s.kind == kind]
    assert len(found) == 1, f"expected exactly one {kind}, got {_kinds(signals)}"
    return found[0]


def _dump(signals) -> str:
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


# ---------------------------------------------------------------- parse_set_cookie

def test_parse_basic_cookie_with_all_known_attributes():
    c = parse_set_cookie(
        "sid=abc; Domain=Example.COM; Path=/app; Expires=Wed, 09 Jun 2021 10:18:14 GMT; "
        "Max-Age=3600; Secure; HttpOnly; SameSite=Strict; Partitioned; Priority=High"
    )
    assert (c.name, c.value) == ("sid", "abc")
    assert c.domain == "example.com" and c.path == "/app"
    assert c.expires == datetime(2021, 6, 9, 10, 18, 14, tzinfo=timezone.utc)
    assert c.max_age == 3600
    assert c.secure and c.http_only and c.partitioned
    assert c.same_site == "Strict" and c.same_site_raw == "Strict"
    assert c.priority == "High" and c.extensions == () and c.rejected == ""


def test_parse_attribute_names_are_case_insensitive_and_trimmed():
    c = parse_set_cookie("  a = b ;  SECURE ;\thttponly\t; sameSITE = lax ; PATH = /x ")
    assert (c.name, c.value) == ("a", "b")
    assert c.secure and c.http_only and c.same_site == "Lax" and c.path == "/x"


def test_parse_flag_attributes_ignore_their_value():
    c = parse_set_cookie("a=b; Secure=false; HttpOnly=0")
    assert c.secure and c.http_only


def test_parse_last_attribute_wins():
    c = parse_set_cookie("a=b; Domain=one.example; Path=/one; Domain=two.example; Path=/two")
    assert c.domain == "two.example" and c.path == "/two"


def test_parse_empty_domain_means_host_only_and_leading_dot_is_stripped():
    assert parse_set_cookie("a=b; Domain=").domain is None
    assert parse_set_cookie("a=b; Domain=.Example.org").domain == "example.org"
    assert parse_set_cookie("a=b; Domain=x.example; Domain=").domain is None


def test_parse_path_without_leading_slash_falls_back_to_default():
    assert parse_set_cookie("a=b; Path=app").path is None
    assert parse_set_cookie("a=b; Path=").path is None
    assert parse_set_cookie("a=b; Path=/; Path=nope").path is None


def test_parse_value_keeps_equals_signs_and_quotes():
    c = parse_set_cookie('tok="a=b==" ; Secure')
    assert c.name == "tok" and c.value == '"a=b=="'


def test_parse_nameless_and_empty_value_cookies():
    assert (parse_set_cookie("justvalue").name, parse_set_cookie("justvalue").value) == ("", "justvalue")
    assert (parse_set_cookie("=v; Secure").name, parse_set_cookie("=v; Secure").value) == ("", "v")
    empty_value = parse_set_cookie("name=; Path=/")
    assert (empty_value.name, empty_value.value, empty_value.rejected) == ("name", "", "")


@pytest.mark.parametrize("raw", ["", "   ", "=", " = ; Secure", ";", ";;;"])
def test_parse_empty_name_and_value_is_rejected(raw):
    assert parse_set_cookie(raw).rejected == "empty"


@pytest.mark.parametrize("ctl", ["\x00", "\x08", "\x0b", "\x1f", "\x7f", "\n"])
def test_parse_control_characters_reject_the_header(ctl):
    c = parse_set_cookie(f"a=b{ctl}c; Secure")
    assert c.rejected == "control-character"


def test_parse_tab_is_not_a_rejecting_control_character():
    c = parse_set_cookie("a=b\tc;\tSecure")
    assert c.rejected == "" and c.value == "b\tc" and c.secure


def test_parse_oversized_name_value_is_rejected_at_the_limit():
    assert parse_set_cookie("a=" + "x" * 4095).rejected == ""
    assert parse_set_cookie("a=" + "x" * 4096).rejected == "too-large"
    # the limit is in octets, not characters
    assert parse_set_cookie("a=" + "\u00e9" * 2100).rejected == "too-large"


def test_parse_oversized_attribute_value_is_ignored_not_fatal():
    c = parse_set_cookie("a=b; Path=/" + "p" * 1024 + "; Secure")
    assert c.path is None and c.secure and c.rejected == ""
    assert parse_set_cookie("a=b; Path=/" + "p" * 1023).path == "/" + "p" * 1023


@pytest.mark.parametrize("raw,expected", [
    ("0", 0), ("-1", -1), ("3600", 3600), ("0003", 3),
    ("", None), ("abc", None), ("+5", None), ("1.5", None), ("12x", None), ("-", None),
    (" 60 ", 60),
])
def test_parse_max_age(raw, expected):
    assert parse_set_cookie(f"a=b; Max-Age={raw}").max_age == expected


def test_parse_max_age_is_clamped_and_invalid_repeat_does_not_clear_it():
    assert parse_set_cookie("a=b; Max-Age=" + "9" * 400).max_age == 10 ** 12
    assert parse_set_cookie("a=b; Max-Age=-" + "9" * 400).max_age == -(10 ** 12)
    assert parse_set_cookie("a=b; Max-Age=10; Max-Age=junk").max_age == 10


@pytest.mark.parametrize("raw,expected", [
    ("Wed, 09 Jun 2021 10:18:14 GMT", (2021, 6, 9, 10, 18, 14)),
    ("Wednesday, 09-Jun-21 10:18:14 GMT", (2021, 6, 9, 10, 18, 14)),
    ("Wed Jun  9 10:18:14 2021", (2021, 6, 9, 10, 18, 14)),
    ("Thu, 01-Jan-1970 00:00:01 GMT", (1970, 1, 1, 0, 0, 1)),
    ("31 dec 99 23:59:59", (1999, 12, 31, 23, 59, 59)),
    ("1 January 2069 1:2:3", (2069, 1, 1, 1, 2, 3)),
])
def test_parse_expires_accepts_browser_date_formats(raw, expected):
    assert parse_set_cookie(f"a=b; Expires={raw}").expires == datetime(*expected, tzinfo=timezone.utc)


@pytest.mark.parametrize("raw", [
    "", "tomorrow", "Wed, 09 Jun 2021", "31 Feb 2021 10:00:00", "09 Jun 1600 10:00:00",
    "09 Jun 2021 24:00:00", "09 Jun 2021 10:60:00", "32 Jun 2021 10:00:00", "09 Foo 2021 10:00:00",
    "2021-06-09T10:18:14Z", "::: ;;; ,,,", "9" * 500,
])
def test_parse_expires_rejects_bad_dates(raw):
    assert parse_set_cookie(f"a=b; Expires={raw}").expires is None


def test_parse_bad_expires_keeps_an_earlier_good_one():
    c = parse_set_cookie("a=b; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Expires=garbage")
    assert c.expires is not None and c.expires.year == 2021


@pytest.mark.parametrize("raw,norm", [
    ("strict", "Strict"), ("LAX", "Lax"), ("None", "None"), ("", ""), ("yes", ""), ("lax,", ""),
])
def test_parse_samesite_normalisation_keeps_the_raw_value(raw, norm):
    c = parse_set_cookie(f"a=b; SameSite={raw}")
    assert c.same_site == norm and c.same_site_raw == raw
    assert parse_set_cookie("a=b").same_site_raw is None


def test_parse_priority_values():
    assert parse_set_cookie("a=b; Priority=low").priority == "Low"
    assert parse_set_cookie("a=b; Priority=urgent").priority == ""


def test_parse_unknown_attributes_are_kept_in_order_and_bounded():
    c = parse_set_cookie("a=b; Version=1; Comment=hello world; flag; Secure")
    assert c.extensions == (("Version", "1"), ("Comment", "hello world"), ("flag", ""))
    many = parse_set_cookie("a=b;" + ";".join(f"x{i}={i}" for i in range(60)))
    assert len(many.extensions) == 32 and many.extensions[0] == ("x0", "0")


def test_parse_reads_only_the_first_64_attributes():
    c = parse_set_cookie("a=b;" + "junk;" * 64 + "Secure")
    assert not c.secure
    assert parse_set_cookie("a=b;" + "junk;" * 63 + "Secure").secure


def test_parse_tolerates_header_name_and_line_ending():
    c = parse_set_cookie("Set-Cookie: sid=abc; HttpOnly\r\n")
    assert (c.name, c.value, c.http_only, c.rejected) == ("sid", "abc", True, "")
    assert parse_set_cookie("set-cookie:sid=abc").name == "sid"


def test_parse_accepts_bytes_and_decodes_leniently():
    c = parse_set_cookie(b"sid=\xff\xfeabc; Secure")
    assert c.name == "sid" and c.secure and c.value.endswith("abc")


@pytest.mark.parametrize("bad", [None, 5, 1.5, ["a=b"], {"a": "b"}, object()])
def test_parse_rejects_non_text_input_with_type_error(bad):
    with pytest.raises(TypeError):
        parse_set_cookie(bad)


def test_parse_non_ascii_and_lone_surrogates_do_not_crash():
    c = parse_set_cookie("n\u00e4me=v\u00e4l\ud800ue; Domain=\u00dc.example; S\u0131ze=1")
    assert c.name == "n\u00e4me" and c.domain == "\u00dc.example"
    assert c.extensions == (("S\u0131ze", "1"),)
    json.dumps(c.to_dict())


def test_parse_long_input_is_cut_at_the_header_bound():
    c = parse_set_cookie("a=b; " + "x" * 20_000 + "; Secure")
    assert not c.secure and c.rejected == ""


def test_cookie_to_dict_and_repr_redact_the_value():
    secret = "s3cr3t-session-value-0123456789"
    c = parse_set_cookie(f"PHPSESSID={secret}; Path=/; Expires=Wed, 09 Jun 2021 10:18:14 GMT; X=1")
    d = c.to_dict()
    assert secret not in json.dumps(d) and secret not in repr(c)
    assert d["value_length"] == len(secret) and d["class"] == "session"
    assert d["expires"] == "2021-06-09T10:18:14+00:00" and d["extensions"] == [["X", "1"]]
    assert isinstance(c, Cookie) and c.value == secret


# ------------------------------------------------------------- parse_cookie_header

def test_cookie_header_pairs_keep_order_and_duplicates():
    assert parse_cookie_header("a=1; b=2;a=3") == [("a", "1"), ("b", "2"), ("a", "3")]


def test_cookie_header_edge_shapes():
    assert parse_cookie_header("") == []
    assert parse_cookie_header(" ; ;; ") == []
    assert parse_cookie_header("flag; =v; k=; q=\"x y\"; e=a=b") == [
        ("", "flag"), ("", "v"), ("k", ""), ("q", '"x y"'), ("e", "a=b")]
    assert parse_cookie_header("Cookie: a=1\r\n") == [("a", "1")]
    assert parse_cookie_header(b"a=1; b=\xff") == [("a", "1"), ("b", "\ufffd")]


def test_cookie_header_is_bounded_and_type_checked():
    assert len(parse_cookie_header(";".join(f"c{i}={i}" for i in range(5000)))) == 2000
    with pytest.raises(TypeError):
        parse_cookie_header(None)
    with pytest.raises(TypeError):
        parse_cookie_header(["a=1"])


# ------------------------------------------------------------------ classification

@pytest.mark.parametrize("name,expected", [
    ("PHPSESSID", "session"), ("JSESSIONID", "session"), ("ASP.NET_SessionId", "session"),
    ("ASPSESSIONIDQACRBTCD", "session"), ("connect.sid", "session"), ("sessionid", "session"),
    ("laravel_session", "session"), ("_myapp_session", "session"), ("__Host-sid", "session"),
    ("SESS1a2b3c4d", "session"), (".AspNetCore.Identity.Application", "session"),
    ("wordpress_logged_in_abcdef", "session"), ("__Secure-next-auth.session-token", "session"),
    ("access_token", "auth"), ("authToken", "auth"), ("jwt", "auth"), ("id_token", "auth"),
    ("remember_me", "auth"), ("X-Api-Key", "auth"), ("__Secure-auth", "auth"), ("SSO", "auth"),
    ("csrftoken", "csrf"), ("XSRF-TOKEN", "csrf"), ("_csrf", "csrf"),
    ("__RequestVerificationToken", "csrf"), (".AspNetCore.Antiforgery.x1", "csrf"),
    ("__Host-csrf_session", "csrf"),
    ("_ga", "analytics"), ("_ga_ABC123", "analytics"), ("_gid", "analytics"),
    ("_fbp", "analytics"), ("__utma", "analytics"), ("_hjSessionUser_1", "analytics"),
    ("mp_abc_mixpanel", "analytics"), ("__stripe_sid", "analytics"),
    ("OptanonConsent", "consent"), ("CookieConsent", "consent"), ("euconsent-v2", "consent"),
    ("cookielawinfo-checkbox-necessary", "consent"), ("user_consent", "consent"),
    ("AWSALB", "infrastructure"), ("__cf_bm", "infrastructure"), ("incap_ses_1_2", "infrastructure"),
    ("lang", "other"), ("theme", "other"), ("author_id", "other"), ("consider", "other"),
    ("", "other"), ("__Host-", "other"),
])
def test_classify_cookie_name(name, expected):
    assert classify_cookie_name(name) == expected
    assert expected in COOKIE_CLASSES


def test_classify_handles_hostile_names():
    assert classify_cookie_name("x" * 100_000) == "other"
    assert classify_cookie_name("\x00\ud800\u212a") == "other"
    assert classify_cookie_name(12345) == "other"


# ------------------------------------------------------------------------- entropy

def test_shannon_entropy_values():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("abababab") == pytest.approx(1.0)
    assert shannon_entropy("0123456789abcdef") == pytest.approx(4.0)
    assert shannon_entropy(b"abcd") == pytest.approx(2.0)


# -------------------------------------------------------------------------- Secure

def test_secure_missing_on_https_session_cookie_is_medium():
    s = _one(analyze_cookies([f"PHPSESSID={STRONG}; HttpOnly; SameSite=Lax"], url=HTTPS),
             "cookies.secure-missing")
    assert s.severity == "medium" and s.detail["class"] == "session"
    assert s.location == "set-cookie[0]:PHPSESSID" and s.analyzer == "cookies"


def test_secure_missing_on_plain_cookie_is_low_and_absent_over_http():
    s = _one(analyze_cookies(["lang=en"], url=HTTPS), "cookies.secure-missing")
    assert s.severity == "low"
    assert analyze_cookies(["lang=en"], url="http://app.example.com/") == []


def test_secure_missing_with_unknown_scheme_only_for_sensitive_cookies():
    assert analyze_cookies(["lang=en"]) == []
    s = _one(analyze_cookies([f"sessionid={STRONG}; HttpOnly; SameSite=Lax"]),
             "cookies.secure-missing")
    assert s.severity == "low" and s.confidence < 0.5 and s.detail["scheme"] == "unknown"


def test_secure_cookie_over_plain_http_is_noted_except_on_localhost():
    out = analyze_cookies(["lang=en; Secure"], url="http://app.example.com/")
    assert _kinds(out) == ["cookies.secure-over-http"] and out[0].severity == "info"
    assert analyze_cookies(["lang=en; Secure"], url="http://localhost:8080/") == []


def test_fully_hardened_session_cookie_produces_no_signals():
    raw = f"__Host-session={STRONG}; Path=/; Secure; HttpOnly; SameSite=Lax"
    assert analyze_cookies([raw], url=HTTPS) == []


# ------------------------------------------------------------------------ HttpOnly

def test_httponly_missing_on_session_and_auth_cookies():
    out = analyze_cookies([f"JSESSIONID={STRONG}; Secure; SameSite=Lax",
                           f"access_token={STRONG}; Secure; SameSite=Lax"], url=HTTPS)
    found = sorted((s.detail["class"], s.severity) for s in out if s.kind == "cookies.httponly-missing")
    assert found == [("auth", "low"), ("session", "medium")]


def test_httponly_not_expected_on_csrf_or_plain_cookies():
    out = analyze_cookies([f"XSRF-TOKEN={STRONG}; Secure; SameSite=Lax",
                           "theme=dark; Secure; SameSite=Lax"], url=HTTPS)
    assert out == []


def test_analytics_consent_and_infrastructure_cookies_are_ignored():
    out = analyze_cookies([
        "_ga=GA1.2.123456789.1700000000; Domain=example.com; Max-Age=63072000",
        "OptanonConsent=isGpcEnabled=0&datestamp=x; Domain=.example.com",
        "AWSALB=abcdef; SameSite=None",
        "__cf_bm=abc; Domain=com",
    ], url=HTTPS)
    assert out == []


# ------------------------------------------------------------------------ SameSite

def test_samesite_missing_is_reported_for_sensitive_cookies_only():
    out = analyze_cookies([f"sid={STRONG}; Secure; HttpOnly", "lang=en; Secure"], url=HTTPS)
    assert _kinds(out) == ["cookies.samesite-missing"] and out[0].severity == "low"


def test_samesite_none_with_secure_is_a_cross_site_note():
    out = analyze_cookies([f"sid={STRONG}; Secure; HttpOnly; SameSite=None",
                           "widget=1; Secure; SameSite=None"], url=HTTPS)
    sev = sorted((s.detail["cookie"], s.severity) for s in out if s.kind == "cookies.samesite-none")
    assert sev == [("sid", "low"), ("widget", "info")]


def test_samesite_none_without_secure_is_rejected_by_browsers():
    out = analyze_cookies(["widget=1; SameSite=None"], url="http://app.example.com/")
    s = _one(out, "cookies.samesite-none-insecure")
    assert s.confidence >= 0.9 and "reject" in s.title


def test_samesite_invalid_value_is_info():
    s = _one(analyze_cookies(["pref=1; Secure; SameSite=Sometimes"], url=HTTPS),
             "cookies.samesite-invalid")
    assert s.severity == "info" and s.detail["same_site"] == "Sometimes"


def test_partitioned_without_secure_is_reported():
    out = analyze_cookies(["embed=1; Partitioned; SameSite=Lax"], url="http://app.example.com/")
    assert _kinds(out) == ["cookies.partitioned-insecure"]


# ------------------------------------------------------------------------ prefixes

@pytest.mark.parametrize("attrs,expected", [
    ("Path=/; HttpOnly; SameSite=Lax", ["Secure attribute required"]),
    ("Secure; Path=/; Domain=app.example.com; HttpOnly; SameSite=Lax", ["Domain attribute not allowed"]),
    ("Secure; Path=/app; HttpOnly; SameSite=Lax", ["Path=/ required"]),
    ("Secure; HttpOnly; SameSite=Lax", ["Path=/ required"]),
    ("HttpOnly; SameSite=Lax; Domain=app.example.com",
     ["Secure attribute required", "Domain attribute not allowed", "Path=/ required"]),
])
def test_host_prefix_violations(attrs, expected):
    s = _one(analyze_cookies([f"__Host-id={STRONG}; {attrs}"], url=HTTPS), "cookies.prefix-violation")
    assert s.detail["violations"] == expected and s.detail["prefix"] == "__Host-"
    assert s.severity == "medium"


def test_secure_prefix_rules_and_case_insensitive_match():
    out = analyze_cookies([f"__SECURE-id={STRONG}; HttpOnly; SameSite=Lax; Path=/x"], url=HTTPS)
    s = _one(out, "cookies.prefix-violation")
    assert s.detail["prefix"] == "__Secure-" and s.detail["violations"] == ["Secure attribute required"]
    ok = analyze_cookies([f"__Secure-id={STRONG}; Secure; HttpOnly; SameSite=Lax; Domain=example.com"],
                         url="https://example.com/")
    assert "cookies.prefix-violation" not in _kinds(ok)


def test_prefixed_cookie_over_plain_http_and_http_prefixes():
    s = _one(analyze_cookies([f"__Host-id={STRONG}; Secure; Path=/; HttpOnly; SameSite=Lax"],
                             url="http://app.example.com/"), "cookies.prefix-violation")
    assert s.detail["violations"] == ["must be set from a secure origin"]
    s = _one(analyze_cookies([f"__Host-Http-id={STRONG}; Secure; Path=/; SameSite=Lax",
                              ], url=HTTPS), "cookies.prefix-violation")
    assert s.detail["violations"] == ["HttpOnly attribute required"]
    assert s.detail["prefix"] == "__Host-Http-"


def test_nameless_cookie_with_prefix_like_value_is_reported():
    s = _one(analyze_cookies(["__Host-evil; Secure; Path=/"], url=HTTPS), "cookies.prefix-violation")
    assert s.detail["prefix"] == "(nameless)" and s.location == "set-cookie[0]:"


# -------------------------------------------------------------------------- Domain

def test_domain_parent_scope_on_session_cookie():
    raw = f"sid={STRONG}; Domain=.example.com; Secure; HttpOnly; SameSite=Lax"
    s = _one(analyze_cookies([raw], url=HTTPS), "cookies.domain-broad")
    assert s.severity == "low" and s.detail["domain"] == "example.com"
    assert s.detail["host"] == "app.example.com" and s.detail["extra_labels"] == 1


def test_domain_parent_scope_on_plain_cookie_is_info_and_same_host_is_silent():
    s = _one(analyze_cookies(["lang=en; Domain=example.com; Secure"], url=HTTPS), "cookies.domain-broad")
    assert s.severity == "info"
    assert analyze_cookies(["lang=en; Domain=app.example.com; Secure"], url=HTTPS) == []


@pytest.mark.parametrize("domain,url", [
    ("com", "https://app.example.com/"), ("co.uk", "https://shop.example.co.uk/"),
    ("github.io", "https://someone.github.io/"), ("internal", ""), ("herokuapp.com", ""),
])
def test_domain_public_suffix_like(domain, url):
    s = _one(analyze_cookies([f"lang=en; Domain={domain}; Secure"], url=url),
             "cookies.domain-public-suffix")
    assert s.severity == "low" and s.detail["domain"] == domain


@pytest.mark.parametrize("domain,url", [
    ("other.test", HTTPS), ("sub.app.example.com", HTTPS), ("ample.com", "https://example.com/"),
    ("example.com", "https://192.0.2.10/"), ("0.2.10", "https://192.0.2.10/"),
])
def test_domain_not_matching_host_is_reported(domain, url):
    s = _one(analyze_cookies([f"lang=en; Domain={domain}; Secure"], url=url), "cookies.domain-mismatch")
    assert "ignore" in s.title


def test_domain_without_url_is_not_guessed():
    assert analyze_cookies(["lang=en; Domain=example.com; Secure"]) == []


# ------------------------------------------------------------------------ lifetime

def test_long_max_age_on_session_cookie():
    raw = f"sid={STRONG}; Max-Age=63072000; Secure; HttpOnly; SameSite=Lax"
    s = _one(analyze_cookies([raw], url=HTTPS), "cookies.long-lifetime")
    assert s.detail["lifetime_days"] == 730 and s.detail["capped_by_browsers"] is True
    assert s.detail["source"] == "max-age"
    short = f"sid={STRONG}; Max-Age=86400; Secure; HttpOnly; SameSite=Lax"
    assert analyze_cookies([short], url=HTTPS) == []
    assert analyze_cookies(["lang=en; Max-Age=63072000; Secure"], url=HTTPS) == []


def test_expires_lifetime_needs_an_injected_clock():
    raw = f"sid={STRONG}; Expires=Fri, 01 Jan 2027 00:00:00 GMT; Secure; HttpOnly; SameSite=Lax"
    assert analyze_cookies([raw], url=HTTPS) == []
    for clock in (NOW, NOW.timestamp(), NOW.replace(tzinfo=None)):
        s = _one(analyze_cookies([raw], url=HTTPS, now=clock), "cookies.long-lifetime")
        assert s.detail["lifetime_days"] == 365 and s.detail["source"] == "expires"


def test_max_age_wins_over_expires():
    raw = (f"sid={STRONG}; Expires=Fri, 01 Jan 2100 00:00:00 GMT; Max-Age=600; "
           "Secure; HttpOnly; SameSite=Lax")
    assert analyze_cookies([raw], url=HTTPS, now=NOW) == []


@pytest.mark.parametrize("raw", [
    "PHPSESSID=deleted; Max-Age=0",
    "PHPSESSID=deleted; Max-Age=-1; Expires=Fri, 01 Jan 2100 00:00:00 GMT",
    "PHPSESSID=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
])
def test_cookie_deletions_produce_no_signals(raw):
    assert analyze_cookies([raw], url=HTTPS) == []


def test_expired_cookie_is_a_deletion_only_when_the_clock_says_so():
    raw = "PHPSESSID=x; Expires=Mon, 01 Jan 2024 00:00:00 GMT"
    assert analyze_cookies([raw], url=HTTPS, now=NOW) == []
    assert "cookies.secure-missing" in _kinds(analyze_cookies([raw], url=HTTPS))


@pytest.mark.parametrize("bad,exc", [("soon", TypeError), (True, TypeError), ([1], TypeError),
                                     (1e30, ValueError), (float("nan"), ValueError)])
def test_now_validation(bad, exc):
    with pytest.raises(exc):
        analyze_cookies(["a=b"], now=bad)


# ----------------------------------------------------------------------------- JWT

def test_jwt_in_script_readable_cookie():
    s = _one(analyze_cookies([f"access_token={JWT}; Secure; SameSite=Lax"], url=HTTPS),
             "cookies.jwt-value")
    assert s.severity == "low" and s.detail["alg"] == "HS256" and s.detail["form"] == "jws"
    assert s.detail["script_readable"] is True and JWT not in s.evidence


def test_jwt_in_httponly_cookie_is_info():
    out = analyze_cookies([f"access_token={JWT}; Secure; HttpOnly; SameSite=Strict"], url=HTTPS)
    assert _kinds(out) == ["cookies.jwt-value"] and out[0].severity == "info"


def test_jwt_under_a_neutral_name_gets_the_auth_checks():
    out = analyze_cookies([f"data={JWT}"], url=HTTPS)
    assert {"cookies.jwt-value", "cookies.secure-missing", "cookies.httponly-missing",
            "cookies.samesite-missing"} <= set(_kinds(out))
    assert all(s.detail["class"] == "auth" for s in out)


@pytest.mark.parametrize("value", [
    _jwt({"alg": "none"}, {"sub": "1"}, signature=""),
    _jwt({"alg": "NONE", "typ": "JWT"}, {"sub": "1"}),
    _jwt({"alg": "HS256"}, {"sub": "1"}, signature=""),
])
def test_unsigned_jwt_is_medium(value):
    s = _one(analyze_cookies([f"token={value}; Secure; HttpOnly; SameSite=Lax"], url=HTTPS),
             "cookies.jwt-value")
    assert s.severity == "medium" and s.detail["unsigned"] is True


def test_jwt_with_bearer_prefix_quotes_and_jwe_shape():
    out = analyze_cookies([f'Authorization="Bearer%20{JWT}"; Secure; HttpOnly; SameSite=Lax'], url=HTTPS)
    assert _kinds(out) == ["cookies.jwt-value"]
    header = _b64(b'{"alg":"dir","enc":"A256GCM"}', url=True)
    jwe = f"{header}..aXZpdml2aXZpdg.Y2lwaGVydGV4dGNpcGhlcnRleHQ.dGFndGFndGFn"
    s = _one(analyze_cookies([f"token={jwe}; Secure; HttpOnly; SameSite=Lax"], url=HTTPS),
             "cookies.jwt-value")
    assert s.detail["form"] == "jwe" and s.detail["unsigned"] is False


@pytest.mark.parametrize("value", [
    "eyJ1c2VyIjoxfQ.ZsomeTs.c2lnc2lnc2lnc2lnc2ln",                 # signed session blob, not a JWT
    "eyJub3QiOiJqd3QifQ.eyJzdWIiOiIxIn0.c2lnc2lnc2ln",             # header without alg
    "eyJ!!!!.eyJzdWIiOiIxIn0.sig",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0",                         # two segments
    "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxIn0" * 5,
])
def test_jwt_look_alikes_are_not_reported_as_jwt(value):
    out = analyze_cookies([f"token={value}; Secure; HttpOnly; SameSite=Lax"], url=HTTPS)
    assert "cookies.jwt-value" not in _kinds(out)


# ------------------------------------------------------------- session identifiers

@pytest.mark.parametrize("value,reason", [
    ("abc123", "short"), ("1", "short"), ("a1b2c3d4e5f6a7b", "short"),
    ("1234567890123456", "numeric"), ("1700000000000000001", "numeric"),
    ("a" * 40, "repetitive"), ("abababababababababababab", "repetitive"),
])
def test_weak_session_identifier(value, reason):
    raw = f"PHPSESSID={value}; Secure; HttpOnly; SameSite=Lax"
    s = _one(analyze_cookies([raw], url=HTTPS), "cookies.weak-session-id")
    assert s.severity == "low" and s.detail["reason"] == reason
    assert s.detail["length"] == len(value)


@pytest.mark.parametrize("value", [
    STRONG, "0f1e2d3c4b5a6978", "s%3AQ7w9Zx2LmN4pRt6VbY8cD1fG.h3Jk5Lm7Np9Qr1St3Uv5Wx7Yz9Ab1Cd3Ef5Gh7",
    "kH7fQ2mZx9LpR4tV", "12345678901234567890123456789012",
])
def test_plausible_session_identifiers_are_not_flagged(value):
    raw = f"PHPSESSID={value}; Secure; HttpOnly; SameSite=Lax"
    assert analyze_cookies([raw], url=HTTPS) == []


def test_weak_identifier_check_is_limited_to_session_named_cookies():
    out = analyze_cookies(["logged_in=yes; Secure", "csrftoken=abc; Secure", "api_token=abc; Secure; "
                           "HttpOnly; SameSite=Lax"], url=HTTPS)
    assert "cookies.weak-session-id" not in _kinds(out)


# ---------------------------------------------------------------------- duplicates

def test_duplicate_name_with_different_scopes():
    out = analyze_cookies([
        f"sid={STRONG}; Path=/; Secure; HttpOnly; SameSite=Lax",
        f"sid={STRONG[::-1]}; Path=/admin; Secure; HttpOnly; SameSite=Lax",
        f"sid={STRONG}; Path=/; Domain=example.com; Secure; HttpOnly; SameSite=Lax",
    ], url=HTTPS)
    s = _one(out, "cookies.duplicate-scope")
    assert s.severity == "low" and s.detail["indexes"] == [0, 1, 2] and len(s.detail["scopes"]) == 3
    assert s.location == "set-cookie:sid" and STRONG not in _dump(out)


def test_duplicate_name_with_same_scope_or_deletion_is_not_reported():
    same = analyze_cookies(["lang=en; Path=/; Secure", "lang=fr; Path=/; Secure"], url=HTTPS)
    assert same == []
    rotate = analyze_cookies(["lang=x; Path=/old; Max-Age=0", "lang=fr; Path=/; Secure"], url=HTTPS)
    assert rotate == []
    case = analyze_cookies(["lang=en; Path=/a; Secure", "Lang=fr; Path=/b; Secure"], url=HTTPS)
    assert case == []


# ---------------------------------------------------------------- serialised values

@pytest.mark.parametrize("value,fmt,encoding", [
    (_b64(b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap\x05\x07"), "java-serialization", "base64"),
    ("ACED0005737200116a6176612e7574696c", "java-serialization", "hex"),
    ('a:2:{s:2:"id";i:5;s:4:"role";s:4:"user";}'.replace(";", "%3B").replace('"', "%22"),
     "php-serialize", "plain"),
    ("O%3A8%3A%22stdClass%22%3A0%3A%7B%7D", "php-serialize", "plain"),
    (_b64(b'a:1:{s:4:"user";s:5:"admin";}'), "php-serialize", "base64"),
    (_b64(b'{"user":"admin","role":"user"}'), "json", "base64"),
    (_b64(b'[{"id":1},{"id":2}]', url=True), "json", "base64"),
    ("%7B%22cart%22%3A%5B1%2C2%5D%7D", "json", "plain"),
    ("eyJ1c2VyIjoxfQ.ZsomeTs.c2lnc2lnc2lnc2lnc2ln", "json", "base64"),
    (_b64(b"\xff\x01\x0f\x0f\x05\x0a1234567890\x64\x64"), "dotnet-viewstate", "base64"),
    (_b64(b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00\x0c\x02"),
     "dotnet-binaryformatter", "base64"),
    (_b64(b"\x80\x04\x95\x0a\x00\x00\x00\x00\x00\x00\x00}\x94\x8c\x01a\x94K\x01s."),
     "python-pickle", "base64"),
    (_b64(b"\x80\x02}q\x00(X\x04\x00\x00\x00userq\x01K\x01u."), "python-pickle", "base64"),
    (_b64(b'\x04\x08{\x06I"\x0fsession_id\x06:\x06ETI"\x06x\x06;\x00T'), "ruby-marshal", "base64"),
    (_b64(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xab\x56\x4a"), "gzip", "base64"),
    ("." + _b64(b"\x78\x9c\xab\x56\x4a\x54\xb2\x32\xac\x05\x00\x09", url=True), "zlib", "base64"),
])
def test_serialised_value_formats(value, fmt, encoding):
    out = analyze_cookies([f"prefs={value}; Secure"], url=HTTPS)
    s = _one(out, "cookies.serialized-value")
    assert s.severity == "info" and "inspect" in s.title
    assert (s.detail["format"], s.detail["encoding"]) == (fmt, encoding)
    assert s.detail["native_object_format"] is (fmt not in ("json", "gzip", "zlib"))
    assert len(value) < 13 or value not in _dump(out)


@pytest.mark.parametrize("value", [
    STRONG, "en-US", "dark", "1", "abcdefgh", "QUJDREVGR0hJSktMTU5PUA", "a:b:c", "O:rly",
    "user=admin&role=user", "x" * 300, "{not json", "%", "%%%%%%%%", "eJwrSS0uAQAEXQHB",
])
def test_ordinary_values_are_not_reported_as_serialised(value):
    out = analyze_cookies([f"prefs={value}; Secure"], url=HTTPS)
    assert "cookies.serialized-value" not in _kinds(out)


def test_serialised_session_value_skips_the_identifier_strength_check():
    raw = "session=%7B%22u%22%3A1%7D; Secure; HttpOnly; SameSite=Lax"
    assert _kinds(analyze_cookies([raw], url=HTTPS)) == ["cookies.serialized-value"]


# ------------------------------------------------------- rejection and input shapes

def test_rejected_header_yields_a_single_info_signal():
    out = analyze_cookies(["sid=abc\x00def; Secure", "=", "a=" + "x" * 5000], url=HTTPS)
    assert _kinds(out) == ["cookies.rejected"] * 3
    assert sorted(s.detail["reason"] for s in out) == ["control-character", "empty", "too-large"]
    assert all(s.severity == "info" for s in out)


@pytest.mark.parametrize("values", [None, [], (), "", [""], ["   "], [None, 5, object()], {}])
def test_empty_or_unusable_input_gives_no_signals(values):
    assert analyze_cookies(values, url=HTTPS) == []


def test_single_string_bytes_and_generator_inputs_are_accepted():
    raw = f"PHPSESSID={STRONG}; HttpOnly; SameSite=Lax"
    expected = _dump(analyze_cookies([raw], url=HTTPS))
    assert expected != "[]"
    assert _dump(analyze_cookies(raw, url=HTTPS)) == expected
    assert _dump(analyze_cookies(raw.encode(), url=HTTPS)) == expected
    assert _dump(analyze_cookies((v for v in [raw]), url=HTTPS)) == expected
    # skipped items do not shift the index; a bytes URL is accepted too
    assert _dump(analyze_cookies([None, raw], url=HTTPS.encode())) == expected


def test_line_breaks_separate_header_values():
    joined = f"Set-Cookie: sid={STRONG}; Secure; HttpOnly\r\nSet-Cookie: lang=en\n\nlang2=fr; Secure\r"
    out = analyze_cookies(joined, url=HTTPS)
    assert sorted(s.location for s in out) == ["set-cookie[0]:sid", "set-cookie[1]:lang"]


def test_non_iterable_input_raises_type_error():
    with pytest.raises(TypeError):
        analyze_cookies(42)


def test_more_than_500_values_are_truncated_with_a_marker():
    out = analyze_cookies([f"c{i}=v" for i in range(600)], url=HTTPS)
    marker = _one(out, "cookies.truncated")
    assert marker.detail == {"analysed": 500}
    assert sum(1 for s in out if s.kind == "cookies.secure-missing") == 500
    exact = analyze_cookies([f"c{i}=v" for i in range(500)], url=HTTPS)
    assert "cookies.truncated" not in _kinds(exact)
    assert "cookies.truncated" in _kinds(analyze_cookies("\n".join(f"c{i}=v" for i in range(501))))


@pytest.mark.parametrize("url", [
    "", "not a url", "https://", "http://[::1", "https://[zz]/", "javascript:alert(1)", "//x",
    "https://user:pw@EXAMPLE.com:99999/", "\x00\x01", "x" * 100_000, None, 7, b"\xff\xfe",
])
def test_hostile_url_values_never_crash(url):
    out = analyze_cookies([f"sid={STRONG}; Domain=example.com"], url=url)
    assert all(isinstance(s, Signal) for s in out)


def test_url_scheme_and_host_are_normalised():
    out = analyze_cookies([f"sid={STRONG}; Domain=EXAMPLE.com; HttpOnly; SameSite=Lax"],
                          url="HTTPS://App.Example.COM.:8443/x?token=querysecret")
    assert set(_kinds(out)) == {"cookies.secure-missing", "cookies.domain-broad"}
    assert "querysecret" not in _dump(out)
    wss = analyze_cookies(["lang=en"], url="wss://app.example.com/socket")
    assert _kinds(wss) == ["cookies.secure-missing"]


# ---------------------------------------------- redaction, wording and determinism

SECRETS = [
    "s3ssion-Secret-Value-9f8e7d6c5b4a",
    JWT,
    _b64(b'{"user":"admin","password":"hunter2-hunter2"}'),
    "short-secret1",
    "abcdefghijkl",
]


def _noisy_batch():
    return [
        f"PHPSESSID={SECRETS[0]}; Domain=example.com; Max-Age=99999999",
        f"auth={SECRETS[1]}; SameSite=None",
        f"__Host-prefs={SECRETS[2]}; Domain=example.com",
        f"sessionid={SECRETS[3]}; Path=/a",
        f"sessionid={SECRETS[4]}; Path=/b; Partitioned",
        f"{SECRETS[0]}",
        f"sid={SECRETS[0]}\x01; Secure",
        f"token={SECRETS[0]}; SameSite=bogus; Domain=com",
    ]


def test_cookie_values_never_appear_in_any_output():
    out = analyze_cookies(_noisy_batch(), url=HTTPS, now=NOW)
    assert len(out) > 20
    dumped = _dump(out) + repr(out)
    for secret in SECRETS:
        assert secret not in dumped
    assert "hunter2" not in dumped
    for s in out:
        assert len(s.evidence) <= 300 and "\n" not in s.evidence


def test_signal_shape_and_wording():
    out = analyze_cookies(_noisy_batch(), url=HTTPS, now=NOW)
    assert len({s.kind for s in out}) >= 12
    for s in out:
        assert s.analyzer == "cookies" and s.kind.startswith("cookies.")
        assert s.severity in ("info", "low", "medium")
        assert "vulnerab" not in s.title.lower() and "exploit" not in s.title.lower()
        assert s.detail["class"] in COOKIE_CLASSES
        assert all(ref.startswith("https://") for ref in s.references)
        json.dumps(s.to_dict())


def test_output_is_deterministic_and_sorted_by_priority():
    first = analyze_cookies(_noisy_batch(), url=HTTPS, now=NOW)
    second = analyze_cookies(_noisy_batch(), url=HTTPS, now=NOW)
    assert _dump(first) == _dump(second)
    ranks = [(-s.rank, -s.confidence) for s in first]
    assert ranks == sorted(ranks)
    assert len({(s.kind, s.location) for s in first}) == len(first)


def test_hostile_cookie_name_is_clipped_and_printable_in_output():
    name = "<script>alert(1)</script>" + "A" * 5000
    out = analyze_cookies([f"{name}_session=x; Secure; HttpOnly; SameSite=Lax",
                           "se\tss\u202eion=abc"], url=HTTPS)
    assert out
    for s in out:
        assert len(s.title) < 300 and len(s.location) < 120 and len(s.detail["cookie"]) <= 128
        assert s.title.isprintable() and s.location.isprintable()


def test_unicode_and_surrogate_values_do_not_crash():
    out = analyze_cookies(["sid=\ud800\udfff\u0000x", "sid=\u00e9\u4e2d\U0001f512" * 3,
                           "sess=%ff%fe%00%zz; Domain=\u00fc.example", b"sid=\xff\xfe\xfd"], url=HTTPS)
    assert out and all(isinstance(s, Signal) for s in out)
    _dump(out).encode("utf-8", "replace")


# --------------------------------------------------------------------- performance

def test_hostile_megabyte_inputs_finish_quickly():
    mb = 1_000_000
    shapes = [
        "a=" + "x" * mb,
        ";" * mb,
        "=;" * (mb // 2),
        "a=b" + ";x=y" * (mb // 4),
        "a=b\n" * (mb // 4),
        "\n" * mb,
        "sid=" + "%" * mb,
        "token=eyJ" + "A" * mb + ".eyJ" + "A" * 100 + ".",
        "token=" + "eyJhbGciOiJub25lIn0." * (mb // 20),
        "sid=x; Expires=" + "1:1:1 Jan 1 " * (mb // 12),
        "sid=x; Max-Age=" + "9" * mb,
        "PHPSESSID=" + "rO0AB" * (mb // 5),
        "a:1:{" * (mb // 5),
        "\x00" * mb,
    ]
    start = time.perf_counter()
    for shape in shapes:
        analyze_cookies([shape], url=HTTPS, now=NOW)
        parse_set_cookie(shape)
        parse_cookie_header(shape)
    many = analyze_cookies([("s%d=" % i) + ";a=b" * 4000 for i in range(500)], url=HTTPS)
    elapsed = time.perf_counter() - start
    assert len(many) == 500
    assert elapsed < 2.0, f"hostile inputs took {elapsed:.2f}s"
