"""Tests for raven.reqlab.cookie_editor: the offline cookie workbench."""
import pytest

from raven.reqlab import cookie_editor as ck
from raven.reqlab.cookie_editor import (
    BuildResult,
    CookiePair,
    CookieResult,
    KNOWN_ATTRIBUTES,
    MAX_ATTRIBUTES,
    MAX_COOKIES,
    MAX_PAIRS,
    MAX_VALUE_CHARS,
    NOTE_KINDS,
    SetCookie,
    SetCookieResult,
    build_cookie,
    build_set_cookie,
    parse_cookie,
    parse_set_cookie,
)

# Credential-shaped values are assembled from pieces so no literal looks real.
SECRET_SESSION = "s" + "%3D" + "abcd1234" * 6
SECRET_JWT = "eyJ" + "A1b2C3d4" * 8
SECRET_TOKEN = "tok" + "en_" + "Z9y8" * 8


def note_kinds(result):
    return {item.split(":", 1)[0] for item in result.notes}


# --------------------------------------------------------------------------- parse_set_cookie: happy path

def test_parse_set_cookie_full_attributes():
    r = parse_set_cookie("sid=abc123; Domain=example.com; Path=/app; Expires=Wed, 09 Jun 2027 10:18:14 GMT; "
                         "Max-Age=3600; Secure; HttpOnly; SameSite=Lax; Priority=High")
    assert isinstance(r, SetCookieResult)
    assert len(r.cookies) == 1
    c = r.cookies[0]
    assert (c.name, c.value) == ("sid", "abc123")
    assert c.domain == "example.com"
    assert c.path == "/app"
    assert c.expires == "Wed, 09 Jun 2027 10:18:14 GMT"
    assert c.max_age == "3600"
    assert c.secure is True
    assert c.http_only is True
    assert c.same_site == "Lax"
    assert c.priority == "High"


def test_parse_set_cookie_keeps_attribute_order_and_case():
    c = parse_set_cookie("x=1; httponly; Path=/; SECURE").cookies[0]
    assert c.attributes == (("httponly", None), ("Path", "/"), ("SECURE", None))
    # typed accessors are case-insensitive
    assert c.secure is True and c.http_only is True


def test_parse_set_cookie_strips_prefix():
    c = parse_set_cookie("Set-Cookie: a=b; Secure").cookies[0]
    assert (c.name, c.value) == ("a", "b")
    assert c.secure is True


def test_parse_set_cookie_accepts_bytes():
    c = parse_set_cookie(b"a=b; Secure; HttpOnly").cookies[0]
    assert (c.name, c.value) == ("a", "b")


def test_parse_set_cookie_multiple_lines_as_list():
    r = parse_set_cookie(["a=1; Secure", "b=2; HttpOnly"])
    assert [(c.name, c.value) for c in r.cookies] == [("a", "1"), ("b", "2")]


def test_parse_set_cookie_multiple_lines_in_one_string():
    r = parse_set_cookie("a=1; Secure\nb=2; HttpOnly")
    assert [c.name for c in r.cookies] == ["a", "b"]


def test_parse_set_cookie_duplicate_attribute_last_wins():
    r = parse_set_cookie("x=1; Path=/a; Path=/b")
    assert r.cookies[0].path == "/b"
    assert "duplicate-attribute" in note_kinds(r)


def test_parse_set_cookie_unknown_attribute_kept():
    c = parse_set_cookie("x=1; Partitioned; Foo=bar").cookies[0]
    assert ("Partitioned", None) in c.attributes
    assert ("Foo", "bar") in c.attributes


# --------------------------------------------------------------------------- hygiene review notes

def test_hygiene_bare_cookie_flags_missing_secure_and_httponly():
    c = parse_set_cookie("sid=abc").cookies[0]
    kinds = {n.split(":", 1)[0] for n in c.notes}
    assert "no-secure" in kinds
    assert "no-httponly" in kinds


def test_hygiene_clean_cookie_has_no_hygiene_notes():
    c = parse_set_cookie("sid=abc; Secure; HttpOnly; SameSite=Strict; Path=/app").cookies[0]
    kinds = {n.split(":", 1)[0] for n in c.notes}
    assert not (kinds & {"no-secure", "no-httponly", "samesite-none-insecure", "broad-domain", "broad-path"})


def test_hygiene_samesite_none_without_secure():
    c = parse_set_cookie("sid=abc; SameSite=None").cookies[0]
    assert "samesite-none-insecure" in {n.split(":", 1)[0] for n in c.notes}


def test_hygiene_samesite_none_with_secure_is_fine():
    c = parse_set_cookie("sid=abc; SameSite=None; Secure").cookies[0]
    assert "samesite-none-insecure" not in {n.split(":", 1)[0] for n in c.notes}


def test_hygiene_broad_domain_and_path():
    c = parse_set_cookie("sid=abc; Domain=example.com; Path=/").cookies[0]
    kinds = {n.split(":", 1)[0] for n in c.notes}
    assert "broad-domain" in kinds
    assert "broad-path" in kinds


def test_hygiene_no_domain_no_broad_domain_note():
    c = parse_set_cookie("sid=abc; Path=/narrow; Secure; HttpOnly").cookies[0]
    assert "broad-domain" not in {n.split(":", 1)[0] for n in c.notes}
    assert "broad-path" not in {n.split(":", 1)[0] for n in c.notes}


# --------------------------------------------------------------------------- parse_set_cookie: structure notes

@pytest.mark.parametrize("line,kind", [
    ("novalue", "no-separator"),
    ("=justvalue", "empty-name"),
    ('q="quoted"', "quoted-value"),
    ("x=1; Secure=yes", "flag-with-value"),
    ("x=1; Domain", "attribute-without-value"),
    ("x=1; ; Secure", "empty-attribute"),
])
def test_parse_set_cookie_structure_notes(line, kind):
    assert kind in note_kinds(parse_set_cookie(line))


def test_parse_set_cookie_note_kinds_are_declared():
    r = parse_set_cookie(["novalue; Secure=x; Domain; ; Dupe=1; Dupe=2; Weird", "=v"])
    assert note_kinds(r) <= NOTE_KINDS


# --------------------------------------------------------------------------- caps

def test_parse_set_cookie_count_cap():
    r = parse_set_cookie(["n%d=v" % i for i in range(MAX_COOKIES + 25)])
    assert len(r.cookies) == MAX_COOKIES
    assert "input-truncated" in note_kinds(r)


def test_parse_set_cookie_attribute_cap():
    line = "x=1; " + "; ".join("a%d=1" % i for i in range(MAX_ATTRIBUTES + 10))
    r = parse_set_cookie(line)
    assert len(r.cookies[0].attributes) == MAX_ATTRIBUTES
    assert "attributes-truncated" in note_kinds(r)


def test_parse_set_cookie_value_byte_cap():
    r = parse_set_cookie("x=" + "A" * (MAX_VALUE_CHARS + 50))
    assert len(r.cookies[0].value) == MAX_VALUE_CHARS
    assert "value-truncated" in note_kinds(r)


# --------------------------------------------------------------------------- defensive junk input

@pytest.mark.parametrize("junk", [None, 12345, {"a": "b"}, object()])
def test_parse_set_cookie_never_raises(junk):
    r = parse_set_cookie(junk)
    assert isinstance(r, SetCookieResult)
    assert note_kinds(r) <= NOTE_KINDS


def test_parse_set_cookie_empty_input_note():
    assert "empty-input" in note_kinds(parse_set_cookie(""))
    assert "empty-input" in note_kinds(parse_set_cookie(None))


@pytest.mark.parametrize("junk", [None, 999, {"a": "b"}, object()])
def test_parse_cookie_never_raises(junk):
    r = parse_cookie(junk)
    assert isinstance(r, CookieResult)
    assert note_kinds(r) <= NOTE_KINDS


# --------------------------------------------------------------------------- parse_cookie

def test_parse_cookie_basic_pairs():
    r = parse_cookie("sid=abc; theme=dark; lang=en")
    assert isinstance(r, CookieResult)
    assert [(p.name, p.value) for p in r.pairs] == [("sid", "abc"), ("theme", "dark"), ("lang", "en")]
    assert r.notes == ()


def test_parse_cookie_strips_prefix_and_ows():
    r = parse_cookie("Cookie: a=1;  b=2 ")
    assert [(p.name, p.value) for p in r.pairs] == [("a", "1"), ("b", "2")]


def test_parse_cookie_keeps_duplicate_names():
    r = parse_cookie("a=1; a=2")
    assert [(p.name, p.value) for p in r.pairs] == [("a", "1"), ("a", "2")]


def test_parse_cookie_pair_without_separator():
    r = parse_cookie("flag; a=1")
    assert "no-separator" in note_kinds(r)
    assert r.pairs[0] == CookiePair(name="flag", value="")


def test_parse_cookie_empty_header():
    assert "empty-input" in note_kinds(parse_cookie("Cookie: "))


# --------------------------------------------------------------------------- build_cookie

@pytest.mark.parametrize("pairs", [
    [("sid", "abc"), ("theme", "dark")],
    [CookiePair("sid", "abc"), CookiePair("theme", "dark")],
    [{"name": "sid", "value": "abc"}, {"name": "theme", "value": "dark"}],
    {"sid": "abc", "theme": "dark"},
])
def test_build_cookie_from_shapes(pairs):
    r = build_cookie(pairs)
    assert isinstance(r, BuildResult)
    assert r.header == "sid=abc; theme=dark"


def test_build_cookie_skips_empty_name():
    r = build_cookie([("", "v"), ("ok", "1")])
    assert r.header == "ok=1"
    assert "empty-name" in note_kinds(r)


def test_build_cookie_ignores_junk():
    r = build_cookie(12345)
    assert r.header == ""
    assert "input-ignored" in note_kinds(r)


# --------------------------------------------------------------------------- build_set_cookie

def test_build_set_cookie_from_name_value_and_attributes_dict():
    r = build_set_cookie("sid", "abc", {"Domain": "example.com", "Path": "/",
                                        "Secure": True, "HttpOnly": True, "SameSite": "Strict"})
    assert r.header == "sid=abc; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Strict"


def test_build_set_cookie_false_attribute_is_omitted():
    r = build_set_cookie("sid", "abc", {"Secure": True, "HttpOnly": False})
    assert r.header == "sid=abc; Secure"


def test_build_set_cookie_from_mapping():
    r = build_set_cookie({"name": "sid", "value": "abc", "attributes": {"Secure": True}})
    assert r.header == "sid=abc; Secure"


def test_build_set_cookie_empty_name_builds_nothing():
    r = build_set_cookie("", "abc")
    assert r.header == ""
    assert "empty-name" in note_kinds(r)


def test_build_set_cookie_ignores_junk_attributes():
    r = build_set_cookie("sid", "abc", "not-a-mapping")
    assert r.header == "sid=abc"
    assert "input-ignored" in note_kinds(r)


# --------------------------------------------------------------------------- round trips

CANON_LINES = [
    "sid=abc123; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax",
    "a=b",
    "token=xyz; Max-Age=0",
    "k=v; Path=/app; HttpOnly",
]


@pytest.mark.parametrize("line", CANON_LINES)
def test_set_cookie_round_trip_exact(line):
    parsed = parse_set_cookie(line)
    rebuilt = build_set_cookie(parsed.cookies[0])
    assert rebuilt.header == line
    # parsing the rebuilt line yields an identical cookie object
    assert parse_set_cookie(rebuilt.header).cookies[0] == parsed.cookies[0]


@pytest.mark.parametrize("header", ["sid=abc", "a=1; b=2; c=3"])
def test_cookie_round_trip_exact(header):
    parsed = parse_cookie(header)
    assert build_cookie(parsed.pairs).header == header


# --------------------------------------------------------------------------- determinism / order independence

def test_parse_is_deterministic():
    line = ["a=1; Secure", "b=2; HttpOnly; Domain=x.test", "c=3"]
    assert parse_set_cookie(line) == parse_set_cookie(line)


def test_parse_preserves_cookie_order():
    r = parse_set_cookie(["z=1", "a=2", "m=3"])
    assert [c.name for c in r.cookies] == ["z", "a", "m"]


# --------------------------------------------------------------------------- neutral wording

def test_no_verdict_words_in_notes():
    r = parse_set_cookie("sid=abc; Domain=example.com; Path=/; SameSite=None")
    everything = " ".join(r.notes) + " " + " ".join(n for c in r.cookies for n in c.notes)
    low = everything.lower()
    assert "vulnerable" not in low
    assert "exploitable" not in low


# --------------------------------------------------------------------------- redaction / no secret leakage

def test_value_is_masked_in_to_dict_by_default():
    c = parse_set_cookie("sid=" + SECRET_SESSION + "; Secure").cookies[0]
    masked = c.to_dict()
    assert SECRET_SESSION not in str(masked)
    assert c.to_dict(redact=False)["value"] == SECRET_SESSION
    # the dataclass field keeps the real value so it can be rebuilt
    assert c.value == SECRET_SESSION


def test_secret_value_never_appears_in_notes():
    r = parse_set_cookie("sid=" + SECRET_JWT)   # bare cookie -> hygiene notes fire
    joined = " ".join(r.notes) + " " + " ".join(n for co in r.cookies for n in co.notes)
    assert SECRET_JWT not in joined


def test_request_cookie_value_masked_in_to_dict():
    p = parse_cookie("auth=" + SECRET_TOKEN).pairs[0]
    assert SECRET_TOKEN not in str(p.to_dict())
    assert p.to_dict(redact=False)["value"] == SECRET_TOKEN


# --------------------------------------------------------------------------- control-char / injection safety

def test_control_characters_removed_on_parse():
    # A NUL (and a bare CR) embedded in one line are stripped and noted; a real
    # newline instead would split the input into separate Set-Cookie lines.
    r = parse_set_cookie("sid=ab\x00cd\r; Secure")
    assert "control-characters" in note_kinds(r)
    assert r.cookies[0].value == "abcd"


def test_built_headers_carry_no_line_breaks():
    r = build_set_cookie("sid", "a\r\nb", {"Path": "/\n"})
    assert "\r" not in r.header and "\n" not in r.header
    assert "control-characters" in note_kinds(r)
    r2 = build_cookie([("a", "1\r\n2")])
    assert "\r" not in r2.header and "\n" not in r2.header


# --------------------------------------------------------------------------- module surface

def test_public_surface():
    assert KNOWN_ATTRIBUTES == {"secure", "httponly", "domain", "path", "expires",
                                "max-age", "samesite", "priority"}
    for name in ("parse_set_cookie", "parse_cookie", "build_cookie", "build_set_cookie"):
        assert callable(getattr(ck, name))
    assert set(ck.__all__) <= set(dir(ck))
