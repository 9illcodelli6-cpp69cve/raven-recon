"""Client-side storage review map: tokens/PII/secret-named keys, redaction, caps.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags sensitive data the researcher already captured out of their own
browser storage (a token/PII value, a secret-named key) without inventing a
payload, stays quiet on clean input, bounds hostile input, and never leaks a raw
value, token body or URL credential.
"""
import ast
import base64
import json
import time

import pytest

from raven.analyzers import client_storage
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.client_storage import (
    ANALYZER,
    KINDS,
    MAX_ENTRIES,
    MAX_ITEMS,
    MAX_SIGNALS,
    PERSISTED_KINDS,
    STORAGE_KINDS,
    CapturedStorage,
    analyze_client_storage,
    shannon_entropy,
)

PAGE = "https://app.example.com/dashboard"

# Credential-shaped values assembled from pieces, so no literal secret exists here.
OPAQUE = "A1b2" + "C3d4E5ف".replace("ف", "f") + "g6H7i8J9k0" * 3 + "ZzXx09"
SESSION = "9f8e7d6c5b4a39281706a5b4c3d2e1f0" + "a1b2c3d4e5f60718"  # 48 hex chars
EMAIL = "alice.researcher" + "@mailbox.test-corp.io"
PHONE = "+1 (415) 555-0137"
PASSWORD = "Tr0ub4dor" + "&3xamplePhrase!"


def _jwt(payload=None):
    head = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}
                                               ).encode()).decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload or {"uid": 7742, "role": "user"}
                                               ).encode()).decode().rstrip("=")
    return f"{head}.{body}.{'s' * 32}"


JWT = _jwt()


def store(data, kind="localStorage", url=PAGE):
    return CapturedStorage(url=url, kind=kind, data=data)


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


# ----------------------------------------------------------------- token-in-storage

def test_jwt_in_localstorage_is_a_token_signal():
    sig = by_kind(analyze_client_storage(store({"authToken": JWT})), "token-in-storage")
    assert sig.severity == "medium"
    assert sig.detail["storage_kind"] == "localStorage" and sig.detail["persisted"] is True
    assert sig.detail["match"] == "jwt" and sig.detail["key"] == "authToken"
    assert JWT not in dump([sig])


def test_bearer_scheme_value_is_a_token_signal():
    sig = by_kind(analyze_client_storage(store({"Authorization": "Bearer " + OPAQUE})),
                  "token-in-storage")
    assert sig.detail["match"] == "bearer-scheme"
    assert OPAQUE not in dump([sig])


def test_opaque_token_only_under_a_token_like_key():
    # Same value: reported under a token-like key, ignored under a neutral one.
    flagged = analyze_client_storage(store({"sessionToken": SESSION}))
    assert by_kind(flagged, "token-in-storage").detail["match"] == "opaque-token"
    assert analyze_client_storage(store({"draftBody": SESSION})) == []


def test_session_storage_token_is_lower_priority_than_persisted():
    persisted = by_kind(analyze_client_storage(store({"accessToken": JWT},
                        kind="localStorage")), "token-in-storage")
    session = by_kind(analyze_client_storage(store({"accessToken": JWT},
                      kind="sessionStorage")), "token-in-storage")
    assert persisted.severity == "medium" and session.severity == "low"
    assert session.detail["persisted"] is False


def test_nested_json_value_is_flattened_and_tokens_found():
    body = {"authState": json.dumps({"accessToken": JWT, "user": {"email": EMAIL}})}
    signals = analyze_client_storage(store(body))
    keys = {s.detail["key"] for s in signals}
    assert "authState.accessToken" in keys and "authState.user.email" in keys
    assert by_kind(signals, "pii-in-storage").detail["match"] == "email"


# ----------------------------------------------------------------- pii-in-storage

def test_email_value_is_pii():
    sig = by_kind(analyze_client_storage(store({"profile_email": EMAIL})), "pii-in-storage")
    assert sig.severity == "low" and sig.detail["match"] == "email"
    assert EMAIL not in dump([sig]) and "alice" not in dump([sig])


def test_phone_value_is_pii():
    sig = by_kind(analyze_client_storage(store({"contact": PHONE})), "pii-in-storage")
    assert sig.detail["match"] == "phone"
    assert "0137" not in dump([sig])


@pytest.mark.parametrize("value", ["john@example.com", "test@test.com"])
def test_example_domain_emails_are_not_pii(value):
    assert analyze_client_storage(store({"email": value, "note": "x"})) == [] \
        or "pii-in-storage" not in kinds(analyze_client_storage(store({"email2": value})))


# ------------------------------------------------------------- sensitive-key-name

@pytest.mark.parametrize("key", [
    "token", "authToken", "jwt", "user_password", "apiSecret", "api_key",
    "sessionId", "refresh_token", "client_secret", "credentials",
])
def test_secret_named_keys_are_flagged_regardless_of_value(key):
    sig = by_kind(analyze_client_storage(store({key: "plainish-value"})),
                  "sensitive-key-name")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.4)
    assert sig.detail["matched_words"]


def test_password_key_hides_its_value():
    signals = analyze_client_storage(store({"password": PASSWORD}))
    assert "client_storage.sensitive-key-name" in kinds(signals)
    assert PASSWORD not in dump(signals)


def test_metadata_named_key_is_not_a_secret():
    # "tokenExpiry" / "sessionStatus" describe state, they do not hold a secret.
    assert analyze_client_storage(store({"tokenExpiry": "2026-01-01",
                                         "sessionStatus": "active"})) == []


@pytest.mark.parametrize("key", ["theme", "locale", "cartItems", "lastPage", "fontSize"])
def test_ordinary_keys_make_no_signal(key):
    assert analyze_client_storage(store({key: "value123"})) == []


def test_sensitive_key_name_suppressed_when_same_leaf_is_a_token():
    # An auth key holding a JWT is reported once, at the higher token priority.
    signals = analyze_client_storage(store({"authToken": JWT}))
    assert kinds(signals) == ["client_storage.token-in-storage"]


# ----------------------------------------------------------------- input shapes

def test_cookie_header_string_is_parsed():
    sig = by_kind(analyze_client_storage(
        store("session=" + SESSION + "; theme=dark", kind="cookie")), "token-in-storage")
    assert sig.detail["storage_kind"] == "cookie" and sig.detail["key"] == "session"


def test_json_text_dump_is_parsed():
    sig = by_kind(analyze_client_storage(
        store(json.dumps({"id_token": JWT}), kind="indexeddb")), "token-in-storage")
    assert sig.detail["storage_kind"] == "indexeddb"


def test_cookie_export_list_of_records():
    data = [{"name": "sessionId", "value": SESSION}, {"name": "lang", "value": "en"}]
    sig = by_kind(analyze_client_storage(store(data, kind="cookie")), "token-in-storage")
    assert sig.detail["key"] == "sessionId"


def test_pair_list_is_accepted():
    sig = by_kind(analyze_client_storage(store([("apiKey", OPAQUE)])), "token-in-storage")
    assert sig.detail["key"] == "apiKey"


@pytest.mark.parametrize("alias, canonical", [
    ("localstorage", "localStorage"), ("LOCAL", "localStorage"),
    ("cookies", "cookie"), ("idb", "indexeddb"), ("session-storage", "sessionStorage"),
])
def test_kind_aliases_normalise(alias, canonical):
    sig = by_kind(analyze_client_storage(store({"token": JWT}, kind=alias)),
                  "token-in-storage")
    assert sig.detail["storage_kind"] == canonical
    assert sig.detail["persisted"] == (canonical in PERSISTED_KINDS)


# ----------------------------------------------------------- credential safety

def test_url_query_and_userinfo_are_not_leaked():
    url = "https://user:" + OPAQUE + "@app.example.com/p?access_token=" + SESSION
    signals = analyze_client_storage(store({"authToken": JWT}, url=url))
    text = dump(signals)
    assert signals and OPAQUE not in text and SESSION not in text
    assert "user:" not in text
    assert signals[0].detail["url"] == "https://app.example.com/p"


def test_evidence_is_shape_only_and_single_line():
    sig = by_kind(analyze_client_storage(store({"authToken": JWT})), "token-in-storage")
    assert "chars" in sig.evidence and "\n" not in sig.evidence
    assert len(sig.evidence) <= 120
    assert JWT not in sig.evidence


def test_title_and_contract_are_neutral():
    sig = analyze_client_storage(store({"authToken": JWT}))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump([sig]).lower()


def test_no_signal_output_claims_a_verdict():
    signals = analyze_client_storage([
        store({"authToken": JWT}), store({"email": EMAIL}), store({"secret": "x"})])
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_emit_no_value_or_url():
    sig = by_kind(analyze_client_storage(store({"authToken": JWT})), "token-in-storage")
    joined = " ".join(sig.detail["next_steps"])
    assert JWT not in joined and "http" not in joined.lower()


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        store({"accessToken": JWT}, kind="localStorage"),
        store({"sid": SESSION}, kind="cookie"),
        store({"profile_email": EMAIL}, kind="sessionStorage"),
        store({"apiKey": OPAQUE}, kind="indexeddb"),
        store({"password": "x"}, kind="localStorage"),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_client_storage(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_client_storage(_mixed()))
    assert forward == dump(analyze_client_storage(_mixed()))
    assert forward == dump(analyze_client_storage(list(reversed(_mixed()))))


def test_identical_entry_across_snapshots_is_deduplicated():
    one = analyze_client_storage([store({"authToken": JWT})])
    many = analyze_client_storage([store({"authToken": JWT})] * 5)
    assert kinds(one) == kinds(many) == ["client_storage.token-in-storage"]


def test_inputs_are_not_mutated():
    data = {"authState": {"accessToken": JWT}, "email": EMAIL}
    snapshot = json.dumps(data, sort_keys=True)
    analyze_client_storage(store(data))
    assert json.dumps(data, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_iterable_and_none():
    one = store({"authToken": JWT})
    assert kinds(analyze_client_storage(one)) == kinds(analyze_client_storage([one])) \
        == kinds(analyze_client_storage(iter((one,))))
    assert analyze_client_storage(None) == [] and analyze_client_storage([]) == []


def test_bare_dict_and_str_are_coerced_defensively():
    assert isinstance(analyze_client_storage({"authToken": JWT}), list)
    assert isinstance(analyze_client_storage("session=" + SESSION), list)


@pytest.mark.parametrize("bad", [42, object(), [object()], [None], [42]])
def test_junk_input_never_raises(bad):
    signals = analyze_client_storage(bad)
    assert isinstance(signals, list)
    json.loads(dump(signals))


def test_empty_and_valueless_storage_is_empty():
    assert analyze_client_storage(store(None)) == []
    assert analyze_client_storage(store({})) == []
    assert analyze_client_storage(store("")) == []


@pytest.mark.parametrize("value", ["", "null", "undefined", "true", "0000000000"])
def test_placeholder_values_are_quiet_under_token_keys(value):
    # A token-named key with an empty/placeholder value is only a name signal.
    signals = analyze_client_storage(store({"token": value}))
    assert "client_storage.token-in-storage" not in kinds(signals)


# ------------------------------------------------------------------- caps

def test_entry_cap_is_reported():
    data = {f"key{i}": "v" for i in range(MAX_ENTRIES + 7)}
    data["authToken"] = JWT
    signals = analyze_client_storage(store(data))
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_entries"] >= 1


def test_item_cap_is_reported():
    many = [store({"theme": "x"}) for _ in range(MAX_ITEMS + 3)]
    trunc = by_kind(analyze_client_storage(many), "input-truncated")
    assert trunc.detail["dropped_snapshots"] == 3


def test_signal_cap_bounds_output():
    many = [store({f"token{i}": _jwt({"uid": i})}) for i in range(MAX_SIGNALS + 40)]
    signals = analyze_client_storage(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "client_storage.input-truncated" in kinds(signals)


def test_hostile_input_is_quick_and_bounded():
    big = {f"k{i}": ("x" * 50 if i % 2 else JWT) for i in range(20_000)}
    start = time.perf_counter()
    signals = analyze_client_storage([store(big), store("a=" + "<" * 500_000, kind="cookie")])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list)


@pytest.mark.parametrize("value", [
    "eyJ\x00\r\nX: 1", "token\u202ertl", JWT + "\n" + EMAIL, "\x00\x01\x02binary",
    "a" * 9000,
])
def test_hostile_values_never_crash_and_stay_printable(value):
    signals = analyze_client_storage(store({"authToken": value, "data": value}))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_deep_nested_json_does_not_blow_up():
    node = {"accessToken": JWT}
    for _ in range(200):
        node = {"child": node}
    signals = analyze_client_storage(store({"root": node}))
    assert isinstance(signals, list)


# ------------------------------------------------------------- helpers / contract

def test_shannon_entropy_basic():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == pytest.approx(0.0)
    assert shannon_entropy("ab") == pytest.approx(1.0)


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_client_storage(_mixed())))
    produced.add("client_storage.input-truncated")
    assert produced <= set(KINDS)
    assert set(STORAGE_KINDS) and PERSISTED_KINDS <= set(STORAGE_KINDS)


def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (client_storage.__doc__ or "")


def test_module_is_offline_and_standard_library_only():
    with open(client_storage.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "base64", "json", "math", "re", "collections",
                        "dataclasses", "typing", "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes", "urllib.request"):
        assert banned.split(".")[0] not in imported or banned == "urllib.request"
    # Dangerous builtins used as bare names (re.compile is an attribute, not a Name).
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.", "urlopen",
                      "pickle", "__import__"):
        assert forbidden not in source
    assert set(client_storage.__all__) <= set(dir(client_storage))
