"""Identifier classifier: kinds, decoded facts, redaction, hostile input, determinism."""
import base64
import json
import time
from datetime import datetime, timezone

import pytest

from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.id_patterns import (
    KINDS,
    MAX_SAMPLES,
    MAX_SIGNALS,
    PREDICTABILITY,
    ExtractionResult,
    IdentifierResult,
    SampleAnalysis,
    Summary,
    analyze_samples,
    classify_identifier,
    extract_identifiers,
    summarize,
    to_signals,
)
from raven.importers.base import ImportedRequest

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
TWITTER_EPOCH_MS = 1288834974657

# RFC 9562 test vectors, all for 2022-02-22T19:22:22Z.
UUID_V1 = "c232ab00-9414-11ec-b3c8-9f6bdeced846"
UUID_V6 = "1ec9414c-232a-6b00-b3c8-9f6bdeced846"
UUID_V7 = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"
UUID_V4 = "3f2b8c1e-6d4a-4e9b-9a57-0c1d2e3f4a5b"
UUID_V3 = "5df41881-3aed-3515-88a7-2f4a814cf09e"
UUID_V5 = "2ed6657d-e927-568b-95e1-2665a8aea6a2"
RFC_TIME = "2022-02-22T19:22:22.000Z"

BANNED_WORDS = ("vulnerable", "exploitable", "confirmed", "guessable", "can be guessed")


def ms_of(year, month, day, hour=0, minute=0, second=0):
    moment = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    return int(moment.timestamp()) * 1000


def make_ulid(ms, tail="TSV4RRFFQ69G5FAV"):
    head = ""
    for _ in range(10):
        ms, digit = divmod(ms, 32)
        head = CROCKFORD[digit] + head
    return head + tail


def make_objectid(ms, rest="bcf86cd799439011"):
    return "%08x" % (ms // 1000) + rest


def make_snowflake(ms, worker=5, sequence=7, epoch=TWITTER_EPOCH_MS):
    return str(((ms - epoch) << 22) | (worker << 12) | sequence)


def make_ksuid(ms, payload=0x1234567890ABCDEF1234567890ABCDEF):
    number = (((ms // 1000) - 1_400_000_000) << 128) | payload
    out = ""
    for _ in range(27):
        number, digit = divmod(number, 62)
        out = BASE62[digit] + out
    return out


def make_uuid7(ms, tail="7cc3-98c4-dc0c0c07398f"):
    head = "%012x" % ms
    return head[:8] + "-" + head[8:] + "-" + tail


def b64url(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def fake_jwt(marker="private-claim-marker"):
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}))
    payload = b64url(json.dumps({"sub": "1042", "note": marker}))
    return header + "." + payload + "." + "s" * 43


def fake_keys():
    return [
        "sk_" "live_" + "a1B2" * 6,
        "gh" "p_" + "Zx9" * 12,
        "AK" + "IA" + "1234567890ABCDEF",
        "xox" "b-" + "1234567890-" + "abcdefghijkl",
        "AI" + "za" + "Sy" + "D" * 33,
    ]


def dump(obj):
    return json.dumps(obj.to_dict(), sort_keys=True, ensure_ascii=False)


CORPUS = [
    "42", "1700000000", "9" * 41, "-7", UUID_V1, UUID_V4, UUID_V6, UUID_V7, UUID_V3, UUID_V5,
    "00000000-0000-0000-0000-000000000000", "01ARZ3NDEKTSV4RRFFQ69G5FAV",
    "507f1f77bcf86cd799439011", "1541815603606036480", "0ujtsYcgvSTl8PAuAdqWYSMnLOv",
    "V1StGXR8_Z5jdHi6B-myT", "d41d8cd98f00b204e9800998ecf8427e", "k8dWz9", "my-first-post",
    "someone@example.test", "", "two words", "getUserName", b64url('{"id":1}') + "A" * 0,
]


# --------------------------------------------------------------------------- integers


def test_small_integer_is_sequential_looking_with_limits():
    result = classify_identifier("1042")
    assert isinstance(result, IdentifierResult)
    assert (result.kind, result.predictability) == ("integer", "sequential")
    assert result.facts["magnitude"] == "small"
    assert result.notes and result.measured
    assert result.display == "1042" and result.masked is False


def test_python_int_and_string_classify_the_same():
    assert classify_identifier(1042).to_dict() == classify_identifier("1042").to_dict()


def test_large_integer_reports_unix_time_candidates_without_claiming_order():
    seconds = classify_identifier("1700000000")
    millis = classify_identifier("1700000000000")
    assert seconds.kind == millis.kind == "integer"
    assert seconds.predictability == millis.predictability == "unknown"
    assert seconds.facts["unix_seconds_candidate"] == "2023-11-14T22:13:20.000Z"
    assert millis.facts["unix_milliseconds_candidate"] == "2023-11-14T22:13:20.000Z"


def test_digit_run_longer_than_40_is_never_converted():
    result = classify_identifier("7" * 41)
    assert result.kind == "numeric-string"
    assert result.facts == {"digits": 41, "converted": False}
    assert classify_identifier("7" * 40).kind == "integer"


def test_huge_python_int_is_bounded_without_stringifying():
    result = classify_identifier(10 ** 5000)
    assert result.kind == "numeric-string" and result.facts["converted"] is False
    assert "0000" not in result.display


def test_negative_and_zero_padded_integers():
    assert classify_identifier("-7").predictability == "unknown"
    assert classify_identifier("000123").facts["leading_zeros"] is True


@pytest.mark.parametrize("value", ["\uff11\uff12\uff13", "\u00b2\u00b3", "12 34", "+12", "1_000", "0x1f", "1e5", "12.5"])
def test_integer_lookalikes_are_not_integers(value):
    assert classify_identifier(value).kind != "integer"


# --------------------------------------------------------------------------- UUID


def test_uuid_v4_is_random_looking():
    result = classify_identifier(UUID_V4)
    assert (result.kind, result.predictability) == ("uuid", "random-looking")
    assert result.facts["version"] == 4 and result.facts["variant"] == "rfc4122"
    assert result.epoch_ms is None


def test_uuid_v1_decodes_time_and_masks_node():
    result = classify_identifier(UUID_V1)
    assert result.predictability == "time-ordered"
    assert result.facts["timestamp"] == RFC_TIME
    assert result.facts["node_present"] is True
    assert "random" in result.facts["node_kind"]
    assert "9f6bdeced846" not in dump(result)
    assert result.display.endswith("*" * 12)


def test_uuid_v1_hardware_looking_node_is_reported_not_printed():
    result = classify_identifier("c232ab00-9414-11ec-b3c8-00163e5e6c00")
    assert "hardware" in result.facts["node_kind"]
    assert "00163e5e6c00" not in dump(result)


def test_uuid_v6_decodes_same_instant_as_v1():
    result = classify_identifier(UUID_V6)
    assert result.facts["version"] == 6 and result.facts["timestamp"] == RFC_TIME
    assert result.epoch_ms == classify_identifier(UUID_V1).epoch_ms
    assert "9f6bdeced846" not in dump(result)


def test_uuid_v7_decodes_time_for_vector_and_constructed_value():
    assert classify_identifier(UUID_V7).facts["timestamp"] == RFC_TIME
    built = classify_identifier(make_uuid7(ms_of(2024, 5, 6, 7, 8, 9) + 123))
    assert built.facts["timestamp"] == "2024-05-06T07:08:09.123Z"
    assert built.predictability == "time-ordered"


@pytest.mark.parametrize("value,version", [(UUID_V3, 3), (UUID_V5, 5)])
def test_uuid_name_based_versions_are_structured(value, version):
    result = classify_identifier(value)
    assert result.facts["version"] == version and result.facts["name_based"] is True
    assert result.predictability == "structured"


def test_uuid_nil_and_max():
    nil = classify_identifier("00000000-0000-0000-0000-000000000000")
    top = classify_identifier("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF")
    assert nil.facts["special"] == "nil" and top.facts["special"] == "max"
    assert nil.predictability == top.predictability == "structured"


@pytest.mark.parametrize("value", [UUID_V4.upper(), "urn:uuid:" + UUID_V4, "{" + UUID_V4 + "}", "  " + UUID_V4 + "\n"])
def test_uuid_accepted_spellings(value):
    result = classify_identifier(value)
    assert result.kind == "uuid" and result.display == UUID_V4


@pytest.mark.parametrize("value", [
    UUID_V4[:-1], UUID_V4 + "0", UUID_V4.replace("-", "_"), "g" + UUID_V4[1:],
    "3f2b8c1e6-d4a-4e9b-9a57-0c1d2e3f4a5b", "{" + UUID_V4, UUID_V4.replace("-", " "),
])
def test_uuid_lookalikes_are_not_uuids(value):
    assert classify_identifier(value).kind != "uuid"


def test_uuid_time_version_with_implausible_time_says_unknown():
    result = classify_identifier("ffffffff-ffff-7fff-bfff-ffffffffffff")
    assert result.kind == "uuid" and result.facts["timestamp"] == "unknown"
    assert result.predictability == "unknown" and result.epoch_ms is None


def test_uuid_non_rfc_variant_has_no_version():
    result = classify_identifier("3f2b8c1e-6d4a-4e9b-1a57-0c1d2e3f4a5b")
    assert result.facts == {"version": None, "variant": "ncs"}
    assert result.predictability == "unknown"


# --------------------------------------------------------------------------- ULID, ObjectId, Snowflake, KSUID


def test_ulid_decodes_timestamp():
    known = classify_identifier("01ARZ3NDEKTSV4RRFFQ69G5FAV")
    assert (known.kind, known.facts["timestamp"]) == ("ulid", "2016-07-30T23:54:10.259Z")
    built = classify_identifier(make_ulid(ms_of(2023, 1, 2, 3, 4, 5) + 678))
    assert built.facts["timestamp"] == "2023-01-02T03:04:05.678Z"
    assert built.predictability == "time-ordered"
    assert classify_identifier(make_ulid(ms_of(2023, 1, 2)).lower()).kind == "ulid"


@pytest.mark.parametrize("value", [
    "01ARZ3NDEKTSV4RRFFQ69G5FAI",       # I is not in the Crockford alphabet
    "81ARZ3NDEKTSV4RRFFQ69G5FAV",       # first character overflows 48 bits
    "01ARZ3NDEKTSV4RRFFQ69G5FA",        # 25 characters
    "7ZZZZZZZZZTSV4RRFFQ69G5FAV",       # year 10889
    "01ARZ3NDEKtsv4rrffq69g5fav",       # mixed case
])
def test_ulid_lookalikes_are_not_ulids(value):
    assert classify_identifier(value).kind != "ulid"


def test_objectid_decodes_time_and_reports_counter_presence_only():
    result = classify_identifier(make_objectid(ms_of(2021, 3, 4, 5, 6, 7)))
    assert (result.kind, result.predictability) == ("objectid", "time-ordered")
    assert result.facts["timestamp"] == "2021-03-04T05:06:07.000Z"
    assert result.facts["counter"].startswith("present")
    assert "439011" not in json.dumps(result.facts)
    assert classify_identifier("507f1f77bcf86cd799439011").facts["timestamp"] == "2012-10-17T21:13:27.000Z"


def test_24_hex_with_implausible_time_is_plain_hex():
    result = classify_identifier("00000001bcf86cd799439011")
    assert result.kind == "hex-string" and "timestamp" not in result.facts
    assert classify_identifier("507f1f77bcf86cd79943901").kind != "objectid"


def test_snowflake_lists_twitter_epoch_candidate():
    result = classify_identifier(make_snowflake(ms_of(2022, 6, 28, 16, 7, 40) + 105))
    assert (result.kind, result.predictability) == ("snowflake", "time-ordered")
    candidates = {c["epoch"]: c["timestamp"] for c in result.facts["timestamp_candidates"]}
    assert candidates["twitter"] == "2022-06-28T16:07:40.105Z"
    assert any("epoch" in note.lower() for note in result.notes)


def test_snowflake_with_no_plausible_epoch_says_unknown():
    value = make_snowflake(ms_of(2022, 6, 28))
    result = classify_identifier(value, now=datetime(2012, 1, 1))
    assert result.kind == "integer" and result.facts["snowflake_timestamp"] == "unknown"
    assert result.predictability == "unknown"
    assert classify_identifier(value, now=ms_of(2012, 1, 1) / 1000).kind == "integer"


def test_snowflake_length_bounds():
    assert classify_identifier("1" * 16).kind == "integer"
    assert classify_identifier("9" * 20).kind == "integer"
    assert classify_identifier(str(2 ** 63)).kind == "integer"


def test_ksuid_decodes_timestamp():
    known = classify_identifier("0ujtsYcgvSTl8PAuAdqWYSMnLOv")
    assert (known.kind, known.facts["timestamp"]) == ("ksuid", "2017-10-10T04:00:47.000Z")
    built = classify_identifier(make_ksuid(ms_of(2020, 2, 3, 4, 5, 6)))
    assert built.facts["timestamp"] == "2020-02-03T04:05:06.000Z"
    assert built.confidence < 0.7 and len(built.notes) >= 2


@pytest.mark.parametrize("value", ["z" * 27, "0ujtsYcgvSTl8PAuAdqWYSMnLO", "0ujtsYcgvSTl8PAuAdqWYSMnLO-"])
def test_ksuid_lookalikes_are_not_ksuids(value):
    assert classify_identifier(value).kind != "ksuid"


def test_ksuid_from_the_future_is_rejected_when_now_is_injected():
    value = make_ksuid(ms_of(2020, 2, 3))
    assert classify_identifier(value, now=datetime(2019, 1, 1, tzinfo=timezone.utc)).kind != "ksuid"
    assert classify_identifier(value, now=datetime(2021, 1, 1, tzinfo=timezone.utc)).kind == "ksuid"


# --------------------------------------------------------------------------- random, hex, base64, hashids


def test_nanoid_like_string_gets_entropy_estimate():
    result = classify_identifier("V1StGXR8_Z5jdHi6B-myT")
    assert (result.kind, result.predictability) == ("random-string", "random-looking")
    assert result.facts["alphabet_size"] == 64 and result.facts["entropy_bits_estimate"] == 126.0
    assert any("uniform" in note for note in result.notes)


def test_long_random_string_is_masked_in_display():
    value = "gT5" * 14
    result = classify_identifier(value)
    assert result.kind == "random-string" and result.masked is True
    assert value not in dump(result)


@pytest.mark.parametrize("length,shape", [(32, "md5"), (40, "sha1"), (64, "sha256"), (128, "sha512")])
def test_hex_digest_is_reported_by_shape_only(length, shape):
    value = ("9e107d9d372bb6826bd81d3542a419d6" * 4)[:length]
    result = classify_identifier(value)
    assert result.kind == "hex-digest" and result.facts["shape"] == shape + "-shaped"
    assert result.facts["shape_only"] is True and value not in dump(result)


def test_md5_shaped_value_notes_undashed_uuid_reading():
    result = classify_identifier(UUID_V4.replace("-", ""))
    assert result.kind == "hex-digest" and "UUID" in result.facts["also_consistent_with"]


def test_short_hex_string_and_bit_count():
    result = classify_identifier("deadbeef01")
    assert result.kind == "hex-string" and result.facts["bits"] == 40 and result.masked is False


def test_base64_json_reports_keys_and_kinds_with_values_redacted():
    inner = {"uid": 918273, "email": "private.person@example.test", "role": "member"}
    result = classify_identifier(b64url(json.dumps(inner)))
    assert (result.kind, result.predictability) == ("base64-data", "structured")
    assert result.facts["decoded"] == "json-object"
    assert result.facts["keys"] == ["email", "role", "uid"]
    assert result.facts["value_kinds"] == {"email": "email", "role": "slug", "uid": "integer"}
    assert result.facts["contains_identifier"] is True and result.facts["contains_email_like"] is True
    text = dump(result)
    assert "private.person" not in text and "918273" not in text and "member" not in text


def test_base64_text_reports_mask_not_content():
    value = base64.b64encode(b"account:4455667").decode()
    result = classify_identifier(value)
    assert result.kind == "base64-data" and result.facts["decoded"] == "text"
    assert result.facts["mask"] == "aaaaaaa:9999999"
    assert result.facts["contains_identifier"] is True
    assert "4455667" not in dump(result) and "account" not in dump(result)


def test_base64_json_array_shape():
    result = classify_identifier(b64url(json.dumps([UUID_V4, UUID_V7])))
    assert result.facts["decoded"] == "json-array" and result.facts["elements"] == 2
    assert result.facts["element_kinds"] == ["uuid"]


@pytest.mark.parametrize("value", [
    base64.b64encode(bytes(range(200, 230))).decode(),   # binary payload
    "YWJj",                                              # too short
    "YWJjZGVmZ2g=====",                                  # bad padding
    "YWJj*GVmZ2hp",                                      # outside both alphabets
])
def test_base64_lookalikes_are_not_decoded(value):
    assert classify_identifier(value).kind != "base64-data"


def test_hashid_like_is_shape_only_and_never_decoded():
    result = classify_identifier("k8dWz9")
    assert (result.kind, result.predictability) == ("hashid-like", "unknown")
    assert result.facts == {"shape_only": True, "decoded": False}
    assert any("Not decoded" in note for note in result.notes)


@pytest.mark.parametrize("value", ["oauth2", "sha256", "v2beta1", "getUserName", "abc123", "Users", "k8d"])
def test_hashid_lookalikes_are_left_unknown(value):
    assert classify_identifier(value).kind == "unknown"


# --------------------------------------------------------------------------- tokens, email, slug, junk


def test_jwt_shaped_value_is_a_token_and_not_decoded():
    token = fake_jwt()
    result = classify_identifier(token)
    assert result.kind == "jwt-shaped" and result.masked is True
    assert "token, not an identifier" in result.reason.lower()
    text = dump(result)
    assert token not in text and token[10:40] not in text
    assert "private-claim-marker" not in text and "HS256" not in text and "sub" not in result.facts


@pytest.mark.parametrize("index", range(5))
def test_credential_shaped_values_are_masked(index):
    secret = fake_keys()[index]
    result = classify_identifier(secret)
    assert result.kind == "credential-like" and result.masked is True
    assert secret not in dump(result) and secret[6:] not in dump(result)


def test_authorization_style_value_is_masked():
    secret = "Bearer " + "q7W" * 12
    result = classify_identifier(secret)
    assert result.kind == "credential-like" and secret[7:] not in dump(result)


def test_email_is_recognised_with_local_part_masked():
    result = classify_identifier("private.person+tag@mail.example.test")
    assert (result.kind, result.predictability) == ("email", "structured")
    assert result.facts["domain"] == "mail.example.test" and result.facts["plus_tag"] is True
    assert "private.person" not in dump(result)


@pytest.mark.parametrize("value", ["a@b", "@example.test", "a@@example.test", "a b@example.test", "a" * 65 + "@example.test"])
def test_email_lookalikes_are_not_emails(value):
    assert classify_identifier(value).kind != "email"


def test_slug_and_identifier_suffix():
    plain = classify_identifier("my-first-post")
    assert (plain.kind, plain.predictability) == ("slug", "structured")
    assert classify_identifier("my-first-post-48213").facts["suffix_kind"] == "integer"
    assert classify_identifier("profile").kind == "slug"


@pytest.mark.parametrize("value", ["", "   ", "\n\t"])
def test_empty_values(value):
    result = classify_identifier(value)
    assert result.kind == "empty" and result.predictability == "unknown"


@pytest.mark.parametrize("value", ["two words", "tab\there", "nul\x00byte", "../../etc/passwd", "<script>", "%00%0a", "\u00e9\u4e2d" * 10])
def test_junk_values_are_unknown_not_errors(value):
    assert classify_identifier(value).kind == "unknown"


@pytest.mark.parametrize("value", [None, True, 1.5, [], {}, object()])
def test_bad_value_types_raise_value_error(value):
    with pytest.raises(ValueError):
        classify_identifier(value)


@pytest.mark.parametrize("now", ["2024-01-01", True, float("nan"), float("inf"), 1e15, []])
def test_bad_now_raises_value_error(now):
    with pytest.raises(ValueError):
        classify_identifier("42", now=now)


def test_bytes_input_is_accepted():
    assert classify_identifier(UUID_V4.encode()).kind == "uuid"
    assert classify_identifier(b"\xff\xfe\x00").kind == "unknown"


def test_oversize_value_is_reported_and_masked():
    value = "Zq" * 50_000
    result = classify_identifier(value)
    assert result.kind == "unknown" and result.facts["oversize"] is True
    assert len(dump(result)) < 2000 and value[:100] not in dump(result)


def test_every_result_uses_known_labels_and_neutral_wording():
    for value in CORPUS + fake_keys() + [fake_jwt()]:
        result = classify_identifier(value)
        assert result.kind in KINDS and result.predictability in PREDICTABILITY
        assert result.reason and result.notes and result.measured
        lowered = dump(result).lower()
        assert not any(word in lowered for word in BANNED_WORDS)


def test_classification_is_deterministic_and_json_serialisable():
    first = [dump(classify_identifier(v)) for v in CORPUS]
    second = [dump(classify_identifier(v)) for v in CORPUS]
    assert first == second
    assert all(json.loads(text)["kind"] for text in first)


def test_no_clock_dependence_without_now():
    # A value dated 2090 is inside the fixed window, so the answer cannot depend on today.
    result = classify_identifier(make_ulid(ms_of(2090, 1, 1)))
    assert result.kind == "ulid" and result.facts["timestamp"].startswith("2090-01-01")
    assert classify_identifier(make_ulid(ms_of(2090, 1, 1)), now=datetime(2025, 1, 1)).kind != "ulid"


# --------------------------------------------------------------------------- extract_identifiers


def sample_request():
    url = ("https://user:pw-in-url@api.example.test/v1/users/1042/orders/" + UUID_V7 + ".json"
           "?account_id=77&page=2&q=hello&access_token=" + fake_jwt() + "#frag-secret-value")
    body = json.dumps({
        "items": [{"ownerId": 5, "sku": "abc", "ref": "507f1f77bcf86cd799439011", "qty": 3}],
        "password": "hunter2-correct-horse",
        "count": 3,
        "session": {"id": 9, "inner": "nested-session-secret"},
    })
    headers = {
        "Authorization": "Bearer " + "q7W" * 12,
        "Cookie": "sid=cookie-secret-value-123456",
        "X-Request-Id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "Content-Length": "123",
        "Accept": "*/*",
    }
    return url, body, headers


def test_extract_locations_keys_and_path_template():
    result = extract_identifiers(*sample_request())
    assert isinstance(result, ExtractionResult)
    assert result.host == "api.example.test"
    assert result.path_template == "/v1/users/{integer}/orders/{uuid}"
    found = {(i.location, i.key): i.kind for i in result.items if not i.masked}
    assert found == {
        ("path", "users"): "integer",
        ("path", "orders"): "uuid",
        ("query", "account_id"): "integer",
        ("body", "items[].ownerId"): "integer",
        ("body", "items[].ref"): "objectid",
        ("header", "X-Request-Id"): "ulid",
    }


def test_extract_skips_integers_under_non_id_keys():
    result = extract_identifiers(*sample_request())
    keys = {i.key for i in result.items}
    assert not keys & {"page", "q", "count", "items[].qty", "items[].sku", "Content-Length", "Accept"}


def test_extract_masks_credentials_and_never_echoes_them():
    url, body, headers = sample_request()
    result = extract_identifiers(url, body, headers)
    masked = {(i.location, i.key) for i in result.items if i.masked}
    assert {("query", "access_token"), ("body", "password"), ("body", "session"),
            ("header", "Authorization"), ("header", "Cookie")} <= masked
    assert result.masked_count == 5
    text = dump(result) + repr(result)
    for secret in ("hunter2-correct-horse", "hunter2", "nested-session-secret", "cookie-secret-value",
                   "q7W" * 12, fake_jwt(), fake_jwt()[10:60], "pw-in-url", "frag-secret-value"):
        assert secret not in text


def test_extract_masks_token_shaped_value_under_neutral_key():
    secret = fake_keys()[0]
    result = extract_identifiers(body={"note": secret, "ref": fake_jwt()}, headers={"X-Trace": secret})
    assert [(i.key, i.kind, i.masked) for i in result.items] == [
        ("note", "credential-like", True), ("ref", "jwt-shaped", True), ("X-Trace", "credential-like", True)]
    assert secret not in dump(result) and fake_jwt() not in dump(result)


def test_extract_masks_value_after_credential_named_path_segment():
    secret = "Rr8" * 9
    result = extract_identifiers(url="https://app.example.test/reset/token/" + secret + "/done")
    assert result.path_template == "/reset/token/{credential}/done"
    assert secret not in dump(result)


@pytest.mark.parametrize("key", ["apiKey", "X-Api-Key", "client_secret", "sessionId", "csrfToken", "auth_code", "otp"])
def test_extract_credential_key_names(key):
    result = extract_identifiers(body={key: "S3cr3tValu3-000111222"})
    assert [(i.kind, i.masked) for i in result.items] == [("credential", True)]
    assert "S3cr3tValu3" not in dump(result)


@pytest.mark.parametrize("key", ["authorId", "countryCode", "keyboard_id", "passengerId"])
def test_extract_does_not_overmask_similar_key_names(key):
    result = extract_identifiers(body={key: 7781})
    assert all(not i.masked for i in result.items)


def test_extract_depth_cap_sets_truncated():
    body = {"a": {"b": {"c": {"userId": 5}}}}
    deep = extract_identifiers(body=body, max_depth=2)
    full = extract_identifiers(body=body)
    assert deep.truncated is True and deep.items == ()
    assert full.truncated is False and [i.key for i in full.items] == ["a.b.c.userId"]


def test_extract_count_cap_sets_truncated():
    body = {"rows": [{"id": n} for n in range(50)]}
    result = extract_identifiers(body=body, max_items=10)
    assert len(result.items) == 10 and result.truncated is True
    assert [i.display for i in result.items] == [str(n) for n in range(10)]


@pytest.mark.parametrize("body", ["not json at all", "{broken", "[" * 100_000, "{\"a\":" * 50_000, "\x00\x01", "", "   "])
def test_extract_tolerates_non_json_and_hostile_bodies(body):
    result = extract_identifiers(url="https://h.example.test/x/5", body=body)
    assert [i.kind for i in result.items] == ["integer"]


@pytest.mark.parametrize("url", ["http://[::1", "//", "?", "https://h.example.test/%zz/%00/5", "javascript:alert(1)", "x" * 20_000])
def test_extract_tolerates_malformed_urls(url):
    assert isinstance(extract_identifiers(url=url).to_dict(), dict)


@pytest.mark.parametrize("kwargs", [
    {"url": 5}, {"headers": "X: y"}, {"headers": [("a",)]}, {"body": 5},
    {"max_items": 0}, {"max_depth": True}, {"now": "soon"},
])
def test_extract_bad_arguments_raise_value_error(kwargs):
    with pytest.raises(ValueError):
        extract_identifiers(**kwargs)


def test_extract_accepts_header_pairs_and_bytes_body():
    result = extract_identifiers(
        body=json.dumps({"tenantId": UUID_V4}).encode(),
        headers=[("X-Tenant-Id", "8841"), ("X-Tenant-Id", "8842"), ("ETag", "8843")])
    assert [(i.location, i.key, i.display) for i in result.items] == [
        ("body", "tenantId", UUID_V4), ("header", "X-Tenant-Id", "8841"), ("header", "X-Tenant-Id", "8842")]


def test_extract_is_deterministic():
    assert dump(extract_identifiers(*sample_request())) == dump(extract_identifiers(*sample_request()))


# --------------------------------------------------------------------------- analyze_samples


def test_samples_monotonic_integers_with_gaps():
    result = analyze_samples([1001, "1002", 1005, 1009, 1010])
    assert isinstance(result, SampleAnalysis)
    assert result.same_kind is True and result.kinds == {"integer": 5}
    assert result.integers["order"] == "increasing"
    assert (result.integers["min_delta"], result.integers["median_delta"], result.integers["max_delta"]) == (1, 2.0, 4)
    assert result.predictability == "sequential" and "median gap" in result.reason


def test_samples_wide_gaps_are_not_called_sequential():
    result = analyze_samples([52, 918_222, 40_001, 7_300_555])
    assert result.integers["order"] == "unordered"
    assert result.predictability == "unknown" and "wide gaps" in result.reason


def test_samples_orderings():
    assert analyze_samples([9, 7, 3]).integers["order"] == "decreasing"
    assert analyze_samples([4, 4, 4]).integers["order"] == "constant"
    assert analyze_samples([1, 1, 2]).integers["order"] == "non-decreasing"
    assert analyze_samples([4]).integers["order"] == "single"


def test_samples_mixed_kinds():
    result = analyze_samples([1001, UUID_V4, "01ARZ3NDEKTSV4RRFFQ69G5FAV", UUID_V7])
    assert result.same_kind is False and result.dominant_kind == "uuid"
    assert result.kinds == {"uuid": 2, "integer": 1, "ulid": 1}
    assert result.predictability == "unknown" and "Mixed kinds" in result.reason


def test_samples_embedded_timestamps_cluster():
    base = ms_of(2024, 3, 1, 12)
    close = analyze_samples([make_ulid(base), make_ulid(base + 900), make_ulid(base + 30_000)])
    assert close.predictability == "time-ordered"
    assert close.timestamps["cluster"] == "within-1-minute" and close.timestamps["span_seconds"] == 30.0
    assert close.timestamps["order"] == "increasing"
    assert close.timestamps["earliest"] == "2024-03-01T12:00:00.000Z"
    spread = analyze_samples([make_objectid(base), make_objectid(base + 40 * 86_400_000)])
    assert spread.timestamps["cluster"] == "spread"


def test_samples_same_kind_different_subformats():
    result = analyze_samples([UUID_V4, UUID_V5])
    assert result.same_kind is True and result.predictability == "unknown"


def test_samples_cap_and_truncated_flag():
    result = analyze_samples(list(range(MAX_SAMPLES + 50)))
    assert result.count == MAX_SAMPLES and result.truncated is True
    assert result.integers["max"] == MAX_SAMPLES - 1
    assert analyze_samples(list(range(10))).truncated is False


def test_samples_skip_unusable_values_and_reject_bad_containers():
    result = analyze_samples([5, None, 1.5, {"id": 1}, "6", True])
    assert result.count == 2 and result.skipped == 4
    for bad in ("12345", None, 7, {"a": 1}):
        with pytest.raises(ValueError):
            analyze_samples(bad)
    empty = analyze_samples([])
    assert empty.count == 0 and empty.predictability == "unknown" and empty.notes


def test_samples_never_echo_secret_values():
    secrets = [fake_jwt(), fake_keys()[1]]
    result = analyze_samples(secrets)
    assert result.kinds == {"credential-like": 1, "jwt-shaped": 1}
    assert all(secret not in dump(result) for secret in secrets)


def test_samples_huge_integers_are_bounded():
    result = analyze_samples(["9" * 5000, 10 ** 3000, "5"])
    assert result.kinds == {"numeric-string": 2, "integer": 1}
    assert list(result.kinds) == ["numeric-string", "integer"]
    assert result.integers["count"] == 1


# --------------------------------------------------------------------------- summarize and signals


def observations():
    users = [
        {"url": "https://api.example.test/v1/users/%d?expand=1" % n, "method": "get", "status": 200,
         "headers": {"Authorization": "Bearer " + "q7W" * 12},
         "response_body": json.dumps({"id": n, "email": "person%d@example.test" % n})}
        for n in (1001, 1002, 1005)
    ]
    docs = [{"url": "https://api.example.test/v1/docs/" + UUID_V4, "method": "GET", "status": 200,
             "response_body": {"title": "x"}}]
    denied = [{"url": "https://api.example.test/v1/admin/%d" % n, "status": 403, "response_body": "{}"}
              for n in (1, 2, 3)]
    return docs + denied + users


def test_summary_ranks_sequential_reference_on_object_route_first():
    summary = summarize(observations())
    assert isinstance(summary, Summary) and summary.observations == 7
    top = summary.fields[0]
    assert (top.path_template, top.location, top.key) == ("/v1/users/{integer}", "path", "users")
    assert top.review_candidate is True and top.predictability == "sequential"
    assert top.returns == "object" and top.methods == ("GET",) and top.observations == 3
    assert [f.review_candidate for f in summary.fields].count(True) == 1
    scores = [f.score for f in summary.fields if not f.review_candidate]
    assert scores == sorted(scores, reverse=True)


def test_summary_requires_an_object_response_for_a_candidate():
    summary = summarize(observations())
    by_route = {(f.path_template, f.location): f for f in summary.fields}
    admin = by_route[("/v1/admin/{integer}", "path")]
    assert admin.predictability == "sequential" and admin.returns == "none" and admin.review_candidate is False
    docs = by_route[("/v1/docs/{uuid}", "path")]
    assert docs.predictability == "random-looking" and docs.review_candidate is False
    unseen = summarize([{"url": "https://api.example.test/v1/users/%d" % n} for n in (1, 2, 3)])
    assert unseen.fields[0].returns == "unknown" and unseen.fields[0].review_candidate is False


def test_summary_response_identifiers_are_listed_but_not_candidates():
    summary = summarize(observations())
    response_rows = [f for f in summary.fields if f.location == "response"]
    assert {f.key for f in response_rows} == {"id", "email"}
    assert all(not f.review_candidate for f in response_rows)


def test_summary_collection_and_explicit_flag():
    listing = summarize([{"url": "https://api.example.test/v1/orders?customer_id=%d" % n, "status": 200,
                          "response_body": [{"total": 5}]} for n in (10, 11, 12)])
    assert listing.fields[0].returns == "collection" and listing.fields[0].review_candidate is True
    flagged = summarize([{"url": "https://api.example.test/v1/files/" + make_ulid(ms_of(2024, 1, 1)),
                          "returns_object": True}])
    assert flagged.fields[0].predictability == "time-ordered" and flagged.fields[0].review_candidate is True


def test_summary_accepts_imported_requests():
    requests = [ImportedRequest(method="GET", url="https://api.example.test/v1/invoices/%d" % n,
                                headers={"Cookie": "sid=cookie-secret-value-123456"},
                                response_status=200, response_body='{"amount": 3}') for n in (70, 71, 72)]
    summary = summarize(requests)
    assert summary.fields[0].review_candidate is True and summary.masked_values == 3
    assert "cookie-secret-value" not in dump(summary)


def test_summary_counts_malformed_entries_and_rejects_bad_container():
    summary = summarize([None, 5, {}, {"url": ""}, {"url": 7}, {"url": "https://h.example.test/a/5", "body": 9},
                         {"url": "https://h.example.test/a/5"}])
    assert summary.skipped == 6 and summary.observations == 1
    for bad in (None, "https://h.example.test/a/5", {"url": "x"}):
        with pytest.raises(ValueError):
            summarize(bad)
    assert summarize([]).fields == ()


def test_summary_is_deterministic_and_never_echoes_secrets():
    first, second = dump(summarize(observations())), dump(summarize(observations()))
    assert first == second
    assert "q7W" * 12 not in first and "person1001" not in first
    assert not any(word in first.lower() for word in BANNED_WORDS)


def test_signals_are_sorted_bounded_and_neutral():
    summary = summarize(observations())
    signals = to_signals(summary)
    assert signals and all(isinstance(s, Signal) for s in signals)
    assert signals == sort_signals(signals)
    assert signals[0].kind == "id_patterns.sequential-reference" and signals[0].severity == "low"
    assert signals[0].title.startswith("Review candidate:")
    assert signals[0].location == "api.example.test/v1/users/{integer}"
    assert "by hand" in signals[0].detail["manual_check"]
    assert {s.severity for s in signals[1:]} == {"info"}
    text = json.dumps([s.to_dict() for s in signals])
    assert "q7W" * 12 not in text and not any(word in text.lower() for word in BANNED_WORDS)
    assert any(s.kind == "id_patterns.credential-values-masked" for s in signals)


def test_signals_from_observations_cap_and_bad_input():
    assert [s.to_dict() for s in to_signals(observations())] == [s.to_dict() for s in to_signals(summarize(observations()))]
    assert len(to_signals(observations(), max_signals=2)) == 2
    assert to_signals(observations(), max_signals=0) == []
    many = [{"url": "https://h.example.test/r%d/%d" % (n, n), "returns_object": True} for n in range(MAX_SIGNALS + 40)]
    assert len(to_signals(many, max_signals=10_000)) == MAX_SIGNALS
    for bad in (None, "x", {"fields": []}):
        with pytest.raises(ValueError):
            to_signals(bad)
    with pytest.raises(ValueError):
        to_signals([], max_signals=-1)


def test_signal_for_mixed_kinds_in_one_field():
    mixed = [{"url": "https://h.example.test/things?thing_id=" + v, "returns_object": True}
             for v in ("1001", UUID_V4)]
    kinds = [s.kind for s in to_signals(mixed)]
    assert kinds == ["id_patterns.mixed-kinds"]


# --------------------------------------------------------------------------- performance


def test_hostile_megabyte_inputs_finish_quickly():
    started = time.perf_counter()
    classify_identifier("A" * 1_000_000)
    classify_identifier("9" * 1_000_000)
    classify_identifier(("eyJ" + "a" * 4000 + ".") * 250)
    extract_identifiers(url="https://h.example.test/" + "a/" * 500_000, body="[" * 1_000_000)
    extract_identifiers(body="[" + ",".join('{"id":%d}' % n for n in range(90_000)) + "]")
    extract_identifiers(body="{" + ",".join('"k%d":%d' % (n, n) for n in range(100_000)) + "}")
    extract_identifiers(url="https://h.example.test/?" + "&".join("id=%d" % n for n in range(100_000)))
    analyze_samples(["-" * 1_000_000] * 100 + list(range(MAX_SAMPLES)))
    assert time.perf_counter() - started < 2.0
