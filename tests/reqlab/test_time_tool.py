"""Tests for raven.reqlab.time_tool: the offline timestamp conversion bench.

Every value here is supplied by the test, as a researcher's OWN captured
timestamp would be; the bench only converts and compares supplied values and
never reads the system clock.
"""
import ast
import inspect
import json

import pytest

from raven.reqlab import time_tool as tt
from raven.reqlab.time_tool import (
    MAX_INPUT,
    MILLIS_THRESHOLD,
    TimeDelta,
    TimeParseError,
    TimeValue,
    delta,
    parse,
)

# A known instant used throughout (matches the jwt_decode bench's fixture).
EPOCH_S = 1_700_000_000
ISO_Z = "2023-11-14T22:13:20Z"


# --------------------------------------------------------------------------- parse: numeric

def test_parse_unix_seconds():
    v = parse(EPOCH_S)
    assert isinstance(v, TimeValue)
    assert v.epoch_seconds == EPOCH_S
    assert v.epoch_millis == EPOCH_S * 1000
    assert v.iso == ISO_Z


def test_parse_unix_seconds_as_string():
    v = parse(str(EPOCH_S))
    assert v.epoch_seconds == EPOCH_S
    assert v.iso == ISO_Z


def test_parse_unix_millis():
    v = parse(EPOCH_S * 1000)
    assert v.epoch_seconds == EPOCH_S
    assert v.epoch_millis == EPOCH_S * 1000
    assert v.iso == ISO_Z


def test_parse_unix_millis_as_string():
    v = parse(str(EPOCH_S * 1000))
    assert v.epoch_seconds == EPOCH_S


def test_seconds_and_millis_of_same_instant_agree():
    # magnitude-based detection: the two spellings resolve to the same instant.
    assert parse(EPOCH_S).epoch_seconds == parse(EPOCH_S * 1000).epoch_seconds == EPOCH_S
    assert parse(1_000_000_000).epoch_seconds == 1_000_000_000          # 10 digits -> seconds
    assert parse(MILLIS_THRESHOLD).epoch_seconds == MILLIS_THRESHOLD // 1000  # at threshold -> millis


def test_parse_fractional_seconds_keeps_sub_second():
    v = parse(1_700_000_000.5)
    assert v.epoch_seconds == 1_700_000_000.5
    assert v.epoch_millis == 1_700_000_000_500
    assert v.iso == "2023-11-14T22:13:20.500000Z"


def test_parse_negative_epoch_pre_1970():
    v = parse(-1)
    assert v.epoch_seconds == -1
    assert v.iso == "1969-12-31T23:59:59Z"


# --------------------------------------------------------------------------- parse: ISO 8601

def test_parse_iso_with_timezone_offset_converts_to_utc():
    v = parse("2024-01-31T12:00:00+02:00")
    assert v.iso == "2024-01-31T10:00:00Z"
    assert v.epoch_seconds == 1_706_695_200


def test_parse_iso_with_z_timezone():
    v = parse("2024-01-31T12:00:00Z")
    assert v.iso == "2024-01-31T12:00:00Z"
    assert v.epoch_seconds == 1_706_702_400


def test_parse_iso_without_timezone_is_taken_as_utc():
    naive = parse("2024-01-31T12:00:00")
    aware = parse("2024-01-31T12:00:00Z")
    assert naive.iso == "2024-01-31T12:00:00Z"
    assert naive.epoch_seconds == aware.epoch_seconds


def test_parse_iso_date_only():
    v = parse("2024-01-31")
    assert v.iso == "2024-01-31T00:00:00Z"


def test_parse_leap_day_edge_date():
    # 2020-02-29 is a real leap day; a round trip is exact.
    v = parse("2020-02-29T00:00:00Z")
    assert v.iso == "2020-02-29T00:00:00Z"
    assert parse(v.epoch_seconds).iso == "2020-02-29T00:00:00Z"


# --------------------------------------------------------------------------- round trip

@pytest.mark.parametrize("epoch", [0, 1, -1, EPOCH_S, 1_000_000_000, 253_402_300_799])
def test_round_trip_epoch_iso_epoch_is_stable(epoch):
    v = parse(epoch)
    again = parse(v.iso)
    assert again.epoch_seconds == epoch
    assert again.iso == v.iso                 # iso -> epoch -> iso is also stable


def test_to_dict_has_exactly_the_contract_keys():
    assert set(parse(EPOCH_S).to_dict()) == {"epoch_seconds", "epoch_millis", "iso"}
    assert set(delta(EPOCH_S, 0).to_dict()) == {"seconds", "milliseconds", "human", "a", "b"}


# --------------------------------------------------------------------------- delta

def test_delta_positive_matches_brief_phrase():
    d = delta(EPOCH_S + 3600, EPOCH_S)
    assert isinstance(d, TimeDelta)
    assert d.seconds == 3600
    assert d.milliseconds == 3_600_000
    assert d.human == "a is 3600s / 1h after b"
    assert d.a == "2023-11-14T23:13:20Z"
    assert d.b == ISO_Z


def test_delta_negative_phrase_and_sign():
    d = delta(1000, 2000)
    assert d.seconds == -1000
    assert d.milliseconds == -1_000_000
    assert d.human == "a is 1000s / 16m 40s before b"


def test_delta_zero_is_same_instant():
    d = delta(EPOCH_S, EPOCH_S)
    assert d.seconds == 0
    assert d.human == "a and b are the same instant"


def test_delta_is_pure_arithmetic_antisymmetric():
    ab = delta(EPOCH_S + 10, EPOCH_S)
    ba = delta(EPOCH_S, EPOCH_S + 10)
    assert ab.seconds == -ba.seconds == 10


def test_delta_accepts_mixed_units_and_iso():
    # a is one hour after b, expressed as ISO vs epoch millis.
    d = delta("2024-01-31T13:00:00Z", 1_706_702_400_000)
    assert d.seconds == 3600
    assert d.human == "a is 3600s / 1h after b"


def test_delta_sub_second_human_phrase():
    d = delta(1_700_000_000_500, 1_700_000_000_000)   # +500 ms
    assert d.seconds == 0.5
    assert d.milliseconds == 500
    assert d.human == "a is 0.5s / 0.5s after b"


# --------------------------------------------------------------------------- defensive: never crash

@pytest.mark.parametrize("bad", [
    "",
    "   ",
    "junk",
    "not-a-timestamp",
    "2021-02-29",            # 2021 is not a leap year
    "2024-13-45T99:99:99Z",  # impossible components
    "99-99-99",
    None,
    True,
    False,
    [1, 2, 3],
    {"not": "a time"},
    object(),
    float("nan"),
    float("inf"),
    float("-inf"),
])
def test_parse_rejects_junk_cleanly_as_valueerror(bad):
    with pytest.raises(ValueError):
        parse(bad)


def test_parse_error_is_a_valueerror_subclass():
    assert issubclass(TimeParseError, ValueError)
    with pytest.raises(TimeParseError):
        parse("")


def test_parse_out_of_range_raises_not_crashes():
    with pytest.raises(ValueError):
        parse(9 * 10 ** 11)       # seconds path, year far beyond 9999
    with pytest.raises(ValueError):
        parse(10 ** 18)           # millis path, still out of range


def test_delta_propagates_parse_error():
    with pytest.raises(ValueError):
        delta("junk", EPOCH_S)
    with pytest.raises(ValueError):
        delta(EPOCH_S, None)


def test_parse_error_message_does_not_echo_the_value():
    secret = "ShouldNotLeak-" + "Z" * 10
    try:
        parse(secret)
    except TimeParseError as exc:
        assert secret not in str(exc)
    else:
        pytest.fail("expected a TimeParseError")


# --------------------------------------------------------------------------- caps

def test_empty_string_is_rejected():
    with pytest.raises(ValueError):
        parse("")


def test_oversized_string_input_is_bounded():
    with pytest.raises(ValueError):
        parse("1" * (MAX_INPUT + 1))
    with pytest.raises(ValueError):
        parse("2024-01-01T00:00:00Z" + "0" * MAX_INPUT)
    # a value within the cap is still accepted
    assert parse("1" * 10).epoch_seconds == 1_111_111_111


# --------------------------------------------------------------------------- determinism

def test_parse_is_deterministic():
    assert parse(EPOCH_S) == parse(EPOCH_S)
    assert parse(EPOCH_S).to_dict() == parse(EPOCH_S).to_dict()
    assert parse("2024-01-31T12:00:00Z") == parse("2024-01-31T12:00:00Z")


def test_delta_is_deterministic():
    assert delta(EPOCH_S + 3600, EPOCH_S) == delta(EPOCH_S + 3600, EPOCH_S)
    assert delta(EPOCH_S + 3600, EPOCH_S).to_dict() == delta(EPOCH_S + 3600, EPOCH_S).to_dict()


# --------------------------------------------------------------------------- neutral wording

def test_neutral_wording_over_the_dump():
    blobs = [
        json.dumps(parse(EPOCH_S).to_dict()),
        json.dumps(parse("2020-02-29T00:00:00Z").to_dict()),
        json.dumps(delta(EPOCH_S + 3600, EPOCH_S).to_dict()),
        json.dumps(delta(1000, 2000).to_dict()),
        json.dumps(delta(EPOCH_S, EPOCH_S).to_dict()),
    ]
    for blob in blobs:
        low = blob.lower()
        assert "vulnerable" not in low
        assert "exploitable" not in low
        # a formatter makes no expiry/validity verdict
        assert "expired" not in low
        assert "verdict" not in low


# --------------------------------------------------------------------------- stdlib-only / banned imports

ALLOWED_IMPORT_ROOTS = {"re", "dataclasses", "datetime", "typing", "__future__"}


def _module_source() -> str:
    return inspect.getsource(tt)


def test_module_imports_only_allowed_stdlib():
    tree = ast.parse(_module_source())
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                pytest.fail("the bench must not use relative imports")
            roots.add((node.module or "").split(".")[0])
    assert roots <= ALLOWED_IMPORT_ROOTS, f"unexpected imports: {roots - ALLOWED_IMPORT_ROOTS}"


def _identifiers(tree: ast.AST) -> set:
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


@pytest.mark.parametrize("banned", [
    "eval", "exec", "open", "__import__", "system", "popen",
    "Popen", "socket", "connect", "urlopen", "load", "loads",
])
def test_module_calls_no_banned_builtin_or_io(banned):
    # Checked on the parsed AST (identifiers actually used), so the prose in the
    # module's "Limits, by design" docstring is not what is matched, and the
    # legitimate re.compile is never flagged.
    assert banned not in _identifiers(ast.parse(_module_source()))


def test_module_exposes_no_network_or_io_attributes():
    for banned in ("os", "sys", "socket", "subprocess", "urllib", "requests", "pickle", "time"):
        assert not hasattr(tt, banned)


# --------------------------------------------------------------------------- NO system clock

@pytest.mark.parametrize("token", ["time.time", "now", "utcnow", "today"])
def test_module_never_reads_the_system_clock(token):
    # The bench must contain no clock-reading call: grepping its own source for
    # any of these tokens must find nothing.
    assert token not in _module_source()


def test_module_does_not_import_the_time_module():
    # time.time / monotonic etc. would require the time module; it is never used.
    assert not hasattr(tt, "time")


def test_conversion_result_is_independent_of_when_it_runs():
    # Two calls on the same supplied value are identical; nothing external moves.
    first = parse(EPOCH_S).to_dict()
    second = parse(EPOCH_S).to_dict()
    assert first == second == {
        "epoch_seconds": EPOCH_S,
        "epoch_millis": EPOCH_S * 1000,
        "iso": ISO_Z,
    }
