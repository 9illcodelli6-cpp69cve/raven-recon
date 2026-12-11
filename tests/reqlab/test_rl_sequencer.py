"""Sequencer backend: token structure, entropy, randomness tests, ratings, comparison.

Randomness in this file
    Most samples come from ``random.Random(seed)`` and only through
    ``getrandbits``, whose output is identical on every supported Python
    version.  The seeds exist for test repeatability only: the Mersenne
    Twister is not a token generator and nothing here suggests it is one.
    By design a truly random sample is flagged at about the family-wise
    rate ``FAMILY_ALPHA`` (one or two in a thousand), so the tests that draw
    from ``secrets`` / ``os.urandom`` accept two clean results out of three.
"""
import base64
import itertools
import json
import math
import os
import random
import secrets
import time
import uuid

import pytest

from raven.analyzers.base import Signal
from raven.reqlab import sequencer
from raven.reqlab.sequencer import (
    CHI2_MIN_EXPECTED,
    FAMILY_ALPHA,
    MAX_POSITIONS,
    MAX_TOKENS,
    MAX_TOKEN_CHARS,
    MIN_BITS_FOR_BIT_TESTS,
    MIN_TOKENS_PATTERN,
    MIN_TOKENS_RANDOMNESS,
    RATINGS,
    SampleComparison,
    SampleRequirement,
    SequencerError,
    SequencerReport,
    StatResult,
    analyze_tokens,
    bit_tests,
    compare_samples,
    estimate_bits_needed,
)


# --- helpers ---------------------------------------------------------------

ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
BASE_SECONDS = 1_765_000_000
BASE_MS = BASE_SECONDS * 1000
# Built from pieces so the file never contains a credential-shaped literal.
FAKE_KEY_PREFIX = "sk_" "live_"


def hex_tokens(seed, count, nbytes=16):
    r = random.Random(seed)
    return ["%0*x" % (nbytes * 2, r.getrandbits(nbytes * 8)) for _ in range(count)]


def b64url_tokens(seed, count, nbytes=16):
    r = random.Random(seed)
    return [
        base64.urlsafe_b64encode(r.getrandbits(nbytes * 8).to_bytes(nbytes, "big")).decode().rstrip("=")
        for _ in range(count)
    ]


def b64_tokens(seed, count, nbytes=16):
    r = random.Random(seed)
    return [base64.b64encode(r.getrandbits(nbytes * 8).to_bytes(nbytes, "big")).decode() for _ in range(count)]


def _below(r, limit, bits):
    while True:
        value = r.getrandbits(bits)
        if value < limit:
            return value


def alnum_tokens(seed, count, length):
    r = random.Random(seed)
    return ["".join(ALNUM[_below(r, 62, 6)] for _ in range(length)) for _ in range(count)]


def digit_tokens(seed, count, length):
    r = random.Random(seed)
    return ["".join(str(_below(r, 10, 4)) for _ in range(length)) for _ in range(count)]


def uuid4_tokens(seed, count):
    r = random.Random(seed)
    return [str(uuid.UUID(int=r.getrandbits(128), version=4)) for _ in range(count)]


def uuid7_tokens(seed, count):
    r = random.Random(seed)
    out = []
    for i in range(count):
        value = ((BASE_MS + i * 37) << 80) | (7 << 76) | (r.getrandbits(12) << 64) | (2 << 62) | r.getrandbits(62)
        out.append(str(uuid.UUID(int=value)))
    return out


def uuid1_tokens(count):
    out = []
    for i in range(count):
        ticks = (BASE_SECONDS + i * 3) * 10_000_000 + 0x01B21DD213814000 + (i * 7919) % 1000
        out.append(str(uuid.UUID(fields=(
            ticks & 0xFFFFFFFF, (ticks >> 32) & 0xFFFF, ((ticks >> 48) & 0x0FFF) | 0x1000,
            0x80 | 0x12, 0x34, 0x001122334455,
        ))))
    return out


def ulid_tokens(seed, count):
    r = random.Random(seed)
    out = []
    for i in range(count):
        value = ((BASE_MS + i * 11) << 80) | r.getrandbits(80)
        out.append("".join(CROCKFORD[(value >> (5 * k)) & 31] for k in range(25, -1, -1)))
    return out


def ksuid_tokens(seed, count):
    r = random.Random(seed)
    out = []
    for i in range(count):
        value = ((BASE_SECONDS - 1_400_000_000 + i) << 128) | r.getrandbits(128)
        text = ""
        for _ in range(27):
            value, digit = divmod(value, 62)
            text = ALNUM[digit] + text
        out.append(text)
    return out


def snowflake_tokens(count):
    return [str((((BASE_MS + i * 5) - 1_420_070_400_000) << 22) | (3 << 12) | (i % 7)) for i in range(count)]


def jwt_tokens(seed, count):
    r = random.Random(seed)

    def part(data):
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    header = part(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    return [
        ".".join((header, part(json.dumps({"sub": "u1", "iat": BASE_SECONDS + i}).encode()),
                  part(r.getrandbits(256).to_bytes(32, "big"))))
        for i in range(count)
    ]


def output_of(report):
    """Everything a report can emit, as one string."""
    return "\n".join((
        json.dumps(report.to_dict(), ensure_ascii=False),
        report.render_text(),
        json.dumps([s.to_dict() for s in report.to_signals()], ensure_ascii=False),
        repr(report.reasons),
        repr(report.notes),
    ))


def test_by_name(report, name):
    return next(t for t in report.tests if t.name == name)


test_by_name.__test__ = False  # a helper, not a test


# --- numerics: published examples and closed forms -------------------------

# First 100 binary digits of pi, the worked example of SP 800-22 sections 2.1 - 2.3.
PI_BITS = (
    "1100100100001111110110101010001000100001011010001100001000110100"
    "110001001100011001100010100010111000"
)
# The 128-bit worked example of SP 800-22 section 2.4.
LONGEST_RUN_BITS = (
    "1100110000010101011011000100110011100000000000100100110101010001"
    "0001001111010110100000001101011111001100111001101101100010110010"
)


def test_monobit_matches_published_example():
    assert len(PI_BITS) == 100
    assert sequencer._monobit_p(PI_BITS.count("1"), 100) == pytest.approx(0.109599, abs=1e-6)


def test_block_frequency_matches_published_example():
    chi2, p, blocks = sequencer._block_frequency(int(PI_BITS, 2), 100, 10)
    assert blocks == 10
    assert chi2 == pytest.approx(7.2, abs=1e-9)
    assert p == pytest.approx(0.706438, abs=1e-6)


def test_runs_matches_published_example():
    v_obs, p = sequencer._runs(int(PI_BITS, 2), 100, PI_BITS.count("1"))
    assert v_obs == 52
    assert p == pytest.approx(0.500798, abs=1e-6)


def test_longest_run_matches_published_example():
    chi2, p, block_bits, blocks = sequencer._longest_run(int(LONGEST_RUN_BITS, 2), 128)
    assert (block_bits, blocks) == (8, 16)
    assert chi2 == pytest.approx(4.882457, abs=1e-6)
    assert p == pytest.approx(0.180609, abs=1e-6)


def test_longest_run_class_probabilities_match_exact_enumeration_for_bytes():
    counts = [0, 0, 0, 0]
    for value in range(256):
        longest = max((len(run) for run in format(value, "08b").split("0")), default=0)
        counts[min(max(longest, 1), 4) - 1] += 1
    assert sequencer._longest_run_probs(8, 1, 4) == pytest.approx([c / 256 for c in counts], abs=1e-12)


def test_longest_run_class_probabilities_match_published_table():
    # The printed table is cut to four decimals, hence the 0.0001 tolerance.
    assert sequencer._longest_run_probs(8, 1, 4) == pytest.approx((0.2148, 0.3672, 0.2305, 0.1875), abs=1e-4)
    assert sequencer._longest_run_probs(128, 4, 9) == pytest.approx(
        (0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124), abs=1e-4)


def test_longest_run_class_probabilities_for_large_blocks_are_a_distribution():
    probs = sequencer._longest_run_probs(10_000, 10, 16)
    assert len(probs) == 7 and all(p > 0 for p in probs)
    assert sum(probs) == pytest.approx(1.0, abs=1e-12)
    # Exact values; the table printed in SP 800-22 is rounded differently (within 0.002).
    assert probs == pytest.approx((0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727), abs=2e-3)


def test_longest_run_block_size_follows_sequence_length():
    assert sequencer._longest_run_params(127) is None
    assert sequencer._longest_run_params(128)[0] == 8
    assert sequencer._longest_run_params(6272)[0] == 128
    assert sequencer._longest_run_params(750_000)[0] == 10_000


@pytest.mark.parametrize("x", [0.1, 1.0, 2.5, 10.0, 40.0])
def test_incomplete_gamma_matches_closed_forms(x):
    assert sequencer._igamc(1.0, x) == pytest.approx(math.exp(-x), rel=1e-10)
    assert sequencer._igamc(0.5, x) == pytest.approx(math.erfc(math.sqrt(x)), rel=1e-9)
    # chi-square with two degrees of freedom has survival function exp(-x/2)
    assert sequencer._chi2_p(x, 2) == pytest.approx(math.exp(-x / 2.0), rel=1e-10)


def test_incomplete_gamma_edges_are_total():
    assert sequencer._igamc(3.0, 0.0) == 1.0
    assert sequencer._igamc(0.0, 5.0) == 1.0
    assert sequencer._igamc(2.0, 1e6) == 0.0
    assert 0.0 <= sequencer._igamc(500.0, 480.0) <= 1.0


def test_bit_tests_skip_below_documented_minimum():
    results = bit_tests(b"\xa5" * (MIN_BITS_FOR_BIT_TESTS // 8 - 1))
    assert [r.name for r in results] == ["monobit", "block-frequency", "runs", "longest-run"]
    assert all(r.status == "skipped" and r.p_value is None for r in results)
    assert str(MIN_BITS_FOR_BIT_TESTS) in results[0].detail


def test_bit_tests_on_constant_bytes_reject_strongly():
    results = {r.name: r for r in bit_tests(b"\x00" * 512)}
    assert results["monobit"].p_value < 1e-100
    assert results["block-frequency"].p_value < 1e-100
    # Runs is not applicable when the frequency prerequisite fails: p-value 0 by definition.
    assert results["runs"].p_value == 0.0 and "prerequisite" in results["runs"].detail
    assert results["longest-run"].p_value < 1e-50


def test_bit_tests_on_alternating_bits_pass_frequency_but_fail_runs():
    results = {r.name: r for r in bit_tests(b"\x55" * 512)}
    assert results["monobit"].p_value == pytest.approx(1.0)
    assert results["runs"].p_value < 1e-100
    assert results["longest-run"].p_value < 1e-50


def test_bit_tests_reject_non_bytes():
    with pytest.raises(SequencerError):
        bit_tests("00ff")


def test_serial_correlation_statistic():
    r, z = sequencer._serial_correlation(list(range(200)))
    assert r > 0.95 and z > 10
    assert sequencer._serial_correlation([7] * 50) is None
    assert sequencer._serial_correlation([1, 2]) is None


def test_spearman_handles_ties_and_perfect_order():
    assert sequencer._spearman([1, 2, 3, 4], [10, 20, 30, 40]) == pytest.approx(1.0)
    assert sequencer._spearman([1, 2, 3, 4], [4, 3, 2, 1]) == pytest.approx(-1.0)
    assert sequencer._spearman([1, 1, 1], [1, 2, 3]) is None


# --- ratings: random samples -----------------------------------------------

RANDOM_SAMPLES = {
    "hex-16-bytes": lambda: hex_tokens(101, 400),
    "base64url-16-bytes": lambda: b64url_tokens(102, 700),
    "base64-padded-18-bytes": lambda: b64_tokens(103, 700, 18),
    "uuid-v4": lambda: uuid4_tokens(104, 300),
    "alnum-24": lambda: alnum_tokens(105, 700, 24),
    "digits-24": lambda: digit_tokens(106, 300, 24),
    "labelled-hex": lambda: ["sess_" + t for t in hex_tokens(107, 300)],
    "labelled-alnum": lambda: ["tok." + t for t in alnum_tokens(108, 300, 28)],
    "hex-8-bytes-exactly-64-bits": lambda: hex_tokens(109, 200, 8),
}


@pytest.mark.parametrize("name", sorted(RANDOM_SAMPLES))
def test_seeded_random_samples_rate_no_weakness(name):
    report = analyze_tokens(RANDOM_SAMPLES[name](), label=name)
    assert report.rating == "no-weakness-observed", report.render_text()
    assert not any(t.status == "fail" for t in report.tests)
    assert any(t.status == "pass" for t in report.tests)
    assert "does not show that the tokens are unpredictable" in report.reasons[0]
    assert report.to_signals() == []


@pytest.mark.parametrize("make", [
    lambda: [secrets.token_hex(16) for _ in range(300)],
    lambda: [secrets.token_urlsafe(24) for _ in range(700)],
    lambda: [os.urandom(20).hex() for _ in range(300)],
    lambda: [str(uuid.UUID(bytes=os.urandom(16), version=4)) for _ in range(300)],
], ids=["token_hex", "token_urlsafe", "urandom-hex", "urandom-uuid4"])
def test_operating_system_randomness_rates_no_weakness(make):
    # Not seeded on purpose.  One or two samples in a thousand are flagged by
    # design (FAMILY_ALPHA), so two clean samples out of three are required.
    ratings = [analyze_tokens(make()).rating for _ in range(3)]
    assert ratings.count("no-weakness-observed") >= 2, ratings


def test_random_hex_sample_runs_every_test():
    report = analyze_tokens(hex_tokens(1, 400))
    assert [t.name for t in report.tests] == [
        "monobit", "block-frequency", "runs", "longest-run",
        "serial-correlation", "hamming-distance", "chi-square-per-position",
    ]
    assert all(t.status == "pass" and 0.0 <= t.p_value <= 1.0 for t in report.tests)
    assert report.bits_analyzed == 400 * 128 and report.bits_per_token == 128.0
    assert report.significance == pytest.approx(FAMILY_ALPHA / 7)
    assert all(report.supports.values())


def test_uuid_v4_is_noted_as_random_and_fixed_bits_are_excluded():
    report = analyze_tokens(uuid4_tokens(5, 300))
    assert report.structure.format == "uuid"
    assert report.structure.format_detail["versions"] == "v4 x300"
    assert any("version 4" in note and "122 random bits" in note for note in report.notes)
    assert report.bits_per_token == 122.0
    assert report.structure.separators == ("-",)
    assert report.rating == "no-weakness-observed"


# --- ratings: sequential ---------------------------------------------------

@pytest.mark.parametrize("tokens", [
    [str(1000 + i) for i in range(50)],
    [str(i) for i in range(8, 120)],
    ["%08d" % (900_000 + 7 * i) for i in range(40)],
    [str(5000 - 3 * i) for i in range(30)],
    ["ORD-%06d" % (100 + i) for i in range(25)],
    ["INV%07d" % (31_000 + 11 * i) for i in range(25)],
    ["%016x" % (0xABCDEF000000 + i) for i in range(64)],
], ids=["plain", "growing-length", "step-7", "decreasing", "label-dash", "label-glued", "hex-counter"])
def test_counters_rate_sequential(tokens):
    report = analyze_tokens(tokens, label="orders")
    assert report.rating == "sequential", report.render_text()
    assert report.sequences[0].verdict == "constant-increment"
    assert "constant" in report.reasons[0] and "issue order" in report.reasons[0]
    top = report.to_signals()[0]
    assert top.kind == "sequencer.sequential"
    assert top.title == "token appears sequential: review candidate"
    assert top.severity == "medium"


def test_counter_with_small_random_gaps_rates_sequential():
    r = random.Random(21)
    value, tokens = 40_000, []
    for _ in range(80):
        value += 1 + r.getrandbits(4)
        tokens.append(str(value))
    report = analyze_tokens(tokens)
    seq = report.sequences[0]
    assert report.rating == "sequential"
    assert seq.verdict == "small-increments" and seq.direction == "increasing"
    assert seq.constant_increment is None and seq.max_abs_diff <= 16


def test_monotonic_numbers_with_large_gaps_rate_sequential_with_order_caveat():
    r = random.Random(22)
    value, tokens = 10 ** 11, []
    for _ in range(60):
        value += 5000 + r.getrandbits(20)
        tokens.append(str(value))
    report = analyze_tokens(tokens)
    assert report.rating == "sequential"
    assert report.sequences[0].verdict in ("monotonic", "monotonic-narrow")
    assert "sorted capture" in report.reasons[0]


def test_snowflake_ids_are_recognised_and_rate_sequential():
    report = analyze_tokens(snowflake_tokens(200))
    assert report.rating == "sequential"
    assert report.structure.format == "snowflake"
    sources = {t.source: t for t in report.structure.timestamps}
    discord = sources["snowflake layout, discord epoch"]
    assert discord.earliest.startswith("2025-12-06T05:46:40") and discord.non_decreasing
    assert any("Snowflake-style" in reason for reason in report.reasons)


def test_eight_counters_are_enough_but_seven_are_not():
    assert analyze_tokens([str(100 + i) for i in range(MIN_TOKENS_PATTERN)]).rating == "sequential"
    report = analyze_tokens([str(100 + i) for i in range(MIN_TOKENS_PATTERN - 1)])
    assert report.rating == "insufficient-data"
    assert report.to_signals() == []
    assert any(reason.startswith("observed, not rated:") and "constant 1" in reason for reason in report.reasons)


# --- ratings: low entropy --------------------------------------------------

def test_short_numeric_codes_rate_low_entropy():
    report = analyze_tokens(digit_tokens(31, 1000, 6))
    assert report.rating == "low-entropy"
    assert report.capacity_bits == pytest.approx(6 * math.log2(10))
    assert report.entropy_bits == pytest.approx(19.9, abs=0.2)
    assert "at most about 19.9 bits" in report.reasons[0]
    # The digits themselves are uniform: the weakness is size, not bias.
    assert not any(t.status == "fail" for t in report.tests)
    assert [s.kind for s in report.to_signals()] == ["sequencer.low-entropy"]


def test_short_hex_token_rates_low_entropy_even_in_a_small_sample():
    report = analyze_tokens(hex_tokens(32, 12, 4))
    assert report.rating == "low-entropy"
    assert report.capacity_bits == 32.0


def test_tokens_drawn_from_a_small_pool_rate_low_entropy_by_duplicates():
    pool = hex_tokens(33, 40)
    r = random.Random(34)
    tokens = [pool[_below(r, 40, 6)] for _ in range(300)]
    report = analyze_tokens(tokens)
    d = report.duplicates
    assert report.rating == "low-entropy"
    assert d.total == 300 and d.distinct == len(set(tokens)) and d.duplicates == 300 - d.distinct
    assert d.colliding_pairs > 500 and d.expected_pairs_64bit < 1e-10 and d.expected_pairs_capacity < 1e-20
    # 40 equally likely values are about 5.3 bits.
    assert d.implied_bits == pytest.approx(math.log2(40), abs=0.4)
    assert any("repeated values" in reason and "freshly issued" in reason for reason in report.reasons)


def test_identical_tokens_rate_low_entropy_and_stay_redacted():
    token = hex_tokens(35, 1)[0]
    report = analyze_tokens([token] * 20)
    assert report.rating == "low-entropy"
    assert report.reasons[0] == "all 20 tokens are identical: nothing varies across the sample"
    assert report.structure.variable_positions == 0 and report.entropy_bits == 0.0
    assert token not in output_of(report)
    assert report.structure.constant_prefix.endswith("chars]")


def test_biased_characters_lower_the_entropy_estimate():
    r = random.Random(36)
    # 20 hex characters that only ever take four values: 40 bits, not 80.
    tokens = ["".join("048c"[r.getrandbits(2)] for _ in range(20)) for _ in range(400)]
    report = analyze_tokens(tokens)
    assert report.rating == "low-entropy"
    assert report.capacity_bits == 80.0
    assert report.entropy_bits == pytest.approx(40.0, abs=0.5)
    assert any("estimated effective entropy is about 40" in reason for reason in report.reasons)
    # The two low bits of every nibble never change and are excluded, the two
    # high bits are uniform: the bit tests pass and the entropy figure carries the finding.
    assert report.bits_per_token == 40.0
    assert test_by_name(report, "monobit").status == "pass"


def test_birthday_figures_for_a_clean_sample():
    d = analyze_tokens(hex_tokens(37, 200)).duplicates
    assert (d.duplicates, d.colliding_pairs, d.most_common, d.implied_bits) == (0, 0, 1, None)
    assert d.expected_pairs_64bit == pytest.approx(200 * 199 / 2 / 2 ** 64, rel=1e-9)
    assert d.even_chance_tokens_log2 == pytest.approx(math.log2(1.1774) + 64.0)
    assert d.examples == ()


# --- ratings: structured ---------------------------------------------------

def test_uuid_v7_is_flagged_time_ordered():
    report = analyze_tokens(uuid7_tokens(41, 300))
    stamp = report.structure.timestamps[0]
    assert report.rating == "structured"
    assert "UUID version 7 is time-ordered" in report.reasons[0]
    assert stamp.source == "uuid v7" and stamp.earliest == "2025-12-06T05:46:40Z" and stamp.non_decreasing
    assert stamp.span_seconds == pytest.approx(299 * 0.037, abs=1e-3)
    # Only the 74 random bits are tested, and they pass.
    assert report.bits_per_token == 74.0
    assert not any(t.status == "fail" for t in report.tests)
    assert [(s.kind, s.severity) for s in report.to_signals()] == [("sequencer.structured", "info")]


def test_uuid_v1_is_flagged_time_based_with_decoded_timestamps():
    report = analyze_tokens(uuid1_tokens(200))
    stamp = report.structure.timestamps[0]
    assert report.rating in ("low-entropy", "structured")
    assert any("UUID version 1 is time-based" in reason for reason in report.reasons)
    assert stamp.unit == "100 ns ticks" and stamp.earliest == "2025-12-06T05:46:40Z"
    assert stamp.latest == "2025-12-06T05:56:37Z"
    assert "no random field" in report.bit_source
    assert all(t.status == "skipped" for t in report.tests)


def test_ulid_is_recognised_with_decoded_timestamp():
    report = analyze_tokens(ulid_tokens(42, 300))
    assert report.rating == "structured"
    assert report.structure.format == "ulid" and report.structure.encoding == "crockford-base32"
    assert report.structure.timestamps[0].earliest == "2025-12-06T05:46:40Z"
    assert report.bits_per_token == 80.0
    assert test_by_name(report, "monobit").status == "pass"


def test_ksuid_is_recognised_with_decoded_timestamp():
    report = analyze_tokens(ksuid_tokens(43, 300))
    assert report.rating == "structured"
    assert report.structure.format == "ksuid"
    assert report.structure.timestamps[0].latest == "2025-12-06T05:51:39Z"
    assert report.bits_per_token == 128.0


def test_label_in_front_of_random_alnum_is_not_mistaken_for_ksuid_or_base64():
    tokens = ["A1b2C" + t for t in alnum_tokens(44, 300, 22)]
    report = analyze_tokens(tokens)
    assert report.structure.format == "text"
    assert report.rating == "no-weakness-observed"
    assert all(t.status == "skipped" for t in report.tests[:4])


def test_jwt_is_recognised_and_deferred_to_the_jwt_analyzer():
    tokens = jwt_tokens(45, 120)
    report = analyze_tokens(tokens)
    assert report.rating == "structured"
    assert report.structure.format == "jwt"
    assert "raven.analyzers.jwt_inspect" in report.reasons[0]
    assert all(t.status == "skipped" and "JWT" in t.detail for t in report.tests)
    assert report.hamming is None
    assert tokens[0] not in output_of(report)
    assert tokens[0].split(".")[2] not in output_of(report)


def test_leading_epoch_in_hex_tokens_is_flagged():
    r = random.Random(46)
    tokens = ["%08x%024x" % (BASE_SECONDS + 2 * i, r.getrandbits(96)) for i in range(200)]
    report = analyze_tokens(tokens)
    stamp = report.structure.timestamps[0]
    assert report.rating == "structured"
    assert stamp.source == "leading 32 bits" and stamp.unit == "epoch seconds"
    assert stamp.earliest == "2025-12-06T05:46:40Z"
    assert any("increasing across the sample" in reason for reason in report.reasons)
    assert test_by_name(report, "serial-correlation").status == "fail"


def test_constant_bytes_in_front_of_random_hex_are_not_read_as_a_timestamp():
    tokens = ["65a1b2" + t for t in hex_tokens(47, 300, 13)]
    report = analyze_tokens(tokens)
    assert report.structure.timestamps == ()
    assert report.rating == "no-weakness-observed"
    assert report.bits_per_token == 104.0 and report.structure.constant_prefix_length == 6


def test_separator_fields_with_timestamp_and_counter_are_described():
    r = random.Random(48)
    tokens = ["user42-%d-%016x" % (BASE_SECONDS + 3 * i, r.getrandbits(64)) for i in range(200)]
    report = analyze_tokens(tokens)
    kinds = [(f.index, f.kind, f.constant) for f in report.structure.fields]
    assert report.rating == "structured"
    assert report.structure.format == "text" and report.structure.separators == ("-",)
    assert kinds == [(0, "lower-alnum", True), (1, "digits", False), (2, "hex-lower", False)]
    assert report.structure.fields[0].value == "user42"
    assert report.structure.fields[1].pattern == "constant-increment"
    assert report.structure.timestamps[0].source == "field 1"
    assert any("field 1 changes by a constant 3" in reason for reason in report.reasons)


def test_base64_of_json_is_decoded_and_not_uniform():
    r = random.Random(49)
    tokens = [
        base64.b64encode(json.dumps({"u": r.getrandbits(9), "n": r.getrandbits(32)}).encode()).decode()
        for _ in range(400)
    ]
    report = analyze_tokens(tokens)
    assert report.structure.format == "base64" and report.structure.encoding == "base64"
    assert report.rating in ("low-entropy", "structured")
    assert test_by_name(report, "monobit").status == "fail"
    assert any("not uniformly random" in reason for reason in report.reasons)


def test_biased_bits_with_enough_entropy_rate_structured():
    r = random.Random(50)
    alphabet = "0123456701234567abcdef89"     # the high bit of a nibble is set a third of the time
    tokens = ["".join(alphabet[_below(r, 24, 5)] for _ in range(32)) for _ in range(500)]
    report = analyze_tokens(tokens)
    assert report.rating == "structured"
    assert report.entropy_bits > 120
    assert test_by_name(report, "monobit").status == "fail"
    assert test_by_name(report, "chi-square-per-position").status == "fail"
    assert "monobit" in report.reasons[0] and "uneven character spread" in report.reasons[0]


def test_sorted_random_capture_is_called_out_instead_of_rated_sequential():
    report = analyze_tokens(sorted(hex_tokens(51, 300)))
    assert report.rating == "structured"
    assert report.sequences[0].verdict == "monotonic"
    assert "sorted capture" in report.reasons[0]
    assert test_by_name(report, "serial-correlation").status == "fail"


def test_successive_tokens_that_differ_in_few_bits_fail_the_hamming_test():
    r = random.Random(52)
    value, tokens = r.getrandbits(128), []
    for _ in range(300):
        value ^= 1 << _below(r, 128, 7)
        tokens.append("%032x" % value)
    report = analyze_tokens(tokens)
    assert report.hamming.unit == "bits" and report.hamming.maximum == 1
    assert report.hamming.expected == pytest.approx(report.hamming.width / 2)
    assert test_by_name(report, "hamming-distance").status == "fail"
    assert report.rating in ("structured", "low-entropy")


# --- sample size -----------------------------------------------------------

@pytest.mark.parametrize("count", [1, 2, 5, 7])
def test_tiny_random_samples_rate_insufficient_data(count):
    report = analyze_tokens(hex_tokens(61, count))
    assert report.rating == "insufficient-data"
    assert "too small to rate" in report.reasons[0]
    assert all(t.status == "skipped" for t in report.tests)
    assert report.supports["pattern-rating"] is False
    assert report.to_signals() == []


def test_empty_sample_rates_insufficient_data():
    report = analyze_tokens([])
    assert report.rating == "insufficient-data" and report.sample_size == 0
    assert report.structure is None and report.tests == () and report.duplicates is None
    assert json.loads(json.dumps(report.to_dict()))["rating"] == "insufficient-data"
    assert "Rating: insufficient-data" in report.render_text()


def test_medium_sample_without_pattern_gets_no_randomness_verdict():
    report = analyze_tokens(hex_tokens(62, MIN_TOKENS_RANDOMNESS - 1))
    assert report.rating == "insufficient-data"
    assert "too few for the randomness tests" in report.reasons[0]
    assert all(t.status == "skipped" for t in report.tests)
    assert f"needs at least {MIN_TOKENS_RANDOMNESS} tokens" in test_by_name(report, "monobit").detail
    assert report.bits_analyzed == 0
    assert report.supports["structure"] and not report.supports["bit-tests"]


def test_sample_statement_names_what_the_size_supports():
    small = analyze_tokens(hex_tokens(63, 3)).sample_statement
    large = analyze_tokens(hex_tokens(63, 300)).sample_statement
    assert small.startswith("3 tokens support: length and charset only")
    assert "randomness tests on 38400 bits" in large and "would go unnoticed" in large
    for text in (small, large):
        assert "No sample size can prove that tokens are unpredictable" in text


def test_enough_tokens_but_too_few_bits_skips_the_bit_tests():
    report = analyze_tokens(hex_tokens(64, 120, 2))       # 120 x 16 bits = 1920 bits
    assert report.rating == "low-entropy"
    monobit = test_by_name(report, "monobit")
    assert monobit.status == "skipped" and str(MIN_BITS_FOR_BIT_TESTS) in monobit.detail


def test_chi_square_needs_enough_tokens_per_character():
    few = analyze_tokens(hex_tokens(65, CHI2_MIN_EXPECTED * 16 - 1))
    enough = analyze_tokens(hex_tokens(65, CHI2_MIN_EXPECTED * 16))
    assert test_by_name(few, "chi-square-per-position").status == "skipped"
    assert all(p.chi2_p is None for p in few.positions)
    assert test_by_name(enough, "chi-square-per-position").status == "pass"
    assert all(0.0 <= p.chi2_p <= 1.0 for p in enough.positions)


# --- structure and entropy -------------------------------------------------

def test_structure_reports_constant_parts_and_charsets():
    tokens = ["v2." + t + "!" for t in hex_tokens(71, 200)]
    s = analyze_tokens(tokens).structure
    assert s.fixed_length and (s.min_length, s.max_length) == (36, 36) and s.lengths == ((36, 200),)
    assert (s.constant_prefix, s.constant_prefix_length) == ("v2.", 3)
    assert (s.constant_suffix, s.constant_suffix_length) == ("!", 1)
    assert s.constant_positions == (0, 1, 2, 35) and s.constant_position_count == 4
    assert s.variable_positions == 32
    assert (s.charset, s.alphabet_size) == ("hex-lower", 16)
    assert s.format == "hex" and s.encoding == "hex" and s.decoded_bits == (128, 128)


def test_per_position_statistics():
    report = analyze_tokens(["k" + t for t in hex_tokens(72, 320)])
    first, second = report.positions[0], report.positions[1]
    assert len(report.positions) == 33
    assert (first.constant, first.distinct, first.charset, first.entropy_bits) == (True, 1, "lower", 0.0)
    assert (second.constant, second.distinct, second.charset, second.present) == (False, 16, "hex-lower", 320)
    assert 3.9 < second.entropy_bits <= 4.0
    assert first.chi2_p is None and second.chi2_p is not None


def test_entropy_counts_variable_positions_only():
    plain = analyze_tokens(hex_tokens(73, 400))
    labelled = analyze_tokens(["session-id=" + t for t in hex_tokens(73, 400)])
    assert plain.entropy_bits == pytest.approx(128.0, abs=0.5)
    assert plain.entropy_plugin_bits <= plain.entropy_bits <= plain.capacity_bits == 128.0
    assert labelled.entropy_bits == pytest.approx(plain.entropy_bits)
    assert labelled.capacity_bits == plain.capacity_bits
    assert "not a bound in either direction" in plain.entropy_caveat


def test_variable_length_tokens_are_handled_and_noted():
    r = random.Random(74)
    tokens = [str(r.getrandbits(40 + (i % 3) * 20)) for i in range(300)]
    report = analyze_tokens(tokens)
    assert report.structure.fixed_length is False
    assert report.structure.min_length < report.structure.max_length
    assert any("token length varies" in note for note in report.notes)
    assert report.hamming is None
    assert report.positions[-1].present < 300


def test_character_level_hamming_for_text_tokens():
    report = analyze_tokens(alnum_tokens(75, 300, 24))
    h = report.hamming
    assert (h.unit, h.width, h.pairs) == ("characters", 24, 299)
    assert h.mean == pytest.approx(24 * 61 / 62, abs=0.2) and h.expected == pytest.approx(h.mean, abs=0.2)
    assert sum(h.histogram) == 299 and 0.0 <= h.p_value <= 1.0


def test_bit_level_hamming_is_near_half_for_random_tokens():
    h = analyze_tokens(hex_tokens(76, 400)).hamming
    assert (h.unit, h.width, h.expected) == ("bits", 128, 64.0)
    assert h.mean == pytest.approx(64.0, abs=1.5) and 5.0 < h.stdev < 6.5
    assert h.minimum > 30 and h.maximum < 98


def test_alphanumeric_only_sample_is_not_decoded_as_base64():
    report = analyze_tokens(alnum_tokens(77, 300, 22))
    assert report.structure.format == "text" and report.structure.charset == "alnum"
    assert "no byte decoding" in report.bit_source


def test_labelled_base64url_body_is_decoded_without_the_label():
    tokens = ["tok_" + t for t in b64url_tokens(78, 700, 24)]
    report = analyze_tokens(tokens)
    assert report.structure.format == "base64url"
    assert report.bits_per_token == 192.0
    assert report.rating == "no-weakness-observed"


# --- issue timestamps ------------------------------------------------------

def test_issued_at_restores_issue_order_and_reports_time_correlation():
    tokens = [str(5000 + 17 * i + (i * 7) % 5) for i in range(120)]
    stamps = [BASE_SECONDS + 60 * i for i in range(120)]
    order = list(range(120))
    r = random.Random(81)
    order.sort(key=lambda _: r.getrandbits(32))
    shuffled = analyze_tokens([tokens[i] for i in order])
    restored = analyze_tokens([tokens[i] for i in order], issued_at=[stamps[i] for i in order])
    assert shuffled.rating != "sequential"
    assert restored.rating == "sequential"
    assert restored.sequences[0].time_correlation == pytest.approx(1.0)
    assert restored.sequences[0].time_correlation_p < 1e-10
    assert any("re-ordered by issued_at" in note for note in restored.notes)
    assert any("follows the issue time" in reason for reason in restored.reasons)


def test_embedded_timestamp_is_compared_with_issue_time():
    tokens = [str(BASE_MS + 250 * i + (i * 13) % 90) for i in range(150)]
    report = analyze_tokens(tokens, issued_at=[BASE_SECONDS + 0.25 * i for i in range(150)])
    stamp = report.structure.timestamps[0]
    assert stamp.unit == "epoch milliseconds"
    assert 0.0 <= stamp.issued_offset_median <= 0.09 and stamp.issued_offset_spread <= 0.09
    assert any("tracks the supplied issue time" in reason for reason in report.reasons)
    assert report.rating == "sequential"


def test_now_narrows_the_plausible_timestamp_window():
    tokens = [str(BASE_SECONDS + 61 * i) for i in range(40)]
    assert analyze_tokens(tokens).structure.timestamps[0].unit == "epoch seconds"
    assert analyze_tokens(tokens, now=BASE_SECONDS + 10 ** 6).structure.timestamps != ()
    assert analyze_tokens(tokens, now=BASE_SECONDS - 10 ** 7).structure.timestamps == ()


@pytest.mark.parametrize("issued_at", [
    [1.0, 2.0],                       # wrong length
    [1.0, 2.0, "3"],                  # not a number
    [1.0, 2.0, float("nan")],         # not finite
    [1.0, 2.0, True],                 # bool is not a timestamp
    5,                                # not a sequence
])
def test_bad_issued_at_raises_documented_error(issued_at):
    with pytest.raises(SequencerError):
        analyze_tokens(["aa", "bb", "cc"], issued_at=issued_at)


@pytest.mark.parametrize("now", ["soon", float("inf"), True])
def test_bad_now_raises_documented_error(now):
    with pytest.raises(SequencerError):
        analyze_tokens(["aa", "bb"], now=now)


# --- input handling, hostile and malformed input ---------------------------

@pytest.mark.parametrize("tokens", [None, 5, 3.5, object()])
def test_non_iterable_tokens_raise_documented_error(tokens):
    with pytest.raises(SequencerError) as excinfo:
        analyze_tokens(tokens)
    assert "iterable" in str(excinfo.value)


def test_one_string_is_split_on_whitespace():
    tokens = hex_tokens(91, 12)
    report = analyze_tokens("\n".join(tokens) + "\n\n  ")
    assert report.sample_size == 12 and report.received == 12
    assert analyze_tokens("\r\n".join(tokens).encode()).sample_size == 12


def test_mixed_item_types_are_coerced_or_skipped():
    report = analyze_tokens(["  abc123  ", b"def456", 789012, "", None, 1.5, ["x"], True, "ghi789"])
    assert report.received == 9 and report.sample_size == 4 and report.skipped == 5
    assert any("were skipped: 4" in note for note in report.notes)
    assert report.structure.min_length == 6


def test_overlong_tokens_are_cut_and_position_statistics_are_capped():
    tokens = [t * 40 for t in hex_tokens(92, 10, 64)]            # 5120 characters each
    report = analyze_tokens(tokens)
    assert report.structure.max_length == MAX_TOKEN_CHARS
    assert len(report.positions) == MAX_POSITIONS
    assert any("were cut: 10" in note for note in report.notes)
    assert any(f"first {MAX_POSITIONS} characters" in note for note in report.notes)


def test_token_count_is_bounded_even_for_an_endless_iterator():
    report = analyze_tokens(map(str, itertools.count()))
    assert report.sample_size == MAX_TOKENS
    assert any(f"first {MAX_TOKENS} tokens" in note for note in report.notes)
    assert report.rating == "sequential"


@pytest.mark.parametrize("tokens", [
    ["\x00\x01\x02", "\x00\x01\x03", "\x7f\x1b[31m"] * 5,
    ["𐏿" + str(i) for i in range(20)],
    ["‮" + chr(0x1F600 + i) * 5 for i in range(20)],
    ["=" * 50, "==", "=", "===="] * 4,
    ["-" * 300 + str(i) for i in range(40)],
    ["eyJ.", "eyJ..", "eyJa.b.c", "eyJ" + "." * 300] * 3,
    ["0" * 500 + str(i) for i in range(30)],
    ["9" * 4096] * 9,
    ["a"] * 3 + ["b" * 4000] * 3 + ["" for _ in range(50)],
    [" ", "\t", "\n"],
], ids=["control", "surrogates", "bidi-emoji", "padding-only", "separators", "broken-jwt",
        "long-digits", "huge-number", "ragged", "blank"])
def test_malformed_and_hostile_tokens_give_a_clean_report(tokens):
    report = analyze_tokens(tokens, label="hostile\x1b[2J\nlabel")
    assert report.rating in RATINGS
    text = report.render_text()
    assert "\x1b" not in text and "\x00" not in text
    assert json.loads(json.dumps(report.to_dict()))["rating"] == report.rating
    assert all(isinstance(s, Signal) for s in report.to_signals())


def test_label_is_clipped_and_made_printable():
    report = analyze_tokens(hex_tokens(93, 10), label="acct\x00 A\n" + "x" * 5000)
    assert len(report.label) <= 120 and "\n" not in report.label and "\x00" not in report.label
    assert report.render_text().splitlines()[0].startswith("Token sequencer report: acct A")


def test_one_megabyte_of_hostile_text_is_fast():
    blob = ("eyJ" + "-_.:|/~,;" * 20 + "=" * 30 + " ") * 4700
    assert len(blob) > 1_000_000
    start = time.perf_counter()
    report = analyze_tokens(blob)
    assert time.perf_counter() - start < 2.0
    assert report.rating in RATINGS


def test_twenty_thousand_tokens_are_analysed_quickly():
    tokens = hex_tokens(94, 20_000)
    start = time.perf_counter()
    report = analyze_tokens(tokens)
    elapsed = time.perf_counter() - start
    assert elapsed < 3.0, elapsed
    assert report.sample_size == 20_000 and report.bits_analyzed == 20_000 * 128
    assert "10000 bits" in test_by_name(report, "longest-run").detail
    assert report.rating == "no-weakness-observed"


# --- output: redaction, serialisation, determinism, signals ----------------

def test_raw_tokens_never_appear_in_any_output():
    samples = [
        hex_tokens(111, 150),
        [FAKE_KEY_PREFIX + t for t in alnum_tokens(112, 150, 24)],
        ["ORD-%06d" % (100 + i) for i in range(30)],
        ["user42-%d-%s" % (BASE_SECONDS + i, t) for i, t in enumerate(hex_tokens(113, 60, 8))],
        hex_tokens(114, 5) * 30,
        uuid7_tokens(115, 120),
        [str(BASE_MS + 250 * i) for i in range(60)],
        b64_tokens(116, 40, 21),
    ]
    for tokens in samples:
        text = output_of(analyze_tokens(tokens, label="sample"))
        for token in tokens:
            assert token not in text
            if len(token) >= 24:
                assert token[:20] not in text and token[-20:] not in text


def test_credential_shaped_tokens_show_at_most_a_short_label():
    tokens = [FAKE_KEY_PREFIX + t for t in alnum_tokens(117, 200, 24)]
    report = analyze_tokens(tokens)
    assert report.structure.constant_prefix == FAKE_KEY_PREFIX
    text = output_of(report)
    assert all(t[len(FAKE_KEY_PREFIX):] not in text for t in tokens)
    assert all(t[: len(FAKE_KEY_PREFIX) + 6] not in text for t in tokens)


def test_long_constant_prefix_is_shortened():
    constant = alnum_tokens(118, 1, 40)[0]
    report = analyze_tokens([constant + t for t in hex_tokens(119, 50)])
    shown = report.structure.constant_prefix
    assert report.structure.constant_prefix_length == 40
    assert shown.startswith(constant[:12]) and shown.endswith("[+28 chars]")
    assert constant[:13] not in output_of(report)


def test_duplicate_examples_are_redacted():
    tokens = hex_tokens(120, 3) * 10
    d = analyze_tokens(tokens).duplicates
    assert len(d.examples) == 3 and all(count == 10 for _, count in d.examples)
    assert all("redacted" in shown and len(shown) < 32 for shown, _ in d.examples)


def test_to_dict_is_json_serialisable_and_complete():
    report = analyze_tokens(["%032x" % (2 ** 100 + i * 2 ** 70) for i in range(40)], label="big steps")
    data = json.loads(json.dumps(report.to_dict()))
    assert set(data) >= {
        "label", "sample_size", "sample_statement", "supports", "structure", "positions", "entropy_bits",
        "capacity_bits", "entropy_caveat", "bit_source", "tests", "significance", "sequences", "duplicates",
        "hamming", "rating", "reasons", "notes", "signals",
    }
    assert data["rating"] == "sequential" and data["signals"][0]["severity"] == "medium"
    # Integers beyond 2**53 travel as strings.
    assert data["sequences"][0]["constant_increment"] == str(2 ** 70)
    assert data["structure"]["format"] == "hex" and len(data["positions"]) == 32


def test_render_text_summarises_the_report():
    text = analyze_tokens(hex_tokens(121, 300), label="csrf").render_text()
    for needle in ("Token sequencer report: csrf", "Rating: no-weakness-observed", "Sample: 300 tokens",
                   "Structure: length 32", "Entropy: about", "Tests (per-test significance", "monobit",
                   "Duplicates: 0 repeated", "Hamming distance between successive tokens"):
        assert needle in text


def test_reports_are_deterministic():
    for make in (lambda: hex_tokens(122, 300), lambda: uuid7_tokens(123, 150),
                 lambda: ["ORD-%05d" % i for i in range(50)], lambda: alnum_tokens(124, 150, 20)):
        first, second = analyze_tokens(make(), label="d"), analyze_tokens(make(), label="d")
        assert first.to_dict() == second.to_dict()
        assert first.render_text() == second.render_text()
        assert first == second


def test_signals_never_exceed_medium_and_carry_no_verdict_wording():
    samples = [
        [str(i) for i in range(200)], digit_tokens(131, 300, 5), hex_tokens(132, 4) * 50,
        uuid7_tokens(133, 150), uuid1_tokens(150), jwt_tokens(134, 40), snowflake_tokens(100),
        sorted(hex_tokens(135, 200)), ["k%04d-%s" % (i, t) for i, t in enumerate(alnum_tokens(136, 150, 20))],
    ]
    seen = set()
    for tokens in samples:
        for signal in analyze_tokens(tokens, label="acct A").to_signals():
            seen.add(signal.kind)
            assert signal.analyzer == "sequencer" and signal.location == "acct A"
            assert signal.severity in ("info", "low", "medium")
            assert "vulnerable" not in signal.title.lower()
            assert signal.evidence.startswith("acct A: ") and "rating" in signal.evidence
            assert all(token not in signal.evidence for token in tokens if len(token) >= 8)
    assert seen == {"sequencer.sequential", "sequencer.low-entropy", "sequencer.structured"}


def test_ratings_and_exports_are_stable():
    assert RATINGS == ("insufficient-data", "no-weakness-observed", "structured", "low-entropy", "sequential")
    for name in sequencer.__all__:
        assert hasattr(sequencer, name), name
    assert isinstance(analyze_tokens(["a"]), SequencerReport)
    assert isinstance(analyze_tokens(hex_tokens(137, 100)).tests[0], StatResult)


# --- compare_samples -------------------------------------------------------

def test_compare_samples_separates_shared_and_per_account_parts():
    a = ["sess_u1042_" + t for t in hex_tokens(141, 50, 12)]
    b = ["sess_u2077_" + t for t in hex_tokens(142, 50, 12)]
    c = compare_samples(a, b, label_a="alice", label_b="bob")
    assert isinstance(c, SampleComparison)
    assert (c.size_a, c.size_b, c.same_length, c.same_format, c.same_charset) == (50, 50, True, True, True)
    assert (c.shared_prefix, c.shared_prefix_length) == ("sess_u", 6)
    assert c.position_map == "SSSSSS" + "ASAA" + "S" + "V" * 24
    assert (c.shared_constant_positions, c.per_sample_constant_positions, c.variable_positions) == (8, 3, 24)
    assert [(start, end) for start, end, _, _ in c.segments] == [(6, 7), (8, 10)]
    assert c.common_tokens == 0
    assert any("account, tenant or session owner" in note for note in c.notes)


def test_compare_samples_redacts_per_sample_parts():
    a = ["acct-AAAA1111BBBB2222-" + t for t in hex_tokens(143, 30)]
    b = ["acct-CCCC3333DDDD4444-" + t for t in hex_tokens(144, 30)]
    c = compare_samples(a, b)
    text = c.render_text() + json.dumps(c.to_dict())
    assert "AAAA1111BBBB2222" not in text and "CCCC3333DDDD4444" not in text
    assert c.segments[0][:2] == (5, 21) and "redacted" in c.segments[0][2]
    assert all(token not in text for token in a + b)
    assert c.shared_prefix == "acct-"


def test_compare_samples_counts_values_seen_in_both():
    shared = hex_tokens(145, 5)
    c = compare_samples(shared + hex_tokens(146, 20), shared + hex_tokens(147, 20))
    assert c.common_tokens == 5
    assert c.per_sample_constant_positions == 0 and c.variable_positions == 32
    assert any("occur in both samples" in note for note in c.notes)


def test_compare_samples_with_different_lengths_compares_prefix_and_suffix_only():
    a = ["id:%d;end" % (10 ** 6 + 37 * i) for i in range(20)]
    b = ["id:%d;end" % (10 ** 9 + 91 * i) for i in range(20)]
    c = compare_samples(a, b)
    assert c.same_length is False and c.position_map == "" and c.segments == ()
    assert c.shared_prefix_length >= 3 and c.shared_suffix_length == 4
    assert (c.lengths_a, c.lengths_b) == ((14, 14), (17, 17))
    assert any("only the constant prefix and suffix were compared" in note for note in c.notes)


def test_compare_samples_handles_empty_small_and_bad_input():
    empty = compare_samples([], ["abc"])
    assert empty.size_a == 0 and "nothing to compare" in empty.notes[0]
    assert json.loads(json.dumps(empty.to_dict()))["position_map"] == ""
    small = compare_samples(["ab1", "ab2"], ["ab3", "ab4"])
    assert any(f"fewer than {MIN_TOKENS_PATTERN} tokens" in note for note in small.notes)
    with pytest.raises(SequencerError):
        compare_samples(None, ["abc"])
    assert compare_samples(["x"], ["x"], label_a="", label_b="\x00").label_a == "a"


# --- estimate_bits_needed --------------------------------------------------

def test_estimate_bits_needed_for_a_128_bit_hex_token():
    needs = {r.test: r for r in estimate_bits_needed(128, alphabet_size=16)}
    assert all(isinstance(r, SampleRequirement) for r in needs.values())
    assert needs["structure"].min_tokens == 2 and needs["pattern-rating"].min_tokens == MIN_TOKENS_PATTERN
    for name in ("monobit", "block-frequency", "runs", "longest-run"):
        assert needs[name].min_bits == MIN_BITS_FOR_BIT_TESTS
        assert needs[name].min_tokens == MIN_TOKENS_RANDOMNESS
    assert needs["chi-square-per-position"].min_tokens == CHI2_MIN_EXPECTED * 16
    assert needs["serial-correlation"].min_tokens == MIN_TOKENS_RANDOMNESS
    assert "2.17e+19" in needs["duplicates"].basis
    assert "6272" in needs["longest-run"].basis and "750000" in needs["longest-run"].basis
    assert json.loads(json.dumps([r.to_dict() for r in needs.values()]))[0]["test"] == "structure"


def test_estimate_bits_needed_scales_with_bits_per_token():
    assert {r.test: r.min_tokens for r in estimate_bits_needed(8)}["monobit"] == MIN_BITS_FOR_BIT_TESTS // 8
    unknown = {r.test: r for r in estimate_bits_needed()}
    assert unknown["monobit"].min_tokens is None and unknown["chi-square-per-position"].min_tokens is None
    assert unknown["monobit"].min_bits == MIN_BITS_FOR_BIT_TESTS
    assert {r.test: r.min_tokens for r in estimate_bits_needed(alphabet_size=64)}["chi-square-per-position"] == 640


def test_estimate_bits_needed_matches_what_the_analyzer_does():
    needs = {r.test: r.min_tokens for r in estimate_bits_needed(128, alphabet_size=16)}
    enough = analyze_tokens(hex_tokens(151, needs["chi-square-per-position"]))
    assert all(t.status == "pass" for t in enough.tests)
    short = analyze_tokens(hex_tokens(151, needs["monobit"] - 1))
    assert all(t.status == "skipped" for t in short.tests)


@pytest.mark.parametrize("args, kwargs", [
    ((-1,), {}), ((float("nan"),), {}), (("128",), {}), ((128,), {"alphabet_size": -4}), ((True,), {}),
])
def test_estimate_bits_needed_rejects_bad_arguments(args, kwargs):
    with pytest.raises(SequencerError):
        estimate_bits_needed(*args, **kwargs)
