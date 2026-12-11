"""CVSS calculator: known vector/score pairs, exact rounding, parsing, building and bounds."""
import inspect
import itertools
import json
import math
import time
from decimal import ROUND_HALF_UP, Decimal
from fractions import Fraction

import pytest

from raven.analyzers.base import SEVERITIES
from raven.reportkit import cvss as mod
from raven.reportkit.cvss import (
    CvssError,
    CvssScore,
    CvssVector,
    build_vector,
    describe,
    nomenclature,
    normalize_vector,
    parse_vector,
    score,
    severity_rating,
    suggest_vector,
    to_raven_severity,
)

# Built from pieces so the file never contains a credential-shaped literal.
SECRET = "sk_" "live_" + "a1B2c3D4" * 4

# Base vector (without prefix) -> Base score. The values are identical for
# v3.0 and v3.1; each one also agrees with the independent float evaluation of
# the specification formulas in ``_reference_base`` below.
V3_BASE = [
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
    ("AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
    ("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 4.3),
    ("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", 4.3),
    ("AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", 5.4),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", 6.5),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", 7.3),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    ("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
    ("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", 6.5),
    ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ("AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 9.1),
    ("AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H", 9.0),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6),
    ("AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 8.8),
    ("AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),
    ("AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.0),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H", 6.5),
    ("AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.5),
    ("AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 6.7),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1),
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8),
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N", 5.3),
    ("AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N", 4.9),
    ("AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
    ("AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N", 4.8),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
    ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 3.3),
    ("AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 4.6),
    ("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H", 6.5),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H", 8.6),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", 8.2),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H", 9.1),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H", 9.1),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", 7.5),
    ("AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.5),
    ("AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H", 8.0),
    ("AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 6.5),
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N", 5.8),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N", 4.7),
    ("AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.4),
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N", 7.2),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N", 7.4),
    ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N", 7.7),
    ("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", 5.5),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N", 4.3),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", 5.4),
    ("AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:N", 3.8),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L", 6.3),
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H", 5.5),
    ("AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H", 4.9),
    ("AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.3),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
    ("AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N", 6.8),
    ("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N", 8.1),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", 4.8),
    ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2),
    ("AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 6.2),
    ("AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.1),
    ("AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N", 4.7),
    ("AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N", 4.4),
    ("AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H", 5.5),
    ("AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 8.2),
    ("AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 6.5),
    ("AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N", 6.5),
    ("AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N", 5.6),
]

V2_BASE = [
    ("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5),
    ("AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0),
    ("AV:N/AC:M/Au:N/C:N/I:P/A:N", 4.3),
    ("AV:N/AC:L/Au:N/C:P/I:N/A:N", 5.0),
    ("AV:N/AC:L/Au:N/C:N/I:N/A:P", 5.0),
    ("AV:N/AC:M/Au:N/C:P/I:P/A:P", 6.8),
    ("AV:N/AC:M/Au:N/C:C/I:C/A:C", 9.3),
    ("AV:L/AC:L/Au:N/C:C/I:C/A:C", 7.2),
    ("AV:N/AC:L/Au:S/C:P/I:P/A:P", 6.5),
    ("AV:N/AC:L/Au:S/C:C/I:C/A:C", 9.0),
    ("AV:N/AC:L/Au:N/C:N/I:N/A:C", 7.8),
    ("AV:L/AC:L/Au:N/C:P/I:P/A:P", 4.6),
    ("AV:L/AC:L/Au:N/C:P/I:N/A:N", 2.1),
    ("AV:N/AC:L/Au:S/C:P/I:N/A:N", 4.0),
    ("AV:N/AC:M/Au:N/C:P/I:N/A:N", 4.3),
    ("AV:N/AC:L/Au:N/C:P/I:P/A:N", 6.4),
    ("AV:N/AC:M/Au:S/C:N/I:P/A:N", 3.5),
    ("AV:N/AC:H/Au:N/C:P/I:N/A:N", 2.6),
    ("AV:L/AC:M/Au:N/C:C/I:C/A:C", 6.9),
    ("AV:N/AC:H/Au:N/C:C/I:C/A:C", 7.6),
    ("AV:A/AC:L/Au:N/C:C/I:C/A:C", 8.3),
    ("AV:N/AC:L/Au:N/C:C/I:N/A:N", 7.8),
    ("AV:N/AC:M/Au:N/C:N/I:N/A:P", 4.3),
    ("AV:N/AC:M/Au:N/C:P/I:P/A:N", 5.8),
    ("AV:L/AC:L/Au:N/C:N/I:N/A:C", 4.9),
    ("AV:N/AC:L/Au:N/C:N/I:P/A:N", 5.0),
    ("AV:N/AC:L/Au:S/C:N/I:N/A:P", 4.0),
    ("AV:N/AC:M/Au:N/C:N/I:N/A:C", 7.1),
    ("AV:L/AC:L/Au:N/C:P/I:P/A:N", 3.6),
    ("AV:N/AC:L/Au:N/C:N/I:N/A:N", 0.0),
    ("AV:N/AC:H/Au:N/C:P/I:P/A:P", 5.1),
    ("AV:L/AC:H/Au:N/C:C/I:C/A:C", 6.2),
    ("AV:N/AC:L/Au:N/C:C/I:C/A:N", 9.4),
    ("AV:N/AC:L/Au:N/C:P/I:N/A:P", 6.4),
    ("AV:L/AC:M/Au:N/C:P/I:P/A:P", 4.4),
    ("AV:N/AC:M/Au:S/C:P/I:P/A:P", 6.0),
    ("AV:N/AC:M/Au:S/C:C/I:C/A:C", 8.5),
    ("AV:L/AC:L/Au:N/C:N/I:N/A:P", 2.1),
    ("AV:L/AC:M/Au:N/C:P/I:N/A:N", 1.9),
    ("AV:L/AC:M/Au:N/C:N/I:N/A:C", 4.7),
    ("AV:N/AC:L/Au:S/C:N/I:N/A:C", 6.8),
    ("AV:A/AC:L/Au:N/C:P/I:P/A:P", 5.8),
    ("AV:A/AC:L/Au:N/C:N/I:N/A:C", 6.1),
    ("AV:N/AC:L/Au:S/C:P/I:P/A:N", 5.5),
]

CRIT = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V4_BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


# ---------------------------------------------------------------- independent references

_W_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_W_AC = {"L": 0.77, "H": 0.44}
_W_UI = {"N": 0.85, "R": 0.62}
_W_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_W_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _reference_roundup(value: float) -> float:
    int_input = math.floor(value * 100000 + 0.5)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (int_input // 10000 + 1) / 10.0


def _reference_base(av, ac, pr, ui, s, c, i, a) -> float:
    """Float evaluation of the v3.1 Base formulas, written independently of the module."""
    iss = 1 - (1 - _W_CIA[c]) * (1 - _W_CIA[i]) * (1 - _W_CIA[a])
    if s == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)
    exploitability = 8.22 * _W_AV[av] * _W_AC[ac] * _W_PR[s][pr] * _W_UI[ui]
    if impact <= 0:
        return 0.0
    if s == "U":
        return _reference_roundup(min(impact + exploitability, 10))
    return _reference_roundup(min(1.08 * (impact + exploitability), 10))


def _all_v3_base():
    for av, ac, pr, ui, s, c, i, a in itertools.product("NALP", "LH", "NLH", "NR", "UC",
                                                         "HLN", "HLN", "HLN"):
        yield (av, ac, pr, ui, s, c, i, a), f"AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"


def _reference_v2_base(av, ac, au, c, i, a) -> float:
    w_av = {"L": "0.395", "A": "0.646", "N": "1.0"}
    w_ac = {"H": "0.35", "M": "0.61", "L": "0.71"}
    w_au = {"M": "0.45", "S": "0.56", "N": "0.704"}
    w_cia = {"N": "0", "P": "0.275", "C": "0.660"}
    d = Decimal
    impact = d("10.41") * (1 - (1 - d(w_cia[c])) * (1 - d(w_cia[i])) * (1 - d(w_cia[a])))
    exploitability = 20 * d(w_av[av]) * d(w_ac[ac]) * d(w_au[au])
    factor = d("0") if impact == 0 else d("1.176")
    raw = (d("0.6") * impact + d("0.4") * exploitability - d("1.5")) * factor
    return float(raw.quantize(d("0.1"), rounding=ROUND_HALF_UP))


def _error(callable_, *args, **kwargs) -> str:
    with pytest.raises(CvssError) as caught:
        callable_(*args, **kwargs)
    return str(caught.value)


# ---------------------------------------------------------------- known scores

def test_known_pair_tables_are_large_enough_and_unique():
    assert len(V3_BASE) >= 40 and len(V2_BASE) >= 40
    assert len({v for v, _ in V3_BASE}) == len(V3_BASE)
    assert len({v for v, _ in V2_BASE}) == len(V2_BASE)


@pytest.mark.parametrize("vector,expected", V3_BASE)
def test_v31_known_base_scores(vector, expected):
    assert score("CVSS:3.1/" + vector).base == expected


@pytest.mark.parametrize("vector,expected", V3_BASE)
def test_v30_known_base_scores(vector, expected):
    assert score("CVSS:3.0/" + vector).base == expected


@pytest.mark.parametrize("vector,expected", V2_BASE)
def test_v2_known_base_scores(vector, expected):
    assert score(vector).base == expected


def test_known_v3_pairs_agree_with_independent_reference():
    for vector, expected in V3_BASE:
        letters = [part.split(":")[1] for part in vector.split("/")]
        assert _reference_base(*letters) == expected, vector


def test_v31_base_matches_reference_for_every_base_vector():
    count = 0
    for letters, vector in _all_v3_base():
        assert score("CVSS:3.1/" + vector).base == _reference_base(*letters), vector
        count += 1
    assert count == 2592


def test_v30_and_v31_base_scores_agree_for_every_base_vector():
    for _, vector in _all_v3_base():
        assert score("CVSS:3.0/" + vector).base == score("CVSS:3.1/" + vector).base, vector


def test_v2_base_matches_decimal_reference_for_every_base_vector():
    count = 0
    for av, ac, au, c, i, a in itertools.product("LAN", "HML", "MSN", "NPC", "NPC", "NPC"):
        vector = f"AV:{av}/AC:{ac}/Au:{au}/C:{c}/I:{i}/A:{a}"
        assert score(vector).base == _reference_v2_base(av, ac, au, c, i, a), vector
        count += 1
    assert count == 729


def test_base_scores_stay_in_range_with_one_decimal():
    for _, vector in _all_v3_base():
        base = score("CVSS:3.1/" + vector).base
        assert 0.0 <= base <= 10.0
        assert round(base * 10) == pytest.approx(base * 10, abs=1e-9)


# ---------------------------------------------------------------- rounding

def test_roundup_v31_follows_the_specification_appendix():
    roundup = mod._roundup_v31
    assert roundup(Fraction("4.02")) == Fraction("4.1")
    assert roundup(Fraction("4.00")) == Fraction("4.0")
    assert roundup(Fraction("4.1")) == Fraction("4.1")
    # Below half of the fifth decimal the excess is treated as noise.
    assert roundup(Fraction("4.000004")) == Fraction("4.0")
    assert roundup(Fraction("4.00001")) == Fraction("4.1")
    assert roundup(Fraction(0)) == 0
    assert roundup(Fraction(10)) == 10


def test_roundup_v30_is_an_exact_ceiling():
    roundup = mod._roundup_v30
    assert roundup(Fraction("9.2")) == Fraction("9.2")
    assert roundup(Fraction("9.2000001")) == Fraction("9.3")
    assert roundup(Fraction("4.02")) == Fraction("4.1")
    assert roundup(Fraction(0)) == 0


def test_v2_rounding_is_half_up():
    assert mod._round1(Fraction("9.15")) == Fraction("9.2")
    assert mod._round1(Fraction("7.45")) == Fraction("7.5")
    assert mod._round1(Fraction("7.44")) == Fraction("7.4")


# ---------------------------------------------------------------- v3 temporal / environmental

@pytest.mark.parametrize("suffix,expected", [
    ("E:U/RL:O/RC:U", 7.8),     # 9.8 * 0.91 * 0.95 * 0.92 = 7.794332
    ("E:P/RL:T/RC:R", 8.5),     # 9.8 * 0.94 * 0.96 * 0.96 = 8.489779
    ("E:H/RL:U/RC:C", 9.8),     # every multiplier is 1
    ("E:F", 9.6),               # 9.8 * 0.97 = 9.506
    ("RL:O", 9.4),              # 9.8 * 0.95 = 9.31
])
def test_v31_temporal_scores(suffix, expected):
    result = score(f"CVSS:3.1/{CRIT}/{suffix}")
    assert result.base == 9.8
    assert result.temporal == expected
    assert result.environmental is None


def test_v31_temporal_of_another_base():
    # 7.5 * 0.97 * 0.95 = 6.91125
    result = score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:F/RL:O/RC:C")
    assert (result.base, result.temporal) == (7.5, 7.0)


@pytest.mark.parametrize("version", ["3.0", "3.1"])
def test_temporal_exact_tenth_is_not_inflated(version):
    # 10.0 * 0.92 is exactly 9.2; binary floating point would give 9.3 under v3.0.
    result = score(f"CVSS:{version}/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/RC:U")
    assert (result.base, result.temporal) == (10.0, 9.2)


@pytest.mark.parametrize("suffix,expected", [
    ("CR:L/IR:L/AR:L", 8.0),    # MISS 0.626752 -> 4.02375 + 3.88704 = 7.91079
    ("CR:H/IR:H/AR:H", 9.8),    # MISS capped at 0.915 -> 5.8743 + 3.88704 = 9.76134
    ("MAV:L", 8.4),             # same as the Base score of the AV:L vector
    ("MC:N/MI:N/MA:N", 0.0),    # no modified impact
    ("CR:M/IR:M/AR:M", 9.8),    # Medium requirements leave the score unchanged
])
def test_v31_environmental_scores(suffix, expected):
    result = score(f"CVSS:3.1/{CRIT}/{suffix}")
    assert result.base == 9.8
    assert result.temporal is None
    assert result.environmental == expected


def test_environmental_score_includes_temporal_multipliers():
    # Modified Scope Changed, MPR:H (0.5): 1.08 * (3.37188 + 2.28645) = 6.111 -> 6.2,
    # then 6.2 * 0.97 * 0.97 * 0.96 = 5.6002368 -> 5.7.
    result = score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N/MS:C/MPR:H/E:F/RL:W/RC:R/CR:H")
    assert (result.base, result.temporal, result.environmental) == (5.4, 4.9, 5.7)
    assert result.overall == 5.7


def test_modified_scope_selects_changed_privilege_weight():
    result = score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/MS:C")
    assert result.base == 8.8
    assert result.environmental == 10.0


def test_v31_and_v30_modified_impact_formulas_differ():
    vector = "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H/MAV:N"
    assert score("CVSS:3.1/" + vector).environmental == 10.0
    assert score("CVSS:3.0/" + vector).environmental == 9.9
    assert score("CVSS:3.1/" + vector).base == score("CVSS:3.0/" + vector).base == 9.9


def test_scope_changed_privileges_required_weights():
    low_u = score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
    low_c = score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")
    high_u = score("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H")
    high_c = score("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H")
    assert (low_u.exploitability, low_c.exploitability) == (2.8, 3.1)
    assert (high_u.exploitability, high_c.exploitability) == (1.2, 2.3)
    assert (low_u.base, low_c.base, high_u.base, high_c.base) == (8.8, 9.9, 7.2, 9.1)


def test_subscores():
    unchanged = score("CVSS:3.1/" + CRIT)
    assert (unchanged.impact, unchanged.exploitability) == (5.9, 3.9)
    changed = score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    assert (changed.impact, changed.exploitability) == (6.0, 3.9)
    v2 = score("AV:N/AC:L/Au:N/C:P/I:P/A:P")
    assert (v2.impact, v2.exploitability) == (6.4, 10.0)


def test_zero_impact_scores_zero_and_subscore_is_not_negative():
    for scope in ("U", "C"):
        result = score(f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:{scope}/C:N/I:N/A:N")
        assert result.base == 0.0
        assert result.impact == 0.0
        assert result.severity == "None"
        assert result.raven_severity == "info"


def test_explicit_not_defined_metrics_do_not_create_optional_scores():
    result = score(f"CVSS:3.1/{CRIT}/E:X/RL:X/RC:X/CR:X/MAV:X")
    assert result.temporal is None and result.environmental is None
    assert result.vector == "CVSS:3.1/" + CRIT
    assert result.overall == result.base == 9.8


def test_overall_prefers_environmental_then_temporal_then_base():
    assert score("CVSS:3.1/" + CRIT).overall == 9.8
    assert score(f"CVSS:3.1/{CRIT}/E:U/RL:O/RC:U").overall == 7.8
    both = score(f"CVSS:3.1/{CRIT}/E:U/RL:O/RC:U/MAV:L")
    assert both.overall == both.environmental
    assert both.temporal == 7.8
    assert both.environmental == 6.7      # 8.4 * 0.79534 = 6.680856


# ---------------------------------------------------------------- v2 temporal / environmental

@pytest.mark.parametrize("vector,base,temporal,environmental", [
    # Worked examples of the CVSS v2.0 guide.
    ("AV:N/AC:L/Au:N/C:N/I:N/A:C/E:F/RL:OF/RC:C/CDP:H/TD:H/CR:M/IR:M/AR:H", 7.8, 6.4, 9.2),
    ("AV:N/AC:L/Au:N/C:C/I:C/A:C/E:F/RL:OF/RC:C/CDP:H/TD:H/CR:H/IR:H/AR:H", 10.0, 8.3, 9.2),
    ("AV:L/AC:H/Au:N/C:C/I:C/A:C/E:POC/RL:OF/RC:C/CDP:H/TD:H/CR:M/IR:M/AR:M", 6.2, 4.9, 7.5),
])
def test_v2_guide_examples(vector, base, temporal, environmental):
    result = score(vector)
    assert (result.base, result.temporal, result.environmental) == (base, temporal, environmental)


def test_v2_temporal_only():
    # 7.5 * 0.85 * 0.87 * 0.90 = 4.991625
    result = score("AV:N/AC:L/Au:N/C:P/I:P/A:P/E:U/RL:OF/RC:UC")
    assert (result.base, result.temporal, result.environmental) == (7.5, 5.0, None)
    assert result.temporal_severity == "Medium"


def test_v2_target_distribution_none_zeroes_the_environmental_score():
    result = score("AV:N/AC:L/Au:N/C:P/I:P/A:P/TD:N")
    assert result.environmental == 0.0
    assert result.temporal is None
    assert result.environmental_severity == "Low"
    assert result.raven_severity == "info"


def test_v2_not_defined_values_are_dropped():
    result = score("AV:N/AC:L/Au:N/C:P/I:P/A:P/E:ND/RL:ND/RC:ND/CDP:ND/TD:ND/CR:ND/IR:ND/AR:ND")
    assert result.vector == "AV:N/AC:L/Au:N/C:P/I:P/A:P"
    assert result.temporal is None and result.environmental is None


# ---------------------------------------------------------------- severity

@pytest.mark.parametrize("value,expected", [
    (0.0, "None"), (0.1, "Low"), (3.9, "Low"), (4.0, "Medium"), (6.9, "Medium"),
    (7.0, "High"), (8.9, "High"), (9.0, "Critical"), (10.0, "Critical"), (10, "Critical"),
])
def test_severity_rating_v3_boundaries(value, expected):
    assert severity_rating(value) == expected
    assert severity_rating(value, "3.0") == expected
    assert severity_rating(value, "4.0") == expected


@pytest.mark.parametrize("value,expected", [
    (0.0, "Low"), (3.9, "Low"), (4.0, "Medium"), (6.9, "Medium"), (7.0, "High"), (10.0, "High"),
])
def test_severity_rating_v2_boundaries(value, expected):
    assert severity_rating(value, "2.0") == expected


@pytest.mark.parametrize("value", [-0.1, 10.1, float("nan"), float("inf"), "9.8", None, True, [9.8]])
def test_severity_rating_rejects_bad_scores(value):
    assert "between 0.0 and 10.0" in _error(severity_rating, value)


def test_severity_rating_version_aliases_and_unknown_version():
    assert severity_rating(9.5, "v3.1") == severity_rating(9.5, "3") == severity_rating(9.5, 3.1)
    assert severity_rating(9.5, "2") == severity_rating(9.5, 2.0) == "High"
    assert "unsupported CVSS version" in _error(severity_rating, 5.0, "5.0")
    assert "CVSS version must be one of" in _error(severity_rating, 5.0, None)


def test_score_severity_fields():
    result = score(f"CVSS:3.1/{CRIT}/E:U/RL:O/RC:U")
    assert result.severity == "Critical"
    assert result.temporal_severity == "High"
    assert result.environmental_severity is None
    assert result.overall_severity == "High"
    assert score("AV:N/AC:L/Au:N/C:C/I:C/A:C").severity == "High"


@pytest.mark.parametrize("value,expected", [
    (0.0, "info"), (0.1, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"),
    (7.0, "high"), (8.9, "high"), (9.0, "high"), (10.0, "high"),
])
def test_to_raven_severity_mapping(value, expected):
    assert to_raven_severity(value) == expected
    assert expected in SEVERITIES


def test_to_raven_severity_maps_critical_to_high_and_accepts_score_objects():
    critical = score("CVSS:3.1/" + CRIT)
    assert critical.severity == "Critical"
    assert to_raven_severity(critical) == critical.raven_severity == "high"
    # The most specific score decides.
    assert to_raven_severity(score(f"CVSS:3.1/{CRIT}/MC:N/MI:N/MA:N")) == "info"
    assert "between 0.0 and 10.0" in _error(to_raven_severity, 11)
    assert "between 0.0 and 10.0" in _error(to_raven_severity, "high")


# ---------------------------------------------------------------- parsing

def test_parse_detects_versions():
    assert parse_vector("CVSS:3.1/" + CRIT).version == "3.1"
    assert parse_vector("CVSS:3.0/" + CRIT).version == "3.0"
    assert parse_vector(V4_BASE).version == "4.0"
    assert parse_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P").version == "2.0"


def test_parse_tolerates_metric_order_and_emits_canonical_order():
    shuffled = "CVSS:3.1/A:H/RC:U/I:H/C:H/MAV:L/S:U/UI:N/E:P/PR:N/AC:L/CR:H/AV:N"
    parsed = parse_vector(shuffled)
    assert parsed.to_vector() == f"CVSS:3.1/{CRIT}/E:P/RC:U/CR:H/MAV:L"
    assert str(parsed) == parsed.to_vector()
    assert normalize_vector(shuffled) == parsed.to_vector()


def test_vectors_equal_regardless_of_order_and_explicit_not_defined():
    a = parse_vector("CVSS:3.1/" + CRIT)
    b = parse_vector("CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N/E:X/MS:X")
    assert a == b and hash(a) == hash(b)
    assert a != parse_vector("CVSS:3.0/" + CRIT)


def test_to_vector_can_include_undefined_metrics():
    full = parse_vector("CVSS:3.1/" + CRIT).to_vector(include_undefined=True)
    assert full == ("CVSS:3.1/" + CRIT + "/E:X/RL:X/RC:X/CR:X/IR:X/AR:X"
                    "/MAV:X/MAC:X/MPR:X/MUI:X/MS:X/MC:X/MI:X/MA:X")
    assert parse_vector(full) == parse_vector("CVSS:3.1/" + CRIT)
    v2 = parse_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P").to_vector(include_undefined=True)
    assert v2 == "AV:N/AC:L/Au:N/C:P/I:P/A:P/E:ND/RL:ND/RC:ND/CDP:ND/TD:ND/CR:ND/IR:ND/AR:ND"


def test_parse_strips_whitespace_and_accepts_v2_conveniences():
    assert parse_vector(f"  CVSS:3.1/{CRIT}\n").to_vector() == "CVSS:3.1/" + CRIT
    plain = parse_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P")
    assert parse_vector("(AV:N/AC:L/Au:N/C:P/I:P/A:P)") == plain
    assert parse_vector("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P") == plain
    assert plain.to_vector() == "AV:N/AC:L/Au:N/C:P/I:P/A:P"


def test_get_returns_value_or_not_defined_code():
    v3 = parse_vector(f"CVSS:3.1/{CRIT}/E:P")
    assert (v3.get("AV"), v3.get("E"), v3.get("RL"), v3.get("MS")) == ("N", "P", "X", "X")
    v2 = parse_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P")
    assert (v2.get("Au"), v2.get("TD")) == ("N", "ND")
    assert "unknown metric 'XX'" in _error(v3.get, "XX")
    assert "unknown metric" in _error(v3.get, 7)


def test_duplicate_metric_is_rejected():
    assert _error(parse_vector, f"CVSS:3.1/{CRIT}/AV:L") == "duplicate metric 'AV'"
    assert _error(parse_vector, "AV:N/AC:L/Au:N/C:P/I:P/A:P/C:P") == "duplicate metric 'C'"
    # A duplicate is reported as such even when the repeated value is invalid.
    assert _error(parse_vector, f"CVSS:3.1/{CRIT}/AV:Z") == "duplicate metric 'AV'"


def test_unknown_metric_is_rejected_with_hints():
    assert _error(parse_vector, f"CVSS:3.1/{CRIT}/ZZ:N") == "unknown metric 'ZZ' for CVSS v3.1"
    assert "did you mean 'AV'" in _error(parse_vector, "CVSS:3.1/av:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    message = _error(parse_vector, CRIT)      # v3 metrics without the prefix
    assert message.startswith("unknown metric 'PR' for CVSS v2.0")
    assert "CVSS:3.1/" in message
    assert "unknown metric 'Au' for CVSS v3.1" in _error(parse_vector, "CVSS:3.1/AV:N/AC:L/Au:N")
    assert "unknown metric 'AT' for CVSS v3.1" in _error(parse_vector, f"CVSS:3.1/{CRIT}/AT:N")


def test_missing_mandatory_metrics_are_listed_in_canonical_order():
    assert _error(parse_vector, "CVSS:3.1/A:H/AV:N/AC:L") == \
        "missing mandatory metric(s) for CVSS v3.1: PR, UI, S, C, I"
    assert _error(parse_vector, "AV:N/AC:L/C:P/I:P/A:P") == \
        "missing mandatory metric(s) for CVSS v2.0: Au"
    assert _error(parse_vector, "CVSS:3.1/E:P") == \
        "missing mandatory metric(s) for CVSS v3.1: AV, AC, PR, UI, S, C, I, A"


def test_invalid_value_message_lists_allowed_values():
    assert _error(parse_vector, "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == (
        "invalid value 'Z' for metric 'AV' (Attack Vector) in CVSS v3.1; "
        "expected one of N, A, L, P")
    assert "expected one of N, R" in _error(
        parse_vector, "CVSS:3.1/AV:N/AC:L/PR:N/UI:P/S:U/C:H/I:H/A:H")
    # Values are case-sensitive and v2/v3 value sets are not interchangeable.
    assert "invalid value 'n'" in _error(parse_vector, "CVSS:3.1/AV:n/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert "invalid value 'P' for metric 'C'" in _error(
        parse_vector, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:P/I:H/A:H")
    assert "expected one of U, POC, F, H, ND" in _error(
        parse_vector, "AV:N/AC:L/Au:N/C:P/I:P/A:P/E:P")


@pytest.mark.parametrize("vector,fragment", [
    ("CVSS:5.0/AV:N", "unsupported CVSS version '5.0' (supported: 2.0, 3.0, 3.1, 4.0)"),
    ("CVSS:3/" + CRIT, "unsupported CVSS version '3'"),
    ("CVSS:/AV:N", "unsupported CVSS version ''"),
    ("cvss:3.1/" + CRIT, "upper case"),
    ("CVSS:3.1/", "has no metrics after the prefix"),
    ("CVSS:3.1", "has no metrics after the prefix"),
    ("", "empty CVSS vector"),
    ("   \t\n", "empty CVSS vector"),
    ("()", "empty CVSS vector"),
    ("CVSS:3.1/AV:N//AC:L", "empty component at position 2"),
    ("AV:N/AC:L/Au:N/C:P/I:P/A:P/", "empty component at position 7"),
    ("/AV:N", "empty component at position 1"),
    ("CVSS:3.1/AV:N/AC", "component 2 ('AC') is not in 'metric:value' form"),
    ("CVSS:3.1/AV:/AC:L", "component 1 ('AV:') is not in 'metric:value' form"),
    ("CVSS:3.1/:N", "component 1 (':N') is not in 'metric:value' form"),
    ("CVSS:3.1/AV:N:N/AC:L", "invalid value 'N:N' for metric 'AV'"),
    ("CVSS:3.1/CVSS:3.1/AV:N", "unknown metric 'CVSS'"),
    ("just some words", "is not in 'metric:value' form"),
    ("(AV:N/AC:L/Au:N/C:P/I:P/A:P", "unknown metric '(AV'"),
])
def test_malformed_vectors_raise_precise_errors(vector, fragment):
    assert fragment in _error(parse_vector, vector)


@pytest.mark.parametrize("value", [None, 9.8, b"AV:N/AC:L/Au:N/C:P/I:P/A:P", ["AV:N"], {"AV": "N"}, object()])
def test_non_string_vectors_are_rejected(value):
    assert _error(parse_vector, value) == "CVSS vector must be a string"
    assert _error(score, value) == "CVSS vector must be a string"
    assert _error(describe, value) == "CVSS vector must be a string"


def test_cvss_error_is_a_value_error():
    assert issubclass(CvssError, ValueError)
    with pytest.raises(ValueError):
        parse_vector("nonsense")


def test_oversized_vector_is_rejected_before_parsing():
    padded = "CVSS:3.1/" + CRIT + "/" * mod.MAX_VECTOR_CHARS
    message = _error(parse_vector, padded)
    assert "too long" in message and str(mod.MAX_VECTOR_CHARS) in message
    at_limit = ("CVSS:3.1/" + CRIT).ljust(mod.MAX_VECTOR_CHARS)
    assert parse_vector(at_limit).to_vector() == "CVSS:3.1/" + CRIT
    assert "too long" in _error(parse_vector, at_limit + " ")


def test_error_messages_are_single_line_and_printable():
    hostile = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:\x1b[31m\r\n\x00"
    message = _error(parse_vector, hostile)
    assert message.isprintable()
    assert "\n" not in message and "\x1b" not in message and "\x00" not in message
    message = _error(parse_vector, "\x00\x07:\u202e")
    assert message.isprintable()


def test_secret_shaped_tokens_are_redacted_in_error_messages():
    cases = [
        f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:{SECRET}",   # invalid value
        f"CVSS:3.1/{SECRET}:N",                                   # unknown metric
        f"CVSS:3.1/{CRIT}/{SECRET}",                              # not metric:value
        f"CVSS:{SECRET}/AV:N",                                    # unsupported version
        f"AV:N/AC:L/Au:N/C:P/I:P/A:P/token:{SECRET}",             # unknown metric, secret value
        SECRET,
    ]
    for vector in cases:
        message = _error(parse_vector, vector)
        assert SECRET not in message
        assert SECRET[8:] not in message
        assert SECRET not in _error(score, vector)
    assert "redacted" in _error(parse_vector, cases[0])
    assert SECRET not in _error(build_vector, "3.1", AV=SECRET)
    assert SECRET not in _error(build_vector, "3.1", **{SECRET: "N"})
    assert SECRET not in _error(build_vector, SECRET, AV="N")
    assert SECRET not in _error(suggest_vector, {SECRET: True})
    assert SECRET not in _error(suggest_vector, {"confidentiality": SECRET})
    assert SECRET not in _error(severity_rating, 5.0, SECRET)


def test_hostile_inputs_only_raise_cvss_error():
    hostile = [
        "/" * 500, ":" * 500, "AV:" * 150, "A" * 512, "CVSS:" * 100, "CVSS:3.1/" + "AV:N/" * 90,
        "\x00" * 64, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\x00", "%s%s%n", "{0.__class__}",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/../../etc/passwd", "<!DOCTYPE x>",
        "CVSS:3.1/ＡＶ:N", "CVSS:3.1/AV:Ｎ/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "((AV:N))", "CVSS:4.0/",
        "CVSS:3.1\\AV:N", "AV=N;AC=L", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
    ]
    for text in hostile:
        for function in (parse_vector, score, describe, normalize_vector):
            with pytest.raises(CvssError):
                function(text)


def test_direct_construction_validates_and_canonicalises():
    built = CvssVector("3.1", (("A", "H"), ("AV", "N"), ("AC", "L"), ("PR", "N"), ("UI", "N"),
                               ("S", "U"), ("C", "H"), ("I", "H"), ("E", "X")))
    assert built == parse_vector("CVSS:3.1/" + CRIT)
    assert built.metrics[0] == ("AV", "N") and built.metrics[-1] == ("A", "H")
    from_mapping = CvssVector("3", {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U",
                                    "C": "H", "I": "H", "A": "H"})
    assert from_mapping == built and from_mapping.version == "3.1"
    assert "missing mandatory" in _error(CvssVector, "3.1", (("AV", "N"),))
    assert "duplicate metric 'AV'" in _error(CvssVector, "2.0", (("AV", "N"), ("AV", "L")))
    assert "must be strings" in _error(CvssVector, "3.1", (("AV", 1),))
    assert "(metric, value) pairs" in _error(CvssVector, "3.1", ("AV:N",))
    assert "(metric, value) pairs" in _error(CvssVector, "3.1", 5)
    assert "unsupported CVSS version" in _error(CvssVector, "9.9", ())
    with pytest.raises(Exception):
        built.version = "2.0"       # frozen


# ---------------------------------------------------------------- v4.0

def test_v4_parse_and_canonical_order():
    shuffled = ("CVSS:4.0/SA:N/SI:N/SC:N/VA:H/VI:H/VC:H/UI:N/PR:N/AT:N/AC:L/AV:N"
                "/U:Red/MSI:S/E:A/CR:H/AU:Y/S:P")
    parsed = parse_vector(shuffled)
    assert parsed.to_vector() == V4_BASE + "/E:A/CR:H/MSI:S/S:P/AU:Y/U:Red"
    assert parsed.groups == ("base", "threat", "environmental", "supplemental")
    assert parsed.get("MSA") == "X" and parsed.get("U") == "Red"


@pytest.mark.parametrize("suffix,expected", [
    ("", "CVSS-B"),
    ("/E:P", "CVSS-BT"),
    ("/CR:H", "CVSS-BE"),
    ("/MAV:A", "CVSS-BE"),
    ("/E:U/MSA:S", "CVSS-BTE"),
    ("/S:P/AU:Y/R:I/V:C/RE:H/U:Amber", "CVSS-B"),     # supplemental metrics do not count
    ("/E:X/CR:X/MAV:X", "CVSS-B"),                    # Not Defined does not count
    ("/E:A/U:Clear", "CVSS-BT"),
])
def test_v4_nomenclature(suffix, expected):
    assert nomenclature(V4_BASE + suffix) == expected
    assert parse_vector(V4_BASE + suffix).nomenclature == expected
    assert parse_vector(V4_BASE + suffix).to_dict()["nomenclature"] == expected


def test_nomenclature_is_v4_only():
    assert parse_vector("CVSS:3.1/" + CRIT).nomenclature is None
    assert "v4.0 vectors only" in _error(nomenclature, "CVSS:3.1/" + CRIT)
    assert "v4.0 vectors only" in _error(nomenclature, "AV:N/AC:L/Au:N/C:P/I:P/A:P")


def test_v4_scoring_is_refused_with_the_documented_message():
    expected = "CVSS v4.0 scoring is not implemented; vector parsing and validation only"
    assert _error(score, V4_BASE) == expected
    assert _error(score, parse_vector(V4_BASE + "/E:A")) == expected
    assert mod.V4_SCORING_MESSAGE == expected


def test_v4_validation():
    assert _error(parse_vector, "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == \
        "missing mandatory metric(s) for CVSS v4.0: AT"
    # Safety is a value of the modified subsequent-system metrics only.
    assert parse_vector(V4_BASE + "/MSI:S/MSA:S").get("MSI") == "S"
    assert "invalid value 'S' for metric 'SI'" in _error(parse_vector, V4_BASE.replace("SI:N", "SI:S"))
    assert "invalid value 'S' for metric 'MSC'" in _error(parse_vector, V4_BASE + "/MSC:S")
    assert "invalid value 'red' for metric 'U'" in _error(parse_vector, V4_BASE + "/U:red")
    assert "invalid value 'R' for metric 'UI'" in _error(parse_vector, V4_BASE.replace("UI:N", "UI:R"))
    assert "unknown metric 'S'" not in _error(parse_vector, V4_BASE + "/S:C")
    assert "unknown metric 'RL' for CVSS v4.0" in _error(parse_vector, V4_BASE + "/RL:O")
    assert "duplicate metric 'E'" in _error(parse_vector, V4_BASE + "/E:A/E:P")


def test_v4_normalisation_drops_not_defined_and_can_restore_it():
    assert normalize_vector(V4_BASE + "/E:X/MSI:X/U:X/CR:M") == V4_BASE + "/CR:M"
    full = normalize_vector(V4_BASE, include_undefined=True)
    assert full.startswith(V4_BASE + "/E:X/CR:X/IR:X/AR:X/MAV:X")
    assert full.endswith("/S:X/AU:X/R:X/V:X/RE:X/U:X")
    assert full.count("/") == 32
    assert parse_vector(full) == parse_vector(V4_BASE)


def test_v4_describe():
    rows = describe(V4_BASE + "/E:A/MSI:S/U:Red")
    names = [row[0] for row in rows]
    assert names[:3] == ["Attack Vector", "Attack Complexity", "Attack Requirements"]
    assert ("Exploit Maturity", "Attacked") in [(r[0], r[1]) for r in rows]
    assert ("Modified Subsequent System Integrity Impact", "Safety") in [(r[0], r[1]) for r in rows]
    assert rows[-1][:2] == ("Provider Urgency", "Red")
    assert len(rows) == 14


# ---------------------------------------------------------------- describe

def test_describe_v31_base_vector():
    rows = describe("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert [(name, value) for name, value, _ in rows] == [
        ("Attack Vector", "Network"), ("Attack Complexity", "Low"),
        ("Privileges Required", "None"), ("User Interaction", "Required"),
        ("Scope", "Changed"), ("Confidentiality", "Low"), ("Integrity", "Low"),
        ("Availability", "None"),
    ]
    assert all(isinstance(row, tuple) and len(row) == 3 for row in rows)
    assert all(text.endswith(".") and len(text) > 20 for _, _, text in rows)


def test_describe_optional_metrics_and_include_undefined():
    rows = describe(f"CVSS:3.1/{CRIT}/E:P/CR:H/MAV:A")
    assert [(n, v) for n, v, _ in rows[8:]] == [
        ("Exploit Code Maturity", "Proof-of-Concept"),
        ("Confidentiality Requirement", "High"),
        ("Modified Attack Vector", "Adjacent"),
    ]
    assert rows[-1][2].startswith("Environment-specific override of Attack Vector.")
    everything = describe("CVSS:3.1/" + CRIT, include_undefined=True)
    assert len(everything) == 22
    assert everything[8][:2] == ("Exploit Code Maturity", "Not Defined")


def test_describe_v2_and_accepts_parsed_vectors():
    rows = describe(parse_vector("AV:A/AC:M/Au:S/C:P/I:N/A:C/E:POC/TD:L"))
    assert [(n, v) for n, v, _ in rows] == [
        ("Access Vector", "Adjacent Network"), ("Access Complexity", "Medium"),
        ("Authentication", "Single"), ("Confidentiality Impact", "Partial"),
        ("Integrity Impact", "None"), ("Availability Impact", "Complete"),
        ("Exploitability", "Proof-of-Concept"), ("Target Distribution", "Low"),
    ]


def test_every_metric_value_has_a_factual_explanation():
    for version, metrics in mod._CATALOG.items():
        codes = [m.code for m in metrics]
        assert len(codes) == len(set(codes)), version
        for metric in metrics:
            assert metric.mandatory == (metric.undefined == ""), (version, metric.code)
            value_codes = metric.value_codes()
            assert len(value_codes) == len(set(value_codes))
            for code, name, text in metric.values:
                assert code and name and len(text) > 15, (version, metric.code, code)
                assert "vulnerable to" not in text.lower()
                assert text.isprintable() and text.isascii()


# ---------------------------------------------------------------- build_vector

def test_build_vector_short_names_and_default_version():
    vector = build_vector(AV="N", AC="L", PR="N", UI="N", S="U", C="H", I="H", A="H")
    assert vector == "CVSS:3.1/" + CRIT
    assert build_vector("3.0", AV="N", AC="L", PR="N", UI="N", S="U", C="H", I="H", A="H") == \
        "CVSS:3.0/" + CRIT


def test_build_vector_long_names_and_mixed_case():
    vector = build_vector(
        attack_vector="network", Attack_Complexity="Low", privileges_required="none",
        user_interaction="REQUIRED", scope="changed", confidentiality="low",
        integrity_impact="low", availability="None", exploit_code_maturity="proof-of-concept",
        modified_attack_vector="adjacent network", report_confidence="not_defined")
    assert vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/E:P/MAV:A"
    assert score(vector).base == 6.1


def test_build_vector_v2_and_v4():
    v2 = build_vector("2.0", access_vector="adjacent", access_complexity="medium",
                      authentication="single", confidentiality="partial", integrity="none",
                      availability_impact="complete", E="poc", target_distribution="low")
    assert v2 == "AV:A/AC:M/Au:S/C:P/I:N/A:C/E:POC/TD:L"
    v4 = build_vector("4.0", AV="N", AC="L", AT="N", PR="N", UI="passive",
                      vulnerable_system_confidentiality="high", VI="H", VA="H",
                      subsequent_system_confidentiality_impact="none", SI="N", SA="N",
                      exploit_maturity="attacked", MSI="safety", provider_urgency="red",
                      safety="present", automatable="yes")
    assert v4 == ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
                  "/E:A/MSI:S/S:P/AU:Y/U:Red")
    assert nomenclature(v4) == "CVSS-BTE"


def test_build_vector_skips_none_and_round_trips():
    vector = build_vector(AV="L", AC="H", PR="H", UI="R", S="C", C="N", I="L", A="H",
                          E=None, RL="O", MS=None)
    assert vector == "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:N/I:L/A:H/RL:O"
    assert parse_vector(vector).to_vector() == vector
    assert build_vector("3.1", **parse_vector(vector).as_dict()) == vector


def test_build_vector_errors():
    base = dict(AV="N", AC="L", PR="N", UI="N", S="U", C="H", I="H", A="H")
    assert "missing mandatory metric(s) for CVSS v3.1: A" in _error(
        build_vector, **{k: v for k, v in base.items() if k != "A"})
    assert "unknown metric 'colour' for CVSS v3.1" in _error(build_vector, colour="red", **base)
    assert "unknown metric 'Au' for CVSS v3.1" in _error(build_vector, Au="N", **base)
    assert "duplicate metric 'AV'" in _error(build_vector, attack_vector="local", **base)
    assert "invalid value 'sideways' for metric 'AV'" in _error(
        build_vector, **dict(base, AV="sideways"))
    assert "invalid value ''" in _error(build_vector, **dict(base, AV=""))
    assert "must be a string" in _error(build_vector, **dict(base, AV=True))
    assert "unsupported CVSS version '1.0'" in _error(build_vector, "1.0", **base)
    assert "missing mandatory" in _error(build_vector)


def test_name_aliases_do_not_collide():
    for version, metrics in mod._CATALOG.items():
        expected = sum(len(mod._name_keys(metric)) for metric in metrics)
        assert len(mod._ALIASES[version]) == expected, version


# ---------------------------------------------------------------- suggest_vector

def test_suggest_vector_defaults():
    assert suggest_vector({}) == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"


@pytest.mark.parametrize("traits,expected", [
    ({"confidentiality": "high", "integrity": "high", "availability": "high"},
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ({"user_interaction": True, "scope_change": True, "confidentiality": "low", "integrity": "low"},
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    ({"auth_required": True, "confidentiality": "high"},
     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    ({"network_reachable": False, "auth_required": "yes", "confidentiality": "H",
      "integrity": "H", "availability": "H"},
     "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    ({"complex_attack": "yes", "confidentiality": "high"},
     "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ({"auth_required": "high", "availability": "low"},
     "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:L"),
    ({"admin_required": 1, "integrity": True},
     "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:N"),
    ({"network_reachable": "No", "user_interaction": " YES ", "scope_change": "false",
      "auth_required": None, "confidentiality": "None"},
     "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:N"),
])
def test_suggest_vector(traits, expected):
    assert suggest_vector(traits) == expected
    assert parse_vector(suggest_vector(traits)).version == "3.1"


def test_suggested_vectors_score_as_expected():
    assert score(suggest_vector({"confidentiality": "high", "integrity": "high",
                                 "availability": "high"})).base == 9.8
    assert score(suggest_vector({"user_interaction": True, "scope_change": True,
                                 "confidentiality": "low", "integrity": "low"})).base == 6.1


def test_suggest_vector_rejects_unknown_traits_and_bad_values():
    assert "unknown trait 'reachable'; expected one of network_reachable, complex_attack" in \
        _error(suggest_vector, {"reachable": True})
    # Names longer than a real metric token are masked, like any other hostile text.
    message = _error(suggest_vector, {"netwrk_reachable": True})
    assert message.startswith("unknown trait 'netw") and "netwrk_reachable" not in message
    assert "unknown trait <int>" in _error(suggest_vector, {7: True})
    assert "must be yes or no" in _error(suggest_vector, {"user_interaction": "maybe"})
    assert "must be none, low or high" in _error(suggest_vector, {"integrity": "medium"})
    assert "yes/no value or a level name" in _error(suggest_vector, {"scope_change": 2.5})
    assert "yes/no value or a level name" in _error(suggest_vector, {"scope_change": 2})
    assert "must be a mapping" in _error(suggest_vector, ["network_reachable"])
    assert "must be a mapping" in _error(suggest_vector, None)


# ---------------------------------------------------------------- serialisation, determinism, purity

def test_score_to_dict_is_json_serialisable_and_complete():
    result = score(f"CVSS:3.1/{CRIT}/E:U/RL:O/RC:U/MAV:L")
    assert isinstance(result, CvssScore)
    data = json.loads(json.dumps(result.to_dict()))
    assert data == {
        "version": "3.1",
        "vector": f"CVSS:3.1/{CRIT}/E:U/RL:O/RC:U/MAV:L",
        "base": 9.8, "temporal": 7.8, "environmental": 6.7,
        "impact": 5.9, "exploitability": 3.9,
        "severity": "Critical", "temporal_severity": "High", "environmental_severity": "Medium",
        "overall": 6.7, "overall_severity": "Medium", "raven_severity": "medium",
    }


def test_vector_to_dict_is_json_serialisable():
    data = json.loads(json.dumps(parse_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P/E:F").to_dict()))
    assert data == {
        "version": "2.0",
        "vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P/E:F",
        "metrics": {"AV": "N", "AC": "L", "Au": "N", "C": "P", "I": "P", "A": "P", "E": "F"},
        "groups": ["base", "temporal"],
        "nomenclature": None,
    }
    assert list(data["metrics"]) == ["AV", "AC", "Au", "C", "I", "A", "E"]


def test_score_accepts_string_and_parsed_vector_and_reports_canonical_vector():
    text = "CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N"
    assert score(text) == score(parse_vector(text))
    assert score(text).vector == "CVSS:3.1/" + CRIT
    assert score(text).version == "3.1"


def test_output_is_deterministic():
    vector = f"CVSS:3.1/{CRIT}/E:P/RL:T/RC:R/CR:H/MS:C"
    first = (json.dumps(score(vector).to_dict(), sort_keys=True), describe(vector),
             parse_vector(vector).to_dict())
    for _ in range(3):
        again = (json.dumps(score(vector).to_dict(), sort_keys=True), describe(vector),
                 parse_vector(vector).to_dict())
        assert again == first
    kwargs = dict(AV="N", AC="L", PR="N", UI="N", S="U", C="H", I="H", A="H", E="P")
    assert build_vector(**kwargs) == build_vector(**dict(reversed(list(kwargs.items()))))


def test_scores_are_plain_floats_with_one_decimal():
    result = score(f"CVSS:3.1/{CRIT}/E:U/RL:O/RC:U/CR:L")
    for value in (result.base, result.temporal, result.environmental, result.impact,
                  result.exploitability):
        assert type(value) is float
        assert repr(value) == f"{value:.1f}"


def test_module_exports_and_purity():
    for name in mod.__all__:
        assert hasattr(mod, name), name
    assert mod.SUPPORTED_VERSIONS == ("2.0", "3.0", "3.1", "4.0")
    source = inspect.getsource(mod)
    assert source.startswith('"""')
    assert "from __future__ import annotations" in source
    for banned in ("import socket", "import subprocess", "import os", "import urllib",
                   "import requests", "import pickle", "eval(", "exec(", "open("):
        assert banned not in source, banned


# ---------------------------------------------------------------- performance guard

def test_one_megabyte_hostile_input_is_rejected_quickly():
    blobs = [
        "CVSS:3.1/" + "AV:N/" * 200_000,
        "/" * 1_000_000,
        "CVSS:" + "9" * 1_000_000,
        "A:" * 500_000,
        " " * 1_000_000 + "CVSS:3.1/" + CRIT,
    ]
    started = time.perf_counter()
    for blob in blobs:
        for function in (parse_vector, score, describe, normalize_vector):
            assert "too long" in _error(function, blob)
    assert time.perf_counter() - started < 0.5


def test_scoring_every_v3_base_vector_is_fast():
    started = time.perf_counter()
    total = sum(score("CVSS:3.1/" + vector + "/E:P/RL:T/RC:R/CR:H/MS:C").overall
                for _, vector in _all_v3_base())
    assert total > 0
    assert time.perf_counter() - started < 2.0
